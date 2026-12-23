// Private stage-1 mappings, outside the x86 user range and the VMA list.
// Fork copies program pages only. The engine writes through RAM's host alias.
#include "vm.h"

_Static_assert(CH == FEX_CHUNK, "FEX allocator chunk size");

static void *map_chunk(mm_t *m, uint64_t va, int prot, int last) {
  uint64_t *e = pte_walk(m, m->root, va, 1);
  if (*e & PTE_VALID) return pa_host(*e & PTE_ADDR);
  uint64_t pa = chunk_alloc();
  if (m->njit == m->cap_jit) {
    m->cap_jit = m->cap_jit ? m->cap_jit * 2 : 16;
    m->jit_chunks = realloc(m->jit_chunks, m->cap_jit * sizeof *m->jit_chunks);
  }
  m->jit_chunks[m->njit++] = pa;
  for (int i = 0; i < 4; i++) e[i] = (pa + i * PG) | pte_bits(i == 3 ? last : prot, 0);
  return pa_host(pa);
}

void *fex_map(mm_t *m, uint64_t va, int prot) {
  return map_chunk(m, va, prot, prot);
}

// A task in a linked loop must see a reset request even if another task
// writes its frame. Protect the last page, including the poll word.
void *fex_map_frame(mm_t *m, uint64_t va) {
  return map_chunk(m, va, PROT_READ | PROT_WRITE, PROT_READ);
}

// Reuse the private copy-on-write path for the entire guest chunk.
// Return -1 after changing permissions. The dispatcher must retry after TLBI.
int fex_watch(mm_t *m, uint64_t pc, uint64_t *seen) {
  uint64_t base = CH_TRUNC(pc);
  uint64_t *e = pte_walk(m, m->root, base, 0);
  if (!e) return 0;
  if (!self || self->mm != m) return 0;
  if (e[(pc - base) / PG] & PTE_FEX) {
    // A second compiler can enter before the first vCPU has flushed.
    // Require this task to have crossed the flush stub for this generation.
    if (*seen == m->watch_seq) return 1;
    *seen = m->watch_seq;
    tlb_changed_at(m, base, CH);
    return -1;
  }
  vma_t *v = vma_find(m, base);
  if (!v || v->end < base + CH || v->obj || v->file || (v->flags & MAP_SHARED) ||
      !(v->prot & PROT_WRITE) || !(v->prot & PROT_EXEC)) return 0;
  for (int i = 0; i < 4; ++i)
    if (!(e[i] & PTE_VALID) || (e[i] & PTE_SINGLE)) return 0;
  // An in-flight host read could still modify the chunk without a new fault.
  if (chunk_pinned(e[0] & PTE_ADDR)) return 0;
  *seen = ++m->watch_seq;
  for (int i = 0; i < 4; ++i) e[i] |= PTE_FEX | PTE_COW | PTE_AP_RO;
  tlb_changed_at(m, base, CH);
  return -1;
}

const uint8_t *fex_fetch(mm_t *m, uint64_t va, int *writable) {
  if (va >= mm_limit(m)) return NULL;
  vma_t *v = vma_find(m, va);
  if (!v || !(v->prot & PROT_EXEC)) return NULL;
  if (writable) *writable = !!(v->prot & PROT_WRITE) || !!v->obj;
  uint64_t *e = pte_walk(m, m->root, va, 0);
  if (!e || !(*e & PTE_VALID)) {
    if (fault_in_locked(m, va, 0)) return NULL;
    e = pte_walk(m, m->root, va, 0);
  }
  return (const uint8_t *)pa_host(*e & PTE_ADDR) + (va & (PG - 1));
}

void x86_start(vtask_t *t, regs_t *r, vtask_t *parent, uint64_t flags, uint64_t sp, uint64_t tls) {
  mm_t *m = t->mm;
  pthread_mutex_lock(&m->lock);
  if (!m->fex) m->fex = fex_create(m, m->x86 == X86_32);
  t->fex = fex_start(m->fex, r, parent ? parent->fex : NULL, flags, sp, tls);
  fex_trap_tsc(t->fex, t->trap_tsc);
  t->tso = !vcpu_translate;  // (the translator: FEX's own ordering, set in host.cpp)
  pthread_mutex_unlock(&m->lock);
}

void x86_stop(vtask_t *t) {
  if (!t->fex) return;
  pthread_mutex_lock(&t->mm->lock);
  fex_stop(t->fex);
  t->fex = NULL;
  pthread_mutex_unlock(&t->mm->lock);
}

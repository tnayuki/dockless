// Address spaces: their areas, fork (copy-on-write), teardown, and the memory system calls (mmap,
// munmap, mprotect, madvise, brk).
#include "vm.h"

static void page_init(vma_t *v, uint64_t va, uint64_t pa);
static void chunk_populate(mm_t *m, uint64_t va16, uint64_t pa16);
static void vma_insert(mm_t *m, vma_t *v);
static void cow_break(mm_t *m, uint64_t va16);
static void chunk_validate(mm_t *m, uint64_t va16);
static void fault_around(mm_t *m, vma_t *v, uint64_t va16);
static void vma_merge(mm_t *m, uint64_t start, uint64_t end);

static pthread_mutex_t asid_lock = PTHREAD_MUTEX_INITIALIZER;

// Windows are 513 GB reservations: making and dropping one per address space was most of what a fork
// cost. A torn-down address space's window goes back here, its used slots emptied, for the next.
static uint64_t win_pool[WIN_POOL];
static int nwin_pool;
static os_unfair_lock win_pool_lock = OS_UNFAIR_LOCK_INIT;

mm_t *mm_new(void) {
  mm_t *m = calloc(1, sizeof *m);
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
  pthread_mutex_init(&m->lock, &a);
  m->root = table_alloc(m);
  // one more region of nothing past the end: a host copy running off the last slot faults there
  os_unfair_lock_lock(&win_pool_lock);
  m->window = nwin_pool ? win_pool[--nwin_pool] : 0;
  os_unfair_lock_unlock(&win_pool_lock);
  if (!m->window) {
    void *w = mmap(NULL, WIN_SIZE + (1ull << REGION_BITS), PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (w == MAP_FAILED) DIE("window: %s", strerror(errno));
    m->window = (uint64_t)w;
  }
  pthread_mutex_lock(&asid_lock);
  m->asid = next_asid++;  // 16-bit ASIDs; reuse comes with process exit
  pthread_mutex_unlock(&asid_lock);
  m->mmap_top = 0xFFFF80000000ull;
  m->slot_lock = OS_UNFAIR_LOCK_INIT;
  m->users = 1;
  return m;
}

vma_t *vma_find(mm_t *m, uint64_t va) {
  for (vma_t *v = m->vmas; v && v->start <= va; v = v->next) if (va < v->end) return v;  // (in address order)
  return NULL;
}

// the chunk behind va16 in this mm, if any of its four pages is in
uint64_t chunk_of(mm_t *m, uint64_t va16, uint64_t **ptes) {
  uint64_t *e = pte_walk(m, m->root, va16, 0);
  if (ptes) *ptes = e;
  if (!e) return 0;
  for (int k = 0; k < 4; k++) if (has_frame(e[k])) return (e[k] & PTE_ADDR) - k * PG;
  return 0;
}

// a page's first contents: zero, the file's bytes, or the signal return code
static void page_init(vma_t *v, uint64_t va, uint64_t pa) {
  memset(pa_host(pa), 0, PG);
  if (v->fd >= 0) {
    uint64_t rel = va - v->start;
    if (rel < v->filesz) {
      size_t n = v->filesz - rel < PG ? v->filesz - rel : PG;
      if (sys_fd_pread(v->fd, pa_host(pa), n, v->off + rel) < 0) DBG("vm: page read failed: %s\n", strerror(errno));
    }
  }
  if (v->tramp) { uint32_t *c = pa_host(pa); c[0] = 0xD2801168; c[1] = 0xD4000001; }  // mov x8, #139; svc #0
  sys_icache_invalidate(pa_host(pa), PG);
}

// give every covered page of a chunk this mm owns alone its frame and contents
static void chunk_populate(mm_t *m, uint64_t va16, uint64_t pa16) {
  uint64_t *e = pte_walk(m, m->root, va16, 1);
  int read = 0;
  for (int k = 0; k < 4; k++) {
    if (has_frame(e[k])) continue;
    vma_t *v = vma_find(m, va16 + k * PG);
    if (!v) continue;
    page_init(v, va16 + k * PG, pa16 + k * PG);
    e[k] = (pa16 + k * PG) | PTE_SWF;
    if (v->fd >= 0 && va16 + k * PG - v->start < v->filesz) read = 1;
  }
  ST_ADD(st_fread, read);
}

void unmap_range(mm_t *m, uint64_t start, uint64_t end) {
  for (uint64_t va16 = CH_TRUNC(start); va16 < end; va16 += CH) {
    uint64_t *e;
    uint64_t pa = chunk_of(m, va16, &e);
    if (!e) { va16 = pte_skip(m, va16) - CH; continue; }  // no table here: nothing in it, as far as one is missing
    if (!pa) continue;
    for (int k = 0; k < 4; k++) {
      uint64_t va = va16 + k * PG;
      if (va >= start && va < end && has_frame(e[k])) { if (e[k] & PTE_VALID) m->tlb_dirty = 1; e[k] = 0; }
    }
    if (!chunk_of(m, va16, NULL)) { win_unmap(m, va16); chunk_put(pa); }
  }
}

// MAP_SHARED file areas: their pages go back to the file when unmapped, synced or dropped (no other
// process sees them before that)
void writeback(mm_t *m, uint64_t start, uint64_t end) {
  for (vma_t *v = m->vmas; v; v = v->next) {
    if (v->obj && v->obj->fd >= 0 && v->end > start && v->start < end) {  // a shared file: its chunks, to its size
      struct stat st;
      if (sys_fd_fstat(v->obj->fd, &st)) continue;
      uint64_t s0 = v->start > start ? v->start : start, e0 = v->end < end ? v->end : end;
      for (uint64_t va = PG_TRUNC(s0); va < e0; va += PG) {
        uint64_t off = v->obj_off + (va - v->start);
        if (off >= (uint64_t)st.st_size) break;
        uint64_t *e = pte_walk(m, m->root, va, 0);
        if (!e || !has_frame(*e)) continue;
        size_t n = st.st_size - off < PG ? st.st_size - off : PG;
        if (pwrite(v->obj->fd, pa_host(*e & PTE_ADDR), n, off) < 0) {}
      }
      continue;
    }
    if (v->fd < 0 || !(v->flags & MAP_SHARED) || v->end <= start || v->start >= end) continue;
    uint64_t s0 = v->start > start ? v->start : start, e0 = v->end < end ? v->end : end;
    for (uint64_t va = PG_TRUNC(s0); va < e0; va += PG) {
      uint64_t rel = va - v->start;
      if (rel >= v->filesz) break;
      uint64_t *e = pte_walk(m, m->root, va, 0);
      if (!e || !has_frame(*e)) continue;
      size_t n = v->filesz - rel < PG ? v->filesz - rel : PG;
      if (pwrite(v->fd, pa_host(*e & PTE_ADDR), n, v->off + rel) < 0) DBG("vm: writeback: %s\n", strerror(errno));
    }
  }
}

// cut [start, end) out of the area list
void vma_cut(mm_t *m, uint64_t start, uint64_t end) {
  vma_t **pp = &m->vmas;
  while (*pp) {
    vma_t *v = *pp;
    if (v->end <= start || v->start >= end) { pp = &v->next; continue; }
    if (v->start < start && v->end > end) {
      vma_t *tail = malloc(sizeof *tail);
      *tail = *v;
      uint64_t cut = end - v->start;
      tail->start = end;
      vma_hold(tail);
      tail->off = v->off + cut;
      tail->obj_off = v->obj_off + cut;
      tail->filesz = v->filesz > cut ? v->filesz - cut : 0;
      v->end = start;
      if (v->filesz > start - v->start) v->filesz = start - v->start;
      tail->next = v->next;
      v->next = tail;
      break;
    }
    if (v->start >= start && v->end <= end) {
      *pp = v->next;
      vma_release(v);
      free(v);
      continue;
    }
    if (v->start < start) {
      v->end = start;
      if (v->filesz > start - v->start) v->filesz = start - v->start;
    } else {
      uint64_t cut = end - v->start;
      v->off += cut;
      v->obj_off += cut;
      v->filesz = v->filesz > cut ? v->filesz - cut : 0;
      v->start = end;
    }
    pp = &v->next;
  }
}

static void vma_insert(mm_t *m, vma_t *v) {
  vma_t **pp = &m->vmas;
  while (*pp && (*pp)->start < v->start) pp = &(*pp)->next;
  v->next = *pp;
  *pp = v;
}

void vma_add(mm_t *m, uint64_t start, uint64_t end, int prot, int flags, int fd, uint64_t off, uint64_t filesz) {
  writeback(m, start, end);
  vma_cut(m, start, end);
  unmap_range(m, start, end);
  vma_t *v = calloc(1, sizeof *v);
  v->start = start; v->end = end; v->prot = prot; v->flags = flags;
  v->fd = fd >= 0 ? sys_fd_dup(fd) : -1; v->off = off; v->filesz = filesz;
  v->locked = m->lock_future;  // (mlockall's MCL_FUTURE)
  vma_insert(m, v);
  // a chunk at either edge may be mapped already: the new pages in it get their contents now
  uint64_t edges[2] = {CH_TRUNC(start), CH_TRUNC(end - 1)};
  for (int k = 0; k < 2; k++) {
    if (k && edges[1] == edges[0]) break;
    uint64_t pa16 = chunk_of(m, edges[k], NULL);
    if (!pa16) continue;
    if (*refs(pa16) > 1) { cow_break(m, edges[k]); pa16 = chunk_of(m, edges[k], NULL); }
    chunk_populate(m, edges[k], pa16);
  }
}

// the highest free range of len below mmap_top: one pass over the areas, kept in address order (it
// rescanned from the head at every clash, which with a few thousand areas was most of a Ruby run)
// mremap: shrink in place; grow in place where the pages after the mapping are free; else, with
// MREMAP_MAYMOVE (or MREMAP_FIXED), a new mapping of the same kind (anonymous, or the same file at the
// same offset) with the old pages' contents copied over, the pages never touched left to fault in.
// One private mapping at a time; a shared one is not moved or grown (ENOMEM: callers fall back).
int64_t vm_mremap(mm_t *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr) {
  enum { MAYMOVE = 1, FIXED = 2 };
  if ((old & (PG - 1)) || !olen || !nlen || (flags & ~(MAYMOVE | FIXED)) || ((flags & FIXED) && !(flags & MAYMOVE))) return -EINVAL;
  olen = PG_ROUND(olen); nlen = PG_ROUND(nlen);
  if (!olen || !nlen || olen >= VA_SIZE || nlen >= VA_SIZE || !va_range_ok(old, olen)) return -EINVAL;
  if ((flags & FIXED) && ((naddr & (PG - 1)) || nlen > VA_SIZE - naddr || (naddr < old + olen && old < naddr + nlen))) return -EINVAL;
  vma_t *v = vma_find(m, old);
  if (!v) return -EFAULT;
  if (v->obj || (v->flags & 3) == MAP_SHARED) return -ENOMEM;
  // the range may run on through areas a growth in place added: anonymous ones alike, end to end
  for (vma_t *w = v; old + olen > w->end; w = w->next)
    if (!w->next || w->next->start != w->end || w->fd >= 0 || w->next->fd >= 0 || w->next->obj || w->next->prot != w->prot || w->next->flags != w->flags || w->next->locked != w->locked) return -EFAULT;  // (locked and not: two areas, as Linux's)
  if (!(flags & FIXED) && nlen <= olen) {
    if (nlen < olen) { vma_cut(m, old + nlen, old + olen); unmap_range(m, old + nlen, old + olen); }
    return old;
  }
  int prot = v->prot, vflags = v->flags, locked = v->locked;  // (locked or not: the new pages as the area, as Linux's VM_LOCKED goes with it, MCL_FUTURE's or not)
  uint64_t off = v->off + (old - v->start), filesz = v->filesz > old - v->start ? v->filesz - (old - v->start) : 0;
  int fd = v->fd >= 0 ? sys_fd_dup(v->fd) : -1;  // v goes with the old range
  uint64_t r;
  int clash = 0;
  for (vma_t *o = m->vmas; o && !clash; o = o->next) if (o->start < old + nlen && o->end > old + olen) clash = 1;
  if (!(flags & FIXED) && !clash && old + nlen <= m->mmap_top) {  // in place: the new pages after the old
    uint64_t end = old + olen;
    vma_add(m, end, old + nlen, prot, vflags, fd, off + olen, filesz > olen ? filesz - olen : 0);
    vm_mlock(m, end, old + nlen, locked);
    r = old;
  } else if (!(flags & MAYMOVE)) {
    r = (uint64_t)-ENOMEM;
  } else {
    uint64_t dst = (flags & FIXED) ? naddr : vma_gap(m, nlen);
    if (!dst) { r = (uint64_t)-ENOMEM; goto out; }
    // readable and writable while the pages come over (the old ones may be PROT_NONE and still hold
    // data), then the mapping's own protection
    vma_add(m, dst, dst + nlen, prot | PROT_READ | PROT_WRITE, vflags, fd, off, filesz < nlen ? filesz : nlen);
    vm_mlock(m, dst, dst + nlen, locked);
    uint64_t n = olen < nlen ? olen : nlen;
    for (uint64_t k = 0; k < n; k += PG) {
      uint64_t *e = pte_walk(m, m->root, old + k, 0);
      if (!e || !has_frame(*e)) continue;
      if (fault_in(m, dst + k, 1)) { r = (uint64_t)-ENOMEM; vma_cut(m, dst, dst + nlen); unmap_range(m, dst, dst + nlen); goto out; }
      memcpy((void *)WA(m, dst + k), (void *)WA(m, old + k), PG);
    }
    if (prot != (prot | PROT_READ | PROT_WRITE)) vm_mprotect(m, dst, nlen, prot);
    vma_cut(m, old, old + olen);
    unmap_range(m, old, old + olen);
    r = dst;
  }
out:
  if (fd >= 0) sys_fd_close(fd);
  return (int64_t)r;
}

uint64_t vma_gap(mm_t *m, uint64_t len) {
  const uint64_t top = m->mmap_top, low = 0x10000;
  if (top < len + low) return 0;
  uint64_t best = 0, prev_end = low;
  for (vma_t *v = m->vmas; v; v = v->next) {
    uint64_t hi = v->start < top ? v->start : top;
    if (hi >= prev_end + len) best = PG_TRUNC(hi - len);  // (a later gap is a higher one)
    if (v->start >= top) return best;
    if (v->end > prev_end) prev_end = v->end;
  }
  if (top >= prev_end + len) best = PG_TRUNC(top - len);
  return best;
}

// write access to a chunk this mm shares: copy it (or take it back when nobody else holds it)
static void cow_break(mm_t *m, uint64_t va16) {
  uint64_t *e;
  uint64_t old = chunk_of(m, va16, &e), pa = old;
  if (__atomic_load_n(refs(old), __ATOMIC_SEQ_CST) > 1) {
    pa = chunk_alloc();
    memcpy(pa_host(pa), pa_host(old), CH);
    win_map(m, va16, pa, 0);
    chunk_put(old);
  } else win_protect(m, va16, 0);
  for (int k = 0; k < 4; k++) {
    if (!has_frame(e[k])) continue;
    if (e[k] & PTE_VALID) {
      vma_t *v = vma_find(m, va16 + k * PG);
      e[k] = (pa + k * PG) | pte_bits(v ? v->prot : PROT_READ, 0);
    } else e[k] = (pa + k * PG) | PTE_SWF;
  }
  m->tlb_dirty = 1;
}

// make va present (and writable, for a write); 0 or -EFAULT
// every page of a chunk that has its contents and an area that allows access becomes valid at once:
// one fault per 16 KB rather than per 4 KB (m->lock held)
static void chunk_validate(mm_t *m, uint64_t va16) {
  uint64_t *ce = pte_walk(m, m->root, va16, 0);
  if (!ce) return;
  vma_t *last = NULL;
  for (int k = 0; k < 4; k++) {
    if (!(ce[k] & PTE_SWF)) continue;
    uint64_t pva = va16 + k * PG;
    vma_t *v = last && pva >= last->start && pva < last->end ? last : vma_find(m, pva);
    last = v;
    if (!v || !(v->prot & 7)) continue;
    ce[k] = (ce[k] & PTE_ADDR) | pte_bits(v->prot, (ce[k] & PTE_COW) != 0);
  }
}

// A private mapping's chunk that has nothing yet, as the image's layer's own pages (vm.h) when its
// four pages are exactly those: the file still the image's (sys_fd_layer) and its contents on 16 KB
// pages of their own in the layer (they start on a 16 KB boundary: sys/index.c; zeros after their
// end), the chunk wholly in the area and on one of those pages, and nothing in it past the area's
// file bytes but those zeros. Read-only in the window, copy-on-write in the tables whatever the
// area's protection (an mprotect to writable keeps it so): a write copies it (cow_break). 1 if so
// (m->lock held)
static int lay_chunk(mm_t *m, vma_t *v, uint64_t va16) {
  if (v->fd < 0 || v->obj || (v->flags & MAP_SHARED) || v->tramp || va16 < v->start || va16 + CH > v->end) return 0;
  int lfd;
  uint64_t data, size;
  if (sys_fd_layer(v->fd, &lfd, &data, &size) || (data & (CH - 1))) return 0;
  uint64_t rel = va16 - v->start, fo = v->off + rel;
  if (rel >= v->filesz || fo < v->off) return 0;  // (past the area's file bytes, or an offset that wrapped: zeros, read)
  if (fo >= size || ((data + fo) & (CH - 1))) return 0;
  if (rel + CH > v->filesz && v->off + v->filesz < size) return 0;  // (the area's file bytes end before the file: zeros follow them)
  uint64_t len = 0, base = lay_ipa(lfd, &len);
  if (!base || data + fo + CH > len) return 0;  // (a data file shorter than its table says: read, zeros where it ends)
  uint64_t pa16 = base + data + fo, *e = pte_walk(m, m->root, va16, 1);
  // the page read in by the host first: a guest's first touch of a layer page not in the page cache
  // could come back from hv_vcpu_run as an exit of no known reason (3, seen on grafana's cold start).
  // Why Hypervisor.framework fails there is not known: a lone vCPU, outside the sandbox, reading such
  // pages (kicked by hv_vcpus_exit meanwhile or not) never did.
  (void)*(volatile uint8_t *)pa_host(pa16);
  win_map(m, va16, pa16, 1);
  if (v->prot & PROT_EXEC) sys_icache_invalidate(pa_host(pa16), CH);
  for (int k = 0; k < 4; k++) e[k] = (pa16 + k * PG) | PTE_SWF | PTE_COW;
  ST_ADD(st_lay, 1);
  return 1;
}

// read-ahead for file mappings: the chunks after one just read, while they are in the same area and
// have nothing yet (Linux's fault-around) (m->lock held)
static void fault_around(mm_t *m, vma_t *v, uint64_t va16) {
  if (v->fd < 0 || v->obj) return;
  for (int n = 1; n <= 3; n++) {
    uint64_t c = va16 + n * CH;
    if (c + CH > v->end || c - v->start >= v->filesz) return;
    if (chunk_of(m, c, NULL)) return;
    if (!lay_chunk(m, v, c)) {
      uint64_t pa16 = chunk_alloc();
      win_map(m, c, pa16, 0);
      chunk_populate(m, c, pa16);
    }
    chunk_validate(m, c);
  }
}

// the same, with m->lock held (the caller reads or writes the page before letting it go: no munmap between)
int fault_in_locked(mm_t *m, uint64_t va, int write) {
  int r = -EFAULT;
  vma_t *v = vma_find(m, va);
  if (!v || !(v->prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) || (write && !(v->prot & PROT_WRITE))) goto out;
  uint64_t va16 = CH_TRUNC(va);
  uint64_t *e = pte_walk(m, m->root, va, 1);
  if (v->obj) {  // a shared object's page: the object's chunk, never copied
    if (!has_frame(*e)) {
      uint64_t pa16 = sobj_chunk(v->obj, (v->obj_off + (va16 - v->start)) / CH);
      if (!chunk_of(m, va16, NULL)) { __atomic_add_fetch(refs(pa16), 1, __ATOMIC_SEQ_CST); win_map(m, va16, pa16, 0); }
      uint64_t *ce = pte_walk(m, m->root, va16, 1);
      for (int k = 0; k < 4; k++) if (!has_frame(ce[k]) && vma_find(m, va16 + k * PG) == v) ce[k] = (pa16 + k * PG) | PTE_SWF;
    }
    if (!(*e & PTE_VALID)) *e = (*e & PTE_ADDR) | pte_bits(v->prot, 0);
    chunk_validate(m, va16);
    r = 0;
    goto out;
  }
  int fresh = !has_frame(*e);
  if (fresh) {
    uint64_t pa16 = chunk_of(m, va16, NULL);
    if (!pa16 && !write && lay_chunk(m, v, va16)) {}  // the layer's pages themselves
    else {
      if (!pa16) { pa16 = chunk_alloc(); win_map(m, va16, pa16, 0); }
      else if (*refs(pa16) > 1) { cow_break(m, va16); pa16 = chunk_of(m, va16, NULL); }  // shared: copy before writing new pages
      chunk_populate(m, va16, pa16);
    }
  }
  if (write) {  // copy a chunk still shared; one no longer shared may still be read-only in the window
    uint64_t pa16 = chunk_of(m, va16, NULL);
    if ((*e & PTE_COW) || *refs(pa16) > 1) cow_break(m, va16);
    else win_protect(m, va16, 0);
  }
  if (!(*e & PTE_VALID)) *e = (*e & PTE_ADDR) | pte_bits(v->prot, (*e & PTE_COW) != 0);
  chunk_validate(m, va16);
  if (fresh && !write) fault_around(m, v, va16);
  r = 0;
out:
  return r;
}
int fault_in(mm_t *m, uint64_t va, int write) {
  pthread_mutex_lock(&m->lock);
  int r = fault_in_locked(m, va, write);
  pthread_mutex_unlock(&m->lock);
  return r;
}

// a copy of an address space for fork: private pages become copy-on-write in both
mm_t *mm_fork(mm_t *p) {
  mm_t *c = mm_new();
  pthread_mutex_lock(&p->lock);
  for (vma_t *v = p->vmas; v; v = v->next) {
    vma_t *n = malloc(sizeof *n);
    *n = *v;
    vma_hold(n);
    n->next = NULL;
    n->locked = 0;  // (a fork's memory is not locked: Linux's)
    vma_insert(c, n);
  }
  // Copy-on-write chunks in a row go through the window together: the parent's made read-only and the
  // child's mapped from the parent's in one call each per run, not two per 16 KB chunk (which was most
  // of a fork's cost for a process with some memory in use)
  uint64_t run_start = 0, run_end = 0;
  // the buffers other tasks of this address space have in host calls, gathered once (busy_in walked
  // the whole process table for every chunk); proc_lock is held by the caller
  uint64_t busy[2 * 64];
  int nbusy = busy_ranges(p, busy, 64), busy_all = nbusy < 0;  // (more than 64: ask busy_in as before)
#define FLUSH_RUN() do { if (run_end > run_start) { \
      mach_vm_protect(mach_task_self(), WA(p, run_start), run_end - run_start, FALSE, VM_PROT_READ); \
      mach_vm_address_t t = WA(c, run_start); vm_prot_t cp_, mp_; \
      kern_return_t kr_ = mach_vm_remap(mach_task_self(), &t, run_end - run_start, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(), \
                                        (mach_vm_address_t)WA(p, run_start), FALSE, &cp_, &mp_, VM_INHERIT_NONE); \
      if (kr_) DIE("window remap (fork): %d", kr_); } run_start = run_end = 0; } while (0)
  for (vma_t *v = p->vmas; v; v = v->next) {
    for (uint64_t va16 = CH_TRUNC(v->start); va16 < v->end; va16 += CH) {
      uint64_t *e;
      uint64_t pa16 = chunk_of(p, va16, &e);
      if (!e) { va16 = pte_skip(p, va16) - CH; continue; }  // no table here: as far as one is missing
      if (!pa16 || chunk_of(c, va16, NULL)) continue;  // nothing there, or done for a neighbouring area
      int busy_here = 0;
      if (busy_all) busy_here = busy_in(p, va16);
      else for (int b = 0; b < nbusy && !busy_here; b++) busy_here = busy[2 * b + 1] > va16 && busy[2 * b] < va16 + CH;
      if (busy_here) {  // the host kernel may write this chunk any moment: the child gets its copy now
        FLUSH_RUN();
        uint64_t cp = chunk_alloc();
        memcpy(pa_host(cp), pa_host(pa16), CH);
        win_map(c, va16, cp, 0);
        uint64_t *ce = pte_walk(c, c->root, va16, 1);
        for (int k = 0; k < 4; k++) if (has_frame(e[k])) ce[k] = (cp + k * PG) | (e[k] & ~(PTE_ADDR | PTE_COW));
        continue;
      }
      if (!is_lay(pa16)) __atomic_add_fetch(refs(pa16), 1, __ATOMIC_SEQ_CST);  // (a layer's counts no references)
      int sharedmap = 0;  // MAP_SHARED areas own whole chunks (vm_mmap): shared, not copied
      for (int k = 0; k < 4; k++) if (has_frame(e[k])) { vma_t *pv = vma_find(p, va16 + k * PG); if (pv && (pv->flags & MAP_SHARED)) sharedmap = 1; }
      if (sharedmap) {
        FLUSH_RUN();
        win_map(c, va16, pa16, 0);
      } else {  // into the run, unless it starts a new one (a gap, or another 1 GB slot)
        if (run_end != va16 || (va16 >> REGION_BITS) != (run_start >> REGION_BITS)) { FLUSH_RUN(); run_start = va16; }
        run_end = va16 + CH;
      }
      uint64_t *ce = pte_walk(c, c->root, va16, 1);
      for (int k = 0; k < 4; k++) {
        if (!has_frame(e[k])) continue;
        if (!sharedmap) e[k] |= PTE_COW | ((e[k] & PTE_VALID) ? PTE_AP_RO : 0);
        ce[k] = e[k];
      }
    }
  }
  FLUSH_RUN();
#undef FLUSH_RUN
  c->brk_base = p->brk_base; c->brk_cur = p->brk_cur; c->mmap_top = p->mmap_top;
  p->tlb_dirty = 1;
  pthread_mutex_unlock(&p->lock);
  return c;
}

void mm_put(mm_t *m) {
  if (__atomic_sub_fetch(&m->users, 1, __ATOMIC_SEQ_CST)) return;
  writeback(m, 0, VA_SIZE);
  m->dying = 1;
  for (vma_t *v = m->vmas; v;) { vma_t *n = v->next; unmap_range(m, v->start, v->end); vma_release(v); free(v); v = n; }
  for (size_t k = 0; k < m->ntables; k++) chunk_put(m->tables[k]);
  free(m->tables);
  // the slots it used, emptied a gigabyte at a time; the window then waits for the next address space
  int clean = 1;  // (a slot that could not be emptied may still alias freed chunks: then no reuse)
  for (int k = 0; k < WIN_SLOTS; k++)
    if (m->slot_region[k] && mmap((void *)(m->window + ((uint64_t)k << REGION_BITS)), 1ull << REGION_BITS, PROT_NONE,
                                  MAP_FIXED | MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0) == MAP_FAILED) clean = 0;
  os_unfair_lock_lock(&win_pool_lock);
  int pooled = clean && nwin_pool < WIN_POOL;
  if (pooled) win_pool[nwin_pool++] = m->window;
  os_unfair_lock_unlock(&win_pool_lock);
  if (!pooled) munmap((void *)m->window, WIN_SIZE + (1ull << REGION_BITS));
  for (unsigned k = 0; k < NREGIONS >> 10; k++) free(m->slot_tab[k]);
  pthread_mutex_destroy(&m->lock);
  free(m);
}

// neighbours alike in every respect but their range become one area again: a JIT flipping the
// protection of its code page by page would otherwise grow the list without end
static void vma_merge(mm_t *m, uint64_t start, uint64_t end) {
  for (vma_t *v = m->vmas; v && v->next;) {
    vma_t *n = v->next;
    if (n->start > end) break;
    if (v->end >= start && v->end == n->start && v->prot == n->prot && v->flags == n->flags && v->fd < 0 && n->fd < 0 &&
        !v->obj && !n->obj && !v->tramp && !n->tramp && v->locked == n->locked) {
      v->end = n->end;
      v->next = n->next;
      free(n);
      continue;
    }
    v = n;
  }
}

int64_t vm_mprotect(mm_t *m, uint64_t addr, uint64_t len, int prot) {
  if (addr & (PG - 1)) return -EINVAL;
  uint64_t end = PG_ROUND(addr + len);
  // every page of the range must be in some area: one walk of the sorted list
  uint64_t covered = addr;
  for (vma_t *v = m->vmas; v && covered < end; v = v->next) {
    if (v->end <= covered) continue;
    if (v->start > covered) return -ENOMEM;
    covered = v->end;
  }
  if (covered < end) return -ENOMEM;
  prot &= 7;
  // split at the edges: cut the range out and put the pieces back with their pages untouched
  vma_t *pieces = NULL;
  for (vma_t *v = m->vmas; v; v = v->next) {
    if (v->start >= end) break;
    if (v->end <= addr) continue;
    vma_t *n = malloc(sizeof *n);
    *n = *v;
    uint64_t s = v->start > addr ? v->start : addr, e = v->end < end ? v->end : end, rel = s - v->start;
    n->start = s; n->end = e; n->off = v->off + rel; n->filesz = v->filesz > rel ? v->filesz - rel : 0;
    n->obj_off = v->obj_off + rel;
    vma_hold(n);
    n->prot = prot;
    n->next = pieces; pieces = n;
  }
  vma_cut(m, addr, end);
  while (pieces) { vma_t *n = pieces; pieces = n->next; vma_insert(m, n); }
  vma_merge(m, addr, end);
  // the entries: no cache maintenance here (as on Linux, code writers clean caches themselves)
  for (uint64_t va = addr; va < end; va += PG) {
    uint64_t *e = pte_walk(m, m->root, va, 0);
    if (!e) { va = pte_skip(m, va) - PG; continue; }  // no table here: as far as one is missing
    if (!(*e & PTE_VALID)) continue;
    m->tlb_dirty = 1;
    if (!prot) { *e = (*e & (PTE_ADDR | PTE_COW)) | PTE_SWF; continue; }
    *e = (*e & PTE_ADDR) | pte_bits(prot, (*e & PTE_COW) != 0);
  }
  return 0;
}

// mlock's, munlock's: the areas of [addr, end) (page-aligned) marked locked or not, split at its edges as
// mprotect splits them; every page of it in some area, else ENOMEM (and nothing changed)
int64_t vm_mlock(mm_t *m, uint64_t addr, uint64_t end, int lock) {
  uint64_t covered = addr;
  for (vma_t *v = m->vmas; v && covered < end; v = v->next) {
    if (v->end <= covered) continue;
    if (v->start > covered) return -ENOMEM;
    covered = v->end;
  }
  if (covered < end) return -ENOMEM;
  vma_t *pieces = NULL;
  for (vma_t *v = m->vmas; v; v = v->next) {
    if (v->start >= end) break;
    if (v->end <= addr) continue;
    vma_t *n = malloc(sizeof *n);
    *n = *v;
    uint64_t s = v->start > addr ? v->start : addr, e = v->end < end ? v->end : end, rel = s - v->start;
    n->start = s; n->end = e; n->off = v->off + rel; n->filesz = v->filesz > rel ? v->filesz - rel : 0;
    n->obj_off = v->obj_off + rel;
    vma_hold(n);
    n->locked = lock;
    n->next = pieces; pieces = n;
  }
  vma_cut(m, addr, end);
  while (pieces) { vma_t *n = pieces; pieces = n->next; vma_insert(m, n); }
  vma_merge(m, addr, end);
  return 0;
}
void vm_mlock_all(mm_t *m, int lock) {
  for (vma_t *v = m->vmas; v; v = v->next) v->locked = lock;
  if (m->vmas) vma_merge(m, 0, VA_SIZE);
}

// a guest range the page tables can name: pte_walk reads only the low 48 bits, so anything above would
// alias a low address
int va_range_ok(uint64_t va, uint64_t len) { return va < VA_SIZE && len <= VA_SIZE - va && PG_ROUND(va + len) <= VA_SIZE; }

int64_t vm_brk(mm_t *m, uint64_t want) { return vm_brk_prot(m, want, PROT_READ | PROT_WRITE); }
// prot: the new pages' (personality's READ_IMPLIES_EXEC: executable too, as Linux's data default)
int64_t vm_brk_prot(mm_t *m, uint64_t want, int prot) {
  if (want < m->brk_base || want > VA_SIZE) return m->brk_cur;
  uint64_t old_end = PG_ROUND(m->brk_cur), new_end = PG_ROUND(want);
  if (new_end > old_end) {
    for (vma_t *v = m->vmas; v; v = v->next) if (v->start < new_end && v->end > old_end) return m->brk_cur;
    vma_add(m, old_end, new_end, prot, MAP_PRIVATE, -1, 0, 0);
  } else if (new_end < old_end) {
    vma_cut(m, new_end, old_end);
    unmap_range(m, new_end, old_end);
  }
  m->brk_cur = want;
  return want;
}

// MADV_DONTNEED: private anonymous pages read as zero afterwards
int64_t vm_madvise(mm_t *m, uint64_t addr, uint64_t len, int advice) {
  if (advice != 4 || (addr & (PG - 1))) return 0;
  uint64_t end = PG_ROUND(addr + len);
  for (uint64_t va = addr; va < end; va += PG) {
    uint64_t nx = pte_skip(m, va);  // (a reservation of terabytes is nearly all without tables)
    if (nx != va) { va = nx - PG; continue; }
    vma_t *v = vma_find(m, va);
    if (!v || v->fd >= 0 || (v->flags & MAP_SHARED)) continue;
    uint64_t *e = pte_walk(m, m->root, va, 0);
    if (!e || !has_frame(*e)) continue;
    if (*refs(chunk_of(m, CH_TRUNC(va), NULL)) > 1) cow_break(m, CH_TRUNC(va));
    memset(pa_host(*e & PTE_ADDR), 0, PG);
  }
  return 0;
}

void regs_get(hv_vcpu_t c, regs_t *r) {
  for (int k = 0; k < 31; k++) hv_vcpu_get_reg(c, HV_REG_X0 + k, &r->x[k]);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_SP_EL0, &r->sp);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_ELR_EL1, &r->pc);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_SPSR_EL1, &r->pstate);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_TPIDR_EL0, &r->tpidr);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_TPIDRRO_EL0, &r->tpidrro);
  hv_vcpu_get_reg(c, HV_REG_FPCR, &r->fpcr);
  hv_vcpu_get_reg(c, HV_REG_FPSR, &r->fpsr);
  for (int k = 0; k < 32; k++) { hv_simd_fp_uchar16_t v; hv_vcpu_get_simd_fp_reg(c, HV_SIMD_FP_REG_Q0 + k, &v); memcpy(r->q[k], &v, 16); }
}

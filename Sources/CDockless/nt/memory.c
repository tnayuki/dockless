// NT reservations are 64 KiB aligned. Keep one record per allocation even
// when vm_mprotect splits or coalesces the underlying 4 KiB page ranges.
#include "nt.h"

static int access_bits(uint32_t p) {
  int rw = (p & 0xcc) ? PROT_WRITE : 0;
  return (p & 0xfe) ? PROT_READ | rw | ((p & 0xf0) ? PROT_EXEC : 0) : 0;
}

// pages given PAGE_GUARD (sorted): kept only to be told of, the CLR checking its stack's guard page is there
// (one missing, it takes a stack overflow to have happened). Touching one raises nothing: it is mapped as
// its protection without the guard
#define guards (self->nt->guards)
#define nguards (self->nt->nguards)
#define guards_room (self->nt->guards_room)

static size_t guard_at(uint64_t page) {  // (the first index at or after the page)
  size_t lo = 0, hi = nguards;
  while (lo < hi) {
    size_t mid = (lo + hi) / 2;
    if (guards[mid] < page) lo = mid + 1; else hi = mid;
  }
  return lo;
}

static void guard_set(uint64_t addr, uint64_t len, int on) {
  size_t from = guard_at(addr), to = guard_at(addr + len);
  memmove(guards + from, guards + to, (nguards - to) * sizeof *guards);
  nguards -= to - from;
  if (!on) return;
  size_t n = (size_t)(len / PG);
  if (nguards + n > guards_room) {
    size_t room = (nguards + n) * 2;
    uint64_t *g = realloc(guards, room * sizeof *g);
    if (!g) return;
    guards = g, guards_room = room;
  }
  memmove(guards + from + n, guards + from, (nguards - from) * sizeof *guards);
  for (size_t i = 0; i < n; i++) guards[from + i] = addr + PG * i;
  nguards += n;
}

static uint32_t page_prot(uint64_t addr, uint64_t *end) {
  vma_t *v = vma_find(self->mm, addr);
  if (!v) return 0;
  if (end && *end > v->end) *end = v->end;
  if (!v->prot) return 0;
  uint32_t prot = (v->prot & PROT_WRITE ? 4 : 2) << (v->prot & PROT_EXEC ? 4 : 0);
  size_t i = guard_at(PG_TRUNC(addr));
  if (i < nguards && guards[i] == PG_TRUNC(addr)) {
    if (end) *end = PG_TRUNC(addr) + PG;
    return prot | 0x100;
  }
  if (end && i < nguards && guards[i] < *end) *end = guards[i];
  return prot;
}

nt_region *nt_find(uint64_t addr) {
  for (nt_region *r = self->nt->regions; r && addr >= r->base; r = r->next)
    if (addr - r->base < r->size) return r;
  return NULL;
}

// (memory: what a section's view shares with its others, from off; NULL for pages of the region's own)
static uint64_t reserve(uint64_t addr, uint64_t size, uint32_t prot, uint32_t type, int commit, uint64_t align, sobj_t *memory, uint64_t off) {
  if (!size || size > X86_LIMIT || (addr && (addr < 65536 || (addr & (PG - 1))))) return 0;
  size = PG_ROUND(size);
  uint64_t base = addr ? addr : (0x1000000ull + align - 1) & -align;
  nt_region **p = &self->nt->regions;
  for (; *p; p = &(*p)->next) {
    nt_region *r = *p;
    if (base <= r->base && size <= r->base - base) break;
    if (base < r->base + r->size) {
      if (addr) return 0;
      base = (r->base + r->size + align - 1) & -align;
    }
  }
  if (!mm_range_ok(self->mm, base, size)) return 0;
  nt_region *r = malloc(sizeof *r);
  if (!r) return 0;
  *r = (nt_region){base, size, type, prot, *p};
  *p = r;
  pthread_mutex_lock(&self->mm->lock);
  if (memory) {
    sobj_get(memory);  // (the area's)
    vma_add_obj(self->mm, base, base + size, access_bits(prot), memory, off, (base | size | off) & (CH - 1) ? 1 : 0);
  } else vma_add(self->mm, base, base + size, commit ? access_bits(prot) : 0, MAP_PRIVATE, -1, 0, 0);
  pthread_mutex_unlock(&self->mm->lock);
  if (commit && (prot & 0x100)) guard_set(base, size, 1);
  return base;
}

uint64_t nt_alloc(uint64_t addr, uint64_t size, uint32_t prot, uint32_t type) {
  return reserve(addr, size, prot, type, 1, 65536, NULL, 0);
}
uint64_t nt_alloc_shared(uint64_t addr, uint64_t size, uint32_t prot, sobj_t *memory, uint64_t off) {
  return reserve(addr, size, prot, NT_MAPPED, 1, 65536, memory, off);
}

int nt_protect(uint64_t addr, uint64_t len, uint32_t prot) {
  nt_region *r = nt_find(addr);
  if (!r || len > r->size - (addr - r->base)) return -1;
  pthread_mutex_lock(&self->mm->lock);
  int err = (int)vm_mprotect(self->mm, addr, len, access_bits(prot));
  pthread_mutex_unlock(&self->mm->lock);
  if (!err) guard_set(PG_TRUNC(addr), PG_ROUND(addr + len) - PG_TRUNC(addr), (prot & 0x100) && access_bits(prot));
  return err;
}

// a writable file view's pages in [from, from + len) that differ from the file, written to it (none past its
// end: the section made it as long as it is to be)
void nt_write_back(nt_region *r, uint64_t from, uint64_t len) {
  struct stat st;
  if (!r->file || fstat(r->file - 1, &st)) return;
  uint64_t end = from + len > r->size ? r->size : from + len;
  uint8_t mem[4096], disk[4096];
  for (uint64_t at = PG_TRUNC(from); at < end; at += sizeof mem) {
    uint64_t off = r->foff + at;
    if (off >= (uint64_t)st.st_size) break;
    size_t n = sizeof mem;
    if (n > end - at) n = (size_t)(end - at);
    if (n > (uint64_t)st.st_size - off) n = (size_t)((uint64_t)st.st_size - off);
    if (user_read(self->mm, r->base + at, mem, n)) continue;  // (a page made inaccessible: nothing to take)
    ssize_t got = pread(r->file - 1, disk, n, (off_t)off);
    if (got == (ssize_t)n && !memcmp(mem, disk, n)) continue;
    if (pwrite(r->file - 1, mem, n, (off_t)off) < 0) NT_LOG("  write back %#llx: %s\n", r->base + at, strerror(errno));
  }
}

int nt_release(uint64_t addr) {
  nt_region **p = &self->nt->regions;
  while (*p && (*p)->base != addr) p = &(*p)->next;
  if (!*p || addr == NT_KUSER) return -1;
  nt_region *r = *p;
  *p = r->next;
  if (r->file) { nt_write_back(r, 0, r->size); close(r->file - 1); }
  guard_set(addr, r->size, 0);
  pthread_mutex_lock(&self->mm->lock);
  unmap_range(self->mm, addr, addr + r->size);
  vma_cut(self->mm, addr, addr + r->size);
  pthread_mutex_unlock(&self->mm->lock);
  free(r);
  return 0;
}

// a part of one reservation released (the heap trims its reservations to an alignment so): the region
// cut at the range, a piece on either side kept
int nt_release_part(uint64_t addr, uint64_t len) {
  nt_region *r = nt_find(addr);
  if (!r || r->type != NT_PRIVATE || len > r->size - (addr - r->base)) return -1;
  if (addr == r->base && len == r->size) return nt_release(addr);
  uint64_t end = addr + len, rend = r->base + r->size;
  if (addr > r->base && end < rend) {
    nt_region *tail = malloc(sizeof *tail);
    if (!tail) return -1;
    *tail = (nt_region){end, rend - end, r->type, r->prot, r->next};
    r->next = tail;
    r->size = addr - r->base;
  } else if (addr == r->base) {
    r->base = end;
    r->size = rend - end;
  } else r->size = addr - r->base;
  guard_set(addr, len, 0);
  pthread_mutex_lock(&self->mm->lock);
  unmap_range(self->mm, addr, end);
  vma_cut(self->mm, addr, end);
  pthread_mutex_unlock(&self->mm->lock);
  return 0;
}

static uint32_t query(uint64_t *a) {
  uint64_t base = PG_TRUNC(a[1]), b = a[3], end = X86_LIMIT;
  if (base >= end) return NT_INVALID;
  nt_region *r = nt_find(base);
  uint32_t prot = 0;
  if (r) {
    end = r->base + r->size;
    prot = page_prot(base, &end);
  } else {
    for (nt_region *v = self->nt->regions; v; v = v->next)
      if (v->base > base) { end = v->base; break; }
  }
  uint64_t q[6] = {0};
  size_t len = sizeof q;
  switch ((uint32_t)a[2]) {
    case 0: case 8: case 10:
      q[0] = base;
      q[3] = end - base;
      q[4] = 0x10000;
      if (r) {
        q[1] = r->base;
        q[2] = r->prot;
        q[4] = prot ? 0x1000 | ((uint64_t)prot << 32) : 0x2000;
        q[5] = r->type;
      }
      break;
    case 3:
      if (!r) return NT_INVALID;
      q[0] = r->base;
      q[1] = r->prot | ((r->type == NT_IMAGE ? 4ull : r->type == NT_MAPPED ? 2ull : 1ull) << 32);
      q[2] = r->size;
      for (uint64_t p = r->base; p < r->base + r->size; p = end) {
        end = r->base + r->size;
        if (page_prot(p, &end)) q[3] += end - p;
      }
      break;
    case 6:
      if (!r || r->type != NT_IMAGE) return NT_INVALID;
      q[0] = r->base;
      q[1] = r->size;
      len = 24;
      break;
    case 14:  // MemoryImageExtensionInformation: the type asked for (in the buffer), none there
      q[0] = nt_u32(b);
      len = 24;
      break;
    default: return NT_BAD_CLASS;
  }
  nt_put64(a[5], len);
  if (a[4] < len) return NT_LENGTH;
  return user_write(self->mm, b, q, len) ? NT_FAULT : 0;
}

uint32_t nt_memory(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtQueryVirtualMemory")) return query(a);
  if (!strcmp(name, "NtFlushVirtualMemory")) {  // (process, *base, *size, iosb): a file view's changes to its file
    uint64_t base = nt_u64(a[1]), size = nt_u64(a[2]);
    nt_region *r = nt_find(base);
    if (!r) return NT_INVALID;
    if (!size) size = r->size - (base - r->base);
    nt_write_back(r, base - r->base, size);
    if (a[3]) nt_iosb(a[3], 0, 0);
    return 0;
  }
  if (!strcmp(name, "NtUnmapViewOfSection") || !strcmp(name, "NtUnmapViewOfSectionEx")) {
    vtask_t *me = self, *there = a[0] == NT_PROCESS ? NULL : nt_remote_task(a[0]);  // (another process's view)
    uint32_t none = there ? 0 : nt_remote_none(a[0]);
    if (none) return none;
    if (there) self = there;
    nt_region *r = nt_find(a[1]);
    int bad = !r || r->type == NT_PRIVATE || nt_release(r->base);
    self = me;
    return bad ? NT_INVALID : 0;
  }
  int ex = !strcmp(name, "NtAllocateVirtualMemoryEx");
  uint64_t pb = a[1], pn = a[ex ? 2 : 3], base = nt_u64(pb), size = nt_u64(pn);
  if (!strcmp(name, "NtProtectVirtualMemory") || !strcmp(name, "NtFreeVirtualMemory")) {
    pn = a[2];
    size = nt_u64(pn);
    if (!mm_range_ok(self->mm, base, size)) return NT_INVALID;
    size = PG_ROUND(base + size) - PG_TRUNC(base);
    base = PG_TRUNC(base);
    if (!strcmp(name, "NtFreeVirtualMemory")) {
      if (a[3] & 0x8000) {
        if (!nt_u64(pn)) return nt_release(base) ? 0xc000009f : 0;
        return nt_release_part(base, size) ? 0xc000009f : 0;
      }
      if (nt_protect(base, size, 0)) return NT_INVALID;
      pthread_mutex_lock(&self->mm->lock);
      vm_madvise(self->mm, base, size, 4);
      pthread_mutex_unlock(&self->mm->lock);
    } else {
      uint32_t old = page_prot(base, NULL);
      if (nt_protect(base, size, (uint32_t)a[3])) return NT_INVALID;
      nt_put32(a[4], old);
    }
  } else if (ex || !strcmp(name, "NtAllocateVirtualMemory")) {
    uint32_t flags = (uint32_t)a[ex ? 3 : 4], prot = (uint32_t)a[ex ? 4 : 5];
    if (!size || !mm_range_ok(self->mm, base, size)) return NT_INVALID;
    uint64_t end = PG_ROUND(base + size);
    if (base && !(flags & 0x2000)) {
      base = PG_TRUNC(base);
      size = end - base;
      if (nt_protect(base, size, prot)) {
        NT_LOG("  commit %#llx + %#llx: %s\n", base, size, nt_find(base) ? "refused" : "not reserved");
        return 0xc0000018;
      }
    } else {
      base &= ~65535ull;
      size = end - base;
      uint64_t align = 65536;
      if (ex && a[6] <= 16) for (unsigned i = 0; i < a[6]; i++) {
        uint64_t p = a[5] + 16 * i;
        if ((nt_u32(p) & 255) != 1) continue;
        uint64_t n = nt_u64(nt_u64(p + 8) + 16);
        if (n > align && n < X86_LIMIT && !(n & (n - 1))) align = n;
      }
      base = reserve(base, size, prot, NT_PRIVATE, flags & 0x1000, align, NULL, 0);
      if (!base) return 0xc0000018;
    }
    NT_LOG("  allocation %#llx + %#llx flags %#x prot %#x\n", base, size, flags, prot);
  } else return NT_UNIMPLEMENTED;
  nt_put64(pb, base);
  nt_put64(pn, size);
  return 0;
}

// (nt_lock held) the private memory a process has committed
uint64_t nt_committed(struct nt_task *nt) {
  vtask_t *me = self, *t = NULL;
  uint64_t n = 0;
  for (int k = 0; k < nt->nthreads && !t; k++)
    if (!nt->threads[k]->done) t = nt->threads[k]->t;
  if (!t) return 0;
  self = t;  // (its address space's)
  for (nt_region *r = nt->regions; r; r = r->next) {
    if (r->type != NT_PRIVATE) continue;
    for (uint64_t p = r->base, end; p < r->base + r->size; p = end) {
      end = r->base + r->size;
      if (page_prot(p, &end)) n += end - p;
    }
  }
  self = me;
  return n;
}

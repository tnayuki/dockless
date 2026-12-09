// Guest physical memory (16 KB chunks of one host region, reference counted), stage-1 page tables,
// shared objects (MAP_SHARED files, shared anonymous memory, SysV segments) and the host window each
// address space is mirrored at.
#include "vm.h"

__thread struct mm *dkl_mm;  // the address space this thread's system calls work on

// Every errno a guest sees here is Linux's number: the few that differ from Darwin's are spelled out
// (EAGAIN 11, ELOOP 40, ENOSYS 38); the rest (EINVAL, EFAULT, ENOMEM, ...) coincide.

uint8_t *ram;
static uint64_t ram_next = CH;  // chunk 0 stays unused
static uint64_t *free_chunks;
static size_t nfree, cap_free;
uint32_t *chunk_refs;    // address spaces mapping each chunk
static pthread_mutex_t ram_lock = PTHREAD_MUTEX_INITIALIZER;

uint64_t chunk_alloc(void) {
  pthread_mutex_lock(&ram_lock);
  uint64_t pa;
  if (nfree) pa = free_chunks[--nfree];
  else {
    if (ram_next + CH > RAM_SIZE) DIE("guest memory exhausted");
    pa = RAM_IPA + ram_next;
    ram_next += CH;
  }
  pthread_mutex_unlock(&ram_lock);
  memset(pa_host(pa), 0, CH);
  *refs(pa) = 1;
  return pa;
}
void chunk_put(uint64_t pa) {
  if (is_lay(pa)) return;  // (a layer's: counted by no one, never freed)
  if (__atomic_sub_fetch(refs(pa), 1, __ATOMIC_SEQ_CST)) return;
  madvise(pa_host(pa), CH, MADV_FREE_REUSABLE);
  pthread_mutex_lock(&ram_lock);
  if (nfree == cap_free) { cap_free = cap_free ? cap_free * 2 : 4096; free_chunks = realloc(free_chunks, cap_free * 8); }
  free_chunks[nfree++] = pa;
  pthread_mutex_unlock(&ram_lock);
}

// Layers in guest memory (vm.h): each data file mapped once, whole, read-only, at the next free place
// of the region, and given to the VM there. A private mapping, not a shared one: Hypervisor.framework
// refuses a read-only shared mapping of a file, and with no write allowed the pages stay the page
// cache's all the same.
uint8_t *lay;
uint32_t lay_refs = 1u << 30;
uint64_t st_lay, st_fread;
static struct { uint64_t dev, ino, ipa, len; } lays[256];
static int nlays;
static uint64_t lay_next;
static pthread_mutex_t lay_lock = PTHREAD_MUTEX_INITIALIZER;
// the guest physical address of the data file fd at its offset 0, mapped if it was not, and in *len
// how much of it is mapped (its size, to a whole chunk: past its end, zeros); 0 when it cannot be (no
// room left, too many)
uint64_t lay_ipa(int fd, uint64_t *len_out) {
  struct stat st;
  if (fstat(fd, &st)) return 0;
  pthread_mutex_lock(&lay_lock);
  uint64_t r = 0;
  for (int k = 0; k < nlays && !r; k++) if (lays[k].dev == (uint64_t)st.st_dev && lays[k].ino == st.st_ino) { r = lays[k].ipa; *len_out = lays[k].len; }
  if (r || nlays == (int)(sizeof lays / sizeof *lays)) goto out;
  uint64_t len = ((uint64_t)st.st_size + CH - 1) & ~(CH - 1);
  if (!len || len > LAY_SIZE - lay_next) goto out;
  if (!lay) {
    void *w = mmap(NULL, LAY_SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (w == MAP_FAILED) goto out;
    lay = w;
  }
  void *p = mmap(lay + lay_next, len, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
  if (p == MAP_FAILED) goto out;
  if (hv_vm_map(p, LAY_IPA + lay_next, len, HV_MEMORY_READ | HV_MEMORY_EXEC)) {
    mmap(p, len, PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_FIXED | MAP_NORESERVE, -1, 0);
    goto out;
  }
  r = LAY_IPA + lay_next;
  lays[nlays].dev = (uint64_t)st.st_dev; lays[nlays].ino = st.st_ino; lays[nlays].ipa = r; lays[nlays].len = len; nlays++;
  *len_out = len;
  lay_next += len;
out:
  pthread_mutex_unlock(&lay_lock);
  return r;
}

// split in four, handed out from a per-table-allocator pool
static sobj_t *sobjs;
static pthread_mutex_t sobj_lock = PTHREAD_MUTEX_INITIALIZER;
int nfile_sobjs;  // objects of files: while there are none, reads and writes skip the coherence step

sobj_t *sobj_file(int fd) {
  struct stat st;
  if (sys_fd_fstat(fd, &st)) return NULL;
  pthread_mutex_lock(&sobj_lock);
  sobj_t *o;
  for (o = sobjs; o; o = o->next) if (o->ino && o->dev == (uint64_t)st.st_dev && o->ino == st.st_ino) break;
  if (o) {
    o->refs++;
    // writeback needs a writable fd: a read-only one that made the object gives way to one that can
    int acc = sys_fd_getfl(fd) & O_ACCMODE, have = o->fd >= 0 ? sys_fd_getfl(o->fd) & O_ACCMODE : -1;
    if (acc != O_RDONLY && have == O_RDONLY && o->fd_old < 0) { int d = sys_fd_dup(fd); if (d >= 0) { o->fd_old = o->fd; __atomic_store_n(&o->fd, d, __ATOMIC_RELEASE); } }
  } else { o = calloc(1, sizeof *o); o->refs = 1; o->dev = st.st_dev; o->ino = st.st_ino; o->fd = sys_fd_dup(fd); o->fd_old = -1; o->next = sobjs; sobjs = o; __atomic_add_fetch(&nfile_sobjs, 1, __ATOMIC_RELAXED); }
  pthread_mutex_unlock(&sobj_lock);
  return o;
}
sobj_t *sobj_anon(void) {
  sobj_t *o = calloc(1, sizeof *o);
  o->refs = 1; o->fd = -1; o->fd_old = -1;
  pthread_mutex_lock(&sobj_lock); o->next = sobjs; sobjs = o; pthread_mutex_unlock(&sobj_lock);
  return o;
}
void sobj_get(sobj_t *o) { if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_SEQ_CST); }
void sobj_put(sobj_t *o) {
  if (!o) return;
  pthread_mutex_lock(&sobj_lock);
  if (--o->refs) { pthread_mutex_unlock(&sobj_lock); return; }
  for (sobj_t **pp = &sobjs; *pp; pp = &(*pp)->next) if (*pp == o) { *pp = o->next; break; }
  if (o->ino) __atomic_sub_fetch(&nfile_sobjs, 1, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&sobj_lock);
  for (size_t k = 0; k < o->nchunks; k++) if (o->chunks[k]) chunk_put(o->chunks[k]);
  if (o->fd >= 0) sys_fd_close(o->fd);
  if (o->fd_old >= 0) sys_fd_close(o->fd_old);
  free(o->chunks);
  free(o);
}
// the object's chunk at index i (its own reference stays with the object)
uint64_t sobj_chunk(sobj_t *o, size_t i) {
  pthread_mutex_lock(&sobj_lock);
  if (i >= o->nchunks) {
    size_t n = i + 16;
    o->chunks = realloc(o->chunks, n * 8);
    memset(o->chunks + o->nchunks, 0, (n - o->nchunks) * 8);
    o->nchunks = n;
  }
  if (!o->chunks[i]) {
    uint64_t pa = chunk_alloc();
    if (o->fd >= 0 && sys_fd_pread(o->fd, pa_host(pa), CH, (off_t)(i * CH)) < 0) {}
    o->chunks[i] = pa;
  }
  uint64_t pa = o->chunks[i];
  pthread_mutex_unlock(&sobj_lock);
  return pa;
}
// A file mapped MAP_SHARED lives in its object's chunks, which reach the file on msync and munmap.
// For read and write to agree with the mappings meanwhile, as one page cache makes them on Linux, the
// object's present chunks are what a read of those bytes returns, and a write lands in them as well
// as in the file. fileoff..+len of the file against guest memory at va; to_guest for a read.
void sobj_io(int hfd, uint64_t fileoff, uint64_t va, uint64_t len, int to_guest) {
  struct stat st;
  if (!len || sys_fd_fstat(hfd, &st)) return;
  // a write's bytes, copied out before any chunk changes: the source may be this very mapping
  uint8_t *src = NULL;
  pthread_mutex_lock(&sobj_lock);
  sobj_t *f;
  for (f = sobjs; f; f = f->next) if (f->ino && f->dev == (uint64_t)st.st_dev && f->ino == st.st_ino) break;
  if (!f) { pthread_mutex_unlock(&sobj_lock); return; }
  if (!to_guest && !(src = malloc(len))) { pthread_mutex_unlock(&sobj_lock); return; }
  if (src) memcpy(src, (void *)vm_gx(va), len);
  sobj_t *o = f;
  for (uint64_t done = 0; o && done < len;) {
    uint64_t off = fileoff + done, i = off / CH, in = off % CH, n = CH - in < len - done ? CH - in : len - done;
    if (i < o->nchunks && o->chunks[i]) {
      uint8_t *c = (uint8_t *)pa_host(o->chunks[i]) + in;
      if (to_guest) memcpy((uint8_t *)vm_gx(va + done), c, n); else memcpy(c, src + done, n);
    }
    done += n;
  }
  pthread_mutex_unlock(&sobj_lock);
  free(src);
}
// for calls that move file bytes in the host kernel (copy_file_range, sendfile): the bytes about to
// be read, written from the object's chunks to the file first; the bytes written, read back into
// them after. Only those ranges, so nothing else of the file is touched.
void sobj_sync(int hfd, uint64_t off, uint64_t len, int reload) {
  struct stat st;
  if (hfd < 0 || !len || sys_fd_fstat(hfd, &st) || !S_ISREG(st.st_mode)) return;
  pthread_mutex_lock(&sobj_lock);
  for (sobj_t *o = sobjs; o; o = o->next) {
    if (!o->ino || o->dev != (uint64_t)st.st_dev || o->ino != st.st_ino) continue;
    uint64_t end = off + len, lim = (uint64_t)o->nchunks * CH;  // nothing past the object's chunks to do
    if (end > lim) end = lim;
    for (uint64_t at = off; at < end;) {
      uint64_t i = at / CH, in = at % CH, n = CH - in < end - at ? CH - in : end - at;
      if (o->chunks[i]) {
        uint8_t *c = (uint8_t *)pa_host(o->chunks[i]) + in;
        if (reload) { ssize_t got = sys_fd_pread(o->fd, c, n, (off_t)at); if (got >= 0 && (uint64_t)got < n) memset(c + got, 0, n - got); }
        else if (at < (uint64_t)st.st_size && pwrite(o->fd, c, at + n > (uint64_t)st.st_size ? st.st_size - at : n, (off_t)at) < 0) {}
      }
      at += n;
    }
  }
  pthread_mutex_unlock(&sobj_lock);
}

// ftruncate to size: what the objects hold past it reads as zero (as a file extended again does)
void sobj_truncate_st(const struct stat *stp, uint64_t size) {
  struct stat st = *stp;
  pthread_mutex_lock(&sobj_lock);
  for (sobj_t *o = sobjs; o; o = o->next) {
    if (!o->ino || o->dev != (uint64_t)st.st_dev || o->ino != st.st_ino) continue;
    for (size_t i = size / CH; i < o->nchunks; i++) {
      if (!o->chunks[i]) continue;
      uint64_t from = i == size / CH ? size % CH : 0;
      memset((uint8_t *)pa_host(o->chunks[i]) + from, 0, CH - from);
    }
  }
  pthread_mutex_unlock(&sobj_lock);
}

void sobj_truncate(int hfd, uint64_t size) { struct stat st; if (!sys_fd_fstat(hfd, &st)) sobj_truncate_st(&st, size); }

// what an area holds besides its range: the fd (private file mappings) and the object
void vma_hold(vma_t *v) { if (v->fd >= 0) v->fd = sys_fd_dup(v->fd); sobj_get(v->obj); }
void vma_release(vma_t *v) { if (v->fd >= 0) sys_fd_close(v->fd); sobj_put(v->obj); }

// The window holds the regions in use, not the whole 48-bit space: a region gets a slot when the host
// first needs it, next to its neighbours' slots where it can so buffers across a 1 GB edge stay
// contiguous on the host side too.
uint64_t win_va(mm_t *m, uint64_t va, int alloc) {
  uint32_t r = (uint32_t)(va >> REGION_BITS);
  if (r >= NREGIONS) return 0;
  uint16_t *t = __atomic_load_n(&m->slot_tab[r >> 10], __ATOMIC_ACQUIRE);
  uint16_t slot = t ? __atomic_load_n(&t[r & 1023], __ATOMIC_RELAXED) : 0;
  if (slot) return m->window + ((uint64_t)(slot - 1) << REGION_BITS) + (va & ((1ull << REGION_BITS) - 1));
  if (!alloc) return 0;
  os_unfair_lock_lock(&m->slot_lock);
  if (!m->slot_tab[r >> 10]) m->slot_tab[r >> 10] = calloc(1024, sizeof(uint16_t));
  t = m->slot_tab[r >> 10];
  if (!t[r & 1023]) {
    int pick = -1;
    uint64_t lo = win_va(m, (uint64_t)(r - 1) << REGION_BITS, 0), hi = r + 1 < NREGIONS ? win_va(m, (uint64_t)(r + 1) << REGION_BITS, 0) : 0;
    if (r && lo) { int s0 = (int)((lo - m->window) >> REGION_BITS) + 1; if (s0 < WIN_SLOTS && !m->slot_region[s0]) pick = s0; }
    if (pick < 0 && hi) { int s0 = (int)((hi - m->window) >> REGION_BITS) - 1; if (s0 >= 0 && !m->slot_region[s0]) pick = s0; }
    for (int k = 0; pick < 0 && k < WIN_SLOTS; k++) {  // a free slot with free neighbours, else any
      int s0 = (m->slot_hint + k) % WIN_SLOTS;
      if (!m->slot_region[s0] && (s0 == 0 || !m->slot_region[s0 - 1]) && (s0 + 1 == WIN_SLOTS || !m->slot_region[s0 + 1])) pick = s0;
    }
    for (int k = 0; pick < 0 && k < WIN_SLOTS; k++) if (!m->slot_region[k]) pick = k;
    if (pick < 0) { os_unfair_lock_unlock(&m->slot_lock); DIE("address space uses more than %d GB", WIN_SLOTS); }
    m->slot_region[pick] = r + 1;
    t[r & 1023] = (uint16_t)(pick + 1);
    m->slot_hint = (pick + 3) % WIN_SLOTS;
  }
  os_unfair_lock_unlock(&m->slot_lock);
  return win_va(m, va, 0);
}
// the guest address behind a host address in the window, or ~0
uint64_t win_guest(mm_t *m, uint64_t h) {
  if (h < m->window || h >= m->window + WIN_SIZE) return ~0ull;
  uint32_t slot = (uint32_t)((h - m->window) >> REGION_BITS);
  if (!m->slot_region[slot]) return ~0ull;
  return ((uint64_t)(m->slot_region[slot] - 1) << REGION_BITS) | ((h - m->window) & ((1ull << REGION_BITS) - 1));
}

// sys/'s view of a guest pointer. A region that has no slot yet gets one only if something is mapped
// at the address: a pointer to nowhere gets the empty region past the window instead (the host kernel
// answers EFAULT), so bad pointers cannot use up the slots.
uint64_t vm_gx(uint64_t a) {
  mm_t *m = dkl_mm;
  if (!m) return a;
  uint64_t h = win_va(m, a, 0);
  if (h) return h;
  pthread_mutex_lock(&m->lock);
  int mapped = a < VA_SIZE && vma_find(m, a) != NULL;
  pthread_mutex_unlock(&m->lock);
  return mapped ? WA(m, a) : m->window + WIN_SIZE + (a & ((1ull << REGION_BITS) - 1));
}

uint64_t table_alloc(mm_t *m) {
  if (!m->table_next || (m->table_next & (CH - 1)) == 0) {
    uint64_t pa = chunk_alloc();
    if (m->ntables == m->cap_tables) { m->cap_tables = m->cap_tables ? m->cap_tables * 2 : 16; m->tables = realloc(m->tables, m->cap_tables * 8); }
    m->tables[m->ntables++] = pa;
    m->table_next = pa;
  }
  uint64_t t = m->table_next;
  m->table_next += PG;
  return t;
}

uint64_t *pte_walk(mm_t *m, uint64_t root, uint64_t va, int alloc) {
  uint64_t table = root;
  for (int level = 0; level < 3; level++) {
    uint64_t *t = pa_host(table);
    unsigned idx = (va >> (39 - 9 * level)) & 511;
    if (!(t[idx] & PTE_VALID)) {
      if (!alloc) return NULL;
      t[idx] = table_alloc(m) | PTE_TABLE;
    }
    table = t[idx] & PTE_ADDR;
  }
  return (uint64_t *)pa_host(table) + ((va >> 12) & 511);
}

// va, if a last-level table covers it; else where the next could (the end of the missing table's span)
uint64_t pte_skip(mm_t *m, uint64_t va) {
  uint64_t table = m->root;
  for (int level = 0; level < 3; level++) {
    unsigned shift = 39 - 9 * level, idx = (va >> shift) & 511;
    uint64_t *t = pa_host(table);
    if (!(t[idx] & PTE_VALID)) return ((va >> shift) + 1) << shift;
    table = t[idx] & PTE_ADDR;
  }
  return va;
}

uint64_t pte_bits(int prot, int cow) {
  uint64_t b = PTE_PAGE | PTE_AF | PTE_SH | PTE_NG | PTE_AP_EL0 | PTE_PXN;  // attr index 0: normal memory
  if (!(prot & PROT_WRITE) || cow) b |= PTE_AP_RO;
  if (cow) b |= PTE_COW;
  if (!(prot & PROT_EXEC)) b |= PTE_UXN;
  return b;
}

void win_protect(mm_t *m, uint64_t va16, int ro) {
  mach_vm_protect(mach_task_self(), WA(m, va16), CH, FALSE, ro ? VM_PROT_READ : VM_PROT_READ | VM_PROT_WRITE);
}
void win_map(mm_t *m, uint64_t va16, uint64_t pa16, int ro) {
  mach_vm_address_t t = WA(m, va16);
  vm_prot_t cp, mp;
  kern_return_t kr = mach_vm_remap(mach_task_self(), &t, CH, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, mach_task_self(),
                                   (mach_vm_address_t)pa_host(pa16), FALSE, &cp, &mp, VM_INHERIT_NONE);
  if (kr) DIE("window remap: %d", kr);
  if (ro) win_protect(m, va16, 1);
}
void win_unmap(mm_t *m, uint64_t va16) {
  if (m->dying) return;
  uint64_t h = win_va(m, va16, 0);
  if (h) mmap((void *)h, CH, PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
}

int next_asid = 1;

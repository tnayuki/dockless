// Guest physical memory (16 KB chunks of one host region), stage-1 page tables and
// shared objects (MAP_SHARED files, shared anonymous memory, SysV segments and GPU blobs).
#include "vm.h"
#include <dockless_testing.h>

__thread struct mm *dkl_mm;  // the address space this thread's system calls work on

// Every errno a guest sees here is Linux's number: the few that differ from Darwin's are spelled out
// (EAGAIN 11, ELOOP 40, ENOSYS 38); the rest (EINVAL, EFAULT, ENOMEM, ...) coincide.

uint8_t *ram = 0;
static uint64_t ram_next = CH;  // chunk 0 stays unused
static uint64_t *free_chunks;
static size_t nfree, cap_free;
uint64_t *chunk_refs = 0;  // backing owners and I/O pins (vm.h)
static pthread_mutex_t ram_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t ram_end = RAM_SIZE;  // (tests lower it: dkl_test_ram_limit)

uint64_t ram_used(void) {
  pthread_mutex_lock(&ram_lock);
  uint64_t used = ram_next / CH - 1 - nfree;
  pthread_mutex_unlock(&ram_lock);
  return used * CH;
}
uint64_t dkl_test_chunks_in_use(void) { return ram_used() / CH; }
void dkl_test_ram_limit(uint64_t chunks) {
  pthread_mutex_lock(&ram_lock);
  ram_end = chunks > (RAM_SIZE - ram_next) / CH ? RAM_SIZE : ram_next + chunks * CH;
  pthread_mutex_unlock(&ram_lock);
}
void dkl_test_tlb_quarantine(int on) { tlb_quarantine = on; }
uint64_t chunk_alloc(void) {
  uint64_t pa = chunk_try_alloc();
  if (!pa) DIE("guest memory exhausted");
  return pa;
}
static void tlb_reclaim(void);
static size_t nquar;
uint64_t chunk_try_alloc(void) {
  pthread_mutex_lock(&ram_lock);
  uint64_t pa = 0;
  // all of it in use, some only waiting for a flush: taken back, and taken here before the lock goes, else
  // another allocator could take it first (a second at most: a vCPU leaves guest code within microseconds of a kick)
  for (int k = 0; !pa; k++) {
    // Check both recycled and fresh chunks. Quarantined chunks count until the pending flush
    // completes. Recheck after tlb_reclaim drops the lock, including any docker update meanwhile.
    uint64_t limit = engine_resources ? __atomic_load_n(&engine_resources->memory, __ATOMIC_ACQUIRE) : 0;
    if (limit && ram_next / CH - 1 - nfree >= limit / CH) {
      if (nquar && k < 20000) { tlb_reclaim(); continue; }
      __atomic_store_n(&engine_resources->oom, 1, __ATOMIC_RELEASE);
      pthread_mutex_unlock(&ram_lock);
      _exit(137);
    }
    if (nfree) pa = free_chunks[--nfree];
    else if (ram_next + CH <= ram_end) { pa = RAM_IPA + ram_next; ram_next += CH; }
    else if (nquar && k < 20000) tlb_reclaim();
    else break;
  }
  pthread_mutex_unlock(&ram_lock);
  if (!pa) return 0;
  memset(pa_host(pa), 0, CH);
  *refs(pa) = 1;
  return pa;
}
static void chunk_free_locked(uint64_t pa) {
  if (nfree == cap_free) { cap_free = cap_free ? cap_free * 2 : 4096; free_chunks = realloc(free_chunks, cap_free * 8); }
  free_chunks[nfree++] = pa;
}

// A vCPU can still hold a translation of a chunk whose last reference just went: the thread that changed the
// entries flushes only when it next enters the guest. So with vCPUs about, a freed chunk waits here until a
// flush issued after its release has completed (Linux's order: flush, then free), not handed to another
// process while a stale entry could still write it.
int tlb_quarantine;
static uint64_t tlb_issued, tlb_done;
static struct { uint64_t pa, gen; } *quar;
static size_t cap_quar;
static uint64_t tlb_need;  // completed must reach it before the chunks waiting now go
static uint64_t tlb_must;  // memory ran out with chunks waiting: every vCPU flushes before it runs until completed reaches it
int vcpus_in_guest;
uint64_t tlb_flush_issue(void) { return __atomic_add_fetch(&tlb_issued, 1, __ATOMIC_SEQ_CST); }
uint64_t tlb_flush_current(void) { return __atomic_load_n(&tlb_issued, __ATOMIC_SEQ_CST); }
uint64_t tlb_flush_completed(void) { return __atomic_load_n(&tlb_done, __ATOMIC_ACQUIRE); }
uint64_t tlb_flush_needed(void) { return __atomic_load_n(&tlb_need, __ATOMIC_SEQ_CST); }
uint64_t tlb_flush_required(void) { return __atomic_load_n(&tlb_must, __ATOMIC_SEQ_CST); }
// a flush issued but never seen through (its vCPU gone): one issued after now is needed instead
void tlb_flush_lost(void) {
  pthread_mutex_lock(&ram_lock);
  uint64_t g = __atomic_load_n(&tlb_issued, __ATOMIC_SEQ_CST) + 1;
  if (nquar && __atomic_load_n(&tlb_need, __ATOMIC_SEQ_CST) < g) __atomic_store_n(&tlb_need, g, __ATOMIC_SEQ_CST);
  pthread_mutex_unlock(&ram_lock);
}
void tlb_flush_done(uint64_t gen) {
  uint64_t d = __atomic_load_n(&tlb_done, __ATOMIC_ACQUIRE);
  while (d < gen && !__atomic_compare_exchange_n(&tlb_done, &d, gen, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
  if (d >= gen) return;  // (an older flush: the newer one already let its chunks go)
  pthread_mutex_lock(&ram_lock);
  size_t keep = 0;
  for (size_t k = 0; k < nquar; k++)
    if (quar[k].gen < gen) chunk_free_locked(quar[k].pa);  // released before flush gen was issued
    else quar[keep++] = quar[k];
  nquar = keep;
  pthread_mutex_unlock(&ram_lock);
}
static void chunk_drop(uint64_t pa, uint64_t amount) {
  if (is_lay(pa)) return;  // (a layer's: counted by no one, never freed)
  if (__atomic_sub_fetch(refs(pa), amount, __ATOMIC_SEQ_CST)) return;
  // its pages back to the host now, quarantined or not (a stale write only dirties one again; reuse zeroes it)
  madvise(pa_host(pa), CH, MADV_FREE_REUSABLE);
  pthread_mutex_lock(&ram_lock);
  if (tlb_quarantine) {
    if (nquar == cap_quar) { cap_quar = cap_quar ? cap_quar * 2 : 1024; quar = realloc(quar, cap_quar * sizeof *quar); }
    uint64_t g = __atomic_load_n(&tlb_issued, __ATOMIC_SEQ_CST);
    quar[nquar].pa = pa;
    quar[nquar++].gen = g;
    // (a flush issued from now on lets it go: the next vCPU to run asks for one if none comes otherwise,
    // a release that changed no valid entry included)
    if (__atomic_load_n(&tlb_need, __ATOMIC_SEQ_CST) < g + 1) __atomic_store_n(&tlb_need, g + 1, __ATOMIC_SEQ_CST);
  } else chunk_free_locked(pa);
  pthread_mutex_unlock(&ram_lock);
}

// Guest memory is all in use and some of it only waits for a flush (with ram_lock held). Every vCPU about to run
// flushes first until a flush issued after the last of them began waiting completes (task.c): a vCPU kicked out
// flushes going back in, even when the flush that would cover the chunks belongs to a task now blocked, and its
// next exit reports it done. With no vCPU in guest code at all, the waiting chunks go at once; otherwise every
// vCPU is kicked out and the lock let go a moment.
static void tlb_reclaim(void) {
  // (tlb_need: no higher, or retries would start flushes under way over. Published, now or by an earlier call,
  // before vcpus_in_guest is read, as task_run counts itself in before reading it: either a vCPU about to run
  // sees it and flushes, or it is seen here and the chunks stay. Left raised either way.)
  uint64_t need = __atomic_load_n(&tlb_need, __ATOMIC_SEQ_CST);
  if (__atomic_load_n(&tlb_must, __ATOMIC_SEQ_CST) < need) __atomic_store_n(&tlb_must, need, __ATOMIC_SEQ_CST);
  if (!__atomic_load_n(&vcpus_in_guest, __ATOMIC_SEQ_CST)) {
    for (size_t j = 0; j < nquar; j++) chunk_free_locked(quar[j].pa);
    nquar = 0;
    return;
  }
  pthread_mutex_unlock(&ram_lock);
  vcpu_kick_all();
  usleep(50);
  pthread_mutex_lock(&ram_lock);
}

void chunk_put(uint64_t pa) { chunk_drop(pa, 1); }
void chunk_unpin(uint64_t pa) { chunk_drop(pa, CHUNK_PIN); }

// Layers in guest memory (vm.h): each data file mapped once, whole, read-only, at the next free place
// of the region, and given to the VM there. A private mapping, not a shared one: Hypervisor.framework
// refuses a read-only shared mapping of a file, and with no write allowed the pages stay the page
// cache's all the same.
uint8_t *lay = 0;
uint64_t lay_refs = 1u << 30;
uint64_t st_lay = 0, st_fread = 0;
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
  if (vcpu_vm_map_layer(p, LAY_IPA + lay_next, len)) {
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

static sobj_t *sobjs;
static pthread_mutex_t sobj_lock = PTHREAD_MUTEX_INITIALIZER;
int nfile_sobjs = 0;  // objects of files: while there are none, reads and writes skip the coherence step

// Dirty bytes belong to the object. A view can discard its PTEs while other
// views keep writing, and the Mac can edit the file behind all of them.
static const uint8_t zeros[CH];
static void saved_bytes(sobj_t *o, size_t i, size_t in, const uint8_t *data, size_t n) {
  if (!o->clean) return;
  if (!o->clean[i]) {
    if (!memcmp(data, zeros, n)) return;
    o->clean[i] = calloc(1, CH);
    if (!o->clean[i]) DIE("shared file snapshot allocation failed");
  }
  memcpy(o->clean[i] + in, data, n);
}

sobj_t *sobj_file(int fd, uint64_t phase) {
  struct stat st;
  if (sys_fd_fstat(fd, &st)) return NULL;
  pthread_mutex_lock(&sobj_lock);
  sobj_t *o;
  for (o = sobjs; o; o = o->next) if (o->ino && o->dev == (uint64_t)st.st_dev && o->ino == st.st_ino) break;  // (any phase: one a file)
  if (o) {
    sobj_get(o);
    // writeback needs a writable fd: a read-only one that made the object gives way to one that can
    int acc = sys_fd_getfl(fd) & O_ACCMODE, have = o->fd >= 0 ? sys_fd_getfl(o->fd) & O_ACCMODE : -1;
    if (acc != O_RDONLY && have == O_RDONLY && o->fd_old < 0) { int d = sys_fd_dup(fd); if (d >= 0) { o->fd_old = o->fd; __atomic_store_n(&o->fd, d, __ATOMIC_RELEASE); } }
  } else { o = calloc(1, sizeof *o); o->refs = 1; o->dev = st.st_dev; o->ino = st.st_ino; o->fd = sys_fd_dup(fd); o->fd_old = -1; o->phase = phase; o->next = sobjs; sobjs = o; __atomic_add_fetch(&nfile_sobjs, 1, __ATOMIC_RELAXED); }
  if (!o->clean && o->fd >= 0 && o->fd < VFD_BASE && (sys_fd_getfl(o->fd) & O_ACCMODE) == O_RDWR) {
    // The first writable fd can arrive after a read-only view faulted pages in.
    o->clean = calloc(o->nchunks ? o->nchunks : 1, sizeof *o->clean);
    if (!o->clean) DIE("shared file snapshot table allocation failed");
    for (size_t i = 0; i < o->nchunks; i++) if (o->chunks[i]) saved_bytes(o, i, 0, pa_host(o->chunks[i]), CH);
  }
  pthread_mutex_unlock(&sobj_lock);
  return o;
}
int64_t sobj_phase(int fd) {
  struct stat st;
  if (sys_fd_fstat(fd, &st)) return -1;
  int64_t r = -1;
  pthread_mutex_lock(&sobj_lock);
  for (sobj_t *o = sobjs; o; o = o->next) if (o->ino && o->dev == (uint64_t)st.st_dev && o->ino == st.st_ino) { r = (int64_t)o->phase; break; }
  pthread_mutex_unlock(&sobj_lock);
  return r;
}
sobj_t *sobj_anon(void) {
  sobj_t *o = sobj_try_anon();
  if (!o) DIE("shared object allocation failed");
  return o;
}
sobj_t *sobj_try_anon(void) {
  sobj_t *o = calloc(1, sizeof *o);
  if (!o) return NULL;
  o->refs = 1; o->fd = -1; o->fd_old = -1;
  pthread_mutex_lock(&sobj_lock); o->next = sobjs; sobjs = o; pthread_mutex_unlock(&sobj_lock);
  return o;
}
void sobj_get(sobj_t *o) { if (o) __atomic_add_fetch(&o->refs, 1, __ATOMIC_SEQ_CST); }
// The caller keeps o alive through release, but its last reference may be gone.
int sobj_tryget(sobj_t *o) {
  pthread_mutex_lock(&sobj_lock);
  int live = __atomic_load_n(&o->refs, __ATOMIC_SEQ_CST) != 0;
  if (live) sobj_get(o);
  pthread_mutex_unlock(&sobj_lock);
  return live;
}
void sobj_put(sobj_t *o) {
  if (!o) return;
  pthread_mutex_lock(&sobj_lock);
  if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_SEQ_CST)) { pthread_mutex_unlock(&sobj_lock); return; }
  for (sobj_t **pp = &sobjs; *pp; pp = &(*pp)->next) if (*pp == o) { *pp = o->next; break; }
  if (o->ino) __atomic_sub_fetch(&nfile_sobjs, 1, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&sobj_lock);
  if (o->release) { o->release(o); free(o->chunks); free(o); return; }
  for (size_t k = 0; k < o->nchunks; k++) if (o->chunks[k]) chunk_put(o->chunks[k]);
  if (o->fd >= 0) sys_fd_close(o->fd);
  if (o->fd_old >= 0) sys_fd_close(o->fd_old);
  if (o->clean) {
    for (size_t i = 0; i < o->nchunks; i++) free(o->clean[i]);
    free(o->clean);
  }
  free(o->chunks);
  free(o);
}
// the object's chunk at index i (its own reference stays with the object)
uint64_t sobj_chunk(sobj_t *o, size_t i) {
  pthread_mutex_lock(&sobj_lock);
  if (i >= o->nchunks) {
    size_t n = i + 16;
    o->chunks = realloc(o->chunks, n * 8);
    if (!o->chunks) DIE("shared object table allocation failed");
    memset(o->chunks + o->nchunks, 0, (n - o->nchunks) * 8);
    if (o->clean) {
      o->clean = realloc(o->clean, n * sizeof *o->clean);
      if (!o->clean) DIE("shared file snapshot table allocation failed");
      memset(o->clean + o->nchunks, 0, (n - o->nchunks) * sizeof *o->clean);
    }
    o->nchunks = n;
  }
  if (!o->chunks[i]) {
    uint64_t pa = chunk_alloc();
    int64_t at = sobj_base(o) + (int64_t)(i * CH), skip = at < 0 ? -at : 0;  // (chunk 0 of a phase: from the file's start)
    if (o->fd >= 0 && sys_fd_pread(o->fd, (uint8_t *)pa_host(pa) + skip, CH - skip, (off_t)(at + skip)) < 0) {}
    saved_bytes(o, i, 0, pa_host(pa), CH);
    o->chunks[i] = pa;
  }
  uint64_t pa = o->chunks[i];
  pthread_mutex_unlock(&sobj_lock);
  return pa;
}
// A private mapping's page read from the file (mm.c's pages_init): the bytes a shared object of the file
// holds and has not written back yet replace what the file gave, as an untouched private page on Linux
// is the page cache's and so sees the shared mappings' writes. Only until the page is first copied in:
// after that it is the process's own, as Linux's is once written.
void sobj_overlay(uint64_t dev, uint64_t ino, uint64_t fileoff, uint8_t *dst, size_t len) {
  if (!ino || !len || !__atomic_load_n(&nfile_sobjs, __ATOMIC_RELAXED)) return;
  pthread_mutex_lock(&sobj_lock);
  for (sobj_t *o = sobjs; o; o = o->next) {
    if (!o->ino || o->dev != dev || o->ino != ino || o->release) continue;
    for (uint64_t done = 0; done < len;) {
      uint64_t rel = fileoff + done - (uint64_t)sobj_base(o);  // (the object's offset: every file offset has one)
      uint64_t i = rel / CH, in = rel % CH, n = CH - in < len - done ? CH - in : len - done;
      if (i >= o->nchunks) break;
      if (o->chunks[i]) memcpy(dst + done, (uint8_t *)pa_host(o->chunks[i]) + in, n);
      done += n;
    }
  }
  pthread_mutex_unlock(&sobj_lock);
}

// A file mapped MAP_SHARED lives in its object's chunks, which reach the file on msync and munmap.
// For read and write to agree with the mappings meanwhile, as one page cache makes them on Linux, the
// object's present chunks are what a read of those bytes returns, and a write lands in them as well
// as in the file. Use the snapshot passed to the host write.
void sobj_written(int hfd, uint64_t fileoff, uint64_t len, const uint8_t *src) {
  struct stat st;
  if (!len || sys_fd_fstat(hfd, &st)) return;
  pthread_mutex_lock(&sobj_lock);
  for (sobj_t *o = sobjs; o; o = o->next) {
    if (!o->ino || o->dev != (uint64_t)st.st_dev || o->ino != st.st_ino) continue;
    for (uint64_t done = 0; done < len;) {
      uint64_t rel = fileoff + done - (uint64_t)sobj_base(o);  // (the object's offset: every file offset has one)
      uint64_t i = rel / CH, in = rel % CH, n = CH - in < len - done ? CH - in : len - done;
      if (i < o->nchunks && o->chunks[i]) {
        uint8_t *c = (uint8_t *)pa_host(o->chunks[i]) + in;
        memcpy(c, src + done, n);
        saved_bytes(o, i, in, src + done, n);
      }
      done += n;
    }
  }
  pthread_mutex_unlock(&sobj_lock);
}
// A fault can bring in a whole chunk. Leave clean pages and sparse holes
// alone. When the host edited a dirty page too, write only the runs the
// guest changed. Snapshot each page before writing so a concurrent store
// is still visible as a change on the next sync.
static void sync_pages(sobj_t *o, size_t i, size_t in, uint64_t off, const uint8_t *src, size_t len) {
  uint8_t disk[PG], data[PG];
  while (len) {
    size_t n = PG - (off & (PG - 1));
    if (n > len) n = len;
    const uint8_t *old = (o->clean[i] ? o->clean[i] : zeros) + in;
    memcpy(data, src, n);
    if (memcmp(data, old, n)) {
      int same = pread(o->fd, disk, n, off) == (ssize_t)n && !memcmp(disk, old, n);
      for (size_t at = 0; at < n;) {
        if (!same && old[at] == data[at]) { at++; continue; }
        size_t end = same ? n : at + 1;
        while (end < n && old[end] != data[end]) end++;
        ssize_t wrote = pwrite(o->fd, data + at, end - at, off + at);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) break;
        saved_bytes(o, i, in + at, data + at, (size_t)wrote);
        at += (size_t)wrote;
      }
    }
    in += n;
    off += n;
    src += n;
    len -= n;
  }
}

// File transfers flush their source before reading and reload the destination
// afterwards. Only the ranges involved in the transfer are synchronized.
void sobj_sync(int hfd, uint64_t off, uint64_t len, int reload) {
  struct stat st;
  if (hfd < 0 || !len || sys_fd_fstat(hfd, &st) || !S_ISREG(st.st_mode)) return;
  pthread_mutex_lock(&sobj_lock);
  for (sobj_t *o = sobjs; o; o = o->next) {
    if (!o->ino || o->dev != (uint64_t)st.st_dev || o->ino != st.st_ino || !o->nchunks) continue;  // (none yet: nothing)
    uint64_t base = (uint64_t)sobj_base(o);  // (0, or the phase's 16 KB before it: offsets from it, unsigned, wrap back)
    uint64_t end = off + len, lim = base + (uint64_t)o->nchunks * CH;  // nothing past the object's chunks to do
    if (end > lim) end = lim;
    for (uint64_t at = off; at < end;) {
      uint64_t i = (at - base) / CH, in = (at - base) % CH, n = CH - in < end - at ? CH - in : end - at;
      if (o->chunks[i]) {
        uint8_t *c = (uint8_t *)pa_host(o->chunks[i]) + in;
        if (reload) {
          // Keep the file bytes separate until the snapshot is recorded.
          // The guest can store to c without taking the object lock.
          uint8_t data[CH];
          ssize_t got = sys_fd_pread(o->fd, data, n, (off_t)at);
          if (got >= 0) {
            if ((uint64_t)got < n) memset(data + got, 0, n - got);
            saved_bytes(o, i, in, data, n);
            memcpy(c, data, n);
          }
        } else if (o->clean && at < (uint64_t)st.st_size)
          sync_pages(o, i, in, at, c, at + n > (uint64_t)st.st_size ? st.st_size - at : n);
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
    if (__atomic_load_n(&o->size_seen, __ATOMIC_RELAXED) > PG_ROUND(size)) __atomic_store_n(&o->size_seen, PG_ROUND(size), __ATOMIC_RELAXED);  // (smaller: a page past it SIGBUS again)
    uint64_t rel = size - (uint64_t)sobj_base(o);  // (the object's own offsets)
    for (size_t i = rel / CH; i < o->nchunks; i++) {
      if (!o->chunks[i]) continue;
      uint64_t from = i == rel / CH ? rel % CH : 0;
      memset((uint8_t *)pa_host(o->chunks[i]) + from, 0, CH - from);
      if (o->clean && o->clean[i]) memset(o->clean[i] + from, 0, CH - from);
    }
  }
  pthread_mutex_unlock(&sobj_lock);
}

void sobj_truncate(int hfd, uint64_t size) { struct stat st; if (!sys_fd_fstat(hfd, &st)) sobj_truncate_st(&st, size); }

void vma_hold(vma_t *v) {
  mapped_file_get(v->file);
  sobj_get(v->obj);
  gm_shared_get(v->shared_mount, !v->nowrite);
}
void vma_release(vma_t *v) {
  mapped_file_put(v->file);
  sobj_put(v->obj);
  gm_shared_put(v->shared_mount, !v->nowrite);
}

// Four 4 KB tables to a RAM chunk. Leaf tables stay live until mm_put.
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

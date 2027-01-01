// Address spaces: their areas, fork (copy-on-write), teardown, and the memory system calls (mmap,
// munmap, mprotect, madvise, brk).
#include "vm.h"

// For x86 VMAs, PROT_EXEC grants the decoder access. Only the runtime's
// own mappings contain instructions for the Arm vCPU.
static uint64_t program_pte(mm_t *m, int prot, int cow) {
  return pte_bits(prot, cow) | (m->x86 ? PTE_UXN : 0);
}

static void chunk_populate(mm_t *m, uint64_t va16, uint64_t pa16);
static void vma_insert(mm_t *m, vma_t *v);
static void cow_break(mm_t *m, uint64_t va16);
static void chunk_validate(mm_t *m, uint64_t va16);
static void fault_around(mm_t *m, vma_t *v, uint64_t va16);
static void vma_merge(mm_t *m, uint64_t start, uint64_t end);

// 16-bit ASIDs (0 unused). A dead mm's ASID goes back in a queue with the flush generation it was released
// at; handed out again before a later flush has completed, its old entries may still be in a vCPU's TLB, so
// the new mm flushes before it first runs.
static pthread_mutex_t asid_lock = PTHREAD_MUTEX_INITIALIZER;
static int next_asid = 1;
static struct { int asid; uint64_t gen; } asid_q[65536];  // a ring of the released ones, oldest first
static size_t asid_head, asid_n;

static void asid_take(mm_t *m) {
  if (next_asid < 65536) { m->asid = next_asid++; return; }
  if (!asid_n) DIE("out of ASIDs: 65535 address spaces in use");
  m->asid = asid_q[asid_head].asid;
  m->asid_stale = asid_q[asid_head].gen >= tlb_flush_completed();
  asid_head = (asid_head + 1) % 65536;
  asid_n--;
}

static void asid_give(mm_t *m) {
  pthread_mutex_lock(&asid_lock);
  size_t k = (asid_head + asid_n++) % 65536;  // (never full: each live ASID is out of it)
  asid_q[k].asid = m->asid;
  asid_q[k].gen = tlb_flush_current();
  pthread_mutex_unlock(&asid_lock);
}

mm_t *mm_new(void) {
  mm_t *m = calloc(1, sizeof *m);
  pthread_mutex_init(&m->lock, NULL);
  m->root = table_alloc(m);
  pthread_mutex_lock(&asid_lock);
  static uint64_t serial;
  m->serial = ++serial;
  asid_take(m);
  pthread_mutex_unlock(&asid_lock);
  m->mmap_top = 0xFFFF80000000ull;
  m->users = 1;
  return m;
}

// The areas twice: a list (next) and the same areas in an array, sorted, for binary searches. Every link
// and unlink changes both, one area at a time (a run of them in one move), so neither a lookup nor a
// range operation walks the list from its head: a W^X JIT's process can have tens of thousands of areas.
// Bounds that move in place keep the order.

// the index of the first area ending after va (nvidx: none)
static size_t vidx_at(const mm_t *m, uint64_t va) {
  size_t lo = 0, hi = m->nvidx;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (m->vidx[mid]->end <= va) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

static void vidx_reserve(mm_t *m, size_t n) {
  if (n <= m->cap_vidx) return;
  size_t cap = m->cap_vidx ? m->cap_vidx : 64;
  while (cap < n) cap *= 2;
  m->vidx = realloc(m->vidx, cap * sizeof *m->vidx);
  if (!m->vidx) DIE("out of memory for the area index");
  m->cap_vidx = cap;
}

// v linked in as the area at index i (the areas before it end at or below its start, those from i start at
// or above its end)
static void vidx_link(mm_t *m, size_t i, vma_t *v) {
  vidx_reserve(m, m->nvidx + 1);
  memmove(&m->vidx[i + 1], &m->vidx[i], (m->nvidx - i) * sizeof *m->vidx);
  m->vidx[i] = v;
  m->nvidx++;
  vma_t *prev = i ? m->vidx[i - 1] : NULL;
  v->next = i + 1 < m->nvidx ? m->vidx[i + 1] : NULL;
  if (prev) prev->next = v;
  else m->vmas = v;
}

// the areas at indices [i, j) unlinked (not freed)
static void vidx_unlink(mm_t *m, size_t i, size_t j) {
  if (i >= j) return;
  vma_t *next = j < m->nvidx ? m->vidx[j] : NULL;
  if (i) m->vidx[i - 1]->next = next;
  else m->vmas = next;
  memmove(&m->vidx[i], &m->vidx[j], (m->nvidx - j) * sizeof *m->vidx);
  m->nvidx -= j - i;
}

vma_t *vma_from(mm_t *m, uint64_t va) {
  size_t i = vidx_at(m, va);
  return i < m->nvidx ? m->vidx[i] : NULL;
}

int vma_overlaps(mm_t *m, uint64_t start, uint64_t end) {
  vma_t *v = vma_from(m, start);
  return v && v->start < end;
}

vma_t *vma_find(mm_t *m, uint64_t va) {
  // Fault-around and sequential copies usually stay in one area. Others take a binary search.
  vma_t *v = m->last_vma;
  if (v && v->start <= va && va < v->end) return v;
  v = vma_from(m, va);
  if (!v || v->start > va) return NULL;
  return m->last_vma = v;
}

// The common chunk behind va16, if any. A page with its own reference is independent of
// the other pages at this address, even when they happen to be in the same physical chunk.
uint64_t chunk_of(mm_t *m, uint64_t va16, uint64_t **ptes) {
  uint64_t *e = pte_walk(m, m->root, va16, 0);
  if (ptes) *ptes = e;
  if (!e) return 0;
  for (int k = 0; k < 4; k++) if (has_frame(e[k]) && !(e[k] & PTE_SINGLE)) return (e[k] & PTE_ADDR) - k * PG;
  return 0;
}

// Adjacent pages in one area can share one read and one temporary host descriptor.
// A page's first contents: zero, the file's bytes, the vDSO's or the signal return code.
static int pages_init(vma_t *v, uint64_t va, uint64_t pa, size_t len) {
  memset(pa_host(pa), 0, len);
  if (v->file) {
    uint64_t rel = va - v->start;
    if (rel < v->filesz) {
      size_t n = v->filesz - rel < len ? v->filesz - rel : len;
      if (mapped_file_read(v->file, pa_host(pa), n, v->off + rel) < 0) return errno == EMFILE || errno == ENFILE ? -EMFILE : -EIO;
      sobj_overlay(v->file->dev, v->file->ino, v->off + rel, pa_host(pa), n);  // (what shared mappings wrote and the file lacks yet)
    }
  }
  if (v->special == VMA_TRAMP64) memcpy(pa_host(pa), "\xb8\x0f\0\0\0\x0f\x05", 7);  // mov eax,15; syscall
  else if (v->special == VMA_VDSO || v->special == VMA_VDSO_X86 || v->special == VMA_VDSO_I386)
    for (size_t o = 0; o < len; o += PG) vdso_page(v->special, va - v->start + o, (char *)pa_host(pa) + o);
  sys_icache_invalidate(pa_host(pa), len);
  return 0;
}

// give every covered non-object page of a chunk this mm owns alone its frame and contents
static void chunk_populate(mm_t *m, uint64_t va16, uint64_t pa16) {
  uint64_t *e = pte_walk(m, m->root, va16, 1);
  int read = 0, owned = 0, nofd = 0;
  for (int k = 0; k < 4;) {
    if (has_frame(e[k])) {
      if (!(e[k] & PTE_SINGLE)) owned = 1;
      k++;
      continue;
    }
    uint64_t va = va16 + k * PG;
    vma_t *v = vma_find(m, va);
    if (!v || v->obj) { k++; continue; }  // an object's pages come from it when touched
    int end = k + 1;
    while (end < 4 && va16 + end * PG < v->end && !has_frame(e[end])) end++;
    // (a page that reads the file starts its batch: an area's file bytes come before its zeros)
    int reads = v->file && va - v->start < v->filesz;
    int err = nofd && reads ? -EMFILE : pages_init(v, va, pa16 + k * PG, (end - k) * PG);
    if (err == -EMFILE) { nofd = 1; k++; continue; }  // (no descriptor: no other read would get one, but zeros need none)
    if (err) {
      if (end - k == 1 || pages_init(v, va, pa16 + k * PG, PG)) { k++; continue; }  // (then page by page: a bad page fails alone)
      end = k + 1;
    }
    if (reads) read = 1;
    for (; k < end; k++) e[k] = (pa16 + k * PG) | PTE_SWF;
    owned = 1;
  }
  if (!owned) chunk_put(pa16);  // all reads failed: leave the pages absent, never publish zeros
  ST_ADD(st_fread, read);
}

void unmap_range(mm_t *m, uint64_t start, uint64_t end) {
  for (uint64_t va16 = CH_TRUNC(start); va16 < end; va16 += CH) {
    uint64_t *e;
    uint64_t pa = chunk_of(m, va16, &e);
    if (!e) { va16 = pte_skip(m, va16) - CH; continue; }  // no table here: nothing in it, as far as one is missing
    for (int k = 0; k < 4; k++) {  // independent pages hold one reference apiece
      uint64_t va = va16 + k * PG;
      if (va < start || va >= end || !(e[k] & PTE_SINGLE) || !has_frame(e[k])) continue;
      if (e[k] & PTE_VALID) tlb_changed_at(m, va, PG);
      uint64_t c = CH_TRUNC(e[k] & PTE_ADDR);
      e[k] = 0;
      chunk_put(c);
    }
    if (!pa) continue;
    for (int k = 0; k < 4; k++) {
      uint64_t va = va16 + k * PG;
      if (va >= start && va < end && has_frame(e[k])) { if (e[k] & PTE_VALID) tlb_changed_at(m, va, PG); e[k] = 0; }
    }
    if (!chunk_of(m, va16, NULL)) chunk_put(pa);
  }
}

// MAP_SHARED file areas: their pages go back to the file when unmapped, synced or dropped (before that,
// read(2) and a private mapping's newly filled pages see an object's chunks: sobj_sync, sobj_overlay)
void writeback(mm_t *m, uint64_t start, uint64_t end) {
  for (vma_t *v = vma_from(m, start); v && v->start < end; v = v->next) {
    if (v->obj && v->obj->fd >= 0 && v->end > start && v->start < end) {  // a shared file: its chunks, to its size
      // The object owns its chunks even after MADV_DONTNEED removes their
      // PTEs. Include those chunks in msync and in the final writeback.
      uint64_t lo = v->start > start ? v->start : start, hi = v->end < end ? v->end : end;
      uint64_t off = (uint64_t)sobj_base(v->obj) + v->obj_off + (lo - v->start);
      sobj_sync(v->obj->fd, off, hi - lo, 0);
      continue;
    }
    if (!v->file || !(v->flags & MAP_SHARED) || v->end <= start || v->start >= end) continue;
    int fd = mapped_file_open(v->file);
    if (fd < 0) { DBG("vm: writeback: %s\n", strerror(errno)); continue; }
    uint64_t s0 = v->start > start ? v->start : start, e0 = v->end < end ? v->end : end;
    for (uint64_t va = PG_TRUNC(s0); va < e0; va += PG) {
      uint64_t rel = va - v->start;
      if (rel >= v->filesz) break;
      uint64_t *e = pte_walk(m, m->root, va, 0);
      if (!e || !has_frame(*e)) continue;
      size_t n = v->filesz - rel < PG ? v->filesz - rel : PG;
      if (pwrite(fd, pa_host(*e & PTE_ADDR), n, v->off + rel) < 0) DBG("vm: writeback: %s\n", strerror(errno));
    }
    mapped_file_close(v->file, fd);
  }
}

// an area's pad when its end moves down to at, or its start up: no more of it than the program's part left it
static void pad_cut(vma_t *v, uint64_t at) {
  uint64_t view = v->end - v->pad;  // (where the program's part ends)
  v->pad = at > view ? at - view : 0;
}
static void pad_fit(vma_t *v) {
  if (v->pad > v->end - v->start) v->pad = v->end - v->start;
}

uint64_t vma_pad_end(mm_t *m, uint64_t end) {
  vma_t *v = end ? vma_find(m, end - 1) : NULL;
  return v && v->pad && v->end - v->pad == end ? v->end : end;
}

// cut [start, end) out of the area list
void vma_cut(mm_t *m, uint64_t start, uint64_t end) {
  fex_invalidate(m->fex, start, end);
  bt_mm_invalidate(m, start, end);
  m->last_vma = NULL;
  if (m->gap_floor && start < m->gap_top && end > m->gap_floor) m->gap_floor = end < m->gap_top ? end : m->gap_top;  // (pages freed)
  size_t i = vidx_at(m, start);
  if (i < m->nvidx && m->vidx[i]->start < start) {
    vma_t *v = m->vidx[i];
    if (v->end > end) {  // a hole in the middle: the part after it an area of its own
      vma_t *tail = malloc(sizeof *tail);
      *tail = *v;
      uint64_t cut = end - v->start;
      tail->start = end;
      vma_hold(tail);
      tail->off = v->off + cut;
      tail->obj_off = v->obj_off + cut;
      tail->filesz = v->filesz > cut ? v->filesz - cut : 0;
      pad_fit(tail);
      pad_cut(v, start);
      v->end = start;
      if (v->filesz > start - v->start) v->filesz = start - v->start;
      vidx_link(m, i + 1, tail);
      return;
    }
    pad_cut(v, start);
    v->end = start;
    if (v->filesz > start - v->start) v->filesz = start - v->start;
    i++;
  }
  size_t j = i;  // the areas wholly inside go, in one move
  for (; j < m->nvidx && m->vidx[j]->end <= end; j++) { vma_release(m->vidx[j]); free(m->vidx[j]); }
  vidx_unlink(m, i, j);
  if (i < m->nvidx && m->vidx[i]->start < end) {
    vma_t *v = m->vidx[i];
    uint64_t cut = end - v->start;
    v->off += cut;
    v->obj_off += cut;
    v->filesz = v->filesz > cut ? v->filesz - cut : 0;
    v->start = end;
    pad_fit(v);
  }
}

static void vma_insert(mm_t *m, vma_t *v) {
  vidx_link(m, vidx_at(m, v->start), v);  // (v's range is free: the first area ending after its start starts at or after its end)
}

// v cut in two at at (v's start < at < its end): the part from at an area of its own, after v, returned
static vma_t *vma_split(mm_t *m, vma_t *v, uint64_t at) {
  vma_t *t = malloc(sizeof *t);
  *t = *v;
  vma_hold(t);
  uint64_t cut = at - v->start;
  t->start = at;
  t->off = v->off + cut;
  t->obj_off = v->obj_off + cut;
  t->filesz = v->filesz > cut ? v->filesz - cut : 0;
  pad_fit(t);
  pad_cut(v, at);
  v->end = at;
  if (v->filesz > cut) v->filesz = cut;
  vidx_link(m, vidx_at(m, v->start) + 1, t);  // (v's index: the first area ending after its start)
  return t;
}

// the chunk at va16 an object's (a lined-up area's pages in it, sharing it whole) made a skew area's pages instead:
// each the object's 4 KB page with a reference of its own. A private page
// about to go in beside them then gets a chunk of its own; copy-on-write would have copied the object's whole,
// its pages here no longer the other views' (a MAP_FIXED private page in what an area placed at its lead left)
static void chunk_unline(mm_t *m, uint64_t va16) {
  int any = 0;
  for (vma_t *v = vma_from(m, va16); v && v->start < va16 + CH; v = v->next) {
    if (!v->obj || v->skew) continue;
    if (v->start < va16) v = vma_split(m, v, va16);
    if (v->end > va16 + CH) vma_split(m, v, va16 + CH);
    v->skew = 1;
    any = 1;
  }
  if (!any) return;
  uint64_t *e;
  uint64_t pa16 = chunk_of(m, va16, &e);
  if (!pa16) return;  // (an untouched area's pages will fault in skew)
  for (int k = 0; k < 4; k++) {
    if (!has_frame(e[k]) || (e[k] & PTE_SINGLE)) continue;
    __atomic_add_fetch(refs(pa16), 1, __ATOMIC_SEQ_CST);  // (a reference a page, as a skew page's fault takes)
    e[k] |= PTE_SINGLE;
  }
  chunk_put(pa16);  // the reference that covered all four pages
}

// Takes ownership of file and o. Both must be ready before MAP_FIXED cuts the old range.
static void vma_add_x(mm_t *m, uint64_t start, uint64_t end, int prot, int flags, mapped_file_t *file, uint64_t off, uint64_t filesz,
                      sobj_t *o, uint64_t obj_off, int skew) {
  writeback(m, start, end);
  unmap_range(m, start, end);  // clear the PTEs before dropping a device object's last VMA reference
  uint64_t floor = m->gap_floor;
  vma_cut(m, start, end);
  m->gap_floor = floor;  // (the range taken again at once: no page above the floor freed)
  vma_t *v = calloc(1, sizeof *v);
  v->start = start; v->end = end; v->prot = prot; v->flags = flags;
  v->file = file; v->off = off; v->filesz = filesz;
  v->obj = o; v->obj_off = obj_off; v->skew = skew;  // (the caller's reference to o becomes the area's)
  if (o && o->release) m->blobs = 1;
  v->locked = m->lock_future;  // (mlockall's MCL_FUTURE)
  vma_insert(m, v);
  if (o) return;  // (an object's pages are its own, given as they are touched: none of a neighbour's chunk)
  // a chunk at either edge may be mapped already: the new pages in it get their contents now
  uint64_t edges[2] = {CH_TRUNC(start), CH_TRUNC(end - 1)};
  for (int k = 0; k < 2; k++) {
    if (k && edges[1] == edges[0]) break;
    chunk_unline(m, edges[k]);  // (an object's chunk: its pages left the object's, this one's its own)
    uint64_t *e;
    uint64_t pa16 = chunk_of(m, edges[k], &e);
    if (!pa16) continue;
    if (chunk_pinned(pa16)) {
      // A late read may still write the old pages. Leave their neighbours where they are
      // (some of them may be in that same read) and give each replacement a fresh frame.
      for (int i = 0; i < 4; i++) {
        uint64_t va = edges[k] + i * PG;
        if (va < start || va >= end) continue;
        uint64_t pa = chunk_alloc();
        if (pages_init(v, va, pa, PG)) { chunk_put(pa); continue; }
        e[i] = pa | PTE_SWF | PTE_SINGLE;
      }
      continue;
    }
    if (chunk_owners(pa16) > 1) { cow_break(m, edges[k]); pa16 = chunk_of(m, edges[k], NULL); }
    chunk_populate(m, edges[k], pa16);
  }
}
int vma_add(mm_t *m, uint64_t start, uint64_t end, int prot, int flags, int fd, uint64_t off, uint64_t filesz) {
  mapped_file_t *file = NULL;
  if (fd >= 0) {
    int err = mapped_file_new(fd, &file);
    if (err) return err;
  }
  vma_add_x(m, start, end, prot, flags, file, off, filesz, NULL, 0, 0);
  return 0;
}
void vma_add_obj(mm_t *m, uint64_t start, uint64_t end, int prot, sobj_t *o, uint64_t obj_off, int skew) {
  vma_add_x(m, start, end, prot, MAP_SHARED, NULL, 0, 0, o, obj_off, skew);
}

// mremap, as Linux's (m->lock held). One mapping: one area, or a run of pieces of one (remap_continues).
// - Shrinking unmaps the end, whatever it crosses; only the part kept has to be of one mapping.
// - Growing extends the mapping where the range after it is free; else, with MREMAP_MAYMOVE, it moves.
// - MREMAP_FIXED moves it to naddr, whatever was there unmapped first; MREMAP_DONTUNMAP moves it (naddr a hint)
//   and leaves the old range mapped, its pages gone: a private anonymous one's read zero again, a file's or an
//   object's come from it again. Neither for a device's memory or the vDSO's pages (Linux's VM_DONTEXPAND), nor do
//   those grow.
// A move of a shared object's mapping maps the same object at the same offsets, so every other mapping of it still
// sees the same memory; a private mapping's pages are copied into a new one of the same kind (anonymous, or the
// same file at the same offset), the pages never touched left to fault in. A shared object's mapping grows into its
// object's next pages: past a file's end or an anonymous object's size they are SIGBUS (fault_in_locked), as
// Linux's shmem and file pages. An old length of 0 maps the object again (Linux's "duplicate").

// v and the area after it one mapping: anonymous areas a growth in place added (vma_continues), or an object's
// areas at consecutive offsets of it, alike but perhaps in their skew (chunk_unline splits one so)
static int remap_continues(const vma_t *v) {
  const vma_t *n = v->next;
  if (!n || n->start != v->end || v->special || n->special) return 0;
  if (v->shared_mount != n->shared_mount || v->nowrite != n->nowrite || v->noexec != n->noexec) return 0;
  if (vma_continues(v)) return 1;
  return v->obj && n->obj == v->obj && n->obj_off == v->obj_off + (v->end - v->start) && n->prot == v->prot &&
         n->flags == v->flags && n->locked == v->locked;
}

// the bytes of f from off, at most len; guess when its size cannot be had
static uint64_t file_bytes(mapped_file_t *f, uint64_t off, uint64_t len, uint64_t guess) {
  int fd = mapped_file_open(f);
  if (fd < 0) return guess;
  struct stat st;
  uint64_t r = guess;
  if (!(f->vfd >= 0 ? sys_fd_fstat(fd, &st) : fstat(fd, &st))) {
    uint64_t size = (uint64_t)st.st_size;
    r = size > off ? (size - off < len ? size - off : len) : 0;
  }
  mapped_file_close(f, fd);
  return r;
}

// munmap's work on [start, end)
static void remap_unmap(mm_t *m, uint64_t start, uint64_t end) {
  writeback(m, start, end);
  unmap_range(m, start, end);
  vma_cut(m, start, end);
}

// an object's area at [start, start + len), the object's offset ooff at start, lined up with its chunks (not skew):
// its addresses at the object's 16 KB phase, and nothing else in the chunks at its edges
static int obj_lines_up(mm_t *m, uint64_t start, uint64_t len, uint64_t ooff) {
  uint64_t end = start + len;
  if ((start - ooff) & (CH - 1)) return 0;
  if ((start & (CH - 1)) && vma_overlaps(m, CH_TRUNC(start), start)) return 0;
  return !(end & (CH - 1)) || !vma_overlaps(m, end, CH_TRUNC(end + CH - 1));
}

// remap_file_pages, as Linux has emulated it since 4.0: part of a shared file or SysV segment mapping made
// that object's pages from pgoff on, as an mmap of it with MAP_FIXED would (prot 0 only; flags ignored); a
// removed SysV segment's EIDRM. The object looked at under the mm's lock, its segment's state under proc_lock
// (not both at once), then mapped if the area is still its
int64_t vm_remap_file_pages(mm_t *m, uint64_t start, uint64_t size, uint64_t prot, uint64_t pgoff) {
  if (prot) return -EINVAL;
  start &= ~(uint64_t)(PG - 1);
  size = PG_ROUND(size);
  if (!size || start + size <= start || pgoff + (size >> 12) < pgoff || pgoff > (UINT64_MAX >> 13)) return -EINVAL;
  pthread_mutex_lock(&m->lock);
  vma_t *v = vma_find(m, start);
  // (within the program's mapping: not the pad mmap added for whole chunks)
  sobj_t *o = v && v->obj && (v->flags & MAP_SHARED) && !v->special && start + size <= v->end - v->pad ? v->obj : NULL;
  if (o) sobj_get(o);
  pthread_mutex_unlock(&m->lock);
  if (!o) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  int gone = shm_obj_removed(o);
  pthread_mutex_unlock(&proc_lock);
  if (gone) { sobj_put(o); return -43; }  // (Linux's EIDRM)
  pthread_mutex_lock(&m->lock);
  v = vma_find(m, start);
  int64_t r = -EINVAL;
  if (v && v->obj == o && (v->flags & MAP_SHARED) && !v->special && start + size <= v->end - v->pad) {
    int vprot = v->prot, locked = v->locked, nowrite = v->nowrite, noexec = v->noexec;
    struct mount_entry *mount = gm_shared_get(v->shared_mount, !nowrite);
    uint64_t ooff = (uint64_t)((int64_t)(pgoff << 12) - sobj_base(o));
    vma_add_obj(m, start, start + size, vprot, o, ooff, !obj_lines_up(m, start, size, ooff));  // (o's reference its)
    o = NULL;
    vma_t *n = vma_find(m, start);
    n->locked = locked;
    n->nowrite = nowrite;
    n->noexec = noexec;
    n->shared_mount = mount;
    r = 0;
  }
  pthread_mutex_unlock(&m->lock);
  if (o) sobj_put(o);
  return r;
}

// [end, nend) free: the mapping whose last piece is last (ending at end) grown into it
static void remap_grow(mm_t *m, vma_t *last, uint64_t end, uint64_t nend) {
  int prot = last->prot, vflags = last->flags, locked = last->locked;
  int nowrite = last->nowrite, noexec = last->noexec;
  uint64_t rel = end - last->start;
  if (last->obj) {
    // the area itself made longer, unless it lines up with the object's chunks and its new last chunk has another
    // area in it: then the new pages an area of their own, each the object's page (skew), as chunk_unline makes them
    if (last->skew || !(nend & (CH - 1)) || !vma_overlaps(m, nend, CH_TRUNC(nend + CH - 1))) {
      last->end = nend;
      last->pad = 0;
      m->last_vma = NULL;
      return;
    }
    struct mount_entry *mount = gm_shared_get(last->shared_mount, !nowrite);
    sobj_get(last->obj);
    vma_add_obj(m, end, nend, prot, last->obj, last->obj_off + rel, 1);
    vma_t *n = vma_find(m, end);
    n->locked = locked;
    n->nowrite = nowrite;
    n->noexec = noexec;
    n->shared_mount = mount;
    return;
  }
  // a file's: its bytes there now (an mmap's area holds no more of them than its own length)
  uint64_t off = last->off + rel, guess = last->filesz > rel ? last->filesz - rel : 0;
  if (guess > nend - end) guess = nend - end;
  uint64_t filesz = last->file ? file_bytes(last->file, off, nend - end, guess) : 0;
  vma_add_x(m, end, nend, prot, vflags, mapped_file_get(last->file), off, filesz, NULL, 0, 0);
  vma_find(m, end)->noexec = noexec;
  vma_find(m, end)->nowrite = nowrite;
  vm_mlock(m, end, nend, locked);  // (locked or not as the area, as Linux's VM_LOCKED goes with it)
}

// [old, old + olen) (one mapping, olen <= nlen) moved to a new range of nlen: naddr with MREMAP_FIXED (free now),
// else free room (naddr a hint for MREMAP_DONTUNMAP). The new address, or -ENOMEM
static int64_t remap_move(mm_t *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr) {
  enum { FIXED = 2, DONTUNMAP = 4 };
  vma_t *v = vma_find(m, old);
  int prot = v->prot, vflags = v->flags, locked = v->locked, special = v->special, obj = v->obj != NULL;
  int nowrite = v->nowrite, noexec = v->noexec;
  int hint = (flags & DONTUNMAP) && naddr && naddr + nlen <= m->mmap_top && !vma_overlaps(m, naddr, naddr + nlen);
  uint64_t dst;
  if (obj) {
    sobj_t *o = v->obj;
    uint64_t ooff = v->obj_off + (old - v->start);
    int skew = 0;
    if (flags & FIXED) { dst = naddr; skew = !obj_lines_up(m, dst, nlen, ooff); }
    else if (hint && obj_lines_up(m, naddr, nlen, ooff)) dst = naddr;
    else {  // at the object's phase, with whole chunks of room (as mmap places a shared mapping)
      uint64_t lead = ooff & (CH - 1), span = (lead + nlen + CH - 1) & ~(CH - 1), g = vma_gap(m, span + CH);
      if (!g) return -ENOMEM;
      dst = ((g + CH - 1) & ~(CH - 1)) + lead;
    }
    struct mount_entry *mount = gm_shared_get(v->shared_mount, !nowrite);
    sobj_get(o);
    vma_add_obj(m, dst, dst + nlen, prot, o, ooff, skew);  // (no page copied: the object's own, wherever mapped)
    vma_t *n = vma_find(m, dst);
    n->locked = locked;
    n->special = special;
    n->shared_mount = mount;
  } else {
    dst = (flags & FIXED) ? naddr : hint ? naddr : vma_gap(m, nlen);
    if (!dst) return -ENOMEM;
    uint64_t rel = old - v->start, off = v->off + rel, guess = v->filesz > rel ? v->filesz - rel : 0;
    if (guess > nlen) guess = nlen;
    uint64_t filesz = v->file ? file_bytes(v->file, off, nlen, guess) : 0;
    // readable and writable while the pages come over (the old ones may be PROT_NONE and still hold
    // data), then the mapping's own protection
    vma_add_x(m, dst, dst + nlen, prot | PROT_READ | PROT_WRITE, vflags, mapped_file_get(v->file), off, filesz, NULL, 0, 0);
    vma_find(m, dst)->special = special;
    for (uint64_t k = 0; k < olen; k += PG) {
      uint64_t *e = pte_walk(m, m->root, old + k, 0);
      if (!e) { k = pte_skip(m, old + k) - old - PG; continue; }
      if (!has_frame(*e)) continue;
      void *to = guest_ptr_locked(m, dst + k, 1);
      if (!to) { unmap_range(m, dst, dst + nlen); vma_cut(m, dst, dst + nlen); return -ENOMEM; }
      memcpy(to, pa_host(*e & PTE_ADDR), PG);  // including a retained PROT_NONE source
    }
    if (prot != (prot | PROT_READ | PROT_WRITE)) vm_mprotect(m, dst, nlen, prot);
    vm_mlock(m, dst, dst + nlen, locked);  // (locked or not as the area, as Linux's VM_LOCKED goes with it)
  }
  vma_find(m, dst)->nowrite = nowrite;
  vma_find(m, dst)->noexec = noexec;
  if (flags & DONTUNMAP) {
    // still mapped, without its pages, and no longer locked (Linux's dontunmap_complete); a shared file's
    // pages no object holds written back first, to come from the file again
    if (!obj) writeback(m, old, old + olen);
    fex_invalidate(m->fex, old, old + olen);
    bt_mm_invalidate(m, old, old + olen);
    unmap_range(m, old, old + olen);
    if (locked) vm_mlock(m, old, old + olen, 0);
  } else if (olen) {
    unmap_range(m, old, old + olen);
    vma_cut(m, old, old + olen);
    if ((special == VMA_VDSO || special == VMA_VDSO_X86 || special == VMA_VDSO_I386) && m->vdso >= old && m->vdso < old + olen)
      m->vdso += dst - old;  // (the signal return code is in it: Linux's vdso_mremap)
  }
  return (int64_t)dst;
}

int64_t vm_mremap(mm_t *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr) {
  return vm_mremap_lim(m, old, olen, nlen, flags, naddr, ~0ull);
}
int64_t vm_mremap_lim(mm_t *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr, uint64_t lim) {
  enum { MAYMOVE = 1, FIXED = 2, DONTUNMAP = 4 };
  if ((flags & ~(MAYMOVE | FIXED | DONTUNMAP)) || (old & (PG - 1))) return -EINVAL;
  if (!mm_range_ok(m, old, olen) || olen > mm_limit(m) - PG || nlen > mm_limit(m) - PG) return -EINVAL;
  olen = PG_ROUND(olen); nlen = PG_ROUND(nlen);
  if (!nlen) return -EINVAL;
  int to = flags & (FIXED | DONTUNMAP);  // a new address: given, or hinted (Linux's checks of it either way)
  if (to && (!mm_range_ok(m, naddr, nlen) || (naddr & (PG - 1)) || !(flags & MAYMOVE) || ((flags & DONTUNMAP) && olen != nlen)))
    return -EINVAL;
  // the program's part of a shared mapping, where mmap added the rest of a chunk to it: that rest goes along
  if (!(flags & DONTUNMAP) && olen) olen = vma_pad_end(m, old + olen) - old;
  if (to && naddr < old + olen && old < naddr + nlen) return -EINVAL;
  vma_t *v = vma_find(m, old);
  if (!v) return -EFAULT;
  int fixedmap = v->special || (v->obj && v->obj->fixed);  // (Linux's VM_DONTEXPAND | VM_PFNMAP)
  if (to || nlen > olen) {  // a new range mapped: moved, or grown
    if (!olen && !v->obj) return -EINVAL;  // (duplicating a private mapping: new memory, not the old)
    if ((flags & DONTUNMAP) && fixedmap) return -EINVAL;
  }
  // what stays of the old mapping in one mapping, else EFAULT (locked and not: two, as Linux's)
  uint64_t keep = olen < nlen ? olen : nlen;
  vma_t *last = v;
  for (; old + keep > last->end; last = last->next)
    if (!remap_continues(last)) return -EFAULT;
  if (nlen > olen) {
    if (fixedmap) return -EFAULT;
    if (v->locked && !lock_room(m, lim, nlen - olen)) return -11;  // (Linux's EAGAIN: within RLIMIT_MEMLOCK, its mlock_future_ok)
  }
  if (!to) {
    if (nlen <= olen) {
      if (nlen < olen) remap_unmap(m, old + nlen, old + olen);
      return (int64_t)old;
    }
    if (olen && last->end == old + olen && old + nlen <= m->mmap_top && !vma_overlaps(m, old + olen, old + nlen)) {
      remap_grow(m, last, old + olen, old + nlen);
      return (int64_t)old;
    }
    if (!(flags & MAYMOVE)) return -ENOMEM;
    return remap_move(m, old, olen, nlen, flags, 0);
  }
  if (flags & FIXED) remap_unmap(m, naddr, naddr + nlen);
  // (an old size of 0 is no overlap: the new range may have covered the old address, as on Linux, EFAULT then)
  if (!vma_find(m, old)) return -EFAULT;
  if (olen > nlen) { remap_unmap(m, old + nlen, old + olen); olen = nlen; }
  return remap_move(m, old, olen, nlen, flags, naddr);
}

// The highest free range of len below mmap_top: the gaps from the top down, the first that fits. Neighbouring
// private allocations stay out of a shared object's partially used chunks: its area's start rounds down and
// its end up to whole chunks. Where the areas below the top abut one another, the search starts below them:
// the floor it reached through them is kept (gap_floor) until a cut frees a page above it.
static uint64_t vma_gap_end(const vma_t *v) { return v->obj ? CH_TRUNC(v->end + CH - 1) : v->end; }
uint64_t vma_gap(mm_t *m, uint64_t len) {
  const uint64_t top = m->mmap_top, low = 0x10000;
  if (top < len + low) return 0;
  uint64_t covered = m->gap_floor && m->gap_top == top ? m->gap_floor : top;  // no page of [covered, top) free
  size_t i = vidx_at(m, covered);  // the gap below area i (or below top for the last ones): [lo, hi)
  if (i < m->nvidx && m->vidx[i]->start < covered) covered = m->vidx[i]->start;
  uint64_t r = 0;
  for (;; i--) {
    uint64_t hi = top;
    if (i < m->nvidx && m->vidx[i]->start < top) hi = m->vidx[i]->start;
    if (covered == hi && i && m->vidx[i - 1]->end >= hi) covered = m->vidx[i - 1]->start;  // (no page free between them)
    if (hi < top && m->vidx[i]->obj) hi = CH_TRUNC(hi);
    // the highest rounded end below it: an object's rounding reaches less than a chunk past its end, so only
    // the areas ending within a chunk of the one before the gap can pass that one's
    uint64_t lo = low;
    if (i) {
      uint64_t near = m->vidx[i - 1]->end;
      for (size_t k = i; k-- && m->vidx[k]->end + CH > near;) {
        uint64_t e = vma_gap_end(m->vidx[k]);
        if (e > lo) lo = e;
      }
    }
    if (hi >= lo && hi - lo >= len) { r = PG_TRUNC(hi - len); break; }
    if (!i || m->vidx[i - 1]->end <= low + len) break;  // (nothing lower can fit)
  }
  m->gap_floor = covered;
  m->gap_top = top;
  return r;
}

// the lowest gap of len in [lo, hi) (MAP_32BIT's; 0: none), an object's chunks kept whole as vma_gap keeps them
uint64_t vma_gap_low(mm_t *m, uint64_t len, uint64_t lo, uint64_t hi) {
  size_t i = vidx_at(m, lo);
  for (size_t k = i; k-- && m->vidx[k]->end + CH > lo;) {
    uint64_t e = vma_gap_end(m->vidx[k]);
    if (e > lo) lo = e;
  }
  for (; i < m->nvidx && m->vidx[i]->start < hi; i++) {
    const vma_t *v = m->vidx[i];
    uint64_t s = v->obj ? CH_TRUNC(v->start) : v->start, e = vma_gap_end(v);
    if (s >= lo && s - lo >= len) break;
    if (e > lo) lo = e;
  }
  return lo < hi && hi - lo >= len ? lo : 0;
}

// write access to a chunk this mm shares: copy it (or take it back when nobody else holds it)
static void cow_break(mm_t *m, uint64_t va16) {
  uint64_t *e;
  uint64_t old = chunk_of(m, va16, &e), pa = old;
  if ((e[0] | e[1] | e[2] | e[3]) & PTE_FEX)
    fex_invalidate(m->fex, va16, va16 + CH);
  bt_mm_invalidate(m, va16, va16 + CH);  // (its blocks name the old frame)
  if (chunk_owners(old) > 1) {
    pa = chunk_alloc();
    memcpy(pa_host(pa), pa_host(old), CH);
    // A compilation may be reading a page of the old frame, which another mm can now write.
    fex_moved(m->fex, va16, va16 + CH);
  }
  for (int k = 0; k < 4; k++) {
    if (!has_frame(e[k]) || (e[k] & PTE_SINGLE)) continue;  // (another chunk's page)
    if (e[k] & PTE_VALID) {
      vma_t *v = vma_find(m, va16 + k * PG);
      e[k] = (pa + k * PG) | program_pte(m, v ? v->prot : PROT_READ, 0);
    } else e[k] = (pa + k * PG) | PTE_SWF;
  }
  tlb_changed_at(m, va16, CH);
  if (pa != old) chunk_put(old);
}

// Make all populated, accessible pages valid together for one fault per 16 KB (m->lock held).
static void chunk_validate(mm_t *m, uint64_t va16) {
  uint64_t *ce = pte_walk(m, m->root, va16, 0);
  if (!ce) return;
  for (int k = 0; k < 4; k++) {
    if (!(ce[k] & PTE_SWF)) continue;
    uint64_t pva = va16 + k * PG;
    vma_t *v = vma_find(m, pva);
    if (!v || !(v->prot & 7)) continue;
    ce[k] = (ce[k] & (PTE_ADDR | PTE_SINGLE)) | program_pte(m, v->prot, (ce[k] & PTE_COW) != 0);
  }
}

// A private mapping's chunk that has nothing yet, as the image's layer's own pages (vm.h) when its
// four pages are exactly those: the file still the image's (sys_fd_layer) and its contents on 16 KB
// pages of their own in the layer (they start on a 16 KB boundary: sys/index.c; zeros after their
// end), the chunk wholly in the area and on one of those pages, and nothing in it past the area's
// file bytes but those zeros. Copy-on-write in the tables whatever the
// area's protection (an mprotect to writable keeps it so): a write copies it (cow_break). 1 if so
// (m->lock held)
static int lay_chunk(mm_t *m, vma_t *v, uint64_t va16) {
  if (!v->file || v->obj || (v->flags & MAP_SHARED) || v->special || va16 < v->start || va16 + CH > v->end) return 0;
  int lfd;
  uint64_t data, size;
  if (v->file->vfd < 0 || sys_fd_layer(v->file->vfd, &lfd, &data, &size) || (data & (CH - 1))) return 0;
  uint64_t rel = va16 - v->start, fo = v->off + rel;
  if (rel >= v->filesz || fo < v->off) return 0;  // (past the area's file bytes, or an offset that wrapped: zeros, read)
  if (fo >= size || ((data + fo) & (CH - 1))) return 0;
  if (rel + CH > v->filesz && v->off + v->filesz < size) return 0;  // (the area's file bytes end before the file: zeros follow them)
  uint64_t len = 0, base = lay_ipa(lfd, &len);
  if (!base || data + fo + CH > len) return 0;  // (a data file shorter than its table says: read, zeros where it ends)
  uint64_t pa16 = base + data + fo, *e = pte_walk(m, m->root, va16, 1);
  // the page read in by the host first: a guest's first touch of a layer page not in the page cache
  // could come back from vcpu_run as an exit of no known reason (3, seen on grafana's cold start).
  // Why Hypervisor.framework fails there is not known: a lone vCPU, outside the sandbox, reading such
  // pages (kicked meanwhile or not) never did.
  (void)*(volatile uint8_t *)pa_host(pa16);
  if (v->prot & PROT_EXEC) sys_icache_invalidate(pa_host(pa16), CH);
  for (int k = 0; k < 4; k++) e[k] = (pa16 + k * PG) | PTE_SWF | PTE_COW;
  ST_ADD(st_lay, 1);
  return 1;
}

// read-ahead for file mappings: the chunks after one just read, while they are in the same area and
// have nothing yet (Linux's fault-around) (m->lock held)
static void fault_around(mm_t *m, vma_t *v, uint64_t va16) {
  if (!v->file || v->obj) return;
  for (int n = 1; n <= 3; n++) {
    uint64_t c = va16 + n * CH;
    if (c + CH > v->end || c - v->start >= v->filesz) return;
    if (chunk_of(m, c, NULL)) return;
    if (!lay_chunk(m, v, c)) {
      uint64_t pa16 = chunk_alloc();
      chunk_populate(m, c, pa16);
    }
    chunk_validate(m, c);
  }
}

// The object offset o's pages are SIGBUS from, Linux's i_size for shmem and files: an anonymous object's size; a
// file's size, rounded to a page, looked up again only for a page at or past the size seen last (at, an object
// offset); none for a device's memory or an object without a size
static uint64_t sobj_limit(sobj_t *o, uint64_t at) {
  if (o->size) return o->size;
  int fd = __atomic_load_n(&o->fd, __ATOMIC_ACQUIRE);
  if (fd < 0 || o->release) return UINT64_MAX;
  int64_t base = sobj_base(o);  // (file offset = object offset + base)
  uint64_t seen = __atomic_load_n(&o->size_seen, __ATOMIC_RELAXED);
  if ((int64_t)at + base < (int64_t)seen) return (uint64_t)((int64_t)seen - base);
  struct stat st;
  if (sys_fd_fstat(fd, &st) || !S_ISREG(st.st_mode)) return UINT64_MAX;
  seen = PG_ROUND((uint64_t)st.st_size);
  __atomic_store_n(&o->size_seen, seen, __ATOMIC_RELAXED);
  return (int64_t)seen - base > 0 ? (uint64_t)((int64_t)seen - base) : 0;
}

// Make va present and, for a write, writable. Keep m->lock until the caller finishes with the frame.
int fault_in_locked(mm_t *m, uint64_t va, int write) {
  if (va >= mm_limit(m)) return -EFAULT;
  int r = -EFAULT;
  vma_t *v = vma_find(m, va);
  if (!v || !(v->prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) || (write && !(v->prot & PROT_WRITE))) goto out;
  uint64_t va16 = CH_TRUNC(va);
  uint64_t *e = pte_walk(m, m->root, va, 1);
  if ((*e & PTE_SINGLE) || (v->obj && v->skew)) {
    // A private replacement already has its own exclusive frame. A skew shared view
    // takes a reference to the object's actual 4 KB page on first touch.
    if (!has_frame(*e)) {
      uint64_t o = v->obj_off + (PG_TRUNC(va) - v->start);
      if (o >= sobj_limit(v->obj, o)) { r = FAULT_SIGBUS; goto out; }
      uint64_t pa16 = sobj_chunk(v->obj, o / CH);
      __atomic_add_fetch(refs(pa16), 1, __ATOMIC_SEQ_CST);  // (a reference a page: unmap_range puts it)
      *e = (pa16 + (o & (CH - 1))) | PTE_SINGLE | PTE_SWF;
    }
    if (!(*e & PTE_VALID)) *e = (*e & (PTE_ADDR | PTE_SINGLE)) | program_pte(m, v->prot, 0);
    r = 0;
    goto out;
  }
  if (v->obj) {  // a shared object's page: the object's chunk, never copied
    if (!has_frame(*e)) {
      uint64_t o16 = v->obj_off + (va16 - v->start), lim = sobj_limit(v->obj, v->obj_off + (PG_TRUNC(va) - v->start));
      if (v->obj_off + (PG_TRUNC(va) - v->start) >= lim) { r = FAULT_SIGBUS; goto out; }
      uint64_t pa16 = sobj_chunk(v->obj, o16 / CH);
      if (!chunk_of(m, va16, NULL)) __atomic_add_fetch(refs(pa16), 1, __ATOMIC_SEQ_CST);
      if (v->obj->fd < 0 && !v->obj->fixed) {  // shmem: each guest page becomes resident on its own first touch
        *e = (pa16 + (PG_TRUNC(va) - va16)) | PTE_SWF;
      } else {
        uint64_t *ce = pte_walk(m, m->root, va16, 1);
        for (int k = 0; k < 4; k++)  // (the chunk's pages of this area, those before the object's end)
          if (!has_frame(ce[k]) && vma_find(m, va16 + k * PG) == v && o16 + k * PG < lim) ce[k] = (pa16 + k * PG) | PTE_SWF;
      }
    }
    if (!(*e & PTE_VALID)) *e = (*e & PTE_ADDR) | program_pte(m, v->prot, 0);
    chunk_validate(m, va16);
    r = 0;
    goto out;
  }
  int fresh = !has_frame(*e);
  if (fresh) {
    uint64_t pa16 = chunk_of(m, va16, NULL);
    if (!pa16 && !write && lay_chunk(m, v, va16)) {}  // the layer's pages themselves
    else {
      if (!pa16) pa16 = chunk_alloc();
      else if (chunk_owners(pa16) > 1) { cow_break(m, va16); pa16 = chunk_of(m, va16, NULL); }  // shared: copy before writing new pages
      chunk_populate(m, va16, pa16);
      if (!has_frame(*e)) goto out;
    }
  }
  if (write) {  // a sole owner may still have write-protected PTEs
    uint64_t pa16 = chunk_of(m, va16, NULL);
    if ((*e & PTE_COW) || chunk_owners(pa16) > 1) cow_break(m, va16);
  }
  if (!(*e & PTE_VALID)) *e = (*e & PTE_ADDR) | program_pte(m, v->prot, (*e & PTE_COW) != 0);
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
  c->membarrier = p->membarrier;  // (membarrier's registrations: a fork's too, as Linux's)
  pthread_mutex_lock(&p->lock);
  c->x86 = p->x86;
  if ((c->execfile = p->execfile)) __atomic_add_fetch(&c->execfile->refs, 1, __ATOMIC_RELAXED);
  memcpy(c->auxv, p->auxv, sizeof c->auxv);
  c->blobs = p->blobs;
  vma_t **tail = &c->vmas;
  vidx_reserve(c, p->nvidx);
  for (vma_t *v = p->vmas; v; v = v->next) {
    vma_t *n = malloc(sizeof *n);
    *n = *v;
    vma_hold(n);
    n->next = NULL;
    n->locked = 0;  // (a fork's memory is not locked: Linux's)
    *tail = n;
    tail = &n->next;
    c->vidx[c->nvidx++] = n;
  }
  int anywipe = 0;  // (MADV_WIPEONFORK somewhere: each page's area looked at, else not)
  for (vma_t *v = p->vmas; v && !anywipe; v = v->next) anywipe = v->wipe;
  for (vma_t *v = p->vmas; v; v = v->next) {
    if (v->wipe) continue;  // (zero-filled in the child: no pages of the parent's)
    for (uint64_t va16 = CH_TRUNC(v->start); va16 < v->end; va16 += CH) {
      uint64_t *e;
      uint64_t pa16 = chunk_of(p, va16, &e);
      if (!e) { va16 = pte_skip(p, va16) - CH; continue; }  // no table here: as far as one is missing
      for (int k = 0; k < 4; k++) {  // this area's independent pages
        uint64_t va = va16 + k * PG;
        if (va < v->start || va >= v->end || !(e[k] & PTE_SINGLE) || !has_frame(e[k])) continue;
        uint64_t entry = e[k], frame = entry & PTE_ADDR;
        if (v->flags & MAP_SHARED) __atomic_add_fetch(refs(frame), 1, __ATOMIC_SEQ_CST);
        else {  // a replacement beside a pinned page, kept exclusive even through fork
          uint64_t cp = chunk_alloc();
          memcpy(pa_host(cp), pa_host(frame), PG);
          entry = (entry & ~PTE_ADDR) | cp;
        }
        *pte_walk(c, c->root, va, 1) = entry;
      }
      if (!pa16 || chunk_of(c, va16, NULL)) continue;  // nothing there, or done for a neighbouring area
      int kept = !anywipe;  // (a chunk whose pages are all wiped ones: nothing of it in the child, no reference)
      for (int k = 0; k < 4 && !kept; k++) {
        vma_t *pv = has_frame(e[k]) && !(e[k] & PTE_SINGLE) ? vma_find(p, va16 + k * PG) : NULL;
        kept = pv && !pv->wipe;
      }
      if (!kept) continue;
      int sharedmap = 0;  // (MAP_SHARED chunks stay shared even during a host read)
      for (int k = 0; k < 4; k++) if (has_frame(e[k]) && !(e[k] & PTE_SINGLE)) {
        vma_t *pv = vma_find(p, va16 + k * PG);
        if (pv && (pv->flags & MAP_SHARED)) sharedmap = 1;
      }
      if (chunk_pinned(pa16) && !sharedmap) {  // the host kernel may write this chunk any moment: the child gets its copy now
        uint64_t cp = chunk_alloc();
        memcpy(pa_host(cp), pa_host(pa16), CH);
        uint64_t *ce = pte_walk(c, c->root, va16, 1);
        for (int k = 0; k < 4; k++) {
          if (!has_frame(e[k]) || (e[k] & PTE_SINGLE)) continue;
          vma_t *pv = vma_find(p, va16 + k * PG);
          if (anywipe && pv && pv->wipe) continue;  // (a neighbour's wiped page: none in the child)
          ce[k] = (cp + k * PG) | ((e[k] & PTE_VALID) ? program_pte(c, pv->prot, 0) : PTE_SWF);
        }
        continue;
      }
      if (!is_lay(pa16)) __atomic_add_fetch(refs(pa16), 1, __ATOMIC_SEQ_CST);  // (a layer's counts no references)
      uint64_t *ce = pte_walk(c, c->root, va16, 1);
      for (int k = 0; k < 4; k++) {
        if (!has_frame(e[k]) || (e[k] & PTE_SINGLE)) continue;  // (independent pages: above)
        if (!sharedmap) e[k] |= PTE_COW | ((e[k] & PTE_VALID) ? PTE_AP_RO : 0);
        if (anywipe) {  // (a neighbour's wiped page: none in the child)
          vma_t *pv = v->start <= va16 + k * PG && va16 + k * PG < v->end ? v : vma_find(p, va16 + k * PG);
          if (pv && pv->wipe) continue;
        }
        ce[k] = e[k] & ~PTE_FEX;  // the child has its own translation cache
      }
    }
  }
  c->brk_base = p->brk_base; c->brk_cur = p->brk_cur; c->mmap_top = p->mmap_top; c->vdso = p->vdso;
  tlb_changed(p);
  pthread_mutex_unlock(&p->lock);
  return c;
}

void mm_put(mm_t *m) {
  if (__atomic_sub_fetch(&m->users, 1, __ATOMIC_SEQ_CST)) return;
  aio_mm_gone(m);
  if (m->execfile && !__atomic_sub_fetch(&m->execfile->refs, 1, __ATOMIC_ACQ_REL)) {
    sys_fd_close(m->execfile->fd); free(m->execfile);
  }
  writeback(m, 0, VA_SIZE);
  fex_destroy(m->fex);
  bt_mm_destroy(m);
  for (size_t k = 0; k < m->njit; k++) chunk_put(m->jit_chunks[k]);
  free(m->jit_chunks);
  for (vma_t *v = m->vmas; v;) { vma_t *n = v->next; unmap_range(m, v->start, v->end); vma_release(v); free(v); v = n; }
  free(m->vidx);
  for (size_t k = 0; k < m->ntables; k++) chunk_put(m->tables[k]);
  free(m->tables);
  pthread_mutex_destroy(&m->lock);
  asid_give(m);
  free(m);
}

// neighbours alike in every respect but their range become one area again: a JIT flipping the
// protection of its code page by page would otherwise grow the list without end. The areas from the one
// before start to the last starting at or before end, compacted in one pass.
static void vma_merge(mm_t *m, uint64_t start, uint64_t end) {
  m->last_vma = NULL;
  size_t w = vidx_at(m, start);  // the area kept so far
  if (w) w--;
  if (w >= m->nvidx) return;
  size_t r = w + 1;
  for (; r < m->nvidx; r++) {
    vma_t *v = m->vidx[w], *n = m->vidx[r];
    if (n->start > end) break;
    if (v->end >= start && vma_continues(v) && !v->special && !n->special) {
      v->end = n->end;
      v->pad = n->pad;
      v->next = n->next;
      free(n);  // (no file, no object: vma_continues)
      continue;
    }
    m->vidx[++w] = n;
  }
  memmove(&m->vidx[w + 1], &m->vidx[r], (m->nvidx - r) * sizeof *m->vidx);
  m->nvidx -= r - (w + 1);
}

// every page of [addr, end) in some area, else ENOMEM
static int64_t vma_covered(mm_t *m, uint64_t addr, uint64_t end, int prot) {
  uint64_t covered = addr;
  for (vma_t *v = vma_from(m, addr); v && covered < end; v = v->next) {
    if (v->start > covered) return -ENOMEM;
    if (v->noexec && (prot & PROT_EXEC)) return -EACCES;
    if ((v->special == VMA_VVAR || v->nowrite) && (prot & PROT_WRITE)) return -EACCES;  // (Linux's VM_MAYWRITE unset)
    covered = v->end;
  }
  return covered < end ? -ENOMEM : 0;
}

// the areas of [addr, end) (every page in one), split at its edges: the index of the first; the last is the
// last starting before end
static size_t vma_isolate(mm_t *m, uint64_t addr, uint64_t end) {
  size_t i = vidx_at(m, addr);
  vma_t *v = m->vidx[i];
  if (v->start < addr) { vma_split(m, v, addr); i++; }
  vma_t *last = m->vidx[vidx_at(m, end - 1)];
  if (last->end > end) vma_split(m, last, end);
  return i;
}

int64_t vm_mprotect(mm_t *m, uint64_t addr, uint64_t len, int prot) {
  if (addr & (PG - 1)) return -EINVAL;
  if (!mm_range_ok(m, addr, len)) return -ENOMEM;
  if (!len) return 0;
  uint64_t end = PG_ROUND(addr + len);
  int64_t err = vma_covered(m, addr, end, prot);
  if (err) return err;
  prot &= 7;
  // the areas split at the edges, their protection changed in place, and translations of the range dropped
  fex_invalidate(m->fex, addr, end);
  bt_mm_invalidate(m, addr, end);
  for (size_t i = vma_isolate(m, addr, end); i < m->nvidx && m->vidx[i]->start < end; i++) m->vidx[i]->prot = prot;
  vma_merge(m, addr, end);
  // the entries: no cache maintenance here (as on Linux, code writers clean caches themselves)
  for (uint64_t va = addr; va < end; va += PG) {
    uint64_t *e = pte_walk(m, m->root, va, 0);
    if (!e) { va = pte_skip(m, va) - PG; continue; }  // no table here: as far as one is missing
    if (!(*e & PTE_VALID)) continue;
    tlb_changed_at(m, va, PG);
    if (!prot) { *e = (*e & (PTE_ADDR | PTE_COW | PTE_SINGLE)) | PTE_SWF; continue; }
    *e = (*e & (PTE_ADDR | PTE_SINGLE)) | program_pte(m, prot, (*e & PTE_COW) != 0);
  }
  return 0;
}

// mlock's, munlock's: the areas of [addr, end) (page-aligned) marked locked or not, split at its edges as
// mprotect splits them; every page of it in some area, else ENOMEM (and nothing changed)
int64_t vm_mlock(mm_t *m, uint64_t addr, uint64_t end, int lock) {
  if (addr >= end) return 0;
  if (vma_covered(m, addr, end, 0)) return -ENOMEM;
  for (size_t i = vma_isolate(m, addr, end); i < m->nvidx && m->vidx[i]->start < end; i++) m->vidx[i]->locked = lock;
  vma_merge(m, addr, end);
  return 0;
}
void vm_mlock_all(mm_t *m, int lock) {
  for (vma_t *v = m->vmas; v; v = v->next) v->locked = lock;
  if (m->vmas) vma_merge(m, 0, VA_SIZE);
}

int64_t vm_brk(mm_t *m, uint64_t want) { return vm_brk_prot(m, want, PROT_READ | PROT_WRITE); }
// prot: the new pages' (personality's READ_IMPLIES_EXEC: executable too, as Linux's data default)
int64_t vm_brk_prot(mm_t *m, uint64_t want, int prot) {
  if (want < m->brk_base || want > mm_limit(m)) return m->brk_cur;
  uint64_t old_end = PG_ROUND(m->brk_cur), new_end = PG_ROUND(want);
  if (new_end > old_end) {
    if (vma_overlaps(m, old_end, new_end)) return m->brk_cur;
    vma_add(m, old_end, new_end, prot, MAP_PRIVATE, -1, 0, 0);
  } else if (new_end < old_end) {
    unmap_range(m, new_end, old_end);
    vma_cut(m, new_end, old_end);
  }
  m->brk_cur = want;
  return want;
}

// One byte per guest page. A reservation can span terabytes. Do not allocate a page table
// or fault in the pages being queried. Copy each batch after releasing the mm lock.
int64_t vm_mincore(mm_t *m, uint64_t start, uint64_t len, uint64_t vec) {
  if (start & (PG - 1)) return -EINVAL;
  if (!mm_range_ok(m, start, len)) return -ENOMEM;
  uint64_t end = start + len;
  while (start < end) {
    uint8_t buf[512];
    size_t n = 0;
    pthread_mutex_lock(&m->lock);
    vma_t *v = vma_find(m, start);
    for (; start < end && n < sizeof buf; start += PG) {
      if (v && start >= v->end) v = v->next;
      if (!v || start < v->start) break;
      uint64_t *e = pte_walk(m, m->root, start, 0);
      // (a private file mapping's page not touched here: the file's, in the Mac's cache as Linux's page cache would
      // have it, resident)
      buf[n++] = (e && has_frame(*e)) || (v->file && start - v->start < v->filesz);
    }
    pthread_mutex_unlock(&m->lock);
    if (!n) return -ENOMEM;
    if (user_write(m, vec, buf, n)) return -EFAULT;
    vec += n;
  }
  return 0;
}

// The page at va as ptrace and /proc/<pid>/mem reach it (Linux's FOLL_FORCE), whatever its area's protection: a
// write to a private area goes to a copy of the program's own, never to the file, and the area stays as protected
// as it was; a shared one is written only where the program may. NULL where Linux says EIO (m->lock held)
static void *force_ptr(mm_t *m, uint64_t va, int write) {
  void *h = guest_ptr_locked(m, va, write);
  if (h || va >= mm_limit(m)) return h;
  vma_t *v = vma_find(m, va);
  if (!v || va < v->start || v->special) return NULL;
  uint64_t va16 = CH_TRUNC(va), *e = pte_walk(m, m->root, va, 1);
  if (v->obj || (v->flags & MAP_SHARED) || (*e & PTE_SINGLE)) {
    if (!has_frame(*e) || (write && (v->flags & MAP_SHARED))) return NULL;
    return (char *)pa_host(*e & PTE_ADDR) + (va & (PG - 1));
  }
  uint64_t pa16 = chunk_of(m, va16, NULL);
  if (!has_frame(*e)) {
    if (!pa16) pa16 = chunk_alloc();
    else if (chunk_owners(pa16) > 1) { cow_break(m, va16); pa16 = chunk_of(m, va16, NULL); }
    chunk_populate(m, va16, pa16);
    if (!has_frame(*e)) return NULL;
  }
  if (write && ((*e & PTE_COW) || chunk_owners(chunk_of(m, va16, NULL)) > 1)) cow_break(m, va16);
  return (char *)pa_host(*e & PTE_ADDR) + (va & (PG - 1));
}
// n bytes at va, within a page, copied so: 0, or -EIO
int mm_force(mm_t *m, uint64_t va, void *buf, size_t n, int write) {
  pthread_mutex_lock(&m->lock);
  char *h = va ? force_ptr(m, va, write) : NULL;
  if (h && !write) memcpy(buf, h, n);
  else if (h) {
    uint64_t *e = pte_walk(m, m->root, va, 0);
    vma_t *v = vma_find(m, va);
    memcpy(h, buf, n);
    if ((v && (v->prot & PROT_EXEC)) || (e && (*e & PTE_FEX))) {  // code: what was made of it goes
      sys_icache_invalidate(h, n);
      if (m->fex) fex_invalidate(m->fex, PG_TRUNC(va), PG_TRUNC(va) + PG);
      bt_mm_invalidate(m, PG_TRUNC(va), PG_TRUNC(va) + PG);
    }
  }
  pthread_mutex_unlock(&m->lock);
  return h ? 0 : -EIO;
}
// /proc/<pid>/pagemap's entries for the n pages from va: present once touched (a file's too, whatever mincore has
// of the Mac's cache)
void mm_pagemap(mm_t *m, uint64_t va, uint64_t n, uint64_t *out) {
  pthread_mutex_lock(&m->lock);
  for (uint64_t k = 0; k < n; k++, va += PG) {
    vma_t *v = vma_find(m, va);
    out[k] = 0;
    if (!v || va < v->start) continue;
    uint64_t *e = pte_walk(m, m->root, va, 0);
    if (!e || !has_frame(*e)) continue;
    out[k] = 1ull << 63;
    if (v->file || v->obj) out[k] |= 1ull << 61;
    if (chunk_owners(*e & PTE_ADDR) == 1) out[k] |= 1ull << 56;
  }
  pthread_mutex_unlock(&m->lock);
}

// MADV_DONTNEED: private anonymous pages read as zero afterwards; the vDSO's and the signal return page read as
// they did (Linux faults its special mapping's pages in again), and [vvar] is refused (VM_PFNMAP's EINVAL)
// msync: Linux's checks (its three flags, MS_ASYNC or MS_SYNC, a page-aligned start; MS_INVALIDATE of a locked
// area EBUSY, a hole ENOMEM), then what is shared written back
int64_t mm_msync(mm_t *m, uint64_t addr, uint64_t len, int flags) {
  if ((flags & ~7) || (addr & (PG - 1)) || ((flags & 1) && (flags & 4))) return -EINVAL;
  uint64_t last = addr + PG_ROUND(len);
  if (last < addr || (len && !PG_ROUND(len))) return -ENOMEM;
  if (last == addr) return 0;
  int64_t r = 0;
  uint64_t at = addr;
  for (vma_t *w = vma_from(m, addr); at < last; w = w->next) {
    if (!w || w->start >= last) { r = -ENOMEM; break; }
    if (w->start > at) r = -ENOMEM;
    if ((flags & 2) && w->locked) return -EBUSY;
    at = w->end;
  }
  writeback(m, addr, last < mm_limit(m) ? last : mm_limit(m));
  return r;
}

// Linux's checks first: advice it knows (no KSM here, so not MADV_MERGEABLE or MADV_UNMERGEABLE), a page-aligned
// start, no wrap; then each area's (MADV_REMOVE a shared mapping's, MADV_DONTNEED, MADV_FREE, MADV_COLD and
// MADV_PAGEOUT none locked or [vvar], MADV_FREE and MADV_WIPEONFORK private anonymous memory's), and a hole ENOMEM
static int64_t madv_area(const vma_t *w, int advice) {
  int anon = !w->file && !w->obj && !(w->flags & MAP_SHARED);
  switch (advice) {
    case 9: return w->locked || (!w->file && !w->obj) ? -EINVAL : !(w->flags & MAP_SHARED) ? -EACCES : 0;  // REMOVE
    case 4: case 8: case 20: case 21:  // DONTNEED, FREE, COLD, PAGEOUT
      if (w->locked || w->special == VMA_VVAR) return -EINVAL;
      return advice == 8 && !anon ? -EINVAL : 0;
    case 24: return w->special == VMA_VVAR ? -EINVAL : 0;  // DONTNEED_LOCKED
    case 18: return w->file || w->obj || (w->flags & MAP_SHARED) ? -EINVAL : 0;  // WIPEONFORK
    default: return 0;
  }
}
int64_t vm_madvise(mm_t *m, uint64_t addr, uint64_t len, int advice) {
  if (!((advice >= 0 && advice <= 4) || (advice >= 8 && advice <= 25 && advice != 12 && advice != 13) ||
        advice == 100 || advice == 101))
    return -EINVAL;
  if ((addr & (PG - 1)) || (len && !PG_ROUND(len)) || addr + PG_ROUND(len) < addr) return -EINVAL;
  if (!len) return 0;
  int64_t hole = 0;
  uint64_t at = addr, last = addr + PG_ROUND(len);
  for (vma_t *w = vma_from(m, addr); at < last; w = w->next) {
    if (!w || w->start >= last) { hole = -ENOMEM; break; }
    if (w->start > at) hole = -ENOMEM;
    int64_t err = madv_area(w, advice);
    if (err) return err;
    at = w->end;
  }
  if ((advice == 18 || advice == 19) && !hole) {  // WIPEONFORK, KEEPONFORK: the areas' mark, split at the range's edges
    for (size_t i = vma_isolate(m, addr, last); i < m->nvidx && m->vidx[i]->start < last; i++) m->vidx[i]->wipe = advice == 18;
    vma_merge(m, addr, last);
  }
  if (advice != 4) return hole;
  fex_invalidate(m->fex, addr, PG_ROUND(addr + len));
  bt_mm_invalidate(m, addr, PG_ROUND(addr + len));
  uint64_t end = PG_ROUND(addr + len);
  vma_t *v = NULL;
  for (uint64_t va = addr; va < end; va += PG) {
    uint64_t nx = pte_skip(m, va);  // (a reservation of terabytes is nearly all without tables)
    if (nx != va) { va = nx - PG; continue; }
    uint64_t *e = pte_walk(m, m->root, va, 0);
    if (!e || !has_frame(*e)) continue;  // (a page without a frame first: most of a GC's range, and no area to look up)
    if (!v || va < v->start || va >= v->end) v = vma_find(m, va);  // (the same area while the range is in it)
    if (!v) continue;
    if ((v->file && !(v->flags & MAP_SHARED)) || (v->obj && v->obj->fd >= 0)) {
      // Drop private copies so the next fault reads the file again. A shared
      // mapping gives up just its PTEs: the object keeps the file's contents.
      uint64_t to = v->end < end ? v->end : end;
      unmap_range(m, va, to);
      va = to - PG;
      continue;
    }
    if (v->flags & MAP_SHARED) continue;
    if (!(*e & PTE_SINGLE) && chunk_owners(*e & PTE_ADDR) > 1) cow_break(m, CH_TRUNC(va));
    if (v->special) pages_init(v, va, *e & PTE_ADDR, PG);  // (no file behind it: it cannot fail)
    else memset(pa_host(*e & PTE_ADDR), 0, PG);
  }
  return hole;
}

// a shared mapping that may write host fd h's file, in any process (Linux's mapping_writably_mapped: F_SEAL_WRITE's
// EBUSY): one not made unable to (vma_t's nowrite), whatever its protection now
int file_shared_writable(int h) {
  struct stat st;
  if (sys_fd_fstat(h, &st)) return 0;
  int hit = 0;
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC && !hit; i++) {
    mm_t *m = procs[i] && !procs[i]->zombie ? procs[i]->mm : NULL;
    if (!m) continue;
    pthread_mutex_lock(&m->lock);
    for (vma_t *v = m->vmas; v && !hit; v = v->next)
      hit = v->obj && (v->flags & 3) == MAP_SHARED && !v->nowrite && v->obj->ino == (uint64_t)st.st_ino && v->obj->dev == (uint64_t)st.st_dev;
    pthread_mutex_unlock(&m->lock);
  }
  pthread_mutex_unlock(&proc_lock);
  return hit;
}

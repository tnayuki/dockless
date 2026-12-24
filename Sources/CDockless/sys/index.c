// An image as dockless maps it. A chain (the image's layers up to one, named by Docker's chain
// ID) is a table: canonical guest path → the stat Linux gives, a symlink's target, a directory's
// children, and where a file's contents are: in which layer's data file, at what offset. A layer's
// data file (layers/<diffID>) holds the contents of the files that layer added, once, whatever chains
// use it; a chain's table (chains/<chainID>) is metadata only. A container reads its image's top
// chain as its lower layer (sys/overlay.c).
// The files are this Mac's dockless's alone: structs are read as they lie, nothing is portable.
// (docs/storage.md, "The lower layer", says what they hold; the structs here and in sys.h are the authority.)
#include "sys.h"
#include <dockless.h>
#include <dockless_testing.h>
#include <fts.h>
#include <time.h>
#include <bzlib.h>
#include <compression.h>
#include <zlib.h>
#include <zstd.h>
#include <CommonCrypto/CommonDigest.h>
#include <copyfile.h>
#include <sys/clonefile.h>

#define IDX_MAGIC 0x3558444958444b44ull  // "DKXDIX5": 5 added extended attributes, 4 was 0.3–0.5's, 3 0.2's (none read)
#define NOBLOB 0xffffffffu
// A layer's data file as one a guest can map in place: a header of LAYER_HDR bytes (LAYER_MAGIC, then
// zeros), then the files' contents. Those of a file likely to be mapped (any ELF file, and any of 1 MB
// or more: a JVM's modules, ICU's data) have 16 KB pages (the host's) to themselves, zeros after them
// to the end of the last, so a guest page of a mapping can be the layer's page itself (vm/mm.c);
// the rest are packed, 16-byte aligned and never on a 16 KB boundary, so that starting on one says a
// file has its pages to itself. A file guessed wrong is only copied when mapped, as before. The
// magic is the layout's version: 0.2's data files have none (they start with a file's bytes) and are
// not used, a pull writes the layer's again.
#define LAYER_MAGIC 0x3441544144444c44ull  // "DLDDATA4"
#define LAYER_HDR 16384ull
static int lay_paged(uint64_t size, const char *first, size_t n) { return size >= (1u << 20) || (n >= 4 && !memcmp(first, "\177ELF", 4)); }
static int lay_current(int fd) { uint64_t m = 0; return pread(fd, &m, sizeof m, 0) == (ssize_t)sizeof m && m == LAYER_MAGIC; }
// where a layer's data goes as it is read: its new data file, or nowhere when the layer's data is there
// already (another chain has it: offsets come out the same)
struct dsink { int fd, skip; };
static int d_put(struct dsink *s, const void *p, size_t n) { return s->skip || write(s->fd, p, n) == (ssize_t)n ? 0 : -1; }
static int d_zeros(struct dsink *s, uint64_t n) {
  static const char z[4096];
  while (n) { size_t c = n < sizeof z ? (size_t)n : sizeof z; if (d_put(s, z, c)) return -1; n -= c; }
  return 0;
}

// ---- an open table, and the one this process's container reads
struct ix {
  const struct idx_hdr *h;
  size_t size;
  const struct idx_ent *ents;
  const char *strs;
  const uint32_t *buckets, *children;
  const struct idx_blob *blobs;
  const struct idx_xattr *xattrs;  // (NULL: none has any)
  int fd, *bfd;
  uint64_t dev;
};
static struct ix G;

// FNV-1a, then mixed: idx_hash_more carries a prefix's state on (a walk hashes each component once)
uint64_t idx_hash_more(uint64_t st, const char *s, size_t n) {
  for (size_t i = 0; i < n; i++) st = (st ^ (uint8_t)s[i]) * 1099511628211ull;
  return st;
}
static uint64_t ix_mix(uint64_t st) { return st ^ (st >> 29); }
static uint64_t ix_hash(const char *s, size_t n) { return ix_mix(idx_hash_more(IDX_HASH0, s, n)); }

// where a table's layer data files are: beside chains/, in layers/ (a table holding its own: itself)
static int ix_open(struct ix *x, const char *path) {
  memset(x, 0, sizeof *x);
  x->fd = -1;
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) || st.st_size < (off_t)sizeof(struct idx_hdr)) { close(fd); return -1; }
  void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
  if (m == MAP_FAILED) { close(fd); return -1; }
  const struct idx_hdr *h = m;
  if (h->magic != IDX_MAGIC || h->size != (uint64_t)st.st_size) { munmap(m, (size_t)st.st_size); close(fd); return -1; }
  x->h = h; x->size = (size_t)st.st_size; x->fd = fd;
  x->ents = (const void *)((const char *)m + h->entries_off);
  x->strs = (const char *)m + h->strings_off;
  x->buckets = (const void *)((const char *)m + h->buckets_off);
  x->children = (const void *)((const char *)m + h->children_off);
  x->blobs = (const void *)((const char *)m + h->blobs_off);
  x->xattrs = h->xattrs_off ? (const void *)((const char *)m + h->xattrs_off) : NULL;
  x->bfd = calloc(h->nblobs ? h->nblobs : 1, sizeof *x->bfd);
  char dir[PATH_MAX];
  strlcpy(dir, path, sizeof dir);
  char *s = strrchr(dir, '/');
  if (s) *s = 0; else strcpy(dir, ".");
  for (uint32_t i = 0; i < h->nblobs; i++) {
    if (!x->blobs[i].name[0]) { x->bfd[i] = fd; continue; }
    char bp[PATH_MAX];
    snprintf(bp, sizeof bp, "%s/../layers/%s", dir, x->blobs[i].name);
    x->bfd[i] = open(bp, O_RDONLY | O_CLOEXEC);
    if (x->bfd[i] < 0) { for (uint32_t k = 0; k < i; k++) if (x->bfd[k] != fd) close(x->bfd[k]); free(x->bfd); munmap(m, x->size); close(fd); return -1; }
  }
  return 0;
}
static void ix_close(struct ix *x) {
  if (!x->h) return;
  for (uint32_t i = 0; i < x->h->nblobs; i++) if (x->bfd[i] != x->fd) close(x->bfd[i]);
  free(x->bfd);
  munmap((void *)x->h, x->size);
  close(x->fd);
  x->h = NULL;
}
static const struct idx_ent *ix_find_h(const struct ix *x, const char *p, size_t n, uint64_t st) {
  if (!x->h) return NULL;
  uint64_t h = ix_mix(st);
  uint32_t mask = x->h->nbuckets - 1;
  for (uint32_t b = (uint32_t)h & mask;; b = (b + 1) & mask) {
    uint32_t v = x->buckets[b];
    if (!v) return NULL;
    const struct idx_ent *e = &x->ents[v - 1];
    if (e->hash == h && e->path_len == n && !memcmp(x->strs + e->path_off, p, n)) return e;
  }
}
static const struct idx_ent *ix_find(const struct ix *x, const char *p, size_t n) { return ix_find_h(x, p, n, idx_hash_more(IDX_HASH0, p, n)); }
static ssize_t ix_pread(const struct ix *x, const struct idx_ent *e, void *buf, size_t n, uint64_t off) {
  if (off >= (uint64_t)e->st.size || e->blob == NOBLOB) return 0;
  if (n > (uint64_t)e->st.size - off) n = (size_t)((uint64_t)e->st.size - off);
  return pread(x->bfd[e->blob], buf, n, (off_t)(e->data + off));
}

static char ix_path[1024];
void dkl_test_index_close(void) { ix_close(&G); ix_path[0] = 0; }
void sys_set_lower(const char *path) { strlcpy(ix_path, path, sizeof ix_path); }
const char *sys_lower_path(void) { return ix_path[0] ? ix_path : NULL; }
// the layers' directory, for the sandbox to let the engine read (NULL: the table holds its own data)
const char *sys_lower_layers(void) {
  static char d[PATH_MAX];
  if (!G.h) return NULL;
  for (uint32_t i = 0; i < G.h->nblobs; i++) if (G.blobs[i].name[0]) {
    strlcpy(d, ix_path, sizeof d);
    char *s = strrchr(d, '/');
    if (!s) return NULL;
    *s = 0;
    s = strrchr(d, '/');
    if (!s) return NULL;
    strlcpy(s + 1, "layers", sizeof d - (size_t)(s + 1 - d));
    return d;
  }
  return NULL;
}
int idx_setup(void) {
  if (!ix_path[0] || G.h) return 0;
  if (ix_open(&G, ix_path)) return -1;
  struct stat rs;
  G.dev = !stat(root, &rs) ? dev_d2l(rs.st_dev) : 0;
  return 0;
}
// (below a mounted store's place: none of the image's)
const struct idx_ent *idx_find(const char *p, size_t n) { return ov_ntrees && ov_tree_of(p, n) ? NULL : ix_find(&G, p, n); }
const struct idx_ent *idx_find_h(const char *p, size_t n, uint64_t st) { return ov_ntrees && ov_tree_of(p, n) ? NULL : ix_find_h(&G, p, n, st); }
void idx_stat(const struct idx_ent *e, struct lstat *out) { *out = e->st; out->dev = G.dev; }
uint32_t idx_mode(const struct idx_ent *e) { return e->st.mode; }
const char *idx_link(const struct idx_ent *e, size_t *n) { *n = e->link_len; return G.strs + e->link_off; }
const char *idx_name(const struct idx_ent *e, size_t *n) { *n = e->path_len - e->name_off; return G.strs + e->path_off + e->name_off; }
uint32_t idx_nchildren(const struct idx_ent *e) { return e->child_count; }
const struct idx_ent *idx_child(const struct idx_ent *e, uint32_t i) { return &G.ents[G.children[e->child_start + i]]; }
ssize_t idx_pread(const struct idx_ent *e, void *buf, size_t n, uint64_t off) { return ix_pread(&G, e, buf, n, off); }
// where a regular file's contents are, for a mapping to use the layer's pages: its layer's data file
// (an fd of the table's, not to be closed), their offset in it and the file's size; -1 when the entry
// has none, or they are in the table itself (not laid out in pages)
int idx_where(const struct idx_ent *e, int *fd, uint64_t *data, uint64_t *size) {
  if (!G.h || e->blob == NOBLOB || e->blob >= G.h->nblobs || !S_ISREG(e->st.mode) || !G.blobs[e->blob].name[0]) return -1;
  *fd = G.bfd[e->blob]; *data = e->data; *size = (uint64_t)e->st.size;
  return 0;
}

// ---- an entry's extended attributes: records of name, NUL, a uint32_t length (unaligned) and the value,
// in the order the layer gave them, one per name (docs/storage.md, "Extended attributes")
// the next record of xa[0..n) at *at: 1 and its name and value, 0 at the end (or at a record cut short)
static int xa_next(const char *xa, size_t n, size_t *at, const char **name, size_t *nl, const char **v, uint32_t *vl) {
  if (*at >= n) return 0;
  const char *nm = xa + *at, *z = memchr(nm, 0, n - *at);
  if (!z || (size_t)(xa + n - (z + 1)) < 4) return 0;
  uint32_t l;
  memcpy(&l, z + 1, 4);
  if (l > (size_t)(xa + n - (z + 5))) return 0;
  *name = nm; *nl = (size_t)(z - nm); *v = z + 5; *vl = l;
  *at = (size_t)(z + 5 + l - xa);
  return 1;
}
// getxattr(2)'s answer from records: the value's length (n 0: only that), -ERANGE, -ENODATA
static int64_t xa_get(const char *xa, size_t n, const char *name, void *out, size_t cap) {
  size_t at = 0, nl, want = strlen(name);
  const char *nm, *v;
  uint32_t vl;
  while (xa_next(xa, n, &at, &nm, &nl, &v, &vl))
    if (nl == want && !memcmp(nm, name, nl)) {
      if (!cap) return vl;
      if (vl > cap) return -34;
      memcpy(out, v, vl);
      return vl;
    }
  return -61;
}
// listxattr(2)'s: the names, each NUL-terminated (cap 0: their size), -ERANGE
static int64_t xa_list(const char *xa, size_t n, char *out, size_t cap) {
  size_t at = 0, nl, used = 0;
  const char *nm, *v;
  uint32_t vl;
  while (xa_next(xa, n, &at, &nm, &nl, &v, &vl)) {
    if (cap && used + nl + 1 > cap) return -34;
    if (cap) memcpy(out + used, nm, nl + 1);
    used += nl + 1;
  }
  return (int64_t)used;
}
static const char *ix_xattrs(const struct ix *x, const struct idx_ent *e, size_t *n) {
  if (!x->xattrs) { *n = 0; return NULL; }
  const struct idx_xattr *a = &x->xattrs[e - x->ents];
  *n = a->len;
  return x->strs + a->off;
}
int64_t idx_getxattr(const struct idx_ent *e, const char *name, void *out, size_t n) {
  size_t l;
  const char *xa = ix_xattrs(&G, e, &l);
  return xa_get(xa, l, name, out, n);
}
int64_t idx_listxattr(const struct idx_ent *e, char *out, size_t n) {
  size_t l;
  const char *xa = ix_xattrs(&G, e, &l);
  return xa_list(xa, l, out, n);
}
// a copy-up's: the image entry's attributes onto the store's inode, each tried (0, or the first error)
static int xa_up(const char *xa, size_t n, nstore *s, uint64_t ino) {
  size_t at = 0, nl;
  const char *nm, *v;
  uint32_t vl;
  char name[256];
  int first = 0;
  while (xa_next(xa, n, &at, &nm, &nl, &v, &vl)) {
    if (nl >= sizeof name) continue;
    memcpy(name, nm, nl + 1);
    int r = ns_setxattr(s, ino, name, v, vl, 0);
    if (r && !first) first = r;
  }
  return first;
}
// records as ns_make_x takes them, pointing into xa (a name of 256 bytes or more left out, as xa_up leaves it):
// 0 and *xs (the caller's to free; NULL for none), or -ENOMEM
static int xa_array(const char *xa, size_t n, struct ns_xattr **xs, size_t *count) {
  size_t at = 0, nl, k = 0;
  const char *nm, *v;
  uint32_t vl;
  *xs = NULL; *count = 0;
  while (xa_next(xa, n, &at, &nm, &nl, &v, &vl)) k++;
  if (!k) return 0;
  struct ns_xattr *a = malloc(k * sizeof *a);
  if (!a) return -12;
  for (at = 0, k = 0; xa_next(xa, n, &at, &nm, &nl, &v, &vl);)
    if (nl && nl < 256) a[k++] = (struct ns_xattr){nm, v, vl};
  *xs = a; *count = k;
  return 0;
}
// a copy-up's: the image entry's attributes, for ns_make_x to set with the entry
int idx_xattrs(const struct idx_ent *e, struct ns_xattr **xs, size_t *n) {
  size_t l;
  const char *xa = ix_xattrs(&G, e, &l);
  return xa_array(xa, l, xs, n);
}

// ---- a table being made: entries by path (a deleted one keeps its slot, mode 0), strings, layers
static unsigned tmp_seq(void);
struct bent { struct idx_ent e; int layer; struct idx_xattr xa; };
struct ixb {
  struct bent *ents; size_t n, cap;
  char *strs; size_t sl, scap;
  uint32_t *bk; uint32_t nb;
  struct idx_blob *blobs; uint32_t nblobs;
  uint64_t next_ino;
};
static uint32_t b_str(struct ixb *b, const char *s, size_t n) {
  if (b->sl + n + 1 > b->scap) { b->scap = (b->sl + n + 1) * 2; b->strs = realloc(b->strs, b->scap); }
  memcpy(b->strs + b->sl, s, n);
  b->strs[b->sl + n] = 0;
  uint32_t off = (uint32_t)b->sl;
  b->sl += n + 1;
  return off;
}
static void b_rehash(struct ixb *b, uint32_t nb) {
  free(b->bk);
  b->nb = nb;
  b->bk = calloc(nb, sizeof *b->bk);
  for (size_t i = 0; i < b->n; i++)
    for (uint32_t k = (uint32_t)b->ents[i].e.hash & (nb - 1);; k = (k + 1) & (nb - 1))
      if (!b->bk[k]) { b->bk[k] = (uint32_t)i + 1; break; }
}
static struct bent *b_get(struct ixb *b, const char *p, size_t n) {  // (deleted ones too)
  if (!b->nb) return NULL;
  uint64_t h = ix_hash(p, n);
  for (uint32_t k = (uint32_t)h & (b->nb - 1);; k = (k + 1) & (b->nb - 1)) {
    uint32_t v = b->bk[k];
    if (!v) return NULL;
    struct bent *x = &b->ents[v - 1];
    if (x->e.hash == h && x->e.path_len == n && !memcmp(b->strs + x->e.path_off, p, n)) return x;
  }
}
static struct bent *b_live(struct ixb *b, const char *p, size_t n) { struct bent *x = b_get(b, p, n); return x && x->e.st.mode ? x : NULL; }
// the entry for p, made if new (its slot reused if deleted)
static struct bent *b_put(struct ixb *b, const char *p, size_t n) {
  struct bent *x = b_get(b, p, n);
  if (x) return x;
  if ((b->n + 1) * 2 > b->nb) b_rehash(b, b->nb ? b->nb * 2 : 1024);
  if (b->n == b->cap) { b->cap = b->cap ? b->cap * 2 : 4096; b->ents = realloc(b->ents, b->cap * sizeof *b->ents); }
  x = &b->ents[b->n];
  memset(x, 0, sizeof *x);
  x->e.hash = ix_hash(p, n);
  x->e.path_off = b_str(b, p, n);
  x->e.path_len = (uint32_t)n;
  size_t sl = n;
  while (sl && p[sl - 1] != '/') sl--;
  x->e.name_off = n == 1 ? 1 : (uint32_t)sl;
  x->e.blob = NOBLOB;
  for (uint32_t k = (uint32_t)x->e.hash & (b->nb - 1);; k = (k + 1) & (b->nb - 1))
    if (!b->bk[k]) { b->bk[k] = (uint32_t)b->n + 1; break; }
  b->n++;
  return x;
}
static void b_free(struct ixb *b) { free(b->ents); free(b->strs); free(b->bk); free(b->blobs); memset(b, 0, sizeof *b); }
// what p holds, and everything below it, gone (only what layers before before_layer put there, when >= 0)
static void b_delete_below(struct ixb *b, const char *p, size_t n, int self, int before_layer) {
  for (size_t i = 0; i < b->n; i++) {
    struct bent *x = &b->ents[i];
    if (!x->e.st.mode || (before_layer >= 0 && x->layer >= before_layer)) continue;
    const char *xp = b->strs + x->e.path_off;
    size_t xl = x->e.path_len;
    int under = n == 1 ? xl > 1 : xl > n && !memcmp(xp, p, n) && xp[n] == '/';
    if (under || (self && xl == n && !memcmp(xp, p, n))) x->e.st.mode = 0;
  }
}
static int ino_cmp(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
// the table, written at out (its live entries; each directory's children found by path)
static int b_write(struct ixb *b, const char *out) {
  size_t live = 0;
  for (size_t i = 0; i < b->n; i++) if (b->ents[i].e.st.mode) live++;
  struct idx_ent *ents = calloc(live ? live : 1, sizeof *ents);
  struct idx_xattr *xas = calloc(live ? live : 1, sizeof *xas);
  int any_xa = 0;
  live = 0;
  for (size_t i = 0; i < b->n; i++) if (b->ents[i].e.st.mode) { xas[live] = b->ents[i].xa; any_xa |= xas[live].len != 0; ents[live++] = b->ents[i].e; }
  uint32_t nb = 16;
  while (nb < live * 2) nb <<= 1;
  uint32_t *bk = calloc(nb, sizeof *bk);
  for (size_t i = 0; i < live; i++)
    for (uint32_t k = (uint32_t)ents[i].hash & (nb - 1);; k = (k + 1) & (nb - 1))
      if (!bk[k]) { bk[k] = (uint32_t)i + 1; break; }
  uint32_t *parent = calloc(live ? live : 1, sizeof *parent), *count = calloc(live ? live : 1, sizeof *count), *dirs = calloc(live ? live : 1, sizeof *dirs);
  for (size_t i = 0; i < live; i++) {
    if (ents[i].path_len == 1) continue;
    size_t pl = ents[i].name_off > 1 ? ents[i].name_off - 1 : 1;
    const char *pp = b->strs + ents[i].path_off;
    uint64_t h = ix_hash(pp, pl);
    for (uint32_t k = (uint32_t)h & (nb - 1);; k = (k + 1) & (nb - 1)) {
      uint32_t v = bk[k];
      if (!v) break;
      if (ents[v - 1].hash == h && ents[v - 1].path_len == pl && !memcmp(b->strs + ents[v - 1].path_off, pp, pl)) { parent[i] = v; break; }
    }
    if (parent[i]) { count[parent[i] - 1]++; if (S_ISDIR(ents[i].st.mode)) dirs[parent[i] - 1]++; }
  }
  // a file's links: the entries left that share its inode
  uint64_t *inos = malloc((live ? live : 1) * sizeof *inos);
  size_t ni = 0;
  for (size_t i = 0; i < live; i++) if (S_ISREG(ents[i].st.mode) && ents[i].st.nlink > 1) inos[ni++] = ents[i].st.ino;
  if (ni) {
    qsort(inos, ni, sizeof *inos, ino_cmp);
    for (size_t i = 0; i < live; i++) {
      if (!S_ISREG(ents[i].st.mode) || ents[i].st.nlink <= 1) continue;
      uint64_t *f = bsearch(&ents[i].st.ino, inos, ni, sizeof *inos, ino_cmp);
      size_t lo = (size_t)(f - inos), hi = lo;
      while (lo && inos[lo - 1] == ents[i].st.ino) lo--;
      while (hi + 1 < ni && inos[hi + 1] == ents[i].st.ino) hi++;
      ents[i].st.nlink = (uint32_t)(hi - lo + 1);
    }
  }
  free(inos);
  uint32_t *children = calloc(live ? live : 1, sizeof *children), at = 0;
  for (size_t i = 0; i < live; i++) {
    ents[i].child_start = at; at += count[i]; ents[i].child_count = 0;
    if (S_ISDIR(ents[i].st.mode)) { ents[i].st.nlink = 2 + dirs[i]; ents[i].st.size = 4096; }  // (as ext4 shows a directory)
    ents[i].st.blocks = S_ISLNK(ents[i].st.mode) ? 0 : (ents[i].st.size + 511) / 512;  // (a short link lives in its inode)
    ents[i].st.blksize = 4096;
  }
  for (size_t i = 0; i < live; i++) if (parent[i]) { struct idx_ent *p = &ents[parent[i] - 1]; children[p->child_start + p->child_count++] = (uint32_t)i; }
  struct idx_hdr h = {.magic = IDX_MAGIC, .nbuckets = nb, .nentries = (uint32_t)live, .nchildren = at, .nblobs = b->nblobs};
  h.entries_off = (sizeof h + 63) & ~63ull;
  h.buckets_off = h.entries_off + live * sizeof *ents;
  h.children_off = h.buckets_off + (uint64_t)nb * sizeof *bk;
  h.blobs_off = h.children_off + (uint64_t)at * sizeof *children;
  h.xattrs_off = any_xa ? h.blobs_off + (uint64_t)b->nblobs * sizeof *b->blobs : 0;
  h.strings_off = h.blobs_off + (uint64_t)b->nblobs * sizeof *b->blobs + (any_xa ? live * sizeof *xas : 0);
  h.size = h.strings_off + b->sl;
  char tmp[PATH_MAX];
  snprintf(tmp, sizeof tmp, "%s.tmp.%d.%u", out, getpid(), tmp_seq());
  FILE *w = fopen(tmp, "wb");
  int ok = w != NULL;
  static const char pad[64];
  if (ok) {
    ok = fwrite(&h, sizeof h, 1, w) == 1 && fwrite(pad, h.entries_off - sizeof h, 1, w) == 1 &&
         (!live || fwrite(ents, sizeof *ents, live, w) == live) && fwrite(bk, sizeof *bk, nb, w) == nb &&
         (!at || fwrite(children, sizeof *children, at, w) == at) && (!b->nblobs || fwrite(b->blobs, sizeof *b->blobs, b->nblobs, w) == b->nblobs) &&
         (!any_xa || fwrite(xas, sizeof *xas, live, w) == live) && (!b->sl || fwrite(b->strs, 1, b->sl, w) == b->sl);
    ok = fclose(w) == 0 && ok;
  }
  free(ents); free(xas); free(bk); free(parent); free(count); free(dirs); free(children);
  if (!ok || rename(tmp, out)) { unlink(tmp); return -1; }
  return 0;
}
// a number for this process's temporary files (pulls and builds run at once in a server)
static unsigned tmp_seq(void) { static unsigned n; return __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED); }
static void b_root(struct ixb *b) {
  b_rehash(b, 1024);
  b->next_ino = 1;
  struct bent *x = b_put(b, "/", 1);
  x->e.st.mode = S_IFDIR | 0755; x->e.st.ino = (1ull << 40) | b->next_ino++; x->layer = -1;
}

int dkl_empty_index(const char *path) {
  struct ix x;
  if (!ix_open(&x, path)) {
    const struct idx_ent *root = x.h->nentries == 1 && !x.h->nblobs && !x.h->nchildren ? ix_find(&x, "/", 1) : NULL;
    int ok = root && root->st.mode == (S_IFDIR | 0755);
    ix_close(&x);
    if (ok) return 0;
  }
  struct ixb b = {0};
  b_root(&b);
  int r = b_write(&b, path);
  b_free(&b);
  return r;
}

// a parent chain's table into b: entries, blobs, the highest inode number
static int b_load(struct ixb *b, const char *parent) {
  struct ix x;
  if (ix_open(&x, parent)) return -1;
  b->blobs = calloc(x.h->nblobs + 1, sizeof *b->blobs);
  memcpy(b->blobs, x.blobs, x.h->nblobs * sizeof *b->blobs);
  b->nblobs = x.h->nblobs;
  b_rehash(b, 1024);
  for (uint32_t i = 0; i < x.h->nentries; i++) {
    const struct idx_ent *e = &x.ents[i];
    struct bent *y = b_put(b, x.strs + e->path_off, e->path_len);
    uint32_t po = y->e.path_off, pl = y->e.path_len, no = y->e.name_off;
    uint64_t hh = y->e.hash;
    y->e = *e;
    y->e.path_off = po; y->e.path_len = pl; y->e.name_off = no; y->e.hash = hh;
    if (e->link_len) y->e.link_off = b_str(b, x.strs + e->link_off, e->link_len);
    size_t xl;
    const char *xa = ix_xattrs(&x, e, &xl);
    y->xa.len = (uint32_t)xl;
    y->xa.off = xl ? b_str(b, xa, xl) : 0;
    y->layer = -1;
    if ((e->st.ino & ((1ull << 40) - 1)) >= b->next_ino) b->next_ino = (e->st.ino & ((1ull << 40) - 1)) + 1;
  }
  ix_close(&x);
  return 0;
}

// ---- a layer's tar on a parent chain: the layer's data file (layers/<diffid>, its files' contents)
// and the chain's table. The tar is read once, decompressed as it is read (gzip or zstd); its digest
// must be diffid.
struct tarin {
  gzFile recipe;  // framing bytes and references to file bodies in layers/<diffID>
  int reading_body;
  int fd, gz, zs, eof, ended;  // ended: the last member or frame read to its end
  int bz, xz;
  unsigned padding;  // xz stream padding, modulo four
  bz_stream b;
  compression_stream x;
  z_stream z;
  ZSTD_DStream *zd;
  ZSTD_inBuffer zin;
  unsigned char in[1 << 16];
  CC_SHA256_CTX sha;
};
static ssize_t tar_read(struct tarin *t, void *buf, size_t n) {  // n bytes of the tar, or fewer at its end
  size_t got = 0;
  while (got < n) {
    ssize_t k;
    if (t->bz) {
      if (t->eof) break;
      if (!t->b.avail_in) {
        ssize_t r = read(t->fd, t->in, sizeof t->in);
        if (!r && t->ended) { t->eof = 1; break; }
        if (r <= 0) return -1;
        t->b.next_in = (char *)t->in;
        t->b.avail_in = (unsigned)r;
      }
      if (t->ended) {
        char *next = t->b.next_in;
        unsigned left = t->b.avail_in;
        BZ2_bzDecompressEnd(&t->b);
        memset(&t->b, 0, sizeof t->b);
        if (BZ2_bzDecompressInit(&t->b, 0, 0) != BZ_OK) { t->bz = 0; return -1; }
        t->b.next_in = next;
        t->b.avail_in = left;
      }
      t->b.next_out = (char *)buf + got;
      t->b.avail_out = (unsigned)(n - got);
      int rc = BZ2_bzDecompress(&t->b);
      if (rc != BZ_OK && rc != BZ_STREAM_END) return -1;
      t->ended = rc == BZ_STREAM_END;
      k = (ssize_t)(n - got - t->b.avail_out);
    } else if (t->xz) {
      if (t->eof) break;
      if (!t->x.src_size) {
        ssize_t r = read(t->fd, t->in, sizeof t->in);
        if (r < 0) return -1;
        if (!r && t->ended) { if (t->padding) return -1; t->eof = 1; break; }
        t->x.src_ptr = t->in;
        t->x.src_size = (size_t)r;
      }
      if (t->ended) {
        while (t->x.src_size && !*t->x.src_ptr) {
          t->x.src_ptr++;
          t->x.src_size--;
          t->padding = (t->padding + 1) & 3;
        }
        if (!t->x.src_size) continue;
        if (t->padding) return -1;
        const uint8_t *next = t->x.src_ptr;
        size_t left = t->x.src_size;
        compression_stream_destroy(&t->x);
        if (compression_stream_init(&t->x, COMPRESSION_STREAM_DECODE, COMPRESSION_LZMA) != COMPRESSION_STATUS_OK) {
          t->xz = 0;
          return -1;
        }
        t->x.src_ptr = next;
        t->x.src_size = left;
      }
      t->x.dst_ptr = (uint8_t *)buf + got;
      t->x.dst_size = n - got;
      size_t before = t->x.src_size;
      compression_status rc = compression_stream_process(&t->x, before ? 0 : COMPRESSION_STREAM_FINALIZE);
      k = (ssize_t)(n - got - t->x.dst_size);
      if (rc == COMPRESSION_STATUS_ERROR || (rc == COMPRESSION_STATUS_OK && !k && before == t->x.src_size)) return -1;
      t->ended = rc == COMPRESSION_STATUS_END;
    } else if (t->zs) {  // zstd: frames one after another, each to its end
      if (t->eof) break;
      if (t->zin.pos == t->zin.size) {
        ssize_t r = read(t->fd, t->in, sizeof t->in);
        if (r < 0) return -1;
        t->zin.src = t->in; t->zin.size = (size_t)r; t->zin.pos = 0;
        if (!r) { if (!t->ended) return -1; t->eof = 1; break; }  // (input over inside a frame: cut short)
      }
      ZSTD_outBuffer o = {(char *)buf + got, n - got, 0};
      size_t zr = ZSTD_decompressStream(t->zd, &o, &t->zin);
      if (ZSTD_isError(zr)) return -1;
      t->ended = zr == 0;
      k = (ssize_t)o.pos;
    } else if (!t->gz) {
      k = read(t->fd, (char *)buf + got, n - got);
      if (k < 0) return -1;
      if (k == 0) break;
    } else {
      if (t->eof) break;
      if (!t->z.avail_in) {
        ssize_t r = read(t->fd, t->in, sizeof t->in);
        if (r < 0) return -1;
        t->z.next_in = t->in; t->z.avail_in = (uInt)r;
        if (!r) { if (!t->ended) return -1; t->eof = 1; break; }  // (input over inside a member: cut short)
      }
      t->z.next_out = (Bytef *)buf + got; t->z.avail_out = (uInt)(n - got);
      int zr = inflate(&t->z, Z_NO_FLUSH);
      k = (ssize_t)((n - got) - t->z.avail_out);
      t->ended = zr == Z_STREAM_END;
      if (zr == Z_STREAM_END) {  // (a concatenated member may follow)
        if (!t->z.avail_in) {  // (the input ran out with the member: more may follow)
          ssize_t r = read(t->fd, t->in, sizeof t->in);
          if (r < 0) return -1;
          t->z.next_in = t->in; t->z.avail_in = (uInt)r;
        }
        if (t->z.avail_in) inflateReset(&t->z);
        else t->eof = 1;
      } else if (zr != Z_OK && zr != Z_BUF_ERROR) return -1;
      else if (zr == Z_BUF_ERROR && !k && t->z.avail_in) return -1;
    }
    if (t->recipe && !t->reading_body && k) {
      uint64_t record[2] = {0, (uint64_t)k};
      if (gzwrite(t->recipe, record, sizeof record) != sizeof record ||
          gzwrite(t->recipe, (char *)buf + got, (unsigned)k) != k) return -1;
    }
    CC_SHA256_Update(&t->sha, (char *)buf + got, (CC_LONG)k);
    got += (size_t)k;
  }
  return (ssize_t)got;
}
static uint64_t tar_num(const char *f, size_t n) {
  if ((unsigned char)f[0] & 0x80) {  // base-256
    uint64_t v = (unsigned char)f[0] & 0x7f;
    for (size_t i = 1; i < n; i++) v = (v << 8) | (unsigned char)f[i];
    return v;
  }
  uint64_t v = 0;
  size_t i = 0;
  while (i < n && (f[i] == ' ' || f[i] == 0)) i++;
  for (; i < n && f[i] >= '0' && f[i] <= '7'; i++) v = v * 8 + (uint64_t)(f[i] - '0');
  return v;
}
// "./a/b/" → "/a/b"; "" or "." → "/"; ".." anywhere: refused
static int tar_path(const char *in, char *out, size_t cap) {
  while (in[0] == '.' && in[1] == '/') in += 2;
  while (*in == '/') in++;
  if (!strcmp(in, ".")) in = "";
  size_t n = (size_t)snprintf(out, cap, "/%s", in);
  if (n >= cap) return -1;
  while (n > 1 && out[n - 1] == '/') out[--n] = 0;
  for (char *s = out; (s = strstr(s, "/..")); s += 3) if (s[3] == '/' || !s[3]) return -1;
  char *w = out;  // "/./" and "//" inside
  for (const char *r = out; *r;) { if (r[0] == '/' && (r[1] == '/' || (r[1] == '.' && (r[2] == '/' || !r[2])))) { r += r[1] == '/' ? 1 : 2; continue; } *w++ = *r++; }
  if (w == out) *w++ = '/';
  *w = 0;
  return 0;
}
static uint64_t dev_linux(uint64_t ma, uint64_t mi) { return ((ma & 0xfff) << 8) | (mi & 0xff) | ((mi & ~0xffull) << 12) | ((ma & ~0xfffull) << 32); }
// the directories above p, made when the tar left them out (root's, 0755)
static void b_parents(struct ixb *b, const char *p, size_t n, int layer, int64_t mtime) {
  for (size_t i = 1; i < n; i++) {
    if (p[i] != '/') continue;
    struct bent *x = b_live(b, p, i);
    if (x) continue;
    x = b_put(b, p, i);
    memset(&x->e.st, 0, sizeof x->e.st);
    x->e.st.mode = S_IFDIR | 0755; x->e.st.ino = (1ull << 40) | b->next_ino++; x->e.st.mtime = x->e.st.atime = x->e.st.ctime = mtime;
    x->e.blob = NOBLOB; x->e.link_len = 0; x->layer = layer; x->xa.len = 0;
  }
}
// Both readers leave the payload to the caller. Layer import hashes the whole
// stream and interprets whiteouts; store extraction applies ownership overrides.
static const char *tar_start(struct tarin *t, int layer) {
  unsigned char magic[10] = {0};
  if (pread(t->fd, magic, sizeof magic, 0) < 0) return "cannot read archive";
  if (!layer && !memcmp(magic, "BZh", 3) && magic[3] >= '1' && magic[3] <= '9' &&
      (!memcmp(magic + 4, "1AY&SY", 6) || !memcmp(magic + 4, "\x17\x72\x45\x38\x50\x90", 6))) {
    if (BZ2_bzDecompressInit(&t->b, 0, 0) != BZ_OK) return "bzip2";
    t->bz = 1;
  } else if (!layer && !memcmp(magic, "\xfd" "7zXZ\0", 6)) {
    if (compression_stream_init(&t->x, COMPRESSION_STREAM_DECODE, COMPRESSION_LZMA) != COMPRESSION_STATUS_OK) return "xz";
    t->xz = 1;
  } else if (magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd) {
    t->zs = 1;
    if (!(t->zd = ZSTD_createDStream()) || ZSTD_isError(ZSTD_initDStream(t->zd))) return "zstd";
  }
  if (magic[0] == 0x1f && magic[1] == 0x8b) { t->gz = 1; if (inflateInit2(&t->z, 15 + 32) != Z_OK) return "zlib"; }
  CC_SHA256_Init(&t->sha);
  return NULL;
}
static void tar_close(struct tarin *t) {
  if (t->bz) BZ2_bzDecompressEnd(&t->b);
  if (t->xz) compression_stream_destroy(&t->x);
  if (t->gz) inflateEnd(&t->z);
  if (t->zd) ZSTD_freeDStream(t->zd);
  if (t->fd >= 0) close(t->fd);
}

struct tar_entry {
  char name[4096], linkname[4096], type;
  uint32_t uid, gid, perm;
  int64_t mtime, mtime_ns;
  uint64_t size, ma, mi;
  char *xa;  // its extended attributes, as a table's entry holds them (xa_next); the caller's to free
  size_t xal, xacap;
  char *xk;  // the names its LIBARCHIVE.xattr records gave, as they are in the key (%-escaped), NUL after each; the caller's to free
  size_t xkl, xkcap;
};
// a record (name, v[0..vl)) after the *n bytes of *xa: 0, or -1 out of memory
static int xa_append(char **xa, size_t *n, size_t *cap, const char *name, size_t nl, const void *v, size_t vl) {
  size_t need = *n + nl + 5 + vl;
  if (need > *cap) {
    char *g = realloc(*xa, need * 2);
    if (!g) return -1;
    *xa = g; *cap = need * 2;
  }
  char *w = *xa + *n;
  memcpy(w, name, nl); w[nl] = 0;
  uint32_t l32 = (uint32_t)vl;
  memcpy(w + nl + 1, &l32, 4);
  if (vl) memcpy(w + nl + 5, v, vl);
  *n = need;
  return 0;
}
// whether a LIBARCHIVE.xattr record of t's had the key's name n[0..nl) (as it is, %-escaped)
static int xa_paired(const struct tar_entry *t, const char *n, size_t nl) {
  size_t at = 0, l;
  const char *nm, *v;
  uint32_t vl;
  while (xa_next(t->xk, t->xkl, &at, &nm, &l, &v, &vl)) if (l == nl && !memcmp(nm, n, nl)) return 1;
  return 0;
}
// the attribute named n[0..nl) taken out of t's (none: nothing)
static void xa_drop(struct tar_entry *t, const char *n, size_t nl) {
  size_t at = 0, l;
  const char *nm, *ov;
  uint32_t ol;
  for (size_t start = 0; xa_next(t->xa, t->xal, &at, &nm, &l, &ov, &ol); start = at)
    if (l == nl && !memcmp(nm, n, nl)) { memmove(t->xa + start, t->xa + at, t->xal - at); t->xal -= at - start; return; }
}
// name = v[0..vl) among t's attributes, in place of one of that name
static int xa_set(struct tar_entry *t, const char *name, size_t nl, const void *v, size_t vl) {
  xa_drop(t, name, nl);
  return xa_append(&t->xa, &t->xal, &t->xacap, name, nl, v, vl);
}
static size_t b64_decode(const char *s, size_t n, unsigned char *out) {  // (stops at the first byte not base64's)
  size_t o = 0;
  uint32_t acc = 0;
  int bits = 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    int d = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52 : c == '+' ? 62 : c == '/' ? 63 : -1;
    if (d < 0) break;
    acc = (acc << 6) | (uint32_t)d;
    if ((bits += 6) >= 8) { bits -= 8; out[o++] = (unsigned char)(acc >> bits); }
  }
  return o;
}
static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
// A PAX record kept as an extended attribute of the entry it comes before (docs/storage.md, "Extended
// attributes"): SCHILY.xattr.<name> (GNU tar's, Go's: the value's bytes) and LIBARCHIVE.xattr.<name>
// (bsdtar's: the name %-escaped, the value base64), and the NTFS metadata Windows layers carry, under
// ntfs-3g's names and in its forms: MSWINDOWS.fileattr (decimal) as system.ntfs_attrib (a little-endian
// uint32), MSWINDOWS.rawsd (a self-relative security descriptor, base64) as system.ntfs_acl (its bytes),
// LIBARCHIVE.creationtime (seconds.fraction since 1970) as system.ntfs_crtime (a little-endian uint64 of
// 100 ns since 1601). One the engine does not keep is left out: a name of 256 bytes or more, one in none of
// Linux's namespaces (a Mac's com.apple.*, which bsdtar writes), a POSIX ACL or another system.* name but
// the NTFS ones (sys_xattr_kept), a value over 64 KB. 1 a record of these, 0 another, -1 out of memory
static int xa_pax(struct tar_entry *t, const char *k, size_t kl, const char *v, size_t vl) {
  char name[256];
  size_t nl = 0;
  unsigned char num[8], *dec = NULL;
  const void *val = v;
  int r = 1;
  if (kl > 13 && !memcmp(k, "SCHILY.xattr.", 13)) {
    if ((nl = kl - 13) >= sizeof name) return 1;
    // bsdtar writes each name twice, LIBARCHIVE.xattr.N and then SCHILY.xattr.N, N %-escaped in both: the
    // one the LIBARCHIVE record decoded is the name (a SCHILY record alone keeps its name as it is)
    if (xa_paired(t, k + 13, nl)) return 1;
    memcpy(name, k + 13, nl);
  } else if (kl > 17 && !memcmp(k, "LIBARCHIVE.xattr.", 17)) {
    if (xa_append(&t->xk, &t->xkl, &t->xkcap, k + 17, kl - 17, NULL, 0)) return -1;
    for (size_t i = 17; i < kl; i++) {
      if (nl + 1 >= sizeof name) return 1;
      int hi, lo;
      if (k[i] == '%' && i + 2 < kl && (hi = hexval(k[i + 1])) >= 0 && (lo = hexval(k[i + 2])) >= 0) { name[nl++] = (char)(hi << 4 | lo); i += 2; }
      else name[nl++] = k[i];
    }
    if (!(dec = malloc(vl + 1))) return -1;
    vl = b64_decode(v, vl, dec); val = dec;
  } else if (kl == 18 && !memcmp(k, "MSWINDOWS.fileattr", 18)) {
    char b[24];
    snprintf(b, sizeof b, "%.*s", (int)(vl < 23 ? vl : 23), v);
    uint32_t a = (uint32_t)strtoul(b, NULL, 10);
    for (int i = 0; i < 4; i++) num[i] = (unsigned char)(a >> (8 * i));
    memcpy(name, "system.ntfs_attrib", nl = 18); val = num; vl = 4;
  } else if (kl == 15 && !memcmp(k, "MSWINDOWS.rawsd", 15)) {
    if (!(dec = malloc(vl + 1))) return -1;
    vl = b64_decode(v, vl, dec); val = dec;
    memcpy(name, "system.ntfs_acl", nl = 15);
  } else if (kl == 23 && !memcmp(k, "LIBARCHIVE.creationtime", 23)) {
    char b[48];
    snprintf(b, sizeof b, "%.*s", (int)(vl < 47 ? vl : 47), v);
    int64_t sec = strtoll(b, NULL, 10), frac = 0;
    char *dot = strchr(b, '.');
    if (dot) { char ns[10] = "000000000"; memcpy(ns, dot + 1, strnlen(dot + 1, 9)); frac = strtoll(ns, NULL, 10); }
    uint64_t nt = (uint64_t)((sec + 11644473600ll) * 10000000ll + (b[0] == '-' ? -frac : frac) / 100);
    for (int i = 0; i < 8; i++) num[i] = (unsigned char)(nt >> (8 * i));
    memcpy(name, "system.ntfs_crtime", nl = 18); val = num; vl = 8;
  } else return 0;
  name[nl] = 0;
  if (strlen(name) == nl && sys_xattr_kept(name) && vl <= 65536 && xa_set(t, name, nl, val, vl)) r = -1;
  free(dec);
  return r;
}
// 1 entry, 0 end, -1 error. PAX and GNU extensions belong to the next entry.
static int tar_next(struct tarin *t, struct tar_entry *entry, int layer, char *err, size_t errlen) {
#define FAIL(reason) do { snprintf(err, errlen, "%s", (reason)); status = -1; goto done; } while (0)
  int status = 0;
  char buf[512];
  char *pax_path = NULL, *pax_link = NULL, *long_name = NULL, *long_link = NULL;
  int64_t pax_mtime = -1, pax_mtime_ns = 0;
  int64_t pax_size = -1, pax_uid = -1, pax_gid = -1;
  char hdr[512];
  int zeros = 0;
  entry->xal = entry->xkl = 0;
  for (;;) {
    ssize_t k = tar_read(t, hdr, 512);
    if (k < 0) FAIL(layer ? "the layer is not a readable tar" : "the archive is not a readable tar");
    if (k == 0) break;  // (the end without its two zero blocks: a writer may leave them out)
    if (k < 512) FAIL("truncated tar (a header cut short)");
    int allzero = 1;
    for (int i = 0; i < 512 && allzero; i++) allzero = !hdr[i];
    if (allzero) { if (++zeros == 2) break; continue; }
    {  // the header's checksum: its bytes, the field itself as spaces (unsigned, or signed as some tars made it)
      long us = 0, ss = 0;
      for (int i = 0; i < 512; i++) { int c = i >= 148 && i < 156 ? ' ' : (unsigned char)hdr[i]; us += c; ss += i >= 148 && i < 156 ? ' ' : (signed char)hdr[i]; }
      long want = (long)tar_num(hdr + 148, 8);
      if (want != us && want != ss) FAIL("not a tar (a header's checksum is wrong)");
    }
    zeros = 0;
    char type = hdr[156];
    uint64_t size = tar_num(hdr + 124, 12);
    if (type == 'x' || type == 'g' || type == 'L' || type == 'K') {  // extended headers: their data names what follows
      if (size > (64u << 20)) FAIL("an extended header too large");
      char *d = malloc(size + 1);
      if (!d || tar_read(t, d, size) != (ssize_t)size) { free(d); FAIL("truncated tar"); }
      d[size] = 0;
      uint64_t padn = (512 - (size & 511)) & 511;
      if (padn && tar_read(t, buf, padn) != (ssize_t)padn) { free(d); FAIL("truncated tar"); }
      if (type == 'L') { free(long_name); long_name = d; continue; }
      if (type == 'K') { free(long_link); long_link = d; continue; }
      for (char *p = d; p < d + size;) {  // "len key=value\n", each record searched within itself
        long len = strtol(p, NULL, 10);
        if (len <= 0 || len > d + size - p) break;
        char *end = p + len;  // (one past its newline)
        char *sp = memchr(p, ' ', (size_t)len);
        char *kv = sp ? sp + 1 : NULL, *eq = kv && kv < end ? memchr(kv, '=', (size_t)(end - kv)) : NULL;
        if (!sp || end[-1] != '\n') break;
        if (!layer && eq && eq - kv >= 11 && !memcmp(kv, "GNU.sparse.", 11)) { free(d); FAIL("unsupported GNU sparse archive entry"); }
        int kept = eq && type == 'x' ? xa_pax(entry, kv, (size_t)(eq - kv), eq + 1, (size_t)(end - 1 - (eq + 1))) : 0;  // (its value's bytes, NULs and all)
        if (kept < 0) { free(d); FAIL("out of memory"); }
        if (!kept && eq && eq < end - 1 && type == 'x') {
          size_t vl = (size_t)(end - 1 - (eq + 1));
          char *v = strndup(eq + 1, vl);
          if (!v) { free(d); FAIL("out of memory"); }
          size_t kl = (size_t)(eq - kv);
          if (kl == 4 && !memcmp(kv, "path", 4)) { free(pax_path); pax_path = v; v = NULL; }
          else if (kl == 8 && !memcmp(kv, "linkpath", 8)) { free(pax_link); pax_link = v; v = NULL; }
          else if (kl == 4 && !memcmp(kv, "size", 4)) pax_size = strtoll(v, NULL, 10);
          else if (kl == 3 && !memcmp(kv, "uid", 3)) pax_uid = strtoll(v, NULL, 10);
          else if (kl == 3 && !memcmp(kv, "gid", 3)) pax_gid = strtoll(v, NULL, 10);
          else if (kl == 5 && !memcmp(kv, "mtime", 5)) { pax_mtime = strtoll(v, NULL, 10); char *dot = strchr(v, '.'); if (dot) { char ns[10] = "000000000"; memcpy(ns, dot + 1, strnlen(dot + 1, 9)); pax_mtime_ns = strtoll(ns, NULL, 10); } }
          free(v);
        }
        p += len;
      }
      free(d);
      continue;
    }
    char *name = entry->name, *linkname = entry->linkname;
    if (pax_path) strlcpy(name, pax_path, sizeof entry->name);
    else if (long_name) strlcpy(name, long_name, sizeof entry->name);
    else if (hdr[345] && !memcmp(hdr + 257, "ustar", 5)) snprintf(name, sizeof entry->name, "%.155s/%.100s", hdr + 345, hdr);
    else snprintf(name, sizeof entry->name, "%.100s", hdr);
    if (pax_link) strlcpy(linkname, pax_link, sizeof entry->linkname);
    else if (long_link) strlcpy(linkname, long_link, sizeof entry->linkname);
    else snprintf(linkname, sizeof entry->linkname, "%.100s", hdr + 157);
    int64_t mtime = pax_mtime >= 0 ? pax_mtime : (int64_t)tar_num(hdr + 136, 12), mtime_ns = pax_mtime >= 0 ? pax_mtime_ns : 0;
    uint32_t uid = pax_uid >= 0 ? (uint32_t)pax_uid : (uint32_t)tar_num(hdr + 108, 8), gid = pax_gid >= 0 ? (uint32_t)pax_gid : (uint32_t)tar_num(hdr + 116, 8);
    uint32_t perm = (uint32_t)tar_num(hdr + 100, 8) & 07777;
    uint64_t ma = tar_num(hdr + 329, 8), mi = tar_num(hdr + 337, 8);
    entry->type = type;
    entry->size = pax_size >= 0 ? (uint64_t)pax_size : size;
    entry->mtime = mtime; entry->mtime_ns = mtime_ns;
    entry->uid = uid; entry->gid = gid; entry->perm = perm;
    entry->ma = ma; entry->mi = mi;
    status = 1;
    break;
  }
done:
  free(pax_path); free(pax_link); free(long_name); free(long_link);
  return status;
#undef FAIL
}

// A Windows layer (hives: not NULL) is C:'s contents under Files/, its registry deltas under Hives/ (written
// into hives, a directory) and Hyper-V isolation's files under UtilityVM/ (left out). Its table holds Files/'s
// tree at /, every name as the layer spells it, owned by root (directories 0755, files 0644: NT's permissions
// are not Linux's); a file that is a PE (MZ) has pages to itself, as an ELF file has, for its sections.
static int dkl_layer_import_as(const char *parent, const char *blob, const char *diffid, const char *out, const char *hives,
                               char *err, size_t errlen);
int dkl_layer_import(const char *parent, const char *blob, const char *diffid, const char *out, char *err, size_t errlen) {
  return dkl_layer_import_as(parent, blob, diffid, out, NULL, err, errlen);
}
int dkl_windows_layer_import(const char *parent, const char *blob, const char *diffid, const char *out, const char *hives, char *err, size_t errlen) {
  return dkl_layer_import_as(parent, blob, diffid, out, hives, err, errlen);
}
// a Windows layer's path as its table holds it: Files/'s under /; 1 for one of the Hives/ (its name in hive),
// -1 for what is left out
static int win_path(char *g, char *hive, size_t n) {
  if (!strncmp(g, "/Files/", 7)) { memmove(g, g + 6, strlen(g + 6) + 1); return 0; }
  if (!strcmp(g, "/Files")) { strcpy(g, "/"); return 0; }
  if (!strncmp(g, "/Hives/", 7) && !strchr(g + 7, '/') && g[7] && g[7] != '.') { strlcpy(hive, g + 7, n); return 1; }
  return -1;
}
// a Windows layer's whiteout of a registry hive (config/SOFTWARE and the like, a profile's NTUSER.DAT): the
// layer has the hive as a delta in Hives/ instead, read over the one below, which is kept
static int win_hive_whiteout(const char *g, const char *base) {
  static const char *const hive[] = {"/Windows/System32/config/.wh.DEFAULT", "/Windows/System32/config/.wh.SAM",
                                     "/Windows/System32/config/.wh.SECURITY", "/Windows/System32/config/.wh.SOFTWARE",
                                     "/Windows/System32/config/.wh.SYSTEM", "/Users/Default/.wh.NTUSER.DAT"};
  if (strncmp(base, ".wh.", 4)) return 0;
  for (size_t i = 0; i < sizeof hive / sizeof *hive; i++) if (!strcasecmp(g, hive[i])) return 1;
  return 0;
}
static void hives_drop(const char *dir) {  // (a directory of files only)
  DIR *d = opendir(dir);
  for (struct dirent *e; d && (e = readdir(d));) if (e->d_type != DT_DIR) unlinkat(dirfd(d), e->d_name, 0);
  if (d) closedir(d);
  rmdir(dir);
}
static int dkl_layer_import_as(const char *parent, const char *blob, const char *diffid, const char *out, const char *hives,
                               char *err, size_t errlen) {
#define FAIL(...) do { snprintf(err, errlen, __VA_ARGS__); goto fail; } while (0)
  int hfd = -1;
  struct ixb b = {0};
  struct tar_entry entry = {0};
  char *buf = NULL;
  struct tarin t;
  memset(&t, 0, sizeof t);
  t.fd = -1;
  struct dsink d = {.fd = -1};
  int r = -1;
  char dpath[PATH_MAX], dtmp[PATH_MAX], ldir[PATH_MAX];
  int have_data = 0;
  char archive[PATH_MAX], staging[PATH_MAX] = {0};
  char hdir[PATH_MAX] = {0};  // the Hives/ read so far, in hives' place once the layer is found whole
  if (strlen(diffid) != 64 || strspn(diffid, "0123456789abcdef") != 64) FAIL("bad diff id");
  // layers/ beside the chains/ that out is in
  strlcpy(ldir, out, sizeof ldir);
  { char *s = strrchr(ldir, '/'); if (!s) FAIL("bad output path"); *s = 0; s = strrchr(ldir, '/'); if (!s) FAIL("bad output path"); strlcpy(s + 1, "layers", sizeof ldir - (size_t)(s + 1 - ldir)); }
  mkdir(ldir, 0700);
  snprintf(dpath, sizeof dpath, "%s/%s", ldir, diffid);
  snprintf(dtmp, sizeof dtmp, "%s.tmp.%d.%u", dpath, getpid(), tmp_seq());
  struct stat dst;
  // another chain has this layer: its data stays, offsets come out the same (0.2's is written again)
  if (!stat(dpath, &dst)) { int k = open(dpath, O_RDONLY | O_CLOEXEC); have_data = d.skip = k >= 0 && lay_current(k); if (k >= 0) close(k); }
  if (!have_data && (d.fd = open(dtmp, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600)) < 0) FAIL("%s: %s", dtmp, strerror(errno));
  { uint64_t m = LAYER_MAGIC; if (d_put(&d, &m, sizeof m) || d_zeros(&d, LAYER_HDR - sizeof m)) FAIL("%s: %s", dtmp, strerror(errno)); }
  if (parent && parent[0] && strcmp(parent, "-")) { if (b_load(&b, parent)) FAIL("%s: unreadable chain", parent); }
  else b_root(&b);
  b.blobs = realloc(b.blobs, (b.nblobs + 1) * sizeof *b.blobs);
  memset(&b.blobs[b.nblobs], 0, sizeof *b.blobs);
  strlcpy(b.blobs[b.nblobs].name, diffid, sizeof b.blobs[b.nblobs].name);
  uint32_t me = b.nblobs++;
  int layer = (int)me;
  if ((t.fd = open(blob, O_RDONLY | O_CLOEXEC)) < 0) FAIL("%s: %s", blob, strerror(errno));
  const char *why = tar_start(&t, 1);
  if (why) FAIL("%s", why);
  // Keep tar headers, whiteouts and padding. Regular file data is already
  // stored in layers/ and needs just an offset and length in this stream.
  snprintf(archive, sizeof archive, "%s/../tar-metadata", ldir);
  if (mkdir(archive, 0700) && errno != EEXIST) FAIL("archive directory: %s", strerror(errno));
  if ((size_t)snprintf(archive, sizeof archive, "%s/../tar-metadata/%s", ldir, diffid) >= sizeof archive) FAIL("archive path too long");
  if (access(archive, F_OK)) {
    if ((size_t)snprintf(staging, sizeof staging, "%s.tmp.%d.%u", archive, getpid(), tmp_seq()) >= sizeof staging) {
      staging[0] = 0;
      FAIL("archive path too long");
    }
    int fd = open(staging, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) { staging[0] = 0; FAIL("archive: %s", strerror(errno)); }
    if (!(t.recipe = gzdopen(fd, "wb1"))) { close(fd); FAIL("archive: gzip initialization failed"); }
  }
  uint64_t dl = LAYER_HDR;
  enum { BUFSZ = 1 << 20 };
  if (!(buf = malloc(BUFSZ))) FAIL("out of memory");
  for (;;) {
    int next = tar_next(&t, &entry, 1, err, errlen);
    if (next < 0) goto fail;
    if (!next) break;
    char *name = entry.name, *linkname = entry.linkname, type = entry.type;
    uint64_t size = entry.size;
    uint32_t uid = entry.uid, gid = entry.gid, perm = entry.perm;
    char g[4096];
    int64_t mtime = entry.mtime, mtime_ns = entry.mtime_ns;
    uint64_t ma = entry.ma, mi = entry.mi;
    if (tar_path(name, g, sizeof g)) FAIL("layer refused (a path outside the root: %s)", name);
    int skip = 0;  // (a Windows layer's entry outside Files/: its data read past, the table not changed)
    if (hives) {
      char hive[256];
      int w = win_path(g, hive, sizeof hive);
      skip = w != 0;
      if (w == 1 && (type == '0' || type == 0)) {
        char hp[PATH_MAX];
        if (!hdir[0]) {
          snprintf(hdir, sizeof hdir, "%s.tmp.%d.%u", hives, getpid(), tmp_seq());
          if (mkdir(hdir, 0700)) FAIL("%s: %s", hdir, strerror(errno));
        }
        snprintf(hp, sizeof hp, "%s/%s", hdir, hive);
        if ((hfd = open(hp, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600)) < 0) FAIL("%s: %s", hp, strerror(errno));
      }
      uid = gid = 0;
      perm = type == '5' ? 0755 : 0644;
    }
    size_t gl = strlen(g);
    const char *base = gl == 1 ? "" : strrchr(g, '/') + 1;
    // (others carry none we keep, nor does a whiteout whatever it carries: skipped below)
    uint64_t body = !skip && (type == '0' || type == 0 || type == '7') && strncmp(base, ".wh.", 4) ? size : 0;
    // the first of the entry's data, read now: what it is decides where the contents go
    size_t first = size < BUFSZ ? (size_t)size : BUFSZ;
    t.reading_body = body != 0;
    if (first && tar_read(&t, buf, first) != (ssize_t)first) FAIL("truncated tar");
    uint64_t align = body && (lay_paged(body, buf, first) || (hives && first >= 2 && !memcmp(buf, "MZ", 2))) ? LAYER_HDR : 16;
    if (skip || (hives && win_hive_whiteout(g, base))) {
    } else if (!strncmp(base, ".wh.", 4)) {  // whiteouts: what lower layers put there goes
      size_t dl_ = (size_t)(base - g) > 1 ? (size_t)(base - g) - 1 : 1;
      if (!strcmp(base, ".wh..wh..opq")) b_delete_below(&b, g, dl_, 0, layer);
      else {
        char victim[4096];
        snprintf(victim, sizeof victim, "%.*s/%s", (int)(dl_ > 1 ? dl_ : 0), g, base + 4);
        b_delete_below(&b, victim, strlen(victim), 1, layer);  // (earlier layers' only, whatever the order: OCI's rule)
      }
    } else {
      b_parents(&b, g, gl, layer, mtime);
      struct bent *x = b_live(&b, g, gl);
      int isdir = type == '5';
      if (x && !(isdir && S_ISDIR(x->e.st.mode))) { b_delete_below(&b, g, gl, 1, -1); x = NULL; }
      if (!x) {
        x = b_put(&b, g, gl);
        memset(&x->e.st, 0, sizeof x->e.st);
        x->e.st.ino = (1ull << 40) | b.next_ino++;
        x->e.link_len = 0; x->e.blob = NOBLOB; x->e.data = 0;
      }
      x->layer = layer;
      struct lstat *s = &x->e.st;
      s->uid = uid; s->gid = gid; s->nlink = 1;
      s->mtime = s->atime = s->ctime = mtime; s->mtime_ns = s->atime_ns = s->ctime_ns = mtime_ns;
      s->size = 0; s->rdev = 0;
      x->e.link_len = 0; x->e.blob = NOBLOB;
      x->xa.len = (uint32_t)entry.xal;
      x->xa.off = entry.xal ? b_str(&b, entry.xa, entry.xal) : 0;
      if (body) {  // where the contents start: a page of their own, or packed off any 16 KB boundary
        uint64_t at = (dl + align - 1) & ~(align - 1);
        if (align < LAYER_HDR && !(at & (LAYER_HDR - 1))) at += 16;
        if (d_zeros(&d, at - dl)) FAIL("%s: %s", dtmp, strerror(errno));
        dl = at;
      }
      switch (type) {
        case '0': case 0: case '7':
          s->mode = S_IFREG | perm; s->size = (int64_t)size;
          x->e.blob = me; x->e.data = dl;
          break;
        case '1': {  // a hard link: the same file as the one named
          char tg[4096];
          if (tar_path(linkname, tg, sizeof tg)) FAIL("layer refused (a link outside the root)");
          char unused[8];
          if (hives && win_path(tg, unused, sizeof unused)) { s->mode = 0; break; }
          struct bent *y = b_live(&b, tg, strlen(tg));
          if (!y || !S_ISREG(y->e.st.mode)) { s->mode = 0; break; }  // (to nothing kept: left out)
          y = b_live(&b, tg, strlen(tg));  // (x may have moved the table: b_put above came first)
          uint64_t ino = y->e.st.ino;
          y->e.st.nlink++;
          uint32_t nl = y->e.st.nlink;
          x->e.st = y->e.st;
          x->e.blob = y->e.blob; x->e.data = y->e.data; x->e.st.ino = ino; x->e.st.nlink = nl;
          x->xa = y->xa;  // (the inode's, as Linux keeps them)
          for (size_t i = 0; i < b.n; i++) if (b.ents[i].e.st.mode && b.ents[i].e.st.ino == ino) b.ents[i].e.st.nlink = nl;
          break;
        }
        case '2': s->mode = S_IFLNK | 0777; x->e.link_off = b_str(&b, linkname, strlen(linkname)); x->e.link_len = (uint32_t)strlen(linkname); s->size = (int64_t)strlen(linkname); break;
        case '3': s->mode = S_IFCHR | perm; s->rdev = dev_linux(ma, mi); break;
        case '4': s->mode = S_IFBLK | perm; s->rdev = dev_linux(ma, mi); break;
        case '5': s->mode = S_IFDIR | perm; break;
        case '6': s->mode = S_IFIFO | perm; break;
        default: s->mode = 0;  // (a kind not kept: sparse files and the like)
      }
    }
    if (t.recipe && body) {
      uint64_t record[2] = {dl, body};
      if (gzwrite(t.recipe, record, sizeof record) != sizeof record) FAIL("cannot write layer metadata");
    }
    // the entry's data: into the layer's file when it is a regular file's, else skipped
    uint64_t left = size, padn = (512 - (size & 511)) & 511;
    for (size_t c = first; left;) {  // (the first part is in buf already)
      if (body && d_put(&d, buf, c)) FAIL("%s: %s", dtmp, strerror(errno));
      if (hfd >= 0 && write(hfd, buf, c) != (ssize_t)c) FAIL("hive: %s", strerror(errno));
      left -= c;
      if (!left) break;
      c = left < BUFSZ ? (size_t)left : BUFSZ;
      if (tar_read(&t, buf, c) != (ssize_t)c) FAIL("truncated tar");
    }
    if (body) {
      dl += body;
      uint64_t pad = (align - (dl & (align - 1))) & (align - 1);  // (a page's: zeros to its end)
      if (pad && d_zeros(&d, pad)) FAIL("%s: %s", dtmp, strerror(errno));
      dl += pad;
    }
    t.reading_body = 0;
    if (hfd >= 0) { close(hfd); hfd = -1; }
    if (padn && tar_read(&t, buf, padn) != (ssize_t)padn) FAIL("truncated tar");
  }
  {  // (the digest covers the whole stream; an error in its end is the layer's)
    char rest[4096];
    ssize_t k;
    while ((k = tar_read(&t, rest, sizeof rest)) > 0) {}
    if (k < 0) FAIL("the layer is not a readable tar");
  }
  unsigned char dg[32];
  CC_SHA256_Final(dg, &t.sha);
  char hex[65];
  for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", dg[i]);
  if (strcmp(hex, diffid)) FAIL("layer diff id mismatch");
  if (t.recipe) {
    int z = gzclose(t.recipe);
    t.recipe = NULL;
    if (z != Z_OK || rename(staging, archive)) FAIL("cannot publish layer archive");
    staging[0] = 0;
  }
  if (!have_data) {  // (in place of 0.2's, if it was there: whoever has that open keeps reading it)
    if (fsync(d.fd) || close(d.fd)) { d.fd = -1; FAIL("%s: %s", dtmp, strerror(errno)); }
    d.fd = -1;
    if (rename(dtmp, dpath)) FAIL("%s: %s", dpath, strerror(errno));
  } else if ((uint64_t)dst.st_size != dl) FAIL("%s: not this layer's data", dpath);
  // (one there already, an earlier import's: exchanged, and dropped below)
  if (hdir[0] && renamex_np(hdir, hives, RENAME_SWAP)) {
    if (errno != ENOENT || rename(hdir, hives)) FAIL("%s: %s", hives, strerror(errno));
    hdir[0] = 0;
  }
  if (b_write(&b, out)) FAIL("%s: %s", out, strerror(errno));
  r = 0;
fail:
  if (hdir[0]) hives_drop(hdir);
  if (t.recipe) gzclose(t.recipe);
  if (staging[0]) unlink(staging);
  if (d.fd >= 0) { close(d.fd); unlink(dtmp); }
  if (hfd >= 0) close(hfd);
  free(buf);
  free(entry.xa);
  free(entry.xk);
  tar_close(&t);
  b_free(&b);
  return r;
#undef FAIL
}

// (a root that is a name store: the same, below)
struct ix;
static char *sx_read(const struct ix *x, const char *upper, const char *g, size_t *len);
static int sx_export(const struct ix *x, const char *upper, const char *g, const char *dst, int depth0);
static int sx_layers_up(const struct ix *x, const char *upper, const char *g, int all, int mkdirs, char *out, size_t outlen);
static int sx_is(const char *upper) { return upper && upper[0] && ns_is_store(upper); }

// ---- for the server (DklCore): a container's root of two layers, upper
// (its directory) over lower (its image's chain), outside any engine
static int up_whiteout(const struct stat *st) { return S_ISREG(st->st_mode) && (st->st_flags & UF_OPAQUE) && st->st_size == 0; }
// g through both layers as the engine sees them (sys/overlay.c): each component in upper first (a
// whiteout hides the image's, an opaque directory the image's below it), else in the image; a link in
// either followed (one at the end too). 0: found, in upper (*h, its host path) or the image's (*e)
static int merged_find(const struct ix *x, const char *upper, const char *g, char *h, size_t hn, const struct idx_ent **e) {
  char path[4096];
  if (tar_path(g, path, sizeof path)) return -1;
  for (int links = 0; links <= 40; links++) {
    char cur[4096] = "";
    size_t cl = 0;
    int up = upper[0] != 0, low = 1, again = 0;
    const char *r = path + 1;
    *e = NULL;
    snprintf(h, hn, "%s", upper);
    if (!*r) { if (!up) *e = ix_find(x, "/", 1); return 0; }
    while (*r) {
      const char *end = strchr(r, '/');
      size_t n = end ? (size_t)(end - r) : strlen(r);
      cur[cl++] = '/'; memcpy(cur + cl, r, n); cl += n; cur[cl] = 0;
      r += n; if (*r) r++;
      struct stat st;
      char t[4096] = "";
      int in_up = 0;
      const struct idx_ent *le = NULL;
      if (up) {
        snprintf(h, hn, "%s%s", upper, cur);
        if (!lstat(h, &st)) {
          if (up_whiteout(&st)) return -1;
          in_up = 1;
        } else up = 0;
      }
      if (!in_up) {
        if (!low || !(le = ix_find(x, cur, cl))) return -1;
      }
      int isdir = in_up ? S_ISDIR(st.st_mode) : S_ISDIR(le->st.mode), islnk = in_up ? S_ISLNK(st.st_mode) : S_ISLNK(le->st.mode);
      if (islnk) {
        if (in_up) { ssize_t k = readlink(h, t, sizeof t - 1); if (k < 0) return -1; t[k] = 0; }
        else snprintf(t, sizeof t, "%.*s", (int)le->link_len, x->strs + le->link_off);
        while (cl && cur[cl - 1] != '/') cl--;
        if (cl) cl--;
        cur[cl] = 0;
        char np[8300];
        snprintf(np, sizeof np, "%s/%s%s%s", t[0] == '/' ? "" : cur, t, *r ? "/" : "", r);
        if (tar_path(np, path, sizeof path)) return -1;  // (.. inside the canonical part: as the walk goes)
        again = 1;
        break;
      }
      if (*r && !isdir) return -1;
      if (in_up && (st.st_flags & UF_OPAQUE)) low = 0;  // (an opaque directory: none of the image's below)
      else if (in_up && low) { const struct idx_ent *d = ix_find(x, cur, cl); low = d && S_ISDIR(d->st.mode); }
      if (!in_up) up = 0;
      if (!*r) { *e = in_up ? NULL : le; if (!in_up) h[0] = 0; return 0; }
    }
    if (!again) return -1;
  }
  return -1;
}
// a file's contents from the container's root, both layers merged (links followed): malloc'd, its length
// in *len, or NULL
static char *read_fd_all(int fd, size_t *len) {
  size_t cap = 65536, n = 0;
  char *p = malloc(cap + 1);
  ssize_t k;
  while (p && (k = read(fd, p + n, cap - n)) > 0) { n += (size_t)k; if (n == cap) { char *q = realloc(p, (cap *= 2) + 1); if (!q) { free(p); p = NULL; } else p = q; } }
  if (p) { p[n] = 0; *len = n; }
  return p;
}
char *dkl_layers_read(const char *lower, const char *upper, const char *g, size_t *len) {
  struct ix x;
  if (ix_open(&x, lower)) return NULL;
  if (sx_is(upper)) { char *p = sx_read(&x, upper, g, len); ix_close(&x); return p; }
  char h[PATH_MAX];
  const struct idx_ent *e = NULL;
  char *p = NULL;
  if (!merged_find(&x, upper, g, h, sizeof h, &e)) {
    if (!e && h[0]) {
      int fd = open(h, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
      struct stat st;
      if (fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode)) p = read_fd_all(fd, len);
      if (fd >= 0) close(fd);
    } else if (e && S_ISREG(e->st.mode) && (p = malloc((size_t)e->st.size + 1))) {
      ssize_t k = ix_pread(&x, e, p, (size_t)e->st.size, 0);
      if (k < 0 || k != e->st.size) { free(p); p = NULL; }
      else { p[k] = 0; *len = (size_t)k; }
    }
  }
  ix_close(&x);
  return p;
}
// a write-out's files with more than one name: the first name each inode was written at (the others are
// links to it, as the image has them); this thread's, for one export at a time
struct linked { uint64_t ino; char *path; };
static __thread struct linked *tl_links;
static __thread size_t tl_nlinks;
static void links_reset(void) {
  for (size_t i = 0; i < tl_nlinks; i++) free(tl_links[i].path);
  free(tl_links);
  tl_links = NULL;
  tl_nlinks = 0;
}
// an entry of the image written at host path h, its guest owner and mode recorded as dockless records them
static int put_entry(const struct ix *x, const struct idx_ent *e, const char *h) {
  uint32_t m = e->st.mode;
  int r = 0;
  if (S_ISREG(m) && e->st.nlink > 1) {  // another name of a file written already: a link to it
    for (size_t i = 0; i < tl_nlinks; i++) if (tl_links[i].ino == e->st.ino) return link(tl_links[i].path, h);
    struct linked *l = realloc(tl_links, (tl_nlinks + 1) * sizeof *l);
    if (l) { tl_links = l; tl_links[tl_nlinks].ino = e->st.ino; tl_links[tl_nlinks].path = strdup(h); tl_nlinks++; }
  }
  if (S_ISDIR(m)) r = mkdir(h, 0700) && errno != EEXIST ? -1 : 0;
  else if (S_ISREG(m)) {
    int fd = open(h, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    char b[65536]; ssize_t k; uint64_t off = 0;
    while ((k = ix_pread(x, e, b, sizeof b, off)) > 0) { if (write(fd, b, (size_t)k) != k) { r = -1; break; } off += (uint64_t)k; }
    if (k < 0 || (!r && off != (uint64_t)e->st.size)) r = -1;  // (the layer's file unreadable, or short)
    close(fd);
    if (r) { unlink(h); return r; }
  } else if (S_ISLNK(m)) {
    char t[4096];
    snprintf(t, sizeof t, "%.*s", (int)e->link_len, x->strs + e->link_off);
    r = symlink(t, h);
  } else if (S_ISFIFO(m)) r = mkfifo(h, 0600);
  else return 0;  // (a device: not made on the Mac)
  if (r) return r;
  if (!S_ISLNK(m)) {
    if (e->st.uid || e->st.gid) set_owner(h, -1, e->st.uid, e->st.gid);
    set_mode(h, -1, m & 07777);
  }
  struct timespec ts[2] = {{e->st.atime, e->st.atime_ns}, {e->st.mtime, e->st.mtime_ns}};
  utimensat(AT_FDCWD, h, ts, AT_SYMLINK_NOFOLLOW);
  return 0;
}
// the image's tree at guest dir g written under host dir dst (a new volume's contents; a build's
// stage root, g "/"); directories' modes set last, as tar -p does
static int export_dir(const struct ix *x, const struct idx_ent *d, const char *dst) {
  for (uint32_t i = 0; i < d->child_count; i++) {
    const struct idx_ent *c = &x->ents[x->children[d->child_start + i]];
    char h[PATH_MAX];
    snprintf(h, sizeof h, "%s/%.*s", dst, (int)(c->path_len - c->name_off), x->strs + c->path_off + c->name_off);
    if (S_ISDIR(c->st.mode)) {
      if (mkdir(h, 0700) && errno != EEXIST) return -1;
      if (export_dir(x, c, h)) return -1;
    }
    if (put_entry(x, c, h) && errno != EEXIST) return -1;
  }
  return 0;
}
// the merged directory at upper path h (NULL: none) over the image's e (NULL: none) written into dst, an
// existing directory: upper's entries (whiteouts left out), then the image's that upper neither has nor
// hides (none below an opaque directory); dst's own metadata the directory's. depth0: dst's metadata only.
static int copy_up_entry(const char *from, const char *to) {  // one of upper's, as it is (dockless's attributes too)
  return copyfile(from, to, NULL, COPYFILE_ALL | COPYFILE_NOFOLLOW | COPYFILE_EXCL) ? -1 : 0;
}
static int export_merged(const struct ix *x, const struct idx_ent *e, const char *h, const char *dst, int depth0) {
  struct stat hs;
  int opaque = h && !lstat(h, &hs) && S_ISDIR(hs.st_mode) && (hs.st_flags & UF_OPAQUE);
  if (!depth0 && h) {
    DIR *d = opendir(h);
    struct dirent *de;
    while (d && (de = readdir(d))) {
      if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
      char hc[PATH_MAX], dc[PATH_MAX];
      snprintf(hc, sizeof hc, "%s/%s", h, de->d_name);
      snprintf(dc, sizeof dc, "%s/%s", dst, de->d_name);
      struct stat cs;
      if (lstat(hc, &cs) || up_whiteout(&cs)) continue;
      if (S_ISDIR(cs.st_mode)) {
        const struct idx_ent *ce = NULL;
        if (e && !opaque) {
          char g[4096];
          snprintf(g, sizeof g, "%.*s/%s", e->path_len > 1 ? (int)e->path_len : 0, x->strs + e->path_off, de->d_name);
          ce = ix_find(x, g, strlen(g));
          if (ce && !S_ISDIR(ce->st.mode)) ce = NULL;
        }
        if (mkdir(dc, 0700) && errno != EEXIST) { closedir(d); return -1; }
        if (export_merged(x, ce, hc, dc, 0)) { closedir(d); return -1; }
      } else if (copy_up_entry(hc, dc)) { closedir(d); return -1; }
    }
    if (d) closedir(d);
  }
  if (!depth0 && e && !opaque) for (uint32_t i = 0; i < e->child_count; i++) {
    const struct idx_ent *c = &x->ents[x->children[e->child_start + i]];
    char hc[PATH_MAX], dc[PATH_MAX];
    int nl = (int)(c->path_len - c->name_off);
    const char *nm = x->strs + c->path_off + c->name_off;
    snprintf(dc, sizeof dc, "%s/%.*s", dst, nl, nm);
    if (h) {
      struct stat cs;
      snprintf(hc, sizeof hc, "%s/%.*s", h, nl, nm);
      if (!lstat(hc, &cs)) continue;  // (upper's, or hidden by its whiteout)
    }
    if (S_ISDIR(c->st.mode)) {
      if (mkdir(dc, 0700) && errno != EEXIST) return -1;
      if (export_dir(x, c, dc)) return -1;
    }
    if (put_entry(x, c, dc) && errno != EEXIST) return -1;
  }
  if (h && !lstat(h, &hs)) return copyfile(h, dst, NULL, COPYFILE_METADATA | COPYFILE_NOFOLLOW) ? -1 : 0;
  return e ? (put_entry(x, e, dst) && errno != EEXIST ? -1 : 0) : 0;
}
// the container's tree at guest path g (upper over lower; upper "" for the image's alone) written as
// dst (made here: a directory, or a copy of the file or link g is). depth0: a directory without its
// contents. Links on the way are refused (no link followed), as docker cp's paths are taken.
int dkl_layers_export(const char *lower, const char *upper, const char *g, const char *dst, int depth0) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  links_reset();
  if (sx_is(upper)) { int r = sx_export(&x, upper, g, dst, depth0); links_reset(); ix_close(&x); return r; }
  char canon[4096];
  if (tar_path(g, canon, sizeof canon)) { ix_close(&x); return -1; }
  size_t n = strlen(canon);
  // where upper and the image each have g: a whiteout or an opaque directory on the way hides the image's
  int r = -1, low = 1, up = upper && upper[0];
  char h[PATH_MAX];
  struct stat st;
  for (size_t i = 1; i <= n; i++) {
    if (i < n && canon[i] != '/') continue;
    if (n == 1) break;
    if (up) {
      snprintf(h, sizeof h, "%s%.*s", upper, (int)i, canon);
      if (lstat(h, &st)) up = 0;
      else if (up_whiteout(&st)) { up = 0; low = 0; }
      else if (i < n && !S_ISDIR(st.st_mode)) goto out;
      else if (S_ISDIR(st.st_mode) && (st.st_flags & UF_OPAQUE)) low = 0;
    }
  }
  const struct idx_ent *e = low ? ix_find(&x, canon, n) : NULL;
  if (e && !up) {  // (a link on the way in the image: refused, as upper's are)
    for (size_t i = 1; i < n; i++) if (canon[i] == '/') { const struct idx_ent *p = ix_find(&x, canon, i); if (!p || !S_ISDIR(p->st.mode)) { e = NULL; break; } }
  }
  snprintf(h, sizeof h, "%s%s", up ? upper : "", up ? (n > 1 ? canon : "") : "");
  if (up && !lstat(h, &st) && !S_ISDIR(st.st_mode)) { r = copy_up_entry(h, dst); goto out; }
  if (!up && e && !S_ISDIR(e->st.mode)) { r = put_entry(&x, e, dst); goto out; }
  if (!up && !e) goto out;
  if (mkdir(dst, 0700) && errno != EEXIST) goto out;
  r = export_merged(&x, e && S_ISDIR(e->st.mode) ? e : NULL, up ? h : NULL, dst, depth0);
out:
  links_reset();
  ix_close(&x);
  return r;
}
// guest path g made present in upper: what the image has on the way copied up (directories only, no
// link followed: a link or a file on the way is refused), missing ones made 0755; its host path in out. all: the entry itself too, a directory with all below it (for docker cp).
int dkl_layers_up(const char *lower, const char *upper, const char *g, int all, int mkdirs, char *out, size_t outlen) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  if (sx_is(upper)) { int r = sx_layers_up(&x, upper, g, all, mkdirs, out, outlen); ix_close(&x); return r; }
  links_reset();
  char canon[4096], h[PATH_MAX];
  if (tar_path(g, canon, sizeof canon)) { ix_close(&x); return -1; }
  int r = 0, low = 1;  // low: the image still shows below (no opaque directory of upper's above)
  size_t n = strlen(canon);
  for (size_t i = 1; i <= n && !r; i++) {
    if (i < n && canon[i] != '/') continue;
    if (i == 1 && n == 1) break;
    snprintf(h, sizeof h, "%s%.*s", upper, (int)i, canon);
    int last = i == n;
    struct stat st;
    if (!lstat(h, &st) && !up_whiteout(&st)) {
      if (!S_ISDIR(st.st_mode) && (!last || mkdirs)) r = -1;  // (a working directory: a directory, nothing else)
      if (S_ISDIR(st.st_mode) && (st.st_flags & UF_OPAQUE)) low = 0;
      continue;
    }
    if (!lstat(h, &st)) {  // a whiteout: deleted in the container
      if (!mkdirs) { r = -1; break; }
      // (a directory to make there: made anew, opaque, so what the image had below stays hidden)
      if (unlink(h) || mkdir(h, 0755) || lchflags(h, UF_OPAQUE)) { r = -1; break; }
      low = 0;
      continue;
    }
    const struct idx_ent *e = low ? ix_find(&x, canon, i) : NULL;
    if (e && !S_ISDIR(e->st.mode) && !(last && all)) { r = -1; break; }
    if (e && (S_ISDIR(e->st.mode) || all)) {
      if (put_entry(&x, e, h)) { r = -1; break; }
      if (last && all && S_ISDIR(e->st.mode)) r = export_dir(&x, e, h);
    } else if (!e && mkdirs) { if (mkdir(h, 0755)) r = -1; }
    else if (!e) r = -1;
  }
  links_reset();
  ix_close(&x);
  snprintf(h, sizeof h, "%s%s", upper, n > 1 ? canon : "");
  if (!r) strlcpy(out, h, outlen);
  return r;
}

// the layers a chain's table reads (their diff ids, a line each), malloc'd; NULL when unreadable
int dkl_chain_ok(const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 0;
  uint64_t m = 0;
  int ok = pread(fd, &m, sizeof m, 0) == (ssize_t)sizeof m && m == IDX_MAGIC;
  close(fd);
  return ok;
}
char *dkl_layers_blobs(const char *chain) {
  int fd = open(chain, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct idx_hdr h;
  char *out = NULL;
  // (a table of any version: 0.2's, or a later dockless's in a store it left, keeps its layers from a
  // sweep too)
  if (pread(fd, &h, sizeof h, 0) == (ssize_t)sizeof h && (h.magic & 0xffffffffffffull) == (IDX_MAGIC & 0xffffffffffffull) && h.nblobs < 4096 &&
      (out = calloc(h.nblobs + 1, 66))) {
    struct idx_blob b;
    size_t n = 0;
    for (uint32_t i = 0; i < h.nblobs; i++)
      if (pread(fd, &b, sizeof b, (off_t)(h.blobs_off + i * sizeof b)) == (ssize_t)sizeof b && b.name[0])
        n += (size_t)snprintf(out + n, 66, "%.64s\n", b.name);
  }
  close(fd);
  return out;
}

// ---- a build step's result: what it made or changed in upper (a stage's root over its chain) as a
// layer. The tar is written as Docker's layers are (names sorted, whiteouts for what upper hides),
// its digest the diff ID; then it is read in as any pulled layer. Its diff ID and chain ID (hex) in
// diff_out and chain_out, 65 bytes each.
struct tarout { FILE *f; CC_SHA256_CTX sha; uint64_t n; int bad; };
static void to_put(struct tarout *t, const void *b, size_t n) {
  if (!n || t->bad) return;
  if (fwrite(b, 1, n, t->f) != n) t->bad = 1;
  CC_SHA256_Update(&t->sha, b, (CC_LONG)n);
  t->n += n;
}
static void to_pad(struct tarout *t) { static const char z[512]; size_t p = (512 - (t->n & 511)) & 511; to_put(t, z, p); }
static void oct(char *f, size_t n, uint64_t v) { snprintf(f, n, "%0*llo", (int)(n - 1), (unsigned long long)v); }
static void tar_devnum(char *f, uint32_t v) {
  if (v <= 07777777) oct(f, 8, v);
  else {  // base-256
    f[0] = (char)0x80;
    for (int i = 7; i >= 4; i--, v >>= 8) f[i] = (char)v;
  }
}
static void tar_device(char *h, uint64_t rdev) {
  tar_devnum(h + 329, ((rdev >> 8) & 0xfff) | ((rdev >> 32) & ~0xfffull));
  tar_devnum(h + 337, (rdev & 0xff) | ((rdev >> 12) & 0xffffff00));
}
// a PAX record "len key=value\n" appended to *rec (its value's bytes as they are): 0, or -1 out of memory
static int pax_rec(char **rec, size_t *rl, size_t *cap, const char *k, const void *v, size_t vl) {
  size_t body = 1 + strlen(k) + 1 + vl + 1, len = body + 1;
  while ((size_t)snprintf(NULL, 0, "%zu", len) + body > len) len++;
  if (*rl + len > *cap) {
    char *g = realloc(*rec, (*rl + len) * 2);
    if (!g) return -1;
    *rec = g; *cap = (*rl + len) * 2;
  }
  char *w = *rec + *rl;
  int h = snprintf(w, len + 1 - vl - 1, "%zu %s=", len, k);
  memcpy(w + h, v, vl);
  w[h + vl] = '\n';
  *rl += len;
  return 0;
}
static size_t b64_encode(const unsigned char *s, size_t n, char *out) {
  static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o = 0;
  for (size_t i = 0; i < n; i += 3) {
    uint32_t v = (uint32_t)s[i] << 16 | (i + 1 < n ? (uint32_t)s[i + 1] << 8 : 0) | (i + 2 < n ? s[i + 2] : 0);
    out[o++] = a[v >> 18]; out[o++] = a[(v >> 12) & 63];
    out[o++] = i + 1 < n ? a[(v >> 6) & 63] : '=';
    out[o++] = i + 2 < n ? a[v & 63] : '=';
  }
  return o;
}
// an entry's extended attributes (xa_next's records) as the PAX records xa_pax reads back
static int pax_xattrs(char **rec, size_t *rl, size_t *cap, const char *xa, size_t n) {
  size_t at = 0, nl;
  const char *nm, *v;
  uint32_t vl;
  while (xa_next(xa, n, &at, &nm, &nl, &v, &vl)) {
    char k[1100], num[48];
    int r;
    if (!strcmp(nm, "system.ntfs_attrib") && vl == 4) {
      const unsigned char *b = (const unsigned char *)v;
      snprintf(num, sizeof num, "%u", (unsigned)(b[0] | b[1] << 8 | b[2] << 16 | (uint32_t)b[3] << 24));
      r = pax_rec(rec, rl, cap, "MSWINDOWS.fileattr", num, strlen(num));
    } else if (!strcmp(nm, "system.ntfs_crtime") && vl == 8) {
      uint64_t t = 0;
      for (int i = 7; i >= 0; i--) t = t << 8 | (unsigned char)v[i];
      int64_t ticks = (int64_t)t - 11644473600ll * 10000000ll;
      uint64_t mag = ticks < 0 ? (uint64_t)-ticks : (uint64_t)ticks;  // (the sign the whole number's, as xa_pax reads it)
      snprintf(num, sizeof num, "%s%llu.%07llu", ticks < 0 ? "-" : "", (unsigned long long)(mag / 10000000), (unsigned long long)(mag % 10000000));
      r = pax_rec(rec, rl, cap, "LIBARCHIVE.creationtime", num, strlen(num));
    } else if (!strcmp(nm, "system.ntfs_acl")) {
      char *b = malloc((size_t)vl / 3 * 4 + 8);
      if (!b) return -1;
      r = pax_rec(rec, rl, cap, "MSWINDOWS.rawsd", b, b64_encode((const unsigned char *)v, vl, b));
      free(b);
    } else if (!strchr(nm, '=')) {
      snprintf(k, sizeof k, "SCHILY.xattr.%s", nm);
      r = pax_rec(rec, rl, cap, k, v, vl);
    } else {  // (a name a PAX key cannot hold as it is: bsdtar's record, the name %-escaped, the value base64)
      size_t o = (size_t)snprintf(k, sizeof k, "LIBARCHIVE.xattr.");
      for (const char *c = nm; *c && o + 4 < sizeof k; c++) o += (size_t)(*c == '=' || *c == '%' ? snprintf(k + o, sizeof k - o, "%%%02X", (unsigned char)*c) : (k[o] = *c, 1));
      k[o] = 0;
      char *b = malloc((size_t)vl / 3 * 4 + 8);
      if (!b) return -1;
      r = pax_rec(rec, rl, cap, k, b, b64_encode((const unsigned char *)v, vl, b));
      free(b);
    }
    if (r) return r;
  }
  return 0;
}
static void to_hdr_x(struct tarout *t, const char *name, char type, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t size, int64_t mtime, const char *link, uint64_t rdev, const char *xa, size_t xal);
static void to_hdr(struct tarout *t, const char *name, char type, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t size, int64_t mtime, const char *link, uint64_t rdev) {
  to_hdr_x(t, name, type, mode, uid, gid, size, mtime, link, rdev, NULL, 0);
}
// (xa: the entry's extended attributes, as xa_next reads them)
static void to_hdr_x(struct tarout *t, const char *name, char type, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t size, int64_t mtime, const char *link, uint64_t rdev, const char *xa, size_t xal) {
  // a pax record first when a name or a number does not fit ustar's fields, or for extended attributes
  size_t nl = strlen(name), ll = link ? strlen(link) : 0;
  if (nl > 100 || ll > 100 || size > 077777777777ull || uid > 07777777 || gid > 07777777 || xal) {
    char *rec = NULL, num[32];
    size_t rl = 0, cap = 0;
    int bad = 0;
    if (nl > 100) bad |= pax_rec(&rec, &rl, &cap, "path", name, nl);
    if (ll > 100) bad |= pax_rec(&rec, &rl, &cap, "linkpath", link, ll);
    if (size > 077777777777ull) { snprintf(num, sizeof num, "%llu", (unsigned long long)size); bad |= pax_rec(&rec, &rl, &cap, "size", num, strlen(num)); }
    if (uid > 07777777) { snprintf(num, sizeof num, "%u", uid); bad |= pax_rec(&rec, &rl, &cap, "uid", num, strlen(num)); }
    if (gid > 07777777) { snprintf(num, sizeof num, "%u", gid); bad |= pax_rec(&rec, &rl, &cap, "gid", num, strlen(num)); }
    if (xal) bad |= pax_xattrs(&rec, &rl, &cap, xa, xal);
    if (bad) t->bad = 1;
    else {
      to_hdr(t, "PaxHeader", 'x', 0644, 0, 0, rl, mtime, NULL, 0);
      to_put(t, rec, rl);
      to_pad(t);
    }
    free(rec);
  }
  char h[512];
  memset(h, 0, sizeof h);
  memcpy(h, name, nl > 100 ? 100 : nl);
  oct(h + 100, 8, mode & 07777); oct(h + 108, 8, uid > 07777777 ? 0 : uid); oct(h + 116, 8, gid > 07777777 ? 0 : gid);
  oct(h + 124, 12, size > 077777777777ull ? 0 : size); oct(h + 136, 12, (uint64_t)(mtime < 0 ? 0 : mtime));
  h[156] = type;
  if (link) memcpy(h + 157, link, ll > 100 ? 100 : ll);
  memcpy(h + 257, "ustar\0" "00", 8);
  if (type == '3' || type == '4') tar_device(h, rdev);
  memset(h + 148, ' ', 8);
  unsigned sum = 0;
  for (int i = 0; i < 512; i++) sum += (unsigned char)h[i];
  snprintf(h + 148, 8, "%06o", sum);
  h[155] = ' ';
  to_put(t, h, 512);
}
static int fts_name_cmp(const FTSENT **a, const FTSENT **b) { return strcmp((*a)->fts_name, (*b)->fts_name); }
static int sx_commit_tar(struct tarout *t, const char *upper, char *err, size_t errlen);
int dkl_layer_commit(const char *parent, const char *upper, const char *chains, char *diff_out, char *chain_out, char *err, size_t errlen) {
  char tmp[PATH_MAX], rp[PATH_MAX];
  if (!realpath(upper, rp)) { snprintf(err, errlen, "%s: %s", upper, strerror(errno)); return -1; }
  snprintf(tmp, sizeof tmp, "%s/.commit.%d.%u.tar", chains, getpid(), tmp_seq());
  struct tarout t = {0};
  if (!(t.f = fopen(tmp, "wb"))) { snprintf(err, errlen, "%s: %s", tmp, strerror(errno)); return -1; }
  CC_SHA256_Init(&t.sha);
  size_t rl = strlen(rp);
  char *paths[] = {rp, NULL};
  int store = ns_is_store(upper);  // (a name store: its table walked instead, sx_commit_tar)
  FTS *f = store ? NULL : fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, fts_name_cmp);
  struct { dev_t dev; ino_t ino; char *name; } *links = NULL;
  size_t nlinks = 0;
  enum { BUFSZ = 1 << 16 };
  char *buf = malloc(BUFSZ);
  FTSENT *e;
  int r = -1;
  if (!buf) { snprintf(err, errlen, "out of memory"); goto out; }
  if (store && sx_commit_tar(&t, upper, err, errlen)) goto out;
  while (f && (e = fts_read(f))) {
    if (e->fts_info == FTS_DP || e->fts_level == 0) continue;
    if (e->fts_info == FTS_ERR || e->fts_info == FTS_DNR || e->fts_info == FTS_NS) { snprintf(err, errlen, "%s: %s", e->fts_path, strerror(e->fts_errno)); goto out; }
    const char *rel = e->fts_path + rl + 1;
    const struct stat *hs = e->fts_statp;
    char name[4200];
    if (S_ISREG(hs->st_mode) && (hs->st_flags & UF_OPAQUE) && hs->st_size == 0) {  // a whiteout
      const char *base = strrchr(rel, '/');
      snprintf(name, sizeof name, "%.*s.wh.%s", base ? (int)(base - rel + 1) : 0, rel, base ? base + 1 : rel);
      to_hdr(&t, name, '0', 0, 0, 0, 0, hs->st_mtimespec.tv_sec, NULL, 0);
      continue;
    }
    struct lstat l;
    stat_d2l(hs, &l, e->fts_path, -1);
    int64_t mt = hs->st_mtimespec.tv_sec;
    if (S_ISDIR(hs->st_mode)) {
      snprintf(name, sizeof name, "%s/", rel);
      to_hdr(&t, name, '5', l.mode, l.uid, l.gid, 0, mt, NULL, 0);
      if (hs->st_flags & UF_OPAQUE) { snprintf(name, sizeof name, "%s/.wh..wh..opq", rel); to_hdr(&t, name, '0', 0, 0, 0, 0, mt, NULL, 0); }
    } else if (S_ISLNK(hs->st_mode)) {
      char tg[4096];
      ssize_t n = readlink(e->fts_path, tg, sizeof tg - 1);
      tg[n < 0 ? 0 : n] = 0;
      to_hdr(&t, rel, '2', 0777, l.uid, l.gid, 0, mt, tg, 0);
    } else if (S_ISFIFO(hs->st_mode)) {
      to_hdr(&t, rel, '6', l.mode, l.uid, l.gid, 0, mt, NULL, 0);
    } else if (S_ISREG(hs->st_mode)) {
      size_t k = 0;
      if (hs->st_nlink > 1) for (; k < nlinks; k++) if (links[k].dev == hs->st_dev && links[k].ino == hs->st_ino) break;
      if (hs->st_nlink > 1 && k < nlinks) { to_hdr(&t, rel, '1', l.mode, l.uid, l.gid, 0, mt, links[k].name, 0); continue; }
      if (hs->st_nlink > 1) { links = realloc(links, (nlinks + 1) * sizeof *links); links[nlinks].dev = hs->st_dev; links[nlinks].ino = hs->st_ino; links[nlinks].name = strdup(rel); nlinks++; }
      int fd = open(e->fts_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) { snprintf(err, errlen, "%s: %s", e->fts_path, strerror(errno)); goto out; }
      to_hdr(&t, rel, '0', l.mode, l.uid, l.gid, (uint64_t)hs->st_size, mt, NULL, 0);
      uint64_t left = (uint64_t)hs->st_size;
      while (left) {  // (exactly the size the header gave: a file that grew meanwhile is cut, one that shrank padded)
        ssize_t n = read(fd, buf, left < BUFSZ ? (size_t)left : BUFSZ);
        if (n <= 0) { memset(buf, 0, BUFSZ); n = (ssize_t)(left < BUFSZ ? left : BUFSZ); }
        to_put(&t, buf, (size_t)n);
        left -= (uint64_t)n;
      }
      close(fd);
      to_pad(&t);
    }  // (sockets and devices: not kept, as the Mac cannot have them)
  }
  { static const char z[1024]; to_put(&t, z, sizeof z); }
  if (t.bad || fclose(t.f)) { t.f = NULL; snprintf(err, errlen, "%s: %s", tmp, strerror(errno)); goto out; }
  t.f = NULL;
  {
    unsigned char dg[32];
    CC_SHA256_Final(dg, &t.sha);
    char diff[65], chain[65];
    for (int i = 0; i < 32; i++) snprintf(diff + 2 * i, 3, "%02x", dg[i]);
    const char *ph = parent && strcmp(parent, "-") ? strrchr(parent, '/') : NULL;
    if (ph) {
      char s[200];
      snprintf(s, sizeof s, "sha256:%s sha256:%s", ph + 1, diff);
      CC_SHA256((const unsigned char *)s, (CC_LONG)strlen(s), dg);
      for (int i = 0; i < 32; i++) snprintf(chain + 2 * i, 3, "%02x", dg[i]);
    } else strcpy(chain, diff);
    char out[PATH_MAX];
    snprintf(out, sizeof out, "%s/%s", chains, chain);
    char archive[PATH_MAX];
    snprintf(archive, sizeof archive, "%s/../tar-metadata/%s", chains, diff);
    if ((!dkl_chain_ok(out) || access(archive, F_OK)) && dkl_layer_import(ph ? parent : NULL, tmp, diff, out, err, errlen)) goto out;
    memcpy(diff_out, diff, 65);
    memcpy(chain_out, chain, 65);
    r = 0;
  }
out:
  if (t.f) fclose(t.f);
  unlink(tmp);
  if (f) fts_close(f);
  for (size_t i = 0; i < nlinks; i++) free(links[i].name);
  free(links);
  free(buf);
  return r;
}
// Reconstruct the tar without expanding it on disk. Offset zero records
// carry literal bytes, other records refer to the mapped layer's data file.
int64_t dkl_layer_content_size(const char *metadata) {
  gzFile recipe = gzopen(metadata, "rb");
  if (!recipe) return -1;
  int64_t total = 0;
  for (;;) {
    uint64_t record[2];
    int n = gzread(recipe, record, sizeof record);
    if (!n && gzeof(recipe)) break;
    if (n != sizeof record || !record[1] || record[1] > INT64_MAX - (uint64_t)total) { total = -1; break; }
    if (record[0]) total += (int64_t)record[1];
    else if (record[1] > INT32_MAX || gzseek(recipe, (z_off_t)record[1], SEEK_CUR) < 0) { total = -1; break; }  // (literal bytes: headers, padding)
  }
  gzclose(recipe);
  return total;
}
int dkl_export_gzip(const char *metadata, const char *layer, const char *diff, const char *dest) {
  int result = -1;
  int in = open(layer, O_RDONLY | O_CLOEXEC);
  if (in < 0) return -1;
  gzFile recipe = gzopen(metadata, "rb");
  gzFile out = NULL;
  if (!recipe) goto done;
  int fd = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) goto done;
  if (!(out = gzdopen(fd, "wb"))) { close(fd); unlink(dest); goto done; }
  CC_SHA256_CTX hash;
  CC_SHA256_Init(&hash);
  char buf[65536];
  for (;;) {
    uint64_t record[2];
    int n = gzread(recipe, record, sizeof record);
    if (!n && gzeof(recipe)) break;
    if (n != sizeof record || !record[1]) goto done;
    uint64_t off = record[0];
    if (off && (off < LAYER_HDR || off > INT64_MAX || record[1] > INT64_MAX - off)) goto done;
    for (uint64_t left = record[1]; left;) {
      unsigned k = left > sizeof buf ? sizeof buf : (unsigned)left;
      if (off) {
        if (pread(in, buf, k, (off_t)off) != k) goto done;
        off += k;
      } else if (gzread(recipe, buf, k) != (int)k) goto done;
      CC_SHA256_Update(&hash, buf, k);
      if (gzwrite(out, buf, k) != (int)k) goto done;
      left -= k;
    }
  }
  unsigned char dg[32];
  char hex[65];
  CC_SHA256_Final(dg, &hash);
  for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", dg[i]);
  if (!strcmp(hex, diff)) result = 0;
done:
  close(in);
  if (recipe && gzclose(recipe) != Z_OK) result = -1;
  if (out) {
    if (gzclose(out) != Z_OK) result = -1;
    if (result) unlink(dest);
  }
  return result;
}

// whether the image has an entry at guest path g (no link followed)
int dkl_layers_has(const char *lower, const char *g) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  char canon[4096];
  int r = !tar_path(g, canon, sizeof canon) && ix_find(&x, canon, strlen(canon)) ? 0 : -1;
  ix_close(&x);
  return r;
}

// ---- the same for the container file system (docs/storage.md): its names, over the image's chain
// one walk's answer: the entry at a path (where 1: the store's, ino and a; 2: the image's, e; 0: none),
// and its parent's (pino: the store's directory, 0 if the store has none; plow: the image shows there)
struct sxw { int where; uint64_t ino; struct ns_attr a; const struct idx_ent *e; uint64_t pino; int plow; };
static int sx_dir_low(const struct ix *x, const struct ns_attr *a, const char *cur, size_t cl, int low) {
  if (a->flags & NS_OPAQUE) return 0;
  if (!low) return 0;
  const struct idx_ent *d = ix_find(x, cur, cl);
  return d && S_ISDIR(d->st.mode);
}
// canonical path p walked, no link followed: one on the way (or anything not a directory) refused
static int sx_walk(nstore *s, const struct ix *x, const char *p, struct sxw *w) {
  memset(w, 0, sizeof *w);
  if (ns_getattr(s, NS_ROOT, &w->a)) return -5;
  uint64_t sino = NS_ROOT;
  int low = !(w->a.flags & NS_OPAQUE);
  w->where = 1; w->ino = NS_ROOT;
  if (low) w->e = ix_find(x, "/", 1);
  size_t n = strlen(p);
  for (size_t at = 1; at < n;) {
    const char *nm = p + at;
    size_t nl = strcspn(nm, "/"), cl = at + nl;
    if (w->where == 1 && !S_ISDIR(w->a.mode)) return -20;
    if (w->where == 2 && !S_ISDIR(w->e->st.mode)) return -20;
    if (w->where == 1) { if (at > 1) low = sx_dir_low(x, &w->a, p, at - 1, low); sino = w->ino; }
    else sino = 0;
    w->pino = sino; w->plow = low;
    w->where = 0; w->e = NULL;
    int hidden = 0;
    if (sino) {
      int r = ns_lookup(s, sino, nm, nl, &w->ino);
      if (r == 0 && !ns_getattr(s, w->ino, &w->a)) w->where = 1;
      else if (r == 1) hidden = 1;
      else if (r != -2) return r < 0 ? r : -5;
    }
    if (!w->where && !hidden && low && (w->e = ix_find(x, p, cl))) w->where = 2;
    if (!w->where && cl < n) return -2;
    at = cl + 1;
  }
  return 0;
}
// a path's last component split off: its parent's canonical path in dir
static const char *sx_base(const char *p, char *dir, size_t *nl) {
  const char *b = strrchr(p, '/') + 1;
  size_t dl = (size_t)(b - p) > 1 ? (size_t)(b - p) - 1 : 1;
  memcpy(dir, p, dl); dir[dl] = 0;
  *nl = strlen(b);
  return b;
}
// g as the engine sees it, links followed (the last one too): 0, *w its entry
static int sx_follow(nstore *s, const struct ix *x, const char *g, struct sxw *w) {
  char p[4096], cur[4096];
  if (tar_path(g, p, sizeof p)) return -2;
  for (int links = 0; links <= 40; links++) {
    size_t n = strlen(p), at = 1;
    int again = 0;
    for (;;) {  // the shortest prefix that is a link, else the whole path
      size_t cl = n;
      if (at < n) { cl = at + strcspn(p + at, "/"); }
      memcpy(cur, p, cl); cur[cl] = 0;
      int r = sx_walk(s, x, cur, w);
      if (r) return r;
      if (!w->where) return -2;
      int lnk = w->where == 1 ? S_ISLNK(w->a.mode) : S_ISLNK(w->e->st.mode);
      if (lnk && cl > 1) {
        char t[4096];
        if (w->where == 1) { int64_t k = ns_readlink(s, w->ino, t, sizeof t - 1); if (k < 0) return (int)k; t[k] = 0; }
        else snprintf(t, sizeof t, "%.*s", (int)w->e->link_len, x->strs + w->e->link_off);
        char dir[4096], np[8400];
        size_t bl;
        sx_base(cur, dir, &bl);
        snprintf(np, sizeof np, "%s/%s%s", t[0] == '/' ? "" : (strcmp(dir, "/") ? dir : ""), t, p + cl);
        // ".." against what is canonical already, as the walk goes
        char out[4096] = "";
        size_t ol = 0;
        for (char *tok = strtok(np, "/"); tok; tok = strtok(NULL, "/")) {
          if (!strcmp(tok, ".")) continue;
          if (!strcmp(tok, "..")) { while (ol && out[ol - 1] != '/') ol--; if (ol) ol--; out[ol] = 0; continue; }
          int k = snprintf(out + ol, sizeof out - ol, "/%s", tok);
          if (k < 0 || (size_t)k >= sizeof out - ol) return -36;
          ol += (size_t)k;
        }
        strlcpy(p, ol ? out : "/", sizeof p);
        again = 1;
        break;
      }
      if (cl >= n) return 0;
      at = cl + 1;
    }
    if (!again) return 0;
  }
  return -40;
}
// g resolved in the root as BuildKit's copy resolves its paths (RootPath): each link on the way followed
// inside the root (an absolute target from the root, ".." stopping at it), the last one too when last;
// below a component that is missing what follows kept as written (until a ".." comes back above it).
// 0: the canonical path in out
int dkl_store_resolve(const char *lower, const char *upper, const char *g, int last, char *out, size_t ln) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  nstore *s;
  if (ns_open(upper, 0, &s)) { ix_close(&x); return -1; }
  char rest[8400], done[4096] = "";  // what is still to walk; the canonical prefix walked
  size_t dl = 0;
  int r = 0, links = 0, gone = 0;  // (gone: components below a missing one)
  if (tar_path(g, rest, sizeof rest)) r = -2;
  char *at = rest;
  while (!r && *at) {
    while (*at == '/') at++;
    if (!*at) break;
    size_t nl = strcspn(at, "/");
    int final = !at[nl] || !at[nl + strspn(at + nl, "/")];
    if (nl == 1 && at[0] == '.') { at += nl; continue; }
    if (nl == 2 && at[0] == '.' && at[1] == '.') {
      while (dl && done[dl - 1] != '/') dl--;
      if (dl) dl--;
      done[dl] = 0;
      if (gone) gone--;
      at += nl;
      continue;
    }
    if (dl + 1 + nl >= sizeof done) { r = -36; break; }
    done[dl] = '/'; memcpy(done + dl + 1, at, nl); done[dl + 1 + nl] = 0;
    struct sxw w;
    if (gone || sx_walk(s, &x, done, &w) || !w.where) {  // missing (or below a file): as written
      gone++;
      dl += 1 + nl; at += nl;
      continue;
    }
    int lnk = w.where == 1 ? S_ISLNK(w.a.mode) : S_ISLNK(w.e->st.mode);
    if (!lnk || (final && !last)) { dl += 1 + nl; at += nl; continue; }
    if (++links > 255) { r = -40; break; }
    char t[4096];
    if (w.where == 1) { int64_t k = ns_readlink(s, w.ino, t, sizeof t - 1); if (k < 0) { r = (int)k; break; } t[k] = 0; }
    else snprintf(t, sizeof t, "%.*s", (int)w.e->link_len, x.strs + w.e->link_off);
    char np[sizeof rest];
    int k = snprintf(np, sizeof np, "%s/%s", t, at + nl);
    if (k < 0 || (size_t)k >= sizeof np) { r = -36; break; }
    memcpy(rest, np, (size_t)k + 1);
    at = rest;
    done[dl] = 0;
    if (t[0] == '/') { dl = 0; done[0] = 0; }
  }
  if (!r) snprintf(out, ln, "%s", dl ? done : "/");
  ns_close(s);
  ix_close(&x);
  return r;
}
static char *sx_read(const struct ix *x, const char *upper, const char *g, size_t *len) {
  nstore *s;
  if (ns_open(upper, 0, &s)) return NULL;
  struct sxw w;
  char *p = NULL;
  if (!sx_follow(s, x, g, &w)) {
    if (w.where == 1 && S_ISREG(w.a.mode) && w.a.data) {
      char h[1200];
      ns_data_path(s, w.a.data, h, sizeof h);
      int fd = open(h, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (fd >= 0) { p = read_fd_all(fd, len); close(fd); }
    } else if (w.where == 2 && S_ISREG(w.e->st.mode) && (p = malloc((size_t)w.e->st.size + 1))) {
      ssize_t k = ix_pread(x, w.e, p, (size_t)w.e->st.size, 0);
      if (k < 0 || k != w.e->st.size) { free(p); p = NULL; }
      else { p[k] = 0; *len = (size_t)k; }
    }
  }
  ns_close(s);
  return p;
}

// a store's entry written at host path h, its owner and mode recorded as dockless records them on the Mac
#define SX_LINKED (1ull << 63)  // (tl_links: a store inode's key, apart from the image's)
static int sx_put(nstore *s, uint64_t ino, const struct ns_attr *a, const char *h) {
  uint32_t m = a->mode;
  int r = 0;
  if (S_ISREG(m) && a->nlink > 1) {
    for (size_t i = 0; i < tl_nlinks; i++) if (tl_links[i].ino == (ino | SX_LINKED)) return link(tl_links[i].path, h);
    struct linked *l = realloc(tl_links, (tl_nlinks + 1) * sizeof *l);
    if (l) { tl_links = l; tl_links[tl_nlinks].ino = ino | SX_LINKED; tl_links[tl_nlinks].path = strdup(h); tl_nlinks++; }
  }
  if (S_ISDIR(m)) r = mkdir(h, 0700) && errno != EEXIST ? -1 : 0;
  else if (S_ISREG(m)) {
    char d[1200];
    ns_data_path(s, a->data, d, sizeof d);
    if (!a->data || clonefile(d, h, CLONE_NOFOLLOW)) {  // (no host object: an empty file)
      int fd = open(h, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (fd < 0) return -1;
      if (a->data) {
        int in = open(d, O_RDONLY | O_CLOEXEC);
        char b[65536]; ssize_t k = in < 0 ? -1 : 0;
        while (in >= 0 && (k = read(in, b, sizeof b)) > 0) if (write(fd, b, (size_t)k) != k) { k = -1; break; }
        if (in >= 0) close(in);
        if (k < 0) r = -1;
      }
      close(fd);
      if (r) { unlink(h); return r; }
    } else {
      removexattr(h, INO_XATTR, XATTR_NOFOLLOW);
      removexattr(h, ORIGIN_XATTR, XATTR_NOFOLLOW);
    }
  } else if (S_ISLNK(m)) {
    char t[4096];
    int64_t k = ns_readlink(s, ino, t, sizeof t - 1);
    if (k < 0) return -1;
    t[k] = 0;
    r = symlink(t, h);
  } else if (S_ISFIFO(m)) r = mkfifo(h, 0600);
  else return 0;  // (a device, a socket: not made on the Mac)
  if (r) return r;
  if (!S_ISLNK(m)) {
    if (a->uid || a->gid) set_owner(h, -1, a->uid, a->gid);
    set_mode(h, -1, m & 07777);
  }
  struct timespec ts[2] = {{a->atime / 1000000000, a->atime % 1000000000}, {a->mtime / 1000000000, a->mtime % 1000000000}};
  utimensat(AT_FDCWD, h, ts, AT_SYMLINK_NOFOLLOW);
  return 0;
}
// Directory walks can be thousands of levels deep, even on a small server thread.
// Keep the pending listings on the heap and reuse one path, cut back on ascent.
struct sx_dir {
  struct sx_dir *parent;
  size_t len;
  uint64_t ino;
  struct ns_attr a;
  struct ns_dent *ents;
  int count, next;
  const struct idx_ent *e;
  uint32_t child;
};
static int sx_push(struct sx_dir **stack, size_t len, nstore *s, uint64_t ino, const struct idx_ent *e) {
  struct sx_dir *d = calloc(1, sizeof *d);
  if (!d) return -1;
  if (ino) {
    if (ns_getattr(s, ino, &d->a) || ns_list(s, ino, 1, &d->ents, &d->count)) { free(d); return -1; }
    if (d->a.flags & NS_OPAQUE) e = NULL;
  }
  d->parent = *stack;
  d->len = len;
  d->ino = ino;
  d->e = e;
  *stack = d;
  return 0;
}
static void sx_pop(struct sx_dir **stack) {
  struct sx_dir *d = *stack;
  *stack = d->parent;
  free(d->ents);
  free(d);
}
// Next visible child, store first. For a store directory, e is the image directory below it.
static int sx_next(struct sx_dir *d, nstore *s, const struct ix *x, char *path, size_t cap, struct sxw *w) {
  const struct idx_ent *e = d->e;
  char *tail = path + d->len;
  size_t left = cap - d->len;
  while (d->next < d->count) {
    struct ns_dent *ent = &d->ents[d->next++];
    if (!ent->ino) continue;
    if ((size_t)snprintf(tail, left, "/%.*s", (int)ent->len, ent->name) >= left) return -1;
    w->ino = ent->ino;
    if (ns_getattr(s, w->ino, &w->a)) return -1;
    w->e = NULL;
    if (S_ISDIR(w->a.mode) && e) {
      char g[4096];
      int k = snprintf(g, sizeof g, "%.*s%s", e->path_len > 1 ? (int)e->path_len : 0, x->strs + e->path_off, tail);
      if ((size_t)k < sizeof g) w->e = ix_find(x, g, (size_t)k);
      if (w->e && !S_ISDIR(w->e->st.mode)) w->e = NULL;
    }
    return 1;
  }
  while (e && d->child < e->child_count) {
    const struct idx_ent *c = &x->ents[x->children[e->child_start + d->child++]];
    int nl = (int)(c->path_len - c->name_off);
    const char *nm = x->strs + c->path_off + c->name_off;
    uint64_t i;
    if (d->ino && ns_lookup(s, d->ino, nm, (size_t)nl, &i) >= 0) continue;
    if ((size_t)snprintf(tail, left, "/%.*s", nl, nm) >= left) return -1;
    w->ino = 0;
    w->e = c;
    return 1;
  }
  *tail = 0;
  return 0;
}
static int sx_export_merged(nstore *s, const struct ix *x, uint64_t dir, const struct idx_ent *e, const char *dst) {
  char path[PATH_MAX];
  if (strlcpy(path, dst, sizeof path) >= sizeof path) return -1;
  struct sx_dir *d = NULL;
  int r = sx_push(&d, strlen(path), s, dir, e);
  while (d && !r) {
    struct sxw w;
    int next = sx_next(d, s, x, path, sizeof path, &w);
    if (next < 0) { r = -1; break; }
    if (!next) {  // directory metadata after its children
      w.ino = d->ino;
      w.a = d->a;
      w.e = d->e;
      sx_pop(&d);
    } else if (S_ISDIR(w.ino ? w.a.mode : w.e->st.mode)) {
      if (mkdir(path, 0700) && errno != EEXIST) r = -1;
      else r = sx_push(&d, strlen(path), s, w.ino, w.e);
      continue;
    }
    if ((w.ino ? sx_put(s, w.ino, &w.a, path) : put_entry(x, w.e, path)) && errno != EEXIST) r = -1;
  }
  while (d) sx_pop(&d);
  return r;
}
static int sx_export(const struct ix *x, const char *upper, const char *g, const char *dst, int depth0) {
  nstore *s;
  if (ns_open(upper, 0, &s)) return -1;
  char canon[4096];
  struct sxw w;
  int r = -1;
  if (tar_path(g, canon, sizeof canon) || sx_walk(s, x, canon, &w) || !w.where) goto out;
  if (w.where == 1 && !S_ISDIR(w.a.mode)) { r = sx_put(s, w.ino, &w.a, dst); goto out; }
  if (w.where == 2 && !S_ISDIR(w.e->st.mode)) { r = put_entry(x, w.e, dst); goto out; }
  if (mkdir(dst, 0700) && errno != EEXIST) goto out;
  if (depth0) {
    r = w.where == 1 ? sx_put(s, w.ino, &w.a, dst) : put_entry(x, w.e, dst);
    if (r && errno == EEXIST) r = 0;
  } else {
    const struct idx_ent *e = w.where == 2 ? w.e : NULL;
    if (w.where == 1 && strcmp(canon, "/") && w.plow) { const struct idx_ent *d = ix_find(x, canon, strlen(canon)); if (d && S_ISDIR(d->st.mode)) e = d; }
    if (w.where == 1 && !strcmp(canon, "/")) e = w.e;
    r = sx_export_merged(s, x, w.where == 1 ? w.ino : 0, e, dst);
  }
out:
  ns_close(s);
  return r;
}

// ---- the store's entries made by the server (outside any engine): each a host object first, then its row
// a new entry under dir; a regular file's contents from fill(arg, fd) (NULL: empty); times in ns (-1: now)
// (xa: its extended attributes, set with it; NULL for none)
static int sx_make_x(nstore *s, uint64_t dir, const char *nm, size_t nl, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t rdev,
                     const char *target, int (*fill)(void *, int), void *arg, int64_t atime, int64_t mtime, const struct ns_xattr *xa, size_t nxa,
                     uint64_t *ino) {
  uint64_t id = 0, i = 0;
  char h[1200];
  int r;
  if (S_ISREG(mode) || S_ISFIFO(mode)) {
    if ((r = ns_data_new(s, &id, h, sizeof h))) return r;
    if (S_ISFIFO(mode)) { if (mkfifo(h, 0600)) return -lerr(errno); }
    else {
      int fd = open(h, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
      if (fd < 0) return -lerr(errno);
      r = fill ? fill(arg, fd) : 0;
      if (!r && mtime >= 0) { struct timespec ts[2] = {{atime / 1000000000, atime % 1000000000}, {mtime / 1000000000, mtime % 1000000000}}; futimens(fd, ts); }
      close(fd);
      if (r) { unlink(h); return r; }
    }
  }
  r = ns_make_x(s, dir, nm, nl, mode, uid, gid, rdev, id, target, target ? strlen(target) : 0, xa, nxa, &i);
  if (r) { if (id) unlink(h); return r; }
  if (id) ns_mark(h, i);
  if (!S_ISREG(mode) && mtime >= 0) ns_utimes(s, i, atime, mtime);
  if (ino) *ino = i;
  return 0;
}
static int sx_make(nstore *s, uint64_t dir, const char *nm, size_t nl, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t rdev,
                   const char *target, int (*fill)(void *, int), void *arg, int64_t atime, int64_t mtime, uint64_t *ino) {
  return sx_make_x(s, dir, nm, nl, mode, uid, gid, rdev, target, fill, arg, atime, mtime, NULL, 0, ino);
}
struct sx_ifill { const struct ix *x; const struct idx_ent *e; };
static int sx_fill_image(void *arg, int fd) {
  struct sx_ifill *f = arg;
  char b[65536]; ssize_t k; uint64_t off = 0;
  while ((k = ix_pread(f->x, f->e, b, sizeof b, off)) > 0) { if (write(fd, b, (size_t)k) != k) return -lerr(errno); off += (uint64_t)k; }
  char o[24];
  snprintf(o, sizeof o, "%llx", (unsigned long long)f->e->st.ino);
  fsetxattr(fd, ORIGIN_XATTR, o, strlen(o), 0, 0);
  return k < 0 || off != (uint64_t)f->e->st.size ? -5 : 0;
}
// the image's entry e copied into the store under dir (its other names, copied already: links to it)
static int sx_from_image(nstore *s, const struct ix *x, const struct idx_ent *e, uint64_t dir, const char *nm, size_t nl, uint64_t *ino) {
  uint32_t m = e->st.mode;
  if (S_ISREG(m) && e->st.nlink > 1) for (size_t i = 0; i < tl_nlinks; i++) if (tl_links[i].ino == e->st.ino) {
    uint64_t to = strtoull(tl_links[i].path, NULL, 16);
    int r = ns_link(s, to, dir, nm, nl);
    if (!r && ino) *ino = to;
    return r;
  }
  char t[4096];
  if (S_ISLNK(m)) snprintf(t, sizeof t, "%.*s", (int)e->link_len, x->strs + e->link_off);
  struct sx_ifill f = {x, e};
  uint64_t i;
  size_t xl, nxa;
  const char *xa = ix_xattrs(x, e, &xl);
  struct ns_xattr *xs;
  int r = xa_array(xa, xl, &xs, &nxa);
  if (r) return r;
  r = sx_make_x(s, dir, nm, nl, m, e->st.uid, e->st.gid, e->st.rdev, S_ISLNK(m) ? t : NULL, S_ISREG(m) ? sx_fill_image : NULL, &f,
                e->st.atime * 1000000000 + e->st.atime_ns, e->st.mtime * 1000000000 + e->st.mtime_ns, xs, nxa, &i);
  free(xs);
  if (r) return r;
  if (S_ISREG(m) && e->st.nlink > 1) {
    struct linked *l = realloc(tl_links, (tl_nlinks + 1) * sizeof *l);
    char v[24];
    snprintf(v, sizeof v, "%llx", (unsigned long long)i);
    if (l) { tl_links = l; tl_links[tl_nlinks].ino = e->st.ino; tl_links[tl_nlinks].path = strdup(v); tl_nlinks++; }
  }
  if (ino) *ino = i;
  return 0;
}
// the image's directory d copied, all below it, into the store's directory dir
static int sx_from_image_all(nstore *s, const struct ix *x, const struct idx_ent *d, uint64_t dir) {
  struct copy_dir { struct copy_dir *parent; const struct idx_ent *e; uint64_t ino; uint32_t next; };
  struct copy_dir root = {NULL, d, dir, 0}, *at = &root;
  int r = 0;
  for (;;) {
    if (r || at->next == at->e->child_count) {
      if (at == &root) return r;
      struct copy_dir *done = at;
      at = at->parent;
      free(done);
      continue;
    }
    const struct idx_ent *c = &x->ents[x->children[at->e->child_start + at->next++]];
    uint64_t ci;
    r = sx_from_image(s, x, c, at->ino, x->strs + c->path_off + c->name_off, c->path_len - c->name_off, &ci);
    if (r == -17) { r = 0; continue; }  // (the store has it already)
    if (!r && S_ISDIR(c->st.mode)) {
      struct copy_dir *child = malloc(sizeof *child);
      if (!child) { r = -1; continue; }
      *child = (struct copy_dir){at, c, ci, 0};
      at = child;
    }
  }
}
// canonical path p made present in the store: the image's directories on the way copied up (no link
// followed: a link or a file on the way refused), missing ones made 0755 (mkdirs), a deleted one made
// anew and opaque; all: the entry itself too, a directory with all below it. *ino: the store's entry
static int sx_up(nstore *s, const struct ix *x, const char *p, int all, int mkdirs, uint64_t *ino) {
  struct ns_attr a;
  if (ns_getattr(s, NS_ROOT, &a)) return -5;
  uint64_t sino = NS_ROOT;
  int low = !(a.flags & NS_OPAQUE);
  size_t n = strlen(p);
  for (size_t at = 1; at < n;) {
    const char *nm = p + at;
    size_t nl = strcspn(nm, "/"), cl = at + nl;
    int last = cl >= n;
    uint64_t i;
    int r = ns_lookup(s, sino, nm, nl, &i);
    if (r == 0) {
      if (ns_getattr(s, i, &a)) return -5;
      if (!S_ISDIR(a.mode)) { if (!last || mkdirs) return -20; }
      else low = sx_dir_low(x, &a, p, cl, low);
    } else if (r == 1) {  // deleted in the container
      if (!mkdirs) return -2;
      if ((r = sx_make(s, sino, nm, nl, S_IFDIR | 0755, 0, 0, 0, NULL, NULL, NULL, -1, -1, &i))) return r;
      low = 0;
    } else if (r == -2) {
      const struct idx_ent *e = low ? ix_find(x, p, cl) : NULL;
      if (e && !S_ISDIR(e->st.mode) && !(last && all)) return -20;
      if (e) {
        if ((r = sx_from_image(s, x, e, sino, nm, nl, &i))) return r;
        if (last && all && S_ISDIR(e->st.mode) && (r = sx_from_image_all(s, x, e, i))) return r;
      } else if (mkdirs) {
        if ((r = sx_make(s, sino, nm, nl, S_IFDIR | 0755, 0, 0, 0, NULL, NULL, NULL, -1, -1, &i))) return r;
        low = 0;
      } else return -2;
    } else return r;
    sino = i;
    at = cl + 1;
  }
  *ino = sino;
  return 0;
}
static int sx_layers_up(const struct ix *x, const char *upper, const char *g, int all, int mkdirs, char *out, size_t outlen) {
  nstore *s;
  if (ns_open(upper, 0, &s)) return -1;
  char canon[4096];
  uint64_t ino;
  links_reset();
  int r = tar_path(g, canon, sizeof canon) || sx_up(s, x, canon, all, mkdirs, &ino) ? -1 : 0;
  links_reset();
  ns_close(s);
  if (!r && (size_t)snprintf(out, outlen, "%s%s", upper, strcmp(canon, "/") ? canon : "") >= outlen) return -1;
  return r;
}

// a new store at dir (a container's root): /dev, /dev/shm, /dev/mqueue and /dev/pts with Docker's modes
int dkl_store_create(const char *dir) {
  nstore *s;
  if (ns_open(dir, 1, &s)) return -1;
  uint64_t dev, i;
  int r = sx_make(s, NS_ROOT, "dev", 3, S_IFDIR | 0755, 0, 0, 0, NULL, NULL, NULL, -1, -1, &dev);
  if (!r) r = sx_make(s, dev, "shm", 3, S_IFDIR | 01777, 0, 0, 0, NULL, NULL, NULL, -1, -1, &i);
  if (!r) r = sx_make(s, dev, "mqueue", 6, S_IFDIR | 01777, 0, 0, 0, NULL, NULL, NULL, -1, -1, &i);
  if (!r) r = sx_make(s, dev, "pts", 3, S_IFDIR | 0755, 0, 0, 0, NULL, NULL, NULL, -1, -1, &i);
  ns_close(s);
  return r ? -1 : 0;
}

// ---- docker cp into a store: an archive extracted into the directory at g, as
// Docker's daemon does (the archive's owners, modes and times; a directory never replaced by a
// non-directory, nor the other way)
struct sx_tfill { struct tarin *t; uint64_t size; char *buf; size_t bn; };
static int sx_fill_tar(void *arg, int fd) {
  struct sx_tfill *f = arg;
  for (uint64_t left = f->size; left;) {
    size_t c = left < f->bn ? (size_t)left : f->bn;
    if (tar_read(f->t, f->buf, c) != (ssize_t)c) return -5;
    if (write(fd, f->buf, c) != (ssize_t)c) return -lerr(errno);
    left -= c;
  }
  f->size = 0;
  return 0;
}
struct sx_dtime { uint64_t ino; int64_t mtime; };
// the store's root about to be given an archive's "./" attributes: its own from then on (NS_XATTRS), the image
// root's copied in first while it had none, as the guest's first change copies them (sys/xattr.c). 0, or -1
static int sx_root_own(nstore *s, const struct ix *x) {
  struct ns_attr a;
  if (ns_getattr(s, NS_ROOT, &a)) return -1;
  if (a.flags & NS_XATTRS) return 0;
  struct ns_xattr *xs = NULL;
  size_t nx = 0, l;
  const struct idx_ent *e = x && ns_listxattr(s, NS_ROOT, NULL, 0) <= 0 ? ix_find(x, "/", 1) : NULL;
  if (e && xa_array(ix_xattrs(x, e, &l), l, &xs, &nx)) return -1;
  int r = ns_xattr_change(s, NS_ROOT, xs, nx, NS_XATTRS, 0, NULL, NULL, 0, 0);
  free(xs);
  return r ? -1 : 0;
}
int dkl_store_put(const char *lower, const char *upper, const char *g, const char *tarpath, int64_t own_uid, int64_t own_gid, int32_t fmode, int keep_dir_modes, char *err, size_t errlen) {
#define FAIL(...) do { snprintf(err, errlen, __VA_ARGS__); goto fail; } while (0)
  struct ix x;
  nstore *s = NULL;
  struct tarin t;
  memset(&t, 0, sizeof t);
  t.fd = -1;
  int r = -1, have_x = 0;
  char *buf = NULL;
  struct tar_entry entry = {0};
  struct sx_dtime *dt = NULL;
  size_t ndt = 0;
  char base[4096];
  uint64_t top;
  links_reset();
  memset(&x, 0, sizeof x);  // (no lower: a store of its own, a volume)
  if (lower && ix_open(&x, lower)) FAIL("the image is not readable");
  have_x = 1;
  if (ns_open(upper, 0, &s)) FAIL("the container's root is not readable");
  if (tar_path(g, base, sizeof base)) FAIL("no such directory");
  {
    struct ns_attr a;
    if (sx_up(s, &x, base, 0, 0, &top) || ns_getattr(s, top, &a) || !S_ISDIR(a.mode)) FAIL("no such directory");
  }
  if ((t.fd = open(tarpath, O_RDONLY | O_CLOEXEC)) < 0) FAIL("%s: %s", tarpath, strerror(errno));
  const char *why = tar_start(&t, 0);
  if (why) FAIL("%s", why);
  enum { BUFSZ = 1 << 20 };
  if (!(buf = malloc(BUFSZ))) FAIL("out of memory");
  for (;;) {
    int next = tar_next(&t, &entry, 0, err, errlen);
    if (next < 0) goto fail;
    if (!next) break;
    char *name = entry.name, *linkname = entry.linkname, type = entry.type;
    uint64_t size = entry.size;
    uint32_t uid = entry.uid, gid = entry.gid, perm = entry.perm;
    char rel[4096], full[8200];
    int64_t mtime = entry.mtime * 1000000000 + entry.mtime_ns;
    uint64_t rdev = dev_linux(entry.ma, entry.mi);
    if (own_uid >= 0) { uid = (uint32_t)own_uid; gid = (uint32_t)own_gid; }
    if (tar_path(name, rel, sizeof rel)) FAIL("archive refused (a path outside the directory: %s)", name);
    snprintf(full, sizeof full, "%s%s", strcmp(base, "/") ? base : "", strcmp(rel, "/") ? rel : "");
    if (!full[0]) strcpy(full, "/");
    uint32_t mode = 0;
    switch (type) {
      case '0': case 0: case '7': mode = S_IFREG | (fmode >= 0 ? (uint32_t)fmode & 07777 : perm); break;
      case '1': mode = S_IFREG; break;
      case '2': mode = S_IFLNK | 0777; break;
      case '3': mode = S_IFCHR | perm; break;
      case '4': mode = S_IFBLK | perm; break;
      case '5': mode = S_IFDIR | perm; break;
      case '6': mode = S_IFIFO | perm; break;
      case 'S': FAIL("%s: unsupported GNU sparse archive entry", name);
      default: FAIL("%s: unsupported tar entry type 0x%02x", name, (unsigned char)type);
    }
    struct sx_tfill f = {&t, (type == '0' || type == 0 || type == '7') ? size : 0, buf, BUFSZ};
    uint64_t skip = size - f.size;
    if (mode && strcmp(full, "/")) {
      char dir[8200];
      size_t nl;
      const char *nm = sx_base(full, dir, &nl);
      uint64_t pino, ino;
      struct sxw w;
      int e = sx_up(s, &x, dir, 0, 1, &pino);
      if (e) FAIL("%s: %s", name, e == -20 ? "not a directory" : strerror(-e));
      if ((e = sx_walk(s, &x, full, &w))) FAIL("%s: %s", name, strerror(-e));
      int isdir = w.where == 1 ? S_ISDIR(w.a.mode) : w.where == 2 ? S_ISDIR(w.e->st.mode) : -1;
      if (isdir == 1 && !S_ISDIR(mode)) FAIL("cannot overwrite directory \"%s\" with non-directory \"%s\"", full, name);
      if (isdir == 0 && S_ISDIR(mode)) FAIL("cannot overwrite non-directory \"%s\" with directory \"%s\"", full, name);
      if (w.where == 1 && S_ISDIR(mode)) {  // (a directory there already: the archive's metadata on it)
        if (!keep_dir_modes) ns_chmod(s, w.ino, perm);
        ns_chown(s, w.ino, uid, gid);
        ino = w.ino;
      } else {
        if (w.where == 1 && (e = ns_unlink(s, pino, nm, nl, 0, 0))) FAIL("%s: %s", name, strerror(-e));
        if (type == '1') {
          char tg[4096], tf[8200];
          struct sxw lw;
          if (tar_path(linkname, tg, sizeof tg)) FAIL("archive refused (a link outside the directory)");
          snprintf(tf, sizeof tf, "%s%s", strcmp(base, "/") ? base : "", tg);
          if (sx_walk(s, &x, tf, &lw) || !lw.where) FAIL("%s: a link to nothing (%s)", name, linkname);
          uint64_t to = lw.ino;
          if (lw.where == 2 && (e = sx_up(s, &x, tf, 1, 0, &to))) FAIL("%s: %s", name, strerror(-e));
          if ((e = ns_link(s, to, pino, nm, nl))) FAIL("%s: %s", name, strerror(-e));
          ino = 0;
        } else {
          e = sx_make(s, pino, nm, nl, mode, uid, gid, S_ISCHR(mode) || S_ISBLK(mode) ? rdev : 0, S_ISLNK(mode) ? linkname : NULL,
                      S_ISREG(mode) ? sx_fill_tar : NULL, &f, mtime, mtime, &ino);
          if (e) FAIL("%s: %s", name, strerror(-e));
        }
      }
      if (ino && entry.xal) xa_up(entry.xa, entry.xal, s, ino);  // (as Docker's extraction, one the store refuses left out)
      if (ino && S_ISDIR(mode)) {
        struct sx_dtime *d2 = realloc(dt, (ndt + 1) * sizeof *dt);
        if (d2) { dt = d2; dt[ndt].ino = ino; dt[ndt].mtime = mtime; ndt++; }
      }
    } else if (mode && S_ISDIR(mode)) {  // ("." : the directory itself)
      if (!keep_dir_modes) ns_chmod(s, top, perm);
      ns_chown(s, top, uid, gid);
      if (entry.xal && (top != NS_ROOT || !sx_root_own(s, have_x ? &x : NULL))) xa_up(entry.xa, entry.xal, s, top);
      struct sx_dtime *d2 = realloc(dt, (ndt + 1) * sizeof *dt);
      if (d2) { dt = d2; dt[ndt].ino = top; dt[ndt].mtime = mtime; ndt++; }
    }
    skip += f.size;  // (contents not taken: an entry refused above never gets here)
    uint64_t padn = (512 - (size & 511)) & 511;
    for (uint64_t left = skip + padn; left;) {
      size_t c = left < BUFSZ ? (size_t)left : BUFSZ;
      if (tar_read(&t, buf, c) != (ssize_t)c) FAIL("truncated tar");
      left -= c;
    }
  }
  if (t.gz || t.zs || t.bz || t.xz) {  // the compressed stream's trailer follows the tar's end
    ssize_t k;
    while ((k = tar_read(&t, buf, BUFSZ)) > 0) {}
    if (k < 0) FAIL("invalid compressed archive");
  }
  for (size_t i = ndt; i-- > 0;) ns_utimes(s, dt[i].ino, dt[i].mtime, dt[i].mtime);  // (last: entries made in them moved theirs)
  r = 0;
fail:
  links_reset();
  free(dt);
  free(buf);
  free(entry.xa);
  free(entry.xk);
  tar_close(&t);
  if (s) ns_close(s);
  if (have_x) ix_close(&x);
  return r;
#undef FAIL
}

// ---- docker cp out of a store: the tree at g as a tar on fd, its top entry named top; Linux's names,
// owners and modes as the store and the image have them (PAX records where ustar's fields fall short)
// a store inode's extended attributes as a table's entry holds them, appended to *xa (*xal bytes, *cap room): 0,
// or -1 (the names as many as the store has: past listxattr's 64 KB too, which a layer's records may give)
static int ns_xa(nstore *s, uint64_t ino, char **xa, size_t *xal, size_t *cap) {
  static __thread char v[65536];
  char *names = NULL;
  int64_t n;
  for (;;) {  // (sized first; one set meanwhile: sized again)
    if ((n = ns_listxattr(s, ino, NULL, 0)) <= 0) return n < 0 ? -1 : 0;
    char *g = realloc(names, (size_t)n);
    if (!g) { free(names); return -1; }
    names = g;
    if ((n = ns_listxattr(s, ino, names, (size_t)n)) != -34) break;
  }
  int r = n < 0 ? -1 : 0;
  for (int64_t at = 0; !r && at < n;) {
    size_t nl = strnlen(names + at, (size_t)(n - at));
    int64_t vl = ns_getxattr(s, ino, names + at, v, sizeof v);
    if (vl >= 0 && xa_append(xa, xal, cap, names + at, nl, v, (size_t)vl)) r = -1;
    at += (int64_t)nl + 1;
  }
  free(names);
  return r;
}

// xattrs: what of an entry's extended attributes the archive carries: 0 none, 1 all (a stage's files copied, an
// image's exported), 2 security.capability alone (docker cp's archive of a container's, as Docker's)
struct tw {
  int fd;
  const struct ix *x;
  nstore *s;
  int first_copy;
  CC_SHA256_CTX *hash;
  dkl_copy_filter filter;
  void *ctx;
  size_t prefix;
  int xattrs;
  char *xa;
  size_t xal, xacap;
};
// the extended attributes of the entry tw_write writes (the store's ino, or the image's e), in w->xa
static int tw_xattrs(struct tw *w, uint64_t ino, const struct idx_ent *e) {
  w->xal = 0;
  if (!w->xattrs) return 0;
  const char *raw = NULL;
  size_t rl = 0;
  if (ino && w->xattrs == 1) return ns_xa(w->s, ino, &w->xa, &w->xal, &w->xacap);
  if (ino) {  // (security.capability alone: that one asked for)
    static __thread char v[24];
    int64_t vl = ns_getxattr(w->s, ino, "security.capability", v, sizeof v);
    return vl >= 0 ? xa_append(&w->xa, &w->xal, &w->xacap, "security.capability", 19, v, (size_t)vl) : 0;
  }
  raw = ix_xattrs(w->x, e, &rl);
  int r = 0;
  size_t at = 0, nl;
  const char *nm, *v;
  uint32_t vl;
  while (!r && xa_next(raw, rl, &at, &nm, &nl, &v, &vl))
    if (w->xattrs == 1 || !strcmp(nm, "security.capability")) r = xa_append(&w->xa, &w->xal, &w->xacap, nm, nl, v, vl);
  return r;
}
static int tw_put(int fd, const void *b, size_t n) {
  for (const char *p = b; n;) {
    ssize_t k = write(fd, p, n);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return -1;
    p += k; n -= (size_t)k;
  }
  return 0;
}
static void tw_oct(char *f, size_t n, uint64_t v) { snprintf(f, n, "%0*llo", (int)n - 1, (unsigned long long)v); }
static size_t tw_rec(char *out, size_t cap, const char *key, const char *v) {  // "len key=value\n"
  size_t body = strlen(key) + strlen(v) + 3, len = body + 1;
  while ((size_t)snprintf(NULL, 0, "%zu", len) + body != len) len = (size_t)snprintf(NULL, 0, "%zu", len) + body;
  return (size_t)snprintf(out, cap, "%zu %s=%s\n", len, key, v);
}
static int tw_hdr1(int fd, const char *name, char type, uint32_t perm, uint32_t uid, uint32_t gid, uint64_t size, int64_t mtime, const char *link, uint64_t rdev) {
  char h[512];
  memset(h, 0, sizeof h);
  strncpy(h, name, 100);
  tw_oct(h + 100, 8, perm & 07777);
  tw_oct(h + 108, 8, uid > 07777777 ? 0 : uid);
  tw_oct(h + 116, 8, gid > 07777777 ? 0 : gid);
  tw_oct(h + 124, 12, size > 077777777777ull ? 0 : size);
  tw_oct(h + 136, 12, mtime < 0 ? 0 : (uint64_t)mtime);
  h[156] = type;
  if (link) strncpy(h + 157, link, 100);
  memcpy(h + 257, "ustar\0" "00", 8);
  if (type == '3' || type == '4') tar_device(h, rdev);
  memset(h + 148, ' ', 8);
  unsigned sum = 0;
  for (int i = 0; i < 512; i++) sum += (unsigned char)h[i];
  snprintf(h + 148, 8, "%06o", sum);
  return tw_put(fd, h, 512);
}
// (with the entry's extended attributes, tw_xattrs's, but for a hard link's)
static int tw_hdr(struct tw *w, const char *name, char type, uint32_t perm, uint32_t uid, uint32_t gid, uint64_t size, int64_t mtime_ns, const char *link, uint64_t rdev) {
  size_t xal = type == '1' ? 0 : w->xal;
  if (w->hash) {  // COPY key: the archive's entries without their times or padding
    uint64_t fields[] = {type, perm, uid, gid, size, rdev};
    CC_SHA256_Update(w->hash, fields, sizeof fields);
    CC_SHA256_Update(w->hash, name, (CC_LONG)strlen(name) + 1);
    if (link) CC_SHA256_Update(w->hash, link, (CC_LONG)strlen(link) + 1);
    if (xal) CC_SHA256_Update(w->hash, w->xa, (CC_LONG)xal);
    return 0;
  }
  int fd = w->fd;
  int64_t mt = mtime_ns / 1000000000;
  char pax[12000];
  size_t pl = 0;
  char v[32];
  if (strlen(name) > 100) pl += tw_rec(pax + pl, sizeof pax - pl, "path", name);
  if (link && strlen(link) > 100) pl += tw_rec(pax + pl, sizeof pax - pl, "linkpath", link);
  if (uid > 07777777) { snprintf(v, sizeof v, "%u", uid); pl += tw_rec(pax + pl, sizeof pax - pl, "uid", v); }
  if (gid > 07777777) { snprintf(v, sizeof v, "%u", gid); pl += tw_rec(pax + pl, sizeof pax - pl, "gid", v); }
  if (size > 077777777777ull) { snprintf(v, sizeof v, "%llu", (unsigned long long)size); pl += tw_rec(pax + pl, sizeof pax - pl, "size", v); }
  if (pl >= sizeof pax) return -1;
  char *xr = NULL;
  size_t xrl = 0, xrc = 0;
  if (xal && pax_xattrs(&xr, &xrl, &xrc, w->xa, xal)) { free(xr); return -1; }
  if (pl || xrl) {
    static const char zero[512];
    size_t all = pl + xrl;
    if (tw_hdr1(fd, "././@PaxHeader", 'x', 0644, 0, 0, all, mt, NULL, 0) || tw_put(fd, pax, pl) || (xrl && tw_put(fd, xr, xrl)) ||
        tw_put(fd, zero, (512 - (all & 511)) & 511)) { free(xr); return -1; }
  }
  free(xr);
  return tw_hdr1(fd, name, type, perm, uid, gid, size, mt, link, rdev);
}
// a regular file's contents from a host fd or the image's entry, padded to the block
static int tw_body(struct tw *w, int in, const struct idx_ent *e, uint64_t size) {
  static const char zero[512];
  char b[65536];
  uint64_t off = 0;
  while (off < size) {
    size_t c = size - off < sizeof b ? (size_t)(size - off) : sizeof b;
    ssize_t k = e ? ix_pread(w->x, e, b, c, off) : read(in, b, c);
    // (an image's entry or a hash: exactly its size, or the archive fails; any read error fails)
    if (k < 0 || ((e || w->hash || w->first_copy) && k != (ssize_t)c)) return -1;
    if (k == 0) { memset(b, 0, c); k = (ssize_t)c; }  // (a writable file shorter now: zeros, as tar keeps its header true)
    if (w->hash) CC_SHA256_Update(w->hash, b, (CC_LONG)k);
    else if (tw_put(w->fd, b, (size_t)k)) return -1;
    off += (uint64_t)k;
  }
  return w->hash ? 0 : tw_put(w->fd, zero, (512 - (size & 511)) & 511);
}
static int tw_linked(uint64_t key, const char *name, char *first) {  // 1: written already under first
  for (size_t i = 0; i < tl_nlinks; i++) if (tl_links[i].ino == key) { strlcpy(first, tl_links[i].path, 4096); return 1; }
  struct linked *l = realloc(tl_links, (tl_nlinks + 1) * sizeof *l);
  if (l) { tl_links = l; tl_links[tl_nlinks].ino = key; tl_links[tl_nlinks].path = strdup(name); tl_nlinks++; }
  return 0;
}
static int first_copy_type(uint32_t mode) { return S_ISDIR(mode) || S_ISREG(mode) || S_ISLNK(mode); }
static int tw_write(struct tw *w, uint64_t ino, const struct ns_attr *a, const struct idx_ent *e, const char *name) {
  uint32_t m = a ? a->mode : e->st.mode, uid = a ? a->uid : e->st.uid, gid = a ? a->gid : e->st.gid;
  if (w->filter) {
    const char *rel = name + w->prefix;
    int perm = w->filter(w->ctx, *rel == '/' ? rel + 1 : rel, m);
    if (perm == -1) return 0;
    if (perm < 0 || perm > 07777) return -1;
    m = (m & ~07777u) | (uint32_t)perm;
  }
  int64_t mt = a ? a->mtime : e->st.mtime * 1000000000 + e->st.mtime_ns;
  uint32_t nlink = a ? a->nlink : e->st.nlink;
  if (tw_xattrs(w, a ? ino : 0, a ? NULL : e)) return -1;
  if (w->first_copy) {  // a first layer's copy: new files, one per name (their times kept, as BuildKit's copy)
    uid = gid = 0;
    nlink = 1;
    if (!first_copy_type(m)) return 0;  // skipped inside a directory
  }
  if (S_ISDIR(m)) {
    char dn[4097];
    if ((size_t)snprintf(dn, sizeof dn, "%s/", name) >= sizeof dn) return -1;
    return tw_hdr(w, dn, '5', m, uid, gid, 0, mt, NULL, 0);
  }
  if (S_ISREG(m)) {
    char first[4096];
    if (nlink > 1 && tw_linked(a ? ino | SX_LINKED : e->st.ino, name, first)) return tw_hdr(w, name, '1', m, uid, gid, 0, mt, first, 0);
    int in = -1;
    uint64_t size = a ? a->size : (uint64_t)e->st.size;
    if (a && a->data) {
      char h[1200];
      ns_data_path(w->s, a->data, h, sizeof h);
      in = open(h, O_RDONLY | O_CLOEXEC);
      if (in < 0) return -1;
      struct stat st;
      if (!fstat(in, &st)) size = (uint64_t)st.st_size;
    }
    int r = tw_hdr(w, name, '0', m, uid, gid, size, mt, NULL, 0) || tw_body(w, in, a ? NULL : e, size) ? -1 : 0;
    if (in >= 0) close(in);
    return r;
  }
  if (S_ISLNK(m)) {
    char t[4096];
    if (a) { int64_t k = ns_readlink(w->s, ino, t, sizeof t - 1); if (k < 0) return -1; t[k] = 0; }
    else snprintf(t, sizeof t, "%.*s", (int)e->link_len, w->x->strs + e->link_off);
    return tw_hdr(w, name, '2', 0777, uid, gid, 0, mt, t, 0);
  }
  uint64_t rdev = a ? a->rdev : e->st.rdev;
  if (S_ISCHR(m)) return tw_hdr(w, name, '3', m, uid, gid, 0, mt, NULL, rdev);
  if (S_ISBLK(m)) return tw_hdr(w, name, '4', m, uid, gid, 0, mt, NULL, rdev);
  if (S_ISFIFO(m)) return tw_hdr(w, name, '6', m, uid, gid, 0, mt, NULL, 0);
  return 0;  // (a socket: not archived, as Docker's)
}
void *dkl_export_open(const char *chain, uint32_t *count) {
  struct ix *x = calloc(1, sizeof *x);
  if (!x || ix_open(x, chain)) { free(x); return NULL; }
  *count = x->h->nentries;
  return x;
}
void dkl_export_close(void *view) {
  ix_close(view);
  free(view);
}
int dkl_export_stat(void *view, uint32_t index, dkl_export_entry *entry) {
  const struct ix *x = view;
  if (index >= x->h->nentries) return -1;
  const struct idx_ent *e = &x->ents[index];
  *entry = (dkl_export_entry){
    x->strs + e->path_off, e->link_len ? x->strs + e->link_off : NULL,
    e->path_len, e->link_len, e->st.mode, e->st.uid, e->st.gid,
    e->st.size, e->st.mtime * 1000000000 + e->st.mtime_ns, e->st.ino
  };
  return 0;
}
int64_t dkl_export_read(void *view, uint32_t index, void *buf, size_t count, uint64_t offset) {
  const struct ix *x = view;
  if (index >= x->h->nentries || !S_ISREG(x->ents[index].st.mode)) return -1;
  return ix_pread(x, &x->ents[index], buf, count, offset);
}

static int tw_entry(struct tw *w, uint64_t ino, const struct ns_attr *a, const struct idx_ent *e, const struct idx_ent *below, const char *name) {
  // An empty archive prefix exports a directory's contents without a root entry.
  int contents = !*name && S_ISDIR(a ? a->mode : e->st.mode);
  int r = contents ? 0 : tw_write(w, ino, a, e, name);
  if (r || !S_ISDIR(a ? a->mode : e->st.mode)) return r;
  char path[4096];
  if (strlcpy(path, name, sizeof path) >= sizeof path) return -1;
  struct sx_dir *d = NULL;
  r = sx_push(&d, strlen(path), w->s, a ? ino : 0, a ? below : e);
  while (d && !r) {
    struct sxw c;
    int next = sx_next(d, w->s, w->x, path, sizeof path, &c);
    if (next < 0) { r = -1; break; }
    if (!next) { sx_pop(&d); continue; }
    r = tw_write(w, c.ino, c.ino ? &c.a : NULL, c.e, path + contents);
    if (!r && S_ISDIR(c.ino ? c.a.mode : c.e->st.mode)) r = sx_push(&d, strlen(path), w->s, c.ino, c.e);
  }
  while (d) sx_pop(&d);
  return r;
}
static const struct idx_ent *copy_source(const struct ix *x, const char *g) {
  char canon[4096];
  if (tar_path(g, canon, sizeof canon)) return NULL;
  size_t n = strlen(canon);
  for (size_t i = 1; i < n; i++) if (canon[i] == '/') {
    const struct idx_ent *p = ix_find(x, canon, i);
    if (!p || !S_ISDIR(p->st.mode)) return NULL;
  }
  return ix_find(x, canon, n);
}
int dkl_copy_source(const char *lower, const char *g, int first_copy, unsigned char *digest,
                    void (*child)(void *, const char *, size_t), void *ctx) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  const struct idx_ent *e = copy_source(&x, g);
  if (!e) { ix_close(&x); return -3; }
  int mode = (int)e->st.mode;
  if (child && S_ISDIR(mode)) for (uint32_t i = 0; i < e->child_count; i++) {
    const struct idx_ent *c = &x.ents[x.children[e->child_start + i]];
    // Wildcards over a layered stage see the same devices as the Mac export.
    if (!first_copy && (S_ISCHR(c->st.mode) || S_ISBLK(c->st.mode))) continue;
    child(ctx, x.strs + c->path_off + c->name_off, c->path_len - c->name_off);
  }
  if (first_copy && !first_copy_type(e->st.mode)) mode = -2;
  else if (digest) {
    CC_SHA256_CTX sha;
    CC_SHA256_Init(&sha);
    struct tw t = {.fd = -1, .x = &x, .first_copy = first_copy, .hash = &sha, .xattrs = 1};
    links_reset();
    if (tw_entry(&t, 0, NULL, e, NULL, g)) mode = -1;
    free(t.xa);
    links_reset();
    CC_SHA256_Final(digest, &sha);
  }
  ix_close(&x);
  return mode;
}
static int store_tar(const char *lower, const char *upper, const char *g, const char *top, int fd, int first_copy, dkl_copy_filter filter, void *ctx) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  if (!upper || !upper[0]) {  // (the chain's tree alone: COPY --from's source; no link on the way)
    int r = -1;
    links_reset();
    const struct idx_ent *e = copy_source(&x, g);
    if (e && (!first_copy || first_copy_type(e->st.mode))) {
      struct tw t = {.fd = fd, .x = &x, .first_copy = first_copy, .filter = filter, .ctx = ctx, .prefix = strlen(top), .xattrs = 1};
      static const char zero[1024];
      r = tw_entry(&t, 0, NULL, e, NULL, top);
      free(t.xa);
      if (!r) r = tw_put(fd, zero, sizeof zero);
    }
    links_reset();
    ix_close(&x);
    return r;
  }
  nstore *s;
  if (ns_open(upper, 0, &s)) { ix_close(&x); return -1; }
  char canon[4096];
  struct sxw w;
  int r = -1;
  links_reset();
  if (!tar_path(g, canon, sizeof canon) && !sx_walk(s, &x, canon, &w) && w.where) {
    struct tw t = {.fd = fd, .x = &x, .s = s, .xattrs = 2};
    const struct idx_ent *below = NULL;  // (the image's directory under the store's, where it shows)
    if (w.where == 1 && S_ISDIR(w.a.mode)) {
      if (!strcmp(canon, "/")) below = w.e;
      else if (w.plow) { below = ix_find(&x, canon, strlen(canon)); if (below && !S_ISDIR(below->st.mode)) below = NULL; }
    }
    r = tw_entry(&t, w.ino, w.where == 1 ? &w.a : NULL, w.where == 2 ? w.e : NULL, below, top);
    free(t.xa);
    static const char zero[1024];
    if (!r) r = tw_put(fd, zero, sizeof zero);
  }
  links_reset();
  ns_close(s);
  ix_close(&x);
  return r;
}
int dkl_store_tar(const char *lower, const char *upper, const char *g, const char *top, int fd) {
  return store_tar(lower, upper, g, top, fd, 0, NULL, NULL);
}
int dkl_first_copy_tar(const char *lower, const char *g, const char *top, int fd) {
  return store_tar(lower, NULL, g, top, fd, 1, NULL, NULL);
}
int dkl_copy_tar(const char *lower, const char *g, const char *top, int fd, int first_copy, dkl_copy_filter filter, void *ctx) {
  return store_tar(lower, NULL, g, top, fd, first_copy, filter, ctx);
}
// the entry at g (no link followed), as docker cp's stat header gives it: 0, or -1 for none
int dkl_store_stat(const char *lower, const char *upper, const char *g, uint32_t *mode, int64_t *size, int64_t *mtime, char *link, size_t ln) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  nstore *s;
  if (ns_open(upper, 0, &s)) { ix_close(&x); return -1; }
  char canon[4096];
  struct sxw w;
  int r = -1;
  link[0] = 0;
  if (!tar_path(g, canon, sizeof canon) && !sx_walk(s, &x, canon, &w) && w.where) {
    r = 0;
    if (w.where == 1) {
      *mode = w.a.mode; *size = (int64_t)w.a.size; *mtime = w.a.mtime / 1000000000;
      if (S_ISLNK(w.a.mode)) { int64_t k = ns_readlink(s, w.ino, link, ln - 1); link[k > 0 ? k : 0] = 0; }
    } else {
      *mode = w.e->st.mode; *size = w.e->st.size; *mtime = w.e->st.mtime;
      if (S_ISLNK(w.e->st.mode)) snprintf(link, ln, "%.*s", (int)w.e->link_len, x.strs + w.e->link_off);
    }
  }
  ns_close(s);
  ix_close(&x);
  return r;
}

// ---- a volume of names (a store of its own, mounted in a container's): made at dst, a copy of what the
// container (lower, upper; upper NULL: the chain alone) has at g when that is a directory (its entries, and its own mode, owner and
// times, as Docker's volume starts), an empty root directory else. dst is new; gone again on failure
int dkl_store_volume(const char *lower, const char *upper, const char *g, const char *dst, char *err, size_t errlen) {
  nstore *s;
  if (ns_open(dst, 1, &s)) { snprintf(err, errlen, "%s: cannot be made", dst); return -1; }
  ns_close(s);
  uint32_t mode = 0;
  int64_t size, mtime;
  char link[8];
  if (!lower) return 0;
  if (upper && upper[0]) { if (dkl_store_stat(lower, upper, g, &mode, &size, &mtime, link, sizeof link) || !S_ISDIR(mode)) return 0; }
  else {  // (the chain's tree alone: a build cache's from)
    struct ix x;
    char canon[4096];
    if (ix_open(&x, lower)) return 0;
    const struct idx_ent *e = tar_path(g, canon, sizeof canon) ? NULL : ix_find(&x, canon, strlen(canon));
    int dir = e && S_ISDIR(e->st.mode);
    ix_close(&x);
    if (!dir) return 0;
  }
  char tp[1100];
  snprintf(tp, sizeof tp, "%s/data/volume.tar.XXXXXX", dst);
  int fd = mkstemp(tp);
  if (fd < 0) { snprintf(err, errlen, "%s: %s", tp, strerror(errno)); goto fail; }
  int r = dkl_store_tar(lower, upper, g, ".", fd);
  close(fd);
  if (r) { snprintf(err, errlen, "%s: cannot be read", g); unlink(tp); goto fail; }
  r = dkl_store_put(NULL, dst, "/", tp, -1, -1, -1, 0, err, errlen);
  unlink(tp);
  if (!r) return 0;
fail:;
  char cmd[1200];
  snprintf(cmd, sizeof cmd, "/bin/rm -rf '%s'", dst);
  if (!strchr(dst, '\'')) system(cmd);
  return -1;
}

// ---- a build stage's store made a layer: its entries as a layer's tar, in name order (whiteouts as
// .wh. entries, an opaque directory with .wh..wh..opq), as the older layout's are written from host files
struct sxc { struct tarout *t; nstore *s; char *buf; struct { uint64_t ino; char *name; } *links; size_t nlinks; char *xa; size_t xal, xacap; };
// the store's extended attributes of ino as a table's entry holds them, in c->xa (c->xal bytes): 0, or -1
// (the names as many as the store has: past listxattr's 64 KB too, which a layer's records may give)
static int sx_xattrs(struct sxc *c, uint64_t ino) {
  c->xal = 0;
  return ns_xa(c->s, ino, &c->xa, &c->xal, &c->xacap);
}
static int sx_commit_dir(struct sxc *c) {
  struct sx_dir *d = NULL;
  int r = sx_push(&d, 0, c->s, NS_ROOT, NULL);
  char name[4400];
  while (d && !r) {
    if (d->next == d->count) { sx_pop(&d); continue; }
    struct ns_dent *ent = &d->ents[d->next++];
    int k = snprintf(name + d->len, sizeof name - d->len, "%s%s%.*s", d->len ? "/" : "", ent->ino ? "" : ".wh.", (int)ent->len, ent->name);
    if (k < 0 || d->len + k >= sizeof name) { r = -1; break; }
    if (!ent->ino) {
      to_hdr(c->t, name, '0', 0, 0, 0, 0, d->a.mtime / 1000000000, NULL, 0);
      continue;
    }
    struct ns_attr a;
    if (d->len + k >= 4096 || ns_getattr(c->s, ent->ino, &a) || sx_xattrs(c, ent->ino)) { r = -1; break; }
    int64_t mt = a.mtime / 1000000000;
    if (S_ISDIR(a.mode)) {
      char dn[4400];
      snprintf(dn, sizeof dn, "%s/", name);
      to_hdr_x(c->t, dn, '5', a.mode, a.uid, a.gid, 0, mt, NULL, 0, c->xa, c->xal);
      if (a.flags & NS_OPAQUE) { snprintf(dn, sizeof dn, "%s/.wh..wh..opq", name); to_hdr(c->t, dn, '0', 0, 0, 0, 0, mt, NULL, 0); }
      r = sx_push(&d, d->len + k, c->s, ent->ino, NULL);
    } else if (S_ISLNK(a.mode)) {
      char tg[4096];
      int64_t n = ns_readlink(c->s, ent->ino, tg, sizeof tg - 1);
      tg[n < 0 ? 0 : n] = 0;
      to_hdr_x(c->t, name, '2', 0777, a.uid, a.gid, 0, mt, tg, 0, c->xa, c->xal);
    } else if (S_ISCHR(a.mode) || S_ISBLK(a.mode)) {
      to_hdr_x(c->t, name, S_ISCHR(a.mode) ? '3' : '4', a.mode, a.uid, a.gid, 0, mt, NULL, a.rdev, c->xa, c->xal);
    } else if (S_ISFIFO(a.mode)) {
      to_hdr_x(c->t, name, '6', a.mode, a.uid, a.gid, 0, mt, NULL, 0, c->xa, c->xal);
    } else if (S_ISREG(a.mode)) {
      size_t l = 0;
      if (a.nlink > 1) for (; l < c->nlinks; l++) if (c->links[l].ino == ent->ino) break;
      if (a.nlink > 1 && l < c->nlinks) { to_hdr(c->t, name, '1', a.mode, a.uid, a.gid, 0, mt, c->links[l].name, 0); continue; }
      if (a.nlink > 1) {
        void *nl = realloc(c->links, (c->nlinks + 1) * sizeof *c->links);
        if (nl) { c->links = nl; c->links[c->nlinks].ino = ent->ino; c->links[c->nlinks].name = strdup(name); c->nlinks++; }
      }
      int fd = -1;
      uint64_t size = 0;
      if (a.data) {
        char h[1200];
        struct stat st;
        ns_data_path(c->s, a.data, h, sizeof h);
        fd = open(h, O_RDONLY | O_CLOEXEC);
        if (fd < 0 || fstat(fd, &st)) { if (fd >= 0) close(fd); r = -1; break; }
        size = (uint64_t)st.st_size;
      }
      to_hdr_x(c->t, name, '0', a.mode, a.uid, a.gid, size, mt, NULL, 0, c->xa, c->xal);
      for (uint64_t left = size; left;) {
        ssize_t n = read(fd, c->buf, left < 65536 ? (size_t)left : 65536);
        if (n <= 0) { memset(c->buf, 0, 65536); n = (ssize_t)(left < 65536 ? left : 65536); }
        to_put(c->t, c->buf, (size_t)n);
        left -= (uint64_t)n;
      }
      if (fd >= 0) close(fd);
      to_pad(c->t);
    }  // (devices and sockets: not kept, as the older layout's)
  }
  while (d) sx_pop(&d);
  return r;
}
static int sx_commit_tar(struct tarout *t, const char *upper, char *err, size_t errlen) {
  struct sxc c = {t, NULL, malloc(65536), NULL, 0, NULL, 0, 0};
  int r = -1;
  if (c.buf && !ns_open(upper, 0, &c.s)) {
    r = sx_commit_dir(&c);
    ns_close(c.s);
  }
  if (r) snprintf(err, errlen, "%s: its name store could not be read", upper);
  for (size_t i = 0; i < c.nlinks; i++) free(c.links[i].name);
  free(c.links);
  free(c.buf);
  free(c.xa);
  return r;
}

// ---- a build stage's store, written by the builder (COPY, heredoc files, ADD's archives, mount points)
struct dkl_stage { struct ix x; nstore *s; };
void *dkl_stage_open(const char *lower, const char *upper) {
  struct dkl_stage *g = calloc(1, sizeof *g);
  if (!g) return NULL;
  if (ix_open(&g->x, lower)) { free(g); return NULL; }
  if (ns_open(upper, 0, &g->s)) { ix_close(&g->x); free(g); return NULL; }
  return g;
}
void dkl_stage_close(void *h) {
  struct dkl_stage *g = h;
  if (!g) return;
  ns_close(g->s);
  ix_close(&g->x);
  free(g);
}
// the entry at path p (no link followed): its Linux mode, 0 for none
uint32_t dkl_stage_mode(void *h, const char *p) {
  struct dkl_stage *g = h;
  char c[4096];
  struct sxw w;
  if (tar_path(p, c, sizeof c) || sx_walk(g->s, &g->x, c, &w) || !w.where) return 0;
  return w.where == 1 ? w.a.mode : w.e->st.mode;
}
// p's parent present in the store (the image's directories copied up, missing ones made 0755), and the
// name in it; anything at p that is not a directory removed (dir: one at p kept)
static int stage_place(struct dkl_stage *g, const char *p, char *c, uint64_t *pino, const char **nm, size_t *nl, struct sxw *w) {
  if (tar_path(p, c, 4096) || !strcmp(c, "/")) return -22;
  char d[4096];
  *nm = sx_base(c, d, nl);
  int r = sx_up(g->s, &g->x, d, 0, 1, pino);
  if (!r) r = sx_walk(g->s, &g->x, c, w);
  return r;
}
// a directory at p: one there kept (its owner set when uid is not -1), the image's copied up, else made
// with mode (and uid:gid, or root's)
int dkl_stage_mkdir(void *h, const char *p, uint32_t mode, int64_t uid, int64_t gid) {
  struct dkl_stage *g = h;
  char c[4096];
  uint64_t pino, ino;
  const char *nm;
  size_t nl;
  struct sxw w;
  if (!tar_path(p, c, sizeof c) && !strcmp(c, "/")) return uid >= 0 ? ns_chown(g->s, NS_ROOT, (uint32_t)uid, (uint32_t)gid) : 0;  // (the root: there)
  links_reset();
  int r = stage_place(g, p, c, &pino, &nm, &nl, &w);
  if (!r && w.where == 1 && !S_ISDIR(w.a.mode)) r = -17;
  if (!r && w.where == 2 && !S_ISDIR(w.e->st.mode)) r = -17;
  if (!r && w.where == 1) ino = w.ino;
  else if (!r && w.where == 2) r = sx_up(g->s, &g->x, c, 0, 0, &ino);
  else if (!r) r = sx_make(g->s, pino, nm, nl, S_IFDIR | (mode & 07777), uid < 0 ? 0 : (uint32_t)uid, gid < 0 ? 0 : (uint32_t)gid, 0, NULL, NULL, NULL, -1, -1, &ino);
  if (!r && uid >= 0) r = ns_chown(g->s, ino, (uint32_t)uid, (uint32_t)gid);
  links_reset();
  return r;
}
static int stage_replace(struct dkl_stage *g, const char *p, char *c, uint64_t *pino, const char **nm, size_t *nl) {
  struct sxw w;
  int r = stage_place(g, p, c, pino, nm, nl, &w);
  if (r) return r;
  if ((w.where == 1 && S_ISDIR(w.a.mode)) || (w.where == 2 && S_ISDIR(w.e->st.mode))) return -21;  // EISDIR
  if (w.where == 1) return ns_unlink(g->s, *pino, *nm, *nl, 0, 0);
  return 0;
}
int dkl_stage_symlink(void *h, const char *p, const char *target, uint32_t uid, uint32_t gid) {
  return dkl_stage_symlink_at(h, p, target, uid, gid, -1);
}
// the same, with its modification time (ns since 1970; -1: now)
int dkl_stage_symlink_at(void *h, const char *p, const char *target, uint32_t uid, uint32_t gid, int64_t mtime) {
  struct dkl_stage *g = h;
  char c[4096];
  uint64_t pino;
  const char *nm;
  size_t nl;
  int r = stage_replace(g, p, c, &pino, &nm, &nl);
  return r ? r : sx_make(g->s, pino, nm, nl, S_IFLNK | 0777, uid, gid, 0, target, NULL, NULL, mtime, mtime, NULL);
}
static int stage_fill_fd(void *arg, int fd) {
  int in = *(int *)arg;
  char b[65536];
  ssize_t k;
  while ((k = read(in, b, sizeof b)) > 0) if (write(fd, b, (size_t)k) != k) return -lerr(errno);
  return k < 0 ? -lerr(errno) : 0;
}
// a regular file at p, its contents what fd reads to its end
int dkl_stage_file(void *h, const char *p, int fd, uint32_t mode, uint32_t uid, uint32_t gid) {
  return dkl_stage_file_at(h, p, fd, mode, uid, gid, -1);
}
// the same, with its modification time (ns since 1970; -1: now)
int dkl_stage_file_at(void *h, const char *p, int fd, uint32_t mode, uint32_t uid, uint32_t gid, int64_t mtime) {
  struct dkl_stage *g = h;
  char c[4096];
  uint64_t pino;
  const char *nm;
  size_t nl;
  int r = stage_replace(g, p, c, &pino, &nm, &nl);
  return r ? r : sx_make(g->s, pino, nm, nl, S_IFREG | (mode & 07777), uid, gid, 0, NULL, stage_fill_fd, &fd, mtime, mtime, NULL);
}
// a directory's modification time (ns since 1970), set once what is in it is there
int dkl_stage_dir_time(void *h, const char *p, int64_t mtime) {
  struct dkl_stage *g = h;
  char c[4096];
  uint64_t ino;
  struct sxw w;
  if (tar_path(p, c, sizeof c)) return -22;
  if (!strcmp(c, "/")) return ns_utimes(g->s, NS_ROOT, mtime, mtime);
  links_reset();
  int r = sx_walk(g->s, &g->x, c, &w);
  if (!r && w.where == 1 && S_ISDIR(w.a.mode)) ino = w.ino;
  else if (!r && w.where == 2 && S_ISDIR(w.e->st.mode)) r = sx_up(g->s, &g->x, c, 0, 0, &ino);
  else if (!r) r = -20;
  if (!r) r = ns_utimes(g->s, ino, mtime, mtime);
  links_reset();
  return r;
}
// a mount point dockless made at p, gone if nothing was put in it: 1 removed, 0 not
int dkl_stage_remove_empty(void *h, const char *p) {
  struct dkl_stage *g = h;
  char c[4096], d[4096];
  struct sxw w;
  if (tar_path(p, c, sizeof c) || !strcmp(c, "/") || sx_walk(g->s, &g->x, c, &w) || w.where != 1) return 0;
  size_t nl;
  const char *nm = sx_base(c, d, &nl);
  if (S_ISDIR(w.a.mode)) return !ns_unlink(g->s, w.pino, nm, nl, 1, 0);  // (ENOTEMPTY: kept)
  if (S_ISREG(w.a.mode) && !w.a.size) return !ns_unlink(g->s, w.pino, nm, nl, 0, 0);
  return 0;
}
// whether the store has nothing in it (no entry, no whiteout)
int dkl_stage_empty(void *h) {
  struct dkl_stage *g = h;
  struct ns_dent *ents;
  int cnt;
  if (ns_list(g->s, NS_ROOT, 1, &ents, &cnt)) return 0;
  free(ents);
  return cnt == 0;
}

// An image as dockless maps it. A chain (the image's layers up to one, named by Docker's chain
// ID) is a table: canonical guest path → the stat Linux gives, a symlink's target, a directory's
// children, and where a file's contents are: in which layer's data file, at what offset. A layer's
// data file (layers/<diffID>) holds the contents of the files that layer added, once, whatever chains
// use it; a chain's table (chains/<chainID>) is metadata only. A container reads its image's top
// chain as its lower layer (sys/overlay.c).
// The files are this Mac's dockless's alone: structs are read as they lie, nothing is portable.
#include "sys.h"
#include <fts.h>
#include <zlib.h>
#include <zstd.h>
#include <CommonCrypto/CommonDigest.h>
#include <copyfile.h>

#define IDX_MAGIC 0x3458444958444b44ull  // "DKXDIX4": 3 was 0.2's, its layers' contents packed (not read)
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
int idx_on(void) { return G.h != NULL; }
const struct idx_ent *idx_find(const char *p, size_t n) { return ix_find(&G, p, n); }
const struct idx_ent *idx_find_h(const char *p, size_t n, uint64_t st) { return ix_find_h(&G, p, n, st); }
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

// ---- a table being made: entries by path (a deleted one keeps its slot, mode 0), strings, layers
static unsigned tmp_seq(void);
struct bent { struct idx_ent e; int layer; };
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
  live = 0;
  for (size_t i = 0; i < b->n; i++) if (b->ents[i].e.st.mode) ents[live++] = b->ents[i].e;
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
  h.strings_off = h.blobs_off + (uint64_t)b->nblobs * sizeof *b->blobs;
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
         (!b->sl || fwrite(b->strs, 1, b->sl, w) == b->sl);
    ok = fclose(w) == 0 && ok;
  }
  free(ents); free(bk); free(parent); free(count); free(dirs); free(children);
  if (!ok || rename(tmp, out)) { unlink(tmp); return -1; }
  return 0;
}
// a number for this process's temporary files (pulls and builds run at once in a server)
static unsigned tmp_seq(void) { static unsigned n; return __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED); }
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
  int fd, gz, zs, eof, ended;  // ended: the last gzip member or zstd frame read to its end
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
    if (t->zs) {  // zstd: frames one after another, each to its end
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
    x->e.blob = NOBLOB; x->e.link_len = 0; x->layer = layer;
  }
}
int dkl_layer_import(const char *parent, const char *blob, const char *diffid, const char *out, char *err, size_t errlen) {
#define FAIL(...) do { snprintf(err, errlen, __VA_ARGS__); goto fail; } while (0)
  struct ixb b = {0};
  char *buf = NULL;
  struct tarin t;
  memset(&t, 0, sizeof t);
  t.fd = -1;
  struct dsink d = {.fd = -1};
  int r = -1;
  char dpath[PATH_MAX], dtmp[PATH_MAX], ldir[PATH_MAX];
  int have_data = 0;
  char *pax_path = NULL, *pax_link = NULL, *long_name = NULL, *long_link = NULL;
  int64_t pax_mtime = -1, pax_mtime_ns = 0;
  int64_t pax_size = -1, pax_uid = -1, pax_gid = -1;
  if (strlen(diffid) != 64) FAIL("bad diff id");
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
  else {
    b_rehash(&b, 1024);
    b.next_ino = 1;
    struct bent *x = b_put(&b, "/", 1);
    x->e.st.mode = S_IFDIR | 0755; x->e.st.ino = (1ull << 40) | b.next_ino++; x->layer = -1;
  }
  b.blobs = realloc(b.blobs, (b.nblobs + 1) * sizeof *b.blobs);
  memset(&b.blobs[b.nblobs], 0, sizeof *b.blobs);
  strlcpy(b.blobs[b.nblobs].name, diffid, sizeof b.blobs[b.nblobs].name);
  uint32_t me = b.nblobs++;
  int layer = (int)me;
  if ((t.fd = open(blob, O_RDONLY | O_CLOEXEC)) < 0) FAIL("%s: %s", blob, strerror(errno));
  unsigned char magic[4] = {0};
  if (pread(t.fd, magic, 4, 0) == 4 && magic[0] == 0x28 && magic[1] == 0xb5 && magic[2] == 0x2f && magic[3] == 0xfd) {
    t.zs = 1;
    if (!(t.zd = ZSTD_createDStream()) || ZSTD_isError(ZSTD_initDStream(t.zd))) FAIL("zstd");
  }
  if (magic[0] == 0x1f && magic[1] == 0x8b) { t.gz = 1; if (inflateInit2(&t.z, 15 + 32) != Z_OK) FAIL("zlib"); }
  CC_SHA256_Init(&t.sha);
  uint64_t dl = LAYER_HDR;
  enum { BUFSZ = 1 << 20 };
  if (!(buf = malloc(BUFSZ))) FAIL("out of memory");
  char hdr[512];
  int zeros = 0;
  for (;;) {
    ssize_t k = tar_read(&t, hdr, 512);
    if (k < 0) FAIL("the layer is not a readable tar");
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
    uint64_t size = pax_size >= 0 ? (uint64_t)pax_size : tar_num(hdr + 124, 12);
    if (type == 'x' || type == 'g' || type == 'L' || type == 'K') {  // extended headers: their data names what follows
      if (size > (64u << 20)) FAIL("an extended header too large");
      char *d = malloc(size + 1);
      if (tar_read(&t, d, size) != (ssize_t)size) { free(d); FAIL("truncated tar"); }
      d[size] = 0;
      uint64_t padn = (512 - (size & 511)) & 511;
      if (padn && tar_read(&t, buf, padn) != (ssize_t)padn) { free(d); FAIL("truncated tar"); }
      if (type == 'L') { free(long_name); long_name = d; continue; }
      if (type == 'K') { free(long_link); long_link = d; continue; }
      for (char *p = d; p < d + size;) {  // "len key=value\n", each record searched within itself
        long len = strtol(p, NULL, 10);
        if (len <= 0 || len > d + size - p) break;
        char *end = p + len;  // (one past its newline)
        char *sp = memchr(p, ' ', (size_t)len);
        char *kv = sp ? sp + 1 : NULL, *eq = kv && kv < end ? memchr(kv, '=', (size_t)(end - kv)) : NULL;
        if (!sp || end[-1] != '\n') break;
        if (eq && eq < end - 1 && type == 'x') {
          size_t vl = (size_t)(end - 1 - (eq + 1));
          char *v = strndup(eq + 1, vl);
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
    char name[4096], g[4096];
    if (pax_path) strlcpy(name, pax_path, sizeof name);
    else if (long_name) strlcpy(name, long_name, sizeof name);
    else if (hdr[345] && !memcmp(hdr + 257, "ustar", 5)) snprintf(name, sizeof name, "%.155s/%.100s", hdr + 345, hdr);
    else snprintf(name, sizeof name, "%.100s", hdr);
    char linkname[4096];
    if (pax_link) strlcpy(linkname, pax_link, sizeof linkname);
    else if (long_link) strlcpy(linkname, long_link, sizeof linkname);
    else snprintf(linkname, sizeof linkname, "%.100s", hdr + 157);
    int64_t mtime = pax_mtime >= 0 ? pax_mtime : (int64_t)tar_num(hdr + 136, 12), mtime_ns = pax_mtime >= 0 ? pax_mtime_ns : 0;
    uint32_t uid = pax_uid >= 0 ? (uint32_t)pax_uid : (uint32_t)tar_num(hdr + 108, 8), gid = pax_gid >= 0 ? (uint32_t)pax_gid : (uint32_t)tar_num(hdr + 116, 8);
    uint32_t perm = (uint32_t)tar_num(hdr + 100, 8) & 07777;
    uint64_t ma = tar_num(hdr + 329, 8), mi = tar_num(hdr + 337, 8);
    free(pax_path); free(pax_link); free(long_name); free(long_link);
    pax_path = pax_link = long_name = long_link = NULL;
    pax_size = pax_uid = pax_gid = pax_mtime = -1; pax_mtime_ns = 0;
    if (tar_path(name, g, sizeof g)) FAIL("layer refused (a path outside the root: %s)", name);
    size_t gl = strlen(g);
    const char *base = gl == 1 ? "" : strrchr(g, '/') + 1;
    // (others carry none we keep, nor does a whiteout whatever it carries: skipped below)
    uint64_t body = (type == '0' || type == 0 || type == '7') && strncmp(base, ".wh.", 4) ? size : 0;
    // the first of the entry's data, read now: what it is decides where the contents go
    size_t first = size < BUFSZ ? (size_t)size : BUFSZ;
    if (first && tar_read(&t, buf, first) != (ssize_t)first) FAIL("truncated tar");
    uint64_t align = body && lay_paged(body, buf, first) ? LAYER_HDR : 16;
    if (!strncmp(base, ".wh.", 4)) {  // whiteouts: what lower layers put there goes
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
          struct bent *y = b_live(&b, tg, strlen(tg));
          if (!y || !S_ISREG(y->e.st.mode)) { s->mode = 0; break; }  // (to nothing kept: left out)
          y = b_live(&b, tg, strlen(tg));  // (x may have moved the table: b_put above came first)
          uint64_t ino = y->e.st.ino;
          y->e.st.nlink++;
          uint32_t nl = y->e.st.nlink;
          x->e.st = y->e.st;
          x->e.blob = y->e.blob; x->e.data = y->e.data; x->e.st.ino = ino; x->e.st.nlink = nl;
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
    // the entry's data: into the layer's file when it is a regular file's, else skipped
    uint64_t left = size, padn = (512 - (size & 511)) & 511;
    for (size_t c = first; left;) {  // (the first part is in buf already)
      if (body && d_put(&d, buf, c)) FAIL("%s: %s", dtmp, strerror(errno));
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
  if (!have_data) {  // (in place of 0.2's, if it was there: whoever has that open keeps reading it)
    if (fsync(d.fd) || close(d.fd)) { d.fd = -1; FAIL("%s: %s", dtmp, strerror(errno)); }
    d.fd = -1;
    if (rename(dtmp, dpath)) FAIL("%s: %s", dpath, strerror(errno));
  } else if ((uint64_t)dst.st_size != dl) FAIL("%s: not this layer's data", dpath);
  if (b_write(&b, out)) FAIL("%s: %s", out, strerror(errno));
  r = 0;
fail:
  if (d.fd >= 0) { close(d.fd); unlink(dtmp); }
  free(buf);
  if (t.gz) inflateEnd(&t.z);
  if (t.zd) ZSTD_freeDStream(t.zd);
  if (t.fd >= 0) close(t.fd);
  free(pax_path); free(pax_link); free(long_name); free(long_link);
  b_free(&b);
  return r;
#undef FAIL
}

// ---- for the server (DklCore): a container's root of two layers, upper
// (its directory) over lower (its image's chain), outside any engine
static int up_whiteout(const struct stat *st) { return S_ISREG(st->st_mode) && (st->st_flags & UF_OPAQUE) && st->st_size == 0; }
// the lower entry at guest path g, symlinks followed (inside the image: a link's target is the image's)
static const struct idx_ent *ix_follow(const struct ix *x, const char *g, char *canon) {
  char p[4096];
  strlcpy(p, g, sizeof p);
  for (int links = 0; links < 40; links++) {
    if (tar_path(p, canon, 4096)) return NULL;
    // each component: a link on the way is followed
    char cur[4096] = "";
    size_t cl = 0;
    const char *r = canon + 1;
    int again = 0;
    while (*r) {
      const char *e = strchr(r, '/');
      size_t n = e ? (size_t)(e - r) : strlen(r);
      cur[cl++] = '/'; memcpy(cur + cl, r, n); cl += n; cur[cl] = 0;
      r += n; if (*r) r++;
      const struct idx_ent *en = ix_find(x, cur, cl);
      if (!en) return NULL;
      if (S_ISLNK(en->st.mode)) {
        char np[4096], t[4096];
        snprintf(t, sizeof t, "%.*s", (int)en->link_len, x->strs + en->link_off);
        while (cl && cur[cl - 1] != '/') cl--;
        if (cl) cl--;
        cur[cl] = 0;
        snprintf(np, sizeof np, "%s%s%s%s%s", t[0] == '/' ? "" : cur, t[0] == '/' ? "" : "/", t, *r ? "/" : "", r);
        // ".." against the canonical part, as the walk goes
        char *w = np, out[4096] = "";
        size_t ol = 0;
        for (char *tok = strtok(w, "/"); tok; tok = strtok(NULL, "/")) {
          if (!strcmp(tok, ".")) continue;
          if (!strcmp(tok, "..")) { while (ol && out[ol - 1] != '/') ol--; if (ol) ol--; out[ol] = 0; continue; }
          ol += (size_t)snprintf(out + ol, sizeof out - ol, "/%s", tok);
        }
        strlcpy(p, ol ? out : "/", sizeof p);
        again = 1;
        break;
      }
    }
    if (!again) return ix_find(x, canon, strlen(canon));
  }
  return NULL;
}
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

// root's engines forget what they knew of it (a server changed root: docker cp)
int dkl_layers_touch(const char *rootdir) {
  char rp[PATH_MAX];
  if (!realpath(rootdir, rp)) return -1;
  uint64_t h = 1469598103934665603ull;
  for (const char *c = rp; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ull;
  char name[40];
  snprintf(name, sizeof name, "/dklo.%016llx", (unsigned long long)h);
  int fd = shm_open(name, O_RDWR);
  if (fd < 0) return 0;  // (no engine on it)
  void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (p == MAP_FAILED) return -1;
  __atomic_add_fetch((uint32_t *)p, 1, __ATOMIC_ACQ_REL);
  munmap(p, 4096);
  return 0;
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
static void to_hdr(struct tarout *t, const char *name, char type, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t size, int64_t mtime, const char *link) {
  // a pax record first when a name or a number does not fit ustar's fields
  size_t nl = strlen(name), ll = link ? strlen(link) : 0;
  if (nl > 100 || ll > 100 || size > 077777777777ull || uid > 07777777 || gid > 07777777) {
    char rec[16384], one[8300];
    size_t rl = 0;
    #define REC(k, v) do { int body = snprintf(one, sizeof one, " %s=%s\n", k, v); int len = body + 1; while ((int)snprintf(NULL, 0, "%d", len) + body > len) len++; rl += (size_t)snprintf(rec + rl, sizeof rec - rl, "%d%s", len, one); } while (0)
    char num[32];
    if (nl > 100) REC("path", name);
    if (ll > 100) REC("linkpath", link);
    if (size > 077777777777ull) { snprintf(num, sizeof num, "%llu", (unsigned long long)size); REC("size", num); }
    if (uid > 07777777) { snprintf(num, sizeof num, "%u", uid); REC("uid", num); }
    if (gid > 07777777) { snprintf(num, sizeof num, "%u", gid); REC("gid", num); }
    #undef REC
    to_hdr(t, "PaxHeader", 'x', 0644, 0, 0, rl, mtime, NULL);
    to_put(t, rec, rl);
    to_pad(t);
  }
  char h[512];
  memset(h, 0, sizeof h);
  memcpy(h, name, nl > 100 ? 100 : nl);
  oct(h + 100, 8, mode & 07777); oct(h + 108, 8, uid > 07777777 ? 0 : uid); oct(h + 116, 8, gid > 07777777 ? 0 : gid);
  oct(h + 124, 12, size > 077777777777ull ? 0 : size); oct(h + 136, 12, (uint64_t)(mtime < 0 ? 0 : mtime));
  h[156] = type;
  if (link) memcpy(h + 157, link, ll > 100 ? 100 : ll);
  memcpy(h + 257, "ustar\0" "00", 8);
  memset(h + 148, ' ', 8);
  unsigned sum = 0;
  for (int i = 0; i < 512; i++) sum += (unsigned char)h[i];
  snprintf(h + 148, 8, "%06o", sum);
  h[155] = ' ';
  to_put(t, h, 512);
}
static int fts_name_cmp(const FTSENT **a, const FTSENT **b) { return strcmp((*a)->fts_name, (*b)->fts_name); }
int dkl_layer_commit(const char *parent, const char *upper, const char *chains, char *diff_out, char *chain_out, char *err, size_t errlen) {
  char tmp[PATH_MAX], rp[PATH_MAX];
  if (!realpath(upper, rp)) { snprintf(err, errlen, "%s: %s", upper, strerror(errno)); return -1; }
  snprintf(tmp, sizeof tmp, "%s/.commit.%d.%u.tar", chains, getpid(), tmp_seq());
  struct tarout t = {0};
  if (!(t.f = fopen(tmp, "wb"))) { snprintf(err, errlen, "%s: %s", tmp, strerror(errno)); return -1; }
  CC_SHA256_Init(&t.sha);
  size_t rl = strlen(rp);
  char *paths[] = {rp, NULL};
  FTS *f = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, fts_name_cmp);
  struct { dev_t dev; ino_t ino; char *name; } *links = NULL;
  size_t nlinks = 0;
  enum { BUFSZ = 1 << 16 };
  char *buf = malloc(BUFSZ);
  FTSENT *e;
  int r = -1;
  if (!buf) { snprintf(err, errlen, "out of memory"); goto out; }
  while (f && (e = fts_read(f))) {
    if (e->fts_info == FTS_DP || e->fts_level == 0) continue;
    if (e->fts_info == FTS_ERR || e->fts_info == FTS_DNR || e->fts_info == FTS_NS) { snprintf(err, errlen, "%s: %s", e->fts_path, strerror(e->fts_errno)); goto out; }
    const char *rel = e->fts_path + rl + 1;
    const struct stat *hs = e->fts_statp;
    char name[4200];
    if (S_ISREG(hs->st_mode) && (hs->st_flags & UF_OPAQUE) && hs->st_size == 0) {  // a whiteout
      const char *base = strrchr(rel, '/');
      snprintf(name, sizeof name, "%.*s.wh.%s", base ? (int)(base - rel + 1) : 0, rel, base ? base + 1 : rel);
      to_hdr(&t, name, '0', 0, 0, 0, 0, hs->st_mtimespec.tv_sec, NULL);
      continue;
    }
    struct lstat l;
    stat_d2l(hs, &l, e->fts_path, -1);
    int64_t mt = hs->st_mtimespec.tv_sec;
    if (S_ISDIR(hs->st_mode)) {
      snprintf(name, sizeof name, "%s/", rel);
      to_hdr(&t, name, '5', l.mode, l.uid, l.gid, 0, mt, NULL);
      if (hs->st_flags & UF_OPAQUE) { snprintf(name, sizeof name, "%s/.wh..wh..opq", rel); to_hdr(&t, name, '0', 0, 0, 0, 0, mt, NULL); }
    } else if (S_ISLNK(hs->st_mode)) {
      char tg[4096];
      ssize_t n = readlink(e->fts_path, tg, sizeof tg - 1);
      tg[n < 0 ? 0 : n] = 0;
      to_hdr(&t, rel, '2', 0777, l.uid, l.gid, 0, mt, tg);
    } else if (S_ISFIFO(hs->st_mode)) {
      to_hdr(&t, rel, '6', l.mode, l.uid, l.gid, 0, mt, NULL);
    } else if (S_ISREG(hs->st_mode)) {
      size_t k = 0;
      if (hs->st_nlink > 1) for (; k < nlinks; k++) if (links[k].dev == hs->st_dev && links[k].ino == hs->st_ino) break;
      if (hs->st_nlink > 1 && k < nlinks) { to_hdr(&t, rel, '1', l.mode, l.uid, l.gid, 0, mt, links[k].name); continue; }
      if (hs->st_nlink > 1) { links = realloc(links, (nlinks + 1) * sizeof *links); links[nlinks].dev = hs->st_dev; links[nlinks].ino = hs->st_ino; links[nlinks].name = strdup(rel); nlinks++; }
      int fd = open(e->fts_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
      if (fd < 0) { snprintf(err, errlen, "%s: %s", e->fts_path, strerror(errno)); goto out; }
      to_hdr(&t, rel, '0', l.mode, l.uid, l.gid, (uint64_t)hs->st_size, mt, NULL);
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
    if (!dkl_chain_ok(out) && dkl_layer_import(ph ? parent : NULL, tmp, diff, out, err, errlen)) goto out;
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
// whether the image has an entry at guest path g (no link followed)
int dkl_layers_has(const char *lower, const char *g) {
  struct ix x;
  if (ix_open(&x, lower)) return -1;
  char canon[4096];
  int r = !tar_path(g, canon, sizeof canon) && ix_find(&x, canon, strlen(canon)) ? 0 : -1;
  ix_close(&x);
  return r;
}

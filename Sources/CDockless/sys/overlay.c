// A container's root as two layers. The lower one is the image (sys/index.c), read only and
// never on the Mac as files; the upper one is root, the container's own directory, holding only what
// the container made or changed. A path is looked up in root first, then in the image:
//  - a whiteout in root (an empty regular file flagged UF_OPAQUE) hides the image's entry of that name;
//  - a directory in root flagged UF_OPAQUE hides the image's directory of that name and all below it.
// Whatever is changed is first copied up (made in root from the image's); calls that only read are
// answered from the image directly (stat, open, readlink, access, exec, getdents: sys/vfd.c).
// What root lacks, and which of its directories it has, is remembered (by path, with a generation
// every change to root moves, shared by every dockless on the same root): most lookups then cost no
// host call, below a directory the container wrote in too.
// A root that is a name store (sys/store.c: names.db, data/) keeps the upper layer's names, inodes and
// attributes there instead, a file's contents a host file of its own (its data path): names as Linux has
// them (no case or Unicode folding, 255 bytes, 4096-byte paths). A whiteout is a name with no inode, an
// opaque directory one flagged NS_OPAQUE. What has no host object (a directory, a symlink) is answered from
// the store; the calls on a file's contents go to its host file as before.
#include "sys.h"
#include <dockless_store.h>
#include <dockless_testing.h>

#define WH_FLAG UF_OPAQUE

static int ov_on;
int sys_ov_on(void) { return ov_on; }

#define OVC_SIZE 32768
static uint64_t ovcache[OVC_SIZE];
static uint32_t ov_gen_local = 1, *ovg = &ov_gen_local;
static uint64_t ovh(const char *s, size_t n) { uint64_t h = 1469598103934665603ull; for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)s[i]) * 1099511628211ull; return h; }
// an entry: the path's hash and the generation, its low two bits what root has there
enum { OVC_NONE, OVC_ABSENT, OVC_DIR, OVC_OPAQUE };
static uint64_t ovc_word(uint64_t h, uint32_t g) { return (h ^ ((uint64_t)g * 0x9E3779B97F4A7C15ull)) & ~3ull; }
static int ovc_get(uint64_t h) {
  uint64_t w = __atomic_load_n(&ovcache[h & (OVC_SIZE - 1)], __ATOMIC_ACQUIRE);
  return (w & ~3ull) == ovc_word(h, ov_gen()) ? (int)(w & 3) : OVC_NONE;
}
static void ovc_put(uint64_t h, uint32_t g, int what) { __atomic_store_n(&ovcache[h & (OVC_SIZE - 1)], ovc_word(h, g) | (uint64_t)what, __ATOMIC_RELEASE); }
// after anything in root changed (never before: a lookup between would remember the old state)
// ---- stores mounted in a name store's tree (a container's volumes): tree t (from 1) at guest path guest, each
// with a generation of its own, shared with every container that mounts it (a change in one, the others' lookups
// walked again)
static struct { char guest[1024], host[1024]; size_t gl; int ro; uint32_t *gen; struct ovring *ring; } ovt[NS_TREES];
int ov_ntrees = 0;
static uint32_t *ov_gen_shm(const char *dir);
void ov_bump(void) {
  __atomic_add_fetch(ovg, 1, __ATOMIC_ACQ_REL);
  for (int t = 1; t <= ov_ntrees; t++) __atomic_add_fetch(ovt[t].gen, 1, __ATOMIC_ACQ_REL);
}
__thread int ov_pending;
void ov_settle(void) { if (ov_pending) { ov_pending = 0; ov_bump(); } }

static pthread_mutex_t cu_lock = PTHREAD_MUTEX_INITIALIZER;  // copies up one at a time

// ---- the name store, when root is one: each process its own connection (one made before a fork is the
// parent's: left as it is, never used or closed)
static int ov_isns;
static dev_t ov_rootdev;
static nstore *ovs;
static pid_t ovs_pid;
static pthread_mutex_t ovs_mu = PTHREAD_MUTEX_INITIALIZER;
int sys_ns_on(void) { return ov_isns; }
static nstore *ov_ns_locked(void);
static void ov_notify(const struct ns_event *e);
nstore *ov_ns(void) {
  pid_t me = getpid();
  if (ovs && __atomic_load_n(&ovs_pid, __ATOMIC_ACQUIRE) == me) return ovs;
  pthread_mutex_lock(&ovs_mu);
  nstore *s = ov_ns_locked();
  pthread_mutex_unlock(&ovs_mu);
  return s;
}
static nstore *ov_ns_locked(void) {
  pid_t me = getpid();
  {
  if (!ovs || ovs_pid != me) {
    nstore *s;
    if (ns_open(root, 0, &s)) { fprintf(stderr, "dockless: %s: its names cannot be read\n", root); exit(125); }
    ns_set_notify(s, ov_notify);
    for (int t = 1; t <= ov_ntrees; t++) {
      nstore *m;
      if (ns_open(ovt[t].host, 0, &m) || ns_attach(s, t, m, ovt[t].guest, ovt[t].ro)) { fprintf(stderr, "dockless: %s: its names cannot be read\n", ovt[t].host); exit(125); }
    }
    ovs = s;
    __atomic_store_n(&ovs_pid, me, __ATOMIC_RELEASE);
  }
  }
  return ovs;
}
// ---- what changed in a store, for inotify: a ring of its events in shared memory (/dkle.<hash of its
// directory>), written by every process that changes it (its inodes its own, untagged), read by any that
// watches; a reader too far behind is told it lost some (IN_Q_OVERFLOW)
#define EVN 4096
struct ovev { uint64_t seq; uint32_t mask, cookie, mode; uint8_t last, nl; uint64_t dir, ino; char name[256]; };
struct ovring { uint64_t head, seen, pad[6]; struct ovev ev[EVN]; };  // (seen: the furthest any reader has read)
static struct ovring *ov_ring_open(const char *dir) {
  int fd = root_shm_open(dir, ROOT_EVENTS, O_RDWR | O_CREAT);
  if (fd < 0) return NULL;
  struct stat st;
  void *p = MAP_FAILED;
  if (!fstat(fd, &st) && (st.st_size >= (off_t)sizeof(struct ovring) || !ftruncate(fd, sizeof(struct ovring)))) p = mmap(NULL, sizeof(struct ovring), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  return p == MAP_FAILED ? NULL : p;
}
static struct ovring *ov_ring0;
__thread int ov_quiet;  // (a copy up: nothing the guest sees changes)
// a tmpfs mount's ring: tree OV_TMP_T + its index (sys/tmpfs.c), its inodes the host's, made when first asked
// for. The mount is this engine's alone, so the ring is its own memory, not a named one the sandbox would have
// to let it make. Its header's first pad word counts the watches on it, so that nothing is written while none is
static struct ovring *ov_tmprings[64];
static struct ovring *ov_ring(int t) {
  if (t >= OV_TMP_T && t < OV_TMP_T + 64) {
    struct ovring *r = __atomic_load_n(&ov_tmprings[t - OV_TMP_T], __ATOMIC_ACQUIRE);
    void *anon = r || !hostev_host(t - OV_TMP_T) ? MAP_FAILED : mmap(NULL, sizeof *r, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    if (anon != MAP_FAILED) {
      r = anon;
      struct ovring *none = NULL;
      if (!__atomic_compare_exchange_n(&ov_tmprings[t - OV_TMP_T], &none, r, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        munmap(r, sizeof *r);
        r = none;
      }
    }
    return r;
  }
  return !t ? ov_ring0 : t <= ov_ntrees ? ovt[t].ring : NULL;
}
// A name store's watches are counted in this engine alone (its ring is shared, and an engine gone would leave
// its count): what only its own watchers hear (opens, reads, closes) is written while this engine has some.
static int64_t ov_store_watches[64];
void ov_ev_watch(int t, int delta) {
  if (t >= 0 && t < OV_TMP_T) { __atomic_add_fetch(&ov_store_watches[t], delta, __ATOMIC_ACQ_REL); return; }
  struct ovring *r = ov_ring(t);
  if (r) __atomic_add_fetch(&r->pad[0], (uint64_t)(int64_t)delta, __ATOMIC_ACQ_REL);
}
int ov_ev_watched(int t) {  // (a tmpfs mount's ring not made yet: none, as no watch made it)
  if (t >= 0 && t < OV_TMP_T) return __atomic_load_n(&ov_store_watches[t], __ATOMIC_ACQUIRE) > 0;
  struct ovring *r = t >= OV_TMP_T && t < OV_TMP_T + 64 ? __atomic_load_n(&ov_tmprings[t - OV_TMP_T], __ATOMIC_ACQUIRE) : ov_ring(t);
  return r && (int64_t)__atomic_load_n(&r->pad[0], __ATOMIC_ACQUIRE) > 0;
}
int ov_ns_watched(void) {  // whether this engine watches any name store
  for (int t = 0; t <= ov_ntrees && t < OV_TMP_T; t++) if (__atomic_load_n(&ov_store_watches[t], __ATOMIC_ACQUIRE) > 0) return 1;
  return 0;
}
int ov_ev_filled;  // a quarter of a ring written since the last look: this engine's watchers to read theirs (ino_drain)
void (*ov_ev_hook)(uint32_t mask, uint64_t dir, uint64_t ino, uint32_t mode, uint32_t cookie);
void ov_ev_put(uint32_t mask, uint64_t dir, const char *name, size_t nl, uint64_t ino, uint32_t mode, int last, uint32_t cookie) {
  if (ov_quiet) return;
  if (ov_ev_hook) ov_ev_hook(mask, dir, ino, mode, cookie);  // (dnotify's, vm/inotify.c: as it happens, not from the ring)
  uint64_t any = dir ? dir : ino, m = (1ull << NS_TSHIFT) - 1;
  struct ovring *r = ov_ring((int)(any >> NS_TSHIFT));
  if (!r || nl > 255) return;
  if ((mask == 2 || mask == 1) && !dir) {  // (IN_MODIFY or IN_ACCESS of the inode the event before was too, and no one has read that yet: one, as Linux merges them)
    uint64_t h = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
    struct ovev *p = h ? &r->ev[(h - 1) % EVN] : NULL;
    if (p && h > __atomic_load_n(&r->seen, __ATOMIC_ACQUIRE) && __atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) == h && p->mask == mask && p->ino == (ino & m)) return;
  }
  char pn[256];
  if ((mask == 1 || mask == 2 || mask == 8 || mask == 0x10 || mask == 0x20) && !dir && (any >> NS_TSHIFT) < OV_TMP_T && __atomic_load_n(&r->seen, __ATOMIC_ACQUIRE)) {  // (watched: the name it has now, gone by when the watcher looks)
    uint64_t d;
    if (!ns_parent(ov_ns(), ino, &d, pn, sizeof pn)) { dir = d; name = pn; nl = strlen(pn); }
  }
  uint64_t i = __atomic_fetch_add(&r->head, 1, __ATOMIC_ACQ_REL);
  struct ovev *e = &r->ev[i % EVN];
  __atomic_store_n(&e->seq, 0, __ATOMIC_RELEASE);
  e->mask = mask; e->cookie = cookie; e->mode = mode; e->last = (uint8_t)last; e->nl = (uint8_t)nl;
  e->dir = dir & m; e->ino = ino & m;
  if (nl) memcpy(e->name, name, nl);
  e->name[nl] = 0;
  __atomic_store_n(&e->seq, i + 1, __ATOMIC_RELEASE);
  if (i % (EVN / 4) == EVN / 4 - 1) __atomic_store_n(&ov_ev_filled, 1, __ATOMIC_RELEASE);
}
static void ov_notify(const struct ns_event *e) { ov_ev_put(e->mask, e->dir, e->name, e->nl, e->ino, e->mode, e->last, e->cookie); }
uint64_t ov_ev_head(int t) { struct ovring *r = ov_ring(t); return r ? __atomic_load_n(&r->head, __ATOMIC_ACQUIRE) : 0; }
// the event at *pos of tree t's store (its inodes tagged t): 1 and *pos moved on; 0 none yet; -1 lost (*pos at the oldest kept)
int ov_ev_get(int t, uint64_t *pos, struct ov_event *out) {
  struct ovring *r = ov_ring(t);
  if (!r) return 0;
  uint64_t h = __atomic_load_n(&r->head, __ATOMIC_ACQUIRE);
  if (*pos >= h) return 0;
  if (h - *pos > EVN) { *pos = h - EVN; return -1; }
  struct ovev *e = &r->ev[*pos % EVN];
  uint64_t s = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
  if (s != *pos + 1) { if (s > *pos + 1 || (s == 0 && h - *pos > EVN / 2)) { *pos = h > EVN ? h - EVN : 0; return -1; } return 0; }
  uint64_t tg = (uint64_t)t << NS_TSHIFT;
  out->mask = e->mask; out->cookie = e->cookie; out->mode = e->mode; out->last = e->last;
  out->dir = e->dir ? e->dir | tg : 0; out->ino = e->ino ? e->ino | tg : 0;
  memcpy(out->name, e->name, e->nl);
  out->name[e->nl] = 0;
  __atomic_thread_fence(__ATOMIC_ACQUIRE);
  if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) != s) { *pos = h > EVN ? h - EVN : 0; return -1; }  // (written over meanwhile)
  (*pos)++;
  for (uint64_t sn = __atomic_load_n(&r->seen, __ATOMIC_ACQUIRE); sn < *pos && !__atomic_compare_exchange_n(&r->seen, &sn, *pos, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);) {}
  return 1;
}
// The inodes of the host objects met: a host object is one inode's for good, and its host inode number is no other
// file's later (APFS gives none twice; the birth time tells on a file system that does)
#define HOC_SIZE 4096
static struct { uint64_t dev, hino, ino; struct timespec born; } hoc[HOC_SIZE];
static os_unfair_lock hoc_lock = OS_UNFAIR_LOCK_INIT;
static unsigned hoc_slot(const struct stat *st) { return (unsigned)((st->st_ino * 0x9E3779B97F4A7C15ull) >> 40) & (HOC_SIZE - 1); }
static void hoc_put(const struct stat *st, uint64_t i) {
  unsigned k = hoc_slot(st);
  os_unfair_lock_lock(&hoc_lock);
  hoc[k].dev = (uint64_t)st->st_dev; hoc[k].hino = st->st_ino; hoc[k].born = st->st_birthtimespec; hoc[k].ino = i;
  os_unfair_lock_unlock(&hoc_lock);
}
uint64_t ov_ns_known(const struct stat *st) {
  if (!ov_isns) return 0;
  unsigned k = hoc_slot(st);
  os_unfair_lock_lock(&hoc_lock);
  uint64_t i = hoc[k].ino && hoc[k].hino == st->st_ino && hoc[k].dev == (uint64_t)st->st_dev && hoc[k].born.tv_sec == st->st_birthtimespec.tv_sec &&
               hoc[k].born.tv_nsec == st->st_birthtimespec.tv_nsec ? hoc[k].ino : 0;
  os_unfair_lock_unlock(&hoc_lock);
  return i;
}
static uint64_t ns_inode_read(const char *path, int fd);
// a host object's inode (st: its stat)
uint64_t ov_ns_inode(const struct stat *st, const char *path, int fd) {
  uint64_t i = ov_ns_known(st);
  if (i || !(i = ns_inode_read(path, fd))) return i;
  struct stat now;
  if (path && (lstat(path, &now) || now.st_ino != st->st_ino || now.st_dev != st->st_dev)) return i;  // (another file there by now)
  hoc_put(st, i);
  return i;
}
// the store's number on the file, the tree's from its place in this engine
static uint64_t ns_inode_read(const char *path, int fd) {
  char v[24], p[PATH_MAX];
  if (!path) {
    if (fcntl(fd, F_GETPATH, p) < 0) return 0;
    path = p;
  }
  int t = ov_ntrees ? ov_tree_of_host(path, NULL) : 0;
  size_t n = t ? strlen(ovt[t].host) : rootlen;
  if ((!t && strncmp(path, root, n)) || strncmp(path + n, "/data/", 6)) return 0;
  ssize_t k = fd < 0 ? getxattr(path, INO_XATTR, v, sizeof v - 1, 0, XATTR_NOFOLLOW_ANY) : fgetxattr(fd, INO_XATTR, v, sizeof v - 1, 0, 0);
  if (k <= 0) return 0;
  v[k] = 0;
  char *end;
  uint64_t i = strtoull(v, &end, 16) & ((1ull << NS_TSHIFT) - 1);
  return i && end == v + k ? (uint64_t)t << NS_TSHIFT | i : 0;
}
uint64_t ov_ns_object(int h) { struct stat st; return fstat(h, &st) ? 0 : ov_ns_inode(&st, NULL, h); }
// the same for any descriptor: a directory, which has no object, by the guest path it was opened at (0: none in a
// store, or an image's not copied up, which no one watches). *mode: the inode's
uint64_t ov_ns_opened(int h, uint32_t *mode) {
  char g[4096];
  int ro;
  struct stat st;
  uint64_t ino = ov_ns_object(h);
  if (!ino) {
    if (sys_fd_guest(h, g, sizeof g) || g[0] != '/') return 0;
    int b = sys_guest_mount(g, &ro);
    if ((b >= 0 && b < MNT_TREE) || ov_ns_walk(g, strlen(g), &ino)) return 0;
  }
  if (ov_ns_getattr(ino, &st)) return 0;
  *mode = st.st_mode;
  return ino;
}
// one name of inode ino (its directory, the name) and its mode
int ov_ns_name(uint64_t ino, uint64_t *dir, char *name, size_t n, uint32_t *mode) {
  struct ns_attr a;
  if (ns_getattr(ov_ns(), ino, &a)) return -2;
  *mode = a.mode;
  return ns_parent(ov_ns(), ino, dir, name, n);
}
// a store's directory: root's (0) or a mounted one's
const char *ov_store_dir(int t) { return !t ? root : t <= ov_ntrees ? ovt[t].host : NULL; }

// the mounted store whose tree canonical path c is in (the innermost): its number, 0 for root's own
int ov_tree_of(const char *c, size_t n) {
  int b = 0;
  for (int t = 1; t <= ov_ntrees; t++)
    if (ovt[t].gl <= n && !memcmp(c, ovt[t].guest, ovt[t].gl) && (c[ovt[t].gl] == '/' || ovt[t].gl == n) && (!b || ovt[t].gl > ovt[b].gl)) b = t;
  return b;
}
// a mounted store's place, c itself: its number (0: none)
int ov_tree_point(const char *c, size_t n) {
  for (int t = 1; t <= ov_ntrees; t++) if (ovt[t].gl == n && !memcmp(c, ovt[t].guest, n)) return t;
  return 0;
}
int ov_tree_ro(const char *c, size_t n) { int t = ov_ntrees ? ov_tree_of(c, n) : 0; return t && ovt[t].ro; }
int ov_tree_count(void) { return ov_ntrees; }
int ov_tree_of_host(const char *host, int *ro) {
  for (int t = 1; t <= ov_ntrees; t++) {
    size_t l = strlen(ovt[t].host);
    if (!strncmp(host, ovt[t].host, l) && (host[l] == '/' || !host[l])) { if (ro) *ro = ovt[t].ro; return t; }
  }
  return 0;
}
const char *ov_tree_host(int t, int *ro) { if (ro) *ro = ovt[t].ro; return ovt[t].host; }
const char *ov_tree_guest(int t) { return ovt[t].guest; }
// the store c's entries are in (root's, or a mounted one's)
static nstore *ov_nsp(const char *c, size_t n) {
  int t = ov_ntrees ? ov_tree_of(c, n) : 0;
  return ns_tree(ov_ns(), (uint64_t)t << NS_TSHIFT);
}
// a store mounted at canonical guest path g (its place made already, ov_mount_point): -1 when root is no store
int ov_ns_mount(const char *host, const char *g, int ro) {
  if (!ov_isns || ov_ntrees + 1 >= NS_TREES || strlen(g) >= sizeof ovt[0].guest || strlen(host) >= sizeof ovt[0].host) return -1;
  int t = ov_ntrees + 1;
  strlcpy(ovt[t].guest, g, sizeof ovt[t].guest);
  strlcpy(ovt[t].host, host, sizeof ovt[t].host);
  ovt[t].gl = strlen(g);
  ovt[t].ro = ro;
  ovt[t].gen = ov_gen_shm(host);
  ovt[t].ring = ov_ring_open(host);
  nstore *m;
  if (ns_open(host, 0, &m)) return -1;
  pthread_mutex_lock(&ovs_mu);
  int r = ns_attach(ov_ns_locked(), t, m, g, ro);
  if (!r) __atomic_store_n(&ov_ntrees, t, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&ovs_mu);
  if (r) { ns_close(m); return -1; }
  ov_bump();
  return 0;
}
// the store's attributes as a stat (st_ino the store's inode, st_flags UF_OPAQUE for an opaque directory)
static void ns_st(const struct ns_attr *a, struct stat *st) {
  memset(st, 0, sizeof *st);
  st->st_dev = ov_rootdev; st->st_ino = a->ino; st->st_mode = (mode_t)a->mode; st->st_nlink = (nlink_t)a->nlink;
  st->st_uid = a->uid; st->st_gid = a->gid; st->st_rdev = (dev_t)a->rdev; st->st_size = (off_t)a->size;
  st->st_blocks = (blkcnt_t)a->blocks; st->st_blksize = 4096; st->st_flags = (a->flags & NS_OPAQUE) ? UF_OPAQUE : 0;
  st->st_atimespec.tv_sec = a->atime / 1000000000; st->st_atimespec.tv_nsec = a->atime % 1000000000;
  st->st_mtimespec.tv_sec = a->mtime / 1000000000; st->st_mtimespec.tv_nsec = a->mtime % 1000000000;
  st->st_ctimespec.tv_sec = a->ctime / 1000000000; st->st_ctimespec.tv_nsec = a->ctime % 1000000000;
}
// such a stat as the guest sees it (the store's inode numbers apart from the image's)
void ov_ns_lstat(const struct stat *st, struct lstat *l) {
  memset(l, 0, sizeof *l);
  l->dev = dev_d2l(st->st_dev); l->ino = NS_GINO(st->st_ino); l->mode = st->st_mode; l->nlink = st->st_nlink;
  l->uid = st->st_uid; l->gid = st->st_gid; l->rdev = (uint64_t)st->st_rdev; l->size = st->st_size;
  l->blksize = 4096; l->blocks = st->st_blocks;
  l->atime = st->st_atimespec.tv_sec; l->atime_ns = st->st_atimespec.tv_nsec;
  l->mtime = st->st_mtimespec.tv_sec; l->mtime_ns = st->st_mtimespec.tv_nsec;
  l->ctime = st->st_ctimespec.tv_sec; l->ctime_ns = st->st_ctimespec.tv_nsec;
}
int ov_ns_getattr(uint64_t ino, struct stat *st) {
  struct ns_attr a;
  int r = ns_getattr(ov_ns(), ino, &a);
  if (!r) ns_st(&a, st);
  return r;
}
// what the table has alone: a regular file's size and times not its host file's
int ov_ns_getrow(uint64_t ino, struct stat *st) {
  struct ns_attr a;
  int r = ns_getrow(ov_ns(), ino, &a);
  if (!r) ns_st(&a, st);
  return r;
}
// the store's inode at canonical path c, remembered (by path, in the generation it was found in): 0 (*ino),
// 1 a whiteout, -2 nothing (or no directory on the way)
#define NSC_SIZE 16384
static struct { uint64_t h, ino; uint32_t g, n; int k; } nsc[NSC_SIZE];
static os_unfair_lock nsc_lock = OS_UNFAIR_LOCK_INIT;
int ov_ns_walk(const char *c, size_t n, uint64_t *ino) {
  *ino = 0;
  if (n <= 1) { *ino = NS_ROOT; return 0; }
  int t = ov_ntrees ? ov_tree_point(c, n) : 0;
  if (t) { *ino = (uint64_t)t << NS_TSHIFT | NS_ROOT; return 0; }
  uint64_t h = ovh(c, n);
  uint32_t g = ov_gen();
  os_unfair_lock_lock(&nsc_lock);
  int hit = nsc[h & (NSC_SIZE - 1)].h == h && nsc[h & (NSC_SIZE - 1)].g == g && nsc[h & (NSC_SIZE - 1)].n == n;
  int k = nsc[h & (NSC_SIZE - 1)].k;
  if (hit) *ino = nsc[h & (NSC_SIZE - 1)].ino;
  os_unfair_lock_unlock(&nsc_lock);
  if (hit) return k;
  size_t pl = n;
  while (pl && c[pl - 1] != '/') pl--;
  uint64_t parent;
  k = ov_ns_walk(c, pl > 1 ? pl - 1 : 1, &parent);
  if (!k) {
    k = ns_lookup(ov_ns(), parent, c + pl, n - pl, ino);
    if (k < 0) { k = -2; *ino = 0; }
  } else { k = -2; *ino = 0; }
  os_unfair_lock_lock(&nsc_lock);
  nsc[h & (NSC_SIZE - 1)].h = h; nsc[h & (NSC_SIZE - 1)].g = g; nsc[h & (NSC_SIZE - 1)].n = (uint32_t)n;
  nsc[h & (NSC_SIZE - 1)].k = k; nsc[h & (NSC_SIZE - 1)].ino = *ino;
  os_unfair_lock_unlock(&nsc_lock);
  return k;
}
// c's parent directory in the store (0, *pino) and its last name
int ov_ns_parent(const char *c, size_t n, uint64_t *pino, const char **name, size_t *nl) {
  size_t pl = n;
  while (pl && c[pl - 1] != '/') pl--;
  *name = c + pl; *nl = n - pl;
  int k = ov_ns_walk(c, pl > 1 ? pl - 1 : 1, pino);
  return k ? -2 : 0;
}
// a new entry at canonical path c (its parent in the store): a regular file or a FIFO (its host object made
// first), a socket (data: the host object a bind made, ns_data_new's id), a directory, a symlink (target),
// a device. hp (if given): the host object's path; *ino its inode
// an open's: the regular file ov_ns_make makes opened with these flags (-1: not), and kept open here once it has its
// name, which another may take from it at once
__thread int ov_open_fl = -1, ov_opened = -1;
int ov_ns_make(const char *c, size_t n, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t rdev, uint64_t data, const char *target, size_t tl, uint64_t *ino, char *hp) {
  nstore *s = ov_ns(), *ds = ov_nsp(c, n);
  uint64_t parent, id = 0, i = 0;
  const char *name;
  size_t nl;
  if (ov_ns_parent(c, n, &parent, &name, &nl)) return -2;
  char h[1200];
  struct stat made = {0};
  int fd = -1;
  if (S_ISSOCK(mode) && data) { id = data; ns_data_path(ds, id, h, sizeof h); }
  else if (S_ISREG(mode) || S_ISFIFO(mode)) {
    if (ov_tree_ro(c, n)) return -30;
    int r = ns_data_new(ds, &id, h, sizeof h);
    if (r) return r;
    if (S_ISFIFO(mode)) r = mkfifo(h, 0600) ? -lerr(errno) : 0;
    else {
      fd = open(h, O_CREAT | O_EXCL | (ov_open_fl >= 0 ? ov_open_fl : O_WRONLY | O_CLOEXEC), 0600);
      r = fd < 0 || fstat(fd, &made) ? -lerr(errno) : 0;
    }
    if (r) { if (fd >= 0) { close(fd); unlink(h); } return r; }
  }
  int r = ns_make(s, parent, name, nl, mode, uid, gid, rdev, id, target, tl, &i);
  if (fd >= 0 && (r || ov_open_fl < 0)) close(fd);
  else ov_opened = fd;
  if (r) { if (id && !data) unlink(h); ov_bump(); return r; }
  if (id) ns_mark(h, i);
  // (its tree as ns_inode_read finds it: a store mounted at two places is the first's, wherever this was made)
  if (made.st_ino) hoc_put(&made, (i & ((1ull << NS_TSHIFT) - 1)) | (uint64_t)(ov_ntrees ? ov_tree_of_host(h, NULL) : 0) << NS_TSHIFT);
  if (hp) { if (id) strlcpy(hp, h, 1200); else hp[0] = 0; }
  if (ino) *ino = i;
  ov_bump();
  return 0;
}
// the host object of the store's entry at c (a regular file's, a FIFO's): its path, or -ENOENT; ino, a (if given)
int ov_ns_host(const char *c, size_t n, char *hp, uint64_t *ino, struct ns_attr *a) {
  uint64_t i;
  struct ns_attr x;
  if (ov_ns_walk(c, n, &i) || (a ? ns_getattr(ov_ns(), i, a) : ns_getrow(ov_ns(), i, a = &x))) return -2;
  if (ino) *ino = i;
  if (!a->data) return -95;  // (no host object: a directory, a symlink, a device)
  ns_data_path(ns_tree(ov_ns(), i), a->data, hp, 1200);
  return 0;
}

// the generation of the tree at host directory dir, shared by every process that has it (/dklo.<hash of dir>);
// one of this process's own when there is no shared memory to be had
static uint32_t *ov_gen_shm(const char *dir) {
  int fd = root_shm_open(dir, ROOT_OVERLAY, O_RDWR | O_CREAT);
  if (fd >= 0) {
    struct stat st;
    void *p = MAP_FAILED;
    if (!fstat(fd, &st) && (st.st_size >= 4096 || !ftruncate(fd, 4096))) p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p != MAP_FAILED) return p;
  }
  void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  return p != MAP_FAILED ? p : &ov_gen_local;
}
void ov_setup(void) {
  if (!sys_lower_path()) return;
  if (idx_setup()) { fprintf(stderr, "dockless: %s: not an image this dockless reads\n", sys_lower_path()); exit(125); }
  ovg = ov_gen_shm(root);
  ov_bump();
  if (ns_is_store(root)) {
    struct stat rs;
    ov_rootdev = stat(root, &rs) ? 0 : rs.st_dev;
    ov_ring0 = ov_ring_open(root);
    ov_isns = 1;
    ov_ns();
  }
  ov_on = 1;
}

// The unit-test overlay has no mounted stores or live descriptors.
void dkl_test_overlay_close(void) {
  if (ovs) { ns_close(ovs); ovs = NULL; }
  if (ov_ring0) { munmap(ov_ring0, sizeof *ov_ring0); ov_ring0 = NULL; }
  if (ovg != &ov_gen_local) { munmap(ovg, 4096); ovg = &ov_gen_local; }
  ov_isns = ov_on = 0;
  memset(ovcache, 0, sizeof ovcache);
  dkl_test_index_close();
}

static int ov_dev(const char *d) {  // the devices the engine gives itself (sys/path.c's resolve_at); the rest of /dev is the image's
  static const char *own[] = {"tty", "ptmx", "pts", "pts/", "pts/ptmx", "console", "null", "zero", "full", "random", "urandom", "stdin", "stdout", "stderr", "fd", NULL};
  for (int k = 0; own[k]; k++) if (!strcmp(d, own[k])) return 1;
  if (!strncmp(d, "pts/", 4) && d[4] && strspn(d + 4, "0123456789") == strlen(d + 4)) return 1;  // (the container's terminals)
  return !strncmp(d, "fd/", 3) && d[3] && strspn(d + 3, "0123456789") == strlen(d + 3);
}
static int ov_special(const char *g) {  // (as sys/path.c's resolve_at sees them)
  return !strcmp(g, "/proc") || !strncmp(g, "/proc/", 6) || (!strncmp(g, "/dev/", 5) && ov_dev(g + 5)) ||
         !strncmp(g, "/sys/devices/system/cpu/", 24) || sys_mm_path(g, NULL) || snd_path(g, NULL) || cgroup_path(g, NULL) || gpu_path(g, NULL) ||
         (((net_dir[0] && !strcmp(g, "/etc/hosts")) || !strcmp(g, "/etc/resolv.conf")) && !sys_net_file_mounted(g));
}
// "." components and repeated slashes out (a trailing slash kept: it asks for a directory)
static void ov_tidy(char *p) {
  char *w = p;
  for (const char *r = p; *r;) {
    if (r[0] == '/' && (r[1] == '/' || (r[1] == '.' && (r[2] == '/' || !r[2])))) { r += r[1] == '/' ? 1 : 2; if (!*r && w > p && w[-1] != '/') *w++ = '/'; continue; }
    *w++ = *r++;
  }
  if (w == p) *w++ = '/';
  *w = 0;
}
// canonical path c in a bind mount: the innermost mount there a bind, not a mounted store (-v dir:/app
// with a volume on /app/node_modules: the store's below that)
static int ov_mounted(const char *c, size_t n) {
  size_t best = 0;
  for (int k = 0; k < sys_mount_count(); k++) {
    const char *g = sys_mount_guest(k);
    size_t gl = strlen(g);
    if (gl <= n && !strncmp(c, g, gl) && (c[gl] == '/' || gl == n) && gl > best) best = gl;
  }
  if (!best) return 0;
  int t = ov_ntrees ? ov_tree_of(c, n) : 0;
  return !t || ovt[t].gl < best;
}
static void up_host(const char *c, size_t n, char *h) { memcpy(h, root, rootlen); if (n > 1) { memcpy(h + rootlen, c, n); h[rootlen + n] = 0; } else h[rootlen] = 0; }

// what root holds at canonical path c: 0 nothing, 1 an entry (st), 2 a whiteout
int up_get(const char *c, size_t n, struct stat *st) {
  char h[8192];
  if (ov_isns) {
    uint64_t ino;
    uint32_t g = ov_gen();
    int k = ov_ns_walk(c, n, &ino);
    if (k == 1) return 2;
    if (k == -2) { ovc_put(ovh(c, n), g, OVC_ABSENT); return 0; }
    if (k || ov_ns_getattr(ino, st)) return 0;
    if (S_ISDIR(st->st_mode)) ovc_put(ovh(c, n), g, st->st_flags & WH_FLAG ? OVC_OPAQUE : OVC_DIR);
    return 1;
  }
  if (n == 1) return fstatat(AT_FDCWD, root, st, 0) ? 0 : 1;
  uint64_t hh = ovh(c, n);
  if (ovc_get(hh) == OVC_ABSENT) return 0;
  uint32_t g = ov_gen();
  up_host(c, n, h);
  if (fstatat(AT_FDCWD, h, st, NFA)) { if (errno == ENOENT || errno == ENOTDIR) ovc_put(hh, g, OVC_ABSENT); return 0; }
  if (S_ISDIR(st->st_mode)) ovc_put(hh, g, st->st_flags & WH_FLAG ? OVC_OPAQUE : OVC_DIR);
  if (S_ISREG(st->st_mode) && (st->st_flags & WH_FLAG) && st->st_size == 0) return 2;
  return 1;
}
// a directory on the way, as up_get has it (0, or 1 and its mode and flags in st), remembered when
// it is root's: only what a lookup goes on by, not the directory's own attributes
static int up_get_dir(const char *c, size_t n, struct stat *st) {
  int k = ovc_get(ovh(c, n));
  if (k == OVC_ABSENT) return 0;
  if (k == OVC_DIR || k == OVC_OPAQUE) { st->st_mode = S_IFDIR | 0755; st->st_flags = k == OVC_OPAQUE ? WH_FLAG : 0; return 1; }
  return up_get(c, n, st);
}
static int is_opaque(const struct stat *st) { return S_ISDIR(st->st_mode) && (st->st_flags & WH_FLAG); }
// a directory of root's emptied of its whiteouts, and of nothing else (a file made meanwhile stays,
// and the rmdir after fails as it should)
static void remove_whiteouts_noting(DIR *d, const char *h, char ***names, int *n) {  // (names: what went, to put back)
  struct dirent *de;
  while ((de = readdir(d))) {
    if (de->d_type != DT_REG) continue;
    char x[8192];
    struct stat st;
    snprintf(x, sizeof x, "%s/%s", h, de->d_name);
    if (lstat(x, &st) || !S_ISREG(st.st_mode) || !(st.st_flags & WH_FLAG) || st.st_size) continue;
    if (unlink(x) || !names) continue;
    char **m = realloc(*names, (size_t)(*n + 1) * sizeof *m);
    if (!m) continue;
    *names = m;
    m[(*n)++] = strdup(de->d_name);
  }
}
static void remove_whiteouts(DIR *d, const char *h) { remove_whiteouts_noting(d, h, NULL, NULL); }
// the whiteouts named put back in root's directory h (a rename that removed them failed)
static void put_whiteouts_back(const char *h, char **names, int n) {
  for (int i = 0; i < n; i++) {
    char x[8192];
    snprintf(x, sizeof x, "%s/%s", h, names[i]);
    int fd = open(x, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW_ANY | O_CLOEXEC, 0600);
    if (fd >= 0) { close(fd); lchflags(x, WH_FLAG); }
  }
}
uint32_t ov_gen(void) {
  uint32_t g = __atomic_load_n(ovg, __ATOMIC_ACQUIRE);
  for (int t = 1; t <= ov_ntrees; t++) g += __atomic_load_n(ovt[t].gen, __ATOMIC_ACQUIRE) * (uint32_t)(2 * t + 1);
  return g;
}
// every whiteout in root's tree at h gone (a directory just moved: nothing of the image's below it)
static void whiteouts_below(const char *h) {
  DIR *d = opendir(h);
  if (!d) return;
  remove_whiteouts(d, h);
  rewinddir(d);
  struct dirent *de;
  while ((de = readdir(d))) {
    if (de->d_type != DT_DIR || !strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
    char x[8192];
    snprintf(x, sizeof x, "%s/%s", h, de->d_name);
    whiteouts_below(x);
  }
  closedir(d);
}

// An absolute guest path through both layers. 0: o says where (also for a last component that is
// missing, its parent a directory); a negative Linux errno; 1: not the layers' (a special path, or one
// in a bind mount): the caller resolves o->canon as before (the path as far as the layers took it:
// an image's link to /proc/mounts is followed to there).
// a /proc link that is followed (a process's exe, cwd, root, fd/N): the path it names, in path
static void ov_proc_link(char *path, int follow) {
  if (strncmp(path, "/proc/", 6)) return;
  const char *p = strchr(path + 6, '/');
  if (!p) return;
  p++;
  if (!strncmp(p, "task/", 5)) {
    const char *tid = p + 5;
    size_t digits = strspn(tid, "0123456789");
    if (!digits || tid[digits] != '/') return;
    p = tid + digits + 1;
  }
  size_t n = !strncmp(p, "exe", 3) || !strncmp(p, "cwd", 3) ? 3 : !strncmp(p, "root", 4) ? 4 : !strncmp(p, "fd/", 3) ? 3 + strspn(p + 3, "0123456789") : 0;
  if (!n || (p[n] && p[n] != '/') || (n == 3 && p[0] == 'f')) return;
  if (!p[n] && !follow) return;
  char lp[4096], host[4096], t[4096];
  size_t ll = (size_t)(p - path) + n;
  memcpy(lp, path, ll); lp[ll] = 0;
  if (proc_path(lp, host, 0)) return;
  ssize_t k = readlink(host, t, sizeof t - 1);
  if (k <= 0 || t[0] != '/') return;
  t[k] = 0;
  // an open file with no name left (unlinked, an O_TMPFILE's, a memfd): the link kept, for the file itself (its
  // text is no path; O_CREAT would make a file by it); a device node's too, whatever has its path now
  if ((p[0] == 'f' || p[0] == 'e') && !p[n] && !proc_path(lp, host, 1) && !strncmp(host, "/dev/fd/", 8)) {
    static const char gone[] = " (deleted)";
    struct stat st;
    // A guest mount can have moved, detached or been covered since open. Its old guest path
    // must not be looked up in the caller's current mount table or in the underlying layers.
    if (gm_fd(atoi(host + 8), 1) || node_fd(atoi(host + 8), NULL, NULL, 0)) return;
    if (!fstat(atoi(host + 8), &st) && S_ISREG(st.st_mode) &&
        (!st.st_nlink || ((size_t)k > sizeof gone - 1 && !strcmp(t + k - (sizeof gone - 1), gone)))) return;
  }
  if (strlcat(t, path + ll, sizeof t) >= sizeof t) return;
  strcpy(path, t);
}

// /dev/fd/N (and /proc/self/fd/N) of an image's open file (no host fd behind it, so not the host's
// /dev/fd/N), as Linux's /dev/fd is a link to /proc/self/fd: followed, that very file, opened anew (an offset of its own),
// whatever has its path now (1: o says it; 2: its copy in root, at o->host); else /proc/self/fd/N in
// path (a directory: its path; not followed: the link)
static int ov_dev_fd(char *path, int follow, struct ovr *o) {
  size_t at = !strncmp(path, "/dev/fd/", 8) ? 8 : !strncmp(path, "/proc/self/fd/", 14) ? 14 : 0;
  if (!at) {
    // A process's executable and numeric fd links can hold a virtual image
    // descriptor. Follow that object even if the original name has changed.
    if (!follow || strncmp(path, "/proc/", 6)) return 0;
    const char *fd = strstr(path + 6, "/fd/");
    if (fd) {
      if (!fd[4] || fd[4 + strspn(fd + 4, "0123456789")]) return 0;
    } else if (strcmp(strrchr(path, '/'), "/exe")) return 0;
    char host[4096];
    if (proc_path(path, host, 1) || strncmp(host, "/dev/fd/", 8)) return 0;
    return vfd_entry(atoi(host + 8), o);
  }
  size_t k = strspn(path + at, "0123456789");
  if (!k || path[at + k]) return 0;
  int h = host_fd(atoi(path + at));
  if (h < 0 || !vfd_is(h)) return 0;
  int e = follow ? vfd_entry(h, o) : 0;
  if (e || at == 14) return e;
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fd/%s", path + 8);
  strcpy(path, p);
  return 0;
}

// (ov_resolve) a path in a mount, looked up: not the layers', the caller acts on its host path h
static int ov_in_mount(struct ovr *o, const char *cur, const char *r, const char *h) {
  snprintf(o->canon, sizeof o->canon, "%s%s", cur, r);
  strlcpy(o->host, h, sizeof o->host);
  return 1;
}

int ov_resolve(const char *guest, int follow, struct ovr *o) {
  if (guest[0] != '/') return -2;
  // (a trailing slash follows the last link, unless it is the entry acted on or made)
  int entry = follow == OV_ENTRY, create = follow == OV_CREATE;
  if (follow < 0) follow = 0;
  o->host[0] = 0; o->held = 0;
  char path[4096];
  if (strlcpy(path, guest, sizeof path) >= sizeof path) return -36;
  int nmnt = sys_mount_count(), links = 0;
  char vok[4096];  // in a mount: the directories this lookup found no link already (after a link, walked
  size_t vl = 0;   // again from the root: not asked again)
restart:;
  int clean = gpu_clean(path, o->canon, follow);
  if (clean < 0) return clean;
  if (clean) strlcpy(path, o->canon, sizeof path);
  ov_tidy(path);  // (/dev//fd/3 is /dev/fd/3)
  int df = ov_dev_fd(path, follow, o);  // (a link's target too)
  if (df) return df < 0 ? df : df == 1 ? 0 : 1;
  ov_proc_link(path, follow);
  if (!strncmp(path, "/proc/", 6)) {  // (a ".." there may lead out of it: to the layers' own)
    char at[4096];
    int up = proc_up(path, at);
    if (up < 0) return up;
    if (up) { strcpy(path, at); goto restart; }
  }
  ov_tidy(path);  // (/proc/self/root/dev/null, its link followed, is /dev/null)
  if (ov_special(path)) { strlcpy(o->canon, path, sizeof o->canon); return 1; }
  size_t gl = strlen(path);
  // the common case: a directory on the way that root lacks, every one before it a plain directory of
  // root's, so the rest of the path is the image's: one lookup (a symlink at the end, when followed,
  // then its target's). The last component counts only as remembered absent: one root has is walked
  if (gl > 1 && path[gl - 1] != '/' && !strstr(path, "/.") && (!nmnt || !ov_mounted(path, gl))) {
    struct stat st;
    const struct idx_ent *e;
    int image = 0;
    uint32_t g = ov_gen();  // (all of it seen in one generation, or walked)
    for (const char *s = strchr(path + 1, '/');; s = strchr(s + 1, '/')) {
      if (!s) { image = ovc_get(ovh(path, gl)) == OVC_ABSENT; break; }
      int us = up_get_dir(path, (size_t)(s - path), &st);
      if (us == 0) { image = 1; break; }
      if (us != 1 || !S_ISDIR(st.st_mode) || is_opaque(&st)) break;
    }
    if (image && ov_gen() != g) image = 0;
    if (image && (e = idx_find(path, gl))) {
      if (!(follow && S_ISLNK(idx_mode(e)))) {
        o->where = 2; o->e = e; o->lower_vis = 1;
        memcpy(o->canon, path, gl + 1); o->cl = gl;
        return 0;
      }
      if (++links > 40) return -40;
      size_t tl, pl = gl;
      const char *t = idx_link(e, &tl);
      while (pl && path[pl - 1] != '/') pl--;  // the link's directory, canonical: "../" in front of t goes up it
      if (pl > 1) pl--;
      if (t[0] == '/') pl = 0;
      while (tl >= 2 && t[0] == '.' && t[1] == '.' && (tl == 2 || t[2] == '/')) {
        while (pl && path[pl - 1] != '/') pl--;
        if (pl) pl--;
        t += tl == 2 ? 2 : 3; tl -= tl == 2 ? 2 : 3;
      }
      char np[4096];
      int k = snprintf(np, sizeof np, "%.*s/%.*s", (int)pl, path, (int)tl, t);
      if (k < 0 || (size_t)k >= sizeof np) return -36;
      strcpy(path, np);
      goto restart;
    }
  }
  int trail = path[0] && path[strlen(path) - 1] == '/';
  char cur[4096];
  size_t cl = 0;
  int up_alive = 1, low_alive = 1;
  uint64_t hs = IDX_HASH0;  // the hash state of cur
  char *r = path;
  for (;;) {
    while (*r == '/') r++;
    if (!*r) break;
    char *end = strchr(r, '/');
    size_t n = end ? (size_t)(end - r) : strlen(r);
    char *rest = r + n;
    while (*rest == '/') rest++;
    int last = !*rest;
    if (n == 1 && r[0] == '.') { r += n; continue; }
    if (n == 2 && r[0] == '.' && r[1] == '.') {  // the parent: walked again from the root
      while (cl && cur[cl - 1] != '/') cl--;
      if (cl) cl--;
      char np[4096];
      int k = snprintf(np, sizeof np, "%.*s/%s", (int)cl, cur, rest);
      if (k < 0 || (size_t)k >= sizeof np) return -36;
      if (trail && np[k - 1] != '/') strlcat(np, "/", sizeof np);
      strcpy(path, np);
      goto restart;
    }
    if (cl + 1 + n >= sizeof cur) return -36;
    cur[cl++] = '/';
    memcpy(cur + cl, r, n);
    hs = idx_hash_more(hs, cur + cl - 1, n + 1);
    cl += n;
    cur[cl] = 0;
    r += n;
    struct stat st;
    // in a mount: the Mac's own files, looked up as they are; ".." and links as in the layers (out of the
    // mount again by them). Not the layers' (1): the caller acts on o->host. Each entry on the way by
    // readlink, the cheapest look there is (one that is no link: a directory, as the next entry's lookup
    // proves, ENOTDIR else; looked at when ".." or a trailing slash comes after it); the last, when it is
    // not followed (no trailing slash: one follows a link, as Linux's lookup does), the call's own to find
    char mh[4096], ml[4096];
    ssize_t mk = -1;
    int inm = nmnt && ov_mounted(cur, cl);
    if (inm) {
      int e = sys_mount_path(cur, mh);
      if (e) return e;
      if (!last && vl >= cl && !memcmp(vok, cur, cl) && (vl == cl || vok[cl] == '/')) st.st_mode = S_IFDIR;
      else {
        if (last && !follow && (!trail || create)) return ov_in_mount(o, cur, r, mh);
        mk = readlink(mh, ml, sizeof ml - 1);
        if (mk < 0 && errno == ENOENT && last) return ov_in_mount(o, cur, r, mh);
        if (mk < 0 && errno != EINVAL) return -lerr(errno);
        st.st_mode = mk >= 0 ? S_IFLNK : S_IFDIR;
        size_t pl = cl;  // proven a directory: the one this entry was found in, or this one, by fstatat
        while (pl && cur[pl - 1] != '/') pl--;
        if (pl) pl--;
        int dotdot = rest[0] == '.' && rest[1] == '.' && (rest[2] == '/' || !rest[2]);
        if (mk < 0 && ((last && trail) || (!last && dotdot))) {
          if (fstatat(AT_FDCWD, mh, &st, AT_SYMLINK_NOFOLLOW)) return -lerr(errno);
          if (S_ISDIR(st.st_mode)) pl = cl;
        }
        if (pl) { memcpy(vok, cur, pl); vok[pl] = 0; vl = pl; }
      }
    }
    int us = inm ? 1 : !up_alive ? 0 : last ? up_get(cur, cl, &st) : up_get_dir(cur, cl, &st);
    const struct idx_ent *le = !inm && low_alive ? idx_find_h(cur, cl, hs) : NULL;
    int exists = us == 1 || (us == 0 && le);
    if (!exists) {
      if (!last) return -2;
      o->where = 0; o->e = le; o->lower_vis = le != NULL;
      memcpy(o->canon, cur, cl + 1); o->cl = cl;
      return 0;
    }
    uint32_t mode = us == 1 ? st.st_mode : idx_mode(le);
    if (S_ISLNK(mode) && (!last || follow || (trail && !entry && !create))) {
      if (++links > 40) return -40;
      char t[4096];
      size_t tl;
      if (us == 1) {
        char h[8192];
        ssize_t k;
        if (inm) memcpy(t, ml, (size_t)(k = mk));  // (read already)
        else if (ov_isns) { if ((k = ns_readlink(ov_ns(), st.st_ino, t, sizeof t - 1)) < 0) return (int)k; }
        else { up_host(cur, cl, h); k = readlink(h, t, sizeof t - 1); }
        if (k < 0) return -lerr(errno);
        tl = (size_t)k;
      } else {
        const char *lt = idx_link(le, &tl);
        if (tl >= sizeof t) return -36;
        memcpy(t, lt, tl);
      }
      t[tl] = 0;
      while (cl && cur[cl - 1] != '/') cl--;
      if (cl) cl--;
      char np[4096];
      int k = t[0] == '/' ? snprintf(np, sizeof np, "%s/%s", t, rest) : snprintf(np, sizeof np, "%.*s/%s/%s", (int)cl, cur, t, rest);
      if (k < 0 || (size_t)k >= sizeof np) return -36;
      if (!*rest) np[k - 1] = 0;  // (no slash added after the last)
      if (trail && np[strlen(np) - 1] != '/') strlcat(np, "/", sizeof np);
      strcpy(path, np);
      goto restart;
    }
    if (!S_ISDIR(mode) && (!last || (trail && !create))) return -20;
    if (inm) {  // (a store mounted below: its own entries, none of the image's)
      up_alive = 1; low_alive = 0;
      if (!last) continue;
      return ov_in_mount(o, cur, r, mh);
    }
    if (us == 1) {
      up_alive = S_ISDIR(st.st_mode);
      if (is_opaque(&st)) low_alive = 0;
      else low_alive = le && S_ISDIR(idx_mode(le));
    } else {
      up_alive = 0;
      low_alive = 1;
    }
    if (last) {
      o->where = us == 1 ? 1 : 2; o->e = le; o->lower_vis = le != NULL;
      if (us == 1) o->ust = st;
      memcpy(o->canon, cur, cl + 1); o->cl = cl;
      return 0;
    }
  }
  // the root itself
  o->where = 1; o->e = idx_find("/", 1); o->lower_vis = o->e != NULL;
  if (ov_isns) ov_ns_getattr(NS_ROOT, &o->ust);
  else fstatat(AT_FDCWD, root, &o->ust, 0);
  strcpy(o->canon, "/"); o->cl = 1;
  return 0;
}

// /dev/fd/N/name: below the descriptor's directory (its buffer in a frame of its own); 2: not one
__attribute__((noinline)) static int ov_fd_dir(const char *guest, int follow, struct ovr *o) {
  char below[4096];
  int k = sys_fd_dir_path(guest, below, sizeof below);
  return k < 0 ? k : k ? ov_resolve(below, follow, o) : 2;
}

// a guest path as a call names it: relative to dirfd (AT_FDCWD: the working directory)
int ov_at(int dirfd, const char *guest, int follow, struct ovr *o) {
  if (!guest[0]) return -2;
  if (!strncmp(guest, "/dev/fd/", 8) || !strncmp(guest, "/proc/self/fd/", 14)) {
    int r = ov_fd_dir(guest, follow, o);
    if (r != 2) return r;
  }
  if (guest[0] == '/') return ov_resolve(guest, follow, o);
  char base[4096], g[4096];
  if (dirfd == -100 && dkl_gcwd && dkl_gcwd[0] == '/') strlcpy(base, dkl_gcwd, sizeof base);
  else if (dirfd == -100) {
    char cwd[4096];
    if (dkl_cwd) strlcpy(cwd, dkl_cwd, sizeof cwd);
    else if (!getcwd(cwd, sizeof cwd)) strcpy(cwd, root);
    host_to_guest(cwd, base, sizeof base);
  } else if (vfd_is(dirfd)) {
    if (!vfd_is_dir(dirfd)) return -20;
    if (vfd_canon(dirfd, base)) return -2;  // (its entry replaced: nothing below it, as a deleted one)
  } else {
    char h[4096];
    struct stat st;
    if (fstat(dirfd, &st) || fcntl(dirfd, F_GETPATH, h) < 0) return -9;
    if (!S_ISDIR(st.st_mode)) return -20;
    sys_fd_place(dirfd, h, base, sizeof base);
  }
  if (base[0] != '/') { o->canon[0] = o->host[0] = 0; return 1; }  // (outside root and the mounts: dockless's own directories)
  int k = snprintf(g, sizeof g, "%s/%s", strcmp(base, "/") ? base : "", guest);
  if (k < 0 || (size_t)k >= sizeof g) return -36;
  return ov_resolve(g, follow, o);
}

// ---- making entries in a name store, as Linux makes them: the guest's umask on the mode (a symlink's
// 0777), the fs ids the owner, a set-group-ID directory's group (a directory in one set-group-ID too, a
// group-executable set-group-ID file of a group the caller is not in losing that bit, unless CAP_FSETID)
mode_t ov_umask = 022;
static int parent_up(const char *c, size_t n);
static int ov_still(const struct ovr *h);
static int ns_create_at(struct ovr *o, uint32_t mode, uint64_t rdev, const char *target, uint64_t data, char *hp, uint64_t *ino) {
  if (o->where) return -17;
  int r = parent_up(o->canon, o->cl);
  if (r) return r;
  struct stat ps;
  size_t pl = o->cl;
  while (pl && o->canon[pl - 1] != '/') pl--;
  if (up_get(o->canon, pl > 1 ? pl - 1 : 1, &ps) != 1) return -2;
  if (!S_ISDIR(ps.st_mode)) return -20;
  // ns_make replaces a whiteout in its transaction. Removing it here would
  // reveal the image entry if ID translation or publication failed.
  pthread_mutex_lock(&dkl_ids_mu);
  uint32_t u = fsuid, g = fsgid, ng = IDS->ngroups, groups[DKL_NGROUPS];
  memcpy(groups, IDS->groups, ng * sizeof *groups);
  pthread_mutex_unlock(&dkl_ids_mu);
  uint32_t own = g;
  if ((r = idmap_creator_ids(&u, &g))) return r;
  if (!S_ISLNK(mode)) mode = (mode & S_IFMT) | (mode & 07777 & ~(uint32_t)__atomic_load_n(guest_umask(), __ATOMIC_RELAXED));
  else mode = S_IFLNK | 0777;
  if ((ps.st_mode & S_ISGID) && !S_ISLNK(mode)) {
    g = ps.st_gid;
    uint32_t visible = guest_idmap_to_vfs(sys_active_idmap, g, 1);
    if (visible == UINT32_MAX) return -75;
    int member = visible == own;
    for (uint32_t k = 0; k < ng && !member; k++) member = groups[k] == visible;
    if (S_ISDIR(mode)) mode |= S_ISGID;
    else if ((mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP) && !member && !dkl_cap(CAPS, CAP_FSETID)) mode &= ~(uint32_t)S_ISGID;
  }
  uint64_t i;
  r = ov_ns_make(o->canon, o->cl, mode, u, g, rdev, data, target, target ? strlen(target) : 0, &i, hp);
  if (r) return r;
  // a directory made where the image has one (hidden by a whiteout): the image's stays hidden below it
  if (S_ISDIR(mode) && idx_find(o->canon, o->cl)) { ns_set_flags(ov_ns(), i, NS_OPAQUE); ov_bump(); }
  if (ino) *ino = i;
  return 0;
}
int ov_ns_create_at(struct ovr *o, uint32_t mode, uint64_t rdev, const char *target, char *hp, uint64_t *ino) {
  return ns_create_at(o, mode, rdev, target, 0, hp, ino);
}
// a unix socket's address in a name store: the host object of the socket there (1: not the layers'); for a
// name nothing has, a host path a bind may make its socket at, named in the store once it is bound
// (ov_ns_sock_bound; a connect to it finds nothing there, ENOENT)
static __thread struct ovr ns_sock_o;
static __thread uint64_t ns_sock_id;
int ov_ns_sock(const char *guest, char *host) {
  struct ovr o;
  ns_sock_id = 0;
  int r = ov_at(-100, guest, 0, &o);
  if (r) return r;
  if (o.where == 2) return -111;  // (the image's: no socket bound there, ECONNREFUSED)
  if (o.where == 1) { r = ov_ns_host(o.canon, o.cl, host, NULL, NULL); return r == -95 ? -111 : r; }
  if ((r = parent_up(o.canon, o.cl))) return r;
  struct stat ps;
  size_t pl = o.cl;
  while (pl && o.canon[pl - 1] != '/') pl--;
  if (up_get(o.canon, pl > 1 ? pl - 1 : 1, &ps) != 1) return -2;
  if (!S_ISDIR(ps.st_mode)) return -20;
  uint64_t id;
  if (ov_tree_ro(o.canon, o.cl)) return -30;
  if ((r = ns_data_new(ov_nsp(o.canon, o.cl), &id, host, 4096))) return r;
  ns_sock_o = o; ns_sock_id = id;
  return 0;
}
int ov_ns_sock_bound(void) {  // 0: not the name store's (a mount's: the caller's, a host file)
  if (!ns_sock_id) return 0;
  uint64_t id = ns_sock_id;
  ns_sock_id = 0;
  int r = ns_create_at(&ns_sock_o, S_IFSOCK | 0777, 0, NULL, id, NULL, NULL);
  if (r) {
    char h[1200];
    ns_data_path(ov_nsp(ns_sock_o.canon, ns_sock_o.cl), id, h, sizeof h);
    unlink(h);
    return r == -17 ? -98 : r;  // another socket or file took the name before publication
  }
  return 1;
}
// the same by a call's path (OV_CREATE's lookup): 1 when not the layers' (in a mount: the caller's as before)
int ov_ns_create(int dirfd, const char *guest, uint32_t mode, uint64_t rdev, const char *target, char *hp) {
  struct ovr o;
  int r = ov_at(dirfd, guest, OV_CREATE, &o);
  if (r) return r;
  return ov_ns_create_at(&o, mode, rdev, target, hp, NULL);
}
// the store's entry a call names (copied up first): 0 and its inode (and attributes, as a stat, in st); 1 not
// the layers'
int ov_ns_entry(int dirfd, const char *guest, int follow, uint64_t *ino, struct stat *st) {
  struct ovr o;
  int r = ov_at(dirfd, guest, follow, &o);
  if (r) return r;
  if ((r = ov_ns_entry_of(&o, ino))) return r;
  return st ? ov_ns_getattr(*ino, st) : 0;
}
// the same for an entry of the layers' looked up already (ov_at's 0)
int ov_ns_entry_of(const struct ovr *o, uint64_t *ino) {
  int r;
  if (o->held == 3 || (o->held && !ov_still(o))) return -2;
  if (o->where == 0) return -2;
  if (o->where == 2 && (r = ov_copy_up(o->canon, o->cl))) return r;
  return ov_ns_walk(o->canon, o->cl, ino) ? -2 : 0;
}
// a guest's stat of an entry of root's (o where 1), as both layers have it
void ov_upper_lstat(const struct ovr *o, struct lstat *l) {
  if (ov_isns) ov_ns_lstat(&o->ust, l);
  else {
    char p[8192];
    snprintf(p, sizeof p, "%s%s", root, o->cl > 1 ? o->canon : "");
    stat_d2l(&o->ust, l, p, -1);
  }
  ov_merged_stat(o->canon, o->cl, &o->ust, l);
}

// what guest path g's own entry (a device node: sys/path.c node_fd_at) is now: 0, or -1 none
int ov_node_now(const char *g, struct lstat *l) {
  struct ovr o;
  struct stat st;
  char h[4096];
  int r = sys_ov_on() ? ov_at(-100, g, 0, &o) : 1;
  if (r < 0 || (r == 0 && o.where != 1)) return -1;
  if (r == 0) { ov_upper_lstat(&o, l); return 0; }
  if (sys_resolve(g, h, 0) || !strncmp(h, "/dev/fd/", 8) || lstat(h, &st)) return -1;
  stat_d2l(&st, l, h, -1);
  return 0;
}

// ---- copying up
static int copy_meta(const char *h, const struct idx_ent *e) {
  struct lstat l;
  idx_stat(e, &l);
  if (!S_ISLNK(l.mode)) {
    if ((l.uid || l.gid) && set_owner(h, -1, l.uid, l.gid)) return -1;
    if (set_mode(h, -1, l.mode & 07777)) return -1;
  }
  struct timespec ts[2] = {{l.atime, l.atime_ns}, {l.mtime, l.mtime_ns}};
  utimensat(AT_FDCWD, h, ts, AT_SYMLINK_NOFOLLOW);
  return 0;
}
// (copy_up_locked, with a name store) the image's entry e at c made in the store, its parent there already: a
// file's contents copied into its host object, which records the image's entry it came from
static int ns_copy_up(const char *c, size_t n, const struct idx_ent *e) {
  nstore *s = ov_ns();
  struct lstat l;
  idx_stat(e, &l);
  uint64_t parent, id = 0, ino;
  const char *name;
  size_t nl;
  if (ov_ns_parent(c, n, &parent, &name, &nl)) return -2;
  char h[1200];
  int r = 0;
  if (S_ISREG(l.mode) || S_ISFIFO(l.mode)) {
    if ((r = ns_data_new(s, &id, h, sizeof h))) return r;
    if (S_ISFIFO(l.mode)) r = mkfifo(h, 0600) ? -lerr(errno) : 0;
    else {
      int fd = open(h, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
      if (fd < 0) return -lerr(errno);
      static __thread char buf[1 << 16];
      uint64_t off = 0;
      ssize_t k;
      while ((k = idx_pread(e, buf, sizeof buf, off)) > 0) {
        if (write(fd, buf, (size_t)k) != k) { r = -lerr(errno); break; }
        off += (uint64_t)k;
      }
      if (k < 0) r = -5;
      char o[24];  // which of the image's files this is a copy of: an open of it reads this from now on
      snprintf(o, sizeof o, "%llx", (unsigned long long)e->st.ino);
      if (!r) fsetxattr(fd, ORIGIN_XATTR, o, strlen(o), 0, 0);
      struct timespec ts[2] = {{l.atime, l.atime_ns}, {l.mtime, l.mtime_ns}};
      if (!r) futimens(fd, ts);
      close(fd);
    }
    if (r) { unlink(h); return r; }
  }
  size_t tl = 0;
  const char *t = S_ISLNK(l.mode) ? idx_link(e, &tl) : NULL;
  // the image's extended attributes, the store's from now on, made with the entry (none seen without the others)
  struct ns_xattr *xs;
  size_t nxa;
  if ((r = idx_xattrs(e, &xs, &nxa))) { if (id) unlink(h); return r; }
  r = ns_make_x(s, parent, name, nl, l.mode, l.uid, l.gid, l.rdev, id, t, tl, xs, nxa, &ino);
  free(xs);
  if (r) { if (id) unlink(h); ov_bump(); return r == -17 ? 0 : r; }  // (EEXIST: copied up meanwhile, by another)
  if (id) ns_mark(h, ino);
  if (!S_ISREG(l.mode)) ns_utimes(s, ino, l.atime * 1000000000 + l.atime_ns, l.mtime * 1000000000 + l.mtime_ns);
  ov_bump();
  return 0;
}
static int copy_up_locked(const char *c, size_t n) {
  struct stat st;
  int us = up_get(c, n, &st);
  if (us == 1) return 0;
  if (us == 2) return -2;
  const struct idx_ent *e = idx_find(c, n);
  if (!e) return -2;
  if (n > 1) {
    size_t pl = n;
    while (pl && c[pl - 1] != '/') pl--;
    if (pl > 1) pl--;
    char pc[4096];
    memcpy(pc, c, pl); pc[pl] = 0;
    int r = copy_up_locked(pc, pl);
    if (r) return r;
  }
  if (ov_isns) { ov_quiet++; int r = ns_copy_up(c, n, e); ov_quiet--; return r; }
  char h[8192];
  up_host(c, n, h);
  uint32_t mode = idx_mode(e);
  int r = 0;
  if (S_ISDIR(mode)) r = mkdir(h, 0700) && errno != EEXIST ? -lerr(errno) : 0;
  else if (S_ISREG(mode)) {  // made whole aside (dockless's private directory: the same volume), then put in place
    char tmp[1100];
    struct stat rs;
    const char *pd = stat(root, &rs) ? NULL : sys_stage_for(rs.st_dev);
    snprintf(tmp, sizeof tmp, "%s/copyup.XXXXXX", pd ? pd : "/nonexistent");
    int fd = mkstemp(tmp);
    if (fd < 0) r = -lerr(errno);
    else {
      static __thread char buf[1 << 16];
      uint64_t off = 0;
      ssize_t k;
      while ((k = idx_pread(e, buf, sizeof buf, off)) > 0) {
        if (write(fd, buf, (size_t)k) != k) { r = -lerr(errno); break; }
        off += (uint64_t)k;
      }
      if (k < 0) r = -5;
      close(fd);
      if (!r) {
        copy_meta(tmp, e);
        char o[24];  // which of the image's files this is a copy of: an open of it reads this from now on
        snprintf(o, sizeof o, "%llx", (unsigned long long)e->st.ino);
        setxattr(tmp, ORIGIN_XATTR, o, strlen(o), 0, XATTR_NOFOLLOW_ANY);
        if (renamex_np(tmp, h, RENAME_EXCL)) r = errno == EEXIST ? 0 : -lerr(errno);  // (EEXIST: copied up meanwhile, by another)
      }
      unlink(tmp);  // (gone once renamed)
      ov_bump();
      return r;
    }
  } else if (S_ISLNK(mode)) {
    size_t tl;
    const char *t = idx_link(e, &tl);
    char tb[4096];
    memcpy(tb, t, tl < sizeof tb - 1 ? tl : sizeof tb - 1); tb[tl < sizeof tb - 1 ? tl : sizeof tb - 1] = 0;
    r = symlink(tb, h) ? -lerr(errno) : 0;
  } else if (S_ISFIFO(mode)) r = mkfifo(h, 0600) ? -lerr(errno) : 0;
  else r = -1;  // EPERM: a device or a socket cannot be made on the Mac
  if (!r) copy_meta(h, e);
  ov_bump();
  return r;
}
int ov_copy_up(const char *c, size_t n) {
  pthread_mutex_lock(&cu_lock);
  int r = copy_up_locked(c, n);
  pthread_mutex_unlock(&cu_lock);
  return r;
}
static int parent_up(const char *c, size_t n) {
  size_t pl = n;
  while (pl && c[pl - 1] != '/') pl--;
  if (pl > 1) pl--;
  if (pl <= 1) return 0;
  char pc[4096];
  memcpy(pc, c, pl); pc[pl] = 0;
  return ov_copy_up(pc, pl);
}
// a whole tree into root (renaming a directory of the image's moves it all; its whiteouts go once it
// has moved: nothing of the image's is below it then to hide)
static int copy_up_tree(const char *c, size_t n) {
  int r = ov_copy_up(c, n);
  if (r) return r;
  struct ov_dent *l; int k;
  struct stat st;
  if (up_get(c, n, &st) != 1 || !S_ISDIR(st.st_mode)) return 0;
  if ((r = ov_list(c, n, &l, &k))) return r;
  for (int i = 0; i < k && !r; i++) {
    char cc[4096];
    int m = snprintf(cc, sizeof cc, "%s/%s", n > 1 ? c : "", l[i].name);
    if (m < 0 || (size_t)m >= sizeof cc) { r = -36; break; }
    r = copy_up_tree(cc, (size_t)m);
  }
  free(l);
  ov_bump();
  return r;
}

int ov_whiteout(const char *c, size_t n) {
  int r = parent_up(c, n);
  if (r) return r;
  if (ov_isns) {
    uint64_t p;
    const char *nm;
    size_t nl;
    r = ov_ns_parent(c, n, &p, &nm, &nl) ? -2 : ns_whiteout(ov_ns(), p, nm, nl);
    ov_bump();
    return r;
  }
  char h[8192];
  up_host(c, n, h);
  int fd = open(h, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW_ANY | O_CLOEXEC, 0600);
  if (fd < 0) return -lerr(errno);
  close(fd);
  r = lchflags(h, WH_FLAG) ? -lerr(errno) : 0;
  ov_bump();
  return r;
}
static void ov_unwhite(const char *c, size_t n) {
  struct stat st;
  if (up_get(c, n, &st) != 2) return;
  if (ov_isns) {
    uint64_t p;
    const char *nm;
    size_t nl;
    if (!ov_ns_parent(c, n, &p, &nm, &nl)) ns_unwhite(ov_ns(), p, nm, nl);
    ov_bump();
    return;
  }
  char h[8192];
  up_host(c, n, h);
  unlink(h);
  ov_bump();
}

// an image's file held (/dev/fd/N reopening it): whether its path still names it, or its copy in root,
// so a write there is to it, not to a file put in its place
static int ov_still(const struct ovr *h) {
  struct ovr c;
  if (ov_resolve(h->canon, 0, &c) || (c.where == 2 && c.e != h->e)) return 0;
  if (c.where == 2) return 1;
  if (c.where != 1) return 0;
  char p[8192], o[24] = "", want[24];
  if (ov_isns) { if (ov_ns_host(c.canon, c.cl, p, NULL, NULL)) return 0; }
  else up_host(c.canon, c.cl, p);
  ssize_t n = getxattr(p, ORIGIN_XATTR, o, sizeof o - 1, 0, XATTR_NOFOLLOW);
  snprintf(want, sizeof want, "%llx", (unsigned long long)h->e->st.ino);
  return n > 0 && (o[n] = 0, !strcmp(o, want));
}

// A path for the calls that act on the host: what the image has there copied up first. write: the
// call may make the entry (its parent made in root, a whiteout of its name removed). 1: not the
// layers' (the caller resolves it as before).
int ov_host_path(int dirfd, const char *guest, int follow, int write, char *out) {
  struct ovr o;
  int r = ov_at(dirfd, guest, follow, &o);
  if (r == 1 && o.host[0]) { strlcpy(out, o.host, 4096); sys_lookup_note(o.canon); return 0; }  // (in a mount, walked already)
  if (r == 1 && o.canon[0] == '/') return resolve_at(root, o.canon, out, follow, 0);
  return r ? r : ov_host_of(&o, write, out);
}
// the same for what ov_at found in the layers
int ov_host_of(const struct ovr *o, int write, char *out) {
  int r;
  if (o->held == 3 || (o->held && !ov_still(o))) return -2;  // (gone: no path to write it at)  // (an image's file reopened by its descriptor, gone from its path)
  if (o->where == 2 && (r = ov_copy_up(o->canon, o->cl))) return r;
  if (o->where == 0) {
    struct stat st;
    if (write) {
      if ((r = parent_up(o->canon, o->cl))) return r;
      ov_unwhite(o->canon, o->cl);
    } else if (up_get(o->canon, o->cl, &st) == 2) return -2;
  }
  if (write) ov_pending = 1;
  if (ov_isns) {  // (a file's host object; what has none, or is not there, is the store's to answer)
    char hp[1200];
    if ((r = ov_ns_host(o->canon, o->cl, hp, NULL, NULL))) return r == -95 ? -95 : write ? -95 : -2;
    if (write && ov_tree_ro(o->canon, o->cl)) return -30;
    strlcpy(out, hp, 4096);
    return 0;
  }
  up_host(o->canon, o->cl, out);
  return 0;
}

// a directory just made at host path h: one the image has under that name stays hidden
void ov_made_dir(const char *h) {
  char g[4096];
  host_to_guest(h, g, sizeof g);
  if (g[0] == '/' && idx_find(g, strlen(g))) lchflags(h, WH_FLAG);
}

// a directory of both layers keeps the image's identity (its number, links and size: the guest saw
// those before root had it), root's mode, owner and times (copied up from the image's; / all the image's)
void ov_merged_stat(const char *c, size_t n, const struct stat *ust, struct lstat *l) {
  if (!S_ISDIR(ust->st_mode) || is_opaque(ust)) return;
  const struct idx_ent *e = idx_find(c, n);
  if (!e || !S_ISDIR(idx_mode(e)) || !ov_lower_visible(c, n)) return;
  struct lstat il;
  idx_stat(e, &il);
  if (n == 1) { uint64_t dev = l->dev; *l = il; l->dev = dev; return; }  // the root: root's directory is the container's, not a copy of the image's
  l->ino = il.ino; l->nlink = il.nlink; l->size = il.size; l->blocks = il.blocks;
}

// ---- listing a directory of both layers: root's entries, then the image's that root neither has
// nor hides
static int dent_cmp(const void *a, const void *b) { return strcmp(((const struct ov_dent *)a)->name, ((const struct ov_dent *)b)->name); }
int ov_list(const char *c, size_t n, struct ov_dent **out, int *count) {
  struct ov_dent *l = NULL;
  int k = 0, cap = 0;
  struct stat st;
  int us = up_get(c, n, &st), opaque = us == 1 && is_opaque(&st);
  char (*wh)[256] = NULL;
  int nwh = 0;
  if (us == 1 && S_ISDIR(st.st_mode) && ov_isns) {
    struct ns_dent *d;
    int nd;
    int r = ns_list(ov_ns(), st.st_ino, 1, &d, &nd);
    if (r) return r;
    for (int i = 0; i < nd; i++) {
      if (!d[i].ino) {
        wh = realloc(wh, (nwh + 1) * sizeof *wh);
        strlcpy(wh[nwh++], d[i].name, 256);
        continue;
      }
      if (k == cap) { cap = cap ? cap * 2 : 64; l = realloc(l, cap * sizeof *l); }
      memcpy(l[k].name, d[i].name, (size_t)d[i].len + 1);
      l[k].type = (uint8_t)((d[i].mode >> 12) & 15); l[k].ino = NS_GINO(d[i].ino);
      k++;
    }
    free(d);
  } else if (us == 1 && S_ISDIR(st.st_mode)) {
    char h[8192];
    up_host(c, n, h);
    DIR *d = opendir(h);
    if (d) {
      struct dirent *de;
      while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (de->d_type == DT_REG) {
          char x[8192];
          struct stat xs;
          snprintf(x, sizeof x, "%s/%s", h, de->d_name);
          if (!lstat(x, &xs) && (xs.st_flags & WH_FLAG) && xs.st_size == 0) {
            wh = realloc(wh, (nwh + 1) * sizeof *wh);
            strlcpy(wh[nwh++], de->d_name, 256);
            continue;
          }
        }
        if (k == cap) { cap = cap ? cap * 2 : 64; l = realloc(l, cap * sizeof *l); }
        strlcpy(l[k].name, de->d_name, sizeof l[k].name);
        l[k].type = de->d_type; l[k].ino = de->d_ino;
        k++;
      }
      closedir(d);
    }
  }
  int nup = k;
  if (nup > 1) qsort(l, nup, sizeof *l, dent_cmp);
  const struct idx_ent *e = opaque ? NULL : idx_find(c, n);
  if (e && S_ISDIR(idx_mode(e)) && us != 2 && (us == 1 || ov_lower_visible(c, n))) {
    uint32_t m = idx_nchildren(e);
    for (uint32_t i = 0; i < m; i++) {
      const struct idx_ent *ch = idx_child(e, i);
      size_t nl;
      const char *nm = idx_name(ch, &nl);
      struct ov_dent key;
      if (nl >= sizeof key.name) continue;
      memcpy(key.name, nm, nl); key.name[nl] = 0;
      if (nup && bsearch(&key, l, nup, sizeof *l, dent_cmp)) continue;
      int gone = 0;
      for (int w = 0; w < nwh && !gone; w++) gone = !strcmp(wh[w], key.name);
      if (gone) continue;
      if (k == cap) { cap = cap ? cap * 2 : 64; l = realloc(l, cap * sizeof *l); }
      l[k] = key;
      struct lstat ls;
      idx_stat(ch, &ls);
      l[k].type = (uint8_t)((ls.mode >> 12) & 15); l[k].ino = ls.ino;
      k++;
    }
  }
  free(wh);
  *out = l; *count = k;
  return 0;
}
// whether the image's entry at c shows (no directory of root above it hides the image)
int ov_lower_visible(const char *c, size_t n) {
  if (!idx_find(c, n)) return 0;
  for (size_t i = 1; i < n; i++) {
    if (c[i] != '/') continue;
    struct stat st;
    int us = up_get(c, i, &st);
    if (us == 2 || (us == 1 && is_opaque(&st))) return 0;
    if (us == 0) return 1;  // (nothing of root below: nothing to hide it)
  }
  return 1;
}

static pthread_rwlock_t ov_names = PTHREAD_RWLOCK_INITIALIZER;
void ov_names_lock(int write) { if (write) pthread_rwlock_wrlock(&ov_names); else pthread_rwlock_rdlock(&ov_names); }
void ov_names_unlock(void) { pthread_rwlock_unlock(&ov_names); }

// An entry ov_at found (r its answer) as sys_busy_unlink and sys_busy_rename take it: in a bind, by the host
// path the lookup reached (a special path's resolved into sh: the engine's own file, no mount's place); in
// the layers, by what they hold
static void ov_busy(int r, const struct ovr *o, struct mtop *m, char sh[4096]) {
  memset(m, 0, sizeof *m);
  sys_place(o->canon[0] == '/' ? o->canon : NULL, m);
  if (r == 1) {
    if (o->host[0]) m->host = o->host;
    else if (o->canon[0] == '/' && !resolve_at(root, o->canon, sh, 0, 0)) m->host = sh;
    return;
  }
  m->known = 1;
  m->exists = o->where != 0;
  m->dir = m->exists && S_ISDIR(o->where == 1 ? o->ust.st_mode : idx_mode(o->e));
}

// ---- removing: rmdir and unlink of what the image has leave a whiteout
int ov_unlink(int dirfd, const char *guest, int dir) {
  struct ovr o;
  int r = ov_at(dirfd, guest, OV_ENTRY, &o);
  if (r < 0) return r;
  struct mtop m;
  char sh[4096];
  int e;
  ov_busy(r, &o, &m, sh);
  if ((e = sys_busy_unlink(&m, dir))) return e;  // EBUSY: a mount's place (a bind's: checked again on the caller's lookup)
  if (r) return r;
  if (o.where == 0) return -2;
  uint32_t mode = o.where == 1 ? o.ust.st_mode : idx_mode(o.e);
  if (dir && !S_ISDIR(mode)) return -20;
  if (!dir && S_ISDIR(mode)) return -21;
  if (o.cl == 1) return -16;  // EBUSY: the root
  if (dir) {
    struct ov_dent *l; int k;
    if ((r = ov_list(o.canon, o.cl, &l, &k))) return r;
    free(l);
    if (k) return -39;
  }
  char h[8192];
  up_host(o.canon, o.cl, h);
  ov_names_lock(1);  // (the removal and its open files' bookkeeping: no lookup's vfd between them)
  vfd_pin(o.canon);  // (an open file copied up meanwhile: reading that copy still)
  if (ov_isns) {
    int wh = o.lower_vis && ov_lower_visible(o.canon, o.cl);
    uint64_t p;
    const char *nm;
    size_t nl;
    if (o.where == 1) r = ov_ns_parent(o.canon, o.cl, &p, &nm, &nl) ? -2 : ns_unlink(ov_ns(), p, nm, nl, dir, wh);
    else {
      r = wh ? ov_whiteout(o.canon, o.cl) : 0;
      if (!r && !ov_ns_parent(o.canon, o.cl, &p, &nm, &nl)) ov_ev_put(0x200, p, nm, nl, 0, mode, 1, 0);  // (the image's entry: hidden now)
    }
    if (!r) vfd_removed(o.canon);
    ov_bump();
    if (dir) sys_dc_invalidate();
    ov_names_unlock();
    return r;
  }
  if (o.where == 1) {
    if (dir) {  // its whiteouts first: the directory is empty as the guest sees it
      DIR *d = opendir(h);
      if (d) { remove_whiteouts(d, h); closedir(d); }
    }
    if (unlinkat(AT_FDCWD, h, (dir ? AT_REMOVEDIR : 0) | NFA)) { r = -lerr(errno); ov_bump(); ov_names_unlock(); return r; }
  }
  if (o.lower_vis && ov_lower_visible(o.canon, o.cl)) r = ov_whiteout(o.canon, o.cl);
  if (!r) vfd_removed(o.canon);  // (the image's open files of it: at no path now)
  ov_bump();  // (before the lock goes: no lookup after it finds what was here)
  if (dir) sys_dc_invalidate();
  ov_names_unlock();
  return r;
}

// (ov_rename, with a name store) a's entry, copied up (a directory with all below it), to b's name: the old
// name a whiteout if the image has it; a directory moved keeps no whiteout below it, and hides the image's
// directory at its new name
static int ns_rename_ov(struct ovr *a, struct ovr *b, int fd2, const char *g2, unsigned fl, uint32_t am) {
  int r;
  if ((r = copy_up_tree(a->canon, a->cl))) return r;
  if (fl & 2) { if ((r = copy_up_tree(b->canon, b->cl))) return r; }
  else if ((r = parent_up(b->canon, b->cl))) return r;
  nstore *s = ov_ns();
  uint64_t p1, p2, i1 = 0, i2 = 0;
  const char *n1, *n2;
  size_t l1, l2;
  if (ov_ns_parent(a->canon, a->cl, &p1, &n1, &l1) || ov_ns_parent(b->canon, b->cl, &p2, &n2, &l2)) return -2;
  int wh = !(fl & 2) && a->lower_vis && ov_lower_visible(a->canon, a->cl);
  uint32_t bm = b->where == 1 ? b->ust.st_mode : b->where == 2 ? idx_mode(b->e) : 0;
  ov_names_lock(1);
  struct ovr now;
  int replaced = !(fl & 2) && !ov_at(fd2, g2, OV_ENTRY, &now) && now.where != 0;
  if (replaced) vfd_pin(b->canon);
  r = ns_rename(s, p1, n1, l1, p2, n2, l2, (fl & 3) | (wh ? NS_WHITEOUT : 0));
  ov_bump();
  if (r) { ov_names_unlock(); return r; }
  ov_ns_walk(b->canon, b->cl, &i1);
  if (S_ISDIR(am) && i1) {
    ns_drop_whiteouts(s, i1);
    struct ns_attr x;
    if (idx_find(b->canon, b->cl) && !ns_getattr(s, i1, &x)) ns_set_flags(s, i1, x.flags | NS_OPAQUE);
  }
  if ((fl & 2) && S_ISDIR(bm) && !ov_ns_walk(a->canon, a->cl, &i2) && i2) {
    ns_drop_whiteouts(s, i2);
    struct ns_attr x;
    if (idx_find(a->canon, a->cl) && !ns_getattr(s, i2, &x)) ns_set_flags(s, i2, x.flags | NS_OPAQUE);
  }
  vfd_renamed(a->canon, b->canon, (fl & 2) != 0, replaced);
  ov_bump();
  sys_dc_invalidate();
  ov_names_unlock();
  return 0;
}

// rename: what moves is copied up first (a directory, with all below it); the old name, if the image
// has it, leaves a whiteout; a directory put where the image has one hides the image's
int ov_rename(int fd1, const char *g1, int fd2, const char *g2, unsigned fl) {
  struct ovr a, b;
  int r = ov_at(fd1, g1, OV_ENTRY, &a), r2 = ov_at(fd2, g2, OV_ENTRY, &b);
  if (r < 0) return r;
  if (r2 < 0) return r2;
  {  // a mount's place (a bind's, a store's), in Linux's order of errors: EBUSY
    struct mtop ma, mb;
    char sa[4096], sb[4096];
    size_t l1 = strlen(g1), l2 = strlen(g2);
    ov_busy(r, &a, &ma, sa);
    ov_busy(r2, &b, &mb, sb);
    int e;
    if ((e = sys_busy_rename(&ma, &mb, l1 && g1[l1 - 1] == '/', l2 && g2[l2 - 1] == '/', fl)) != 1) return e;
  }
  if (r != r2) return -18;  // EXDEV: one in the layers, one in a mount (or a special place), as across Linux mounts
  if (r) return r;
  if (a.where == 0) return -2;
  if ((fl & 2) && b.where == 0) return -2;  // RENAME_EXCHANGE: both must be
  if ((fl & 1) && b.where != 0) return -17;
  if (a.cl == b.cl && !strcmp(a.canon, b.canon)) return 0;  // (the same entry: nothing to do)
  uint32_t am = a.where == 1 ? a.ust.st_mode : idx_mode(a.e);
  size_t l2 = strlen(g2);
  if (!(fl & 2) && l2 && g2[l2 - 1] == '/' && !S_ISDIR(am)) return -20;  // ENOTDIR: "x/" names a directory, what moves is none
  // (an exchange's "x/" asks only that x be one: its lookup, OV_ENTRY, says so)
  if (b.where) {
    uint32_t bm = b.where == 1 ? b.ust.st_mode : idx_mode(b.e);
    if (!(fl & 2)) {
      if (S_ISDIR(am) && !S_ISDIR(bm)) return -20;
      if (!S_ISDIR(am) && S_ISDIR(bm)) return -21;
      if (S_ISDIR(bm)) { struct ov_dent *l; int k; if ((r = ov_list(b.canon, b.cl, &l, &k))) return r; free(l); if (k) return -39; }
    }
  }
  if (ov_isns) return ns_rename_ov(&a, &b, fd2, g2, fl, am);
  int b_whiteout = 0, ngone = 0;
  char **gone = NULL;
  if ((r = copy_up_tree(a.canon, a.cl))) return r;
  if (fl & 2) { if ((r = copy_up_tree(b.canon, b.cl))) return r; }
  else {
    if ((r = parent_up(b.canon, b.cl))) return r;
    struct stat ws;
    b_whiteout = up_get(b.canon, b.cl, &ws) == 2;  // (put back if the rename fails)
    ov_unwhite(b.canon, b.cl);
    if (b.where == 2 && S_ISDIR(am)) { if ((r = ov_copy_up(b.canon, b.cl))) return r; }  // (an empty directory of the image's: replaced)
    if (b.where == 1 && S_ISDIR(b.ust.st_mode)) {  // root's directory there holds only whiteouts: they go (back, if the rename fails)
      char h[8192]; up_host(b.canon, b.cl, h);
      DIR *d = opendir(h);
      if (d) { remove_whiteouts_noting(d, h, &gone, &ngone); closedir(d); }
    }
  }
  char h1[8192], h2[8192];
  up_host(a.canon, a.cl, h1);
  up_host(b.canon, b.cl, h2);
  ov_names_lock(1);  // (the move and its open files' bookkeeping: no lookup's vfd between them)
  struct ovr now;  // (what is at the destination now, under the lock: another rename may have put it there)
  int replaced = !(fl & 2) && !ov_at(fd2, g2, OV_ENTRY, &now) && now.where != 0;
  if (replaced) vfd_pin(b.canon);
  if (renameatx_np(AT_FDCWD, h1, AT_FDCWD, h2, (fl ? ((fl & 1) ? RENAME_EXCL : RENAME_SWAP) : 0) | RENAME_NOFOLLOW_ANY)) {
    ov_names_unlock();
    r = -lerr(errno);
    if (b_whiteout) ov_whiteout(b.canon, b.cl);
    if (ngone) put_whiteouts_back(h2, gone, ngone);
    for (int i = 0; i < ngone; i++) free(gone[i]);
    free(gone);
    ov_bump();
    return r;
  }
  for (int i = 0; i < ngone; i++) free(gone[i]);
  free(gone);
  if (S_ISDIR(am)) whiteouts_below(h2);
  if ((fl & 2) && b.where && S_ISDIR(b.where == 1 ? b.ust.st_mode : idx_mode(b.e))) whiteouts_below(h1);
  if (S_ISDIR(am) && idx_find(b.canon, b.cl)) lchflags(h2, WH_FLAG);
  if ((fl & 2) && b.where && S_ISDIR(b.where == 1 ? b.ust.st_mode : idx_mode(b.e)) && idx_find(a.canon, a.cl)) lchflags(h1, WH_FLAG);
  if (!(fl & 2) && a.lower_vis && ov_lower_visible(a.canon, a.cl)) r = ov_whiteout(a.canon, a.cl);
  vfd_renamed(a.canon, b.canon, (fl & 2) != 0, replaced);  // (the image's open files below what moved: there now)
  ov_bump();  // (before the lock goes: no lookup after it finds what was there)
  sys_dc_invalidate();
  ov_names_unlock();
  return r;
}

// a bind mount's place: made in root, the image's directories on the way copied up; below the first from
// bytes of guest only (a mounted store's place: made in that store, what root has above it hidden)
int ov_mount_point(const char *guest, int dir, size_t from) {
  char g[4096];
  if (strlcpy(g, guest, sizeof g) >= sizeof g) return -36;
  for (char *s = g + 1;; s++) {
    if (*s != '/' && *s) continue;
    if ((size_t)(s - g) <= from) { if (!*s) break; continue; }
    char c = *s;
    *s = 0;
    size_t n = strlen(g);
    int want_dir = c || dir;
    struct stat st;
    const struct idx_ent *e = idx_find(g, n);
    if (e && !ov_lower_visible(g, n)) e = NULL;  // (the image's, hidden by a whiteout or an opaque directory: none)
    int us = up_get(g, n, &st);  // (what is there: root's, else the image's; its type must fit the place)
    uint32_t mode = us == 1 ? st.st_mode : us == 0 && e ? idx_mode(e) : 0;
    if (S_ISLNK(mode)) return -40;
    if (mode && want_dir && !S_ISDIR(mode)) return -20;
    if (mode && !want_dir && S_ISDIR(mode)) return -21;
    if (e) { int r = ov_copy_up(g, n); if (r) return r; }
    else if (ov_isns) {
      if (us != 1) {
        ov_unwhite(g, n);
        int r = ov_ns_make(g, n, want_dir ? (S_IFDIR | 0755) : (S_IFREG | 0644), 0, 0, 0, 0, NULL, 0, NULL, NULL);
        if (r && r != -17) return r;
      }
    } else {
      char h[8192];
      up_host(g, n, h);
      if (us != 1) {
        ov_unwhite(g, n);
        int fd = want_dir ? mkdir(h, 0755) : open(h, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW_ANY | O_CLOEXEC, 0644);
        if (fd < 0 && errno != EEXIST) return -lerr(errno);
        if (fd >= 0 && !want_dir) close(fd);
      }
    }
    if (!c) break;
    *s = '/';
  }
  ov_bump();
  return 0;
}

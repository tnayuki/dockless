// Open files of the image (sys/index.c) without a host fd each. A guest fd's host side is
// then a number past the host's (VFD_BASE and up): vm/'s fd tables hold it as they hold a host fd,
// and calls on it come here. Reads are preads of the image file; a directory lists both layers
// (sys/overlay.c). A call this does not answer gets a host fd in its place: the file's contents
// copied to dockless's private directory (a directory: root's, copied up), the position kept in step.
#include "sys.h"
#include "guestoverlay.h"

#define MAXVFD 65536
struct vfile {
  int refs, dir, lflags, cloexec, host, lockfd;
  int upfd;       // the file once copied into root (a write through another open): read there since
  uint32_t seen;  // root's generation when that was last looked for
  pthread_mutex_t mu;  // the position and the listing: one call at a time, as Linux's f_pos lock
  const struct idx_ent *e;
  uint64_t pos;
  char *canon;    // where it is now (a rename moves it: vfd_renamed); read by vf_canon, under vf_lock
  int gone;       // its entry replaced by a rename (vf_lock): at no path now, as Linux's deleted one
  struct vfile *lnext, *lprev;  // the open ones, for vfd_renamed (vf_lock)
  int slot;                     // its place in vft
  uint64_t ino;                 // a name store's entry opened (a directory of its own, a link): its inode there, the file itself
  char *fifo_pin;               // private hardlink pinning an O_PATH FIFO without opening it for reading or writing
  struct ov_dent *list;
  int nlist;
};
static struct vfile *vft[MAXVFD], *vf_live;
static int vf_next;
static os_unfair_lock vf_lock = OS_UNFAIR_LOCK_INIT;

static struct vfile *vf_get(int h) { return h >= VFD_BASE && h < VFD_BASE + MAXVFD ? vft[h - VFD_BASE] : NULL; }
int vfd_is(int h) { return vf_get(h) != NULL; }
int vfd_is_dir(int h) { struct vfile *v = vf_get(h); return v && v->dir; }
// its path as it is now, one consistent copy (a rename may move it meanwhile): -1 if its entry is at
// none (replaced by a rename: the path it had in out)
static int vf_canon(struct vfile *v, char *out) {
  os_unfair_lock_lock(&vf_lock);
  strlcpy(out, v->canon, 4096);
  int gone = v->gone;
  os_unfair_lock_unlock(&vf_lock);
  return gone ? -1 : 0;
}
int vfd_canon(int h, char *out) {
  struct vfile *v = vf_get(h);
  return v ? vf_canon(v, out) : -1;
}

static int vf_upfd(struct vfile *v);
static void vf_put(struct vfile *v);
static void vf_free(struct vfile *v);
// (a name store's) the store's inode of the directory v has open: the one it was opened as, or its copy
// there, looked for at its path while it has one and kept once found (a rename moves the copy, a removal
// leaves it without a name: the same inode still); 0 none
static uint64_t vf_dir_ino(struct vfile *v) {
  uint64_t ino = __atomic_load_n(&v->ino, __ATOMIC_ACQUIRE);
  char vc[4096];
  if (ino || !v->dir || !sys_ns_on() || vf_canon(v, vc) || ov_ns_walk(vc, strlen(vc), &ino)) return ino;
  uint64_t none = 0;
  if (!__atomic_compare_exchange_n(&v->ino, &none, ino, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return none;
  return ino;
}
// the image's file h has open (not a directory), as ov_resolve gives an entry of the image's: that very
// file opened anew, whatever has its path now (1; o->held 1: a write must find it still there, or its
// copy; 3: gone, replaced or removed, read only, as a deleted file reopened); copied into root since
// (written through another open), that copy by its host path (2, in o->host, as for a mount's, o->held
// 2 and o->ust what it is; ENOENT once that path is not the copy's: unlinked, or another file put
// there, which is never opened in its place); 0 if not one. The open that follows checks what it
// opened (sys/dispatch.c), so neither is a file put there meanwhile
int vfd_entry(int h, struct ovr *o) {
  struct vfile *v = vf_get(h);
  if (!v || v->dir) return 0;
  if (v->fifo_pin) {
    vf_canon(v, o->canon);
    o->cl = strlen(o->canon);
    o->where = 1; o->e = NULL;
    if (ov_ns_getattr(v->ino, &o->ust)) return -2;
    strlcpy(o->host, v->fifo_pin, sizeof o->host);
    o->held = 4;  // pinned FIFO, without an active input or output endpoint
    return 2;
  }
  if (!v->e) return 0;
  int gone = vf_canon(v, o->canon);  // (gone: replaced or removed, at no path now)
  o->cl = strlen(o->canon);
  int u = vf_upfd(v);
  if (u >= 0) {
    struct stat a, b;
    if (fcntl(u, F_GETPATH, o->host) < 0 || fstat(u, &a) || stat(o->host, &b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino || !a.st_nlink) return -2;
    o->held = 2; o->ust = a;  // (the copy itself: the open checks it is what it opened)
    return 2;
  }
  o->where = 2; o->e = v->e; o->lower_vis = 1; o->host[0] = 0; o->held = gone ? 3 : 1;  // (3: read only, as a deleted file's)
  return 1;
}

// a new open file of the image's entry o names (or a directory of both layers)
int vfd_open(const struct ovr *o, int lflags) {
  struct vfile *v = calloc(1, sizeof *v);
  if (!v) return -12;
  v->refs = 1; v->e = o->e; v->dir = o->where == 1 ? S_ISDIR(o->ust.st_mode) : S_ISDIR(idx_mode(o->e));
  v->lflags = lflags & (3 | 02000 | 04000 | 040000 | 0100000 | 0400000 | 010000000);
  // O_LARGEFILE, a 64-bit Linux's on every open; O_PATH's keeps O_DIRECTORY and O_NOFOLLOW alone
  if (lflags & 010000000) v->lflags &= 040000 | 0100000 | 010000000;
  else v->lflags |= 0400000;
  v->cloexec = (lflags & 02000000) != 0; v->host = -1; v->lockfd = -1; v->upfd = -1; v->seen = ov_gen();
  v->ino = o->where == 1 && sys_ns_on() ? (uint64_t)o->ust.st_ino : 0;
  if (v->ino && S_ISFIFO(o->ust.st_mode) && (lflags & 010000000)) {
    // Darwin cannot open just the vnode of a FIFO. Retain the real inode by a hardlink
    // in the store's private data directory (garbage-collected after a dead engine).
    char from[1200], pin[1200];
    nstore *store = ns_tree(ov_ns(), v->ino);
    uint64_t id;
    int r = o->held == 4 ? (strlcpy(from, o->host, sizeof from) >= sizeof from ? -36 : 0)
                         : ov_ns_host(o->canon, o->cl, from, NULL, NULL);
    if (!r) r = ns_data_new(store, &id, pin, sizeof pin);
    if (!r && link(from, pin)) r = -lerr(errno);
    if (r) { free(v); return r; }
    v->fifo_pin = strdup(pin);
    if (!v->fifo_pin) { unlink(pin); free(v); return -12; }
  }
  pthread_mutex_init(&v->mu, NULL);
  v->canon = strdup(o->canon);
  if (!v->canon) { vf_free(v); return -12; }
  os_unfair_lock_lock(&vf_lock);
  int i = -1;
  for (int k = 0; k < MAXVFD; k++) { int j = (vf_next + k) % MAXVFD; if (!vft[j]) { i = j; break; } }
  if (i >= 0) {
    vft[i] = v; vf_next = i + 1; v->slot = i;
    v->lnext = vf_live; if (vf_live) vf_live->lprev = v; vf_live = v;
  }
  os_unfair_lock_unlock(&vf_lock);
  if (i < 0) { vf_free(v); return -23; }  // ENFILE
  return VFD_BASE + i;
}
static void vf_free(struct vfile *v) {
  if (v->host >= 0) close(v->host);
  if (v->lockfd >= 0) close(v->lockfd);
  if (v->upfd >= 0) close(v->upfd);
  if (v->fifo_pin) { unlink(v->fifo_pin); free(v->fifo_pin); }
  pthread_mutex_destroy(&v->mu);
  free(v->list); free(v->canon); free(v);
}

// A rename in the layers: open files of the image's at from or below it are at to now, and with swap
// (RENAME_EXCHANGE) those at to or below it at from: a directory's descriptor goes on finding what is
// below it, /proc/self/fd/N says where it is, as Linux's (the old name freed at once: it is only read
// under vf_lock, copied)
static size_t below(const char *c, const char *dir) {  // c at dir or below it: dir's length, else 0
  size_t n = strlen(dir);
  if (n == 1) return c[0] == '/' ? 1 : 0;
  return !strncmp(c, dir, n) && (c[n] == 0 || c[n] == '/') ? n : 0;
}
// an entry about to be removed or replaced (ov_names held for writing): the image's open files at path
// or below it, copied into root since (written through another open), keep that copy open, so they read
// what was written still once the copy has no name; an open directory copied into the name store since
// keeps that copy's inode, as Linux's keeps the inode (its stat, its extended attributes) till the last close
void vfd_pin(const char *path) {
  struct vfile **pin = NULL;
  int n = 0, cap = 0;
  os_unfair_lock_lock(&vf_lock);
  for (struct vfile *v = vf_live; v; v = v->lnext) {
    if (v->gone || !v->canon || !below(v->canon, path)) continue;
    if (v->dir ? !sys_ns_on() || __atomic_load_n(&v->ino, __ATOMIC_ACQUIRE) : __atomic_load_n(&v->upfd, __ATOMIC_ACQUIRE) >= 0) continue;
    if (n == cap) { struct vfile **m = realloc(pin, (size_t)(cap = cap ? 2 * cap : 16) * sizeof *m); if (!m) break; pin = m; }
    __atomic_add_fetch(&v->refs, 1, __ATOMIC_ACQ_REL);  // (held while looked at, outside vf_lock)
    pin[n++] = v;
  }
  os_unfair_lock_unlock(&vf_lock);
  for (int k = 0; k < n; k++) {
    if (pin[k]->dir) vf_dir_ino(pin[k]);
    else {
      __atomic_store_n(&pin[k]->seen, ov_gen() - 1, __ATOMIC_RELEASE);  // (looked for now, whatever was seen before)
      vf_upfd(pin[k]);
    }
    vf_put(pin[k]);
  }
  free(pin);
}
// an entry removed (unlink, rmdir): its open files are at no path now, never a later one's of that name
void vfd_removed(const char *path) {
  os_unfair_lock_lock(&vf_lock);
  for (struct vfile *v = vf_live; v; v = v->lnext) if (!v->gone && v->canon && below(v->canon, path)) v->gone = 1;
  os_unfair_lock_unlock(&vf_lock);
}
void vfd_renamed(const char *from, const char *to, int swap, int replaced) {
  os_unfair_lock_lock(&vf_lock);
  // what was at to, replaced (not exchanged): its open files are at no path now, never the newcomer's
  for (struct vfile *v = vf_live; replaced && !swap && v; v = v->lnext) if (!v->gone && v->canon && below(v->canon, to)) v->gone = 1;
  for (struct vfile *v = vf_live; v; v = v->lnext) {
    if (v->gone) continue;
    if (!v->canon) continue;
    size_t n = below(v->canon, from);
    const char *head = to;
    if (!n && swap && (n = below(v->canon, to))) head = from;
    if (!n || (n == 1 && strcmp(from, "/"))) continue;
    char g[4096];
    if (snprintf(g, sizeof g, "%s%s", head, v->canon + n) >= (int)sizeof g) continue;
    char *c = strdup(g);
    if (!c) continue;
    free(v->canon);
    v->canon = c;
  }
  os_unfair_lock_unlock(&vf_lock);
}
// the fd's references: vm/'s tables hold one (through sys_close), its mappings their own
int sys_fd_dup(int h) {
  struct vfile *v = vf_get(h);
  if (!v) { int d = dup(h); if (d >= 0) { memfd_copy(h, d); sys_fd_place_copy(d, h); } return d; }
  __atomic_add_fetch(&v->refs, 1, __ATOMIC_ACQ_REL);
  return h;
}
static void vf_put(struct vfile *v) {
  if (__atomic_sub_fetch(&v->refs, 1, __ATOMIC_ACQ_REL)) return;
  os_unfair_lock_lock(&vf_lock);
  if (vft[v->slot] == v) { sys_fd_place_clear(v->slot + VFD_BASE); vft[v->slot] = NULL; }
  if (v->lprev) v->lprev->lnext = v->lnext; else vf_live = v->lnext;
  if (v->lnext) v->lnext->lprev = v->lprev;
  os_unfair_lock_unlock(&vf_lock);
  vf_free(v);
}
int sys_fd_close(int h) {
  struct vfile *v = vf_get(h);
  if (!v) { memfd_closing(h); sys_fd_place_clear(h); so_forget(h); return epoll_host_close(h); }
  if (__atomic_sub_fetch(&v->refs, 1, __ATOMIC_ACQ_REL) == 0) {
    os_unfair_lock_lock(&vf_lock);
    sys_fd_place_clear(h);
    vft[h - VFD_BASE] = NULL;
    if (v->lprev) v->lprev->lnext = v->lnext; else vf_live = v->lnext;
    if (v->lnext) v->lnext->lprev = v->lprev;
    os_unfair_lock_unlock(&vf_lock);
    vf_free(v);
  }
  return 0;
}
int vfd_close(int h) { return vf_get(h) ? sys_fd_close(h) : -1; }
// the file's root copy, once there is one: a write through another open copied it up, and Linux's
// overlay reads that from then on through every open (looked for when root changed since last time)
static int vf_upfd(struct vfile *v) {
  int fd = __atomic_load_n(&v->upfd, __ATOMIC_ACQUIRE);
  if (fd >= 0 || v->dir || v->fifo_pin) return fd;
  uint32_t g = ov_gen();
  if (__atomic_load_n(&v->seen, __ATOMIC_ACQUIRE) == g) return -1;
  __atomic_store_n(&v->seen, g, __ATOMIC_RELEASE);
  struct stat st;
  char vc[4096];
  if (vf_canon(v, vc)) return -1;  // (at no path: the image's as it was)
  if (up_get(vc, strlen(vc), &st) != 1 || !S_ISREG(st.st_mode)) return -1;
  char p[8192];
  if (sys_ns_on()) { if (ov_ns_host(vc, strlen(vc), p, NULL, NULL)) return -1; }  // (a name store's: its host file)
  else snprintf(p, sizeof p, "%s%s", root, vc);
  int nfd = open(p, O_RDONLY | O_NOFOLLOW_ANY | O_CLOEXEC);
  if (nfd < 0) return -1;
  char o[24] = "", want[24];  // (a copy of this entry, not a file put in its place)
  ssize_t on = fgetxattr(nfd, ORIGIN_XATTR, o, sizeof o - 1, 0, 0);
  snprintf(want, sizeof want, "%llx", (unsigned long long)v->e->st.ino);
  if (on <= 0 || (o[on] = 0, strcmp(o, want))) { close(nfd); return -1; }
  int none = -1;
  if (!__atomic_compare_exchange_n(&v->upfd, &none, nfd, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { close(nfd); return none; }
  return nfd;
}
static ssize_t vf_pread(struct vfile *v, void *buf, size_t n, uint64_t off) {
  int u = vf_upfd(v);
  return u >= 0 ? pread(u, buf, n, (off_t)off) : idx_pread(v->e, buf, n, off);
}
static int64_t vf_size(struct vfile *v) {
  struct stat st;
  int u = vf_upfd(v);
  return u >= 0 && !fstat(u, &st) ? (int64_t)st.st_size : (int64_t)v->e->st.size;
}
// An image executable may have been copied up, renamed and unlinked. Its
// virtual descriptor still owns the open data file even after its name is gone.
// The caller holds a reference to h while duplicating the returned descriptor.
int sys_fd_unlinked_image(int h) {
  struct vfile *v = vf_get(h);
  if (!v) return h;
  int fd = __atomic_load_n(&v->upfd, __ATOMIC_ACQUIRE);
  struct stat st;
  return fd >= 0 && !fstat(fd, &st) && !st.st_nlink ? fd : h;
}
// where the fd's bytes lie in the image's layer data, for a private mapping to map them in place
// (vm/mm.c): the layer's data file, their offset in it and the file's size, while the file is still
// the image's (not copied into root); -1 otherwise
int sys_fd_layer(int h, int *fd, uint64_t *data, uint64_t *size) {
  struct vfile *v = vf_get(h);
  if (!v || v->dir || vf_upfd(v) >= 0) return -1;
  return idx_where(v->e, fd, data, size);
}
ssize_t sys_fd_pread(int h, void *buf, size_t n, off_t off) {
  struct vfile *v = vf_get(h);
  if (!v) return pread(h, buf, n, off);
  if (v->dir) { errno = EISDIR; return -1; }
  return vf_pread(v, buf, n, (uint64_t)off);
}
// the stat vm/ needs (identity, size, kind): the guest's numbers
int sys_fd_fstat(int h, struct stat *st) {
  struct vfile *v = vf_get(h);
  if (!v) return fstat(h, st);
  struct lstat l;
  vfd_lstat(h, &l);
  memset(st, 0, sizeof *st);
  st->st_dev = (dev_t)l.dev; st->st_ino = l.ino; st->st_mode = (mode_t)l.mode; st->st_size = l.size; st->st_nlink = (nlink_t)l.nlink;
  return 0;
}
uint64_t sys_fd_ino(int h) {  // the inode number the guest's fstat has for it
  struct lstat l;
  struct stat st;
  if (vf_get(h)) { vfd_lstat(h, &l); return l.ino; }
  if (node_fd(h, &l, NULL, 0)) return l.ino;  // (no path looked up: a caller may hold proc_lock)
  if (stat_host(h, NULL, &st)) return 0;
  stat_d2l(&st, &l, NULL, h);
  return l.ino;
}
int sys_fd_getfl(int h) { struct vfile *v = vf_get(h); return v ? O_RDONLY : snd_getfl(h, gpu_getfl(h, fcntl(h, F_GETFL))); }
int sys_fd_cloexec(int h) { struct vfile *v = vf_get(h); return v ? v->cloexec : (fcntl(h, F_GETFD) & FD_CLOEXEC) != 0; }
// a path for the fd, as F_GETPATH gives one (root and the guest's path: sys_host_to_guest turns it back)
int sys_fd_path(int h, char *out) {
  struct vfile *v = vf_get(h);
  if (!v) return fcntl(h, F_GETPATH, out) < 0 ? -1 : 0;
  char vc[4096];
  int gone = vf_canon(v, vc);
  snprintf(out, 4096, "%s%s%s", root, strcmp(vc, "/") ? vc : "", gone ? " (deleted)" : "");
  return 0;
}
void vfd_lstat(int h, struct lstat *l) {
  struct vfile *v = vf_get(h);
  struct stat st;
  if (v->fifo_pin && !ov_ns_getattr(v->ino, &st)) { ov_ns_lstat(&st, l); return; }
  int u = vf_upfd(v);
  char vc[4096];
  int gone = vf_canon(v, vc);
  if (u >= 0 && !fstat(u, &st)) {  // (copied up: root's file, as it is now)
    char p[8192];
    snprintf(p, sizeof p, "%s%s", root, vc);
    stat_d2l(&st, l, sys_ns_on() ? NULL : p, sys_ns_on() ? u : -1);  // (a name store's: by its host file's descriptor)
    return;
  }
  if (sys_ns_on() && !gone && up_get(vc, strlen(vc), &st) == 1) {  // a name store's entry (a directory, a link): the store's
    struct ovr o;
    strlcpy(o.canon, vc, sizeof o.canon); o.cl = strlen(vc); o.ust = st;
    ov_upper_lstat(&o, l);
    return;
  }
  uint64_t ino = gone && sys_ns_on() ? (v->dir ? vf_dir_ino(v) : __atomic_load_n(&v->ino, __ATOMIC_ACQUIRE)) : 0;
  if (ino && !ov_ns_getattr(ino, &st)) {  // removed, the store's: that inode still, with no link (a directory of both layers: the image's number)
    ov_ns_lstat(&st, l);
    if (v->e && S_ISDIR(st.st_mode) && S_ISDIR(idx_mode(v->e))) {
      struct lstat il;
      idx_stat(v->e, &il);
      l->ino = il.ino; l->size = il.size; l->blocks = il.blocks;
    }
    l->nlink = 0;
    return;
  }
  if (v->dir && !gone && up_get(vc, strlen(vc), &st) == 1) {  // a directory root has too: root's
    char p[8192];
    snprintf(p, sizeof p, "%s%s", root, strcmp(vc, "/") ? vc : "");
    stat_d2l(&st, l, p, -1);
    ov_merged_stat(vc, strlen(vc), &st, l);
    return;
  }
  if (v->e) idx_stat(v->e, l);
  else memset(l, 0, sizeof *l);
  if (gone) l->nlink = 0;  // (at no path: no link, as a deleted one's)
}

// the lock file of the vfd's entry: in dockless's private directory, named after the root and the entry (an
// image's by its index entry; a name store's directory, which has none, by the inode the guest sees)
static void vf_lockpath(struct vfile *v, int h, char *p, size_t n) {
  uint64_t rh = 1469598103934665603ull;
  for (const char *c = root; *c; c++) rh = (rh ^ (uint8_t)*c) * 1099511628211ull;
  if (v->e) { snprintf(p, n, "%s/lock.%016llx.%llx", sys_private_dir(), (unsigned long long)rh, (unsigned long long)v->e->st.ino); return; }
  struct lstat l;
  vfd_lstat(h, &l);
  snprintf(p, n, "%s/lock.%016llx.g%llx.%llx", sys_private_dir(), (unsigned long long)rh, (unsigned long long)l.dev, (unsigned long long)l.ino);
}
static int vf_lockfd(struct vfile *v, int h) {
  pthread_mutex_lock(&v->mu);
  if (v->lockfd < 0) {
    char p[1200];
    vf_lockpath(v, h, p, sizeof p);
    v->lockfd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  }
  int fd = v->lockfd;
  pthread_mutex_unlock(&v->mu);
  return fd;
}
// what vm/reclock.c needs of fd h for a record lock or flock: the host file its locks are kept on (h itself; an
// image's file, its entry's lock file, the same for every open of it in this root; -1 none), its position
// (SEEK_CUR's) and its size (SEEK_END's)
int sys_fd_lockfile(int h) {
  struct vfile *v = vf_get(h);
  return v ? vf_lockfd(v, h) : h;
}
// the same file's identity alone, for a close: neither the position's mutex taken (a splice may hold it, waiting)
// nor a lock file made (none: no lock was ever had on the entry). 0, or -1
int sys_fd_lockid(int h, uint64_t *dev, uint64_t *ino) {
  struct vfile *v = vf_get(h);
  struct stat st;
  char p[1200];
  if (v) vf_lockpath(v, h, p, sizeof p);
  if (v ? stat(p, &st) : fstat(h, &st)) return -1;
  *dev = (uint64_t)st.st_dev;
  *ino = st.st_ino;
  return 0;
}
// an O_PATH descriptor: its close drops no POSIX lock, as Linux's (an image's file's alone; a host fd's O_PATH is
// not told apart)
int sys_fd_opath(int h) {
  struct vfile *v = vf_get(h);
  return v && (v->lflags & 010000000);
}
int64_t sys_fd_offset(int h) {
  struct vfile *v = vf_get(h);
  if (!v) return lseek(h, 0, SEEK_CUR);
  pthread_mutex_lock(&v->mu);
  int64_t pos = (int64_t)v->pos;
  pthread_mutex_unlock(&v->mu);
  return pos;
}
int64_t sys_fd_size(int h) {
  struct vfile *v = vf_get(h);
  struct stat st;
  if (v) return v->dir ? 0 : vf_size(v);
  return fstat(h, &st) ? -1 : (int64_t)st.st_size;
}
// a host fd standing in for a virtual copy_file_range input
static int vf_host(struct vfile *v) {
  if (v->host >= 0) return v->host;
  char p[1100];
  snprintf(p, sizeof p, "%s/vfd.XXXXXX", sys_private_dir());
  int w = mkstemp(p);
  if (w < 0) return -1;
  static __thread char buf[1 << 16];
  uint64_t off = 0;
  ssize_t n;
  while ((n = vf_pread(v, buf, sizeof buf, off)) > 0) {
    if (write(w, buf, (size_t)n) != n) break;
    off += (uint64_t)n;
  }
  int fd = n == 0 ? open(p, O_RDONLY | O_CLOEXEC) : -1;
  unlink(p);
  close(w);
  if (fd >= 0) v->host = fd;
  return fd;
}

int64_t vfd_left(int h, int64_t at) {
  struct vfile *v = vf_get(h);
  if (!v || v->dir) return -1;
  pthread_mutex_lock(&v->mu);
  uint64_t pos = at >= 0 ? (uint64_t)at : v->pos;
  pthread_mutex_unlock(&v->mu);
  int64_t sz = vf_size(v);
  return sz > (int64_t)pos ? sz - (int64_t)pos : 0;
}
static int64_t vf_readv(struct vfile *v, const struct iovec *iov, int n, int64_t at) {
  if (at < 0) {
    pthread_mutex_lock(&v->mu);
    int64_t r = vf_readv(v, iov, n, (int64_t)v->pos);
    if (r > 0) v->pos += (uint64_t)r;
    pthread_mutex_unlock(&v->mu);
    return r;
  }
  int64_t total = 0;
  uint64_t off = (uint64_t)at;
  for (int i = 0; i < n; i++) {
    ssize_t k = vf_pread(v, iov[i].iov_base, iov[i].iov_len, off);
    if (k < 0) return total ? total : -5;
    total += k; off += (uint64_t)k;
    if ((size_t)k < iov[i].iov_len) break;
  }
  return total;
}

static int64_t vf_lseek(struct vfile *v, int64_t off, int wh) {
  if (v->dir) {
    if (wh != 0 || off < 0) return -22;
    if (!off) { free(v->list); v->list = NULL; }
    v->pos = (uint64_t)off;
    return off;
  }
  int64_t size = vf_size(v), to;
  if (wh == 0) to = off;
  else if (wh == 1) to = (int64_t)v->pos + off;
  else if (wh == 2) to = size + off;
  else if (wh == 3) { if (off >= size) return -6; to = off; }  // SEEK_DATA: ENXIO past the end
  else if (wh == 4) { if (off >= size) return -6; to = size; }  // SEEK_HOLE
  else return -22;
  if (to < 0) return -22;
  v->pos = (uint64_t)to;
  return to;
}
static int64_t vf_getdents(int fd, struct vfile *v, char *buf, size_t n, size_t room) {
  if (!v->dir) return -20;
  if (!v->list) {
    struct ov_dent *l; int k;
    char vc[4096];
    int r = go_list_fd(fd, &l, &k);
    if (r == 1) r = vf_canon(v, vc) ? (k = 0, l = NULL, 0) : ov_list(vc, strlen(vc), &l, &k);  // (at no path: empty, as a deleted one)
    if (r) return r;
    v->list = malloc(((size_t)k + 2) * sizeof *l);
    if (!v->list) { free(l); return -12; }
    memset(&v->list[0], 0, 2 * sizeof *l);
    strcpy(v->list[0].name, "."); strcpy(v->list[1].name, "..");
    v->list[0].type = v->list[1].type = DT_DIR;
    v->list[0].ino = v->e ? v->e->st.ino : 1; v->list[1].ino = v->list[0].ino;
    if (k) memcpy(v->list + 2, l, k * sizeof *l);
    free(l);
    v->nlist = k + 2;
  }
  size_t off = 0;
  while (v->pos < (uint64_t)v->nlist) {
    const struct ov_dent *d = &v->list[v->pos];
    size_t rec = linux_dirent(buf + off, n - off, d->ino, v->pos + 1, d->type, d->name);
    if (rec > n - off) { if (!off) return rec > room ? -22 : -14; break; }
    off += rec;
    v->pos++;
  }
  return (int64_t)off;
}

// statx's record from a stat as Linux gives it
int statx_lstat(uint64_t addr, const struct lstat *l, unsigned mount_id) {
  _Alignas(8) uint8_t o[256];
  memset(o, 0, 256);
  *(uint32_t *)(o + 0) = 0x17ff; *(uint32_t *)(o + 4) = 4096;  // STATX_BASIC_STATS | STATX_MNT_ID
  *(uint64_t *)(o + 144) = mount_id;
  uint32_t uid = l->uid, gid = l->gid;
  idmap_export_ids(&uid, &gid);
  *(uint32_t *)(o + 16) = l->nlink; *(uint32_t *)(o + 20) = uid; *(uint32_t *)(o + 24) = gid;
  *(uint16_t *)(o + 28) = (uint16_t)l->mode;
  *(uint64_t *)(o + 32) = l->ino; *(uint64_t *)(o + 40) = (uint64_t)l->size; *(uint64_t *)(o + 48) = (uint64_t)l->blocks;
  int64_t t[4][2] = {{l->atime, l->atime_ns}, {l->mtime, l->mtime_ns}, {l->ctime, l->ctime_ns}, {l->mtime, l->mtime_ns}};
  for (int k = 0; k < 4; k++) { *(int64_t *)(o + 64 + 16 * k) = t[k][0]; *(uint32_t *)(o + 72 + 16 * k) = (uint32_t)t[k][1]; }
  *(uint32_t *)(o + 128) = (uint32_t)((l->rdev >> 8) & 0xfff); *(uint32_t *)(o + 132) = (uint32_t)((l->rdev & 0xff) | ((l->rdev >> 12) & 0xfff00));
  *(uint32_t *)(o + 136) = (uint32_t)((l->dev >> 8) & 0xfff); *(uint32_t *)(o + 140) = (uint32_t)(l->dev & 0xff);
  return copy_to_guest(addr, o, sizeof o);
}

// guest fds whose host side is a vfd: answered here (0 and the result in x[0]); 1: sys_dispatch takes
// the call as it is (a vfd as the base of a relative path); 2: this vfd's host stand-in in its place
static int at_call_path(int nr, const ctx_t *c, int k) {  // the vfd in x[k] is a path's base, not the call's object
  const uint64_t *x = c->x;
  switch (nr) {
    case 56: case 33: case 34: case 35: case 48: case 439: case 53: case 78: return k == 0;
    case 36: return k == 1;
    case 37: case 38: case 276: return k == 0 || k == 2;
    case 79: return k == 0 && !(c->args->path[1][0] == 0 && (x[3] & 0x1000));
    case 264: return k == 0 && !(c->args->path[1][0] == 0 && (x[4] & 0x1000));
    case 291: return k == 0 && !(c->args->path[1][0] == 0 && (x[2] & 0x1000));
    case 54: return k == 0 && !(c->args->path[1][0] == 0 && (x[4] & 0x1000));
    case 88: return k == 0 && x[1] != 0;
  }
  return 0;
}
static int vf_meta_path(struct vfile *v, char *p) {  // fchmod and the like: the entry copied up, its path
  char vc[4096];
  if (vf_canon(v, vc)) return -2;  // (at no path: ENOENT)
  int r = ov_copy_up(vc, strlen(vc));
  if (r) return r;
  snprintf(p, 8192, "%s%s", root, strcmp(vc, "/") ? vc : "");
  ov_bump();
  return 0;
}
// (vf_call, with a name store) fsetxattr and fremovexattr on the image's entry v has open: copied up, the
// store's inode of that copy (ENOENT once its path names another file: the image's as it was, read only)
static int vf_xattr_up(struct xtgt *t, uint64_t *ino) {
  struct vfile *v = t->ctx;
  if (!t->canon[0]) return -2;
  int r = ov_copy_up(t->canon, strlen(t->canon));
  if (r) return r;
  ov_bump();
  if (v->dir) return ov_ns_walk(t->canon, strlen(t->canon), ino) ? -2 : 0;
  int u = vf_upfd(v);
  return u >= 0 && (*ino = ov_ns_object(u)) ? 0 : -2;
}
// (vf_call, with a name store) fchmod, fchown, fchownat and utimensat on the entry v has open: copied up, its
// inode's (a regular file's times: its host file's)
static int64_t vf_ns_meta(struct vfile *v, int nr, const ctx_t *c) {
  const uint64_t *x = c->x;
  char vc[4096], hp[1200];
  if (vf_canon(v, vc)) return -2;
  size_t n = strlen(vc);
  int r = ov_copy_up(vc, n);
  if (r) return r;
  uint64_t ino;
  struct ns_attr a;
  int hr = ov_ns_host(vc, n, hp, &ino, &a);
  if (hr && hr != -95) return hr;
  nstore *s = ov_ns();
  if (nr == 52) r = !hr ? (set_mode(hp, -1, (mode_t)x[1]) ? -lerr(errno) : 0) : ns_chmod(s, ino, (uint32_t)x[1]);
  else if (nr == 55 || nr == 54) {
    int32_t u = (int32_t)x[nr == 55 ? 1 : 2], g = (int32_t)x[nr == 55 ? 2 : 3];
    r = !hr ? (set_owner(hp, -1, u, g) ? -lerr(errno) : 0) : ns_chown(s, ino, u == -1 ? a.uid : (uint32_t)u, g == -1 ? a.gid : (uint32_t)g);
  } else {
    struct timespec tsv[2], now;
    clock_gettime(CLOCK_REALTIME, &now);
    if (x[2]) memcpy(tsv, c->args->times, sizeof tsv); else tsv[0] = tsv[1] = now;
    for (int k = 0; k < 2; k++) { if (tsv[k].tv_nsec == (1l << 30) - 1) tsv[k] = now; else if (tsv[k].tv_nsec == (1l << 30) - 2) tsv[k].tv_nsec = UTIME_OMIT; }
    if (!hr) r = utimensat(AT_FDCWD, hp, tsv, NFA) ? -lerr(errno) : 0;
    else {
      int64_t t[2] = {a.atime, a.mtime};
      for (int k = 0; k < 2; k++) if (tsv[k].tv_nsec != UTIME_OMIT) t[k] = (int64_t)tsv[k].tv_sec * 1000000000 + tsv[k].tv_nsec;
      r = ns_utimes(s, ino, t[0], t[1]);
    }
  }
  ov_bump();
  return r;
}
static int vf_call(ctx_t *c, uint8_t mask) {
  uint64_t *x = c->x;
  int nr = (int)x[8];
  int any = 0, base_only = 1;
  for (int k = 0; k < 6; k++) {
    if (!(mask & (1 << k)) || !vfd_is((int)x[k])) continue;
    any = 1;
    if (!at_call_path(nr, c, k)) base_only = 0;
  }
  if (!any || base_only) return 1;
  struct vfile *v = vf_get((int)x[0]);
  int64_t r;
  switch (nr) {
    case 63: case 67: case 65: case 69: case 286: {
      if (v->dir) { r = -21; break; }
      int64_t at = nr == 63 || nr == 65 || (nr == 286 && (int64_t)x[3] == -1) ? -1 : (int64_t)x[3];
      r = vf_readv(v, io_vec(c->io), io_count(c->io), at);
      break;
    }
    case 64: case 66: case 68: case 70: case 287: r = -9; break;  // EBADF: open for reading
    case 62: pthread_mutex_lock(&v->mu); r = vf_lseek(v, (int64_t)x[1], (int)x[2]); pthread_mutex_unlock(&v->mu); break;
    case 61: pthread_mutex_lock(&v->mu); r = vf_getdents((int)x[0], v, c->io->flat.iov_base, c->io->size, x[2]); pthread_mutex_unlock(&v->mu); break;
    case 80: case 79: {
      struct lstat l;
      vfd_lstat((int)x[0], &l);
      idmap_export_stat(&l);
      r = copy_to_guest(nr == 80 ? x[1] : x[2], &l, sizeof l);
      break;
    }
    case 264: { struct lstat l; vfd_lstat((int)x[0], &l); r = handle_out(x[2], x[3], (x[4] & 1) != 0, &l, sys_mount_id(NULL, (int)x[0])); break; }
    case 291: { struct lstat l; vfd_lstat((int)x[0], &l); r = statx_lstat(x[4], &l, sys_mount_id(NULL, (int)x[0])); break; }
    case 21: if (!v) return 1; r = -22; break;  // epoll_ctl: epfd is not an epoll instance
    case 22: case 441: r = -22; break;  // epoll waits: same
    case 47: r = -9; break;  // fallocate: not open for writing
    case 200: case 201: case 202: case 203: case 204: case 205: case 206: case 207:
    case 208: case 209: case 210: case 211: case 212: case 242: case 243: case 269: r = -88; break;  // ENOTSOCK
    case 76: {  // splice: read the image in place, even for a short transfer from a large file
      if (!v || (v->lflags & 010000000)) { r = -9; break; }  // output is read-only, or input is O_PATH
      if (v->dir) { r = -22; break; }
      if (x[1]) return 1;  // explicit offset: do_splice already uses sys_fd_pread
      pthread_mutex_lock(&v->mu);
      int64_t pos = (int64_t)v->pos, out = x[3] ? c->args->out : 0;
      r = do_splice((int)x[0], &pos, (int)x[2], x[3] ? &out : NULL, x[4], (unsigned)x[5]);
      if (r > 0) v->pos = (uint64_t)pos;
      pthread_mutex_unlock(&v->mu);
      if (r > 0 && x[3] && copy_to_guest(x[3], &out, 8)) r = -14;
      break;
    }
    case 285:  // copy_file_range: only a regular, readable input needs a stand-in
      return v && !v->dir && !vfd_is((int)x[2]) && !x[5] ? 2 : 1;
    case 46: r = -22; break;  // ftruncate: not open for writing
    case 82: case 83: r = 0; break;  // fsync, fdatasync
    case 84: r = (x[3] & ~7ull) || (int64_t)x[1] < 0 || (int64_t)x[2] < 0 || (int64_t)(x[1] + x[2]) < (int64_t)x[1] ? -22 : 0; break;  // sync_file_range
    case 223: r = x[3] > 5 || (int64_t)x[2] < 0 ? -22 : 0; break;  // fadvise: advice Linux has, a length not negative (EINVAL)
    case 32: return 3;  // flock: on the entry's lock file
    case 25: {  // fcntl (vm/ answers F_DUPFD and the fd flags)
      switch ((int)x[1]) {
        case 3: r = v->lflags; break;
        case 4: v->lflags = (v->lflags & ~(02000 | 04000)) | ((int)x[2] & (02000 | 04000)); r = 0; break;
        case 5: case 6: case 7: case 36: case 37: case 38: return 3;  // record locks: on the entry's lock file
        default: r = -22;
      }
      break;
    }
    case 29: {
      if (x[1] != 0x541B) { r = -25; break; }
      int64_t sz = v->dir ? 0 : vf_size(v);
      int n = (int)((uint64_t)sz > v->pos ? (uint64_t)sz - v->pos : 0);
      r = copy_to_guest(x[2], &n, 4);
      break;
    }
    case 44: {
      struct statfs sf;
      if (statfs(root, &sf)) { r = -lerr(errno); break; }
      uint64_t o[15] = {0};
      o[0] = 0xEF53; o[1] = sf.f_bsize; o[2] = sf.f_blocks; o[3] = sf.f_bfree; o[4] = sf.f_bavail; o[5] = sf.f_files; o[6] = sf.f_ffree;
      o[8] = 255; o[9] = sf.f_bsize;
      if (go_fd((int)x[0])) o[0] = 0x794c7630;
      o[10] |= gm_statfs_flags(gm_fd((int)x[0], 0), gm_fd((int)x[0], 1) != 0);
      r = copy_to_guest(x[1], o, sizeof o); break;
    }
    case 7: case 10: case 13: case 16: {  // fsetxattr, fgetxattr, flistxattr, fremovexattr (O_PATH: EBADF)
      if (v->lflags & 010000000) { r = -9; break; }
      char name[257];
      uint8_t *val = NULL;
      int set = nr == 7;
      if ((nr == 7 || nr == 16) && (r = sys_xattr_args(set, x[1], x[2], x[3], x[4], name, &val))) break;
      // the file opened: the store's entry it is (opened as one, or copied up since), else the image's
      uint64_t ino = 0;
      int u = sys_ns_on() ? vf_upfd(v) : -1;
      static __thread struct xtgt t;
      memset(&t, 0, offsetof(struct xtgt, canon));
      int gone = vf_canon(v, t.canon);
      size_t cl = strlen(t.canon);
      if (u >= 0) ino = ov_ns_object(u);  // (a file copied up: that copy, removed or not)
      else if (v->dir) ino = vf_dir_ino(v);  // (a directory: the store's, or its copy there since, removed or not)
      else ino = __atomic_load_n(&v->ino, __ATOMIC_ACQUIRE);
      vfd_lstat((int)x[0], &t.l);
      if (nr == 10 || nr == 13) {
        if (ino && v->e && !gone && !strcmp(t.canon, "/") && !sys_xattr_root_own(ino)) ino = 0;  // (the root: as by its path)
        struct xsrc src = {ino ? NULL : v->e, ino, 0, NULL, -1};
        r = sys_xattr_answer(nr == 10, go_fd((int)x[0]), &src, &t.l, x[1], x[nr == 10 ? 2 : 1], x[nr == 10 ? 3 : 2]);
        break;
      }
      if (gone) t.canon[0] = 0;
      t.kind = sys_ns_on() ? XT_LAYERS : XT_NONE;
      t.ro = !gone && ov_tree_ro(t.canon, cl);
      t.ino = ino;
      if (!ino) { t.up = vf_xattr_up; t.ctx = v; t.e = v->e; }
      r = sys_xattr_apply(set, &t, name, val, set ? (size_t)x[3] : 0, (int)x[4]);
      break;
    }
    case 52: case 55: case 54: case 88: {
      if (sys_ns_on()) { r = vf_ns_meta(v, nr, c); break; }
      char p[8192];
      if ((r = vf_meta_path(v, p))) break;
      if (nr == 52) { r = set_mode(p, -1, (mode_t)x[1]) ? -lerr(errno) : 0; break; }
      if (nr == 55) { r = set_owner(p, -1, (int32_t)x[1], (int32_t)x[2]) ? -lerr(errno) : 0; break; }
      if (nr == 54) { r = set_owner(p, -1, (int32_t)x[2], (int32_t)x[3]) ? -lerr(errno) : 0; break; }
      struct timespec tsv[2], *tp = NULL;
      if (x[2]) { memcpy(tsv, c->args->times, sizeof tsv); tp = tsv;
        for (int k = 0; k < 2; k++) { if (tsv[k].tv_nsec == (1l << 30) - 1) tsv[k].tv_nsec = UTIME_NOW; else if (tsv[k].tv_nsec == (1l << 30) - 2) tsv[k].tv_nsec = UTIME_OMIT; } }
      r = utimensat(AT_FDCWD, p, tp, NFA) ? -lerr(errno) : 0; break;
    }
    case 71: {  // sendfile(out, in, &off, count): in is the vfd
      struct vfile *in = vf_get((int)x[1]);
      if (!in || vfd_is((int)x[0])) { r = -9; break; }
      if (sp_is((int)x[0])) { r = -22; break; }  // to a SEQPACKET socket: bytes without messages (seqpacket.c)
      if (in->dir) { r = -22; break; }
      char buf[65536]; int64_t total = 0; size_t left = x[3];
      uint64_t pos = x[2] ? (uint64_t)c->args->in : in->pos;
      int err = 0;
      while (left) {
        ssize_t k = vf_pread(in, buf, left < sizeof buf ? left : sizeof buf, pos);
        if (k <= 0) break;
        ssize_t w = write((int)x[0], buf, (size_t)k);
        if (w < 0) { err = errno; break; }
        pos += (uint64_t)w; total += w; left -= (size_t)w;
        if (w < k) break;
      }
      if (!x[2]) in->pos = pos;
      else if (copy_to_guest(x[2], &pos, 8)) { r = -14; break; }
      if (total) net_count_call(71, x, total);
      r = total ? total : err ? -lerr(err) : 0; break;
    }
    default: return 1;
  }
  x[0] = (uint64_t)r;
  return 0;
}

// sys_dispatch, for a call whose fd arguments (bit k of mask: x[k]) vm/ has made host fds
static void dispatch_fds(ctx_t *c, uint8_t mask);
static int fd_identity_call(ctx_t *c) {
  const uint64_t *x = c->x;
  switch (x[8]) {
    case 7: case 10: case 13: case 16: case 52: case 55: case 80: return 1;
    case 53: case 54: case 79: case 264: case 291: return c->args->path[1] && !c->args->path[1][0];
    case 88: return !c->args->path[1];
    default: return 0;
  }
}
static int chown_ids(ctx_t *c, int backing) {
  uint64_t *x = c->x;
  if (x[8] != 54 && x[8] != 55) return 0;
  unsigned start = x[8] == 54 ? 2 : 1;
  for (int k = 0; k < 2; k++) {
    uint32_t id = (uint32_t)x[start + k];
    if (id == UINT32_MAX) continue;  // unchanged
    uint32_t mapped = backing ? guest_idmap_from_vfs(sys_active_idmap, id, k) : guest_user_id_import(id, k);
    if (mapped == UINT32_MAX) return backing ? -75 : -EINVAL;
    x[start + k] = mapped;
  }
  return 0;
}
static void dispatch_fds_checked(ctx_t *c, uint8_t mask) {
  int nr = (int)c->x[8], moves = perm_moves(nr);
  struct mount_entry *changing = NULL;
  int64_t denied = gm_change_begin(&changing, c);
  if (denied) { c->x[0] = (uint64_t)denied; return; }
  if ((nr == 7 || nr == 10 || nr == 13 || nr == 16 || nr == 52 || nr == 55 || nr == 80 ||
       ((nr == 53 || nr == 54 || nr == 79 || nr == 88 || nr == 291) && (!c->args->path[1] || !c->args->path[1][0]))) &&
      gm_fd((int)c->x[0], 1) && go_metadata(c)) { gm_change_end(changing); return; }
  denied = chown_ids(c, 0);
  if (!denied) denied = perm_gate(c);  // (the guest's permissions: perm.c)
  if (!denied) denied = chown_ids(c, 1);
  if (denied) { c->x[0] = (uint64_t)denied; gm_change_end(changing); return; }
  if (moves) sys_perm_changed();  // (before and after: nothing searchable cached meanwhile is kept)
  if (c->args->overlay) go_dispatch(c, mask, dispatch_fds);
  else {
    // The visible metadata already passed perm_gate. Only the data descriptor
    // uses the lower path. Preserve the merged place for descriptor operations.
    if (nr == 56 && c->args->overlay_data) strcpy(c->args->names[0], c->args->overlay_data);
    dispatch_fds(c, mask);
  }
  if (moves) sys_perm_changed();
  gm_change_end(changing);
}
void sys_dispatch_fds(ctx_t *c, uint8_t mask) {
  struct guest_idmap *old = sys_active_idmap;
  sys_active_idmap = fd_identity_call(c) ? gm_idmap_fd_get((int)c->x[0]) : gm_idmap_mount_get(c->args->mount_id);
  dispatch_fds_checked(c, mask);
  guest_idmap_put(sys_active_idmap);
  sys_active_idmap = old;
}
static void dispatch_fds(ctx_t *c, uint8_t mask) {
  if (!sys_ov_on() || !mask) { sys_dispatch(c); ov_settle(); return; }
  int how = vf_call(c, mask);
  if (how == 0) { ov_settle(); return; }
  if (how == 1) { sys_dispatch(c); ov_settle(); return; }
  if (how == 3) {  // a lock: taken on a file standing for the entry, the same for every open of it in this root
    struct vfile *v = vf_get((int)c->x[0]);
    int h = vf_lockfd(v, (int)c->x[0]);
    if (h < 0) { c->x[0] = (uint64_t)-5; return; }
    c->x[0] = (uint64_t)h;
    sys_dispatch(c);
    return;
  }
  // copy_file_range reads this input through a host fd at its current position
  struct vfile *v = vf_get((int)c->x[0]);
  pthread_mutex_lock(&v->mu);
  int h = vf_host(v);
  if (h < 0 || lseek(h, (off_t)v->pos, SEEK_SET) < 0) c->x[0] = (uint64_t)-5;
  else {
    c->x[0] = (uint64_t)h;
    sys_dispatch(c);
    off_t p = lseek(h, 0, SEEK_CUR);
    if (p >= 0) v->pos = (uint64_t)p;
  }
  pthread_mutex_unlock(&v->mu);
  ov_settle();
}

// ---- what vm/ opens by path: a program to run, a working directory
// the program at guest path (need_x: an executable one; an ELF interpreter need not be): fd (a host fd or a vfd) and the mode and owner the guest sees
// flags: 1 the file must be executable; 2 a symbolic link as the last component is ELOOP, in the same
// lookup that picks the file (execveat's AT_SYMLINK_NOFOLLOW)
int sys_exec_open(const char *guest, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid, int flags) {
  int need_x = flags & 1, follow = !(flags & 2);
  char host[4096];
  struct ovr o;
  int r = sys_ov_on() ? ov_at(-100, guest, follow, &o) : 1;  // (a relative path from the working directory)
  if (r < 0) return r;
  if (r == 0 && o.where == 0) return -2;
  if (r == 0 && o.where == 2) {
    struct lstat l;
    idx_stat(o.e, &l);
    if (!follow && S_ISLNK(l.mode)) return -40;
    if (!S_ISREG(l.mode) || (need_x && !(l.mode & 0111))) return -13;
    int h = vfd_open(&o, 0);
    if (h < 0) return h;
    *fd = h; *mode = l.mode; *uid = l.uid; *gid = l.gid;
    return 0;
  }
  char place[4096] = "";  // (in a directory mounted twice: the place the program was found at, as openat notes it)
  if (r == 0 && sys_ns_on()) {  // (a name store's: its host file, the mode and owner its inode's; what has none is no program)
    if (!follow && S_ISLNK(o.ust.st_mode)) return -40;
    if (!S_ISREG(o.ust.st_mode) || (need_x && !(o.ust.st_mode & 0111)) || ov_ns_host(o.canon, o.cl, host, NULL, NULL)) return -13;
    int h = open(host, O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (h < 0) return -lerr(errno);
    *fd = h; *mode = o.ust.st_mode; *uid = o.ust.st_uid; *gid = o.ust.st_gid;
    return 0;
  } else if (r == 0) snprintf(host, sizeof host, "%s%s", root, o.cl > 1 ? o.canon : "");
  else if (sys_ov_on() && o.host[0]) { strlcpy(host, o.host, sizeof host); strlcpy(place, o.canon, sizeof place); }  // (in a mount, walked already)
  else if ((r = sys_resolve(guest, host, follow))) return r;
  if (!place[0] && !sys_ov_on() && sys_mount_aliased(host) && !sys_resolved_place(host, place, sizeof place)) place[0] = 0;
  // Following a procfs magic link names the actual open file. Darwin's /dev/fd
  // entry has the mode of the descriptor, which can lack the executable bits of its file.
  struct stat st;
  if (follow && !strncmp(host, "/dev/fd/", 8) && host[8] && strspn(host + 8, "0123456789") == strlen(host + 8)) {
    int source = atoi(host + 8);
    if (gm_fd(source, 0) & GM_NOEXEC) return -13;
    if (fstat(source, &st)) return -2;
    uint32_t m = guest_mode(&st, NULL, source);
    if (!S_ISREG(st.st_mode) || (need_x && !(m & 0111))) return -13;
    int h = fcntl(source, F_DUPFD_CLOEXEC, 0);
    if (h < 0) return -lerr(errno);
    memfd_copy(source, h);
    sys_fd_place_copy(h, source);
    guest_owner(&st, NULL, source, uid, gid);
    *fd = h; *mode = m;
    return 0;
  }
  // (stat'ed first: a FIFO or a device is refused without being opened; O_NONBLOCK for one put there since)
  if (fstatat(AT_FDCWD, host, &st, AT_SYMLINK_NOFOLLOW_ANY)) return -2;
  if (!follow && S_ISLNK(st.st_mode)) return -40;
  if (!S_ISREG(st.st_mode) || (need_x && !(st.st_mode & 0111))) return -13;
  int h = open(host, O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC);
  if (h < 0) return -lerr(errno);
  if (fstat(h, &st) || !S_ISREG(st.st_mode) || (need_x && !(st.st_mode & 0111))) { close(h); return -13; }
  if (place[0]) sys_fd_place_note(h, host, place);  // (its /proc/<pid>/exe that place's, not the other's; cleared at its close)
  *fd = h; *mode = guest_mode(&st, NULL, h);
  guest_owner(&st, NULL, h, uid, gid);
  return 0;
}
// (a value: magic_etc, then the permitted and inheritable words of each half, little-endian; a v3's root uid
// after, which in the one user namespace a container has must be root's, 0, for the capabilities to count)
int sys_exec_fcaps(int fd, struct dkl_fcaps *f) {
  uint8_t b[24];
  int64_t n = -61;
  memset(f, 0, sizeof *f);
  struct vfile *v = vf_get(fd);
  if (v) {
    int u = sys_ns_on() ? vf_upfd(v) : -1;
    uint64_t ino = u >= 0 ? ov_ns_object(u) : 0;
    n = ino ? ns_getxattr(ov_ns(), ino, "security.capability", b, sizeof b) : v->e ? idx_getxattr(v->e, "security.capability", b, sizeof b) : -61;
  } else if (sys_ns_on()) {
    uint64_t ino = ov_ns_object(fd);
    if (ino) n = ns_getxattr(ov_ns(), ino, "security.capability", b, sizeof b);
  }
  if (n == -61) return 0;
  uint32_t w[6];
  for (int k = 0; k < 6; k++) w[k] = n >= 4 * k + 4 ? (uint32_t)b[4 * k] | (uint32_t)b[4 * k + 1] << 8 | (uint32_t)b[4 * k + 2] << 16 | (uint32_t)b[4 * k + 3] << 24 : 0;
  int rev = (int)(w[0] >> 24);
  if (!((n == 20 && rev == 2) || (n == 24 && rev == 3))) return -22;
  if (rev == 3 && w[5]) return 0;
  f->has = 1;
  f->eff = w[0] & 1;
  f->prm = ((uint64_t)w[1] | (uint64_t)w[3] << 32) & CAP_ALL;
  f->inh = ((uint64_t)w[2] | (uint64_t)w[4] << 32) & CAP_ALL;
  return 0;
}
// whether a guest path (a link followed) names what h has open: one of the image's (a vfd, which is its
// canonical path's), the same canonical path; a host file, the same device and inode on the Mac
int sys_same_file(int h, const char *guest) {
  char host[4096];
  struct ovr o;
  int ir = sys_ov_on() ? ov_at(-100, guest, 1, &o) : 1;
  if (ir < 0 || (ir == 0 && o.where == 0)) return 0;
  char vc[4096];
  if (vfd_is(h)) return ir == 0 && !vfd_canon(h, vc) && !strcmp(vc, o.cl > 1 ? o.canon : "/");
  if (ir == 0 && o.where == 2) return 0;  // (the image's entry, h a host file)
  if (ir == 0 && sys_ns_on()) { if (ov_ns_host(o.canon, o.cl, host, NULL, NULL)) return 0; }
  else if (ir == 0) snprintf(host, sizeof host, "%s%s", root, o.cl > 1 ? o.canon : "");
  else if (sys_ov_on() && o.host[0]) strlcpy(host, o.host, sizeof host);  // (in a mount, walked already)
  else if (sys_resolve(guest, host, 1)) return 0;
  struct stat a, b;
  return !fstat(h, &a) && !stat(host, &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

// the file descriptor h has open, for exec (execveat's AT_EMPTY_PATH): checked as sys_exec_open checks
// a path's (and ETXTBSY for one open for writing), and a descriptor of its own (the file itself, not
// whatever has its name now)
int sys_exec_open_fd(int h, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid, uint32_t visible_mode) {
  int fl = sys_fd_getfl(h);
  if (fl < 0) return -9;
  int seals = memfd_seals(h);
  int sealed = seals >= 0 && (seals & (MS_WRITE | MS_SHRINK | MS_GROW)) == (MS_WRITE | MS_SHRINK | MS_GROW);
  if ((fl & O_ACCMODE) != O_RDONLY && !sealed) return -26;  // a sealed memfd cannot be written through this descriptor
  if (vfd_is(h)) {  // the image's file
    struct lstat l;
    vfd_lstat(h, &l);
    if (!S_ISREG(l.mode) || !((visible_mode ? visible_mode : l.mode) & 0111)) return -13;
    *fd = sys_fd_dup(h); *mode = l.mode; *uid = l.uid; *gid = l.gid;
    return 0;
  }
  struct stat st;
  if (fstat(h, &st)) return -9;
  int d = fcntl(h, F_DUPFD_CLOEXEC, 0);
  if (d < 0) return -lerr(errno);
  uint32_t m = guest_mode(&st, NULL, d);
  if (!S_ISREG(st.st_mode) || !((visible_mode ? visible_mode : m) & 0111)) { close(d); return -13; }
  memfd_copy(h, d);
  *fd = d; *mode = m;
  guest_owner(&st, NULL, d, uid, gid);
  return 0;
}

// whether host fd h is what the guest sees at guest path g (canonical): root's file there, or a mount's
// at g (no special path)
static int exec_seen_at(int h, const char *g) {
  char hp[4096], want[4096];
  if (!sys_path_plain(g) || fcntl(h, F_GETPATH, hp) < 0) return 0;
  if (sys_mount_path(g, want)) snprintf(want, sizeof want, "%s%s", root, strcmp(g, "/") ? g : "");
  return !strcmp(want, hp);
}

// execveat of name below a directory's descriptor dirh, looked up from the directory itself (each
// component openat'ed from the one before, no link followed), as Linux looks it up: a directory put in
// its place, even for a moment, is never where the program is found. Below a host directory the guest
// sees at the place it was opened through (sys_fd_guest), each component, before it is looked at, no
// mount's place and no special path below that place, no whiteout: the file opened is the one run,
// wherever the directory is moved meanwhile. 1 where it cannot be so (one of the image's directories,
// whose identity is its path; a link, ".", "..", a mount or a name the walk does not find): the caller
// looks the name up by path. Else as sys_exec_open (nofollow: a link last is ELOOP)
int sys_exec_open_below(int dirh, const char *name, int nofollow, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid) {
  char g[4096];
  size_t nl = strlen(name);
  if (vfd_is(dirh) || !nl || name[nl - 1] == '/' || sys_fd_guest(dirh, g, sizeof g) < 0 || !exec_seen_at(dirh, g)) return 1;
  int cur = dirh;  // (the directory held itself at first: no descriptor more than the walk needs)
#define DROP(x) do { if (cur != dirh) close(cur); return (x); } while (0)
  for (const char *p = name;;) {
    char comp[256];
    size_t n = strcspn(p, "/");
    if (n >= sizeof comp) DROP(-36);
    memcpy(comp, p, n); comp[n] = 0;
    p += n;
    while (*p == '/') p++;
    int last = !*p;
    if (!n || !strcmp(comp, ".") || !strcmp(comp, "..")) DROP(1);
    size_t gl = strlen(g);
    if (snprintf(g + gl, sizeof g - gl, "%s%s", gl > 1 ? "/" : "", comp) >= (int)(sizeof g - gl)) DROP(-36);
    if (sys_mount_top(g) || !sys_path_plain(g)) DROP(1);  // (a mount's, a volume's too, a special path: what the guest sees there, by path)
    struct stat st;
    if (fstatat(cur, comp, &st, AT_SYMLINK_NOFOLLOW)) DROP(1);  // (not here: by path, which sees the image's too)
    if (S_ISLNK(st.st_mode)) DROP(last && nofollow ? -40 : 1);
    char mp[4096];
    if (sys_ov_on() && S_ISREG(st.st_mode) && !st.st_size && (st.st_flags & UF_OPAQUE) && sys_mount_path(g, mp)) DROP(-2);  // a whiteout of root's: nothing there
    if (!last) {
      if (!S_ISDIR(st.st_mode)) DROP(-20);
      int nd = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (cur != dirh) close(cur);
      if (nd < 0) return 1;
      cur = nd;
      continue;
    }
    if (!S_ISREG(st.st_mode)) DROP(-13);
    int h = openat(cur, comp, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    int e = errno;
    if (cur != dirh) close(cur);
    if (h < 0) return e == ENOENT ? -2 : e == ELOOP ? 1 : -lerr(e);
    // checked as sys_exec_open_fd checks one, this descriptor the loader's (none duplicated)
    struct stat hs;
    if (fstat(h, &hs)) { e = errno; close(h); return -lerr(e); }
    uint32_t hm = guest_mode(&hs, NULL, h);
    if (!S_ISREG(hs.st_mode) || !(hm & 0111)) { close(h); return -13; }
    *fd = h; *mode = hm;
    guest_owner(&hs, NULL, h, uid, gid);
    return 0;
  }
#undef DROP
}

// a working directory's host path for guest path g (with the layers, root and the guest's path: it
// need not be in root); gout: its guest path, canonical (the place named: a directory mounted twice has
// one host path, two places)
int sys_chdir_path(const char *g, char *out, char *gout) {
  struct ovr o;
  int r = sys_ov_on() ? ov_at(-100, g, 1, &o) : 1;  // (a relative path from the working directory)
  if (r < 0) return r;
  if (r == 1) {
    if (sys_ov_on() && o.host[0]) {  // (in a mount, walked already)
      strlcpy(out, o.host, 4096);
      strlcpy(gout, o.canon, 4096);
      size_t n = strlen(gout);
      while (n > 1 && gout[n - 1] == '/') gout[--n] = 0;
    } else {
      if ((r = sys_resolve(g, out, 1))) return r;
      if (!sys_mount_aliased(out) || !sys_resolved_place(out, gout, 4096)) host_to_guest(out, gout, 4096);  // (mounted twice: the place reached)
    }
    struct stat st;
    if (fstatat(AT_FDCWD, out, &st, AT_SYMLINK_NOFOLLOW_ANY)) return -2;
    return S_ISDIR(st.st_mode) ? 0 : -20;
  }
  if (o.where == 0) return -2;
  if (!S_ISDIR(o.where == 1 ? o.ust.st_mode : idx_mode(o.e))) return -20;
  snprintf(out, 4096, "%s%s", root, o.cl > 1 ? o.canon : "");
  strlcpy(gout, o.canon, 4096);
  return 0;
}

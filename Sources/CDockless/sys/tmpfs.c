// BuildKit temporary mounts live in a fresh host directory per RUN. Account
// logical lengths of named files, independently of the host APFS block size.
#include "sys.h"
#include "layerio.h"
#include <fts.h>

struct temporary_mount {
  char host[PATH_MAX], guest[PATH_MAX];
  uint64_t limit;
  uint64_t used;  // bytes in it as last counted, plus each growth since (growth held): at least what it holds
  int counted;
};
// Appended slots retain accounting for a detached mount's descriptors through engine exit.
// Keep their indices separate from the launch-time mounts used by host file event routing.
#define GUEST_TMPFS 4096
static struct temporary_mount mounts[64 + GUEST_TMPFS];
static int guest_count;
static pthread_mutex_t append = PTHREAD_MUTEX_INITIALIZER;
int tmpfs_guest_add(const char *host, const char *guest, uint64_t limit) {
  if (strlen(host) >= PATH_MAX || strlen(guest) >= PATH_MAX) return -36;
  pthread_mutex_lock(&append);
  int n = __atomic_load_n(&guest_count, __ATOMIC_RELAXED);
  if (n < GUEST_TMPFS) {
    struct temporary_mount *m = &mounts[64 + n];
    strcpy(m->host, host); strcpy(m->guest, guest); m->limit = limit;
    __atomic_store_n(&guest_count, n + 1, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&append);
  return n < GUEST_TMPFS ? 0 : -28;
}
static int count;
static pthread_mutex_t growth = PTHREAD_MUTEX_INITIALIZER;

// Installed during process setup, before the first guest thread.
int sys_tmpfs_add(const char *host, const char *guest, const char *size) {
  if (count == 64 || !*size || strspn(size, "0123456789") != strlen(size)) return -1;
  unsigned long long limit = strtoull(size, NULL, 10);
  if (limit > INT64_MAX) return -1;
  struct temporary_mount *m = &mounts[count];
  if (strlcpy(m->host, host, sizeof m->host) >= sizeof m->host ||
      strlcpy(m->guest, guest, sizeof m->guest) >= sizeof m->guest) return -1;
  m->limit = limit;
  count++;
  return 0;
}

void sys_mounts_print(FILE *f, int info) {
  const char *rootpath = sys_rooted() ? dkl_groot : "/";
  if (!gm_id(rootpath)) {
    if (info) { fputs("1 0 0:1 / / rw", f); gm_print_base_tags(f, rootpath); fputs(" - overlay overlay rw\n", f); }
    else fputs("overlay / overlay rw 0 0\n", f);
  }
  if (!sys_rooted() && !gm_id("/proc")) {
    if (info) {
      fputs("66 1 0:66 / /proc rw,nosuid,nodev,noexec,relatime", f);
      gm_print_base_tags(f, "/proc"); fputs(" - proc proc rw\n", f);
    } else fputs("proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n", f);
  }
  for (int i = 0; i < count; i++) {
    const struct temporary_mount *m = &mounts[i];
    char target[PATH_MAX];
    strcpy(target, m->guest);
    if (sys_root_view(target) || gm_id(m->guest)) continue;
    if (info) fprintf(f, "%d 1 0:%d / ", i + 2, i + 2);
    else fputs("tmpfs ", f);
    for (const unsigned char *p = (const unsigned char *)target; *p; p++) {
      if (strchr(" \t\n\\", *p)) fprintf(f, "\\%03o", *p);
      else fputc(*p, f);
    }
    if (info) { fputs(" rw", f); gm_print_base_tags(f, m->guest); fputs(" - tmpfs tmpfs rw", f); }
    else fputs(" tmpfs rw", f);
    if (m->limit) fprintf(f, ",size=%lluk", (unsigned long long)((m->limit + 1023) / 1024));
    fputs(info ? "\n" : " 0 0\n", f);
  }
  // (its number and device after the root's and the 64 possible tmpfs mounts', /proc's device: sys/procfs.c proc_dev)
  if (cgroup_on() && !sys_rooted() && !gm_id("/sys/fs/cgroup")) {
    const char *rw = cgroup_writable() ? "rw" : "ro";
    if (info) {
      fprintf(f, "67 1 0:67 / /sys/fs/cgroup %s,nosuid,nodev,noexec,relatime", rw);
      gm_print_base_tags(f, "/sys/fs/cgroup"); fputs(" - cgroup2 cgroup rw\n", f);
    } else fprintf(f, "cgroup /sys/fs/cgroup cgroup2 %s,nosuid,nodev,noexec,relatime 0 0\n", rw);
  }
  gm_print(f, info);
}

static const struct temporary_mount *lookup(const char *path, int fd) {
  int guests = __atomic_load_n(&guest_count, __ATOMIC_ACQUIRE);
  if (!count && !guests) return NULL;
  char buf[PATH_MAX];
  if (!path) {
    int t = memfd_tmpfile_mount(fd);  // (an O_TMPFILE file: elsewhere until it is named)
    if (t >= 0) return &mounts[t];
    if (fcntl(fd, F_GETPATH, buf) < 0) return NULL;
    path = buf;
  }
  for (int k = 0; k < count + guests; k++) {
    int i = k < count ? k : 64 + k - count;
    size_t n = strlen(mounts[i].host);
    if (!strncmp(path, mounts[i].host, n) && (!path[n] || path[n] == '/')) return &mounts[i];
  }
  return NULL;
}

int tmpfs_holds(const char *path, int fd) { return lookup(path, fd) != NULL; }
int tmpfs_index(const char *path, int fd) { const struct temporary_mount *m = lookup(path, fd); return m ? (int)(m - mounts) : -1; }
// the guest path of host path host, in tmpfs mount i (that mount's place, whatever other mount shows the directory)
void tmpfs_to_guest(int i, const char *host, char *out, size_t n) { snprintf(out, n, "%s%s", mounts[i].guest, host + strlen(mounts[i].host)); }
const char *tmpfs_host(int i) { return i >= 0 && i < count ? mounts[i].host : NULL; }

// The host trees whose changes inotify hears from this engine's own calls (vm/syscall.c): the tmpfs mounts
// (slot i), then the bind mounts (slot count + j, sys/path.c's), each slot's events in ring OV_TMP_T + slot.
// A bind mount's Mac-side changes come from FSEvents (vm/inotify.c), which leaves out this process's own.
// Each tree's path as given and as the host resolves it (F_GETPATH's), both set before the first guest thread.
static char canon[64][PATH_MAX];
static pthread_once_t canon_once = PTHREAD_ONCE_INIT;
static int slots(void) { int n = count + sys_mount_count(); return n > 64 ? 64 : n; }
const char *hostev_host(int k) { return k < 0 || k >= slots() ? NULL : k < count ? mounts[k].host : sys_mount_host(k - count, NULL); }
int hostev_bind(int k) { return k >= count && k < slots(); }
static void canon_fill(void) {
  for (int k = 0; k < slots(); k++) if (!realpath(hostev_host(k), canon[k])) canon[k][0] = 0;
}
static size_t prefix(const char *path, const char *dir) {
  size_t n = strlen(dir);
  return n && !strncmp(path, dir, n) && (!path[n] || path[n] == '/') ? n : 0;
}
int hostev_slot(const char *path, int fd) {
  int n = slots();
  if (!n) return -1;
  pthread_once(&canon_once, canon_fill);
  char buf[PATH_MAX];
  if (!path) {
    if (fcntl(fd, F_GETPATH, buf) < 0) return -1;
    path = buf;
  }
  int best = -1;
  size_t bl = 0;
  for (int k = 0; k < n; k++) {  // (the innermost)
    size_t l = prefix(path, hostev_host(k)), c = prefix(path, canon[k]);
    if (c > l) l = c;
    if (l > bl) { bl = l; best = k; }
  }
  return best;
}
// The device nodes and sockets mknod made in tmpfs mounts: on the Mac an empty file each (its user makes no
// device), known here by identity for as long as the engine and its tmpfs mounts are there. An open
// hash by inode number, which APFS gives no other file, so one removed needs no taking out.
static struct node { uint64_t dev, ino, rdev; uint32_t type; } *nodes;
static uint32_t nnodes, capnodes;
static os_unfair_lock nodes_lock = OS_UNFAIR_LOCK_INIT;
static uint32_t node_at(const struct node *t, uint32_t cap, uint64_t dev, uint64_t ino) {
  uint32_t k = (uint32_t)((ino * 0x9E3779B97F4A7C15ull) >> 32) & (cap - 1);
  while (t[k].type && !(t[k].ino == ino && t[k].dev == dev)) k = (k + 1) & (cap - 1);
  return k;
}
static int node_add(const struct stat *st, uint32_t type, uint64_t rdev) {
  if (!S_ISREG(st->st_mode)) return -22;
  int r = 0;
  os_unfair_lock_lock(&nodes_lock);
  if ((nnodes + 1) * 2 > capnodes) {
    uint32_t cap = capnodes ? capnodes * 2 : 64;
    struct node *t = calloc(cap, sizeof *t);
    if (!t) r = -12;
    else {
      for (uint32_t k = 0; k < capnodes; k++) if (nodes[k].type) t[node_at(t, cap, nodes[k].dev, nodes[k].ino)] = nodes[k];
      free(nodes);
      nodes = t; capnodes = cap;
    }
  }
  if (!r) {
    struct node *n = &nodes[node_at(nodes, capnodes, (uint64_t)st->st_dev, st->st_ino)];
    int fresh = !n->type;
    *n = (struct node){(uint64_t)st->st_dev, st->st_ino, rdev, type};
    if (fresh) __atomic_store_n(&nnodes, nnodes + 1, __ATOMIC_RELEASE);
  }
  os_unfair_lock_unlock(&nodes_lock);
  return r;
}
int tmp_node_add(const char *path, uint32_t type, uint64_t rdev) {
  struct stat st;
  if (fstatat(AT_FDCWD, path, &st, NFA)) return -lerr(errno);
  return node_add(&st, type, rdev);
}
int tmp_node_add_fd(int fd, uint32_t type, uint64_t rdev) {
  struct stat st;
  if (fstat(fd, &st)) return -lerr(errno);
  return node_add(&st, type, rdev);
}
int tmp_node_any(void) { return __atomic_load_n(&nnodes, __ATOMIC_ACQUIRE) != 0; }
int tmp_node(uint64_t dev, uint64_t ino, uint64_t *rdev) {
  if (!tmp_node_any()) return 0;
  os_unfair_lock_lock(&nodes_lock);
  struct node n = nodes[node_at(nodes, capnodes, dev, ino)];
  os_unfair_lock_unlock(&nodes_lock);
  if (rdev) *rdev = n.rdev;
  return (int)n.type;
}
static size_t slot_len(int k, const char *path) {
  size_t l = prefix(path, hostev_host(k)), c = prefix(path, canon[k]);
  return l > c ? l : c;
}
int hostev_watched(void) {
  for (int k = 0, n = slots(); k < n; k++) if (ov_ev_watched(OV_TMP_T + k)) return 1;
  return 0;
}
// what happened to a tree's file (path, else descriptor fd's; obj: its stat when it is gone already), for inotify:
// an event in the tree's ring, with the directory it is named in and its name there (the tree's root: none)
void hostev_event(uint32_t mask, const char *path, int fd, const struct stat *obj, uint32_t cookie, int last) {
  char buf[PATH_MAX];
  if (!path) {
    if (fcntl(fd, F_GETPATH, buf) < 0) return;
    path = buf;
  }
  int k = hostev_slot(path, -1);
  if (k < 0) return;
  int t = OV_TMP_T + k;
  if (!ov_ev_watched(t)) return;
  struct stat st, ds;
  if (!obj && lstat(path, &st)) return;
  if (!obj) obj = &st;
  uint64_t tag = (uint64_t)t << NS_TSHIFT, low = (1ull << NS_TSHIFT) - 1, dir = 0;
  const char *name = strrchr(path, '/');
  if (name && strlen(path) > slot_len(k, path)) {
    char d[PATH_MAX];
    snprintf(d, sizeof d, "%.*s", (int)(name - path), path);
    if (!stat(d, &ds)) dir = tag | ((uint64_t)ds.st_ino & low);
    name++;
  } else name = NULL;
  ov_ev_put(mask, dir, dir ? name : NULL, dir ? strlen(name) : 0, tag | ((uint64_t)obj->st_ino & low), obj->st_mode, last, cookie);
}

// This local xattr is written by the engine (and is outside the guest's xattr namespace).
// A metacopy stub has logical size but no data pages. Charge that size only once data is copied.
#define META_SPARSE "dev.tnayuki.dockless.metacopy-sparse"
static int sparse_fd(int fd, const struct stat *st) {
  return st->st_size && !st->st_blocks && fgetxattr(fd, META_SPARSE, NULL, 0, 0, 0) >= 0;
}
static uint64_t available(const struct temporary_mount *m) {
  char *paths[] = {(char *)m->host, NULL};
  FTS *tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV, NULL);
  if (!tree) return 0;
  uint64_t left = m->limit, unnamed = memfd_tmpfile_used((int)(m - mounts));
  left = unnamed >= left ? 0 : left - unnamed;
  ino_t *links = NULL;
  size_t n = 0;
  while (left) {
    errno = 0;
    FTSENT *e = fts_read(tree);
    if (!e) { if (errno) left = 0; break; }
    if (e->fts_info == FTS_DNR || e->fts_info == FTS_ERR || e->fts_info == FTS_NS) { left = 0; break; }
    if (e->fts_info != FTS_F) continue;
    const struct stat *st = e->fts_statp;
    if (st->st_size && !st->st_blocks && getxattr(e->fts_path, META_SPARSE, NULL, 0, 0, XATTR_NOFOLLOW_ANY) >= 0) continue;
    if (st->st_nlink > 1) {
      size_t j = 0;
      while (j < n && links[j] != st->st_ino) j++;
      if (j < n) continue;
      ino_t *next = realloc(links, (n + 1) * sizeof *links);
      if (!next) { left = 0; break; }
      links = next;
      links[n++] = st->st_ino;
    }
    left = (uint64_t)st->st_size >= left ? 0 : left - st->st_size;
  }
  free(links);
  fts_close(tree);
  return left;
}

// whether grow more bytes fit (growth held), noted if so. Counted again only when the last count plus what grew
// since would not leave room: a growing write then costs no walk of the mount until it is nearly full
static int fits(struct temporary_mount *m, uint64_t grow) {
  if (m->counted && m->used <= m->limit && grow <= m->limit - m->used) { m->used += grow; return 1; }
  uint64_t left = available(m);
  m->used = m->limit - left;
  m->counted = 1;
  if (grow > left) return 0;
  m->used += grow;
  return 1;
}

// Reserve the full length atomically with removing the quota exemption, before any data is
// promoted into the sparse upper inode. Both the stub and the data stay in that same inode.
int tmpfs_metacopy_resize(int fd, off_t size, int promote) {
  if (size < 0) return -22;
  struct temporary_mount *m = (struct temporary_mount *)lookup(NULL, fd);
  int limited = m && m->limit;
  if (limited) pthread_mutex_lock(&growth);
  struct stat st;
  int r = fstat(fd, &st) ? -lerr(errno) : !S_ISREG(st.st_mode) ? -22 : 0;
  if (!r && limited && promote) {
    uint64_t old = sparse_fd(fd, &st) ? 0 : (uint64_t)st.st_size;
    m->counted = 0;
    if ((uint64_t)size > old && !fits(m, (uint64_t)size - old)) r = -28;
  }
  if (!r && limited && !promote && fsetxattr(fd, META_SPARSE, "", 0, 0, 0)) r = -lerr(errno);
  if (!r) {
    if (ftruncate(fd, 0) || ftruncate(fd, size)) r = -lerr(errno);
    if (!r && limited && promote && fremovexattr(fd, META_SPARSE, 0) && errno != ENOATTR) r = -lerr(errno);
    if (r) {
      ftruncate(fd, 0);
      ftruncate(fd, st.st_size);
      struct timespec times[2] = {st.st_atimespec, st.st_mtimespec};
      futimens(fd, times);
    }
  }
  if (limited) {
    // A failed resize may have changed the physical length. The caller retains its Linux
    // metacopy xattr for a retry, and the next accounting check sees the actual length.
    m->counted = 0;
    pthread_mutex_unlock(&growth);
  }
  return r;
}

// A client that acts directly on the backing file, outside its overlay mount, must never
// get free tmpfs data pages by overwriting a sparse metadata stub.
static int charge_sparse(struct temporary_mount *m, int fd, uint64_t size) {
  m->counted = 0;
  if (!fits(m, size)) { errno = ENOSPC; return -1; }
  if (fremovexattr(fd, META_SPARSE, 0) && errno != ENOATTR) { m->counted = 0; return -1; }
  return 0;
}

void tmpfs_grown(int fd) {
  struct temporary_mount *m = (struct temporary_mount *)lookup(NULL, fd);
  if (!m || !m->limit) return;
  pthread_mutex_lock(&growth);
  m->counted = 0;
  pthread_mutex_unlock(&growth);
}

void tmpfs_statfs(const char *path, int fd, uint64_t *out) {
  const struct temporary_mount *m = lookup(path, fd);
  if (!m) return;
  out[0] = 0x01021994;  // TMPFS_MAGIC
  if (!m->limit) return;
  out[1] = out[9] = 4096;
  out[2] = (m->limit + 4095) / 4096;
  out[3] = out[4] = available(m) / 4096;
}

int tmpfs_truncate(int fd, off_t len, int allocate) {
  const struct temporary_mount *m = lookup(NULL, fd);
  int limited = m && m->limit;
  if (limited) pthread_mutex_lock(&growth);
  struct stat st;
  int r = 0;
  if ((limited || allocate) && fstat(fd, &st)) r = -1;
  else if (allocate && len <= st.st_size) r = 0;
  else {
    if (limited && sparse_fd(fd, &st)) r = len < 0 ? (errno = EINVAL, -1) : charge_sparse((struct temporary_mount *)m, fd, (uint64_t)len);
    else if (limited && len > st.st_size && !fits((struct temporary_mount *)m, (uint64_t)(len - st.st_size))) { errno = ENOSPC; r = -1; }
    if (!r) {
      if (allocate) {
        fstore_t fs = {F_ALLOCATEALL, F_PEOFPOSMODE, 0, len - st.st_size, 0};
        fcntl(fd, F_PREALLOCATE, &fs);
      }
      r = ftruncate(fd, len);
    }
  }
  if (limited) {
    if (r) ((struct temporary_mount *)m)->counted = 0;
    pthread_mutex_unlock(&growth);
  }
  return r;
}

// A splice may make a short transfer. Limit the read from the pipe to the
// bytes we can overwrite plus the free space, accounting for a sparse gap.
ssize_t tmpfs_splice_room(int fd, off_t offset, size_t len) {
  const struct temporary_mount *m = lookup(NULL, fd);
  if (!m || !m->limit) return (ssize_t)len;
  pthread_mutex_lock(&growth);
  struct stat st;
  ssize_t room = -1;
  if (offset < 0) offset = lseek(fd, 0, SEEK_CUR);
  if (offset >= 0 && !fstat(fd, &st)) {
    uint64_t avail = available(m), end = avail + (uint64_t)st.st_size;
    if (sparse_fd(fd, &st)) {
      end = avail;
      if (avail < (uint64_t)st.st_size) end = 0;
    }
    if ((uint64_t)offset >= end) errno = ENOSPC;
    else {
      uint64_t left = end - (uint64_t)offset;
      room = (ssize_t)(left < len ? left : len);
    }
  }
  pthread_mutex_unlock(&growth);
  return room;
}

ssize_t tmpfs_write(int fd, const void *buf, size_t len, const struct iovec *iov, int n, off_t offset, int positioned) {
  // a positioned write to an O_APPEND file appends, as Linux's (the Mac's writes at the offset)
  // without moving the descriptor's offset, as Linux's pwrite never does
  off_t keep = -1;
  if (positioned && (fcntl(fd, F_GETFL) & O_APPEND)) { positioned = 0; keep = lseek(fd, 0, SEEK_CUR); }
  const struct temporary_mount *m = lookup(NULL, fd);
  struct stat st;
  int limited = m && m->limit && !fstat(fd, &st) && S_ISREG(st.st_mode);
  if (limited) {
    pthread_mutex_lock(&growth);
    if (fstat(fd, &st)) { pthread_mutex_unlock(&growth); return -1; }
    off_t at = positioned ? offset : (fcntl(fd, F_GETFL) & O_APPEND) ? st.st_size : lseek(fd, 0, SEEK_CUR);
    if (iov) {
      len = 0;
      for (int i = 0; i < n; i++) {
        if (iov[i].iov_len > SIZE_MAX - len) { len = SIZE_MAX; break; }
        len += iov[i].iov_len;
      }
    }
    uint64_t end = (uint64_t)at + len;
    if (len && at >= 0) {
      int full = len > INT64_MAX || end > INT64_MAX;
      int err = 0;
      if (!full && sparse_fd(fd, &st)) err = charge_sparse((struct temporary_mount *)m, fd, end > (uint64_t)st.st_size ? end : (uint64_t)st.st_size);
      else if (!full && end > (uint64_t)st.st_size) full = !fits((struct temporary_mount *)m, end - st.st_size);
      if (full || err) {
        pthread_mutex_unlock(&growth);
        if (full) errno = ENOSPC;
        return -1;
      }
    }
  }
  ssize_t r;
  if (iov) r = positioned ? pwritev(fd, iov, n, offset) : writev(fd, iov, n);
  else r = positioned ? pwrite(fd, buf, len, offset) : write(fd, buf, len);
  if (limited) pthread_mutex_unlock(&growth);
  if (keep >= 0) { int e = errno; lseek(fd, keep, SEEK_SET); errno = e; }
  return r;
}

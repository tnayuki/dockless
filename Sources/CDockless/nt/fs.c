// C: of a Windows process. A container's is its layers (sys/overlay.c): the image's chain, read where its
// layers keep the files, with the container's name store over it, which a file is copied up to when written.
// A host directory (dockless __winx64 C_DIR) is the other. Paths here are nt_relative's ("Windows/System32/x.dll",
// "" for C:\). NTFS names are any case and the layers' are as the image has them, so a name not found as given
// is looked for in its directory's listing. A path in a bind mount (-v HOST:C:\DIR, the container's) is the
// host's file there (ov_resolve's 1, with its host path), a read-only mount's not written.
#include "nt.h"
#include "../sys/sys.h"

static int layers(void) { return sys_ov_on(); }

static void from_lstat(const struct lstat *l, struct stat *st) {
  memset(st, 0, sizeof *st);
  st->st_mode = (mode_t)l->mode;
  st->st_nlink = (nlink_t)l->nlink;
  st->st_ino = l->ino;
  st->st_size = l->size;
  st->st_atimespec = (struct timespec){l->atime, l->atime_ns};
  st->st_mtimespec = (struct timespec){l->mtime, l->mtime_ns};
  st->st_ctimespec = (struct timespec){l->ctime, l->ctime_ns};
  st->st_birthtimespec = st->st_mtimespec;
}

// an entry the layers have: its attributes (a file of the container's, its host object's size and times)
static void entry_stat(struct ovr *o, struct stat *st) {
  struct lstat l;
  if (o->where == 2) idx_stat(o->e, &l);
  else ov_upper_lstat(o, &l);
  from_lstat(&l, st);
  char hp[4096];
  struct stat hs;
  if (o->where == 1 && S_ISREG(st->st_mode) && !ov_host_path(AT_FDCWD, o->canon, 1, 0, hp) && !stat(hp, &hs)) {
    st->st_size = hs.st_size;
    st->st_mtimespec = hs.st_mtimespec;
    st->st_atimespec = hs.st_atimespec;
    st->st_mode = (st->st_mode & ~0777) | (hs.st_mode & 0777);
  }
}

// a directory's names, remembered while the layers stay as they were (ov_gen)
static struct { char dir[NT_PATH]; uint32_t gen; unsigned used; struct ov_dent *l; int n; } dirs[16];
static unsigned dir_clock;
static int dir_match(const char *dir, const char *name, char *out) {
  uint32_t g = ov_gen();
  int at = -1, old = 0;
  for (int i = 0; i < 16; i++) {
    if (dirs[i].l && dirs[i].gen == g && !strcmp(dirs[i].dir, dir)) { at = i; break; }
    if (dirs[i].used < dirs[old].used) old = i;
  }
  if (at < 0) {
    if (strlen(dir) >= sizeof dirs[0].dir) return -1;
    at = old;
    free(dirs[at].l);
    dirs[at].l = NULL;
    if (ov_list(dir, strlen(dir), &dirs[at].l, &dirs[at].n)) { dirs[at].l = NULL; return -1; }
    strlcpy(dirs[at].dir, dir, sizeof dirs[at].dir);
    dirs[at].gen = g;
  }
  dirs[at].used = ++dir_clock;
  for (int i = 0; i < dirs[at].n; i++)
    if (!strcasecmp(dirs[at].l[i].name, name)) { strlcpy(out, dirs[at].l[i].name, 256); return 0; }
  return -1;
}

static int found(int r, struct ovr *o) { return r == 0 && o->where; }
// a path in a bind mount, its host path in o->host
static int in_mount(int r, struct ovr *o) { return r == 1 && o->host[0]; }
static int mount_ro(struct ovr *o) {
  int ro = 0;
  return sys_guest_mount(o->canon, &ro) >= 0 && ro;
}
// an entry there: 0 with its attributes, or found() and in_mount() neither
static int found_or_mounted(int r, struct ovr *o, struct stat *st) {
  if (in_mount(r, o)) return !stat(o->host, st);
  if (!found(r, o)) return 0;
  if (st) entry_stat(o, st);
  return 1;
}
static uint32_t mode_of(struct ovr *o) { return o->where == 1 ? o->ust.st_mode : idx_mode(o->e); }

// (find) a path in a bind mount: 0 there, -ENOENT or -ENOTDIR not; canon its guest path without the slash
static int mounted(struct ovr *o, char *canon, size_t cn) {
  strlcpy(canon, o->canon + 1, cn);
  struct stat st;
  if (!stat(o->host, &st)) return 0;
  if (errno != ENOENT) return -errno;
  char parent[4096];
  strlcpy(parent, o->host, sizeof parent);
  char *s = strrchr(parent, '/');
  if (s) *s = 0;
  return !stat(parent, &st) && S_ISDIR(st.st_mode) ? -ENOENT : -ENOTDIR;
}

// rel to the layers' entry (o) and its path there as rel is (canon, without the leading slash): 0 there;
// -ENOENT not, canon what it would be (its directory's as found, its name as asked); -ENOTDIR its directory not
static int find(const char *rel, struct ovr *o, char *canon, size_t cn) {
  char g[4096];
  snprintf(g, sizeof g, "/%s", rel);
  int r0 = ov_resolve(g, 1, o);
  if (found(r0, o)) { strlcpy(canon, o->canon + 1, cn); return 0; }
  if (in_mount(r0, o)) return mounted(o, canon, cn);
  char cur[4096] = "";
  for (const char *s = rel; *s;) {
    const char *e = strchr(s, '/');
    size_t k = e ? (size_t)(e - s) : strlen(s);
    char name[256], real[256];
    if (k >= sizeof name) return -ENAMETOOLONG;
    memcpy(name, s, k);
    name[k] = 0;
    snprintf(g, sizeof g, "%s/%s", cur, name);
    int r = ov_resolve(g, 1, o), ok = found(r, o);
    if (!ok && !in_mount(r, o) && !dir_match(*cur ? cur : "/", name, real)) {
      snprintf(g, sizeof g, "%s/%s", cur, real);
      ok = found(r = ov_resolve(g, 1, o), o);
    }
    if (in_mount(r, o)) {  // (the mount's place, as the layers have it, then the rest in the host's directory)
      snprintf(g, sizeof g, "%s%s%s", o->canon, e ? "/" : "", e ? e + 1 : "");
      if (!in_mount(ov_resolve(g, 1, o), o)) return -ENOENT;
      return mounted(o, canon, cn);
    }
    if (!ok) {
      if (*cur) snprintf(canon, cn, "%s/%s", cur + 1, name);
      else strlcpy(canon, name, cn);
      return e ? -ENOTDIR : -ENOENT;
    }
    strlcpy(cur, o->canon, sizeof cur);
    if (e && !S_ISDIR(mode_of(o))) return -ENOTDIR;
    s = e ? e + 1 : s + k;
  }
  if (!*cur) {  // (C:\ itself)
    if (!found(ov_resolve("/", 1, o), o)) return -ENOENT;
    *canon = 0;
    return 0;
  }
  strlcpy(canon, cur + 1, cn);
  return 0;
}

// the engine's own program (nt/http.c's), in System32 as far as it is asked for by its name: its host path
static const char *own(const char *rel) { return strcasecmp(rel, "Windows/System32/dockless-tls.exe") ? NULL : nt_tls_path(); }

int nt_fs_find(char *rel, size_t n, struct stat *st) {
  if (own(rel)) return stat(own(rel), st) ? -errno : 0;
  if (!layers()) {
    if (!fstatat(self->nt->root, *rel ? rel : ".", st, 0)) return 0;
    if (errno != ENOENT || !strchr(rel, '/')) return -errno;
    char parent[NT_PATH];
    strlcpy(parent, rel, sizeof parent);
    *strrchr(parent, '/') = 0;
    struct stat ps;
    return fstatat(self->nt->root, parent, &ps, 0) || !S_ISDIR(ps.st_mode) ? -ENOTDIR : -ENOENT;
  }
  struct ovr o;
  char canon[4096];
  int r = find(rel, &o, canon, sizeof canon);
  if (strlcpy(rel, canon, n) >= n) return -ENAMETOOLONG;
  if (!r && o.host[0]) return stat(o.host, st) ? -errno : 0;
  if (!r) entry_stat(&o, st);
  return r;
}

int nt_fs_stat(const char *rel, struct stat *st) {
  char p[NT_PATH];
  if (strlcpy(p, rel, sizeof p) >= sizeof p) return -ENAMETOOLONG;
  return nt_fs_find(p, sizeof p, st);
}

int nt_fs_mounted(const char *rel, char *host, size_t n) {
  if (!layers()) return -1;
  char g[4096];
  snprintf(g, sizeof g, "/%s", rel);
  struct ovr o;
  return in_mount(ov_resolve(g, 1, &o), &o) && strlcpy(host, o.host, n) < n ? 0 : -1;
}

int nt_fs_mkdir(const char *rel) {
  if (!layers()) return mkdirat(self->nt->root, rel, 0755) ? -errno : 0;
  char g[4096];
  snprintf(g, sizeof g, "/%s", rel);
  struct ovr o;
  if (in_mount(ov_resolve(g, OV_CREATE, &o), &o)) return mount_ro(&o) ? -EROFS : mkdir(o.host, 0755) ? -errno : 0;
  int r = sys_ns_on() ? ov_ns_create(AT_FDCWD, g, S_IFDIR | 0755, 0, NULL, NULL) : 1;
  if (r == 1) {
    char hp[4096];
    if ((r = ov_host_path(AT_FDCWD, g, 0, 1, hp))) return r;
    r = mkdir(hp, 0755) ? -errno : 0;
  }
  ov_bump();
  return r;
}

// a file's descriptor: for reading, the image's own are its layer's data, the file at *base in it; a file made
// (O_CREAT) or written is the container's (copied up first)
int nt_fs_open(const char *rel, int flags, uint64_t *base, uint64_t *len) {
  *base = 0;
  *len = 0;
  if (own(rel)) {
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC)) return -EROFS;
    int fd = open(own(rel), O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && !fstat(fd, &st)) *len = (uint64_t)st.st_size;
    return fd < 0 ? -errno : fd;
  }
  if (!layers()) {
    int fd = openat(self->nt->root, *rel ? rel : ".", flags | O_CLOEXEC, 0644);
    struct stat st;
    if (fd >= 0 && !fstat(fd, &st)) *len = (uint64_t)st.st_size;
    return fd < 0 ? -errno : fd;
  }
  char g[4096], hp[4096];
  snprintf(g, sizeof g, "/%s", rel);
  struct ovr o;
  int r = ov_resolve(g, 1, &o), write = (flags & O_ACCMODE) != O_RDONLY || (flags & O_TRUNC);
  if (r < 0) return r;
  if (in_mount(r, &o)) {
    if (mount_ro(&o) && (write || (flags & O_CREAT))) {
      if (!write && !access(o.host, F_OK)) flags &= ~O_CREAT;  // (there already: opened as it is)
      else return -EROFS;
    }
    int fd = open(o.host, flags | O_CLOEXEC, 0644);
    struct stat st;
    if (fd >= 0 && !fstat(fd, &st)) *len = (uint64_t)st.st_size;
    return fd < 0 ? -errno : fd;
  }
  if (r || !o.where) {
    if (!(flags & O_CREAT)) return -ENOENT;
    r = sys_ns_on() ? ov_ns_create_at(&o, S_IFREG | 0644, 0, NULL, hp, NULL) : 1;
    if (r == 1) r = ov_host_path(AT_FDCWD, g, 1, 1, hp);
    ov_bump();
    if (r) return r;
    int fd = open(hp, (flags & ~(O_CREAT | O_EXCL)) | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
  }
  if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) return -EEXIST;
  if (S_ISDIR(mode_of(&o))) return -EISDIR;
  if (o.where == 2 && !write) {
    int fd;
    uint64_t data, size;
    if (idx_where(o.e, &fd, &data, &size)) {  // (an empty file: no data)
      fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
      return fd < 0 ? -errno : fd;
    }
    fd = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (fd < 0) return -errno;
    *base = data;
    *len = size;
    return fd;
  }
  if ((r = ov_host_path(AT_FDCWD, g, 1, write, hp))) return r;
  ov_settle();
  int fd = open(hp, (flags & ~(O_CREAT | O_EXCL)) | O_CLOEXEC);
  struct stat st;
  if (fd >= 0 && !fstat(fd, &st)) *len = (uint64_t)st.st_size;
  return fd < 0 ? -errno : fd;
}

int nt_fs_remove(const char *rel) {
  if (!layers()) return unlinkat(self->nt->root, rel, 0) && unlinkat(self->nt->root, rel, AT_REMOVEDIR) ? -errno : 0;
  char g[4096];
  snprintf(g, sizeof g, "/%s", rel);
  struct ovr o;
  if (in_mount(ov_resolve(g, OV_ENTRY, &o), &o)) {
    if (sys_mount_top(o.canon)) return -EBUSY;  // (the mount's place itself)
    if (mount_ro(&o)) return -EROFS;
    return unlink(o.host) && (errno != EPERM && errno != EISDIR ? 1 : rmdir(o.host)) ? -errno : 0;
  }
  int r = ov_unlink(AT_FDCWD, g, 0);
  if (r == -EISDIR) r = ov_unlink(AT_FDCWD, g, 1);
  ov_bump();
  return r;
}

// another name for a file (a hard link, FileLinkInformation): in the container's name store as Linux's link (the
// image's file copied up first), in a bind mount the host's
int nt_fs_link(const char *from, const char *to) {
  if (!layers()) return linkat(self->nt->root, from, self->nt->root, to, 0) ? -errno : 0;
  char a[4096], b[4096];
  snprintf(a, sizeof a, "/%s", from);
  snprintf(b, sizeof b, "/%s", to);
  struct ovr x, d;
  int ra = ov_resolve(a, OV_ENTRY, &x), rb = ov_resolve(b, OV_CREATE, &d);
  if (ra < 0) return ra;
  if (rb < 0) return rb;
  if (in_mount(ra, &x) || in_mount(rb, &d)) {
    int ro1 = 0, ro2 = 0;
    if (!in_mount(ra, &x) || !in_mount(rb, &d) || sys_guest_mount(x.canon, &ro1) != sys_guest_mount(d.canon, &ro2)) return -EXDEV;
    if (ro2) return -EROFS;
    return link(x.host, d.host) ? -errno : 0;
  }
  if (!found(ra, &x)) return -ENOENT;
  if (d.where) return -EEXIST;
  if (S_ISDIR(mode_of(&x))) return -EPERM;
  int r;
  if (!sys_ns_on()) {  // (a container whose root has no name store: the host's files, copied up)
    char h1[4096], h2[4096];
    if ((r = ov_host_path(AT_FDCWD, a, 0, 1, h1)) || (r = ov_host_path(AT_FDCWD, b, OV_CREATE, 1, h2))) return r;
    r = link(h1, h2) ? -errno : 0;
    ov_bump();
    return r;
  }
  uint64_t ino, p;
  const char *nm;
  size_t nl;
  if ((r = ov_ns_entry(AT_FDCWD, a, 0, &ino, NULL)) < 0) return r;
  char hp[4096];  // (its parent made in root, a whiteout of its name gone)
  if ((r = ov_host_path(AT_FDCWD, b, OV_CREATE, 1, hp)) && r != -95 && r != -2) return r;
  r = ov_ns_parent(d.canon, d.cl, &p, &nm, &nl) ? -ENOENT : ns_link(ov_ns(), ino, p, nm, nl);
  ov_bump();
  return r;
}

// a path's access and modification times (UTIME_OMIT: kept): a regular file's on its host file, copied up;
// what else the name store holds, there
int nt_fs_utimes(const char *rel, const struct timespec ts[2]) {
  if (!layers()) return utimensat(self->nt->root, *rel ? rel : ".", ts, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
  char g[4096], hp[4096];
  snprintf(g, sizeof g, "/%s", rel);
  struct ovr o;
  int r = ov_resolve(g, OV_ENTRY, &o);
  if (r < 0) return r;
  if (in_mount(r, &o)) return mount_ro(&o) ? -EROFS : utimensat(AT_FDCWD, o.host, ts, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
  if (!found(r, &o)) return -ENOENT;
  if (sys_ns_on()) {
    uint64_t ino;
    struct stat st;
    if ((r = ov_ns_entry(AT_FDCWD, g, 0, &ino, &st)) < 0) return r;
    if (!r && !S_ISREG(st.st_mode)) {
      int64_t t[2] = {st.st_atimespec.tv_sec * 1000000000ll + st.st_atimespec.tv_nsec,
                      st.st_mtimespec.tv_sec * 1000000000ll + st.st_mtimespec.tv_nsec};
      for (int k = 0; k < 2; k++)
        if (ts[k].tv_nsec != UTIME_OMIT) t[k] = (int64_t)ts[k].tv_sec * 1000000000 + ts[k].tv_nsec;
      r = ns_utimes(ov_ns(), ino, t[0], t[1]);
      ov_bump();
      return r;
    }
  }
  if ((r = ov_host_path(AT_FDCWD, g, 0, 1, hp))) return r;
  r = utimensat(AT_FDCWD, hp, ts, AT_SYMLINK_NOFOLLOW) ? -errno : 0;
  ov_bump();
  return r;
}

// a mount's place, or a path in a read-only mount: not removed (Windows' delete refused)
int nt_fs_undeletable(const char *rel) {
  if (!layers()) return 0;
  char g[4096];
  snprintf(g, sizeof g, "/%s", rel);
  struct ovr o;
  int r = ov_resolve(g, OV_ENTRY, &o);
  if (r < 0 || (!in_mount(r, &o) && !found(r, &o))) return 0;
  return sys_mount_top(o.canon) || (in_mount(r, &o) && mount_ro(&o));
}

int nt_fs_rename(const char *from, const char *to) {
  if (!layers()) return renameat(self->nt->root, from, self->nt->root, to) ? -errno : 0;
  char a[4096], b[4096];
  snprintf(a, sizeof a, "/%s", from);
  snprintf(b, sizeof b, "/%s", to);
  struct ovr x, y;
  int ma = in_mount(ov_resolve(a, OV_ENTRY, &x), &x), mb = in_mount(ov_resolve(b, OV_CREATE, &y), &y);
  if (ma || mb) {  // (in one mount: the host's rename; out of it or into it, another volume's, as Windows says)
    int ra = 0, rb = 0;
    if (!ma || !mb || sys_guest_mount(x.canon, &ra) != sys_guest_mount(y.canon, &rb)) return -EXDEV;
    if (ra || sys_mount_top(x.canon)) return ra ? -EROFS : -EBUSY;
    return rename(x.host, y.host) ? -errno : 0;
  }
  int r = ov_rename(AT_FDCWD, a, AT_FDCWD, b, 0);
  ov_bump();
  return r;
}

static int dent_order(const void *a, const void *b) {
  const char *x = ((const nt_dent *)a)->name, *y = ((const nt_dent *)b)->name;
  int dx = !strcmp(x, ".") ? 0 : !strcmp(x, "..") ? 1 : 2, dy = !strcmp(y, ".") ? 0 : !strcmp(y, "..") ? 1 : 2;
  return dx != dy ? dx - dy : strcasecmp(x, y);
}

// a directory's entries with their attributes, in NTFS's order (n of them, in *out: the caller's to free)
int nt_fs_list(const char *rel, nt_dent **out, int *n) {
  *out = NULL;
  *n = 0;
  nt_dent *l = NULL;
  int k = 0, cap = 0;
  char g[4096];
  snprintf(g, sizeof g, "/%s", rel);
  struct ovr o;
  int mounted_dir = layers() && in_mount(ov_resolve(g, 1, &o), &o);
  if (!layers() || mounted_dir) {
    int fd = mounted_dir ? open(o.host, O_RDONLY | O_DIRECTORY | O_CLOEXEC) : openat(self->nt->root, *rel ? rel : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
    if (!d) { if (fd >= 0) close(fd); return -errno; }
    for (struct dirent *e; (e = readdir(d));) {
      struct stat st;
      if (fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW)) continue;
      if (k == cap) l = realloc(l, (size_t)(cap = cap ? 2 * cap : 64) * sizeof *l);
      strlcpy(l[k].name, e->d_name, sizeof l[k].name);
      l[k++].st = st;
    }
    closedir(d);
  } else {
    if (!found(ov_resolve(g, 1, &o), &o)) return -ENOENT;
    if (!S_ISDIR(mode_of(&o))) return -ENOTDIR;
    struct ov_dent *d;
    int nd, r = ov_list(o.canon, o.cl, &d, &nd);
    if (r) return r;
    l = calloc((size_t)nd + 2, sizeof *l);
    entry_stat(&o, &l[0].st);  // . and .., as NTFS lists them
    strlcpy(l[0].name, ".", sizeof l[0].name);
    l[1] = l[0];
    strlcpy(l[1].name, "..", sizeof l[1].name);
    k = 2;
    for (int i = 0; i < nd; i++) {
      char p[4096];
      struct ovr e;
      snprintf(p, sizeof p, "%s/%s", o.cl > 1 ? o.canon : "", d[i].name);
      if (!found_or_mounted(ov_resolve(p, 0, &e), &e, &l[k].st)) continue;  // (a mount's place: the host's directory)
      strlcpy(l[k].name, d[i].name, sizeof l[k].name);
      k++;
    }
    free(d);
  }
  if (k > 1) qsort(l, (size_t)k, sizeof *l, dent_order);
  *out = l;
  *n = k;
  return 0;
}

// a file's bytes (len from base in fd), read-only: mapped where the page allows, read otherwise
void *nt_view(int fd, uint64_t base, uint64_t len) {
  if (fd < 0 || !len) return NULL;
  long pg = sysconf(_SC_PAGESIZE);
  void *m;
  if (!(base % (uint64_t)pg)) {
    m = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, (off_t)base);
    return m == MAP_FAILED ? NULL : m;
  }
  m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (m == MAP_FAILED) return NULL;
  for (uint64_t done = 0; done < len;) {
    ssize_t r = pread(fd, (uint8_t *)m + done, len - done, (off_t)(base + done));
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) { munmap(m, len); return NULL; }
    done += (uint64_t)r;
  }
  mprotect(m, len, PROT_READ);
  return m;
}

// a whole file by its path, as nt_view's
void *nt_fs_load(const char *rel, uint64_t *len) {
  char p[NT_PATH];
  struct stat st;
  if (strlcpy(p, rel, sizeof p) >= sizeof p || nt_fs_find(p, sizeof p, &st) || !S_ISREG(st.st_mode)) return NULL;
  uint64_t base;
  int fd = nt_fs_open(p, O_RDONLY, &base, len);
  if (fd < 0) return NULL;
  void *m = nt_view(fd, base, *len);
  close(fd);
  return m;
}

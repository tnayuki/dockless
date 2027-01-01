// Operations on the backing filesystem of a guest overlay mount. They bypass guest mount
// translation, and keep the engine's own image whiteouts separate from Linux overlayfs whiteouts.
#include "sys.h"
#include "layerio.h"
#include <limits.h>

#define LPATH 4096
#define TMPX "dev.tnayuki.dockless.x."
static const char *const opaque_names[] = {"trusted.overlay.opaque", "user.overlay.opaque"};
static const char *const whiteout_names[] = {"trusted.overlay.whiteout", "user.overlay.whiteout"};
static const char *const metacopy_names[] = {"trusted.overlay.metacopy", "user.overlay.metacopy"};
static const char *const redirect_names[] = {"trusted.overlay.redirect", "user.overlay.redirect"};
static const char *const origin_names[] = {"trusted.overlay.origin", "user.overlay.origin"};

struct layer_node {
  const struct idx_ent *image;
  uint64_t ino, host_dev, host_ino;
  char host[LPATH];
  struct lstat st;
  int mount, ro;
};

static int canonical(const char *p) {
  if (!p || *p != '/') return -22;
  if (strlen(p) >= LPATH) return -36;
  for (const char *at = p + 1; *at;) {
    size_t n = strcspn(at, "/");
    if (!n || (n == 1 && *at == '.') || (n == 2 && !memcmp(at, "..", 2))) return -22;
    if (n > 255) return -36;
    at += n;
    if (*at && !*++at) return -22;
  }
  return 0;
}
static int node_path(const char *p, struct layer_node *n) {
  memset(n, 0, sizeof *n);
  int r = canonical(p);
  if (r) return r;
  n->mount = sys_guest_mount(p, &n->ro);
  if (n->mount >= 0 && n->mount < MNT_TREE) return sys_mount_path(p, n->host);
  if (!sys_ns_on()) {
    int len = snprintf(n->host, sizeof n->host, "%s%s", root, strcmp(p, "/") ? p : "");
    if (len < 0 || len >= (int)sizeof n->host) return -36;
  }
  return 0;
}

// A physical path is canonical already. Do not follow links even if a layer entry has changed
// since its mount was installed. Walk the image/store to enforce directory boundaries and opacity.
static int node_at(const char *p, struct layer_node *n) {
  int r = node_path(p, n);
  if (r) return r;
  struct stat s;
  if (!sys_ov_on() || (n->mount >= 0 && n->mount < MNT_TREE)) {
    if (fstatat(AT_FDCWD, n->host, &s, NFA)) return -lerr(errno);
    n->host_dev = (uint64_t)s.st_dev; n->host_ino = s.st_ino;
    stat_d2l(&s, &n->st, n->host, -1);
    return 0;
  }
  size_t len = strlen(p), at = n->mount >= MNT_TREE ? strlen(ov_tree_guest(n->mount - MNT_TREE)) : 1;
  int upper = 1, lower = n->mount < MNT_TREE;
  for (;;) {
    int us = upper ? up_get(p, at, &s) : 0;
    const struct idx_ent *e = lower ? idx_find(p, at) : NULL;
    if (us == 2 || (!us && !e)) return -2;
    uint32_t mode = us ? s.st_mode : idx_mode(e);
    if (at == len) {
      if (us) {
        if (sys_ns_on()) {
          n->ino = s.st_ino; ov_ns_lstat(&s, &n->st);
          if (S_ISCHR(mode) || S_ISBLK(mode)) {
            struct ns_attr attrs;
            if (!(r = ns_getrow(ov_ns(), n->ino, &attrs))) n->st.rdev = attrs.rdev;
            else return r;
          }
        }
        else {
          n->host_dev = (uint64_t)s.st_dev; n->host_ino = s.st_ino;
          stat_d2l(&s, &n->st, n->host, -1);
        }
        if (n->mount < 0) ov_merged_stat(p, len, &s, &n->st);
      } else {
        n->image = e;
        n->host[0] = 0;
        idx_stat(e, &n->st);
      }
      return 0;
    }
    if (!S_ISDIR(mode)) return -20;
    upper = us != 0;
    lower = e && S_ISDIR(idx_mode(e)) && !(us && (s.st_flags & UF_OPAQUE));
    const char *next = strchr(p + at + (at > 1), '/');
    at = next ? (size_t)(next - p) : len;
  }
}

int layer_stat(const char *path, struct lstat *st) {
  struct layer_node n;
  int r = node_at(path, &n);
  if (!r) *st = n.st;
  return r;
}

static int xerr(void) { return errno == ENOATTR ? -61 : errno == ERANGE ? -34 : -lerr(errno); }
// xattr operations on a host file, including the link itself. Reject every symlink on the
// way to its parent, then pin the final link with O_SYMLINK (as sys/identity.c does).
static int symlink_fd(const char *path) {
  const char *base;
  int d = parent_fd(path, &base);
  if (d < 0) return -1;
  int fd = openat(d, base, O_SYMLINK | O_RDONLY | O_CLOEXEC);
  int e = errno;
  close(d);
  errno = e;
  if (fd >= 0) {
    struct stat s;
    if (fstat(fd, &s) || !S_ISLNK(s.st_mode)) { close(fd); errno = ELOOP; return -1; }
  }
  return fd;
}
static int host_getx(const struct layer_node *n, const char *name, void *v, size_t size) {
  char h[128];
  int k = snprintf(h, sizeof h, TMPX "%s", name);
  if (k < 0 || k >= (int)sizeof h) return -61;
  ssize_t len;
  if (S_ISLNK(n->st.mode)) {
    int fd = symlink_fd(n->host);
    if (fd < 0) return -lerr(errno);
    len = fgetxattr(fd, h, v, size, 0, 0);
    int e = errno;
    close(fd); errno = e;
  } else len = getxattr(n->host, h, v, size, 0, XATTR_NOFOLLOW_ANY);
  return len < 0 ? xerr() : (int)len;
}
static int node_getx(const struct layer_node *n, const char *name, void *v, size_t size) {
  if (n->image) return (int)idx_getxattr(n->image, name, v, size);
  if (n->ino) return (int)ns_getxattr(ov_ns(), n->ino, name, v, size);
  return host_getx(n, name, v, size);
}
int layer_marker(const char *path, int userxattr, int depth, const char *key, void *out, size_t capacity) {
  if (depth < 0 || !key || (strcmp(key, "whiteout") && strcmp(key, "opaque") &&
      strcmp(key, "redirect") && strcmp(key, "metacopy"))) return -22;
  char name[256];
  size_t used = strlcpy(name, userxattr ? "user.overlay." : "trusted.overlay.", sizeof name);
  for (int i = 0; i < depth; i++) {
    if (sizeof name - used <= sizeof "overlay." - 1) return -34;
    memcpy(name + used, "overlay.", sizeof "overlay." - 1);
    used += sizeof "overlay." - 1;
  }
  if (strlcpy(name + used, key, sizeof name - used) >= sizeof name - used) return -34;
  struct layer_node n;
  int r = node_at(path, &n);
  return r ? r : node_getx(&n, name, out, capacity);
}
static int layer_xnames(const struct layer_node *n, char **out) {
  *out = NULL;
  int64_t len;
  if (n->image) len = idx_listxattr(n->image, NULL, 0);
  else if (n->ino) len = ns_listxattr(ov_ns(), n->ino, NULL, 0);
  else if (S_ISLNK(n->st.mode)) {
    int fd = symlink_fd(n->host);
    if (fd < 0) return -lerr(errno);
    len = flistxattr(fd, NULL, 0, 0);
    int e = errno;
    close(fd); errno = e;
    if (len < 0) len = xerr();
  } else {
    len = listxattr(n->host, NULL, 0, XATTR_NOFOLLOW_ANY);
    if (len < 0) len = xerr();
  }
  if (len == -95) return 0;
  if (len <= 0) return (int)len;
  if (len > 65536) return -7;
  char *names = malloc((size_t)len);
  if (!names) return -12;
  if (n->image) len = idx_listxattr(n->image, names, (size_t)len);
  else if (n->ino) len = ns_listxattr(ov_ns(), n->ino, names, (size_t)len);
  else if (S_ISLNK(n->st.mode)) {
    int fd = symlink_fd(n->host);
    if (fd < 0) len = -lerr(errno);
    else {
      len = flistxattr(fd, names, (size_t)len, 0);
      int e = errno;
      close(fd); errno = e;
      if (len < 0) len = xerr();
    }
  } else {
    len = listxattr(n->host, names, (size_t)len, XATTR_NOFOLLOW_ANY);
    if (len < 0) len = xerr();
  }
  if (len < 0) { free(names); return (int)len; }
  *out = names;
  return (int)len;
}

struct layer_attrs { struct ns_xattr *v; char *names; size_t count; };
static void free_attrs(struct layer_attrs *a) {
  for (size_t i = 0; i < a->count; i++) free((void *)a->v[i].value);
  free(a->v);
  free(a->names);
}
static int add_attr(struct layer_attrs *a, const char *name, const void *value, size_t size) {
  void *copy = malloc(size ? size : 1);
  if (!copy) return -12;
  if (size) memcpy(copy, value, size);
  struct ns_xattr *v = realloc(a->v, (a->count + 1) * sizeof *v);
  if (!v) { free(copy); return -12; }
  a->v = v;
  a->v[a->count++] = (struct ns_xattr){name, copy, size};
  return 0;
}
static int copy_attrs(const struct layer_node *n, struct layer_attrs *a) {
  int len = layer_xnames(n, &a->names);
  if (len <= 0) return len;
  for (int at = 0; at < len;) {
    const char *name = a->names + at;
    size_t nl = strnlen(name, (size_t)(len - at));
    if (nl == (size_t)(len - at)) return -5;
    at += (int)nl + 1;
    if (!n->image && !n->ino) {
      if (strncmp(name, TMPX, sizeof TMPX - 1)) continue;
      name += sizeof TMPX - 1;
    }
    // Control attributes of this overlay describe how to merge its lower layer and must not
    // become controls of the new upper inode. An escaped attribute, however, belongs to an
    // enclosing overlay. Preserve its extra "overlay." prefix and its value verbatim.
    const char *control = !strncmp(name, "trusted.overlay.", 16) ? name + 16 :
                          !strncmp(name, "user.overlay.", 13) ? name + 13 : NULL;
    if (control && strncmp(control, "overlay.", 8)) continue;
    int size = node_getx(n, name, NULL, 0);
    if (size == -61) continue;
    if (size < 0) return size;
    if (size > 65536) return -7;
    void *value = malloc(size ? (size_t)size : 1);
    if (!value) return -12;
    int k = node_getx(n, name, value, (size_t)size);
    if (k < 0 || k > size) { free(value); return k < 0 ? k : -34; }
    struct ns_xattr *v = realloc(a->v, (a->count + 1) * sizeof *v);
    if (!v) { free(value); return -12; }
    a->v = v;
    a->v[a->count++] = (struct ns_xattr){name, value, (size_t)k};
  }
  return 0;
}

static int parent_node(const char *p, struct layer_node *n, const char **name, int write) {
  int r = canonical(p);
  if (r) return r;
  const char *slash = strrchr(p, '/');
  *name = slash + 1;
  if (!**name) return -16;
  char dir[LPATH];
  size_t len = slash == p ? 1 : (size_t)(slash - p);
  memcpy(dir, p, len); dir[len] = 0;
  if ((r = node_at(dir, n))) return r;
  if (!S_ISDIR(n->st.mode)) return -20;
  if (write && n->ro) return -30;
  if (write && n->image) {
    if ((r = ov_copy_up(dir, len))) return r;
    if ((r = node_at(dir, n))) return r;
  }
  return 0;
}

static int ensure_data(const struct layer_node *n, char *path) {
  if (!n->ino) { strlcpy(path, n->host, LPATH); return 0; }
  struct ns_attr a;
  int r = ns_getrow(ov_ns(), n->ino, &a);
  if (r) return r;
  if (!a.data) return -95;
  ns_data_path(ns_tree(ov_ns(), n->ino), a.data, path, LPATH);
  return 0;
}
static int same_host(const struct layer_node *n, const struct stat *st) {
  return n->ino || ((uint64_t)st->st_dev == n->host_dev && st->st_ino == n->host_ino);
}
static int copy_bytes(const struct layer_node *src, int dst) {
  if (src->st.size < 0) return -5;
  int fd = -1, r = 0;
  if (!src->image) {
    char path[LPATH];
    if ((r = ensure_data(src, path))) return r;
    fd = open(path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -lerr(errno);
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || !same_host(src, &st)) { close(fd); return -116; }
  }
  char buf[64 * 1024];
  uint64_t off = 0;
  while (off < (uint64_t)src->st.size) {
    size_t left = (uint64_t)src->st.size - off < sizeof buf ? (size_t)((uint64_t)src->st.size - off) : sizeof buf;
    ssize_t k = src->image ? idx_pread(src->image, buf, left, off) : pread(fd, buf, left, (off_t)off);
    if (k < 0 && !src->image && errno == EINTR) continue;
    if (k <= 0) { r = k < 0 && !src->image ? -lerr(errno) : -5; break; }
    for (ssize_t pos = 0; pos < k;) {
      ssize_t wrote = tmpfs_write(dst, buf + pos, (size_t)(k - pos), NULL, 0, 0, 0);
      if (wrote < 0 && errno == EINTR) continue;
      if (wrote <= 0) { r = wrote < 0 ? -lerr(errno) : -5; break; }
      pos += wrote;
    }
    if (r) break;
    off += (uint64_t)k;
  }
  if (fd >= 0) close(fd);
  return r;
}
static int read_target(const struct layer_node *src, char *buf, size_t cap) {
  ssize_t k;
  if (src->image) {
    size_t n = 0;
    const char *t = idx_link(src->image, &n);
    if (n >= cap) return -36;
    memcpy(buf, t, n); k = (ssize_t)n;
  } else if (src->ino) k = ns_readlink(ov_ns(), src->ino, buf, cap);
  else {
    k = readlink_nfa(src->host, buf, cap);
    if (k < 0) return -lerr(errno);
  }
  if (k < 0) return (int)k;
  if ((size_t)k >= cap) return -36;
  buf[k] = 0;
  return (int)k;
}

static int same_layer(const struct layer_node *a, const struct layer_node *b) {
  if (a->mount != b->mount) return 0;
  if (a->ino && b->ino) return ns_tree(ov_ns(), a->ino) == ns_tree(ov_ns(), b->ino);
  return !a->ino && !b->ino;
}
// The engine's own image semantics. A directory replacing a hidden image directory must
// continue to suppress its original image children, independently of guest overlay xattrs.
static int root_lower(const char *path, const struct layer_node *n) {
  return n->mount < 0 && sys_ov_on() && ov_lower_visible(path, strlen(path));
}
static int runtime_opaque(uint64_t ino) {
  struct ns_attr attrs;
  int r = ns_getrow(ov_ns(), ino, &attrs);
  return r ? r : ns_set_flags(ov_ns(), ino, attrs.flags | NS_OPAQUE);
}
static void random_name(char name[48]) {
  snprintf(name, 48, ".dkl-ovl-%08x%08x%08x%08x", arc4random(), arc4random(), arc4random(), arc4random());
}
static void times_for(const struct lstat *s, struct timespec t[2]) {
  t[0] = (struct timespec){s->atime, s->atime_ns};
  t[1] = (struct timespec){s->mtime, s->mtime_ns};
  for (int i = 0; i < 2; i++) if (t[i].tv_nsec < 0) { t[i].tv_sec--; t[i].tv_nsec += 1000000000; }
}
static int64_t ns_time(int64_t sec, int64_t ns) {
  __int128 t = (__int128)sec * 1000000000 + ns;
  return t > INT64_MAX ? INT64_MAX : t < INT64_MIN ? INT64_MIN : (int64_t)t;
}
static int make_store_copy(const struct layer_node *src, const struct layer_node *data_src, const struct layer_node *dir,
                           const char *name, const struct layer_attrs *attrs, const char *link, size_t linklen, uint64_t *ino) {
  nstore *store = ov_ns(), *ds = ns_tree(store, dir->ino);
  char path[LPATH];
  uint64_t data = 0;
  int r = 0;
  if (S_ISREG(src->st.mode) || S_ISFIFO(src->st.mode)) {
    if ((r = ns_data_new(ds, &data, path, sizeof path))) return r;
    if (S_ISFIFO(src->st.mode)) {
      const char *base;
      int d = parent_fd(path, &base);
      if (d < 0) return -lerr(errno);
      if (mkfifoat(d, base, 0600)) r = -lerr(errno);
      close(d);
    } else {
      int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW_ANY, 0600);
      if (fd < 0) return -lerr(errno);
      if (data_src) r = copy_bytes(data_src, fd);
      else if (ftruncate(fd, src->st.size)) r = -lerr(errno);  // sparsely sized metacopy stub
      struct timespec t[2]; times_for(&src->st, t);
      if (!r && futimens(fd, t)) r = -lerr(errno);
      if (close(fd) && !r) r = -lerr(errno);
    }
    if (r) { unlink(path); return r; }
  }
  r = ns_make_x(store, dir->ino, name, strlen(name), src->st.mode, src->st.uid, src->st.gid, src->st.rdev,
                data, link, linklen, attrs->v, attrs->count, ino);
  if (r) { if (data) unlink(path); return r; }
  if (data) ns_mark(path, *ino);
  if (!S_ISREG(src->st.mode)) {
    r = ns_utimes(store, *ino, ns_time(src->st.atime, src->st.atime_ns), ns_time(src->st.mtime, src->st.mtime_ns));
    if (r) ns_unlink(store, dir->ino, name, strlen(name), S_ISDIR(src->st.mode), 0);
  }
  return r;
}

static int host_change_fd(int fd, const char *name, int set, const void *value, size_t size) {
  char key[128];
  int k = snprintf(key, sizeof key, TMPX "%s", name);
  if (k < 0 || k >= (int)sizeof key) return -28;
  int r = set ? fsetxattr(fd, key, value, size, 0, 0) : fremovexattr(fd, key, 0);
  return r ? xerr() : 0;
}
static int host_change(const struct layer_node *n, const char *name, int set, const void *value, size_t size) {
  char key[128];
  int k = snprintf(key, sizeof key, TMPX "%s", name);
  if (k < 0 || k >= (int)sizeof key) return -28;
  int r = set ? setxattr(n->host, key, value, size, 0, XATTR_NOFOLLOW_ANY) : removexattr(n->host, key, XATTR_NOFOLLOW_ANY);
  return r ? xerr() : 0;
}
static int node_change(const struct layer_node *n, const char *name, int set, const void *value, size_t size) {
  return n->ino ? (set ? ns_setxattr(ov_ns(), n->ino, name, value, size, 0) : ns_removexattr(ov_ns(), n->ino, name)) :
         host_change(n, name, set, value, size);
}
static int node_change_fd(const struct layer_node *n, int fd, const char *name, int set, const void *value, size_t size) {
  return n->ino ? node_change(n, name, set, value, size) : host_change_fd(fd, name, set, value, size);
}
static int host_copy(const struct layer_node *src, const struct layer_node *data_src, const struct layer_node *dir,
                     const char *name, const struct layer_node *work, const struct layer_attrs *attrs, const char *link, int opaque) {
  int d = open(dir->host, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
  if (d < 0) return -lerr(errno);
  int w = open(work->host, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
  if (w < 0) { int r = -lerr(errno); close(d); return r; }
  char temp[48];
  random_name(temp);
  int r = 0, fd = -1, made = 0;
  uint32_t mode = src->st.mode;
  int virtual_node = S_ISCHR(mode) || S_ISBLK(mode) || S_ISSOCK(mode);
  if (S_ISDIR(mode)) r = mkdirat(w, temp, 0700) ? -lerr(errno) : 0;
  else if (S_ISLNK(mode)) r = symlinkat(link, w, temp) ? -lerr(errno) : 0;
  else if (S_ISFIFO(mode)) r = mkfifoat(w, temp, 0600) ? -lerr(errno) : 0;
  else if (S_ISREG(mode) || (virtual_node && tmpfs_holds(work->host, -1))) {
    fd = openat(w, temp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) r = -lerr(errno);
  } else r = -95;
  if (!r) made = 1;
  if (!r && fd < 0) {
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | (S_ISLNK(mode) ? O_SYMLINK : O_NOFOLLOW);
    fd = openat(w, temp, flags);
    if (fd < 0) r = -lerr(errno);
  }
  if (!r && S_ISREG(mode)) {
    if (data_src) r = copy_bytes(data_src, fd);
    else r = tmpfs_metacopy_resize(fd, src->st.size, 0);
  }
  // Guest identity metadata, as in ordinary mkdir/open/chmod. Set owner before the mode (chown
  // strips set-ID bits), and apply capabilities/xattrs only once file contents have been written.
  if (!r && set_owner(NULL, fd, src->st.uid, src->st.gid)) r = -lerr(errno);
  if (!r && !S_ISLNK(mode) && set_mode(NULL, fd, mode & 07777)) r = -lerr(errno);
  for (size_t i = 0; !r && i < attrs->count; i++) {
    char key[128];
    int k = snprintf(key, sizeof key, TMPX "%s", attrs->v[i].name);
    if (k < 0 || k >= (int)sizeof key) r = -28;
    else if (fsetxattr(fd, key, attrs->v[i].value, attrs->v[i].size, 0, 0)) r = xerr();
  }
  struct timespec t[2]; times_for(&src->st, t);
  if (!r) {
    int k = S_ISLNK(mode) ? utimensat(w, temp, t, AT_SYMLINK_NOFOLLOW) : futimens(fd, t);
    if (k) r = -lerr(errno);
  }
  if (!r && opaque && fchflags(fd, UF_OPAQUE)) r = -lerr(errno);
  if (!r && virtual_node) r = tmp_node_add_fd(fd, mode & S_IFMT, src->st.rdev);
  if (!r && renameatx_np(w, temp, d, name, RENAME_EXCL)) r = -lerr(errno);
  if (fd >= 0) close(fd);
  if (made && r) unlinkat(w, temp, S_ISDIR(mode) ? AT_REMOVEDIR : 0);
  close(w); close(d);
  return r;
}

static int copy_node(const char *src, const char *data, const char *dst, const char *work, int meta, int userxattr, const char *redirect) {
  struct layer_node s, content, d, w, existing;
  int r = node_at(src, &s);
  if (r) return r;
  if ((meta || data) && !S_ISREG(s.st.mode)) return -22;
  if (meta && s.st.size < 0) return -5;
  if (data) {
    if ((r = node_at(data, &content))) return r;
    if (!S_ISREG(content.st.mode)) return -22;
  }
  const struct layer_node *data_src = meta ? NULL : data ? &content : &s;
  r = node_at(dst, &existing);
  if (!r) return -17;
  if (r != -2) return r;
  const char *name;
  if ((r = parent_node(dst, &d, &name, 1))) return r;
  if (sys_mount_top(dst)) return -16;
  if (work) {
    if ((r = node_at(work, &w))) return r;
    if (!S_ISDIR(w.st.mode)) return -20;
    if (w.image) {
      if ((r = ov_copy_up(work, strlen(work)))) return r;
      if ((r = node_at(work, &w))) return r;
    }
    if (w.ro) return -30;
    if (!same_layer(&d, &w)) return -18;
  } else w = d;
  char target[LPATH];
  int tl = 0;
  if (S_ISLNK(s.st.mode) && (tl = read_target(&s, target, sizeof target)) < 0) return tl;
  struct layer_attrs attrs = {0};
  r = copy_attrs(&s, &attrs);
  if (!r && meta) r = add_attr(&attrs, metacopy_names[!!userxattr], "", 0);
  if (!r && redirect) r = add_attr(&attrs, redirect_names[!!userxattr], redirect, strlen(redirect));
  int opaque = S_ISDIR(s.st.mode) && root_lower(dst, &d);
  if (!r && d.ino) {
    char stage[48];
    random_name(stage);
    uint64_t ino;
    r = make_store_copy(&s, data_src, &w, stage, &attrs, tl ? target : NULL, (size_t)tl, &ino);
    if (!r) {
      if (opaque) r = runtime_opaque(ino);
      if (!r) r = ns_rename(ov_ns(), w.ino, stage, strlen(stage), d.ino, name, strlen(name), NS_NOREPLACE);
      if (r) ns_unlink(ov_ns(), w.ino, stage, strlen(stage), S_ISDIR(s.st.mode), 0);
    }
  } else if (!r) r = host_copy(&s, data_src, &d, name, &w, &attrs, tl ? target : NULL, opaque);
  free_attrs(&attrs);
  ov_bump();
  if (!r && S_ISDIR(s.st.mode)) sys_dc_invalidate();
  return r;
}

int layer_copy(const char *src, const char *dst, const char *work) {
  return copy_node(src, NULL, dst, work, 0, 0, NULL);
}
int layer_copy_data(const char *src, const char *data, const char *dst, const char *work) {
  if (!data) return -22;
  return copy_node(src, data, dst, work, 0, 0, NULL);
}

// Linux's redirect xattr can be absolute in the merged root or relative to the parent. Store
// canonical component sequences only, and never accept a relative path containing '..'.
static int redirect_ok(const char *redirect) {
  if (!redirect || !*redirect) return -22;
  if (*redirect == '/') return canonical(redirect);
  char path[LPATH];
  int n = snprintf(path, sizeof path, "/%s", redirect);
  return n < 0 || n >= (int)sizeof path ? -36 : canonical(path);
}
int layer_copy_meta(const char *src, const char *dst, const char *work, int userxattr, const char *redirect) {
  int r = redirect ? redirect_ok(redirect) : 0;
  return r ? r : copy_node(src, NULL, dst, work, 1, userxattr, redirect);
}

int layer_is_metacopy(const char *path, int userxattr) {
  struct layer_node n;
  int r = node_at(path, &n);
  if (r) return r;
  if (!S_ISREG(n.st.mode)) return 0;
  r = node_getx(&n, metacopy_names[!!userxattr], NULL, 0);
  if (r >= 0) return 1;
  return r == -61 || r == -95 ? 0 : r;
}
int layer_get_redirect(const char *path, char out[LPATH], int userxattr) {
  struct layer_node n;
  out[0] = 0;
  int r = node_at(path, &n);
  if (r) return r;
  if (!S_ISDIR(n.st.mode) && !S_ISREG(n.st.mode)) return 0;
  r = node_getx(&n, redirect_names[!!userxattr], out, LPATH - 1);
  if (r == -61 || r == -95) { out[0] = 0; return 0; }
  if (r == -34) return -36;
  if (r < 0) return r;
  if (!r || r >= LPATH || memchr(out, 0, (size_t)r)) return -22;
  out[r] = 0;
  int e = redirect_ok(out);
  return e ? e : r;
}
int layer_set_redirect(const char *path, const char *redirect, int userxattr) {
  int r = redirect ? redirect_ok(redirect) : 0;
  if (r) return r;
  struct layer_node n;
  if ((r = node_at(path, &n))) return r;
  if (!S_ISDIR(n.st.mode) && !S_ISREG(n.st.mode)) return -22;
  if (n.ro) return -30;
  if (n.image) {
    if ((r = ov_copy_up(path, strlen(path)))) return r;
    if ((r = node_at(path, &n))) return r;
  }
  r = node_change(&n, redirect_names[!!userxattr], !!redirect, redirect, redirect ? strlen(redirect) : 0);
  if (!redirect && r == -61) r = 0;
  if (!r) ov_bump();
  return r;
}

// Promotion fills the existing upper inode, so aliases and index hardlinks keep their identity.
// A failed copy leaves the metacopy marker in place and the upper's contents sparse for retry.
// The marker is removed only after the new data and original metadata times have been synced.
int layer_promote(const char *src, const char *dst, int userxattr) {
  struct layer_node s, d;
  int r = node_at(src, &s);
  if (r) return r;
  if ((r = node_at(dst, &d))) return r;
  if (!S_ISREG(s.st.mode) || !S_ISREG(d.st.mode) || s.st.size < 0 || d.st.size < 0) return -22;
  if (d.ro || d.image) return -30;
  const char *marker = metacopy_names[!!userxattr];
  r = node_getx(&d, marker, NULL, 0);
  if (r == -61 || r == -95) return 0;  // already promoted
  if (r < 0) return r;
  if ((s.ino && s.ino == d.ino) || (s.st.dev == d.st.dev && s.st.ino == d.st.ino)) return -22;
  char path[LPATH];
  if ((r = ensure_data(&d, path))) return r;
  int fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW_ANY);
  if (fd < 0) return -lerr(errno);
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || !same_host(&d, &st)) { close(fd); return -116; }
  if (!d.ino) {
    char key[128];
    snprintf(key, sizeof key, TMPX "%s", marker);
    if (fgetxattr(fd, key, NULL, 0, 0, 0) < 0) { int e = xerr(); close(fd); return e == -61 ? 0 : e; }
  }
  struct timespec t[2]; times_for(&d.st, t);
  // Reserve the complete logical length before writing any data into a size-limited tmpfs.
  r = tmpfs_metacopy_resize(fd, s.st.size, 1);
  if (!r) {
    r = copy_bytes(&s, fd);
    if (!r && futimens(fd, t)) r = -lerr(errno);
    if (!r && fsync(fd)) r = -lerr(errno);
    if (!r) r = node_change_fd(&d, fd, marker, 0, NULL, 0);
    if (r) {
      // Even if recovering the physical size fails, the marker ensures readers use lower data.
      tmpfs_metacopy_resize(fd, d.st.size, 0);
      futimens(fd, t);
    } else {
      // A regular file with data no longer needs its data-source redirect. If removal fails,
      // the promoted data remains authoritative because its metacopy marker is already gone.
      node_change_fd(&d, fd, redirect_names[!!userxattr], 0, NULL, 0);
      if (!d.ino) fsync(fd);
    }
  }
  close(fd);
  ov_bump();
  return r;
}

int layer_whiteout(const char *path, int userxattr) {
  struct layer_node n, parent;
  int r = node_at(path, &n);
  if (!r) return -17;
  if (r != -2) return r;
  const char *name;
  if ((r = parent_node(path, &parent, &name, 1))) return r;
  if (parent.ino) {
    r = ns_make(ov_ns(), parent.ino, name, strlen(name), S_IFCHR, 0, 0, 0, 0, NULL, 0, NULL);
  } else {
    if ((r = node_path(path, &n))) return r;
    const char *base;
    int d = parent_fd(n.host, &base);
    if (d < 0) return -lerr(errno);
    char tmp[48]; random_name(tmp);
    int fd = openat(d, tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) r = -lerr(errno);
    else {
      // Darwin's unprivileged user cannot mknod; a zero sized ordinary inode with Linux's
      // whiteout xattr is the equivalent on a host-backed layer, persistent across remount.
      char key[128];
      snprintf(key, sizeof key, TMPX "%s", whiteout_names[!!userxattr]);
      if (fsetxattr(fd, key, "", 0, 0, 0)) r = xerr();
      if (!r && tmpfs_holds(parent.host, -1)) {
        if (set_mode(NULL, fd, 0)) r = -lerr(errno);
        else r = tmp_node_add_fd(fd, S_IFCHR, 0);
      }
      if (!r && renameatx_np(d, tmp, d, base, RENAME_EXCL)) r = -lerr(errno);
      close(fd);
      if (r) unlinkat(d, tmp, 0);
    }
    close(d);
  }
  ov_bump();
  return r;
}

int layer_is_whiteout(const char *path, const struct lstat *st, int userxattr) {
  if (S_ISCHR(st->mode) && !st->rdev) return 1;
  if (!S_ISREG(st->mode) || st->size) return 0;
  struct layer_node n;
  int r = node_at(path, &n);
  if (r) return r;
  r = node_getx(&n, whiteout_names[!!userxattr], NULL, 0);
  if (r >= 0) return 1;
  return r == -61 || r == -95 ? 0 : r;
}

int layer_opaque(const char *path, int set, int userxattr) {
  struct layer_node n;
  int r = node_at(path, &n);
  if (r) return r;
  if (!S_ISDIR(n.st.mode)) return -20;
  const char *name = opaque_names[!!userxattr];
  if (!set) {
    char v = 0;
    r = node_getx(&n, name, &v, 1);
    if (r == 1 && v == 'y') return 1;
    return r < 0 && r != -61 && r != -34 && r != -95 ? r : 0;
  }
  if (set != 1 && set != -1) return -22;
  if (n.ro) return -30;
  if (n.image) {
    if ((r = ov_copy_up(path, strlen(path)))) return r;
    if ((r = node_at(path, &n))) return r;
  }
  if (set > 0) r = node_change(&n, name, 1, "y", 1);
  else {
    r = node_change(&n, name, 0, NULL, 0);
    if (r == -61) r = 0;
  }
  ov_bump();
  return r;
}

int layer_remove(const char *path, int dir) {
  if (sys_mount_top(path)) return -16;
  ov_names_lock(1);
  struct layer_node n, p;
  int r = node_at(path, &n);
  const char *name;
  if (!r && dir != !!S_ISDIR(n.st.mode)) r = dir ? -20 : -21;
  if (!r) r = parent_node(path, &p, &name, 1);
  if (!r && n.ro) r = -30;
  if (!r && dir) {
    struct ov_dent *entries; int count;
    r = layer_list(path, &entries, &count);
    if (!r) { free(entries); if (count) r = -39; }
  }
  if (!r) {
    vfd_pin(path);
    if (n.image) r = ov_whiteout(path, strlen(path));
    else if (n.ino) r = ns_unlink(ov_ns(), p.ino, name, strlen(name), dir, root_lower(path, &n));
    else {
      if (unlinkat(AT_FDCWD, n.host, (dir ? AT_REMOVEDIR : 0) | NFA)) r = -lerr(errno);
      if (!r && root_lower(path, &n)) r = ov_whiteout(path, strlen(path));
    }
    if (!r) vfd_removed(path);
    ov_bump();
    if (dir) sys_dc_invalidate();
  }
  ov_names_unlock();
  return r;
}

int layer_list(const char *dir, struct ov_dent **list, int *count) {
  *list = NULL; *count = 0;
  struct layer_node n;
  int r = node_at(dir, &n);
  if (r) return r;
  if (!S_ISDIR(n.st.mode)) return -20;
  if (n.mount < 0 && sys_ov_on()) return ov_list(dir, strlen(dir), list, count);
  if (n.ino) {
    struct ns_dent *entries; int k;
    if ((r = ns_list(ov_ns(), n.ino, 0, &entries, &k))) return r;
    struct ov_dent *l = k ? calloc((size_t)k, sizeof *l) : NULL;
    if (k && !l) { free(entries); return -12; }
    for (int i = 0; i < k; i++) {
      memcpy(l[i].name, entries[i].name, (size_t)entries[i].len + 1);
      l[i].ino = NS_GINO(entries[i].ino); l[i].type = (uint8_t)((entries[i].mode >> 12) & 15);
    }
    free(entries); *list = l; *count = k;
    return 0;
  }
  int fd = open(n.host, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC);
  if (fd < 0) return -lerr(errno);
  DIR *d = fdopendir(fd);
  if (!d) { int e = -lerr(errno); close(fd); return e; }
  struct ov_dent *l = NULL;
  int k = 0, cap = 0;
  for (;;) {
    errno = 0;
    struct dirent *ent = readdir(d);
    if (!ent) { if (errno) r = -lerr(errno); break; }
    if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
    if (strlen(ent->d_name) >= sizeof l[0].name) continue;
    if (k == cap) {
      if (cap > INT_MAX / 2) { r = -12; break; }
      cap = cap ? cap * 2 : 32;
      struct ov_dent *v = realloc(l, (size_t)cap * sizeof *l);
      if (!v) { r = -12; break; }
      l = v;
    }
    strlcpy(l[k].name, ent->d_name, sizeof l[k].name);
    l[k].ino = ent->d_ino; l[k].type = ent->d_type;
    // Virtual devices in tmpfs are regular host files.
    if (ent->d_type == DT_REG) {
      struct stat s;
      if (!fstatat(fd, ent->d_name, &s, AT_SYMLINK_NOFOLLOW)) {
        int mode = tmp_node((uint64_t)s.st_dev, s.st_ino, NULL);
        if (mode) l[k].type = (uint8_t)((mode >> 12) & 15);
      }
    }
    k++;
  }
  closedir(d);
  if (r) { free(l); return r; }
  *list = l; *count = k;
  return 0;
}

// The physical backing path can itself name an image entry. Materialize its subtree before
// moving it away from that image pathname (the lower children's contents would otherwise be lost).
static int materialize(char path[LPATH], size_t len) {
  struct layer_node *n = malloc(sizeof *n);
  if (!n) return -12;
  int r = node_at(path, n);
  int dir = !r && S_ISDIR(n->st.mode), lower = !r && root_lower(path, n);
  if (!r && n->image) r = ov_copy_up(path, len);
  free(n);
  if (r || !dir || !lower) return r;
  struct ov_dent *entries = NULL;
  int count;
  if ((r = layer_list(path, &entries, &count))) return r;
  for (int i = 0; i < count && !r; i++) {
    int k = snprintf(path + len, LPATH - len, "%s%s", len == 1 ? "" : "/", entries[i].name);
    if (k < 0 || (size_t)k >= LPATH - len) r = -36;
    else if (sys_mount_top(path)) r = -16;
    else r = materialize(path, len + (size_t)k);
    path[len] = 0;
  }
  free(entries);
  return r;
}
static int prepare_move(const char *src, struct layer_node *n, const char *dst) {
  if (n->mount >= 0 || !sys_ov_on()) return 0;
  if (n->image || (S_ISDIR(n->st.mode) && root_lower(src, n))) {
    char path[LPATH];
    strlcpy(path, src, sizeof path);
    int r = materialize(path, strlen(path));
    if (r) return r;
    if ((r = node_at(src, n))) return r;
  }
  if (!S_ISDIR(n->st.mode) || !idx_find(dst, strlen(dst))) return 0;
  if (n->ino) { int r = runtime_opaque(n->ino); if (!r) ov_bump(); return r; }
  int fd = open(n->host, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC);
  if (fd < 0) return -lerr(errno);
  struct stat st;
  int r = fstat(fd, &st) || fchflags(fd, st.st_flags | UF_OPAQUE) ? -lerr(errno) : 0;
  close(fd);
  if (!r) ov_bump();
  return r;
}

int layer_move(const char *src, const char *dst, int exchange) {
  if (sys_mount_top(src) || sys_mount_top(dst)) return -16;
  ov_names_lock(1);
  struct layer_node a, b, pa, pb;
  const char *an, *bn;
  int r = node_at(src, &a), exists = 0;
  if (!r) {
    int e = node_at(dst, &b);
    if (!e) exists = 1;
    else if (exchange || e != -2) r = e;
  }
  if (!r && (!strcmp(src, dst) || (exists && a.ino && a.ino == b.ino))) goto out;
  if (!r) r = parent_node(src, &pa, &an, 1);
  if (!r) r = parent_node(dst, &pb, &bn, 1);
  if (!r && !same_layer(&pa, &pb)) r = -18;
  if (!r && exists && !exchange && !S_ISDIR(a.st.mode) && S_ISDIR(b.st.mode)) r = -21;
  if (!r && exists && !exchange && S_ISDIR(a.st.mode) && !S_ISDIR(b.st.mode)) r = -20;
  if (!r && exists && !exchange && S_ISDIR(b.st.mode)) {
    struct ov_dent *l; int k;
    r = layer_list(dst, &l, &k);
    if (!r) { free(l); if (k) r = -39; }
  }
  if (!r) r = prepare_move(src, &a, dst);
  if (!r && exchange) r = prepare_move(dst, &b, src);
  if (!r) {
    vfd_pin(src);
    if (exists) vfd_pin(dst);
    if (pa.ino) {
      unsigned flags = exchange ? NS_EXCHANGE : root_lower(src, &a) ? NS_WHITEOUT : 0;
      r = ns_rename(ov_ns(), pa.ino, an, strlen(an), pb.ino, bn, strlen(bn), flags);
    } else {
      int da = open(pa.host, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
      if (da < 0) r = -lerr(errno);
      else {
        int db = open(pb.host, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
        if (db < 0) r = -lerr(errno);
        else {
          if (renameatx_np(da, an, db, bn, exchange ? RENAME_SWAP : 0)) r = -lerr(errno);
          close(db);
        }
        close(da);
      }
      if (!r && !exchange && root_lower(src, &a)) r = ov_whiteout(src, strlen(src));
    }
    if (!r) vfd_renamed(src, dst, exchange, exists);
    ov_bump(); sys_dc_invalidate();
  }
out:
  ov_names_unlock();
  return r;
}

int layer_link(const char *src, const char *dst) {
  struct layer_node a, b, pa, pb;
  const char *an, *bn;
  int r = node_at(src, &a);
  if (r) return r;
  if (S_ISDIR(a.st.mode)) return -1;
  if (a.ro) return -30;
  if (sys_mount_top(src) || sys_mount_top(dst)) return -16;
  r = node_at(dst, &b);
  if (!r) return -17;
  if (r != -2) return r;
  // Only link names in the same backing filesystem. A lower image file must first become
  // a runtime-root inode, just as when the container makes a hardlink directly.
  if ((r = parent_node(src, &pa, &an, 1)) || (r = parent_node(dst, &pb, &bn, 1))) return r;
  if (!same_layer(&pa, &pb) || a.mount != pa.mount) return -18;
  if (a.image) {
    if ((r = ov_copy_up(src, strlen(src)))) return r;
    if ((r = node_at(src, &a))) return r;
  }
  if (a.ino) r = ns_link(ov_ns(), a.ino, pb.ino, bn, strlen(bn));
  else {
    int da = open(pa.host, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (da < 0) return -lerr(errno);
    int db = open(pb.host, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (db < 0) r = -lerr(errno);
    else {
      if (linkat(da, an, db, bn, 0)) r = -lerr(errno);
      close(db);
    }
    close(da);
  }
  if (!r) ov_bump();
  return r;
}

int layer_index_dir(const char *path) {
  // The work directory is known already. Only create a private directory in its backing tree;
  // never adopt a link, a covered mountpoint, a file or another filesystem for the index.
  struct layer_node p, n;
  const char *name;
  int r = canonical(path);
  if (r) return r;
  if (sys_mount_top(path)) return -16;
  if ((r = parent_node(path, &p, &name, 1))) return r;
  r = node_at(path, &n);
  if (r == -2) {
    if (p.ino) r = ns_make(ov_ns(), p.ino, name, strlen(name), S_IFDIR | 0700, 0, 0, 0, 0, NULL, 0, NULL);
    else {
      int d = open(p.host, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);
      if (d < 0) return -lerr(errno);
      char stage[48]; random_name(stage);
      if (mkdirat(d, stage, 0700)) r = -lerr(errno);
      else {
        int fd = openat(d, stage, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        r = fd < 0 ? -lerr(errno) : 0;
        if (!r && set_owner(NULL, fd, 0, 0)) r = -lerr(errno);
        if (!r && set_mode(NULL, fd, 0700)) r = -lerr(errno);
        if (fd >= 0) close(fd);
        if (!r && renameatx_np(d, stage, d, name, RENAME_EXCL)) r = -lerr(errno);
        if (r) unlinkat(d, stage, AT_REMOVEDIR);
      }
      close(d);
    }
    if (r && r != -17) return r;
    ov_bump();
    if (!r) sys_dc_invalidate();
    r = node_at(path, &n);
  }
  if (r) return r;
  if (!S_ISDIR(n.st.mode) || n.image) return -20;
  if (n.ro) return -30;
  if (!same_layer(&p, &n)) return -18;
  if (n.st.uid || (n.st.mode & 0777) != 0700) return -13;
  return 0;
}

int layer_index_origin(const char *dir, const char *origin, int userxattr) {
  if (!origin || !*origin) return -22;
  size_t len = strlen(origin);
  if (len > 65536) return -7;
  struct layer_node n;
  int r = node_at(dir, &n);
  if (r) return r;
  if (!S_ISDIR(n.st.mode) || n.image) return -20;
  const char *name = origin_names[!!userxattr];
  char key[128];
  snprintf(key, sizeof key, TMPX "%s", name);
  int fd = -1;
  if (!n.ino) {
    fd = open(n.host, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (fd < 0) return -lerr(errno);
    struct stat st;
    if (fstat(fd, &st) || !same_host(&n, &st)) { close(fd); return -116; }
  }
  char *actual = malloc(len);
  if (!actual) { if (fd >= 0) close(fd); return -12; }
  // Install a header only once. If another mount installed it first, compare its bytes rather
  // than replacing its origin and making stale index links refer to an unrelated lower.
  for (;;) {
    int64_t k = n.ino ? ns_getxattr(ov_ns(), n.ino, name, actual, len) : fgetxattr(fd, key, actual, len, 0, 0);
    if (k < 0 && fd >= 0) k = xerr();
    if (k >= 0) { r = (size_t)k == len && !memcmp(actual, origin, len) ? 0 : -116; break; }
    if (k != -61) { r = k == -34 ? -116 : (int)k; break; }
    if (n.ro) { r = -30; break; }
    r = n.ino ? ns_setxattr(ov_ns(), n.ino, name, origin, len, 1) :
        fsetxattr(fd, key, origin, len, 0, XATTR_CREATE) ? xerr() : 0;
    if (r != -17) { if (!r) ov_bump(); break; }
  }
  free(actual);
  if (fd >= 0) close(fd);
  return r;
}

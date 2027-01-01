// Extended attributes, as Linux's fs/xattr.c answers the guest (docs/storage.md, "Extended attributes"): the
// image's from its chain table, the container's from its name store's xattr table; a bind mount has none (EOPNOTSUPP,
// as Docker Desktop's, whose shares are mounted no_xattr). Read (getxattr, listxattr), set (setxattr) and removed (removexattr), by path, by the l-
// path and by a descriptor (the image's files and the store's directories: sys/vfd.c's).
#include "sys.h"
#include "guestoverlay.h"

// A merged name must not expose or let a caller forge the backing layer's control attributes.
int sys_overlay_attr(const char *name) {
  return !strncmp(name, "user.overlay.", 13) || !strncmp(name, "trusted.overlay.", 16);
}

#define XATTR_MAX 65536  // XATTR_SIZE_MAX, XATTR_LIST_MAX

// a tmpfs's file keeps its attributes as the host file's own, each name under this prefix (the Mac's names are
// 127 bytes at most: a longer one has no room, ENOSPC)
#define TMPX "dev.tnayuki.dockless.x."
static int tmpx_name(const char *name, char out[128]) {
  if (strlen(name) + sizeof TMPX > 128) return -28;
  snprintf(out, 128, TMPX "%s", name);
  return 0;
}
static int64_t tmpx_err(void) { return errno == ENOATTR ? -61 : errno == ERANGE ? -34 : -lerr(errno); }
static int64_t tmpx_get(const struct xsrc *s, const char *name, void *out, size_t n) {
  char hn[128];
  if (tmpx_name(name, hn)) return -61;
  ssize_t r = s->hp ? getxattr(s->hp, hn, out, n, 0, XATTR_NOFOLLOW) : fgetxattr(s->hfd, hn, out, n, 0, 0);
  return r < 0 ? tmpx_err() : r;
}
static int64_t tmpx_list(const struct xsrc *s, char *out, size_t n) {
  ssize_t len = s->hp ? listxattr(s->hp, NULL, 0, XATTR_NOFOLLOW) : flistxattr(s->hfd, NULL, 0, 0);
  if (len <= 0) return len < 0 ? tmpx_err() : 0;
  char *all = malloc((size_t)len);
  if (!all) return -12;
  len = s->hp ? listxattr(s->hp, all, (size_t)len, XATTR_NOFOLLOW) : flistxattr(s->hfd, all, (size_t)len, 0);
  int64_t r = len < 0 ? tmpx_err() : 0;
  for (ssize_t at = 0; r >= 0 && at < len; at += (ssize_t)strlen(all + at) + 1) {
    if (strncmp(all + at, TMPX, sizeof TMPX - 1)) continue;
    const char *nm = all + at + sizeof TMPX - 1;
    size_t l = strlen(nm) + 1;
    if (out && (size_t)r + l > n) { r = -34; break; }
    if (out) memcpy(out + r, nm, l);
    r += (int64_t)l;
  }
  free(all);
  return r;
}
static int64_t tmpx_change(const struct xtgt *t, int set, const char *name, const uint8_t *v, size_t n, int flags) {
  char hn[128];
  int r = tmpx_name(name, hn);
  if (r) return set ? r : -61;
  int f = (flags & 1 ? XATTR_CREATE : 0) | (flags & 2 ? XATTR_REPLACE : 0);
  if (t->hp) r = set ? setxattr(t->hp, hn, v, n, 0, f | XATTR_NOFOLLOW) : removexattr(t->hp, hn, XATTR_NOFOLLOW);
  else r = set ? fsetxattr(t->hfd, hn, v, n, 0, f) : fremovexattr(t->hfd, hn, 0);
  return r < 0 ? tmpx_err() : 0;
}

// ---- reading
// a value of what s has, as getxattr gives it (n 0: its size), or its names, as listxattr gives them; a bind
// mount's file has none, nor a place for any (EOPNOTSUPP)
static int64_t src_get(const struct xsrc *s, const char *name, void *out, size_t n) {
  if (s->e) return idx_getxattr(s->e, name, out, n);
  if (s->ino) return ns_getxattr(ov_ns(), s->ino, name, out, n);
  if (s->hp || s->hfd >= 0) return tmpx_get(s, name, out, n);
  return s->nox ? -95 : -61;
}
static int64_t src_list(const struct xsrc *s, char *out, size_t n) {
  if (s->e) return idx_listxattr(s->e, out, n);
  if (s->ino) return ns_listxattr(ov_ns(), s->ino, out, n);
  if (s->hp || s->hfd >= 0) return tmpx_list(s, out, n);
  return s->nox ? -95 : 0;
}

// getxattr's (get) or listxattr's answer for what s has, its stat l, as Linux gives them: the value or the names
// to size bytes at buf (size 0: the size wanted), ERANGE when they do not fit, E2BIG past 64 KB (XATTR_SIZE_MAX,
// XATTR_LIST_MAX) when size is that much, a name empty or past 255 bytes ERANGE too. trusted.* only for
// CAP_SYS_ADMIN (ENODATA, and not listed, for another); a user.* value only from a regular file or a directory
// the caller may read, through a descriptor too (xattr_permission). NTFS metadata (system.ntfs_*) is answered
// when asked for by name and never listed, as ntfs-3g does; what is not listed does not count toward the 64 KB
int64_t sys_xattr_answer(int get, int overlay, const struct xsrc *s, const struct lstat *l, uint64_t name_va, uint64_t buf, uint64_t size) {
  static __thread char v[XATTR_MAX];
  int64_t r;
  int admin = ids_cap(21);
  char *all = NULL;
  const char *out = v;
  if (get) {
    char name[257];
    int k = guest_str(name_va, name, sizeof name);
    if (k == -36 || (!k && (!name[0] || strlen(name) > 255))) return -34;
    if (k) return k;
    if ((overlay && sys_overlay_attr(name)) || (!admin && !strncmp(name, "trusted.", 8))) return -61;
    if (!strncmp(name, "user.", 5)) {
      if (!S_ISREG(l->mode) && !S_ISDIR(l->mode)) return -61;
      if ((r = perm_read(l))) return r;
    }
    r = src_get(s, name, v, sizeof v);
  } else {
    for (;;) {  // all the names, sized first (one set meanwhile: sized again), then those the caller sees
      r = src_list(s, NULL, 0);
      if (r <= 0) break;
      char *g = realloc(all, (size_t)r);
      if (!g) { free(all); return -12; }
      all = g;
      if ((r = src_list(s, all, (size_t)r)) != -34) break;
    }
    int64_t n = 0;
    for (int64_t at = 0; r > 0 && at < r;) {
      size_t len = strnlen(all + at, (size_t)(r - at));
      if ((!overlay || !sys_overlay_attr(all + at)) && strncmp(all + at, "system.ntfs_", 12) && (admin || strncmp(all + at, "trusted.", 8))) {
        memmove(all + n, all + at, len); all[n + (int64_t)len] = 0; n += (int64_t)len + 1;
      }
      at += (int64_t)len + 1;
    }
    if (r >= 0) r = n;
    out = all;
  }
  if (r >= 0 && size) {
    uint64_t cap = size < XATTR_MAX ? size : XATTR_MAX;
    if ((uint64_t)r > cap) r = size >= XATTR_MAX ? -7 : -34;
    else if (copy_to_guest(buf, out, (size_t)r)) r = -14;
  }
  free(all);
  return r;
}

// ---- what a call names
// whether the store's root ino has extended attributes of its own: the image's root's are read until the first
// change copies them in, as a copy-up would, and its own after (marked NS_XATTRS), none of them too. A root
// with some and no mark (a store made before the mark) has its own
int sys_xattr_root_own(uint64_t ino) {
  struct ns_attr a;
  return !ns_getattr(ov_ns(), ino, &a) && ((a.flags & NS_XATTRS) || ns_listxattr(ov_ns(), ino, NULL, 0) > 0);
}
// a host descriptor's file: a store's by its host object; a bind mount's, none (EOPNOTSUPP); another (a pipe,
// a socket, a device, a root without a store) has no place for any
static int tgt_fd(int h, struct xtgt *t, struct xsrc *s) {
  struct stat st;
  if (stat_host(h, NULL, &st) < 0) return -lerr(errno);
  stat_d2l(&st, &t->l, NULL, h);
  char hp[4096];
  int tro = 0;
  t->ino = sys_ns_on() ? ov_ns_object(h) : 0;
  t->ro = fd_read_only(h) || (t->ino && ov_ntrees && fcntl(h, F_GETPATH, hp) >= 0 && ov_tree_of_host(hp, &tro) && tro);
  t->hfd = -1;
  if (t->ino) t->kind = XT_LAYERS;
  else if (tmpfs_holds(NULL, h)) { t->kind = XT_TMP; t->hfd = h; }
  else if (in_host_mount(NULL, h)) t->kind = XT_HOST;
  if (s) *s = (struct xsrc){NULL, t->ino, t->kind == XT_HOST, NULL, t->hfd};
  return 0;
}
// the descriptor gp names, followed: /dev/fd/N or /proc/self/fd/N of a host descriptor (that file, as Linux
// follows the link to it; an image's file, vf_call's, the layers' lookup finds), else -1
static int fd_path(const char *gp) {
  const char *d = !strncmp(gp, "/dev/fd/", 8) ? gp + 8 : !strncmp(gp, "/proc/self/fd/", 14) ? gp + 14 : NULL;
  if (!d || !d[0] || strspn(d, "0123456789") != strlen(d) || strlen(d) > 9) return -1;
  int h = host_fd(atoi(d));
  return h >= 0 && !vfd_is(h) && fcntl(h, F_GETFD) >= 0 ? h : -1;
}
// a path (follow: not the l- forms), looked up once: the image's entry (copied up by a change), the store's,
// a mount's file (a store's host object; a bind mount's, with none), a descriptor's; elsewhere (dockless's /proc, the
// host's devices, a root without a store) one with no place for any. o: the lookup's, kept for t
static int tgt_at(const char *gp, int follow, struct ovr *o, struct xtgt *t, struct xsrc *s) {
  *s = (struct xsrc){NULL, 0, 0, NULL, -1};
  t->hfd = -1;
  int h = follow ? fd_path(gp) : -1;
  if (h >= 0) return tgt_fd(h, t, s);
  int ir = 1;
  if (sys_ov_on() && gp[0] && (ir = ov_at(-100, gp, follow, o)) < 0) return ir;
  if (ir == 1 && !(sys_ov_on() && gp[0] && o->host[0])) {  // (not found in a mount by the layers' lookup: a bind mount's file, with a plain root, is found here)
    if (!gp[0] || at_path(-100, gp, o->host, follow) || !in_host_mount(o->host, -1)) return sys_stat_at(-100, gp, follow ? 0 : 0x100, &t->l, NULL);
  }
  if (ir == 1) {
    struct stat st;
    int tro = 0, byplace = sys_ov_on() && gp[0] && o->canon[0] == '/';  // (the layers' lookup: where it found it; else the walk's)
    if (stat_host(-1, o->host, &st) < 0) return -lerr(errno);
    stat_d2l(&st, &t->l, o->host, -1);
    t->ino = sys_ns_on() ? ov_ns_inode(&st, o->host, -1) : 0;
    t->ro = (byplace ? read_only_at(o->host, o->canon) : read_only_found(o->host)) || (ov_ntrees && ov_tree_of_host(o->host, &tro) && tro);
    if (t->ino) t->kind = XT_LAYERS;
    else if (tmpfs_holds(o->host, -1)) { t->kind = XT_TMP; s->hp = t->hp = o->host; }
    else if (in_host_mount(o->host, -1)) { t->kind = XT_HOST; s->nox = 1; }
    s->ino = t->ino;
    return 0;
  }
  if (o->where == 0) return -2;
  snprintf(t->canon, sizeof t->canon, "%.*s", (int)o->cl, o->canon);
  t->ro = ov_tree_ro(o->canon, o->cl);
  if (o->where == 2) {
    idx_stat(o->e, &t->l);
    s->e = t->e = o->e;
  } else {
    ov_upper_lstat(o, &t->l);
    s->ino = sys_ns_on() ? (uint64_t)o->ust.st_ino : 0;
    if (!o->held) t->ino = s->ino;  // (the inode checked is the one changed, whatever a rename does meanwhile)
    // the root, always the store's: the image's attributes till the first change copies them in
    if (o->cl == 1 && (!s->ino || !sys_xattr_root_own(s->ino))) { s->e = idx_find("/", 1); s->ino = s->e ? 0 : s->ino; }
  }
  if (sys_ns_on()) { t->kind = XT_LAYERS; t->o = o; }  // (its inode once a change copies it up: ov_ns_entry_of)
  return 0;
}

// ---- changing
// the kind of a name: one of the namespaces the store keeps (user., trusted., security.), a POSIX ACL, NTFS
// metadata (ntfs-3g's names), a namespace's prefix alone (EINVAL, as Linux's xattr_resolve_name), or another
enum { XN_KEPT, XN_ACL, XN_NTFS, XN_BARE, XN_NONE };
static int name_kind(const char *n) {
  static const char *const pre[] = {"user.", "trusted.", "security."};
  for (int k = 0; k < 3; k++) {
    size_t pl = strlen(pre[k]);
    if (!strncmp(n, pre[k], pl)) return n[pl] ? XN_KEPT : XN_BARE;
  }
  if (!strcmp(n, "system.posix_acl_access") || !strcmp(n, "system.posix_acl_default")) return XN_ACL;
  if (!strcmp(n, "system.ntfs_attrib") || !strcmp(n, "system.ntfs_acl") || !strcmp(n, "system.ntfs_crtime")) return XN_NTFS;
  return XN_NONE;
}
// whether the engine keeps a name a layer or an archive gives: one a change could set (user., trusted.,
// security., NTFS metadata). A POSIX ACL or another system.* name is not imported: nothing enforces it, the
// guest could neither change nor remove it, and a commit would write it out again
int sys_xattr_kept(const char *n) {
  int k = name_kind(n);
  return k == XN_KEPT || k == XN_NTFS;
}
// a value set, checked: security.capability's as commoncap's cap_convert_nscap checks it (a v2, or a v3 with its
// root's uid, which for root's own, 0, is kept as the v2 Linux reads it back as), NTFS metadata's sizes as
// ntfs-3g takes them (an attribute word, a 64-bit time, a security descriptor's header at least): the size
// kept, or -EINVAL
static int64_t value_ok(const char *name, uint8_t *v, size_t n) {
  if (!strcmp(name, "security.capability")) {
    uint32_t rev = n >= 4 ? v[3] : 0;  // (magic_etc, little-endian: the revision its top byte)
    if (n == 20 && rev == 2) return 20;
    if (n != 24 || rev != 3) return -22;
    if (v[20] | v[21] | v[22] | v[23]) return 24;
    v[0] &= 1; v[1] = v[2] = 0; v[3] = 2;  // (VFS_CAP_REVISION_2, VFS_CAP_FLAGS_EFFECTIVE kept)
    return 20;
  }
  if (!strcmp(name, "system.ntfs_attrib")) return n == 4 ? 4 : -22;
  if (!strcmp(name, "system.ntfs_crtime")) return n == 8 ? 8 : -22;
  if (!strcmp(name, "system.ntfs_acl")) return n >= 20 ? (int64_t)n : -22;
  return (int64_t)n;
}
// the store's inode of the layers' entry t names, copied up first
static int tgt_inode(struct xtgt *t, uint64_t *ino) {
  *ino = t->ino;
  if (t->ino) return 0;
  if (t->up) return t->up(t, ino);
  return t->o ? ov_ns_entry_of(t->o, ino) : -2;
}

// setxattr's (set; flags XATTR_CREATE 1, XATTR_REPLACE 2) or removexattr's arguments, as Linux copies them
// before it looks for the file: other flags EINVAL, a name empty or past 255 bytes ERANGE, a value past 64 KB
// E2BIG. name gets the name; *v the value (v NULL: checked alone, the value not copied)
int sys_xattr_args(int set, uint64_t name_va, uint64_t val_va, uint64_t size, uint64_t flags, char name[257], uint8_t **v) {
  static __thread uint8_t value[XATTR_MAX];
  if (set && (flags & ~3ull)) return -22;
  int k = guest_str(name_va, name, 257);
  if (k == -36 || (!k && (!name[0] || strlen(name) > 255))) return -34;
  if (k) return k;
  if (set && size > XATTR_MAX) return -7;
  if (!v) return 0;
  if (set && size && copy_from_guest(val_va, value, (size_t)size)) return -14;
  *v = value;
  return 0;
}
// the change to t: EROFS in a read-only mount; then the caller's permission (sys/perm.c's perm_xattr_write);
// a namespace's prefix alone EINVAL, a namespace kept nowhere EOPNOTSUPP (POSIX ACLs too: none is set, and
// one removed is not there, ENODATA). A bind mount's file takes none (EOPNOTSUPP); the layers' entry takes
// them, in the store (the image's copied up first: its ctime the change's, IN_ATTRIB to who watches it);
// NTFS metadata is never removed (EPERM, as ntfs-3g's). XATTR_CREATE: EEXIST for one there; XATTR_REPLACE:
// ENODATA for one not
int64_t sys_xattr_apply(int set, struct xtgt *t, const char *name, uint8_t *v, size_t n, int flags) {
  int kind = name_kind(name);
  int64_t r;
  if (t->ro) return -30;
  if (kind == XN_ACL) return set ? -95 : -61;
  if ((r = perm_xattr_write(&t->l, name))) return r;
  if (kind == XN_BARE) return -22;
  if (kind == XN_NONE) return -95;
  if (t->kind == XT_TMP && kind == XN_KEPT) {  // (a tmpfs keeps user., trusted. and security. ones, as Linux's)
    if (set && (r = value_ok(name, v, n)) < 0) return r;
    return tmpx_change(t, set, name, v, set ? (size_t)r : 0, flags);
  }
  if (t->kind != XT_LAYERS) return -95;
  if (kind == XN_NTFS && !set) return -1;
  if (set && (r = value_ok(name, v, n)) < 0) return r;
  if (t->e) {  // the image's, not copied up for a change that fails
    int had = idx_getxattr(t->e, name, NULL, 0) >= 0;
    if (!had && (!set || (flags & 2))) return -61;
    if (had && set && (flags & 1)) return -17;
  }
  uint64_t ino;
  int e = tgt_inode(t, &ino);
  if (e) return e;
  // the store's root, before its first: the image's root's attributes, which reading showed till now, copied
  // in and the root marked, in the change's transaction (one that fails changes nothing)
  struct ns_xattr *xs = NULL;
  size_t nx = 0;
  int root = !strcmp(t->canon, "/");
  const struct idx_ent *ie = root && !sys_xattr_root_own(ino) ? idx_find("/", 1) : NULL;
  if (ie && idx_xattrs(ie, &xs, &nx)) return -5;
  e = ns_xattr_change(ov_ns(), ino, xs, nx, root ? NS_XATTRS : 0, !set, name, v, set ? (size_t)r : 0, flags);
  free(xs);
  if (!e && set && !strcmp(name, "security.capability")) caps_given(ino);
  ov_bump();
  return e;
}

// ---- the calls (sys_dispatch's; the image's open files and the store's directories: sys/vfd.c's)
// by path: setxattr (5), lsetxattr (6), getxattr (8), lgetxattr (9), listxattr (11), llistxattr (12), removexattr
// (14), lremovexattr (15); the file looked up once, after the arguments, as Linux's
int64_t sys_xattr_path(int nr, const char *gp, const uint64_t *x, int overlay) {
  int follow = nr == 5 || nr == 8 || nr == 11 || nr == 14;
  struct ovr o;
  struct xtgt t = {0};
  struct xsrc s;
  if (nr == 8 || nr == 9 || nr == 11 || nr == 12) {
    int r = tgt_at(gp, follow, &o, &t, &s);
    return r ? r : sys_xattr_answer(nr <= 9, overlay, &s, &t.l, x[1], nr <= 9 ? x[2] : x[1], nr <= 9 ? x[3] : x[2]);
  }
  char name[257];
  uint8_t *v = NULL;
  int set = nr <= 6;
  int r = sys_xattr_args(set, x[1], x[2], x[3], x[4], name, &v);
  if (!r && overlay && sys_overlay_attr(name)) return -1;
  if (!r) r = tgt_at(gp, follow, &o, &t, &s);
  return r ? r : sys_xattr_apply(set, &t, name, v, set ? (size_t)x[3] : 0, (int)x[4]);
}
// by a host descriptor h: fsetxattr (7), fgetxattr (10), flistxattr (13), fremovexattr (16)
int64_t sys_xattr_fd(int nr, int h, const uint64_t *x) {
  struct xtgt t = {0};
  struct xsrc s;
  if (nr == 10 || nr == 13) {
    int r = tgt_fd(h, &t, &s);
    return r ? r : sys_xattr_answer(nr == 10, go_fd(h), &s, &t.l, x[1], nr == 10 ? x[2] : x[1], nr == 10 ? x[3] : x[2]);
  }
  char name[257];
  uint8_t *v = NULL;
  int r = sys_xattr_args(nr == 7, x[1], x[2], x[3], x[4], name, &v);
  if (!r) r = tgt_fd(h, &t, NULL);
  return r ? r : sys_xattr_apply(nr == 7, &t, name, v, nr == 7 ? (size_t)x[3] : 0, (int)x[4]);
}

// Permissions, as Linux judges them (generic_permission, may_open, may_create, may_delete, chown_ok,
// setattr_prepare): a guest's fs uid and gid and its supplementary groups against the owner and mode the
// guest sees (sys/identity.c), and its effective capabilities. The Mac user owns every file on the host,
// so the host lets every call through: this gate, before a call reaches sys/, refuses what Linux would.
// The image's files, the container's own, volumes' and bind mounts' (their owner and mode as the guest
// sees them) alike; dockless's /proc and the host's devices not.
#include "sys.h"

#define C_CHOWN 0
#define C_DAC_OVERRIDE 1
#define C_DAC_READ_SEARCH 2
#define C_FOWNER 3
// what a call is judged as: its ids, its groups, its effective capabilities
struct who { uint32_t u, g, n, groups[DKL_NGROUPS]; uint64_t caps; };
static int has(const struct who *w, int cap) { return (int)((w->caps >> cap) & 1); }
static int perm_stat(int dirfd, const char *path, int flags, struct lstat *l, int *special) {
  int r = sys_stat_at(dirfd, path, flags, l, special);
  if (!r && (!special || !*special)) idmap_stat_to_vfs(l);
  return r;
}
static int mapped_owner(const struct lstat *l) { return l->uid != UINT32_MAX && l->gid != UINT32_MAX; }
static int in_group(const struct who *w, uint32_t g) {
  if (w->g == g) return 1;
  for (uint32_t k = 0; k < w->n; k++) if (w->groups[k] == g) return 1;
  return 0;
}
// the calling thread's fs ids (access's: its real ones, the capabilities as Linux's access_override_creds
// gives them, root's permitted ones, another's none)
static void who_now(struct who *w, int real) {
  pthread_mutex_lock(&dkl_ids_mu);
  const struct dkl_caps *c = CAPS;
  w->u = real ? ruid : fsuid; w->g = real ? rgid : fsgid;
  w->n = IDS->ngroups;
  memcpy(w->groups, IDS->groups, w->n * sizeof *w->groups);
  w->caps = CAP_ALL & ~(real ? (ruid ? CAP_ALL : c->noprm) : c->noeff);
  pthread_mutex_unlock(&dkl_ids_mu);
}

// generic_permission: the bits of the caller's class (the owner's, else the group's, else the others'),
// then CAP_DAC_OVERRIDE (a file's x only when some x bit is set) and CAP_DAC_READ_SEARCH (reading, and a
// directory's search): 0 or -EACCES. mask: 4 read, 2 write, 1 execute or search.
static int may(const struct who *w, const struct lstat *l, int mask) {
  uint32_t m = l->mode;
  int have = (int)((w->u == l->uid ? m >> 6 : in_group(w, l->gid) ? m >> 3 : m) & 7), dir = S_ISDIR(m);
  if (!(mask & ~have)) return 0;
  if (mapped_owner(l) && has(w, C_DAC_OVERRIDE) && (dir || !(mask & 1) || (m & 0111))) return 0;
  if (mapped_owner(l) && has(w, C_DAC_READ_SEARCH) && !(mask & 2) && (dir || !(mask & 1))) return 0;
  return -13;
}
static int owner_or(const struct who *w, const struct lstat *l) { return w->u == l->uid || (mapped_owner(l) && has(w, C_FOWNER)); }

// Lookups found searchable, remembered: one word per entry, a hash of who looked (ids, groups, and whether
// a capability searches for it) and the path gone through, mixed with the generation of owners, modes and
// paths (sys_perm_gen: a chmod, a chown, a rename, a removal, a symlink or a link, in any engine on the root,
// starts a new one). An entry says every directory up to and including that prefix is searchable, and whether
// the last one is sticky and world-writable (fs.protected_symlinks'); from the working directory, those from
// there on only. A last component found no symbolic link (or, for a caller a capability searches for, none
// there) has an entry too: it becomes one only by a symlink, a link or a rename. One a capability searches for
// has entries of its own: its lookups' last components alone, and their directories' kinds.
// (A change made on the Mac to a bind mount's directory is not seen until the next one.)
#define PC_SIZE 4096
static uint64_t pcache[PC_SIZE];
static uint64_t fnv(uint64_t h, const void *s, size_t n) {
  for (size_t i = 0; i < n; i++) h = (h ^ ((const uint8_t *)s)[i]) * 1099511628211ull;
  return h;
}
// (entries other than a prefix's hash a tag with a NUL in it, which no path has, before their names)
static uint64_t pc_word(uint64_t h, uint32_t gen) { return (h ^ ((uint64_t)gen * 0x9E3779B97F4A7C15ull)) | 1; }
// 0: not remembered, 1: a directory, 2: a sticky world-writable one
static int pc_get(uint64_t h, uint32_t gen) {
  uint64_t v = __atomic_load_n(&pcache[h & (PC_SIZE - 1)], __ATOMIC_ACQUIRE), w = pc_word(h, gen);
  return v == w ? 1 : v == (w ^ 2) ? 2 : 0;
}
static void pc_put(uint64_t h, uint32_t gen, int kind) { __atomic_store_n(&pcache[h & (PC_SIZE - 1)], pc_word(h, gen) ^ (kind == 2 ? 2 : 0), __ATOMIC_RELEASE); }
static int dir_kind(const struct lstat *d) { return (d->mode & (S_ISVTX | S_IWOTH)) == (S_ISVTX | S_IWOTH) ? 2 : 1; }

// fs.protected_symlinks (Docker's hosts have it), as Linux's may_follow_link: a trailing link (a lookup's last
// component, followed, or one its target ends in) in a sticky world-writable directory followed only by its
// owner, or where the directory's owner owns it too; no capability lets anyone else through (EACCES). A link
// on the way is not judged, as on Linux. p[0..s) the link's directory (s 0: the lookup's start).
static int follow_ok(const struct who *w, int dirfd, char *p, size_t s, const struct lstat *link) {
  if (w->u == link->uid) return 0;
  struct lstat d;
  int sp, r;
  char c = p[s];
  p[s] = 0;
  r = s ? perm_stat(dirfd, p, 0, &d, &sp) : dirfd == -100 ? perm_stat(-100, ".", 0, &d, &sp) : perm_stat(dirfd, "", 0x1000, &d, &sp);
  p[s] = c;
  if (r || sp || dir_kind(&d) != 2 || d.uid == link->uid) return 0;
  return -13;
}

// Trailing links followed, remembered with their targets by the lookups' hash (who followed, the path): a
// link's target never changes, and the link goes only by a removal or a rename, its owner by a chown, each a
// new generation (one replaced on the Mac in a bind mount, as a directory changed there, is seen at the next).
// Targets of up to 200 bytes.
#define LC_SIZE 1024
static struct { uint64_t word; char t[200]; } lcache[LC_SIZE];
static pthread_mutex_t lc_mu = PTHREAD_MUTEX_INITIALIZER;
static int lc_get(uint64_t h, uint32_t gen, char *t) {
  pthread_mutex_lock(&lc_mu);
  int hit = lcache[h & (LC_SIZE - 1)].word == pc_word(h, gen);
  if (hit) strlcpy(t, lcache[h & (LC_SIZE - 1)].t, sizeof lcache[0].t);
  pthread_mutex_unlock(&lc_mu);
  return hit;
}
static void lc_put(uint64_t h, uint32_t gen, const char *t) {
  if (strlen(t) >= sizeof lcache[0].t) return;
  pthread_mutex_lock(&lc_mu);
  lcache[h & (LC_SIZE - 1)].word = pc_word(h, gen);
  strlcpy(lcache[h & (LC_SIZE - 1)].t, t, sizeof lcache[0].t);
  pthread_mutex_unlock(&lc_mu);
}

// p's component from start to end a symbolic link whose target is t: p rewritten to t followed by what came
// after it (an absolute target: from the root; else from the link's directory): 1, or 0 (too long: the call's)
static int splice(char *p, size_t end, size_t start, const char *t) {
  char q[4096];
  int w = t[0] == '/' ? snprintf(q, sizeof q, "%s%s", t, p + end)
                      : snprintf(q, sizeof q, "%.*s%s%s", (int)start, p, t, p + end);
  if (w < 0 || (size_t)w >= sizeof q) return 0;
  memcpy(p, q, (size_t)w + 1);
  return 1;
}
// p's component from start to end a symbolic link: p rewritten to its target, as splice does (its target
// into t, if given): 1, or 0 (none, or too long: the call's to report)
static int expand(int dirfd, char *p, size_t end, size_t start, char *t_out) {
  char t[4096];
  char c = p[end];
  p[end] = 0;
  int n = sys_readlink_at(dirfd, p, t, sizeof t - 1);
  p[end] = c;
  if (n <= 0) return 0;
  t[n] = 0;
  if (t_out) strlcpy(t_out, t, 4096);
  return splice(p, end, start, t);
}
// One pass of search_ok's on p: 0 (each directory searchable, or a lookup failing: the call's), -EACCES,
// or 1 (a symbolic link on the way, or the last component one that is followed: p rewritten, to look again).
// A trailing link in a sticky world-writable directory: protected_symlinks' (follow_ok).
static int search_pass(const struct who *w, int dirfd, char *p, int follow) {
  size_t n = strlen(p);
  while (n > 1 && p[n - 1] == '/') { p[--n] = 0; follow = 1; }  // ("a/b/": b the last, followed)
  // (searching for it: CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH; their lookups have their trailing links alone to judge)
  int searched = has(w, C_DAC_OVERRIDE) || has(w, C_DAC_READ_SEARCH);
  if (searched && !follow) return 0;
  size_t ends[256];  // the prefixes gone through: p[0..ends[k]), each a directory
  int ne = 0;
  for (size_t i = 1; i < n && ne < 256; i++) {
    if (p[i] != '/' || p[i - 1] == '/') continue;
    size_t s = i;
    while (s > 0 && p[s - 1] != '/') s--;
    if (i - s == 1 && p[s] == '.') continue;  // (".": the directory already searched)
    ends[ne++] = i;
  }
  // (remembered for a lookup from the root, from a working directory whose guest path is known, or from a
  // directory's descriptor: a host one's by its inode, whose removal or renaming is a new generation (not where
  // mounts share a directory, its inode then at two places), an image's by its path, which only a rename moves)
  struct stat ds;
  char vc[4096];
  int byfd = p[0] != '/' && dirfd != -100 && dirfd >= 0 && dirfd < VFD_BASE && !sys_mount_alias_any() && !fstat(dirfd, &ds) && S_ISDIR(ds.st_mode);
  int byvfd = p[0] != '/' && dirfd >= VFD_BASE && vfd_is_dir(dirfd) && !vfd_canon(dirfd, vc) && vc[0] == '/';
  int cache = p[0] == '/' || (dirfd == -100 && dkl_gcwd && dkl_gcwd[0] == '/') || byfd || byvfd;
  uint32_t gen = cache ? sys_perm_gen() : 0;
  uint64_t h0 = fnv(1469598103934665603ull, &w->u, sizeof w->u), hs[256];
  h0 = fnv(fnv(fnv(h0, &w->g, sizeof w->g), w->groups, w->n * sizeof *w->groups), &searched, sizeof searched);
  if (byfd) h0 = fnv(fnv(fnv(h0, "fd:", 3), &ds.st_dev, sizeof ds.st_dev), &ds.st_ino, sizeof ds.st_ino);
  else if (byvfd) h0 = fnv(fnv(h0, "vfd:", 4), vc, strlen(vc));
  else if (cache && p[0] != '/') h0 = fnv(fnv(h0, "rel:", 4), dkl_gcwd, strlen(dkl_gcwd));
  struct lstat l;
  int sp, r;
  char t[4096];
  if (searched) {  // the last component alone, and its directory's kind
    size_t s = n;
    while (s > 0 && p[s - 1] != '/') s--;
    uint64_t hd = fnv(fnv(h0, "\0dir", 4), p, s), hl = fnv(fnv(hd, "\0leaf", 5), p + s, n - s);
    if (cache && pc_get(hl, gen)) return 0;
    if (cache && lc_get(hl, gen, t)) return splice(p, n, s, t);
    r = perm_stat(dirfd, p, 0x100, &l, &sp);
    if (r == -2 || r == -20 || (!r && !sp && !S_ISLNK(l.mode))) {  // (none there, or no link: it becomes one only by a symlink, a link or a rename)
      if (cache) pc_put(hl, gen, 1);
      return 0;
    }
    if (r || sp) return 0;
    int kd = cache ? pc_get(hd, gen) : 0;
    if (!kd) {
      struct lstat d;
      char c = p[s];
      p[s] = 0;
      r = s ? perm_stat(dirfd, p, 0, &d, &sp) : dirfd == -100 ? perm_stat(-100, ".", 0, &d, &sp) : perm_stat(dirfd, "", 0x1000, &d, &sp);
      p[s] = c;
      if (r || sp) return 0;
      kd = dir_kind(&d);
      if (cache) pc_put(hd, gen, kd);
    }
    if (kd == 2 && (r = follow_ok(w, dirfd, p, s, &l))) return r;
    if (!expand(dirfd, p, n, s, t)) return 0;
    if (cache) lc_put(hl, gen, t);
    return 1;
  }
  for (int k = 0; k < ne; k++) hs[k] = fnv(k ? hs[k - 1] : h0, p + (k ? ends[k - 1] : 0), ends[k] - (k ? ends[k - 1] : 0));
  int from = -1, kind = 0;  // the first prefix still to look at (-1: the start's own directory too); the kind of the last one looked at
  for (int k = ne - 1; cache && k >= -1 && from < 0; k--) if ((kind = pc_get(k < 0 ? h0 : hs[k], gen))) from = k + 1;
  if (from < 0) {
    r = p[0] == '/' ? perm_stat(-100, "/", 0, &l, &sp) : dirfd == -100 ? perm_stat(-100, ".", 0, &l, &sp) : perm_stat(dirfd, "", 0x1000, &l, &sp);
    if (r || sp || !S_ISDIR(l.mode)) return 0;
    if ((r = may(w, &l, 1))) return r;
    kind = dir_kind(&l);
    if (cache) pc_put(h0, gen, kind);
    from = 0;
  }
  // (each prefix looked at as it is, not followed: a link on the way has its target's directories searched)
  for (int k = from; k < ne; k++) {
    size_t s = ends[k];
    while (s > 0 && p[s - 1] != '/') s--;
    p[ends[k]] = 0;
    r = perm_stat(dirfd, p, 0x100, &l, &sp);
    p[ends[k]] = '/';
    if (r || sp) return 0;
    if (S_ISLNK(l.mode)) return expand(dirfd, p, ends[k], s, NULL);
    if (!S_ISDIR(l.mode)) return 0;
    if ((r = may(w, &l, 1))) return r;
    kind = dir_kind(&l);
    if (cache) pc_put(hs[k], gen, kind);
  }
  if (!follow) return 0;
  // the last component, followed: a link is protected_symlinks', and its target looked up again (the chain's
  // last link judged too); one found no link remembered, and one let through with its target
  size_t s = n;
  while (s > 0 && p[s - 1] != '/') s--;
  uint64_t hl = cache ? fnv(fnv(ne ? hs[ne - 1] : h0, "\0leaf", 5), p + s, n - s) : 0;
  if (cache && pc_get(hl, gen)) return 0;
  if (cache && lc_get(hl, gen, t)) return splice(p, n, s, t);
  if (perm_stat(dirfd, p, 0x100, &l, &sp) || sp) return 0;
  if (!S_ISLNK(l.mode)) {
    if (cache) pc_put(hl, gen, 1);
    return 0;
  }
  if (kind == 2 && (r = follow_ok(w, dirfd, p, s, &l))) return r;
  if (!expand(dirfd, p, n, s, t)) return 0;
  if (cache) lc_put(hl, gen, t);
  return 1;
}
// Every directory a lookup of gp from dirfd goes through, searchable (x) by w: 0, or -EACCES. Symbolic links
// on the way followed as Linux's walk does (the last component's too, if follow), their targets' directories
// searched too, the trailing ones protected_symlinks'. A lookup that fails on the way is the call's to report
// (0 here); so is a special file's (dockless's /proc), and a 41st link's (ELOOP).
static int search_ok(const struct who *w, int dirfd, const char *gp, int follow) {
  if (!gp[0] || sys_rooted()) return 0;  // (a chrooted process's: searched as its path was walked, sys/chroot.c)
  char p[4096];
  size_t n = strlcpy(p, gp, sizeof p);
  if (n >= sizeof p) return 0;
  if (n > 1 && p[n - 1] == '/') follow = 1;  // ("a/": a followed, and its target, the whole chain, as Linux's)
  for (int links = 0; links <= 40; links++) {
    int r = search_pass(w, dirfd, p, follow);
    if (r <= 0) return r;
  }
  return 0;
}
uint64_t perm_who(int real) {  // who a walk is searched as, hashed
  struct who w;
  who_now(&w, real);
  uint64_t h = fnv(fnv(1469598103934665603ull, &w.u, sizeof w.u), &w.g, sizeof w.g);
  return fnv(fnv(h, w.groups, w.n * sizeof *w.groups), &w.caps, sizeof w.caps);
}
int perm_search(const char *dir, int real) {
  struct who w;
  struct lstat l;
  int sp, r = perm_stat(-100, dir, 0x100, &l, &sp);
  if (r || sp) return r;
  if (!S_ISDIR(l.mode)) return -20;
  who_now(&w, real);
  return may(&w, &l, 1);
}
int perm_link(const char *link, int real) {
  struct who w;
  struct lstat l;
  char p[4096];
  int sp;
  if (perm_stat(-100, link, 0x100, &l, &sp) || sp) return 0;
  who_now(&w, real);
  size_t s = strlcpy(p, link, sizeof p);
  while (s > 0 && p[s - 1] != '/') s--;
  return follow_ok(&w, -100, p, s, &l);
}
// A mount walk searches the logical parent, not the physical backing path's own mount.
int perm_search_mapped(const char *dir, int real, const char *place) {
  struct guest_idmap *old = sys_active_idmap;
  sys_active_idmap = gm_idmap_path_get(place);
  int r = perm_search(dir, real);
  guest_idmap_put(sys_active_idmap);
  sys_active_idmap = old;
  return r;
}
int perm_link_mapped(const char *link, int real, const char *place) {
  struct guest_idmap *old = sys_active_idmap;
  sys_active_idmap = gm_idmap_path_get(place);
  int r = perm_link(link, real);
  guest_idmap_put(sys_active_idmap);
  sys_active_idmap = old;
  return r;
}
// whether call nr may change what is remembered above (an owner, a mode, a path, a link where there was none):
// chmod, chown, rename, unlink and rmdir, symlink and link
int perm_moves(int nr) { return nr == 35 || nr == 36 || nr == 37 || nr == 38 || nr == 276 || (nr >= 52 && nr <= 55); }
// the directory gp's last component is in (followed), into l: 0, or -errno
static int parent_stat(int dirfd, const char *gp, struct lstat *l, int *sp) {
  char p[4096];
  size_t n = strlcpy(p, gp, sizeof p);
  if (n >= sizeof p) return -36;
  while (n > 1 && p[n - 1] == '/') p[--n] = 0;
  char *s = strrchr(p, '/');
  if (!s) return dirfd == -100 ? perm_stat(-100, ".", 0, l, sp) : perm_stat(dirfd, "", 0x1000, l, sp);
  if (s == p) return perm_stat(-100, "/", 0, l, sp);
  *s = 0;
  return perm_stat(dirfd, p, 0, l, sp);
}
// may_create: gp is not there yet (EEXIST the call's), its directory writable and searchable
static int create_ok(const struct who *w, int dirfd, const char *gp, int new_inode) {
  struct lstat l, d;
  int sp;
  if (!perm_stat(dirfd, gp, 0x100, &l, &sp)) return 0;
  if (parent_stat(dirfd, gp, &d, &sp) || sp) return 0;
  if (sys_active_idmap && new_inode) {
    uint32_t u = w->u, g = w->g;
    int r = idmap_creator_ids(&u, &g);
    if (r) return r;
    if ((d.mode & S_ISGID) && d.gid == UINT32_MAX) return -75;
  }
  return may(w, &d, 3);
}
// A pathname bind creates a new socket inode. Check the mapped parent and the creator's
// representability before creating its host address; an existing name is EADDRINUSE.
static int bind_permission(const char *path, struct socket_binding *binding) {
  struct lstat l;
  struct who w;
  int sp, r = perm_stat(-100, path, 0x100, &l, &sp);
  if (!r) return -98;
  if (r != -2) return r;
  if ((r = parent_stat(-100, path, &l, &sp))) return r;
  if (sp) return -95;
  if (!S_ISDIR(l.mode)) return -20;
  who_now(&w, 0);
  if ((r = may(&w, &l, 3))) return r;
  uint32_t u = w.u, g = w.g;
  if ((r = idmap_creator_ids(&u, &g))) return r;
  if (l.mode & S_ISGID) {
    g = guest_idmap_from_vfs(binding->idmap, l.gid, 1);
    if (g == UINT32_MAX) return -75;
  }
  binding->uid = u;
  binding->gid = g;
  binding->parent_dev = l.dev;
  binding->parent_ino = l.ino;
  return 0;
}
int perm_bind_mapped(const char *path, struct socket_binding *binding) {
  struct guest_idmap *old = sys_active_idmap;
  sys_active_idmap = binding->idmap;
  int r = bind_permission(path, binding);
  sys_active_idmap = old;
  return r;
}
// may_delete: gp's directory writable and searchable; in a sticky one, the file's owner, the directory's,
// or CAP_FOWNER (EPERM). d (if given) gets the directory.
static int delete_ok(const struct who *w, int dirfd, const char *gp, struct lstat *dir_out, struct lstat *l) {
  struct lstat d;
  int sp, r;
  if (perm_stat(dirfd, gp, 0x100, l, &sp) || sp) return 1;  // (none there: the call's error)
  if (parent_stat(dirfd, gp, &d, &sp) || sp) return 1;
  if (dir_out) *dir_out = d;
  if ((r = may(w, &d, 3))) return r;
  if ((d.mode & S_ISVTX) && w->u != l->uid && w->u != d.uid && !has(w, C_FOWNER)) return -1;
  return 0;
}
// An overlay entry and its visible parent can be in different physical directories.
int perm_overlay_entry(const struct lstat *parent, const struct lstat *entry, int moving) {
  struct who w;
  who_now(&w, 0);
  int r = may(&w, parent, 3);
  if (r || !entry) return r;
  if ((parent->mode & S_ISVTX) && w.u != entry->uid && w.u != parent->uid && !has(&w, C_FOWNER)) return -1;
  return moving && S_ISDIR(entry->mode) ? may(&w, entry, 2) : 0;
}
// a hard link's source, as Linux's may_linkat with fs.protected_hardlinks (Docker's hosts have it): its
// owner, CAP_FOWNER, or a plain file (no set-ID bit that runs) the caller may read and write
static int link_ok(const struct who *w, const struct lstat *l) {
  if (owner_or(w, l)) return 0;
  int setid = (l->mode & S_ISUID) || (l->mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP);
  return S_ISREG(l->mode) && !setid && !may(w, l, 6) ? 0 : -1;
}

// the call in c, judged before sys/ runs it: 0 to go on, or -errno (EACCES, EPERM). A mode the call
// gives may be changed (chmod's S_ISGID, by one not in the file's group without CAP_FSETID).
int64_t perm_gate(ctx_t *c) {
  uint64_t *x = c->x;
  int nr = (int)x[8];
  switch (nr) {
    case 5: case 6: case 8: case 9: case 11: case 12: case 14: case 15: case 43:  // xattrs by path, statfs
    case 33: case 34: case 35: case 36: case 37: case 38: case 276: case 45: case 48: case 439:
    case 52: case 53: case 54: case 55: case 56: case 78: case 79: case 88: case 264: case 291: break;
    default: return 0;
  }
  struct who w;
  // The merged walk already searched every directory. Deletion and rename are judged against
  // the visible directory in go_dispatch, under the same lock as the whiteout or replacement.
  if (c->args->overlay && (nr == 35 || nr == 38 || nr == 276)) return 0;
  int access = nr == 48 || nr == 439;
  who_now(&w, access && !(nr == 439 && (x[3] & 0x200)));  // (access: the real ids, AT_EACCESS the fs ones)
  struct lstat l, d;
  int sp, r = 0;
  // the lookups: each directory searched, each link followed as protected_symlinks lets it (root's too)
  int fd_only = nr == 52 || nr == 55 || (nr == 54 && !c->args->path[1][0] && (x[4] & 0x1000));
  // sys_chroot_path searched the merged ancestors. The physical parents may have other modes.
  if (!c->args->on_overlay && !sys_active_idmap) switch (nr) {
    case 5: case 6: case 8: case 9: case 11: case 12: case 14: case 15: case 43:  // (the l- ones: the link's own)
      if (nr == 5 || nr == 6 || nr == 14 || nr == 15) {  // (setxattr's and removexattr's arguments first, as Linux copies them)
        char name[257];
        if ((r = sys_xattr_args(nr <= 6, x[1], x[2], x[3], x[4], name, NULL))) break;
      }
      r = x[0] ? search_ok(&w, -100, c->args->path[0], nr != 6 && nr != 9 && nr != 12 && nr != 15) : 0; break;
    case 78: r = x[1] ? search_ok(&w, (int)x[0], c->args->path[1], 0) : 0; break;
    case 79: r = x[1] ? search_ok(&w, (int)x[0], c->args->path[1], !(x[3] & 0x100)) : 0; break;
    case 264: r = search_ok(&w, (int)x[0], c->args->path[1], (x[4] & 0x400) != 0); break;
    case 291: r = x[1] ? search_ok(&w, (int)x[0], c->args->path[1], !(x[2] & 0x100)) : 0; break;
    case 33: case 34: case 35: r = search_ok(&w, (int)x[0], c->args->path[1], 0); break;
    case 36: r = search_ok(&w, (int)x[1], c->args->path[2], 0); break;
    case 37: r = search_ok(&w, (int)x[0], c->args->path[1], (x[4] & 0x400) != 0); if (!r) r = search_ok(&w, (int)x[2], c->args->path[3], 0); break;
    case 38: case 276: r = search_ok(&w, (int)x[0], c->args->path[1], 0); if (!r) r = search_ok(&w, (int)x[2], c->args->path[3], 0); break;
    case 45: r = search_ok(&w, -100, c->args->path[0], 1); break;
    case 48: case 439: r = search_ok(&w, (int)x[0], c->args->path[1], !((nr == 439 ? (int)x[3] : 0) & 0x100)); break;
    case 52: case 53: case 54: case 55: r = fd_only ? 0 : search_ok(&w, (int)x[0], c->args->path[1], nr != 54 || !(x[4] & 0x100)); break;
    case 56: r = search_ok(&w, (int)x[0], c->args->path[1], !(x[2] & 0100000) && (x[2] & 0300) != 0300); break;
    case 88: r = x[1] ? search_ok(&w, (int)x[0], c->args->path[1], !(x[3] & 0x100)) : 0; break;
  }
  if (r) return r;
  // root's usual capabilities (CHOWN, DAC_OVERRIDE, FOWNER, FSETID): nothing more to refuse
  if (!access && !sys_active_idmap && (w.caps & 0x1b) == 0x1b) return 0;
  switch (nr) {
    case 33: case 34: return create_ok(&w, (int)x[0], c->args->path[1], 1);
    case 36: return create_ok(&w, (int)x[1], c->args->path[2], 1);
    case 35: return (r = delete_ok(&w, (int)x[0], c->args->path[1], NULL, &l)) > 0 ? 0 : r;
    case 37: {  // linkat: the source as protected_hardlinks has it, then a new entry
      if (perm_stat((int)x[0], c->args->path[1], (x[4] & 0x400) ? 0 : 0x100, &l, &sp) || sp) return 0;
      if (!perm_stat((int)x[2], c->args->path[3], 0x100, &d, &sp)) return 0;  // (there already: EEXIST)
      return (r = link_ok(&w, &l)) ? r : create_ok(&w, (int)x[2], c->args->path[3], 0);
    }
    case 38: case 276: {  // renameat: the old entry deleted, the new one made (or replaced); a directory
      // moved to another one, itself writable (its "..")
      struct lstat od, nd, nl;
      if ((r = delete_ok(&w, (int)x[0], c->args->path[1], &od, &l))) return r > 0 ? 0 : r;
      r = delete_ok(&w, (int)x[2], c->args->path[3], &nd, &nl);
      if (r < 0) return r;
      if (r > 0) {  // (nothing there: made)
        if (parent_stat((int)x[2], c->args->path[3], &nd, &sp) || sp) return 0;
        if ((r = may(&w, &nd, 3))) return r;
      }
      if (S_ISDIR(l.mode) && (od.dev != nd.dev || od.ino != nd.ino)) return may(&w, &l, 2);
      return 0;
    }
    case 45:  // truncate: write
      return perm_stat(-100, c->args->path[0], 0, &l, &sp) || sp || S_ISDIR(l.mode) ? 0 : may(&w, &l, 2);
    case 48: case 439: {  // faccessat: R_OK, W_OK, X_OK as the ids access asks by (F_OK: the lookup only)
      int dfd = (int)x[0], fl = nr == 439 ? (int)x[3] : 0;
      if (perm_stat(dfd, c->args->path[1], (fl & 0x100) | (fl & 0x1000), &l, &sp) || sp) return 0;
      return may(&w, &l, (int)x[2] & 7);
    }
    case 52: case 53: case 54: case 55: {  // chmod, chown: the owner's (CAP_FOWNER), chown's CAP_CHOWN's
      int dfd = (int)x[0];
      if (fd_only ? perm_stat(dfd, "", 0x1000, &l, &sp) : perm_stat(dfd, c->args->path[1], nr == 54 ? (int)(x[4] & 0x100) : 0, &l, &sp)) return 0;
      if (sp) return 0;
      if (nr == 52 || nr == 53) {
        if (!owner_or(&w, &l)) return -1;
        uint64_t *m = &x[nr == 52 ? 1 : 2];
        if ((*m & S_ISGID) && !in_group(&w, l.gid) && !((w.caps >> CAP_FSETID) & 1)) *m &= ~(uint64_t)S_ISGID;
        return 0;
      }
      uint32_t nu = (uint32_t)(nr == 55 ? x[1] : x[2]), ng = (uint32_t)(nr == 55 ? x[2] : x[3]);
      if (has(&w, C_CHOWN)) return 0;
      if (nu != (uint32_t)-1 && !(w.u == l.uid && nu == l.uid)) return -1;
      if (ng != (uint32_t)-1 && !(w.u == l.uid && (ng == l.gid || in_group(&w, ng)))) return -1;
      return 0;
    }
    case 56: {  // openat: what the file is opened for (O_TRUNC writes), or (O_CREAT) a new entry
      int dfd = (int)x[0], fl = (int)x[2];
      const char *gp = c->args->path[1];
      if (fl & 010000000) return 0;  // O_PATH: none
      int excl = (fl & 0300) == 0300;
      r = perm_stat(dfd, gp, (fl & 0100000) || excl ? 0x100 : 0, &l, &sp);
      if (r == -2 && (fl & 0100)) return create_ok(&w, dfd, gp, 1);
      if (r || sp || excl || S_ISLNK(l.mode)) return 0;  // (O_NOFOLLOW's link, O_EXCL's file: the call's errors)
      if (sys_active_idmap && (fl & 020000000) && S_ISDIR(l.mode)) {
        uint32_t u = w.u, g = w.g;
        int e = idmap_creator_ids(&u, &g);
        if (e) return e;
        if ((l.mode & S_ISGID) && l.gid == UINT32_MAX) return -75;
        return may(&w, &l, 3);
      }
      int acc = fl & 3, mask = acc == 0 ? 4 : acc == 1 ? 2 : 6;
      if (fl & 01000) mask |= 2;
      if (S_ISDIR(l.mode) && (mask & 2)) return 0;  // (EISDIR, the call's)
      if ((r = may(&w, &l, mask))) return r;
      return (fl & 01000000) && !owner_or(&w, &l) ? -1 : 0;  // O_NOATIME: the owner's (CAP_FOWNER), else EPERM
    }
    case 88: {  // utimensat: now (both UTIME_NOW, or no times) the owner's or a writer's; other times the owner's
      int dfd = (int)x[0], fl = (int)x[3];
      if (x[1] ? perm_stat(dfd, c->args->path[1], fl & 0x100, &l, &sp) : perm_stat(dfd, "", 0x1000, &l, &sp)) return 0;
      if (sp || owner_or(&w, &l)) return 0;
      const int64_t *t = x[2] ? c->args->times : NULL;
      const int64_t now = (1l << 30) - 1, omit = (1l << 30) - 2;
      if (t && t[1] == omit && t[3] == omit) return 0;
      if (!t || (t[1] == now && t[3] == now)) return may(&w, &l, 2);
      return -1;
    }
  }
  return 0;
}

// inotify_add_watch (vm/inotify.c's, its descriptor found an inotify one): path read, the directories on the
// way searched (IN_DONT_FOLLOW: the last link not followed)
int perm_watch(const char *path, uint32_t mask) {
  struct who w;
  who_now(&w, 0);
  int follow = !(mask & 0x02000000), sp, r = sys_active_idmap ? 0 : search_ok(&w, -100, path, follow);
  if (r || (!sys_active_idmap && (w.caps & 0x1b) == 0x1b)) return r;
  struct lstat l;
  return perm_stat(-100, path, follow ? 0 : 0x100, &l, &sp) || sp ? 0 : may(&w, &l, 4);
}
// connecting or sending to a socket by its file: the directories on the way searched, write permission on it
int perm_connect(const char *path) {
  struct who w;
  who_now(&w, 0);
  int sp, r = sys_active_idmap ? 0 : search_ok(&w, -100, path, 1);
  if (r) return r;
  struct lstat l;
  return perm_stat(-100, path, 0, &l, &sp) || sp ? 0 : may(&w, &l, 2);
}
int perm_connect_mapped(const char *path, const char *place) {
  struct guest_idmap *old = sys_active_idmap;
  sys_active_idmap = gm_idmap_path_get(place);
  int r = perm_connect(path);
  guest_idmap_put(sys_active_idmap);
  sys_active_idmap = old;
  return r;
}
int perm_watch_mapped(const char *path, uint32_t mask, const char *place) {
  struct guest_idmap *old = sys_active_idmap;
  sys_active_idmap = gm_idmap_path_get(place);
  int r = perm_watch(path, mask);
  guest_idmap_put(sys_active_idmap);
  sys_active_idmap = old;
  return r;
}
// reading a file's user.* extended attribute: the caller's read permission on it (0 or -EACCES)
int perm_read(const struct lstat *l) {
  struct lstat visible = *l; idmap_stat_to_vfs(&visible); l = &visible;
  struct who w;
  who_now(&w, 0);
  return may(&w, l, 4);
}
// setting or removing a file's extended attribute name: Linux's xattr_permission for a write (trusted.* CAP_SYS_ADMIN's;
// user.* only on a regular file or a directory, a sticky directory's its owner's or CAP_FOWNER's, and with write
// permission, as a name of no namespace), then commoncap's (security.capability CAP_SETFCAP's, another security.*
// CAP_SYS_ADMIN's) and ntfs-3g's (system.ntfs_* the owner's or CAP_FOWNER's): 0, -EPERM or -EACCES
int perm_xattr_write(const struct lstat *l, const char *name) {
  struct lstat visible = *l; idmap_stat_to_vfs(&visible); l = &visible;
  struct who w;
  who_now(&w, 0);
  if (!strncmp(name, "security.", 9)) return has(&w, strcmp(name, "security.capability") ? 21 : 31) ? 0 : -1;
  if (!strncmp(name, "system.", 7)) return strncmp(name, "system.ntfs_", 12) || owner_or(&w, l) ? 0 : -1;
  if (!strncmp(name, "trusted.", 8)) return has(&w, 21) ? 0 : -1;
  if (!strncmp(name, "user.", 5)) {
    if (!S_ISREG(l->mode) && !S_ISDIR(l->mode)) return -1;
    if (S_ISDIR(l->mode) && (l->mode & S_ISVTX) && !owner_or(&w, l)) return -1;
  }
  return may(&w, l, 2);
}
// exec: the caller's x on the program (root's CAP_DAC_OVERRIDE only with some x bit), each directory on
// the way searchable (path: none for a descriptor's file)
int perm_exec(const char *path, uint32_t mode, uint32_t uid, uint32_t gid) {
  struct who w;
  who_now(&w, 0);
  int r = path ? search_ok(&w, -100, path, 1) : 0;
  struct lstat l = {.mode = mode, .uid = uid, .gid = gid};
  return r ? r : may(&w, &l, 1);
}
// chdir (a path) and fchdir (a descriptor, path NULL): the directory searchable, and those on the way
int perm_chdir(const char *path, int fd) {
  struct who w;
  who_now(&w, 0);
  struct lstat l;
  int sp, r = path && !sys_active_idmap ? search_ok(&w, -100, path, 1) : 0;
  if (r) return r;
  if (path ? perm_stat(-100, path, 0, &l, &sp) : perm_stat(fd, "", 0x1000, &l, &sp)) return 0;
  return sp || !S_ISDIR(l.mode) ? 0 : may(&w, &l, 1);
}

int perm_chdir_mapped(const char *path, int fd, const char *place) {
  struct guest_idmap *old = sys_active_idmap;
  sys_active_idmap = fd >= 0 ? gm_idmap_fd_get(fd) : gm_idmap_path_get(place);
  int r = perm_chdir(path, fd);
  guest_idmap_put(sys_active_idmap);
  sys_active_idmap = old;
  return r;
}

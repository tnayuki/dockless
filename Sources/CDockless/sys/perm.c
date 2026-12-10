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
  if (has(w, C_DAC_OVERRIDE) && (dir || !(mask & 1) || (m & 0111))) return 0;
  if (has(w, C_DAC_READ_SEARCH) && !(mask & 2) && (dir || !(mask & 1))) return 0;
  return -13;
}
static int owner_or(const struct who *w, const struct lstat *l) { return w->u == l->uid || has(w, C_FOWNER); }

// Lookups found searchable, remembered: one word per entry, a hash of who looked (ids and groups) and the
// path gone through, mixed with the generation of owners, modes and paths (sys_perm_gen: a chmod, a
// chown, a rename or a removal, in any engine on the root, starts a new one). An entry says every directory
// up to and including that prefix is searchable; from the working directory, those from there on only.
// (A change made on the Mac to a bind mount's directory is not seen until the next one.)
#define PC_SIZE 4096
static uint64_t pcache[PC_SIZE];
static uint64_t fnv(uint64_t h, const void *s, size_t n) {
  for (size_t i = 0; i < n; i++) h = (h ^ ((const uint8_t *)s)[i]) * 1099511628211ull;
  return h;
}
static uint64_t pc_word(uint64_t h, uint32_t gen) { return (h ^ ((uint64_t)gen * 0x9E3779B97F4A7C15ull)) | 1; }
static int pc_has(uint64_t h, uint32_t gen) { return __atomic_load_n(&pcache[h & (PC_SIZE - 1)], __ATOMIC_ACQUIRE) == pc_word(h, gen); }
static void pc_put(uint64_t h, uint32_t gen) { __atomic_store_n(&pcache[h & (PC_SIZE - 1)], pc_word(h, gen), __ATOMIC_RELEASE); }

// p's component from start to end a symbolic link: p rewritten to the link's target followed by what came
// after it (an absolute target: from the root; else from the link's directory): 1, or 0 (none, or too long:
// the call's to report)
static int expand(int dirfd, char *p, size_t end, size_t start) {
  char t[4096], q[4096];
  char c = p[end];
  p[end] = 0;
  int n = sys_readlink_at(dirfd, p, t, sizeof t - 1);
  p[end] = c;
  if (n <= 0) return 0;
  t[n] = 0;
  int w = t[0] == '/' ? snprintf(q, sizeof q, "%s%s", t, p + end)
                      : snprintf(q, sizeof q, "%.*s%s%s", (int)start, p, t, p + end);
  if (w < 0 || (size_t)w >= sizeof q) return 0;
  memcpy(p, q, (size_t)w + 1);
  return 1;
}
// One pass of search_ok's on p: 0 (each directory searchable, or a lookup failing: the call's), -EACCES,
// or 1 (a symbolic link on the way, or the last component one that is followed: p rewritten, to look again)
static int search_pass(const struct who *w, int dirfd, char *p, int follow) {
  size_t n = strlen(p);
  while (n > 1 && p[n - 1] == '/') { p[--n] = 0; follow = 1; }  // ("a/b/": b the last, followed)
  size_t ends[256];  // the prefixes gone through: p[0..ends[k]), each a directory
  int ne = 0;
  for (size_t i = 1; i < n && ne < 256; i++) {
    if (p[i] != '/' || p[i - 1] == '/') continue;
    size_t s = i;
    while (s > 0 && p[s - 1] != '/') s--;
    if (i - s == 1 && p[s] == '.') continue;  // (".": the directory already searched)
    ends[ne++] = i;
  }
  // (remembered for a lookup from the root, or from a working directory whose guest path is known)
  int cache = p[0] == '/' || (dirfd == -100 && dkl_gcwd && dkl_gcwd[0] == '/');
  uint32_t gen = cache ? sys_perm_gen() : 0;
  uint64_t h0 = fnv(1469598103934665603ull, &w->u, sizeof w->u), hs[256];
  h0 = fnv(fnv(h0, &w->g, sizeof w->g), w->groups, w->n * sizeof *w->groups);
  if (cache && p[0] != '/') h0 = fnv(fnv(h0, "rel:", 4), dkl_gcwd, strlen(dkl_gcwd));
  for (int k = 0; k < ne; k++) hs[k] = fnv(k ? hs[k - 1] : h0, p + (k ? ends[k - 1] : 0), ends[k] - (k ? ends[k - 1] : 0));
  int from = -1;  // the first prefix still to look at (-1: the start's own directory too)
  for (int k = ne - 1; cache && k >= -1 && from < 0; k--) if (pc_has(k < 0 ? h0 : hs[k], gen)) from = k + 1;
  struct lstat l;
  int sp, r;
  if (from < 0) {
    r = p[0] == '/' ? sys_stat_at(-100, "/", 0, &l, &sp) : dirfd == -100 ? sys_stat_at(-100, ".", 0, &l, &sp) : sys_stat_at(dirfd, "", 0x1000, &l, &sp);
    if (r || sp || !S_ISDIR(l.mode)) return 0;
    if ((r = may(w, &l, 1))) return r;
    if (cache) pc_put(h0, gen);
    from = 0;
  }
  // (each prefix looked at as it is, not followed: a link on the way has its target's directories searched)
  for (int k = from; k < ne; k++) {
    size_t s = ends[k];
    while (s > 0 && p[s - 1] != '/') s--;
    p[ends[k]] = 0;
    r = sys_stat_at(dirfd, p, 0x100, &l, &sp);
    p[ends[k]] = '/';
    if (r || sp) return 0;
    if (S_ISLNK(l.mode)) return expand(dirfd, p, ends[k], s);
    if (!S_ISDIR(l.mode)) return 0;
    if ((r = may(w, &l, 1))) return r;
    if (cache) pc_put(hs[k], gen);
  }
  if (!follow) return 0;
  size_t s = n;
  while (s > 0 && p[s - 1] != '/') s--;
  if (sys_stat_at(dirfd, p, 0x100, &l, &sp) || sp || !S_ISLNK(l.mode)) return 0;
  return expand(dirfd, p, n, s);
}
// Every directory a lookup of gp from dirfd goes through, searchable (x) by w: 0, or -EACCES. Symbolic links
// on the way followed as Linux's walk does (the last component's too, if follow), their targets' directories
// searched too. A lookup that fails on the way is the call's to report (0 here); so is a special file's
// (dockless's /proc), and a 41st link's (ELOOP).
static int search_ok(const struct who *w, int dirfd, const char *gp, int follow) {
  if (has(w, C_DAC_OVERRIDE) || has(w, C_DAC_READ_SEARCH) || !gp[0]) return 0;
  char p[4096];
  if (strlcpy(p, gp, sizeof p) >= sizeof p) return 0;
  for (int links = 0; links <= 40; links++) {
    int r = search_pass(w, dirfd, p, follow);
    if (r <= 0) return r;
  }
  return 0;
}
// whether call nr may change what is remembered above (an owner, a mode, a path): chmod, chown, rename,
// unlink and rmdir
int perm_moves(int nr) { return nr == 35 || nr == 38 || nr == 276 || (nr >= 52 && nr <= 55); }
// the directory gp's last component is in (followed), into l: 0, or -errno
static int parent_stat(int dirfd, const char *gp, struct lstat *l, int *sp) {
  char p[4096];
  size_t n = strlcpy(p, gp, sizeof p);
  if (n >= sizeof p) return -36;
  while (n > 1 && p[n - 1] == '/') p[--n] = 0;
  char *s = strrchr(p, '/');
  if (!s) return dirfd == -100 ? sys_stat_at(-100, ".", 0, l, sp) : sys_stat_at(dirfd, "", 0x1000, l, sp);
  if (s == p) return sys_stat_at(-100, "/", 0, l, sp);
  *s = 0;
  return sys_stat_at(dirfd, p, 0, l, sp);
}
// may_create: gp is not there yet (EEXIST the call's), its directory writable and searchable
static int create_ok(const struct who *w, int dirfd, const char *gp) {
  struct lstat l, d;
  int sp;
  if (!sys_stat_at(dirfd, gp, 0x100, &l, &sp)) return 0;
  if (parent_stat(dirfd, gp, &d, &sp) || sp) return 0;
  return may(w, &d, 3);
}
// may_delete: gp's directory writable and searchable; in a sticky one, the file's owner, the directory's,
// or CAP_FOWNER (EPERM). d (if given) gets the directory.
static int delete_ok(const struct who *w, int dirfd, const char *gp, struct lstat *dir_out, struct lstat *l) {
  struct lstat d;
  int sp, r;
  if (sys_stat_at(dirfd, gp, 0x100, l, &sp) || sp) return 1;  // (none there: the call's error)
  if (parent_stat(dirfd, gp, &d, &sp) || sp) return 1;
  if (dir_out) *dir_out = d;
  if ((r = may(w, &d, 3))) return r;
  if ((d.mode & S_ISVTX) && w->u != l->uid && w->u != d.uid && !has(w, C_FOWNER)) return -1;
  return 0;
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
    case 52: case 53: case 54: case 55: case 56: case 78: case 79: case 88: case 291: break;
    default: return 0;
  }
  struct who w;
  int access = nr == 48 || nr == 439;
  who_now(&w, access && !(nr == 439 && (x[3] & 0x200)));  // (access: the real ids, AT_EACCESS the fs ones)
  // root's usual capabilities (CHOWN, DAC_OVERRIDE, FOWNER, FSETID): nothing to refuse
  if (!access && (w.caps & 0x1b) == 0x1b) return 0;
#define GP(v) ((const char *)gx(v))
  struct lstat l, d;
  int sp, r;
  switch (nr) {
    case 5: case 6: case 8: case 9: case 11: case 12: case 14: case 15: case 43:  // (the l- ones: the link's own)
      return x[0] ? search_ok(&w, -100, GP(x[0]), nr != 6 && nr != 9 && nr != 12 && nr != 15) : 0;
    case 78: return x[1] ? search_ok(&w, (int)x[0], GP(x[1]), 0) : 0;
    case 79: return x[1] ? search_ok(&w, (int)x[0], GP(x[1]), !(x[3] & 0x100)) : 0;
    case 291: return x[1] ? search_ok(&w, (int)x[0], GP(x[1]), !(x[2] & 0x100)) : 0;
    case 33: case 34: return (r = search_ok(&w, (int)x[0], GP(x[1]), 0)) ? r : create_ok(&w, (int)x[0], GP(x[1]));
    case 36: return (r = search_ok(&w, (int)x[1], GP(x[2]), 0)) ? r : create_ok(&w, (int)x[1], GP(x[2]));
    case 35: return (r = search_ok(&w, (int)x[0], GP(x[1]), 0)) ? r : (r = delete_ok(&w, (int)x[0], GP(x[1]), NULL, &l)) > 0 ? 0 : r;
    case 37: {  // linkat: the source as protected_hardlinks has it, then a new entry
      if ((r = search_ok(&w, (int)x[0], GP(x[1]), (x[4] & 0x400) != 0)) || (r = search_ok(&w, (int)x[2], GP(x[3]), 0))) return r;
      if (sys_stat_at((int)x[0], GP(x[1]), (x[4] & 0x400) ? 0 : 0x100, &l, &sp) || sp) return 0;
      if (!sys_stat_at((int)x[2], GP(x[3]), 0x100, &d, &sp)) return 0;  // (there already: EEXIST)
      return (r = link_ok(&w, &l)) ? r : create_ok(&w, (int)x[2], GP(x[3]));
    }
    case 38: case 276: {  // renameat: the old entry deleted, the new one made (or replaced); a directory
      // moved to another one, itself writable (its "..")
      if ((r = search_ok(&w, (int)x[0], GP(x[1]), 0)) || (r = search_ok(&w, (int)x[2], GP(x[3]), 0))) return r;
      struct lstat od, nd, nl;
      if ((r = delete_ok(&w, (int)x[0], GP(x[1]), &od, &l))) return r > 0 ? 0 : r;
      r = delete_ok(&w, (int)x[2], GP(x[3]), &nd, &nl);
      if (r < 0) return r;
      if (r > 0) {  // (nothing there: made)
        if (parent_stat((int)x[2], GP(x[3]), &nd, &sp) || sp) return 0;
        if ((r = may(&w, &nd, 3))) return r;
      }
      if (S_ISDIR(l.mode) && (od.dev != nd.dev || od.ino != nd.ino)) return may(&w, &l, 2);
      return 0;
    }
    case 45:  // truncate: write
      if ((r = search_ok(&w, -100, GP(x[0]), 1))) return r;
      return sys_stat_at(-100, GP(x[0]), 0, &l, &sp) || sp || S_ISDIR(l.mode) ? 0 : may(&w, &l, 2);
    case 48: case 439: {  // faccessat: R_OK, W_OK, X_OK as the ids access asks by (F_OK: the lookup only)
      int dfd = (int)x[0], fl = nr == 439 ? (int)x[3] : 0;
      if ((r = search_ok(&w, dfd, GP(x[1]), !(fl & 0x100)))) return r;
      if (sys_stat_at(dfd, GP(x[1]), (fl & 0x100) | (fl & 0x1000), &l, &sp) || sp) return 0;
      return may(&w, &l, (int)x[2] & 7);
    }
    case 52: case 53: case 54: case 55: {  // chmod, chown: the owner's (CAP_FOWNER), chown's CAP_CHOWN's
      int fd_only = nr == 52 || nr == 55 || (nr == 54 && !GP(x[1])[0] && (x[4] & 0x1000));
      int dfd = (int)x[0];
      if (!fd_only && (r = search_ok(&w, dfd, GP(x[1]), nr != 54 || !(x[4] & 0x100)))) return r;
      if (fd_only ? sys_stat_at(dfd, "", 0x1000, &l, &sp) : sys_stat_at(dfd, GP(x[1]), nr == 54 ? (int)(x[4] & 0x100) : 0, &l, &sp)) return 0;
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
      const char *gp = GP(x[1]);
      if ((r = search_ok(&w, dfd, gp, !(fl & 0100000) && (fl & 0300) != 0300))) return r;
      if (fl & 010000000) return 0;  // O_PATH: none
      int excl = (fl & 0300) == 0300;
      r = sys_stat_at(dfd, gp, (fl & 0100000) || excl ? 0x100 : 0, &l, &sp);
      if (r == -2 && (fl & 0100)) return create_ok(&w, dfd, gp);
      if (r || sp || excl || S_ISLNK(l.mode)) return 0;  // (O_NOFOLLOW's link, O_EXCL's file: the call's errors)
      int acc = fl & 3, mask = acc == 0 ? 4 : acc == 1 ? 2 : 6;
      if (fl & 01000) mask |= 2;
      if (S_ISDIR(l.mode) && (mask & 2)) return 0;  // (EISDIR, the call's)
      return may(&w, &l, mask);
    }
    case 88: {  // utimensat: now (both UTIME_NOW, or no times) the owner's or a writer's; other times the owner's
      int dfd = (int)x[0], fl = (int)x[3];
      if (x[1] && (r = search_ok(&w, dfd, GP(x[1]), !(fl & 0x100)))) return r;
      if (x[1] ? sys_stat_at(dfd, GP(x[1]), fl & 0x100, &l, &sp) : sys_stat_at(dfd, "", 0x1000, &l, &sp)) return 0;
      if (sp || owner_or(&w, &l)) return 0;
      const int64_t *t = x[2] ? (const int64_t *)gx(x[2]) : NULL;
      const int64_t now = (1l << 30) - 1, omit = (1l << 30) - 2;
      if (t && t[1] == omit && t[3] == omit) return 0;
      if (!t || (t[1] == now && t[3] == now)) return may(&w, &l, 2);
      return -1;
    }
  }
  return 0;
#undef GP
}

// inotify_add_watch (vm/inotify.c's, its descriptor found an inotify one): path read, the directories on the
// way searched (IN_DONT_FOLLOW: the last link not followed)
int perm_watch(const char *path, uint32_t mask) {
  struct who w;
  who_now(&w, 0);
  if ((w.caps & 0x1b) == 0x1b) return 0;
  int follow = !(mask & 0x02000000), sp, r = search_ok(&w, -100, path, follow);
  if (r) return r;
  struct lstat l;
  return sys_stat_at(-100, path, follow ? 0 : 0x100, &l, &sp) || sp ? 0 : may(&w, &l, 4);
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
  int sp, r = path ? search_ok(&w, -100, path, 1) : 0;
  if (r) return r;
  if (path ? sys_stat_at(-100, path, 0, &l, &sp) : sys_stat_at(fd, "", 0x1000, &l, &sp)) return 0;
  return sp || !S_ISDIR(l.mode) ? 0 : may(&w, &l, 1);
}

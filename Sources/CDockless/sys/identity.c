// Identities and ownership: the guest's uids and gids, and the owner and mode dockless records beside a
// file in extended attributes (and remembers by ctime), turned into Linux stat structures.
#include "sys.h"

static void ids_spec(char *out, size_t n);
static int dk_xattrs(const struct stat *st, const char *path, int fd);
static int dk_xattrs_list(const char *path, int fd);
static void host_ids_init(void);
static void guest_owner_m(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g, int have);
static int needs_record(mode_t m, int dir);
static mode_t host_mode(mode_t m, int dir);
static uint32_t guest_mode_m(const struct stat *st, const char *path, int fd, int have);

// guest identities (see below); in a VM each process has its own set (dkl_ids_cur)
struct dkl_ids ids_global;
__thread struct dkl_ids *dkl_ids_cur;
static struct dkl_caps caps_global;  // (sys/ without a VM: the one thread's; CAPS in sys.h)
__thread struct dkl_caps *dkl_caps_cur;
struct dkl_ids *sys_ids(void) { return &ids_global; }
static struct dkl_pflags pflags_global;
__thread struct dkl_pflags *dkl_pflags_cur;
struct dkl_pflags *ids_pflags(void) { return dkl_pflags_cur ? dkl_pflags_cur : &pflags_global; }
struct dkl_caps *ids_caps_cur(void) { return CAPS; }  // the calling thread's (sys/ without a VM: its own)
// whether the calling thread has a capability effective
int ids_cap(int cap) {
  pthread_mutex_lock(&dkl_ids_mu);
  int r = dkl_cap(CAPS, cap);
  pthread_mutex_unlock(&dkl_ids_mu);
  return r;
}
struct dkl_caps *sys_caps(void) { return &caps_global; }

void sys_set_ids(const char *spec) {
  sscanf(spec, "%u:%u:%u:%u:%u:%u", &ruid, &euid, &suid, &rgid, &egid, &sgid);
  fsuid = euid; fsgid = egid;
  __atomic_store_n(&ids_pflags()->undumpable, 0, __ATOMIC_RELAXED);  // (dumpable again, as after an exec)
  ids_exec_caps(IDS, CAPS);  // (the first process's, as an exec gives them)
}
// (sorted, as Linux's set_groups keeps them; duplicates kept)
static void groups_sort(uint32_t *g, uint32_t n) {
  for (uint32_t i = 1; i < n; i++)
    for (uint32_t j = i; j && g[j - 1] > g[j]; j--) { uint32_t t = g[j]; g[j] = g[j - 1]; g[j - 1] = t; }
}
// the supplementary groups, "g1,g2,..." (as Docker gives a container's first process: its user's from
// /etc/group, and --group-add's)
void sys_set_groups(const char *list) {
  struct dkl_ids *id = IDS;
  id->ngroups = 0;
  for (const char *p = list; *p && id->ngroups < DKL_NGROUPS;) {
    char *end;
    unsigned long g = strtoul(p, &end, 10);
    if (end == p) break;
    id->groups[id->ngroups++] = (uint32_t)g;
    p = *end == ',' ? end + 1 : end;
  }
  groups_sort(id->groups, id->ngroups);
}
int64_t ids_getgroups(int n, uint32_t *out) {
  pthread_mutex_lock(&dkl_ids_mu);
  int64_t r = IDS->ngroups;
  if (n < 0 || (n && n < r)) r = -22;
  else if (n) memcpy(out, IDS->groups, (size_t)r * sizeof *out);
  pthread_mutex_unlock(&dkl_ids_mu);
  return r;
}
// (CAP_SETGID effective, as Linux asks; the process's own, kept across fork and exec)
int64_t ids_setgroups(int n, const uint32_t *in) {
  if (n < 0 || n > DKL_NGROUPS) return n < 0 || n > 65536 ? -22 : -12;
  pthread_mutex_lock(&dkl_ids_mu);
  int64_t r = dkl_cap(CAPS, 6) ? 0 : -1;
  if (!r) { IDS->ngroups = (uint32_t)n; memcpy(IDS->groups, in, (size_t)n * sizeof *in); groups_sort(IDS->groups, IDS->ngroups); }
  pthread_mutex_unlock(&dkl_ids_mu);
  return r;
}
// Capabilities, as Linux's root has them (no file capabilities, no securebits): an exec gives a program
// every one permitted if its real or effective uid is 0, effective if the effective one is, none otherwise
// (the inheritable kept, none of a file's to take them); setuid and its kin drop them as root leaves.
// (SECBIT_NOROOT set: uid 0 gives none. SECBIT_KEEP_CAPS goes with the exec, as Linux's.)
// Root's permitted are those the bounding set has, and the inheritable; anyone else's (root's too under
// SECBIT_NOROOT), the ambient ones, effective too. The ambient set goes for root and for a set-ID program.
void ids_exec_caps(const struct dkl_ids *id, struct dkl_caps *c) {
  int root = !((id->r_uid && id->e_uid) || (c->securebits & SECBIT_NOROOT));
  int setid = id->e_uid != id->r_uid || id->e_gid != id->r_gid;
  if (root || setid) c->amb = 0;
  uint64_t prm = root ? ((CAP_ALL & ~c->nobnd) | c->inh) & CAP_ALL : c->amb & CAP_ALL;
  uint64_t eff = root ? (id->e_uid ? 0 : prm) : c->amb & CAP_ALL;
  c->noprm = CAP_ALL & ~prm;
  c->noeff = CAP_ALL & ~eff;
  c->securebits &= ~SECBIT_KEEP_CAPS;
}
// the bounding set, as Docker gives a container's first process: what an exec may give root
void sys_set_caps(uint64_t bnd) {
  caps_global.nobnd = CAP_ALL & ~bnd;
  ids_exec_caps(IDS, &caps_global);
}
// CAP_CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID, LINUX_IMMUTABLE, MKNOD, MAC_OVERRIDE: what an fs
// uid of 0 has effective
#define CAP_FS 0x10800021full
// (dkl_ids_mu held) a thread's after a change of the uids (moved: r, e, s and fs before, then after), as
// Linux's cap_task_fix_setuid: all three left root (none 0 now, one was): none permitted, none effective; the
// effective one left root: none effective; come to it: those permitted. setfsuid alone: the fs ones dropped
// leaving 0, raised (as permitted) coming to it.
// SECBIT_NO_SETUID_FIXUP set: none of this; SECBIT_KEEP_CAPS (PR_SET_KEEPCAPS): those permitted kept as the
// three leave root (the effective ones still gone with the effective uid).
static void caps_fix(struct dkl_caps *c, int fs_only, const uint32_t m[8]) {
  uint32_t r0 = m[0], e0 = m[1], s0 = m[2], fs0 = m[3], r1 = m[4], e1 = m[5], s1 = m[6], fs1 = m[7];
  if (c->securebits & SECBIT_NO_SETUID_FIXUP) return;
  uint64_t prm = CAP_ALL & ~c->noprm, eff = CAP_ALL & ~c->noeff;
  if (fs_only) {
    if (!fs0 && fs1) eff &= ~CAP_FS;
    if (fs0 && !fs1) eff |= prm & CAP_FS;
  } else {
    if ((!r0 || !e0 || !s0) && r1 && e1 && s1) { c->amb = 0; if (!(c->securebits & SECBIT_KEEP_CAPS)) prm = eff = 0; }
    if (!e0 && e1) eff = 0;
    if (e0 && !e1) eff = prm;
  }
  c->noprm = CAP_ALL & ~prm; c->noeff = CAP_ALL & ~eff;
  c->amb &= prm;  // (an ambient one stays only while permitted)
}
// prctl: PR_GET_KEEPCAPS (7) and PR_SET_KEEPCAPS (8, 0 or 1; EPERM with its lock set), PR_GET_SECUREBITS (27)
// and PR_SET_SECUREBITS (28: CAP_SETPCAP's, no locked bit changed nor lock taken off, none Linux 6.8 has not:
// EPERM), PR_CAPBSET_READ (23) and PR_CAPBSET_DROP (24: CAP_SETPCAP's), PR_CAP_AMBIENT (47: IS_SET, RAISE of one
// permitted and inheritable, LOWER, CLEAR_ALL), the calling thread's, as Linux's cap_task_prctl
int64_t ids_prctl_caps(int option, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
  pthread_mutex_lock(&dkl_ids_mu);
  struct dkl_caps *c = CAPS;
  uint32_t old = c->securebits, locks = old & SECBIT_ALL_LOCKS;
  int64_t r = 0;
  switch (option) {
    case 7: r = (old & SECBIT_KEEP_CAPS) != 0; break;
    case 8:
      if (a2 > 1) r = -EINVAL;
      else if (old & SECBIT_KEEP_CAPS_LOCKED) r = -EPERM;
      else c->securebits = a2 ? old | SECBIT_KEEP_CAPS : old & ~SECBIT_KEEP_CAPS;
      break;
    case 27: r = old; break;
    case 23: r = a2 > 40 ? -EINVAL : !((c->nobnd >> a2) & 1); break;
    case 24:
      if (!dkl_cap(c, 8)) r = -EPERM;
      else if (a2 > 40) r = -EINVAL;
      else c->nobnd |= 1ull << a2;
      break;
    case 47: {
      uint64_t bit = a3 <= 40 ? 1ull << a3 : 0;
      if (a4 || a5 || (a2 == 4 && a3)) { r = -EINVAL; break; }
      if (a2 == 4) { c->amb = 0; break; }
      if (a2 < 1 || a2 > 3 || !bit) { r = -EINVAL; break; }
      if (a2 == 1) r = (c->amb & bit) != 0;
      else if (a2 == 3) c->amb &= ~bit;
      else if (!(bit & CAP_ALL & ~c->noprm) || !(bit & c->inh) || (c->securebits & SECBIT_NO_CAP_AMBIENT_RAISE)) r = -EPERM;
      else c->amb |= bit;
      break;
    }
    case 28:
      if (((locks >> 1) & (old ^ a2)) || (locks & ~a2) || (a2 & ~(uint64_t)(SECBIT_ALL_LOCKS | SECBIT_ALL_BITS)) || !dkl_cap(c, 8)) r = -EPERM;
      else c->securebits = (uint32_t)a2;
      break;
  }
  pthread_mutex_unlock(&dkl_ids_mu);
  return r;
}
// capget (a thread's: c, or the calling one's) and capset (the calling thread's, as Linux lets a thread change
// its own: none permitted that was not, none effective that is not permitted, none inheritable that was
// neither, but with CAP_SETPCAP effective)
void ids_caps_bnd(const struct dkl_caps *c, uint64_t *nobnd, uint64_t *amb) {
  pthread_mutex_lock(&dkl_ids_mu);
  if (!c) c = CAPS;
  *nobnd = c->nobnd; *amb = c->amb;
  pthread_mutex_unlock(&dkl_ids_mu);
}
void ids_caps(const struct dkl_caps *c, uint64_t *eff, uint64_t *prm, uint64_t *inh) {
  pthread_mutex_lock(&dkl_ids_mu);
  if (!c) c = CAPS;
  *eff = CAP_ALL & ~c->noeff; *prm = CAP_ALL & ~c->noprm; *inh = c->inh;
  pthread_mutex_unlock(&dkl_ids_mu);
}
int64_t ids_capset(uint64_t eff, uint64_t prm, uint64_t inh) {
  pthread_mutex_lock(&dkl_ids_mu);
  struct dkl_caps *c = CAPS;
  uint64_t p0 = CAP_ALL & ~c->noprm, e0 = CAP_ALL & ~c->noeff;
  int setpcap = (e0 >> 8) & 1;
  int64_t r = (prm & ~p0) || (eff & ~prm) || (!setpcap && (inh & ~(c->inh | p0))) || ((eff | prm | inh) & ~CAP_ALL) ? -1 : 0;
  if (!r) { c->noprm = CAP_ALL & ~prm; c->noeff = CAP_ALL & ~eff; c->inh = inh; c->amb &= prm & inh; }
  pthread_mutex_unlock(&dkl_ids_mu);
  return r;
}
// setuid and its kin (their numbers), as Linux lets them change the ids: one with CAP_SETUID effective (the
// uids) or CAP_SETGID (the gids), as root has them, to anything; another only among the ids it has. A process's threads share
// its ids here: one call at a time, each checking and changing one state of them. The fs ids follow the
// effective ones but by setfsuid and setfsgid.
pthread_mutex_t dkl_ids_mu = PTHREAD_MUTEX_INITIALIZER;  // (a copy of them taken under it too: vm/process.c)
// the real, effective and saved uids (u) or gids, as one state of them
void ids_snapshot(int u, uint32_t *out) {
  pthread_mutex_lock(&dkl_ids_mu);
  out[0] = u ? ruid : rgid; out[1] = u ? euid : egid; out[2] = u ? suid : sgid;
  pthread_mutex_unlock(&dkl_ids_mu);
}
int64_t ids_change(int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint32_t moved[8]) {
  pthread_mutex_t *mu = &dkl_ids_mu;
  pthread_mutex_lock(mu);
  int u = nr == 146 || nr == 145 || nr == 147 || nr == 151;  // the uids' (else the gids')
  uint32_t *re = u ? &ruid : &rgid, *ef = u ? &euid : &egid, *sv = u ? &suid : &sgid, *fs = u ? &fsuid : &fsgid;
  uint32_t none = (uint32_t)-1, a = (uint32_t)a0, b = (uint32_t)a1, c = (uint32_t)a2;
  // (privileged: CAP_SETUID effective for the uids, CAP_SETGID for the gids, as Linux asks; root's
  // unless capset dropped it)
  int root = dkl_cap(CAPS, u ? 7 : 6);
  uint32_t r0 = ruid, e0 = euid, s0 = suid, fs0 = fsuid;  // (the capabilities follow the uids' change)
  uint32_t ef0 = *ef, fsb = *fs;  // (the generation follows the effective and fs ones', the gids' too)
  int64_t r = 0;
  switch (nr) {
    case 146: case 144:  // setuid, setgid: root all three; another the effective one, to its real or saved one
      if (a == none) r = -22;
      else if (root) *re = *ef = *sv = a;
      else if (a == *re || a == *sv) *ef = a;
      else r = -1;
      if (!r) *fs = *ef;
      break;
    case 145: case 143: {  // setreuid, setregid: the real one to the real or effective; the effective to any of the three
      if (!root && !((a == none || a == *re || a == *ef) && (b == none || b == *re || b == *ef || b == *sv))) { r = -1; break; }
      uint32_t was = *re;
      if (a != none) *re = a;
      if (b != none) *ef = b;
      if (a != none || (b != none && b != was)) *sv = *ef;  // the saved one follows, as Linux's
      *fs = *ef;
      break;
    }
    case 147: case 149: {  // setresuid, setresgid: each given one to any of the three it has
      uint32_t v[3] = {a, b, c}, *id[3] = {re, ef, sv};
      for (int k = 0; k < 3 && !root; k++)
        if (v[k] != none && v[k] != *re && v[k] != *ef && v[k] != *sv) r = -1;
      if (r) break;
      int same = b == none || b == *fs;  // (nothing to change: nothing changed, the fs one either, as Linux's;
      for (int k = 0; k < 3; k++) same &= v[k] == none || v[k] == *id[k];  // an effective one given takes it back)
      if (same) break;
      for (int k = 0; k < 3; k++) if (v[k] != none) *id[k] = v[k];
      *fs = *ef;
      break;
    }
    case 151: case 152:  // setfsuid, setfsgid: the one before; changed only by root or to one of the ids it has (-1: a query)
      r = *fs;
      if (a != none && (root || a == *re || a == *ef || a == *sv || a == *fs)) *fs = a;
      break;
  }
  if (*ef != ef0 || *fs != fsb) { IDS->cred_gen++; __atomic_store_n(&ids_pflags()->undumpable, 1, __ATOMIC_RELAXED); }  // (PR_SET_PDEATHSIG's: gone with them, vm/task.c; not dumpable, as Linux's suid_dumpable 0)
  uint32_t m[8] = {r0, e0, s0, fs0, ruid, euid, suid, fsuid};
  if (u && (nr == 151 || r >= 0)) caps_fix(CAPS, nr == 151, m);  // (the calling thread's own: each thread its own, as Linux's)
  if (moved) memcpy(moved, m, sizeof m);
  pthread_mutex_unlock(mu);
  return r;
}
static void ids_spec(char *out, size_t n) { snprintf(out, n, "%u:%u:%u:%u:%u:%u", ruid, euid, suid, rgid, egid, sgid); }

// the owner a guest sees: the recorded one, else root for what the Mac user owns
// which of dockless's attributes a file carries (1: owner, 2: mode). Asking APFS for an attribute a file
// lacks costs ~8 us; listing its attributes ~1 us, and most files have none of ours.
// Which files carry dockless's attributes, remembered by identity: adding or removing an attribute moves the
// file's ctime, so an entry with the same ctime still holds. Listing the attributes is the costliest
// part of a stat inside the sandbox (~3 us); most files are stat'ed again and again.
static struct { uint64_t dev, ino; int64_t cs, cns; int have, used; } xcache[XC_SIZE];
static os_unfair_lock xc_lock = OS_UNFAIR_LOCK_INIT;
// A symlink's own attributes (its owner): read and written on the link itself, opened (O_SYMLINK) in its
// directory, which is opened refusing a symlink anywhere on the way (the path calls' NOFOLLOW_ANY refuses the
// link itself, the last part too). -1 for none
static int link_fd(const char *path) {
  const char *b;
  int d = parent_fd(path, &b);
  if (d < 0) return -1;
  int f = openat(d, b, O_SYMLINK | O_RDONLY | O_CLOEXEC);
  close(d);
  struct stat st;
  if (f >= 0 && (fstat(f, &st) || !S_ISLNK(st.st_mode))) { close(f); f = -1; }
  return f;
}
static int dk_xattrs(const struct stat *st, const char *path, int fd) {
  if (S_ISLNK(st->st_mode)) {  // (a link's: few, and not cached)
    int f = path ? link_fd(path) : -1;
    int have = f >= 0 ? dk_xattrs_list(NULL, f) : 0;
    if (f >= 0) close(f);
    return have == 3 ? 0 : have;
  }
  unsigned h = (unsigned)((st->st_ino * 0x9E3779B97F4A7C15ull ^ (uint64_t)st->st_dev) >> 50) & (XC_SIZE - 1);
  os_unfair_lock_lock(&xc_lock);
  int hit = xcache[h].used && xcache[h].ino == st->st_ino && xcache[h].dev == (uint64_t)st->st_dev &&
            xcache[h].cs == st->st_ctimespec.tv_sec && xcache[h].cns == st->st_ctimespec.tv_nsec;
  int have = xcache[h].have;
  os_unfair_lock_unlock(&xc_lock);
  if (hit) return have;
  have = dk_xattrs_list(path, fd);
  if (have == 3) return have;  // (a listing that failed is not remembered)
  if (path) {  // a path may name another file by now: remembered only if it is still the one stat'ed
    struct stat again;
    if (fstatat(AT_FDCWD, path, &again, AT_SYMLINK_NOFOLLOW_ANY) || again.st_ino != st->st_ino || again.st_dev != st->st_dev ||
        again.st_ctimespec.tv_sec != st->st_ctimespec.tv_sec || again.st_ctimespec.tv_nsec != st->st_ctimespec.tv_nsec) return have;
  }
  os_unfair_lock_lock(&xc_lock);
  xcache[h].dev = st->st_dev; xcache[h].ino = st->st_ino; xcache[h].cs = st->st_ctimespec.tv_sec; xcache[h].cns = st->st_ctimespec.tv_nsec;
  xcache[h].have = have; xcache[h].used = 1;
  os_unfair_lock_unlock(&xc_lock);
  return have;
}
static int dk_xattrs_list(const char *path, int fd) {
  char names[2048];
  ssize_t n = path ? listxattr(path, names, sizeof names, XATTR_NOFOLLOW_ANY) : flistxattr(fd, names, sizeof names, 0);
  if (n < 0) return 3;  // no listing (too long, or refused): ask for each, as before
  int m = 0;
  for (ssize_t k = 0; k < n; k += strlen(names + k) + 1) {
    if (!strcmp(names + k, "dev.tnayuki.dockless.owner")) m |= 1;
    else if (!strcmp(names + k, "dev.tnayuki.dockless.mode")) m |= 2;
  }
  return m;
}

static uid_t me_u;
static gid_t me_g;
static void host_ids_init(void) { me_u = getuid(); me_g = getgid(); }
static void guest_owner_m(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g, int have) {
  char v[64];
  ssize_t n = -1;
  if ((have & 1) && S_ISLNK(st->st_mode) && path) {
    int f = link_fd(path);
    if (f >= 0) { n = fgetxattr(f, OWNER_XATTR, v, sizeof v - 1, 0, 0); close(f); }
  } else n = !(have & 1) ? -1 : path ? getxattr(path, OWNER_XATTR, v, sizeof v - 1, 0, XATTR_NOFOLLOW_ANY) : fgetxattr(fd, OWNER_XATTR, v, sizeof v - 1, 0, 0);
  if (n > 0) { v[n] = 0; if (sscanf(v, "%u:%u", u, g) == 2) return; }
  static pthread_once_t once = PTHREAD_ONCE_INIT;  // ours: asked once (a system call each time otherwise)
  pthread_once(&once, host_ids_init);
  *u = st->st_uid == me_u ? 0 : st->st_uid;
  *g = st->st_gid == me_g ? 0 : st->st_gid;
}
void guest_owner(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g) {
  guest_owner_m(st, path, fd, u, g, dk_xattrs(st, path, fd));
}
// the owner recorded (-1 keeps one); what was stat'ed before, in st
static int record_owner(const char *path, int fd, int64_t u, int64_t g, struct stat *st) {
  if (path ? lstat(path, st) : fstat(fd, st)) return -1;
  uint32_t cu, cg;
  guest_owner(st, path, fd, &cu, &cg);
  if (u != -1 && (uint32_t)u != 0xffffffff) cu = (uint32_t)u;
  if (g != -1 && (uint32_t)g != 0xffffffff) cg = (uint32_t)g;
  char v[64];
  snprintf(v, sizeof v, "%u:%u", cu, cg);
  if (path && S_ISLNK(st->st_mode)) {  // a symlink's: on the link (link_fd)
    int f = link_fd(path);
    if (f < 0) return -1;
    int r = cu == 0 && cg == 0 ? (fremovexattr(f, OWNER_XATTR, 0), 0) : fsetxattr(f, OWNER_XATTR, v, strlen(v), 0, 0);
    close(f);
    return r;
  }
  if (cu == 0 && cg == 0) return path ? (removexattr(path, OWNER_XATTR, XATTR_NOFOLLOW_ANY), 0) : (fremovexattr(fd, OWNER_XATTR, 0), 0);
  return path ? setxattr(path, OWNER_XATTR, v, strlen(v), 0, XATTR_NOFOLLOW_ANY) : fsetxattr(fd, OWNER_XATTR, v, strlen(v), 0, 0);
}
// the set-ID bits Linux takes away from a file (on chown, and on a write without CAP_FSETID): setuid,
// and setgid with group execute (without it, setgid is mandatory locking and stays)
static uint32_t setid_kill(uint32_t m) { return (m & S_ISUID) | ((m & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP) ? S_ISGID : 0); }
static int setid_take(const char *path, int fd, const struct stat *st) {
  uint32_t m = guest_mode(st, path, fd), kill = setid_kill(m);
  return kill ? set_mode(path, fd, (mode_t)(m & 07777 & ~kill)) : 0;
}
// a file dockless makes for the guest to see (/proc's): its owner u and g, recorded unless it has them already
void ids_set_owner_path(const char *path, uint32_t u, uint32_t g) {
  struct stat st;
  uint32_t cu, cg;
  if (lstat(path, &st)) return;
  guest_owner(&st, path, -1, &cu, &cg);
  if (cu != u || cg != g) record_owner(path, -1, u, g, &st);
}
// chown: also takes a file's setuid bit away, and setgid with group execute, as Linux does for root
// too and with both ids -1
int set_owner(const char *path, int fd, int64_t u, int64_t g) {
  struct stat st;
  int r = record_owner(path, fd, u, g, &st);
  if (!r && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) r = setid_take(path, fd, &st);
  return r;
}

// A write or a truncation by a process without CAP_FSETID effective (one whose fs uid is not 0, or that capset dropped it) takes the set-ID
// bits away too. The bits are only recorded (the Mac never sees them), so dockless does it: a file that has
// them is remembered by identity when it is opened for writing or given them, and a write to it by such
// a process takes them away. Nearly always none is remembered, and a write costs one load.
#define SW_SIZE 32
static struct { dev_t dev; ino_t ino; } swatch[SW_SIZE];
static int swatch_n, swatch_next;  // remembered; once full, the slot the next one takes (the oldest's)
static os_unfair_lock sw_lock = OS_UNFAIR_LOCK_INIT;
static void setid_remember(const struct stat *st) {
  os_unfair_lock_lock(&sw_lock);
  int i = 0;
  while (i < swatch_n && !(swatch[i].dev == st->st_dev && swatch[i].ino == st->st_ino)) i++;
  if (i == swatch_n) {
    if (swatch_n < SW_SIZE) i = swatch_n;
    else { i = swatch_next; swatch_next = (swatch_next + 1) % SW_SIZE; }
    swatch[i].dev = st->st_dev; swatch[i].ino = st->st_ino;
    if (i == swatch_n) __atomic_store_n(&swatch_n, swatch_n + 1, __ATOMIC_RELEASE);
  }
  os_unfair_lock_unlock(&sw_lock);
}
static int setid_forget(const struct stat *st) {  // whether it was remembered
  os_unfair_lock_lock(&sw_lock);
  int i = 0;
  while (i < swatch_n && !(swatch[i].dev == st->st_dev && swatch[i].ino == st->st_ino)) i++;
  int had = i < swatch_n;
  if (had) { swatch[i] = swatch[swatch_n - 1]; __atomic_store_n(&swatch_n, swatch_n - 1, __ATOMIC_RELEASE); }
  os_unfair_lock_unlock(&sw_lock);
  return had;
}
// a file just opened for writing (truncated, when O_TRUNC)
void setid_opened(int fd, int truncated) {
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || !setid_kill(guest_mode(&st, NULL, fd))) return;
  if (truncated && !dkl_cap(CAPS, CAP_FSETID)) setid_take(NULL, fd, &st);  // (kept by CAP_FSETID effective, as Linux's)
  else setid_remember(&st);
}
// fd was just written to or truncated
void setid_written(int fd) {
  struct stat st;
  if (!__atomic_load_n(&swatch_n, __ATOMIC_ACQUIRE) || dkl_cap(CAPS, CAP_FSETID) || fstat(fd, &st) || !setid_forget(&st)) return;
  setid_take(NULL, fd, &st);
}
// path was just truncated
void setid_truncated(const char *path) {
  struct stat st;
  if (dkl_cap(CAPS, CAP_FSETID) || lstat(path, &st) || !S_ISREG(st.st_mode)) return;
  setid_forget(&st);
  setid_take(path, -1, &st);
}
// a file just made with set-ID bits in its mode: the Mac's open leaves them out, Linux keeps them (the
// rest of the mode is as the Mac's open made it, through the umask)
void created_set_id(int fd, mode_t m) {
  struct stat st;
  if ((m & 06000) && !fstat(fd, &st)) set_mode(NULL, fd, (st.st_mode & 01777) | (m & 06000));
}
// a file just made by the guest, in a set-group-ID directory: its group the directory's, a directory set-
// group-ID too (inode_init_owner, *dir_sgid set); g the caller's fs gid otherwise
static uint32_t new_group(const char *path, int fd, uint32_t g, int *dir_sgid) {
  *dir_sgid = 0;
  char dir[4096];
  if (path) {
    strlcpy(dir, path, sizeof dir);
  } else if (fcntl(fd, F_GETPATH, dir) < 0) return g;
  char *s = strrchr(dir, '/');
  if (!s || s == dir) return g;
  *s = 0;
  struct stat st;
  if (lstat(dir, &st) || !S_ISDIR(st.st_mode)) return g;
  if (!(guest_mode(&st, dir, -1) & S_ISGID)) return g;
  uint32_t du, dg;
  guest_owner(&st, dir, -1, &du, &dg);
  *dir_sgid = 1;
  return dg;
}
// a file the guest made: its owner (the fs ids; the group a set-group-ID directory's, a directory set-group-ID
// too, as Linux's inode_init_owner)
void owned_by_creator(const char *path, int fd) { owned_by_creator_asked(path, fd, -1); }
// (asked: the mode the call gave, before the umask: what decides a set-group-ID bit taken, as Linux's
// vfs_prepare_mode strips it before the umask; -1: the mode the file has)
void owned_by_creator_asked(const char *path, int fd, int asked) {
  struct stat st;
  // a mode the Mac user could not work with (0400, 0555): recorded, the host's kept usable first (APFS takes
  // no attribute on a file its owner may not write)
  if (!(path ? lstat(path, &st) : fstat(fd, &st)) && !S_ISLNK(st.st_mode) && needs_record(st.st_mode & 07777, S_ISDIR(st.st_mode)))
    set_mode(path, fd, st.st_mode & 07777);
  pthread_mutex_lock(&dkl_ids_mu);  // (the fs ids, as Linux gives a new file: one state of them; its groups)
  uint32_t u = fsuid, g = fsgid, ng = IDS->ngroups, groups[DKL_NGROUPS];
  memcpy(groups, IDS->groups, ng * sizeof *groups);
  pthread_mutex_unlock(&dkl_ids_mu);
  int in_sgid;
  uint32_t own_g = g;
  g = new_group(path, fd, g, &in_sgid);
  int member = g == own_g;  // (in_group_p: the fs gid, or a supplementary group)
  for (uint32_t k = 0; k < ng && !member; k++) member = groups[k] == g;
  if (u || g) record_owner(path, fd, u, g, &st);
  if (!in_sgid || (path ? lstat(path, &st) : fstat(fd, &st)) || S_ISLNK(st.st_mode)) return;
  uint32_t m = guest_mode(&st, path, fd);
  // a directory: set-group-ID too; a group-executable set-group-ID file of a group the caller is not in:
  // that bit taken, unless CAP_FSETID (mode_strip_sgid; else the directory's group a program could take)
  if (S_ISDIR(st.st_mode)) set_mode(path, fd, (mode_t)(m | S_ISGID));
  else if (((asked < 0 ? m : (uint32_t)asked) & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP) && (m & S_ISGID) && !member && !dkl_cap(CAPS, CAP_FSETID))
    set_mode(path, fd, (mode_t)(m & 07777 & ~S_ISGID));
}

// Modes the Mac user could not work with (a 0444 file, a 0555 directory) are kept writable on the
// host and the guest's mode is recorded beside the owner; stat reports the recorded one. So are the
// setuid and setgid bits: a container's root is a clone of its image, and cloning clears them.
static int needs_record(mode_t m, int dir) { return (m & 06000) || (dir ? (m & 0700) != 0700 : (m & 0600) != 0600); }
static mode_t host_mode(mode_t m, int dir) { return (m & ~06000) | (dir ? 0700 : 0600); }  // (set-ID bits only for the guest: on the Mac they would make the Mac user's own setuid program)

static uint32_t guest_mode_m(const struct stat *st, const char *path, int fd, int have) {
  if (S_ISLNK(st->st_mode)) return S_IFLNK | 0777;  // (a symlink's: always 0777 on Linux; the Mac's takes the umask)
  char v[16];
  ssize_t n = !(have & 2) ? -1 : path ? getxattr(path, MODE_XATTR, v, sizeof v - 1, 0, XATTR_NOFOLLOW_ANY) : fgetxattr(fd, MODE_XATTR, v, sizeof v - 1, 0, 0);
  if (n <= 0) return st->st_mode;
  v[n] = 0;
  return (st->st_mode & S_IFMT) | ((uint32_t)strtoul(v, NULL, 8) & 07777);
}
uint32_t guest_mode(const struct stat *st, const char *path, int fd) { return guest_mode_m(st, path, fd, dk_xattrs(st, path, fd)); }

// chmod as the guest asked, keeping the host side usable
int set_mode(const char *path, int fd, mode_t m) {
  struct stat st;
  if (path ? lstat(path, &st) : fstat(fd, &st)) return -1;
  int dir = S_ISDIR(st.st_mode);
  m &= 07777;
  if (needs_record(m, dir)) {
    char v[16];
    mode_t was = st.st_mode & 07777, usable = host_mode(was, dir);  // (the attribute needs a file its owner may write)
    int pre = was != usable;
    if (pre && (path ? fchmodat(AT_FDCWD, path, usable, AT_SYMLINK_NOFOLLOW_ANY) : fchmod(fd, usable))) return -1;
    snprintf(v, sizeof v, "%o", m);
    if (path ? setxattr(path, MODE_XATTR, v, strlen(v), 0, XATTR_NOFOLLOW_ANY) : fsetxattr(fd, MODE_XATTR, v, strlen(v), 0, 0)) {
      int e = errno;  // (refused: the host's mode as it was, the attribute's error the call's)
      if (pre) path ? fchmodat(AT_FDCWD, path, was, AT_SYMLINK_NOFOLLOW_ANY) : fchmod(fd, was);
      errno = e;
      return -1;
    }
    if (!dir && setid_kill(m)) setid_remember(&st);  // (a write may take them away again)
    m = host_mode(m, dir);
  } else if (path) removexattr(path, MODE_XATTR, XATTR_NOFOLLOW_ANY);
  else fremovexattr(fd, MODE_XATTR, 0);
  return path ? fchmodat(AT_FDCWD, path, m, AT_SYMLINK_NOFOLLOW_ANY) : fchmod(fd, m);
}

void stat_d2l(const struct stat *s, struct lstat *l, const char *path, int fd) {
  memset(l, 0, sizeof *l);
  int have = dk_xattrs(s, path, fd);  // one listing for both
  l->dev = dev_d2l(s->st_dev); l->ino = s->st_ino; l->mode = guest_mode_m(s, path, fd, have); l->nlink = s->st_nlink;
  guest_owner_m(s, path, fd, &l->uid, &l->gid, have); l->rdev = rdev_d2l64(s->st_rdev); l->size = s->st_size;
  l->blksize = s->st_blksize; l->blocks = s->st_blocks;
  l->atime = s->st_atimespec.tv_sec; l->atime_ns = s->st_atimespec.tv_nsec;
  l->mtime = s->st_mtimespec.tv_sec; l->mtime_ns = s->st_mtimespec.tv_nsec;
  l->ctime = s->st_ctimespec.tv_sec; l->ctime_ns = s->st_ctimespec.tv_nsec;
}

// the container's host name (--hostname, as Docker gives each container its own; else the Mac's)
static char hostname[65];
void sys_set_hostname(const char *h) { strlcpy(hostname, h, sizeof hostname); }
void sys_hostname(char *out, size_t n) { if (hostname[0]) strlcpy(out, hostname, n); else if (gethostname(out, n)) strlcpy(out, "localhost", n); }

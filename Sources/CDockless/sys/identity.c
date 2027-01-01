// Identities and ownership: the guest's uids and gids, and the owner and mode dockless records beside a
// file in extended attributes (and remembers by ctime), turned into Linux stat structures.
#include "sys.h"

static int dk_xattrs(const struct stat *st, const char *path, int fd);
static int dk_xattrs_list(const char *path, int fd);
static uint32_t setid_kill(uint32_t m);
static void watch_add(const struct stat *st, uint8_t why);
#define setid_remember(st) watch_add(st, 1)
static void host_ids_init(void);
static void guest_owner_m(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g, int have);
static int needs_record(mode_t m, int dir);
static mode_t host_mode(mode_t m, int dir);
static uint32_t guest_mode_m(const struct stat *st, const char *path, int fd, int have);

// guest identities (see below); in a VM each process has its own set (dkl_ids_cur)
struct dkl_ids ids_global = {0};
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
// Backing inode ownership is always stored in the initial filesystem ID space. Only a syscall's
// VFS mount view translates it, and only the user-visible result applies the user's namespace.
__thread struct guest_idmap *sys_active_idmap;
void idmap_stat_to_vfs(struct lstat *l) {
  l->uid = guest_idmap_to_vfs(sys_active_idmap, l->uid, 0);
  l->gid = guest_idmap_to_vfs(sys_active_idmap, l->gid, 1);
}
void idmap_export_ids(uint32_t *uid, uint32_t *gid) {
  *uid = guest_user_id_export(guest_idmap_to_vfs(sys_active_idmap, *uid, 0), 0);
  *gid = guest_user_id_export(guest_idmap_to_vfs(sys_active_idmap, *gid, 1), 1);
}
void idmap_export_stat(struct lstat *l) { idmap_export_ids(&l->uid, &l->gid); }
int idmap_creator_ids(uint32_t *uid, uint32_t *gid) {
  *uid = guest_idmap_from_vfs(sys_active_idmap, *uid, 0);
  *gid = guest_idmap_from_vfs(sys_active_idmap, *gid, 1);
  return *uid == UINT32_MAX || *gid == UINT32_MAX ? -75 : 0;
}

void sys_set_ids(const char *spec) {
  ids_set(IDS, spec);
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
void sys_set_groups(const char *list) { ids_set_groups(IDS, list); }
// an exec's (vm/exec.c): --ids's and --groups's forms into id, the rest of it as it was
void ids_set(struct dkl_ids *id, const char *spec) {
  sscanf(spec, "%u:%u:%u:%u:%u:%u", &id->r_uid, &id->e_uid, &id->s_uid, &id->r_gid, &id->e_gid, &id->s_gid);
  id->fs_uid = id->e_uid; id->fs_gid = id->e_gid;
}
void ids_set_groups(struct dkl_ids *id, const char *list) {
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
  else if (n) for (int64_t k = 0; k < r; k++) out[k] = guest_user_id_export(IDS->groups[k], 1);
  pthread_mutex_unlock(&dkl_ids_mu);
  return r;
}
// (CAP_SETGID effective, as Linux asks; the process's own, kept across fork and exec)
int64_t ids_setgroups(int n, const uint32_t *in) {
  if (n < 0 || n > DKL_NGROUPS) return n < 0 || n > 65536 ? -22 : -12;
  pthread_mutex_lock(&dkl_ids_mu);
  int64_t r = dkl_cap(CAPS, 6) ? 0 : -1;
  if (!r) {
    uint32_t mapped[DKL_NGROUPS];
    for (int k = 0; k < n; k++) {
      mapped[k] = guest_user_id_import(in[k], 1);
      if (mapped[k] == UINT32_MAX) { r = -EINVAL; break; }
    }
    if (!r) { IDS->ngroups = (uint32_t)n; memcpy(IDS->groups, mapped, (size_t)n * sizeof *mapped); groups_sort(IDS->groups, IDS->ngroups); }
  }
  pthread_mutex_unlock(&dkl_ids_mu);
  return r;
}
// Capabilities, as Linux's root has them (no file capabilities, no securebits): an exec gives a program
// every one permitted if its real or effective uid is 0, effective if the effective one is, none otherwise
// (the inheritable kept, none of a file's to take them); setuid and its kin drop them as root leaves.
// (SECBIT_NOROOT set: uid 0 gives none. SECBIT_KEEP_CAPS goes with the exec, as Linux's.)
// Root's permitted are those the bounding set has, and the inheritable; anyone else's (root's too under
// SECBIT_NOROOT), the ambient ones, effective too. The ambient set goes for root and for a set-ID program.
// A program with file capabilities (f), as commoncap's cap_bprm_creds_from_file gives them: permitted those of
// the file's the bounding set has, and its inheritable ones the thread's inheritable set has; all effective
// with the file's effective bit, none else. Root (real or effective uid 0, without SECBIT_NOROOT) still gets
// root's, but a set-user-ID-root program run by another (only its file's). no_new_privs keeps the permitted
// set from growing. File capabilities clear the ambient set.
void ids_exec_caps(const struct dkl_ids *id, struct dkl_caps *c) { ids_exec_caps_f(id, c, NULL); }
int ids_exec_caps_f(const struct dkl_ids *id, struct dkl_caps *c, const struct dkl_fcaps *f) {
  int root = !((id->r_uid && id->e_uid) || (c->securebits & SECBIT_NOROOT));
  int setid = id->e_uid != id->r_uid || id->e_gid != id->r_gid, fcap = f && f->has, eff = 0;
  uint64_t bnd = CAP_ALL & ~c->nobnd, was = CAP_ALL & ~c->noprm, prm = 0;
  if (fcap) {
    prm = ((bnd & f->prm) | (c->inh & f->inh)) & CAP_ALL;
    eff = f->eff;
    if (eff && (f->prm & CAP_ALL & ~prm)) return -1;
  }
  if (root && !(fcap && !id->e_uid && id->r_uid)) {  // (handle_privileged_root)
    prm = (bnd | c->inh) & CAP_ALL;
    if (!id->e_uid) eff = 1;
  }
  if (id->no_new_privs) prm &= was;
  int grew = (prm & ~was) != 0;
  if (root || setid || fcap) c->amb = 0;
  prm |= c->amb & CAP_ALL;
  uint64_t e = eff ? prm : c->amb & CAP_ALL;
  c->noprm = CAP_ALL & ~prm;
  c->noeff = CAP_ALL & ~e;
  c->securebits &= ~SECBIT_KEEP_CAPS;
  return (id->r_uid && (eff || (prm & ~c->amb))) | (grew ? 2 : 0);
}
int dkl_test_exec_caps(const char *spec, uint64_t prm, uint64_t inh, uint64_t amb, uint64_t bnd, int nnp, const uint64_t *file, uint64_t out[3]) {
  struct dkl_ids id = {0};
  ids_set(&id, spec);
  id.no_new_privs = (uint32_t)nnp;
  struct dkl_caps c = {.noprm = CAP_ALL & ~prm, .noeff = CAP_ALL, .inh = inh, .amb = amb, .nobnd = CAP_ALL & ~bnd};
  struct dkl_fcaps f = {0};
  if (file) f = (struct dkl_fcaps){1, (int)file[0], file[1], file[2]};
  int r = ids_exec_caps_f(&id, &c, file ? &f : NULL);
  out[0] = CAP_ALL & ~c.noeff; out[1] = CAP_ALL & ~c.noprm; out[2] = c.amb;
  return r;
}
// the bounding set, as Docker gives a container's first process: what an exec may give root
void sys_set_caps(uint64_t bnd) {
  cgroup_set_writable((bnd >> 21) & 1);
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
  if (inh & ~(c->inh | (CAP_ALL & ~c->nobnd))) r = -1;  // (the inheritable set within the old one and the bounding set, CAP_SETPCAP or not)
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
  out[0] = guest_user_id_export(u ? ruid : rgid, !u);
  out[1] = guest_user_id_export(u ? euid : egid, !u);
  out[2] = guest_user_id_export(u ? suid : sgid, !u);
  pthread_mutex_unlock(&dkl_ids_mu);
}
int64_t ids_change(int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint32_t moved[8]) {
  pthread_mutex_t *mu = &dkl_ids_mu;
  pthread_mutex_lock(mu);
  int u = nr == 146 || nr == 145 || nr == 147 || nr == 151;  // the uids' (else the gids')
  uint32_t *re = u ? &ruid : &rgid, *ef = u ? &euid : &egid, *sv = u ? &suid : &sgid, *fs = u ? &fsuid : &fsgid;
  uint32_t none = (uint32_t)-1, a = (uint32_t)a0, b = (uint32_t)a1, c = (uint32_t)a2;
  if (guest_userns_active()) {
    a = guest_user_id_import(a, !u); b = guest_user_id_import(b, !u); c = guest_user_id_import(c, !u);
    int invalid = ((uint32_t)a0 != none && a == none) ||
                  ((nr == 145 || nr == 143 || nr == 147 || nr == 149) && (uint32_t)a1 != none && b == none) ||
                  ((nr == 147 || nr == 149) && (uint32_t)a2 != none && c == none);
    if (invalid) {
      int64_t result = nr == 151 || nr == 152 ? (int64_t)guest_user_id_export(*fs, !u) : -EINVAL;
      pthread_mutex_unlock(mu);
      return result;
    }
  }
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
  return nr == 151 || nr == 152 ? (int64_t)guest_user_id_export((uint32_t)r, !u) : r;
}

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
    return have == 7 ? 0 : have;
  }
  if (ov_ns_known(st)) return 4;  // (whatever else it has is not the guest's)
  unsigned h = (unsigned)((st->st_ino * 0x9E3779B97F4A7C15ull ^ (uint64_t)st->st_dev) >> 50) & (XC_SIZE - 1);
  os_unfair_lock_lock(&xc_lock);
  int hit = xcache[h].used && xcache[h].ino == st->st_ino && xcache[h].dev == (uint64_t)st->st_dev &&
            xcache[h].cs == st->st_ctimespec.tv_sec && xcache[h].cns == st->st_ctimespec.tv_nsec;
  int have = xcache[h].have;
  os_unfair_lock_unlock(&xc_lock);
  if (hit) return have;
  have = dk_xattrs_list(path, fd);
  if (have == 7) return have;  // (a listing that failed is not remembered)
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
  if (n < 0) return 7;  // no listing (too long, or refused): ask for each, as before
  int m = 0;
  for (ssize_t k = 0; k < n; k += strlen(names + k) + 1) {
    if (!strcmp(names + k, "dev.tnayuki.dockless.owner")) m |= 1;
    else if (!strcmp(names + k, "dev.tnayuki.dockless.mode")) m |= 2;
    else if (!strcmp(names + k, INO_XATTR)) m |= 4;
  }
  return m;
}

// a name store's host object (have's bit 4: sys/overlay.c): its inode's attributes there, the guest's (1)
static int ns_of(const struct stat *st, const char *path, int fd, struct stat *out, uint64_t *ino) {
  if (!sys_ns_on() || S_ISLNK(st->st_mode)) return 0;
  uint64_t i = ov_ns_inode(st, path, path ? -1 : fd);
  if (!i) return 0;
  if (ino) *ino = i;
  return out ? !ov_ns_getrow(i, out) : 1;  // (its size and times are in st)
}
static int ns_ino_of(const char *path, int fd, uint64_t *ino) {
  struct stat st;
  if (!sys_ns_on() || (path ? lstat(path, &st) : fstat(fd, &st))) return 0;
  return (dk_xattrs(&st, path, fd) & 4) && ns_of(&st, path, fd, NULL, ino);
}

static uid_t me_u;
static gid_t me_g;
static void host_ids_init(void) { me_u = getuid(); me_g = getgid(); }
static void guest_owner_m(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g, int have) {
  char v[64];
  struct stat ns;
  int64_t pu, pg, pm;
  if (S_ISCHR(st->st_mode) && dkl_pty_attr(st->st_rdev, &pu, &pg, &pm, 0)) { *u = (uint32_t)pu; *g = (uint32_t)pg; return; }
  if ((have & 4) && ns_of(st, path, fd, &ns, NULL)) { *u = ns.st_uid; *g = ns.st_gid; return; }
  ssize_t n = -1;
  if ((have & 1) && S_ISLNK(st->st_mode) && path) {
    int f = link_fd(path);
    if (f >= 0) { n = fgetxattr(f, OWNER_XATTR, v, sizeof v - 1, 0, 0); close(f); }
  } else n = !(have & 1) ? -1 : path ? getxattr(path, OWNER_XATTR, v, sizeof v - 1, 0, XATTR_NOFOLLOW_ANY) : fgetxattr(fd, OWNER_XATTR, v, sizeof v - 1, 0, 0);
  if (n > 0) { v[n] = 0; if (sscanf(v, "%u:%u", u, g) == 2) return; }
  static pthread_once_t once = PTHREAD_ONCE_INIT;  // ours: asked once (a system call each time otherwise)
  pthread_once(&once, host_ids_init);
  // the Mac user's own file in a bind mount, no owner recorded: whoever asks owns it (the caller's fs ids, as
  // Docker Desktop's osxfs answered), so a container's user (devcontainers' vscode, 1000) reads and writes the
  // project it mounts as the Mac user does; a chown is recorded (record_owner). Elsewhere: root's.
  if (st->st_uid == me_u && in_caller_mount(path, fd)) {
    // (read without dkl_ids_mu, which a caller may hold: a setfsuid racing this answers either side)
    *u = __atomic_load_n(&fsuid, __ATOMIC_RELAXED);
    *g = __atomic_load_n(&fsgid, __ATOMIC_RELAXED);  // (its group too, whichever Mac group: staff, wheel in /tmp)
    return;
  }
  *u = st->st_uid == me_u ? 0 : st->st_uid;
  *g = st->st_gid == me_g ? 0 : st->st_gid;
}
void guest_owner(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g) {
  guest_owner_m(st, path, fd, u, g, dk_xattrs(st, path, fd));
}
// the owner recorded (-1 keeps one); what was stat'ed before, in st
static int record_owner(const char *path, int fd, int64_t u, int64_t g, struct stat *st) {
  if (path ? lstat(path, st) : fstat(fd, st)) return -1;
  uint64_t ino;
  if (ns_ino_of(path, fd, &ino)) {  // (a name store's file: its inode's owner)
    struct stat ns;
    if (ov_ns_getattr(ino, &ns)) { errno = ENOENT; return -1; }
    int r = ns_chown(ov_ns(), ino, u == -1 || (uint32_t)u == 0xffffffff ? ns.st_uid : (uint32_t)u, g == -1 || (uint32_t)g == 0xffffffff ? ns.st_gid : (uint32_t)g);
    if (r) { errno = -r == 2 ? ENOENT : EIO; return -1; }
    return 0;
  }
  uint32_t cu, cg;
  guest_owner(st, path, fd, &cu, &cg);
  if (u != -1 && (uint32_t)u != 0xffffffff) cu = (uint32_t)u;
  if (g != -1 && (uint32_t)g != 0xffffffff) cg = (uint32_t)g;
  char v[64];
  snprintf(v, sizeof v, "%u:%u", cu, cg);
  int caller = in_caller_mount(path, fd);  // (there no attribute means the caller, not root: root's recorded too)
  if (path && S_ISLNK(st->st_mode)) {  // a symlink's: on the link (link_fd)
    int f = link_fd(path);
    if (f < 0) return -1;
    int r = cu == 0 && cg == 0 && !caller ? (fremovexattr(f, OWNER_XATTR, 0), 0) : fsetxattr(f, OWNER_XATTR, v, strlen(v), 0, 0);
    close(f);
    return r;
  }
  if (cu == 0 && cg == 0 && !caller) return path ? (removexattr(path, OWNER_XATTR, XATTR_NOFOLLOW_ANY), 0) : (fremovexattr(fd, OWNER_XATTR, 0), 0);
  int r = path ? setxattr(path, OWNER_XATTR, v, strlen(v), 0, XATTR_NOFOLLOW_ANY) : fsetxattr(fd, OWNER_XATTR, v, strlen(v), 0, 0);
  // the Mac user's file its owner may not write (0400, 0444): the attribute needs it writable, so its mode goes
  // into the mode attribute as a new file's does (set_mode), the host's made usable, and the owner's tried again
  if (r && errno == EACCES && st->st_uid == getuid() && needs_record(st->st_mode & 07777, S_ISDIR(st->st_mode))) {
    if (set_mode(path, fd, (mode_t)(guest_mode(st, path, fd) & 07777))) { errno = EACCES; return -1; }
    r = path ? setxattr(path, OWNER_XATTR, v, strlen(v), 0, XATTR_NOFOLLOW_ANY) : fsetxattr(fd, OWNER_XATTR, v, strlen(v), 0, 0);
  }
  return r;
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
// A file's capabilities (security.capability, which only a name store's file has: a layer's, copied up) go
// when it is written to, truncated or given another owner, by any process, as Linux's killpriv takes them
#define CAPS_XATTR "security.capability"
static int caps_has(const char *path, int fd) {
  uint64_t ino;
  return ns_ino_of(path, fd, &ino) && ns_getxattr(ov_ns(), ino, CAPS_XATTR, NULL, 0) >= 0;
}
static void caps_take(const char *path, int fd) {
  uint64_t ino;
  if (ns_ino_of(path, fd, &ino)) ns_removexattr(ov_ns(), ino, CAPS_XATTR);
}
// chown: also takes a file's setuid bit away, and setgid with group execute, as Linux does for root
// too and with both ids -1; and its capabilities
int set_owner(const char *path, int fd, int64_t u, int64_t g) {
  struct stat st;
  int64_t keep = -1;
  if (!(path ? lstat(path, &st) : fstat(fd, &st)) && S_ISCHR(st.st_mode) && dkl_pty_attr(st.st_rdev, &u, &g, &keep, 1)) return 0;
  int r = record_owner(path, fd, u, g, &st);
  if (!r && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) r = setid_take(path, fd, &st);
  if (!r && S_ISREG(st.st_mode) && caps_has(path, fd)) caps_take(path, fd);
  return r;
}

// A write or a truncation by a process without CAP_FSETID effective (one whose fs uid is not 0, or that capset dropped it) takes the set-ID
// bits away too, and one by any process the capabilities. The bits are only recorded (the Mac never sees them), and the capabilities
// are the store's, so dockless does it: a file that has them is remembered by identity when it is opened for writing or given them
// (why: 1 the set-ID bits, 2 the capabilities), and a write to it takes them away. Nearly always none is remembered, and a write
// costs one load.
#define SW_SIZE 32
static struct { dev_t dev; ino_t ino; uint8_t why; } swatch[SW_SIZE];
static int swatch_n, swatch_next;  // remembered; once full, the slot the next one takes (the oldest's)
static os_unfair_lock sw_lock = OS_UNFAIR_LOCK_INIT;
static void watch_add(const struct stat *st, uint8_t why) {
  os_unfair_lock_lock(&sw_lock);
  int i = 0;
  while (i < swatch_n && !(swatch[i].dev == st->st_dev && swatch[i].ino == st->st_ino)) i++;
  if (i == swatch_n) {
    if (swatch_n < SW_SIZE) i = swatch_n;
    else { i = swatch_next; swatch_next = (swatch_next + 1) % SW_SIZE; }
    swatch[i].dev = st->st_dev; swatch[i].ino = st->st_ino; swatch[i].why = 0;
    if (i == swatch_n) __atomic_store_n(&swatch_n, swatch_n + 1, __ATOMIC_RELEASE);
  }
  swatch[i].why |= why;
  os_unfair_lock_unlock(&sw_lock);
}
// what of mask was remembered of the file, forgotten now (the file too, once nothing is left)
static uint8_t watch_take(const struct stat *st, uint8_t mask) {
  os_unfair_lock_lock(&sw_lock);
  int i = 0;
  while (i < swatch_n && !(swatch[i].dev == st->st_dev && swatch[i].ino == st->st_ino)) i++;
  uint8_t had = i < swatch_n ? swatch[i].why & mask : 0;
  if (had && !(swatch[i].why &= (uint8_t)~mask)) { swatch[i] = swatch[swatch_n - 1]; __atomic_store_n(&swatch_n, swatch_n - 1, __ATOMIC_RELEASE); }
  os_unfair_lock_unlock(&sw_lock);
  return had;
}
// a file just opened for writing (truncated, when O_TRUNC)
void setid_opened(int fd, int truncated) {
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) return;
  int setid = setid_kill(guest_mode(&st, NULL, fd)) != 0, caps = caps_has(NULL, fd);
  if (truncated && caps) { caps_take(NULL, fd); caps = 0; }
  if (truncated && setid && !dkl_cap(CAPS, CAP_FSETID)) { setid_take(NULL, fd, &st); setid = 0; }  // (kept by CAP_FSETID effective, as Linux's)
  if (setid || caps) watch_add(&st, (uint8_t)(setid | caps << 1));
}
// fd was just written to or truncated
void setid_written(int fd) {
  struct stat st;
  if (!__atomic_load_n(&swatch_n, __ATOMIC_ACQUIRE) || fstat(fd, &st)) return;
  uint8_t took = watch_take(&st, dkl_cap(CAPS, CAP_FSETID) ? 2 : 3);
  if (took & 2) caps_take(NULL, fd);
  if (took & 1) setid_take(NULL, fd, &st);
}
// the store's inode ino was just given capabilities: a write through a descriptor opened before takes them too
void caps_given(uint64_t ino) {
  struct ns_attr a;
  struct stat st;
  char hp[1200];
  if (ns_getattr(ov_ns(), ino, &a) || !a.data) return;
  ns_data_path(ns_tree(ov_ns(), ino), a.data, hp, sizeof hp);
  if (!lstat(hp, &st) && S_ISREG(st.st_mode)) watch_add(&st, 2);
}
// path was just truncated
void setid_truncated(const char *path) {
  struct stat st;
  if (lstat(path, &st) || !S_ISREG(st.st_mode)) return;
  int fsetid = dkl_cap(CAPS, CAP_FSETID);
  watch_take(&st, fsetid ? 2 : 3);
  if (caps_has(path, -1)) caps_take(path, -1);
  if (!fsetid) setid_take(path, -1, &st);
}
// a file just made with set-ID bits in its mode: the Mac's open leaves them out, Linux keeps them (the
// rest of the mode is as the Mac's open made it, through the umask)
void created_set_id(int fd, mode_t m) {
  struct stat st;
  if ((m & 06000) && !fstat(fd, &st)) set_mode(NULL, fd, (guest_mode(&st, NULL, fd) & 01777) | (m & 06000));  // (the guest's: the host's may be kept usable)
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
// a file the guest just made on the Mac (a -v mount, an image's upper directory): its mode as Linux makes it,
// what the call asked less the guest's umask. That umask is not the process's own: the engine's files (the
// name store's, made 0600) must stay its user's under umask 0777. Made with the guest's umask already, the
// file has here what the Mac's umask took away too, put back. (The set-ID bits: the caller's, after.)
void guest_made_mode(const char *path, int fd, mode_t asked) {
  struct stat st;
  if (path ? lstat(path, &st) : fstat(fd, &st)) return;
  if (S_ISLNK(st.st_mode)) return;
  mode_t want = (st.st_mode & 06000) | (asked & 01777 & ~__atomic_load_n(guest_umask(), __ATOMIC_RELAXED));
  if ((st.st_mode & 07777) != want) set_mode(path, fd, want);
}
// a file the guest made: its owner (the fs ids; the group a set-group-ID directory's, a directory set-group-ID
// too, as Linux's inode_init_owner)
void owned_by_creator(const char *path, int fd) { owned_by_creator_asked(path, fd, -1); }
// (asked: the mode the call gave, before the umask: what decides a set-group-ID bit taken, as Linux's
// vfs_prepare_mode strips it before the umask; -1: the mode the file has)
static void owned_by(const char *path, int fd, const char *at, int asked);
void owned_by_creator_asked(const char *path, int fd, int asked) { owned_by(path, fd, path, asked); }
// (fd's file as if made in host directory dir: an O_TMPFILE's, which is elsewhere)
void owned_by_creator_in(const char *dir, int fd, int asked) {
  char at[4100];
  snprintf(at, sizeof at, "%s/.", dir);
  owned_by(NULL, fd, at, asked);
}
static void owned_by(const char *path, int fd, const char *at, int asked) {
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
  if (idmap_creator_ids(&u, &g)) return;  // syscall permission checks reject unmapped creators before creation
  g = new_group(at, fd, g, &in_sgid);
  uint32_t visible_group = guest_idmap_to_vfs(sys_active_idmap, g, 1);
  int member = visible_group == own_g;  // (in_group_p: the fs gid, or a supplementary group)
  for (uint32_t k = 0; k < ng && !member; k++) member = groups[k] == visible_group;
  if (u || g || in_caller_mount(path, fd)) record_owner(path, fd, u, g, &st);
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
  struct stat ns;
  int64_t pu, pg, pm;
  if (S_ISCHR(st->st_mode) && dkl_pty_attr(st->st_rdev, &pu, &pg, &pm, 0)) return S_IFCHR | (uint32_t)pm;
  if ((have & 4) && ns_of(st, path, fd, &ns, NULL)) return ns.st_mode;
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
  int64_t keep = -1, pm = m & 07777;
  if (S_ISCHR(st.st_mode) && dkl_pty_attr(st.st_rdev, &keep, &keep, &pm, 1)) return 0;
  if (memfd_mode_sealed(&st, guest_mode(&st, path, fd), m)) { errno = EPERM; return -1; }
  uint64_t ino;
  if (ns_ino_of(path, fd, &ino)) {  // (a name store's file: its inode's mode; the host file stays its owner's)
    int r = ns_chmod(ov_ns(), ino, m & 07777);
    if (r) { errno = -r == 2 ? ENOENT : EIO; return -1; }
    if (S_ISREG(st.st_mode) && setid_kill(m & 07777)) setid_remember(&st);
    return 0;
  }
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

int stat_ns(const struct stat *s, struct lstat *l, const char *path, int fd) {
  struct stat ns;
  if (!ns_of(s, path, fd, &ns, NULL)) return 0;
  if (S_ISREG(ns.st_mode)) {  // (the descriptor still has the file after its last name goes)
    ns.st_size = s->st_size; ns.st_blocks = s->st_blocks;
    ns.st_atimespec = s->st_atimespec; ns.st_mtimespec = s->st_mtimespec;
    struct timespec h = s->st_ctimespec, c = ns.st_ctimespec;
    if (h.tv_sec > c.tv_sec || (h.tv_sec == c.tv_sec && h.tv_nsec > c.tv_nsec)) ns.st_ctimespec = h;
  }
  ov_ns_lstat(&ns, l);
  return 1;
}

void stat_d2l(const struct stat *s, struct lstat *l, const char *path, int fd) {
  if (node_fd_at(s, path, fd, l)) return;
  memset(l, 0, sizeof *l);
  int have = dk_xattrs(s, path, fd);  // one listing for both
  if ((have & 4) && stat_ns(s, l, path, fd)) return;
  l->dev = dev_d2l(proc_dev(s->st_dev, path, fd)); l->ino = proc_ino(s->st_dev, s->st_ino);
  l->mode = guest_mode_m(s, path, fd, have); l->nlink = memfd_unnamed_at(path, fd) ? 0 : s->st_nlink;
  guest_owner_m(s, path, fd, &l->uid, &l->gid, have); l->rdev = rdev_d2l64(s->st_rdev); l->size = s->st_size;
  l->blksize = s->st_blksize; l->blocks = s->st_blocks;
  int minor = snd_minor(s->st_dev, s->st_ino);
  if (minor >= 0) { l->mode = 020666; l->rdev = (116 << 8) | minor; }
  if (gpu_node_st(s)) { l->mode = GPU_NODE_MODE; l->rdev = (GPU_NODE_MAJOR << 8) | GPU_NODE_MINOR; }  // the GPU's render node (vm/gpu.c)
  uint64_t nd;
  int node = tmp_node((uint64_t)s->st_dev, s->st_ino, &nd);  // (one mknod made in a tmpfs mount)
  if (node) { l->mode = (l->mode & 07777) | (uint32_t)node; l->rdev = nd; }
  l->atime = s->st_atimespec.tv_sec; l->atime_ns = s->st_atimespec.tv_nsec;
  l->mtime = s->st_mtimespec.tv_sec; l->mtime_ns = s->st_mtimespec.tv_nsec;
  l->ctime = s->st_ctimespec.tv_sec; l->ctime_ns = s->st_ctimespec.tv_nsec;
}

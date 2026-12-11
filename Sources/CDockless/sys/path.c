// The container's root and its bind mounts; resolving guest paths inside them like a chroot would
// (symlinks followed by hand, a cache of directories proven to be none), and the host calls' guard
// against a symlink appearing on a resolved path (NOFOLLOW_ANY).
#include "sys.h"
#include <dockless_testing.h>

static int under(const char *path, const char *dir);
static uint64_t dc_hash(const char *s);
static uint64_t dc_word(uint64_t h, uint32_t gen);
static int dc_has(uint64_t h);
static void dc_put(uint64_t h, uint32_t gen);
static int in_any_mount(const char *host);

char root[1024];
const char *sys_root_path(void) { return root; }
size_t rootlen;
char self_exe[1024];
uint64_t dkl_brk_start;
static struct { char guest[1024], host[1024], inroot[2048]; int ro; } mnts[MAXMNT];
static int nmnt;
static int mount_alias_any;  // (below)
static void place_mark(int h, const char *host, const char *g);

int sys_mount(const char *host, const char *guest, int ro) {
  if (nmnt == MAXMNT || guest[0] != '/' || host[0] != '/') return -1;
  strlcpy(mnts[nmnt].host, host, sizeof mnts[nmnt].host);
  strlcpy(mnts[nmnt].guest, guest, sizeof mnts[nmnt].guest);
  while (strlen(mnts[nmnt].guest) > 1 && mnts[nmnt].guest[strlen(mnts[nmnt].guest) - 1] == '/') mnts[nmnt].guest[strlen(mnts[nmnt].guest) - 1] = 0;
  snprintf(mnts[nmnt].inroot, sizeof mnts[nmnt].inroot, "%s%s", root, mnts[nmnt].guest);
  mnts[nmnt].ro = ro;
  for (int k = 0; k < nmnt; k++) if (under(mnts[k].host, host) || under(host, mnts[k].host)) mount_alias_any = 1;
  nmnt++;
  return 0;
}
int sys_mount_count(void) { return nmnt; }
const char *sys_mount_host(int i, int *ro) { if (ro) *ro = mnts[i].ro; return mnts[i].host; }
const char *sys_mount_guest(int i) { return mnts[i].guest; }

static int under(const char *path, const char *dir) {
  size_t n = strlen(dir);
  return !strncmp(path, dir, n) && (path[n] == 0 || path[n] == '/');
}
// a write to a path inside a read-only mount
int read_only(const char *host) {
  for (int i = 0; i < nmnt; i++) if (mnts[i].ro && under(host, mnts[i].host)) return 1;
  return 0;
}

// Directories resolution has found to be no symlink, so the readlink each path component costs is
// skipped for them next time. An entry is a 64-bit hash of the host path and the generation it was
// seen in; removing or renaming anything starts a new generation, since only that can turn a
// directory into a symlink. A stale or colliding entry cannot lead outside: every host call on a
// resolved path refuses a symlink anywhere in it (see NFA below), so the worst is an ELOOP.
// One word per slot, the hash mixed with the generation, read and written whole: no torn pair.
static uint64_t dcache[DC_SIZE];
static uint32_t dc_gen_local = 1, *dcg = &dc_gen_local;
static int dc_on;  // only for a root dockless owns (a container's, a build stage's): nothing else changes it
// The generation is shared by every engine on the same root (dockless exec runs another one): it lives in
// POSIX shared memory named after the root, so a removal in one is seen by all.
int dc_wanted;
void sys_path_cache(int on) { dc_wanted = on; }  // (set up once the root is known: sys_init)
void dc_setup(void) {
  uint64_t h = 1469598103934665603ull;
  for (const char *s = root; *s; s++) h = (h ^ (uint8_t)*s) * 1099511628211ull;
  char name[40];
  snprintf(name, sizeof name, "/dkl.%016llx", (unsigned long long)h);
  int fd = shm_open(name, O_RDWR | O_CREAT, 0600);
  if (fd < 0) return;  // (no cache, rather than one the others cannot invalidate)
  struct stat st;
  if (fstat(fd, &st) || (st.st_size < 4096 && ftruncate(fd, 4096))) { close(fd); return; }
  void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (p == MAP_FAILED) return;
  dcg = p;
  __atomic_add_fetch(dcg, 1, __ATOMIC_ACQ_REL);  // a new engine starts from a generation nobody cached in
  dc_on = 1;
}
static uint64_t dc_hash(const char *s) { uint64_t h = 1469598103934665603ull; for (; *s; s++) h = (h ^ (uint8_t)*s) * 1099511628211ull; return h; }
static uint64_t dc_word(uint64_t h, uint32_t gen) { return (h ^ ((uint64_t)gen * 0x9E3779B97F4A7C15ull)) | 1; }
static int dc_has(uint64_t h) {
  return __atomic_load_n(&dcache[h & (DC_SIZE - 1)], __ATOMIC_ACQUIRE) == dc_word(h, __atomic_load_n(&dc_gen, __ATOMIC_ACQUIRE));
}
static void dc_put(uint64_t h, uint32_t gen) { __atomic_store_n(&dcache[h & (DC_SIZE - 1)], dc_word(h, gen), __ATOMIC_RELEASE); }
void sys_dc_invalidate(void) { __atomic_add_fetch(&dc_gen, 1, __ATOMIC_ACQ_REL); }
// the generation of owners and modes (sys/perm.c's cache of searchable directories): the second word of the
// same shared page, every engine on the root seeing a chmod or a chown of another's; with the path's
// generation, which a rename or a removal moves
static uint32_t perm_gen_local = 1;
uint32_t sys_perm_gen(void) {
  uint32_t *g = dcg == &dc_gen_local ? &perm_gen_local : dcg + 1;
  return __atomic_load_n(g, __ATOMIC_ACQUIRE) * 0x10001u + __atomic_load_n(&dc_gen, __ATOMIC_ACQUIRE);
}
void sys_perm_changed(void) { __atomic_add_fetch(dcg == &dc_gen_local ? &perm_gen_local : dcg + 1, 1, __ATOMIC_ACQ_REL); }
// tests only (dockless_testing.h): no mounts and no cache, as before the first sys_init (the shared
// generation a cache mapped stays mapped; dkl_test_dc_unlink removes its name)
void dkl_test_path_reset(void) {
  nmnt = 0;
  dc_on = dc_wanted = 0;
  dcg = &dc_gen_local;
  memset(dcache, 0, sizeof dcache);
}

// Resolve a guest path to a host path inside root, following symlinks like a chroot would.
static int in_any_mount(const char *host) { for (int k = 0; k < nmnt; k++) if (under(host, mnts[k].host)) return 1; return 0; }
// /dev/fd/N/name (and /proc/self/fd/N/name): name below the directory descriptor N has open, as Linux
// follows the descriptor's link to it; here by the path the descriptor's directory has now
int sys_fd_dir_path(const char *guest, char *out, size_t n) {
  const char *d = !strncmp(guest, "/dev/fd/", 8) ? guest + 8 : !strncmp(guest, "/proc/self/fd/", 14) ? guest + 14 : NULL;
  if (!d) return 0;
  size_t k = strspn(d, "0123456789");
  if (!k || d[k] != '/') return 0;
  char gp[4096];
  int h = host_fd(atoi(d));
  struct stat st;
  if (h < 0 || sys_fd_fstat(h, &st)) return -9;  // EBADF
  if (!S_ISDIR(st.st_mode)) return -20;  // ENOTDIR: not a directory's descriptor
  if (sys_fd_guest(h, gp, sizeof gp) < 0) return -9;  // (the place it was opened through, a directory mounted twice)
  return snprintf(out, n, "%s%s", strcmp(gp, "/") ? gp : "", d + k) < (int)n ? 1 : -36;  // (the root's: one slash)
}

// (its buffer in a frame of its own: resolve_at recurses up to 40 deep, on a task's stack too)
__attribute__((noinline)) static int resolve_fd_dir(const char *base_host, const char *guest, char *out, int follow, int depth) {
  char below[4096];
  int k = sys_fd_dir_path(guest, below, sizeof below);
  if (k <= 0) return k ? k : 1;
  return resolve_at(base_host, below, out, follow, depth + 1);
}

// the mount the last resolve_at's walk ended in (-1: none), for sys_resolved_place
static __thread int ra_entered = -1, ra_enter_in = -1;
int resolve_at(const char *base_host, const char *guest, char *out, int follow, int depth) {
  if (depth > 40) return -40;
  if (follow < 0) follow = 0;  // (OV_ENTRY: the last link not followed, as here a trailing slash never follows one)
  if (!guest[0]) return -2;  // ENOENT: an empty path names nothing (AT_EMPTY_PATH is the caller's to handle)
  if (!strncmp(guest, "/dev/fd/", 8) || !strncmp(guest, "/proc/self/fd/", 14)) {  // /dev/fd/N/name
    int r = resolve_fd_dir(base_host, guest, out, follow, depth);
    if (r != 1) return r;
  }
  char cur[4096];
  if (guest[0] == '/') { memcpy(cur, root, rootlen + 1); }
  else strlcpy(cur, base_host, sizeof cur);
  // special host passthroughs
  if (net_dir[0] && !strcmp(guest, "/etc/hosts")) { snprintf(out, 4096, "%s/%s", net_dir, net_hosts); return 0; }
  if (!strcmp(guest, "/etc/resolv.conf")) return resolv_path(out);  // as Docker provides it
  if (guest[0] == '/' && (!strncmp(guest, "/proc/", 6) || !strcmp(guest, "/proc"))) return proc_path(guest, out, follow);
  if (!strncmp(guest, "/sys/devices/system/cpu/", 24)) return sys_cpu_path(guest + 24, out);
  if (guest[0] == '/' && !strncmp(guest, "/dev/", 5)) {  // a fixed set of host devices; the rest of /dev is the image's
    static const char *pass[] = {"null", "zero", "full", "random", "urandom", NULL};
    const char *d = guest + 5;
    // the terminal (-t), by its own names. Without one, /dev/tty is still there (the Mac's, which
    // openat refuses with ENXIO, as for a process with no controlling terminal); the others, ENXIO
    if (!strcmp(d, "tty") || !strcmp(d, "pts/0") || !strcmp(d, "console")) {
      if (!dkl_tty_path() && d[0] == 't') { strlcpy(out, "/dev/tty", 4096); return 0; }
      if (!dkl_tty_path()) return -6;
      strlcpy(out, dkl_tty_path(), 4096);
      return 0;
    }
    for (int k = 0; pass[k]; k++) if (!strcmp(d, pass[k])) { snprintf(out, 4096, "/dev/%s", d); return 0; }
    if (!strcmp(d, "stdin") || !strcmp(d, "stdout") || !strcmp(d, "stderr")) { snprintf(out, 4096, "/dev/fd/%d", host_fd(d[3] == 'i' ? 0 : d[3] == 'o' ? 1 : 2)); return 0; }
    if (!strncmp(d, "fd/", 3) && d[3] && strspn(d + 3, "0123456789") == strlen(d + 3)) { snprintf(out, 4096, "/dev/fd/%d", host_fd(atoi(d + 3))); return 0; }
    if (!strcmp(d, "fd")) { strlcpy(out, "/dev/fd", 4096); return 0; }
  }
  char buf[4096];
  strlcpy(buf, guest, sizeof buf);
  char *save, *p = strtok_r(buf, "/", &save);
  // the mount the walk went into (a directory mounted twice: its own place to leave by, and the place it
  // ends at); a relative link's walk goes on in the one its walk was in
  int entered = ra_enter_in;
  ra_enter_in = -1;
  int gone = 0;  // a component on the way is missing: nothing below it can be a symlink to follow
  uint64_t pend_h = 0;  // a component that answered as no symlink, until the next one proves it a directory
  uint32_t pend_gen = 0;
  int named = 0;  // the walk added a name last: a . or .. after it needs it a directory (Linux's ENOTDIR else)
  while (p) {
    char *next = strtok_r(NULL, "/", &save);
    if ((!strcmp(p, ".") || !strcmp(p, "..")) && named && !gone) {
      struct stat ds;
      if (!stat(cur, &ds) && !S_ISDIR(ds.st_mode)) return -20;  // (file/.. and file/. : ENOTDIR)
      named = 0;
    }
    if (!strcmp(p, ".")) { p = next; continue; }
    if (!strcmp(p, "..")) {
      if (gone) return -2;  // ENOENT: a missing directory has no parent to go back to, as Linux sees it
      int k;
      if (entered >= 0 && !strcmp(cur, mnts[entered].host)) k = entered;
      else for (k = 0; k < nmnt; k++) if (!strcmp(cur, mnts[k].host)) break;
      if (k < nmnt) {  // out of a mount: to the parent of its place in the container
        strlcpy(cur, mnts[k].inroot, sizeof cur);
        char *s = strrchr(cur, '/'); if (s && s - cur >= (long)rootlen) *s = 0; if (strlen(cur) < rootlen) cur[rootlen] = 0;
      } else if (!under(cur, root) && !({ int in = 0; for (int q = 0; q < nmnt; q++) in |= under(cur, mnts[q].host); in; })) {
        strcpy(cur, root);  // a base outside both (a synthetic /proc directory): its parent is not the host's
      } else {
        int in_mount = 0;
        for (k = 0; k < nmnt; k++) if (under(cur, mnts[k].host)) in_mount = 1;
        if (in_mount || strlen(cur) > rootlen) { char *s = strrchr(cur, '/'); if (s && (in_mount || s - cur >= (long)rootlen)) *s = 0; if (!in_mount && strlen(cur) < rootlen) cur[rootlen] = 0; }
      }
      if (cur[0] == 0) strcpy(cur, root);
      p = next;
      continue;
    }
    size_t l = strlen(cur);
    if (l + 1 + strlen(p) >= sizeof cur) return -36;
    if (cur[l - 1] != '/') cur[l++] = '/';
    strcpy(cur + l, p);
    named = 1;
    for (int k = 0; k < nmnt; k++) if (!strcmp(cur, mnts[k].inroot)) { strlcpy(cur, mnts[k].host, sizeof cur); l = 0; entered = k; break; }  // into a mount
    uint64_t dh = 0;
    if (gone && l) { p = next; continue; }  // (".." still walks back above, by name, as before)
    if (next && l && dc_on && !(nmnt && in_any_mount(cur))) {  // a directory on the way: known to be none? (not
      // under a bind mount: the Mac can change those behind this process's back)
      dh = dc_hash(cur);
      if (dc_has(dh)) { if (pend_h) { dc_put(pend_h, pend_gen); pend_h = 0; } p = next; continue; }
    }
    if ((next || follow) && l) {
      char link[4096];
      uint32_t gen = __atomic_load_n(&dc_gen, __ATOMIC_ACQUIRE);
      ssize_t n = readlink(cur, link, sizeof link - 1);
      // this component exists: the one before it is a directory, then, and is remembered (with the
      // generation read before its own lookup); this one waits for the same proof (readlink's EINVAL
      // is no proof by itself: a regular file answers it too)
      if ((n >= 0 || errno == EINVAL) && pend_h) { dc_put(pend_h, pend_gen); pend_h = 0; }
      if (n < 0 && errno == EINVAL && dh) { pend_h = dh; pend_gen = gen; }
      if (n < 0 && errno == ENOENT) gone = 1;
      if (n >= 0) {
        link[n] = 0;
        cur[l ? l - 1 : 0] = 0;  // parent
        if (l - 1 < rootlen && !in_any_mount(cur)) strcpy(cur, root);  // (a link at a mount's top: the mount, its path shorter than root's or not)
        char rest[4096];
        strlcpy(rest, link, sizeof rest);
        // append the remaining components
        if (next) { strlcat(rest, "/", sizeof rest); strlcat(rest, next, sizeof rest);
          char *q; while ((q = strtok_r(NULL, "/", &save))) { strlcat(rest, "/", sizeof rest); strlcat(rest, q, sizeof rest); } }
        ra_enter_in = rest[0] == '/' ? -1 : entered;  // (a relative link's walk goes on in the same mount)
        return resolve_at(cur, rest, out, follow, depth + 1);
      }
    }
    p = next;
  }
  strlcpy(out, cur, 4096);
  ra_entered = entered;  // (the mount the walk ended in, for sys_resolved_place)
  return 0;
}

// A directory mounted at more than one place has one host path, and a descriptor opened through one of
// them says only that path: the place it was opened through is kept by its host number (for such a
// directory only, with the path it had then: a descriptor whose path has changed since, or a number
// used again for another file, goes by its path again)
#define FDPLACES 65536  // host fds (vm/'s MAXHOSTFD)
static struct { char *g, *h; } fdplace[FDPLACES];
static os_unfair_lock fdplace_lock = OS_UNFAIR_LOCK_INIT;
static int mount_aliased(const char *host) {
  int n = 0;
  for (int k = 0; k < nmnt; k++) n += under(host, mnts[k].host);
  return n > 1;
}
int sys_mount_aliased(const char *host) { return nmnt > 1 && mount_aliased(host); }
int sys_mount_alias_any(void) { return mount_alias_any; }
// Without the layers, the place the path just resolved to host path host is at, in a directory mounted
// twice: the mount the walk went into, by the walk itself (its links and ".." as they were taken); 0 if
// it ended in none (or host is not below it)
int sys_resolved_place(const char *host, char *out, size_t n) {
  int k = ra_entered;
  if (k < 0 || k >= nmnt || !under(host, mnts[k].host)) return 0;
  return snprintf(out, n, "%s%s", mnts[k].guest, host + strlen(mnts[k].host)) < (int)n;
}
static void place_set(int h, char *g, char *hp) {
  os_unfair_lock_lock(&fdplace_lock);
  char *og = fdplace[h].g, *oh = fdplace[h].h;
  fdplace[h].g = g; fdplace[h].h = hp;
  os_unfair_lock_unlock(&fdplace_lock);
  free(og); free(oh);
}
void sys_fd_place_note(int h, const char *host, const char *g) {
  if (h < 0 || h >= FDPLACES || !nmnt || !mount_aliased(host)) return;
  char *gg = strdup(g);
  size_t n = strlen(gg);
  while (n > 1 && gg[n - 1] == '/') gg[--n] = 0;
  place_set(h, gg, strdup(host));
  place_mark(h, host, g);
}
void sys_fd_place_clear(int h) {
  if (h >= 0 && h < FDPLACES && __atomic_load_n(&fdplace[h].g, __ATOMIC_RELAXED)) place_set(h, NULL, NULL);
}
void sys_fd_place_copy(int to, int from) {
  if (to < 0 || to >= FDPLACES || from < 0 || from >= FDPLACES || !__atomic_load_n(&fdplace[from].g, __ATOMIC_RELAXED)) return;
  os_unfair_lock_lock(&fdplace_lock);
  char *g = fdplace[from].g ? strdup(fdplace[from].g) : NULL, *hp = fdplace[from].h ? strdup(fdplace[from].h) : NULL;
  os_unfair_lock_unlock(&fdplace_lock);
  place_set(to, g, hp);
}
// The place, as Linux keeps it, is the open file's own (its mount, struct file's f_path.mnt): dup, fork,
// SCM_RIGHTS and another engine's process have it too. A directory's or a read-only regular file's open
// file keeps it so: which of the mounts its host path is in (their order) it was had through, in status
// flags that do nothing for one: O_ASYNC saying it is a mark (the guest's FIOASYNC never reaches such a
// file: sys/file.c), O_FSYNC and O_DSYNC which mount (four of one directory: no other bit there is the
// engine's alone), hidden from the guest's F_GETFL and kept through its F_SETFL (sys_fd_marks); O_APPEND
// stays the guest's. One open for writing, one of another kind, one through a fifth mount, or one the
// guest opened with O_SYNC or O_DSYNC (which its F_SETFL cannot change, as Linux's cannot) has its place
// in the table above alone (this engine's, by number)
#define MARKED O_ASYNC
#define MARKS (O_FSYNC | O_DSYNC | MARKED)
static int marks_of(int ord) { return MARKED | ((ord - 1) & 1 ? O_FSYNC : 0) | ((ord - 1) & 2 ? O_DSYNC : 0); }
static int ord_of(int fl) { return !(fl & MARKED) ? 0 : 1 + (fl & O_FSYNC ? 1 : 0) + (fl & O_DSYNC ? 2 : 0); }
static int markable(int h, int *fl) {
  struct stat st;
  *fl = fcntl(h, F_GETFL);
  return *fl >= 0 && !fstat(h, &st) && (S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && (*fl & O_ACCMODE) == O_RDONLY));
}
// (mount_alias_any: two mounts with one host directory, or one in another's: places to tell apart)
// which of the mounts host is in, in their order, place g is at (1-based; 0: none)
static int mount_ordinal(const char *host, const char *g) {
  int ord = 0;
  for (int k = 0; k < nmnt; k++) {
    if (!under(host, mnts[k].host)) continue;
    ord++;
    char h[4096];
    if (under(g, mnts[k].guest) && snprintf(h, sizeof h, "%s%s", mnts[k].host, g + strlen(mnts[k].guest)) < (int)sizeof h && !strcmp(h, host)) return ord;
  }
  return 0;
}
static void place_mark(int h, const char *host, const char *g) {
  int fl, o;
  // (the guest's own O_SYNC or O_DSYNC: those its, no mark)
  if (h < 0 || !markable(h, &fl) || (fl & MARKS) || (o = mount_ordinal(host, g)) <= 0 || o > 4) return;
  fcntl(h, F_SETFL, fl | marks_of(o));
}
// the status flags fd h's mark is in (to hide from the guest's F_GETFL, to keep through its F_SETFL): 0
// unless mounts share a directory and h is one marked
int sys_fd_marks(int h) {
  int fl;
  char hp[4096];
  if (!mount_alias_any || !markable(h, &fl) || !(fl & MARKED) || fcntl(h, F_GETPATH, hp) < 0 || !mount_aliased(hp)) return 0;
  return fl & MARKS;
}
// the guest's F_SETFL of fd h (host flags; O_APPEND and O_NONBLOCK alone): a mark kept, and the guest's
// own O_SYNC or O_DSYNC, as Linux's F_SETFL leaves them
int sys_fd_setfl(int h, int want) {
  int fl = fcntl(h, F_GETFL);
  if (fl < 0) return -1;
  return fcntl(h, F_SETFL, want | (fl & (O_FSYNC | O_DSYNC)) | sys_fd_marks(h));  // (O_ASYNC otherwise off, as Linux's FASYNC)
}

// fd h's guest path, its host path hp (F_GETPATH's) given: the place it was opened through, else
// hp's own
void sys_fd_place(int h, const char *hp, char *out, size_t n) {
  if (h >= 0 && h < FDPLACES && __atomic_load_n(&fdplace[h].g, __ATOMIC_RELAXED)) {  // (none: no lock taken)
    os_unfair_lock_lock(&fdplace_lock);
    int ok = fdplace[h].g && !strcmp(fdplace[h].h, hp);
    if (ok) strlcpy(out, fdplace[h].g, n);
    os_unfair_lock_unlock(&fdplace_lock);
    if (ok) return;
  }
  int fl, o;
  if (mount_alias_any && mount_aliased(hp) && markable(h, &fl) && (o = ord_of(fl))) {  // the open file's mark (dup'ed, passed by SCM_RIGHTS)
    for (int k = 0; k < nmnt; k++)
      if (under(hp, mnts[k].host) && !--o) { snprintf(out, n, "%s%s", mnts[k].guest, hp + strlen(mnts[k].host)); return; }
  }
  sys_host_to_guest(hp, out, n);  // (the terminal's own name inside too)
}
// memfd_create's files: unlinked files in dockless's private directory, which Linux names "/memfd:NAME
// (deleted)" (a /proc/self/fd link, an exec's /proc/self/exe): the name kept on the file itself (an xattr),
// as long as it is, wherever its fds go (another engine's too)
#define MEMFD_XATTR "dev.tnayuki.dockless.memfd"
// memfds made with a path still (host fds): the path goes as the fd closes (fd_closed)
static uint8_t memfd_linked[65536 / 8];
void memfd_made(int fd) { if (fd >= 0 && fd < 65536) __atomic_or_fetch(&memfd_linked[fd / 8], (uint8_t)(1 << (fd % 8)), __ATOMIC_RELAXED); }
void memfd_closing(int fd) {
  if (fd < 0 || fd >= 65536 || !(__atomic_load_n(&memfd_linked[fd / 8], __ATOMIC_RELAXED) & (1 << (fd % 8)))) return;
  __atomic_and_fetch(&memfd_linked[fd / 8], (uint8_t)~(1 << (fd % 8)), __ATOMIC_RELAXED);
  // (only a memfd's own path: the number may be another file's by now, if it was closed some other way)
  char p[PATH_MAX], dir[PATH_MAX], want[PATH_MAX + 8], name[8];
  const char *pd = sys_private_dir();
  if (!pd || !realpath(pd, dir)) return;
  snprintf(want, sizeof want, "%s/memfd.", dir);  // (F_GETPATH's is the resolved path: /private/var)
  if (fcntl(fd, F_GETPATH, p) >= 0 && !strncmp(p, want, strlen(want)) && fgetxattr(fd, MEMFD_XATTR, name, sizeof name, 0, 0) >= 0) unlink(p);
}
void memfd_named(int fd, const char *name) {
  size_t l = strnlen(name, 249);  // (Linux's longest; the VM checked it ends within: vm/syscall.c)
  fsetxattr(fd, MEMFD_XATTR, name, l, 0, 0);
}
static int memfd_guest(int h, char *out, size_t n) {
  struct stat st;
  char name[256];
  if (fstat(h, &st) || !S_ISREG(st.st_mode)) return -1;  // (its path kept a while: memfd_made)
  ssize_t l = fgetxattr(h, MEMFD_XATTR, name, sizeof name - 1, 0, 0);
  if (l < 0) return -1;
  name[l] = 0;
  snprintf(out, n, "/memfd:%s (deleted)", name);
  return 0;
}
// what an fd that is no file is, as /proc's link to it says: anon_inode:[eventfd] or [timerfd] (NULL: none here)
const char *sys_fd_anon(int h) {
  if (!nefd) return NULL;
  pthread_mutex_lock(&efd_lock);
  int i = efd_index(h);
  const char *a = i < 0 ? NULL : efds[i].timer ? "anon_inode:[timerfd]" : "anon_inode:[eventfd]";
  pthread_mutex_unlock(&efd_lock);
  return a;
}
// the same from the fd alone: -1 if it has no path
int sys_fd_guest(int h, char *out, size_t n) {
  char hp[4096];
  if (!memfd_guest(h, out, n)) return 0;
  if (sys_fd_path(h, hp) < 0) return -1;
  sys_fd_place(h, hp, out, n);
  return 0;
}

// whether a guest path (canonical) is none resolve_at gives a meaning of its own (/proc, /dev's devices,
// /sys, the network's files): root's file there, or a mount's, is what the guest sees
int sys_path_plain(const char *g) {
  return strcmp(g, "/proc") && strncmp(g, "/proc/", 6) && strcmp(g, "/dev") && strncmp(g, "/dev/", 5) && strcmp(g, "/sys") &&
         strncmp(g, "/sys/", 5) && strcmp(g, "/etc/hosts") && strcmp(g, "/etc/resolv.conf");
}

// whether a host path is the container's: under its root or in a mount (not dockless's /proc, a host device)
int sys_host_ours(const char *host) {
  for (int i = 0; i < nmnt; i++) if (under(host, mnts[i].host)) return 1;
  return !strncmp(host, root, rootlen) && (host[rootlen] == '/' || host[rootlen] == 0);
}

// whether a mount's place is guest path g (canonical) itself
int sys_mount_point(const char *g) {
  for (int k = 0; k < nmnt; k++) if (!strcmp(mnts[k].guest, g)) return 1;
  return 0;
}

// a guest path in a mount (canonical: no link, "." or ".." in it): its host path, the innermost mount's
int sys_mount_path(const char *g, char *out) {
  int b = -1;
  for (int k = 0; k < nmnt; k++) if (under(g, mnts[k].guest) && (b < 0 || strlen(mnts[k].guest) > strlen(mnts[b].guest))) b = k;
  if (b < 0) return -2;
  int n = snprintf(out, 4096, "%s%s", mnts[b].host, g + strlen(mnts[b].guest));
  return n < 0 || n >= 4096 ? -36 : 0;
}

// A name with a trailing slash, for a call that acts on the entry itself (unlink, rmdir, rename), without
// the layers (with them, OV_ENTRY's lookup says it): ENOTDIR when what is there is no directory, a link to
// one too; 0 else, a missing entry too (the call's own to say)
int sys_slash_entry(int dirfd, const char *guest) {
  size_t n = strlen(guest);
  if (sys_ov_on() || n < 2 || guest[n - 1] != '/') return 0;
  char g[4096], h[4096];
  if (n >= sizeof g) return 0;
  memcpy(g, guest, n + 1);
  while (n > 1 && g[n - 1] == '/') g[--n] = 0;
  struct stat st;
  if (sys_ov_on()) {
    struct ovr o;
    int r = ov_at(dirfd, g, 0, &o);
    if (r < 0 || (r == 0 && !o.where)) return 0;
    if (r == 0) return S_ISDIR(o.where == 1 ? o.ust.st_mode : idx_mode(o.e)) ? 0 : -20;
    if (o.host[0]) return fstatat(AT_FDCWD, o.host, &st, AT_SYMLINK_NOFOLLOW) || S_ISDIR(st.st_mode) ? 0 : -20;
  }
  if (at_path(dirfd, g, h, 0) || fstatat(AT_FDCWD, h, &st, AT_SYMLINK_NOFOLLOW)) return 0;
  return S_ISDIR(st.st_mode) ? 0 : -20;
}

// An open with O_CREAT of a name with a trailing slash: Linux walks to its parent, then refuses it, EISDIR,
// whatever is there (nothing made, copied up or uncovered); an error on the way to the parent first
int sys_create_slash(int dirfd, const char *guest) {
  char g[4096], h[4096];
  size_t n = strlcpy(g, guest, sizeof g);
  if (n >= sizeof g) return -36;
  while (n > 1 && g[n - 1] == '/') g[--n] = 0;
  char *s = strrchr(g, '/');
  if (!s) strcpy(g, ".");  // (the parent: dirfd's directory)
  else s[s == g] = 0;
  struct stat st;
  if (sys_ov_on()) {
    struct ovr o;
    int r = ov_at(dirfd, g, 1, &o);
    if (r < 0) return r;
    if (r == 0) return !o.where ? -2 : S_ISDIR(o.where == 1 ? o.ust.st_mode : idx_mode(o.e)) ? -21 : -20;
    if (o.host[0]) return stat(o.host, &st) ? -lerr(errno) : S_ISDIR(st.st_mode) ? -21 : -20;
  }
  int r = at_path(dirfd, g, h, 1);
  if (r) return r;
  return stat(h, &st) ? -lerr(errno) : S_ISDIR(st.st_mode) ? -21 : -20;
}

__thread const char *dkl_cwd;  // in a VM: the host path of the current process's working directory
__thread const char *dkl_gcwd;  // and its guest path (a directory mounted twice: the place the process is in)

int sys_resolve(const char *guest, char *out, int follow) {
  if (sys_ov_on()) { int r = ov_host_path(-100, guest, follow, 0, out); if (r != 1) return r; }
  char cwd[4096];
  if (dkl_cwd) strlcpy(cwd, dkl_cwd, sizeof cwd);
  else if (!getcwd(cwd, sizeof cwd)) strcpy(cwd, root);
  if (!sys_ov_on() && guest[0] && guest[0] != '/' && dkl_gcwd && dkl_gcwd[0] == '/' && sys_mount_aliased(cwd)) {  // ("": ENOENT, resolve_at's)  // (a directory mounted
    char g[4096];  // twice: from the place the process is in, the host path being both)
    if (snprintf(g, sizeof g, "%s/%s", strcmp(dkl_gcwd, "/") ? dkl_gcwd : "", guest) >= (int)sizeof g) return -36;
    return resolve_at(cwd, g, out, follow, 0);
  }
  return resolve_at(cwd, guest, out, follow, 0);
}

int sys_resolve_w(const char *guest, char *out, int follow) {
  if (sys_ov_on()) { int r = ov_host_path(-100, guest, follow, 1, out); if (r != 1) return r; }
  return sys_resolve(guest, out, follow);
}

// For *at calls: AT_FDCWD or absolute → resolve; relative to a dirfd → resolve against that dir's path.
// With the layers (sys/overlay.c): what the image has there copied up first.
static int at_path_ov(int dirfd, const char *guest, char *out, int follow, int write) {
  int r = ov_host_path(dirfd, guest, follow, write, out);
  if (r != 1) return r;
  if (vfd_is(dirfd)) {  // (a relative path from an image's directory into a mount)
    char g[4096];
    char vc[4096];
    if (vfd_canon(dirfd, vc)) return -2;
    snprintf(g, sizeof g, "%s/%s", vc, guest);
    return sys_resolve(g, out, follow);
  }
  return 2;
}
int at_path(int dirfd, const char *guest, char *out, int follow) {
  if (sys_ov_on()) { int r = at_path_ov(dirfd, guest, out, follow, 0); if (r != 2) return r; }
  if (guest[0] == '/' || dirfd == -100) return sys_resolve(guest, out, follow);
  char base[4096];
  struct stat st;
  if (fstat(dirfd, &st) || fcntl(dirfd, F_GETPATH, base) < 0) return -9;
  if (!S_ISDIR(st.st_mode)) return -20;  // ENOTDIR, as Linux: a file's path is no base
  if (guest[0] && sys_mount_aliased(base)) {  // a directory mounted twice: from the place the descriptor was opened through ("": resolve_at's ENOENT)
    char g[4096], b[4096];
    sys_fd_place(dirfd, base, b, sizeof b);
    if (b[0] == '/' && snprintf(g, sizeof g, "%s/%s", strcmp(b, "/") ? b : "", guest) < (int)sizeof g) return resolve_at(base, g, out, follow, 0);
  }
  return resolve_at(base, guest, out, follow, 0);
}
// The resolved path is checked once and used later by the host call: a guest thread could swap a
// directory on it for a symlink in between. Every host call on a resolved path therefore refuses a
// symlink anywhere in it (resolution already followed the guest's own links, and the root, the
// mounts and dockless's directories are real paths); the few calls without such a flag go through
// their parent directory, opened the same way.
int parent_fd(const char *path, const char **base) {
  char dir[4096];
  const char *s = strrchr(path, '/');
  if (!s) { errno = ENOENT; return -1; }
  size_t n = s == path ? 1 : (size_t)(s - path);
  if (n >= sizeof dir) { errno = ENAMETOOLONG; return -1; }
  memcpy(dir, path, n); dir[n] = 0;
  *base = s + 1;
  return open(dir, O_SEARCH | O_NOFOLLOW_ANY | O_CLOEXEC);  // search only: making an entry needs no listing
}
// the root and the mount points have their parent outside the sandbox: they exist, and are no links
int top_exists(const char *p) { struct stat st; return !fstatat(AT_FDCWD, p, &st, NFA) && !S_ISLNK(st.st_mode); }
int mkdir_nfa(const char *p, mode_t m) { const char *b; int d = parent_fd(p, &b); if (d < 0) { if (top_exists(p)) errno = EEXIST; return -1; } int r = mkdirat(d, b, m), e = errno; close(d); errno = e; return r; }
int symlink_nfa(const char *t, const char *p) { const char *b; int d = parent_fd(p, &b); if (d < 0) { if (top_exists(p)) errno = EEXIST; return -1; } int r = symlinkat(t, d, b), e = errno; close(d); errno = e; return r; }
ssize_t readlink_nfa(const char *p, char *buf, size_t n) { const char *b; int d = parent_fd(p, &b); if (d < 0) { if (top_exists(p)) errno = EINVAL; return -1; } ssize_t r = readlinkat(d, b, buf, n); int e = errno; close(d); errno = e; return r; }
int truncate_nfa(const char *p, off_t len) {
  int fd = open(p, O_WRONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC);  // (a FIFO must not block the open)
  if (fd < 0) return errno == ENXIO ? (errno = EINVAL, -1) : -1;
  struct stat st;
  int r = fstat(fd, &st) ? -1 : !S_ISREG(st.st_mode) ? (errno = EINVAL, -1) : ftruncate(fd, len), e = errno;
  close(fd); errno = e; return r;
}

// a change through a descriptor whose file sits in a read-only mount
int fd_read_only(int fd) {
  if (!nmnt) return 0;
  char h[4096];
  return fcntl(fd, F_GETPATH, h) >= 0 && read_only(h);
}
// the same, for a call that changes what it names: EROFS inside a read-only mount
int at_path_w(int dirfd, const char *guest, char *out, int follow) {
  int r = sys_ov_on() ? at_path_ov(dirfd, guest, out, follow, 1) : 2;
  if (r == 2) r = at_path(dirfd, guest, out, follow);
  return r ? r : read_only(out) ? -30 : 0;
}

// guest view of a host path (strip root)
void host_to_guest(const char *host, char *out, size_t n) {
  for (int i = 0; i < nmnt; i++)
    if (under(host, mnts[i].host)) { snprintf(out, n, "%s%s", mnts[i].guest, host + strlen(mnts[i].host)); return; }
  if (!strncmp(host, root, rootlen) && (host[rootlen] == '/' || host[rootlen] == 0)) strlcpy(out, host[rootlen] ? host + rootlen : "/", n);
  else strlcpy(out, host, n);
}

void sys_host_to_guest(const char *host, char *out, size_t n) {
  if (dkl_tty_path() && !strcmp(host, dkl_tty_path())) { strlcpy(out, "/dev/pts/0", n); return; }  // the terminal's name inside, as Docker's
  host_to_guest(host, out, n);
}

// readlink of a guest path, as readlinkat(AT_FDCWD) answers it (an image's link from its table): its
// length, -EINVAL for what is not a link, or another -errno
int64_t sys_guest_readlink(const char *guest, char *out, size_t n) {
  char host[4096];
  int walked = 0;
  if (sys_ov_on()) {
    struct ovr o;
    int ir = ov_at(-100, guest, 0, &o);
    if (ir < 0) return ir;
    if (ir == 1 && o.host[0]) { strlcpy(host, o.host, sizeof host); walked = 1; }
    if (ir == 0 && o.where == 0) return -2;
    if (ir == 0 && o.where == 2) {
      if (!S_ISLNK(idx_mode(o.e))) return -22;
      size_t k;
      const char *t = idx_link(o.e, &k);
      if (k > n) k = n;
      memcpy(out, t, k);
      return (int64_t)k;
    }
  }
  int r;
  if (!walked && (r = at_path(-100, guest, host, 0))) return r;
  ssize_t k = readlink_nfa(host, out, n);
  return k < 0 ? -(int64_t)lerr(errno) : k;
}

// A guest path as Linux's d_path gives a file's: absolute, its links followed and its . and .. gone (.. the
// parent of what is there, a link before it followed first). 0, or -ELOOP, -ENAMETOOLONG; a part that is not
// there is kept as given.
int sys_guest_canon(const char *path, char *out, size_t n) {
  char todo[8192], res[4096] = "";
  size_t rl = 0;
  int links = 0;
  if (strlcpy(todo, path, sizeof todo) >= sizeof todo) return -36;
  const char *p = todo;
  while (*p) {
    while (*p == '/') p++;
    if (!*p) break;
    const char *e = strchr(p, '/');
    size_t k = e ? (size_t)(e - p) : strlen(p);
    if (k == 1 && p[0] == '.') { p += k; continue; }
    if (k == 2 && p[0] == '.' && p[1] == '.') {
      char *s = strrchr(res, '/');
      if (s) { *s = 0; rl = (size_t)(s - res); }
      p += k;
      continue;
    }
    if (rl + 1 + k >= sizeof res) return -36;
    res[rl++] = '/';
    memcpy(res + rl, p, k);
    rl += k;
    res[rl] = 0;
    p += k;
    char t[4096];
    int64_t tl = sys_guest_readlink(res, t, sizeof t - 1);
    if (tl < 0) continue;  // not a link (or not there): as it is
    if (++links > 40) return -40;
    t[tl] = 0;
    char rest[8192];
    if ((size_t)snprintf(rest, sizeof rest, "%s/%s", t, p) >= sizeof rest) return -36;
    if (t[0] == '/') { rl = 0; res[0] = 0; }
    else { char *s = strrchr(res, '/'); *s = 0; rl = (size_t)(s - res); }  // the link's directory
    strlcpy(todo, rest, sizeof todo);
    p = todo;
  }
  if (!rl) strcpy(res, "/");
  if (strlcpy(out, res, n) >= n) return -36;
  return 0;
}

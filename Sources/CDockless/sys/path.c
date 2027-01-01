// The container's root and its bind mounts; resolving guest paths inside them like a chroot would
// (symlinks followed by hand, a cache of directories proven to be none), and the host calls' guard
// against a symlink appearing on a resolved path (NOFOLLOW_ANY).
#include "sys.h"
#include <sys/queue.h>
#include <dockless_testing.h>

static int under(const char *path, const char *dir);
static uint64_t dc_hash(const char *s);
static uint64_t dc_word(uint64_t h, uint32_t gen);
static int dc_has(uint64_t h);
static void dc_put(uint64_t h, uint32_t gen);
static int in_any_mount(const char *host);
static int mount_aliased(const char *host);
static int walk_guest(const char *h, int k, char *g, size_t n);

char root[1024] = {0};
const char *sys_root_path(void) { return root; }
size_t rootlen = 0;
char self_exe[1024] = {0};
uint64_t dkl_brk_start = 0;
static struct { char guest[1024], host[1024]; int ro, caller; } mnts[MAXMNT];
static int nmnt;
static int mount_alias_any;  // (below)
static void place_mark(int h, const char *host, const char *g);

// flags: 1 read-only, 2 the Mac user's own files (sys/identity.c's guest_owner: owned by whoever asks)
int sys_mount(const char *host, const char *guest, int flags) {
  if (nmnt == MAXMNT || guest[0] != '/' || host[0] != '/') return -1;
  strlcpy(mnts[nmnt].host, host, sizeof mnts[nmnt].host);
  strlcpy(mnts[nmnt].guest, guest, sizeof mnts[nmnt].guest);
  while (strlen(mnts[nmnt].guest) > 1 && mnts[nmnt].guest[strlen(mnts[nmnt].guest) - 1] == '/') mnts[nmnt].guest[strlen(mnts[nmnt].guest) - 1] = 0;
  mnts[nmnt].ro = flags & 1;
  mnts[nmnt].caller = (flags >> 1) & 1;
  for (int k = 0; k < nmnt; k++) if (under(mnts[k].host, host) || under(host, mnts[k].host)) mount_alias_any = 1;
  if (rootlen && (under(root, host) || under(host, root))) mount_alias_any = 1;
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
// Whether host path host, in mount k's directory, is the root's own all the same: a mount whose source holds
// the root (-v ~:/home/me with the root under ~) shows the root's files at its place too, and they are the
// root's unless they were reached through it
static int root_within(const char *host, int k) { return rootlen && strlen(mnts[k].host) <= rootlen && under(host, root); }
// a write to a path inside a read-only mount, or in /proc/sys or the cgroup filesystem (read-only, as Docker
// mounts them: their values are dockless's, not settings a write could change). g: the guest path it was reached at, when known (NULL:
// not), by which a file of the root's is in a mount that holds the root
int read_only_at(const char *host, const char *g) {
  for (int i = 0; i < nmnt; i++) {
    if (!mnts[i].ro || !under(host, mnts[i].host)) continue;
    char at[4096];
    if (!root_within(host, i)) return 1;
    if (!g || walk_guest(host, i, at, sizeof at)) continue;
    size_t n = strlen(at);
    if (!strncmp(at, g, n) && !g[n + strspn(g + n, "/")]) return 1;  // (as asked for, a directory's trailing slash with it)
  }
  size_t pl = strlen(proc_dir);
  if (!pl || strncmp(host, proc_dir, pl)) return 0;
  return under(host + pl, "-mm") || under(host + pl, "-cgroup") || under(host + pl, "/sys");
}
int read_only(const char *host) { return read_only_at(host, NULL); }

// The innermost mount canonical guest path g is in, across the bind mounts and the mounted name stores
// (sys/overlay.c's trees): a bind's index, MNT_TREE + a store's number, -1 for root's own; *ro whether it
// is read-only (root's: no)
int sys_guest_mount(const char *g, int *ro) {
  int b = -1;
  size_t bl = 0;
  for (int k = 0; k < nmnt; k++) {
    size_t gl = strlen(mnts[k].guest);
    if (under(g, mnts[k].guest) && (b < 0 || gl > bl)) { b = k; bl = gl; }
  }
  int t = sys_ov_on() && ov_tree_count() ? ov_tree_of(g, strlen(g)) : 0;
  if (t && (b < 0 || strlen(ov_tree_guest(t)) > bl)) { if (ro) ov_tree_host(t, ro); return MNT_TREE + t; }
  if (ro) *ro = b >= 0 && mnts[b].ro;
  return b;
}

// a mount's place, canonical guest path g itself: a bind's or a mounted store's
int sys_mount_top(const char *g) {
  return sys_mount_point(g) || (sys_ov_on() && ov_tree_count() && ov_tree_point(g, strlen(g)));
}

// /etc/hosts and /etc/resolv.conf mounted by the container's own -v (as given, before an image's link on
// the way is followed; or a mount's place canonically, however given): then the mount's, not the engine's
// own file, as Docker leaves its own out
static int net_files_mounted;  // 1 /etc/hosts, 2 /etc/resolv.conf
void sys_mount_net_file(const char *given) {
  char g[1024];
  size_t n = 0;
  for (const char *s = given; *s && n + 1 < sizeof g; s++) if (*s != '/' || !n || g[n - 1] != '/') g[n++] = *s;
  while (n > 1 && g[n - 1] == '/') n--;
  g[n] = 0;
  if (!strcmp(g, "/etc/hosts")) net_files_mounted |= 1;
  if (!strcmp(g, "/etc/resolv.conf")) net_files_mounted |= 2;
}
int sys_net_file_mounted(const char *g) {
  return ((net_files_mounted & 1) && !strcmp(g, "/etc/hosts")) || ((net_files_mounted & 2) && !strcmp(g, "/etc/resolv.conf")) || sys_mount_point(g);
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
int dc_wanted = 0;
void sys_path_cache(int on) { dc_wanted = on; }  // (set up once the root is known: sys_init)
// dir as the engine has it (resolved before entering the sandbox)
void root_shm_name(const char *dir, enum root_shm kind, char name[40]) {
  static const char *prefix[] = { [ROOT_PATH] = "dkl", [ROOT_OVERLAY] = "dklo", [ROOT_EVENTS] = "dkle" };
  snprintf(name, 40, "/%s.%016llx", prefix[kind], (unsigned long long)dc_hash(dir));
}
void dkl_test_root_name(const char *dir, int kind, char name[40]) {
  if (kind >= ROOT_PATH && kind <= ROOT_EVENTS) root_shm_name(dir, kind, name);
}
int root_shm_open(const char *dir, enum root_shm kind, int flags) {
  char name[40];
  root_shm_name(dir, kind, name);
  return shm_open(name, flags, 0600);
}
void dkl_root_destroy(const char *dir) {
  char name[40];
  for (int i = ROOT_PATH; i <= ROOT_EVENTS; i++) {
    root_shm_name(dir, i, name);
    shm_unlink(name);
  }
}
// The server changed a live root. Its engines still have these pages mapped.
int root_touch_fd(int fd, int permissions) {
  struct stat st;
  if (fstat(fd, &st) || st.st_size < 4096) return -1;
  uint32_t *g = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (g == MAP_FAILED) return -1;
  __atomic_add_fetch(g, 1, __ATOMIC_ACQ_REL);
  if (permissions) __atomic_add_fetch(g + 1, 1, __ATOMIC_ACQ_REL);
  munmap(g, 4096);
  return 0;
}
int dkl_layers_touch(const char *rootdir) {
  char rp[PATH_MAX];
  if (!realpath(rootdir, rp)) return -1;
  int result = 0;
  for (int i = ROOT_PATH; i <= ROOT_OVERLAY; i++) {
    int fd = root_shm_open(rp, i, O_RDWR);
    if (fd < 0) {
      if (errno != ENOENT) result = -1;
      continue;
    }
    if (root_touch_fd(fd, i == ROOT_PATH)) result = -1;
    close(fd);
  }
  return result;
}
void dc_setup(void) {
  int fd = root_shm_open(root, ROOT_PATH, O_RDWR | O_CREAT);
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
  net_files_mounted = 0;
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

// the mount the last resolve_at's walk ended in (-1: none), for sys_resolved_place; the one a relative walk
// starts in (-1: root), set by its caller
static __thread int ra_entered = -1, ra_enter_in = -1;
// what the last lookup for a host call found its entry at (sys_lookup_place): 1 resolve_at's walk, ended in
// ra_entered; 2 the layers', at canonical guest path lk_guest (in a bind mount)
static __thread int lk_kind;
static __thread char lk_guest[4096];
void sys_lookup_note(const char *canon) { strlcpy(lk_guest, canon, sizeof lk_guest); lk_kind = 2; }

// the guest path host path h is at, a walk being in mount k (-1: root): 0, or -1 when h is outside it
static int walk_guest(const char *h, int k, char *g, size_t n) {
  const char *base = k >= 0 ? mnts[k].host : root;
  if (!under(h, base)) return -1;
  const char *pre = k >= 0 && strcmp(mnts[k].guest, "/") ? mnts[k].guest : "", *rest = h + strlen(base);
  if (!*pre && !*rest) rest = "/";
  return snprintf(g, n, "%s%s", pre, rest) < (int)n ? 0 : -1;
}
// the mount whose place host path cur is at, the walk being in mount k (-1: root): its index, -1 for none
// (its buffer in a frame of its own: resolve_at recurses up to 40 deep, on a task's stack too)
__attribute__((noinline)) static int mount_entered(const char *cur, int k) {
  char g[4096];
  if (walk_guest(cur, k, g, sizeof g)) return -1;
  for (int m = 0; m < nmnt; m++) if (m != k && !strcmp(g, mnts[m].guest)) return m;
  return -1;
}
// canonical guest path g's host path (no link in it): the innermost mount's, else root's; that mount (-1: root)
static int mount_place(const char *g, char *out, size_t n) {
  int b = -1;
  for (int k = 0; k < nmnt; k++) if (under(g, mnts[k].guest) && (b < 0 || strlen(mnts[k].guest) > strlen(mnts[b].guest))) b = k;
  if (b >= 0) snprintf(out, n, "%s%s", mnts[b].host, g + strlen(mnts[b].guest));
  else snprintf(out, n, "%s%s", root, strcmp(g, "/") ? g : "");
  return b;
}
// out of mount k by "..": the parent of its place, its host path in cur (root's, or an outer mount's); that mount
__attribute__((noinline)) static int mount_out(int k, char *cur, size_t n) {
  char g[1024];
  strlcpy(g, mnts[k].guest, sizeof g);
  char *s = strrchr(g, '/');
  if (s) s[s == g] = 0;
  return mount_place(g, cur, n);
}
// The mount a relative walk from host directory base starts in (-1: root). By gb, the guest path base is at
// (the working directory's, a descriptor's place), when given: the innermost mount that has base at gb, as
// two mounts may share a host directory (project:/app with project/src:/src). Without it, or when none
// does, the mount with the longest host path holding base. Root's own directories stay root's when a mount's
// source holds the whole root (root_within), unless gb is in that mount.
static int base_mount(const char *base, const char *gb) {
  int b = -1, inroot = under(base, root);
  for (int k = 0; k < nmnt; k++) {
    if (!under(base, mnts[k].host) || (!gb && root_within(base, k))) continue;
    char g[4096];
    if (gb && (walk_guest(base, k, g, sizeof g) || strcmp(g, gb))) continue;
    if (b < 0 || (gb ? strlen(mnts[k].guest) > strlen(mnts[b].guest) : strlen(mnts[k].host) > strlen(mnts[b].host))) b = k;
  }
  return b < 0 && gb && !inroot ? base_mount(base, NULL) : b;
}

// the mount /proc/<pid>/cwd or root, whose directory is base, is in: by the guest path the link names
// (dkl_proc_place, the lookup's that found base), as base may have more places than one (-1: root)
static int proc_link_mount(const char *base) { return base_mount(base, dkl_proc_place[0] == '/' ? dkl_proc_place : NULL); }
// a path of /proc's; and a name relative to the directory rel below it
static __attribute__((noinline)) int resolve_proc(const char *guest, char *out, int follow, int depth) {
  char at[4096];
  // On a plain root the overlay's link walk has not run. Continue below a
  // process's cwd or root in the guest tree, including a ".." immediately
  // after the link and names supplied relative to a /proc/<pid> fd.
  if (strstr(guest, "/cwd/") || strstr(guest, "/root/")) {
    if (proc_plain(guest, at)) return -36;
    char *link = strchr(at + 6, '/');
    if (link && (!strncmp(link, "/cwd/", 5) || !strncmp(link, "/root/", 6))) {
      char *tail = strchr(link + 1, '/');
      *tail++ = 0;
      char base[4096];
      int r = proc_path(at, base, 1);
      if (r) return r;
      int in = proc_link_mount(base);
      if (!*tail) { strlcpy(out, base, 4096); ra_entered = in; lk_kind = 1; return 0; }
      ra_enter_in = in;
      return resolve_at(base, tail, out, follow, depth + 1);
    }
  }
  int up = proc_up(guest, at);
  if (up) return up < 0 ? up : resolve_at(root, at, out, follow, depth + 1);
  int r = proc_path(guest, out, follow);
  if (!r && follow && dkl_proc_place[0]) { ra_entered = proc_link_mount(out); lk_kind = 1; }
  return r;
}
static __attribute__((noinline)) int resolve_from_proc(const char *rel, const char *name, char *out, int follow, int depth) {
  char at[4096];
  return snprintf(at, sizeof at, "/proc%s/%s", rel, name) >= (int)sizeof at ? -36 : resolve_at(root, at, out, follow, depth + 1);
}
int resolve_at(const char *base_host, const char *guest, char *out, int follow, int depth) {
  int start_in = ra_enter_in;
  ra_enter_in = ra_entered = -1;
  if (depth > 40) return -40;
  int dir_asked = follow >= 0 && guest[0] && guest[strlen(guest) - 1] == '/';  // (a link's target too; an entry made or removed: its call's)
  if (follow < 0) follow = 0;  // (OV_ENTRY: the last link not followed, as here a trailing slash never follows one)
  if (!guest[0]) return -2;  // ENOENT: an empty path names nothing (AT_EMPTY_PATH is the caller's to handle)
  char buf[4096], cur[4096];
  size_t pl = guest[0] == '/' ? 0 : strlen(proc_dir);
  if (pl && !strncmp(base_host, proc_dir, pl)) {
    const char *rel = base_host + pl;
    if (!*rel || *rel == '/') return resolve_from_proc(rel, guest, out, follow, depth);
    if (!strcmp(rel, "-pts") || !strcmp(rel, "-mm") || !strcmp(rel, "-mm/hugepages")) {
      const char *dir = rel[1] == 'p' ? "/dev/pts" : rel[3] ? "/sys/kernel/mm/hugepages" : "/sys/kernel/mm";
      if (snprintf(cur, sizeof cur, "%s/%s", dir, guest) >= (int)sizeof cur) return -36;
      return resolve_at(root, cur, out, follow, depth + 1);
    }
    if (under(rel, "-cgroup")) {
      if (snprintf(cur, sizeof cur, "/sys/fs%s/%s", rel + 7, guest) >= (int)sizeof cur) return -36;
      return resolve_at(root, cur, out, follow, depth + 1);
    }
  }
  const char *device = guest[0] == '/' ? NULL : gpu_guest(base_host);
  if (!device && guest[0] != '/') device = snd_guest(base_host);
  if (device) {
    if (snprintf(cur, sizeof cur, "%s/%s", device, guest) >= (int)sizeof cur) return -36;
    return resolve_at(root, cur, out, follow, depth);
  }
  int clean = gpu_clean(guest, buf, follow);
  if (clean < 0) return clean;
  if (clean) guest = buf;
  if (!strncmp(guest, "/dev/fd/", 8) || !strncmp(guest, "/proc/self/fd/", 14)) {  // /dev/fd/N/name
    int r = resolve_fd_dir(base_host, guest, out, follow, depth);
    if (r != 1) return r;
  }
  if (guest[0] == '/') { memcpy(cur, root, rootlen + 1); }
  else strlcpy(cur, base_host, sizeof cur);
  // special host passthroughs
  // (as Docker provides them, unless a mount is put on the file itself: then the mount's, as Docker leaves it)
  if (net_dir[0] && !strcmp(guest, "/etc/hosts") && !sys_net_file_mounted(guest)) { snprintf(out, 4096, "%s/%s", net_dir, net_hosts); return 0; }
  if (!strcmp(guest, "/etc/resolv.conf") && !sys_net_file_mounted(guest)) return resolv_path(out);
  if (snd_path(guest, out) || cgroup_path(guest, out)) return 0;
  if (guest[0] == '/' && (!strncmp(guest, "/proc/", 6) || !strcmp(guest, "/proc"))) return resolve_proc(guest, out, follow, depth);
  if (!strncmp(guest, "/sys/devices/system/cpu/", 24)) return sys_cpu_path(guest + 24, out);
  int mm = sys_mm_path(guest, out);
  if (mm) return mm < 0 ? mm : 0;
  if (gpu_path(guest, out)) return 0;
  if (guest[0] == '/' && !strncmp(guest, "/dev/", 5)) {  // a fixed set of host devices; the rest of /dev is the image's
    static const char *pass[] = {"null", "zero", "random", "urandom", NULL};
    const char *d = guest + 5;
    // (/dev/full, which the Mac lacks: its /dev/zero, reads its zeros; a write ENOSPC, vm/syscall.c hfull)
    if (!strcmp(d, "full")) { strlcpy(out, "/dev/zero", 4096); return 0; }
    if (!strcmp(d, "ptmx") || !strcmp(d, "pts/ptmx")) { strlcpy(out, "/dev/ptmx", 4096); return 0; }  // (vm/tty.c)
    if (!strcmp(d, "pts") || !strcmp(d, "pts/") || !strcmp(d, "pts/.")) {
      if (!proc_dir_ready()) return -2;
      snprintf(out, 4096, "%s-pts", proc_dir);
      if (mkdir(out, 0755) && errno != EEXIST) return -lerr(errno);
      return 0;
    }
    // the terminal (-t), by its own names. Without one, /dev/tty is still there (the Mac's, which
    // openat refuses with ENXIO, as for a process with no controlling terminal); /dev/console, ENXIO
    // An exec's (-t) is /dev/pts/1 on, as devpts numbers them; /dev/tty the caller's own; /dev/console the container's
    if (!strcmp(d, "tty") || !strcmp(d, "console") || (!strncmp(d, "pts/", 4) && d[4] && strspn(d + 4, "0123456789") == strlen(d + 4))) {
      const char *t = d[0] == 't' ? dkl_tty_path() : d[0] == 'c' ? dkl_tty_by_index(-1) : dkl_tty_by_index(atoi(d + 4));
      if (!t && d[0] == 't') { strlcpy(out, "/dev/tty", 4096); return 0; }
      if (!t) return d[0] == 'p' ? -2 : -6;
      strlcpy(out, t, 4096);
      return 0;
    }
    for (int k = 0; pass[k]; k++) if (!strcmp(d, pass[k])) { snprintf(out, 4096, "/dev/%s", d); return 0; }
    if (!strcmp(d, "stdin") || !strcmp(d, "stdout") || !strcmp(d, "stderr")) { snprintf(out, 4096, "/dev/fd/%d", host_fd(d[3] == 'i' ? 0 : d[3] == 'o' ? 1 : 2)); return 0; }
    if (!strncmp(d, "fd/", 3) && d[3] && strspn(d + 3, "0123456789") == strlen(d + 3)) { snprintf(out, 4096, "/dev/fd/%d", host_fd(atoi(d + 3))); return 0; }
    if (!strcmp(d, "fd")) { strlcpy(out, "/dev/fd", 4096); return 0; }
  }
  if (guest != buf) strlcpy(buf, guest, sizeof buf);
  char *save, *p = strtok_r(buf, "/", &save);
  // the mount the walk is in (-1: root): the guest path it is at, so a mount inside another is entered by
  // its place, and its own place to leave by (a directory mounted twice: the place it ends at too); a
  // relative walk starts in its caller's (a relative link's: the one its walk was in)
  int entered = guest[0] == '/' ? -1 : start_in >= 0 || under(base_host, root) ? start_in : base_mount(base_host, NULL);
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
      if (entered >= 0 && !strcmp(cur, mnts[entered].host)) {  // out of a mount: to the parent of its place (root's, or an outer mount's)
        entered = mount_out(entered, cur, sizeof cur);
      } else if (entered < 0 && !under(cur, root)) {
        strcpy(cur, root);  // a base outside both (a synthetic /proc directory): its parent is not the host's
      } else {  // (not above the mount's directory or root)
        char *s = strrchr(cur, '/');
        if (s && (size_t)(s - cur) >= (entered >= 0 ? strlen(mnts[entered].host) : rootlen)) *s = 0;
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
    int into = nmnt ? mount_entered(cur, entered) : -1;  // into a mount: one whose place is the guest path the walk is at
    if (into >= 0) { strlcpy(cur, mnts[into].host, sizeof cur); l = 0; entered = into; }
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
        if (l - 1 < rootlen && entered < 0) strcpy(cur, root);  // (a link at a mount's top: the mount, its path shorter than root's or not)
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
  struct stat ls;
  if (dir_asked && !gone && !lstat(cur, &ls) && !S_ISDIR(ls.st_mode) && !S_ISLNK(ls.st_mode)) return -20;
  strlcpy(out, cur, 4096);
  ra_entered = entered;  // (the mount the walk ended in, for sys_resolved_place)
  lk_kind = 1;
  return 0;
}

// A directory mounted at more than one place has one host path, and a descriptor opened through one of
// them says only that path: the place it was opened through is kept by its host number (for such a
// directory only, with the path it had then: a descriptor whose path has changed since, or a number
// used again for another file, goes by its path again)
#define FDPLACES (VFD_BASE + 65536)  // host fds and image directory descriptors
static struct { char *g, *h; } fdplace[FDPLACES];
static os_unfair_lock fdplace_lock = OS_UNFAIR_LOCK_INIT;
static int mount_aliased(const char *host) {
  int n = 0;
  for (int k = 0; k < nmnt; k++) n += under(host, mnts[k].host);
  return n > 1 || (n && rootlen && under(host, root));  // (the root's own place counts too: a mount's source may hold the root)
}
int sys_mount_aliased(const char *host) { return nmnt && mount_aliased(host); }
int sys_mount_alias_any(void) { return mount_alias_any; }
// Without the layers, the place the path just resolved to host path host is at, in a directory mounted
// twice: the mount the walk went into (or the root, in none), by the walk itself (its links and ".." as they
// were taken); 0 if host is not below it
int sys_resolved_place(const char *host, char *out, size_t n) {
  int k = ra_entered;
  if (k >= nmnt || (k < 0 && !rootlen)) return 0;
  return !walk_guest(host, k, out, n);
}
static void place_set(int h, char *g, char *hp) {
  os_unfair_lock_lock(&fdplace_lock);
  char *og = fdplace[h].g, *oh = fdplace[h].h;
  fdplace[h].g = g; fdplace[h].h = hp;
  os_unfair_lock_unlock(&fdplace_lock);
  free(og); free(oh);
}
void gm_place(int h, const char *g) {
  char hp[4096];
  if (h < 0 || h >= FDPLACES || !*g || sys_fd_path(h, hp)) return;
  char *place = strdup(g), *host = strdup(hp);
  if (!place || !host) { free(place); free(host); return; }
  size_t n = strlen(place);
  while (n > 1 && place[n - 1] == '/') place[--n] = 0;
  place_set(h, place, host);
}
// MS_MOVE changes the guest prefix, while the host object and its path stay put.
void gm_move_place(int h, const char *from, const char *to) {
  if ((unsigned)h >= FDPLACES) return;
  os_unfair_lock_lock(&fdplace_lock);
  char *g = fdplace[h].g, *updated = NULL;
  size_t len = strlen(from);
  if (g && !strncmp(g, from, len) && (!g[len] || g[len] == '/') && asprintf(&updated, "%s%s", to, g + len) >= 0) {
    fdplace[h].g = updated;
    free(g);
  }
  os_unfair_lock_unlock(&fdplace_lock);
}
void sys_fd_place_note(int h, const char *host, const char *g) {
  if (h < 0 || h >= FDPLACES || !nmnt || !mount_aliased(host)) return;
  char *gg = strdup(g);
  size_t n = strlen(gg);
  while (n > 1 && gg[n - 1] == '/') gg[--n] = 0;
  place_set(h, gg, strdup(host));
  place_mark(h, host, g);
}
// The descriptors of device nodes a program made (mknod's, opened as the Mac's own device: sys/dispatch.c node_open):
// what the guest has at the path each was opened by, for fstat and its /proc link
static struct nodefd { struct lstat l; char g[]; } *nodefds[FDPLACES];
static int nnodefds;
static os_unfair_lock nodefd_lock = OS_UNFAIR_LOCK_INIT;
static void node_fd_set(int fd, struct nodefd *f) {
  os_unfair_lock_lock(&nodefd_lock);
  struct nodefd *old = nodefds[fd];
  nodefds[fd] = f;
  __atomic_store_n(&nnodefds, nnodefds + (f != NULL) - (old != NULL), __ATOMIC_RELAXED);
  os_unfair_lock_unlock(&nodefd_lock);
  free(old);
}
void node_fd_note(int fd, const struct lstat *l, const char *guest) {
  if (fd < 0 || fd >= FDPLACES) return;
  size_t n = strlen(guest) + 1;
  struct nodefd *f = malloc(sizeof *f + n);
  if (!f) return;
  f->l = *l;
  memcpy(f->g, guest, n);
  node_fd_set(fd, f);
}
int node_fd(int fd, struct lstat *l, char *guest, size_t n) {
  if (fd < 0 || fd >= FDPLACES || !__atomic_load_n(&nnodefds, __ATOMIC_RELAXED)) return 0;
  os_unfair_lock_lock(&nodefd_lock);
  const struct nodefd *f = nodefds[fd];
  if (f && l) *l = f->l;
  if (f && guest) strlcpy(guest, f->g, n);
  os_unfair_lock_unlock(&nodefd_lock);
  return f != NULL;
}
int node_fd_at(const struct stat *s, const char *path, int fd, struct lstat *l) {
  if (!S_ISCHR(s->st_mode)) return 0;
  char g[4096];
  if (!node_fd(!path ? fd : !strncmp(path, "/dev/fd/", 8) ? atoi(path + 8) : -1, l, g, sizeof g)) return 0;
  struct lstat now;  // (as it is by now, while its name is still its own; else as it was opened)
  if (!ov_node_now(g, &now) && now.ino == l->ino && now.rdev == l->rdev && !((now.mode ^ l->mode) & S_IFMT)) *l = now;
  return 1;
}
void node_fd_copy(int to, int from) {
  struct lstat l;
  char g[4096];
  if (node_fd(from, &l, g, sizeof g)) node_fd_note(to, &l, g);
}
void node_fd_clear(int fd) { if (node_fd(fd, NULL, NULL, 0)) node_fd_set(fd, NULL); }

void sys_fd_place_clear(int h) {
  gm_close(h);
  node_fd_clear(h);
  if (h >= 0 && h < FDPLACES && __atomic_load_n(&fdplace[h].g, __ATOMIC_RELAXED)) place_set(h, NULL, NULL);
}
void sys_fd_place_copy(int to, int from) {
  gm_dup(to, from);
  node_fd_copy(to, from);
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
// which of the mounts host is in, in their order, then the root, place g is at (1-based; 0: none)
static int mount_ordinal(const char *host, const char *g) {
  int ord = 0;
  for (int k = 0; k < nmnt; k++) {
    if (!under(host, mnts[k].host)) continue;
    ord++;
    char h[4096];
    if (under(g, mnts[k].guest) && snprintf(h, sizeof h, "%s%s", mnts[k].host, g + strlen(mnts[k].guest)) < (int)sizeof h && !strcmp(h, host)) return ord;
  }
  char at[4096];
  return rootlen && !walk_guest(host, -1, at, sizeof at) && !strcmp(at, g) ? ord + 1 : 0;  // (the root's, after the mounts')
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
    else if (fdplace[h].g && gm_fd(h, 1)) {
      // Never reveal the internal tmpfs mount prefix through a renamed or unlinked file.
      snprintf(out, n, "%s (deleted)", fdplace[h].g);
      ok = 1;
    }
    else if (fdplace[h].g) {  // (renamed since: its path now in the mount it was opened through)
      char g[4096];
      for (int k = rootlen ? -1 : 0; k < nmnt && !ok; k++)
        ok = !walk_guest(fdplace[h].h, k, g, sizeof g) && !strcmp(g, fdplace[h].g) && !walk_guest(hp, k, out, n);
    }
    os_unfair_lock_unlock(&fdplace_lock);
    if (ok) return;
  }
  int fl, o;
  if (mount_alias_any && mount_aliased(hp) && markable(h, &fl) && (o = ord_of(fl))) {  // the open file's mark (dup'ed, passed by SCM_RIGHTS)
    for (int k = 0; k < nmnt; k++)
      if (under(hp, mnts[k].host) && !--o) { snprintf(out, n, "%s%s", mnts[k].guest, hp + strlen(mnts[k].host)); return; }
    if (rootlen && o == 1 && !walk_guest(hp, -1, out, n)) return;
  }
  sys_host_to_guest(hp, out, n);  // (the terminal's own name inside too)
}
// memfd_create's files in dockless's private directory, which Linux names "/memfd:NAME
// (deleted)" (a /proc/self/fd link, an exec's /proc/self/exe): the name kept on the file itself (an xattr),
// as long as it is, wherever its fds go (another engine's too)
#define MEMFD_XATTR "dev.tnayuki.dockless.memfd"
// Host fds of linked memfds. Guest dup and fork share a host fd (vm/process.c hrefs).
static uint64_t memfd_linked[65536 / 64];
static pthread_mutex_t memfd_lock = PTHREAD_MUTEX_INITIALIZER;
static int memfd_marked(int fd) {
  return fd >= 0 && fd < 65536 && (__atomic_load_n(&memfd_linked[fd / 64], __ATOMIC_RELAXED) & (1ULL << (fd % 64)));
}
// One entry per file made here. Its path survives even when only a socket holds it.
struct memfd_file {
  LIST_ENTRY(memfd_file) link;
  dev_t dev;
  ino_t ino;
  unsigned refs, flying;
  int tmp, excl;  // an O_TMPFILE file without a name yet: its tmpfs mount + 1 (else 0), and whether O_EXCL keeps it so
  char *dir;      // and the guest path of the directory it was opened in
  char path[];
};
static int ntmpfiles;  // (those with tmp set)
static LIST_HEAD(, memfd_file) memfds[1024];
static struct memfd_file *memfd_by_fd[65536];

static void memfd_mark(int fd, struct memfd_file *f) {
  memfd_by_fd[fd] = f;
  f->refs++;
  __atomic_fetch_or(&memfd_linked[fd / 64], 1ULL << (fd % 64), __ATOMIC_RELAXED);
}
int memfd_made(int fd, const char *path) {
  struct stat st;
  if (fd >= 65536) return -24;
  if (fstat(fd, &st)) return -lerr(errno);
  struct memfd_file *f = calloc(1, sizeof *f + strlen(path) + 1);
  if (!f) return -12;
  f->dev = st.st_dev;
  f->ino = st.st_ino;
  strcpy(f->path, path);
  pthread_mutex_lock(&memfd_lock);
  LIST_INSERT_HEAD(&memfds[f->ino % 1024], f, link);
  memfd_mark(fd, f);
  pthread_mutex_unlock(&memfd_lock);
  return 0;
}
void memfd_copy(int from, int to) {
  if (!memfd_marked(from) || to < 0 || to >= 65536) return;
  pthread_mutex_lock(&memfd_lock);
  if (memfd_by_fd[from]) memfd_mark(to, memfd_by_fd[from]);
  pthread_mutex_unlock(&memfd_lock);
}
static void memfd_unlink(struct memfd_file *f) {
  struct stat st;
  if (f->path[0] && !lstat(f->path, &st) && st.st_dev == f->dev && st.st_ino == f->ino) unlink(f->path);
}
static void mseal_forget(const struct memfd_file *f);
static void memfd_drop(struct memfd_file *f) {
  if (--f->refs) return;
  mseal_forget(f);
  if (f->tmp) __atomic_store_n(&ntmpfiles, ntmpfiles - 1, __ATOMIC_RELAXED);
  LIST_REMOVE(f, link);
  memfd_unlink(f);
  free(f->dir);
  free(f);
}
void memfd_closing(int fd) {
  if (!memfd_marked(fd)) return;
  pthread_mutex_lock(&memfd_lock);
  struct memfd_file *f = memfd_by_fd[fd];
  memfd_by_fd[fd] = NULL;
  __atomic_fetch_and(&memfd_linked[fd / 64], ~(1ULL << (fd % 64)), __ATOMIC_RELAXED);
  if (f) memfd_drop(f);
  pthread_mutex_unlock(&memfd_lock);
}
// A right queued on a socket closed unread may keep its reference until memfd_cleanup. (An O_TMPFILE file linkat
// has named, its path empty, is a file like any other: not counted.)
void memfd_sending(int fd, int sent) {
  if (!memfd_marked(fd)) return;
  pthread_mutex_lock(&memfd_lock);
  struct memfd_file *f = memfd_by_fd[fd];
  if (f && !f->path[0]) {}
  else if (f && sent > 0) { f->flying++; f->refs++; }
  else if (f && f->flying) { f->flying--; memfd_drop(f); }
  pthread_mutex_unlock(&memfd_lock);
}
void memfd_received(int fd, const struct stat *st) {
  if (fd < 0 || fd >= 65536) return;
  pthread_mutex_lock(&memfd_lock);
  struct memfd_file *f;
  LIST_FOREACH(f, &memfds[st->st_ino % 1024], link) {
    if (f->dev != st->st_dev || f->ino != st->st_ino) continue;
    memfd_mark(fd, f);
    if (f->flying) { f->flying--; memfd_drop(f); }
    break;
  }
  pthread_mutex_unlock(&memfd_lock);
}
void memfd_cleanup(void) {
  pthread_mutex_lock(&memfd_lock);
  for (int i = 0; i < 1024; i++) {
    struct memfd_file *f;
    while ((f = LIST_FIRST(&memfds[i]))) {
      LIST_REMOVE(f, link);
      memfd_unlink(f);
      free(f->dir);
      free(f);
    }
  }
  memset(memfd_by_fd, 0, sizeof memfd_by_fd);
  for (int i = 0; i < 65536 / 64; i++) __atomic_store_n(&memfd_linked[i], 0, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&memfd_lock);
}

// O_TMPFILE's files (sys/dispatch.c): kept as a memfd's file is, in dockless's private directory, until linkat moves
// it to its name (the file itself, so its descriptors and mappings stay on it) or its last reference goes
void memfd_tmpfile(int fd, int mount, int excl, const char *dir) {
  pthread_mutex_lock(&memfd_lock);
  struct memfd_file *f = memfd_marked(fd) ? memfd_by_fd[fd] : NULL;
  if (f) { f->tmp = mount + 1; f->excl = excl; f->dir = strdup(dir); __atomic_store_n(&ntmpfiles, ntmpfiles + 1, __ATOMIC_RELAXED); }
  pthread_mutex_unlock(&memfd_lock);
}
int memfd_tmpfile_any(void) { return __atomic_load_n(&ntmpfiles, __ATOMIC_RELAXED) != 0; }
// the tmpfs mount host fd fd's unnamed file is in, -1 another file
int memfd_tmpfile_mount(int fd) {
  if (!memfd_tmpfile_any() || !memfd_marked(fd)) return -1;
  pthread_mutex_lock(&memfd_lock);
  int m = memfd_by_fd[fd] ? memfd_by_fd[fd]->tmp - 1 : -1;
  pthread_mutex_unlock(&memfd_lock);
  return m;
}
// the bytes of a mount's unnamed files
uint64_t memfd_tmpfile_used(int mount) {
  uint64_t n = 0;
  if (!memfd_tmpfile_any()) return 0;
  pthread_mutex_lock(&memfd_lock);
  for (int i = 0; i < 1024; i++) {
    struct memfd_file *f;
    struct stat st;
    LIST_FOREACH(f, &memfds[i], link) if (f->tmp == mount + 1 && !lstat(f->path, &st)) n += (uint64_t)st.st_size;
  }
  pthread_mutex_unlock(&memfd_lock);
  return n;
}
// host fd fd's unnamed file named host path to, in its own mount: 0 or -errno
int memfd_tmpfile_name(int fd, const char *to) {
  pthread_mutex_lock(&memfd_lock);
  struct memfd_file *f = memfd_marked(fd) ? memfd_by_fd[fd] : NULL;
  int r = 0;
  if (!f || !f->tmp || f->excl) r = -2;
  else if (tmpfs_index(to, -1) != f->tmp - 1) r = -18;
  else if (renamex_np(f->path, to, RENAME_EXCL)) r = -lerr(errno);
  else {  // (those on their way over a socket: received as any file, sys/socket.c received_file)
    f->tmp = 0; f->path[0] = 0;
    f->refs -= f->flying; f->flying = 0;
    __atomic_store_n(&ntmpfiles, ntmpfiles - 1, __ATOMIC_RELAXED);
  }
  pthread_mutex_unlock(&memfd_lock);
  return r;
}
// whether host fd fd's file has no name in the guest (a memfd's, an O_TMPFILE file's before linkat)
int memfd_unnamed(int fd) {
  if (!memfd_marked(fd)) return 0;
  pthread_mutex_lock(&memfd_lock);
  int r = memfd_by_fd[fd] && memfd_by_fd[fd]->path[0];
  pthread_mutex_unlock(&memfd_lock);
  return r;
}

// the same of a descriptor (path NULL), or its /proc link followed (/dev/fd/N)
int memfd_unnamed_at(const char *path, int fd) {
  return memfd_unnamed(!path ? fd : !strncmp(path, "/dev/fd/", 8) ? atoi(path + 8) : -1);
}

static int memfd_open_elsewhere(const char *path) {
  pid_t pid;
  // One match suffices. Keep the file on error.
  return proc_listpidspath(PROC_ALL_PIDS, 0, path, 0, &pid, sizeof pid) != 0;
}
void memfd_sweep(void) { memfd_sweep_if(memfd_open_elsewhere); }

// Dead engines' files and unopened legacy memfd.XXXXXX files.
void memfd_sweep_if(int (*open_elsewhere)(const char *path)) {
  const char *dir = sys_private_dir();
  DIR *d = dir ? opendir(dir) : NULL;
  if (!d) return;
  struct dirent *e;
  while ((e = readdir(d))) {
    if (strncmp(e->d_name, "memfd.", 6)) continue;
    const char *s = e->d_name + 6;
    long pid = 0;
    if (strchr(s, '.')) {
      char *end;
      if (*s < '0' || *s > '9') continue;
      pid = strtol(s, &end, 10);
      if (pid <= 0 || pid > INT32_MAX || *end != '.') continue;
      s = end + 1;
    }
    if (strlen(s) != 6 || strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != 6) continue;
    if (pid && (!kill((pid_t)pid, 0) || errno != ESRCH)) continue;
    char path[PATH_MAX];
    struct stat st;
    if (snprintf(path, sizeof path, "%s/%s", dir, e->d_name) >= PATH_MAX) continue;
    if (lstat(path, &st) || !S_ISREG(st.st_mode)) continue;
    if (pid || !open_elsewhere(path)) unlink(path);
  }
  closedir(d);
}

// memfd seals (F_ADD_SEALS, F_GET_SEALS), by the file's identity, so every descriptor of it has them (dup'ed,
// reopened through /proc/self/fd). Kept by this engine, where all the container's processes are
struct memfd_seal { dev_t dev; ino_t ino; unsigned seals; int adding; };  // (adding: F_SEAL_WRITE being added, a mapping looked for)
static struct memfd_seal *mseals;
static int nmseals, capmseals, nmexec;  // (nmexec: those with F_SEAL_EXEC)
int memfd_restricting;  // seals that refuse something (write, shrink, grow): while none, nothing is checked
#define SEALS_RESTRICT (MS_WRITE | MS_SHRINK | MS_GROW | MS_FUTURE_WRITE)
static struct memfd_seal *mseal_of(const struct stat *st) {  // memfd_lock held
  for (int i = 0; i < nmseals; i++) if (mseals[i].dev == st->st_dev && mseals[i].ino == st->st_ino) return &mseals[i];
  return NULL;
}
void memfd_seal_init(int fd, unsigned seals) {
  struct stat st;
  if (fstat(fd, &st)) return;
  pthread_mutex_lock(&memfd_lock);
  struct memfd_seal *s = mseal_of(&st);
  if (!s && nmseals == capmseals) {
    int c = capmseals ? capmseals * 2 : 64;
    struct memfd_seal *n = realloc(mseals, (size_t)c * sizeof *n);
    if (n) { mseals = n; capmseals = c; }
  }
  if (!s && nmseals < capmseals) s = &mseals[nmseals++];
  if (s) {
    *s = (struct memfd_seal){st.st_dev, st.st_ino, seals, 0};
    if (seals & MS_EXEC) __atomic_store_n(&nmexec, nmexec + 1, __ATOMIC_RELAXED);
  }
  pthread_mutex_unlock(&memfd_lock);
}
static void mseal_forget(const struct memfd_file *f) {  // memfd_lock held; its last reference gone
  for (int i = 0; i < nmseals; i++)
    if (mseals[i].dev == f->dev && mseals[i].ino == f->ino) {
      if (mseals[i].seals & SEALS_RESTRICT) __atomic_fetch_sub(&memfd_restricting, 1, __ATOMIC_SEQ_CST);
      if (mseals[i].seals & MS_EXEC) nmexec--;
      mseals[i] = mseals[--nmseals];
      break;
    }
}
// host fd h's seals; -EINVAL for a file no memfd (one made before seals were kept: sealing not allowed)
int memfd_seals(int h) {
  struct stat st;
  char name[256];
  if (fstat(h, &st)) return -9;
  pthread_mutex_lock(&memfd_lock);
  struct memfd_seal *s = mseal_of(&st);
  int r = s ? (int)s->seals : -22;
  pthread_mutex_unlock(&memfd_lock);
  if (r == -22 && S_ISREG(st.st_mode) && fgetxattr(h, MEMFD_XATTR, name, sizeof name, 0, 0) >= 0) r = MS_SEAL;
  return r;
}
// seals added (busy: whether a shared writable mapping of it exists, which F_SEAL_WRITE cannot take). Looked for
// with no lock held, no new one let be made meanwhile (memfd_seal_check's kind 4, asked with the address space held)
int memfd_seal_add(int h, unsigned add, int (*busy)(int h)) {
  struct stat st;
  if (add & ~(MS_SEAL | MS_SHRINK | MS_GROW | MS_WRITE | MS_FUTURE_WRITE | MS_EXEC)) return -22;
  if (fstat(h, &st)) return -9;
  int known = memfd_seals(h);
  if (known < 0) return known;
  if (!(fcntl(h, F_GETFL) & (O_WRONLY | O_RDWR))) return -1;  // (Linux's: only through a descriptor open for writing)
  mode_t mode = guest_mode(&st, NULL, h);
  pthread_mutex_lock(&memfd_lock);
  struct memfd_seal *s = mseal_of(&st);
  int r = 0, held = 0;
  if ((add & MS_EXEC) && (mode & 0111)) add |= MS_SHRINK | MS_GROW | MS_WRITE | MS_FUTURE_WRITE;  // (W^X from then on, as Linux's)
  if (s && !(s->seals & (MS_SEAL | MS_WRITE)) && (add & MS_WRITE)) {
    s->adding++;
    held = 1;  // (till the seal is in: a mapping made meanwhile always comes to look)
    __atomic_fetch_add(&memfd_restricting, 1, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&memfd_lock);
    if (busy && busy(h)) r = -16;
    pthread_mutex_lock(&memfd_lock);
    if ((s = mseal_of(&st))) s->adding--;
  }
  if (!s || (s->seals & MS_SEAL)) r = -1;  // (sealing not allowed: memfd_seals)
  else if (!r) {
    if (!(s->seals & SEALS_RESTRICT) && (add & SEALS_RESTRICT)) __atomic_fetch_add(&memfd_restricting, 1, __ATOMIC_SEQ_CST);
    if (!(s->seals & MS_EXEC) && (add & MS_EXEC)) __atomic_store_n(&nmexec, nmexec + 1, __ATOMIC_RELAXED);
    s->seals |= add;
  }
  if (held) __atomic_fetch_sub(&memfd_restricting, 1, __ATOMIC_SEQ_CST);
  pthread_mutex_unlock(&memfd_lock);
  return r;
}
// what host fd h's seals refuse of a change (-EPERM, or 0): kind 0 its size set to to; 1 bytes written, to its end
// at to (-1: not known); 2 its size made at least to; 3 bytes changed, the size not; 4 a shared writable mapping made
int memfd_seal_check(int h, int kind, int64_t to) {
  if (!__atomic_load_n(&memfd_restricting, __ATOMIC_RELAXED)) return 0;
  struct stat st;
  if (fstat(h, &st)) return 0;
  pthread_mutex_lock(&memfd_lock);
  struct memfd_seal *s = mseal_of(&st);
  unsigned seals = s ? s->seals : 0;
  if (s && s->adding && kind == 4) seals |= MS_WRITE;
  pthread_mutex_unlock(&memfd_lock);
  if ((kind == 1 || kind == 3 || kind == 4) && (seals & (MS_WRITE | MS_FUTURE_WRITE))) return -1;
  if (kind == 0 && (seals & MS_SHRINK) && to < st.st_size) return -1;
  if (kind < 3 && (seals & MS_GROW) && to > st.st_size) return -1;
  return 0;
}
// whether a sealed memfd (F_SEAL_EXEC) refuses mode m: its execute bits stay as they are
int memfd_mode_sealed(const struct stat *st, mode_t was, mode_t m) {
  if (!__atomic_load_n(&nmexec, __ATOMIC_RELAXED) || !((was ^ m) & 0111)) return 0;
  pthread_mutex_lock(&memfd_lock);
  struct memfd_seal *s = mseal_of(st);
  int r = s && (s->seals & MS_EXEC);
  pthread_mutex_unlock(&memfd_lock);
  return r;
}
void memfd_named(int fd, const char *name) {
  size_t l = strnlen(name, 249);  // (Linux's longest; the VM checked it ends within: vm/syscall.c)
  fsetxattr(fd, MEMFD_XATTR, name, l, 0, 0);
}
static int memfd_guest(int h, char *out, size_t n) {
  struct stat st;
  char name[256];
  if (fstat(h, &st) || !S_ISREG(st.st_mode)) return -1;  // (its path kept a while: memfd_made)
  int tm = memfd_tmpfile_mount(h);
  if (tm >= 0) {
    char dir[4096] = "";
    pthread_mutex_lock(&memfd_lock);
    if (memfd_by_fd[h] && memfd_by_fd[h]->dir) strlcpy(dir, memfd_by_fd[h]->dir, sizeof dir);
    pthread_mutex_unlock(&memfd_lock);
    snprintf(out, n, "%s/#%llu (deleted)", dir, (unsigned long long)st.st_ino);
    return 0;
  }
  ssize_t l = fgetxattr(h, MEMFD_XATTR, name, sizeof name - 1, 0, 0);
  if (l < 0) return -1;
  name[l] = 0;
  snprintf(out, n, "/memfd:%s (deleted)", name);
  return 0;
}
// what an fd that is no file is, as /proc's link to it says: anon_inode:[eventfd] or [timerfd] (NULL: none here)
const char *sys_fd_anon(int h) {
  if (gm_context_fd(h)) return "anon_inode:[fscontext]";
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
  if (!memfd_guest(h, out, n) || node_fd(h, NULL, out, n)) return 0;
  if (sys_fd_path(h, hp) < 0) return -1;
  sys_fd_place(h, hp, out, n);
  return 0;
}

// whether a guest path (canonical) is none resolve_at gives a meaning of its own (/proc, /dev's devices,
// /sys, the network's files): root's file there, or a mount's, is what the guest sees
int sys_path_plain(const char *g) {
  return strcmp(g, "/proc") && strncmp(g, "/proc/", 6) && strcmp(g, "/dev") && strncmp(g, "/dev/", 5) && strcmp(g, "/sys") &&
         strncmp(g, "/sys/", 5) && ((strcmp(g, "/etc/hosts") && strcmp(g, "/etc/resolv.conf")) || sys_net_file_mounted(g));
}

// whether a host path is the container's: under its root or in a mount (not dockless's /proc, a host device)
int sys_host_ours(const char *host) {
  for (int i = 0; i < nmnt; i++) if (under(host, mnts[i].host)) return 1;
  return !strncmp(host, root, rootlen) && (host[rootlen] == '/' || host[rootlen] == 0);
}

// A copy-up and linkat of an unnamed tmpfs file must publish by rename on the destination
// volume. If the per-user temporary directory is elsewhere, make a private sibling off the
// guest tree before sandboxing. The sandbox only grants the new directory, never its parent.
static struct { dev_t dev; char path[PATH_MAX]; } stages[65];  // root and at most 64 launch mounts
static int nstages;
static void stage_cleanup(void) {
  for (int i = 0; i < nstages; i++) rmdir(stages[i].path);
}
static void stage_volume(const char *dir, dev_t home) {
  struct stat st, parent;
  if (stat(dir, &st) || st.st_dev == home) return;
  for (int i = 0; i < nstages; i++) if (stages[i].dev == st.st_dev) return;
  char *path = stages[nstages].path;
  if (strlcpy(path, dir, PATH_MAX) >= PATH_MAX) return;
  do {
    char *cut = strrchr(path, '/');
    if (!cut || cut == path) return;
    *cut = 0;
  } while (sys_host_ours(path) || ov_tree_of_host(path, NULL));
  if (stat(path, &parent) || parent.st_dev != st.st_dev) return;
  if (strlcat(path, "/.dockless-stage.XXXXXX", PATH_MAX) + 32 >= PATH_MAX || !mkdtemp(path)) return;
  stages[nstages++].dev = st.st_dev;
}
void sys_stage_prepare(const char *rootdir) {
  const char *home = sys_private_dir();
  struct stat st;
  if (!home || stat(home, &st)) return;
  if (sys_ov_on() && !sys_ns_on()) stage_volume(rootdir, st.st_dev);
  for (int i = 0; i < 64 && tmpfs_host(i); i++) stage_volume(tmpfs_host(i), st.st_dev);
  if (nstages) atexit(stage_cleanup);
}
const char *sys_stage_path(int i) { return (unsigned)i < (unsigned)nstages ? stages[i].path : NULL; }
const char *sys_stage_for(dev_t dev) {
  for (int i = 0; i < nstages; i++) if (stages[i].dev == dev) return stages[i].path;
  return sys_private_dir();
}

// whether a mount's place is guest path g (canonical) itself
int sys_mount_point(const char *g) {
  for (int k = 0; k < nmnt; k++) if (!strcmp(mnts[k].guest, g)) return 1;
  return 0;
}

// Where the entry the last at_path_w found at host path host is (its lookup's own: no second one), for a
// call that removes or renames it: whether it is a mount's place (its guest path), the mount its parent is
// in, and whether that one is read-only. A path neither walk saw (the engine's own files): root's, no place.
void sys_lookup_place(const char *host, struct mtop *m) {
  char g[4096];
  int ok = lk_kind == 2 ? (strlcpy(g, lk_guest, sizeof g), 1) : lk_kind == 1 && !walk_guest(host, ra_entered >= 0 && under(host, mnts[ra_entered].host) ? ra_entered : -1, g, sizeof g);
  memset(m, 0, sizeof *m);
  m->host = host;
  sys_place(ok ? g : NULL, m);
}
// the same from a canonical guest path g (a trailing slash or not; NULL: none): whether it is a mount's
// place, the mount its parent is in (the entry's own for any other) and that one's read-only
void sys_place(const char *g, struct mtop *m) {
  m->pm = -1;
  if (!g) return;
  char c[4096];
  size_t n = strlcpy(c, g, sizeof c);
  if (n >= sizeof c) return;
  while (n > 1 && c[n - 1] == '/') c[--n] = 0;
  m->top = n > 1 && sys_mount_top(c);
  if (m->top) {
    m->tid = sys_guest_mount(c, NULL);
    char *s = strrchr(c, '/');
    s[s == c] = 0;
  }
  m->pm = sys_guest_mount(c, &m->pro);
}
// an entry at host path h that is not there: whether its parent is a directory (0), or the error the walk to
// it gives (a missing directory on the way, a file as one)
static int host_parent_err(const char *h) {
  char d[4096];
  struct stat st;
  if (strlcpy(d, h, sizeof d) >= sizeof d) return -36;
  char *s = strrchr(d, '/');
  if (!s) return 0;
  s[s == d] = 0;
  return stat(d, &st) ? -lerr(errno) : S_ISDIR(st.st_mode) ? 0 : -20;
}
static void mtop_fill(struct mtop *m) {
  struct stat st;
  if (m->known || !m->host) return;
  m->exists = !fstatat(AT_FDCWD, m->host, &st, NFA);
  m->dir = m->exists && S_ISDIR(st.st_mode);
  if (!m->exists) m->err = errno == ENOENT ? host_parent_err(m->host) : -lerr(errno);
  m->known = 1;
}
// a name a call acts on (dirfd, guest): 0 when the walk to its parent finds directories all the way (the
// name itself there or not), else that walk's error
int sys_parent_err(int dirfd, const char *guest) {
  char h[4096];
  struct stat st;
  if (sys_ov_on()) {
    struct ovr o;
    int r = ov_at(dirfd, guest, OV_ENTRY, &o);
    if (r <= 0) return r;
    if (!o.host[0]) return 0;
    strlcpy(h, o.host, sizeof h);
  } else {
    int r = at_path(dirfd, guest, h, 0);
    if (r) return r;
  }
  return !fstatat(AT_FDCWD, h, &st, NFA) ? 0 : errno == ENOENT ? host_parent_err(h) : -lerr(errno);
}
// unlink (dir: rmdir) of a mount's place, as Linux refuses it: EROFS in a read-only parent, ENOTDIR or
// EISDIR by its type, else EBUSY (the Mac's file or directory there left as it is); 0: no mount's place
int sys_busy_unlink(struct mtop *m, int dir) {
  if (!m->top) return 0;
  mtop_fill(m);
  if (m->err) return m->err;
  if (m->pro) return -30;
  if (!m->exists) return -2;
  if (dir && !m->dir) return -20;
  if (!dir && m->dir) return -21;
  return -16;
}
// rename (fl: RENAME_NOREPLACE 1, RENAME_EXCHANGE 2) when either name is a mount's place, in Linux's order:
// EXDEV across mounts, EROFS, the names' own errors (a missing one, an existing one not to be replaced, a
// trailing slash on what is no directory: ta, tb), nothing for the same entry, a type that does not fit,
// then EBUSY. 1: neither is a mount's place
int sys_busy_rename(struct mtop *a, struct mtop *b, int ta, int tb, unsigned fl) {
  if (!a->top && !b->top) return 1;
  mtop_fill(a);
  mtop_fill(b);
  if (a->err || b->err) return a->err ? a->err : b->err;  // (a walk's own error first: a missing directory on the way)
  if (a->pm != b->pm) return -18;
  if (a->pro) return -30;
  if (!a->exists) return -2;
  if ((fl & 2) && !b->exists) return -2;
  if ((fl & 1) && b->exists) return -17;
  if (!a->dir && (ta || (!(fl & 2) && tb))) return -20;
  if (a->top && b->top && a->tid == b->tid) return 0;
  if (!(fl & 2) && b->exists && a->dir != b->dir) return a->dir ? -20 : -21;
  return -16;
}

// The last component of a path a call removes or renames, when it is no name: 1 ".", 2 "..", 3 the root
// (only slashes), after the lookup of what it names (an error there first, as Linux's walk to the parent
// gives it); 0 for a name
int sys_last_dot(int dirfd, const char *guest) {
  size_t n = strlen(guest);
  while (n > 1 && guest[n - 1] == '/') n--;
  size_t s = n;
  while (s && guest[s - 1] != '/') s--;
  int k = guest[0] == '/' && n == 1 ? 3 : n - s == 1 && guest[s] == '.' ? 1 : n - s == 2 && guest[s] == '.' && guest[s + 1] == '.' ? 2 : 0;
  if (k == 0 || k == 3) return k;
  struct stat st;
  if (sys_ov_on()) {
    struct ovr o;
    int r = ov_at(dirfd, guest, 1, &o);
    if (r < 0) return r;
    if (r == 0) return o.where ? k : -2;
    if (!o.host[0]) return k;
    return stat(o.host, &st) ? -lerr(errno) : k;
  }
  char h[4096];
  int r = at_path(dirfd, guest, h, 1);
  return r ? r : stat(h, &st) ? -lerr(errno) : k;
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

__thread uint64_t sys_fsize = ~0ull;  // in a VM: the process's RLIMIT_FSIZE (soft), for writes and truncation
__thread int sys_xfsz;  // set when a call went past it: the VM sends SIGXFSZ
__thread int sys_nofollow;
__thread const char *dkl_cwd;  // in a VM: the host path of the current process's working directory
__thread const char *dkl_gcwd;  // and its guest path (a directory mounted twice: the place the process is in)

// the mount a relative walk from the working directory (host path cwd) or a descriptor's directory starts in
// (their buffers in frames of their own, not below resolve_at's)
__attribute__((noinline)) static int cwd_mount(const char *cwd) {
  char gb[4096];
  if (dkl_gcwd && dkl_gcwd[0] == '/') strlcpy(gb, dkl_gcwd, sizeof gb);
  else host_to_guest(cwd, gb, sizeof gb);
  return base_mount(cwd, gb[0] == '/' ? gb : NULL);
}
__attribute__((noinline)) static int fd_mount(int dirfd, const char *base) {
  char b[4096];
  sys_fd_place(dirfd, base, b, sizeof b);
  return base_mount(base, b[0] == '/' ? b : NULL);
}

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
  if (guest[0] != '/' && nmnt) ra_enter_in = cwd_mount(cwd);  // (the mount the working directory is in, by its place)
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
  if (nmnt) ra_enter_in = fd_mount(dirfd, base);  // (the mount the descriptor's directory is in, by the place it was opened through)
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
  int r = fstat(fd, &st) ? -1 : !S_ISREG(st.st_mode) ? (errno = EINVAL, -1) : tmpfs_truncate(fd, len, 0), e = errno;
  close(fd); errno = e; return r;
}

// a change through a descriptor whose file sits in a read-only mount
// a host path (or, path NULL, what fd has open) inside a mount of the Mac user's own files (flag 2)
int in_caller_mount(const char *path, int fd) {
  int any = 0;
  for (int i = 0; i < nmnt && !any; i++) any = mnts[i].caller;
  if (!any) return 0;
  char h[4096];
  if (!path) {
    if (fcntl(fd, F_GETPATH, h) < 0) return 0;
    path = h;
  }
  // (the container's own root below a caller mount's source is not the mount's: its files stay root's. Which mount
  // a path came through is not known here: of two mounts of one host directory, either makes it the caller's.)
  if (root[0] && under(path, root)) {
    for (int i = 0; i < nmnt; i++) if (mnts[i].caller && under(path, mnts[i].host) && strlen(mnts[i].host) > strlen(root)) return 1;
    return 0;
  }
  for (int i = 0; i < nmnt; i++) if (mnts[i].caller && under(path, mnts[i].host)) return 1;
  return 0;
}
// a host path (or, path NULL, what fd has open) inside a bind mount's directory: the Mac's own files, not root's
int in_host_mount(const char *path, int fd) {
  if (!nmnt) return 0;
  char h[4096];
  if (!path) {
    if (fcntl(fd, F_GETPATH, h) < 0) return 0;
    path = h;
  }
  if (root[0] && under(path, root)) {  // (root's own below a mount's source: not the mount's)
    for (int i = 0; i < nmnt; i++) if (under(path, mnts[i].host) && strlen(mnts[i].host) > strlen(root)) return 1;
    return 0;
  }
  for (int i = 0; i < nmnt; i++) if (under(path, mnts[i].host)) return 1;
  return 0;
}
int fd_read_only(int fd) {
  if (gm_fd(fd, 0) & 1) return 1;
  if (!nmnt && !cgroup_made()) return 0;
  char h[4096];
  if (fcntl(fd, F_GETPATH, h) < 0) return 0;
  if (!mount_aliased(h)) return read_only(h);
  char g[4096];
  sys_fd_place(fd, h, g, sizeof g);
  return read_only_at(h, g);
}
// read_only of what this thread's last walk found at host (the place it was reached at the walk's)
int read_only_found(const char *host) {
  char g[4096];
  if (!strncmp(host, "/dev/fd/", 8) && host[8] && strspn(host + 8, "0123456789") == strlen(host + 8)) return fd_read_only(atoi(host + 8));
  if (lk_kind == 2) return read_only_at(host, lk_guest);
  return read_only_at(host, lk_kind == 1 && sys_resolved_place(host, g, sizeof g) ? g : NULL);
}
// the same, for a call that changes what it names: EROFS inside a read-only mount
int at_path_w(int dirfd, const char *guest, char *out, int follow) {
  lk_kind = 0;
  int r = sys_ov_on() ? at_path_ov(dirfd, guest, out, follow, 1) : 2;
  if (r == 2) r = at_path(dirfd, guest, out, follow);
  int tro = 0;
  return r ? r : read_only_found(out) || (ov_ntrees && ov_tree_of_host(out, &tro) && tro) ? -30 : 0;
}

// guest view of a host path (strip root; a name store's host object: a path its inode has there)
void host_to_guest(const char *host, char *out, size_t n) {
  const char *device = gpu_guest(host);
  if (!device) device = snd_guest(host);
  if (device) { strlcpy(out, device, n); return; }
  size_t pl = strlen(proc_dir);
  if (pl && !strncmp(host, proc_dir, pl) && !strcmp(host + pl, "-pts")) { strlcpy(out, "/dev/pts", n); return; }
  if (pl && !strncmp(host, proc_dir, pl) && !strncmp(host + pl, "-mm", 3) && (!host[pl + 3] || host[pl + 3] == '/')) {
    snprintf(out, n, "/sys/kernel/mm%s", host + pl + 3);
    return;
  }
  if (pl && !strncmp(host, proc_dir, pl) && under(host + pl, "-cgroup")) { snprintf(out, n, "/sys/fs%s", host + pl + 7); return; }
  if (pl && !strncmp(host, proc_dir, pl) && (!host[pl] || host[pl] == '/')) {
    const char *rel = host + pl;
    if (!strncmp(rel, "/.pidns-", 8)) {
      const char *end = rel + 8;
      while (*end >= '0' && *end <= '9') end++;
      if (!*end || *end == '/') rel = end;
    }
    snprintf(out, n, "/proc%s", rel); return;
  }
  int t = sys_ns_on() && ov_ntrees ? ov_tree_of_host(host, NULL) : 0;
  size_t hl = t ? strlen(ov_tree_host(t, NULL)) : rootlen;
  if (sys_ns_on() && (t || !strncmp(host, root, rootlen)) && !strncmp(host + hl, "/data/", 6)) {
    struct stat hs;
    uint64_t i = lstat(host, &hs) ? 0 : ov_ns_inode(&hs, host, -1);
    char g[4096];
    if (i && ns_path(ov_ns(), i, g, sizeof g) > 0) { strlcpy(out, g, n); return; }
    strlcpy(out, "/", n);  // (one no name has now: removed)
    return;
  }
  for (int i = 0; i < nmnt; i++)
    if (under(host, mnts[i].host) && !root_within(host, i)) { snprintf(out, n, "%s%s", mnts[i].guest, host + strlen(mnts[i].host)); return; }
  if (!strncmp(host, root, rootlen) && (host[rootlen] == '/' || host[rootlen] == 0)) strlcpy(out, host[rootlen] ? host + rootlen : "/", n);
  else strlcpy(out, host, n);
}

void sys_host_to_guest(const char *host, char *out, size_t n) {
  if (!strncmp(host, "/dev/", 5)) {  // a terminal's name inside, as Docker's
    int k = dkl_tty_index(host, 0);
    if (k >= 0) { snprintf(out, n, "/dev/pts/%d", k); return; }
  }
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
    if (ir == 0 && o.where == 1 && sys_ns_on()) {  // (a name store's link: in the store, no host object)
      if (!S_ISLNK(o.ust.st_mode)) return -22;
      return ns_readlink(ov_ns(), o.ust.st_ino, out, n);
    }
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

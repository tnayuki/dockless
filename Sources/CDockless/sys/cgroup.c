// Backing directories for the container's cgroup2 hierarchy. Default guests have the original read-only
// resource view; explicitly privileged containers can create groups and delegate the pids controller.
// Control files with live engine state are empty on the host. Their reads and writes go through vm/cgroup.c.
#include "sys.h"

#define FS "/sys/fs"
#define DIR_NAME "/cgroup"
static const struct { const char *name, *text; enum cgroup_live live; } files[] = {
  {"cgroup.controllers", "cpuset cpu memory pids\n", CG_CONTROLLERS},
  {"cgroup.events", "populated 1\nfrozen 0\n", CG_EVENTS},
  {"cgroup.freeze", "0\n", CG_FIXED},
  {"cgroup.max.depth", "max\n", CG_MAX_DEPTH},
  {"cgroup.max.descendants", "max\n", CG_MAX_DESC},
  {"cgroup.procs", "", CG_PROCS},
  {"cgroup.stat", "nr_descendants 0\nnr_dying_descendants 0\n", CG_STAT},
  {"cgroup.subtree_control", "\n", CG_SUBTREE},
  {"cgroup.threads", "", CG_THREADS},
  {"cgroup.type", "domain\n", CG_FIXED},
  {"cpu.max", "", CG_CPU_MAX},
  {"cpu.stat", "", CG_CPU_STAT},
  {"cpu.weight", "100\n", CG_FIXED},
  {"cpuset.cpus", "\n", CG_FIXED},
  {"cpuset.cpus.effective", NULL, CG_FIXED},  // (every CPU: cpus_text)
  {"cpuset.mems", "\n", CG_FIXED},
  {"cpuset.mems.effective", "0\n", CG_FIXED},
  {"memory.current", "", CG_MEM_CURRENT},
  {"memory.events", "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n", CG_FIXED},
  {"memory.high", "max\n", CG_FIXED},
  {"memory.low", "0\n", CG_FIXED},
  {"memory.max", "", CG_MEM_MAX},
  {"memory.min", "0\n", CG_FIXED},
  {"memory.oom.group", "0\n", CG_FIXED},
  {"memory.peak", "", CG_MEM_PEAK},
  {"memory.stat", "", CG_MEM_STAT},
  {"memory.swap.current", "0\n", CG_FIXED},  // (the Mac's swap is its own: the container has none, as /proc/meminfo says)
  {"memory.swap.max", "max\n", CG_FIXED},
  {"pids.current", "", CG_PIDS},
  {"pids.events", "max 0\n", CG_PIDS_EVENTS},
  {"pids.max", "max\n", CG_PIDS_MAX},
};
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static int made, writable;

void cgroup_set_writable(int enabled) { writable = enabled; }
int cgroup_writable(void) { return writable; }
int cgroup_can_write(void) { return writable && ids_cap(21); }

const char *cgroup_host_rel(const char *host) {
  size_t n = strlen(proc_dir);
  const char *suffix = "-cgroup/cgroup";
  size_t z = strlen(suffix);
  if (!n || strncmp(host, proc_dir, n) || strncmp(host + n, suffix, z)) return NULL;
  const char *p = host + n + z;
  return !*p ? "/" : *p == '/' ? p : NULL;
}

static int can_write_file(enum cgroup_live live, int root) {
  return live == CG_PROCS || live == CG_THREADS || live == CG_SUBTREE || live == CG_MAX_DEPTH || live == CG_MAX_DESC ||
         (!root && (live == CG_PIDS_MAX || live == CG_KILL));
}


void cgroup_reset(void) { __atomic_store_n(&made, 0, __ATOMIC_RELEASE); }
int cgroup_made(void) { return __atomic_load_n(&made, __ATOMIC_ACQUIRE); }

static int below(const char *path, const char *dir) {
  size_t n = strlen(dir);
  return !strncmp(path, dir, n) && (!path[n] || path[n] == '/');
}
// a mount of the container's own at /sys/fs/cgroup, above it or in it covers the view, as it does Docker's
static int covered_by(const char *g) { return below(FS DIR_NAME, g) || below(g, FS DIR_NAME); }
int cgroup_on(void) {
  for (int k = 0; k < sys_mount_count(); k++) if (covered_by(sys_mount_guest(k))) return 0;
  for (int t = 1; sys_ov_on() && t <= ov_tree_count(); t++) if (covered_by(ov_tree_guest(t))) return 0;
  return 1;
}

static int write_file(const char *path, const char *text, int mode) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
  if (fd < 0) return 0;
  size_t n = strlen(text);
  ssize_t wrote = write(fd, text, n);
  int e = wrote < 0 ? errno : wrote == (ssize_t)n ? 0 : EIO;
  if (close(fd) && !e) e = errno;
  if (e) { unlink(path); errno = e; }
  return !e;
}
static int fill_tree(const char *top) {
  char dir[300], path[400], cpus[32];
  if (mkdir(top, 0755)) return 0;
  snprintf(dir, sizeof dir, "%s" DIR_NAME, top);
  if (mkdir(dir, 0755)) return 0;
  int n = 1;
  size_t l = sizeof n;
  sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
  if (n > 1) snprintf(cpus, sizeof cpus, "0-%d\n", n - 1); else strlcpy(cpus, "0\n", sizeof cpus);
  for (size_t k = 0; k < sizeof files / sizeof *files; k++) {
    snprintf(path, sizeof path, "%s/%s", dir, files[k].name);
    int mode = writable && can_write_file(files[k].live, 1) ? 0644 : 0444;
    if (!write_file(path, files[k].text ? files[k].text : cpus, mode)) return 0;
  }
  return 1;
}
static int make_tree(void) {
  char top[280];
  snprintf(top, sizeof top, "%s-cgroup", proc_dir);
  if (fill_tree(top)) return 1;
  remove_tree(top);  // (out of descriptors, say: made anew at the next lookup)
  return 0;
}
static int ready(void) {
  if (cgroup_made()) return 1;
  if (!proc_begin(1)) return 0;
  pthread_mutex_lock(&mu);
  if (!made) __atomic_store_n(&made, make_tree(), __ATOMIC_RELEASE);
  int ok = made;
  pthread_mutex_unlock(&mu);
  return proc_end(ok);
}

int cgroup_backing_path(const char *rel, char *out) {
  if (!ready()) return -5;
  int n = snprintf(out, 4096, "%s-cgroup/cgroup%s", proc_dir, !strcmp(rel, "/") ? "" : rel);
  return n >= 4096 ? -36 : 0;
}

// /sys/fs itself, and /sys/fs/cgroup and what is below it (the rest of /sys/fs is the image's)
int cgroup_path(const char *g, char *out) {
  if (strncmp(g, FS, sizeof FS - 1)) return 0;
  const char *rest = g + sizeof FS - 1;
  if (rest[strspn(rest, "/")] && !below(rest, DIR_NAME)) return 0;
  if (!cgroup_on()) return 0;
  if (!out) return 1;
  if (!ready()) return 0;
  snprintf(out, 4096, "%s-cgroup%s", proc_dir, rest);
  if (cgroup_live(out)) proc_looked();
  return 1;
}

enum cgroup_live cgroup_live(const char *host) {
  const char *rel = cgroup_host_rel(host);
  if (!cgroup_made() || !rel) return CG_FIXED;
  const char *name = strrchr(rel, '/') + 1;
  if (!strcmp(name, "cgroup.kill")) return CG_KILL;
  for (size_t k = 0; k < sizeof files / sizeof *files; k++) if (!strcmp(name, files[k].name)) return files[k].live;
  return CG_FIXED;
}

int cgroup_control_writable(const char *host) {
  const char *rel = cgroup_host_rel(host);
  if (!rel || !cgroup_can_write()) return 0;
  struct stat st;
  if (lstat(host, &st)) return 0;
  return S_ISDIR(st.st_mode) || (S_ISREG(st.st_mode) && can_write_file(cgroup_live(host), strrchr(rel, '/') == rel));
}

// A control file is never created or truncated by open. Every successful write is handled as a kernel operation
// once the guest fd has been installed. The host fd only keeps position.
int cgroup_control_open(const char *host, int flags) {
  if (!cgroup_can_write()) return -30;
  struct stat st;
  if (lstat(host, &st)) return -sys_lerr(errno == ENOENT && (flags & 0100) ? EPERM : errno);
  if ((flags & 0300) == 0300) return -EEXIST;
  if (S_ISDIR(st.st_mode)) return -EISDIR;
  if (flags & 040000) return -ENOTDIR;
  if (!cgroup_control_writable(host)) return -EACCES;
  int fd = open(host, (oflags_l2d(flags) & ~(O_CREAT | O_EXCL | O_TRUNC | O_NOFOLLOW)) | O_NOFOLLOW_ANY);
  if (fd < 0) return -sys_lerr(errno);
  proc_looked();
  return fd;
}

int cgroup_pids_files(const char *host, int enable) {
  char path[PATH_MAX];
  const char *names[] = {"pids.max", "pids.events", "pids.current"};
  for (int k = 0; k < 3; k++) {
    if (snprintf(path, sizeof path, "%s/%s", host, names[k]) >= (int)sizeof path) return -36;
    if (enable) {
      if (!write_file(path, "", k ? 0444 : 0644)) {
        int e = errno;
        while (k--) { snprintf(path, sizeof path, "%s/%s", host, names[k]); unlink(path); }
        return -sys_lerr(e);
      }
    } else if (unlink(path) && errno != ENOENT) return -sys_lerr(errno);
  }
  return 0;
}

int cgroup_dir_create(const char *host, int pids) {
  if (mkdir(host, 0755)) return -sys_lerr(errno);
  int e = -EIO;
  char path[PATH_MAX];
  for (size_t k = 0; k < sizeof files / sizeof *files; k++) {
    // Children expose controllers that the engine can actually enforce. Root retains the original stats.
    if (strncmp(files[k].name, "cgroup.", 7)) continue;
    if (snprintf(path, sizeof path, "%s/%s", host, files[k].name) >= (int)sizeof path) { e = -36; goto fail; }
    if (!write_file(path, files[k].text ? files[k].text : "", can_write_file(files[k].live, 0) ? 0644 : 0444)) { e = -sys_lerr(errno); goto fail; }
  }
  if (snprintf(path, sizeof path, "%s/cgroup.kill", host) >= (int)sizeof path) { e = -36; goto fail; }
  if (!write_file(path, "", 0200)) { e = -sys_lerr(errno); goto fail; }
  if (pids && (e = cgroup_pids_files(host, 1))) goto fail;
  return 0;
fail:
  remove_tree(host);
  return e;
}

int cgroup_dir_remove(const char *host) {
  // The vm has checked membership and descendants, and serializes changes. Never recurse here.
  for (size_t k = 0; k < sizeof files / sizeof *files; k++) {
    char path[PATH_MAX];
    if (snprintf(path, sizeof path, "%s/%s", host, files[k].name) >= (int)sizeof path) return -36;
    if (unlink(path) && errno != ENOENT) return -sys_lerr(errno);
  }
  char kill[PATH_MAX];
  if (snprintf(kill, sizeof kill, "%s/cgroup.kill", host) >= (int)sizeof kill) return -36;
  if (unlink(kill) && errno != ENOENT) return -sys_lerr(errno);
  return rmdir(host) ? -sys_lerr(errno) : 0;
}

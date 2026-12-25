// The container's cgroup, a cgroup v2 filesystem mounted read-only at /sys/fs/cgroup as Docker mounts it: what
// runtimes read to size heaps and thread pools. The engine is the container, so there is one cgroup, its
// namespace's root ("0::/" in /proc/<pid>/cgroup), which no process leaves.
//
// The limits are those dockless enforces, which are none: --memory, --cpus, --cpu-quota, --cpuset-cpus and
// --pids-limit do not reach the engine, so each file of a limit says max, whatever the container was started with.
//
// The files are made once, when a program first looks, in <proc_dir>-cgroup (/sys/fs). Those of numbers that
// change are left empty: vm/cgroup.c makes their text as they are read.
#include "sys.h"

#define FS "/sys/fs"
#define DIR_NAME "/cgroup"
static const struct { const char *name, *text; enum cgroup_live live; } files[] = {
  {"cgroup.controllers", "cpuset cpu memory pids\n", CG_FIXED},
  {"cgroup.events", "populated 1\nfrozen 0\n", CG_FIXED},
  {"cgroup.freeze", "0\n", CG_FIXED},
  {"cgroup.max.depth", "max\n", CG_FIXED},
  {"cgroup.max.descendants", "max\n", CG_FIXED},
  {"cgroup.procs", "", CG_PROCS},
  {"cgroup.stat", "nr_descendants 0\nnr_dying_descendants 0\n", CG_FIXED},
  {"cgroup.subtree_control", "\n", CG_FIXED},
  {"cgroup.threads", "", CG_THREADS},
  {"cgroup.type", "domain\n", CG_FIXED},
  {"cpu.max", "max 100000\n", CG_FIXED},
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
  {"memory.max", "max\n", CG_FIXED},
  {"memory.min", "0\n", CG_FIXED},
  {"memory.oom.group", "0\n", CG_FIXED},
  {"memory.peak", "", CG_MEM_PEAK},
  {"memory.stat", "", CG_MEM_STAT},
  {"memory.swap.current", "0\n", CG_FIXED},  // (the Mac's swap is its own: the container has none, as /proc/meminfo says)
  {"memory.swap.max", "max\n", CG_FIXED},
  {"pids.current", "", CG_PIDS},
  {"pids.events", "max 0\n", CG_FIXED},
  {"pids.max", "max\n", CG_FIXED},
};
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static int made;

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

static int write_file(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0444);
  if (fd < 0) return 0;
  size_t n = strlen(text);
  int ok = write(fd, text, n) == (ssize_t)n;
  return !close(fd) && ok;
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
    if (!write_file(path, files[k].text ? files[k].text : cpus)) return 0;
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
  size_t n = strlen(proc_dir);
  static const char in[] = "-cgroup" DIR_NAME "/";
  if (!cgroup_made() || strncmp(host, proc_dir, n) || strncmp(host + n, in, sizeof in - 1)) return CG_FIXED;
  for (size_t k = 0; k < sizeof files / sizeof *files; k++) if (!strcmp(host + n + sizeof in - 1, files[k].name)) return files[k].live;
  return CG_FIXED;
}

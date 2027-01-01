// Exercise the delegated cgroup v2 hierarchy used by privileged nested runtimes.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOT "/sys/fs/cgroup/"
#define GROUP ROOT "native-probe/"
#define LEAF GROUP "leaf/"
static void fail(const char *expr, int line) {
  fprintf(stderr, "cgroup probe line %d: %s (%s)\n", line, expr, strerror(errno));
  exit(1);
}
#define CHECK(x) do { if (!(x)) fail(#x, __LINE__); } while (0)

static const char *read_text(const char *path) {
  static char buf[16384];
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0);
  ssize_t n = read(fd, buf, sizeof buf - 1);
  CHECK(n >= 0);
  buf[n] = 0;
  CHECK(close(fd) == 0);
  return buf;
}
static void put(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CLOEXEC | O_TRUNC);
  CHECK(fd >= 0);
  CHECK(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
  CHECK(close(fd) == 0);
}
static int number(const char *path) { return atoi(read_text(path)); }

int main(void) {
  struct statvfs vfs;
  CHECK(!statvfs(ROOT, &vfs) && !(vfs.f_flag & ST_RDONLY));
  CHECK(strstr(read_text(ROOT "cgroup.controllers"), "pids"));
  CHECK(!mkdir(GROUP, 0755));
  put(ROOT "cgroup.subtree_control", "+pids\n");
  CHECK(!strcmp(read_text(ROOT "cgroup.subtree_control"), "pids\n"));
  CHECK(!strcmp(read_text(GROUP "cgroup.controllers"), "pids\n"));
  put(GROUP "cgroup.subtree_control", "+pids");
  CHECK(!mkdir(LEAF, 0755));
  CHECK(!strcmp(read_text(LEAF "pids.max"), "max\n"));
  CHECK(!strcmp(read_text(LEAF "cgroup.events"), "populated 0\nfrozen 0\n"));

  put(LEAF "cgroup.procs", "0\n");
  CHECK(!strcmp(read_text("/proc/self/cgroup"), "0::/native-probe/leaf\n"));
  CHECK(number(LEAF "pids.current") == 1 && number(GROUP "pids.current") == 1);
  CHECK(strstr(read_text(GROUP "cgroup.events"), "populated 1\n"));
  errno = 0;
  CHECK(rmdir(LEAF) == -1 && errno == EBUSY);
  put(LEAF "pids.max", "1");
  errno = 0;
  CHECK(fork() == -1 && errno == EAGAIN);
  CHECK(number(LEAF "pids.current") == 1);
  CHECK(!strcmp(read_text(LEAF "pids.events"), "max 1\n"));
  put(LEAF "pids.max", "2");
  int go[2];
  CHECK(!pipe(go));
  int child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!strcmp(read_text("/proc/self/cgroup"), "0::/native-probe/leaf\n"));
    CHECK(!unshare(CLONE_NEWCGROUP | CLONE_NEWNS));
    CHECK(!strcmp(read_text("/proc/self/cgroup"), "0::/\n"));
    char target[] = "/tmp/native-cgroup-XXXXXX", file[256];
    CHECK(mkdtemp(target));
    CHECK(!mount("none", target, "cgroup2", 0, NULL));
    snprintf(file, sizeof file, "%s/pids.max", target);
    CHECK(!strcmp(read_text(file), "2\n"));
    CHECK(!mount(NULL, target, NULL, MS_REMOUNT | MS_RDONLY, NULL));
    errno = 0;
    CHECK(open(file, O_WRONLY) == -1 && errno == EROFS);
    CHECK(!umount(target) && !rmdir(target));
    char c;
    CHECK(read(go[0], &c, 1) == 1);
    _exit(0);
  }
  CHECK(number(LEAF "pids.current") == 2 && number(GROUP "pids.current") == 2);
  CHECK(write(go[1], "x", 1) == 1);
  int status;
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(number(LEAF "pids.current") == 1);
  put(ROOT "cgroup.procs", "0");
  CHECK(!strcmp(read_text("/proc/self/cgroup"), "0::/\n"));
  CHECK(number(LEAF "pids.current") == 0);

  // cgroup.kill targets every live process in the group. The outer process remains alive.
  child = fork();
  CHECK(child >= 0);
  if (!child) { for (;;) pause(); }
  char pid[32];
  snprintf(pid, sizeof pid, "%d", child);
  put(LEAF "cgroup.procs", pid);
  CHECK(number(LEAF "pids.current") == 1);
  put(LEAF "cgroup.kill", "1");
  CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
  CHECK(number(LEAF "pids.current") == 0);

  // A cgroup2 mount pins its source after the creator and its cgroup namespace exit.
  char target[] = "/tmp/native-cgroup-pin-XXXXXX", bound[] = "/tmp/native-cgroup-bind-XXXXXX";
  CHECK(mkdtemp(target) && mkdtemp(bound));
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    put(LEAF "cgroup.procs", "0");
    CHECK(!unshare(CLONE_NEWCGROUP));
    CHECK(!mount("none", target, "cgroup2", 0, NULL));
    _exit(0);
  }
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(number(LEAF "pids.current") == 0);
  errno = 0;
  CHECK(rmdir(LEAF) == -1 && errno == EBUSY);
  CHECK(!mount(LEAF, bound, NULL, MS_BIND, NULL));

  // Control-file mounts also pin a delegated file until the bind mount is detached.
  char file[] = "/tmp/native-cgroup-file-XXXXXX";
  int fd = mkstemp(file);
  CHECK(fd >= 0 && !close(fd));
  CHECK(!mount(LEAF "pids.max", file, NULL, MS_BIND, NULL));
  fd = open(GROUP "cgroup.subtree_control", O_WRONLY);
  CHECK(fd >= 0);
  errno = 0;
  CHECK(write(fd, "-pids", 5) == -1 && errno == EBUSY);
  CHECK(!close(fd) && !umount(file) && !unlink(file));

  // A private copy of the mount namespace owns its references independently.
  int ready[2];
  CHECK(!pipe(ready));
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!unshare(CLONE_NEWNS));
    CHECK(write(ready[1], "r", 1) == 1);
    char c, path[256];
    CHECK(read(go[0], &c, 1) == 1);
    snprintf(path, sizeof path, "%s/pids.max", target);
    CHECK(!strcmp(read_text(path), "2\n"));
    snprintf(path, sizeof path, "%s/pids.max", bound);
    CHECK(!strcmp(read_text(path), "2\n"));
    _exit(0);
  }
  char c;
  CHECK(read(ready[0], &c, 1) == 1);
  CHECK(!umount(target) && !umount(bound));
  errno = 0;
  CHECK(rmdir(LEAF) == -1 && errno == EBUSY);
  CHECK(write(go[1], "x", 1) == 1);
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);

  // Lazy detach preserves the source identity until all descriptors of that mount close.
  CHECK(!mount(LEAF, bound, NULL, MS_BIND, NULL));
  fd = open(bound, O_RDONLY | O_DIRECTORY);
  CHECK(fd >= 0);
  int duplicate = dup(fd);
  CHECK(duplicate >= 0 && !umount2(bound, MNT_DETACH));
  errno = 0;
  CHECK(rmdir(LEAF) == -1 && errno == EBUSY);
  CHECK(!close(fd));
  errno = 0;
  CHECK(rmdir(LEAF) == -1 && errno == EBUSY);
  CHECK(!close(duplicate));
  CHECK(!rmdir(target) && !rmdir(bound));

  // A PID namespace sees only its local PIDs, and cannot move or signal invisible tasks from a cgroup.
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    int ancestor = getpid();
    put(LEAF "cgroup.procs", "0");
    CHECK(!unshare(CLONE_NEWPID));
    int inner = fork();
    CHECK(inner >= 0);
    if (!inner) {
      CHECK(getpid() == 1);
      CHECK(!strcmp(read_text(LEAF "cgroup.procs"), "1\n"));
      CHECK(!strcmp(read_text(LEAF "cgroup.threads"), "1\n"));
      CHECK(number(LEAF "pids.current") == 2);
      int f = open(LEAF "cgroup.procs", O_WRONLY);
      CHECK(f >= 0);
      char buf[32];
      snprintf(buf, sizeof buf, "%d", ancestor);
      errno = 0;
      CHECK(write(f, buf, strlen(buf)) == -1 && errno == ESRCH);
      CHECK(!close(f));
      f = open(LEAF "cgroup.kill", O_WRONLY);
      CHECK(f >= 0);
      errno = 0;
      CHECK(write(f, "1", 1) == -1 && errno == EPERM);
      CHECK(!close(f));
      _exit(0);
    }
    CHECK(waitpid(inner, &status, 0) == inner && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    _exit(0);
  }
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(number(LEAF "pids.current") == 0);

  // A descriptor of a removed cgroup must never change its replacement.
  int stale = open(LEAF "pids.max", O_WRONLY);
  CHECK(stale >= 0);
  CHECK(!rmdir(LEAF) && !mkdir(LEAF, 0755));
  CHECK(write(stale, "1", 1) == -1);
  CHECK(close(stale) == 0);
  CHECK(!strcmp(read_text(LEAF "pids.max"), "max\n"));
  CHECK(open(LEAF "arbitrary-file", O_CREAT | O_WRONLY, 0600) == -1);
  CHECK(!rmdir(LEAF));
  put(GROUP "cgroup.subtree_control", "-pids");
  CHECK(!rmdir(GROUP));
  put(ROOT "cgroup.subtree_control", "-pids");
  CHECK(!strcmp(read_text(ROOT "cgroup.stat"), "nr_descendants 0\nnr_dying_descendants 0\n"));
  puts("delegated cgroup ok");
  return 0;
}

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static void check(int ok, const char *what) {
  if (!ok) { fprintf(stderr, "%s: %m\n", what); exit(1); }
}
int main(void) {
  pid_t outer = getpid();
  int before = open("/proc/self/ns/pid", O_RDONLY);
  check(before >= 0, "open initial PID namespace");
  int life[2];
  check(!pipe(life), "descendant lifetime pipe");
  check(!unshare(CLONE_NEWPID | CLONE_NEWNS), "create PID namespace for children");
  check(getpid() == outer, "unshare must not change caller PID");
  pid_t child = fork();
  check(child >= 0, "fork namespace init");
  if (!child) {
    close(life[0]);
    check(getpid() == 1 && getppid() == 0 && syscall(SYS_gettid) == 1, "namespace init PID");
    unsigned int pi = 0;
    check(!syscall(SYS_futex, &pi, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0) && pi == 1, "PI futex names local TID");
    check(!syscall(SYS_futex, &pi, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0) && !pi, "PI futex unlock");
    char inherited[64];
    ssize_t inherited_len = readlink("/proc/self", inherited, sizeof inherited);
    check(inherited_len > 0 && !(inherited_len == 1 && inherited[0] == '1'), "inherited proc remains in ancestor namespace");
    check(!mount("proc", "/proc", "proc", 0, NULL), "mount namespace procfs");
    char link[64];
    ssize_t n = readlink("/proc/self", link, sizeof link);
    check(n == 1 && link[0] == '1', "proc self inside namespace");
    int ns = open("/proc/1/ns/pid", O_RDONLY);
    struct stat s, t;
    check(ns >= 0 && !fstat(ns, &s) && !fstat(before, &t) && s.st_ino != t.st_ino, "different PID namespace inode");
    check(setns(before, CLONE_NEWPID) == -1 && errno == EINVAL, "cannot join ancestor PID namespace");
    check(kill(outer + 100000, 0) == -1 && errno == ESRCH, "out of namespace signal target invisible");
    pid_t worker = fork();
    check(worker == 2 || worker == 0, "second namespace PID");
    if (!worker) {
      check(getpid() == 2 && getppid() == 1, "second process IDs");
      check(!unshare(CLONE_NEWPID | CLONE_NEWNS), "nested namespaces");
      pid_t nested = fork();
      check(nested >= 0, "spawn nested PID 1");
      if (!nested) {
        check(getpid() == 1 && getppid() == 0, "nested PID 1 identity");
        check(!mount("proc", "/proc", "proc", 0, NULL), "mount nested proc");
        char self[16];
        ssize_t size = readlink("/proc/self", self, sizeof self);
        check(size == 1 && self[0] == '1', "nested proc self");
        _exit(34);
      }
      int nested_status;
      check(nested != 1 && waitpid(nested, &nested_status, 0) == nested && WEXITSTATUS(nested_status) == 34, "nested ancestor view");
      _exit(33);
    }
    int status;
    check(waitpid(worker, &status, 0) == 2 && WIFEXITED(status) && WEXITSTATUS(status) == 33, "wait local PID");
    check(access("/proc/2/status", F_OK) == -1 && errno == ENOENT, "reaped PID inaccessible");
    DIR *d = opendir("/proc");
    check(d != NULL, "list proc");
    struct dirent *entry;
    while ((entry = readdir(d))) if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') check(atoi(entry->d_name) == 1, "only namespace PID visible");
    closedir(d);
    int ready[2];
    check(!pipe(ready), "sleeper ready pipe");
    pid_t sleeper = fork();
    check(sleeper >= 0, "fork namespace sleeper");
    if (!sleeper) {
      close(ready[0]);
      check(write(ready[1], "x", 1) == 1, "sleeper ready");
      close(ready[1]);
      for (;;) pause();
    }
    close(ready[1]);
    char byte;
    check(read(ready[0], &byte, 1) == 1, "sleeper running");
    close(ready[0]);
    _exit(0);
  }
  close(life[1]);
  check(child != 1 && child != outer, "ancestor sees child global PID");
  int status;
  check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0, "wait namespace init from ancestor");
  check(fcntl(life[0], F_SETFL, O_NONBLOCK) == 0, "descendant pipe nonblocking");
  char byte;
  check(read(life[0], &byte, 1) == 0, "namespace init exit killed and reaped descendants");
  close(life[0]);
  errno = 0;
  check(fork() == -1 && errno == ENOMEM, "cannot spawn after namespace init exit");
  close(before);
  puts("PID namespace isolation passed");
  return 0;
}

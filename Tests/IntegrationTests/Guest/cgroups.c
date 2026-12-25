// The container's cgroup at /sys/fs/cgroup: a read-only cgroup2 mount, its files' forms, the numbers that follow
// what the program does (by a descriptor kept open too, as a runtime keeps one), and the calls that would change it
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define D "/sys/fs/cgroup/"
static int bad;
#define OK(c) do { if (!(c)) { printf("line %d: %s (%s)\n", __LINE__, #c, strerror(errno)); bad = 1; } } while (0)
#define FAILS(c, want) do { errno = 0; long r_ = (long)(c); if (r_ != -1 || errno != (want)) { printf("line %d: %s: %ld %s\n", __LINE__, #c, r_, strerror(errno)); bad = 1; } } while (0)

static char text[65536];
static const char *get(int dir, const char *path) {
  int f = openat(dir, path, O_RDONLY);
  ssize_t n = f < 0 ? -1 : read(f, text, sizeof text - 1);
  if (f >= 0) close(f);
  text[n < 0 ? 0 : n] = 0;
  return n < 0 ? "(none)" : text;
}
static int is(const char *name, const char *want) {
  char p[128];
  snprintf(p, sizeof p, D "%s", name);
  return !strcmp(get(AT_FDCWD, p), want);
}
static long long number(const char *name, const char *key) {
  char p[128];
  snprintf(p, sizeof p, D "%s", name);
  const char *s = get(AT_FDCWD, p);
  if (key && !(s = strstr(s, key))) return -1;
  return atoll(s + (key ? strlen(key) : 0));
}
static int lines(const char *s) { int n = 0; for (; *s; s++) n += *s == '\n'; return n; }
static int listed(const char *dir, const char *name) {
  DIR *l = opendir(dir);
  int n = 0;
  for (struct dirent *x; l && (x = readdir(l));) n += !strcmp(x->d_name, name);
  if (l) closedir(l);
  return n;
}
// each byte of a descriptor's text to one of the threads that share it
static void *shares(void *f) { char c; long n = 0; while (read(*(int *)f, &c, 1) == 1) n++; return (void *)n; }
static int go[2];
static void *waits(void *a) { char c; (void)!read(go[0], &c, 1); return a; }

int main(void) {
  struct statfs fs;
  struct statvfs vfs;
  struct stat s, root, proc;
  OK(!statfs(D, &fs) && fs.f_type == 0x63677270);
  OK(!statfs(D "memory.max", &fs) && fs.f_type == 0x63677270);
  OK(!statvfs(D, &vfs) && (vfs.f_flag & ST_RDONLY));
  OK(!stat("/", &root) && !stat("/proc", &proc) && !stat("/sys/fs/cgroup", &s) && S_ISDIR(s.st_mode) && s.st_dev != root.st_dev && s.st_dev != proc.st_dev);
  char want[64];
  snprintf(want, sizeof want, " %u:%u / /sys/fs/cgroup ro,", major(s.st_dev), minor(s.st_dev));
  OK(strstr(get(AT_FDCWD, "/proc/self/mountinfo"), want) && strstr(text, " - cgroup2 cgroup "));
  OK(strstr(get(AT_FDCWD, "/proc/mounts"), "cgroup /sys/fs/cgroup cgroup2 ro,"));
  OK(strstr(get(AT_FDCWD, "/proc/filesystems"), "\tcgroup2\n"));
  OK(strstr(get(AT_FDCWD, "/proc/cgroups"), "\nmemory\t0\t1\t1\n"));
  OK(!strcmp(get(AT_FDCWD, "/proc/self/cgroup"), "0::/\n"));

  // no limit is enforced, and none is shown
  OK(is("cgroup.controllers", "cpuset cpu memory pids\n"));
  OK(is("memory.max", "max\n") && is("memory.high", "max\n") && is("memory.swap.max", "max\n"));
  OK(is("cpu.max", "max 100000\n") && is("cpu.weight", "100\n") && is("pids.max", "max\n"));
  long cpus = sysconf(_SC_NPROCESSORS_ONLN);
  snprintf(want, sizeof want, cpus > 1 ? "0-%ld\n" : "%ld\n", cpus - 1);
  OK(is("cpuset.cpus.effective", want));

  // its files by the other ways to name them
  int others = (int)number("pids.current", NULL) - 1;  // (a shell that started this)
  int d = open("/sys/fs/cgroup", O_RDONLY | O_DIRECTORY);
  OK(d >= 0 && !strcmp(get(d, "memory.max"), "max\n") && atoll(get(d, "memory.current")) > 0);
  OK(!strcmp(get(AT_FDCWD, "/sys/fs/../fs//cgroup/./pids.max"), "max\n") && !strcmp(get(d, "../cgroup/pids.max"), "max\n"));
  char cwd[256];
  OK(!chdir("/sys/fs/cgroup") && getcwd(cwd, sizeof cwd) && !strcmp(cwd, "/sys/fs/cgroup"));
  OK(!strcmp(get(AT_FDCWD, "cpu.max"), "max 100000\n") && atoll(get(AT_FDCWD, "pids.current")) == others + 1);
  OK(!chdir("../..") && getcwd(cwd, sizeof cwd) && !strcmp(cwd, "/sys"));
  FAILS(open(D "nothing", O_RDONLY), ENOENT);
  FAILS(open(D "memory.max/", O_RDONLY), ENOTDIR);
  OK(listed("/sys/fs/cgroup", "memory.max") == 1 && listed("/sys/fs", "cgroup") == 1 && listed("/proc", "cgroups") == 1);
  OK(!stat(D "memory.max", &s) && S_ISREG(s.st_mode) && s.st_uid == 0 && s.st_gid == 0);
  char *real = realpath(D "cpu.max", NULL);
  OK(real && !strcmp(real, D "cpu.max"));

  // memory.current follows what is touched and given back, by a descriptor kept open
  int cur = open(D "memory.current", O_RDONLY);
  char link[64], b[64] = "";
  snprintf(link, sizeof link, "/proc/self/fd/%d", cur);
  OK(readlink(link, b, sizeof b - 1) > 0 && !strcmp(b, D "memory.current"));
  long long before = number("memory.current", NULL), anon = number("memory.stat", "anon ");
  size_t big = 64 << 20;
  volatile char *m = malloc(big);
  for (size_t k = 0; k < big; k += 4096) m[k] = 1;
  memset(b, 0, sizeof b);
  OK(pread(cur, b, sizeof b - 1, 0) > 0 && atoll(b) - before > (long long)big * 9 / 10);
  OK(number("memory.stat", "anon ") - anon > (long long)big * 9 / 10 && number("memory.stat", "inactive_file ") == 0);
  OK(number("memory.peak", NULL) >= atoll(b));
  // read a byte at a time, as a shell reads: one text, whatever changes meanwhile
  char piece[64] = "";
  for (int k = 0; k < 63 && read(cur, piece + k, 1) == 1; k++) if (k == 1) free((void *)m);
  OK(strchr(piece, '\n') && atoll(piece) - before > (long long)big * 9 / 10);
  OK(lseek(cur, 0, SEEK_SET) == 0 && read(cur, piece, sizeof piece) > 0 && read(cur, piece, sizeof piece) == 0);
  int st = open(D "cpu.stat", O_RDONLY);
  pthread_t two[2];
  void *had[2];
  OK(pread(st, text, sizeof text, 0) > 0);
  for (int k = 0; k < 2; k++) pthread_create(&two[k], NULL, shares, &st);
  for (int k = 0; k < 2; k++) pthread_join(two[k], &had[k]);
  OK((long)had[0] + (long)had[1] == lseek(st, 0, SEEK_CUR));
  close(st);
  int out[2];
  OK(!pipe(out));
  FAILS(sendfile(out[1], cur, NULL, 100), EINVAL);  // (its reader reads instead)
  close(cur);

  // cpu.stat: what this program spends
  long long spent = number("cpu.stat", "usage_usec ");
  for (clock_t c = clock(); clock() - c < CLOCKS_PER_SEC / 5;) {}
  OK(number("cpu.stat", "usage_usec ") - spent > 150000);
  OK(number("cpu.stat", "nr_throttled ") == 0);

  // its processes and threads
  pthread_t th[3];
  OK(!pipe(go));
  for (int k = 0; k < 3; k++) pthread_create(&th[k], NULL, waits, NULL);
  pid_t kid = fork();
  if (!kid) { waits(NULL); _exit(0); }
  OK(number("pids.current", NULL) == others + 5);
  OK(lines(get(d, "cgroup.threads")) == others + 5 && lines(get(d, "cgroup.procs")) == others + 2);
  snprintf(want, sizeof want, "%d\n", kid);
  OK(strstr(text, want));
  (void)!write(go[1], "aaaa", 4);
  siginfo_t si;
  OK(!waitid(P_PID, (id_t)kid, &si, WEXITED | WNOWAIT));
  for (int k = 0; k < 3; k++) pthread_join(th[k], NULL);
  OK(number("pids.current", NULL) == others + 2 && lines(get(d, "cgroup.procs")) == others + 1);  // (the zombie counts)
  waitpid(kid, NULL, 0);
  OK(number("pids.current", NULL) == others + 1);

  // read-only
  FAILS(open(D "memory.max", O_WRONLY), EROFS);
  FAILS(open(D "cgroup.procs", O_RDWR), EROFS);
  FAILS(open(D "memory.max", O_RDONLY | O_TRUNC), EROFS);
  FAILS(open(D "new", O_CREAT | O_WRONLY, 0644), EROFS);
  FAILS(mkdir(D "child", 0755), EROFS);
  FAILS(rmdir(D "child"), EROFS);
  FAILS(unlink(D "memory.max"), EROFS);
  FAILS(rename(D "memory.max", D "x"), EROFS);
  FAILS(chmod(D "memory.max", 0600), EROFS);
  FAILS(chown(D "memory.max", 1, 1), EROFS);
  FAILS(fchmod(d, 0700), EROFS);
  FAILS(truncate(D "memory.max", 0), EROFS);
  FAILS(symlink("x", D "link"), EROFS);
  FAILS(utimensat(AT_FDCWD, D "memory.max", NULL, 0), EROFS);
  FAILS(access(D "memory.max", W_OK), EROFS);
  OK(!access(D "memory.max", R_OK) && is("memory.max", "max\n"));

  // any user reads it
  OK(!setgid(1000) && !setuid(1000));
  OK(is("memory.max", "max\n") && number("memory.current", NULL) > 0 && !strcmp(get(d, "cpu.max"), "max 100000\n"));
  FAILS(open(D "memory.max", O_WRONLY), EROFS);
  puts(bad ? "cgroup differs" : "cgroup ok");
  return bad;
}

// later calls LTP reaches, as Linux answers them: vhangup and settimeofday without their capabilities (EPERM),
// readahead on a file, a pipe, a closed descriptor, cachestat's pages of a file and its bad flags, fchmodat2's
// flags (AT_SYMLINK_NOFOLLOW on a file and on a symlink)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(SYS_settimeofday) && defined(SYS_settimeofday_time32)
#define SYS_settimeofday SYS_settimeofday_time32  // (i386's, its own struct timeval)
#endif
#ifndef SYS_cachestat
#define SYS_cachestat 451
#endif
#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif

static const char *E(long r) {
  static char b[8][16];
  static int k;
  if (r >= 0) return "ok";
  char *s = b[k++ & 7];
  snprintf(s, 16, "%s", errno == EPERM ? "EPERM" : errno == EBADF ? "EBADF" : errno == EINVAL ? "EINVAL" :
           errno == ENOENT ? "ENOENT" : errno == EOPNOTSUPP ? "EOPNOTSUPP" : errno == ENOSYS ? "ENOSYS" : "other");
  if (!strcmp(s, "other")) snprintf(s, 16, "e%d", errno);
  return s;
}
#define P(...) do { printf(__VA_ARGS__); fflush(stdout); } while (0)

int main(void) {
  // without root's capabilities (nobody)
  if (!fork()) {
    if (setreuid(65534, 65534)) return 1;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    long a = syscall(SYS_vhangup);
    const char *ea = E(a);
    long b = syscall(SYS_settimeofday, &tv, NULL);
    P("vhangup %s settimeofday %s\n", ea, E(b));
    _exit(0);
  }
  wait(NULL);

  int fd = open("/tmp/newcalls.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
  char page[4096];
  memset(page, 'a', sizeof page);
  for (int i = 0; i < 3; i++) write(fd, page, sizeof page);
  write(fd, page, 10);
  int pfd[2];
  pipe(pfd);
  long r1 = syscall(SYS_readahead, fd, 0, 4096);
  const char *e1 = E(r1);
  long r2 = syscall(SYS_readahead, pfd[0], 0, 4096);
  const char *e2 = E(r2);
  long r3 = syscall(SYS_readahead, 999, 0, 4096);
  P("readahead %s %s %s\n", e1, e2, E(r3));

  struct { uint64_t off, len; } range = {0, 0};
  uint64_t cs[5];
  memset(cs, 0xff, sizeof cs);
  long c1 = syscall(SYS_cachestat, fd, &range, cs, 0);
  P("cachestat %s %llu %llu", E(c1), (unsigned long long)cs[0], (unsigned long long)cs[1]);
  range.off = 4096; range.len = 4096;
  c1 = syscall(SYS_cachestat, fd, &range, cs, 0);
  P(" %llu", (unsigned long long)cs[0]);
  c1 = syscall(SYS_cachestat, fd, &range, cs, 1);
  P(" %s\n", E(c1));

  symlink("/tmp/newcalls.bin", "/tmp/newcalls.lnk");
  long f1 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.bin", 0600, AT_SYMLINK_NOFOLLOW);
  const char *ef1 = E(f1);
  struct stat st;
  stat("/tmp/newcalls.bin", &st);
  long f2 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.lnk", 0640, AT_SYMLINK_NOFOLLOW);
  const char *ef2 = E(f2);
  long f3 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.lnk", 0640, -1);
  const char *ef3 = E(f3);
  long f4 = syscall(SYS_fchmodat2, -1, "newcalls.bin", 0640, 0);
  const char *ef4 = E(f4);
  long f5 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.lnk", 0640, 0);
  const char *ef5 = E(f5);
  struct stat st2;
  stat("/tmp/newcalls.bin", &st2);
  P("fchmodat2 %s %o %s %s %s %s %o\n", ef1, st.st_mode & 0777, ef2, ef3, ef4, ef5, st2.st_mode & 0777);
  return 0;
}

// path calls' flags as Linux checks them before any lookup (unlinkat, linkat, renameat2, faccessat2's mode,
// statx's flags and mask), linkat from /proc (EXDEV), a link opened with O_PATH | O_NOFOLLOW (read by readlinkat
// with no name), and O_NOATIME on another's file (EPERM)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EINVAL ? "EINVAL" : errno == EXDEV ? "EXDEV" : errno == EPERM ? "EPERM" : errno == ENOENT ? "ENOENT" : "?";
}
#define P(x) do { long r_ = (long)(x); printf(" %s", e(r_)); } while (0)

int main(void) {
  close(open("/tmp/pf1", O_RDWR | O_CREAT, 0644));
  struct statx sx;
  printf("flags");
  P(unlinkat(AT_FDCWD, "/tmp/pf1", 9999));
  P(linkat(AT_FDCWD, "/tmp/pf1", AT_FDCWD, "/tmp/pf2", 1));
  P(syscall(SYS_renameat2, AT_FDCWD, "/tmp/none", AT_FDCWD, "/tmp/pf2", 3));
  P(syscall(SYS_renameat2, AT_FDCWD, "/tmp/none", AT_FDCWD, "/tmp/pf2", 6));
  P(syscall(SYS_faccessat2, AT_FDCWD, "/tmp/pf1", 8, 0));
  P(statx(AT_FDCWD, "/tmp/pf1", -1, 0, &sx));
  P(statx(AT_FDCWD, "/tmp/pf1", 0, -1, &sx));
  P(statx(AT_FDCWD, "/tmp/pf1", 0, STATX_BASIC_STATS, &sx));
  P(linkat(AT_FDCWD, "/proc/cpuinfo", AT_FDCWD, "/tmp/pf3", 0));
  unlink("/tmp/pflink");
  symlink("pf1", "/tmp/pflink");
  int lf = open("/tmp/pflink", O_PATH | O_NOFOLLOW);
  char t[64] = {0};
  struct stat ls;
  printf(" link %s %s %d", e(lf), e(readlinkat(lf, "", t, sizeof t)), !fstat(lf, &ls) && S_ISLNK(ls.st_mode));
  printf(" %s", t);
  fflush(stdout);
  if (!fork()) {
    setuid(65534);
    P(open("/tmp/pf1", O_RDONLY | O_NOATIME));
    printf("\n");
    fflush(stdout);
    _exit(0);
  }
  wait(NULL);
  return 0;
}

// file leases (kept and answered: F_SETLEASE, F_GETLEASE, EAGAIN for a read lease on a writable fd) and
// F_SETPIPE_SZ's EBUSY below what a pipe holds
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EAGAIN ? "EAGAIN" : errno == EINVAL ? "EINVAL" : errno == EBUSY ? "EBUSY" : errno == EPERM ? "EPERM" : "?";
}

int main(void) {
  int w = open("/tmp/leases-file", O_RDWR | O_CREAT | O_TRUNC, 0644);
  int r = open("/tmp/leases-file", O_RDONLY);
  printf("rdwr %s ", e(fcntl(w, F_SETLEASE, F_RDLCK)));
  printf("rd %s get %d ", e(fcntl(r, F_SETLEASE, F_RDLCK)), fcntl(r, F_GETLEASE));
  printf("unlock %s get %d bad %s\n", e(fcntl(r, F_SETLEASE, F_UNLCK)), fcntl(r, F_GETLEASE), e(fcntl(r, F_SETLEASE, 7)));
  int p[2];
  pipe(p);
  int sz = fcntl(p[1], F_GETPIPE_SZ);
  static char buf[65536];
  write(p[1], buf, sz);
  printf("pipe %d half %s same %s over %s\n", sz, e(fcntl(p[1], F_SETPIPE_SZ, sz / 2)), e(fcntl(p[1], F_SETPIPE_SZ, sz)),
         e(fcntl(p[1], F_SETPIPE_SZ, sz + 1)));
  return 0;
}

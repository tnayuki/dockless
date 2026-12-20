// RLIMIT_FSIZE as Linux has it: a write at or past the limit EFBIG and SIGXFSZ, one reaching past it cut short,
// truncate, ftruncate and fallocate past it EFBIG
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

static const char *e(long r) {
  static char b[16];
  if (r >= 0) { snprintf(b, sizeof b, "%ld", r); return b; }
  return errno == EFBIG ? "EFBIG" : "?";
}
#define P(x) do { long r_ = (long)(x); printf(" %s", e(r_)); } while (0)

int main(void) {
  static char buf[8192];
  sigset_t s, p;
  sigemptyset(&s);
  sigaddset(&s, SIGXFSZ);
  sigprocmask(SIG_BLOCK, &s, NULL);
  struct rlimit rl = {4096, 4096};
  setrlimit(RLIMIT_FSIZE, &rl);
  int fd = open("/tmp/fsize", O_RDWR | O_CREAT | O_TRUNC, 0600);
  printf("fsize");
  P(write(fd, buf, sizeof buf));
  sigpending(&p);
  printf(" %d", sigismember(&p, SIGXFSZ));
  P(write(fd, buf, 1));
  sigpending(&p);
  printf(" %d", sigismember(&p, SIGXFSZ));
  P(pwrite(fd, buf, 1, 100));
  P(ftruncate(fd, 8192)); P(truncate("/tmp/fsize", 8192)); P(fallocate(fd, 0, 0, 8192)); P(ftruncate(fd, 10));
  printf("\n");
  return 0;
}

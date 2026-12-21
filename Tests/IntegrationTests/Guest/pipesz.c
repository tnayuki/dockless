// F_GETPIPE_SZ and F_SETPIPE_SZ: a pipe holds 64 KiB, what it says it holds; sizes up to it are taken and held
// to, larger
// ones refused as above pipe-max-size; FIONREAD at either end; files, eventfds and signalfds are no pipes
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <unistd.h>

static const char *e(int r) { return r >= 0 ? "ok" : errno == EBADF ? "EBADF" : errno == EPERM ? "EPERM" : "?"; }

int main(void) {
  int p[2];
  if (pipe2(p, O_NONBLOCK)) return perror("pipe2"), 1;
  int got = fcntl(p[1], F_GETPIPE_SZ), set = fcntl(p[0], F_SETPIPE_SZ, 4096), big = fcntl(p[0], F_SETPIPE_SZ, 1 << 20);
  printf("get %d set %d big %d %s\n", got, set, big, e(big));
  int n = 0;
  while (write(p[1], "x", 1) == 1) n++;
  printf("holds %d %s\n", n, errno == EAGAIN ? "EAGAIN" : "?");
  int rd = -1, wr = -1;
  ioctl(p[0], FIONREAD, &rd);
  ioctl(p[1], FIONREAD, &wr);
  printf("fionread %d %d\n", rd, wr);
  int f = open("/proc/sys/fs/pipe-max-size", O_RDONLY);
  char b[32] = {0};
  printf("max %s", read(f, b, sizeof b - 1) > 0 ? b : "?\n");
  printf("file %s\n", e(fcntl(f, F_GETPIPE_SZ)));
  printf("eventfd %s\n", e(fcntl(eventfd(0, 0), F_GETPIPE_SZ)));
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGUSR1);
  printf("signalfd %s\n", e(fcntl(signalfd(-1, &s, 0), F_GETPIPE_SZ)));
  return 0;
}

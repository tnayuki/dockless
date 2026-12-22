// tee: a pipe's bytes copied to another and still there for its readers, by read, splice, poll, epoll and FIONREAD;
// its errors; and a whole stream through tee and splice, both copies checked
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  static char b[2][16];
  static int k;
  k ^= 1;
  if (r >= 0) snprintf(b[k], sizeof b[k], "%ld", r);
  else return errno == EINVAL ? "EINVAL" : errno == EBADF ? "EBADF" : errno == EAGAIN ? "EAGAIN" : errno == EPIPE ? "EPIPE" : strerror(errno);
  return b[k];
}
static int readable(int fd) { struct pollfd p = {fd, POLLIN, 0}; poll(&p, 1, 0); return p.revents; }
static unsigned char at(size_t k) { return (unsigned char)(k * 7 + (k >> 8)); }
static int slow[2];
static char late[8];
static void *reader(void *arg) { (void)arg; return (void *)(long)read(slow[0], late, sizeof late); }

int main(void) {
  int a[2], b[2], n;
  char buf[4096];
  signal(SIGPIPE, SIG_IGN);
  if (pipe(a) || pipe(b)) return 1;
  int ep = epoll_create1(0), edge = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 7}, et = {.events = EPOLLIN | EPOLLET, .data.u64 = 9}, got[4];
  epoll_ctl(ep, EPOLL_CTL_ADD, a[0], &ev);
  epoll_ctl(edge, EPOLL_CTL_ADD, a[0], &et);

  printf("empty %s", e(tee(a[0], b[1], 10, SPLICE_F_NONBLOCK)));
  write(a[1], "hello world", 11);
  printf(" part %s", e(tee(a[0], b[1], 5, 0)));
  printf(" all %s", e(tee(a[0], b[1], 100, 0)));
  ioctl(a[0], FIONREAD, &n);
  printf(" left %d poll %d", n, readable(a[0]));
  printf(" epoll %d", epoll_wait(ep, got, 4, 1000));
  printf(" %d %d", (int)got[0].events, (int)got[0].data.u64);
  printf(" edge %d", epoll_wait(edge, got, 4, 1000));
  printf(" %d", epoll_wait(edge, got, 4, 0));
  n = (int)read(b[0], buf, sizeof buf);
  printf(" copy %.*s\n", n, buf);

  write(a[1], "!!", 2);  // (after what tee took)
  size_t have = 0;
  while (have < 13 && (n = (int)read(a[0], buf + have, 4)) > 0) have += (size_t)n;
  printf("order %.*s", (int)have, buf);
  printf(" poll %d epoll %d", readable(a[0]), epoll_wait(ep, got, 4, 20));
  fcntl(a[0], F_SETFL, O_NONBLOCK);
  printf(" read %s", e(read(a[0], buf, 1)));
  fcntl(a[0], F_SETFL, 0);

  write(a[1], "abcdef", 6);
  tee(a[0], b[1], 6, 0);
  printf(" splice %s", e(splice(a[0], NULL, b[1], NULL, 3, 0)));
  struct iovec v = {buf, 2};
  printf(" vmsplice %s", e(vmsplice(a[0], &v, 1, 0)));
  close(a[1]);
  printf(" hup %d", readable(a[0]));
  printf(" tee %s read %s", e(tee(a[0], b[1], 9, 0)), e(read(a[0], buf + 2, 9)));
  printf(" end %d tee %s read %s\n", readable(a[0]), e(tee(a[0], b[1], 9, 0)), e(read(a[0], buf, 9)));
  n = (int)read(b[0], buf, sizeof buf);
  printf("other %.*s", n, buf);

  int file = open("/dev/null", O_RDWR), c[2];
  pipe(c);
  write(c[1], "x", 1);
  printf(" same %s file %s", e(tee(c[0], c[1], 1, 0)), e(tee(c[0], file, 1, 0)));
  printf(" ends %s flags %s none %s", e(tee(c[1], b[1], 1, 0)), e(tee(c[0], b[1], 1, 16)), e(tee(c[0], b[1], 0, 0)));
  close(b[0]);
  printf(" noreader %s\n", e(tee(c[0], b[1], 1, 0)));

  // a reader that waits before the first tee has its bytes, from the pipe or from what tee took
  pthread_t th;
  void *res;
  pipe(slow);
  pthread_create(&th, NULL, reader, NULL);
  usleep(20000);
  int d[2];
  pipe(d);
  if (tee(slow[0], d[1], 4, SPLICE_F_NONBLOCK) != -1) return 2;
  write(slow[1], "late", 4);
  tee(slow[0], d[1], 4, SPLICE_F_NONBLOCK);
  pthread_join(th, &res);
  printf("waiting %ld %.4s\n", (long)res, late);

  // 1 MiB: written by one process, teed to another, spliced to a third
  enum { TOTAL = 1 << 20 };
  int in[2], t1[2], t2[2];
  pipe(in); pipe(t1); pipe(t2);
  fflush(stdout);
  if (!fork()) {
    static unsigned char w[TOTAL];
    for (size_t k = 0; k < TOTAL; k++) w[k] = at(k);
    for (size_t k = 0; k < TOTAL;) { size_t l = 1 + (k * 31) % 9000; if (l > TOTAL - k) l = TOTAL - k; ssize_t r = write(in[1], w + k, l); if (r < 0) _exit(1); k += (size_t)r; }
    _exit(0);
  }
  close(in[1]);
  for (int k = 0; k < 2; k++)
    if (!fork()) {
      int *p = k ? t2 : t1;
      close(t1[1]); close(t2[1]); close(in[0]);
      size_t sum = 0;
      ssize_t r;
      while ((r = read(p[0], buf, sizeof buf)) > 0) for (ssize_t j = 0; j < r; j++) if ((unsigned char)buf[j] != at(sum++)) _exit(1);
      _exit(sum == TOTAL ? 0 : 2);
    }
  long moved = 0, r;
  while ((r = tee(in[0], t1[1], 65536, 0)) > 0)
    for (long left = r; left;) { long s = splice(in[0], NULL, t2[1], NULL, (size_t)left, 0); if (s <= 0) return 3; left -= s; moved += s; }
  close(t1[1]); close(t2[1]);
  int bad = 0, st;
  while (wait(&st) > 0) bad |= st;
  printf("stream %ld %ld bad %d\n", moved, r, bad);
  return 0;
}

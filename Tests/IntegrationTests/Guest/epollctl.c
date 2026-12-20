// epoll's interest list as Linux keeps it: EEXIST, ENOENT for DEL and MOD of what it does not watch,
// EPOLLONESHOT armed again by MOD, epoll instances nested at most 5 deep and never in a loop (ELOOP),
// and epoll_create1 without EPOLL_CLOEXEC
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EEXIST ? "EEXIST" : errno == ENOENT ? "ENOENT" : errno == ELOOP ? "ELOOP" : errno == EINVAL ? "EINVAL" : "?";
}

int main(void) {
  int ep = epoll_create1(0), p[2], q[2];
  pipe(p);
  pipe(q);
  printf("cloexec %d %d\n", fcntl(ep, F_GETFD) & FD_CLOEXEC, fcntl(epoll_create1(EPOLL_CLOEXEC), F_GETFD) & FD_CLOEXEC);
  struct epoll_event ev = {.events = EPOLLIN | EPOLLONESHOT, .data.fd = p[0]}, out;
  printf("add %s again %s del %s mod %s ", e(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev)), e(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev)),
         e(epoll_ctl(ep, EPOLL_CTL_DEL, q[0], &ev)), e(epoll_ctl(ep, EPOLL_CTL_MOD, q[0], &ev)));
  write(p[1], "x", 1);
  int a = epoll_wait(ep, &out, 1, 0), b = epoll_wait(ep, &out, 1, 0);
  int m = epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev);
  int c = epoll_wait(ep, &out, 1, 0);
  printf("oneshot %d %d rearm %s %d\n", a, b, e(m), c);
  // a chain of five, then a sixth (too deep), then a loop
  int chain[6];
  chain[0] = epoll_create1(0);
  struct epoll_event in = {.events = EPOLLIN};
  epoll_ctl(chain[0], EPOLL_CTL_ADD, q[0], &in);
  int ok = 1;
  for (int k = 1; k < 5; k++) { chain[k] = epoll_create1(0); ok &= epoll_ctl(chain[k], EPOLL_CTL_ADD, chain[k - 1], &in) == 0; }
  chain[5] = epoll_create1(0);
  printf("chain %d deep %s loop %s\n", ok, e(epoll_ctl(chain[5], EPOLL_CTL_ADD, chain[4], &in)), e(epoll_ctl(chain[0], EPOLL_CTL_ADD, chain[2], &in)));
  return 0;
}

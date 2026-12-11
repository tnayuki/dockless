// devpoll: what epoll and poll make of what has no poll of its own, as Linux has it (checked on 6.8):
// /dev/null and /dev/zero (a container's stdin with nothing attached is /dev/null: Erlang's tty adds it
// to epoll, falls back to poll when refused, and took the Mac's POLLNVAL for "Bad input fd"), a regular
// file and a directory: epoll_ctl refuses them (EPERM), poll has them ready for what is asked. A pipe
// still goes into epoll.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

static void probe(const char *tag, int fd) {
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN, .data.fd = fd};
  int r = epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
  const char *e = r ? (errno == EPERM ? "EPERM" : strerror(errno)) : "ok";
  // (one poll each: the Mac's poll answers only the last of an fd given twice, a matter of its own)
  struct pollfd p[2] = {{.fd = fd, .events = POLLIN}, {.fd = fd, .events = POLLIN | POLLOUT}};
  int n = poll(&p[0], 1, 1000) + poll(&p[1], 1, 1000);
  printf("%-10s epoll_ctl=%s poll=%d in=%x inout=%x\n", tag, e, n, p[0].revents, p[1].revents);
  close(ep);
}

int main(void) {
  probe("/dev/null", open("/dev/null", O_RDWR));
  probe("/dev/zero", open("/dev/zero", O_RDONLY));
  probe("file", open("/etc/hostname", O_RDONLY));
  probe("dir", open("/", O_RDONLY | O_DIRECTORY));
  int pp[2];
  pipe(pp);
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN, .data.fd = pp[0]};
  printf("%-10s epoll_ctl=%s\n", "pipe", epoll_ctl(ep, EPOLL_CTL_ADD, pp[0], &ev) ? strerror(errno) : "ok");
  return 0;
}

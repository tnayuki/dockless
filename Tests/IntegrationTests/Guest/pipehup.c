// pipehup: poll, select and epoll on a pipe whose other end is gone, as Linux's pipe_poll answers: the read end
// readable only while bytes are left (POLLHUP alone once empty), the write end POLLERR and writable
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <unistd.h>

static void show(const char *tag, int fd, short events, int twice) {
  struct pollfd p[2] = {{fd, events, 0}, {fd, events, 0}};
  int r = poll(p, twice ? 2 : 1, 1000);
  printf("%-10s poll=%d %x", tag, r, p[0].revents);
  if (twice) printf(" %x", p[1].revents);
  printf("\n");
}

static void eshow(const char *tag, int fd, unsigned events) {
  int ep = epoll_create1(0);
  struct epoll_event e = {.events = events}, got[2] = {{0}};
  epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
  int r = epoll_wait(ep, got, 2, 1000);
  printf("%-10s epoll=%d %x\n", tag, r, got[0].events);
  close(ep);
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  int p[2];
  char c;
  pipe(p);
  write(p[1], "x", 1);
  close(p[1]);
  show("bytes left", p[0], POLLIN, 0);
  eshow("bytes left", p[0], EPOLLIN | EPOLLRDHUP);
  read(p[0], &c, 1);
  show("empty", p[0], POLLIN, 0);
  eshow("empty", p[0], EPOLLIN | EPOLLRDHUP);
  eshow("empty out", p[0], EPOLLOUT);
  eshow("empty both", p[0], EPOLLIN | EPOLLOUT);
  show("twice", p[0], POLLIN, 1);
  fd_set r;
  FD_ZERO(&r);
  FD_SET(p[0], &r);
  struct timeval tv = {1, 0};
  int n = select(p[0] + 1, &r, NULL, NULL, &tv);
  printf("select=%d %d read=%zd\n", n, !!FD_ISSET(p[0], &r), read(p[0], &c, 1));
  pipe(p);
  close(p[0]);
  show("no reader", p[1], POLLOUT, 0);
  eshow("no reader", p[1], EPOLLOUT);
  show("asked in", p[1], POLLIN, 0);
  show("asked both", p[1], POLLIN | POLLOUT, 0);
  eshow("asked in", p[1], EPOLLIN);
  eshow("asked both", p[1], EPOLLIN | EPOLLOUT);
  fd_set w;
  FD_ZERO(&w);
  FD_ZERO(&r);
  FD_SET(p[1], &r);
  n = select(p[1] + 1, &r, &w, NULL, &tv);
  printf("select=%d %d %d\n", n, !!FD_ISSET(p[1], &r), !!FD_ISSET(p[1], &w));
  return 0;
}

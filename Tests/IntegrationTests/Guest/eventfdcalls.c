// eventfd as Linux has it: the counter's limit (EAGAIN), short and all-ones writes (EINVAL), writable while
// the counter has room, and its flags through F_GETFL and F_SETFL
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EAGAIN ? "EAGAIN" : errno == EINVAL ? "EINVAL" : "?";
}
static int writable(int fd) {
  fd_set w;
  FD_ZERO(&w);
  FD_SET(fd, &w);
  struct timeval tv = {0, 0};
  select(fd + 1, NULL, &w, NULL, &tv);
  struct pollfd p = {fd, POLLOUT, 0};
  return FD_ISSET(fd, &w) * 10 + (poll(&p, 1, 0) == 1 && (p.revents & POLLOUT));
}

int main(void) {
  int fd = eventfd(0, EFD_NONBLOCK);
  uint64_t v = 10, max = UINT64_MAX - 1, all = UINT64_MAX;
  uint32_t small = 1;
  write(fd, &v, 8);
  int w1 = writable(fd);
  read(fd, &v, 8);
  write(fd, &max, 8);
  printf("writable %d full %d over %s short %s ones %s\n", w1, writable(fd), e(write(fd, &v, 8)), e(write(fd, &small, 4)), e(write(fd, &all, 8)));
  int b = eventfd(1, 0);
  int f0 = fcntl(b, F_GETFL) & (O_NONBLOCK | O_ACCMODE);
  fcntl(b, F_SETFL, O_NONBLOCK);
  read(b, &v, 8);
  printf("flags %o %o %o read %s\n", f0, fcntl(fd, F_GETFL) & (O_NONBLOCK | O_ACCMODE), fcntl(b, F_GETFL) & (O_NONBLOCK | O_ACCMODE),
         e(read(b, &v, 8)));
  return 0;
}

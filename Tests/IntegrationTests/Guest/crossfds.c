// crossfds: what an fd is wherever it goes.
//   crossfds            an eventfd, a timerfd and a memfd sent to itself by SCM_RIGHTS: each still what it was
//                       (an 8-byte counter, its name in /proc), the eventfd's original closed first
//   crossfds serve P    listens at P, accepts one, says who its peer is (SO_PEERCRED)
//   crossfds connect P  connects to P, says who its peer is
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int pass(int s0, int s1, int fd) {
  char c = 'x', cb[CMSG_SPACE(sizeof(int))];
  struct iovec iv = {&c, 1};
  struct msghdr m = {.msg_iov = &iv, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  memset(cb, 0, sizeof cb);
  struct cmsghdr *h = CMSG_FIRSTHDR(&m);
  h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(h), &fd, sizeof fd);
  if (sendmsg(s0, &m, 0) != 1) return -1;
  memset(cb, 0, sizeof cb);
  m.msg_controllen = sizeof cb;
  if (recvmsg(s1, &m, 0) != 1 || !(h = CMSG_FIRSTHDR(&m))) return -1;
  int got;
  memcpy(&got, CMSG_DATA(h), sizeof got);
  return got;
}
static const char *link_of(int fd) {
  static char l[256];
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
  ssize_t n = readlink(p, l, sizeof l - 1);
  l[n > 0 ? n : 0] = 0;
  return l;
}
static int peer(int s) {
  struct ucred c;
  socklen_t l = sizeof c;
  if (getsockopt(s, SOL_SOCKET, SO_PEERCRED, &c, &l)) { printf("peercred %d\n", -errno); return 1; }
  printf("peer pid=%s uid=%d gid=%d\n", c.pid == 1 ? "1" : c.pid > 1 ? "other" : "0", (int)c.uid, (int)c.gid);
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc == 3) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strncpy(a.sun_path, argv[2], sizeof a.sun_path - 1);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (!strcmp(argv[1], "serve")) {
      unlink(argv[2]);
      // (writable by any user, as postgres makes its socket: connecting needs write permission on its file)
      if (bind(s, (void *)&a, sizeof a) || chmod(a.sun_path, 0777) || listen(s, 1)) { printf("listen %d\n", -errno); return 1; }
      printf("listening\n");
      usleep(500000);  // (the client asks and is gone before the accept: what it was is still known)
      int c = accept(s, NULL, NULL);
      return c < 0 ? 1 : peer(c);
    }
    for (int i = 0; i < 100 && connect(s, (void *)&a, sizeof a); i++) usleep(50000);
    return peer(s);
  }
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 1;
  int e = eventfd(5, 0), t = timerfd_create(CLOCK_MONOTONIC, 0), m = memfd_create("crossfds", 0);
  struct itimerspec it = {.it_value = {0, 1000000}};
  timerfd_settime(t, 0, &it, NULL);
  if (write(m, "hello", 5) != 5) return 1;
  int e2 = pass(sv[0], sv[1], e), t2 = pass(sv[0], sv[1], t), m2 = pass(sv[0], sv[1], m);
  printf("links %s", link_of(e2));
  printf(" %s", link_of(t2));
  printf(" %s\n", link_of(m2));
  close(e);  // the original first: the one that came back still the eventfd
  uint64_t v = 0;
  ssize_t r = read(e2, &v, sizeof v);
  printf("eventfd read=%zd value=%llu\n", r, (unsigned long long)v);
  v = 7;
  r = write(e2, &v, sizeof v);
  ssize_t r2 = read(e2, &v, sizeof v);
  printf("again write=%zd read=%zd value=%llu\n", r, r2, (unsigned long long)v);
  usleep(20000);
  r = read(t2, &v, sizeof v);
  printf("timerfd read=%zd value=%llu\n", r, (unsigned long long)v);
  char b[6] = {0};
  printf("memfd pread=%zd %s\n", pread(m2, b, 5, 0), b);
  // one sent and closed by its sender before it is received: the eventfd still
  int e3 = eventfd(9, 0);
  char c = 'y', cb[CMSG_SPACE(sizeof(int))];
  struct iovec iv = {&c, 1};
  struct msghdr msg = {.msg_iov = &iv, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  memset(cb, 0, sizeof cb);
  struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
  h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(h), &e3, sizeof e3);
  if (sendmsg(sv[0], &msg, 0) != 1) return 1;
  close(e3);
  memset(cb, 0, sizeof cb);
  msg.msg_controllen = sizeof cb;
  if (recvmsg(sv[1], &msg, 0) != 1 || !(h = CMSG_FIRSTHDR(&msg))) return 1;
  int e4;
  memcpy(&e4, CMSG_DATA(h), sizeof e4);
  r = read(e4, &v, sizeof v);
  printf("in flight read=%zd value=%llu %s\n", r, (unsigned long long)v, link_of(e4));
  // sent, closed and dropped unread (the receiving end closed): over, more times than dockless keeps
  // eventfds, and none refused
  int dropped = 1;
  for (int k = 0; k < 1100 && dropped; k++) {
    int pr[2], f = eventfd(1, 0);
    if (f < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, pr)) { dropped = 0; break; }
    memset(cb, 0, sizeof cb);
    msg.msg_controllen = sizeof cb;
    h = CMSG_FIRSTHDR(&msg);
    h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &f, sizeof f);
    if (sendmsg(pr[0], &msg, 0) != 1) dropped = 0;
    close(f); close(pr[1]); close(pr[0]);
  }
  printf("dropped ok=%d\n", dropped);
  // a memfd's name: nowhere, EFAULT; longer than 249 bytes, EINVAL
  char longname[300];
  memset(longname, 'n', sizeof longname - 1);
  longname[sizeof longname - 1] = 0;
  int bad1 = memfd_create(NULL, 0) < 0 ? -errno : 0;
  int bad2 = memfd_create(longname, 0) < 0 ? -errno : 0;
  printf("memfd names %d %d\n", bad1, bad2);
  return 0;
}

// socket calls' and O_PATH descriptors' errors as Linux has them: getsockopt at a level an IPv4 socket has not
// (EOPNOTSUPP), SIOCATMARK and SIOCSIFFLAGS with no buffer (EFAULT), SIOCATMARK on UDP (ENOTTY), a connect to
// 0.0.0.0 reaching a wildcard listener, sendto on a file (ENOTSOCK), an internet
// socket bound to a unix address (EAFNOSUPPORT), connecting without write permission on the socket's file
// (EACCES); an O_PATH descriptor good for fstat, fcntl and as a directory, EBADF for the rest; an internet
// address too short for connect (EINVAL), recvmsg's negative name length (EINVAL), sendto on a TCP socket not
// connected (EPIPE); MSG_NOSIGNAL's EPIPE with no SIGPIPE; splice from a pipe to a socket and back
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EOPNOTSUPP ? "EOPNOTSUPP" : errno == EFAULT ? "EFAULT" : errno == ENOTSOCK ? "ENOTSOCK"
       : errno == EAFNOSUPPORT ? "EAFNOSUPPORT" : errno == EACCES ? "EACCES" : errno == EBADF ? "EBADF" : errno == ENOTTY ? "ENOTTY"
       : errno == EINVAL ? "EINVAL" : errno == EPIPE ? "EPIPE" : "?";
}
#define P(x) do { long r_ = (long)(x); printf(" %s", e(r_)); } while (0)

int main(void) {
  int t = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0), v = 0;
  socklen_t vl = sizeof v;
  printf("sock");
  P(getsockopt(t, 500, SO_OOBINLINE, &v, &vl));
  P(ioctl(t, SIOCATMARK, NULL));
  P(ioctl(u, SIOCSIFFLAGS, NULL));
  P(ioctl(u, SIOCATMARK, &v));
  int ls = socket(AF_INET, SOCK_STREAM, 0), cs = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in any = {.sin_family = AF_INET};
  socklen_t al = sizeof any;
  bind(ls, (struct sockaddr *)&any, sizeof any);
  listen(ls, 1);
  getsockname(ls, (struct sockaddr *)&any, &al);
  any.sin_addr.s_addr = htonl(INADDR_ANY);
  P(connect(cs, (struct sockaddr *)&any, sizeof any));
  {  // (as LTP's sendto01: the listener's process a child, the parent's descriptor of it closed)
    int l2 = socket(AF_INET, SOCK_STREAM, 0), c2 = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a2 = {.sin_family = AF_INET};
    socklen_t l2l = sizeof a2;
    bind(l2, (struct sockaddr *)&a2, sizeof a2);
    listen(l2, 10);
    getsockname(l2, (struct sockaddr *)&a2, &l2l);
    fflush(stdout);
    pid_t srv = fork();
    if (!srv) { for (;;) close(accept(l2, NULL, NULL)); }
    close(l2);
    P(connect(c2, (struct sockaddr *)&a2, sizeof a2));
    close(c2);
    kill(srv, SIGKILL);
    waitpid(srv, NULL, 0);
  }
  int null = open("/dev/null", O_WRONLY);
  struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(9)};
  P(sendto(null, "x", 1, 0, (struct sockaddr *)&in, sizeof in));
  struct sockaddr_un un = {.sun_family = AF_UNIX, .sun_path = "."};
  P(bind(t, (struct sockaddr *)&un, sizeof un));
  unlink("/tmp/sockpath.sock");
  struct sockaddr_un sp = {.sun_family = AF_UNIX, .sun_path = "/tmp/sockpath.sock"};
  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  bind(srv, (struct sockaddr *)&sp, sizeof sp);
  listen(srv, 1);
  chmod(sp.sun_path, 0500);
  fflush(stdout);
  pid_t c = fork();
  if (!c) {
    setuid(65534);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    P(connect(s, (struct sockaddr *)&sp, sizeof sp));
    printf("\n");
    fflush(stdout);
    _exit(0);
  }
  waitpid(c, NULL, 0);
  int fd = open("/tmp/opathfile", O_RDWR | O_CREAT | O_TRUNC, 0600);
  write(fd, "abc", 3);
  int o = open("/tmp/opathfile", O_PATH), d = open("/tmp", O_PATH | O_DIRECTORY);
  struct stat st;
  struct statfs sf;
  char b[4];
  printf("opath");
  P(fstat(o, &st)); P(fstatfs(o, &sf)); P(fcntl(o, F_GETFL)); P(dup(o)); P(openat(d, "opathfile", O_RDONLY));
  P(read(o, b, 1)); P(syscall(SYS_fchmod, o, 0644)); P(accept(o, NULL, NULL)); P(fsync(o)); P(lseek(o, 0, SEEK_SET));
  P(fcntl(o, F_SETLK, &(struct flock){.l_type = F_RDLCK}));
  void *m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, o, 0);
  printf(" %s\n", m == MAP_FAILED ? e(-1) : "ok");
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  shutdown(sv[0], SHUT_WR);
  printf("nosignal");
  P(send(sv[0], "x", 1, MSG_NOSIGNAL));  // (SIGPIPE's default still in place: EPIPE alone)
  int p1[2], p2[2], s2[2];
  pipe(p1); pipe(p2);
  socketpair(AF_UNIX, SOCK_STREAM, 0, s2);
  char src[20000], back[20000];
  for (int i = 0; i < (int)sizeof src; i++) src[i] = (char)i;
  long moved = 0, got = 0, k;
  for (int off = 0; off < (int)sizeof src; off += 4000) {  // (a pipe's worth at a time, each way)
    write(p1[1], src + off, 4000);
    for (int left = 4000; left > 0 && (k = splice(p1[0], NULL, s2[0], NULL, left, 0)) > 0; left -= k) moved += k;
    for (int left = 4000; left > 0 && (k = splice(s2[1], NULL, p2[1], NULL, left, 0)) > 0; left -= k) {
      read(p2[0], back + got, k); got += k;
    }
  }
  printf(" splice %ld %ld %s\n", moved, got, memcmp(src, back, sizeof src) ? "differ" : "same");
  signal(SIGPIPE, SIG_IGN);
  int tc = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in lo = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(9)};
  printf("tcp");
  P(syscall(SYS_connect, tc, &lo, 3));
  char rb[4];
  struct iovec iv = {rb, sizeof rb};
  struct msghdr mh = {.msg_name = &lo, .msg_namelen = (socklen_t)-1, .msg_iov = &iv, .msg_iovlen = 1};
  P(recvmsg(tc, &mh, MSG_DONTWAIT));
  P(sendto(tc, "x", 1, 0, (struct sockaddr *)&lo, sizeof lo));
  printf("\n");
  return 0;
}

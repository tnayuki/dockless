// Keep a TCP connection and a UDP peer while switching their view to IPv4.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
static int exercise(int kind, int bound) {
  int s = socket(AF_INET, kind, 0), c = socket(AF_INET6, kind, 0);
  CHECK(s >= 0 && c >= 0);
  int v4 = AF_INET, v6 = AF_INET6;
  if (!bound) {
    CHECK(setsockopt(c, IPPROTO_IPV6, IPV6_ADDRFORM, &v4, 4) < 0 && errno == ENOTCONN);
    CHECK(setsockopt(c, IPPROTO_IPV6, IPV6_ADDRFORM, &v6, 4) < 0 && errno == EINVAL);
  }
  struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t len = sizeof local;
  CHECK(!bind(s, (void *)&local, len) && !getsockname(s, (void *)&local, &len));
  if (kind == SOCK_STREAM) CHECK(!listen(s, 1));
  struct sockaddr_in6 dst = {.sin6_family = AF_INET6, .sin6_port = local.sin_port};
  CHECK(inet_pton(AF_INET6, "::ffff:127.0.0.1", &dst.sin6_addr) == 1);
  struct sockaddr_in src = {.sin_family = AF_INET, .sin_addr = local.sin_addr};
  if (bound) {
    int probe = socket(AF_INET, kind, 0);
    CHECK(!bind(probe, (void *)&src, len) && !getsockname(probe, (void *)&src, &len));
    close(probe);
    struct sockaddr_in6 from = dst;
    from.sin6_port = src.sin_port;
    CHECK(!bind(c, (void *)&from, sizeof from));
  }
  CHECK(!connect(c, (void *)&dst, sizeof dst));
  int peer = kind == SOCK_STREAM ? accept(s, NULL, NULL) : s;
  CHECK(peer >= 0);
  int domain = 0;
  len = sizeof domain;
  CHECK(!getsockopt(c, IPPROTO_IPV6, IPV6_ADDRFORM, &domain, &len) && domain == AF_INET6);
  int other = dup(c);
  CHECK(!setsockopt(c, IPPROTO_IPV6, IPV6_ADDRFORM, &v4, 4));
  CHECK(!getsockopt(other, SOL_SOCKET, SO_DOMAIN, &domain, &len) && domain == AF_INET);
  struct sockaddr_in addr;
  len = sizeof addr;
  CHECK(!getpeername(c, (void *)&addr, &len) && len == sizeof addr && addr.sin_family == AF_INET);
  CHECK(addr.sin_port == local.sin_port && addr.sin_addr.s_addr == local.sin_addr.s_addr);
  CHECK(!getsockname(c, (void *)&addr, &len) && len == sizeof addr && addr.sin_family == AF_INET);
  char b;
  CHECK(write(c, "a", 1) == 1 && read(peer, &b, 1) == 1 && b == 'a');
  struct iovec iov = {&b, 1};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
  if (kind == SOCK_STREAM) {
    // A connected stream ignores a supplied destination.
    msg.msg_name = &dst;
    msg.msg_namelen = sizeof dst;
    CHECK(sendmsg(c, &msg, 0) == 1 && read(peer, &b, 1) == 1 && b == 'a');
    CHECK(sendto(c, "s", 1, 0, (void *)&dst, sizeof dst) == 1 && read(peer, &b, 1) == 1 && b == 's');
    CHECK(write(peer, "b", 1) == 1 && recvmsg(other, &msg, 0) == 1 && b == 'b' && !msg.msg_namelen);
  } else {
    CHECK(sendto(s, "c", 1, 0, (void *)&addr, sizeof addr) == 1);
    CHECK(recvfrom(c, &b, 1, 0, (void *)&addr, &len) == 1 && b == 'c' && addr.sin_family == AF_INET);
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = local.sin_port};
    CHECK(!connect(c, (void *)&any, sizeof any));
    CHECK(!getpeername(c, (void *)&addr, &len) && addr.sin_addr.s_addr == local.sin_addr.s_addr);
    msg.msg_name = &any;
    msg.msg_namelen = sizeof any;
    CHECK(sendmsg(c, &msg, 0) == 1 && read(peer, &b, 1) == 1 && b == 'c');
    CHECK(!getsockname(c, (void *)&addr, &len));
    CHECK(sendto(s, "m", 1, 0, (void *)&addr, sizeof addr) == 1);
    CHECK(recvmsg(c, &msg, 0) == 1 && b == 'm' && msg.msg_namelen == sizeof any && any.sin_family == AF_INET);
  }
  int ep = epoll_create1(0), size = 32768, got;
  struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 1234};
  CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, c, &ev));
  sigset_t sig;
  sigemptyset(&sig);
  sigaddset(&sig, SIGIO);
  CHECK(!sigprocmask(SIG_BLOCK, &sig, NULL) && !fcntl(c, F_SETOWN, getpid()));
  CHECK(!fcntl(c, F_SETFL, O_NONBLOCK | O_ASYNC));
  CHECK(!setsockopt(c, SOL_SOCKET, SO_RCVBUF, &size, sizeof size));
  socklen_t n = sizeof size;
  CHECK(!getsockopt(c, SOL_SOCKET, SO_RCVBUF, &size, &n));
  struct sockaddr none = {.sa_family = AF_UNSPEC};
  CHECK(!connect(c, &none, sizeof none));
  CHECK((fcntl(other, F_GETFL) & (O_NONBLOCK | O_ASYNC)) == (O_NONBLOCK | O_ASYNC));
  CHECK(!getsockopt(other, SOL_SOCKET, SO_RCVBUF, &got, &n) && got == size);
  CHECK(getpeername(other, (void *)&addr, &len) < 0 && errno == ENOTCONN);
  CHECK(!getsockname(c, (void *)&addr, &len) && addr.sin_family == AF_INET && addr.sin_port == src.sin_port);
  if (bound) CHECK(addr.sin_addr.s_addr == src.sin_addr.s_addr);
  if (kind == SOCK_STREAM) {
    CHECK(read(peer, &b, 1) == -1 && errno == ECONNRESET);
    close(peer);
  } else if (!bound) CHECK(!bind(other, (void *)&src, sizeof src));
  CHECK(!fcntl(other, F_SETFL, O_ASYNC));
  CHECK(!connect(other, (void *)&local, sizeof local));
  if (kind == SOCK_STREAM) {
    peer = accept(s, NULL, NULL);
    CHECK(peer >= 0);
  }
  CHECK(!getsockname(c, (void *)&addr, &len));
  while (sigtimedwait(&sig, NULL, &(struct timespec){0}) == SIGIO) {}
  if (kind == SOCK_STREAM) CHECK(write(peer, "d", 1) == 1);
  else CHECK(sendto(s, "d", 1, 0, (void *)&addr, sizeof addr) == 1);
  CHECK(epoll_wait(ep, &ev, 1, 1000) == 1 && ev.data.u64 == 1234 && (ev.events & EPOLLIN));
  CHECK(sigtimedwait(&sig, NULL, &(struct timespec){.tv_sec = 1}) == SIGIO);
  CHECK(read(c, &b, 1) == 1 && b == 'd');
  if (kind == SOCK_STREAM) close(peer);
  close(ep);
  close(c);
  close(other);
  close(s);
  return 0;
}
int main(void) {
  alarm(8);
  CHECK(!exercise(SOCK_STREAM, 0) && !exercise(SOCK_DGRAM, 0));
  CHECK(!exercise(SOCK_STREAM, 1) && !exercise(SOCK_DGRAM, 1));
  puts("addrform ok");
  return 0;
}

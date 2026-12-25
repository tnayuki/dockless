// netcount TCP UDP: what docker stats counts over eth0 (sys/netcount.c). By each call that sends or receives, to
// the Mac's servers at those ports (TCP: reads to the end, then answers how much and as much again; UDP: an echo),
// counted here too; then the container with itself by loopback and its own address, a unix socket: not counted.
// Prints what it counted: bytes and packets received, bytes and packets sent.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("line %d: %s (errno %d)\n", __LINE__, #x, errno); exit(1); } } while (0)
#define MAC "10.89.255.254"
static long long rx, rxp, tx, txp;
static char buf[1 << 17];
static ssize_t in(ssize_t n) { CHECK(n >= 0); rx += n; rxp += (n + 65535) / 65536; return n; }
static ssize_t out(ssize_t n) { CHECK(n > 0); tx += n; txp += (n + 65535) / 65536; return n; }
static struct sockaddr_in v4(const char *ip, int port) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
  inet_pton(AF_INET, ip, &a.sin_addr);
  return a;
}
static void give(int over, int fd) {
  char c[CMSG_SPACE(sizeof fd)] = {0};
  struct msghdr m = {.msg_iov = &(struct iovec){"x", 1}, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
  *CMSG_FIRSTHDR(&m) = (struct cmsghdr){.cmsg_len = CMSG_LEN(sizeof fd), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS};
  memcpy(CMSG_DATA(CMSG_FIRSTHDR(&m)), &fd, sizeof fd);
  CHECK(sendmsg(over, &m, 0) == 1);
}
static int take(int over) {
  char x, c[CMSG_SPACE(sizeof(int))];
  struct msghdr m = {.msg_iov = &(struct iovec){&x, 1}, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
  int fd = -1;
  if (recvmsg(over, &m, 0) == 1 && CMSG_FIRSTHDR(&m)) memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
  return fd;
}

static void tcp_out(int port) {
  int s = socket(AF_INET, SOCK_STREAM, 0), p[2], pass[2];
  struct sockaddr_in a = v4(MAC, port);
  CHECK(!connect(s, (void *)&a, sizeof a));
  long long before = tx;
  out(write(s, buf, 1000));
  out(send(s, buf, 70000, 0));
  out(sendto(s, buf, 500, MSG_MORE, NULL, 0));
  struct iovec v[2] = {{buf, 1000}, {buf, 2000}};
  out(writev(s, v, 2));
  out(sendmsg(s, &(struct msghdr){.msg_iov = v, .msg_iovlen = 2}, 0));
  int f = open("/tmp/netcount.data", O_RDWR | O_CREAT | O_TRUNC, 0600);
  CHECK(f >= 0 && write(f, buf, 100000) == 100000);
  off_t at = 0;
  CHECK(out(sendfile(s, f, &at, 100000)) == 100000);
  CHECK(!pipe(p) && write(p[1], buf, 3000) == 3000);
  out(splice(p[0], NULL, s, NULL, 3000, 0));
  int d = dup(s);
  out(write(d, buf, 10));
  close(d);
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pass));  // (another process's, given the socket)
  if (!fork()) {
    int g = take(pass[1]);
    _exit(write(g, buf, 700) != 700);
  }
  give(pass[0], s);
  int st;
  CHECK(wait(&st) > 0 && !st);
  out(700);
  CHECK(!shutdown(s, SHUT_WR));
  unsigned got = 0;
  CHECK(recv(s, &got, 4, MSG_PEEK | MSG_WAITALL) == 4 && got == tx - before);
  in(read(s, buf, 4));
  long long left = got;
  left -= in(recv(s, buf, 1000, MSG_WAITALL));
  left -= in(readv(s, v, 2));
  left -= in(recvmsg(s, &(struct msghdr){.msg_iov = v, .msg_iovlen = 2}, 0));
  left -= in(splice(s, NULL, p[1], NULL, 4096, 0));
  for (ssize_t n; (n = in(read(s, buf, sizeof buf)));) left -= n;
  CHECK(!left);
  close(s);
}
// connected by another process than the one that made it and uses it
static void connected_elsewhere(const char *ip, int port, int away) {
  int s = socket(AF_INET, SOCK_STREAM, 0), pass[2], st;
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pass));
  if (!fork()) {
    struct sockaddr_in a = v4(ip, port);
    int g = take(pass[1]);
    _exit(connect(g, (void *)&a, sizeof a) != 0);
  }
  give(pass[0], s);
  CHECK(wait(&st) > 0 && !st);
  CHECK(write(s, buf, 100) == 100);
  if (away) { tx += 100; txp++; CHECK(!shutdown(s, SHUT_WR)); }
  CHECK(recv(s, buf, 100, MSG_WAITALL) == 100);
  if (away) { rx += 100; rxp++; CHECK(in(read(s, buf, 100)) == 4); }
  close(s);
}
static void udp_out(int port) {
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a = v4(MAC, port);
  CHECK(sendto(s, buf, 300, 0, (void *)&a, sizeof a) == 300);
  CHECK(recv(s, buf, sizeof buf, 0) == 300);  // (its source not asked for)
  CHECK(sendto(s, buf, 301, 0, (void *)&a, sizeof a) == 301);
  CHECK(read(s, buf, sizeof buf) == 301);
  CHECK(!connect(s, (void *)&a, sizeof a));
  CHECK(write(s, buf, 302) == 302);
  CHECK(recv(s, buf, sizeof buf, MSG_PEEK) == 302 && read(s, buf, sizeof buf) == 302);
  CHECK(send(s, buf, 10, MSG_MORE) == 10 && send(s, buf, 20, 0) == 20);  // one datagram
  CHECK(recvfrom(s, buf, sizeof buf, 0, NULL, NULL) == 30);
  tx += 933; txp += 4; rx += 933; rxp += 4;
  CHECK(send(s, buf, 40, MSG_MORE) == 40);  // (held, and gone with the socket: never sent)
  close(s);
}

#define EACH 40
static int listener, given[2], kept[3 * EACH + 1];
static void *serve(void *arg) {
  for (int k = 0; k <= 3 * EACH; k++) {
    int c = accept(listener, NULL, NULL);
    CHECK(c >= 0);
    if (k % 2) give(given[0], c);  // (its connection another process's, as Node's cluster does)
    else { char b[100]; CHECK(recv(c, b, 100, MSG_WAITALL) == 100 && write(c, b, 100) == 100); }
    if (k % 2) kept[k] = c;  // (closed once all are done: this is not a test of a socket in flight closed here)
    else close(c);
  }
  return arg;
}
static void *client(void *ip) {
  int v6 = strchr(ip, ':') != NULL;
  struct sockaddr_in a = v4(v6 ? "0.0.0.0" : ip, 7000);
  struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(7000), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
  for (int k = 0; k < EACH; k++) {
    char b[100] = {0};
    int s = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    CHECK(!connect(s, v6 ? (void *)&a6 : (void *)&a, v6 ? sizeof a6 : sizeof a));
    CHECK(write(s, b, 100) == 100 && recv(s, b, 100, MSG_WAITALL) == 100);
    close(s);
  }
  return NULL;
}
static void itself(void) {
  struct sockaddr_in6 any = {.sin6_family = AF_INET6, .sin6_port = htons(7000)};
  listener = socket(AF_INET6, SOCK_STREAM, 0);
  CHECK(!bind(listener, (void *)&any, sizeof any) && !listen(listener, 64) && !socketpair(AF_UNIX, SOCK_STREAM, 0, given));
  pid_t p = fork();
  if (!p) {
    close(given[0]);
    for (int c; (c = take(given[1])) >= 0; close(c)) { char b[100]; if (recv(c, b, 100, MSG_WAITALL) != 100 || write(c, b, 100) != 100) _exit(1); }
    _exit(0);
  }
  pthread_t t[4];
  char *ips[] = {"127.0.0.1", "10.89.0.2", "::1"};
  pthread_create(&t[3], NULL, serve, NULL);
  for (int k = 0; k < 3; k++) pthread_create(&t[k], NULL, client, ips[k]);
  for (int k = 0; k < 3; k++) pthread_join(t[k], NULL);
  connected_elsewhere("127.0.0.1", 7000, 0);
  pthread_join(t[3], NULL);
  for (int k = 1; k < 3 * EACH; k += 2) close(kept[k]);
  close(given[0]);
  int st;
  CHECK(waitpid(p, &st, 0) == p && !st);

  int u = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a = v4("0.0.0.0", 7001), from;
  CHECK(!bind(u, (void *)&a, sizeof a));
  for (int k = 0; k < 6; k++) {
    a = v4(k % 2 ? "127.0.0.1" : "10.89.0.2", 7001);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (k >= 3) CHECK(!connect(s, (void *)&a, sizeof a));
    CHECK((k >= 3 ? write(s, buf, 50) : sendto(s, buf, 50, 0, (void *)&a, sizeof a)) == 50);
    if (k % 3 == 0) {  // (gone before it is read)
      close(s);
      CHECK(read(u, buf, 100) == 50);
      continue;
    }
    socklen_t l = sizeof from;
    CHECK(recvfrom(u, buf, 100, 0, (void *)&from, &l) == 50 && sendto(u, buf, 50, 0, (void *)&from, l) == 50);
    CHECK(recv(s, buf, 100, 0) == 50);
    close(s);
  }
  int x[2];
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, x) && write(x[0], buf, 5000) == 5000 && read(x[1], buf, 5000) == 5000);
}
int main(int argc, char **argv) {
  CHECK(argc == 3);
  itself();
  tcp_out(atoi(argv[1]));
  connected_elsewhere(MAC, atoi(argv[1]), 1);
  udp_out(atoi(argv[2]));
  itself();
  printf("%lld %lld %lld %lld\n", rx, rxp, tx, txp);
  return 0;
}

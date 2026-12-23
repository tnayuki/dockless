// egress PORT: a container whose --egress file allows host.docker.internal:PORT alone (a server that reads to
// the end, then answers how much it read and as much again): the connection by blocking and non-blocking
// connects, IPv4 and v4-mapped, its names as Linux has them, a half close, data both ways; the rest refused
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("line %d: %s (errno %d)\n", __LINE__, #x, errno); exit(1); } } while (0)
#define MAC "10.89.255.254"
static struct sockaddr_in v4(const char *ip, int port) {
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
  inet_pton(AF_INET, ip, &a.sin_addr);
  return a;
}
static int refused(int type, const char *ip, int port) {
  int s = socket(AF_INET, type, 0);
  struct sockaddr_in a = v4(ip, port);
  int r = connect(s, (void *)&a, sizeof a), e = errno;
  close(s);
  return r == -1 && e == ENETUNREACH;
}
static void talk(int s, size_t size) {
  static char buf[65536];
  memset(buf, 'x', sizeof buf);
  for (size_t k = 0; k < size;) { ssize_t n = write(s, buf, size - k < sizeof buf ? size - k : sizeof buf); CHECK(n > 0); k += n; }
  CHECK(!shutdown(s, SHUT_WR));
  unsigned got = 0;
  CHECK(recv(s, &got, 4, MSG_WAITALL) == 4 && got == size);
  size_t back = 0;
  ssize_t n;
  while ((n = read(s, buf, sizeof buf)) > 0) back += n;
  CHECK(!n && back == size);
  close(s);
}
int main(int argc, char **argv) {
  int port = atoi(argv[1]);
  (void)argc;
  // blocking, by IPv4
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a = v4(MAC, port), n;
  CHECK(!connect(s, (void *)&a, sizeof a));
  socklen_t l = sizeof n;
  CHECK(!getpeername(s, (void *)&n, &l) && n.sin_addr.s_addr == a.sin_addr.s_addr && n.sin_port == a.sin_port);
  CHECK(!getsockname(s, (void *)&n, &l) && n.sin_addr.s_addr == inet_addr("10.89.0.2") && n.sin_port);
  talk(s, 5000000);
  // non-blocking, v4-mapped, bound to the wildcard first
  s = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
  struct sockaddr_in6 any = {.sin6_family = AF_INET6}, b = {.sin6_family = AF_INET6, .sin6_port = htons(port)}, m;
  inet_pton(AF_INET6, "::ffff:" MAC, &b.sin6_addr);
  CHECK(!bind(s, (void *)&any, sizeof any));
  int r = connect(s, (void *)&b, sizeof b);
  CHECK(!r || errno == EINPROGRESS);
  struct pollfd p = {s, POLLOUT, 0};
  int e = -1;
  l = sizeof e;
  CHECK(poll(&p, 1, 5000) == 1 && !getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l) && !e);
  l = sizeof m;
  CHECK(!getpeername(s, (void *)&m, &l) && !memcmp(&m.sin6_addr, &b.sin6_addr, 16) && m.sin6_port == b.sin6_port);
  fcntl(s, F_SETFL, 0);
  talk(s, 1);
  // refused: another port, an address, another protocol, IPv6
  CHECK(refused(SOCK_STREAM, MAC, port == 22 ? 23 : 22));
  CHECK(refused(SOCK_STREAM, "1.1.1.1", 443) && refused(SOCK_STREAM, "198.18.0.1", 443) && refused(SOCK_DGRAM, "1.1.1.1", 53) && refused(SOCK_DGRAM, MAC, port));
  s = socket(AF_INET6, SOCK_STREAM, 0);
  inet_pton(AF_INET6, "2606:4700:4700::1111", &b.sin6_addr);
  CHECK(connect(s, (void *)&b, sizeof b) == -1 && errno == ENETUNREACH);
  // the name server: by UDP, the answer from the address asked; no name but the ones allowed
  static const unsigned char q[] = "\x12\x34\1\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0";
  unsigned char out[512], big[2 + sizeof q] = {0, sizeof q};
  struct sockaddr_in ns = v4("10.89.255.253", 53);
  s = socket(AF_INET, SOCK_DGRAM, 0);
  l = sizeof n;
  CHECK(sendto(s, q, sizeof q, 0, (void *)&ns, sizeof ns) == sizeof q);
  CHECK(recvfrom(s, out, sizeof out, 0, (void *)&n, &l) == sizeof q && n.sin_addr.s_addr == ns.sin_addr.s_addr && n.sin_port == ns.sin_port);
  CHECK(!memcmp(out, q, 2) && (out[3] & 15) == 3);  // NXDOMAIN
  s = socket(AF_INET, SOCK_STREAM, 0);  // and by TCP
  memcpy(big + 2, q, sizeof q);
  CHECK(!connect(s, (void *)&ns, sizeof ns) && write(s, big, sizeof big) == sizeof big);
  CHECK(recv(s, out, 2 + sizeof q, MSG_WAITALL) == 2 + sizeof q && !memcmp(out + 2, q, 2) && (out[5] & 15) == 3);
  struct addrinfo *found;
  CHECK(getaddrinfo("not-allowed.example", "80", NULL, &found) == EAI_NONAME);
  // whatever is sent it, it goes on
  s = socket(AF_INET, SOCK_DGRAM, 0);
  CHECK(!connect(s, (void *)&ns, sizeof ns));
  for (int k = 0; k < 2000; k++) {
    unsigned char junk[64];
    size_t len = rand() % sizeof junk;
    for (size_t i = 0; i < len; i++) junk[i] = i == 5 ? 1 : i > 1 && i < 12 ? 0 : rand();
    send(s, junk, len, 0);
  }
  CHECK(getaddrinfo("not-allowed.example", "80", NULL, &found) == EAI_NONAME);
  puts("egress ok");
  return 0;
}

// v6only: Erlang's epmd's way of listening, an IPv4 socket on 0.0.0.0 and an IPv6 one on :: with
// IPV6_V6ONLY on one port, and a client by 127.0.0.1 and by ::1, each line as Linux has it (checked on
// 6.8): which socket takes each connection, the peer the taker sees (epmd lets only a loopback peer
// register a node), the addresses each end gives, and /proc/net/tcp6's line for the IPv6 listener.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define PORT 4369

static const char *name(struct sockaddr_storage *s) {
  static char b[4][64];
  static int k;
  char *o = b[k++ & 3], a[INET6_ADDRSTRLEN] = "?";
  if (s->ss_family == AF_INET) {
    struct sockaddr_in *v = (void *)s;
    inet_ntop(AF_INET, &v->sin_addr, a, sizeof a);
    snprintf(o, 64, "%s:%s", a, ntohs(v->sin_port) == PORT ? "port" : "other");
  } else {
    struct sockaddr_in6 *v = (void *)s;
    inet_ntop(AF_INET6, &v->sin6_addr, a, sizeof a);
    snprintf(o, 64, "[%s]:%s", a, ntohs(v->sin6_port) == PORT ? "port" : "other");
  }
  return o;
}

// the listener that takes a connection waiting (the other none): 4 or 6
static int taken(int l4, int l6, int *a) {
  struct timeval t = {1, 0};
  fd_set r;
  FD_ZERO(&r); FD_SET(l4, &r); FD_SET(l6, &r);
  if (select((l4 > l6 ? l4 : l6) + 1, &r, NULL, NULL, &t) <= 0) return 0;
  int which = FD_ISSET(l4, &r) ? 4 : 6;
  *a = accept(which == 4 ? l4 : l6, NULL, NULL);
  return which;
}

static void one(const char *tag, int fam, int l4, int l6) {
  int c = socket(fam, SOCK_STREAM, 0);
  struct sockaddr_storage to;
  memset(&to, 0, sizeof to);
  if (fam == AF_INET) {
    struct sockaddr_in *v = (void *)&to;
    v->sin_family = AF_INET; v->sin_port = htons(PORT); v->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  } else {
    struct sockaddr_in6 *v = (void *)&to;
    v->sin6_family = AF_INET6; v->sin6_port = htons(PORT); v->sin6_addr = in6addr_loopback;
  }
  if (connect(c, (void *)&to, fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6))) { printf("%s connect failed\n", tag); return; }
  int a = -1, by = taken(l4, l6, &a);
  struct sockaddr_storage peer, local, cpeer;
  socklen_t pl = sizeof peer, ll = sizeof local, cl = sizeof cpeer;
  getpeername(a, (void *)&peer, &pl);
  getsockname(a, (void *)&local, &ll);
  getpeername(c, (void *)&cpeer, &cl);
  printf("%s taken by v%d peer %s local %s; client's peer %s\n", tag, by, name(&peer), name(&local), name(&cpeer));
  close(a); close(c);
}

int main(void) {
  int one_ = 1;
  int l4 = socket(AF_INET, SOCK_STREAM, 0), l6 = socket(AF_INET6, SOCK_STREAM, 0);
  setsockopt(l4, SOL_SOCKET, SO_REUSEADDR, &one_, sizeof one_);
  setsockopt(l6, SOL_SOCKET, SO_REUSEADDR, &one_, sizeof one_);
  setsockopt(l6, IPPROTO_IPV6, IPV6_V6ONLY, &one_, sizeof one_);
  struct sockaddr_in a4 = {.sin_family = AF_INET, .sin_port = htons(PORT)};
  struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_port = htons(PORT), .sin6_addr = IN6ADDR_ANY_INIT};
  if (bind(l4, (void *)&a4, sizeof a4) || bind(l6, (void *)&a6, sizeof a6) || listen(l4, 4) || listen(l6, 4)) { perror("listen"); return 1; }
  struct sockaddr_storage s;
  socklen_t sl = sizeof s;
  getsockname(l6, (void *)&s, &sl);
  printf("v6 listener %s\n", name(&s));
  one("v4", AF_INET, l4, l6);
  one("v6", AF_INET6, l4, l6);
  // /proc/net/tcp6: the IPv6 listener on :: and its port (1111 in hex), in LISTEN (0A)
  FILE *f = fopen("/proc/net/tcp6", "r");
  char line[512];
  int found = 0;
  while (f && fgets(line, sizeof line, f)) found |= strstr(line, " 00000000000000000000000000000000:1111 ") && strstr(line, " 0A ");
  printf("tcp6 %s\n", found ? "listed" : "missing");
  return 0;
}

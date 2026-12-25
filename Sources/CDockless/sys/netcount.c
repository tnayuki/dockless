// docker stats' network numbers: what the container's sockets send and receive over eth0, in a file the server
// reads (--net-counts, mapped shared: DklCore/API/Stats.swift adds the slots up). A new engine makes the file
// anew, so a restarted container counts from 0, as Linux's new network namespace does.
//
// What counts: the data of TCP, UDP and ICMP sockets with a peer other than the container itself: another
// container, the Mac, outside, a published port's client. Not what goes over Linux's lo (127.0.0.0/8, ::1, the
// container's own address), nor unix or netlink sockets. The Mac's kernel keeps the headers, ACKs and segments to
// itself: bytes are the payload, a datagram is a packet, and a stream call one for each 64 KiB begun (what a
// segment of eth0's 65536 MTU carries).
//
// On the Mac every container is on 127.0.0.1, so a peer's address does not say whose it is. That is worked out
// once for a socket, as it connects or is accepted, and kept in a byte for its fd; only a datagram socket with no
// peer asks for each address. A send or receive then costs a load and two relaxed additions, in a slot of the
// CPU it runs on: no lock, no system call, no cache line fought over.
#include "sys.h"

// received, sent; the engine's pid, in the first (an ended one's file is not the next one's); a cache line's 128 bytes
struct net_slot { uint64_t bytes[2], packets[2], engine; uint8_t apart[88]; };
_Static_assert(sizeof(struct net_slot) == 128, "Stats.swift reads these");
#define SLOTS 32
struct net_slot *net_counts;  // NULL: not counted
uint8_t net_kinds[NET_FDS];

int net_count_open(const char *path) {
  unlink(path);  // (never cut short under one who has it mapped)
  int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0) return -1;
  void *p = ftruncate(fd, SLOTS * sizeof *net_counts) ? MAP_FAILED : mmap(NULL, SLOTS * sizeof *net_counts, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  int e = errno;
  close(fd);
  errno = e;
  if (p == MAP_FAILED) return -1;
  net_counts = p;
  __atomic_store_n(&net_counts->engine, (uint64_t)getpid(), __ATOMIC_RELEASE);
  return 0;
}
void net_count_add(int sent, uint64_t bytes, uint64_t packets) {
  size_t cpu = 0;
  pthread_cpu_number_np(&cpu);
  struct net_slot *s = &net_counts[cpu % SLOTS];  // (moved to another CPU since: still added whole)
  __atomic_fetch_add(&s->bytes[sent], bytes, __ATOMIC_RELAXED);
  __atomic_fetch_add(&s->packets[sent], packets, __ATOMIC_RELAXED);
}
static void add(int fd, int sent, int64_t n) {
  if (net_kinds[fd] & NET_DGRAM) net_count_add(sent, (uint64_t)n, 1);
  else if (n > 0) net_count_add(sent, (uint64_t)n, ((uint64_t)n + 65535) >> 16);
}

// The container's own ports on the Mac. A TCP connection to itself is noted by its port, with the port it goes to,
// before it connects, so its accept always finds the note, and takes it. A UDP port that has sent to the container
// itself is its own while an fd here has it, and ten seconds more: its last datagrams may not have been read.
static uint16_t tcp_to[65536], udp_at[NET_FDS];
static uint32_t udp_fds[65536], udp_gone[65536];

int inet_port(const struct sockaddr_storage *ss) {
  return ss->ss_family == AF_INET ? ntohs(((const struct sockaddr_in *)ss)->sin_port) : ss->ss_family == AF_INET6 ? ntohs(((const struct sockaddr_in6 *)ss)->sin6_port) : 0;
}
static int my_port(int fd) {
  struct sockaddr_storage me = {0};
  socklen_t l = sizeof me;
  return getsockname(fd, (void *)&me, &l) ? 0 : inet_port(&me);
}
// the same, one with no port yet given one now, on the wildcard as its connect or first send would
static int bound_port(int fd) {
  struct sockaddr_storage me = {0};
  socklen_t l = sizeof me;
  if (getsockname(fd, (void *)&me, &l)) return 0;
  int port = inet_port(&me);
  return port ? port : bind(fd, (void *)&me, l) ? 0 : my_port(fd);
}
// the IPv4 address in a name, v4-mapped too, ::1 and :: as 127.0.0.1; 0: another IPv6 one
static uint32_t v4_of(const struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET) return ntohl(((const struct sockaddr_in *)ss)->sin_addr.s_addr);
  const struct in6_addr *a = &((const struct sockaddr_in6 *)ss)->sin6_addr;
  if (ss->ss_family != AF_INET6) return 0;
  if (IN6_IS_ADDR_LOOPBACK(a) || IN6_IS_ADDR_UNSPECIFIED(a)) return INADDR_LOOPBACK;
  uint32_t v = 0;
  if (IN6_IS_ADDR_V4MAPPED(a)) memcpy(&v, &a->s6_addr[12], 4);
  return ntohl(v);
}
static int is_inet(const struct sockaddr_storage *ss) { return ss->ss_family == AF_INET || ss->ss_family == AF_INET6; }
// whether a destination, as the guest named it (before net_dest), is over eth0
int net_away(const struct sockaddr_storage *ss) {
  uint32_t a = v4_of(ss);
  return a >> 24 != 127 && !(a && a == net_my_ip());
}
static uint32_t seconds(void) { return (uint32_t)(clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000000) + 11; }  // (0: never)
static void udp_have(int fd, int port) {
  uint16_t none = 0;
  if (!port || udp_at[fd]) return;
  __atomic_fetch_add(&udp_fds[port], 1, __ATOMIC_ACQ_REL);  // (first: a fd that says it has it counts already)
  if (!__atomic_compare_exchange_n(&udp_at[fd], &none, (uint16_t)port, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
    __atomic_fetch_sub(&udp_fds[port], 1, __ATOMIC_ACQ_REL);  // (another thread's first send was sooner)
}
static void udp_drop(int fd) {
  int port = udp_at[fd] ? __atomic_exchange_n(&udp_at[fd], 0, __ATOMIC_ACQ_REL) : 0;
  if (!port) return;
  __atomic_store_n(&udp_gone[port], seconds(), __ATOMIC_RELAXED);
  __atomic_fetch_sub(&udp_fds[port], 1, __ATOMIC_RELEASE);
}
static int udp_own(int port) {
  if (!port || __atomic_load_n(&udp_fds[port], __ATOMIC_ACQUIRE)) return 1;  // (no port: ICMP's)
  uint32_t gone = __atomic_load_n(&udp_gone[port], __ATOMIC_RELAXED);
  return gone && seconds() - gone < 10;
}
// a datagram's destination once net_dest has turned it, asked for at a port of 127.0.0.1's: a port left as it was is
// where another container's datagram was seen to come from, unless this one's own sent from there
int net_answering(int asked, const struct sockaddr_storage *to) { return net_counts && asked && inet_port(to) == asked && !udp_own(asked); }
// the socket is the container's with itself: marked on the socket too, for whoever SCM_RIGHTS takes it to
// (SO_DEBUG: nothing in the Mac's, and the guest's own is kept apart, sys/sockopt.c)
static void mark(int fd, int own) { setsockopt(fd, SOL_SOCKET, SO_DEBUG, &own, sizeof own); }

void net_count_new(int fd, int fam, int type, int proto) {
  if (!net_counts || fd < 0 || fd >= NET_FDS) return;
  udp_drop(fd);
  int inet = fam == 2 || fam == 10, dgram = type == 2 || (type == 3 && proto == 1);
  net_kinds[fd] = !inet ? 0 : dgram ? NET_INET | NET_DGRAM | NET_ASK : NET_INET;
}
void net_count_closed(int fd) {
  if (!net_counts || fd < 0 || fd >= NET_FDS) return;
  net_kinds[fd] = 0;
  udp_drop(fd);
}
void net_count_copy(int from, int to) {
  if (!net_counts || from < 0 || from >= NET_FDS || to < 0 || to >= NET_FDS) return;
  udp_drop(to);
  net_kinds[to] = net_kinds[from];
  udp_have(to, udp_at[from]);
}
// a socket SCM_RIGHTS brought, just net_count_new's; or one not known to be connected that sends or receives as one:
// whoever it is shared with has connected it
void net_count_passed(int fd) {
  if (!net_counts || fd < 0 || fd >= NET_FDS || !(net_kinds[fd] & NET_INET)) return;
  int own = 0;
  struct sockaddr_storage peer;
  socklen_t l = sizeof own, pl = sizeof peer;
  uint8_t k = net_kinds[fd];
  if (!getsockopt(fd, SOL_SOCKET, SO_DEBUG, &own, &l) && own) k = (k & ~NET_ASK) | NET_OWN;
  else if (!getpeername(fd, (void *)&peer, &pl)) k = (k & ~NET_ASK) | NET_ETH0;
  int port = k & NET_DGRAM ? my_port(fd) : 0;
  if (port && udp_own(port)) udp_have(fd, port);
  net_kinds[fd] = k;
}
static int over_eth0(int fd) {
  int k = net_kind(fd);
  if ((k & NET_INET) && !(k & (NET_ETH0 | NET_OWN))) { net_count_passed(fd); k = net_kinds[fd]; }
  return k & NET_ETH0;
}

// before connect, and after it: asked as the guest named it, to where it goes, r what connect said. The first
// returns whether the container connects to itself (2: noted already, by a connect still under way or not accepted yet)
int net_count_connecting(int fd, const struct sockaddr_storage *asked, const struct sockaddr_storage *to) {
  if (!(net_kind(fd) & NET_INET) || !is_inet(asked) || net_away(asked)) return 0;
  if (net_kinds[fd] & NET_DGRAM) return !net_answering(inet_port(asked), to);
  uint16_t port = (uint16_t)inet_port(to);
  return __atomic_exchange_n(&tcp_to[bound_port(fd)], port, __ATOMIC_ACQ_REL) == port ? 2 : 1;
}
void net_count_connected(int fd, int own, const struct sockaddr_storage *to, int64_t r) {
  if (!(net_kind(fd) & NET_INET)) return;
  uint8_t k = net_kinds[fd], base = k & (NET_INET | NET_DGRAM);
  if (to->ss_family == AF_UNSPEC) {  // no peer any more
    if (k & NET_DGRAM) { if (k & NET_OWN) mark(fd, 0); net_kinds[fd] = base | NET_ASK; }
  } else if (!r || r == -115 || r == -4) {  // (EINPROGRESS, EINTR: it goes on)
    if (own && (k & NET_DGRAM)) udp_have(fd, my_port(fd));
    if (own) mark(fd, 1);
    else if (k & NET_OWN) mark(fd, 0);  // (was connected to the container itself)
    net_kinds[fd] = base | (own ? NET_OWN : NET_ETH0);
  } else if (own && !(k & NET_DGRAM) && !(own == 2 && (r == -106 || r == -114))) tcp_to[my_port(fd)] = 0;  // (EISCONN, EALREADY)
}
void net_count_accepted(int fd, const struct sockaddr_storage *peer) {
  if (!(net_kind(fd) & NET_INET)) return;
  int port = inet_port(peer), to = v4_of(peer) >> 24 == 127 ? __atomic_load_n(&tcp_to[port], __ATOMIC_ACQUIRE) : 0;
  if (to && to == my_port(fd)) {
    __atomic_store_n(&tcp_to[port], 0, __ATOMIC_RELAXED);
    mark(fd, 1);
    net_kinds[fd] |= NET_OWN;
  } else net_kinds[fd] |= NET_ETH0;
}

// before a send, whether it is over eth0 (away: net_away's answer for its destination, -1 with none), and after it,
// r what went out
int net_sending(int fd, int away) {
  int k = net_kind(fd);
  if (!(k & NET_ASK) || away < 0) return over_eth0(fd);
  if (!away && !udp_at[fd]) udp_have(fd, bound_port(fd));
  return away;
}
void net_sent(int fd, int64_t r) { if (r >= 0) add(fd, 1, r); }
// a receive of r bytes from the Mac's address from (looked at for a NET_ASK socket alone)
void net_received(int fd, const struct sockaddr_storage *from, int lflags, int64_t r) {
  if (r < 0 || (lflags & 2)) return;  // (MSG_PEEK: received later)
  if (net_kind(fd) & NET_ASK ? v4_of(from) >> 24 != 127 || !udp_own(inet_port(from)) : over_eth0(fd)) add(fd, 0, r);
}
// the calls that take a socket as any fd
void net_count_call(int nr, const uint64_t *x, int64_t r) {
  switch (nr) {
    case 63: case 65: case 286: if (!(net_kind((int)x[0]) & NET_ASK) && over_eth0((int)x[0])) add((int)x[0], 0, r); break;  // (else net_received's)
    case 64: case 66: case 287: case 71: if (over_eth0((int)x[0])) add((int)x[0], 1, r); break;
    case 76:  // splice
      if (over_eth0((int)x[0])) add((int)x[0], 0, r);
      if (over_eth0((int)x[2])) add((int)x[2], 1, r);
      break;
  }
}

// The ancillary function driver, \Device\Afd: Winsock's sockets as mswsock.dll makes them (adapted from the
// arm64 Windows engine zake's afd.c). A socket is a file of \Device\Afd\Endpoint, opened with an "AfdOpenPacketXX"
// extended attribute that says its family, type and protocol; what is done with it is asked as IOCTLs on it.
// Each endpoint here is a host socket, the handle's descriptor. An overlapped request that would wait is left pending
// (nt/pend.c), done from there as the host socket is ready; any other is done when it is asked, one that would wait
// on a blocking socket waiting for the host's (a select for its timeout), the NT lock given up meanwhile.
//
// The container's network is a Linux container's (sys/net.c): a socket it binds is on the Mac's loopback only, at the
// published port or one of the host's choosing, recorded for the containers that may reach it; and where a
// connection or a datagram goes, or that it may not, is net_dest's to say.
#include "nt.h"
#include "../sys/sys.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

// an AF_UNIX socket's name, as a SOCKADDR_UN has it (all zeros: none)
struct unix_name { uint8_t path[108]; };
typedef struct afd {
  int refs;
  uint32_t family, type, protocol, flags;
  uint8_t *context;  // what mswsock keeps with the socket (IOCTL_AFD_SET_CONTEXT), as given
  uint32_t ncontext;
  int bound, claimed;  // claimed: its port is in the table below
  int dual;            // IPV6_V6ONLY taken off: at [::] it is IPv4's too, its port claimed for both
  uint16_t port;
  int hport;   // the host's (net_port)
  int placed;  // placed: at an address or a port of the program's choosing, so on the Mac's loopback
  int listening, connecting, connected, nonblocking;
  uint32_t connect_error;
  struct sockaddr_storage peer, peer_at;  // a connected datagram socket's peer on the virtual network (ss_family 0: none), and
                                          // where on the host it is connected to
  struct { int fd; uint32_t seq; struct sockaddr_storage peer; } waiting[16];  // a listener's connections accepted, for IOCTL_AFD_ACCEPT
  int nwaiting;
  uint32_t next_seq;
  uint64_t event;  // WSAEventSelect's event (a handle), its mask, what it has told of
  uint32_t mask, pending;
  nt_op *conn;  // a connect left pending
  int no_loop;  // IP_MULTICAST_LOOP off: of a receiver's, on Windows
  struct unix_name me, to;  // an AF_UNIX one's
  struct unix_listener *un;  // and what it listens with
} afd_t;

static uint32_t sock_status(int e);

enum { AFD_BIND = 0, AFD_CONNECT = 1, AFD_START_LISTEN = 2, AFD_WAIT_FOR_LISTEN = 3, AFD_ACCEPT = 4, AFD_RECV = 5, AFD_RECV_DATAGRAM = 6,
       AFD_SEND = 7, AFD_SEND_DATAGRAM = 8, AFD_SELECT = 9, AFD_DISCONNECT = 10, AFD_GET_SOCK_NAME = 11, AFD_QUERY_RECEIVE_INFO = 12,
       AFD_GET_TDI_HANDLES = 13, AFD_SET_INFO = 14, AFD_GET_PEER_NAME = 15, AFD_GET_CONTEXT = 16, AFD_SET_CONTEXT = 17, AFD_GET_INFO = 30,
       AFD_TRANSMIT_FILE = 31, AFD_SUPER_ACCEPT = 32, AFD_EVENT_SELECT = 33, AFD_ENUM_NETWORK_EVENTS = 34, AFD_TRANSPORT_OPTION = 47,
       AFD_CONNECT_EX = 49, AFD_DISCONNECT_EX = 50, AFD_RECV_MESSAGE = 51, AFD_SEND_MESSAGE = 52 };
enum { EV_READ = 1, EV_WRITE = 4, EV_CLOSE = 8, EV_RESET = 16, EV_LOCAL_CLOSE = 32, EV_CONNECT = 64, EV_ACCEPT = 128, EV_FAIL = 256 };
#define PENDING 0x103u
#define NOT_READY 0xc00000a3u  // STATUS_DEVICE_NOT_READY: would block
#define TOO_SMALL 0xc0000023u

// the ports the container's sockets and http.sys hold, one owner each: on the host each is at a port of its own, so the
// host does not refuse a second one (nt_lock held)
static struct { int family, type; uint16_t port; } claims[1024];
static int nclaims;
static int claimed_at(int family, int type, uint16_t port) {
  int k = 0;
  while (k < nclaims && !(claims[k].family == family && claims[k].type == type && claims[k].port == port)) k++;
  return k < nclaims ? k : -1;
}
int nt_afd_claim(int family, int type, uint16_t port) {
  if (claimed_at(family, type, port) >= 0) { errno = EADDRINUSE; return -1; }
  if (nclaims == 1024) { errno = ENOBUFS; return -1; }
  claims[nclaims].family = family;
  claims[nclaims].type = type;
  claims[nclaims++].port = port;
  return 0;
}
void nt_afd_unclaim(int family, int type, uint16_t port) {
  int k = claimed_at(family, type, port);
  if (k >= 0) claims[k] = claims[--nclaims];
}
static uint16_t *port_of(struct sockaddr_storage *h);
// a socket bound at a port of Windows's dynamic range no other holds, claimed (*port): net_bind's result. A client's
// is bound on the host at that very port, its address left the any-address as net_bind leaves port 0's
static int64_t bind_dynamic(int fd, int type, int client, struct sockaddr_storage *h, socklen_t hl, uint16_t *port) {
  uint32_t first = arc4random_uniform(16384);
  for (uint32_t k = 0; k < 16384; k++) {
    uint16_t p = (uint16_t)(49152 + (first + k) % 16384);
    if (nt_afd_claim(h->ss_family, type, p)) { if (errno == EADDRINUSE) continue; return -1; }
    struct sockaddr_storage at = *h;
    *port_of(&at) = htons(p);
    int64_t r = client ? bind(fd, (struct sockaddr *)&at, hl) : net_bind(fd, &at, hl);
    if (!r) { *port = p; return 0; }
    int e = errno;
    nt_afd_unclaim(h->ss_family, type, p);
    errno = e;
    if (r == -99 || e != EADDRINUSE) return r;
  }
  errno = EADDRINUSE;
  return -1;
}
// NTSTATUS for net_dest's refusals (sys/net.c), a Linux errno: nothing listens there, or it is not to be reached
static uint32_t dest_status(int e) { return sock_status(e == -ENETUNREACH_L ? ENETUNREACH : ECONNREFUSED); }
// net_dest, for a socket bound at [::1] too: such a one (IPv6's alone) reaches [::1] itself, where net_dest finds
// who listens on the any-address, not the IPv4 loopback it names
static int dest_of(int fd, struct sockaddr_storage *h) {
  struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)h;
  int one = h->ss_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr), only = 0;
  int r = net_dest(fd, h);
  socklen_t l = sizeof only;
  if (!r && one && IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr) && !getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, &l) && only) s6->sin6_addr = in6addr_loopback;
  return r;
}
// a socket's address (local) or its peer's, as the container has it: where a socket of the container's is on the
// Mac's loopback, the port and address it was bound or connected at. The container's own is told as the loopback,
// as it has no other interface (nt/net.c)
static void own_to_loopback(struct sockaddr_storage *h) {
  if (h->ss_family == AF_INET && net_my_ip() && ((struct sockaddr_in *)h)->sin_addr.s_addr == htonl(net_my_ip()))
    ((struct sockaddr_in *)h)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)h;
  uint32_t me = htonl(net_my_ip()), lo = htonl(INADDR_LOOPBACK);
  if (h->ss_family == AF_INET6 && me && IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr) && !memcmp(s6->sin6_addr.s6_addr + 12, &me, 4))
    memcpy(s6->sin6_addr.s6_addr + 12, &lo, 4);  // (IPv4's on a dual-stack socket)
}
static void view(int fd, struct sockaddr_storage *h, int local) {
  // (macOS tells a datagram's sender as IPv4's on an IPv6 socket bound at a mapped address)
  int v6only;
  socklen_t vl = sizeof v6only;
  int six = h->ss_family == AF_INET6 || (h->ss_family == AF_INET && !getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &vl));
  net_view(fd, h, local);
  if (!local) own_to_loopback(h);
  if (six && h->ss_family == AF_INET) {  // (a dual-stack socket's: IPv4's addresses mapped)
    struct sockaddr_in v4 = *(struct sockaddr_in *)h;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)h;
    memset(h, 0, sizeof *h);
    v6->sin6_len = sizeof *v6, v6->sin6_family = AF_INET6, v6->sin6_port = v4.sin_port;
    v6->sin6_addr.s6_addr[10] = v6->sin6_addr.s6_addr[11] = 0xff;
    memcpy(v6->sin6_addr.s6_addr + 12, &v4.sin_addr, 4);
  }
}

// ---- addresses: Windows' SOCKADDRs (a 16-bit family, AF_INET6 23, then as BSD's) and the host's
static socklen_t addr_in(uint64_t g, uint32_t len, struct sockaddr_storage *h) {
  memset(h, 0, sizeof *h);
  uint8_t b[28] = {0};
  if (len < 16 || user_read(self->mm, g, b, len < 28 ? len : 28)) return 0;
  uint16_t fam = (uint16_t)(b[0] | b[1] << 8);
  if (fam == 2) {
    struct sockaddr_in *s = (struct sockaddr_in *)h;
    s->sin_len = sizeof *s;
    s->sin_family = AF_INET;
    memcpy(&s->sin_port, b + 2, 2);
    memcpy(&s->sin_addr, b + 4, 4);
    return sizeof *s;
  }
  if (fam == 23 && len >= 28) {
    struct sockaddr_in6 *s = (struct sockaddr_in6 *)h;
    s->sin6_len = sizeof *s;
    s->sin6_family = AF_INET6;
    memcpy(&s->sin6_port, b + 2, 2);
    memcpy(&s->sin6_flowinfo, b + 4, 4);
    memcpy(&s->sin6_addr, b + 8, 16);
    memcpy(&s->sin6_scope_id, b + 24, 4);
    return sizeof *s;
  }
  return 0;
}
// and back: the bytes written (16, 28 or 110), 0 if there is no room
static uint32_t addr_out(mm_t *mm, const struct sockaddr *h, uint64_t g, uint32_t room) {
  uint8_t b[110] = {0};
  uint32_t n = 0;
  if (h->sa_family == AF_INET && room >= 16) {
    const struct sockaddr_in *s = (const struct sockaddr_in *)h;
    b[0] = 2;
    memcpy(b + 2, &s->sin_port, 2);
    memcpy(b + 4, &s->sin_addr, 4);
    n = 16;
  } else if (h->sa_family == AF_INET6 && room >= 28) {
    const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)h;
    b[0] = 23;
    memcpy(b + 2, &s->sin6_port, 2);
    memcpy(b + 4, &s->sin6_flowinfo, 4);
    memcpy(b + 8, &s->sin6_addr, 16);
    memcpy(b + 24, &s->sin6_scope_id, 4);
    n = 28;
  } else if (h->sa_family == AF_UNIX && room >= sizeof b) {  // (name_to's)
    b[0] = 1;
    memcpy(b + 2, (const uint8_t *)h + 2, sizeof b - 2);
    n = sizeof b;
  }
  if (n && user_write(mm, g, b, n)) return 0;
  return n;
}
static uint16_t *port_of(struct sockaddr_storage *h) {
  return h->ss_family == AF_INET ? &((struct sockaddr_in *)h)->sin_port : &((struct sockaddr_in6 *)h)->sin6_port;
}
static uint32_t sock_status(int e) {
  switch (e) {
    case EADDRINUSE: return 0xc000020au;  // STATUS_ADDRESS_ALREADY_EXISTS
    case EADDRNOTAVAIL: return 0xc0000207u;  // STATUS_INVALID_ADDRESS_COMPONENT
    case ECONNREFUSED: return 0xc0000236u;
    case ECONNRESET: return 0xc000020du;
    case ENETUNREACH: return 0xc000023cu;
    case EHOSTUNREACH: return 0xc000023du;
    case ETIMEDOUT: return 0xc00000b5u;
    case EAGAIN: return NOT_READY;
    case EFAULT: return NT_FAULT;
    case EINVAL: return NT_INVALID;
    case ENOTCONN: case EPIPE: return 0xc000020cu;  // STATUS_CONNECTION_DISCONNECTED
    case EMSGSIZE: return 0x80000005u;
    default: return 0xc0000001u;
  }
}

int nt_afd_is(const nt_handle *o) { return o && o->kind == NT_FILE && o->data && !strncmp(o->path, "\\Device\\Afd", 11); }
static afd_t *afd_of(nt_handle *o) { return nt_afd_is(o) ? o->data : NULL; }
static void put(afd_t *a);
static void leave_port(afd_t *a);
void nt_afd_retain(nt_handle *o) { afd_t *a = afd_of(o); if (a) a->refs++; }
static void polls_closed(const nt_handle *o);
void nt_afd_release(nt_handle *o) {
  if (!afd_of(o)) return;
  polls_closed(o);
  put(afd_of(o));
}
static uint32_t group_leave(afd_t *s, uint32_t group, uint32_t source);
static void unix_closed(afd_t *a);
static void put(afd_t *a) {
  if (!a || --a->refs > 0) return;
  group_leave(a, 0, 0);
  unix_closed(a);
  for (int k = 0; k < a->nwaiting; k++) close(a->waiting[k].fd);
  leave_port(a);
  if (a->claimed) nt_afd_unclaim(a->family == 23 ? AF_INET6 : AF_INET, (int)a->type, a->port);
  if (a->claimed > 1) nt_afd_unclaim(AF_INET, (int)a->type, a->port);
  free(a->context);
  free(a);
}

typedef struct { uint64_t addr; uint32_t len; } wsabuf;  // (bufs_of)

// ---- IPv4 multicast, among the container's sockets (they are all in this engine): which joined a group is kept
// here, and a datagram to one goes to each of them at its port on the Mac's loopback. Nothing is joined on the Mac
typedef struct member {
  struct member *next;
  afd_t *s;
  uint32_t group, source;  // (network order; source 0: any)
} member;
static member *members;
static uint32_t group_leave(afd_t *s, uint32_t group, uint32_t source) {  // (group 0: every one)
  int n = 0;
  for (member **p = &members, *m; (m = *p);) {
    if (m->s != s || (group && m->group != group) || (source && m->source != source)) { p = &m->next; continue; }
    *p = m->next;
    free(m);
    n++;
  }
  return n ? 0 : sock_status(EADDRNOTAVAIL);
}
static uint32_t group_join(afd_t *s, uint32_t group, uint32_t source) {
  if (!IN_MULTICAST(ntohl(group)) || s->type != 2) return sock_status(IN_MULTICAST(ntohl(group)) ? EINVAL : EADDRNOTAVAIL);
  for (member *m = members; m; m = m->next)
    if (m->s == s && m->group == group && (!m->source || !source || m->source == source)) return sock_status(EINVAL);
  member *m = malloc(sizeof *m);
  if (!m) return NT_NOMEM;
  *m = (member){members, s, group, source};
  members = m;
  return 0;
}
// the IPv4 address in a socket's, a mapped one's too: where it is, NULL for another
static uint8_t *v4_in(struct sockaddr_storage *h) {
  if (h->ss_family == AF_INET) return (uint8_t *)&((struct sockaddr_in *)h)->sin_addr;
  struct sockaddr_in6 *six = (struct sockaddr_in6 *)h;
  return h->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&six->sin6_addr) ? six->sin6_addr.s6_addr + 12 : NULL;
}
static int to_group(struct sockaddr_storage *to) {
  uint32_t a = 0;
  if (v4_in(to)) memcpy(&a, v4_in(to), 4);
  return IN_MULTICAST(ntohl(a));
}
static ssize_t send_bufs(int fd, const wsabuf *b, uint32_t count, const struct sockaddr *to, socklen_t tl, int block);
static void group_send(int fd, const struct sockaddr_storage *to, socklen_t tl, const wsabuf *b, uint32_t count) {
  struct sockaddr_storage h = *to;
  uint32_t group, lo = htonl(INADDR_LOOPBACK);
  memcpy(&group, v4_in(&h), 4);
  for (member *m = members; m; m = m->next) {
    if (m->group != group || !m->s->hport || m->s->no_loop || htons(m->s->port) != *port_of((struct sockaddr_storage *)to)) continue;
    // (a sender is one of the container's own, its address the loopback to the others)
    if (m->source && m->source != lo && m->source != htonl(net_my_ip())) continue;
    h = *to;
    memcpy(v4_in(&h), &lo, 4);
    if (dest_of(fd, &h)) continue;  // (which records the sender)
    *port_of(&h) = htons((uint16_t)m->s->hport);  // (one of several at the port: this one's)
    send_bufs(fd, b, count, (struct sockaddr *)&h, tl, 0);
  }
}

// NtCreateFile(\Device\Afd\Endpoint, ..., EA buffer, EA length): the endpoint, with what the open packet says
// (FILE_FULL_EA_INFORMATION: next, flags, name length, value length, name, value: endpoint flags, group,
// family, type, protocol)
uint32_t nt_afd_open(const char *name, uint64_t hp, uint64_t io, uint64_t ea, uint32_t ealen) {
  afd_t *a = calloc(1, sizeof *a);
  a->refs = 1;
  int fd = -1;
  if (!ealen && !strcasecmp(name, "\\Device\\Afd\\AsyncConnectHlp")) goto made;
  if (ea && ealen >= 8 && ealen < 4096) {
    uint8_t e[4096];
    if (user_read(self->mm, ea, e, ealen)) { free(a); return NT_FAULT; }
    uint8_t nl = e[5];
    uint16_t vl = (uint16_t)(e[6] | e[7] << 8);
    uint32_t v = 8u + nl + 1;
    if (vl >= 20 && v + 20 <= ealen) {
      memcpy(&a->flags, e + v, 4);
      memcpy(&a->family, e + v + 8, 4);
      memcpy(&a->type, e + v + 12, 4);
      memcpy(&a->protocol, e + v + 16, 4);
    }
  }
  int fam = a->family == 23 ? AF_INET6 : a->family == 2 ? AF_INET : a->family == 1 && a->type == 1 ? AF_UNIX : -1;
  if (fam < 0 || (a->type != 1 && a->type != 2)) {
    NT_LOG("  afd: family %u, type %u: not made\n", a->family, a->type);
    free(a);
    return 0xc00000bbu;  // STATUS_NOT_SUPPORTED
  }
  fd = socket(fam, a->type == 1 ? SOCK_STREAM : SOCK_DGRAM, a->protocol);
  if (fd < 0) { free(a); return 0xc000009au; }
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);  // (what waits, waits here: poll)
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
  int most = 65536;  // (the largest datagram the host takes, 9216 bytes otherwise)
  if (a->type == 2) setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &most, sizeof most);
made:;
  uint64_t h = nt_new(NT_FILE, fd < 0 ? name : "\\Device\\Afd\\Endpoint", fd);
  if (!h) { free(a); return 0xc000009au; }
  nt_get(h)->data = a;
  nt_put64(hp, h);
  nt_iosb(io, 0, 1);
  return 0;
}

// the WSABUFs ({length, pointer}, count of them) of a request, as one host buffer
enum { MAX_BUFS = 16384 };
static int bufs_of(uint64_t at, uint32_t count, wsabuf *b, uint64_t *total) {
  if (!at || !count) return -1;
  *total = 0;
  for (uint32_t k = 0; k < count; k++) {
    uint32_t len = nt_u32(at + 16 * k);
    b[k] = (wsabuf){nt_u64(at + 16 * k + 8), len};
    *total += len;
  }
  return 0;
}
static ssize_t send_bufs(int fd, const wsabuf *b, uint32_t count, const struct sockaddr *to, socklen_t tl, int block) {
  uint64_t total = 0;
  for (uint32_t k = 0; k < count; k++) total += b[k].len;
  uint8_t *m = malloc(total + 1);
  uint64_t at = 0;
  for (uint32_t k = 0; k < count; k++) {
    if (b[k].len && user_read(self->mm, b[k].addr, m + at, b[k].len)) { free(m); errno = EFAULT; return -1; }
    at += b[k].len;
  }
  uint64_t done = 0;
  ssize_t r = 0;
  while (done < total || (!total && !done)) {
    r = to ? sendto(fd, m + done, total - done, 0, to, tl) : send(fd, m + done, total - done, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0 && errno == EAGAIN && block) { if (nt_wait_fd(fd, POLLOUT, -1) < 0) break; continue; }
    if (r < 0) break;
    done += (uint64_t)r;
    if (!total || to) break;
  }
  free(m);
  return done ? (ssize_t)done : r;
}
static int readable(int fd) {
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 0) != 0;
}
// (a receive of no bytes waits for data too, which stays; a datagram's is what it takes)
static ssize_t recv_bufs(mm_t *mm, int fd, const wsabuf *b, uint32_t count, int flags, struct sockaddr_storage *from, socklen_t *fl, int *trunc) {
  uint64_t total = 0;
  for (uint32_t k = 0; k < count; k++) total += b[k].len;
  int type = SOCK_STREAM;
  socklen_t tl = sizeof type;
  if (!total) {
    if (!readable(fd)) { errno = EAGAIN; return -1; }
    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl);
    if (type == SOCK_STREAM) flags |= MSG_PEEK;
  }
  uint8_t *m = malloc(total + 1);
  struct iovec iov = {m, total ? total : 1};
  struct msghdr h = {.msg_iov = &iov, .msg_iovlen = 1, .msg_name = from, .msg_namelen = from ? *fl : 0};
  ssize_t r = recvmsg(fd, &h, flags);
  *trunc = (h.msg_flags & MSG_TRUNC) != 0 || (!total && r > 0 && type != SOCK_STREAM);
  if (!total && r > 0) r = 0;
  if (r > 0) {
    uint64_t at = 0;
    for (uint32_t k = 0; k < count && at < (uint64_t)r; k++) {
      uint32_t n = (uint64_t)r - at < b[k].len ? (uint32_t)((uint64_t)r - at) : b[k].len;
      if (n && user_write(mm, b[k].addr, m + at, n)) { free(m); errno = EFAULT; return -1; }
      at += n;
    }
  }
  if (from) *fl = h.msg_namelen;
  free(m);
  return r;
}

static uint32_t done(uint64_t *a, uint32_t st, uint64_t info) {
  nt_iosb(a[4], st, info);
  if (st != PENDING && a[1]) {
    nt_handle *e = nt_get(a[1] & ~1ull);
    nt_event_set(e, 1);
  }
  return st;
}

// ---- requests left pending (nt/pend.c): what each needs, kept until its end
typedef struct {
  afd_t *s;      // the endpoint it was asked on (NULL: a poll's)
  nt_handle *b;  // the socket to accept into, or polled
  afd_t *bs;
  int fd;  // the connection accepted, waiting for its first data (-1: none)
  uint64_t out;
  uint32_t recvlen, llen, plen;  // AcceptEx's
  struct sockaddr_storage peer;
  wsabuf *bufs;  // a receive's
  uint32_t count, room;
  int flags;
  uint64_t from, fromlen;
  uint64_t control, msgflags;  // WSARecvMsg's: where its control data's length and its flags go
  uint8_t *m;  // a send's bytes, those gone of them
  uint64_t at, total, gone;  // (gone: of those sent before them, a file's)
  int file;  // TransmitFile's: what is left of it, and what is sent after it
  uint64_t foff, fleft;
  uint8_t *tail;
  uint32_t ntail;
  uint32_t mask;  // a poll's events
  int64_t timeout;
} afd_io;
static nt_op *polls;  // (on qnext)
static void io_off(nt_op *op) {
  afd_io *io = op->data;
  if (!io) return;
  op->data = NULL;
  for (nt_op **p = &polls; *p; p = &(*p)->qnext) if (*p == op) { *p = op->qnext; break; }
  if (io->s && io->s->conn == op) io->s->conn = NULL, io->s->connecting = 0;
  if (io->fd >= 0) close(io->fd);
  if (io->file >= 0) close(io->file);
  free(io->tail);
  put(io->s);
  put(io->bs);
  free(io->bufs);
  free(io->m);
  free(io);
}
static void io_end(nt_op *op, uint32_t st, uint64_t info) {
  io_off(op);
  nt_op_done(op, st, info);
}
static nt_op *io_new(nt_handle *o, uint64_t *a, afd_t *s, nt_handle *b) {
  nt_op *op = nt_op_new(o, a);
  afd_io *io = op ? calloc(1, sizeof *io) : NULL;
  if (!io) { if (op) nt_op_done(op, NT_NOMEM, 0); return NULL; }
  io->fd = io->file = -1;
  if ((io->s = s)) s->refs++;
  if ((io->b = b) && (io->bs = afd_of(b))) io->bs->refs++;
  op->data = io;
  op->cancel = io_off;
  return op;
}
// (it is looked at now, but after an older one alike): what the request returns
static uint32_t io_start(nt_op *op, int fd, short events, void (*ready)(nt_op *op)) {
  int first = !nt_op_find(op->h, ready);
  op->events = events;
  nt_op_wait_fd(op, fd, ready);
  if (first) ready(op);
  return PENDING;
}
// asked by a program that is told later (an OVERLAPPED), not waited for by Winsock itself
static int told_later(const uint64_t *a) { return !a[2] && (a[3] || (a[1] & 1)); }

// a request of the host's failure: told as its end when it is told later, as Windows does
static uint32_t failed(nt_handle *o, uint64_t *a, uint32_t st) {
  nt_op *op = told_later(a) ? nt_op_new(o, a) : NULL;
  if (!op) return done(a, st, 0);
  nt_op_done(op, st, 0);
  return PENDING;
}

// more to send after what was given at first (TransmitFile's file, then its tail): 0 there is none, -1 errno
static int send_more(afd_io *io) {
  enum { PIECE = 262144 };
  if (io->file >= 0 && io->fleft) {
    uint8_t *m = realloc(io->m, PIECE);
    if (!m) { errno = ENOBUFS; return -1; }
    io->m = m;
    ssize_t r = pread(io->file, m, io->fleft < PIECE ? io->fleft : PIECE, (off_t)io->foff);
    if (r < 0) return -1;
    io->fleft = r ? io->fleft - (uint64_t)r : 0;  // (cut short meanwhile: what there is of it)
    io->foff += (uint64_t)r;
    io->gone += io->total, io->at = 0, io->total = (uint64_t)r;
    if (r) return 1;
  }
  if (!io->tail) return 0;
  free(io->m);
  io->m = io->tail, io->tail = NULL;
  io->gone += io->total, io->at = 0, io->total = io->ntail;
  return 1;
}
static void send_ready(nt_op *op) {
  afd_io *io = op->data;
  for (;;) {
    if (io->at == io->total) {
      int more = send_more(io);
      if (more < 0) { io_end(op, sock_status(errno), 0); return; }
      if (!more) break;
      continue;
    }
    ssize_t r = send(op->fd, io->m + io->at, io->total - io->at, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0 && errno == EAGAIN) return;
    if (r < 0) { io_end(op, sock_status(errno), 0); return; }
    io->at += (uint64_t)r;
  }
  if (io->flags & 1) shutdown(op->fd, SHUT_RDWR);  // (TF_DISCONNECT)
  io_end(op, 0, io->gone + io->total);
}
static uint32_t send_later(nt_handle *o, afd_t *s, uint64_t *a, const wsabuf *b, uint32_t count, uint64_t total) {
  nt_op *op = io_new(o, a, s, NULL);
  if (!op) return NT_NOMEM;
  afd_io *io = op->data;
  io->m = malloc(total + 1);
  for (uint32_t k = 0; k < count; io->total += b[k++].len)
    if (b[k].len && user_read(self->mm, b[k].addr, io->m + io->total, b[k].len)) { io_end(op, NT_FAULT, 0); return PENDING; }
  return io_start(op, o->fd, POLLOUT, send_ready);
}
// what a WSARecvMsg gives beside the data: no control data, and whether the datagram was cut (MSG_TRUNC)
static void message_out(mm_t *mm, uint64_t control, uint64_t flags, int trunc) {
  uint32_t none = 0, f = trunc ? 0x100 : 0;
  if (control) user_write(mm, control, &none, 4);
  if (flags) user_write(mm, flags, &f, 4);
}
static void recv_ready(nt_op *op) {
  afd_io *io = op->data;
  struct sockaddr_storage peer;
  socklen_t pl = sizeof peer;
  int trunc = 0;
  ssize_t n = recv_bufs(op->mm, op->fd, io->bufs, io->count, io->flags, io->from ? &peer : NULL, &pl, &trunc);
  if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
  if (n < 0) { io_end(op, sock_status(errno), 0); return; }
  if (io->from) {
    view(op->fd, &peer, 0);
    uint32_t len = addr_out(op->mm, (struct sockaddr *)&peer, io->from, io->room);
    user_write(op->mm, io->fromlen, &len, 4);
  }
  message_out(op->mm, io->control, io->msgflags, trunc);
  io_end(op, trunc ? 0x80000005u : 0, (uint64_t)n);
}

// the pending connect's end (e: its errno, 0 connected); ConnectEx's first data is then sent, and the request done
// after it
static void connect_end(afd_t *a, int e) {
  a->connecting = 0;
  a->connected = !e;
  a->connect_error = e ? sock_status(e) : 0;
  nt_op *op = a->conn;
  a->conn = NULL;
  if (!op) return;
  if (e || !((afd_io *)op->data)->total) { io_end(op, a->connect_error, 0); return; }
  op->ready = send_ready;
  send_ready(op);
}
// a nonblocking connect done when its socket is writable: 1 if it is done
static int connect_done(afd_t *a, int fd) {
  if (!a->connecting) return 1;
  struct pollfd p = {fd, POLLOUT, 0};
  if (poll(&p, 1, 0) <= 0) return 0;
  int e = 0;
  socklen_t el = sizeof e;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el)) e = errno;
  connect_end(a, e);
  return 1;
}
static void connect_ready(nt_op *op) { connect_done(((afd_io *)op->data)->s, op->fd); }

// what a socket is ready for, as AFD's event bits
static uint32_t ready_bits(const nt_handle *o, afd_t *a) {
  if (!connect_done(a, o->fd)) return 0;
  if (a->connect_error) return EV_FAIL;
  uint32_t bits = a->connected ? EV_CONNECT : 0;
  // (asked apart: together, macOS tells of the peer's end instead of the room to write)
  struct pollfd p[2] = {{o->fd, POLLIN, 0}, {o->fd, POLLOUT, 0}};
  int r = poll(p, 2, 0) > 0 ? p[0].revents | (p[1].revents & POLLOUT) : 0;
  if (r > 0) {
    if (r & POLLOUT) bits |= EV_WRITE;
    if (r & (POLLIN | POLLHUP)) {
      char c;
      ssize_t got = a->listening ? 1 : recv(o->fd, &c, 1, MSG_PEEK);
      if (a->listening) bits |= EV_ACCEPT;
      else if (got > 0 || (got == 0 && a->type == 2)) bits |= EV_READ;
      else if (got == 0) bits |= EV_CLOSE;
      else if (errno != EAGAIN) bits |= EV_RESET;
    }
    if (r & POLLERR) bits |= EV_RESET;
  }
  return bits;
}

// an NT timeout (100 ns: negative, from now; positive, a system time; the largest, none) in milliseconds
static int timeout_ms(int64_t t) {
  if (t == INT64_MAX) return -1;
  int64_t rel = t < 0 ? -t : t - (int64_t)nt_system_time();
  if (rel <= 0) return 0;
  return rel / 10000 > INT32_MAX ? -1 : (int)(rel / 10000);
}

// ---- AF_UNIX: the sockets are the container's alone, so they are found here and not on the host. A name is a file
// with a reparse point (nt_file_socket), known by its inode, or with a NUL first no file's at all. A listener's
// descriptor is one end of a pair, a byte in it for each connection that waits, so it is polled as any other
// listener's; a connection is a pair, too, its other end kept with the listener till it is accepted
#define UNIX_LEN 110u  // sizeof(SOCKADDR_UN)
typedef struct { struct sockaddr_storage peer; int fd; } unix_conn;
struct unix_listener {
  struct unix_listener *next;
  struct unix_name name;
  struct stat st;
  int bell, backlog, n;  // backlog 0: not listening yet
  unix_conn *q;
};
static struct unix_listener *unix_bound;
static void name_to(const struct unix_name *n, struct sockaddr_storage *h) {
  memset(h, 0, sizeof *h);
  h->ss_len = UNIX_LEN, h->ss_family = AF_UNIX;
  memcpy((uint8_t *)h + 2, n->path, sizeof n->path);
}
static void unix_closed(afd_t *a) {
  struct unix_listener *l = a->un;
  if (!l) return;
  a->un = NULL;
  for (struct unix_listener **p = &unix_bound; *p; p = &(*p)->next) if (*p == l) { *p = l->next; break; }
  for (int k = 0; k < l->n; k++) close(l->q[k].fd);
  if (l->bell >= 0) close(l->bell);
  free(l->q);
  free(l);
}
static int unix_pair(int fd[2]) {
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return -1;
  for (int i = 0; i < 2; i++) {
    int one = 1, room = 65536;
    fcntl(fd[i], F_SETFL, O_NONBLOCK);
    fcntl(fd[i], F_SETFD, FD_CLOEXEC);
    setsockopt(fd[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    setsockopt(fd[i], SOL_SOCKET, SO_SNDBUF, &room, sizeof room);
    setsockopt(fd[i], SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
  }
  return 0;
}
// the endpoint's descriptor made one end of a pair, the other's: returned (-1, errno)
static int unix_other(int fd) {
  int p[2];
  if (unix_pair(p)) return -1;
  int e = dup2(p[0], fd) < 0 ? errno : 0;
  close(p[0]);
  if (e) { close(p[1]); errno = e; return -1; }
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  return p[1];
}
// a SOCKADDR_UN's name, and it as a string for a file's (0; -1: none such)
static int unix_name_in(uint64_t g, uint32_t len, struct unix_name *n, char *file) {
  uint8_t b[UNIX_LEN] = {0};
  if (len < 2 || user_read(self->mm, g, b, len < UNIX_LEN ? len : UNIX_LEN) || b[0] != 1 || b[1]) return -1;
  memcpy(n->path, b + 2, sizeof n->path);
  memcpy(file, n->path, sizeof n->path);
  file[sizeof n->path] = 0;
  return 0;
}
static int unix_named(const struct unix_name *n) {
  static const struct unix_name none;
  return memcmp(n, &none, sizeof none) != 0;
}
static uint32_t unix_bind(afd_t *s, uint64_t *a) {
  struct unix_name n;
  char file[sizeof n.path + 1];
  if (s->bound || unix_name_in(a[6] + 4, (uint32_t)a[7] - 4, &n, file)) return NT_INVALID;
  struct unix_listener *l = NULL;
  if (unix_named(&n)) {
    if (!(l = calloc(1, sizeof *l))) return NT_NOMEM;
    int e = 0;
    if (file[0]) e = -nt_file_socket(file, 1, &l->st);
    else for (struct unix_listener *o = unix_bound; o; o = o->next) if (!memcmp(&o->name, &n, sizeof n)) e = EADDRINUSE;
    if (e) { free(l); return sock_status(e == EEXIST ? EADDRINUSE : e == EADDRINUSE || e == EINVAL ? e : EADDRNOTAVAIL); }
    l->name = n;
    l->bell = -1;
    l->next = unix_bound;
    unix_bound = s->un = l;
  }
  s->me = n;
  s->bound = 1;
  struct sockaddr_storage h;
  name_to(&n, &h);
  return done(a, 0, a[8] ? addr_out(self->mm, (struct sockaddr *)&h, a[8], (uint32_t)a[9]) : 0);
}
static uint32_t unix_listen(nt_handle *o, afd_t *s, int backlog) {
  struct unix_listener *l = s->un;
  if (!l) return NT_INVALID;
  if (l->bell < 0 && (l->bell = unix_other(o->fd)) < 0) return sock_status(errno);
  if (backlog < 0) backlog = backlog == INT32_MIN ? INT32_MAX : -backlog;  // (SOMAXCONN_HINT)
  l->backlog = backlog < 1 ? 1 : backlog > 1024 ? 1024 : backlog;
  s->listening = 1;
  return 0;
}
// the endpoint connected to who listens at the name: 0, or an errno
static int unix_connect(nt_handle *o, afd_t *s, const struct unix_name *n, const char *file) {
  struct stat st;
  if (!unix_named(n) || (file[0] && nt_file_socket(file, 0, &st))) return ECONNREFUSED;
  struct unix_listener *l = unix_bound;
  while (l && (file[0] ? !l->name.path[0] || l->st.st_ino != st.st_ino || l->st.st_dev != st.st_dev : memcmp(&l->name, n, sizeof *n) != 0)) l = l->next;
  if (!l || !l->backlog || l->n >= l->backlog) return ECONNREFUSED;
  unix_conn *q = realloc(l->q, (size_t)(l->n + 1) * sizeof *q);
  if (!q) return ENOBUFS;
  l->q = q;
  int fd = unix_other(o->fd);
  if (fd < 0) return errno;
  q[l->n].fd = fd;
  name_to(&s->me, &q[l->n++].peer);
  (void)write(l->bell, "", 1);
  s->to = l->name;
  return 0;
}
static int unix_accept(afd_t *s, int listener, struct sockaddr_storage *peer) {
  char c;
  ssize_t r;
  while ((r = read(listener, &c, 1)) < 0 && errno == EINTR) {}
  if (r < 0) return -1;
  if (!r || !s->un || !s->un->n) { errno = EINVAL; return -1; }
  unix_conn u = s->un->q[0];
  memmove(s->un->q, s->un->q + 1, (size_t)--s->un->n * sizeof u);
  *peer = u.peer;
  return u.fd;
}
// a socket's own address, or (local 0) its peer's: 0, or -1, errno
static int address_of(afd_t *s, int fd, struct sockaddr_storage *h, int local) {
  socklen_t hl = sizeof *h;
  if (s->family == 1) {
    if (!local && !s->connected) { errno = ENOTCONN; return -1; }
    name_to(local ? &s->me : &s->to, h);
    return 0;
  }
  if ((local ? getsockname : getpeername)(fd, (struct sockaddr *)h, &hl)) return -1;
  view(fd, h, local);
  return 0;
}

// a connection a listener accepted: its descriptor (-1, errno)
static int accept_now(afd_t *s, int listener, struct sockaddr_storage *peer) {
  if (s->family == 1) return unix_accept(s, listener, peer);
  socklen_t pl = sizeof *peer;
  int fd;
  while ((fd = accept(listener, (struct sockaddr *)peer, &pl)) < 0 && (errno == EINTR || errno == ECONNABORTED)) {}
  if (fd < 0) return -1;
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
  return fd;
}
static int accept_one(nt_handle *o, afd_t *a, struct sockaddr_storage *peer) {
  for (;;) {
    int fd = accept_now(a, o->fd, peer);
    if (fd >= 0 || errno != EAGAIN || a->nonblocking) return fd;
    if (nt_wait_fd(o->fd, POLLIN, -1) < 0) return -1;
  }
}

// a connected datagram socket about to send: its peer's port may be another socket's than as it was connected (none
// held it, or the one that did closed), so connected to the one that holds it now, or to nobody. net_dest's result
static int find_peer(int fd, afd_t *s) {
  struct sockaddr_storage h = s->peer, asked = h;
  socklen_t hl = h.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
  any_to_loopback(&h);
  int refused = dest_of(fd, &h);
  if (refused || !memcmp(&h, &s->peer_at, hl)) return refused;
  // (macOS's connect may give the refusal of a datagram sent before, once, and connect nothing)
  if (connect(fd, (struct sockaddr *)&h, hl) && connect(fd, (struct sockaddr *)&h, hl)) return -ENETUNREACH_L;
  net_connected(fd, &asked, &h);
  s->peer_at = h;
  return 0;
}
// the endpoint's descriptor is to be another: the port the old one is bound at is no longer its
static void leave_port(afd_t *a) {
  net_closed(a->type == 2, a->hport);
  a->hport = 0;
}

// a connected socket put in an endpoint another opened (AFD_ACCEPT, SUPER_ACCEPT), from the listener l and peer
static void take(nt_handle *b, int fd, const afd_t *l, const struct sockaddr_storage *peer) {
  if (afd_of(b)) leave_port(afd_of(b));
  if (b->fd >= 0) close(b->fd);
  b->fd = fd;
  b->path[0] = 0;
  strlcpy(b->path, "\\Device\\Afd\\Endpoint", sizeof b->path);
  afd_t *ba = b->data;
  if (ba) ba->connected = 1;
  if (ba && l->family == 1) {
    ba->me = l->me;
    memcpy(ba->to.path, (const uint8_t *)peer + 2, sizeof ba->to.path);
  }
}

// AcceptEx: a connection put in the socket given for it, then its first data waited for, if asked for
static void accept_ready(nt_op *op) {
  afd_io *io = op->data;
  uint64_t got = 0;
  if (io->fd < 0) {
    int fd = accept_now(io->s, op->fd, &io->peer);
    if (fd < 0 && errno == EAGAIN) return;
    if (fd < 0) { io_end(op, sock_status(errno), 0); return; }
    if (afd_of(io->b) != io->bs) {  // (closed meanwhile)
      close(fd);
      io_end(op, 0xc0000120u, 0);
      return;
    }
    take(io->b, fd, io->s, &io->peer);
    io->fd = dup(fd);
    fcntl(io->fd, F_SETFD, FD_CLOEXEC);
    op->fd = io->fd;
  }
  if (io->recvlen) {
    wsabuf w = {io->out, io->recvlen};
    int trunc;
    ssize_t n = recv_bufs(op->mm, io->fd, &w, 1, 0, NULL, NULL, &trunc);
    if (n < 0 && errno == EAGAIN) return;
    if (n > 0) got = (uint64_t)n;
  }
  struct sockaddr_storage me, peer = io->peer;
  if (address_of(io->s->family == 1 ? io->s : io->bs, io->fd, &me, 1)) memset(&me, 0, sizeof me);
  if (io->s->family != 1) view(io->fd, &peer, 0);
  uint64_t local = io->out + io->recvlen, remote = local + io->llen;
  if (io->llen >= 2) {
    uint16_t n = (uint16_t)addr_out(op->mm, (struct sockaddr *)&me, local, io->llen - 2);
    user_write(op->mm, remote - 2, &n, 2);
  }
  if (io->plen >= 2) {
    uint16_t n = (uint16_t)addr_out(op->mm, (struct sockaddr *)&peer, remote, io->plen - 2);
    user_write(op->mm, remote + io->plen - 2, &n, 2);
  }
  io_end(op, 0, got);
}

// a poll of one socket, overlapped: {timeout, count, exclusive, {handle, events, status}} out as its input was
static void poll_end(nt_op *op, uint32_t bits) {
  afd_io *io = op->data;
  uint32_t v[2] = {bits ? 1 : 0, 0}, e[2] = {bits, bits & EV_FAIL ? io->bs->connect_error : 0};
  user_write(op->mm, io->out, &io->timeout, 8);
  user_write(op->mm, io->out + 8, v, 8);
  if (bits) {
    user_write(op->mm, io->out + 16, &op->id, 8);
    user_write(op->mm, io->out + 24, e, 8);
  }
  io_end(op, 0, bits ? 32 : 16);
}
static void poll_ready(nt_op *op) {
  afd_io *io = op->data;
  uint32_t bits = ready_bits(io->b, io->bs) & io->mask;  // (what was asked for only: a select that did not ask is not told of a failure)
  if (bits || (op->until && nt_now_ms() >= op->until)) poll_end(op, bits);
  else op->rest = nt_now_ms() + 10;  // (readable, but not what was asked for: not looked at all the time)
}
static void polls_closed(const nt_handle *o) {
  for (nt_op *op = polls, *next; op; op = next) {
    next = op->qnext;
    if (((afd_io *)op->data)->b == o) poll_end(op, EV_LOCAL_CLOSE);
  }
}

// a socket's option that is the host's too: the host's level (-1: none) and name
static int host_option(uint32_t level, uint32_t name, int *to) {
  *to = level == 0xffff && name == 8 ? SO_KEEPALIVE : level != 6 ? 0 : name == 1 ? TCP_NODELAY : name == 3 ? TCP_KEEPALIVE
        : name == 0x10 ? TCP_KEEPCNT : name == 0x11 ? TCP_KEEPINTVL : 0;
  return !*to ? -1 : level == 6 ? IPPROTO_TCP : SOL_SOCKET;
}

// NtDeviceIoControlFile on an endpoint (h, event, apc, context, iosb, code, in, in length, out, out length)
static uint32_t ioctl_on(nt_handle *o, afd_t *s, uint64_t *a);
uint32_t nt_afd_ioctl(nt_handle *o, uint64_t *a) {
  afd_t *s = afd_of(o);
  if (!s) return NT_BAD_HANDLE;
  s->refs++;  // (kept while a request waits, the lock given up: another thread may close the handle)
  uint32_t st = ioctl_on(o, s, a);
  put(s);
  return st;
}
static uint32_t ioctl_on(nt_handle *o, afd_t *s, uint64_t *a) {
  uint32_t code = (uint32_t)a[5], fn = (code >> 2) & 0x3ff, inlen = (uint32_t)a[7], outlen = (uint32_t)a[9];
  uint64_t in = a[6], out = a[8];
  if (o->fd < 0 && fn != AFD_CONNECT && fn != AFD_CONNECT_EX) return NT_INVALID;
  if (self->nt->debug > 1) {
    char m[400];
    int l = snprintf(m, sizeof m, "  afd: function %u, %u bytes in, %u out:", fn, inlen, outlen);
    for (uint32_t k = 0; in && k < inlen && k < 112 && l < (int)sizeof m - 12; k += 4) l += snprintf(m + l, sizeof m - (size_t)l, " %08x", nt_u32(in + k));
    fprintf(stderr, "%s\n", m);
  }
  switch (fn) {
    case AFD_BIND: {  // {share mode, SOCKADDR}: the address bound (as the container sees it) out
      if (inlen < 4) return NT_INVALID;
      if (s->family == 1) return unix_bind(s, a);
      struct sockaddr_storage h;
      socklen_t hl = addr_in(in + 4, inlen - 4, &h);
      if (!hl) return NT_INVALID;
      int one = 1, any = h.ss_family == AF_INET ? !((struct sockaddr_in *)&h)->sin_addr.s_addr : IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)&h)->sin6_addr);
      int client = any && !*port_of(&h);  // (Winsock's bind before a connect: net_bind leaves it on the any-address)
      if (nt_u32(in) == 1) setsockopt(o->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);  // AFD_SHARE_REUSE
      // (IPv6's port and IPv4's are bound apart, as Windows has them, but for a dual-stack socket's)
      int dual = s->dual && any && !client && h.ss_family == AF_INET6;
      if (h.ss_family == AF_INET6 && !client && !dual && !IN6_IS_ADDR_V4MAPPED(&((struct sockaddr_in6 *)&h)->sin6_addr)) setsockopt(o->fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
      uint16_t port = ntohs(*port_of(&h));
      if (s->bound) return NT_INVALID;
      if (port && !nt_afd_claim(h.ss_family, (int)s->type, port)) s->claimed = 1, s->port = port;
      else if (port && nt_u32(in) != 1) return sock_status(errno);
      if (dual && s->claimed) {
        if (!nt_afd_claim(AF_INET, (int)s->type, port)) s->claimed = 2;
        else if (nt_u32(in) != 1) {
          int e = errno;
          nt_afd_unclaim(AF_INET6, (int)s->type, port), s->claimed = 0;
          return sock_status(e);
        }
      }
      int64_t r = port ? net_bind(o->fd, &h, hl) : bind_dynamic(o->fd, (int)s->type, client, &h, hl, &s->port);
      if (!r && !port) s->claimed = 1;
      if (r) {
        int e = errno;
        if (s->claimed) nt_afd_unclaim(h.ss_family, (int)s->type, port);
        if (s->claimed > 1) nt_afd_unclaim(AF_INET, (int)s->type, port);
        s->claimed = 0;
        errno = e;
      }
      if (r) return sock_status(r == -99 ? EADDRNOTAVAIL : errno);
      if (client && s->type == 2) net_listening(o->fd);  // (its port known, for answers to be sent to)
      s->bound = 1;
      if (port) s->port = port;  // (one shared, not claimed, too)
      s->hport = net_port(o->fd);
      s->placed = !client;
      struct sockaddr_storage got;
      socklen_t gl = sizeof got;
      getsockname(o->fd, (struct sockaddr *)&got, &gl);
      view(o->fd, &got, 1);
      return done(a, 0, out ? addr_out(self->mm, (struct sockaddr *)&got, out, outlen) : 0);
    }
    case AFD_GET_SOCK_NAME:
    case AFD_GET_PEER_NAME: {
      struct sockaddr_storage h;
      if (fn == AFD_GET_PEER_NAME && s->type == 2 && s->peer.ss_family) h = s->peer;  // (who it is, not where it is on the host now)
      else if (address_of(s, o->fd, &h, fn == AFD_GET_SOCK_NAME)) return sock_status(errno);
      uint32_t n = addr_out(self->mm, (struct sockaddr *)&h, out, outlen);
      return n ? done(a, 0, n) : TOO_SMALL;
    }
    case AFD_START_LISTEN: {  // {use SAN, backlog, delayed acceptance}
      if (s->connected || s->connecting || !s->bound) return NT_INVALID;
      int backlog = inlen >= 8 ? (int)nt_u32(in + 4) : 16;
      if (s->family == 1) return done(a, unix_listen(o, s, backlog), 0);
      if (listen(o->fd, backlog > 0 ? backlog : 16)) return sock_status(errno);
      s->listening = 1;
      net_listening(o->fd);
      return done(a, 0, 0);
    }
    case AFD_CONNECT:
    case AFD_CONNECT_EX: {
      // connect: a 24-byte header, then the address; ConnectEx: flags, then a TRANSPORT_ADDRESS of one TA_ADDRESS
      int extended = fn == AFD_CONNECT_EX;
      if (!in || inlen < (extended ? 26u : 40u)) return NT_INVALID;
      uint32_t offset = extended ? 10 : 24, length = inlen - offset;
      if (extended) {
        length = 2u + (nt_u32(in + 8) & 0xffff);
        if (length > inlen - offset) return NT_INVALID;
      }
      nt_handle *e = o->fd < 0 ? nt_get(nt_u64(in + 16)) : o;  // (AsyncConnectHlp: the socket is in the packet)
      afd_t *ea = afd_of(e);
      if (!ea || e->fd < 0) return NT_BAD_HANDLE;
      if (ea->listening || ea->connecting) return NT_INVALID;
      uint64_t sent = 0;
      if (ea->family == 1) {
        struct unix_name n;
        char file[sizeof n.path + 1];
        if (ea->connected || unix_name_in(in + offset, length, &n, file)) return NT_INVALID;
        int err = unix_connect(e, ea, &n, file);
        ea->connected = !err;
        ea->connect_error = err ? sock_status(err) : 0;
        if (err) return failed(o, a, ea->connect_error);
        goto connected;
      }
      struct sockaddr_storage h;
      socklen_t hl = addr_in(in + offset, length, &h);
      if (!hl) return NT_INVALID;
      int any = h.ss_family == AF_INET ? !((struct sockaddr_in *)&h)->sin_addr.s_addr : IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)&h)->sin6_addr);
      if (any) return failed(o, a, sock_status(EADDRNOTAVAIL));  // (no address to connect to, on Windows)
      if (ea->type == 2 && to_group(&h)) {  // (kept as the peer alone: AFD_SEND sends to the group)
        disconnectx(e->fd, SAE_ASSOCID_ANY, SAE_CONNID_ANY);
        ea->peer = h;
        memset(&ea->peer_at, 0, sizeof ea->peer_at);
        ea->connected = 1;
        return done(a, 0, 0);
      }
      struct sockaddr_storage asked = h;
      int refused = dest_of(e->fd, &h);
      if (refused) {
        ea->connect_error = dest_status(refused);
        return failed(o, a, ea->connect_error);
      }
      int local = h.ss_family == AF_INET ? ntohl(((struct sockaddr_in *)&h)->sin_addr.s_addr) >> 24 == 127
                                         : IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)&h)->sin6_addr);
      int mapped = h.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&((struct sockaddr_in6 *)&h)->sin6_addr) && ((struct sockaddr_in6 *)&h)->sin6_addr.s6_addr[12] == 127;
      // bound at a port of its own, so on the loopback (IPv6's alone): what goes elsewhere goes on a socket the
      // host routes
      if (ea->placed && ea->type == 1 && !ea->connected && !local) {
        int fd = socket(h.ss_family, SOCK_STREAM, ea->protocol);
        if (fd < 0) return sock_status(errno);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        fcntl(fd, F_SETFL, O_NONBLOCK);
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        leave_port(ea);
        close(e->fd);
        e->fd = fd;
        ea->placed = 0;
      }
      int r = connect(e->fd, (struct sockaddr *)&h, hl), err = r ? errno : 0;
      ea->peer.ss_family = 0;
      if (!r && ea->type == 2 && net_dir[0] && (local || mapped)) {
        ea->peer = asked;
        ea->peer_at = h;
        any_to_loopback(&ea->peer);
        own_to_loopback(&ea->peer);
      }
      if (!r || err == EINPROGRESS) { if (net_dir[0]) net_connected(e->fd, &asked, &h); else net_asked(e->fd, 0); }
      if (err == EINPROGRESS && !ea->nonblocking && !(extended && told_later(a))) {  // a blocking socket's: waited for here
        if (nt_wait_fd(e->fd, POLLOUT, -1) < 0) err = errno;
        else {
          socklen_t el = sizeof err;
          if (getsockopt(e->fd, SOL_SOCKET, SO_ERROR, &err, &el)) err = errno;
        }
      }
      // a loopback connect refused is known at once (the host answers it in its kernel): failed here, as on
      // Linux, and not later, where a refusal that comes as the program's select starts is taken for a connection
      // (curl then gives up instead of trying the next address)
      if (err == EINPROGRESS && (local || mapped) && nt_wait_fd(e->fd, POLLOUT, 5) > 0) {
        int se = 0;
        socklen_t el = sizeof se;
        if (!getsockopt(e->fd, SOL_SOCKET, SO_ERROR, &se, &el) && se) err = se;
      }
      if (err == EINPROGRESS) {  // left pending
        nt_op *op = io_new(o, a, ea, NULL);
        if (!op) return NT_NOMEM;
        afd_io *io = op->data;
        if (extended && outlen) {
          io->m = malloc(outlen);
          if (!user_read(self->mm, out, io->m, outlen)) io->total = outlen;
        }
        op->h = e;  // (cancelled as the socket is closed)
        op->events = POLLOUT;
        ea->connecting = 1;
        ea->conn = op;
        nt_op_wait_fd(op, e->fd, connect_ready);
        return PENDING;
      }
      ea->connected = !err;
      ea->connect_error = err ? sock_status(err) : 0;
      if (err) return failed(o, a, sock_status(err));
    connected:
      if (extended && outlen) {  // ConnectEx's first data: the IOCTL's output buffer
        wsabuf b = {out, outlen};
        ssize_t n = send_bufs(e->fd, &b, 1, NULL, 0, 1);
        if (n < 0) return done(a, sock_status(errno), 0);
        sent = (uint64_t)n;
      }
      return done(a, 0, sent);
    }
    case AFD_WAIT_FOR_LISTEN: {  // a connection: accepted now, numbered; out its number and the peer
      struct sockaddr_storage peer;
      if (s->nwaiting == 16) return 0xc000009au;
      int fd = accept_one(o, s, &peer);
      if (fd < 0) return errno == EAGAIN ? NOT_READY : sock_status(errno);
      uint32_t seq = ++s->next_seq;
      s->waiting[s->nwaiting].fd = fd;
      s->waiting[s->nwaiting].peer = peer;
      s->waiting[s->nwaiting++].seq = seq;
      uint32_t n = 0;
      if (s->family != 1) view(fd, &peer, 0);
      if (out && outlen >= 4) { nt_put32(out, seq); n = 4 + addr_out(self->mm, (struct sockaddr *)&peer, out + 4, outlen - 4); }
      return done(a, 0, n);
    }
    case AFD_ACCEPT: {  // {SAN, the number WAIT_FOR_LISTEN gave, the socket to accept into}
      if (inlen < 16) return NT_INVALID;
      uint32_t seq = nt_u32(in + 4);
      nt_handle *b = nt_get(nt_u64(in + 8));
      if (!afd_of(b)) return NT_BAD_HANDLE;
      for (int k = 0; k < s->nwaiting; k++)
        if (s->waiting[k].seq == seq) {
          take(b, s->waiting[k].fd, s, &s->waiting[k].peer);
          s->waiting[k] = s->waiting[--s->nwaiting];
          return done(a, 0, 0);
        }
      return NT_INVALID;
    }
    case AFD_SUPER_ACCEPT: {  // AcceptEx: {SAN, fix alignment, the socket to accept into, receive length, local and
                              // remote address lengths}; out: the data received, then the two address slots
      if (inlen < 28) return NT_INVALID;
      nt_handle *b = nt_get(nt_u64(in + 8));
      if (!afd_of(b)) return NT_BAD_HANDLE;
      uint32_t recvlen = nt_u32(in + 16), llen = nt_u32(in + 20), plen = nt_u32(in + 24);
      if (!out || outlen < (uint64_t)recvlen + llen + plen) return TOO_SMALL;
      if (!s->listening) return NT_INVALID;
      nt_op *op = io_new(o, a, s, b);
      if (!op) return NT_NOMEM;
      afd_io *io = op->data;
      io->out = out, io->recvlen = recvlen, io->llen = llen, io->plen = plen;
      return io_start(op, o->fd, POLLIN, accept_ready);
    }
    case AFD_RECV:
    case AFD_RECV_DATAGRAM:
    case AFD_SEND:
    case AFD_SEND_DATAGRAM:
    case AFD_RECV_MESSAGE:
    case AFD_SEND_MESSAGE: {
      // {WSABUFs, count, AFD flags, TDI flags (0x80: peek)}; a datagram's receive then the address's place and
      // its length's; a datagram's send the address (a TDI connection information's). WSARecvMsg's: the address's place,
      // its length's, the control data's, its length's, the flags'; WSASendMsg's: the address, its length, control data
      if (!in || inlen < 16) return NT_INVALID;
      uint64_t total;
      uint32_t count = nt_u32(in + 8), afdflags = nt_u32(in + 12);
      if (!count || count > MAX_BUFS) return NT_INVALID;
      wsabuf b[count];
      if (bufs_of(nt_u64(in), count, b, &total)) return NT_INVALID;
      int block = !(afdflags & 4) && (!s->nonblocking || (afdflags & 2));  // (AFD_NO_FAST_IO, AFD_OVERLAPPED)
      int message = fn == AFD_RECV_MESSAGE || fn == AFD_SEND_MESSAGE;
      if (message && inlen < 64) return NT_INVALID;
      if (fn == AFD_SEND || fn == AFD_SEND_DATAGRAM || fn == AFD_SEND_MESSAGE) {
        struct sockaddr_storage to;
        socklen_t tl = 0;
        if (fn == AFD_SEND_DATAGRAM) {
          // TDI_CONNECTION_INFORMATION's RemoteAddressLength and RemoteAddress: a SOCKADDR by its length (seen from
          // ltsc2025's mswsock), else a TRANSPORT_ADDRESS (count, then TA_ADDRESS: length, type, the address), its
          // type and address a SOCKADDR's family and the rest
          uint64_t ta = inlen >= 104 ? nt_u64(in + 96) : 0;
          uint32_t tn = ta ? nt_u32(in + 88) : 0;
          if (!ta) return NT_INVALID;
          if (tn == 16 || tn == 28) tl = addr_in(ta, tn, &to);
          else if (nt_u32(ta) >= 1) tl = addr_in(ta + 6, 2u + (nt_u32(ta + 4) & 0xffff), &to);
          if (!tl) return NT_INVALID;
          any_to_loopback(&to);
        } else if (fn == AFD_SEND_MESSAGE && nt_u64(in + 24)) {
          if (!(tl = addr_in(nt_u64(in + 24), nt_u32(in + 32), &to))) return NT_INVALID;
          any_to_loopback(&to);
        } else if (s->type == 2 && s->peer.ss_family && to_group(&s->peer)) {
          to = s->peer;
          tl = to.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        }
        if (tl && to_group(&to)) {  // (told as sent, whoever is there; and to the Mac's network, where the container may)
          if (total > 65507) return failed(o, a, 0xc0000206u);  // STATUS_INVALID_BUFFER_SIZE
          uint8_t m[65536];
          for (uint32_t k = 0; k < count; k++) if (b[k].len && user_read(self->mm, b[k].addr, m, b[k].len)) return NT_FAULT;
          group_send(o->fd, &to, tl, b, count);
          if (!net_kept_in() && !dest_of(o->fd, &to)) send_bufs(o->fd, b, count, (struct sockaddr *)&to, tl, 0);
          return done(a, 0, total);
        }
        if (tl) {
          int e = dest_of(o->fd, &to);
          if (e == -ENETUNREACH_L) return failed(o, a, dest_status(e));
        }
        if (!tl && s->peer.ss_family) {
          int e = find_peer(o->fd, s);
          if (e) return failed(o, a, dest_status(e));
        }
        if (s->type == 1 && (afdflags & 2) && told_later(a)) {  // (what the host takes now is done now)
          int room = 0, used = 0;
          socklen_t l = sizeof room;
          if (nt_op_find(o, send_ready) || getsockopt(o->fd, SOL_SOCKET, SO_SNDBUF, &room, &l) || ioctl(o->fd, TIOCOUTQ, &used) ||
              total > (uint64_t)(room > used ? room - used : 0))
            return send_later(o, s, a, b, count, total);
        }
        ssize_t n = send_bufs(o->fd, b, count, tl ? (struct sockaddr *)&to : NULL, tl, block);
        // (a datagram refused before: told by the host at the next one, by Windows at a receive only)
        if (n < 0 && s->type == 2 && errno == ECONNREFUSED) n = send_bufs(o->fd, b, count, tl ? (struct sockaddr *)&to : NULL, tl, block);
        if (n < 0 && s->type == 2 && errno == ECONNREFUSED) n = (ssize_t)total;
        if (n < 0) return errno == EAGAIN ? NOT_READY : failed(o, a, errno == EMSGSIZE ? 0xc0000206u : sock_status(errno));  // (STATUS_INVALID_BUFFER_SIZE)
        return done(a, 0, (uint64_t)n);
      }
      uint64_t from = 0, fromlen = 0, control = fn == AFD_RECV_MESSAGE ? nt_u64(in + 48) : 0, msgflags = fn == AFD_RECV_MESSAGE ? nt_u64(in + 56) : 0;
      uint32_t room = 0;
      if (fn != AFD_RECV && s->family != 1) {
        if (inlen < 40) return NT_INVALID;
        from = nt_u64(in + 24);
        fromlen = nt_u64(in + 32);
        room = from && fromlen ? nt_u32(fromlen) : 0;
      }
      int flags = (nt_u32(in + 12 + 4) & 0x80) ? MSG_PEEK : 0;
      // (a blocking one with an event is waited for by Winsock, which cancels it at SO_RCVTIMEO's end)
      int later = ((afdflags & 2) && told_later(a)) || (block && a[1] && !a[2]), queued = later && nt_op_find(o, recv_ready);
      for (;;) {
        struct sockaddr_storage peer;
        socklen_t pl = sizeof peer;
        int trunc = 0;
        ssize_t n = -1;
        errno = EAGAIN;
        if (!queued) n = recv_bufs(self->mm, o->fd, b, count, flags, from ? &peer : NULL, &pl, &trunc);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN && later) {
          nt_op *op = io_new(o, a, s, NULL);
          if (!op) return NT_NOMEM;
          afd_io *io = op->data;
          io->bufs = malloc(count * sizeof *b);
          memcpy(io->bufs, b, count * sizeof *b);
          io->count = count, io->flags = flags, io->from = from, io->fromlen = fromlen, io->room = room;
          io->control = control, io->msgflags = msgflags;
          nt_op_wait_fd(op, o->fd, recv_ready);
          return PENDING;
        }
        if (n < 0 && errno == EAGAIN && block) {
          if (nt_wait_fd(o->fd, POLLIN, -1) < 0) return done(a, sock_status(errno), 0);
          continue;
        }
        if (n < 0) return errno == EAGAIN ? NOT_READY : done(a, sock_status(errno), 0);
        if (from) view(o->fd, &peer, 0);
        if (from) nt_put32(fromlen, addr_out(self->mm, (struct sockaddr *)&peer, from, room));
        message_out(self->mm, control, msgflags, trunc);
        return done(a, trunc ? 0x80000005u : 0, (uint64_t)n);
      }
    }
    case AFD_TRANSMIT_FILE: {  // {offset, length (0: to its end), bytes at a time, file, head, its length, tail, its length, flags}
      if (!in || inlen < 64) return NT_INVALID;
      if (s->type != 1 || !s->connected) return failed(o, a, sock_status(ENOTCONN));
      uint64_t off = nt_u64(in), len = nt_u64(in + 8), fh = nt_u64(in + 24);
      uint32_t nhead = nt_u32(in + 40), ntail = nt_u32(in + 56), flags = nt_u32(in + 60);
      if (flags & 2) return 0xc00000bbu;  // (TF_REUSE_SOCKET: not done)
      nt_handle *f = fh ? nt_get(fh) : NULL;
      struct stat st;
      if (fh && (!f || f->kind != NT_FILE || nt_afd_is(f) || f->dir || f->link || f->fd < 0 || fstat(f->fd, &st))) return NT_BAD_HANDLE;
      nt_op *op = io_new(o, a, s, NULL);
      if (!op) return NT_NOMEM;
      afd_io *io = op->data;
      io->flags = (int)flags;
      if (f) {
        uint64_t end = f->base ? f->len : (uint64_t)st.st_size;
        if ((int64_t)off < 0) off = f->pos;
        io->fleft = off >= end ? 0 : len && len < end - off ? len : end - off;
        io->foff = f->base + off;
        io->file = fcntl(f->fd, F_DUPFD_CLOEXEC, 0);
        if (io->file < 0) { io_end(op, 0xc000009au, 0); return PENDING; }
      }
      if (nhead) {
        io->m = malloc(nhead);
        io->total = nhead;
      }
      if (ntail) {
        io->tail = malloc(ntail);
        io->ntail = ntail;
      }
      if ((nhead && (!io->m || user_read(self->mm, nt_u64(in + 32), io->m, nhead))) || (ntail && (!io->tail || user_read(self->mm, nt_u64(in + 48), io->tail, ntail)))) {
        io_end(op, NT_FAULT, 0);
        return PENDING;
      }
      return io_start(op, o->fd, POLLOUT, send_ready);
    }
    case AFD_SELECT: {  // select: {timeout, count, exclusive, then {handle, events, status} each}; out the same, those ready
      if (inlen < 16 || outlen < 16) return NT_INVALID;
      int64_t timeout = (int64_t)nt_u64(in);
      uint32_t count = nt_u32(in + 8);
      if (!count || count > (inlen - 16) / 16 || count > (outlen - 16) / 16 || count > 64) return NT_INVALID;
      struct { uint64_t h; uint32_t mask; } want[64];
      for (uint32_t k = 0; k < count; k++) want[k] = (typeof(want[0])){nt_u64(in + 16 + 16 * k), nt_u32(in + 16 + 16 * k + 8)};
      int ms = timeout_ms(timeout);
      nt_handle *one = count == 1 && !a[2] && (a[1] || a[3]) ? nt_get(want[0].h) : NULL;
      if (one && (!afd_of(one) || one->fd < 0)) return NT_BAD_HANDLE;
      if (one) {
        if (nt_u32(in + 12) & 0xff)  // (exclusive: the others of the socket end, nothing told)
          for (nt_op *op = polls, *next; op; op = next) {
            next = op->qnext;
            if (((afd_io *)op->data)->b == one) poll_end(op, 0);
          }
        nt_op *op = io_new(o, a, NULL, one);
        if (!op) return NT_NOMEM;
        afd_io *io = op->data;
        io->out = out, io->mask = want[0].mask, io->timeout = timeout;
        op->id = want[0].h;
        op->qnext = polls;
        polls = op;
        op->until = ms < 0 ? 0 : nt_now_ms() + (uint64_t)ms;
        op->events = (short)((io->mask & (EV_READ | EV_CLOSE | EV_RESET | EV_ACCEPT) ? POLLIN : 0) | (io->mask & (EV_WRITE | EV_CONNECT | EV_FAIL) ? POLLOUT : 0));
        nt_op_wait_fd(op, one->fd, poll_ready);
        poll_ready(op);
        return PENDING;
      }
      uint64_t until = nt_system_time() + (ms < 0 ? 0 : (uint64_t)ms * 10000);
      for (;;) {
        uint32_t ready = 0;
        for (uint32_t k = 0; k < count; k++) {
          nt_handle *t = nt_get(want[k].h);
          afd_t *ta = afd_of(t);
          if (!ta || t->fd < 0) { if (!ready && k == 0) return NT_BAD_HANDLE; continue; }
          uint32_t bits = ready_bits(t, ta) & want[k].mask;
          if (!bits) continue;
          uint64_t d = out + 16 + 16 * ready++;
          nt_put64(d, want[k].h);
          nt_put32(d + 8, bits);
          nt_put32(d + 12, bits & EV_FAIL ? ta->connect_error : 0);
        }
        if (ready || !ms || (ms > 0 && nt_system_time() >= until)) {
          nt_put64(out, (uint64_t)timeout);
          nt_put32(out + 8, ready);
          nt_put32(out + 12, 0);
          return done(a, 0, 16 + 16 * ready);
        }
        // (none yet: the host's poll on them all, for what is left of the time)
        struct pollfd p[64];
        int np = 0;
        for (uint32_t k = 0; k < count; k++) {
          nt_handle *t = nt_get(want[k].h);
          if (afd_of(t) && t->fd >= 0) p[np++] = (struct pollfd){t->fd, (short)((want[k].mask & (EV_WRITE | EV_CONNECT | EV_FAIL)) ? POLLOUT : 0) | POLLIN, 0};
        }
        int left = ms < 0 ? -1 : (int)((until - nt_system_time()) / 10000);
        if (ms > 0 && left <= 0) left = 0;
        nt_unlock_rest();
        int pr = poll(p, (nfds_t)np, left < 0 || left > 200 ? 200 : left);
        nt_lock();
        if (pr < 0 && errno != EINTR) return sock_status(errno);
      }
    }
    case AFD_EVENT_SELECT: {  // WSAEventSelect: {event, mask}; the event set when one of them is there (looked at
                              // when the event is waited on: nt_afd_events)
      if (inlen < 12) return NT_INVALID;
      s->event = nt_u64(in);
      s->mask = nt_u32(in + 8);
      if (nt_get(s->event)) nt_get(s->event)->hflags |= 4, nt_wait_changed(nt_get(s->event)->sync);  // (marked: only its waits look at the sockets)
      s->pending = 0;
      return done(a, 0, 0);
    }
    case AFD_ENUM_NETWORK_EVENTS: {  // out: what happened (mask), then a status for each event bit
      if (outlen < 56) return TOO_SMALL;
      uint32_t bits = ready_bits(o, s) & s->mask, q[14] = {bits};
      if (bits & EV_FAIL) q[1 + 8] = s->connect_error;
      if (user_write(self->mm, out, q, 56)) return NT_FAULT;
      uint64_t h = inlen >= 8 ? nt_u64(in) : in;
      nt_handle *e = h ? nt_get(h) : NULL;
      nt_event_set(e, 0);
      return done(a, 0, 56);
    }
    case AFD_DISCONNECT: {  // {how: 1 sending, 2 receiving, 4 all of it, at once (a reset), 8 a datagram socket's peer}
      if (inlen < 4) return NT_INVALID;
      uint32_t how = nt_u32(in);
      if (how == 8 && s->type == 2) {  // (a datagram socket's peer taken off it)
        disconnectx(o->fd, SAE_ASSOCID_ANY, SAE_CONNID_ANY);
        s->peer.ss_family = 0;
        s->connected = 0;
        return done(a, 0, 0);
      }
      if (!(how & 7) || (how & ~7u)) return 0xc00000bbu;
      if (how & 4) {  // (the host's reset is sent as the socket is closed)
        struct linger l = {1, 0};
        setsockopt(o->fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
        return done(a, 0, 0);
      }
      if (shutdown(o->fd, how == 1 ? SHUT_WR : how == 2 ? SHUT_RD : SHUT_RDWR)) return sock_status(errno);
      return done(a, 0, 0);
    }
    case AFD_DISCONNECT_EX:
      if (!in || inlen < 4 || s->type != 1) return NT_INVALID;
      if (nt_u32(in)) return 0xc00000bbu;  // (TF_REUSE_SOCKET: not done)
      if (shutdown(o->fd, SHUT_RDWR)) return sock_status(errno);
      s->connected = 0;
      return done(a, 0, 0);
    case AFD_SET_CONTEXT:
      if (inlen > 65536) return NT_INVALID;
      free(s->context);
      s->context = malloc(inlen + 1);
      if (inlen && user_read(self->mm, in, s->context, inlen)) return NT_FAULT;
      s->ncontext = inlen;
      return done(a, 0, 0);
    case AFD_GET_CONTEXT: {
      uint32_t n = s->ncontext < outlen ? s->ncontext : outlen;
      if (n && user_write(self->mm, out, s->context, n)) return NT_FAULT;
      return done(a, 0, n);
    }
    case AFD_QUERY_RECEIVE_INFO: {
      int bytes = 0;
      if (!out || outlen < 8) return TOO_SMALL;
      if (ioctl(o->fd, FIONREAD, &bytes)) return sock_status(errno);
      nt_put32(out, (uint32_t)bytes);
      nt_put32(out + 4, 0);
      return done(a, 0, 8);
    }
    case AFD_GET_TDI_HANDLES:  // the transport's own objects, which there are none of
      if (outlen < 16) return TOO_SMALL;
      nt_put64(out, 0);
      nt_put64(out + 8, 0);
      return done(a, 0, 16);
    case AFD_GET_INFO:
    case AFD_SET_INFO: {  // AFD_INFO: class, padding, a value (2: nonblocking; 6, 7: the window sizes)
      uint32_t cls = inlen >= 4 ? nt_u32(in) : 0;
      if (fn == AFD_SET_INFO) {
        if (cls == 2 && inlen >= 9) {
          uint8_t v = 0;
          user_read(self->mm, in + 8, &v, 1);
          s->nonblocking = v != 0;
        }
        if ((cls == 6 || cls == 7) && inlen >= 12) {
          int v = (int)nt_u32(in + 8);
          if (v > 0) setsockopt(o->fd, SOL_SOCKET, cls == 6 ? SO_RCVBUF : SO_SNDBUF, &v, sizeof v);
        }
        return done(a, 0, 0);
      }
      if (outlen < 16) return TOO_SMALL;
      int v = 0;
      socklen_t vl = sizeof v;
      if (cls == 6) getsockopt(o->fd, SOL_SOCKET, SO_RCVBUF, &v, &vl);
      if (cls == 7) getsockopt(o->fd, SOL_SOCKET, SO_SNDBUF, &v, &vl);
      if (cls == 2) v = s->nonblocking;
      uint32_t q[4] = {cls, 0, (uint32_t)v, 0};
      user_write(self->mm, out, q, 16);
      return done(a, 0, 16);
    }
    case 45:  // a notification the real system leaves pending (observed): pending
      return done(a, PENDING, 0);
    case AFD_TRANSPORT_OPTION:  // {1 to set one, 2 to get it (out), 3 an IOCTL; its level, its name, ?, the value, its length}: taken
      if (inlen >= 12 && nt_u32(in) <= 2) {
        int name, level = host_option(nt_u32(in + 4), nt_u32(in + 8), &name), v = 0;
        if (level >= 0 && nt_u32(in) == 1 && inlen >= 28) {
          uint32_t len = nt_u32(in + 24);
          if (!len || user_read(self->mm, nt_u64(in + 16), &v, len < 4 ? len : 4)) return NT_FAULT;
          setsockopt(o->fd, level, name, &v, sizeof v);
        }
        socklen_t vl = sizeof v;
        if (level >= 0 && nt_u32(in) == 2 && out && outlen && !getsockopt(o->fd, level, name, &v, &vl)) {
          if (level == SOL_SOCKET || name == TCP_NODELAY) v = v != 0;
          uint32_t n = outlen < 4 ? outlen : 4;
          return user_write(self->mm, out, &v, n) ? NT_FAULT : done(a, 0, n);
        }
      }
      if (inlen >= 28 && nt_u32(in) == 1 && nt_u32(in + 4) == 41 && nt_u32(in + 8) == 27 && nt_u32(in + 24) >= 4 && nt_u64(in + 16))  // IPV6_V6ONLY
        s->dual = !nt_u32(nt_u64(in + 16));
      if (inlen >= 28 && nt_u32(in) == 1 && !nt_u32(in + 4) && nt_u64(in + 16)) {  // IPPROTO_IP
        uint32_t name = nt_u32(in + 8), len = nt_u32(in + 24), group = nt_u32(nt_u64(in + 16)), source = nt_u32(nt_u64(in + 16) + 4);
        if (name == 11 && len) s->no_loop = !(group & 0xff);  // IP_MULTICAST_LOOP
        // IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP {group, interface}; IP_ADD_SOURCE_MEMBERSHIP, IP_DROP_SOURCE_MEMBERSHIP
        // {group, source, interface}
        uint32_t st = name == 12 && len >= 8 ? group_join(s, group, 0) : name == 13 && len >= 8 ? group_leave(s, group, 0)
                      : name == 15 && len >= 12 ? group_join(s, group, source) : name == 16 && len >= 12 ? group_leave(s, group, source) : 0;
        if (st) return st;
      }
      return done(a, 0, 0);
  }
  if (self->nt->debug) {
    char m[400];
    int l = snprintf(m, sizeof m, "  afd: IOCTL %#x (function %u): %u bytes in, %u out:", code, fn, inlen, outlen);
    for (uint32_t k = 0; in && k < inlen && k < 112 && l < (int)sizeof m - 12; k += 4) l += snprintf(m + l, sizeof m - (size_t)l, " %08x", nt_u32(in + k));
    fprintf(stderr, "%s\n", m);
  }
  return 0xc0000010u;  // STATUS_INVALID_DEVICE_REQUEST
}

// a WSAEventSelect's event, waited on: set if one of its sockets has what it asked for (within ms)
int nt_afd_event_ready(uint64_t event, int ms) {
  nt_handle *e = nt_get(event);
  if (!e || !(e->hflags & 4)) return 0;  // (no socket's: the handles not looked through)
  struct pollfd p[64];
  int np = 0;
  for (unsigned i = 0; i < sizeof self->nt->handles / sizeof *self->nt->handles; i++) {
    nt_handle *o = &self->nt->handles[i];
    afd_t *s = afd_of(o);
    if (!s || !s->mask || s->event != event || o->fd < 0) continue;
    if (ready_bits(o, s) & s->mask) return 1;
    if (np < 64) p[np++] = (struct pollfd){o->fd, (short)(POLLIN | ((s->mask & (EV_WRITE | EV_CONNECT)) ? POLLOUT : 0)), 0};
  }
  if (!np || !ms) return 0;
  nt_unlock_rest();
  poll(p, (nfds_t)np, ms);
  nt_lock();
  for (unsigned i = 0; i < sizeof self->nt->handles / sizeof *self->nt->handles; i++) {
    nt_handle *o = &self->nt->handles[i];
    afd_t *s = afd_of(o);
    if (s && s->mask && s->event == event && o->fd >= 0 && (ready_bits(o, s) & s->mask)) return 1;
  }
  return 0;
}

// The ancillary function driver, \Device\Afd: Winsock's sockets as mswsock.dll makes them (adapted from the
// arm64 Windows engine zake's afd.c). A socket is a file of \Device\Afd\Endpoint, opened with an "AfdOpenPacketXX"
// extended attribute that says its family, type and protocol; what is done with it is asked as IOCTLs on it.
// Each endpoint here is a host socket, the handle's descriptor. A request is done when it is asked: one that
// would wait on a blocking socket waits for the host socket (a select for its timeout), the NT lock given up
// meanwhile, and only a nonblocking socket's connect is left pending, for a select, an event or the completion
// port to find done.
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

typedef struct afd {
  int refs;
  uint32_t family, type, protocol, flags;
  uint8_t *context;  // what mswsock keeps with the socket (IOCTL_AFD_SET_CONTEXT), as given
  uint32_t ncontext;
  int bound, claimed;  // claimed: its port is in the table below
  uint16_t port;
  int hport;   // the host's (net_port)
  int placed;  // placed: at an address or a port of the program's choosing, so on the Mac's loopback
  int listening, connecting, connected, nonblocking;
  uint32_t connect_error;
  struct sockaddr_storage peer, peer_at;  // a connected datagram socket's peer on the virtual network (ss_family 0: none), and
                                          // where on the host it is connected to
  struct { int fd; uint32_t seq; } waiting[16];  // a listener's connections accepted, for IOCTL_AFD_ACCEPT
  int nwaiting;
  uint32_t next_seq;
  uint64_t event;  // WSAEventSelect's event (a handle), its mask, what it has told of
  uint32_t mask, pending;
  struct { int fd; uint64_t iosb, event, apc, key; void *port; } req;  // a connect left pending (fd -1: none)
} afd_t;

static uint32_t sock_status(int e);
static afd_t *going[64];  // the sockets whose connects are pending
static int ngoing;

enum { AFD_BIND = 0, AFD_CONNECT = 1, AFD_START_LISTEN = 2, AFD_WAIT_FOR_LISTEN = 3, AFD_ACCEPT = 4, AFD_RECV = 5, AFD_RECV_DATAGRAM = 6,
       AFD_SEND = 7, AFD_SEND_DATAGRAM = 8, AFD_SELECT = 9, AFD_DISCONNECT = 10, AFD_GET_SOCK_NAME = 11, AFD_QUERY_RECEIVE_INFO = 12,
       AFD_GET_TDI_HANDLES = 13, AFD_SET_INFO = 14, AFD_GET_PEER_NAME = 15, AFD_GET_CONTEXT = 16, AFD_SET_CONTEXT = 17, AFD_GET_INFO = 30,
       AFD_SUPER_ACCEPT = 32, AFD_EVENT_SELECT = 33, AFD_ENUM_NETWORK_EVENTS = 34, AFD_CONNECT_EX = 49, AFD_DISCONNECT_EX = 50 };
enum { EV_READ = 1, EV_WRITE = 4, EV_CLOSE = 8, EV_RESET = 16, EV_CONNECT = 64, EV_ACCEPT = 128, EV_FAIL = 256 };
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
// a socket's address (local) or its peer's, as the container has it: where a socket of the container's is on the
// Mac's loopback, the port and address it was bound or connected at. The container's own is told as the loopback,
// as it has no other interface (nt/net.c)
static void own_to_loopback(struct sockaddr_storage *h) {
  if (h->ss_family == AF_INET && net_my_ip() && ((struct sockaddr_in *)h)->sin_addr.s_addr == htonl(net_my_ip()))
    ((struct sockaddr_in *)h)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}
static void view(int fd, struct sockaddr_storage *h, int local) {
  net_view(fd, h, local);
  if (!local) own_to_loopback(h);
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
// and back: the bytes written (16 or 28), 0 if there is no room
static uint32_t addr_out(const struct sockaddr *h, uint64_t g, uint32_t room) {
  uint8_t b[28] = {0};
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
  }
  if (n && user_write(self->mm, g, b, n)) return 0;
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
void nt_afd_release(nt_handle *o) { put(afd_of(o)); }
static void put(afd_t *a) {
  if (!a || --a->refs > 0) return;
  for (int k = 0; k < a->nwaiting; k++) close(a->waiting[k].fd);
  leave_port(a);
  if (a->claimed) nt_afd_unclaim(a->family == 23 ? AF_INET6 : AF_INET, (int)a->type, a->port);
  for (int k = 0; k < ngoing; k++) if (going[k] == a) going[k--] = going[--ngoing];
  free(a->context);
  free(a);
}

// NtCreateFile(\Device\Afd\Endpoint, ..., EA buffer, EA length): the endpoint, with what the open packet says
// (FILE_FULL_EA_INFORMATION: next, flags, name length, value length, name, value: endpoint flags, group,
// family, type, protocol)
uint32_t nt_afd_open(const char *name, uint64_t hp, uint64_t io, uint64_t ea, uint32_t ealen) {
  afd_t *a = calloc(1, sizeof *a);
  a->refs = 1;
  a->req.fd = -1;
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
  int fam = a->family == 23 ? AF_INET6 : a->family == 2 ? AF_INET : -1;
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
made:;
  uint64_t h = nt_new(NT_FILE, fd < 0 ? name : "\\Device\\Afd\\Endpoint", fd);
  if (!h) { free(a); return 0xc000009au; }
  nt_get(h)->data = a;
  nt_put64(hp, h);
  nt_iosb(io, 0, 1);
  return 0;
}

// the WSABUFs ({length, pointer}, count of them) of a request, as one host buffer
typedef struct { uint64_t addr; uint32_t len; } wsabuf;
static int bufs_of(uint64_t at, uint32_t count, wsabuf *b, uint64_t *total) {
  if (!at || !count || count > 64) return -1;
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
static ssize_t recv_bufs(int fd, const wsabuf *b, uint32_t count, int flags, struct sockaddr_storage *from, socklen_t *fl, int *trunc) {
  uint64_t total = 0;
  for (uint32_t k = 0; k < count; k++) total += b[k].len;
  uint8_t *m = malloc(total + 1);
  struct iovec iov = {m, total};
  struct msghdr h = {.msg_iov = &iov, .msg_iovlen = 1, .msg_name = from, .msg_namelen = from ? *fl : 0};
  ssize_t r = recvmsg(fd, &h, flags);
  if (r > 0) {
    uint64_t at = 0;
    for (uint32_t k = 0; k < count && at < (uint64_t)r; k++) {
      uint32_t n = (uint64_t)r - at < b[k].len ? (uint32_t)((uint64_t)r - at) : b[k].len;
      if (n && user_write(self->mm, b[k].addr, m + at, n)) { free(m); errno = EFAULT; return -1; }
      at += n;
    }
  }
  if (from) *fl = h.msg_namelen;
  *trunc = (h.msg_flags & MSG_TRUNC) != 0;
  free(m);
  return r;
}

// a nonblocking connect done when its socket is writable (within ms): 1 if it is done; its pending request then
// completed (the iosb, the event, a packet for the port)
static int connect_done(afd_t *a, int fd, int ms) {
  if (!a->connecting) return 1;
  int r = nt_wait_fd(fd, POLLOUT, ms);
  if (r <= 0) return 0;
  int e = 0;
  socklen_t el = sizeof e;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el)) e = errno;
  a->connecting = 0;
  a->connected = !e;
  a->connect_error = e ? sock_status(e) : 0;
  if (a->req.fd >= 0) {
    if (self->nt->debug > 1) fprintf(stderr, "  afd: connect done, errno %d, status %#x\n", e, a->connect_error);
    nt_iosb(a->req.iosb, a->connect_error, 0);
    nt_handle *ev = a->req.event ? nt_get(a->req.event & ~1ull) : NULL;
    nt_event_set(ev, 1);
    if (a->req.port && a->req.apc) nt_port_post(a->req.port, a->req.key, a->req.apc, a->connect_error, 0);
    a->req.fd = -1;
  }
  for (int k = 0; k < ngoing; k++) if (going[k] == a) going[k--] = going[--ngoing];
  return 1;
}
// the pending connects looked at (a wait on a completion port)
void nt_afd_poll(void) {
  for (int k = ngoing - 1; k >= 0; k--) if (k < ngoing && going[k]->req.fd >= 0) connect_done(going[k], going[k]->req.fd, 0);
}

// what a socket is ready for, as AFD's event bits
static uint32_t ready_bits(nt_handle *o, afd_t *a, int ms) {
  if (!connect_done(a, o->fd, ms)) return 0;
  if (a->connect_error) return EV_FAIL;
  uint32_t bits = a->connected ? EV_CONNECT : 0;
  int r = nt_wait_fd(o->fd, POLLIN | POLLOUT, ms);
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

static uint32_t done(uint64_t *a, uint32_t st, uint64_t info) {
  nt_iosb(a[4], st, info);
  if (st != PENDING && a[1]) {
    nt_handle *e = nt_get(a[1] & ~1ull);
    nt_event_set(e, 1);
  }
  return st;
}

// a connection a listener accepted: its descriptor (-1, errno)
static int accept_one(nt_handle *o, afd_t *a, struct sockaddr_storage *peer) {
  socklen_t pl = sizeof *peer;
  for (;;) {
    int fd = accept(o->fd, (struct sockaddr *)peer, &pl);
    if (fd >= 0) {
      fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
      fcntl(fd, F_SETFD, FD_CLOEXEC);
      int one = 1;
      setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
      return fd;
    }
    if (errno == EINTR) continue;
    if (errno != EAGAIN || a->nonblocking) return -1;
    if (nt_wait_fd(o->fd, POLLIN, -1) < 0) return -1;
  }
}

// a connected datagram socket about to send: its peer's port may be another socket's than as it was connected (none
// held it, or the one that did closed), so connected to the one that holds it now, or to nobody. net_dest's result
static int find_peer(int fd, afd_t *s) {
  struct sockaddr_storage h = s->peer, asked = h;
  socklen_t hl = h.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
  any_to_loopback(&h);
  int refused = net_dest(fd, &h);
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

// a connected socket put in an endpoint another opened (AFD_ACCEPT, SUPER_ACCEPT)
static void take(nt_handle *b, int fd) {
  if (afd_of(b)) leave_port(afd_of(b));
  if (b->fd >= 0) close(b->fd);
  b->fd = fd;
  b->path[0] = 0;
  strlcpy(b->path, "\\Device\\Afd\\Endpoint", sizeof b->path);
  afd_t *ba = b->data;
  if (ba) ba->connected = 1;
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
      struct sockaddr_storage h;
      socklen_t hl = addr_in(in + 4, inlen - 4, &h);
      if (!hl) return NT_INVALID;
      int one = 1, any = h.ss_family == AF_INET ? !((struct sockaddr_in *)&h)->sin_addr.s_addr : IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)&h)->sin6_addr);
      int client = any && !*port_of(&h);  // (Winsock's bind before a connect: net_bind leaves it on the any-address)
      if (nt_u32(in) == 1) setsockopt(o->fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);  // AFD_SHARE_REUSE
      // (IPv6's port and IPv4's are bound apart, as Windows has them)
      if (h.ss_family == AF_INET6 && !client && !IN6_IS_ADDR_V4MAPPED(&((struct sockaddr_in6 *)&h)->sin6_addr)) setsockopt(o->fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
      uint16_t port = ntohs(*port_of(&h));
      if (s->bound) return NT_INVALID;
      if (port && !nt_afd_claim(h.ss_family, (int)s->type, port)) s->claimed = 1, s->port = port;
      else if (port && nt_u32(in) != 1) return sock_status(errno);
      int64_t r = port ? net_bind(o->fd, &h, hl) : bind_dynamic(o->fd, (int)s->type, client, &h, hl, &s->port);
      if (!r && !port) s->claimed = 1;
      if (r && s->claimed) nt_afd_unclaim(h.ss_family, (int)s->type, port), s->claimed = 0;
      if (r) return sock_status(r == -99 ? EADDRNOTAVAIL : errno);
      if (client && s->type == 2) net_listening(o->fd);  // (its port known, for answers to be sent to)
      s->bound = 1;
      s->hport = net_port(o->fd);
      s->placed = !client;
      struct sockaddr_storage got;
      socklen_t gl = sizeof got;
      getsockname(o->fd, (struct sockaddr *)&got, &gl);
      view(o->fd, &got, 1);
      return done(a, 0, out ? addr_out((struct sockaddr *)&got, out, outlen) : 0);
    }
    case AFD_GET_SOCK_NAME:
    case AFD_GET_PEER_NAME: {
      struct sockaddr_storage h;
      socklen_t hl = sizeof h;
      if ((fn == AFD_GET_SOCK_NAME ? getsockname : getpeername)(o->fd, (struct sockaddr *)&h, &hl)) return sock_status(errno);
      if (fn == AFD_GET_PEER_NAME && s->type == 2 && s->peer.ss_family) h = s->peer;  // (who it is, not where it is on the host now)
      else view(o->fd, &h, fn == AFD_GET_SOCK_NAME);
      uint32_t n = addr_out((struct sockaddr *)&h, out, outlen);
      return n ? done(a, 0, n) : TOO_SMALL;
    }
    case AFD_START_LISTEN: {  // {use SAN, backlog, delayed acceptance}
      if (s->connected || s->connecting || !s->bound) return NT_INVALID;
      int backlog = inlen >= 8 ? (int)nt_u32(in + 4) : 16;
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
      struct sockaddr_storage h;
      socklen_t hl = addr_in(in + offset, length, &h);
      if (!hl) return NT_INVALID;
      if (ea->listening || ea->connecting) return NT_INVALID;
      struct sockaddr_storage asked = h;
      any_to_loopback(&h);
      int refused = net_dest(e->fd, &h);
      if (refused) {
        ea->connect_error = dest_status(refused);
        return done(a, ea->connect_error, 0);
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
      if (err == EINPROGRESS && !ea->nonblocking) {  // a blocking socket's: waited for here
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
      if (err == EINPROGRESS) {  // a nonblocking socket's: a select finds it done
        ea->connecting = 1;
        ea->req.fd = e->fd;
        ea->req.iosb = a[4];
        ea->req.event = a[1];
        ea->req.apc = a[3];
        ea->req.port = a[1] & 1 ? NULL : o->port;  // (an event with bit 0 set: no packet)
        ea->req.key = o->key;
        if (ngoing < 64) going[ngoing++] = ea;
        return done(a, PENDING, 0);
      }
      ea->connected = !err;
      ea->connect_error = err ? sock_status(err) : 0;
      if (err) return done(a, sock_status(err), 0);
      uint64_t sent = 0;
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
      s->waiting[s->nwaiting++].seq = seq;
      uint32_t n = 0;
      view(fd, &peer, 0);
      if (out && outlen >= 4) { nt_put32(out, seq); n = 4 + addr_out((struct sockaddr *)&peer, out + 4, outlen - 4); }
      return done(a, 0, n);
    }
    case AFD_ACCEPT: {  // {SAN, the number WAIT_FOR_LISTEN gave, the socket to accept into}
      if (inlen < 16) return NT_INVALID;
      uint32_t seq = nt_u32(in + 4);
      nt_handle *b = nt_get(nt_u64(in + 8));
      if (!afd_of(b)) return NT_BAD_HANDLE;
      for (int k = 0; k < s->nwaiting; k++)
        if (s->waiting[k].seq == seq) {
          take(b, s->waiting[k].fd);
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
      struct sockaddr_storage peer, me;
      int fd = accept_one(o, s, &peer);
      if (fd < 0) return done(a, sock_status(errno), 0);
      take(b, fd);
      socklen_t ml = sizeof me;
      getsockname(fd, (struct sockaddr *)&me, &ml);
      view(fd, &me, 1);
      view(fd, &peer, 0);
      uint64_t got = 0;
      if (recvlen && out) {  // (the first data, waited for)
        wsabuf w = {out, recvlen};
        int trunc;
        if (nt_wait_fd(fd, POLLIN, -1) > 0) {
          ssize_t n = recv_bufs(fd, &w, 1, 0, NULL, NULL, &trunc);
          if (n > 0) got = (uint64_t)n;
        }
      }
      if (out && outlen >= (uint64_t)recvlen + llen + plen) {
        uint64_t local = out + recvlen, remote = local + llen;
        if (llen >= 2) nt_put16(remote - 2, (uint16_t)addr_out((struct sockaddr *)&me, local, llen - 2));
        if (plen >= 2) nt_put16(remote + plen - 2, (uint16_t)addr_out((struct sockaddr *)&peer, remote, plen - 2));
      }
      return done(a, 0, got);
    }
    case AFD_RECV:
    case AFD_RECV_DATAGRAM:
    case AFD_SEND:
    case AFD_SEND_DATAGRAM: {
      // {WSABUFs, count, AFD flags, TDI flags (0x80: peek)}; a datagram's receive then the address's place and
      // its length's; a datagram's send the address (a TDI connection information's)
      if (!in || inlen < 16) return NT_INVALID;
      wsabuf b[64];
      uint64_t total;
      uint32_t count = nt_u32(in + 8), afdflags = nt_u32(in + 12);
      if (bufs_of(nt_u64(in), count, b, &total)) return NT_INVALID;
      int block = !(afdflags & 4) && (!s->nonblocking || (afdflags & 2));  // (AFD_NO_FAST_IO, AFD_OVERLAPPED)
      if (fn == AFD_SEND || fn == AFD_SEND_DATAGRAM) {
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
          int e = net_dest(o->fd, &to);
          if (e == -ENETUNREACH_L) return done(a, dest_status(e), 0);
        }
        if (!tl && s->peer.ss_family) {
          int e = find_peer(o->fd, s);
          if (e) return done(a, dest_status(e), 0);
        }
        ssize_t n = send_bufs(o->fd, b, count, tl ? (struct sockaddr *)&to : NULL, tl, block);
        if (n < 0) return errno == EAGAIN ? NOT_READY : done(a, sock_status(errno), 0);
        return done(a, 0, (uint64_t)n);
      }
      uint64_t from = 0, fromlen = 0;
      uint32_t room = 0;
      if (fn == AFD_RECV_DATAGRAM) {
        if (inlen < 40) return NT_INVALID;
        from = nt_u64(in + 24);
        fromlen = nt_u64(in + 32);
        room = from && fromlen ? nt_u32(fromlen) : 0;
      }
      int flags = (nt_u32(in + 12 + 4) & 0x80) ? MSG_PEEK : 0;
      for (;;) {
        struct sockaddr_storage peer;
        socklen_t pl = sizeof peer;
        int trunc = 0;
        ssize_t n = recv_bufs(o->fd, b, count, flags, from ? &peer : NULL, &pl, &trunc);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN && block) {
          if (nt_wait_fd(o->fd, POLLIN, -1) < 0) return done(a, sock_status(errno), 0);
          continue;
        }
        if (n < 0) return errno == EAGAIN ? NOT_READY : done(a, sock_status(errno), 0);
        if (from) view(o->fd, &peer, 0);
        if (from) nt_put32(fromlen, addr_out((struct sockaddr *)&peer, from, room));
        return done(a, trunc ? 0x80000005u : 0, (uint64_t)n);
      }
    }
    case AFD_SELECT: {  // select: {timeout, count, exclusive, then {handle, events, status} each}; out the same, those ready
      if (inlen < 16 || outlen < 16) return NT_INVALID;
      int64_t timeout = (int64_t)nt_u64(in);
      uint32_t count = nt_u32(in + 8);
      if (!count || count > (inlen - 16) / 16 || count > (outlen - 16) / 16 || count > 64) return NT_INVALID;
      struct { uint64_t h; uint32_t mask; } want[64];
      for (uint32_t k = 0; k < count; k++) want[k] = (typeof(want[0])){nt_u64(in + 16 + 16 * k), nt_u32(in + 16 + 16 * k + 8)};
      int ms = timeout_ms(timeout);
      uint64_t until = nt_system_time() + (ms < 0 ? 0 : (uint64_t)ms * 10000);
      for (;;) {
        uint32_t ready = 0;
        for (uint32_t k = 0; k < count; k++) {
          nt_handle *t = nt_get(want[k].h);
          afd_t *ta = afd_of(t);
          if (!ta || t->fd < 0) { if (!ready && k == 0) return NT_BAD_HANDLE; continue; }
          uint32_t bits = ready_bits(t, ta, 0) & (want[k].mask | EV_FAIL);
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
      uint32_t bits = ready_bits(o, s, 0) & s->mask, q[14] = {bits};
      if (bits & EV_FAIL) q[1 + 8] = s->connect_error;
      if (user_write(self->mm, out, q, 56)) return NT_FAULT;
      uint64_t h = inlen >= 8 ? nt_u64(in) : in;
      nt_handle *e = h ? nt_get(h) : NULL;
      nt_event_set(e, 0);
      return done(a, 0, 56);
    }
    case AFD_DISCONNECT: {  // {how: 1 sending, 2 receiving}
      if (inlen < 4) return NT_INVALID;
      uint32_t how = nt_u32(in);
      if (!(how & 3) || (how & ~3u)) return 0xc00000bbu;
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
    case 47:  // a transport option or IOCTL: taken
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
    if (ready_bits(o, s, 0) & s->mask) return 1;
    if (np < 64) p[np++] = (struct pollfd){o->fd, (short)(POLLIN | ((s->mask & (EV_WRITE | EV_CONNECT)) ? POLLOUT : 0)), 0};
  }
  if (!np || !ms) return 0;
  nt_unlock_rest();
  poll(p, (nfds_t)np, ms);
  nt_lock();
  for (unsigned i = 0; i < sizeof self->nt->handles / sizeof *self->nt->handles; i++) {
    nt_handle *o = &self->nt->handles[i];
    afd_t *s = afd_of(o);
    if (s && s->mask && s->event == event && o->fd >= 0 && (ready_bits(o, s, 0) & s->mask)) return 1;
  }
  return 0;
}

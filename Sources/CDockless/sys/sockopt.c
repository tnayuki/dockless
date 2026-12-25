// Socket options as Linux 6.8 answers them. Each option Linux has is one of: Darwin's own under its number
// (the value turned where they differ), one kept here and read back as set (what Darwin has no knob for and
// a program only reads back), one worked out (SO_PROTOCOL, TCP_INFO), or one refused as a kernel without it
// refuses it (ENOPROTOOPT: never taken and ignored where a program would go on as if it worked). One Linux
// has not: ENOPROTOOPT, set or get.
// What is kept is the socket's, under its host fd (a guest dup shares the fd, as Linux shares the socket;
// a host dup copies it), dropped as the fd closes.
#include "sys.h"
#include <net/if.h>
// Darwin's RFC 3542 numbers (its headers give the older ones unless asked)
#define D_IPV6_RECVPKTINFO 61
#define D_IPV6_PKTINFO 46
#define D_IPV6_RECVHOPLIMIT 37
#define D_IPV6_RECVTCLASS 35
#define D_IPV6_TCLASS 36
#define D_IPV6_DONTFRAG 62

enum { B = 1, I = 2 };  // a value kept: a bool (read back 0 or 1) or an int
static const struct { int16_t lv, o; int32_t def; uint8_t kind; } kept[] = {
    {1, 1, 0, B}, {1, 11, 0, B}, {1, 12, 0, I}, {1, 34, 0, B}, {1, 36, 0, I}, {1, 40, 0, B}, {1, 41, 0, B},
    {1, 43, 0, B}, {1, 44, 0, B}, {1, 45, 0, B}, {1, 46, 0, I}, {1, 49, -1, I}, {1, 69, 0, B}, {1, 70, 8, I},
    {1, 72, 0, I}, {1, 75, 0, B}, {1, 77, 0, B},
    {0, 6, 0, B}, {0, 7, 0, B}, {0, 10, 1, I}, {0, 11, 0, B}, {0, 15, 0, B}, {0, 18, 0, B}, {0, 19, 0, B},
    {0, 20, 0, B}, {0, 21, 0, I}, {0, 23, 0, B}, {0, 24, 0, B}, {0, 25, 0, B}, {0, 26, 0, B}, {0, 49, 1, B},
    {41, 23, 1, I}, {41, 24, 0, I}, {41, 25, 0, B}, {41, 29, 1, B}, {41, 74, 0, B}, {41, 75, 0, B}, {41, 77, 0, B},
    {41, 78, 0, B},
    {6, 3, 0, B}, {6, 7, 6, I}, {6, 8, 0, I}, {6, 9, 0, I}, {6, 10, 0, I}, {6, 12, 1, I}, {6, 16, 0, B},
    {6, 17, 0, B}, {6, 18, 0, I}, {6, 23, 0, I}, {6, 27, 0, I}, {6, 30, 0, I}, {6, 34, 0, I}, {6, 36, 0, B},
    {6, 37, 0, I},
    {17, 101, 0, B}, {17, 102, 0, B},
    {270, -1, 0, I},  // SOL_NETLINK's, any (NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK, ...: asked of a route socket)
};
#define NKEPT (int)(sizeof kept / sizeof *kept)

struct sox {
  uint64_t have;  // kept[k] set
  int32_t v[NKEPT];
  int16_t fam, type, proto;  // Linux's, as the socket was made (fam 0: not known)
  uint8_t ts;                // the timestamps asked for: SO_TIMESTAMP{,NS}{,_NEW}'s number, 0 none
  uint8_t icmp6f_set;
  uint8_t listening;         // listen took it (SO_ACCEPTCONN: Darwin's answers no getsockopt)
  uint8_t mapped;            // IPV6_ADDRFORM: guest AF_INET, live host connection still AF_INET6
  struct sockaddr_in bound4; // the guest's explicit bind, before net_bind chose its host port
  uint64_t cookie, pacing;
  char cong[16], dev[16];
  uint32_t icmp6f[8];
  uint32_t mgroup[20], mif[20];  // each with its interface (the guest's index)
                             // the IPv4 groups a stream socket joined (Darwin has none for one)
  uint8_t nmgroup;
};
static struct sox **sox;
static int nsox;
static pthread_mutex_t sox_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t cookies;

// (sox_mu held) fd's, made if asked
static struct sox *sx(int fd, int make) {
  if (fd < 0 || fd >= (1 << 20)) return NULL;
  if (fd >= nsox) {
    if (!make) return NULL;
    int n = nsox ? nsox : 64;
    while (n <= fd) n *= 2;
    struct sox **g = realloc(sox, n * sizeof *g);
    if (!g) return NULL;
    memset(g + nsox, 0, (n - nsox) * sizeof *g);
    sox = g; nsox = n;
  }
  if (!sox[fd] && make) {
    sox[fd] = calloc(1, sizeof **sox);
    if (sox[fd]) for (int k = 0; k < NKEPT; k++) sox[fd]->v[k] = kept[k].def;
  }
  return sox[fd];
}
void so_forget(int fd) {
  pthread_mutex_lock(&sox_mu);
  if (fd >= 0 && fd < nsox && sox[fd]) { free(sox[fd]); sox[fd] = NULL; }
  pthread_mutex_unlock(&sox_mu);
  net_count_closed(fd);
}
// a new socket: what it is, as Linux names it (and nothing kept of one the number was before)
void so_new(int fd, int fam, int type, int proto) {
  pthread_mutex_lock(&sox_mu);
  if (fd >= 0 && fd < nsox && sox[fd]) { free(sox[fd]); sox[fd] = NULL; }
  // (protocol 0: the family's own for the type, as Linux names it)
  if (!proto && (fam == 2 || fam == 10)) proto = type == 1 ? 6 : type == 2 ? 17 : 0;
  struct sox *s = sx(fd, 1);
  if (s) { s->fam = (int16_t)fam; s->type = (int16_t)type; s->proto = (int16_t)proto; }
  pthread_mutex_unlock(&sox_mu);
  net_count_new(fd, fam, type, proto);
  // TCP's keepalive probes: Linux's 9 (Darwin's 8; the idle time and interval are the same)
  if ((fam == 2 || fam == 10) && type == 1) { int n = 9; setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &n, sizeof n); }
}
// a new unix stream's buffers: Linux's 208 KiB (Darwin's 8, which a program that writes more before it reads waits on
// for ever); a connection accepted has its listener's. (Not so_new's: a socket SCM_RIGHTS brought keeps its own,
// which may say it is a SEQPACKET one)
void so_unix_room(int fd, int fam, int type) {
  if (fam != 1 || type != 1) return;
  int n = 212992;
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n);
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &n, sizeof n);
}
void so_listening(int fd) {
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 1);
  if (s) s->listening = 1;
  pthread_mutex_unlock(&sox_mu);
}
static int listening(int fd) {
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  int l = s && s->listening;
  pthread_mutex_unlock(&sox_mu);
  return l;
}
// an accepted connection: its listener's family, type and protocol
void so_accepted(int listener, int fd) {
  pthread_mutex_lock(&sox_mu);
  struct sox *l = sx(listener, 0);
  int16_t f = l ? l->fam : 0, t = l ? l->type : 0, p = l ? l->proto : 0;
  pthread_mutex_unlock(&sox_mu);
  if (f) so_new(fd, f, t, p); else so_forget(fd);
}
// a host dup of from: the same socket, so the same options
void so_copy(int from, int to) {
  if (from == to) return;
  pthread_mutex_lock(&sox_mu);
  struct sox *a = sx(from, 0);
  if (to >= 0 && to < nsox && sox[to]) { free(sox[to]); sox[to] = NULL; }
  if (a) { struct sox *b = sx(to, 1); a = sx(from, 0); if (b && a) *b = *a; }
  pthread_mutex_unlock(&sox_mu);
  net_count_copy(from, to);
}

// what the socket is: Linux's family, type and protocol; 'T' TCP, 'U' UDP, 'u' unix, 'n' netlink, 'o' other
struct sk { int fam, type, proto, kind; };
static int sk_of(int fd, struct sk *k) {
  struct stat st;
  if (fstat(fd, &st)) return -9;
  if (!S_ISSOCK(st.st_mode)) return -88;
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  int known = s && s->fam;
  if (known) { k->fam = s->fam; k->type = s->type; k->proto = s->proto; }
  pthread_mutex_unlock(&sox_mu);
  if (!known) {
    int type = 0; socklen_t tl = sizeof type;
    struct sockaddr_storage ss; socklen_t sl = sizeof ss;
    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl);
    if (getsockname(fd, (struct sockaddr *)&ss, &sl)) ss.ss_family = AF_UNSPEC;
    k->fam = nnl && nl_index(fd) >= 0 ? 16 : ss.ss_family == AF_INET6 ? 10 : ss.ss_family;
    k->type = k->fam == 16 ? 3 : type;
    k->proto = k->fam == 2 || k->fam == 10 ? (type == SOCK_STREAM ? 6 : type == SOCK_DGRAM ? 17 : 0) : 0;
  }
  k->kind = k->fam == 1 ? 'u' : k->fam == 16 ? 'n'
          : (k->fam == 2 || k->fam == 10) && k->type == 1 && (k->proto == 6 || !k->proto) ? 'T'
          : (k->fam == 2 || k->fam == 10) && k->type == 2 && (k->proto == 17 || !k->proto) ? 'U' : 'o';
  return 0;
}
// A hole in the input of a datagram or a SEQPACKET send must not turn it into a shorter record.
int sys_record_socket(int fd) {
  if (sp_is(fd)) return 1;
  struct sk k;
  return !sk_of(fd, &k) && k.type != SOCK_STREAM;
}
// a socket come by SCM_RIGHTS: what it is, noted (so_unix's)
void so_note(int fd) {
  struct sk k;
  if (sk_of(fd, &k)) return;
  so_new(fd, k.fam, k.type, k.proto);
  net_count_passed(fd);
}
// whether fd is a unix socket this engine made, accepted or was sent
int so_unix(int fd) {
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  int u = s && s->fam == 1;
  pthread_mutex_unlock(&sox_mu);
  return u;
}
int so_ts(int fd) {
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  int t = s ? s->ts : 0;
  pthread_mutex_unlock(&sox_mu);
  return t;
}
static int kept_ix(int lv, int o) {
  for (int k = 0; k < NKEPT; k++) if (kept[k].lv == lv && (kept[k].o == o || kept[k].o == -1)) return k;
  return -1;
}
static int32_t kept_get(int fd, int k) {
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  int32_t v = s ? s->v[k] : kept[k].def;
  pthread_mutex_unlock(&sox_mu);
  return v;
}
static int64_t kept_set(int fd, int k, int32_t v) {
  if ((kept[k].kind == B ? v != 0 : v) != kept[k].def) unsupported_note(U_SOCKOPT_KEPT, kept[k].lv, kept[k].o);  // (taken, not applied)
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 1);
  if (s) { s->v[k] = kept[k].kind == B ? v != 0 : v; s->have |= 1ull << (k & 63); }
  pthread_mutex_unlock(&sox_mu);
  return s ? 0 : -12;
}
int so_kept(int fd, int lv, int o) { int k = kept_ix(lv, o); return k < 0 ? 0 : kept_get(fd, k); }

// an int read back as Linux writes it: as many of its bytes as asked (SOL_SOCKET's, TCP's), or for IP's a
// byte alone if fewer than four are asked and it fits one
static int64_t put_int(void *v, uint32_t *len, int x, int ip) {
  if ((int32_t)*len < 0) return -22;
  if (ip && *len < 4 && *len > 0 && x >= 0 && x <= 255) { *(uint8_t *)v = (uint8_t)x; *len = 1; return 0; }
  uint32_t n = *len < 4 ? *len : 4;
  memcpy(v, &x, n);
  *len = n;
  return 0;
}
static int ival(const void *v, uint32_t len) {
  int x = 0;
  if (len >= 4) memcpy(&x, v, 4);
  else if (len >= 1) x = *(const uint8_t *)v;
  return x;
}
static int cap(int n) { return ids_cap(n); }

// interfaces: the guest's lo (1) is the Mac's lo0; eth0 (2), whatever the Mac routes by
static unsigned if_g2h(unsigned g) { return g == 1 ? if_nametoindex("lo0") : 0; }
static unsigned if_h2g(unsigned h) { return !h ? 0 : h == if_nametoindex("lo0") ? 1 : 2; }
static struct in_addr addr_g2h(struct in_addr a) {  // (eth0's address is the container's, not the Mac's: any)
  if ((ntohl(a.s_addr) >> 24) != 127) a.s_addr = htonl(INADDR_ANY);
  return a;
}
// a Linux sockaddr_storage at p into Darwin's at q (the family's two bytes to its length and family)
static void ss_g2h(const uint8_t *p, uint8_t *q) {
  memcpy(q, p, 128);
  uint16_t fam;
  memcpy(&fam, p, 2);
  q[1] = fam == 10 ? AF_INET6 : (uint8_t)fam;
  q[0] = fam == 10 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
}

static int64_t darwin_set(int fd, int lv, int o, const void *v, socklen_t n) { return R(setsockopt(fd, lv, o, v, n)); }
static int64_t darwin_int_get(int fd, int lv, int o, void *v, uint32_t *len, int ip) {
  int x = 0; socklen_t n = sizeof x;
  int64_t r = R(getsockopt(fd, lv, o, &x, &n));
  if (r) return r;
  if (n == 1) x = *(uint8_t *)&x;
  return put_int(v, len, x, ip);
}

// Linux's TCP_DEFER_ACCEPT, kept as its count of SYN-ACK retransmissions (1 s, doubling to 120 s)
static int secs_to_retrans(int s) {
  int res = 0, t = 1, period = 1;
  if (s > 0) { res = 1; while (s > period && res < 255) { res++; t <<= 1; if (t > 120) t = 120; period += t; } }
  return res;
}
static int retrans_to_secs(int n) {
  int t = 1, period = 0;
  if (n > 0) { period = t; while (--n) { t <<= 1; if (t > 120) t = 120; period += t; } }
  return period;
}

static int64_t mtu_get(int fd, void *v, uint32_t *len, int ip) {
  struct sockaddr_storage ss; socklen_t sl = sizeof ss;
  if (getpeername(fd, (struct sockaddr *)&ss, &sl)) return -107;  // ENOTCONN
  int lo = ss.ss_family == AF_INET ? (ntohl(((struct sockaddr_in *)&ss)->sin_addr.s_addr) >> 24) == 127
                                   : IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)&ss)->sin6_addr);
  return put_int(v, len, lo ? 65536 : 1500, ip);
}

// TCP_INFO: Linux's struct tcp_info (6.8: 248 bytes) from Darwin's TCP_CONNECTION_INFO
static int64_t tcp_info(int fd, void *v, uint32_t *len) {
  uint8_t o[248] = {0};
  struct tcp_connection_info ci = {0};
  socklen_t n = sizeof ci;
  int acc = listening(fd);
  static const uint8_t st[] = {7, 10, 2, 3, 1, 8, 4, 11, 9, 5, 6};  // Darwin's TCPS_* to Linux's
  if (acc) o[0] = 10;
  else if (!getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &ci, &n)) {
    o[0] = ci.tcpi_state < sizeof st ? st[ci.tcpi_state] : 7;
    o[5] = (ci.tcpi_options & TCPCI_OPT_TIMESTAMPS ? 1 : 0) | (ci.tcpi_options & TCPCI_OPT_SACK ? 2 : 0) |
           (ci.tcpi_options & TCPCI_OPT_WSCALE ? 4 : 0) | (ci.tcpi_options & TCPCI_OPT_ECN ? 8 : 0);
    o[6] = (uint8_t)((ci.tcpi_snd_wscale & 15) | (ci.tcpi_rcv_wscale << 4));
    uint32_t mss = ci.tcpi_maxseg ? ci.tcpi_maxseg : 536;
    uint32_t u[] = {ci.tcpi_rto * 1000, 40000, mss, mss};  // rto, ato, snd_mss, rcv_mss
    memcpy(o + 8, u, sizeof u);
    uint32_t pm = 1500, rtt = ci.tcpi_srtt * 1000, var = ci.tcpi_rttvar * 1000;
    uint32_t ssth = ci.tcpi_snd_ssthresh / mss, cwnd = ci.tcpi_snd_cwnd / mss;
    memcpy(o + 60, &pm, 4); memcpy(o + 68, &rtt, 4); memcpy(o + 72, &var, 4);
    memcpy(o + 76, &ssth, 4); memcpy(o + 80, &cwnd, 4); memcpy(o + 84, &mss, 4);
    uint32_t reord = 3, retr = (uint32_t)ci.tcpi_txretransmitpackets;
    memcpy(o + 88, &reord, 4); memcpy(o + 100, &retr, 4);
    uint64_t acked = ci.tcpi_txbytes > ci.tcpi_snd_sbbytes ? ci.tcpi_txbytes - ci.tcpi_snd_sbbytes : 0;
    memcpy(o + 120, &acked, 8); memcpy(o + 128, &ci.tcpi_rxbytes, 8);
    uint32_t so = (uint32_t)ci.tcpi_txpackets, si = (uint32_t)ci.tcpi_rxpackets;
    memcpy(o + 136, &so, 4); memcpy(o + 140, &si, 4);
    uint32_t mrtt = ci.tcpi_rttcur * 1000;
    memcpy(o + 148, &mrtt, 4); memcpy(o + 152, &si, 4); memcpy(o + 156, &so, 4);
    memcpy(o + 200, &ci.tcpi_txbytes, 8); memcpy(o + 208, &ci.tcpi_txretransmitbytes, 8);
    memcpy(o + 228, &ci.tcpi_snd_wnd, 4); memcpy(o + 232, &ci.tcpi_rcv_wnd, 4);
  } else o[0] = 7;  // TCP_CLOSE
  if ((int32_t)*len < 0) return -22;
  uint32_t m = *len < sizeof o ? *len : sizeof o;
  memcpy(v, o, m);
  *len = m;
  return 0;
}

static int64_t timeo_set(int fd, int dopt, const void *v, uint32_t len, int narrow) {
  if (len < (narrow ? 8 : 16)) return -22;
  int64_t t[2];
  if (narrow) {
    int32_t in[2]; memcpy(in, v, 8);
    t[0] = in[0]; t[1] = in[1];
  } else memcpy(t, v, 16);
  if (t[1] < 0 || t[1] >= 1000000) return -33;  // EDOM
  struct timeval tv = {t[0] < 0 ? 0 : t[0], (int)t[1]};
  if (t[0] < 0) tv.tv_usec = 1;  // (Linux's: a negative one returns at once)
  return darwin_set(fd, SOL_SOCKET, dopt, &tv, sizeof tv);
}
static int64_t timeo_get(int fd, int dopt, void *v, uint32_t *len, int narrow) {
  struct timeval tv; socklen_t n = sizeof tv;
  int64_t r = R(getsockopt(fd, SOL_SOCKET, dopt, &tv, &n));
  if (r) return r;
  if ((int32_t)*len < 0) return -22;
  int64_t t[2] = {tv.tv_sec, tv.tv_usec};
  int32_t old[2] = {(int32_t)tv.tv_sec, tv.tv_usec};
  uint32_t size = narrow ? sizeof old : sizeof t;
  uint32_t m = *len < size ? *len : size;
  memcpy(v, narrow ? (void *)old : (void *)t, m);
  *len = m;
  return 0;
}

// a stream socket's membership of an IPv4 group, which Linux keeps and no segment ever uses: at most 20
// (igmp_max_memberships), its own, not those a listener's accepted sockets have
// on the interface asked for by index, else by its address, else the one routed by (eth0): ENODEV one not there
static int64_t stream_group(int fd, uint32_t group, int ifx, uint32_t addr, int join) {
  if ((ntohl(group) >> 28) != 14) return -22;
  uint32_t ip = net_my_ip();
  addr = ntohl(addr);
  if (!ifx) ifx = !addr ? (ip ? 2 : 1) : (addr >> 24) == 127 ? 1 : ip && addr == ip ? 2 : -1;
  if (ifx < 1 || ifx > (ip ? 2 : 1)) return -19;
  int64_t r = join ? 0 : -99;
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 1);
  int k = 0;
  while (s && k < s->nmgroup && (s->mgroup[k] != group || s->mif[k] != (uint32_t)ifx)) k++;
  if (!s) r = -12;
  else if (join) {
    if (k < s->nmgroup) r = -98;
    else if (k == 20) r = -105;
    else { s->mif[s->nmgroup] = (uint32_t)ifx; s->mgroup[s->nmgroup++] = group; }
  } else if (k < s->nmgroup) { s->nmgroup--; s->mgroup[k] = s->mgroup[s->nmgroup]; s->mif[k] = s->mif[s->nmgroup]; r = 0; }
  pthread_mutex_unlock(&sox_mu);
  return r;
}
// group_req and group_source_req (Linux: 8-aligned, 136 and 264 bytes) as Darwin's (4-packed, 132 and 260)
// (an i386 caller's: 4-aligned, 132 and 260)
static int64_t mcast_set(int fd, int lv, int o, const void *v, uint32_t len, int stream) {
  static const int d[] = {80, 84, 85, 81, 82, 83};  // JOIN, BLOCK, UNBLOCK, LEAVE, JOIN_SOURCE, LEAVE_SOURCE
  int src = o == 43 || o == 44 || o == 46 || o == 47;
  uint32_t at = sys_x86 == X86_32 ? 4 : 8;
  if (len < at + (src ? 256u : 128u)) return -22;
  uint8_t q[260] = {0};
  uint32_t ifx, gifx;
  memcpy(&gifx, v, 4);
  ifx = if_g2h(gifx);
  memcpy(q, &ifx, 4);
  ss_g2h((const uint8_t *)v + at, q + 4);
  if (src) ss_g2h((const uint8_t *)v + at + 128, q + 132);
  if (stream && lv == 0 && (o == 42 || o == 45)) {
    uint32_t g;
    memcpy(&g, (const uint8_t *)v + at + 4, 4);
    return *((const uint16_t *)v + at / 2) == 2 ? stream_group(fd, g, (int)gifx, 0, o == 42) : -22;
  }
  return darwin_set(fd, lv == 41 ? IPPROTO_IPV6 : IPPROTO_IP, d[o - 42], q, src ? 260 : 132);
}

static int64_t sol_socket(int set, int fd, struct sk *k, int o, void *v, uint32_t len, uint32_t *lenp) {
  int x = set ? ival(v, len) : 0;
  int ix = kept_ix(1, o);
  if (set && o != 25 && len < 4) return -22;
  switch (o) {
    case 30: return set ? -92 : put_int(v, lenp, listening(fd), 0);  // SO_ACCEPTCONN
    case 2: case 5: case 6: case 9: case 10: case 15: case 18: {  // Darwin's own (its flags read back as Linux's 0 or 1)
      static const int16_t map[] = {[2] = SO_REUSEADDR, [5] = SO_DONTROUTE, [6] = SO_BROADCAST, [9] = SO_KEEPALIVE,
                                    [10] = SO_OOBINLINE, [15] = SO_REUSEPORT, [18] = SO_RCVLOWAT};
      if (set && o == 18) { x = x < 0 ? INT_MAX : x ? x : 1; return darwin_set(fd, SOL_SOCKET, map[o], &x, 4); }
      if (set) { x = x != 0; return darwin_set(fd, SOL_SOCKET, map[o], &x, 4); }
      int y = 0; socklen_t n = sizeof y;
      int64_t r = R(getsockopt(fd, SOL_SOCKET, map[o], &y, &n));
      return r ? r : put_int(v, lenp, o == 18 ? y : y != 0, 0);
    }
    case 7: case 8: case 32: case 33: {  // SO_SNDBUF, SO_RCVBUF (and FORCE: CAP_NET_ADMIN's)
      int d = o == 7 || o == 32 ? SO_SNDBUF : SO_RCVBUF;
      if (!set) return o > 8 ? -92 : darwin_int_get(fd, SOL_SOCKET, d, v, lenp, 0);
      if (o > 8 && !cap(12)) return -1;
      if (x < 1024) x = 1024;
      int64_t r;
      while ((r = darwin_set(fd, SOL_SOCKET, d, &x, 4)) && x > 4096) x /= 2;  // (Linux caps it at its maximum, never refuses)
      if (!r && d == SO_RCVBUF) sp_rcvbuf(fd);  // never the size that marks a SEQPACKET socket (seqpacket.c)
      return r;
    }
    case 3: case 4: {  // SO_TYPE, SO_ERROR
      if (set) return -92;
      if (o == 3 && (k->fam == 16 || (k->fam == 2 && k->type == 3 && k->proto == IPPROTO_ICMP)))
        return put_int(v, lenp, k->type, 0);
      int e = 0; socklen_t n = sizeof e;
      int64_t r = R(getsockopt(fd, SOL_SOCKET, o == 3 ? SO_TYPE : SO_ERROR, &e, &n));
      if (r) return r;
      return put_int(v, lenp, o == 4 && e ? lerr(e) : e, 0);
    }
    case 13: {  // SO_LINGER: seconds (Darwin's SO_LINGER counts ticks)
      if (set) { if (len < 8) return -22; return darwin_set(fd, SOL_SOCKET, SO_LINGER_SEC, v, 8); }
      struct linger l; socklen_t n = sizeof l;
      int64_t r = R(getsockopt(fd, SOL_SOCKET, SO_LINGER_SEC, &l, &n));
      if (r) return r;
      if ((int32_t)*lenp < 0) return -22;
      uint32_t m = *lenp < 8 ? *lenp : 8;
      memcpy(v, &l, m); *lenp = m;
      return 0;
    }
    case 20: case 21: case 66: case 67: {  // SO_RCVTIMEO, SO_SNDTIMEO (old and new: the same on arm64)
      int d = o == 20 || o == 66 ? SO_RCVTIMEO : SO_SNDTIMEO;
      int narrow = sys_x86 == X86_32 && (o == 20 || o == 21);
      return set ? timeo_set(fd, d, v, len, narrow) : timeo_get(fd, d, v, lenp, narrow);
    }
    case 29: case 35: case 63: case 64: {  // SO_TIMESTAMP{,NS}{,_NEW}: Darwin's SO_TIMESTAMP, its cmsg turned (sys/socket.c)
      if (!set) return put_int(v, lenp, so_ts(fd) == o, 0);
      int on = x != 0;
      int64_t r = darwin_set(fd, SOL_SOCKET, SO_TIMESTAMP, &on, 4);
      if (r) return r;
      pthread_mutex_lock(&sox_mu);
      struct sox *s = sx(fd, 1);
      if (s) s->ts = on ? (uint8_t)o : 0;
      pthread_mutex_unlock(&sox_mu);
      return 0;
    }
    // what a program cannot set, but reads
    case 38: return set ? -92 : put_int(v, lenp, k->proto, 0);  // SO_PROTOCOL
    case 39: return set ? -92 : put_int(v, lenp, k->fam, 0);    // SO_DOMAIN
    case 19: return set ? -92 : put_int(v, lenp, 1, 0);         // SO_SNDLOWAT
    case 48: return set ? -92 : put_int(v, lenp, 64, 0);        // SO_BPF_EXTENSIONS: BPF_MAXINSNS's
    case 56: return set ? -92 : put_int(v, lenp, 0, 0);         // SO_INCOMING_NAPI_ID
    case 57: {  // SO_COOKIE: the socket's own number
      if (set) return -92;
      if (*lenp < 8) return -22;
      pthread_mutex_lock(&sox_mu);
      struct sox *s = sx(fd, 1);
      uint64_t c = s ? (s->cookie ? s->cookie : (s->cookie = ++cookies + 0x1000)) : 0;
      pthread_mutex_unlock(&sox_mu);
      memcpy(v, &c, 8); *lenp = 8;
      return 0;
    }
    case 28: {  // SO_PEERNAME
      if (set) return -92;
      struct sockaddr_storage ss; socklen_t sl = sizeof ss;
      if (getpeername(fd, (struct sockaddr *)&ss, &sl)) return -107;
      uint8_t out[sizeof ss]; uint32_t ol = sizeof out;
      sockaddr_d2l(&ss, sl, out, &ol);
      if (ol > *lenp) return -22;
      memcpy(v, out, ol); *lenp = ol;
      return 0;
    }
    case 25: case 62: {  // SO_BINDTODEVICE, SO_BINDTOIFINDEX: kept by name (the guest's lo and eth0)
      pthread_mutex_lock(&sox_mu);
      struct sox *s = sx(fd, set);
      char cur[16] = {0};
      if (s) memcpy(cur, s->dev, 16);
      pthread_mutex_unlock(&sox_mu);
      if (!set) {
        if (o == 62) return put_int(v, lenp, !cur[0] ? 0 : !strcmp(cur, "lo") ? 1 : 2, 0);
        if (!cur[0]) { *lenp = 0; return 0; }
        if (*lenp < 16) return -22;
        size_t n = strlen(cur) + 1;
        memcpy(v, cur, n); *lenp = (uint32_t)n;
        return 0;
      }
      if (!cap(13)) return -1;
      char name[16] = {0};
      if (o == 62) {
        if (len < 4) return -22;
        if (x && x != 1 && x != 2) return -19;
        strcpy(name, x == 1 ? "lo" : x == 2 ? "eth0" : "");
      } else memcpy(name, v, len < 15 ? len : 15);
      if (name[0] && strcmp(name, "lo") && strcmp(name, "eth0")) return -19;  // ENODEV
      pthread_mutex_lock(&sox_mu);
      s = sx(fd, 1);
      if (s) memcpy(s->dev, name, 16);
      pthread_mutex_unlock(&sox_mu);
      return 0;
    }
    case 47: {  // SO_MAX_PACING_RATE: a u64 (or its low half)
      pthread_mutex_lock(&sox_mu);
      struct sox *s = sx(fd, set);
      uint64_t cur = s && s->pacing ? s->pacing : ~0ull;
      if (set && s) { uint64_t n = 0; if (len >= 8) memcpy(&n, v, 8); else { uint32_t h; memcpy(&h, v, 4); n = h == ~0u ? ~0ull : h; } s->pacing = n ? n : 1; }
      pthread_mutex_unlock(&sox_mu);
      if (set) return 0;
      if (*lenp >= 8) { memcpy(v, &cur, 8); *lenp = 8; return 0; }
      return put_int(v, lenp, cur > ~0u ? -1 : (int)cur, 0);
    }
    // refused as a kernel without them: what was asked would not happen, and the program would not know
    case 16: return set ? (x ? -92 : 0) : put_int(v, lenp, 0, 0);      // SO_PASSCRED (no SCM_CREDENTIALS here)
    case 37: case 65: return set ? (x ? -92 : 0) : put_int(v, lenp, 0, 0);  // SO_TIMESTAMPING
    case 60: return set ? (x ? -92 : 0) : put_int(v, lenp, 0, 0);      // SO_ZEROCOPY (no completions on the error queue)
    case 42: return set ? (x < 0 ? 0 : -95) : put_int(v, lenp, -1, 0);  // SO_PEEK_OFF
    case 26: case 50: case 51: case 52: return set ? -92 : -92;          // filters attached
    case 27: case 68: return set ? -2 : -92;                             // filters detached: none was
    case 61: return set ? (len < 16 ? -22 : -92) : put_int(v, lenp, 0, 0);  // SO_TXTIME
  }
  if (ix < 0) return -92;
  if (!set) return put_int(v, lenp, kept_get(fd, ix), 0);
  switch (o) {
    case 1: if (x && !cap(12)) return -13; break;                        // SO_DEBUG: CAP_NET_ADMIN's
    case 12: if ((x < 0 || x > 6) && !cap(12)) return -1; break;          // SO_PRIORITY
    case 36: if (!cap(12) && !cap(13)) return -1; break;                  // SO_MARK
    case 46: if (x < 0) return -22; break;                                // SO_BUSY_POLL
    case 69: if (x && !cap(12)) return -1; break;                         // SO_PREFER_BUSY_POLL
    case 70: if (x < 0 || x > 65535) return -22; break;                   // SO_BUSY_POLL_BUDGET
    case 72: if (x & ~3) return -22; break;                               // SO_BUF_LOCK
  }
  return kept_set(fd, ix, x);
}

static int64_t sol_ip(int set, int fd, struct sk *k, int o, void *v, uint32_t len, uint32_t *lenp) {
  int x = set ? ival(v, len) : 0;
  if (set && len < 1 && o != 4) return -22;
  switch (o) {
    case 1: case 2: {  // IP_TOS, IP_TTL
      int d = o == 1 ? IP_TOS : IP_TTL;
      if (!set) return darwin_int_get(fd, IPPROTO_IP, d, v, lenp, 1);
      if (o == 2) { if (x == -1) x = 64; if (x < 1 || x > 255) return -22; }
      int64_t r = darwin_set(fd, IPPROTO_IP, d, &x, 4);
      return r == -22 && k->fam == 10 ? 0 : r;  // (a v6 socket's: Darwin has them as IPv6's, which it is asked too)
    }
    case 3: {  // IP_HDRINCL: a raw socket's
      if (k->type != 3) return set ? -92 : put_int(v, lenp, 0, 1);
      if (set) return darwin_set(fd, IPPROTO_IP, IP_HDRINCL, &x, 4);
      return darwin_int_get(fd, IPPROTO_IP, IP_HDRINCL, v, lenp, 1);
    }
    case 4: {  // IP_OPTIONS
      if (set) return len ? darwin_set(fd, IPPROTO_IP, IP_OPTIONS, v, len) : 0;
      if ((int32_t)*lenp < 0) return -22;
      socklen_t n = *lenp;
      int64_t r = R(getsockopt(fd, IPPROTO_IP, IP_OPTIONS, v, &n));
      if (r) { *lenp = 0; return 0; }
      *lenp = n;
      return 0;
    }
    case 8: case 12: case 13: {  // IP_PKTINFO, IP_RECVTTL, IP_RECVTOS: their cmsgs turned (sys/socket.c)
      int d = o == 8 ? IP_RECVPKTINFO : o == 12 ? IP_RECVTTL : IP_RECVTOS;
      if (!set) return darwin_int_get(fd, IPPROTO_IP, d, v, lenp, 1);
      x = x != 0;
      int64_t r = darwin_set(fd, IPPROTO_IP, d, &x, 4);
      return r && k->type == 1 ? 0 : r;  // (TCP's: Linux takes it, and gives no cmsg on a stream)
    }
    case 10: {  // IP_MTU_DISCOVER: kept, and DO and PROBE as Darwin's don't-fragment
      if (!set) break;
      if (x < 0 || x > 5) return -22;
      if (k->kind == 'U') { int df = x == 2 || x == 3; setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &df, 4); }
      break;
    }
    case 14: return set ? -92 : mtu_get(fd, v, lenp, 1);  // IP_MTU
    case 5: case 22: if (k->type != 3) return -92; break;   // IP_ROUTER_ALERT, IP_NODEFRAG: a raw socket's
    case 19: if (set && !cap(12) && !cap(13)) return -1; break;  // IP_TRANSPARENT
    case 21: if (set && (x < 0 || x > 255)) return -22; break;   // IP_MINTTL
    case 32: {  // IP_MULTICAST_IF: an in_addr, ip_mreq or ip_mreqn; read back an in_addr
      if (!set) {
        struct in_addr a; socklen_t n = sizeof a;
        int64_t r = R(getsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &a, &n));
        if (r) return r;
        if (*lenp < 4) return put_int(v, lenp, 0, 1);
        memcpy(v, &a, 4); *lenp = 4;
        return 0;
      }
      if (len < 4) return -22;
      struct in_addr a = {0}; int ifx = 0;
      if (len >= 12) { memcpy(&a, (const char *)v + 4, 4); memcpy(&ifx, (const char *)v + 8, 4); }
      else if (len >= 8) memcpy(&a, (const char *)v + 4, 4);
      else memcpy(&a, v, 4);
      if (ifx) { unsigned h = if_g2h((unsigned)ifx); return darwin_set(fd, IPPROTO_IP, IP_MULTICAST_IFINDEX, &h, 4); }
      a = addr_g2h(a);
      return darwin_set(fd, IPPROTO_IP, IP_MULTICAST_IF, &a, 4);
    }
    case 33: case 34: {  // IP_MULTICAST_TTL, IP_MULTICAST_LOOP: Darwin's bytes
      int d = o == 33 ? IP_MULTICAST_TTL : IP_MULTICAST_LOOP;
      if (!set) {
        u_char c = 0; socklen_t n = 1;
        int64_t r = R(getsockopt(fd, IPPROTO_IP, d, &c, &n));
        return r ? r : put_int(v, lenp, c, 1);
      }
      if (o == 33) { if (x == -1) x = 1; if (x < 0 || x > 255) return -22; } else x = x != 0;
      u_char c = (u_char)x;
      return darwin_set(fd, IPPROTO_IP, d, &c, 1);
    }
    case 35: case 36: {  // IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP: an ip_mreq or ip_mreqn, as an ip_mreq
      if (!set) return -92;
      if (len < 8) return -22;
      struct ip_mreq m;
      memcpy(&m.imr_multiaddr, v, 4);
      memcpy(&m.imr_interface, (const char *)v + 4, 4);
      int ifx = 0;
      if (len >= 12) memcpy(&ifx, (const char *)v + 8, 4);
      if (k->type == 1) return stream_group(fd, m.imr_multiaddr.s_addr, ifx, m.imr_interface.s_addr, o == 35);
      m.imr_interface = ifx == 1 ? (struct in_addr){htonl(INADDR_LOOPBACK)} : ifx ? (struct in_addr){0} : addr_g2h(m.imr_interface);
      return darwin_set(fd, IPPROTO_IP, o == 35 ? IP_ADD_MEMBERSHIP : IP_DROP_MEMBERSHIP, &m, sizeof m);
    }
    case 37: case 38: case 39: case 40: {  // ip_mreq_source: Linux's interface before the source, Darwin's after
      if (!set) return -92;
      if (len < 12) return -22;
      struct in_addr g[3];
      memcpy(g, v, 12);
      struct in_addr d[3] = {g[0], g[2], addr_g2h(g[1])};
      static const int dn[] = {73, 72, 70, 71};  // UNBLOCK, BLOCK, ADD, DROP
      return darwin_set(fd, IPPROTO_IP, dn[o - 37], d, 12);
    }
    case 42: case 43: case 44: case 45: case 46: case 47: return set ? mcast_set(fd, 0, o, v, len, k->type == 1) : -92;
  }
  int ix = kept_ix(0, o);
  if (ix < 0) return -92;
  if (!set) return put_int(v, lenp, kept_get(fd, ix), 1);
  return kept_set(fd, ix, x);
}

static int have_addrform;
int so_addrform(int fd) {
  if (!__atomic_load_n(&have_addrform, __ATOMIC_RELAXED)) return 0;
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  int mapped = s && s->mapped ? s->type : 0;
  pthread_mutex_unlock(&sox_mu);
  return mapped;
}

void so_addr4(int fd, struct sockaddr_storage *ss, socklen_t *len) {
  if (*len < sizeof(struct sockaddr_in6) || ss->ss_family != AF_INET6 || !so_addrform(fd)) return;
  struct sockaddr_in6 *a = (void *)ss;
  struct sockaddr_in b = {.sin_len = sizeof b, .sin_family = AF_INET, .sin_port = a->sin6_port};
  memcpy(&b.sin_addr, &a->sin6_addr.s6_addr[12], 4);
  memcpy(ss, &b, sizeof b);
  *len = sizeof b;
}

void so_mapped(int fd, struct sockaddr_storage *ss, socklen_t *len) {
  if (*len < sizeof(struct sockaddr_in) || ss->ss_family != AF_INET || !so_addrform(fd)) return;
  struct sockaddr_in *a = (void *)ss;
  struct sockaddr_in6 b = {.sin6_len = sizeof b, .sin6_family = AF_INET6, .sin6_port = a->sin_port};
  b.sin6_addr.s6_addr[10] = b.sin6_addr.s6_addr[11] = 0xff;
  memcpy(&b.sin6_addr.s6_addr[12], &a->sin_addr, 4);
  memcpy(ss, &b, sizeof b);
  *len = sizeof b;
}

void so_bound6(int fd, const struct sockaddr_in6 *a) {
  struct sockaddr_in local = {.sin_len = sizeof local, .sin_family = AF_INET, .sin_port = a->sin6_port};
  if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) memcpy(&local.sin_addr, a->sin6_addr.s6_addr + 12, 4);
  else if (IN6_IS_ADDR_LOOPBACK(&a->sin6_addr)) local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  if (s) s->bound4 = local;
  pthread_mutex_unlock(&sox_mu);
}

// At disconnect the guest can bind or connect again, this time as IPv4.
// Keep the guest description (dup and fork share it) at its fd.
int so_disconnect4(int fd) {
  pthread_mutex_lock(&sox_mu);
  struct sox *s = sx(fd, 0);
  int type = s && s->mapped ? s->type : 0;
  struct sockaddr_in local = s ? s->bound4 : (struct sockaddr_in){0};
  pthread_mutex_unlock(&sox_mu);
  if (!type) return -107;
  int fresh = socket(AF_INET, type, 0);
  if (fresh < 0) return (int)R(-1);
  int flags = fcntl(fd, F_GETFD), status = fcntl(fd, F_GETFL);
  static const struct { int level, opt; } options[] = {
    {SOL_SOCKET, SO_REUSEADDR}, {SOL_SOCKET, SO_REUSEPORT}, {SOL_SOCKET, SO_KEEPALIVE}, {SOL_SOCKET, SO_NOSIGPIPE},
    {SOL_SOCKET, SO_LINGER}, {SOL_SOCKET, SO_RCVTIMEO}, {SOL_SOCKET, SO_SNDTIMEO}, {SOL_SOCKET, SO_RCVBUF},
    {SOL_SOCKET, SO_SNDBUF}, {SOL_SOCKET, SO_OOBINLINE}, {SOL_SOCKET, SO_DONTROUTE}, {SOL_SOCKET, SO_BROADCAST},
    {SOL_SOCKET, SO_RCVLOWAT}, {IPPROTO_IP, IP_TTL}, {IPPROTO_IP, IP_TOS}, {IPPROTO_TCP, TCP_NODELAY},
    {IPPROTO_TCP, TCP_KEEPALIVE}, {IPPROTO_TCP, TCP_KEEPINTVL}, {IPPROTO_TCP, TCP_KEEPCNT}, {IPPROTO_TCP, TCP_NOTSENT_LOWAT}
  };
  for (unsigned i = 0; i < sizeof options / sizeof *options; i++) {
    int level = options[i].level, opt = options[i].opt;
    if (level == IPPROTO_TCP && type != SOCK_STREAM) continue;
    _Alignas(8) char buf[32];
    socklen_t n = sizeof buf;
    if (!getsockopt(fd, level, opt, buf, &n)) setsockopt(fresh, level, opt, buf, n);
  }
  if (status >= 0) fcntl(fresh, F_SETFL, status & O_NONBLOCK);
  // tcp_disconnect resets an established connection. Do not linger under the epoll lock.
  struct linger old, reset = {1, 0};
  socklen_t n = sizeof old;
  int changed = type == SOCK_STREAM && !getsockopt(fd, SOL_SOCKET, SO_LINGER, &old, &n)
                && !setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
  int r = epoll_replace_socket(fd, fresh);
  close(fresh);
  if (r) {
    if (changed) setsockopt(fd, SOL_SOCKET, SO_LINGER, &old, n);
    return r;
  }
  if (flags >= 0) fcntl(fd, F_SETFD, flags);
  pthread_mutex_lock(&sox_mu);
  s = sx(fd, 0);
  if (s) s->mapped = s->listening = 0;
  pthread_mutex_unlock(&sox_mu);
  net_count_new(fd, 2, type == SOCK_STREAM ? 1 : 2, 0);
  net_asked(fd, 0);
  if (local.sin_port) {
    struct sockaddr_storage ss = {0};
    memcpy(&ss, &local, sizeof local);
    return (int)net_bind(fd, &ss, sizeof local);
  }
  return 0;
}

static int64_t sol_ipv6(int set, int fd, struct sk *k, int o, void *v, uint32_t len, uint32_t *lenp) {
  int x = set ? ival(v, len) : 0;
  if (set && len < 4 && o != 20 && o != 21) return -22;
  switch (o) {
    case 1: {  // IPV6_ADDRFORM
      if (set && x != AF_INET) return -EINVAL;
      if (k->kind != 'T' && k->kind != 'U') return -92;
      struct sockaddr_storage peer;
      socklen_t n = sizeof peer;
      if (getpeername(fd, (void *)&peer, &n)) return -107;  // ENOTCONN
      if (!set) return put_int(v, lenp, 10, 0);
      net_view(fd, &peer, 0);
      if (peer.ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&((struct sockaddr_in6 *)&peer)->sin6_addr)) return -99;
      pthread_mutex_lock(&sox_mu);
      struct sox *s = sx(fd, 1);
      if (s) { s->fam = AF_INET; s->type = k->type; s->proto = k->proto; s->mapped = 1; }
      __atomic_store_n(&have_addrform, 1, __ATOMIC_RELAXED);
      pthread_mutex_unlock(&sox_mu);
      return s ? 0 : -ENOMEM;
    }
    case 16: case 18: case 67: case 26: case 49: case 51: case 66: case 62: case 19: {  // Darwin's own
      int d = o == 16 ? IPV6_UNICAST_HOPS : o == 18 ? IPV6_MULTICAST_HOPS : o == 67 ? IPV6_TCLASS : o == 26 ? IPV6_V6ONLY
            : o == 49 ? D_IPV6_RECVPKTINFO : o == 51 ? D_IPV6_RECVHOPLIMIT : o == 66 ? D_IPV6_RECVTCLASS : o == 62 ? D_IPV6_DONTFRAG
            : IPV6_MULTICAST_LOOP;
      if (!set) return darwin_int_get(fd, IPPROTO_IPV6, d, v, lenp, 0);
      if ((o == 16 || o == 18 || o == 67) && (x < -1 || x > 255)) return -22;
      if (o == 19 && x != (x != 0)) return -22;
      if (o != 16 && o != 18 && o != 67) x = x != 0;
      int64_t r = darwin_set(fd, IPPROTO_IPV6, d, &x, 4);
      return r && k->type == 1 && (o == 49 || o == 51 || o == 66) ? 0 : r;
    }
    case 17: {  // IPV6_MULTICAST_IF: an interface's index
      if (!set) {
        unsigned h = 0; socklen_t n = sizeof h;
        int64_t r = R(getsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &h, &n));
        return r ? r : put_int(v, lenp, (int)if_h2g(h), 0);
      }
      if (x && x != 1 && x != 2) return -19;
      unsigned h = if_g2h((unsigned)x);
      int64_t r = darwin_set(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &h, 4);
      return r && !h ? 0 : r;  // (none: the default, which Darwin will not be told)
    }
    case 20: case 21: {  // IPV6_ADD_MEMBERSHIP, IPV6_DROP_MEMBERSHIP: ipv6_mreq, Darwin's the same but the index
      if (!set) return -92;
      if (len < 20) return -22;
      struct ipv6_mreq m;
      memcpy(&m, v, 20);
      m.ipv6mr_interface = if_g2h(m.ipv6mr_interface);
      return darwin_set(fd, IPPROTO_IPV6, o == 20 ? IPV6_JOIN_GROUP : IPV6_LEAVE_GROUP, &m, sizeof m);
    }
    case 50: {  // IPV6_PKTINFO: the source for what is sent
      if (!set) return -92;
      if (len < 20) return -22;
      struct in6_pktinfo pi;
      memcpy(&pi, v, 20);
      pi.ipi6_ifindex = if_g2h(pi.ipi6_ifindex);
      return darwin_set(fd, IPPROTO_IPV6, D_IPV6_PKTINFO, &pi, sizeof pi);
    }
    case 23: {  // IPV6_MTU_DISCOVER
      if (!set) break;
      if (x < 0 || x > 5) return -22;
      if (k->kind == 'U') { int df = x == 2 || x == 3; setsockopt(fd, IPPROTO_IPV6, D_IPV6_DONTFRAG, &df, 4); }
      break;
    }
    case 24: if (!set) return mtu_get(fd, v, lenp, 0); if (x && x < 1280) return -22; break;  // IPV6_MTU
    case 75: if (set && !cap(12) && !cap(13)) return -1; break;  // IPV6_TRANSPARENT
    case 42: case 43: case 44: case 45: case 46: case 47: return set ? mcast_set(fd, 41, o, v, len, k->type == 1) : -92;
  }
  int ix = kept_ix(41, o);
  if (ix < 0) return -92;
  if (!set) return put_int(v, lenp, kept_get(fd, ix), 0);
  return kept_set(fd, ix, x);
}

static int64_t sol_tcp(int set, int fd, int o, void *v, uint32_t len, uint32_t *lenp) {
  int x = set ? ival(v, len) : 0;
  if (set && len < 4 && o != 13) return -22;
  int64_t r;
  switch (o) {
    case 1: case 2: case 4: case 5: case 6: case 25: {  // Darwin's own: NODELAY, MAXSEG, KEEPIDLE, KEEPINTVL, KEEPCNT, NOTSENT_LOWAT
      int d = o == 1 ? TCP_NODELAY : o == 2 ? TCP_MAXSEG : o == 4 ? TCP_KEEPALIVE : o == 5 ? TCP_KEEPINTVL : o == 6 ? TCP_KEEPCNT : TCP_NOTSENT_LOWAT;
      if (!set && o == 1) { int y = 0; socklen_t n = sizeof y; int64_t r = R(getsockopt(fd, IPPROTO_TCP, d, &y, &n)); return r ? r : put_int(v, lenp, y != 0, 0); }  // (Darwin's flag: 0 or 1)
      if (!set) return darwin_int_get(fd, IPPROTO_TCP, d, v, lenp, 0);
      // (Linux's bounds first: Darwin's EINVAL after them is only its refusing a socket whose connect failed)
      if ((o == 4 || o == 5) && (x < 1 || x > 32767)) return -22;
      if (o == 6 && (x < 1 || x > 127)) return -22;
      if (o == 2 && x && (x < 88 || x > 65535)) return -22;
      if (o == 1) x = x != 0;
      r = darwin_set(fd, IPPROTO_TCP, d, &x, 4);
      return r == -22 ? 0 : r;
    }
    case 11: return set ? -92 : tcp_info(fd, v, lenp);  // TCP_INFO
    case 13: {  // TCP_CONGESTION: cubic (reno too), by name
      pthread_mutex_lock(&sox_mu);
      struct sox *s = sx(fd, set);
      char cur[16] = "cubic";
      if (s && s->cong[0]) memcpy(cur, s->cong, 16);
      pthread_mutex_unlock(&sox_mu);
      if (!set) {
        if ((int32_t)*lenp < 0) return -22;
        uint32_t m = *lenp < 16 ? *lenp : 16;
        char out[16] = {0};
        strlcpy(out, cur, sizeof out);
        memcpy(v, out, m); *lenp = m;
        return 0;
      }
      if (len < 1) return -22;
      char name[16] = {0};
      memcpy(name, v, len < 15 ? len : 15);
      if (strcmp(name, "cubic") && strcmp(name, "reno")) return -2;  // ENOENT: none such
      pthread_mutex_lock(&sox_mu);
      s = sx(fd, 1);
      if (s) memcpy(s->cong, name, 16);
      pthread_mutex_unlock(&sox_mu);
      return 0;
    }
    case 26: if (set) return -92; *lenp = 0; return 0;  // TCP_CC_INFO: cubic has none
    case 28: if (set) return -92; *lenp = 0; return 0;  // TCP_SAVED_SYN: none saved
    case 24: {  // TCP_TIMESTAMP: set in repair mode alone; read, its clock (ms)
      if (set) return -1;
      struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
      return put_int(v, lenp, (int)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000), 0);
    }
    case 19: case 20: case 21: case 22: case 33: case 29:  // repair, the Fast Open key: CAP_NET_ADMIN's, and not here
      return set && !cap(12) ? -1 : -92;
    case 18: if (set) {  // TCP_USER_TIMEOUT: kept, and as Darwin's time to give up retransmitting (s)
        if (x < 0) return -22;
        int s = (x + 999) / 1000;
        setsockopt(fd, IPPROTO_TCP, TCP_RXT_CONNDROPTIME, &s, 4);
      }
      break;
    case 7: if (set && (x < 1 || x > 127)) return -22; break;  // TCP_SYNCNT
    case 8: if (set) x = x < 0 ? -1 : x > 120 ? 120 : x; else { int l = kept_get(fd, kept_ix(6, 8)); return put_int(v, lenp, l < 0 ? -1 : l ? l : 60, 0); } break;  // TCP_LINGER2
    case 9: if (set) x = secs_to_retrans(x); else return put_int(v, lenp, retrans_to_secs(kept_get(fd, kept_ix(6, 9))), 0); break;  // TCP_DEFER_ACCEPT
    case 12: if (set) x &= 1; break;  // TCP_QUICKACK
    case 23: if (set && x < 0) return -22; break;  // TCP_FASTOPEN
    case 30: case 34: if (set && (x < 0 || x > 1)) return -22; break;  // TCP_FASTOPEN_CONNECT, _NO_COOKIE
  }
  int ix = kept_ix(6, o);
  if (ix < 0) return -92;
  if (!set) return put_int(v, lenp, kept_get(fd, ix), 0);
  return kept_set(fd, ix, x);
}

// r, an option of the socket's own protocol's level refused (ENOPROTOOPT) noted as one the container lacks
// (sys/unsupported.c); one at another protocol's level is Linux's answer too, not noted
static int64_t noted(int64_t r, int lv, int o) {
  if (r == -92) unsupported_note(U_SOCKOPT, lv, o);
  return r;
}

// setsockopt (set) or getsockopt at Linux's level and option. fd a host fd; v the value (its len, set), or
// where to write it and lenp what fits there (then what was written)
int64_t so_opt(int set, int fd, int lv, int o, void *v, uint32_t len, uint32_t *lenp) {
  struct sk k;
  int e = sk_of(fd, &k);
  if (e) return e;
  if (!set && (int32_t)*lenp < 0) return -22;
  if (lv == 1) return noted(sol_socket(set, fd, &k, o, v, len, lenp), lv, o);
  if (k.kind == 'u') return -95;  // a unix socket has no options but SOL_SOCKET's
  if (k.kind == 'n') {
    if (lv != 270) return -92;
    if (set) return len < 4 ? -22 : 0;
    return put_int(v, lenp, 0, 0);
  }
  int inet = k.fam == 2 || k.fam == 10;
  // a level not the socket's protocol's: ENOPROTOOPT to set, EOPNOTSUPP to read (ip_getsockopt's)
  if (lv == 0 && inet) return noted(sol_ip(set, fd, &k, o, v, len, lenp), lv, o);
  if (lv == 41 && k.fam == 10) return noted(sol_ipv6(set, fd, &k, o, v, len, lenp), lv, o);
  if (lv == 6 && k.kind == 'T') return noted(sol_tcp(set, fd, o, v, len, lenp), lv, o);
  if (lv == 17 && k.kind == 'U') {
    if (o == 1) return set ? (ival(v, len) ? noted(-92, lv, o) : 0) : put_int(v, lenp, 0, 0);  // UDP_CORK: datagrams are sent as written
    int ix = kept_ix(17, o);
    if (ix < 0) return noted(-92, lv, o);
    if (!set) return put_int(v, lenp, kept_get(fd, ix), 0);
    return len < 4 ? -22 : kept_set(fd, ix, ival(v, len));
  }
  if (lv == 58 && k.fam == 10 && o == 1) {  // ICMP6_FILTER: Linux's bits block, Darwin's pass
    uint32_t f[8] = {0};
    if (set) {
      if (len < 32) return -22;
      memcpy(f, v, 32);
      uint32_t d[8];
      for (int i = 0; i < 8; i++) d[i] = ~f[i];
      setsockopt(fd, IPPROTO_ICMPV6, 18, d, sizeof d);
    }
    pthread_mutex_lock(&sox_mu);
    struct sox *s = sx(fd, set);
    if (s && set) { memcpy(s->icmp6f, f, 32); s->icmp6f_set = 1; }
    if (s && !set && s->icmp6f_set) memcpy(f, s->icmp6f, 32);
    pthread_mutex_unlock(&sox_mu);
    if (set) return 0;
    uint32_t m = *lenp < 32 ? *lenp : 32;
    memcpy(v, f, m); *lenp = m;
    return 0;
  }
  if (lv == 255 && k.type == 3 && o == 1) return set ? 0 : put_int(v, lenp, 0, 0);  // ICMP_FILTER on a raw socket
  // (an IPv4 socket's getsockopt at any other level: ip_getsockopt's EOPNOTSUPP; an IPv6 one's at the IPv4 ones)
  if (!set && (k.fam == 2 || (inet && (lv == 0 || lv == 41 || lv == 6 || lv == 17)))) return -95;
  return -92;
}

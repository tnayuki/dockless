// The virtual network: each container's address in 10.89.0.0/16 on loopback ports, published
// ports, and the netlink answers (interfaces, addresses) programs ask for.
#include "sys.h"
#include "../egress.h"
#include <dockless_testing.h>
#include <libproc.h>
#include <sys/file.h>

static int is_vnet(uint32_t a);
static const char *sock_proto(int fd);
static void ipstr(uint32_t a, char *o);
static void reg_write(const char *path, const char *val);
static int reg_read(const char *path, char *buf, size_t n);
static void reg_put(const char *proto, uint32_t vip, uint32_t baddr, int vport, int hport);
static int reg_get(const char *proto, uint32_t vip, int vport);
static int reg_rev(const char *proto, int hport, uint32_t *addr, int *vport, uint32_t *vip);
static int peer_asked(int fd, int tport, uint8_t out[16], int *aport);
static int asked_of_me(int fd, uint32_t *out);
static void nl_put(char *buf, size_t *off, uint16_t type, uint16_t flags, uint32_t seq, const void *body, size_t blen);
static size_t rta(unsigned char *b, size_t off, uint16_t type, const void *data, size_t n);

// A container gets a virtual IP in 10.89.0.0/16. Its listening sockets really bind 127.0.0.1 on a
// free port (or the published one), and a registry shared by every container of a network records
// which (virtual IP, port) is which real port. connect() to a virtual address is looked up there.
char net_dir[1024] = {0};
char net_hosts[256] = "hosts";  // the file of net_dir that is the guest's /etc/hosts (--hosts: one per container)
static uint32_t my_ip;  // host byte order
uint32_t net_my_ip(void) { return my_ip; }
static struct { int vport, hport, any; } pubs[32];  // (any: listened on at every address of the Mac's, not loopback alone)
static int npub;
static int closed;  // --no-outbound: nothing outside, not the Mac either (its Seatbelt profile says the same, sandbox.c)
static int listened;  // this engine has recorded itself for /proc/net/tcp (net_listening)

const char *sys_net_dir(void) { return net_dir; }
void sys_net_close(void) { closed = 1; }
int sys_net_closed(void) { return closed; }
// a file name, not a path: it stays inside the network directory the sandbox already opens
int sys_net_hosts(const char *name) {
  if (!name[0] || name[0] == '.' || strchr(name, '/') || strlen(name) >= sizeof net_hosts) return -22;
  strlcpy(net_hosts, name, sizeof net_hosts);
  return 0;
}

int sys_net_public(int i) { return i < npub ? pubs[i].any ? pubs[i].hport : 0 : -1; }
void sys_net_config(const char *dir, const char *ip, char **publish, int n) {
  // the resolved spelling (/tmp is /private/tmp): the sandbox matches that one
  if (!realpath(dir, net_dir)) strlcpy(net_dir, dir, sizeof net_dir);
  struct in_addr a; inet_pton(AF_INET, ip, &a); my_ip = ntohl(a.s_addr);
  for (int i = 0; i < n && npub < 32; i++) { pubs[npub].vport = atoi(publish[i]); const char *c = strchr(publish[i], ':'); pubs[npub].hport = c ? atoi(c + 1) : pubs[npub].vport; pubs[npub].any = c && strstr(c, ":any"); npub++; }
  char p[1100]; snprintf(p, sizeof p, "%s/ports", net_dir); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/rev", dir); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/engines", net_dir); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/peers", net_dir); mkdir(p, 0755);
}
static int is_vnet(uint32_t a) { return (a >> 16) == 0x0A59; }
static const char *sock_proto(int fd) { int t = 0; socklen_t l = sizeof t; getsockopt(fd, SOL_SOCKET, SO_TYPE, &t, &l); return t == SOCK_DGRAM ? "udp" : "tcp"; }
// the registry's name for a socket of IPv6 alone (IPV6_V6ONLY, really on ::1): its own entries, beside
// the ones IPv4 and dual-stack sockets share
static const char *sock_proto6(int fd) { return strcmp(sock_proto(fd), "udp") ? "tcp6" : "udp6"; }
static void ipstr(uint32_t a, char *o) { snprintf(o, 16, "%u.%u.%u.%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255); }
static void reg_write(const char *path, const char *val) {
  char tmp[1200]; snprintf(tmp, sizeof tmp, "%s.%d", path, getpid());
  int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644); if (fd < 0) return;
  write(fd, val, strlen(val)); close(fd); rename(tmp, path);
}
static int reg_read(const char *path, char *buf, size_t n) {
  int fd = open(path, O_RDONLY); if (fd < 0) return -1;
  ssize_t k = read(fd, buf, n - 1); close(fd); if (k <= 0) return -1; buf[k] = 0; return 0;
}
// Each record names the engine that made it (its pid and when it started, last on its line): one whose engine
// has ended (killed, never removing its own) is dropped as it is read, not taken for a socket still there
static uint64_t start_time(pid_t pid);
static _Atomic uint64_t noted[1024];  // the UDP ports this engine has a reverse record of, a bit each
static void note(int port, int is) { if (is) noted[port >> 6] |= 1ull << (port & 63); else noted[port >> 6] &= ~(1ull << (port & 63)); }
// (last, whether the socket is a published port's)
static void rev_put(const char *proto, uint32_t vip, uint32_t baddr, int vport, int hport) {
  int pub = 0;
  for (int i = 0; i < npub; i++) pub |= pubs[i].hport == hport && pubs[i].vport == vport && !strcmp(proto, "tcp");
  char p[1200], v[96];
  snprintf(p, sizeof p, "%s/rev/%s-%d", net_dir, proto, hport); snprintf(v, sizeof v, "%u %d %u %d %llu %d\n", baddr, vport, vip, (int)getpid(), (unsigned long long)start_time(getpid()), pub); reg_write(p, v);
  if (!strcmp(proto, "udp")) note(hport, 1);
}
static void reg_put(const char *proto, uint32_t vip, uint32_t baddr, int vport, int hport) {
  char ip[16], p[1200], v[96]; ipstr(vip, ip);
  snprintf(p, sizeof p, "%s/ports/%s-%s-%d", net_dir, proto, ip, vport); snprintf(v, sizeof v, "%d %d %llu\n", hport, (int)getpid(), (unsigned long long)start_time(getpid())); reg_write(p, v);
  rev_put(proto, vip, baddr, vport, hport);
}
// a record's engine (pid, start): ended (0), or there or not known (1)
static int reg_live(int pid, unsigned long long rec) {
  if (pid <= 0 || !rec) return 1;  // (an older dockless's record: none named)
  errno = 0;
  uint64_t st = start_time(pid);
  if (!st && errno != ESRCH) return 1;  // (not to be read: not known to have ended)
  return st == rec;
}
static int reg_get(const char *proto, uint32_t vip, int vport) {
  char ip[16], p[1200], v[96]; ipstr(vip, ip);
  snprintf(p, sizeof p, "%s/ports/%s-%s-%d", net_dir, proto, ip, vport);
  if (reg_read(p, v, sizeof v)) return -1;
  int hport = -1, pid = 0;
  unsigned long long rec = 0;
  if (sscanf(v, "%d %d %llu", &hport, &pid, &rec) < 1) return -1;
  if (!reg_live(pid, rec)) { unlink(p); return -1; }
  return hport;
}
// (vip, if asked for: the address of the container the socket is in; 0 in a record an older dockless wrote)
static int reg_rev(const char *proto, int hport, uint32_t *addr, int *vport, uint32_t *vip) {
  char p[1200], v[96]; snprintf(p, sizeof p, "%s/rev/%s-%d", net_dir, proto, hport);
  if (reg_read(p, v, sizeof v)) return -1;
  unsigned a, ip = 0; int vp, pid = 0; unsigned long long rec = 0;
  if (sscanf(v, "%u %d %u %d %llu", &a, &vp, &ip, &pid, &rec) < 2) return -1;
  if (!reg_live(pid, rec)) { unlink(p); return -1; }
  *addr = a; *vport = vp; if (vip) *vip = ip; return 0;
}
// a bound socket's port on the host, for net_closed: of an IPv6-alone socket negative
int net_port(int fd) {
  struct sockaddr_storage at;
  socklen_t l = sizeof at;
  int only = 0;
  if (getsockname(fd, (void *)&at, &l)) return 0;
  if (at.ss_family != AF_INET6) return ntohs(((struct sockaddr_in *)&at)->sin_port);
  l = sizeof only;
  int port = ntohs(((struct sockaddr_in6 *)&at)->sin6_port);
  return !getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, &l) && only ? -port : port;
}
// the last descriptor of a socket bound at that port closes: nothing is sent to it from now on. (Its other
// record stays: a TCP one's connections, and datagrams it sent that wait to be read, tell their address by it)
void net_closed(int udp, int port) {
  if (!net_dir[0] || !port) return;
  const char *proto = udp ? port < 0 ? "udp6" : "udp" : port < 0 ? "tcp6" : "tcp";
  int hport = port < 0 ? -port : port, vport, at, pid;
  uint32_t a, vip;
  if (reg_rev(proto, hport, &a, &vport, &vip)) return;
  char ip[16], p[1200], v[96];
  ipstr(vip, ip);
  snprintf(p, sizeof p, "%s/ports/%s-%s-%d", net_dir, proto, ip, vport);
  if (vip != my_ip || reg_read(p, v, sizeof v) || sscanf(v, "%d %d", &at, &pid) != 2 || at != hport || pid != getpid()) return;
  unlink(p);
}
// Linux routes a destination of 0.0.0.0 or :: to this host. Do this before
// an IPv4 destination is mapped for a converted host socket.
void any_to_loopback(struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET && ((struct sockaddr_in *)ss)->sin_addr.s_addr == htonl(INADDR_ANY))
    ((struct sockaddr_in *)ss)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (ss->ss_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)ss)->sin6_addr))
    ((struct sockaddr_in6 *)ss)->sin6_addr = in6addr_loopback;
}

// Who may talk to whom: containers that share a network, as on Docker. The server writes reach/<address> for each:
// the addresses it shares a network with, a line each, and "outside" when one of its networks leads there. No such
// file (dockless run --net without a server): kept from nothing, but from a container whose own does not list it.
// This container's is kept as read, and looked at again (a stat) at each connection, so that a change of networks is
// seen by the next one; for datagrams, whose every address asks, ten times a second at most.
static struct { ino_t ino; struct timespec mtime; off_t size; uint64_t at; int there, outside, n; uint32_t *peers; } reach;  // there: 1, 0 not to be read (nobody), -1 none
static os_unfair_lock reach_lock = OS_UNFAIR_LOCK_INIT;
// tests only (dockless_testing.h): no network, as before sys_net_config
void dkl_test_net_reset(void) { net_dir[0] = 0; strcpy(net_hosts, "hosts"); my_ip = 0; npub = 0; nnl = 0; listened = 0; closed = 0; reach.at = 0; reach.ino = 0; memset((void *)noted, 0, sizeof noted); }
static FILE *reach_open(uint32_t of) {
  char ip[16], p[1200];
  ipstr(of, ip);
  snprintf(p, sizeof p, "%s/reach/%s", net_dir, ip);
  return fopen(p, "r");
}
static void reach_look(int fd) {  // (reach_lock held)
  uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  if (reach.at && now - reach.at < 100000000 && !strcmp(sock_proto(fd), "udp")) return;
  char ip[16], p[1200], line[64];
  struct stat st;
  ipstr(my_ip, ip);
  snprintf(p, sizeof p, "%s/reach/%s", net_dir, ip);
  reach.at = now;
  if (stat(p, &st)) { reach.there = errno == ENOENT ? -1 : 0; reach.ino = 0; reach.outside = reach.n = 0; return; }
  if (st.st_ino == reach.ino && st.st_size == reach.size && !memcmp(&st.st_mtimespec, &reach.mtime, sizeof reach.mtime)) return;
  reach.there = reach.outside = reach.n = 0;
  reach.ino = 0;
  FILE *f = reach_open(my_ip);
  if (!f || fstat(fileno(f), &st)) { if (f) fclose(f); return; }
  size_t most = (size_t)st.st_size / 8 + 1;  // (an address and its newline: eight characters at least)
  uint32_t *peers = realloc(reach.peers, most * sizeof *peers);
  if (peers) {
    reach.peers = peers;
    while (fgets(line, sizeof line, f)) {
      struct in_addr a;
      line[strcspn(line, "\n")] = 0;
      if (!strcmp(line, "outside")) reach.outside = 1;
      else if ((size_t)reach.n < most && inet_pton(AF_INET, line, &a) == 1) peers[reach.n++] = ntohl(a.s_addr);
    }
    reach.there = 1;
    reach.ino = st.st_ino; reach.size = st.st_size; reach.mtime = st.st_mtimespec;
  }
  fclose(f);
}
static int reach_ok(int fd, uint32_t a) {
  if (a == my_ip) return 1;
  os_unfair_lock_lock(&reach_lock);
  reach_look(fd);
  int there = reach.there, listed = 0;
  for (int i = 0; i < reach.n && !listed; i++) listed = reach.peers[i] == a;
  os_unfair_lock_unlock(&reach_lock);
  if (there >= 0) return listed;
  if (closed) return 0;
  FILE *f = reach_open(a);  // (none of its own: the other's)
  if (!f) return errno == ENOENT;
  char ip[16], line[64];
  ipstr(my_ip, ip);
  while (!listed && fgets(line, sizeof line, f)) { line[strcspn(line, "\n")] = 0; listed = !strcmp(line, ip); }
  fclose(f);
  return listed;
}
// whether this container is kept from the outside: started so, or taken off its last network that led there since
static int kept_in(int fd) {
  if (closed) return 1;
  os_unfair_lock_lock(&reach_lock);
  reach_look(fd);
  int is = reach.there >= 0 && !reach.outside;
  os_unfair_lock_unlock(&reach_lock);
  return is;
}
static int owns(pid_t pid, int kind, int port) {  // a socket of pid's is there still (records stay as sockets close)
  int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0), found = 0;
  struct proc_fdinfo *fds = n > 0 ? malloc((size_t)n) : NULL;
  if (!fds || (n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, n)) <= 0) { free(fds); return 1; }  // (not known: as recorded)
  for (int k = 0; k < n / (int)sizeof *fds && !found; k++) {
    struct socket_fdinfo si;
    if (fds[k].proc_fdtype != PROX_FDTYPE_SOCKET || proc_pidfdinfo(pid, fds[k].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof si) != sizeof si) continue;
    if (si.psi.soi_kind != kind) continue;
    if (kind == SOCKINFO_TCP && si.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
    found = ntohs((uint16_t)(kind == SOCKINFO_TCP ? si.psi.soi_proto.pri_tcp.tcpsi_ini : si.psi.soi_proto.pri_in).insi_lport) == port;
  }
  free(fds);
  return found;
}
// the container whose socket the Mac's port is, by its record; 0, none's. For datagrams the last one found is
// kept, as reach_look's: when (in 100 ms), the port, the address's low half, whether published
static uint32_t whose(int fd, const char *proto, int port, int *pub) {
  static _Atomic uint64_t was;
  int udp = !strcmp(proto, "udp");
  uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 100000000 + 1, last = was;
  if (udp && last >> 33 == (now & 0x7fffffff) && (last >> 17 & 0xffff) == (uint64_t)port) { *pub = last & 1; return (my_ip & 0xffff0000) | (uint32_t)(last >> 1 & 0xffff); }
  char p[1200], v[96];
  unsigned a, ip;
  int vp, pid;
  unsigned long long rec;
  snprintf(p, sizeof p, "%s/rev/%s-%d", net_dir, proto, port);
  if (reg_read(p, v, sizeof v) || sscanf(v, "%u %d %u %d %llu %d", &a, &vp, &ip, &pid, &rec, pub) != 6 || !reg_live(pid, rec)) return 0;
  if (!owns(pid, strncmp(proto, "udp", 3) ? SOCKINFO_TCP : SOCKINFO_IN, port)) return 0;
  if (udp) was = (now & 0x7fffffff) << 33 | (uint64_t)port << 17 | (uint64_t)(ip & 0xffff) << 1 | (uint64_t)*pub;
  return ip;
}
// a port of the Mac's that is a container's socket and not a published one: not the Mac's to a container that asks
// for it there, as on Docker (another container's, on a network of its own, would be reached so)
static int hidden_port(int fd, int port) {
  int pub = 1;
  return whose(fd, sock_proto(fd), port, &pub) && !pub;
}
// a datagram's sender is seen by its real port on loopback (net_from), and answered there: whether that is a
// container's this one may reach, not a program of the Mac's (a container kept in asks)
static int answers(int fd, int port, int lo6) {
  int pub;
  uint32_t of = whose(fd, "udp", port, &pub);
  if (!of && lo6) of = whose(fd, "udp6", port, &pub);
  return of && reach_ok(fd, of);
}
// a UDP socket about to send to a container: recorded, for one kept in to answer it (answers). Not to itself, unless
// this one is kept in
static void sender(int fd, uint32_t to) {
  if (strcmp(sock_proto(fd), "udp") || (to == my_ip && !kept_in(fd))) return;
  struct sockaddr_storage me;
  for (int again = 0; again < 2; again++) {
    socklen_t l = sizeof me;
    if (getsockname(fd, (void *)&me, &l)) return;
    int v6 = me.ss_family == AF_INET6, port = ntohs(v6 ? ((struct sockaddr_in6 *)&me)->sin6_port : ((struct sockaddr_in *)&me)->sin_port);
    if (port) {
      if (!(noted[port >> 6] >> (port & 63) & 1)) rev_put("udp", my_ip, to == my_ip ? 0x7f000001 : my_ip, port, port);
      return;
    }
    struct sockaddr_in m4 = {.sin_len = sizeof m4, .sin_family = AF_INET};
    struct sockaddr_in6 m6 = {.sin6_len = sizeof m6, .sin6_family = AF_INET6};
    if (bind(fd, v6 ? (void *)&m6 : (void *)&m4, v6 ? sizeof m6 : sizeof m4)) return;
    socklen_t l2 = sizeof me;  // (a port noted once may have been another engine's since)
    if (!getsockname(fd, (void *)&me, &l2)) note(ntohs(v6 ? ((struct sockaddr_in6 *)&me)->sin6_port : ((struct sockaddr_in *)&me)->sin_port), 0);
  }
}
// for the Windows engine (nt/net.c), whose lookups and pings are no socket of the guest's: whether the outside is
// closed to it, and where an echo request goes, the containers and the Mac all answering at the loopback
int net_kept_in(void) { return closed || (net_dir[0] && kept_in(-1)); }
static int engine_at(uint32_t a);
int net_echo_dest(struct sockaddr_storage *ss) {
  uint32_t a;
  if (ss->ss_family == AF_INET6) return IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)ss)->sin6_addr) || !net_kept_in() ? 0 : -ENETUNREACH_L;
  a = ntohl(((struct sockaddr_in *)ss)->sin_addr.s_addr);
  if (a >> 24 == 127) return 0;
  if (!net_dir[0] || (a != HOST_GATEWAY && !is_vnet(a))) return net_kept_in() ? -ENETUNREACH_L : 0;
  if (a == HOST_GATEWAY ? net_kept_in() : !reach_ok(-1, a)) return -ENETUNREACH_L;
  if (a != HOST_GATEWAY && a != my_ip && !engine_at(a)) return -113;  // (EHOSTUNREACH)
  ((struct sockaddr_in *)ss)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return 0;
}
// where a datagram for nobody goes in a container kept in: the discard port, not the port asked for, which
// on the Mac's loopback may be a program of the Mac's (its resolver)
#define NOBODY 9
// a Windows container's datagrams for nobody go there too, kept in or not (run.c)
int net_datagrams_kept;
// a container kept in, to an address outside or the Mac's: on loopback to the helper that decides (egress.c),
// which is told where this socket is to go by its port; its name server's datagrams; else not reached
static int outside(int fd, struct sockaddr_storage *ss, uint32_t a, int port) {
  if (!closed || !egress_on()) return -ENETUNREACH_L;
  int to;
  if (!strcmp(sock_proto(fd), "udp")) {
    if (a != EGRESS_NAMESERVER || port != 53) return -ENETUNREACH_L;
    to = egress_dns_port();
  } else {
    struct sockaddr_storage me;
    socklen_t l = sizeof me;
    if (getsockname(fd, (void *)&me, &l)) return (int)R(-1);
    int v6 = me.ss_family == AF_INET6, from = ntohs(v6 ? ((struct sockaddr_in6 *)&me)->sin6_port : ((struct sockaddr_in *)&me)->sin_port);
    if (!from) {
      struct sockaddr_in m4 = {.sin_len = sizeof m4, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
      struct sockaddr_in6 m6 = {.sin6_len = sizeof m6, .sin6_family = AF_INET6};
      m6.sin6_addr.s6_addr[10] = m6.sin6_addr.s6_addr[11] = 0xff; m6.sin6_addr.s6_addr[12] = 127; m6.sin6_addr.s6_addr[15] = 1;
      int off = 0;
      if (v6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
      if (bind(fd, v6 ? (void *)&m6 : (void *)&m4, v6 ? sizeof m6 : sizeof m4)) return (int)R(-1);
      l = sizeof me;
      if (getsockname(fd, (void *)&me, &l)) return (int)R(-1);
      from = ntohs(v6 ? ((struct sockaddr_in6 *)&me)->sin6_port : ((struct sockaddr_in *)&me)->sin_port);
    }
    if (egress_ask(a, port, from)) return -ENETUNREACH_L;
    to = egress_proxy_port();
  }
  if (ss->ss_family == AF_INET6) {
    struct sockaddr_in6 *s6 = (void *)ss;
    memset(&s6->sin6_addr, 0, 16); s6->sin6_addr.s6_addr[10] = s6->sin6_addr.s6_addr[11] = 0xff;
    s6->sin6_addr.s6_addr[12] = 127; s6->sin6_addr.s6_addr[15] = 1; s6->sin6_port = htons(to);
  } else { ((struct sockaddr_in *)ss)->sin_addr.s_addr = htonl(INADDR_LOOPBACK); ((struct sockaddr_in *)ss)->sin_port = htons(to); }
  return 0;
}
// the loopback address (v4-mapped too) and port of a socket name: the port, 0 for another address
static int on_loopback(const struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET) return ((const struct sockaddr_in *)ss)->sin_addr.s_addr == htonl(INADDR_LOOPBACK) ? ntohs(((const struct sockaddr_in *)ss)->sin_port) : 0;
  const struct sockaddr_in6 *s6 = (const void *)ss;
  if (ss->ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr) || s6->sin6_addr.s6_addr[12] != 127) return 0;
  return ntohs(s6->sin6_port);
}
static void set_v4(struct sockaddr_storage *ss, uint32_t a, int port) {  // (v4-mapped in an IPv6 name)
  uint32_t n = htonl(a);
  if (ss->ss_family == AF_INET) { ((struct sockaddr_in *)ss)->sin_addr.s_addr = n; ((struct sockaddr_in *)ss)->sin_port = htons(port); return; }
  struct sockaddr_in6 *s6 = (void *)ss;
  memset(&s6->sin6_addr, 0, 10); s6->sin6_addr.s6_addr[10] = s6->sin6_addr.s6_addr[11] = 0xff;
  memcpy(s6->sin6_addr.s6_addr + 12, &n, 4);
  s6->sin6_port = htons(port);
}
// where a datagram came from: the helper's name server by the address the guest sent to; to an IPv6 socket, an IPv4
// address as a mapped one (Darwin gives it bare to a socket bound to one, as net_bind binds those of "::")
void net_from(int fd, struct sockaddr_storage *ss, socklen_t *len) {
  struct sockaddr_storage me;
  socklen_t l = sizeof me;
  if (ss->ss_family == AF_INET && *len >= sizeof(struct sockaddr_in) && !getsockname(fd, (void *)&me, &l) && me.ss_family == AF_INET6) {
    struct sockaddr_in s = *(struct sockaddr_in *)ss;
    memset(ss, 0, sizeof *ss);
    ss->ss_len = sizeof(struct sockaddr_in6); ss->ss_family = AF_INET6;
    set_v4(ss, ntohl(s.sin_addr.s_addr), ntohs(s.sin_port));
    *len = sizeof(struct sockaddr_in6);
  }
  if (egress_on() && on_loopback(ss) == egress_dns_port() && !strcmp(sock_proto(fd), "udp")) set_v4(ss, EGRESS_NAMESERVER, 53);
}

// rewrite an outgoing destination; returns 0, or -errno (Linux) when nothing listens there or it is not to be reached
int net_dest(int fd, struct sockaddr_storage *ss) {
  if (!net_dir[0]) return 0;
  if (ss->ss_family == AF_INET6) {  // v6 sockets reach containers through v4-mapped loopback
    struct sockaddr_in6 *s6 = (void *)ss;
    uint32_t a;
    if (IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr) || IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr)) a = my_ip;
    else if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) { memcpy(&a, &s6->sin6_addr.s6_addr[12], 4); a = ntohl(a); if (a == 0 || (a >> 24) == 127) a = my_ip; }
    else return kept_in(fd) ? -ENETUNREACH_L : 0;
    if (a == EGRESS_NAMESERVER && egress_on()) return outside(fd, ss, a, ntohs(s6->sin6_port));
    if (a == HOST_GATEWAY) { int in = kept_in(fd); if ((!in || egress_on()) && hidden_port(fd, ntohs(s6->sin6_port))) return -111; if (in) return outside(fd, ss, a, ntohs(s6->sin6_port)); memset(&s6->sin6_addr, 0, 16); s6->sin6_addr.s6_addr[10] = s6->sin6_addr.s6_addr[11] = 0xff; s6->sin6_addr.s6_addr[12] = 127; s6->sin6_addr.s6_addr[15] = 1; return 0; }
    if (!(a == my_ip || is_vnet(a))) return kept_in(fd) ? outside(fd, ss, a, ntohs(s6->sin6_port)) : 0;
    if (!reach_ok(fd, a)) return -ENETUNREACH_L;
    sender(fd, a);
    // "::1" or "::": a socket of IPv6 alone listening there first (as Linux has it, one IPv4 cannot
    // reach), on ::1 itself
    if (IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr) || IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr)) {
      int hp6 = reg_get(sock_proto6(fd), my_ip, ntohs(s6->sin6_port));
      if (hp6 >= 0) { s6->sin6_addr = in6addr_loopback; s6->sin6_port = htons(hp6); return 0; }
    }
    int hp = reg_get(sock_proto(fd), a, ntohs(s6->sin6_port));
    if (hp < 0 && strcmp(sock_proto(fd), "udp")) return -111;
    if (hp < 0) {  // a UDP connect sends nothing (musl probes families this way)
      if (!net_datagrams_kept && !kept_in(fd)) return 0;
      hp = a == my_ip && answers(fd, ntohs(s6->sin6_port), IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr)) ? ntohs(s6->sin6_port) : NOBODY;
      if (IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr)) { s6->sin6_port = htons(hp); return 0; }
    }
    memset(&s6->sin6_addr, 0, 16); s6->sin6_addr.s6_addr[10] = s6->sin6_addr.s6_addr[11] = 0xff;
    s6->sin6_addr.s6_addr[12] = 127; s6->sin6_addr.s6_addr[15] = 1; s6->sin6_port = htons(hp);
    return 0;
  }
  if (ss->ss_family != AF_INET) return 0;
  struct sockaddr_in *s = (void *)ss;
  uint32_t a = ntohl(s->sin_addr.s_addr); int vp = ntohs(s->sin_port);
  uint32_t target;
  if (a == EGRESS_NAMESERVER && egress_on()) return outside(fd, ss, a, vp);
  if (a == HOST_GATEWAY) { int in = kept_in(fd); if ((!in || egress_on()) && hidden_port(fd, vp)) return -111; if (in) return outside(fd, ss, a, vp); s->sin_addr.s_addr = htonl(0x7f000001); return 0; }
  if (a == 0 || (a >> 24) == 127) target = my_ip;
  else if (is_vnet(a)) target = a;
  else return kept_in(fd) ? outside(fd, ss, a, vp) : 0;  // the outside world
  if (!reach_ok(fd, target)) return -ENETUNREACH_L;
  sender(fd, target);
  int hp = reg_get(sock_proto(fd), target, vp);
  if (hp < 0 && strcmp(sock_proto(fd), "udp")) return -111;
  if (hp < 0) { if (!net_datagrams_kept && !kept_in(fd)) return 0; hp = target == my_ip && answers(fd, vp, 0) ? vp : NOBODY; }  // as above
  s->sin_addr.s_addr = htonl(0x7f000001); s->sin_port = htons(hp);
  return 0;
}
// what a socket was asked for, where the place it is bound to says less: with no virtual network the
// wildcard (sys/ binds it on loopback, dispatch.c), with one "::1" (net_bind puts it on v4-mapped
// loopback as it does "::"). Kept on the socket itself, in an option TCP and UDP leave alone and a
// Linux guest has no name for (SO_USELOOPBACK), so it is the socket's whoever holds it: dup'd, sent
// in SCM_RIGHTS, read by another engine (soi_options), gone with it.
void net_asked(int fd, int on) { setsockopt(fd, SOL_SOCKET, SO_USELOOPBACK, &on, sizeof on); }
static int asked(int fd) {
  int on = 0;
  socklen_t l = sizeof on;
  return !getsockopt(fd, SOL_SOCKET, SO_USELOOPBACK, &on, &l) && on;
}
// the guest's port published at the Mac's port hport on every address, 0 for none
static int any_port(int hport) {
  for (int i = 0; i < npub; i++) if (pubs[i].any && pubs[i].hport == hport) return pubs[i].vport;
  return 0;
}
// (not a listener the guest keeps to its own loopback)
static int everywhere(int fd, int vport, int hport, uint32_t a, int lo6) {
  int any = 0;
  for (int i = 0; i < npub && hport; i++) any |= pubs[i].any && pubs[i].hport == hport && pubs[i].vport == vport;
  return any && !lo6 && (a >> 24) != 127 && !strcmp(sock_proto(fd), "tcp");
}
// the Mac's port the guest's is published at, 0 for none: one alone, of several the one on every address first
static int host_port(int vport) {
  int hp = 0;
  for (int i = 0; i < npub && vport; i++) if (pubs[i].vport == vport) { hp = pubs[i].hport; if (pubs[i].any) break; }
  return hp;
}
int64_t net_bind(int fd, struct sockaddr_storage *ss, socklen_t dl) {
  if (!net_dir[0]) {  // a wildcard listener stays on loopback, never on the Mac's interfaces
    int wild = 0;
    if (ss->ss_family == AF_INET) {
      struct sockaddr_in *a = (void *)ss;
      if (a->sin_addr.s_addr == htonl(INADDR_ANY) && a->sin_port) { a->sin_addr.s_addr = htonl(INADDR_LOOPBACK); wild = 1; }
    } else if (ss->ss_family == AF_INET6) {
      struct sockaddr_in6 *a = (void *)ss;
      if (IN6_IS_ADDR_UNSPECIFIED(&a->sin6_addr) && a->sin6_port) { a->sin6_addr = in6addr_loopback; wild = 1; }
    }
    if (bind(fd, (void *)ss, dl)) return R(-1);
    net_asked(fd, wild);
    return 0;
  }
  // port 0 on the wildcard is a client's socket (musl binds one before each DNS query): it must be
  // able to reach the outside, so it stays as asked; the sandbox keeps anything but loopback from
  // connecting in
  if ((ss->ss_family == AF_INET && !((struct sockaddr_in *)ss)->sin_port && !((struct sockaddr_in *)ss)->sin_addr.s_addr) ||
      (ss->ss_family == AF_INET6 && !((struct sockaddr_in6 *)ss)->sin6_port && IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)ss)->sin6_addr))) {
    if (bind(fd, (void *)ss, dl)) return R(-1);
    socklen_t l = sizeof *ss;
    if (!strcmp(sock_proto(fd), "udp") && !getsockname(fd, (void *)ss, &l)) note(ntohs(ss->ss_family == AF_INET ? ((struct sockaddr_in *)ss)->sin_port : ((struct sockaddr_in6 *)ss)->sin6_port), 0);
    return 0;
  }
  if (ss->ss_family == AF_INET6) {  // "::" or "::1": listen on v4-mapped loopback so IPv4 peers reach it too
    struct sockaddr_in6 *s6 = (void *)ss;
    uint32_t a = 0;
    int mapped = IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr);
    if (mapped) {
      memcpy(&a, s6->sin6_addr.s6_addr + 12, 4);
      a = ntohl(a);
      if (!(a == 0 || (a >> 24) == 127 || a == my_ip)) return -99;
    } else if (!(IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr) || IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr))) return -99;
    int vp = ntohs(s6->sin6_port), hp = host_port(vp), ss_lo6 = IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr);
    // IPV6_V6ONLY asked (epmd's, beside an IPv4 socket on the same port): IPv6 alone, as on Linux, so
    // on ::1 itself, in entries of its own (an IPv4 connect reaches the IPv4 socket, an IPv6 one this)
    int v6only = 0;
    socklen_t vl = sizeof v6only;
    if (!getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &vl) && v6only) {
      if (mapped) return -EINVAL;
      s6->sin6_addr = in6addr_loopback; s6->sin6_port = htons(hp);
      if (bind(fd, (void *)s6, sizeof *s6) < 0) {
        if (!(hp && errno == EADDRINUSE)) return R(-1);
        s6->sin6_port = 0;
        if (bind(fd, (void *)s6, sizeof *s6) < 0) return R(-1);
      }
      struct sockaddr_in6 got; socklen_t gl = sizeof got;
      getsockname(fd, (void *)&got, &gl);
      int actual = ntohs(got.sin6_port);
      reg_put(sock_proto6(fd), my_ip, 0, vp ? vp : actual, actual);
      net_asked(fd, ss_lo6);
      return 0;
    }
    int off = 0;
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
    memset(&s6->sin6_addr, 0, 16); s6->sin6_addr.s6_addr[10] = s6->sin6_addr.s6_addr[11] = 0xff;
    if (!everywhere(fd, vp, hp, a, ss_lo6)) { s6->sin6_addr.s6_addr[12] = 127; s6->sin6_addr.s6_addr[15] = 1; }
    s6->sin6_port = htons(hp);
    if (bind(fd, (void *)s6, sizeof *s6) < 0) {
      // the IPv4 socket of the same port holds the published one: this one takes a free port
      if (!(hp && errno == EADDRINUSE)) return R(-1);
      s6->sin6_addr.s6_addr[12] = 127; s6->sin6_addr.s6_addr[15] = 1;
      s6->sin6_port = 0;
      if (bind(fd, (void *)s6, sizeof *s6) < 0) return R(-1);
    }
    struct sockaddr_in6 got; socklen_t gl = sizeof got;
    getsockname(fd, (void *)&got, &gl);
    int actual = ntohs(got.sin6_port);
    reg_put(sock_proto(fd), my_ip, a, vp ? vp : actual, actual);
    net_asked(fd, ss_lo6);
    return 0;
  }
  struct sockaddr_in *s = (void *)ss;
  uint32_t a = ntohl(s->sin_addr.s_addr); int vp = ntohs(s->sin_port);
  if (!(a == 0 || (a >> 24) == 127 || a == my_ip)) return -99;
  int hp = host_port(vp);
  s->sin_addr.s_addr = htonl(everywhere(fd, vp, hp, a, 0) ? INADDR_ANY : 0x7f000001); s->sin_port = htons(hp);
  if (bind(fd, (void *)s, dl) < 0) {
    if (!(hp && errno == EADDRINUSE)) return R(-1);  // as above, the other family holds it
    s->sin_addr.s_addr = htonl(0x7f000001);
    s->sin_port = 0;
    if (bind(fd, (void *)s, dl) < 0) return R(-1);
  }
  struct sockaddr_in got; socklen_t gl = sizeof got;
  getsockname(fd, (void *)&got, &gl);
  int actual = ntohs(got.sin_port);
  reg_put(sock_proto(fd), my_ip, a, vp ? vp : actual, actual);
  return 0;
}
// /proc/net/tcp and tcp6: the container's listening sockets, as the kernel has them now. A docker
// exec is another engine with the same network and address, so an engine records itself in the
// network's directory as engines/<address>-<pid>-<start time> when it first listens (the start time
// against a pid used again), and a reader lists the listening sockets of its own engine and of those.
static uint64_t start_time(pid_t pid) {
  struct proc_bsdinfo bi;
  if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != sizeof bi) return 0;
  return bi.pbi_start_tvsec * 1000000 + bi.pbi_start_tvusec;
}
// whether a container runs at an address: known once it has listened (net_listening)
static int engine_at(uint32_t a) {
  char dir[1100], prefix[40], ip[16];
  ipstr(a, ip);
  snprintf(dir, sizeof dir, "%s/engines", net_dir);
  int pl = snprintf(prefix, sizeof prefix, "%s-", ip), found = 0;
  DIR *d = opendir(dir);
  struct dirent *e;
  while (d && !found && (e = readdir(d))) {
    int pid;
    unsigned long long rec;
    if (strncmp(e->d_name, prefix, (size_t)pl) || strchr(e->d_name + pl, '.')) continue;
    found = sscanf(e->d_name + pl, "%d-%llu", &pid, &rec) == 2 && pid > 0 && start_time(pid) == rec;
  }
  if (d) closedir(d);
  return found;
}
void net_listening(int fd) {
  if (!net_dir[0]) return;
  // one left on the wildcard as bound (port 0: net_bind's client socket, or none bound at all) listening now:
  // a server after all, recorded under the port it got, so the container's connects to it (its own address,
  // loopback, 0.0.0.0) reach it
  struct sockaddr_storage got;
  socklen_t gl = sizeof got;
  if (!getsockname(fd, (void *)&got, &gl)) {
    int port = got.ss_family == AF_INET ? ntohs(((struct sockaddr_in *)&got)->sin_port) : got.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&got)->sin6_port) : 0;
    int any = got.ss_family == AF_INET ? !((struct sockaddr_in *)&got)->sin_addr.s_addr : got.ss_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)&got)->sin6_addr);
    uint32_t a, vip; int vp;
    // (a record there may be a closed socket's, whose port on the host this one got: net_closed. One published on
    // every address is on the wildcard too, as net_bind recorded it)
    if (port && any && !any_port(port) && (reg_rev(sock_proto(fd), port, &a, &vp, &vip) || vip != my_ip || vp != port || reg_get(sock_proto(fd), my_ip, port) != port)) reg_put(sock_proto(fd), my_ip, 0, port, port);
  }
  if (listened) return;
  uint64_t st = start_time(getpid());
  char ip[16], p[1200]; ipstr(my_ip, ip);
  snprintf(p, sizeof p, "%s/engines/%s-%d-%llu", net_dir, ip, (int)getpid(), (unsigned long long)st);
  reg_write(p, "\n");
  listened = st && !access(p, F_OK);  // else tried again at the next listen()
}
// the rows of one engine's listening sockets, by the guest's port and address where net_bind placed
// them (descriptors dup'd are one socket, listed once)
static void engine_rows(FILE *f, int v6, pid_t pid, int *sl) {
  int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
  struct proc_fdinfo *fds = n > 0 ? malloc((size_t)n) : NULL;
  if (!fds || (n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, n)) <= 0) { free(fds); return; }
  int nfd = n / (int)sizeof *fds, nseen = 0;
  uint64_t *seen = malloc((size_t)nfd * sizeof *seen);
  if (!seen) { free(fds); return; }
  for (int k = 0; k < nfd; k++) {
    if (fds[k].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
    struct socket_fdinfo si;
    if (proc_pidfdinfo(pid, fds[k].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof si) != sizeof si) continue;
    if (si.psi.soi_kind != SOCKINFO_TCP || si.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
    if ((si.psi.soi_family == AF_INET6) != v6) continue;
    int dup = 0;
    for (int j = 0; j < nseen && !dup; j++) dup = seen[j] == si.psi.soi_so;
    if (dup) continue;
    seen[nseen++] = si.psi.soi_so;
    struct in_sockinfo *in = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
    int hp = ntohs((uint16_t)in->insi_lport), vp = hp;
    uint32_t w[4] = {0}, ra;  // the local address, as its 32-bit words lie in memory
    if (!v6) w[0] = in->insi_laddr.ina_46.i46a_addr4.s_addr;
    else if (in->insi_vflag & INI_IPV6) memcpy(w, &in->insi_laddr.ina_6, 16);
    else { w[2] = htonl(0xffff); w[3] = in->insi_laddr.ina_46.i46a_addr4.s_addr; }  // bound to a v4-mapped address: kept as IPv4
    // where net_bind placed it (loopback, v4-mapped for v6), the guest's port and address; else (no
    // virtual network, or a wildcard port 0 it leaves as asked) the socket's own
    // (or on every address, for a port published so)
    uint32_t at = w[v6 ? 3 : 0];
    int placed = net_dir[0] && (at == htonl(0x7f000001) || !at) && (!v6 || (w[0] == 0 && w[1] == 0 && w[2] == htonl(0xffff)));
    int was_asked = (si.psi.soi_options & SO_USELOOPBACK) != 0;  // (net_asked)
    if (placed && !reg_rev("tcp", hp, &ra, &vp, NULL)) {
      memset(w, 0, sizeof w);
      if (!v6) w[0] = htonl(ra); else if (was_asked) w[3] = htonl(1);  // "::1"
    }
    // one of IPv6 alone net_bind put on ::1: "::" unless it asked for "::1"
    int on_lo6 = net_dir[0] && v6 && (in->insi_vflag & INI_IPV6) && !w[0] && !w[1] && !w[2] && w[3] == htonl(1);
    if (on_lo6 && !reg_rev("tcp6", hp, &ra, &vp, NULL) && !was_asked) w[3] = 0;
    // with no virtual network, a wildcard sys/ put on loopback
    int lo = v6 ? w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == htonl(1) : w[0] == htonl(0x7f000001);
    if (!net_dir[0] && lo && was_asked) memset(w, 0, sizeof w);
    char line[256], addr[40];
    if (v6) snprintf(addr, sizeof addr, "%08X%08X%08X%08X", w[0], w[1], w[2], w[3]); else snprintf(addr, sizeof addr, "%08X", w[0]);
    snprintf(line, sizeof line, "%4d: %s:%04X %s:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0",
             (*sl)++, addr, vp, v6 ? "00000000000000000000000000000000" : "00000000", hp);
    fprintf(f, v6 ? "%s\n" : "%-149s\n", line);
  }
  free(seen);
  free(fds);
}
// the file as Linux writes it: addresses in hex as the 32-bit words lie in memory, ports in hex,
// state 0A (LISTEN); a tcp line padded to 149 characters
void net_tcp(FILE *f, int v6) {
  if (v6) fputs("  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n", f);
  else fprintf(f, "%-149s\n", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode");
  int sl = 0;
  engine_rows(f, v6, getpid(), &sl);
  if (!net_dir[0]) return;  // no virtual network: this engine's alone
  char dir[1100], prefix[40], ip[16]; ipstr(my_ip, ip);
  snprintf(dir, sizeof dir, "%s/engines", net_dir);
  int pl = snprintf(prefix, sizeof prefix, "%s-", ip);
  DIR *d = opendir(dir);
  struct dirent *e;
  while (d && (e = readdir(d))) {
    int pid;
    unsigned long long rec;
    if (strncmp(e->d_name, prefix, pl) || strchr(e->d_name + pl, '.')) continue;  // (and not reg_write's temporary files)
    if (sscanf(e->d_name + pl, "%d-%llu", &pid, &rec) != 2 || pid <= 0 || pid == getpid()) continue;
    errno = 0;
    uint64_t st = start_time(pid);
    if (!st && errno != ESRCH) continue;  // not to be read (EPERM): not known to have exited either
    char p[1400];
    snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
    if (rec != st) { unlink(p); continue; }  // exited: its pid nobody's, or another's now (whose record has a name of its own)
    engine_rows(f, v6, pid, &sl);
  }
  if (d) closedir(d);
}
// what the guest should see for a local or peer address
void net_view(int fd, struct sockaddr_storage *ss, int local) {
  if (!net_dir[0]) {
    // no virtual network: a wildcard sys/ put on loopback, while it has no peer (a UDP socket connected
    // has its own address; a TCP one has its mark taken off at its connect or accept, dispatch.c)
    struct sockaddr_storage peer;
    socklen_t pl = sizeof peer;
    if (!local || !asked(fd) || !getpeername(fd, (void *)&peer, &pl)) return;
    if (ss->ss_family == AF_INET && ((struct sockaddr_in *)ss)->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) ((struct sockaddr_in *)ss)->sin_addr.s_addr = 0;
    if (ss->ss_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)ss)->sin6_addr)) ((struct sockaddr_in6 *)ss)->sin6_addr = in6addr_any;
    return;
  }
  if (egress_on()) {  // a connection the helper makes (or its name server's): where it was asked to go, from this container
    struct sockaddr_storage peer = *ss;
    socklen_t pl = sizeof peer;
    int helper = strcmp(sock_proto(fd), "udp") ? egress_proxy_port() : egress_dns_port(), aport = 0;
    uint8_t to[16] = {0};
    if ((!local || !getpeername(fd, (void *)&peer, &pl)) && on_loopback(&peer) == helper) {
      if (local) { set_v4(ss, my_ip, on_loopback(ss)); return; }
      int fam = peer_asked(fd, helper, to, &aport);
      uint32_t a;
      memcpy(&a, to + (fam == AF_INET6 ? 12 : 0), 4);
      if (fam) set_v4(ss, ntohl(a), aport);
      return;
    }
  }
  if (local && (ss->ss_family == AF_INET || ss->ss_family == AF_INET6) && !on_loopback(ss) && !strcmp(sock_proto(fd), "tcp")) {  // a port published on every address of the Mac's, or a connection to it: the guest's port
    int v6 = ss->ss_family == AF_INET6, vport = any_port(ntohs(v6 ? ((struct sockaddr_in6 *)ss)->sin6_port : ((struct sockaddr_in *)ss)->sin_port)), vp;
    uint32_t a = 1;
    if (!v6) a = ((struct sockaddr_in *)ss)->sin_addr.s_addr;
    else if (IN6_IS_ADDR_V4MAPPED(&((struct sockaddr_in6 *)ss)->sin6_addr)) memcpy(&a, ((struct sockaddr_in6 *)ss)->sin6_addr.s6_addr + 12, 4);
    else if (IN6_IS_ADDR_UNSPECIFIED(&((struct sockaddr_in6 *)ss)->sin6_addr)) a = 0;
    else vport = 0;
    if (vport) {
      // a listener: the address the guest gave; a connection: the container's
      uint32_t to = 0;
      if (!reg_rev("tcp", v6 ? ntohs(((struct sockaddr_in6 *)ss)->sin6_port) : ntohs(((struct sockaddr_in *)ss)->sin_port), &to, &vp, NULL)) vport = vp;
      if (a) to = my_ip;
      set_v4(ss, to, vport);
      if (v6 && !to) ((struct sockaddr_in6 *)ss)->sin6_addr = in6addr_any;
      return;
    }
  }
  // a peer, as Linux has it: the address the connect asked for (net_connected); else the container
  // listening there (its address in the record; an older one's: where the socket listening there is bound)
  int peer_fam = 0;
  uint8_t peer[16];
  if (ss->ss_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)ss)->sin6_addr)) {
    // a socket of IPv6 alone net_bind put on ::1 (or its peer): the guest's port; a listener's address
    // "::" unless it asked for "::1", a connection's ::1 as it is
    struct sockaddr_in6 *s6 = (void *)ss;
    uint32_t a, vip; int vp;
    if (reg_rev(sock_proto6(fd), ntohs(s6->sin6_port), &a, &vp, &vip)) return;
    s6->sin6_port = htons(vp);
    struct sockaddr_storage pr;
    socklen_t pl = sizeof pr;
    if (local && !asked(fd) && getpeername(fd, (void *)&pr, &pl)) s6->sin6_addr = in6addr_any;
    return;
  }
  if (ss->ss_family == AF_INET6) {
    struct sockaddr_in6 *s6 = (void *)ss;
    if (!IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr) || s6->sin6_addr.s6_addr[12] != 127) return;
    uint32_t a, vip; int vp;
    if (reg_rev(sock_proto(fd), ntohs(s6->sin6_port), &a, &vp, &vip)) return;
    if (!local) peer_fam = peer_asked(fd, ntohs(s6->sin6_port), peer, NULL);
    memset(&s6->sin6_addr, 0, 16); s6->sin6_port = htons(vp);
    if (local && a) {
      s6->sin6_addr.s6_addr[10] = s6->sin6_addr.s6_addr[11] = 0xff;
      uint32_t n = htonl(a);
      memcpy(s6->sin6_addr.s6_addr + 12, &n, 4);
    } else if (local) { if (asked(fd)) s6->sin6_addr.s6_addr[15] = 1; }  // bound to "::1" (net_asked)
    else if (peer_fam == AF_INET6) memcpy(&s6->sin6_addr, peer, 16);
    else if (vip) { s6->sin6_addr.s6_addr[10] = s6->sin6_addr.s6_addr[11] = 0xff; uint32_t n = htonl(vip); memcpy(&s6->sin6_addr.s6_addr[12], &n, 4); }
    return;
  }
  if (ss->ss_family != AF_INET) return;
  struct sockaddr_in *s = (void *)ss;
  if (ntohl(s->sin_addr.s_addr) != 0x7f000001) return;
  uint32_t a, vip; int vp;
  if (reg_rev(sock_proto(fd), ntohs(s->sin_port), &a, &vp, &vip)) return;
  if (!local) peer_fam = peer_asked(fd, ntohs(s->sin_port), peer, NULL);
  s->sin_port = htons(vp);
  uint32_t to;
  if (!local && peer_fam == AF_INET) memcpy(&s->sin_addr, peer, 4);
  else if (local && !a && !asked_of_me(fd, &to)) s->sin_addr.s_addr = to;  // a wildcard listener's connection: where it was asked to go
  else s->sin_addr.s_addr = htonl(local || !vip ? a : vip);
}
// connected (or connecting) to an address of the virtual network's: the address the guest asked for,
// for its peer to be told as Linux tells it (net_view), the unspecified one being loopback there.
// Recorded in the network's directory by the connection's host ports, its own and the one it goes to
// (to: where net_dest put it): a file for its own port, peers/<proto>-<port>, with a line for the other
// one, the newest PEER_LINES kept. The two are the connection's alone while it is (two sockets sharing
// a port with SO_REUSEPORT go to two lines), so the record goes with the socket wherever it is (dup'd,
// sent in SCM_RIGHTS, in another engine), a connect between those ports after it says its own, and
// there are no more files than ports. (Two UDP sockets on one port connected to one place are one
// connection to the host: told apart by nothing, the last's. A port connecting to more places than
// PEER_LINES since has its oldest forgotten: told as if not known.)
#define PEER_LINES 8
// a file read, changed and written again by one at a time: this engine's threads by a mutex, every engine
// on the network by flock on peers/lock taken inside it. Returns the lock file's descriptor, or -1 when
// the flock is not had (the file not to be opened, or flock refused): this engine's threads one at a time
// still, others' not
static pthread_mutex_t peer_mutex = PTHREAD_MUTEX_INITIALIZER;
static int peer_lock(void) {
  pthread_mutex_lock(&peer_mutex);
  char p[1200];
  snprintf(p, sizeof p, "%s/peers/lock", net_dir);
  int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0644), r = -1;
  if (fd >= 0) while ((r = flock(fd, LOCK_EX)) < 0 && errno == EINTR) {}
  if (fd >= 0 && r < 0) { close(fd); fd = -1; }  // opened, not locked: not had
  return fd;
}
static void peer_unlock(int fd) {
  if (fd >= 0) close(fd);  // (the flock goes with it)
  pthread_mutex_unlock(&peer_mutex);
}
static void peer_path(char *p, size_t n, int fd, const struct sockaddr_storage *me) {
  int port = me->ss_family == AF_INET6 ? ntohs(((const struct sockaddr_in6 *)me)->sin6_port) : ntohs(((const struct sockaddr_in *)me)->sin_port);
  snprintf(p, n, "%s/peers/%s-%d", net_dir, sock_proto(fd), port);
}
void net_connected(int fd, const struct sockaddr_storage *asked_to, const struct sockaddr_storage *to) {
  char addr[INET6_ADDRSTRLEN] = "";
  // only where net_dest puts a connection on loopback: the helper's (egress.c), loopback, the unspecified address, the virtual
  // network (v4-mapped too) but the Mac
  uint32_t v4 = 0x7f000001;  // ("::1", "::")
  if (asked_to->ss_family == AF_INET) v4 = ntohl(((const struct sockaddr_in *)asked_to)->sin_addr.s_addr);
  else if (asked_to->ss_family == AF_INET6) {
    const struct in6_addr *a6 = &((const struct sockaddr_in6 *)asked_to)->sin6_addr;
    if (IN6_IS_ADDR_V4MAPPED(a6)) { memcpy(&v4, &a6->s6_addr[12], 4); v4 = ntohl(v4); }
    else if (!IN6_IS_ADDR_LOOPBACK(a6) && !IN6_IS_ADDR_UNSPECIFIED(a6)) return;
  }
  int to_port = on_loopback(to), helped = egress_on() && (to_port == egress_proxy_port() || to_port == egress_dns_port());
  if (!helped && (v4 == HOST_GATEWAY || !(v4 == 0 || (v4 >> 24) == 127 || is_vnet(v4)))) return;
  if (asked_to->ss_family == AF_INET) {
    struct in_addr a = ((const struct sockaddr_in *)asked_to)->sin_addr;
    if (!a.s_addr) a.s_addr = htonl(INADDR_LOOPBACK);
    inet_ntop(AF_INET, &a, addr, sizeof addr);
  } else if (asked_to->ss_family == AF_INET6) {
    struct in6_addr a = ((const struct sockaddr_in6 *)asked_to)->sin6_addr;
    if (IN6_IS_ADDR_UNSPECIFIED(&a)) a = in6addr_loopback;
    else if (IN6_IS_ADDR_V4MAPPED(&a) && !memcmp(&a.s6_addr[12], "\0\0\0\0", 4)) a.s6_addr[12] = 127, a.s6_addr[15] = 1;
    inet_ntop(AF_INET6, &a, addr, sizeof addr);
  } else return;
  struct sockaddr_storage me;
  socklen_t ml = sizeof me;
  if (getsockname(fd, (void *)&me, &ml)) return;
  int tport = to->ss_family == AF_INET6 ? ntohs(((const struct sockaddr_in6 *)to)->sin6_port) : ntohs(((const struct sockaddr_in *)to)->sin_port);
  char p[1200], old[1024], out[1024];
  peer_path(p, sizeof p, fd, &me);
  int lk = peer_lock();
  // this one first, then the others' (another port's) as they were, newest first
  int o = snprintf(out, sizeof out, "%d %d %s", tport, asked_to->ss_family == AF_INET6 ? 6 : 4, addr), kept = 1;
  // (to the helper, the port asked for too: its own is every connection's it makes)
  if (helped) o += snprintf(out + o, sizeof out - o, " %d", ntohs(asked_to->ss_family == AF_INET6 ? ((const struct sockaddr_in6 *)asked_to)->sin6_port : ((const struct sockaddr_in *)asked_to)->sin_port));
  o += snprintf(out + o, sizeof out - o, "\n");
  if (!reg_read(p, old, sizeof old))
    for (char *save, *line = strtok_r(old, "\n", &save); line && kept < PEER_LINES; line = strtok_r(NULL, "\n", &save)) {
      if (atoi(line) == tport || o + strlen(line) + 2 > sizeof out) continue;
      o += snprintf(out + o, sizeof out - o, "%s\n", line);
      kept++;
    }
  reg_write(p, out);
  peer_unlock(lk);
}
// the address fd's connect asked for (net_connected), its peer being at host port tport: its family, the
// address in out; 0 if not known
// a connection a listener took: the IPv4 address its peer's connect asked for (the peer's record,
// net_connected's, under the peer's port: its line for this socket's port), as Linux gives the
// connection's own address; 0, or -1 when not known
static int asked_of_me(int fd, uint32_t *out) {
  struct sockaddr_in me, peer;
  socklen_t ml = sizeof me, pl = sizeof peer;
  if (getsockname(fd, (void *)&me, &ml) || getpeername(fd, (void *)&peer, &pl) || me.sin_family != AF_INET || peer.sin_family != AF_INET) return -1;
  char p[1200], v[1024], addr[INET6_ADDRSTRLEN];
  snprintf(p, sizeof p, "%s/peers/%s-%d", net_dir, sock_proto(fd), ntohs(peer.sin_port));
  if (reg_read(p, v, sizeof v)) return -1;
  for (char *save, *line = strtok_r(v, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
    int tp, f;
    if (sscanf(line, "%d %d %45s", &tp, &f, addr) != 3 || tp != ntohs(me.sin_port)) continue;
    return f == 4 && inet_pton(AF_INET, addr, out) == 1 ? 0 : -1;
  }
  return -1;
}
static int peer_asked(int fd, int tport, uint8_t out[16], int *aport) {
  struct sockaddr_storage me;
  socklen_t ml = sizeof me;
  if (getsockname(fd, (void *)&me, &ml) || (me.ss_family != AF_INET && me.ss_family != AF_INET6)) return 0;
  char p[1200], v[1024], addr[INET6_ADDRSTRLEN];
  peer_path(p, sizeof p, fd, &me);
  if (reg_read(p, v, sizeof v)) return 0;
  for (char *save, *line = strtok_r(v, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
    int tp, f, ap = 0;
    if (sscanf(line, "%d %d %45s %d", &tp, &f, addr, &ap) < 3 || tp != tport) continue;
    if (aport) *aport = ap;
    if (f == 4 && me.ss_family == AF_INET && inet_pton(AF_INET, addr, out) == 1) return AF_INET;
    if (f == 6 && me.ss_family == AF_INET6 && inet_pton(AF_INET6, addr, out) == 1) return AF_INET6;
    return 0;
  }
  return 0;
}
struct nls_entry nls[MAXNL] = {0};
int nnl = 0;
pthread_mutex_t nl_lock = PTHREAD_MUTEX_INITIALIZER;  // (a slot taken, a slot given back)
// a netlink socket's other end, a descriptor of its own (mq_notify's SIGEV_THREAD writes to it): -1 if fd is none
int nl_peer_dup(int fd) {
  pthread_mutex_lock(&nl_lock);
  int i = nl_index(fd), r = i >= 0 ? fcntl(nls[i].peer, F_DUPFD_CLOEXEC, 0) : -1;
  pthread_mutex_unlock(&nl_lock);
  return r;
}
int nl_index(int fd) { if (fd < 0) return -1; for (int i = 0; i < nnl; i++) if (nls[i].fd == fd) return i; return -1; }

static void nl_put(char *buf, size_t *off, uint16_t type, uint16_t flags, uint32_t seq, const void *body, size_t blen) {
  uint32_t len = (uint32_t)(16 + blen);
  char *h = buf + *off;
  *(uint32_t *)h = len; *(uint16_t *)(h + 4) = type; *(uint16_t *)(h + 6) = flags; *(uint32_t *)(h + 8) = seq; *(uint32_t *)(h + 12) = (uint32_t)getpid();  // the port id getsockname reports
  memcpy(h + 16, body, blen);
  *off += (len + 3) & ~3u;
}
static size_t rta(unsigned char *b, size_t off, uint16_t type, const void *data, size_t n) {
  *(uint16_t *)(b + off) = 4 + n; *(uint16_t *)(b + off + 2) = type;
  memcpy(b + off + 4, data, n);
  return off + ((4 + n + 3) & ~3u);
}
void nl_request(int i, guest_io_t *io) {
  if (io->size < 16) return;
  char req[16];
  guest_io_copy(io, req, sizeof req);
  uint16_t type = *(uint16_t *)(req + 4);
  uint32_t seq = *(uint32_t *)(req + 8);
  char out[4096]; size_t off = 0;
  uint32_t addrs[2] = {0x7f000001, my_ip};
  int nif = my_ip ? 2 : 1;
  const char *names[2] = {"lo", "eth0"};
  for (int k = 0; k < nif; k++) {
    unsigned char body[256]; size_t bl;
    if (type == 18) {  // RTM_GETLINK: struct ifinfomsg, then IFLA_IFNAME, IFLA_MTU
      memset(body, 0, 16);
      *(uint16_t *)(body + 2) = k ? 1 : 772;  // ARPHRD_ETHER / ARPHRD_LOOPBACK
      *(int32_t *)(body + 4) = k + 1;
      *(uint32_t *)(body + 8) = k ? 0x11043 : 0x10049;  // UP|BROADCAST|RUNNING|MULTICAST|LOWER_UP, UP|LOOPBACK|RUNNING|LOWER_UP
      bl = rta(body, 16, 3, names[k], strlen(names[k]) + 1);
      uint32_t mtu = 65536; bl = rta(body, bl, 4, &mtu, 4);
      nl_put(out, &off, 16, 2, seq, body, bl);  // RTM_NEWLINK, NLM_F_MULTI
    } else if (type == 22) {  // RTM_GETADDR: struct ifaddrmsg, then IFA_ADDRESS, IFA_LOCAL, IFA_LABEL
      body[0] = 2; body[1] = k ? 16 : 8; body[2] = 0; body[3] = k ? 0 : 254; *(uint32_t *)(body + 4) = k + 1;
      uint32_t a = htonl(addrs[k]);
      bl = rta(body, 8, 1, &a, 4);
      bl = rta(body, bl, 2, &a, 4);
      bl = rta(body, bl, 3, names[k], strlen(names[k]) + 1);
      nl_put(out, &off, 20, 2, seq, body, bl);  // RTM_NEWADDR
    }
  }
  int32_t zero = 0;
  nl_put(out, &off, 3, 2, seq, &zero, 4);  // NLMSG_DONE
  send(nls[i].peer, out, off, 0);
}

// The outside for a container kept in (--no-outbound) whose network allows some of it (--egress FILE). The
// engine's Seatbelt profile lets it connect to loopback only, so a copy of dockless started before it, the
// helper, connects for it, and it alone decides: FILE, which the engine cannot write, lists what is allowed,
// a line each (HOST PORT; docs/architecture.md has the whole of it).
//
// A name allowed is given an address of its own (198.18.0.0/15) by the helper's name server, so that the
// address a program then connects to says which name it meant, whatever the protocol: no other server that
// shares the name's address is reached by it, and no name is looked up outside until it is connected to. The
// engine tells the helper where a socket of the guest's is to go, by the socket's own port, and connects it to
// the helper's.
#include "run.h"
#include "egress.h"
#include <ctype.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <spawn.h>
#include <sys/resource.h>
#include <sys/wait.h>

extern char **environ;
extern char self_exe[];

enum { CONTROL = 3, PORT_WEB = 0, PORT_ANY = -1 };
#define SYNTHETIC 0xC6120000u  // 198.18.0.0/15, kept for benchmarks: no server's
#define SYNTHETIC_COUNT 0x20000u
#define GATEWAY 0x0A59FFFEu    // 10.89.255.254, the Mac (sys/sys.h's HOST_GATEWAY)
#define GATEWAY_NAME "host.docker.internal"
struct ask { uint32_t addr; uint16_t port, from; };  // (host byte order; from: the guest socket's own port)
struct ports { uint16_t proxy, dns; };

// ---- the engine's side
static pthread_mutex_t channel = PTHREAD_MUTEX_INITIALIZER;
static int control = -1;
static struct ports at;

static int transfer(int fd, void *p, size_t n, int out) {
  for (size_t k = 0; k < n;) {
    ssize_t r = out ? send(fd, (char *)p + k, n - k, 0) : recv(fd, (char *)p + k, n - k, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    k += (size_t)r;
  }
  return 0;
}
static void quiet(int fd) { int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one); }

int egress_start(const char *rules, const char *log) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return -1;
  int theirs = fcntl(pair[1], F_DUPFD_CLOEXEC, CONTROL + 1), ok = 0;  // (above the descriptor it becomes)
  close(pair[1]);
  fcntl(pair[0], F_SETFD, FD_CLOEXEC);
  quiet(pair[0]);
  posix_spawnattr_t attr;
  posix_spawn_file_actions_t actions;
  char *args[] = {self_exe, "__egress", (char *)rules, (char *)log, NULL};
  pid_t pid;
  if (!posix_spawnattr_init(&attr)) {
    if (!posix_spawn_file_actions_init(&actions)) {
      // (a group of its own: a signal to the engine's is not its; it ends as the engine's end of the pair closes)
      ok = theirs >= 0 && !posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP) &&
           !posix_spawnattr_setpgroup(&attr, 0) && !posix_spawn_file_actions_adddup2(&actions, theirs, CONTROL) &&
           !posix_spawn_file_actions_addinherit_np(&actions, STDERR_FILENO) && !posix_spawn(&pid, self_exe, &actions, &attr, args, environ);
      posix_spawn_file_actions_destroy(&actions);
    }
    posix_spawnattr_destroy(&attr);
  }
  if (theirs >= 0) close(theirs);
  struct timeval limit = {10, 0};
  setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
  if (!ok || transfer(pair[0], &at, sizeof at, 0) || !at.proxy || !at.dns) { close(pair[0]); return -1; }
  control = pair[0];
  return 0;
}
int egress_on(void) { return at.proxy != 0; }  // (the helper gone too: nothing outside then, rather than an answer of another kind)
int egress_proxy_port(void) { return at.proxy; }
int egress_dns_port(void) { return at.dns; }
int egress_ask(uint32_t addr, int port, int from) {
  struct ask q = {addr, (uint16_t)port, (uint16_t)from};
  int32_t r = -1;
  pthread_mutex_lock(&channel);
  if (control >= 0 && (transfer(control, &q, sizeof q, 1) || transfer(control, &r, sizeof r, 0))) {
    fprintf(stderr, "dockless: the egress helper is gone: nothing outside is reached any more\n");
    close(control);
    control = -1;
    r = -1;
  }
  pthread_mutex_unlock(&channel);
  return r ? -1 : 0;
}

// ---- the rules
// HOST: a name, *.NAME (the names below it), * (every name but the Mac's, which is named itself), an IPv4 address or ADDRESS/BITS. PORT: a number,
// * (every one) or web (80 and 443)
struct rule { char host[256]; int is_ip, port; uint32_t net, mask; };
static struct rule *rules;
static int nrules;

int egress_rules(const char *text) {
  struct rule *made = NULL;
  int n = 0;
  char line[320];
  while (*text) {
    size_t l = strcspn(text, "\n");
    if (l && l < sizeof line) {
      memcpy(line, text, l);
      line[l] = 0;
      char port[16];
      struct rule r = {0};
      if (sscanf(line, "%255s %15s", r.host, port) == 2) {
        r.port = !strcmp(port, "web") ? PORT_WEB : !strcmp(port, "*") ? PORT_ANY : atoi(port);
        char ip[256];
        strlcpy(ip, r.host, sizeof ip);
        char *slash = strchr(ip, '/');
        int bits = 32;
        if (slash) { *slash = 0; bits = atoi(slash + 1); }
        struct in_addr a;
        if (inet_pton(AF_INET, ip, &a) == 1 && bits >= 0 && bits <= 32) {
          r.is_ip = 1;
          r.mask = bits ? ~0u << (32 - bits) : 0;
          r.net = ntohl(a.s_addr) & r.mask;
        }
        struct rule *more = r.port >= PORT_ANY && (r.is_ip || !slash) ? realloc(made, (size_t)(n + 1) * sizeof *made) : NULL;
        if (more) { made = more; made[n++] = r; }
      }
    }
    text += l + (text[l] == '\n');
  }
  free(rules);
  rules = made;
  nrules = n;
  return n;
}
static int port_ok(const struct rule *r, int port) {  // (port 0: any of the rule's)
  return !port || r->port == PORT_ANY || (r->port == PORT_WEB ? port == 80 || port == 443 : port == r->port);
}
int egress_name_ok(const char *name, int port) {
  size_t n = strlen(name);
  for (int k = 0; k < nrules; k++) {
    const struct rule *r = &rules[k];
    if (r->is_ip || !port_ok(r, port)) continue;
    if (!strcasecmp(r->host, name)) return 1;
    if (!strcasecmp(name, GATEWAY_NAME)) continue;
    if (!strcmp(r->host, "*")) return 1;
    size_t h = strlen(r->host);
    if (!strncmp(r->host, "*.", 2) && n > h - 1 && !strcasecmp(name + n - (h - 1), r->host + 1)) return 1;
  }
  return 0;
}
int egress_ip_ok(uint32_t ip, int port) {
  for (int k = 0; k < nrules; k++)
    if (rules[k].is_ip && (ip & rules[k].mask) == rules[k].net && port_ok(&rules[k], port)) return 1;
  return 0;
}
// an address of the internet at large: a name allowed that leads elsewhere (the LAN, the Mac itself, a
// tailnet) is not followed there, unless a rule names the address. (198.18.0.0/15 is: a VPN on the Mac that
// answers names itself gives its own.)
static int public4(uint32_t a) {
  static const struct { uint32_t net; int bits; } not[] = {
    {0x00000000, 8}, {0x0A000000, 8}, {0x64400000, 10}, {0x7F000000, 8}, {0xA9FE0000, 16}, {0xAC100000, 12},
    {0xC0000000, 24}, {0xC0A80000, 16}, {0xE0000000, 3},
  };
  for (size_t k = 0; k < sizeof not / sizeof *not; k++) if ((a >> (32 - not[k].bits)) == (not[k].net >> (32 - not[k].bits))) return 0;
  return 1;
}
static uint32_t word(const struct in6_addr *a, int k) { uint32_t w; memcpy(&w, a->s6_addr + 4 * k, 4); return ntohl(w); }
int egress_public(const struct sockaddr *sa) {
  if (sa->sa_family == AF_INET) return public4(ntohl(((const struct sockaddr_in *)(const void *)sa)->sin_addr.s_addr));
  if (sa->sa_family != AF_INET6) return 0;
  const struct in6_addr *a = &((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr;
  if (IN6_IS_ADDR_V4MAPPED(a)) return public4(word(a, 3));
  if (word(a, 0) == 0x0064FF9B && !word(a, 1) && !word(a, 2)) return public4(word(a, 3));  // NAT64: the IPv4 address in it
  return (a->s6_addr[0] >> 5) == 1 && word(a, 0) >> 16 != 0x2002 && word(a, 0) != 0x20010000;  // global, not 6to4 or Teredo (IPv4 inside)
}
static int is_own(const struct sockaddr *sa) {  // an address of the Mac's
  struct ifaddrs *list, *i;
  if (getifaddrs(&list)) return 1;
  int own = 0;
  for (i = list; i && !own; i = i->ifa_next) {
    if (!i->ifa_addr || i->ifa_addr->sa_family != sa->sa_family) continue;
    if (sa->sa_family == AF_INET) own = ((struct sockaddr_in *)(void *)i->ifa_addr)->sin_addr.s_addr == ((const struct sockaddr_in *)(const void *)sa)->sin_addr.s_addr;
    else if (sa->sa_family == AF_INET6) own = IN6_ARE_ADDR_EQUAL(&((struct sockaddr_in6 *)(void *)i->ifa_addr)->sin6_addr, &((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr);
  }
  freeifaddrs(list);
  return own;
}

// ---- the helper. One lock over the rules, the names given addresses and the connections asked for
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static const char *rules_path;
static struct timespec rules_time;
static ino_t rules_ino;
static char **names;  // names[k]: the name of SYNTHETIC + k
static uint32_t nnames = 1;
static struct { uint32_t addr; uint16_t port; } asked[65536];  // by the guest socket's port

// lock held: the file as it is now (the server replaces it whole); none, or not to be read: nothing allowed
static void refresh(void) {
  struct stat st;
  if (stat(rules_path, &st)) { egress_rules(""); rules_ino = 0; return; }
  if (st.st_ino == rules_ino && !memcmp(&st.st_mtimespec, &rules_time, sizeof rules_time)) return;
  int fd = open(rules_path, O_RDONLY | O_CLOEXEC);
  char *text = fd >= 0 && !fstat(fd, &st) ? calloc(1, (size_t)st.st_size + 1) : NULL;
  int ok = text && read(fd, text, (size_t)st.st_size) == st.st_size;
  egress_rules(ok ? text : "");
  rules_ino = ok ? st.st_ino : 0;
  rules_time = st.st_mtimespec;
  free(text);
  if (fd >= 0) close(fd);
}
// lock held: the address that stands for a name, given one if it has none; 0: no more
static uint32_t address_of(const char *name) {
  if (!strcasecmp(name, GATEWAY_NAME)) return GATEWAY;
  if (!names && !(names = calloc(SYNTHETIC_COUNT, sizeof *names))) return 0;
  for (uint32_t k = 1; k < nnames; k++) if (!strcasecmp(names[k], name)) return SYNTHETIC + k;
  if (nnames + 1 >= SYNTHETIC_COUNT || !(names[nnames] = strdup(name))) return 0;
  return SYNTHETIC + nnames++;
}
// lock held: the name an address stands for, or NULL
static const char *name_of(uint32_t addr) {
  if (addr == GATEWAY) return GATEWAY_NAME;
  uint32_t k = addr - SYNTHETIC;
  return names && k && k < nnames ? names[k] : NULL;
}
// lock held
static int allowed(uint32_t addr, int port) {
  refresh();
  if (!port) return 0;
  const char *name = name_of(addr);
  return name ? egress_name_ok(name, port) : egress_ip_ok(addr, port);
}

// ---- the log: a line a connection, or a name refused ("TIME TAB WHAT TAB HOST TAB PORT", PORT - for a name), for
// dockless egress log. LOG_MAX bytes and as many before them (LOG.1) are kept, whatever the guest asks for
#define LOG_MAX (4 << 20)
static const char *log_path;
static int log_fd = -1;
static off_t log_size;
static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;
static void log_open(void) {
  struct stat st;
  log_fd = open(log_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
  log_size = log_fd >= 0 && !fstat(log_fd, &st) ? st.st_size : 0;
}
static void note(const char *what, const char *name, uint32_t addr, int port) {
  if (!log_path) return;
  char line[400], host[256], number[8] = "-";
  if (name) strlcpy(host, name, sizeof host);
  else snprintf(host, sizeof host, "%u.%u.%u.%u", addr >> 24, addr >> 16 & 255, addr >> 8 & 255, addr & 255);
  if (port) snprintf(number, sizeof number, "%d", port);
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  int n = snprintf(line, sizeof line, "%ld.%03ld\t%s\t%s\t%s\n", now.tv_sec, now.tv_nsec / 1000000, what, host, number);
  pthread_mutex_lock(&log_lock);
  if (log_fd >= 0 && log_size + n > LOG_MAX) {
    char old[PATH_MAX];
    snprintf(old, sizeof old, "%s.1", log_path);
    rename(log_path, old);
    close(log_fd);
    log_open();
  }
  if (log_fd >= 0 && write(log_fd, line, (size_t)n) == n) log_size += n;
  pthread_mutex_unlock(&log_lock);
}

// A query's answer in out (512 bytes at least), its length; 0: none is given. A for a name allowed; its other
// types have no records; a name not allowed does not exist
size_t egress_answer(const uint8_t *q, size_t n, uint8_t *out) {
  if (n < 12 || (q[2] & 0x80)) return 0;
  char name[256];
  size_t p = 12, o = 0;
  int bad = (q[2] & 0x78) || q[4] || q[5] != 1;  // (a standard query of one question)
  while (!bad && p < n && q[p]) {
    size_t l = q[p++];
    if (l > 63 || p + l > n || o + l + 2 > sizeof name) { bad = 1; break; }
    for (size_t k = 0; k < l; k++) {
      uint8_t c = q[p + k];
      if (!isalnum(c) && c != '-' && c != '_') bad = 1;  // (nor a dot inside a label)
      name[o++] = (char)c;
    }
    name[o++] = '.';
    p += l;
  }
  if (!bad && (p + 5 > n || !o)) bad = 1;
  memset(out, 0, 12);
  memcpy(out, q, 2);
  out[2] = 0x80 | (q[2] & 0x79);
  out[3] = 0x80;
  if (bad) { out[3] |= 1; return 12; }  // FORMERR
  name[o - 1] = 0;
  p++;
  int type = q[p] << 8 | q[p + 1], class = q[p + 2] << 8 | q[p + 3];
  p += 4;
  memcpy(out + 12, q + 12, p - 12);  // (a name's 255 bytes and 5 at most)
  out[5] = 1;
  pthread_mutex_lock(&lock);
  refresh();
  int ok = class == 1 && egress_name_ok(name, 0);
  uint32_t a = ok && type == 1 ? address_of(name) : 0;
  pthread_mutex_unlock(&lock);
  if (!ok) {  // NXDOMAIN
    if (type == 1 && class == 1) note("refused", name, 0, 0);  // (once a lookup: AAAA is asked beside it)
    out[3] |= 3;
    return p;
  }
  if (type != 1) return p;
  if (!a) { out[3] |= 2; return p; }  // SERVFAIL
  const uint8_t record[16] = {0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, (uint8_t)(a >> 24), (uint8_t)(a >> 16), (uint8_t)(a >> 8), (uint8_t)a};
  memcpy(out + p, record, sizeof record);
  out[7] = 1;
  return p + sizeof record;
}

static int listener(int type, uint16_t *port) {
  int s = socket(AF_INET, type, 0);
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t l = sizeof a;
  if (s < 0 || bind(s, (void *)&a, sizeof a) || (type == SOCK_STREAM && listen(s, 128)) || getsockname(s, (void *)&a, &l)) return -1;
  *port = ntohs(a.sin_port);
  return s;
}
static void *serve_names(void *arg) {
  int s = (int)(intptr_t)arg;
  uint8_t q[1500], out[512];
  for (;;) {
    struct sockaddr_storage from;
    socklen_t l = sizeof from;
    ssize_t n = recvfrom(s, q, sizeof q, 0, (void *)&from, &l);
    size_t k = n > 0 ? egress_answer(q, (size_t)n, out) : 0;
    if (k) sendto(s, out, k, 0, (void *)&from, l);
  }
  return NULL;
}
static void names_over_tcp(int s) {
  uint8_t len[2], q[1500], out[514];
  while (!transfer(s, len, 2, 0)) {
    size_t n = (size_t)(len[0] << 8 | len[1]);
    if (n > sizeof q || transfer(s, q, n, 0)) return;
    size_t k = egress_answer(q, n, out + 2);
    out[0] = (uint8_t)(k >> 8);
    out[1] = (uint8_t)k;
    if (!k || transfer(s, out, k + 2, 1)) return;
  }
}

static int dial(const struct sockaddr *to, socklen_t len, int ms) {
  int s = socket(to->sa_family, SOCK_STREAM, 0);
  if (s < 0) return -1;
  quiet(s);
  fcntl(s, F_SETFL, O_NONBLOCK);
  int e = connect(s, to, len) ? errno : 0;
  if (e == EINPROGRESS) {
    struct pollfd p = {s, POLLOUT, 0};
    socklen_t l = sizeof e;
    if (poll(&p, 1, ms) != 1 || getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &l)) e = ETIMEDOUT;
  }
  if (!e) return s;
  close(s);
  return -1;
}
// where a connection asked for goes, looked up now; -1 not reached, or not allowed (any more)
static int reach(uint32_t addr, int port, char name[256], const char **what) {
  *what = "refused";
  pthread_mutex_lock(&lock);
  int ok = allowed(addr, port);
  const char *n = name_of(addr);
  strlcpy(name, n ? n : "", 256);
  pthread_mutex_unlock(&lock);
  if (!ok) return -1;
  *what = "failed";
  struct sockaddr_in to = {.sin_len = sizeof to, .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(addr == GATEWAY ? INADDR_LOOPBACK : addr)};
  if (addr == GATEWAY || !name[0]) return dial((void *)&to, sizeof to, 30000);
  char service[8];
  snprintf(service, sizeof service, "%d", port);
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV}, *list = NULL;
  if (getaddrinfo(name, service, &hints, &list)) return -1;
  int s = -1, tried = 0;
  for (struct addrinfo *i = list; i && s < 0; i = i->ai_next) {
    int fine = egress_public(i->ai_addr) && !is_own(i->ai_addr);
    if (!fine && i->ai_family == AF_INET) {
      pthread_mutex_lock(&lock);
      fine = egress_ip_ok(ntohl(((struct sockaddr_in *)(void *)i->ai_addr)->sin_addr.s_addr), port);
      pthread_mutex_unlock(&lock);
    }
    tried |= fine;
    if (fine) s = dial(i->ai_addr, i->ai_addrlen, i->ai_next ? 5000 : 30000);
  }
  if (!tried) *what = "refused-private";
  freeaddrinfo(list);
  return s;
}
// closed with a reset: the program's connection was made with the helper, and this tells it of the other's failure
static void reset(int s) {
  struct linger now = {1, 0};
  setsockopt(s, SOL_SOCKET, SO_LINGER, &now, sizeof now);
  close(s);
}
struct way { int from, to, eof; size_t off, len; char buf[32768]; };
static int step(struct way *w, int in, int out) {
  if (in && !w->len && !w->eof) {
    ssize_t n = recv(w->from, w->buf, sizeof w->buf, 0);
    if (n < 0) return errno == EAGAIN || errno == EINTR ? 0 : -1;
    if (!n) { w->eof = 1; shutdown(w->to, SHUT_WR); }
    w->off = 0;
    w->len = (size_t)n;
    out = 1;
  }
  if (out && w->len) {
    ssize_t n = send(w->to, w->buf + w->off, w->len, 0);
    if (n < 0) return errno == EAGAIN || errno == EINTR ? 0 : -1;
    w->off += (size_t)n;
    w->len -= (size_t)n;
  }
  return 0;
}
static void *serve_connection(void *arg) {
  int guest = (int)((intptr_t)arg >> 16), from = (int)((intptr_t)arg & 0xffff);
  pthread_mutex_lock(&lock);
  uint32_t addr = asked[from].addr;
  int port = asked[from].port;
  asked[from].port = 0;
  pthread_mutex_unlock(&lock);
  if (!port) { reset(guest); return NULL; }  // (no socket of the guest's)
  if (addr == EGRESS_NAMESERVER) { names_over_tcp(guest); close(guest); return NULL; }
  char name[256];
  const char *what;
  int out = reach(addr, port, name, &what), one = 1;
  note(out >= 0 ? "connected" : what, name[0] ? name : NULL, addr, port);
  struct way *w = out >= 0 ? calloc(2, sizeof *w) : NULL;
  if (!w) {
    if (out >= 0) close(out);
    reset(guest);
    return NULL;
  }
  fcntl(guest, F_SETFL, O_NONBLOCK);
  for (int k = 0; k < 2; k++) {
    int s = k ? out : guest;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    w[k].from = s;
    w[k].to = k ? guest : out;
  }
  int failed = 0;
  while (!failed && !(w[0].eof && w[1].eof)) {
    // (a descriptor asked for nothing is left out: its hangup would be told again and again)
    struct pollfd p[4];
    for (int k = 0; k < 2; k++) {
      p[2 * k] = (struct pollfd){w[k].len || w[k].eof ? -1 : w[k].from, POLLIN, 0};
      p[2 * k + 1] = (struct pollfd){w[k].len ? w[k].to : -1, POLLOUT, 0};
    }
    if (poll(p, 4, -1) < 0) { failed = errno != EINTR; continue; }
    for (int k = 0; k < 2 && !failed; k++) failed = step(&w[k], p[2 * k].revents != 0, p[2 * k + 1].revents != 0);
  }
  free(w);
  if (failed) { reset(guest); reset(out); }
  else { close(guest); close(out); }
  return NULL;
}
static void *serve_connections(void *arg) {
  int s = (int)(intptr_t)arg;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  for (;;) {
    struct sockaddr_in from;
    socklen_t l = sizeof from;
    int c = accept(s, (void *)&from, &l);
    if (c < 0) { if (errno != EINTR && errno != ECONNABORTED) usleep(10000); continue; }  // (no descriptor left: later)
    quiet(c);
    pthread_t t;
    if (pthread_create(&t, &attr, serve_connection, (void *)((intptr_t)c << 16 | ntohs(from.sin_port)))) reset(c);
  }
  return NULL;
}

// The helper reads what the guest sends (its name queries), so it has a profile of its own: IP connections,
// loopback listening, the system's resolver, the rules and the log, no other file and no program
static int quote_dir(const char *file, char out[2 * PATH_MAX]) {  // the directory of a file, as a rule spells it
  char dir[PATH_MAX], real[PATH_MAX];
  strlcpy(dir, file, sizeof dir);
  char *slash = strrchr(dir, '/');
  if (!slash) return -1;
  *slash = 0;
  if (!realpath(dir, real)) return -1;
  size_t k = 0;
  for (const char *s = real; *s; s++) { if (*s == '"' || *s == '\\') out[k++] = '\\'; out[k++] = *s; }
  out[k] = 0;
  return 0;
}
static int confine(void) {
  if (getenv("DOCKLESS_NO_SANDBOX") || sandbox_check(getpid(), NULL, 0) == 1) return 0;
  char quoted[2 * PATH_MAX], logs[2 * PATH_MAX], profile[6 * PATH_MAX + 1536], extra[4 * PATH_MAX + 128] = "";
  if (quote_dir(rules_path, quoted) || (log_path && quote_dir(log_path, logs))) return -1;
  if (log_path) {
    const char *file = strrchr(log_path, '/') + 1;  // (dockless's own name for it: nothing to quote)
    snprintf(extra, sizeof extra, "(allow file-read* file-write* (literal \"%s/%s\") (literal \"%s/%s.1\"))", logs, file, logs, file);
  }
  snprintf(profile, sizeof profile,
           "(version 1)(deny default)(allow sysctl-read)"
           "(allow network-outbound (remote ip \"*:*\") (literal \"/private/var/run/mDNSResponder\"))"
           "(allow network-bind (local ip \"localhost:*\"))(allow network-inbound (local ip \"localhost:*\"))"
           "(allow file-read* (subpath \"/usr/lib\") (subpath \"/System/Library\") (subpath \"/System/Cryptexes\") (subpath \"/private/var/db/dyld\")"
           " (literal \"/\") (literal \"/private/etc/hosts\") (literal \"/private/etc/resolv.conf\") (literal \"/private/var/run/resolv.conf\")"
           " (literal \"/private/etc/services\") (literal \"/dev/null\") (literal \"/dev/urandom\") (subpath \"%s\"))"
           "(allow file-read-metadata)%s", quoted, extra);
  char *err = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  if (sandbox_init(profile, 0, &err)) { fprintf(stderr, "dockless: the egress helper's sandbox: %s\n", err ? err : "?"); return -1; }
#pragma clang diagnostic pop
  return 0;
}

int dkl_egress_main(const char *path, const char *log) {
  rules_path = path;
  log_path = log;
  signal(SIGPIPE, SIG_IGN);
  struct rlimit files = {0};
  if (!getrlimit(RLIMIT_NOFILE, &files) && files.rlim_cur < 10240) { files.rlim_cur = files.rlim_max < 10240 ? files.rlim_max : 10240; setrlimit(RLIMIT_NOFILE, &files); }
  if (confine()) return 1;
  if (log_path) log_open();
  struct ports p;
  int proxy = listener(SOCK_STREAM, &p.proxy), dns = listener(SOCK_DGRAM, &p.dns);
  pthread_t t;
  if (proxy < 0 || dns < 0 || pthread_create(&t, NULL, serve_names, (void *)(intptr_t)dns) ||
      pthread_create(&t, NULL, serve_connections, (void *)(intptr_t)proxy) || transfer(CONTROL, &p, sizeof p, 1)) return 1;
  struct ask q;
  while (!transfer(CONTROL, &q, sizeof q, 0)) {
    pthread_mutex_lock(&lock);
    int32_t r = q.port && ((q.addr == EGRESS_NAMESERVER && q.port == 53) || allowed(q.addr, q.port)) ? 0 : 1;
    if (!r) { asked[q.from].addr = q.addr; asked[q.from].port = q.port; }
    else note("refused", name_of(q.addr), q.addr, q.port);
    pthread_mutex_unlock(&lock);
    if (transfer(CONTROL, &r, sizeof r, 1)) break;
  }
  return 0;  // (the engine ended)
}

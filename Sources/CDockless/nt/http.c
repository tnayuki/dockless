// The HTTP Server API's driver, \Device\Http (http.sys), as the image's own httpapi.dll asks it: IIS's W3SVC and
// WAS make a server session, URL groups and request queues on it, and its worker processes take the requests
// from the queues and answer them. What httpapi sends was learned by looking at it here, at this boundary: the
// requests' and responses' bodies are http.h's structures (HTTP_REQUEST_V2, HTTP_RESPONSE_V2), the rest a few
// identifiers and sizes.
//
// \Device\Http\Communication is the control channel (a session's and its URL groups' calls); a queue is a file
// \Device\Http\ReqQueue\<name>, made by one process and opened by others by its name. A URL added to a group
// whose queue is bound has its port listened on, on the Mac's loopback as a socket of the container's is (nt/afd.c);
// a thread here accepts the connections and reads the requests, each given to the queue its URL's group is bound
// to: to a receive pending on it, or kept for the next, and a demand start pending on the queue (WAS's, which
// starts a worker process for it) done when a request finds no receive waiting.
//
// An https URL's connections are the TLS program's to open (windows/guest/tls.c, a process of the engine's own in
// the container): Schannel there does the handshake with the certificate bound to the port (nt/httpcfg.c), whose
// key the container's lsass and KeyIso hold. It asks for a connection, for what comes on it and for what is to go
// out on it at a device, \\.\DocklessTls, and gives back what it decrypts, which is read here as a plain
// connection's data is.
#include "nt.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>

#define PENDING 0x103u
#define NOT_FOUND 0xc0000225u

static int debug;
#define HLOG(...) do { if (debug) fprintf(stderr, __VA_ARGS__); } while (0)

enum { OP_RECEIVE = 1, OP_DEMAND, OP_BODY, OP_DISCONNECT };

struct http_conn;
typedef struct http_req {
  struct http_req *next;  // the queue's, not yet received
  uint64_t id;
  struct http_conn *c;
  struct http_queue *q;
  char *head;  // the request line and the headers, as received (NUL-terminated)
  size_t nhead;
  uint64_t ctx;  // the URL's context
  uint64_t body_left;  // what of the body is still to be read (Content-Length; a chunk's, chunked)
  int chunked, close;  // its body chunked; the connection to close after it
  int chunk_state;  // a chunked body's reading: CH_SIZE ...
  int chunked_out;  // its response chunked (sent in parts with no length)
  nt_op *body_op;  // a read of its body waiting for data
} http_req;

// what is to go out on a connection: n bytes from at; a send left pending till most of it is gone
typedef struct { uint8_t *b; size_t at, n, cap; nt_op *op; } http_out;
enum { OUT_FULL = 4 << 20, OUT_LOW = 1 << 20 };  // (a send is pending while there is more than the first, till the second)

typedef struct http_conn {
  struct http_conn *next;
  int fd, closing;  // (closing: once what is to go out has; fd: -1 for a TLS one's, whose socket is its tls's)
  struct http_tls *tls;
  uint8_t *ssl;  // a TLS one's certificate and keys, as the TLS program tells them (ssl_len bytes)
  uint32_t ssl_len;
  uint64_t id;
  uint16_t guest_port;
  struct sockaddr_storage peer, local;
  char *buf;
  size_t n, cap;
  http_req *cur;  // the request being answered: the next is not read before it is
  http_out out;  // (a plain one's)
  uint64_t drain;  // what of an answered request's body is still to come, read and dropped
} http_conn;

typedef struct http_queue {
  struct http_queue *next;
  int refs;
  char name[256];
  http_req *ready;
  nt_op *ops;  // (on qnext)
} http_queue;

typedef struct http_group {
  struct http_group *next;
  uint64_t id, session;
  http_queue *q;
  struct { uint16_t port; int tls; char host[128], path[512]; uint64_t ctx; } urls[16];
  int nurls;
} http_group;

// a TLS connection between its socket and the TLS program
typedef struct http_tls {
  struct http_tls *next;
  uint64_t id;  // (the connection's)
  int fd, wake[2];
  enum { TLS_HELLO, TLS_READY, TLS_TAKEN } state;  // its ClientHello read; waiting for the program; the program's
  int up;  // its handshake done
  uint64_t since;  // (nt_now_ms) when it came
  http_conn *c;  // NULL once the connection is closed here (what it was answered still goes out)
  uint8_t *in;  // its first bytes, read for the name in them
  size_t nin;
  http_out out;  // plaintext to go out
} http_tls;

static struct { int fd, tls; uint16_t guest, host; } listeners[32];  // (IPv4's and IPv6's loopback each)
static int nlisteners;
static http_conn *conns;
static http_tls *tlses;
static http_queue *queues;
static http_group *groups;
static uint64_t next_id = 0x100;
static int wake_fd[2] = {-1, -1};

static void wake_thread(void) {
  if (wake_fd[1] >= 0) { char c = 0; (void)write(wake_fd[1], &c, 1); }
}

static void dump(const char *what, uint64_t at, uint32_t n) {
  if (!debug) return;
  char line[100];
  HLOG("  http %s %u bytes\n", what, n);
  for (uint32_t i = 0; at && i < n && i < 256; i += 16) {
    int k = snprintf(line, sizeof line, "    %04x:", i);
    for (uint32_t j = i; j < i + 16 && j < n; j++) {
      uint8_t c = 0;
      user_read(self->mm, at + j, &c, 1);
      k += snprintf(line + k, sizeof line - k, " %02x", c);
    }
    HLOG("%s\n", line);
  }
}

// ---- requests left pending (nt/pend.c), kept on their queue

static http_queue *queue_of(nt_handle *o);
static void op_off(nt_op *op) {
  http_queue *q = op->data;
  for (nt_op **p = &q->ops; *p; p = &(*p)->qnext) if (*p == op) { *p = op->qnext; break; }
}
static nt_op *op_pend(int kind, nt_handle *h, uint64_t *a) {
  http_queue *q = queue_of(h);
  nt_op *op = q ? nt_op_new(h, a) : NULL;
  if (!op) return NULL;
  op->kind = kind;
  op->buf = a[8];
  op->len = (uint32_t)a[9];
  op->data = q;
  op->cancel = op_off;
  nt_op_keep(op);
  nt_op **p = &q->ops;
  while (*p) p = &(*p)->qnext;
  *p = op;
  return op;
}
static nt_op *op_take(http_queue *q, int kind) {
  for (nt_op *op = q->ops; op; op = op->qnext)
    if (op->kind == kind) { op_off(op); return op; }
  return NULL;
}

// ---- what is sent on a connection

static void tls_wake(http_tls *t) { char c = 0; (void)write(t->wake[1], &c, 1); }

static int out_put(http_out *o, const char *b, size_t n) {
  if (o->at + o->n + n > o->cap) {
    if (o->at) memmove(o->b, o->b + o->at, o->n);
    o->at = 0;
    size_t cap = o->cap ? o->cap : 16384;
    while (cap < o->n + n) cap *= 2;
    uint8_t *m = cap == o->cap ? o->b : realloc(o->b, cap);
    if (!m) return -1;
    o->b = m, o->cap = cap;
  }
  memcpy(o->b + o->at + o->n, b, n);
  o->n += n;
  return 0;
}
// its first n bytes gone; a send waiting for that done
static void out_took(http_out *o, size_t n) {
  o->at += n, o->n -= n;
  if (!o->n) o->at = 0;
  nt_op *op = o->op;
  if (op && o->n <= OUT_LOW) { o->op = NULL; nt_op_done(op, 0, op->len); }
}
static void out_free(http_out *o) {
  nt_op *op = o->op;
  o->op = NULL;
  if (op) nt_op_done(op, 0xc000020du, 0);  // STATUS_CONNECTION_RESET
  free(o->b);
  *o = (http_out){0};
}
static void out_op_off(nt_op *op) { ((http_out *)op->data)->op = NULL; }

// what a plain connection has to go out sent, as far as its socket takes it: -1 when it is broken
static int flush_out(http_conn *c) {
  while (c->out.n) {
    ssize_t w = send(c->fd, c->out.b + c->out.at, c->out.n, 0);
    if (w < 0 && errno == EINTR) continue;
    if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    if (w <= 0) { out_free(&c->out); c->closing = 1; return -1; }
    out_took(&c->out, (size_t)w);
  }
  return 0;
}

// a response, or more of it, to go out on a connection: 0, or -1 when the connection is gone. What its client is
// slow to take is sent as it takes it, by the connections' thread or the TLS program
static int conn_send(http_conn *c, const char *b, size_t n) {
  if (!c || (!c->tls && c->fd < 0) || out_put(c->tls ? &c->tls->out : &c->out, b, n)) return -1;
  if (c->tls) { tls_wake(c->tls); return 0; }
  if (flush_out(c)) return -1;
  if (c->out.n) wake_thread();
  return 0;
}

// ---- the queues' requests

static http_queue *queue_of(nt_handle *o) {
  return o && o->kind == NT_FILE && !strncmp(o->path, "\\Device\\Http\\ReqQueue", 21) ? o->data : NULL;
}

static void hand_out(http_queue *q);

// a request read whole (its head): to the queue of the group whose URL it is for
static void route(http_conn *c, http_req *r) {
  char path[512] = "/";
  const char *sp = strchr(r->head, ' ');
  if (sp) { size_t n = strcspn(sp + 1, " ?\r\n"); if (n && n < sizeof path) { memcpy(path, sp + 1, n); path[n] = 0; } }
  http_group *best = NULL;
  size_t best_len = 0;
  for (http_group *g = groups; g; g = g->next)
    for (int k = 0; k < g->nurls; k++) {
      size_t n = strlen(g->urls[k].path);
      if (g->urls[k].port != c->guest_port || g->urls[k].tls != !!c->tls || !g->q || strncasecmp(path, g->urls[k].path, n) || (best && n < best_len)) continue;
      best = g, best_len = n, r->ctx = g->urls[k].ctx;
    }
  if (!best) {
    static const char nf[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    conn_send(c, nf, sizeof nf - 1);
    c->closing = 1;
    free(r->head);
    free(r);
    return;
  }
  r->q = best->q;
  http_req **p = &best->q->ready;
  while (*p) p = &(*p)->next;
  *p = r;
  HLOG("  http request %#llx for %s on %s\n", (unsigned long long)r->id, path, best->q->name);
  hand_out(best->q);
}

// what of a connection's data makes a request's head: the request taken off it
static void parse(http_conn *c) {
  if (c->cur || c->closing) return;
  char *end = c->n >= 4 ? memmem(c->buf, c->n, "\r\n\r\n", 4) : NULL;
  if (!end) return;
  size_t nhead = (size_t)(end - c->buf) + 4;
  http_req *r = calloc(1, sizeof *r);
  if (!r || !(r->head = malloc(nhead + 1))) { free(r); c->closing = 1; return; }
  memcpy(r->head, c->buf, nhead);
  r->head[nhead] = 0;
  r->nhead = nhead;
  memmove(c->buf, c->buf + nhead, c->n - nhead);
  c->n -= nhead;
  r->id = next_id++;
  r->c = c;
  for (char *l = strstr(r->head, "\r\n"); l && l[2] != '\r'; l = strstr(l + 2, "\r\n")) {
    if (!strncasecmp(l + 2, "Connection:", 11) && !strncasecmp(l + 13 + strspn(l + 13, " "), "close", 5)) r->close = 1;
    if (!strncasecmp(l + 2, "Content-Length:", 15)) r->body_left = strtoull(l + 17, NULL, 10);
    if (!strncasecmp(l + 2, "Transfer-Encoding:", 18) && strcasestr(l + 20, "chunked") && strcasestr(l + 20, "chunked") < strstr(l + 2, "\r\n")) r->chunked = 1;
  }
  size_t rl = strcspn(r->head, "\r");  // (HTTP/1.0: closed after it unless kept alive)
  if (rl >= 8 && !strncmp(r->head + rl - 8, "HTTP/1.0", 8) && !strcasestr(r->head, "\nConnection: keep-alive")) r->close = 1;
  c->cur = r;
  route(c, r);
}

// ---- HTTP_REQUEST_V2 (http.h), as the receiver's buffer at va holds it: the structure, then what its pointers
// point at (the raw URL, the cooked one in UTF-16, the headers' values, the addresses)
static const char *const known[41] = {
  "Cache-Control", "Connection", "Date", "Keep-Alive", "Pragma", "Trailer", "Transfer-Encoding", "Upgrade", "Via", "Warning",
  "Allow", "Content-Length", "Content-Type", "Content-Encoding", "Content-Language", "Content-Location", "Content-MD5",
  "Content-Range", "Expires", "Last-Modified", "Accept", "Accept-Charset", "Accept-Encoding", "Accept-Language",
  "Authorization", "Cookie", "Expect", "From", "Host", "If-Match", "If-Modified-Since", "If-None-Match", "If-Range",
  "If-Unmodified-Since", "Max-Forwards", "Proxy-Authorization", "Referer", "Range", "TE", "Translate", "User-Agent"};
static const char *const verbs[] = {"", "", "", "OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "CONNECT", "TRACK",
                                    "MOVE", "COPY", "PROPFIND", "PROPPATCH", "MKCOL", "LOCK", "UNLOCK", "SEARCH"};
enum { REQ_SIZE = 864 };

typedef struct { uint8_t *b; uint32_t n, cap; uint64_t va; } outbuf;
static uint64_t put_bytes(outbuf *o, const void *d, uint32_t n, uint32_t align) {
  o->n = (o->n + align - 1) & ~(align - 1);
  uint64_t at = o->va + o->n;
  if (o->n + n <= o->cap) memcpy(o->b + o->n, d, n);
  o->n += n;
  return at;
}
static void set16(uint8_t *b, uint32_t at, uint16_t v) { memcpy(b + at, &v, 2); }
static void set32(uint8_t *b, uint32_t at, uint32_t v) { memcpy(b + at, &v, 4); }
static void set64(uint8_t *b, uint32_t at, uint64_t v) { memcpy(b + at, &v, 8); }
// an address as Windows' SOCKADDR (a 16-bit family, AF_INET6 23)
static uint64_t put_sockaddr(outbuf *o, const struct sockaddr_storage *s) {
  uint8_t a[28] = {0};
  if (s->ss_family == AF_INET6) {
    const struct sockaddr_in6 *v = (const void *)s;
    a[0] = 23;
    memcpy(a + 2, &v->sin6_port, 2);
    memcpy(a + 8, &v->sin6_addr, 16);
    return put_bytes(o, a, 28, 8);
  }
  const struct sockaddr_in *v = (const void *)s;
  a[0] = 2;
  memcpy(a + 2, &v->sin_port, 2);
  memcpy(a + 4, &v->sin_addr, 4);
  return put_bytes(o, a, 16, 8);
}

// the request's structure in b (cap bytes, for the buffer at va): how many bytes it takes
static uint32_t build_request(http_req *r, uint8_t *b, uint32_t cap, uint64_t va) {
  outbuf o = {b, REQ_SIZE, cap, va};
  uint8_t h[REQ_SIZE] = {0};
  char *head = r->head;
  size_t ml = strcspn(head, " "), ul = ml < r->nhead ? strcspn(head + ml + 1, " \r\n") : 0;
  const char *url = head + ml + 1, *ver = url + ul;
  int verb = 1;
  for (int k = 3; k < (int)(sizeof verbs / sizeof *verbs); k++) if (strlen(verbs[k]) == ml && !strncmp(head, verbs[k], ml)) verb = k;
  set32(h, 0, r->body_left || r->chunked ? 1 : 0);  // HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS
  set64(h, 8, r->c ? r->c->id : 0);
  set64(h, 16, r->id);
  set64(h, 24, r->ctx);
  set16(h, 32, 1);
  set16(h, 34, strncmp(ver, " HTTP/1.0", 9) ? 1 : 0);
  set32(h, 36, (uint32_t)verb);
  if (verb == 1) { set16(h, 40, (uint16_t)ml); set64(h, 48, put_bytes(&o, head, (uint32_t)ml, 1)); put_bytes(&o, "", 1, 1); }
  set16(h, 42, (uint16_t)ul);
  set64(h, 56, put_bytes(&o, url, (uint32_t)ul, 1));
  put_bytes(&o, "", 1, 1);
  // the cooked URL: scheme://host:port/path?query, in UTF-16
  char host[256] = "localhost", full[2600];
  for (char *l = strstr(head, "\r\n"); l && l[2] != '\r'; l = strstr(l + 2, "\r\n"))
    if (!strncasecmp(l + 2, "Host:", 5)) {
      const char *v = l + 7;
      while (*v == ' ') v++;
      snprintf(host, sizeof host, "%.*s", (int)strcspn(v, "\r\n"), v);
    }
  if (!strchr(host, ':')) snprintf(host + strlen(host), sizeof host - strlen(host), ":%u", r->c ? r->c->guest_port : 80);
  const char *scheme = r->c && r->c->tls ? "https://" : "http://", *path = url;
  if (!strncasecmp(path, scheme, strlen(scheme))) { path = strchr(path + strlen(scheme), '/'); if (!path) path = "/"; }
  size_t pl = (size_t)(url + ul - path);
  int n = snprintf(full, sizeof full, "%s%s%.*s", scheme, host, (int)pl, path);
  if (n < 0 || (size_t)n >= sizeof full) n = (int)strlen(full);
  uint16_t w[2600];
  for (int i = 0; i < n; i++) w[i] = (uint8_t)full[i];
  w[n] = 0;
  uint64_t fu = put_bytes(&o, w, (uint32_t)(n + 1) * 2, 2);
  uint32_t hostoff = (uint32_t)strlen(scheme), pathoff = hostoff + (uint32_t)strlen(host);
  const char *q = memchr(path, '?', pl);
  uint32_t qoff = q ? pathoff + (uint32_t)(q - path) : (uint32_t)n;
  set16(h, 64, (uint16_t)(n * 2));
  set16(h, 66, (uint16_t)(strlen(host) * 2));
  set16(h, 68, (uint16_t)((qoff - pathoff) * 2));
  set16(h, 70, (uint16_t)(((uint32_t)n - qoff) * 2));
  set64(h, 72, fu);
  set64(h, 80, fu + hostoff * 2);
  set64(h, 88, fu + pathoff * 2);
  set64(h, 96, q ? fu + qoff * 2 : 0);
  if (r->c) { set64(h, 104, put_sockaddr(&o, &r->c->peer)); set64(h, 112, put_sockaddr(&o, &r->c->local)); }
  // the headers: the known ones' values, the others' names and values (HTTP_UNKNOWN_HEADER {name length,
  // value length, name, value}), after their values
  struct { const char *name, *value; uint16_t nl, vl; } other[64];
  int nother = 0;
  for (char *l = strstr(head, "\r\n"); l && l[2] != '\r'; l = strstr(l + 2, "\r\n")) {
    const char *nm = l + 2, *colon = strchr(nm, ':'), *eol = strstr(nm, "\r\n");
    if (!colon || !eol || colon > eol) continue;
    const char *v = colon + 1;
    while (v < eol && (*v == ' ' || *v == '\t')) v++;
    uint16_t nl = (uint16_t)(colon - nm), vl = (uint16_t)(eol - v);
    int k = 0;
    while (k < 41 && !(strlen(known[k]) == nl && !strncasecmp(nm, known[k], nl))) k++;
    if (k < 41) {
      set16(h, 152 + 16 * k, vl);
      set64(h, 152 + 16 * k + 8, put_bytes(&o, v, vl, 1));
      put_bytes(&o, "", 1, 1);
    } else if (nother < 64) {
      other[nother].name = nm, other[nother].value = v, other[nother].nl = nl, other[nother++].vl = vl;
    }
  }
  if (nother) {
    uint64_t names[64], values[64];
    for (int k = 0; k < nother; k++) {
      names[k] = put_bytes(&o, other[k].name, other[k].nl, 1);
      put_bytes(&o, "", 1, 1);
      values[k] = put_bytes(&o, other[k].value, other[k].vl, 1);
      put_bytes(&o, "", 1, 1);
    }
    uint64_t list = 0;
    for (int k = 0; k < nother; k++) {
      uint8_t u[24] = {0};
      set16(u, 0, other[k].nl);
      set16(u, 2, other[k].vl);
      set64(u, 8, names[k]);
      set64(u, 16, values[k]);
      uint64_t at = put_bytes(&o, u, 24, 8);
      if (!k) list = at;
    }
    set16(h, 120, (uint16_t)nother);
    set64(h, 128, list);
  }
  set64(h, 832, r->c ? r->c->id : 0);
  if (r->c && r->c->ssl) {  // HTTP_SSL_INFO: the certificate's key size, the connection's, its issuer and subject
    const uint8_t *i = r->c->ssl;
    uint8_t v[48] = {0};
    uint32_t il, sl;
    memcpy(&il, i + 4, 4);
    memcpy(&sl, i + 8, 4);
    memcpy(v, i, 12);
    set64(v, 16, put_bytes(&o, i + 12, il, 1));
    put_bytes(&o, "", 1, 1);
    set64(v, 24, put_bytes(&o, i + 12 + il, sl, 1));
    put_bytes(&o, "", 1, 1);
    set64(h, 840, put_bytes(&o, v, sizeof v, 8));
  }
  if (cap >= REQ_SIZE) memcpy(b, h, REQ_SIZE);
  return o.n;
}

// ---- request bodies: read by HttpReceiveRequestEntityBody, from what the connection has (Content-Length's,
// or chunked: the chunks' data only)
enum { CH_SIZE, CH_DATA, CH_CRLF, CH_TRAILER, CH_DONE };
static int body_ends(http_req *r) { return r->chunked ? r->chunk_state == CH_DONE : !r->body_left; }
// what of the body the connection has, up to len, into dst (taken off its buffer): how much; *eof when the body
// is all read
static size_t body_take(http_req *r, uint8_t *dst, size_t len, int *eof) {
  http_conn *c = r->c;
  size_t out = 0;
  *eof = 0;
  while (c && out < len && !body_ends(r)) {
    if (!r->chunked || r->chunk_state == CH_DATA) {
      size_t n = len - out;
      if (n > r->body_left) n = (size_t)r->body_left;
      if (n > c->n) n = c->n;
      if (!n) break;
      memcpy(dst + out, c->buf, n);
      memmove(c->buf, c->buf + n, c->n - n);
      c->n -= n, out += n, r->body_left -= n;
      if (r->chunked && !r->body_left) r->chunk_state = CH_CRLF;
      continue;
    }
    char *eol = c->n ? memmem(c->buf, c->n, "\r\n", 2) : NULL;
    if (r->chunk_state == CH_TRAILER) {  // (the trailer: header lines till an empty one)
      if (!eol) break;
      size_t l = (size_t)(eol - c->buf) + 2;
      if (l == 2) r->chunk_state = CH_DONE;
      memmove(c->buf, c->buf + l, c->n - l);
      c->n -= l;
      continue;
    }
    if (!eol) break;
    size_t l = (size_t)(eol - c->buf) + 2;
    if (r->chunk_state == CH_SIZE) {
      r->body_left = strtoull(c->buf, NULL, 16);
      r->chunk_state = r->body_left ? CH_DATA : CH_TRAILER;
    } else {
      r->chunk_state = CH_SIZE;  // (CH_CRLF: the line after a chunk's data)
    }
    memmove(c->buf, c->buf + l, c->n - l);
    c->n -= l;
  }
  *eof = body_ends(r);
  return out;
}
// a pending body read done if there is something for it (nt_lock held)
static void body_try(http_req *r) {
  nt_op *op = r->body_op;
  if (!op) return;
  uint8_t tmp[65536];
  int eof;
  size_t n = body_take(r, tmp, op->len < sizeof tmp ? op->len : sizeof tmp, &eof);
  if (!n && !eof && r->c) return;
  r->body_op = NULL;
  if (n && user_write(op->mm, op->buf, tmp, n)) { nt_op_done(op, NT_FAULT, 0); return; }
  nt_op_done(op, n ? 0 : r->c ? 0xc0000011u : 0xc000020du, n);  // STATUS_END_OF_FILE; STATUS_CONNECTION_RESET
}
static void body_op_off(nt_op *op) { ((http_req *)op->data)->body_op = NULL; }

// the requests given to a receiver, till they are answered
static http_req *given;
static void give(http_req *r) { r->next = given; given = r; }
static http_req *given_of(uint64_t id) {
  for (http_req *r = given; r; r = r->next) if (r->id == id) return r;
  return NULL;
}
static void given_off(http_req *r) {
  for (http_req **p = &given; *p; p = &(*p)->next) if (*p == r) { *p = r->next; break; }
}

// the request into a receiver's buffer: STATUS_BUFFER_OVERFLOW, the size it needs and its id only, when it is
// too small (received again by its id, with a buffer that size)
static uint32_t fill(http_req *r, mm_t *mm, uint64_t va, uint32_t len, uint64_t *info) {
  uint8_t *b = malloc(len ? len : 1);
  if (!b) return NT_NOMEM;
  uint32_t need = build_request(r, b, len, va);
  uint32_t st = 0;
  if (need > len) {
    if (len >= 24) user_write(mm, va + 16, &r->id, 8);
    st = 0x80000005u;
  } else {
    user_write(mm, va, b, need);
  }
  free(b);
  *info = need;
  HLOG("  http request %#llx given: %u bytes (buffer %u)\n", (unsigned long long)r->id, need, len);
  return st;
}

static void hand_out(http_queue *q) {
  while (q->ready) {
    nt_op *demand = NULL;
    for (nt_op *op = q->ops; op; op = op->qnext) if (op->kind == OP_RECEIVE) goto have;
    if ((demand = op_take(q, OP_DEMAND))) { HLOG("  http demand start on %s\n", q->name); nt_op_done(demand, 0, 0); }
    return;
  have:;
    nt_op *op = op_take(q, OP_RECEIVE);
    http_req *r = q->ready;
    q->ready = r->next;
    r->next = NULL;
    give(r);
    uint64_t info = 0;
    uint32_t st = fill(r, op->mm, op->buf, op->len, &info);
    nt_op_done(op, st, info);
  }
}

// ---- the connections' thread

static void disconnected(uint64_t id);
static void conn_free(http_conn *c) {
  disconnected(c->id);
  for (http_conn **p = &conns; *p; p = &(*p)->next) if (*p == c) { *p = c->next; break; }
  if (c->cur && c->cur->c == c) { c->cur->c = NULL; body_try(c->cur); }
  if (c->tls) { c->tls->c = NULL; tls_wake(c->tls); }  // (the program sends what is left, and ends it)
  if (c->fd >= 0) close(c->fd);
  out_free(&c->out);
  free(c->ssl);
  free(c->buf);
  free(c);
}

// room for n more bytes of a connection's data
static int room(http_conn *c, size_t n, size_t max) {
  if (c->cap - c->n >= n) return 0;
  size_t cap = c->cap ? c->cap * 2 : 16384;
  while (cap - c->n < n) cap *= 2;
  char *b = cap > max ? NULL : realloc(c->buf, cap);
  if (!b) return -1;
  c->buf = b, c->cap = cap;
  return 0;
}
// n more bytes come, at the end of its data
static void came(http_conn *c, size_t n) {
  c->n += n;
  if (c->drain) {
    size_t d = c->n < c->drain ? c->n : (size_t)c->drain;
    memmove(c->buf, c->buf + d, c->n - d);
    c->n -= d, c->drain -= d;
  }
  if (c->cur) body_try(c->cur);
  else parse(c);
}

static void tls_free(http_tls *t) {
  for (http_tls **p = &tlses; *p; p = &(*p)->next) if (*p == t) { *p = t->next; break; }
  if (t->c) { t->c->tls = NULL; t->c->closing = 1; }
  close(t->fd);
  close(t->wake[0]);
  close(t->wake[1]);
  out_free(&t->out);
  free(t->in);
  free(t);
  wake_thread();
}
static http_tls *tls_new(http_conn *c) {
  http_tls *t = calloc(1, sizeof *t);
  if (!t || pipe(t->wake)) { free(t); return NULL; }
  for (int k = 0; k < 2; k++) { fcntl(t->wake[k], F_SETFD, FD_CLOEXEC); fcntl(t->wake[k], F_SETFL, O_NONBLOCK); }
  t->fd = c->fd;
  t->id = c->id;
  t->c = c;
  t->since = nt_now_ms();
  t->next = tlses;
  tlses = t;
  c->fd = -1;
  c->tls = t;
  return t;
}
enum { HELLO_MAX = 16384 + 5 };
// more of a connection's ClientHello: given to the TLS program once its first record is whole; dropped when it
// is no TLS client's
static void tls_hello(http_tls *t) {
  if (!t->in && !(t->in = malloc(HELLO_MAX))) { tls_free(t); return; }
  ssize_t got = recv(t->fd, t->in + t->nin, HELLO_MAX - t->nin, 0);
  if (got < 0 && (errno == EAGAIN || errno == EINTR)) return;
  if (got <= 0) { tls_free(t); return; }
  t->nin += (size_t)got;
  if (t->in[0] != 0x16) { HLOG("  http %#llx: not TLS\n", (unsigned long long)t->id); tls_free(t); return; }
  size_t rec = t->nin >= 5 ? 5 + ((size_t)t->in[3] << 8 | t->in[4]) : HELLO_MAX;
  if (rec > HELLO_MAX) { tls_free(t); return; }
  if (t->nin < rec) return;
  t->state = TLS_READY;
  nt_wake_for(&tlses);
}
// the name a ClientHello asks for (its server_name extension: RFC 6066), "" for none
static void tls_name(const http_tls *t, char *out, size_t n) {
  const uint8_t *p = t->in + 5, *end = t->in + t->nin;
  *out = 0;
#define SKIP(k) do { size_t by = (k); if ((size_t)(end - p) < by) return; p += by; } while (0)
#define NEED(k) do { if ((size_t)(end - p) < (size_t)(k)) return; } while (0)
  NEED(1);
  if (*p != 1) return;  // (a ClientHello: type, length, version, random, session, ciphers, compressions)
  SKIP(4 + 2 + 32);
  NEED(1);
  SKIP(1u + p[0]);
  NEED(2);
  SKIP(2u + (p[0] << 8 | p[1]));
  NEED(1);
  SKIP(1u + p[0]);
  SKIP(2);
  for (;;) {
    NEED(4);
    unsigned type = p[0] << 8 | p[1], len = p[2] << 8 | p[3];
    SKIP(4);
    NEED(len);
    if (type == 0 && len > 5 && p[2] == 0) {  // {list length, host_name, its length, the name}
      unsigned l = p[3] << 8 | p[4];
      if (l + 5 > len || l >= n) return;
      memcpy(out, p + 5, l);
      out[l] = 0;
      if (strlen(out) != l) *out = 0;
      return;
    }
    SKIP(len);
  }
#undef SKIP
#undef NEED
}

// ---- the TLS program's device, \\.\DocklessTls: IOCTL 0x222004, in {connection, what, length} and data, out the
// same. What it gives: more to send on the socket, what it decrypted, the certificate's details once the
// handshake is done, the connection's end; what it asks for: a connection (its certificate's binding), or what
// is next on one
enum { T_ACCEPT, T_WAIT, T_CIPHER, T_PLAIN, T_INFO, T_END };  // (out: T_CIPHER what came, T_PLAIN what to encrypt, T_END closed)
typedef struct { uint64_t id; uint32_t what, len; } tls_msg;
static int tls_running;  // the program was started (and has not ended)

static http_tls *tls_of(uint64_t id) {
  for (http_tls *t = tlses; t; t = t->next) if (t->id == id && t->state == TLS_TAKEN) return t;
  return NULL;
}

// started for the first https URL
static void tls_start(void) {
  if (tls_running) return;
  tls_running = 1;
  if (!nt_tls_path() || nt_start_own("dockless-tls.exe")) {
    tls_running = 0;
    fprintf(stderr, "dockless: https is not served: %s\n", nt_tls_path() ? "the TLS program did not start" : "dockless-tls-x86_64.exe is not there (make windows)");
  }
}

// (the engine's program only)
uint32_t nt_tls_open(uint64_t hp, uint64_t io) {
  const char *leaf = strrchr(self->nt->image, '\\');
  if (!self->nt->system || !leaf || strcasecmp(leaf + 1, "dockless-tls.exe")) return 0xc0000022u;  // STATUS_ACCESS_DENIED
  uint64_t h = nt_new(NT_FILE, "\\Device\\DocklessTls", -1);
  if (!h) return 0xc000009au;
  nt_put64(hp, h);
  nt_iosb(io, 0, 1);
  return 0;
}

static uint32_t tls_give(uint64_t *a, uint64_t id, uint32_t what, const void *d, uint32_t n) {
  tls_msg m = {id, what, n};
  if (user_write(self->mm, a[8], &m, sizeof m) || (n && user_write(self->mm, a[8] + sizeof m, d, n))) return NT_FAULT;
  nt_iosb(a[4], 0, sizeof m + n);
  return 0;
}

static uint32_t tls_accept(uint64_t *a) {
  while (!self->dead) {
    http_tls *t = tlses;
    while (t && t->state != TLS_READY) t = t->next;
    if (!t) { nt_nap_on(1000, 1, (const void *[]){&tlses}); continue; }
    char name[256];
    nt_ssl_bind b;
    tls_name(t, name, sizeof name);
    if (!t->c || nt_ssl_binding(&t->c->local, t->c->guest_port, name, &b)) {
      HLOG("  http %#llx: no certificate bound (%s)\n", (unsigned long long)t->id, name);
      tls_free(t);
      continue;
    }
    t->state = TLS_TAKEN;
    return tls_give(a, t->id, T_ACCEPT, &b, sizeof b);
  }
  return 0xc0000120u;
}

// what is next on a connection: its answers first, then what comes on its socket (left there while the request
// before it is not answered), its end once it is closed here
static uint32_t tls_wait(uint64_t *a, uint64_t id, uint32_t room) {
  uint8_t *b = malloc(room);
  uint32_t st = 0xc0000120u;
  while (b && !self->dead) {
    http_tls *t = tls_of(id);
    if (!t) break;
    if (t->out.n) {
      uint32_t n = t->out.n < room ? (uint32_t)t->out.n : room;
      st = tls_give(a, id, T_PLAIN, t->out.b + t->out.at, n);
      out_took(&t->out, n);
      break;
    }
    http_conn *c = t->c;
    if (!c || (!t->up && nt_now_ms() - t->since > 30000)) { st = tls_give(a, id, T_END, NULL, 0); break; }
    if (t->nin) {
      uint32_t n = t->nin < room ? (uint32_t)t->nin : room;
      st = tls_give(a, id, T_CIPHER, t->in, n);
      memmove(t->in, t->in + n, t->nin - n);
      t->nin -= n;
      break;
    }
    int reads = !c->closing && (!t->up || !c->cur || c->cur->body_op) && (!c->cur || c->n < 1u << 18);
    ssize_t got = reads ? recv(t->fd, b, room, 0) : -1;
    if (got > 0) { st = tls_give(a, id, T_CIPHER, b, (uint32_t)got); break; }
    if (!got || (reads && errno != EAGAIN && errno != EINTR)) { c->closing = 1; wake_thread(); reads = 0; }
    struct pollfd p[2] = {{fcntl(t->wake[0], F_DUPFD_CLOEXEC, 3), POLLIN, 0}, {reads ? fcntl(t->fd, F_DUPFD_CLOEXEC, 3) : -1, POLLIN, 0}};
    nt_unlock_rest();  // (descriptors of its own: the program's end closes the connection's)
    poll(p, 2, 1000);
    if (p[0].revents) { char w[64]; (void)read(p[0].fd, w, sizeof w); }
    for (int k = 0; k < 2; k++) if (p[k].fd >= 0) close(p[k].fd);
    nt_lock();
  }
  free(b);
  return st;
}

static uint32_t tls_send(uint64_t id, const uint8_t *b, size_t n) {
  for (size_t k = 0; k < n;) {
    http_tls *t = self->dead ? NULL : tls_of(id);
    if (!t) return 0xc000020du;  // STATUS_CONNECTION_RESET
    ssize_t w = send(t->fd, b + k, n - k, 0);
    if (w > 0) { k += (size_t)w; continue; }
    if (w < 0 && errno == EINTR) continue;
    if (!w || (errno != EAGAIN && errno != EWOULDBLOCK)) return 0xc000020du;
    struct pollfd p = {fcntl(t->fd, F_DUPFD_CLOEXEC, 3), POLLOUT, 0};
    nt_unlock_rest();
    poll(&p, 1, 1000);
    if (p.fd >= 0) close(p.fd);
    nt_lock();
  }
  return 0;
}

uint32_t nt_tls_ioctl(uint64_t *a) {
  tls_msg m;
  uint32_t inlen = (uint32_t)a[7], outlen = (uint32_t)a[9];
  if ((uint32_t)a[5] != 0x222004 || inlen < sizeof m || user_read(self->mm, a[6], &m, sizeof m) || m.len > inlen - sizeof m || m.len > 1u << 20) return NT_INVALID;
  if (m.what == T_ACCEPT) return outlen < sizeof m + sizeof(nt_ssl_bind) ? NT_INVALID : tls_accept(a);
  if (m.what == T_WAIT) return outlen < sizeof m + 1024 ? NT_INVALID : tls_wait(a, m.id, outlen - (uint32_t)sizeof m);
  http_tls *t = tls_of(m.id);
  if (!t) return 0xc000020du;
  uint8_t *b = malloc(m.len + 1);
  uint32_t st = !b ? NT_NOMEM : m.len && user_read(self->mm, a[6] + sizeof m, b, m.len) ? NT_FAULT : 0;
  http_conn *c = t->c;
  if (st) {
  } else if (m.what == T_CIPHER) {
    st = tls_send(m.id, b, m.len);
  } else if (m.what == T_PLAIN) {
    if (!c || room(c, m.len, 2u << 20)) st = 0xc000020du;
    else { memcpy(c->buf + c->n, b, m.len); came(c, m.len); }
  } else if (m.what == T_INFO) {  // {the certificate's key size, the connection's, lengths, issuer, subject}
    uint32_t il = 0, sl = 0;
    if (m.len >= 12) { memcpy(&il, b + 4, 4); memcpy(&sl, b + 8, 4); }
    if (m.len < 12 || il > 4096 || sl > 4096 || m.len != 12 + il + sl) st = NT_INVALID;
    else {
      t->up = 1;
      HLOG("  http %#llx: TLS, %.*s\n", (unsigned long long)m.id, (int)sl, (char *)b + 12 + il);
      if (c) { free(c->ssl); c->ssl = b, c->ssl_len = m.len, b = NULL; }
    }
  } else if (m.what == T_END) {
    tls_free(t);
  } else {
    st = NT_INVALID;
  }
  free(b);
  if (!st) nt_iosb(a[4], 0, 0);
  return st;
}

static void *serve(void *arg) {
  (void)arg;
  for (;;) {
    struct pollfd p[256];
    int n = 0;
    nt_lock();
    p[n++] = (struct pollfd){wake_fd[0], POLLIN, 0};
    for (int k = 0; k < nlisteners && n < 256; k++) p[n++] = (struct pollfd){listeners[k].fd, POLLIN, 0};
    for (http_conn *c = conns, *next; c; c = next) {
      next = c->next;
      if (c->closing && !c->out.n) { conn_free(c); continue; }
      if (!c->cur && c->n && !c->closing) parse(c);  // (a request that came before the one before it was answered)
      short want = (short)((!c->closing && (!c->cur || c->cur->body_op) ? POLLIN : 0) | (c->out.n ? POLLOUT : 0));
      if (want && c->fd >= 0 && n < 256) p[n++] = (struct pollfd){c->fd, want, 0};
    }
    for (http_tls *t = tlses, *next; t; t = next) {  // (one no program takes, or that says nothing, is dropped)
      next = t->next;
      if (t->state != TLS_TAKEN && nt_now_ms() - t->since > 60000) tls_free(t);
      else if (t->state == TLS_HELLO && n < 256) p[n++] = (struct pollfd){t->fd, POLLIN, 0};
    }
    nt_unlock();
    if (poll(p, (nfds_t)n, 1000) <= 0) continue;
    nt_lock();
    if (p[0].revents) { char b[64]; (void)read(wake_fd[0], b, sizeof b); }
    for (int i = 1; i < n; i++) {
      if (!p[i].revents) continue;
      int k = 0;
      while (k < nlisteners && listeners[k].fd != p[i].fd) k++;
      if (k < nlisteners) {
        struct sockaddr_storage peer;
        socklen_t pl = sizeof peer;
        int fd = accept(p[i].fd, (struct sockaddr *)&peer, &pl);
        if (fd < 0) continue;
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        fcntl(fd, F_SETFL, O_NONBLOCK);  // (macOS's send waits for room whatever MSG_DONTWAIT says)
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        http_conn *c = calloc(1, sizeof *c);
        if (!c) { close(fd); continue; }
        c->fd = fd;
        c->id = next_id++;
        c->guest_port = listeners[k].guest;
        c->peer = peer;
        socklen_t ll = sizeof c->local;
        getsockname(fd, (struct sockaddr *)&c->local, &ll);
        if (c->local.ss_family == AF_INET6) ((struct sockaddr_in6 *)&c->local)->sin6_port = htons(c->guest_port);
        else ((struct sockaddr_in *)&c->local)->sin_port = htons(c->guest_port);
        c->next = conns;
        conns = c;
        HLOG("  http connection %#llx on port %u\n", (unsigned long long)c->id, c->guest_port);
        if (listeners[k].tls && !tls_new(c)) c->closing = 1;
        continue;
      }
      http_tls *t = tlses;
      while (t && !(t->fd == p[i].fd && t->state == TLS_HELLO)) t = t->next;
      if (t) { tls_hello(t); continue; }
      http_conn *c = conns;
      while (c && c->fd != p[i].fd) c = c->next;
      if (!c || flush_out(c) || c->closing || (c->cur && !c->cur->body_op) || !(p[i].revents & ~POLLOUT)) continue;
      if (room(c, 4096, 1u << 20)) { c->closing = 1; continue; }
      ssize_t got = recv(c->fd, c->buf + c->n, c->cap - c->n, 0);
      if (got < 0 && (errno == EAGAIN || errno == EINTR)) continue;
      if (got <= 0) c->closing = 1;
      else came(c, (size_t)got);
    }
    nt_unlock();
  }
  return NULL;
}

// a listening socket on the family's loopback, at port (0: one the host picks): its descriptor, -1
static int listener(int family, uint16_t port, uint16_t *got) {
  int fd = socket(family, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_storage a = {0};
  socklen_t al;
  if (family == AF_INET6) {
    struct sockaddr_in6 *v = (void *)&a;
    *v = (struct sockaddr_in6){.sin6_len = sizeof *v, .sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = in6addr_loopback};
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    al = sizeof *v;
  } else {
    struct sockaddr_in *v = (void *)&a;
    *v = (struct sockaddr_in){.sin_len = sizeof *v, .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    al = sizeof *v;
  }
  if (bind(fd, (struct sockaddr *)&a, al) || listen(fd, 64)) { close(fd); return -1; }
  getsockname(fd, (struct sockaddr *)&a, &al);
  *got = ntohs(family == AF_INET6 ? ((struct sockaddr_in6 *)&a)->sin6_port : ((struct sockaddr_in *)&a)->sin_port);
  return fd;
}

// a port listened on for a URL, on IPv4's loopback and IPv6's (the guest's port: the host's it is published at,
// else the same when it is free, else one the host picks; the same for both when it can be)
static int listen_on(uint16_t guest, int tls) {
  if (tls) tls_start();
  for (int k = 0; k < nlisteners; k++) if (listeners[k].guest == guest) return 0;
  if (nlisteners + 2 > 32) return -1;
  uint16_t host = 0, host6 = 0, pub = nt_afd_published(guest);
  int fd = listener(AF_INET, pub ? pub : guest, &host);
  if (fd < 0) fd = listener(AF_INET, 0, &host);
  if (fd < 0) return -1;
  int fd6 = listener(AF_INET6, host, &host6);
  if (fd6 < 0) fd6 = listener(AF_INET6, 0, &host6);
  nt_afd_port_map(AF_INET, guest, host);
  listeners[nlisteners].tls = tls;
  listeners[nlisteners].fd = fd;
  listeners[nlisteners].guest = guest;
  listeners[nlisteners++].host = host;
  if (fd6 >= 0) {
    nt_afd_port_map(AF_INET6, guest, host6);
    listeners[nlisteners].tls = tls;
    listeners[nlisteners].fd = fd6;
    listeners[nlisteners].guest = guest;
    listeners[nlisteners++].host = host6;
  }
  HLOG("  http listening on port %u (the host's %u)\n", guest, host);
  if (wake_fd[0] < 0) {
    if (pipe(wake_fd)) return -1;
    fcntl(wake_fd[0], F_SETFD, FD_CLOEXEC);
    fcntl(wake_fd[1], F_SETFD, FD_CLOEXEC);
    fcntl(wake_fd[0], F_SETFL, O_NONBLOCK);
    fcntl(wake_fd[1], F_SETFL, O_NONBLOCK);
    pthread_t t;
    if (!pthread_create(&t, NULL, serve, NULL)) pthread_detach(t);
  }
  wake_thread();
  return 0;
}

// ---- the device's files

// (h out, access, object attributes, iosb, ..., EA, EA length) a file of the device: the control channel, or a
// request queue (EA "UlOpenPacket000": {version 2.0, 2 ...}), made or opened by its name
uint32_t nt_http_open(const char *full, uint64_t hp, uint64_t io, uint32_t disp, uint64_t ea, uint32_t ealen) {
  debug = self->nt->debug;
  HLOG("  http open %s disposition %u\n", full, disp);
  if (ea && ealen) dump("ea", ea, ealen);
  const char *rq = "\\Device\\Http\\ReqQueue";
  http_queue *q = NULL;
  if (!strncasecmp(full, rq, 21)) {
    const char *name = full[21] == '\\' ? full + 22 : "";
    if (*name) for (q = queues; q && strcasecmp(q->name, name); q = q->next) {}
    if (!q) {
      if (disp == 1) return 0xc0000034u;  // STATUS_OBJECT_NAME_NOT_FOUND
      if (!(q = calloc(1, sizeof *q))) return NT_NOMEM;
      strlcpy(q->name, name, sizeof q->name);
      q->next = queues;
      queues = q;
    }
    q->refs++;
  } else if (strcasecmp(full, "\\Device\\Http\\Communication")) {
    return 0xc0000034u;
  }
  uint64_t h = nt_new(NT_FILE, q ? "\\Device\\Http\\ReqQueue" : "\\Device\\Http\\Communication", -1);
  if (!h) { if (q) q->refs--; return 0xc000009au; }
  nt_get(h)->data = q;
  nt_put64(hp, h);
  nt_iosb(io, 0, 1);
  return 0;
}

int nt_http_is(const nt_handle *o) { return o && o->kind == NT_FILE && !strncmp(o->path, "\\Device\\Http\\", 13); }

void nt_http_retain(nt_handle *o) {
  http_queue *q = queue_of(o);
  if (q) q->refs++;
}

// a handle closed: what is pending on it cancelled; a queue no handle holds gone
void nt_http_closed(nt_handle *o) {
  if (o->kind == NT_FILE && !strcmp(o->path, "\\Device\\DocklessTls")) {  // (the TLS program ended: its connections too)
    for (http_tls *t = tlses, *n; t; t = n) { n = t->next; if (t->state == TLS_TAKEN) tls_free(t); }
    tls_running = 0;
  }
  http_queue *q = queue_of(o);
  if (!q) return;
  nt_op_cancel(o, 0);
  if (--q->refs > 0) return;
  for (http_group *g = groups; g; g = g->next) if (g->q == q) g->q = NULL;
  for (http_req *r = q->ready, *n; r; r = n) {
    n = r->next;
    if (r->c) { r->c->cur = NULL; r->c->closing = 1; }
    free(r->head);
    free(r);
  }
  for (http_queue **p = &queues; *p; p = &(*p)->next) if (*p == q) { *p = q->next; break; }
  free(q);
  wake_thread();
}

static http_group *group_of(uint64_t id) {
  for (http_group *g = groups; g; g = g->next) if (g->id == id) return g;
  return NULL;
}

// a URL ("http://*:80/path/", "http://+:8080/", "http://name:80/"): its port, host and path
static int url_parse(const char *u, uint16_t *port, char *host, size_t nh, char *path, size_t np) {
  int https = !strncasecmp(u, "https://", 8);
  if (!https && strncasecmp(u, "http://", 7)) return -1;
  u += https ? 8 : 7;
  size_t hl = strcspn(u, ":/");
  snprintf(host, nh, "%.*s", (int)hl, u);
  u += hl;
  *port = https ? 443 : 80;
  if (*u == ':') { *port = (uint16_t)strtoul(u + 1, (char **)&u, 10); }
  snprintf(path, np, "%s", *u ? u : "/");
  return https;
}

// ---- responses: HTTP_RESPONSE_V2 (http.h) and its entity's HTTP_DATA_CHUNKs, written to the connection
static const char *const rknown[30] = {
  "Cache-Control", "Connection", "Date", "Keep-Alive", "Pragma", "Trailer", "Transfer-Encoding", "Upgrade", "Via", "Warning",
  "Allow", "Content-Length", "Content-Type", "Content-Encoding", "Content-Language", "Content-Location", "Content-MD5",
  "Content-Range", "Expires", "Last-Modified", "Accept-Ranges", "Age", "ETag", "Location", "Proxy-Authenticate",
  "Retry-After", "Server", "Set-Cookie", "Vary", "WWW-Authenticate"};

typedef struct { char *b; size_t n, cap; } sbuf;
static void sb_put(sbuf *s, const void *d, size_t n) {
  if (s->n + n > s->cap) {
    size_t cap = s->cap ? s->cap : 4096;
    while (cap < s->n + n) cap *= 2;
    char *b = realloc(s->b, cap);
    if (!b) return;
    s->b = b, s->cap = cap;
  }
  memcpy(s->b + s->n, d, n);
  s->n += n;
}
static void sb_str(sbuf *s, const char *t) { sb_put(s, t, strlen(t)); }
static void sb_user(sbuf *s, uint64_t at, size_t n) {
  if (!at || !n || n > (64u << 20)) return;
  char *t = malloc(n);
  if (t && !user_read(self->mm, at, t, n)) sb_put(s, t, n);
  free(t);
}

// an entity's chunks (count, at) appended to s, chunked (a length line each) when asked: 0, or a failure
static uint32_t put_chunks(sbuf *s, uint32_t count, uint64_t at, int chunked) {
  for (uint32_t k = 0; k < count; k++) {
    uint64_t c = at + 32ull * k;
    uint32_t type = nt_u32(c);
    size_t before = s->n;
    if (chunked) sb_put(s, "00000000\r\n", 10);
    if (type == 0) {  // HttpDataChunkFromMemory {buffer, length}
      sb_user(s, nt_u64(c + 8), nt_u32(c + 16));
    } else if (type == 1) {  // HttpDataChunkFromFileHandle {from, length (all ones: to the end), handle}
      nt_handle *f = nt_get(nt_u64(c + 24));
      if (!f || f->fd < 0) return 0xc0000008u;
      uint64_t from = nt_u64(c + 8), len = nt_u64(c + 16);
      struct stat st;
      uint64_t size = f->base ? f->len : (!fstat(f->fd, &st) ? (uint64_t)st.st_size : 0);
      if (from > size) from = size;
      if (len == ~0ull || len > size - from) len = size - from;
      char t[65536];
      for (uint64_t done = 0; done < len;) {
        ssize_t r = pread(f->fd, t, len - done < sizeof t ? len - done : sizeof t, (off_t)(f->base + from + done));
        if (r <= 0) return 0xc0000185u;  // STATUS_IO_DEVICE_ERROR
        sb_put(s, t, (size_t)r);
        done += (uint64_t)r;
      }
    } else {
      HLOG("  http data chunk of type %u not sent\n", type);
      return 0xc00000bbu;  // STATUS_NOT_SUPPORTED
    }
    if (chunked) {
      size_t n = s->n - before - 10;
      if (!n) { s->n = before; continue; }
      char h[11];
      snprintf(h, sizeof h, "%08zx\r\n", n);
      memcpy(s->b + before, h, 10);
      sb_str(s, "\r\n");
    }
  }
  return 0;
}

// the request answered (its response's last data sent): the connection's next request read, or the
// connection closed
static void answered(http_req *r, int close_it) {
  given_off(r);
  if (r->body_op) { nt_op *op = r->body_op; r->body_op = NULL; nt_op_done(op, 0xc0000120u, 0); }
  http_conn *c = r->c;
  if (c) {
    c->cur = NULL;
    if (close_it || r->close) c->closing = 1;
    if (!body_ends(r)) {  // (the body not read: dropped, as it comes; a chunked one's connection closed)
      if (r->chunked) c->closing = 1;
      else {
        size_t n = c->n < r->body_left ? c->n : (size_t)r->body_left;
        memmove(c->buf, c->buf + n, c->n - n);
        c->n -= n;
        c->drain = r->body_left - n;
      }
    }
  }
  free(r->head);
  free(r);
  wake_thread();
}

// HttpSendHttpResponse's request: {response, ?, ?, ?, request id, flags (1 disconnect, 2 more data), ...}
static uint32_t send_response(uint64_t in, uint32_t inlen, uint64_t *sent, http_out **out) {
  if (inlen < 48) return NT_INVALID;
  uint64_t resp = nt_u64(in), id = nt_u64(in + 0x20);
  uint32_t flags = nt_u32(in + 0x28);
  http_req *r = given_of(id);
  if (!r) return 0xc0000236u;  // STATUS_CONNECTION_INVALID
  uint16_t code = (uint16_t)nt_u32(resp + 8), rl = (uint16_t)(nt_u32(resp + 8) >> 16);
  sbuf s = {0};
  char line[128];
  snprintf(line, sizeof line, "HTTP/1.1 %u ", code);
  sb_str(&s, line);
  sb_user(&s, nt_u64(resp + 16), rl);
  sb_str(&s, "\r\n");
  int has_length = 0, has_date = 0, has_server = 0, chunked = 0, closes = 0;
  for (int k = 0; k < 30; k++) {
    uint16_t vl = (uint16_t)nt_u32(resp + 56 + 16 * k);
    uint64_t v = nt_u64(resp + 56 + 16 * k + 8);
    if (!vl || !v) continue;
    if (k == 11) has_length = 1;
    if (k == 2) has_date = 1;
    if (k == 26) has_server = 1;
    if (k == 6) chunked = 1;
    if (k == 1) { char t[16] = ""; user_read(self->mm, v, t, vl < 15 ? vl : 15); if (!strncasecmp(t, "close", 5)) closes = 1; }
    sb_str(&s, rknown[k]);
    sb_str(&s, ": ");
    sb_user(&s, v, vl);
    sb_str(&s, "\r\n");
  }
  uint16_t nunknown = (uint16_t)nt_u32(resp + 24);
  uint64_t unknown = nt_u64(resp + 32);
  for (uint32_t k = 0; k < nunknown && unknown; k++) {  // HTTP_UNKNOWN_HEADER {name length, value length, name, value}
    uint64_t u = unknown + 24ull * k;
    uint32_t lens = nt_u32(u);
    char nm[8] = "";
    if ((lens & 0xffff) == 6) user_read(self->mm, nt_u64(u + 8), nm, 6);
    if (!strncasecmp(nm, "Server", 6)) has_server = 1;
    sb_user(&s, nt_u64(u + 8), lens & 0xffff);
    sb_str(&s, ": ");
    sb_user(&s, nt_u64(u + 16), lens >> 16);
    sb_str(&s, "\r\n");
  }
  if (!has_date) {
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    strftime(line, sizeof line, "Date: %a, %d %b %Y %H:%M:%S GMT\r\n", &tm);
    sb_str(&s, line);
  }
  if (!has_server) sb_str(&s, "Server: Microsoft-HTTPAPI/2.0\r\n");
  uint32_t count = (uint16_t)nt_u32(resp + 536);
  uint64_t chunks = nt_u64(resp + 544);
  if (!has_length && !chunked && !(flags & 2)) {  // (all of the entity here: its length told)
    sbuf body = {0};
    uint32_t st = put_chunks(&body, count, chunks, 0);
    if (st) { free(body.b); free(s.b); return st; }
    snprintf(line, sizeof line, "Content-Length: %zu\r\n\r\n", body.n);
    sb_str(&s, line);
    if (body.n && strncmp(r->head, "HEAD ", 5)) sb_put(&s, body.b, body.n);
    free(body.b);
  } else {
    if (!has_length && !chunked) { sb_str(&s, "Transfer-Encoding: chunked\r\n"); chunked = 2; }
    sb_str(&s, "\r\n");
    uint32_t st = put_chunks(&s, count, chunks, chunked == 2);
    if (st) { free(s.b); return st; }
    if (chunked == 2 && !(flags & 2)) sb_str(&s, "0\r\n\r\n");
  }
  r->chunked_out = chunked == 2;
  HLOG("  http response to %#llx: %u, %zu bytes, flags %#x\n", (unsigned long long)id, code, s.n, flags);
  int bad = conn_send(r->c, s.b, s.n);
  *sent = s.n;
  if (!bad && (flags & 2)) *out = r->c->tls ? &r->c->tls->out : &r->c->out;
  free(s.b);
  if (!(flags & 2) || bad) answered(r, (flags & 1) || closes || bad);
  return 0;
}

// HttpSendResponseEntityBody's: {?, chunk count, chunks, ?, request id, flags (as a response's)}
static uint32_t send_body(uint64_t in, uint32_t inlen, uint64_t *sent, http_out **out) {
  if (inlen < 48) return NT_INVALID;
  http_req *r = given_of(nt_u64(in + 0x20));
  if (!r) return 0xc0000236u;
  uint32_t count = nt_u32(in + 8) & 0xffff, flags = nt_u32(in + 0x28);
  sbuf s = {0};
  uint32_t st = put_chunks(&s, count, nt_u64(in + 0x10), r->chunked_out);
  if (st) { free(s.b); return st; }
  if (r->chunked_out && !(flags & 2)) sb_str(&s, "0\r\n\r\n");
  HLOG("  http entity to %#llx: %u chunks, %zu bytes, flags %#x\n", (unsigned long long)r->id, count, s.n, flags);
  int bad = conn_send(r->c, s.b, s.n);
  *sent = s.n;
  if (!bad && (flags & 2)) *out = r->c->tls ? &r->c->tls->out : &r->c->out;
  free(s.b);
  if (!(flags & 2) || bad) answered(r, (flags & 1) || bad);
  return 0;
}

// HttpWaitForDisconnect's: {connection id, ?}, done when the connection is closed
static nt_op *disc_ops[64];
static int ndisc;
static void disc_off(nt_op *op) {
  for (int k = 0; k < ndisc; k++) if (disc_ops[k] == op) { disc_ops[k] = disc_ops[--ndisc]; break; }
}
static void disconnected(uint64_t id) {
  for (int k = 0; k < ndisc; k++)
    if (disc_ops[k]->id == id) { nt_op *op = disc_ops[k]; disc_ops[k--] = disc_ops[--ndisc]; nt_op_done(op, 0, 0); }
}

// (h, event, apc, context, iosb, code, in, in length, out, out length) what httpapi asks
uint32_t nt_http_ioctl(nt_handle *o, uint64_t *a) {
  debug = self->nt->debug;
  uint32_t code = (uint32_t)a[5], inlen = (uint32_t)a[7], outlen = (uint32_t)a[9];
  uint64_t in = a[6], out = a[8];
  http_queue *q = queue_of(o);
  uint32_t st = 0;
  uint64_t info = 0;
  switch (code) {
    case 0x128000:  // a server session made: {version ...} → {?, its id, ?}
      if (outlen < 16) return 0xc0000023u;
      nt_put64(out + 8, next_id++);
      info = outlen;
      break;
    case 0x12800d:  // a session's property set: {?, id, property}, the value in the out buffer
    case 0x12802d:  // a queue's property set: {property}, the value
      break;
    case 0x128010: {  // a URL group made: {?, session} → {?, ?, its id, ?}
      if (outlen < 24) return 0xc0000023u;
      http_group *g = calloc(1, sizeof *g);
      if (!g) return NT_NOMEM;
      g->id = next_id++;
      g->session = inlen >= 16 ? nt_u64(in + 8) : 0;
      g->next = groups;
      groups = g;
      nt_put64(out + 16, g->id);
      info = outlen;
      break;
    }
    case 0x12801d: {  // a URL group's property set: {?, ?, id, property}, the value
      http_group *g = inlen >= 32 ? group_of(nt_u64(in + 16)) : NULL;
      if (!g) return NT_INVALID;
      uint32_t prop = nt_u32(in + 24);
      if (prop == 7 && outlen >= 16) {  // HttpServerBindingProperty: HTTP_BINDING_INFO {flags, queue's handle}
        nt_handle *qh = (nt_u32(out) & 1) ? nt_get(nt_u64(out + 8)) : NULL;
        g->q = queue_of(qh);
        HLOG("  http group %#llx bound to %s\n", (unsigned long long)g->id, g->q ? g->q->name : "nothing");
        if (g->q) for (int k = 0; k < g->nurls; k++) listen_on(g->urls[k].port, g->urls[k].tls);
      }
      break;
    }
    case 0x128020: {  // a URL added to a group: {?, id, context, ?, ?, UNICODE_STRING url, ?}
      http_group *g = inlen >= 64 ? group_of(nt_u64(in + 8)) : NULL;
      if (!g) return NT_INVALID;
      char u[600] = "", host[128], path[512];
      uint16_t port;
      uint16_t len = (uint16_t)nt_u32(in + 0x28);
      uint64_t buf = nt_u64(in + 0x30);
      for (uint32_t i = 0; i < len / 2 && i < sizeof u - 1; i++) { uint16_t ch = 0; user_read(self->mm, buf + 2 * i, &ch, 2); u[i] = ch < 128 ? (char)ch : '?'; u[i + 1] = 0; }
      int https = url_parse(u, &port, host, sizeof host, path, sizeof path);
      HLOG("  http group %#llx: %s\n", (unsigned long long)g->id, u);
      if (https < 0) return NT_INVALID;
      if (g->nurls == 16) return NT_NOMEM;
      g->urls[g->nurls].port = port;
      g->urls[g->nurls].tls = https;
      strlcpy(g->urls[g->nurls].host, host, sizeof g->urls[0].host);
      strlcpy(g->urls[g->nurls].path, path, sizeof g->urls[0].path);
      g->urls[g->nurls++].ctx = nt_u64(in + 0x10);
      if (g->q) listen_on(port, https);
      break;
    }
    case 0x128048: {  // a demand start waited for: done when a request comes to a queue no one receives on
      if (!q) return NT_INVALID;
      if (!op_pend(OP_DEMAND, o, a)) return NT_NOMEM;
      hand_out(q);
      return PENDING;
    }
    case 0x12403f:    // a response sent
    case 0x124043: {  // a response's entity body sent (more of it)
      http_out *to = NULL;
      st = code == 0x12403f ? send_response(in, inlen, &info, &to) : send_body(in, inlen, &info, &to);
      if (st) return st;
      // (all of a response is done at once, its client slow or not: IIS receives the next request only then. One
      // with more to come is done once its client has taken most of it)
      if (!to || to->n <= OUT_FULL || to->op) break;
      nt_op *op = nt_op_new(o, a);
      if (!op) break;
      op->len = (uint32_t)info, op->data = to, op->cancel = out_op_off;
      nt_op_keep(op);
      to->op = op;
      HLOG("  http send of %u bytes pending\n", op->len);
      return PENDING;
    }
    case 0x12404c: {  // a connection's end waited for: {connection id, ?}
      uint64_t id = inlen >= 8 ? nt_u64(in) : 0;
      http_conn *c = conns;
      while (c && c->id != id) c = c->next;
      if (!c || c->closing) break;  // (gone already)
      if (ndisc == 64) return NT_NOMEM;
      nt_op *op = nt_op_new(o, a);
      if (!op) return NT_NOMEM;
      op->id = id, op->cancel = disc_off;
      nt_op_keep(op);
      disc_ops[ndisc++] = op;
      return PENDING;
    }
    case 0x12403b: {  // a request's body read: {request id, flags}, into the out buffer
      http_req *r = inlen >= 8 ? given_of(nt_u64(in)) : NULL;
      if (!r) return 0xc0000236u;
      if (r->body_op) return NT_INVALID;
      uint8_t tmp[65536];
      int eof;
      size_t n = body_take(r, tmp, outlen < sizeof tmp ? outlen : sizeof tmp, &eof);
      if (!n && eof) return 0xc0000011u;  // STATUS_END_OF_FILE: all of it read
      if (!n) {
        if (!r->c) return 0xc000020du;
        nt_op *op = nt_op_new(o, a);
        if (!op) return NT_NOMEM;
        op->buf = out, op->len = outlen, op->data = r, op->cancel = body_op_off;
        nt_op_keep(op);
        r->body_op = op;
        wake_thread();
        return PENDING;
      }
      if (user_write(self->mm, out, tmp, n)) return NT_FAULT;
      info = n;
      break;
    }
    case 0x124036: {  // a request received: {its id (0: the next), flags}, the buffer for HTTP_REQUEST_V2
      if (!q || inlen < 12) return NT_INVALID;
      uint64_t id = nt_u64(in);
      http_req *r = NULL;
      if (id && !(r = given_of(id))) return 0xc0000236u;  // STATUS_CONNECTION_INVALID
      if (!r && q->ready) {
        r = q->ready;
        q->ready = r->next;
        give(r);
      }
      if (!r) {
        if (!op_pend(OP_RECEIVE, o, a)) return NT_NOMEM;
        HLOG("  http receive pending on %s\n", q->name);
        return PENDING;
      }
      st = fill(r, self->mm, out, outlen, &info);
      break;
    }
    case 0x128089:  // a certificate's binding set, deleted, queried
    case 0x128091:
    case 0x124086:
      st = nt_http_config(code, in, inlen, out, outlen, &info);
      HLOG("  http configuration %u: %#x of %#x, %#x\n", inlen >= 4 ? nt_u32(in) : 0, inlen >= 12 ? nt_u32(in + 8) : 0, code, st);
      if (st && st != 0x80000005u) return st;
      break;
    default:
      HLOG("  http ioctl %#x on %s: in %u out %u\n", code, o->path, inlen, outlen);
      dump("in", in, inlen);
      if ((code & 3) == 1) dump("value", out, outlen);
      return NT_UNIMPLEMENTED;
  }
  nt_iosb(a[4], st, info);
  nt_io_done(o, a, st);
  return st;
}

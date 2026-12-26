// ALPC between the container's processes (all of them in this engine): a server's connection port, named in
// the object namespace, and a pair of communication ports for each client it accepts. A message is copied into
// the engine when it is sent and out to the receiver when it is received: its PORT_MESSAGE header (the data's
// length and the total at +0 and +2, the type at +4, the sender's client id at +8, the message id at +0x18, a
// callback id at +0x20) and its data after it at +0x28. What a server receives comes to its connection port,
// from all its clients; the context attribute says which (the port context the server gave when it accepted).
// A synchronous request's sender waits for the reply, which the server sends with the request's message id.
// csrss's API port is csr.c's.
#include "nt.h"

#define LPC_REQUEST 1
#define LPC_REPLY 2
#define LPC_DATAGRAM 3
#define LPC_PORT_CLOSED 6
#define LPC_CONNECTION_REQUEST 10
#define LPC_CONNECTION_REPLY 11
#define MSG_REPLY 0x1          // ALPC_MSGFLG_REPLY_MESSAGE
#define MSG_SYNC 0x20000       // ALPC_MSGFLG_SYNC_REQUEST
#define ATTR_CONTEXT 0x20000000u
#define ATTR_VIEW 0x40000000u
#define ATTR_HANDLE 0x10000000u
#define HANDLES_INDIRECT 0x40000u  // (a handle attribute's flag: an array of them)
#define HEADER 0x28
#define MAX_DATA 0xffd8  // (the lengths are 16-bit, the header's included in the total)

enum { CONNECTION = 1, SERVER, CLIENT };

// the handles a message gives its receiver: copies that hold their objects until it takes them, each with its
// object type (a bit: 0x20 a process, 0x200 a token) and access as the sender said them
typedef struct alpc_handles {
  struct alpc_handles *next;
  uint32_t id;  // the message's, once received
  int n;
  struct { nt_handle h; uint32_t type, access; int have; uint64_t given; } e[];  // (given: the receiver's)
} alpc_handles;

typedef struct alpc_msg {
  struct alpc_msg *next;
  uint32_t id, type;
  struct alpc_port *via;  // the server's communication port it came through (its context), or the client's
  uint64_t pid, tid;  // the sender's
  uint8_t *data;
  uint32_t len;
  int sync;  // its sender waits for the reply
  uint64_t ctx[2];  // an asynchronous request's context attribute as sent (port, message), which its reply has
  int has_ctx;
  int async;  // a request whose sender doesn't wait: the reply goes to its port's queue (the RPC runtime's
              // asynchronous calls, the service control dispatcher's wait for the SCM's controls)
  int replied, refused;  // the reply came (in reply, rlen), or the connection was refused
  uint8_t *reply;
  uint32_t rlen;
  uint8_t *view, *rview;  // a large message's data view (the request's, the reply's), copied as its data is
  uint64_t vlen, rvlen;
  alpc_handles *handles, *rhandles;  // (the request's, the reply's)
  int dropped;  // its sender gave up waiting: the reply goes nowhere
} alpc_msg;

typedef struct alpc_port {
  int refs, kind, closed;
  uint64_t pid;  // a named one's process
  int running;  // the endpoint mapper's: how many of its process's services say they run
  int kernel;  // a client's port to one of the kernel's own (\SeRmCommandPort), which the engine answers
  char name[512];
  struct alpc_port *conn, *peer;  // a communication port's server connection port and its other end
  alpc_msg *queue;  // to be received here (a connection port's: its clients' too)
  alpc_msg *pending;  // received, waiting for a reply (or an accept)
  uint64_t context;  // a server communication port's context (the server's, given when it accepted)
  alpc_handles *got;  // of the messages received here (a server's: on its connection port), the latest first
  void *completion;  // the I/O completion port told of what comes (its key)
  uint64_t key;
  struct alpc_port *next;
} alpc_port;

static alpc_port *ports;  // the named connection ports
static uint32_t ids;

static alpc_port *port_new(int kind) {
  alpc_port *p = calloc(1, sizeof *p);
  if (p) p->refs = 1, p->kind = kind;
  return p;
}

static void handles_free(alpc_handles *l) {
  for (int i = 0; l && i < l->n; i++) if (l->e[i].have) nt_close(&l->e[i].h);
  free(l);
}

static void msg_free(alpc_msg *m) {
  handles_free(m->handles);
  handles_free(m->rhandles);
  free(m->data);
  free(m->reply);
  free(m->view);
  free(m->rview);
  free(m);
}

static void port_put(alpc_port *p) {
  if (--p->refs > 0) return;
  for (alpc_port **q = &ports; *q; q = &(*q)->next)
    if (*q == p) { *q = p->next; break; }
  for (alpc_msg *m = p->queue, *n; m; m = n) { n = m->next; if (m->sync) m->refused = 1, nt_wake_for(m); else msg_free(m); }
  for (alpc_msg *m = p->pending, *n; m; m = n) { n = m->next; if (m->sync) m->refused = 1, nt_wake_for(m); else msg_free(m); }
  for (alpc_handles *l = p->got, *n; l; l = n) { n = l->next; handles_free(l); }
  if (p->conn) port_put(p->conn);
  free(p);
}

static alpc_port *port_of(uint64_t h) {
  nt_handle *o = nt_get(h);
  return o && o->kind == NT_ALPC ? o->alpc : NULL;
}

static uint64_t handle_of(alpc_port *p, const char *name) {
  uint64_t h = nt_new(NT_ALPC, name, -1);
  if (!h) { port_put(p); return 0; }
  nt_get(h)->alpc = p;
  return h;
}

// a message put where its receiver takes it (the completion port told)
static void enqueue(alpc_port *to, alpc_msg *m) {
  alpc_msg **q = &to->queue;
  while (*q) q = &(*q)->next;
  m->next = NULL;
  *q = m;
  if (to->completion) nt_port_post(to->completion, to->key, 0, 0, 0);
  nt_wake_for(to);
}

// the offset of an attribute in an ALPC_MESSAGE_ATTRIBUTES (the allocated ones after its 8 bytes, the highest
// flag first: security 0x18, view 0x20, context 0x20, handle 0x18, token 0x18, direct 8, work on behalf 8), or 0
static uint32_t attr_at(uint32_t allocated, uint32_t flag) {
  static const struct { uint32_t flag, size; } sizes[] = {{0x80000000u, 0x18}, {0x40000000u, 0x20}, {0x20000000u, 0x20},
                                                         {0x10000000u, 0x18}, {0x08000000u, 0x18}, {0x04000000u, 8}, {0x02000000u, 8}};
  uint32_t off = 8;
  for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
    if (!(allocated & sizes[i].flag)) continue;
    if (sizes[i].flag == flag) return off;
    off += sizes[i].size;
  }
  return 0;
}

// a message from the guest's PORT_MESSAGE: its data copied
static alpc_msg *msg_from(uint64_t pm, uint32_t type) {
  uint16_t len = 0;
  user_read(self->mm, pm, &len, 2);
  alpc_msg *m = calloc(1, sizeof *m);
  if (!m) return NULL;
  m->type = type;
  m->id = ++ids ? ids : ++ids;
  m->pid = self->nt->pid;
  m->tid = nt_me()->tid;
  if (len && (m->data = malloc(len))) {
    m->len = len;
    if (user_read(self->mm, pm + HEADER, m->data, len)) m->len = 0;
  }
  return m;
}

// a message's data view (ALPC_DATA_VIEW_ATTR {flags, section, base, size}), when its attributes give one: what
// the sender wrote there, copied (the view a section view of the sender's, NtAlpcCreateSectionView's memory)
static uint8_t *view_from(uint64_t attrs, uint64_t *len) {
  *len = 0;
  if (!attrs || !(nt_u32(attrs + 4) & ATTR_VIEW)) return NULL;
  uint32_t at = attr_at(nt_u32(attrs), ATTR_VIEW);
  if (!at) return NULL;
  uint64_t base = nt_u64(attrs + at + 16), size = nt_u64(attrs + at + 24);
  uint8_t *v = size && size <= 0x4000000 ? malloc(size) : NULL;
  if (!v) return NULL;
  if (user_read(self->mm, base, v, size)) { free(v); return NULL; }
  *len = size;
  return v;
}

// a message's handles, when its attributes give some (ALPC_HANDLE_ATTR {flags, handle, object type, access}, or
// with HANDLES_INDIRECT {flags, an array of 4-byte {flags, handle, object type, access}, their count})
static alpc_handles *handles_from(uint64_t attrs) {
  if (!attrs || !(nt_u32(attrs + 4) & ATTR_HANDLE)) return NULL;
  uint32_t at = attr_at(nt_u32(attrs), ATTR_HANDLE);
  if (!at) return NULL;
  uint64_t q = attrs + at, array = nt_u64(q + 8);
  int many = (nt_u32(q) & HANDLES_INDIRECT) != 0;
  uint32_t n = many ? nt_u32(q + 16) : 1;
  alpc_handles *l = n && n <= 64 ? calloc(1, sizeof *l + n * sizeof *l->e) : NULL;
  if (!l) return NULL;
  l->n = (int)n;
  for (uint32_t i = 0; i < n; i++) {
    uint64_t h = many ? (uint64_t)(int64_t)(int32_t)nt_u32(array + 16 * i + 4) : array, more = many ? array + 16 * i + 8 : q + 16;
    l->e[i].type = nt_u32(more);
    l->e[i].access = nt_u32(more + 4);
    nt_handle own = {.kind = NT_OBJ, .fd = -1}, *o = h == NT_PROCESS || h == NT_THREAD ? &own : nt_get(h);
    if (h == NT_PROCESS) strlcpy(own.path, "Process", sizeof own.path), own.proc = self->nt->proc;
    if (h == NT_THREAD) strlcpy(own.path, "Thread", sizeof own.path), own.thread = nt_me();
    l->e[i].have = o && !nt_handle_copy(o, &l->e[i].h);
    NT_LOG("  [%llx] alpc handle %u of %u: %#llx %s, type %#x access %#x\n", (unsigned long long)self->nt->pid, i, n, (unsigned long long)h, o ? o->path : "(none)", l->e[i].type, l->e[i].access);
  }
  return l;
}
// the receiver's own handle to the i'th, made as it first asks: 0 for one that was none
static uint64_t handle_take(alpc_handles *l, int i) {
  if (!l->e[i].have) return l->e[i].given;
  l->e[i].have = 0;
  return l->e[i].given = nt_handle_put(&l->e[i].h);
}
static alpc_port *got_at(alpc_port *p) { return p && p->kind == SERVER && p->conn ? p->conn : p; }
// ALPC_MESSAGE_HANDLE_INFORMATION {index, asked for; flags, handle, object type, access}: one of a message's handles
static uint32_t message_handle(alpc_port *p, uint64_t *a) {
  uint32_t id = nt_u32(a[1] + 0x18), i = nt_u32(a[3]);
  if ((uint32_t)a[4] < 20) return 0xc0000004u;
  p = got_at(p);
  alpc_handles *l = p ? p->got : NULL;
  while (l && l->id != id) l = l->next;
  NT_LOG("  [%llx] alpc message %u's handle %u asked for: %s\n", (unsigned long long)self->nt->pid, id, i, l && i < (uint32_t)l->n ? "given" : "none");
  if (!l || i >= (uint32_t)l->n) return 0xc0000225u;  // STATUS_NOT_FOUND
  uint32_t q[5] = {i, 0, (uint32_t)handle_take(l, (int)i), l->e[i].type, l->e[i].access};
  if (a[5]) nt_put32(a[5], sizeof q);
  return user_write(self->mm, a[3], q, sizeof q) ? NT_FAULT : 0;
}

// a message out to the receiver's buffer (*length its room, then what was written); attrs: its attributes, the
// context one given if asked for; *handles: those it brings, taken when the receiver has room for them
static uint32_t msg_to(alpc_port *p, alpc_msg *m, alpc_handles **handles, uint32_t type, const uint8_t *data, uint32_t len, uint64_t pm, uint64_t lenp, uint64_t attrs,
                       const uint8_t *view, uint64_t vlen) {
  uint64_t room = lenp ? nt_u64(lenp) : HEADER + MAX_DATA;
  if (HEADER + (uint64_t)len > room) {
    if (lenp) nt_put64(lenp, HEADER + len);
    return 0xc0000023u;  // STATUS_BUFFER_TOO_SMALL
  }
  uint8_t h[HEADER] = {0};
  uint16_t dl = (uint16_t)len, tl = (uint16_t)(HEADER + len), t = (uint16_t)type;
  memcpy(h, &dl, 2);
  memcpy(h + 2, &tl, 2);
  memcpy(h + 4, &t, 2);
  memcpy(h + 8, &m->pid, 8);
  memcpy(h + 0x10, &m->tid, 8);
  memcpy(h + 0x18, &m->id, 4);
  if (user_write(self->mm, pm, h, HEADER) || (len && user_write(self->mm, pm + HEADER, data, len))) return NT_FAULT;
  if (lenp) nt_put64(lenp, HEADER + len);
  if (attrs) {
    uint32_t allocated = nt_u32(attrs), valid = 0, at = attr_at(allocated, ATTR_CONTEXT);
    if (at) {  // ALPC_CONTEXT_ATTR: the port's context, the message's, a sequence, the message id, the callback id
      uint64_t q[4] = {m->via ? m->via->context : 0, 0, (uint64_t)m->id << 32, 0};
      if (m->has_ctx) q[0] = m->ctx[0], q[1] = m->ctx[1];
      user_write(self->mm, attrs + at, q, sizeof q);
      valid |= ATTR_CONTEXT;
    }
    if (view && (at = attr_at(allocated, ATTR_VIEW))) {  // the view's data in memory of the receiver's own
      uint64_t base = nt_alloc(0, (vlen + 0xfff) & ~0xfffull, 4, 0x3000);
      if (!base || user_write(self->mm, base, view, vlen)) return NT_NOMEM;
      uint64_t q[4] = {0, 0, base, vlen};
      user_write(self->mm, attrs + at, q, sizeof q);
      valid |= ATTR_VIEW;
    }
    alpc_handles *l = handles ? *handles : NULL;
    if (l && (at = attr_at(allocated, ATTR_HANDLE))) {  // (one here; more, or without the attribute, asked for)
      uint64_t q[3] = {HANDLES_INDIRECT, 0, (uint64_t)l->n};
      if (l->n == 1) q[0] = 0, q[1] = handle_take(l, 0), q[2] = l->e[0].type | (uint64_t)l->e[0].access << 32;
      user_write(self->mm, attrs + at, q, sizeof q);
      valid |= ATTR_HANDLE;
    }
    nt_put32(attrs + 4, valid);
  }
  if (handles && *handles) {  // (kept for NtAlpcQueryInformationMessage)
    alpc_handles *l = *handles;
    *handles = NULL;
    p = got_at(p);
    l->id = m->id;
    l->next = p->got;
    p->got = l;
    int k = 0;
    for (alpc_handles **e = &p->got; *e; e = &(*e)->next)
      if (++k > 16) { handles_free(*e); *e = NULL; break; }  // (long past)
  }
  return 0;
}

// a wait for msg's reply (or refusal), the lock given up: 0, or STATUS_TIMEOUT
static uint32_t wait_reply(alpc_msg *m, uint64_t timeout) {
  int64_t ms = nt_timeout_ms(timeout);
  uint64_t end = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
  while (!m->replied && !m->refused) {
    if (self->dead) return 0xc000004bu;
    if (ms >= 0 && nt_now_ms() >= end) return 0x102;
    nt_nap_on(ms < 0 || end - nt_now_ms() > 1000 ? 1000 : (int)(end - nt_now_ms()), 1, (const void *[]){m});
  }
  return 0;
}

// NtAlpcCreatePort(*h, attributes (its name), port attributes): a server's connection port
static uint32_t create_port(uint64_t *a) {
  char name[512] = "";
  uint64_t oa = a[1];
  if (oa && nt_u64(oa + 0x10)) {
    nt_handle *d = nt_get(nt_u64(oa + 8));
    char leaf[400];
    if (nt_string(nt_u64(oa + 0x10), leaf, sizeof leaf)) return NT_INVALID;
    snprintf(name, sizeof name, "%s%s%s", d && d->kind == NT_DIR ? d->path : "", d && d->kind == NT_DIR ? "\\" : "", leaf);
  }
  for (alpc_port *p = ports; *name && p; p = p->next)
    if (!strcasecmp(p->name, name)) return 0xc0000035u;  // STATUS_OBJECT_NAME_COLLISION
  alpc_port *p = port_new(CONNECTION);
  if (!p) return NT_NOMEM;
  strlcpy(p->name, name, sizeof p->name);
  p->pid = self->nt->pid;
  if (*name) { p->next = ports; ports = p; }
  uint64_t h = handle_of(p, *name ? name : "ALPC Port");
  if (!h) return 0xc000009au;
  nt_put64(a[0], h);
  NT_LOG("  alpc port %s made\n", *name ? name : "(unnamed)");
  return 0;
}

// NtAlpcConnectPort(*h, name, attributes, port attributes, flags, server sid, connection message, *its length,
// out attributes, in attributes, timeout), or Ex (*h, the server port's attributes, the client port's, ...): a
// connection request to the named port, waited for until the server accepts or refuses it. Not one of these
// ports: not this file's
static uint32_t connect_port(int ex, uint64_t *a) {
  char name[512];
  uint64_t us = ex ? (a[1] ? nt_u64(a[1] + 0x10) : 0) : a[1];
  if (!us || nt_string(us, name, sizeof name)) return NT_UNIMPLEMENTED;
  if (ex && a[1] && nt_u64(a[1] + 8)) {  // (relative to a directory)
    nt_handle *d = nt_get(nt_u64(a[1] + 8));
    char full[512];
    snprintf(full, sizeof full, "%s\\%s", d && d->kind == NT_DIR ? d->path : "", name);
    strlcpy(name, full, sizeof name);
  }
  alpc_port *server = NULL;
  // an RPC endpoint not there yet while the system starts (a service's, which its service makes once the SCM
  // has started it): waited for by the container's programs, as one started after boot would find it there,
  // and by lsass for CryptSvc's, which it calls for a program (Schannel's certificate checks, the roots fetched).
  // (Not by the services otherwise, which start in an order of their own and may be what another waits for)
  // RPCSS's endpoint is there before the interfaces it serves (COM's activation): the programs use it once both of
  // its services, RpcEptMapper and RpcSs, run
  int waits = !strncasecmp(name, "\\RPC Control\\", 13) &&
              (!self->nt->system || (self->nt->pid == nt_lsass_pid && !strcasecmp(name + 13, "keysvc")));
  for (;;) {
    server = NULL;
    for (alpc_port *p = ports; p; p = p->next)
      if (!strcasecmp(p->name, name) && !p->closed) { server = p; break; }
    // (lsass's, any: whoami asks of its session at LSARPC_ENDPOINT, GetUserName at lsasspirpc. By a program of the
    // container's once its user has a session there, looked for again after the wait)
    if (server && server->pid == nt_lsass_pid && nt_token_session()) continue;
    int early = server && waits && !strcasecmp(name + 13, "epmapper") && server->running < 2;
    if ((server && !early) || self->dead || !waits || !nt_system_starting()) break;
    nt_nap(100);
  }
  if (!server && !strcasecmp(name, "\\SeRmCommandPort")) {  // the security reference monitor's: lsass's
    alpc_port *k = port_new(CLIENT);
    if (!k) return NT_NOMEM;
    k->kernel = 1;
    strlcpy(k->name, name, sizeof k->name);
    uint64_t h = handle_of(k, name);
    if (!h) return 0xc000009au;
    nt_put64(a[0], h);
    NT_LOG("  alpc connect %s: the kernel's, answered here\n", name);
    for (alpc_port *l = ports; l; l = l->next)  // and the monitor connects to lsass's port in turn, as it does
      if (!strcasecmp(l->name, "\\SeLsaCommandPort") && !l->closed) {
        alpc_port *back = port_new(CLIENT);
        alpc_msg *m = calloc(1, sizeof *m);
        if (!back || !m) { free(back); free(m); break; }
        back->kernel = 1;
        strlcpy(back->name, l->name, sizeof back->name);
        m->type = LPC_CONNECTION_REQUEST;
        m->id = ++ids;
        m->pid = 4;  // (the System process's)
        m->tid = 8;
        m->sync = 1;
        m->via = back;
        enqueue(l, m);
        break;
      }
    return 0;
  }
  if (!server) return NT_UNIMPLEMENTED;
  uint64_t cm = a[6], lenp = a[7];
  alpc_msg *m = cm ? msg_from(cm, LPC_CONNECTION_REQUEST) : calloc(1, sizeof *m);
  alpc_port *client = port_new(CLIENT);
  if (!m || !client) { free(m); free(client); return NT_NOMEM; }
  if (!cm) { m->type = LPC_CONNECTION_REQUEST; m->id = ++ids; m->pid = self->nt->pid; m->tid = nt_me()->tid; }
  m->sync = 1;
  m->via = client;
  client->refs++;  // (the message's, till it is answered)
  enqueue(server, m);
  NT_LOG("  [%llx.%x] alpc connect %s: request %u (flags %#x)\n", (unsigned long long)self->nt->pid, (unsigned)nt_me()->tid, name, m->id, (uint32_t)a[4]);
  uint32_t st = wait_reply(m, a[10]);
  if (st || m->refused) {
    m->dropped = 1;  // (its server frees it when it answers)
    if (!st) { msg_free(m); st = 0xc0000041u; }  // STATUS_PORT_CONNECTION_REFUSED
    port_put(client);
    port_put(client);
    return st;
  }
  port_put(client);  // (the message's)
  if (cm && m->rlen) {  // the server's answer to the connection message
    uint16_t dl = (uint16_t)m->rlen, tl = (uint16_t)(HEADER + m->rlen);
    nt_put16(cm, dl);
    nt_put16(cm + 2, tl);
    user_write(self->mm, cm + HEADER, m->reply, m->rlen);
    if (lenp) nt_put64(lenp, HEADER + m->rlen);
  }
  // an asynchronous connection (no ALPC_SYNC_CONNECTION): the caller takes the server's answer as a message on
  // its port, through the completion port it associates next (the RPC runtime's asynchronous binds)
  if (!((uint32_t)a[4] & MSG_SYNC)) {
    m->type = LPC_CONNECTION_REPLY;
    m->sync = 0;
    m->via = NULL;
    free(m->data);
    m->data = m->reply, m->len = m->rlen;
    m->reply = NULL, m->rlen = 0;
    enqueue(client, m);
  } else msg_free(m);
  uint64_t h = handle_of(client, name);
  if (!h) return 0xc000009au;
  nt_put64(a[0], h);
  return 0;
}

// a message's handles its receiver did not ask for, as the message ends
static void got_drop(alpc_port *p, uint32_t id) {
  for (alpc_handles **e = &p->got; *e; e = &(*e)->next)
    if ((*e)->id == id) { alpc_handles *l = *e; *e = l->next; handles_free(l); return; }
}

// a message received on p (by id) taken off its pending list
static alpc_msg *take_pending(alpc_port *p, uint32_t id) {
  for (alpc_msg **q = &p->pending; *q; q = &(*q)->next)
    if ((*q)->id == id) {
      alpc_msg *m = *q;
      *q = m->next;
      got_drop(p, id);
      return m;
    }
  return NULL;
}

// NtAlpcAcceptConnectPort(*h, connection port, flags, attributes, port attributes, port context, the request
// (its message id, and the answer's data), its attributes, accept): the client's request answered, a server
// communication port made for it if accepted
static uint32_t accept_port(uint64_t *a) {
  alpc_port *conn = port_of(a[1]);
  if (!conn || conn->kind != CONNECTION) return NT_BAD_HANDLE;
  uint64_t req = a[6];
  alpc_msg *m = req ? take_pending(conn, nt_u32(req + 0x18)) : NULL;
  if (!m) return 0xc0000037u;  // STATUS_PORT_DISCONNECTED
  if (m->dropped) { msg_free(m); return 0xc0000037u; }
  if (self->nt->debug) NT_LOG("  [%llx.%x] alpc %s %u\n", (unsigned long long)self->nt->pid, (unsigned)nt_me()->tid, a[8] & 0xff ? "accept" : "refuse", m->id);
  if (!(a[8] & 0xff)) {
    m->refused = 1;
    nt_wake_for(m);
    return 0;
  }
  alpc_port *s = port_new(SERVER);
  if (!s) return NT_NOMEM;
  s->context = a[5];
  s->conn = conn;
  conn->refs++;
  s->peer = m->via;
  m->via->peer = s;
  m->via->conn = conn;
  conn->refs++;
  uint16_t len = 0;
  user_read(self->mm, req, &len, 2);
  if (len && (m->reply = malloc(len)) && !user_read(self->mm, req + HEADER, m->reply, len)) m->rlen = len;
  uint64_t h = handle_of(s, conn->name);
  if (!h) { m->refused = 1; nt_wake_for(m); return 0xc000009au; }
  nt_put64(a[0], h);
  m->replied = 1;
  nt_wake_for(m);
  return 0;
}

// DOCKLESS_WINDOWS_ALPC_DUMP=NAME: the messages to and from a port whose name has NAME in it, in hex (to stderr)
static void alpc_dump(const char *port, const char *what, const uint8_t *d, uint64_t n) {
  const char *want = getenv("DOCKLESS_WINDOWS_ALPC_DUMP");
  if (!want || !*want || !port || !strstr(port, want) || !d) return;
  NT_LOG("  alpc dump %s %s %llu bytes\n", port, what, (unsigned long long)n);
  for (uint64_t i = 0; i < n && i < 4096; i += 32) {
    char line[120];
    int k = snprintf(line, sizeof line, "    %04llx:", (unsigned long long)i);
    for (uint64_t j = i; j < i + 32 && j < n; j++) k += snprintf(line + k, sizeof line - (size_t)k, " %02x", d[j]);
    NT_LOG("%s\n", line);
  }
}

// RPCSS's services as they come to run, seen in what they tell the SCM: RSetServiceStatus (number 7; after the
// 0x40 bytes of the call's header the service's handle, then SERVICE_STATUS {type, state (4: it runs), ...})
static void service_status(const alpc_port *to, const alpc_msg *m) {
  uint32_t v[2];
  if (m->len < 0x5c || strcasecmp(to->name, "\\RPC Control\\ntsvcs")) return;
  memcpy(&v[0], m->data + 0x14, 4);
  memcpy(&v[1], m->data + 0x58, 4);
  if (v[0] != 7 || v[1] != 4) return;
  for (alpc_port *p = ports; p; p = p->next)
    if (p->pid == m->pid && !strcasecmp(p->name, "\\RPC Control\\epmapper")) p->running++;
}

// NtAlpcSendWaitReceivePort(port, flags, message to send, its attributes, buffer to receive into, *its length,
// the received one's attributes, timeout)
static uint32_t send_receive(uint64_t *a) {
  alpc_port *p = port_of(a[0]);
  if (!p) return NT_BAD_HANDLE;
  uint32_t flags = (uint32_t)a[1];
  uint64_t sm = a[2], rm = a[4], lenp = a[5], rattrs = a[6], timeout = a[7];
  // a reply to a request this port's process received: so flagged, or a message with a request's id sent on the
  // connection port it came to (the RPC runtime's from the thread pool, flags 0x410000)
  if (sm && ((flags & MSG_REPLY) || (p->kind == CONNECTION && nt_u32(sm + 0x18)))) {
    alpc_port *where = p->kind == SERVER ? p->conn : p;
    uint32_t id = nt_u32(sm + 0x18);
    alpc_msg *m = where ? take_pending(where, id) : NULL;
    if (!m && p->kind == SERVER) m = take_pending(p, id);
    if (!m) { NT_LOG("  alpc reply to %u: no such request\n", id); return 0xc0000037u; }
    if (self->nt->debug) NT_LOG("  [%llx.%x] alpc reply to %u\n", (unsigned long long)self->nt->pid, (unsigned)nt_me()->tid, id);
    alpc_port *back = m->async && m->via ? m->via->peer : NULL;
    if (m->async && back && !back->closed) {  // to the sender's port, as a message of its own
      alpc_msg *r = calloc(1, sizeof *r);
      uint16_t len = 0;
      user_read(self->mm, sm, &len, 2);
      if (r) {
        r->type = LPC_REPLY;
        r->id = m->id;
        r->pid = self->nt->pid;
        r->tid = nt_me()->tid;
        if (len && (r->data = malloc(len)) && !user_read(self->mm, sm + HEADER, r->data, len)) r->len = len;
        r->view = view_from(a[3], &r->vlen);
        r->handles = handles_from(a[3]);
        r->has_ctx = 1, r->ctx[0] = back->context, r->ctx[1] = m->ctx[1];
        enqueue(back, r);
      }
      msg_free(m);
    } else if (m->dropped || !m->sync) msg_free(m);
    else {
      uint16_t len = 0;
      user_read(self->mm, sm, &len, 2);
      if (len && (m->reply = malloc(len)) && !user_read(self->mm, sm + HEADER, m->reply, len)) m->rlen = len;
      m->rview = view_from(a[3], &m->rvlen);
      m->rhandles = handles_from(a[3]);
      m->replied = 1;
      nt_wake_for(m);
    }
  } else if (sm && (p->kernel || (p->kind == SERVER && p->peer && p->peer->kernel))) {
    // to the kernel's port, or to the kernel's end of one: a request answered with its own length of zeros
    alpc_msg *m = msg_from(sm, LPC_REQUEST);
    if (!m) return NT_NOMEM;
    NT_LOG("  alpc to the kernel's %s: %u bytes, answered\n", p->name, m->len);
    uint32_t st = 0;
    if (flags & MSG_SYNC && rm) {
      uint8_t *z = calloc(1, m->len + 1);
      st = z ? msg_to(p, m, NULL, LPC_REPLY, z, m->len, rm, lenp, rattrs, NULL, 0) : NT_NOMEM;
      free(z);
    }
    msg_free(m);
    return st;
  } else if (sm && p->kind == CLIENT && !(flags & MSG_SYNC) && (nt_u32(sm + 4) & 0xff) == LPC_REPLY && nt_u32(sm + 0x18)) {
    // a client's answer to a reply, which the RPC runtime sends once it took the handles that one brought: the
    // message ends there. Its server let go of it as it replied (ALPC_MSGFLG_RELEASE_MESSAGE) and is not to see it
    got_drop(p, nt_u32(sm + 0x18));
  } else if (sm) {  // a request (or a datagram): to the other end, whose server receives it on its connection port
    alpc_port *to = p->kind == CLIENT ? (p->peer ? p->peer->conn : NULL) : p->kind == SERVER ? p->peer : NULL;
    if (!to || p->closed || (p->peer && p->peer->closed)) return 0xc0000037u;  // STATUS_PORT_DISCONNECTED
    int sync = (flags & MSG_SYNC) != 0;
    // (a client's message not waited for is a request still, its reply queued for it, unless it says datagram)
    int async = !sync && p->kind == CLIENT && (nt_u32(sm + 4) & 0xff) != LPC_DATAGRAM;
    alpc_msg *m = msg_from(sm, sync || async ? LPC_REQUEST : LPC_DATAGRAM);
    if (!m) return NT_NOMEM;
    m->sync = sync;
    m->async = async;
    uint32_t cat = async && a[3] && (nt_u32(a[3] + 4) & ATTR_CONTEXT) ? attr_at(nt_u32(a[3]), ATTR_CONTEXT) : 0;
    if (cat) m->ctx[0] = nt_u64(a[3] + cat), m->ctx[1] = nt_u64(a[3] + cat + 8);
    if (async && self->nt->debug) NT_LOG("  async request context %u: %#llx %#llx\n", cat, (unsigned long long)m->ctx[0], (unsigned long long)m->ctx[1]);
    m->view = view_from(a[3], &m->vlen);
    m->handles = handles_from(a[3]);
    m->via = p->kind == CLIENT ? p->peer : p;
    if (flags & ~(MSG_SYNC | 0x10000u | 0x40000u)) NT_LOG("  alpc send flags %#x\n", flags);
    if (sync && nt_system_starting()) service_status(to, m);
    enqueue(to, m);
    alpc_dump(to->name, "request", m->data, m->len);
    alpc_dump(to->name, "request view", m->view, m->vlen);
    if (self->nt->debug) NT_LOG("  [%llx.%x] alpc %s %u to %s (flags %#x, type %#x, %u bytes, view %llu)\n", (unsigned long long)self->nt->pid, (unsigned)nt_me()->tid, sync ? "request" : async ? "async request" : "datagram", m->id, to->name, flags, nt_u32(sm + 4), m->len, (unsigned long long)m->vlen);
    if (sync) {
      uint32_t st = wait_reply(m, timeout);
      if (st) { m->dropped = 1; return st; }
      if (m->refused) { msg_free(m); return 0xc0000037u; }
      alpc_dump(to->name, "reply", m->reply, m->rlen);
      alpc_dump(to->name, "reply view", m->rview, m->rvlen);
      st = rm ? msg_to(p, m, &m->rhandles, LPC_REPLY, m->reply, m->rlen, rm, lenp, rattrs, m->rview, m->rvlen) : 0;
      msg_free(m);
      return st;
    }
  }
  if (!rm) return 0;
  // a receive: what comes to this port (a server's connection port gets its clients' messages)
  alpc_port *from = p->kind == SERVER && p->conn ? p->conn : p;
  int64_t ms = nt_timeout_ms(timeout);
  uint64_t end = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
  while (!from->queue) {
    if (self->dead) return 0xc000004bu;
    if (ms >= 0 && nt_now_ms() >= end) return 0x102;
    nt_nap_on(ms < 0 || end - nt_now_ms() > 1000 ? 1000 : (int)(end - nt_now_ms()), 1, (const void *[]){from});
  }
  alpc_msg *m = from->queue;
  uint32_t st = msg_to(p, m, &m->handles, m->type, m->data, m->len, rm, lenp, rattrs, m->view, m->vlen);
  if (st) return st;
  if (self->nt->debug) NT_LOG("  [%llx.%x] alpc received %u (type %u) on %s\n", (unsigned long long)self->nt->pid, (unsigned)nt_me()->tid, m->id, m->type, from->name);
  from->queue = m->next;
  if (m->sync || m->async || m->type == LPC_CONNECTION_REQUEST) {  // (kept for the reply, or the accept)
    m->next = from->pending;
    from->pending = m;
  } else msg_free(m);
  return 0;
}

// a handle to a port closed: its other end told (a client's going reaches its server as LPC_PORT_CLOSED)
void nt_alpc_close(nt_handle *o) {
  alpc_port *p = o->alpc;
  o->alpc = NULL;
  if (!p) return;
  if (p->refs == 1) {
    p->closed = 1;
    if (p->kind == CLIENT && p->peer && p->peer->conn && !p->peer->closed) {
      alpc_msg *m = calloc(1, sizeof *m);
      if (m) {
        m->type = LPC_PORT_CLOSED;
        m->id = ++ids;
        m->via = p->peer;
        m->pid = self->nt->pid;
        enqueue(p->peer->conn, m);
      }
    }
    if (p->peer) p->peer->peer = NULL;
  }
  port_put(p);
}

// a message a worker hands NtWaitForWorkViaWorkerFactory to send before it waits (its deferred work)
uint32_t nt_alpc_send(uint64_t port, uint32_t flags, uint64_t msg) {
  uint64_t a[8] = {port, flags, msg};
  return port_of(port) ? send_receive(a) : NT_BAD_HANDLE;
}

uint32_t nt_alpc(const char *name, uint64_t *a) {
  if (strncmp(name, "NtAlpc", 6)) return NT_UNIMPLEMENTED;
  if (!strcmp(name, "NtAlpcCreatePort")) return create_port(a);
  if (!strcmp(name, "NtAlpcConnectPort")) return connect_port(0, a);
  if (!strcmp(name, "NtAlpcConnectPortEx")) return connect_port(1, a);
  if (!strcmp(name, "NtAlpcAcceptConnectPort")) return accept_port(a);
  alpc_port *p = port_of(a[0]);
  if (!p) return NT_UNIMPLEMENTED;  // (csrss's port, csr.c's)
  if (!strcmp(name, "NtAlpcSendWaitReceivePort")) return send_receive(a);
  if (!strcmp(name, "NtAlpcDisconnectPort")) {
    p->closed = 1;
    if (p->peer) p->peer->closed = 1;
    nt_wake();
    return 0;
  }
  if (!strcmp(name, "NtAlpcSetInformation")) {  // (port, class, information, length)
    if (a[1] == 2 && a[3] >= 16) {  // AlpcAssociateCompletionPortInformation {key, the completion port}
      nt_handle *c = nt_get(nt_u64(a[2] + 8));
      p->completion = c && c->kind == NT_OBJ && !strcmp(c->path, "IoCompletion") ? c->data : NULL;
      p->key = nt_u64(a[2]);
      if (p->completion && p->queue) nt_port_post(p->completion, p->key, 0, 0, 0);
      return 0;
    }
    NT_LOG("  NtAlpcSetInformation class %llu\n", (unsigned long long)a[1]);
    return 0;
  }
  if (!strcmp(name, "NtAlpcQueryInformation")) {  // (port, class, buffer, length, *length)
    uint8_t q[0x40] = {0};
    uint32_t len = (uint32_t)a[3] < sizeof q ? (uint32_t)a[3] : (uint32_t)sizeof q;
    if (a[1] == 0) memcpy(q + 8, &p->context, 8);  // AlpcBasicInformation {flags, sequence, port context}
    NT_LOG("  NtAlpcQueryInformation class %llu (%u bytes)\n", (unsigned long long)a[1], (uint32_t)a[3]);
    if (a[4]) nt_put32(a[4], len);
    return user_write(self->mm, a[2], q, len) ? NT_FAULT : 0;
  }
  if (!strcmp(name, "NtAlpcImpersonateClientOfPort")) {  // (the client's token: the thread's, as NtOpenThreadToken sees)
    nt_me()->impersonating = 1;
    nt_me()->imp_level = 2;
    nt_me()->imp_pid = a[1] ? nt_u64(a[1] + 8) : 0;  // (port, message, flags): the message's sender
    return 0;
  }
  if (!strcmp(name, "NtAlpcQueryInformationMessage")) {  // (port, message, class, buffer, length, *length)
    if (a[2] == 1 && (uint32_t)a[4] >= 8) {  // AlpcMessageTokenModifiedIdInformation: the token's, one LUID
      nt_put64(a[3], 0x3e7);
      if (a[5]) nt_put32(a[5], 8);
      return 0;
    }
    if (a[2] == 3) return message_handle(port_of(a[0]), a);  // AlpcMessageHandleInformation
    NT_LOG("  NtAlpcQueryInformationMessage class %llu\n", (unsigned long long)a[2]);
    return 0xc0000003u;
  }
  // a large message's section and its views: memory of the process's own, whose data a message copies (view_from)
  if (!strcmp(name, "NtAlpcCreatePortSection")) {  // (port, flags, section, size, *handle, *its size)
    static uint64_t sections;
    uint64_t size = (a[3] + 0xfff) & ~0xfffull;
    nt_put64(a[4], ++sections << 8 | 1);
    if (a[5]) nt_put64(a[5], size);
    return 0;
  }
  if (!strcmp(name, "NtAlpcCreateSectionView")) {  // (port, flags, ALPC_DATA_VIEW_ATTR {flags, section, base, size})
    uint64_t size = nt_u64(a[2] + 24), base = size ? nt_alloc(0, (size + 0xfff) & ~0xfffull, 4, 0x3000) : 0;
    if (!base) return NT_NOMEM;
    nt_put64(a[2] + 16, base);
    return 0;
  }
  if (!strcmp(name, "NtAlpcDeleteSectionView")) return nt_release(a[2]) ? 0xc0000045u : 0;  // (port, flags, base)
  if (!strcmp(name, "NtAlpcDeletePortSection")) return 0;
  if (!strcmp(name, "NtAlpcCreateResourceReserve")) {  // (port, flags, size, *id): room kept for a message, which
    static uint64_t reserves;                          // the engine always has
    nt_put64(a[3], ++reserves << 8 | 2);
    return 0;
  }
  if (!strcmp(name, "NtAlpcDeleteResourceReserve")) return 0;
  if (!strcmp(name, "NtAlpcRevokeSecurityContext") ||
      !strcmp(name, "NtAlpcDeleteSecurityContext") || !strcmp(name, "NtAlpcCancelMessage"))
    return 0;
  if (!strcmp(name, "NtAlpcCreateSecurityContext")) {  // (port, flags, ALPC_SECURITY_ATTR): a context handle
    static uint64_t contexts;
    nt_put64(a[2] + 0x10, ++contexts);
    return 0;
  }
  if (!strcmp(name, "NtAlpcOpenSenderProcess")) {  // (*h, port, message, flags, access, attributes)
    nt_proc *pr = nt_proc_of(nt_u64(a[2] + 8));
    if (!pr) return 0xc000000bu;
    uint64_t h = nt_new(NT_OBJ, "Process", -1);
    if (!h) return 0xc000009au;
    nt_get(h)->proc = pr;
    pr->refs++;
    nt_put64(a[0], h);
    return 0;
  }
  NT_LOG("  %s on an ALPC port: not handled\n", name);
  return NT_UNIMPLEMENTED;
}

// another handle to the port (NtDuplicateObject's)
void nt_alpc_retain(nt_handle *o) {
  if (o->alpc) o->alpc->refs++;
}

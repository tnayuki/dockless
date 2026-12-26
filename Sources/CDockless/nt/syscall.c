// The NT system calls of a Windows x64 process: FEX stops at the syscall instruction in ntdll's
// stubs (eax: the number, which ntdll's own exports name), the arguments are r10, rdx, r8, r9 and
// the stack above the return address and home space, and the status goes back in rax.
#include "nt.h"

// (the debug log) the return addresses by the images' unwind data (.pdata/.xdata, no instructions read): from rip and
// rsp, with r's nonvolatile registers
static void unwind_bt(const uint64_t *r) {
  uint64_t reg[16], rip = r[16];
  for (int i = 0; i < 16; i++) reg[i] = r[i];
  for (int k = 0; k < 48 && rip; k++) {
    NT_LOG("  bt %d: %#llx\n", k, (unsigned long long)rip);
    uint64_t base = rip & ~0xffffull;
    int n = 0;
    while (n < 1024 && (nt_u32(base) & 0xffff) != 0x5a4d) base -= 0x10000, n++;
    if (n == 1024) break;  // (not an image: JIT's)
    uint64_t opt = base + nt_u32(base + 0x3c) + 24;
    uint32_t pd = nt_u32(opt + 112 + 3 * 8), pn = nt_u32(opt + 112 + 3 * 8 + 4) / 12, off = (uint32_t)(rip - base);
    uint32_t lo = 0, hi = pn, ui = 0, begin = 0;
    while (lo < hi) {
      uint32_t m = (lo + hi) / 2, b = nt_u32(base + pd + 12 * m), e = nt_u32(base + pd + 12 * m + 4);
      if (off < b) hi = m; else if (off >= e) lo = m + 1; else { ui = nt_u32(base + pd + 12 * m + 8); begin = b; break; }
    }
    for (int first = 1; ui; first = 0) {
      uint32_t h = nt_u32(base + ui), cnt = (h >> 16) & 0xff, freg = (h >> 24) & 0xf, foff = (h >> 28) & 0xf, flags = (h >> 3) & 0x1f;
      for (uint32_t i = 0; i < cnt;) {
        uint32_t c = nt_u32(base + ui + 4 + 2 * i) & 0xffff, at = c & 0xff, op = (c >> 8) & 0xf, info = c >> 12, sz = 1;
        int apply = !first || k > 0 || off - begin >= at;
        uint32_t nx = nt_u32(base + ui + 4 + 2 * (i + 1)) & 0xffff, nx2 = nt_u32(base + ui + 4 + 2 * (i + 2)) & 0xffff;
        switch (op) {
          case 0: if (apply) reg[info] = nt_u64(reg[4]), reg[4] += 8; break;
          case 1: sz = info ? 3 : 2; if (apply) reg[4] += info ? (nx | (nx2 << 16)) : nx * 8; break;
          case 2: if (apply) reg[4] += info * 8 + 8; break;
          case 3: if (apply) reg[4] = reg[freg] - foff * 16; break;
          case 4: sz = 2; if (apply) reg[info] = nt_u64(reg[4] + nx * 8); break;
          case 5: sz = 3; if (apply) reg[info] = nt_u64(reg[4] + (nx | (nx2 << 16))); break;
          case 6: case 8: sz = 2; break;
          case 9: sz = 3; break;
          case 10: if (apply) { if (info) reg[4] += 8; rip = nt_u64(reg[4]); reg[4] = nt_u64(reg[4] + 24); goto next; } break;
        }
        i += sz;
      }
      ui = (flags & 4) ? nt_u32(base + ui + 4 + 2 * ((cnt + 1) & ~1u) + 8) : 0;
    }
    rip = nt_u64(reg[4]);
    reg[4] += 8;
  next:;
  }
}
#include <mach/mach.h>

#define NT_INFO_LENGTH 0xc0000004u
#define NT_TIMEOUT 0x102u

int nt_cpus(void) {
  int n = 1;
  size_t l = sizeof n;
  sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
  return n < 1 ? 1 : n > 64 ? 64 : n;
}
static uint64_t affinity(void) { return nt_cpus() >= 64 ? ~0ull : (1ull << nt_cpus()) - 1; }
static uint64_t affinity_of(const struct nt_task *nt) { return nt && nt->affinity ? nt->affinity : affinity(); }

// a fixed-size answer: its length to rl, then data if buf holds it
static uint32_t answer(uint64_t buf, uint32_t len, uint64_t rl, const void *data, uint32_t n) {
  if (rl) nt_put32(rl, n);
  if (len < n) return NT_INFO_LENGTH;
  return user_write(self->mm, buf, data, n) ? NT_FAULT : 0;
}

uint64_t nt_system_time(void);

// NtQueryObject (h, class, buffer, length, *length): a handle's basic information (0) and its type's (2, its name
// after OBJECT_TYPE_INFORMATION's 0x68 bytes), for those that check what a handle they were given is
// whether a security descriptor's DACL allows only the group of a SID, as CheckTokenMembership's does when it is
// asked about it
static const uint8_t service_group[12] = {1, 1, 0, 0, 0, 0, 0, 5, 6, 0, 0, 0};  // S-1-5-6
static const uint8_t administrators[16] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0};
static int only_sid(uint64_t sd, const uint8_t *sid, size_t len) {
  uint8_t h[20];
  if (!sd || user_read(self->mm, sd, h, sizeof h)) return 0;
  uint16_t control;
  memcpy(&control, h + 2, 2);
  if (!(control & 4)) return 0;  // (no DACL)
  uint64_t dacl;
  if (control & 0x8000) { uint32_t off; memcpy(&off, h + 16, 4); dacl = off ? sd + off : 0; }
  else dacl = nt_u64(sd + 32);
  if (!dacl) return 0;
  uint8_t acl[8];
  if (user_read(self->mm, dacl, acl, 8)) return 0;
  uint16_t count = (uint16_t)(acl[4] | acl[5] << 8);
  uint64_t at = dacl + 8;
  int allows = 0;
  for (uint16_t i = 0; i < count && i < 16; i++) {
    uint8_t ace[8 + 16];
    if (user_read(self->mm, at, ace, 8 + len)) return 0;
    if (ace[0] == 0) { if (memcmp(ace + 8, sid, len)) return 0; allows++; }
    at += (uint16_t)(ace[2] | ace[3] << 8);
  }
  return allows > 0;
}

static uint32_t query_object(const uint64_t *a) {
  static const char *const kinds[] = {"", "File", "Section", "Section", "Key", "Directory", "SymbolicLink", "Event",
                                      "ALPC Port", "Token", "File", "", "ALPC Port"};
  const char *type = a[0] == (uint64_t)-1 ? "Process" : a[0] == (uint64_t)-2 ? "Thread" : NULL;
  if (!type) {
    nt_handle *o = nt_get(a[0]);
    if (!o) return NT_BAD_HANDLE;
    type = o->kind == NT_OBJ ? o->path : kinds[o->kind];
  }
  uint8_t b[0x68 + 128] = {0};
  uint32_t n = (uint32_t)strnlen(type, 60);
  if (a[1] == 0) {  // OBJECT_BASIC_INFORMATION: attributes, access, handle and pointer counts .. type info size
    uint32_t q[14] = {0, 0x1f0003, 1, 1};
    q[10] = 0x68 + (n + 1) * 2;
    return answer(a[2], (uint32_t)a[3], a[4], q, sizeof q);
  }
  if (a[1] != 2) return NT_UNIMPLEMENTED;
  uint32_t total = 0x68 + (n + 1) * 2;
  if (a[4]) nt_put32(a[4], total);
  if ((uint32_t)a[3] < total) return NT_INFO_LENGTH;
  uint16_t len = (uint16_t)(n * 2);
  memcpy(b, &len, 2), len += 2, memcpy(b + 2, &len, 2);
  uint64_t at = a[2] + 0x68;
  memcpy(b + 8, &at, 8);
  uint32_t one = 1, all = 0x1f0003;
  memcpy(b + 0x10, &one, 4), memcpy(b + 0x14, &one, 4), memcpy(b + 0x54, &all, 4);
  for (uint32_t i = 0; i < n; i++) b[0x68 + i * 2] = (uint8_t)type[i];
  return user_write(self->mm, a[2], b, total) ? NT_FAULT : 0;
}

// ---- handles

void nt_path_set(nt_handle *o, const char *path) {
  char *own = path && *path ? strdup(path) : NULL;
  if (o->path && *o->path) free((void *)(uintptr_t)o->path);
  o->path = own ? own : "";
}

uint64_t nt_new(enum nt_kind kind, const char *path, int fd) {
  struct nt_task *nt = self->nt;
  for (int i = 0; i < (int)(sizeof nt->handles / sizeof *nt->handles); i++) {
    nt_handle *o = &nt->handles[i];
    if (o->kind != NT_NONE) continue;
    memset(o, 0, sizeof *o);
    o->kind = kind;
    o->fd = fd;
    nt_path_set(o, path);
    return 4ull * (uint64_t)(i + 1);
  }
  if (fd > 2) close(fd);
  return 0;
}

nt_handle *nt_get(uint64_t h) {
  struct nt_task *nt = self->nt;
  h &= ~3ull;  // (a handle's low two bits are the caller's tags: an overlapped request's event with bit 0 set)
  if (!h || h / 4 > sizeof nt->handles / sizeof *nt->handles) return NULL;
  nt_handle *o = &nt->handles[h / 4 - 1];
  return o->kind == NT_NONE ? NULL : o;
}

static void port_held(const nt_handle *o, int by);
// a handle to o's object again (a file's descriptor duplicated), in no table yet: 0, or -1. nt_handle_put gives it
// this process, nt_close drops it
int nt_handle_copy(const nt_handle *o, nt_handle *copy) {
  int fd = o->fd > 2 || o->kind == NT_STD ? dup(o->fd) : o->fd;
  if (o->fd >= 0 && fd < 0) return -1;
  if (o->kind == NT_STD && fd >= 0) fcntl(fd, F_SETFD, FD_CLOEXEC);
  *copy = *o;
  copy->path = NULL;
  nt_path_set(copy, o->path);
  copy->fd = fd;
  nt_afd_retain(copy);
  nt_http_retain(copy);
  nt_notify_retain(copy);
  nt_pipe_retain(copy);
  nt_share_retain(copy);
  copy->wrote = 0;  // (the one it was written through tells it)
  if (copy->thread) copy->thread->refs++;
  if (copy->sync) copy->sync->refs++;
  if (copy->proc) copy->proc->refs++;
  nt_alpc_retain(copy);
  port_held(copy, 1);
  nt_job_retain(copy);
  copy->list = NULL;
  copy->nlist = 0;
  return 0;
}

uint64_t nt_handle_put(nt_handle *copy) {
  uint64_t h = nt_new(copy->kind, NULL, -1);
  if (h) *nt_get(h) = *copy;
  else nt_close(copy);
  return h;
}

// ---- completion ports: a queue of packets. A wait on an empty one also looks at the sockets whose requests
// are still going (their completions are posted as a select would find them), the lock given up between looks
typedef struct { uint64_t key, apc, info; uint32_t st; const void *wait; } nt_packet;  // (wait: a wait packet's own)
typedef struct nt_port { nt_packet *q; int cap, head, n, handles; } nt_port;  // (grown as needed: none is lost; its open handles)
static nt_port *port_of(uint64_t h) {
  nt_handle *o = nt_get(h);
  return o && o->kind == NT_OBJ && !strcmp(o->path, "IoCompletion") ? o->data : NULL;
}
// a handle to a port copied (1) or closed (-1): its last one ends the waits on it (STATUS_ABANDONED_WAIT_0)
static void port_held(const nt_handle *o, int by) {
  if (o->kind != NT_OBJ || strcmp(o->path, "IoCompletion") || !o->data) return;
  nt_port *p = o->data;
  if (!(p->handles += by)) nt_wake_for(p);
}
static void port_told(nt_port *p);
void nt_port_post(void *port, uint64_t key, uint64_t apc, uint32_t st, uint64_t info) {
  nt_port *p = port;
  if (!p) return;
  if (p->n == p->cap) {
    int cap = p->cap ? 2 * p->cap : 64;
    nt_packet *q = malloc((size_t)cap * sizeof *q);
    if (!q) return;
    for (int i = 0; i < p->n; i++) q[i] = p->q[(p->head + i) % p->cap];
    free(p->q);
    p->q = q, p->cap = cap, p->head = 0;
  }
  p->q[(p->head + p->n++) % p->cap] = (nt_packet){key, apc, info, st, NULL};
  port_told(p);
}
// a request on a file done (not pending): a packet if the file is tied to a port and the request gave a context,
// unless it failed (h, event, apc, context, iosb, ...); a warning's (a datagram cut short) whatever its file's modes
void nt_io_done(nt_handle *o, uint64_t *a, uint32_t st) {
  // (no packet either for a request whose event has bit 0 set: GetOverlappedResult's, not the port's)
  if (!o->port || !a[3] || st == 0x103 || st >= 0xc0000000u || ((o->notify & 1) && st < 0x80000000u) || (a[1] & 1)) return;
  nt_port_post(o->port, o->key, a[3], st, nt_u64(a[4] + 8));
}
static void waits_poll(nt_port *only);
static int port_sleep(const nt_port *p, int ms);
static int time_left(int64_t ms, uint64_t end);
// (port, key out, context out, iosb out, timeout) or Ex (port, entries, count, removed out, timeout, alertable)
static uint32_t remove_completion(int ex, uint64_t *a) {
  nt_port *p = port_of(a[0]);
  if (!p) return NT_BAD_HANDLE;
  int64_t ms = nt_timeout_ms(a[4]);
  uint64_t end = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
  for (uint64_t start = nt_now_ms(); !p->n;) {
    waits_poll(p);
    if (p->n) break;
    if (self->dead) return 0xc000004bu;  // STATUS_THREAD_IS_TERMINATING
    if (!p->handles) return 0x80;  // STATUS_ABANDONED_WAIT_0
    if (ms >= 0 && nt_now_ms() >= end) return 0x102;  // STATUS_TIMEOUT
    if (ms < 0 && !nt_others() && nt_now_ms() - start > 600000) return 0x102;  // (nothing that could post: not forever)
    nt_nap_on(port_sleep(p, time_left(ms, end)), 2, (const void *[]){p, nt_me()});
  }
  uint32_t max = ex ? (uint32_t)a[2] : 1, k = 0;
  for (; k < max && p->n; k++) {
    nt_packet c = p->q[p->head];
    p->head = (p->head + 1) % p->cap;
    p->n--;
    if (ex) {  // FILE_IO_COMPLETION_INFORMATION: key, context, iosb
      uint64_t e = a[1] + 32ull * k;
      nt_put64(e, c.key);
      nt_put64(e + 8, c.apc);
      nt_iosb(e + 16, c.st, c.info);
    } else {
      nt_put64(a[1], c.key);
      nt_put64(a[2], c.apc);
      nt_iosb(a[3], c.st, c.info);
    }
  }
  if (ex) nt_put32(a[3], k);
  return 0;
}

// ---- wait completion packets: a packet posted to a port when an object is signalled (the thread pool's waits
// and timers). NtAssociateWaitCompletionPacket(packet, port, object, key, apc context, status, information,
// *already signalled): posted at once if the object is signalled, else when a thread waiting on its port looks
// (waits_poll: its own port's only). A packet that would make a worker for a pool with none waits so: the
// loader's pool's heap compaction timer, fired a second after lsass starts, crashes or hangs its worker in
// TppWorkPost (not understood yet)
typedef struct nt_waitpkt {
  struct nt_task *nt;
  nt_port *port;
  uint64_t target, key, apc, info;
  const void *object;  // the target's nt_sync, thread or process, NULL for another object
  uint32_t st;
  int active, lost;  // (lost: its object's handle closed before a signal, so none comes)
  struct nt_waitpkt *next;
} nt_waitpkt;
static nt_waitpkt *waitpkts;
static int ready(uint64_t h, int take);
static nt_waitpkt *waitpkt_of(uint64_t h) {
  nt_handle *o = nt_get(h);
  return o && o->kind == NT_OBJ && !strcmp(o->path, "WaitCompletionPacket") ? o->data : NULL;
}
// a wait packet's object signalled: its packet posted
static void waitpkt_post(nt_waitpkt *w) {
  w->active = 0;
  nt_port *p = w->port;
  int n = p->n;
  nt_port_post(p, w->key, w->apc, w->st, w->info);
  if (p->n > n) p->q[(p->head + n) % p->cap].wait = w;
}
// NtCancelWaitCompletionPacket(packet, take its packet back too): a pool frees a wait's memory once this succeeds,
// so a wait signalled already is told apart: its packet still in the queue, taken back if asked for
// (STATUS_PENDING if not), or gone from it, to a worker that may be at it (STATUS_CANCELLED)
static uint32_t cancel_wait(uint64_t *a) {
  nt_waitpkt *w = waitpkt_of(a[0]);
  if (!w) return NT_BAD_HANDLE;
  if (w->active || w->lost) { w->active = w->lost = 0; return 0; }
  nt_port *p = w->port;
  int at = 0;
  while (p && at < p->n && p->q[(p->head + at) % p->cap].wait != w) at++;
  if (!p || at == p->n) return 0xc0000120u;
  if (!(uint8_t)a[1]) return 0x103;
  for (p->n--; at < p->n; at++) p->q[(p->head + at) % p->cap] = p->q[(p->head + at + 1) % p->cap];
  return 0;
}
// what a wait for the handle's object is woken for: NULL when no one tells of its changes
static const void *object_of(const nt_handle *o) {
  return !o ? NULL : o->thread ? (const void *)o->thread : o->sync ? (const void *)o->sync : o->proc;
}
void nt_signaled(const nt_sync *s) {
  nt_wake_for(s);
  for (nt_waitpkt *w = waitpkts; w; w = w->next)
    if (w->active && w->object == s && !nt_wake_one(w->port)) nt_wake_own(w->nt);
}
// (a wait packet of the timer's, or of the event's: all who wait on its port, as each sleeps till the first is due)
void nt_wait_changed(const nt_sync *s) {
  if (!s) return;
  nt_wake_for(s);
  for (nt_waitpkt *w = waitpkts; w; w = w->next)
    if (w->active && w->object == s) nt_wake_for(w->port), nt_wake_own(w->nt);
}
// how long a wait for the handle's object may sleep, of ms: till a timer is due; a little when no one tells of its
// changes (a WSAEventSelect's event's sockets, the console's input), which are looked at
enum { LOOK_MS = 20 };
static int sleep_for(const nt_handle *o, int ms) {
  if (!o) return ms;
  if (!object_of(o) || (o->hflags & 4)) return ms < LOOK_MS ? ms : LOOK_MS;
  if (!o->sync || o->sync->type != NT_TIMER || o->sync->signaled || !o->sync->due) return ms;
  uint64_t now = nt_now_ms();
  return o->sync->due <= now ? 0 : o->sync->due - now < (uint64_t)ms ? (int)(o->sync->due - now) : ms;
}
static int port_sleep(const nt_port *p, int ms) {
  for (nt_waitpkt *w = waitpkts; w; w = w->next)
    if (w->active && w->nt == self->nt && w->port == p) ms = sleep_for(nt_get(w->target), ms);
  return ms;
}
// (till end, a second at most)
static int time_left(int64_t ms, uint64_t end) {
  uint64_t now = nt_now_ms();
  return ms < 0 || (end > now && end - now > 1000) ? 1000 : end > now ? (int)(end - now) : 0;
}
static void waits_poll(nt_port *only) {
  for (nt_waitpkt *w = waitpkts; w; w = w->next) {
    if (!w->active || w->nt != self->nt || (only && w->port != only)) continue;
    int r = ready(w->target, 1);
    if (r == -2) w->active = 0, w->lost = 1;
    else if (r > 0) waitpkt_post(w);
  }
}
// a handle of this process's about to be closed: the waits on it told now if its object is signalled (the program may
// close it at once after the signal), else of no object, whatever takes its number next
static void waits_closed(uint64_t h) {
  h &= ~3ull;
  for (nt_waitpkt *w = waitpkts; w; w = w->next) {
    if (!w->active || w->nt != self->nt || (w->target & ~3ull) != h) continue;
    if (ready(w->target, 1) > 0) waitpkt_post(w);
    else w->active = 0, w->lost = 1;
  }
}
static uint32_t associate_wait(uint64_t *a) {
  nt_waitpkt *w = waitpkt_of(a[0]);
  nt_port *p = port_of(a[1]);
  if (!w || !p) return NT_BAD_HANDLE;
  w->port = p;
  w->target = a[2];
  w->object = object_of(nt_get(a[2]));
  w->key = a[3];
  w->apc = a[4];
  w->st = (uint32_t)a[5];
  w->info = a[6];
  w->active = 1, w->lost = 0;
  if (self->nt->debug) {
    nt_handle *o = nt_get(a[2]);
    NT_LOG("  [%llx] wait packet %#llx on %#llx %s %s (kind %d): key %#llx apc %#llx\n", (unsigned long long)self->nt->pid, a[0], a[2], o ? o->path : "?", o ? o->mask : "", o ? (int)o->kind : -1,
           (unsigned long long)a[3], (unsigned long long)a[4]);
  }
  if (a[7]) { uint8_t no = 0; user_write(self->mm, a[7], &no, 1); }
  int r = ready(w->target, 1);  // (this one, signalled already: posted now)
  if (r == -2) w->active = 0, w->lost = 1;
  else if (r > 0) waitpkt_post(w);
  else if (sleep_for(nt_get(a[2]), 1000) < 1000) nt_wake_for(p), nt_wake_own(w->nt);  // (they are to sleep less)
  return 0;
}

// ---- worker factories: the thread pool's threads. A worker waits in NtWaitForWorkViaWorkerFactory (factory,
// packets, count, removed out, deferred work) for packets on the factory's completion port, or a release
// (NtReleaseWorkerFactoryWorker: the pool's own queue has work), which it is given as one empty packet. A
// release when no worker waits makes a thread, up to the maximum (NtSetInformationWorkerFactory's class 5), and
// so do packets with no worker to take them (nt_poll_own, from the process's own waits: a packet may be posted
// from another process, an ALPC message to a port tied to the factory's)
typedef struct nt_factory {
  nt_port *port;
  uint64_t start, param, reserve, commit;
  int threads, idle, releases, max, starting;
  struct nt_task *nt;
  struct nt_factory *next;
} nt_factory;
static nt_factory *factories;
static nt_factory *factory_of(uint64_t h) {
  nt_handle *o = nt_get(h);
  return o && o->kind == NT_OBJ && !strcmp(o->path, "WorkerFactory") ? o->data : NULL;
}
// NtCreateWorkerFactory(*h, access, attributes, port, process, start, its argument, max threads, stack reserve,
// commit)
static uint32_t create_factory(uint64_t *a) {
  nt_port *p = port_of(a[3]);
  if (!p) return NT_BAD_HANDLE;
  nt_factory *f = calloc(1, sizeof *f);
  if (!f) return 0xc000009au;
  *f = (nt_factory){p, a[5], a[6], a[8], a[9], 0, 0, 0, a[7] ? (int)a[7] : 512, 0, self->nt, factories};
  factories = f;
  uint64_t h = nt_new(NT_OBJ, "WorkerFactory", -1);
  if (!h) { free(f); return 0xc000009au; }
  nt_get(h)->data = f;
  nt_put64(a[0], h);
  return 0;
}
static void factory_release(nt_factory *f) {
  f->releases++;
  nt_wake_one(f);
  if (!f->idle && !f->starting && f->threads < f->max && nt_new_thread(f->start, f->param, 0, f->reserve, f->commit)) {
    f->threads++;
    f->starting++;
  }
}
// a packet in the port: a thread waiting on it woken, or, with none, one of a process whose pool it is, to make a worker
static void port_told(nt_port *p) {
  if (nt_wake_one(p)) return;
  for (nt_factory *f = factories; f; f = f->next)
    if (f->port == p && !f->idle && !f->starting && f->threads < f->max) nt_wake_own(f->nt);
}
// (returns how long the thread may sleep before it is to look again)
int nt_poll_own(void) {
  int most = 1000;
  if (!self->nt) return most;
  nt_control_give();
  // its wait packets on events signalled meanwhile (an overlapped read done from another thread) and on processes
  // ended (RegisterWaitForSingleObject on a child) and on the console's input: posted for a pool with no worker
  // waiting too. (Not its timers': see above)
  for (nt_waitpkt *w = waitpkts; w; w = w->next) {
    if (!w->active || w->nt != self->nt) continue;
    nt_handle *o = nt_get(w->target);
    if (!o || !(o->kind == NT_EVENT || (o->kind == NT_OBJ && o->proc) || nt_console_ready(o) > 0) || ready(w->target, 1) <= 0) {
      if (o && (o->kind == NT_EVENT || nt_console_ready(o) >= 0)) most = sleep_for(o, most);
      continue;
    }
    waitpkt_post(w);
  }
  for (nt_factory *f = factories; f; f = f->next)
    if (f->nt == self->nt && f->port->n && !f->idle && !f->starting && f->threads < f->max) {
      nt_thread *th = nt_new_thread(f->start, f->param, 0, f->reserve, f->commit);
      if (!th) continue;
      f->threads++;
      f->starting++;
    }
  return most;
}
// (DOCKLESS_WINDOWS_WATCH) a process's thread pools, and the objects its wait packets wait for
void nt_watch_pools(struct nt_task *nt) {
  for (nt_factory *f = factories; f; f = f->next)
    if (f->nt == nt) fprintf(stderr, "[dockless]   pool: %d threads of %d, %d idle, %d starting, %d releases, %d packets\n", f->threads, f->max, f->idle, f->starting, f->releases, f->port->n);
  for (nt_waitpkt *w = waitpkts; w; w = w->next) {
    uint64_t i = w->target / 4 - 1;
    if (w->nt == nt && (w->active || w->lost) && i < sizeof nt->handles / sizeof *nt->handles)
      fprintf(stderr, "[dockless]   wait packet on %#llx %s%s\n", (unsigned long long)w->target, nt->handles[i].path, w->lost ? " (closed)" : "");
  }
}
static uint32_t factory_wait(uint64_t *a) {
  nt_factory *f = factory_of(a[0]);
  if (!f) return NT_BAD_HANDLE;
  nt_port *p = f->port;
  // the deferred work {ALPC message to send, its port, its send flags, flags}: the message sent first when flag 1
  // says it's there (an RPC reply, the worker's call done)
  if (a[4] && (nt_u32(a[4] + 20) & 1) && nt_u64(a[4])) {
    uint32_t sst = nt_alpc_send(nt_u64(a[4] + 8), nt_u32(a[4] + 16), nt_u64(a[4]));
    if (sst && self->nt->debug) NT_LOG("  deferred ALPC send: %#x\n", sst);
  }
  if (f->starting) f->starting--;
  f->idle++;
  while (!p->n && !f->releases && !self->dead) {
    if (nt_me()->apcs) { f->idle--; return 0xc0; }  // STATUS_USER_APC: what was queued to it while it did a work item
    waits_poll(p);
    if (!p->n) nt_nap_on(port_sleep(p, 1000), 3, (const void *[]){p, f, nt_me()});
  }
  f->idle--;
  if (self->dead) {  // (what it may have been woken for: another's)
    if (p->n) port_told(p);
    if (f->releases) nt_wake_one(f);
    return 0xc000004bu;
  }
  if (!p->n) {  // (a release: one empty packet, on which the pool looks at its own queue)
    f->releases--;
    uint8_t z[32] = {0};
    user_write(self->mm, a[1], z, 32);
    if (a[3]) nt_put32(a[3], 1);
    return 0;
  }
  uint32_t k = 0;
  for (; k < (uint32_t)a[2] && p->n; k++) {
    nt_packet c = p->q[p->head];
    p->head = (p->head + 1) % p->cap;
    p->n--;
    uint64_t e = a[1] + 32ull * k;
    nt_put64(e, c.key);
    nt_put64(e + 8, c.apc);
    nt_iosb(e + 16, c.st, c.info);
    if (self->nt->debug) NT_LOG("  [%llx.%x] worker packet key %#llx apc %#llx st %#x info %#llx\n", (unsigned long long)self->nt->pid, (unsigned)nt_me()->tid,
                                (unsigned long long)c.key, (unsigned long long)c.apc, c.st, (unsigned long long)c.info);
  }
  if (p->n) port_told(p);  // (more of them than it takes)
  if (a[3]) nt_put32(a[3], k);
  return 0;
}

void nt_close(nt_handle *o) {
  if (o->kind == NT_OBJ && !strcmp(o->path, "WaitCompletionPacket") && o->data) ((nt_waitpkt *)o->data)->active = 0;
  nt_file_closed(o);
  nt_http_closed(o);
  nt_etw_closed(o);
  nt_afd_release(o);
  if (o->thread) o->thread->refs--;
  if (o->sync) nt_sync_put(o->sync);
  if (o->proc) nt_proc_put(o->proc);
  if (o->alpc) nt_alpc_close(o);
  port_held(o, -1);
  nt_job_release(o);
  if (o->fd > 2) close(o->fd);
  for (int i = 0; i < 3 && o->fd > 2; i++)  // (a standard one: not closed again as the process ends)
    if (self->nt && self->nt->std_fd[i] == o->fd) self->nt->std_fd[i] = -1;
  free(o->list);
  nt_path_set(o, NULL);
  memset(o, 0, sizeof *o);
}

// ---- strings: UNICODE_STRINGs and OBJECT_ATTRIBUTES, as UTF-8

// UTF-16 to UTF-8 (a surrogate alone as three bytes, as WTF-8 has it, so a name comes back as it was), NUL-terminated:
// its length, -1 when there is no room
ssize_t nt_utf8(const uint16_t *w, size_t n, char *out, size_t cap) {
  size_t o = 0;
  for (size_t j = 0; j < n; j++) {
    uint32_t c = w[j];
    if (c >= 0xd800 && c < 0xdc00 && j + 1 < n && w[j + 1] >= 0xdc00 && w[j + 1] < 0xe000) c = 0x10000 + ((c - 0xd800) << 10) + (uint32_t)(w[++j] - 0xdc00);
    if (o + (c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4) >= cap) return -1;
    if (c < 0x80) out[o++] = (char)c;
    else if (c < 0x800) out[o++] = (char)(0xc0 | c >> 6), out[o++] = (char)(0x80 | (c & 63));
    else if (c < 0x10000) out[o++] = (char)(0xe0 | c >> 12), out[o++] = (char)(0x80 | ((c >> 6) & 63)), out[o++] = (char)(0x80 | (c & 63));
    else out[o++] = (char)(0xf0 | c >> 18), out[o++] = (char)(0x80 | ((c >> 12) & 63)), out[o++] = (char)(0x80 | ((c >> 6) & 63)), out[o++] = (char)(0x80 | (c & 63));
  }
  if (o >= cap) return -1;
  out[o] = 0;
  return (ssize_t)o;
}
int nt_string(uint64_t us, char *out, size_t cap) {
  uint16_t len = 0, w[256];
  uint64_t p = 0;
  if (!us || user_read(self->mm, us, &len, 2) || user_read(self->mm, us + 8, &p, 8)) return -1;
  size_t n = len / 2;
  uint16_t *u = n <= 256 ? w : malloc(2 * n);
  if (!u) return -1;
  int r = n && user_read(self->mm, p, u, 2 * n) ? -1 : nt_utf8(u, n, out, cap) < 0 ? -1 : 0;
  if (u != w) free(u);
  return r;
}

// UTF-8 to UTF-16 at addr, NUL-terminated: the number of code units, the NUL not counted
size_t nt_utf16(const char *s, uint16_t *w, size_t cap) {
  size_t n = 0;
  for (const uint8_t *p = (const uint8_t *)s; *p && n + 2 < cap;) {
    uint32_t c = *p++;
    if (c >= 0xf0 && p[0] && p[1] && p[2]) { c = (c & 7) << 18 | (p[0] & 63u) << 12 | (p[1] & 63u) << 6 | (p[2] & 63u); p += 3; }
    else if (c >= 0xe0 && p[0] && p[1]) { c = (c & 15) << 12 | (p[0] & 63u) << 6 | (p[1] & 63u); p += 2; }
    else if (c >= 0xc0 && p[0]) { c = (c & 31) << 6 | (p[0] & 63u); p += 1; }
    if (c >= 0x10000) { c -= 0x10000; w[n++] = (uint16_t)(0xd800 + (c >> 10)); w[n++] = (uint16_t)(0xdc00 + (c & 1023)); }
    else w[n++] = (uint16_t)c;
  }
  w[n] = 0;
  return n;
}

void nt_wide(uint64_t addr, const char *s) {
  uint16_t w[NT_PATH];
  size_t n = nt_utf16(s, w, NT_PATH);
  user_write(self->mm, addr, w, 2 * n + 2);
}

void nt_ustr(uint64_t us, uint64_t addr, const char *s) {
  uint16_t w[NT_PATH];
  size_t n = nt_utf16(s, w, NT_PATH);
  user_write(self->mm, addr, w, 2 * n + 2);
  nt_put16(us, (uint16_t)(2 * n));
  nt_put16(us + 2, (uint16_t)(2 * n + 2));
  nt_put64(us + 8, addr);
}

// a UNICODE_STRING and its text right after it, the way the info classes answer one
static uint32_t answer_ustr(uint64_t buf, uint32_t len, uint64_t rl, const char *s) {
  uint16_t *w = malloc(32768 * sizeof *w);  // (a command line's up to 32767 characters)
  if (!w) return NT_NOMEM;
  size_t n = nt_utf16(s, w, 32767);
  uint32_t need = (uint32_t)(16 + 2 * n + 2), st = 0;
  if (rl) nt_put32(rl, need);
  if (len < need) st = NT_INFO_LENGTH;
  else {
    nt_put16(buf, (uint16_t)(2 * n));
    nt_put16(buf + 2, (uint16_t)(2 * n + 2));
    nt_put64(buf + 8, buf + 16);
    st = user_write(self->mm, buf + 16, w, 2 * n + 2) ? NT_FAULT : 0;
  }
  free(w);
  return st;
}

// ---- events (their waits: wait_many)

// an object's name under its OBJECT_ATTRIBUTES (its directory's path before it), or "" for none
void nt_object_name(uint64_t oa, char *out, size_t n) {
  *out = 0;
  char name[512];
  if (!oa || !nt_u64(oa + 0x10) || nt_string(nt_u64(oa + 0x10), name, sizeof name) || !*name) return;
  nt_handle *d = nt_get(nt_u64(oa + 8));
  snprintf(out, n, "%s%s%s", d && d->kind == NT_DIR ? d->path : "", d && d->kind == NT_DIR ? "\\" : "", name);
  // a session's Global\ is the global directory's: one name whichever session's path it is given in
  char *g = strcasestr(out, "\\BaseNamedObjects\\Global\\");
  if (g) {
    char t[600];
    snprintf(t, sizeof t, "\\BaseNamedObjects\\%s", g + strlen("\\BaseNamedObjects\\Global\\"));
    strlcpy(out, t, n);
  }
  if (!strncasecmp(out, "\\BaseNamedObjects\\Local\\", 24)) memmove(out + 18, out + 24, strlen(out + 24) + 1);  // (session 0's Local\: itself)
}

// the object namespace: the named events, semaphores, mutants, timers and sections
static nt_sync *named;

nt_sync *nt_sync_new(int type, const char *name, int *existed) {
  if (existed) *existed = 0;
  if (name && *name)
    for (nt_sync *s = named; s; s = s->next) {
      if (strcasecmp(s->name, name)) continue;
      if (s->type != type) return NULL;
      if (existed) *existed = 1;
      s->refs++;
      return s;
    }
  nt_sync *s = calloc(1, sizeof *s);
  if (!s) return NULL;
  s->type = type;
  s->refs = 1;
  if (name && *name) {
    strlcpy(s->name, name, sizeof s->name);
    s->next = named;
    named = s;
  }
  return s;
}

// the container's system still starting: the SCM started beside the first process and its automatic services
// not all started yet (SC_AutoStartComplete not set), what a Windows machine has finished before anyone logs on.
// A minute at most (an SCM that never gets there)
int nt_system_starting(void) {
  if (!nt_scm_running || nt_now_ms() - nt_scm_started > 60000) return 0;
  for (nt_sync *s = named; s; s = s->next)
    if (!strcasecmp(s->name, "\\BaseNamedObjects\\SC_AutoStartComplete")) return !s->signaled;
  return 1;
}

nt_sync *nt_sync_find(const char *name) {
  nt_sync *s = *name ? named : NULL;
  while (s && strcasecmp(s->name, name)) s = s->next;
  return s;
}

void nt_sync_put(nt_sync *s) {
  if (--s->refs > 0) return;
  for (nt_sync **p = &named; *p; p = &(*p)->next)
    if (*p == s) { *p = s->next; break; }
  sobj_put(s->memory);
  if (s->section) nt_close(s->section), free(s->section);
  free(s);
}

void nt_event_set(nt_handle *o, int state) {
  if (!o || o->kind != NT_EVENT || !o->sync) return;
  o->sync->signaled = state;
  if (state) nt_signaled(o->sync);
}

static const char *const sync_types[] = {"", "Semaphore", "Mutant", "Timer", "Event", "Section"};

// a handle to an object: its kind, its type's name
static uint64_t sync_handle(nt_sync *s) {
  uint64_t h = nt_new(s->type == NT_EVENT_OBJ ? NT_EVENT : NT_OBJ, sync_types[s->type], -1);
  if (!h) { nt_sync_put(s); return 0; }
  nt_handle *o = nt_get(h);
  o->sync = s;
  strlcpy(o->mask, s->name, sizeof o->mask);
  return h;
}

// NtOpen{Event,Semaphore,Mutant,Timer}(*h, access, oa): another handle to the object with that name
static uint32_t open_named(uint64_t *a, int type) {
  char name[600];
  nt_object_name(a[2], name, sizeof name);
  if (!*name) return NT_INVALID;
  for (nt_sync *s = named; s; s = s->next) {
    if (strcasecmp(s->name, name)) continue;
    if (s->type != type) return 0xc0000024u;  // STATUS_OBJECT_TYPE_MISMATCH
    s->refs++;
    uint64_t h = sync_handle(s);
    if (!h) return 0xc000009a;
    if (self->nt->debug) NT_LOG("  [%llx] %s %s: opened as %#llx (%s)\n", (unsigned long long)self->nt->pid, sync_types[type], name, (unsigned long long)h, s->signaled ? "set" : "not set");
    nt_put64(a[0], h);
    return 0;
  }
  // the service control manager's "started" event, which OpenSCManager waits for (three minutes) before it
  // calls the SCM: there, and set, so the call that follows fails at once, when there is no SCM; not set when
  // services.exe runs (its own, which it sets once it is ready)
  const char *leaf = strrchr(name, '\\');
  if (type == NT_EVENT_OBJ && leaf && !strcasecmp(leaf, "\\SvcctrlStartEvent_A3752DX")) {
    nt_sync *s = nt_sync_new(NT_EVENT_OBJ, name, NULL);
    if (!s) return 0xc000009a;
    s->signaled = !nt_scm_running;  // (a notification event: it stays set)
    s->refs++;  // (kept, as the SCM keeps it)
    uint64_t h = sync_handle(s);
    if (!h) return 0xc000009a;
    nt_put64(a[0], h);
    return 0;
  }
  // the event wininit makes before it starts lsass, which lsass sets once it is ready: there, not set, for an
  // lsass started without wininit
  if (type == NT_EVENT_OBJ && !strcasecmp(name, "\\SECURITY\\LSA_AUTHENTICATION_INITIALIZED")) {
    nt_sync *s = nt_sync_new(NT_EVENT_OBJ, name, NULL);
    if (!s) return 0xc000009a;
    s->refs++;  // (kept, as wininit keeps it)
    uint64_t h = sync_handle(s);
    if (!h) return 0xc000009a;
    nt_put64(a[0], h);
    return 0;
  }
  // the kernel's memory conditions (notification events programs watch: COM+'s catalog opens
  // MaximumCommitCondition, and is unloaded again when it is not there): plenty of memory, so
  // HighMemoryCondition set and the others not
  static const char *conditions[] = {"LowMemoryCondition", "HighMemoryCondition", "LowCommitCondition", "HighCommitCondition",
                                     "MaximumCommitCondition", "LowPagedPoolCondition", "HighPagedPoolCondition",
                                     "LowNonPagedPoolCondition", "HighNonPagedPoolCondition", "PhysicalMemoryChange"};
  if (type == NT_EVENT_OBJ && !strncasecmp(name, "\\KernelObjects\\", 15))
    for (unsigned i = 0; i < sizeof conditions / sizeof *conditions; i++) {
      if (strcasecmp(name + 15, conditions[i])) continue;
      nt_sync *s = nt_sync_new(NT_EVENT_OBJ, name, NULL);
      if (!s) return 0xc000009a;
      s->signaled = i == 1;  // (a notification event)
      s->refs++;  // (the kernel's: kept)
      uint64_t h = sync_handle(s);
      if (!h) return 0xc000009a;
      nt_put64(a[0], h);
      return 0;
    }
  NT_LOG("  %s %s: none\n", sync_types[type], name);
  return NT_MISSING;
}

// NtCreate{Event,Semaphore,Mutant,Timer}(*h, access, oa, then the type's: an event's type (0 notification, 1
// synchronization) and initial state; a semaphore's initial and maximum counts; whether the mutant is the
// caller's; the timer's type): the named object already there is opened (STATUS_OBJECT_NAME_EXISTS)
static uint32_t create_sync(int type, uint64_t *a) {
  char name[600];
  nt_object_name(a[2], name, sizeof name);
  int existed;
  nt_sync *s = nt_sync_new(type, name, &existed);
  if (!s) return *name ? 0xc0000024u : 0xc000009au;
  if (!existed) {
    if (type == NT_EVENT_OBJ) s->resets = (int)(a[3] & 1), s->signaled = (int)(a[4] & 1);
    if (type == NT_SEMAPHORE) s->count = (int32_t)a[3], s->max = (int32_t)a[4];
    if (type == NT_MUTANT && (a[3] & 0xff)) s->owner = nt_me()->tid, s->depth = 1;
    if (type == NT_TIMER) s->resets = (int)(a[3] & 1);
  }
  uint64_t h = sync_handle(s);
  if (!h) return 0xc000009a;
  nt_put64(a[0], h);
  if (*name) NT_LOG("  [%llx] %s %s: %s as %#llx (%s)\n", (unsigned long long)self->nt->pid, sync_types[type], name, existed ? "there already" : "made", (unsigned long long)h, s->signaled ? "set" : "not set");
  return existed ? 0x40000000u : 0;
}

static uint32_t event(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtOpenEvent")) return open_named(a, NT_EVENT_OBJ);
  if (!strcmp(name, "NtCreateEvent")) return create_sync(NT_EVENT_OBJ, a);
  nt_handle *o = nt_get(a[0]);
  if (!o || o->kind != NT_EVENT || !o->sync) return NT_BAD_HANDLE;
  nt_sync *s = o->sync;
  if (!strcmp(name, "NtQueryEvent")) {  // (h, class 0, EVENT_BASIC_INFORMATION {type, state}, length, *length)
    uint32_t q[2] = {(uint32_t)s->resets, (uint32_t)s->signaled};
    if (self->nt->debug) NT_LOG("  query event %s: %u\n", s->name, q[1]);
    return answer(a[2], (uint32_t)a[3], a[4], q, sizeof q);
  }
  uint32_t was = (uint32_t)s->signaled;
  if ((!strcmp(name, "NtSetEvent") || !strcmp(name, "NtSetEventBoostPriority")) && *s->name && self->nt->debug)
    NT_LOG("  [%llx] set %s\n", (unsigned long long)self->nt->pid, s->name);
  if (!strcmp(name, "NtSetEvent") || !strcmp(name, "NtSetEventBoostPriority")) nt_event_set(o, 1);
  else if (!strcmp(name, "NtResetEvent") || !strcmp(name, "NtClearEvent") || !strcmp(name, "NtPulseEvent")) s->signaled = 0;
  else return NT_UNIMPLEMENTED;
  if (strcmp(name, "NtClearEvent") && strcmp(name, "NtSetEventBoostPriority")) nt_put32(a[1], was);
  return 0;
}

// NtReleaseSemaphore(h, count, *previous), NtReleaseMutant(h, *previous), NtSetTimer(h, *due, apc, its
// context, resume, period in ms, *previous state), NtSetTimerEx, NtCancelTimer(h, *state): on the objects kept
static int sync_ready(nt_sync *s, int take);
static uint32_t sync_call(const char *name, uint64_t *a) {
  int sem = !strcmp(name, "NtReleaseSemaphore"), mut = !strcmp(name, "NtReleaseMutant");
  int set = !strcmp(name, "NtSetTimer"), cancel = !strcmp(name, "NtCancelTimer");
  int setx = !strcmp(name, "NtSetTimerEx") && !a[1] && a[3] >= 0x30;  // (h, class 0, info, length): below
  int set2 = !strcmp(name, "NtSetTimer2"), cancel2 = !strcmp(name, "NtCancelTimer2");  // (h, *due, *period, params)
  if (!sem && !mut && !set && !setx && !cancel && !set2 && !cancel2) return NT_UNIMPLEMENTED;
  nt_handle *o = nt_get(a[0]);
  if (!o || !o->sync) return o ? 0 : NT_BAD_HANDLE;  // (a Timer2's and the like: not kept)
  nt_sync *s = o->sync;
  if (sem) {
    if (s->type != NT_SEMAPHORE) return 0xc0000024u;  // STATUS_OBJECT_TYPE_MISMATCH
    int64_t n = (int32_t)a[1];
    if (n <= 0 || s->count + n > s->max) return 0xc0000047u;  // STATUS_SEMAPHORE_LIMIT_EXCEEDED
    if (a[2]) nt_put32(a[2], (uint32_t)s->count);
    s->count += n;
  } else if (mut) {
    if (s->type != NT_MUTANT) return 0xc0000024u;
    if (s->owner != nt_me()->tid) return 0xc0000046u;  // STATUS_MUTANT_NOT_OWNED
    if (a[1]) nt_put32(a[1], (uint32_t)(1 - (int32_t)s->depth));
    if (!--s->depth) s->owner = 0;
  } else {
    if (s->type != NT_TIMER) return 0xc0000024u;
    sync_ready(s, 0);
    uint32_t was = (uint32_t)s->signaled;
    s->signaled = 0;
    s->due = 0;
    if (set2 || cancel2) NT_LOG("  [%llx] %s %#llx: due %lld period %#llx params %#llx\n", (unsigned long long)self->nt->pid, name, a[0],
                                (long long)(a[1] ? (int64_t)nt_u64(a[1]) : 0), a[2] ? nt_u64(a[2]) : 0, a[3]);
    if (set2) {
      int64_t ms = nt_timeout_ms(a[1]);
      s->due = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
      s->period = a[2] ? (uint32_t)(nt_u64(a[2]) / 10000) : 0;
    } else if (set) {
      int64_t ms = nt_timeout_ms(a[1]);
      s->due = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
      s->period = (uint32_t)a[5];
      if (a[2]) NT_LOG("  timer %#llx: its APC routine %#llx is not called\n", a[0], a[2]);
      if (a[6]) nt_put32(a[6], was);
    } else if (setx) {  // SetWaitableTimer's: {due time, apc, its context, wake context, period, tolerable delay, *previous state}
      int64_t ms = nt_timeout_ms(a[2]);
      s->due = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
      s->period = nt_u32(a[2] + 0x20);
      if (nt_u64(a[2] + 8)) NT_LOG("  timer %#llx: its APC routine %#llx is not called\n", a[0], (unsigned long long)nt_u64(a[2] + 8));
      if (nt_u64(a[2] + 0x28)) nt_put32(nt_u64(a[2] + 0x28), was);
    } else if (cancel && a[1]) nt_put32(a[1], was);
  }
  if (sem || mut) nt_signaled(s);
  else if (s->due) nt_wait_changed(s);
  return 0;
}

static uint32_t wait_one(uint64_t h, uint64_t timeout) {
  if (h == NT_PROCESS || h == NT_THREAD) return timeout ? NT_TIMEOUT : 0;
  nt_handle *o = nt_get(h);
  if (!o) return NT_BAD_HANDLE;
  if (o->kind == NT_EVENT && o->sync) {
    if (sync_ready(o->sync, 1)) return 0;
    int ms = timeout ? (nt_u64(timeout) == 0 ? 0 : -1) : -1;
    if (timeout && (int64_t)nt_u64(timeout) < 0) ms = (int)(-(int64_t)nt_u64(timeout) / 10000);
    if (nt_afd_event_ready(h, ms)) return 0;  // (a WSAEventSelect's: its sockets looked at)
    if (timeout) return NT_TIMEOUT;
    NT_LOG("  wait on an event no one can set: answered\n");
    return 0;
  }
  if (o->sync) {  // (no other thread: a timer's due time waited for; what no one can release answered)
    if (sync_ready(o->sync, 1)) return 0;
    int64_t ms = nt_timeout_ms(timeout);
    if (o->sync->type == NT_TIMER && o->sync->due && (ms < 0 || nt_now_ms() + (uint64_t)ms >= o->sync->due)) {
      uint64_t now = nt_now_ms();
      if (o->sync->due > now) usleep((useconds_t)(o->sync->due - now) * 1000);
      sync_ready(o->sync, 1);
      return 0;
    }
    if (ms >= 0) { usleep((useconds_t)ms * 1000); return NT_TIMEOUT; }
    NT_LOG("  wait on a %s no one can release: answered\n", o->path);
    return 0;
  }
  if (o->proc) {  // (a process: no other thread runs, so it is this one, which is not done)
    if (o->proc->done) return 0;
    int64_t ms = nt_timeout_ms(timeout);
    if (ms >= 0) { usleep((useconds_t)ms * 1000); return NT_TIMEOUT; }
    return 0;
  }
  return 0;
}

// whether a semaphore, mutant or timer is signalled, and if so taken: a semaphore's count down, the mutant
// the caller's (once more), a synchronization timer reset. A mutant whose owner is gone is free again
static int sync_ready(nt_sync *s, int take) {
  if (s->type == NT_SEMAPHORE) {
    if (s->count <= 0) return 0;
    if (take) s->count--;
    return 1;
  }
  if (s->type == NT_MUTANT) {
    uint64_t me = nt_me()->tid;
    if (s->owner && s->owner != me && nt_thread_of(s->owner)) return 0;
    if (take) {
      if (s->owner != me) s->depth = 0;
      s->owner = me;
      s->depth++;
    }
    return 1;
  }
  if (s->type == NT_TIMER && !s->signaled && s->due && nt_now_ms() >= s->due) {
    s->signaled = 1;
    s->due = s->period ? s->due + s->period : 0;
  }
  if (!s->signaled) return 0;
  if (take && s->resets) s->signaled = 0;
  return 1;
}

// whether h is signalled, and if so taken (a synchronization event reset): 1 or 0; -1 for an object this does
// not wait for here (a child process's), wait_one's then
static int ready(uint64_t h, int take) {
  if (h == NT_PROCESS || h == NT_THREAD) return 0;
  nt_handle *o = nt_get(h);
  if (!o) return -2;
  if (o->thread) return o->thread->done;
  if (o->kind == NT_EVENT && o->sync && !o->sync->signaled && nt_afd_event_ready(h, 0)) o->sync->signaled = 1;  // (a WSAEventSelect's)
  if (o->sync) return sync_ready(o->sync, take);
  if (o->proc) return o->proc->done;
  int con = nt_console_ready(o);
  if (con >= 0) return con;
  if (nt_notify_pending(o)) return 0;  // (a directory whose changes are watched, FindFirstChangeNotification's: at a change)
  return 1;  // (the objects not kept here, a semaphore's or a timer's: signalled)
}

// NtWaitForSingleObject / NtWaitForMultipleObjects (all, or any: the index of the one): with other threads,
// a wait for what they may change, the lock given up; with none, as one thread waits (an event no one can set
// is answered)
static __thread int wait_alertable;  // the wait in progress is alertable: a user APC queued to the thread ends it
static __thread int wait_msgs;  // it ends for a message too (MsgWaitForMultipleObjects): 1 one come since, 2 any
static __thread int64_t wait_ms = INT64_MIN;  // a timeout in milliseconds instead of the NT one (-1 none)
static uint32_t wait_many(uint32_t n, const uint64_t *hs, int all, uint64_t timeout) {
  for (uint32_t i = 0; i < n; i++) {
    int r = ready(hs[i], 0);
    if (r == -2) return NT_BAD_HANDLE;
    if (r == -1) {  // (a child process among them: one after another, as before)
      uint32_t st = 0;
      for (uint32_t k = 0; k < n; k++) {
        uint32_t s1 = wait_one(hs[k], timeout);
        if (!s1 && !all) return k;
        st = s1;
      }
      return st;
    }
  }
  const void *keys[65] = {nt_me()};  // (its APCs and messages)
  int nkeys = 1;
  for (uint32_t i = 0; i < n && nkeys; i++) {
    const void *k = object_of(nt_get(hs[i]));
    if (k) keys[nkeys++] = k;
    else if (hs[i] != NT_PROCESS && hs[i] != NT_THREAD) nkeys = 0;
  }
  int64_t ms = wait_ms != INT64_MIN ? wait_ms : nt_timeout_ms(timeout);
  uint64_t end = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
  if (self->nt->debug && (ms >= 1000 || ms < 0)) { nt_handle *o0 = nt_get(hs[0]); NT_LOG("  [%llx.%x] wait %lld ms on %s\n", (unsigned long long)self->nt->pid, (unsigned)self->tid, (long long)ms, o0 ? (o0->sync && *o0->sync->name ? o0->sync->name : o0->path) : "?"); }
  for (;;) {
    if (wait_alertable && nt_me()->apcs) return 0xc0;  // STATUS_USER_APC
    if (wait_msgs && nt_msg_waiting(wait_msgs == 2)) return n;  // (WAIT_OBJECT_0 + n)
    if (all) {
      uint32_t k = 0;
      while (k < n && ready(hs[k], 0) > 0) k++;
      if (k == n) {
        for (k = 0; k < n; k++) ready(hs[k], 1);
        return 0;
      }
    } else
      for (uint32_t k = 0; k < n; k++) if (ready(hs[k], 1) > 0) return k;
    if (self->dead) return 0xc000004bu;  // STATUS_THREAD_IS_TERMINATING
    if (ms >= 0 && nt_now_ms() >= end) {
      nt_handle *o0 = nt_get(hs[0]);
      NT_LOG("  [%llx.%x] wait on %u object(s), the first %s %s (kind %d): timed out\n", (unsigned long long)self->nt->pid, (unsigned)self->tid, n,
             o0 ? o0->path : "?", o0 ? o0->mask : "", o0 ? (int)o0->kind : -1);
      return NT_TIMEOUT;
    }
    if (!nt_engine_others()) {
      if (n == 1) return wait_one(hs[0], timeout);
      if (ms >= 0) { usleep((useconds_t)(end - nt_now_ms()) * 1000); return NT_TIMEOUT; }
      NT_LOG("  wait on objects no one can signal: answered\n");
      return 0;
    }
    int left = time_left(ms, end);
    for (uint32_t k = 0; k < n; k++) if (hs[k] != NT_PROCESS && hs[k] != NT_THREAD) left = sleep_for(nt_get(hs[k]), left);
    nt_nap_on(left, nkeys, keys);
  }
}

// ---- process, thread and system information

// SECTION_IMAGE_INFORMATION (0x40 bytes) from an image's headers h (its first 0x400 bytes), mapped at base (0:
// not mapped, its preferred base then)
static int section_image_info(const uint8_t *h, size_t hn, uint64_t base, uint64_t file_size, uint8_t q[0x40]) {
  memset(q, 0, 0x40);
  uint32_t e;
  memcpy(&e, h + 0x3c, 4);
  if (h[0] != 'M' || h[1] != 'Z' || e > hn - 24 - 112) return -1;
  const uint8_t *oh = h + e + 24;
  uint32_t entry, sub_ver, checksum, loader_flags;
  uint64_t stack_res, stack_com, pref;
  uint16_t sub, chars, dll, mach;
  memcpy(&entry, oh + 16, 4);
  memcpy(&pref, oh + 24, 8);
  memcpy(&stack_res, oh + 72, 8);
  memcpy(&stack_com, oh + 80, 8);
  memcpy(&sub, oh + 68, 2);
  memcpy(&sub_ver, oh + 48, 4);
  memcpy(&dll, oh + 70, 2);
  memcpy(&checksum, oh + 64, 4);
  memcpy(&loader_flags, oh + 104, 4);
  memcpy(&chars, h + e + 22, 2);
  memcpy(&mach, h + e + 4, 2);
  uint64_t ep = (base ? base : pref) + entry;
  memcpy(q, &ep, 8);               // TransferAddress
  memcpy(q + 0x10, &stack_res, 8); // MaximumStackSize
  memcpy(q + 0x18, &stack_com, 8); // CommittedStackSize
  uint32_t subsys = sub;
  memcpy(q + 0x20, &subsys, 4);    // SubSystemType
  uint16_t minor = (uint16_t)(sub_ver >> 16), major = (uint16_t)sub_ver;
  memcpy(q + 0x24, &minor, 2);     // SubSystemMinorVersion
  memcpy(q + 0x26, &major, 2);     // SubSystemMajorVersion
  memcpy(q + 0x28, &sub_ver, 4);   // OperatingSystemVersion (the same, near enough)
  memcpy(q + 0x2C, &chars, 2);     // ImageCharacteristics
  memcpy(q + 0x2E, &dll, 2);       // DllCharacteristics
  memcpy(q + 0x30, &mach, 2);      // Machine
  q[0x32] = 1;                     // ImageContainsCode
  q[0x33] = 0;                     // ImageFlags
  memcpy(q + 0x34, &loader_flags, 4);
  uint32_t fs = (uint32_t)file_size;
  memcpy(q + 0x38, &fs, 4);        // ImageFileSize
  memcpy(q + 0x3C, &checksum, 4);
  return 0;
}

int nt_image_info_file(const char *rel, uint8_t q[0x40]) {
  uint64_t n;
  uint8_t *f = nt_fs_load(rel, &n);
  if (!f) return -1;
  int r = n >= 0x400 ? section_image_info(f, 0x400, 0, n, q) : -1;
  munmap(f, n);
  return r;
}

static uint32_t image_info(uint64_t buf, uint32_t len, uint64_t rl) {
  uint8_t q[0x40];
  uint64_t exe = nt_u64(self->nt->peb + 0x10);
  uint8_t h[0x400];
  if (user_read(self->mm, exe, h, sizeof h)) return NT_FAULT;
  if (section_image_info(h, sizeof h, exe, 0, q)) return NT_INVALID;
  return answer(buf, len, rl, q, sizeof q);
}


// another process's (h a handle to one): a running thread's task, whose memory and regions its calls use
vtask_t *nt_remote_task(uint64_t h) {
  nt_handle *o = h && h != NT_PROCESS ? nt_get(h) : NULL;
  if (!o || !o->proc || o->proc == self->nt->proc || !o->proc->nt || o->proc->done) return NULL;
  struct nt_task *n = o->proc->nt;
  for (int k = 0; k < n->nthreads; k++)
    if (n->threads[k] && !n->threads[k]->done && n->threads[k]->t) return n->threads[k]->t;
  return NULL;
}

uint32_t nt_remote_none(uint64_t h) {
  if (h == NT_PROCESS) return 0;
  nt_handle *o = nt_get(h);
  if (!o || !o->proc) return NT_BAD_HANDLE;
  return o->proc == self->nt->proc ? 0 : 0xc000010au;  // STATUS_PROCESS_IS_TERMINATING
}

// the memory calls on another process (lsass's on its clients, which it gives what it answers in): read and
// written there; allocated, freed and protected there, as the process itself would (its task's, for the while)
static uint32_t remote_memory(const char *name, uint64_t *a, vtask_t *there) {
  if (!strcmp(name, "NtReadVirtualMemory") || !strcmp(name, "NtWriteVirtualMemory")) {
    uint8_t tmp[65536];
    uint64_t done = 0, n = a[3];
    int w = name[2] == 'W';
    while (done < n) {
      uint64_t k = n - done < sizeof tmp ? n - done : sizeof tmp;
      if (w ? user_read(self->mm, a[2] + done, tmp, k) || user_write(there->mm, a[1] + done, tmp, k)
            : user_read(there->mm, a[1] + done, tmp, k) || user_write(self->mm, a[2] + done, tmp, k)) break;
      done += k;
    }
    nt_put64(a[4], done);
    return done == n ? 0 : 0x8000000d;  // STATUS_PARTIAL_COPY
  }
  int ex = !strcmp(name, "NtAllocateVirtualMemoryEx"), alloc = ex || !strcmp(name, "NtAllocateVirtualMemory");
  int prot_call = !strcmp(name, "NtProtectVirtualMemory"), free_call = !strcmp(name, "NtFreeVirtualMemory");
  if (!alloc && !prot_call && !free_call) {
    NT_LOG("  %s on another process: not handled\n", name);
    return NT_UNIMPLEMENTED;
  }
  uint64_t pb = a[1], pn = alloc ? a[ex ? 2 : 3] : a[2], base = nt_u64(pb), size = nt_u64(pn);
  uint32_t st = 0, old = 0;
  vtask_t *me = self;
  self = there;
  if (alloc) {
    uint32_t flags = (uint32_t)a[ex ? 3 : 4], prot = (uint32_t)a[ex ? 4 : 5];
    uint64_t end = PG_ROUND(base + size);
    if (!size) st = NT_INVALID;
    else if (base && !(flags & 0x2000)) {
      base = PG_TRUNC(base), size = end - base;
      if (nt_protect(base, size, prot)) st = 0xc0000018;
    } else {
      base &= ~65535ull, size = end - base;
      if (!(base = nt_alloc(base, size, prot, NT_PRIVATE))) st = 0xc0000018;
    }
  } else {
    size = PG_ROUND(base + size) - PG_TRUNC(base), base = PG_TRUNC(base);
    if (free_call && (a[3] & 0x8000)) st = nt_release(base) ? 0xc000009f : 0;
    else if (free_call) st = nt_protect(base, size, 1) ? NT_INVALID : 0;
    else {
      nt_region *r = nt_find(base);
      old = r ? r->prot : 0;
      st = nt_protect(base, size, (uint32_t)a[3]) ? NT_INVALID : 0;
    }
  }
  self = me;
  NT_LOG("  %s on process %#llx: %#llx + %#llx = %#x\n", name, (unsigned long long)nt_get(a[0])->proc->pid, (unsigned long long)base, (unsigned long long)size, st);
  if (st) return st;
  nt_put64(pb, base);
  nt_put64(pn, size);
  if (prot_call) nt_put32(a[4], old);
  return 0;
}

static uint32_t query_process(uint64_t *a) {
  uint32_t cls = (uint32_t)a[1], len = (uint32_t)a[3];
  uint64_t buf = a[2], rl = a[4];
  struct nt_task *nt = self->nt;
  nt_handle *child = a[0] == NT_PROCESS ? NULL : nt_get(a[0]);
  if (child && child->proc && child->proc != nt->proc) {  // another process
    uint32_t status = child->proc->done ? child->proc->status : NT_PENDING;
    if (cls == 0) {
      uint64_t q[6] = {status, child->proc->nt ? child->proc->nt->peb : 0, affinity_of(child->proc->nt), 8, child->proc->pid, child->proc->parent};
      return answer(buf, len, rl, q, sizeof q);
    }
    if (cls == 4) { uint64_t q[4] = {child->proc->nt ? child->proc->nt->start_time : 0}; return answer(buf, len, rl, q, sizeof q); }
    if (cls == 61) { uint8_t v = 0; return answer(buf, len, rl, &v, 1); }  // ProcessProtectionInformation: none
    if (cls == 26 || cls == 30 || cls == 7) { uint64_t v = 0; return answer(buf, len, rl, &v, 8); }  // Wow64, DebugObject, DebugPort
    struct nt_task *cn = child->proc->nt;
    if (cls == 18) { uint8_t v[2] = {0, child->proc->priority ? child->proc->priority : 2}; return answer(buf, len, rl, v, 2); }
    if (cls == 2) { uint64_t z[6] = {0}; return answer(buf, len, rl, cn ? cn->io : z, sizeof z); }  // ProcessIoCounters
    if ((cls == 27 || cls == 43) && cn) {  // ProcessImageFileName (the NT path), ProcessImageFileNameWin32
      char p[NT_PATH + 32];
      snprintf(p, sizeof p, "\\Device\\HarddiskVolume3%s", cn->image + 2);
      return answer_ustr(buf, len, rl, cls == 27 ? p : cn->image);
    }
    if (cls == 92) { uint64_t v = child->proc->pid; return answer(buf, len, rl, &v, 8); }  // ProcessSequenceNumber
    if (cls == 60) {  // ProcessCommandLineInformation: what it was made with (its loader's --cmdline)
      for (int i = 0; i + 1 < child->proc->argc; i++)
        if (!strcmp(child->proc->argv[i], "--cmdline")) return answer_ustr(buf, len, rl, child->proc->argv[i + 1]);
    }
    if (cls == 24) {  // ProcessSessionInformation: the services' session 0, the others' 1
      uint32_t v = child->proc->nt && child->proc->nt->system ? 0 : 1;
      return answer(buf, len, rl, &v, 4);
    }
    NT_LOG("  NtQueryInformationProcess: class %u of a child not handled\n", cls);
    return 0xc0000003;
  }
  switch (cls) {
    case 0: {  // ProcessBasicInformation
      uint64_t q[6] = {NT_PENDING, nt->peb, affinity_of(nt), 8, nt->pid, nt->proc ? nt->proc->parent : 0};
      return answer(buf, len, rl, q, sizeof q);
    }
    case 2: return answer(buf, len, rl, nt->io, sizeof nt->io);  // ProcessIoCounters
    case 18: { uint8_t v[2] = {0, nt->proc && nt->proc->priority ? nt->proc->priority : 2}; return answer(buf, len, rl, v, 2); }  // ProcessPriorityClass
    case 12: { uint32_t v = 1; return answer(buf, len, rl, &v, 4); }  // ProcessDefaultHardErrorMode
    case 26: case 30: case 31: case 7: { uint64_t v = 0; return answer(buf, len, rl, &v, cls == 31 ? 4 : 8); }  // Wow64, DebugObject/Flags, DebugPort
    case 34: { uint32_t v = 1 | 8; return answer(buf, len, rl, &v, 4); }  // ProcessExecuteFlags
    case 36: {
      if (!nt->cookie) nt->cookie = arc4random() | 1;
      return answer(buf, len, rl, &nt->cookie, 4);
    }
    case 24: { uint32_t v = nt->system ? 0 : 1; return answer(buf, len, rl, &v, 4); }  // ProcessSessionInformation
    case 61: { uint8_t v = 0; return answer(buf, len, rl, &v, 1); }  // ProcessProtectionInformation
    case 49: { uint64_t v = 0; return answer(buf, len, rl, &v, 8); }  // ProcessConsoleHostProcess
    case 37: return image_info(buf, len, rl);
    case 52: {  // ProcessMitigationPolicy {the policy asked, its flags}: none of them on
      if (len < 8) return 0xc0000004;
      nt_put32(buf + 4, 0);
      if (rl) nt_put32(rl, 8);
      return 0;
    }
    case 27: {  // ProcessImageFileName: the NT path
      char p[NT_PATH + 32];
      snprintf(p, sizeof p, "\\Device\\HarddiskVolume3%s", nt->image + 2);
      return answer_ustr(buf, len, rl, p);
    }
    case 23: {  // ProcessDeviceMap: C: alone, a fixed disk
      uint8_t q[36] = {0};
      uint32_t map = 1u << 2;
      memcpy(q, &map, 4);
      q[4 + 2] = 3;  // DRIVE_FIXED
      return answer(buf, len, rl, q, sizeof q);
    }
    case 43: return answer_ustr(buf, len, rl, nt->image);
    case 92: { uint64_t v = nt->pid; return answer(buf, len, rl, &v, 8); }  // ProcessSequenceNumber
    case 60:  // ProcessCommandLineInformation
      for (int i = 0; nt->proc && i + 1 < nt->proc->argc; i++)
        if (!strcmp(nt->proc->argv[i], "--cmdline")) return answer_ustr(buf, len, rl, nt->proc->argv[i + 1]);
      break;
    case 4: {  // ProcessTimes
      uint64_t q[4] = {nt->start_time, 0, 0, 0};
      return answer(buf, len, rl, q, sizeof q);
    }
    case 20: { uint32_t v = 0; for (unsigned i = 0; i < sizeof nt->handles / sizeof *nt->handles; i++) v += nt->handles[i].kind != NT_NONE; return answer(buf, len, rl, &v, 4); }
    case 3: { uint64_t q[11] = {0}; return answer(buf, len, rl, q, len >= 88 ? 88 : 80); }  // ProcessVmCounters(Ex)
    case 1: { uint64_t q[6] = {0, 0, 0x200000, 0x7fffffff, ~0ull, 0}; return answer(buf, len, rl, q, 48); }  // ProcessQuotaLimits
    case 58: { uint32_t v = 0; return answer(buf, len, rl, &v, 0); }  // ProcessHandleTable
    case 101: { uint32_t v = 0; return answer(buf, len, rl, &v, 4); }  // ProcessEnclaveInformation and such
  }
  NT_LOG("  NtQueryInformationProcess: class %u not handled\n", cls);
  return 0xc0000003;
}

// the process a thread is of, NULL once it ended
static struct nt_task *task_of(const nt_thread *th) {
  if (th->pid == self->nt->pid) return self->nt;
  nt_proc *p = nt_proc_of(th->pid);
  return p ? p->nt : NULL;
}

static uint32_t query_thread(uint64_t *a) {
  uint32_t cls = (uint32_t)a[1], len = (uint32_t)a[3];
  uint64_t buf = a[2], rl = a[4];
  nt_handle *o = a[0] != NT_THREAD ? nt_get(a[0]) : NULL;
  nt_thread *th = o && o->thread ? o->thread : nt_me();
  struct nt_task *nt = task_of(th);
  switch (cls) {
    case 0: {  // ThreadBasicInformation: exit status, TEB, client id, affinity, priority, base priority
      uint64_t q[6] = {th->done ? th->status : NT_PENDING, th->teb, th->pid, th->tid, th->affinity ? th->affinity : affinity_of(nt),
                       (uint32_t)(8 + th->base) | (uint64_t)(uint32_t)th->base << 32};
      return answer(buf, len, rl, q, sizeof q);
    }
    case 30: { uint64_t q[2] = {th->affinity ? th->affinity : affinity_of(nt), 0}; return answer(buf, len, rl, q, sizeof q); }  // ThreadGroupInformation
    case 38: {  // ThreadNameInformation: a UNICODE_STRING and its text after it
      if (rl) nt_put32(rl, 16u + th->name_len);
      if (len < 16u + th->name_len) return 0xc0000023u;
      nt_put64(buf, th->name_len | (uint64_t)th->name_len << 16);
      nt_put64(buf + 8, th->name_len ? buf + 16 : 0);
      return th->name_len && user_write(self->mm, buf + 16, th->name, th->name_len) ? NT_FAULT : 0;
    }
    case 12: { uint32_t v = !nt_others(); return answer(buf, len, rl, &v, 4); }  // ThreadAmILastThread
    case 18: { uint32_t v = (uint32_t)th->done; return answer(buf, len, rl, &v, 4); }  // ThreadIsTerminated
    case 9: { uint64_t v = th->first ? nt ? nt->start_address : 0 : th->start; return answer(buf, len, rl, &v, 8); }  // ThreadQuerySetWin32StartAddress
    case 1: { uint64_t q[4] = {0}; return answer(buf, len, rl, q, sizeof q); }  // ThreadTimes
    case 40: { uint32_t v = 0; return answer(buf, len, rl, &v, 4); }  // ThreadSuspendCount
  }
  NT_LOG("  NtQueryInformationThread: class %u not handled\n", cls);
  return 0xc0000003;
}

// NtSetInformationThread: what is kept of a thread for its queries (the host schedules it)
static uint32_t set_thread(uint64_t *a) {
  nt_handle *o = a[0] == NT_THREAD ? NULL : nt_get(a[0]);
  nt_thread *th = a[0] == NT_THREAD ? nt_me() : o ? o->thread : NULL;
  if (!th) return a[0] == NT_THREAD || o ? 0 : NT_BAD_HANDLE;
  uint32_t cls = (uint32_t)a[1], len = (uint32_t)a[3];
  if (cls == 3) {  // ThreadBasePriority: relative to its process's, -15 and 15 (or beyond) the ends
    if (len != 4) return NT_LENGTH;
    int32_t v = (int32_t)nt_u32(a[2]);
    if (v < -16 || v > 16) return NT_INVALID;
    th->base = v;
  } else if (cls == 4 || cls == 30) {  // ThreadAffinityMask, ThreadGroupInformation {mask, group}
    if (len < 8) return NT_LENGTH;
    uint64_t m = nt_u64(a[2]);
    if (!m || m & ~affinity_of(task_of(th))) return NT_INVALID;
    th->affinity = m;
  } else if (cls == 38) {  // ThreadNameInformation: a UNICODE_STRING
    if (len < 16) return NT_LENGTH;
    uint16_t n = (uint16_t)nt_u32(a[2]);
    uint16_t *w = malloc(n + 2u);
    if (!w) return NT_NOMEM;
    if (n && user_read(self->mm, nt_u64(a[2] + 8), w, n)) { free(w); return NT_FAULT; }
    free(th->name);
    th->name = w, th->name_len = n;
  }
  return 0;
}

static uint32_t last_cache(void) {
  uint64_t l2 = 0;
  size_t sz = sizeof l2;
  if (sysctlbyname("hw.l2cachesize", &l2, &sz, NULL, 0) || !l2) l2 = 4 << 20;
  return (uint32_t)l2;
}

static uint32_t logical_processors(uint64_t buf, uint32_t len, uint64_t rl);
static uint32_t query_system(uint64_t *a) {
  uint32_t cls = (uint32_t)a[0], len = (uint32_t)a[2];
  uint64_t buf = a[1], rl = a[3];
  uint64_t mem = 0;
  size_t sz = sizeof mem;
  sysctlbyname("hw.memsize", &mem, &sz, NULL, 0);
  switch (cls) {
    case 0: case 62: {  // SystemBasicInformation
      uint8_t b[0x40] = {0};
      uint32_t v[] = {0, 156250, 4096, (uint32_t)(mem / 4096), 1, (uint32_t)(mem / 4096), 0x10000};
      memcpy(b, v, sizeof v);
      uint64_t lo = 0x10000, hi = 0x7FFFFFFEFFFFull, af = affinity();
      memcpy(b + 0x20, &lo, 8);
      memcpy(b + 0x28, &hi, 8);
      memcpy(b + 0x30, &af, 8);
      b[0x38] = (uint8_t)nt_cpus();
      return answer(buf, len, rl, b, sizeof b);
    }
    case 1: case 63: {  // SystemProcessorInformation: AMD64, family 6
      uint16_t q[6] = {9, 6, 0, (uint16_t)nt_cpus(), 0, 0};
      return answer(buf, len, rl, q, 12);
    }
    case 3: {  // SystemTimeOfDayInformation
      static uint64_t boot;
      uint64_t now = nt_system_time();
      if (!boot) boot = now;
      time_t t = time(NULL);
      struct tm lt;
      localtime_r(&t, &lt);
      uint64_t q[6] = {boot, now, (uint64_t)(-(int64_t)lt.tm_gmtoff * 10000000), 0, 0, 0};
      return answer(buf, len, rl, q, 0x30);
    }
    case 8: {  // SystemProcessorPerformanceInformation: per processor idle, kernel (idle in it), user, DPC and
               // interrupt times in 100 ns and an interrupt count (48 bytes each), from the host's ticks (10 ms each)
      natural_t n = 0;
      processor_info_array_t info = NULL;
      mach_msg_type_number_t count = 0;
      if (host_processor_info(mach_host_self(), PROCESSOR_CPU_LOAD_INFO, &n, &info, &count)) return 0xc0000001u;
      uint32_t want = (uint32_t)nt_cpus() < n ? (uint32_t)nt_cpus() : n;
      uint8_t b[48 * 64] = {0};
      if (want > 64) want = 64;
      for (uint32_t i = 0; i < want; i++) {
        const integer_t *ticks = info + CPU_STATE_MAX * i;
        uint64_t idle = (uint64_t)(natural_t)ticks[CPU_STATE_IDLE] * 100000;
        uint64_t sys = (uint64_t)(natural_t)ticks[CPU_STATE_SYSTEM] * 100000 + idle;
        uint64_t user = ((uint64_t)(natural_t)ticks[CPU_STATE_USER] + (natural_t)ticks[CPU_STATE_NICE]) * 100000;
        memcpy(b + 48 * i, &idle, 8);
        memcpy(b + 48 * i + 8, &sys, 8);
        memcpy(b + 48 * i + 16, &user, 8);
      }
      vm_deallocate(mach_task_self(), (vm_address_t)info, count * sizeof *info);
      return answer(buf, len, rl, b, 48 * want);
    }
    case 5: return nt_process_list(buf, len, rl);  // SystemProcessInformation
    case 252: return nt_basic_processes(buf, len, rl);  // SystemBasicProcessInformation
    case 9: { uint32_t v = 0; return answer(buf, len, rl, &v, 4); }  // SystemFlagsInformation
    case 35: { uint8_t v[2] = {0, 1}; return answer(buf, len, rl, v, 2); }  // SystemKernelDebuggerInformation
    case 50: { uint64_t v = 0xFFFF800000000000ull; return answer(buf, len, rl, &v, 8); }
    case 58: { uint32_t v = 64; return answer(buf, len, rl, &v, 4); }
    case 55: {  // SystemNumaProcessorMap: {the highest node, ?, a group affinity each}, as much as there is room for
      uint8_t q[0x408] = {0};
      uint64_t af = affinity();
      memcpy(q + 8, &af, 8);
      return answer(buf, len, rl, q, len >= 8 && len < sizeof q ? len : sizeof q);
    }
    case 164: { uint8_t q[0x20] = {0}; return answer(buf, len, rl, q, sizeof q); }
    case 2: {  // SystemPerformanceInformation
      uint8_t q[0x178] = {0};
      uint32_t pages = (uint32_t)(mem / 4096), v[3] = {pages / 2, pages / 8, pages};
      memcpy(q + 0x2c, v, sizeof v);
      return answer(buf, len, rl, q, len >= 0x138 && len < sizeof q ? len : sizeof q);  // (the older, shorter one too)
    }
    case 44: case 102: {  // SystemCurrentTimeZoneInformation, SystemTimeZoneInformation
      uint8_t q[0x1b0] = {0};
      uint32_t size = cls == 44 ? 0xac : 0x1b0;
      time_t now = time(NULL);
      struct tm local;
      localtime_r(&now, &local);
      int32_t bias = (int32_t)(-local.tm_gmtoff / 60);
      memcpy(q, &bias, 4);
      for (int i = 0; i < 31 && local.tm_zone && local.tm_zone[i]; i++) {
        q[4 + 2 * i] = (uint8_t)local.tm_zone[i];
        q[88 + 2 * i] = (uint8_t)local.tm_zone[i];
      }
      return answer(buf, len, rl, q, size);
    }
    case 90: {  // SystemBootEnvironmentInformation
      uint8_t q[0x20] = "dockless-bootid!";
      q[16] = 2;
      return answer(buf, len, rl, q, sizeof q);
    }
    case 117: {  // SystemBootEntropyInformation
      static uint8_t q[0x448];
      memset(q, 0, sizeof q);
      q[0] = 10;
      arc4random_buf(q + 0x3c8, sizeof q - 0x3c8);
      return answer(buf, len, rl, q, sizeof q);
    }
    case 182: {  // SystemMemoryUsageInformation (GlobalMemoryStatusEx's): physical, available, resident available,
                 // committed, shared, the commit's limit and its peak, in bytes, as SystemPerformanceInformation has them
      uint64_t q[7] = {mem, mem / 2, mem / 2, mem / 8, 0, mem, mem / 8};
      return answer(buf, len, rl, q, sizeof q);
    }
    case 184: { uint64_t q[3] = {mem, 0x1000, mem - 1}; return answer(buf, len, rl, q, sizeof q); }
    case 107: case 108: { uint32_t v = 0; return answer(buf, len, rl, &v, 4); }  // SystemObjectSecurityMode / logical processor ids
    case 73: return logical_processors(buf, len, rl);
    case 103: { uint32_t q[2] = {8, 1}; return answer(buf, len, rl, q, sizeof q); }  // SystemCodeIntegrityInformation: enabled
  }
  NT_LOG("  NtQuerySystemInformation: class %u not handled\n", cls);
  return 0xc0000003;
}

// SystemLogicalProcessorInformation (73): 32-byte records {processor mask, relationship, its data}: a core each
// with its L1 data and L2 caches, then the package and its last-level cache (the host's L2 size), which the
// CLR's GC sizes its first generation by
static uint8_t *processor_record(uint8_t *r, uint64_t mask, uint32_t rel, uint8_t level, uint32_t size, uint32_t type) {
  uint16_t line = 64;
  memcpy(r, &mask, 8);
  memcpy(r + 8, &rel, 4);
  if (rel == 2) {  // RelationCache: {level, associativity, line size, size, type}
    r[16] = level, r[17] = level == 1 ? 8 : 16;
    memcpy(r + 18, &line, 2);
    memcpy(r + 20, &size, 4);
    memcpy(r + 24, &type, 4);
  }
  return r + 32;
}

static uint32_t logical_processors(uint64_t buf, uint32_t len, uint64_t rl) {
  uint8_t q[32 * (3 * 64 + 2)] = {0}, *r = q;
  uint32_t nc = (uint32_t)nt_cpus();
  for (uint32_t i = 0; i < nc && i < 64; i++) {
    r = processor_record(r, 1ull << i, 0, 0, 0, 0);         // RelationProcessorCore
    r = processor_record(r, 1ull << i, 2, 1, 32 << 10, 2);  // its L1 data cache
    r = processor_record(r, 1ull << i, 2, 2, 1 << 20, 0);   // its L2, unified
  }
  r = processor_record(r, affinity(), 3, 0, 0, 0);  // RelationProcessorPackage
  r = processor_record(r, affinity(), 2, 3, last_cache(), 0);
  return answer(buf, len, rl, q, (uint32_t)(r - q));
}

// SystemLogicalProcessorAndGroupInformation (107): the records {relationship, size, its data} of the kind asked for
// (0xffff: all): one group, one NUMA node, one package of one die, each core with one processor, a module and an
// L2 of its own. A record's data ends with its group affinity {mask, group}, their count before it
static uint8_t *relation_record(uint8_t *r, uint32_t rel, uint64_t mask) {
  uint32_t data = rel == 2 ? 32 : 24, size = 8 + data + 16;
  uint16_t groups = 1;
  memcpy(r, &rel, 4);
  memcpy(r + 4, &size, 4);
  memcpy(r + 8 + data - 2, &groups, 2);
  memcpy(r + 8 + data, &mask, 8);
  return r + size;
}
static uint8_t *cache_relation(uint8_t *r, uint64_t mask, uint8_t level, uint32_t size, uint32_t type) {
  uint16_t line = 64;
  r[8] = level, r[9] = level == 1 ? 8 : 16;
  memcpy(r + 10, &line, 2);
  memcpy(r + 12, &size, 4);
  memcpy(r + 16, &type, 4);
  return relation_record(r, 2, mask);
}
static uint32_t processor_relations(uint32_t rel, uint64_t buf, uint32_t len, uint64_t rl) {
  uint32_t nc = (uint32_t)nt_cpus(), all = rel == 0xffff;
  uint64_t af = affinity();
  if (nc > 64) nc = 64;
  if (!all && rel > 7) return NT_INVALID;
  uint8_t *q = calloc(1, (nc + 1) * 0x100), *r = q;
  if (!q) return NT_NOMEM;
  for (uint32_t i = 0; i < nc; i++) {
    uint64_t m = 1ull << i;
    if (all || rel == 0) r = relation_record(r, 0, m);  // RelationProcessorCore
    if (all || rel == 2) r = cache_relation(r, m, 1, 32 << 10, 2), r = cache_relation(r, m, 2, 1 << 20, 0);
    if (all || rel == 7) r = relation_record(r, 7, m);  // RelationProcessorModule
  }
  if (all || rel == 2) r = cache_relation(r, af, 3, last_cache(), 0);
  if (all || rel == 3) r = relation_record(r, 3, af);              // RelationProcessorPackage
  if (all || rel == 5) r = relation_record(r, 5, af);              // RelationProcessorDie
  if (all || rel == 1 || rel == 6) r = relation_record(r, 1, af);  // RelationNumaNode (Ex: with all its groups)
  if (all || rel == 4) {  // RelationGroup: {groups at most, active}, each {processors at most, active; mask at 40}
    uint32_t size = 0x50, four = 4;
    uint16_t g[2] = {1, 1};
    memcpy(r, &four, 4);
    memcpy(r + 4, &size, 4);
    memcpy(r + 8, g, 4);
    r[32] = r[33] = (uint8_t)nc;
    memcpy(r + 72, &af, 8);
    r += size;
  }
  uint32_t st = answer(buf, len, rl, q, (uint32_t)(r - q));
  free(q);
  return st;
}

static uint32_t query_system_ex(uint64_t *a) {
  uint32_t cls = (uint32_t)a[0], len = (uint32_t)a[4];
  uint64_t buf = a[3], rl = a[5];
  if (cls == 73) return logical_processors(buf, len, rl);
  if (cls == 107) return processor_relations(nt_u32(a[1]), buf, len, rl);
  if (cls == 181 || cls == 230) {
    // SystemSupportedProcessorArchitectures(2) (a process's handle): the machines it can run, each {machine:16,
    // kernel mode, user mode, native, the process's, WoW64 container}, a zero one last. x64 only, every
    // process's own (no WoW64 here)
    uint32_t q[2] = {0x8664u | 1u << 16 | 1u << 17 | 1u << 18 | 1u << 19, 0};
    // (its length asked for is STATUS_BUFFER_TOO_SMALL: RPCSS gives any other failure to the activation, WMI's too)
    uint32_t st = answer(buf, len, rl, q, sizeof q);
    return st == NT_INFO_LENGTH ? 0xc0000023u : st;
  }
  uint64_t b[4] = {cls, buf, len, rl};
  return query_system(b);
}

// ---- the process's end

static void terminate(uint32_t status) {
  self->nt->status = status;
  self->dead = 1;
}

// (the process's, whatever threads it has yet; with the lock)
static void end_process(uint32_t status) {
  if (nt_others()) nt_exit_now(status);
  terminate(status);
}

// ---- exceptions: the kernel's side of a fault. On the thread's stack, as KiUserExceptionDispatcher finds
// them: the CONTEXT of the faulting instruction, its CONTEXT_EX, the EXCEPTION_RECORD (at 0x4f0) and the
// machine frame (at 0x590); the thread resumes in the dispatcher with rsp at the CONTEXT. A thread whose
// faults keep coming with no system call between them (its handler faulting) is not given more.
static __thread int faults_in_row;
int nt_exception(vtask_t *t, int sig, uint64_t addr, int write) {
  struct nt_task *nt = t->nt;
  if (!nt->dispatcher || ++faults_in_row > 32) return -1;
  uint64_t r[17];
  uint8_t fx[512];
  uint32_t eflags = fex_state64(t->fex, r, fx);
  uint8_t insn[2] = {0};
  user_read(t->mm, r[16], insn, 2);
  if (insn[0] == 0xcd && insn[1] == 0x2d) {  // the debug service (int 2d; then an int3 the kernel steps over):
    // DbgPrint's, which comes only when the debugger is said to be there (debug level 3)
    if (r[0] == 1 && r[2] && r[2] < 4096) {  // BREAKPOINT_PRINT: the text (rcx) and its length (rdx)
      char text[4096];
      if (!user_read(t->mm, r[1], text, r[2])) fprintf(stderr, "dockless: debug print: %.*s", (int)r[2], text);
    }
    NT_LOG("debug service %llu at %#llx (signal %d)\n", (unsigned long long)r[0], (unsigned long long)r[16], sig);
    r[0] = 0;
    r[16] += 3;
    fex_resume64(t->fex, r, eflags, fx);
    return 0;
  }
  if (sig == 11 && insn[0] == 0xcd && insn[1] == 0x29) {  // __fastfail, its code in rcx: the process's end with
    // STATUS_STACK_BUFFER_OVERRUN, whatever the code, and no handler asked
    NT_LOG("fast fail %llu at %#llx\n", (unsigned long long)r[1], (unsigned long long)r[16]);
    nt_lock();
    end_process(0xc0000409u);
    nt_unlock();
    return 0;
  }
  // a breakpoint: STATUS_BREAKPOINT a byte back from the instruction's end, the context's Rip too, as the
  // kernel gives it: at an int3 (cc, whose end the translator gives), in the middle of an int 3 (cd 03, Go's
  // abort, a fault at its start under the translator)
  if (sig == 11 && insn[0] == 0xcd && insn[1] == 0x03) {
    sig = 5;
    r[16]++;
  } else if (sig == 5) {
    uint8_t b = 0;
    user_read(t->mm, r[16] - 1, &b, 1);
    if (b == 0xcc) r[16]--;
  }
  // STATUS_BREAKPOINT, STATUS_ILLEGAL_INSTRUCTION, STATUS_ACCESS_VIOLATION
  uint32_t code = sig == 5 ? 0x80000003u : sig == 4 ? 0xc000001du : 0xc0000005u;
  uint64_t frame = (r[4] - 0x5c0) & ~0xfull;
  uint8_t f[0x5b8] = {0};
  uint32_t flags = 0x10000f;  // CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT
  memcpy(f + 0x30, &flags, 4);
  memcpy(f + 0x34, fx + 0x18, 4);  // MxCsr
  uint16_t segs[6] = {0x33, 0x2b, 0x2b, 0x53, 0x2b, 0x2b};  // Cs, Ds, Es, Fs, Gs, Ss
  memcpy(f + 0x38, segs, sizeof segs);
  memcpy(f + 0x44, &eflags, 4);
  memcpy(f + 0x78, r, 16 * 8);
  memcpy(f + 0xf8, &r[16], 8);
  memcpy(f + 0x100, fx, sizeof fx);
  int32_t ex[6] = {-0x4d0, 0x4d0 + 0x18, -0x4d0, 0x4d0, 0x18, 0};  // CONTEXT_EX: All, Legacy, XState (none)
  memcpy(f + 0x4d0, ex, sizeof ex);
  uint8_t *rec = f + 0x4f0;
  memcpy(rec, &code, 4);
  memcpy(rec + 0x10, &r[16], 8);  // ExceptionAddress
  if (code == 0x80000003u) {
    uint32_t n = 1;  // BREAKPOINT_BREAK
    memcpy(rec + 0x18, &n, 4);
  }
  if (code == 0xc0000005u) {
    uint32_t n = 2;
    uint64_t kind = addr == r[16] ? 8 : write ? 1 : 0;  // (execute, write, read) and the address
    memcpy(rec + 0x18, &n, 4);
    memcpy(rec + 0x20, &kind, 8);
    memcpy(rec + 0x28, &addr, 8);
  }
  uint64_t mf[5] = {r[16], 0x33, eflags, r[4], 0x2b};  // Rip, SegCs, EFlags, Rsp, SegSs
  memcpy(f + 0x590, mf, sizeof mf);
  if (user_write(t->mm, frame, f, sizeof f)) return -1;
  NT_LOG("exception %#x at %#llx (address %#llx), to the dispatcher\n", code, (unsigned long long)r[16], (unsigned long long)addr);
  if (nt->debug > 1) unwind_bt(r);  // (and the return addresses it came through)
  if (nt->debug)
    for (int i = 0; i < 16; i += 4)
      NT_LOG("  r%d-%d: %#llx %#llx %#llx %#llx\n", i, i + 3, (unsigned long long)r[i], (unsigned long long)r[i + 1],
             (unsigned long long)r[i + 2], (unsigned long long)r[i + 3]);
  r[4] = frame;
  r[16] = nt->dispatcher;
  fex_resume64(t->fex, r, eflags & ~0x100u, fx);  // (the trap flag cleared, as the kernel does)
  return 0;
}

// ---- user APCs: queued to a thread (NtQueueApcThread, Ex, Ex2: thread, [reserve, [flags,]] routine and three
// arguments), given when it waits alertably, tests for them (NtTestAlert) or continues asking for them
// (NtContinue's second argument). Given as the kernel gives them: a CONTEXT of where the thread was, its
// P1Home..P4Home the three arguments and the routine, then a machine frame; the thread resumes in
// KiUserApcDispatcher with rsp at the CONTEXT, which calls the routine and NtContinues the CONTEXT
static uint32_t queue_apc(const char *name, uint64_t *a) {
  int k = !strcmp(name, "NtQueueApcThread") ? 1 : !strcmp(name, "NtQueueApcThreadEx") ? 2 : 3;
  nt_handle *o = a[0] && a[0] != NT_THREAD ? nt_get(a[0]) : NULL;
  nt_thread *th = !a[0] || a[0] == NT_THREAD ? nt_me() : o ? o->thread : NULL;
  if (!th) return NT_BAD_HANDLE;
  if (!a[k]) return NT_INVALID;
  nt_apc *apc = calloc(1, sizeof *apc), **tail = &th->apcs;
  if (!apc) return 0xc000009au;
  apc->routine = a[k];
  for (int i = 0; i < 3; i++) apc->arg[i] = a[k + 1 + i];
  while (*tail) tail = &(*tail)->next;
  *tail = apc;
  nt_wake_for(th);
  return 0;
}

// the thread, its registers r (rax its status), flags and x87/SSE state fx, given its first APC
static void give_apc(vtask_t *t, uint64_t r[17], uint32_t eflags, const uint8_t *fx) {
  nt_thread *me = nt_me();
  nt_apc *apc = me->apcs;
  me->apcs = apc->next;
  uint64_t frame = (r[4] - 0x500) & ~0xfull;
  uint8_t f[0x4f8] = {0};
  memcpy(f, &apc->arg, 24);  // P1Home..P3Home
  memcpy(f + 0x18, &apc->routine, 8);  // P4Home
  uint32_t flags = 0x10000f;  // CONTEXT_AMD64 | CONTROL | INTEGER | SEGMENTS | FLOATING_POINT
  memcpy(f + 0x30, &flags, 4);
  memcpy(f + 0x34, fx + 0x18, 4);  // MxCsr
  uint16_t segs[6] = {0x33, 0x2b, 0x2b, 0x53, 0x2b, 0x2b};
  memcpy(f + 0x38, segs, sizeof segs);
  memcpy(f + 0x44, &eflags, 4);
  memcpy(f + 0x78, r, 16 * 8);
  memcpy(f + 0xf8, &r[16], 8);
  memcpy(f + 0x100, fx, 512);
  uint64_t mf[5] = {r[16], 0x33, eflags, r[4], 0x2b};
  memcpy(f + 0x4d0, mf, sizeof mf);
  NT_LOG("[%llx.%x] user APC %#llx, from %#llx\n", (unsigned long long)t->nt->pid, (unsigned)t->tid, (unsigned long long)apc->routine,
         (unsigned long long)r[16]);
  free(apc);
  if (user_write(t->mm, frame, f, sizeof f)) return;
  r[4] = frame;
  r[16] = t->nt->apc_dispatcher;
  fex_resume64(t->fex, r, eflags, fx);
}

// ---- dispatch

static int dispatch(vtask_t *t);

// the calls that make a handle as (*handle, access, OBJECT_ATTRIBUTES, ...)
static int inherits(const char *name) {
  static const char *const calls[] = {"NtCreateFile", "NtOpenFile", "NtCreateNamedPipeFile", "NtCreateEvent", "NtOpenEvent",
    "NtCreateMutant", "NtOpenMutant", "NtCreateSemaphore", "NtOpenSemaphore", "NtCreateSection", "NtOpenSection",
    "NtCreateTimer", "NtOpenTimer", "NtOpenProcess", "NtOpenThread", "NtCreateJobObject", "NtOpenJobObject"};
  if (strncmp(name, "NtCreate", 8) && strncmp(name, "NtOpen", 6)) return 0;
  for (size_t i = 0; i < sizeof calls / sizeof *calls; i++) if (!strcmp(name, calls[i])) return 1;
  return 0;
}

int nt_syscall(vtask_t *t) {
  faults_in_row = 0;
  nt_lock();
  nt_thread *me = nt_me();
  if (me->stopping) t->dead = 1;
  if (t->dead) { nt_unlock(); return 1; }  // (made to stop as it came here)
  nt_control_give();
  me->in_call = 1;
  int r = dispatch(t);
  me->in_call = 0;
  if (!r) nt_park_locked(t);  // (suspended meanwhile: here till it is resumed)
  nt_unlock();
  return r;
}

static int dispatch(vtask_t *t) {
  struct nt_task *nt = t->nt;
  uint64_t r[17];
  fex_state64(t->fex, r, NULL);
  uint32_t nr = (uint32_t)r[0];
  uint64_t a[16] = {r[10], r[2], r[8], r[9]};
  for (int i = 4; i < 16; i++) a[i] = nt_u64(r[4] + 0x28 + 8 * (uint64_t)(i - 4));
  fex_set64(t->fex, 16, r[16] + 2);
  const char *name = nr < sizeof nt->calls / sizeof *nt->calls && nt->calls[nr][0] ? nt->calls[nr]
                     : nr >= 0x1000 && nr - 0x1000 < sizeof nt->calls32k / sizeof *nt->calls32k && nt->calls32k[nr - 0x1000][0]
                       ? nt->calls32k[nr - 0x1000]
                       : "?";
  uint32_t st = NT_UNIMPLEMENTED;
  int known = 1;
  {
    nt_thread *me = nt_me();
    me->call = name;
    me->ncalls++;
    me->call_rip = r[16];
    memcpy(me->call_args, a, sizeof me->call_args);
    if (nt->debug && !strncmp(name, "NtWaitFor", 9)) {
      nt_handle *o = nt_get(name[9] == 'S' ? a[0] : nt_u64(a[1]));
      if (o)
        snprintf(me->call_obj, sizeof me->call_obj, "kind %d %s thread %#llx process %#llx sync %d", (int)o->kind, o->path,
                 o->thread ? (unsigned long long)o->thread->tid : 0ull, o->proc ? (unsigned long long)o->proc->pid : 0ull,
                 o->sync ? o->sync->type : 0);
    }
    if (nt->debug) {
      int k = 0;
      for (uint64_t sp = r[4]; k < 8 && sp < r[4] + 0x800; sp += 8) {
        uint64_t v = nt_u64(sp);
        if ((v >= 0x7e0000000000ull && v < 0x800000000000ull) || (v >= 0x180000000ull && v < 0x200000000ull)) me->call_stack[k++] = v;
      }
    }
  }
  if (!strcmp(name, "NtContinue") || !strcmp(name, "NtContinueEx")) {
    uint8_t c[0x4d0];
    if (user_read(t->mm, a[0], c, sizeof c)) { st = NT_FAULT; goto out; }
    uint64_t regs[17];
    memcpy(regs, c + 0x78, 16 * 8);
    memcpy(regs + 16, c + 0xF8, 8);
    uint32_t flags;
    memcpy(&flags, c + 0x44, 4);
    uint32_t cf;
    memcpy(&cf, c + 0x30, 4);
    fex_resume64(t->fex, regs, flags, (cf & 0x8) ? c + 0x100 : NULL);
    NT_LOG("NtContinue to %#llx\n", regs[16]);
    if (a[1] && nt_me()->apcs && nt->apc_dispatcher) {  // (its TestAlert: the next APC, from there)
      uint8_t fx[512];
      uint32_t ef = fex_state64(t->fex, regs, fx);
      give_apc(t, regs, ef, fx);
    }
    return 0;  // (rax is the CONTEXT's)
  }
  if (nt->debug > 1) NT_LOG("[%llx.%x] %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx)\n", (unsigned long long)nt->pid, (unsigned)t->tid, name, a[0], a[1], a[2], a[3], a[4], a[5]);
  if (!strcmp(name, "NtTerminateProcess")) {
    if (nt->debug && (uint32_t)a[1] >= 0xc0000000u) {  // (a failure: the return addresses on the stack, to name)
      int k = 0;
      for (uint64_t sp = r[4]; k < 24 && sp < r[4] + 0x2000; sp += 8) {
        uint64_t v = nt_u64(sp);
        if ((v >= 0x7e0000000000ull && v < 0x800000000000ull) || (v >= 0x140000000ull && v < 0x200000000ull)) { NT_LOG("  bt %d: %#llx\n", k, (unsigned long long)v); k++; }
      }
    }
    nt_handle *child = a[0] && a[0] != NT_PROCESS ? nt_get(a[0]) : NULL;
    if (child && child->proc && child->proc != nt->proc) {
      nt_proc_kill(child->proc, (uint32_t)a[1]);
      st = 0;
      goto out;
    }
    if (!a[0] || a[0] == NT_PROCESS) {
      if (!a[0]) { nt_end_others(); st = 0; goto out; }  // (ntdll's: the other threads first)
      end_process((uint32_t)a[1]);
      return 1;
    }
    st = NT_BAD_HANDLE;
  } else if (!strcmp(name, "NtTerminateThread")) {
    nt_handle *o = a[0] && a[0] != NT_THREAD ? nt_get(a[0]) : NULL;
    if (!a[0] || a[0] == NT_THREAD || (o && o->thread == nt_me())) {
      if (nt_thread_exit((uint32_t)a[1])) return 1;
      terminate((uint32_t)a[1]);
      return 1;
    }
    if (o && o->thread) {  // another thread of this process: stopped at its next call
      if (o->thread->t) o->thread->t->dead = 1;
      nt_wake();
      st = 0;
    } else st = NT_BAD_HANDLE;
  } else if (!strcmp(name, "NtClose")) {
    nt_handle *o = nt_get(a[0]);
    if (o && nt->debug && (o->kind == NT_OBJ || (o->sync && o->sync->type == NT_TIMER)))
      NT_LOG("  [%llx.%x] close %#llx %s\n", (unsigned long long)nt->pid, (unsigned)t->tid, a[0], o->path);
    if (o) { waits_closed(a[0]); nt_close(o); st = 0; }
    else st = a[0] >= (uint64_t)-6 ? 0 : NT_BAD_HANDLE;
  } else if (strstr(name, "VirtualMemory") && nt_remote_task(a[0])) {
    st = remote_memory(name, a, nt_remote_task(a[0]));
  } else if (strstr(name, "VirtualMemory") && (st = nt_remote_none(a[0]))) {
  } else if (!strncmp(name, "NtQueryVirtualMemory", 20) || strstr(name, "VirtualMemory") || !strncmp(name, "NtUnmapViewOfSection", 20)) {
    st = nt_memory(name, a);
    if (st == NT_UNIMPLEMENTED) {
      if (!strcmp(name, "NtFlushVirtualMemory") || !strcmp(name, "NtSetInformationVirtualMemory") || !strcmp(name, "NtLockVirtualMemory")) st = 0;
      else if (!strcmp(name, "NtReadVirtualMemory") || !strcmp(name, "NtWriteVirtualMemory")) {
        uint8_t tmp[65536];
        uint64_t n = a[3] < sizeof tmp ? a[3] : sizeof tmp;
        int w = name[2] == 'W';
        st = user_read(t->mm, w ? a[2] : a[1], tmp, n) || user_write(t->mm, w ? a[1] : a[2], tmp, n) ? 0x8000000d : 0;
        nt_put64(a[4], st ? 0 : n);
      } else known = 0;
    }
  } else if (!strcmp(name, "NtQueryInformationProcess")) st = query_process(a);
  else if (!strcmp(name, "NtQueryInformationThread")) st = query_thread(a);
  else if (!strcmp(name, "NtQuerySystemInformation")) st = query_system(a);
  else if (!strcmp(name, "NtQuerySystemInformationEx")) st = query_system_ex(a);
  else if (!strcmp(name, "NtGetCurrentProcessorNumber")) st = 0;  // (processor 0)
  else if (!strcmp(name, "NtGetCurrentProcessorNumberEx")) {  // (group 0, the number; returns the number)
    if (a[0]) nt_put32(a[0], 0);
    st = 0;
  }
  else if (!strcmp(name, "NtSetInformationProcess") && a[1] == 35) st = nt_tls_information(a[2], (uint32_t)a[3]);  // ProcessTlsInformation
  else if (!strcmp(name, "NtSetInformationThread") && (uint32_t)a[1] == 5) {  // ThreadImpersonationToken: one, or none
    nt_handle *o = a[0] == NT_THREAD ? NULL : nt_get(a[0]);
    nt_thread *th = a[0] == NT_THREAD ? nt_me() : o ? o->thread : NULL;
    if (!th) st = NT_BAD_HANDLE;
    else {
      nt_handle *tk = nt_u64(a[2]) ? nt_get(nt_u64(a[2])) : NULL;
      th->impersonating = nt_u64(a[2]) != 0;
      th->imp_pid = tk && tk->kind == NT_TOKEN ? tk->key : 0;
      th->imp_level = tk && tk->impersonation ? tk->level : 2;
      st = 0;
    }
  }
  else if (!strcmp(name, "NtSetInformationObject") && a[1] == 4 && nt_get(a[0])) {
    // ObjectHandleFlagInformation {inherit, protect from close}: kept on the handle, for its query
    uint8_t f[2] = {0};
    user_read(t->mm, a[2], f, 2);
    nt_get(a[0])->hflags = (uint8_t)((nt_get(a[0])->hflags & 4) | !!f[0] | !!f[1] << 1);
    st = 0;
  } else if (!strcmp(name, "NtQueryObject") && a[1] == 4) {
    nt_handle *o = a[0] >= (uint64_t)-6 ? NULL : nt_get(a[0]);
    uint8_t f[2] = {o ? o->hflags & 1 : 0, o ? o->hflags >> 1 & 1 : 0};
    if (a[4]) nt_put32(a[4], 2);
    st = a[0] < (uint64_t)-6 && !o ? NT_BAD_HANDLE : (uint32_t)a[3] < 2 ? 0xc0000004u : user_write(t->mm, a[2], f, 2) ? NT_FAULT : 0;
  }
  else if (!strcmp(name, "NtSetInformationThread")) st = set_thread(a);
  else if (!strcmp(name, "NtCancelSynchronousIoFile")) {  // (thread, the request's IOSB or all, IOSB)
    nt_handle *o = nt_get(a[0]);
    st = !o || !o->thread ? NT_BAD_HANDLE : nt_op_cancel_sync(o->thread);
    if (!st) nt_iosb(a[2], 0, 0);
  }
  else if (!strcmp(name, "NtSetInformationProcess") && ((uint32_t)a[1] == 18 || (uint32_t)a[1] == 108)) {
    // ProcessPriorityClass {foreground, class}, ProcessPriorityClassEx {what is told: 1 foreground, 2 class (16 bits);
    // class, foreground}
    nt_handle *o = a[0] == NT_PROCESS ? NULL : nt_get(a[0]);
    nt_proc *p = a[0] == NT_PROCESS ? nt->proc : o ? o->proc : NULL;
    int ex = (uint32_t)a[1] == 108;
    uint8_t v[4] = {0};
    if (user_read(t->mm, a[2], v, ex ? 4 : 2)) st = NT_FAULT;
    else if (a[0] != NT_PROCESS && !p) st = NT_BAD_HANDLE;
    else if (ex && !(v[0] & 2)) st = 0;
    else {
      uint8_t class = v[ex ? 2 : 1];
      st = class && class <= 6 ? 0 : NT_INVALID;
      if (p && !st) p->priority = class;
    }
  } else if (!strcmp(name, "NtSetInformationProcess") && (uint32_t)a[1] == 21) {  // ProcessAffinityMask, its threads' too
    nt_handle *o = a[0] == NT_PROCESS ? NULL : nt_get(a[0]);
    struct nt_task *of = a[0] == NT_PROCESS ? nt : o && o->proc ? o->proc->nt : NULL;
    uint64_t m = nt_u64(a[2]);
    st = !of ? NT_BAD_HANDLE : a[3] < 8 ? NT_LENGTH : !m || m & ~affinity() ? NT_INVALID : 0;
    if (!st) {
      of->affinity = m;
      for (int k = 0; k < of->nthreads; k++) if (of->threads[k]) of->threads[k]->affinity = 0;
    }
  } else if (!strcmp(name, "NtSetInformationProcess") || !strcmp(name, "NtSetInformationObject")) st = 0;
  else if (!strcmp(name, "NtGetWriteWatch") || !strcmp(name, "NtResetWriteWatch")) {
    // pages written since the watch was last reset: not tracked, so every page of the range is (the GC, which
    // asks, then looks at more of its heap than it needs to, never at less)
    if (!strcmp(name, "NtResetWriteWatch")) st = 0;
    else {
      uint64_t base = a[2] & ~0xfffull, end = (a[2] + a[3] + 0xfff) & ~0xfffull, room = nt_u64(a[5]), n = 0;
      for (uint64_t pg = base; pg < end && n < room; pg += 0x1000, n++) nt_put64(a[4] + 8 * n, pg);
      nt_put64(a[5], n);
      if (a[6]) nt_put32(a[6], 0x1000);
      st = 0;
    }
  } else if (!strcmp(name, "NtQueryPerformanceCounter")) {
    uint64_t ticks = nt_interrupt_time();
    nt_put64(a[0], ticks);
    nt_put64(a[1], 10000000);
    st = 0;
  } else if (!strcmp(name, "NtQuerySystemTime")) { nt_put64(a[0], nt_system_time()); st = 0; }
  else if (!strcmp(name, "NtTraceControl")) st = nt_trace_control(a);
  else if (!strcmp(name, "NtFlushInstructionCache") || !strcmp(name, "NtFlushProcessWriteBuffers") ||
           !strcmp(name, "NtSetTimerResolution") ||
           !strcmp(name, "NtRegisterThreadTerminatePort") || !strcmp(name, "NtSetEventBoostPriority")) st = 0;
  else if (!strcmp(name, "NtQueryDefaultLocale") || !strcmp(name, "NtQueryDefaultUILanguage") || !strcmp(name, "NtQueryInstallUILanguage")) {
    if (!strcmp(name, "NtQueryDefaultLocale")) nt_put32(a[1], 0x409);
    else nt_put16(a[0], 0x409);
    st = 0;
  } else if (!strcmp(name, "NtQueryDebugFilterState")) st = nt->debug > 2;  // (debug level 3: DbgPrint's output let through)
  else if (!strcmp(name, "NtTraceEvent")) st = nt_trace_event(a);
  else if (!strcmp(name, "NtAllocateLocallyUniqueId")) {
    static uint64_t luid = 0x10000;
    nt_put64(a[0], luid++);
    st = 0;
  } else if (!strcmp(name, "NtTestAlert")) st = nt_me()->apcs ? 0xc0 : 0;
  else if (!strncmp(name, "NtQueueApcThread", 16)) st = queue_apc(name, a);
  else if (!strcmp(name, "NtDelayExecution")) {  // (alertable, interval)
    int64_t ms = nt_timeout_ms(a[1]);
    uint64_t end = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
    nt_thread *me = nt_me();
    st = 0;
    for (;;) {
      if (a[0] && me->apcs) { st = 0xc0; break; }  // STATUS_USER_APC
      if (t->dead) break;
      if (!ms) { nt_unlock(); sched_yield(); nt_lock(); break; }
      if (ms > 0 && nt_now_ms() >= end) break;
      nt_nap_on(time_left(ms, end), 1, (const void *[]){me});
    }
  } else if (!strcmp(name, "NtYieldExecution")) {
    nt_unlock();
    sched_yield();
    nt_lock();
    st = 0;
  } else if (!strcmp(name, "NtWaitForSingleObject")) {
    wait_alertable = (int)a[1];
    st = wait_many(1, &a[0], 0, a[2]);
    wait_alertable = 0;
  }
  else if (!strcmp(name, "NtWaitForMultipleObjects")) {
    uint64_t hs[64];
    uint32_t n = (uint32_t)a[0];
    if (!n || n > 64) st = NT_INVALID;
    else {
      for (uint32_t i = 0; i < n; i++) hs[i] = nt_u64(a[1] + 8 * i);
      wait_alertable = (int)a[3];
      st = wait_many(n, hs, (uint32_t)a[2] == 0, a[4]);
      wait_alertable = 0;
    }
  } else if (strstr(name, "Wnf")) st = nt_wnf(name, a);
  else if (!strcmp(name, "NtPowerInformation") && a[0] == 58 && a[3] && a[4] >= 8) {
    // PowerSettingNotificationName (a power setting's GUID): the WNF state its changes are published in. A
    // well-known name of its own (nt/wnf.c), from the GUID; nothing is ever published
    uint64_t wnf = 0x41c64e6da3bc0075ull ^ (a[1] && a[2] >= 16 ? (nt_u64(a[1]) ^ nt_u64(a[1] + 8)) << 11 : 0);
    st = user_write(t->mm, a[3], &wnf, 8) ? NT_FAULT : 0;
  } else if (!strcmp(name, "NtPowerInformation") && a[0] == 59 && a[1] && a[2] >= 16 && a[3] && a[4] >= 24) {
    // GetPowerSettingValue (a setting's GUID): POWERBROADCAST_SETTING {GUID, length, data}. Every setting a
    // DWORD of 0: on AC power (GUID_ACDC_POWER_SOURCE's), the monitor on, nothing low
    uint8_t v[24] = {0};
    user_read(t->mm, a[1], v, 16);
    v[16] = 4;
    st = user_write(t->mm, a[3], v, sizeof v) ? NT_FAULT : 0;
  } else if (strstr(name, "Event") && strncmp(name, "NtTraceEvent", 12)) st = event(name, a);
  else if (!strcmp(name, "NtCreateIoCompletion") || !strcmp(name, "NtCreateWaitCompletionPacket") ||
           !strcmp(name, "NtCreateTimer") || !strcmp(name, "NtCreateTimer2") || !strcmp(name, "NtCreateSemaphore") || !strcmp(name, "NtCreateMutant") ||
           !strcmp(name, "NtCreateIRTimer")) {
    // (the pool's objects and Timer2s are there, but not kept: a wait on one is answered; semaphores, mutants
    // and timers keep their state, shared by the handles to them)
    if (!strcmp(name, "NtCreateSemaphore") || !strcmp(name, "NtCreateMutant") || !strcmp(name, "NtCreateTimer"))
      st = create_sync(name[8] == 'S' ? NT_SEMAPHORE : name[8] == 'M' ? NT_MUTANT : NT_TIMER, a);
    else if (!strcmp(name, "NtCreateTimer2")) {  // (*h, reserved, attributes, flags, access): a synchronization timer
      int existed;
      nt_sync *ts = nt_sync_new(NT_TIMER, "", &existed);
      uint64_t h = ts ? sync_handle(ts) : 0;
      if (ts) ts->resets = 1;
      nt_put64(a[0], h);
      st = h ? 0 : 0xc000009a;
    } else {
      uint64_t h = nt_new(NT_OBJ, name + 8, -1);
      if (h && !strcmp(name, "NtCreateIoCompletion")) nt_get(h)->data = calloc(1, sizeof(nt_port)), port_held(nt_get(h), 1);  // (kept: files hold it)
      if (h && !strcmp(name, "NtCreateWaitCompletionPacket")) {
        nt_waitpkt *w = calloc(1, sizeof *w);
        w->nt = nt;
        w->next = waitpkts;
        waitpkts = w;
        nt_get(h)->data = w;
      }
      nt_put64(a[0], h);
      st = h ? 0 : 0xc000009a;
    }
  } else if (!strcmp(name, "NtOpenSemaphore")) st = open_named(a, NT_SEMAPHORE);
  else if (!strcmp(name, "NtOpenMutant")) st = open_named(a, NT_MUTANT);
  else if (!strcmp(name, "NtOpenTimer")) st = open_named(a, NT_TIMER);
  else if ((st = sync_call(name, a)) != NT_UNIMPLEMENTED) {
  } else if (!strcmp(name, "NtAssociateWaitCompletionPacket")) st = associate_wait(a);
  else if (!strcmp(name, "NtCancelWaitCompletionPacket")) st = cancel_wait(a);
  else if (!strcmp(name, "NtCreateWorkerFactory")) st = create_factory(a);
  else if (!strcmp(name, "NtWaitForWorkViaWorkerFactory")) st = factory_wait(a);
  else if (!strcmp(name, "NtWorkerFactoryWorkerReady")) st = factory_of(a[0]) ? 0 : NT_BAD_HANDLE;
  else if (!strcmp(name, "NtReleaseWorkerFactoryWorker")) {
    nt_factory *f = factory_of(a[0]);
    if (f) factory_release(f);
    st = f ? 0 : NT_BAD_HANDLE;
  } else if (!strcmp(name, "NtSetInformationWorkerFactory") && factory_of(a[0]) && a[1] == 5 && a[3] >= 4) {
    factory_of(a[0])->max = (int)nt_u32(a[2]);
    st = 0;
  } else if (!strcmp(name, "NtSetInformationWorkerFactory") || !strcmp(name, "NtSetTimer") || !strcmp(name, "NtSetTimerEx") ||
             !strcmp(name, "NtCancelTimer") ||
             !strcmp(name, "NtShutdownWorkerFactory") || !strcmp(name, "NtReleaseSemaphore") || !strcmp(name, "NtReleaseMutant") ||
             !strcmp(name, "NtSetIRTimer") || !strcmp(name, "NtSetSecurityObject")) st = 0;  // (security descriptors: not kept)
  else if (!strcmp(name, "NtCreateThreadEx")) st = nt_create_thread(a);
  else if (!strcmp(name, "NtWaitForAlertByThreadId")) st = nt_wait_alert(a[1]);
  else if (!strcmp(name, "NtAlertThreadByThreadId") || !strcmp(name, "NtAlertThreadByThreadIdEx")) st = nt_alert(a[0]);
  else if (!strcmp(name, "NtSetIoCompletion") || !strcmp(name, "NtSetIoCompletionEx")) {
    // (port, [reserve,] key, apc context, status, information)
    nt_port *p = port_of(a[0]);
    int x = name[17] == 'E';
    if (!p) st = NT_BAD_HANDLE;
    else { nt_port_post(p, a[1 + x], a[2 + x], (uint32_t)a[3 + x], a[4 + x]); st = 0; }
  } else if (!strcmp(name, "NtRemoveIoCompletion") || !strcmp(name, "NtRemoveIoCompletionEx")) st = remove_completion(name[20] == 'E', a);
  else if (!strcmp(name, "NtAllocateReserveObject")) {
    // (*h, attributes, type: a user APC's, an I/O completion packet's): memory set aside so that a later post
    // can't fail, which NtSetIoCompletionEx and NtQueueApcThreadEx take; their posts allocate anyway, so a
    // handle is enough (CoreMessaging fails fast without one)
    uint64_t h = a[2] <= 1 ? nt_new(NT_OBJ, "ReserveObject", -1) : 0;
    if (h) nt_put64(a[0], h);
    st = a[2] > 1 ? NT_INVALID : h ? 0 : 0xc000009a;
  } else if (!strcmp(name, "NtQueryInformationWorkerFactory")) {
    uint8_t q[0x78] = {0};
    st = answer(a[2], (uint32_t)a[3], a[4], q, sizeof q);
  } else if (!strcmp(name, "NtManageHotPatch")) st = 0xc00000bb;  // STATUS_NOT_SUPPORTED
  else if (!strcmp(name, "NtOpenSymbolicLinkObject")) {
    char full[512];
    if (nt_string(nt_u64(a[2] + 0x10), full, sizeof full)) st = NT_INVALID;
    else {
      uint64_t dir = nt_u64(a[2] + 8);
      nt_handle *d = dir ? nt_get(dir) : NULL;
      int known = (d && d->kind == NT_DIR && !strcasecmp(full, "KnownDllPath")) || !strcasecmp(full, "\\KnownDlls\\KnownDllPath");
      if (!known) st = NT_MISSING;
      else {
        uint64_t h = nt_new(NT_LINK, "C:\\Windows\\System32", -1);
        nt_put64(a[0], h);
        st = h ? 0 : 0xc000009a;
      }
    }
  } else if (!strcmp(name, "NtQuerySymbolicLinkObject")) {
    nt_handle *o = nt_get(a[0]);
    if (!o || o->kind != NT_LINK) st = NT_BAD_HANDLE;
    else {
      uint16_t w[512];
      size_t n = nt_utf16(o->path, w, 512);
      uint16_t cap = 0;
      user_read(t->mm, a[1] + 2, &cap, 2);
      nt_put32(a[2], (uint32_t)(2 * n + 2));
      if (cap < 2 * n) st = 0xc0000023;
      else {
        user_write(t->mm, nt_u64(a[1] + 8), w, 2 * n + (cap >= 2 * n + 2 ? 2 : 0));
        nt_put16(a[1], (uint16_t)(2 * n));
        st = 0;
      }
    }
  }
  else if (!strcmp(name, "NtRaiseHardError")) {
    fprintf(stderr, "dockless: Windows hard error %#llx (process %#llx)", a[0], (unsigned long long)nt->pid);
    for (uint32_t i = 0; i < (uint32_t)a[1] && i < 4; i++) {  // its parameters: strings where the mask says so
      uint64_t v = nt_u64(a[3] + 8 * i);
      char text[512];
      if (((uint32_t)a[2] >> i) & 1 && !nt_string(v, text, sizeof text)) fprintf(stderr, " %s", text);
      else fprintf(stderr, " %#llx", v);
    }
    fputc('\n', stderr);
    nt_put32(a[5], 1);
    st = 0;
  } else if (!strcmp(name, "NtRaiseException")) {
    uint8_t rec[0x98];
    user_read(t->mm, a[0], rec, sizeof rec);
    uint32_t code;
    uint64_t at;
    memcpy(&code, rec, 4);
    memcpy(&at, rec + 0x10, 8);
    fprintf(stderr, "dockless: unhandled Windows exception %#x at %#llx\n", code, at);
    end_process(code);
    return 1;
  } else if (!strcmp(name, "NtOpenThreadToken") || !strcmp(name, "NtOpenThreadTokenEx")) {
    // the token the thread impersonates (the process's own, here), or STATUS_NO_TOKEN
    nt_handle *o = a[0] == NT_THREAD ? NULL : nt_get(a[0]);
    nt_thread *th = a[0] == NT_THREAD ? nt_me() : o ? o->thread : NULL;
    if (!th) st = NT_BAD_HANDLE;
    else if (!th->impersonating) st = 0xc000007c;
    else {
      uint64_t h = nt_new(NT_TOKEN, NULL, -1);
      if (h) nt_get(h)->key = th->imp_pid;  // (a token handle's key: whose token, 0 the process's own)
      if (h) nt_get(h)->impersonation = 1, nt_get(h)->level = th->imp_level;
      nt_put64(a[name[17] == 'E' ? 4 : 3], h);
      st = h ? 0 : 0xc000009a;
    }
  } else if (!strcmp(name, "NtApphelpCacheControl")) st = 0xc0000225;  // STATUS_NOT_FOUND
  else if (!strcmp(name, "NtDuplicateObject")) {
    // (source process, handle, target process, *handle, access, attributes, options): the object again (a file's
    // descriptor duplicated), the source closed if asked; from or into another of the container's processes
    // (lsass's tokens for its clients) in that one's table, as all are in this engine
    uint64_t src = a[1], out = a[3];
    uint32_t options = (uint32_t)a[6];
    uint64_t h = 0;
    nt_handle *from = a[0] == NT_PROCESS ? NULL : nt_get(a[0]);
    vtask_t *src_t = from && from->proc && from->proc != nt->proc ? nt_remote_task(a[0]) : NULL;
    vtask_t *dst_t = a[2] && a[2] != NT_PROCESS ? nt_remote_task(a[2]) : NULL, *me = self;
    if (from && from->proc && from->proc != nt->proc && !src_t) {
      // from a child not running: only the closing of what it inherited, which it holds as its own descriptors
      if (!(options & 1) || a[2]) { st = 0xc00000bbu; goto out; }
      st = 0;
      goto out;
    }
    if (src_t) self = src_t;
    nt_handle *o = src == NT_PROCESS || src == NT_THREAD ? NULL : nt_get(src);
    if (src_t && !o) { self = me; st = NT_BAD_HANDLE; goto out; }
    if (!a[2]) {  // (no target process: the source closed alone, by DUPLICATE_CLOSE_SOURCE)
      st = !(options & 1) || (!o && src != NT_PROCESS && src != NT_THREAD) ? NT_BAD_HANDLE : 0;
      if (!st && o) waits_closed(src), nt_close(o);
      self = me;
      goto out;
    }
    if (src == NT_PROCESS || src == NT_THREAD) {
      nt_thread *th = nt_me();
      if (dst_t) self = dst_t;
      h = nt_new(NT_OBJ, src == NT_PROCESS ? "Process" : "Thread", -1);
      if (h && src == NT_THREAD) { nt_get(h)->thread = th; th->refs++; }  // (the thread itself)
      if (h && src == NT_PROCESS) { nt_get(h)->proc = nt->proc; nt->proc->refs++; }
      self = me;
    }
    else if (o) {
      nt_handle copy;
      if (nt_handle_copy(o, &copy)) { self = me; st = 0xc0000001; goto out; }
      if (!(options & 4)) copy.hflags = (uint8_t)((copy.hflags & 4) | !!(a[5] & 2));  // (DUPLICATE_SAME_ATTRIBUTES, OBJ_INHERIT)
      self = dst_t ? dst_t : me;
      h = nt_handle_put(&copy);
      self = src_t ? src_t : me;
      if (options & 1) waits_closed(src), nt_close(nt_get(src));
      self = me;
      if (dst_t && nt->debug) NT_LOG("  [%llx] handle %#llx duplicated into another process as %#llx\n", (unsigned long long)nt->pid, src, h);
    } else { st = NT_BAD_HANDLE; goto out; }
    if (!h) st = 0xc000009a;
    else { nt_put64(out, h); st = 0; }
  } else if (strstr(name, "ObjectAuditAlarm") || !strcmp(name, "NtPrivilegedServiceAuditAlarm")) {  // (Close, Delete, Open, Privilege: no audit, no generate on close)
    if (!strcmp(name, "NtOpenObjectAuditAlarm") && a[11]) { uint8_t no = 0; user_write(t->mm, a[11], &no, 1); }
    st = 0;
  } else if (!strcmp(name, "NtAccessCheckByTypeAndAuditAlarm") || !strcmp(name, "NtAccessCheckAndAuditAlarm")) {
    // (subsystem, handle id, type name, object name, sd, [self sid,] desired, [audit type, flags, types, their
    // count,] mapping, creation, *granted, *status, *generate on close): as NtAccessCheck, no audit
    int by_type = name[13] == 'B';
    uint32_t want = (uint32_t)a[by_type ? 6 : 5], map[4] = {0};
    user_read(t->mm, a[by_type ? 11 : 6], map, sizeof map);
    uint32_t granted = want & 0x0fffffff;
    for (int i = 0; i < 4; i++) if (want & (0x80000000u >> i)) granted |= map[i];
    if (want & 0x02000000) granted |= map[3];
    nt_put32(a[by_type ? 13 : 8], granted);
    nt_put32(a[by_type ? 14 : 9], 0);
    uint8_t no = 0;
    if (a[by_type ? 15 : 10]) user_write(t->mm, a[by_type ? 15 : 10], &no, 1);
    st = 0;
  } else if (!strcmp(name, "NtAccessCheck") || !strcmp(name, "NtAccessCheckByType")) {
    // (sd, token, desired, mapping, privileges, *their length, *granted, *status): what is asked for, generic
    // rights mapped through the mapping given. ByType's: (sd, self SID, token, desired, object types, their
    // count, mapping, privileges, *their length, *granted, *status), the object types not looked at
    int bt = name[13] == 'B';
    uint64_t *x = bt ? (uint64_t[]){a[0], a[2], a[3], a[6], a[7], a[8], a[9], a[10]} : a;
    uint32_t want = (uint32_t)x[2], map[4] = {0};
    user_read(t->mm, x[3], map, sizeof map);
    uint32_t granted = want & 0x0fffffff;
    for (int i = 0; i < 4; i++) if (want & (0x80000000u >> i)) granted |= map[i];
    if (want & 0x02000000) granted = (granted & ~0x02000000u) | map[3] | 0x1fffff;  // MAXIMUM_ALLOWED: all of it (without a mapping, every standard and specific right)
    uint32_t denied = 0;
    nt_handle *of = nt_get(x[1]);
    if (only_sid(x[0], administrators, sizeof administrators) && !nt_token_is_admin(of && of->kind == NT_TOKEN ? of : NULL))
      denied = 0xc0000022u, granted = 0;
    if (only_sid(x[0], service_group, sizeof service_group)) {  // (CheckTokenMembership's SERVICE check: the SCM's on its callers)
      nt_handle *tk = nt_get(x[1]);
      uint64_t whose = tk && tk->kind == NT_TOKEN ? tk->key : 0;
      nt_proc *pr = whose ? nt_proc_of(whose) : NULL;
      int service = whose ? pr && pr->nt && pr->nt->service : nt->service;
      if (!service) denied = 0xc0000022u, granted = 0;
      if (nt->debug) NT_LOG("  [%llx.%x] access check for SERVICE, token of %#llx: %s\n", (unsigned long long)nt->pid, (unsigned)t->tid, (unsigned long long)whose, service ? "member" : "not");
    }
    nt_put32(x[5], 0);
    nt_put32(x[6], granted);
    nt_put32(x[7], denied);
    st = 0;
  } else if (!strcmp(name, "NtQueryLicenseValue")) {
    char ln[256] = "";
    if (a[0]) nt_string(a[0], ln, sizeof ln);
    if (nt->debug) NT_LOG("  license value %s: none\n", ln);
    st = NT_MISSING;
  }  // (no product policy value is answered)
  else if (!strcmp(name, "NtQueryObject") && (a[1] == 0 || a[1] == 2)) st = query_object(a);
  else if (!strcmp(name, "NtQueryObject") && a[1] == 1) {  // ObjectNameInformation: a file's, an object's; none, an empty one
    nt_handle *o = a[0] >= (uint64_t)-6 ? NULL : nt_get(a[0]);
    char p[NT_PATH + 32] = "";
    if (o && o->kind == NT_FILE && *o->path != '\\') {
      strlcpy(p, "\\Device\\HarddiskVolume3", sizeof p);
      nt_file_name(o, p + strlen(p), sizeof p - strlen(p));
    } else if (o && o->kind == NT_STD && o->pipe) snprintf(p, sizeof p, "\\Device\\NamedPipe\\%s", o->path);
    else if (o && *o->path == '\\') strlcpy(p, o->path, sizeof p);
    else if (o && o->sync) strlcpy(p, o->sync->name, sizeof p);
    if (!o && a[0] < (uint64_t)-6) st = NT_BAD_HANDLE;
    else if (!*p) {
      if (a[4]) nt_put32(a[4], 16);
      if ((uint32_t)a[3] < 16) st = 0xc0000004u;
      else { nt_put64(a[2], 0); nt_put64(a[2] + 8, 0); st = 0; }
    } else st = answer_ustr(a[2], (uint32_t)a[3], a[4], p);
  }
  else if (!strcmp(name, "NtLoadDriver") || !strcmp(name, "NtUnloadDriver")) {  // (the SCM's kernel drivers: none to load,
    char dn[512] = "";                                                              // said loaded, as the host is the kernel)
    if (a[0]) nt_string(a[0], dn, sizeof dn);
    if (nt->debug) NT_LOG("  %s %s: said done\n", name, dn);
    const char *leaf = strrchr(dn, '\\');
    if (leaf) nt_driver_loaded(leaf + 1, name[2] == 'L');
    st = 0;
  } else if (!strcmp(name, "NtGetMUIRegistryInfo")) st = 0xc0000225;
  else if (!strcmp(name, "NtSetUuidSeed")) st = 0;  // (RPCSS's node id for the UUIDs it makes: taken)
  else if (!strcmp(name, "NtIsUILanguageComitted")) st = 0;
  else if (!strcmp(name, "NtOpenThread") || !strcmp(name, "NtOpenProcess") || !strcmp(name, "NtAlpcOpenSenderProcess") ||
           !strcmp(name, "NtAlpcOpenSenderThread")) {
    // a process or a thread by client id (any of the engine's): a handle to the object;
    // NtAlpcOpenSender*'s (h, port, message, flags, access, attributes): the message's sender's (its client id
    // at +8)
    int thread = name[6] == 'T' || !strcmp(name, "NtAlpcOpenSenderThread");
    uint64_t want = name[2] == 'A' ? nt_u64(a[2] + 8 + (thread ? 8 : 0)) : nt_u64(a[3] + (thread ? 8 : 0));
    nt_thread *th = thread ? nt_thread_of(want) : NULL;
    if (thread && !th) th = nt_thread_anywhere(want);
    nt_proc *pr = thread ? NULL : nt_proc_of(want);
    if (thread ? !th : !pr) st = 0xc000000bu;  // STATUS_INVALID_CID
    else {
      uint64_t h = nt_new(NT_OBJ, thread ? "Thread" : "Process", -1);
      if (h && th) { nt_get(h)->thread = th; th->refs++; }
      if (h && pr) { nt_get(h)->proc = pr; pr->refs++; }
      nt_put64(a[0], h);
      st = h ? 0 : 0xc000009a;
    }
  } else if ((st = nt_process(name, a)) != NT_UNIMPLEMENTED) {
  } else if ((st = nt_token(name, a)) != NT_UNIMPLEMENTED) {
  } else if ((st = nt_alpc(name, a)) != NT_UNIMPLEMENTED) {
  } else if ((st = nt_csr(name, a)) != NT_UNIMPLEMENTED) {
  } else if (!strcmp(name, "NtUserMsgWaitForMultipleObjectsEx")) {
    // (count, handles, ms, wake mask, flags: 1 wait all, 2 alertable, 4 input available): the handles' wait,
    // or a posted message's (the only kind queued, nt/win32k.c) if the mask has QS_POSTMESSAGE or
    // QS_ALLPOSTMESSAGE: one come since the thread last looked, or (4) any; WAIT_OBJECT_0 + i (+ count for a
    // message), WAIT_TIMEOUT, WAIT_IO_COMPLETION, WAIT_FAILED
    uint32_t n = (uint32_t)a[0], ms = (uint32_t)a[2];
    int msgs = a[3] & 0x108 ? a[4] & 4 ? 2 : 1 : 0;
    uint64_t hs[64];
    if (n > 64) st = 0xffffffffu;
    else if (!n) {
      uint64_t end = nt_now_ms() + ms;
      st = NT_TIMEOUT;
      while (ms == 0xffffffffu || nt_now_ms() < end) {
        if (msgs && nt_msg_waiting(msgs == 2)) { st = 0; break; }
        if ((a[4] & 2) && nt_me()->apcs) { st = 0xc0; break; }
        if (self->dead) break;
        nt_nap_on(time_left(ms == 0xffffffffu ? -1 : (int64_t)ms, end), 1, (const void *[]){nt_me()});
      }
    } else {
      for (uint32_t i = 0; i < n; i++) hs[i] = nt_u64(a[1] + 8 * i);
      wait_alertable = (int)(a[4] & 2);
      wait_msgs = msgs;
      wait_ms = ms == 0xffffffffu ? -1 : ms;
      st = wait_many(n, hs, (int)(a[4] & 1), 0);
      wait_ms = INT64_MIN;
      wait_alertable = wait_msgs = 0;
      if (st == NT_BAD_HANDLE) st = 0xffffffffu;
    }
  } else if ((st = nt_win32k(name, a)) != NT_UNIMPLEMENTED) {
  } else if ((st = nt_files(name, a)) != NT_UNIMPLEMENTED) {
  } else if ((st = nt_jobs(name, a)) != NT_UNIMPLEMENTED) {
  } else if ((st = nt_registry(name, a)) != NT_UNIMPLEMENTED) {
  } else known = 0;
  if (!st && inherits(name) && a[2] && (nt_u32(a[2] + 0x18) & 2)) {  // the OBJECT_ATTRIBUTES' OBJ_INHERIT
    nt_handle *o = nt_get(nt_u64(a[0]));
    if (o) o->hflags |= 1;
  }
out:
  if (!known || nt->debug > 1 || (st & 0xc0000000) == 0xc0000000)
    NT_LOG("[%llx.%x] %s%s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx) = %#x\n", (unsigned long long)nt->pid, (unsigned)t->tid, known ? "" : "unimplemented ", name, a[0], a[1], a[2], a[3], a[4], a[5], st);
  if (!known && !nt->debug) fprintf(stderr, "dockless: unimplemented Windows system call %s (%#x)\n", name, nr);
  fex_set64(t->fex, 0, nt_me()->wide ? nt_me()->wide_result : st);
  nt_me()->wide = 0;
  if (st == 0xc0 && nt_me()->apcs && nt->apc_dispatcher) {  // (NtTestAlert's own status is 0)
    uint8_t fx[512];
    uint32_t ef = fex_state64(t->fex, r, fx);
    if (!strcmp(name, "NtTestAlert")) r[0] = 0;
    give_apc(t, r, ef, fx);
  }
  return 0;
}

// a process's state let go as it ends: its handles closed, its allocations' records, its threads' (those no
// handle holds), its KUSER_SHARED_DATA no longer kept
void nt_cleanup_process(struct nt_task *nt) {
  nt_etw_drop(nt);
  nt_wnf_drop(nt);
  nt_windows_drop(nt);
  for (unsigned i = 0; i < sizeof nt->handles / sizeof *nt->handles; i++)
    if (nt->handles[i].kind != NT_NONE) nt_close(&nt->handles[i]);
  for (nt_region *r = nt->regions, *n; r; r = n) { n = r->next; free(r); }
  nt->regions = NULL;
  for (int k = 0; k < nt->nthreads; k++) {
    nt_thread *th = nt->threads[k];
    th->t = NULL;
    if (th->first) th->refs--;  // (the process's own)
    if (th->done && th->refs <= 0) free(th);
  }
  free(nt->threads);
  nt->threads = NULL;
  nt->nthreads = 0;
  free(nt->guards);
  nt->guards = NULL;
  if (nt->kuser_page) nt_kuser_drop(nt->kuser_page);
  for (int i = 0; i < 3; i++) if (nt->std_fd[i] > 2) close(nt->std_fd[i]);
}

void nt_cleanup(struct nt_task *nt) {
  for (unsigned i = 0; i < sizeof nt->handles / sizeof *nt->handles; i++) {
    nt_handle *o = &nt->handles[i];
    if (o->kind == NT_NONE) continue;
    if (o->fd > 2) close(o->fd);
    free(o->list);
    nt_path_set(o, NULL);
  }
  for (nt_region *r = nt->regions, *n; r; r = n) { n = r->next; free(r); }
  nt->regions = NULL;
  nt_hives_free(nt);
  if (nt->root >= 0) close(nt->root);
}

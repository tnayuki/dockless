// Event Tracing for Windows, as ntdll and sechost ask it of the kernel: NtTraceControl's function codes, and
// NtTraceEvent's events.
//
// A session (a logger) is started, asked about and stopped by its name, or by the handle it was given. It enables
// providers by their ids, whether they are registered yet or not, and their processes are told so. What they write
// is given to the session's real-time consumer; the service control manager's triggers come this way (the session
// UBPM). Log files are not written.
#include "nt.h"
#include <pthread.h>

#define ETW_NO_SESSION 0xc0000296u  // STATUS_WMI_INSTANCE_NOT_FOUND
#define ETW_EXISTS 0xc0000035u  // STATUS_OBJECT_NAME_COLLISION
#define ETW_SESSIONS 64

enum { ETW_START = 1, ETW_STOP, ETW_QUERY, ETW_UPDATE, ETW_FLUSH, ETW_CONNECT = 11, ETW_DISCONNECT = 14,
       ETW_REGISTER = 15, ETW_NEXT = 16, ETW_ENABLE = 17, ETW_EVENT = 27, ETW_TRAITS = 30, ETW_MAXIMUM = 42 };

// WMI_LOGGER_INFORMATION's fields (0xb0 bytes, the names' text wherever the caller has it)
enum { LI_ID = 0x08, LI_TIME = 0x10, LI_GUID = 0x18, LI_CLOCK = 0x28, LI_CONFIG = 0x30, LI_MODE = 0x40, LI_FLUSH = 0x44,
       LI_ENABLE = 0x48, LI_BUFFERS = 0x60, LI_FREE = 0x64, LI_FILE = 0x80, LI_NAME = 0x90, LI_SIZE = 0xb0 };

typedef struct {
  int used;
  uint32_t clock;
  uint64_t started;
  uint8_t guid[16];
  uint8_t config[0x20];  // the buffers' sizes and counts, the mode, the flush timer .. as LI_CONFIG has them
  char name[512], file[1024];
} etw_session;
static etw_session sessions[ETW_SESSIONS];  // by id (0 none's)

// what a session asked of a provider (EnableTraceEx2), by the provider's id: kept whether it is registered or not
typedef struct etw_enable {
  struct etw_enable *next;
  uint8_t guid[16];
  uint16_t session;
  uint8_t info[0x20];  // TRACE_ENABLE_INFO
} etw_enable;
static etw_enable *enables;

static etw_session *session_of(const uint8_t *in, uint64_t at) {
  char name[512] = "";
  if (in[LI_NAME] | in[LI_NAME + 1]) nt_string(at + LI_NAME, name, sizeof name);
  if (*name) {
    for (int i = 1; i < ETW_SESSIONS; i++)
      if (sessions[i].used && !strcasecmp(sessions[i].name, name)) return &sessions[i];
    return NULL;
  }
  uint16_t id;
  memcpy(&id, in + LI_ID, 2);
  return id && id < ETW_SESSIONS && sessions[id].used ? &sessions[id] : NULL;
}

// a name's text into the caller's buffer of it (its UNICODE_STRING at `us`), as far as there is room
static void put_name(uint64_t us, const char *s) {
  uint32_t lens = nt_u32(us);
  uint64_t to = nt_u64(us + 8);
  size_t n = strlen(s);
  if (!to || (lens >> 16) < 2 * (n + 1)) return;
  nt_wide(to, s);
  nt_put16(to + 2 * n, 0);
  nt_put16(us, (uint16_t)(2 * n));
}

static void disconnect(int id);

static int hex16(const char *s, uint8_t g[16]) {  // {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
  static const int at[] = {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15};
  int n = 0;
  for (s += *s == '{'; *s && *s != '}' && n < 16;) {
    unsigned v;
    if (*s == '-') { s++; continue; }
    if (sscanf(s, "%2x", &v) != 1) return -1;
    g[at[n++]] = (uint8_t)v;
    s += 2;
  }
  return n == 16 ? 0 : -1;
}

// the sessions a Windows kernel starts itself as it boots, from the registry (the event log's among them), before
// anyone asks about one. The providers' lists under them are not enabled
static void autologgers(void) {
  static int done;
  if (done) return;
  done = 1;
  static const char dir[] = "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger";
  static const struct { const char *name; int at; } values[] = {
    {"BufferSize", LI_CONFIG}, {"MinimumBuffers", LI_CONFIG + 4}, {"MaximumBuffers", LI_CONFIG + 8},
    {"MaxFileSize", LI_CONFIG + 12}, {"LogFileMode", LI_MODE}, {"FlushTimer", LI_FLUSH}};
  char name[512], key[1100];
  int id = 1;
  for (uint32_t i = 0; id < ETW_SESSIONS && nt_reg_subkey(dir, i, name, sizeof name); i++) {
    snprintf(key, sizeof key, "%s\\%s", dir, name);
    uint32_t start = 0, v;
    if (nt_reg_read(key, "Start", &start, 4) != 4 || !start) continue;
    etw_session *s = &sessions[id++];
    s->used = 1;
    s->started = nt_system_time();
    strlcpy(s->name, name, sizeof s->name);
    uint16_t w[64] = {0};
    char g[64] = "";
    nt_reg_read(key, "Guid", w, sizeof w - 2);
    for (int c = 0; c < 63; c++) g[c] = (char)w[c];
    if (hex16(g, s->guid)) arc4random_buf(s->guid, 16);
    s->clock = nt_reg_read(key, "ClockType", &v, 4) == 4 ? v : 1;
    for (size_t c = 0; c < sizeof values / sizeof *values; c++)
      if (nt_reg_read(key, values[c].name, &v, 4) == 4) memcpy(s->config + values[c].at - LI_CONFIG, &v, 4);
  }
}

static uint32_t session_control(uint64_t code, uint64_t in, uint32_t nin, uint64_t out, uint32_t nout, uint64_t len) {
  uint8_t b[LI_SIZE];
  if (nin < LI_SIZE || nout < LI_SIZE) return NT_INVALID;
  if (user_read(self->mm, in, b, sizeof b)) return NT_FAULT;
  etw_session *s = session_of(b, in);
  if (code == ETW_START) {
    if (s) return ETW_EXISTS;
    for (int i = 1; i < ETW_SESSIONS && !s; i++) if (!sessions[i].used) s = &sessions[i];
    if (!s) return 0xc000009au;  // STATUS_INSUFFICIENT_RESOURCES
    memset(s, 0, sizeof *s);
    if (nt_string(in + LI_NAME, s->name, sizeof s->name) || !*s->name) return NT_INVALID;
    if (b[LI_FILE] | b[LI_FILE + 1]) nt_string(in + LI_FILE, s->file, sizeof s->file);
    memcpy(s->guid, b + LI_GUID, 16);
    static const uint8_t none[16];
    if (!memcmp(s->guid, none, 16)) arc4random_buf(s->guid, 16);
    memcpy(&s->clock, b + LI_CLOCK, 4);
    memcpy(s->config, b + LI_CONFIG, sizeof s->config);
    s->started = nt_system_time();
    s->used = 1;
  }
  if (!s) return ETW_NO_SESSION;
  if (code == ETW_UPDATE) {  // the mode, the flush timer and the flags: what may be changed as it runs
    memcpy(s->config + LI_MODE - LI_CONFIG, b + LI_MODE, 12);
    if (b[LI_FILE] | b[LI_FILE + 1]) nt_string(in + LI_FILE, s->file, sizeof s->file);
  }
  uint32_t minimum;
  memcpy(&minimum, s->config + 4, 4);
  nt_put64(out + LI_ID, (uint64_t)(s - sessions));
  nt_put64(out + LI_TIME, s->started);
  user_write(self->mm, out + LI_GUID, s->guid, 16);
  nt_put32(out + LI_CLOCK, s->clock);
  user_write(self->mm, out + LI_CONFIG, s->config, sizeof s->config);
  nt_put32(out + LI_BUFFERS, minimum);
  nt_put32(out + LI_FREE, minimum);
  if (code != ETW_START) {
    put_name(out + LI_NAME, s->name);
    put_name(out + LI_FILE, s->file);
  }
  if (len) nt_put32(len, LI_SIZE);
  if (code == ETW_STOP) {
    s->used = 0;
    disconnect((int)(s - sessions));
    for (etw_enable **p = &enables, *e; (e = *p);)
      if (e->session == s - sessions) { *p = e->next; free(e); } else p = &e->next;
  }
  return 0;
}

// ETW_ENABLE_NOTIFICATION_PACKET: a notification's header, then the TRACE_ENABLE_INFO
enum { EN_TYPE = 0, EN_SIZE = 4, EN_REPLIES = 0x14, EN_GUID = 0x28, EN_INFO = 0x48, EN_BYTES = 0x78 };

// ---- a process's registrations, and what is still to be told it of them: its event is set (ntdll gives one as
// it starts), and it asks for the notifications one after another
typedef struct etw_reg {
  struct etw_reg *next;
  struct nt_task *nt;
  uint8_t guid[16];
  uint32_t type, index;
} etw_reg;
static etw_reg *regs;
typedef struct etw_note {
  struct etw_note *next;
  struct nt_task *nt;
  uint8_t packet[EN_BYTES];
} etw_note;
static etw_note *notes;
typedef struct etw_event {
  struct etw_event *next;
  struct nt_task *nt;
  nt_sync *event;
} etw_event;
static etw_event *events;

static void tell(struct nt_task *nt) {
  for (etw_event *e = events; e; e = e->next)
    if (e->nt == nt) { e->event->signaled = 1; nt_signaled(e->event); }
}

static void notify(const uint8_t *packet) {
  for (etw_reg *r = regs; r; r = r->next) {
    if (memcmp(r->guid, packet + EN_GUID, 16)) continue;
    etw_note *n = calloc(1, sizeof *n), **p = &notes;
    if (!n) return;
    n->nt = r->nt;
    memcpy(n->packet, packet, EN_BYTES);
    n->packet[0x0c] = 0;
    memcpy(n->packet, &r->type, 4);
    memset(n->packet + 0x14, 0, 12);
    memcpy(n->packet + 0x18, &(uint64_t){r->index}, 8);  // which of its registrations it is of
    while (*p) p = &(*p)->next;
    *p = n;
    tell(r->nt);
  }
}

static uint32_t next_note(uint64_t out, uint32_t nout, uint64_t len) {
  for (etw_note **p = &notes, *n; (n = *p); p = &n->next) {
    if (n->nt != self->nt) continue;
    if (len) nt_put32(len, EN_BYTES);
    if (nout < EN_BYTES) return 0xc0000023u;  // STATUS_BUFFER_TOO_SMALL
    user_write(self->mm, out, n->packet, EN_BYTES);
    *p = n->next;
    free(n);
    for (n = *p; n; n = n->next)  // (it asks for one each time its event is set)
      if (n->nt == self->nt) { tell(self->nt); break; }
    return 0;
  }
  if (len) nt_put32(len, 0);
  return 0x8000001au;  // STATUS_NO_MORE_ENTRIES
}

// what all the sessions together ask of a provider, as its process is told it (a TRACE_ENABLE_INFO): 0 for nothing
enum { IN_LEVEL = 4, IN_PROPERTY = 8, IN_ANY = 0x10, IN_ALL = 0x18, IN_SIZE = 0x20 };
enum { IGNORE_KEYWORD_0 = 0x10, ENABLE_KEYWORD_0 = 0x40 };  // EVENT_ENABLE_PROPERTY_ (events with no keyword)
static int asked(const uint8_t *guid, uint8_t *info) {
  int n = 0;
  uint64_t any = 0, all = ~0ull, v;
  uint32_t property = 0, q;
  uint8_t level = 0;
  for (etw_enable *e = enables; e; e = e->next) {
    if (memcmp(e->guid, guid, 16)) continue;
    if (!n++) memcpy(info, e->info, IN_SIZE);
    if (e->info[IN_LEVEL] > level) level = e->info[IN_LEVEL];
    memcpy(&v, e->info + IN_ANY, 8), any |= v;
    memcpy(&v, e->info + IN_ALL, 8), all &= v;
    memcpy(&q, e->info + IN_PROPERTY, 4);
    property |= q & IGNORE_KEYWORD_0 ? q & ~IGNORE_KEYWORD_0 : q | ENABLE_KEYWORD_0;
  }
  if (!n) return 0;
  info[IN_LEVEL] = level;
  memcpy(info + IN_PROPERTY, &property, 4);
  memcpy(info + IN_ANY, &any, 8);
  memcpy(info + IN_ALL, &all, 8);
  return n;
}

static uint32_t provider_enable(uint64_t in, uint32_t nin, uint64_t out, uint32_t nout, uint64_t len) {
  uint8_t b[EN_BYTES];
  if (nin < EN_BYTES || nout < EN_INFO) return NT_INVALID;
  if (user_read(self->mm, in, b, sizeof b)) return NT_FAULT;
  uint32_t on;
  uint16_t id;
  memcpy(&on, b + EN_INFO, 4);
  memcpy(&id, b + EN_INFO + 6, 2);
  if (!id || id >= ETW_SESSIONS || !sessions[id].used) return ETW_NO_SESSION;
  etw_enable **p = &enables;
  while (*p && ((*p)->session != id || memcmp((*p)->guid, b + EN_GUID, 16))) p = &(*p)->next;
  if (on == 1) {
    if (!*p) {
      if (!(*p = calloc(1, sizeof **p))) return NT_NOMEM;
      memcpy((*p)->guid, b + EN_GUID, 16);
      (*p)->session = id;
    }
    uint8_t *info = b + EN_INFO;  // (level 0: every level; no keywords: every keyword)
    static const uint8_t none[8];
    if (!info[4]) info[4] = 0xff;
    if (!memcmp(info + 0x10, none, 8)) memset(info + 0x10, 0xff, 8);
    memcpy((*p)->info, info, sizeof (*p)->info);
  } else if (!on && *p) {
    etw_enable *e = *p;
    *p = e->next;
    free(e);
  }
  if (on <= 1) {
    if (!asked(b + EN_GUID, b + EN_INFO)) memset(b + EN_INFO + IN_LEVEL + 4, 0, IN_SIZE - IN_LEVEL - 4);
    notify(b);
  }
  memset(b + EN_REPLIES, 0, 4);
  user_write(self->mm, out, b, EN_INFO);
  if (len) nt_put32(len, EN_INFO);
  return 0;
}

// a provider's registration: its id, its kind and index, a handle for it, and what is asked of it already
enum { RG_TYPE = 0x10, RG_HANDLE = 0x18, RG_REPLY = 0x28, RG_BYTES = 0xa0 };
static uint32_t provider_register(uint64_t in, uint32_t nin, uint64_t out, uint32_t nout, uint64_t len) {
  uint8_t b[RG_BYTES];
  if (nin < RG_BYTES || nout < RG_BYTES) return NT_INVALID;
  if (user_read(self->mm, in, b, sizeof b)) return NT_FAULT;
  etw_reg *reg = calloc(1, sizeof *reg);
  uint64_t h = reg ? nt_new(NT_OBJ, "EtwRegistration", -1) : 0;
  if (!h) { free(reg); return NT_NOMEM; }
  memcpy(reg->guid, b, 16);
  memcpy(&reg->type, b + RG_TYPE, 4);
  memcpy(&reg->index, b + RG_TYPE + 4, 4);
  reg->nt = self->nt;
  reg->next = regs;
  regs = nt_get(h)->data = reg;
  memcpy(b + RG_HANDLE, &h, 8);
  uint8_t *r = b + RG_REPLY, *info = r + EN_INFO;
  memset(r, 0, EN_BYTES);
  if (asked(b, info)) {
    memcpy(r + EN_TYPE, b + RG_TYPE, 4);
    memcpy(r + EN_SIZE, &(uint32_t){EN_BYTES}, 4);
    memcpy(r + EN_GUID, b, 16);
  }
  user_write(self->mm, out, b, sizeof b);
  if (len) nt_put32(len, sizeof b);
  return 0;
}

// ---- a session's events: kept as they are written, and given to its real-time consumer (OpenTrace) in buffers
//
// The consumer has memory reserved for the buffers in its own process, a bitmap of its pages in use, a list the
// buffers are put on, a count of them, and an event set as there are some; it takes the list, and clears a
// buffer's pages' bits as it is done with it. Both sides change these words, so a flush waits until the consumer
// has given all of the last one's back: then nothing of them is its to change.
typedef struct etw_consumer {
  int used;
  struct nt_task *nt;
  mm_t *mm;
  uint64_t base, bytes, bitmap, count, list;
  nt_sync *event, *gone;  // some buffers there; the consumer let go
  uint8_t *held;  // the events not given yet, one after another, each padded to 8 bytes
  size_t nheld, room;
  uint64_t sequence, due;  // the buffers given; when the held ones are flushed
} etw_consumer;
static etw_consumer consumers[ETW_SESSIONS];  // a session's, by its id

enum { CN_SESSION = 0, CN_BYTES = 4, CN_BASE = 8, CN_BITMAP = 0x10, CN_DISCONNECT = 0x18, CN_EVENT = 0x20, CN_LIST = 0x28,
       CN_COUNT = 0x30, CN_HANDLE = 0x48, CN_SIZE = 0x60 };
#define ETW_PAGE 0x1000u
#define ETW_BUFFER 0x48u  // WMI_BUFFER_HEADER
#define BH_LINK 0x20u  // its link in the list: what the list points to
#define ETW_HELD (4u << 20)

static uint32_t session_u32(int id, int at) {
  uint32_t v;
  memcpy(&v, sessions[id].config + at - LI_CONFIG, 4);
  return v;
}

static uint64_t etw_clock(int id) { return sessions[id].clock == 1 ? nt_interrupt_time() : nt_system_time(); }

// what is held, as far as it goes, into the consumer's memory
static void flush(int id) {
  etw_consumer *c = &consumers[id];
  uint64_t head = 1, used = 0;
  uint32_t size = session_u32(id, LI_CONFIG) * 1024, count = 1;
  if (size > c->bytes || size < ETW_PAGE) size = (uint32_t)c->bytes;
  if (user_read(c->mm, c->list, &head, 8) || head) return;
  if (user_read(c->mm, c->bitmap, &used, c->bytes / ETW_PAGE > 32 ? 8 : 4) || used) return;
  if (user_read(c->mm, c->count, &count, 4)) return;
  uint8_t *b = malloc(size);
  size_t at = 0;
  uint32_t made = 0;
  if (!b) return;
  // the events' buffers, then an empty one which says that all written up to now has been given: the consumer
  // keeps the events, to give them in the order of their time, until it has that
  int marked = 0;
  for (uint64_t to = 0; !marked && to + size <= c->bytes && to / ETW_PAGE + size / ETW_PAGE <= 64; to += size) {
    uint32_t n = ETW_BUFFER;
    marked = at == c->nheld || (made && to + 2 * size > c->bytes);
    while (!marked && at < c->nheld) {
      uint16_t l;
      memcpy(&l, c->held + at, 2);
      uint32_t pad = (l + 7u) & ~7u;
      if (n + pad > size) break;
      memcpy(b + n, c->held + at, pad);
      n += pad, at += pad;
    }
    memset(b + n, 0xff, size - n);
    memset(b, 0, ETW_BUFFER);
    memcpy(b, &size, 4);
    for (int f = 4; f <= 8; f += 4) memcpy(b + f, &n, 4);  // SavedOffset, CurrentOffset
    memcpy(b + 0x10, &(uint64_t){etw_clock(id)}, 8);
    memcpy(b + 0x18, &c->sequence, 8);
    c->sequence++;
    memcpy(b + BH_LINK, &head, 8);
    memcpy(b + 0x2a, &(uint16_t){(uint16_t)id}, 2);
    b[0x2c] = 3;  // EtwBufferStateFlush
    memcpy(b + 0x30, &n, 4);
    if (marked) b[0x34] = 1, b[0x36] = 6;  // ETW_BUFFER_FLAG_FLUSH_MARKER, ETW_BUFFER_TYPE_EMPTY_MARKER
    if (user_write(c->mm, c->base + to, b, size)) break;
    used |= 1ull << to / ETW_PAGE;  // (its first page's stands for it)
    head = c->base + to + BH_LINK;
    made++;
  }
  free(b);
  if (!made) return;
  count += made;
  memmove(c->held, c->held + at, c->nheld -= at);
  user_write(c->mm, c->bitmap, &used, c->bytes / ETW_PAGE > 32 ? 8 : 4);
  user_write(c->mm, c->count, &count, 4);
  user_write(c->mm, c->list, &head, 8);
  if (c->event) { c->event->signaled = 1; nt_signaled(c->event); }
}

static pthread_cond_t held_cond = PTHREAD_COND_INITIALIZER;
static void *flusher(void *arg) {
  (void)arg;
  for (;;) {
    int any = 0;
    nt_lock();
    for (int i = 1; i < ETW_SESSIONS; i++) {
      etw_consumer *c = &consumers[i];
      if (!c->used || !c->nheld) continue;
      any = 1;
      if (nt_now_ms() >= c->due) flush(i);
    }
    nt_unlock();
    if (any) usleep(20000);
    else {
      static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
      pthread_mutex_lock(&m);
      pthread_cond_timedwait_relative_np(&held_cond, &m, &(struct timespec){0, 200000000});
      pthread_mutex_unlock(&m);
    }
  }
  return NULL;
}

static uint32_t consumer_connect(uint64_t in, uint32_t nin, uint64_t out, uint32_t nout, uint64_t len) {
  uint8_t b[CN_SIZE];
  if (nin < CN_SIZE || nout < CN_SIZE) return NT_INVALID;
  if (user_read(self->mm, in, b, sizeof b)) return NT_FAULT;
  uint32_t id, bytes;
  uint64_t ev, gone;
  memcpy(&id, b, 4);
  memcpy(&bytes, b + CN_BYTES, 4);
  memcpy(&ev, b + CN_EVENT, 8);
  memcpy(&gone, b + CN_DISCONNECT, 8);
  if (!id || id >= ETW_SESSIONS || !sessions[id].used) return ETW_NO_SESSION;
  etw_consumer *c = &consumers[id];
  if (c->used) return 0xc0000022u;  // (one consumer a session)
  nt_handle *e = nt_get(ev), *g = nt_get(gone);
  if (!e || !e->sync || !g || !g->sync) return NT_BAD_HANDLE;
  uint64_t h = nt_new(NT_OBJ, "EtwConsumer", -1);
  if (!h) return NT_NOMEM;
  memset(c, 0, sizeof *c);
  *c = (etw_consumer){.used = 1, .nt = self->nt, .mm = self->mm, .bytes = bytes, .event = e->sync, .gone = g->sync};
  c->event->refs++, c->gone->refs++;
  memcpy(&c->base, b + CN_BASE, 8);
  memcpy(&c->bitmap, b + CN_BITMAP, 8);
  memcpy(&c->count, b + CN_COUNT, 8);
  memcpy(&c->list, b + CN_LIST, 8);
  nt_get(h)->key = id;
  memcpy(b + CN_HANDLE, &h, 8);
  user_write(self->mm, out, b, sizeof b);
  if (len) nt_put32(len, sizeof b);
  static pthread_t th;
  if (!th) pthread_create(&th, NULL, flusher, NULL);
  return 0;
}

// a session's consumer let go, and told so (its ProcessTrace returns)
static void disconnect(int id) {
  etw_consumer *c = &consumers[id];
  if (!c->used) return;
  if (c->event) nt_sync_put(c->event);
  if (c->gone) { c->gone->signaled = 1; nt_signaled(c->gone); nt_sync_put(c->gone); }
  free(c->held);
  memset(c, 0, sizeof *c);
}

// a consumer's handle closed, or its process ended (nt_close): the session keeps nothing for it any more
void nt_etw_closed(nt_handle *o) {
  if (o->kind != NT_OBJ) return;
  if (!strcmp(o->path, "EtwRegistration")) {
    for (etw_reg **p = &regs; *p; p = &(*p)->next)
      if (*p == o->data) { etw_reg *r = *p; *p = r->next; free(r); break; }
    return;
  }
  if (strcmp(o->path, "EtwConsumer")) return;
  disconnect((int)o->key);
}

// a process ended: nothing is told it any more
void nt_etw_drop(struct nt_task *nt) {
  for (int i = 1; i < ETW_SESSIONS; i++) if (consumers[i].used && consumers[i].nt == nt) disconnect(i);
  for (etw_reg **p = &regs, *r; (r = *p);) if (r->nt == nt) { *p = r->next; free(r); } else p = &r->next;
  for (etw_note **p = &notes, *n; (n = *p);) if (n->nt == nt) { *p = n->next; free(n); } else p = &n->next;
  for (etw_event **p = &events, *e; (e = *p);)
    if (e->nt == nt) { *p = e->next; nt_sync_put(e->event); free(e); } else p = &e->next;
}

static int asked_for(const etw_enable *e, const uint8_t *guid, uint8_t level, uint64_t keyword) {
  uint64_t any, all;
  if (memcmp(e->guid, guid, 16)) return 0;
  memcpy(&any, e->info + IN_ANY, 8);
  memcpy(&all, e->info + IN_ALL, 8);
  if (level > e->info[IN_LEVEL]) return 0;
  if (!keyword) return !(e->info[IN_PROPERTY] & IGNORE_KEYWORD_0);
  return (!any || (keyword & any)) && (keyword & all) == all;
}

// NtTraceEvent(handle, flags, size, fields): EventWrite's. The provider is the registration's; one written with
// no registration has its id where the handle would be. The fields are an EVENT_HEADER with the event's
// descriptor, then the count of its data's pieces and where they are
enum { TE_EVENT = 0x300, TE_UNREGISTERED = 0x400, EH_SIZE = 0x50, EH_DESC = 0x28, FL_COUNT = 0x54, FL_DATA = 0x58, FL_SIZE = 0x60 };
uint32_t nt_trace_event(uint64_t *a) {
  uint8_t f[FL_SIZE], guid[16];
  if ((a[1] & TE_EVENT) != TE_EVENT || (uint32_t)a[2] < FL_SIZE) return 0;  // (a classic provider's: not kept)
  if (user_read(self->mm, a[3], f, sizeof f)) return NT_FAULT;
  if (a[1] & TE_UNREGISTERED) {
    if (user_read(self->mm, a[0], guid, 16)) return NT_FAULT;
  } else {
    nt_handle *o = nt_get(a[0]);
    if (!o || strcmp(o->path, "EtwRegistration")) return 0;  // (lsass's, the security log's)
    memcpy(guid, ((etw_reg *)o->data)->guid, 16);
  }
  uint64_t keyword, data;
  uint32_t pieces;
  memcpy(&keyword, f + EH_DESC + 8, 8);
  memcpy(&pieces, f + FL_COUNT, 4);
  memcpy(&data, f + FL_DATA, 8);
  if (pieces > 128) return NT_INVALID;
  for (etw_enable *e = enables; e; e = e->next) {
    etw_consumer *c = &consumers[e->session];
    if (!c->used || !asked_for(e, guid, f[EH_DESC + 4], keyword)) continue;
    uint32_t size = session_u32(e->session, LI_CONFIG) * 1024, n = EH_SIZE;
    static uint8_t ev[0x10000];
    for (uint32_t i = 0; i < pieces; i++) {
      uint64_t at = nt_u64(data + 16 * i);
      uint32_t l = nt_u32(data + 16 * i + 8);
      if (l > sizeof ev - 8 - n || n + l + ETW_BUFFER > size) return 0x80000005u;  // STATUS_BUFFER_OVERFLOW
      if (l && user_read(self->mm, at, ev + n, l)) return NT_FAULT;
      n += l;
    }
    memcpy(ev, f, EH_SIZE);
    memcpy(ev, (uint16_t[]){(uint16_t)n, 0xc013, 0x40, 0}, 8);  // the size, a 64-bit EVENT_HEADER, its flags
    memcpy(ev + 8, (uint32_t[]){(uint32_t)self->tid, (uint32_t)self->nt->pid}, 8);
    memcpy(ev + 0x10, &(uint64_t){etw_clock(e->session)}, 8);
    memcpy(ev + 0x18, guid, 16);
    uint32_t pad = (n + 7u) & ~7u;
    memset(ev + n, 0, pad - n);
    if (c->nheld + pad > ETW_HELD) continue;  // lost
    if (c->nheld + pad > c->room) {
      size_t room = (c->nheld + pad) * 2;
      uint8_t *more = realloc(c->held, room);
      if (!more) continue;
      c->held = more, c->room = room;
    }
    memcpy(c->held + c->nheld, ev, pad);
    if (!c->nheld) {  // flushed after its session's time: in ms with EVENT_TRACE_USE_MS_FLUSH_TIMER, else in s
      uint32_t after = session_u32(e->session, LI_FLUSH);
      if (!(session_u32(e->session, LI_MODE) & 0x10)) after = after ? after * 1000 : 1000;
      c->due = nt_now_ms() + (after > 1000 ? 1000 : after);
      pthread_cond_signal(&held_cond);
    }
    c->nheld += pad;
  }
  return 0;
}

// NtTraceControl(code, in, its size, out, its size, the size written)
uint32_t nt_trace_control(uint64_t *a) {
  uint32_t code = (uint32_t)a[0], nin = (uint32_t)a[2], nout = (uint32_t)a[4];
  uint64_t in = a[1], out = a[3], len = a[5];
  if (code >= ETW_START && code <= ETW_FLUSH) {
    autologgers();
    return session_control(code, in, nin, out, nout, len);
  }
  switch (code) {
    case ETW_REGISTER: return provider_register(in, nin, out, nout, len);
    case ETW_ENABLE: return provider_enable(in, nin, out, nout, len);
    case ETW_NEXT: return next_note(out, nout, len);
    case ETW_CONNECT: return consumer_connect(in, nin, out, nout, len);
    case ETW_DISCONNECT: {
      nt_handle *o = nin >= 8 ? nt_get(nt_u64(in)) : NULL;
      if (!o || strcmp(o->path, "EtwConsumer")) return NT_BAD_HANDLE;
      disconnect((int)o->key);
      return 0;
    }
    case ETW_EVENT: {  // the event the process is told of its notifications by
      nt_handle *o = nin >= 4 ? nt_get(nt_u32(in)) : NULL;
      etw_event *e = o && o->sync ? calloc(1, sizeof *e) : NULL;
      if (!e) return NT_BAD_HANDLE;
      *e = (etw_event){.next = events, .nt = self->nt, .event = o->sync};
      e->event->refs++;
      events = e;
      return 0;
    }
    case ETW_TRAITS: return 0;  // (a provider's name and group, which are not kept)
    case ETW_MAXIMUM:  // how many sessions there may be
      if (nout < 4) return NT_INVALID;
      nt_put32(out, ETW_SESSIONS);
      if (len) nt_put32(len, 4);
      return 0;
  }
  NT_LOG("  NtTraceControl: code %u not handled (%u bytes in, %u out)\n", code, nin, nout);
  return 0;
}

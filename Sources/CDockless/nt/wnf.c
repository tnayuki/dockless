// The Windows Notification Facility: states by name (a 64-bit number), each with a little data and a count of its
// changes, which a process subscribes to. The service control manager and the event brokers tell each other through
// it that a trigger fired.
//
// A process gives an event (ntdll, as it first subscribes), set as something changed for it; it then takes the
// deliveries one after another till there are none. What a state's scope is (a session, a user) makes no difference
// here, but a process's: the container is one session. Its security descriptor is not kept.
#include "nt.h"

#define WNF_NAME_KEY 0x41c64e6da3bc0074ull  // what a name's fields are given out exclusive-or'd with
#define WNF_NO_MORE 0x8000001au  // STATUS_NO_MORE_ENTRIES
#define WNF_DATA 0x1000u  // a state's data, at most
#define WNF_HEADER 0x30u  // WNF_DELIVERY_DESCRIPTOR, which the data follows
enum { WNF_TEMPORARY = 3, WNF_PROCESS = 3 };  // a lifetime, a scope

typedef struct wnf_state {
  struct wnf_state *next;
  uint64_t name;
  struct nt_task *owner;  // the process a temporary one ends with, a process's scope is of
  uint32_t stamp, size, max;
  uint8_t type[16], *data;
} wnf_state;
static wnf_state *states;

typedef struct wnf_sub {
  struct wnf_sub *next;
  struct nt_task *nt;
  uint64_t name, id;
  uint32_t stamp, mask;  // the last change it was given
} wnf_sub;
static wnf_sub *subs;

typedef struct wnf_event {
  struct wnf_event *next;
  struct nt_task *nt;
  nt_sync *event;
} wnf_event;
static wnf_event *events;

static uint32_t lifetime(uint64_t name) { return (uint32_t)((name ^ WNF_NAME_KEY) >> 4) & 3; }
static uint32_t scope(uint64_t name) { return (uint32_t)((name ^ WNF_NAME_KEY) >> 6) & 15; }

static wnf_state *state_of(uint64_t name, int make) {
  int own = scope(name) == WNF_PROCESS;
  for (wnf_state *s = states; s; s = s->next)
    if (s->name == name && (!own || s->owner == self->nt)) return s;
  wnf_state *s = make ? calloc(1, sizeof *s) : NULL;
  if (!s) return NULL;
  *s = (wnf_state){.next = states, .name = name, .owner = own ? self->nt : NULL, .max = WNF_DATA};
  return states = s;
}

static void drop(wnf_state *s) {
  for (wnf_state **p = &states; *p; p = &(*p)->next)
    if (*p == s) { *p = s->next; break; }
  free(s->data);
  free(s);
}

static int due(const wnf_sub *u) {
  if (!(u->mask & 1)) return 0;
  for (wnf_state *s = states; s; s = s->next)
    if (s->name == u->name && s->stamp != u->stamp) return 1;
  return 0;
}

static void tell(struct nt_task *nt) {
  for (wnf_event *e = events; e; e = e->next)
    if (e->nt == nt) { e->event->signaled = 1; nt_signaled(e->event); }
}

// (state's name, data, size, type, scope, the stamp it must have, whether it must)
static uint32_t update(uint64_t name, uint64_t *a) {
  wnf_state *s = state_of(name, lifetime(name) != WNF_TEMPORARY);
  uint32_t n = (uint32_t)a[2];
  if (!s) return NT_MISSING;
  if (n > s->max) return NT_INVALID;
  if ((uint32_t)a[6] && s->stamp != (uint32_t)a[5]) return 0xc0000001u;  // STATUS_UNSUCCESSFUL
  uint8_t *d = n ? malloc(n) : NULL;
  if (n && !d) return NT_NOMEM;
  if (n && user_read(self->mm, a[1], d, n)) { free(d); return NT_FAULT; }
  free(s->data);
  s->data = d;
  s->size = n;
  if (a[3]) user_read(self->mm, a[3], s->type, 16);
  if (!++s->stamp) s->stamp = 1;
  for (wnf_sub *u = subs; u; u = u->next)
    if (u->name == name && (scope(name) != WNF_PROCESS || u->nt == self->nt) && due(u)) tell(u->nt);
  return 0;
}

// (state's name, type, scope, *stamp, data, *size)
static uint32_t query(uint64_t name, uint64_t *a) {
  wnf_state *s = state_of(name, 0);
  if (!s && lifetime(name) == WNF_TEMPORARY) return NT_MISSING;
  uint32_t room = nt_u32(a[5]), n = s ? s->size : 0;
  nt_put32(a[3], s ? s->stamp : 0);
  nt_put32(a[5], n);
  if (n > room) return 0xc0000023u;  // STATUS_BUFFER_TOO_SMALL
  return n && user_write(self->mm, a[4], s->data, n) ? NT_FAULT : 0;
}

// (the last delivery's state's name, its subscription, its events, how it went, where to put the next, its size).
// The last was marked given as it was handed out; one to be tried again (STATUS_RETRY) is made due once more
static uint32_t next_delivery(uint64_t *a) {
  if (a[0] && a[1] && (uint32_t)a[3] == 0xc000022du)
    for (wnf_sub *u = subs; u; u = u->next)
      if (u->nt == self->nt && u->id == nt_u64(a[1])) u->stamp--;
  if (!(uint32_t)a[5]) return 0;
  if ((uint32_t)a[5] < WNF_HEADER + WNF_DATA) return NT_INVALID;
  for (wnf_sub *u = subs; u; u = u->next) {
    if (u->nt != self->nt || !due(u)) continue;
    wnf_state *s = state_of(u->name, 0);
    if (!s) continue;
    uint8_t d[WNF_HEADER] = {0};
    memcpy(d, &u->id, 8);
    memcpy(d + 8, &s->name, 8);
    memcpy(d + 0x10, (uint32_t[]){s->stamp, s->size, 1}, 12);
    memcpy(d + 0x1c, s->type, 16);
    memcpy(d + 0x2c, &(uint32_t){WNF_HEADER}, 4);
    if (user_write(self->mm, a[4], d, sizeof d) || (s->size && user_write(self->mm, a[4] + WNF_HEADER, s->data, s->size))) return NT_FAULT;
    u->stamp = s->stamp;
    return 0;
  }
  return WNF_NO_MORE;
}

uint32_t nt_wnf(const char *call, uint64_t *a) {
  static uint64_t unique = 1, ids = 1;
  if (!strcmp(call, "NtSetWnfProcessNotificationEvent")) {
    nt_handle *o = nt_get(a[0]);
    wnf_event *e = o && o->sync ? calloc(1, sizeof *e) : NULL;
    if (!e) return NT_BAD_HANDLE;
    *e = (wnf_event){.next = events, .nt = self->nt, .event = o->sync};
    e->event->refs++;
    events = e;
    return 0;
  }
  if (!strcmp(call, "NtGetCompleteWnfStateSubscription")) return next_delivery(a);
  if (!strcmp(call, "NtCreateWnfStateName")) {  // (*name, lifetime, scope, whether its data lasts, type, size, security)
    uint32_t life = (uint32_t)a[1], sc = (uint32_t)a[2], max = (uint32_t)a[5];
    if (!life || life > 3 || sc > 4 || max > WNF_DATA) return NT_INVALID;
    uint64_t name = (1 | life << 4 | sc << 6 | (uint64_t)(a[3] & 1) << 10 | unique++ << 11) ^ WNF_NAME_KEY;
    wnf_state *s = state_of(name, 1);
    if (!s) return NT_NOMEM;
    s->owner = life == WNF_TEMPORARY || sc == WNF_PROCESS ? self->nt : NULL;
    s->max = max;
    return user_write(self->mm, a[0], &name, 8) ? NT_FAULT : 0;
  }
  uint64_t name;  // the rest name a state first
  if (user_read(self->mm, a[0], &name, 8)) return NT_FAULT;
  if (!strcmp(call, "NtUpdateWnfStateData")) return update(name, a);
  if (!strcmp(call, "NtQueryWnfStateData")) return query(name, a);
  if (!strcmp(call, "NtDeleteWnfStateData") || !strcmp(call, "NtDeleteWnfStateName")) {
    wnf_state *s = state_of(name, 0);
    if (!s) return lifetime(name) == WNF_TEMPORARY ? NT_MISSING : 0;
    if (!strcmp(call, "NtDeleteWnfStateName")) drop(s);
    else { free(s->data); s->data = NULL; s->size = 0; }
    return 0;
  }
  if (!strcmp(call, "NtQueryWnfStateNameInformation")) {  // (name, what, scope, *yes, its size)
    uint32_t yes = 0;
    if ((uint32_t)a[4] < 4 || a[1] > 2) return NT_INVALID;
    if (a[1] == 0) yes = lifetime(name) != WNF_TEMPORARY || state_of(name, 0);
    else if (a[1] == 1) { for (wnf_sub *u = subs; u; u = u->next) yes |= u->name == name; }
    else { yes = 1; for (wnf_sub *u = subs; u; u = u->next) if (u->name == name && due(u)) yes = 0; }
    nt_put32(a[3], yes);
    return 0;
  }
  if (!strcmp(call, "NtSubscribeWnfStateChange")) {  // (name, the last change seen, events, *id)
    if (lifetime(name) == WNF_TEMPORARY && !state_of(name, 0)) return NT_MISSING;
    wnf_sub *u = subs;
    while (u && (u->nt != self->nt || u->name != name)) u = u->next;
    if (!u) {
      if (!(u = calloc(1, sizeof *u))) return NT_NOMEM;
      *u = (wnf_sub){.next = subs, .nt = self->nt, .name = name, .id = ids++};
      subs = u;
    }
    u->stamp = (uint32_t)a[1];
    u->mask = (uint32_t)a[2];
    if (a[3]) nt_put64(a[3], u->id);
    if (due(u)) tell(self->nt);
    return 0;
  }
  if (!strcmp(call, "NtUnsubscribeWnfStateChange")) {
    for (wnf_sub **p = &subs, *u; (u = *p); p = &u->next)
      if (u->nt == self->nt && u->name == name) { *p = u->next; free(u); return 0; }
    return NT_MISSING;
  }
  return NT_UNIMPLEMENTED;
}

// a process ended: its subscriptions, its temporary names
void nt_wnf_drop(struct nt_task *nt) {
  for (wnf_sub **p = &subs, *u; (u = *p);) if (u->nt == nt) { *p = u->next; free(u); } else p = &u->next;
  for (wnf_event **p = &events, *e; (e = *p);)
    if (e->nt == nt) { *p = e->next; nt_sync_put(e->event); free(e); } else p = &e->next;
  for (wnf_state *s = states, *next; s; s = next) { next = s->next; if (s->owner == nt) drop(s); }
}

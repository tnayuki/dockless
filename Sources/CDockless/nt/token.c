// The process's token: the image's container user (ContainerUser, S-1-5-93-2-2, as a Windows container's
// processes run), a standard user at medium integrity, in session 1.
#include "nt.h"

#define TOO_SMALL 0xc0000023u

static const uint8_t user_sid[] = {1, 3, 0, 0, 0, 0, 0, 5, 93, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0};
static const uint8_t everyone[] = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
static const uint8_t authenticated[] = {1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0};
static const uint8_t users[] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0};
static const uint8_t logon[] = {1, 3, 0, 0, 0, 0, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0, 0xe8, 3, 0, 0};
static const uint8_t medium[] = {1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0};
// LocalSystem's (the services' processes, nt->system): its SID, the Administrators group, system integrity
static const uint8_t system_sid[] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
static const uint8_t admins[] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0};
static const uint8_t system_level[] = {1, 1, 0, 0, 0, 0, 0, 16, 0, 0x40, 0, 0};
#define SYS (self->nt->system)
#define USER_SID (SYS ? system_sid : user_sid)
#define USER_LEN (SYS ? (uint32_t)sizeof system_sid : (uint32_t)sizeof user_sid)

// an answer built at b: fixed part, then the SIDs it points to
typedef struct { uint8_t m[4096]; uint32_t n; uint64_t b; } out_t;
static void u32le(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put(out_t *o, uint32_t at, const void *v, uint32_t n) { memcpy(o->m + at, v, n); }
static void u32(out_t *o, uint32_t at, uint32_t v) { put(o, at, &v, 4); }
static void ptr(out_t *o, uint32_t at, uint32_t to) { uint64_t p = o->b + to; put(o, at, &p, 8); }
static uint32_t sid(out_t *o, const uint8_t *s, uint32_t n) { uint32_t at = o->n; put(o, at, s, n); o->n += n; return at; }

static uint32_t nt_u32le(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static uint32_t done(out_t *o, uint32_t len, uint64_t rl) {
  nt_put32(rl, o->n);
  if (len < o->n) return TOO_SMALL;
  return user_write(self->mm, o->b, o->m, o->n) ? NT_FAULT : 0;
}

static uint32_t sid_and_attributes(out_t *o, const uint8_t *s, uint32_t n, uint32_t attr) {
  o->n = 16;
  ptr(o, 0, sid(o, s, n));
  u32(o, 8, attr);
  return 0;
}

// a token lsass made (NtCreateToken[Ex], a logon's): its user and groups as asked for, which the SCM looks in
// (a service's SID in the token of the process it would join). A handle's token is its index here, 1 up
typedef struct {
  uint8_t user[68];
  uint32_t user_len, count, len;
  uint8_t groups[2048];  // each: attributes (4 bytes), SID length (4), the SID
} made_t;
static made_t *made[64];
static uint32_t nmade;

static uint32_t sid_at(uint64_t p, uint8_t *to, uint32_t room) {
  uint8_t h[8];
  if (!p || user_read(self->mm, p, h, 8)) return 0;
  uint32_t n = 8 + 4u * h[1];
  if (h[1] > 15 || n > room || user_read(self->mm, p, to, n)) return 0;
  return n;
}

static uint32_t make(uint64_t user, uint64_t groups) {
  if (nmade == sizeof made / sizeof *made) return 0;
  made_t *t = calloc(1, sizeof *t);
  if (!t) return 0;
  t->user_len = sid_at(nt_u64(user), t->user, sizeof t->user);
  uint32_t count = groups ? nt_u32(groups) : 0;
  for (uint32_t i = 0; i < count && i < 64; i++) {
    uint64_t e = groups + 8 + 16 * i;
    if (t->len + 8 + 68 > sizeof t->groups) break;
    uint32_t n = sid_at(nt_u64(e), t->groups + t->len + 8, 68);
    if (!n) continue;
    uint32_t attr = nt_u32(e + 8);
    memcpy(t->groups + t->len, &attr, 4);
    memcpy(t->groups + t->len + 4, &n, 4);
    t->len += 8 + n;
    t->count++;
  }
  made[nmade++] = t;
  return nmade;
}

static uint32_t query(const made_t *t, const nt_handle *h, uint32_t cls, uint64_t b, uint32_t len, uint64_t rl) {
  out_t o = {.b = b};
  if (t && t->user_len && cls == 1) {
    sid_and_attributes(&o, t->user, t->user_len, 0);
    return done(&o, len, rl);
  }
  if (t && (cls == 2 || cls == 28)) {  // TokenGroups, TokenLogonSid (the group marked SE_GROUP_LOGON_ID)
    uint32_t count = 0;
    for (uint32_t at = 0; at < t->len; at += 8 + nt_u32le(t->groups + at + 4))
      if (cls == 2 || (nt_u32le(t->groups + at) & 0xc0000000u) == 0xc0000000u) count++;
    u32(&o, 0, count);
    o.n = 8 + 16 * count;
    uint32_t i = 0;
    for (uint32_t at = 0; at < t->len; at += 8 + nt_u32le(t->groups + at + 4)) {
      uint32_t attr = nt_u32le(t->groups + at), n = nt_u32le(t->groups + at + 4);
      if (cls == 28 && (attr & 0xc0000000u) != 0xc0000000u) continue;
      ptr(&o, 8 + 16 * i, sid(&o, t->groups + at + 8, n));
      u32(&o, 16 + 16 * i, attr);
      i++;
    }
    return done(&o, len, rl);
  }
  switch (cls) {
    case 1: sid_and_attributes(&o, USER_SID, USER_LEN, 0); break;  // TokenUser
    case 4: case 5: o.n = 8; ptr(&o, 0, sid(&o, USER_SID, USER_LEN)); break;  // TokenOwner, TokenPrimaryGroup
    case 6: o.n = 8; break;  // TokenDefaultDacl: none
    case 25:  // TokenIntegrityLevel
      if (SYS) sid_and_attributes(&o, system_level, sizeof system_level, 0x60);
      else sid_and_attributes(&o, medium, sizeof medium, 0x60);
      break;
    case 2: case 28: {  // TokenGroups, TokenLogonSid
      const uint8_t *g[] = {everyone, authenticated, SYS ? admins : users, logon};
      uint32_t gl[] = {sizeof everyone, sizeof authenticated, SYS ? (uint32_t)sizeof admins : (uint32_t)sizeof users, sizeof logon};
      uint32_t attr[] = {7, 7, SYS ? 0xf : 7, 0xc0000007};
      uint32_t first = cls == 28 ? 3 : 0, count = cls == 28 ? 1 : 4;
      u32(&o, 0, count);
      o.n = 8 + 16 * count;
      for (uint32_t i = 0; i < count; i++) {
        ptr(&o, 8 + 16 * i, sid(&o, g[first + i], gl[first + i]));
        u32(&o, 16 + 16 * i, attr[first + i]);
      }
      break;
    }
    case 3: {  // TokenPrivileges: a standard user's, change notify enabled; LocalSystem's, all of them enabled
      static const uint32_t privs[] = {19, 23, 25, 33, 34};
      if (SYS) {
        u32(&o, 0, 35);  // (2, create token, to 36, delegate session user impersonate)
        for (uint32_t i = 0; i < 35; i++) {
          u32(&o, 4 + 12 * i, i + 2);
          u32(&o, 12 + 12 * i, 3);
        }
        o.n = 4 + 12 * 35;
        break;
      }
      u32(&o, 0, 5);
      for (uint32_t i = 0; i < 5; i++) {
        u32(&o, 4 + 12 * i, privs[i]);
        u32(&o, 12 + 12 * i, privs[i] == 23 ? 3 : 0);
      }
      o.n = 4 + 12 * 5;
      break;
    }
    case 7: put(&o, 0, "User32  ", 8); o.n = 16; break;  // TokenSource
    case 10: {  // TokenStatistics
      uint64_t id = 0x1234, auth = SYS ? 0x3e7 : 0x3e7 + 1000, exp = 0x7FFFFFFFFFFFFFFFull;
      put(&o, 0, &id, 8);
      put(&o, 8, &auth, 8);
      put(&o, 16, &exp, 8);
      u32(&o, 24, h && h->impersonation ? 2 : 1);  // TokenPrimary, TokenImpersonation
      u32(&o, 28, h ? h->level : 0);
      u32(&o, 0x28, 4);
      u32(&o, 0x2c, 5);
      o.n = 0x38;
      break;
    }
    case 11: o.n = 8; break;  // TokenRestrictedSids: none (count 0)
    case 17: { uint64_t sys = 0x3e7; put(&o, 0, &sys, 8); o.n = 8; break; }  // TokenOrigin: the system's logon session
    case 8: u32(&o, 0, h && h->impersonation ? 2 : 1); o.n = 4; break;  // TokenType: primary, impersonation
    case 9: u32(&o, 0, h ? h->level : 0); o.n = 4; break;               // TokenImpersonationLevel
    case 12: u32(&o, 0, SYS ? 0 : 1); o.n = 4; break;  // TokenSessionId (the services': 0)
    case 18: u32(&o, 0, 1); o.n = 4; break;  // TokenElevationType: default
    case 27: u32(&o, 0, 1); o.n = 4; break;  // TokenMandatoryPolicy: no write up
    case 20: case 21: case 23: case 24: case 26: case 29: case 42: case 43: case 46: case 47: case 48: o.n = 4; break;  // no
    case 31: case 41: o.n = 8; break;  // TokenAppContainerSid, TokenProcessTrustLevel: none
    case 44: o.n = 16; break;  // TokenBnoIsolation: no prefix, not isolated
    case 19: return 0xc000000du;  // TokenLinkedToken: none (no split token)
    default:
      NT_LOG("  NtQueryInformationToken: class %u not handled\n", cls);
      return 0xc0000003u;
  }
  return done(&o, len, rl);
}

// an object's security descriptor, self-relative: the container user as owner and group, and a DACL that lets
// everyone do everything (one container, one user: what it reaches is its own)
static uint32_t security_object(uint64_t *a) {
  uint32_t what = (uint32_t)a[1], len = (uint32_t)a[3];
  uint8_t b[128] = {1, 0};
  uint16_t control = 0x8000;  // SE_SELF_RELATIVE
  uint32_t n = 20;
  if (what & 1) { memcpy(b + n, USER_SID, USER_LEN); u32le(b + 4, n); n += USER_LEN; }
  if (what & 2) { memcpy(b + n, USER_SID, USER_LEN); u32le(b + 8, n); n += USER_LEN; }
  if (what & 4) {
    control |= 4;  // SE_DACL_PRESENT
    u32le(b + 16, n);
    uint16_t ace = (uint16_t)(8 + sizeof everyone), acl = (uint16_t)(8 + ace);
    uint8_t h[8] = {2, 0, (uint8_t)acl, (uint8_t)(acl >> 8), 1, 0, 0, 0};  // revision, size, one ACE
    memcpy(b + n, h, 8);
    uint8_t e[8] = {0, 0, (uint8_t)ace, (uint8_t)(ace >> 8), 0xff, 0x01, 0x1f, 0};  // allowed: FILE_ALL_ACCESS
    memcpy(b + n + 8, e, 8);
    memcpy(b + n + 16, everyone, sizeof everyone);
    n += acl;
  }
  memcpy(b + 2, &control, 2);
  if (a[4]) nt_put32(a[4], n);
  if (len < n) return 0xc0000023u;  // STATUS_BUFFER_TOO_SMALL
  return user_write(self->mm, a[2], b, n) ? NT_FAULT : 0;
}

uint32_t nt_token(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtQuerySecurityObject")) return security_object(a);
  if (!strcmp(name, "NtImpersonateAnonymousToken")) return 0;  // (thread): the anonymous logon's, as good as its own
  if (!strcmp(name, "NtOpenProcessToken") || !strcmp(name, "NtOpenProcessTokenEx")) {
    uint64_t h = nt_new(NT_TOKEN, NULL, -1);
    nt_put64(a[name[18] == 'E' ? 3 : 2], h);
    return h ? 0 : 0xc000009au;
  }
  if (!strcmp(name, "NtCreateToken") || !strcmp(name, "NtCreateTokenEx")) {
    // (*handle, access, attributes, type, logon id, expiry, user, groups, ...): lsass's, for a logon (the
    // services' accounts); a token like every other here, what a process started with it gets is its own
    uint64_t h = nt_new(NT_TOKEN, NULL, -1);
    if (h) nt_get(h)->token = make(a[6], a[7]);
    nt_put64(a[0], h);
    return h ? 0 : 0xc000009au;
  }
  if (!strcmp(name, "NtDuplicateToken") || !strcmp(name, "NtFilterToken")) {
    // NtFilterToken (token, flags, SIDs to disable, privileges to delete, restricting SIDs, *new): a copy, its
    // restrictions not kept (a service's restricted token: one container, one user)
    nt_handle *src = a[0] >= (uint64_t)-6 ? NULL : nt_get(a[0]);
    uint64_t whose = src && src->kind == NT_TOKEN ? src->key : 0, h = nt_new(NT_TOKEN, NULL, -1);
    if (h) nt_get(h)->key = whose, nt_get(h)->token = src && src->kind == NT_TOKEN ? src->token : 0;
    if (h && name[2] == 'F') nt_get(h)->impersonation = src ? src->impersonation : 0, nt_get(h)->level = src ? src->level : 0;
    if (h && name[2] == 'D' && (uint32_t)a[4] == 2) {  // an impersonation token: its level in the attributes' QoS
      uint64_t qos = a[2] ? nt_u64(a[2] + 0x28) : 0;
      nt_get(h)->impersonation = 1;
      nt_get(h)->level = qos ? (uint8_t)nt_u32(qos + 4) : src ? src->level : 0;
    }
    nt_put64(a[5], h);
    return h ? 0 : 0xc000009au;
  }
  int on_token = !strcmp(name, "NtQueryInformationToken") || !strcmp(name, "NtQuerySecurityAttributesToken") ||
                 !strcmp(name, "NtSetInformationToken") || !strcmp(name, "NtAdjustPrivilegesToken") || !strcmp(name, "NtAdjustGroupsToken") || !strcmp(name, "NtPrivilegeCheck");
  if (!on_token) return NT_UNIMPLEMENTED;
  const made_t *t = NULL;
  const nt_handle *h = NULL;
  if (!(a[0] >= (uint64_t)-6 && a[0] <= (uint64_t)-4)) {  // (-4, -5, -6: the process's, the thread's, the one in effect)
    nt_handle *o = nt_get(a[0]);
    if (!o || o->kind != NT_TOKEN) return NT_BAD_HANDLE;
    if (o->token && o->token <= nmade) t = made[o->token - 1];
    h = o;
  }
  if (!strcmp(name, "NtQueryInformationToken")) return query(t, h, (uint32_t)a[1], a[2], (uint32_t)a[3], a[4]);
  if (!strcmp(name, "NtQuerySecurityAttributesToken")) {  // none: a count of 0
    uint8_t z[0x18] = {1};
    nt_put32(a[5], sizeof z);
    if ((uint32_t)a[4] < sizeof z) return TOO_SMALL;
    return user_write(self->mm, a[3], z, sizeof z) ? NT_FAULT : 0;
  }
  if (!strcmp(name, "NtSetInformationToken")) return 0;
  if (!strcmp(name, "NtAdjustPrivilegesToken")) return SYS ? 0 : 0x106;  // STATUS_NOT_ALL_ASSIGNED: a standard user
  if (!strcmp(name, "NtAdjustGroupsToken")) return 0;
  if (!strcmp(name, "NtPrivilegeCheck")) {
    // (token, PRIVILEGE_SET {count, control, LUID_AND_ATTRIBUTES[]}, *result): LocalSystem's all held, each
    // marked used; a standard user's, none (its few aren't asked for this way)
    uint32_t count = nt_u32(a[1]), all = nt_u32(a[1] + 4) & 1, held = 0;
    for (uint32_t i = 0; i < count && i < 64; i++)
      if (SYS) { nt_put32(a[1] + 8 + 12 * i + 8, nt_u32(a[1] + 8 + 12 * i + 8) | 0x80000000u); held++; }
    uint8_t r = all ? held == count : held > 0;
    if (a[2]) user_write(self->mm, a[2], &r, 1);
    return 0;
  }
  return NT_UNIMPLEMENTED;
}

// http.sys's certificate bindings: HttpSetServiceConfiguration's, HttpQueryServiceConfiguration's and
// HttpDeleteServiceConfiguration's requests for SSLCertInfo and SslSniCertInfo, as httpapi.dll was seen to send
// them (netsh http add sslcert, IIS's bindings). They are kept where Windows keeps them, in the registry under
// the HTTP service's Parameters (SslBindingInfo\<address>:<port>, SslSniBindingInfo\<name>:<port>), so that an
// image's layer carries those made as it was built. What is presented for a connection (nt_ssl_binding) is
// found there as it comes (nt/http.c).
#include "nt.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#define PARAMS "\\REGISTRY\\MACHINE\\System\\ControlSet001\\Services\\HTTP\\Parameters\\"
enum { CFG_SSL = 1, CFG_SNI = 5 };  // HTTP_SERVICE_CONFIG_ID
// HTTP_SERVICE_CONFIG_SSL_PARAM's fields
enum { SP_HASHLEN = 0, SP_HASH = 8, SP_APPID = 16, SP_STORE = 32, SP_CHECK = 40, SP_FRESH = 44, SP_TIMEOUT = 48,
       SP_CTLID = 56, SP_CTLSTORE = 64, SP_FLAGS = 72, SP_SIZE = 80 };

static const char *table(uint32_t id) { return id == CFG_SNI ? PARAMS "SslSniBindingInfo" : PARAMS "SslBindingInfo"; }

static int text_of(uint64_t at, char *out, size_t n) {  // (a caller's UTF-16 string, ASCII's)
  size_t i = 0;
  for (; at && i + 1 < n; i++) {
    uint16_t ch = 0;
    if (user_read(self->mm, at + 2 * i, &ch, 2) || !ch) break;
    out[i] = ch < 128 && ch != '\\' ? (char)ch : '?';
  }
  out[i] = 0;
  return i > 0;
}

// a binding's key from a Windows SOCKADDR (and a host name, SNI's): "0.0.0.0:443", "[::]:443", "name:443"
static int key_name(uint32_t id, uint64_t sa, uint64_t host, char *out, size_t n) {
  uint8_t a[28] = {0};
  char t[INET6_ADDRSTRLEN] = "";
  if (user_read(self->mm, sa, a, sizeof a)) return -1;
  unsigned port = (unsigned)a[2] << 8 | a[3];
  if (id == CFG_SNI) {
    char name[256];
    if (!text_of(host, name, sizeof name)) return -1;
    snprintf(out, n, "%s:%u", name, port);
    return 0;
  }
  if (a[0] == 2) inet_ntop(AF_INET, a + 4, t, sizeof t);
  else if (a[0] == 23) inet_ntop(AF_INET6, a + 8, t, sizeof t);
  else return -1;
  snprintf(out, n, a[0] == 2 ? "%s:%u" : "[%s]:%u", t, port);
  return 0;
}

static void reg_text(const char *key, const char *name, uint64_t at) {
  char s[256];
  if (!text_of(at, s, sizeof s)) return;
  uint16_t w[256];
  uint32_t n = 0;
  do w[n] = (uint8_t)s[n]; while (s[n++]);
  nt_reg_set(key, name, 1, w, n * 2);
}

// {id}, the set's structure as the value: the key at its start, the parameters after it
static uint32_t set(uint32_t id, uint64_t v, uint32_t len) {
  if (len < 136 + SP_SIZE) return NT_INVALID;
  char name[300], key[600];
  if (key_name(id, v, nt_u64(v + 128), name, sizeof name)) return NT_INVALID;
  uint8_t hash[64], app[16];
  uint64_t p = v + 136;
  uint32_t hl = nt_u32(p + SP_HASHLEN);
  if (hl > sizeof hash || (hl && user_read(self->mm, nt_u64(p + SP_HASH), hash, hl)) || user_read(self->mm, p + SP_APPID, app, 16)) return NT_INVALID;
  snprintf(key, sizeof key, "%s\\%s", table(id), name);
  uint8_t c;
  if (nt_reg_read(key, "AppId", &c, 1)) return 0xc0000035u;  // STATUS_OBJECT_NAME_COLLISION
  nt_reg_make(table(id));
  nt_reg_make(key);
  nt_reg_set(key, "AppId", 3, app, 16);
  nt_reg_set(key, "SslCertHash", 3, hash, hl);
  reg_text(key, "SslCertStoreName", nt_u64(p + SP_STORE));
  reg_text(key, "DefaultSslCtlIdentifier", nt_u64(p + SP_CTLID));
  reg_text(key, "DefaultSslCtlStoreName", nt_u64(p + SP_CTLSTORE));
  nt_reg_set_dword(key, "DefaultSslCertCheckMode", nt_u32(p + SP_CHECK));
  nt_reg_set_dword(key, "DefaultSslRevocationFreshnessTime", nt_u32(p + SP_FRESH));
  nt_reg_set_dword(key, "DefaultSslRevocationUrlRetrievalTimeout", nt_u32(p + SP_TIMEOUT));
  nt_reg_set_dword(key, "DefaultFlags", nt_u32(p + SP_FLAGS));
  NT_LOG("  http: certificate bound to %s\n", name);
  return 0;
}

static uint32_t drop(uint32_t id, uint64_t v, uint32_t len) {
  if (len < 136) return NT_INVALID;
  char name[300], key[600];
  uint8_t c;
  if (key_name(id, v, nt_u64(v + 128), name, sizeof name)) return NT_INVALID;
  snprintf(key, sizeof key, "%s\\%s", table(id), name);
  if (!nt_reg_read(key, "AppId", &c, 1)) return 0xc0000034u;  // STATUS_OBJECT_NAME_NOT_FOUND
  nt_reg_delete(key);
  return 0;
}

// what goes after a query's structure, at the caller's addresses
typedef struct { uint8_t b[4096]; uint32_t n; uint64_t va; } out_t;
static uint64_t put(out_t *o, const void *d, uint32_t n) {
  o->n = (o->n + 7) & ~7u;
  if (o->n + n > sizeof o->b) return 0;
  memcpy(o->b + o->n, d, n);
  uint64_t at = o->va + o->n;
  o->n += n;
  return at;
}
static void field(out_t *o, uint32_t at, uint64_t v, uint32_t n) { memcpy(o->b + at, &v, n); }
static uint64_t put_text(out_t *o, const char *key, const char *name) {
  uint16_t w[260] = {0};
  uint32_t n = nt_reg_read(key, name, w, 512);
  return n ? put(o, w, (n < 512 ? n : 512) + 2) : 0;
}
static uint32_t dword(const char *key, const char *name) {
  uint32_t v = 0;
  nt_reg_read(key, name, &v, 4);
  return v;
}

// {id, 0 one by its key or 1 the next (its index), SOCKADDR_STORAGE, host, index}, out the public structure
// (HTTP_SERVICE_CONFIG_SSL_SET, _SNI_SET) and what its pointers point at
static uint32_t query(uint64_t in, uint32_t inlen, uint64_t out, uint32_t outlen, uint64_t *info) {
  if (inlen < 160) return NT_INVALID;
  uint32_t id = nt_u32(in);
  char name[300], key[600];
  if (nt_u32(in + 8) == 1) {
    if (!nt_reg_subkey(table(id), nt_u32(in + 0x98), name, sizeof name)) return 0x8000001au;  // STATUS_NO_MORE_ENTRIES
  } else if (key_name(id, in + 0x10, nt_u64(in + 0x90), name, sizeof name)) {
    return NT_INVALID;
  }
  snprintf(key, sizeof key, "%s\\%s", table(id), name);
  uint8_t app[16] = {0}, hash[64];
  if (!nt_reg_read(key, "AppId", app, sizeof app)) return 0xc0000034u;
  char *colon = strrchr(name, ':');
  if (!colon) return 0xc0000034u;
  uint16_t port = htons((uint16_t)atoi(colon + 1));
  *colon = 0;
  uint32_t p = id == CFG_SNI ? 136 : 8;
  out_t o = {.n = p + SP_SIZE, .va = out};
  uint8_t sa[28] = {2};  // (a SOCKADDR as Windows': AF_INET6 23)
  memcpy(sa + 2, &port, 2);
  if (id == CFG_SNI) {
    memcpy(o.b, sa, 16);
    uint16_t w[300];
    uint32_t n = 0;
    do w[n] = (uint8_t)name[n]; while (name[n++]);
    field(&o, 128, put(&o, w, n * 2), 8);
  } else if (*name == '[') {
    name[strcspn(name, "]")] = 0;
    sa[0] = 23;
    inet_pton(AF_INET6, name + 1, sa + 8);
    field(&o, 0, put(&o, sa, 28), 8);
  } else {
    inet_pton(AF_INET, name, sa + 4);
    field(&o, 0, put(&o, sa, 16), 8);
  }
  uint32_t hl = nt_reg_read(key, "SslCertHash", hash, sizeof hash);
  if (hl > sizeof hash) hl = sizeof hash;
  field(&o, p + SP_HASHLEN, hl, 4);
  if (hl) field(&o, p + SP_HASH, put(&o, hash, hl), 8);
  memcpy(o.b + p + SP_APPID, app, 16);
  field(&o, p + SP_STORE, put_text(&o, key, "SslCertStoreName"), 8);
  field(&o, p + SP_CHECK, dword(key, "DefaultSslCertCheckMode"), 4);
  field(&o, p + SP_FRESH, dword(key, "DefaultSslRevocationFreshnessTime"), 4);
  field(&o, p + SP_TIMEOUT, dword(key, "DefaultSslRevocationUrlRetrievalTimeout"), 4);
  field(&o, p + SP_CTLID, put_text(&o, key, "DefaultSslCtlIdentifier"), 8);
  field(&o, p + SP_CTLSTORE, put_text(&o, key, "DefaultSslCtlStoreName"), 8);
  field(&o, p + SP_FLAGS, dword(key, "DefaultFlags"), 4);
  *info = o.n;
  if (outlen < o.n) return 0x80000005u;  // STATUS_BUFFER_OVERFLOW: the size it needs told
  return user_write(self->mm, out, o.b, o.n) ? NT_FAULT : 0;
}

// a configuration request (0x128089 set, 0x128091 delete, 0x124086 query): NT_UNIMPLEMENTED for another kind of
// configuration, whose list is empty (netsh http show sslcert goes through the central store's and the wildcard
// names' too)
uint32_t nt_http_config(uint32_t code, uint64_t in, uint32_t inlen, uint64_t out, uint32_t outlen, uint64_t *info) {
  uint32_t id = inlen >= 4 ? nt_u32(in) : 0;
  if (id != CFG_SSL && id != CFG_SNI) return code == 0x124086 && inlen >= 12 && nt_u32(in + 8) == 1 ? 0x8000001au : NT_UNIMPLEMENTED;
  if (code == 0x124086) return query(in, inlen, out, outlen, info);
  return code == 0x128089 ? set(id, out, outlen) : drop(id, out, outlen);
}

// the binding for a connection to local, with the name its client asked for ("" none): the name's, else the
// address's, else any address's (a published port's connection comes to the loopback, whatever address it was
// bound for). 0, or -1 when no certificate is bound
int nt_ssl_binding(const struct sockaddr_storage *local, uint16_t port, const char *sni, nt_ssl_bind *b) {
  char key[600], t[INET6_ADDRSTRLEN] = "", names[5][300];
  int n = 0, v6 = local->ss_family == AF_INET6;
  if (*sni && !strchr(sni, '\\')) {
    snprintf(names[n++], sizeof names[0], "%s:%u", sni, port);
    const char *dot = strchr(sni, '.');
    if (dot) snprintf(names[n++], sizeof names[0], "*%s:%u", dot, port);
  }
  int nsni = n;
  if (v6) inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)local)->sin6_addr, t, sizeof t);
  else inet_ntop(AF_INET, &((const struct sockaddr_in *)local)->sin_addr, t, sizeof t);
  snprintf(names[n++], sizeof names[0], v6 ? "[%s]:%u" : "%s:%u", t, port);
  snprintf(names[n++], sizeof names[0], v6 ? "[::]:%u" : "0.0.0.0:%u", port);
  snprintf(names[n++], sizeof names[0], v6 ? "0.0.0.0:%u" : "[::]:%u", port);
  memset(b, 0, sizeof *b);
  *key = 0;
  for (int i = 0; i < n && !b->hash_len; i++) {
    snprintf(key, sizeof key, "%s\\%s", table(i < nsni ? CFG_SNI : CFG_SSL), names[i]);
    b->hash_len = nt_reg_read(key, "SslCertHash", b->hash, sizeof b->hash);
  }
  char other[300], end[16];
  snprintf(end, sizeof end, ":%u", port);
  for (uint32_t i = 0; !b->hash_len && nt_reg_subkey(table(CFG_SSL), i, other, sizeof other); i++) {
    size_t l = strlen(other), e = strlen(end);
    if (l < e || strcmp(other + l - e, end)) continue;
    snprintf(key, sizeof key, "%s\\%s", table(CFG_SSL), other);
    b->hash_len = nt_reg_read(key, "SslCertHash", b->hash, sizeof b->hash);
  }
  if (!b->hash_len || b->hash_len > sizeof b->hash) return -1;
  b->flags = dword(key, "DefaultFlags");
  if (!nt_reg_read(key, "SslCertStoreName", b->store, sizeof b->store - 2)) memcpy(b->store, u"MY", 6);
  return 0;
}

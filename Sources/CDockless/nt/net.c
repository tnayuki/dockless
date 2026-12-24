// The network store interface, \Device\Nsi, which winnsi.dll (and through it iphlpapi: GetAdaptersAddresses,
// the interface tables) asks about the machine's networking with IOCTLs; and DocklessDns, the device the
// guest's Winsock name provider (windows/guest/nsp.c, bin/dockless-nsp-x86_64.dll, put in the Winsock catalog
// here: nt/reg.c) looks host names up with, through the Mac's resolver. Both as zake (the arm64 Windows
// engine this layer learned from) answers them: a machine with no network interface but the loopback, whose
// names resolve as the Mac resolves them.
#include "nt.h"
#include <arpa/inet.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <netdb.h>

// a file beside the dockless executable (make windows), NULL if it is not there
static const char *beside(char path[PATH_MAX], const char *name) {
  if (!*path) {
    char exe[PATH_MAX], real[PATH_MAX];
    uint32_t n = sizeof exe;
    if (_NSGetExecutablePath(exe, &n) || !realpath(exe, real)) return NULL;
    char *slash = strrchr(real, '/');
    if (!slash) return NULL;
    *slash = 0;
    snprintf(path, PATH_MAX, "%s/%s", real, name);
  }
  return access(path, R_OK) ? NULL : path;
}
// the name provider's DLL; the TLS program (nt/http.c)
const char *nt_nsp_path(void) {
  static char path[PATH_MAX];
  return beside(path, "dockless-nsp-x86_64.dll");
}
const char *nt_tls_path(void) {
  static char path[PATH_MAX];
  return beside(path, "dockless-tls-x86_64.exe");
}

// IP interface parameters (0xf0 bytes) of the loopback, IPv4's and IPv6's, as a real Windows gives them
static const uint8_t loop4[0xf0] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4b, 0x00, 0x00, 0x00, 0x30, 0x75, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0xc0, 0x27, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x19, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
static const uint8_t loop6[0xf0] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4b, 0x00, 0x00, 0x00, 0x30, 0x75, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0xc0, 0x27, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x07, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

// done at once: the status block, and the event if one was given (h, event, apc, context, iosb, ...)
static uint32_t done(uint64_t *a, uint64_t info) {
  nt_iosb(a[4], 0, info);
  nt_handle *e = a[1] ? nt_get(a[1]) : NULL;
  nt_event_set(e, 1);
  return 0;
}

// an interface's alias and description: counted UTF-16 strings (the length in bytes, no terminator) in the
// zeroed rows
static void if_string(uint64_t at, const char *s) {
  nt_put16(at, (uint16_t)(2 * strlen(s)));
  for (unsigned i = 0; s[i]; ++i) nt_put16(at + 2 + 2 * i, (uint16_t)s[i]);
}
static void zero(uint64_t at, uint32_t n) {
  static const uint8_t z[4096];
  for (uint32_t k = 0; k < n; k += sizeof z) user_write(self->mm, at + k, z, n - k < sizeof z ? n - k : sizeof z);
}

// the loopback interface's GUID and LUID, and its row of NDIS's interface tables (object 1: GetAdaptersAddresses'
// compact view, without statistics; the others GetIfTable's): its static and dynamic parts, and those that can be
// set, each of the size its asker gives; 0 when they are not this table's
#define LOOPBACK_LUID 0x0018000000000000ull
static const uint8_t guid[16] = {0x7a, 0x61, 0x6b, 0x65, 0x6c, 0x6f, 0x6f, 0x70, 0x9b, 0x1a, 0x11, 0xd4, 0x00, 0x00, 0x00, 0x01};
static const char loopback_alias[] = "Loopback Pseudo-Interface 1";
static int interface_row(uint32_t object, uint64_t rw, uint32_t rs, uint64_t dyn, uint32_t ds, uint64_t stat, uint32_t ss) {
  uint32_t dsize = object == 1 ? 0x290 : 0xd8, ssize = object == 1 ? 0x238 : 0x258;
  if ((dyn && ds != dsize) || (stat && ss != ssize)) return 0;
  if (dyn) zero(dyn, ds);
  if (stat) zero(stat, ss);
  if (stat) {
    nt_put32(stat, 1);  // the interface index
    if_string(stat + 4, "Software Loopback Interface 1");
    nt_put32(stat + 520, 24);  // IF_TYPE_SOFTWARE_LOOPBACK
    nt_put32(stat + 524, 1);
    nt_put32(stat + 532, 1);
    user_write(self->mm, stat + 536, guid, sizeof guid);
  }
  if (object == 1 && !dyn) return 1;
  if (object == 1) {  // (a zero OperStatus would give DHCP's query no active adapter)
    nt_put32(dyn, 1);  // compartment
    if_string(dyn + 20, loopback_alias);
    nt_put32(dyn + 536, 1);  // IfOperStatusUp
    nt_put32(dyn + 544, 65536);
    nt_put32(dyn + 616, 1);  // NET_IF_ADMIN_STATUS_UP
    nt_put32(dyn + 644, 1);  // MediaConnectStateConnected
    return 1;
  }
  if (rw && rs == 0x444) {
    zero(rw, rs);
    nt_put32(rw + 16, 1);
    if_string(rw + 20, loopback_alias);
  }
  if (!dyn) return 1;
  nt_put32(dyn, 1);  // IfOperStatusUp
  nt_put32(dyn + 8, 1);  // MediaConnectStateConnected
  nt_put32(dyn + 16, 65536);
  nt_put32(dyn + 208, 1);  // compartment
  return 1;
}

// NtDeviceIoControlFile on \Device\Nsi (h, event, apc, context, iosb, code, in, in length, out, out length).
// The request block: +0x10 the module (NPI_MODULEID: length, type, GUID), +0x18 the object, +0x20 the store,
// +0x28 the key and +0x30 its size; for one parameter +0x40 the buffer and +0x48 its size (low half) and offset
// (high half). Answered as a real Windows answers the same requests (observed there by zake)
uint32_t nt_nsi_ioctl(uint64_t *a) {
  uint32_t code = (uint32_t)a[5], inlen = (uint32_t)a[7];
  uint64_t in = a[6];
  uint64_t mod = inlen >= 0x18 ? nt_u64(in + 0x10) : 0;
  uint32_t m = 0, object = inlen >= 0x20 ? nt_u32(in + 0x18) : 0;
  if (mod && user_read(self->mm, mod + 8, &m, 4)) m = 0;  // (not every request's +0x10 is one)
  NT_LOG("  nsi: ioctl %#x, %u bytes in, module %#x, object %u\n", code, inlen, m, object);
  enum { NDIS = 0xeb004a11, TCP = 0xeb004a03, IPV4 = 0xeb004a00, IPV6 = 0xeb004a01 };
  switch (code) {
    case 0x12000f:  // one row by its key: an interface's, by its LUID; the NDIS compartment's
      if (m == NDIS && object <= 1 && inlen >= 0x64 && nt_u32(in + 0x30) == 8) {
        if (nt_u64(nt_u64(in + 0x28)) != LOOPBACK_LUID) return NT_MISSING;
        uint64_t dyn = nt_u64(in + 0x48), stat = nt_u64(in + 0x58);
        if ((dyn || stat) && interface_row(object, nt_u64(in + 0x38), nt_u32(in + 0x40), dyn, nt_u32(in + 0x50), stat, nt_u32(in + 0x60)))
          return done(a, inlen);
      }
      if (m == NDIS && object == 8) {
        if (inlen >= 0x44 && nt_u64(in + 0x38) && nt_u32(in + 0x40) == 8) nt_put64(nt_u64(in + 0x38), 1);
        return done(a, inlen);
      }
      if (m == NDIS) return 0xc00000bbu;  // STATUS_NOT_SUPPORTED
      return NT_INVALID;
    case 0x120007: {  // one parameter
      if (inlen < 0x50) return NT_INVALID;
      uint64_t buf = nt_u64(in + 0x40), key = nt_u64(in + 0x28);
      uint32_t size = nt_u32(in + 0x48), off = nt_u32(in + 0x4c);
      NT_LOG("  nsi: parameter: key %u bytes, part %u, offset %#x, %u bytes\n", nt_u32(in + 0x30), nt_u32(in + 0x38), off, size);
      if (m == NDIS && object == 8 && size == 4 && buf) {  // the primary compartment
        nt_put32(buf, 1);
        return done(a, inlen);
      }
      if (m == NDIS && object == 7 && key && nt_u32(in + 0x30) == 4) {  // an interface, by its index
        if (nt_u32(key) != 1) return NT_MISSING;
        if (off == 0x654 && size == 16 && buf) {  // its GUID (the loopback's here)
          user_write(self->mm, buf, guid, 16);
          return done(a, inlen);
        }
      }
      if (m == NDIS && object == 0 && key && nt_u32(in + 0x30) == 8 && nt_u32(in + 0x38) == 2 && !off && size == 4 && buf) {
        if (nt_u64(key) != LOOPBACK_LUID) return NT_MISSING;
        nt_put32(buf, 1);
        return done(a, inlen);
      }
      if (m == NDIS && object == 0 && key && nt_u32(in + 0x30) == 8 && !nt_u32(in + 0x38) && off == 20 && size == 516 && buf) {
        if (nt_u64(key) != LOOPBACK_LUID) return NT_MISSING;  // its alias, as in its row
        zero(buf, size);
        if_string(buf, loopback_alias);
        return done(a, inlen);
      }
      if (m == NDIS && object == 11 && key && nt_u32(in + 0x30) == 16 && !off && size == 4 && buf) {
        uint8_t g[16];
        if (user_read(self->mm, key, g, 16) || memcmp(g, guid, 16)) return NT_MISSING;
        nt_put32(buf, 1);
        return done(a, inlen);
      }
      break;
    }
    case 0x12001f:  // the NSI service's, for a client's change notification: taken at once, the block as it came
      return done(a, inlen);
    case 0x12001b: {
      // the rows of a table: one interface (the loopback) and its addresses. The count at +0x68 is the
      // caller's room on entry and the rows on return
      if (inlen < 0x70) return NT_INVALID;
      uint64_t capacity = nt_u64(in + 0x68);
      if (m == TCP && object >= 3 && object <= 5) {  // the TCP tables: no connections kept here
        nt_put64(in + 0x68, 0);
        return done(a, inlen);
      }
      int ip = m == IPV4 || m == IPV6;
      int have = (m == NDIS && (object <= 1 || object == 12)) || (ip && (object == 7 || object == 10));
      nt_put64(in + 0x68, have ? 1 : 0);
      if (!have || !capacity) return done(a, inlen);
      nt_put64(in + 0x68, 0);
      uint64_t key = nt_u64(in + 0x28), rw = nt_u64(in + 0x38), dyn = nt_u64(in + 0x48), stat = nt_u64(in + 0x58);
      uint32_t ks = nt_u32(in + 0x30), rs = nt_u32(in + 0x40), ds = nt_u32(in + 0x50), ss = nt_u32(in + 0x60);
      if (m == NDIS && key && ks == 8 && dyn && stat && interface_row(object, rw, rs, dyn, ds, stat, ss)) {
        nt_put64(key, LOOPBACK_LUID);
        nt_put64(in + 0x68, 1);
      }
      if (ip && object == 7 && key && ks == 8 && rw && rs == 0xf0) {
        nt_put64(key, LOOPBACK_LUID);
        if (dyn && ds == 0x58) { zero(dyn, ds); nt_put32(dyn, 1); nt_put32(dyn + 4, 1); nt_put32(dyn + 16, 1); }  // (first its index)
        if (stat && ss == 32) zero(stat, ss);
        user_write(self->mm, rw, m == IPV4 ? loop4 : loop6, rs);
        nt_put64(in + 0x68, 1);
      }
      if (ip && object == 10 && key && ks == (m == IPV4 ? 16u : 24u)) {
        zero(key, ks);
        nt_put64(key, LOOPBACK_LUID);
        if (m == IPV4) nt_put32(key + 8, 0x0100007f);
        else { uint8_t one = 1; user_write(self->mm, key + 23, &one, 1); }
        if (rw && rs == 28) {
          zero(rw, rs);
          nt_put64(rw, UINT64_MAX);
          nt_put32(rw + 8, 2);  // well-known
          nt_put32(rw + 12, 2);
          nt_put32(rw + 16, m == IPV4 ? 8 : 128);
        }
        if (dyn && ds == 8) { nt_put32(dyn, 0); nt_put32(dyn + 4, 4); }
        if (stat && ss == 8) nt_put64(stat, 0);
        nt_put64(in + 0x68, 1);
      }
      return done(a, inlen);
    }
  }
  return 0xc00000bbu;  // STATUS_NOT_SUPPORTED
}

// NtDeviceIoControlFile on DocklessDns: IOCTL 0x222000, in a service GUID and a UTF-16 host name (528
// bytes), out Windows socket addresses, each as large as a SOCKADDR_IN6 (28 bytes)
uint32_t nt_dns_ioctl(uint64_t *a) {
  uint64_t in = a[6], out = a[8];
  uint32_t cap = (uint32_t)a[9] / 28;
  if (cap > 32) cap = 32;
  if ((uint32_t)a[5] != 0x222000 || !in || (uint32_t)a[7] != 528 || !out || !cap) return NT_INVALID;
  char host[256];
  unsigned i = 0;
  for (; i < sizeof host; i++) {
    uint16_t ch = 0;
    user_read(self->mm, in + 16 + i * 2, &ch, 2);
    if (ch > 127) return NT_INVALID;
    host[i] = (char)ch;
    if (!ch) break;
  }
  if (!i || i == sizeof host) return NT_INVALID;
  uint32_t service = nt_u32(in), rr = nt_u32(in + 4) >> 16;
  // (what is asked for something other than addresses, a port's service or an address's name, is no host's name:
  // looked up as one, it would be 5 seconds of the Mac's asking around for it)
  if (service == 0x2a801 || service == 0x2a802 || (service == 0x90035 && rr && rr != 1 && rr != 28 && rr != 255)) {
    NT_LOG("  dns: %s (service %#x, type %u): not an address\n", host, service, rr);
    return done(a, 0);
  }
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *list = NULL;
  if (service == 0x90035 && rr == 1) hints.ai_family = AF_INET;  // (SVCID_DNS of type A, AAAA)
  if (service == 0x90035 && rr == 28) hints.ai_family = AF_INET6;
  nt_unlock();  // (the other threads go on while the Mac looks it up)
  int error = getaddrinfo(host, NULL, &hints, &list);
  nt_lock();
  unsigned count = 0;
  for (struct addrinfo *r = list; r && count < cap; r = r->ai_next) {
    if (r->ai_family != AF_INET && r->ai_family != AF_INET6) continue;
    uint8_t b[28] = {0};
    if (r->ai_family == AF_INET) {
      b[0] = 2;
      memcpy(b + 4, &((struct sockaddr_in *)r->ai_addr)->sin_addr, 4);
    } else {
      struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)r->ai_addr;
      b[0] = 23;
      memcpy(b + 8, &v6->sin6_addr, 16);
      memcpy(b + 24, &v6->sin6_scope_id, 4);
    }
    user_write(self->mm, out + 28ull * count++, b, 28);
  }
  if (list) freeaddrinfo(list);
  NT_LOG("  dns: %s (service %#x, type %u): %u addresses, error %d\n", host, service, rr, count, error);
  return done(a, count * 28);
}

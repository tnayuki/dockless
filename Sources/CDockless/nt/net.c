// The network store interface, \Device\Nsi, which winnsi.dll (and through it iphlpapi: GetAdaptersAddresses,
// the interface tables) asks about the machine's networking with IOCTLs; and DocklessDns, the device the
// guest's Winsock name provider (windows/guest/nsp.c, bin/dockless-nsp-x86_64.dll, put in the Winsock catalog
// here: nt/reg.c) looks host names up with, through the Mac's resolver. Both as zake (the arm64 Windows
// engine this layer learned from) answers them: a machine with no network interface but the loopback, whose
// names resolve as the Mac resolves them. And DocklessIcmp, the device of the ICMP functions' DLL (windows/guest/icmp.c).
#include "nt.h"
#include "../sys/sys.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/icmp6.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/ioctl.h>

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
// the name provider's DLL; the ICMP functions' (below); the TLS program (nt/http.c)
const char *nt_nsp_path(void) {
  static char path[PATH_MAX];
  return beside(path, "dockless-nsp-x86_64.dll");
}
const char *nt_icmp_path(void) {
  static char path[PATH_MAX];
  return beside(path, "dockless-icmp-x86_64.dll");
}
const char *nt_tls_path(void) {
  static char path[PATH_MAX];
  return beside(path, "dockless-tls-x86_64.exe");
}
const char *nt_logon_path(void) {
  static char path[PATH_MAX];
  return beside(path, "dockless-logon-x86_64.exe");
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

// host's addresses in the container's hosts file (the server's: localhost, its own name, host.docker.internal, the
// containers it shares a network with), as SOCKADDRs in b: how many; -1 when the name is not there
static int hosts_named(const char *host, int family, uint8_t b[][28], unsigned cap) {
  char path[1300], line[4096];
  if (!net_dir[0]) return -1;
  snprintf(path, sizeof path, "%s/%s", net_dir, net_hosts);
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  size_t len = strlen(host);
  if (len && host[len - 1] == '.') len--;
  unsigned n = 0;
  int found = 0;
  while (fgets(line, sizeof line, f)) {
    char *save, *ip = strtok_r(line, " \t\n", &save), *name;
    int is = 0;
    while (ip && !is && (name = strtok_r(NULL, " \t\n", &save))) is = strlen(name) == len && !strncasecmp(name, host, len);
    if (!is) continue;
    found = 1;
    uint8_t a[16];
    int v6 = inet_pton(AF_INET6, ip, a) == 1;
    if ((!v6 && inet_pton(AF_INET, ip, a) != 1) || n == cap || (family && family != (v6 ? AF_INET6 : AF_INET))) continue;
    memset(b[n], 0, 28);
    b[n][0] = v6 ? 23 : 2;
    memcpy(b[n++] + (v6 ? 8 : 4), a, v6 ? 16 : 4);
  }
  fclose(f);
  return found ? (int)n : -1;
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
  uint8_t known[32][28];
  int here = hosts_named(host, hints.ai_family, known, cap), error = 0;
  if (here > 0 && user_write(self->mm, out, known, 28 * (size_t)here)) return NT_FAULT;
  if (here < 0 && net_kept_in()) error = EAI_NONAME;  // (nothing is asked outside: a query's name could carry data out)
  else if (here < 0) {
    nt_unlock();  // (the other threads go on while the Mac looks it up)
    error = getaddrinfo(host, NULL, &hints, &list);
    nt_lock();
  }
  unsigned count = here > 0 ? (unsigned)here : 0;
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

// ---- ICMP echo (ping), DocklessIcmp: IOCTL 0x222000, in an echo_ask and the data to send, out what IcmpSendEcho's
// (IPv6: Icmp6SendEcho2's) reply buffer holds. Sent on an ICMP socket of the host's (a datagram one, which takes no
// privilege), and pending till the answer, an error about it, or the end of its time comes
typedef struct {  // (windows/guest/icmp.c's)
  uint32_t v6, timeout;
  uint8_t ttl, tos, df, pad[5];
  uint8_t from[16], to[16];  // in the network's order (IPv4's in the first 4 bytes)
  uint32_t scope, pad2;
} echo_ask;
typedef struct {
  uint64_t sent;
  uint32_t room, v6, asked;  // asked: the IPv4 address asked for, when another answers for it (0: none does)
  uint16_t id, seq;
} echo_wait;
enum {  // IP_STATUS
  IP_BUF_TOO_SMALL_ = 11001, IP_NET_UNREACHABLE = 11002, IP_HOST_UNREACHABLE, IP_PROT_UNREACHABLE, IP_PORT_UNREACHABLE,
  IP_PACKET_TOO_BIG = 11009, IP_TIMED_OUT = 11010, IP_TTL_TRANSIT = 11013, IP_TTL_REASSEMBLY, IP_GENERAL = 11050
};

static uint16_t checksum(const uint8_t *b, size_t n) {
  uint32_t s = 0;
  for (size_t i = 0; i < n; i++) s += (uint32_t)b[i] << (i & 1 ? 0 : 8);
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (uint16_t)~s;
}

static void echo_drop(nt_op *op) {
  close(op->fd);
  free(op->data);
}

static uint32_t echo_status(int err) {
  return err == EMSGSIZE ? IP_PACKET_TOO_BIG : err == ENETUNREACH || err == ENETDOWN ? IP_NET_UNREACHABLE
       : err == EHOSTUNREACH || err == EHOSTDOWN ? IP_HOST_UNREACHABLE : IP_GENERAL;
}

// from: who answered (NULL: nobody did)
static void echo_end(nt_op *op, const void *from, uint32_t scope, uint32_t status, const uint8_t *data, uint32_t len, uint8_t ttl, uint8_t tos) {
  echo_wait *w = op->data;
  uint8_t r[0x28] = {0};
  uint32_t ms = (uint32_t)(nt_now_ms() - w->sent), head = w->v6 ? 0x24 : 0x28;
  if (head + len > w->room) status = IP_BUF_TOO_SMALL_, len = w->room - head;
  if (w->v6) {  // ICMPV6_ECHO_REPLY: IPV6_ADDRESS_EX, packed (port, flow, address, scope), status, round trip; the data
    if (from) memcpy(r + 6, from, 16);
    memcpy(r + 0x16, &scope, 4);
    memcpy(r + 0x1c, &status, 4);
    memcpy(r + 0x20, &ms, 4);
  } else {  // ICMP_ECHO_REPLY: address, status, round trip, the data's length, its address, options; the data
    uint16_t n = (uint16_t)len;
    uint64_t at = op->buf + head;
    if (from) memcpy(r, from, 4);
    memcpy(r + 4, &status, 4);
    memcpy(r + 8, &ms, 4);
    memcpy(r + 0xc, &n, 2);
    memcpy(r + 0x10, &at, 8);
    r[0x18] = ttl;
    r[0x19] = tos;
  }
  int bad = user_write(op->mm, op->buf, r, head) || (len && user_write(op->mm, op->buf + head, data, len));
  echo_drop(op);
  nt_op_done(op, bad ? NT_FAULT : 0, bad ? 0 : head + len);
}

// an ICMPv4 or v6 message's meaning for the request: 1 when it is about it (*status), else 0. A socket is given
// answers to others' requests too, and errors, which quote the packet they are about
static int echo_mine(const echo_wait *w, const uint8_t *c, uint32_t n, uint32_t *status) {
  if (n < 8) return 0;
  const uint8_t *q = c;
  if (w->v6) {
    static const uint32_t why[] = {IP_NET_UNREACHABLE, IP_PROT_UNREACHABLE, IP_NET_UNREACHABLE, IP_HOST_UNREACHABLE, IP_PORT_UNREACHABLE};
    if (c[0] == ICMP6_ECHO_REPLY) *status = 0;
    else {
      if (c[0] == ICMP6_DST_UNREACH) *status = c[1] < 5 ? why[c[1]] : IP_HOST_UNREACHABLE;
      else if (c[0] == ICMP6_PACKET_TOO_BIG) *status = IP_PACKET_TOO_BIG;
      else if (c[0] == ICMP6_TIME_EXCEEDED) *status = c[1] ? IP_TTL_REASSEMBLY : IP_TTL_TRANSIT;
      else return 0;
      if (n < 8 + 40 + 8 || c[8 + 6] != IPPROTO_ICMPV6 || c[8 + 40] != ICMP6_ECHO_REQUEST) return 0;
      q = c + 8 + 40;
    }
  } else if (c[0] == ICMP_ECHOREPLY) *status = 0;
  else {
    static const uint32_t why[] = {IP_NET_UNREACHABLE, IP_HOST_UNREACHABLE, IP_PROT_UNREACHABLE, IP_PORT_UNREACHABLE, IP_PACKET_TOO_BIG};
    if (c[0] == ICMP_UNREACH) *status = c[1] < 5 ? why[c[1]] : IP_HOST_UNREACHABLE;
    else if (c[0] == ICMP_TIMXCEED) *status = c[1] ? IP_TTL_REASSEMBLY : IP_TTL_TRANSIT;
    else return 0;
    uint32_t h = n >= 8 + 20 ? (c[8] & 15) * 4u : 0;
    if (h < 20 || n < 8 + h + 8 || c[8 + 9] != IPPROTO_ICMP || c[8 + h] != ICMP_ECHO) return 0;
    q = c + 8 + h;
  }
  return !memcmp(q + 4, &w->id, 2) && !memcmp(q + 6, &w->seq, 2);
}

// the largest packet of the interface the way to an address goes out by, 0 when not known
static int way_mtu(const struct sockaddr *to, socklen_t len) {
  struct sockaddr_storage me = {0};
  socklen_t ml = sizeof me;
  struct ifaddrs *list = NULL;
  struct ifreq r = {0};
  int fd = socket(to->sa_family, SOCK_DGRAM, 0), mtu = 0;
  struct sockaddr_storage at = {0};
  memcpy(&at, to, len);
  ((struct sockaddr_in *)&at)->sin_port = htons(9);
  if (fd >= 0 && !connect(fd, (struct sockaddr *)&at, len) && !getsockname(fd, (struct sockaddr *)&me, &ml) && !getifaddrs(&list))
    for (struct ifaddrs *i = list; i && !mtu; i = i->ifa_next) {
      if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || me.ss_family != AF_INET) continue;
      if (((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr != ((struct sockaddr_in *)&me)->sin_addr.s_addr) continue;
      strlcpy(r.ifr_name, i->ifa_name, sizeof r.ifr_name);
      if (!ioctl(fd, SIOCGIFMTU, &r)) mtu = r.ifr_mtu;
    }
  if (list) freeifaddrs(list);
  if (fd >= 0) close(fd);
  return mtu;
}

static void echo_ready(nt_op *op) {
  echo_wait *w = op->data;
  static uint8_t b[65536];  // (nt_lock held)
  union { struct sockaddr_in v4; struct sockaddr_in6 v6; } from;
  for (;;) {
    socklen_t fl = sizeof from;
    ssize_t n = recvfrom(op->fd, b, sizeof b, 0, (struct sockaddr *)&from, &fl);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && errno != EAGAIN) { echo_end(op, NULL, 0, echo_status(errno), NULL, 0, 0, 0); return; }
    if (n < 0) break;
    uint32_t h = w->v6 ? 0 : n >= 20 ? (b[0] & 15) * 4u : (uint32_t)n, status;  // (IPv4's come with their IP header)
    if (h > n || !echo_mine(w, b + h, (uint32_t)n - h, &status)) continue;
    uint32_t len = status ? 0 : (uint32_t)n - h - 8;
    if (w->v6) echo_end(op, &from.v6.sin6_addr, from.v6.sin6_scope_id, status, b + 8, len, 0, 0);
    else echo_end(op, w->asked ? (const void *)&w->asked : b + 12, 0, status, b + h + 8, len, b[8], b[1]);
    return;
  }
  if (nt_now_ms() >= op->until) echo_end(op, NULL, 0, IP_TIMED_OUT, NULL, 0, 0, 0);
}

uint32_t nt_icmp_ioctl(nt_handle *o, uint64_t *a) {
  echo_ask q;
  uint32_t inlen = (uint32_t)a[7], room = (uint32_t)a[9];
  if ((uint32_t)a[5] != 0x222000 || inlen < sizeof q || inlen - sizeof q > 65500) return NT_INVALID;
  if (user_read(self->mm, a[6], &q, sizeof q)) return NT_FAULT;
  if (room < (q.v6 ? 0x24 : 0x28)) return NT_INVALID;
  uint32_t len = inlen - (uint32_t)sizeof q;
  uint8_t *p = calloc(1, 8 + len);
  echo_wait *w = calloc(1, sizeof *w);
  if (!p || !w || (len && user_read(self->mm, a[6] + sizeof q, p + 8, len))) {
    uint32_t st = p && w ? NT_FAULT : NT_NOMEM;
    free(p), free(w);
    return st;
  }
  int fd = q.v6 ? socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6) : socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
  nt_op *op = fd >= 0 ? nt_op_new(o, a) : NULL;
  if (!op) {
    if (fd >= 0) close(fd);
    free(p), free(w);
    return NT_NOMEM;
  }
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  fcntl(fd, F_SETFL, O_NONBLOCK);
  int ttl = q.ttl ? q.ttl : 128, tos = q.tos, size = 1 << 17;
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
  if (q.v6) setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl);
  else {
    setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
    setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
  }
  static uint16_t seq;
  *w = (echo_wait){.sent = nt_now_ms(), .room = room, .v6 = q.v6, .id = (uint16_t)arc4random(), .seq = ++seq};
  p[0] = q.v6 ? ICMP6_ECHO_REQUEST : ICMP_ECHO;
  memcpy(p + 4, &w->id, 2);
  memcpy(p + 6, &w->seq, 2);
  uint16_t sum = q.v6 ? 0 : htons(checksum(p, 8 + len));  // (IPv6's is the kernel's to make)
  memcpy(p + 2, &sum, 2);
  union { struct sockaddr s; struct sockaddr_in v4; struct sockaddr_in6 v6; } to = {0}, from = {0};
  socklen_t sl = q.v6 ? sizeof to.v6 : sizeof to.v4;
  if (q.v6) {
    to.v6.sin6_family = from.v6.sin6_family = AF_INET6;
    memcpy(&to.v6.sin6_addr, q.to, 16);
    memcpy(&from.v6.sin6_addr, q.from, 16);
    to.v6.sin6_scope_id = q.scope;
  } else {
    to.v4.sin_family = from.v4.sin_family = AF_INET;
    memcpy(&to.v4.sin_addr, q.to, 4);
    memcpy(&from.v4.sin_addr, q.from, 4);
  }
  static const uint8_t any[16];
  struct sockaddr_storage way = {0};
  memcpy(&way, &to, sl);
  int no = net_echo_dest(&way), err = !no ? 0 : no == -ENETUNREACH_L ? ENETUNREACH : EHOSTUNREACH;
  if (!err && !q.v6 && memcmp(&((struct sockaddr_in *)&way)->sin_addr, q.to, 4)) memcpy(&w->asked, q.to, 4);
  memcpy(&to, &way, sl);
  if (!err && memcmp(q.from, any, 16) && bind(fd, &from.s, sl)) err = errno;
  // (macOS fragments an ICMP socket's packets whatever IP_DONTFRAG says: one too large is told here)
  int mtu = !err && !q.v6 && q.df ? way_mtu(&to.s, sl) : 0;
  if (mtu && 28 + len > (uint32_t)mtu) err = EMSGSIZE;
  if (!err && sendto(fd, p, 8 + len, 0, &to.s, sl) < 0) err = errno;
  free(p);
  op->data = w;
  op->fd = fd;
  op->buf = a[8];
  op->cancel = echo_drop;
  NT_LOG("  icmp%s: %u bytes, ttl %d, %u ms: %s\n", q.v6 ? "6" : "", len, ttl, q.timeout, err ? strerror(err) : "sent");
  if (err) echo_end(op, NULL, 0, echo_status(err), NULL, 0, 0, 0);
  else {
    op->until = w->sent + (q.timeout ? q.timeout : 1);
    nt_op_wait_fd(op, fd, echo_ready);
  }
  return NT_PENDING;
}

// csrss, as much of it as a Windows x64 process sees: its shared section and the answers to its API port.
// The layouts are learned from what Windows' DLLs read and send (as the Windows engine's csr.c).
#include "nt.h"

#define CSR_SECTION "\\Sessions\\1\\Windows\\SharedSection"
#define CSR_SIZE 0x10000
#define SERVERS 0x1000  // a slot per server DLL
#define BASESRV 0x2000  // what basesrv publishes: BASE_STATIC_SERVER_DATA
#define INI_MAPPING 0x4000  // its profile files' mapping (none)

// the section's contents: the servers' slots and basesrv's directories, the strings' buffers relative to
// basesrv's data (KernelBase rebases them on its view)
static void contents(uint8_t *m) {
  uint64_t base = BASESRV;
  memcpy(m + SERVERS + 8, &base, 8);
  // IniFileMapping (+0x170, rebased as the strings are): an empty INIFILE_MAPPING (no profile file mapped to
  // the registry)
  uint64_t ini = INI_MAPPING - BASESRV;
  memcpy(m + BASESRV + 0x170, &ini, 8);
  const struct { uint32_t off, str; const char *s; } strs[] = {
    {0x00, 0x3000, "C:\\Windows"}, {0x10, 0x3100, "C:\\Windows\\system32"},
    {0x20, 0x3200, self->nt->system ? "\\BaseNamedObjects" : "\\Sessions\\1\\BaseNamedObjects"},  // (session 0's, the services')
  };
  for (unsigned i = 0; i < sizeof strs / sizeof *strs; i++) {
    uint16_t n = (uint16_t)strlen(strs[i].s);
    for (uint16_t k = 0; k <= n; k++) { uint16_t c = (uint8_t)strs[i].s[k]; memcpy(m + strs[i].str + 2 * k, &c, 2); }
    uint16_t len = (uint16_t)(2 * n), max = (uint16_t)(2 * n + 2);
    uint64_t rel = strs[i].str - BASESRV;
    memcpy(m + BASESRV + strs[i].off, &len, 2);
    memcpy(m + BASESRV + strs[i].off + 2, &max, 2);
    memcpy(m + BASESRV + strs[i].off + 8, &rel, 8);
  }
}

// the section mapped: a private copy (one process here, and csrss writes nothing after)
uint64_t nt_csr_map(uint64_t want, uint64_t *size) {
  uint8_t *m = calloc(1, CSR_SIZE);
  if (!m) return 0;
  contents(m);
  uint64_t base = nt_alloc(want, CSR_SIZE, 2, NT_MAPPED);
  if (base) {
    nt_protect(base, CSR_SIZE, 4);
    user_write(self->mm, base, m, CSR_SIZE);
    nt_protect(base, CSR_SIZE, 2);
    *size = CSR_SIZE;
    NT_LOG("  csrss: shared section at %#llx\n", (unsigned long long)base);
  }
  free(m);
  return base;
}

// win32k's shared information, as USERSRV's connect gives it to user32 (USERCONNECT: its version, then from
// +8 SHAREDINFO, which user32 copies as it is: the server information, the handle table, its entry size, the
// display information, the delta of the kernel's view to the process's). There is no win32k here: the blocks are
// the process's own, read-only, at the same address in both views (no delta). The server information is empty
// but for the handle table's size (+8, which user32 checks a handle's index against) and the tables between
// the ANSI and the OEM code page; the handle table's entries are nt/win32k.c's windows.
#define USER_SI 0x10000      // the server information
#define USER_DISPLAY 0x1000   // the display information
#define USER_OEM_ANSI 0x564   // in the server information: each OEM character's ANSI one, and the other way
#define USER_ANSI_OEM 0x664   // (learned from what CharToOemBuff and OemToCharBuff read of it)

// 256 characters of one code page in another, both single-byte: by the process's code page tables (an .nls
// file's words: its header's length, ..., after the header the length of what comes before the table from
// Unicode, then each character's Unicode)
static void char_table(uint64_t from, uint64_t to, uint64_t at) {
  uint16_t head = 0, skip = 0, wide[256];
  uint8_t out[256];
  if (user_read(self->mm, from, &head, 2) || user_read(self->mm, from + 2 * (head + 1u), wide, sizeof wide)) return;
  if (user_read(self->mm, to, &head, 2) || user_read(self->mm, to + 2 * head, &skip, 2)) return;
  for (int i = 0; i < 256; i++)
    if (user_read(self->mm, to + 2 * (head + skip + 1u) + wide[i], &out[i], 1)) return;
  user_write(self->mm, at, out, sizeof out);
}
static void user_connect(uint64_t uc, uint32_t size) {
  struct nt_task *nt = self->nt;
  if (!nt->user_si) {
    if ((nt->user_si = nt_alloc(0, USER_SI, 4, NT_MAPPED))) {
      nt_put64(nt->user_si + 8, NT_USER_HANDLES / NT_USER_ENTRY);
      uint64_t ansi = nt_u64(nt->peb + 0xA0), oem = nt_u64(nt->peb + 0xA8);
      char_table(oem, ansi, nt->user_si + USER_OEM_ANSI);
      char_table(ansi, oem, nt->user_si + USER_ANSI_OEM);
      nt_protect(nt->user_si, USER_SI, 2);
    }
    nt->user_he = nt_alloc(0, NT_USER_HANDLES, 2, NT_MAPPED);
    nt->user_disp = nt_alloc(0, USER_DISPLAY, 2, NT_MAPPED);
  }
  uint64_t si = nt->user_si, he = nt->user_he, disp = nt->user_disp;
  if (!uc || size < 0x38) return;
  if (self->nt->debug > 1)  // (what the client sent: its non-zero quadwords)
    for (uint32_t o = 0; o + 8 <= size; o += 8)
      if (nt_u64(uc + o)) NT_LOG("    connect info +%#x: %#llx\n", o, (unsigned long long)nt_u64(uc + o));
  nt_put64(uc + 0x08, si);
  nt_put64(uc + 0x10, he);
  nt_put32(uc + 0x18, NT_USER_ENTRY);
  nt_put64(uc + 0x20, disp);
  nt_put64(uc + 0x28, 0);
  NT_LOG("  csrss: USERSRV connect (%u bytes): information %#llx, handles %#llx, display %#llx\n", size,
         (unsigned long long)si, (unsigned long long)he, (unsigned long long)disp);
}

// BasepCreateActivationContext, of a DLL's (or a file's) manifest: where the message says, the context's data, mapped:
// one that redirects nothing. What a manifest depends on is not looked for in WinSxS, so the DLLs it names come from
// where they would without it. ACTIVATION_CONTEXT_DATA, then its table of sections (none) and its assemblies (the
// first entry alone, which is no assembly's)
static void activation_context(uint64_t to) {
  uint64_t base = nt_alloc(0, 0x1000, 4, NT_MAPPED);
  if (!base) return;
  const uint32_t d[] = {
    0x78746341, 0x20, 1, 0x5c, 0x20, 0, 0x30, 0,  // "Actx", header, version, size, sections, extended ones, assemblies, flags
    0x10, 0, 0, 0,                                // the sections' header: its size, how many, where, flags
    0x14, 0, 1, 0x44, 0,                          // the assemblies': its size, hash, how many, where, their information's section
    1, 0, 0, 0, 0, 0,                             // the first: ACTIVATION_CONTEXT_DATA_ASSEMBLY_ROSTER_ENTRY_INVALID
  };
  user_write(self->mm, base, d, sizeof d);
  nt_protect(base, 0x1000, 2);
  nt_put64(to, base);
}

static uint32_t reply(uint64_t snd, uint64_t rcv, uint64_t plen) {
  uint16_t total = 0;
  user_read(self->mm, snd + 2, &total, 2);
  uint32_t api = nt_u32(snd + 0x30);
  NT_LOG("  csrss: API %#x, %u bytes\n", api, total);
  if (self->nt->debug > 1)
    for (uint32_t o = 0; o + 8 <= total; o += 8) NT_LOG("    message +%#x: %#llx\n", o, (unsigned long long)nt_u64(snd + o));
  // ClientConnect {server id, connection info, its size} to USERSRV (3): user32's, at its start
  if (api == 0 && total >= 0x54 && nt_u32(snd + 0x40) == 3) user_connect(nt_u64(snd + 0x48), nt_u32(snd + 0x50));
  if (api == 0x1001e && total >= 0x100 && nt_u64(snd + 0xf8)) activation_context(nt_u64(snd + 0xf8));
  if (rcv) {
    if (rcv != snd && total <= 0x1000) {
      uint8_t m[0x1000];
      user_read(self->mm, snd, m, total);
      user_write(self->mm, rcv, m, total);
    }
    nt_put16(rcv + 4, 2);   // LPC_REPLY
    nt_put32(rcv + 0x34, 0);  // the API's status
    if (plen) nt_put64(plen, total);
  }
  return 0;
}

uint32_t nt_csr(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtOpenSection")) {
    char n[512];
    if (nt_string(nt_u64(a[2] + 0x10), n, sizeof n) || (strcasecmp(n, CSR_SECTION) && strcasecmp(n, "\\Windows\\SharedSection")))
      return NT_UNIMPLEMENTED;  // (session 1's, or session 0's: the same here)
    uint64_t h = nt_new(NT_SECTION, CSR_SECTION, -1);
    if (!h) return 0xc000009au;
    nt_get(h)->size = CSR_SIZE;
    nt_put64(a[0], h);
    return 0;
  }
  if (!strcmp(name, "NtConnectPort") || !strcmp(name, "NtSecureConnectPort")) {
    char n[512];
    if (nt_string(a[1], n, sizeof n)) return NT_INVALID;
    const char *tail = strrchr(n, '\\');
    NT_LOG("  connect %s\n", n);
    if (!tail || strcasecmp(tail, "\\ApiPort")) return NT_MISSING;
    int secure = name[2] == 'S';
    uint64_t cv = a[3], sv = a[secure ? 5 : 4], ml = a[secure ? 6 : 5], ci = a[secure ? 7 : 6], cl = a[secure ? 8 : 7];
    // PORT_VIEW: Length, SectionHandle, SectionOffset, ViewSize, ViewBase, ViewRemoteBase: the server sees the
    // client's memory at the same address
    if (cv) {
      uint64_t size = nt_u64(cv + 0x18), view = nt_alloc(0, size ? size : 0x10000, 4, NT_MAPPED);
      if (!view) return 0xc0000017u;
      nt_put64(cv + 0x20, view);
      nt_put64(cv + 0x28, view);
    }
    if (sv) { nt_put64(sv + 8, 0); nt_put64(sv + 0x10, 0); }
    nt_put32(ml, 0x200);
    // the connection info csrss fills in: the servers' slots in its shared section
    if (ci && cl && nt_u32(cl) >= 0x20) {
      uint64_t q[4] = {0, SERVERS, 0, 0};
      user_write(self->mm, ci, q, sizeof q);
    }
    uint64_t h = nt_new(NT_PORT, n, -1);
    nt_put64(a[0], h);
    return h ? 0 : 0xc000009au;
  }
  if (!strcmp(name, "NtAlpcSendWaitReceivePort")) {
    nt_handle *o = nt_get(a[0]);
    if (!o || o->kind != NT_PORT) return NT_BAD_HANDLE;
    return a[2] ? reply(a[2], a[4], a[5]) : NT_INVALID;
  }
  if (!strcmp(name, "NtRequestWaitReplyPort")) {
    nt_handle *o = nt_get(a[0]);
    if (!o || o->kind != NT_PORT) return NT_BAD_HANDLE;
    return reply(a[1], a[2], 0);
  }
  if (!strcmp(name, "NtAlpcConnectPort") || !strcmp(name, "NtAlpcConnectPortEx")) {
    char n[512];
    uint64_t us = name[17] == 'E' ? (a[1] ? nt_u64(a[1] + 0x10) : 0) : a[1];
    if (us && !nt_string(us, n, sizeof n)) NT_LOG("  alpc connect %s\n", n);
    return NT_MISSING;
  }
  return NT_UNIMPLEMENTED;
}

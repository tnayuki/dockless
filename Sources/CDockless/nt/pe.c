// PE32+ (and IL-only PE32) SEC_IMAGE mapping, adapted from zake's pe.c. Stage the private
// image in host memory, then copy it through the mm before protecting it.
// ntdll itself resolves imports, including the API set contracts.
#include <ctype.h>
#include "nt.h"

static uint16_t r16(const uint8_t *p) { uint16_t n; memcpy(&n, p, 2); return n; }
static uint32_t r32(const uint8_t *p) { uint32_t n; memcpy(&n, p, 4); return n; }
static uint64_t r64(const uint8_t *p) { uint64_t n; memcpy(&n, p, 8); return n; }

// ntdll's (win32u: 0, win32k's names, numbered from 0x1000): its system calls' names by number, and the
// entry points the engine starts threads and raises exceptions in
static int exports(const uint8_t *m, uint32_t size, uint32_t dir, uint64_t base, int ntdll) {
  struct nt_task *nt = self->nt;
  if (!dir || dir + 40ull > size) return -1;
  const uint8_t *d = m + dir;
  uint32_t nf = r32(d + 20), nn = r32(d + 24);
  uint32_t funcs = r32(d + 28), names = r32(d + 32), ords = r32(d + 36);
  if (funcs + 4ull * nf > size || names + 4ull * nn > size || ords + 2ull * nn > size) return -1;
  for (unsigned i = 0; i < nn; i++) {
    uint32_t off = r32(m + names + i * 4), ord = r16(m + ords + i * 2);
    if (off >= size || ord >= nf) return -1;
    const char *s = (const char *)m + off;
    if (!memchr(s, 0, size - off)) return -1;
    uint32_t rva = r32(m + funcs + 4 * ord);
    if (rva >= size) return -1;
    if (!strcmp(s, "LdrInitializeThunk")) nt->thunk = base + rva;
    if (!strcmp(s, "RtlUserThreadStart")) nt->start = base + rva;
    if (!strcmp(s, "KiUserExceptionDispatcher")) nt->dispatcher = base + rva;
    if (!strcmp(s, "KiUserApcDispatcher")) nt->apc_dispatcher = base + rva;
    if (!strcmp(s, "CtrlRoutine")) nt->ctrl_routine = base + rva;  // (kernelbase's)
    // Only read the syscall number in the exported AMD64 wrapper:
    // mov r10,rcx; mov eax,imm32. Zw aliases need no separate entry.
    if (strncmp(s, "Nt", 2) || size - rva < 8 || r32(m + rva) != 0xb8d18b4c) continue;
    uint32_t nr = r32(m + rva + 4);
    if (ntdll && nr < sizeof nt->calls / sizeof *nt->calls) strlcpy(nt->calls[nr], s, sizeof nt->calls[nr]);
    if (!ntdll && nr >= 0x1000 && nr - 0x1000 < sizeof nt->calls32k / sizeof *nt->calls32k)
      strlcpy(nt->calls32k[nr - 0x1000], s, sizeof nt->calls32k[0]);
  }
  return !ntdll || (nt->thunk && nt->start) ? 0 : -1;
}

static int relocate(uint8_t *m, uint32_t size, uint32_t dir, uint32_t len, uint64_t delta) {
  if (dir + (uint64_t)len > size) return -1;
  for (uint32_t off = 0; off < len;) {
    if (len - off < 8) return -1;
    uint8_t *block = m + dir + off;
    uint32_t page = r32(block), bytes = r32(block + 4);
    if (bytes < 8 || bytes > len - off) return -1;
    for (uint32_t j = 8; j + 2 <= bytes; j += 2) {
      uint16_t ent = r16(block + j);
      if (!(ent >> 12)) continue;
      uint64_t at = (uint64_t)page + (ent & 4095);
      if ((ent >> 12) == 3 && at + 4 <= size) {  // HIGHLOW (a PE32 image's)
        uint32_t value = r32(m + at) + (uint32_t)delta;
        memcpy(m + at, &value, 4);
        continue;
      }
      if ((ent >> 12) != 10 || at + 8 > size) return -1;
      uint64_t value = r64(m + at) + delta;
      memcpy(m + at, &value, 8);
    }
    off += bytes;
  }
  return 0;
}

// iphlpapi's ICMP functions, forwarded to dockless's own (windows/guest/icmp.c; nt/net.c): Microsoft's wait for the
// answer through the NSI service's RPC interface, in the kernel's network stack there. Forwarders are what an export
// table has for functions another DLL has; they must lie within the table, so it is copied, with them, to the pages
// (ICMP_PAGES) added after the image (at)
#define ICMP_PAGES 0x4000u
static void forward_icmp(uint8_t *m, uint32_t at, uint8_t *dir) {
  static const char *const own[] = {"IcmpCreateFile", "Icmp6CreateFile", "IcmpCloseHandle", "IcmpSendEcho", "IcmpSendEcho2",
                                    "IcmpSendEcho2Ex", "Icmp6SendEcho2", "IcmpParseReplies", "Icmp6ParseReplies"};
  uint32_t old = r32(dir), len = r32(dir + 4), used;
  if (len < 40 || old > at || len > at - old) return;
  uint8_t *d = m + at;
  uint32_t nf = r32(m + old + 20), nn = r32(m + old + 24), names = r32(m + old + 32), ords = r32(m + old + 36);
  uint32_t funcs = r32(m + old + 28), table = (len + 3) & ~3u;
  if (nf > at / 4 || nn > at / 4 || funcs > at - 4 * nf || names > at - 4 * nn || ords > at - 2 * nn) return;
  used = table + 4 * nf;
  if (used + sizeof own / sizeof *own * 48 > ICMP_PAGES) return;
  memcpy(d, m + old, len);
  for (uint32_t i = 0; i < nf; i++) {
    uint32_t rva = r32(m + funcs + 4 * i);
    if (rva >= old && rva - old < len) rva += at - old;  // (a forwarder it has)
    memcpy(d + table + 4 * i, &rva, 4);
  }
  for (uint32_t i = 0; i < nn; i++) {
    uint32_t s = r32(m + names + 4 * i), ord = r16(m + ords + 2 * i);
    if (s >= at || ord >= nf) continue;
    for (unsigned k = 0; k < sizeof own / sizeof *own; k++) {
      if (strncmp((char *)m + s, own[k], at - s)) continue;
      uint32_t rva = at + used;
      memcpy(d + table + 4 * ord, &rva, 4);
      used += (uint32_t)snprintf((char *)d + used, 48, "dockless-icmp.%s", own[k]) + 1;
    }
  }
  uint32_t v = at + table;
  memcpy(d + 28, &v, 4);
  memcpy(dir, &at, 4);
  memcpy(dir + 4, &used, 4);
}

// where an image goes when its preferred base is taken: a 16 MB slot picked by its name's hash, high in the
// address space, and the next free one after it. The same image lands at the same address run after run (no
// matter in what order the threads allocated before it), so the x86 translations kept across runs find it
#define SLOT_LOW 0x7e0000000000ull
#define SLOT_HIGH 0x7ff000000000ull
#define SLOT (16ull << 20)
static uint64_t image_slot(const char *name, uint64_t size) {
  uint64_t h = 0xcbf29ce484222325ull;
  for (const char *c = name; *c; c++) h = (h ^ (uint8_t)tolower((unsigned char)*c)) * 0x100000001b3ull;
  uint64_t n = (SLOT_HIGH - SLOT_LOW) / SLOT, first = h % n;
  for (uint64_t k = 0; k < 4096; k++) {
    uint64_t at = SLOT_LOW + ((first + k) % n) * SLOT;
    if (at + size > SLOT_HIGH) continue;
    uint64_t base = nt_alloc(at, size, 4, NT_IMAGE);
    if (base) return base;
  }
  return 0;
}

// an image (n bytes at f) mapped as its sections say
uint64_t nt_pe(const uint8_t *f, uint64_t n, const char *name, uint64_t *entry) {
  if (!f || n < 0x100 || n > (256 << 20)) return 0;
  uint8_t *m = NULL;
  uint64_t base = 0;
  uint32_t e = r32(f + 0x3c);
  if (r16(f) != 0x5a4d || e + 24ull > n || r32(f + e) != 0x4550) goto done;
  const uint8_t *oh = f + e + 24;
  uint32_t ns = r16(oh - 18), opt = r16(oh - 4);
  // PE32+ for x64, and PE32 too when it is IL only (an AnyCPU .NET assembly, which the CLR maps as an image and
  // reads itself): its optional header is shorter and its base 32-bit
  int pe32 = r16(f + e + 4) == 0x14c && opt >= 96 + 15 * 8 && r16(oh) == 0x10b && r32(oh + 96 + 14 * 8);
  if (!pe32 && (r16(f + e + 4) != 0x8664 || opt < 160 || r16(oh) != 0x20b)) goto done;
  if (e + 24 + opt + 40 * ns > n) goto done;
  const uint8_t *dirs = oh + (pe32 ? 96 : 112);
  uint64_t pref = pe32 ? r32(oh + 28) : r64(oh + 24);
  uint32_t size = r32(oh + 56), hdr = r32(oh + 60);
  if (hdr > n || hdr > size || hdr < e + 24 + opt || size > (256 << 20)) goto done;
  uint32_t own = !pe32 && !strcasecmp(name, NT_SYS "iphlpapi.dll") && !(size & 0xfff) && nt_icmp_path() ? size : 0;
  if (own) size += ICMP_PAGES;
  m = calloc(1, size);
  if (!m) goto done;
  memcpy(m, f, hdr);
  uint32_t api = 0;
  for (unsigned i = 0; i < ns; i++) {
    const uint8_t *s = oh + opt + 40 * i;
    uint32_t va = r32(s + 12), raw = r32(s + 20), len = r32(s + 16), vsz = r32(s + 8);
    if (vsz && len > vsz) len = vsz;
    if (va > size || len > size - va || vsz > size - va || raw > n || len > n - raw) goto done;
    memcpy(m + va, f + raw, len);
    if (!memcmp(s, ".apiset", 8)) api = va;
  }
  if (own) {
    memcpy(m + e + 24 + 56, &size, 4);
    forward_icmp(m, own, m + (dirs - f));
  }
  base = nt_alloc(pref, size, 4, NT_IMAGE);
  if (!base) base = image_slot(name, size);
  if (!base) base = nt_alloc(0, size, 4, NT_IMAGE);
  if (!base) goto done;
  if (base != pref) {
    if (relocate(m, size, r32(dirs + 40), r32(dirs + 44), base - pref)) goto fail;
    if (pe32) { uint32_t b32 = (uint32_t)base; memcpy(m + e + 24 + 28, &b32, 4); }
    else memcpy(m + e + 48, &base, 8);
  }
  if (!strcasecmp(name, NT_SYS "ntdll.dll") && exports(m, size, r32(dirs), base, 1)) goto fail;
  if (!strcasecmp(name, NT_SYS "win32u.dll") || !strcasecmp(name, NT_SYS "KernelBase.dll")) exports(m, size, r32(dirs), base, 0);
  if (user_write(self->mm, base, m, size) || nt_protect(base, size, 2)) goto fail;
  for (unsigned i = 0; i < ns; i++) {
    const uint8_t *s = oh + opt + 40 * i;
    uint32_t flags = r32(s + 36), va = r32(s + 12), len = r32(s + 8);
    if (!len) len = r32(s + 16);
    uint32_t prot = (flags & 0x80000000 ? 4 : 2) << (flags & 0x20000000 ? 4 : 0);
    if (len && nt_protect(base + va, len, prot)) goto fail;
  }
  nt_find(base)->prot = 0x80;
  if (api) self->nt->apiset = base + api;
  if (entry) *entry = base + r32(oh + 16);
  NT_LOG("mapped %s at %#llx + %#x\n", name, base, size);
  goto done;
fail:
  nt_release(base);
  base = 0;
done:
  free(m);
  return base;
}

uint64_t nt_pe_file(const char *rel, uint64_t *entry) {
  uint64_t n;
  uint8_t *f = nt_fs_load(rel, &n);
  if (!f) return 0;
  uint64_t base = nt_pe(f, n, rel, entry);
  munmap(f, n);
  return base;
}

uint64_t nt_data(const uint8_t *f, uint64_t n, uint64_t *size) {
  if (!f || !n || n > (256 << 20)) return 0;
  uint64_t base = nt_alloc(0, n, 4, NT_MAPPED);
  if (!base) return 0;
  if (user_write(self->mm, base, f, n)) { nt_release(base); return 0; }
  nt_protect(base, n, 2);
  if (size) *size = n;
  return base;
}

uint64_t nt_nls(const char *path, uint64_t *size) {
  uint64_t n;
  uint8_t *f = nt_fs_load(path, &n);
  if (!f) return 0;
  uint64_t base = nt_data(f, n, size);
  munmap(f, n);
  return base;
}

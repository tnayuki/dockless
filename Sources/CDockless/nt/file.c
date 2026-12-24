// Files, directories and sections of a Windows x64 process: C: is the container's layers or a host directory
// (fs.c); the standard handles are the host's descriptors 0, 1 and 2.
#include "nt.h"
#include <CommonCrypto/CommonCryptor.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#define NT_COLLISION 0xc0000035u
#define NT_PATH_MISSING 0xc000003au
#define NT_DENIED 0xc0000022u
#define NT_NOT_DIR 0xc0000103u
#define NT_IS_DIR 0xc00000bau
#define NT_BAD_NAME 0xc0000033u  // STATUS_OBJECT_NAME_INVALID
#define NT_CANNOT_DELETE 0xc0000121u
#define NT_END 0xc0000011u
#define NT_NO_MORE 0x80000006u
#define NT_NO_SUCH 0xc000000fu

// BCryptResolveProviders, as bcrypt asks KsecDD (CNG): a packed parameter block (0x1A2B3C4D first; pointers are
// offsets from its start, all ones for NULL: +0x10 the interface, +0x18 the algorithm's name (none: all of the
// interface's), +0x20 the provider's),
// answered with a packed CRYPT_PROVIDER_REFS in the same form naming the one provider there is, Microsoft
// Primitive Provider in bcryptprimitives.dll (Schannel's: Microsoft SSL Protocol Provider), for the algorithm
// asked for
static uint32_t cng_interface(const char *alg) {
  static const struct { const char *name; uint32_t iface; } map[] = {
    {"AES", 1}, {"DES", 1}, {"DESX", 1}, {"3DES", 1}, {"3DES_112", 1}, {"RC2", 1}, {"RC4", 1}, {"XTS-AES", 1},
    {"MD2", 2}, {"MD4", 2}, {"MD5", 2}, {"SHA1", 2}, {"SHA256", 2}, {"SHA384", 2}, {"SHA512", 2}, {"AES-CMAC", 2},
    {"AES-GMAC", 2}, {"RSA", 3}, {"DH", 4}, {"ECDH", 4}, {"ECDH_P256", 4}, {"ECDH_P384", 4}, {"ECDH_P521", 4},
    {"DSA", 5}, {"ECDSA", 5}, {"ECDSA_P256", 5}, {"ECDSA_P384", 5}, {"ECDSA_P521", 5}, {"RSA_SIGN", 5}, {"RNG", 6},
    {"FIPS186DSARNG", 6}, {"DUALECRNG", 6}, {"SP800_108_CTR_HMAC", 7}, {"SP800_56A_CONCAT", 7}, {"PBKDF2", 7},
    {"CAPI_KDF", 7}, {"TLS1_1_KDF", 7}, {"TLS1_2_KDF", 7}, {"HKDF", 7}};
  for (size_t i = 0; i < sizeof map / sizeof *map; i++)
    if (!strcasecmp(alg, map[i].name)) return map[i].iface;
  return 0;
}

// a packed string in a KsecDD request (an offset from its start, all ones for none), as ASCII: its length
static size_t cng_string(uint64_t in, uint32_t inlen, uint64_t at, char *out, size_t n) {
  size_t i = 0;
  out[0] = 0;
  for (; at != ~0ull && i + 1 < n && at + 2 * i + 2 <= inlen; i++) {
    uint16_t c = (uint16_t)nt_u32(in + at + 2 * i);
    if (!c || c > 0x7e) break;
    out[i] = (char)c, out[i + 1] = 0;
  }
  return i;
}

// an answer that is a list of strings ({count, pointer to the pointers}, packed: CRYPT_CONTEXT_FUNCTIONS,
// CRYPT_CONTEXT_FUNCTION_PROVIDERS): strings one after another, each NUL-terminated
static uint32_t cng_strings(const char *list, uint32_t count, uint64_t out, uint32_t outlen, uint64_t iosb) {
  // as many as the buffer holds, the first first (the registry's order, the preferred first): bcrypt gives 0x180
  // bytes and asks no more, however it is answered (a list longer than that: an unknown protocol)
  uint32_t chars = 0, fit = 0;
  const char *p = list;
  for (; fit < count; fit++) {
    uint32_t c = chars + (uint32_t)strlen(p) + 1;
    if (0x10 + 8 * (fit + 1) + 2 * c > outlen) break;
    chars = c;
    p += strlen(p) + 1;
  }
  if (fit < count) NT_LOG("  CNG: %u of %u strings fit in %u bytes\n", fit, count, outlen);
  count = fit;
  uint32_t at = 0x10 + 8 * count, need = at + 2 * chars;
  if (!count) return 0xc0000023u;
  uint8_t *b = calloc(1, need);
  if (!b) return 0xc000009au;
  uint64_t q = 0x10;
  memcpy(b, &count, 4);
  memcpy(b + 8, &q, 8);
  p = list;
  for (uint32_t i = 0; i < count; i++) {
    q = at;
    memcpy(b + 0x10 + 8 * i, &q, 8);
    for (; *p; p++, at += 2) b[at] = (uint8_t)*p;
    at += 2, p++;
  }
  int bad = user_write(self->mm, out, b, need);
  free(b);
  if (bad) return NT_FAULT;
  nt_iosb(iosb, 0, need);
  return 0;
}

// a REG_MULTI_SZ's strings, as ASCII one after another (each NUL-terminated): how many
static uint32_t cng_multi(const char *path, const char *name, char *list, size_t n) {
  uint16_t w[NT_PATH];
  uint32_t len = nt_reg_read(path, name, w, sizeof w - 2), at = 0, count = 0;
  if (len > sizeof w - 2) len = sizeof w - 2;
  for (uint32_t i = 0; i < len / 2 && at + 1 < n; i++) {
    list[at++] = (char)w[i];
    if (!w[i]) { if (at == 1 || list[at - 2] == 0) { at--; break; } count++; }
  }
  return count;
}

// BCryptQueryProviderRegistration (op 2: the provider's name at the offset +8 gives, the mode, CRYPT_UM 1 or
// CRYPT_KM 2, at +0x10, the interface at +0x14), from the registry's Providers key: a packed CRYPT_PROVIDER_REG
// (no aliases), the mode's CRYPT_IMAGE_REG, one CRYPT_INTERFACE_REG with its functions (as many as 0x180 bytes
// hold, the first first). All ones for a NULL pointer, as the other answers
static uint32_t cng_registration(uint64_t in, uint32_t inlen, uint64_t out, uint32_t outlen, uint64_t iosb) {
  const uint64_t none = ~0ull;
  char prov[80], path[256], image[64] = "", list[NT_PATH];
  cng_string(in, inlen, nt_u64(in + 8), prov, sizeof prov);
  uint32_t mode = nt_u32(in + 0x10), iface = nt_u32(in + 0x14), flags = 0;
  const char *m = mode == 2 ? "KM" : "UM";
  snprintf(path, sizeof path, "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Providers\\%s\\%s", prov, m);
  uint16_t w[64] = {0};
  uint32_t l = nt_reg_read(path, "Image", w, sizeof w - 2);
  for (uint32_t i = 0; i < l / 2 && w[i] && i + 1 < sizeof image; i++) image[i] = (char)w[i], image[i + 1] = 0;
  size_t pl = strlen(path);
  snprintf(path + pl, sizeof path - pl, "\\%08X", iface);
  uint32_t count = cng_multi(path, "Functions", list, sizeof list);
  nt_reg_read(path, "Flags", &flags, 4);
  NT_LOG("  CNG registration of %s (%s, interface %#x): %s, %u functions (%u bytes out)\n", prov, m, iface, image, count, outlen);
  if (!image[0] || !count) return 0xc0000225u;  // STATUS_NOT_FOUND
  uint8_t b[0x180] = {0};
  uint32_t fit = 0, at = 0x58, il = 2 * ((uint32_t)strlen(image) + 1);
  const char *p = list;
  for (uint32_t chars = 0; fit < count; fit++) {  // (the pointers at 0x58, then the image's name, the functions)
    uint32_t c = chars + 2 * ((uint32_t)strlen(p) + 1);
    if (0x58 + 8 * (fit + 1) + il + c > sizeof b || 0x58 + 8 * (fit + 1) + il + c > outlen) break;
    chars = c;
    p += strlen(p) + 1;
  }
  if (!fit) return 0xc0000023u;
#define Q(o, v) do { uint64_t q_ = (v); memcpy(b + (o), &q_, 8); } while (0)
#define D(o, v) do { uint32_t d_ = (v); memcpy(b + (o), &d_, 4); } while (0)
  Q(8, none); Q(0x10, mode == 2 ? none : 0x20); Q(0x18, mode == 2 ? 0x20 : none);  // aliases, pUM, pKM
  D(0x28, 1); Q(0x30, 0x38); Q(0x38, 0x40);  // the image: its name (below), one interface
  D(0x40, iface); D(0x44, flags); D(0x48, fit); Q(0x50, 0x58);
  at = 0x58 + 8 * fit;
  Q(0x20, at);
  for (const char *c = image; *c; c++, at += 2) b[at] = (uint8_t)*c;
  at += 2;
  p = list;
  for (uint32_t i = 0; i < fit; i++) {
    Q(0x58 + 8 * i, at);
    for (; *p; p++, at += 2) b[at] = (uint8_t)*p;
    p++, at += 2;
  }
#undef Q
#undef D
  if (user_write(self->mm, out, b, at)) return NT_FAULT;
  nt_iosb(iosb, 0, at);
  return 0;
}

static uint32_t cng_resolve(uint64_t in, uint32_t inlen, uint64_t out, uint32_t outlen, uint64_t iosb) {
  const uint64_t none = ~0ull;
  char alg[64] = "";
  uint32_t op = nt_u32(in + 4);
  if (op == 2) return cng_registration(in, inlen, out, outlen, iosb);
  if (op == 0x10202 || op == 0x10302) {
    // a context's (+0x10; none: the default one) functions for an interface (+0x18), from the registry's
    // configuration (0x10202, function none: CRYPT_CONTEXT_FUNCTIONS); a function's providers (0x10302, the
    // function at +0x20: CRYPT_CONTEXT_FUNCTION_PROVIDERS, the one there is)
    char ctx[32], fn[80], path[256];
    if (!cng_string(in, inlen, nt_u64(in + 0x10), ctx, sizeof ctx)) strlcpy(ctx, "Default", sizeof ctx);
    uint32_t iface = (uint32_t)nt_u64(in + 0x18);
    cng_string(in, inlen, nt_u64(in + 0x20), fn, sizeof fn);
    NT_LOG("  CNG %s of %s %#x %s (%u bytes out)\n", op == 0x10202 ? "functions" : "providers", ctx, iface, fn, outlen);
    if (op == 0x10302) {  // (only a function the context configures: its key)
      uint32_t f;
      snprintf(path, sizeof path, "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Configuration\\Local\\%s\\%08X\\%s", ctx, iface, fn);
      if (!nt_reg_read(path, "Flags", &f, 4)) return 0xc0000225u;  // STATUS_NOT_FOUND
      const char *prov = iface == 0x10001 ? "Microsoft Software Key Storage Provider"
                         : iface == 0x10002 || iface == 0x10003 ? "Microsoft SSL Protocol Provider"
                                                                : "Microsoft Primitive Provider";
      return cng_strings(prov, 1, out, outlen, iosb);
    }
    snprintf(path, sizeof path, "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Cryptography\\Configuration\\Local\\%s\\%08X", ctx, iface);
    char list[2048];
    uint32_t count = cng_multi(path, "Functions", list, sizeof list);
    if (!count) return 0xc0000225u;  // STATUS_NOT_FOUND
    return cng_strings(list, count, out, outlen, iosb);
  }
  // (a form with a context first, 0x10202 after the 0x1A2B3C4D: the context at +0x10, the rest 8 bytes on)
  uint32_t k = nt_u32(in + 4) == 0x10202 ? 8 : 0;
  uint64_t at = nt_u64(in + 0x18 + k);
  for (size_t i = 0; at != none && i + 1 < sizeof alg && at + 2 * i + 2 <= inlen; i++) {
    uint16_t c = (uint16_t)nt_u32(in + at + 2 * i);
    if (!c || c > 0x7e) break;
    alg[i] = (char)c, alg[i + 1] = 0;
  }
  uint32_t iface = (uint32_t)nt_u64(in + 0x10 + k);
  if (!iface) iface = cng_interface(alg);
  int named = alg[0] != 0;
  if (!alg[0] && iface >= 1 && iface <= 7) {  // (no name: the interface's providers, of which there is one: its first)
    static const char *first[] = {"", "AES", "SHA256", "RSA", "DH", "RSA_SIGN", "RNG", "SP800_108_CTR_HMAC"};
    strlcpy(alg, first[iface], sizeof alg);
  }
  // NCrypt's, as the registry has them: key storage (Microsoft Software Key Storage Provider, in ncryptprov.dll),
  // Schannel's and its signatures' (the SSL context: Microsoft SSL Protocol Provider, in ncryptsslp.dll), for a
  // function (none named: the first listed)
  int ssl = iface == 0x10001 || iface == 0x10002 || iface == 0x10003;
  if (ssl && !alg[0])
    strlcpy(alg, iface == 0x10001 ? "KEY_STORAGE" : iface == 0x10002 ? "TLS_AES_256_GCM_SHA384" : "RSAE-PSS/SHA256", sizeof alg);
  NT_LOG("  CNG resolve %s (interface %#x, %u bytes out)\n", alg, iface, outlen);
  if (self->nt->debug > 1 || (self->nt->debug && (!named || !alg[0] || !iface)))  // (the request, one not known whole)
    for (uint32_t i = 0; i + 8 <= inlen && i < 0x100; i += 8) NT_LOG("    in +%#x: %#llx\n", i, (unsigned long long)nt_u64(in + i));
  if (!alg[0] || !iface) return 0xc0000225u;  // STATUS_NOT_FOUND
  // (in 0x180 bytes, as bcrypt asks: the strings at 0x80, 0xc0 and 0x100, 31 characters each; NCrypt's, longer
  // (a cipher suite's name, up to 75; the provider's, 39), at 0x68, 0x100 and 0x150)
  uint32_t fn = ssl ? 0x68 : 0x80, pv = ssl ? 0x100 : 0xc0, im = ssl ? 0x150 : 0x100;
  uint8_t b[0x180] = {0};
#define Q(o, v) do { uint64_t q_ = (v); memcpy(b + (o), &q_, 8); } while (0)
#define D(o, v) do { uint32_t d_ = (v); memcpy(b + (o), &d_, 4); } while (0)
  D(0, 1); Q(8, 0x10); Q(0x10, 0x18);  // cProviders, rgpProviders, rgpProviders[0]
  D(0x18, iface); Q(0x20, fn); Q(0x28, pv); D(0x30, 0); Q(0x38, none); Q(0x40, 0x58); Q(0x48, none);
  Q(0x58, im); D(0x60, 0);  // the user-mode image: its name, no flags
#undef Q
#undef D
  const char *provider = iface == 0x10001 ? "Microsoft Software Key Storage Provider"
                         : ssl           ? "Microsoft SSL Protocol Provider"
                                         : "Microsoft Primitive Provider";
  const char *image = iface == 0x10001 ? "ncryptprov.dll" : ssl ? "ncryptsslp.dll" : "bcryptprimitives.dll";
  for (size_t i = 0; alg[i] && fn + 2 * i + 2 < pv; i++) b[fn + 2 * i] = (uint8_t)alg[i];
  for (size_t i = 0; provider[i]; i++) b[pv + 2 * i] = (uint8_t)provider[i];
  for (size_t i = 0; image[i]; i++) b[im + 2 * i] = (uint8_t)image[i];
  if (outlen < sizeof b) return 0xc0000023u;  // STATUS_BUFFER_TOO_SMALL
  user_write(self->mm, out, b, sizeof b);
  nt_iosb(iosb, 0, sizeof b);
  return 0;
}

static uint32_t status_of(int e) {
  switch (e) {
    case ENOENT: return NT_MISSING;
    case EEXIST: return NT_COLLISION;
    case EACCES: case EPERM: return NT_DENIED;
    case ENOTDIR: return NT_PATH_MISSING;
    case EISDIR: return NT_IS_DIR;
    case ENOTEMPTY: return 0xc0000101u;
    case ENOSPC: return 0xc000007fu;
    case EROFS: return NT_DENIED;  // (a read-only mount's file written, as Windows answers it)
    case EXDEV: return 0xc00000d4u;  // STATUS_NOT_SAME_DEVICE: a rename out of a mount or into one
    case ELOOP: return 0xc0000280u;  // STATUS_REPARSE_POINT_NOT_RESOLVED
    case ENAMETOOLONG: return 0xc0000106u;  // STATUS_NAME_TOO_LONG
    case EBUSY: return 0xc0000043u;  // STATUS_SHARING_VIOLATION: a mount's place removed
    default: return 0xc0000001u;
  }
}

// "C:\Windows\System32\cmd.exe" to "Windows/System32/cmd.exe"
int nt_relative(const char *win, char *out, size_t n) {
  if (!((win[0] | 0x20) == 'c' && win[1] == ':')) return -1;
  const char *p = win + 2;
  while (*p == '\\' || *p == '/') p++;
  if (strlcpy(out, p, n) >= n) return -1;
  for (char *c = out; *c; c++) if (*c == '\\') *c = '/';
  size_t l = strlen(out);
  while (l && out[l - 1] == '/') out[--l] = 0;
  return 0;
}

// An object name (and the directory it is relative to) as a path under C:, or what it names otherwise
// (P_DOTS: a whole one with "." or ".." in it, which are Win32's to resolve and names no file can have here)
enum { P_FILE, P_KNOWN, P_DEVICE, P_OTHER, P_DOTS };
static int path_slash;  // the last nt_path's name ended in a separator: a directory's alone
static int path_volume;  // it was the drive itself, with no separator (\\.\C:): the volume, not its root directory
static int nt_path(uint64_t oa, char *out, size_t n, char *full, size_t fn) {
  char name[NT_PATH];
  path_slash = path_volume = 0;
  if (!oa || nt_string(nt_u64(oa + 0x10), name, sizeof name)) return -1;
  uint64_t dir = nt_u64(oa + 8);
  if (full) snprintf(full, fn, "%s", name);
  if (dir) {
    nt_handle *d = nt_get(dir);
    if (!d) return -1;
    if (d->kind == NT_DIR && !strcasecmp(d->path, "\\KnownDlls")) { snprintf(out, n, "%s", name); return P_KNOWN; }
    if (d->kind != NT_FILE) return -1;
    if (snprintf(out, n, "%s%s%s", d->path, *d->path && *name ? "/" : "", name) >= (int)n) return -1;
  } else {
    const char *p = name;
    static const char *const drive[] = {"\\??\\C:", "\\DosDevices\\C:", "\\GLOBAL??\\C:", "\\Device\\HarddiskVolume3", "\\??\\" NT_VOLUME};
    int found = 0;
    for (unsigned i = 0; i < sizeof drive / sizeof *drive && !found; i++) {
      size_t l = strlen(drive[i]);
      if (!strncasecmp(p, drive[i], l) && (p[l] == '\\' || !p[l])) { p += l; found = 1; }
    }
    path_volume = found && !*p;
    for (const char *c = found ? p : ""; (c = strchr(c, '\\'));) {
      size_t k = strcspn(++c, "\\");
      if ((k == 1 && *c == '.') || (k == 2 && c[0] == '.' && c[1] == '.')) return P_DOTS;
    }
    if (!found && !strncasecmp(p, "\\SystemRoot", 11) && (p[11] == '\\' || !p[11])) {
      snprintf(out, n, "Windows%s", p + 11);
      p = NULL;
    } else if (!found) {
      if (!strncasecmp(p, "\\KnownDlls\\", 11)) { snprintf(out, n, "%s", p + 11); return P_KNOWN; }
      snprintf(out, n, "%s", p);
      return !strncasecmp(p, "\\Device\\", 8) || !strncasecmp(p, "\\??\\", 4) ? P_DEVICE : P_OTHER;
    }
    if (p) {
      while (*p == '\\') p++;
      snprintf(out, n, "%s", p);
    }
  }
  for (char *c = out; *c; c++) if (*c == '\\') *c = '/';
  size_t l = strlen(out);
  path_slash = l && out[l - 1] == '/';
  while (l && out[l - 1] == '/') out[--l] = 0;
  // "." and ".." stay inside C:
  char norm[NT_PATH] = "";
  for (char *s = out, *e; *s; s = e + (*e != 0)) {
    e = strchr(s, '/');
    if (!e) e = s + strlen(s);
    size_t k = (size_t)(e - s);
    if (!k || (k == 1 && s[0] == '.')) continue;
    if (k == 2 && s[0] == '.' && s[1] == '.') {
      char *slash = strrchr(norm, '/');
      if (slash) *slash = 0; else *norm = 0;
      continue;
    }
    if (*norm) strlcat(norm, "/", sizeof norm);
    size_t m = strlen(norm);
    if (m + k + 1 < sizeof norm) { memcpy(norm + m, s, k); norm[m + k] = 0; }
  }
  strlcpy(out, norm, n);
  return P_FILE;
}

static uint64_t filetime(struct timespec ts) {
  return ((uint64_t)ts.tv_sec + 11644473600ull) * 10000000ull + (uint64_t)ts.tv_nsec / 100;
}

static int is_dir(const struct stat *st) { return S_ISDIR(st->st_mode) || (S_ISLNK(st->st_mode) && st->st_flags == NT_LINK_DIR); }
static uint32_t attributes(const struct stat *st, const char *path) {
  uint32_t a = (is_dir(st) ? 0x10 : 0) | (S_ISLNK(st->st_mode) ? 0x400 : 0);
  const char *b = strrchr(path, '/');
  b = b ? b + 1 : path;
  if (*b == '.' && b[1] && strcmp(b, "..")) a |= 2;
  if (!(st->st_mode & 0200)) a |= 1;
  if (S_ISREG(st->st_mode)) a |= 0x20;  // (FILE_ATTRIBUTE_ARCHIVE, as every file NTFS writes: always, here)
  return a ? a : 0x80;
}

// FILE_BASIC_INFORMATION (40) and FILE_NETWORK_OPEN_INFORMATION (56)
static void basic(const struct stat *st, const char *path, uint8_t *b) {
  uint64_t t[4] = {filetime(st->st_birthtimespec), filetime(st->st_atimespec), filetime(st->st_mtimespec), filetime(st->st_ctimespec)};
  memcpy(b, t, 32);
  uint32_t a = attributes(st, path);
  memcpy(b + 32, &a, 4);
  memset(b + 36, 0, 4);
}
static void network_open(const struct stat *st, const char *path, uint8_t *b) {
  basic(st, path, b);
  uint64_t alloc = S_ISDIR(st->st_mode) ? 0 : ((uint64_t)st->st_size + 4095) & ~4095ull, eof = S_ISDIR(st->st_mode) ? 0 : (uint64_t)st->st_size;
  uint32_t a = attributes(st, path);
  memcpy(b + 32, &alloc, 8);
  memcpy(b + 40, &eof, 8);
  memcpy(b + 48, &a, 4);
  memset(b + 52, 0, 4);
}

// a name not found (nt_fs_find's -ENOENT), and its directory missing (-ENOTDIR): STATUS_OBJECT_PATH_NOT_FOUND,
// what makes cmd's mkdir make the directories above
static uint32_t missing(int e) { return status_of(-e); }

// a handle's file: its attributes as its name has them (an image's file has no descriptor of its own)
static int is_pipe_dir(const nt_handle *o) { return o->kind == NT_DIR && !strcmp(o->path, "\\Device\\NamedPipe"); }
static void pipe_dir_stat(struct stat *st) { memset(st, 0, sizeof *st), st->st_mode = S_IFDIR | 0700, st->st_nlink = 1; }
static int handle_stat(nt_handle *o, struct stat *st) {
  if (is_pipe_dir(o)) return pipe_dir_stat(st), 0;
  char p[NT_PATH];
  if (o->link) return strlcpy(p, o->path, sizeof p) >= sizeof p || nt_fs_entry(p, sizeof p, st) || !S_ISLNK(st->st_mode) ? -1 : 0;
  if (o->kind == NT_FILE && !nt_fs_stat(o->path, st)) return 0;
  return o->fd >= 0 ? fstat(o->fd, st) : -1;
}

// ---- named pipes: a host socket pair each; the server's end when made, the client's when its name is opened.
// The server's wait for its client (FSCTL_PIPE_LISTEN) is pending till a client opens the name; one that came
// first is told of as STATUS_PIPE_CONNECTED, as Windows does
// an instance of a pipe as its server's handles hold it: the pipe is there while one of them is
typedef struct nt_pipe {
  int refs;
  char name[256];
  uint32_t type, share, max, in, out;  // its type, whom it is open to (share: 1 its reader, 2 its writer), its
  uint64_t wait;  // instances at most, its buffers' sizes; how long a wait for it is unless told (ms)
  struct nt_pipe *next;
} nt_pipe;
static nt_pipe *servers;

typedef struct pipe_end {
  char name[256];
  int fd;  // the client's end (-1: taken, the client connected)
  int end;  // the server's end, in pipe_ends
  int off;  // disconnected: no client till the server waits for one
  nt_pipe *srv;
  nt_op *listen;  // the server's wait for it
  struct pipe_end *next;
} pipe_end;
static pipe_end *pipes;

static int pipe_name(const char *full, char *out, size_t n) {
  static const char *const prefixes[] = {"\\Device\\NamedPipe\\", "\\??\\pipe\\", "\\DosDevices\\pipe\\", "\\GLOBAL??\\pipe\\"};
  for (unsigned i = 0; i < sizeof prefixes / sizeof *prefixes; i++) {
    size_t l = strlen(prefixes[i]);
    if (!strncasecmp(full, prefixes[i], l)) { strlcpy(out, full + l, n); return 0; }
  }
  return -1;
}

// npfs's other names of a pipe (each value of its Aliases key names a pipe, the value's strings the others): lsass's
// is samr, lsarpc and netlogon too, which RPC's clients open
static struct { char alias[64], name[64]; } pipe_aliases[16];
static int npipe_aliases = -1;
static void add_alias(const char *name, uint32_t type, const uint8_t *data, uint32_t len, void *arg) {
  (void)arg;
  if (type != 7) return;  // REG_MULTI_SZ
  char s[64];
  size_t n = 0;
  for (uint32_t i = 0; i + 1 < len; i += 2) {
    if (data[i] | data[i + 1]) {
      if (n < sizeof s - 1) s[n++] = (char)data[i];
      continue;
    }
    if (!n || npipe_aliases == sizeof pipe_aliases / sizeof *pipe_aliases) break;
    s[n] = 0, n = 0;
    strlcpy(pipe_aliases[npipe_aliases].alias, s, sizeof pipe_aliases->alias);
    strlcpy(pipe_aliases[npipe_aliases++].name, name, sizeof pipe_aliases->name);
  }
}
static void unalias(char *name, size_t n) {
  if (npipe_aliases < 0) {
    npipe_aliases = 0;
    nt_reg_values("\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Npfs\\Aliases", add_alias, NULL);
  }
  for (int i = 0; i < npipe_aliases; i++)
    if (!strcasecmp(name, pipe_aliases[i].alias)) { strlcpy(name, pipe_aliases[i].name, n); return; }
}

// a name under OBJECT_ATTRIBUTES, if it is a pipe's (relative to the pipe directory, or absolute)
static int pipe_of(uint64_t oa, char *out, size_t n) {
  char name[512];
  if (!oa || nt_string(nt_u64(oa + 0x10), name, sizeof name)) return -1;
  uint64_t dir = nt_u64(oa + 8);
  if (dir) {
    nt_handle *d = nt_get(dir);
    if (d && d->kind == NT_STD && !*name && !strncmp(d->path, "anonymous ", 10)) {  // an unnamed pipe's client end,
      strlcpy(out, d->path, n);                                                      // under its server's handle
      return 0;
    }
    if (!d || d->kind != NT_DIR || strcmp(d->path, "\\Device\\NamedPipe")) return -1;
    strlcpy(out, name, n);
    return 0;
  }
  return pipe_name(name, out, n);
}

// a pipe's ends, each known by its socket's inode, which its handles' duplicates share (and which a later socket
// may have again: a pipe's ends are written anew as it is made). A message pipe's (PIPE_TYPE_MESSAGE): each message a
// 32-bit length and its bytes on the stream, read a message at a time (one longer than the buffer read in parts,
// STATUS_BUFFER_OVERFLOW till its last). The processes that made the pipe and opened it (0: none yet)
// (nowait: PIPE_NOWAIT, a mode of the end's; writes: requests not all written yet; owed: what is left of a message
// whose write was cancelled in its middle, sent before the next; bytes: a message pipe's read as bytes, whatever
// messages they came in; unbuffered: no quota for what this end writes, a write done as the other end (peer) has
// read it: sent and taken, the bytes written here and those read here)
static struct { ino_t ino; int message, bytes, nowait, writes, peer, unbuffered; uint32_t left; uint64_t sent, taken; uint64_t server, client; uint8_t *owed; size_t nowed; } pipe_ends[4096];
static int npipe_ends;
static int pipe_end_of(int fd) {
  struct stat st;
  if (fd < 0 || fstat(fd, &st) || !S_ISSOCK(st.st_mode)) return -1;
  for (int k = 0; k < npipe_ends; k++) if (pipe_ends[k].ino == st.st_ino) return k;
  return -1;
}
static int msg_end(int fd) {
  int k = pipe_end_of(fd);
  return k >= 0 && pipe_ends[k].message ? k : -1;
}
static void pipe_end_add(int fd, int message, uint32_t room) {
  struct stat st;
  uint32_t least = message ? 131072 : 4096;  // (a message goes in whole)
  int k = pipe_end_of(fd), size = (int)(room < least ? least : room > 1048576 ? 1048576 : room);
  fcntl(fd, F_SETFL, O_NONBLOCK);  // (MSG_DONTWAIT is not for send on macOS)
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
  if (k < 0 && npipe_ends < (int)(sizeof pipe_ends / sizeof *pipe_ends) && !fstat(fd, &st)) pipe_ends[k = npipe_ends++].ino = st.st_ino;
  if (k < 0) return;
  free(pipe_ends[k].owed);
  ino_t ino = pipe_ends[k].ino;
  memset(&pipe_ends[k], 0, sizeof pipe_ends[k]);
  pipe_ends[k].ino = ino, pipe_ends[k].message = message, pipe_ends[k].server = self->nt->pid;
  pipe_ends[k].bytes = 1, pipe_ends[k].peer = -1;
}
// what of a message pipe's next message fits len, into b: its bytes (0 for an empty message), -1 and errno
// (EAGAIN: no whole message there), -2 at the pipe's end; *more when some of the message is left
static ssize_t msg_read(int k, int fd, uint8_t *b, size_t len, int *more) {
  *more = 0;
  if (!pipe_ends[k].left) {
    uint32_t n;
    int there = 0;
    ssize_t r = recv(fd, &n, 4, MSG_PEEK | MSG_DONTWAIT);
    if (r == 0) return -2;
    if (r < 0) return -1;
    if (r < 4 || ioctl(fd, FIONREAD, &there) || (uint32_t)there < n + 4) {
      struct pollfd p = {fd, POLLOUT, 0};  // (a message still being written; one never to be: its writer is gone)
      if (poll(&p, 1, 0) > 0 && p.revents & POLLHUP) return -2;
      errno = EAGAIN;
      return -1;
    }
    recv(fd, &n, 4, 0);
    pipe_ends[k].taken += 4;
    if (!n) return 0;
    pipe_ends[k].left = n;
  }
  size_t want = len < pipe_ends[k].left ? len : pipe_ends[k].left;
  ssize_t r = want ? recv(fd, b, want, MSG_WAITALL) : 0;
  if (r <= 0 && want) return -2;
  pipe_ends[k].left -= (uint32_t)r;
  pipe_ends[k].taken += (uint64_t)r;
  *more = pipe_ends[k].left > 0;
  return r;
}

static void pipe_ready(nt_op *op);

void nt_pipe_retain(nt_handle *o) { if (o->pipe) o->pipe->refs++; }
// a server's handle closed: with the last the instance is gone, and its client's end if none took it
static void pipe_closed(nt_handle *o) {
  nt_pipe *s = o->pipe;
  o->pipe = NULL;
  if (!s || --s->refs > 0) return;
  for (nt_pipe **p = &servers; *p; p = &(*p)->next) if (*p == s) { *p = s->next; break; }
  for (pipe_end **p = &pipes, *e; (e = *p);) {
    if (e->srv != s) { p = &e->next; continue; }
    if (e->fd >= 0) close(e->fd);
    if (e->listen) e->listen->data = NULL;
    *p = e->next;
    free(e);
  }
  free(s);
}

// a write to a pipe's end: all of it at once if there is room, else the rest as the reader makes some
typedef struct pipe_out {
  uint8_t *m;
  size_t at, total;
  uint32_t len;  // what it is done with
  int end;
  uint64_t mark;  // an unbuffered end's: how much its peer has read once it has read this
  nt_op *op;
  struct pipe_out *next;
} pipe_out;
static pipe_out *unread;  // those all sent, their reader still to come
static void pipe_out_free(pipe_out *w) {
  for (pipe_out **p = &unread; *p; p = &(*p)->next) if (*p == w) { *p = w->next; break; }
  pipe_ends[w->end].writes--;
  free(w->m);
  free(w);
}
static void pipe_wrote(nt_op *op, uint32_t st, uint64_t n) {
  pipe_out_free(op->data);
  nt_op_done(op, st, n);
}
// end k has read: the writes of its peer's that waited for that done
static void pipe_taken(int k) {
  for (pipe_out *w = unread, *next; w; w = next) {
    next = w->next;
    if (pipe_ends[w->end].peer == k && w->mark <= pipe_ends[k].taken) pipe_wrote(w->op, 0, w->len);
  }
}
static void pipe_write_cancel(nt_op *op) {
  pipe_out *w = op->data;
  int k = w->end;
  if (pipe_ends[k].message && w->at) {
    free(pipe_ends[k].owed);
    pipe_ends[k].nowed = w->total - w->at;
    if ((pipe_ends[k].owed = malloc(pipe_ends[k].nowed + 1))) memcpy(pipe_ends[k].owed, w->m + w->at, pipe_ends[k].nowed);
    else pipe_ends[k].nowed = 0;
  }
  pipe_out_free(w);
}
// a write all sent, of an end with no buffer: done when it is read (polled till then for its reader's end alone)
static void pipe_unread(nt_op *op) {
  pipe_out *w = op->data;
  int peer = pipe_ends[w->end].peer;
  w->mark = pipe_ends[w->end].sent;
  if (peer < 0 || pipe_ends[peer].taken >= w->mark) { pipe_wrote(op, 0, w->len); return; }
  w->op = op;
  w->next = unread, unread = w;
  op->events = 0;
}
static void pipe_write_ready(nt_op *op) {
  pipe_out *w = op->data;
  if (w->op) { pipe_wrote(op, 0xc00000b1u, 0); return; }  // (its reader gone, that much unread)
  while (w->at < w->total) {
    ssize_t r = send(op->fd, w->m + w->at, w->total - w->at, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0 && (errno == EAGAIN || errno == ENOBUFS)) return;
    if (r <= 0) { pipe_wrote(op, 0xc00000b1u, 0); return; }  // STATUS_PIPE_CLOSING
    w->at += (size_t)r;
    pipe_ends[w->end].sent += (uint64_t)r;
  }
  if (pipe_ends[w->end].unbuffered) pipe_unread(op);
  else pipe_wrote(op, 0, w->len);
}
// len bytes at buf written: STATUS_PENDING when they do not fit and the request can wait (later), else its status
// and what it wrote (*done), the thread waiting for the room
static uint32_t pipe_write(nt_handle *o, uint64_t *a, uint64_t buf, uint32_t len, int later, uint64_t *done) {
  int k = pipe_end_of(o->fd), message = pipe_ends[k].message;
  size_t owed = pipe_ends[k].nowed, head = owed + (message ? 4 : 0), at = 0, total = head + len;
  if (message && len > 65536) return NT_INVALID;
  uint8_t *m = malloc(total + 1);
  if (!m) return NT_NOMEM;
  if (owed) memcpy(m, pipe_ends[k].owed, owed);
  if (message) memcpy(m + owed, &len, 4);
  if (len && user_read(self->mm, buf, m + head, len)) { free(m); return NT_FAULT; }
  free(pipe_ends[k].owed);
  pipe_ends[k].owed = NULL, pipe_ends[k].nowed = 0;
  while (at < total && !pipe_ends[k].writes) {
    ssize_t r = send(o->fd, m + at, total - at, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0 && (errno == EAGAIN || errno == ENOBUFS)) break;
    if (r <= 0) { free(m); return 0xc00000b1u; }  // STATUS_PIPE_CLOSING
    at += (size_t)r;
    pipe_ends[k].sent += (uint64_t)r;
  }
  *done = len;
  int wait = pipe_ends[k].unbuffered && !pipe_ends[k].nowait && total;  // (till it is read)
  if (at == total && !wait && (total || !pipe_ends[k].writes)) { free(m); return 0; }
  if (pipe_ends[k].nowait) {  // (as much as fits; a message whole or not at all)
    if (at < head) *done = 0;
    else if (!message) *done = at - head;
    if (message && at) {
      if ((pipe_ends[k].owed = malloc(total - at))) memcpy(pipe_ends[k].owed, m + at, pipe_ends[k].nowed = total - at);
    }
    free(m);
    return 0;
  }
  uint64_t none[5] = {0};
  nt_op *op = nt_op_new(o, later ? a : none);
  pipe_out *w = op ? calloc(1, sizeof *w) : NULL;
  if (!w) { free(m); free(op); return NT_NOMEM; }
  nt_op_result r = {0};
  *w = (pipe_out){.m = m, .at = at, .total = total, .len = len, .end = k};
  pipe_ends[k].writes++;
  op->data = w;
  op->cancel = pipe_write_cancel;
  op->events = POLLOUT;
  if (at == total && total) {
    op->wait = &r;
    pipe_unread(op);
    if (r.done) return 0;
    op->wait = NULL;
  }
  nt_op_wait_fd(op, o->fd, pipe_write_ready);
  if (later) return NT_PENDING;
  return nt_op_wait(op, &r, done);
}

// a new pair of ends: the server's descriptor, the client's kept for who opens the pipe's name
static int pipe_pair(nt_pipe *s, int off) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return -errno;
  fcntl(sv[0], F_SETFD, FD_CLOEXEC);
  fcntl(sv[1], F_SETFD, FD_CLOEXEC);
  for (int i = 0; i < 2; i++) pipe_end_add(sv[i], s->type == 1, s->in > s->out ? s->in : s->out);  // FILE_PIPE_MESSAGE_TYPE
  int k = pipe_end_of(sv[0]), c = pipe_end_of(sv[1]);  // (what the server writes in the out quota, the client in the in one)
  if (k >= 0 && c >= 0) pipe_ends[k].peer = c, pipe_ends[c].peer = k, pipe_ends[k].unbuffered = !s->out, pipe_ends[c].unbuffered = !s->in;
  pipe_end *e = calloc(1, sizeof *e), **p = &pipes;
  strlcpy(e->name, s->name, sizeof e->name);
  e->fd = sv[1], e->srv = s, e->off = off, e->end = pipe_end_of(sv[0]);
  while (*p) p = &(*p)->next;  // (the last, after those made before it)
  *p = e;
  return sv[0];
}
static nt_pipe *pipe_named(const char *name, uint32_t *n) {
  nt_pipe *first = NULL;
  *n = 0;
  for (nt_pipe *s = servers; s; s = s->next)
    if (!strcasecmp(s->name, name)) { (*n)++; first = s; }  // (the first made: the list has the last one first)
  return first;
}

// (*h, access, object attributes, IOSB, share, disposition, options, type, read mode, completion mode, instances at
// most, in and out quotas, timeout)
static uint32_t create_pipe(uint64_t *a) {
  char name[256];
  if (pipe_of(a[2], name, sizeof name)) return 0xc0000033u;  // STATUS_OBJECT_NAME_INVALID
  unalias(name, sizeof name);
  static unsigned anonymous;
  if (!*name) snprintf(name, sizeof name, "anonymous %u", ++anonymous);
  uint32_t n, disp = (uint32_t)a[5];
  nt_pipe *is = pipe_named(name, &n);
  if (is && disp == 2) return NT_DENIED;  // (FILE_CREATE: FILE_FLAG_FIRST_PIPE_INSTANCE)
  if (!is && disp == 1) return NT_MISSING;
  if (is && n >= is->max) return 0xc00000abu;  // STATUS_INSTANCE_NOT_AVAILABLE
  nt_pipe *s = calloc(1, sizeof *s);
  if (!s) return NT_NOMEM;
  strlcpy(s->name, name, sizeof s->name);
  int64_t wait = a[13] ? (int64_t)nt_u64(a[13]) : 0;
  s->refs = 1, s->type = (uint32_t)a[7], s->share = (uint32_t)a[4] & 3 ? (uint32_t)a[4] & 3 : 3;
  s->max = is ? is->max : (uint32_t)a[10], s->in = (uint32_t)a[11], s->out = (uint32_t)a[12];
  s->wait = wait < 0 ? (uint64_t)-wait / 10000 : 50;
  int fd = pipe_pair(s, 0);
  if (fd < 0) { free(s); return status_of(-fd); }
  s->next = servers;
  servers = s;
  uint64_t h = nt_new(NT_STD, name, fd);
  if (!h) {
    nt_handle gone = {.pipe = s};
    pipe_closed(&gone);
    close(fd);
    return 0xc000009au;
  }
  nt_get(h)->pipe = s;
  nt_get(h)->mode = (uint32_t)a[6] & 0x30;
  int k = pipe_end_of(fd);
  if (k >= 0) pipe_ends[k].nowait = (uint32_t)a[9] == 1, pipe_ends[k].bytes = (uint32_t)a[8] != 1;  // FILE_PIPE_MESSAGE_MODE
  nt_put64(a[0], h);
  nt_iosb(a[3], 0, 2);
  NT_LOG("  pipe %s made (quotas %u in, %u out)\n", name, s->in, s->out);
  return 0;
}

static uint32_t open_pipe(uint64_t hp, uint64_t oa, uint64_t io, uint32_t access, uint32_t opts) {
  char name[256];
  if (pipe_of(oa, name, sizeof name)) return NT_UNIMPLEMENTED;
  unalias(name, sizeof name);
  if (!*name) {  // the pipe directory itself
    uint64_t h = nt_new(NT_DIR, "\\Device\\NamedPipe", -1);
    nt_put64(hp, h);
    nt_iosb(io, 0, 1);
    return h ? 0 : 0xc000009au;
  }
  uint32_t n;
  nt_pipe *is = pipe_named(name, &n);
  if (!is) return NT_MISSING;
  if (((access & 0x90000001u) && !(is->share & 1)) || ((access & 0x50000002u) && !(is->share & 2))) return NT_DENIED;
  // the first instance made whose server waits for a client, else the first made which has none
  pipe_end **first = NULL;
  for (pipe_end **p = &pipes, *e; (e = *p); p = &e->next)
    if (e->fd >= 0 && !e->off && !strcasecmp(e->name, name) && (!first || (e->listen && !(*first)->listen))) first = p;
  if (first) {
    pipe_end **p = first, *e = *p;
    uint64_t h = nt_new(NT_STD, name, e->fd);
    if (!h) return 0xc000009au;
    nt_get(h)->mode = opts & 0x30;
    e->fd = -1;
    if (e->end >= 0) pipe_ends[e->end].client = self->nt->pid;
    int k = pipe_end_of(nt_get(h)->fd);
    if (k >= 0) pipe_ends[k].client = self->nt->pid;
    NT_LOG("  [%llx.%x] pipe %s opened as %#llx%s\n", (unsigned long long)self->nt->pid, (unsigned)self->tid, name, (unsigned long long)h, e->listen ? "" : " (no server waits yet)");
    if (e->listen) {  // (the server's wait done)
      nt_op_done(e->listen, 0, 0);
      *p = e->next;
      free(e);
    }
    nt_put64(hp, h);
    nt_iosb(io, 0, 1);
    return 0;
  }
  return 0xc00000acu;  // STATUS_PIPE_NOT_AVAILABLE: ERROR_PIPE_BUSY
}

static void listen_off(nt_op *op) { if (op->data) ((pipe_end *)op->data)->listen = NULL; }
// FSCTL_PIPE_LISTEN (ConnectNamedPipe): done when a client opens the pipe's name
static uint32_t pipe_listen(nt_handle *o, uint64_t *a) {
  NT_LOG("  [%llx.%x] pipe %s: a wait for a client on %#llx\n", (unsigned long long)self->nt->pid, (unsigned)self->tid, o->path, (unsigned long long)a[0]);
  if (o->pipe) {
    pipe_end **p = &pipes, *e;
    while ((e = *p) && e->srv != o->pipe) p = &e->next;
    if (!e || e->fd < 0) {  // (connected before; its client gone since: STATUS_PIPE_CLOSING)
      if (e) { *p = e->next; free(e); }
      struct pollfd gone = {o->fd, POLLOUT, 0};
      return poll(&gone, 1, 0) > 0 && gone.revents & (POLLHUP | POLLERR) ? 0xc00000b1u : 0xc00000b2u;
    }
    if (e->listen) return 0xc0000010u;
    nt_op *op = nt_op_new(o, a);
    if (!op) return NT_NOMEM;
    e->off = 0;
    op->data = e;
    op->cancel = listen_off;
    e->listen = op;
    nt_op_keep(op);
    if (!(o->mode & 0x30)) return NT_PENDING;
    nt_op_result r = {0};
    uint64_t n;
    return nt_op_wait(op, &r, &n);
  }
  return 0xc00000b2u;  // (a pipe not made here: its client is its other end)
}

// FSCTL_PIPE_DISCONNECT (DisconnectNamedPipe): the client's end cut off, and a new one for the next, which the
// server waits for with FSCTL_PIPE_LISTEN
static uint32_t pipe_disconnect(nt_handle *o, uint64_t *a) {
  if (!o->pipe) shutdown(o->fd, SHUT_RDWR);
  else {
    pipe_end **p = &pipes, *e;
    while ((e = *p) && e->srv != o->pipe) p = &e->next;
    if (e) {
      if (e->fd >= 0) close(e->fd);
      if (e->listen) nt_op_done(e->listen, 0xc00000b0u, 0);
      *p = e->next;
      free(e);
    }
    for (nt_op *op; (op = nt_op_find(o, pipe_ready));) nt_op_done(op, 0xc00000b0u, 0);  // STATUS_PIPE_DISCONNECTED
    for (nt_op *op; (op = nt_op_find(o, pipe_write_ready));) pipe_wrote(op, 0xc00000b0u, 0);
    int k = pipe_end_of(o->fd), nowait = k >= 0 && pipe_ends[k].nowait, bytes = k >= 0 && pipe_ends[k].bytes, fd = pipe_pair(o->pipe, 1);
    if (fd < 0) return status_of(-fd);
    shutdown(o->fd, SHUT_RDWR);
    dup2(fd, o->fd);
    fcntl(o->fd, F_SETFD, FD_CLOEXEC);
    close(fd);
    if ((k = pipe_end_of(o->fd)) >= 0) pipe_ends[k].nowait = nowait, pipe_ends[k].bytes = bytes;
  }
  nt_iosb(a[4], 0, 0);
  return 0;
}

// FSCTL_PIPE_WAIT (WaitNamedPipe) on the pipe directory: {timeout, name's length, whether the timeout is told; name}:
// till an instance of the pipe has room for a client
static uint32_t pipe_wait(uint64_t *a) {
  uint32_t inlen = (uint32_t)a[7], nl = inlen >= 14 ? nt_u32(a[6] + 8) : 0;
  char name[256];
  uint16_t w[256];
  if (!nl || nl > sizeof w - 2 || 14 + nl > inlen) return NT_INVALID;
  if (user_read(self->mm, a[6] + 14, w, nl)) return NT_FAULT;
  size_t k = 0;
  for (uint32_t i = 0; i < nl / 2; i++) name[k++] = w[i] < 0x80 ? (char)w[i] : '?';
  name[k] = 0;
  unalias(name, sizeof name);
  int told = nt_u32(a[6] + 12) & 0xff;
  int64_t t = (int64_t)nt_u64(a[6]);
  uint64_t start = nt_now_ms();
  for (;;) {
    uint32_t n;
    nt_pipe *is = pipe_named(name, &n);
    if (!is) return NT_MISSING;
    for (pipe_end *e = pipes; e; e = e->next)
      if (e->fd >= 0 && !e->off && !strcasecmp(e->name, name)) { nt_iosb(a[4], 0, 0); return 0; }
    uint64_t past = nt_now_ms() - start, ms = !told ? is->wait : t == INT64_MIN ? UINT64_MAX : t < 0 ? (uint64_t)-t / 10000 : 0;
    if (self->dead) return 0xc000004bu;
    if (past >= ms) return 0xc00000b5u;  // STATUS_IO_TIMEOUT
    nt_nap(ms - past < 20 ? (int)(ms - past) : 20);
  }
}

// FilePipeInformation {read mode, completion mode} and FilePipeLocalInformation {type, direction, instances at most,
// now, in quota, bytes to read, out quota, room to write, state, end}
static uint32_t pipe_query(nt_handle *o, uint32_t cls, uint8_t *b) {
  int k = pipe_end_of(o->fd);
  uint32_t v[10] = {0}, n;
  if (k < 0) return 0;
  if (cls == 23) {
    v[0] = pipe_ends[k].message && !pipe_ends[k].bytes, v[1] = (uint32_t)pipe_ends[k].nowait;
    memcpy(b, v, 8);
    return 8;
  }
  nt_pipe *s = o->pipe ? o->pipe : pipe_named(o->path, &n);
  int there = 0;
  ioctl(o->fd, FIONREAD, &there);
  pipe_end *e = pipes;
  while (e && (!o->pipe || e->srv != s)) e = e->next;
  v[0] = (uint32_t)pipe_ends[k].message;
  v[1] = !s || s->share == 3 ? 2 : s->share == 1 ? 1 : 0;
  v[2] = s ? s->max : 1;
  if (s) pipe_named(s->name, &v[3]);
  v[4] = s ? s->in : 65536, v[5] = (uint32_t)there, v[6] = v[7] = s ? s->out : 65536;
  v[8] = e && e->off ? 1 : e && e->fd >= 0 ? 2 : 3;  // disconnected, listening, connected
  v[9] = o->pipe != NULL;
  memcpy(b, v, 40);
  return 40;
}

// FSCTL_PIPE_PEEK (PeekNamedPipe): FILE_PIPE_PEEK_BUFFER {state, bytes there, messages, the message's length
// (what is left of it), data}, nothing taken
static uint32_t pipe_peek(nt_handle *o, uint64_t *a) {
  uint64_t out = a[8];
  uint32_t outlen = (uint32_t)a[9];
  if (outlen < 16) return 0xc0000023u;
  static uint8_t tmp[65536 + 4];
  ssize_t got = recv(o->fd, tmp, sizeof tmp, MSG_PEEK | MSG_DONTWAIT);
  if (got == 0) return 0xc000014bu;  // STATUS_PIPE_BROKEN
  if (got < 0) got = 0;
  uint32_t v[4] = {3, 0, 0, 0}, skip = 0, msg = 0;  // FILE_PIPE_CONNECTED_STATE
  int k = msg_end(o->fd);
  if (k >= 0 && pipe_ends[k].left) msg = pipe_ends[k].left;
  else if (k >= 0 && got >= 4) { memcpy(&msg, tmp, 4); skip = 4; }
  uint32_t avail = (uint32_t)got - skip;
  if (k >= 0 && avail > msg) avail = msg;
  v[1] = k >= 0 ? (uint32_t)got - skip : avail;
  v[2] = k >= 0 && (msg || skip) ? 1 : 0;
  v[3] = msg;
  uint32_t n = avail < outlen - 16 ? avail : outlen - 16;
  user_write(self->mm, out, v, 16);
  if (n) user_write(self->mm, out + 16, tmp + skip, n);
  uint32_t st = n < avail ? 0x80000005u : 0;
  nt_iosb(a[4], st, 16 + n);
  return st;
}

// an overlapped read of a pipe's, done when there is data
static void pipe_ready(nt_op *op) {
  uint8_t tmp[65536];
  size_t len = op->len < sizeof tmp ? op->len : sizeof tmp;
  int k = msg_end(op->fd), more = 0;
  if (!op->len) {  // (a read of no bytes, how libuv waits for data: done when there is some, which stays)
    char c;
    ssize_t n = recv(op->fd, &c, 1, MSG_DONTWAIT | MSG_PEEK);
    if (n < 0 && errno == EAGAIN) return;
    nt_op_done(op, n <= 0 ? 0xc000014bu : k >= 0 && !pipe_ends[k].bytes ? 0x80000005u : 0, 0);
    return;
  }
  ssize_t r = k >= 0 ? msg_read(k, op->fd, tmp, len, &more) : recv(op->fd, tmp, len, MSG_DONTWAIT);
  if (r == -1 && errno == EAGAIN) { op->rest = k >= 0 ? nt_now_ms() + 1 : 0; return; }  // (a message's rest to come)
  while (k >= 0 && pipe_ends[k].bytes) {  // (as bytes: as many messages' as there are and fit)
    int whole = !more;
    more = 0;
    ssize_t m = whole && r >= 0 && (size_t)r < len ? msg_read(k, op->fd, tmp + r, len - (size_t)r, &more) : -1;
    if (m <= 0) { more = 0; break; }
    r += m;
  }
  int end = pipe_end_of(op->fd);
  if (k < 0 && end >= 0 && r > 0) pipe_ends[end].taken += (uint64_t)r;
  if (r > 0 && user_write(op->mm, op->buf, tmp, (size_t)r)) { nt_op_done(op, NT_FAULT, 0); return; }
  if (k < 0 && r == 0) r = -2;
  nt_op_done(op, r < 0 ? 0xc000014bu : more ? 0x80000005u : 0, r > 0 ? (uint64_t)r : 0);  // (STATUS_PIPE_BROKEN)
  if (end >= 0) pipe_taken(end);
}

// ---- sharing: the files open now, the container's processes' all, each with what it was opened for and what it lets
// others open it for (1 read, 2 write, 4 delete). An open that asks for another's file in a way that one does not
// share, or does not share what the other has, is refused. One opened for its attributes alone takes no part
typedef struct nt_share {
  int refs;  // the handles it is open by
  char *path;
  uint8_t has, lets;
  struct nt_share *next;
} nt_share;
static nt_share *shares[256];
static nt_share **share_bucket(const char *path) {
  uint32_t h = 2166136261u;
  for (; *path; path++) h = (h ^ (uint8_t)tolower((uint8_t)*path)) * 16777619u;
  return &shares[(h ^ h >> 8 ^ h >> 16) & 255];
}
static uint8_t share_of(uint32_t access) {
  if (access & 0x12000000) return 7;  // GENERIC_ALL, MAXIMUM_ALLOWED
  return (uint8_t)((access & 0xa0000021u ? 1 : 0) | (access & 0x40000006u ? 2 : 0) | (access & 0x10000u ? 4 : 0));
}
static int share_refused(const char *path, uint8_t has, uint8_t lets) {
  for (nt_share *s = has ? *share_bucket(path) : NULL; s; s = s->next)
    if (((has & ~s->lets) || (s->has & ~lets)) && !strcasecmp(s->path, path)) return 1;
  return 0;
}
static void share_add(nt_handle *o, uint8_t has, uint8_t lets) {
  nt_share *s = has ? calloc(1, sizeof *s) : NULL, **b = share_bucket(o->path);
  if (!s) return;
  *s = (nt_share){1, strdup(o->path), has, lets, *b};
  *b = o->share = s;
}
void nt_share_retain(nt_handle *o) { if (o->share) o->share->refs++; }
static void share_unlink(nt_share *s) {
  for (nt_share **p = share_bucket(s->path); *p; p = &(*p)->next) if (*p == s) { *p = s->next; break; }
}
static void share_closed(nt_handle *o) {
  nt_share *s = o->share;
  o->share = NULL;
  if (!s || --s->refs > 0) return;
  share_unlink(s);
  free(s->path);
  free(s);
}
// a name gone from its file (removed, or another's now): those open by it are nobody's in the way
static void share_gone(const char *path) {
  for (nt_share *s = *share_bucket(path); s; s = s->next) if (!strcasecmp(s->path, path)) s->has = 0, s->lets = 7;
}
// a file or a directory, with what is in it, by another name
static void share_renamed(const char *from, const char *to) {
  size_t l = strlen(from);
  nt_share *moved = NULL;
  for (int i = 0; i < 256; i++)
    for (nt_share **p = &shares[i], *s; (s = *p);) {
      if (strncasecmp(s->path, from, l) || (s->path[l] && s->path[l] != '/')) { p = &s->next; continue; }
      *p = s->next;
      s->next = moved, moved = s;
    }
  for (nt_share *s; (s = moved);) {
    char *n = NULL;
    moved = s->next;
    if (asprintf(&n, "%s%s", to, s->path + l) >= 0) free(s->path), s->path = n;
    nt_share **b = share_bucket(s->path);
    s->next = *b, *b = s;
  }
}

static uint32_t create(uint64_t *a, int open_only) {
  uint64_t hp = a[0], oa = a[2], io = a[3];
  uint32_t disp = open_only ? 1 : (uint32_t)a[7], opts = (uint32_t)(open_only ? a[5] : a[8]);
  uint32_t access = (uint32_t)a[1];
  uint32_t ps = open_pipe(hp, oa, io, access, opts);
  if (ps != NT_UNIMPLEMENTED) return ps;
  {  // the console's objects (nt/console.c): under the connection's handle, or by their names
    char nm[512] = "";
    uint64_t dh = nt_u64(oa + 8);
    nt_handle *d = dh ? nt_get(dh) : NULL;
    if (!nt_string(nt_u64(oa + 0x10), nm, sizeof nm)) {
      if (d && !strncasecmp(d->path, "\\Device\\ConDrv", 14)) return nt_console_open(*nm == '\\' ? nm + 1 : nm, hp, io);
      if (!strncasecmp(nm, "\\Device\\ConDrv\\", 15)) return nt_console_open(nm + 15, hp, io);
      if (!strcasecmp(nm, "\\??\\CONOUT$")) return nt_console_open("CurrentOut", hp, io);
      if (!strcasecmp(nm, "\\??\\CONIN$")) return nt_console_open("CurrentIn", hp, io);
      if (!strcasecmp(nm, "\\??\\CON")) return nt_console_open(access & 0x40000002u ? "CurrentOut" : "CurrentIn", hp, io);
    }
  }
  if ((opts & 0x41) == 0x41) return NT_INVALID;  // (a directory and not one)
  char rel[NT_PATH], full[NT_PATH];
  int kind = nt_path(oa, rel, sizeof rel, full, sizeof full), slash = path_slash;
  if (kind < 0) return NT_INVALID;
  if (kind == P_DOTS) return NT_BAD_NAME;
  if (path_volume && (access & 0xd2000007u)) return NT_DENIED;  // (the volume's own data: an administrator's)
  if (kind == P_KNOWN) { snprintf(full, sizeof full, NT_SYS "%s", rel); strlcpy(rel, full, sizeof rel); kind = P_FILE; }
  // the kernel's random numbers (ioctl below; \Device\CNG answers as KsecDD: combase cannot start COM in a
  // process without it), and Plug and Play's device, there with no devices to tell of
  if (kind == P_DEVICE && (!strcasecmp(full, "\\Device\\KsecDD") || !strcasecmp(full, "\\Device\\CNG") ||
                           !strcasecmp(full, "\\Device\\DeviceApi\\CMApi"))) {
    uint64_t h = nt_new(NT_FILE, full, -1);
    if (!h) return 0xc000009au;
    nt_put64(hp, h);
    nt_iosb(io, 0, 1);
    return 0;
  }
  // the network store interface, and the device the Winsock name provider looks names up with (nt/net.c)
  const char *dev = !strcasecmp(full, "\\??\\Nsi") || !strcasecmp(full, "\\Device\\Nsi") || !strcasecmp(full, "\\GLOBAL??\\Nsi") ? "\\Device\\Nsi"
                  : !strcasecmp(full, "\\??\\DocklessDns") ? "\\Device\\DocklessDns"
                  : !strcasecmp(full, "\\??\\DocklessIcmp") ? "\\Device\\DocklessIcmp"
                  : !strcasecmp(full, "\\??\\MountPointManager") ? "\\Device\\MountPointManager" : NULL;
  if (dev) {
    uint64_t h = nt_new(NT_FILE, dev, -1);
    if (!h) return 0xc000009au;
    nt_put64(hp, h);
    nt_iosb(io, 0, 1);
    return 0;
  }
  if (!strcasecmp(full, "\\??\\DocklessTls")) return nt_tls_open(hp, io);
  // NUL (\\.\NUL, a name NUL in any directory, \Device\Null): the host's /dev/null
  const char *leaf = strrchr(full, '\\');
  leaf = leaf ? leaf + 1 : full;
  if (!strcasecmp(full, "\\Device\\Null") || (!strncasecmp(leaf, "nul", 3) && (!leaf[3] || leaf[3] == '.' || leaf[3] == ':'))) {
    int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    uint64_t h = fd >= 0 ? nt_new(NT_FILE, "\\Device\\Null", fd) : 0;  // (a file: reading it, its end)
    if (!h) return fd < 0 ? status_of(errno) : 0xc000009au;
    nt_put64(hp, h);
    nt_iosb(io, 0, 1);
    return 0;
  }
  if (kind == P_DEVICE && !strncasecmp(full, "\\Device\\Http\\", 13))  // http.sys (nt/http.c)
    return nt_http_open(full, hp, io, disp, open_only ? 0 : a[9], open_only ? 0 : (uint32_t)a[10]);
  if (kind == P_DEVICE && !strncasecmp(full, "\\Device\\Afd", 11) && (!full[11] || full[11] == '\\'))  // a socket
    return nt_afd_open(full, hp, io, open_only ? 0 : a[9], open_only ? 0 : (uint32_t)a[10]);
  if (kind != P_FILE) {
    NT_LOG("  open %s: not a C: path\n", full);
    return NT_MISSING;
  }
  // a name no file can have: wildcards, <>"| and control characters (and a stream's colon: none kept)
  int drive = isalpha((unsigned char)leaf[0]) && leaf[1] == ':' && !leaf[2];  // (C: itself)
  for (const char *c = leaf; *c && !drive; c++)
    if ((unsigned char)*c < 32 || strchr("<>\"|?*:", *c)) {
      NT_LOG("  open %s: an invalid name\n", full);
      return NT_BAD_NAME;
    }
  int flags = 0;
  // (the data written: a file of the image's copied up to the container's when opened)
  int wants_write = (access & (0x40000000 | 0x10000000 | 2 | 4)) != 0;
  struct stat st;
  char at[NT_PATH];
  strlcpy(at, rel, sizeof at);
  int e = nt_fs_entry(at, sizeof at, &st), exists = !e, link = exists && S_ISLNK(st.st_mode);
  // OBJ_DONT_REPARSE: no link on the way, nor at its end unless that is what is opened
  if ((nt_u32(oa + 0x18) & 0x1000) && ((link && !(opts & 0x200000) && disp != 2) || strcasecmp(at, rel))) return 0xc000050bu;  // STATUS_REPARSE_POINT_ENCOUNTERED
  if (link && !(opts & 0x200000) && disp != 2) {  // FILE_OPEN_REPARSE_POINT: the link itself
    if (st.st_gen != 0xa000000c && st.st_gen != 0xa0000003) return 0xc0000279u;  // STATUS_IO_REPARSE_TAG_NOT_HANDLED
    slash |= nt_fs_link_slash(at);
    e = nt_fs_find(rel, sizeof rel, &st), exists = !e, link = 0;
  } else strlcpy(rel, at, sizeof rel);
  if (link && (disp == 0 || disp == 4 || disp == 5)) {  // (replaced: a file in its place)
    if (st.st_flags == NT_LINK_DIR) return NT_COLLISION;
    if ((e = nt_fs_remove(rel))) return status_of(-e);
    exists = link = 0;
    e = -ENOENT;
    disp = 5;
  }
  if (e && e != -ENOENT) return missing(e);
  if (slash && exists && !is_dir(&st)) return NT_NOT_DIR;  // ("file\": a directory's name)
  if (slash && !exists && disp != 1 && disp != 4 && !(opts & 1)) return NT_BAD_NAME;
  int read_only = exists && S_ISREG(st.st_mode) && !(st.st_mode & 0200);  // FILE_ATTRIBUTE_READONLY
  if (read_only && (wants_write || disp == 0 || disp == 4 || disp == 5)) return NT_DENIED;
  if (read_only && (opts & 0x1000)) return NT_CANNOT_DELETE;
  uint32_t info = 1;
  switch (disp) {
    case 1: if (!exists) return missing(e); break;
    case 2: if (exists) { NT_LOG("  create %s: there already\n", full); return NT_COLLISION; } flags |= O_CREAT | O_EXCL; info = 2; break;
    case 3: if (!exists) { flags |= O_CREAT; info = 2; } break;
    case 4: if (!exists) return missing(e); flags |= O_TRUNC; info = 3; break;
    case 0: case 5: flags |= O_CREAT | O_TRUNC; info = exists ? 3 : 2; break;
    default: return NT_INVALID;
  }
  if (exists && is_dir(&st) && (opts & 0x40)) return NT_IS_DIR;
  if (exists && S_ISDIR(st.st_mode) && (disp == 0 || disp == 5)) return NT_COLLISION;  // (a directory not replaced)
  if (exists && !is_dir(&st) && (opts & 1)) return NT_NOT_DIR;
  uint8_t has = share_of(access | (opts & 0x1000 ? 0x10000 : 0)), lets = (uint8_t)a[open_only ? 4 : 6] & 7;
  if (exists && share_refused(rel, has, lets)) {
    NT_LOG("  open %s: shared otherwise\n", full);
    return 0xc0000043u;  // STATUS_SHARING_VIOLATION
  }
  int fd = -1, dir = !link && ((opts & 1) || (exists && S_ISDIR(st.st_mode)));
  uint64_t base = 0, len = 0;
  if (dir) {
    if (!exists) {
      int r = nt_fs_mkdir(rel);
      if (r) return missing(r);
      info = 2;
    }
  } else if (!link) {
    if (wants_write || (flags & (O_CREAT | O_TRUNC))) flags |= O_RDWR;
    fd = nt_fs_open(rel, flags, &base, &len);
    if (fd == -EACCES && (flags & O_RDWR) && !(flags & (O_CREAT | O_TRUNC))) fd = nt_fs_open(rel, flags & ~O_RDWR, &base, &len);
    if (fd < 0) return missing(fd);
  }
  if ((opts & 0x1000) && nt_fs_undeletable(rel)) {  // FILE_DELETE_ON_CLOSE of a mount's place or a read-only mount's file
    close(fd);
    return NT_DENIED;
  }
  uint64_t h = nt_new(NT_FILE, rel, fd);
  if (!h) return 0xc000009au;
  nt_handle *o = nt_get(h);
  o->image = (opts & 0x1000) != 0;  // FILE_DELETE_ON_CLOSE
  o->dir = dir;
  o->link = link;
  o->base = base;
  o->len = len;
  o->access = access;
  o->mode = opts & 0x103e;
  o->wrote = exists && (flags & O_TRUNC);
  share_add(o, has, lets);
  if (!exists && !open_only && (a[5] & 1)) nt_fs_read_only(rel, 1);  // (its attributes; this handle writes all the same)
  if (!exists) nt_notify(rel, NT_ACTION_ADDED, dir ? NT_CHANGE_DIR_NAME : NT_CHANGE_FILE_NAME);
  nt_put64(hp, h);
  nt_iosb(io, 0, info);
  NT_LOG("  opened %s as %#llx\n", rel, h);
  return 0;
}

// an AF_UNIX socket's name, a file with a reparse point: the entry it is (make: made, -EEXIST if there is one), as
// st. The name is a program's to Winsock, so what Win32 does to one is done here: the current directory, "." and ".."
#define UNIX_TAG 0x80000023u  // IO_REPARSE_TAG_AF_UNIX
int nt_file_socket(const char *name, int make, struct stat *st) {
  char full[4096], at[NT_PATH] = "", rel[NT_PATH];
  if (!strncmp(name, "\\\\?\\", 4)) name += 4;
  if (isalpha((unsigned char)name[0]) && name[1] == ':') strlcpy(full, name, sizeof full);
  else if (*name == '\\' || *name == '/') snprintf(full, sizeof full, "C:%s", name);
  else {
    char cwd[NT_PATH];
    if (nt_string(nt_u64(self->nt->peb + 0x20) + 0x38, cwd, sizeof cwd)) return -EINVAL;  // ProcessParameters->CurrentDirectory
    snprintf(full, sizeof full, "%s\\%s", cwd, name);
  }
  if (nt_relative(full, rel, sizeof rel)) return -ENOENT;
  char *rest = rel, *c;
  while ((c = strsep(&rest, "/"))) {
    char *up = strrchr(at, '/');
    if (!*c || !strcmp(c, ".")) continue;
    if (!strcmp(c, "..")) { if (up) *up = 0; else *at = 0; continue; }
    for (const char *k = c; *k; k++) if ((unsigned char)*k < 32 || strchr("<>\"|?*:", *k)) return -EINVAL;
    if (*at) strlcat(at, "/", sizeof at);
    if (strlcat(at, c, sizeof at) >= sizeof at) return -ENAMETOOLONG;
  }
  if (!*at) return -EEXIST;
  int e = nt_fs_entry(at, sizeof at, st);
  if (!make) return e ? e : S_ISLNK(st->st_mode) && st->st_gen == UNIX_TAG ? 0 : -EINVAL;
  if (e != -ENOENT) return e ? e : -EEXIST;
  uint64_t base, len;
  int fd = nt_fs_open(at, O_CREAT | O_EXCL | O_RDWR, &base, &len);
  if (fd < 0) return fd;
  close(fd);
  uint32_t data[2] = {UNIX_TAG, 0};
  if ((e = nt_fs_set_reparse(at, (uint8_t *)data, sizeof data, 0))) return e;
  nt_notify(at, NT_ACTION_ADDED, NT_CHANGE_FILE_NAME);
  return nt_fs_entry(at, sizeof at, st);
}

static uint32_t attributes_of(uint64_t oa, uint64_t out, int full) {
  char rel[NT_PATH], name[NT_PATH];
  int kind = nt_path(oa, rel, sizeof rel, name, sizeof name), slash = path_slash;
  if (kind == P_DOTS) return NT_BAD_NAME;
  if (path_volume) return NT_INVALID;  // (the volume's no file)
  if (kind == P_KNOWN) { snprintf(name, sizeof name, NT_SYS "%s", rel); strlcpy(rel, name, sizeof rel); kind = P_FILE; }
  static const char *const devices[] = {"NUL", "CON", "CONIN$", "CONOUT$"};
  for (unsigned i = 0; i < 4 && kind == P_DEVICE; i++)  // (there, and no file)
    if (!strncasecmp(name, "\\??\\", 4) && !strcasecmp(name + 4, devices[i])) return NT_INVALID;
  char pipe[512];
  if (kind == P_DEVICE && !pipe_of(oa, pipe, sizeof pipe) && !*pipe) {  // \\.\pipe\: the pipes' directory
    struct stat st;
    uint8_t b[56];
    pipe_dir_stat(&st);
    if (full) network_open(&st, "", b);
    else basic(&st, "", b);
    return user_write(self->mm, out, b, full ? 56 : 40) ? NT_FAULT : 0;
  }
  if (kind != P_FILE) {
    NT_LOG("  attributes of %s: not a C: path\n", name);
    return kind < 0 ? NT_INVALID : NT_MISSING;
  }
  struct stat st;
  int e = nt_fs_entry(rel, sizeof rel, &st);  // (a link's own)
  if (e) {
    NT_LOG("  attributes of %s: none\n", name);
    return missing(e);
  }
  if (slash && !is_dir(&st)) return NT_NOT_DIR;
  uint8_t b[56];
  if (full) network_open(&st, rel, b);
  else basic(&st, rel, b);
  return user_write(self->mm, out, b, full ? 56 : 40) ? NT_FAULT : 0;
}

static uint32_t rw(nt_handle *o, uint64_t *a, int writing) {
  uint64_t io = a[4], buf = a[5];
  uint32_t len = (uint32_t)a[6];
  uint64_t offp = a[7];
  // a file's at its position, or the one given; a pipe's, a terminal's or a socket's as they come
  int file = o->kind == NT_FILE && !nt_afd_is(o);
  // what the handle was opened for: reading (FILE_READ_DATA), writing (FILE_WRITE_DATA), or only appending
  // (FILE_APPEND_DATA: every write at the end); GENERIC_ALL and MAXIMUM_ALLOWED for all of it
  uint32_t acc = o->access, all = 0x10000000u | 0x2000000u;
  int append = 0;
  if (file && acc) {
    if (!writing && !(acc & (1u | 0x80000000u | all))) return NT_DENIED;
    if (writing && !(acc & (2u | 0x40000000u | all))) {
      if (!(acc & 4u)) return NT_DENIED;
      append = 1;
    }
  }
  if (file && o->dir) return 0xc0000010u;  // STATUS_INVALID_DEVICE_REQUEST: a directory has no data
  int64_t off = file ? (int64_t)o->pos : -1;
  if (offp) {
    int64_t v = (int64_t)nt_u64(offp);
    struct stat st;
    if (v >= 0) off = v;
    else if (v == -1 && writing && !fstat(o->fd, &st)) off = st.st_size;  // FILE_WRITE_TO_END_OF_FILE
    if (off >= 0 && !file && lseek(o->fd, 0, SEEK_CUR) < 0 && errno == ESPIPE) off = -1;  // (a pipe has no offsets)
  }
  struct stat ast;
  if (append && !fstat(o->fd, &ast)) off = ast.st_size;
  if (o->base && !writing) {  // (an image's file: its length in its layer's data)
    if (off >= 0 && (uint64_t)off >= o->len) len = 0;
    else if (off >= 0 && len > o->len - (uint64_t)off) len = (uint32_t)(o->len - (uint64_t)off);
  }
  // a pipe's overlapped request (an event or a completion port to tell): a read pending while there is nothing to
  // read, or others wait; a write while there is no room for it
  int overlapped = o->kind == NT_STD && !(o->mode & 0x30) && (a[1] || (o->port && a[3])) && !isatty(o->fd);
  int pk = o->kind == NT_STD ? pipe_end_of(o->fd) : -1;
  if (o->kind == NT_STD && !writing) {
    struct pollfd pf = {o->fd, POLLIN, 0};
    if (pk >= 0 && pipe_ends[pk].nowait && poll(&pf, 1, 0) == 0) return 0xc00000d9u;  // STATUS_PIPE_EMPTY
    if (overlapped && (nt_op_find(o, pipe_ready) || poll(&pf, 1, 0) == 0)) {
      nt_op *op = nt_op_new(o, a);
      if (!op) return NT_NOMEM;
      op->buf = buf, op->len = len;
      nt_op_wait_fd(op, o->fd, pipe_ready);
      return NT_PENDING;
    }
  }
  if (pk >= 0) {
    uint32_t st = 0;
    uint64_t done = 0;
    if (writing) {
      st = pipe_write(o, a, buf, len, overlapped, &done);
      if (st) return st;
    } else {
      uint64_t none[5] = {0};
      nt_op_result r = {0};
      nt_op *op = nt_op_new(o, none);
      if (!op) return NT_NOMEM;
      op->buf = buf, op->len = len, op->fd = o->fd, op->wait = &r;
      if (!nt_op_find(o, pipe_ready)) pipe_ready(op);
      if (r.done) st = r.st, done = r.info;
      else {
        nt_op_wait_fd(op, o->fd, pipe_ready);
        st = nt_op_wait(op, &r, &done);
      }
      if (st && st != 0x80000005u) return st;  // (STATUS_BUFFER_OVERFLOW: the rest of the message to read)
    }
    self->nt->io[writing ? 1 : 0]++, self->nt->io[writing ? 4 : 3] += done;
    nt_iosb(io, st, done);
    if (a[1]) nt_event_set(nt_get(a[1]), 1);
    if (overlapped) {
      if (st) { if (o->port && a[3] && !(a[1] & 1)) nt_port_post(o->port, o->key, a[3], st, done); }
      else nt_io_done(o, a, 0);
    }
    return st;
  }
  uint8_t tmp[65536];
  uint64_t done = 0;
  while (done < len) {
    size_t k = len - done < sizeof tmp ? len - done : sizeof tmp;
    ssize_t r;
    if (writing) {
      if (user_read(self->mm, buf + done, tmp, k)) return NT_FAULT;
      r = off >= 0 ? pwrite(o->fd, tmp, k, (int64_t)o->base + off + (int64_t)done) : write(o->fd, tmp, k);
    } else {
      if (off < 0) {
        int fd = o->fd;
        if (nt_wait_fd(fd, POLLIN, -1) < 0 && self->dead) return 0xc000004bu;  // STATUS_THREAD_IS_TERMINATING
        if (o->fd != fd) return NT_BAD_HANDLE;  // (closed meanwhile)
        nt_unlock();
      }  // (a pipe's or the console's: the other threads go on meanwhile)
      r = off >= 0 ? pread(o->fd, tmp, k, (int64_t)o->base + off + (int64_t)done) : read(o->fd, tmp, k);
      if (off < 0) nt_lock();
      if (r > 0 && user_write(self->mm, buf + done, tmp, (size_t)r)) return NT_FAULT;
    }
    if (r < 0) {
      if (errno == EINTR || (off < 0 && !writing && !done && errno == EAGAIN)) continue;
      if (done) break;
      NT_LOG("  %s fd %d: %s\n", writing ? "write" : "read", o->fd, strerror(errno));
      return errno == EPIPE ? 0xc00000b1u : status_of(errno);  // STATUS_PIPE_CLOSING
    }
    if (!r) break;
    done += (uint64_t)r;
    if (!writing && !file) break;  // (a pipe, a terminal or a socket: what is there)
  }
  self->nt->io[writing ? 1 : 0]++, self->nt->io[writing ? 4 : 3] += done;
  if (off >= 0 && file) {
    if (writing && done) o->wrote = 1;
    o->pos = (uint64_t)(off + (int64_t)done);
    if (!o->base) lseek(o->fd, (off_t)o->pos, SEEK_SET);  // (the descriptor's, for a process given it)
  }
  if (!writing && !done && len) { nt_iosb(io, NT_END, 0); return o->kind == NT_STD ? 0xc000014bu : NT_END; }
  nt_iosb(io, 0, done);
  if (a[1]) {  // the event, set
    nt_handle *e = nt_get(a[1]);
    nt_event_set(e, 1);
  }
  if (overlapped || file) nt_io_done(o, a, 0);  // (and the packet: done at once; a file's always is)
  return 0;
}

// NtReadFileScatter, NtWriteFileGather (as NtReadFile's arguments, the buffer an array of the addresses of a page
// each): a file's data into or from pages that are not together, at an offset (WMI's repository)
static uint32_t rw_pages(nt_handle *o, uint64_t *a, int writing) {
  uint32_t len = (uint32_t)a[6], all = 0x10000000u | 0x2000000u;
  if (o->kind != NT_FILE || o->dir || nt_afd_is(o)) return 0xc0000010u;
  if (o->access && !(o->access & (all | (writing ? 2u | 0x40000000u : 1u | 0x80000000u)))) return NT_DENIED;
  uint64_t off = a[7] ? nt_u64(a[7]) : o->pos, done = 0;
  if ((int64_t)off < 0) return NT_INVALID;
  if (o->base && !writing) {  // (an image's file: its length in its layer's data)
    if (off >= o->len) len = 0;
    else if (len > o->len - off) len = (uint32_t)(o->len - off);
  }
  while (done < len) {
    uint8_t page[4096];
    uint64_t at = nt_u64(a[5] + done / sizeof page * 8);
    size_t n = len - done < sizeof page ? len - done : sizeof page;
    if (writing && user_read(self->mm, at, page, n)) return NT_FAULT;
    ssize_t r;
    do r = writing ? pwrite(o->fd, page, n, (off_t)(o->base + off + done)) : pread(o->fd, page, n, (off_t)(o->base + off + done));
    while (r < 0 && errno == EINTR);
    if (r < 0 && !done) return status_of(errno);
    if (r > 0 && !writing && user_write(self->mm, at, page, (size_t)r)) return NT_FAULT;
    if (r > 0) done += (uint64_t)r;
    if (r < (ssize_t)n) break;
  }
  if (writing && done) o->wrote = 1;
  o->pos = off + done;
  if (!o->base) lseek(o->fd, (off_t)o->pos, SEEK_SET);
  if (!writing && !done && a[6]) { nt_iosb(a[4], NT_END, 0); return NT_END; }
  nt_iosb(a[4], 0, done);
  if (a[1]) nt_event_set(nt_get(a[1]), 1);
  nt_io_done(o, a, 0);
  return 0;
}

void nt_file_name(nt_handle *o, char *out, size_t n) {
  struct stat st;
  // (a directory removed under its handle: where NTFS keeps it till that is closed)
  if (o->dir && handle_stat(o, &st)) snprintf(out, n, "\\$Extend\\$Deleted\\%024llX", (unsigned long long)(uintptr_t)o);
  else snprintf(out, n, "\\%s", o->path);
  for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
}

static uint32_t query_file(nt_handle *o, uint64_t *a) {
  uint64_t io = a[1], buf = a[2];
  uint32_t len = (uint32_t)a[3], cls = (uint32_t)a[4];
  struct stat st;
  int gone = handle_stat(o, &st);
  if (gone && !(o->dir && (cls == 5 || cls == 9 || cls == 48))) return NT_MISSING;
  if (gone) memset(&st, 0, sizeof st), st.st_mode = S_IFDIR;  // (a directory removed under its handle: DeletePending)
  uint8_t b[1024] = {0};
  uint32_t n = 0;
  uint64_t alloc = ((uint64_t)st.st_size + 4095) & ~4095ull, eof = (uint64_t)st.st_size;
  if (S_ISDIR(st.st_mode)) alloc = eof = 0;
  switch (cls) {
    case 4: basic(&st, o->path, b); n = 40; break;  // FileBasicInformation
    case 5: {  // FileStandardInformation
      uint32_t links = (uint32_t)st.st_nlink;
      memcpy(b, &alloc, 8);
      memcpy(b + 8, &eof, 8);
      memcpy(b + 16, &links, 4);
      b[20] = gone || (o->kind == NT_FILE && o->image);
      b[21] = (uint8_t)is_dir(&st);
      n = 24;
      break;
    }
    case 14: {  // FilePositionInformation
      memcpy(b, &o->pos, 8);
      n = 8;
      break;
    }
    case 6: { uint64_t id = st.st_ino; memcpy(b, &id, 8); n = 8; break; }  // FileInternalInformation
    case 7: n = 4; break;  // FileEaInformation
    case 8: { uint32_t acc = 0x1f01ff; memcpy(b, &acc, 4); n = 4; break; }  // FileAccessInformation
    case 16: memcpy(b, &o->mode, 4); n = 4; break;  // FileModeInformation
    case 41: memcpy(b, &o->notify, 4); n = 4; break;  // FileIoCompletionNotificationInformation
    case 17: n = 4; break;  // FileAlignmentInformation
    case 34: network_open(&st, o->path, b); n = 56; break;
    case 35: { uint32_t at = attributes(&st, o->path); if (o->link) memcpy(b + 4, &st.st_gen, 4); memcpy(b, &at, 4); n = 8; break; }  // FileAttributeTagInformation
    case 9: case 48: {  // FileNameInformation, FileNormalizedNameInformation
      char p[NT_PATH + 2];
      nt_file_name(o, p, sizeof p);
      uint16_t w[NT_PATH + 2];
      size_t k = nt_utf16(p, w, sizeof w / sizeof *w);
      uint32_t bytes = (uint32_t)(2 * k);
      if (len < 4) return NT_LENGTH;
      nt_put32(buf, bytes);
      uint32_t room = len - 4 < bytes ? len - 4 : bytes;
      user_write(self->mm, buf + 4, w, room);
      nt_iosb(io, room < bytes ? 0x80000005u : 0, 4 + room);
      return room < bytes ? 0x80000005u : 0;
    }
    case 18: {  // FileAllInformation: basic, standard, internal, ea, access, position, mode, alignment, name
      basic(&st, o->path, b);
      uint32_t links = (uint32_t)st.st_nlink;
      memcpy(b + 40, &alloc, 8);
      memcpy(b + 48, &eof, 8);
      memcpy(b + 56, &links, 4);
      b[61] = (uint8_t)is_dir(&st);
      uint64_t id = st.st_ino;
      memcpy(b + 64, &id, 8);
      uint32_t acc = 0x1f01ff;
      memcpy(b + 76, &acc, 4);
      n = 0x68;
      break;
    }
    case 23: case 24:
      if (o->kind != NT_STD || !(n = pipe_query(o, cls, b))) return NT_INVALID;
      break;
    case 59: {  // FileIdInformation: volume serial, 128-bit id
      uint64_t v[3] = {0x12345678, st.st_ino, 0};
      memcpy(b, v, 24);
      n = 24;
      break;
    }
    case 68: {  // FileStatInformation
      uint64_t id = st.st_ino;
      memcpy(b, &id, 8);
      uint64_t t[4] = {filetime(st.st_birthtimespec), filetime(st.st_atimespec), filetime(st.st_mtimespec), filetime(st.st_ctimespec)};
      memcpy(b + 8, t, 32);
      memcpy(b + 40, &alloc, 8);
      memcpy(b + 48, &eof, 8);
      uint32_t at = attributes(&st, o->path), links = (uint32_t)st.st_nlink, acc = 0x1f01ff;
      memcpy(b + 56, &at, 4);
      if (o->link) memcpy(b + 60, &st.st_gen, 4);
      memcpy(b + 64, &links, 4);
      memcpy(b + 68, &acc, 4);
      n = 72;
      break;
    }
    default:
      NT_LOG("  NtQueryInformationFile: class %u not handled\n", cls);
      return 0xc0000003u;
  }
  if (len < n) return NT_LENGTH;
  if (user_write(self->mm, buf, b, n)) return NT_FAULT;
  nt_iosb(io, 0, n);
  return 0;
}

static uint32_t query_volume(nt_handle *o, uint64_t *a) {
  uint64_t io = a[1], buf = a[2];
  uint32_t len = (uint32_t)a[3], cls = (uint32_t)a[4];
  uint8_t b[512] = {0};
  uint32_t n = 0;
  int regular = o->kind == NT_FILE;
  switch (cls) {
    case 4: {  // FileFsDeviceInformation: disk, or a pipe for what is not a file
      uint32_t v[2] = {regular ? 7u : 0x11u, regular ? 0u : 0u};
      if (!strncmp(o->path, "\\Device\\ConDrv", 14)) v[0] = 0x50;  // (FILE_DEVICE_CONSOLE)
      if (!strcmp(o->path, "\\Device\\Null")) v[0] = 0x15;  // (FILE_DEVICE_NULL)
      memcpy(b, v, 8);
      n = 8;
      break;
    }
    case 1: {  // FileFsVolumeInformation
      uint32_t serial = 0x12345678, label = 0;
      memcpy(b + 8, &serial, 4);
      memcpy(b + 12, &label, 4);
      n = 18;
      break;
    }
    case 5: {  // FileFsAttributeInformation: NTFS, with reparse points; object ids and opening by a file's id, which
               // say that a directory's listing has the files' ids (neither can be asked for)
      uint32_t v[3] = {0x0000001f | 0x40000 | 0x10000 | 0x1000000, 255, 8};
      memcpy(b, v, 12);
      const char *fs = "NTFS";
      for (int i = 0; i < 4; i++) b[12 + 2 * i] = (uint8_t)fs[i];
      n = 20;
      break;
    }
    case 3: case 7: {  // FileFsSizeInformation, FileFsFullSizeInformation
      struct statfs sf;
      uint64_t total = 1ull << 26, avail = 1ull << 25;
      if (!statfs(self->nt->root_path, &sf)) { total = sf.f_blocks * sf.f_bsize / 4096; avail = sf.f_bavail * sf.f_bsize / 4096; }
      uint64_t v[3] = {total, avail, avail};
      memcpy(b, v, cls == 3 ? 16 : 24);
      uint32_t spc = 8, bps = 512;
      memcpy(b + (cls == 3 ? 16 : 24), &spc, 4);
      memcpy(b + (cls == 3 ? 20 : 28), &bps, 4);
      n = cls == 3 ? 24 : 32;
      break;
    }
    case 6: n = 0; break;
    case 11: {  // FileFsSectorSizeInformation
      uint32_t v[7] = {512, 4096, 4096, 4096, 0, 0, 0};
      memcpy(b, v, 28);
      n = 28;
      break;
    }
    default:
      NT_LOG("  NtQueryVolumeInformationFile: class %u not handled\n", cls);
      return 0xc0000003u;
  }
  if (len < n) return cls == 1 || cls == 5 ? 0x80000005u : NT_LENGTH;
  if (user_write(self->mm, buf, b, n)) return NT_FAULT;
  nt_iosb(io, 0, n);
  return 0;
}

static int file_read_only(nt_handle *o) {
  struct stat st;
  return o->kind == NT_FILE && !handle_stat(o, &st) && S_ISREG(st.st_mode) && !(st.st_mode & 0200);
}
static uint32_t set_file(nt_handle *o, uint64_t *a) {
  uint64_t io = a[1], buf = a[2];
  uint32_t cls = (uint32_t)a[4];
  switch (cls) {
    case 14:  // FilePositionInformation
      o->pos = nt_u64(buf);
      if (!o->base) lseek(o->fd, (off_t)o->pos, SEEK_SET);
      break;
    case 19: case 20:  // allocation, end of file
      if (o->kind != NT_FILE) return NT_INVALID;  // (a pipe has none)
      if (ftruncate(o->fd, (off_t)nt_u64(buf))) return status_of(errno);
      o->wrote = 1;
      break;
    case 13: case 64:  // FileDispositionInformation(Ex): a mount's place, or a read-only mount's file, not deleted
      o->image = nt_u32(buf) & (cls == 64 ? 1 : 0xff);
      if (o->image && !(cls == 64 && (nt_u32(buf) & 0x10)) && file_read_only(o)) {  // (0x10: ..._IGNORE_READONLY_ATTRIBUTE)
        o->image = 0;
        return NT_CANNOT_DELETE;
      }
      if (o->image && o->kind == NT_FILE && nt_fs_undeletable(o->path)) { o->image = 0; return NT_DENIED; }
      if (o->image && o->dir) {  // (a directory with something in it)
        nt_dent *l;
        int n, more = 0;
        if (!nt_fs_list(o->path, &l, &n))
          for (int i = 0; i < n; i++) more |= strcmp(l[i].name, ".") && strcmp(l[i].name, "..");
        free(l);
        if (more) { o->image = 0; return 0xc0000101u; }  // STATUS_DIRECTORY_NOT_EMPTY
      }
      break;
    case 4: {  // FileBasicInformation: the access and write times (0 kept, -1 and -2 not updated: kept), of the
               // attributes (0 kept) the read-only one; not creation's or change's
      uint32_t at = nt_u32(buf + 32);
      struct stat now;
      if (at && o->kind == NT_FILE && !handle_stat(o, &now) && (at & 1) != !(now.st_mode & 0200)) {
        int e = nt_fs_read_only(o->path, at & 1);
        if (e) return status_of(-e);
        nt_notify(o->path, NT_ACTION_MODIFIED, NT_CHANGE_ATTRIBUTES);
      }
      int64_t t[2] = {(int64_t)nt_u64(buf + 8), (int64_t)nt_u64(buf + 16)};
      struct timespec ts[2];
      int any = 0;
      for (int k = 0; k < 2; k++) {
        if (t[k] <= 0) { ts[k] = (struct timespec){0, UTIME_OMIT}; continue; }
        int64_t u = t[k] - 116444736000000000ll;  // (100 ns from 1601, to the Unix epoch)
        int64_t sec = u >= 0 ? u / 10000000 : -((-u + 9999999) / 10000000);
        ts[k] = (struct timespec){sec, (long)(u - sec * 10000000) * 100};
        any = 1;
      }
      if (!any || o->kind != NT_FILE) break;
      int e = o->fd >= 0 && !o->base && !o->dir ? (futimens(o->fd, ts) ? -errno : 0) : nt_fs_utimes(o->path, ts);
      if (e) return status_of(-e);
      nt_notify(o->path, NT_ACTION_MODIFIED, NT_CHANGE_LAST_WRITE);
      break;
    }
    case 23: {  // FilePipeInformation {read mode: 1 by messages (a message pipe's), completion mode: 1 PIPE_NOWAIT}
      if (o->kind != NT_STD) return NT_INVALID;
      int k = pipe_end_of(o->fd);
      if (k >= 0 && nt_u32(buf) == 1 && !pipe_ends[k].message) return NT_INVALID;
      if (k >= 0) pipe_ends[k].bytes = nt_u32(buf) != 1, pipe_ends[k].nowait = nt_u32(buf + 4) == 1;
      break;
    }
    case 10: case 65: case 11: case 72: {  // FileRenameInformation(Ex), FileLinkInformation(Ex): ReplaceIfExists/Flags,
                                            // RootDirectory, FileNameLength, FileName
      uint32_t flags = nt_u32(buf), nl = nt_u32(buf + 16);
      uint16_t w[NT_PATH];
      if (nl > sizeof w) return NT_INVALID;
      user_read(self->mm, buf + 20, w, nl);
      char name[NT_PATH];
      if (nt_utf8(w, nl / 2, name, sizeof name) < 0) return NT_INVALID;
      char rel[NT_PATH];
      const char *p = name;
      if (!strncasecmp(p, "\\??\\C:\\", 7)) p += 7;
      strlcpy(rel, p, sizeof rel);
      for (char *c = rel; *c; c++) if (*c == '\\') *c = '/';
      for (size_t l = strlen(rel); l && rel[l - 1] == '/';) rel[--l] = 0;  // (its end's separator no part of it)
      nt_handle *root = nt_u64(buf + 8) ? nt_get(nt_u64(buf + 8)) : NULL;
      if (nt_u64(buf + 8) && !root) return NT_BAD_HANDLE;
      if (root) {  // (relative to that directory)
        if (root->kind != NT_FILE || !root->dir) return NT_INVALID;
        char sub[NT_PATH];
        strlcpy(sub, rel, sizeof sub);
        if (snprintf(rel, sizeof rel, "%s%s%s", root->path, *root->path ? "/" : "", sub) >= (int)sizeof rel) return NT_INVALID;
      } else if (!strchr(rel, '/') && strncasecmp(name, "\\??\\", 4)) {  // a name in the same directory
        char dir[NT_PATH], sub[NT_PATH];
        strlcpy(sub, rel, sizeof sub);
        strlcpy(dir, o->path, sizeof dir);
        char *s = strrchr(dir, '/');
        if (s) { *s = 0; snprintf(rel, sizeof rel, "%s/%s", dir, sub); }
      }
      struct stat st;
      char asked[NT_PATH];
      strlcpy(asked, rel, sizeof asked);
      int e = nt_fs_entry(rel, sizeof rel, &st);  // (a link there: itself)
      if (!e && !strcasecmp(o->path, rel) && cls != 11 && cls != 72) {  // its own name, in another case perhaps
        const char *leaf = strrchr(asked, '/');
        leaf = leaf ? leaf + 1 : asked;
        char *at = strrchr(rel, '/'), by[NT_PATH];
        at = at ? at + 1 : rel;
        if (strlen(at) != strlen(leaf) || !strcmp(at, leaf)) break;
        // (by way of a third name: the two are one to the file system)
        snprintf(by, sizeof by, "%.*s.%08x.renamed", (int)(at - rel), rel, arc4random());
        memcpy(at, leaf, strlen(leaf));
        if ((e = nt_fs_rename(o->path, by))) return status_of(-e);
        if ((e = nt_fs_rename(by, rel))) { nt_fs_rename(by, o->path); return status_of(-e); }
        nt_notify_renamed(o->path, rel, o->dir);
        nt_path_set(o, rel);
        break;
      }
      if (!e && !(flags & 1)) return NT_COLLISION;
      // a directory is not replaced (but by another with FILE_RENAME_POSIX_SEMANTICS, if it is empty)
      if (!e && S_ISDIR(st.st_mode) && !((flags & 2) && o->dir)) return NT_DENIED;
      if (!e && S_ISREG(st.st_mode) && !(st.st_mode & 0200) && !(flags & 0x40)) return NT_DENIED;  // (read-only; ..._IGNORE_READONLY_ATTRIBUTE)
      if (e && e != -ENOENT) return missing(e);
      int over = !e && strcasecmp(o->path, rel);  // (one there is replaced)
      if ((cls == 11 || cls == 72) && !handle_stat(o, &st) && is_dir(&st)) return NT_IS_DIR;
      if (cls == 11 || cls == 72) {  // (a new name for the file, which keeps its own: one there replaced if asked)
        if (!e && (e = nt_fs_remove(rel))) return status_of(-e);
        if (over) nt_notify(rel, NT_ACTION_REMOVED, NT_CHANGE_FILE_NAME);
        if ((e = nt_fs_link(o->path, rel))) return status_of(-e);
        nt_notify(rel, NT_ACTION_ADDED, NT_CHANGE_FILE_NAME);
        break;
      }
      if ((e = nt_fs_rename(o->path, rel))) return status_of(-e);
      if (over) share_gone(rel);
      share_renamed(o->path, rel);
      if (over) nt_notify(rel, NT_ACTION_REMOVED, NT_CHANGE_FILE_NAME);
      nt_notify_renamed(o->path, rel, o->dir);
      nt_path_set(o, rel);
      break;
    }
    default:
      NT_LOG("  NtSetInformationFile: class %u not handled\n", cls);
      return 0xc0000003u;
  }
  nt_iosb(io, 0, 0);
  return 0;
}

// FSCTL_SET_REPARSE_POINT, FSCTL_GET_REPARSE_POINT, FSCTL_DELETE_REPARSE_POINT: {tag, length, 0, its data}, with a
// GUID before the data for a tag that is not Microsoft's (bit 31). An empty file or directory becomes the link, and
// is an empty one again when that is deleted
static uint32_t reparse(nt_handle *o, uint64_t *a) {
  uint32_t code = (uint32_t)a[5], inlen = (uint32_t)a[7], outlen = (uint32_t)a[9];
  uint8_t b[16384 + 8];
  struct stat st;
  if (code == 0x900a8) {
    ssize_t n = o->link ? nt_fs_reparse(o->path, b, sizeof b) : -EINVAL;
    if (n < 0) return 0xc0000275u;  // STATUS_NOT_A_REPARSE_POINT
    if (outlen < 8) return 0xc0000023u;
    size_t k = (size_t)n < outlen ? (size_t)n : outlen;
    if (user_write(self->mm, a[8], b, k)) return NT_FAULT;
    nt_iosb(a[4], k < (size_t)n ? 0x80000005u : 0, k);
    return k < (size_t)n ? 0x80000005u : 0;
  }
  if (inlen < 8 || inlen > sizeof b) return 0xc0000278u;  // STATUS_IO_REPARSE_DATA_INVALID
  if (user_read(self->mm, a[6], b, inlen)) return NT_FAULT;
  if (handle_stat(o, &st)) return NT_MISSING;
  uint32_t tag, head;
  memcpy(&tag, b, 4);
  head = tag & 0x80000000u ? 8 : 24;
  int dir = is_dir(&st), e;
  if (code == 0x900ac) {
    if (!o->link) return 0xc0000275u;
    if (tag != st.st_gen) return 0xc0000277u;  // STATUS_IO_REPARSE_TAG_MISMATCH
    if ((e = nt_fs_remove(o->path))) return status_of(-e);
    if (dir) e = nt_fs_mkdir(o->path);
    else {
      int fd = nt_fs_open(o->path, O_CREAT | O_RDWR, &o->base, &o->len);
      e = fd < 0 ? fd : 0;
      if (fd >= 0) o->fd = fd;
    }
    o->link = 0;
    o->dir = dir;
    if (e) return status_of(-e);
  } else {
    if (inlen < head || head + (b[4] | b[5] << 8) != inlen) return 0xc0000278u;
    if (!*o->path || (tag == 0xa0000003 && !dir)) return tag == 0xa0000003 ? NT_NOT_DIR : NT_DENIED;
    if (!o->link && !dir && st.st_size) return NT_UNIMPLEMENTED;  // (a file's data kept beside its reparse point: not done)
    if (S_ISDIR(st.st_mode)) {
      nt_dent *l;
      int n, more = 0;
      if (!nt_fs_list(o->path, &l, &n))
        for (int i = 0; i < n; i++) more |= strcmp(l[i].name, ".") && strcmp(l[i].name, "..");
      free(l);
      if (more) return 0xc0000101u;
    }
    if ((e = nt_fs_set_reparse(o->path, b, inlen, dir))) return e == -EINVAL ? 0xc0000278u : status_of(-e);
    if (o->fd > 2) close(o->fd);
    o->fd = -1;
    o->dir = 0;
    o->link = 1;
  }
  nt_notify(o->path, NT_ACTION_MODIFIED, NT_CHANGE_ATTRIBUTES);
  nt_iosb(a[4], 0, 0);
  return 0;
}

// one wildcard match, as FsRtlIsNameInExpression: * and ?, and DOS_STAR (<), DOS_QM (>), DOS_DOT (")
static int match(const char *p, const char *s) {
  for (; *p; p++, s++) {
    if (*p == '*' || *p == '<') {
      if (*p == '<' && strchr(s, '.')) {
        const char *last = strrchr(s, '.');
        for (const char *t = s; t <= last; t++) if (match(p + 1, t)) return 1;
        return 0;
      }
      for (const char *t = s;; t++) {
        if (match(p + 1, t)) return 1;
        if (!*t) return 0;
      }
    }
    if (*p == '>') { if (*s && *s != '.') continue; s--; continue; }
    if (*p == '"') { if (*s == '.') continue; if (!*s) { s--; continue; } return 0; }
    if (!*s) return 0;
    if (*p != '?' && tolower((unsigned char)*p) != tolower((unsigned char)*s)) return 0;
  }
  return !*s;
}

// the pipes there, each name once, as entries of their directory (an unnamed one has none)
static int pipe_list(nt_dent **out, int *n) {
  int k = 0;
  for (nt_pipe *s = servers; s; s = s->next) k++;
  nt_dent *l = calloc((size_t)k + 1, sizeof *l);
  if (!l) return -ENOMEM;
  k = 0;
  for (nt_pipe *s = servers; s; s = s->next) {
    int seen = !strncmp(s->name, "anonymous ", 10);
    for (int i = 0; i < k && !seen; i++) seen = !strcasecmp(l[i].name, s->name);
    if (seen) continue;
    strlcpy(l[k].name, s->name, sizeof l[k].name);
    l[k++].st.st_mode = S_IFREG | 0600;
  }
  *out = l;
  *n = k;
  return 0;
}

static uint32_t query_directory(nt_handle *o, uint64_t *a, int ex) {
  uint64_t io = a[4], buf = a[5];
  uint32_t len = (uint32_t)a[6], cls = (uint32_t)a[7];
  int single = ex ? (int)(a[8] & 2) : (int)(a[8] & 0xff), restart = ex ? (int)(a[8] & 1) : (int)(a[10] & 0xff);
  uint64_t mask = a[9];
  if (!o->dir && !is_pipe_dir(o)) return NT_INVALID;
  if (!o->list || (mask && restart)) {
    if (!mask || nt_string(mask, o->mask, sizeof o->mask)) strlcpy(o->mask, "*", sizeof o->mask);
  }
  const char *pattern = o->mask;
  if (restart || !o->list) {  // the entries, as they are now; o->size those looked at, o->pos those handed out
    free(o->list);
    o->list = NULL;
    int r = is_pipe_dir(o) ? pipe_list(&o->list, &o->nlist) : nt_fs_list(o->path, &o->list, &o->nlist);
    if (r) return status_of(-r);
    o->size = o->pos = 0;
  }
  uint32_t used = 0, prev = 0, count = 0;
  int have_prev = 0;
  for (; o->size < (uint64_t)o->nlist; o->size++) {
    const nt_dent *e = &o->list[o->size];
    if (!match(pattern, e->name)) continue;
    const struct stat st = e->st;
    uint16_t w[260];
    size_t nl = nt_utf16(e->name, w, sizeof w / sizeof *w);
    uint32_t fixed;
    switch (cls) {
      case 1: fixed = 0x40; break;   // FileDirectoryInformation
      case 2: fixed = 0x44; break;   // FileFullDirectoryInformation
      case 3: fixed = 0x5e; break;   // FileBothDirectoryInformation
      case 12: fixed = 0x0c; break;  // FileNamesInformation
      case 37: fixed = 0x68; break;  // FileIdBothDirectoryInformation
      case 38: fixed = 0x50; break;  // FileIdFullDirectoryInformation
      case 60: fixed = 0x60; break;  // FileIdExtdDirectoryInformation
      default:
        NT_LOG("  NtQueryDirectoryFile: class %u not handled\n", cls);
        return 0xc0000003u;
    }
    uint32_t size = fixed + (uint32_t)(2 * nl), at = (used + 7) & ~7u;
    if (at + size > len) {
      if (!count) return NT_LENGTH;
      break;
    }
    uint8_t r[0x80 + 512] = {0};
    uint32_t fni = (uint32_t)(2 * nl);
    if (cls == 12) {
      memcpy(r + 8, &fni, 4);
      memcpy(r + 12, w, fni);
    } else {
      uint32_t idx = (uint32_t)o->pos;
      memcpy(r + 4, &idx, 4);
      uint64_t t[4] = {filetime(st.st_birthtimespec), filetime(st.st_atimespec), filetime(st.st_mtimespec), filetime(st.st_ctimespec)};
      memcpy(r + 8, t, 32);
      uint64_t eof = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size, alloc = (eof + 4095) & ~4095ull;
      memcpy(r + 0x28, &eof, 8);
      memcpy(r + 0x30, &alloc, 8);
      uint32_t at_ = attributes(&st, e->name);
      memcpy(r + 0x38, &at_, 4);
      if (S_ISLNK(st.st_mode) && cls != 1) memcpy(r + (cls == 60 ? 0x44 : 0x40), &st.st_gen, 4);  // (its tag, for its EAs' size)
      memcpy(r + 0x3c, &fni, 4);
      if (cls == 37 || cls == 38) { uint64_t id = st.st_ino; memcpy(r + (cls == 37 ? 0x60 : 0x48), &id, 8); }
      if (cls == 60) { uint64_t id = st.st_ino; memcpy(r + 0x48, &id, 8); }
      memcpy(r + fixed, w, fni);
    }
    if (have_prev) nt_put32(buf + prev, at - prev);
    if (user_write(self->mm, buf + at, r, size)) return NT_FAULT;
    prev = at;
    have_prev = 1;
    used = at + size;
    count++;
    o->pos++;
    if (single) { o->size++; break; }
  }
  if (!count) {
    nt_iosb(io, o->pos ? NT_NO_MORE : NT_NO_SUCH, 0);
    return o->pos ? NT_NO_MORE : NT_NO_SUCH;
  }
  nt_iosb(io, 0, used);
  return 0;
}

// ---- sections: a file's, each view a copy of its bytes (a writable one's changes go back to the file), an image's,
// and the page file's, memory every view of it shares, in whichever process

static uint32_t section_new(uint64_t *a, nt_handle *f, uint64_t size, nt_sync *y);

// a handle to a section already there, by its name
static uint32_t section_again(nt_sync *y, uint64_t hp) {
  nt_handle copy;
  if (nt_handle_copy(y->section, &copy)) return 0xc000009au;
  copy.sync = y;
  y->refs++;
  uint64_t h = nt_handle_put(&copy);
  if (!h) return 0xc000009au;
  nt_put64(hp, h);
  return 0;
}

static uint32_t section(uint64_t *a) {
  uint64_t hp = a[0], sizep = a[3], fh = a[6];
  nt_handle *f = fh ? nt_get(fh) : NULL;
  if (fh && !f) return NT_BAD_HANDLE;
  uint64_t size = sizep ? nt_u64(sizep) : 0;
  if (!f && !size) return 0xc00000f2u;  // STATUS_INVALID_PARAMETER_4
  char name[600];
  nt_object_name(a[2], name, sizeof name);
  int existed = 0;
  nt_sync *y = *name || !f ? nt_sync_new(NT_SECTION_OBJ, name, &existed) : NULL;
  if (!y && (*name || !f)) return *name ? 0xc0000024u : 0xc000009au;  // STATUS_OBJECT_TYPE_MISMATCH
  if (existed) {
    uint32_t st = section_again(y, hp);
    nt_sync_put(y);
    return st ? st : 0x40000000u;  // STATUS_OBJECT_NAME_EXISTS
  }
  uint32_t st = section_new(a, f, size, y);
  if (st && y) nt_sync_put(y);
  return st;
}
// a new one, y its name or its memory (NULL for a file's without a name)
static uint32_t section_new(uint64_t *a, nt_handle *f, uint64_t size, nt_sync *y) {
  uint64_t hp = a[0];
  uint32_t attrs = (uint32_t)a[5], prot = (uint32_t)a[4];
  int fd = -1;
  uint64_t flen = 0;
  if (f) {
    if (f->fd < 0) return 0xc0000024u;  // STATUS_OBJECT_TYPE_MISMATCH: a directory's
    fd = fcntl(f->fd, F_DUPFD_CLOEXEC, 3);
    struct stat st;
    flen = f->base ? f->len : !fstat(fd, &st) ? (uint64_t)st.st_size : 0;
    char mz[2] = "";
    if ((attrs & 0x1000000) && (pread(fd, mz, 2, (off_t)f->base) != 2 || mz[0] != 'M' || mz[1] != 'Z')) {
      close(fd);
      return 0xc000012fu;  // STATUS_INVALID_IMAGE_NOT_MZ
    }
    if (!size) size = flen;
    // a writable section longer than its file lengthens it (an image layer's file is read-only)
    if (size > flen && (prot == 4 || prot == 0x40) && !f->base && !(attrs & 0x1000000)) {
      if (ftruncate(fd, (off_t)size)) { close(fd); return status_of(errno); }
      flen = size;
    }
  }
  uint64_t h = nt_new(NT_SECTION, f ? f->path : NULL, fd);
  if (!h) return 0xc000009au;
  nt_handle *s = nt_get(h);
  s->size = size;
  if (f) { s->base = f->base; s->len = flen; }
  s->image = (attrs & 0x1000000) != 0;
  s->prot = prot;
  if (y) {
    if (!f && !(y->memory = sobj_try_anon())) { nt_close(s); return 0xc000009au; }
    if (*y->name) {
      nt_handle *own = calloc(1, sizeof *own);
      if (!own || nt_handle_copy(s, own)) { free(own); nt_close(s); return 0xc000009au; }
      own->hflags = 0;
      y->section = own;
    }
    s->sync = y;
  }
  nt_put64(hp, h);
  return 0;
}

// a PAGE_WRITECOPY view of the page file's memory: pages of its own, as they are now (what the others write later is
// not seen in it, where Windows shows it in the pages it has not written)
static uint64_t copied_view(uint64_t want, uint64_t size, uint32_t prot, struct sobj *memory, uint64_t off) {
  uint64_t base = nt_alloc(want, size, 4, NT_MAPPED), from = base ? nt_alloc_shared(0, size, 2, memory, off) : 0;
  int bad = !from;
  uint8_t page[4096];
  static const uint8_t zero[4096];
  for (uint64_t at = 0; !bad && at < PG_ROUND(size); at += sizeof page) {
    bad = user_read(self->mm, from + at, page, sizeof page) != 0;
    if (!bad && memcmp(page, zero, sizeof page)) bad = user_write(self->mm, base + at, page, sizeof page) != 0;
  }
  if (from) nt_release(from);
  if (!bad && !nt_protect(base, size, prot)) {
    nt_find(base)->prot = prot;
    return base;
  }
  if (base) nt_release(base);
  return 0;
}

static uint32_t map_view(uint64_t *a) {
  nt_handle *s = nt_get(a[0]);
  if (!s || s->kind != NT_SECTION) return NT_BAD_HANDLE;
  uint64_t basep = a[2], offp = a[5], sizep = a[6];
  uint64_t want = nt_u64(basep), off = offp ? nt_u64(offp) : 0, size = nt_u64(sizep);
  uint32_t prot = (uint32_t)a[9];
  if (!strcmp(s->path, "\\Sessions\\1\\Windows\\SharedSection")) {
    uint64_t got = 0, base = nt_csr_map(want, &got);
    if (!base) return 0xc0000018u;
    nt_put64(basep, base);
    nt_put64(sizep, got);
    return 0;
  }
  if (s->image) {
    uint8_t *f = nt_view(s->fd, s->base, s->len);
    uint64_t base = nt_pe(f, s->len, s->path, NULL);
    if (f) munmap(f, s->len);
    if (!base) return 0xc000007bu;  // STATUS_INVALID_IMAGE_FORMAT
    nt_region *r = nt_find(base);
    nt_put64(basep, base);
    nt_put64(sizep, r ? r->size : 0);
    return 0;
  }
  vtask_t *me = self, *there = a[1] == NT_PROCESS ? NULL : nt_remote_task(a[1]);  // (a view in another process)
  uint32_t none = there ? 0 : nt_remote_none(a[1]);
  if (none) return none;
  if (s->sync && s->sync->memory) {
    uint64_t all = PG_ROUND(s->size);
    if (off & 65535) return 0xc0000220u;  // STATUS_MAPPED_ALIGNMENT
    if (off >= all || size > all - off) return 0xc000001fu;  // STATUS_INVALID_VIEW_SIZE
    if (!size) size = all - off;
    if (there) self = there;
    uint64_t base = (prot & 0x88 ? copied_view : nt_alloc_shared)(want, size, prot ? prot : 4, s->sync->memory, off);
    self = me;
    if (!base) return 0xc0000018u;
    nt_put64(basep, base);
    nt_put64(sizep, PG_ROUND(size));
    return 0;
  }
  if (there) { NT_LOG("  a file's view in another process: not handled\n"); return NT_UNIMPLEMENTED; }
  if (!size) size = s->size > off ? s->size - off : 0;
  if (!size) return NT_INVALID;
  uint64_t base = nt_alloc(want, size, 4, NT_MAPPED);
  if (!base) return 0xc0000018u;
  if (s->fd >= 0) {  // (the whole of its last page: a view's pages are the file's)
    uint8_t tmp[65536];
    for (uint64_t done = 0, all = PG_ROUND(size); done < all;) {
      size_t k = all - done < sizeof tmp ? all - done : sizeof tmp;
      if (s->base && off + done + k > s->len) k = off + done < s->len ? (size_t)(s->len - off - done) : 0;
      ssize_t r = k ? pread(s->fd, tmp, k, (off_t)(s->base + off + done)) : 0;
      if (r <= 0) break;
      user_write(self->mm, base + done, tmp, (size_t)r);
      done += (uint64_t)r;
    }
  }
  if (prot && prot != 4) nt_protect(base, size, prot);
  nt_region *r = nt_find(base);
  r->prot = prot ? prot : 4;
  // a view to write the file through: its changes go to the file on flush and unmap
  if (s->fd >= 0 && !s->base && (s->prot == 4 || s->prot == 0x40) && (r->prot == 4 || r->prot == 0x40)) {
    int fd = fcntl(s->fd, F_DUPFD_CLOEXEC, 3);
    if (fd >= 0) r->file = fd + 1, r->foff = off;
  }
  nt_put64(basep, base);
  nt_put64(sizep, PG_ROUND(size));
  return 0;
}

// a code page's table, mapped once in a process
static uint32_t nls_section(uint64_t *a) {
#define seen (self->nt->nls)
#define n (self->nt->nnls)
  uint32_t type = (uint32_t)a[0], id = (uint32_t)a[1];
  for (int i = 0; i < n; i++)
    if (seen[i].type == type && seen[i].id == id) { nt_put64(a[3], seen[i].base); nt_put32(a[4], (uint32_t)seen[i].size); return 0; }
  char path[256];
  if (type == 11) snprintf(path, sizeof path, NT_SYS "C_%u.NLS", id);
  else if (type == 12) snprintf(path, sizeof path, NT_SYS "l_intl.nls");
  else if (type == 9) snprintf(path, sizeof path, NT_SYS "normidna.nls");
  else { NT_LOG("  NtGetNlsSectionPtr: type %u not handled\n", type); return NT_MISSING; }
  uint64_t size;
  uint64_t base = nt_nls(path, &size);
  if (!base) return NT_MISSING;
  if (n < 16) seen[n].type = type, seen[n].id = id, seen[n].base = base, seen[n].size = size, n++;
  nt_put64(a[3], base);
  nt_put32(a[4], (uint32_t)size);
  return 0;
#undef seen
#undef n
}

// the drivers NtLoadDriver was asked for (their services' names), said loaded: the host is the kernel
static char drivers[64][64];
static uint32_t ndrivers;
void nt_driver_loaded(const char *name, int loaded) {
  uint32_t i = 0;
  while (i < ndrivers && strcasecmp(drivers[i], name)) i++;
  if (loaded && i == ndrivers && ndrivers < 64) strlcpy(drivers[ndrivers++], name, sizeof drivers[0]);
  if (!loaded && i < ndrivers) memmove(drivers[i], drivers[i + 1], sizeof drivers[0] * (--ndrivers - i));
}
static void zero_user(uint64_t at, uint32_t n) {
  static const uint8_t z[64];
  user_write(self->mm, at, z, n);
}

static void wrote(nt_handle *o);
static uint32_t mount_points(uint64_t *a);
uint32_t nt_files(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtCreateNamedPipeFile")) return create_pipe(a);
  if (!strcmp(name, "NtCreateFile")) return create(a, 0);
  if (!strcmp(name, "NtOpenFile")) return create(a, 1);
  if (!strcmp(name, "NtQueryAttributesFile")) return attributes_of(a[0], a[1], 0);
  if (!strcmp(name, "NtQueryFullAttributesFile")) return attributes_of(a[0], a[1], 1);
  if (!strcmp(name, "NtCreateSection") || !strcmp(name, "NtCreateSectionEx")) return section(a);
  if (!strcmp(name, "NtMapViewOfSection") || !strcmp(name, "NtMapViewOfSectionEx")) {
    if (name[18] == 'E') {  // Ex: (section, process, *base, *offset, *size, type, prot, ...)
      uint64_t b[10] = {a[0], a[1], a[2], 0, 0, a[3], a[4], 0, a[5], a[6]};
      return map_view(b);
    }
    return map_view(a);
  }
  if (!strcmp(name, "NtGetNlsSectionPtr")) return nls_section(a);
  if (!strcmp(name, "NtInitializeNlsFiles")) {
    uint64_t size, base = self->nt->locale;
    if (!base) base = self->nt->locale = nt_nls(NT_SYS "locale.nls", &size);
    if (!base) return NT_MISSING;
    nt_put64(a[0], base);
    nt_put32(a[1], 0x409);
    nt_put64(a[2], 0);
    return 0;
  }
  if (!strcmp(name, "NtOpenSection")) {
    char rel[NT_PATH], full[NT_PATH];
    if (nt_path(a[2], rel, sizeof rel, full, sizeof full) != P_KNOWN) {
      char name[600];
      nt_object_name(a[2], name, sizeof name);
      nt_sync *y = nt_sync_find(name);
      if (y) return y->type == NT_SECTION_OBJ ? section_again(y, a[0]) : 0xc0000024u;
      NT_LOG("  section %s: none\n", full);
      return NT_MISSING;
    }
    char path[NT_PATH + 32];
    struct stat st;
    uint64_t base = 0, len = 0;
    int fd = -1;
    snprintf(path, sizeof path, NT_SYS "%s", rel);
    const char *own = !strcasecmp(rel, "dockless-nsp.dll") ? nt_nsp_path() : !strcasecmp(rel, "dockless-icmp.dll") ? nt_icmp_path() : NULL;
    if (own && !stat(own, &st) && (fd = open(own, O_RDONLY | O_CLOEXEC)) >= 0) len = (uint64_t)st.st_size;  // (the engine's own: nt/net.c)
    else if (!nt_fs_find(path, sizeof path, &st) && S_ISREG(st.st_mode)) fd = nt_fs_open(path, O_RDONLY, &base, &len);
    // Nano Server keeps kernel32, advapi32 and the like only as reverse forwarders. Its kernel32 has no
    // BaseThreadInitThunk, so the lookup ntdll makes before anything else at process start has to miss,
    // as it does in a Nano container (ntdll then goes on with kernelbase); the imports after it find it.
    int *started = &self->nt->kernelbase_seen;
    if (!strcasecmp(rel, "kernelbase.dll")) *started = 1;
    if (fd < 0 && (*started || strcasecmp(rel, "kernel32.dll"))) {
      snprintf(path, sizeof path, NT_SYS "forwarders/%s", rel);
      if (!nt_fs_find(path, sizeof path, &st) && S_ISREG(st.st_mode)) fd = nt_fs_open(path, O_RDONLY, &base, &len);
    }
    if (fd < 0) return NT_MISSING;
    uint64_t h = nt_new(NT_SECTION, path, fd);
    if (!h) return 0xc000009au;
    nt_handle *s = nt_get(h);
    s->image = 1;
    s->base = base;
    s->size = s->len = len;
    nt_put64(a[0], h);
    return 0;
  }
  // the object directories processes make (WUDF's host process directory under \RPC Control): kept by name,
  // empty, for the opens that follow
  static char made_dirs[32][256];
  static unsigned nmade_dirs;
  if (!strcmp(name, "NtCreateDirectoryObject") || !strcmp(name, "NtCreateDirectoryObjectEx")) {
    char rel[NT_PATH], full[NT_PATH];
    nt_path(a[2], rel, sizeof rel, full, sizeof full);
    if (!*full) return NT_INVALID;
    unsigned i = 0;
    while (i < nmade_dirs && strcasecmp(made_dirs[i], full)) i++;
    if (i == nmade_dirs && nmade_dirs < 32) strlcpy(made_dirs[nmade_dirs++], full, sizeof made_dirs[0]);
    uint64_t h = nt_new(NT_DIR, full, -1);
    nt_put64(a[0], h);
    return h ? 0 : 0xc000009au;
  }
  if (!strcmp(name, "NtOpenDirectoryObject")) {
    char rel[NT_PATH], full[NT_PATH];
    nt_path(a[2], rel, sizeof rel, full, sizeof full);
    // \KnownDlls (sections.c's), and the object directories csrss, smss and the kernel make: there, empty
    static const char *const dirs[] = {"\\KnownDlls", "\\BaseNamedObjects", "\\Sessions\\1", "\\Sessions\\1\\BaseNamedObjects",
                                       "\\Sessions\\1\\AppContainerNamedObjects", "\\RPC Control", "\\Sessions\\BNOLINKS",
                                       "\\DriverStore", "\\DriverStore\\Nodes",  // (the SCM's driver package roots: none)
                                       "\\Driver", "\\FileSystem"};  // (the kernel's driver objects: none listed)
    int found = 0;
    for (unsigned i = 0; i < sizeof dirs / sizeof *dirs && !found; i++) found = !strcasecmp(full, dirs[i]);
    for (unsigned i = 0; i < nmade_dirs && !found; i++) found = !strcasecmp(full, made_dirs[i]);
    if (!found || nt_u64(a[2] + 8)) { NT_LOG("  directory %s: none\n", full); return NT_MISSING; }
    uint64_t h = nt_new(NT_DIR, !strcasecmp(full, "\\KnownDlls") ? "\\KnownDlls" : full, -1);
    nt_put64(a[0], h);
    return h ? 0 : 0xc000009au;
  }
  // NtQueryDirectoryObject(h, buffer, length, single, restart, *context, *length): \Driver and \FileSystem list
  // the drivers said loaded (the SCM looks for a driver's object there once it has loaded it, and takes the
  // driver for failed without it); the other directories' entries aren't listed: none
  if (!strcmp(name, "NtQueryDirectoryObject")) {
    nt_handle *o = nt_get(a[0]);
    if (!o || o->kind != NT_DIR) return NT_BAD_HANDLE;
    uint32_t at = a[4] || !a[5] ? 0 : nt_u32(a[5]), n = 0;
    if (!strcasecmp(o->path, "\\Driver") || !strcasecmp(o->path, "\\FileSystem")) {
      // {name, type name} UNICODE_STRINGs for each entry, a zeroed one, then the strings
      uint32_t left = ndrivers > at ? ndrivers - at : 0, room = (uint32_t)a[2];
      if (a[3] && left > 1) left = 1;
      for (; n < left; n++) {
        uint32_t need = 32 * (n + 2);
        for (uint32_t k = 0; k <= n; k++) need += 2 * (uint32_t)strlen(drivers[at + k]) + 2 + 14;
        if (need > room) break;
      }
      if (left && !n) { if (a[6]) nt_put32(a[6], 32 * 2 + 2 * (uint32_t)strlen(drivers[at]) + 16); return 0xc0000023u; }
      uint64_t str = a[1] + 32ull * (n + 1);
      zero_user(a[1] + 32ull * n, 32);
      for (uint32_t k = 0; k < n; k++) {
        const char *nm = drivers[at + k];
        uint64_t e = a[1] + 32ull * k;
        uint16_t l = (uint16_t)(2 * strlen(nm));
        nt_put16(e, l), nt_put16(e + 2, l + 2), nt_put64(e + 8, str);
        for (size_t c = 0; nm[c]; c++) nt_put16(str + 2 * c, (uint8_t)nm[c]);
        nt_put16(str + l, 0);
        str += l + 2;
        nt_put16(e + 16, 12), nt_put16(e + 18, 14), nt_put64(e + 24, str);
        static const char ty[] = "Driver";
        for (size_t c = 0; ty[c]; c++) nt_put16(str + 2 * c, (uint8_t)ty[c]);
        nt_put16(str + 12, 0);
        str += 14;
      }
      if (a[5]) nt_put32(a[5], at + n);
      if (a[6]) nt_put32(a[6], (uint32_t)(str - a[1]));
      if (n) return 0;
    }
    if (a[6]) nt_put32(a[6], 0);
    return 0x8000001au;  // STATUS_NO_MORE_ENTRIES
  }
  // a private namespace: an object directory known by its boundary descriptor ({version, items, total size,
  // flags}, then its entries), here by a hash of it, the process's own
  if (!strcmp(name, "NtCreatePrivateNamespace") || !strcmp(name, "NtOpenPrivateNamespace")) {
    static uint64_t made[64];
    static unsigned nmade;
    uint32_t total = nt_u32(a[3] + 8);
    if (!a[3] || total < 16 || total > 4096) return 0xc000000du;
    uint8_t d[4096];
    if (user_read(self->mm, a[3], d, total)) return NT_FAULT;
    uint64_t hash = 0xcbf29ce484222325ull;
    for (uint32_t i = 0; i < total; i++) hash = (hash ^ d[i]) * 0x100000001b3ull;
    unsigned i = 0;
    while (i < nmade && made[i] != hash) i++;
    int create = name[2] == 'C';
    if (create && i < nmade) return 0xc0000035u;  // STATUS_OBJECT_NAME_COLLISION
    if (!create && i == nmade) return NT_MISSING;
    if (create && nmade < sizeof made / sizeof *made) made[nmade++] = hash;
    char path[64];
    snprintf(path, sizeof path, "\\PrivateNamespace\\%016llx", (unsigned long long)hash);
    uint64_t h = nt_new(NT_DIR, path, -1);
    nt_put64(a[0], h);
    return h ? 0 : 0xc000009au;
  }
  if (!strcmp(name, "NtDeletePrivateNamespace")) return nt_get(a[0]) ? 0 : NT_BAD_HANDLE;
  if (!strcmp(name, "NtOpenSymbolicLinkObject")) return NT_MISSING;
  if (!strcmp(name, "NtQuerySection")) {
    nt_handle *s = nt_get(a[0]);
    if (!s || s->kind != NT_SECTION) return NT_BAD_HANDLE;
    if (a[1] == 0) {  // SectionBasicInformation: base, attributes, size
      uint64_t q[3] = {0, s->image ? 0x1000000u : 0x8000000u, s->size};
      nt_put64(a[4], 24);
      return a[3] < 24 || user_write(self->mm, a[2], q, 24) ? NT_LENGTH : 0;
    }
    return 0xc0000003u;
  }
  if (!strcmp(name, "NtAreMappedFilesTheSame")) return 0xc00000f4u;
  if (!strcmp(name, "NtCopyFileChunk")) {
    // (source, destination, event, iosb, length, *source offset, *destination offset, keys, flags): the bytes
    nt_handle *src = nt_get(a[0]), *dst = nt_get(a[1]);
    if (!src || !dst || src->kind != NT_FILE || dst->kind != NT_FILE || src->fd < 0 || dst->fd < 0) return NT_BAD_HANDLE;
    int64_t from = a[5] ? (int64_t)nt_u64(a[5]) : (int64_t)src->pos;
    int64_t to = a[6] ? (int64_t)nt_u64(a[6]) : (int64_t)dst->pos;
    uint64_t want = (uint32_t)a[4], done = 0;
    if (src->base) want = (uint64_t)from >= src->len ? 0 : want < src->len - (uint64_t)from ? want : src->len - (uint64_t)from;
    from += (int64_t)src->base;
    uint8_t buf[65536];
    while (done < want) {
      size_t k = want - done < sizeof buf ? want - done : sizeof buf;
      ssize_t r = pread(src->fd, buf, k, from + (int64_t)done);
      if (r < 0 && errno == EINTR) continue;
      if (r < 0) return status_of(errno);
      if (!r) break;
      for (ssize_t w = 0; w < r;) {
        ssize_t x = pwrite(dst->fd, buf + w, (size_t)(r - w), to + (int64_t)done + w);
        if (x < 0 && errno == EINTR) continue;
        if (x < 0) return status_of(errno);
        w += x;
      }
      done += (uint64_t)r;
    }
    if (!done && want) return NT_END;
    if (done) dst->wrote = 1;
    nt_iosb(a[3], 0, done);
    if (a[2]) {
      nt_handle *e = nt_get(a[2]);
      nt_event_set(e, 1);
    }
    return 0;
  }
  if (!strcmp(name, "NtQueryInformationFile") || !strcmp(name, "NtQueryVolumeInformationFile") || !strcmp(name, "NtSetInformationFile") ||
      !strcmp(name, "NtReadFile") || !strcmp(name, "NtWriteFile") || !strncmp(name, "NtQueryDirectoryFile", 20) ||
      !strcmp(name, "NtReadFileScatter") || !strcmp(name, "NtWriteFileGather") ||
      !strcmp(name, "NtFlushBuffersFile") || !strcmp(name, "NtFlushBuffersFileEx") || !strcmp(name, "NtDeviceIoControlFile") ||
      !strcmp(name, "NtFsControlFile") || !strcmp(name, "NtLockFile") || !strcmp(name, "NtUnlockFile") || !strncmp(name, "NtCancelIoFile", 14) ||
      !strncmp(name, "NtNotifyChangeDirectoryFile", 27)) {
    nt_handle *o = nt_get(a[0]);
    if (o && o->kind == NT_DIR && !strcmp(name, "NtFsControlFile") && (uint32_t)a[5] == 0x110018) return pipe_wait(a);
    int asks = !strcmp(name, "NtQueryInformationFile") || !strcmp(name, "NtQueryVolumeInformationFile") || !strncmp(name, "NtQueryDirectoryFile", 20);
    if (!o || (o->kind != NT_FILE && o->kind != NT_STD && !(asks && is_pipe_dir(o)))) return NT_BAD_HANDLE;
    if (!strcmp(name, "NtSetInformationFile") && (uint32_t)a[4] == 30) {  // FileCompletionInformation: {port, key}
      nt_handle *p = nt_get(nt_u64(a[2]));
      if (!p || p->kind != NT_OBJ || strcmp(p->path, "IoCompletion")) return NT_BAD_HANDLE;
      if (o->port) return NT_INVALID;  // (one port alone)
      o->port = p->data;
      o->key = nt_u64(a[2] + 8);
      nt_iosb(a[1], 0, 0);
      return 0;
    }
    if (!strcmp(name, "NtSetInformationFile") && (uint32_t)a[4] == 61) {  // FileReplaceCompletionInformation: another, or none
      uint64_t to = nt_u64(a[2]);
      nt_handle *p = to ? nt_get(to) : NULL;
      if (to && (!p || p->kind != NT_OBJ || strcmp(p->path, "IoCompletion"))) return NT_BAD_HANDLE;
      if (nt_op_find(o, NULL)) return NT_INVALID;  // (not while a request is pending)
      o->port = p ? p->data : NULL;
      o->key = nt_u64(a[2] + 8);
      nt_iosb(a[1], 0, 0);
      return 0;
    }
    if (!strcmp(name, "NtSetInformationFile") && (uint32_t)a[4] == 41 && (uint32_t)a[3] >= 4) {
      // FileIoCompletionNotificationInformation (a device's too): flag 1, no packet for a request done at once
      o->notify = nt_u32(a[2]);
      nt_iosb(a[1], 0, 0);
      return 0;
    }
    if (o->fd < 0 && !o->dir && !o->link && !is_pipe_dir(o) && strcmp(name, "NtDeviceIoControlFile")) return 0xc0000010u;  // (a device: only its controls)
    if (!strcmp(name, "NtFsControlFile") && o->kind == NT_FILE && ((uint32_t)a[5] == 0x900a4 || (uint32_t)a[5] == 0x900a8 || (uint32_t)a[5] == 0x900ac)) return reparse(o, a);
    if (o->link && strncmp(name, "NtQuery", 7) && strcmp(name, "NtSetInformationFile") && strncmp(name, "NtCancel", 8)) return 0xc0000010u;
    if (!strcmp(name, "NtReadFile")) return rw(o, a, 0);
    if (!strcmp(name, "NtWriteFile")) return rw(o, a, 1);
    if (!strcmp(name, "NtReadFileScatter")) return rw_pages(o, a, 0);
    if (!strcmp(name, "NtWriteFileGather")) return rw_pages(o, a, 1);
    if (!strcmp(name, "NtQueryInformationFile")) return query_file(o, a);
    if (!strcmp(name, "NtQueryVolumeInformationFile")) return query_volume(o, a);
    if (!strcmp(name, "NtSetInformationFile")) return set_file(o, a);
    if (!strcmp(name, "NtQueryDirectoryFile")) return query_directory(o, a, 0);
    if (!strcmp(name, "NtQueryDirectoryFileEx")) return query_directory(o, a, 1);
    if (!strncmp(name, "NtFlushBuffersFile", 18)) { fsync(o->fd); wrote(o); nt_iosb(a[1], 0, 0); return 0; }
    if (!strcmp(name, "NtLockFile") || !strcmp(name, "NtUnlockFile")) { nt_iosb(a[4], 0, 0); return 0; }
    if (!strcmp(name, "NtCancelIoFileEx")) {  // (h, the request's IOSB or all, IOSB): a pending request cancelled
      if (nt_op_cancel(o, a[1])) { nt_iosb(a[2], 0, 0); return 0; }
      return 0xc0000225u;
    }
    if (!strcmp(name, "NtCancelIoFile")) {  // (h, IOSB): the calling thread's; all of them here
      nt_op_cancel(o, 0);
      nt_iosb(a[1], 0, 0);
      return 0;
    }
    if (!strncmp(name, "NtNotifyChangeDirectoryFile", 27)) return nt_notify_watch(o, a, name[27] == 'E');
    if (nt_afd_is(o) && (!strcmp(name, "NtDeviceIoControlFile") || !strcmp(name, "NtFsControlFile"))) {
      uint32_t st = nt_afd_ioctl(o, a);
      nt_io_done(o, a, st);
      return st;
    }
    if (!strcmp(name, "NtDeviceIoControlFile") && nt_http_is(o)) return nt_http_ioctl(o, a);
    if (!strcmp(name, "NtDeviceIoControlFile") && !strcmp(o->path, "\\Device\\Nsi")) return nt_nsi_ioctl(a);
    if (!strcmp(name, "NtDeviceIoControlFile") && !strncmp(o->path, "\\Device\\ConDrv", 14)) return nt_console_ioctl(o, a);
    if (!strcmp(name, "NtDeviceIoControlFile") && !strcmp(o->path, "\\Device\\MountPointManager") && (uint32_t)a[5] == 0x6d0030) {
      // IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH {a volume's name}: its drive, of which there is one: {length, "C:", "", ""}
      static const uint16_t c[4] = {'C', ':', 0, 0};
      uint32_t want = 4 + sizeof c;
      nt_put32(a[8], sizeof c);
      if ((uint32_t)a[9] < want) { nt_iosb(a[4], 0x80000005u, 4); return 0x80000005u; }
      user_write(self->mm, a[8] + 4, c, sizeof c);
      nt_iosb(a[4], 0, want);
      return 0;
    }
    if (!strcmp(name, "NtDeviceIoControlFile") && !strcmp(o->path, "\\Device\\MountPointManager") && (uint32_t)a[5] == 0x6d0008) return mount_points(a);
    if (!strcmp(name, "NtDeviceIoControlFile") && o->kind == NT_FILE && o->dir && (uint32_t)a[5] == 0x4d0008) {
      // IOCTL_MOUNTDEV_QUERY_DEVICE_NAME, on a directory of the volume: {length (2), its device's name}
      uint16_t w[64];
      uint32_t bytes = 2 * (uint32_t)nt_utf16("\\Device\\HarddiskVolume3", w + 1, 63), outlen = (uint32_t)a[9];
      w[0] = (uint16_t)bytes;
      if (outlen < 2) return NT_INVALID;
      uint32_t k = outlen < bytes + 2 ? 2 : bytes + 2, st = outlen < bytes + 2 ? 0x80000005u : 0;
      if (user_write(self->mm, a[8], w, k)) return NT_FAULT;
      nt_iosb(a[4], st, k);
      return st;
    }
    if (!strcmp(name, "NtDeviceIoControlFile") && !strcmp(o->path, "\\Device\\DocklessDns")) return nt_dns_ioctl(a);
    if (!strcmp(name, "NtDeviceIoControlFile") && !strcmp(o->path, "\\Device\\DocklessIcmp")) return nt_icmp_ioctl(o, a);
    if (!strcmp(name, "NtDeviceIoControlFile") && !strcmp(o->path, "\\Device\\DocklessTls")) return nt_tls_ioctl(a);
    if (!strcmp(name, "NtDeviceIoControlFile") && (!strcmp(o->path, "\\Device\\KsecDD") || !strcasecmp(o->path, "\\Device\\CNG"))) {
      // (h, event, apc, context, iosb, code, in, in length, out, out length)
      uint32_t code = (uint32_t)a[5], outlen = (uint32_t)a[9];
      if (code == 0x390004 || code == 0x390008) {  // IOCTL_KSEC_RNG, IOCTL_KSEC_RNG_REKEY: random bytes from the host
        uint8_t buf[4096];
        for (uint32_t done = 0; done < outlen;) {
          uint32_t k = outlen - done < sizeof buf ? outlen - done : (uint32_t)sizeof buf;
          arc4random_buf(buf, k);
          if (user_write(self->mm, a[8] + done, buf, k)) return NT_FAULT;
          done += k;
        }
        nt_iosb(a[4], 0, outlen);
        return 0;
      }
      if (code >= 0x39000e && code <= 0x390022 && (code & 3) == 2 && (code - 0x39000e) % 4 == 0) {
        // IOCTL_KSEC_{EN,DE}CRYPT_MEMORY and their CROSS_PROC and SAME_LOGON forms (CryptProtectMemory,
        // RtlEncryptMemory): the buffer, a multiple of 8 bytes, in place, under a key of the engine's, which every
        // process of the container shares (so one process's is another's too: the same logon's, as SAME_LOGON
        // wants). Its whole AES blocks in ECB; a last 8 bytes XORed with the key's block of the length
        static uint8_t key[16];
        static int keyed;
        if (!keyed) arc4random_buf(key, sizeof key), keyed = 1;
        // (the buffer in, the result out; or the buffer as the output alone, done in place)
        uint32_t len = (uint32_t)a[7];
        uint64_t from = a[6];
        if (!len && outlen) len = outlen, from = a[8];
        if (!len || len % 8 || len > (1u << 24) || outlen < len) return 0xc000000du;  // STATUS_INVALID_PARAMETER
        uint8_t *buf = malloc(len);
        if (!buf || user_read(self->mm, from, buf, len)) { free(buf); return NT_FAULT; }
        int encrypt = ((code - 0x39000e) / 4) % 2 == 0;
        uint32_t whole = len & ~15u;
        size_t moved = 0;
        CCCryptorStatus cs = whole ? CCCrypt(encrypt ? kCCEncrypt : kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode, key, sizeof key,
                                             NULL, buf, whole, buf, whole, &moved)
                                   : kCCSuccess;
        if (cs == kCCSuccess && whole < len) {
          uint8_t blk[16] = {0}, pad[16];
          memcpy(blk, &len, 4);
          cs = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, sizeof key, NULL, blk, 16, pad, 16, &moved);
          for (uint32_t i = 0; i < 8; i++) buf[whole + i] ^= pad[i];
        }
        uint32_t st = cs == kCCSuccess && !user_write(self->mm, a[8], buf, len) ? 0 : NT_FAULT;
        free(buf);
        if (!st) nt_iosb(a[4], 0, len);
        return st;
      }
      if (code == 0x390400 && outlen > 8 && a[7] >= 0x30 && nt_u32(a[6]) == 0x1A2B3C4D)  // (its providers)
        return cng_resolve(a[6], (uint32_t)a[7], a[8], outlen, a[4]);
      if (code == 0x390400 && outlen == 8) {
        // bcrypt's first request at its start (a structured one, 0x1A2B3C4D first: CNG's configuration, as it
        // looks): answered done, with 0, which is what lets bcrypt start. An observed answer, not the protocol
        uint64_t z = 0;
        user_write(self->mm, a[8], &z, 8);
        nt_iosb(a[4], 0, 8);
        return 0;
      }
      if ((code == 0x390073 && !outlen && !(uint32_t)a[7]) || (code == 0x390084 && outlen == 8 && !(uint32_t)a[7])) {
        // lsass's at its start (no input; the second wants 8 bytes): answered done, zeros. Observed requests,
        // the answer assumed: what lets lsass go on
        uint64_t z = 0;
        if (outlen) user_write(self->mm, a[8], &z, 8);
        nt_iosb(a[4], 0, outlen);
        return 0;
      }
      if (code == 0x39006a && outlen == 8 && !(uint32_t)a[7] && a[4]) {
        // lsass's, asynchronous, on KsecDD tied to its completion port: the wait for what the kernel asks of
        // the LSA, which nothing here does. Pending, never done
        return 0x103;
      }
      if (code == 0x398000 && outlen == 4 && !(uint32_t)a[7]) {
        // lsass's when it opens KsecDD (LsapOpenKsec), its answer kept as LsapSystemProcessId: the System
        // process's id, 4
        nt_put32(a[8], 4);
        nt_iosb(a[4], 0, 4);
        return 0;
      }
      NT_LOG("  %s control code %#x (%u in, %u out) not handled\n", o->path, code, (uint32_t)a[7], outlen);
      if (self->nt->debug > 1)  // (the request, for working out what it asks)
        for (uint32_t i = 0; i + 8 <= (uint32_t)a[7] && i < 256; i += 8) NT_LOG("    in +%#x: %#llx\n", i, (unsigned long long)nt_u64(a[6] + i));
      return 0xc0000010u;
    }
    if (!strcmp(name, "NtFsControlFile") && (uint32_t)a[5] == 0x110008 && o->kind == NT_STD) return pipe_listen(o, a);
    if (!strcmp(name, "NtFsControlFile") && (uint32_t)a[5] == 0x11400c && o->kind == NT_STD) return pipe_peek(o, a);
    if (!strcmp(name, "NtFsControlFile") && (uint32_t)a[5] == 0x11001c && o->kind == NT_STD) {
      // FSCTL_PIPE_IMPERSONATE (ImpersonateNamedPipeClient): the client's token, as an ALPC message's sender's
      int k = pipe_end_of(o->fd);
      if (k < 0 || !pipe_ends[k].client) return 0xc00000b0u;  // STATUS_PIPE_DISCONNECTED: no client yet
      nt_me()->impersonating = 1;
      nt_me()->imp_level = 2;
      nt_me()->imp_pid = pipe_ends[k].client;
      nt_iosb(a[4], 0, 0);
      return 0;
    }
    if (!strcmp(name, "NtFsControlFile") && ((uint32_t)a[5] == 0x110028 || (uint32_t)a[5] == 0x110030) && o->kind == NT_STD) {
      // FSCTL_PIPE_GET_PIPE_ATTRIBUTE, _CONNECTION_ATTRIBUTE: of its name (in ANSI), the processes at its ends
      char attr[32] = "";
      uint32_t inlen = (uint32_t)a[7], outlen = (uint32_t)a[9];
      if (user_read(self->mm, a[6], attr, inlen < sizeof attr - 1 ? inlen : sizeof attr - 1)) return NT_FAULT;
      int k = pipe_end_of(o->fd), server = !strcmp(attr, "ServerProcessId");
      uint64_t pid = k < 0 ? 0 : server ? pipe_ends[k].server : !strcmp(attr, "ClientProcessId") ? pipe_ends[k].client : 0;
      if (!pid) {
        NT_LOG("  pipe attribute %s of %s: not known\n", attr, o->path);
        return 0xc0000225u;  // STATUS_NOT_FOUND
      }
      if (outlen < 4) return 0xc0000023u;
      uint32_t size = outlen < 8 ? 4 : 8;
      if (user_write(self->mm, a[8], &pid, size)) return NT_FAULT;
      nt_iosb(a[4], 0, size);
      return 0;
    }
    if (!strcmp(name, "NtFsControlFile") && (uint32_t)a[5] == 0x11c017 && o->kind == NT_STD) {
      // FSCTL_PIPE_TRANSCEIVE (TransactNamedPipe, RPC's client): a write, then a read, which is what it is done with
      uint64_t w[8] = {a[0], 0, 0, 0, 0, a[6], a[7], 0}, r[8] = {a[0], a[1], a[2], a[3], a[4], a[8], a[9], 0};
      uint32_t st = rw(o, w, 1);
      return st ? st : rw(o, r, 0);
    }
    if (!strcmp(name, "NtFsControlFile") && (uint32_t)a[5] == 0x110004 && o->kind == NT_STD) {  // FSCTL_PIPE_DISCONNECT
      return pipe_disconnect(o, a);
    }
    NT_LOG("  %s code %#llx on %s\n", name, a[5], o->path);
    return 0xc0000010u;  // STATUS_INVALID_DEVICE_REQUEST
  }
  return NT_UNIMPLEMENTED;
}

// IOCTL_MOUNTMGR_QUERY_POINTS (a[6]: a MOUNTMGR_MOUNT_POINT, of what is asked for: a link's name, or any): C:'s two
// names, each {the link's name, the volume's id, its device: an offset (4) and a length (4) each}, after {size, count}
static uint32_t mount_points(uint64_t *a) {
  static const char *const links[] = {"\\DosDevices\\C:", "\\??\\" NT_VOLUME};
  uint8_t b[1024] = {0};
  uint32_t n = 0, at = 8 + 2 * 24, inlen = (uint32_t)a[7], outlen = (uint32_t)a[9];
  char asked[256] = "";
  if (inlen < 24 || outlen < 8) return NT_INVALID;
  uint32_t off = nt_u32(a[6]), len = nt_u32(a[6] + 4) & 0xffff;
  if (len) {
    uint16_t w[128];
    if (len > sizeof w || off > inlen || len > inlen - off) return NT_INVALID;
    if (user_read(self->mm, a[6] + off, w, len)) return NT_FAULT;
    if (nt_utf8(w, len / 2, asked, sizeof asked) < 0) return NT_INVALID;
  }
  for (int i = 0; i < 2; i++) {
    if (*asked && strcasecmp(asked, links[i])) continue;
    const char *part[3] = {links[i], "C:", "\\Device\\HarddiskVolume3"};
    for (int k = 0; k < 3; k++) {
      uint16_t w[64];
      uint32_t v[2] = {at, 2 * (uint32_t)nt_utf16(part[k], w, 64)};
      memcpy(b + 8 + 24 * n + 8 * (uint32_t)k, v, 8);
      memcpy(b + at, w, v[1]);
      at += v[1];
    }
    n++;
  }
  if (!n) return NT_MISSING;
  memcpy(b, &at, 4);
  memcpy(b + 4, &n, 4);
  uint32_t k = outlen < at ? 8 : at, st = outlen < at ? 0x80000005u : 0;  // (STATUS_BUFFER_OVERFLOW: the size it wants)
  if (user_write(self->mm, a[8], b, k)) return NT_FAULT;
  nt_iosb(a[4], st, k);
  return st;
}

// a file's data written through o, told to its directory's watchers
static void wrote(nt_handle *o) {
  if (o->wrote && o->kind == NT_FILE) nt_notify(o->path, NT_ACTION_MODIFIED, NT_CHANGE_SIZE | NT_CHANGE_LAST_WRITE);
  o->wrote = 0;
}

// the handle's end: delete-on-close done here, and its directory's watch
void nt_file_closed(nt_handle *o) {
  nt_notify_closed(o);
  nt_op_cancel(o, 0);
  pipe_closed(o);
  share_closed(o);
  if (o->kind == NT_FILE && o->image && *o->path) {
    if (!nt_fs_remove(o->path)) share_gone(o->path), nt_notify(o->path, NT_ACTION_REMOVED, o->dir ? NT_CHANGE_DIR_NAME : NT_CHANGE_FILE_NAME);
  } else {
    wrote(o);
  }
}

// The registry of a Windows x64 process: the image's own hives (C:\Windows\System32\config), read-only,
// with what the process writes kept in memory over them. The hive format (regf: hbins of cells holding nk
// keys, vk values, lf/lh/li/ri subkey lists and db big data) is the publicly documented one. HKLM\SOFTWARE
// and SYSTEM are those hives, CurrentControlSet is SYSTEM's Select\Current control set, HKU\.DEFAULT is
// DEFAULT and the user's SID the default profile's NTUSER.DAT. (Adapted from the Windows engine's reg.c.)
#include "nt.h"
#include <ctype.h>
#include <sys/file.h>

#define NO_MORE_ENTRIES 0x8000001Au
#define BUFFER_OVERFLOW 0x80000005u
#define BUFFER_TOO_SMALL 0xc0000023u

typedef struct nt_hive {
  const char *file;
  uint8_t *m;
  size_t size;
  uint32_t root;
} hive_t;
static hive_t hives[6 + 1] = {{NT_SYS "config/SOFTWARE"}, {NT_SYS "config/SYSTEM"}, {NT_SYS "config/DEFAULT"},
                              {"Users/Default/NTUSER.DAT"}, {NT_SYS "config/SECURITY"}, {NT_SYS "config/SAM"}};  // (and a delta, read)
enum { HV_SOFTWARE, HV_SYSTEM, HV_DEFAULT, HV_USER, HV_SECURITY, HV_SAM, NHIVES };

static int hive_load(int h) {
  hive_t *v = &hives[h];
  if (v->m) return 1;
  uint64_t n;
  uint8_t *m = nt_fs_load(v->file, &n);
  if (!m) return 0;
  if (n < 0x1000 || memcmp(m, "regf", 4)) { munmap(m, n); return 0; }
  v->m = m;
  v->size = (size_t)n;
  memcpy(&v->root, m + 0x24, 4);
  return 1;
}

void nt_hives_free(struct nt_task *nt) {
  (void)nt;
  for (int h = 0; h <= NHIVES; h++)
    if (hives[h].m) { munmap(hives[h].m, hives[h].size); hives[h].m = NULL; }
}

static const uint8_t *cell(int h, uint32_t off) {
  hive_t *v = &hives[h];
  if (off == 0xFFFFFFFF || (size_t)off + 0x1000 + 0x60 > v->size) return NULL;
  return v->m + 0x1000 + off + 4;
}
static uint16_t c16(const uint8_t *p, int o) { uint16_t v; memcpy(&v, p + o, 2); return v; }
static uint32_t c32(const uint8_t *p, int o) { uint32_t v; memcpy(&v, p + o, 4); return v; }

static void cell_name(const uint8_t *p, int len, int compressed, char *out, size_t n) {
  size_t o = 0;
  if (compressed) for (int k = 0; k < len && o < n - 1; k++) out[o++] = p[k] < 0x80 ? (char)p[k] : '?';
  else for (int k = 0; k + 1 < len && o < n - 1; k += 2) { uint16_t ch = (uint16_t)(p[k] | p[k + 1] << 8); out[o++] = ch < 0x80 ? (char)ch : '?'; }
  out[o] = 0;
}

static void nk_name(int h, uint32_t nk, char *out, size_t n) {
  const uint8_t *k = cell(h, nk);
  if (!k) { *out = 0; return; }
  cell_name(k + 0x4C, c16(k, 0x48), c16(k, 2) & 0x20, out, n);
}

typedef int (*subkey_fn)(int h, uint32_t sub, void *arg);
static int walk_list(int h, uint32_t list, subkey_fn fn, void *arg, int depth) {
  const uint8_t *l = cell(h, list);
  if (!l || depth > 4) return 0;
  uint16_t n = c16(l, 2);
  if (l[0] == 'l' && (l[1] == 'f' || l[1] == 'h')) {
    for (int i = 0; i < n; i++) if (fn(h, c32(l, 4 + 8 * i), arg)) return 1;
  } else if (l[0] == 'l' && l[1] == 'i') {
    for (int i = 0; i < n; i++) if (fn(h, c32(l, 4 + 4 * i), arg)) return 1;
  } else if (l[0] == 'r' && l[1] == 'i') {
    for (int i = 0; i < n; i++) if (walk_list(h, c32(l, 4 + 4 * i), fn, arg, depth + 1)) return 1;
  }
  return 0;
}
static int walk_subkeys(int h, uint32_t nk, subkey_fn fn, void *arg) {
  const uint8_t *k = cell(h, nk);
  return k && c32(k, 0x14) ? walk_list(h, c32(k, 0x1C), fn, arg, 0) : 0;
}

struct find_arg { const char *name; uint32_t found; int index, want; };
static int find_fn(int h, uint32_t sub, void *a) {
  struct find_arg *f = a;
  char n[512];
  nk_name(h, sub, n, sizeof n);
  if (f->name ? !strcasecmp(n, f->name) : f->index++ == f->want) { f->found = sub; return 1; }
  return 0;
}
// a named subkey through the list's hints, which rule most names out unread: an lh list's hash of the
// upcased name (h * 37 + c), an lf list's first four characters (only for an ASCII name: one read from a hive
// has '?' for what isn't, which a hint can't match)
struct find_hint { const char *name; uint32_t hash; int ascii; uint32_t found; };
static uint32_t find_listed(int h, uint32_t list, struct find_hint *f, int depth) {
  const uint8_t *l = cell(h, list);
  if (!l || depth > 4) return 0;
  uint16_t n = c16(l, 2);
  int lh = l[0] == 'l' && l[1] == 'h', lf = l[0] == 'l' && l[1] == 'f';
  if (l[0] == 'r' && l[1] == 'i') {
    for (int i = 0; i < n; i++) if (find_listed(h, c32(l, 4 + 4 * i), f, depth + 1)) return 1;
    return 0;
  }
  if (!lh && !lf && !(l[0] == 'l' && l[1] == 'i')) return 0;
  int stride = l[1] == 'i' ? 4 : 8;
  for (int i = 0; i < n; i++) {
    const uint8_t *e = l + 4 + stride * i;
    if (f->ascii && lh && c32(e, 4) != f->hash) continue;
    if (f->ascii && lf) {  // (the hint zero-padded past a shorter name)
      int differs = 0, ended = 0;
      for (int k = 0; k < 4 && !differs; k++) {
        uint8_t a = e[4 + k], b = ended ? 0 : (uint8_t)f->name[k];
        if (a >= 0x80) break;
        differs = toupper(a) != toupper(b);
        ended |= !b;
      }
      if (differs) continue;
    }
    char nm[512];
    nk_name(h, c32(e, 0), nm, sizeof nm);
    if (!strcasecmp(nm, f->name)) { f->found = c32(e, 0); return 1; }
  }
  return 0;
}
static uint32_t hive_subkey(int h, uint32_t nk, const char *name) {
  const uint8_t *k = cell(h, nk);
  if (!k || !c32(k, 0x14)) return 0;
  struct find_hint f = {name, 0, 1, 0};
  for (const char *p = name; *p; p++) {
    if ((uint8_t)*p >= 0x80 || *p == '?') f.ascii = 0;
    f.hash = f.hash * 37 + (uint32_t)toupper((unsigned char)*p);
  }
  find_listed(h, c32(k, 0x1C), &f, 0);
  return f.found;
}

static uint32_t hive_value(int h, uint32_t nk, const char *name, int index) {
  const uint8_t *k = cell(h, nk), *list;
  if (!k || !c32(k, 0x24) || !(list = cell(h, c32(k, 0x28)))) return 0;
  uint32_t n = c32(k, 0x24);
  for (uint32_t i = 0; i < n; i++) {
    uint32_t vk = c32(list, 4 * (int)i);
    const uint8_t *v = cell(h, vk);
    if (!v || v[0] != 'v' || v[1] != 'k') continue;
    if (!name) { if ((int)i == index) return vk; continue; }
    char vn[512];
    cell_name(v + 0x14, c16(v, 2), c16(v, 0x10) & 1, vn, sizeof vn);
    if (!strcasecmp(vn, name)) return vk;
  }
  return 0;
}

static uint32_t vk_data(int h, uint32_t vk, uint8_t *out, uint32_t cap) {
  const uint8_t *v = cell(h, vk);
  if (!v) return 0;
  uint32_t len = c32(v, 4), off = c32(v, 8);
  if (len & 0x80000000) {
    len &= 0x7FFFFFFF;
    if (len > 4) len = 4;
    if (out) memcpy(out, v + 8, len < cap ? len : cap);
    return len;
  }
  const uint8_t *d = cell(h, off);
  if (!d) return 0;
  if (len > 16344 && d[0] == 'd' && d[1] == 'b') {
    uint16_t segs = c16(d, 2);
    const uint8_t *list = cell(h, c32(d, 4));
    uint32_t done = 0;
    for (int i = 0; list && i < segs && done < len; i++) {
      uint32_t n = len - done < 16344 ? len - done : 16344;
      const uint8_t *s = cell(h, c32(list, 4 * i));
      if (s && out && done < cap) memcpy(out + done, s, n < cap - done ? n : cap - done);
      done += n;
    }
    return len;
  }
  if ((size_t)(d - hives[h].m) + len > hives[h].size) return 0;
  if (out) memcpy(out, d, len < cap ? len : cap);
  return len;
}

// ---- the overlay: a node per key path it knows (made, deleted, or holding values), found by a hash of the
// path (case-insensitive), each with its values and the nodes under it, so that a layer's delta of tens of
// thousands of keys is read in without a search of everything for each
typedef struct oval { char *name; uint32_t type, len; uint8_t *data; int deleted; struct oval *next; } oval_t;
typedef struct okey {
  char *path;
  int made, gone;  // (made: a key of the overlay's; gone: deleted, which hides it and those under it below)
  oval_t *vals;
  uint8_t *cls;  // its class name, a delta's (UTF-16, cls_len bytes), over the hive's
  uint32_t cls_len;
  struct okey *kids, *sib, *hnext;
} okey_t;
#define OBUCKETS 65536
static okey_t *otab[OBUCKETS];

static uint32_t ohash(const char *s, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) h = (h ^ (uint8_t)tolower((unsigned char)s[i])) * 16777619u;
  return h % OBUCKETS;
}
// the node of path's first n bytes; made (with those above it) when make
static okey_t *onode_n(const char *path, size_t n, int make) {
  uint32_t b = ohash(path, n);
  for (okey_t *k = otab[b]; k; k = k->hnext)
    if (strlen(k->path) == n && !strncasecmp(k->path, path, n)) return k;
  if (!make) return NULL;
  okey_t *k = calloc(1, sizeof *k);
  k->path = strndup(path, n);
  k->hnext = otab[b];
  otab[b] = k;
  size_t up = n;
  while (up && path[up - 1] != '\\') up--;
  if (up > 1) {
    okey_t *parent = onode_n(path, up - 1, 1);
    k->sib = parent->kids;
    parent->kids = k;
  }
  return k;
}
static okey_t *onode(const char *path, int make) { return onode_n(path, strlen(path), make); }

static int key_deleted(const char *path) {
  for (const char *p = path;; p++) {  // (the key or one above it)
    if (*p == '\\' || !*p) {
      okey_t *k = p > path ? onode_n(path, (size_t)(p - path), 0) : NULL;
      if (k && k->gone) return 1;
    }
    if (!*p) return 0;
  }
}
static int overlay_key(const char *path) {
  okey_t *k = onode(path, 0);
  return k && k->made;
}
static void overlay_add(const char *path) { onode(path, 1)->made = 1; }
static oval_t *overlay_value(const char *key, const char *name) {
  okey_t *k = onode(key, 0);
  for (oval_t *v = k ? k->vals : NULL; v; v = v->next) if (!strcasecmp(v->name, name)) return v;
  return NULL;
}
static void ov_value_set(const char *key, const char *name, uint32_t type, const uint8_t *data, uint32_t len, int deleted) {
  oval_t *o = overlay_value(key, name);
  if (!o) {
    okey_t *k = onode(key, 1);
    o = calloc(1, sizeof *o);
    o->name = strdup(name);
    o->next = k->vals;
    k->vals = o;
  }
  free(o->data);
  o->type = type;
  o->len = deleted ? 0 : len;
  o->data = malloc(o->len + 1);
  if (o->len) memcpy(o->data, data, o->len);
  o->deleted = deleted;
}

// a REG_SZ value over the hives', its key there too
static void overlay_sz(const char *key, const char *name, const char *s) {
  overlay_add(key);
  size_t n = strlen(s);
  uint32_t len = (uint32_t)(2 * n + 2);
  uint8_t *d = calloc(1, len);
  for (size_t i = 0; i < n; i++) d[2 * i] = (uint8_t)s[i];  // (a host name is ASCII)
  ov_value_set(key, name, 1, d, len, 0);
  free(d);
}

static void deltas(void);

// HKLM\HARDWARE, which the kernel builds at boot: its top keys, empty but for the processors; the container's host name, as
// Windows gives a container its own; and the number of processors, in the environment's variables
static void defaults(void) {
  static int done;
  if (done) return;
  done = 1;
  overlay_add("\\REGISTRY\\MACHINE\\HARDWARE");
  overlay_add("\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION");
  overlay_add("\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System");
  overlay_add("\\REGISTRY\\MACHINE\\HARDWARE\\DEVICEMAP");
  overlay_add("\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor");
  char cpu[128] = "";
  size_t cl = sizeof cpu;
  sysctlbyname("machdep.cpu.brand_string", cpu, &cl, NULL, 0);
  for (int i = 0; i < nt_cpus(); i++) {
    char key[128];
    uint32_t mhz = 2400;  // (nominal: the Mac does not tell)
    snprintf(key, sizeof key, "\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\%d", i);
    overlay_sz(key, "ProcessorNameString", cpu);
    ov_value_set(key, "~MHz", 4, (uint8_t *)&mhz, 4, 0);
  }
  deltas();
  // (over the image's own)
  const char *host = self->nt->hostname;
  if (*host) {
    char upper[64];
    size_t i = 0;
    for (; host[i] && i + 1 < sizeof upper; i++) upper[i] = (char)toupper((unsigned char)host[i]);
    upper[i] = 0;
    const char *cn = "\\REGISTRY\\MACHINE\\System\\ControlSet001\\Control\\ComputerName\\";
    char key[256];
    snprintf(key, sizeof key, "%sComputerName", cn);
    overlay_sz(key, "ComputerName", upper);
    snprintf(key, sizeof key, "%sActiveComputerName", cn);
    overlay_sz(key, "ComputerName", upper);
    const char *tcpip = "\\REGISTRY\\MACHINE\\System\\ControlSet001\\Services\\Tcpip\\Parameters";
    overlay_sz(tcpip, "Hostname", host);
    overlay_sz(tcpip, "NV Hostname", host);
  }
  char cpus[8];
  snprintf(cpus, sizeof cpus, "%d", nt_cpus());
  overlay_sz("\\REGISTRY\\MACHINE\\System\\ControlSet001\\Control\\Session Manager\\Environment", "NUMBER_OF_PROCESSORS", cpus);
}

// ---- the container's changes: the overlay's, kept in a journal on C: that every process of the container
// appends to and reads (its own format, records of the changes in order: K a key made, D a key deleted, V a
// value set, X a value deleted, C a key's class name), so a change lasts as long as the container and is seen by the processes
// after it, and those running (read again before each call)
#define JOURNAL NT_SYS "config/DocklessChanges.journal"
static uint64_t journal_read;  // what has been applied of it

static void hide_hive(const char *path);
static void ov_key_made(const char *path) {
  okey_t *k = onode(path, 1);
  int again = k->gone;
  k->made = 1;
  k->gone = 0;
  if (again) hide_hive(path);  // (made after it was deleted: empty, whatever the hives have there)
}
// a key's class name (UTF-16, n bytes): 0 for none, over the hive's
static void ov_class_set(const char *path, const void *d, uint32_t n) {
  okey_t *k = onode(path, 1);
  free(k->cls);
  k->cls = malloc(n + 1);
  k->cls_len = k->cls ? n : 0;
  if (k->cls && n) memcpy(k->cls, d, n);
}
static void ov_unmake(okey_t *k) {  // (the key and those under it: not the overlay's, their values hidden)
  k->made = 0;
  for (oval_t *v = k->vals; v; v = v->next) v->deleted = 1;
  for (okey_t *c = k->kids; c; c = c->sib) ov_unmake(c);
}
static void ov_key_deleted(const char *path) {
  okey_t *k = onode(path, 1);
  ov_unmake(k);
  ov_class_set(path, NULL, 0);
  k->gone = 1;
}

// what the journal has past what was applied
static void journal_apply(void) {
  uint64_t base, len;
  int fd = nt_fs_open(JOURNAL, O_RDONLY, &base, &len);
  if (fd < 0) return;
  if (!base) { struct stat st; len = fstat(fd, &st) ? 0 : (uint64_t)st.st_size; }
  if (len > journal_read) {
    uint64_t n = len - journal_read;
    uint8_t *b = malloc(n);
    if (b && pread(fd, b, n, (off_t)(base + journal_read)) == (ssize_t)n) {
      uint64_t at = 0;
      while (at + 5 <= n) {  // a record: its kind, its length (4 bytes), then strings and data as it says
        uint8_t kind = b[at];
        uint32_t rl;
        memcpy(&rl, b + at + 1, 4);
        if (at + 5 + rl > n) break;  // (one still being written)
        const char *key = (const char *)b + at + 5, *name = key + strnlen(key, rl) + 1;
        const uint8_t *end = b + at + 5 + rl;
        if (kind == 'K' && (const uint8_t *)name <= end) ov_key_made(key);
        else if (kind == 'D' && (const uint8_t *)name <= end) ov_key_deleted(key);
        else if ((kind == 'V' || kind == 'X' || kind == 'C') && (const uint8_t *)name < end) {
          const uint8_t *rest = (const uint8_t *)name + strnlen(name, (size_t)(end - (const uint8_t *)name)) + 1;
          uint32_t type = 0;
          if (kind == 'V' && rest + 4 <= end) memcpy(&type, rest, 4);
          if (kind == 'X') ov_value_set(key, name, 0, NULL, 0, 1);
          else if (kind == 'C') { if (rest + 4 <= end) ov_class_set(key, rest + 4, (uint32_t)(end - rest - 4)); }
          else if (rest + 4 <= end) ov_value_set(key, name, type, rest + 4, (uint32_t)(end - rest - 4), 0);
        }
        at += 5 + rl;
      }
      journal_read += at;
    }
    free(b);
  }
  close(fd);
}

// a change, applied and appended (the journal made when first needed)
static void journal_add(uint8_t kind, const char *key, const char *name, uint32_t type, const void *data, uint32_t len) {
  size_t kl = strlen(key) + 1, nl = name ? strlen(name) + 1 : 0, dl = kind == 'V' || kind == 'C' ? 4 + (size_t)len : 0;
  uint8_t *r = malloc(5 + kl + nl + dl);
  uint32_t rl = (uint32_t)(kl + nl + dl);
  r[0] = kind;
  memcpy(r + 1, &rl, 4);
  memcpy(r + 5, key, kl);
  if (nl) memcpy(r + 5 + kl, name, nl);
  if (dl) { memcpy(r + 5 + kl + nl, &type, 4); if (len) memcpy(r + 5 + kl + nl + 4, data, len); }
  journal_apply();  // (another's first)
  if (kind == 'K') ov_key_made(key);
  else if (kind == 'D') ov_key_deleted(key);
  else if (kind == 'C') ov_class_set(key, data, len);
  else ov_value_set(key, name, type, data, len, kind == 'X');
  uint64_t base, flen;
  int fd = nt_fs_open(JOURNAL, O_RDWR | O_CREAT | O_APPEND, &base, &flen);
  if (fd >= 0) {
    flock(fd, LOCK_EX);
    // (others' written between: read with them later, ours applied again, which changes nothing)
    struct stat st;
    int caught_up = !fstat(fd, &st) && (uint64_t)st.st_size == journal_read;
    if (write(fd, r, 5 + rl) == (ssize_t)(5 + rl) && caught_up) journal_read += 5 + rl;
    flock(fd, LOCK_UN);
    close(fd);
  }
  free(r);
}

// a DWORD value written as a process writes one (the engine's own: what wininit writes for lsass)
void nt_reg_set_dword(const char *key, const char *name, uint32_t v) { journal_add('V', key, name, 4, &v, 4); }

// ---- the image's registry deltas: a Windows layer's Hives/ (Software_Delta and the like), differencing hives
// over the one below, read into the overlay when the process starts, the lowest layer first. Their keys carry
// layer semantics (the key node's byte at 0x0D, its low two bits: 1 a tombstone, which hides the key below;
// 2 and 3 supersede it, its values below hidden) and a value its tombstone flag (the value's flags, 2)
#define DELTA NHIVES
static void hide_values(const char *path);
static void delta_values(const char *path, uint32_t nk) {
  const uint8_t *k = cell(DELTA, nk);
  uint32_t n = k ? c32(k, 0x24) : 0;
  for (uint32_t i = 0; i < n && i < 65536; i++) {
    uint32_t vk = hive_value(DELTA, nk, NULL, (int)i);
    const uint8_t *v = vk ? cell(DELTA, vk) : NULL;
    if (!v) continue;
    char vn[512];
    cell_name(v + 0x14, c16(v, 2), c16(v, 0x10) & 1, vn, sizeof vn);
    if (c16(v, 0x10) & 2) { ov_value_set(path, vn, 0, NULL, 0, 1); continue; }
    uint32_t len = vk_data(DELTA, vk, NULL, 0);
    uint8_t *d = malloc(len + 1);
    vk_data(DELTA, vk, d, len);
    ov_value_set(path, vn, c32(v, 0x0C), d, len, 0);
    free(d);
  }
}
static void delta_key(const char *path, uint32_t nk, int depth);
static int delta_sub(int h, uint32_t sub, void *arg) {
  (void)h;
  const char *path = arg;
  char name[512], p[1024];
  nk_name(DELTA, sub, name, sizeof name);
  snprintf(p, sizeof p, "%s\\%s", path, name);
  delta_key(p, sub, 1);
  return 0;
}
static void delta_key(const char *path, uint32_t nk, int depth) {
  const uint8_t *k = cell(DELTA, nk);
  if (!k || depth > 64) return;
  int semantics = k[0x0D] & 3;
  if (semantics == 1) { if (depth) ov_key_deleted(path); return; }
  if (depth) ov_key_made(path);
  if (semantics >= 2) hide_values(path);
  const uint8_t *c = c16(k, 0x4A) ? cell(DELTA, c32(k, 0x30)) : NULL;
  if (c) {  // (the class name: the LSA's boot key is in those of Control\Lsa's JD, Skew1, GBG and Data)
    ov_class_set(path, c, c16(k, 0x4A));
  }
  delta_values(path, nk);
  walk_subkeys(DELTA, nk, delta_sub, (void *)path);
}
static void deltas(void) {
  static const struct { const char *file, *key; } map[] = {
    {"Software_Delta", "\\REGISTRY\\MACHINE\\SOFTWARE"}, {"System_Delta", "\\REGISTRY\\MACHINE\\SYSTEM"},
    {"Sam_Delta", "\\REGISTRY\\MACHINE\\SAM"}, {"Security_Delta", "\\REGISTRY\\MACHINE\\SECURITY"},
    {"DefaultUser_Delta", "\\REGISTRY\\USER\\" NT_USER_SID},
    {"DefaultUser_Delta", "\\REGISTRY\\USER\\" NT_ADMIN_SID}, {"Default_Delta", "\\REGISTRY\\USER\\.DEFAULT"}};
  for (int l = 0; l < self->nt->ndeltas; l++) {
    for (unsigned i = 0; i < sizeof map / sizeof *map; i++) {
      char f[1200];
      snprintf(f, sizeof f, "%s/%s", self->nt->deltas[l], map[i].file);
      int fd = open(f, O_RDONLY | O_CLOEXEC);
      struct stat st;
      if (fd < 0) continue;
      uint8_t *m = !fstat(fd, &st) && st.st_size >= 0x1000 ? mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
      close(fd);
      if (m == MAP_FAILED) continue;
      if (!memcmp(m, "regf", 4)) {
        hives[DELTA] = (hive_t){f, m, (size_t)st.st_size, 0};
        memcpy(&hives[DELTA].root, m + 0x24, 4);
        delta_key(map[i].key, hives[DELTA].root, 0);
        NT_LOG("  registry delta %s applied\n", f);
      }
      munmap(m, (size_t)st.st_size);
      hives[DELTA] = (hive_t){0};
    }
  }
}

// ---- keys
typedef struct { char path[1024]; int hive; uint32_t nk; } regkey_t;

// a user's hive: the profile's (Users\Default's NTUSER.DAT, which a container user's profile is made from)
static int user_sid(const char *c) { return (!strncasecmp(c, "S-1-5-21-", 9) || !strncasecmp(c, "S-1-5-93-2-", 11)) && !strstr(c, "_Classes"); }

static int resolve(const char *path, regkey_t *k, int depth) {
  defaults();
  if (!depth) journal_apply();
  char buf[1024], *comp[64];
  int n = 0;
  snprintf(buf, sizeof buf, "%s", path);
  for (char *t = strtok(buf, "\\"); t && n < 64; t = strtok(NULL, "\\")) comp[n++] = t;
  k->hive = -1;
  k->nk = 0;
  snprintf(k->path, sizeof k->path, "\\REGISTRY");
  if (!n || strcasecmp(comp[0], "REGISTRY")) return 0;
  int exists = 1;
  for (int i = 1; i < n; i++) {
    const char *cn = comp[i];
    if (k->hive < 0 && exists) {
      int h = -1;
      if (i == 1 && (!strcasecmp(cn, "MACHINE") || !strcasecmp(cn, "USER"))) {
        strlcat(k->path, !strcasecmp(cn, "MACHINE") ? "\\MACHINE" : "\\USER", sizeof k->path);
        continue;
      }
      int machine = !strncasecmp(k->path, "\\REGISTRY\\MACHINE", 17), user = !strncasecmp(k->path, "\\REGISTRY\\USER", 14);
      if (i == 2 && machine && !strcasecmp(cn, "SOFTWARE")) h = HV_SOFTWARE;
      if (i == 2 && machine && !strcasecmp(cn, "SYSTEM")) h = HV_SYSTEM;
      if (i == 2 && machine && !strcasecmp(cn, "SECURITY")) h = HV_SECURITY;
      if (i == 2 && machine && !strcasecmp(cn, "SAM")) h = HV_SAM;
      if (i == 2 && user && !strcasecmp(cn, ".DEFAULT")) h = HV_DEFAULT;
      if (i == 2 && user && user_sid(cn)) h = HV_USER;
      if (h >= 0 && hive_load(h)) {
        k->hive = h;
        k->nk = hives[h].root;
        strlcat(k->path, "\\", sizeof k->path);
        strlcat(k->path, cn, sizeof k->path);
        continue;
      }
    }
    if (k->hive >= 0) {
      uint32_t sub = hive_subkey(k->hive, k->nk, cn);
      if (!sub && k->hive == HV_SYSTEM && k->nk == hives[HV_SYSTEM].root && !strcasecmp(cn, "CurrentControlSet")) {
        uint32_t sel = hive_subkey(HV_SYSTEM, k->nk, "Select"), cur = 1, vk;
        if (sel && (vk = hive_value(HV_SYSTEM, sel, "Current", 0))) vk_data(HV_SYSTEM, vk, (uint8_t *)&cur, 4);
        char cs[32];
        snprintf(cs, sizeof cs, "ControlSet%03u", cur);
        sub = hive_subkey(HV_SYSTEM, k->nk, cs);
      }
      if (!sub && k->hive == HV_SECURITY && k->nk == hives[HV_SECURITY].root && !strcasecmp(cn, "SAM") && depth < 8) {
        // the kernel's link, made at boot, from the security hive to the SAM's (SAM's own database, which lsass
        // opens as Security\SAM)
        char target[1024] = "\\REGISTRY\\MACHINE\\SAM\\SAM";
        for (int r = i + 1; r < n; r++) { strlcat(target, "\\", sizeof target); strlcat(target, comp[r], sizeof target); }
        return resolve(target, k, depth + 1);
      }
      const uint8_t *sc = sub ? cell(k->hive, sub) : NULL;
      if (sc && (c16(sc, 2) & 0x10) && depth < 8) {  // a link key: to its SymbolicLinkValue, with the rest
        uint32_t vk = hive_value(k->hive, sub, "SymbolicLinkValue", 0);
        uint8_t t[1024];
        uint32_t tl = vk ? vk_data(k->hive, vk, t, sizeof t) : 0;
        if (tl) {
          char target[1024];
          size_t o = 0;
          for (uint32_t q = 0; q + 1 < tl && o < sizeof target - 1; q += 2) target[o++] = t[q] < 0x80 ? (char)t[q] : '?';
          target[o] = 0;
          for (int r = i + 1; r < n; r++) { strlcat(target, "\\", sizeof target); strlcat(target, comp[r], sizeof target); }
          return resolve(target, k, depth + 1);
        }
      }
      strlcat(k->path, "\\", sizeof k->path);
      if (sub) {
        char real[512];
        nk_name(k->hive, sub, real, sizeof real);
        strlcat(k->path, real, sizeof k->path);
        k->nk = sub;
        continue;
      }
      strlcat(k->path, cn, sizeof k->path);
      k->hive = -1;
      k->nk = 0;
    } else {
      strlcat(k->path, "\\", sizeof k->path);
      strlcat(k->path, cn, sizeof k->path);
    }
    exists = overlay_key(k->path);
    if (!exists) {
      for (i++; i < n; i++) { strlcat(k->path, "\\", sizeof k->path); strlcat(k->path, comp[i], sizeof k->path); }
      return 0;
    }
  }
  return exists && !key_deleted(k->path);
}

// (a superseding delta's key) the values of the key at path in the hives below, hidden
static void hide_values(const char *path) {
  regkey_t k;
  if (!resolve(path, &k, 1) || k.hive < 0) return;
  const uint8_t *kc = cell(k.hive, k.nk);
  uint32_t n = kc ? c32(kc, 0x24) : 0;
  for (uint32_t i = 0; i < n && i < 65536; i++) {
    uint32_t vk = hive_value(k.hive, k.nk, NULL, (int)i);
    const uint8_t *v = vk ? cell(k.hive, vk) : NULL;
    if (!v) continue;
    char vn[512];
    cell_name(v + 0x14, c16(v, 2), c16(v, 0x10) & 1, vn, sizeof vn);
    ov_value_set(k.path, vn, 0, NULL, 0, 1);
  }
}

// (a key made again after it was deleted) the hives' values and subkeys of it hidden
static int hide_sub(int h, uint32_t sub, void *arg) {
  char name[512], p[1024];
  nk_name(h, sub, name, sizeof name);
  snprintf(p, sizeof p, "%s\\%s", (const char *)arg, name);
  ov_key_deleted(p);
  return 0;
}
static void hide_hive(const char *path) {
  regkey_t k;
  hide_values(path);
  if (resolve(path, &k, 1) && k.hive >= 0) walk_subkeys(k.hive, k.nk, hide_sub, k.path);
}

static int key_of(uint64_t h, regkey_t *k) {
  nt_handle *o = nt_get(h);
  if (!o || o->kind != NT_KEY) return 0;
  strlcpy(k->path, o->path, sizeof k->path);
  k->hive = o->image;
  k->nk = (uint32_t)o->size;
  return 1;
}

static uint64_t key_handle(const regkey_t *k) {
  uint64_t h = nt_new(NT_KEY, k->path, -1);
  if (h) { nt_get(h)->image = k->hive; nt_get(h)->size = k->nk; }
  return h;
}

static uint32_t full_path(uint64_t oa, char *out, size_t n) {
  char name[1024];
  if (!oa || nt_string(nt_u64(oa + 0x10), name, sizeof name)) return NT_INVALID;
  uint64_t root = nt_u64(oa + 8);
  if (root) {
    regkey_t r;
    if (!key_of(root, &r)) return NT_BAD_HANDLE;
    snprintf(out, n, "%s%s%s", r.path, *name ? "\\" : "", name);
  } else snprintf(out, n, "%s", name);
  size_t l = strlen(out);
  while (l > 1 && out[l - 1] == '\\') out[--l] = 0;
  return 0;
}

static uint32_t open_key(uint64_t hp, uint64_t oa) {
  char p[1024];
  uint32_t s = full_path(oa, p, sizeof p);
  if (s) return s;
  regkey_t k;
  int ok = resolve(p, &k, 0);
  NT_LOG("  key %s: %s\n", p, ok ? "found" : "not found");
  if (!ok) return NT_MISSING;
  uint64_t h = key_handle(&k);
  if (!h) return 0xc000009au;
  nt_put64(hp, h);
  return 0;
}

static uint32_t create_key(uint64_t hp, uint64_t oa, uint64_t cls, uint64_t disp, uint64_t a_options) {
  char p[1024];
  uint32_t s = full_path(oa, p, sizeof p);
  if (s) return s;
  regkey_t k;
  int existed = resolve(p, &k, 0);
  if (!existed) {
    char parent[1024];
    snprintf(parent, sizeof parent, "%s", k.path);
    char *slash = strrchr(parent, '\\');
    regkey_t pk;
    if (!slash || (*slash = 0, !resolve(parent, &pk, 0))) return NT_MISSING;
    if ((uint32_t)a_options & 1) ov_key_made(k.path);  // REG_OPTION_VOLATILE: this process's only
    else journal_add('K', k.path, NULL, 0, NULL, 0);
    uint8_t c[512];  // (its class name: services.exe makes the LSA's boot key again at a container's first start, in
                     // the classes of Control\Lsa's keys)
    uint32_t cl = cls ? nt_u32(cls) & 0xffff : 0;
    if (cl && cl <= sizeof c && !user_read(self->mm, nt_u64(cls + 8), c, cl)) {
      if ((uint32_t)a_options & 1) ov_class_set(k.path, c, cl);
      else journal_add('C', k.path, "", 0, c, cl);
    }
    k.hive = -1;
    k.nk = 0;
  }
  uint64_t h = key_handle(&k);
  if (!h) return 0xc000009au;
  nt_put64(hp, h);
  nt_put32(disp, existed ? 2 : 1);
  return 0;
}

typedef struct { const char *name; uint32_t type, len; const uint8_t *data; uint8_t *own; } val_t;

static int get_value(regkey_t *k, const char *name, val_t *out) {
  oval_t *o = overlay_value(k->path, name);
  if (o) {
    if (o->deleted) return 0;
    *out = (val_t){o->name, o->type, o->len, o->data, NULL};
    return 1;
  }
  if (k->hive < 0) return 0;
  uint32_t vk = hive_value(k->hive, k->nk, name, 0);
  if (!vk) return 0;
  const uint8_t *v = cell(k->hive, vk);
  uint32_t len = vk_data(k->hive, vk, NULL, 0);
  uint8_t *d = malloc(len + 1);
  vk_data(k->hive, vk, d, len);
  *out = (val_t){name, c32(v, 0x0C), len, d, d};
  return 1;
}

// a value's data, for the engine's own use (KsecDD's answers from the registry's CNG configuration): its length,
// 0 if it is not there; up to cap bytes copied
uint32_t nt_reg_read(const char *path, const char *name, void *out, uint32_t cap) {
  regkey_t k;
  val_t v;
  if (!resolve(path, &k, 0) || !get_value(&k, name, &v)) return 0;
  memcpy(out, v.data, v.len < cap ? v.len : cap);
  free(v.own);
  return v.len;
}

static uint32_t put_value(uint32_t cls, const val_t *v, uint64_t b, uint32_t len, uint64_t rl) {
  uint16_t wname[512];
  uint32_t nl = 0;
  for (const char *p = v->name; *p && nl < 511; p++) wname[nl++] = (uint8_t)*p;
  uint32_t fixed, need, doff = 0;
  switch (cls) {
    case 0: fixed = 12; need = 12 + 2 * nl; break;
    case 1: fixed = 20; doff = (20 + 2 * nl + 7) & ~7u; need = doff + v->len; break;
    case 2: fixed = 12; need = 12 + v->len; break;
    case 3: fixed = 8; need = 8 + v->len; break;
    default: return NT_INVALID;
  }
  nt_put32(rl, need);
  if (len < fixed) return BUFFER_TOO_SMALL;
  uint32_t h[5] = {0, v->type, 0, 0, 0};
  switch (cls) {
    case 0: h[2] = 2 * nl; break;
    case 1: h[2] = doff; h[3] = v->len; h[4] = 2 * nl; break;
    case 2: h[2] = v->len; break;
    case 3: h[0] = v->type; h[1] = v->len; break;
  }
  user_write(self->mm, b, h, fixed);
  if (len < need) return BUFFER_OVERFLOW;
  if (cls == 0 || cls == 1) user_write(self->mm, b + (cls == 0 ? 12 : 20), wname, 2 * nl);
  if (cls != 0 && v->len) user_write(self->mm, b + (cls == 1 ? doff : cls == 2 ? 12 : 8), v->data, v->len);
  return 0;
}

struct count_arg { uint32_t n, maxname; };
static int count_fn(int h, uint32_t sub, void *a) {
  struct count_arg *ca = a;
  const uint8_t *k = cell(h, sub);
  if (!k) return 0;
  ca->n++;
  uint32_t l = c16(k, 2) & 0x20 ? c16(k, 0x48) * 2u : c16(k, 0x48);
  if (l > ca->maxname) ca->maxname = l;
  return 0;
}

static int subkey_name(regkey_t *k, uint32_t index, char *out, size_t n) {
  uint32_t seen = 0;
  if (k->hive >= 0) {
    struct find_arg f = {NULL, 0, 0, (int)index};
    if (walk_subkeys(k->hive, k->nk, find_fn, &f)) { nk_name(k->hive, f.found, out, n); return 1; }
    seen = (uint32_t)f.index;
  } else if (!strcasecmp(k->path, "\\REGISTRY\\MACHINE") || !strcasecmp(k->path, "\\REGISTRY\\USER")) {
    const char *mach[] = {"SOFTWARE", "SYSTEM", "SECURITY", "SAM"}, *user[] = {".DEFAULT", self->nt->admin ? NT_ADMIN_SID : NT_USER_SID};
    int m = !strcasecmp(k->path, "\\REGISTRY\\MACHINE");
    const char **l = m ? mach : user;
    uint32_t nl = m ? 4 : 2;
    if (index < nl) { snprintf(out, n, "%s", l[index]); return 1; }
    seen = nl;
  }
  size_t pl = strlen(k->path);
  okey_t *node = onode(k->path, 0);
  for (okey_t *o = node ? node->kids : NULL; o; o = o->sib) {
    if (!o->made) continue;
    if (k->hive >= 0 && hive_subkey(k->hive, k->nk, o->path + pl + 1)) continue;
    if (seen++ == index) { snprintf(out, n, "%s", o->path + pl + 1); return 1; }
  }
  return 0;
}

static uint32_t put_key(regkey_t *k, uint32_t cls, const char *name, uint64_t b, uint32_t len, uint64_t rl) {
  uint16_t w[1024];
  uint32_t nl = 0;
  for (const char *p = name; *p && nl < 1023; p++) w[nl++] = (uint8_t)*p;
  struct count_arg ca = {0, 0};
  uint32_t nvalues = 0, maxvn = 0, maxvd = 0, maxcl = 0, cl = 0;
  const uint8_t *cls_data = NULL;
  uint64_t t = nt_system_time();
  if (k->hive >= 0) {
    walk_subkeys(k->hive, k->nk, count_fn, &ca);
    const uint8_t *kc = cell(k->hive, k->nk);
    nvalues = c32(kc, 0x24); maxvn = c32(kc, 0x3C); maxvd = c32(kc, 0x40); maxcl = c32(kc, 0x38);
    if (c16(kc, 0x4A) && (cls_data = cell(k->hive, c32(kc, 0x30)))) cl = c16(kc, 0x4A);
    memcpy(&t, kc + 4, 8);
  }
  okey_t *ok = onode(k->path, 0);
  if (ok && ok->cls) cls_data = ok->cls, cl = ok->cls_len, maxcl = maxcl > cl ? maxcl : cl;
  char tmp[512];
  while (subkey_name(k, ca.n, tmp, sizeof tmp)) {
    uint32_t l = (uint32_t)strlen(tmp);
    if (l > ca.maxname) ca.maxname = l;
    ca.n++;
  }
  okey_t *node = onode(k->path, 0);
  for (oval_t *o = node ? node->vals : NULL; o; o = o->next) {  // the container's values: those made, those of the hive's deleted
    int in_hive = k->hive >= 0 && hive_value(k->hive, k->nk, o->name, 0);
    if (o->deleted) { if (in_hive && nvalues) nvalues--; continue; }
    if (!in_hive) nvalues++;
    if (strlen(o->name) > maxvn) maxvn = (uint32_t)strlen(o->name);
    if (o->len > maxvd) maxvd = o->len;
  }
  uint32_t fixed, need;
  switch (cls) {
    case 0: fixed = 16; need = 16 + 2 * nl; break;
    case 1: fixed = 24; need = 24 + 2 * nl + cl; break;
    case 2: fixed = 44; need = 44 + cl; break;
    case 3: fixed = 4; need = 4 + 2 * nl; break;
    case 4: fixed = 40; need = 40; break;
    default: NT_LOG("  NtQueryKey: class %u not handled\n", cls); return NT_INVALID;
  }
  nt_put32(rl, need);
  if (len < fixed) return BUFFER_TOO_SMALL;
  uint8_t q[48] = {0};
  uint32_t u[10] = {0};
  switch (cls) {
    case 0: u[1] = 2 * nl; break;  // (u[0..1] after the time: TitleIndex, NameLength)
    case 1: u[1] = cl ? 24 + 2 * nl : 0xFFFFFFFF; u[2] = cl; u[3] = 2 * nl; break;
    case 2: u[1] = cl ? 44 : 0xFFFFFFFF; u[2] = cl; u[3] = ca.n; u[4] = ca.maxname * 2; u[5] = maxcl; u[6] = nvalues; u[7] = maxvn * 2; u[8] = maxvd; break;
    case 4: u[1] = ca.n; u[2] = ca.maxname * 2; u[3] = nvalues; u[4] = maxvn * 2; u[5] = maxvd; u[6] = 2 * nl; break;
  }
  if (cls == 3) {
    uint32_t v = 2 * nl;
    memcpy(q, &v, 4);
  } else {
    memcpy(q, &t, 8);
    memcpy(q + 8, u, fixed - 8);
  }
  if (self->nt->debug > 1 && cl && (cls == 1 || cls == 2)) {
    char c8[64] = "";
    for (uint32_t i = 0; i < cl / 2 && i < 63; i++) c8[i] = (char)cls_data[2 * i];
    NT_LOG("  key %s: class %s (%u bytes), asked %u, room %u\n", k->path, c8, cl, cls, len);
  }
  user_write(self->mm, b, q, fixed);
  if (len < need) return BUFFER_OVERFLOW;
  if (cls == 0) user_write(self->mm, b + 16, w, 2 * nl);
  if (cls == 1) { user_write(self->mm, b + 24, w, 2 * nl); if (cl) user_write(self->mm, b + 24 + 2 * nl, cls_data, cl); }
  if (cls == 2 && cl) user_write(self->mm, b + 44, cls_data, cl);
  if (cls == 3) user_write(self->mm, b + 4, w, 2 * nl);
  return 0;
}

uint32_t nt_registry(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtOpenKey") || !strcmp(name, "NtOpenKeyEx") || !strcmp(name, "NtOpenKeyTransacted") || !strcmp(name, "NtOpenKeyTransactedEx"))
    return open_key(a[0], a[2]);
  if (!strcmp(name, "NtCreateKey")) return create_key(a[0], a[2], a[4], a[6], a[5]);
  if (!strcmp(name, "NtCreateKeyTransacted")) return create_key(a[0], a[2], a[4], a[7], a[5]);
  if (strncmp(name, "Nt", 2) || !strstr(name, "Key") || strstr(name, "Keyed")) return NT_UNIMPLEMENTED;
  regkey_t k;
  if (!strcmp(name, "NtLoadKey") || !strcmp(name, "NtLoadKey2") || !strcmp(name, "NtLoadKeyEx") || !strncmp(name, "NtUnloadKey", 11)) return 0xc0000022u;
  if (!key_of(a[0], &k)) return NT_BAD_HANDLE;
  if (!strcmp(name, "NtQueryValueKey")) {
    char vn[512];
    if (nt_string(a[1], vn, sizeof vn)) return NT_INVALID;
    val_t v;
    if (!get_value(&k, vn, &v)) { NT_LOG("  value %s\\%s: not found\n", k.path, vn); return NT_MISSING; }
    // the DNS name provider of the Winsock catalog: the engine's (nt/net.c), as this process sees the catalog
    if (!strcasecmp(vn, "LibraryPath") && strcasestr(k.path, "\\NameSpace_Catalog5\\Catalog_Entries64\\") && nt_nsp_path()) {
      val_t ns;
      if (get_value(&k, "SupportedNameSpace", &ns)) {
        if (ns.len == 4 && c32(ns.data, 0) == 12) {  // NS_DNS
          static const uint16_t provider[] = u"dockless-nsp.dll";
          free(v.own);
          v.own = NULL;
          v.data = (const uint8_t *)provider;
          v.len = sizeof provider;
        }
        free(ns.own);
      }
    }
    uint32_t s = put_value((uint32_t)a[2], &v, a[3], (uint32_t)a[4], a[5]);
    NT_LOG("  value %s\\%s: type %u, %u bytes\n", k.path, vn, v.type, v.len);
    free(v.own);
    return s;
  }
  if (!strcmp(name, "NtQueryMultipleValueKey")) {
    uint64_t ents = a[1], buf = a[3], plen = a[4];
    uint32_t n = (uint32_t)a[2], cap = nt_u32(plen), used = 0, s = 0;
    for (uint32_t i = 0; i < n; i++) {
      uint64_t e = ents + 24 * i;
      char vn[512];
      if (nt_string(nt_u64(e), vn, sizeof vn)) return NT_INVALID;
      val_t v;
      if (!get_value(&k, vn, &v)) return NT_MISSING;
      used = (used + 7) & ~7u;
      nt_put32(e + 8, v.len);
      nt_put32(e + 12, used);
      nt_put32(e + 16, v.type);
      if (used + v.len <= cap) user_write(self->mm, buf + used, v.data, v.len);
      else s = BUFFER_OVERFLOW;
      used += v.len;
      free(v.own);
    }
    nt_put32(a[5], used);
    if (!s) nt_put32(plen, used);
    return s;
  }
  if (!strcmp(name, "NtEnumerateValueKey")) {
    uint32_t index = (uint32_t)a[1], seen = 0;
    if (k.hive >= 0) {
      const uint8_t *kc = cell(k.hive, k.nk);
      uint32_t n = kc ? c32(kc, 0x24) : 0;
      for (uint32_t i = 0; i < n; i++) {
        uint32_t vk = hive_value(k.hive, k.nk, NULL, (int)i);
        if (!vk) continue;
        const uint8_t *vc = cell(k.hive, vk);
        char vn[512];
        cell_name(vc + 0x14, c16(vc, 2), c16(vc, 0x10) & 1, vn, sizeof vn);
        oval_t *o = overlay_value(k.path, vn);
        if (o && o->deleted) continue;
        if (seen++ != index) continue;
        val_t v;
        if (!get_value(&k, vn, &v)) return NO_MORE_ENTRIES;
        v.name = vn;
        uint32_t s = put_value((uint32_t)a[2], &v, a[3], (uint32_t)a[4], a[5]);
        free(v.own);
        return s;
      }
    }
    okey_t *node = onode(k.path, 0);
    for (oval_t *o = node ? node->vals : NULL; o; o = o->next) {
      if (o->deleted) continue;
      if (k.hive >= 0 && hive_value(k.hive, k.nk, o->name, 0)) continue;
      if (seen++ != index) continue;
      val_t v = {o->name, o->type, o->len, o->data, NULL};
      return put_value((uint32_t)a[2], &v, a[3], (uint32_t)a[4], a[5]);
    }
    return NO_MORE_ENTRIES;
  }
  if (!strcmp(name, "NtSetValueKey")) {
    char vn[512];
    if (nt_string(a[1], vn, sizeof vn)) return NT_INVALID;
    uint32_t len = (uint32_t)a[5];
    if (len > (1 << 20)) return NT_INVALID;
    uint8_t *d = malloc(len + 1);
    if (len && user_read(self->mm, a[4], d, len)) { free(d); return NT_FAULT; }
    journal_add('V', k.path, vn, (uint32_t)a[3], d, len);
    free(d);
    return 0;
  }
  if (!strcmp(name, "NtDeleteValueKey")) {
    char vn[512];
    if (nt_string(a[1], vn, sizeof vn)) return NT_INVALID;
    val_t v;
    if (!get_value(&k, vn, &v)) return NT_MISSING;
    free(v.own);
    journal_add('X', k.path, vn, 0, NULL, 0);
    return 0;
  }
  if (!strcmp(name, "NtDeleteKey")) {
    journal_add('D', k.path, NULL, 0, NULL, 0);
    return 0;
  }
  if (!strcmp(name, "NtQueryKey")) {
    uint32_t cls = (uint32_t)a[1];
    if (cls >= 5 && cls <= 8) {  // flags, virtualization, handle tags, trust: none but trust
      uint32_t need = cls == 5 ? 12 : 4;
      nt_put32(a[4], need);
      if ((uint32_t)a[3] < need) return BUFFER_TOO_SMALL;
      uint32_t z[3] = {cls == 8, 0, 0};
      user_write(self->mm, a[2], z, need);
      return 0;
    }
    const char *last = strrchr(k.path, '\\');
    return put_key(&k, cls, cls == 3 ? k.path : last ? last + 1 : k.path, a[2], (uint32_t)a[3], a[4]);
  }
  if (!strcmp(name, "NtEnumerateKey")) {
    char sn[512], p[1100];
    if (!subkey_name(&k, (uint32_t)a[1], sn, sizeof sn)) return NO_MORE_ENTRIES;
    snprintf(p, sizeof p, "%s\\%s", k.path, sn);
    regkey_t sub;
    resolve(p, &sub, 0);
    return put_key(&sub, (uint32_t)a[2], sn, a[3], (uint32_t)a[4], a[5]);
  }
  if (!strcmp(name, "NtSetInformationKey") || !strcmp(name, "NtFlushKey") || !strncmp(name, "NtNotifyChange", 14)) return 0;
  return NT_UNIMPLEMENTED;
}

// the engine's own changes: a value, a key made if it is not there, a key deleted
void nt_reg_set(const char *key, const char *name, uint32_t type, const void *d, uint32_t n) { journal_add('V', key, name, type, d, n); }
void nt_reg_make(const char *key) {
  regkey_t k;
  if (!resolve(key, &k, 0)) journal_add('K', key, NULL, 0, NULL, 0);
}
void nt_reg_delete(const char *key) { journal_add('D', key, NULL, 0, NULL, 0); }

// the name of a key's subkey, by its index: 0 when there is none
int nt_reg_subkey(const char *path, uint32_t index, char *out, size_t n) {
  regkey_t k;
  return resolve(path, &k, 0) && subkey_name(&k, index, out, n);
}

// a key's values as the process sees them (the hives', the deltas', the container's), each given to fn: 0, or -1
// when the key is not there
int nt_reg_values(const char *path, void (*fn)(const char *name, uint32_t type, const uint8_t *data, uint32_t len, void *arg), void *arg) {
  regkey_t k;
  if (!resolve(path, &k, 0)) return -1;
  if (k.hive >= 0) {
    const uint8_t *kc = cell(k.hive, k.nk);
    uint32_t n = kc ? c32(kc, 0x24) : 0;
    for (uint32_t i = 0; i < n && i < 65536; i++) {
      uint32_t vk = hive_value(k.hive, k.nk, NULL, (int)i);
      const uint8_t *vc = vk ? cell(k.hive, vk) : NULL;
      if (!vc) continue;
      char vn[512];
      cell_name(vc + 0x14, c16(vc, 2), c16(vc, 0x10) & 1, vn, sizeof vn);
      val_t v;
      if (!get_value(&k, vn, &v)) continue;
      fn(vn, v.type, v.data, v.len, arg);
      free(v.own);
    }
  }
  okey_t *node = onode(k.path, 0);
  for (oval_t *o = node ? node->vals : NULL; o; o = o->next) {
    if (o->deleted) continue;
    if (k.hive >= 0 && hive_value(k.hive, k.nk, o->name, 0)) continue;
    fn(o->name, o->type, o->data, o->len, arg);
  }
  return 0;
}

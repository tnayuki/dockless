// A Windows x64 process as the NT kernel starts one: ntdll and the program mapped, KUSER_SHARED_DATA, the
// PEB with its process parameters and NLS tables, the first thread's TEB and stack, and that thread started
// in ntdll's LdrInitializeThunk with a CONTEXT that resumes at RtlUserThreadStart(entry, PEB).
#include "nt.h"
#include <ctype.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <mach/mach_time.h>

static uint8_t *kuser;  // the host's view of KUSER_SHARED_DATA (the guest's is read-only): the first process's
static uint8_t *kusers[256];  // every process's (its own page, a copy of the first's), the times kept in each
static int nkusers;
static pthread_mutex_t kusers_lock = PTHREAD_MUTEX_INITIALIZER;

// a process's page gone with its address space: no longer kept up to date
void nt_kuser_drop(void *page) {
  pthread_mutex_lock(&kusers_lock);
  for (int i = 1; i < nkusers; i++)
    if (kusers[i] == page) { kusers[i] = kusers[--nkusers]; break; }
  pthread_mutex_unlock(&kusers_lock);
}

static void k16(uint32_t off, uint16_t v) { memcpy(kuser + off, &v, 2); }
static void k32(uint32_t off, uint32_t v) { memcpy(kuser + off, &v, 4); }
static void k64(uint32_t off, uint64_t v) { memcpy(kuser + off, &v, 8); }

// KSYSTEM_TIME: a reader retries until High1Time and High2Time agree, so High2Time goes first
static void ksystem_time(uint32_t at, uint64_t v) {
  k32(at + 8, (uint32_t)(v >> 32));
  k32(at, (uint32_t)v);
  k32(at + 4, (uint32_t)(v >> 32));
}

uint64_t nt_system_time(void) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  return ((uint64_t)tv.tv_sec + 11644473600ull) * 10000000ull + (uint64_t)tv.tv_usec * 10ull;
}

uint64_t nt_interrupt_time(void) {
  static mach_timebase_info_data_t tb;
  if (!tb.denom) mach_timebase_info(&tb);
  return mach_continuous_time() * tb.numer / tb.denom / 100;
}

static void update_times(void) {
  uint64_t intr = nt_interrupt_time(), sys = nt_system_time();
  time_t now = time(NULL);
  struct tm local;
  int tz = localtime_r(&now, &local) != NULL;
  pthread_mutex_lock(&kusers_lock);
  uint8_t *first = kuser;
  for (int i = 0; i < (nkusers ? nkusers : 1); i++) {
    if (nkusers) kuser = kusers[i];
    ksystem_time(0x08, intr);  // InterruptTime
    ksystem_time(0x14, sys);   // SystemTime
    if (tz) ksystem_time(0x20, (uint64_t)(-(int64_t)local.tm_gmtoff * 10000000));  // TimeZoneBias
    ksystem_time(0x320, intr / 156250);  // TickCount, in 15.625 ms ticks
  }
  kuser = first;
  pthread_mutex_unlock(&kusers_lock);
}

static void *ticker(void *arg) {
  (void)arg;
  for (;;) {
    update_times();
    usleep(1000);
  }
  return NULL;
}

static int cpu_count(void) {
  int n = 1;
  size_t l = sizeof n;
  sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
  return n < 1 ? 1 : n > 64 ? 64 : n;
}

// KUSER_SHARED_DATA at 0x7FFE0000: a private chunk the engine writes through its host alias, mapped
// read-only for the guest and outside the VMA list, as FEX's own pages are.
static int kuser_init(uint32_t build) {
  uint8_t *k = fex_map(self->mm, NT_KUSER, PROT_READ);
  if (!k || nkusers == sizeof kusers / sizeof *kusers) return -1;
  self->nt->kuser_page = k;
  if (kuser) {  // (another process's: the first's page copied)
    pthread_mutex_lock(&kusers_lock);
    memcpy(k, kuser, 0x1000);
    kusers[nkusers++] = k;
    pthread_mutex_unlock(&kusers_lock);
  } else {
  kuser = k;
  kusers[nkusers++] = k;
  memset(k, 0, 0x1000);
  uint64_t mem = 0;
  size_t sz = sizeof mem;
  sysctlbyname("hw.memsize", &mem, &sz, NULL, 0);
  k32(0x004, 0x0fa00000);  // TickCountMultiplier
  for (int i = 0; i < 10; i++) k16(0x030 + 2 * i, (uint8_t)"C:\\Windows"[i]);  // NtSystemRoot
  k32(0x260, build);       // NtBuildNumber
  k32(0x264, 3);           // NtProductType: server (the container images are Windows Server)
  k[0x268] = 1;            // ProductTypeIsValid
  k16(0x26A, 9);           // NativeProcessorArchitecture: AMD64
  k32(0x26C, 10);          // NtMajorVersion
  k32(0x270, 0);           // NtMinorVersion
  // ProcessorFeatures: what the translated CPU has (CMPXCHG16B, SSE2, SSE3, RDTSC, NX, fast fail, ...)
  static const int features[] = {1, 3, 6, 7, 8, 10, 12, 13, 14, 17, 20, 23, 36, 37, 38};
  for (unsigned i = 0; i < sizeof features / sizeof *features; i++) k[0x274 + features[i]] = 1;
  k32(0x2E8, (uint32_t)(mem / 4096));  // NumberOfPhysicalPages
  k16(0x2D6, 32);          // CyclesPerYield
  k32(0x2D8, 1);           // ActiveConsoleId
  k64(0x300, 10000000);    // QpcFrequency: NtQueryPerformanceCounter's 100 ns units
  k32(0x330, arc4random()); // Cookie
  k32(0x3C8, (uint32_t)cpu_count());  // ActiveProcessorCount
  if (self->nt->debug > 2) k[0x2D4] = 3;  // (debug level 3: KdDebuggerEnabled, so DbgPrint's output comes, int 2d)
  k[0x3CC] = 1;            // ActiveGroupCount
  }
  update_times();
  static pthread_t tick;
  if (!tick) pthread_create(&tick, NULL, ticker, NULL);
  nt_region *r = malloc(sizeof *r);
  if (!r) return -1;
  // (kept in the allocation list so nothing is placed over it)
  nt_region **p = &self->nt->regions;
  while (*p && (*p)->base < NT_KUSER) p = &(*p)->next;
  *r = (nt_region){NT_KUSER, CH, NT_PRIVATE, 2, *p};
  *p = r;
  return 0;
}

// The build number Windows' own ntdll states in its version resource (VS_FIXEDFILEINFO's file version)
uint32_t nt_build(void) {
  uint64_t n;
  uint8_t *f = nt_fs_load(NT_SYS "ntdll.dll", &n);
  if (!f) return 0;
  uint32_t build = 0;
  for (uint64_t i = 0; i + 16 <= n; i += 4) {
    uint32_t sig;
    memcpy(&sig, f + i, 4);
    if (sig != 0xFEEF04BD) continue;
    uint32_t ls;
    memcpy(&ls, f + i + 12, 4);  // dwFileVersionLS: build << 16 | revision
    build = ls >> 16;
    break;
  }
  munmap(f, n);
  return build;
}

// one argument as CommandLineToArgvW reads it back
static void quote_arg(char *out, size_t n, const char *a) {
  if (*a && !strpbrk(a, " \t\n\v\"")) { strlcat(out, a, n); return; }
  strlcat(out, "\"", n);
  for (const char *p = a;; p++) {
    int bs = 0;
    while (*p == '\\') { p++; bs++; }
    if (!*p) { for (int k = 0; k < 2 * bs; k++) strlcat(out, "\\", n); break; }
    if (*p == '"') for (int k = 0; k < 2 * bs + 1; k++) strlcat(out, "\\", n);
    else for (int k = 0; k < bs; k++) strlcat(out, "\\", n);
    char ch[2] = {*p, 0};
    strlcat(out, ch, n);
  }
  strlcat(out, "\"", n);
}

// s at at in UTF-16, with its NUL: its length in units (strlen(s) at most)
static size_t wide_at(uint64_t at, const char *s) {
  size_t room = strlen(s) + 3;
  uint16_t *w = malloc(room * sizeof *w);
  if (!w) { nt_put16(at, 0); return 0; }
  size_t n = nt_utf16(s, w, room);
  user_write(self->mm, at, w, 2 * n + 2);
  free(w);
  return n;
}

// RTL_USER_PROCESS_PARAMETERS, normalized, its strings inside the block as the kernel lays it out
static uint64_t params(const char *image, const char *cmd, const char *cwd, char **env) {
  char dir[1100];
  snprintf(dir, sizeof dir, "%s%s", cwd, cwd[strlen(cwd) - 1] == '\\' ? "" : "\\");
  const struct { uint32_t field; const char *s; } strs[] = {
    {0x38, dir}, {0x50, self->nt->dll_dir}, {0x60, image}, {0x70, cmd}, {0xB0, image}, {0xC0, "WinSta0\\Default"}, {0xD0, ""}, {0xE0, ""},
  };
  uint64_t size = 0x500;
  for (unsigned i = 0; i < sizeof strs / sizeof *strs; i++) size += i == 0 ? 520 : strs[i].s ? 2 * strlen(strs[i].s) + 2 : 0;
  size = ((size + 0xf) & ~0xfull) + self->nt->nruntime;
  uint64_t p = nt_alloc(0, size, 4, NT_PRIVATE);
  if (!p) return 0;
  nt_put32(p + 0x00, (uint32_t)size);
  nt_put32(p + 0x04, (uint32_t)size);
  nt_put32(p + 0x08, 1);  // RTL_USER_PROC_PARAMS_NORMALIZED
  // ConsoleHandle: a reference to the console (nt/console.c), under which KernelBase opens its connection;
  // the standard handles are the host's descriptors
  uint64_t console = nt_new(NT_FILE, "\\Device\\ConDrv\\Reference", -1);
  nt_put64(p + 0x10, console ? console : (uint64_t)-1);
  for (int i = 0; i < 3; i++) nt_put64(p + 0x20 + 8 * (uint64_t)i, self->nt->std_h[i]);
  uint64_t at = p + 0x500;
  for (unsigned i = 0; i < sizeof strs / sizeof *strs; i++) {
    if (!strs[i].s) continue;  // (DllPath with no buffer: no SetDllDirectory, so the loader looks in the current directory)
    size_t n = wide_at(at, strs[i].s);
    uint16_t room = (uint16_t)(i == 0 ? 520 : 2 * n + 2);
    nt_put16(p + strs[i].field, (uint16_t)(2 * n));
    nt_put16(p + strs[i].field + 2, room);
    nt_put64(p + strs[i].field + 8, at);
    at += room;
  }
  if (self->nt->nruntime) {
    at = (at + 0xf) & ~0xfull;
    user_write(self->mm, at, self->nt->runtime, self->nt->nruntime);
    nt_put16(p + 0xE0, self->nt->nruntime);
    nt_put16(p + 0xE2, self->nt->nruntime);
    nt_put64(p + 0xE8, at);
  }
  free(self->nt->dll_dir);
  self->nt->dll_dir = NULL;
  free(self->nt->runtime);
  self->nt->runtime = NULL, self->nt->nruntime = 0;
  // CurrentDirectory.Handle: what relative names are opened under
  char rel[1024];
  struct stat st;
  if (!nt_relative(dir, rel, sizeof rel) && !nt_fs_find(rel, sizeof rel, &st) && S_ISDIR(st.st_mode)) {
    uint64_t h = nt_new(NT_FILE, rel, -1);
    if (h) nt_get(h)->dir = 1;
    nt_put64(p + 0x48, h);
  }
  size_t n = 0;
  for (int i = 0; env[i]; i++) n += strlen(env[i]) + 1;
  uint64_t e = nt_alloc(0, 2 * n + 2, 4, NT_PRIVATE), q = e;
  if (!e) return 0;
  for (int i = 0; env[i]; i++) q += 2 * wide_at(q, env[i]) + 2;
  nt_put16(q, 0);
  nt_put64(p + 0x80, e);           // Environment
  nt_put64(p + 0x3F0, q + 2 - e);  // EnvironmentSize
  return p;
}

uint64_t nt_teb(uint64_t stack_base, uint64_t stack_limit, uint64_t tid) {
  struct nt_task *nt = self->nt;
  uint64_t t = nt_alloc(0, 0x2000, 4, NT_PRIVATE);
  if (!t) return 0;
  nt_put64(t + 0x08, stack_base);
  nt_put64(t + 0x10, stack_limit);
  nt_put64(t + 0x30, t);            // NtTib.Self
  nt_put64(t + 0x40, nt->pid);      // ClientId.UniqueProcess
  nt_put64(t + 0x48, tid);          // ClientId.UniqueThread
  nt_put64(t + 0x60, nt->peb);      // ProcessEnvironmentBlock
  nt_put32(t + 0x108, 0x409);       // CurrentLocale
  nt_put16(t + 0x1258, 0);          // StaticUnicodeString
  nt_put16(t + 0x125A, 0x20A);
  nt_put64(t + 0x1260, t + 0x1268);
  nt_put64(t + 0x1478, stack_limit);  // DeallocationStack
  return t;
}

// A thread's first CONTEXT on its new stack, and the registers that enter LdrInitializeThunk(context,
// ntdll): rsp just below the record, whose P1Home..P4Home are the callee's home space.
int nt_thread_start(uint64_t stack, uint64_t start, uint64_t arg, uint64_t teb) { return nt_thread_regs(self->fex, stack, start, arg, teb); }
// (and on a thread of the process's that has not started: f)
int nt_thread_regs(fex_thread *f, uint64_t stack, uint64_t start, uint64_t arg, uint64_t teb) {
  struct nt_task *nt = self->nt;
  uint64_t cx = (stack - 0x4d0 - 0x40) & ~0xfull;
  uint8_t c[0x4d0] = {0};
  uint32_t flags = 0x10000B;  // CONTEXT_AMD64 | CONTROL | INTEGER | FLOATING_POINT
  uint64_t rsp = cx - 0x30 - 8;
  memcpy(c + 0x30, &flags, 4);
  uint32_t mxcsr = 0x1f80, eflags = 0x200;
  memcpy(c + 0x34, &mxcsr, 4);
  uint16_t segs[6] = {0x33, 0x2b, 0x2b, 0x53, 0x2b, 0x2b};  // Cs, Ds, Es, Fs, Gs, Ss
  memcpy(c + 0x38, segs, sizeof segs);
  memcpy(c + 0x44, &eflags, 4);
  memcpy(c + 0x80, &start, 8);  // Rcx
  memcpy(c + 0x88, &arg, 8);    // Rdx
  memcpy(c + 0x98, &rsp, 8);    // Rsp
  memcpy(c + 0xF8, &nt->start, 8);  // Rip: RtlUserThreadStart
  uint16_t fcw = 0x27f;
  memcpy(c + 0x100, &fcw, 2);   // FltSave.ControlWord
  memcpy(c + 0x118, &mxcsr, 4); // FltSave.MxCsr
  uint32_t mask = 0xffff;
  memcpy(c + 0x11C, &mask, 4);  // FltSave.MxCsr_Mask
  if (user_write(self->mm, cx, c, sizeof c)) return -1;
  fex_set64(f, 1, cx);          // rcx: the CONTEXT
  fex_set64(f, 2, nt->ntdll);   // rdx: ntdll's base
  fex_set64(f, 4, cx - 8);      // rsp
  fex_set64(f, 16, nt->thunk);  // rip: LdrInitializeThunk
  fex_arch_prctl(f, 0x1001, teb);  // ARCH_SET_GS: the TEB
  return 0;
}

static uint64_t nls(const char *name) {
  char path[256];
  snprintf(path, sizeof path, NT_SYS "%s", name);
  uint64_t size;
  return nt_nls(path, &size);
}

static char *default_env[] = {
  "PATH=C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\",
  "SystemDrive=C:", "SystemRoot=C:\\Windows", "windir=C:\\Windows", "ComSpec=C:\\Windows\\system32\\cmd.exe",
  "PATHEXT=.COM;.EXE;.BAT;.CMD", "ProgramFiles=C:\\Program Files", "ProgramData=C:\\ProgramData",
  "TEMP=C:\\Windows\\TEMP", "TMP=C:\\Windows\\TEMP",
  "COMPUTERNAME=dockless", NULL};

// ---- a container's first process's environment, as Windows makes a user's (CreateEnvironmentBlock): the
// system's variables (Session Manager\Environment), the user's profile, the user's (HKCU\Environment, a Path
// added to the system's), %NAME% expanded in REG_EXPAND_SZ values; then the container's (--setenv) over them
static char *envs[1024];
static int nenvs;
static void env_put(const char *name, const char *value) {
  size_t k = strlen(name);
  int i = 0;
  while (i < nenvs && !(strncasecmp(envs[i], name, k) == 0 && envs[i][k] == '=')) i++;  // (NT's names: any case)
  if (i == nenvs && nenvs == 1023) return;
  char *e = malloc(k + strlen(value) + 2);
  sprintf(e, "%s=%s", name, value);
  if (i == nenvs) nenvs++;
  else free(envs[i]);
  envs[i] = e;
  envs[nenvs] = NULL;
}
static const char *env_get(const char *name, size_t k) {
  for (int i = 0; i < nenvs; i++) if (strncasecmp(envs[i], name, k) == 0 && envs[i][k] == '=') return envs[i] + k + 1;
  return NULL;
}
static void env_expand(const char *in, char *out, size_t n) {
  size_t o = 0;
  for (const char *p = in; *p && o + 1 < n;) {
    const char *end = *p == '%' ? strchr(p + 1, '%') : NULL;
    const char *v = end && end > p + 1 ? env_get(p + 1, (size_t)(end - p - 1)) : NULL;
    if (v) {
      o += strlcpy(out + o, v, n - o);
      if (o >= n) o = n - 1;
      p = end + 1;
    } else out[o++] = *p++;
  }
  out[o] = 0;
}
static void env_value(const char *name, uint32_t type, const uint8_t *data, uint32_t len, void *user) {
  if (type != 1 && type != 2) return;  // REG_SZ, REG_EXPAND_SZ
  char raw[8192], v[8192];
  size_t o = 0;
  for (uint32_t i = 0; i + 1 < len && o + 4 < sizeof raw; i += 2) {
    uint32_t c = (uint32_t)data[i] | (uint32_t)data[i + 1] << 8;
    if (!c) break;
    if (c < 0x80) raw[o++] = (char)c;
    else if (c < 0x800) { raw[o++] = (char)(0xc0 | c >> 6); raw[o++] = (char)(0x80 | (c & 63)); }
    else { raw[o++] = (char)(0xe0 | c >> 12); raw[o++] = (char)(0x80 | ((c >> 6) & 63)); raw[o++] = (char)(0x80 | (c & 63)); }
  }
  raw[o] = 0;
  if (type == 2) env_expand(raw, v, sizeof v);
  else strlcpy(v, raw, sizeof v);
  const char *sys = user && !strcasecmp(name, "Path") ? env_get("Path", 4) : NULL;
  if (sys && *sys) {
    char both[16384];
    snprintf(both, sizeof both, "%s;%s", sys, v);
    env_put("Path", both);
  } else env_put(name, v);
}
static char **system_env(const char *user) {
  for (char **d = default_env; *d; d++) {  // (what a system without those keys still has)
    char n[64];
    size_t k = strcspn(*d, "=");
    snprintf(n, sizeof n, "%.*s", (int)k, *d);
    env_put(!strcasecmp(n, "PATH") ? "Path" : n, *d + k + 1);
  }
  static const char *const profile[] = {"ALLUSERSPROFILE=C:\\ProgramData", "PUBLIC=C:\\Users\\Public",
                                        "USERDOMAIN=User Manager", "HOMEDRIVE=C:",
                                        "CommonProgramFiles=C:\\Program Files\\Common Files", "ProgramW6432=C:\\Program Files",
                                        "ProgramFiles(x86)=C:\\Program Files (x86)", NULL};
  for (const char *const *d = profile; *d; d++) {
    char n[64];
    size_t k = strcspn(*d, "=");
    snprintf(n, sizeof n, "%.*s", (int)k, *d);
    env_put(n, *d + k + 1);
  }
  static const char *const home[][2] = {{"USERPROFILE", "C:\\Users\\%s"}, {"HOMEPATH", "\\Users\\%s"},
                                        {"APPDATA", "C:\\Users\\%s\\AppData\\Roaming"}, {"LOCALAPPDATA", "C:\\Users\\%s\\AppData\\Local"}};
  for (size_t i = 0; i < sizeof home / sizeof *home; i++) {
    char v[256];
    snprintf(v, sizeof v, home[i][1], user);
    env_put(home[i][0], v);
  }
  nt_reg_values("\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", env_value, NULL);
  env_put("USERNAME", user);  // (the system's says SYSTEM: the user's own name, as a logon gives it)
  if (*self->nt->hostname) {
    char up[64];
    size_t i = 0;
    for (; self->nt->hostname[i] && i + 1 < sizeof up; i++) up[i] = (char)toupper((unsigned char)self->nt->hostname[i]);
    up[i] = 0;
    env_put("COMPUTERNAME", up);
  }
  nt_reg_values(self->nt->admin ? "\\REGISTRY\\USER\\" NT_ADMIN_SID "\\Environment" : "\\REGISTRY\\USER\\" NT_USER_SID "\\Environment", env_value, (void *)1);
  return envs;
}

// a program as CreateProcess finds one: a name alone on PATH, in its directories in order, with .exe added when
// it has no extension; a relative path under the directory; as a C: path in out
static int program(const char *name, const char *cwd, char **env, char *out, size_t n) {
  const char *path = "C:\\Windows\\system32;C:\\Windows";
  for (char **e = env; *e; e++) if (!strncasecmp(*e, "PATH=", 5)) path = *e + 5;
  const char *base = strrchr(name, '\\'), *slash = strrchr(name, '/');
  if (slash > base) base = slash;
  base = base ? base + 1 : name;
  int ext = strchr(base, '.') != NULL, named = strpbrk(name, "\\/:") != NULL;
  char dirs[8192];
  if (!named) strlcpy(dirs, path, sizeof dirs);
  else if (name[0] && name[1] == ':') strlcpy(dirs, "", sizeof dirs);
  else if (name[0] == '\\' || name[0] == '/') strlcpy(dirs, "C:", sizeof dirs);
  else strlcpy(dirs, cwd, sizeof dirs);
  for (char *d = dirs, *e; d; d = e) {
    e = strchr(d, ';');
    if (e) *e++ = 0;
    if (!*d && !(named && name[1] == ':')) continue;
    for (int k = 0; k < 2; k++) {
      if (k == 0 && ext) continue;  // (with .exe first when it has none, as given then)
      char win[NT_PATH], rel[NT_PATH];
      size_t dl = strlen(d);
      snprintf(win, sizeof win, "%s%s%s%s", d, dl && d[dl - 1] != '\\' && d[dl - 1] != '/' && *d ? "\\" : "", name, k == 0 ? ".exe" : "");
      struct stat st;
      if (nt_relative(win, rel, sizeof rel) || strstr(rel, "..") || nt_fs_find(rel, sizeof rel, &st) || !S_ISREG(st.st_mode)) continue;
      snprintf(out, n, "C:\\%s", rel);
      for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
      return 0;
    }
  }
  return -1;
}

// the container user --user names (USER, or DOMAIN\USER, in any case), its name to out: ContainerAdministrator when
// it names none, as for an image without a USER. One the image made itself has its name and profile, and
// ContainerUser's token (the image's accounts are not logged on to)
static void container_user(const char *given, char *out, size_t n) {
  const char *s = given ? strrchr(given, '\\') : NULL, *name = s ? s + 1 : given;
  static const char *const known[] = {"ContainerAdministrator", "ContainerUser"};
  if (!name || !*name) name = known[0];
  for (int i = 0; i < 2; i++) if (!strcasecmp(name, known[i])) name = known[i];
  strlcpy(out, name, n);
  nt_token_user(self->nt, name == known[0]);
}

// [--cmdline LINE] [--cwd DIR] [--env NAME=VALUE]... [--setenv NAME=VALUE]... [--hostname NAME] [--user NAME] [--hives DIR]... [--pid N]
// [--status-fd FD] PROGRAM [ARGS...]: the program as a C: path (C:\Windows\System32\cmd.exe), its arguments (quoted into its
// command line), or the command line itself, its directory, its environment (--env: the whole of it, as a
// process another made is given its maker's; --setenv: over the system's defaults, a container's); a process
// another made (process.c) is given its id and a pipe for its 32-bit exit status
int nt_load(vtask_t *t, int argc, char **argv, regs_t *start) {
  struct nt_task *nt = t->nt;
  self = t;
  dkl_mm = t->mm;
  nt->pid = 0x1000;
  nt->status_fd = -1;
  const char *cmdline = NULL, *as = NULL, *cwd = "C:\\";
  char **env = NULL;
  static char *given[1024], *over[1024];
  int nenv = 0, nover = 0;
  while (argc >= 2 && !strncmp(argv[0], "--", 2)) {
    if (!strcmp(argv[0], "--cmdline")) cmdline = argv[1];
    else if (!strcmp(argv[0], "--cwd")) cwd = argv[1];
    else if (!strcmp(argv[0], "--env") && nenv < 1023) { given[nenv++] = argv[1]; given[nenv] = NULL; env = given; }
    else if (!strcmp(argv[0], "--setenv") && nover < 1023) over[nover++] = argv[1];
    else if (!strcmp(argv[0], "--pid")) nt->pid = strtoull(argv[1], NULL, 0);
    else if (!strcmp(argv[0], "--hostname")) strlcpy(nt->hostname, argv[1], sizeof nt->hostname);
    else if (!strcmp(argv[0], "--user")) as = argv[1];
    else if (!strcmp(argv[0], "--hives") && nt->ndeltas < 16) strlcpy(nt->deltas[nt->ndeltas++], argv[1], sizeof nt->deltas[0]);
    else if (!strcmp(argv[0], "--status-fd")) nt->status_fd = atoi(argv[1]);
    else break;
    argc -= 2;
    argv += 2;
  }
  if (argc < 1) { fprintf(stderr, "dockless: no Windows program given\n"); return 0; }
  if (!env) {  // the first process: the system's and the user's environment, the container's over it
    char user[64];
    container_user(as, user, sizeof user);
    env = system_env(user);
    for (int i = 0; i < nover; i++) {
      char n[256];
      size_t k = strcspn(over[i], "=");
      snprintf(n, sizeof n, "%.*s", (int)k, over[i]);
      env_put(n, over[i][k] ? over[i] + k + 1 : "");
    }
    env = envs;
  }
  nt->tid = nt->pid + 4;
  if (!nt->proc && !(nt->proc = nt_proc_add(nt->pid, nt))) return 0;  // (the first process's)
  nt->proc->loaded = 1;
  for (int i = 0; i < 3; i++) {  // the standard handles: at the maker's values if inherited (nt_spawn), else new ones
    if (!nt->std_h[i]) {
      nt->std_h[i] = nt_new(NT_STD, NULL, nt->std_fd[i]);
      if (nt->std_h[i]) nt_get(nt->std_h[i])->mode = 0x20;  // FILE_SYNCHRONOUS_IO_NONALERT, as a container's are
    }
    if (nt_get(nt->std_h[i])) nt_get(nt->std_h[i])->hflags |= 1;  // (inherited on, as a console's are)
  }
  nt->start_time = nt_system_time();
  nt->build = nt_build();
  if (!nt->build) { fprintf(stderr, "dockless: no Windows ntdll.dll in the image\n"); return 0; }
  if (kuser_init(nt->build)) return 0;
  x86_start(t, start, NULL, 0, 0, 0);  // (start: the dispatcher's entry, for the vCPU)
  char image[NT_PATH], rel[NT_PATH];
  if (program(argv[0], cwd, env, image, sizeof image) || nt_relative(image, rel, sizeof rel)) {
    fprintf(stderr, "dockless: %s: no such program in the container\n", argv[0]);
    return 0;
  }
  nt->ntdll = nt_pe_file(NT_SYS "ntdll.dll", NULL);
  if (!nt->ntdll) { fprintf(stderr, "dockless: cannot map the image's ntdll.dll\n"); return 0; }
  uint64_t entry = 0;
  uint64_t exe = nt_pe_file(rel, &entry);
  if (!exe) { fprintf(stderr, "dockless: cannot load %s\n", argv[0]); return 0; }
  strlcpy(nt->image, image, sizeof nt->image);
  uint64_t peb = nt->peb = nt_alloc(0, 0x1000, 4, NT_PRIVATE);
  if (!peb) return 0;
  nt_put64(peb + 0x10, exe);  // ImageBaseAddress
  // ApiSetMap: apisetschema.dll's .apiset section
  uint64_t api = nt_pe_file(NT_SYS "apisetschema.dll", NULL);
  if (!api || !nt->apiset) { fprintf(stderr, "dockless: no API set schema in the image\n"); return 0; }
  nt_put64(peb + 0x68, nt->apiset);
  nt_put64(peb + 0xA0, nls("C_1252.NLS"));  // AnsiCodePageData
  nt_put64(peb + 0xA8, nls("C_437.NLS"));   // OemCodePageData
  nt_put64(peb + 0xB0, nls("l_intl.nls"));  // UnicodeCaseTableData
  int ncpu = cpu_count();
  nt_put32(peb + 0xB8, (uint32_t)ncpu);     // NumberOfProcessors
  if (nt->debug > 2) nt_put32(peb + 0xBC, 2);  // (debug level 3: NtGlobalFlag FLG_SHOW_LDR_SNAPS, the loader's messages)
  nt_put64(peb + 0xC0, (uint64_t)-25920000000000ll);  // CriticalSectionTimeout: 30 days
  nt_put64(peb + 0xC8, 0x100000);
  nt_put64(peb + 0xD0, 0x2000);  // HeapSegmentReserve, HeapSegmentCommit
  nt_put64(peb + 0xD8, 0x10000);
  nt_put64(peb + 0xE0, 0x1000);  // heap decommit thresholds
  nt_put32(peb + 0xEC, 128);     // MaximumNumberOfHeaps
  nt_put64(peb + 0xF0, nt_alloc(0, 128 * 8, 4, NT_PRIVATE));  // ProcessHeaps
  nt_put32(peb + 0x118, 10);
  nt_put32(peb + 0x11C, 0);
  nt_put16(peb + 0x120, (uint16_t)nt->build);
  nt_put32(peb + 0x124, 2);  // OS version, platform
  // the image's subsystem and its version, from its optional header
  uint8_t h[0x400];
  if (!user_read(self->mm, exe, h, sizeof h)) {
    uint32_t e;
    memcpy(&e, h + 0x3c, 4);
    if (e + 24 + 0x50 <= sizeof h) {
      uint16_t sub, smaj, smin;
      memcpy(&sub, h + e + 24 + 68, 2);
      memcpy(&smaj, h + e + 24 + 48, 2);
      memcpy(&smin, h + e + 24 + 50, 2);
      nt_put32(peb + 0x128, sub);
      nt_put32(peb + 0x12C, smaj);
      nt_put32(peb + 0x130, smin);
    }
  }
  nt_put64(peb + 0x138, ncpu >= 64 ? ~0ull : (1ull << ncpu) - 1);  // ActiveProcessAffinityMask
  nt_put32(peb + 0x2C0, nt->system ? 0 : 1);  // SessionId: the services' 0, the container's processes' 1
  char cmd[32768] = "";
  if (cmdline) strlcpy(cmd, cmdline, sizeof cmd);
  else {
    quote_arg(cmd, sizeof cmd, argv[0]);
    for (int i = 1; i < argc; i++) {
      strlcat(cmd, " ", sizeof cmd);
      quote_arg(cmd, sizeof cmd, argv[i]);
    }
  }
  uint64_t pp = params(image, cmd, cwd, env);
  if (!pp) return 0;
  nt_put64(peb + 0x20, pp);  // ProcessParameters
  uint64_t size = 1 << 20, limit = nt_alloc(0, size, 4, NT_PRIVATE);
  if (!limit) return 0;
  uint64_t teb = nt->teb = nt_teb(limit + size, limit, nt->tid);
  if (!teb) return 0;
  nt->start_address = entry;
  NT_LOG("process: %s at %#llx, entry %#llx, PEB %#llx, TEB %#llx, build %u\n", argv[0], exe, entry, peb, teb, nt->build);
  return !nt_thread_start(limit + size, entry, peb, teb);
}

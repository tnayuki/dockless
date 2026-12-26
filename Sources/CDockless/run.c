// Process setup: the container's root, identities, network and sandbox, then the VM.
#include "run.h"
#include "egress.h"
#include <dockless_store.h>
#include "sys/sys.h"
#include "vm/vcpu.h"
#include <sys/resource.h>
#include <sys/sysctl.h>

// nt/net.c: the Windows containers' guest programs beside dockless, NULL one not there
const char *nt_nsp_path(void);
const char *nt_icmp_path(void);
const char *nt_tls_path(void);
const char *nt_logon_path(void);

static void crash(int sig, siginfo_t *si, void *uc);
static int mkdirs(const char *path);

// A mount's place below host directory base (root's, or the source of the bind mount its parent is in):
// rel's components, made one by one without following links, the last a directory or an empty file as
// the mount is one. In a read-only mount (ro), nothing is made: the place must be there already, as Docker
// cannot make one in a read-only source either. in: where base is, for the message
static int make_place(const char *base, const char *rel, int dir, int ro, const char *spec, const char *in) {
  char at[PATH_MAX], gp[PATH_MAX];
  size_t bl = strlcpy(at, base, sizeof at);
  if (bl >= sizeof at || strlcpy(gp, rel, sizeof gp) >= sizeof gp) { fprintf(stderr, "dockless: -v %s: its place's path is too long\n", spec); return -1; }
  char *save, *c, *nextc;
  for (c = strtok_r(gp, "/", &save); c; c = nextc) {
    nextc = strtok_r(NULL, "/", &save);
    if (strlcat(at, "/", sizeof at) >= sizeof at || strlcat(at, c, sizeof at) >= sizeof at) { fprintf(stderr, "dockless: -v %s: its place's path is too long\n", spec); return -1; }
    const char *shown = at + bl;
    int want_dir = nextc || dir;
    struct stat ms;
    if (lstat(at, &ms)) {
      if (errno != ENOENT) { fprintf(stderr, "dockless: -v %s: %s: %s\n", spec, shown, strerror(errno)); return -1; }
      if (ro) { fprintf(stderr, "dockless: -v %s: %s is not there in %s, which is read-only\n", spec, shown, in); return -1; }
      int fd = want_dir ? mkdir(at, 0755) : open(at, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0644);
      if (fd >= 0) { if (!want_dir) close(fd); continue; }
      // (made meanwhile, by another engine starting on the same root: taken if it fits, as one there before)
      if (errno != EEXIST || lstat(at, &ms)) { fprintf(stderr, "dockless: -v %s: cannot make %s in %s: %s\n", spec, shown, in, strerror(errno)); return -1; }
    }
    if (S_ISLNK(ms.st_mode)) { fprintf(stderr, "dockless: -v %s: %s is a link in %s\n", spec, shown, in); return -1; }
    if (want_dir && !S_ISDIR(ms.st_mode)) { fprintf(stderr, "dockless: -v %s: %s is not a directory in %s\n", spec, shown, in); return -1; }
    if (!want_dir && S_ISDIR(ms.st_mode)) { fprintf(stderr, "dockless: -v %s: %s is a directory in %s\n", spec, shown, in); return -1; }
  }
  return 0;
}
// a -v's GUEST as given (into buf), NULL if it has none
static const char *spec_guest(const char *spec, char *buf, size_t n) {
  const char *g = strchr(spec, ':');
  if (!g) return NULL;
  strlcpy(buf, g + 1, n);
  char *e = strchr(buf, ':');
  if (e) *e = 0;
  return buf;
}
// The next -v to make, parent first (as Docker sorts them): the first one left whose place, as the mounts
// made so far resolve it (links on the way followed: /var/run's before /run/sub's), is below no other's
// left; one at the same place as another in their order. One whose place cannot be found: at once (its
// error said there)
static int next_mount(const char *const *specs, int n, const int *done) {
  static char c[64][1024];
  int ok[64];
  for (int i = 0; i < n; i++) {
    char b[2100];
    const char *g = done[i] ? NULL : spec_guest(specs[i], b, sizeof b);
    ok[i] = g && g[0] == '/' && !sys_guest_canon(g, c[i], sizeof c[i]);
  }
  for (int i = 0; i < n; i++) {
    if (done[i]) continue;
    if (!ok[i]) return i;
    int below = 0;
    for (int j = 0; j < n && !below; j++) {
      size_t l = strlen(c[j]);
      below = j != i && !done[j] && ok[j] && l < strlen(c[i]) && !strncmp(c[i], c[j], l) && (c[i][l] == '/' || l == 1);
    }
    if (!below) return i;
  }
  for (int i = 0; i < n; i++) if (!done[i]) return i;
  return 0;
}
// a Linux errno's message (ov_mount_point's: the Mac's numbers differ above ERANGE)
static const char *lerr_str(int e) { return e == 40 ? strerror(ELOOP) : e == 36 ? strerror(ENAMETOOLONG) : e <= 34 ? strerror(e) : "error"; }

int dkl_debug = 0;
static const char *exe_name = "?";

// a fault in dockless itself (guest faults never reach here: the VM takes them): where it was
static void crash(int sig, siginfo_t *si, void *uc) {
  uint64_t hpc = ((ucontext_t *)uc)->uc_mcontext->__ss.__pc;
  Dl_info di = {0};
  dladdr((void *)hpc, &di);
  fprintf(stderr, "[dockless] %s pid %d: host signal %d addr %p at host pc %#llx (%s+%#llx)\n", exe_name, getpid(), sig, si->si_addr, hpc,
          di.dli_sname ? di.dli_sname : "?", di.dli_saddr ? hpc - (uint64_t)di.dli_saddr : 0);
  _exit(128 + sig);
}

// a -v source that is not there made a directory, and its parents, as mkdir -p would: by the path's
// components, never through a shell (a quote in the path was a command once)
static int mkdirs(const char *path) {
  char p[PATH_MAX];
  if (strlcpy(p, path, sizeof p) >= sizeof p) { errno = ENAMETOOLONG; return -1; }
  for (char *c = p + 1;; c++) {
    if (*c && *c != '/') continue;
    char was = *c;
    *c = 0;
    if (mkdir(p, 0777) && errno != EEXIST) return -1;  // (the umask's, as mkdir -p's)
    if (!was) return 0;
    *c = '/';
  }
}

// x86 translations kept across runs (docs/x86.md): HOME/cache.noindex/x86/<the image's chain ID> for
// an image read as a layer, HOME/chains/<ID> (.noindex: out of Spotlight wherever the home is). Each
// image has its own directory, the only one of them this engine's sandbox lets it write, so a
// container cannot plant code in another image's runs.
static void x86_cache_dir(void) {
  const char *lower = sys_lower_path(), *opt = getenv("DOCKLESS_X86_CACHE");
  if (!lower || (opt && !strcmp(opt, "0"))) return;
  char home[PATH_MAX], real[PATH_MAX], dir[PATH_MAX], id[65];
  if (strlcpy(home, lower, sizeof home) >= sizeof home) return;
  char *slash = strrchr(home, '/');
  if (!slash || slash == home || strlen(slash + 1) != 64 || strspn(slash + 1, "0123456789abcdef") != 64) return;
  strlcpy(id, slash + 1, sizeof id);
  *slash = 0;
  char *chains = strrchr(home, '/');
  if (!chains || strcmp(chains, "/chains")) return;
  *chains = 0;
  if (realpath(home, real)) strlcpy(home, real, sizeof home);  // (the sandbox matches resolved paths)
  snprintf(dir, sizeof dir, "%s/cache.noindex", home);
  mkdir(dir, 0700);
  strlcat(dir, "/x86", sizeof dir);
  mkdir(dir, 0700);
  if (snprintf(real, sizeof real, "%s/%s", dir, id) >= (int)sizeof real) return;
  mkdir(real, 0700);  // (there before the sandbox names it, under both of its spellings)
  fex_cache_dir(real);
}

// the guest's environment: the options', else Linux's defaults and the caller's TERM and LANG
static char **env_or_default(const dkl_options *o) {
  static char *defenv[8];
  static char term[256], lang[128];
  if (o->envp) return (char **)o->envp;
  int k = 0;
  defenv[k++] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  defenv[k++] = "HOME=/root";
  if (getenv("TERM")) { snprintf(term, sizeof term, "TERM=%s", getenv("TERM")); defenv[k++] = term; }
  if (getenv("LANG")) { snprintf(lang, sizeof lang, "LANG=%s", getenv("LANG")); defenv[k++] = lang; }
  defenv[k] = NULL;
  return defenv;
}

// The engine holds every guest process's descriptors, and its own: the soft limit it was started with (256 under
// launchd, so in an app's engine) raised to what the Mac lets a process have. A guest's own limit is vm/limits.c's.
void raise_nofile(void) {
  struct rlimit l;
  int most = 0;
  size_t n = sizeof most;
  if (getrlimit(RLIMIT_NOFILE, &l) || sysctlbyname("kern.maxfilesperproc", &most, &n, NULL, 0) || most <= 0) return;
  rlim_t want = l.rlim_max < (rlim_t)most ? l.rlim_max : (rlim_t)most;
  if (l.rlim_cur >= want) return;
  l.rlim_cur = want;
  setrlimit(RLIMIT_NOFILE, &l);
}

// The container's -v HOST:GUEST[:OPTIONS] in the table (sys/path.c) and in the overlay's trees, their places made: a
// Linux container's (dkl_exec) and a Windows one's (vm/task.c, GUEST its C: path as the overlay has it). 0, or
// the error the start fails with (said on stderr)
int dkl_apply_mounts(const char *const *mounts, int n, const char *rootbuf) {
  // bind mounts, parent first whatever the order of the -v's (-v vol:/app/node_modules after -v .:/app): the
  // place in the container made, then the table. /etc/hosts and /etc/resolv.conf mounted are the guest's own
  // from the first, so their places are found as the image has them (a link there followed)
  int nm = n < 64 ? n : 64, done[64] = {0};
  for (int k = 0; k < nm; k++) { char b[2100]; const char *g = spec_guest(mounts[k], b, sizeof b); if (g) sys_mount_net_file(g); }
  for (int q = 0; q < nm; q++) {
    int k = next_mount(mounts, nm, done);
    done[k] = 1;
    char spec[2100], host[PATH_MAX];
    strlcpy(spec, mounts[k], sizeof spec);
    char *g = strchr(spec, ':');
    if (!g || spec[0] != '/') { fprintf(stderr, "dockless: -v %s: HOST:GUEST with an absolute HOST\n", mounts[k]); return -22; }
    *g++ = 0;
    // options: ro, caller (the Mac user's own files, owned by whoever asks: sys/identity.c), both as "ro,caller";
    // or tmpfs=SIZE
    char *opt = strchr(g, ':'); int ro = 0, caller = 0;
    if (opt) {
      *opt++ = 0;
      ro = !strcmp(opt, "ro") || !strcmp(opt, "ro,caller");
      caller = !strcmp(opt, "caller") || !strcmp(opt, "ro,caller");
    }
    if (g[0] != '/' || strstr(g, "/..")) { fprintf(stderr, "dockless: -v %s: GUEST must be an absolute path\n", mounts[k]); return -22; }
    // its place as Docker finds it: the links on the way the image's, followed inside the container (debian's
    // /sbin/docker-init, --init's, is /usr/sbin/docker-init), the mounts made before it in effect
    char gc[PATH_MAX];
    // (sys_mount's table holds a guest path under 1024 bytes: one longer through a link, refused)
    if (sys_guest_canon(g, gc, sizeof gc) || strlen(gc) >= 1024) { fprintf(stderr, "dockless: -v %s: its place cannot be found\n", mounts[k]); return -22; }
    g = gc;
    struct stat hs;
    if (stat(spec, &hs)) { if (mkdirs(spec) || stat(spec, &hs)) { fprintf(stderr, "dockless: -v %s: %s\n", mounts[k], strerror(errno)); return -2; } }
    if (!realpath(spec, host)) return -2;
    if (opt && !strncmp(opt, "tmpfs=", 6)) {
      if (!S_ISDIR(hs.st_mode) || sys_tmpfs_add(host, g, opt + 6)) return -22;
    }
    if (!sys_ov_on() && ns_is_store(host)) { fprintf(stderr, "dockless: -v %s: a volume of names in a container whose root has none (made before dockless 0.4.0)\n", mounts[k]); return -22; }
    // the mount its place is in (-v dir:/app before -v vol:/app/node_modules): there it is made, as Docker
    // makes it in the outer bind's source (root's, which that mount hides, left as it is)
    char par[PATH_MAX];
    strlcpy(par, g, sizeof par);
    { char *s = strrchr(par, '/'); s[s == par] = 0; }
    int pro = 0, outer = strcmp(g, "/") ? sys_guest_mount(par, &pro) : -1, isdir = S_ISDIR(hs.st_mode);
    if (outer >= 0 && outer < MNT_TREE) {
      const char *og = sys_mount_guest(outer);
      if (make_place(sys_mount_host(outer, NULL), g + (strcmp(og, "/") ? strlen(og) : 0), isdir, pro, mounts[k], "the mount outside it")) return -22;
    } else if (sys_ov_on()) {  // with the image as a layer: made in root (or a mounted store), the image's directories copied up
      struct ovr po;
      int e = pro ? ov_resolve(g, 0, &po) : 0;  // (in a read-only store: there already, or none)
      if (pro && (e || !po.where || !S_ISDIR(po.where == 1 ? po.ust.st_mode : idx_mode(po.e)) != !isdir)) { fprintf(stderr, "dockless: -v %s: its place is not there in the read-only volume outside it\n", mounts[k]); return -22; }
      // (in a mounted store: from its place down)
      if (!pro && (e = ov_mount_point(g, isdir, outer >= MNT_TREE ? strlen(ov_tree_guest(outer - MNT_TREE)) : 0))) { fprintf(stderr, "dockless: -v %s: cannot make its place: %s\n", mounts[k], lerr_str(-e)); return -22; }
    } else if (make_place(rootbuf, g, isdir, 0, mounts[k], "the image")) return -22;
    if (sys_ov_on() && ns_is_store(host)) {  // a name store (a volume): mounted in root's
      if (ov_ns_mount(host, g, ro)) { fprintf(stderr, "dockless: -v %s: a volume of names in a container whose root has none (made before dockless 0.4.0)\n", mounts[k]); return -22; }
    } else sys_mount(host, g, ro | caller << 1);
  }
  return 0;
}

// A Windows container's engine (vm/task.c) made ready as a Linux one is, before it reads anything of the image's: its
// network, and the sandbox, with what it reads beside its root: its layers' registry deltas (--hives, among
// its options), its guest programs (nt/net.c), and the Mac's resolver, which it looks names up with (nt/net.c), unless
// it is kept in: a query would carry data out. root: C:'s directory, resolved. 0, or the start fails (said on stderr)
const dkl_options *dkl_win_options;
int dkl_win_enter(const char *rootbuf, const char *self, int argc, char **argv) {
  const dkl_options *o = dkl_win_options;
  if (o && o->egress) { fprintf(stderr, "dockless: --egress: not for a Windows container yet\n"); return -1; }
  if (o && o->no_outbound) {
    if (!o->net_dir || !o->ip) { fprintf(stderr, "dockless: --no-outbound needs --net and --ip\n"); return -1; }
    sys_net_close();
  }
  if (o && o->net_dir && o->ip) sys_net_config(o->net_dir, o->ip, (char **)o->publish, o->npublish);
  net_datagrams_kept = 1;
  vm_exec_listen();
  for (int k = 0; k + 1 < argc && !strncmp(argv[k], "--", 2); k += 2) if (!strcmp(argv[k], "--hives")) sandbox_read(argv[k + 1]);
  const char *beside[] = {nt_nsp_path(), nt_icmp_path(), nt_tls_path(), nt_logon_path()};
  for (size_t k = 0; k < sizeof beside / sizeof *beside; k++) if (beside[k]) sandbox_read(beside[k]);
  if (!sys_net_closed()) sandbox_resolver();
  enter_sandbox(rootbuf, self);
  return 0;
}

int dkl_exec(const dkl_options *o, const char *path, char *const argv[]) {
  if (getenv("DOCKLESS_DEBUG")) dkl_debug = 1;
  raise_nofile();
  char self[1024], selfreal[1024], rootbuf[1024];
  uint32_t sz = sizeof self;
  _NSGetExecutablePath(self, &sz);
  // inside the sandbox (a re-executed dockless) the directories above the root cannot be read, so the
  // paths a parent passed down, already canonical, are taken as they are
  if (!realpath(self, selfreal)) strlcpy(selfreal, self, sizeof selfreal);
  if (!realpath(o->root, rootbuf)) {
    if (o->root[0] != '/' || strstr(o->root, "/../") || strstr(o->root, "/./")) return -2;
    strlcpy(rootbuf, o->root, sizeof rootbuf);
  }
  exe_name = path;

  int argc = 0;
  while (argv[argc]) argc++;
  char **gargv = calloc(argc + 1, sizeof *gargv);
  for (int i = 0; i < argc; i++) gargv[i] = argv[i];
  if (o->argv0 && argc) gargv[0] = (char *)o->argv0;

  struct sigaction sa = {.sa_sigaction = crash, .sa_flags = SA_SIGINFO | SA_ONSTACK};
  sigaction(SIGSEGV, &sa, NULL);
  sigaction(SIGBUS, &sa, NULL);
  sigaction(SIGILL, &sa, NULL);

  sys_init(rootbuf, selfreal);
  if (o->sound && !snd_prepare()) { fprintf(stderr, "dockless: cannot initialize /dev/snd\n"); return -5; }
  if (!gpu_prepare(o->gpu)) return -5;
  int mr = dkl_apply_mounts(o->mounts, o->nmounts, rootbuf);
  if (mr) return mr;
  if (o->uid || o->gid) { char ids[96]; snprintf(ids, sizeof ids, "%d:%d:%d:%d:%d:%d", o->uid, o->uid, o->uid, o->gid, o->gid, o->gid); sys_set_ids(ids); }
  if (o->no_outbound) {
    if (!o->net_dir || !o->ip) { fprintf(stderr, "dockless: --no-outbound needs --net and --ip\n"); return -22; }
    sys_net_close();
    if (o->egress && egress_start(o->egress, o->egress_log)) { fprintf(stderr, "dockless: cannot start the egress helper\n"); return -5; }
  } else if (o->egress) { fprintf(stderr, "dockless: --egress needs --no-outbound\n"); return -22; }
  if (o->net_dir && o->ip) sys_net_config(o->net_dir, o->ip, (char **)o->publish, o->npublish);
  // keep the host cwd inside root when the caller's cwd is outside it
  char cwd[4096];
  if (!getcwd(cwd, sizeof cwd) || strncmp(cwd, rootbuf, strlen(rootbuf))) chdir(rootbuf);
  if (o->tty && dkl_tty_open()) { fprintf(stderr, "dockless: -t: the input device is not a TTY\n"); exit(125); }
  if (sandbox_check(getpid(), NULL, 0) != 1) sys_prepare_resolv();
  vm_exec_listen();  // --accept-execs: docker exec's socket (vm/exec.c), bound before the sandbox (one not had: said, no execs)
  memfd_sweep();
  atexit(memfd_cleanup);
  atexit(proc_cleanup);
  x86_cache_dir();
  enter_sandbox(rootbuf, selfreal);

  char **genv = env_or_default(o);
  // a bare command name is looked up in the guest's PATH
  char found[4096], host[4096], guest[4096];
  vm_initial_cwd(dkl_workdir, host, guest);
  if (!strchr(path, '/')) {
    if (vm_find_program(path, genv, guest, found, sizeof found)) return -2;
    path = found;
  }
  extern char dkl_exe_guest[];
  strlcpy(dkl_exe_guest, path, 4096);
  // the container: one Hypervisor.framework VM, this process its kernel (vm/)
  exit(vm_start(path, gargv, genv, host, guest));
}

int dkl_sandboxed(void) { return sandbox_check(getpid(), NULL, 0) == 1; }

// The initial process reports every loader failure as 127. An exec distinguishes a missing path.
int vm_launch_error(int fd, const char *name, int r, int is_exec) {
  int e = -r;
  switch (r) {
    case -2: e = ENOENT; break;
    case -8: e = ENOEXEC; break;
    case -13: e = EACCES; break;
    case -20: e = ENOTDIR; break;
    case -40: e = ELOOP; break;
  }
  if (is_exec) {
    dprintf(fd, "dockless: exec: \"%s\": %s\n", name, strerror(e));
    return e == ENOENT || e == ENOTDIR ? 127 : 126;
  }
  dprintf(fd, "dockless: %s: %s\n", name, strerror(e));
  return 127;
}

int dkl_main(int argc, char **argv) {
  int i = 2;
  dkl_options o = {0};
  static const char *pubs[32], *mnts[64];  // (mnts: sys.h's MAXMNT)
  static char *envs[4096 + 1];  // an image's environment and every -e: none is dropped
  int nenv = 0;
  int exec_client = 0, env_as_given = 0;
  pid_t engine = 0;
  const char *ids = "0:0:0:0:0:0", *groups = "";  // (as given: an exec's client hands them on)
  const char *tr = getenv("DOCKLESS_TRANSLATE");  // --translate for every engine (the server's, the test suite's)
  if (tr && *tr && strcmp(tr, "0")) vcpu_translate = 1;
  for (;;) {
    if (i + 1 >= argc) break;
    const char *a = argv[i], *v = argv[i + 1];
    if (!strcmp(a, "-t") || !strcmp(a, "--tty") || !strcmp(a, "-it") || !strcmp(a, "-ti")) { o.tty = 1; i++; continue; }
    if (!strcmp(a, "-i") || !strcmp(a, "--interactive")) { i++; continue; }  // stdin is the caller's either way
    if (!strcmp(a, "--translate")) { vcpu_translate = 1; i++; continue; }  // the translator instead of Hypervisor.framework (vm/vcpu_bt.c)
    if (!strcmp(a, "--windows")) {
      // --windows C_DIR [NT OPTIONS] PROGRAM [ARGS]: a Windows container's process, on the NT engine (vm/task.c,
      // nt/), its environment (--env-fd before it) set over the system's
      int n = 0;
      char **w = calloc((size_t)(argc + 2 * nenv + 1), sizeof *w);
      if (!w) return 2;
      w[n++] = (char *)v;
      for (int k = 0; k < nenv; k++) { w[n++] = "--setenv"; w[n++] = envs[k]; }
      for (int k = i + 2; k < argc; k++) w[n++] = argv[k];
      o.publish = pubs;
      o.mounts = mnts;
      dkl_win_options = &o;  // (those before it: dkl_win_enter)
      x86_cache_dir();
      return dkl_winx64_main(n, w);
    }
    if (!strcmp(a, "--ids")) { sys_set_ids(ids = v); i += 2; continue; }
    if (!strcmp(a, "--user")) { ids = v; i += 2; continue; }  // a Windows container's exec's, by its name (nt/exec.c)
    if (!strcmp(a, "--caps")) { sys_set_caps(strtoull(v, NULL, 16)); i += 2; continue; }  // the bounding set, in hex
    if (!strcmp(a, "--groups")) { sys_set_groups(groups = v); i += 2; continue; }  // the supplementary ones, "g1,g2,..."
    if (!strcmp(a, "--accept-execs")) { dkl_accept_execs = 1; i++; continue; }  // docker exec's processes made in this engine (vm/exec.c)
    if (!strcmp(a, "--no-outbound")) { o.no_outbound = 1; i++; continue; }  // nothing outside, nor the Mac (sys/net.c)
    if (!strcmp(a, "--engine-pid")) { engine = atoi(v); i += 2; continue; }
    if (!strcmp(a, "--exec")) { exec_client = 1; i++; continue; }  // a process in ROOT's engine (--accept-execs) instead (client.c)
    if (!strcmp(a, "--env-as-given")) { env_as_given = 1; i++; continue; }  // no Linux defaults (a Windows container's exec: nt/exec.c)
    if (!strcmp(a, "--hostname")) { sys_set_hostname(v); i += 2; continue; }
    if (!strcmp(a, "--workdir")) { dkl_workdir = v; i += 2; continue; }  // the working directory, a guest path (the engine runs in ROOT)
    if (!strcmp(a, "--control-fd")) { dkl_control_fd = atoi(v); i += 2; continue; }
    if (!strcmp(a, "--path-cache")) { sys_path_cache(atoi(v)); i += 2; continue; }  // a root only dockless changes (see sys/path.c)
    if (!strcmp(a, "--ulimit")) { if (rlim_option(v)) return 2; i += 2; continue; }  // a limit the container starts with (vm/limits.c)
    if (!strcmp(a, "--seccomp")) { if (seccomp_load(v)) return 2; i += 2; continue; }  // a seccomp filter on the first process (vm/seccomp.c), read before the sandbox
    if (!strcmp(a, "--lower")) { sys_set_lower(v); i += 2; continue; }  // the image, under ROOT (sys/overlay.c)
    if (!strcmp(a, "--unsupported")) {  // where what the container lacks is written (sys/unsupported.c), opened before the sandbox
      if (unsupported_open(v)) { fprintf(stderr, "dockless: --unsupported %s: %s\n", v, strerror(errno)); return 2; }
      i += 2; continue;
    }
    if (!strcmp(a, "--net-counts")) {  // what goes over eth0, for docker stats (sys/netcount.c)
      if (net_count_open(v)) { fprintf(stderr, "dockless: --net-counts %s: %s\n", v, strerror(errno)); return 2; }
      i += 2; continue;
    }
    if (!strcmp(a, "--env-fd")) {  // the environment, NUL-separated, from an inherited fd: values stay off the command line
      int fd = atoi(v);
      size_t cap = 1 << 16, n = 0;
      char *buf = malloc(cap);
      ssize_t k;
      while (buf && (k = read(fd, buf + n, cap - n - 1)) > 0) { n += (size_t)k; if (n + 1 == cap) buf = realloc(buf, cap *= 2); }
      close(fd);
      if (!buf) return 2;
      buf[n] = 0;
      for (size_t at = 0; at < n; at += strlen(buf + at) + 1) {
        if (!buf[at]) continue;
        if (nenv == 4096) { fprintf(stderr, "dockless: more than 4096 environment variables\n"); return 2; }
        envs[nenv++] = buf + at;
      }
      i += 2;
      continue;
    }
    else if (!strcmp(a, "--net")) o.net_dir = v;
    else if (!strcmp(a, "--device") && !strcmp(v, "/dev/snd")) o.sound = 1;
    else if (!strcmp(a, "--gpu-dir")) o.gpu = v;
    else if (!strcmp(a, "--ip")) o.ip = v;
    else if (!strcmp(a, "--egress")) o.egress = v;  // what --no-outbound still lets out (egress.c)
    else if (!strcmp(a, "--egress-log")) o.egress_log = v;
    else if (!strcmp(a, "--hosts")) { if (sys_net_hosts(v)) { fprintf(stderr, "dockless: --hosts %s: a file name in the --net directory\n", v); return 2; } }
    else if (!strcmp(a, "--publish") || !strcmp(a, "-p")) { if (o.npublish < 32) pubs[o.npublish++] = v; }
    else if (!strcmp(a, "--env") || !strcmp(a, "-e")) { if (nenv == 4096) { fprintf(stderr, "dockless: more than 4096 environment variables\n"); return 2; } envs[nenv++] = (char *)v; }
    else if (!strcmp(a, "--volume") || !strcmp(a, "-v")) { if (o.nmounts == 64) { fprintf(stderr, "dockless: more than 64 mounts\n"); return 2; } mnts[o.nmounts++] = v; }
    else break;
    i += 2;
  }
  if (argc - i < 2) {
    fprintf(stderr, "usage: %s run [-t] [--device /dev/snd] [--net DIR --ip IP [--hosts FILE] [--no-outbound [--egress FILE [--egress-log FILE]]]] [-p GUEST:HOST]... [-e K=V]... ROOT PATH [ARGS...]\n", argv[0]);
    return 2;
  }
  o.root = argv[i];
  o.publish = pubs;
  o.mounts = mnts;
  if (nenv) {
    static char *merged[4096 + 3];
    int k = 0;
    int has_path = 0, has_home = 0;  // defaults only where -e did not give one
    for (int j = 0; j < nenv; j++) { if (!strncmp(envs[j], "PATH=", 5)) has_path = 1; if (!strncmp(envs[j], "HOME=", 5)) has_home = 1; }
    if (!has_path) merged[k++] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    if (!has_home) merged[k++] = "HOME=/root";
    for (int j = 0; j < nenv; j++) merged[k++] = envs[j];
    merged[k] = NULL;
    o.envp = merged;
  }
  // the engine's other options are the container's, its engine's already: not the client's
  if (exec_client && env_as_given) {
    envs[nenv] = NULL;
    return dkl_exec_client(engine, o.root, ids, groups, o.tty, envs, &argv[i + 1]);
  }
  if (exec_client) return dkl_exec_client(engine, o.root, ids, groups, o.tty, env_or_default(&o), &argv[i + 1]);
  int r = dkl_exec(&o, argv[i + 1], &argv[i + 1]);
  fprintf(stderr, "dockless: %s: cannot execute (errno %d)\n", argv[i + 1], -r);
  return r == -2 ? 127 : 126;  // before VM startup only ENOENT gets 127
}

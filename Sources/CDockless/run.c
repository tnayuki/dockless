// Process setup: the container's root, identities, network and sandbox, then the VM.
#include "run.h"

static void crash(int sig, siginfo_t *si, void *uc);

int dkl_debug;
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

int dkl_exec(const dkl_options *o, const char *path, char *const argv[]) {
  if (getenv("DOCKLESS_DEBUG")) dkl_debug = 1;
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
  for (int k = 0; k < o->nmounts; k++) {  // bind mounts: the place in the container made, then the table
    char spec[2100], host[PATH_MAX], at[PATH_MAX];
    strlcpy(spec, o->mounts[k], sizeof spec);
    char *g = strchr(spec, ':');
    if (!g || spec[0] != '/') { fprintf(stderr, "dockless: -v %s: HOST:GUEST with an absolute HOST\n", o->mounts[k]); return -22; }
    *g++ = 0;
    char *opt = strchr(g, ':'); int ro = 0;
    if (opt) { *opt++ = 0; ro = !strcmp(opt, "ro"); }
    if (g[0] != '/' || strstr(g, "/..")) { fprintf(stderr, "dockless: -v %s: GUEST must be an absolute path\n", o->mounts[k]); return -22; }
    // its place as Docker finds it: the links on the way the image's, followed inside the container (debian's
    // /sbin/docker-init, --init's, is /usr/sbin/docker-init), the mounts made before it in effect
    char gc[PATH_MAX];
    // (sys_mount's table holds a guest path under 1024 bytes: one longer through a link, refused)
    if (sys_guest_canon(g, gc, sizeof gc) || strlen(gc) >= 1024) { fprintf(stderr, "dockless: -v %s: its place cannot be found\n", o->mounts[k]); return -22; }
    g = gc;
    struct stat hs;
    if (stat(spec, &hs)) { char cmd[2200]; snprintf(cmd, sizeof cmd, "mkdir -p '%s'", spec); if (system(cmd) || stat(spec, &hs)) { fprintf(stderr, "dockless: -v %s: %s\n", o->mounts[k], strerror(errno)); return -2; } }
    if (!realpath(spec, host)) return -2;
    if (sys_ov_on()) {  // with the image as a layer: made in root, the image's directories copied up
      if (ov_mount_point(g, S_ISDIR(hs.st_mode))) { fprintf(stderr, "dockless: -v %s: cannot make its place\n", o->mounts[k]); return -22; }
      sys_mount(host, g, ro);
      continue;
    }
    // the mount point inside root, made component by component without following links
    strlcpy(at, rootbuf, sizeof at);
    char gp[PATH_MAX]; strlcpy(gp, g, sizeof gp);
    char *save, *c, *nextc;
    for (c = strtok_r(gp, "/", &save); c; c = nextc) {
      nextc = strtok_r(NULL, "/", &save);
      strlcat(at, "/", sizeof at); strlcat(at, c, sizeof at);
      struct stat ms;
      if (!lstat(at, &ms)) { if (S_ISLNK(ms.st_mode)) { fprintf(stderr, "dockless: -v %s: %s is a link in the image\n", o->mounts[k], at + strlen(rootbuf)); return -22; } continue; }
      if (nextc || S_ISDIR(hs.st_mode)) mkdir(at, 0755);
      else { int fd = open(at, O_CREAT | O_WRONLY, 0644); if (fd >= 0) close(fd); }
    }
    sys_mount(host, g, ro);
  }
  if (o->uid || o->gid) { char ids[96]; snprintf(ids, sizeof ids, "%d:%d:%d:%d:%d:%d", o->uid, o->uid, o->uid, o->gid, o->gid, o->gid); sys_set_ids(ids); }
  if (o->net_dir && o->ip) sys_net_config(o->net_dir, o->ip, (char **)o->publish, o->npublish);
  // keep the host cwd inside root when the caller's cwd is outside it
  char cwd[4096];
  if (!getcwd(cwd, sizeof cwd) || strncmp(cwd, rootbuf, strlen(rootbuf))) chdir(rootbuf);
  if (o->tty && dkl_tty_open()) { fprintf(stderr, "dockless: -t: the input device is not a TTY\n"); exit(125); }
  if (sandbox_check(getpid(), NULL, 0) != 1) sys_prepare_resolv();
  enter_sandbox(rootbuf, selfreal);

  static char *defenv[8];
  static char term[256], lang[128];
  char **genv = (char **)o->envp;
  if (!genv) {
    int k = 0;
    defenv[k++] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    defenv[k++] = "HOME=/root";
    if (getenv("TERM")) { snprintf(term, sizeof term, "TERM=%s", getenv("TERM")); defenv[k++] = term; }
    if (getenv("LANG")) { snprintf(lang, sizeof lang, "LANG=%s", getenv("LANG")); defenv[k++] = lang; }
    defenv[k] = NULL;
    genv = defenv;
  }
  // a bare command name is looked up in the guest's PATH
  char found[4096];
  if (!strchr(path, '/')) {
    const char *pv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    for (char **e = genv; *e; e++) if (!strncmp(*e, "PATH=", 5)) pv = *e + 5;
    char dirs[4096];
    strlcpy(dirs, pv, sizeof dirs);
    char *save, *d;
    for (d = strtok_r(dirs, ":", &save); d; d = strtok_r(NULL, ":", &save)) {
      char guest[4096], host[4096];
      snprintf(guest, sizeof guest, "%s/%s", d, path);
      struct stat xst;
      if (!sys_resolve(guest, host, 1) && !stat(host, &xst) && S_ISREG(xst.st_mode) && (xst.st_mode & 0111)) { strlcpy(found, guest, sizeof found); path = found; break; }
    }
    if (!d) return -2;
  }
  extern char dkl_exe_guest[];
  strlcpy(dkl_exe_guest, path, 4096);
  // the container: one Hypervisor.framework VM, this process its kernel (vm/)
  extern int vm_start(const char *, char **, char **);
  exit(vm_start(path, gargv, genv));
}

int dkl_main(int argc, char **argv) {
  int i = 2;
  dkl_options o = {0};
  static const char *pubs[32], *mnts[64];  // (mnts: sys.h's MAXMNT)
  static char *envs[4096];  // an image's environment and every -e: none is dropped
  int nenv = 0;
  for (;;) {
    if (i + 1 >= argc) break;
    const char *a = argv[i], *v = argv[i + 1];
    if (!strcmp(a, "-t") || !strcmp(a, "--tty") || !strcmp(a, "-it") || !strcmp(a, "-ti")) { o.tty = 1; i++; continue; }
    if (!strcmp(a, "-i") || !strcmp(a, "--interactive")) { i++; continue; }  // stdin is the caller's either way
    if (!strcmp(a, "--ids")) { sys_set_ids(v); i += 2; continue; }
    if (!strcmp(a, "--caps")) { sys_set_caps(strtoull(v, NULL, 16)); i += 2; continue; }  // the bounding set, in hex
    if (!strcmp(a, "--groups")) { sys_set_groups(v); i += 2; continue; }  // the supplementary ones, "g1,g2,..."
    if (!strcmp(a, "--hostname")) { sys_set_hostname(v); i += 2; continue; }
    if (!strcmp(a, "--control-fd")) { dkl_control_fd = atoi(v); i += 2; continue; }
    if (!strcmp(a, "--shared-pids")) { dkl_shared_pids = 1; i++; continue; }  // a pid namespace the root's other engines join (vm/peers.c)
    if (!strcmp(a, "--join-pids")) { dkl_shared_pids = 2; i++; continue; }  // the one the container's first engine made (an exec)
    if (!strcmp(a, "--path-cache")) { sys_path_cache(atoi(v)); i += 2; continue; }  // a root only dockless changes (see sys/path.c)
    if (!strcmp(a, "--ulimit")) { if (rlim_option(v)) return 2; i += 2; continue; }  // a limit the container starts with (vm/limits.c)
    if (!strcmp(a, "--seccomp")) { if (seccomp_load(v)) return 2; i += 2; continue; }  // a seccomp filter on the first process (vm/seccomp.c), read before the sandbox
    if (!strcmp(a, "--lower")) { sys_set_lower(v); i += 2; continue; }  // the image, under ROOT (sys/overlay.c)
    if (!strcmp(a, "--unsupported")) {  // where what the container lacks is written (sys/unsupported.c), opened before the sandbox
      if (unsupported_open(v)) { fprintf(stderr, "dockless: --unsupported %s: %s\n", v, strerror(errno)); return 2; }
      i += 2; continue;
    }
    // the x86-64 runner (scripts/fex/runner, vm/elf.c): open before the sandbox, which the container never sees
    if (!strcmp(a, "--amd64")) {
      if ((dkl_amd64_runner = open(v, O_RDONLY | O_CLOEXEC)) < 0) { fprintf(stderr, "dockless: --amd64 %s: %s\n", v, strerror(errno)); exit(125); }
      i += 2;
      continue;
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
    else if (!strcmp(a, "--ip")) o.ip = v;
    else if (!strcmp(a, "--hosts")) { if (sys_net_hosts(v)) { fprintf(stderr, "dockless: --hosts %s: a file name in the --net directory\n", v); return 2; } }
    else if (!strcmp(a, "--publish") || !strcmp(a, "-p")) { if (o.npublish < 32) pubs[o.npublish++] = v; }
    else if (!strcmp(a, "--env") || !strcmp(a, "-e")) { if (nenv == 4096) { fprintf(stderr, "dockless: more than 4096 environment variables\n"); return 2; } envs[nenv++] = (char *)v; }
    else if (!strcmp(a, "--volume") || !strcmp(a, "-v")) { if (o.nmounts == 64) { fprintf(stderr, "dockless: more than 64 mounts\n"); return 2; } mnts[o.nmounts++] = v; }
    else break;
    i += 2;
  }
  if (argc - i < 2) {
    fprintf(stderr, "usage: %s run [-t] [--net DIR --ip IP [--hosts FILE]] [-p GUEST:HOST]... [-e K=V]... ROOT PATH [ARGS...]\n", argv[0]);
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
  int r = dkl_exec(&o, argv[i + 1], &argv[i + 1]);
  fprintf(stderr, "dockless: %s: cannot execute (errno %d)\n", argv[i + 1], -r);
  return r == -2 ? 127 : 126;  // as a shell (and Docker) tells them apart: not found, or not runnable
}

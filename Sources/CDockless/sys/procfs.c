// dockless's private directory, /etc/resolv.conf, the CPU count under /sys, and the /proc files sys/
// answers (the VM's own processes are vm/procfs.c's).
#include "sys.h"

static FILE *open_private(const char *path);
static void proc_cleanup(void);

// The files programs commonly read, written fresh on each lookup into a per-process directory.
char dkl_exe_guest[4096];  // the guest path being run, for /proc/self/exe
char proc_dir[256];

// when the Mac booted, as Linux's btime: what ps adds a process's start (since boot, in ticks) to
static time_t boot_time(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);  // the clock /proc/uptime and a process's start are measured by
  return time(NULL) - ts.tv_sec;
}
static FILE *open_private(const char *path) {
  unlink(path);
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  return fd < 0 ? NULL : fdopen(fd, "w");
}

// a directory of generated files and what is below it
static void remove_tree(const char *dir) {
  DIR *d = opendir(dir);
  struct dirent *e;
  char p[512];
  while (d && (e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
    if (e->d_type == DT_DIR) remove_tree(p); else unlink(p);
  }
  if (d) closedir(d);
  rmdir(dir);
}

static void proc_cleanup(void) {
  if (!proc_dir[0]) return;
  char sub[512];  // /proc/sys's and /proc/net's directories
  snprintf(sub, sizeof sub, "%s/sys", proc_dir);
  remove_tree(sub);
  snprintf(sub, sizeof sub, "%s/net", proc_dir);
  remove_tree(sub);
  snprintf(sub, sizeof sub, "%s-threads", proc_dir);  // (vm/procfs.c's /proc/thread-self/status files, beside it)
  remove_tree(sub);
  DIR *d = opendir(proc_dir);
  if (d) {
    struct dirent *e;
    char p[512];
    while ((e = readdir(d))) if (e->d_name[0] != '.') { snprintf(p, sizeof p, "%s/%s", proc_dir, e->d_name); unlink(p); }
    closedir(d);
  }
  rmdir(proc_dir);
}

// a private directory for generated files: mkdtemp in the per-user temporary directory
// <per-user temporary directory>/dockless: private to the user, and the only place generated files go
static char private_dir[256];
void sys_set_private_dir(const char *d) { strlcpy(private_dir, d, sizeof private_dir); }  // from the parent, already checked

const char *sys_private_dir(void) {
  char *dir = private_dir;
  if (dir[0]) return dir;
  char base[200];
  if (!confstr(_CS_DARWIN_USER_TEMP_DIR, base, sizeof base)) return NULL;
  snprintf(dir, sizeof private_dir, "%sdockless", base);
  mkdir(dir, 0700);
  struct stat st;
  if (lstat(dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077)) { dir[0] = 0; return NULL; }
  char real[PATH_MAX];  // the resolved spelling (/private/var/...), which is what the sandbox matches
  if (realpath(dir, real)) strlcpy(private_dir, real, sizeof private_dir);
  return dir;
}

int proc_dir_ready(void) {
  if (proc_dir[0]) return 1;
  const char *base = sys_private_dir();
  if (!base) return 0;
  char tmpl[256];
  snprintf(tmpl, sizeof tmpl, "%s/proc-XXXXXX", base);
  if (!mkdtemp(tmpl)) { DBG("proc dir %s: %s\n", tmpl, strerror(errno)); return 0; }
  strlcpy(proc_dir, tmpl, sizeof proc_dir);
  return 1;
}

// /sys/devices/system/cpu/{online,possible,present}: what glibc's get_nprocs reads first
int sys_cpu_path(const char *name, char *out) {
  if (strcmp(name, "online") && strcmp(name, "possible") && strcmp(name, "present")) return -2;
  if (!proc_dir_ready()) return -2;
  snprintf(out, 4096, "%s/cpu-%s", proc_dir, name);
  int n = 1; size_t l = sizeof n; sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
  FILE *f = open_private(out);
  if (!f) return -2;
  if (n > 1) fprintf(f, "0-%d\n", n - 1); else fputs("0\n", f);
  fclose(f);
  return 0;
}

// /etc/resolv.conf: the Mac's IPv4 name servers (a link-local IPv6 one cannot be reached from here),
// else public ones
int resolv_path(char *out) {
  const char *priv = sys_private_dir();
  if (!priv) return -2;
  snprintf(out, 4096, "%s/resolv.conf", priv);
  return 0;
}

// written before the sandbox closes /etc off, by the process a container starts with: put in place whole
// (another engine's container may be reading it meanwhile: never missing, never half written)
static void put_file(const char *path, const char *text);
void sys_prepare_resolv(void) {
  char out[4096];
  if (resolv_path(out)) return;
  FILE *in = fopen("/etc/resolv.conf", "r");
  char text[4096] = "", line[512];
  size_t used = 0;
  while (in && fgets(line, sizeof line, in)) {
    char ip[256];
    struct in_addr a;
    if (sscanf(line, "nameserver %255s", ip) == 1 && inet_pton(AF_INET, ip, &a) == 1 && used < sizeof text - 300)
      used += (size_t)snprintf(text + used, sizeof text - used, "nameserver %s\n", ip);
  }
  if (in) fclose(in);
  put_file(out, used ? text : "nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
}

// path holding text: left as it is when it does, else replaced at once (written aside, renamed over it),
// so a reader never finds it missing or half written
static void put_file(const char *path, const char *text) {
  char now[256];
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  ssize_t n = fd >= 0 ? read(fd, now, sizeof now) : -1;
  if (fd >= 0) close(fd);
  size_t l = strlen(text);
  if (n == (ssize_t)l && !memcmp(now, text, l)) return;
  char tmp[512];
  snprintf(tmp, sizeof tmp, "%s.XXXXXX", path);
  int t = mkstemp(tmp);
  if (t < 0) return;
  if (write(t, text, l) != (ssize_t)l || rename(tmp, path)) unlink(tmp);
  close(t);
}

// /proc/sys as Linux lays it out: directories, and the files in them brought up to date on each lookup
static const char *sys_dirs[] = {"sys", "sys/kernel", "sys/net", "sys/net/core", "sys/vm", NULL};
static int sys_tree(const char *name, char *out) {
  char p[512], hn[256];
  for (int k = 0; sys_dirs[k]; k++) { snprintf(p, sizeof p, "%s/%s", proc_dir, sys_dirs[k]); mkdir(p, 0700); }
  sys_hostname(hn, sizeof hn);
  strlcat(hn, "\n", sizeof hn);
  const char *files[][2] = {{"sys/kernel/hostname", hn}, {"sys/kernel/ostype", "Linux\n"}, {"sys/kernel/osrelease", "6.8.0-dockless\n"},
                            {"sys/net/core/somaxconn", "4096\n"}, {"sys/vm/overcommit_memory", "1\n"}};
  for (unsigned k = 0; k < sizeof files / sizeof *files; k++) {
    snprintf(p, sizeof p, "%s/%s", proc_dir, files[k][0]);
    put_file(p, files[k][1]);
  }
  char n[256];
  strlcpy(n, name, sizeof n);
  int slash = 0;
  for (size_t l = strlen(n); l && n[l - 1] == '/'; l--) { n[l - 1] = 0; slash = 1; }  // sys/net/ is sys/net
  int known = 0;
  for (int k = 0; !known && sys_dirs[k]; k++) known = !strcmp(n, sys_dirs[k]);
  for (unsigned k = 0; !known && k < sizeof files / sizeof *files; k++) if (!strcmp(n, files[k][0])) { if (slash) return -20; known = 1; }  // a file's name/: ENOTDIR
  if (!known) return -2;
  snprintf(out, 4096, "%s/%s", proc_dir, n);
  return 0;
}

// /proc/net: a directory (a shell's /proc/net/tcp* lists it), tcp and tcp6 in it written fresh on
// each lookup, and put in place by rename (another reading it meanwhile never finds it missing)
static int net_tree(const char *name, char *out) {
  char n[256], p[512], tmp[520];
  strlcpy(n, name, sizeof n);
  size_t l0 = strlen(n);
  for (size_t l = l0; l && n[l - 1] == '/'; l--) n[l - 1] = 0;  // net/ is net
  if (strcmp(n, "net") && strcmp(n, "net/tcp") && strcmp(n, "net/tcp6")) return -2;
  if (strlen(n) != l0 && strcmp(n, "net")) return -20;  // net/tcp/: ENOTDIR
  snprintf(p, sizeof p, "%s/net", proc_dir);
  mkdir(p, 0700);
  for (int v6 = 0; v6 < 2; v6++) {
    snprintf(p, sizeof p, "%s/net/tcp%s", proc_dir, v6 ? "6" : "");
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", p);  // one of its own: the VM's processes share this process
    int fd = mkstemp(tmp);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) { if (fd >= 0) { close(fd); unlink(tmp); } continue; }
    net_tcp(f, v6);
    if (fclose(f) || rename(tmp, p)) unlink(tmp);
  }
  snprintf(out, 4096, "%s/%s", proc_dir, n);
  return 0;
}

int proc_path(const char *guest, char *out, int follow) {
  // /proc/sys and /proc/net there when /proc is first listed, and below a descriptor of it (the VM's /proc too)
  if (!strcmp(guest, "/proc") && proc_dir_ready()) { char t[4096]; sys_tree("sys", t); net_tree("net", t); }
  if (dkl_proc_hook) { if (!proc_dir_ready()) return -2; int r = dkl_proc_hook(guest, out, follow, proc_dir); if (r != 1) return r; }
  char me[32];
  snprintf(me, sizeof me, "/proc/%d/", getpid());
  const char *rest = !strncmp(guest, "/proc/self/", 11) ? guest + 11 : !strncmp(guest, "/proc/thread-self/", 18) ? guest + 18
                   : !strncmp(guest, me, strlen(me)) ? guest + strlen(me) : NULL;
  if (!strcmp(guest, "/proc/self") || !strcmp(guest, "/proc") || !strcmp(guest, "/proc/thread-self")) {  // directories
    if (!proc_dir_ready()) return -2;
    strlcpy(out, proc_dir, 4096);
    return 0;
  }
  if (rest && !strncmp(rest, "fd/", 3)) { snprintf(out, 4096, "/dev/fd/%s", rest + 3); return 0; }
  if (rest && !strcmp(rest, "exe")) return resolve_at(root, dkl_exe_guest, out, 1, 0);  // the running program
  if (rest && !strcmp(rest, "root")) { strlcpy(out, root, 4096); return 0; }
  if (rest && !strcmp(rest, "cwd")) { if (!getcwd(out, 4096)) return -2; return 0; }
  if (rest && !strcmp(rest, "fd")) { strlcpy(out, "/dev/fd", 4096); return 0; }
  const char *name = rest ? rest : guest + 6;
  if (!proc_dir_ready()) return -2;
  if (!rest && (!strcmp(name, "sys") || !strncmp(name, "sys/", 4))) return sys_tree(name, out);
  if (!rest && (!strcmp(name, "net") || !strncmp(name, "net/", 4))) return net_tree(name, out);
  char flat[256];
  snprintf(flat, sizeof flat, "%s%s", rest ? "self-" : "", name);
  for (char *p = flat; *p; p++) if (*p == '/') *p = '_';
  snprintf(out, 4096, "%s/%s", proc_dir, flat);
  FILE *f = NULL;
  #define OPEN() (f = open_private(out))
  if (rest && !strcmp(name, "stat")) {
    if (OPEN()) fprintf(f, "%d (%s) R %d %d %d 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n", getpid(),
                        strrchr(dkl_exe_guest, '/') ? strrchr(dkl_exe_guest, '/') + 1 : "dockless", getppid(), getpgrp(), getsid(0));
  } else if (rest && !strcmp(name, "status")) {
    pthread_mutex_lock(&dkl_ids_mu);  // (one state of the ids)
    struct dkl_ids id = *IDS;
    pthread_mutex_unlock(&dkl_ids_mu);
    if (OPEN()) fprintf(f, "Name:\t%s\nState:\tR (running)\nPid:\t%d\nPPid:\t%d\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\nThreads:\t1\n",
                        strrchr(dkl_exe_guest, '/') ? strrchr(dkl_exe_guest, '/') + 1 : "dockless", getpid(), getppid(), id.r_uid, id.e_uid, id.s_uid,
                        id.fs_uid, id.r_gid, id.e_gid, id.s_gid, id.fs_gid);
  } else if (rest && !strcmp(name, "cmdline")) {
    if (OPEN()) fputs(dkl_exe_guest, f), fputc(0, f);
  } else if (!rest && !strcmp(name, "meminfo")) {
    uint64_t mem = 0; size_t l = sizeof mem; sysctlbyname("hw.memsize", &mem, &l, NULL, 0);
    if (OPEN()) fprintf(f, "MemTotal: %llu kB\nMemFree: %llu kB\nMemAvailable: %llu kB\nBuffers: 0 kB\nCached: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
                        mem / 1024, mem / 2048, mem / 2048);
  } else if (!rest && !strcmp(name, "cpuinfo")) {
    int n = 1; size_t l = sizeof n; sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
    // (an x86-64 program's: the CPU FEX shows it, as its runner put it, each processor a core of one package)
    if (OPEN() && sys_x86 && dkl_x86_cpuinfo[0])
      for (int k = 0; k < n; k++)
        fprintf(f, "processor\t: %d\n%sphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\napicid\t\t: %d\n\n", k, dkl_x86_cpuinfo, n, k, n, k);
    else if (f) for (int k = 0; k < n; k++) fprintf(f, "processor\t: %d\nBogoMIPS\t: 48.00\nFeatures\t: fp asimd aes pmull sha1 sha2 crc32 atomics\nCPU implementer\t: 0x61\n\n", k);
  } else if (!rest && !strcmp(name, "stat")) {  // glibc counts the cpuN lines for get_nprocs
    int n = 1; size_t l = sizeof n; sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
    if (OPEN()) { fprintf(f, "cpu  0 0 0 0 0 0 0 0 0 0\n"); for (int k = 0; k < n; k++) fprintf(f, "cpu%d 0 0 0 0 0 0 0 0 0 0\n", k); fprintf(f, "btime %ld\n", (long)boot_time()); }
  } else if (!rest && !strcmp(name, "uptime")) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    if (OPEN()) fprintf(f, "%ld.%02ld 0.00\n", (long)ts.tv_sec, ts.tv_nsec / 10000000);
  } else if (!rest && !strcmp(name, "loadavg")) {
    if (OPEN()) fputs("0.00 0.00 0.00 1/1 1\n", f);
  } else if (!rest && !strcmp(name, "version")) {
    if (OPEN()) fputs("Linux version 6.8.0-dockless (dockless) #1 SMP\n", f);
  } else if (rest && (!strcmp(name, "cgroup") || !strcmp(name, "mountinfo") || !strcmp(name, "mounts")) ) {
    if (OPEN()) { if (name[0] == 'c') fputs("0::/\n", f); else if (name[5] == 'i') fputs("1 0 0:1 / / rw - overlay overlay rw\n", f); else fputs("overlay / overlay rw 0 0\n", f); }
  } else if (!rest && !strcmp(name, "mounts")) {
    if (OPEN()) fputs("overlay / overlay rw 0 0\n", f);
  }
  #undef OPEN
  if (!f) return -2;
  fclose(f);
  return 0;
}

// A bind mount or volume: the guest path G is the host path S (a directory or a single file). Paths
// resolve inside root until they reach root+G, and continue in S from there.

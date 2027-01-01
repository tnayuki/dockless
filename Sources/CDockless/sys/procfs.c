// dockless's private directory, /etc/resolv.conf, the CPU count under /sys, and the /proc files sys/
// answers (the VM's own processes are vm/procfs.c's).
#include "../egress.h"
#include "sys.h"

static FILE *open_private(char *tmp);

// The files programs commonly read, written fresh on each lookup into a per-process directory.
char dkl_exe_guest[4096] = {0};  // the guest path being run, for /proc/self/exe
char proc_dir[256] = {0};
static size_t proc_len;
static dev_t proc_root_dev;
static ino_t proc_root_ino;
static pthread_mutex_t proc_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t idle = PTHREAD_COND_INITIALIZER;
static int closing, active;

void dkl_test_proc_reset(void) {
  closing = 0;
  __atomic_store_n(&proc_len, 0, __ATOMIC_RELEASE);
  cgroup_reset();
  proc_dir[0] = 0;
}

// when the Mac booted, as Linux's btime: what ps adds a process's start (since boot, in ticks) to
static time_t boot_time(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);  // the clock /proc/uptime and a process's start are measured by
  return time(NULL) - ts.tv_sec;
}
// Readers open the returned path after the generator releases its locks. Publish a complete
// snapshot atomically so concurrent readers never see a missing or partially written /proc/stat.
static FILE *open_private(char *tmp) {
  snprintf(tmp, 320, "%s-snapshot-XXXXXX", proc_dir);
  int fd = mkstemp(tmp);
  if (fd < 0) return NULL;
  FILE *f = fdopen(fd, "w");
  if (!f) { close(fd); unlink(tmp); }
  return f;
}
static int publish(FILE *f, char *tmp, const char *path) {
  if (fclose(f) || rename(tmp, path)) { unlink(tmp); return -2; }
  return 0;
}

// a directory of generated files and what is below it
void remove_tree(const char *dir) {
  DIR *d = opendir(dir);
  struct dirent *e;
  char p[PATH_MAX];
  while (d && (e = readdir(d))) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    if (snprintf(p, sizeof p, "%s/%s", dir, e->d_name) >= (int)sizeof p) continue;
    if (e->d_type == DT_DIR) remove_tree(p); else unlink(p);
  }
  if (d) closedir(d);
  rmdir(dir);
}

void proc_cleanup(void) {
  pthread_mutex_lock(&proc_mu);
  if (closing) { pthread_mutex_unlock(&proc_mu); return; }
  closing = 1;
  while (active) pthread_cond_wait(&idle, &proc_mu);
  pthread_mutex_unlock(&proc_mu);
  if (!proc_dir[0]) return;
  char threads[512];
  snprintf(threads, sizeof threads, "%s-threads", proc_dir);  // vm/procfs.c's thread-self/status files
  remove_tree(threads);
  snprintf(threads, sizeof threads, "%s-mm", proc_dir);
  remove_tree(threads);
  snprintf(threads, sizeof threads, "%s-pts", proc_dir);
  remove_tree(threads);
  snprintf(threads, sizeof threads, "%s-cgroup", proc_dir);
  remove_tree(threads);
  remove_tree(proc_dir);
}

// a private directory for generated files: mkdtemp in the per-user temporary directory
// <per-user temporary directory>/dockless: private to the user, and the only place generated files go
static char private_dir[256];
// (kept in the resolved spelling, /private/var/..., which F_GETPATH gives and the sandbox matches: set before it)
void sys_set_private_dir(const char *d) {
  char real[PATH_MAX];
  if (!d || !realpath(d, real) || strlcpy(private_dir, real, sizeof private_dir) >= sizeof private_dir) private_dir[0] = 0;
}

const char *sys_private_dir(void) {
  char *dir = private_dir;
  if (dir[0]) return dir;
  char base[200];
  if (!confstr(_CS_DARWIN_USER_TEMP_DIR, base, sizeof base)) return NULL;
  snprintf(dir, sizeof private_dir, "%sdockless", base);
  mkdir(dir, 0700);
  struct stat st;
  if (lstat(dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 077)) { dir[0] = 0; return NULL; }
  sys_set_private_dir(dir);
  return dir[0] ? dir : NULL;
}

static int make_proc_dir(void) {
  if (proc_dir[0]) return 1;
  const char *base = sys_private_dir();
  if (!base) return 0;
  char tmpl[256];
  if (snprintf(tmpl, sizeof tmpl, "%s/proc-%d-XXXXXX", base, getpid()) >= (int)sizeof tmpl) return 0;
  if (!mkdtemp(tmpl)) { DBG("proc dir %s: %s\n", tmpl, strerror(errno)); return 0; }
  struct stat st;
  if (stat(tmpl, &st)) { rmdir(tmpl); return 0; }
  proc_root_dev = st.st_dev;
  proc_root_ino = st.st_ino;
  size_t len = strlcpy(proc_dir, tmpl, sizeof proc_dir);
  __atomic_store_n(&proc_len, len, __ATOMIC_RELEASE);
  return 1;
}

// /proc is a filesystem of its own even when its generated files and the root share a volume.
// Use the resolved file: following a link out of /proc gives the target's device. /dev/fd/N is
// the host's spelling of a followed /proc/pid/fd link. 1: /proc's, 2: the cgroup filesystem's (sys/cgroup.c).
static int in_proc(const char *path, int fd) {
  size_t n = __atomic_load_n(&proc_len, __ATOMIC_ACQUIRE);
  if (!n) return 0;
  char buf[PATH_MAX];
  if (path && !strncmp(path, "/dev/fd/", 8)) { fd = atoi(path + 8); path = NULL; }
  if (!path) {
    if (fcntl(fd, F_GETPATH, buf) < 0) return 0;
    path = buf;
  }
  if (strncmp(path, proc_dir, n)) return 0;
  const char *p = path + n;
  if (!strncmp(p, "-cgroup/cgroup", 14) && (!p[14] || p[14] == '/')) return 2;
  if (!strncmp(p, "-threads/ns-", 12) && !strchr(p + 12, '/')) return 3;
  return !*p || (*p == '/' && strncmp(p, "/cpu-", 5)) || !strncmp(p, "-threads/", 9);
}
// Linux reserves inode 1 for the root of procfs. Use its backing identity so fstat,
// statx, directory entries and links that resolve to the root agree.
uint64_t proc_ino(dev_t dev, ino_t ino) {
  if (!__atomic_load_n(&proc_len, __ATOMIC_ACQUIRE)) return ino;
  if (dev == proc_root_dev && ino == proc_root_ino) return 1;
  uint64_t ns = gm_proc_view ? gm_proc_view : pid_namespace();
  if (ns) {
    char path[512]; struct stat st;
    snprintf(path, sizeof path, "%s/.pidns-%llu", proc_dir, (unsigned long long)ns);
    if (!stat(path, &st) && dev == st.st_dev && ino == st.st_ino) return 1;
  }
  return ino;
}
dev_t proc_dev(dev_t dev, const char *path, int fd) {
  int in = in_proc(path, fd);
  return in ? makedev(0, 65 + in) : dev;  // after the root and the 64 possible tmpfs mounts
}

// Static bind and volume mounts have their own stable IDs, separate from the
// root's, the temporary filesystems' and the guest-created mount IDs.
unsigned sys_mount_id_guest(const char *guest) {
  int t = sys_guest_mount(guest, NULL);
  return t < 0 ? 1 : (unsigned)t + 0x40000000u;
}
unsigned sys_mount_id(const char *host, int fd) {
  if (host && !strncmp(host, "/dev/fd/", 8) && host[8] && strspn(host + 8, "0123456789") == strlen(host + 8)) {
    fd = atoi(host + 8); host = NULL;
  }
  if (!host) {
    unsigned id = gm_fd(fd, 1);
    if (id) return id;
  }
  int in = in_proc(host, fd);
  if (in) return (unsigned)(65 + in);
  int tmp = tmpfs_index(host, fd);
  if (tmp >= 0) return (unsigned)(tmp + 2);
  char guest[4096];
  if (host) sys_host_to_guest(host, guest, sizeof guest);
  else if (sys_fd_guest(fd, guest, sizeof guest)) return 1;
  return guest[0] == '/' ? sys_mount_id_guest(guest) : 1;
}

// statfs's answer for a file of /proc (out: struct statfs's 15 words): systemd, for one, takes a /proc of
// another type for one not mounted. No blocks and no inodes, as Linux's. A file of the cgroup filesystem's alike
void proc_statfs(const char *path, int fd, uint64_t *out) {
  int in = in_proc(path, fd);
  if (!in) return;
  memset(out, 0, 15 * sizeof *out);
  out[0] = in == 3 ? 0x6e736673 : in == 2 ? 0x63677270 : 0x9fa0;  // CGROUP2_SUPER_MAGIC, PROC_SUPER_MAGIC
  out[1] = out[9] = 4096;
  out[8] = 255;
  out[10] = in == 2 && !cgroup_writable() ? 0x102f : 0x102e;  // ST_VALID, and Docker's nosuid, nodev, noexec, relatime (the cgroup's: read-only)
}

// PID 1 can exit while another thread is still populating the tree.
int proc_begin(int populate) {
  pthread_mutex_lock(&proc_mu);
  int ready = !closing && make_proc_dir();
  if (ready && populate) active++;
  pthread_mutex_unlock(&proc_mu);
  return ready;
}

int proc_dir_ready(void) { return proc_begin(0); }

int proc_end(int result) {
  pthread_mutex_lock(&proc_mu);
  if (!--active && closing) pthread_cond_signal(&idle);
  pthread_mutex_unlock(&proc_mu);
  return result;
}

// /sys/kernel/mm/hugepages lists one directory per supported huge page size. There are none.
int sys_mm_path(const char *path, char *out) {
  static const char base[] = "/sys/kernel/mm";
  if (strncmp(path, base, sizeof base - 1)) return 0;
  const char *tail = path + sizeof base - 1;
  if (*tail && *tail != '/') return 0;
  if (!out) return 1;
  if (!proc_begin(1)) return -2;
  snprintf(out, 4096, "%s-mm", proc_dir);
  if (!mkdir(out, 0755)) chmod(out, 0755);
  size_t n = strlen(out);
  strlcat(out, "/hugepages", 4096);
  if (!mkdir(out, 0755)) chmod(out, 0755);
  while (*tail == '/') tail++;
  if (!*tail) out[n] = 0;
  else if (strncmp(tail, "hugepages", 9) || tail[9 + strspn(tail + 9, "/")]) return proc_end(-2);
  return proc_end(1);
}

// /sys/devices/system/cpu/{online,possible,present}: what glibc's get_nprocs reads first
int sys_cpu_path(const char *name, char *out) {
  if (strcmp(name, "online") && strcmp(name, "possible") && strcmp(name, "present")) return -2;
  if (!proc_begin(1)) return -2;
  snprintf(out, 4096, "%s/cpu-%s", proc_dir, name);
  int n = 1; size_t l = sizeof n; sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
  char tmp[320];
  FILE *f = open_private(tmp);
  if (!f) return proc_end(-2);
  if (n > 1) fprintf(f, "0-%d\n", n - 1); else fputs("0\n", f);
  return proc_end(publish(f, tmp, out));
}

// /etc/resolv.conf: the Mac's IPv4 name servers (a link-local IPv6 one cannot be reached from here),
// else public ones
int resolv_path(char *out) {
  const char *priv = sys_private_dir();
  if (!priv) return -2;
  snprintf(out, 4096, "%s/resolv.%s", priv, egress_on() ? "egress" : sys_net_closed() ? "closed" : "conf");  // (shared by every container)
  return 0;
}

// written before the sandbox closes /etc off, by the process a container starts with: put in place whole
// (another engine's container may be reading it meanwhile: never missing, never half written)
static void put_file(const char *path, const char *text);
void sys_prepare_resolv(void) {
  char out[4096];
  if (resolv_path(out)) return;
  if (egress_on()) {  // the helper's name server (egress.c)
    put_file(out, "nameserver 10.89.255.253\n");
    return;
  }
  if (sys_net_closed()) {  // no name server is reached: a lookup not in /etc/hosts fails without a long wait
    put_file(out, "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n");
    return;
  }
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
static const char *sys_dirs[] = {"sys", "sys/fs", "sys/fs/inotify", "sys/fs/mqueue", "sys/kernel", "sys/kernel/random", "sys/net", "sys/net/core", "sys/vm", NULL};
static int sys_tree(const char *name, char *out) {
  char p[512], hn[256], dn[256];
  uint64_t ns = uts_namespace();
  for (int k = 0; sys_dirs[k]; k++) { snprintf(p, sizeof p, "%s/%s", proc_dir, sys_dirs[k]); mkdir(p, 0700); }
  sys_hostname(hn, sizeof hn);
  strlcat(hn, "\n", sizeof hn);
  sys_domainname(dn, sizeof dn);
  strlcat(dn, "\n", sizeof dn);
  uint64_t mem = 0;
  size_t ml = sizeof mem;
  sysctlbyname("hw.memsize", &mem, &ml, NULL, 0);
  char tmax[32];
  snprintf(tmax, sizeof tmax, "%llu\n", mem / 131072);  // Linux's: memory over 8 kernel stacks (16 KiB) a thread
  // (pid_max: where the engine's pids wrap, vm/process.c; core_pattern: Linux's default, no core is written; domainname: uname's;
  // pipe-max-size: F_SETPIPE_SZ's limit, sys/dispatch.c; aio-max-nr: vm/aio.c's limit; msg* and sem: SysV IPC's limits, mqueue: POSIX message queues', vm/ipc.c;
  // shm*: vm/shm.c's table and size limit; inotify: vm/inotify.c's queue; tainted: never; random: Linux 5.18's fixed pool, always full; the rest Linux's defaults)
  const char *files[][2] = {{"sys/fs/pipe-max-size", "1048576\n"}, {"sys/fs/aio-max-nr", "65536\n"}, {"sys/fs/pipe-user-pages-soft", "16384\n"}, {"sys/fs/pipe-user-pages-hard", "0\n"},
                            {"sys/fs/protected_hardlinks", "1\n"}, {"sys/fs/protected_symlinks", "1\n"}, {"sys/fs/protected_fifos", "1\n"}, {"sys/fs/protected_regular", "2\n"},
                            {"sys/fs/inotify/max_queued_events", "16384\n"}, {"sys/fs/inotify/max_user_instances", "128\n"}, {"sys/fs/inotify/max_user_watches", "8192\n"},
                            {"sys/kernel/tainted", "0\n"}, {"sys/kernel/shmmni", "4096\n"}, {"sys/kernel/shmmax", "8589934592\n"}, {"sys/kernel/shmall", "8589934592\n"}, {"sys/fs/mqueue/msg_default", "10\n"}, {"sys/fs/mqueue/msg_max", "10\n"},
                            {"sys/fs/mqueue/msgsize_default", "8192\n"}, {"sys/fs/mqueue/msgsize_max", "8192\n"}, {"sys/fs/mqueue/queues_max", "256\n"}, {"sys/kernel/cap_last_cap", "40\n"}, {"sys/kernel/hostname", hn}, {"sys/kernel/ostype", "Linux\n"}, {"sys/kernel/osrelease", DKL_RELEASE "\n"},
                            {"sys/kernel/version", DKL_VERSION "\n"}, {"sys/kernel/pid_max", "4194304\n"},
                            {"sys/kernel/core_pattern", "core\n"}, {"sys/kernel/random/entropy_avail", "256\n"}, {"sys/kernel/random/poolsize", "256\n"}, {"sys/kernel/domainname", dn},
                            {"sys/kernel/msgmax", "8192\n"}, {"sys/kernel/msgmnb", "16384\n"}, {"sys/kernel/msgmni", "32000\n"},
                            {"sys/kernel/sem", "32000\t1024000000\t500\t32000\n"}, {"sys/kernel/threads-max", tmax}, {"sys/net/core/somaxconn", "4096\n"},
                            {"sys/vm/overcommit_memory", "1\n"}};
  for (unsigned k = 0; k < sizeof files / sizeof *files; k++) {
    const char *leaf = !strcmp(files[k][0], "sys/kernel/hostname") ? "hostname" :
                       !strcmp(files[k][0], "sys/kernel/domainname") ? "domainname" : NULL;
    if (ns && leaf) {
      snprintf(p, sizeof p, "%s-threads", proc_dir); mkdir(p, 0700);
      snprintf(p, sizeof p, "%s-threads/uts-%llu-%s", proc_dir, (unsigned long long)ns, leaf);
    } else snprintf(p, sizeof p, "%s/%s", proc_dir, files[k][0]);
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
  if (ns && (!strcmp(n, "sys/kernel/hostname") || !strcmp(n, "sys/kernel/domainname")))
    snprintf(out, 4096, "%s-threads/uts-%llu-%s", proc_dir, (unsigned long long)ns, n + 11);
  else snprintf(out, 4096, "%s/%s", proc_dir, n);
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

static int populate_proc(const char *guest, char *out, int follow) {
  dkl_proc_place[0] = 0;
  // /proc/sys and /proc/net there when /proc is first listed, and below a descriptor of it (the VM's /proc too)
  if (!strcmp(guest, "/proc")) { char t[4096]; sys_tree("sys", t); net_tree("net", t); }
  if (dkl_proc_hook) { int r = dkl_proc_hook(guest, out, follow, proc_dir); if (r != 1) return r; }
  char me[32];
  snprintf(me, sizeof me, "/proc/%d/", getpid());
  const char *rest = !strncmp(guest, "/proc/self/", 11) ? guest + 11 : !strncmp(guest, "/proc/thread-self/", 18) ? guest + 18
                   : !strncmp(guest, me, strlen(me)) ? guest + strlen(me) : NULL;
  if (!strcmp(guest, "/proc/self") || !strcmp(guest, "/proc") || !strcmp(guest, "/proc/thread-self")) {  // directories
    strlcpy(out, proc_dir, 4096);
    return 0;
  }
  if (rest && !strncmp(rest, "fd/", 3)) { snprintf(out, 4096, "/dev/fd/%s", rest + 3); return 0; }
  if (rest && !strcmp(rest, "exe")) return resolve_at(root, dkl_exe_guest, out, 1, 0);  // the running program
  if (rest && !strcmp(rest, "root")) { strlcpy(out, root, 4096); return 0; }
  if (rest && !strcmp(rest, "cwd")) { if (!getcwd(out, 4096)) return -2; return 0; }
  if (rest && !strcmp(rest, "fd")) { strlcpy(out, "/dev/fd", 4096); return 0; }
  const char *name = rest ? rest : guest + 6;
  if (!rest && (!strcmp(name, "sys") || !strncmp(name, "sys/", 4))) return sys_tree(name, out);
  if (!rest && (!strcmp(name, "net") || !strncmp(name, "net/", 4))) return net_tree(name, out);
  char flat[256];
  snprintf(flat, sizeof flat, "%s%s", rest ? "self-" : "", name);
  for (char *p = flat; *p; p++) if (*p == '/') *p = '_';
  snprintf(out, 4096, "%s/%s", proc_dir, flat);
  FILE *f = NULL;
  char tmp[320];
  #define OPEN() (f = open_private(tmp))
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
    // (an x86-64 program's: the CPU FEX shows it, each processor a core of one package)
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
  } else if (!rest && !strcmp(name, "filesystems")) {  // (those a container here has mounted, all without a device)
    if (OPEN()) fputs("nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\nnodev\tmqueue\nnodev\tdevpts\nnodev\toverlay\n", f);
  } else if (!rest && !strcmp(name, "cgroups")) {  // (hierarchy 0: every controller is cgroup v2's)
    if (OPEN()) fputs("#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpuset\t0\t1\t1\ncpu\t0\t1\t1\ncpuacct\t0\t1\t1\nmemory\t0\t1\t1\npids\t0\t1\t1\n", f);
  } else if (!rest && !strcmp(name, "version")) {
    if (OPEN()) fputs("Linux version 6.8.0-dockless (dockless) #1 SMP\n", f);
  } else if (rest && (!strcmp(name, "cgroup") || !strcmp(name, "mountinfo") || !strcmp(name, "mounts")) ) {
    if (OPEN()) { if (name[0] == 'c') fputs("0::/\n", f); else sys_mounts_print(f, !strcmp(name, "mountinfo")); }
  } else if (!rest && !strcmp(name, "mounts")) {
    if (OPEN()) sys_mounts_print(f, 0);
  }
  #undef OPEN
  return f ? publish(f, tmp, out) : -2;
}

// a path below /proc without its doubled slashes and its "." names, one at the end left as a slash (a directory
// asked for), and /proc/ itself as /proc: 0, or -1 for one too long
int proc_plain(const char *guest, char out[4096]) {
  size_t o = 0;
  for (const char *g = guest; *g;) {
    while (g[0] == '/' && (g[1] == '/' || (g[1] == '.' && (g[2] == '/' || !g[2])))) g += g[1] == '/' ? 1 : 2;
    if (o + 2 > 4096) return -1;
    out[o++] = *g ? *g++ : '/';
  }
  out[o] = 0;
  return 0;
}

int proc_path(const char *guest, char *out, int follow) {
  char plain[4096];
  struct stat st;
  if (proc_plain(guest, plain)) return -36;
  size_t l = strlen(plain);
  int slash = l > 1 && plain[l - 1] == '/';  // (a directory asked for: what a link names, and no file)
  if (slash) plain[l - 1] = 0;
  if (!proc_begin(1)) return -2;
  int r = proc_end(populate_proc(plain, out, follow || slash));
  return !r && slash && !stat(out, &st) && S_ISREG(st.st_mode) ? -20 : r;
}
// a path of /proc's up to its first "..", gone up from there: out the path that is left to look up, 1; 0 with no ".."
// or one after a link out of /proc (cwd, root, a descriptor), where the names do not say what is above; or -errno
int proc_up(const char *guest, char *out) {
  const char *up = guest;
  while ((up = strstr(up, "/..")) && up[3] && up[3] != '/') up += 3;
  if (!up) return 0;
  char host[4096];
  struct stat st;
  snprintf(host, sizeof host, "%.*s", (int)(up - guest), guest);
  if (proc_plain(host, out)) return -36;
  size_t l = strlen(out);
  while (l > 1 && out[l - 1] == '/') out[--l] = 0;
  char *last = strrchr(out, '/');
  if (!strcmp(last, "/cwd") || !strcmp(last, "/root") || (last - out > 3 && !strncmp(last - 3, "/fd", 3))) return 0;
  int r = proc_path(out, host, 1);
  if (r) return r;
  if (stat(host, &st) || !S_ISDIR(st.st_mode)) return -20;
  l = (size_t)(last - out);
  return snprintf(last, 4096 - l, "%s", up[3] ? up + 3 : "/") >= (int)(4096 - l) ? -36 : 1;
}

// A bind mount or volume: the guest path G is the host path S (a directory or a single file). Paths
// resolve inside root until they reach root+G, and continue in S from there.

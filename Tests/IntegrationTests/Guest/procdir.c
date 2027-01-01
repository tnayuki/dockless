// /proc by its other names (/proc/, /proc/., from a working directory in it), and the order it lists: what is
// no process first, then the processes by number, as a process's descriptors are
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x1000
#endif
static uint64_t statx_mount_id(const struct statx *x) {
  uint64_t id;
  memcpy(&id, (const char *)x + 144, sizeof id);  // the Linux ABI, including older libc headers
  return id;
}

static const char *e(long r) { return r >= 0 ? "ok" : errno == ENOENT ? "ENOENT" : errno == ENOTDIR ? "ENOTDIR" : strerror(errno); }
// d's numbers: how many (cap: at most), whether they rise, whether a name comes after them, whether mine is there
static void list(const char *d, int mine) {
  DIR *p = opendir(d);
  if (!p) { printf(" %s=%s", d, e(-1)); return; }
  int n = 0, rise = 1, late = 0, last = -1, found = 0, dots = 0;
  for (int round = 0; round < 2; round++) {  // (again after a rewind)
    n = 0; last = -1; dots = 0;
    for (struct dirent *x; (x = readdir(p));) {
      if (x->d_name[0] == '.') { dots++; continue; }
      if (!isdigit((unsigned char)x->d_name[0])) { late |= n > 0; continue; }
      int v = atoi(x->d_name);
      rise &= v > last;
      last = v;
      found |= v == mine;
      n++;
    }
    rewinddir(p);
  }
  closedir(p);
  printf(" %s=%d%d%d%d%d", d, n > 0, rise, !late, found, dots);
}

// A walk of one filesystem stops at /proc. A link followed out of it names the target's filesystem.
static int proc_device(void) {
  struct stat root, proc, s;
  struct statx x;
  if (stat("/", &root) || stat("/proc", &proc) || proc.st_dev == root.st_dev) return 1;
  if (lstat("/proc/self", &s) || s.st_dev != proc.st_dev || stat("/proc/self", &s) || s.st_dev != proc.st_dev) return 2;
  if (stat("/proc/self/root", &s) || s.st_dev != root.st_dev) return 3;
  int d = open("/proc", O_DIRECTORY | O_RDONLY);
  if (d < 0 || fstat(d, &s) || s.st_dev != proc.st_dev) return 4;
  int f = openat(d, "uptime", O_RDONLY);
  if (f < 0 || fstatat(d, "uptime", &s, 0) || s.st_dev != proc.st_dev || fstat(f, &s) || s.st_dev != proc.st_dev) return 5;
  char via[64];
  snprintf(via, sizeof via, "/proc/self/fd/%d", f);
  if (stat(via, &s) || s.st_dev != proc.st_dev) return 6;
  if (statx(d, "self/status", 0, STATX_BASIC_STATS, &x) || makedev(x.stx_dev_major, x.stx_dev_minor) != proc.st_dev) return 7;
  if (statx(f, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &x) || makedev(x.stx_dev_major, x.stx_dev_minor) != proc.st_dev) return 8;
  close(f);
  close(d);
  return 0;
}

// The root has PROC_ROOT_INO (1) on Linux, also when reached by an open directory descriptor.
static int proc_inode(void) {
  struct stat s;
  struct statx x;
  if (stat("/proc", &s) || s.st_ino != 1) return 1;
  if (statx(AT_FDCWD, "/proc", 0, STATX_INO | STATX_MNT_ID, &x) ||
      (x.stx_mask & (STATX_INO | STATX_MNT_ID)) != (STATX_INO | STATX_MNT_ID) || x.stx_ino != 1) return 2;
  uint64_t mount_id = statx_mount_id(&x);
  int fd = open("/proc", O_PATH | O_DIRECTORY);
  if (fd < 0 || fstat(fd, &s) || s.st_ino != 1) return 3;
  if (statx(fd, "", AT_EMPTY_PATH, STATX_INO | STATX_MNT_ID, &x) ||
      (x.stx_mask & (STATX_INO | STATX_MNT_ID)) != (STATX_INO | STATX_MNT_ID) || x.stx_ino != 1 || statx_mount_id(&x) != mount_id) return 4;
  char info[64];
  snprintf(info, sizeof info, "/proc/self/fdinfo/%d", fd);
  FILE *fp = fopen(info, "r");
  uint64_t id = 0;
  if (!fp) return 9;
  char line[256];
  while (fgets(line, sizeof line, fp)) if (!strncmp(line, "mnt_id:", 7)) id = strtoull(line + 7, NULL, 10);
  fclose(fp);
  if (id != mount_id) return 10;
  char via[64];
  snprintf(via, sizeof via, "/proc/self/fd/%d", fd);
  if (stat(via, &s) || s.st_ino != 1) return 5;
  close(fd);
  DIR *d = opendir("/proc");
  if (!d) return 6;
  int dots = 0;
  for (struct dirent *e; (e = readdir(d));) {
    if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) continue;
    if (e->d_ino != 1) { closedir(d); return 7; }
    dots++;
  }
  closedir(d);
  return dots == 2 ? 0 : 8;
}

// /proc's type, by path and by descriptor, as systemd asks for it (an O_PATH one); a link out of it the target's
static int proc_type(void) {
  struct statfs s;
  if (statfs("/", &s) || s.f_type == 0x9fa0) return 1;
  const char *in[] = {"/proc", "/proc/", "/proc/self", "/proc/self/status", "/proc/sys/kernel"};
  for (int k = 0; k < 5; k++) {
    if (statfs(in[k], &s) || s.f_type != 0x9fa0 || s.f_blocks || s.f_namelen != 255 || s.f_bsize != 4096) return 2 + k;
    for (int path = 0; path < 2; path++) {
      int d = open(in[k], O_RDONLY | (path ? O_PATH : 0));
      if (d < 0 || fstatfs(d, &s) || s.f_type != 0x9fa0) return 10 + k * 2 + path;
      close(d);
    }
  }
  return statfs("/proc/self/root", &s) || s.f_type == 0x9fa0 ? 7 : 0;
}

static int virtual_names(void) {
  DIR *p = opendir("/proc");
  if (!p) return 1;
  int seen = 0;
  for (struct dirent *x; (x = readdir(p));) {
    if (!strcmp(x->d_name, "cpuinfo") && x->d_type == DT_REG) seen |= 1;
    if (!strcmp(x->d_name, "self") && x->d_type == DT_LNK) seen |= 2;
    if (!strcmp(x->d_name, "thread-self") && x->d_type == DT_LNK) seen |= 4;
    if (!strcmp(x->d_name, "sys") && x->d_type == DT_DIR) seen |= 8;
  }
  closedir(p);
  if (seen != 15) return 2;
  char want[64], link[64], cwd[4096];
  int len = snprintf(want, sizeof want, "%d", getpid());
  if (readlink("/proc/self", link, sizeof link) != len || memcmp(want, link, len)) return 3;
  len = snprintf(want, sizeof want, "%d/task/%ld", getpid(), syscall(SYS_gettid));
  if (readlink("/proc/thread-self", link, sizeof link) != len || memcmp(want, link, len)) return 4;
  struct stat root, st;
  if (!getcwd(cwd, sizeof cwd) || stat("/", &root) || chdir("/tmp")) return 5;
  for (int k = 0; k < 3; k++) {
    snprintf(want, sizeof want, "/proc/%d/%s/..", getpid(), k == 2 ? "././/cwd" : k ? "cwd" : "root");
    if (stat(want, &st) || root.st_dev != st.st_dev || root.st_ino != st.st_ino) return 6 + k;
  }
  return chdir(cwd) ? 9 : 0;
}

int main(void) {
  int failure = virtual_names();
  if (failure) { fprintf(stderr, "virtual names failed at %d\n", failure); return 1; }
  failure = proc_device();
  if (failure) { fprintf(stderr, "proc device failed at %d\n", failure); return 1; }
  failure = proc_inode();
  if (failure) { fprintf(stderr, "proc inode failed at %d\n", failure); return 1; }
  failure = proc_type();
  if (failure) { fprintf(stderr, "proc type failed at %d\n", failure); return 1; }
  pid_t kids[12];
  setvbuf(stdout, NULL, _IONBF, 0);
  for (int k = 0; k < 12; k++) if (!(kids[k] = fork())) { pause(); _exit(0); }
  int last = kids[11];
  printf("names"); list("/proc", last); list("/proc/", last); list("/proc/.", last); list("/proc//", last); list("/proc/./", last);
  char cwd[256], link[256] = "";
  printf("\nfrom /proc %s", e(chdir("/proc"))); list(".", last); list("./", last); list("./.", last);
  char dir[64], own[64];
  snprintf(dir, sizeof dir, "./%d", last);
  struct stat a, b;
  printf(" child %s stat %s", e(stat(dir, &a)), e(open("self/./stat", O_RDONLY)));
  snprintf(own, sizeof own, "/proc/%d/.", last);
  printf(" same %d", !stat(own, &b) && a.st_ino == b.st_ino);
  syscall(SYS_getcwd, cwd, sizeof cwd);
  readlink("/proc/self/cwd", link, sizeof link - 1);
  printf(" cwd %s %s", cwd, link);
  printf(" above %s %s", e(access("../proc/uptime", R_OK)), e(access("1/../uptime", R_OK)));
  struct stat top, up[5];
  stat("/", &top);
  const char *const ups[5] = {"..", "../", "1/../..", "/proc/..", "/proc/self/fd/../../.."};
  printf(" top ");
  for (int k = 0; k < 5; k++) printf("%d", !stat(ups[k], &up[k]) && up[k].st_ino == top.st_ino && up[k].st_dev == top.st_dev);
  printf(" %s %s", e(access("../names.db", F_OK)), e(access("../proc/self/../nothing", F_OK)));
  int d = open(".", O_RDONLY | O_DIRECTORY);
  printf(" at %s %s", e(openat(d, "self/stat", O_RDONLY)), e(faccessat(d, "./uptime", R_OK, 0)));
  for (int k = 0; k < 20; k++) dup(0);
  printf("\nown %s", e(chdir("/proc/self/fd"))); list(".", 20); list("/proc/self/fd/", 20); list("/proc/self/fd/.", 20);
  printf(" stat %s", e(chdir("/proc/self/.")));
  printf(" %s %s\n", e(access("stat", R_OK)), e(access("./stat", R_OK)));
  printf("files %s", e(open("/proc/self/stat/", O_RDONLY)));
  printf(" %s", e(open("/proc/self/stat/.", O_RDONLY)));
  printf(" %s", e(open("/proc/uptime/.", O_RDONLY)));
  printf(" %s", e(open("/proc/999999/.", O_RDONLY)));
  printf(" %s", e(open("/proc/./uptime", O_RDONLY)));
  printf(" %s", e(open("/proc//self//stat", O_RDONLY)));
  printf(" up %s\n", e(access("/proc/../proc/self/../uptime", R_OK)));
  for (int k = 0; k < 12; k++) { kill(kids[k], 9); waitpid(kids[k], NULL, 0); }
  return 0;
}

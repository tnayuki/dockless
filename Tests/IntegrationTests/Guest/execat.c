// execat: execve and execveat, on the Alpine root (its /bin/sh a link to busybox), each in a child
// that says how it went: AT_SYMLINK_NOFOLLOW of a link is ELOOP; AT_EMPTY_PATH runs the open file; a
// script by a close-on-exec descriptor is ENOENT, as its interpreter cannot open it; names below a
// directory descriptor, and /proc/self/exe for them the file's own path; a null pathname, argv nowhere,
// EFAULT; argv past what a stack takes, E2BIG.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void script(const char *path, const char *body) {
  int s = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (s < 0 || write(s, body, strlen(body)) != (ssize_t)strlen(body)) _exit(1);
  close(s);
}

static int child(const char *what, int dirfd, const char *path, int flags) {
  pid_t p = fork();
  if (!p) {
    char *argv[] = {"busybox", "true", 0}, *envp[] = {0};
    syscall(SYS_execveat, dirfd, path, argv, envp, flags);
    _exit(errno == ELOOP ? 40 : errno == ENOENT ? 2 : errno == ENOTDIR ? 20 : 1);
  }
  int st;
  waitpid(p, &st, 0);
  int x = WEXITSTATUS(st);
  printf("%s %s\n", what, x == 0 ? "ran" : x == 40 ? "ELOOP" : x == 2 ? "ENOENT" : x == 20 ? "ENOTDIR" : "failed");
  return 0;
}

// the program by descriptor or below one, its /proc/self/exe read back by itself (busybox readlink)
static void exe(const char *what, int dirfd, const char *path, int flags) {
  printf("%s ", what);
  fflush(stdout);
  pid_t p = fork();
  if (!p) {
    char *argv[] = {"busybox", "readlink", "/proc/self/exe", 0}, *envp[] = {0};
    syscall(SYS_execveat, dirfd, path, argv, envp, flags);
    _exit(1);
  }
  waitpid(p, 0, 0);
}

// A sealed memfd executable may be entered via procfs or execveat (both use an open writable
// descriptor). It is still the current executable after close-on-exec removes that descriptor.
static int memfd_child(void) {
  int fd = open("/proc/self/exe", O_RDONLY);
  char magic[4];
  int seals = fcntl(fd, F_GET_SEALS);
  return fd < 0 || read(fd, magic, 4) != 4 || memcmp(magic, "\177ELF", 4) ||
    seals != (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE);
}
static int memfd_run(void) {
  int src = open("/proc/self/exe", O_RDONLY), m = memfd_create("sealed-exec", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (src < 0 || m < 0) return 1;
  char buf[8192];
  ssize_t n;
  while ((n = read(src, buf, sizeof buf)) > 0) if (write(m, buf, n) != n) return 2;
  close(src);
  if (n < 0 || fcntl(m, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)) return 3;
  char path[64];
  snprintf(path, sizeof path, "/proc/self/fd/%d", m);
  for (int byfd = 0; byfd < 2; byfd++) {
    pid_t p = fork();
    if (!p) {
      char *argv[] = {"sealed-exec", "memfd-child", 0}, *envp[] = {0};
      if (byfd) syscall(SYS_execveat, m, "", argv, envp, AT_EMPTY_PATH);
      else execve(path, argv, envp);
      _exit(99);
    }
    int status;
    if (p < 0 || waitpid(p, &status, 0) != p || status != 0) return 4 + byfd;
  }
  close(m);
  return 0;
}

int main(int argc, char **argv0) {
  if (argc > 1 && !strcmp(argv0[1], "memfd-child")) return memfd_child();
  int failure = memfd_run();
  if (failure) { fprintf(stderr, "sealed exec failed at %d\n", failure); return 1; }
  child("nofollow", AT_FDCWD, "/bin/sh", AT_SYMLINK_NOFOLLOW);
  child("follow", AT_FDCWD, "/bin/sh", 0);
  int fd = open("/bin/busybox", O_RDONLY | O_CLOEXEC);
  child("emptypath", fd, "", AT_EMPTY_PATH);
  // a script by descriptor: its interpreter opens /dev/fd/N, so not one closed on exec (ENOENT)
  int s = open("/tmp/execat.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (write(s, "#!/bin/sh\nexit 0\n", 18) != 18) return 1;
  close(s);
  int sc = open("/tmp/execat.sh", O_RDONLY | O_CLOEXEC), so = open("/tmp/execat.sh", O_RDONLY);
  child("script cloexec", sc, "", AT_EMPTY_PATH);
  child("script open", so, "", AT_EMPTY_PATH);
  // the image's own script (layered: no host fd behind it), its interpreter opening /dev/fd/N
  int img = open("/sbin/ldconfig", O_RDONLY);
  child("image script", img, "", AT_EMPTY_PATH);
  // a name below a directory descriptor (/dev/fd/N/name to the interpreter, so a close-on-exec one is
  // ENOENT for a script, not for a program); a descriptor not a directory's is ENOTDIR
  int tmp = open("/tmp", O_RDONLY | O_DIRECTORY), tmpc = open("/tmp", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  int bin = open("/bin", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  child("dir script", tmp, "execat.sh", 0);
  child("dir script cloexec", tmpc, "execat.sh", 0);
  child("dir program cloexec", bin, "busybox", 0);
  child("file as dir", so, "execat.sh", 0);
  // a directory of the container's own, held, renamed, another put at its place: the names are looked
  // up in the one held (its scripts exit 0, the other's 7), links in it too, as Linux looks them up
  if (system("rm -rf /tmp/ad /tmp/ad2")) return 1;  // (an unpacked root keeps a run's before)
  mkdir("/tmp/ad", 0755); mkdir("/tmp/ad/sub", 0755);
  script("/tmp/ad/s.sh", "#!/bin/sh\nexit 0\n");
  script("/tmp/ad/sub/s.sh", "#!/bin/sh\nexit 0\n");
  symlink("s.sh", "/tmp/ad/ln");
  int ad = open("/tmp/ad", O_RDONLY | O_DIRECTORY);
  rename("/tmp/ad", "/tmp/ad2");
  mkdir("/tmp/ad", 0755); mkdir("/tmp/ad/sub", 0755);
  script("/tmp/ad/s.sh", "#!/bin/sh\nexit 7\n");
  script("/tmp/ad/sub/s.sh", "#!/bin/sh\nexit 7\n");
  child("held dir", ad, "s.sh", 0);
  child("held dir below", ad, "sub/s.sh", 0);
  child("held dir link", ad, "ln", 0);
  child("held dir nofollow", ad, "ln", AT_SYMLINK_NOFOLLOW);
  child("held dir missing", ad, "none", 0);
  if (system("rm -rf /tmp/ad /tmp/ad2")) return 1;  // (an unpacked root kept as it was)
  // a program by a descriptor open for writing: ETXTBSY
  int rw = open("/tmp/execat.sh", O_RDWR | O_CLOEXEC);
  pid_t q = fork();
  if (!q) {
    char *argv[] = {"x", 0}, *envp[] = {0};
    syscall(SYS_execveat, rw, "", argv, envp, AT_EMPTY_PATH);
    _exit(errno == ETXTBSY ? 26 : 1);
  }
  int qs;
  waitpid(q, &qs, 0);
  printf("writable %s\n", WEXITSTATUS(qs) == 26 ? "ETXTBSY" : "other");
  // below the root's descriptor: /etc/..., not //etc/...; a program too
  int rootfd = open("/", O_RDONLY | O_DIRECTORY);
  char below_root[64];
  snprintf(below_root, sizeof below_root, "/proc/self/fd/%d/etc/alpine-release", rootfd);
  printf("below root %s\n", access(below_root, R_OK) ? strerror(errno) : "ok");
  child("root program", rootfd, "bin/busybox", 0);
  exe("exe by fd", fd, "", AT_EMPTY_PATH);
  exe("exe below dir", bin, "busybox", 0);
  char *argv[] = {"x", 0}, *envp[] = {0};
  long r = syscall(SYS_execveat, AT_FDCWD, (char *)0, argv, envp, 0);
  printf("nullpath %s\n", r < 0 && errno == EFAULT ? "EFAULT" : "other");
  // argv and envp read as guest memory: a vector or a string nowhere is EFAULT, not the engine's fault
  char *bad[] = {"x", (char *)8, 0};
  long r1 = syscall(SYS_execveat, AT_FDCWD, "/bin/busybox", (char **)8, envp, 0);
  int e1 = errno;
  long r2 = syscall(SYS_execve, "/bin/busybox", bad, envp);
  int e2 = errno;
  printf("badargv %s\n", r1 < 0 && e1 == EFAULT && r2 < 0 && e2 == EFAULT ? "EFAULT" : "other");
  // one 4 KB string 100000 times: past what a new stack takes, E2BIG before it is all copied
  static char big[4096];
  memset(big, 'a', sizeof big - 1);
  static char *many[100001];
  for (int i = 0; i < 100000; i++) many[i] = big;
  long r3 = syscall(SYS_execve, "/bin/busybox", many, envp);
  printf("bigargv %s\n", r3 < 0 && errno == E2BIG ? "E2BIG" : "other");
  // a name below a descriptor of a file, not a directory: ENOTDIR, not the file's sibling
  char below[64];
  snprintf(below, sizeof below, "/proc/self/fd/%d/../busybox", so);
  printf("below file %s\n", open(below, O_RDONLY) < 0 && errno == ENOTDIR ? "ENOTDIR" : "other");
  return 0;
}

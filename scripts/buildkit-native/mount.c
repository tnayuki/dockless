// Guest syscall checks independent of BuildKit. Use a disposable working directory in a container.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "line %d, %s: %s\n", __LINE__, #test, strerror(errno)); exit(1); } } while (0)
#define ERROR(call, code) do { errno = 0; CHECK((call) == -1 && errno == (code)); } while (0)

static void create(const char *name) {
  int fd = open(name, O_CREAT | O_WRONLY | O_EXCL, 0600);
  CHECK(fd >= 0);
  CHECK(write(fd, "ok", 2) == 2 && !close(fd));
}
static void read_ok(const char *name) {
  char b[2];
  int fd = open(name, O_RDONLY);
  CHECK(fd >= 0);
  CHECK(read(fd, b, sizeof b) == 2 && !memcmp(b, "ok", 2) && !close(fd));
}
static void pivot(int stack) {
  CHECK(!unshare(CLONE_NEWNS));
  CHECK(!mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL));
  CHECK(!mount("root", "root", NULL, MS_BIND, NULL));
  int old = open("/", O_DIRECTORY | O_RDONLY);
  CHECK(old >= 0 && !chdir("root"));
  CHECK(!syscall(SYS_pivot_root, ".", stack ? "." : "old"));
  if (stack) {
    CHECK(!fchdir(old));
    CHECK(!mount(NULL, ".", NULL, MS_SLAVE | MS_REC, NULL));
    CHECK(!umount2(".", MNT_DETACH));
  } else CHECK(!umount2("/old", MNT_DETACH));
  close(old);
  CHECK(!chdir("/"));
  read_ok("/proof");
  read_ok("../../proof");
  ERROR(access("/bin/sh", F_OK), ENOENT);
  _exit(0);
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "denied")) {
    ERROR(mount("tmpfs", "/tmp", "tmpfs", 0, NULL), EPERM);
    ERROR(umount2("/", MNT_DETACH), EPERM);
    ERROR(syscall(SYS_pivot_root, "/", "/"), EPERM);
    return 0;
  }
  char dir[] = "/tmp/mount-test-XXXXXX";
  CHECK(mkdtemp(dir) && !chdir(dir));
  CHECK(!mkdir("src", 0755) && !mkdir("mnt", 0755) && !mkdir("sub", 0755));
  CHECK(!mkdir("src/sub", 0755) && !mkdir("root", 0755) && !mkdir("root/old", 0755));
  create("src/file"); create("mnt/hidden"); create("root/proof");
  CHECK(!symlink("file", "src/link") && !symlink("mnt", "alias"));
  CHECK(!mount("src", "mnt", NULL, MS_BIND | MS_REC, NULL));
  read_ok("mnt/file"); read_ok("alias/link");
  ERROR(access("mnt/hidden", F_OK), ENOENT);
  int d = open("mnt", O_RDONLY | O_DIRECTORY);
  CHECK(d >= 0);
  int writer = openat(d, "file", O_RDWR);
  CHECK(writer >= 0);
  ERROR(mount(NULL, "mnt", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL), EBUSY);
  CHECK(!close(writer));
  CHECK(!mount(NULL, "mnt", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL));
  ERROR(fchmod(d, 0700), EROFS);
  ERROR(open("mnt/file", O_WRONLY), EROFS);
  ERROR(open("alias/link", O_TRUNC | O_RDWR), EROFS);
  ERROR(openat(d, "file", O_RDWR), EROFS);
  struct open_how how = { .flags = O_WRONLY, .resolve = RESOLVE_BENEATH };
  ERROR(syscall(SYS_openat2, d, "file", &how, sizeof how), EROFS);
  how = (struct open_how){ .resolve = RESOLVE_NO_XDEV };
  ERROR(syscall(SYS_openat2, AT_FDCWD, "mnt/file", &how, sizeof how), EXDEV);
  ERROR(unlinkat(d, "file", 0), EROFS);
  ERROR(rename("src/file", "mnt/moved"), EXDEV);
  ERROR(rmdir("mnt"), EBUSY);
  CHECK(!fchdir(d));
  char cwd[4096];
  CHECK(getcwd(cwd, sizeof cwd) && !strcmp(cwd + strlen(dir), "/mnt"));
  ERROR(open("link", O_WRONLY), EROFS);
  CHECK(!chdir("..") && !close(d));
  create("src/other");
  read_ok("mnt/other");
  CHECK(!rename("src", "renamed") && !mkdir("src", 0755));
  read_ok("mnt/file");
  CHECK(!rmdir("src") && !rename("renamed", "src"));
  CHECK(!mount("tmpfs", "mnt/sub", "tmpfs", MS_NOSUID, "mode=755,size=4k"));
  create("mnt/sub/b");
  struct statfs fs;
  CHECK(!statfs("mnt/sub", &fs) && fs.f_type == 0x01021994 && fs.f_blocks == 1);
  int fd = open("mnt/sub/b", O_WRONLY);
  CHECK(fd >= 0);
  ERROR(ftruncate(fd, 4097), ENOSPC);
  close(fd);
  fd = open("mnt/sub", O_TMPFILE | O_RDWR, 0600);
  CHECK(fd >= 0);
  CHECK(write(fd, "ok", 2) == 2);
  ERROR(linkat(fd, "", AT_FDCWD, "foreign", AT_EMPTY_PATH), EXDEV);
  CHECK(!linkat(fd, "", AT_FDCWD, "mnt/sub/named", AT_EMPTY_PATH));
  CHECK(!close(fd));
  read_ok("mnt/sub/named");
  fd = open("mnt/sub", O_TMPFILE | O_RDWR, 0600);
  CHECK(fd >= 0);
  char procfile[64];
  snprintf(procfile, sizeof procfile, "/proc/self/fd/%d", fd);
  CHECK(!linkat(AT_FDCWD, procfile, AT_FDCWD, "mnt/sub/by-proc", AT_SYMLINK_FOLLOW));
  CHECK(!close(fd));
  ERROR(umount("mnt"), EBUSY);
  CHECK(!mount("mnt", "sub", NULL, MS_BIND | MS_REC, NULL));
  read_ok("sub/sub/b");
  CHECK(!umount2("mnt", MNT_DETACH));
  read_ok("mnt/hidden"); read_ok("sub/sub/b");
  CHECK(!mkdir("moved", 0755));
  d = open("sub/sub/b", O_RDONLY);
  CHECK(d >= 0);
  CHECK(!chdir("sub/sub"));
  CHECK(!mount("../../sub", "../../moved", NULL, MS_MOVE, NULL));
  CHECK(getcwd(cwd, sizeof cwd) && !strcmp(cwd + strlen(dir), "/moved/sub"));
  read_ok("b");
  CHECK(!chdir("../.."));
  read_ok("moved/sub/b");
  char link[64], place[4096];
  snprintf(link, sizeof link, "/proc/self/fd/%d", d);
  ssize_t length = readlink(link, place, sizeof place - 1);
  CHECK(length > 0);
  place[length] = 0;
  CHECK(!strncmp(place, dir, strlen(dir)) && !strcmp(place + strlen(dir), "/moved/sub/b"));
  read_ok(link);
  CHECK(!mount("tmpfs", "moved/sub", "tmpfs", 0, NULL));
  ERROR(access("moved/sub/b", F_OK), ENOENT);
  read_ok(link);
  CHECK(!umount("moved/sub"));
  ERROR(umount("moved/sub"), EBUSY);
  CHECK(!mount(NULL, "moved/sub", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
  ERROR(fchmod(d, 0600), EROFS);
  CHECK(!close(d));
  CHECK(!umount2("moved", MNT_DETACH));
  ERROR(umount("sub"), EINVAL);
  // A shared page cache may be common to two binds. A writable mapping pins its own mount.
  CHECK(!mount("src", "sub", NULL, MS_BIND, NULL));
  CHECK(!mount("src", "mnt", NULL, MS_BIND, NULL));
  int left = open("sub/file", O_RDWR), right = open("mnt/file", O_RDWR);
  CHECK(left >= 0 && right >= 0);
  void *a = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, left, 0);
  void *b = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, right, 0);
  CHECK(a != MAP_FAILED && b != MAP_FAILED && !close(left) && !close(right));
  CHECK(!mprotect(b, 4096, PROT_READ));
  ERROR(mount(NULL, "mnt", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL), EBUSY);
  CHECK(!munmap(b, 16384));
  CHECK(!mount(NULL, "mnt", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
  CHECK(!munmap(a, 16384));
  CHECK(!umount("sub") && !umount("mnt"));
  create("executable");
  CHECK(!mount("/bin/sh", "executable", NULL, MS_BIND, NULL));
  CHECK(!mount(NULL, "executable", NULL, MS_REMOUNT | MS_BIND | MS_NOEXEC | MS_NOSUID, NULL));
  int shell = open("executable", O_RDONLY);
  CHECK(shell >= 0);
  char *args[] = { "sh", "-c", "exit 97", NULL };
  ERROR(syscall(SYS_execveat, shell, "", args, NULL, AT_EMPTY_PATH), EACCES);
  CHECK(mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, shell, 0) == MAP_FAILED && errno == EPERM);
  for (int i = 0; i < 2; i++) {
    void *p = mmap(NULL, 8192, PROT_READ, i ? MAP_SHARED : MAP_PRIVATE, shell, 0);
    CHECK(p != MAP_FAILED);
    ERROR(mprotect(p, 4096, PROT_READ | PROT_EXEC), EACCES);
    void *to = mmap(NULL, 8192, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    CHECK(to != MAP_FAILED);
    CHECK(mremap(p, 8192, 8192, MREMAP_MAYMOVE | MREMAP_FIXED, to) == to);
    ERROR(mprotect(to, 8192, PROT_EXEC), EACCES);
    CHECK(!munmap(to, 8192));
  }
  CHECK(!close(shell) && !umount("executable"));
  for (int i = 0; i < 2; i++) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) pivot(i);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    read_ok("root/proof");
  }
  puts("bind mounts, read-only views, tmpfs, recursive detach and pivot_root passed");
  return 0;
}

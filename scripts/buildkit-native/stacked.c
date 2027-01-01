// Stacked guest overlays, hardlink indexing, redirected directories and data-only layers.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "line %d, %s: %s\n", __LINE__, #test, strerror(errno)); exit(1); } } while (0)
#define ERROR(call, code) do { errno = 0; CHECK((call) == -1 && errno == (code)); } while (0)

static void dir(const char *path) { CHECK(!mkdir(path, 0755)); }
static void file(const char *path, const char *content) {
  int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  CHECK(fd >= 0);
  CHECK(write(fd, content, strlen(content)) == (ssize_t)strlen(content) && !close(fd));
}
static void read_is(const char *path, const char *want) {
  char got[64];
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0);
  ssize_t n = read(fd, got, sizeof got);
  CHECK(n == (ssize_t)strlen(want) && !memcmp(got, want, strlen(want)));
  CHECK(!close(fd));
}
static int listed(const char *path, const char *want) {
  DIR *d = opendir(path);
  CHECK(d != NULL);
  int found = 0;
  struct dirent *entry;
  errno = 0;
  while ((entry = readdir(d))) if (!strcmp(entry->d_name, want)) found++;
  CHECK(!errno && !closedir(d));
  return found;
}

static void nested(void) {
  dir("lo"); dir("u1"); dir("w1"); dir("m1"); dir("u2"); dir("w2"); dir("m2");
  dir("lo/a"); file("lo/a/base", "bottom"); file("lo/a/gone", "hidden");
  CHECK(!mount("overlay", "m1", "overlay", 0, "lowerdir=lo,upperdir=u1,workdir=w1"));
  file("m1/a/inner", "middle");
  file("lo/a/escaped", "");
  CHECK(!setxattr("lo/a/escaped", "trusted.overlay.overlay.whiteout", "", 0, 0));
  read_is("m1/a/escaped", "");
  CHECK(!unlink("m1/a/gone"));
  CHECK(!mount("overlay", "m2", "overlay", 0, "lowerdir=m1,upperdir=u2,workdir=w2"));
  read_is("m2/a/base", "bottom"); read_is("m2/a/inner", "middle");
  ERROR(access("m2/a/escaped", F_OK), ENOENT);
  CHECK(!listed("m2/a/", "escaped"));
  CHECK(!chmod("m1/a/escaped", 0600));
  ERROR(access("m2/a/escaped", F_OK), ENOENT);
  ERROR(access("m2/a/gone", F_OK), ENOENT);
  CHECK(listed("m2/a", "base") == 1 && listed("m2/a", "inner") == 1 && !listed("m2/a", "gone"));
  file("m2/a/base", "top");
  read_is("m1/a/base", "bottom"); read_is("lo/a/base", "bottom");
  read_is("u2/a/base", "top");
  CHECK(!unlink("m2/a/inner"));
  read_is("m1/a/inner", "middle");
  ERROR(access("m2/a/inner", F_OK), ENOENT);
  file("m1/a/late", "later");
  read_is("m2/a/late", "later");
  dir("m3"); dir("extra"); file("extra/extra", "extra");
  dir("lo/conflict"); dir("conflict-work");
  ERROR(mount("overlay", "m3", "overlay", 0, "lowerdir=m1,upperdir=lo/conflict,workdir=conflict-work"), EINVAL);
  CHECK(!mount("overlay", "m3", "overlay", MS_RDONLY, "lowerdir=m2/a:extra"));
  read_is("m3/extra", "extra"); read_is("m3/base", "top");
  ERROR(open("m3/base", O_WRONLY), EROFS);
  dir("m4"); dir("m5");
  CHECK(!mount("overlay", "m4", "overlay", MS_RDONLY, "lowerdir=m3"));
  read_is("m4/late", "later");
  CHECK(listed("m4/", "extra") == 1);
  ERROR(mount("overlay", "m5", "overlay", MS_RDONLY, "lowerdir=m4"), ELOOP);
  CHECK(!umount("m4") && !umount("m3"));
  CHECK(!umount("m1"));
  read_is("m2/a/late", "later");
  CHECK(!listed("m2/a", "inner"));
  CHECK(!umount("m2"));
}
static void indexed(void) {
  dir("lower"); dir("upper"); dir("work"); dir("mnt");
  file("lower/f", "a");
  CHECK(!link("lower/f", "lower/g"));
  const char *options = "lowerdir=lower,upperdir=upper,workdir=work,index=on,xino=on";
  CHECK(!mount("overlay", "mnt", "overlay", 0, options));
  struct stat sf, sg; int fd;
  CHECK((fd = open("mnt/f", O_WRONLY | O_TRUNC)) >= 0);
  CHECK(write(fd, "b", 1) == 1);
  CHECK(close(fd) == 0);
  CHECK(stat("mnt/f", &sf) == 0 && stat("mnt/g", &sg) == 0);
  CHECK(sf.st_ino == sg.st_ino);
  read_is("lower/f", "a");
  read_is("mnt/g", "b");
  CHECK(!umount("mnt") && !mount("overlay", "mnt", "overlay", 0, options));
  read_is("mnt/g", "b");
  CHECK(!unlink("mnt/f"));
  ERROR(access("mnt/f", F_OK), ENOENT);
  read_is("mnt/g", "b");
  file("mnt/g", "c");
  read_is("mnt/g", "c"); read_is("lower/g", "a");
  CHECK(!umount("mnt"));
  dir("unrelated");
  ERROR(mount("overlay", "mnt", "overlay", 0, "lowerdir=unrelated,upperdir=upper,workdir=work,index=on"), ESTALE);
}
static void redirects(void) {
  dir("rl"); dir("ru"); dir("rw"); dir("rm");
  dir("rl/from"); dir("rl/from/sub");
  file("rl/from/sub/data", "before"); file("rl/from/child", "child");
  const char *options = "lowerdir=rl,upperdir=ru,workdir=rw,redirect_dir=on";
  CHECK(!mount("overlay", "rm", "overlay", 0, options));
  CHECK(!rename("rm/from", "rm/to"));
  ERROR(access("rm/from", F_OK), ENOENT);
  read_is("rm/to/sub/data", "before"); read_is("rm/to/child", "child");
  CHECK(listed("rm/to", "sub") == 1 && listed("rm/to", "child") == 1);
  ERROR(access("ru/to/child", F_OK), ENOENT);
  char value[64];
  CHECK(getxattr("ru/to", "trusted.overlay.redirect", value, sizeof value) == 5 && !memcmp(value, "/from", 5));
  CHECK(!rename("rm/to/sub", "rm/outside") && !rename("rm/to", "rm/again"));
  read_is("rm/outside/data", "before"); read_is("rm/again/child", "child");
  file("rm/outside/data", "after");
  CHECK(!unlink("rm/again/child"));
  ERROR(access("rm/again/sub", F_OK), ENOENT);
  CHECK(!umount("rm") && !mount("overlay", "rm", "overlay", 0, options));
  read_is("rm/outside/data", "after"); read_is("rl/from/sub/data", "before");
  ERROR(access("rm/again/child", F_OK), ENOENT);
  CHECK(!listed("rm/again", "child") && !listed("rm/again", "sub"));
  CHECK(!umount("rm"));
  ERROR(mount("overlay", "rm", "overlay", 0, "lowerdir=rl,upperdir=ru,workdir=rw,metacopy=on,redirect_dir=off"), EINVAL);
}
static void data_only(void) {
  dir("dl"); dir("du"); dir("dw"); dir("dm"); dir("objects");
  file("dl/view", ""); file("objects/real", "payload"); file("objects/extra", "invisible");
  CHECK(!setxattr("dl/view", "trusted.overlay.metacopy", "", 0, 0));
  CHECK(!setxattr("dl/view", "trusted.overlay.redirect", "/real", 5, 0));
  CHECK(!mount("overlay", "dm", "overlay", 0, "lowerdir=dl::objects,upperdir=du,workdir=dw"));
  read_is("dm/view", "payload");
  struct stat st;
  CHECK(!stat("dm/view", &st) && st.st_size == 7);
  ERROR(access("dm/extra", F_OK), ENOENT);
  CHECK(listed("dm", "view") == 1 && !listed("dm", "real"));
  CHECK(!chmod("dm/view", 0600));
  read_is("dm/view", "payload");
  file("dm/view", "new"); read_is("objects/real", "payload");
  CHECK(!umount("dm"));
}
static void metacopy_exec(void) {
  dir("el"); dir("eu"); dir("ew"); dir("em");
  file("el/program", "#!/bin/sh\nexit 37\n");
  CHECK(!mount("overlay", "em", "overlay", 0, "lowerdir=el,upperdir=eu,workdir=ew,metacopy=on"));
  CHECK(!chmod("em/program", 0755));
  CHECK(!setxattr("em/program", "user.flag", "u", 1, 0));
  int fd = open("em/program", O_RDONLY);
  struct stat st, up;
  CHECK(fd >= 0 && !fstat(fd, &st) && !stat("eu/program", &up));
  CHECK((st.st_mode & 0777) == 0755 && st.st_ino == up.st_ino);
  char value;
  CHECK(fgetxattr(fd, "user.flag", &value, 1) == 1 && value == 'u');
  char *args[] = { "program", NULL };
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) { execl("em/program", "program", (char *)NULL); _exit(127); }
  int status;
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 37);
  child = fork();
  CHECK(child >= 0);
  if (!child) { syscall(SYS_execveat, fd, "", args, NULL, AT_EMPTY_PATH); _exit(127); }
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 37);
  CHECK(getxattr("eu/program", "trusted.overlay.metacopy", NULL, 0) >= 0);
  CHECK(!chmod("em/program", 0644));
  ERROR(execl("em/program", "program", (char *)NULL), EACCES);
  ERROR(syscall(SYS_execveat, fd, "", args, NULL, AT_EMPTY_PATH), EACCES);
  file("em/program", "#!/bin/sh\nexit 42\n");
  ERROR(syscall(SYS_execveat, fd, "", args, NULL, AT_EMPTY_PATH), ESTALE);
  CHECK(!close(fd));
  CHECK(!umount("em"));
}
static void exercise(char *base) {
  CHECK(mkdtemp(base) != NULL && !chdir(base));
  nested();
  indexed();
  redirects();
  data_only();
  metacopy_exec();
  CHECK(!chdir("/"));
  printf("Overlay nesting, indexing, redirection and data-only layers passed at %s\n", base);
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "denied")) {
    ERROR(mount("overlay", "/tmp", "overlay", MS_RDONLY, "lowerdir=/,metacopy=on"), EPERM);
    return 0;
  }
  char store[] = "/tmp/stack-store-XXXXXX", memory[] = "/tmp/stack-memory-XXXXXX";
  exercise(store);
  CHECK(!mount("tmpfs", "/tmp", "tmpfs", 0, "mode=755,size=16m"));
  exercise(memory);
  CHECK(!umount("/tmp"));
  return 0;
}

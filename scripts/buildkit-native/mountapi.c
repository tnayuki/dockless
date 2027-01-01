// Exercise the detached mount interfaces used by runc and BuildKit.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "line %d, %s: %s\n", __LINE__, #test, strerror(errno)); exit(1); } } while (0)
#define ERROR(call, code) do { errno = 0; CHECK((call) == -1 && errno == (code)); } while (0)
#define OVERLAY_MAGIC 0x794c7630L
#define TMPFS_MAGIC 0x01021994L
#define INVALID_FLAG 0x80000000u

static int fs_open(const char *type, unsigned flags) {
  return syscall(SYS_fsopen, type, flags);
}
static int fs_config(int fd, unsigned command, const char *key, const char *value) {
  return syscall(SYS_fsconfig, fd, command, key, value, 0);
}
static int fs_config_fd(int fd, const char *key, int layer) {
  return syscall(SYS_fsconfig, fd, FSCONFIG_SET_FD, key, NULL, layer);
}
static int fs_mount(int fd, unsigned flags, unsigned attributes) {
  return syscall(SYS_fsmount, fd, flags, attributes);
}
static int fs_pick(int dir, const char *path, unsigned flags) {
  return syscall(SYS_fspick, dir, path, flags);
}
static int open_tree_at(int dir, const char *path, unsigned flags) {
  return syscall(SYS_open_tree, dir, path, flags);
}
static int move_tree(int from, const char *from_path, int to, const char *to_path, unsigned flags) {
  return syscall(SYS_move_mount, from, from_path, to, to_path, flags);
}
static int set_attr(int dir, const char *path, unsigned flags, struct mount_attr *attr, size_t size) {
  return syscall(SYS_mount_setattr, dir, path, flags, attr, size);
}
static void cloexec(int fd) { CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC); }
static void file(const char *path, const char *content) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
  CHECK(fd >= 0 && write(fd, content, strlen(content)) == (ssize_t)strlen(content) && !close(fd));
}
static void read_at(int dir, const char *path, const char *want) {
  char got[64];
  int fd = openat(dir, path, O_RDONLY);
  CHECK(fd >= 0);
  ssize_t n = read(fd, got, sizeof got);
  if (n != (ssize_t)strlen(want) || memcmp(got, want, strlen(want))) {
    fprintf(stderr, "%s: expected '%s', read %zd bytes\n", path, want, n);
    exit(1);
  }
  CHECK(!close(fd));
}
static void read_is(const char *path, const char *want) { read_at(AT_FDCWD, path, want); }
static int tmpfs_context(void) {
  int context = fs_open("tmpfs", FSOPEN_CLOEXEC);
  cloexec(context);
  CHECK(!fs_config(context, FSCONFIG_SET_STRING, "mode", "750"));
  CHECK(!fs_config(context, FSCONFIG_SET_STRING, "size", "64k"));
  CHECK(!fs_config(context, FSCONFIG_CMD_CREATE, NULL, NULL));
  return context;
}
static void denied(void) {
  struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY };
  ERROR(fs_open("tmpfs", 0), EPERM);
  ERROR(open_tree_at(AT_FDCWD, "/tmp", OPEN_TREE_CLONE), EPERM);
  ERROR(fs_pick(AT_FDCWD, "/", 0), EPERM);
  ERROR(move_tree(AT_FDCWD, "/tmp", AT_FDCWD, "/mnt", 0), EPERM);
  ERROR(set_attr(AT_FDCWD, "/", 0, &attr, sizeof attr), EPERM);
}
static void attach(int fd, const char *path) {
  CHECK(!move_tree(fd, "", AT_FDCWD, path, MOVE_MOUNT_F_EMPTY_PATH));
}
static void invalid_arguments(void) {
  ERROR(fs_open("tmpfs", INVALID_FLAG), EINVAL);
  ERROR(fs_open("dockless-no-such-fs", 0), ENODEV);
  ERROR(fs_config(-1, FSCONFIG_CMD_CREATE, NULL, NULL), EBADF);
  ERROR(fs_mount(-1, 0, 0), EBADF);
  ERROR(open_tree_at(AT_FDCWD, ".", INVALID_FLAG), EINVAL);
  ERROR(open_tree_at(AT_FDCWD, ".", AT_RECURSIVE), EINVAL);
  ERROR(fs_pick(AT_FDCWD, ".", INVALID_FLAG), EINVAL);
  ERROR(move_tree(AT_FDCWD, "first", AT_FDCWD, "moved", INVALID_FLAG), EINVAL);
  struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY };
  ERROR(set_attr(AT_FDCWD, "first", INVALID_FLAG, &attr, sizeof attr), EINVAL);
  ERROR(set_attr(AT_FDCWD, "first", 0, &attr, sizeof attr - 1), EINVAL);
  int context = fs_open("tmpfs", 0);
  CHECK(context >= 0 && fcntl(context, F_GETFD) == 0);
  ERROR(fs_mount(context, 0, 0), EBUSY);
  ERROR(fs_config(context, FSCONFIG_CMD_CREATE, "invalid", NULL), EINVAL);
  CHECK(!close(context));
}
static void detached_tmpfs(void) {
  int context = tmpfs_context();
  ERROR(fs_mount(context, INVALID_FLAG, 0), EINVAL);
  ERROR(fs_mount(context, 0, INVALID_FLAG), EINVAL);
  int m = fs_mount(context, FSMOUNT_CLOEXEC, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV);
  cloexec(m);
  int pin = dup(m);
  CHECK(pin >= 0 && fcntl(pin, F_GETFD) == 0 && !close(m) && !close(context));
  // Closing the filesystem context and duplicate descriptor must leave the detached mount alive.
  read_is("first/underneath", "covered");
  int target = open("first", O_PATH | O_DIRECTORY | O_CLOEXEC);
  CHECK(target >= 0);
  ERROR(move_tree(pin, "", target, "", MOVE_MOUNT_F_EMPTY_PATH), ENOENT);
  CHECK(!move_tree(pin, "", target, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH));
  CHECK(!close(target) && !close(pin));
  ERROR(access("first/underneath", F_OK), ENOENT);
  struct stat st;
  CHECK(!stat("first", &st) && (st.st_mode & 0777) == 0750);
  struct statfs fs;
  CHECK(!statfs("first", &fs) && fs.f_type == TMPFS_MAGIC && fs.f_bsize * fs.f_blocks == 65536);
  CHECK((fs.f_flags & (ST_NOSUID | ST_NODEV)) == (ST_NOSUID | ST_NODEV));
  file("first/seed", "seed");
  CHECK(!mkdir("first/sub", 0755));
  file("first/sub/underneath", "lower");
  ERROR(move_tree(AT_FDCWD, "first", AT_FDCWD, "first/sub", 0), EINVAL);

  // A non-cloning open_tree refers to the attached mount; moving it preserves ordinary open files.
  int data = open("first/seed", O_RDONLY);
  CHECK(data >= 0);
  int handle = open_tree_at(AT_FDCWD, "first", OPEN_TREE_CLOEXEC);
  cloexec(handle);
  CHECK(!move_tree(handle, "", AT_FDCWD, "moved", MOVE_MOUNT_F_EMPTY_PATH));
  read_is("first/underneath", "covered");
  read_is("moved/seed", "seed");
  read_at(handle, "seed", "seed");
  char got[4];
  CHECK(read(data, got, sizeof got) == sizeof got && !memcmp(got, "seed", sizeof got));
  CHECK(!close(data) && !close(handle));
  ERROR(fs_pick(AT_FDCWD, "moved/seed", 0), EINVAL);

  int dir = open("moved", O_PATH | O_DIRECTORY);
  CHECK(dir >= 0);
  int pick = fs_pick(dir, "", FSPICK_EMPTY_PATH | FSPICK_CLOEXEC);
  cloexec(pick);
  CHECK(!fs_config(pick, FSCONFIG_CMD_RECONFIGURE, NULL, NULL));
  CHECK(!close(pick));
  read_at(dir, "seed", "seed");
  struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC };
  int writer = openat(dir, "seed", O_RDWR);
  CHECK(writer >= 0);
  ERROR(set_attr(dir, "", AT_EMPTY_PATH, &attr, sizeof attr), EBUSY);
  CHECK(!close(writer));
  CHECK(!set_attr(dir, "", AT_EMPTY_PATH, &attr, sizeof attr));
  ERROR(openat(dir, "seed", O_WRONLY), EROFS);
  ERROR(unlinkat(dir, "seed", 0), EROFS);
  CHECK(!statfs("moved", &fs) && (fs.f_flags & (ST_RDONLY | ST_NOEXEC | ST_NOSUID | ST_NODEV)) ==
                                  (ST_RDONLY | ST_NOEXEC | ST_NOSUID | ST_NODEV));
  attr = (struct mount_attr){ .attr_clr = MOUNT_ATTR_RDONLY };
  CHECK(!set_attr(dir, "", AT_EMPTY_PATH, &attr, sizeof attr));
  file("moved/writable", "rw");
  CHECK(!statfs("moved", &fs) && !(fs.f_flags & ST_RDONLY) && (fs.f_flags & ST_NOEXEC));
  CHECK(!close(dir));

  // A filesystem can be mounted read-only directly by fsmount, independently of other tmpfs instances.
  context = tmpfs_context();
  m = fs_mount(context, FSMOUNT_CLOEXEC, MOUNT_ATTR_RDONLY);
  cloexec(m);
  CHECK(!close(context));
  attach(m, "readonly");
  CHECK(!close(m));
  ERROR(open("readonly/new", O_CREAT | O_WRONLY, 0600), EROFS);
  ERROR(access("readonly/seed", F_OK), ENOENT);
  CHECK(!umount("readonly"));
}
static void clones(void) {
  CHECK(!mount("tmpfs", "moved/sub", "tmpfs", 0, "mode=755,size=64k"));
  file("moved/sub/nested", "nested");
  int dir = open("moved", O_PATH | O_DIRECTORY);
  CHECK(dir >= 0);
  int recursive = open_tree_at(dir, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | AT_RECURSIVE);
  cloexec(recursive);
  // Set attributes before attaching the new mount tree, without modifying its source.
  struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY };
  CHECK(!set_attr(recursive, "", AT_EMPTY_PATH | AT_RECURSIVE, &attr, sizeof attr));
  attach(recursive, "clone");
  CHECK(!close(recursive));
  read_is("clone/seed", "seed");
  read_is("clone/sub/nested", "nested");
  ERROR(access("clone/sub/underneath", F_OK), ENOENT);
  ERROR(open("clone/new", O_CREAT | O_WRONLY, 0600), EROFS);
  ERROR(open("clone/sub/new", O_CREAT | O_WRONLY, 0600), EROFS);
  file("moved/new", "source"); file("moved/sub/new", "nested source");
  read_is("clone/new", "source"); read_is("clone/sub/new", "nested source");
  int simple = open_tree_at(dir, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH);
  cloexec(simple);
  attach(simple, "simple");
  CHECK(!close(simple) && !close(dir));
  read_is("simple/sub/underneath", "lower");
  ERROR(access("simple/sub/nested", F_OK), ENOENT);
  CHECK(!umount("simple"));
  CHECK(!umount2("clone", MNT_DETACH));
  read_is("moved/sub/nested", "nested");
  CHECK(!umount("moved/sub") && !umount("moved"));
}
static void plain_bind(void) {
  CHECK(!mkdir("plain-source", 0755) && !mkdir("plain-target", 0755));
  file("plain-source/file", "source"); file("plain-target/underneath", "covered");
  int dir = open(".", O_PATH | O_DIRECTORY);
  CHECK(dir >= 0);
  int tree = open_tree_at(dir, "plain-source", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  cloexec(tree);
  CHECK(!move_tree(tree, "", dir, "plain-target", MOVE_MOUNT_F_EMPTY_PATH));
  CHECK(!close(tree));
  read_is("plain-target/file", "source");
  ERROR(access("plain-target/underneath", F_OK), ENOENT);
  file("plain-target/new", "shared");
  read_is("plain-source/new", "shared");
  CHECK(!umount("plain-target"));
  read_is("plain-target/underneath", "covered");

  file("file-target", "covered");
  tree = open_tree_at(dir, "plain-source/file", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  cloexec(tree);
  struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY };
  CHECK(!set_attr(tree, "", AT_EMPTY_PATH, &attr, sizeof attr));
  attach(tree, "file-target");
  CHECK(!close(tree) && !close(dir));
  read_is("file-target", "source");
  ERROR(open("file-target", O_WRONLY), EROFS);
  int writer = open("plain-source/file", O_WRONLY | O_TRUNC);
  CHECK(writer >= 0 && write(writer, "changed", 7) == 7 && !close(writer));
  read_is("file-target", "changed");
  CHECK(!umount("file-target"));
  read_is("file-target", "covered");
}
static void overlay(void) {
  CHECK(!mkdir("lower", 0755) && !mkdir("upper", 0755) && !mkdir("work", 0755) && !mkdir("merged", 0755));
  file("lower/source", "lower");
  file("lower/whiteout", "hidden");
  char cwd[512], lower[1024], upper[1024], work[1024];
  CHECK(getcwd(cwd, sizeof cwd) != NULL);
  CHECK(snprintf(lower, sizeof lower, "%s/lower", cwd) < (int)sizeof lower);
  CHECK(snprintf(upper, sizeof upper, "%s/upper", cwd) < (int)sizeof upper);
  CHECK(snprintf(work, sizeof work, "%s/work", cwd) < (int)sizeof work);
  int context = fs_open("overlay", FSOPEN_CLOEXEC);
  cloexec(context);
  CHECK(!fs_config(context, FSCONFIG_SET_STRING, "lowerdir", lower));
  CHECK(!fs_config(context, FSCONFIG_SET_STRING, "upperdir", upper));
  CHECK(!fs_config(context, FSCONFIG_SET_STRING, "workdir", work));
  CHECK(!fs_config(context, FSCONFIG_SET_FLAG, "userxattr", NULL));
  CHECK(!fs_config(context, FSCONFIG_CMD_CREATE, NULL, NULL));
  int m = fs_mount(context, FSMOUNT_CLOEXEC, 0);
  cloexec(m);
  CHECK(!close(context));
  attach(m, "merged");
  CHECK(!close(m));
  struct statfs fs;
  CHECK(!statfs("merged", &fs) && fs.f_type == OVERLAY_MAGIC);
  read_is("merged/source", "lower");
  int fd = open("merged/source", O_RDWR | O_TRUNC);
  CHECK(fd >= 0 && write(fd, "upper", 5) == 5 && !close(fd));
  CHECK(!unlink("merged/whiteout"));
  read_is("lower/source", "lower"); read_is("lower/whiteout", "hidden");
  CHECK(!umount("merged"));
  char options[4096];
  int n = snprintf(options, sizeof options, "lowerdir=%s,upperdir=%s,workdir=%s,userxattr", lower, upper, work);
  CHECK(n >= 0 && n < (int)sizeof options);
  CHECK(!mount("overlay", "merged", "overlay", 0, options));
  read_is("merged/source", "upper");
  ERROR(access("merged/whiteout", F_OK), ENOENT);
  CHECK(!umount("merged"));
}
static void overlay_fds(void) {
  CHECK(!mkdir("fd-lower:one,part", 0755) && !mkdir("fd-lower-two", 0755));
  CHECK(!mkdir("fd-upper", 0755) && !mkdir("fd-work", 0755) && !mkdir("fd-merged", 0755));
  file("fd-lower:one,part/source", "first");
  file("fd-lower-two/source", "second"); file("fd-lower-two/fallback", "fallback");
  int context = fs_open("overlay", FSOPEN_CLOEXEC);
  cloexec(context);
  int one = open("fd-lower:one,part", O_PATH | O_DIRECTORY | O_CLOEXEC);
  int two = open("fd-lower-two", O_PATH | O_DIRECTORY | O_CLOEXEC);
  int upper = open("fd-upper", O_PATH | O_DIRECTORY | O_CLOEXEC);
  int work = open("fd-work", O_PATH | O_DIRECTORY | O_CLOEXEC);
  CHECK(one >= 0 && two >= 0 && upper >= 0 && work >= 0);
  int bad = open("fd-lower-two/source", O_PATH | O_CLOEXEC);
  CHECK(bad >= 0);
  ERROR(fs_config_fd(context, "lowerdir+", bad), EINVAL);
  CHECK(!close(bad));
  ERROR(fs_config_fd(context, "lowerdir+", bad), EBADF);
  CHECK(!fs_config_fd(context, "lowerdir+", one));
  CHECK(!fs_config_fd(context, "lowerdir+", two));
  CHECK(!fs_config_fd(context, "upperdir", upper));
  CHECK(!fs_config_fd(context, "workdir", work));
  CHECK(!fs_config(context, FSCONFIG_SET_FLAG, "userxattr", NULL));
  CHECK(!close(one) && !close(two) && !close(upper) && !close(work));
  // The context owns all four references. Reusing the guest descriptor numbers cannot redirect them.
  int replacement = open("fd-merged", O_PATH | O_DIRECTORY);
  CHECK(replacement >= 0 && !fs_config(context, FSCONFIG_CMD_CREATE, NULL, NULL));
  CHECK(!close(replacement));
  int m = fs_mount(context, FSMOUNT_CLOEXEC, 0);
  cloexec(m);
  CHECK(!close(context));
  attach(m, "fd-merged"); CHECK(!close(m));
  read_is("fd-merged/source", "first"); read_is("fd-merged/fallback", "fallback");
  int out = open("fd-merged/source", O_RDWR | O_TRUNC);
  CHECK(out >= 0 && write(out, "copy", 4) == 4 && !close(out));
  read_is("fd-upper/source", "copy"); read_is("fd-lower:one,part/source", "first");
  CHECK(!umount("fd-merged"));

  // A data-only layer supplies redirected contents without leaking its own names.
  file("fd-lower:one,part/view", "");
  CHECK(!setxattr("fd-lower:one,part/view", "trusted.overlay.metacopy", "", 0, 0));
  CHECK(!setxattr("fd-lower:one,part/view", "trusted.overlay.redirect", "/fallback", 9, 0));
  context = fs_open("overlay", FSOPEN_CLOEXEC);
  cloexec(context);
  one = open("fd-lower:one,part", O_PATH | O_DIRECTORY);
  two = open("fd-lower-two", O_PATH | O_DIRECTORY);
  CHECK(one >= 0 && two >= 0);
  CHECK(!fs_config_fd(context, "lowerdir+", one) && !close(one));
  CHECK(!fs_config_fd(context, "datadir+", two) && !close(two));
  CHECK(!fs_config(context, FSCONFIG_CMD_CREATE, NULL, NULL));
  m = fs_mount(context, FSMOUNT_CLOEXEC, 0);
  cloexec(m);
  CHECK(!close(context));
  attach(m, "fd-merged"); CHECK(!close(m));
  read_is("fd-merged/view", "fallback");
  ERROR(access("fd-merged/fallback", F_OK), ENOENT);
  CHECK(!umount("fd-merged"));

  // The path-backed engine rejects a directory that changed names after parameter collection.
  context = fs_open("overlay", FSOPEN_CLOEXEC);
  cloexec(context);
  one = open("fd-lower:one,part", O_PATH | O_DIRECTORY);
  CHECK(one >= 0 && !fs_config_fd(context, "lowerdir+", one) && !close(one));
  CHECK(!rename("fd-lower:one,part", "fd-lower-old") && !mkdir("fd-lower:one,part", 0755));
  ERROR(fs_config(context, FSCONFIG_CMD_CREATE, NULL, NULL), ESTALE);
  CHECK(!close(context));
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "denied")) { denied(); return 0; }
  char base[] = "/tmp/mount-api-XXXXXX";
  CHECK(mkdtemp(base) != NULL && !chdir(base));
  CHECK(!mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL));
  const char *dirs[] = { "first", "moved", "clone", "simple", "readonly" };
  for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) CHECK(!mkdir(dirs[i], 0755));
  file("first/underneath", "covered");
  invalid_arguments();
  plain_bind();
  detached_tmpfs();
  clones();
  overlay();
  overlay_fds();
  puts("fsopen, fsconfig, fsmount, fspick, open_tree, move_mount and mount_setattr passed");
  return 0;
}

// A user namespace supplies immutable, nonidentity UID and GID maps to a detached bind mount.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/mount.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "line %d, %s: %s\n", __LINE__, #test, strerror(errno)); exit(1); } } while (0)
#define ERROR(call, code) do { errno = 0; CHECK((call) == -1 && errno == (code)); } while (0)

static void file(const char *path, const char *content) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  CHECK(fd >= 0 && write(fd, content, strlen(content)) == (ssize_t)strlen(content) && !close(fd));
}
static void read_is(const char *path, const char *want) {
  char got[64];
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0);
  ssize_t n = read(fd, got, sizeof got);
  CHECK(n == (ssize_t)strlen(want) && !memcmp(got, want, strlen(want)) && !close(fd));
}
static void owner(const char *path, uid_t uid, gid_t gid) {
  struct stat st;
  CHECK(!lstat(path, &st) && st.st_uid == uid && st.st_gid == gid);
}
static void owner_fd(int fd, uid_t uid, gid_t gid) {
  struct stat st;
  CHECK(fd >= 0 && !fstat(fd, &st) && st.st_uid == uid && st.st_gid == gid);
  CHECK(!fstatat(fd, "", &st, AT_EMPTY_PATH) && st.st_uid == uid && st.st_gid == gid);
  struct statx sx;
  CHECK(!syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) && sx.stx_uid == uid && sx.stx_gid == gid);
}
static void map_path(char path[128], pid_t pid, const char *name) {
  int n = snprintf(path, 128, "/proc/%d/%s", pid, name);
  CHECK(n >= 0 && n < 128);
}
static void write_map(pid_t pid, const char *name, const char *text, int error) {
  char path[128]; map_path(path, pid, name);
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  CHECK(fd >= 0);
  if (error) ERROR(write(fd, text, strlen(text)), error);
  else CHECK(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
  CHECK(!close(fd));
}
static void read_map(const char *name, unsigned outside) {
  char path[128], text[128];
  int n = snprintf(path, sizeof path, "/proc/self/%s", name);
  CHECK(n >= 0 && n < (int)sizeof path);
  int fd = open(path, O_RDONLY);
  CHECK(fd >= 0);
  ssize_t got = read(fd, text, sizeof text - 1);
  CHECK(got > 0 && !close(fd)); text[got] = 0;
  unsigned start, lower, count;
  CHECK(sscanf(text, "%u %u %u", &start, &lower, &count) == 3 && !start && lower == outside && count == 100);
}
static int mapping_namespace(void) {
  int ready[2], release[2];
  CHECK(!pipe(ready) && !pipe(release));
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!close(ready[0]) && !close(release[1]));
    CHECK(!setgroups(0, NULL) && !setgid(3002) && !setuid(2001));
    CHECK(!unshare(CLONE_NEWUSER));
    CHECK(write(ready[1], "x", 1) == 1);
    char byte;
    CHECK(read(release[0], &byte, 1) == 1);
    CHECK(getuid() == 1 && geteuid() == 1 && getgid() == 2 && getegid() == 2);
    read_map("uid_map", 2000); read_map("gid_map", 3000);
    _exit(0);
  }
  CHECK(!close(ready[1]) && !close(release[0]));
  char byte, path[128];
  CHECK(read(ready[0], &byte, 1) == 1);
  map_path(path, child, "ns/user");
  int ns = open(path, O_RDONLY | O_CLOEXEC);
  CHECK(ns >= 0 && ioctl(ns, NS_GET_NSTYPE) == CLONE_NEWUSER);
  int init = open("/proc/self/ns/user", O_RDONLY | O_CLOEXEC);
  struct stat a, b;
  CHECK(init >= 0 && !fstat(init, &a) && !fstat(ns, &b) && a.st_ino != b.st_ino && !close(init));
  write_map(child, "uid_map", "0 2000 100\n99 5000 2\n", EINVAL);
  write_map(child, "uid_map", "0 2000 100\n", 0);
  write_map(child, "uid_map", "0 2000 100\n", EPERM);
  write_map(child, "setgroups", "deny\n", 0);
  write_map(child, "gid_map", "0 3000 100\n", 0);
  CHECK(write(release[1], "x", 1) == 1);
  CHECK(!close(ready[0]) && !close(release[1]));
  int status;
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  return ns;  // A descriptor keeps the namespace and its maps after its last process exits.
}
static void socket_path(char *out, size_t size, const char *base, const char *name) {
  int n = snprintf(out, size, "%s/%s", base, name);
  CHECK(n >= 0 && (size_t)n < size);
}
static void unix_socket(const char *base, const char *name, int error) {
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  socket_path(addr.sun_path, sizeof addr.sun_path, base, name);
  int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  CHECK(listener >= 0);
  if (error) ERROR(bind(listener, (const void *)&addr, sizeof addr), error);
  else {
    CHECK(!bind(listener, (const void *)&addr, sizeof addr) && !listen(listener, 1));
    int client = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(client >= 0 && !connect(client, (const void *)&addr, sizeof addr));
    int peer = accept(listener, NULL, NULL);
    char byte;
    CHECK(peer >= 0 && write(client, "s", 1) == 1 && read(peer, &byte, 1) == 1 && byte == 's');
    CHECK(!close(peer) && !close(client));
  }
  CHECK(!close(listener));
}
static void socket_dirs(const char *base) {
  char path[128];
  socket_path(path, sizeof path, base, "blocked");
  CHECK(!mkdir(path, 0755) && !chown(path, 1, 2) && !chmod(path, 0555));
  socket_path(path, sizeof path, base, "group");
  CHECK(!mkdir(path, 0755) && !chown(path, 1, 4) && !chmod(path, 02700));
  socket_path(path, sizeof path, base, "badgroup");
  CHECK(!mkdir(path, 0755) && !chown(path, 1, 500) && !chmod(path, 02700));
}
static void socket_owner(const char *base, const char *name, uid_t uid, gid_t gid) {
  char path[128];
  socket_path(path, sizeof path, base, name);
  struct stat st;
  CHECK(!lstat(path, &st) && S_ISSOCK(st.st_mode) && st.st_uid == uid && st.st_gid == gid);
}
// Both contenders retain their socket. The loser must be able to bind it to a new name.
static void competing_binds(const char *base) {
  int start[2], ready[2];
  CHECK(!pipe(start) && !pipe(ready));
  pid_t children[2];
  for (int i = 0; i < 2; i++) {
    children[i] = fork();
    CHECK(children[i] >= 0);
    if (!children[i]) {
      int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      struct sockaddr_un addr = {.sun_family = AF_UNIX};
      socket_path(addr.sun_path, sizeof addr.sun_path, base, "race");
      char byte;
      CHECK(!close(ready[0]) && !close(start[1]));
      CHECK(fd >= 0 && write(ready[1], "r", 1) == 1 && read(start[0], &byte, 1) == 1);
      int retry = bind(fd, (const void *)&addr, sizeof addr) < 0;
      if (retry) {
        CHECK(errno == EADDRINUSE);
        socket_path(addr.sun_path, sizeof addr.sun_path, base, "retry");
        CHECK(!bind(fd, (const void *)&addr, sizeof addr));
      }
      CHECK(!listen(fd, 1) && !close(fd));
      _exit(10 + retry);
    }
  }
  CHECK(!close(start[0]) && !close(ready[1]));
  char byte;
  for (int i = 0; i < 2; i++) CHECK(read(ready[0], &byte, 1) == 1);
  CHECK(write(start[1], "ss", 2) == 2 && !close(start[1]) && !close(ready[0]));
  int winners = 0;
  for (int i = 0; i < 2; i++) {
    int status;
    CHECK(waitpid(children[i], &status, 0) == children[i] && WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 10 || WEXITSTATUS(status) == 11);
    winners += WEXITSTATUS(status) == 10;
  }
  CHECK(winners == 1);
  socket_owner(base, "race", 2001, 3002);
  socket_owner(base, "retry", 2001, 3002);
}
static void mapped_sockets(const char *base) {
  competing_binds(base);
  unix_socket(base, "socket", 0);
  unix_socket(base, "socket", EADDRINUSE);
  unix_socket(base, "blocked/socket", EACCES);
  unix_socket(base, "badgroup/socket", EOVERFLOW);
  unix_socket(base, "group/socket", 0);
  socket_owner(base, "socket", 2001, 3002);
  socket_owner(base, "group/socket", 2001, 3004);
}
static void source_sockets(const char *base) {
  char path[128];
  socket_owner(base, "socket", 1, 2);
  socket_owner(base, "group/socket", 1, 4);
  socket_path(path, sizeof path, base, "blocked/socket");
  ERROR(access(path, F_OK), ENOENT);
  socket_path(path, sizeof path, base, "badgroup/socket");
  ERROR(access(path, F_OK), ENOENT);
  socket_path(path, sizeof path, base, "root-socket");
  ERROR(access(path, F_OK), ENOENT);
}
static void own_map(void) {
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!setgroups(0, NULL) && !setgid(3002) && !setuid(2001));
    CHECK(!unshare(CLONE_NEWUSER));
    CHECK(getuid() == 65534 && getgid() == 65534);
    write_map(getpid(), "uid_map", "0 0 1\n", EPERM);
    write_map(getpid(), "uid_map", "0 2001 2\n", EPERM);
    write_map(getpid(), "uid_map", "0 2001 1\n", 0);
    write_map(getpid(), "gid_map", "0 3002 1\n", EPERM);
    write_map(getpid(), "setgroups", "deny\n", 0);
    write_map(getpid(), "setgroups", "allow\n", EPERM);
    write_map(getpid(), "gid_map", "0 3002 1\n", 0);
    CHECK(getuid() == 0 && getgid() == 0);
    ERROR(unshare(CLONE_NEWUSER), EPERM);
    ERROR(mount("tmpfs", "/tmp", "tmpfs", 0, NULL), EPERM);
    ERROR(open("source/file", O_RDONLY), EACCES);
    _exit(0);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && status == 0);
}
static void mapped_user(void) {
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!setgroups(0, NULL) && !setgid(3002) && !setuid(2001));
    ERROR(open("source/file", O_RDONLY), EACCES);
    read_is("mapped/file", "source");
    CHECK(!chmod("mapped/file", 0640));
    file("mapped/created", "mapped user");
    CHECK(!mkdir("mapped/directory", 0700));
    CHECK(!symlink("created", "mapped/link"));
    owner("mapped/created", 2001, 3002);
    owner("mapped/directory", 2001, 3002);
    owner("mapped/link", 2001, 3002);
    unix_socket("mapped", "file", EADDRINUSE);
    mapped_sockets("mapped");
    mapped_sockets("mapped-tmpfs");
    _exit(0);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  owner("source/created", 1, 2);
  owner("source/directory", 1, 2);
  owner("source/link", 1, 2);
  read_is("source/created", "mapped user");
  source_sockets("source");
  source_sockets("socket-tmpfs");
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "denied")) {
    struct mount_attr attr = {.attr_set = MOUNT_ATTR_IDMAP};
    ERROR(syscall(SYS_open_tree, AT_FDCWD, "/tmp", OPEN_TREE_CLONE), EPERM);
    ERROR(syscall(SYS_mount_setattr, AT_FDCWD, "/tmp", 0, &attr, sizeof attr), EPERM);
    return 0;
  }
  char base[] = "/tmp/idmapped-XXXXXX";
  CHECK(mkdtemp(base) != NULL && !chmod(base, 0755) && !chdir(base));
  CHECK(!mkdir("source", 0700) && !mkdir("mapped", 0755) && !mkdir("alias", 0755));
  CHECK(!mkdir("socket-tmpfs", 0755) && !mkdir("mapped-tmpfs", 0755));
  CHECK(!mount("tmpfs", "socket-tmpfs", "tmpfs", 0, "mode=700,size=1m"));
  CHECK(!chown("socket-tmpfs", 1, 2));
  socket_dirs("socket-tmpfs");
  file("source/file", "source");
  CHECK(!chown("source", 1, 2) && !chown("source/file", 1, 2));
  socket_dirs("source");
  file("source/unmapped", "other");
  CHECK(!chown("source/unmapped", 500, 500));
  int ns = mapping_namespace();
  int tree = syscall(SYS_open_tree, AT_FDCWD, "source", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  CHECK(tree >= 0);
  int closed = dup(ns);
  CHECK(closed >= 0 && !close(closed));
  struct mount_attr attr = {.attr_set = MOUNT_ATTR_IDMAP, .userns_fd = (uint64_t)closed};
  ERROR(syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH, &attr, sizeof attr), EBADF);
  attr.userns_fd = (uint64_t)-1;
  ERROR(syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH, &attr, sizeof attr), EINVAL);
  attr.userns_fd = (uint64_t)ns;
  CHECK(!syscall(SYS_mount_setattr, tree, "", AT_EMPTY_PATH, &attr, sizeof attr));
  int memory = syscall(SYS_open_tree, AT_FDCWD, "socket-tmpfs", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
  CHECK(memory >= 0 && !syscall(SYS_mount_setattr, memory, "", AT_EMPTY_PATH, &attr, sizeof attr));
  CHECK(!close(ns));  // The mount independently retains the immutable mappings.
  CHECK(!syscall(SYS_move_mount, tree, "", AT_FDCWD, "mapped", MOVE_MOUNT_F_EMPTY_PATH));
  CHECK(!close(tree));
  ERROR(mount("overlay", "alias", "overlay", MS_RDONLY, "lowerdir=mapped"), EOPNOTSUPP);
  CHECK(!syscall(SYS_move_mount, memory, "", AT_FDCWD, "mapped-tmpfs", MOVE_MOUNT_F_EMPTY_PATH));
  CHECK(!close(memory));
  owner("source/file", 1, 2);
  owner("mapped/file", 2001, 3002);
  owner("mapped/unmapped", 65534, 65534);
  int fd = open("mapped/file", O_RDONLY | O_CLOEXEC);
  owner_fd(fd, 2001, 3002);
  CHECK(!close(fd));
  struct statx sx;
  CHECK(!syscall(SYS_statx, AT_FDCWD, "mapped/file", 0, STATX_BASIC_STATS, &sx) && sx.stx_uid == 2001 && sx.stx_gid == 3002);
  // The initial root's IDs cannot be stored through this mount's ranges.
  ERROR(open("mapped/root-created", O_WRONLY | O_CREAT, 0600), EOVERFLOW);
  unix_socket("mapped", "root-socket", EOVERFLOW);
  unix_socket("mapped-tmpfs", "root-socket", EOVERFLOW);
  own_map();
  mapped_user();
  CHECK(!chown("mapped/file", 2003, 3004));
  owner("source/file", 3, 4); owner("mapped/file", 2003, 3004);
  fd = open("mapped/file", O_RDONLY);
  CHECK(fd >= 0 && !fchown(fd, 2004, 3005));
  owner_fd(fd, 2004, 3005);
  CHECK(!close(fd));
  owner("source/file", 4, 5);
  CHECK(chown("mapped/file", 9999, 3005) == -1 && (errno == EOVERFLOW || errno == EINVAL));
  owner("source/file", 4, 5);
  CHECK(!mount("mapped", "alias", NULL, MS_BIND, NULL));
  owner("alias/file", 2004, 3005);
  CHECK(!umount("alias") && !umount("mapped") && !umount("mapped-tmpfs") && !umount("socket-tmpfs"));
  owner("source/file", 4, 5);
  puts("User namespace mappings and idmapped mount ownership, permissions and creation passed");
  return 0;
}

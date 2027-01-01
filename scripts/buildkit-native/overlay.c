// Exercise guest OverlayFS on the image's writable layer, a named store, and a guest tmpfs.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "line %d, %s: %s\n", __LINE__, #test, strerror(errno)); exit(1); } } while (0)
#define ERROR(call, code) do { errno = 0; CHECK((call) == -1 && errno == (code)); } while (0)
#define OVERLAY_MAGIC 0x794c7630L
#define TMPFS_MAGIC 0x01021994L

static void file(const char *path, const char *content) {
  int fd = open(path, O_CREAT | O_WRONLY | O_EXCL, 0644);
  CHECK(fd >= 0);
  CHECK(write(fd, content, strlen(content)) == (ssize_t)strlen(content) && !close(fd));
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
static void attr_is(const char *path, const char *want) {
  char got[64];
  CHECK(getxattr(path, "user.overlay-test", got, sizeof got) == (ssize_t)strlen(want));
  CHECK(!memcmp(got, want, strlen(want)));
}
static void known_names(const char *path, const char *const *names, size_t count) {
  DIR *d = opendir(path);
  CHECK(d != NULL && count < 32);
  unsigned seen = 0;
  struct dirent *entry;
  errno = 0;
  while ((entry = readdir(d))) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
    size_t i = 0;
    while (i < count && strcmp(names[i], entry->d_name)) i++;
    if (i == count || (seen & (1u << i))) {
      fprintf(stderr, "%s: unexpected or duplicate directory entry %s\n", path, entry->d_name);
      exit(1);
    }
    seen |= 1u << i;
  }
  CHECK(!errno && seen == (1u << count) - 1 && !closedir(d));
}
static void mode_is(const char *path, mode_t mode) {
  struct stat st;
  CHECK(!stat(path, &st) && (st.st_mode & 0777) == mode);
}
static void link_is(const char *path, const char *want) {
  char got[64];
  CHECK(readlink(path, got, sizeof got) == (ssize_t)strlen(want) && !memcmp(got, want, strlen(want)));
}
static void make_options(char *out, size_t size, const char *base, const char *upper, const char *work) {
  int n = snprintf(out, size, "lowerdir=%s/left:%s/right,upperdir=%s/%s,workdir=%s/%s,userxattr",
                   base, base, base, upper, base, work);
  CHECK(n >= 0 && (size_t)n < size);
}
static void initial(const char *merged) {
  int dir = open(merged, O_RDONLY | O_DIRECTORY);
  CHECK(dir >= 0);
  read_at(dir, "both", "left");
  read_at(dir, "upper-wins", "upper");
  read_at(dir, "right-only", "right");
  read_at(dir, "dir/top", "top");
  read_at(dir, "dir/bottom", "bottom");
  read_at(dir, "dir/shared", "left");
  CHECK(!close(dir));
}
static void opaque_metadata(void) {
  char value;
  CHECK(getxattr("upper/opaque", "user.overlay.opaque", &value, sizeof value) == 1 && value == 'y');
  ERROR(getxattr("upper/opaque", "trusted.overlay.opaque", NULL, 0), ENODATA);
  ERROR(getxattr("merged/opaque", "user.overlay.opaque", NULL, 0), ENODATA);
  char names[256];
  ssize_t n = listxattr("merged/opaque", names, sizeof names);
  CHECK(n >= 0);
  for (ssize_t at = 0; at < n; at += (ssize_t)strlen(names + at) + 1)
    CHECK(strcmp(names + at, "user.overlay.opaque"));
}
static void whiteout_mode(const char *target, int userxattr) {
  char path[128];
  int n = snprintf(path, sizeof path, "%s/regression/markers", target);
  CHECK(n >= 0 && n < (int)sizeof path);
  const char *names[] = { userxattr ? "trusted-hidden" : "user-hidden", "visible" };
  known_names(path, names, 2);
  int dir = open(path, O_RDONLY | O_DIRECTORY);
  CHECK(dir >= 0);
  ERROR(faccessat(dir, userxattr ? "user-hidden" : "trusted-hidden", F_OK, 0), ENOENT);
  // The inactive namespace's attribute is an ordinary xattr; its zero-length file wins over lower layers.
  read_at(dir, names[0], "");
  read_at(dir, "visible", "right");
  CHECK(!close(dir));
}
static void persisted(void) {
  read_is("merged/copy", "changed");
  mode_is("merged/copy", 0600);
  attr_is("merged/copy", "upper");
  ERROR(access("merged/deleted", F_OK), ENOENT);
  ERROR(access("merged/rename", F_OK), ENOENT);
  read_is("merged/renamed", "renameme");
  ERROR(access("merged/link", F_OK), ENOENT);
  link_is("merged/link-moved", "dir/top");
  read_is("merged/link-moved", "top");
  read_is("merged/hard-source", "shared");
  read_is("merged/hard", "shared");
  struct stat a, b;
  CHECK(!stat("merged/hard-source", &a) && !stat("merged/hard", &b) && a.st_dev == b.st_dev && a.st_ino == b.st_ino);
  const char *const names[] = { "top", "bottom", "shared" };
  known_names("merged/dir", names, 3);
  const char *const root[] = { "both", "upper-wins", "right-only", "dir", "copy", "renamed",
                               "link-moved", "hard-source", "hard", "opaque", "new-file", "child-created", "regression" };
  known_names("merged", root, sizeof root / sizeof *root);
  const char *const opaque[] = { "new" };
  known_names("merged/opaque", opaque, 1);
  read_is("merged/opaque/new", "opaque");
  ERROR(access("merged/opaque/old-a", F_OK), ENOENT);
  ERROR(access("merged/opaque/old-b", F_OK), ENOENT);
  opaque_metadata();
  whiteout_mode("merged", 1);
  read_is("merged/new-file", "new");
  read_is("merged/child-created", "child");
  ERROR(access("merged/underneath", F_OK), ENOENT);
  mode_is("merged/regression/fd-mode", 0600);
  read_is("merged/regression/reopen", "upper");
  ERROR(access("merged/regression/orphan", F_OK), ENOENT);
  read_is("merged/regression/deny/lower", "protected");
  read_is("merged/regression/deny/marker", "");
  ERROR(access("merged/regression/allow/lower", F_OK), ENOENT);
}
static void prepare_regression(void) {
  CHECK(!mkdir("left/regression", 0755) && !mkdir("upper/regression", 0755) && !mkdir("right/regression", 0755));
  CHECK(!mkdir("left/regression/markers", 0755) && !mkdir("right/regression/markers", 0755));
  file("left/regression/markers/user-hidden", "");
  file("left/regression/markers/trusted-hidden", "");
  file("right/regression/markers/user-hidden", "lower user");
  file("right/regression/markers/trusted-hidden", "lower trusted");
  file("right/regression/markers/visible", "right");
  CHECK(!setxattr("left/regression/markers/user-hidden", "user.overlay.whiteout", "y", 1, 0));
  CHECK(!setxattr("left/regression/markers/trusted-hidden", "trusted.overlay.whiteout", "y", 1, 0));
  // Mark directories holding regular-file whiteouts with 'x'; unlike 'y' this still merges their contents.
  CHECK(!setxattr("left/regression/markers", "user.overlay.opaque", "x", 1, 0));
  CHECK(!setxattr("left/regression/markers", "trusted.overlay.opaque", "x", 1, 0));
  file("left/regression/one", "first");
  file("left/regression/two", "second");
  file("left/regression/fd-mode", "metadata");
  file("left/regression/fd-attr", "attributes");
  file("left/regression/concurrent", "start");
  file("left/regression/reopen", "lower");
  file("left/regression/orphan", "orphan");
  CHECK(!mkdir("left/regression/deny", 0755) && !mkdir("upper/regression/deny", 0555));
  CHECK(!mkdir("left/regression/allow", 0755) && !mkdir("upper/regression/allow", 0755));
  file("left/regression/deny/lower", "protected");
  file("left/regression/deny/marker", "");
  file("left/regression/allow/lower", "removable");
  CHECK(!chmod("left/regression/deny/marker", 0666));
  CHECK(!chmod("left/regression/deny", 0777) && !chmod("left/regression/allow", 0555));
  CHECK(!chmod("upper/regression/allow", 0777));
}
static void fd_mutations(void) {
  int fd = open("merged/regression/fd-mode", O_RDONLY);
  CHECK(fd >= 0 && !fchmod(fd, 0600) && !close(fd));
  mode_is("left/regression/fd-mode", 0644);
  mode_is("upper/regression/fd-mode", 0600);
  mode_is("merged/regression/fd-mode", 0600);
  read_is("merged/regression/fd-mode", "metadata");

  fd = open("merged/regression/fd-attr", O_RDONLY);
  CHECK(fd >= 0 && !fsetxattr(fd, "user.overlay-test", "fd", 2, 0) && !close(fd));
  attr_is("merged/regression/fd-attr", "fd");
  ERROR(getxattr("left/regression/fd-attr", "user.overlay-test", NULL, 0), ENODATA);

  char path[64];
  fd = open("merged/regression/reopen", O_RDONLY);
  CHECK(fd >= 0);
  snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
  int writer = open(path, O_WRONLY | O_TRUNC);
  CHECK(writer >= 0 && write(writer, "upper", 5) == 5 && !close(writer) && !close(fd));
  read_is("left/regression/reopen", "lower");
  read_is("upper/regression/reopen", "upper");
  read_is("merged/regression/reopen", "upper");

  fd = open("merged/regression/orphan", O_RDONLY);
  CHECK(fd >= 0 && !unlink("merged/regression/orphan"));
  snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
  writer = open(path, O_WRONLY | O_TRUNC);
  if (writer < 0) CHECK(errno == ESTALE || errno == ENOENT);
  else CHECK(write(writer, "changed", 7) == 7 && !close(writer));
  CHECK(!close(fd));
  read_is("left/regression/orphan", "orphan");
  ERROR(access("merged/regression/orphan", F_OK), ENOENT);
}
// Both writers racing to copy up a name must append to the same upper inode.
static void concurrent_copy(void) {
  pid_t child = fork();
  CHECK(child >= 0);
  int fd = open("merged/regression/concurrent", O_WRONLY | O_APPEND);
  CHECK(fd >= 0 && write(fd, "+", 1) == 1 && !close(fd));
  if (!child) _exit(0);
  int status;
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  read_is("merged/regression/concurrent", "start++");
  read_is("left/regression/concurrent", "start");
}
static void directory_permissions(void) {
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!setgroups(0, NULL) && !setgid(65534) && !setuid(65534));
    // Search and read are allowed. The visible upper directory determines unlink permission.
    read_is("merged/regression/deny/lower", "protected");
    ERROR(unlink("merged/regression/deny/lower"), EACCES);
    // OverlayFS owns its merge metadata. A writer may not fabricate a whiteout via the merged file.
    CHECK(setxattr("merged/regression/deny/marker", "user.overlay.whiteout", "", 0, 0) == -1 &&
          (errno == EPERM || errno == EOPNOTSUPP || errno == EACCES));
    read_is("merged/regression/deny/marker", "");
    read_is("merged/regression/allow/lower", "removable");
    CHECK(!unlink("merged/regression/allow/lower"));
    _exit(0);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  read_is("left/regression/allow/lower", "removable");
  ERROR(access("merged/regression/allow/lower", F_OK), ENOENT);
  read_is("merged/regression/deny/lower", "protected");
  read_is("left/regression/deny/marker", "");
  read_is("merged/regression/deny/marker", "");
}
static void exercise(const char *base) {
  printf("Testing OverlayFS at %s\n", base);
  fflush(stdout);
  CHECK(!chmod(base, 0755) && !chdir(base));
  const char *dirs[] = {"left", "right", "upper", "work", "other-upper", "other-work", "merged", "other", "readonly",
                        "left/dir", "right/dir", "left/opaque", "right/opaque"};
  for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) CHECK(!mkdir(dirs[i], 0755));
  file("merged/underneath", "covered");
  file("left/both", "left"); file("right/both", "right");
  file("left/upper-wins", "left"); file("right/upper-wins", "right"); file("upper/upper-wins", "upper");
  // The other snapshot has its own pre-existing upper entry, independently of the first.
  file("other-upper/upper-wins", "upper");
  file("right/right-only", "right");
  file("left/dir/top", "top"); file("right/dir/bottom", "bottom");
  file("left/dir/shared", "left"); file("right/dir/shared", "right");
  file("left/copy", "original"); file("right/deleted", "delete"); file("left/rename", "renameme");
  file("right/hard-source", "original");
  file("left/opaque/old-a", "a"); file("right/opaque/old-b", "b");
  CHECK(!setxattr("left/copy", "user.overlay-test", "lower", 5, 0));
  CHECK(!symlink("dir/top", "left/link"));
  prepare_regression();

  char options[4096];
  int n = snprintf(options, sizeof options, "lowerdir=%s/nonexistent", base);
  CHECK(n >= 0 && n < (int)sizeof options);
  ERROR(mount("overlay", "merged", "overlay", MS_RDONLY, options), ENOENT);
  n = snprintf(options, sizeof options, "lowerdir=%s/left,upperdir=%s/upper", base, base);
  CHECK(n >= 0 && n < (int)sizeof options);
  ERROR(mount("overlay", "merged", "overlay", 0, options), EINVAL);
  make_options(options, sizeof options, base, "upper", "work");
  CHECK(!mount("overlay", "merged", "overlay", 0, options));
  struct statfs fs;
  CHECK(!statfs("merged", &fs) && fs.f_type == OVERLAY_MAGIC);
  int d = open("merged", O_DIRECTORY | O_RDONLY);
  CHECK(d >= 0 && !fstatfs(d, &fs) && fs.f_type == OVERLAY_MAGIC && !close(d));
  initial("merged");
  whiteout_mode("merged", 1);
  read_is("merged/link", "top");
  ERROR(access("merged/underneath", F_OK), ENOENT);
  const char *const names[] = { "top", "bottom", "shared" };
  known_names("merged/dir", names, 3);
  ERROR(rmdir("merged/dir"), ENOTEMPTY);
  ERROR(open("merged/copy", O_CREAT | O_EXCL | O_WRONLY, 0600), EEXIST);
  ERROR(mkdir("merged/dir", 0755), EEXIST);

  // A metadata-only change preserves a lower file's contents. A later write stays in upper.
  CHECK(!chmod("merged/copy", 0600));
  read_is("merged/copy", "original");
  mode_is("left/copy", 0644);
  attr_is("merged/copy", "lower");
  int fd = open("merged/both", O_RDONLY | O_CREAT, 0644);
  CHECK(fd >= 0 && !close(fd));
  ERROR(access("upper/both", F_OK), ENOENT);
  ERROR(open("merged/missing/", O_WRONLY | O_CREAT, 0600), EISDIR);
  ERROR(access("upper/missing", F_OK), ENOENT);
  fd = open("merged/copy", O_RDWR | O_TRUNC);
  CHECK(fd >= 0 && write(fd, "changed", 7) == 7 && !close(fd));
  CHECK(!setxattr("merged/copy", "user.overlay-test", "upper", 5, 0));
  CHECK(!unlink("merged/deleted"));
  CHECK(!rename("merged/rename", "merged/renamed"));
  CHECK(!rename("merged/link", "merged/link-moved"));
  ERROR(rename("merged/renamed", "foreign"), EXDEV);
  ERROR(link("merged/renamed", "foreign"), EXDEV);
  CHECK(!link("merged/hard-source", "merged/hard"));
  fd = open("merged/hard", O_WRONLY | O_TRUNC);
  CHECK(fd >= 0 && write(fd, "shared", 6) == 6 && !close(fd));
  CHECK(!unlink("merged/opaque/old-a") && !unlink("merged/opaque/old-b"));
  CHECK(!rmdir("merged/opaque") && !mkdir("merged/opaque", 0755));
  file("merged/opaque/new", "opaque");
  file("merged/new-file", "new");
  ERROR(syscall(SYS_renameat2, AT_FDCWD, "merged/regression/one", AT_FDCWD,
                "merged/regression/two", 1), EEXIST);  // RENAME_NOREPLACE
  ERROR(access("upper/regression/one", F_OK), ENOENT);
  CHECK(!syscall(SYS_renameat2, AT_FDCWD, "merged/regression/one", AT_FDCWD,
                 "merged/regression/two", 2));  // RENAME_EXCHANGE
  read_is("merged/regression/one", "second");
  read_is("merged/regression/two", "first");
  read_is("left/regression/one", "first");
  read_is("left/regression/two", "second");
  fd_mutations();
  concurrent_copy();
  directory_permissions();

  // Binding an already bound socket must leave the whiteout in place.
  int sock = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "merged/control.sock"};
  CHECK(sock >= 0 && !bind(sock, (void *)&addr, sizeof addr));
  strcpy(addr.sun_path, "merged/deleted");
  CHECK(bind(sock, (void *)&addr, sizeof addr) == -1 && !close(sock));
  // An abstract bind after that failure must never publish the abandoned pathname.
  sock = socket(AF_UNIX, SOCK_STREAM, 0);
  addr = (struct sockaddr_un){.sun_family = AF_UNIX, .sun_path = "\0after-failed-bind"};
  CHECK(sock >= 0 && !bind(sock, (void *)&addr, sizeof addr) && !close(sock));
  ERROR(access("merged/deleted", F_OK), ENOENT);
  CHECK(!unlink("merged/control.sock"));

  struct statfs backing;
  CHECK(!statfs("upper", &backing));
  if (backing.f_type == TMPFS_MAGIC) {
    fd = open("merged", O_RDWR | O_TMPFILE, 0644);
    CHECK(fd >= 0 && write(fd, "named", 5) == 5);
    CHECK(!linkat(fd, "", AT_FDCWD, "merged/temporary", AT_EMPTY_PATH) && !close(fd));
    read_is("upper/temporary", "named");
    CHECK(!unlink("merged/temporary"));
  }

  // Mount namespace copies share the backing snapshot, but mount attachment is local.
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!unshare(CLONE_NEWNS));
    CHECK(!mount(NULL, "/", NULL, MS_PRIVATE | MS_REC, NULL));
    read_is("merged/copy", "changed");
    file("merged/child-created", "child");
    CHECK(!umount("merged"));
    read_is("merged/underneath", "covered");
    _exit(0);
  }
  int status;
  CHECK(waitpid(child, &status, 0) == child && status == 0);
  persisted();
  read_is("left/copy", "original"); attr_is("left/copy", "lower");
  read_is("right/deleted", "delete"); read_is("left/rename", "renameme");
  link_is("left/link", "dir/top"); read_is("right/hard-source", "original");
  read_is("left/opaque/old-a", "a"); read_is("right/opaque/old-b", "b");
  read_is("upper/copy", "changed"); mode_is("upper/copy", 0600); attr_is("upper/copy", "upper");

  char other[4096];
  make_options(other, sizeof other, base, "other-upper", "other-work");
  CHECK(!mount("overlay", "other", "overlay", 0, other));
  initial("other");
  read_is("other/link", "top");
  read_is("other/copy", "original");
  read_is("other/deleted", "delete");
  read_is("other/opaque/old-a", "a");
  ERROR(access("other/new-file", F_OK), ENOENT);
  file("other/isolated", "other");
  ERROR(access("merged/isolated", F_OK), ENOENT);
  CHECK(!umount("other"));

  n = snprintf(other, sizeof other, "lowerdir=%s/left:%s/right,userxattr", base, base);
  CHECK(n >= 0 && n < (int)sizeof other);
  CHECK(!mount("overlay", "readonly", "overlay", MS_RDONLY, other));
  read_is("readonly/both", "left"); read_is("readonly/upper-wins", "left"); read_is("readonly/right-only", "right");
  ERROR(open("readonly/copy", O_WRONLY), EROFS);
  ERROR(open("readonly/new", O_CREAT | O_WRONLY, 0600), EROFS);
  ERROR(chmod("readonly/copy", 0600), EROFS);
  ERROR(unlink("readonly/copy"), EROFS);
  whiteout_mode("readonly", 1);
  CHECK(!umount("readonly"));
  // Without userxattr, the same layers use the trusted namespace, reversing which lower whiteout is active.
  n = snprintf(other, sizeof other, "lowerdir=%s/left:%s/right", base, base);
  CHECK(n >= 0 && n < (int)sizeof other);
  CHECK(!mount("overlay", "readonly", "overlay", MS_RDONLY, other));
  whiteout_mode("readonly", 0);
  CHECK(!umount("readonly"));

  // The upper tree must hold copied-up data, whiteouts and opacity across a fresh mount.
  CHECK(!umount("merged"));
  read_is("merged/underneath", "covered");
  CHECK(!mount("overlay", "merged", "overlay", 0, options));
  initial("merged");
  persisted();
  d = open("merged", O_DIRECTORY | O_RDONLY);
  CHECK(d >= 0 && !umount2("merged", MNT_DETACH));
  // An old mount descriptor must never redirect a write into the uncovered directory.
  ERROR(openat(d, "underneath", O_WRONLY | O_TRUNC), ESTALE);
  CHECK(!close(d));
  read_is("merged/underneath", "covered");
  CHECK(!chdir("/"));
  printf("OverlayFS merge, copy-up, whiteouts, rename, remount and isolation passed at %s\n", base);
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "denied")) {
    ERROR(mount("overlay", "/tmp", "overlay", MS_RDONLY, "lowerdir=/"), EPERM);
    return 0;
  }
  umask(0022);
  struct stat root, tmp;
  struct statfs fs;
  // /tmp belongs to the image's writable layer in this guest, not a harness-supplied tmpfs.
  CHECK(!stat("/", &root) && !stat("/tmp", &tmp) && root.st_dev == tmp.st_dev);
  CHECK(!statfs("/tmp", &fs) && fs.f_type != TMPFS_MAGIC);
  char named[] = "/tmp/overlay-store-XXXXXX", volume[] = "/overlay-volume/overlay-store-XXXXXX";
  char memory[] = "/tmp/overlay-tmpfs-XXXXXX";
  CHECK(mkdtemp(named) != NULL);
  exercise(named);
  CHECK(mkdtemp(volume) != NULL);
  exercise(volume);
  CHECK(mkdtemp(memory) != NULL);
  CHECK(!mount("tmpfs", memory, "tmpfs", 0, "mode=755,size=16m"));
  CHECK(!statfs(memory, &fs) && fs.f_type == TMPFS_MAGIC);
  exercise(memory);
  CHECK(!umount(memory) && !rmdir(memory));
  return 0;
}

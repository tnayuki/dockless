// chroot: a process's own root, for each way a path goes in (the calls' paths, a program's and its
// interpreter's, a unix socket's address, a watch's) and comes out (getcwd, an address), links and ".." held
// at it, the working directory and descriptors left outside it, permissions, fork and exec
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define TOP "/tmp/chroots"
#define JAIL TOP "/jail"
static const char *e(long r) {
  static char b[8][32];
  static int k;
  if (r >= 0) return "ok";
  switch (errno) {
    case ENOENT: return "ENOENT"; case EACCES: return "EACCES"; case ENOTDIR: return "ENOTDIR"; case ELOOP: return "ELOOP";
    case EPERM: return "EPERM"; case EBUSY: return "EBUSY"; case EEXIST: return "EEXIST"; case EINVAL: return "EINVAL";
    case EXDEV: return "EXDEV"; case ENOTEMPTY: return "ENOTEMPTY"; case EISDIR: return "EISDIR"; case ENAMETOOLONG: return "ENAMETOOLONG";
  }
  snprintf(b[k = (k + 1) % 8], 32, "%d", errno);
  return b[k];
}
static void put(const char *path, const char *text) {
  int f = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  if (f < 0 || write(f, text, strlen(text)) < 0) perror(path);
  close(f);
}
static const char *get_at(int dir, const char *path, int flags) {  // the file's text
  static char b[4][64];
  static int k;
  k = (k + 1) % 4;
  int f = openat(dir, path, O_RDONLY | flags);
  if (f < 0) return e(-1);
  ssize_t n = read(f, b[k], 63);
  close(f);
  b[k][n < 0 ? 0 : n] = 0;
  return b[k];
}
static const char *get(const char *path) { return get_at(AT_FDCWD, path, 0); }
static const char *cwd(void) { static char b[PATH_MAX]; return syscall(SYS_getcwd, b, sizeof b) < 0 ? e(-1) : b; }
static int child(void (*f)(void)) {
  fflush(stdout);
  pid_t p = fork();
  int st;
  if (!p) { f(); fflush(stdout); _exit(0); }
  waitpid(p, &st, 0);
  return WIFEXITED(st) ? WEXITSTATUS(st) : 1000 + WTERMSIG(st);
}
static void copy(const char *from, const char *to) {
  static char b[65536];
  int i = open(from, O_RDONLY), o = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
  for (ssize_t n; (n = read(i, b, sizeof b)) > 0;) if (write(o, b, (size_t)n) != n) break;
  close(i); close(o);
}
static long openat2_(int dir, const char *path, uint64_t flags, uint64_t resolve) {
  struct open_how h = {.flags = flags, .resolve = resolve};
  return syscall(SYS_openat2, dir, path, &h, sizeof h);
}

static void lookups(void) {
  char b[PATH_MAX];
  struct stat st;
  struct statfs sf;
  printf("chroot %s", e(chroot(JAIL)));
  printf(" chdir %s", e(chdir("/")));
  printf(" cwd %s /name %s ../../name %s", cwd(), get("/name"), get("../../name"));
  printf(" /proc %s /tmp %s\n", e(access("/proc/self/exe", F_OK)), e(access(TOP, F_OK)));
  // links: absolute from the root, ".." held at it, one on the way, a loop; not followed, and with a slash after
  printf("links %s %s %s %s", get("/abs"), get("/up"), get("/way/name"), get("/loop"));
  printf(" nofollow %s slash %s", get_at(AT_FDCWD, "/abs", O_NOFOLLOW), e(open("/way/", O_NOFOLLOW | O_DIRECTORY)));
  ssize_t n = readlink("/abs", b, sizeof b);
  printf(" text %.*s lstat %d", (int)(n < 0 ? 0 : n), b, lstat("/abs", &st) ? -1 : S_ISLNK(st.st_mode));
  printf(" dir %s %s %s\n", get("/name/.."), get("/name/x"), get("/none/../name"));
  // entries made, moved and removed, through links too
  printf("make %s %s %s", e(mkdir("/d", 0755)), e(mkdir("/way/e", 0755)), e(symlink("/d/file", "/dangling")));
  put("/dangling", "through");
  printf(" %s", get("/d/file"));
  printf(" move %s %s %s", e(rename("/d/file", "/way/e/file")), get("/sub/e/file"), e(link("/way/e/file", "/hard")));
  printf(" gone %s %s %s", e(unlink("/dangling")), e(unlink("/hard")), e(unlink("/way/e/file")));
  printf(" %s %s %s %s", e(rmdir("/d/.")), e(rmdir("/")), e(mkdir("/", 0755)), e(rmdir("/d")));
  printf(" %s\n", e(rmdir("way/e/")));
  // the other calls that take a path
  printf("calls %s %s %s %s", e(chmod("/abs", 0640)), e(chown("/abs", 5, 6)), e(truncate("/abs", 2)), e(statfs("/way", &sf)));
  stat("/name", &st);
  printf(" %o %d:%d %d %s", (unsigned)st.st_mode & 07777, st.st_uid, st.st_gid, (int)st.st_size, e(utimensat(AT_FDCWD, "/abs", NULL, 0)));
  printf(" xattr %s\n", e(getxattr("/none", "user.a", b, sizeof b)));
  // the same names again, what they lead to changed between
  printf("changed %s", get("/turn/inner"));
  unlink("/turn"); symlink("/", "/turn");
  printf(" %s %s", get("/turn/inner"), get("/turn/name2"));
  unlink("/turn"); mkdir("/turn", 0755); put("/turn/inner", "new");
  printf(" %s", get("/turn/inner"));
  rename("/turn", "/turned");
  printf(" %s %s\n", get("/turn/inner"), get("/turned/inner"));
  // openat2's own walk
  int sub = open("/sub", O_RDONLY | O_DIRECTORY), f = (int)openat2_(AT_FDCWD, "/../../abs", O_RDONLY, RESOLVE_NO_MAGICLINKS);
  n = f < 0 ? 0 : read(f, b, sizeof b);
  printf("openat2 %.*s", (int)n, b);
  printf(" beneath %s inroot %s", e(openat2_(sub, "../name", O_RDONLY, RESOLVE_BENEATH)), e(openat2_(sub, "/inner", O_RDONLY, RESOLVE_IN_ROOT)));
  printf(" fd %s %s\n", get_at(sub, "../../../name", 0), get_at(sub, "toname", 0));
  // a link to a name with a slash after it asks for a directory; openat2's walk searches the directories it goes through
  symlink("name/", "/slashed"); symlink("slashed", "/twice"); symlink("sub/", "/subdir");
  printf("asked %s %s %s", get("/slashed"), e(stat("/twice", &st)), get("/subdir/inner"));
  mkdir("/shut", 0700); mkdir("/shut/in", 0755); put("/shut/in/file", "secret"); symlink("shut/in/file", "/toshut");
  fflush(stdout);
  if (!fork()) {
    setuid(1000);
    printf(" shut %s", get("/shut/in/file"));
    for (int k = 0; k < 3; k++) printf(" %s", e(openat2_(AT_FDCWD, k == 1 ? "shut/../name" : k ? "toshut" : "shut/in/file", O_RDONLY, k ? RESOLVE_BENEATH : RESOLVE_NO_MAGICLINKS)));
    printf(" open %s\n", e(openat2_(AT_FDCWD, "sub/inner", O_RDONLY, RESOLVE_BENEATH)));
    fflush(stdout);
    _exit(0);
  }
  wait(NULL);
  // a root in the root
  printf("nested %s", e(chroot("/sub")));
  printf(" cwd %s %s /inner %s ../name %s", cwd(), e(chdir("/")), get("/inner"), get("../name"));
  printf(" fd %s\n", get_at(sub, "../name", 0));
}

static int outside;
static void left_outside(void) {
  chdir(TOP);
  outside = open("/tmp", O_RDONLY | O_DIRECTORY);
  printf("outside %s cwd %s", e(chroot(JAIL)), cwd());
  char *rp = realpath(".", NULL);
  printf(" realpath %s", rp ? rp : e(-1));
  printf(" name %s jail/name %s jail/../name %s", get("name"), get("jail/name"), get("jail/../name"));
  printf(" fd %s", get_at(outside, "chroots/name", 0));
  char l[64], b[PATH_MAX];
  ssize_t n = readlink("../../proc/self/root", b, sizeof b);  // (/proc, from outside)
  printf(" root %.*s", (int)(n < 0 ? 0 : n), b);
  n = readlink("../../proc/self/cwd", b, sizeof b);
  printf(" cwd %.*s", (int)(n < 0 ? 0 : n), b);
  printf(" through %s", get("../../proc/self/cwd/name"));
  // and back out of it, the old way
  printf(" fchdir %s", e(fchdir(outside)));
  for (int k = 0; k < 8; k++) chdir("..");
  printf(" chroot . %s", e(chroot(".")));
  snprintf(l, sizeof l, "/proc/%d/root", getpid());
  n = readlink(l, b, sizeof b);
  printf(" %s root %.*s\n", cwd(), (int)(n < 0 ? 0 : n), b);
}

static void sockets(void) {
  chroot(JAIL);
  chdir("/sub");
  struct sockaddr_un a = {.sun_family = AF_UNIX, .sun_path = "/sub/sock"}, g = {0};
  socklen_t l = sizeof g;
  int s = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0), d = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("socket %s listen %s", e(bind(s, (void *)&a, sizeof a)), e(listen(s, 1)));
  getsockname(s, (void *)&g, &l);
  strcpy(a.sun_path, "sock");
  printf(" name %s connect %s", g.sun_path, e(connect(c, (void *)&a, sizeof a)));
  strcpy(a.sun_path, JAIL "/sub/sock");
  printf(" by the container's %s unlink %s", e(connect(d, (void *)&a, sizeof a)), e(unlink("/sub/sock")));
  int w = inotify_init1(IN_NONBLOCK);
  union { struct inotify_event ev; char room[512]; } u = {0};
  int wd = inotify_add_watch(w, "/way", IN_CREATE);
  put("/sub/new", "x");
  struct pollfd p = {w, POLLIN, 0};
  poll(&p, 1, 3000);
  ssize_t n = read(w, &u, sizeof u);
  printf(" watch %d %s\n", wd > 0, n > 0 ? u.ev.name : "none");
  unlink("/sub/new");
}

static void ordinary(void) {  // another user's: the way above the root not searched, the way below it is
  chroot(JAIL);
  chdir("/");
  mkdir("/shut", 0700); put("/shut/x", "x");
  printf("root %s ", get("/shut/x"));
  setgid(1000); setuid(1000);
  printf("user %s", get("/name2"));
  printf(" closed %s %s %s", get("/closed/x"), get("/closed/../name2"), get("/toclosed"));
  printf(" again %s", get("/shut/x"));
  printf(" chroot %s %s access %s\n", e(chroot("/sub")), e(chroot("/none")), e(access("/name2", W_OK)));
}

static void programs(void) {
  char *none[] = {NULL};
  chroot(JAIL);
  chdir("/");
  char *a[] = {"prog", "exec", NULL};
  fflush(stdout);
  execve("/prog", a, none);
  printf("exec %s\n", e(-1));
}
static void script(void) {
  char *none[] = {NULL};
  chroot(JAIL);
  chdir("/sub");
  char *a[] = {"script", NULL};
  fflush(stdout);
  execve("../script", a, none);
  printf("script %s\n", e(-1));
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOFBF, 8192);
  if (argc > 1) {  // run in the jail
    printf("%s in %s /name %s\n", argv[1], cwd(), get("/name2"));
    return 0;
  }
  umask(022);
  mkdir(TOP, 0700); mkdir(JAIL, 0755); mkdir(JAIL "/sub", 0755); mkdir(JAIL "/closed", 0700);
  put(TOP "/name", "outer"); put(JAIL "/name", "inner"); put(JAIL "/name2", "second"); put(JAIL "/sub/inner", "deep"); put(JAIL "/closed/x", "x");
  symlink("/name", JAIL "/abs"); symlink("../../../name", JAIL "/up"); symlink("/sub", JAIL "/turn"); symlink("/loop", JAIL "/loop");
  symlink("/sub", JAIL "/way"); symlink("../name", JAIL "/sub/name"); symlink("../../name", JAIL "/sub/toname"); symlink("/closed/x", JAIL "/toclosed");
  copy("/proc/self/exe", JAIL "/prog");
  put(JAIL "/script", "#!/sub/../prog script\n");
  chmod(JAIL "/script", 0755);
  printf("errors %s %s\n", e(chroot(JAIL "/none")), e(chroot(JAIL "/name")));
  child(ordinary);
  child(lookups);
  child(left_outside);
  child(sockets);
  child(programs);
  child(script);
  // a root renamed is the same one; the parent's own stays the container's
  int p[2], q[2];
  char c;
  pipe(p); pipe(q);
  fflush(stdout);
  if (!fork()) {
    chroot(JAIL); chdir("/sub");
    write(p[1], "x", 1); read(q[0], &c, 1);
    printf("renamed cwd %s /name2 %s\n", cwd(), get("/name2"));
    fflush(stdout);
    _exit(0);
  }
  read(p[0], &c, 1);
  rename(JAIL, TOP "/moved");
  write(q[1], "x", 1);
  wait(NULL);
  printf("parent %s %s\n", get(TOP "/name"), get("/name"));
  return 0;
}

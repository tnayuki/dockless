// Calls on a tmpfs mount (/t), as Linux's tmpfs answers them: extended attributes kept, a working directory
// renamed followed, inotify's events on it (the engine's own, in Linux's order).
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

// the events an inotify descriptor has, one word each: wd, the first letters of its bits, its name
static void events(int in) {
  char buf[4096];
  static const struct { uint32_t bit; const char *n; } names[] = {
      {IN_ACCESS, "A"}, {IN_MODIFY, "M"}, {IN_ATTRIB, "T"}, {IN_CLOSE_WRITE, "CW"}, {IN_CLOSE_NOWRITE, "CN"},
      {IN_OPEN, "O"}, {IN_MOVED_FROM, "MF"}, {IN_MOVED_TO, "MT"}, {IN_CREATE, "C"}, {IN_DELETE, "D"},
      {IN_DELETE_SELF, "DS"}, {IN_MOVE_SELF, "MS"}, {IN_IGNORED, "I"}, {IN_ISDIR, "/"}};
  long n = read(in, buf, sizeof buf);
  uint32_t cookie = 0;
  for (long at = 0; at < n;) {
    struct inotify_event *e = (struct inotify_event *)(buf + at);
    printf(" %d:", e->wd);
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) if (e->mask & names[k].bit) printf("%s", names[k].n);
    if (e->len) printf(":%s", e->name);
    if (e->cookie) printf(cookie == e->cookie ? "=" : "#"), cookie = e->cookie;
    at += (long)sizeof *e + e->len;
  }
  printf("\n");
}

// a call's answer, its error's name taken at once
#define E(call) ((call) < 0 ? strerror(errno) : "ok")

int main(void) {
  // extended attributes: user., trusted. and security. ones kept, listed, replaced and removed
  int fd = open("/t/x", O_CREAT | O_RDWR, 0644);
  const char *s1 = E(setxattr("/t/x", "user.a", "hello", 5, XATTR_CREATE));
  const char *s2 = E(setxattr("/t/x", "user.a", "hi", 2, XATTR_CREATE));
  const char *s3 = E(setxattr("/t/x", "user.b", "v", 1, XATTR_REPLACE));
  const char *s4 = E(fsetxattr(fd, "trusted.t", "tt", 2, 0));
  char v[64] = {0}, l[256];
  long g1 = getxattr("/t/x", "user.a", v, sizeof v);
  long g2 = fgetxattr(fd, "user.a", NULL, 0);
  long g3 = getxattr("/t/x", "user.a", v, 2);
  int ge3 = errno;
  long g4 = getxattr("/t/x", "user.none", v, sizeof v);
  int ge4 = errno;
  long n = listxattr("/t/x", l, sizeof l);
  int names = 0;
  for (long at = 0; n > 0 && at < n; at += (long)strlen(l + at) + 1) names += !strcmp(l + at, "user.a") || !strcmp(l + at, "trusted.t");
  const char *r1 = E(removexattr("/t/x", "user.a"));
  const char *r2 = E(fremovexattr(fd, "user.a"));
  printf("xattr %s %s %s %s %ld %.5s %ld %ld %s %ld %s %ld %d %s %s\n", s1, s2, s3, s4, g1, v, g2, g3,
         strerror(ge3), g4, strerror(ge4), n, names, r1, r2);
  close(fd);
  // the working directory renamed: it follows the directory (relative names, getcwd)
  mkdir("/t/d", 0755);
  chdir("/t/d");
  rename("/t/d", "/t/e");
  int rf = open("f", O_CREAT | O_WRONLY, 0644);
  char cwd[256] = "";
  getcwd(cwd, sizeof cwd);
  printf("cwd %d %s %s\n", rf >= 0, cwd, E(access("/t/e/f", F_OK)));
  // inotify: a directory's and a file's watches; an IN_ONESHOT one ends with its first event
  int in = inotify_init1(IN_NONBLOCK);
  mkdir("/t/w", 0755);
  close(open("/t/w/k", O_CREAT | O_WRONLY, 0644));
  int dw = inotify_add_watch(in, "/t/w", IN_ALL_EVENTS);
  int ff = open("/t/w/f", O_CREAT | O_RDWR, 0644);
  int fw = inotify_add_watch(in, "/t/w/f", IN_ALL_EVENTS);
  int kw = inotify_add_watch(in, "/t/w/k", IN_DELETE_SELF | IN_ATTRIB);
  write(ff, "abc", 3);
  pread(ff, v, 3, 0);
  close(ff);
  ff = open("/t/w/f", O_RDONLY);
  close(ff);
  chmod("/t/w/f", 0600);
  printf("inotify %d %d %d", dw, fw, kw);
  events(in);
  rename("/t/w/f", "/t/w/g");
  rename("/t/w/g", "/t/w/k");
  mkdir("/t/w/s", 0755);
  unlink("/t/w/k");
  rmdir("/t/w/s");
  printf("inotify");
  events(in);
  int ow = inotify_add_watch(in, "/t/w", IN_CREATE | IN_ONESHOT);
  close(open("/t/w/h", O_CREAT | O_WRONLY, 0644));
  close(open("/t/w/i", O_CREAT | O_WRONLY, 0644));
  printf("oneshot %d", ow == dw);
  events(in);
  return 0;
}

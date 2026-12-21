// Calls on a tmpfs mount (/t), as Linux's tmpfs answers them: extended attributes kept, a working directory
// renamed followed, inotify's events on it (the engine's own, in Linux's order), dnotify's
// signals (within the call that made the change).
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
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

// dnotify's signals: each one's descriptor (si_fd), SIGIO's counted
static int dn_fds[16], dn_n, dn_io;
static void dn_handler(int sig, siginfo_t *si, void *uc) {
  (void)uc;
  if (sig == SIGIO) dn_io++;
  else if (dn_n < 16 && si->si_code == POLL_MSG) dn_fds[dn_n++] = si->si_fd;
}
static void dn_print(const char *what, int a, int b) {
  printf(" %s", what);
  for (int k = 0; k < dn_n; k++) printf("%c", dn_fds[k] == a ? 'p' : dn_fds[k] == b ? 's' : '?');
  dn_n = 0;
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
  // an unlinked file still open: its writes told to the directory's watch by the name it had, not with IN_EXCL_UNLINK;
  // /proc/self/fdinfo's lines (an inotify descriptor's watch masks; a file's position and flags)
  {
    int in2 = inotify_init1(IN_NONBLOCK);
    int uw = inotify_add_watch(in2, "/t/w", IN_MODIFY), xw = -1;
    int uf = open("/t/w/u", O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    unlink("/t/w/u");
    write(uf, "ab", 2);
    printf("unlinked %d", uw);
    events(in2);
    inotify_rm_watch(in2, uw);
    xw = inotify_add_watch(in2, "/t/w", IN_MODIFY | IN_EXCL_UNLINK | IN_ONESHOT);
    write(uf, "c", 1);
    printf("excl %d", xw);
    events(in2);
    char fi[128], line[256];
    snprintf(fi, sizeof fi, "/proc/self/fdinfo/%d", in2);
    FILE *f = fopen(fi, "r");
    unsigned mk = 0;
    while (f && fgets(line, sizeof line, f)) if (sscanf(line, "inotify wd:%*x ino:%*x sdev:%*x mask:%x", &mk) == 1) break;
    if (f) fclose(f);
    snprintf(fi, sizeof fi, "/proc/self/fdinfo/%d", uf);
    f = fopen(fi, "r");
    long long pos = -1;
    unsigned fl = 0;
    while (f && fgets(line, sizeof line, f)) { sscanf(line, "pos: %lld", &pos); sscanf(line, "flags: %o", &fl); }
    if (f) fclose(f);
    printf("fdinfo %x %lld %o\n", mk, pos, fl & 03777777);
    close(uf);
    close(in2);
  }
  // dnotify: F_SETSIG's signal with the descriptor, a directory's own change and its entries'; DN_RENAME only
  // for a rename within it; without DN_MULTISHOT once, and SIGIO without F_SETSIG
  struct sigaction sa = {0};
  sa.sa_sigaction = dn_handler;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGRTMIN + 1, &sa, NULL);
  sigaction(SIGIO, &sa, NULL);
  mkdir("/t/n", 0700);
  close(open("/t/a", O_CREAT | O_WRONLY, 0644));
  int pd = open("/t", O_RDONLY), sd = open("/t/n", O_RDONLY);
  int f1 = fcntl(pd, F_SETSIG, SIGRTMIN + 1), f2 = fcntl(sd, F_SETSIG, SIGRTMIN + 1);
  int f3 = fcntl(pd, F_NOTIFY, DN_ATTRIB | DN_RENAME | DN_MULTISHOT), f4 = fcntl(sd, F_NOTIFY, DN_ATTRIB | DN_RENAME | DN_MULTISHOT);
  printf("dnotify %d %d %d %d %d", f1, f2, f3, f4, fcntl(pd, F_GETSIG) == SIGRTMIN + 1);
  chmod("/t/n", 0755);
  dn_print("chmod", pd, sd);
  rename("/t/a", "/t/b");
  dn_print("rename", pd, sd);
  rename("/t/b", "/t/n/b");
  dn_print("out", pd, sd);
  int xd = open("/t/x", O_RDONLY);
  printf(" file %s", E(fcntl(xd, F_NOTIFY, DN_CREATE)));
  int qd = open("/t/n", O_RDONLY);
  fcntl(qd, F_NOTIFY, DN_CREATE);
  close(open("/t/n/c1", O_CREAT | O_WRONLY, 0644));
  close(open("/t/n/c2", O_CREAT | O_WRONLY, 0644));
  printf(" sigio %d\n", dn_io);
  // O_TMPFILE: no name in its directory (rmdir takes it), written and read; linkat from /proc/self/fd names it,
  // with its mode (the umask's), the same file behind the descriptor after; O_EXCL's never named; not a directory
  {
    mkdir("/t/o", 0700);
    umask(022);
    int tf = open("/t/o", O_TMPFILE | O_RDWR, 0666), xf = open("/t/o", O_TMPFILE | O_RDWR | O_EXCL, 0600);
    write(tf, "hello", 5);
    char pp[64], rb[8] = {0};
    snprintf(pp, sizeof pp, "/proc/self/fd/%d", tf);
    const char *rd = E(rmdir("/t/o"));
    mkdir("/t/o", 0700);
    const char *ln = E(linkat(AT_FDCWD, pp, AT_FDCWD, "/t/o/named", AT_SYMLINK_FOLLOW));
    write(tf, "!", 1);
    struct stat ls;
    stat("/t/o/named", &ls);
    int nf = open("/t/o/named", O_RDONLY);
    read(nf, rb, sizeof rb - 1);
    snprintf(pp, sizeof pp, "/proc/self/fd/%d", xf);
    const char *lx = E(linkat(AT_FDCWD, pp, AT_FDCWD, "/t/o/x", AT_SYMLINK_FOLLOW));
    printf("tmpfile %s %s %o %s %s %s %s\n", rd, ln, ls.st_mode & 07777, rb, lx, E(open("/t/x", O_TMPFILE | O_RDWR, 0600)),
           E(open("/t/o", O_TMPFILE | O_RDONLY, 0600)));
  }
  // F_CREATED_QUERY (1028): the open that made the descriptor made its file, or not
  int c1 = open("/t/q", O_CREAT | O_RDONLY, 0600), c2 = open("/t/q", O_RDONLY), c3 = open("/t/q", O_CREAT | O_RDONLY, 0600);
  printf("created %d %d %d\n", fcntl(c1, 1028, 0), fcntl(c2, 1028, 0), fcntl(c3, 1028, 0));
  // more events than a queue takes (max_queued_events), written faster than anything reads: the first 16,384 and
  // then IN_Q_OVERFLOW, last
  {
    int fd = open("/t/many", O_CREAT | O_RDWR, 0644), in3 = inotify_init1(IN_NONBLOCK), n = 0, last = 0, over = 0;
    char c = 'x';
    pwrite(fd, &c, 1, 0);
    inotify_add_watch(in3, "/t/many", IN_ACCESS | IN_MODIFY);
    for (int k = 0; k < 10000; k++) { pread(fd, &c, 1, 0); pwrite(fd, &c, 1, 0); }
    static char many[65536];
    for (long got; (got = read(in3, many, sizeof many)) > 0;)
      for (long at = 0; at < got;) {
        struct inotify_event *e = (struct inotify_event *)(many + at);
        last = e->mask == IN_Q_OVERFLOW && e->wd == -1;
        if (last) over++; else n++;
        at += (long)sizeof *e + e->len;
      }
    printf("overflow %d %d %d\n", n, over, last);
    close(fd);
    close(in3);
    unlink("/t/many");
  }
  return 0;
}

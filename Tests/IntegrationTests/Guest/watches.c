// inotify as Linux reports it (Docker 29 on Linux 6.8 printed the same up to "etc"; the reads and listing after
// as fs/notify gives them): watches on directories and a file, and the events of a sequence of changes, reads
// and listings: "step: [watched-path EVENTS cookie-number name]..."
#include <sys/inotify.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <errno.h>
#include <dirent.h>
static const char *names[] = {"ACCESS","MODIFY","ATTRIB","CLOSE_WRITE","CLOSE_NOWRITE","OPEN","MOVED_FROM","MOVED_TO","CREATE","DELETE","DELETE_SELF","MOVE_SELF"};
static int fd; static char *paths[64]; static int wds[64], nw;
static void add(const char *p, uint32_t m) { int w = inotify_add_watch(fd, p, m); if (w < 0) { printf("add %s: %s\n", p, strerror(errno)); return; } wds[nw] = w; paths[nw++] = strdup(p); }
static void drain(const char *step) {
  usleep(300000);
  char buf[8192]; ssize_t n; uint32_t lastcookie = 0; int cn = 0;
  printf("%s:", step);
  while ((n = read(fd, buf, sizeof buf)) > 0) {
    for (char *p = buf; p < buf + n;) {
      struct inotify_event *e = (void *)p;
      const char *w = "?"; for (int i = 0; i < nw; i++) if (wds[i] == e->wd) w = paths[i];
      printf(" [%s", w);
      for (int b = 0; b < 12; b++) if (e->mask & (1u << b)) printf(" %s", names[b]);
      if (e->mask & IN_ISDIR) printf(" ISDIR");
      if (e->mask & IN_IGNORED) printf(" IGNORED");
      if (e->cookie) { if (e->cookie != lastcookie) { lastcookie = e->cookie; cn++; } printf(" c%d", cn); }
      if (e->len) printf(" %s", e->name);
      printf("]");
      p += sizeof *e + e->len;
    }
  }
  printf("\n");
}
int main(int argc, char **argv) {
  const char *d = argc > 1 ? argv[1] : "/w";
  char p[512], q[512];
  fd = inotify_init1(IN_NONBLOCK);
  uint32_t m = IN_MODIFY|IN_ATTRIB|IN_CLOSE_WRITE|IN_MOVED_FROM|IN_MOVED_TO|IN_CREATE|IN_DELETE|IN_DELETE_SELF|IN_MOVE_SELF;
  mkdir(d, 0755);
  snprintf(p, sizeof p, "%s/sub", d); mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/f", d); close(open(p, O_CREAT|O_WRONLY, 0644));
  add(d, m); snprintf(p, sizeof p, "%s/sub", d); add(p, m); snprintf(p, sizeof p, "%s/f", d); add(p, m);
  add("/etc", IN_CREATE|IN_DELETE|IN_MOVED_TO);
  drain("start");
  snprintf(p, sizeof p, "%s/Makefile", d); int f = open(p, O_CREAT|O_WRONLY, 0644); drain("create");
  write(f, "x", 1); close(f); drain("write");
  snprintf(q, sizeof q, "%s/makefile", d); close(open(q, O_CREAT|O_WRONLY, 0644)); drain("create2");
  chmod(p, 0600); drain("chmod");
  snprintf(q, sizeof q, "%s/sub/M", d); rename(p, q); drain("rename");
  snprintf(p, sizeof p, "%s/f", d); f = open(p, O_WRONLY|O_APPEND); write(f, "y", 1); close(f); drain("append");
  unlink(q); drain("unlink");
  snprintf(q, sizeof q, "%s/f2", d); rename(p, q); drain("movefile");
  unlink(q); drain("unlinkwatched");
  snprintf(p, sizeof p, "%s/sub", d); rmdir(p); drain("rmdir");
  close(open("/etc/newone", O_CREAT|O_WRONLY, 0644)); unlink("/etc/newone"); drain("etc");
  // a file read and a directory listed: their opens, reads and closes
  snprintf(p, sizeof p, "%s/r", d); f = open(p, O_CREAT|O_WRONLY, 0644); write(f, "z", 1); close(f); drain("rfile");
  uint32_t rd = IN_OPEN|IN_ACCESS|IN_CLOSE_NOWRITE;
  add(d, m|rd); add(p, rd);
  char c; f = open(p, O_RDONLY); read(f, &c, 1); close(f); drain("read");
  DIR *dp = opendir(d); while (readdir(dp)) {} closedir(dp); drain("readdir");
  return 0;
}

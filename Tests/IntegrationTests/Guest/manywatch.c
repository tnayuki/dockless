// inotify on a bind mount: many watches added one by one while the Mac makes files in the directories watched by
// then ("progress" says how many), so each is to be told, once; then the watches removed and added anew, right after
// the Mac's last writes ("removed" asks for them, "written" follows), told of nothing older. Other instances come
// and go meanwhile
#include <sys/inotify.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define N 600
static int in, wds[N], seen[N];
// the directories: the first third deepest, each next one higher (watches come to be in wider parts of the mount)
static const char *dir(int i) {
  static char p[64];
  snprintf(p, sizeof p, i < N / 3 ? "/t/x/y/d%d" : i < 2 * N / 3 ? "/t/x/d%d" : "/t/d%d", i);
  return p;
}
static int of(int wd) { for (int i = 0; i < N; i++) if (wds[i] == wd) return i; return -1; }
static int took(const char *last, int print) {  // events until the file last is made; 0 when none comes for 10 s
  static char buf[65536] __attribute__((aligned(8)));
  for (struct pollfd pf = {in, POLLIN, 0}; poll(&pf, 1, 10000) > 0;) {
    long n = read(in, buf, sizeof buf);
    int done = 0;
    for (long at = 0; at < n;) {
      struct inotify_event *e = (struct inotify_event *)(buf + at);
      at += (long)sizeof *e + e->len;
      int i = of(e->wd);
      if ((e->mask & IN_CREATE) && i >= 0 && !strcmp(e->name, "m")) seen[i]++;
      if (print) printf(" %d:%s%s%s%s", i, e->mask & IN_CREATE ? "C" : "", e->mask & IN_MODIFY ? "M" : "", e->mask & IN_IGNORED ? "I" : "", e->len ? e->name : "");
      if (e->len && !strcmp(e->name, last)) done = 1;
    }
    if (done) return 1;
  }
  return 0;
}

int main(void) {
  in = inotify_init1(IN_NONBLOCK);
  for (int i = 0; i < N; i++) if (mkdir(dir(i), 0755)) return 1;
  int progress = open("/t/progress", O_CREAT | O_WRONLY, 0644);
  for (int i = 0; i < N; i++) {
    if ((wds[i] = inotify_add_watch(in, dir(i), IN_CREATE)) < 0) return 2;
    int n = i + 1;
    if (pwrite(progress, &n, sizeof n, 0) != sizeof n) return 3;
    if (i % 10 == 0) {
      int other = inotify_init1(0);
      if (inotify_add_watch(other, dir(i), IN_CREATE) < 0 || inotify_add_watch(other, "/t", IN_CREATE) < 0) return 4;
      close(other);
    }
    usleep(1000);
  }
  int ok = took("done", 0), told = 0, again = 0;
  for (int i = 0; i < N; i++) { told += seen[i] > 0; again += seen[i] > 1; }
  printf("told %d again %d%s\n", told, again, ok ? "" : " no end");
  for (int i = 0; i < N; i++) if (inotify_rm_watch(in, wds[i])) return 5;
  close(in);
  in = inotify_init1(IN_NONBLOCK);
  close(open("/t/removed", O_CREAT | O_WRONLY, 0644));
  for (int waits = 0; access("/t/written", F_OK) && waits < 100000; waits++) usleep(100);
  for (int i = 0; i < N; i++) {
    const char *p = i == 1 ? "/t/file" : dir(i);
    if ((wds[i] = inotify_add_watch(in, p, IN_CREATE | IN_MODIFY | (i == 0 ? IN_ONESHOT : 0))) < 0) return 6;
    if (i % 2) continue;  // (each other one twice)
    if (inotify_rm_watch(in, wds[i]) || (wds[i] = inotify_add_watch(in, p, IN_CREATE | IN_MODIFY | (i == 0 ? IN_ONESHOT : 0))) < 0) return 7;
  }
  usleep(200000);  // (an older change's event would have come by then)
  static char buf[65536] __attribute__((aligned(8)));
  int older = 0;
  for (long n; (n = read(in, buf, sizeof buf)) > 0;)  // (IN_IGNORED of those removed, and no other)
    for (long at = 0; at < n;) {
      struct inotify_event *e = (struct inotify_event *)(buf + at);
      at += (long)sizeof *e + e->len;
      older += e->mask != IN_IGNORED || of(e->wd) >= 0;
    }
  printf("older %d\n", older);
  close(open("/t/again", O_CREAT | O_WRONLY, 0644));
  printf("again");
  ok = took("last", 1);
  printf("%s\n", ok ? "" : " no end");
  return 0;
}

// inotify on a bind mount while the Mac changes it: the Mac's changes (FSEvents) and the container's own
// (the engine's, once: not again from FSEvents), until the Mac makes "done"
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  const char *d = argc > 1 ? argv[1] : "/t";
  static const struct { uint32_t bit; const char *n; } names[] = {
      {IN_MODIFY, "M"}, {IN_ATTRIB, "T"}, {IN_CLOSE_WRITE, "CW"}, {IN_MOVED_FROM, "MF"},
      {IN_MOVED_TO, "MT"}, {IN_CREATE, "C"}, {IN_DELETE, "D"}};
  int in = inotify_init1(IN_NONBLOCK);
  if (inotify_add_watch(in, d, IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE) < 0) return 1;
  char p[512];
  snprintf(p, sizeof p, "%s/ready", d);
  close(open(p, O_CREAT | O_WRONLY, 0644));
  struct sockaddr_un un = {.sun_family = AF_UNIX};  // (a socket's file, made by its bind)
  snprintf(un.sun_path, sizeof un.sun_path, "%s/sock", d);
  if (bind(socket(AF_UNIX, SOCK_STREAM, 0), (struct sockaddr *)&un, sizeof un)) return 2;
  printf("events");
  for (int done = 0, waits = 0; !done && waits < 300;) {
    struct pollfd pf = {in, POLLIN, 0};
    if (poll(&pf, 1, 100) <= 0) { waits++; continue; }
    char buf[4096];
    long n = read(in, buf, sizeof buf);
    for (long at = 0; at < n;) {
      struct inotify_event *e = (struct inotify_event *)(buf + at);
      printf(" ");
      for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) if (e->mask & names[k].bit) printf("%s", names[k].n);
      if (e->len) printf(":%s", e->name);
      if (e->len && !strcmp(e->name, "done")) done = 1;
      at += (long)sizeof *e + e->len;
    }
  }
  printf("\n");
  return 0;
}

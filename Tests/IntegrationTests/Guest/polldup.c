// polldup: poll with one descriptor in more than one entry, as Linux answers it (checked on 6.8): each
// entry for what it asked (the Mac's poll answers only the last such entry, the others 0); a dup of it
// too, a file, nothing ready (no entry made ready by another's), one not open, negative ones
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <unistd.h>

static void show(const char *tag, struct pollfd *p, int n, int timeout) {
  int r = poll(p, n, timeout);
  printf("%-12s poll=%d", tag, r);
  for (int k = 0; k < n; k++) printf(" %x", p[k].revents);
  printf("\n");
}

int main(void) {
  int pp[2];
  pipe(pp);
  write(pp[1], "x", 1);
  struct pollfd a[2] = {{pp[0], POLLIN, 0}, {pp[0], POLLIN | POLLOUT, 0}};
  show("read twice", a, 2, 1000);
  struct pollfd b[2] = {{pp[1], POLLOUT, 0}, {pp[1], POLLIN, 0}};
  show("write twice", b, 2, 1000);
  int d = dup(pp[0]);
  struct pollfd c[3] = {{pp[0], POLLIN, 0}, {d, POLLIN, 0}, {pp[1], POLLOUT, 0}};
  show("dup", c, 3, 1000);
  int f = open("/etc/hostname", O_RDONLY);
  struct pollfd e[2] = {{f, POLLIN, 0}, {f, POLLIN | POLLOUT, 0}};
  show("file twice", e, 2, 1000);
  int q[2];
  pipe(q);
  struct pollfd g[2] = {{q[0], POLLIN, 0}, {q[0], POLLIN, 0}};
  show("none ready", g, 2, 50);
  int gone = dup(q[0]);
  close(gone);
  struct pollfd h[3] = {{gone, POLLIN, 0}, {gone, POLLOUT, 0}, {pp[0], POLLIN, 0}};
  show("not open", h, 3, 1000);
  struct pollfd i[3] = {{-1, POLLIN, 0}, {-1, POLLIN, 0}, {pp[0], POLLIN, 0}};
  show("negative", i, 3, 1000);
  return 0;
}

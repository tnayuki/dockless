// splice, tee and vmsplice on descriptors that are no pipe though the engine keeps them as one (a signalfd, an
// inotify instance, a pidfd), and from a unix stream with no peer: Linux's errors, and nothing waited for
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static const char *e(long r) { return r >= 0 ? "ok" : errno == EINVAL ? "EINVAL" : errno == EBADF ? "EBADF" : strerror(errno); }
int main(void) {
  int p[2], q[2], s[2];
  sigset_t none;
  sigemptyset(&none);
  if (pipe(p) || pipe(q) || socketpair(AF_UNIX, SOCK_STREAM, 0, s) || write(q[1], "x", 1) != 1) return 1;
  int file = open("/tmp/anonsplice", O_RDWR | O_CREAT | O_TRUNC, 0600);
  int fds[3] = {signalfd(-1, &none, 0), inotify_init(), (int)syscall(SYS_pidfd_open, getpid(), 0)};
  const char *names[3] = {"signalfd", "inotify", "pidfd"};
  unlink("/tmp/anonsplice");
  for (int k = 0; k < 3; k++) {
    int f = fds[k];
    struct iovec v = {"y", 1};
    printf("%s", names[k]);
    printf(" pipe %s", e(splice(f, NULL, p[1], NULL, 1, 0)));
    printf(" file %s", e(splice(f, NULL, file, NULL, 1, 0)));
    printf(" socket %s", e(splice(f, NULL, s[0], NULL, 1, 0)));
    printf(" into %s", splice(q[0], NULL, f, NULL, 1, 0) < 0 ? "refused" : "ok");
    printf(" tee %s", e(tee(f, p[1], 1, 0)));
    printf(" vmsplice %s\n", e(vmsplice(f, &v, 1, 0)));
  }
  int u = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("unconnected %s", e(splice(u, NULL, p[1], NULL, 1, 0)));
  printf(" pipes %s\n", e(splice(q[0], NULL, p[1], NULL, 1, 0)));
  return 0;
}

// sync, sendfile, wait and futex arguments as Linux checks them: fsync on a pipe or socket (EINVAL),
// sync_file_range on a character device (ESPIPE), sendfile's descriptors (EBADF, EINVAL), waitpid(INT_MIN)
// (ESRCH), a shared futex on memory not mapped (EFAULT), a negative requeue count (EINVAL)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EINVAL ? "EINVAL" : errno == ESPIPE ? "ESPIPE" : errno == EBADF ? "EBADF" : errno == ESRCH ? "ESRCH"
       : errno == EFAULT ? "EFAULT" : "?";
}

int main(void) {
  int p[2], s[2];
  pipe(p);
  socketpair(AF_UNIX, SOCK_STREAM, 0, s);
  printf("fsync %s", e(fsync(p[0])));
  printf(" %s", e(fdatasync(s[0])));
  int null = open("/dev/null", O_RDWR);
  printf(" range %s\n", e(sync_file_range(null, 0, 0, 0)));
  int in = open("/etc/passwd", O_RDONLY), wo = open("/tmp/sendout", O_WRONLY | O_CREAT | O_TRUNC, 0600);
  int ro = open("/tmp/sendout", O_RDONLY), ap = open("/tmp/sendout", O_WRONLY | O_APPEND);
  printf("sendfile %s", e(sendfile(ro, in, NULL, 1)));
  printf(" %s", e(sendfile(wo, wo, NULL, 1)));
  printf(" %s", e(sendfile(ap, in, NULL, 1)));
  printf(" %s\n", e(sendfile(wo, in, NULL, 1)));
  printf("wait %s\n", e(waitpid(INT_MIN, NULL, WNOHANG)));
  void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  munmap(m, 4096);
  printf("futex %s", e(syscall(SYS_futex, m, FUTEX_WAKE, 1, NULL, NULL, 0)));
  int w = 0, w2 = 0;
  printf(" %s", e(syscall(SYS_futex, &w, FUTEX_CMP_REQUEUE, -1, 1, &w2, 0)));
  printf(" %s\n", e(syscall(SYS_futex, &w, FUTEX_CMP_REQUEUE, 1, (void *)-1L, &w2, 0)));
  return 0;
}

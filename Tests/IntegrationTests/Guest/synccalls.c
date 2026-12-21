// sync, sendfile, wait and futex arguments as Linux checks them: fsync on a pipe or socket (EINVAL),
// sync_file_range on a character device (ESPIPE), sendfile's descriptors (EBADF, EINVAL), waitpid(INT_MIN)
// (ESRCH), a shared futex on memory not mapped (EFAULT), a negative requeue count (EINVAL), pwrite on an
// O_APPEND file (appends, the offset stays), poll on a pipe with no writers and nothing left (POLLHUP alone),
// SEEK_DATA and SEEK_HOLE, a pipe made a page by F_SETPIPE_SZ (writes, poll and epoll meet it)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <linux/futex.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EINVAL ? "EINVAL" : errno == ESPIPE ? "ESPIPE" : errno == EBADF ? "EBADF" : errno == ESRCH ? "ESRCH"
       : errno == EFAULT ? "EFAULT" : errno == EAGAIN ? "EAGAIN" : "?";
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
  printf("wait %s", e(waitpid(INT_MIN, NULL, WNOHANG)));
  printf(" fadvise %ld", syscall(SYS_fadvise64, in, 0, 0, 0));
  printf(" %s", e(syscall(SYS_fadvise64, in, 0, 0, 6)));
  int img = open("/bin/sh", O_RDONLY);  // (the image's file: its own descriptor)
  printf(" %s %s\n", e(syscall(SYS_fadvise64, img, 0, 0, 3)), e(syscall(SYS_fadvise64, img, 0, 0, 6)));
  void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  munmap(m, 4096);
  printf("futex %s", e(syscall(SYS_futex, m, FUTEX_WAKE, 1, NULL, NULL, 0)));
  int w = 0, w2 = 0;
  printf(" %s", e(syscall(SYS_futex, &w, FUTEX_CMP_REQUEUE, -1, 1, &w2, 0)));
  printf(" %s\n", e(syscall(SYS_futex, &w, FUTEX_CMP_REQUEUE, 1, (void *)-1L, &w2, 0)));
  int a = open("/tmp/append", O_RDWR | O_CREAT | O_TRUNC | O_APPEND, 0644);
  write(a, "abcd", 4);
  lseek(a, 1, SEEK_SET);
  pwrite(a, "ef", 2, 0);
  long cur = lseek(a, 0, SEEK_CUR);
  printf("pwrite %ld %ld", cur, (long)lseek(a, 0, SEEK_END));
  int pp[2];
  pipe(pp);
  write(pp[1], "x", 1);
  close(pp[1]);
  struct pollfd pf = {pp[0], POLLIN, 0};
  char ch;
  int n = poll(&pf, 1, -1);
  printf(" poll %d %#x", n, pf.revents);
  read(pp[0], &ch, 1);
  n = poll(&pf, 1, -1);
  printf(" %d %#x\n", n, pf.revents);
  int sp = open("/tmp/sparse", O_RDWR | O_CREAT | O_TRUNC, 0644);
  ftruncate(sp, 1 << 20);
  pwrite(sp, "x", 1, 1 << 19);
  long data = lseek(sp, 0, SEEK_DATA);
  printf("seek %ld %ld\n", data, (long)lseek(sp, 0, SEEK_HOLE));
  int ps[2];
  pipe2(ps, O_NONBLOCK);
  long set = fcntl(ps[0], F_SETPIPE_SZ, 0);
  printf("pipesz %ld %d", set, fcntl(ps[1], F_GETPIPE_SZ));
  char pb[4096] = {0};
  long w1 = write(ps[1], pb, sizeof pb);
  printf(" %ld %s", w1, e(write(ps[1], pb, 1)));
  struct pollfd po = {ps[1], POLLOUT, 0};
  int ep = epoll_create1(0);
  struct epoll_event ev = {EPOLLOUT | EPOLLET, {.fd = ps[1]}}, got;
  epoll_ctl(ep, EPOLL_CTL_ADD, ps[1], &ev);
  int n1 = poll(&po, 1, 0), e1 = epoll_wait(ep, &got, 1, 0);
  read(ps[0], pb, 2048);
  int n2 = poll(&po, 1, 0), e2 = epoll_wait(ep, &got, 1, 0);
  read(ps[0], pb, 2048);
  int n3 = poll(&po, 1, 0), e3 = epoll_wait(ep, &got, 1, 0);
  printf(" poll %d %d %d epoll %d %d %d", n1, n2, n3, e1, e2, e3);
  write(ps[1], pb, sizeof pb);
  fcntl(ps[1], F_SETFL, 0);
  fflush(stdout);
  pid_t wc = fork();
  if (!wc) { write(ps[1], "y", 1); _exit(0); }  // (blocked until the pipe has a byte's room)
  usleep(200000);
  int still = waitpid(wc, NULL, WNOHANG) == 0;
  read(ps[0], pb, sizeof pb);
  waitpid(wc, NULL, 0);
  printf(" blocked %d\n", still);
  return 0;
}

// later calls LTP reaches, as Linux answers them: vhangup and settimeofday without their capabilities (EPERM),
// readahead on a file, a pipe, a closed descriptor, cachestat's pages of a file and its bad flags, fchmodat2's
// flags (AT_SYMLINK_NOFOLLOW on a file and on a symlink); native AIO: io_setup's checks, a write and a read
// through io_submit and their events, io_submit's errors, RWF_NOWAIT on an empty pipe (the event's EAGAIN), an
// eventfd told (IOCB_FLAG_RESFD), io_getevents, io_cancel and io_destroy on a bad context
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <linux/aio_abi.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(SYS_settimeofday) && defined(SYS_settimeofday_time32)
#define SYS_settimeofday SYS_settimeofday_time32  // (i386's, its own struct timeval)
#endif
#ifndef SYS_cachestat
#define SYS_cachestat 451
#endif
#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif

static const char *E(long r) {
  static char b[8][16];
  static int k;
  if (r >= 0) return "ok";
  char *s = b[k++ & 7];
  snprintf(s, 16, "%s", errno == EPERM ? "EPERM" : errno == EBADF ? "EBADF" : errno == EINVAL ? "EINVAL" :
           errno == ENOENT ? "ENOENT" : errno == EFAULT ? "EFAULT" : errno == EAGAIN ? "EAGAIN" : errno == EOPNOTSUPP ? "EOPNOTSUPP" : errno == ENOSYS ? "ENOSYS" : "other");
  if (!strcmp(s, "other")) snprintf(s, 16, "e%d", errno);
  return s;
}
#define P(...) do { printf(__VA_ARGS__); fflush(stdout); } while (0)

int main(void) {
  // without root's capabilities (nobody)
  if (!fork()) {
    if (setreuid(65534, 65534)) return 1;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    long a = syscall(SYS_vhangup);
    const char *ea = E(a);
    long b = syscall(SYS_settimeofday, &tv, NULL);
    P("vhangup %s settimeofday %s\n", ea, E(b));
    _exit(0);
  }
  wait(NULL);

  int fd = open("/tmp/newcalls.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
  char page[4096];
  memset(page, 'a', sizeof page);
  for (int i = 0; i < 3; i++) write(fd, page, sizeof page);
  write(fd, page, 10);
  int pfd[2];
  pipe(pfd);
  long r1 = syscall(SYS_readahead, fd, 0, 4096);
  const char *e1 = E(r1);
  long r2 = syscall(SYS_readahead, pfd[0], 0, 4096);
  const char *e2 = E(r2);
  long r3 = syscall(SYS_readahead, 999, 0, 4096);
  P("readahead %s %s %s\n", e1, e2, E(r3));

  struct { uint64_t off, len; } range = {0, 0};
  uint64_t cs[5];
  memset(cs, 0xff, sizeof cs);
  long c1 = syscall(SYS_cachestat, fd, &range, cs, 0);
  P("cachestat %s %llu %llu", E(c1), (unsigned long long)cs[0], (unsigned long long)cs[1]);
  range.off = 4096; range.len = 4096;
  c1 = syscall(SYS_cachestat, fd, &range, cs, 0);
  P(" %llu", (unsigned long long)cs[0]);
  c1 = syscall(SYS_cachestat, fd, &range, cs, 1);
  P(" %s\n", E(c1));

  symlink("/tmp/newcalls.bin", "/tmp/newcalls.lnk");
  long f1 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.bin", 0600, AT_SYMLINK_NOFOLLOW);
  const char *ef1 = E(f1);
  struct stat st;
  stat("/tmp/newcalls.bin", &st);
  long f2 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.lnk", 0640, AT_SYMLINK_NOFOLLOW);
  const char *ef2 = E(f2);
  long f3 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.lnk", 0640, -1);
  const char *ef3 = E(f3);
  long f4 = syscall(SYS_fchmodat2, -1, "newcalls.bin", 0640, 0);
  const char *ef4 = E(f4);
  long f5 = syscall(SYS_fchmodat2, AT_FDCWD, "/tmp/newcalls.lnk", 0640, 0);
  const char *ef5 = E(f5);
  struct stat st2;
  stat("/tmp/newcalls.bin", &st2);
  P("fchmodat2 %s %o %s %s %s %s %o\n", ef1, st.st_mode & 0777, ef2, ef3, ef4, ef5, st2.st_mode & 0777);

  aio_context_t ctx = 0, bad = 1;
  long s1 = syscall(SYS_io_setup, 1, NULL);
  const char *es1 = E(s1);
  long s2 = syscall(SYS_io_setup, 1, &bad);
  const char *es2 = E(s2);
  long s3 = syscall(SYS_io_setup, (long)-1, &ctx);
  const char *es3 = E(s3);
  long s4 = syscall(SYS_io_setup, 65537, &ctx);
  const char *es4 = E(s4);
  long s5 = syscall(SYS_io_setup, 4, &ctx);
  P("io_setup %s %s %s %s %s\n", es1, es2, es3, es4, E(s5));

  char wbuf[16] = "hello aio", rbuf[16] = {0};
  struct iocb w = {0}, rd = {0};
  w.aio_data = 7; w.aio_fildes = fd; w.aio_lio_opcode = IOCB_CMD_PWRITE; w.aio_buf = (uintptr_t)wbuf; w.aio_nbytes = 9; w.aio_offset = 100;
  rd.aio_data = 8; rd.aio_fildes = fd; rd.aio_lio_opcode = IOCB_CMD_PREAD; rd.aio_buf = (uintptr_t)rbuf; rd.aio_nbytes = 9; rd.aio_offset = 100;
  struct iocb *list[2] = {&w, &rd};
  long n = syscall(SYS_io_submit, ctx, 2, list);
  struct io_event ev[4];
  struct timespec ts = {1, 0};
  long g = syscall(SYS_io_getevents, ctx, 2, 4, ev, &ts);
  P("aio %ld %ld %llu %lld %llu %lld %d %s\n", n, g, (unsigned long long)ev[0].data, (long long)ev[0].res, (unsigned long long)ev[1].data,
    (long long)ev[1].res, ev[1].obj == (uintptr_t)&rd, rbuf);

  int ro = open("/tmp/newcalls.bin", O_RDONLY);
  struct iocb bw = w, bf = w, *one[1] = {&bw}, *nul[1] = {NULL}, *bfl[1] = {&bf};
  bw.aio_fildes = ro;
  bf.aio_fildes = 999;
  long b1 = syscall(SYS_io_submit, bad, 1, list);
  const char *eb1 = E(b1);
  long b2 = syscall(SYS_io_submit, ctx, (long)-1, list);
  const char *eb2 = E(b2);
  long b3 = syscall(SYS_io_submit, ctx, 1, nul);
  const char *eb3 = E(b3);
  long b4 = syscall(SYS_io_submit, ctx, 1, bfl);
  const char *eb4 = E(b4);
  long b5 = syscall(SYS_io_submit, ctx, 1, one);
  P("submit %s %s %s %s %s\n", eb1, eb2, eb3, eb4, E(b5));

  struct iocb pr = {0}, *pl[1] = {&pr};
  pr.aio_fildes = pfd[0]; pr.aio_lio_opcode = IOCB_CMD_PREAD; pr.aio_buf = (uintptr_t)rbuf; pr.aio_nbytes = 4; pr.aio_rw_flags = RWF_NOWAIT;
  int efd = eventfd(0, EFD_NONBLOCK);
  pr.aio_flags = IOCB_FLAG_RESFD; pr.aio_resfd = efd;
  long pn = syscall(SYS_io_submit, ctx, 1, pl);
  long pg = syscall(SYS_io_getevents, ctx, 1, 1, ev, &ts);
  uint64_t cnt = 0;
  read(efd, &cnt, 8);
  P("nowait %ld %ld %s resfd %llu\n", pn, pg, ev[0].res == -EAGAIN ? "EAGAIN" : "other", (unsigned long long)cnt);

  long x1 = syscall(SYS_io_getevents, bad, 0, 0, NULL, NULL);
  const char *ex1 = E(x1);
  long x2 = syscall(SYS_io_cancel, ctx, NULL, NULL);
  const char *ex2 = E(x2);
  long x3 = syscall(SYS_io_destroy, bad);
  const char *ex3 = E(x3);
  long x4 = syscall(SYS_io_destroy, ctx);
  const char *ex4 = E(x4);
  long x5 = syscall(SYS_io_destroy, ctx);
  P("aio errors %s %s %s %s %s\n", ex1, ex2, ex3, ex4, E(x5));
  return 0;
}

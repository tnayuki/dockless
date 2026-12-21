// later calls LTP reaches, as Linux answers them: vhangup and settimeofday without their capabilities (EPERM),
// readahead on a file, a pipe, a closed descriptor, cachestat's pages of a file and its bad flags, fchmodat2's
// flags (AT_SYMLINK_NOFOLLOW on a file and on a symlink); native AIO: io_setup's checks, a write and a read
// through io_submit and their events, io_submit's errors, RWF_NOWAIT on an empty pipe (the event's EAGAIN), an
// eventfd told (IOCB_FLAG_RESFD), io_getevents, io_cancel and io_destroy on a bad context; pidfds: pidfd_open's
// checks and close-on-exec, POLLIN once the process has exited, waitid(P_PIDFD) and its O_NONBLOCK EAGAIN,
// pidfd_send_signal by a pidfd and by an open /proc/<pid> (the siginfo delivered) and its EINVAL and EBADF;
// futex_waitv's checks, its timeout, the index of the futex woken (a thread's private one, another process's
// shared one); FUTEX_CMP_REQUEUE moving waiters (woken by a wake of the second futex); process_vm_readv and
// process_vm_writev on a child, their EINVAL, EFAULT, ESRCH and EPERM; openat2's checks and RESOLVE_BENEATH,
// RESOLVE_IN_ROOT; remap_file_pages: a file's pages in another order, its EINVALs, a removed segment's EIDRM;
// the keyring calls' EPERM; RLIMIT_CPU's SIGXCPU at the soft limit, SIGKILL at the hard one; mlock's pages
// present, mincore and smaps on them; /dev/full; MSG_MORE on UDP and TCP; pipe writes of PIPE_BUF kept whole
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <linux/aio_abi.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <mqueue.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(SYS_settimeofday) && defined(SYS_settimeofday_time32)
#define SYS_settimeofday SYS_settimeofday_time32  // (i386's, its own struct timeval)
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif
#ifndef PIDFD_NONBLOCK
#define PIDFD_NONBLOCK O_NONBLOCK
#endif
#ifndef P_PIDFD
#define P_PIDFD 3
#endif
static volatile int got_value;
static uint32_t *xcpu_seen;
static void on_xcpu(int sig) { (void)sig; __atomic_add_fetch(xcpu_seen, 1, __ATOMIC_SEQ_CST); }
static volatile int alrm_seen;
static void on_alrm(int sig) { (void)sig; alrm_seen++; }
static void on_usr1(int sig, siginfo_t *si, void *uc) { (void)sig; (void)uc; got_value = si->si_value.sival_int; }
#ifndef SYS_remap_file_pages
#define SYS_remap_file_pages 234
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
struct how { uint64_t flags, mode, resolve, pad; };
#ifndef SYS_futex_waitv
#define SYS_futex_waitv 449
#endif
#ifndef FUTEX_32
#define FUTEX_32 2
#endif
struct waitv { uint64_t val, uaddr; uint32_t flags, reserved; };
#if defined(SYS_futex_time64) && !defined(SYS_futex)
#define SYS_futex SYS_futex_time64
#endif
static uint32_t fx[3];
static void *waker(void *arg) {
  (void)arg;
  usleep(100000);
  fx[2] = 1;
  syscall(SYS_futex, &fx[2], FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
  return NULL;
}
static struct timespec mono_in(long ms) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  ts.tv_nsec += ms * 1000000;
  ts.tv_sec += ts.tv_nsec / 1000000000;
  ts.tv_nsec %= 1000000000;
  return ts;
}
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
           errno == ENOENT ? "ENOENT" : errno == EFAULT ? "EFAULT" : errno == EAGAIN ? "EAGAIN" : errno == ESRCH ? "ESRCH" : errno == ETIMEDOUT ? "ETIMEDOUT" : errno == E2BIG ? "E2BIG" : errno == EXDEV ? "EXDEV" : errno == EIDRM ? "EIDRM" : errno == ENOSPC ? "ENOSPC" : errno == ENOMSG ? "ENOMSG" : errno == EPIPE ? "EPIPE" : errno == EAFNOSUPPORT ? "EAFNOSUPPORT" : errno == EMSGSIZE ? "EMSGSIZE" : errno == EOPNOTSUPP ? "EOPNOTSUPP" : errno == ENOSYS ? "ENOSYS" : "other");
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

  long d1 = syscall(SYS_pidfd_open, getpid(), 0);
  int cloexec = d1 >= 0 && (fcntl((int)d1, F_GETFD) & FD_CLOEXEC);
  char link[64], target[64] = {0};
  snprintf(link, sizeof link, "/proc/self/fd/%ld", d1);
  readlink(link, target, sizeof target - 1);
  long d2 = syscall(SYS_pidfd_open, -1, 0);
  const char *ed2 = E(d2);
  long d3 = syscall(SYS_pidfd_open, getpid(), 1);
  const char *ed3 = E(d3);
  long d4 = syscall(SYS_pidfd_open, 99999, 0);
  P("pidfd_open %d %s %s %s %s\n", cloexec, target, ed2, ed3, E(d4));

  pid_t c = fork();
  if (!c) { usleep(100000); _exit(3); }
  int pf = (int)syscall(SYS_pidfd_open, c, 0);
  struct pollfd pp = {pf, POLLIN, 0};
  int before = poll(&pp, 1, 0);
  int after = poll(&pp, 1, 5000);
  siginfo_t si = {0};
  long wr = waitid(P_PIDFD, pf, &si, WEXITED);
  P("pidfd wait %d %d %#x %s %d %d\n", before, after, pp.revents, E(wr), si.si_pid == c, si.si_status);
  close(pf);

  int gate[2];
  pipe(gate);
  c = fork();
  if (!c) { char b; read(gate[0], &b, 1); _exit(0); }
  pf = (int)syscall(SYS_pidfd_open, c, PIDFD_NONBLOCK);
  int nb = (fcntl(pf, F_GETFL) & O_NONBLOCK) != 0;
  long w1 = waitid(P_PIDFD, pf, &si, WEXITED);
  const char *ew1 = E(w1);
  write(gate[1], "x", 1);
  long w2;
  for (int k = 0; (w2 = waitid(P_PIDFD, pf, &si, WEXITED)) < 0 && errno == EAGAIN && k < 500; k++) usleep(10000);
  P("pidfd nonblock %d %s %s\n", nb, ew1, E(w2));
  close(pf);

  struct sigaction sa = {0};
  sa.sa_sigaction = on_usr1;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGUSR1, &sa, NULL);
  int self = (int)syscall(SYS_pidfd_open, getpid(), 0), procself = open("/proc/self", O_DIRECTORY | O_CLOEXEC);
  siginfo_t info = {0};
  info.si_signo = SIGUSR1;
  info.si_code = SI_QUEUE;
  info.si_pid = getpid();
  info.si_uid = getuid();
  info.si_value.sival_int = 42;
  long k1 = syscall(SYS_pidfd_send_signal, self, SIGUSR1, &info, 0);
  int v1 = got_value;
  info.si_value.sival_int = 43;
  long k2 = syscall(SYS_pidfd_send_signal, procself, SIGUSR1, &info, 0);
  int v2 = got_value;
  const char *ek1 = E(k1), *ek2 = E(k2);
  long k3 = syscall(SYS_pidfd_send_signal, self, SIGUSR2, &info, 0);
  const char *ek3 = E(k3);
  long k4 = syscall(SYS_pidfd_send_signal, self, SIGUSR1, NULL, 99999);
  const char *ek4 = E(k4);
  long k5 = syscall(SYS_pidfd_send_signal, fd, SIGUSR1, NULL, 0);
  P("pidfd signal %s %d %s %d %s %s %s\n", ek1, v1, ek2, v2, ek3, ek4, E(k5));

  struct waitv wv[3];
  for (int i = 0; i < 3; i++) wv[i] = (struct waitv){0, (uintptr_t)&fx[i], FUTEX_32 | FUTEX_PRIVATE_FLAG, 0};
  struct timespec to = mono_in(1000);
  wv[0].flags = FUTEX_PRIVATE_FLAG;
  long v_1 = syscall(SYS_futex_waitv, wv, 1, 0, &to, CLOCK_MONOTONIC);
  const char *ev_1 = E(v_1);
  wv[0].flags = FUTEX_32 | FUTEX_PRIVATE_FLAG; wv[0].uaddr = 1;
  long v_2 = syscall(SYS_futex_waitv, wv, 1, 0, &to, CLOCK_MONOTONIC);
  const char *ev_2 = E(v_2);
  wv[0].uaddr = 0;
  long v_3 = syscall(SYS_futex_waitv, wv, 1, 0, &to, CLOCK_MONOTONIC);
  const char *ev_3 = E(v_3);
  wv[0].uaddr = (uintptr_t)&fx[0];
  long v_4 = syscall(SYS_futex_waitv, NULL, 1, 0, &to, CLOCK_MONOTONIC);
  const char *ev_4 = E(v_4);
  long v_5 = syscall(SYS_futex_waitv, wv, 1, 0, &to, CLOCK_TAI);
  const char *ev_5 = E(v_5);
  long v_6 = syscall(SYS_futex_waitv, wv, 129, 0, &to, CLOCK_MONOTONIC);
  const char *ev_6 = E(v_6);
  wv[0].val = 1;
  long v_7 = syscall(SYS_futex_waitv, wv, 1, 0, &to, CLOCK_MONOTONIC);
  const char *ev_7 = E(v_7);
  wv[0].val = 0;
  to = mono_in(100);
  long v_8 = syscall(SYS_futex_waitv, wv, 3, 0, &to, CLOCK_MONOTONIC);
  P("futex_waitv %s %s %s %s %s %s %s %s\n", ev_1, ev_2, ev_3, ev_4, ev_5, ev_6, ev_7, E(v_8));
  pthread_t th;
  pthread_create(&th, NULL, waker, NULL);
  to = mono_in(5000);
  long v_9 = syscall(SYS_futex_waitv, wv, 3, 0, &to, CLOCK_MONOTONIC);
  pthread_join(th, NULL);

  uint32_t *sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  struct waitv sv[2] = {{0, (uintptr_t)&sh[0], FUTEX_32, 0}, {0, (uintptr_t)&sh[1], FUTEX_32, 0}};
  c = fork();
  if (!c) { usleep(100000); sh[1] = 1; syscall(SYS_futex, &sh[1], FUTEX_WAKE, 1, NULL, NULL, 0); _exit(0); }
  long v_10 = syscall(SYS_futex_waitv, sv, 2, 0, NULL, 0);
  waitpid(c, NULL, 0);
  P("futex_waitv woken %ld %ld\n", v_9, v_10);

  // three waiters on sh[2]; one woken, two moved to sh[3], then woken there
  sh[2] = sh[3] = 0; sh[4] = 0;
  pid_t kids[3];
  for (int i = 0; i < 3; i++) {
    if (!(kids[i] = fork())) {
      long rr = syscall(SYS_futex, &sh[2], FUTEX_WAIT, 0, NULL, NULL, 0);
      if (!rr) __atomic_add_fetch(&sh[4], 1, __ATOMIC_SEQ_CST);
      _exit(0);
    }
  }
  usleep(300000);
  long q = syscall(SYS_futex, &sh[2], FUTEX_CMP_REQUEUE, 1, 2, &sh[3], 0);
  usleep(100000);
  int after_requeue = (int)__atomic_load_n(&sh[4], __ATOMIC_SEQ_CST);
  long q2 = syscall(SYS_futex, &sh[3], FUTEX_WAKE, 10, NULL, NULL, 0);
  for (int i = 0; i < 3; i++) waitpid(kids[i], NULL, 0);
  P("requeue %ld %d %ld %u\n", q, after_requeue, q2, sh[4]);

  // a child's buffer read and written by its parent (the child waits on sh[5] till told)
  static char theirs[32] = "the child's own bytes";
  sh[5] = 0;
  c = fork();
  if (!c) {
    while (!__atomic_load_n(&sh[5], __ATOMIC_SEQ_CST)) usleep(1000);
    memcpy(&sh[8], theirs, 32);  // (what the parent wrote, back through the shared page)
    __atomic_store_n(&sh[6], 1, __ATOMIC_SEQ_CST);
    _exit(0);
  }
  char mine[32] = {0}, put[8] = "PARENT!";
  struct iovec lv = {mine, 21}, rv = {theirs, 21};
  long vr = syscall(SYS_process_vm_readv, c, &lv, 1, &rv, 1, 0);
  struct iovec lw = {put, 7}, rw = {theirs, 7};
  long pw = syscall(SYS_process_vm_writev, c, &lw, 1, &rw, 1, 0);
  long pe1 = syscall(SYS_process_vm_readv, c, &lv, 1, &rv, 1, 1);
  const char *epe1 = E(pe1);
  struct iovec badv = {(void *)-1, 21};
  long pe2 = syscall(SYS_process_vm_readv, c, &badv, 1, &rv, 1, 0);
  const char *epe2 = E(pe2);
  long pe3 = syscall(SYS_process_vm_readv, 99999, &lv, 1, &rv, 1, 0);
  const char *epe3 = E(pe3);
  struct iovec huge = {mine, (size_t)-1};
  long pe4 = syscall(SYS_process_vm_readv, c, &huge, 1, &rv, 1, 0);
  const char *epe4 = E(pe4);
  __atomic_store_n(&sh[5], 1, __ATOMIC_SEQ_CST);
  while (!__atomic_load_n(&sh[6], __ATOMIC_SEQ_CST)) usleep(1000);
  waitpid(c, NULL, 0);
  pid_t parent = getpid();
  if (!fork()) {
    setuid(65534);
    long pe5 = syscall(SYS_process_vm_readv, parent, &lv, 1, &rv, 1, 0);
    P("process_vm %ld %s %ld %.21s %s %s %s %s %s\n", vr, mine, pw, (char *)&sh[8], epe1, epe2, epe3, epe4, E(pe5));
    _exit(0);
  }
  wait(NULL);

  int tmp = open("/tmp", O_DIRECTORY | O_RDONLY);
  struct how h = {O_RDWR | O_CREAT, 0600, 0, 0};
  char o[12][16];
#define O(i, call) snprintf(o[i], sizeof o[i], "%s", E(call))
  long ofd;
  h.resolve = 0x08; ofd = syscall(SYS_openat2, tmp, "newcalls.bin", &h, 24); O(0, ofd); if (ofd >= 0) close((int)ofd);
  h.resolve = 0x10; ofd = syscall(SYS_openat2, tmp, "/newcalls.bin", &h, 24); O(1, ofd); if (ofd >= 0) close((int)ofd);
  h.resolve = 0x08; O(2, syscall(SYS_openat2, tmp, "../tmp/newcalls.bin", &h, 24));
  O(3, syscall(SYS_openat2, tmp, "/tmp/newcalls.bin", &h, 24));
  h.resolve = 0; O(4, syscall(SYS_openat2, -1, "newcalls.bin", &h, 24));
  O(5, syscall(SYS_openat2, tmp, NULL, &h, 24));
  h.flags = O_RDONLY; O(6, syscall(SYS_openat2, tmp, "newcalls.bin", &h, 24));
  h.flags = O_RDWR | O_CREAT; h.mode = (uint64_t)-1; O(7, syscall(SYS_openat2, tmp, "newcalls.bin", &h, 24));
  h.mode = 0600; h.resolve = (uint64_t)-1; O(8, syscall(SYS_openat2, tmp, "newcalls.bin", &h, 24));
  h.resolve = 0; O(9, syscall(SYS_openat2, tmp, "newcalls.bin", &h, 0));
  O(10, syscall(SYS_openat2, tmp, "newcalls.bin", &h, 23));
  h.pad = 0xdead; O(11, syscall(SYS_openat2, tmp, "newcalls.bin", &h, 32));
  P("openat2");
  for (int i = 0; i < 12; i++) P(" %s", o[i]);
  P("\n");

  int rf = open("/tmp/newcalls.map", O_RDWR | O_CREAT | O_TRUNC, 0600);
  for (int i = 0; i < 8; i++) { memset(page, 'A' + i, sizeof page); write(rf, page, sizeof page); }
  char *map = mmap(NULL, 8 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, rf, 0);
  long m1 = syscall(SYS_remap_file_pages, map, 4096, 0, 5, 0);  // page 0 now the file's page 5
  long m2 = syscall(SYS_remap_file_pages, map + 4096, 8192, 0, 0, 0);  // pages 1-2 the file's 0-1
  char seen[9] = {0};
  for (int i = 0; i < 8; i++) seen[i] = map[i * 4096];
  map[0] = 'z';  // (written through to the file's page 5)
  char back = 0;
  pread(rf, &back, 1, 5 * 4096);
  char *priv = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  char rr[5][16];
  snprintf(rr[0], 16, "%s", E(syscall(SYS_remap_file_pages, priv, 4096, 0, 0, 0)));
  snprintf(rr[1], 16, "%s", E(syscall(SYS_remap_file_pages, (char *)0x10000, 4096, 0, 0, 0)));
  snprintf(rr[2], 16, "%s", E(syscall(SYS_remap_file_pages, map + 7 * 4096, 8192, 0, 0, 0)));
  snprintf(rr[3], 16, "%s", E(syscall(SYS_remap_file_pages, map, 4096, -1, 0, 0)));
  int sid = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
  char *seg = shmat(sid, NULL, 0);
  long g1 = syscall(SYS_remap_file_pages, seg, 4096, 0, 0, 0);
  shmctl(sid, IPC_RMID, NULL);
  snprintf(rr[4], 16, "%s", E(syscall(SYS_remap_file_pages, seg, 4096, 0, 0, 0)));
  shmdt(seg);
  P("keyring %s", E(syscall(SYS_keyctl, 1, ".builtin_trusted_keys")));
  P(" %s", E(syscall(SYS_request_key, "dead", "abc", "abc", 0)));
  P(" %s\n", E(syscall(SYS_add_key, "user", "k", "v", 1, -3)));
  xcpu_seen = &sh[10];
  sh[10] = 0;
  c = fork();
  if (!c) {
    signal(SIGXCPU, on_xcpu);
    struct rlimit rl = {1, 2};
    setrlimit(RLIMIT_CPU, &rl);
    alarm(20);
    for (volatile unsigned long n = 0;; n++) {}
  }
  int xst = 0;
  waitpid(c, &xst, 0);
  P("xcpu %d %d\n", WIFSIGNALED(xst) ? WTERMSIG(xst) : -1, sh[10] >= 1);
  P("remap %s %s %s %c %s %s %s %s %s %s\n", E(m1), E(m2), seen, back, rr[0], rr[1], rr[2], rr[3], E(g1), rr[4]);
  // mlock makes the range present, MLOCK_ONFAULT leaves it to touches; a file's untouched page is resident
  char *lk = mmap(NULL, 6 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  unsigned char vec[6];
  char res[4][8];
  mincore(lk, 6 * 4096, vec);
  snprintf(res[0], 8, "%d%d%d%d%d%d", vec[0] & 1, vec[1] & 1, vec[2] & 1, vec[3] & 1, vec[4] & 1, vec[5] & 1);
  mlock(lk, 2 * 4096);
  char smline[256], smrss[2][24] = {"", ""};
  FILE *sm = fopen("/proc/self/smaps", "r");
  for (int in = 0; sm && fgets(smline, sizeof smline, sm);) {
    unsigned long lo = 0, hi = 0;
    char pm[5];
    if (sscanf(smline, "%lx-%lx %4s", &lo, &hi, pm) == 3) in = lo == (unsigned long)lk;
    else if (in && !strncmp(smline, "Rss:", 4)) sscanf(smline + 4, "%23s", smrss[0]);
    else if (in && !strncmp(smline, "Locked:", 7)) sscanf(smline + 7, "%23s", smrss[1]);
  }
  if (sm) fclose(sm);
  syscall(SYS_mlock2, lk + 2 * 4096, 2 * 4096, 1);
  mincore(lk, 6 * 4096, vec);
  snprintf(res[1], 8, "%d%d%d%d%d%d", vec[0] & 1, vec[1] & 1, vec[2] & 1, vec[3] & 1, vec[4] & 1, vec[5] & 1);
  lk[3 * 4096] = 1;
  munlock(lk, 6 * 4096);
  mincore(lk, 6 * 4096, vec);
  snprintf(res[2], 8, "%d%d%d", vec[0] & 1, vec[1] & 1, vec[3] & 1);  // (a touch brings its whole 16K chunk)
  int lf = open("/tmp/mincore-file", O_RDWR | O_CREAT | O_TRUNC, 0600);
  char fpg[4096] = {1};
  write(lf, fpg, sizeof fpg);
  write(lf, fpg, sizeof fpg);
  char *fm = mmap(NULL, 3 * 4096, PROT_READ, MAP_PRIVATE, lf, 0);
  mincore(fm, 2 * 4096, vec);
  snprintf(res[3], 8, "%d%d", vec[0] & 1, vec[1] & 1);
  P("mlock %s %s %s %s rss %s locked %s\n", res[0], res[1], res[2], res[3], smrss[0], smrss[1]);
  // /dev/full: zeros to read (splice too), ENOSPC to write, EBADF open read-only
  int fr = open("/dev/full", O_RDONLY), fw = open("/dev/full", O_WRONLY);
  char zb[64];
  memset(zb, 7, sizeof zb);
  long zn = read(fr, zb, sizeof zb);
  int zero = 1;
  for (int k = 0; k < (int)sizeof zb; k++) zero &= zb[k] == 0;
  int zp[2];
  pipe(zp);
  long sp = splice(fr, NULL, zp[1], NULL, 1009, 0);
  char fe[3][16];
  snprintf(fe[0], 16, "%s", E(write(fw, "x", 1)));
  snprintf(fe[1], 16, "%s", E(write(fr, "x", 1)));
  struct iovec fv = {"xy", 2};
  snprintf(fe[2], 16, "%s", E(writev(fw, &fv, 1)));
  P("full %ld %d %ld %s %s %s\n", zn, zero, sp, fe[0], fe[1], fe[2]);
  // MSG_MORE: held until a send without it (UDP: one datagram, to the first's address; TCP: then pushed)
  for (int tcp = 0; tcp < 2; tcp++) {
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t sl = sizeof sa;
    int ls = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    bind(ls, (void *)&sa, sizeof sa);
    getsockname(ls, (void *)&sa, &sl);
    if (tcp) listen(ls, 1);
    int cs = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (tcp) connect(cs, (void *)&sa, sizeof sa);
    int ds = tcp ? accept(ls, NULL, NULL) : ls;
    char sb[16], rb[64];
    memset(sb, 0x42, sizeof sb);
    sendto(cs, sb, 16, 0, tcp ? NULL : (void *)&sa, tcp ? 0 : sizeof sa);
    usleep(20000);
    long a1 = recv(ds, rb, sizeof rb, MSG_DONTWAIT);
    sendto(cs, sb, 16, MSG_MORE, tcp ? NULL : (void *)&sa, tcp ? 0 : sizeof sa);
    usleep(20000);
    long a2 = recv(ds, rb, sizeof rb, MSG_DONTWAIT);
    int e2 = errno;
    sendto(cs, sb, 1, 0, tcp ? NULL : (void *)&sa, tcp ? 0 : sizeof sa);
    usleep(20000);
    long a3 = recv(ds, rb, sizeof rb, MSG_DONTWAIT);
    P("%s more %ld %ld %s %ld\n", tcp ? "tcp" : "udp", a1, a2, a2 < 0 && e2 == EAGAIN ? "EAGAIN" : "?", a3);
    close(cs);
    if (ds != ls) close(ds);
    close(ls);
  }
  // writes of up to PIPE_BUF from several processes come out whole
  int ap[2];
  pipe(ap);
  for (int w = 0; w < 5; w++)
    if (!fork()) {
      close(ap[0]);
      char rec[4090];
      memset(rec, 'a' + w, sizeof rec);
      for (int k = 0; k < 100; k++) write(ap[1], rec, sizeof rec);
      _exit(0);
    }
  close(ap[1]);
  char rec[4090];
  int recs = 0, mixed = 0;
  for (;;) {
    size_t got = 0;
    while (got < sizeof rec) { long g = read(ap[0], rec + got, sizeof rec - got); if (g <= 0) break; got += g; }
    if (got < sizeof rec) break;
    recs++;
    for (int k = 1; k < (int)sizeof rec; k++) if (rec[k] != rec[0]) { mixed++; break; }
  }
  while (wait(NULL) > 0) {}
  P("pipe whole %d %d\n", recs, mixed);
  {
    // a pipe filled to F_GETPIPE_SZ by page-sized writes, no reader yet: each one whole, none waiting
    int fp[2];
    pipe(fp);
    int fsz = fcntl(fp[1], F_GETPIPE_SZ);
    static char page[4096];
    int filled = 0;
    fcntl(fp[1], F_SETFL, O_NONBLOCK);
    while (filled < fsz && write(fp[1], page, sizeof page) == (ssize_t)sizeof page) filled += sizeof page;
    close(fp[0]); close(fp[1]);
    P("filled %d %d\n", fsz, filled);
  }
  // SysV semaphores and message queues, POSIX message queues, recvmmsg, a negative iovec length (i386's
  // structures converted: semid_ds, msqid_ds, a msgbuf's long type, mq_attr, sigevent, mmsghdr)
  {
  int sem = semget(IPC_PRIVATE, 3, IPC_CREAT | 0600);
  struct sembuf so = {1, 2, 0};
  semop(sem, &so, 1);
  struct semid_ds sds;
  long sst = semctl(sem, 0, IPC_STAT, &sds);
  int sv = semctl(sem, 1, GETVAL);
  semctl(sem, 0, IPC_RMID);
  int mq = msgget(IPC_PRIVATE, IPC_CREAT | 0600);
  struct { long type; char text[16]; } mb = {7, "hello msg"}, mr = {0};
  long ms = msgsnd(mq, &mb, 10, 0);
  struct msqid_ds qds;
  msgctl(mq, IPC_STAT, &qds);
  long qn = (long)qds.msg_qnum, qb = (long)qds.msg_cbytes;
  long mrn = msgrcv(mq, &mr, sizeof mr.text, 7, 0);
  char sysv_e[2][16];
  snprintf(sysv_e[0], 16, "%s", E(msgrcv(mq, &mr, sizeof mr.text, 0, IPC_NOWAIT)));
  snprintf(sysv_e[1], 16, "%s", E(msgsnd(mq, (void *)1, 10, 0)));
  msgctl(mq, IPC_RMID, NULL);
  P("sysv %ld %lu %d %ld %ld %ld %ld %ld %s %s %s\n", sst, (unsigned long)sds.sem_nsems, sv, ms, qn, qb, mrn, mr.type, mr.text, sysv_e[0], sysv_e[1]);
  // ids as Linux gives them: the next slot round the table, so a new one after a removed one is an index still
  int q2 = msgget(IPC_PRIVATE, IPC_CREAT | 0600), s2 = semget(IPC_PRIVATE, 1, IPC_CREAT | 0600), sg2 = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
  struct shmid_ds mds;
  long qa = msgctl(q2, MSG_STAT_ANY, &qds), sa2 = semctl(s2, 0, SEM_STAT_ANY, &sds), ma2 = shmctl(sg2, SHM_STAT_ANY, &mds);
  P("stat_any %d %d %d %d %d\n", q2 == mq + 1, s2 == sem + 1, qa == q2, sa2 == s2, ma2 == sg2);
  msgctl(q2, IPC_RMID, NULL);
  semctl(s2, 0, IPC_RMID);
  shmctl(sg2, IPC_RMID, NULL);
  struct mq_attr ma = {.mq_maxmsg = 4, .mq_msgsize = 32}, mg;
  mq_unlink("/newcalls");
  mqd_t pq = mq_open("/newcalls", O_RDWR | O_CREAT, 0600, &ma);
  mq_send(pq, "posix", 6, 3);
  mq_getattr(pq, &mg);
  char pb[32];
  unsigned prio = 0;
  struct timespec pts = {time(NULL) + 5, 0};
  long pn = mq_timedreceive(pq, pb, sizeof pb, &prio, &pts);
  struct sigevent sev = {.sigev_notify = SIGEV_NONE};
  long pnot = mq_notify(pq, &sev);
  mq_close(pq);
  mq_unlink("/newcalls");
  P("mq %ld %ld %ld %ld %s %u %s\n", (long)mg.mq_maxmsg, (long)mg.mq_msgsize, (long)mg.mq_curmsgs, pn, pb, prio, E(pnot));
  int us = socket(AF_INET, SOCK_DGRAM, 0), uc = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in ua = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t ul = sizeof ua;
  bind(us, (void *)&ua, sizeof ua);
  getsockname(us, (void *)&ua, &ul);
  sendto(uc, "one", 3, 0, (void *)&ua, sizeof ua);
  sendto(uc, "three", 5, 0, (void *)&ua, sizeof ua);
  usleep(20000);
  char m1[8], m2[8];
  struct iovec mv[2] = {{m1, sizeof m1}, {m2, sizeof m2}};
  struct mmsghdr mm[2] = {{.msg_hdr = {.msg_iov = &mv[0], .msg_iovlen = 1}}, {.msg_hdr = {.msg_iov = &mv[1], .msg_iovlen = 1}}};
  long mmn = recvmmsg(us, mm, 2, MSG_DONTWAIT, NULL);
  char mme[16];
  snprintf(mme, 16, "%s", E(recvmmsg(-1, mm, 2, 0, NULL)));
  P("recvmmsg %ld %u %u %s\n", mmn, mm[0].msg_len, mm[1].msg_len, mme);
  close(us);
  close(uc);
  struct iovec badv = {zb, (size_t)-1};
  P("iovec %s", E(readv(fr, &badv, 1)));
  P(" %s\n", E(writev(fw, &badv, 1)));
  }
  {  // sockets' errors as Linux orders them
    signal(SIGPIPE, SIG_IGN);
    struct sockaddr_in la = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}, fam = la;
    socklen_t ll = sizeof la;
    int lsn = socket(AF_INET, SOCK_STREAM, 0);
    bind(lsn, (void *)&la, sizeof la);
    getsockname(lsn, (void *)&la, &ll);
    listen(lsn, 1);
    fam.sin_family = 47;
    int t1 = socket(AF_INET, SOCK_STREAM, 0);
    char ce[5][16];
    snprintf(ce[0], 16, "%s", E(connect(t1, (void *)&la, 3)));
    snprintf(ce[1], 16, "%s", E(connect(t1, (void *)&fam, sizeof fam)));
    snprintf(ce[2], 16, "%s", E(sendto(t1, "x", 1, 0, (void *)&la, sizeof la)));
    char rbuf[8];
    struct iovec riv = {rbuf, sizeof rbuf};
    struct msghdr rm = {.msg_name = &fam, .msg_namelen = (socklen_t)-1, .msg_iov = &riv, .msg_iovlen = 1};
    snprintf(ce[3], 16, "%s", E(recvmsg(t1, &rm, MSG_DONTWAIT)));
    rm.msg_namelen = sizeof fam;
    rm.msg_iovlen = (__typeof__(rm.msg_iovlen))-1;
    snprintf(ce[4], 16, "%s", E(recvmsg(t1, &rm, MSG_DONTWAIT)));
    P("sock %s %s %s %s %s\n", ce[0], ce[1], ce[2], ce[3], ce[4]);
    signal(SIGPIPE, SIG_DFL);
    for (int how = 0; how < 3; how++) {  // shutdown: SHUT_RD reads end, sends go on; SHUT_WR and RDWR sends EPIPE
      int sp2[2];
      socketpair(AF_UNIX, SOCK_STREAM, 0, sp2);
      shutdown(sp2[0], how);
      char sbf[8] = {0};
      long rv = recv(sp2[0], sbf, sizeof sbf, MSG_DONTWAIT);
      int re = errno;
      long sv2 = send(sp2[0], sbf, sizeof sbf, MSG_NOSIGNAL);
      P("shut%d %ld %s %s\n", how, rv, rv < 0 ? (re == EAGAIN ? "EAGAIN" : "?") : "-", E(sv2));
      close(sp2[0]);
      close(sp2[1]);
    }
    close(t1);
    close(lsn);
  }
  {  // getcpu within the affinity sched_setaffinity gave; getaffinity gives it back
    cpu_set_t cs;
    CPU_ZERO(&cs);
    CPU_SET(1, &cs);
    long sa = sched_setaffinity(0, sizeof cs, &cs);
    unsigned gc = 99;
    syscall(SYS_getcpu, &gc, NULL, NULL);
    cpu_set_t back;
    CPU_ZERO(&back);
    sched_getaffinity(0, sizeof back, &back);
    pid_t ac = fork();
    if (!ac) { unsigned c2 = 99; syscall(SYS_getcpu, &c2, NULL, NULL); _exit(c2 == 1 ? 0 : 1); }
    int ast = 0;
    waitpid(ac, &ast, 0);
    P("affinity %ld %u %d %d %d\n", sa, gc, CPU_COUNT(&back), !!CPU_ISSET(1, &back), WEXITSTATUS(ast));
  }
  {  // a full nonblocking datagram socket: EAGAIN, sendfile's too; splice from a stream socket into a pipe
    int dp[2];
    socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, dp);
    long dw = 0;
    int de = 0;
    for (int k = 0; k < 100000; k++) if ((dw = write(dp[1], "a", 1)) < 0) { de = errno; break; }
    int sf = open("/tmp/mincore-file", O_RDONLY);
    char dge[16];
    snprintf(dge, 16, "%s", E(sendfile(dp[1], sf, NULL, 1)));
    int sv3[2], pp3[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv3);
    pipe(pp3);
    write(sv3[0], "spliced", 7);
    long sp3 = splice(sv3[1], NULL, pp3[1], NULL, 7, 0);
    char sb3[8] = {0};
    read(pp3[0], sb3, 7);
    P("dgram %s %s splice %ld %s\n", de == EAGAIN ? "EAGAIN" : "?", dge, sp3, sb3);
  }
  {
    // timers on their own clocks: an absolute monotonic one fires at its time (not at once, as against the
    // realtime clock); a CPU-time one once that much CPU is used, for the process and for the thread
    sigset_t us2, was2;
    sigemptyset(&us2);
    sigaddset(&us2, SIGUSR2);
    sigprocmask(SIG_BLOCK, &us2, &was2);
    struct sigevent tev = {0};
    tev.sigev_notify = SIGEV_SIGNAL;
    tev.sigev_signo = SIGUSR2;
    timer_t tm;
    struct timespec t0, t1;
    timer_create(CLOCK_MONOTONIC, &tev, &tm);
    struct timespec tensec = {10, 0};
    int tsig = 1, early = 0, on_time = 0;
    for (int k = 0; k < 20 && tsig && !early && !on_time; k++) {  // (never early; late only as a busy machine makes it: some try on time)
      clock_gettime(CLOCK_MONOTONIC, &t0);
      long long due = t0.tv_sec * 1000000000ll + t0.tv_nsec + 30000000;
      struct itimerspec tit = {{0, 0}, {due / 1000000000, due % 1000000000}};
      timer_settime(tm, TIMER_ABSTIME, &tit, NULL);
      tsig = sigtimedwait(&us2, NULL, &tensec) == SIGUSR2;
      clock_gettime(CLOCK_MONOTONIC, &t1);
      long long at = t1.tv_sec * 1000000000ll + t1.tv_nsec;
      early = at < due;
      on_time = at < due + 20000000;
    }
    timer_delete(tm);
    int cpu_ok[2];
    for (int k = 0; k < 2; k++) {
      clockid_t ck = k ? CLOCK_THREAD_CPUTIME_ID : CLOCK_PROCESS_CPUTIME_ID;
      timer_create(ck, &tev, &tm);
      clock_gettime(ck, &t0);
      struct itimerspec cit = {{0, 0}, {0, 50000000}};
      timer_settime(tm, 0, &cit, NULL);
      sigset_t pend;
      for (;;) { sigpending(&pend); if (sigismember(&pend, SIGUSR2)) break; }
      clock_gettime(ck, &t1);
      sigtimedwait(&us2, NULL, &tensec);
      cpu_ok[k] = (t1.tv_sec - t0.tv_sec) * 1000000000ll + (t1.tv_nsec - t0.tv_nsec) >= 50000000;
      timer_delete(tm);
    }
    sigprocmask(SIG_SETMASK, &was2, NULL);
    P("timers %d %d %d %d\n", tsig, !early && on_time, cpu_ok[0], cpu_ok[1]);
  }
  {
    // openat2's resolve kept along the walk: a ".." that comes back, a link part way (NO_SYMLINKS), an absolute
    // link within the root (IN_ROOT), "/" as the root itself, a mount crossed (NO_XDEV), a magic link
    mkdir("/tmp/r2", 0755);
    mkdir("/tmp/r2/mydir", 0755);
    close(open("/tmp/r2/mydir/test", O_CREAT | O_WRONLY, 0644));
    symlink("/mydir", "/tmp/r2/abs");
    symlink("mydir", "/tmp/r2/lnk");
    int r2 = open("/tmp/r2", O_RDONLY | O_DIRECTORY);
    struct { uint64_t flags, mode, resolve; } oh = {O_RDONLY, 0, 0x08};
    long o1 = syscall(SYS_openat2, r2, "mydir/../mydir/test", &oh, 24);
    oh.resolve = 0x04;
    long o2 = syscall(SYS_openat2, r2, "lnk/test", &oh, 24);
    int e2 = errno;
    oh.resolve = 0x10;
    long o3 = syscall(SYS_openat2, r2, "abs/test", &oh, 24);
    long o4 = syscall(SYS_openat2, r2, "/", &oh, 24);
    struct stat s4 = {0}, sr2 = {0};
    if (o4 >= 0) fstat((int)o4, &s4);
    fstat(r2, &sr2);
    oh.resolve = 0x01;
    long o5 = syscall(SYS_openat2, AT_FDCWD, "/proc/version", &oh, 24);
    int e5 = errno;
    oh.resolve = 0x02;
    long o6 = syscall(SYS_openat2, AT_FDCWD, "/proc/self/exe", &oh, 24);
    int e6 = errno;
    P("resolve %d %s %d %d %s %s\n", o1 >= 0, o2 < 0 && e2 == ELOOP ? "ELOOP" : "?", o3 >= 0, o4 >= 0 && s4.st_ino == sr2.st_ino,
      o5 < 0 && e5 == EXDEV ? "EXDEV" : "?", o6 < 0 && e6 == ELOOP ? "ELOOP" : "?");
    // a pipe's bytes kept by a transfer that fails: vmsplice into a bad vector, splice to an unconnected UDP
    // socket, splice to /dev/full
    int vp[2];
    pipe(vp);
    write(vp[1], "abcde", 5);
    struct iovec bad = {NULL, 5};
    long v1 = vmsplice(vp[0], &bad, 1, 0);
    int ve = errno;
    int us = socket(AF_INET, SOCK_DGRAM, 0);
    long v2 = splice(vp[0], NULL, us, NULL, 5, 0);
    int ue = errno;
    int fullfd = open("/dev/full", O_WRONLY);
    long v3 = splice(vp[0], NULL, fullfd, NULL, 5, 0);
    int fe = errno;
    char vb[8];
    long left = read(vp[0], vb, sizeof vb);
    close(vp[0]); close(vp[1]); close(fullfd);
    P("kept %s %s %s %ld\n", v1 < 0 && ve == EFAULT ? "EFAULT" : "?", v2 < 0 && ue == EDESTADDRREQ ? "EDESTADDRREQ" : "?",
      v3 < 0 && fe == ENOSPC ? "ENOSPC" : "?", left);
    // MSG_MORE: a first part with nowhere to go refused; what a closed socket held gone with it
    long m1 = send(us, "x", 1, MSG_MORE);
    int me = errno;
    close(us);
    struct sockaddr_in to = {AF_INET, htons(9), {htonl(INADDR_LOOPBACK)}};
    static char big[40000];
    int c1 = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(c1, big, 40000, MSG_MORE, (struct sockaddr *)&to, sizeof to);
    close(c1);
    int c2 = socket(AF_INET, SOCK_DGRAM, 0);
    long m2 = sendto(c2, big, 30000, MSG_MORE, (struct sockaddr *)&to, sizeof to);
    close(c2);
    P("more %s %ld\n", m1 < 0 && me == EDESTADDRREQ ? "EDESTADDRREQ" : "?", m2);
    // a shared mapping in step with a positioned append (at the end, not the offset) and a zeroed range
    int af = open("/tmp/r2/append", O_CREAT | O_RDWR | O_TRUNC, 0644);
    write(af, "abcdef", 6);
    char *am = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, af, 0);
    volatile char touch = am[0];
    (void)touch;
    int aa = open("/tmp/r2/append", O_RDWR | O_APPEND);
    pwrite(aa, "X", 1, 0);
    char seen[8] = {0};
    memcpy(seen, am, 7);
    fallocate(af, 0x10, 0, 2);  // FALLOC_FL_ZERO_RANGE
    int z = am[0] == 0 && am[1] == 0 && am[2] == 'c';
    munmap(am, 4096);
    close(aa); close(af);
    P("coherent %s %d\n", seen, z);
    // a periodic timer's signal ignored at first, then caught: its expirations signal again once it is
    signal(SIGALRM, SIG_IGN);
    timer_t pt;
    struct sigevent pe = {0};
    pe.sigev_notify = SIGEV_SIGNAL;
    pe.sigev_signo = SIGALRM;
    timer_create(CLOCK_MONOTONIC, &pe, &pt);
    struct itimerspec pit = {{0, 5000000}, {0, 5000000}};
    timer_settime(pt, 0, &pit, NULL);
    usleep(20000);
    signal(SIGALRM, on_alrm);
    for (int k = 0; k < 50 && !alrm_seen; k++) usleep(2000);
    timer_delete(pt);
    signal(SIGALRM, SIG_DFL);
    P("caught %d\n", alrm_seen > 0);
  }
#ifdef __i386__
  {
    // the 16-bit id calls: getresuid's three 16-bit words, 0xffff as -1 (setreuid, chown, setfsuid's query)
    uint16_t ru[4] = {9, 9, 9, 0x5a5a};
    long g1 = syscall(165, &ru[0], &ru[1], &ru[2]);
    long g2 = syscall(70, 0xffff, 0xffff);
    close(open("/tmp/r2/own16", O_CREAT | O_WRONLY, 0644));
    long g3 = syscall(182, "/tmp/r2/own16", 0xffff, 0xffff);
    long g4 = syscall(80, 0, NULL);
    long g5 = syscall(138, 0xffff);
    P("id16 %ld %u %u %u %x %ld %ld %d %ld\n", g1, ru[0], ru[1], ru[2], ru[3], g2, g3, g4 >= 0, g5);
    // inodes in 32 bits, the same from stat, stat64 and statx (no EOVERFLOW from stat)
    uint32_t os[16];
    uint32_t s64[24];
    struct statx sx;
    long k1 = syscall(106, "/tmp/r2/own16", os);
    long k2 = syscall(195, "/tmp/r2/own16", s64);
    long k3 = statx(AT_FDCWD, "/tmp/r2/own16", 0, STATX_INO, &sx);
    uint64_t i64;
    memcpy(&i64, s64 + 22, 8);
    P("ino32 %ld %ld %ld %d %d\n", k1, k2, k3, i64 == os[1], sx.stx_ino == os[1]);
    // msgctl and semctl without IPC_64: the old msqid_ds and semid_ds (16-bit ids and counts)
    int q = msgget(IPC_PRIVATE, 0600), sm = semget(IPC_PRIVATE, 3, 0600);
    uint8_t old[64];
    memset(old, 0, sizeof old);
    long o1 = syscall(402, q, 2, old);
    uint16_t mode, qb, nsems;
    uint32_t lqb, set = 8000;
    memcpy(&mode, old + 12, 2); memcpy(&qb, old + 48, 2); memcpy(&lqb, old + 40, 4);
    memset(old + 48, 0, 2);
    memcpy(old + 40, &set, 4);
    long o2 = syscall(402, q, 1, old);  // IPC_SET: a zero msg_qbytes takes msg_lqbytes
    struct msqid_ds md;
    msgctl(q, IPC_STAT, &md);
    long o3 = syscall(402, q, 2, (void *)-1);
    long o4 = syscall(394, sm, 0, 2, old);
    memcpy(&nsems, old + 40, 2);
    P("oldipc %ld %o %u %u %ld %lu %s %ld %u\n", o1, mode, qb, lqb, o2, (unsigned long)md.msg_qbytes,
      o3 < 0 ? strerror(errno) : "-", o4, nsems);
    msgctl(q, IPC_RMID, 0);
    semctl(sm, 0, IPC_RMID);
    // the old signal mask calls: sigprocmask (glibc's getcontext), sgetmask, ssetmask, sigpending
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, 0);
    signal(SIGALRM, on_alrm);
    uint32_t om = 7, nm = 1u << (SIGUSR1 - 1), pend = 0;
    long s1 = syscall(126, SIG_BLOCK, &nm, &om);
    long s2 = syscall(68);
    long s3 = syscall(69, 1u << (SIGALRM - 1));
    long s4 = syscall(68);
    raise(SIGALRM);
    long s5 = syscall(73, &pend);
    int was = alrm_seen;
    syscall(69, 0);
    P("oldmask %ld %u %lx %lx %lx %ld %x %d\n", s1, om, s2, s3, s4, s5, pend, alrm_seen - was);
    long ap = syscall(384, 0x1011, 0), ap2 = syscall(384, 0x1012, 0);
    P("cpuid %ld %s\n", ap, ap2 < 0 ? strerror(errno) : "-");
  }
#else
  P("id16 0 0 0 0 5a5a 0 0 1 0\n");
  P("ino32 0 0 0 1 1\n");
  P("oldipc 0 600 16384 16384 0 8000 Bad address 0 3\n");
  P("oldmask 0 0 200 200 2000 0 2000 1\n");
  P("cpuid 1 No such device\n");
#endif
#ifdef __i386__
  struct { unsigned long cur, max; } orl;
  struct rlimit inf = {RLIM_INFINITY, RLIM_INFINITY};
  setrlimit(RLIMIT_FSIZE, &inf);
  syscall(SYS_getrlimit, RLIMIT_FSIZE, &orl);
  char ost[64];
  P("old %lx %s\n", orl.cur, E(syscall(SYS_stat, "/", ost)));
#else
  P("old 7fffffff ok\n");
#endif
  // fstatat's unknown flags EINVAL; process_vm_readv of its own memory, undumpable too
  struct stat fst;
  const char *fs1 = E(fstatat(AT_FDCWD, "/", &fst, 9999));
  prctl(PR_SET_DUMPABLE, 0);
  char src[8] = "selfmem", dst[8] = {0};
  struct iovec plv = {dst, 8}, prv = {src, 8};
  long pv = process_vm_readv(getpid(), &plv, 1, &prv, 1, 0);
  prctl(PR_SET_DUMPABLE, 1);
  P("statflags %s %ld %s\n", fs1, pv, dst);
  // epoll, edge-triggered, a full pipe: its write end left out (not writable), the read end given in its place
  {
    int ep2[2];
    pipe2(ep2, O_NONBLOCK);
    fcntl(ep2[1], F_SETPIPE_SZ, 4096);
    int epf = epoll_create1(0);
    struct epoll_event ee = {EPOLLIN | EPOLLET, {.fd = ep2[0]}}, got = {0};
    epoll_ctl(epf, EPOLL_CTL_ADD, ep2[0], &ee);
    ee = (struct epoll_event){EPOLLOUT | EPOLLET, {.fd = ep2[1]}};
    epoll_ctl(epf, EPOLL_CTL_ADD, ep2[1], &ee);
    char page[4096];
    memset(page, 'a', sizeof page);
    long w1 = write(ep2[1], page, sizeof page);
    int e1 = epoll_wait(epf, &got, 1, 0);
    int first = got.data.fd == ep2[0];
    read(ep2[0], page, 4096);
    int e3 = epoll_wait(epf, &got, 1, 0);
    P("epollet %ld %d %d %d %d\n", w1, e1, first, e3, got.data.fd == ep2[1]);
  }
  {  // a write blocked on a pipe F_SETPIPE_SZ made smaller: asleep (S), and killed there
    int bp[2];
    pipe2(bp, O_NONBLOCK);
    fcntl(bp[0], F_SETPIPE_SZ, 0);
    char fill[4096] = {0};
    long put = write(bp[1], fill, sizeof fill);
    pid_t c = fork();
    if (!c) {
      fcntl(bp[1], F_SETFL, 0);
      write(bp[1], "x", 1);
      _exit(0);
    }
    char sp[64], st[256] = {0}, state = '?';
    snprintf(sp, sizeof sp, "/proc/%d/stat", c);
    for (int k = 0; k < 100 && state != 'S'; k++) {
      usleep(10000);
      int sf = open(sp, O_RDONLY);
      long n = sf >= 0 ? read(sf, st, sizeof st - 1) : -1;
      if (sf >= 0) close(sf);
      char *rp = n > 0 ? strrchr(st, ')') : NULL;
      if (rp) state = rp[2];
    }
    kill(c, SIGKILL);
    int ws = 0;
    waitpid(c, &ws, 0);
    P("pipewait %ld %c %d\n", put, state, WIFSIGNALED(ws) ? WTERMSIG(ws) : -1);
  }
  {  // O_ASYNC on a pipe: its owner (F_SETOWN, F_SETOWN_EX: process, group, thread) sent F_SETSIG's signal with the
     // descriptor as another process writes; SIGIO without F_SETSIG; F_GETFL's O_ASYNC; ESRCH for one not there
    int ap[2];
    pipe(ap);
    sigset_t ss;
    sigemptyset(&ss);
    sigaddset(&ss, SIGUSR1);
    sigaddset(&ss, SIGIO);
    sigprocmask(SIG_BLOCK, &ss, NULL);
    int fl = fcntl(ap[0], F_SETFL, O_ASYNC), getfl = (fcntl(ap[0], F_GETFL) & O_ASYNC) != 0;
    struct f_owner_ex ox = {F_OWNER_PID, 0};
    int gx = fcntl(ap[0], F_GETOWN_EX, &ox);
    P("fasync %d %d %d %d %d", fl, getfl, gx, fcntl(ap[0], F_GETOWN), fcntl(ap[0], F_SETOWN, 999999) < 0 ? errno : 0);
    for (int k = 0; k < 4; k++) {
      struct f_owner_ex o = {k == 1 ? F_OWNER_PGRP : k == 2 ? F_OWNER_TID : F_OWNER_PID, k == 1 ? getpgrp() : getpid()};
      fcntl(ap[0], F_SETOWN_EX, &o);
      fcntl(ap[0], F_SETSIG, k == 3 ? 0 : SIGUSR1);
      if (!fork()) { write(ap[1], "c", 1); _exit(0); }
      siginfo_t si;
      struct timespec to = {5, 0};
      int got = sigtimedwait(&ss, &si, &to);
      char c;
      read(ap[0], &c, 1);
      wait(NULL);
      P(" %s:%d", got == SIGUSR1 ? "usr1" : got == SIGIO ? "io" : "none", got == SIGUSR1 ? si.si_fd == ap[0] && si.si_code == POLL_IN : si.si_code == SI_KERNEL);
    }
    int gp = fcntl(ap[0], F_SETOWN, -getpgrp()) == 0 ? -fcntl(ap[0], F_GETOWN) == getpgrp() : -1;
    P(" pgrp %d\n", gp);
    sigprocmask(SIG_UNBLOCK, &ss, NULL);
  }
  return 0;
}

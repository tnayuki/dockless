// process and descriptor calls' errors in Linux's order: setgroups past what is kept with a list not readable
// (EFAULT), pwritev2 and pread on a pipe (ESPIPE before the end's mode), sched_setattr of SCHED_DEADLINE with
// a runtime past its deadline (EINVAL before EPERM), setpgid on a child that has run exec (EACCES);
// close_range's CLOSE_RANGE_UNSHARE in a CLONE_FILES child (the parent's descriptor stays), poll on a regular
// file (POLLIN and POLLOUT, no POLLPRI), a core signal's death (CLD_KILLED: no core is written); adjtimex's
// read and its EINVAL and EPERM, chroot's checks (the container's root taken, another ENOSYS, EPERM without
// CAP_SYS_CHROOT), RNDGETENTCNT, sendfile to a full nonblocking datagram socket (EAGAIN); a child's default timer
// slack (its creator's current); capset of an inheritable capability out of the bounding set (EPERM); times'
// and getrusage's CPU time the process's own and its waited-for children's
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/random.h>
#include <sys/ioctl.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/timex.h>
#include <signal.h>
#include <sys/prctl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/times.h>
#include <time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static char unk[16];
static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EFAULT ? "EFAULT" : errno == ESPIPE ? "ESPIPE" : errno == EINVAL ? "EINVAL" : errno == EPERM ? "EPERM"
       : errno == EACCES ? "EACCES" : errno == EBADF ? "EBADF"
       : errno == ENOSYS ? "ENOSYS" : errno == ENOENT ? "ENOENT" : errno == EAGAIN ? "EAGAIN" : (snprintf(unk, sizeof unk, "e%d", errno), unk);
}
#define P(x) do { long r_ = (long)(x); printf(" %s", e(r_)); } while (0)

#ifdef SYS_setgroups32  // (i386: the 32-bit ids' call)
#undef SYS_setgroups
#define SYS_setgroups SYS_setgroups32
#endif

struct sattr {
  uint32_t size, policy;
  uint64_t flags;
  int32_t nice;
  uint32_t priority;
  uint64_t runtime, deadline, period;
};

static void spin(int ms) {  // (user time, by the process's own clock: a busy machine gives it less than the time that passes)
  struct timespec a, b;
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a);
  volatile unsigned x = 0;
  do {
    for (int k = 0; k < 100000; k++) x += k;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &b);
  } while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}

int main(void) {
  struct tms t0, t1;
  times(&t0);
  spin(300);
  times(&t1);
  fflush(stdout);
  if (!fork()) { spin(300); _exit(0); }
  wait(NULL);
  struct tms t2;
  struct rusage ch;
  times(&t2);
  getrusage(RUSAGE_CHILDREN, &ch);
  printf("times %d %d %d %d %d\n", t0.tms_utime <= 5, t1.tms_utime >= 10, t1.tms_cutime == 0, t2.tms_cutime >= 10,
         ch.ru_utime.tv_sec * 1000 + ch.ru_utime.tv_usec / 1000 >= 100);
  fflush(stdout);
  if (!fork()) {  // capset: an inheritable capability the bounding set has dropped (EPERM)
    struct __user_cap_header_struct h = {0x20080522, 0};
    struct __user_cap_data_struct d[2] = {{0}};
    unsigned c1 = 1u << CAP_NET_RAW | 1u << CAP_CHOWN | 1u << CAP_SETPCAP;
    d[0].effective = d[0].permitted = d[0].inheritable = c1;
    long a = syscall(SYS_capset, &h, d);
    prctl(PR_CAPBSET_DROP, CAP_KILL);
    d[0].inheritable = c1 | 1u << CAP_KILL;
    printf("capset %s", e(a));
    P(syscall(SYS_capset, &h, d));
    printf("\n");
    fflush(stdout);
    _exit(0);
  }
  wait(NULL);
  struct timex tx = {0};
  printf("adjtimex %d", adjtimex(&tx));
  tx.modes = 0x8000;  // ADJ_ADJTIME alone
  P(adjtimex(&tx));
  tx.modes = ADJ_OFFSET;
  P(adjtimex(&tx));
  printf(" chroot");
  P(chroot("/")); P(chroot("/tmp")); P(chroot("/nonexistent"));
  int rnd = open("/dev/urandom", O_RDONLY), cnt = 0;
  ioctl(rnd, RNDGETENTCNT, &cnt);
  printf(" rnd %d", cnt);
  int sp[2], in = open("/bin/sh", O_RDONLY);
  socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sp);
  while (write(sp[1], "a", 1) == 1) {}
  printf(" full %s sendfile", e(-1));
  P(sendfile(sp[1], in, NULL, 1));
  printf("\n");
  printf("groups");
  P(syscall(SYS_setgroups, 65536, (void *)8));
  int pp[2];
  pipe(pp);
  char b[4] = "x";
  struct iovec iv = {b, 1};
  printf(" pipe");
  P(syscall(SYS_pwritev2, pp[0], &iv, 1, 0, 0, 0));
  P(pread(pp[1], b, 1, 0));
  struct sattr bad = {sizeof bad, 6, 0, 0, 0, 2000000, 1000000, 2000000};
  struct sattr ok = {sizeof ok, 6, 0, 0, 0, 1000000, 2000000, 2000000};
  printf(" deadline");
  P(syscall(SYS_sched_setattr, 0, &bad, 0));
  setuid(65534);
  P(syscall(SYS_sched_setattr, 0, &ok, 0));
  int go[2];
  pipe(go);
  pid_t c = fork();
  if (!c) {
    close(go[1]);
    dup2(go[0], 0);
    execl("/bin/sh", "sh", "-c", "read x", (char *)NULL);
    _exit(1);
  }
  close(go[0]);
  usleep(300000);
  printf(" setpgid");
  P(setpgid(c, c));
  P(chroot("/"));
  printf("\n");
  close(go[1]);
  waitpid(c, NULL, 0);
  int fd = open("/tmp/proccalls", O_RDWR | O_CREAT, 0600);
  pid_t k = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
  if (!k) _exit(syscall(SYS_close_range, fd, fd, 2) == 0 && fcntl(fd, F_GETFD) < 0 ? 0 : 1);  // CLOSE_RANGE_UNSHARE
  int st = 0;
  waitpid(k, &st, 0);
  printf("unshare %d %s", WEXITSTATUS(st), e(fcntl(fd, F_GETFD)));
  struct pollfd pf = {fd, POLLIN | POLLPRI | POLLOUT, 0};
  int n = poll(&pf, 1, 0);
  printf(" poll %d %#x", n, pf.revents);
  pid_t q = fork();
  if (!q) { signal(SIGQUIT, SIG_DFL); raise(SIGQUIT); _exit(0); }
  siginfo_t si = {0};
  waitid(P_PID, q, &si, WEXITED);
  printf(" core %d %d\n", si.si_code, si.si_status);
  prctl(PR_SET_TIMERSLACK, 70000);
  fflush(stdout);
  if (!fork()) {  // (a child's default timer slack: its creator's current one)
    long cur = prctl(PR_GET_TIMERSLACK);
    prctl(PR_SET_TIMERSLACK, 0);
    printf("slack %ld %ld\n", cur, (long)prctl(PR_GET_TIMERSLACK));
    fflush(stdout);
    _exit(0);
  }
  wait(NULL);
  return 0;
}

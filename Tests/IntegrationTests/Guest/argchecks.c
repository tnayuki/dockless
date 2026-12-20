// arguments Linux refuses, refused with its errnos and in its order: clocks and timers, descriptors (dup3,
// close_range, epoll, signalfd, timerfd, sendfile), flags (faccessat2, getrandom, getrusage, sigaltstack,
// wait4, memfd_create, sync_file_range), names (readlink, unlink of a directory, mknod's type), sockets'
// family, type and protocol
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  switch (errno) {
    case EINVAL: return "EINVAL"; case EBADF: return "EBADF"; case EOPNOTSUPP: return "EOPNOTSUPP"; case EISDIR: return "EISDIR";
    case ESPIPE: return "ESPIPE"; case EPERM: return "EPERM"; case EFAULT: return "EFAULT";
    case EAFNOSUPPORT: return "EAFNOSUPPORT"; case EPROTONOSUPPORT: return "EPROTONOSUPPORT";
    case ESOCKTNOSUPPORT: return "ESOCKTNOSUPPORT";
  }
  return "?";
}
#define S(...) syscall(__VA_ARGS__)

int main(void) {
  struct timespec ts;
  timer_t tid;
  struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL | 0x40, .sigev_signo = SIGALRM};
  printf("clock gettime %s getres %s cpu %s", e(S(SYS_clock_gettime, 10, &ts)), e(S(SYS_clock_getres, -1, &ts)),
         e(S(SYS_clock_gettime, (int)((~99999u << 3) | 2), &ts)));
  struct timespec half = {0, 1000};
  printf(" nullreq %s %s", e(S(SYS_clock_nanosleep, -1, 0, NULL, NULL)), e(S(SYS_clock_nanosleep, 9, 0, NULL, NULL)));
  printf(" sleep %s timer %s notify %s", e(S(SYS_clock_nanosleep, CLOCK_THREAD_CPUTIME_ID, 0, &half, NULL)),
         e(S(SYS_timer_create, CLOCK_MONOTONIC_RAW, NULL, &tid)), e(S(SYS_timer_create, CLOCK_REALTIME, &sev, &tid)));
  sev.sigev_notify = SIGEV_THREAD;
  printf(" thread %s\n", e(S(SYS_timer_create, CLOCK_REALTIME, &sev, &tid)));

  int ep = epoll_create1(0), p[2];
  pipe(p);
  struct epoll_event ev = {.events = EPOLLIN};
  printf("dup3 %s %s range %s %s", e(S(SYS_dup3, 50, 50, O_CLOEXEC)), e(S(SYS_dup3, 1, 50, 1)), e(S(SYS_close_range, 4, 3, 0)),
         e(S(SYS_close_range, 3, 3, 1)));
  printf(" epoll %s op %s self %s notep %s wait %s neg %s\n", e(S(SYS_epoll_create1, -1)), e(epoll_ctl(ep, 9, p[0], &ev)),
         e(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &ev)), e(epoll_ctl(p[0], EPOLL_CTL_ADD, p[1], &ev)), e(epoll_wait(p[0], &ev, 1, 0)),
         e(epoll_wait(-1, &ev, 1, 0)));
  struct timespec bts = {0, -1};  // epoll_pwait2 (441 on both): the timeout is checked before the fd
  printf("pwait2 %s %s ", e(S(441, -1, &ev, 1, &bts, NULL, 8)), e(S(441, -1, &ev, 0, NULL, NULL, 8)));
  sigset_t m;
  sigemptyset(&m);
  struct itimerspec its = {0};
  printf("signalfd %s notsfd %s flags %s timerfd %s %s sendfile %s\n", e(signalfd(-2, &m, 0)), e(signalfd(p[0], &m, 0)),
         e(S(SYS_signalfd4, -1, &m, 8, 0x100)), e(timerfd_gettime(-1, &its)), e(timerfd_settime(-1, 0, &its, NULL)),
         e(sendfile(-1, p[0], NULL, 1)));

  static char alt[65536];
  stack_t ss = {.ss_sp = alt, .ss_size = sizeof alt, .ss_flags = 0x10};
  struct rusage ru;
  char b[8];
  printf("faccessat2 %s getrandom %s %s rusage %s altstack %s wait4 %s", e(S(SYS_faccessat2, AT_FDCWD, ".", F_OK, 0x8)),
         e(S(SYS_getrandom, b, 8, 0x10)), e(S(SYS_getrandom, b, 8, 6)), e(getrusage(-2, &ru)), e(sigaltstack(&ss, NULL)),
         e(S(SYS_wait4, -1, NULL, 0x100, NULL)));
  printf(" memfd %s %s", e(S(SYS_memfd_create, "x", 0x100)), e(S(SYS_memfd_create, "x", 0x18)));
  int f = open("/tmp/argchecks-file", O_RDWR | O_CREAT | O_TRUNC, 0600);
  printf(" sfr %s %s %s\n", e(S(SYS_sync_file_range, f, -1L, 1L, 0)), e(S(SYS_sync_file_range, f, 0L, 1L, 8)),
         e(S(SYS_sync_file_range, p[0], 0L, 1L, 0)));

  mkdir("/tmp/argchecks-dir", 0700);
  symlink("/tmp/argchecks-file", "/tmp/argchecks-link");
  printf("readlink %s notlink %s unlink %s mknod %s\n", e(S(SYS_readlinkat, AT_FDCWD, "/tmp/argchecks-link", b, 0)),
         e(readlink("/tmp/argchecks-file", b, sizeof b)), e(unlink("/tmp/argchecks-dir")),
         e(mknod("/tmp/argchecks-node", S_IFMT | 0600, 0)));

  int sv[2];
  printf("socket %s %s %s %s %s %s %s %s", e(socket(0, SOCK_STREAM, 0)), e(socket(AF_INET, 75, 0)),
         e(socket(AF_INET, SOCK_RAW, 0)), e(socket(AF_INET, SOCK_STREAM, 17)), e(socket(AF_INET, SOCK_DGRAM, 6)),
         e(socket(AF_INET, SOCK_STREAM, 1)), e(socket(AF_UNIX, SOCK_STREAM, 6)), e(socket(AF_INET, SOCK_RDM, 0)));
  printf(" pair %s %s %s %s %s\n", e(socketpair(0, SOCK_STREAM, 0, sv)), e(socketpair(AF_UNIX, 75, 0, sv)),
         e(socketpair(AF_INET, SOCK_DGRAM, 17, sv)), e(socketpair(AF_INET, SOCK_STREAM, 6, sv)),
         e(socketpair(AF_UNIX, SOCK_STREAM, 0, (int *)-1L)));
  return 0;
}

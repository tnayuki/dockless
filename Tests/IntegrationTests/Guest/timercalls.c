// POSIX timers and timerfds as Linux checks them: timer_settime without a setting or with one out of range,
// timer_getoverrun of a deleted timer, overruns of an absolute time long past (capped at INT_MAX), and
// timerfd_gettime and timerfd_settime's order of checks
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_timer_settime  // (i386's musl: time64's calls, its struct itimerspec theirs)
#define SYS_timer_settime SYS_timer_settime64
#define SYS_timerfd_gettime SYS_timerfd_gettime64
#define SYS_timerfd_settime SYS_timerfd_settime64
#endif

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EINVAL ? "EINVAL" : errno == EFAULT ? "EFAULT" : errno == EBADF ? "EBADF" : "?";
}
static long overrun_after(long back_sec, long interval_ns) {
  int id;
  struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
  syscall(SYS_timer_create, CLOCK_REALTIME, &sev, &id);
  struct itimerspec its = {0};
  clock_gettime(CLOCK_REALTIME, &its.it_value);
  its.it_value.tv_sec -= back_sec;
  its.it_interval.tv_nsec = interval_ns;
  syscall(SYS_timer_settime, id, TIMER_ABSTIME, &its, NULL);
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGUSR1);
  siginfo_t si;
  sigwaitinfo(&s, &si);
  long o = syscall(SYS_timer_getoverrun, id);
  syscall(SYS_timer_delete, id);
  if (si.si_overrun != o) fprintf(stderr, "si_overrun %d getoverrun %ld\n", si.si_overrun, o);
  return si.si_overrun == o ? o : -1;
}

// as LTP's timer_settime03: the overrun read in the handler of the first signal, of a timer set an absolute
// time 3 resolution-seconds back with the resolution as its interval
static volatile int called, in_handler;
static int htimer;
static void handler(int sig) {
  (void)sig;
  if (called) return;
  in_handler = (int)syscall(SYS_timer_getoverrun, htimer);
  struct itimerspec z = {0};
  syscall(SYS_timer_settime, htimer, 0, &z, NULL);
  called = 1;
}
static int handler_overrun(void) {
  struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR2};
  signal(SIGUSR2, handler);
  syscall(SYS_timer_create, CLOCK_REALTIME, &sev, &htimer);
  struct timespec res;
  clock_getres(CLOCK_REALTIME, &res);
  struct itimerspec its = {0};
  clock_gettime(CLOCK_REALTIME, &its.it_value);
  its.it_value.tv_sec -= 3 * res.tv_nsec + 1;
  its.it_interval.tv_nsec = res.tv_nsec;
  syscall(SYS_timer_settime, htimer, TIMER_ABSTIME, &its, NULL);
  while (!called) {}
  syscall(SYS_timer_delete, htimer);
  if (in_handler != INT_MAX) fprintf(stderr, "res %ld overrun %d\n", res.tv_nsec, in_handler);
  return in_handler == INT_MAX;
}

int main(void) {
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGUSR1);
  sigprocmask(SIG_BLOCK, &s, NULL);
  int id;
  struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
  syscall(SYS_timer_create, CLOCK_REALTIME, &sev, &id);
  struct itimerspec bad = {.it_value = {5, -1}};
  printf("null %s range %s ", e(syscall(SYS_timer_settime, id, 0, NULL, NULL)), e(syscall(SYS_timer_settime, id, 0, &bad, NULL)));
  printf("overrun %s ", e(syscall(SYS_timer_getoverrun, id)));
  syscall(SYS_timer_delete, id);
  printf("deleted %s\n", e(syscall(SYS_timer_getoverrun, id)));
  long o1 = overrun_after(1, 1000000), o2 = overrun_after(10, 1);
  printf("past %d capped %d handler %d\n", o1 >= 990 && o1 <= 1100, o2 == INT_MAX, handler_overrun());

  int tfd = timerfd_create(CLOCK_REALTIME, 0), f = open("/tmp/timercalls-file", O_RDWR | O_CREAT, 0600);
  struct itimerspec v = {0};
  printf("gettime %s %s settime %s %s\n", e(syscall(SYS_timerfd_gettime, f, NULL)), e(syscall(SYS_timerfd_gettime, tfd, NULL)),
         e(syscall(SYS_timerfd_settime, tfd, -1, &v, NULL)), e(syscall(SYS_timerfd_settime, f, 0, &v, NULL)));
  return 0;
}

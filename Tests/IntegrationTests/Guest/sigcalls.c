// signal calls' arguments as Linux checks them: sigsetsize, a small alternate stack, rt_sigqueueinfo to a
// thread's id and to no process, and a real-time signal past RLIMIT_SIGPENDING
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EINVAL ? "EINVAL" : errno == ENOMEM ? "ENOMEM" : errno == ESRCH ? "ESRCH" : errno == EAGAIN ? "EAGAIN" : errno == EPERM ? "EPERM" : strerror(errno);
}
static volatile int got;
static void handler(int sig, siginfo_t *si, void *uc) { (void)uc; if (sig == SIGUSR1 && si->si_value.sival_int == 42) got = 1; }
static volatile pid_t tid;
static void *thread(void *arg) {
  (void)arg;
  tid = (pid_t)syscall(SYS_gettid);
  for (int k = 0; k < 2000 && !got; k++) usleep(1000);
  return NULL;
}

int main(void) {
  struct sigaction sa = {0};
  sa.sa_sigaction = handler;
  sa.sa_flags = SA_SIGINFO;
  char old[32];
  sigset_t s;
  sigfillset(&s);
  printf("action %s mask %s", e(syscall(SYS_rt_sigaction, SIGUSR1, &sa, old, 1L)), e(syscall(SYS_rt_sigprocmask, SIG_BLOCK, &s, old, 1L)));
  static char small[1024];
  stack_t ss = {.ss_sp = small, .ss_size = sizeof small, .ss_flags = 0};
  printf(" altstack %s\n", e(syscall(SYS_sigaltstack, &ss, NULL)));

  sigaction(SIGUSR1, &sa, NULL);
  pthread_t th;
  pthread_create(&th, NULL, thread, NULL);
  while (!tid) usleep(1000);
  siginfo_t si = {0};
  si.si_code = SI_QUEUE;
  si.si_pid = getpid();
  si.si_value.sival_int = 42;
  long q = syscall(SYS_rt_sigqueueinfo, tid, SIGUSR1, &si);
  pthread_join(th, NULL);
  printf("bytid %s got %d nopid %s", e(q), got, e(syscall(SYS_rt_sigqueueinfo, -1, SIGUSR1, &si)));

  sigset_t rt;
  sigemptyset(&rt);
  sigaddset(&rt, SIGRTMIN);
  sigprocmask(SIG_BLOCK, &rt, NULL);
  struct rlimit none = {0, 0};
  setrlimit(RLIMIT_SIGPENDING, &none);
  printf(" pending %s\n", e(syscall(SYS_tgkill, getpid(), getpid(), SIGRTMIN)));
  return 0;
}

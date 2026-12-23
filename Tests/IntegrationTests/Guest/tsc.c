// Both counter instructions share generated code between threads. The trap
// mode belongs to the caller. A signal handler can enable the counter and retry.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
static volatile sig_atomic_t caught;
static void allow(int sig, siginfo_t *si, void *ctx) {
  (void)ctx;
  if (sig != SIGSEGV || si->si_code != SI_KERNEL || prctl(PR_SET_TSC, PR_TSC_ENABLE)) _exit(3);
  caught++;
}
static int mode(void) {
  int v = 0;
  return prctl(PR_GET_TSC, &v) ? -1 : v;
}
__attribute__((noinline)) static uint64_t counter(int serial) {
  uint32_t hi, lo;
  if (serial) asm volatile("rdtscp" : "=a"(lo), "=d"(hi) :: "ecx");
  else asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
  return ((uint64_t)hi << 32) | lo;
}
static void *sibling(void *arg) {
  (void)arg;
  if (mode() != PR_TSC_ENABLE || prctl(PR_SET_TSC, PR_TSC_SIGSEGV) || !counter(1)) return (void *)1;
  return NULL;
}
int main(int argc, char **argv) {
  if (argc == 2) return mode() == PR_TSC_SIGSEGV ? 0 : 3;
  CHECK(mode() == PR_TSC_ENABLE);
  CHECK(prctl(PR_GET_TSC, NULL) == -1 && errno == EFAULT);
  CHECK(prctl(PR_SET_TSC, 0) == -1 && errno == EINVAL);
  uint64_t start = counter(0);
  CHECK(start && counter(1) >= start);
  int pid = fork(), st;
  CHECK(pid >= 0);
  if (!pid) {
    CHECK(!prctl(PR_SET_TSC, PR_TSC_SIGSEGV) && mode() == PR_TSC_SIGSEGV);
    counter(0);
    _exit(2);
  }
  CHECK(wait(&st) == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
  struct sigaction sa = {.sa_sigaction = allow, .sa_flags = SA_SIGINFO};
  CHECK(!sigaction(SIGSEGV, &sa, NULL));
  pthread_t thread;
  void *result;
  CHECK(!pthread_create(&thread, NULL, sibling, NULL) && !pthread_join(thread, &result));
  CHECK(!result && caught == 1 && mode() == PR_TSC_ENABLE);
  CHECK(!prctl(PR_SET_TSC, PR_TSC_SIGSEGV));
  pid = fork();
  CHECK(pid >= 0);
  if (!pid) {
    if (mode() != PR_TSC_SIGSEGV) _exit(2);
    execl("/proc/self/exe", argv[0], "exec", (char *)NULL);
    _exit(4);
  }
  CHECK(wait(&st) == pid && !st && counter(0) > start);
  CHECK(caught == 2 && mode() == PR_TSC_ENABLE);
  puts("TSC ok");
  return 0;
}

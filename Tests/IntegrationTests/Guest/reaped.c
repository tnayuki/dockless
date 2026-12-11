// a child's SIGCHLD as Linux sends it: kept while blocked though ignored by default, and sent once the child can
// be waited for (a WNOHANG wait it sets off finds it, as tini's does), whether it exited or was killed; a blocked
// signal ignored (by default, or SIG_IGN) kept pending till it is unblocked
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/wait.h>
#include <poll.h>

static sigset_t chld;
static int rfds[2];
static ssize_t got;

static volatile int usr2_ran;
static void on_usr2(int sig) { (void)sig; usr2_ran = 1; }

static void *reader(void *a) {
  sigset_t none;
  sigemptyset(&none);
  pthread_sigmask(SIG_SETMASK, &none, NULL);
  char b;
  got = read(rfds[0], &b, 1);
  return a;
}

static void child_ends(const char *name, int killed, int threads) {
  pid_t c = fork();
  if (!c) {
    sigprocmask(SIG_UNBLOCK, &chld, NULL);
    if (threads) { pthread_t th; pthread_create(&th, NULL, (void *(*)(void *))pause, NULL); }  // (one more to end with it)
    if (killed) for (;;) pause();
    usleep(50000);
    _exit(3);
  }
  if (killed) { usleep(50000); kill(c, SIGTERM); }
  struct timespec ts = {5, 0};
  siginfo_t si;
  int r = sigtimedwait(&chld, &si, &ts);
  int st = 0;
  pid_t w = waitpid(c, &st, WNOHANG);
  printf("%-12s sig=%d reaped=%d status=%d\n", name, r, w == c, WIFSIGNALED(st) ? 128 + WTERMSIG(st) : WEXITSTATUS(st));
  if (w != c) waitpid(c, NULL, 0);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  sigemptyset(&chld);
  sigaddset(&chld, SIGCHLD);
  sigprocmask(SIG_BLOCK, &chld, NULL);
  child_ends("exited", 0, 0);
  child_ends("killed", 1, 0);
  child_ends("killed-mt", 1, 1);
  child_ends("exited-mt", 0, 1);

  sigset_t s, p;
  sigemptyset(&s);
  sigaddset(&s, SIGURG);
  sigaddset(&s, SIGUSR1);
  sigprocmask(SIG_BLOCK, &s, NULL);
  signal(SIGUSR1, SIG_IGN);
  kill(getpid(), SIGURG);
  kill(getpid(), SIGUSR1);
  sigpending(&p);
  int urg = sigismember(&p, SIGURG), usr1 = sigismember(&p, SIGUSR1);
  sigprocmask(SIG_UNBLOCK, &s, NULL);
  sigpending(&p);
  printf("blocked-ignored urg=%d usr1=%d unblocked=%d\n", urg, usr1, sigismember(&p, SIGURG) + sigismember(&p, SIGUSR1));

  // SIGURG, ignored by default, kept as the first thread blocks it: another thread's read, which does not block
  // it, goes on (no EINTR), and gets its byte
  sigprocmask(SIG_BLOCK, &s, NULL);
  if (pipe(rfds)) return 1;
  pthread_t th;
  pthread_create(&th, NULL, reader, NULL);
  usleep(100000);
  kill(getpid(), SIGURG);
  usleep(100000);
  sigpending(&p);
  int kept = sigismember(&p, SIGURG);  // (taken and dropped by the reader, woken for it, as it waits on)
  if (write(rfds[1], "x", 1) != 1) return 1;
  pthread_join(th, NULL);
  printf("ignored-worker read=%zd kept=%d\n", got, kept);
  sigprocmask(SIG_UNBLOCK, &s, NULL);

  // SIGURG kept while blocked, unblocked only for a ppoll's wait: no EINTR for it (Linux drops it and the call
  // goes on), the wait its own timeout's
  sigprocmask(SIG_BLOCK, &s, NULL);
  kill(getpid(), SIGURG);
  sigset_t none;
  sigemptyset(&none);
  struct pollfd pf = {rfds[0], POLLIN, 0};
  struct timespec to = {0, 100000000};
  int pr = ppoll(&pf, 1, &to, &none);
  sigpending(&p);
  printf("ppoll-ignored r=%d kept=%d\n", pr, sigismember(&p, SIGURG));

  // SIGHUP (SIG_IGN, numbered first) and SIGUSR2 (handled) both pending while blocked, unblocked together: the
  // handler has run as sigprocmask returns, delivery gone on past the one it dropped
  signal(SIGHUP, SIG_IGN);
  signal(SIGUSR2, on_usr2);
  sigemptyset(&s);
  sigaddset(&s, SIGHUP);
  sigaddset(&s, SIGUSR2);
  sigprocmask(SIG_BLOCK, &s, NULL);
  kill(getpid(), SIGHUP);
  kill(getpid(), SIGUSR2);
  sigprocmask(SIG_UNBLOCK, &s, NULL);
  int ran = usr2_ran;
  printf("unblocked-both handler=%d\n", ran);

  // pid 1 (as it runs here): a SIGTERM its own child sent while it blocked and ignored it, kept, and dropped
  // still as it comes once its action is the default again (init's, from its own processes)
  sigemptyset(&s);
  sigaddset(&s, SIGTERM);
  sigprocmask(SIG_BLOCK, &s, NULL);
  signal(SIGTERM, SIG_IGN);
  pid_t c = fork();
  if (!c) { kill(1, SIGTERM); _exit(0); }
  waitpid(c, NULL, 0);
  sigpending(&p);
  kept = sigismember(&p, SIGTERM);
  signal(SIGTERM, SIG_DFL);
  sigprocmask(SIG_UNBLOCK, &s, NULL);
  printf("pid1-term kept=%d alive\n", kept);
  return 0;
}

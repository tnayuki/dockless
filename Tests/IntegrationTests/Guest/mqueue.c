// POSIX message queues, the engine's own: priorities, attributes, the nonblocking and timed ends, poll seeing
// a message, a receiver woken by another process, mq_notify's signal, names and descriptors refused
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  switch (errno) {
    case EAGAIN: return "EAGAIN"; case ETIMEDOUT: return "ETIMEDOUT"; case EMSGSIZE: return "EMSGSIZE"; case EBADF: return "EBADF";
    case EEXIST: return "EEXIST"; case ENOENT: return "ENOENT"; case EINVAL: return "EINVAL"; case EBUSY: return "EBUSY";
    case ENAMETOOLONG: return "ENAMETOOLONG"; case EACCES: return "EACCES";
  }
  return "?";
}
static volatile int got_sig, got_code, got_val;
static volatile int thread_val;
static void on_thread(union sigval v) { thread_val = v.sival_int; }
static void on_sig(int s, siginfo_t *si, void *u) { (void)u; got_sig = s; got_code = si->si_code; got_val = si->si_value.sival_int; }

int main(void) {
  mq_unlink("/t");
  struct mq_attr at = {.mq_maxmsg = 3, .mq_msgsize = 16};
  mqd_t q = mq_open("/t", O_RDWR | O_CREAT | O_EXCL, 0600, &at);
  if (q == (mqd_t)-1) return perror("mq_open"), 1;
  mq_send(q, "low", 4, 1); mq_send(q, "high", 5, 9); mq_send(q, "low2", 5, 1);
  struct mq_attr g;
  mq_getattr(q, &g);
  printf("attr %ld %ld %ld\n", g.mq_maxmsg, g.mq_msgsize, g.mq_curmsgs);
  char b[16];
  unsigned pr;
  struct pollfd pf = {q, POLLIN};
  printf("poll %d", poll(&pf, 1, 0));
  for (int k = 0; k < 3; k++) { mq_receive(q, b, 16, &pr); printf(" %s/%u", b, pr); }
  printf(" poll %d\n", poll(&pf, 1, 0));
  struct mq_attr nb = {.mq_flags = O_NONBLOCK};
  mq_setattr(q, &nb, NULL);
  printf("empty %s small %s", e(mq_receive(q, b, 16, NULL)), e(mq_receive(q, b, 8, NULL)));
  mq_send(q, "a", 2, 0); mq_send(q, "b", 2, 0); mq_send(q, "c", 2, 0);
  printf(" full %s big %s prio %s\n", e(mq_send(q, "d", 2, 0)), e(mq_send(q, b, 17, 0)), e(mq_send(q, "x", 2, 40000)));
  while (mq_receive(q, b, 16, NULL) > 0) {}
  nb.mq_flags = 0;
  mq_setattr(q, &nb, NULL);
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_nsec += 100000000;
  if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
  printf("timed %s", e(mq_timedreceive(q, b, 16, NULL, &ts)));
  ts.tv_nsec = 2000000000;
  printf(" badtime %s", e(mq_timedreceive(q, b, 16, NULL, &ts)));
  fflush(stdout);
  if (fork() == 0) {
    mqd_t c = mq_open("/t", O_WRONLY);
    usleep(100000);
    mq_send(c, "late", 5, 3);
    _exit(0);
  }
  printf(" waited %s", mq_receive(q, b, 16, &pr) > 0 ? b : "?");
  wait(NULL);
  struct sigaction sa = {.sa_sigaction = on_sig, .sa_flags = SA_SIGINFO};
  sigaction(SIGUSR1, &sa, NULL);
  struct sigevent sev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1, .sigev_value.sival_int = 42};
  printf(" notify %s again %s", e(mq_notify(q, &sev)), e(mq_notify(q, &sev)));
  mq_send(q, "n", 2, 0);
  for (int k = 0; k < 100 && !got_sig; k++) usleep(1000);
  printf(" sig %d code %d val %d\n", got_sig, got_code, got_val);
  mq_receive(q, b, 16, NULL);
  struct sigevent tev = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = on_thread, .sigev_value.sival_int = 7};
  printf("thread %s", e(mq_notify(q, &tev)));
  mq_send(q, "t", 2, 0);
  for (int k = 0; k < 1000 && !thread_val; k++) usleep(1000);
  printf(" called %d", thread_val);
  printf(" again %s off %s\n", e(mq_notify(q, &tev)), e(mq_notify(q, NULL)));
  mq_receive(q, b, 16, NULL);
  mqd_t ro = mq_open("/t", O_RDONLY);
  printf("rdonly %s", e(mq_send(ro, "z", 2, 0)));
  printf(" excl %s", e(mq_open("/t", O_RDWR | O_CREAT | O_EXCL, 0600, NULL)));
  char longname[300] = "/";
  memset(longname + 1, 'x', 290);
  printf(" long %s", e(mq_open(longname, O_RDONLY | O_CREAT, 0600, NULL)));
  at.mq_maxmsg = 0;
  printf(" badattr %s", e(mq_open("/u", O_RDONLY | O_CREAT, 0600, &at)));
  mq_close(ro);
  printf(" unlink %s", e(mq_unlink("/t")));
  printf(" gone %s", e(mq_open("/t", O_RDONLY)));
  printf(" stillopen %s", e(mq_send(q, "s", 2, 0)));
  mq_close(q);
  printf(" closed %s\n", e(mq_send(q, "s", 2, 0)));
  return 0;
}

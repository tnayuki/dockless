// a process's signal whose thread blocks it, or ends, before it has taken it goes to another thread that
// does not block it: here the one that sits in a read, which no other thing wakes
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static atomic_int took, stop;
static int never[2];
static void on(int s) { (void)s; took++; }
static void mask(int how) {
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGUSR1);
  pthread_sigmask(how, &s, NULL);
}
static void *reader(void *a) {
  char c;
  mask(SIG_UNBLOCK);
  while (!stop) if (read(never[0], &c, 1) == 1) break;
  return a;
}
static atomic_int turn, open_;  // the round asked for, and the one whose thread takes the signal just now
static void nap(void) { for (volatile int k = 0; k < 300; k++) {} }
// each round lets it through for a moment, then blocks it for good
static void *blocks(void *a) {
  for (int k = 1; !stop; k++) {
    while (turn < k && !stop) {}
    mask(SIG_UNBLOCK);
    open_ = k;
    nap();
    mask(SIG_BLOCK);
  }
  return a;
}
// each round a thread that takes it ends (by the call itself: the C library's end blocks every signal first)
static void *brief(void *a) {
  mask(SIG_UNBLOCK);
  open_ = turn;
  nap();
  syscall(SYS_exit, 0);
  return a;
}
static void *ends(void *a) {
  pthread_attr_t small;
  pthread_attr_init(&small);
  pthread_attr_setstacksize(&small, 16384);  // (its stack is left behind)
  for (int k = 1; !stop; k++) {
    pthread_t t;
    while (turn < k && !stop) {}
    if (stop || pthread_create(&t, &small, brief, NULL)) break;
  }
  return a;
}
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static void run(const char *name, void *(*f)(void *)) {
  pthread_t r, o;
  struct timespec ms = {0, 20000000}, bit = {0, 20000};
  int lost = 0;
  stop = turn = open_ = 0;
  pipe(never);
  pthread_create(&r, NULL, reader, NULL);
  nanosleep(&ms, NULL);
  pthread_create(&o, NULL, f, NULL);
  double end = now() + 4;
  for (int k = 1; k < 3000 && !lost && now() < end; k++) {
    int was = took;
    turn = k;
    while (open_ < k) {}
    for (volatile int j = 0; j < k % 64 * 8; j++) {}  // (at another moment of it each time)
    kill(getpid(), SIGUSR1);
    for (double by = now() + 1; took == was && now() < by;) nanosleep(&bit, NULL);
    lost = took == was;
  }
  stop = 1;
  mask(SIG_UNBLOCK);  // (one left over: taken here)
  mask(SIG_BLOCK);
  write(never[1], "x", 1);
  pthread_join(o, NULL);
  pthread_join(r, NULL);
  close(never[0]); close(never[1]);
  printf("%s %s\n", name, lost ? "lost" : "ok");
}

int main(void) {
  struct sigaction a = {.sa_handler = on};
  sigaction(SIGUSR1, &a, NULL);
  setvbuf(stdout, NULL, _IONBF, 0);
  mask(SIG_BLOCK);
  run("blocks", blocks);
  run("ends", ends);
  return 0;
}

// Priority inheritance futexes and robust lists: PTHREAD_PRIO_INHERIT mutexes contended by threads, a robust
// one whose owner thread or process dies holding it (EOWNERDEAD, the next waiter's), condition variables
// with them, the requeue-PI condition variable done with raw calls (WAIT_REQUEUE_PI, CMP_REQUEUE_PI, as
// librtpi does it), the errors (EDEADLK, ESRCH, EAGAIN, EPERM, ETIMEDOUT on either clock, ENOSYS), a lock
// a signal interrupts (run again, never EINTR) and a non-robust lock whose owner thread ends (its waiter's).
// Built for arm64 and x86-64; one line per part, the same on both.
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef FUTEX_LOCK_PI2
#define FUTEX_LOCK_PI2 13
#endif

static long fx(uint32_t *w, int op, uint32_t val, const struct timespec *ts, uint32_t *w2, uint32_t val3) {
  return syscall(SYS_futex, w, op, val, ts, w2, val3);
}
static int err(long r) { return r < 0 ? errno : 0; }
static uint32_t gettid_(void) { return (uint32_t)syscall(SYS_gettid); }
static void ms(int n) { usleep(n * 1000); }
static void at(clockid_t c, int msec, struct timespec *ts) {
  clock_gettime(c, ts);
  ts->tv_nsec += msec * 1000000L;
  while (ts->tv_nsec >= 1000000000L) { ts->tv_sec++; ts->tv_nsec -= 1000000000L; }
}
static long elapsed_ms(const struct timespec *a) {
  struct timespec b;
  clock_gettime(CLOCK_MONOTONIC, &b);
  return (b.tv_sec - a->tv_sec) * 1000 + (b.tv_nsec - a->tv_nsec) / 1000000;
}
// the raw lock, as a C library takes it: the word from 0 to its tid, else the kernel
static long raw_lock(uint32_t *w) {
  uint32_t z = 0;
  if (__atomic_compare_exchange_n(w, &z, gettid_(), 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) return 0;
  return fx(w, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
}
static long raw_unlock(uint32_t *w) {
  uint32_t me = gettid_();
  if (__atomic_compare_exchange_n(w, &me, 0, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) return 0;
  return fx(w, FUTEX_UNLOCK_PI_PRIVATE, 0, NULL, NULL, 0);
}
// A freshly acquired PI lock has no WAITERS bit until the contender reaches the kernel.
static void wait_for_pi_waiter(uint32_t *w) {
  struct timespec start;
  clock_gettime(CLOCK_MONOTONIC, &start);
  while (!(__atomic_load_n(w, __ATOMIC_SEQ_CST) & FUTEX_WAITERS)) {
    if (elapsed_ms(&start) >= 5000) {
      fprintf(stderr, "timed out waiting for a PI futex waiter\n");
      _exit(1);
    }
    ms(1);
  }
}

// ---- contention
static pthread_mutex_t pim;
static long counter;
static void *contender(void *x) {
  for (int k = 0; k < 4000; k++) {
    pthread_mutex_lock(&pim);
    long c = counter;
    if (k % 500 == 0) ms(1);  // (held a while: the others wait in the kernel)
    counter = c + 1;
    pthread_mutex_unlock(&pim);
  }
  return x;
}
static void contend(void) {
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  int pr = pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT);
  pthread_mutex_init(&pim, &a);
  pthread_t th[4];
  for (int i = 0; i < 4; i++) pthread_create(&th[i], 0, contender, 0);
  for (int i = 0; i < 4; i++) pthread_join(th[i], 0);
  printf("contend protocol=%d count=%ld\n", pr, counter);
}

// ---- a robust PI mutex's owner dies
static void robust_pi(pthread_mutex_t *m, int pshared) {
  pthread_mutexattr_t a;
  pthread_mutexattr_init(&a);
  pthread_mutexattr_setprotocol(&a, PTHREAD_PRIO_INHERIT);
  pthread_mutexattr_setrobust(&a, PTHREAD_MUTEX_ROBUST);
  if (pshared) pthread_mutexattr_setpshared(&a, PTHREAD_PROCESS_SHARED);
  pthread_mutex_init(m, &a);
}
static pthread_mutex_t rm;
static volatile int held;
static void *hold_and_end(void *x) {
  pthread_mutex_lock(&rm);
  held = 1;
  ms((int)(intptr_t)x);
  return 0;  // (ends holding it)
}
static void *lock_rm(void *x) {  // (the owner, it makes it consistent and unlocks it)
  int r = pthread_mutex_lock(&rm), c = pthread_mutex_consistent(&rm), u = pthread_mutex_unlock(&rm);
  return (void *)(intptr_t)(r * 10000 + c * 100 + u);
}
static void owner_dies(void) {
  robust_pi(&rm, 0);
  pthread_t th, w;
  pthread_create(&th, 0, hold_and_end, (void *)0);
  pthread_join(th, 0);
  int r1 = pthread_mutex_lock(&rm);
  int c = pthread_mutex_consistent(&rm);
  pthread_mutex_unlock(&rm);
  int r2 = pthread_mutex_lock(&rm);
  pthread_mutex_unlock(&rm);
  // a waiter already queued when the owner ends
  held = 0;
  pthread_create(&th, 0, hold_and_end, (void *)100);
  while (!held) ms(1);
  pthread_create(&w, 0, lock_rm, 0);
  void *wr;
  pthread_join(th, 0);
  pthread_join(w, &wr);
  int v = (int)(intptr_t)wr;
  printf("ownerdead first=%d consistent=%d again=%d waiting=%d consistent=%d unlock=%d\n", r1, c, r2, v / 10000, v / 100 % 100, v % 100);
}
static void process_dies(void) {
  pthread_mutex_t *m = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  volatile int *flag = (volatile int *)(m + 1);
  robust_pi(m, 1);
  pid_t c = fork();
  if (!c) { pthread_mutex_lock(m); _exit(0); }
  waitpid(c, 0, 0);
  int r1 = pthread_mutex_lock(m);
  pthread_mutex_consistent(m);
  pthread_mutex_unlock(m);
  // the parent waiting in the kernel as the child ends
  *flag = 0;
  c = fork();
  if (!c) { pthread_mutex_lock(m); *flag = 1; ms(100); _exit(0); }
  while (!*flag) ms(1);
  int r2 = pthread_mutex_lock(m);
  pthread_mutex_consistent(m);
  pthread_mutex_unlock(m);
  waitpid(c, 0, 0);
  printf("processdead after=%d waiting=%d\n", r1, r2);
}

// ---- condition variables with a PI mutex
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int go, woke;
static void *cond_waiter(void *x) {
  pthread_mutex_lock(&pim);
  while (!go) pthread_cond_wait(&cv, &pim);
  woke++;
  pthread_mutex_unlock(&pim);
  return x;
}
static void condvar(void) {
  pthread_t th[4];
  for (int i = 0; i < 4; i++) pthread_create(&th[i], 0, cond_waiter, 0);
  ms(50);
  pthread_mutex_lock(&pim);
  go = 1;
  pthread_cond_broadcast(&cv);
  pthread_mutex_unlock(&pim);
  for (int i = 0; i < 4; i++) pthread_join(th[i], 0);
  struct timespec ts;
  at(CLOCK_REALTIME, 30, &ts);
  pthread_mutex_lock(&pim);
  int t = pthread_cond_timedwait(&cv, &pim, &ts);
  int u = pthread_mutex_unlock(&pim);
  printf("cond woke=%d timedwait=%d unlock=%d\n", woke, t, u);
}

// ---- the requeue-PI condition variable, raw
static uint32_t rcond, rmutex;
static int rdone, rgot;
static void *rq_waiter(void *x) {
  raw_lock(&rmutex);
  uint32_t seq = __atomic_load_n(&rcond, __ATOMIC_SEQ_CST);
  raw_unlock(&rmutex);
  long r = fx(&rcond, FUTEX_WAIT_REQUEUE_PI_PRIVATE, seq, NULL, &rmutex, 0);
  if (r == 0 && (__atomic_load_n(&rmutex, __ATOMIC_SEQ_CST) & FUTEX_TID_MASK) == gettid_()) __atomic_add_fetch(&rgot, 1, __ATOMIC_SEQ_CST);
  rdone++;  // (under the mutex)
  raw_unlock(&rmutex);
  return x;
}
static int queued_on(uint32_t *w, int n) {  // (time for n threads to have gone to sleep there)
  (void)w; (void)n;
  ms(80);
  return 0;
}
static void requeue(void) {
  pthread_t th[3];
  for (int i = 0; i < 3; i++) pthread_create(&th[i], 0, rq_waiter, 0);
  queued_on(&rcond, 3);
  // broadcast with the mutex held: all three moved to wait for it, handed it one by one
  raw_lock(&rmutex);
  uint32_t seq = __atomic_add_fetch(&rcond, 1, __ATOMIC_SEQ_CST);
  long moved = fx(&rcond, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, (const struct timespec *)(uintptr_t)INT_MAX, &rmutex, seq);
  uint32_t word = __atomic_load_n(&rmutex, __ATOMIC_SEQ_CST);
  raw_unlock(&rmutex);
  for (int i = 0; i < 3; i++) pthread_join(th[i], 0);
  int done = rdone, got = rgot;
  // a signal with the mutex free: the first waiter given it there and then
  rdone = rgot = 0;
  pthread_create(&th[0], 0, rq_waiter, 0);
  queued_on(&rcond, 1);
  seq = __atomic_add_fetch(&rcond, 1, __ATOMIC_SEQ_CST);
  long sig = fx(&rcond, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, 0, &rmutex, seq);
  pthread_join(th[0], 0);
  // the wrong value, a wake count not 1, the same futex twice
  long bad = err(fx(&rcond, FUTEX_CMP_REQUEUE_PI_PRIVATE, 1, 0, &rmutex, seq + 1));
  long nw = err(fx(&rcond, FUTEX_CMP_REQUEUE_PI_PRIVATE, 2, 0, &rmutex, seq));
  long same = err(fx(&rcond, FUTEX_WAIT_REQUEUE_PI_PRIVATE, seq, NULL, &rcond, 0));
  printf("requeue moved=%ld waiters=%d done=%d owned=%d signal=%ld got=%d badval=%ld nwake=%ld same=%ld\n", moved,
         !!(word & FUTEX_WAITERS), done, got, sig, rgot, bad, nw, same);
}
static void *rq_plain(void *x) {
  uint32_t seq = __atomic_load_n(&rcond, __ATOMIC_SEQ_CST);
  struct timespec ts;
  at(CLOCK_MONOTONIC, 1000, &ts);  // (long enough for the calls on it to come first on a loaded machine)
  long r = fx(&rcond, FUTEX_WAIT_REQUEUE_PI_PRIVATE, seq, &ts, &rmutex, 0);
  return (void *)(intptr_t)err(r);
}
static void *lock_unlock_rmutex(void *x) { raw_lock(&rmutex); raw_unlock(&rmutex); return x; }
// a WAIT_REQUEUE_PI waiter is CMP_REQUEUE_PI's alone: FUTEX_WAKE and a plain requeue leave it (EINVAL), its
// timeout ends it; FUTEX_WAKE of a PI futex with a waiter, EINVAL too
static void requeue_others(void) {
  pthread_t th;
  void *r;
  pthread_create(&th, 0, rq_plain, 0);
  queued_on(&rcond, 1);
  long plain = err(fx(&rcond, FUTEX_CMP_REQUEUE_PRIVATE, 0, (const struct timespec *)1, &rmutex, rcond));
  long wake = err(fx(&rcond, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0));
  pthread_join(th, &r);
  raw_lock(&rmutex);
  pthread_create(&th, 0, lock_unlock_rmutex, 0);
  wait_for_pi_waiter(&rmutex);
  long piwake = err(fx(&rmutex, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0));
  raw_unlock(&rmutex);
  pthread_join(th, 0);
  printf("requeueothers plainrequeue=%ld wake=%ld waiter=%d piwake=%ld\n", plain, wake, (int)(intptr_t)r, piwake);
}

// ---- errors
static uint32_t m1, m2;
static _Atomic uint32_t live_tid;
static _Atomic int stage;
static void *sleeper(void *x) { live_tid = gettid_(); while (stage < 9) ms(1); return x; }
static void *cycle_a(void *x) {
  raw_lock(&m1);
  int e = err(raw_lock(&m2));  // waits for B, which holds m2
  if (!e) raw_unlock(&m2);
  raw_unlock(&m1);
  return (void *)(intptr_t)e;
}
static void *ended(void *x) { return (void *)(uintptr_t)gettid_(); }
static void errors(void) {
  uint32_t w = gettid_();
  long self = err(fx(&w, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0));
  long tself = err(fx(&w, FUTEX_TRYLOCK_PI_PRIVATE, 0, NULL, NULL, 0));
  // a cycle: A holds m1 and waits for m2, which this thread holds; this thread asks for m1
  pthread_t a, s;
  raw_lock(&m2);
  pthread_create(&a, 0, cycle_a, 0);
  wait_for_pi_waiter(&m2);  // this thread must close the cycle to get EDEADLK
  long cyc = err(raw_lock(&m1));
  raw_unlock(&m2);
  void *ar;
  pthread_join(a, &ar);
  // no such tid, and the tid of a thread that has ended (no robust list: the word stays its)
  uint32_t none = 0x3ffffff0;
  long esrch = err(fx(&none, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0));
  long tesrch = err(fx(&none, FUTEX_TRYLOCK_PI_PRIVATE, 0, NULL, NULL, 0));
  pthread_t e;
  void *etid;
  pthread_create(&e, 0, ended, 0);
  pthread_join(e, &etid);
  uint32_t gone = (uint32_t)(uintptr_t)etid;
  long gesrch = err(fx(&gone, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0));
  // owned by a live thread: TRYLOCK_PI's EAGAIN, UNLOCK_PI's EPERM, the timeouts
  pthread_create(&s, 0, sleeper, 0);
  while (!live_tid) ms(1);
  uint32_t owned = live_tid;
  long busy = err(fx(&owned, FUTEX_TRYLOCK_PI_PRIVATE, 0, NULL, NULL, 0));
  long eperm = err(fx(&owned, FUTEX_UNLOCK_PI_PRIVATE, 0, NULL, NULL, 0));
  struct timespec ts, t0;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  at(CLOCK_REALTIME, 50, &ts);
  long to = err(fx(&owned, FUTEX_LOCK_PI_PRIVATE, 0, &ts, NULL, 0));
  long to_ms = elapsed_ms(&t0);
  clock_gettime(CLOCK_MONOTONIC, &t0);
  at(CLOCK_MONOTONIC, 50, &ts);
  long to2 = err(fx(&owned, FUTEX_LOCK_PI2_PRIVATE, 0, &ts, NULL, 0));
  long to2_ms = elapsed_ms(&t0);
  at(CLOCK_REALTIME, 50, &ts);
  long to2rt = err(fx(&owned, FUTEX_LOCK_PI2_PRIVATE | FUTEX_CLOCK_REALTIME, 0, &ts, NULL, 0));
  long rt = err(fx(&owned, FUTEX_LOCK_PI_PRIVATE | FUTEX_CLOCK_REALTIME, 0, &ts, NULL, 0));
  ts.tv_nsec = 1000000000L;
  long inval = err(fx(&owned, FUTEX_LOCK_PI_PRIVATE, 0, &ts, NULL, 0));
  stage = 9;
  pthread_join(s, 0);
  printf("errors self=%ld tryself=%ld cycle=%ld cyclewaiter=%d esrch=%ld tryesrch=%ld ended=%ld busy=%ld eperm=%ld\n", self, tself, cyc,
         (int)(intptr_t)ar, esrch, tesrch, gesrch, busy, eperm);
  printf("timeouts lock=%ld,%d lock2=%ld,%d lock2rt=%ld clockrt=%ld inval=%ld\n", to, to_ms >= 40, to2, to2_ms >= 40, to2rt, rt, inval);
}

// ---- a signal while waiting: the handler runs, the lock is waited for on and taken
static uint32_t sm;
static int handled;
static void on_usr1(int s) { (void)s; handled++; }
static void *sig_waiter(void *x) {
  long r = fx(&sm, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
  int e = err(r), mine = (sm & FUTEX_TID_MASK) == gettid_();
  if (!r) raw_unlock(&sm);
  return (void *)(intptr_t)(e * 10 + mine);
}
static void signal_while_waiting(void) {
  struct sigaction sa = {0};
  sa.sa_handler = on_usr1;  // no SA_RESTART
  sigaction(SIGUSR1, &sa, 0);
  raw_lock(&sm);
  pthread_t th;
  pthread_create(&th, 0, sig_waiter, 0);
  wait_for_pi_waiter(&sm);
  pthread_kill(th, SIGUSR1);
  ms(50);
  raw_unlock(&sm);
  void *r;
  pthread_join(th, &r);
  printf("signal handled=%d errno=%d owned=%d\n", handled, (int)(intptr_t)r / 10, (int)(intptr_t)r % 10);
}

// ---- a non-robust PI lock's owner ends with a waiter queued: the waiter has it, OWNER_DIED set (as Linux's
// fixup_pi_state_owner marks a lock whose owner is gone)
static uint32_t hm;
static void *hold_raw(void *x) { raw_lock(&hm); stage = 20; wait_for_pi_waiter(&hm); return x; }
static void *heir(void *x) {
  long r = fx(&hm, FUTEX_LOCK_PI_PRIVATE, 0, NULL, NULL, 0);
  uint32_t v = __atomic_load_n(&hm, __ATOMIC_SEQ_CST);
  int mine = (v & FUTEX_TID_MASK) == gettid_(), died = !!(v & FUTEX_OWNER_DIED);
  if (!r) raw_unlock(&hm);
  return (void *)(intptr_t)(err(r) * 100 + mine * 10 + died);
}
static void owner_ends(void) {
  pthread_t o, h;
  pthread_create(&o, 0, hold_raw, 0);
  while (stage != 20) ms(1);
  pthread_create(&h, 0, heir, 0);
  void *r;
  pthread_join(o, 0);
  pthread_join(h, &r);
  int v = (int)(intptr_t)r;
  printf("ownerends errno=%d owned=%d died=%d word=%x\n", v / 100, v / 10 % 10, v % 10, hm);
}

int main(void) {
  setvbuf(stdout, 0, _IONBF, 0);
  contend();
  owner_dies();
  process_dies();
  condvar();
  requeue();
  requeue_others();
  errors();
  signal_while_waiting();
  owner_ends();
  return 0;
}

// Threads: each NT thread a task of its own (a host thread, and a FEX thread on the process's address space),
// as zake makes them. One lock, nt_big, is held through every system call: the NT state (the handles, the
// registry's overlay, the sockets) is the process's, as it was with one thread. A call that waits gives the
// lock up while it waits, saying what for (nt_nap_on's keys: an event, a completion port, itself), and a change
// wakes the threads that wait for it (nt_wake_for, nt_signaled), who look again; one of the few that anyone may
// be waiting for (a thread's or a process's end) wakes them all (nt_wake).
#include "nt.h"
#include <poll.h>

#define NT_PROCESS ((uint64_t)-1)
uint64_t nt_teb(uint64_t stack_base, uint64_t stack_limit, uint64_t tid);

pthread_mutex_t nt_big = PTHREAD_MUTEX_INITIALIZER;
#define threads (self->nt->threads)
#define nthreads (self->nt->nthreads)
static int running_threads;  // the NT threads running in the engine, every process's

uint64_t nt_new_id(void) {
  static uint64_t next = 0x2000;
  return next += 4;
}

int nt_engine_others(void) { return running_threads > 1; }

// the waiting threads, the latest first. One that says nothing of what it waits for (n 0) is woken by any change
typedef struct waiter {
  pthread_cond_t cond;
  struct waiter *next;
  const void *const *keys;
  int n, woken, poll;  // (poll: to look at its process's wait packets and worker factories as it wakes)
  struct nt_task *nt;
} waiter;
static waiter *waiters;

static void wake(waiter *w) {
  if (w->woken) return;
  w->woken = 1;
  pthread_cond_signal(&w->cond);
}

static int waits_for(const waiter *w, const void *key) {
  for (int i = 0; i < w->n; i++) if (w->keys[i] == key) return 1;
  return 0;
}

void nt_wake(void) {
  for (waiter *w = waiters; w; w = w->next) wake(w);
}

// a change of key's: those who wait for it
void nt_wake_for(const void *key) {
  for (waiter *w = waiters; w; w = w->next) if (!w->n || waits_for(w, key)) wake(w);
}

// one of those who wait for key, not woken yet (what came is for one thread: a packet, a worker's release): 0 when
// there is none
int nt_wake_one(const void *key) {
  for (waiter *w = waiters; w; w = w->next) if (!w->woken && waits_for(w, key)) { wake(w); return 1; }
  return 0;
}

// a waiting thread of the process's, any, made to look at its wait packets and worker factories (nt_poll_own)
void nt_wake_own(const struct nt_task *nt) {
  for (waiter *w = waiters; w; w = w->next) if (w->nt == nt && w->poll) return;
  for (waiter *w = waiters; w; w = w->next) if (w->nt == nt && !w->woken) { w->poll = 1; wake(w); return; }
}

void nt_unlock(void) { pthread_mutex_unlock(&nt_big); }
void nt_lock(void) { pthread_mutex_lock(&nt_big); }

// a wait of up to ms (-1: till a change) for a change of one of the n keys (0: any), the lock given up meanwhile. (A
// change no one wakes for, a socket's say, is looked for again after a second at most.) A vCPU given up meanwhile is
// taken again only as the thread goes back to its code (nt_go_on): a woken waiter looks again, and may wait on
void nt_nap_on(int ms, int n, const void *const *keys) {
  static __thread waiter me = {.cond = PTHREAD_COND_INITIALIZER};
  me.keys = keys, me.n = n, me.woken = me.poll = 0, me.nt = self ? self->nt : NULL;
  me.next = waiters;
  waiters = &me;
  // the process's wait packets and worker factories, while its thread waits (none for a host thread of the engine's
  // own, nt/exec.c's). It is among the waiters by now: a packet posted here may be for it
  int most = self && self->nt ? nt_poll_own() : 1000;
  if (ms < 0 || ms > most) ms = most;
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += ms / 1000;
  ts.tv_nsec += (long)(ms % 1000) * 1000000L;
  if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
  if (self) park_keep(self);
  while (!me.woken && pthread_cond_timedwait(&me.cond, &nt_big, &ts) != ETIMEDOUT) {}
  for (waiter **w = &waiters; *w; w = &(*w)->next) if (*w == &me) { *w = me.next; break; }
  if (me.poll) nt_poll_own();
}
void nt_nap(int ms) { nt_nap_on(ms, 0, NULL); }

// A waiting thread gives its vCPU back when they run short (park_keep), as the Linux side's waits do: a VM
// has 60, and a container's processes, all in one engine, have more threads than that, most of them waiting.
void nt_unlock_rest(void) {
  nt_unlock();
  if (self) park_keep(self);
}

// (without nt_big, which a vCPU may be waited for under) the thread goes back to its code: with a vCPU
void nt_go_on(vtask_t *t) {
  if (!t->has_vcpu) unpark(t);
}

// a wait for a descriptor to be ready for what is asked (POLLIN, POLLOUT), the lock given up meanwhile, up to ms
// (-1: as long as it takes): its revents, 0 at the time, -1 on an error or as the thread ends. What the process is
// to do while it waits is done, as in nt_nap (a console control event given: a kick ends the poll)
int nt_wait_fd(int fd, short what, int ms) {
  struct pollfd p = {fd, what, 0};
  uint64_t end = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
  for (;;) {
    if (ms && self && self->nt) nt_poll_own();
    if (self && self->dead) { errno = EINTR; return -1; }
    uint64_t now = nt_now_ms();
    int left = ms < 0 || (end > now && end - now > 1000) ? 1000 : end > now ? (int)(end - now) : 0;
    if (ms) nt_unlock_rest();
    int r = poll(&p, 1, left), e = errno;
    if (ms) nt_lock();
    errno = e;
    if (r > 0) return p.revents;
    if (r < 0 && e != EINTR) return -1;
    if (ms >= 0 && nt_now_ms() >= end) return 0;
  }
}

// milliseconds of an NT timeout (100 ns units: negative, from now; positive, a system time; NULL, none): -1
// for none
int64_t nt_timeout_ms(uint64_t timeout) {
  if (!timeout) return -1;
  int64_t t = (int64_t)nt_u64(timeout);
  if (t == INT64_MIN) return -1;  // (INFINITE, as SleepEx gives it)
  int64_t rel = t <= 0 ? -t : t - (int64_t)nt_system_time();
  return rel <= 0 ? 0 : rel / 10000;
}
uint64_t nt_now_ms(void) { return nt_interrupt_time() / 10000; }

static void add(nt_thread *th) {
  if (!threads && !(threads = calloc(1024, sizeof *threads))) return;
  running_threads++;
  for (int k = 0; k < nthreads; k++)
    if (threads[k]->done && !threads[k]->refs) { free(threads[k]->name); free(threads[k]); threads[k] = th; return; }
  if (nthreads < 1024) threads[nthreads++] = th;
}

// the calling thread's record (the first thread's made when it is first asked for)
nt_thread *nt_me(void) {
  if (!self->ntt) {
    nt_thread *th = calloc(1, sizeof *th);
    th->tid = self->nt->tid;
    th->pid = self->nt->pid;
    th->teb = self->nt->teb;
    th->t = self;
    th->running = th->first = 1;
    th->refs = 1;  // (the process's own: never reused)
    add(th);
    self->ntt = th;
  }
  return self->ntt;
}

// the threads running besides the caller
int nt_others(void) {
  nt_thread *me = nt_me();
  int n = 0;
  for (int k = 0; k < nthreads; k++) n += threads[k] != me && threads[k]->running;
  return n;
}

nt_thread *nt_thread_of(uint64_t tid) {
  for (int k = 0; k < nthreads; k++) if (threads[k]->tid == tid && !threads[k]->done) return threads[k];
  return NULL;
}

static void go(nt_thread *th) {
  th->suspended = 0;
  th->running = 1;
  if (task_start(th->t)) {
    fprintf(stderr, "dockless: no thread for a Windows program: %s\n", strerror(errno));
    th->running = 0; th->done = 1; th->status = 0xc000009au; running_threads--; nt_wake();
  }
}

// a thread's task ended (its own call, or stopped with its process): no longer running
void nt_thread_ended(vtask_t *t) {
  nt_lock();
  nt_thread *th = t->ntt;
  if (th && th->t == t) {
    if (!th->done) running_threads--;
    th->running = 0;
    th->done = 1;
    th->t = NULL;
    nt_wake();
  }
  nt_unlock();
}

// NtCreateThreadEx(h out, access, attributes, process, start, argument, flags (1 suspended, 2 no thread
// attach, 0x10 a loader worker, 0x20 no loader initialization), zero bits, stack size, maximum stack size,
// attribute list)
// a thread of this process starting at start (its argument param), its stack the larger of reserve and commit
// (1 MB at least); flags NtCreateThreadEx's. Started unless flags ask for it suspended; NULL if memory is short
nt_thread *nt_new_thread(uint64_t start, uint64_t param, uint64_t flags, uint64_t reserve, uint64_t commit) {
  struct nt_task *nt = self->nt;
  nt_me();
  uint64_t size = commit > reserve ? commit : reserve;
  if (size < (1u << 20)) size = 1u << 20;
  size = (size + 0xffff) & ~0xffffull;
  uint64_t limit = nt_alloc(0, size, 4, NT_PRIVATE);
  if (!limit) return NULL;
  nt_thread *th = calloc(1, sizeof *th);
  th->tid = nt_new_id();
  th->pid = nt->pid;
  th->teb = nt_teb(limit + size, limit, th->tid);
  if (!th->teb) { free(th); nt_release(limit); return NULL; }
  uint16_t same = 0;  // SameTebFlags, which the loader reads before it starts the thread
  user_read(self->mm, th->teb + 0x17ee, &same, 2);
  if (flags & 2) same |= 1 << 3;      // SkipThreadAttach
  if (flags & 0x10) same |= 1 << 13;  // LoaderWorker
  if (flags & 0x20) same |= 1 << 14;  // SkipLoaderInit
  nt_put16(th->teb + 0x17ee, same);
  th->start = start;
  regs_t *r = calloc(1, sizeof *r);
  pthread_mutex_lock(&proc_lock);
  vtask_t *t = task_new(self->proc, self->mm, r);
  pthread_mutex_unlock(&proc_lock);
  t->tid = (int)th->tid;
  t->nt = nt;
  t->ntt = th;
  x86_start(t, r, self, 0, 0, 0);  // (r: the dispatcher's entry, for its vCPU)
  nt_thread_regs(t->fex, limit + size, start, param, th->teb);
  th->t = t;
  add(th);
  NT_LOG("thread %#llx starts at %#llx%s, stack %#llx + %#llx (asked %#llx, %#llx)\n", th->tid, start, flags & 1 ? " (suspended)" : "",
         (unsigned long long)limit, (unsigned long long)size, (unsigned long long)reserve, (unsigned long long)commit);
  if (flags & 1) th->suspended = 1;
  else go(th);
  return th;
}

uint32_t nt_create_thread(uint64_t *a) {
  struct nt_task *nt = self->nt;
  if (a[3] != NT_PROCESS) return 0xc00000bbu;  // (in another process: not here)
  nt_thread *th = nt_new_thread(a[4], a[5], a[6], a[8], a[9]);
  if (!th) return NT_NOMEM;
  th->refs = 1;
  uint64_t h = nt_new(NT_OBJ, "Thread", -1);
  if (h) nt_get(h)->thread = th;
  nt_put64(a[0], h);
  // the attribute list (its size, then {attribute, size, value, returned size} each): the client id and the
  // TEB, if asked for
  if (a[10]) {
    uint64_t total = nt_u64(a[10]);
    for (uint64_t e = a[10] + 8; e + 32 <= a[10] + total; e += 32) {
      uint64_t id = nt_u64(e), p = nt_u64(e + 16);
      if (id == 0x10003 && p) { nt_put64(p, nt->pid); nt_put64(p + 8, th->tid); }  // PS_ATTRIBUTE_CLIENT_ID
      else if (id == 0x10004 && p) nt_put64(p, th->teb);                            // PS_ATTRIBUTE_TEB_ADDRESS
    }
  }
  return 0;
}

// NtResumeThread on a thread of this process: started if it was made suspended, else its suspension count
// taken down (the count before out)
uint32_t nt_resume_thread(nt_thread *th, uint64_t count) {
  if (th->first && th->suspended) {  // (a process's first thread, made suspended: its loader goes on)
    nt_put32(count, 1);
    th->suspended = 0;
    nt_wake();
    return 0;
  }
  if (th->suspend) {
    nt_put32(count, (uint32_t)th->suspend);
    if (!--th->suspend) nt_wake();
    return 0;
  }
  nt_put32(count, th->suspended ? 1 : 0);
  if (th->suspended && th->t) go(th);
  return 0;
}

// NtSuspendThread (the count before out). The thread stops where its state is whole: at the next block FEX
// dispatches (asked for with a kick), or, in a system call, there (the call ends when it is resumed). The
// caller waits for that, as it may ask for the thread's context next. Itself: at the end of this call
uint32_t nt_suspend_thread(nt_thread *th, uint64_t count) {
  if (th->done || !th->t) return 0xc000004bu;  // STATUS_THREAD_IS_TERMINATING
  if (count) nt_put32(count, (uint32_t)(th->suspend + th->suspended));
  th->suspend++;
  if (th == nt_me() || th->suspended) return 0;
  while (th->suspend && !th->parked && !th->in_call && !th->done && th->t && !th->t->dead && !self->dead) {
    kick(th->t);
    nt_nap(1);
  }
  return 0;
}

// a thread stopped (in its system call, nt_big held, or between blocks): as long as it is suspended
void nt_park_locked(vtask_t *t) {
  nt_thread *th = t->ntt;
  if (!th) return;
  while (th->suspend && !t->dead) {
    th->parked = 1;
    nt_wake();
    nt_nap(-1);
  }
  th->parked = 0;
}

void nt_park(vtask_t *t) {
  nt_lock();
  nt_park_locked(t);
  nt_unlock();
}

// the thread's CONTEXT (NtGetContextThread, NtSetContextThread): what its ContextFlags ask for (CONTROL 1,
// INTEGER 2, SEGMENTS 4, FLOATING_POINT 8). Another thread's only while it is stopped
uint32_t nt_thread_context(nt_thread *th, uint64_t ctx, int set) {
  if (!th->t || !th->t->fex || th->done) return 0xc000004bu;
  if (th != nt_me() && !th->parked && !th->in_call && !th->suspended) return 0xc0000001u;  // (not stopped)
  uint8_t c[0x4d0];
  if (user_read(self->mm, ctx, c, sizeof c)) return NT_FAULT;
  uint32_t flags;
  memcpy(&flags, c + 0x30, 4);
  uint64_t r[17];
  uint8_t fx[512];
  uint32_t eflags = fex_state64(th->t->fex, r, fx);
  if (set) {
    if (flags & 1) { memcpy(&r[4], c + 0x98, 8); memcpy(&r[16], c + 0xf8, 8); memcpy(&eflags, c + 0x44, 4); }
    if (flags & 2)
      for (int i = 0; i < 16; i++) if (i != 4) memcpy(&r[i], c + 0x78 + 8 * i, 8);
    if (flags & 8) memcpy(fx, c + 0x100, sizeof fx);
    fex_resume64(th->t->fex, r, eflags, fx);
    return 0;
  }
  if (flags & 1) {
    uint16_t cs = 0x33, ss = 0x2b;
    memcpy(c + 0x38, &cs, 2), memcpy(c + 0x42, &ss, 2);
    memcpy(c + 0x44, &eflags, 4);
    memcpy(c + 0x98, &r[4], 8);
    memcpy(c + 0xf8, &r[16], 8);
  }
  if (flags & 2)
    for (int i = 0; i < 16; i++) if (i != 4) memcpy(c + 0x78 + 8 * i, &r[i], 8);
  if (flags & 4) {
    uint16_t segs[4] = {0x2b, 0x2b, 0x53, 0x2b};  // Ds, Es, Fs, Gs
    memcpy(c + 0x3a, segs, sizeof segs);
  }
  if (flags & 8) { memcpy(c + 0x34, fx + 0x18, 4); memcpy(c + 0x100, fx, sizeof fx); }
  return user_write(self->mm, ctx, c, sizeof c) ? NT_FAULT : 0;
}

// the calling thread's end (not the process's last): 1, the task to stop
int nt_thread_exit(uint32_t status) {
  nt_thread *me = nt_me();
  if (me->first) {
    // (the first thread's end ends the engine's process: it waits for the others to end first, or for one to end them)
    while (nt_others() && !self->dead) nt_nap(-1);
    return self->dead;
  }
  me->status = status;
  if (!me->done) running_threads--;
  me->running = 0;
  me->done = 1;
  nt_wake();
  me->t = NULL;
  self->dead = 1;
  return 1;
}

// the other threads made to stop (NtTerminateProcess): each at its next system call, wait or block
void nt_stop_others(void) {
  nt_thread *me = nt_me();
  for (int k = 0; k < nthreads; k++) {
    nt_thread *th = threads[k];
    if (th == me || !th->running || !th->t) continue;
    th->t->dead = 1;
    kick(th->t);  // (one that makes no system call)
  }
  nt_wake();
}

// NtTerminateProcess(NULL): back when they have stopped, as on Windows. One still running could take a lock the
// caller has let go, and end with it: ntdll, finding that as the process ends, ends it with STATUS_THREAD_IS_TERMINATING.
// One in its own code may hold such a lock already, for as long as that code takes to translate (a thread's end, which
// frees its fiber-local storage): it goes on to its next system call, 50 ms at most
void nt_end_others(void) {
  nt_thread *me = nt_me();
  self->nt->ender = me;
  for (uint64_t end = nt_now_ms() + 50; !self->dead && nt_now_ms() < end;) {
    int n = 0;
    for (int k = 0; k < nthreads; k++) {
      nt_thread *th = threads[k];
      if (th == me || !th->running || !th->t) continue;
      if (th->in_call || th->suspend || th->suspended) th->t->dead = 1;
      else th->stopping = 1, n++;
    }
    nt_wake();
    if (!n) break;
    nt_nap(1);
  }
  while (!self->dead) {
    nt_stop_others();
    int n = 0;
    for (int k = 0; k < nthreads; k++) {
      nt_thread *th = threads[k];
      n += th != me && th->running;
    }
    if (!n) return;
    nt_nap(1);
  }
}

// the first thread has ended: another one ending the process (nt_end_others) is let finish, with its status
void nt_await_ender(void) {
  while (self->nt->ender && self->nt->ender != nt_me() && self->nt->ender->running) nt_nap(100);
}

// the process's end while other threads still run: its status given, at once. (A process another made: its
// threads stopped, the caller's end its process's)
void nt_exit_now(uint32_t status) {
  struct nt_task *nt = self->nt;
  if (nt->child) {
    nt->status = status;
    nt_stop_others();
    return;
  }
  fflush(stdout);
  fflush(stderr);
  fex_cache_flush();
  if (vm_stats) fex_print_stats();
  if (nt->status_fd >= 0 && write(nt->status_fd, &status, 4) != 4) {}
  _exit((int)status);
}

// ---- alerts by thread id, what critical sections, SRW locks and WaitOnAddress are built on

// NtWaitForAlertByThreadId(address, timeout): STATUS_ALERTED once alerted, STATUS_TIMEOUT
uint32_t nt_wait_alert(uint64_t timeout) {
  nt_thread *me = nt_me();
  int64_t ms = nt_timeout_ms(timeout);
  uint64_t end = nt_now_ms() + (uint64_t)(ms < 0 ? 0 : ms);
  while (!me->alerted && !self->dead) {
    if (ms >= 0 && nt_now_ms() >= end) return 0x102;
    if (!nt_others() && ms < 0) break;  // (no one to alert it: a spurious wake, which its callers allow)
    nt_nap_on(ms < 0 ? -1 : (int)(end - nt_now_ms()), 1, (const void *[]){me});
  }
  me->alerted = 0;
  return 0x101;
}

// NtAlertThreadByThreadId(tid)
uint32_t nt_alert(uint64_t tid) {
  nt_thread *th = nt_thread_of(tid);
  if (!th) return 0xc000000bu;  // STATUS_INVALID_CID
  th->alerted = 1;
  nt_wake_for(th);
  return 0;
}

// NtSetInformationProcess(ProcessTlsInformation): the loader handing every thread a module's static TLS. The
// header (flags, the operation: 0 replace one index, 1 replace the vector; the count of thread entries, the index
// or the old vector's length), then 24 bytes per thread: its flags (1 when taken), the new data, the old data handed back.
// Each live thread takes the next entry: its TEB's ThreadLocalStoragePointer vector (TEB+0x58) gets the new one
// (the old entries copied in) or the index the new block
uint32_t nt_tls_information(uint64_t buf, uint32_t len) {
  if (len < 16) return 0xc0000004u;
  uint32_t op = nt_u32(buf + 4), count = nt_u32(buf + 8), arg = nt_u32(buf + 12);
  if (op > 1 || len < 16 + 24ull * count) return 0xc000000du;
  nt_me();
  uint32_t i = 0;
  for (int k = 0; k < nthreads && i < count; k++) {
    nt_thread *th = threads[k];
    if (th->done || !th->teb) continue;
    uint64_t e = buf + 16 + 24ull * i++, vec = nt_u64(th->teb + 0x58), fresh = nt_u64(e + 8), old;
    if (op == 1) {
      for (uint32_t j = 0; vec && j < arg; j++) nt_put64(fresh + 8ull * j, nt_u64(vec + 8ull * j));
      nt_put64(th->teb + 0x58, fresh);
      old = vec;
    } else {
      if (!vec) { i--; continue; }
      old = nt_u64(vec + 8ull * arg);
      nt_put64(vec + 8ull * arg, fresh);
    }
    NT_LOG("  TLS %s for thread %#llx: %#llx (was %#llx), entry flags %#x\n", op ? "vector" : "index", (unsigned long long)th->tid,
           (unsigned long long)fresh, (unsigned long long)old, nt_u32(e));
    nt_put64(e + 16, old);
    nt_put32(e, 1);  // (taken: an entry left 0 is one the loader frees, and stops handing out TLS)
  }
  return 0;
}

// ---- console control events: what Docker's signals are to a Windows container (docker run's, passed on, and
// docker kill's, on the server's control fd: Linux signal numbers, a line each). SIGINT is Ctrl-C, SIGQUIT
// Ctrl-Break, SIGHUP the console closed and SIGTERM (docker stop's) shutdown. As csrss gives one, each of the
// container's processes on the console (not the services) gets a new thread at kernelbase's CtrlRoutine, which
// calls the handlers the process set, or ends it (STATUS_CONTROL_C_EXIT) if none takes it
static int ctrl_count, ctrl_event;
static struct nt_task *first_nt;  // the container's first process's (not among nt/process.c's)

static void *control_reader(void *arg) {
  int fd = (int)(intptr_t)arg;
  char b[256], line[32];
  size_t n = 0;
  for (;;) {
    ssize_t k = read(fd, b, sizeof b);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) break;
    for (ssize_t i = 0; i < k; i++) {
      if (b[i] != '\n') { if (n + 1 < sizeof line) line[n++] = b[i]; continue; }
      line[n] = 0;
      n = 0;
      int sig = atoi(line), ev = sig == 2 ? 0 : sig == 3 ? 1 : sig == 1 ? 2 : sig == 15 ? 6 : -1;
      if (ev < 0) continue;  // (SIGKILL: the server ends the engine itself)
      nt_lock();
      ctrl_event = ev;
      ctrl_count++;
      nt_wake();
      // and a thread of each process kicked out of its code, for one that makes no system call (a loop)
      nt_kick_each(first_nt);
      nt_unlock();
    }
  }
  close(fd);
  return NULL;
}

void nt_control_start(void) {
  if (dkl_control_fd < 0) return;
  first_nt = self->nt;
  fcntl(dkl_control_fd, F_SETFD, FD_CLOEXEC);
  pthread_t t;
  if (!pthread_create(&t, NULL, control_reader, (void *)(intptr_t)dkl_control_fd)) pthread_detach(t);
}

int nt_control_due(vtask_t *t) { return t->nt && t->nt->ctrl_seen != __atomic_load_n(&ctrl_count, __ATOMIC_RELAXED); }

// (in a thread of the process, nt_big held) the event not yet given it, given
void nt_control_give(void) {
  struct nt_task *nt = self->nt;
  if (nt->ctrl_seen == ctrl_count) return;
  nt->ctrl_seen = ctrl_count;  // (one before its kernelbase was there, or a service's: not for it)
  if (nt->system || !nt->ctrl_routine) return;
  nt_new_thread(nt->ctrl_routine, (uint64_t)ctrl_event, 0, 0, 0);
  NT_LOG("  [%llx] console control event %d\n", (unsigned long long)nt->pid, ctrl_event);
}

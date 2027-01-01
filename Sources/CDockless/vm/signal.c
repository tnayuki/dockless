// Signals (frames, masks, delivery between exceptions) and interval/POSIX timers on dispatch timers.
#include "vm.h"

static int default_ignored(int sig);
static int sfd_wants(proc_t *p, int sig);
static void vtimer_fire(void *arg);

static int default_ignored(int sig) { return sig == 17 || sig == 18 || sig == 23 || sig == 28; }

static uint64_t pending_now(vtask_t *t) { return (t->pending | t->proc->pending) & ~(t->blocked & ~UNBLOCKABLE); }
// what interrupts a task's wait: a signal it can take, or its process being stopped while the task
// still runs (the bit of signal 64 stands for that; deliver() looks at the signals themselves)
// still, not one ignored now (kept as another thread blocks it): deliver() drops it on the way, as Linux's
// get_signal does, and an interrupted wait goes on
uint64_t sig_unignored(proc_t *p, uint64_t d) {
  for (uint64_t r = d; r; r &= r - 1) {
    int sig = __builtin_ctzll(r) + 1;
    if (dropped(p, sig)) d &= ~SIGBIT(sig);
  }
  return d;
}
// those a call's own mask (ppoll's, pselect's, epoll_pwait's) unblocked, ignored: taken and dropped before it
// is put back, as Linux's get_signal takes them on the call's way out (proc_lock held)
void drop_ignored_locked(vtask_t *t) {
  if (t->pt.tracer) return;
  uint64_t d = pending_now(t), keep = sig_unignored(t->proc, d);
  for (uint64_t r = d & ~keep; r; r &= r - 1) {
    int sig = __builtin_ctzll(r) + 1;
    while (pending_now(t) & SIGBIT(sig)) sig_take_locked(t, sig);
  }
}
// (a traced one's ignored signals are its tracer's to see: kept; one stopped for its tracer waits for that alone)
uint64_t deliverable(vtask_t *t) {
  if (t->pt.stopped) return 0;
  uint64_t d = pending_now(t);
  if (!t->pt.tracer) d = sig_unignored(t->proc, d);
  return d | ((t->proc->stopped && !t->in_stop && !t->pt.group_seen) || t->pt.trap ? SIGBIT(64) : 0);
}

void wake_waiters(void) {
  gpu_wake();
  pthread_cond_broadcast(&proc_cond);
  for (int b = 0; b < FBUCKETS; b++) { pthread_mutex_lock(&fq[b].lock); for (fwaiter_t *w = fq[b].head; w; w = w->next) fwaiter_kick(w); pthread_mutex_unlock(&fq[b].lock); }
  futex_pi_kick();
  reclock_wake();
  ipc_wake();
  aio_wake();
}

// A SIGEMT interrupts the host call a task waits in (it returns EINTR), but one that lands before the
// task enters its call is lost, and host waits differ too much (pselect's poll, an eventfd's loop, a
// FIFO's open) to close that window at each. So while a signal stays undelivered (or the task is to
// die) it is sent again: one chain per task, every 2 ms, then less often, ending once the task has
// taken it. The task is looked up by tid and serial each time: by then it may be gone, and its tid
// another's.
static void rekick(int tid, uint64_t serial, int round) {
  pthread_mutex_lock(&proc_lock);
  vtask_t *t = NULL;
  for (int i = 0; i < MAXPROC && !t; i++)
    if (procs[i]) for (vtask_t *o = procs[i]->tasks; o; o = o->next) if (o->tid == tid && o->serial == serial) { t = o; break; }
  int again = t && t->host && (t->dead || deliverable(t));
  if (again) {
    if (t->has_vcpu) vcpu_kick(&t->vcpu);  // (back in the guest: the exit delivers it)
    pthread_kill(t->host, SIGEMT);
  }
  else if (t) __atomic_store_n(&t->rekicking, 0, __ATOMIC_SEQ_CST);
  pthread_mutex_unlock(&proc_lock);
  if (again) {
    int64_t ms = round < 10 ? 2 : round < 30 ? 20 : 100;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, ms * 1000000), dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{ rekick(tid, serial, round + 1); });
  }
}
// proc_lock held; the signal (or dead) is already set
void kick(vtask_t *t) {
  cpu_gate_look();
  if (t->dead || t->proc->stopped) gpu_wake();
  if (t->host && !pthread_equal(t->host, pthread_self())) {
    if (t->has_vcpu) vcpu_kick(&t->vcpu);
    pthread_kill(t->host, SIGEMT);  // a host system call returns EINTR
    if (!__atomic_exchange_n(&t->rekicking, 1, __ATOMIC_SEQ_CST)) {
      int tid = t->tid;
      uint64_t serial = t->serial;
      dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * 1000000), dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{ rekick(tid, serial, 0); });
    }
  }
}

// a process group none of whose members has a parent in another group of the same session: a stop
// from the terminal would leave it stopped with nobody to continue it, so Linux drops those (proc_lock held)
int pgrp_orphaned(int pgid) {
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (q && !q->zombie && q->pgid == pgid && q->parent && !q->parent->zombie && q->parent->pgid != pgid && q->parent->sid == q->sid) return 0;
  }
  return 1;
}
// the parent hears of a stop or a continue by SIGCHLD, unless it asked not to (SA_NOCLDSTOP)
static void tell_parent(proc_t *p) {
  if (p->stopped && pt_by_parent_locked(p)) return;  // (its tracer: told by each thread's own stop)
  struct sinfo si = {p->stopped ? 5 : 6, guest_pid_local_locked(p->parent, p->pid), (int32_t)p->ids.r_uid, p->stopped ? p->stop_sig : 18, 0};  // CLD_STOPPED, CLD_CONTINUED
  if (p->parent && !p->parent->zombie && !(p->parent->act[17].flags & 1)) signal_proc_from(p->parent, 17, &si);
  pthread_cond_broadcast(&proc_cond);
}
// a SIGCONT continues a stopped process however it is handled, and drops pending stops; a stop drops a
// pending SIGCONT (proc_lock held)
static void job_control(proc_t *p, int sig) {
  if (sig == 18) {
    p->pending &= ~STOPSIGS; p->guest_sent &= ~STOPSIGS;  // (the mark goes with what was pending: vm/process.c)
    for (vtask_t *t = p->tasks; t; t = t->next) { t->pending &= ~STOPSIGS; t->guest_sent &= ~STOPSIGS; }
    if (p->stopped) { p->stopped = 0; p->wait_event = 2; tell_parent(p); }
    pt_job_locked(p, 1);
  } else if (STOPSIGS & SIGBIT(sig)) {
    p->pending &= ~SIGBIT(18); p->guest_sent &= ~SIGBIT(18);
    for (vtask_t *t = p->tasks; t; t = t->next) { t->pending &= ~SIGBIT(18); t->guest_sent &= ~SIGBIT(18); }
  }
}
// the task's process is stopped: wait until it is continued, killed or ended; 1 when the task is to end
int stop_wait(vtask_t *t) {
again:
  while (t->pt.tracer && pt_stop_wait(t)) {}
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  int through = t->pt.tracer && (t->pt.group_seen || ((t->pending | p->pending) & SIGBIT(9)));  // (let go on, or killed)
  if (!p->stopped || t->dead || through) { int d = t->dead; pthread_mutex_unlock(&proc_lock); return d; }
  if (t->pt.tracer) { pthread_mutex_unlock(&proc_lock); goto again; }  // (attached just now)
  t->in_stop = 1;
  pthread_mutex_unlock(&proc_lock);
  park(t);
  pthread_mutex_lock(&proc_lock);
  while (p->stopped && !t->dead && !t->pt.tracer && !((t->pending | p->pending) & SIGBIT(9))) pthread_cond_wait(&proc_cond, &proc_lock);
  t->in_stop = 0;
  int d = t->dead, traced = t->pt.tracer != NULL;
  pthread_mutex_unlock(&proc_lock);
  unpark(t);
  if (traced && !d) goto again;  // (attached meanwhile: stopped for its tracer now)
  return d;
}

// proc_lock held
static int sfd_wants(proc_t *p, int sig) {
  int hit = 0;
  for (int i = 0; i < MAXSFD; i++)
    if (vsfds[i].used && vsfds[i].p == p && (vsfds[i].mask & SIGBIT(sig))) { char b = 1; if (write(vsfds[i].wfd, &b, 1)) {} hit = 1; }
  return hit;
}
int dropped(proc_t *p, int sig) {
  uint64_t h = p->act[sig].handler;
  return h == 1 || (h == 0 && default_ignored(sig));
}
// one the thread it is sent to blocks is kept, ignored or not, as Linux's sig_ignored keeps it (its handler may
// change before it is unblocked; sigtimedwait, signalfd's read take it): a process's, its first thread's (the
// task Linux's kill and a child's end send it to), the one it had if that thread has ended
static int blocked_at(proc_t *p, vtask_t *t, int sig) {
  if (!t) {
    if (p->leader_gone) return (p->leader_blocked & SIGBIT(sig)) != 0;
    t = p->tasks;
    for (vtask_t *o = p->tasks; o; o = o->next) if (o->tid == p->pid) t = o;
  }
  return t && (t->blocked & SIGBIT(sig));
}
// a signal sent while one of it is pending: a standard one's first kept (Linux coalesces them), a real-time one's
// queued after it (up to 1024 of it, as many as Linux's RLIMIT_SIGPENDING would let one sender queue here)
static void si_keep(struct sinfo *at, struct rtq *q, uint64_t pending, int sig, const struct sinfo *si) {
  struct sinfo z = {0};
  if (!(pending & SIGBIT(sig))) { *at = si ? *si : z; return; }
  if (sig < 32) return;
  if (q->n == q->cap) {
    int c = q->cap ? q->cap * 2 : 8;
    struct sinfo *v = c <= 1024 ? realloc(q->v, (size_t)c * sizeof *v) : NULL;
    if (!v) return;
    q->v = v; q->cap = c;
  }
  q->v[q->n++] = si ? *si : z;
}
// a pending signal's siginfo taken: its bit cleared, but for a real-time one with more queued (the next one's then)
static struct sinfo si_take(uint64_t *pending, struct sinfo *at, struct rtq *q, int sig) {
  struct sinfo s = *at;
  if (sig >= 32 && q->n) {
    *at = q->v[0];
    memmove(q->v, q->v + 1, (size_t)(--q->n) * sizeof *q->v);
  } else *pending &= ~SIGBIT(sig);
  // a timer's signal: its overruns as of now, as Linux's dequeue counts them (si_overrun, timer_getoverrun)
  if (s.code == -2 && s.pid >= 0 && s.pid < MAXVTIMERS && vtimers[s.pid].used && vtimers[s.pid].inflight) {
    vtimer_t *v = &vtimers[s.pid];
    v->overrun_last = v->overrun_acc > 0x7fffffff ? 0x7fffffff : (int)v->overrun_acc;  // (DELAYTIMER_MAX)
    v->overrun_acc = 0;
    v->inflight = 0;
    s.uid = v->overrun_last;
  }
  return s;
}
void signal_task_locked(vtask_t *t, int sig) { signal_task_from(t, sig, NULL); }
void signal_proc_locked(proc_t *p, int sig) { signal_proc_from(p, sig, NULL); }
struct sinfo sig_take_locked(vtask_t *t, int sig) {
  proc_t *p = t->proc;
  struct sinfo s;
  int q = sig >= 32 ? sig - 32 : 0;
  if (t->pending & SIGBIT(sig)) { s = si_take(&t->pending, &t->si[sig], &t->rtq[q], sig); if (!(t->pending & SIGBIT(sig))) t->guest_sent &= ~SIGBIT(sig); }
  else { s = si_take(&p->pending, &p->si[sig], &p->rtq[q], sig); if (!(p->pending & SIGBIT(sig))) p->guest_sent &= ~SIGBIT(sig); }  // (its mark with it)
  return s;
}
static int cld(int sig, const struct sinfo *s) { return sig == 17 && s->code >= 1 && s->code <= 6; }
void sig_siginfo(uint8_t *o, int sig, const struct sinfo *s) {
  memset(o, 0, 128);
  memcpy(o, &sig, 4);
  memcpy(o + 8, &s->code, 4);
  memcpy(o + 16, &s->pid, 4);
  memcpy(o + 20, &s->uid, 4);
  if (cld(sig, s)) memcpy(o + 24, &s->status, 4); else memcpy(o + 24, &s->value, 8);
}
void sig_ssi(uint8_t *o, int sig, const struct sinfo *s) {
  memset(o, 0, 128);
  memcpy(o, &sig, 4);
  memcpy(o + 8, &s->code, 4);
  if (s->code == -2) { memcpy(o + 24, &s->pid, 4); memcpy(o + 32, &s->uid, 4); }  // ssi_tid, ssi_overrun
  else { memcpy(o + 12, &s->pid, 4); memcpy(o + 16, &s->uid, 4); }
  if (cld(sig, s)) memcpy(o + 40, &s->status, 4);  // ssi_status
  else { int32_t i = (int32_t)s->value; memcpy(o + 44, &i, 4); memcpy(o + 48, &s->value, 8); }  // ssi_int, ssi_ptr
}
void signal_task_from(vtask_t *t, int sig, const struct sinfo *si) {
  job_control(t->proc, sig);
  if (!sfd_wants(t->proc, sig) && !blocked_at(t->proc, t, sig) && dropped(t->proc, sig) && (!t->pt.tracer || sig == 9)) return;
  si_keep(&t->si[sig], &t->rtq[sig >= 32 ? sig - 32 : 0], t->pending, sig, si);
  t->pending |= SIGBIT(sig);
  if (!(t->blocked & SIGBIT(sig)) || sig == 9) kick(t);  // (one it blocks ends no wait of its: signalfd's and sigtimedwait's see it as woken)
  wake_waiters();
}
void signal_proc_from(proc_t *p, int sig, const struct sinfo *si) {
  if (p->zombie) return;
  job_control(p, sig);
  if (!sfd_wants(p, sig) && dropped(p, sig) && (sig == 9 || !pt_first_traced_locked(p))) {
    // ignored: kept only as the thread it is sent to blocks it and so does every other; one that does not would
    // take it and drop it at once (Linux wakes it for that: get_signal drops it, its wait restarts, no EINTR)
    if (!blocked_at(p, NULL, sig)) return;
    for (vtask_t *t = p->tasks; t; t = t->next) if (!(t->blocked & SIGBIT(sig))) return;
  }
  si_keep(&p->si[sig], &p->rtq[sig >= 32 ? sig - 32 : 0], p->pending, sig, si);
  p->pending |= SIGBIT(sig);
  for (vtask_t *t = p->tasks; t; t = t->next) if (!t->dead && (!(t->blocked & SIGBIT(sig)) || sig == 9)) { kick(t); break; }
  wake_waiters();
}
// t takes the lost signals no more (it blocks them now, or ends): its process's that are pending, which t may have
// been the one woken for, go to another that does not block them, as Linux's retarget_shared_pending (proc_lock held)
void retarget_locked(vtask_t *t, uint64_t lost) {
  for (uint64_t r = t->proc->pending & lost; r; r &= r - 1) {
    uint64_t bit = r & -r;
    for (vtask_t *o = t->proc->tasks; o; o = o->next) if (o != t && !o->dead && !(o->blocked & bit)) { kick(o); break; }
  }
}
void set_blocked_locked(vtask_t *t, uint64_t mask) {
  uint64_t lost = mask & ~t->blocked;
  t->blocked = mask;
  retarget_locked(t, lost);
}

void kick_noop(int sig) { (void)sig; }

// What dockless itself is sent to end it (docker stop's SIGTERM, compose down, ^C without -t) goes to the
// container's first process, as Docker passes it on: the guest decides, and dockless ends when it does
// (SIGKILL still ends dockless at once). With -t, ^C and ^\ are the terminal's (vm/tty.c).
void host_signals(int tty) {
  static const int hs[6] = {SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGINT, SIGQUIT}, ls[6] = {15, 1, 10, 12, 2, 3};
  static dispatch_source_t src[6];
  for (int k = 0; k < 6; k++) {
    if (tty && (hs[k] == SIGINT || hs[k] == SIGQUIT)) continue;
    signal(hs[k], SIG_IGN);  // the source still sees it
    src[k] = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, hs[k], 0, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0));
    int l = ls[k];
    dispatch_source_set_event_handler(src[k], ^{
      pthread_mutex_lock(&proc_lock);
      if (init_proc && !init_proc->zombie) { init_proc->guest_sent &= ~SIGBIT(l); signal_proc_locked(init_proc, l); }  // (the host's: not dropped)
      pthread_mutex_unlock(&proc_lock);
    });
    dispatch_resume(src[k]);
  }
}

// The control fd a server gives the engine (`run --control-fd N`): a Linux signal number per line,
// for the container's first process. It carries any of Linux's 64 signals, the real-time ones too,
// which no Mac signal could. A line "limits" says that the page of --resources has new ones. Its end (the server gone) changes nothing.
int dkl_control_fd = -1;
void control_signal(int sig) {
  if (sig < 1 || sig > 64) return;
  pthread_mutex_lock(&proc_lock);
  if (init_proc && !init_proc->zombie) { init_proc->guest_sent &= ~SIGBIT(sig); signal_proc_locked(init_proc, sig); }  // (the host's: not dropped)
  pthread_mutex_unlock(&proc_lock);
}
void host_control(void) {
  int fd = dkl_control_fd;
  if (fd < 0) return;
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
  fcntl(fd, F_SETFD, FD_CLOEXEC);  // not a guest's: dockless's own exec (a guest exec) must not keep it
  static char line[32];
  static size_t n;
  dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0));
  dispatch_source_set_event_handler(src, ^{
    char b[256];
    ssize_t k = read(fd, b, sizeof b);
    if (k <= 0) {
      if (k == 0 || (errno != EAGAIN && errno != EINTR)) dispatch_source_cancel(src);
      return;
    }
    for (ssize_t i = 0; i < k; i++) {
      if (b[i] == '\n') { line[n] = 0; n = 0; if (!strcmp(line, "limits")) cpu_quota_changed(); else control_signal(atoi(line)); }
      else if (n + 1 < sizeof line) line[n++] = b[i];
    }
  });
  dispatch_source_set_cancel_handler(src, ^{ close(fd); });
  dispatch_resume(src);
}

_Static_assert(__builtin_offsetof(struct sigframe, fault) - 128 == 176, "mcontext offset");
_Static_assert(__builtin_offsetof(struct sigframe, fp) % 16 == 0, "fpsimd alignment");

// t's handler for sig found no room for its frame (the stack not mapped, read-only, wrapped round), as Linux's
// force_sigsegv: the mask as it was, no handler begun, and a SIGSEGV instead (SI_KERNEL), to its handler, whose own
// stack may be a good one; that signal's own frame, and one blocked or ignored, by default, which ends the process (1 then)
static int frame_failed(vtask_t *t, int sig, uint64_t blocked, int in_suspend) {
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  t->blocked = blocked;
  t->in_suspend = in_suspend;
  int ends = sig == 11 || (t->blocked & SIGBIT(11)) || p->act[11].handler <= 1;
  if (ends) {
    p->exiting = 1;
    proc_exit_locked(p, 11);
  } else {
    t->pending |= SIGBIT(11);
    t->fault_sig = 11; t->fault_code = 0x80; t->fault_addr = 0;
  }
  pthread_mutex_unlock(&proc_lock);
  return ends;
}

// run a pending signal's handler (or its default action) before the task goes back to EL0;
// 1 when the task ends, 2 when its process has just stopped (the caller waits, then looks again), 3 when there
// were signals and none ran a handler (an interrupted call is made again)
int deliver(vtask_t *t) {
  int none = 0, restart = 0;
again:
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  uint64_t d = pending_now(t);
  if (t->dead) { pthread_mutex_unlock(&proc_lock); return 1; }
  if (!d) { pthread_mutex_unlock(&proc_lock); return none; }
  if (d & SIGBIT(9)) d = SIGBIT(9);
  // Deliver the fault at the instruction that caused it, before any other handler.
  const uint64_t sync = SIGBIT(11) | SIGBIT(7) | SIGBIT(4) | SIGBIT(5) | SIGBIT(8) | SIGBIT(31);
  if (t->fault_sig && (d & SIGBIT(t->fault_sig))) d = SIGBIT(t->fault_sig);
  else if (d & sync) d &= sync;
  int sig = __builtin_ctzll(d) + 1;
  // pid 1's, from its own processes, as marked where it was pending: dropped if still unhandled (vm/process.c)
  uint64_t *mark = (t->pending & SIGBIT(sig)) ? &t->guest_sent : &p->guest_sent;
  int qi = sig >= 32 ? sig - 32 : 0;
  struct sinfo si = (t->pending & SIGBIT(sig)) ? si_take(&t->pending, &t->si[sig], &t->rtq[qi], sig) : si_take(&p->pending, &p->si[sig], &p->rtq[qi], sig);
  uint64_t handler = p->act[sig].handler, flags = p->act[sig].flags, restorer = p->act[sig].restorer, amask = p->act[sig].mask;
  int guest = (*mark & SIGBIT(sig)) != 0;
  *mark &= ~SIGBIT(sig);
  uint8_t info[128];
  uint64_t fault = 0;
  sig_siginfo(info, sig, &si);  // (who sent it, a timer's, a child's status)
  if (t->fault_sig == sig) {    // si_code, si_addr
    *(int32_t *)(info + 8) = t->fault_code;
    *(uint64_t *)(info + 16) = t->fault_addr;
    if (sig == 31) {  // seccomp's (vm/seccomp.c): si_errno its filter's data, si_syscall, si_arch; no fault address
      *(int32_t *)(info + 4) = t->fault_errno;
      *(int32_t *)(info + 24) = t->fault_sysno;
      *(uint32_t *)(info + 28) = t->fault_arch;
    } else fault = t->fault_addr;
    t->fault_sig = 0;
  }
  if (t->pt.tracer && sig != 9) {  // the tracer's first: another, or none
    pthread_mutex_unlock(&proc_lock);
    int was = sig;
    none = 3;
    if (!(sig = pt_signal(t, was, info))) goto again;
    if (sig != was) { guest = 0; fault = 0; }
    pthread_mutex_lock(&proc_lock);
    if (t->blocked & ~UNBLOCKABLE & SIGBIT(sig)) {  // (one it blocks: kept until it does not)
      struct sinfo k = {0};
      memcpy(&k.code, info + 8, 4); memcpy(&k.pid, info + 16, 4); memcpy(&k.uid, info + 20, 4);
      memcpy(&k.status, info + 24, 4); memcpy(&k.value, info + 24, 8);
      signal_task_from(t, sig, &k);
      pthread_mutex_unlock(&proc_lock);
      goto again;
    }
    handler = p->act[sig].handler; flags = p->act[sig].flags; restorer = p->act[sig].restorer; amask = p->act[sig].mask;
  }
  // dropped: and the next looked at, as Linux's get_signal goes on (one ignored kept while blocked, unblocked with
  // a handled one after it: that one's handler runs now, not at the next exit)
  if (handler == 1 || (handler == 0 && (default_ignored(sig) || guest))) { pthread_mutex_unlock(&proc_lock); none = 3; goto again; }
  if (handler == 0 && (STOPSIGS & SIGBIT(sig))) {  // default: the process stops (not init, nor an orphaned group by a terminal's stop)
    // (init: the container's pid 1; an exec's process, numbered after it, stops as any)
    if (!(p == init_proc && p->pid == 1) && (sig == 19 || !pgrp_orphaned(p->pgid))) {
      p->stopped = 1; p->stop_sig = sig; p->wait_event = !pt_by_parent_locked(p);
      pt_job_locked(p, 0);
      for (vtask_t *o = p->tasks; o; o = o->next) if (o != t) kick(o);
      tell_parent(p);
    }
    pthread_mutex_unlock(&proc_lock);
    return p->stopped ? 2 : 3;
  }
  if (handler == 0) {  // default: the process ends
    if (t->pt.opts) { pthread_mutex_unlock(&proc_lock); pt_event(t, PT_EXIT, (uint64_t)sig); pthread_mutex_lock(&proc_lock); }
    p->exiting = 1;
    proc_exit_locked(p, sig);
    pthread_mutex_unlock(&proc_lock);
    return 1;
  }
  uint64_t old = t->in_suspend ? t->suspend_mask : t->blocked, was = t->blocked;
  int suspended = t->in_suspend;
  t->in_suspend = 0;
  set_blocked_locked(t, old | amask | ((flags & 0x40000000) ? 0 : SIGBIT(sig)));  // SA_NODEFER
  if (flags & 0x80000000) p->act[sig].handler = 0;                      // SA_RESETHAND
  pthread_mutex_unlock(&proc_lock);
  regs_t r;
  vcpu_get_regs(&t->vcpu, &r);
  restart = t->restartable == 1 ? 1 : t->restartable == 3 ? 2 : 0;  // (restartable 2: one a handler ends, SA_RESTART or not)
  if (restart == 2 || (restart && (flags & 0x10000000))) { r.pc -= 4; r.x[0] = t->orig_x0; }  // SA_RESTART (2: always): the call runs again
  uint64_t base = r.sp;
  if ((flags & 0x08000000) && t->alt_size && !(r.sp > t->alt_sp && r.sp <= t->alt_sp + t->alt_size)) base = t->alt_sp + t->alt_size;
  uint64_t sp = (base - sizeof(struct sigframe)) & ~15ull;
  // (a stack pointer below the frame's size wraps round: no frame, as for one that cannot be written)
  int wrapped = base < sizeof(struct sigframe) + 16 || sp >= VA_SIZE;
  // Assemble on the host, then copy across pages, including on an alternate signal stack.
  struct sigframe fr, *f = &fr;
  memset(f, 0, sizeof *f);
  memcpy(f->siginfo, info, sizeof info);
  f->fault = fault;
  if (t->fex) {
    if (restart == 2 || (restart && (flags & 0x10000000))) fex_restart(t->fex);
    // x86-64's stub page; i386's vDSO's __kernel_rt_sigreturn, or __kernel_sigreturn for a handler without SA_SIGINFO
    uint64_t tramp = t->mm->x86 == X86_32 ? vdso_sigreturn(t->mm, (flags & 4) != 0) : mm_stack_top(t->mm);
    if (!fex_signal(t->fex, sig, handler, flags, (flags & 0x04000000) ? restorer : tramp,
                    old, t->alt_sp, t->alt_size, f->siginfo)) goto handled;
    if (frame_failed(t, sig, was, suspended)) return 1;
    t->restartable = 0;  // (done above, if it was to be)
    goto again;
  }
  memcpy(f->regs, r.x, sizeof f->regs);
  f->sp = r.sp; f->pc = r.pc; f->pstate = r.pstate;
  f->fp.magic = 0x46508001; f->fp.size = sizeof f->fp; f->fp.fpsr = (uint32_t)r.fpsr; f->fp.fpcr = (uint32_t)r.fpcr;
  memcpy(f->fp.v, r.q, sizeof f->fp.v);
  f->uc_sigmask[0] = old;
  f->ss_sp = t->alt_sp; f->ss_size = t->alt_size;
  if (wrapped || user_write(t->mm, sp, f, sizeof *f)) {
    vcpu_set_x(&t->vcpu, 0, r.x[0]);  // (a call to run again: set back above)
    vcpu_set_pc(&t->vcpu, r.pc);
    t->restartable = 0;
    if (frame_failed(t, sig, was, suspended)) return 1;
    goto again;
  }
  vcpu_set_x(&t->vcpu, 0, sig);
  vcpu_set_x(&t->vcpu, 1, sp);
  vcpu_set_x(&t->vcpu, 2, sp + 128);
  vcpu_set_x(&t->vcpu, 30, (flags & 0x04000000) ? restorer : vdso_sigreturn(t->mm, 1));
  vcpu_set_sp(&t->vcpu, sp);
  vcpu_set_pc(&t->vcpu, handler);
  vcpu_set_pstate(&t->vcpu, r.pstate);
handled:
  t->restartable = t->pt.in_call = 0;
  if (t->fex) { t->pt.hits = t->pt.over = t->pt.rf = 0; fex_once(t->fex, 0); }  // (an instruction to run again: from the start)
  pt_handler(t);
  return t->pt.tracer ? 3 : 0;
}

void do_sigreturn(vtask_t *t) {
  uint64_t sp = vcpu_sp(&t->vcpu);
  struct sigframe fr, *f = &fr;
  if (user_read(t->mm, sp, f, sizeof *f)) return;  // (through the page tables, as deliver wrote it)
  for (int k = 0; k < 31; k++) vcpu_set_x(&t->vcpu, k, f->regs[k]);
  vcpu_set_sp(&t->vcpu, f->sp);
  vcpu_set_pc(&t->vcpu, f->pc);
  vcpu_set_pstate(&t->vcpu, f->pstate & 0xF0000000ull);
  if (f->fp.magic == 0x46508001) {
    vcpu_set_fp(&t->vcpu, f->fp.fpcr, f->fp.fpsr, f->fp.v);
  }
  pthread_mutex_lock(&proc_lock);
  set_blocked_locked(t, f->uc_sigmask[0] & ~UNBLOCKABLE);
  pthread_mutex_unlock(&proc_lock);
}

vtimer_t vtimers[MAXVTIMERS] = {0};
uint64_t mono_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }

static int cpu_clock(int clock) { return clock == 2 || clock == 3 || clock < 0; }
uint64_t vtimer_clock_now(vtimer_t *v) {
  if (cpu_clock(v->clock)) {
    uint64_t c[4] = {0, 0, 0, 0};
    if (!v->cpu_tid) proc_cpu_locked(v->p, c);
    else for (vtask_t *t = v->p->tasks; t; t = t->next) if (t->tid == v->cpu_tid) cpu_thread_add(t->mport, &c[0], &c[1]);
    return c[0] + c[1];
  }
  struct timespec ts;
  clock_gettime(linux_clock_mac(v->clock), &ts);
  return ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

// (proc_lock held) whether timer i's signal waits to be taken, its process's or a thread's: a standard one by its
// bit (one instance only), a real-time one by an entry of this timer's own (each timer queues one of its own)
static int sig_queued(uint64_t pending, const struct sinfo *at, const struct rtq *q, int sig, int i) {
  if (!(pending & SIGBIT(sig))) return 0;
  if (sig < 32 || (at->code == -2 && at->pid == i)) return 1;
  for (int k = 0; k < q->n; k++) if (q->v[k].code == -2 && q->v[k].pid == i) return 1;
  return 0;
}
static int timer_queued(vtimer_t *v, int i) {
  int sig = v->signo, qi = sig >= 32 ? sig - 32 : 0;
  if (sig <= 0 || sig > 64) return 0;
  if (sig_queued(v->p->pending, &v->p->si[sig], &v->p->rtq[qi], sig, i)) return 1;
  for (vtask_t *t = v->p->tasks; t; t = t->next) if (sig_queued(t->pending, &t->si[sig], &t->rtq[qi], sig, i)) return 1;
  return 0;
}

static void vtimer_fire(void *arg) {
  uintptr_t ctx = (uintptr_t)arg;
  vtimer_t *v = &vtimers[ctx & 0xffffffff];
  pthread_mutex_lock(&proc_lock);
  if (v->used && v->gen == (unsigned)(ctx >> 32) && !v->p->zombie && cpu_clock(v->clock) && v->cpu_due) {
    // a CPU clock's timer: the host's counts wall time, which runs at least as fast as one thread's CPU time;
    // not due yet, it looks again when it could be
    uint64_t now = vtimer_clock_now(v);
    if (now < v->cpu_due) {
      uint64_t every = v->interval_ns && v->interval_ns < 100000 ? 100000 : v->interval_ns;
      dispatch_source_set_timer(v->src, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(v->cpu_due - now)), every ? every : DISPATCH_TIME_FOREVER, 0);
      pthread_mutex_unlock(&proc_lock);
      return;
    }
    v->cpu_due = v->interval_ns ? now - (now - v->cpu_due) % v->interval_ns + v->interval_ns : 0;
  }
  if (v->used && v->gen == (unsigned)(ctx >> 32) && !v->p->zombie) {
    // the periods gone by since the one due (the host's timer fires no oftener than every 100 us): overruns,
    // as Linux's hrtimer_forward counts them
    uint64_t now = mono_ns();
    if (v->interval_ns) {
      uint64_t extra = v->expires_ns && now > v->expires_ns ? (now - v->expires_ns) / v->interval_ns : 0;
      v->overrun_acc += extra;
      v->expires_ns += (extra + 1) * v->interval_ns;
    } else v->expires_ns = 0;
    vtask_t *target = NULL;
    if (v->notify == 4) for (vtask_t *t = v->p->tasks; t; t = t->next) if (t->tid == v->tid) target = t;  // SIGEV_THREAD_ID
    int i = (int)(v - vtimers);
    if (v->notify == 1) {}  // SIGEV_NONE
    else if (timer_queued(v, i)) v->overrun_acc++;  // its signal not taken yet: one more overrun, no second signal (Linux's)
    else {
      struct sinfo si = {-2, i, 0, 0, v->value};  // SI_TIMER: si_tid, si_overrun, si_value
      if (target) signal_task_from(target, v->signo, &si); else signal_proc_from(v->p, v->signo, &si);
      v->inflight = timer_queued(v, i);  // (its overrun counted as it is taken: sig_take_locked; one dropped, ignored, isn't)
    }
  }
  pthread_mutex_unlock(&proc_lock);
}

int vtimer_new(proc_t *p, int notify, int signo, int tid, uint64_t value) {  // proc_lock held
  int i;
  for (i = 0; i < MAXVTIMERS && vtimers[i].used; i++) {}
  if (i == MAXVTIMERS) return -11;
  vtimer_t *v = &vtimers[i];
  unsigned gen = v->gen + 1;
  memset(v, 0, sizeof *v);
  v->gen = gen;
  v->clock = 1;  // (CLOCK_MONOTONIC, timer_create's caller says which)
  v->used = 1; v->p = p; v->notify = notify; v->signo = signo; v->tid = tid; v->value = value;
  // (strict: no leeway past the one asked, 0 as Linux's timers keep to their time)
  v->src = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, DISPATCH_TIMER_STRICT, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
  dispatch_set_context(v->src, (void *)((uintptr_t)gen << 32 | (uintptr_t)i));
  dispatch_source_set_event_handler_f(v->src, vtimer_fire);
  dispatch_resume(v->src);
  return i;
}
// timer i's signal still pending (its process's or a thread's) dropped, as Linux's timer_delete flushes it: a
// timer made later in its slot sends its own
static void drop_one(uint64_t *pending, struct sinfo *at, struct rtq *q, int sig, int i) {
  if (!(*pending & SIGBIT(sig))) return;
  for (int k = 0; k < q->n;)
    if (q->v[k].code == -2 && q->v[k].pid == i) memmove(q->v + k, q->v + k + 1, (size_t)(--q->n - k) * sizeof *q->v);
    else k++;
  if (at->code != -2 || at->pid != i) return;
  if (sig >= 32 && q->n) { *at = q->v[0]; memmove(q->v, q->v + 1, (size_t)(--q->n) * sizeof *q->v); }
  else *pending &= ~SIGBIT(sig);
}
static void timer_signal_drop(int i) {
  vtimer_t *v = &vtimers[i];
  int sig = v->signo, qi = sig >= 32 ? sig - 32 : 0;
  if (sig <= 0 || sig > 64 || !v->p) return;
  drop_one(&v->p->pending, &v->p->si[sig], &v->p->rtq[qi], sig, i);
  for (vtask_t *t = v->p->tasks; t; t = t->next) drop_one(&t->pending, &t->si[sig], &t->rtq[qi], sig, i);
}
void vtimer_free(int i) {  // proc_lock held
  if (i < 0 || i >= MAXVTIMERS || !vtimers[i].used) return;
  if (vtimers[i].notify != 1) timer_signal_drop(i);
  vtimers[i].used = 0;
  dispatch_source_cancel(vtimers[i].src);
  dispatch_release(vtimers[i].src);
}
// arm (value 0: disarm); the old setting in *old_iv, *old_left
void vtimer_set(int i, uint64_t value_ns, uint64_t interval_ns, uint64_t *old_iv, uint64_t *old_left) {
  vtimer_t *v = &vtimers[i];
  uint64_t now = mono_ns();
  if (old_iv) *old_iv = v->interval_ns;
  if (old_left) *old_left = v->expires_ns > now ? v->expires_ns - now : 0;
  v->interval_ns = interval_ns;
  v->expires_ns = value_ns ? now + value_ns : 0;
  v->overrun_acc = 0; v->overrun_last = 0; v->inflight = 0;
  v->cpu_due = value_ns && cpu_clock(v->clock) ? vtimer_clock_now(v) + value_ns : 0;
  uint64_t every = interval_ns && interval_ns < 100000 ? 100000 : interval_ns;  // (a shorter period's expirations counted as overruns)
  if (!value_ns) dispatch_source_set_timer(v->src, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
  else dispatch_source_set_timer(v->src, dispatch_time(DISPATCH_TIME_NOW, (int64_t)value_ns), every ? every : DISPATCH_TIME_FOREVER, 0);
}

int64_t do_setitimer(proc_t *p, int which, const int64_t *nv, int64_t *ov) {
  if (which < 0 || which > 2) return -EINVAL;
  static const int sigs[3] = {14, 26, 27};  // SIGALRM, SIGVTALRM, SIGPROF
  pthread_mutex_lock(&proc_lock);
  if (!p->itimer[which]) { int i = vtimer_new(p, 0, sigs[which], 0, 0); if (i < 0) { pthread_mutex_unlock(&proc_lock); return i; } p->itimer[which] = i + 1; }
  int i = p->itimer[which] - 1;
  uint64_t oiv = 0, oleft = 0;
  if (nv) vtimer_set(i, nv[2] * 1000000000ull + nv[3] * 1000, nv[0] * 1000000000ull + nv[1] * 1000, &oiv, &oleft);
  else { uint64_t now = mono_ns(); oiv = vtimers[i].interval_ns; oleft = vtimers[i].expires_ns > now ? vtimers[i].expires_ns - now : 0; }
  pthread_mutex_unlock(&proc_lock);
  if (ov) { ov[0] = oiv / 1000000000; ov[1] = oiv % 1000000000 / 1000; ov[2] = oleft / 1000000000; ov[3] = oleft % 1000000000 / 1000; if (oleft && !ov[2] && !ov[3]) ov[3] = 1; }
  return 0;
}


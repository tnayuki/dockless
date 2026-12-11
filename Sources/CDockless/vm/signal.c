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
  uint64_t d = pending_now(t), keep = sig_unignored(t->proc, d);
  for (uint64_t r = d & ~keep; r; r &= r - 1) {
    int sig = __builtin_ctzll(r) + 1;
    while (pending_now(t) & SIGBIT(sig)) sig_take_locked(t, sig);
  }
}
uint64_t deliverable(vtask_t *t) { return sig_unignored(t->proc, pending_now(t)) | (t->proc->stopped && !t->in_stop ? SIGBIT(64) : 0); }

void wake_waiters(void) {
  pthread_cond_broadcast(&proc_cond);
  for (int b = 0; b < FBUCKETS; b++) { pthread_mutex_lock(&fq[b].lock); for (fwaiter_t *w = fq[b].head; w; w = w->next) pthread_cond_signal(&w->cond); pthread_mutex_unlock(&fq[b].lock); }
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
    if (t->has_vcpu) hv_vcpus_exit(&t->vcpu, 1);  // (back in the guest: the exit delivers it)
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
  if (t->host && !pthread_equal(t->host, pthread_self())) {
    if (t->has_vcpu) hv_vcpus_exit(&t->vcpu, 1);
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
  struct sinfo si = {p->stopped ? 5 : 6, p->pid, (int32_t)p->ids.r_uid, p->stopped ? p->stop_sig : 18, 0};  // CLD_STOPPED, CLD_CONTINUED
  if (p->parent && !p->parent->zombie && !(p->parent->act[17].flags & 1)) signal_proc_from(p->parent, 17, &si);
  pthread_cond_broadcast(&proc_cond);
}
// a SIGCONT continues a stopped process however it is handled, and drops pending stops; a stop drops a
// pending SIGCONT (proc_lock held)
static void job_control(proc_t *p, int sig) {
  if (sig == 18) {
    p->pending &= ~STOPSIGS; p->guest_sent &= ~STOPSIGS;  // (the mark goes with what was pending: vm/process.c)
    for (vtask_t *t = p->tasks; t; t = t->next) { t->pending &= ~STOPSIGS; t->guest_sent &= ~STOPSIGS; }
    if (p->stopped) { p->stopped = 0; p->wait_event = 2; tell_parent(p); peer_publish(p); }
  } else if (STOPSIGS & SIGBIT(sig)) {
    p->pending &= ~SIGBIT(18); p->guest_sent &= ~SIGBIT(18);
    for (vtask_t *t = p->tasks; t; t = t->next) { t->pending &= ~SIGBIT(18); t->guest_sent &= ~SIGBIT(18); }
  }
}
// the task's process is stopped: wait until it is continued, killed or ended; 1 when the task is to end
int stop_wait(vtask_t *t) {
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  if (!p->stopped || t->dead) { int d = t->dead; pthread_mutex_unlock(&proc_lock); return d; }
  t->in_stop = 1;
  pthread_mutex_unlock(&proc_lock);
  if (t->has_vcpu) to_el1(t);  // park saves the EL0 state from ELR/SPSR: a task back from a wait is at EL0 itself
  park(t);
  pthread_mutex_lock(&proc_lock);
  while (p->stopped && !t->dead && !((t->pending | p->pending) & SIGBIT(9))) pthread_cond_wait(&proc_cond, &proc_lock);
  t->in_stop = 0;
  int d = t->dead;
  pthread_mutex_unlock(&proc_lock);
  unpark(t);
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
  if (!sfd_wants(t->proc, sig) && !blocked_at(t->proc, t, sig) && dropped(t->proc, sig)) return;
  si_keep(&t->si[sig], &t->rtq[sig >= 32 ? sig - 32 : 0], t->pending, sig, si);
  t->pending |= SIGBIT(sig);
  if (!(t->blocked & SIGBIT(sig)) || sig == 9) kick(t);  // (one it blocks ends no wait of its: signalfd's and sigtimedwait's see it as woken)
  wake_waiters();
}
void signal_proc_from(proc_t *p, int sig, const struct sinfo *si) {
  if (p->zombie) return;
  job_control(p, sig);
  if (!sfd_wants(p, sig) && dropped(p, sig)) {
    // ignored: kept only as the thread it is sent to blocks it and so does every other; one that does not would
    // take it and drop it at once (Linux wakes it for that: get_signal drops it, its wait restarts, no EINTR)
    if (!blocked_at(p, NULL, sig)) return;
    for (vtask_t *t = p->tasks; t; t = t->next) if (!(t->blocked & SIGBIT(sig))) return;
  }
  si_keep(&p->si[sig], &p->rtq[sig >= 32 ? sig - 32 : 0], p->pending, sig, si);
  p->pending |= SIGBIT(sig);
  for (vtask_t *t = p->tasks; t; t = t->next) if (!(t->blocked & SIGBIT(sig)) || sig == 9) { kick(t); break; }
  wake_waiters();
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
// which no Mac signal could. Its end (the server gone) changes nothing.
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
      if (b[i] == '\n') { line[n] = 0; control_signal(atoi(line)); n = 0; }
      else if (n + 1 < sizeof line) line[n++] = b[i];
    }
  });
  dispatch_source_set_cancel_handler(src, ^{ close(fd); });
  dispatch_resume(src);
}

// the vCPU stopped at EL0 (an asynchronous exit): park it at EL1 so ELR/SPSR describe where EL0 resumes
void to_el1(vtask_t *t) {
  uint64_t cpsr;
  hv_vcpu_get_reg(t->vcpu, HV_REG_CPSR, &cpsr);
  if (cpsr & 0xF) return;
  uint64_t pc;
  hv_vcpu_get_reg(t->vcpu, HV_REG_PC, &pc);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, pc);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_SPSR_EL1, cpsr);
  hv_vcpu_set_reg(t->vcpu, HV_REG_CPSR, 0x3c5);
  hv_vcpu_set_reg(t->vcpu, HV_REG_PC, KERNEL_VA + ERET_STUB);
}
_Static_assert(__builtin_offsetof(struct sigframe, fault) - 128 == 176, "mcontext offset");
_Static_assert(__builtin_offsetof(struct sigframe, fp) % 16 == 0, "fpsimd alignment");

// run a pending signal's handler (or its default action) before the task goes back to EL0;
// 1 when the process ends, 2 when it has just stopped (the caller waits, then looks again)
int deliver(vtask_t *t, int restart) {
again:
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  uint64_t d = pending_now(t);
  if (!d) { pthread_mutex_unlock(&proc_lock); return 0; }
  int sig = __builtin_ctzll(d) + 1;
  // pid 1's, from its own processes, as marked where it was pending: dropped if still unhandled (vm/process.c)
  uint64_t *mark = (t->pending & SIGBIT(sig)) ? &t->guest_sent : &p->guest_sent;
  int qi = sig >= 32 ? sig - 32 : 0;
  struct sinfo si = (t->pending & SIGBIT(sig)) ? si_take(&t->pending, &t->si[sig], &t->rtq[qi], sig) : si_take(&p->pending, &p->si[sig], &p->rtq[qi], sig);
  uint64_t handler = p->act[sig].handler, flags = p->act[sig].flags, restorer = p->act[sig].restorer, amask = p->act[sig].mask;
  int guest = (*mark & SIGBIT(sig)) != 0;
  *mark &= ~SIGBIT(sig);
  // an x86-64 program's fault (the runner's arm64 code's: FEX's JIT, or its page that asks for a safe
  // point): the runner's whatever the program's disposition, which only it can tell apart (x4: whether
  // the program has a handler for it)
  int x86_handled = handler > 1;
  if (p->x86_upcall && t->fault_sig == sig && (sig == 11 || sig == 7 || sig == 4 || sig == 8 || sig == 5)) {
    handler = p->x86_upcall;
    flags &= ~0x80000000ull;  // (SA_RESETHAND the runner's to do, for a fault it gives the program)
    amask = 0;
  }
  // dropped: and the next looked at, as Linux's get_signal goes on (one ignored kept while blocked, unblocked with
  // a handled one after it: that one's handler runs now, not at the next exit)
  if (handler == 1 || (handler == 0 && (default_ignored(sig) || guest))) { pthread_mutex_unlock(&proc_lock); goto again; }
  if (handler == 0 && (STOPSIGS & SIGBIT(sig))) {  // default: the process stops (not init, nor an orphaned group by a terminal's stop)
    // (init: the container's pid 1; an exec's first process, numbered after it with --shared-pids, stops as any)
    if (!(p == init_proc && p->pid == 1) && (sig == 19 || !pgrp_orphaned(p->pgid))) {
      p->stopped = 1; p->stop_sig = sig; p->wait_event = 1;
      peer_publish(p);
      for (vtask_t *o = p->tasks; o; o = o->next) if (o != t) kick(o);
      tell_parent(p);
    }
    pthread_mutex_unlock(&proc_lock);
    return p->stopped ? 2 : 0;
  }
  if (handler == 0) {  // default: the process ends
    p->exiting = 1;
    proc_exit_locked(p, sig);
    pthread_mutex_unlock(&proc_lock);
    return 1;
  }
  // an x86-64 program's handler: its runner's entry instead (x0 the signal, x1 siginfo, x2 the ucontext,
  // x3 whether the call it interrupted is to run again, SA_RESTART's), on the runner's own stack; the
  // runner builds the x86-64 frame (scripts/fex/runner) and restarts the call itself
  int x86_restart = 0;
  if (p->x86_upcall) {
    x86_restart = restart && (flags & 0x10000000);
    handler = p->x86_upcall;
    flags &= ~(0x10000000ull | 0x08000000ull | 0x04000000ull);  // (no restart, altstack or restorer here)
    restart = 0;
  }
  uint64_t old = t->in_suspend ? t->suspend_mask : t->blocked;
  t->in_suspend = 0;
  t->blocked = old | amask | ((flags & 0x40000000) ? 0 : SIGBIT(sig));  // SA_NODEFER
  if (flags & 0x80000000) p->act[sig].handler = 0;                      // SA_RESETHAND
  pthread_mutex_unlock(&proc_lock);
  to_el1(t);
  regs_t r;
  regs_get(t->vcpu, &r);
  if (restart && (flags & 0x10000000)) { r.pc -= 4; r.x[0] = t->orig_x0; }  // SA_RESTART: the call runs again
  uint64_t base = r.sp;
  if ((flags & 0x08000000) && t->alt_size && !(r.sp > t->alt_sp && r.sp <= t->alt_sp + t->alt_size)) base = t->alt_sp + t->alt_size;
  uint64_t sp = (base - sizeof(struct sigframe)) & ~15ull;
  for (uint64_t va = PG_TRUNC(sp); va < sp + sizeof(struct sigframe); va += PG)
    if (fault_in(t->mm, va, 1)) {
      pthread_mutex_lock(&proc_lock); p->exiting = 1; proc_exit_locked(p, 11); pthread_mutex_unlock(&proc_lock);
      return 1;
    }
  struct sigframe *f = (struct sigframe *)WA(t->mm, sp);
  memset(f, 0, sizeof *f);
  sig_siginfo(f->siginfo, sig, &si);  // (who sent it, a timer's, a child's status)
  if (t->fault_sig == sig) {  // si_code, si_addr
    *(int32_t *)(f->siginfo + 8) = t->fault_code;
    *(uint64_t *)(f->siginfo + 16) = t->fault_addr;
    if (sig == 31) {  // seccomp's (vm/seccomp.c): si_errno its filter's data, si_syscall, si_arch; no fault address
      *(int32_t *)(f->siginfo + 4) = t->fault_errno;
      *(int32_t *)(f->siginfo + 24) = t->fault_sysno;
      *(uint32_t *)(f->siginfo + 28) = t->fault_arch;
    } else f->fault = t->fault_addr;
    t->fault_sig = 0;
  }
  memcpy(f->regs, r.x, sizeof f->regs);
  f->sp = r.sp; f->pc = r.pc; f->pstate = r.pstate;
  f->fp.magic = 0x46508001; f->fp.size = sizeof f->fp; f->fp.fpsr = (uint32_t)r.fpsr; f->fp.fpcr = (uint32_t)r.fpcr;
  memcpy(f->fp.v, r.q, sizeof f->fp.v);
  f->uc_sigmask[0] = old;
  f->ss_sp = t->alt_sp; f->ss_size = t->alt_size;
  hv_vcpu_set_reg(t->vcpu, HV_REG_X0, sig);
  hv_vcpu_set_reg(t->vcpu, HV_REG_X1, sp);
  hv_vcpu_set_reg(t->vcpu, HV_REG_X2, sp + 128);
  hv_vcpu_set_reg(t->vcpu, HV_REG_X3, (uint64_t)x86_restart);
  hv_vcpu_set_reg(t->vcpu, HV_REG_X4, (uint64_t)x86_handled);
  hv_vcpu_set_reg(t->vcpu, HV_REG_X30, (flags & 0x04000000) ? restorer : TRAMP_VA);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_SP_EL0, sp);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, handler);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_SPSR_EL1, r.pstate & ~0xFull);
  return 0;
}

void do_sigreturn(vtask_t *t) {
  uint64_t sp;
  hv_vcpu_get_sys_reg(t->vcpu, HV_SYS_REG_SP_EL0, &sp);
  struct sigframe *f = (struct sigframe *)WA(t->mm, sp);
  if (fault_in(t->mm, sp, 0) || fault_in(t->mm, sp + sizeof *f - 1, 0)) return;
  for (int k = 0; k < 31; k++) hv_vcpu_set_reg(t->vcpu, HV_REG_X0 + k, f->regs[k]);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_SP_EL0, f->sp);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, f->pc);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_SPSR_EL1, f->pstate & 0xF0000000ull);
  if (f->fp.magic == 0x46508001) {
    hv_vcpu_set_reg(t->vcpu, HV_REG_FPSR, f->fp.fpsr);
    hv_vcpu_set_reg(t->vcpu, HV_REG_FPCR, f->fp.fpcr);
    for (int k = 0; k < 32; k++) { hv_simd_fp_uchar16_t v; memcpy(&v, f->fp.v[k], 16); hv_vcpu_set_simd_fp_reg(t->vcpu, HV_SIMD_FP_REG_Q0 + k, v); }
  }
  pthread_mutex_lock(&proc_lock);
  t->blocked = f->uc_sigmask[0] & ~UNBLOCKABLE;
  pthread_mutex_unlock(&proc_lock);
}

vtimer_t vtimers[MAXVTIMERS];
uint64_t mono_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }

static void vtimer_fire(void *arg) {
  vtimer_t *v = arg;
  pthread_mutex_lock(&proc_lock);
  if (v->used && !v->p->zombie && v->notify != 1) {  // not SIGEV_NONE
    v->expires_ns = v->interval_ns ? mono_ns() + v->interval_ns : 0;
    struct sinfo si = {-2, (int32_t)(v - vtimers), 0, 0, v->value};  // SI_TIMER: si_tid, si_overrun, si_value
    vtask_t *target = NULL;
    if (v->notify == 4) for (vtask_t *t = v->p->tasks; t; t = t->next) if (t->tid == v->tid) target = t;  // SIGEV_THREAD_ID
    if (target) signal_task_from(target, v->signo, &si); else signal_proc_from(v->p, v->signo, &si);
  }
  pthread_mutex_unlock(&proc_lock);
}

int vtimer_new(proc_t *p, int notify, int signo, int tid, uint64_t value) {  // proc_lock held
  int i;
  for (i = 0; i < MAXVTIMERS && vtimers[i].used; i++) {}
  if (i == MAXVTIMERS) return -11;
  vtimer_t *v = &vtimers[i];
  memset(v, 0, sizeof *v);
  v->used = 1; v->p = p; v->notify = notify; v->signo = signo; v->tid = tid; v->value = value;
  v->src = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
  dispatch_set_context(v->src, v);
  dispatch_source_set_event_handler_f(v->src, vtimer_fire);
  dispatch_resume(v->src);
  return i;
}
void vtimer_free(int i) {  // proc_lock held
  if (i < 0 || i >= MAXVTIMERS || !vtimers[i].used) return;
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
  if (!value_ns) dispatch_source_set_timer(v->src, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
  else dispatch_source_set_timer(v->src, dispatch_time(DISPATCH_TIME_NOW, (int64_t)value_ns), interval_ns ? interval_ns : DISPATCH_TIME_FOREVER, 1000000);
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


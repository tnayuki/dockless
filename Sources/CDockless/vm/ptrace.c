// ptrace(2): a task (the tracer) watching another (its tracee). The tracee's own thread does every stop: it
// lets its vCPU go, puts its registers where a tracer reads and writes them, says why it stopped and waits to be
// let go on (stop_as), then takes over what was written (apply); the tracer's requests only read and set that
// state, under proc_lock. It stops
//   - before a signal is taken (deliver): the tracer sees it, changes it or drops it, ignored or not;
//   - at a system call's entry and exit, when let go on by PTRACE_SYSCALL (task_run);
//   - at an event asked for by an option: a fork, an exec, an exit, a seccomp filter's RET_TRACE;
//   - at a breakpoint or a watchpoint of the debug registers: SIGTRAP's, with TRAP_HWBKPT;
//   - after an instruction, let go on by PTRACE_SINGLESTEP (arm64: vcpu_step; x86: fex_step), a system call or a signal's frame made;
//   - while its process is stopped by a signal, and, seized, when PTRACE_INTERRUPT asks (stop_wait).
// A stop is the tracer's to wait for (pt_wait_locked), and so is the end of a tracee: a thread's is kept until
// then (struct ended), a process's is told its real parent only after. A tracer that ends lets its tracees go.
#include "vm.h"

enum {
  TRACEME = 0, PEEKTEXT = 1, PEEKDATA = 2, PEEKUSER = 3, POKETEXT = 4, POKEDATA = 5, POKEUSER = 6, CONT = 7, KILL_ = 8,
  SINGLESTEP = 9, GETREGS = 12, SETREGS = 13, GETFPREGS = 14, SETFPREGS = 15, ATTACH = 16, GETFPXREGS = 18, SETFPXREGS = 19,
  DETACH = 17, SYSCALL_ = 24, SETOPTIONS = 0x4200, GETEVENTMSG = 0x4201, GETSIGINFO = 0x4202, SETSIGINFO = 0x4203,
  GETREGSET = 0x4204, SETREGSET = 0x4205, SEIZE = 0x4206, INTERRUPT = 0x4207, LISTEN = 0x4208, GETSIGMASK = 0x420a,
  SETSIGMASK = 0x420b, GET_SYSCALL_INFO = 0x420e,
};
enum { O_SYSGOOD = 1, O_EXITKILL = 1 << 20, O_KNOWN = 0xff | O_EXITKILL };
enum { EVENT_STOP = 128 };
enum { TRAP_STOP = 1, TRAP_NOTIFY = 2 };                // pt.trap: PTRACE_INTERRUPT's; a stop or a continue to tell of
enum { AT_OTHER, AT_ENTRY, AT_EXIT, AT_CALL, AT_EXEC };  // where a tracee stopped: AT_CALL inside a system call
enum { CLD_TRAPPED_ = 4, CLD_STOPPED_ = 5 };
#define NT_PRSTATUS 1
#define NT_PRFPREG 2
#define NT_X86_XSTATE 0x202
#define NT_ARM_TLS 0x401
#define NT_ARM_SYSTEM_CALL 0x404
#define NT_ARM_HW_BREAK 0x402
#define NT_ARM_HW_WATCH 0x403

// a traced thread's end, its process's first thread's apart (proc_t's ptracer): kept until its tracer waits
struct ended { struct ended *next; vtask_t *tracer; proc_t *proc; int tid, status; };
static struct ended *ends;

static int killed(const vtask_t *t) { return t->dead || ((t->pending | t->proc->pending) & SIGBIT(9)); }
int pt_killed(vtask_t *t) {
  pthread_mutex_lock(&proc_lock);
  int k = killed(t);
  pthread_mutex_unlock(&proc_lock);
  return k;
}

// ---- the tracee's side
// an interrupted call's result as the kernel has it before a restart, by t's restartable: ERESTARTSYS,
// ERESTARTNOHAND, ERESTARTNOINTR
static int64_t res_of(int again) { return again == 1 ? -512 : again == 2 ? -514 : -513; }
static int again_of(int64_t res) { return res == -512 ? 1 : res == -514 || res == -516 ? 2 : res == -513 ? 3 : 0; }

// t's registers where its tracer reads them: user_pt_regs (arm64) or user_regs_struct (x86-64's, i386's made
// from it), as Linux has them where t stopped
static void publish(vtask_t *t, int at) {
  uint64_t *r = t->pt.regs;
  int again = t->restartable;
  uint64_t res = (uint64_t)res_of(again);
  t->pt.nr = -1;
  if (t->fex) {
    fex_user_regs(t->fex, r);
    if (at == AT_ENTRY) { r[FEX_ORIG_RAX] = r[FEX_RAX]; r[FEX_RIP] += 2; }  // (past the instruction, as fex_call leaves it)
    else if (!t->pt.in_call) r[FEX_ORIG_RAX] = ~0ull;
    if (at == AT_ENTRY || at == AT_CALL) r[FEX_RAX] = (uint64_t)-38;  // (ENOSYS until the call has a result)
    else if (again) r[FEX_RAX] = res;
    t->pt.nr = (int)r[FEX_ORIG_RAX];
    return;
  }
  memcpy(r, t->parked.x, sizeof t->parked.x);
  r[31] = t->parked.sp; r[32] = t->parked.pc; r[33] = t->parked.pstate;
  if (at == AT_ENTRY) t->pt.nr = (int)r[8];
  else if (t->pt.in_call && !(at == AT_OTHER && again)) t->pt.nr = t->last_nr;
  if (at == AT_ENTRY || at == AT_EXIT) r[7] = at == AT_EXIT;  // (arm64's: which of the two it is)
  if (again && at == AT_EXIT) r[0] = res;
  else if (again) { r[0] = t->orig_x0; r[32] -= 4; }  // (arm64 has the call set up again before it looks at signals)
}

// what the tracer wrote there, t's: was what was shown (publish's), at the same stop
static void apply(vtask_t *t, int at, const uint64_t was[34]) {
  struct pt *s = &t->pt;
  uint64_t *r = s->regs;
  if (t->fex) {
    int64_t rax = (int64_t)r[FEX_RAX];
    if (t->mm->x86 == X86_32) rax = (int32_t)rax;
    s->nr = (int)r[FEX_ORIG_RAX];
    if (at == AT_ENTRY && s->nr != -1) {  // back at the instruction, for the call to be made from there
      r[FEX_RAX] = (uint32_t)s->nr;
      r[FEX_RIP] -= 2;
    } else if (at == AT_EXIT || at == AT_OTHER) {  // (a tracer that puts back a call it interrupted has it run again)
      if ((t->restartable = s->nr < 0 ? 0 : again_of(rax))) r[FEX_RAX] = (uint64_t)-4;
      s->in_call = s->nr >= 0;
    }
    if (r[FEX_RIP] != was[FEX_RIP]) s->rf = 0;
    fex_set_user_regs(t->fex, r);
    return;
  }
  regs_t *p = &t->parked;
  uint64_t x7 = p->x[7];
  memcpy(p->x, r, sizeof p->x);
  p->sp = r[31]; p->pc = r[32]; p->pstate = r[33];
  if (at == AT_ENTRY || at == AT_EXIT) p->x[7] = x7;  // (there it is not the program's own that is seen)
  if (at == AT_ENTRY || at == AT_CALL) {
    if (!s->set) s->x0 = at == AT_ENTRY ? was[0] : t->orig_x0;
    s->set = 1;
    if (at == AT_CALL || s->nr == -1) t->last_nr = s->nr;
  } else if (at == AT_EXIT) {
    if ((t->restartable = s->nr == -1 ? 0 : again_of((int64_t)r[0]))) p->x[0] = (uint64_t)-4;
  } else if (t->restartable) {  // set up again already, unless it goes on somewhere else
    if (r[32] != was[32]) t->restartable = 0;
    else { t->orig_x0 = r[0]; p->x[0] = (uint64_t)-4; p->pc += 4; }
  }
}

static void tell_tracer(vtask_t *t, int why) {
  proc_t *q = t->pt.tracer->proc;
  struct sinfo si = {why, t->tid, (int32_t)t->ids.r_uid, t->pt.code & 0x7f, 0};
  if (!q->zombie && q->act[17].handler != 1 && !(q->act[17].flags & 1)) signal_proc_from(q, 17, &si);
  pthread_cond_broadcast(&proc_cond);
}

// t stops, for its tracer to see code (the signal, and an event above it) and si (NULL: none, a stop of its whole
// process); until it is let go on, detached or killed. The signal it goes on with: the tracer's, or code itself
// if none ever saw it. *let: whether a tracer let it go on
static int stop_as(vtask_t *t, int code, const uint8_t si[128], int why, int at, uint64_t msg, uint8_t si_out[128], int *let) {
  struct pt *s = &t->pt;
  uint64_t was[34];
  if (t->fex && s->over == 1) { s->hits = s->over = 0; fex_once(t->fex, 0); }  // (its tracer may change the instruction)
  park(t);
  publish(t, at);
  memcpy(was, s->regs, sizeof was);
  pthread_mutex_lock(&proc_lock);
  int r = code;
  s->let = 0;
  if (s->tracer && !killed(t)) {
    s->code = code;
    s->has_si = si != NULL;
    if (si) memcpy(s->si, si, 128);
    s->msg = msg;
    s->at = at;
    s->trap &= code >> 8 == EVENT_STOP ? 0 : ~TRAP_STOP;
    s->listening = 0;
    s->stopped = 1;
    s->dirty = 0;
    tell_tracer(t, why);
    while (s->stopped && !killed(t)) pthread_cond_wait(&proc_cond, &proc_lock);
    r = s->let ? s->data : s->code;
    if (si_out) memcpy(si_out, s->si, 128);
    s->stopped = s->listening = s->code = 0;
    s->msg = 0;
  }
  if (let) *let = s->let;
  s->written = s->dirty;
  s->dirty = 0;
  pthread_mutex_unlock(&proc_lock);
  if (s->written) apply(t, at, was);
  unpark(t);
  return r;
}
// the siginfo of a stop that is not a signal's: SIGTRAP (or a stop signal), the whole code, itself
static void notify_si(vtask_t *t, uint8_t si[128], int sig, int code) {
  struct sinfo s = {code, t->tid, (int32_t)t->ids.r_uid, 0, 0};
  sig_siginfo(si, sig, &s);
}

// a stop that is not a signal's: one its tracer lets it go on with is sent to it
static void report(vtask_t *t, int code, int at, uint64_t msg) {
  uint8_t si[128];
  int let;
  notify_si(t, si, 5, code);
  int sig = stop_as(t, code, si, CLD_TRAPPED_, at, msg, NULL, &let);
  if (!let || !sig) return;
  struct sinfo s = {.code = 0x80};  // SI_KERNEL
  pthread_mutex_lock(&proc_lock);
  signal_task_from(t, sig, &s);
  pthread_mutex_unlock(&proc_lock);
}

int pt_syscall(vtask_t *t, int exit) {
  int code = 5 | (__atomic_load_n(&t->pt.opts, __ATOMIC_RELAXED) & O_SYSGOOD ? 0x80 : 0);
  report(t, code, exit ? AT_EXIT : AT_ENTRY, exit ? 2 : 1);
  return !exit && t->pt.written && t->pt.nr == -1;
}
// a handler about to run its first instruction, in a tracee let go on by PTRACE_SINGLESTEP
void pt_handler(vtask_t *t) {
  if (__atomic_load_n(&t->pt.step, __ATOMIC_RELAXED)) report(t, 5, AT_OTHER, 0);
}
// an instruction stepped (code TRAP_TRACE, at the next one), or a system call (0; x86's TRAP_BRKPT, at the next
// instruction): SIGTRAP, whatever t does with it
void pt_step(vtask_t *t, int code, uint64_t at) {
  if (!code && t->fex) {
    uint64_t r[FEX_USER_REGS];
    fex_user_regs(t->fex, r);
    code = 1; at = r[FEX_RIP];
  }
  pthread_mutex_lock(&proc_lock);
  if (t->pt.tracer && t->pt.step && !t->fault_sig) {
    if (t->fex && code == 2) t->pt.dr6 = 0x4000;
    if (t->proc->act[5].handler == 1 || (t->blocked & SIGBIT(5))) t->proc->act[5].handler = 0;
    t->blocked &= ~SIGBIT(5);
    t->fault_sig = 5; t->fault_code = code; t->fault_addr = at;
    t->pending |= SIGBIT(5);
  }
  pthread_mutex_unlock(&proc_lock);
}

// ---- debug registers
// The tracer's writes are in bp, checked; pack_debug makes the vCPU's of them. x86's watchpoints are the vCPU's too (FEX's
// code reaches the program's memory at its own addresses), its breakpoints FEX's to stop at.
static uint32_t arm_ctrl(const struct hwbp *b) {
  static const uint8_t lsc[8] = {0, 1, 2, 3};
  uint32_t off = b->addr & (b->type == 4 ? 3 : 7), len = b->type == 4 ? 4 : b->len;
  return b->used ? ((((1u << len) - 1) << off) & 0xFF) << 5 | (uint32_t)lsc[b->type & 7] << 3 | 2u << 1 | b->on : 0;
}
static void pack_debug(vtask_t *o) {
  struct pt *s = &o->pt;
  vcpu_debug_t *d = &s->dbg;
  memset(d, 0, sizeof *d);
  s->dbg_on = 0;
  for (int k = 0; k < (o->fex ? 4 : VCPU_BPS + VCPU_WPS); k++) {
    const struct hwbp *b = &s->bp[k];
    if (!b->used || !b->on) continue;
    s->dbg_on = 1;
    if (o->fex && b->type == 4) continue;
    if (b->type == 4) { d->bvr[k] = b->addr & ~3ull; d->bcr[k] = 0xF << 5 | 2 << 1 | 1; continue; }
    int w = o->fex ? k : k - VCPU_BPS;
    d->wvr[w] = b->addr & ~7ull;
    d->wcr[w] = arm_ctrl(b);
  }
  if (!++s->dbg_gen) s->dbg_gen = 1;
}

// every breakpoint of m's tasks where the code is translated: told again as one changes
static void tell_breaks(vtask_t *t) {
  static pthread_mutex_t order = PTHREAD_MUTEX_INITIALIZER;
  uint64_t at[256];
  int n = 0;
  pthread_mutex_lock(&order);
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC; i++)
    for (vtask_t *o = procs[i] ? procs[i]->tasks : NULL; o; o = o->next)
      for (int k = 0; o->mm == t->mm && o->pt.dbg_on && k < VCPU_BPS; k++) {
        const struct hwbp *b = &o->pt.bp[k];
        int have = !b->used || !b->on || b->type != 4;
        for (int j = 0; j < n && !have; j++) have = at[j] == b->addr;
        if (!have && n < 256) at[n++] = b->addr;
      }
  pthread_mutex_unlock(&proc_lock);
  if (t->fex) fex_breaks(t->mm->fex, at, n, &t->mm->lock);
  else vcpu_breaks(t->mm, at, n);
  pthread_mutex_unlock(&order);
}
void pt_debug(vtask_t *t) {
  struct pt *s = &t->pt;
  if (s->dbg_seen != s->dbg_gen) { s->dbg_seen = s->dbg_gen; tell_breaks(t); }
  uint32_t want = s->dbg_on && s->over != 1 && !s->in_place ? s->dbg_gen : 0;
  if (t->vcpu.debug != want) vcpu_debug(&t->vcpu, &s->dbg, want);
}

static int hw_trap(vtask_t *t, uint64_t dr6, uint64_t rip) {
  t->pt.dr6 = dr6;
  t->fault_sig = 5; t->fault_code = dr6 & 0x4000 ? 2 : 4; t->fault_addr = rip;
  return 5;
}
int pt_break(vtask_t *t, uint64_t rip) {
  uint64_t hits = 0;
  for (int k = 0; k < 4; k++) {
    const struct hwbp *b = &t->pt.bp[k];
    if (b->used && b->on && b->type == 4 && b->addr == rip) hits |= 1u << k;
  }
  if (!hits || t->pt.rf) { t->pt.rf = 0; return 0; }
  t->pt.rf = 1;
  return hw_trap(t, hits, rip);
}
int pt_watched(vtask_t *t, uint64_t va, int size, int write) {
  if (!t->pt.dbg_on || t->pt.over == 1 || t->pt.in_place) return 0;
  int hit = 0;
  for (int k = 0; k < 4; k++) {
    const struct hwbp *b = &t->pt.bp[k];
    if (b->used && b->on && b->type != 4 && (b->type & (write ? 2 : 1)) && b->addr < va + size && va < b->addr + b->len)
      t->pt.hits |= 1 << k, hit = 1;
  }
  return hit;
}
// the size of what the instruction at rip copies, if it is a repeated MOVS; else 0
static int copies(vtask_t *t, uint64_t rip) {
  uint8_t c;
  int rep = 0, size = 4;
  for (int k = 0; k < 15 && !user_read(t->mm, rip + k, &c, 1); k++) {
    if (c == 0xF2 || c == 0xF3) rep = 1;
    else if (c == 0x66) size = 2;
    else if (t->mm->x86 == X86_64 && (c & 0xF0) == 0x40) size = c & 8 ? 8 : size;
    else if (c == 0xA4 || c == 0xA5) return !rep ? 0 : c == 0xA4 ? 1 : size;
    else if (c != 0x67 && (c & 0xE7) != 0x26 && c != 0x64 && c != 0x65) return 0;
  }
  return 0;
}
// An x86 watchpoint stops after its instruction, the CPU's exception comes before the access: the instruction runs
// again alone, watchpoints off, and the hit is told after it (pt_ran). A copy between operands that overlap cannot be
// begun again: it goes on, and the hit is told at the next boundary the task comes to. esr 0: hits set.
void pt_watch_exit(vtask_t *t, uint64_t pc, uint64_t esr, uint64_t far) {
  struct pt *s = &t->pt;
  if (esr) {  // (far may lie outside what is watched, the access's first byte: the nearest)
    int write = (esr >> 6) & 1;
    uint64_t best = ~0ull;
    for (int pass = 0; pass < 2; pass++)
      for (int k = 0; k < 4; k++) {
        const struct hwbp *b = &s->bp[k];
        if (!b->used || !b->on || b->type == 4 || !(b->type & (write ? 2 : 1))) continue;
        uint64_t away = far < b->addr ? b->addr - far : far >= b->addr + b->len ? far - (b->addr + b->len - 1) : 0;
        if (!pass && away < best) best = away;
        if (pass && away == best) s->hits |= 1 << k;
      }
  }
  pthread_mutex_lock(&t->mm->lock);
  uint64_t rip = fex_rip(t->fex, pc);
  pthread_mutex_unlock(&t->mm->lock);
  regs_t r;
  vcpu_get_regs(&t->vcpu, &r);
  int size = copies(t, rip);
  if (size && fex_overlaps(t->fex, &r, size)) { s->over = 2; s->in_place = 1; return; }
  pthread_mutex_lock(&t->mm->lock);
  fex_spill(t->fex, &r);
  pthread_mutex_unlock(&t->mm->lock);
  vcpu_set_regs(&t->vcpu, &r);
  s->over = 1;
  fex_once(t->fex, 1);
}
int pt_ran(vtask_t *t, int ran, uint64_t rip) {
  struct pt *s = &t->pt;
  s->in_place = 0;
  if (!s->over || (s->over == 1 && !ran)) {
    if (ran) { s->rf = 0; pt_step(t, 2, rip); }
    return 0;
  }
  uint64_t dr6 = (uint64_t)s->hits | (ran && __atomic_load_n(&s->step, __ATOMIC_RELAXED) ? 0x4000 : 0);
  s->hits = s->over = 0;
  return dr6 ? hw_trap(t, dr6, rip) : 0;
}

// a register as the tracer asks for it: 0, or -EINVAL for one Linux refuses
#define ARM_TASK_MAX (1ull << 48)
#define X86_TASK_MAX ((1ull << 47) - 4096)
static int64_t put_bp(vtask_t *o, struct hwbp *b, struct hwbp v) {
  uint64_t max = o->fex ? X86_TASK_MAX : ARM_TASK_MAX, end = v.addr + v.len - 1;
  if (end < v.addr || v.addr >= max || end >= max) return -EINVAL;
  if (o->fex && v.type != 4 && (v.addr & (v.len - 1))) return -EINVAL;
  v.used = 1;
  *b = v;
  return 0;
}
// user_hwdebug_state: what there is, then each one's address and control
static void get_hwdebug(const vtask_t *o, int watch, uint8_t buf[264]) {
  int n = watch ? VCPU_WPS : VCPU_BPS;
  uint32_t info = 6 << 8 | (uint32_t)n;  // (the architecture's version, 8)
  memset(buf, 0, 264);
  memcpy(buf, &info, 4);
  for (int k = 0; k < n; k++) {
    const struct hwbp *b = &o->pt.bp[watch ? VCPU_BPS + k : k];
    uint64_t addr = b->addr & ~(b->type == 4 ? 3ull : 7ull);
    uint32_t ctrl = arm_ctrl(b);
    memcpy(buf + 8 + 16 * k, &addr, 8);
    memcpy(buf + 16 + 16 * k, &ctrl, 4);
  }
}
// (n bytes given: those before one refused stay, as on Linux)
static int64_t put_hwdebug(vtask_t *o, int watch, const uint8_t *buf, size_t n) {
  int64_t r = 0;
  for (size_t at = 8, k = 0; !r && at < n; at += 16, k++) {
    if (k >= (watch ? VCPU_WPS : VCPU_BPS)) { r = -ENOSPC; break; }
    if (n - at < 8) { r = -EINVAL; break; }
    struct hwbp *b = &o->pt.bp[watch ? VCPU_BPS + k : k], v = *b;
    if (!v.used) v = (struct hwbp){.len = 4, .type = watch ? 3 : 4};
    memcpy(&v.addr, buf + at, 8);
    if ((r = put_bp(o, b, v)) || n - at == 8) break;
    uint32_t c;
    memcpy(&c, buf + at + 8, 4);
    v = *b;
    v.on = c & 1;
    if (v.on) {
      uint32_t bas = (c >> 5) & 0xFF, type = (c >> 3) & 3;
      int off = bas ? __builtin_ctz(bas) : 0;
      if (!bas || ((bas >> off) & ((bas >> off) + 1)) || (watch ? !type : type)) { r = -EINVAL; break; }
      v.len = (uint8_t)__builtin_popcount(bas);
      v.type = watch ? (uint8_t)type : 4;
      v.addr += (uint64_t)off;
    }
    r = put_bp(o, b, v);
  }
  pack_debug(o);
  return r;
}
// x86's u_debugreg
static uint64_t get_dr(const vtask_t *o, int n) {
  return n < 4 ? o->pt.bp[n].addr : n == 6 ? o->pt.dr6 ^ 0xFFFF0FF0 : n == 7 ? o->pt.dr7 : 0;
}
static int64_t put_dr(vtask_t *o, int n, uint64_t v) {
  struct pt *s = &o->pt;
  int64_t r = 0;
  if (n == 4 || n == 5) return -EIO;
  if (n == 6) { s->dr6 = v ^ 0xFFFF0FF0; return 0; }
  if (n < 4) {
    struct hwbp b = s->bp[n];
    if (!b.used) b = (struct hwbp){.len = 1, .type = 2};
    b.addr = v;
    r = put_bp(o, &s->bp[n], b);
  } else {
    static const uint8_t lens[4] = {1, 2, 8, 4}, types[4] = {4, 2, 0, 3};
    struct hwbp was[4];
    memcpy(was, s->bp, sizeof was);
    for (int k = 0; k < 4 && !r; k++) {
      struct hwbp b = s->bp[k];
      b.on = (v >> (2 * k) & 3) != 0;
      if (!b.on && !b.used) continue;
      b.type = types[v >> (16 + 4 * k) & 3];
      b.len = lens[v >> (18 + 4 * k) & 3];
      r = !b.type || (b.type == 4 && b.len != 1) ? -EINVAL : put_bp(o, &s->bp[k], b);
    }
    if (r) memcpy(s->bp, was, sizeof was);
    else s->dr7 = v;
  }
  if (!r) pack_debug(o);
  return r;
}

int pt_event(vtask_t *t, int event, uint64_t msg) {
  if (!(__atomic_load_n(&t->pt.opts, __ATOMIC_RELAXED) & (1u << event))) return 0;
  uint8_t si[128];
  notify_si(t, si, 5, event << 8 | 5);
  stop_as(t, event << 8 | 5, si, CLD_TRAPPED_, event == PT_EXEC ? AT_EXEC : t->pt.in_call ? AT_CALL : AT_OTHER, msg, NULL, NULL);
  return 1;
}

// an exec done: its event, or the SIGTRAP a tracer that did not seize it gets for it
void pt_exec(vtask_t *t, int old_tid) {
  struct pt *d = &t->pt;
  if (d->dbg_gen) {  // (its debug registers go with the old program)
    pthread_mutex_lock(&proc_lock);
    memset(d->bp, 0, sizeof d->bp);
    d->dr7 = 0;
    pack_debug(t);
    pthread_mutex_unlock(&proc_lock);
  }
  d->hits = d->over = d->in_place = d->rf = 0;
  if (!t->pt.tracer || pt_event(t, PT_EXEC, (uint64_t)old_tid)) return;
  pthread_mutex_lock(&proc_lock);
  struct sinfo s = {0, t->proc->pid, (int32_t)t->ids.r_uid, 0, 0};
  if (t->pt.tracer && !t->pt.seized) signal_task_from(t, 5, &s);
  pthread_mutex_unlock(&proc_lock);
}

// sig about to be taken, info its siginfo: what the tracer has it be, 0 for none
int pt_signal(vtask_t *t, int sig, uint8_t info[128]) {
  uint8_t was[128];
  memcpy(was, info, sizeof was);
  int r = stop_as(t, sig, was, CLD_TRAPPED_, AT_OTHER, 0, info, NULL);
  if (r && r != sig) {  // another one: the tracer's
    pthread_mutex_lock(&proc_lock);
    vtask_t *by = t->pt.tracer;
    struct sinfo s = {0, by ? by->proc->pid : 0, by ? (int32_t)by->proc->ids.r_uid : 0, 0, 0};
    pthread_mutex_unlock(&proc_lock);
    sig_siginfo(info, r, &s);
  }
  return r;
}

// t traced: its process's stop, or a trap asked for, waited out (stop_wait's part). 0: nothing more to stop for
int pt_stop_wait(vtask_t *t) {
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  int group = p->stopped && !t->pt.group_seen;
  if (!t->pt.tracer || killed(t) || (!group && !t->pt.trap)) { pthread_mutex_unlock(&proc_lock); return 0; }
  int seized = t->pt.seized, sig = p->stopped ? p->stop_sig : 5;
  t->pt.group_seen = p->stopped;
  pthread_mutex_unlock(&proc_lock);
  uint8_t si[128];
  notify_si(t, si, sig, EVENT_STOP << 8 | sig);
  stop_as(t, seized ? EVENT_STOP << 8 | sig : sig, seized ? si : NULL, CLD_STOPPED_, AT_OTHER, 0, NULL, NULL);
  return 1;
}

// ---- links (proc_lock held)
static void let_go(vtask_t *t, int data) {
  t->pt.let = 1;
  t->pt.data = data;
  t->pt.stopped = t->pt.listening = 0;
  pthread_cond_broadcast(&proc_cond);
  if (deliverable(t)) kick(t);  // (its retries ended while it was stopped)
}
static void unlink_tracee(vtask_t *t) {
  struct pt *s = &t->pt;
  s->tracer = NULL;
  s->seized = s->unsafe = s->trap = s->group_seen = 0;
  __atomic_store_n(&s->opts, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&s->sys, 0, __ATOMIC_RELAXED);
  __atomic_store_n(&s->step, 0, __ATOMIC_RELAXED);
  s->stopped = s->listening = 0;
  pthread_cond_broadcast(&proc_cond);
  if (deliverable(t)) kick(t);
}
static void link_tracee(vtask_t *t, vtask_t *tracer, int seized, uint32_t opts) {
  t->pt.tracer = tracer;
  t->pt.seized = seized;
  t->pt.unsafe = !dkl_cap(&tracer->caps, 19);
  t->pt.group_seen = 0;
  __atomic_store_n(&t->pt.opts, opts, __ATOMIC_RELAXED);
}

// a trap for a seized tracee: one that listens stops again to tell of it
static void trap(vtask_t *t, int which) {
  t->pt.trap |= which;
  if (t->pt.listening) let_go(t, 0);
  else if (!t->pt.stopped) { kick(t); wake_waiters(); }
}
// p continued or stopped anew: its tracees that ran on through a stop have the next one to tell of
void pt_job_locked(proc_t *p, int continued) {
  for (vtask_t *t = p->tasks; t; t = t->next) {
    t->pt.group_seen = 0;
    if (continued && t->pt.tracer && t->pt.seized) trap(t, TRAP_NOTIFY);
  }
}

static vtask_t *first_thread(const proc_t *p) {
  for (vtask_t *t = p->tasks; t; t = t->next) if (t->tid == p->pid && !t->superseded) return t;
  return NULL;
}
int pt_first_traced_locked(const proc_t *p) {
  const vtask_t *t = first_thread(p);
  return t && t->pt.tracer;
}
// p traced by its parent: its stops are ptrace's, not wait's WUNTRACED
int pt_by_parent_locked(const proc_t *p) {
  const vtask_t *t = first_thread(p);
  return t && t->pt.tracer && t->pt.tracer->proc == p->parent;
}

// clone's new task nt, made by the traced t: traced too when flags or t's options say so. The event to stop for, 0 none
int pt_clone_locked(vtask_t *t, vtask_t *nt, uint64_t flags) {
  if (!t->pt.tracer) return 0;
  int event = flags & 0x4000 ? PT_VFORK : (flags & 0xff) == 17 && !(flags & 0x10000) ? PT_FORK : PT_CLONE;
  if ((flags & 0x800000) || !(t->pt.opts & (1u << event))) event = 0;  // CLONE_UNTRACED
  if (!event && !(flags & 0x2000)) return 0;                             // CLONE_PTRACE
  link_tracee(nt, t->pt.tracer, t->pt.seized, t->pt.opts);
  nt->pt.unsafe = t->pt.unsafe;
  if (nt->pt.seized) nt->pt.trap = TRAP_STOP;
  else nt->pending |= SIGBIT(19);
  return event;
}

// ---- ends (proc_lock held)
static int thread_ends(const proc_t *p) {
  for (struct ended *e = ends; e; e = e->next) if (e->proc == p) return 1;
  return 0;
}
int pt_held_locked(const proc_t *p) { return thread_ends(p) || (p->ptracer && p->ptracer->proc != p->parent); }
static void released(proc_t *p) { if (p->zombie && !p->ntasks && !p->reaped) parent_told(p); }
static void tell_end(vtask_t *tracer, const proc_t *p, int tid, int st) {
  int sig = st & 0x7f;
  struct sinfo si = {sig ? ((st & 0x80) ? 3 : 2) : 1, tid, (int32_t)p->ids.r_uid, sig ? sig : (st >> 8) & 0xff, 0};
  signal_proc_from(tracer->proc, 17, &si);
}
// p a zombie with no thread left: 1 when its tracer has to see that first, told if it can now
int pt_told_first_locked(proc_t *p) {
  if (!pt_held_locked(p)) return 0;
  if (!thread_ends(p)) tell_end(p->ptracer, p, p->pid, p->status);
  return 1;
}
int pt_tid_kept_locked(int tid) {
  for (struct ended *e = ends; e; e = e->next) if (e->tid == tid) return 1;
  return 0;
}
void pt_reaped_locked(const proc_t *p) {
  for (struct ended **at = &ends; *at;) {
    struct ended *e = *at;
    if (e->proc != p) { at = &e->next; continue; }
    *at = e->next;
    free(e);
  }
}
// t ends, off its process's list: its own end kept for its tracer, its tracees let go
void pt_task_done_locked(vtask_t *t) {
  proc_t *p = t->proc;
  vtask_t *by = t->pt.tracer;
  t->pt.tracer = NULL;
  if (by && !t->superseded) {
    struct ended *e;
    if (t->tid == p->pid) p->ptracer = by;
    else if ((e = calloc(1, sizeof *e))) {
      *e = (struct ended){ends, by, p, t->tid, p->exiting ? p->status : t->exit_status};
      ends = e;
      tell_end(by, p, t->tid, e->status);
    }
  }
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (!q) continue;
    for (vtask_t *o = q->tasks; o; o = o->next)
      if (o->pt.tracer == t) {
        struct sinfo si = {.code = 0x80};
        if (o->pt.opts & O_EXITKILL) signal_task_from(o, 9, &si);
        unlink_tracee(o);
      }
    int freed = 0;
    for (struct ended **at = &ends; *at;) {
      struct ended *e = *at;
      if (e->tracer != t || e->proc != q) { at = &e->next; continue; }
      *at = e->next;
      free(e);
      freed = 1;
    }
    if (q->ptracer == t) { q->ptracer = NULL; freed = 1; }
    if (freed && !pt_held_locked(q)) released(q);
  }
}

// a stop or an end of a tracee of t's process (of t's own, __WNOTHREAD), for do_wait: its tid, its status and its
// process's time, or 0
int pt_wait_locked(vtask_t *t, int kind, int id, int options, int exits, int *any, int *status, uint64_t cpu[2]) {
  proc_t *me = t->proc;
  int own = (options & 0x20000000) != 0, keep = (options & 0x1000000) != 0;  // WNOWAIT
#define MINE(tr) (own ? (tr) == t : (tr) && (tr)->proc == me)
#define NAMED(tid_, p) (kind == 0 || (kind == 1 ? (tid_) == id : (p)->pgid == id))
  for (struct ended **at = &ends; *at; at = &(*at)->next) {
    struct ended *e = *at;
    if (!MINE(e->tracer) || !NAMED(e->tid, e->proc)) continue;
    *any = 1;
    if (!exits) continue;
    int tid = e->tid;
    proc_t *p = e->proc;
    *status = e->status;
    proc_cpu_both_locked(p, cpu);
    if (!keep) {
      *at = e->next;
      free(e);
      if (!thread_ends(p)) released(p);
    }
    return tid;
  }
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];
    if (!p) continue;
    for (vtask_t *o = p->tasks; o; o = o->next) {
      if (!MINE(o->pt.tracer) || !NAMED(o->tid, p)) continue;
      *any = 1;
      if (!o->pt.stopped || !o->pt.code || o->pt.listening || killed(o)) continue;
      *status = o->pt.code << 8 | 0x7f;
      proc_cpu_both_locked(p, cpu);
      if (!keep) o->pt.code = 0;
      return o->tid;
    }
    if (!MINE(p->ptracer) || p->parent == me || !NAMED(p->pid, p)) continue;  // (its child's end: do_wait's own)
    *any = 1;
    if (!exits || !p->zombie || p->ntasks || thread_ends(p)) continue;
    int pid = p->pid;
    *status = p->status;
    proc_cpu_both_locked(p, cpu);
    if (!keep) { p->ptracer = NULL; released(p); }
    return pid;
  }
  return 0;
#undef MINE
#undef NAMED
}

// ---- the tracer's side
// ptrace's attach access to a task with ids, caps, of process q (PTRACE_MODE_ATTACH_REALCREDS): the caller's real
// ids every id of its, it dumpable and no capability it may have that the caller may not; or CAP_SYS_PTRACE
int pt_may_attach(const vtask_t *t, const proc_t *q, const struct dkl_ids *b, const struct dkl_caps *bc) {
  if (q == t->proc || dkl_cap(&t->caps, 19)) return 1;
  const struct dkl_ids *a = &t->ids;
  return !__atomic_load_n(&q->pflags.undumpable, __ATOMIC_RELAXED) && a->r_uid == b->r_uid && a->r_uid == b->e_uid && a->r_uid == b->s_uid &&
         a->r_gid == b->r_gid && a->r_gid == b->e_gid && a->r_gid == b->s_gid && !(CAP_ALL & ~bc->noprm & t->caps.noprm);
}

static vtask_t *task_of(int tid) {
  for (int i = 0; i < MAXPROC; i++)
    for (vtask_t *o = procs[i] ? procs[i]->tasks : NULL; o; o = o->next) if (o->tid == tid && !o->dead && !o->superseded) return o;
  return NULL;
}
// t's tracee pid, stopped (running: or not)
static vtask_t *tracee_of(vtask_t *t, int pid, int running) {
  vtask_t *o = task_of(pid);
  return o && o->pt.tracer == t && (running || (o->pt.stopped && !o->pt.listening && !killed(o))) ? o : NULL;
}

static int64_t traceme(vtask_t *t) {
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc->parent;
  vtask_t *by = NULL;
  for (vtask_t *o = p && !p->zombie ? p->tasks : NULL; o; o = o->next)
    if (!o->dead && (!by || o->tid == t->proc->parent_tid)) by = o;  // (the thread that made it, or one of the others)
  int64_t r = 0;
  if (t->pt.tracer || !by || (!dkl_cap(&by->caps, 19) && (CAP_ALL & ~t->caps.noprm & by->caps.noprm))) r = -EPERM;
  else link_tracee(t, by, 0, 0);
  pthread_mutex_unlock(&proc_lock);
  return r;
}

static int64_t attach(vtask_t *t, int pid, int seize, uint64_t addr, uint64_t opts) {
  pthread_mutex_lock(&proc_lock);
  vtask_t *o = task_of(pid);
  int64_t r = 0;
  if (!o) r = proc_by_pid(pid) ? -EPERM : -ESRCH;  // (a zombie: there, not to be traced)
  else if (seize && (addr || (opts & ~(uint64_t)O_KNOWN))) r = -EIO;
  else if (o->proc == t->proc || o->proc->zombie || o->pt.tracer) r = -EPERM;
  else {
    pthread_mutex_lock(&dkl_ids_mu);
    if (!pt_may_attach(t, o->proc, &o->ids, &o->caps)) r = -EPERM;
    pthread_mutex_unlock(&dkl_ids_mu);
  }
  if (!r) {
    link_tracee(o, t, seize, seize ? (uint32_t)opts : 0);
    if (!seize) {
      struct sinfo si = {.code = 0x80};
      signal_task_from(o, 19, &si);
    }
    // one its process's stop holds (or is about to: not one in vfork, that waits on) is ptrace's before the call returns
    int waiting = o->proc->stopped && !o->vfork_held;
    pthread_cond_broadcast(&proc_cond);
    while (waiting && !t->dead && (o = task_of(pid)) && o->pt.tracer == t && !o->pt.stopped && !killed(o)) pthread_cond_wait(&proc_cond, &proc_lock);
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// a register set of o's (stopped, proc_lock held), as its architecture has it: its size, 0 for one there is not
static size_t regset(vtask_t *o, int type, uint8_t buf[FEX_XSTATE], size_t *unit) {
  const struct pt *s = &o->pt;
  *unit = 8;
  if (o->fex) {
    int compat = o->mm->x86 == X86_32;
    if (type == NT_PRSTATUS && !compat) { memcpy(buf, s->regs, FEX_USER_REGS * 8); return FEX_USER_REGS * 8; }
    if (type == NT_PRSTATUS) {
      uint32_t w[17];
      pt_regs32(s->regs, w);
      memcpy(buf, w, sizeof w);
      *unit = 4;
      return sizeof w;
    }
    if (type != NT_X86_XSTATE && (type != NT_PRFPREG || compat)) return 0;
    fex_user_fp(o->fex, buf);
    return type == NT_PRFPREG ? 512 : FEX_XSTATE;
  }
  switch (type) {
    case NT_PRSTATUS: memcpy(buf, s->regs, 34 * 8); return 34 * 8;
    case NT_PRFPREG: {  // user_fpsimd_state
      uint32_t c[4] = {(uint32_t)o->parked.fpsr, (uint32_t)o->parked.fpcr};
      memcpy(buf, o->parked.q, 512);
      memcpy(buf + 512, c, sizeof c);
      *unit = 4;
      return 528;
    }
    case NT_ARM_TLS: memcpy(buf, &o->parked.tpidr, 8); return 8;
    case NT_ARM_SYSTEM_CALL: memcpy(buf, &s->nr, 4); *unit = 4; return 4;
    case NT_ARM_HW_BREAK: case NT_ARM_HW_WATCH: get_hwdebug(o, type == NT_ARM_HW_WATCH, buf); *unit = 4; return 264;
  }
  return 0;
}
// i386's user_regs_struct, of x86-64's
// ebx ecx edx esi edi ebp eax ds es fs gs orig_eax eip cs eflags esp ss
static const uint8_t of32[17] = {5, 11, 12, 13, 14, 4, 10, 23, 24, 25, 26, 15, 16, 17, 18, 19, 20};
void pt_regs32(const uint64_t r[FEX_USER_REGS], uint32_t w[17]) {
  for (int k = 0; k < 17; k++) w[k] = (uint32_t)r[of32[k]];
}

static void regs_of32(const uint32_t w[17], uint64_t r[FEX_USER_REGS]) {
  for (int k = 0; k < 17; k++) r[of32[k]] = k == 11 ? (uint64_t)(int32_t)w[k] : w[k];  // (orig_eax: -1 no call)
}

// x86 registers v for o (stopped, proc_lock held): 0, or -EIO for selectors and bases Linux refuses, or for another
// mode's code or stack (FEX runs a program in the one it began in)
static int64_t put_user_regs(vtask_t *o, const uint64_t v[FEX_USER_REGS]) {
  int compat = o->mm->x86 == X86_32;
  const uint64_t *was = o->pt.regs;
  static const uint8_t data[] = {23, 24, 25, 26};
  if ((uint16_t)v[17] != was[17] || (uint16_t)v[20] != was[20]) return -EIO;
  for (int k = 0; k < 4; k++) if ((uint16_t)v[data[k]] && (v[data[k]] & 3) != 3) return -EIO;
  if (!compat && (v[21] >= X86_LIMIT || v[22] >= X86_LIMIT)) return -EIO;
  memcpy(o->pt.regs, v, FEX_USER_REGS * 8);
  o->pt.nr = (int)v[FEX_ORIG_RAX];
  o->pt.dirty = 1;
  return 0;
}
// a register set written, buf all of it (n bytes were given, the rest as it was): 0, or -errno
static int64_t put_regset(vtask_t *o, int type, const uint8_t buf[FEX_XSTATE], size_t n) {
  struct pt *s = &o->pt;
  if (o->fex) {
    uint64_t v[FEX_USER_REGS];
    if (type == NT_PRSTATUS && o->mm->x86 == X86_32) {
      uint32_t w[17];
      memcpy(w, buf, sizeof w);
      memcpy(v, s->regs, sizeof v);
      regs_of32(w, v);
    } else memcpy(v, buf, sizeof v);
    if (type == NT_PRSTATUS) return put_user_regs(o, v);
    if (n != (type == NT_PRFPREG ? 512 : FEX_XSTATE)) return type == NT_PRFPREG ? -EINVAL : -EFAULT;
    return fex_set_user_fp(o->fex, buf, n);
  }
  switch (type) {
    case NT_PRSTATUS: {  // (of the PSTATE, the flags: another exception level, or a mask, is refused)
      uint64_t v[34];
      memcpy(v, buf, sizeof v);
      if (v[33] & 0x3df) return -EINVAL;
      v[33] = (s->regs[33] & ~0xF0000000ull) | (v[33] & 0xF0000000ull);
      memcpy(s->regs, v, sizeof v);
      s->dirty = 1;
      break;
    }
    case NT_PRFPREG: {
      uint32_t c[2];
      memcpy(o->parked.q, buf, 512);
      memcpy(c, buf + 512, sizeof c);
      o->parked.fpsr = c[0];
      o->parked.fpcr = c[1];
      break;
    }
    case NT_ARM_TLS: memcpy(&o->parked.tpidr, buf, 8); break;
    case NT_ARM_SYSTEM_CALL: memcpy(&s->nr, buf, 4); s->dirty = 1; break;
    case NT_ARM_HW_BREAK: case NT_ARM_HW_WATCH: return put_hwdebug(o, type == NT_ARM_HW_WATCH, buf, n);
  }
  return 0;
}

// PTRACE_GET_SYSCALL_INFO's struct ptrace_syscall_info: its size
static size_t syscall_info(const vtask_t *o, uint8_t out[88]) {
  const struct pt *s = &o->pt;
  int x86 = o->mm->x86, code = 0;
  uint64_t args[6];
  memset(out, 0, 88);
  uint32_t arch = x86 == X86_64 ? AUDIT_ARCH_X86_64 : x86 == X86_32 ? AUDIT_ARCH_I386 : AUDIT_ARCH_AARCH64;
  memcpy(out + 4, &arch, 4);
  memcpy(out + 8, &s->regs[x86 ? FEX_RIP : 32], 8);
  memcpy(out + 16, &s->regs[x86 ? FEX_RSP : 31], 8);
  if (s->has_si) memcpy(&code, s->si + 8, 4);
  if (code == 0x85 && s->at == AT_EXIT) {
    int64_t v = (int64_t)s->regs[x86 ? FEX_RAX : 0];
    if (x86 == X86_32) v = (int32_t)v;
    out[0] = 2;
    memcpy(out + 24, &v, 8);
    out[32] = v < 0 && v >= -4095;
    return 33;
  }
  if (!(code == 0x85 && s->at == AT_ENTRY) && code != (PT_SECCOMP << 8 | 5)) return 24;
  static const uint8_t at64[6] = {14, 13, 12, 7, 9, 8}, at32[6] = {5, 11, 12, 13, 14, 4};
  for (int k = 0; k < 6; k++) args[k] = s->regs[x86 == X86_64 ? at64[k] : x86 ? at32[k] : k];
  uint64_t nr = x86 == X86_32 ? (uint32_t)s->nr : (uint64_t)(int64_t)s->nr;
  memcpy(out + 24, &nr, 8);
  memcpy(out + 32, args, sizeof args);
  if (s->at == AT_ENTRY) { out[0] = 1; return 80; }
  uint32_t data = (uint32_t)s->msg;
  out[0] = 3;
  memcpy(out + 80, &data, 4);
  return 84;
}

// an i386 tracer's siginfo: three words, then the union four bytes earlier than x86-64's
static void si_to32(uint8_t si[128]) { memmove(si + 12, si + 16, 112); memset(si + 124, 0, 4); }
static void si_from32(uint8_t si[128]) { memmove(si + 16, si + 12, 112); memset(si + 12, 0, 4); }

// a word at addr in a tracee's memory, whatever the protection of its pages (Linux's FOLL_FORCE)
static int force(mm_t *m, uint64_t addr, uint8_t *b, size_t n, int write) {
  size_t first = PG - (addr & (PG - 1));
  if (first > n) first = n;
  return mm_force(m, addr, b, first, write) || (first < n && mm_force(m, addr + first, b + first, n - first, write));
}

int64_t do_ptrace(vtask_t *t, uint64_t req, int pid, uint64_t addr, uint64_t data) {
  mm_t *m = t->mm;
  int compat = m->x86 == X86_32, sig = (int)data;
  size_t word = compat ? 4 : 8;
  if (req == TRACEME) return traceme(t);
  if (req == ATTACH || req == SEIZE) return attach(t, pid, req == SEIZE, addr, data);
  pthread_mutex_lock(&proc_lock);
  vtask_t *o = tracee_of(t, pid, req == KILL_ || req == INTERRUPT);
  if (!o) { pthread_mutex_unlock(&proc_lock); return -ESRCH; }
  struct pt *s = &o->pt;
  // what is answered from o's state is copied here, and written to the tracer once proc_lock is let go
  uint8_t buf[FEX_XSTATE];
  size_t n = 0;
  int64_t r = 0;
  switch (req) {
    case PEEKTEXT: case PEEKDATA: case POKETEXT: case POKEDATA: {
      int write = req == POKETEXT || req == POKEDATA;
      memcpy(buf, &data, word);
      mm_t *om = o->mm;
      __atomic_add_fetch(&om->users, 1, __ATOMIC_SEQ_CST);
      pthread_mutex_unlock(&proc_lock);
      r = force(om, addr, buf, word, write) ? -EIO : 0;
      mm_put(om);
      return r || write ? r : user_write(m, data, buf, word) ? -EFAULT : 0;
    }
    case PEEKUSER: {  // struct user's words: the registers, the debug registers, the rest 0
      if (!m->x86 || (addr & (word - 1)) || addr >= (compat ? 284 : 928)) { r = -EIO; break; }
      uint32_t w[17];
      pt_regs32(s->regs, w);
      memset(buf, 0, 8);
      if (compat && addr < sizeof w) memcpy(buf, (uint8_t *)w + addr, 4);
      else if (!compat && addr < FEX_USER_REGS * 8) memcpy(buf, (uint8_t *)s->regs + addr, 8);
      size_t dr = compat ? 252 : 848;
      if (addr >= dr && addr < dr + 8 * word) { uint64_t v = get_dr(o, (int)((addr - dr) / word)); memcpy(buf, &v, 8); }
      n = word;
      break;
    }
    case POKEUSER: {
      size_t regs = compat ? 17 * 4 : FEX_USER_REGS * 8, dr = compat ? 252 : 848;
      if (compat) data = (uint32_t)data;
      if (!m->x86 || !o->fex || (addr & (word - 1))) r = -EIO;
      else if (addr < regs) {
        uint64_t v[FEX_USER_REGS];
        memcpy(v, s->regs, sizeof v);
        if (compat) v[of32[addr / 4]] = addr / 4 == 11 ? (uint64_t)(int32_t)data : data;
        else v[addr / 8] = data;
        r = put_user_regs(o, v);
      } else r = addr < dr || addr >= dr + 8 * word ? -EIO : put_dr(o, (int)((addr - dr) / word), data);
      break;
    }
    case SETREGS: case SETFPREGS: case SETFPXREGS: {
      int fx = req != SETREGS;  // (FXSAVE's area: an i386 program's by a request of its own)
      size_t size = fx ? 512 : compat ? 17 * 4 : FEX_USER_REGS * 8;
      if (!m->x86 || !o->fex || (fx && req != (compat ? SETFPXREGS : SETFPREGS))) { r = -EIO; break; }
      pthread_mutex_unlock(&proc_lock);
      if (user_read(m, data, buf, size)) return -EFAULT;
      pthread_mutex_lock(&proc_lock);
      if (!(o = tracee_of(t, pid, 0))) { r = -ESRCH; break; }
      if (fx) { r = fex_set_user_fp(o->fex, buf, size); break; }
      uint64_t v[FEX_USER_REGS];
      if (compat) {
        uint32_t w[17];
        memcpy(w, buf, sizeof w);
        memcpy(v, o->pt.regs, sizeof v);
        regs_of32(w, v);
      } else memcpy(v, buf, sizeof v);
      r = put_user_regs(o, v);
      break;
    }
    case GETREGS:
      if (!m->x86 || !o->fex) { r = -EIO; break; }
      if (compat) {
        uint32_t w[17];
        pt_regs32(s->regs, w);
        memcpy(buf, w, n = sizeof w);
      } else memcpy(buf, s->regs, n = FEX_USER_REGS * 8);
      break;
    case GETFPREGS: case GETFPXREGS:
      if (!m->x86 || !o->fex || req != (compat ? GETFPXREGS : GETFPREGS)) { r = -EIO; break; }
      fex_user_fp(o->fex, buf);
      n = 512;
      break;
    case GETREGSET: case SETREGSET: {
      uint64_t v[2] = {0, 0};
      pthread_mutex_unlock(&proc_lock);
      if (compat) {
        uint32_t w[2];
        if (user_read(m, data, w, sizeof w)) return -EFAULT;
        v[0] = w[0]; v[1] = w[1];
      } else if (user_read(m, data, v, sizeof v)) return -EFAULT;
      uint8_t in[FEX_XSTATE];
      size_t unit = 8, given = v[1] < sizeof in ? v[1] : sizeof in;
      int set = req == SETREGSET, bad = set && user_read(m, v[0], in, given);
      pthread_mutex_lock(&proc_lock);
      if ((o = tracee_of(t, pid, 0))) n = regset(o, (int)addr, buf, &unit);
      if (!o) r = -ESRCH;
      else if (!n || v[1] % unit) r = -EINVAL;
      if (n > given) n = given;
      if (!r && set && bad) r = -EFAULT;
      else if (!r && set) {
        memcpy(buf, in, n);
        r = put_regset(o, (int)addr, buf, n);
      }
      pthread_mutex_unlock(&proc_lock);
      if (r) return r;
      uint64_t len = n;
      return (!set && user_write(m, v[0], buf, n)) || user_write(m, data + word, &len, word) ? -EFAULT : 0;
    }
    case GET_SYSCALL_INFO: {
      size_t size = syscall_info(o, buf);
      pthread_mutex_unlock(&proc_lock);
      return user_write(m, data, buf, addr < size ? addr : size) ? -EFAULT : (int64_t)size;
    }
    case GETEVENTMSG: memcpy(buf, &s->msg, 8); n = word; break;
    case GETSIGINFO:
      if (!s->has_si) { r = -EINVAL; break; }
      memcpy(buf, s->si, 128);
      if (compat) si_to32(buf);
      n = 128;
      break;
    case SETSIGINFO:
      pthread_mutex_unlock(&proc_lock);
      if (user_read(m, data, buf, 128)) return -EFAULT;
      if (compat) si_from32(buf);
      pthread_mutex_lock(&proc_lock);
      if (!(o = tracee_of(t, pid, 0))) r = -ESRCH;
      else if (!o->pt.has_si) r = -EINVAL;
      else memcpy(o->pt.si, buf, 128);
      break;
    case GETSIGMASK: {
      if (addr != 8) { r = -EINVAL; break; }
      uint64_t mask = o->in_suspend ? o->suspend_mask : o->blocked;
      memcpy(buf, &mask, 8);
      n = 8;
      break;
    }
    case SETSIGMASK: {
      uint64_t mask;
      if (addr != 8) { r = -EINVAL; break; }
      pthread_mutex_unlock(&proc_lock);
      if (user_read(m, data, &mask, 8)) return -EFAULT;
      pthread_mutex_lock(&proc_lock);
      if (!(o = tracee_of(t, pid, 0))) { r = -ESRCH; break; }
      o->blocked = mask & ~UNBLOCKABLE;
      o->in_suspend = 0;
      break;
    }
    case SETOPTIONS:
      if (data & ~(uint64_t)O_KNOWN) r = -EINVAL;
      else __atomic_store_n(&s->opts, (uint32_t)data, __ATOMIC_RELAXED);
      break;
    case CONT: case SYSCALL_: case DETACH: case SINGLESTEP:
      if (data > 64) { r = -EIO; break; }
      __atomic_store_n(&s->step, req == SINGLESTEP, __ATOMIC_RELAXED);
      __atomic_store_n(&s->sys, req == SYSCALL_, __ATOMIC_RELAXED);
      let_go(o, sig);
      if (req == DETACH) unlink_tracee(o);
      break;
    case KILL_: {
      struct sinfo si = {0, t->proc->pid, (int32_t)t->ids.r_uid, 0, 0};
      signal_task_from(o, 9, &si);
      break;
    }
    case INTERRUPT:
      if (!s->seized) r = -EIO;
      else trap(o, TRAP_STOP);
      break;
    case LISTEN: {  // it stays stopped, and tells of its process's next stop or continue
      int code = 0;
      if (s->has_si) memcpy(&code, s->si + 8, 4);
      if (!s->seized || code >> 8 != EVENT_STOP) { r = -EIO; break; }
      s->listening = 1;
      if (s->trap & TRAP_NOTIFY) let_go(o, 0);
      break;
    }
    default: r = -EIO;
  }
  pthread_mutex_unlock(&proc_lock);
  if (!r && n && user_write(m, data, buf, n)) r = -EFAULT;
  return r;
}

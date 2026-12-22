// seccomp: a thread's system calls filtered as Linux filters them. SECCOMP_MODE_STRICT allows read, write,
// exit and rt_sigreturn only (another call ends the thread, as SIGKILL); SECCOMP_MODE_FILTER runs each
// classic BPF program of the thread's stack over the call's seccomp_data (its number, its architecture's
// AUDIT_ARCH_*, the address after its svc, its six arguments) and takes the action of highest precedence:
// KILL_PROCESS, KILL_THREAD, TRAP (SIGSYS with si_syscall, si_arch and si_call_addr, the call not made),
// ERRNO, USER_NOTIF (no listener can be had here: ENOSYS, as Linux's for a filter without one), TRACE (no
// tracer here: ENOSYS, as Linux's without one), LOG and ALLOW. A program is checked as Linux checks one
// (bpf_check_classic's rules, then seccomp's subset of instructions) and kept as it came. Filters stack (a
// new one runs too, the old ones still); a thread's go with a fork and a clone to the new one, stay through
// an exec, and TSYNC puts one on the process's every thread. The calls' entry (vm/syscall.c) asks
// seccomp_entry, which takes the architecture and its number: an x86-64 program's calls are judged by theirs.
#include "vm.h"

// (results in Linux's numbers: the guest's errno; those the Mac numbers alike, EINVAL and the like, by name)

#define BPF_MAXINSNS 4096
#define MAX_INSNS_PER_PATH 32768  // (a stack's instructions, each filter counted 4 more, at most: ENOMEM past)
enum {
  LD = 0x00, LDX = 0x01, ST = 0x02, STX = 0x03, ALU = 0x04, JMP = 0x05, RET = 0x06, MISC = 0x07,
  W = 0x00, IMM = 0x00, ABS = 0x20, MEM = 0x60, LEN = 0x80, K = 0x00, X = 0x08, A = 0x10,
  ADD = 0x00, SUB = 0x10, MUL = 0x20, DIV = 0x30, OR = 0x40, AND = 0x50, LSH = 0x60, RSH = 0x70, NEG = 0x80, XOR = 0xa0,
  JA = 0x00, JEQ = 0x10, JGT = 0x20, JGE = 0x30, JSET = 0x40, TAX = 0x00, TXA = 0x80,
};
#define RET_KILL_PROCESS 0x80000000u
#define RET_KILL_THREAD 0x00000000u
#define RET_TRAP 0x00030000u
#define RET_ERRNO 0x00050000u
#define RET_USER_NOTIF 0x7fc00000u
#define RET_TRACE 0x7ff00000u
#define RET_LOG 0x7ffc0000u
#define RET_ALLOW 0x7fff0000u
#define RET_ACTION_FULL 0xffff0000u
#define RET_DATA 0x0000ffffu

struct sc_insn { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct sc_filter {
  int refs;
  struct sc_filter *prev;  // the one under it in the stack (a reference held)
  int len, depth;          // its instructions; the stack's filters with it (Seccomp_filters)
  struct sc_insn insns[];
};

static void filter_put(struct sc_filter *f) {
  while (f && __atomic_sub_fetch(&f->refs, 1, __ATOMIC_ACQ_REL) == 0) {
    struct sc_filter *prev = f->prev;
    free(f);
    f = prev;
  }
}
static struct sc_filter *filter_get(struct sc_filter *f) {
  if (f) __atomic_add_fetch(&f->refs, 1, __ATOMIC_RELAXED);
  return f;
}

// whether a program is one Linux takes: bpf_check_classic's rules (its length; an instruction it knows,
// for seccomp one of seccomp's; no division by a constant 0, nor a shift of 32 or more; a scratch word of
// the 16; jumps within it; a RET last; no scratch word read before something stored it on every way to
// that read), then seccomp's (a load of seccomp_data only, a whole aligned 32-bit word of it)
static int check(const struct sc_insn *f, int len) {
  if (len <= 0 || len > BPF_MAXINSNS) return -EINVAL;
  for (int pc = 0; pc < len; pc++) {
    uint16_t c = f[pc].code;
    uint32_t k = f[pc].k;
    switch (c) {
      case LD | W | ABS: if (k >= 64 || (k & 3)) return -EINVAL; break;
      case LD | W | LEN: case LDX | W | LEN: case LD | IMM: case LDX | IMM: case MISC | TAX: case MISC | TXA:
      case RET | K: case RET | A: case ALU | NEG: break;
      case ALU | ADD | K: case ALU | ADD | X: case ALU | SUB | K: case ALU | SUB | X: case ALU | MUL | K: case ALU | MUL | X:
      case ALU | DIV | X: case ALU | AND | K: case ALU | AND | X: case ALU | OR | K: case ALU | OR | X:
      case ALU | XOR | K: case ALU | XOR | X: case ALU | LSH | X: case ALU | RSH | X: break;
      case ALU | DIV | K: if (!k) return -EINVAL; break;
      case ALU | LSH | K: case ALU | RSH | K: if (k >= 32) return -EINVAL; break;
      case LD | MEM: case LDX | MEM: case ST: case STX: if (k >= 16) return -EINVAL; break;
      case JMP | JA: if (k >= (uint32_t)(len - pc - 1)) return -EINVAL; break;
      case JMP | JEQ | K: case JMP | JEQ | X: case JMP | JGT | K: case JMP | JGT | X: case JMP | JGE | K: case JMP | JGE | X:
      case JMP | JSET | K: case JMP | JSET | X:
        if (pc + f[pc].jt + 1 >= len || pc + f[pc].jf + 1 >= len) return -EINVAL;
        break;
      default: return -EINVAL;  // (one Linux's classic BPF has but seccomp not, MOD among them, or none)
    }
  }
  if (f[len - 1].code != (RET | K) && f[len - 1].code != (RET | A)) return -EINVAL;
  // scratch words stored before each read on every way there (check_load_and_stores)
  uint16_t *masks = malloc((size_t)len * sizeof *masks);
  if (!masks) return -ENOMEM;
  memset(masks, 0xff, (size_t)len * sizeof *masks);
  uint16_t valid = 0;
  int r = 0;
  for (int pc = 0; pc < len && !r; pc++) {
    valid &= masks[pc];
    uint16_t c = f[pc].code;
    if (c == ST || c == STX) valid |= (uint16_t)(1u << f[pc].k);
    else if ((c == (LD | MEM) || c == (LDX | MEM)) && !(valid & (1u << f[pc].k))) r = -EINVAL;
    else if (c == (JMP | JA)) { masks[pc + 1 + f[pc].k] &= valid; valid = 0xffff; }
    else if ((c & 0x07) == JMP) { masks[pc + 1 + f[pc].jt] &= valid; masks[pc + 1 + f[pc].jf] &= valid; valid = 0xffff; }
  }
  free(masks);
  return r;
}

// a program's result over seccomp_data d (16 words, as the guest's memory has it)
static uint32_t run(const struct sc_filter *f, const uint32_t d[16]) {
  uint32_t a = 0, x = 0, m[16] = {0};
  for (int pc = 0; pc < f->len; pc++) {
    const struct sc_insn *i = &f->insns[pc];
    uint32_t k = i->k, v = (i->code & X) ? x : k;
    switch (i->code) {
      case LD | W | ABS: a = d[k / 4]; break;
      case LD | W | LEN: a = 64; break;
      case LDX | W | LEN: x = 64; break;
      case LD | IMM: a = k; break;
      case LDX | IMM: x = k; break;
      case LD | MEM: a = m[k]; break;
      case LDX | MEM: x = m[k]; break;
      case ST: m[k] = a; break;
      case STX: m[k] = x; break;
      case MISC | TAX: x = a; break;
      case MISC | TXA: a = x; break;
      case ALU | NEG: a = -a; break;
      case ALU | ADD | K: case ALU | ADD | X: a += v; break;
      case ALU | SUB | K: case ALU | SUB | X: a -= v; break;
      case ALU | MUL | K: case ALU | MUL | X: a *= v; break;
      case ALU | DIV | K: case ALU | DIV | X:
        if (!v) return 0;  // (by an X of 0: the program's result 0, as Linux's for classic BPF)
        a /= v;
        break;
      case ALU | AND | K: case ALU | AND | X: a &= v; break;
      case ALU | OR | K: case ALU | OR | X: a |= v; break;
      case ALU | XOR | K: case ALU | XOR | X: a ^= v; break;
      case ALU | LSH | K: case ALU | LSH | X: a <<= (v & 31); break;
      case ALU | RSH | K: case ALU | RSH | X: a >>= (v & 31); break;
      case JMP | JA: pc += (int)k; break;
      case JMP | JEQ | K: case JMP | JEQ | X: pc += a == v ? i->jt : i->jf; break;
      case JMP | JGT | K: case JMP | JGT | X: pc += a > v ? i->jt : i->jf; break;
      case JMP | JGE | K: case JMP | JGE | X: pc += a >= v ? i->jt : i->jf; break;
      case JMP | JSET | K: case JMP | JSET | X: pc += (a & v) ? i->jt : i->jf; break;
      case RET | K: return k;
      case RET | A: return a;
    }
  }
  return 0;  // (never: a checked program ends in a RET)
}

// (proc_lock held) whether thread t's own way out kills its process: no other thread of it left to run
static int last_thread(vtask_t *t) {
  for (vtask_t *o = t->proc->tasks; o; o = o->next) if (o != t && !o->dead) return 0;
  return 1;
}
// t ended by sig (a filter's KILL_THREAD, SIGSYS; strict mode's, SIGKILL): the thread alone, or its process
// with sig when it was the last one (or for KILL_PROCESS). 2: the thread is done; 3: the whole process
static int end_with(vtask_t *t, int sig, int process) {
  pthread_mutex_lock(&proc_lock);
  if (process || last_thread(t)) {
    t->proc->exiting = 1;
    proc_exit_locked(t->proc, sig);
    pthread_mutex_unlock(&proc_lock);
    return 3;
  }
  t->exit_status = sig;
  pthread_mutex_unlock(&proc_lock);
  return 2;
}

int seccomp_entry(vtask_t *t, uint32_t arch, int nr, const uint64_t args[6], uint64_t ip, int64_t *ret) {
  int mode = __atomic_load_n(&t->sc_mode, __ATOMIC_ACQUIRE);
  if (!mode) return 0;
  if (mode == 1) {  // strict: read, write, exit, rt_sigreturn (the architecture's numbers)
    int ok = arch == AUDIT_ARCH_I386 ? (nr == 3 || nr == 4 || nr == 1 || nr == 119 || nr == 173) :
             arch == AUDIT_ARCH_X86_64 ? (nr == 0 || nr == 1 || nr == 60 || nr == 15) : (nr == 63 || nr == 64 || nr == 93 || nr == 139);
    return ok ? 0 : end_with(t, 9, 0);
  }
  uint32_t d[16];
  d[0] = (uint32_t)nr; d[1] = arch; d[2] = (uint32_t)ip; d[3] = (uint32_t)(ip >> 32);
  for (int k = 0; k < 6; k++) { d[4 + 2 * k] = (uint32_t)args[k]; d[5 + 2 * k] = (uint32_t)(args[k] >> 32); }
  // every filter of the stack, the action of highest precedence taken (KILL_PROCESS's sign bit first)
  uint32_t res = RET_ALLOW;
  for (struct sc_filter *f = __atomic_load_n(&t->sc_filter, __ATOMIC_ACQUIRE); f; f = f->prev) {
    uint32_t r = run(f, d);
    if ((int32_t)(r & RET_ACTION_FULL) < (int32_t)(res & RET_ACTION_FULL)) res = r;
  }
  uint32_t data = res & RET_DATA;
  switch (res & RET_ACTION_FULL) {
    case RET_ALLOW: case RET_LOG: return 0;
    case RET_ERRNO: *ret = -(int64_t)(data > 4095 ? 4095 : data); return 1;
    case RET_TRACE:  // its tracer's to see (PTRACE_O_TRACESECCOMP), and then made
      if (t->pt.rechecked) return 0;
      if (pt_event(t, PT_SECCOMP, data)) return pt_killed(t) ? 2 : !t->pt.written ? 0 : t->pt.nr == -1 ? 5 : 4;
      // fallthrough
    case RET_USER_NOTIF: *ret = -38; return 1;  // ENOSYS (no tracer, no listener: Linux's then)
    case RET_TRAP: {  // SIGSYS forced (unblocked, and its default if ignored or blocked); the call not made
      pthread_mutex_lock(&proc_lock);
      proc_t *p = t->proc;
      if (p->act[31].handler == 1 || (t->blocked & SIGBIT(31))) p->act[31].handler = 0;
      t->blocked &= ~SIGBIT(31);
      t->fault_sig = 31; t->fault_code = 1; t->fault_addr = ip;  // SYS_SECCOMP, si_call_addr
      t->fault_errno = (int)data; t->fault_sysno = nr; t->fault_arch = arch;
      struct sinfo si = {.code = 1};  // (its siginfo's call address, number and architecture: deliver's, by fault_sig)
      signal_task_from(t, 31, &si);
      pthread_mutex_unlock(&proc_lock);
      *ret = (int64_t)args[0];  // (its registers as they were: x0 the first argument still)
      return 1;
    }
    case RET_KILL_THREAD: return end_with(t, 31, 0);
    default: return end_with(t, 31, 1);  // KILL_PROCESS, and an action Linux has not
  }
}

// --seccomp FILE: the container's profile (a Docker one, made into a program by the server: DklCore's
// Seccomp.swift), read as the options are (the sandbox lets none of the server's files be read after), checked
// as Linux checks one, and put on the first process before it runs, as runc puts one on before its exec.
// 0, or -1 for a file not there or not a program Linux would take (said on stderr)
static struct sc_filter *initial;
int seccomp_load(const char *path) {
  FILE *fp = fopen(path, "rb");
  if (!fp) { fprintf(stderr, "dockless: --seccomp %s: %s\n", path, strerror(errno)); return -1; }
  struct sc_filter *f = NULL;
  long n = -1;
  if (!fseek(fp, 0, SEEK_END) && (n = ftell(fp)) > 0 && !fseek(fp, 0, SEEK_SET) && n % 8 == 0 && n / 8 <= BPF_MAXINSNS) {
    f = calloc(1, sizeof *f + (size_t)n);
    if (f && fread(f->insns, 1, (size_t)n, fp) != (size_t)n) { free(f); f = NULL; }
  }
  fclose(fp);
  if (f) { f->refs = 1; f->len = (int)(n / 8); f->depth = 1; }
  if (!f || check(f->insns, f->len)) {
    fprintf(stderr, "dockless: --seccomp %s: not a seccomp filter (%ld bytes%s)\n", path, n, f ? ", refused as Linux refuses one" : "");
    free(f);
    return -1;
  }
  filter_put(initial);
  initial = f;
  return 0;
}
void seccomp_start(vtask_t *t) {
  if (!initial) return;
  t->sc_filter = filter_get(initial);
  t->sc_mode = 2;
}

// a new thread or process's first one (to) made by from: its mode and filters
void seccomp_fork(vtask_t *from, vtask_t *to) {
  to->sc_mode = from->sc_mode;
  to->sc_filter = filter_get(__atomic_load_n(&from->sc_filter, __ATOMIC_ACQUIRE));
}
// t gone: its filters let go
void seccomp_drop(vtask_t *t) {
  filter_put(t->sc_filter);
  t->sc_filter = NULL;
}
// /proc/<pid>/status's Seccomp and Seccomp_filters
int seccomp_status(vtask_t *t, int *filters) {
  struct sc_filter *f = __atomic_load_n(&t->sc_filter, __ATOMIC_ACQUIRE);
  *filters = f ? f->depth : 0;
  return __atomic_load_n(&t->sc_mode, __ATOMIC_ACQUIRE);
}

// (proc_lock held) whether a is b's or one under it: nothing (no filter) is under every one
static int is_ancestor(const struct sc_filter *a, const struct sc_filter *b) {
  if (!a) return 1;
  for (; b; b = b->prev) if (a == b) return 1;
  return 0;
}

#define FLAG_TSYNC 1
#define FLAG_LOG 2
#define FLAG_SPEC_ALLOW 4
#define FLAG_NEW_LISTENER 8
#define FLAG_TSYNC_ESRCH 16
#define FLAG_WAIT_KILLABLE_RECV 32

// SECCOMP_SET_MODE_FILTER: the program at uargs (struct sock_fprog) on t's stack. Linux's order: the flags
// (NEW_LISTENER none here, as a kernel without listeners: EINVAL); the program's header, its length, then
// no_new_privs or CAP_SYS_ADMIN (EACCES), the program itself and its check; strict mode (EINVAL), the stack's
// length (ENOMEM), the other threads for TSYNC (one not on this stack: its tid, or ESRCH with TSYNC_ESRCH)
static int64_t set_filter(vtask_t *t, unsigned flags, uint64_t uargs) {
  if (flags & ~0x3fu) return -EINVAL;
  if (flags & FLAG_NEW_LISTENER) return -EINVAL;
  struct { uint16_t len; uint16_t pad[3]; uint64_t filter; } prog;
  if (t->mm->x86 == X86_32) {
    struct { uint16_t len, pad; uint32_t filter; } p;
    if (user_read(t->mm, uargs, &p, sizeof p)) return -EFAULT;
    prog.len = p.len; prog.filter = p.filter;
  } else if (user_read(t->mm, uargs, &prog, sizeof prog)) return -EFAULT;
  if (!prog.len || prog.len > BPF_MAXINSNS) return -EINVAL;
  pthread_mutex_lock(&dkl_ids_mu);
  int nnp = t->ids.no_new_privs;  // (the thread's own, as Linux's)
  pthread_mutex_unlock(&dkl_ids_mu);
  if (!nnp && !dkl_cap(&t->caps, 21)) return -EACCES;  // CAP_SYS_ADMIN
  struct sc_filter *f = calloc(1, sizeof *f + (size_t)prog.len * sizeof(struct sc_insn));
  if (!f) return -ENOMEM;
  f->refs = 1; f->len = prog.len;
  if (user_read(t->mm, prog.filter, f->insns, (size_t)prog.len * sizeof(struct sc_insn))) { free(f); return -EFAULT; }
  int c = check(f->insns, f->len);
  if (c) { free(f); return c; }
  pthread_mutex_lock(&proc_lock);
  struct sc_filter *top = t->sc_filter;
  int64_t r = 0;
  int total = f->len;
  for (struct sc_filter *w = top; w; w = w->prev) total += w->len + 4;
  if (t->sc_mode == 1) r = -EINVAL;
  else if (total > MAX_INSNS_PER_PATH) r = -ENOMEM;
  for (vtask_t *o = t->proc->tasks; !r && (flags & FLAG_TSYNC) && o; o = o->next) {
    if (o == t || o->dead) continue;
    if (o->sc_mode == 0 || (o->sc_mode == 2 && is_ancestor(o->sc_filter, top))) continue;
    r = (flags & FLAG_TSYNC_ESRCH) ? -ESRCH : o->tid;  // (one gone its own way: none synced)
  }
  if (!r) {
    f->prev = top;  // (t's reference to the old top, the new one's now)
    f->depth = (top ? top->depth : 0) + 1;
    __atomic_store_n(&t->sc_filter, f, __ATOMIC_RELEASE);
    __atomic_store_n(&t->sc_mode, 2, __ATOMIC_RELEASE);
    for (vtask_t *o = t->proc->tasks; (flags & FLAG_TSYNC) && o; o = o->next) {
      if (o == t || o->dead) continue;
      struct sc_filter *was = o->sc_filter;
      __atomic_store_n(&o->sc_filter, filter_get(f), __ATOMIC_RELEASE);
      __atomic_store_n(&o->sc_mode, 2, __ATOMIC_RELEASE);
      filter_put(was);  // (an ancestor of f: still held by f, never freed under a thread still running it)
      if (nnp) { pthread_mutex_lock(&dkl_ids_mu); o->ids.no_new_privs = 1; pthread_mutex_unlock(&dkl_ids_mu); }  // (the caller's, as Linux's TSYNC)
    }
  } else free(f);
  pthread_mutex_unlock(&proc_lock);
  return r;
}

#define SET_MODE_STRICT 0
#define SET_MODE_FILTER 1
#define GET_ACTION_AVAIL 2
#define GET_NOTIF_SIZES 3

int64_t do_seccomp(vtask_t *t, unsigned op, unsigned flags, uint64_t uargs) {
  switch (op) {
    case SET_MODE_STRICT: {
      if (flags || uargs) return -EINVAL;
      pthread_mutex_lock(&proc_lock);
      int64_t r = t->sc_mode == 2 ? -EINVAL : 0;
      if (!r) __atomic_store_n(&t->sc_mode, 1, __ATOMIC_RELEASE);
      pthread_mutex_unlock(&proc_lock);
      return r;
    }
    case SET_MODE_FILTER: return set_filter(t, flags, uargs);
    case GET_ACTION_AVAIL: {
      if (flags) return -EINVAL;
      uint32_t action;
      if (user_read(t->mm, uargs, &action, sizeof action)) return -EFAULT;
      switch (action) {
        case RET_KILL_PROCESS: case RET_KILL_THREAD: case RET_TRAP: case RET_ERRNO: case RET_TRACE: case RET_LOG: case RET_ALLOW: return 0;
        default: return -95;  // EOPNOTSUPP (USER_NOTIF too: no listener can be had here)
      }
    }
    case GET_NOTIF_SIZES: {
      if (flags) return -EINVAL;
      uint16_t sizes[3] = {80, 24, 64};  // struct seccomp_notif, seccomp_notif_resp, seccomp_data
      return user_write(t->mm, uargs, sizes, sizeof sizes) ? -EFAULT : 0;
    }
  }
  return -EINVAL;
}

// prctl's PR_GET_SECCOMP (21): the mode; PR_SET_SECCOMP (22): strict, or a filter (no flags) at a2
int64_t seccomp_prctl(vtask_t *t, int option, uint64_t a1, uint64_t a2) {
  if (option == 21) return __atomic_load_n(&t->sc_mode, __ATOMIC_ACQUIRE);
  if (a1 == 1) return do_seccomp(t, SET_MODE_STRICT, 0, 0);
  if (a1 == 2) return do_seccomp(t, SET_MODE_FILTER, 0, a2);
  return -EINVAL;
}

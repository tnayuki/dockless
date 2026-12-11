// Tasks: one guest thread on one host thread and one vCPU; the VM and its EL1 side; the run loop
// that takes the guest's exits; host faults on the window; starting a container (vm_start).
#include "vm.h"

static uint64_t now_ns(void);
static void stats_print(void);
static void host_fault(int sig, siginfo_t *si, void *ucv);
static void vm_init(void);
static void vcpu_setup(vtask_t *t);
static void vcpu_take(vtask_t *t, const regs_t *r);
static void vcpu_give(vtask_t *t);
static void task_done(vtask_t *t);
static void task_run(vtask_t *t);
static void *task_thread(void *arg);
static void vm_dump(int sig);

__thread vtask_t *self;
// the calling task's process's name, as comm shows it (sys/unsupported.c); "?" off a task (tests)
void vm_task_comm(char *out, size_t n) {
  if (!self || !self->proc) { strlcpy(out, "?", n); return; }
  char c[16];
  memcpy(c, self->proc->name, 15);  // (an exec on another thread may be rewriting it: 15 bytes and a NUL, whatever they hold)
  c[15] = 0;
  for (int k = 0; c[k]; k++) if (c[k] == '\t' || c[k] == '\n') c[k] = ' ';
  strlcpy(out, c, n);
}
// host fds a call borrows for its duration (/dev/fd/N opened by path, the fds sendmsg passes), closed
// when it returns: a close on another thread cannot free the number mid-call
static __thread int call_fds[CALL_FDS], ncall_fds;
int call_dup_locked(int h) {
  if (h < 0 || ncall_fds == CALL_FDS) return -1;
  // (an image's open file is no host fd: one more reference to it, the same number)
  int d = h >= VFD_BASE ? sys_fd_dup(h) : fcntl(h, F_DUPFD_CLOEXEC, 0);
  if (d >= 0) call_fds[ncall_fds++] = d;
  if (d >= 0 && h < VFD_BASE) sys_fd_place_copy(d, h);  // (the place it was opened through, for the call's lookups)
  return d;
}
void call_fds_close(void) { while (ncall_fds) sys_fd_close(call_fds[--ncall_fds]); }
int vm_log;  // DOCKLESS_VMLOG: the few lines worth having without the full trace

// DOCKLESS_STATS=1: where a container's time went, printed when it ends (host nanoseconds, summed over threads)
int vm_stats;
static uint64_t st_guest, st_sys, st_fault, st_park, st_unpark, st_fork, st_exec;
static uint64_t st_nsys, st_nfault, st_ncancel, st_npark, st_nfork, st_nexec;
static uint64_t st_sys_ns[460], st_sys_n[460];
static uint64_t now_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static void stats_print(void) {
  if (!vm_stats) return;
  fprintf(stderr, "[dockless] stats: guest %.2fs | syscalls %llu, %.2fs | faults %llu, %.2fs | canceled exits %llu\n", st_guest / 1e9, st_nsys, st_sys / 1e9, st_nfault, st_fault / 1e9, st_ncancel);
  fprintf(stderr, "[dockless] stats: park %llu, %.2fs + unpark %.2fs | fork %llu, %.2fs | exec %llu, %.2fs\n", st_npark, st_park / 1e9, st_unpark / 1e9, st_nfork, st_fork / 1e9, st_nexec, st_exec / 1e9);
  fprintf(stderr, "[dockless] stats: file chunks: %llu the layer's own, %llu read into memory\n", st_lay, st_fread);
  int order[460]; for (int k = 0; k < 460; k++) order[k] = k;
  for (int a = 0; a < 460; a++) for (int b = a + 1; b < 460; b++) if (st_sys_ns[order[b]] > st_sys_ns[order[a]]) { int x = order[a]; order[a] = order[b]; order[b] = x; }
  for (int k = 0; k < 12 && st_sys_ns[order[k]]; k++)
    fprintf(stderr, "[dockless] stats:   sys %3d: %8llu calls %7.2fs (%.1f us each)\n", order[k], st_sys_n[order[k]], st_sys_ns[order[k]] / 1e9, st_sys_ns[order[k]] / 1e3 / (st_sys_n[order[k]] ? st_sys_n[order[k]] : 1));
}

// a host access to a window page the guest has not touched: fault it in and retry
static struct sigaction prev_segv, prev_bus;
static void host_fault(int sig, siginfo_t *si, void *ucv) {
  ucontext_t *uc = ucv;
  if (self && self->mm) {
    mm_t *m = self->mm;
    uint64_t a = (uint64_t)si->si_addr;
    uint64_t va = win_guest(m, a);
    if (va != ~0ull) {
      int write = (uc->uc_mcontext->__es.__esr >> 6) & 1;
      if (!fault_in(m, va, write)) return;
    }
  }
  struct sigaction *p = sig == SIGBUS ? &prev_bus : &prev_segv;
  if (p->sa_flags & SA_SIGINFO) p->sa_sigaction(sig, si, ucv);
  else { signal(sig, SIG_DFL); raise(sig); }
}
static mm_t kernel_mm;

static void vm_init(void) {
  HV(hv_vm_create(NULL));
  ram = mmap(NULL, RAM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON | MAP_NORESERVE, -1, 0);
  if (ram == MAP_FAILED) DIE("guest memory: %s", strerror(errno));
  chunk_refs = mmap(NULL, RAM_SIZE / CH * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
  HV(hv_vm_map(ram, RAM_IPA, RAM_SIZE, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC));
  // vector table: each of the 16 entries is hvc #index, then eret
  vectors_pa = chunk_alloc();
  uint32_t *v = pa_host(vectors_pa);
  for (int k = 0; k < 16; k++) { v[k * 32] = 0xD4000002 | (k << 5); v[k * 32 + 1] = 0xD69F03E0; }
  uint32_t *f = v + FLUSH_STUB / 4;
  f[1] = 0xD5033B9F;  // dsb ish
  f[2] = 0xD5033FDF;  // isb
  f[3] = 0xD69F03E0;  // eret
  v[ERET_STUB / 4] = 0xD69F03E0;
  f[0] = 0xD508831F;  // tlbi vmalle1is (inner shareable: every vCPU)
  sys_icache_invalidate(v, PG);
  pthread_mutex_init(&kernel_mm.lock, NULL);
  kernel_root = table_alloc(&kernel_mm);
  uint64_t *e = pte_walk(&kernel_mm, kernel_root, KERNEL_VA, 1);
  *e = vectors_pa | PTE_PAGE | PTE_AF | PTE_SH | PTE_UXN | PTE_AP_RO;  // EL1 read and execute only
  struct sigaction sa = {0};
  sa.sa_sigaction = host_fault;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
  sigaction(SIGSEGV, &sa, &prev_segv);
  sigaction(SIGBUS, &sa, &prev_bus);
  signal(SIGPIPE, SIG_IGN);
  struct sigaction k = {0};
  k.sa_handler = kick_noop;  // no SA_RESTART: a blocked host call returns EINTR
  sigaction(SIGEMT, &k, NULL);
}

static void vcpu_setup(vtask_t *t) {
  hv_vcpu_t c;
  HV(hv_vcpu_create(&c, &t->exit, NULL));
  t->vcpu = c;
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_MAIR_EL1, 0x00FF));  // attr0 normal write-back, attr1 device
  // T0SZ=T1SZ=16 (48-bit), 4 KB granules, inner-shareable write-back walks, 40-bit IPA, 16-bit ASIDs
  uint64_t tcr = 16 | (1ull << 8) | (1ull << 10) | (3ull << 12) | (16ull << 16) | (1ull << 24) | (1ull << 26) | (3ull << 28) |
                 (2ull << 30) | (2ull << 32) | (1ull << 36);
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_TCR_EL1, tcr));
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_TTBR0_EL1, t->mm->root | ((uint64_t)t->mm->asid << 48)));
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_TTBR1_EL1, kernel_root));
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_VBAR_EL1, KERNEL_VA));
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_CPACR_EL1, 3ull << 20));  // FP and SIMD at EL0 and EL1
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_CNTKCTL_EL1, 3));         // EL0 reads the counters
  // M, C, SA, SA0, I, DZE, UCT, nTWI, nTWE, UCI, plus the RES1 bits Linux sets
  uint64_t sctlr = 1 | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 12) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 18) | (1 << 26) |
                   (1 << 11) | (1 << 20) | (1 << 22) | (1 << 23) | (1 << 28) | (1 << 29);
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_SCTLR_EL1, sctlr));
  if (t->tso) HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_ACTLR_EL1, 2));
}

// A VM has at most 64 vCPUs, and one runs only on the thread that made it, so a task gives its vCPU
// back while it waits (park) and makes a new one when it carries on (unpark): ~16 us each way.
static int vcpu_free = VCPU_SLOTS;
static pthread_mutex_t vcpu_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t vcpu_cond = PTHREAD_COND_INITIALIZER;

int vcpu_demand;  // a task waits for a vCPU: tasks waiting with one (park_keep) are to give theirs up
static void vcpu_take(vtask_t *t, const regs_t *r) {
  pthread_mutex_lock(&vcpu_lock);
  while (!vcpu_free) {
    // none free: wake the futex and wait4 sleepers that kept theirs, so they let them go, and look again
    // every 10 ms (one may have been about to keep its vCPU just as this asked)
    __atomic_store_n(&vcpu_demand, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&vcpu_lock);
    wake_waiters();
    pthread_mutex_lock(&vcpu_lock);
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_nsec += 10000000; if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
    if (!vcpu_free) pthread_cond_timedwait(&vcpu_cond, &vcpu_lock, &dl);
  }
  vcpu_free--;
  if (vcpu_free > 0) __atomic_store_n(&vcpu_demand, 0, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&vcpu_lock);
  vcpu_setup(t);
  regs_set(t->vcpu, r);
  t->has_vcpu = 1;
}
static void vcpu_give(vtask_t *t) {
  if (!t->has_vcpu) return;
  t->has_vcpu = 0;
  hv_vcpu_destroy(t->vcpu);
  pthread_mutex_lock(&vcpu_lock);
  vcpu_free++;
  pthread_cond_signal(&vcpu_cond);
  pthread_mutex_unlock(&vcpu_lock);
}
// about to wait: keep the EL0 state (the call's result goes in x0 afterwards) and let the vCPU go. While
// plenty are free the task keeps it instead: making a new one is ~16 us each way, which was most of a
// thread handoff (a condition variable round trip). The reserve keeps vCPUs cycling, since only
// tasks that run give theirs back below it, so a new task always gets one in the end.
void park(vtask_t *t) {
  if (!t || !t->has_vcpu) return;
  uint64_t t0 = vm_stats ? now_ns() : 0;
  regs_get(t->vcpu, &t->parked);
  vcpu_give(t);
  ST_ADD(st_npark, 1); ST_ADD(st_park, now_ns() - t0);
}
// for waits dockless's own loops run (futexes, wait4): the vCPU stays while plenty are free and no task is
// short of one; those loops give it up when vcpu_demand says so (vcpu_yield)
void park_keep(vtask_t *t) {
  if (!t || !t->has_vcpu) return;
  pthread_mutex_lock(&vcpu_lock);
  int keep = vcpu_free > VCPU_RESERVE && !__atomic_load_n(&vcpu_demand, __ATOMIC_ACQUIRE);
  pthread_mutex_unlock(&vcpu_lock);
  if (!keep) park(t);
}
void vcpu_yield(vtask_t *t) { if (t && t->has_vcpu && __atomic_load_n(&vcpu_demand, __ATOMIC_ACQUIRE)) park(t); }
void unpark(vtask_t *t) {
  if (!t || t->has_vcpu) return;
  uint64_t t0 = vm_stats ? now_ns() : 0;
  vcpu_take(t, &t->parked);
  ST_ADD(st_unpark, now_ns() - t0);
}

int64_t vm_mmap(mm_t *m, uint64_t addr, uint64_t len, int prot, int lflags, int fd, uint64_t off) {
  if (!len || (off & (PG - 1))) return -EINVAL;
  len = PG_ROUND(len);
  if (len >= VA_SIZE) return -ENOMEM;
  int fixed = lflags & 0x10, anon = lflags & 0x20;
  if (fixed && ((addr & (PG - 1)) || addr >= VA_SIZE || len > VA_SIZE - addr)) return -EINVAL;
  if ((lflags & 3) == MAP_SHARED && !fixed) len = (len + CH - 1) & ~(CH - 1);  // whole chunks: copy-on-write never splits them, objects line up
  if (!fixed) {
    addr = PG_TRUNC(addr);
    int clash = !addr || addr >= VA_SIZE || len > VA_SIZE - addr;
    for (vma_t *v = m->vmas; v && !clash; v = v->next) if (v->start < addr + len && v->end > addr) clash = 1;
    if (clash && !(addr = vma_gap(m, len))) return -ENOMEM;
    if ((lflags & 3) == MAP_SHARED && (addr & (CH - 1))) {
      if (!(addr = vma_gap(m, len + CH))) return -ENOMEM;
      addr = (addr + CH - 1) & ~(CH - 1);
    } else if (clash && !anon && (lflags & 3) == MAP_PRIVATE && ((addr - off) & (CH - 1))) {
      // a private file mapping where its 16 KB chunks line up with the file's 16 KB pages (Linux places
      // file mappings for its large pages too): a chunk of it can then be the layer's own (mm.c, lay_chunk)
      uint64_t a = vma_gap(m, len + CH);
      if (a) addr = a + ((off - a) & (CH - 1));
    }
  }
  uint64_t filesz = 0;
  if (!anon) {
    struct stat st;
    if (sys_fd_fstat(fd, &st)) return -sys_lerr(errno);
    filesz = (uint64_t)st.st_size > off ? st.st_size - off : 0;
    if (filesz > len) filesz = len;
  }
  if (anon && (lflags & 3) == MAP_SHARED && !(addr & (CH - 1)) && !(len & (CH - 1))) {
    // shared anonymous memory: an object, so pages first touched after a fork are still the same pages
    vma_add(m, addr, addr + len, prot & 7, MAP_SHARED, -1, 0, 0);
    vma_t *v = vma_find(m, addr);
    v->obj = sobj_anon(); v->obj_off = 0;
    return addr;
  }
  if (!anon && (lflags & 3) == MAP_SHARED && !(off & (CH - 1)) && !(addr & (CH - 1))) {
    sobj_t *o = sobj_file(fd);
    if (o) {
      vma_add(m, addr, addr + len, prot & 7, MAP_SHARED, -1, 0, 0);
      vma_t *v = vma_find(m, addr);
      v->obj = o; v->obj_off = off;
      return addr;
    }
  }
  // shared, but not on 16 KB boundaries (or no object for the file): its process's alone (README)
  if ((lflags & 3) == MAP_SHARED) unsupported_note(U_MMAP_SHARED, anon != 0, 0);
  vma_add(m, addr, addr + len, prot & 7, lflags & 3, anon ? -1 : fd, off, filesz);
  return addr;
}
// start (or restart) at EL0 with this state
void regs_set(hv_vcpu_t c, const regs_t *r) {
  for (int k = 0; k < 31; k++) hv_vcpu_set_reg(c, HV_REG_X0 + k, r->x[k]);
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_SP_EL0, r->sp);
  hv_vcpu_set_reg(c, HV_REG_PC, r->pc);
  hv_vcpu_set_reg(c, HV_REG_CPSR, r->pstate & ~0xFull);  // EL0t
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_TPIDR_EL0, r->tpidr);
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_TPIDRRO_EL0, r->tpidrro);
  hv_vcpu_set_reg(c, HV_REG_FPCR, r->fpcr);
  hv_vcpu_set_reg(c, HV_REG_FPSR, r->fpsr);
  for (int k = 0; k < 32; k++) { hv_simd_fp_uchar16_t v; memcpy(&v, r->q[k], 16); hv_vcpu_set_simd_fp_reg(c, HV_SIMD_FP_REG_Q0 + k, v); }
}

vtask_t *task_new(proc_t *p, mm_t *m, regs_t *start) {
  static uint64_t serials;
  vtask_t *t = calloc(1, sizeof *t);
  t->serial = __atomic_add_fetch(&serials, 1, __ATOMIC_RELAXED);
  t->proc = p;
  t->mm = m;
  __atomic_add_fetch(&m->users, 1, __ATOMIC_SEQ_CST);
  t->start = start;
  t->next = p->tasks;
  p->tasks = t;
  p->ntasks++;
  if (p->pid) peer_publish(p);  // (its thread count, as the other engines on the root show it)
  return t;
}

int task_start(vtask_t *t) {
  pthread_attr_t a;
  pthread_attr_init(&a);
  pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&a, 1 << 20);
  pthread_t th;
  int e = pthread_create(&th, &a, task_thread, t);
  if (e) { errno = e; return -11; }
  return 0;
}

proc_t *init_proc;
static int container_status = -1;

// u's PR_SET_PDEATHSIG as it stands: none once its process's ids have changed since it was set (setuid's or
// setfsuid's, however far along its call is: their generation, read in a hold of dkl_ids_mu as the change made
// it, after proc_lock as exec takes them), as Linux's commit_creds clears it (proc_lock held)
int pdeath_live_locked(vtask_t *u) {
  pthread_mutex_lock(&dkl_ids_mu);
  uint32_t gen = u->ids.cred_gen;  // (its own: a thread's credentials, as Linux's)
  pthread_mutex_unlock(&dkl_ids_mu);
  if (u->pdeath_sig && u->pdeath_gen != gen) u->pdeath_sig = 0;
  return u->pdeath_sig;
}

// PR_SET_PDEATHSIG: p's thread tid (0: any of p's, the process ending) is gone; each child process it made
// whose threads asked for a signal then is sent it, as Linux sends it as the child is handed on. A child a
// thread of a process still running made is then another live thread's (as Linux hands it to one of the
// group), its signal sent again if that one ends too (proc_lock held; tid's task off p's list already)
static void pdeath_locked(proc_t *p, int tid) {
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (!q || q->parent != p || q->zombie || (tid && q->parent_tid != tid)) continue;
    for (vtask_t *u = q->tasks; u; u = u->next) {
      int sig = pdeath_live_locked(u);
      struct sinfo si = {0, p->pid, (int32_t)p->ids.r_uid, 0, 0};  // SI_USER, from the parent going
      if (sig) signal_proc_from(q, sig, &si);
    }
    if (tid) q->parent_tid = p->tasks ? p->tasks->tid : 0;
  }
}

// SIGCHLD's of a child ended: CLD_EXITED and its code, CLD_KILLED (CLD_DUMPED) and its signal
static struct sinfo child_si(const proc_t *c) {
  int st = c->status, sig = st & 0x7f;
  struct sinfo si = {sig ? ((st & 0x80) ? 3 : 2) : 1, c->pid, (int32_t)c->ids.r_uid, sig ? sig : (st >> 8) & 0xff, 0};
  return si;
}
// its parent sent its exit signal (SIGCHLD), as Linux's exit_notify sends it: once it can be waited for, its
// threads all ended (one killed, exit_group's caller, may end after it has become a zombie): a WNOHANG wait the
// signal sets off finds it (tini's for its child, else waiting its next second out) (proc_lock held)
static void parent_told(proc_t *p) {
  if (p->parent && p->exit_signal) { struct sinfo si = child_si(p); signal_proc_from(p->parent, p->exit_signal, &si); }
}
// the process is gone: wake its parent, hand its children to init (proc_lock held)
void proc_exit_locked(proc_t *p, int status) {
  if (p->zombie || p->exiting > 1) return;
  p->exiting = 2;
  p->status = status;
  for (vtask_t *t = p->tasks; t; t = t->next) if (t != self && !t->dead) { t->dead = 1; kick(t); }
  // futex waiters among them wake up on their own (they check dead)
  for (int b = 0; b < FBUCKETS; b++) { pthread_mutex_lock(&fq[b].lock); for (fwaiter_t *w = fq[b].head; w; w = w->next) pthread_cond_signal(&w->cond); pthread_mutex_unlock(&fq[b].lock); }
  files_put(p->files);
  p->files = NULL;
  for (int i = 0; i < MAXVTIMERS; i++) if (vtimers[i].used && vtimers[i].p == p) vtimer_free(i);
  pdeath_locked(p, 0);  // (every child's PR_SET_PDEATHSIG, as its parent goes)
  // the orphans' new parent: the nearest ancestor that is a subreaper and lives, else init
  proc_t *reaper = init_proc != p ? init_proc : NULL;
  for (proc_t *a = p->parent; a; a = a->parent) if (a->subreaper && !a->zombie && a->exiting < 2) { reaper = a; break; }
  for (int i = 0; i < MAXPROC; i++)
    if (procs[i] && procs[i]->parent == p) {
      procs[i]->parent = reaper;
      if (reaper && procs[i]->zombie && !procs[i]->ntasks && !procs[i]->reaped && procs[i]->exit_signal) { struct sinfo si = child_si(procs[i]); signal_proc_from(reaper, procs[i]->exit_signal, &si); }  // (one already ended: its new parent told)
      procs[i]->parent_tid = procs[i]->parent && procs[i]->parent->tasks ? procs[i]->parent->tasks->tid : 0;  // (init's thread that took it)
      peer_publish(procs[i]);
    }
  p->zombie = 1;
  peer_publish(p);
  if (p->vfork_waiting) p->vfork_waiting = 0;
  if (!p->ntasks) parent_told(p);  // (else when its last thread has ended: task_done)
  if (p == init_proc) container_status = status;
  pthread_cond_broadcast(&proc_cond);
}

static void task_done(vtask_t *t) {
  if (t->clear_tid && t->mm) {
    if (!fault_in(t->mm, t->clear_tid, 1)) {
      *(uint32_t *)WA(t->mm, t->clear_tid) = 0;
      futex_wake(t->mm, t->clear_tid, 1, 0, ~0u);
      futex_wake(t->mm, t->clear_tid, 1, 1, ~0u);
    }
  }
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  for (vtask_t **pp = &p->tasks; *pp; pp = &(*pp)->next) if (*pp == t) { *pp = t->next; break; }
  peer_tid_gone(t->peer);  // (its tid free again, in every engine)
  if (p->ntasks == 1) {  // the last: its capabilities and mask, the zombie's, as Linux shows them till it is reaped
    pthread_mutex_lock(&dkl_ids_mu); p->leader_caps = t->caps; pthread_mutex_unlock(&dkl_ids_mu);
    p->leader_blocked = t->blocked;
  }
  if (t->tid == p->pid && p->ntasks > 1 && !p->zombie && !p->exiting) {  // the first thread, others running on
    p->leader_gone = 1;
    pthread_mutex_lock(&dkl_ids_mu); p->leader_caps = t->caps; pthread_mutex_unlock(&dkl_ids_mu);
    p->leader_blocked = t->blocked;
  }
  seccomp_drop(t);
  if (--p->ntasks == 0 && !p->zombie) proc_exit_locked(p, p->exiting ? p->status : 0);
  else if (!p->ntasks) parent_told(p);  // (a zombie already: now one to be waited for)
  else if (!p->zombie) { pdeath_locked(p, t->tid); peer_publish(p); }  // (a thread's end: the children it made)
  pthread_cond_broadcast(&proc_cond);  // a waiter may have seen the zombie with this task still counted
  pthread_mutex_unlock(&proc_lock);
  vcpu_give(t);
  mm_put(t->mm);
  for (int k = 0; k < 33; k++) free(t->rtq[k].v);
  free(t);
}

static void task_run(vtask_t *t) {
  self = t;
  for (;;) {
    dkl_mm = t->mm;
    dkl_cwd = t->proc->cwd;
    dkl_gcwd = t->proc->gcwd;
    dkl_ids_cur = &t->ids;
    dkl_pflags_cur = &t->proc->pflags;
    dkl_caps_cur = &t->caps;
    if (t->dead) return;
    uint64_t g0 = vm_stats ? now_ns() : 0;
    HV(hv_vcpu_run(t->vcpu));
    uint64_t g1 = vm_stats ? now_ns() : 0;
    ST_ADD(st_guest, g1 - g0);
    hv_vcpu_exit_t *ex = t->exit;
    t->restartable = 0;
    if (ex->reason == HV_EXIT_REASON_CANCELED) {
      ST_ADD(st_ncancel, 1);
      // stopped on a vector entry: an exception from EL0 is under way, its hvc not yet run. Let it
      // reach us first, or a signal set up now would have the call run with the handler's registers.
      uint64_t cpsr, pc;
      hv_vcpu_get_reg(t->vcpu, HV_REG_CPSR, &cpsr);
      hv_vcpu_get_reg(t->vcpu, HV_REG_PC, &pc);
      if ((cpsr & 0xF) && pc >= KERNEL_VA && pc < KERNEL_VA + 0x800 && !((pc - KERNEL_VA) & 0x7F)) continue;
      goto resume;
    }
    if (ex->reason != HV_EXIT_REASON_EXCEPTION || (ex->exception.syndrome >> 26) != 0x16) {
      uint64_t pc; hv_vcpu_get_reg(t->vcpu, HV_REG_PC, &pc);
      DIE("vm: exit %d syndrome %#llx at %#llx", ex->reason, ex->exception.syndrome, pc);
    }
    int vec = ex->exception.syndrome & 0xffff;
    uint64_t esr, far, elr;
    hv_vcpu_get_sys_reg(t->vcpu, HV_SYS_REG_ESR_EL1, &esr);
    hv_vcpu_get_sys_reg(t->vcpu, HV_SYS_REG_FAR_EL1, &far);
    hv_vcpu_get_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, &elr);
    int ec = (int)(esr >> 26), kill_sig = 0;
    if (vec != 8) DIE("vm: exception vector %d (esr %#llx far %#llx elr %#llx)", vec, esr, far, elr);
    if (ec == 0x15) {  // svc
      int done = vm_syscall(t);
      if (vm_stats) {
        uint64_t d = now_ns() - g1;
        int nr = t->last_nr >= 0 && t->last_nr < 460 ? t->last_nr : 0;
        ST_ADD(st_nsys, 1); ST_ADD(st_sys, d); ST_ADD(st_sys_ns[nr], d); ST_ADD(st_sys_n[nr], 1);
        if (nr == 220) { ST_ADD(st_nfork, 1); ST_ADD(st_fork, d); }
        if (nr == 221) { ST_ADD(st_nexec, 1); ST_ADD(st_exec, d); }
      }
      if (done) return;
    } else if (ec == 0x24 || ec == 0x20) {  // data or instruction abort
      int write = ec == 0x24 && (esr & (1 << 6)) && !(esr & (1 << 8));
      int faulted = far >= VA_SIZE || fault_in(t->mm, far, write);
      ST_ADD(st_nfault, 1); ST_ADD(st_fault, now_ns() - g1);
      if (faulted) {
        pthread_mutex_lock(&t->mm->lock);
        vma_t *fv = far < VA_SIZE ? vma_find(t->mm, far) : NULL;
        pthread_mutex_unlock(&t->mm->lock);
        kill_sig = 11;
        t->fault_sig = 11; t->fault_code = fv ? 2 : 1; t->fault_addr = far;  // SEGV_ACCERR, SEGV_MAPERR
        if (vm_log || (t->proc->act[11].handler <= 1 && !t->proc->x86_upcall)) fprintf(stderr, "dockless: pid %d: segmentation fault at %#llx (pc %#llx, esr %#llx)\n", t->proc->pid, far, elr, esr);
      }
    } else if (ec == 0x18 && (esr & 1) && ((esr >> 20) & 3) == 3 && !((esr >> 14) & 7) && !((esr >> 10) & 15)) {
      // MRS of an ID register, which Linux emulates for EL0: the vCPU's own value
      int op2 = (esr >> 17) & 7, crm = (esr >> 1) & 15, rt = (esr >> 5) & 31;
      uint64_t v = 0;
      if (hv_vcpu_get_sys_reg(t->vcpu, (hv_sys_reg_t)((3 << 14) | (crm << 3) | op2), &v)) v = 0;
      if (rt != 31) hv_vcpu_set_reg(t->vcpu, HV_REG_X0 + rt, v);
      hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, elr + 4);
    } else if (ec == 0x3C) { kill_sig = 5; t->fault_sig = 5; t->fault_code = 1; t->fault_addr = elr; }  // brk: SIGTRAP
    else if (ec == 0x22 || ec == 0x26) { kill_sig = 7; t->fault_sig = 7; t->fault_code = 1; t->fault_addr = ec == 0x22 ? elr : far; }  // misaligned pc or sp: SIGBUS
    else {
      uint32_t insn = 0;
      if (!fault_in(t->mm, elr, 0)) insn = *(uint32_t *)WA(t->mm, elr);
      kill_sig = 4;
      t->fault_sig = 4; t->fault_code = 1; t->fault_addr = elr;  // ILL_ILLOPC
      if (vm_log || (t->proc->act[4].handler <= 1 && !t->proc->x86_upcall)) fprintf(stderr, "dockless: pid %d: exception class %#x at %#llx (esr %#llx, instruction %08x)\n", t->proc->pid, ec, elr, esr, insn);
    }
    if (kill_sig) {  // a synchronous signal: to its handler if there is one, else the process ends
      pthread_mutex_lock(&proc_lock);
      proc_t *p = t->proc;
      uint64_t h = p->act[kill_sig].handler;
      // (an x86-64 program's: the runner's always, unblocked as Linux forces a fault's signal; it tells the
      // program's own faults from its safe points, and blocked from not by the mask it is given)
      if (p->x86_upcall) t->blocked &= ~SIGBIT(kill_sig);
      if ((h > 1 || p->x86_upcall) && !(t->blocked & SIGBIT(kill_sig))) {
        t->pending |= SIGBIT(kill_sig);
        pthread_mutex_unlock(&proc_lock);
      } else {
        p->exiting = 1; proc_exit_locked(p, kill_sig); pthread_mutex_unlock(&proc_lock);
        return;
      }
    }
  resume:
    if (t->dead) return;
    if (stop_wait(t)) return;
    // a kick interrupted the call but nothing is to be handled: run it again. (A call the host keeps ending with
    // EINTR, no signal behind it: given the EINTR after a thousand runs in a row, not run for ever.)
    if (t->restartable && !deliverable(t) && ++t->reruns > 1000) t->restartable = 0;
    if (t->restartable && !deliverable(t)) {
      to_el1(t);  // a call that waited came back on a new vCPU, already at EL0
      uint64_t elr;
      hv_vcpu_get_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, &elr);
      hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, elr - 4);
      hv_vcpu_set_reg(t->vcpu, HV_REG_X0, t->orig_x0);
      t->restartable = 0;
    }
    int dv = deliver(t, t->restartable == 1);  // (2: one a handler ends, SA_RESTART or not)
    if (dv == 1) return;
    if (dv == 2) goto resume;  // stopped: wait, then the interrupted call runs again
    if (t->mm->tlb_dirty) { t->mm->tlb_dirty = 0; to_el1(t); hv_vcpu_set_reg(t->vcpu, HV_REG_PC, KERNEL_VA + FLUSH_STUB); }
  }
}

static void *task_thread(void *arg) {
  vtask_t *t = arg;
  self = t;
  t->host = pthread_self();
  vcpu_take(t, t->start);
  free(t->start);
  t->start = NULL;
  task_run(t);
  task_done(t);
  return NULL;
}

// SIGINFO (^T): what every process and thread is doing
static void vm_dump(int sig) {
  (void)sig;
  fprintf(stderr, "[dockless] vcpus free %d\n", vcpu_free);
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];
    if (!p) continue;
    fprintf(stderr, "[dockless] pid %d ppid %d zombie %d exiting %d tasks %d\n", p->pid, p->parent ? p->parent->pid : 0, p->zombie, p->exiting, p->ntasks);
    for (vtask_t *t = p->tasks; t; t = t->next)
      fprintf(stderr, "[dockless]   tid %d dead %d vcpu %d %s %d\n", t->tid, t->dead, t->has_vcpu, t->in_call ? "in call" : "last call", t->last_nr);
  }
}

// Runs path as the container's first process in a fresh VM, sys/ already set up (root, ids,
// network); returns its exit status the way a shell reports it.
int vm_start(const char *path, char **argv, char **envp) {
  if (getenv("DOCKLESS_DEBUG")) dkl_debug = 1;
  if (getenv("DOCKLESS_VMLOG")) vm_log = atoi(getenv("DOCKLESS_VMLOG")) > 0 ? atoi(getenv("DOCKLESS_VMLOG")) : 1;
  if (getenv("DOCKLESS_STATS")) vm_stats = 1;
  signal(SIGINFO, vm_dump);
  dkl_proc_hook = vm_proc;
  dkl_fd_hook = vm_fd;
  dkl_adopt_hook = vm_adopt;
  dkl_rights_hook = peercred_rights;
  vm_init();
  futex_init();
  fd_tables_init();
  proc_t *p = calloc(1, sizeof *p);
  p->dump_filter = 0x33;  // Linux's default: anonymous and ELF headers, private and shared
  rlim_init(p);
  p->files = calloc(1, sizeof *p->files);
  p->files->users = 1;
  for (int k = 0; k < 3; k++) fd_adopt(p, dup(k), 0);
  if (peer_setup()) return 126;  // pids shared with the other engines on the root (docker exec's): vm/peers.c
  pthread_mutex_lock(&proc_lock);
  p->pid = p->pgid = p->sid = alloc_pid();
  if (p->pid < 0) {  // an exec's engine, its namespace gone meanwhile (the container started again)
    pthread_mutex_unlock(&proc_lock);
    fprintf(stderr, "dockless: --join-pids: the container's processes are not there to join\n");
    return 126;
  }
  proc_add(p);
  pthread_mutex_unlock(&proc_lock);
  // the working directory, through the mounts: a directory dockless made for a mount point is the mount
  char hc[4096], gc[4096];
  if (!getcwd(hc, sizeof hc)) strlcpy(hc, "/", sizeof hc);
  sys_host_to_guest(hc, gc, sizeof gc);
  if (sys_chdir_path(gc, p->cwd, p->gcwd)) { strlcpy(p->cwd, hc, sizeof p->cwd); strlcpy(p->gcwd, gc, sizeof p->gcwd); }
  p->ids = *sys_ids();
  init_proc = p;
  host_signals(dkl_tty_path() != NULL);
  host_control();
  mm_t *m = mm_new();
  p->mm = m;
  dkl_cwd = p->cwd;
  dkl_gcwd = p->gcwd;
  uint64_t entry, sp;
  char ran[4096];  // what was loaded (for a script, its interpreter), whole until /proc normalizes it
  int r = setup_exec(m, path, argv, envp, &entry, &sp, &p->ids, ran, sizeof ran);
  if (r) { fprintf(stderr, "dockless: %s: %s\n", path, strerror(r == -2 ? ENOENT : r == -13 ? EACCES : r == -8 ? ENOEXEC : r == -40 ? ELOOP : -r)); return 127; }
  exe_canon(p->cwd, p->gcwd, ran, sizeof ran);
  p->x86 = exec_ran_runner();
  regs_t *start = calloc(1, sizeof *start);
  start->sp = sp; start->pc = entry;
  pthread_mutex_lock(&proc_lock);
  proc_set_args_cwd(p, p->cwd, p->gcwd, ran, path, argv, envp);
  exec_pass_fd(p, m);
  p->start_ns = mono_ns();
  vtask_t *t = task_new(p, m, start);  // m's first reference stays with the process
  t->tid = p->pid;
  t->ids = p->ids;
  t->caps = *sys_caps();  // (its bounding set)
  ids_exec_caps(&p->ids, &t->caps);  // (as an exec gives them)
  sched_init(t);
  seccomp_start(t);  // (its profile, before it runs)
  if (peer_publish(p)) {  // the container's table of processes full: an exec as a fork would be, refused (vm/peers.c)
    pthread_mutex_unlock(&proc_lock);
    fprintf(stderr, "dockless: --join-pids: the container has as many processes as it can\n");
    return 126;
  }
  pthread_mutex_unlock(&proc_lock);
  peer_ready();  // (the container's first engine: its execs join from here)
  task_start(t);
  pthread_mutex_lock(&proc_lock);
  while (container_status < 0) pthread_cond_wait(&proc_cond, &proc_lock);
  int st = container_status;
  pthread_mutex_unlock(&proc_lock);
  stats_print();
  return (st & 0x7f) ? 128 + (st & 0x7f) : (st >> 8) & 255;
}

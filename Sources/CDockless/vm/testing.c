// Test-only SPI (include/dockless_testing.h): guest memory without a VM, and processes and tasks that
// never run, for the parts of vm/ that need no vCPU. Nothing in dockless calls these.
#include "vm.h"
#include <dockless_testing.h>

static void test_memory(void);

// vm_init's guest memory, without hv_vm_create and hv_vm_map (which need the hypervisor entitlement)
static void test_memory(void) {
  ram = mmap(NULL, RAM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON | MAP_NORESERVE, -1, 0);
  chunk_refs = mmap(NULL, RAM_SIZE / CH * 4, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
  if (ram == MAP_FAILED || (void *)chunk_refs == MAP_FAILED) DIE("guest memory: %s", strerror(errno));
  futex_init();
  fd_tables_init();
}
void dkl_test_vm_memory(void) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, test_memory);
}

int dkl_test_vma(mm_t *m, uint64_t va, uint64_t *start, uint64_t *end, int *prot, int *flags, uint64_t *off) {
  vma_t *v = vma_find(m, va);
  if (!v) return 0;
  *start = v->start; *end = v->end; *prot = v->prot; *flags = v->flags; *off = v->off;
  return 1;
}
int dkl_test_vma_count(mm_t *m) { int n = 0; for (vma_t *v = m->vmas; v; v = v->next) n++; return n; }
void dkl_test_mm_brk(mm_t *m, uint64_t *base, uint64_t *cur) { *base = m->brk_base; *cur = m->brk_cur; }
uint64_t dkl_test_gx(mm_t *m, uint64_t a) {
  mm_t *was = dkl_mm;
  dkl_mm = m;
  uint64_t h = gx(a);
  dkl_mm = was;
  return h;
}
// a system call t makes, as task_run passes it to vm_syscall. vm_syscall reads the registers from the
// vCPU first: with none (no VM, no entitlement) those reads fail and leave ctx as set here, and the
// result is left in ctx.x[0]. The task holds a "vCPU" (has_vcpu) so that nothing unparks it; a call
// that would wait parks it, though, and a park needs a real one: tests make no such call.
int64_t dkl_test_vm_syscall(vtask_t *t, int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, int *done) {
  // what task_run and vm_start set up for a task's calls (the hooks, process-wide in dockless, only for this one)
  vtask_t *was_self = self;
  mm_t *was_mm = dkl_mm;
  struct dkl_ids *was_ids = dkl_ids_cur;
  const char *was_cwd = dkl_cwd, *was_gcwd = dkl_gcwd;
  int (*was_proc)(const char *, char *, int, const char *) = dkl_proc_hook, (*was_fd)(int) = dkl_fd_hook, (*was_adopt)(const int *, int, int *) = dkl_adopt_hook;
  struct dkl_caps *was_caps = dkl_caps_cur;
  self = t; dkl_mm = t->mm; dkl_ids_cur = &t->ids; dkl_pflags_cur = &t->proc->pflags; dkl_caps_cur = &t->caps; dkl_cwd = t->proc->cwd; dkl_gcwd = t->proc->gcwd;
  void (*was_rights)(int, const char *, const int *, int, int) = dkl_rights_hook;
  dkl_proc_hook = vm_proc; dkl_fd_hook = vm_fd; dkl_adopt_hook = vm_adopt; dkl_rights_hook = peercred_rights;
  memset(t->ctx.x, 0, sizeof t->ctx.x);
  t->ctx.x[0] = a0; t->ctx.x[1] = a1; t->ctx.x[2] = a2; t->ctx.x[3] = a3; t->ctx.x[4] = a4; t->ctx.x[5] = a5; t->ctx.x[8] = (uint64_t)nr;
  int d = vm_syscall(t);
  if (done) *done = d;
  self = was_self; dkl_mm = was_mm; dkl_ids_cur = was_ids; dkl_caps_cur = was_caps; dkl_cwd = was_cwd; dkl_gcwd = was_gcwd;
  dkl_proc_hook = was_proc; dkl_fd_hook = was_fd; dkl_adopt_hook = was_adopt; dkl_rights_hook = was_rights;
  return (int64_t)t->ctx.x[0];
}
void dkl_test_proc_set_cwd(proc_t *p, const char *host) { strlcpy(p->cwd, host, sizeof p->cwd); }
uint64_t dkl_test_task_altstack(vtask_t *t) { return t->alt_sp; }
uint64_t dkl_test_task_clear_tid(vtask_t *t) { return t->clear_tid; }
int dkl_test_proc_nice(proc_t *p) { return p->tasks ? p->tasks->nice : 0; }  // (its first task's: each thread's own)
extern int next_tid_;
void dkl_test_set_next_pid(int pid) { pthread_mutex_lock(&proc_lock); next_tid_ = pid; pthread_mutex_unlock(&proc_lock); }
int dkl_test_proc_ids(proc_t *p, int *pgid, int *sid) { *pgid = p->pgid; *sid = p->sid; return p->pid; }
void dkl_test_proc_exit(proc_t *p, int status, int exit_signal) {  // as exit_group would, with clone's exit signal
  p->exit_signal = exit_signal;
  pthread_mutex_lock(&proc_lock);
  proc_exit_locked(p, status);
  pthread_mutex_unlock(&proc_lock);
}
int64_t dkl_test_futex(vtask_t *t, uint64_t *a) {
  mm_t *was = dkl_mm;
  dkl_mm = t->mm;  // (its guest addresses are the task's, as in a call it makes)
  int64_t r = do_futex(t, a);
  dkl_mm = was;
  return r;
}
int dkl_test_pte(mm_t *m, uint64_t va, uint32_t *rc, int *valid, int *writable, int *cow) {
  uint64_t *e = pte_walk(m, m->root, va, 0);
  if (!e || !has_frame(*e)) return 0;
  *rc = *refs(CH_TRUNC((*e & PTE_ADDR) - RAM_IPA) + RAM_IPA);
  *valid = (*e & PTE_VALID) != 0;
  *writable = *valid && !(*e & PTE_AP_RO);
  *cow = (*e & PTE_COW) != 0;
  return 1;
}

proc_t *dkl_test_proc_new(int pid, int pgid, int sid, proc_t *parent, mm_t *m) {
  proc_t *p = calloc(1, sizeof *p);
  p->pid = pid; p->pgid = pgid; p->sid = sid; p->parent = parent; p->mm = m;
  p->dump_filter = 0x33;
  rlim_init(p);
  p->files = calloc(1, sizeof *p->files);
  p->files->users = 1;
  pthread_mutex_lock(&proc_lock);
  proc_add(p);
  pthread_mutex_unlock(&proc_lock);
  return p;
}
void dkl_test_proc_free(proc_t *p) {
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXVTIMERS; i++) if (vtimers[i].used && vtimers[i].p == p) vtimer_free(i);  // (they would fire at it)
  for (int i = 0; i < MAXPROC; i++) if (procs[i] == p) procs[i] = NULL;
  for (vtask_t *t = p->tasks; t;) { vtask_t *n = t->next; seccomp_drop(t); free(t); t = n; }
  if (p->files) files_put(p->files);
  pthread_mutex_unlock(&proc_lock);
  free(p->cmdline); free(p->environ);
  free(p);
}
vtask_t *dkl_test_task_new(proc_t *p, int tid) {
  vtask_t *t = calloc(1, sizeof *t);
  t->tid = tid; t->proc = p; t->mm = p->mm;  // no host thread: kick() leaves it be
  t->has_vcpu = 1;  // as while it runs guest code (its vCPU, 0, is no real one: every call on it fails)
  pthread_mutex_lock(&proc_lock);
  t->next = p->tasks; p->tasks = t; p->ntasks++;
  pthread_mutex_unlock(&proc_lock);
  return t;
}
void dkl_test_task_free(vtask_t *t) {
  pthread_mutex_lock(&proc_lock);
  for (vtask_t **pp = &t->proc->tasks; *pp; pp = &(*pp)->next) if (*pp == t) { *pp = t->next; t->proc->ntasks--; break; }
  pthread_mutex_unlock(&proc_lock);
  seccomp_drop(t);
  free(t);
}
// (under proc_lock: a timer's dispatch worker sets them)
uint64_t dkl_test_proc_pending(proc_t *p) { pthread_mutex_lock(&proc_lock); uint64_t v = p->pending; pthread_mutex_unlock(&proc_lock); return v; }
uint64_t dkl_test_task_pending(vtask_t *t) { pthread_mutex_lock(&proc_lock); uint64_t v = t->pending; pthread_mutex_unlock(&proc_lock); return v; }
void dkl_test_task_block(vtask_t *t, uint64_t mask) { t->blocked = mask; }
void dkl_test_proc_handler(proc_t *p, int sig, uint64_t handler) { p->act[sig].handler = handler; }
void dkl_test_proc_state(proc_t *p, int zombie, int stopped) { p->zombie = zombie; p->stopped = stopped; }
int dkl_test_proc_stopped(proc_t *p, int *wait_event) { *wait_event = p->wait_event; return p->stopped; }

void dkl_test_set_init(proc_t *p) { init_proc = p; }
uint64_t dkl_test_proc_guest_sent(proc_t *p) { return p->guest_sent; }
// (deliver runs a handler on the vCPU, which tests have none of: only for a signal it drops)
int dkl_test_deliver_dropped(vtask_t *t) {
  uint64_t before = deliverable(t);
  if (!before) return 0;
  int sig = __builtin_ctzll(before) + 1;
  uint64_t h = t->proc->act[sig].handler;
  if (h > 1) return 0;
  return deliver(t, 0) == 0 && !t->proc->zombie && !(deliverable(t) & SIGBIT(sig));
}
void dkl_test_set_control_fd(int fd) { dkl_control_fd = fd; }

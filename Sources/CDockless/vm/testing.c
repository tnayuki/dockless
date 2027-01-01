// Test-only SPI (include/dockless_testing.h): guest memory without a VM, and processes and tasks that
// never run, for the parts of vm/ that need no vCPU. Nothing in dockless calls these.
#include "vm.h"
#include <dockless_testing.h>
#include "../exec_protocol.h"
#include <sys/socket.h>

// Keep a fixed version-1 sample as well as a round trip through the current codec.
int dkl_test_exec_protocol(void) {
  int pair[2], result = -1;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return -1;
  struct exec_request req = {.fds = {-1, -1, -1}};
  struct timeval timeout = {.tv_sec = 2};
  for (int i = 0; i < 2; i++) if (setsockopt(pair[i], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout)) goto done;
  int fds[] = {pair[0], pair[1], pair[0]};
  char *args[] = {"echo", "", "three", NULL}, *env[] = {"A=1", "B=", NULL};
  const char fields[] = "t\0" "1:1:1:2:2:2\0" "2,3\0" "=/a\0" "3\0" "echo\0\0three\0A=1\0B=";
  const uint32_t header[] = {0x786c6b64u, 1, sizeof fields, 0};
  char sample[sizeof header + sizeof fields];
  if (exec_send_request(pair[0], fds, 1, "1:1:1:2:2:2", "2,3", "=/a", args, env)) goto done;
  if (recv(pair[1], sample, sizeof sample, MSG_WAITALL) != sizeof sample ||
      memcmp(sample, header, sizeof header) || memcmp(sample + sizeof header, fields, sizeof fields)) goto done;

  // Send just the first byte with the three descriptors. The rest of the header
  // and body arrive separately, as after a short sendmsg.
  struct iovec iov = {sample, 1};
  union { struct cmsghdr c; char b[CMSG_SPACE(sizeof fds)]; } cm = {0};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b};
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  c->cmsg_len = CMSG_LEN(sizeof fds);
  memcpy(CMSG_DATA(c), fds, sizeof fds);
  if (sendmsg(pair[0], &msg, 0) != 1 ||
      write(pair[0], sample + 1, sizeof sample - 1) != sizeof sample - 1 ||
      exec_read_request(pair[1], &req)) goto done;
  if (!req.tty || strcmp(req.ids, "1:1:1:2:2:2") || strcmp(req.groups, "2,3") || strcmp(req.cwd, "=/a") ||
      !req.argv[0] || !req.argv[1] || !req.argv[2] || strcmp(req.argv[0], "echo") || *req.argv[1] || strcmp(req.argv[2], "three") || req.argv[3] ||
      !req.envp[0] || !req.envp[1] || strcmp(req.envp[0], "A=1") || strcmp(req.envp[1], "B=") || req.envp[2]) goto done;
  struct dkl_xrec reply;
  if (exec_send_record(req.fds[1], 'x', 42 << 8) || exec_read_record(req.fds[0], &reply) ||
      reply.op != 'x' || reply.v != (42 << 8)) goto done;
  if (exec_send_record(req.fds[2], 's', 15) || exec_read_record(pair[1], &reply) ||
      reply.op != 's' || reply.v != 15) goto done;
  result = 0;
done:
  exec_dispose_request(&req);
  close(pair[0]);
  close(pair[1]);
  return result;
}

int dkl_test_exec_versions(void) {
  int pair[2], result = -1;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return -1;
  struct dkl_xhdr h = {.magic = DKL_EXEC_MAGIC, .proto = DKL_EXEC_PROTO + 1};
  struct dkl_xrec reply;
  struct exec_request req;
  if (write(pair[0], &h, sizeof h) != sizeof h || shutdown(pair[0], SHUT_WR)) goto done;
  int r = exec_read_request(pair[1], &req);
  exec_dispose_request(&req);
  if (!r || write(pair[1], "x", 1) != 1 || shutdown(pair[1], SHUT_WR) || exec_read_record(pair[0], &reply) ||
      reply.op != 'v' || reply.v != DKL_EXEC_PROTO) goto done;
  if (exec_read_record(pair[0], &reply) == 0) goto done;
  result = 0;
done:
  close(pair[0]);
  close(pair[1]);
  return result;
}

static void test_memory(void);

// vm_init's guest memory, without a backend (no hypervisor entitlement)
static void test_memory(void) {
  ram = mmap(NULL, RAM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON | MAP_NORESERVE, -1, 0);
  chunk_refs = mmap(NULL, RAM_SIZE / CH * sizeof *chunk_refs, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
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
// the area list and its index agree (mm.c): 0, or the first broken rule
int dkl_test_vma_check(mm_t *m) {
  size_t n = 0;
  int last_ok = !m->last_vma;
  for (vma_t *v = m->vmas; v; v = v->next, n++) {
    if (v->start >= v->end || (v->start | v->end) & (PG - 1)) return 1;  // empty or unaligned
    if (v->next && v->next->start < v->end) return 2;                  // out of order or overlapping
    if (n >= m->nvidx || m->vidx[n] != v) return 3;                     // the index differs from the list
    if (v == m->last_vma) last_ok = 1;
  }
  if (n != m->nvidx || m->nvidx > m->cap_vidx) return 4;
  return last_ok ? 0 : 5;  // (the last hit freed)
}
// vma_gap as it was, one pass up the list keeping the highest gap: what the search from the top must agree with
uint64_t dkl_test_vma_gap_ref(mm_t *m, uint64_t len) {
  const uint64_t top = m->mmap_top, low = 0x10000;
  if (top < len + low) return 0;
  uint64_t best = 0, prev_end = low;
  for (vma_t *v = m->vmas; v; v = v->next) {
    uint64_t hi = v->start < top ? (v->obj ? CH_TRUNC(v->start) : v->start) : top;
    if (hi >= prev_end + len) best = PG_TRUNC(hi - len);
    if (v->start >= top) return best;
    uint64_t end = v->obj ? CH_TRUNC(v->end + CH - 1) : v->end;
    if (end > prev_end) prev_end = end;
  }
  if (top >= prev_end + len) best = PG_TRUNC(top - len);
  return best;
}
void dkl_test_mm_set_top(mm_t *m, uint64_t top) { m->mmap_top = top; }
int64_t dkl_test_vm_mlock(mm_t *m, uint64_t addr, uint64_t end, int lock) { return vm_mlock(m, addr, end, lock); }
void dkl_test_mm_brk(mm_t *m, uint64_t *base, uint64_t *cur) { *base = m->brk_base; *cur = m->brk_cur; }
int dkl_test_pinned(mm_t *m, uint64_t va) {
  pthread_mutex_lock(&m->lock);
  uint64_t *e = va < VA_SIZE ? pte_walk(m, m->root, va, 0) : NULL;
  int pinned = e && has_frame(*e) && chunk_pinned(*e & PTE_ADDR);
  pthread_mutex_unlock(&m->lock);
  return pinned;
}

// a system call t makes, as task_run passes it to vm_syscall. vm_syscall reads the registers from the
// vCPU first: with none (no VM, no entitlement) it leaves ctx as set here, and the
// result is left in ctx.x[0]. With no backend state park and unpark leave this task alone.
int64_t dkl_test_vm_syscall(vtask_t *t, int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, int *done) {
  // what task_run and vm_start set up for a task's calls (the hooks, process-wide in dockless, only for this one)
  vtask_t *was_self = self;
  mm_t *was_mm = dkl_mm;
  struct dkl_ids *was_ids = dkl_ids_cur;
  const char *was_cwd = dkl_cwd, *was_gcwd = dkl_gcwd, *was_groot = dkl_groot;
  int (*was_proc)(const char *, char *, int, const char *) = dkl_proc_hook, (*was_fd)(int) = dkl_fd_hook, (*was_adopt)(const int *, int, int *) = dkl_adopt_hook;
  struct dkl_caps *was_caps = dkl_caps_cur;
  struct dkl_pflags *was_flags = dkl_pflags_cur;
  self = t; dkl_mm = t->mm; dkl_ids_cur = &t->ids; dkl_pflags_cur = &t->proc->pflags; dkl_caps_cur = &t->caps; dkl_cwd = task_fs(t)->cwd; dkl_gcwd = task_fs(t)->gcwd; dkl_groot = task_fs(t)->root;
  void (*was_rights)(int, const char *, const int *, int, int) = dkl_rights_hook;
  dkl_proc_hook = vm_proc; dkl_fd_hook = vm_fd; dkl_adopt_hook = vm_adopt; dkl_rights_hook = peercred_rights;
  memset(t->ctx.x, 0, sizeof t->ctx.x);
  t->ctx.x[0] = a0; t->ctx.x[1] = a1; t->ctx.x[2] = a2; t->ctx.x[3] = a3; t->ctx.x[4] = a4; t->ctx.x[5] = a5; t->ctx.x[8] = (uint64_t)nr;
  int d = vm_syscall(t);
  if (done) *done = d;
  self = was_self; dkl_mm = was_mm; dkl_ids_cur = was_ids; dkl_caps_cur = was_caps; dkl_pflags_cur = was_flags; dkl_cwd = was_cwd; dkl_gcwd = was_gcwd; dkl_groot = was_groot;
  dkl_proc_hook = was_proc; dkl_fd_hook = was_fd; dkl_adopt_hook = was_adopt; dkl_rights_hook = was_rights;
  return (int64_t)t->ctx.x[0];
}
void dkl_test_proc_set_cwd(proc_t *p, const char *host) {
  strlcpy(p->cwd, host, sizeof p->cwd);
  if (p->tasks) strlcpy(task_fs(p->tasks)->cwd, host, sizeof p->cwd);
}
uint64_t dkl_test_task_altstack(vtask_t *t) { return t->alt_sp; }
uint64_t dkl_test_task_clear_tid(vtask_t *t) { return t->clear_tid; }
int dkl_test_proc_nice(proc_t *p) { return p->tasks ? p->tasks->nice : 0; }  // (its first task's: each thread's own)
extern int next_tid_;
// A failed launch after registration must leave neither a PID nor any open writer.
int dkl_test_external_process(void) {
  int ends[2];
  if (pipe(ends)) return -1;
  if (fcntl(ends[0], F_SETFL, O_NONBLOCK) < 0) { close(ends[0]); close(ends[1]); return -1; }
  proc_t *p = proc_new_external();
  if (!p) { close(ends[0]); close(ends[1]); return -1; }
  int fds[] = {ends[1], dup(ends[1]), dup(ends[1])};
  pthread_mutex_lock(&proc_lock);
  int previous = next_tid_;
  int r = proc_register_locked(p, fds);
  int pid = p->pid;
  int ok = !r && pid > 0 && proc_by_pid(pid) == p && !p->parent && p->pgid == pid && p->sid == pid;
  for (int k = 0; k < 3; k++) if (fds[k] != -1 || fd_host(p, k) < 0) ok = 0;
  proc_discard_locked(p);
  if (proc_by_pid(pid)) ok = 0;
  next_tid_ = previous;
  pthread_mutex_unlock(&proc_lock);
  char byte;
  if (read(ends[0], &byte, 1) != 0) ok = 0;
  close(ends[0]);
  return ok ? 0 : -1;
}
void dkl_test_set_next_pid(int pid) { pthread_mutex_lock(&proc_lock); next_tid_ = pid; pthread_mutex_unlock(&proc_lock); }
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
int dkl_test_pte(mm_t *m, uint64_t va, uint32_t *rc, int *valid, int *writable, int *executable, int *cow) {
  uint64_t *e = pte_walk(m, m->root, va, 0);
  if (!e || !has_frame(*e)) return 0;
  *rc = chunk_owners(*e & PTE_ADDR);
  *valid = (*e & PTE_VALID) != 0;
  *writable = *valid && !(*e & PTE_AP_RO);
  *executable = *valid && !(*e & PTE_UXN);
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
void dkl_test_files_fork(proc_t *child, proc_t *parent) {
  pthread_mutex_lock(&proc_lock);
  files_put(child->files);
  child->files = files_dup(parent->files);
  pthread_mutex_unlock(&proc_lock);
}
void dkl_test_files_exec(proc_t *p) {
  pthread_mutex_lock(&proc_lock);
  files_exec(p);
  pthread_mutex_unlock(&proc_lock);
}
void dkl_test_proc_free(proc_t *p) {
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXVTIMERS; i++) if (vtimers[i].used && vtimers[i].p == p) vtimer_free(i);  // (they would fire at it)
  for (int i = 0; i < MAXPROC; i++) if (procs[i] == p) procs[i] = NULL;
  for (vtask_t *t = p->tasks; t;) { vtask_t *n = t->next; seccomp_drop(t); guest_ns_lookup_done_locked(t); guest_namespaces_drop_locked(&t->namespaces); task_fs_drop(t); session_leave_locked(t); free(t); t = n; }
  if (p->files) files_put(p->files);
  cg_namespace_put_locked(p->cg_namespace);
  guest_pid_proc_drop_locked(p);
  pthread_mutex_unlock(&proc_lock);
  free(p->cmdline); free(p->environ);
  free(p);
}
vtask_t *dkl_test_task_new(proc_t *p, int tid) {
  vtask_t *t = calloc(1, sizeof *t);
  t->tid = tid; t->proc = p; t->mm = p->mm;  // no host thread: kick() leaves it be
  t->has_vcpu = 1;  // as while it runs guest code (no backend state)
  pthread_mutex_lock(&proc_lock);
  t->private_fs = p->tasks && p->tasks->private_fs ? guest_fs_get(p->tasks->private_fs) : guest_fs_copy(&p->fs);
  if (!t->private_fs) { pthread_mutex_unlock(&proc_lock); free(t); return NULL; }
  t->next = p->tasks; p->tasks = t; p->ntasks++;
  pthread_mutex_unlock(&proc_lock);
  return t;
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
  return deliver(t) == 3 && !t->proc->zombie && !(deliverable(t) & SIGBIT(sig));
}
void dkl_test_set_control_fd(int fd) { dkl_control_fd = fd; }

static mm_t *_Atomic compiling_mm;  // (other tests compile in parallel, in their own mms)
static uint64_t compiling_write;
static void write_while_compiling(mm_t *m) {
  if (m != compiling_mm) return;
  pthread_mutex_lock(&m->lock);
  fault_in_locked(m, compiling_write, 1);
  pthread_mutex_unlock(&m->lock);
}
int dkl_test_x86_compile_writing(mm_t *m, uint64_t pc, uint64_t write_va, uint64_t *entry, uint64_t *frame) {
  compiling_write = write_va;
  compiling_mm = m;
  fex_test_compiling = write_while_compiling;
  int sig = dkl_test_x86_compile(m, pc, entry, frame);
  compiling_mm = NULL;
  return sig;
}

// Run the compiler half of a dispatch miss without creating a VM. Expose
// only the guest entry and frame addresses so tests can inspect their PTEs.
int dkl_test_x86_compile(mm_t *m, uint64_t pc, uint64_t *entry, uint64_t *frame) {
  regs_t r = {.pc = pc};
  vtask_t t = {.mm = m};
  x86_start(&t, &r, NULL, 0, 0, 0);
  uint64_t addr;
  int sig = fex_svc(t.fex, 0x501, &r, &addr, NULL);
  *frame = r.x[28];
  *entry = fex_target(t.fex, pc);
  x86_stop(&t);
  return sig;
}

void dkl_test_x86_far(mm_t *m) {
  pthread_mutex_lock(&m->lock);
  if (!m->fex) m->fex = fex_create(m, m->x86 == X86_32);
  fex_test_far(m->fex);
  pthread_mutex_unlock(&m->lock);
}

static uint32_t published(mm_t *m, uint64_t va) {
  uint64_t *e = pte_walk(m, m->root, va, 0);
  return *(uint32_t *)((char *)pa_host(*e & PTE_ADDR) + (va % PG));
}

// Inspect the instructions published in RAM, independently of the host target map.
uint64_t dkl_test_x86_branch(mm_t *m, uint64_t from, uint64_t to) {
  uint64_t site = m->fex ? fex_site(m->fex, from, to) : 0;
  if (!site) return UINT64_MAX;
  uint32_t insn = published(m, site);
  if (insn >> 26 != 5) return UINT64_MAX;
  int32_t offset = (int32_t)(insn << 6) >> 4;
  if (offset != 4) return site + offset;
  // B .+4: the LDR w1 after it names the literal, the dispatcher's or a far target's low half.
  uint32_t ldr = published(m, site + 4);
  if ((ldr & 0xff00001f) != 0x18000001) return UINT64_MAX;
  uint64_t target = FEX_BASE | published(m, site + 4 + (uint64_t)((int64_t)((int32_t)(ldr << 8) >> 11)));
  return target < FEX_BASE + 0x40000 ? 0 : target;
}

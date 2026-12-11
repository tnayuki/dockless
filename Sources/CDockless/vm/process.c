// Processes and their fd tables; clone, execve, wait4, waitid, kill; host fds handed to a process.
#include "vm.h"

static void fd_grow(files_t *f, int n);
static files_t *files_dup(files_t *o);
static int64_t do_wait(vtask_t *t, int kind, int id, int *status, int options, int exits);

int hrefs[HREF_MAX];
uint8_t hkind[HREF_MAX];  // 0: not looked at, 1: never makes a call wait (files, /dev/null...), 2: may

// signalfd: a host pipe that holds a byte while one of its signals is pending; a read takes the
// signals themselves from the process
struct vsfds_entry vsfds[MAXSFD];
int vsfd_of(int h) { for (int i = 0; i < MAXSFD; i++) if (vsfds[i].used && vsfds[i].rfd == h) return i; return -1; }

// inotify on FSEvents: a host pipe that holds a byte while events are queued. The stream watches the
// paths of the instance's watches (FSEvents is recursive; what is not a watched directory's own entry
// or the watched path itself is dropped) and turns its per-file events into Linux records.
vino_t vinos[MAXINO];
dispatch_queue_t ino_queue;
int vino_of(int h) { for (int i = 0; i < MAXINO; i++) if (vinos[i].used && vinos[i].rfd == h) return i; return -1; }

// the program's path as /proc shows it: absolute, a relative one from the working directory (. and
// doubled slashes gone; .. kept, a symlink before it followed when the path is); too long, as given
static void exe_path(const char *cwd, const char *gcwd, const char *exe, char *out, size_t n) {
  char g[4096] = "";
  if (exe[0] != '/' && gcwd && gcwd[0] == '/') strlcpy(g, gcwd, sizeof g);  // (the place: a directory mounted twice)
  else if (exe[0] != '/') sys_host_to_guest(cwd, g, sizeof g);
  strlcat(g, "/", sizeof g);
  if (strlcat(g, exe, sizeof g) >= sizeof g) { strlcpy(out, exe, n); return; }
  size_t o = 0;
  for (const char *r = g; *r;) {
    while (*r == '/') r++;
    const char *e = strchr(r, '/');
    size_t k = e ? (size_t)(e - r) : strlen(r);
    if (k == 0) break;
    if (!(k == 1 && r[0] == '.')) {
      if (o + 1 + k >= n) { strlcpy(out, exe, n); return; }
      out[o++] = '/'; memcpy(out + o, r, k); o += k;
    }
    r += k;
  }
  if (!o) out[o++] = '/';
  out[o] = 0;
}

// the program loaded, as /proc/<pid>/exe names it: Linux's d_path of the file, its links followed and its
// . and .. gone (the place a relative one is from, the process's); kept as it was where that cannot be had.
// Not with proc_lock held: following the links may look in /proc.
void exe_canon(const char *cwd, const char *gcwd, char *ran, size_t n) {
  char abs[4096], canon[4096];
  // the loader's own path for it (absolute, no . or .., no doubled slash) is d_path's already: not looked up
  // again, which would follow a link changed since the load
  if (ran[0] == '/' && !strstr(ran, "//") && !strstr(ran, "/./") && !strstr(ran, "/../") && strcmp(ran + strlen(ran) - (strlen(ran) > 1 ? 2 : 0), "/.") &&
      (strlen(ran) < 3 || strcmp(ran + strlen(ran) - 3, "/..")))
    return;
  exe_path(cwd, gcwd, ran, abs, sizeof abs);
  if (!sys_guest_canon(abs, canon, sizeof canon)) strlcpy(ran, canon, n);
}

void proc_set_args(proc_t *p, const char *exe, char **av, char **ev) { proc_set_args_cwd(p, p->cwd, p->gcwd, exe, exe, av, ev); }
// exe: the program loaded; given: the file exec was given (a script, for one), whose last part names the process
void proc_set_args_cwd(proc_t *p, const char *cwd, const char *gcwd, const char *exe, const char *given, char **av, char **ev) {
  exe_path(cwd, gcwd, exe, p->exe, sizeof p->exe);
  const char *slash = strrchr(given, '/');
  strlcpy(p->name, slash ? slash + 1 : given, sizeof p->name);
  free(p->cmdline); free(p->environ);
  size_t n = 0, m = 0;
  for (int k = 0; av && av[k]; k++) n += strlen(av[k]) + 1;
  for (int k = 0; ev && ev[k]; k++) m += strlen(ev[k]) + 1;
  p->cmdline = malloc(n + 1); p->environ = malloc(m + 1);
  p->cmdlen = p->envlen = 0;
  for (int k = 0; av && av[k]; k++) { size_t l = strlen(av[k]) + 1; memcpy(p->cmdline + p->cmdlen, av[k], l); p->cmdlen += l; }
  for (int k = 0; ev && ev[k]; k++) { size_t l = strlen(ev[k]) + 1; memcpy(p->environ + p->envlen, ev[k], l); p->envlen += l; }
}

proc_t *procs[MAXPROC];
pthread_mutex_t proc_lock = PTHREAD_MUTEX_INITIALIZER;  // procs, families, fd tables, task lists
pthread_cond_t proc_cond = PTHREAD_COND_INITIALIZER;   // a process changed state
int next_tid_ = 1;  // (vm/testing.c sets it)

// a pid a process here has, or a thread, or a group or a session (which outlive their leader): none given
// again while it is there, as on Linux
static int pid_used_here(int pid) {
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];
    if (!p) continue;
    if (p->pid == pid || p->pgid == pid || p->sid == pid) return 1;
    for (vtask_t *t = p->tasks; t; t = t->next) if (t->tid == pid) return 1;
  }
  return 0;
}
int alloc_pid(void) {  // under proc_lock; tids and pids come from one counter as on Linux
  if (dkl_shared_pids) {  // the counter every engine on the root shares (vm/peers.c)
    int pid = peers_on && peer_attached() ? peer_alloc_pid(pid_used_here) : -2;
    return pid == -2 ? -1 : pid;  // (-2: out of the namespace since, a container started again: no more pids)
  }
  for (int k = 0; k < MAXPROC; k++) {
    int pid = next_tid_++;
    if (next_tid_ >= 4194304) next_tid_ = 2;
    if (!pid_used_here(pid)) return pid;
  }
  return -1;
}

proc_t *proc_by_pid(int pid) {
  for (int i = 0; i < MAXPROC; i++) if (procs[i] && procs[i]->pid == pid && !procs[i]->reaped) return procs[i];
  return NULL;
}

int proc_add(proc_t *p) {
  for (int i = 0; i < MAXPROC; i++) if (!procs[i]) { procs[i] = p; return 0; }
  return -11;
}

// fd table (callers hold proc_lock)
void href_get(int h) { if (h >= 0 && h < HREF_MAX) hrefs[h]++; }
void href_put(int h) {
  if (h < 0 || h >= HREF_MAX || --hrefs[h] > 0) return;
  hrefs[h] = 0;
  hkind[h] = 0;
  proc_closed_fd(h);
  int i = vsfd_of(h);
  if (i >= 0) { close(vsfds[i].wfd); vsfds[i].used = 0; }
  int n = vino_of(h);
  if (n >= 0) {
    vino_t *v = &vinos[n];
    pthread_mutex_lock(&v->lock);
    if (v->stream) { FSEventStreamStop(v->stream); FSEventStreamInvalidate(v->stream); FSEventStreamRelease(v->stream); v->stream = NULL; }
    for (ino_ev_t *e = v->head; e;) { ino_ev_t *x = e->next; free(e); e = x; }
    for (int k = 0; k < v->nw; k++) known_free(v, k);
    v->head = v->tail = NULL; v->queued = 0; v->used = 0; v->nw = 0;
    close(v->wfd);
    pthread_mutex_unlock(&v->lock);
  }
  sys_close(h);
}
int fd_host(proc_t *p, int g) { return p->files && g >= 0 && g < p->files->n ? p->files->host[g] : -1; }
static void fd_grow(files_t *f, int n) {
  if (n <= f->n) return;
  f->host = realloc(f->host, n * sizeof(int));
  f->cloexec = realloc(f->cloexec, n);
  for (int k = f->n; k < n; k++) { f->host[k] = -1; f->cloexec[k] = 0; }
  f->n = n;
}
// a new reference to host fd h at the lowest free guest number >= min
int fd_install(proc_t *p, int h, int min, int cloexec) {
  files_t *f = p->files;
  if (!f) return -9;  // the process is gone; a thread of it is still finishing a call
  int lim = rlim_nofile(p);  // (RLIMIT_NOFILE: F_DUPFD from it EINVAL, none free below it EMFILE)
  if (min < 0 || min >= lim) return -EINVAL;
  int g = min;
  while (g < f->n && f->host[g] >= 0) g++;
  if (g >= lim) return -24;  // EMFILE
  fd_grow(f, g + 64);
  f->host[g] = h; f->cloexec[g] = cloexec;
  href_get(h);
  return g;
}
int fd_install_at(proc_t *p, int h, int g, int cloexec) {
  files_t *f = p->files;
  if (!f) return -9;
  if (g < 0 || g >= rlim_nofile(p)) return -9;  // (dup2's, dup3's: EBADF at RLIMIT_NOFILE)
  fd_grow(f, g + 64);
  href_get(h);
  int old = f->host[g];
  f->host[g] = h; f->cloexec[g] = cloexec;
  href_put(old);
  return g;
}
void fd_drop(proc_t *p, int g) {
  int h = fd_host(p, g);
  if (h < 0) return;
  p->files->host[g] = -1;
  href_put(h);
}
// a host fd sys/ just made: its first guest number
int fd_adopt(proc_t *p, int h, int min) {
  if (h < 0 || (h >= MAXHOSTFD && !(h >= VFD_BASE && h < HREF_MAX))) { if (h >= 0) sys_close(h); return h < 0 ? -9 : -24; }
  int g = fd_install(p, h, min, sys_fd_cloexec(h));
  if (g < 0) { sys_close(h); return g; }
  hrefs[h] = 1;
  return g;
}
static files_t *files_dup(files_t *o) {
  files_t *f = calloc(1, sizeof *f);
  f->users = 1;
  fd_grow(f, o->n);
  for (int k = 0; k < o->n; k++) { f->host[k] = o->host[k]; f->cloexec[k] = o->cloexec[k]; href_get(o->host[k]); }
  return f;
}
void files_put(files_t *f) {
  if (--f->users) return;
  for (int k = 0; k < f->n; k++) href_put(f->host[k]);
  free(f->host);
  free(f->cloexec);
  free(f);
}

int64_t do_clone(vtask_t *t, uint64_t flags, uint64_t newsp, uint64_t ptid, uint64_t tls, uint64_t ctid) {
  regs_t *r = malloc(sizeof *r);
  regs_get(t->vcpu, r);
  r->x[0] = 0;
  if (newsp) r->sp = newsp;
  if (flags & 0x80000) r->tpidr = tls;  // CLONE_SETTLS
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc, *np = p;
  mm_t *m;
  if (flags & 0x100) { m = t->mm; }  // CLONE_VM
  else m = mm_fork(t->mm);
  if (!(flags & 0x10000)) {  // a new process
    np = calloc(1, sizeof *np);
    np->parent = (flags & 0x8000) && p->parent ? p->parent : p;  // CLONE_PARENT
    np->parent_tid = (flags & 0x8000) && p->parent ? p->parent_tid : t->tid;  // (PR_SET_PDEATHSIG's: that thread's end; CLONE_PARENT's the caller's)
    np->pgid = p->pgid; np->sid = p->sid;
    strlcpy(np->cwd, p->cwd, sizeof np->cwd);
    strlcpy(np->gcwd, p->gcwd, sizeof np->gcwd);
    if (flags & 0x400) { np->files = p->files; p->files->users++; } else np->files = files_dup(p->files);
    np->mm = m;  // the process's reference: the fork's own, or a new one on a shared address space
    if (flags & 0x100) __atomic_add_fetch(&m->users, 1, __ATOMIC_SEQ_CST);
    memcpy(np->act, p->act, sizeof np->act);
    np->x86_upcall = p->x86_upcall;
    np->x86 = p->x86;
    pthread_mutex_lock(&dkl_ids_mu); np->ids = t->ids; pthread_mutex_unlock(&dkl_ids_mu);  // (the forking thread's: one state of them)
    np->pflags = p->pflags;
    strlcpy(np->exe, p->exe, sizeof np->exe);
    strlcpy(np->name, t->comm[0] ? t->comm : p->name, sizeof np->name);  // (the calling thread's name, as Linux's comm)
    np->dump_filter = p->dump_filter;
    memcpy(np->rlim, p->rlim, sizeof np->rlim);
    if (p->cmdline) { np->cmdline = malloc(p->cmdlen + 1); memcpy(np->cmdline, p->cmdline, p->cmdlen); np->cmdlen = p->cmdlen; }
    if (p->environ) { np->environ = malloc(p->envlen + 1); memcpy(np->environ, p->environ, p->envlen); np->envlen = p->envlen; }
    np->start_ns = mono_ns();
    np->exit_signal = (int)(flags & 0xff);
    if (proc_add(np)) { pthread_mutex_unlock(&proc_lock); free(np); free(r); DBG("clone: process table full\n"); return -11; }
  }
  int tid = alloc_pid();
  if (np != p && tid >= 0) np->pid = tid;
  // a thread, as the other engines on the root see it (vm/peers.c)
  int tslot = np == p && tid >= 0 ? peer_tid_add(tid, p->pid) : 0;
  // no pid to give (an engine out of its namespace since: alloc_pid), or the container's table of processes
  // or of threads full (vm/peers.c): EAGAIN, the new one undone
  if (tid < 0 || tslot < 0 || (np != p && peer_publish(np))) {
    if (np != p) {
      for (int i = 0; i < MAXPROC; i++) if (procs[i] == np) procs[i] = NULL;
      files_put(np->files);
      free(np->cmdline); free(np->environ); free(np);
    }
    pthread_mutex_unlock(&proc_lock);
    if (np != p || !(flags & 0x100)) mm_put(m);  // (a thread's own: none, on its process's address space)
    free(r);
    return -11;
  }
  vtask_t *nt = task_new(np, m, r);  // the task's reference
  nt->tid = tid;
  nt->caps = t->caps;  // (its creator's capabilities, as Linux's: a thread's own from then on)
  pthread_mutex_lock(&dkl_ids_mu); nt->ids = t->ids; pthread_mutex_unlock(&dkl_ids_mu);  // (its ids too)
  sched_fork(t, nt);   // (its scheduling and I/O priorities)
  seccomp_fork(t, nt);  // (and its seccomp mode and filters)
  nt->peer = tslot;
  nt->blocked = t->blocked;
  nt->tso = t->tso;
  nt->persona = t->persona;
  if (np == p) memcpy(nt->comm, t->comm, sizeof nt->comm);
  if (np == p) { nt->alt_sp = 0; nt->alt_size = 0; } else { nt->alt_sp = t->alt_sp; nt->alt_size = t->alt_size; }
  if (flags & 0x200000) nt->clear_tid = ctid;       // CLONE_CHILD_CLEARTID
  int vfork = (flags & 0x4000) && np != p;
  if (vfork) np->vfork_waiting = 1;
  pthread_mutex_unlock(&proc_lock);
  if ((flags & 0x100000) && ptid && !fault_in(t->mm, ptid, 1)) *(int32_t *)WA(t->mm, ptid) = tid;  // PARENT_SETTID
  if ((flags & 0x1000000) && ctid && !fault_in(m, ctid, 1)) *(int32_t *)WA(m, ctid) = tid;         // CHILD_SETTID
  if (task_start(nt)) { DBG("clone: pthread_create failed: %s\n", strerror(errno)); return -11; }
  if (vfork) {
    park(t);
    pthread_mutex_lock(&proc_lock);
    while (np->vfork_waiting) pthread_cond_wait(&proc_cond, &proc_lock);
    pthread_mutex_unlock(&proc_lock);
    unpark(t);
  }
  return tid;
}

// a guest vector of strings (argv, envp; 0: none) copied out, each pointer and string read as guest
// memory: EFAULT for one that is not, E2BIG for a string past Linux's MAX_ARG_STRLEN or for more than
// *budget bytes in all (strings and pointers, argv's and envp's: what the new stack takes, as
// setup_exec checks it later), counted down as they are copied; a NULL-ended array
static int64_t copy_strv(mm_t *m, uint64_t gv, char ***out, int *n, uint64_t *budget) {
  int cap = 16, k = 0;
  char **v = calloc(cap + 1, sizeof *v), *buf = malloc(131072);
  int64_t r = 0;
  for (; gv; k++) {
    uint64_t p;
    if ((r = user_read(m, gv + 8ull * k, &p, 8)) || !p) break;
    if ((r = user_str(m, p, buf, 131072))) { if (r == -36) r = -7; break; }
    size_t need = strlen(buf) + 1 + 8;
    if (need > *budget) { r = -7; break; }  // E2BIG, before the host holds more than the stack would
    *budget -= need;
    if (k == cap) { cap *= 2; v = realloc(v, (cap + 1) * sizeof *v); }
    v[k] = strdup(buf);
  }
  free(buf);
  if (r) { for (int i = 0; i < k; i++) free(v[i]); free(v); return r; }
  v[k] = NULL;
  *out = v; *n = k;
  return 0;
}

int64_t do_execve(vtask_t *t, uint64_t gpath, uint64_t gargv, uint64_t genv) {
  char path[4096];
  int64_t r = user_str(t->mm, gpath, path, sizeof path);
  return r ? r : do_execve_path(t, path, gargv, genv);
}
int64_t do_execve_path(vtask_t *t, const char *gp, uint64_t gargv, uint64_t genv) {
  // everything is copied out of the old address space before it goes, read as guest memory
  char path[4096];
  strlcpy(path, gp, sizeof path);
  char **av = NULL, **ev = NULL;
  int na = 0, ne = 0;
  uint64_t budget = STACK_SIZE / 4;
  int64_t cr = copy_strv(t->mm, gargv, &av, &na, &budget);
  if (!cr && (cr = copy_strv(t->mm, genv, &ev, &ne, &budget))) { for (int k = 0; k < na; k++) free(av[k]); free(av); }
  if (cr) { exec_first(-1, -1, 0, 0); return cr; }  // (what execveat set for this exec goes too)
  if (!na) { av[0] = strdup(path); }
  DBG("vm exec tid %d: %s\n", t->tid, path);
  mm_t *m = mm_new();
  uint64_t entry, sp;
  struct dkl_ids ids;  // the new program's, in force once the old image's other threads are gone
  pthread_mutex_lock(&dkl_ids_mu); ids = t->ids; pthread_mutex_unlock(&dkl_ids_mu);
  uint32_t gen0 = ids.cred_gen;  // (another thread's setuid meanwhile: a generation after it, not before)
  // one working directory for the program looked up and for /proc's path to it (another thread's chdir
  // meanwhile changes neither)
  char cwd[sizeof t->proc->cwd], gcwd[sizeof t->proc->gcwd];
  strlcpy(cwd, t->proc->cwd, sizeof cwd);
  strlcpy(gcwd, t->proc->gcwd, sizeof gcwd);
  const char *was_cwd = dkl_cwd, *was_gcwd = dkl_gcwd;
  dkl_cwd = cwd; dkl_gcwd = gcwd;
  char ran[4096];  // what was loaded (for a script, its interpreter), whole until /proc normalizes it
  int r = setup_exec(m, path, av, ev, &entry, &sp, &ids, ran, sizeof ran);
  if (!r) exe_canon(cwd, gcwd, ran, sizeof ran);
  dkl_cwd = was_cwd; dkl_gcwd = was_gcwd;
  // exec commits in one hold of proc_lock, from FEX's descriptor's number (EMFILE when the table will
  // have none: nothing of the process changed yet) to the descriptor installed
  if (!r) {
    pthread_mutex_lock(&proc_lock);
    if (exec_passing() && !exec_pass_room(t->proc)) { pthread_mutex_unlock(&proc_lock); exec_pass_drop(); r = -24; }
  }
  if (!r) proc_set_args_cwd(t->proc, cwd, gcwd, ran, path, av, ev);
  for (int k = 0; av[k]; k++) free(av[k]);
  for (int k = 0; k < ne; k++) free(ev[k]);
  free(av); free(ev);
  if (r) { mm_put(m); return r; }
  mm_t *old = t->mm;
  proc_t *p = t->proc;
  for (vtask_t *o = p->tasks; o; o = o->next) if (o != t && !o->dead) { o->dead = 1; kick(o); }
  // a set-ID program's (its bits taken, whatever ids it gave): personality's flags that would weaken it
  // go (PER_CLEAR_ON_SETID), as Linux has it
  if (exec_took_setid()) { t->persona &= ~0x0740000u; t->pdeath_sig = 0; }  // (PR_SET_PDEATHSIG too, as secure execution clears it)
  // an exec from a thread but the first: it takes the process's pid as its tid (de_thread), the first
  // thread's place, ended or ending now
  if (t->tid != p->pid) {
    peer_tid_gone(t->peer);
    t->peer = 0;
    t->tid = p->pid;
  }
  p->leader_gone = 0;
  // (dumpable again, but after a set-ID exec; the thread's name the program's)
  pthread_mutex_lock(&dkl_ids_mu);
  __atomic_store_n(&p->pflags.undumpable, exec_took_setid() != 0, __ATOMIC_RELAXED);
  // ids changed by another thread while this exec read the program (setuid and its kin): their generation
  // never turned back (PR_SET_PDEATHSIG set since would count as set under the ids exec started with)
  if (t->ids.cred_gen != gen0) ids.cred_gen = (ids.cred_gen > t->ids.cred_gen ? ids.cred_gen : t->ids.cred_gen) + 1;
  p->ids = ids; t->ids = ids; ids_exec_caps(&ids, &t->caps);  // (the exec's thread the first now: the process's too)
  pthread_mutex_unlock(&dkl_ids_mu);
  t->comm[0] = 0;
  peer_publish(p);  // the new program and its ids, together (vm/peers.c)
  mm_t *old_p = p->mm;
  __atomic_add_fetch(&m->users, 1, __ATOMIC_SEQ_CST);  // m's first reference is the process's, this one the task's
  t->mm = m;
  p->mm = m;
  // close-on-exec descriptors go
  if (p->files->users > 1) { files_t *f = files_dup(p->files); p->files->users--; p->files = f; }
  for (int g = 0; g < p->files->n; g++) if (p->files->host[g] >= 0 && p->files->cloexec[g]) fd_drop(p, g);
  exec_pass_fd(p, m);
  if (p->vfork_waiting) { p->vfork_waiting = 0; pthread_cond_broadcast(&proc_cond); }
  for (int k = 1; k <= 64; k++) if (p->act[k].handler != 1) memset(&p->act[k], 0, sizeof p->act[k]);
  p->x86_upcall = 0;  // (a new program's runner says its own)
  p->x86 = exec_ran_runner();
  t->alt_sp = t->alt_size = 0;
  pthread_mutex_unlock(&proc_lock);
  if (t->tso) { t->tso = 0; hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_ACTLR_EL1, 0); }  // a new program starts in Arm's order
  t->clear_tid = 0;
  dkl_mm = m;
  mm_put(old);
  if (old_p) mm_put(old_p);
  regs_t z = {0};
  z.sp = sp; z.pc = entry;
  regs_set(t->vcpu, &z);
  hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_TTBR0_EL1, m->root | ((uint64_t)m->asid << 48));
  return 0;
}

// a child's end, stop or continue, for wait4 and waitid: its pid (0 with WNOHANG and none yet) and its
// wait status. exits: whether an exited child is what is waited for; options: WNOHANG, WNOWAIT, and
// WUNTRACED (2) and WCONTINUED (8) for the stops and continues
// which children: kind 0 any, 1 the one with pid id, 2 those in process group id
static int64_t do_wait(vtask_t *t, int kind, int id, int *status, int options, int exits) {
  int parked = 0;
  pthread_mutex_lock(&proc_lock);
  proc_t *me = t->proc;
  for (;;) {
    int any = 0;
    for (int i = 0; i < MAXPROC; i++) {
      proc_t *c = procs[i];
      if (!c || c->parent != me || c->reaped) continue;
      if (kind == 1 && c->pid != id) continue;
      if (kind == 2 && c->pgid != id) continue;
      any = 1;
      int ev = c->zombie ? 0 : c->wait_event;
      if ((ev == 1 && (options & 2)) || (ev == 2 && (options & 8))) {
        int cpid = c->pid;
        *status = ev == 1 ? (c->stop_sig << 8) | 0x7f : 0xffff;
        if (!(options & 0x1000000)) c->wait_event = 0;
        pthread_mutex_unlock(&proc_lock);
        unpark(t);
        return cpid;
      }
      if (exits && c->zombie && !c->ntasks) {
        int cpid = c->pid, st = c->status;
        if (!(options & 0x1000000)) { c->reaped = 1; procs[i] = NULL; peer_gone(c); if (c->mm) mm_put(c->mm); free(c->cmdline); free(c->environ); free(c); }  // not WNOWAIT
        pthread_mutex_unlock(&proc_lock);
        unpark(t);
        *status = st;
        return cpid;
      }
    }
    if (!any) { pthread_mutex_unlock(&proc_lock); unpark(t); return -10; }  // ECHILD
    if (options & 1) { pthread_mutex_unlock(&proc_lock); unpark(t); return 0; }  // WNOHANG
    if (t->dead || deliverable(t)) { pthread_mutex_unlock(&proc_lock); unpark(t); return -4; }
    // about to wait: park once (the task may keep its vCPU, so has_vcpu says nothing), then look again
    if (!parked) { pthread_mutex_unlock(&proc_lock); park_keep(t); parked = 1; pthread_mutex_lock(&proc_lock); continue; }
    pthread_cond_wait(&proc_cond, &proc_lock);
    if (t->has_vcpu && __atomic_load_n(&vcpu_demand, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&proc_lock); vcpu_yield(t); pthread_mutex_lock(&proc_lock); }
  }
}

int64_t do_wait4(vtask_t *t, int pid, uint64_t gstatus, int options) {
  int st = 0;
  int kind = pid > 0 ? 1 : pid == -1 ? 0 : 2;
  int64_t r = do_wait(t, kind, pid > 0 ? pid : pid == 0 ? t->proc->pgid : -pid, &st, options & (1 | 2 | 8 | 0x1000000), 1);
  if (r > 0 && gstatus) *(int32_t *)gx(gstatus) = st;
  return r;
}

// waitid(idtype, id, infop, options): the same wait, its answer as a siginfo
int64_t do_waitid(vtask_t *t, int idtype, int id, uint64_t infop, int options) {
  enum { WEXITED_ = 4, WSTOPPED_ = 2, WCONTINUED_ = 8, WNOHANG_ = 1, WNOWAIT_ = 0x1000000 };
  if (!(options & (WEXITED_ | WSTOPPED_ | WCONTINUED_)) || (options & ~(WEXITED_ | WSTOPPED_ | WCONTINUED_ | WNOHANG_ | WNOWAIT_ | 0xe0000000))) return -EINVAL;
  if (idtype < 0 || idtype > 2 || (idtype == 1 && id <= 0) || (idtype == 2 && id < 0)) return -EINVAL;  // P_ALL, P_PID, P_PGID (no pidfds)
  int gid = idtype == 2 ? (id ? id : t->proc->pgid) : id;
  if (infop && user_ok(t->proc->mm, infop, 128)) return -EFAULT;  // before a child is consumed
  int st = 0;
  int64_t r = do_wait(t, idtype, gid, &st, options & (WNOHANG_ | WNOWAIT_ | WSTOPPED_ | WCONTINUED_), (options & WEXITED_) != 0);
  if (r < 0) return r;
  if (infop) {
    uint8_t *si = (uint8_t *)gx(infop);
    memset(si, 0, 128);
    if (r > 0 && ((st & 0xff) == 0x7f || st == 0xffff)) {  // CLD_STOPPED with the stop signal, CLD_CONTINUED
      *(int32_t *)si = 17;
      *(int32_t *)(si + 8) = st == 0xffff ? 6 : 5;
      *(int32_t *)(si + 16) = (int32_t)r;
      *(int32_t *)(si + 24) = st == 0xffff ? 18 : (st >> 8) & 0xff;
    } else if (r > 0) {
      int sig = st & 0x7f;
      *(int32_t *)si = 17;                                   // si_signo: SIGCHLD
      *(int32_t *)(si + 8) = !sig ? 1 : (st & 0x80) ? 3 : 2;  // si_code: CLD_EXITED, CLD_DUMPED, CLD_KILLED
      *(int32_t *)(si + 16) = (int32_t)r;                    // si_pid
      *(int32_t *)(si + 24) = sig ? sig : (st >> 8) & 0xff;  // si_status: the exit code, or the signal
    }
  }
  return 0;
}

// whether by (its thread's capabilities bc) may signal q, as Linux decides: CAP_KILL effective (root's, unless
// capset dropped it); a real or effective uid of by's that is q's real or saved one; or SIGCONT within the session
static int may_signal(const proc_t *by, const struct dkl_caps *bc, const proc_t *q, int sig) {
  const struct dkl_ids *a = &by->ids, *b = &q->ids;
  if (dkl_cap(bc, CAP_KILL) || (sig == 18 && by->sid == q->sid)) return 1;
  return a->r_uid == b->r_uid || a->r_uid == b->s_uid || a->e_uid == b->r_uid || a->e_uid == b->s_uid;
}
// a signal the container's processes send its pid 1 that Linux takes and drops: one it has no handler for
// (SIGKILL and SIGSTOP never have one), unless blocked (queued then: the handler may be set by the time it
// is unblocked) by the thread it is for (to: tkill's and tgkill's; NULL, a process's: its main thread).
// What the host sends (docker stop, docker kill) comes another way.
// One queued so is marked the guest's: if it is still unhandled when it comes, it is dropped then (deliver).
// (The mark is where the signal is pending: the thread's for tkill's and tgkill's, the process's for kill's.)
static int init_shielded(proc_t *q, vtask_t *to, int sig) {
  if (q->pid != 1 || q != init_proc) return 0;
  if (sig == 9 || sig == 19) return 1;
  vtask_t *by = to;
  if (!by) {
    by = q->tasks;
    for (vtask_t *t = q->tasks; t; t = t->next) if (t->tid == q->pid) by = t;
  }
  int blocked = by && (by->blocked & SIGBIT(sig));
  if (q->act[sig].handler == 0 && !blocked) return 1;
  // queued (handled now, or blocked): the guest's, dropped as it comes if unhandled by then, as Linux's
  // init does. Not marked if not to be queued at all (ignored, and not blocked: one blocked is kept, ignored
  // or not), nor if pending already: one the host sent, which it coalesces with, stays the host's.
  if (dropped(q, sig) && !blocked) return 0;
  if (to && !(to->pending & SIGBIT(sig))) to->guest_sent |= SIGBIT(sig);
  if (!to && !(q->pending & SIGBIT(sig))) q->guest_sent |= SIGBIT(sig);
  return 0;
}
// kill among this engine's processes (proc_lock held): 0, -EPERM for targets none of which by may
// signal, -ESRCH for none. -1: every process but pid 1 and by's, 0 for any there (Linux's, EPERM or not)
static int kill_locked(proc_t *by, const struct dkl_caps *bc, int pid, int sig) {
  int found = 0, sent = 0;
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];  // (a zombie too, until reaped: there, taking a signal and nothing coming of it)
    if (!p) continue;
    if (pid > 0 ? p->pid != pid : pid == 0 ? p->pgid != by->pgid : pid == -1 ? p->pid == 1 || p == by : p->pgid != -pid) continue;
    found = 1;
    if (!may_signal(by, bc, p, sig)) continue;
    sent = 1;
    struct sinfo si = {0, by->pid, (int32_t)by->ids.r_uid, 0, 0};  // SI_USER, from by
    if (sig && !p->zombie && !init_shielded(p, NULL, sig)) signal_proc_from(p, sig, &si);
  }
  return !found ? -3 : sent || pid == -1 ? 0 : -1;
}
int64_t do_kill(vtask_t *t, int pid, int sig) {
  if (sig < 0 || sig > 64) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  int r = kill_locked(t->proc, &t->caps, pid, sig);
  pthread_mutex_unlock(&proc_lock);
  // the other engines' on the root (docker exec's, or the main one's): every process, for -1; a process or
  // a group not here (a group is one engine's: setpgid joins one of the caller's session only)
  if (pid == -1) {
    int64_t pr = peer_kill(-1, sig, &t->ids, dkl_cap(&t->caps, CAP_KILL), 0, 0, t->proc->pid);
    return !r || !pr ? 0 : pr == -11 ? -11 : r;  // (a FIFO full there: EAGAIN, not "none here")
  }
  if (r == -3 && pid != 0) return peer_kill(pid, sig, &t->ids, dkl_cap(&t->caps, CAP_KILL), 0, 0, t->proc->pid);
  return r;
}
// a kill another engine on the root passed on, for one of this engine's processes, or (thread) for the
// thread pid of its process tgid, as tkill and tgkill reach it (vm/peers.c), by a process of real and effective
// uids ruid and euid, CAP_KILL effective or not (kill): checked again against the process as it is now (its ids
// may have changed since the sender looked; a session is one engine's, so no SIGCONT within one)
void kill_here(int pid, int tgid, int sig, int thread, uint32_t ruid, uint32_t euid, int kill, int from) {
  if (sig < 1 || sig > 64 || pid <= 0) return;
  pthread_mutex_lock(&proc_lock);
  proc_t *p = proc_by_pid(thread ? tgid : pid);
  if (p && !kill && ruid != p->ids.r_uid && ruid != p->ids.s_uid && euid != p->ids.r_uid && euid != p->ids.s_uid) p = NULL;
  struct sinfo si = {thread ? -6 : 0, from, (int32_t)ruid, 0, 0};  // SI_USER or SI_TKILL, from the sender there
  if (p && !p->zombie && !thread && !init_shielded(p, NULL, sig)) signal_proc_from(p, sig, &si);
  if (p && !p->zombie && thread)
    for (vtask_t *t = p->tasks; t; t = t->next)
      if (t->tid == pid && !t->dead) {
        if (!init_shielded(p, t, sig)) signal_task_from(t, sig, &si);
        break;
      }
  pthread_mutex_unlock(&proc_lock);
}

// tkill (tgid 0) and tgkill: the thread tid, of process tgid for tgkill, if by may signal it; another
// engine's too (vm/peers.c: a process's first thread by its pid, its others by the table of them)
int64_t do_tkill(vtask_t *by, int tgid, int tid, int sig) {
  if (sig < 0 || sig > 64 || tid <= 0 || tgid < 0) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  vtask_t *hit = NULL;
  for (int i = 0; i < MAXPROC && !hit; i++)
    if (procs[i] && !procs[i]->zombie && (!tgid || procs[i]->pid == tgid))
      for (vtask_t *t = procs[i]->tasks; t; t = t->next) if (t->tid == tid && !t->dead) { hit = t; break; }
  int64_t r = !hit ? -3 : !may_signal(by->proc, &by->caps, hit->proc, sig) ? -1 : 0;
  struct sinfo si = {-6, by->proc->pid, (int32_t)by->proc->ids.r_uid, 0, 0};  // SI_TKILL
  if (!r && sig && !init_shielded(hit->proc, hit, sig)) signal_task_from(hit, sig, &si);
  pthread_mutex_unlock(&proc_lock);
  if (r == -3) return peer_kill(tid, sig, &by->ids, dkl_cap(&by->caps, CAP_KILL), 1, tgid, by->proc->pid);
  return r;
}
// rt_sigqueueinfo (tid 0: process tgid) and rt_tgsigqueueinfo: a signal with the siginfo the caller gives
// (its si_code, pid, uid and value), as Linux lets it: to another process only one whose si_code is
// negative and not SI_TKILL (it cannot pass for the kernel or for kill)
int64_t do_sigqueue(vtask_t *by, int tgid, int tid, int sig, const uint8_t info[128]) {
  if (sig < 0 || sig > 64 || tgid <= 0 || tid < 0) return -EINVAL;
  struct sinfo si = {0};
  memcpy(&si.code, info + 8, 4); memcpy(&si.pid, info + 16, 4); memcpy(&si.uid, info + 20, 4); memcpy(&si.value, info + 24, 8);
  if ((si.code >= 0 || si.code == -6) && tgid != by->proc->pid) return -EPERM;
  pthread_mutex_lock(&proc_lock);
  proc_t *q = proc_by_pid(tgid);
  vtask_t *hit = NULL;
  if (q && tid) for (vtask_t *t = q->tasks; t; t = t->next) if (t->tid == tid && !t->dead) { hit = t; break; }
  int64_t r = !q || q->zombie || (tid && !hit) ? -ESRCH : !may_signal(by->proc, &by->caps, q, sig) ? -EPERM : 0;
  if (!r && sig && !init_shielded(q, hit, sig)) { if (hit) signal_task_from(hit, sig, &si); else signal_proc_from(q, sig, &si); }
  pthread_mutex_unlock(&proc_lock);
  return r;
}
// host fds sys/ just made inside a call (pipe2, socketpair, SCM_RIGHTS received): their guest
// numbers, decided before anything reaches guest memory, where another thread could rewrite them. All
// or none: on failure every one of them is closed and -errno returned.
int vm_adopt(const int *h, int n, int *g) {
  if (!self) { memcpy(g, h, n * sizeof *g); return 0; }
  int hs[n > 0 ? n : 1];  // (g may be h itself: recvmsg's rights are made guest fds in place)
  memcpy(hs, h, (size_t)n * sizeof *hs);
  pthread_mutex_lock(&proc_lock);
  int k, r = 0;
  for (k = 0; k < n; k++) if ((g[k] = fd_adopt(self->proc, hs[k], 0)) < 0) { r = g[k]; break; }  // (fd_adopt closes hs[k])
  if (r) {
    for (int j = 0; j < k; j++) fd_drop(self->proc, g[j]);
    for (int j = k + 1; j < n; j++) sys_close(hs[j]);  // (what sys/ noted of each going with it: an eventfd's hold)
  }
  for (int j = 0; !r && j < n; j++) proc_noted_open(hs[j]);  // one received on a coredump_filter is one still (SCM_RIGHTS)
  // a socketpair's ends: this process's, each the other's peer (SO_PEERCRED), noted before the guest sees them
  for (int j = 0; !r && j < n && self->last_nr == 199; j++) peercred_made(hs[j], self->proc, 1);
  pthread_mutex_unlock(&proc_lock);
  return r;
}
// /dev/fd/N names the calling process's fd N. The path is opened later in the call, after a close on
// another thread could have freed the number: the call gets a dup of its own, closed when it returns.
int vm_fd(int g) {
  if (!self) return g;
  pthread_mutex_lock(&proc_lock);
  int h = proc_dump_reopen(fd_host(self->proc, g));  // a coredump_filter's: opened anew, an offset of its own
  if (h == -2) h = call_dup_locked(fd_host(self->proc, g));
  pthread_mutex_unlock(&proc_lock);
  return h;
}

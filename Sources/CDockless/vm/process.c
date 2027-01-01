// Processes and their fd tables; clone, execve, wait4, waitid, kill; host fds handed to a process.
#include "vm.h"
#include <sys/resource.h>

static void fd_grow(files_t *f, int n);
static int64_t do_wait(vtask_t *t, int kind, int id, int *status, uint64_t cpu[2], int options, int exits, int *traced);

int hrefs[HREF_MAX] = {0};
uint64_t hwino[HREF_MAX] = {0};  // a name store's file opened to write: its inode (tagged, sys/overlay.c)
uint64_t hnino[HREF_MAX] = {0};  // a name store's file opened while a store is watched: its inode (opens, reads, closes)
uint8_t hndir[HREF_MAX] = {0};   // and whether that is a directory
uint8_t hfull[HREF_MAX] = {0};   // a host fd the guest opened as /dev/full (the Mac's /dev/zero): writes fail, ENOSPC
uint32_t hopath[HREF_MAX] = {0};  // an O_PATH open's status flags (an ordinary read-only open on the Mac)
uint8_t hsig[HREF_MAX] = {0};    // a host fd's F_SETSIG signal (0: SIGIO)
uint8_t htmp[HREF_MAX] = {0};    // a file opened where there are tmpfs or bind mounts (1; 2: for writing), its inotify events (vm/syscall.c)
uint8_t hmade[HREF_MAX] = {0};   // a file its open made (F_CREATED_QUERY)
static char *htpath[HREF_MAX];   // its host path as opened while watched: the name an unlinked one's events come by
// an event of a tmpfs or bind mount file h's (its open, a read, a write, a last close): by the name it has, or, its last name gone,
// the one it had (Linux's fsnotify_parent still finds the directory; IN_EXCL_UNLINK's watch is told nothing)
void htmp_event(int h, uint32_t mask) {
  if (h < 0 || h >= HREF_MAX || !htmp[h] || !hostev_watched()) return;
  struct stat st;
  if (htpath[h] && !fstat(h, &st) && st.st_nlink == 0) hostev_event(mask, htpath[h], -1, &st, 0, 1);
  else hostev_event(mask, NULL, h, NULL, 0, 0);
}
static uint64_t htino[HREF_MAX];  // its inode, once looked for (0: not yet)
static int htmp_top;              // (one past the highest h of them so far)
// the next host fd from h on that has the file st open, -1 none (proc_lock held)
static int htmp_next(const struct stat *st, int h) {
  struct stat s;
  for (int top = __atomic_load_n(&htmp_top, __ATOMIC_ACQUIRE); h < top; h++) {
    if (!htmp[h] || (htino[h] && htino[h] != st->st_ino) || fstat(h, &s)) continue;
    htino[h] = s.st_ino;
    if (s.st_ino == st->st_ino && s.st_dev == st->st_dev) return h;
  }
  return -1;
}
// whether a file whose last name, host path path, just went is open still: its IN_DELETE_SELF comes with its last
// close then (href_put), by that name
int htmp_open(const struct stat *st, const char *path) {
  int open = 0;
  pthread_mutex_lock(&proc_lock);
  for (int h = -1; (h = htmp_next(st, h + 1)) >= 0;) {
    open = 1;
    if (!htpath[h]) htpath[h] = strdup(path);
  }
  pthread_mutex_unlock(&proc_lock);
  return open;
}
static void htmp_closed(int h) {
  struct stat st;
  int o;
  htmp_event(h, htmp[h] & 2 ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE);
  if (htpath[h] && hostev_watched() && !fstat(h, &st) && st.st_nlink == 0 && !S_ISDIR(st.st_mode) &&
      ((o = htmp_next(&st, 0)) < 0 || (o == h && htmp_next(&st, h + 1) < 0)))
    hostev_event(IN_DELETE_SELF, htpath[h], -1, &st, 1, 1);
  htmp[h] = 0;
  free(htpath[h]);
  htpath[h] = NULL;
}
void htmp_opened(int h, int how) {
  char p[PATH_MAX];
  // (one with no name yet, an O_TMPFILE's: linkat's is found once it has it)
  char *path = how && hostev_watched() && !memfd_unnamed(h) && fcntl(h, F_GETPATH, p) >= 0 ? strdup(p) : NULL;
  pthread_mutex_lock(&proc_lock);
  free(htpath[h]);
  htpath[h] = path;
  htino[h] = 0;
  htmp[h] = (uint8_t)how;
  if (how && h < MAXHOSTFD && h >= htmp_top) __atomic_store_n(&htmp_top, h + 1, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&proc_lock);
}
// an open whose host fd becomes no process's after all (EMFILE, ETXTBSY), about to be closed: nothing noted of it
// left to its number's next (proc_lock held)
void href_refused(int h) {
  if (h < 0 || h >= HREF_MAX) return;
  hwino[h] = hnino[h] = 0;
  hmade[h] = htmp[h] = 0;
  free(htpath[h]);
  htpath[h] = NULL;
}
uint8_t hkind[HREF_MAX] = {0};  // 0: not looked at, 1: never makes a call wait (files, /dev/null...), 2: may

// signalfd: a host pipe that holds a byte while one of its signals is pending; a read takes the
// signals themselves from the process
struct vsfds_entry vsfds[MAXSFD] = {0};
int vsfd_of(int h) { for (int i = 0; i < MAXSFD; i++) if (vsfds[i].used && vsfds[i].rfd == h) return i; return -1; }

// inotify on FSEvents: a host pipe that holds a byte while events are queued. The streams cover the
// paths of the instance's watches (FSEvents is recursive; what is not a watched directory's own entry
// or the watched path itself is dropped) and their per-file events are turned into Linux records.
vino_t vinos[MAXINO] = {0};
dispatch_queue_t ino_queue = 0;
int vino_of(int h) { for (int i = 0; i < MAXINO; i++) if (vinos[i].used && vinos[i].rfd == h) return i; return -1; }

// whether host fd h is one of these or a pidfd, for the calls that take only pipes (proc_lock not held)
int vm_anon_fd(int h) {
  pthread_mutex_lock(&proc_lock);
  int r = vsfd_of(h) >= 0 || vino_of(h) >= 0 || pidfd_of(h) >= 0;
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// the program's path as /proc shows it: absolute, a relative one from the working directory (. and
// doubled slashes gone; .. kept, a symlink before it followed when the path is); too long, as given
void exe_path(const char *cwd, const char *gcwd, const char *exe, char *out, size_t n) {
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

void proc_set_args(proc_t *p, const char *exe, char **av, char **ev) {
  struct guest_fs *fs = self && self->proc == p ? task_fs(self) : p->tasks ? task_fs(p->tasks) : &p->fs;
  proc_set_args_cwd(p, fs->cwd, fs->gcwd, exe, exe, av, ev);
}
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

proc_t *procs[MAXPROC] = {0};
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
  return pt_tid_kept_locked(pid);
}
int alloc_pid(void) {  // under proc_lock; tids and pids come from one counter as on Linux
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

// A process started by the engine, with no parent in the container. Fork
// inherits a different set of attributes and keeps its own setup path.
// Copy paths under proc_lock (or before a process's first task starts); umask is atomic in sys/.
struct guest_fs *guest_fs_copy(const struct guest_fs *from) {
  struct guest_fs *fs = calloc(1, sizeof *fs);
  if (!fs) return NULL;
  strlcpy(fs->cwd, from->cwd, sizeof fs->cwd);
  strlcpy(fs->gcwd, from->gcwd, sizeof fs->gcwd);
  strlcpy(fs->root, from->root, sizeof fs->root);
  strlcpy(fs->hroot, from->hroot, sizeof fs->hroot);
  fs->mask = __atomic_load_n(&from->mask, __ATOMIC_RELAXED);
  fs->users = 1;
  return fs;
}
mode_t *guest_umask(void) { return self && self->proc ? &task_fs(self)->mask : &ov_umask; }
proc_t *proc_new_external(void) {
  proc_t *p = calloc(1, sizeof *p);
  if (!p) return NULL;
  p->mask = __atomic_load_n(&ov_umask, __ATOMIC_RELAXED);
  p->files = calloc(1, sizeof *p->files);
  if (!p->files) { free(p); return NULL; }
  p->files->users = 1;
  p->dump_filter = 0x33;  // Linux default: anonymous and ELF headers, private and shared
  rlim_init(p);
  p->ids = *sys_ids();
  return p;
}

int proc_register_locked(proc_t *p, int fds[3]) {
  for (int k = 0; k < 3; k++) {
    fd_adopt(p, fds[k], 0);
    fds[k] = -1;
  }
  p->pid = p->pgid = p->sid = alloc_pid();
  return p->pid < 0 ? -11 : proc_add(p);
}

void proc_discard_locked(proc_t *p) {
  // A failed thread start may already have released the descriptor table.
  if (p->files) files_put(p->files);
  p->files = NULL;
  proc_reap_locked(p);
}

int proc_add(proc_t *p) {
  for (int i = 0; i < MAXPROC; i++) if (!procs[i]) { procs[i] = p; return 0; }
  return -11;
}
// a zombie with no thread left, waited for (its parent's wait, or an exec's end: vm/exec.c): gone (proc_lock held)
void proc_reap_locked(proc_t *c) {
  c->reaped = 1;
  pt_reaped_locked(c);
  pidfd_reaped_locked(c);
  for (int i = 0; i < MAXPROC; i++) if (procs[i] == c) procs[i] = NULL;
  if (c->mm) mm_put(c->mm);
  free(c->cmdline);
  free(c->environ);
  cg_namespace_put_locked(c->cg_namespace);
  guest_pid_proc_drop_locked(c);
  free(c);
}

// fd table (callers hold proc_lock)
void href_get(int h) { if (h >= 0 && h < HREF_MAX) hrefs[h]++; }
void href_put(int h) {
  if (h < 0 || h >= HREF_MAX || --hrefs[h] > 0) return;
  hrefs[h] = 0;
  if (hwino[h]) ov_ev_put(IN_CLOSE_WRITE, 0, NULL, 0, hwino[h], 0, 0, 0);
  else if (hnino[h] && ov_ev_watched((int)(hnino[h] >> 40))) ov_ev_put(IN_CLOSE_NOWRITE, 0, NULL, 0, hnino[h], hndir[h] ? S_IFDIR : 0, 0, 0);
  hwino[h] = hnino[h] = 0;
  hsig[h] = 0;
  dn_close(NULL, h);
  fasync_close(h);
  if (htmp[h]) htmp_closed(h);
  hmade[h] = 0;
  hkind[h] = 0;
  hopath[h] = 0;
  hfull[h] = 0;
  reclock_released(h);  // (its OFD locks and flock)
  guest_ns_fd_close_locked(h);
  proc_closed_fd(h);
  vm_mem_closed(h);
  int i = vsfd_of(h);
  if (i >= 0) { close(vsfds[i].wfd); vsfds[i].used = 0; }
  pidfd_closed_locked(h);
  mq_closed(h);
  int n = vino_of(h);
  if (n >= 0) ino_close(&vinos[n]);
  snd_closed(h); gpu_closed(h);
  int end = vm_pty_take(h);
  sys_close(h);
  if (end) vm_pty_closed(end);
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
  while (g < f->n && f->host[g] != -1) g++;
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
  if (f->host[g] == FD_RESERVED) return -EBUSY;
  href_get(h);
  int old = f->host[g];
  f->host[g] = h; f->cloexec[g] = cloexec;
  if (old >= 0) dn_close(f, old);
  if (old >= 0) reclock_closed(f, old);  // (dup2's close of what was there: the process's POSIX locks on its file)
  href_put(old);
  return g;
}
void fd_drop(proc_t *p, int g) {
  int h = fd_host(p, g);
  if (h < 0) return;
  p->files->host[g] = -1;
  dn_close(p->files, h);
  reclock_closed(p->files, h);
  href_put(h);
}
// a host fd sys/ just made: its first guest number
int fd_adopt(proc_t *p, int h, int min) {
  if (h < 0) return -9;
  int g = h >= MAXHOSTFD && !(h >= VFD_BASE && h < HREF_MAX) ? -24 : fd_install(p, h, min, sys_fd_cloexec(h));
  if (g < 0) { href_refused(h); snd_closed(h); gpu_closed(h); sys_close(h); return g; }
  gpu_dma_adopt(h);
  hrefs[h] = 1;
  guest_ns_fd_open_locked(h);
  return g;
}
files_t *files_dup(files_t *o) {
  files_t *f = calloc(1, sizeof *f);
  f->users = 1;
  fd_grow(f, o->n);
  for (int k = 0; k < o->n; k++) if (o->host[k] >= 0) { f->host[k] = o->host[k]; f->cloexec[k] = o->cloexec[k]; href_get(o->host[k]); }
  return f;
}
void files_exec(proc_t *p) {
  // close-on-exec descriptors go
  if (p->files->users > 1) { files_t *f = files_dup(p->files); p->files->users--; p->files = f; }
  for (int g = 0; g < p->files->n; g++) if (p->files->host[g] >= 0 && p->files->cloexec[g]) fd_drop(p, g);
}
void files_put(files_t *f) {
  if (--f->users) return;
  reclock_files_gone(f);
  for (int k = 0; k < f->n; k++) { if (f->host[k] >= 0) dn_close(f, f->host[k]); href_put(f->host[k]); }
  free(f->host);
  free(f->cloexec);
  f->host = NULL; f->cloexec = NULL; f->n = 0;
  if (!f->pins) free(f);  // (else the last pin's: vm/reclock.c)
}

int64_t do_clone(vtask_t *t, uint64_t flags, uint64_t newsp, uint64_t ptid, uint64_t tls, uint64_t ctid) {
  // a thread shares its handlers, and handlers an address space: Linux refuses either without the other
  if (((flags & 0x10000) && !(flags & 0x800)) || ((flags & 0x800) && !(flags & 0x100))) return -EINVAL;  // CLONE_THREAD, CLONE_SIGHAND, CLONE_VM
  int namespace_error = guest_clone_flags(t, flags);
  if (namespace_error) return namespace_error;
  fex_tls desc;
  int tls32 = (flags & 0x80000) && t->mm->x86 == X86_32;
  if (tls32) {
    int r = fex_read_tls(t->fex, tls, &desc, 0);
    if (r) return r;
  }
  regs_t *r = malloc(sizeof *r);
  if (!r) return -ENOMEM;
  vcpu_get_regs(&t->vcpu, r);
  r->x[0] = 0;
  if (newsp) r->sp = newsp;
  if (flags & 0x80000) r->tpidr = tls;  // CLONE_SETTLS
  pthread_mutex_lock(&proc_lock);
  int cg_error = cgroup_fork_locked(t->proc);
  if (cg_error) { pthread_mutex_unlock(&proc_lock); free(r); return cg_error; }
  struct guest_nsset namespaces;
  namespace_error = guest_namespaces_prepare_locked(t, flags, &namespaces);
  if (namespace_error) { pthread_mutex_unlock(&proc_lock); free(r); return namespace_error; }
  struct guest_fs *child_fs = (flags & 0x200) && t->private_fs ? guest_fs_get(t->private_fs) : guest_fs_copy(task_fs(t));
  if (!child_fs) { guest_namespaces_drop_locked(&namespaces); pthread_mutex_unlock(&proc_lock); free(r); return -ENOMEM; }
  proc_t *p = t->proc, *np = p;
  if (!(flags & 0x10000) && !(np = calloc(1, sizeof *np))) {
    guest_fs_put(child_fs);
    guest_namespaces_drop_locked(&namespaces);
    pthread_mutex_unlock(&proc_lock);
    free(r);
    return -ENOMEM;
  }
  mm_t *m;
  if (flags & 0x100) { m = t->mm; }  // CLONE_VM
  else m = mm_fork(t->mm);
  if (np != p) {  // a new process
    np->cg_id = p->cg_id;
    np->parent = (flags & 0x8000) && p->parent ? p->parent : p;  // CLONE_PARENT
    np->parent_tid = (flags & 0x8000) && p->parent ? p->parent_tid : t->tid;  // (PR_SET_PDEATHSIG's: that thread's end; CLONE_PARENT's the caller's)
    np->pgid = p->pgid; np->sid = p->sid;
    // The embedded state is a startup/fallback snapshot, never shared by a running task.
    strlcpy(np->cwd, child_fs->cwd, sizeof np->cwd);
    strlcpy(np->gcwd, child_fs->gcwd, sizeof np->gcwd);
    strlcpy(np->root, child_fs->root, sizeof np->root);
    strlcpy(np->fs.hroot, child_fs->hroot, sizeof np->fs.hroot);
    np->mask = __atomic_load_n(&child_fs->mask, __ATOMIC_RELAXED);
    if (flags & 0x400) { np->files = p->files; p->files->users++; } else np->files = files_dup(p->files);
    np->mm = m;  // the process's reference: the fork's own, or a new one on a shared address space
    if (flags & 0x100) __atomic_add_fetch(&m->users, 1, __ATOMIC_SEQ_CST);
    memcpy(np->act, p->act, sizeof np->act);
    np->x86 = p->x86;
    pthread_mutex_lock(&dkl_ids_mu); np->ids = t->ids; pthread_mutex_unlock(&dkl_ids_mu);  // (the forking thread's: one state of them)
    np->pflags = p->pflags;
    strlcpy(np->exe, p->exe, sizeof np->exe);
    strlcpy(np->name, t->comm[0] ? t->comm : p->name, sizeof np->name);  // (the calling thread's name, as Linux's comm)
    np->dump_filter = p->dump_filter;
    np->oom_adj = p->oom_adj; np->oom_adj_min = p->oom_adj_min;
    memcpy(np->rlim, p->rlim, sizeof np->rlim);
    if (p->cmdline) { np->cmdline = malloc(p->cmdlen + 1); memcpy(np->cmdline, p->cmdline, p->cmdlen); np->cmdlen = p->cmdlen; }
    if (p->environ) { np->environ = malloc(p->envlen + 1); memcpy(np->environ, p->environ, p->envlen); np->envlen = p->envlen; }
    np->start_ns = mono_ns();
    np->exit_signal = (int)(flags & 0xff);
    namespace_error = cg_namespace_copy_locked(p, np, flags);
    if (namespace_error || proc_add(np)) {  // EAGAIN: the new one undone, its address space and files with it (an ASID each, else)
      files_put(np->files);
      cg_namespace_put_locked(np->cg_namespace);
      guest_pid_proc_drop_locked(np);
      free(np->cmdline); free(np->environ); free(np);
      guest_namespaces_drop_locked(&namespaces);
      guest_fs_put(child_fs);
      pthread_mutex_unlock(&proc_lock);
      mm_put(m);
      free(r);
      DBG("clone: process table full\n");
      return namespace_error ? namespace_error : -11;
    }
  }
  int tid = alloc_pid();
  if (np != p && tid >= 0) np->pid = tid;
  if (tid >= 0) namespace_error = guest_pid_assign_locked(np, &namespaces, tid, np != p);
  if (tid < 0 || namespace_error) {  // no pid to give: EAGAIN, the new one undone
    if (np != p) {
      for (int i = 0; i < MAXPROC; i++) if (procs[i] == np) procs[i] = NULL;
      files_put(np->files);
      cg_namespace_put_locked(np->cg_namespace);
      guest_pid_proc_drop_locked(np);
      free(np->cmdline); free(np->environ); free(np);
    }
    guest_namespaces_drop_locked(&namespaces);
    guest_fs_put(child_fs);
    pthread_mutex_unlock(&proc_lock);
    if (np != p || !(flags & 0x100)) mm_put(m);  // (a thread's own: none, on its process's address space)
    free(r);
    return namespace_error ? namespace_error : -11;
  }
  vtask_t *nt = task_new(np, m, r, child_fs);  // transfers the allocated filesystem reference
  if (!nt) {
    guest_pid_cancel_locked(np, tid);
    guest_namespaces_drop_locked(&namespaces);
    guest_fs_put(child_fs);
    if (np != p) proc_discard_locked(np);
    pthread_mutex_unlock(&proc_lock);
    free(r);
    return -ENOMEM;
  }
  nt->tid = tid;
  nt->namespaces = namespaces;
  session_inherit_locked(nt, t);
  nt->caps = t->caps;  // (its creator's capabilities, as Linux's: a thread's own from then on)
  nt->caps.slack_default = nt->caps.timerslack;  // (its default timer slack its creator's current one, copy_process's)
  pthread_mutex_lock(&dkl_ids_mu); nt->ids = t->ids; pthread_mutex_unlock(&dkl_ids_mu);  // (its ids too)
  if (flags & 0x10000000u) guest_userns_restrict(nt);  // CLONE_NEWUSER
  sched_fork(t, nt);   // (its scheduling and I/O priorities)
  seccomp_fork(t, nt);  // (and its seccomp mode and filters)
  nt->blocked = t->blocked;
  nt->tso = t->tso;
  nt->trap_tsc = t->trap_tsc;
  if (t->fex) x86_start(nt, r, t, flags, newsp, tls);
  if (tls32) fex_set_tls(nt->fex, &desc);
  nt->persona = t->persona;
  if (np == p) memcpy(nt->comm, t->comm, sizeof nt->comm);
  if (np == p) { nt->alt_sp = 0; nt->alt_size = 0; } else { nt->alt_sp = t->alt_sp; nt->alt_size = t->alt_size; }
  if (flags & 0x200000) nt->clear_tid = ctid;       // CLONE_CHILD_CLEARTID
  int vfork = (flags & 0x4000) && np != p;
  if (vfork) { np->vfork_parent = t; t->vfork_held = 1; }
  int event = pt_clone_locked(t, nt, flags);
  int parent_tid = guest_pid_local_locked(p, tid), child_tid = guest_pid_local_locked(np, tid);
  if (task_start(nt)) {
    // The host never started this task. Undo the whole clone while nobody else can see it.
    DBG("clone: pthread_create failed: %s\n", strerror(errno));
    np->tasks = nt->next;
    np->ntasks--;
    if (vfork) vfork_release(np);
    guest_pid_cancel_locked(np, tid);
    seccomp_drop(nt);
    task_fs_drop(nt);
    session_leave_locked(nt);
    guest_namespaces_drop_locked(&nt->namespaces);
    x86_stop(nt);
    if (np != p) proc_discard_locked(np);
    pthread_mutex_unlock(&proc_lock);
    mm_put(m);
    free(r);
    free(nt);
    return -11;  // Linux EAGAIN
  }
  // task_thread takes proc_lock before starting the guest, so CHILD_SETTID is visible on entry.
  if ((flags & 0x100000) && ptid) user_write(t->mm, ptid, &parent_tid, 4);  // PARENT_SETTID
  if ((flags & 0x1000000) && ctid) user_write(m, ctid, &child_tid, 4);     // CHILD_SETTID
  pthread_mutex_unlock(&proc_lock);
  if (event) pt_event(t, event, (uint64_t)tid);
  if (vfork) {
    park(t);
    pthread_mutex_lock(&proc_lock);
    // Killable, as Linux's wait for a vfork. The state is the waiting task's own: np may be reaped meanwhile
    // (another thread's waitpid), but not before it let go of t, so while t is held np is there.
    while (t->vfork_held && !t->dead && !((t->pending | p->pending) & SIGBIT(9))) pthread_cond_wait(&proc_cond, &proc_lock);
    if (t->vfork_held) { t->vfork_held = 0; np->vfork_parent = NULL; }
    pthread_mutex_unlock(&proc_lock);
    unpark(t);
    pt_event(t, PT_VFORK_DONE, (uint64_t)tid);
  }
  return parent_tid;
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
    uint64_t p = 0, width = m->x86 == X86_32 ? 4 : 8;
    if ((r = user_read(m, gv + width * k, &p, width)) || !p) break;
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
void proc_cpu_locked(proc_t *p, uint64_t out[4]) {
  out[0] = p->cpu[0]; out[1] = p->cpu[1]; out[2] = p->cpu[2]; out[3] = p->cpu[3];
  for (vtask_t *t = p->tasks; t; t = t->next) cpu_thread_add(t->mport, &out[0], &out[1]);
}
// the user and system time of p with that of the children it waited for (Linux's RUSAGE_BOTH)
void proc_cpu_both_locked(proc_t *p, uint64_t out[2]) {
  uint64_t c[4];
  proc_cpu_locked(p, c);
  out[0] = c[0] + c[2]; out[1] = c[1] + c[3];
}

// a program another descriptor of any process here has open for writing (deny_write_access's ETXTBSY)
int exe_writers(int fd) {
  int seals = memfd_seals(fd);
  if (seals >= 0 && (seals & (MS_WRITE | MS_SHRINK | MS_GROW)) == (MS_WRITE | MS_SHRINK | MS_GROW)) return 0;
  struct stat me, st;
  if (sys_fd_fstat(fd, &me)) return 0;
  int busy = 0;
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC && !busy; i++) {
    proc_t *q = procs[i];
    if (!q || q->reaped || !q->files) continue;
    for (int g = 0; g < q->files->n && !busy; g++) {
      int h = q->files->host[g], fl;
      if (h < 0 || (fl = sys_fd_getfl(h)) < 0 || (fl & O_ACCMODE) == O_RDONLY) continue;
      busy = !sys_fd_fstat(h, &st) && st.st_dev == me.st_dev && st.st_ino == me.st_ino;
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return busy;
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
  pthread_mutex_lock(&proc_lock);
  struct guest_fs *exec_fs = guest_fs_copy(task_fs(t));
  pthread_mutex_unlock(&proc_lock);
  const char *was_cwd = dkl_cwd, *was_gcwd = dkl_gcwd, *was_root = dkl_groot;
  char ran[4096];  // what was loaded (for a script, its interpreter), whole until /proc normalizes it
  int r = -ENOMEM;
  if (exec_fs) {
    dkl_cwd = exec_fs->cwd; dkl_gcwd = exec_fs->gcwd; dkl_groot = exec_fs->root;
    r = setup_exec(m, path, av, ev, &entry, &sp, &ids, ran, sizeof ran);
    if (!r) exe_canon(exec_fs->cwd, exec_fs->gcwd, ran, sizeof ran);
    dkl_cwd = was_cwd; dkl_gcwd = was_gcwd; dkl_groot = was_root;
  } else exec_first(-1, -1, 0, 0);
  if (!r) futex_exit(t);  // (the old program's robust list and PI futexes, Linux's exec_mm_release)
  if (!r) pthread_mutex_lock(&proc_lock);
  // the process ended meanwhile (exit_group on another thread: its descriptors gone already), or another
  // thread's exec won: this one ends with it, as Linux's de_thread gives way to a fatal signal
  if (!r && (t->proc->exiting || t->dead)) { pthread_mutex_unlock(&proc_lock); r = -EAGAIN; }
  if (!r) { proc_set_args_cwd(t->proc, exec_fs->cwd, exec_fs->gcwd, ran, path, av, ev); t->proc->execed = 1; }
  guest_fs_put(exec_fs);
  for (int k = 0; av[k]; k++) free(av[k]);
  for (int k = 0; k < ne; k++) free(ev[k]);
  free(av); free(ev);
  if (r) { mm_put(m); return r; }
  mm_t *old = t->mm;
  proc_t *p = t->proc;
  for (vtask_t *o = p->tasks; o; o = o->next) if (o != t && !o->dead) { o->dead = 1; kick(o); }
  pthread_cond_broadcast(&proc_cond);  // (one stopped, for its tracer or with the process, ends too)
  // a set-ID program's (its bits taken, whatever ids it gave): personality's flags that would weaken it
  // go (PER_CLEAR_ON_SETID), as Linux has it
  if (exec_took_setid()) { t->persona &= ~0x0740000u; t->pdeath_sig = 0; }  // (PR_SET_PDEATHSIG too, as secure execution clears it)
  // an exec from a thread but the first: it takes the process's pid as its tid (de_thread), the first
  // thread's place, ended or ending now
  int old_tid = t->tid;
  if (t->tid != p->pid) {
    for (vtask_t *o = p->tasks; o; o = o->next) if (o->tid == p->pid) o->superseded = 1;
    t->tid = p->pid;
  }
  p->ptracer = NULL;
  __atomic_store_n(&t->pi_gone, 0, __ATOMIC_RELEASE);  // (an owner again from now on)
  p->leader_gone = 0;
  // (dumpable again, but after a set-ID exec; the thread's name the program's)
  pthread_mutex_lock(&dkl_ids_mu);
  __atomic_store_n(&p->pflags.undumpable, exec_took_setid() != 0, __ATOMIC_RELAXED);
  // ids changed by another thread while this exec read the program (setuid and its kin): their generation
  // never turned back (PR_SET_PDEATHSIG set since would count as set under the ids exec started with)
  if (t->ids.cred_gen != gen0) ids.cred_gen = (ids.cred_gen > t->ids.cred_gen ? ids.cred_gen : t->ids.cred_gen) + 1;
  p->ids = ids; t->ids = ids; ids_exec_caps_f(&ids, &t->caps, exec_file_caps());  // (the exec's thread the first now: the process's too)
  pthread_mutex_unlock(&dkl_ids_mu);
  t->comm[0] = 0;
  mm_t *old_p = p->mm;
  __atomic_add_fetch(&m->users, 1, __ATOMIC_SEQ_CST);  // m's first reference is the process's, this one the task's
  x86_stop(t);
  t->mm = m;
  p->mm = m;
  files_exec(p);
  vfork_release(p);
  for (int k = 1; k <= 64; k++) if (p->act[k].handler != 1) memset(&p->act[k], 0, sizeof p->act[k]);
  p->x86 = m->x86;
  t->alt_sp = t->alt_size = 0;
  pthread_mutex_unlock(&proc_lock);
  t->tso = m->x86 && !vcpu_translate;
  if (vcpu_set_tso(&t->vcpu, t->tso) && t->tso) DIE("hardware TSO unavailable");
  t->clear_tid = 0;
  dkl_mm = m;
  mm_put(old);
  if (old_p) mm_put(old_p);
  regs_t z = {0};
  z.sp = sp; z.pc = entry;
  if (m->x86) x86_start(t, &z, NULL, 0, 0, 0);
  vcpu_set_regs(&t->vcpu, &z);
  vcpu_switch_mm(&t->vcpu, m);
  pt_exec(t, old_tid);
  return 0;
}

// a child's end, stop or continue, for wait4 and waitid: its pid (0 with WNOHANG and none yet) and its
// wait status. exits: whether an exited child is what is waited for; options: WNOHANG, WNOWAIT, and
// WUNTRACED (2) and WCONTINUED (8) for the stops and continues
// cpu: the user and system time (ns) of the child answered for, its own and its waited-for children's
// (Linux's RUSAGE_BOTH), of one stopped or continued too
// which children: kind 0 any, 1 the one with pid id, 2 those in process group id. The tasks its process traces
// too (vm/ptrace.c), stopped for their tracer whatever the options: *traced then
static int64_t do_wait(vtask_t *t, int kind, int id, int *status, uint64_t cpu[2], int options, int exits, int *traced) {
  int parked = 0;
  pthread_mutex_lock(&proc_lock);
  proc_t *me = t->proc;
  for (;;) {
    int any = 0, tr = pt_wait_locked(t, kind, id, options, exits, &any, status, cpu);
    if (tr) {
      *traced = 1;
      pthread_mutex_unlock(&proc_lock);
      unpark(t);
      return guest_pid_local(me, tr);
    }
    for (int i = 0; i < MAXPROC; i++) {
      proc_t *c = procs[i];
      if (!c || c->parent != me || c->reaped) continue;
      if (kind == 1 && c->pid != id) continue;
      if (kind == 2 && c->pgid != id) continue;
      any = 1;
      int ev = c->zombie ? 0 : c->wait_event;
      if ((ev == 1 && (options & 2)) || (ev == 2 && (options & 8))) {
        int cpid = guest_pid_local_locked(me, c->pid);
        *status = ev == 1 ? (c->stop_sig << 8) | 0x7f : 0xffff;
        proc_cpu_both_locked(c, cpu);
        if (!(options & 0x1000000)) c->wait_event = 0;
        pthread_mutex_unlock(&proc_lock);
        unpark(t);
        return cpid;
      }
      if (exits && c->zombie && !c->ntasks && !pt_held_locked(c) && guest_pid_init_ready_locked(c)) {
        int cpid = guest_pid_local_locked(me, c->pid), st = c->status;
        proc_cpu_both_locked(c, cpu);
        if (!(options & 0x1000000)) {  // not WNOWAIT: its time and its children's its parent's children's now
          me->cpu[2] += cpu[0];
          me->cpu[3] += cpu[1];
          proc_reap_locked(c);
        }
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
    sleep_wait(&proc_cond, &proc_lock, NULL);
    if (vcpu_wanted(t)) { pthread_mutex_unlock(&proc_lock); vcpu_yield(t); pthread_mutex_lock(&proc_lock); }
  }
}

// Linux's struct rusage as its 18 longs: the user and system time given (ns), the rest the host's (maxrss)
void rusage_words(int64_t o[18], uint64_t user, uint64_t sys, int children) {
  struct rusage ru;
  getrusage(children ? RUSAGE_CHILDREN : RUSAGE_SELF, &ru);
  memset(o, 0, 18 * sizeof *o);
  o[0] = (int64_t)(user / 1000000000); o[1] = (int64_t)(user % 1000000000 / 1000);
  o[2] = (int64_t)(sys / 1000000000); o[3] = (int64_t)(sys % 1000000000 / 1000);
  o[4] = ru.ru_maxrss / 1024;
}
// a wait's rusage argument (0: none), once it has a child to answer for. An i386 program's longs are made words
// here, not by i386.c: that would write them for a wait that found no child too (waitid's answer is 0 for both)
static int put_rusage(vtask_t *t, uint64_t gru, const uint64_t cpu[2]) {
  int64_t o[18];
  int32_t w[18];
  if (!gru) return 0;
  rusage_words(o, cpu[0], cpu[1], 0);
  if (t->mm->x86 != X86_32) return user_write(t->mm, gru, o, sizeof o);
  for (int i = 0; i < 18; i++) w[i] = (int32_t)o[i];
  return user_write(t->mm, gru, w, sizeof w);
}

int64_t do_wait4(vtask_t *t, int pid, uint64_t gstatus, int options, uint64_t gru) {
  if (pid == INT_MIN) return -ESRCH;  // (a group -INT_MIN cannot name, as Linux's kernel_wait4)
  int st = 0;
  uint64_t cpu[2] = {0};
  if (options & ~(1 | 2 | 8 | 0xe0000000)) return -EINVAL;  // WNOHANG, WUNTRACED, WCONTINUED, __WNOTHREAD, __WALL, __WCLONE
  int kind = pid > 0 ? 1 : pid == -1 ? 0 : 2;
  int traced = 0;
  int id = kind == 0 ? 0 : pid == 0 ? t->proc->pgid : guest_pid_global(t->proc, pid > 0 ? pid : -pid);
  if (kind && !id) return -ECHILD;
  int64_t r = do_wait(t, kind, id, &st, cpu, options & (1 | 2 | 8 | 0x1000000 | 0x20000000), 1, &traced);
  if (r > 0 && gstatus && user_write(t->mm, gstatus, &st, 4)) return -EFAULT;
  if (r > 0 && put_rusage(t, gru, cpu)) return -EFAULT;  // (the child gone all the same, as in Linux)
  return r;
}

// waitid(idtype, id, infop, options, rusage): the same wait, its answer as a siginfo
int64_t do_waitid(vtask_t *t, int idtype, int id, uint64_t infop, int options, uint64_t gru) {
  enum { WEXITED_ = 4, WSTOPPED_ = 2, WCONTINUED_ = 8, WNOHANG_ = 1, WNOWAIT_ = 0x1000000 };
  if (!(options & (WEXITED_ | WSTOPPED_ | WCONTINUED_)) || (options & ~(WEXITED_ | WSTOPPED_ | WCONTINUED_ | WNOHANG_ | WNOWAIT_ | 0xe0000000))) return -EINVAL;
  if (idtype < 0 || idtype > 3 || (idtype == 1 && id <= 0) || (idtype == 2 && id < 0)) return -EINVAL;  // P_ALL, P_PID, P_PGID, P_PIDFD
  int nonblock = 0, from_pidfd = idtype == 3;
  if (idtype == 3) {  // P_PIDFD: its process's pid (vm/pidfd.c), O_NONBLOCK on it a WNOHANG that is EAGAIN for nothing
    int64_t pid = pidfd_wait_pid(t, id, &nonblock);
    if (pid < 0) return pid;
    idtype = 1; id = (int)pid;
    if (nonblock && (options & WNOHANG_)) nonblock = 0;
    if (nonblock) options |= WNOHANG_;
  }
  int gid = idtype == 0 || from_pidfd ? id : idtype == 2 && !id ? t->proc->pgid : guest_pid_global(t->proc, id);
  if (idtype && !gid) return -ECHILD;
  if (infop && user_ok(t->proc->mm, infop, 128)) return -EFAULT;  // before a child is consumed
  int st = 0, traced = 0;
  uint64_t cpu[2] = {0};
  int64_t r = do_wait(t, idtype, gid, &st, cpu, options & (WNOHANG_ | WNOWAIT_ | WSTOPPED_ | WCONTINUED_ | 0x20000000), (options & WEXITED_) != 0, &traced);
  if (r < 0) return r;
  if (!r && nonblock) return -11;  // (Linux's EAGAIN)
  if (r > 0 && put_rusage(t, gru, cpu)) return -EFAULT;
  if (infop) {
    _Alignas(8) uint8_t si[128] = {0};
    if (r > 0 && ((st & 0xff) == 0x7f || st == 0xffff)) {  // CLD_STOPPED with the stop signal, CLD_CONTINUED
      *(int32_t *)si = 17;
      *(int32_t *)(si + 8) = st == 0xffff ? 6 : traced ? 4 : 5;  // (CLD_TRAPPED, a tracee's stop: its status with the event)
      *(int32_t *)(si + 16) = (int32_t)r;
      *(int32_t *)(si + 24) = st == 0xffff ? 18 : traced ? st >> 8 : (st >> 8) & 0xff;
    } else if (r > 0) {
      int sig = st & 0x7f;
      *(int32_t *)si = 17;                                   // si_signo: SIGCHLD
      *(int32_t *)(si + 8) = !sig ? 1 : (st & 0x80) ? 3 : 2;  // si_code: CLD_EXITED, CLD_DUMPED, CLD_KILLED
      *(int32_t *)(si + 16) = (int32_t)r;                    // si_pid
      *(int32_t *)(si + 24) = sig ? sig : (st >> 8) & 0xff;  // si_status: the exit code, or the signal
    }
    if (user_write(t->mm, infop, si, sizeof si)) return -EFAULT;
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
  if (!guest_pid_is_init(q)) return 0;
  if (sig == 9 || sig == 19) return 1;
  vtask_t *by = to;
  if (!by) {
    by = q->tasks;
    for (vtask_t *t = q->tasks; t; t = t->next) if (t->tid == q->pid) by = t;
  }
  int blocked = by && (by->blocked & SIGBIT(sig)), traced = by && by->pt.tracer;  // (traced: its tracer sees it first)
  if (q->act[sig].handler == 0 && !blocked && !traced) return 1;
  // queued (handled now, or blocked): the guest's, dropped as it comes if unhandled by then, as Linux's
  // init does. Not marked if not to be queued at all (ignored, and not blocked: one blocked is kept, ignored
  // or not), nor if pending already: one the host sent, which it coalesces with, stays the host's.
  if (dropped(q, sig) && !blocked && !traced) return 0;
  if (to && !(to->pending & SIGBIT(sig))) to->guest_sent |= SIGBIT(sig);
  if (!to && !(q->pending & SIGBIT(sig))) q->guest_sent |= SIGBIT(sig);
  return 0;
}
// a signal the terminal's line discipline sends (SI_KERNEL) that pid 1 drops all the same: Linux's
// sig_task_ignored takes it as it takes its own processes' (only SIGKILL and SIGSTOP forced through)
int init_shields_tty_locked(proc_t *q, int sig) { return init_shielded(q, NULL, sig); }
// kill among this engine's processes (proc_lock held): 0, -EPERM for targets none of which by may
// signal, -ESRCH for none. -1: every process but pid 1 and by's, 0 for any there (Linux's, EPERM or not)
// kill's pid; or, with pgrp, process group pid itself (1 too: no broadcast)
static int kill_locked(proc_t *by, const struct dkl_caps *bc, int pid, int sig, int pgrp) {
  int found = 0, sent = 0;
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];  // (a zombie too, until reaped: there, taking a signal and nothing coming of it)
    if (!p || !guest_pid_visible(by, p)) continue;
    if (pgrp ? p->pgid != pid : pid > 0 ? p->pid != pid : pid == 0 ? p->pgid != by->pgid : pid == -1 ? guest_pid_local_locked(by, p->pid) == 1 || p == by : p->pgid != -pid) continue;
    found = 1;
    if (!may_signal(by, bc, p, sig)) continue;
    sent = 1;
    struct sinfo si = {0, guest_pid_local_locked(p, by->pid), (int32_t)by->ids.r_uid, 0, 0};  // SI_USER, from by
    if (sig && !p->zombie && ((!guest_pid_visible(p, by) && (sig == 9 || sig == 19)) || !init_shielded(p, NULL, sig))) signal_proc_from(p, sig, &si);
  }
  return !found ? -3 : sent || (pid == -1 && !pgrp) ? 0 : -1;
}
int64_t do_kill(vtask_t *t, int pid, int sig) {
  if (sig < 0 || sig > 64) return -EINVAL;
  if (pid == INT_MIN) return -ESRCH;
  pthread_mutex_lock(&proc_lock);
  int global = pid > 0 ? guest_pid_global_locked(t->proc, pid) : pid < -1 ? -guest_pid_global_locked(t->proc, -pid) : pid;
  int r = (pid > 0 || pid < -1) && !global ? -ESRCH : kill_locked(t->proc, &t->caps, global, sig, 0);
  pthread_mutex_unlock(&proc_lock);
  return r;
}
// the signal to process pid's process group (pidfd_send_signal's PIDFD_SIGNAL_PROCESS_GROUP)
int64_t do_kill_pgrp_of(vtask_t *t, int pid, int sig) {
  if (sig < 0 || sig > 64) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  proc_t *p = proc_by_pid(pid);
  int r = p ? kill_locked(t->proc, &t->caps, p->pgid, sig, 1) : -3;
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// a real-time signal queued with a siginfo of the sender's (tkill, sigqueue: si_code negative) past the
// target's RLIMIT_SIGPENDING: refused (EAGAIN), as Linux's sigqueue_alloc. Counted in the target process,
// where Linux counts the user's. proc_lock held
static int sigpending_full(proc_t *q, int sig, int code) {
  if (sig < 32 || code >= 0) return 0;
  uint64_t n = (uint64_t)__builtin_popcountll(q->pending);
  for (int k = 0; k < 33; k++) n += (uint64_t)q->rtq[k].n;
  for (vtask_t *t = q->tasks; t; t = t->next) {
    n += (uint64_t)__builtin_popcountll(t->pending);
    for (int k = 0; k < 33; k++) n += (uint64_t)t->rtq[k].n;
  }
  return n + 1 > q->rlim[11][0];
}
// tkill (tgid 0) and tgkill: the thread tid, of process tgid for tgkill, if by may signal it
int64_t do_tkill(vtask_t *by, int tgid, int tid, int sig) {
  if (sig < 0 || sig > 64 || tid <= 0 || tgid < 0) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  int gtid = guest_pid_global_locked(by->proc, tid), gpid = guest_pid_global_locked(by->proc, tgid);
  if (!gtid || (tgid && !gpid)) { pthread_mutex_unlock(&proc_lock); return -ESRCH; }
  tid = gtid; tgid = gpid;
  vtask_t *hit = NULL;
  for (int i = 0; i < MAXPROC && !hit; i++)
    if (procs[i] && !procs[i]->zombie && (!tgid || procs[i]->pid == tgid))
      for (vtask_t *t = procs[i]->tasks; t; t = t->next) if (t->tid == tid && !t->dead) { hit = t; break; }
  int64_t r = !hit ? -3 : !may_signal(by->proc, &by->caps, hit->proc, sig) ? -1 : 0;
  struct sinfo si = {-6, hit ? guest_pid_local_locked(hit->proc, by->proc->pid) : 0, (int32_t)by->proc->ids.r_uid, 0, 0};  // SI_TKILL
  if (!r && sig && sigpending_full(hit->proc, sig, si.code)) r = -11;  // (Linux's EAGAIN)
  if (!r && sig && ((!guest_pid_visible(hit->proc, by->proc) && (sig == 9 || sig == 19)) || !init_shielded(hit->proc, hit, sig))) signal_task_from(hit, sig, &si);
  pthread_mutex_unlock(&proc_lock);
  return r;
}
// rt_sigqueueinfo (tid 0: process tgid) and rt_tgsigqueueinfo: a signal with the siginfo the caller gives
// (its si_code, pid, uid and value), as Linux lets it: to another process only one whose si_code is
// negative and not SI_TKILL (it cannot pass for the kernel or for kill)
int64_t do_sigqueue(vtask_t *by, int tgid, int tid, int sig, const uint8_t info[128]) {
  if (sig < 0 || sig > 64 || (tid && tgid <= 0) || tid < 0) return -EINVAL;  // (rt_tgsigqueueinfo's ids: EINVAL; rt_sigqueueinfo's below)
  struct sinfo si = {0};
  memcpy(&si.code, info + 8, 4); memcpy(&si.pid, info + 16, 4); memcpy(&si.uid, info + 20, 4); memcpy(&si.value, info + 24, 8);
  pthread_mutex_lock(&proc_lock);
  int local_tid = tid;
  tgid = guest_pid_global_locked(by->proc, tgid);
  tid = guest_pid_global_locked(by->proc, tid);
  if (!tgid || (local_tid && !tid)) { pthread_mutex_unlock(&proc_lock); return -ESRCH; }
  if ((si.code >= 0 || si.code == -6) && tgid != by->proc->pid) { pthread_mutex_unlock(&proc_lock); return -EPERM; }
  proc_t *q = tgid > 0 ? proc_by_pid(tgid) : NULL;
  // rt_sigqueueinfo's pid may be a thread's id: its process, as Linux's find_vpid finds any task
  for (int i = 0; !q && !tid && tgid > 0 && i < MAXPROC; i++)
    if (procs[i] && !procs[i]->zombie)
      for (vtask_t *t = procs[i]->tasks; t; t = t->next) if (t->tid == tgid && !t->dead) { q = procs[i]; break; }
  vtask_t *hit = NULL;
  if (q && tid) for (vtask_t *t = q->tasks; t; t = t->next) if (t->tid == tid && !t->dead) { hit = t; break; }
  int64_t r = !q || q->zombie || (tid && !hit) ? -ESRCH : !may_signal(by->proc, &by->caps, q, sig) ? -EPERM : 0;
  if (!r && sig && sigpending_full(q, sig, si.code)) r = -11;  // (Linux's EAGAIN)
  if (!r && sig && ((!guest_pid_visible(q, by->proc) && (sig == 9 || sig == 19)) || !init_shielded(q, hit, sig))) { if (hit) signal_task_from(hit, sig, &si); else signal_proc_from(q, sig, &si); }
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
  for (int j = 0; !r && j < n; j++) {
    gpu_node_adopt(hs[j]);
    vm_pty_noted(NULL, hs[j], -1);
    vm_mem_noted(self, hs[j], -1);
    proc_noted_open(hs[j]);  // one received on a coredump_filter is one still (SCM_RIGHTS)
  }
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

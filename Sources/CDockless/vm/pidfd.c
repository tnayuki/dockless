// pidfds (pidfd_open, pidfd_send_signal, waitid's P_PIDFD), as Linux's kernel/pid.c and kernel/signal.c answer
// them: a pidfd is a pipe of the engine's whose read end the program holds, readable (POLLIN, for poll, select
// and epoll alike) once its process has exited; it names the process by its pid while the process is not yet
// reaped (after: ESRCH). All under proc_lock.
#include "vm.h"

#define MAXPIDFD 256
static struct pidfd { int used, rfd, wfd, pid, fl; proc_t *p; int tid, status; } pfds[MAXPIDFD];  // fl: O_NONBLOCK, as F_SETFL keeps it

static int slot_of(int h) {
  for (int i = 0; i < MAXPIDFD; i++) if (pfds[i].used && pfds[i].rfd == h) return i;
  return -1;
}
int pidfd_of(int h) { return slot_of(h); }
int *pidfd_fl(int h) {
  int i = slot_of(h);
  return i >= 0 ? &pfds[i].fl : NULL;
}

int64_t do_pidfd_open(vtask_t *t, int pid, unsigned flags) {
  if (flags & ~(04000u | 0200u)) return -EINVAL;  // PIDFD_NONBLOCK, PIDFD_THREAD
  if (pid <= 0) return -EINVAL;
  proc_t *p = t->proc;
  pthread_mutex_lock(&proc_lock);
  proc_t *q = proc_by_pid(pid);
  if (!q) {  // a thread's id: its process's with PIDFD_THREAD, else ENOENT (not a group's leader), as Linux's
    for (int i = 0; !q && i < MAXPROC; i++)
      if (procs[i] && !procs[i]->reaped)
        for (vtask_t *o = procs[i]->tasks; o; o = o->next) if (o->tid == pid && !o->dead) { q = procs[i]; break; }
    if (q && !(flags & 0200u)) { pthread_mutex_unlock(&proc_lock); return -ENOENT; }
  }
  if (!q) { pthread_mutex_unlock(&proc_lock); return -ESRCH; }
  int i, pp[2];
  for (i = 0; i < MAXPIDFD && pfds[i].used; i++) {}
  if (i == MAXPIDFD || pipe(pp)) { pthread_mutex_unlock(&proc_lock); return -24; }  // (EMFILE)
  fcntl(pp[0], F_SETFL, O_NONBLOCK); fcntl(pp[1], F_SETFL, O_NONBLOCK);
  pfds[i] = (struct pidfd){1, pp[0], pp[1], q->pid, (int)(flags & 04000u), q, pid};
  int64_t r = fd_install(p, pp[0], 0, 1);  // (always close-on-exec)
  if (r < 0) { close(pp[0]); close(pp[1]); pfds[i].used = 0; pthread_mutex_unlock(&proc_lock); return r; }
  hrefs[pp[0]] = 1;
  if (q->zombie) { char b = 1; if (write(pp[1], &b, 1)) {} }  // (exited already: readable now)
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// proc_lock held: p has exited (its pidfds readable), p reaped (they name no process now), a pidfd's last host
// fd closed (its pipe gone)
void pidfd_exited_locked(proc_t *p) {
  for (int i = 0; i < MAXPIDFD; i++) if (pfds[i].used && pfds[i].p == p) { char b = 1; if (write(pfds[i].wfd, &b, 1)) {} }
}
void pidfd_thread_done_locked(vtask_t *t) {
  if (t->tid == t->proc->pid) return;
  for (int i = 0; i < MAXPIDFD; i++) {
    struct pidfd *f = &pfds[i];
    if (!f->used || f->p != t->proc || f->tid != t->tid) continue;
    f->status = f->p->exiting ? f->p->status : t->exit_status;
    f->p = NULL;  // a non-leader thread is reaped as it exits
    char b = 1;
    if (write(f->wfd, &b, 1)) {}
  }
}
void pidfd_reaped_locked(proc_t *p) {
  for (int i = 0; i < MAXPIDFD; i++) if (pfds[i].used && pfds[i].p == p) {
    pfds[i].status = p->status;  // PIDFD_INFO_EXIT remains available through the open description
    pfds[i].p = NULL;
  }
}
void pidfd_closed_locked(int h) {
  int i = slot_of(h);
  if (i >= 0) { close(pfds[i].wfd); pfds[i].used = 0; }
}

// PIDFD_GET_INFO accepts older layouts down to the end of exit_code. The
// caller asks for extensions in mask, and gets just the fields we could fill.
int64_t pidfd_info(vtask_t *t, int fd, unsigned size, uint64_t addr) {
  enum { PID = 1, CREDS = 2, EXIT = 8, SUPPORTED = 32 };
  struct {
    uint64_t mask, cgroup;
    uint32_t pid, tgid, ppid, ruid, rgid, euid, egid, suid, sgid, fsuid, fsgid;
    int32_t status;
    uint32_t core, sig;
    uint64_t supported;
  } info = {0};
  _Static_assert(sizeof info == 80, "Linux pidfd_info");
  pthread_mutex_lock(&proc_lock);
  int h = fd_host(t->proc, fd), i = slot_of(h);
  if (i < 0 || size < 64 || !addr) {
    int bad = h < 0 || (h < HREF_MAX && hopath[h]);
    pthread_mutex_unlock(&proc_lock);
    return bad ? -EBADF : i < 0 || size < 64 ? -ENOTTY : -EINVAL;
  }
  struct pidfd *f = &pfds[i];
  proc_t *p = f->p;
  int exited = !p;  // a zombie is readable, but pidfs_exit runs only at release_task
  int status = f->status;
  if (p) {
    info.mask = PID | CREDS;
    info.pid = (uint32_t)guest_pid_local_locked(t->proc, f->tid);
    info.tgid = (uint32_t)guest_pid_local_locked(t->proc, p->pid);
    info.ppid = p->parent ? (uint32_t)guest_pid_local_locked(t->proc, p->parent->pid) : 0;
    const struct dkl_ids *id = &p->ids;
    for (vtask_t *u = p->tasks; u; u = u->next) if (u->tid == f->tid) { id = &u->ids; break; }
    pthread_mutex_lock(&dkl_ids_mu);
    info.ruid = id->r_uid; info.rgid = id->r_gid;
    info.euid = id->e_uid; info.egid = id->e_gid;
    info.suid = id->s_uid; info.sgid = id->s_gid;
    info.fsuid = id->fs_uid; info.fsgid = id->fs_gid;
    pthread_mutex_unlock(&dkl_ids_mu);
  }
  pthread_mutex_unlock(&proc_lock);
  uint64_t mask;
  if (user_read(t->mm, addr, &mask, sizeof mask)) return -EFAULT;
  if (!info.pid && !(mask & EXIT)) return -ESRCH;
  if ((mask & EXIT) && exited) { info.mask |= EXIT; info.status = status; }
  if ((mask & SUPPORTED) && size >= sizeof info) {
    info.mask |= SUPPORTED;
    info.supported = PID | CREDS | EXIT | SUPPORTED;
  }
  if (user_write(t->mm, addr, &info, size < sizeof info ? size : sizeof info)) return -EFAULT;
  static const char zeros[256];
  for (unsigned n = sizeof info; n < size; n += sizeof zeros)
    if (user_write(t->mm, addr + n, zeros, size - n < sizeof zeros ? size - n : sizeof zeros)) return -EFAULT;
  return 0;
}

// the process a descriptor names, as pidfd_send_signal takes one: a pidfd, or an open /proc/<pid> (its pid; 0
// when it names a process reaped since: ESRCH), EBADF for anything else; *nonblock its O_NONBLOCK
static int64_t named_pid(vtask_t *t, int fd, int procdir, int *nonblock) {
  pthread_mutex_lock(&proc_lock);
  int h = fd_host(t->proc, fd), i = h >= 0 ? slot_of(h) : -1;
  int64_t r = h < 0 ? -EBADF : i < 0 ? -EBADF : pfds[i].p ? pfds[i].pid : 0;
  if (i >= 0 && nonblock) *nonblock = (pfds[i].fl & 04000) != 0;
  if (h >= 0 && i < 0 && procdir) href_get(h);
  pthread_mutex_unlock(&proc_lock);
  if (h >= 0 && i < 0 && procdir) {
    char path[PATH_MAX];
    const char *rel = fcntl(h, F_GETPATH, path) >= 0 ? proc_root_rel(path) : NULL;
    char *end = NULL;
    long pid = rel && rel[0] == '/' && rel[1] >= '1' && rel[1] <= '9' ? strtol(rel + 1, &end, 10) : 0;
    if (pid > 0 && end && !*end) {
      pthread_mutex_lock(&proc_lock);
      int global = guest_pid_at_path_locked(path, (int)pid);
      r = proc_by_pid(global) ? global : -ESRCH;
      pthread_mutex_unlock(&proc_lock);
    }
    pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
  }
  return r;
}

// waitid's P_PIDFD: the pidfd's process (EBADF: not one); O_NONBLOCK on it makes a wait that would block EAGAIN
int64_t pidfd_wait_pid(vtask_t *t, int fd, int *nonblock) {
  int64_t r = named_pid(t, fd, 0, nonblock);
  return r == 0 ? -ECHILD : r;
}

// pidfd_getfd installs another reference to the target's open file description,
// with FD_CLOEXEC. As on Linux, this needs ptrace's attach access with real credentials.
int64_t do_pidfd_getfd(vtask_t *t, int fd, int targetfd, unsigned flags) {
  if (flags) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  int i = slot_of(fd_host(t->proc, fd));
  int64_t r = -EBADF;
  if (i >= 0) {
    struct pidfd *f = &pfds[i];
    proc_t *q = f->p;
    vtask_t *o = NULL;
    for (vtask_t *k = q ? q->tasks : NULL; k; k = k->next)
      if (k->tid == f->tid && !k->dead && !k->superseded) { o = k; break; }
    if (!q || !o || q->zombie || !q->files || !guest_pid_visible(t->proc, q)) r = -ESRCH;
    else {
      pthread_mutex_lock(&dkl_ids_mu);
      int allowed = pt_may_attach(t, q, &o->ids, &o->caps);
      pthread_mutex_unlock(&dkl_ids_mu);
      int h = fd_host(q, targetfd);
      if (!allowed) r = -EPERM;
      else if (h >= 0) r = fd_install(t->proc, h, 0, 1);
      else if (q->exiting) r = -ESRCH;
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

int64_t do_pidfd_send_signal(vtask_t *t, int fd, int sig, uint64_t infova, unsigned flags) {
  if (flags & ~7u) return -EINVAL;  // PIDFD_SIGNAL_THREAD, _THREAD_GROUP, _PROCESS_GROUP: one at most
  if (flags & (flags - 1)) return -EINVAL;
  int64_t pid = named_pid(t, fd, 1, NULL);
  if (pid < 0) return pid;
  if (!pid) return -ESRCH;
  if (sig < 0 || sig > 64) return -EINVAL;
  int local = guest_pid_local(t->proc, (int)pid);
  if (!local) return -EINVAL;
  if (!infova) return flags & 4 ? do_kill_pgrp_of(t, (int)pid, sig) : do_kill(t, local, sig);
  uint8_t info[128];
  if (user_read(t->mm, infova, info, sizeof info)) return -EFAULT;
  int32_t signo;
  memcpy(&signo, info, 4);
  if (signo != sig) return -EINVAL;
  return do_sigqueue(t, local, 0, sig, info);  // (its si_code its own only to the caller's own process: EPERM)
}

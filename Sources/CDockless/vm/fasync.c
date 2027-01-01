// O_ASYNC (FASYNC): a descriptor's owner (F_SETOWN, F_SETOWN_EX: a thread, a process or a process group, the
// guest's ids, kept here: the Mac's would be the engine's) sent SIGIO, or F_SETSIG's signal with POLL_IN and the
// descriptor, as input comes. One kqueue for every descriptor with O_ASYNC on (EVFILT_READ, EV_CLEAR: each new
// arrival once), whoever writes, the container or the Mac; its thread signals the owner as it is at that time
#include "vm.h"
#include <sys/event.h>

struct fown { int type, pid; };  // F_OWNER_TID 0, F_OWNER_PID 1, F_OWNER_PGRP 2; pid 0: none
static struct fown fowns[HREF_MAX];
static uint8_t fasync_on[HREF_MAX];
static int fasync_fd[HREF_MAX];  // the guest's number for it, as O_ASYNC was set (si_fd)
static int kq = -1;
static pthread_once_t kq_once = PTHREAD_ONCE_INIT;

static void signal_owner(int h) {
  if (h < 0 || h >= HREF_MAX || !__atomic_load_n(&fasync_on[h], __ATOMIC_ACQUIRE)) return;
  pthread_mutex_lock(&proc_lock);
  struct fown o = fowns[h];
  int sig = hsig[h] ? hsig[h] : 29;
  // F_SETSIG's: POLL_IN, its band and the descriptor (si_band, si_fd); SIGIO's the kernel's
  struct sinfo si = hsig[h] ? (struct sinfo){1, POLLIN | POLLRDNORM, 0, 0, (uint64_t)fasync_fd[h]} : (struct sinfo){0x80, 0, 0, 0, 0};
  for (int i = 0; o.pid && i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (!q || q->zombie) continue;
    if (o.type == 2 ? q->pgid != o.pid : o.type == 1 ? q->pid != o.pid : 0) continue;
    if (o.type == 0) {  // (a thread: whichever process it is in)
      for (vtask_t *t = q->tasks; t; t = t->next)
        if (t->tid == o.pid && !t->dead) signal_task_from(t, sig, &si);
      continue;
    }
    signal_proc_from(q, sig, &si);
  }
  pthread_mutex_unlock(&proc_lock);
}
static void *kq_loop(void *arg) {
  (void)arg;
  pthread_setname_np("dockless.fasync");
  for (;;) {
    struct kevent ev[16];
    int n = kevent(kq, NULL, 0, ev, 16, NULL);
    for (int k = 0; k < n; k++) if (ev[k].filter == EVFILT_READ && !(ev[k].flags & EV_ERROR)) signal_owner((int)ev[k].ident);
  }
  return NULL;
}
static void kq_start(void) {
  kq = kqueue();
  pthread_t th;
  if (kq >= 0 && pthread_create(&th, NULL, kq_loop, NULL)) { close(kq); kq = -1; }
  if (kq >= 0) pthread_detach(th);
}

static void watch(int h, int on) {
  struct kevent ev;
  EV_SET(&ev, h, EVFILT_READ, on ? EV_ADD | EV_CLEAR : EV_DELETE, 0, 0, NULL);
  kevent(kq, &ev, 1, NULL, 0, NULL);  // (a file with no input to watch, a directory's: nothing comes, as Linux's)
}

// Replacing a socket at disconnect loses the old host descriptor's knote.
void fasync_rearm(int h) {
  if (h >= 0 && h < HREF_MAX && __atomic_load_n(&fasync_on[h], __ATOMIC_ACQUIRE)) watch(h, 1);
}

// F_SETFL's O_ASYNC (FIOASYNC's too) on host fd h, guest fd fd: watched for input while on
void fasync_set(int h, int fd, int on) {
  if (h < 0 || h >= HREF_MAX || !!on == fasync_on[h]) return;
  pthread_once(&kq_once, kq_start);
  if (kq < 0) return;
  fasync_fd[h] = fd;
  __atomic_store_n(&fasync_on[h], (uint8_t)!!on, __ATOMIC_RELEASE);
  watch(h, on);
}
int fasync_is(int h) { return h >= 0 && h < HREF_MAX && fasync_on[h]; }
// host fd h's last descriptor closed (href_put): its owner and O_ASYNC gone (the kqueue forgets it with the fd)
void fasync_close(int h) {
  if (h < 0 || h >= HREF_MAX) return;
  fasync_on[h] = 0;
  fowns[h] = (struct fown){0, 0};
}
// F_SETOWN (pid; negative: a process group) and F_SETOWN_EX; F_GETOWN and F_GETOWN_EX. proc_lock held
int64_t fown_set(int h, int type, int pid) {
  if (h < 0 || h >= HREF_MAX) return -9;
  if (type < 0 || type > 2) return -EINVAL;
  if (pid < 0) return -EINVAL;
  if (pid && self && self->proc->pidns) { pid = guest_pid_global_locked(self->proc, pid); if (!pid) return -ESRCH; }
  if (pid) {  // (one that is not there: ESRCH, as Linux's find_vpid)
    int found = 0;
    for (int i = 0; i < MAXPROC && !found; i++) {
      proc_t *q = procs[i];
      if (!q || q->reaped) continue;
      if (type == 2) found = q->pgid == pid;
      else if (type == 1) found = q->pid == pid;
      else for (vtask_t *t = q->tasks; t && !found; t = t->next) found = t->tid == pid;
    }
    if (!found) return -3;
  }
  fowns[h] = (struct fown){type, pid};
  return 0;
}
void fown_get(int h, int *type, int *pid) {
  *type = h >= 0 && h < HREF_MAX ? fowns[h].type : 0;
  *pid = h >= 0 && h < HREF_MAX ? fowns[h].pid : 0;
  if (self && self->proc->pidns) *pid = guest_pid_local_locked(self->proc, *pid);
}

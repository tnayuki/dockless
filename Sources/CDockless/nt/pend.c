// Requests left pending (STATUS_PENDING) and done later, from another thread or for another process: a pipe's
// read waiting for data, a server's wait for its client, http.sys's receives. What a request's end needs is kept
// with it (the process's memory, its status block, its event, the completion port its file is tied to), so it is
// done the same from wherever: the status block written, the event set, a packet posted.
//
// A request that waits for a descriptor to be readable is looked at by a thread of its own here, which polls the
// descriptors and, under the NT lock, calls the request's function with what is there.
#include "nt.h"
#include <poll.h>
#include <pthread.h>

static nt_op *ops;  // the pending requests (those waiting for a descriptor: fd >= 0)
static int wake_fd[2] = {-1, -1};

static void wake_thread(void) {
  if (wake_fd[1] >= 0) { char c = 0; (void)write(wake_fd[1], &c, 1); }
}

// (h, event, apc, apc context, iosb, ...) a request on the handle, made pending
nt_op *nt_op_new(nt_handle *h, uint64_t *a) {
  nt_op *op = calloc(1, sizeof *op);
  if (!op) return NULL;
  op->h = h;
  op->fd = -1;
  op->mm = self->mm;
  nt_handle *e = a[1] ? nt_get(a[1]) : NULL;
  if (e && e->kind == NT_EVENT && e->sync) { op->event = e->sync; e->sync->refs++; e->sync->signaled = 0; }
  if (h && h->port && a[3] && !(a[1] & 1)) { op->port = h->port; op->key = h->key; op->apc = a[3]; }
  op->iosb = a[4];
  return op;
}

// (nt_lock held, in any thread) a request done: its status block, its event, its completion packet (a pending
// request's, even a failure's)
void nt_op_done(nt_op *op, uint32_t st, uint64_t info) {
  for (nt_op **p = &ops; *p; p = &(*p)->next) if (*p == op) { *p = op->next; break; }
  if (op->iosb) {
    uint64_t sb[2] = {st, info};
    user_write(op->mm, op->iosb, sb, sizeof sb);
  }
  if (op->event) { op->event->signaled = 1; nt_sync_put(op->event); }
  if (op->port) nt_port_post(op->port, op->key, op->apc, st, info);
  nt_wake();
  free(op);
}

static void *poller(void *arg) {
  (void)arg;
  for (;;) {
    struct pollfd p[256];
    nt_op *of[256];
    int n = 0;
    uint64_t next = nt_now_ms() + 1000;
    nt_lock();
    p[n] = (struct pollfd){wake_fd[0], POLLIN, 0}, of[n++] = NULL;
    for (nt_op *op = ops; op && n < 256; op = op->next)
      if (op->fd >= 0 && op->ready) {
        p[n] = (struct pollfd){op->fd, POLLIN, 0}, of[n++] = op;
        if (op->until && op->until < next) next = op->until;
      }
    nt_unlock();
    uint64_t now = nt_now_ms();
    if (poll(p, (nfds_t)n, next > now ? (int)(next - now) : 0) < 0) continue;
    now = nt_now_ms();
    nt_lock();
    if (p[0].revents) { char b[64]; (void)read(wake_fd[0], b, sizeof b); }
    for (int i = 1; i < n; i++) {
      nt_op *op = ops;  // (still pending: not cancelled meanwhile)
      while (op && op != of[i]) op = op->next;
      if (op && op->fd == p[i].fd && (p[i].revents || (op->until && now >= op->until))) op->ready(op);
    }
    nt_unlock();
  }
  return NULL;
}

// a request waiting for fd to be readable: ready(op) called (nt_lock held) when it is, which ends it with
// nt_op_done or leaves it to wait again
void nt_op_wait_fd(nt_op *op, int fd, void (*ready)(nt_op *op)) {
  op->fd = fd;
  op->ready = ready;
  nt_op_keep(op);
  if (wake_fd[0] < 0) {
    if (pipe(wake_fd)) return;
    for (int i = 0; i < 2; i++) { fcntl(wake_fd[i], F_SETFD, FD_CLOEXEC); fcntl(wake_fd[i], F_SETFL, O_NONBLOCK); }
    pthread_t t;
    if (!pthread_create(&t, NULL, poller, NULL)) pthread_detach(t);
  }
  wake_thread();
}

// a request kept pending, to be found by nt_op_cancel (one another module keeps a list of too)
void nt_op_keep(nt_op *op) {
  for (nt_op *o = ops; o; o = o->next) if (o == op) return;
  op->next = ops;
  ops = op;
}

// the handle's pending requests (only that of the status block, when one is given) done, cancelled: how many
int nt_op_cancel(nt_handle *h, uint64_t iosb) {
  int n = 0;
  for (nt_op **p = &ops; *p;) {
    nt_op *op = *p;
    if (op->h != h || (iosb && op->iosb != iosb)) { p = &op->next; continue; }
    if (op->cancel) op->cancel(op);
    nt_op_done(op, 0xc0000120u, 0);  // STATUS_CANCELLED
    n++;
  }
  if (n) wake_thread();
  return n;
}

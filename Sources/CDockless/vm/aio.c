// Linux's native AIO (io_setup, io_submit, io_getevents, io_pgetevents, io_cancel, io_destroy), as fs/aio.c
// answers them, with each request done when it is submitted: Linux does buffered file I/O so too (a pipe's
// read waits in io_submit there as well), so what is left async is only O_DIRECT's, which the Mac doesn't
// have. A context is an mm's (not a forked child's, gone with its mm); its id is the address of a page mapped
// for it, read-only and zero (no ring a library could read events from: libaio's io_getevents then makes the
// system call). Its completions wait in its own queue for io_getevents, as many as it was set up for.
// (EAGAIN and EOPNOTSUPP as Linux numbers them: -11, -95)
#include "vm.h"
#include <sys/mman.h>
#include <sys/stat.h>

#define AIO_CTXS 256
#define AIO_MAX_NR 65536  // /proc/sys/fs/aio-max-nr
struct aio_ev { uint64_t data, obj; int64_t res, res2; };
static struct aio_ctx {
  mm_t *m;
  uint64_t id;
  unsigned max, n, head;  // its events: room for max, n waiting from head
  unsigned reserved;      // room taken by requests being done (their completions to come)
  struct aio_ev *ev;
} ctxs[AIO_CTXS];
static unsigned aio_nr;  // events set up, all contexts' (/proc/sys/fs/aio-nr)
static pthread_mutex_t aio_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t aio_cv = PTHREAD_COND_INITIALIZER;

// aio_mu held: m's context with id, or NULL (EINVAL)
static struct aio_ctx *ctx_of(mm_t *m, uint64_t id) {
  if (!id) return NULL;
  for (int k = 0; k < AIO_CTXS; k++) if (ctxs[k].m == m && ctxs[k].id == id) return &ctxs[k];
  return NULL;
}
static void ctx_free(struct aio_ctx *c) {
  aio_nr -= c->max;
  free(c->ev);
  *c = (struct aio_ctx){0};
}

void aio_wake(void) {
  pthread_mutex_lock(&aio_mu);
  pthread_cond_broadcast(&aio_cv);
  pthread_mutex_unlock(&aio_mu);
}

// an mm let go: its contexts with it (exit_aio)
void aio_mm_gone(mm_t *m) {
  pthread_mutex_lock(&aio_mu);
  for (int k = 0; k < AIO_CTXS; k++) if (ctxs[k].m == m) ctx_free(&ctxs[k]);
  pthread_mutex_unlock(&aio_mu);
}

unsigned aio_events_in_use(void) {
  pthread_mutex_lock(&aio_mu);
  unsigned n = aio_nr;
  pthread_mutex_unlock(&aio_mu);
  return n;
}

// a context id or an iocb pointer as the program's: an i386 program's are 4 bytes
static int read_word(mm_t *m, uint64_t va, uint64_t *out) {
  if (m->x86 == X86_32) {
    uint32_t v;
    if (user_read(m, va, &v, 4)) return -EFAULT;
    *out = v;
    return 0;
  }
  return user_read(m, va, out, 8) ? -EFAULT : 0;
}

static int64_t io_setup(vtask_t *t, uint32_t nr, uint64_t ctxp) {
  mm_t *m = t->mm;
  uint64_t cur;
  if (read_word(m, ctxp, &cur)) return -EFAULT;
  if (cur || !nr) return -EINVAL;
  if (nr > 0x10000000u / sizeof(struct aio_ev)) return -EINVAL;
  uint64_t lim = lock_with_limit(t, m, 0, 0);  // (m's lock held, as mmap's; MCL_FUTURE's limit as for it)
  int64_t va = m->lock_future && !lock_room(m, lim, PG) ? -11 : vm_mmap(m, 0, PG, PROT_READ, 0x22, -1, 0);  // MAP_PRIVATE | MAP_ANONYMOUS
  pthread_mutex_unlock(&m->lock);
  if (va < 0) return va;
  pthread_mutex_lock(&aio_mu);
  struct aio_ctx *c = NULL;
  for (int k = 0; k < AIO_CTXS && !c; k++) if (!ctxs[k].m) c = &ctxs[k];
  int64_t r = 0;
  if (!c || aio_nr + nr > AIO_MAX_NR) r = -11;
  else if (!(c->ev = calloc(nr, sizeof *c->ev))) r = -ENOMEM;
  else { c->m = m; c->id = (uint64_t)va; c->max = nr; aio_nr += nr; }
  pthread_mutex_unlock(&aio_mu);
  uint32_t v32 = (uint32_t)va;
  if (!r && user_write(m, ctxp, m->x86 == X86_32 ? (void *)&v32 : (void *)&va, m->x86 == X86_32 ? 4 : 8)) {
    pthread_mutex_lock(&aio_mu);
    ctx_free(c);
    pthread_mutex_unlock(&aio_mu);
    r = -EFAULT;
  }
  if (r) vm_munmap(m, (uint64_t)va, PG);
  return r;
}

static int64_t io_destroy(vtask_t *t, uint64_t id) {
  pthread_mutex_lock(&aio_mu);
  struct aio_ctx *c = ctx_of(t->mm, id);
  if (c) ctx_free(c);
  pthread_cond_broadcast(&aio_cv);  // (its waiters: EINVAL now)
  pthread_mutex_unlock(&aio_mu);
  if (!c) return -EINVAL;
  vm_munmap(t->mm, id, PG);
  return 0;
}

// a read or a write of a vector of the program's (iovec array at va, n of them: an i386 program's 8 bytes each)
// one segment after another, as far as the first short one; at off, or where the descriptor is (off -1)
static int64_t rw_vec(vtask_t *t, int fd, int write, uint64_t va, uint64_t n, int64_t off) {
  mm_t *m = t->mm;
  int w32 = m->x86 == X86_32;
  if (n > 1024) return -EINVAL;
  int64_t done = 0;
  for (uint64_t k = 0; k < n; k++) {
    uint64_t base, len;
    if (w32) {
      uint32_t v[2];
      if (user_read(m, va + 8 * k, v, sizeof v)) return done ? done : -EFAULT;
      base = v[0]; len = v[1];
    } else {
      uint64_t v[2];
      if (user_read(m, va + 16 * k, v, sizeof v)) return done ? done : -EFAULT;
      base = v[0]; len = v[1];
    }
    if (!len) continue;
    int64_t r = off < 0 ? vm_fdcall(t, write ? 64 : 63, fd, base, len, 0)
                        : vm_fdcall(t, write ? 68 : 67, fd, base, len, (uint64_t)(off + done));
    if (r < 0) return done ? done : r;
    done += r;
    if ((uint64_t)r < len) break;
  }
  return done;
}

// one iocb's request done: its result, or (*bad set) io_submit's own error for it
// (*efd: IOCB_FLAG_RESFD's eventfd, held, for the caller to tell once the completion is there)
static int64_t submit_one(vtask_t *t, const uint8_t *cb, int *bad, int *efd) {
  uint64_t buf, nbytes, reserved2;
  int64_t off;
  uint32_t rw_flags, fildes, flags, resfd;
  uint16_t op;
  memcpy(&rw_flags, cb + 12, 4);
  memcpy(&op, cb + 16, 2);
  memcpy(&fildes, cb + 20, 4);
  memcpy(&buf, cb + 24, 8);
  memcpy(&nbytes, cb + 32, 8);
  memcpy(&off, cb + 40, 8);
  memcpy(&reserved2, cb + 48, 8);
  memcpy(&flags, cb + 56, 4);
  memcpy(&resfd, cb + 60, 4);
  *bad = 1;
  if (reserved2 || (flags & ~3u)) return -EINVAL;  // IOCB_FLAG_RESFD, IOCB_FLAG_IOPRIO
  int fd = (int)fildes;
  int64_t fl = vm_fdcall(t, 25, fd, 3, 0, 0);  // F_GETFL: the descriptor's mode, as the program opened it
  if (fl < 0) return -EBADF;
  int rd = op == 0 || op == 7, wr = op == 1 || op == 8;
  if (!rd && !wr && op != 2 && op != 3) return -EINVAL;  // (IOCB_CMD_POLL, NOOP: not taken)
  if ((rd && (fl & 3) == 1) || (wr && (fl & 3) == 0)) return -EBADF;
  if ((rd || wr) && (rw_flags & ~0xffu)) return -95;  // RWF_* past those Linux knows
  if ((rd || wr) && (int64_t)nbytes < 0) return -EINVAL;
  if (flags & 1) {  // IOCB_FLAG_RESFD: an eventfd (EBADF: no descriptor; EINVAL: another kind), before any I/O
    pthread_mutex_lock(&proc_lock);
    int h = fd_host(t->proc, (int)resfd);
    if (h >= 0) href_get(h);
    pthread_mutex_unlock(&proc_lock);
    if (h < 0) return -EBADF;
    if (!efd_is(h)) { pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock); return -EINVAL; }
    *efd = h;
  }
  *bad = 0;
  int64_t r;
  if (op == 2 || op == 3) r = vm_fdcall(t, op == 2 ? 82 : 83, fd, 0, 0, 0);  // fsync, fdatasync
  else {
    // a stream (pipe, socket, terminal): read and written where it is, offset ignored, as Linux's; RWF_NOWAIT on
    // it EAGAIN when nothing is ready
    pthread_mutex_lock(&proc_lock);
    int h = fd_host(t->proc, fd);
    if (h >= 0) href_get(h);
    pthread_mutex_unlock(&proc_lock);
    struct stat st;
    int stream = h >= 0 && !fstat(h, &st) && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) || S_ISCHR(st.st_mode));
    int ready = 1;
    if (stream && (rw_flags & 8)) {
      struct pollfd pf = {h, rd ? POLLIN : POLLOUT, 0};
      ready = poll(&pf, 1, 0) > 0;
    }
    if (h >= 0) { pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock); }
    if (!ready) r = -11;
    else if (op == 0 || op == 1) r = vm_fdcall(t, stream ? (wr ? 64 : 63) : (wr ? 68 : 67), fd, buf, nbytes, stream ? 0 : (uint64_t)off);
    else r = rw_vec(t, fd, wr, buf, nbytes, stream ? -1 : off);
  }
  return r;
}

static int64_t io_submit(vtask_t *t, uint64_t id, int64_t nr, uint64_t iocbpp) {
  mm_t *m = t->mm;
  if (nr < 0) return -EINVAL;
  pthread_mutex_lock(&aio_mu);
  struct aio_ctx *c = ctx_of(m, id);
  unsigned max = c ? c->max : 0;
  pthread_mutex_unlock(&aio_mu);
  if (!c) return -EINVAL;
  if (nr > max) nr = max;
  int64_t i = 0;
  for (; i < nr; i++) {
    uint64_t obj;
    uint8_t cb[64];
    int64_t e = 0;
    if (read_word(m, iocbpp + (uint64_t)i * (m->x86 == X86_32 ? 4 : 8), &obj) || !obj || user_read(m, obj, cb, sizeof cb)) e = -EFAULT;
    int bad = 1, efd = -1;
    pthread_mutex_lock(&aio_mu);
    c = ctx_of(m, id);
    if (!e && (!c || c->n + c->reserved >= c->max)) e = c ? -11 : -EINVAL;  // (no room for its completion)
    if (!e) c->reserved++;  // (its room kept while it is done: another submitter's can't take it)
    pthread_mutex_unlock(&aio_mu);
    int64_t r = e ? e : submit_one(t, cb, &bad, &efd);
    struct aio_ev ev;
    memcpy(&ev.data, cb, 8);
    ev.obj = obj; ev.res = r; ev.res2 = 0;
    pthread_mutex_lock(&aio_mu);
    c = ctx_of(m, id);  // (the same one: an io_destroy meanwhile freed it, its id gone)
    if (c && !e) c->reserved--;
    if (c && !e && !bad) { c->ev[(c->head + c->n) % c->max] = ev; c->n++; }
    pthread_cond_broadcast(&aio_cv);
    pthread_mutex_unlock(&aio_mu);
    if (efd >= 0) {  // the eventfd told once the completion can be had, as Linux's aio_complete
      efd_signal(efd);
      pthread_mutex_lock(&proc_lock); href_put(efd); pthread_mutex_unlock(&proc_lock);
    }
    if (e || bad) { if (!i) return e ? e : r; break; }
  }
  return i;
}

// io_getevents (timeout ts32: an i386 program's, two 4-byte words), io_pgetevents (its signal mask: the
// caller's while it waits, done by vm/syscall.c like ppoll's)
static int64_t io_getevents(vtask_t *t, uint64_t id, int64_t min_nr, int64_t nr, uint64_t events, uint64_t tsva) {
  mm_t *m = t->mm;
  struct timespec dl, *dlp = NULL;
  if (min_nr > nr || min_nr < 0 || nr < 0) return -EINVAL;
  if (tsva) {
    int64_t ts[2];
    if (m->x86 == X86_32) {
      int32_t v[2];
      if (user_read(m, tsva, v, sizeof v)) return -EFAULT;
      ts[0] = v[0]; ts[1] = v[1];
    } else if (user_read(m, tsva, ts, sizeof ts)) return -EFAULT;
    if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) return -EINVAL;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += ts[0];
    dl.tv_nsec += ts[1];
    if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
    dlp = &dl;
  }
  pthread_mutex_lock(&aio_mu);
  struct aio_ctx *c = ctx_of(m, id);
  if (!c) { pthread_mutex_unlock(&aio_mu); return -EINVAL; }
  int waiting = 0;
  int64_t r = 0;
  while ((c = ctx_of(m, id)) && c->n < (unsigned)min_nr) {
    if (self->dead || deliverable(self)) { r = -EINTR; break; }
    if (!waiting) { waiting = 1; park_keep(self); }
    if (sleep_wait(&aio_cv, &aio_mu, dlp) == ETIMEDOUT) break;
  }
  if (!c && !r) r = -EINVAL;
  int64_t got = 0;
  struct aio_ev out[64];
  if (!r) {
    // as many as fit, out in order (64 at a time: the lock is not held over the copy)
    while (got < nr && c->n) {
      int64_t k = 0;
      while (k < 64 && got + k < nr && c->n) { out[k++] = c->ev[c->head]; c->head = (c->head + 1) % c->max; c->n--; }
      pthread_mutex_unlock(&aio_mu);
      int e = user_write(m, events + (uint64_t)got * sizeof *out, out, (size_t)k * sizeof *out);
      pthread_mutex_lock(&aio_mu);
      if (e) { if (!got) r = -EFAULT; break; }
      got += k;
      if (!(c = ctx_of(m, id))) break;
    }
  }
  pthread_mutex_unlock(&aio_mu);
  if (waiting) unpark(self);
  return r && !got ? r : got;
}

static int64_t io_cancel(vtask_t *t, uint64_t id, uint64_t iocb) {
  uint32_t key;
  if (user_read(t->mm, iocb + 8, &key, 4)) return -EFAULT;
  if (key) return -EINVAL;  // (KIOCB_KEY)
  (void)id;
  return -EINVAL;  // (none is still in flight to cancel: each was done when submitted; a bad context's EINVAL too)
}

// arm64's numbers: io_setup 0, io_destroy 1, io_submit 2, io_cancel 3, io_getevents 4, io_pgetevents 292
int64_t do_aio(vtask_t *t, int nr, const uint64_t *a) {
  // an i386 program's: its pointers and ids zero-extended, its longs (io_submit's nr, io_getevents' counts) signed
  uint64_t b[5];
  if (t->mm->x86 == X86_32) {
    for (int k = 0; k < 5; k++) b[k] = (uint32_t)a[k];
    if (nr == 2 || nr == 4) b[1] = (uint64_t)(int64_t)(int32_t)a[1];
    if (nr == 4) b[2] = (uint64_t)(int64_t)(int32_t)a[2];
    a = b;
  }
  switch (nr) {
    case 0: return io_setup(t, (uint32_t)a[0], a[1]);
    case 1: return io_destroy(t, a[0]);
    case 2: return io_submit(t, a[0], (int64_t)a[1], a[2]);
    case 3: return io_cancel(t, a[0], a[1]);
    case 4: case 292: return io_getevents(t, a[0], (int64_t)a[1], (int64_t)a[2], a[3], a[4]);
  }
  return -ENOSYS;
}

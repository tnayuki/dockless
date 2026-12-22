// tee: a pipe's bytes copied to another, and left where they are. Darwin gives a pipe's bytes only by taking
// them, so those tee takes are held here, by pipe, and every later reader gets them first: read, readv, preadv2,
// splice, vmsplice and tee itself; poll, epoll and FIONREAD count them. A pipe tee was never used on costs its
// readers one look at ntees.
//
// The readers of a pipe that has an entry read under tee_lock, and only when there is something to read, so none is
// left inside the Mac's read when a tee takes the bytes it would have had. One that was inside before the first tee
// is sent back out (dkl_tee_hook). A wait looks again every few milliseconds: held bytes wake nothing on the Mac.
#include "sys.h"
#include <libproc.h>

enum { HELD = 65536, WAIT_MS = 5 };
static pthread_mutex_t tee_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { uint64_t key; size_t at, n; char *buf; } tees[64];  // (buf[at, at + n): held)
int ntees;
void (*dkl_tee_hook)(void) = 0;

// the pipe behind fd by its reading end: an anonymous pipe's kernel handle, a FIFO's file; 0: neither
static uint64_t key_of(int fd) {
  struct pipe_fdinfo x;
  if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDPIPEINFO, &x, sizeof x) == sizeof x) return x.pipeinfo.pipe_handle;
  struct stat st;
  if (fstat(fd, &st) || !S_ISFIFO(st.st_mode)) return 0;
  return 1ull << 63 | (uint64_t)(uint32_t)st.st_dev << 40 | (st.st_ino & ((1ull << 40) - 1));
}
static int find(uint64_t key) {  // (tee_lock held)
  for (int i = 0; key && i < ntees; i++) if (tees[i].key == key) return i;
  return -1;
}
static void drop(int i) {
  free(tees[i].buf);
  tees[i] = tees[--ntees];
}
// bytes held for fd's pipe; -1: no tee was used on it
int tee_held(int fd) {
  if (!__atomic_load_n(&ntees, __ATOMIC_RELAXED)) return -1;
  uint64_t key = key_of(fd);
  pthread_mutex_lock(&tee_lock);
  int i = find(key), n = i < 0 ? -1 : (int)tees[i].n;
  pthread_mutex_unlock(&tee_lock);
  return n;
}
// a new pipe: nothing held for an old one with its handle
void tee_forget(int fd) {
  if (!__atomic_load_n(&ntees, __ATOMIC_RELAXED)) return;
  uint64_t key = key_of(fd);
  pthread_mutex_lock(&tee_lock);
  int i = find(key);
  if (i >= 0) drop(i);
  pthread_mutex_unlock(&tee_lock);
}
// fd going: what is held for its pipe goes with the last descriptor of the reading end
void tee_closing(int fd) {
  if (tee_held(fd) < 0) return;
  uint64_t key = key_of(fd);
  int size = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
  struct proc_fdinfo *l = size > 0 ? malloc((size_t)size) : NULL;
  if (!l) return;
  size = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, l, size);
  int others = 0;
  for (int k = 0; !others && k < size / (int)sizeof *l; k++)
    others = l[k].proc_fd != fd && (l[k].proc_fdtype == PROX_FDTYPE_PIPE || l[k].proc_fdtype == PROX_FDTYPE_VNODE) && key_of(l[k].proc_fd) == key;
  free(l);
  if (!others) tee_forget(fd);
}
static int ready(int fd) { struct pollfd p = {fd, POLLIN, 0}; return poll(&p, 1, 0) > 0 ? p.revents : 0; }

// a read of fd's pipe: what is held first, then the pipe's own (-1000: no tee was used on it, read as any other;
// -11, -4: nothing yet and not to wait, a signal while waiting)
int64_t tee_read(int fd, const struct iovec *v, int n, int nonblock) {
  if (tee_held(fd) < 0) return -1000;
  uint64_t key = key_of(fd);
  size_t len = 0;
  for (int k = 0; k < n; k++) len += v[k].iov_len;
  for (;;) {
    pthread_mutex_lock(&tee_lock);
    int i = find(key);
    int64_t r = i < 0 ? -1000 : !len ? 0 : -11;
    if (r == -11 && tees[i].n) {
      r = 0;
      for (int k = 0; k < n && tees[i].n; k++) {
        size_t c = v[k].iov_len < tees[i].n ? v[k].iov_len : tees[i].n;
        memcpy(v[k].iov_base, tees[i].buf + tees[i].at, c);
        tees[i].at += c; tees[i].n -= c; r += (int64_t)c;
      }
    } else if (r == -11 && ready(fd)) r = R(readv(fd, v, n));
    pthread_mutex_unlock(&tee_lock);
    if (r != -11 || nonblock) return r;
    struct pollfd p = {fd, POLLIN, 0};
    if (poll(&p, 1, WAIT_MS) < 0) return R(-1);
  }
}

int64_t do_tee(int in, int out, size_t len, unsigned flags) {
  if (flags & ~15u) return -22;  // SPLICE_F_MOVE, NONBLOCK, MORE, GIFT
  if (!len) return 0;
  struct stat si, so;
  if (sys_fd_fstat(in, &si) || sys_fd_fstat(out, &so)) return R(-1);
  int fi = sys_fd_getfl(in), fo = sys_fd_getfl(out);
  if (fi < 0 || fo < 0 || (fi & O_ACCMODE) == O_WRONLY || (fo & O_ACCMODE) == O_RDONLY) return -9;
  if (!S_ISFIFO(si.st_mode) || !S_ISFIFO(so.st_mode) || device_pipe(in) || device_pipe(out) || is_kqueue(in) || is_kqueue(out)) return -22;
  if ((si.st_dev == so.st_dev && si.st_ino == so.st_ino) || one_pipe(in, out)) return -22;
  int nb = (flags & 2) || ((fi | fo) & O_NONBLOCK), fresh = 0;
  uint64_t key = key_of(in);
  if (!key) return -22;
  if (len > HELD) len = HELD;
  char *b = malloc(HELD);
  if (!b) return -12;
  int64_t r;
  size_t got = 0;
  for (;;) {  // input first, as Linux's (its end: 0, whatever the output)
    pthread_mutex_lock(&tee_lock);
    int i = find(key);
    if (i < 0) {
      char *buf = ntees < (int)(sizeof tees / sizeof *tees) ? malloc(HELD) : NULL;
      if (!buf) { pthread_mutex_unlock(&tee_lock); r = -12; goto done; }
      i = ntees;
      tees[i].key = key; tees[i].at = tees[i].n = 0; tees[i].buf = buf;
      __atomic_store_n(&ntees, i + 1, __ATOMIC_RELEASE);
      fresh = 1;
    }
    int avail = 0, any = ready(in);
    size_t had = tees[i].n;
    if (had < len && any && !ioctl(in, FIONREAD, &avail) && avail > 0) {
      memmove(tees[i].buf, tees[i].buf + tees[i].at, had);
      tees[i].at = 0;
      size_t want = len - had < (size_t)avail ? len - had : (size_t)avail;
      ssize_t k = read(in, tees[i].buf + had, want);
      if (k > 0) tees[i].n += (size_t)k;
    }
    got = tees[i].n < len ? tees[i].n : len;
    memcpy(b, tees[i].buf + tees[i].at, got);
    int more = tees[i].n > had;
    pthread_mutex_unlock(&tee_lock);
    if (more) epoll_tee_held(in);
    if (fresh && dkl_tee_hook) dkl_tee_hook();
    fresh = 0;
    if (got) break;
    if ((any & POLLHUP) && !avail) { r = 0; goto done; }  // (no writer left)
    if (nb) { r = -11; goto done; }
    struct pollfd p = {in, POLLIN, 0};
    if (poll(&p, 1, WAIT_MS) < 0) { r = R(-1); goto done; }
  }
  // then as much as the output has room for
  struct stat st;
  for (;;) {
    uint32_t cap = pipe_cap(out);
    struct pollfd p = {out, POLLOUT, 0};
    if (poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR))) { r = -32; goto done; }
    if (fstat(out, &st)) { r = R(-1); goto done; }
    size_t room = (uint64_t)st.st_size < cap ? cap - (size_t)st.st_size : 0;
    if (room) { if (got > room) got = room; break; }
    if (nb) { r = -11; goto done; }
    if (poll(NULL, 0, WAIT_MS) < 0) { r = R(-1); goto done; }
  }
  if (got <= 4096) {
    struct iovec v = {b, got};
    r = pipe_write_whole(out, &v, 1, got);
  } else r = R(write(out, b, got));
done:
  free(b);
  return r;
}

// poll's answers for pipes with bytes held (events, revents: Darwin's); the number of entries answered now
int tee_poll(struct pollfd *pf, unsigned n, int *any) {
  int r = 0;
  *any = 0;
  for (unsigned k = 0; k < n; k++) {
    int in = pf[k].events & (POLLIN | POLLRDNORM), held = in && pf[k].fd >= 0 ? tee_held(pf[k].fd) : -1;
    if (held >= 0) *any = 1;
    if (held > 0) pf[k].revents |= in;
    r += pf[k].revents != 0;
  }
  return r;
}

// tee: a pipe's bytes copied to another, and left where they are. Darwin gives a pipe's bytes only by taking
// them, so those tee takes are held here, by pipe, and every later reader gets them first: read, readv, preadv2,
// splice, vmsplice and tee itself; poll, epoll and FIONREAD count them.
// A pipe grown past Darwin's capacity uses this
// same queue for writes. Bytes already in the Mac pipe go before those writes
// (after any held by tee), collected by its next reader.
//
// Readers of guest pipes check readiness and take the bytes under tee_lock
// even before the first tee or resize. Neither can drain the pipe between a
// check and a read. Wait outside the lock, looking again every few milliseconds
// for a pipe with held bytes, which wake nothing on the Mac.
#include "sys.h"
#include <libproc.h>

enum { HELD = 65536, WAIT_MS = 5 };
static pthread_mutex_t tee_lock = PTHREAD_MUTEX_INITIALIZER;
struct held {
  uint64_t key;
  size_t at, n, cap, prefix, reserved;  // prefix: bytes before the Mac pipe's, when grown
  char *buf;
};
static struct held tees[256];
// Only pipes made by the guest can keep payload in this engine. In particular,
// a host process reading a container's stdout must see every byte in Darwin.
// A positive value names the original peer plus one. A negative value marks
// a guest end whose peer closed or whose descriptor arrived in a message.
static int peers[65536];
static struct { uint64_t key; unsigned count; } flying[256];
static int nflying;
static uint64_t key_of(int fd);
static int in_flight(uint64_t key) {
  for (int i = 0; i < nflying; ++i) if (flying[i].key == key) return i;
  return -1;
}
void tee_created(int r, int w) {
  if ((unsigned)r >= 65536 || (unsigned)w >= 65536) return;
  pthread_mutex_lock(&tee_lock);
  if (nflying) {  // a handle reused after the socket went away unread
    uint64_t a = key_of(r), b = key_of(w);
    for (int i = nflying; i-- > 0;)
      if (flying[i].key == a || flying[i].key == b) flying[i] = flying[--nflying];
  }
  peers[r] = w + 1; peers[w] = r + 1;
  pthread_mutex_unlock(&tee_lock);
}
void tee_copy(int from, int to) {
  if ((unsigned)from >= 65536 || (unsigned)to >= 65536) return;
  pthread_mutex_lock(&tee_lock);
  peers[to] = peers[from] ? -1 : 0;
  pthread_mutex_unlock(&tee_lock);
}
// A queued SCM_RIGHTS message can be the last reference to a reading
// end. Its held bytes stay with it until the receiver takes the right.
void tee_sending(int fd, int sent) {
  if ((unsigned)fd >= 65536) return;
  pthread_mutex_lock(&tee_lock);
  if (peers[fd]) {
    uint64_t key = key_of(fd);
    int i = in_flight(key);
    if (sent > 0) {
      if (key && i < 0 && nflying < 256) {
        i = nflying++;
        flying[i].key = key;
        flying[i].count = 0;
      }
      if (i >= 0) flying[i].count++;
    } else if (i >= 0 && !--flying[i].count) flying[i] = flying[--nflying];
  }
  pthread_mutex_unlock(&tee_lock);
}
void tee_received(int fd) {
  if ((unsigned)fd >= 65536) return;
  pthread_mutex_lock(&tee_lock);
  int i = nflying ? in_flight(key_of(fd)) : -1;
  if (i >= 0) {
    peers[fd] = -1;
    if (!--flying[i].count) flying[i] = flying[--nflying];
  }
  pthread_mutex_unlock(&tee_lock);
}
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
static int create(uint64_t key, size_t cap) {
  if (!key || ntees == (int)(sizeof tees / sizeof *tees)) return -1;
  char *buf = malloc(cap);
  if (!buf) return -1;
  int i = ntees;
  tees[i] = (struct held){.key = key, .buf = buf};
  __atomic_store_n(&ntees, i + 1, __ATOMIC_RELEASE);
  return i;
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
// Either end names the reader. Ordinary files, including sockets, never match.
uint64_t pipe_reader_key(int fd) {
  struct pipe_fdinfo x;
  if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDPIPEINFO, &x, sizeof x) != sizeof x) return 0;
  return (x.pfi.fi_openflags & FWRITE) ? x.pipeinfo.pipe_peerhandle : x.pipeinfo.pipe_handle;
}
// collect moves bytes between the native pipe and its queue. Count both
// under its lock so no byte disappears or is counted twice during the move.
int pipe_bytes(int fd, int reserved) {
  pthread_mutex_lock(&tee_lock);
  struct stat st;
  int n = fstat(fd, &st) || !S_ISFIFO(st.st_mode) ? -1 : (int)st.st_size;
  if (n >= 0) {
    // Darwin's named FIFO has st_size == 0 even when it contains bytes.
    // Its reading end has the byte count in FIONREAD; the anonymous pipe's
    // write end instead needs st_size, because FIONREAD reports zero there.
    int flags = fcntl(fd, F_GETFL), available;
    if (flags >= 0 && (flags & O_ACCMODE) != O_WRONLY && !ioctl(fd, FIONREAD, &available)) n = available;
  }
  if (n >= 0 && ntees) {
    uint64_t key = pipe_reader_key(fd);
    int i = find(key ? key : key_of(fd));
    if (i >= 0) n += (int)(tees[i].n + (reserved ? tees[i].reserved : 0));
  }
  pthread_mutex_unlock(&tee_lock);
  return n;
}

static int collect(int fd, struct held *h);
int tee_resize(int fd, uint32_t cap) {
  if (cap <= HELD && !ntees) return 0;
  uint64_t key = pipe_reader_key(fd);
  pthread_mutex_lock(&tee_lock);
  int i = find(key), err = 0;
  struct stat st;
  int local = (unsigned)fd < 65536 ? peers[fd] : 0;
  int reader = key_of(fd) == key ? fd : local - 1;
  if (cap > HELD && (i < 0 || !tees[i].cap) && !local) err = -1;
  else if (!key && local) err = 0;  // the last reader is gone, writes will get EPIPE
  else if (fstat(fd, &st)) err = -9;
  else if ((uint64_t)st.st_size + (i < 0 ? 0 : tees[i].n + tees[i].reserved) > cap) err = -16;
  else if (cap > HELD || (i >= 0 && tees[i].cap)) {
    int fresh = i < 0;
    if (fresh) i = create(key, cap);
    if (i < 0) err = -12;
    else {
      struct held *h = &tees[i];
      if (!h->cap) h->prefix = h->n;
      memmove(h->buf, h->buf + h->at, h->n);
      h->at = 0;
      char *b = fresh ? h->buf : realloc(h->buf, cap);
      if (!b) err = -12;
      else {
        h->buf = b; h->cap = cap;
        // A previously full pipe must immediately report space. Move its
        // contents while the reading end is still ours (tee_closing).
        if (st.st_size && st.st_size >= st.st_blksize - PIPE_BUF) {
          if (reader < 0) {  // a writer received in a message
            for (int j = 0; j < 65536; j++) if (peers[j] && key_of(j) == key) { reader = j; break; }
          }
          if (reader >= 0 && key_of(reader) == key) collect(reader, h);
        }
        err = fresh ? 2 : 1;  // buffered, and a new entry needs a kick
      }
    }
  }
  pthread_mutex_unlock(&tee_lock);
  return err;
}

// Put the native bytes left at resize between the old tee prefix and newer
// writes. Only a reader can do this. Neither read nor write waits with the lock.
static int collect(int fd, struct held *h) {
  int n;
  if (!h->cap || ioctl(fd, FIONREAD, &n) || n <= 0) return 0;
  if ((size_t)n > h->cap - h->n) n = (int)(h->cap - h->n);
  if (!n) return 0;
  memmove(h->buf, h->buf + h->at, h->n);
  h->at = 0;
  char *at = h->buf + h->prefix;
  memmove(at + n, at, h->n - h->prefix);
  ssize_t r = read(fd, at, (size_t)n);
  if (r < n) memmove(at + (r > 0 ? r : 0), at + n, h->n - h->prefix);
  if (r < 0) return -lerr(errno);
  h->n += (size_t)r;
  h->prefix += (size_t)r;
  return 0;
}

// Append data while keeping the first byte of a write in the native pipe
// whenever it is empty. That also wakes a poll of an enclosing kqueue.
static int64_t append(int fd, struct held *h, size_t native, const struct iovec *v, int n, size_t skip, size_t len) {
  if (h->at + h->n + len > h->cap) {
    memmove(h->buf, h->buf + h->at, h->n);
    h->at = 0;
  }
  size_t done = 0;
  for (int k = 0; k < n && done < len; k++) {
    if (skip >= v[k].iov_len) { skip -= v[k].iov_len; continue; }
    const char *src = (const char *)v[k].iov_base + skip;
    size_t take = v[k].iov_len - skip;
    skip = 0;
    if (take > len - done) take = len - done;
    if (!native && !done) {
      if (write(fd, src, 1) < 0) return -lerr(errno);
      h->prefix = h->n;
      src++; take--; done++;
    }
    memcpy(h->buf + h->at + h->n, src, take);
    h->n += take; done += take;
  }
  return (int64_t)done;
}

// Reserve room before splice takes anything from a non-seekable source.
// tee_finish releases the whole reservation even on EOF or an input error.
int64_t tee_reserve(int fd, size_t len, int nonblock) {
  if (!ntees) return -1000;
  uint64_t key = pipe_reader_key(fd);
  for (;;) {
    pthread_mutex_lock(&tee_lock);
    int i = find(key);
    if (i < 0 || !tees[i].cap) { pthread_mutex_unlock(&tee_lock); return -1000; }
    struct held *h = &tees[i];
    struct stat st;
    struct pollfd p = {fd, POLLOUT, 0};
    int64_t r = -11;
    if (poll(&p, 1, 0) < 0 || fstat(fd, &st)) r = -lerr(errno);
    else if (p.revents & (POLLHUP | POLLERR)) r = -32;
    else {
      size_t used = h->n + h->reserved + (size_t)st.st_size;
      if (used < h->cap) {
        r = (int64_t)(len < h->cap - used ? len : h->cap - used);
        h->reserved += (size_t)r;
      }
    }
    pthread_mutex_unlock(&tee_lock);
    if (r != -11 || nonblock) return r;
    if (poll(NULL, 0, WAIT_MS) < 0) return R(-1);
  }
}
int64_t tee_finish(int fd, size_t reserved, char *buf, ssize_t n) {
  uint64_t key = pipe_reader_key(fd);
  pthread_mutex_lock(&tee_lock);
  int i = find(key), space = 0;
  int64_t r = -32;
  if (i >= 0 && tees[i].reserved >= reserved) {
    struct held *h = &tees[i];
    h->reserved -= reserved;
    struct stat st;
    if (!fstat(fd, &st)) {
      size_t used = h->n + h->reserved + (size_t)st.st_size;
      if (n > 0 && (size_t)n <= h->cap - h->n)
        r = append(fd, h, st.st_size, &(struct iovec){buf, (size_t)n}, 1, 0, (size_t)n);
      space = used + reserved + 4096 > h->cap && used + (r > 0 ? (size_t)r : 0) + 4096 <= h->cap;
    }
  }
  pthread_mutex_unlock(&tee_lock);
  if (r > 0) epoll_tee_held(fd);
  if (space) epoll_pipe_space(fd);
  return r;
}

int64_t tee_write(int fd, const struct iovec *v, int n, size_t len, int nonblock, int all) {
  if (!__atomic_load_n(&ntees, __ATOMIC_RELAXED)) return -1000;
  struct pipe_fdinfo x;
  if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDPIPEINFO, &x, sizeof x) != sizeof x || !(x.pfi.fi_openflags & FWRITE)) return -1000;
  uint64_t key = x.pipeinfo.pipe_peerhandle;
  nonblock |= x.pfi.fi_openflags & O_NONBLOCK;
  size_t done = 0;
  for (;;) {
    pthread_mutex_lock(&tee_lock);
    int i = find(key);
    if (i < 0 || !tees[i].cap) { pthread_mutex_unlock(&tee_lock); return done ? (int64_t)done : -1000; }
    struct held *h = &tees[i];
    struct stat st;
    struct pollfd p = {fd, POLLOUT, 0};
    int64_t r = -11;
    if (poll(&p, 1, 0) < 0 || fstat(fd, &st)) r = -lerr(errno);
    else if (p.revents & (POLLHUP | POLLERR)) r = -32;
    else {
      size_t used = h->n + h->reserved + (size_t)st.st_size, room = h->cap > used ? h->cap - used : 0;
      if (room >= len - done || (room && (!all || len > 4096))) {
        if (room > len - done) room = len - done;
        r = append(fd, h, st.st_size, v, n, done, room);
      }
    }
    pthread_mutex_unlock(&tee_lock);
    if (r > 0) {
      done += (size_t)r;
      epoll_tee_held(fd);
      if (all && !nonblock && done < len) continue;
    }
    if (r != -11 || nonblock) return done ? (int64_t)done : r;
    if (poll(NULL, 0, WAIT_MS) < 0) return done ? (int64_t)done : R(-1);
  }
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
  if ((unsigned)fd < 65536) {
    pthread_mutex_lock(&tee_lock);
    int other = peers[fd] - 1;
    peers[fd] = 0;
    if (other >= 0 && peers[other] == fd + 1) peers[other] = -1;
    pthread_mutex_unlock(&tee_lock);
  }
  if (tee_held(fd) < 0) return;
  uint64_t key = key_of(fd);
  pthread_mutex_lock(&tee_lock);
  int queued = in_flight(key) >= 0;
  pthread_mutex_unlock(&tee_lock);
  if (queued) return;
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

// a read of fd's pipe: what is held first, then the pipe's own (-1000: not a guest pipe or held here;
// -11, -4: nothing yet and not to wait, a signal while waiting)
int64_t tee_read(int fd, const struct iovec *v, int n, int nonblock) {
  int local = (unsigned)fd < 65536 && __atomic_load_n(&peers[fd], __ATOMIC_RELAXED);
  if (!local && !__atomic_load_n(&ntees, __ATOMIC_RELAXED)) return -1000;
  uint64_t key = 0;
  if (local || nonblock < 0) {
    int flags = sys_fd_getfl(fd);
    if (flags < 0 || (flags & O_ACCMODE) == O_WRONLY) return -1000;
    if (nonblock < 0) nonblock = flags & O_NONBLOCK;
  }
  size_t len = 0;
  for (int k = 0; k < n; k++) len += v[k].iov_len;
  for (;;) {
    pthread_mutex_lock(&tee_lock);
    if (!key && ntees) key = key_of(fd);
    int i = find(key);
    int64_t r = i < 0 && !local ? -1000 : !len ? 0 : -11;
    int freed = 0;
    if (r == -11 && i >= 0 && tees[i].cap) {
      int err = collect(fd, &tees[i]);
      if (err) r = err;
      freed = tees[i].n + tees[i].reserved + 4096 > tees[i].cap;
    }
    if (r == -11 && i >= 0 && tees[i].n) {
      r = 0;
      for (int k = 0; k < n && tees[i].n; k++) {
        size_t c = v[k].iov_len < tees[i].n ? v[k].iov_len : tees[i].n;
        memcpy(v[k].iov_base, tees[i].buf + tees[i].at, c);
        if (tees[i].cap) tees[i].prefix -= c < tees[i].prefix ? c : tees[i].prefix;
        tees[i].at += c; tees[i].n -= c; r += (int64_t)c;
      }
      freed = freed && tees[i].n + tees[i].reserved + 4096 <= tees[i].cap;
    } else if (r == -11 && ready(fd)) r = R(readv(fd, v, n));
    pthread_mutex_unlock(&tee_lock);
    if (r > 0 && freed) epoll_pipe_space(fd);
    if (r != -11 || nonblock) return r;
    struct pollfd p = {fd, POLLIN, 0};
    if (poll(&p, 1, i < 0 ? -1 : WAIT_MS) < 0) return R(-1);
  }
}

int64_t do_tee(int in, int out, size_t len, unsigned flags) {
  if (flags & ~15u) return -22;  // SPLICE_F_MOVE, NONBLOCK, MORE, GIFT
  if (!len) return 0;
  struct stat si, so;
  if (sys_fd_fstat(in, &si) || sys_fd_fstat(out, &so)) return R(-1);
  int fi = sys_fd_getfl(in), fo = sys_fd_getfl(out);
  if (fi < 0 || fo < 0 || (fi & O_ACCMODE) == O_WRONLY || (fo & O_ACCMODE) == O_RDONLY) return -9;
  if (!S_ISFIFO(si.st_mode) || !S_ISFIFO(so.st_mode) || not_a_pipe(in) || not_a_pipe(out)) return -22;
  if ((si.st_dev == so.st_dev && si.st_ino == so.st_ino) || one_pipe(in, out)) return -22;
  int nb = (flags & 2) || ((fi | fo) & O_NONBLOCK), fresh = 0;
  uint64_t key = key_of(in);
  if (!key) return -22;
  if (len > HELD) {
    uint32_t cap = pipe_cap(in);
    if (len > cap) len = cap;
  }
  char *b = malloc(len);
  if (!b) return -12;
  int64_t r;
  size_t got = 0;
  for (;;) {  // input first, as Linux's (its end: 0, whatever the output)
    pthread_mutex_lock(&tee_lock);
    int i = find(key);
    if (i < 0) {
      i = create(key, HELD);
      if (i < 0) { pthread_mutex_unlock(&tee_lock); r = -12; goto done; }
      fresh = 1;
    }
    int avail = 0, any = ready(in);
    size_t had = tees[i].n;
    if (tees[i].cap) {
      r = collect(in, &tees[i]);
      if (r) { pthread_mutex_unlock(&tee_lock); goto done; }
    } else if (had < len && had < HELD && any && !ioctl(in, FIONREAD, &avail) && avail > 0) {
      memmove(tees[i].buf, tees[i].buf + tees[i].at, had);
      tees[i].at = 0;
      size_t want = len - had < (size_t)avail ? len - had : (size_t)avail;
      if (want > HELD - had) want = HELD - had;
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
  r = tee_write(out, &(struct iovec){b, got}, 1, got, nb, 0);
  if (r != -1000) goto done;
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

// AF_UNIX SOCK_SEQPACKET, which Darwin does not have: a stream socket whose every send is one message,
// its length (4 bytes) ahead of its bytes, and whose every receive takes one message whole. Rust's
// std makes a pair of them for each child it starts with fork, to hear of a failed exec.
// The socket itself says it is one: its receive buffer is SP_MARK bytes, an odd size nothing else
// asks for. Every process sees that, so one sent in SCM_RIGHTS stays one wherever it arrives, in
// this dockless or another. A listener's file says it too (an xattr): a connect of the other type is
// refused, as Linux refuses it.
#include "sys.h"
#include <dockless_testing.h>

#define SP_MAX (212992 - 32)  // Linux's largest message: its default send buffer, less the overhead
#define SP_BUF 262144         // each end's buffers: the largest message and its length always fit
#define SP_MARK (SP_BUF + 3)  // the receive buffer that says a socket is one
#define SP_FDS 65536          // host fds (vm/'s MAXHOSTFD)
#define SP_XATTR "dev.tnayuki.dockless.seqpacket"

struct spsock {
  uint64_t ino;
  int fds;  // this process's host fds standing for it in spf
  pthread_mutex_t rmu, wmu;  // one receive and one send at a time: a message is never split between two
  struct spsock *next;
};
static struct spsock *spf[SP_FDS];
static uint32_t spgen[SP_FDS];  // each host fd's registrations, counted: which one sp_forget_if means
static struct spsock *socks;  // one each, however many host fds here stand for it
static pthread_mutex_t sp_lock = PTHREAD_MUTEX_INITIALIZER;
int sp_count = 0;  // host fds in spf: none, and no call looks

static struct spsock *sp_get(int h) { return h >= 0 && h < SP_FDS && __atomic_load_n(&sp_count, __ATOMIC_RELAXED) ? __atomic_load_n(&spf[h], __ATOMIC_ACQUIRE) : NULL; }
int sp_is(int h) { return sp_get(h) != NULL; }
static int sp_marked(int h) { int v = 0; socklen_t l = sizeof v; return !getsockopt(h, SOL_SOCKET, SO_RCVBUF, &v, &l) && v == SP_MARK; }

// under sp_lock: h no longer stands for s
static void sp_unref(int h, struct spsock *s) {
  __atomic_store_n(&spf[h], NULL, __ATOMIC_RELEASE);
  __atomic_sub_fetch(&sp_count, 1, __ATOMIC_RELAXED);
  if (--s->fds == 0) {
    for (struct spsock **p = &socks; *p; p = &(*p)->next) if (*p == s) { *p = s->next; break; }
    pthread_mutex_destroy(&s->rmu); pthread_mutex_destroy(&s->wmu);
    free(s);
  }
}
// h stands for its socket here, the socket's entry made if this process has none
static int sp_add(int h) {
  struct stat st;
  if (h < 0 || h >= SP_FDS) return -24;  // EMFILE: past the table
  if (fstat(h, &st) || !S_ISSOCK(st.st_mode)) return -88;  // ENOTSOCK
  pthread_mutex_lock(&sp_lock);
  struct spsock *s = socks;
  while (s && s->ino != st.st_ino) s = s->next;  // (Darwin numbers sockets from a counter that does not go back)
  if (!s && (s = calloc(1, sizeof *s))) {
    s->ino = st.st_ino;
    pthread_mutex_init(&s->rmu, NULL);
    pthread_mutex_init(&s->wmu, NULL);
    s->next = socks;
    socks = s;
  }
  struct spsock *was = spf[h];
  if (s && was != s) {  // (one left by an fd closed without sys_close, its number now another socket's: replaced)
    if (was) sp_unref(h, was);
    s->fds++;
    __atomic_add_fetch(&sp_count, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&spf[h], s, __ATOMIC_RELEASE);
  }
  if (s) spgen[h]++;  // a registration of its own, though the same socket's under the same number
  pthread_mutex_unlock(&sp_lock);
  return s ? 0 : -12;
}
// h: a new stream socket that stands for a SEQPACKET one, marked so
int sp_new(int h) {
  int b = SP_BUF, mark = SP_MARK;
  setsockopt(h, SOL_SOCKET, SO_SNDBUF, &b, sizeof b);
  if (setsockopt(h, SOL_SOCKET, SO_RCVBUF, &mark, sizeof mark)) return -(int)lerr(errno);
  return sp_add(h);
}
// h: a host fd that arrived in SCM_RIGHTS: one of ours if its socket is marked
void sp_adopt(int h) { if (sp_marked(h)) sp_add(h); }
// h is being closed
void sp_forget(int h) {
  if (!sp_get(h)) return;
  pthread_mutex_lock(&sp_lock);
  if (spf[h]) sp_unref(h, spf[h]);
  pthread_mutex_unlock(&sp_lock);
}
// h's registration now (0: none), and h forgotten only if it is still that one: for host fds closed
// without sys_close (adopt's failure), whose number another thread may have had since, for the same
// socket even
uint64_t sp_ref(int h) {
  if (!sp_get(h)) return 0;
  pthread_mutex_lock(&sp_lock);
  uint64_t r = spf[h] ? (uint64_t)spgen[h] + 1 : 0;
  pthread_mutex_unlock(&sp_lock);
  return r;
}
void sp_forget_if(int h, uint64_t ref) {
  if (!ref) return;
  pthread_mutex_lock(&sp_lock);
  if (spf[h] && (uint64_t)spgen[h] + 1 == ref) sp_unref(h, spf[h]);
  pthread_mutex_unlock(&sp_lock);
}
// a guest's SO_RCVBUF set on h, another socket: the mark's size a byte more, so it does not become one
void sp_rcvbuf(int h) { if (sp_marked(h)) { int v = SP_MARK + 1; setsockopt(h, SOL_SOCKET, SO_RCVBUF, &v, sizeof v); } }

// a unix socket bound (h, at host path p): a SEQPACKET one's file marked
void sp_bound(int h, const char *p) { if (sp_get(h)) setxattr(p, SP_XATTR, "", 0, 0, XATTR_NOFOLLOW); }
// a stream socket about to connect to host path p: refused (EPROTOTYPE) when the file's mark and the
// socket's type differ, as Linux refuses it. A stream socket's file has none, a Mac program's too.
int sp_connecting(int h, const char *p) {
  int type = 0; socklen_t l = sizeof type;
  if (getsockopt(h, SOL_SOCKET, SO_TYPE, &type, &l) || type != SOCK_STREAM) return 0;
  int marked = getxattr(p, SP_XATTR, NULL, 0, 0, 0) >= 0;  // (through a symlink, as the connect goes)
  if (!marked && errno != ENOATTR) return 0;  // no such file, or not readable: the connect says why
  return marked != (sp_get(h) != NULL) ? -91 : 0;
}

static int sp_nonblock(int h, int dflags) { return (dflags & MSG_DONTWAIT) || (fcntl(h, F_GETFL) & O_NONBLOCK); }
// wait until h can be read or written (a host fd may be non-blocking while a message is part done)
static void sp_wait(int h, short ev) { struct pollfd p = {h, ev, 0}; poll(&p, 1, -1); }
// a socket's send or receive turn: non-blocking, EAGAIN while another call has it; otherwise a wait
// a signal ends (EINTR), as a mutex's would not
static int sp_take(pthread_mutex_t *mu, int nb) {
  while (pthread_mutex_trylock(mu)) {
    if (nb) return -11;
    struct timespec ts = {0, 200000};
    if (nanosleep(&ts, NULL)) return -4;
  }
  return 0;
}

// the rest of a message whose start went: to the end, whatever the fd's mode or a signal
static int sp_send_rest(int h, struct iovec *v, int n, size_t skip) {
  for (int k = 0; k < n; k++) {
    char *b = v[k].iov_base; size_t l = v[k].iov_len;
    if (skip >= l) { skip -= l; continue; }
    b += skip; l -= skip; skip = 0;
    while (l) {
      ssize_t w = send(h, b, l, 0);
      if (w < 0 && (errno == EAGAIN || errno == EINTR)) { if (errno == EAGAIN) sp_wait(h, POLLOUT); continue; }
      if (w < 0) return -1;
      b += w; l -= (size_t)w;
    }
  }
  return 0;
}

// sendmsg on a SEQPACKET socket: m's bytes as one message (its name is ignored, as Linux does once connected)
int64_t sp_sendmsg(int h, const struct msghdr *m, int dflags) {
  struct spsock *s = sp_get(h);
  if (!s) return -9;
  size_t len = 0;
  for (int k = 0; k < m->msg_iovlen; k++) len += m->msg_iov[k].iov_len;
  if (len > SP_MAX) return -90;  // EMSGSIZE
  uint32_t hdr = (uint32_t)len;
  struct iovec vb[IOV_MAX], *v = vb;
  char *flat = NULL;
  int n;
  vb[0] = (struct iovec){&hdr, 4};
  if (m->msg_iovlen < IOV_MAX) {
    memcpy(vb + 1, m->msg_iov, m->msg_iovlen * sizeof *vb);
    n = m->msg_iovlen + 1;
  } else {  // no room for the length's: the bytes gathered
    if (!(flat = malloc(len ? len : 1))) return -12;
    size_t o = 0;
    for (int k = 0; k < m->msg_iovlen; k++) {  // (the guest's memory: a copy that fails rather than faults)
      mach_vm_size_t got = 0, l = m->msg_iov[k].iov_len;
      if (l && (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)m->msg_iov[k].iov_base, l, (mach_vm_address_t)(flat + o), &got) != KERN_SUCCESS || got != l)) { free(flat); return -14; }
      o += l;
    }
    vb[1] = (struct iovec){flat, len};
    n = 2;
  }
  struct msghdr o = {.msg_iov = v, .msg_iovlen = n, .msg_control = m->msg_control, .msg_controllen = m->msg_controllen};
  int nb = sp_nonblock(h, dflags);
  int e = sp_take(&s->wmu, nb);
  if (e) { free(flat); return e; }
  // with the low-water mark at the message's size a stream send takes nothing until all of it fits:
  // the whole message or EAGAIN, or a wait a signal can end, as Linux's. Its control data takes room
  // too, more in the kernel than here (a descriptor there is a pointer): counted twice, and some
  int lw = (int)len + 4 + (m->msg_controllen ? 2 * (int)m->msg_controllen + 256 : 0), dl = 2048;
  setsockopt(h, SOL_SOCKET, SO_SNDLOWAT, &lw, sizeof lw);
  ssize_t w;
  int err;
  struct timeval tv = {0};  // SO_SNDTIMEO: the wait for room ends then (EAGAIN), as a host send's would
  socklen_t tl = sizeof tv;
  int64_t limit = !nb && !getsockopt(h, SOL_SOCKET, SO_SNDTIMEO, &tv, &tl) && (tv.tv_sec || tv.tv_usec)
                    ? (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + tv.tv_sec * 1000000000ll + tv.tv_usec * 1000ll : 0;
  // with control data, Darwin says EMSGSIZE when the buffer is full (the message's size is checked
  // above): EAGAIN, or a wait for room, tried again without blocking, within SO_SNDTIMEO
  for (int again = 0;; again = 1) {
    w = sendmsg(h, &o, nb || again ? MSG_DONTWAIT : 0);
    err = errno;
    if (w >= 0 || !((err == EMSGSIZE && o.msg_controllen) || (again && err == EAGAIN))) break;
    if (nb) { err = EAGAIN; break; }
    int ms = 10;
    if (limit) {
      int64_t left = limit - (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
      if (left <= 0) { err = EAGAIN; break; }
      if (left < 10000000) ms = (int)((left + 999999) / 1000000);
    }
    struct pollfd p = {h, POLLOUT, 0};
    if (poll(&p, 1, ms) < 0) { err = errno; break; }  // (a signal ends the wait)
  }
  setsockopt(h, SOL_SOCKET, SO_SNDLOWAT, &dl, sizeof dl);
  if (w >= 0 && (size_t)w < len + 4 && sp_send_rest(h, v, n, (size_t)w)) { w = -1; err = errno; }
  pthread_mutex_unlock(&s->wmu);
  free(flat);
  return w < 0 ? -(int64_t)lerr(err) : (int64_t)len;
}

// recvmsg on a SEQPACKET socket: one message, what does not fit dropped (MSG_TRUNC in msg_flags);
// MSG_TRUNC asked for: its whole length returned. The control data its send carried comes with it.
// A send puts all of a message in at once, so it is read once all of it is there: peeked into the
// guest's buffers first (the host's copy: a bad buffer is EFAULT, and the message stays), then taken.
int64_t sp_recvmsg(int h, struct msghdr *m, int dflags) {
  struct spsock *s = sp_get(h);
  if (!s) return -9;
  int nb = sp_nonblock(h, dflags), peek = dflags & MSG_PEEK;
  size_t cap = 0;
  for (int k = 0; k < m->msg_iovlen; k++) cap += m->msg_iov[k].iov_len;
  uint32_t hdr = 0;
  m->msg_flags = 0;
  m->msg_namelen = 0;  // an unnamed peer, as a pair's
  // SO_RCVTIMEO: the wait for a message ends then (EAGAIN), as a host recv's would
  struct timeval tv = {0};
  socklen_t tl = sizeof tv;
  int64_t limit = !nb && !getsockopt(h, SOL_SOCKET, SO_RCVTIMEO, &tv, &tl) && (tv.tv_sec || tv.tv_usec)
                    ? (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + tv.tv_sec * 1000000000ll + tv.tv_usec * 1000ll : 0;
  for (;;) {  // a message's start, waited for without the lock (a signal ends the wait)
    if (!nb) {
      int ms = -1;
      if (limit) {
        int64_t left = limit - (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        if (left <= 0) return -11;
        ms = left / 1000000 > INT32_MAX ? INT32_MAX : (int)((left + 999999) / 1000000);
      }
      struct pollfd p = {h, POLLIN, 0};
      int pr = poll(&p, 1, ms);
      if (pr < 0) return -(int64_t)lerr(errno);
      if (pr == 0) return -11;
    }
    int e = sp_take(&s->rmu, nb);
    if (e) return e;
    ssize_t k = recv(h, &hdr, 4, MSG_PEEK | MSG_DONTWAIT);
    if (k == 0) { pthread_mutex_unlock(&s->rmu); m->msg_controllen = 0; return 0; }  // the end
    if (k > 0) break;
    int err = errno;
    pthread_mutex_unlock(&s->rmu);
    if (err != EAGAIN) return -(int64_t)lerr(err);
    if (nb) return -11;
  }
  int64_t r = 0;
  int flags = 0, whole = 0;
  for (;;) {  // all of it (a message being sent: its rest follows at once)
    int avail = 0;
    if (ioctl(h, FIONREAD, &avail) == 0 && avail >= 4 && recv(h, &hdr, 4, MSG_PEEK | MSG_DONTWAIT) == 4) {
      if (hdr > SP_MAX) { r = -5; break; }  // EIO: not a message
      if ((size_t)avail >= 4 + (size_t)hdr) { whole = 1; break; }
    }
    struct pollfd p = {h, POLLIN, 0};
    poll(&p, 1, 0);
    if (p.revents & POLLHUP) break;  // the peer went mid-message: the end
    if (nb) { r = -11; break; }
    struct timespec ts = {0, 1000000};
    if (nanosleep(&ts, NULL)) { r = -4; break; }
  }
  if (whole) {
    size_t len = hdr, c = 0;
    struct iovec v[IOV_MAX];
    int nv = 1;
    v[0] = (struct iovec){&hdr, 4};
    for (int j = 0; j < m->msg_iovlen && c < len; j++) {
      size_t l = m->msg_iov[j].iov_len < len - c ? m->msg_iov[j].iov_len : len - c;
      if (!l) continue;
      if (nv == IOV_MAX) { r = -22; break; }  // (a message across more than IOV_MAX - 1 of the guest's buffers)
      v[nv++] = (struct iovec){m->msg_iov[j].iov_base, l};
      c += l;
    }
    struct msghdr pm = {.msg_iov = v, .msg_iovlen = nv};
    if (!r && recvmsg(h, &pm, MSG_PEEK | MSG_DONTWAIT) < 0) r = -(int64_t)lerr(errno);
    if (!r && !peek) {  // taken: the length and the bytes that fit, the control data with them, then the rest
      struct msghdr hm = {.msg_iov = v, .msg_iovlen = nv, .msg_control = m->msg_control, .msg_controllen = m->msg_controllen};
      ssize_t k = recvmsg(h, &hm, MSG_DONTWAIT | MSG_WAITALL);
      if (k < 0) r = -(int64_t)lerr(errno);
      else {
        m->msg_controllen = hm.msg_controllen;
        flags |= hm.msg_flags & MSG_CTRUNC;
        for (size_t left = len - c; left;) {
          char junk[16384];
          ssize_t d = recv(h, junk, left < sizeof junk ? left : sizeof junk, MSG_DONTWAIT);
          if (d <= 0) break;
          left -= (size_t)d;
        }
      }
    }
    if (!r) {
      if (len > cap) flags |= MSG_TRUNC;
      r = (dflags & MSG_TRUNC) ? (int64_t)len : (int64_t)c;
    }
  }
  if (peek || r < 0 || !whole) m->msg_controllen = 0;
  pthread_mutex_unlock(&s->rmu);
  m->msg_flags = flags;
  return r;
}

// FIONREAD: the bytes of the messages queued, without their lengths
static int64_t sp_inq(int h, struct spsock *s, int *out) {
  int64_t e = sp_take(&s->rmu, 0);  // (not while a receive has taken part of a message)
  if (e) return e;
  int avail = 0;
  int64_t r = 0;
  char *t = NULL;
  if (ioctl(h, FIONREAD, &avail) < 0) r = -(int64_t)lerr(errno);
  else if (avail > 0 && !(t = malloc((size_t)avail))) r = -12;
  else {
    ssize_t got = avail > 0 ? recv(h, t, (size_t)avail, MSG_PEEK | MSG_DONTWAIT) : 0;
    size_t o = 0, sum = 0;
    while (got > 0 && o + 4 <= (size_t)got) {
      uint32_t l;
      memcpy(&l, t + o, 4);
      size_t have = (size_t)got - o - 4;
      sum += l < have ? l : have;
      o += 4 + (size_t)l;
    }
    *out = (int)sum;
  }
  pthread_mutex_unlock(&s->rmu);
  free(t);
  return r;
}

// a call sys_dispatch passes on (its fds host ones): 1 when it was one on a SEQPACKET socket, its
// result in *r; 0 for sys_dispatch to answer
int sp_call(ctx_t *c, int64_t *r) {
  uint64_t *x = c->x;
  int nr = (int)x[8];
  if (nr == 71 || nr == 76 || nr == 77 || nr == 285) {  // sendfile, splice, tee, copy_file_range: bytes without messages
    int other = (int)x[nr == 71 || nr == 77 ? 1 : 2];
    if (!sp_get((int)x[0]) && !sp_get(other)) return 0;
    *r = -22;
    return 1;
  }
  int h = (int)x[0];
  struct spsock *s = sp_get(h);
  if (!s) return 0;
  switch (nr) {
    case 63: case 64: case 65: case 66: case 206: case 207: case 286: case 287: {
      if ((nr == 286 || nr == 287) && (int64_t)x[3] != -1) { *r = -29; return 1; }
      if (nr == 207 && (x[3] & 0x2000)) { *r = -11; return 1; }  // MSG_ERRQUEUE
      int flags = nr == 206 || nr == 207 ? msgf_l2d((int)x[3]) : 0;
      int rd = nr == 63 || nr == 65 || nr == 207 || nr == 286;
      if (rd && nr != 207 && !c->io->size) { *r = 0; return 1; }  // read of nothing takes no message
      struct msghdr m = {.msg_iov = io_vec(c->io), .msg_iovlen = io_count(c->io)};
      _Alignas(8) char cbuf[1024];
      if (rd) { m.msg_control = cbuf; m.msg_controllen = sizeof cbuf; }  // (descriptors that come: dropped here, as Darwin would leave them open)
      *r = rd ? sp_recvmsg(h, &m, flags) : sp_sendmsg(h, &m, flags);
      if (rd && *r >= 0) rights_dropped(h, &m, flags & MSG_PEEK);
      if (*r >= 0 && nr == 207 && x[4] && copy_to_guest(x[5], &(uint32_t){0}, 4)) *r = -14;  // unnamed peer
      return 1;
    }
    case 208:  // setsockopt: the buffers stay big enough for any message
      if (x[1] == 1 && (x[2] == 7 || x[2] == 8)) { *r = 0; return 1; }
      return 0;
    case 209: {  // getsockopt SO_TYPE: what of the int fits the caller's length, as Linux copies
      if (x[1] != 1 || x[2] != 3) return 0;
      int32_t len, type = 5;
      if (copy_from_guest(x[4], &len, 4)) { *r = -14; return 1; }
      if (len < 0) { *r = -22; return 1; }
      if (len > 4) len = 4;
      *r = copy_to_guest(x[3], &type, (size_t)len) || copy_to_guest(x[4], &len, 4) ? -14 : 0;
      return 1;
    }
    case 29:  // ioctl FIONREAD
      if (x[1] != 0x541B) return 0;
      { int v = 0; *r = sp_inq(h, s, &v); if (!*r) *r = copy_to_guest(x[2], &v, 4); }
      return 1;
  }
  return 0;
}

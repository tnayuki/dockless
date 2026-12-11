// eventfd (a pipe and a counter), timerfd (an eventfd a dispatch timer counts on) and epoll on kqueue.
#include "sys.h"

static uint64_t clock_ns(int clock);
static void its_put(int64_t *o, uint64_t interval, uint64_t remaining);

struct efds_entry efds[MAXEFD];
struct efd_share *dkl_efd_share;
// eventfds of another engine's (their read ends here, their counters in the shared table): by host fd
#define MAXREMOTE 1024
static struct { int h, slot; } remote[MAXREMOTE];
static int nremote;
static int remote_of(int h) {
  for (int k = 0; k < nremote; k++) if (remote[k].h == h) return k;
  return -1;
}
int nefd;
pthread_mutex_t efd_lock = PTHREAD_MUTEX_INITIALIZER;
// A host fd for an entry is its pipe's read end: rfd, or another of the same pipe (the same open file, as
// SCM_RIGHTS brings it back: another fd number, Linux's one eventfd still). alias[h]: that entry's, +1.
// refs counts its fds here. An entry lasts while its pipe has a reader anywhere, as the host counts them:
// one in a message still on its way (the sender closed its own), or another process's; it is over when its
// write end sees none (EOF: the message read and closed, or dropped unread). An entry is in use while its
// write end is open (wfd >= 0); rfd -1 while none of its fds is here. Each of its fds here is in alias, rfd
// too (one mapping per fd, set and cleared whole: a lookup never misses one, whichever goes meanwhile).
#define EFD_ALIASES 65536
static int alias[EFD_ALIASES];
int efd_index(int fd) {
  if (fd >= 0 && fd < EFD_ALIASES) { int a = __atomic_load_n(&alias[fd], __ATOMIC_ACQUIRE); return a ? a - 1 : -1; }
  for (int i = 0; i < nefd; i++) if (efds[i].refs && efds[i].rfd == fd) return i;  // (an fd past the table: none, as the host's are)
  return -1;
}
// whether a pipe's write end w has no reader left anywhere (the host's count, in-flight ones too); one kqueue
// kept for it (efd_lock held), so the check needs no fd of its own when fds run short
static int readers_gone(int w) {
  static int kq = -1;
  if (kq < 0 && (kq = kqueue()) >= 0) fcntl(kq, F_SETFD, FD_CLOEXEC);
  if (kq < 0) return 0;
  struct kevent ch, ev;
  EV_SET(&ch, w, EVFILT_WRITE, EV_ADD | EV_ONESHOT, 0, 0, NULL);
  struct timespec z = {0, 0};
  int n = kevent(kq, &ch, 1, &ev, 1, &z);
  if (n != 1) { EV_SET(&ch, w, EVFILT_WRITE, EV_DELETE, 0, 0, NULL); kevent(kq, &ch, 1, NULL, 0, &z); }
  return n == 1 && (ev.flags & EV_EOF);
}
// (efd_lock held) over
static void efd_free(int i) {
  if (efds[i].shared && dkl_efd_share) dkl_efd_share->release(efds[i].shared - 1);
  efds[i].shared = 0;
  if (efds[i].timer) { dispatch_source_cancel(efds[i].timer); dispatch_release(efds[i].timer); efds[i].timer = NULL; }
  close(efds[i].wfd); efds[i].wfd = -1; efds[i].rfd = -1; efds[i].refs = 0;
}
void efd_adopt(int h) {
  struct stat st;
  if (h < 0 || h >= EFD_ALIASES || fstat(h, &st) || !S_ISFIFO(st.st_mode)) return;
  pthread_mutex_lock(&efd_lock);
  int mine = 0;
  for (int i = 0; i < nefd && !mine; i++) mine = efds[i].wfd >= 0 && efds[i].ino == st.st_ino;
  // another engine's eventfd (its counter shared as it was sent): read here by its slot
  int slot = !mine && dkl_efd_share ? dkl_efd_share->find(st.st_ino) : -1;
  if (slot >= 0 && remote_of(h) < 0 && nremote < MAXREMOTE) { remote[nremote].h = h; remote[nremote++].slot = slot; }
  for (int i = 0; i < nefd; i++) {
    if (efds[i].wfd < 0 || efds[i].rfd == h || efds[i].ino != st.st_ino) continue;
    efds[i].refs++;
    if (efds[i].rfd < 0) efds[i].rfd = h;  // (none of its fds here: this one is its read end)
    __atomic_store_n(&alias[h], i + 1, __ATOMIC_RELEASE);
    break;
  }
  pthread_mutex_unlock(&efd_lock);
}
// h about to be closed (sys_close): no longer one of its entry's fds; that entry (-1: none), for
// efd_after_close once h is closed
int efd_closing(int h) {
  pthread_mutex_lock(&efd_lock);
  int rk = remote_of(h);
  if (rk >= 0) remote[rk] = remote[--nremote];
  int i = efd_index(h);
  if (i >= 0) {
    if (h < EFD_ALIASES) __atomic_store_n(&alias[h], 0, __ATOMIC_RELEASE);
    if (efds[i].rfd == h) {  // another of its fds is its read end from now on (drained), if one is here
      efds[i].rfd = -1;
      // (its last fd here: none other to look for)
      for (int k = 0; efds[i].refs > 1 && k < EFD_ALIASES; k++) if (__atomic_load_n(&alias[k], __ATOMIC_RELAXED) == i + 1) { efds[i].rfd = k; break; }
    }
    efds[i].refs--;
  }
  pthread_mutex_unlock(&efd_lock);
  return i;
}
// entry i's fd closed: none of its fds here, and no reader of its pipe anywhere, it is over
void efd_after_close(int i) {
  if (i < 0) return;
  pthread_mutex_lock(&efd_lock);
  if (efds[i].wfd >= 0 && !efds[i].refs && readers_gone(efds[i].wfd)) efd_free(i);
  pthread_mutex_unlock(&efd_lock);
}

// ---- an eventfd shared with another engine: its counter (and sem, nonblock) in the shared table, changed
// under its lock, which also holds while a reader drains the pipe (a writer's byte is never drained with a
// count it came with still there)
// (efd_lock held) entry i sent to another process: shared from now on, if a peer engine can take it
static void efd_share_locked(int i) {
  if (!dkl_efd_share || efds[i].shared || efds[i].wfd < 0) return;
  int slot = dkl_efd_share->export(efds[i].ino, efds[i].count, efds[i].sem, efds[i].nonblock);
  if (slot < 0) return;
  efds[i].shared = slot + 1;
  efds[i].count = 0;
}
void efd_sending(const int *h, int n) {
  if (!dkl_efd_share || !nefd) return;
  pthread_mutex_lock(&efd_lock);
  for (int k = 0; k < n; k++) {
    // (by its pipe: what is sent may be a duplicate of the entry's fd, vm/'s for the call)
    struct stat st;
    if (fstat(h[k], &st) || !S_ISFIFO(st.st_mode)) continue;
    for (int i = 0; i < nefd; i++) if (efds[i].wfd >= 0 && efds[i].ino == st.st_ino) { efd_share_locked(i); break; }
  }
  pthread_mutex_unlock(&efd_lock);
}
// v added to a shared counter (slot), its readiness byte written by wfd (this engine's), or asked of its engine
static void shared_add(int slot, uint64_t v, int wfd) {
  dkl_efd_share->lock();
  *dkl_efd_share->count(slot) += v;
  char b = 1;
  if (v && wfd >= 0) write(wfd, &b, 1);
  dkl_efd_share->unlock();
  if (v && wfd < 0) dkl_efd_share->poke(slot);
}
// a read of a shared counter (slot) by fd: 8, or -EAGAIN for none there (waited for unless nonblocking)
static int64_t shared_read(int slot, int fd, void *buf) {
  for (;;) {
    dkl_efd_share->lock();
    uint64_t *c = dkl_efd_share->count(slot);
    int fl = *dkl_efd_share->flags(slot);
    if (*c) {
      uint64_t v = (fl & 1) ? 1 : *c;
      *c -= v;
      char drain[256];
      if (!*c) while (read(fd, drain, sizeof drain) > 0) {}
      dkl_efd_share->unlock();
      memcpy(buf, &v, 8);
      return 8;
    }
    dkl_efd_share->unlock();
    if (fl & 2) return -11;
    struct pollfd pf = {fd, POLLIN, 0};
    int r = poll(&pf, 1, -1);
    if (r < 0 && errno == EINTR) return -4;
    if (r > 0 && (pf.revents & POLLHUP) && !(pf.revents & POLLIN)) usleep(10000);  // (its engine gone: no byte comes; the count looked at again)
  }
}
// the engine whose eventfd a shared slot is: its readiness byte written (another engine added to it)
void efd_poked(int slot) {
  pthread_mutex_lock(&efd_lock);
  for (int i = 0; i < nefd; i++)
    if (efds[i].wfd >= 0 && efds[i].shared == slot + 1) { char b = 1; write(efds[i].wfd, &b, 1); break; }
  pthread_mutex_unlock(&efd_lock);
}
// another engine's eventfd (h one of its read ends here): -1 if not one
int efd_remote_slot(int h) {
  pthread_mutex_lock(&efd_lock);
  int k = remote_of(h), slot = k >= 0 ? remote[k].slot : -1;
  pthread_mutex_unlock(&efd_lock);
  return slot;
}
int64_t efd_remote_read(int slot, int fd, void *buf, size_t n) { return n < 8 ? -22 : shared_read(slot, fd, buf); }
int64_t efd_remote_write(int slot, const void *buf, size_t n) {
  if (n < 8) return -22;
  uint64_t v; memcpy(&v, buf, 8);
  if (v == ~0ull) return -22;
  shared_add(slot, v, -1);
  return 8;
}

int64_t do_eventfd(unsigned init, int flags) {
  int p[2];
  // those kept with no fd here whose pipe no reader has any more (the one sent dropped unread): over, their
  // write ends closed, before a pipe is asked for
  pthread_mutex_lock(&efd_lock);
  for (int k = 0; k < nefd; k++) if (efds[k].wfd >= 0 && !efds[k].refs && readers_gone(efds[k].wfd)) efd_free(k);
  pthread_mutex_unlock(&efd_lock);
  if (pipe(p) < 0) return R(-1);
  fcntl(p[0], F_SETFL, O_NONBLOCK); fcntl(p[1], F_SETFL, O_NONBLOCK);
  fcntl(p[1], F_SETFD, FD_CLOEXEC);
  if (flags & 02000000) fcntl(p[0], F_SETFD, FD_CLOEXEC);
  pthread_mutex_lock(&efd_lock);
  int i = -1;
  for (int k = 0; k < nefd; k++) if (efds[k].wfd < 0) { i = k; break; }
  // none free: EMFILE (one held in flight is not taken: its message may yet be read)
  if (i < 0) { if (nefd == MAXEFD) { pthread_mutex_unlock(&efd_lock); close(p[0]); close(p[1]); return -24; } i = nefd++; }
  efds[i].timer = NULL;
  if (p[0] < EFD_ALIASES) __atomic_store_n(&alias[p[0]], i + 1, __ATOMIC_RELEASE);
  efds[i].rfd = p[0]; efds[i].wfd = p[1]; efds[i].sem = flags & 1; efds[i].nonblock = (flags & 04000) != 0; efds[i].count = init;
  struct stat st;
  efds[i].refs = 1; efds[i].ino = fstat(p[0], &st) ? 0 : st.st_ino;
  if (init) { char b = 1; write(p[1], &b, 1); }
  pthread_mutex_unlock(&efd_lock);
  return p[0];
}
int64_t eventfd_write(int i, const void *buf, size_t n) {
  if (n < 8) return -22;
  uint64_t v; memcpy(&v, buf, 8);
  if (v == ~0ull) return -22;
  pthread_mutex_lock(&efd_lock);
  if (efds[i].timer) { pthread_mutex_unlock(&efd_lock); return -22; }  // a timerfd is not written to
  if (efds[i].shared) { int s = efds[i].shared - 1, w = efds[i].wfd; pthread_mutex_unlock(&efd_lock); shared_add(s, v, w); return 8; }
  efds[i].count += v;
  char b = 1;
  if (v) write(efds[i].wfd, &b, 1);
  pthread_mutex_unlock(&efd_lock);
  return 8;
}
int64_t eventfd_read(int i, void *buf, size_t n) { return eventfd_read_on(i, efds[i].rfd, buf, n); }
// read by fd (the one the call holds: waited on, whatever happens to the entry's other fds meanwhile)
int64_t eventfd_read_on(int i, int fd, void *buf, size_t n) {
  if (n < 8) return -22;
  for (;;) {
    pthread_mutex_lock(&efd_lock);
    if (efds[i].shared) { int s = efds[i].shared - 1; pthread_mutex_unlock(&efd_lock); return shared_read(s, fd, buf); }
    if (efds[i].count) {
      uint64_t v = efds[i].sem ? 1 : efds[i].count;
      efds[i].count -= v;
      char drain[256];
      if (!efds[i].count) while (read(fd, drain, sizeof drain) > 0) {}
      pthread_mutex_unlock(&efd_lock);
      memcpy(buf, &v, 8);
      return 8;
    }
    int nb = efds[i].nonblock;
    pthread_mutex_unlock(&efd_lock);
    if (nb) return -11;
    struct pollfd pf = {fd, POLLIN, 0};
    if (poll(&pf, 1, -1) < 0 && errno == EINTR) return -4;
  }
}

static uint64_t clock_ns(int clock) {
  struct timespec ts;
  clock_gettime(clock == 0 || clock == 8 ? CLOCK_REALTIME : CLOCK_MONOTONIC, &ts);  // REALTIME(_ALARM); the rest monotonic
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
int64_t do_timerfd_create(int clock, int flags) {
  if (clock != 0 && clock != 1 && clock != 7 && clock != 8 && clock != 9) return -22;  // REALTIME, MONOTONIC, BOOTTIME and the alarms
  if (flags & ~(04000 | 02000000)) return -22;
  int64_t fd = do_eventfd(0, flags & (04000 | 02000000));
  if (fd < 0) return fd;
  pthread_mutex_lock(&efd_lock);
  int i = efd_index((int)fd);
  efds[i].clock = clock; efds[i].next_ns = efds[i].interval_ns = 0;
  efds[i].timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));
  int k = i;  // (its entry, while its timer is this one: its fds may change, SCM_RIGHTS bringing others back)
  dispatch_source_t self_timer = efds[i].timer;
  dispatch_source_set_event_handler(efds[i].timer, ^{
    pthread_mutex_lock(&efd_lock);
    if (efds[k].wfd >= 0 && efds[k].timer == self_timer && efds[k].next_ns) {
      // every period that has passed counts, however many dispatch folded into this one call
      uint64_t now = clock_ns(efds[k].clock), n = 1;
      if (efds[k].interval_ns) {
        if (now > efds[k].next_ns) n += (now - efds[k].next_ns) / efds[k].interval_ns;
        efds[k].next_ns += n * efds[k].interval_ns;
      } else {
        efds[k].next_ns = 0;
        dispatch_source_set_timer(efds[k].timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
      }
      if (efds[k].shared) {  // (its counter shared: there, under its lock)
        dkl_efd_share->lock();
        *dkl_efd_share->count(efds[k].shared - 1) += n;
        char b = 1;
        write(efds[k].wfd, &b, 1);
        dkl_efd_share->unlock();
      } else {
        efds[k].count += n;
        char b = 1;
        write(efds[k].wfd, &b, 1);
      }
    }
    pthread_mutex_unlock(&efd_lock);
  });
  dispatch_source_set_timer(efds[i].timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
  dispatch_resume(efds[i].timer);
  pthread_mutex_unlock(&efd_lock);
  return fd;
}
// itimerspec: interval {sec, nsec}, value {sec, nsec}
static void its_put(int64_t *o, uint64_t interval, uint64_t remaining) {
  o[0] = (int64_t)(interval / 1000000000ull); o[1] = (int64_t)(interval % 1000000000ull);
  o[2] = (int64_t)(remaining / 1000000000ull); o[3] = (int64_t)(remaining % 1000000000ull);
}
int64_t do_timerfd_settime(int fd, int flags, const int64_t *nvp, int64_t *old) {
  int64_t nv[4];
  memcpy(nv, nvp, sizeof nv);  // read before old is written: they may be the same structure
  pthread_mutex_lock(&efd_lock);
  int i = efd_index(fd);
  if (i < 0 || !efds[i].timer) { pthread_mutex_unlock(&efd_lock); return -22; }
  uint64_t now = clock_ns(efds[i].clock);
  if (old) its_put(old, efds[i].interval_ns, efds[i].next_ns > now ? efds[i].next_ns - now : efds[i].next_ns ? 1 : 0);
  if (nv[1] < 0 || nv[1] >= 1000000000 || nv[3] < 0 || nv[3] >= 1000000000 || nv[0] < 0 || nv[2] < 0) { pthread_mutex_unlock(&efd_lock); return -22; }
  uint64_t value = (uint64_t)nv[2] * 1000000000ull + (uint64_t)nv[3], interval = (uint64_t)nv[0] * 1000000000ull + (uint64_t)nv[1];
  efds[i].interval_ns = interval;
  if (!value) {
    efds[i].next_ns = 0;
    dispatch_source_set_timer(efds[i].timer, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, 0);
  } else {
    uint64_t next = flags & 1 ? value : now + value;  // TFD_TIMER_ABSTIME: the deadline as given
    efds[i].count = 0;
    if (next <= now && interval) {  // a periodic one whose start is past: the periods since count, its cadence kept
      uint64_t n = (now - next) / interval + 1;
      efds[i].count = n;
      next += n * interval;
    }
    uint64_t delay = next > now ? next - now : 0;
    efds[i].next_ns = next;
    dispatch_time_t start = dispatch_time(DISPATCH_TIME_NOW, (int64_t)delay);
    if ((flags & 1) && (efds[i].clock == 0 || efds[i].clock == 8)) {  // an absolute wall-clock deadline follows the wall clock
      struct timespec ts = {(time_t)(next / 1000000000ull), (long)(next % 1000000000ull)};
      start = dispatch_walltime(&ts, 0);
    }
    dispatch_source_set_timer(efds[i].timer, start, interval ? interval : DISPATCH_TIME_FOREVER, 0);
  }
  // a re-armed timer starts from the expirations counted above (none, unless its periods already ran)
  if (!value) efds[i].count = 0;
  char drain[256];
  while (read(efds[i].rfd, drain, sizeof drain) > 0) {}
  if (efds[i].count) { char b = 1; write(efds[i].wfd, &b, 1); }
  pthread_mutex_unlock(&efd_lock);
  return 0;
}
int64_t do_timerfd_gettime(int fd, int64_t *cur) {
  pthread_mutex_lock(&efd_lock);
  int i = efd_index(fd);
  if (i < 0 || !efds[i].timer) { pthread_mutex_unlock(&efd_lock); return -22; }
  uint64_t now = clock_ns(efds[i].clock);
  its_put(cur, efds[i].interval_ns, efds[i].next_ns > now ? efds[i].next_ns - now : efds[i].next_ns ? 1 : 0);
  pthread_mutex_unlock(&efd_lock);
  return 0;
}

int64_t do_epoll_ctl(int ep, int op, int fd, struct lepoll_event *ev) {
  struct kevent k[2];
  int n = 0;
  if (op == 2) {  // DEL
    EV_SET(&k[0], fd, EVFILT_READ, EV_DELETE, 0, 0, 0);
    EV_SET(&k[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, 0);
    kevent(ep, &k[0], 1, NULL, 0, NULL);
    kevent(ep, &k[1], 1, NULL, 0, NULL);
    return 0;
  }
  // what Linux cannot watch, it refuses (EPERM): a regular file or a directory (an image's too), a device
  // without a poll of its own (/dev/null; the Mac's kqueue says EINVAL); a program falls back to poll
  // for it then, as Erlang does for a container's stdin
  struct stat st;
  if (vfd_is(fd)) return -1;
  if (!fstat(fd, &st) && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return -1;
  int chr = !fstat(fd, &st) && S_ISCHR(st.st_mode);
  uint32_t e = ev->events;
  unsigned short extra = ((e & EPOLLET) ? EV_CLEAR : 0) | ((e & EPOLLONESHOT) ? EV_ONESHOT : 0);
  void *ud = (void *)ev->data;
  struct kevent m[4], got[4];
  int nm = 0;
  if (op == 3) {  // MOD: both go, and what is wanted is added afresh (EV_ADD on a knote that exists keeps its
    // old EV_CLEAR and EV_ONESHOT, so EPOLLET and EPOLLONESHOT would not change); in one call, so that
    // a wait on another thread has the shortest window in which the fd is not registered
    EV_SET(&m[nm++], fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, 0);
    EV_SET(&m[nm++], fd, EVFILT_WRITE, EV_DELETE | EV_RECEIPT, 0, 0, 0);
  }
  if (e & (EPOLLIN | EPOLLPRI | EPOLLRDHUP)) EV_SET(&k[n++], fd, EVFILT_READ, EV_ADD | EV_ENABLE | EV_RECEIPT | extra, 0, 0, ud);
  if (e & EPOLLOUT) EV_SET(&k[n++], fd, EVFILT_WRITE, EV_ADD | EV_ENABLE | EV_RECEIPT | extra, 0, 0, ud);
  for (int i = 0; i < n; i++) m[nm++] = k[i];
  if (!nm) return 0;
  // EV_RECEIPT: every change answers in got (a delete of nothing too) rather than stopping the rest
  int r = kevent(ep, m, nm, got, nm, NULL);
  if (r < 0) return R(-1);
  for (int i = 0; i < r; i++)
    if ((got[i].flags & EV_ERROR) && got[i].data && !(got[i].flags & EV_DELETE)) return chr && got[i].data == EINVAL ? -1 : -lerr((int)got[i].data);
  return 0;
}

int64_t do_epoll_wait(int ep, struct lepoll_event *out, int max, int ms) {
  struct kevent k[256];
  if (max > 256) max = 256;
  struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
  int n = kevent(ep, NULL, 0, k, max, ms < 0 ? NULL : &ts);
  if (n < 0) return R(-1);
  int m = 0;
  for (int i = 0; i < n; i++) {
    uint32_t ev = 0;
    if (k[i].flags & EV_ERROR) { ev = EPOLLERR; }
    else if (k[i].filter == EVFILT_READ) { ev = EPOLLIN; if (k[i].flags & EV_EOF) ev |= EPOLLHUP | EPOLLRDHUP; }
    else if (k[i].filter == EVFILT_WRITE) { ev = EPOLLOUT; if (k[i].flags & EV_EOF) ev |= EPOLLHUP | EPOLLERR; }
    int j;
    for (j = 0; j < m; j++) if (out[j].data == (uint64_t)k[i].udata && out[j].pad == (uint32_t)k[i].ident) break;
    if (j == m) { out[m].events = 0; out[m].data = (uint64_t)k[i].udata; out[m].pad = (uint32_t)k[i].ident; m++; }
    out[j].events |= ev;
  }
  for (int j = 0; j < m; j++) out[j].pad = 0;
  return m;
}

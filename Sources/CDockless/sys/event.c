// eventfd (a pipe and a counter), timerfd (an eventfd a dispatch timer counts on) and epoll on kqueue.
#include "sys.h"
#include <libproc.h>

static uint64_t clock_ns(int clock);
static void its_put(int64_t *o, uint64_t interval, uint64_t remaining);

struct efds_entry efds[MAXEFD] = {0};
int nefd = 0;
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
  if (efds[i].timer) { dispatch_source_cancel(efds[i].timer); dispatch_release(efds[i].timer); efds[i].timer = NULL; }
  close(efds[i].wfd); efds[i].wfd = -1; efds[i].rfd = -1; efds[i].refs = 0;
}
void efd_adopt(int h) {
  struct stat st;
  if (h < 0 || h >= EFD_ALIASES || fstat(h, &st) || !S_ISFIFO(st.st_mode)) return;
  pthread_mutex_lock(&efd_lock);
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

// The read end represents a guest file. The caller owns both ends on success.
// As for eventfd, setting close-on-exec is best effort.
int sys_pipe_obj(int fds[2], int flags, struct stat *st) {
  if (pipe(fds)) return -lerr(errno);
  if ((st && fstat(fds[0], st)) || ((flags & 04000) && fcntl(fds[0], F_SETFL, O_NONBLOCK))) {
    int e = lerr(errno);
    close(fds[0]); close(fds[1]);
    return -e;
  }
  if (flags & 02000000) fcntl(fds[0], F_SETFD, FD_CLOEXEC);
  fcntl(fds[1], F_SETFD, FD_CLOEXEC);
  return 0;
}

int64_t do_eventfd(unsigned init, int flags) {
  int p[2];
  // those kept with no fd here whose pipe no reader has any more (the one sent dropped unread): over, their
  // write ends closed, before a pipe is asked for
  pthread_mutex_lock(&efd_lock);
  for (int k = 0; k < nefd; k++) if (efds[k].wfd >= 0 && !efds[k].refs && readers_gone(efds[k].wfd)) efd_free(k);
  pthread_mutex_unlock(&efd_lock);
  int e = sys_pipe_obj(p, flags & 02000000, NULL);
  if (e) return e;
  // Both ends are always nonblocking here. The counter implements guest blocking.
  fcntl(p[0], F_SETFL, O_NONBLOCK); fcntl(p[1], F_SETFL, O_NONBLOCK);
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
// whether a write of the 8 bytes at guest address va to h, an eventfd's or a timerfd's, would wait: the counter has no
// room for it (its host fd is a pipe's read end, which the Mac says nothing of); -1: h is neither
int efd_write_waits(int h, uint64_t va) {
  int i = nefd ? efd_index(h) : -1;
  uint64_t v;
  if (i < 0) return -1;
  if (copy_from_guest(va, &v, sizeof v)) return 0;
  pthread_mutex_lock(&efd_lock);
  int r = !efds[i].timer && !efds[i].nonblock && v != ~0ull && efds[i].count > ~0ull - 1 - v;
  pthread_mutex_unlock(&efd_lock);
  return r;
}
int64_t eventfd_write(int i, const void *buf, size_t n) {
  if (n < 8) return -22;
  uint64_t v; memcpy(&v, buf, 8);
  if (v == ~0ull) return -22;
  pthread_mutex_lock(&efd_lock);
  if (efds[i].timer) { pthread_mutex_unlock(&efd_lock); return -22; }  // a timerfd is not written to
  // the counter at most 2^64 - 2: a write past it waits for a read, or EAGAIN when nonblocking, as Linux's
  while (efds[i].count > ~0ull - 1 - v) {
    int nb = efds[i].nonblock;
    pthread_mutex_unlock(&efd_lock);
    if (nb) return -11;
    dkl_wait_now();  // (another writer took the room efd_write_waits saw)
    struct timespec ms = {0, 1000000};
    if (nanosleep(&ms, NULL) < 0 && errno == EINTR) return -4;  // (a signal the VM sends to end the wait)
    pthread_mutex_lock(&efd_lock);
    if (efds[i].wfd < 0) { pthread_mutex_unlock(&efd_lock); return -9; }
  }
  efds[i].count += v;
  char b = 1;
  if (v) write(efds[i].wfd, &b, 1);
  pthread_mutex_unlock(&efd_lock);
  return 8;
}
// F_GETFL and F_SETFL on an eventfd or timerfd: O_RDWR, and O_NONBLOCK as the guest set it (the pipe under it
// is always nonblocking here); -1 when fd is none
int efd_flags(int fd, int set, int nonblock) {
  if (!nefd) return -1;
  pthread_mutex_lock(&efd_lock);
  int i = efd_index(fd), r = -1;
  if (i >= 0) {
    if (set) efds[i].nonblock = nonblock;
    r = 2 | (efds[i].nonblock ? 04000 : 0);
  }
  pthread_mutex_unlock(&efd_lock);
  return r;
}
int64_t eventfd_read(int i, void *buf, size_t n) { return eventfd_read_on(i, efds[i].rfd, buf, n); }
// read by fd (the one the call holds: waited on, whatever happens to the entry's other fds meanwhile)
int64_t eventfd_read_on(int i, int fd, void *buf, size_t n) {
  if (n < 8) return -22;
  for (;;) {
    pthread_mutex_lock(&efd_lock);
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
// an eventfd's counter up by one, as Linux's eventfd_signal (AIO's IOCB_FLAG_RESFD): h one of its host fds
int efd_is(int h) {
  pthread_mutex_lock(&efd_lock);
  int i = efd_index(h), r = i >= 0 && !efds[i].timer;
  pthread_mutex_unlock(&efd_lock);
  return r;
}
void efd_signal(int h) {
  pthread_mutex_lock(&efd_lock);
  int i = efd_index(h);
  if (i >= 0 && efds[i].wfd >= 0 && !efds[i].timer && efds[i].count < UINT64_MAX - 1) {
    efds[i].count++;
    char b = 1;
    write(efds[i].wfd, &b, 1);
  }
  pthread_mutex_unlock(&efd_lock);
}
int64_t do_timerfd_create(int clock, int flags) {
  if (clock != 0 && clock != 1 && clock != 7 && clock != 8 && clock != 9) return -22;  // REALTIME, MONOTONIC, BOOTTIME and the alarms
  if (flags & ~(04000 | 02000000)) return -22;
  int64_t fd = do_eventfd(0, flags & (04000 | 02000000));
  if (fd < 0) return fd;
  pthread_mutex_lock(&efd_lock);
  int i = efd_index((int)fd);
  efds[i].clock = clock; efds[i].next_ns = efds[i].interval_ns = 0;
  efds[i].timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, DISPATCH_TIMER_STRICT, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0));  // (no leeway: on time)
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
      efds[k].count += n;
      char b = 1;
      write(efds[k].wfd, &b, 1);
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
  // flags beyond TFD_TIMER_ABSTIME and TFD_TIMER_CANCEL_ON_SET, or a setting out of range: EINVAL, before the fd is looked at (Linux's)
  if ((flags & ~3) || nv[1] < 0 || nv[1] >= 1000000000 || nv[3] < 0 || nv[3] >= 1000000000 || nv[0] < 0 || nv[2] < 0) return -22;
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

// What each epoll instance watches, by host fd numbers, as Linux keeps its interest list: for EEXIST, and
// for the nesting of epoll instances in one another (ELOOP). A kqueue has no list to ask. An fd closed goes
// from it as from the kqueue (fd_closed); one closed some other way leaves an entry that no longer matches:
// the instance's serial (epoll_create1's) or the watched file's identity, and is dropped when looked at.
// One added through a dup of the instance is kept under the number it came through.
struct epreg {
  int ep, fd;
  uint32_t ser;
  dev_t dev;
  ino_t ino;
  void *ud, *tag;  // guest data and the knote's identity across a concurrent MOD
  uint64_t reader; // an anonymous pipe's reading end, shared by either end
  uint32_t events;
  int owed;
  int64_t unread;
  int missed, fired;
  int fifo, fifo_hup;  // a private named FIFO whose Darwin knote cannot see its writer close
};
static uintptr_t next_tag;
// A token for registrations with delivery state. Ordinary guest data passes
// straight through, except values in the token range, which get a token too.
#define EPOLL_TAG (1ull << 63)
static void *event_tag(void *data, int track) {
  if (!track && !((uintptr_t)data & EPOLL_TAG)) return data;
  return (void *)(EPOLL_TAG | __atomic_add_fetch(&next_tag, 1, __ATOMIC_RELAXED));
}
static struct epreg *regs;
static int nregs, capregs, pipe_edges, fifo_watches;
static pthread_mutex_t regs_lock = PTHREAD_MUTEX_INITIALIZER;
#define KQ_SERIALS 65536
static uint32_t kq_ser[KQ_SERIALS], kq_next;
void epoll_created(int ep) {
  pthread_mutex_lock(&regs_lock);
  if (ep >= 0 && ep < KQ_SERIALS) kq_ser[ep] = ++kq_next;
  pthread_mutex_unlock(&regs_lock);
}
static uint32_t ser_of(int ep) { return ep >= 0 && ep < KQ_SERIALS ? kq_ser[ep] : 0; }
static int reg_live(const struct epreg *r) {
  struct stat st;
  return r->ser == ser_of(r->ep) && !fstat(r->fd, &st) && st.st_dev == r->dev && st.st_ino == r->ino;
}
// Darwin's named FIFO reports neither POLLHUP nor EV_EOF when its last writer
// closes. For a container-private FIFO, all its writer descriptors are here.
static int private_fifo_reader(int fd, const struct stat *st) {
  if (!S_ISFIFO(st->st_mode) || pipe_reader_key(fd) || not_a_pipe(fd)) return 0;
  int fl = fcntl(fd, F_GETFL);
  char path[PATH_MAX];
  return fl >= 0 && (fl & O_ACCMODE) != O_WRONLY && fcntl(fd, F_GETPATH, path) >= 0 &&
         sys_host_ours(path) && !in_host_mount(path, fd) && !ov_tree_of_host(path, NULL);
}
static int fifo_has_writer(dev_t dev, ino_t ino) {
  int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
  if (n <= 0) return 1;
  int cap = n + 64 * (int)sizeof(struct proc_fdinfo);
  struct proc_fdinfo *fds = malloc((size_t)cap);
  if (!fds) return 1;
  n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, cap);
  int writer = n <= 0 || n >= cap;
  for (int i = 0; !writer && i < n / (int)sizeof *fds; i++) {
    if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE && fds[i].proc_fdtype != PROX_FDTYPE_PIPE) continue;
    int fd = fds[i].proc_fd;
    struct stat st;
    if (fstat(fd, &st) || st.st_dev != dev || st.st_ino != ino || !S_ISFIFO(st.st_mode)) continue;
    int fl = fcntl(fd, F_GETFL);
    writer = fl >= 0 && (fl & O_ACCMODE) != O_RDONLY;
  }
  free(fds);
  return writer;
}
// regs_lock held. Queue a normal epoll user event backed by a kqueue user knote.
// A level-triggered interest is requeued when delivered; oneshot and edge are not.
static void fifo_hup_event(struct epreg *g) {
  struct kevent k;
  EV_SET(&k, g->fd, EVFILT_USER, EV_ADD | EV_ONESHOT, NOTE_TRIGGER, 0, g->tag);
  kevent(g->ep, &k, 1, NULL, 0, NULL);
}
int epoll_host_close(int fd) {
  struct stat st;
  int flags, writer = __atomic_load_n(&fifo_watches, __ATOMIC_RELAXED) && !fstat(fd, &st) && S_ISFIFO(st.st_mode) &&
      !pipe_reader_key(fd) && (flags = fcntl(fd, F_GETFL)) >= 0 && (flags & O_ACCMODE) != O_RDONLY;
  int r = close(fd), saved = errno;
  if (!r && writer) {
    pthread_mutex_lock(&regs_lock);
    for (int i = 0, checked = 0, remaining = 1; i < nregs; i++) {
      struct epreg *g = &regs[i];
      if (!g->fifo || g->fired || g->dev != st.st_dev || g->ino != st.st_ino || !reg_live(g)) continue;
      if (!checked) { checked = 1; remaining = fifo_has_writer(st.st_dev, st.st_ino); }
      if (!remaining) { g->fifo_hup = 1; fifo_hup_event(g); }
    }
    pthread_mutex_unlock(&regs_lock);
  }
  errno = saved;
  return r;
}

static void reg_remove(int i) {
  if (regs[i].fifo) {
    struct kevent k;
    EV_SET(&k, regs[i].fd, EVFILT_USER, EV_DELETE, 0, 0, NULL);
    if (regs[i].ser == ser_of(regs[i].ep)) kevent(regs[i].ep, &k, 1, NULL, 0, NULL);
    __atomic_sub_fetch(&fifo_watches, 1, __ATOMIC_RELAXED);
  }
  if (regs[i].unread >= 0) __atomic_sub_fetch(&pipe_edges, 1, __ATOMIC_RELAXED);
  regs[i] = regs[--nregs];
}
static void reg_sweep(void) {  // (regs_lock held)
  for (int i = 0; i < nregs;) if (!reg_live(&regs[i])) reg_remove(i); else i++;
}
static int reg_find(int ep, int fd) {
  for (int i = 0; i < nregs; i++)
    if (regs[i].ep == ep && regs[i].fd == fd) {
      if (reg_live(&regs[i])) return i;
      reg_remove(i);
      return -1;
    }
  return -1;
}
static void reg_set(int ep, int fd, int on, void *ud, void *tag, uint32_t events, int pipe_edge, int fifo) {
  int i = reg_find(ep, fd), hup = i >= 0 && regs[i].fifo_hup;
  if (i >= 0) reg_remove(i);
  if (!on) return;
  struct stat st;
  if (fstat(fd, &st)) return;
  if (nregs == capregs) {
    int c = capregs ? capregs * 2 : 64;
    struct epreg *n = realloc(regs, (size_t)c * sizeof *n);
    if (!n) return;
    regs = n; capregs = c;
  }
  uint64_t reader = S_ISFIFO(st.st_mode) ? pipe_reader_key(fd) : 0;
  struct epreg *g = &regs[nregs++];
  *g = (struct epreg){ep, fd, ser_of(ep), st.st_dev, st.st_ino, ud, tag, reader, events, 1, pipe_edge ? 0 : -1, 0, 0, fifo, fifo && hup};
  if (fifo) {
    __atomic_add_fetch(&fifo_watches, 1, __ATOMIC_RELAXED);
    if (hup && !fifo_has_writer(g->dev, g->ino)) fifo_hup_event(g);
  }
  if (pipe_edge) __atomic_add_fetch(&pipe_edges, 1, __ATOMIC_RELAXED);
}

// EV_CLEAR tells of a partial read too. Keep the bytes already reported to
// each edge-triggered reader, subtracting what any reader of the pipe took.
// A write replacing even a single byte then gives another edge.
void epoll_pipe_read(int fd, size_t n) {
  if (!__atomic_load_n(&pipe_edges, __ATOMIC_RELAXED)) return;
  struct stat st;
  if (fstat(fd, &st) || !S_ISFIFO(st.st_mode)) return;
  pthread_mutex_lock(&regs_lock);
  for (int i = 0; i < nregs; i++) {
    struct epreg *g = &regs[i];
    if (g->unread <= 0 || g->dev != st.st_dev || g->ino != st.st_ino) continue;
    g->unread = (uint64_t)g->unread > n ? g->unread - (int64_t)n : 0;
    if (g->missed && !g->fired) {
      // A write may have replaced the bytes before the read was accounted
      // for, and a waiter discarded its edge. Ask the filter to look again.
      int avail = pipe_bytes(fd, 0);
      if (avail > g->unread) {
        struct kevent k;
        EV_SET(&k, g->fd, EVFILT_READ, EV_ENABLE, 0, 0, g->tag);
        kevent(g->ep, &k, 1, NULL, 0, NULL);
        g->owed = 1;
      }
      if (avail > g->unread || !g->unread) g->missed = 0;
    }
  }
  pthread_mutex_unlock(&regs_lock);
}

// regs_lock held. Share the decision between native and buffered readiness.
static int pipe_edge_locked(struct epreg *g) {
  if (g->unread < 0) return 1;
  int avail = pipe_bytes(g->fd, 0);
  if (avail < 0) return 1;
  if (avail <= g->unread) { g->missed = 1; return 0; }
  g->missed = 0;
  if (g->events & EPOLLET) g->unread = avail;
  if (g->events & EPOLLEXCLUSIVE)
    for (int j = 0; j < nregs; j++) {
      struct epreg *other = &regs[j];
      if (other != g && (other->events & EPOLLEXCLUSIVE) && other->unread >= 0 && other->dev == g->dev && other->ino == g->ino)
        other->unread = avail;
    }
  return 1;
}
// EV_DISPATCH disables a filter. EPOLLONESHOT consumes the whole interest,
// including a second ready direction that did not fit in the kevent array.
// A synthetic pipe event (filter zero) has disabled neither one yet.
static void fire_once(struct epreg *g, int filter, uint32_t *events) {
  g->fired = 1;
  int rd = g->events & (EPOLLIN | EPOLLPRI | EPOLLRDHUP), wr = g->events & EPOLLOUT;
  if (rd && wr) {
    struct pollfd p = {g->fd, POLLIN | POLLOUT, 0};
    if (poll(&p, 1, 0) > 0) {
      if ((p.revents & POLLIN) && (rd & EPOLLIN)) *events |= EPOLLIN;
      if ((p.revents & POLLOUT) && (!npcaps || pipe_writable(g->fd))) *events |= EPOLLOUT;
    }
  }
  struct kevent off[2], got[2];
  int n = 0;
  if (rd && filter != EVFILT_READ) EV_SET(&off[n++], g->fd, EVFILT_READ, EV_DISABLE | EV_RECEIPT, 0, 0, g->tag);
  if (wr && filter != EVFILT_WRITE) EV_SET(&off[n++], g->fd, EVFILT_WRITE, EV_DISABLE | EV_RECEIPT, 0, 0, g->tag);
  if (n) kevent(g->ep, off, n, got, n, NULL);
}

// regs_lock held. An alias of the epoll instance can have another host fd.
// A knote taken before MOD must not consume the new registration's edge or arm.
static int event_reg(int ep, const struct kevent *k) {
  int i = reg_find(ep, (int)k->ident);
  if (i >= 0) return regs[i].tag == k->udata ? i : -1;
  for (int j = 0; j < nregs; j++)
    if (regs[j].tag == k->udata && regs[j].fd == (int)k->ident && reg_live(&regs[j])) return j;
  return -1;
}
static int give_event(int ep, const struct kevent *k, void **ud, uint32_t *events) {
  if (!((uintptr_t)k->udata & EPOLL_TAG)) return 1;
  pthread_mutex_lock(&regs_lock);
  int i = event_reg(ep, k);
  int give = i >= 0 && !regs[i].fired;
  if (give && k->filter == EVFILT_USER) {
    struct epreg *g = &regs[i];
    if (!g->fifo || !g->fifo_hup || fifo_has_writer(g->dev, g->ino)) { g->fifo_hup = 0; give = 0; }
    else {
      *events = EPOLLHUP | ((g->events & EPOLLIN) && pipe_bytes(g->fd, 0) > 0 ? EPOLLIN : 0);
      if (!(g->events & (EPOLLET | EPOLLONESHOT))) fifo_hup_event(g);
    }
  }
  if (give && k->filter == EVFILT_READ && !(k->flags & (EV_EOF | EV_ERROR))) give = pipe_edge_locked(&regs[i]);
  if (give) {
    if (regs[i].events & EPOLLONESHOT) fire_once(&regs[i], k->filter, events);
    *ud = regs[i].ud;
  }
  pthread_mutex_unlock(&regs_lock);
  return give;
}
// Re-enable a one-shot filter whose event was suppressed, if still current.
static void rearm(int ep, const struct kevent *k) {
  struct kevent on;
  pthread_mutex_lock(&regs_lock);
  int i = event_reg(ep, k);
  if (i >= 0 && (regs[i].events & EPOLLONESHOT) && !regs[i].fired) {
    EV_SET(&on, k->ident, k->filter, EV_ENABLE, 0, 0, k->udata);
    kevent(ep, &on, 1, NULL, 0, NULL);
  }
  pthread_mutex_unlock(&regs_lock);
}
void epoll_fd_closed(int fd) {
  pthread_mutex_lock(&regs_lock);
  for (int i = 0; i < nregs;) if (regs[i].ep == fd || regs[i].fd == fd) reg_remove(i); else i++;
  if (fd >= 0 && fd < KQ_SERIALS) kq_ser[fd] = 0;
  pthread_mutex_unlock(&regs_lock);
}

// Replacing the host socket on disconnect removes its knotes.
// The guest socket stays open, including its registrations and one-shot state.
int epoll_replace_socket(int fd, int replacement) {
  struct stat st;
  if (fstat(replacement, &st)) return (int)R(-1);
  pthread_mutex_lock(&regs_lock);
  int r = (int)R(dup2(replacement, fd));
  for (int i = 0; r >= 0 && i < nregs; i++) {
    struct epreg *g = &regs[i];
    if (g->fd != fd || g->ser != ser_of(g->ep)) continue;
    g->dev = st.st_dev;
    g->ino = st.st_ino;
    if (g->fired) continue;
    uint32_t e = g->events;
    g->tag = event_tag(g->ud, e & EPOLLONESHOT);
    unsigned short f = EV_ADD | EV_ENABLE | (e & EPOLLET ? EV_CLEAR : 0) | (e & EPOLLONESHOT ? EV_DISPATCH : 0);
    struct kevent k[2];
    int n = 0;
    if (e & (EPOLLIN | EPOLLPRI | EPOLLRDHUP)) EV_SET(&k[n++], fd, EVFILT_READ, f, 0, 0, g->tag);
    if (e & EPOLLOUT) EV_SET(&k[n++], fd, EVFILT_WRITE, f, 0, 0, g->tag);
    if (n) kevent(g->ep, k, n, NULL, 0, NULL);
  }
  pthread_mutex_unlock(&regs_lock);
  return r < 0 ? r : 0;
}
int is_kqueue(int fd) {
  return proc_pidfdinfo(getpid(), fd, PROC_PIDFDKQUEUEINFO, &(struct kqueue_fdinfo){0}, sizeof(struct kqueue_fdinfo)) > 0;
}
// the epoll instances in the longest chain from x down through those it watches (x one), -1 when ep is
// among them (a loop); and up through those that watch x (regs_lock held)
static int depth_down(int x, int ep, int lvl) {
  if (lvl > 8) return lvl;
  int best = 1;
  for (int i = 0; i < nregs; i++) {
    if (regs[i].ep != x) continue;
    int y = regs[i].fd;
    if (y == ep) return -1;
    if (!is_kqueue(y)) continue;
    int d = depth_down(y, ep, lvl + 1);
    if (d < 0) return -1;
    if (d + 1 > best) best = d + 1;
  }
  return best;
}
static int depth_up(int x, int lvl) {
  if (lvl > 8) return lvl;
  int best = 1;
  for (int i = 0; i < nregs; i++)
    if (regs[i].fd == x) { int d = depth_up(regs[i].ep, lvl + 1) + 1; if (d > best) best = d; }
  return best;
}

int64_t do_epoll_ctl(int ep, int op, int fd, struct lepoll_event *ev) {
  if (vfd_is(fd)) return -1;  // EPERM: a virtual file or directory cannot be watched
  int watch = gpu_dma_poll_fd(fd);
  if (watch < 0 && fd >= 0) return -ENOMEM;
  fd = watch;
  struct kevent k[2];
  int n = 0;
  if (op == 2 && proc_pidfdinfo(getpid(), ep, PROC_PIDFDKQUEUEINFO, &(struct kqueue_fdinfo){0}, sizeof(struct kqueue_fdinfo)) <= 0) return -22;
  if (op == 2) {  // DEL: one it does not watch, ENOENT (its interest list's, or the kqueue's own)
    EV_SET(&k[0], fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, 0);
    EV_SET(&k[1], fd, EVFILT_WRITE, EV_DELETE | EV_RECEIPT, 0, 0, 0);
    struct kevent got[2];
    pthread_mutex_lock(&regs_lock);
    int n2 = kevent(ep, k, 2, got, 2, NULL), gone = 0;
    for (int i = 0; i < n2; i++) gone += !(got[i].flags & EV_ERROR) || !got[i].data;
    int had = reg_find(ep, fd) >= 0;
    reg_set(ep, fd, 0, NULL, NULL, 0, 0, 0);
    pthread_mutex_unlock(&regs_lock);
    return had || gone ? 0 : -2;
  }
  // what Linux cannot watch, it refuses (EPERM): a regular file or a directory (an image's too), a device
  // without a poll of its own (/dev/null; the Mac's kqueue says EINVAL); a program falls back to poll
  // for it then, as Erlang does for a container's stdin
  struct stat st;
  if (!fstat(fd, &st) && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))) return -1;
  // then, as Linux's: an epoll instance watching itself, or ep none, EINVAL; an op it has none of, EINVAL
  if (fd == ep || proc_pidfdinfo(getpid(), ep, PROC_PIDFDKQUEUEINFO, &(struct kqueue_fdinfo){0}, sizeof(struct kqueue_fdinfo)) <= 0) return -22;
  if (op != 1 && op != 3) return -22;
  uint32_t e = ev->events;
  if ((e & EPOLLEXCLUSIVE) && (op != 1 || is_kqueue(fd) ||
      (e & ~(EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLWAKEUP | EPOLLET | EPOLLEXCLUSIVE)))) return -22;
  int pipe_edge = (e & EPOLLIN) && (e & (EPOLLET | EPOLLEXCLUSIVE)) && !fstat(fd, &st) && S_ISFIFO(st.st_mode) &&
                  (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY && !not_a_pipe(fd);
  pthread_mutex_lock(&regs_lock);
  int prev = reg_find(ep, fd), had = prev >= 0;
  if (op == 3 && had && (regs[prev].events & EPOLLEXCLUSIVE)) { pthread_mutex_unlock(&regs_lock); return -22; }
  if (op == 1 && had) { pthread_mutex_unlock(&regs_lock); return -17; }  // EEXIST
  if (op == 1 && is_kqueue(fd)) {  // (stale entries out first) an epoll instance in another: no loop, no more than 5 deep (Linux's EP_MAX_NESTS), else ELOOP
    reg_sweep();
    int down = depth_down(fd, ep, 0);
    if (down < 0 || down + depth_up(ep, 0) > 5) { pthread_mutex_unlock(&regs_lock); return -40; }
  }
  pthread_mutex_unlock(&regs_lock);
  int chr = !fstat(fd, &st) && S_ISCHR(st.st_mode);
  // EPOLLONESHOT: the event disabled once it has come, registered still (EV_DISPATCH), for EPOLL_CTL_MOD to arm again
  unsigned short extra = ((e & EPOLLET) ? EV_CLEAR : 0) | ((e & EPOLLONESHOT) ? EV_DISPATCH : 0);
  void *ud;
  memcpy(&ud, (char *)ev + (sys_x86 ? 4 : 8), sizeof ud);  // packed on x86-64
  int fifo = !fstat(fd, &st) && private_fifo_reader(fd, &st);
  void *tag = event_tag(ud, fifo || pipe_edge || (e & EPOLLONESHOT));
  struct kevent m[4], got[4];
  int nm = 0;
  if (op == 3) {  // MOD: both go, and what is wanted is added afresh (EV_ADD on a knote that exists keeps its
    // old EV_CLEAR and EV_ONESHOT, so EPOLLET and EPOLLONESHOT would not change); in one call, so that
    // a wait on another thread has the shortest window in which the fd is not registered
    EV_SET(&m[nm++], fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, 0);
    EV_SET(&m[nm++], fd, EVFILT_WRITE, EV_DELETE | EV_RECEIPT, 0, 0, 0);
  }
  if (e & (EPOLLIN | EPOLLPRI | EPOLLRDHUP)) EV_SET(&k[n++], fd, EVFILT_READ, EV_ADD | EV_ENABLE | EV_RECEIPT | extra, 0, 0, tag);
  if (e & EPOLLOUT) EV_SET(&k[n++], fd, EVFILT_WRITE, EV_ADD | EV_ENABLE | EV_RECEIPT | extra, 0, 0, tag);
  for (int i = 0; i < n; i++) m[nm++] = k[i];
  // (with regs_lock: a wait arming one again sees the kqueue and the list agree)
  pthread_mutex_lock(&regs_lock);
  int r = nm ? kevent(ep, m, nm, got, nm, NULL) : 0;  // EV_RECEIPT: every change answers in got (a delete of nothing too) rather than stopping the rest
  if (r < 0) { r = (int)R(-1); pthread_mutex_unlock(&regs_lock); return r; }
  int deleted = 0;
  for (int i = 0; i < r; i++) {
    if (got[i].flags & EV_DELETE) { deleted += !got[i].data; continue; }
    if ((got[i].flags & EV_ERROR) && got[i].data) { pthread_mutex_unlock(&regs_lock); return chr && got[i].data == EINVAL ? -1 : -lerr((int)got[i].data); }
  }
  // MOD of one it does not watch: ENOENT (what it asked for added just now goes again)
  if (op == 3 && !had && !deleted) {
    for (int i = 0; i < n; i++) { k[i].flags = EV_DELETE; kevent(ep, &k[i], 1, NULL, 0, NULL); }
    pthread_mutex_unlock(&regs_lock);
    return -2;
  }
  reg_set(ep, fd, 1, ud, tag, e, pipe_edge, fifo);
  pthread_mutex_unlock(&regs_lock);
  return 0;
}

// A pipe with bytes tee holds (sys/tee.c) is readable, which its knote does not say. An instance that watches a pipe
// tee was used on is looked at in turn with those bytes, every few milliseconds. An edge-triggered interest is owed
// one event for them: once more bytes are held, or once it is added or modified while some are. An EPOLLONESHOT one
// only by the latter, as whether its event was given before is not known here
void epoll_tee_held(int fd) {
  uint64_t key = pipe_reader_key(fd);
  struct stat st;
  if (!key && fstat(fd, &st)) return;
  pthread_mutex_lock(&regs_lock);
  for (int i = 0; i < nregs; i++)
    if ((regs[i].events & EPOLLIN) && !(regs[i].events & EPOLLONESHOT) &&
        (key ? regs[i].reader == key : regs[i].ino == st.st_ino && regs[i].dev == st.st_dev)) regs[i].owed = 1;
  pthread_mutex_unlock(&regs_lock);
}
// Space made in the extra queue is invisible to a Mac write filter.
void epoll_pipe_space(int fd) {
  uint64_t key = pipe_reader_key(fd);
  pthread_mutex_lock(&regs_lock);
  for (int i = 0; i < nregs; i++) {
    struct epreg *g = &regs[i];
    if (!(g->events & EPOLLOUT) || g->fired || !(fd == g->fd || (key && key == g->reader)) || !reg_live(g)) continue;
    struct kevent k;
    EV_SET(&k, g->fd, EVFILT_WRITE, EV_ENABLE, 0, 0, g->tag);
    kevent(g->ep, &k, 1, NULL, 0, NULL);
  }
  pthread_mutex_unlock(&regs_lock);
}
static int watches_teed(int ep) {
  int found = 0;
  pthread_mutex_lock(&regs_lock);
  for (int i = 0; !found && i < nregs; i++) found = regs[i].ep == ep && (regs[i].events & EPOLLIN) && tee_held(regs[i].fd) >= 0;
  pthread_mutex_unlock(&regs_lock);
  return found;
}
// (an event in the guest's layout, at j)
static char *event_at(struct lepoll_event *out, int j) { return (char *)out + j * (sys_x86 ? 12 : 16); }
struct delivered { int fd; void *tag; };
static int add_teed(int ep, struct lepoll_event *out, int n, int max, const struct delivered *sent) {
  int at = sys_x86 ? 4 : 8, given = n;
  pthread_mutex_lock(&regs_lock);
  for (int i = 0; i < nregs; i++) {
    struct epreg *g = &regs[i];
    if (g->ep != ep || !(g->events & EPOLLIN) || tee_held(g->fd) < 0 || !reg_live(g)) continue;
    int once = (g->events & (EPOLLET | EPOLLONESHOT)) != 0, j;
    for (j = 0; j < given && (sent[j].fd != g->fd || sent[j].tag != g->tag); j++) {}
    uint32_t ev = 0;
    if (j < given) memcpy(&ev, event_at(out, j), 4);
    if (tee_held(g->fd) > 0 && (j < given || (!g->fired && (!once || g->owed) && n < max && pipe_edge_locked(g)))) {
      if (j == given) { j = n++; memset(event_at(out, j), 0, sys_x86 ? 12 : 16); memcpy(event_at(out, j) + at, &g->ud, 8); }
      ev |= EPOLLIN;
      if ((g->events & EPOLLONESHOT) && !g->fired) fire_once(g, 0, &ev);
      memcpy(event_at(out, j), &ev, 4);
    }
    if (ev & EPOLLIN) g->owed = 0;
  }
  pthread_mutex_unlock(&regs_lock);
  return n;
}
static int64_t epoll_wait_own(int ep, struct lepoll_event *out, int max, int ms, struct delivered *sent);
int64_t do_epoll_wait(int ep, struct lepoll_event *out, int max, int ms) {
  if (!ntees || !watches_teed(ep)) return epoll_wait_own(ep, out, max, ms, NULL);
  struct delivered sent[256];
  uint64_t due = ms > 0 ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + (uint64_t)ms * 1000000ull : 0;
  for (;;) {
    int64_t r = epoll_wait_own(ep, out, max, 0, sent);
    if (r < 0) return r;
    r = add_teed(ep, out, (int)r, max < 256 ? max : 256, sent);
    uint64_t now = due ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) : 0;
    if (r || !ms || (due && now >= due)) return r;
    int left = due && due - now < 5000000 ? (int)((due - now + 999999) / 1000000) : 5;
    if (poll(&(struct pollfd){ep, POLLIN, 0}, 1, left) < 0 && (errno != EINTR || !dkl_wait_on())) return R(-1);
  }
}
static int64_t epoll_wait_own(int ep, struct lepoll_event *out, int max, int ms, struct delivered *sent) {
  struct lepoll_event events[256], *guest = out;
  if (sys_x86) out = events;
  struct kevent k[256];
  if (max > 256) max = 256;
  struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
  uint64_t due = ms > 0 ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + (uint64_t)ms * 1000000ull : 0;
  int n, kq;
again:
  kq = ms > 0 ? exact_timer_arm((uint64_t)ms * 1000000ull) : -1;
  if (kq >= 0) {
    // a timeout on time (exact_timer_arm): the instance polled along with the timer's kqueue, its events
    // then taken without a wait (none, when another thread took them first: waited for again)
    for (;;) {
      struct pollfd q[2] = {{ep, POLLIN, 0}, {kq, POLLIN, 0}};
      int r = poll(q, 2, ms + ms / 4 + 2);
      if (r < 0) { n = -1; break; }
      n = kevent(ep, NULL, 0, k, max, &(struct timespec){0, 0});
      if (n != 0 || q[1].revents || r == 0) break;
    }
    int e = errno;
    exact_timer_disarm(kq);
    errno = e;
  } else {
    n = kevent(ep, NULL, 0, k, max, ms < 0 ? NULL : &ts);
  }
  if (n < 0 && errno == EINTR) {
    if (!ms || !dkl_wait_on()) return -4;
    if (due) {
      uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
      ms = due > now ? (int)((due - now + 999999) / 1000000) : 0;
      ts = (struct timespec){ms / 1000, (ms % 1000) * 1000000L};
    }
    goto again;
  }
  if (n < 0 && errno == EBADF && fcntl(ep, F_GETFD) >= 0) return -22;  // an fd, but no epoll instance
  if (n < 0) return R(-1);
  int m = 0, asked = max;
  uintptr_t left[256];  // the pipes left out below, each once
  int nleft = 0;
  for (;;) {
    int fresh = 0;  // (one not seen before this round)
    for (int i = 0; i < n; i++) {
      uint32_t ev = 0;
      if (k[i].flags & EV_ERROR) { ev = EPOLLERR; }
      else if (k[i].filter == EVFILT_READ) { ev = EPOLLIN; if (k[i].flags & EV_EOF) ev |= EPOLLHUP | EPOLLRDHUP; }
      else if (k[i].filter == EVFILT_WRITE) { ev = EPOLLOUT; if (k[i].flags & EV_EOF) ev |= EPOLLHUP | EPOLLERR; }
      // a pipe's hangup as Linux's pipe_poll has it: readable only while bytes are left, no EPOLLRDHUP (a
      // socket's), and the write end's an error, not a hangup (either filter tells of it at either end)
      struct stat st;
      if ((k[i].flags & (EV_EOF | EV_ERROR)) == EV_EOF && !fstat((int)k[i].ident, &st) && S_ISFIFO(st.st_mode))
        ev = (fcntl((int)k[i].ident, F_GETFL) & O_ACCMODE) == O_WRONLY ? EPOLLERR | (k[i].filter == EVFILT_WRITE ? EPOLLOUT : 0)
             : EPOLLHUP | (k[i].filter == EVFILT_READ && k[i].data > 0 ? EPOLLIN : 0);
      // (a pipe F_SETPIPE_SZ made smaller with no buffer free: not writable yet; a read freeing one is another event)
      void *ud = k[i].udata;
      if ((!(k[i].flags & (EV_EOF | EV_ERROR)) && k[i].filter == EVFILT_WRITE && npcaps && !pipe_writable((int)k[i].ident)) ||
          !give_event(ep, &k[i], &ud, &ev)) {
        if (k[i].flags & EV_DISPATCH) rearm(ep, &k[i]);
        int s;
        for (s = 0; s < nleft && left[s] != k[i].ident; s++) {}
        if (s == nleft && nleft < 256) { left[nleft++] = k[i].ident; fresh = 1; }
        continue;
      }
      int j;
      for (j = 0; j < m; j++) if (out[j].data == (uint64_t)ud && out[j].pad == (uint32_t)k[i].ident) break;
      if (j == m) {
        if (sent) sent[m] = (struct delivered){(int)k[i].ident, k[i].udata};
        out[m].events = 0; out[m].data = (uint64_t)ud; out[m].pad = (uint32_t)k[i].ident; m++;
      }
      if (ev & ~out[j].events) fresh = 1;
      out[j].events |= ev;
    }
    // one left out took the place of another ready one: those taken now, without a wait, as Linux's ready list
    // would have given them. No more asked for than there is room for (an edge-triggered one taken from the kqueue
    // comes no more), and only while a round brings something new: the kqueue gives those it gave already last
    if (nleft && fresh && m < max && n == asked) {
      asked = max - m;
      n = kevent(ep, NULL, 0, k, asked, &(struct timespec){0, 0});
      if (n > 0) continue;
    }
    // nothing but pipes not writable yet: waited for as if the kqueue had given nothing, a millisecond at a time
    uint64_t now = due ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) : 0;
    if (m || !nleft || !ms || now > due) break;
    if (poll(NULL, 0, 1) < 0 && (errno != EINTR || !dkl_wait_on())) return R(-1);
    nleft = 0;
    asked = max;
    n = kevent(ep, NULL, 0, k, max, &(struct timespec){0, 0});
    if (n == 0) {  // (gone from the kqueue meanwhile: the rest of the time waited there)
      now = due ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) : 0;
      uint64_t rest = due > now ? due - now : 0;
      n = kevent(ep, NULL, 0, k, max, due ? &(struct timespec){(time_t)(rest / 1000000000), (long)(rest % 1000000000)} : NULL);
    }
    if (n < 0) return R(-1);
  }
  for (int j = 0; j < m; j++) {
    if (sys_x86) {
      memcpy((char *)guest + j * 12, &out[j].events, 4);
      memcpy((char *)guest + j * 12 + 4, &out[j].data, 8);
    } else out[j].pad = 0;
  }
  return m;
}

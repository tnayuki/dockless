// The hooks vm/ gives this layer, its setup, and sys_dispatch: every call vm/ passes on.
#include "sys.h"
#include "guestoverlay.h"
#include <copyfile.h>
#include <sys/clonefile.h>
#include <mach/thread_switch.h>
#include <mach/mach_time.h>
#include <sys/event.h>

// The Mac's timers may fire late by a share of the wait (an eighth of it, up to some 1 ms, and more under
// load), which Linux's timer slack (50 us) doesn't allow: a nanosleep or a poll's timeout ran that much
// over. A kqueue timer marked critical fires on time; each thread keeps a kqueue for one (closed as it
// ends), slept on alone or polled along with the fds waited for.
static pthread_key_t timer_key;
static void timer_kq_close(void *p) { close((int)(intptr_t)p - 1); }
static void timer_key_make(void) { pthread_key_create(&timer_key, timer_kq_close); }
// the thread's kqueue with its timer set to fire in ns; -1 when there is none
int exact_timer_arm(uint64_t ns) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, timer_key_make);
  int kq = (int)(intptr_t)pthread_getspecific(timer_key) - 1;
  if (kq < 0 && (kq = kqueue()) >= 0) {
    fcntl(kq, F_SETFD, FD_CLOEXEC);
    pthread_setspecific(timer_key, (void *)(intptr_t)(kq + 1));
  }
  if (kq < 0) return -1;
  struct kevent ev;
  EV_SET(&ev, 1, EVFILT_TIMER, EV_ADD | EV_ONESHOT, NOTE_NSECONDS | NOTE_CRITICAL, (int64_t)ns, NULL);
  return kevent(kq, &ev, 1, NULL, 0, NULL) < 0 ? -1 : kq;
}
// the timer gone, fired or not
void exact_timer_disarm(int kq) {
  struct kevent ev;
  EV_SET(&ev, 1, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
  kevent(kq, &ev, 1, NULL, 0, NULL);
}
// nanosleep on such a timer; a signal still ends it (EINTR), with the time left in rem
static int64_t precise_sleep(const struct timespec *ts, struct timespec *rem) {
  uint64_t ns = (uint64_t)ts->tv_sec * 1000000000ull + (uint64_t)ts->tv_nsec;
  if (!ns) return 0;
  uint64_t start = mach_absolute_time();
  int kq = exact_timer_arm(ns);
  if (kq < 0) return R(nanosleep(ts, rem));
  struct kevent out;
  int n = kevent(kq, NULL, 0, &out, 1, NULL);
  int e = errno;
  exact_timer_disarm(kq);
  if (n >= 0) return 0;
  if (e != EINTR) return R(nanosleep(ts, rem));
  mach_timebase_info_data_t tb;
  mach_timebase_info(&tb);
  uint64_t gone = (mach_absolute_time() - start) * tb.numer / tb.denom;
  uint64_t left = gone < ns ? ns - gone : 0;
  rem->tv_sec = (time_t)(left / 1000000000ull);
  rem->tv_nsec = (long)(left % 1000000000ull);
  return -4;
}

// O_LARGEFILE (arm64's 0400000), which a 64-bit Linux's open gives every file it opens, in F_GETFL: a file, a
// directory, a device by its path (/dev/null a container's stdin) have it; a pipe, a socket and the terminal a
// container is given (opened as runc opens it) not
static int largefile(int fd) {
  struct stat st;
  if (fstat(fd, &st)) return 0;
  return S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISBLK(st.st_mode) || (S_ISCHR(st.st_mode) && !isatty(fd)) ? 0400000 : 0;
}

// host fd h's status flags as the guest's F_GETFL has them (an eventfd's, a timerfd's own; a place's mark not)
int sys_guest_getfl(int h) {
  int r = efd_flags(h, 0, 0);
  if (r >= 0) return r;
  r = sys_fd_getfl(h);
  return r < 0 ? -9 : oflags_d2l(r & ~sys_fd_marks(h)) | largefile(h);
}

// O_TMPFILE: an unnamed file in a directory, for a tmpfs mount's (another file system's EOPNOTSUPP, as Linux's
// without it). Kept in dockless's private directory (sys/path.c memfd_tmpfile), so the directory stays empty (rmdir
// takes it); linkat from its descriptor (/proc/self/fd/N followed, AT_EMPTY_PATH) moves it to its name. One opened
// O_EXCL never takes a name (ENOENT)
static int64_t tmpfile_open(int dirfd, const char *gp, int64_t flags, int64_t mode, char *p1) {
  if (!(flags & 040000) || (flags & 0100) || !(flags & 3)) return -22;  // (with O_DIRECTORY, to write, never O_CREAT)
  int r = at_path(dirfd, gp, p1, !(flags & 0100000));
  if (r) return r;
  struct stat ds;
  if (stat(p1, &ds)) return R(-1);
  if (!S_ISDIR(ds.st_mode)) return -20;
  int tm = tmpfs_index(p1, -1);
  if (tm < 0) return -95;
  if (read_only_found(p1)) return -30;
  struct stat ps;
  const char *stage = sys_stage_for(ds.st_dev);
  if (!stage || stat(stage, &ps) || ps.st_dev != ds.st_dev) return -95;
  char t[1100], g[4096];
  snprintf(t, sizeof t, "%s/memfd.%d.XXXXXX", stage, getpid());
  int made = mkstemp(t);
  if (made < 0) return R(-1);
  int fd = open(t, oflags_l2d((int)flags & ~(040000 | 0200 | 01000 | 0100000 | 020000000)));  // (as asked: the access, O_APPEND, O_CLOEXEC)
  close(made);
  if (fd < 0) { r = (int)R(-1); unlink(t); return r; }
  if ((r = memfd_made(fd, t)) < 0) { close(fd); unlink(t); return r; }
  tmpfs_to_guest(tm, p1, g, sizeof g);
  memfd_tmpfile(fd, tm, (flags & 0200) != 0, g);
  fchmod(fd, (mode_t)(mode & 07777 & ~__atomic_load_n(guest_umask(), __ATOMIC_RELAXED)));
  guest_made_mode(NULL, fd, (mode_t)mode);
  created_set_id(fd, (mode_t)mode);
  owned_by_creator_in(p1, fd, (int)(mode & 07777));
  return fd;
}

int (*dkl_proc_hook)(const char *guest, char *out, int follow, const char *dir) = 0;  // vm/procfs.c: a VM's processes
int (*dkl_fd_hook)(int fd) = 0;  // vm/: the host fd behind a guest fd number
__thread int dkl_open_tty;
__thread int dkl_open_created;  // set by an open: whether it made its file
__thread char dkl_proc_place[4096];
__thread char dkl_open_host[4096];  // vm/: the host path the open in this call opens, resolved already (else none)
__thread char dkl_open_place[4096];  // and the guest path it is at, when a /proc link led there (else "")
int (*dkl_anon_hook)(int fd) = 0;  // vm/: whether host fd is a signalfd, an inotify instance or a pidfd
int (*dkl_adopt_hook)(const int *h, int n, int *g) = 0;  // vm/: host fds made inside a call become the process's, all or none
void (*dkl_rights_hook)(int via, const char *to, const int *h, int n, int sent) = 0;  // vm/: host fds sent in SCM_RIGHTS on via (sent), or received (not)
__thread struct pollfd *sys_pollfds;  // set by vm/ around a ppoll
__thread int sys_poll_now;
__thread int sys_x86;
__thread int sys_x86_nr = -1;
char dkl_x86_cpuinfo[4096] = {0};
__thread int sys_poll_timed;
__thread const char *sys_path_override;
__thread int64_t sys_poll_ts[2];

// poll until ts (seconds, nanoseconds; none: NULL) is up, the timeout's end on the monotonic clock and
// waited for a day at most at a time, so one longer than the host's int of milliseconds holds (some 24.9
// days, up to a timespec's) still ends when it should; its milliseconds rounded up, as Linux rounds a sleep
static int sys_poll_until(struct pollfd *pf, unsigned int n, const int64_t *ts) {
  if (!ts) {
    int r;
    while ((r = poll(pf, n, -1)) < 0 && errno == EINTR && dkl_wait_on()) {}
    return r;
  }
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  int64_t end_s = ts[0] > INT64_MAX - now.tv_sec - 1 ? INT64_MAX - 1 : now.tv_sec + ts[0], end_n = now.tv_nsec + ts[1];
  if (end_n >= 1000000000) { end_n -= 1000000000; end_s++; }
  for (int first = 1;; first = 0) {
    if (!first) clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t ls = end_s - now.tv_sec, ln = end_n - now.tv_nsec;
    if (ln < 0) { ln += 1000000000; ls--; }
    if (ls < 0) ls = ln = 0;
    int whole = ls < 86400;
    int ms = whole ? (int)(ls * 1000 + (ln + 999999) / 1000000) : 86400000;
    int kq = whole && ms > 0 ? exact_timer_arm((uint64_t)ls * 1000000000ull + (uint64_t)ln) : -1;
    if (kq >= 0) {
      // the fds and the timer's kqueue: the timeout is the timer firing (the poll's own, a little later, only
      // a backstop)
      struct pollfd few[16], *q = n < 16 ? few : malloc((n + 1) * sizeof *q);
      if (q) {
        memcpy(q, pf, n * sizeof *q);
        q[n] = (struct pollfd){kq, POLLIN, 0};
        int r = poll(q, n + 1, ms + ms / 4 + 2), e = errno;
        exact_timer_disarm(kq);
        for (unsigned k = 0; r >= 0 && k < n; k++) pf[k].revents = q[k].revents;
        if (r > 0 && q[n].revents) r--;
        if (q != few) free(q);
        if (r < 0 && e == EINTR && dkl_wait_on()) continue;
        errno = e;
        return r;
      }
      exact_timer_disarm(kq);
    }
    int r = poll(pf, n, ms);
    if (r < 0 && errno == EINTR && dkl_wait_on()) continue;
    if (r != 0 || whole) return r;
  }
}
int adopt(const int *h, int n, int *g) { if (dkl_adopt_hook) return dkl_adopt_hook(h, n, g); memcpy(g, h, n * sizeof *g); return 0; }
__thread int dkl_uname26;
__thread int64_t sys_cpu_now = -1;  // a CPU clock's time, the guest process's own (vm/), for clock_nanosleep until one
int host_fd(int fd) { return dkl_fd_hook ? dkl_fd_hook(fd) : fd; }

void sys_init(const char *r, const char *self) {
  strlcpy(root, r, sizeof root);
  rootlen = strlen(root);
  while (rootlen > 1 && root[rootlen - 1] == '/') root[--rootlen] = 0;
  strlcpy(self_exe, self, sizeof self_exe);
  if (dc_wanted) dc_setup();
  { mode_t u = umask(022); umask(u); ov_umask = u; }  // (the guest's, as it starts; the process's own stays the Mac's: guest_made_mode)
  ov_setup();
}

// what a host descriptor is, for the socket options dockless answers itself: 'T' a TCP socket, 'U' a UDP one,
// 'u' a unix one, 'o' another; ENOTSOCK (-88) or EBADF (-9) as Linux's setsockopt says them first
static int sock_kind(int fd) {
  struct stat st;
  if (fstat(fd, &st)) return -9;
  if (!S_ISSOCK(st.st_mode)) return -88;
  int type = 0;
  socklen_t tl = sizeof type;
  struct sockaddr_storage ss;
  socklen_t sl = sizeof ss;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) || getsockname(fd, (struct sockaddr *)&ss, &sl)) return 'o';
  if (ss.ss_family == AF_UNIX) return 'u';
  if (ss.ss_family != AF_INET && ss.ss_family != AF_INET6) return 'o';
  return type == SOCK_STREAM ? 'T' : type == SOCK_DGRAM ? 'U' : 'o';
}

// a descriptor never ready: the read end of a pipe nothing writes to (its write end kept open, so never
// at its end either), made when first wanted, and again by a later call if it could not be then (no
// descriptor free); -1 while it cannot be
static int never_fds[2] = {-1, -1};
static pthread_mutex_t never_lock = PTHREAD_MUTEX_INITIALIZER;
static int never_ready(void) {
  pthread_mutex_lock(&never_lock);
  if (never_fds[0] < 0 && !pipe(never_fds)) for (int k = 0; k < 2; k++) fcntl(never_fds[k], F_SETFD, FD_CLOEXEC);
  int fd = never_fds[0];
  pthread_mutex_unlock(&never_lock);
  return fd;
}

// the host's poll of pf (n entries; now: no wait, else until to): the Mac's answers only the last entry of
// a descriptor given more than once (one asked for twice, or two of the guest's that are one host fd),
// leaving the others 0, where Linux answers each. One entry each, then, asking for all its entries ask
// for, and each entry given what it asked for of that (and what is always told: an error, a hangup, a
// descriptor not open); the count, of the entries answered, as Linux counts. -1 and errno as poll's.
// Use the same copy for dma-buf readiness sockets, keeping the pinned fds intact.
static int poll_each(struct pollfd *pf, unsigned int n, int now, const int64_t *to);
// an eventfd is writable while its counter has room (Linux's eventfd_poll), which its pipe cannot say: its
// POLLOUT answered here, and no wait when one has it; a timerfd never is
int sys_poll_each(struct pollfd *pf, unsigned int n, int now, const int64_t *to) {
  if (!n && !now) {  // (select as a sleep: ended by a signal, as ppoll's below)
    struct pollfd w = {never_ready(), POLLIN, 0};
    if (w.fd < 0) { errno = ENOMEM; return -1; }
    return sys_poll_until(&w, 1, to) < 0 ? -1 : 0;
  }
  if (!nefd) return poll_each(pf, n, now, to);
  enum { MAXW = 64 };
  int wk[MAXW], nw = 0, ready = 0;
  pthread_mutex_lock(&efd_lock);
  for (unsigned k = 0; k < n && nw < MAXW; k++) {
    int i = (pf[k].events & POLLOUT) ? efd_index(pf[k].fd) : -1;
    if (i < 0) continue;
    pf[k].events &= ~POLLOUT;
    int w = !efds[i].timer && efds[i].count < ~0ull - 1;
    wk[nw++] = w ? (int)k : -(int)k - 1;
    ready |= w;
  }
  pthread_mutex_unlock(&efd_lock);
  if (!nw) return poll_each(pf, n, now, to);
  int r = poll_each(pf, n, now || ready, to);
  for (int j = 0; j < nw; j++) {
    int k = wk[j] >= 0 ? wk[j] : -wk[j] - 1;
    pf[k].events |= POLLOUT;
    if (r >= 0 && wk[j] >= 0) { if (!pf[k].revents) r++; pf[k].revents |= POLLOUT; }
  }
  return r;
}
static int poll_raw(struct pollfd *pf, unsigned int n, int now, const int64_t *to);
// a pipe whose writers are gone and that has nothing left says POLLHUP alone on Linux (the Mac's adds POLLIN:
// CoreCLR polled on for it for the two seconds its exit waits); one whose readers are gone, POLLERR and
// writable (the Mac's: POLLHUP);
// a regular file is readable and writable, no more (DEFAULT_POLLMASK: the Mac's adds POLLPRI)
static int poll_own(struct pollfd *pf, unsigned int n, int now, const int64_t *to);
static int poll_each(struct pollfd *pf, unsigned int n, int now, const int64_t *to) {
  int teed = 0;
  for (unsigned k = 0; ntees && !teed && k < n; k++) teed = (pf[k].events & (POLLIN | POLLRDNORM)) && pf[k].fd >= 0 && tee_held(pf[k].fd) >= 0;
  if (!teed) return poll_own(pf, n, now, to);
  // (bytes a tee holds wake no poll of the Mac's: looked at again every few milliseconds)
  uint64_t t0 = clock_gettime_nsec_np(CLOCK_UPTIME_RAW), all = !to ? 0 : to[0] > INT64_MAX / 1000000000ll - 1 ? INT64_MAX : (uint64_t)(to[0] * 1000000000ll + to[1]);
  for (;;) {
    int r = poll_own(pf, n, 1, NULL);
    if (r < 0) return r;
    r = tee_poll(pf, n, &teed);
    uint64_t gone = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - t0;
    if (r || now || (to && gone >= all)) return r;
    uint64_t left = to && all - gone < 5000000 ? all - gone : 5000000;
    if (poll_own(pf, n, 0, (int64_t[2]){0, (int64_t)left}) < 0) return -1;
  }
}
static int poll_own(struct pollfd *pf, unsigned int n, int now, const int64_t *to) {
  int r;
  // (a pipe made smaller with no buffer free: not writable, waited for again, within what is left of the timeout)
  struct timespec t0;
  if (to) clock_gettime(CLOCK_MONOTONIC, &t0);
  int64_t left[2] = {to ? to[0] : 0, to ? to[1] : 0};
  for (;;) {
    r = poll_raw(pf, n, now, to ? left : NULL);
    int dropped = 0;
    for (unsigned k = 0; npcaps && r > 0 && k < n; k++)
      if ((pf[k].revents & POLLOUT) && !pipe_writable(pf[k].fd)) {
        pf[k].revents &= ~POLLOUT;
        if (!pf[k].revents) { r--; dropped = 1; }
      }
    if (r != 0 || !dropped || now) break;
    if (poll(NULL, 0, 5) < 0) return -1;  // (EINTR)
    if (to) {
      struct timespec t1;
      clock_gettime(CLOCK_MONOTONIC, &t1);
      int64_t gone = (t1.tv_sec - t0.tv_sec) * 1000000000ll + (t1.tv_nsec - t0.tv_nsec);
      int64_t total = to[0] > INT64_MAX / 1000000000ll - 1 ? INT64_MAX : to[0] * 1000000000ll + to[1];
      if (gone >= total) { r = 0; break; }
      left[0] = (total - gone) / 1000000000ll; left[1] = (total - gone) % 1000000000ll;
    }
  }
  for (unsigned k = 0; r > 0 && k < n; k++) {
    int hup = (pf[k].revents & POLLHUP) != 0, pri = (pf[k].revents & POLLPRI) != 0;
    if (!hup && !pri) continue;
    struct stat st;
    int left = 0;
    if (fstat(pf[k].fd, &st)) continue;
    if (hup && S_ISFIFO(st.st_mode)) {
      if ((fcntl(pf[k].fd, F_GETFL) & O_ACCMODE) == O_WRONLY)
        pf[k].revents = (short)(POLLERR | (pf[k].events & (POLLOUT | 0x100)));  // (0x100: Linux's POLLWRNORM)
      else if (pipe_bytes(pf[k].fd, 0) == 0) pf[k].revents &= ~(POLLIN | POLLRDNORM);
    }
    // a pseudo-terminal's master likewise, its terminal closed and all of it read (a terminal whose master is gone: both)
    char tty[128];
    if (hup && S_ISCHR(st.st_mode) && (pf[k].revents & (POLLIN | POLLRDNORM)) && !ioctl(pf[k].fd, TIOCPTYGNAME, tty) &&
        !ioctl(pf[k].fd, FIONREAD, &left) && !left)
      pf[k].revents &= ~(POLLIN | POLLRDNORM);
    if (pri && S_ISREG(st.st_mode)) pf[k].revents &= ~POLLPRI;
  }
  if (r > 0) { r = 0; for (unsigned k = 0; k < n; k++) r += pf[k].revents != 0; }  // (one left with none: not counted)
  return r;
}
static int poll_raw(struct pollfd *pf, unsigned int n, int now, const int64_t *to) {
  int copy = 0;
  for (nfds_t k = 0; !copy && k < n; k++) {
    copy = snd_pcm_fd(pf[k].fd) || gpu_dma_size(pf[k].fd) >= 0;
    for (nfds_t j = 0; !copy && j < k; j++) copy = pf[k].fd >= 0 && pf[j].fd == pf[k].fd;
  }
  if (!copy) return now ? poll(pf, n, 0) : sys_poll_until(pf, n, to);
  struct pollfd *u = malloc(n * sizeof *u);
  int *at = malloc(n * sizeof *at);
  if (!u || !at) { free(u); free(at); errno = ENOMEM; return -1; }
  nfds_t nu = 0;
  for (nfds_t k = 0; k < n; k++) {
    nfds_t j = 0;
    while (j < nu && u[j].fd != pf[k].fd) j++;
    if (j == nu) u[nu++] = (struct pollfd){pf[k].fd, 0, 0};
    u[j].events |= pf[k].events;
    at[k] = (int)j;
  }
  for (nfds_t k = 0; k < nu; k++) {
    // Both PCM directions signal readiness on a read end.
    if (snd_pcm_fd(u[k].fd)) {
      u[k].fd = snd_poll_fd(u[k].fd, u[k].events);
      u[k].events = POLLIN;
      continue;
    }
    int fd = gpu_dma_poll_fd(u[k].fd);
    if (fd < 0 && u[k].fd >= 0) { free(u); free(at); errno = ENOMEM; return -1; }
    u[k].fd = fd;
  }
  int r = now ? poll(u, nu, 0) : sys_poll_until(u, (unsigned)nu, to);
  if (r >= 0) {
    r = 0;
    for (nfds_t k = 0; k < n; k++) {
      int events = u[at[k]].revents;
      if ((events & POLLIN) && snd_pcm_fd(pf[k].fd)) events = snd_revents(pf[k].fd);
      pf[k].revents = pf[k].fd < 0 ? 0 : (short)(events & (pf[k].events | POLLERR | POLLHUP | POLLNVAL));
      r += pf[k].revents != 0;
    }
  }
  int e = errno;
  free(u);
  free(at);
  errno = e;
  return r;
}

// MSG_FASTOPEN on a TCP socket not connected: its connect first, as this call's (the data then sent on the
// connection; no cookie, no SYN carrying it). 0: go on and send; else what the call returns
static int64_t fastopen(ctx_t *c, int fd, int flags, uint64_t addr, uint64_t len, int *done) {
  *done = 0;
  if (!(flags & 0x20000000) || !addr || sock_kind(fd) != 'T') return 0;
  *done = 1;
  ctx_t d = *c;
  d.x[8] = 203; d.x[0] = (uint64_t)fd; d.x[1] = addr; d.x[2] = len;
  sys_args_t args;
  int err = sys_prepare_args(&args, 203, d.x);
  if (err) return err;
  d.args = &args;
  sys_dispatch(&d);
  return (int64_t)d.x[0];
}

static int socket_name(uint64_t addr, uint64_t lenp, struct sockaddr_storage *ss, socklen_t dl, uint32_t pid) {
  uint32_t len;
  if (copy_from_guest(lenp, &len, 4)) return -14;
  if ((int32_t)len < 0) return -22;
  if (guest_sockaddr_out(addr, &len, ss, dl, pid)) return -14;
  return copy_to_guest(lenp, &len, 4);
}

// The pointers and lengths in the header are one snapshot. On receive only Linux's result
// fields are written back, even when a payload overlaps the header or its iovec array.
// a TCP socket not connected that is sent on: EPIPE (tcp_sendmsg's; the Mac's says ENOTCONN)
static int64_t tcp_unconnected(int fd, int64_t r) {
  struct sockaddr_storage me; socklen_t ml = sizeof me;
  int type = 0; socklen_t tl = sizeof type;
  if (r == -107 && !getsockname(fd, (void *)&me, &ml) && (me.ss_family == AF_INET || me.ss_family == AF_INET6) &&
      !getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) && type == SOCK_STREAM) return -32;
  return r;
}

// adjtimex, clock_adjtime on CLOCK_REALTIME: the clock's state, read (the Mac keeps it synchronized: TIME_OK, no
// STA_UNSYNC); setting anything needs CAP_SYS_TIME, and even with it the Mac's clock is not the container's to
// set (EPERM). ADJ_ADJTIME without ADJ_OFFSET_SINGLESHOT's bit: EINVAL first, as timekeeping_validate_timex has
// it. struct timex in longs: an i386 program's are 4 bytes
static int64_t adjtimex_read(uint64_t addr) {
  size_t w = sys_x86 == X86_32 ? 4 : 8;
  // modes I, offset freq maxerror esterror L, status I, constant precision tolerance L, time (2 L), tick ppsfreq
  // jitter L, shift I, stabil jitcnt calcnt errcnt stbcnt L, tai I
  static const char kinds[] = "ILLLLILLLLLLLLILLLLLI";
  size_t off[sizeof kinds - 1], at = 0;
  for (size_t k = 0; k < sizeof kinds - 1; k++) {
    size_t sz = kinds[k] == 'I' ? 4 : w;
    at = (at + sz - 1) & ~(sz - 1);
    off[k] = at;
    at += sz;
  }
  size_t total = w == 8 ? 208 : 128;
  uint8_t b[208] = {0};
  if (copy_from_guest(addr, b, total)) return -14;
  uint32_t modes;
  memcpy(&modes, b, 4);
  if ((modes & 0x8000) && !(modes & 1)) return -22;
  if ((modes & 0x8000) ? !(modes & 0x2000) : modes != 0) return -1;  // (with CAP_SYS_TIME or without)
  struct timeval now;
  gettimeofday(&now, NULL);
  int64_t v[sizeof kinds - 1] = {[0] = (int64_t)modes, [3] = 500000, [4] = 500000, [7] = 1, [8] = 32768000,  // (512 ppm, as 16.16)
                                 [9] = now.tv_sec, [10] = now.tv_usec, [11] = 10000, [6] = 2};
  memset(b, 0, total);
  for (size_t k = 0; k < sizeof kinds - 1; k++) {
    if (kinds[k] == 'I' || w == 4) { int32_t x = (int32_t)v[k]; memcpy(b + off[k], &x, 4); }
    else memcpy(b + off[k], &v[k], 8);
  }
  return copy_to_guest(addr, b, total) ? -14 : 0;  // TIME_OK
}

static int64_t call_msg(ctx_t *c, uint64_t addr, int flags, int send) {
  struct lmsghdr lm;
  if (copy_from_guest(addr, &lm, sizeof lm)) return -14;
  if ((int32_t)lm.namelen < 0) return -22;  // (copy_msghdr_from_user's, before any wait)
  if (lm.iovlen > 1024) return -90;  // EMSGSIZE, past UIO_MAXIOV (its next check)
  if (send && c->x[8] == 211) {
    int fo;
    int64_t r = fastopen(c, (int)c->x[0], flags, lm.name, lm.namelen, &fo);
    if (r) return r;
    if (fo) { lm.name = 0; lm.namelen = 0; }
  }
  if (!send && guest_writable(addr, sizeof lm)) return -14;
  int64_t r = do_msg((int)c->x[0], &lm, flags, send);
  if (send) r = tcp_unconnected((int)c->x[0], r);
  if (r >= 0 && !send && (copy_to_guest(addr + 8, &lm.namelen, 4) || copy_to_guest(addr + 40, &lm.controllen, 8) ||
                          copy_to_guest(addr + 48, &lm.flags, 4))) return -14;
  return r;
}

// prctl, as Linux 6.8's arm64 answers it: what a process (dumpable, THP) or a thread (capabilities, timer
// slack, memory-error policy, I/O flusher) keeps; EINVAL for an option it has not here, as a kernel built
// without it: seccomp, pointer authentication's and tagged addresses' (none set up for the guest), MDWE (a
// program would think W^X enforced), syscall user dispatch, core scheduling, KSM; for another
// architecture's (unaligned access, FP emulation and exceptions, endianness, TSC, MPX, FP mode, RISC-V's), SVE's
// and SME's (this CPU has neither), and a number none is (programs probing the kernel ask one)
static int64_t sys_prctl(const uint64_t *x) {
#define A0 x[0]
#define A1 x[1]
#define A2 x[2]
#define A3 x[3]
#define A4 x[4]
  static char name[16] = "dockless";
  int o = (int)A0;
  switch (o) {
    case 1: return A1 > 64 ? -22 : 0;  // PR_SET_PDEATHSIG, PR_GET_PDEATHSIG: vm/'s (sys/ alone: no parent to lose)
    case 2: return copy_to_guest(A1, &(int32_t){0}, 4);
    case 3: return !__atomic_load_n(&ids_pflags()->undumpable, __ATOMIC_RELAXED);  // PR_GET_DUMPABLE
    case 4: if (A1 > 1) return -22; __atomic_store_n(&ids_pflags()->undumpable, !A1, __ATOMIC_RELAXED); return 0;
    case 7: case 8: case 27: case 28: case 23: case 24: case 47: return ids_prctl_caps(o, A1, A2, A3, A4);  // (sys/identity.c)
    case 13: return 0;  // PR_GET_TIMING: statistical
    case 14: return A1 ? -22 : 0;
    case 15: {
      char n[16] = {0};
      if (guest_str(A1, n, 15) == -14) return -14;
      memcpy(name, n, sizeof name);
      return 0;
    }  // (vm/'s: the thread's)
    case 16: return copy_to_guest(A1, name, 16);
    case 29: { struct dkl_caps *c = ids_caps_cur(); if (c) c->timerslack = (int64_t)A1 <= 0 ? c->slack_default : A1; return 0; }  // PR_SET_TIMERSLACK (0 or less: the thread's default)
    case 30: { struct dkl_caps *c = ids_caps_cur(); return c && c->timerslack ? (int64_t)c->timerslack : 50000; }
    case 31: case 32: return 0;  // PR_TASK_PERF_EVENTS_DISABLE, _ENABLE: none to count
    case 33: {  // PR_MCE_KILL: CLEAR (0), SET (1: LATE 0, EARLY 1, DEFAULT 2)
      struct dkl_caps *c = ids_caps_cur();
      if (A3 || A4) return -22;
      if (A1 == 0) { if (A2) return -22; if (c) c->mce = 0; return 0; }
      if (A1 != 1 || A2 > 2) return -22;
      if (c) c->mce = A2 == 2 ? 0 : 1 + (uint32_t)A2;
      return 0;
    }
    case 34: { struct dkl_caps *c = ids_caps_cur(); if (A1 || A2 || A3 || A4) return -22; return c && c->mce ? c->mce - 1 : 2; }
    case 35: return ids_cap(24) ? -22 : -1;  // PR_SET_MM: CAP_SYS_RESOURCE's (and nothing here it could set)
    case 36: return 0;  // PR_SET_CHILD_SUBREAPER: vm/'s (sys/ alone: no children of its own)
    case 37: return copy_to_guest(A1, &(int32_t){0}, 4);
    case 38: if (A1 != 1 || A2 || A3 || A4) return -22; IDS->no_new_privs = 1; return 0;  // PR_SET_NO_NEW_PRIVS: no set-ID exec from now on
    case 39: return A1 || A2 || A3 || A4 ? -22 : (int64_t)IDS->no_new_privs;
    case 40: return copy_to_guest(A1, &(uint64_t){0}, 8);  // PR_GET_TID_ADDRESS: vm/'s
    case 41: if (A2 || A3 || A4) return -22; ids_pflags()->thp_disable = A1 != 0; return 0;  // PR_SET_THP_DISABLE
    case 42: if (A1 || A2 || A3 || A4) return -22; return ids_pflags()->thp_disable;
    case 52: return A2 || A3 || A4 ? -22 : A1 == 0 ? 2 : -19;  // PR_GET_SPECULATION_CTRL: store bypass on and not to be changed (PR_SPEC_ENABLE); others ENODEV
    case 53: return A1 == 0 ? -6 : -19;  // PR_SET_SPECULATION_CTRL: ENXIO, not controllable
    case 57: case 58: {  // PR_SET_IO_FLUSHER, PR_GET_IO_FLUSHER: CAP_SYS_RESOURCE's
      struct dkl_caps *c = ids_caps_cur();
      if (!ids_cap(24)) return -1;
      if (o == 58) return A1 || A2 || A3 || A4 ? -22 : c ? (int64_t)c->io_flusher : 0;
      if (A1 > 1 || A2 || A3 || A4) return -22;
      if (c) c->io_flusher = (uint32_t)A1;
      return 0;
    }
    case 0x59616d61: case 0x53564d41: return 0;  // PR_SET_PTRACER (Yama), PR_SET_VMA (an anonymous mapping's name)
    case 66: return -22;  // PR_GET_MDWE: the answer above, not recorded (a probe: FEX's JIT asks it for each code buffer)
  }
  unsupported_note(U_PRCTL, o, 0);  // (recorded if Linux has it: sys/unsupported.c)
  return -22;
#undef A0
#undef A1
#undef A2
#undef A3
#undef A4
}

static int device_stat(struct stat *st) {
  if (snd_pipe(st) || gpu_pipe_st(st)) return 1;
  return gpu_anon_inode(st) != NULL;
}

// A followed /proc/self/fd/N or /dev/fd/N names a host dup. Darwin's devfs gives it its own inode.
int stat_host(int fd, const char *path, struct stat *st) {
  if (!path) {
    if (fstat(fd, st)) return -1;
    device_stat(st);
    return 0;
  }
  if (!strncmp(path, "/dev/fd/", 8) && path[8] && strspn(path + 8, "0123456789") == strlen(path + 8)) {
    int h = atoi(path + 8);
    // Darwin's devfs has its own device number and mode. For a procfs descriptor,
    // translate the backing descriptor's identity just as fstat on it does.
    if (!fstat(h, st) && (device_stat(st) || proc_dev(st->st_dev, NULL, h) != st->st_dev || memfd_seals(h) >= 0)) return 0;
  }
  return fstatat(AT_FDCWD, path, st, NFA);
}

// newfstatat's answer (flags: AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH), the guest's view of the file into out: 0
// or -errno. special (if given) is set for what is none of the container's files, the root's or a mount's
// (dockless's /proc, the host's devices): no guest's permission applies to it (sys/perm.c)
int sys_guest_executable(const char *guest) {
  struct lstat l;
  return !sys_stat_at(-100, guest, 0, &l, NULL) && S_ISREG(l.mode) && (l.mode & 0111);
}
int sys_stat_at(int dirfd, const char *gp, int flags, struct lstat *out, int *special) {
  struct stat s;
  int rr, r;
  char p1[4096];
  if (special) *special = 0;
  if (!gp[0] && (flags & 0x1000) && vfd_is(dirfd)) { vfd_lstat(dirfd, out); return 0; }  // (the image's: vf_call's answer)
  int walked = 0;  // (in a mount: p1 found by the layers' lookup already)
  if (sys_ov_on() && gp[0]) {
    struct ovr o;
    int ir = ov_at(dirfd, gp, !(flags & 0x100), &o);
    if (ir < 0) return ir;
    if (ir == 1 && o.host[0]) { strlcpy(p1, o.host, sizeof p1); walked = 1; }
    if (ir == 0 && o.where != 1) { if (o.where == 2) idx_stat(o.e, out); return o.where == 2 ? 0 : -2; }
    if (ir == 0) { ov_upper_lstat(&o, out); return 0; }
  }
  if (!gp[0] && (flags & 0x1000)) {
    rr = stat_host(dirfd, NULL, &s);
    if (!rr && special && fcntl(dirfd, F_GETPATH, p1) >= 0) *special = !sys_host_ours(p1);
  } else {
    if (!walked && (r = at_path(dirfd, gp, p1, !(flags & 0x100)))) return r;
    rr = stat_host(-1, p1, &s);  // (a followed link is resolved already)
    if (special) *special = !sys_host_ours(p1);
  }
  if (rr < 0) return -lerr(errno);
  if (!gp[0] && (flags & 0x1000)) stat_d2l(&s, out, NULL, dirfd); else stat_d2l(&s, out, p1, -1);
  return 0;
}

// readlinkat's answer, the link gp's target into out (cap bytes at most, no NUL): its length, or -errno
int sys_readlink_at(int dirfd, const char *gp, char *out, size_t cap) {
  char p1[4096];
  int walked = 0, r;  // (in a mount: p1 found by the layers' lookup already)
  if (!gp[0] && dirfd >= 0 && !vfd_is(dirfd)) {  // the link an O_PATH | O_NOFOLLOW descriptor has (not a link's: ENOENT)
    struct stat st;
    if (fstat(dirfd, &st)) return -9;
    if (!S_ISLNK(st.st_mode)) return -2;
    ssize_t n = freadlink(dirfd, out, cap);
    return n < 0 ? -lerr(errno) : (int)n;
  }
  if (sys_ov_on()) {
    struct ovr o;
    int ir = ov_at(dirfd, gp, 0, &o);
    if (ir < 0) return ir;
    if (ir == 1 && o.host[0]) { strlcpy(p1, o.host, sizeof p1); walked = 1; }
    if (ir == 0 && o.where == 0) return -2;
    if (ir == 0 && o.where == 2) {
      if (!S_ISLNK(idx_mode(o.e))) return -22;
      size_t n; const char *t = idx_link(o.e, &n);
      if (n > cap) n = cap;
      memcpy(out, t, n); return (int)n;
    }
    if (ir == 0 && sys_ns_on()) return S_ISLNK(o.ust.st_mode) ? (int)ns_readlink(ov_ns(), o.ust.st_ino, out, cap) : -22;
  }
  if (!walked && (r = at_path(dirfd, gp, p1, 0))) return r;
  ssize_t n = readlink_nfa(p1, out, cap);
  return n < 0 ? -lerr(errno) : (int)n;
}

// path calls' flags (and modes) as Linux checks them, before any lookup: unlinkat's AT_REMOVEDIR alone,
// linkat's AT_SYMLINK_FOLLOW and AT_EMPTY_PATH, renameat2's three (RENAME_EXCHANGE with neither other;
// RENAME_WHITEOUT CAP_MKNOD's), faccessat's mode R_OK, W_OK, X_OK, statx's flags (not both sync types)
// and no reserved mask bit
static int path_flags(int nr, const uint64_t *x) {
  switch (nr) {
    case 35: return x[2] & ~0x200ull ? -22 : 0;
    case 37: return x[4] & ~0x1400ull ? -22 : 0;
    case 276:
      if ((x[4] & ~7ull) || ((x[4] & 2) && (x[4] & 5))) return -22;
      return (x[4] & 4) && !ids_cap(27) ? -1 : 0;
    case 48: case 439: return x[2] & ~7ull ? -22 : 0;
    // name_to_handle_at: AT_SYMLINK_FOLLOW, AT_EMPTY_PATH, AT_HANDLE_FID, _MNT_ID_UNIQUE and _CONNECTABLE (not with FID)
    case 264: return ((uint32_t)x[4] & ~0x1603u) || ((x[4] & 0x202) == 0x202) ? -22 : 0;
    case 291: return (x[2] & ~0x7900ull) || (x[2] & 0x6000) == 0x6000 || (x[3] & 0x80000000u) ? -22 : 0;
    default: return 0;
  }
}

// RLIMIT_FSIZE for a regular file's size made end (a write's, a truncation's): within it 0, past it EFBIG
// (and SIGXFSZ, the VM's), as Linux's generic_write_check_limits and inode_newsize_ok
static int fsize_ok(int fd, uint64_t end) {
  struct stat st;
  if (sys_fsize == ~0ull || end <= sys_fsize || (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode)))) return 0;
  sys_xfsz = 1;
  return -27;
}


int sys_prepare_args(sys_args_t *args, int nr, const uint64_t *x) {
  args->overlay = NULL;
  args->on_overlay = 0;
  args->mount_id = args->mount_flags = 0;
  args->overlay_stat = NULL;
  args->overlay_fd = 0;
  args->overlay_data = NULL;
  args->mount_id = args->mount_flags = 0;
  int first, second = -1;
  if (nr != 291) { int e = path_flags(nr, x); if (e) return e; }
  // An image entry may have no host descriptor. Check its retained mount before selecting the backend.
  if ((nr == 7 || nr == 16 || nr == 52 || nr == 55 || (nr == 88 && !x[1])) &&
      (gm_fd((int)x[0], 0) & GM_RDONLY)) return -30;
  switch (nr) {
    case 5: case 6: case 8: case 9: case 11: case 12: case 14: case 15: case 43: case 45: first = 0; break;
    case 33: case 34: case 35: case 48: case 439: case 53: case 54: case 56: case 78: case 79: case 264: case 291: first = 1; break;
    case 36: first = 0; second = 2; break;
    case 37: case 38: case 276: first = 1; second = 3; break;
    case 88:  // utimensat, including a bare fd
      if (x[2]) {
        int64_t *t = args->times;
        if (copy_from_guest(x[2], t, sys_x86_nr == 132 ? 16 : sizeof args->times)) return -14;
        if (sys_x86_nr == 132) {  // utime
          t[2] = t[1];
          t[1] = t[3] = 0;
        } else if (sys_x86_nr == 235 || sys_x86_nr == 261) {  // utimes, futimesat
          if ((uint64_t)t[1] >= 1000000 || (uint64_t)t[3] >= 1000000) return -22;
          t[1] *= 1000;
          t[3] *= 1000;
        }
      }
      if (!x[1]) { args->path[1] = NULL; return 0; }
      first = 1;
      break;
    case 200: case 203:
      return copy_from_guest(x[1], args->addr, x[2] < sizeof args->addr ? x[2] : sizeof args->addr);
    case 207:  // recvfrom, including a SEQPACKET peer
      if (!x[4] || (x[3] & 0x2000)) return 0;
      if (copy_from_guest(x[5], &args->namelen, 4) || guest_writable(x[5], 4)) return -14;
      return (int32_t)args->namelen < 0 ? -22 : 0;  // (the name written after, as far as there is one)
    case 279: {  // memfd_create, at most 249 bytes; flags Linux has (with MFD_HUGETLB, its page size bits), not
      // NOEXEC_SEAL and EXEC both
      uint32_t f = (uint32_t)x[1];
      if ((f & ~(0x1fu | ((f & 4) ? 0x3fu << 26 : 0))) || (f & 0x18) == 0x18) return -22;
      int r = guest_str(x[0], args->names[0], 250);
      args->path[0] = args->names[0];
      return r == -36 ? -22 : r;
    }
    case 441: return x[3] ? copy_from_guest(x[3], args->times, 16) : 0;  // epoll_pwait2
    case 71: case 76: case 285: {  // sendfile, splice and copy_file_range
      uint64_t in = nr == 71 ? x[2] : x[1], out = nr == 71 ? 0 : x[3];
      if (in && (copy_from_guest(in, &args->in, 8) || guest_writable(in, 8))) return -14;
      if (out && (copy_from_guest(out, &args->out, 8) || guest_writable(out, 8))) return -14;
      return 0;
    }
    default: return 0;
  }
  args->path[first] = args->names[0];
  int r = sys_path_override && nr == 56 ? (strlcpy(args->names[0], sys_path_override, sizeof args->names[0]), 0)
                                        : guest_str(x[first], args->names[0], sizeof args->names[0]);
  if (!r && nr == 291) r = path_flags(nr, x);  // (statx: its name read first)
  if (!r && second >= 0) {
    args->path[second] = args->names[1];
    r = guest_str(x[second], args->names[1], sizeof args->names[1]);
  }
  // (openat2's own walk has kept to the root already)
  int mounted = gm_active();
  if (!r && (sys_rooted() || mounted) && !(sys_path_override && nr == 56)) r = sys_root_args(args, nr, x);
  return r || !mounted ? r : gm_args(args, nr, x);
}

// socket(2)'s arguments, checked in Linux's order before Darwin sees them (the sandbox
// answers an unknown family with EPERM). Families here: unix, inet, inet6, netlink.
static int sock_args(int fam, uint32_t type, int proto) {
  if (type & ~(uint32_t)(0xf | 04000 | 02000000)) return -22;  // EINVAL: flags beyond NONBLOCK and CLOEXEC
  if (fam < 0 || fam >= 46) return -97;                          // EAFNOSUPPORT
  int t = (int)(type & 0xf);
  if (t > 10) return -22;
  if (fam != 1 && fam != 2 && fam != 10 && fam != 16) return -97;
  if (fam == 1) {
    if (proto && proto != 1) return -93;                          // EPROTONOSUPPORT
    return t == 1 || t == 2 || t == 3 || t == 5 ? 0 : -94;        // ESOCKTNOSUPPORT
  }
  if (fam == 16) return t == 2 || t == 3 ? 0 : -94;
  if (proto < 0 || proto >= 263) return -22;
  // inet's table: stream is tcp (or mptcp), datagram udp (udplite, ping), raw any protocol but 0
  switch (t) {
    case 1: return !proto || proto == 6 || proto == 262 ? 0 : -93;
    case 2: return !proto || proto == 17 || proto == 136 || proto == 1 || proto == 58 ? 0 : -93;
    case 3: return proto ? 0 : -93;
    default: return -94;
  }
}
// name_to_handle_at's answer for the file l, its handle at va and its mount's id at
// id_va (64 bits, unique): EOVERFLOW with the size it takes when the caller's has no room, as Linux's
int64_t handle_out(uint64_t va, uint64_t id_va, int unique, const struct lstat *l, unsigned mount_id) {
  uint32_t h[5];
  if (copy_from_guest(va, h, 8)) return -14;
  if (h[0] > 128) return -22;
  uint64_t id = mount_id;
  int fits = h[0] >= 12;
  h[0] = 12; h[1] = 0x81;
  memcpy(h + 2, &l->ino, 8);
  h[4] = (uint32_t)l->dev;
  if (copy_to_guest(id_va, &id, unique ? 8 : 4) || copy_to_guest(va, h, fits ? 20 : 4)) return -14;
  return fits ? 0 : -75;
}
// a device node or a socket's file opened: the Mac's device at hp (0) for one every container may use, by its
// number; EPERM another, as the device cgroup Docker gives a container answers; a socket's ENXIO
static int node_open(uint32_t mode, uint64_t rdev, char *hp) {
  static const struct { uint32_t minor; const char *host; } mem[] = {{3, "/dev/null"}, {5, "/dev/zero"}, {8, "/dev/random"}, {9, "/dev/urandom"}};
  if (S_ISSOCK(mode)) return -6;
  if (S_ISCHR(mode) && (rdev >> 8) == 1)
    for (size_t k = 0; k < sizeof mem / sizeof *mem; k++) if (mem[k].minor == (rdev & 0xff)) { strlcpy(hp, mem[k].host, 4096); return 0; }
  return -1;
}
#define OPEN_LOOKS 1000  // an open's lookups, while others change the name it opens
void sys_dispatch(ctx_t *c) {
  uint64_t *x = c->x;
  int64_t r = -38;
  char p1[4096], p2[4096];
  struct mount_entry *opening = NULL;
  struct socket_binding binding = {0};
  struct guest_idmap *previous_idmap = sys_active_idmap;
  int reopened = 0;
  int nr = (int)x[8];
  DBG("sys %d (%llx, %llx, %llx, %llx, %llx) pc=%llx lr=%llx\n", nr, x[0], x[1], x[2], x[3], x[4], c->pc, x[30]);
#define A0 x[0]
#define A1 x[1]
#define A2 x[2]
#define A3 x[3]
#define A4 x[4]
#define A5 x[5]
  if (__atomic_load_n(&sp_count, __ATOMIC_RELAXED) && sp_call(c, &r)) {  // a call on a SEQPACKET socket (seqpacket.c)
    DBG("  -> %lld (seqpacket)\n", (long long)r);
    sun_done();
    x[0] = (uint64_t)r;
    return;
  }
  if ((nr >= 62 && nr <= 70) || nr == 286 || nr == 287) {
    int64_t size = gpu_dma_size((int)A0);
    if (size >= 0) {
      r = nr == 62 && !A1 && (A2 == SEEK_SET || A2 == SEEK_END) ? (A2 == SEEK_END ? size : 0) : -EINVAL;
      sun_done();
      x[0] = (uint64_t)r;
      return;
    }
    if (nr != 62 && (snd_pcm_fd((int)A0) || gpu_sync_fd((int)A0))) {
      sun_done();
      x[0] = (uint64_t)-EINVAL;
      return;
    }
  }
  switch (nr) {
    case 59: { int fds[2]; r = R(pipe(fds)); if (!r) { pipe_cap_forget(fds[0]); tee_forget(fds[0]); tee_created(fds[0], fds[1]); if (A1 & 02000000) { fcntl(fds[0], F_SETFD, FD_CLOEXEC); fcntl(fds[1], F_SETFD, FD_CLOEXEC); }
        if (A1 & 04000) { fcntl(fds[0], F_SETFL, O_NONBLOCK); fcntl(fds[1], F_SETFL, O_NONBLOCK); }
        int g[2];
        if ((r = adopt(fds, 2, g))) break;  // (adopt closes both on failure)
        guest_io_copy(c->io, g, sizeof g); } break; }
    case 199: { int sv[2], seq = (int)A0 == AF_UNIX && (A1 & 0xf) == 5;  // SOCK_SEQPACKET: a stream pair standing for one
      if ((r = sock_args((int)A0, (uint32_t)A1, (int)A2))) break;
      if ((int)A0 != AF_UNIX) { r = -95; break; }  // EOPNOTSUPP: only unix sockets come in pairs
      r = R(socketpair((int)A0, seq ? SOCK_STREAM : (int)A1 & 0xf, (int)A2, sv));
      if (!r) { for (int k = 0; k < 2; k++) { if (A1 & 02000000) fcntl(sv[k], F_SETFD, FD_CLOEXEC); if (A1 & 04000) fcntl(sv[k], F_SETFL, O_NONBLOCK);
          int one = 1; setsockopt(sv[k], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one); so_new(sv[k], (int)A0, (int)A1 & 0xf, (int)A2); so_unix_room(sv[k], (int)A0, (int)A1 & 0xf); }
        if (seq && ((r = sp_new(sv[0])) || (r = sp_new(sv[1])))) { sp_forget(sv[0]); close(sv[0]); close(sv[1]); break; }
        int g[2];
        uint64_t refs[2] = {sp_ref(sv[0]), sp_ref(sv[1])};
        if ((r = adopt(sv, 2, g))) { sp_forget_if(sv[0], refs[0]); sp_forget_if(sv[1], refs[1]); break; }  // (closed already: their numbers may be another's)
        guest_io_copy(c->io, g, sizeof g); }
      break; }
    case 25: { // fcntl
      int fd = (int)A0, cmd = (int)A1;
      switch (cmd) {
        case 0: case 1030:
          r = R(fcntl(fd, cmd ? F_DUPFD_CLOEXEC : F_DUPFD, (int)A2));
          if (r >= 0) { so_copy(fd, (int)r); memfd_copy(fd, (int)r); tee_copy(fd, (int)r); }
          break;
        case 1: r = R(fcntl(fd, F_GETFD)); break;
        case 8: r = R(fcntl(fd, F_SETOWN, (int)A2)); break;   // F_SETOWN
        case 9: r = R(fcntl(fd, F_GETOWN)); break;            // F_GETOWN
        case 2: r = R(fcntl(fd, F_SETFD, (int)A2)); break;
        case 3: if ((r = efd_flags(fd, 0, 0)) >= 0) break;
          r = sys_fd_getfl(fd); r = r < 0 ? R(-1) : oflags_d2l((int)r & ~sys_fd_marks(fd)) | largefile(fd); break;  // (a place's mark: not the guest's)
        case 4: if ((r = efd_flags(fd, 1, (A2 & 04000) != 0)) >= 0) { r = 0; break; }
          r = R(sys_fd_setfl(fd, oflags_l2d((int)A2) & (O_APPEND | O_NONBLOCK))); break;  // (a place's mark kept)
        case 5: case 6: case 7: case 36: case 37: case 38: {  // record locks: the host's, for a caller without a VM (tests); a guest's are vm/reclock.c's
          // Linux: short type, short whence, off_t start, off_t len, pid_t pid; types RD 0, WR 1, UN 2
          _Alignas(8) uint8_t g[32];
          if (copy_from_guest(A2, g, sizeof g)) { r = -14; break; }
          struct flock fl = {0};
          int lt = *(int16_t *)g;
          fl.l_type = lt == 0 ? F_RDLCK : lt == 1 ? F_WRLCK : F_UNLCK;
          fl.l_whence = *(int16_t *)(g + 2);
          fl.l_start = *(int64_t *)(g + 8);
          fl.l_len = *(int64_t *)(g + 16);
          int dc = (cmd == 5 || cmd == 36) ? F_GETLK : (cmd == 6 || cmd == 37) ? F_SETLK : F_SETLKW;
          r = R(fcntl(fd, dc, &fl));
          if (!r && dc == F_GETLK) {
            *(int16_t *)g = fl.l_type == F_RDLCK ? 0 : fl.l_type == F_WRLCK ? 1 : 2;
            *(int16_t *)(g + 2) = fl.l_whence; *(int64_t *)(g + 8) = fl.l_start; *(int64_t *)(g + 16) = fl.l_len;
            *(int32_t *)(g + 24) = cmd == 36 ? -1 : fl.l_pid;
            r = copy_to_guest(A2, g, sizeof g);
          }
          break;
        }
        case 1031: case 1032: {  // F_SETPIPE_SZ, F_GETPIPE_SZ: round up to a power of two of pages
          struct stat st;
          if (fstat(fd, &st) || !S_ISFIFO(st.st_mode) || sys_fd_anon(fd) || device_stat(&st)) { r = -9; break; }  // EBADF: no pipe
          if (cmd == 1032) { r = pipe_cap(fd); break; }
          if ((uint32_t)A2 > 0x80000000u) { r = -22; break; }  // (no page-sized power of two holds it)
          if ((uint32_t)A2 > (1u << 20)) { r = -1; break; }
          uint64_t want = 4096;
          while (want < (uint32_t)A2) want <<= 1;
          if ((int64_t)want < st.st_size) { r = -16; break; }  // EBUSY: smaller than what it holds (the Mac's fstat: its count, either end)
          r = pipe_cap_set(fd, (uint32_t)want);
          if (!r) r = (int64_t)want;
          break;
        }
        case 1024: case 1025: r = sys_lease(fd, cmd == 1024, (int)A2); break;  // F_SETLEASE, F_GETLEASE
        default: unsupported_note(U_FCNTL, cmd, 0); r = -22;
      }
      break;
    }
    case 29: r = do_ioctl((int)A0, (uint32_t)A1, A2); break;  // (an unsigned int, as Linux's: a libc's int request may come sign-extended)
    case 33: {  // mknodat; a device (CAP_MKNOD's to make) or a socket only in the name store and tmpfs mounts:
      // the Mac's user makes none in a bind mount
      unsigned mode = (unsigned)A2, type = mode & 0170000;
      // (a type there is none of, or a directory or link: EINVAL, as Linux's)
      if (type && type != 0010000 && type != 0100000 && type != 0020000 && type != 0060000 && type != 0140000) { r = -22; break; }
      int dev = type == 0020000 || type == 0060000, node = dev || type == 0140000;
      uint64_t rdev = dev ? (uint32_t)A3 : 0;
      if (dev && !(type == 0020000 && !rdev) && !ids_cap(27)) { r = -1; break; }  // (0:0, overlayfs's whiteout, anyone's)
      if (sys_ns_on() && (r = ov_ns_create((int)A0, c->args->path[1], (type ? type : 0100000) | (mode & 07777), rdev, NULL, NULL)) != 1) break;
      if ((r = at_path_w((int)A0, c->args->path[1], p1, OV_CREATE))) break;
      if (node && !tmpfs_holds(p1, -1)) { r = -1; break; }
      const char *b; int d = parent_fd(p1, &b);
      if (d < 0) { r = top_exists(p1) ? -17 : R(-1); break; }
      // (the set-ID bits recorded after: the Mac makes no FIFO set-group-ID for a group its user is not in)
      mode_t um = __atomic_load_n(guest_umask(), __ATOMIC_RELAXED);
      if (type == 0010000) r = R(mkfifoat(d, b, mode & 01777 & ~um));
      else {
        int f = openat(d, b, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode & 01777 & ~um);
        if (f < 0) r = R(-1);
        else {
          r = node ? tmp_node_add_fd(f, type, rdev) : 0;
          if (r) unlinkat(d, b, 0);
          close(f);
        }
      }
      close(d);
      if (r) break;
      if (!r) guest_made_mode(p1, -1, mode);
      struct stat ms;
      if (!r && (mode & 06000) && !fstatat(AT_FDCWD, p1, &ms, NFA)) set_mode(p1, -1, (guest_mode(&ms, p1, -1) & 01777) | (mode & 06000));  // (the guest's mode: the host's may be kept usable)
      if (!r) owned_by_creator_asked(p1, -1, (int)(mode & 07777));
      break;
    }
    case 34:
      if (cgroup_writable() && !(r = at_path((int)A0, c->args->path[1], p1, 0)) && cgroup_host_rel(p1)) { r = cgroup_mkdir(p1); break; }
      if (sys_ns_on() && (r = ov_ns_create((int)A0, c->args->path[1], S_IFDIR | ((mode_t)A2 & 07777), 0, NULL, NULL)) != 1) break;
      if (!(r = at_path_w((int)A0, c->args->path[1], p1, OV_CREATE)) && !(r = R(mkdir_nfa(p1, (mode_t)A2 & 07777 & ~__atomic_load_n(guest_umask(), __ATOMIC_RELAXED))))) { guest_made_mode(p1, -1, (mode_t)A2); owned_by_creator(p1, -1); if (sys_ov_on()) ov_made_dir(p1); } break;
    case 35: {
      int dir = (A2 & 0x200) != 0;
      // "x/." and "x/..": no name to remove, as Linux's: EINVAL and ENOTEMPTY for rmdir, EISDIR for unlink (and the root: EBUSY)
      if ((r = sys_last_dot((int)A0, c->args->path[1]))) { if (r > 0) r = !dir ? -21 : r == 1 ? -22 : r == 2 ? -39 : -16; break; }
      if ((r = sys_slash_entry((int)A0, c->args->path[1]))) break;  // ("link/": ENOTDIR, the link's target left as it is)
      if (dir && cgroup_writable() && !(r = at_path((int)A0, c->args->path[1], p1, 0)) && cgroup_host_rel(p1)) { r = cgroup_rmdir(p1); break; }
      if (sys_ov_on() && (r = ov_unlink((int)A0, c->args->path[1], dir)) != 1) break;
      if ((r = at_path_w((int)A0, c->args->path[1], p1, OV_ENTRY)) && r != -30) break;
      { struct mtop m; int e; sys_lookup_place(p1, &m); if ((e = sys_busy_unlink(&m, dir))) { r = e; break; } }  // (a mount's place: EBUSY, before its own EROFS)
      if (!r) r = R(unlinkat(AT_FDCWD, p1, (dir ? AT_REMOVEDIR : 0) | NFA));
      struct stat us;
      if (r == -1 && !dir && !fstatat(AT_FDCWD, p1, &us, AT_SYMLINK_NOFOLLOW) && S_ISDIR(us.st_mode)) r = -21;  // EISDIR (the Mac's EPERM)
      if (!r && dir) sys_dc_invalidate();  // a directory gone: its name may be a symlink next (after, never before)
      break;
    }
    case 36: if (sys_ns_on() && (r = ov_ns_create((int)A1, c->args->path[2], S_IFLNK | 0777, 0, c->args->path[0], NULL)) != 1) break;
      if (!(r = at_path_w((int)A1, c->args->path[2], p1, OV_CREATE)) && !(r = R(symlink_nfa(c->args->path[0], p1)))) owned_by_creator(p1, -1); break;
    case 37:
      if (memfd_tmpfile_any() && (((A4 & 0x1000) && !c->args->path[1][0]) || ((A4 & 0x400) && !strncmp(c->args->path[1], "/proc/", 6)))) {
        // an O_TMPFILE file's descriptor, by AT_EMPTY_PATH or its /proc link followed (/dev/fd/N: vm/procfs.c)
        int src = (int)A0;
        if (c->args->path[1][0]) src = !at_path((int)A0, c->args->path[1], p1, 1) && !strncmp(p1, "/dev/fd/", 8) ? atoi(p1 + 8) : -1;
        if (src >= 0 && memfd_tmpfile_mount(src) >= 0) {
          if (sys_ns_on()) {
            struct ovr dest;
            int layer = ov_at((int)A2, c->args->path[3], OV_CREATE, &dest);
            if (layer <= 0) { r = layer ? layer : -18; break; }  // a tmpfs file cannot be linked into the name store
          }
          if (!(r = at_path_w((int)A2, c->args->path[3], p2, OV_CREATE))) r = memfd_tmpfile_name(src, p2);
          break;
        }
      }
      if (sys_ns_on()) {
        struct ovr d;
        uint64_t ino;
        int a = ov_ns_entry((int)A0, c->args->path[1], (A4 & 0x400) ? 1 : 0, &ino, NULL), b = ov_at((int)A2, c->args->path[3], OV_CREATE, &d);
        if (a < 0) { r = a; break; }
        if (b < 0) { r = b; break; }
        if (a != b) { r = -18; break; }  // EXDEV: one in the layers, one in a mount
        if (!a) {
          if (d.where) { r = -17; break; }
          // (its parent made in root, a whiteout of its name gone: as ov_ns_create_at prepares one)
          char hp[4096];
          if ((r = ov_host_path((int)A2, c->args->path[3], OV_CREATE, 1, hp)) && r != -95 && r != -2) break;
          uint64_t p;
          const char *nm;
          size_t nl;
          r = ov_ns_parent(d.canon, d.cl, &p, &nm, &nl) ? -2 : ns_link(ov_ns(), ino, p, nm, nl);
          ov_bump();
          break;
        }
      }
      if (!(r = at_path((int)A0, c->args->path[1], p1, 0)) && !(r = at_path_w((int)A2, c->args->path[3], p2, OV_CREATE))) r = R(linkat(AT_FDCWD, p1, AT_FDCWD, p2, NFA));
      if (r == -1 && (!strncmp(c->args->path[1], "/proc/", 6) || !strncmp(c->args->path[1], "/sys/", 5))) r = -18;  // (another filesystem's: EXDEV)
      break;
    case 38: case 276: {
      unsigned fl = nr == 276 ? (unsigned)A4 : 0;
      if (fl & ~3u) { r = -22; break; }
      // "." or ".." (or the root) as either name: EBUSY, as Linux's (EEXIST for a new name not to be replaced)
      { int d1 = sys_last_dot((int)A0, c->args->path[1]), d2 = d1 < 0 ? 0 : sys_last_dot((int)A2, c->args->path[3]);
        if (d1 < 0 || d2 < 0) { r = d1 < 0 ? d1 : d2; break; }
        if (d1 || d2) {  // (the other name's walk to its parent first)
          if ((r = !d1 ? sys_parent_err((int)A0, c->args->path[1]) : !d2 ? sys_parent_err((int)A2, c->args->path[3]) : 0)) break;
          r = !d1 && (fl & 1) ? -17 : -16;
          break;
        } }
      if ((r = sys_slash_entry((int)A0, c->args->path[1])) || (r = sys_slash_entry((int)A2, c->args->path[3]))) break;  // ("link/": ENOTDIR)
      if (sys_ov_on() && (r = ov_rename((int)A0, c->args->path[1], (int)A2, c->args->path[3], fl)) != 1) break;
      {  // a mount's place (its lookup's own): EBUSY, in Linux's order of errors, before EROFS
        struct mtop m1, m2;
        int ro1, ro2;
        if ((ro1 = r = at_path_w((int)A0, c->args->path[1], p1, OV_ENTRY)) && r != -30) break;
        sys_lookup_place(p1, &m1);
        if ((ro2 = r = at_path_w((int)A2, c->args->path[3], p2, OV_ENTRY)) && r != -30) break;
        sys_lookup_place(p2, &m2);
        size_t l1 = strlen(c->args->path[1]), l2 = strlen(c->args->path[3]);
        if ((r = sys_busy_rename(&m1, &m2, l1 && c->args->path[1][l1 - 1] == '/', l2 && c->args->path[3][l2 - 1] == '/', fl)) != 1) break;
        if ((r = ro1 ? ro1 : ro2)) break;
      }
      { const char *d = c->args->path[3]; size_t dl = strlen(d); struct stat ss;  // "x/" as a non-directory's new name: ENOTDIR
        if (!(fl & 2) && dl && d[dl - 1] == '/' && !fstatat(AT_FDCWD, p1, &ss, NFA) && !S_ISDIR(ss.st_mode)) { r = -20; break; } }  // (an exchange's: x itself)
      r = R(renameatx_np(AT_FDCWD, p1, AT_FDCWD, p2, (fl ? ((fl & 1) ? RENAME_EXCL : RENAME_SWAP) : 0) | RENAME_NOFOLLOW_ANY));
      if (!r) sys_dc_invalidate();  // a directory may have moved off its name
      break;
    }
    case 32: r = R(flock((int)A0, (int)A1)); break;  // (the host's, as record locks above)
    case 43: case 44: { struct statfs sf; int rr;
      if (nr == 43 && sys_ov_on()) {
        struct ovr o;
        int ir = ov_at(-100, c->args->path[0], 1, &o);  // (a relative path from the working directory)
        if (ir < 0) { r = ir; break; }
        if (ir == 0 && o.where == 0) { r = -2; break; }
        if (ir == 0) strlcpy(p1, root, sizeof p1);
        else if (o.host[0]) strlcpy(p1, o.host, sizeof p1);  // (in a mount, walked already)
        else if ((r = sys_resolve(c->args->path[0], p1, 1))) break;
        rr = statfs(p1, &sf);
      } else if (nr == 43) { if ((r = sys_resolve(c->args->path[0], p1, 1))) break; rr = statfs(p1, &sf); } else rr = fstatfs((int)A0, &sf);
      if (rr < 0) { r = R(-1); break; }
      uint64_t o[15] = {0};
      o[0] = 0xEF53; o[1] = sf.f_bsize; o[2] = sf.f_blocks; o[3] = sf.f_bfree; o[4] = sf.f_bavail; o[5] = sf.f_files; o[6] = sf.f_ffree;
      o[8] = 255; o[9] = sf.f_bsize;
      tmpfs_statfs(nr == 43 ? p1 : NULL, (int)A0, o);
      proc_statfs(nr == 43 ? p1 : NULL, (int)A0, o);
      if (nr == 43 ? c->args->on_overlay : go_fd((int)A0)) o[0] = 0x794c7630;  // OVERLAYFS_SUPER_MAGIC
      o[10] |= nr == 43 ? gm_statfs_flags(c->args->mount_flags, c->args->mount_id != 0)
                        : gm_statfs_flags(gm_fd((int)A0, 0), gm_fd((int)A0, 1) != 0);
      r = copy_to_guest(A1, o, sizeof o); break; }
    case 45: if ((r = sys_resolve(c->args->path[0], p1, 1)) == -95) { r = -21; break; }  // (a name store's directory: no host file)
      { struct stat ts; if (!r && read_only_found(p1) && !fstatat(AT_FDCWD, p1, &ts, NFA) && S_ISREG(ts.st_mode)) { r = -30; break; } }
      if (!r && (int64_t)A1 >= 0) r = fsize_ok(-1, A1);
      if (!r && !(r = R(truncate_nfa(p1, (off_t)A1)))) setid_truncated(p1); break;
    case 46: if ((int64_t)A1 >= 0 && (r = fsize_ok((int)A0, A1))) break;
      r = R(tmpfs_truncate((int)A0, A1, 0)); break;
    case 48: case 439: {  // faccessat: the guest's permissions judged already (sys/perm.c); here what is there, and
      // X_OK from the mode bits (the sandbox treats an X_OK probe as an exec); faccessat2's flags Linux has
      // (AT_SYMLINK_NOFOLLOW, AT_EACCESS, AT_EMPTY_PATH), others EINVAL
      if (nr == 439 && (A3 & ~0x1300ull)) { r = -22; break; }
      int walked = 0;  // (in a mount: p1 found by the layers' lookup already)
      if (sys_ov_on()) {
        struct ovr o;
        int ir = ov_at((int)A0, c->args->path[1], 1, &o);
        if (ir < 0) { r = ir; break; }
        if (ir == 1 && o.host[0]) { strlcpy(p1, o.host, sizeof p1); walked = 1; }
        if (ir == 0 && o.where == 0) { r = -2; break; }
        if (ir == 0 && o.where == 2) { r = 0; break; }  // the image's (writable too: a write copies it up)
        if (ir == 0 && sys_ns_on()) { r = (A2 & 1) && !S_ISDIR(o.ust.st_mode) && !(o.ust.st_mode & 0111) ? -13 : 0; break; }
      }
      if (!walked && (r = at_path((int)A0, c->args->path[1], p1, 1))) break;
      int mode = (int)A2;
      if (mode & 1) { struct stat xs; if (fstatat(AT_FDCWD, p1, &xs, NFA) < 0) { r = R(-1); break; } if (!S_ISDIR(xs.st_mode) && !(xs.st_mode & 0111)) { r = -13; break; } }
      struct stat ws;
      if ((mode & 2) && read_only_found(p1) && !cgroup_control_writable(p1) && !fstatat(AT_FDCWD, p1, &ws, NFA) && (S_ISREG(ws.st_mode) || S_ISDIR(ws.st_mode))) { r = -30; break; }  // EROFS, before the mode
      r = R(faccessat(AT_FDCWD, p1, mode & ~1, NFA));
      break;
    }
    case 52: r = fd_read_only((int)A0) ? -30 : R(set_mode(NULL, (int)A0, (mode_t)A1)); break;
    case 53: {  // fchmodat (fchmodat2's, sys_nofollow its AT_SYMLINK_NOFOLLOW: a symlink's mode EOPNOTSUPP)
      int nf = sys_nofollow;
      sys_nofollow = 0;
      if (sys_ns_on()) {
        uint64_t ino;
        struct stat st;
        if ((r = ov_ns_entry((int)A0, c->args->path[1], !nf, &ino, &st)) < 0) break;
        if (!r && nf && S_ISLNK(st.st_mode)) { r = -95; break; }
        if (!r && !S_ISREG(st.st_mode)) { r = ns_chmod(ov_ns(), ino, (uint32_t)A2); ov_bump(); break; }
      }
      if ((r = at_path_w((int)A0, c->args->path[1], p1, !nf))) break;
      struct stat ls;
      r = nf && !lstat(p1, &ls) && S_ISLNK(ls.st_mode) ? -95 : R(set_mode(p1, -1, (mode_t)A2));
      break;
    }
    case 54: { // fchownat: recorded, not applied
      const char *gp = c->args->path[1];
      if (!gp[0] && (A4 & 0x1000)) { r = fd_read_only((int)A0) ? -30 : R(set_owner(NULL, (int)A0, (int32_t)A2, (int32_t)A3)); break; }
      if (sys_ns_on()) {
        uint64_t ino;
        struct stat st;
        if ((r = ov_ns_entry((int)A0, gp, !(A4 & 0x100), &ino, &st)) < 0) break;
        if (!r && !S_ISREG(st.st_mode)) {  // (a directory's, a link's: the ids alone; a regular file's loses its set-ID bits too, below)
          r = ns_chown(ov_ns(), ino, (int32_t)A2 == -1 ? st.st_uid : (uint32_t)A2, (int32_t)A3 == -1 ? st.st_gid : (uint32_t)A3);
          if (!r && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && (st.st_mode & (S_ISUID | S_ISGID))) {
            uint32_t m = st.st_mode & 07777, kill = (m & S_ISUID) | ((m & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP) ? S_ISGID : 0);
            if (kill) r = ns_chmod(ov_ns(), ino, m & ~kill);
          }
          ov_bump();
          break;
        }
      }
      if (!(r = at_path_w((int)A0, gp, p1, !(A4 & 0x100)))) r = R(set_owner(p1, -1, (int32_t)A2, (int32_t)A3));
      break;
    }
    case 55: r = fd_read_only((int)A0) ? -30 : R(set_owner(NULL, (int)A0, (int32_t)A1, (int32_t)A2)); break;
    case 56: { // openat
      DBG("open %s\n", c->args->path[1]);
      dkl_open_created = dkl_open_tty = 0;
      if (c->args->mount_id && (r = gm_open_begin(&opening, c->args->mount_id, -1, (unsigned)A2))) break;
      if ((A2 & 020000000) && !(A2 & 010000000)) { r = tmpfile_open((int)A0, c->args->path[1], (int64_t)A2, (int64_t)A3, p1); break; }  // O_TMPFILE
      { const char *gp = c->args->path[1]; size_t gl = strlen(gp); if ((A2 & 0100) && gl && gp[gl - 1] == '/') { r = sys_create_slash((int)A0, gp); break; } }
      // a name store's entry made, removed or replaced between the lookup and what is done by it, by another
      // thread or a container on the same volume: looked up again, its permissions judged again (it may be
      // another's file now). As many times as no race lasts: what stays so is the call's error
      int looks = 0;
    look_again:
      if (looks) { ov_bump(); if ((r = perm_gate(c))) break; }  // (the change may be committed and not yet in the generation)
      char place[4096] = "";  // (in a mount: the guest path it is opened by, for a directory mounted twice)
      // an image's file reopened by its descriptor (/dev/fd/N, ov_resolve's held): what is opened is
      // checked to be that file (the image's entry's copy, or the copy it had) before anything of it
      // changes, O_TRUNC only then; another file put at its path meanwhile is ENOENT, untouched
      int dev = 0;  // (a device node's: p1 the Mac's own, node_l and node_g what the guest has there)
      struct lstat node_l;
      char node_g[4096];
      int held = 0, ns_new = 0, ns_fd = -1, ns_found = 0;  // (ns_new: made in the name store just now, its host file at p1, open as ns_fd; ns_found: there already)
      uint64_t held_ino = 0;
      struct stat held_st = {0};
      if (dkl_open_host[0]) { strlcpy(p1, dkl_open_host, sizeof p1); dkl_open_host[0] = 0; strlcpy(place, dkl_open_place, sizeof place); }  // (resolved already: vm/'s /proc)
      else if (sys_ov_on()) {  // the layers: what only the image has, and is opened to read, is a vfd
        const char *gp = c->args->path[1];
        int follow = !(A2 & 0100000) && !((A2 & 0300) == 0300), wr = (A2 & 3) || (A2 & 01100);
        struct ovr o;
        // the lookup and the image's open file it makes, between no rename's (or removal's) move and its
        // bookkeeping of open files (ov_names_lock): an open file is at the name it was found by
        ov_names_lock(0);
        int ir = ov_at((int)A0, gp, follow, &o), early = 0;
        if (ir < 0) early = ir;
        else if (ir == 0) {
          uint32_t m = o.where == 1 ? o.ust.st_mode : o.where == 2 ? idx_mode(o.e) : 0;
          if (wr && ov_tree_ro(o.canon, o.cl)) early = -30;
          else if (o.where == 0 && !(A2 & 0100)) early = -2;
          else if (o.where && (A2 & 0300) == 0300) early = -17;
          else if (o.where && (A2 & 040000) && !S_ISDIR(m)) early = -20;
          else if (o.where && S_ISLNK(m) && !(A2 & 010000000)) early = -40;  // O_NOFOLLOW on a symlink
          else {
            int merged = o.where == 1 && S_ISDIR(m) && o.e && S_ISDIR(idx_mode(o.e)) && !(o.ust.st_flags & UF_OPAQUE) && ov_lower_visible(o.canon, o.cl);
            // (a name store's: a directory, a link (O_PATH), anything without a host file opened as one of the image's is)
            int ns_own = sys_ns_on() && o.where == 1 && !S_ISREG(m) && (!S_ISFIFO(m) || (A2 & 010000000));
            if (ns_own && wr && S_ISDIR(m)) early = -21;
            else if (ns_own && !S_ISDIR(m) && !S_ISLNK(m) && !(A2 & 010000000)) {  // (a device every container has, or not opened)
              if ((early = node_open(m, (uint64_t)o.ust.st_rdev, p1)) == 0) {
                dev = 1;
                ov_upper_lstat(&o, &node_l);
                strlcpy(node_g, o.canon, sizeof node_g);
              }
            }
            else if (!wr && ((o.where == 2 && (S_ISREG(m) || S_ISDIR(m) || S_ISLNK(m))) || merged || ns_own)) { r = vfd_open(&o, (int)A2); early = 1; }
            else if (sys_ns_on() && o.where == 0) {  // O_CREAT: made in the store, opened below as one there
              if (!(A2 & 040000)) ov_open_fl = oflags_l2d((int)A2 & ~01700);  // (O_DIRECTORY: opened by its path, for the error)
              early = ov_ns_create_at(&o, S_IFREG | ((uint32_t)A3 & 07777), 0, NULL, p1, NULL);
              if (!early) { ns_new = 1; ns_fd = ov_opened; }
              ov_open_fl = ov_opened = -1;
            }
          }
        }
        ov_names_unlock();
        if (early == 1) break;  // (the vfd)
        if (early == -17 && !(A2 & 0200) && looks++ < OPEN_LOOKS) goto look_again;  // (O_CREAT alone: made meanwhile, that one opened)
        if (early) { r = early; break; }
        if (ns_new || dev) {}
        else if (ir == 0) {
          if ((r = ov_host_of(&o, wr, p1))) {
            if ((r == -95 || r == -2) && sys_ns_on() && !o.held && looks++ < OPEN_LOOKS) goto look_again;  // (gone meanwhile)
            break;
          }
          if (o.held == 1) { held = 1; held_ino = o.e->st.ino; }
          else ns_found = sys_ns_on();
        } else if (o.host[0]) {  // (in a mount, walked already; O_CREAT|O_EXCL: a link itself, as Linux)
          if (o.held == 4) {
            if (A2 & 040000) { r = -20; break; }
            if ((A2 & 0300) == 0300) { r = -17; break; }
            if (A2 & 010000000) { r = vfd_open(&o, (int)A2); break; }
            held = 4;  // stable private link to the exact FIFO, opened with the requested blocking mode
          }
          if (o.held == 2) { held = 2; held_st = o.ust; }
          strlcpy(p1, o.host, sizeof p1);
          strlcpy(place, o.canon, sizeof place);
        }
        else if ((r = at_path((int)A0, gp, p1, !(A2 & 0100000)))) break;
      } else if ((r = at_path((int)A0, c->args->path[1], p1, !(A2 & 0100000)))) break;
      if (!place[0] && !sys_ov_on() && sys_mount_aliased(p1) && !sys_resolved_place(p1, place, sizeof place)) place[0] = 0;  // (without the layers: the place reached)
      if (!dkl_tty_path() && !strcmp(p1, "/dev/tty")) { r = -6; break; }  // no controlling terminal: ENXIO (sys/path.c)
      if (!strcmp(p1, "/dev/ptmx") && !(A2 & 010000000)) { dkl_open_tty = 1; r = dkl_ptmx_open((int)A2); break; }  // a pty's master (vm/tty.c)
      if (!strncmp(p1, "/dev/ttys", 9)) {
        if (dkl_pty_locked(p1)) { r = -5; break; }
        dkl_open_tty = 1;
      } else if (!strncmp(p1, "/dev/fd/", 8)) dkl_open_tty = 1;
      int sound = snd_node(p1);
      if (sound) { r = snd_open(sound, (int)A2); break; }
      if (gpu_node(p1)) { r = gpu_open((int)A2); break; }  // the GPU's render node (vm/gpu.c)
      struct stat nst;
      uint64_t nd;
      if (!dev && tmp_node_any() && (A2 & 0300) != 0300 && !lstat(p1, &nst)) {  // (one mknod made in a tmpfs mount)
        int type = tmp_node((uint64_t)nst.st_dev, nst.st_ino, &nd);
        if (type && !(A2 & 010000000)) {
          stat_d2l(&nst, &node_l, p1, -1);
          sys_host_to_guest(p1, node_g, sizeof node_g);
          if ((r = node_open((uint32_t)type, nd, p1))) break;
          dev = 1;
        }
      }
      // /proc/self/fd/N (or /dev/fd/N) of a host file or directory: the host's /dev/fd/N is a duplicate (its
      // offset the descriptor's, writable only if the descriptor is), where Linux opens the file anew (an
      // offset of its own; whatever the descriptor's mode, the file's own permissions, its mount's). The file
      // by its own path then (its mount's read-only too; a memfd's in dockless's private directory), checked
      // once open to be the same file; a file no longer there (removed, another put there) the duplicate
      // still. A socket's: ENXIO, as Linux's (none opens one)
      struct stat via_st;
      int via_fd = 0, hn = -1;
      char via_dev[24] = "";
      if (!strncmp(p1, "/dev/fd/", 8) && p1[8] && strspn(p1 + 8, "0123456789") == strlen(p1 + 8)) {
        hn = atoi(p1 + 8);
        struct guest_idmap *held_map = gm_idmap_fd_get(hn);
        int wrong_map = held_map && held_map != sys_active_idmap;
        guest_idmap_put(held_map);
        if (wrong_map) { r = -116; break; }  // an unresolved magic link must retain its mount's ownership view
        // A live overlay entry was routed through its merged name by mounted_link.
        // Never reopen the physical lower inode for writing after unlink or detach.
        if (go_fd(hn) && !(A2 & 010000000) && (A2 & (3 | 01000 | 0100))) { r = -116; break; }
        reopened = 1;
        if ((opening || gm_fd(hn, 1)) && (r = gm_open_begin(&opening, 0, hn, (unsigned)A2))) break;
        char real[PATH_MAX];
        int have = !fstat(hn, &via_st);
        if (have && !(A2 & 010000000) && (gm_fd(hn, 0) & GM_NODEV) &&
            (S_ISCHR(via_st.st_mode) || S_ISBLK(via_st.st_mode) || node_fd(hn, NULL, NULL, 0))) { r = -13; break; }
        if (have && (sound = snd_fd_node(hn))) { r = snd_open(sound, (int)A2); break; }
        if (have && gpu_pipe_st(&via_st)) { r = gpu_open((int)A2); break; }
        if (have && S_ISSOCK(via_st.st_mode)) { r = -6; break; }
        if (!(A2 & 010000000) && node_fd(hn, &node_l, node_g, sizeof node_g)) {  // (a device node's: the device opened anew)
          if ((A2 & 0300) == 0300) { r = -17; break; }
          node_fd_at(&via_st, NULL, hn, &node_l);  // (as it is now)
          if ((r = node_open(node_l.mode, node_l.rdev, p1))) break;
          dev = 1;
        }
        if (have && (S_ISREG(via_st.st_mode) || S_ISDIR(via_st.st_mode)) && fcntl(hn, F_GETPATH, real) >= 0) {
          strlcpy(via_dev, p1, sizeof via_dev);
          strlcpy(p1, real, sizeof p1);
          if (sys_mount_aliased(real)) sys_fd_place(hn, real, place, sizeof place);  // (the place the descriptor's was opened through)
          via_fd = 1;
        }
      }
      // O_CREAT through it: the file is there already (O_EXCL EEXIST, as on a link), nothing made by its
      // path, which may be gone or renamed meanwhile
      if (via_fd && (A2 & 0300) == 0300) { r = -17; break; }
      if (cgroup_live(p1)) proc_looked();
      if (cgroup_writable() && cgroup_host_rel(p1) && (A2 & 01003) && !(A2 & 010000000)) {
        if (ns_fd >= 0) close(ns_fd);
        r = cgroup_control_open(p1, (int)A2);
        if (r >= 0) fd_closed((int)r);
        break;
      }
      if ((A2 & 3) && read_only_at(p1, place[0] ? place : NULL)) { if (ns_fd >= 0) close(ns_fd); r = -30; break; }  // EROFS
      int fl = (oflags_l2d((int)A2) & ~O_NOFOLLOW) | O_NOFOLLOW_ANY | (dkl_open_tty ? O_NOCTTY : 0), created = 0;  // (ANY covers the last too; both together is EINVAL)
      // O_TRUNC with O_RDONLY, or through /dev/fd/N: the file opened first, then what it is decides, as
      // Linux has it (a directory EISDIR, a regular file truncated, EROFS on a read-only mount, a FIFO's
      // or a device's ignored), by the descriptor itself, whatever is put at its path meanwhile
      int trunc = (A2 & 01000) && (held || via_fd || !(A2 & 3));
      if (trunc) fl &= ~O_TRUNC;
      if (held) fl &= ~(O_CREAT | O_EXCL);
      if (held && held != 4) fl |= O_NONBLOCK;  // (nonblocking: a FIFO put there is not waited on)
      if (via_fd) fl &= ~(O_CREAT | O_EXCL);
      if (ns_new || ns_found) {  // (named in the store, owned already; one just made is empty: no host file made here, which would have no name)
        r = ns_fd >= 0 ? ns_fd : R(open(p1, fl & ~(O_CREAT | O_EXCL | (ns_new ? O_TRUNC : 0))));
        if (r == -2 && !ns_new && looks++ < OPEN_LOOKS) goto look_again;  // (its last name removed meanwhile)
      }
      else if ((A2 & 0100) && !held && !via_fd && read_only_at(p1, place[0] ? place : NULL)) {  // O_CREAT on a read-only mount: nothing made, as Linux has it
        struct stat es;
        if (fstatat(AT_FDCWD, p1, &es, NFA)) {  // EROFS where it would be made: in a directory there (no parent: ENOENT)
          int e = errno;
          char par[PATH_MAX];
          strlcpy(par, p1, sizeof par);
          char *sl = strrchr(par, '/');
          if (sl && sl != par) *sl = 0;
          struct stat ps;
          r = e != ENOENT ? -lerr(e) : fstatat(AT_FDCWD, par, &ps, NFA) ? -lerr(errno) : !S_ISDIR(ps.st_mode) ? -20 : -30;
        }
        else if (A2 & 0200) r = -17;                                                    // O_EXCL: EEXIST, nothing opened
        else if (S_ISDIR(es.st_mode)) r = -21;                                          // EISDIR, as O_CREAT on a directory is
        else {
          r = R(open(p1, fl & ~(O_CREAT | O_EXCL)));
          if (r == -2) r = -30;  // (gone meanwhile: it would be made)
          if (r >= 0 && !fstat((int)r, &es) && S_ISDIR(es.st_mode)) { close((int)r); r = -21; }  // (a directory swapped in meanwhile)
        }
      } else if ((A2 & 0100) && !(A2 & 0200) && !held && !via_fd) {  // O_CREAT alone: whether this call made the file, from an exclusive try
        for (int tries = 0; tries < 8; tries++) {  // (an entry removed between the two: try again)
          int h = open(p1, fl | O_EXCL, (int)(A3 & 07777 & ~__atomic_load_n(guest_umask(), __ATOMIC_RELAXED)));
          if (h >= 0) { r = h; created = 1; break; }
          if (errno != EEXIST) { r = R(h); break; }
          struct stat ds;
          if (!fstatat(AT_FDCWD, p1, &ds, NFA) && S_ISDIR(ds.st_mode)) { r = -21; break; }  // EISDIR, as O_CREAT on a directory is
          r = R(open(p1, fl & ~O_CREAT));
          if (r >= 0 && !fstat((int)r, &ds) && S_ISDIR(ds.st_mode)) { close((int)r); r = -21; }  // (one swapped in meanwhile)
          if (r != -2) break;
        }
      } else {
        r = R(open(p1, fl, (int)(A3 & 07777 & ~__atomic_load_n(guest_umask(), __ATOMIC_RELAXED))));
        created = r >= 0 && (A2 & 0100) && !held && !via_fd;  // (a file reopened by its descriptor: made before)
        // O_PATH | O_NOFOLLOW on a link: the link itself (the Mac's O_SYMLINK)
        if (r == -40 && (A2 & 010000000) && (A2 & 0100000)) r = R(open(p1, O_SYMLINK | O_RDONLY | (fl & O_CLOEXEC)));
      }
      if (via_fd && (r == -2 || r == -40 || r >= 0)) {  // (removed, or another file put at its path: the duplicate)
        struct stat vs;
        if (r < 0 || fstat((int)r, &vs) || vs.st_dev != via_st.st_dev || vs.st_ino != via_st.st_ino) {
          if (r >= 0) close((int)r);
          r = R(open(via_dev, fl & ~(O_CREAT | O_EXCL), (int)A3));
          strlcpy(p1, via_dev, sizeof p1);
          created = 0;
        }
      }
      if (r >= 0 && held && held != 4) {
        struct stat st;
        char got[24] = "", want[24];
        ssize_t gn = held == 1 ? fgetxattr((int)r, ORIGIN_XATTR, got, sizeof got - 1, 0, 0) : 0;
        snprintf(want, sizeof want, "%llx", (unsigned long long)held_ino);
        int same = held == 1 ? gn > 0 && (got[gn] = 0, !strcmp(got, want))
                             : !fstat((int)r, &st) && st.st_dev == held_st.st_dev && st.st_ino == held_st.st_ino;
        if (!same) { close((int)r); r = -2; break; }
        if (!(A2 & 04000)) fcntl((int)r, F_SETFL, fcntl((int)r, F_GETFL) & ~O_NONBLOCK);  // (the caller's blocking back)
      }
      if (r >= 0 && trunc && !created && !ns_new) {  // (one this call made: empty already, nothing to truncate)
        struct stat st, ws;
        // (a file of /proc's, coredump_filter's: its value is the process's, not its file's length; Linux's
        // O_TRUNC changes nothing of one, so neither is its file truncated)
        char fp[PATH_MAX];
        size_t pl = strlen(proc_dir);
        int got = fcntl((int)r, F_GETPATH, fp) >= 0;
        int of_proc = pl && got && !strncmp(fp, proc_dir, pl) && fp[pl] == '/';
        // (/proc/self/fd/N of a host fd is the host's /dev/fd/N, a duplicate of it, writable only if it is:
        // the file itself by its own path then, as Linux opens the file anew, its mount by that path too)
        const char *tp = got && !strncmp(p1, "/dev/fd/", 8) ? fp : p1;
        int e = fstat((int)r, &st) ? errno : S_ISDIR(st.st_mode) ? EISDIR : !S_ISREG(st.st_mode) || of_proc ? -1 : read_only_at(tp, place[0] ? place : NULL) ? EROFS
                : memfd_seal_check((int)r, 0, 0) ? EPERM : 0;  // (a memfd is only opened again through its descriptor)
        if (!e) {  // (a regular file: by a descriptor that may write, checked to be the same file)
          int w = (A2 & 3) ? (int)r : open(tp, O_WRONLY | O_NOFOLLOW_ANY | O_CLOEXEC | O_NONBLOCK);
          e = w < 0 ? errno : (w != (int)r && (fstat(w, &ws) || ws.st_dev != st.st_dev || ws.st_ino != st.st_ino)) ? ENOENT : ftruncate(w, 0) ? errno : 0;
          if (w >= 0 && w != (int)r) close(w);
        }
        if (e > 0) { close((int)r); r = -lerr(e); break; }
        trunc = e == 0;  // (truncated: the set-ID bits as after a truncating write)
      }
      if (r >= 0) {
        fd_closed((int)r);
        dkl_open_created = created || ns_new;
        if (hn >= 0) { memfd_copy(hn, (int)r); tee_copy(hn, (int)r); sys_fd_place_copy((int)r, hn); }
        if (dev) node_fd_note((int)r, &node_l, node_g);
        if (place[0]) sys_fd_place_note((int)r, p1, place);
        if (created) { guest_made_mode(NULL, (int)r, (mode_t)A3); created_set_id((int)r, (mode_t)A3); owned_by_creator_asked(NULL, (int)r, (int)(A3 & 07777)); }
        else if ((A2 & 3) || trunc) setid_opened((int)r, (A2 & 01000) != 0);  // (O_RDONLY|O_TRUNC, truncated above, too)
      }
      break;
    }
    case 61: r = do_getdents64_room((int)A0, c->io->flat.iov_base, c->io->size, A2 < 65536 ? A2 : 65536); break;
    case 62: {  // lseek (Linux's SEEK_DATA 3 and SEEK_HOLE 4 the Mac's 4 and 3)
      int wh = (int)A2 == 3 ? SEEK_DATA : (int)A2 == 4 ? SEEK_HOLE : (int)A2 > 4 ? -1 : (int)A2;
      r = wh < 0 ? -22 : wh == SEEK_DATA || wh == SEEK_HOLE ? R(seek_extent((int)A0, (off_t)A1, wh)) : R(lseek((int)A0, (off_t)A1, wh));
      if (r == 0 && A1 == 0 && A2 == 0) dir_rewound((int)A0);
      break;
    }
    case 63: case 64: case 65: case 66: case 67: case 68: case 69: case 70: case 286: case 287: {
      if (nr >= 286 && (A5 & ~0xffull)) { r = -95; break; }  // preadv2, pwritev2: RWF_ flags Linux has none of (EOPNOTSUPP)
      struct iovec *pv = io_vec(c->io);
      int n = io_count(c->io), fd = (int)A0;
      int rd = nr == 63 || nr == 65 || nr == 67 || nr == 69 || nr == 286;
      int at = nr >= 67 && (nr < 286 || (int64_t)A3 != -1);
      if (at) { struct stat st; if (!fstat(fd, &st) && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))) { r = -29; break; } }
      int ei = !at && nefd ? efd_index(fd) : -1;
      int nli = !rd && !at && nnl ? nl_index(fd) : -1;
      if (ei >= 0) {
        uint64_t v;
        if (c->io->size < 8) { r = (nr <= 64 && A2 >= 8) ? -14 : -22; break; }
        if (rd) {
          r = eventfd_read_on(ei, fd, &v, c->io->size);
          if (r == 8) guest_io_copy(c->io, &v, 8);
        } else {
          guest_io_copy(c->io, &v, 8);
          r = eventfd_write(ei, &v, c->io->size);
        }
      } else if (nli >= 0) { nl_request(nli, c->io); r = c->io->size; }
      else if (!rd) {
        if (ntees && !at && c->io->size) {
          r = tee_write(fd, pv, n, c->io->size, 0, 1);
          if (r != -1000) break;
        }
        if (npcaps && c->io->size) {  // (a pipe F_SETPIPE_SZ made smaller: what it has room for)
          uint32_t cap = pipe_cap(fd);
          if (cap < 65536) {
            int fl = sys_fd_getfl(fd);
            int64_t room = pipe_room(fd, cap, fl >= 0 && (fl & O_NONBLOCK), c->io->size);
            if (room < 0) { r = room; break; }
            for (int k = 0; k < n; k++) { if (pv[k].iov_len > (uint64_t)room) pv[k].iov_len = (size_t)room; room -= (int64_t)pv[k].iov_len; }
          }
        }
        // a pipe's: whole, as Linux's PIPE_BUF (the Mac's 512: one of up to that is whole already, without the look)
        if (c->io->size > 512 && c->io->size <= 4096 && !at) {
          int64_t w = pipe_write_whole(fd, pv, n, c->io->size);
          if (w != -1000) { r = w; break; }
        }
        // (RLIMIT_FSIZE: a regular file's write from at or past it EFBIG, one reaching past it cut short)
        struct stat st;
        if (sys_fsize != ~0ull && c->io->size && !fstat(fd, &st) && S_ISREG(st.st_mode)) {
          int fl = fcntl(fd, F_GETFL);
          int64_t pos = at ? (int64_t)A3 : (fl >= 0 && (fl & O_APPEND)) ? st.st_size : lseek(fd, 0, SEEK_CUR);
          if (pos >= 0 && (uint64_t)pos >= sys_fsize) { r = fsize_ok(-1, (uint64_t)pos + 1); break; }
          uint64_t room = pos >= 0 ? sys_fsize - (uint64_t)pos : ~0ull;
          for (int k = 0; k < n; k++) { if (pv[k].iov_len > room) pv[k].iov_len = room; room -= pv[k].iov_len; }
        }
        r = R(tmpfs_write(fd, NULL, 0, pv, n, at ? (off_t)A3 : 0, at));
      }
      else if (at) r = R(preadv(fd, pv, n, (off_t)A3));
      else if (so_unix(fd)) r = c->io->size ? recv_plain(fd, pv, n, 0, NULL, NULL) : 0;
      else if ((net_kind(fd) & NET_ASK) && c->io->size) {  // (a datagram's source, for docker stats: netcount.c)
        struct sockaddr_storage from = {0};
        socklen_t fl = sizeof from;
        r = recv_plain(fd, pv, n, 0, &from, &fl);
        net_received(fd, &from, 0, r);
      }
      else {
        r = tee_read(fd, pv, n, -1);
        if (r == -1000) r = R(readv(fd, pv, n));
      }
      break;
    }
    case 47: {  // fallocate, Linux's checks in its order: a range (EINVAL), the modes ext4 has (EOPNOTSUPP past
      // them; a hole punched only with FALLOC_FL_KEEP_SIZE), a descriptor open for writing (EBADF), a regular
      // file (ESPIPE, EISDIR, ENODEV). Mode 0 extends; KEEP_SIZE alone has nothing to do (no blocks to reserve
      // here); PUNCH_HOLE and ZERO_RANGE write zeros, ZERO_RANGE extending unless KEEP_SIZE
      int fd = (int)A0, mode = (int)A1;
      int64_t off = (int64_t)A2, len = (int64_t)A3;
      if (off < 0 || len <= 0) { r = -22; break; }
      if ((mode & ~0x13) || ((mode & 2) && !(mode & 1)) || ((mode & 2) && (mode & 0x10))) { r = -95; break; }
      int fl = fcntl(fd, F_GETFL);
      if (fl < 0) { r = -9; break; }
      if ((fl & O_ACCMODE) == O_RDONLY) { r = -9; break; }
      struct stat st;
      if (fstat(fd, &st) < 0) { r = R(-1); break; }
      if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) { r = -29; break; }
      if (S_ISDIR(st.st_mode)) { r = -21; break; }
      if (!S_ISREG(st.st_mode)) { r = -19; break; }
      if (off > INT64_MAX - len) { r = -27; break; }  // EFBIG
      int64_t end = off + len;
      if (!(mode & 1) && (r = fsize_ok(-1, (uint64_t)end))) break;  // (RLIMIT_FSIZE: one growing the file past it)
      r = 0;
      if (mode & 0x12) {  // zeros over the range (to the file's end, with KEEP_SIZE)
        int64_t stop = (mode & 1) && end > st.st_size ? st.st_size : end;
        static const char zero[65536];
        for (int64_t at = off; at < stop && !r;) {
          size_t n = stop - at < (int64_t)sizeof zero ? (size_t)(stop - at) : sizeof zero;
          ssize_t w = pwrite(fd, zero, n, at);
          if (w <= 0) r = R(-1); else at += w;
        }
        if (stop > st.st_size) tmpfs_grown(fd);
      } else if (!(mode & 1) && end > st.st_size) r = R(tmpfs_truncate(fd, end, 1));
      break;
    }
    case 71: { // sendfile
      // (in not open for reading, out not for writing: EBADF; out appending: EINVAL; Linux's order)
      int ifl = sys_fd_getfl((int)A1), ofl = sys_fd_getfl((int)A0);
      if (ifl < 0 || (ifl & O_ACCMODE) == O_WRONLY || ofl < 0 || (ofl & O_ACCMODE) == O_RDONLY) { r = -9; break; }
      if (ofl & O_APPEND) { r = -22; break; }
      char buf[65536]; int64_t total = 0; size_t left = A3;
      off_t pos = A2 ? c->args->in : lseek((int)A1, 0, SEEK_CUR);
      int err = 0;
      while (left) {
        ssize_t n = pread((int)A1, buf, left < sizeof buf ? left : sizeof buf, pos);
        if (n < 0) { err = lerr(errno); break; }
        if (n == 0) break;
        int64_t w = ntees ? tee_write((int)A0, &(struct iovec){buf, (size_t)n}, 1, n, 0, 0) : -1000;
        if (w == -1000) w = R(tmpfs_write((int)A0, buf, n, NULL, 0, 0, 0));
        if (w < 0) { err = (int)-w; break; }
        pos += w; total += w; left -= w;
        if (w < n) break;
      }
      if (!A2) lseek((int)A1, pos, SEEK_SET);
      else if (copy_to_guest(A2, &pos, 8)) { r = -14; break; }
      r = total ? total : -err; break;
    }
    case 76: {
      int64_t in = A1 ? c->args->in : 0, out = A3 ? c->args->out : 0;
      r = do_splice((int)A0, A1 ? &in : NULL, (int)A2, A3 ? &out : NULL, A4, (unsigned)A5);
      if (r > 0 && ((A1 && copy_to_guest(A1, &in, 8)) || (A3 && copy_to_guest(A3, &out, 8)))) r = -14;
      break;
    }
    case 75: {  // vmsplice: a pipe's write end takes the vectors (as much as has room once there is some), its read end gives into them
      if ((unsigned)A3 & ~15u) { r = -22; break; }  // SPLICE_F_MOVE, NONBLOCK, MORE, GIFT
      if (A2 > 1024) { r = -22; break; }            // IOV_MAX
      struct stat st;
      int fl = sys_fd_getfl((int)A0);
      if (fl < 0 || sys_fd_fstat((int)A0, &st) || !S_ISFIFO(st.st_mode) || not_a_pipe((int)A0)) { r = -9; break; }
      size_t n = (size_t)A2, total = 0;
      uint64_t iov[2 * 1024];
      for (size_t k = 0; k < n; k++) {  // (an i386 caller's vectors made 64-bit ones already, vm/i386.c)
        if (copy_from_guest(A1 + k * 16, &iov[2 * k], 16)) { r = -14; goto vms_done; }
        if ((int64_t)iov[2 * k + 1] < 0) { r = -22; goto vms_done; }
        total += iov[2 * k + 1];
      }
      if (!total) { r = 0; break; }
      int wr = (fl & O_ACCMODE) != O_RDONLY, nb = (A3 & 2) || (fl & O_NONBLOCK);
      char buf[1 << 16];
      if (wr) {
        // room in the pipe (a Mac pipe's fstat: what it holds, of st_blksize; 64 KiB, F_GETPIPE_SZ's), waited for unless nonblocking
        size_t room = 0, cap = pipe_cap((int)A0);
        for (;;) {
          if (sys_fd_fstat((int)A0, &st)) { r = R(-1); goto vms_done; }
          room = (size_t)st.st_size < cap ? cap - (size_t)st.st_size : 0;
          if (room) break;
          if (nb) { r = -11; goto vms_done; }
          struct pollfd p = {(int)A0, POLLOUT, 0};
          if (poll(&p, 1, -1) < 0) { r = R(-1); goto vms_done; }
          if (p.revents & (POLLERR | POLLHUP)) { r = -32; goto vms_done; }
        }
        size_t len = total < room ? total : room, got = 0;
        if (len > sizeof buf) len = sizeof buf;
        for (size_t k = 0; k < n && got < len; k++) {
          size_t take = iov[2 * k + 1] < len - got ? iov[2 * k + 1] : len - got;
          if (take && copy_from_guest(iov[2 * k], buf + got, take)) { if (!got) { r = -14; goto vms_done; } break; }
          got += take;
        }
        r = tee_write((int)A0, &(struct iovec){buf, got}, 1, got, nb, 0);
        if (r == -1000) r = R(write((int)A0, buf, got));
      } else {
        if (nb && tee_held((int)A0) < 0) { struct pollfd p = {(int)A0, POLLIN, 0}; if (poll(&p, 1, 0) == 0) { r = -11; break; } }
        // as much as the vectors can take, they looked at first: what is read from the pipe is gone from it
        size_t ok = 0;
        for (size_t k = 0; k < n && ok < sizeof buf; k++) {
          if (!iov[2 * k + 1]) continue;
          if (guest_writable(iov[2 * k], iov[2 * k + 1])) break;
          ok += iov[2 * k + 1];
        }
        if (!ok) { r = -14; break; }
        size_t len = ok < sizeof buf ? ok : sizeof buf;
        r = tee_read((int)A0, &(struct iovec){buf, len}, 1, nb);
        if (r == -1000) r = R(read((int)A0, buf, len));
        if (r < 0) break;
        ssize_t got = (ssize_t)r;
        size_t put = 0;
        for (size_t k = 0; k < n && put < (size_t)got; k++) {
          size_t give = iov[2 * k + 1] < (size_t)got - put ? iov[2 * k + 1] : (size_t)got - put;
          if (give && copy_to_guest(iov[2 * k], buf + put, give)) { r = put ? (int64_t)put : -14; goto vms_done; }
          put += give;
        }
        r = got;
      }
    vms_done:
      break;
    }
    case 77: r = do_tee((int)A0, (int)A1, (size_t)A2, (unsigned)A3); break;  // (sys/tee.c)
    case 73: { // ppoll
      // the timeout: vm/'s copy of it (what is left of it written back by vm/), else the guest's
      int64_t gts[2] = {0, 0};
      if (!sys_poll_timed && A2 && copy_from_guest(A2, gts, sizeof gts)) { r = -14; break; }
      const int64_t *to = sys_poll_timed == 1 ? NULL : sys_poll_timed == 2 ? sys_poll_ts : A2 ? gts : NULL;
      if (to && (to[0] < 0 || to[1] < 0 || to[1] >= 1000000000)) { r = -22; break; }  // EINVAL (vm/ checked its copy already)
      static const int64_t zero[2] = {0, 0};
      if (sys_poll_now) to = zero;
      int ms = to && !to[0] && !to[1] ? 0 : -1;  // (0: no wait; else waited for by sys_poll_until)
      struct pollfd *pf = sys_pollfds;
      if (A1 && !pf) { r = -14; break; }
      // an image's open file (sys/vfd.c) is a regular file: always ready, as Linux has it. The host's poll
      // leaves it out (-1), and does not wait when one asks for what it has
      int nv = 0;
      for (nfds_t k = 0; k < (nfds_t)A1; k++) nv += vfd_is(pf[k].fd);
      int *vat = nv ? malloc((size_t)nv * 2 * sizeof *vat) : NULL;
      if (nv && !vat) { r = -12; break; }
      for (nfds_t k = 0, i = 0; nv && k < (nfds_t)A1; k++)
        if (vfd_is(pf[k].fd)) {
          vat[2 * i] = (int)k; vat[2 * i + 1] = pf[k].fd; i++; pf[k].fd = -1;
          if (pf[k].events & (POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM)) ms = 0;
        }
      // Linux POLLRDHUP etc. differ; the common bits are shared
      // nothing to wait for (no fds, or none of them open: pause, a sleep by ppoll): the Mac's poll of no
      // fd is not ended by a signal until its time is up (never, without one), where Linux's is. A pipe
      // nothing writes to, waited on instead
      int any = 0;
      for (nfds_t k = 0; !any && k < (nfds_t)A1; k++) any = pf[k].fd >= 0;
      int nv_fd = !any && ms != 0 ? never_ready() : -1;
      if (!any && ms != 0 && nv_fd < 0) r = -12;  // (no pipe: ENOMEM, as Linux's when it has no room, not a wait no signal ends)
      else if (nv_fd >= 0) {
        struct pollfd w = {nv_fd, POLLIN, 0};
        r = R(sys_poll_until(&w, 1, to));
        if (r > 0) r = 0;
      } else r = R(sys_poll_each(pf, (nfds_t)A1, ms == 0, to));
      // a device the Mac does not poll (/dev/null, /dev/zero: POLLNVAL, an open fd all the same) is always
      // ready, as Linux has one without a poll of its own (Erlang's tty takes POLLNVAL on its stdin, a
      // container's /dev/null, for "Bad input fd")
      for (nfds_t k = 0; r > 0 && k < (nfds_t)A1; k++)
        if ((pf[k].revents & POLLNVAL) && pf[k].fd >= 0 && fcntl(pf[k].fd, F_GETFD) != -1) {
          pf[k].revents = (short)(pf[k].events & (POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM));
          if (!pf[k].revents) r--;
        }
      for (int i = 0; i < nv; i++) {
        struct pollfd *q = &pf[vat[2 * i]];
        q->fd = vat[2 * i + 1];
        q->revents = (short)(q->events & (POLLIN | POLLOUT | POLLRDNORM | POLLWRNORM));
        if (r >= 0 && q->revents) r++;
      }
      free(vat);
      break;
    }
    case 78: { // readlinkat
      if (!dkl_proc_hook && (!strcmp(c->args->path[1], "/proc/self/exe") || !strncmp(c->args->path[1], "/proc/self/fd/", 14))) {
        char tgt[4096];
        if ((c->args->path[1])[11] == 'e') strlcpy(tgt, dkl_exe_guest, sizeof tgt);
        else { int fd = atoi(c->args->path[1] + 14); if (fcntl(fd, F_GETPATH, p2) < 0) { r = -2; break; } host_to_guest(p2, tgt, sizeof tgt); }
        size_t n = strlen(tgt); if (n > A3) n = A3; r = copy_to_guest(A2, tgt, n) ? -14 : (int64_t)n; break;
      }
      if ((int)A3 <= 0) { r = -22; break; }  // a size not positive: EINVAL, before the name is looked at
      r = sys_readlink_at((int)A0, c->args->path[1], p2, sizeof p2);
      if (r == -2 && gpu_sys_parent(c->args->path[1])) r = -22;  // implicit directory, unless the image supplied it
      if (r < 0) break;
      if (sys_rooted() && r < (int64_t)sizeof p2 && !strncmp(c->args->path[1], "/proc/", 6)) {  // (a file's place: as it is from the caller's root)
        p2[r] = 0;
        sys_root_view(p2);
        r = (int64_t)strlen(p2);
      }
      if ((uint64_t)r > A3) r = (int64_t)A3;
      if (copy_to_guest(A2, p2, (size_t)r)) r = -14;
      break;
    }
    case 79: { // newfstatat (flags past AT_SYMLINK_NOFOLLOW, AT_NO_AUTOMOUNT, AT_EMPTY_PATH and the sync type: EINVAL, as vfs_statx's)
      const char *gp = c->args->path[1];
      struct lstat l;
      if ((uint32_t)A3 & ~0x7900u) { r = -22; break; }
      if (c->args->overlay_stat) { l = *c->args->overlay_stat; r = 0; }
      else r = sys_stat_at((int)A0, gp, (int)A3, &l, NULL);
      if (!r) { idmap_export_stat(&l); r = copy_to_guest(A2, &l, sizeof l); }
      break;
    }
    case 264: {  // name_to_handle_at: the file's inode number and its filesystem's, as FILEID_INO64_GEN has them, and its mount's id
      const char *gp = c->args->path[1];
      struct lstat l;
      if (!gp[0] && !(A4 & 0x1000)) { r = -2; break; }
      if (c->args->overlay_stat) l = *c->args->overlay_stat;
      else if ((r = sys_stat_at((int)A0, gp, (gp[0] ? 0 : 0x1000) | ((A4 & 0x400) ? 0 : 0x100), &l, NULL))) break;
      unsigned id = c->args->mount_id;
      if (!gp[0]) id = sys_mount_id(NULL, (int)A0);
      else if (!at_path((int)A0, gp, p1, (A4 & 0x400) != 0)) {
        if (!id || !strncmp(p1, "/dev/fd/", 8)) id = sys_mount_id(p1, -1);
      } else if (!id) id = sys_mount_id_guest(gp);
      r = handle_out(A2, A3, (A4 & 1) != 0, &l, id);
      break;
    }
    case 265:  // open_by_handle_at: CAP_DAC_READ_SEARCH's, which a container has not unless given; then none is opened here
      if (!ids_cap(2)) { r = -1; break; }
      unsupported_note(U_SYSCALL, nr, 0);
      r = -38;
      break;
    case 80: { struct stat s; if (stat_host((int)A0, NULL, &s) < 0) { r = R(-1); break; } struct lstat l; stat_d2l(&s, &l, NULL, (int)A0); idmap_export_stat(&l); r = copy_to_guest(A1, &l, sizeof l); break; }
    case 82: case 83: {  // fsync, fdatasync: a pipe, FIFO, socket or character device has nothing to sync, EINVAL (the Mac's says 0)
      struct stat st;
      if (fstat((int)A0, &st)) { r = R(-1); break; }
      if (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) || S_ISCHR(st.st_mode)) { r = -22; break; }
      r = R(sync_file((int)A0, &st)); break;
    }
    case 84: {  // sync_file_range: the whole file (macOS has no range); Linux's checks first (its three flags, no
      // negative offset or length, nothing past the largest offset; what is no file, directory, link or block device ESPIPE)
      struct stat st;
      if ((A3 & ~7ull) || (int64_t)A1 < 0 || (int64_t)A2 < 0 || (int64_t)(A1 + A2) < (int64_t)A1) { r = -22; break; }
      if (fstat((int)A0, &st)) { r = R(-1); break; }
      if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode) && !S_ISBLK(st.st_mode)) { r = -29; break; }
      r = R(sync_file((int)A0, &st)); break;
    }
    case 223: {  // fadvise64: advice only, taken as read (a pipe's: ESPIPE; advice there is none of, or a negative length: EINVAL)
      struct stat st;
      if (fstat((int)A0, &st) < 0) { r = -9; break; }
      if (S_ISFIFO(st.st_mode)) { r = -29; break; }
      r = (uint64_t)A3 > 5 || (int64_t)A2 < 0 ? -22 : 0;
      break;
    }
    case 88: { // utimensat
      struct timespec tsv[2], *tp = NULL;
      if (A2) { memcpy(tsv, c->args->times, sizeof tsv); tp = tsv;
        for (int k = 0; k < 2; k++) { if (tsv[k].tv_nsec == (1l << 30) - 1) tsv[k].tv_nsec = UTIME_NOW; else if (tsv[k].tv_nsec == (1l << 30) - 2) tsv[k].tv_nsec = UTIME_OMIT; } }
      if (!A1) { r = fd_read_only((int)A0) ? -30 : R(futimens((int)A0, tp)); break; }
      if (sys_ns_on()) {  // (what has no host file: its times in the store)
        uint64_t ino;
        struct stat st;
        if ((r = ov_ns_entry((int)A0, c->args->path[1], !(A3 & 0x100), &ino, &st)) < 0) break;
        if (!r && !S_ISREG(st.st_mode) && !S_ISFIFO(st.st_mode)) {
          struct timespec now;
          clock_gettime(CLOCK_REALTIME, &now);
          int64_t t[2] = {st.st_atimespec.tv_sec * 1000000000ll + st.st_atimespec.tv_nsec, st.st_mtimespec.tv_sec * 1000000000ll + st.st_mtimespec.tv_nsec};
          for (int k = 0; k < 2; k++) {
            struct timespec w = tp ? tsv[k] : now;
            if (w.tv_nsec == UTIME_OMIT) continue;
            if (w.tv_nsec == UTIME_NOW) w = now;
            t[k] = (int64_t)w.tv_sec * 1000000000 + w.tv_nsec;
          }
          r = ns_utimes(ov_ns(), ino, t[0], t[1]);
          ov_bump();
          break;
        }
      }
      if ((r = at_path_w((int)A0, c->args->path[1], p1, !(A3 & 0x100)))) break;
      r = R(utimensat(AT_FDCWD, p1, tp, NFA)); break;
    }
    case 20: if (A0 & ~02000000ull) { r = -22; break; } r = R(kqueue()); if (r >= 0) { fcntl((int)r, F_SETFD, (A0 & 02000000) ? FD_CLOEXEC : 0); epoll_created((int)r); } break;  // (a Mac kqueue comes close-on-exec)
    case 21: {
      struct lepoll_event ev;
      // Both x86 ABIs pack the 64-bit data directly after the event mask.
      if ((int)A1 != 2 && copy_from_guest(A3, &ev, sys_x86 ? 12 : sizeof ev)) { r = -14; break; }
      r = do_epoll_ctl((int)A0, (int)A1, (int)A2, &ev);
      break;
    }
    case 22: case 441: {
      int ms = nr == 22 ? (int)A3 : -1;
      if (nr == 441 && A3) {  // epoll_pwait2, round up to milliseconds
        const int64_t *ts = c->args->times;
        if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) { r = -22; break; }
        int64_t t = ts[0] > INT_MAX / 1000 ? INT_MAX : ts[0] * 1000 + (ts[1] + 999999) / 1000000;
        ms = t > INT_MAX ? INT_MAX : (int)t;
      }
      if ((int)A2 <= 0) { r = -22; break; }
      struct lepoll_event events[256];
      int n = (int)A2 < 256 ? (int)A2 : 256;
      r = do_epoll_wait((int)A0, events, n, sys_poll_now ? 0 : ms);
      if (r > 0 && copy_to_guest(A1, events, (size_t)r * (sys_x86 ? 12 : sizeof *events))) r = -14;
      break;
    }
    case 19: r = do_eventfd((unsigned)A0, (int)A1); break;
    case 85: r = do_timerfd_create((int)A0, (int)A1); break;
    case 86: case 87: {
      int64_t nv[4], ov[4];
      if (nr == 86) {
        if (copy_from_guest(A2, nv, sizeof nv)) { r = -14; break; }
        r = do_timerfd_settime((int)A0, (int)A1, nv, A3 ? ov : NULL);
        if (!r && A3) r = copy_to_guest(A3, ov, sizeof ov);
      } else {
        r = do_timerfd_gettime((int)A0, ov);
        if (!r) r = copy_to_guest(A1, ov, sizeof ov);
      }
      break;
    }
    case 279: {  // memfd_create: a file in dockless's private directory (memfd.<pid>.XXXXXX: memfd_sweep), unlinked as
      // its last reference goes (till then at a path, so /proc/self/fd/N opens it anew, as Linux's does: sys/path.c memfd_made)
      if (A1 & 4) { r = -19; break; }  // MFD_HUGETLB: no huge page sizes (ENODEV)
      char path[1100];
      snprintf(path, sizeof path, "%s/memfd.%d.XXXXXX", sys_private_dir(), getpid());
      int fd = mkstemp(path);
      if (fd < 0) { r = R(-1); break; }
      r = memfd_made(fd, path);
      if (r < 0) { close(fd); unlink(path); break; }
      memfd_named(fd, c->args->path[0]);
      fchmod(fd, A1 & 8 ? 0666 : 0777);  // (executable but for MFD_NOEXEC_SEAL's, as Linux's)
      memfd_seal_init(fd, (A1 & (2 | 8) ? 0 : MS_SEAL) | (A1 & 8 ? MS_EXEC : 0));  // MFD_ALLOW_SEALING; MFD_NOEXEC_SEAL's
      if (A1 & 1) fcntl(fd, F_SETFD, FD_CLOEXEC);  // MFD_CLOEXEC
      r = fd; break;
    }
    case 285: {  // copy_file_range(in, &off_in, out, &off_out, len, flags): through dockless, a MB at a time
      if (A5) { r = -22; break; }
      {  // regular files, readable and writable (not appending), and within one file no overlap: else nothing moves
        struct stat si, so;
        if (sys_fd_fstat((int)A0, &si) || sys_fd_fstat((int)A2, &so)) { r = R(-1); break; }
        int fi = sys_fd_getfl((int)A0), fo = sys_fd_getfl((int)A2);
        if ((fi & O_ACCMODE) == O_WRONLY || (fo & O_ACCMODE) == O_RDONLY || (fo & O_APPEND)) { r = -9; break; }
        if (S_ISDIR(si.st_mode) || S_ISDIR(so.st_mode)) { r = -21; break; }
        if (!S_ISREG(si.st_mode) || !S_ISREG(so.st_mode)) { r = -22; break; }
        if (si.st_dev == so.st_dev && si.st_ino == so.st_ino) {
          int64_t a = A1 ? c->args->in : lseek((int)A0, 0, SEEK_CUR), b = A3 ? c->args->out : lseek((int)A2, 0, SEEK_CUR);
          if (a < b + (int64_t)A4 && b < a + (int64_t)A4) { r = -22; break; }
        }
      }
      static __thread char cbuf[1 << 20];
      size_t n = A4 < sizeof cbuf ? A4 : sizeof cbuf;
      ssize_t got = A1 ? pread((int)A0, cbuf, n, c->args->in) : read((int)A0, cbuf, n);
      if (got <= 0) { r = got < 0 ? R(-1) : 0; break; }
      ssize_t put = tmpfs_write((int)A2, cbuf, got, NULL, 0, A3 ? c->args->out : 0, A3 != 0);
      if (put < 0) { r = R(-1); if (!A1) lseek((int)A0, -got, SEEK_CUR); break; }
      if (put < got && !A1) lseek((int)A0, put - got, SEEK_CUR);
      if ((A1 && copy_to_guest(A1, &(int64_t){c->args->in + put}, 8)) ||
          (A3 && copy_to_guest(A3, &(int64_t){c->args->out + put}, 8))) { r = -14; break; }
      r = put; break;
    }
    // extended attributes (sys/xattr.c): the image's, the store's, a bind mount's user.* ones the Mac file's.
    // Elsewhere (dockless's /proc, the host's devices, a root without a store) none, as a filesystem without
    // user ones answers (ls -l asks for security.selinux and the ACLs: ENODATA, not ENOSYS, which it prints);
    // none set there (EOPNOTSUPP). (The host's own, dockless's ownership and modes among them, are not the guest's.)
    case 5: case 6: case 8: case 9: case 11: case 12: case 14: case 15:  // by path; the l ones not following
      r = c->args->path[0] ? sys_xattr_path(nr, c->args->path[0], x, c->args->on_overlay) : -14;
      break;
    case 7: case 10: case 13: case 16:  // by fd (the image's files: vfd.c's; an O_PATH one: EBADF, vm/syscall.c's)
      r = fcntl((int)A0, F_GETFD) < 0 ? -9 : sys_xattr_fd(nr, (int)A0, x);
      break;
    case 293: r = -38; break;
    case 101: case 115: {  // nanosleep, clock_nanosleep (a thread's CPU clock: EOPNOTSUPP, as Linux's)
      struct timespec ts, rem = {0};
      // (Linux's order: a clock it has no table entry for, one that cannot sleep, the request, then
      // what the clock itself refuses: a CPU clock's id, an alarm clock without an RTC)
      if (nr == 115 && (int)A0 >= 0 && (r = linux_clock_check((int)A0))) break;
      if (nr == 115 && (int)A0 == 3) { r = -95; break; }
      if (copy_from_guest(nr == 101 ? A0 : A2, &ts, sizeof ts)) { r = -14; break; }
      if (nr == 115 && (int)A0 < 0 && (r = linux_clock_check((int)A0))) break;
      if (nr == 115 && (((int)A0 < 0 && ((int)A0 & 4)) || (int)A0 == 8 || (int)A0 == 9)) { r = -95; break; }
      if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000) { r = -22; break; }
      uint64_t out = nr == 101 ? A1 : A3;
      if (nr == 115 && (A1 & 1)) {
        struct timespec now;
        if (((int)A0 == 2 || (int)A0 < 0) && sys_cpu_now >= 0) now = (struct timespec){sys_cpu_now / 1000000000, sys_cpu_now % 1000000000};
        else clock_gettime(linux_clock_mac((int)A0), &now);
        ts.tv_sec -= now.tv_sec; ts.tv_nsec -= now.tv_nsec;
        if (ts.tv_nsec < 0) { ts.tv_sec--; ts.tv_nsec += 1000000000; }
        if (ts.tv_sec < 0) { r = 0; break; }
        out = 0;  // TIMER_ABSTIME gives no remainder
      }
      while ((r = precise_sleep(&ts, &rem)) == -4 && dkl_wait_on()) ts = rem;
      if (r == -4 && out && copy_to_guest(out, &rem, sizeof rem)) r = -14;
      break;
    }
    case 113: {
      if ((r = linux_clock_check((int)A0))) break;
      clockid_t id = linux_clock_mac((int)A0);
      struct timespec ts;
      r = clock_gettime(id, &ts) < 0 ? R(-1) : copy_to_guest(A1, &ts, sizeof ts);
      break;
    }
    case 114: r = linux_clock_check((int)A0); if (r) break; r = A1 ? copy_to_guest(A1, &(struct timespec){0, 1000}, sizeof(struct timespec)) : 0; break;
    // sched_yield: the Mac's (swtch_pri) lowers the thread's priority for a while, which made one take some 2 ms;
    // a guest spinning on it (gfxstream's driver, waiting on its ring) then waited that long each time
    case 124: thread_switch(MACH_PORT_NULL, SWITCH_OPTION_NONE, 0); r = 0; break;
    case 122: r = 0; break;  // sched_setaffinity
    case 123: { int n = 0; size_t l = sizeof n; sysctlbyname("hw.ncpu", &n, &l, NULL, 0);
      if (A1 < 8) { r = -22; break; } uint64_t m = n >= 64 ? ~0ull : ((1ull << n) - 1); r = copy_to_guest(A2, &m, 8) ? -14 : 8; break; }
    case 153: {
      struct tms t = {0};
      clock_t v = times(&t);
      int64_t out[4] = {t.tms_utime, t.tms_stime, t.tms_cutime, t.tms_cstime};
      r = A0 && copy_to_guest(A0, out, sizeof out) ? -14 : (int64_t)v;
      break;
    }
    // identities: tracked, and changed as Linux lets a process (sys/identity.c)
    case 143: case 144: case 145: case 146: case 147: case 149: case 151: case 152: r = ids_change(nr, A0, A1, A2, NULL); break;
    case 148: case 150: {  // getresuid, getresgid: one state of them, however another thread changes them
      uint32_t v[3];
      ids_snapshot(nr == 148, v);
      r = copy_to_guest(A0, v, 4) || copy_to_guest(A1, v + 1, 4) || copy_to_guest(A2, v + 2, 4) ? -14 : 0;
      break;
    }
    case 158: case 159: {
      uint32_t g[DKL_NGROUPS];
      int n = (int)A0;
      if (nr == 158) {
        r = ids_getgroups(n, n ? g : NULL);
        if (n && r > 0 && copy_to_guest(A1, g, (size_t)r * 4)) r = -14;
      } else if (n > DKL_NGROUPS && n <= 65536) {  // (more than kept here, within NGROUPS_MAX: its checks, then ENOMEM)
        r = ids_cap(6) ? -12 : -1;
        for (int k = 0; r == -12 && k < n; k += DKL_NGROUPS)
          if (copy_from_guest(A1 + (uint64_t)k * 4, g, (size_t)(n - k < DKL_NGROUPS ? n - k : DKL_NGROUPS) * 4)) r = -14;
      } else if (n > 0 && n <= DKL_NGROUPS && copy_from_guest(A1, g, (size_t)n * 4)) r = -14;
      else r = ids_setgroups(n, g);
      break;
    }
    case 154: r = R(setpgid((pid_t)A0, (pid_t)A1)); break;
    case 155: r = R(getpgid((pid_t)A0)); break;
    case 157: r = R(setsid()); break;
    case 160: {
      struct lutsname u = {0};
      strcpy(u.s[0], "Linux"); sys_hostname(u.s[1], 65); strcpy(u.s[2], dkl_uname26 ? DKL_RELEASE26 : DKL_RELEASE);
      strcpy(u.s[3], DKL_VERSION); strcpy(u.s[4], "aarch64"); sys_domainname(u.s[5], 65);
      r = copy_to_guest(A0, &u, sizeof u);
      break;
    }
    case 165: {  // getrusage: RUSAGE_SELF, RUSAGE_CHILDREN, RUSAGE_THREAD (the process's, the Mac has no thread's)
      struct rusage ru;
      if ((int)A0 != 0 && (int)A0 != -1 && (int)A0 != 1) { r = -22; break; }
      r = R(getrusage((int)A0 == -1 ? RUSAGE_CHILDREN : RUSAGE_SELF, &ru));
      if (!r) {
        int64_t o[18] = {ru.ru_utime.tv_sec, ru.ru_utime.tv_usec, ru.ru_stime.tv_sec, ru.ru_stime.tv_usec, ru.ru_maxrss / 1024};
        r = copy_to_guest(A1, o, sizeof o);
      }
      break;
    }
    case 166: r = __atomic_exchange_n(guest_umask(), (mode_t)A0 & 0777, __ATOMIC_RELAXED); break;  // (the guest's alone: guest_made_mode)
    case 167: r = sys_prctl(x); break;  // (vm/ answers the thread's and process's own first: PDEATHSIG, NAME, ...)
    case 90: case 91: { // capget / capset: the process's own (sys/identity.c), as setuid and its kin left them
      uint32_t version, d[6];
      if (copy_from_guest(A0, &version, 4)) { r = -14; break; }
      if (version != 0x20080522 && version != 0x20071026 && version != 0x19980330) {
        r = copy_to_guest(A0, &(uint32_t){0x20080522}, 4) ? -14 : A1 ? -22 : 0;
        break;
      }
      int n = version == 0x19980330 ? 1 : 2;
      if (nr == 90 && A1) {
        uint64_t e, p, i;
        ids_caps(NULL, &e, &p, &i);
        for (int k = 0; k < n; k++) { d[3 * k] = (uint32_t)(e >> 32 * k); d[3 * k + 1] = (uint32_t)(p >> 32 * k); d[3 * k + 2] = (uint32_t)(i >> 32 * k); }
        if (copy_to_guest(A1, d, (size_t)n * 12)) { r = -14; break; }
      }
      if (nr == 91) {
        if (copy_from_guest(A1, d, (size_t)n * 12)) { r = -14; break; }
        uint64_t e = 0, p = 0, i = 0;
        for (int k = 0; k < n; k++) { e |= (uint64_t)d[3 * k] << 32 * k; p |= (uint64_t)d[3 * k + 1] << 32 * k; i |= (uint64_t)d[3 * k + 2] << 32 * k; }
        r = ids_capset(e, p, i); break;
      }
      r = 0; break;
    }
    case 169: {
      struct timeval tv;
      r = R(gettimeofday(&tv, NULL));
      if (!r && A0) r = copy_to_guest(A0, (int64_t[2]){tv.tv_sec, tv.tv_usec}, 16);
      if (!r && A1) r = copy_to_guest(A1, &(uint64_t){0}, 8);
      break;
    }
    case 174: r = guest_user_id_export(ruid, 0); break;
    case 175: r = guest_user_id_export(euid, 0); break;
    case 176: r = guest_user_id_export(rgid, 1); break;
    case 177: r = guest_user_id_export(egid, 1); break;
    case 171: r = adjtimex_read(A0); break;  // adjtimex
    case 266: r = (int)A0 == 0 ? adjtimex_read(A1) : (uint64_t)A0 < 12 ? -95 : -22; break;  // clock_adjtime: only CLOCK_REALTIME adjusts
    case 179: {  // sysinfo: as /proc/uptime and /proc/meminfo have it (the Mac's uptime and memory)
      uint64_t mem = 0;
      size_t ml = sizeof mem;
      sysctlbyname("hw.memsize", &mem, &ml, NULL, 0);
      struct timespec up;
      clock_gettime(CLOCK_MONOTONIC, &up);
      uint64_t s[14] = {[0] = (uint64_t)up.tv_sec, [4] = mem, [5] = mem / 2, [10] = 1, [13] = 1};
      r = copy_to_guest(A0, s, sizeof s);
      break;
    }
    case 198: { int fam = (int)A0 == 10 ? AF_INET6 : (int)A0; int type = (int)A1 & 0xf;
      if ((r = sock_args((int)A0, (uint32_t)A1, (int)A2))) break;
      if (fam == 16) {  // AF_NETLINK: only NETLINK_ROUTE
        if (A2 != 0) { r = -93; break; }
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0) { r = R(-1); break; }
        pthread_mutex_lock(&nl_lock);  // (another thread's open or close of one: the same table)
        int ni = 0;  // a slot a closed one left, else a new one at the end
        while (ni < nnl && nls[ni].fd >= 0) ni++;
        if (ni == MAXNL) { pthread_mutex_unlock(&nl_lock); close(sv[0]); close(sv[1]); r = -93; break; }
        fcntl(sv[1], F_SETFD, FD_CLOEXEC);
        if (A1 & 02000000) fcntl(sv[0], F_SETFD, FD_CLOEXEC);
        if (A1 & 04000) fcntl(sv[0], F_SETFL, O_NONBLOCK);
        nls[ni].fd = sv[0]; nls[ni].peer = sv[1]; if (ni == nnl) nnl++;
        pthread_mutex_unlock(&nl_lock);
        so_new(sv[0], 16, type, 0);
        r = sv[0]; break;
      }
      // SOCK_SEQPACKET: Darwin has none; a unix one is a stream socket standing for it (sock_args
      // refuses the others, as Linux without SCTP does)
      int seq = type == 5;
      // Darwin's datagram ICMP socket supports echo requests without host
      // raw-socket privileges. Keep Linux's CAP_NET_RAW check and SO_TYPE.
      int echo = fam == AF_INET && type == SOCK_RAW && A2 == IPPROTO_ICMP;
      if (echo && !ids_cap(13)) { r = -1; break; }
      r = R(socket(fam, seq ? SOCK_STREAM : echo ? SOCK_DGRAM : type, (int)A2));
      if (r >= 0) { if (A1 & 02000000) fcntl((int)r, F_SETFD, FD_CLOEXEC); if (A1 & 04000) fcntl((int)r, F_SETFL, O_NONBLOCK);
        int one = 1; setsockopt((int)r, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        int e = seq ? sp_new((int)r) : 0;
        if (e) { close((int)r); r = e; }
        else { so_new((int)r, (int)A0, type, (int)A2); so_unix_room((int)r, (int)A0, type); } }
      break; }
    case 200: case 203: { if (nnl && nl_index((int)A0) >= 0) { r = 0; break; }
      // Use the same bytes as the credential lookup, including the exact abstract name.
      const uint8_t *la = c->args->addr;
      socklen_t ln = A2 < sizeof c->args->addr ? (socklen_t)A2 : (socklen_t)sizeof c->args->addr;
      if (ln >= 2 && ((*(const uint16_t *)la == AF_INET && ln < 16) || (*(const uint16_t *)la == 10 && ln < 24))) { r = -22; break; }  // (inet's and inet6's length checks)
      if (ln >= 2 && *(const uint16_t *)la == 1) {  // (a unix address for an internet socket: its path never looked up)
        struct sockaddr_storage me; socklen_t ml = sizeof me;
        if (!getsockname((int)A0, (void *)&me, &ml) && (me.ss_family == AF_INET || me.ss_family == AF_INET6)) { r = -97; break; }
      }
      struct sockaddr_storage ss; socklen_t dl;
      if (nr == 200) {
        if ((r = sockaddr_bind_l2d(la, ln, &ss, &dl, &binding))) break;
        if (binding.idmap) sys_active_idmap = binding.idmap;
      } else if ((r = sockaddr_l2d(la, ln, &ss, &dl))) break;
      if (nr == 203) any_to_loopback(&ss);
      if (so_addrform((int)A0)) {
        if (nr == 203 && ss.ss_family == AF_UNSPEC && ln >= 2) { r = so_disconnect4((int)A0); break; }
        if (ss.ss_family != AF_INET) { r = -97; break; }
        so_mapped((int)A0, &ss, &dl);
      }
      {  // an address of another family than an internet socket's: EAFNOSUPPORT (inet_bind's, inet6_bind's)
        struct sockaddr_storage me; socklen_t ml = sizeof me;
        if (nr == 200 && ln >= 2 && *(const uint16_t *)la && !getsockname((int)A0, (void *)&me, &ml) &&
            (me.ss_family == AF_INET || me.ss_family == AF_INET6) && ss.ss_family != me.ss_family) { r = -97; break; }
        // connect's the same, but for AF_UNSPEC (a disconnect) and an inet6 socket's inet address (mapped)
        ml = sizeof me;
        if (nr == 203 && ln >= 2 && *(const uint16_t *)la && !getsockname((int)A0, (void *)&me, &ml) &&
            (me.ss_family == AF_INET || me.ss_family == AF_INET6) && ss.ss_family != me.ss_family &&
            !(me.ss_family == AF_INET6 && ss.ss_family == AF_INET)) { r = -97; break; }
      }
      if (nr == 200 && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) {
        struct sockaddr_storage requested = ss;
        r = net_bind((int)A0, &ss, dl);
        if (!r && requested.ss_family == AF_INET6) so_bound6((int)A0, (void *)&requested);
        break;
      }
      struct sockaddr_storage asked_to = ss;  // (the guest's, for its peer's address: net_connected)
      if (nr == 203 && (r = net_dest((int)A0, &ss))) break;
      int un = ss.ss_family == AF_UNIX && ((struct sockaddr_un *)&ss)->sun_path[0];  // a socket's file: SEQPACKET or not (seqpacket.c)
      const char *sun = un ? sun_host(&ss) : NULL;  // (its whole host path: sys/socket.c may have made it short)
      if (nr == 203 && un && ln > 2) {  // (the caller's write permission on the socket's file, as Linux's unix_find_bsd)
        char gp[110] = {0};
        memcpy(gp, la + 2, ln - 2 < sizeof gp - 1 ? ln - 2 : sizeof gp - 1);
        char rp[4096], place[4096] = "";
        int walk = sys_rooted() || gm_active();
        if (walk && ((r = sys_chroot_path(-100, gp, 1, 0, place)) || (r = gm_path(place, rp, 0)))) break;
        if ((r = perm_connect_mapped(walk ? rp : gp, walk ? place : NULL))) break;
      }
      if (nr == 203 && un && (r = sp_connecting((int)A0, sun))) break;
      int abstract = ln > 2 && *(const uint16_t *)la == 1 && !la[2];  // an abstract name (socket.c)
      int own = nr == 203 ? net_count_connecting((int)A0, &asked_to, &ss) : 0;
      if (nr == 200 && abstract) r = sockaddr_abs_bind((int)A0, la, ln, &ss, dl);
      else r = R(nr == 200 ? bind((int)A0, (void *)&ss, dl) : connect((int)A0, (void *)&ss, dl));
      if (nr == 203) net_count_connected((int)A0, own, &ss, r);
      if (nr == 203 && abstract && r == -2) r = -111;  // nothing bound to the name: Linux's ECONNREFUSED, not its file's ENOENT
      if (nr == 200 && !r && un) {
        // An abstract bind has no guest directory entry and never called ov_ns_sock.
        int named = !abstract && sys_ns_on() ? ov_ns_sock_bound() : 0;
        if (named < 0) r = named;
        else if (!named && sun[0] == '/') {
          if (binding.idmap) {
            // The host socket was created relative to the verified, pinned directory.
            // Use the same relative name for mode and ownership even if the directory moved.
            const char *path = ((const struct sockaddr_un *)&ss)->sun_path;
            struct stat made;
            if (!binding.pinned_path) r = -116;
            else if (lstat(path, &made)) r = R(-1);
            else if (!S_ISSOCK(made.st_mode)) r = -116;
            else {
              guest_made_mode(path, -1, 0777);
              r = R(set_owner(path, -1, binding.uid, binding.gid));
              // A relative host path cannot identify a caller-owned bind mount by its prefix.
              // Record zero IDs explicitly so such a mount cannot reinterpret them as the caller's.
              if (!r && !binding.uid && !binding.gid) r = R(setxattr(path, OWNER_XATTR, "0:0", 3, 0, XATTR_NOFOLLOW_ANY));
              if (r) {
                struct stat now;
                if (!lstat(path, &now) && now.st_dev == made.st_dev && now.st_ino == made.st_ino) unlink(path);
              }
            }
          } else { guest_made_mode(sun, -1, 0777); owned_by_creator(sun, -1); }
          if (!r) hostev_event(0x100, sun, -1, NULL, 0, 0);  // (its file the binder's; IN_CREATE)
        }
        if (!r) sp_bound((int)A0, sun);
      }
      // a TCP connection under way has its own address, peer or not yet (or no more), as an accepted one does
      int st = 0; socklen_t sl = sizeof st;
      if (nr == 203 && (!r || r == -115) && !net_dir[0] && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6) && !getsockopt((int)A0, SOL_SOCKET, SO_TYPE, &st, &sl) && st == SOCK_STREAM) net_asked((int)A0, 0);
      if (nr == 203 && (!r || r == -115) && net_dir[0]) net_connected((int)A0, &asked_to, &ss);
      break; }
    case 201: r = R(listen((int)A0, (int)A1)); if (!r) { net_listening((int)A0); so_listening((int)A0); } break;
    case 202: case 242: { struct sockaddr_storage ss = {0}; socklen_t dl = sizeof ss;
      r = R(accept((int)A0, (void *)&ss, &dl));
      if (r >= 0 && sp_is((int)A0)) { int e = sp_new((int)r); if (e) { close((int)r); r = e; break; } }  // a SEQPACKET listener's connection is one too
      if (r >= 0) so_accepted((int)A0, (int)r);  // (what it is, as its listener)
      if (r >= 0) net_count_accepted((int)r, &ss);
      // (no virtual network: the listener's wildcard mark is not the connection's, whose address is the one connected to)
      if (r >= 0 && !net_dir[0] && (ss.ss_family == AF_INET || ss.ss_family == AF_INET6)) net_asked((int)r, 0);
      if (r >= 0) {
        int e = A1 ? socket_name(A1, A2, &ss, dl, 0) : 0;
        if (e) { sys_close((int)r); r = e; break; }
        if (nr == 242 && (A3 & 02000000)) fcntl((int)r, F_SETFD, FD_CLOEXEC);
        if (nr == 242 && (A3 & 04000)) fcntl((int)r, F_SETFL, O_NONBLOCK); }
      break; }
    case 204: case 205: {
      if (nnl && nl_index((int)A0) >= 0) { r = socket_name(A1, A2, NULL, 0, nr == 204 ? getpid() : 0); break; }
      struct sockaddr_storage ss = {0}; socklen_t dl = sizeof ss;
      r = R(nr == 204 ? getsockname((int)A0, (void *)&ss, &dl) : getpeername((int)A0, (void *)&ss, &dl));
      if (!r) { net_view((int)A0, &ss, nr == 204); so_addr4((int)A0, &ss, &dl); if (ss.ss_family == AF_UNIX && !((struct sockaddr_un *)&ss)->sun_path[0]) dl = 2; r = socket_name(A1, A2, &ss, dl, 0); } break; }  // (an unnamed one: its family alone)
    case 206: { int nli = nnl ? nl_index((int)A0) : -1; if (nli >= 0) { nl_request(nli, c->io); r = c->io->size; break; }
      { struct stat st; if (!fstat((int)A0, &st) && !S_ISSOCK(st.st_mode)) { r = -88; break; } }  // (ENOTSOCK)
      int fo; if ((r = fastopen(c, (int)A0, (int)A3, A4, A5, &fo))) break;
      uint64_t to = fo ? 0 : A4;  // (connected now: sent without the address)
      if (to && tcp_unconnected((int)A0, -107) == -32) to = 0;  // (TCP's sendmsg never looks at an address)
      int away = -1;
      struct sockaddr_storage ss; socklen_t dl = 0; if (to) { if ((r = guest_sockaddr_in(to, (socklen_t)A5, &ss, &dl))) break; any_to_loopback(&ss); away = net_away(&ss); int port = inet_port(&ss), e = net_dest((int)A0, &ss); if (e) { r = e == -ENETUNREACH_L ? e : A2; break; } if (!away) away = net_answering(port, &ss); }
      if (to) {
        if (ss.ss_family == AF_INET6 && so_addrform((int)A0)) { r = -97; break; }
        so_mapped((int)A0, &ss, &dl);
      }
      struct msghdr mh = {.msg_name = to ? (void *)&ss : NULL, .msg_namelen = to ? dl : 0, .msg_iov = io_vec(c->io), .msg_iovlen = io_count(c->io)};
      r = tcp_unconnected((int)A0, cork_sendmsg((int)A0, &mh, (int)A3, net_sending((int)A0, away)));
      if (r == -2 && to && ss.ss_family == AF_UNIX && sockaddr_abs_is((struct sockaddr_un *)&ss)) r = -111;  // an abstract name nothing has: ECONNREFUSED
      break; }
    case 207: { if (A3 & 0x2000) { r = -11; break; }  // MSG_ERRQUEUE: nothing is ever queued there (no IP_RECVERR's errors, no SO_ZEROCOPY's completions)
      struct sockaddr_storage ss = {0}; socklen_t dl = sizeof ss;
      r = recv_plain((int)A0, io_vec(c->io), io_count(c->io), msgf_l2d((int)A3), A4 || (net_kind((int)A0) & NET_ASK) ? &ss : NULL, &dl);
      net_received((int)A0, &ss, (int)A3, r);
      if (r >= 0 && A4) {
        uint32_t len = c->args->namelen;
        net_from((int)A0, &ss, &dl);
        so_addr4((int)A0, &ss, &dl);
        int nl = nnl && nl_index((int)A0) >= 0;
        if (!nl && sockaddr_unnamed(&ss, dl)) len = 0;
        else if (guest_sockaddr_out(A4, &len, nl ? NULL : &ss, dl, 0)) r = -14;
        if (r >= 0 && copy_to_guest(A5, &len, 4)) r = -14;
      }
      break; }
    case 208: case 209: {
      // kernel TLS: none here, as a Linux without its tls module (TCP_ULP "tls" ENOENT, SOL_TLS ENOPROTOOPT).
      // Never accepted and ignored: a TLS library told it took would hand the kernel its records to encrypt,
      // and they would go out as they are
      // (getsockopt TCP_ULP: none, an empty name, as Linux's for a socket with no ULP)
      // UDP's segmentation offload (UDP_SEGMENT 103, UDP_GRO 104): none here, ENOPROTOOPT as a kernel before
      // them. Never accepted and ignored: a sender told it took passes one buffer for many datagrams (QUIC's),
      // and it would go out as a single one
      // TCP's MD5 signatures (TCP_MD5SIG 14, TCP_MD5SIG_EXT 32): none here, ENOPROTOOPT as a Linux without
      // CONFIG_TCP_MD5SIG. Never accepted and ignored: a peer that is to sign would be talked to unsigned
      // Each after what Linux says first: not a socket (ENOTSOCK), a unix one (EOPNOTSUPP: no options but its
      // own), not of the option's protocol (ENOPROTOOPT)
      int ulp = (int)A1 == 6 && (int)A2 == 31, tls = (int)A1 == 282, gso = (int)A1 == 17 && ((int)A2 == 103 || (int)A2 == 104);
      int md5 = (int)A1 == 6 && ((int)A2 == 14 || (int)A2 == 32);
      if (ulp || tls || gso || md5) {
        int k = sock_kind((int)A0);
        if (k < 0) r = k;
        else if (k == 'u') r = -95;
        else if (ulp && k == 'T' && nr == 209) {
          if (!A4) r = -14;  // (vm/ has checked it writable: a caller of sys/ alone may not have)
          else r = copy_to_guest(A4, &(uint32_t){0}, 4);
        } else if (ulp && k == 'T') r = -2;
        // (getsockopt at a level not the socket's protocol's, SOL_TLS with no ULP too: EOPNOTSUPP, as Linux's
        // ip_getsockopt answers it; setsockopt there ENOPROTOOPT)
        else if (nr == 209 && (tls || ((int)A1 == 6 && k != 'T') || ((int)A1 == 17 && k != 'U'))) r = -95;
        else r = -92;
        break;
      }
      _Alignas(8) uint8_t opt[264] = {0};  // the largest value supported, group_source_req
      uint32_t len = (uint32_t)A4;
      if (nr == 209 && copy_from_guest(A4, &len, 4)) { r = -14; break; }
      if ((int32_t)len < 0) { r = -22; break; }
      uint32_t cap = len < sizeof opt ? len : sizeof opt;
      if (nr == 208) {
        if ((int)A1 == 0 && (int)A2 == 4 && len > 40) { r = -22; break; }  // IP_OPTIONS
        if (copy_from_guest(A3, opt, cap)) { r = -14; break; }
        r = so_opt(1, (int)A0, (int)A1, (int)A2, opt, cap, NULL);
      } else {
        len = cap;
        r = so_opt(0, (int)A0, (int)A1, (int)A2, opt, 0, &len);
        if (!r && (copy_to_guest(A3, opt, len < cap ? len : cap) || copy_to_guest(A4, &len, 4))) r = -14;
      }
      break; }
    case 210: {  // Linux unix_shutdown permits a shutdown after the peer closed its end.
      if ((unsigned)A1 > 2) { r = -22; break; }
      r = R(shutdown((int)A0, (int)A1));
      if (r == -107) {
        struct sockaddr_storage local;
        socklen_t len = sizeof local;
        if (!getsockname((int)A0, (struct sockaddr *)&local, &len) && local.ss_family == AF_UNIX) r = 0;
      }
      break;
    }
    case 211: case 212: r = call_msg(c, A1, (int)A2, nr == 211); break;
    case 269: {  // sendmmsg: a sendmsg each, as many as go
      unsigned n = A2 > 1024 ? 1024 : (unsigned)A2;
      if (guest_writable(A1, (size_t)n * 64)) { r = -14; break; }
      r = 0;
      for (unsigned k = 0; k < n; k++) {
        uint64_t msg = A1 + 64 * k;
        int64_t s = call_msg(c, msg, (int)A3, 1);
        if (s >= 0 && copy_to_guest(msg + 56, &(uint32_t){(uint32_t)s}, 4)) s = -14;
        if (s < 0) { if (!k) r = s; break; }
        r = k + 1;
      }
      break; }
    case 243: {  // recvmmsg: a recvmsg each, the first as the flags say, the rest only what is already there
      // (MSG_DONTWAIT: Linux would wait for more without MSG_WAITFORONE, checking the timeout only after each
      // message, so a caller already copes with fewer); the timeout read first, what is left of it written back
      unsigned n = A2 > 1024 ? 1024 : (unsigned)A2;
      int64_t ts[2] = {0, 0}, left[2] = {0, 0};
      struct timespec t0;
      if (A4) {
        if (copy_from_guest(A4, ts, sizeof ts)) { r = -14; break; }
        if (ts[0] < 0 || (uint64_t)ts[1] >= 1000000000) { r = -22; break; }
        clock_gettime(CLOCK_MONOTONIC, &t0);
        left[0] = ts[0], left[1] = ts[1];
      }
      if (guest_writable(A1, (size_t)n * 64)) { r = -14; break; }
      r = 0;
      for (unsigned k = 0; k < n; k++) {
        uint64_t msg = A1 + 64 * k;
        int64_t s = call_msg(c, msg, ((int)A3 & ~0x10000) | (k ? 0x40 : 0), 0);  // (MSG_WAITFORONE; MSG_DONTWAIT)
        if (s >= 0 && copy_to_guest(msg + 56, &(uint32_t){(uint32_t)s}, 4)) s = -14;
        if (s < 0) { if (!k) r = s; break; }
        r = k + 1;
        if (A4) {
          struct timespec t1;
          clock_gettime(CLOCK_MONOTONIC, &t1);
          left[0] = ts[0] - (t1.tv_sec - t0.tv_sec);
          left[1] = ts[1] - (t1.tv_nsec - t0.tv_nsec);
          while (left[1] < 0) { left[1] += 1000000000; left[0]--; }
          while (left[1] >= 1000000000) { left[1] -= 1000000000; left[0]++; }
          if (left[0] < 0) { left[0] = left[1] = 0; break; }
        }
      }
      if (A4 && r > 0) copy_to_guest(A4, left, sizeof left);
      break; }
    case 278: {  // getrandom (GRND_NONBLOCK, GRND_RANDOM, GRND_INSECURE; not the last two both)
      uint8_t buf[4096];
      if ((A2 & ~7ull) || (A2 & 6) == 6) { r = -22; break; }
      size_t len = A1 < 0x7ffff000 ? A1 : 0x7ffff000;
      r = 0;
      while ((size_t)r < len) {
        size_t n = sizeof buf - ((A0 + r) & (sizeof buf - 1));
        if (n > len - r) n = len - r;
        arc4random_buf(buf, n);
        if (copy_to_guest(A0 + r, buf, n)) { if (!r) r = -14; break; }
        r += n;
      }
      break;
    }
    case 291: { // statx
      const char *gp = c->args->path[1];
      if (!gp || !A4) { r = -14; break; }
      if (c->args->overlay_stat) { r = statx_lstat(A4, c->args->overlay_stat, c->args->mount_id); break; }
      struct stat st; int rr; int byfd = !gp[0] && (A2 & 0x1000);
      unsigned mount_id = c->args->mount_id;
      int walked = 0;  // (in a mount: p1 found by the layers' lookup already)
      if (sys_ov_on() && !byfd && gp[0]) {
        struct ovr o;
        int ir = ov_at((int)A0, gp, !(A2 & 0x100), &o);
        if (ir < 0) { r = ir; break; }
        if (ir == 1 && o.host[0]) { strlcpy(p1, o.host, sizeof p1); walked = 1; }
        if (ir == 0 && o.where == 0) { r = -2; break; }
        if (!mount_id && ir == 0) mount_id = sys_mount_id_guest(o.canon);
        if (ir == 0 && o.where == 2) { struct lstat l; idx_stat(o.e, &l); r = statx_lstat(A4, &l, mount_id); break; }
        if (ir == 0) { struct lstat l; ov_upper_lstat(&o, &l); r = statx_lstat(A4, &l, mount_id); break; }
      }
      if (!byfd && !walked && (r = at_path((int)A0, gp, p1, !(A2 & 0x100)))) break;
      rr = stat_host((int)A0, byfd ? NULL : p1, &st);
      if (byfd || !mount_id || !strncmp(p1, "/dev/fd/", 8)) mount_id = sys_mount_id(byfd ? NULL : p1, (int)A0);
      if (rr < 0) { r = R(-1); break; }
      struct lstat l;
      if (node_fd_at(&st, byfd ? NULL : p1, (int)A0, &l) || stat_ns(&st, &l, byfd ? NULL : p1, byfd ? (int)A0 : -1)) {
        r = statx_lstat(A4, &l, mount_id); break;
      }
      uint32_t ou, og;
      guest_owner(&st, byfd ? NULL : p1, byfd ? (int)A0 : -1, &ou, &og);
      idmap_export_ids(&ou, &og);
      _Alignas(8) uint8_t o[256] = {0};
      *(uint32_t *)(o + 0) = 0x17ff;  // STATX_BASIC_STATS | STATX_MNT_ID
      *(uint64_t *)(o + 144) = mount_id;
      *(uint32_t *)(o + 4) = st.st_blksize;
      *(uint32_t *)(o + 16) = memfd_unnamed_at(byfd ? NULL : p1, (int)A0) ? 0 : st.st_nlink; *(uint32_t *)(o + 20) = ou; *(uint32_t *)(o + 24) = og;
      *(uint16_t *)(o + 28) = (uint16_t)guest_mode(&st, byfd ? NULL : p1, byfd ? (int)A0 : -1);
      *(uint64_t *)(o + 32) = proc_ino(st.st_dev, st.st_ino); *(uint64_t *)(o + 40) = st.st_size; *(uint64_t *)(o + 48) = st.st_blocks;
      struct timespec ts[4] = {st.st_atimespec, st.st_birthtimespec, st.st_ctimespec, st.st_mtimespec};
      for (int k = 0; k < 4; k++) { *(int64_t *)(o + 64 + 16 * k) = ts[k].tv_sec; *(uint32_t *)(o + 72 + 16 * k) = (uint32_t)ts[k].tv_nsec; }
      rdev_d2l(st.st_rdev, (uint32_t *)(o + 128), (uint32_t *)(o + 132));
      int minor = snd_minor(st.st_dev, st.st_ino);
      if (minor >= 0) { *(uint16_t *)(o + 28) = 020666; *(uint32_t *)(o + 128) = 116; *(uint32_t *)(o + 132) = minor; }
      if (gpu_node_st(&st)) { *(uint16_t *)(o + 28) = GPU_NODE_MODE; *(uint32_t *)(o + 128) = GPU_NODE_MAJOR; *(uint32_t *)(o + 132) = GPU_NODE_MINOR; }
      uint64_t nd;
      int node = tmp_node((uint64_t)st.st_dev, st.st_ino, &nd);
      if (node) { *(uint16_t *)(o + 28) = (uint16_t)((*(uint16_t *)(o + 28) & 07777) | node); *(uint32_t *)(o + 128) = (uint32_t)(nd >> 8) & 0xfff; *(uint32_t *)(o + 132) = (uint32_t)((nd & 0xff) | ((nd >> 12) & 0xfff00)); }
      dev_t dev = proc_dev(st.st_dev, byfd ? NULL : p1, (int)A0);
      *(uint32_t *)(o + 136) = major(dev); *(uint32_t *)(o + 140) = minor(dev);
      r = copy_to_guest(A4, o, sizeof o); break;
    }
    default: {
      DBG("syscall %d unimplemented\n", nr);
      unsupported_note(U_SYSCALL, nr, 0);
      r = -38;
    }
  }
  if (nr == 200) {
    go_bound(!r);
    sys_active_idmap = previous_idmap;
    guest_idmap_put(binding.idmap);
    gm_change_end(binding.mount);
    socket_bind_done(&binding);
  }
  if (opening) gm_open_end(opening, (int)r, reopened ? NULL : c->args->names[1], (unsigned)A2);
  if (r > 0 && (nr == 63 || nr == 65 || nr == 76 || nr == 286 ||
                (nr == 75 && (sys_fd_getfl((int)A0) & O_ACCMODE) == O_RDONLY))) epoll_pipe_read((int)A0, (size_t)r);
  if (r > 0 && net_counts) net_count_call(nr, x, r);
  // what changed a file's contents: a non-root guest's write takes its set-ID bits away (identity.c)
  if (r > 0 ? nr == 64 || nr == 66 || nr == 68 || nr == 70 || nr == 287 || nr == 71 || nr == 76 || nr == 285 : r == 0 && (nr == 46 || nr == 47))
    setid_written((int)(nr == 76 || nr == 285 ? A2 : A0));
  sun_done();  // (a long unix path's directory: this thread's working directory no more)
  DBG("  -> %lld\n", (long long)r);
  x[0] = (uint64_t)r;
}

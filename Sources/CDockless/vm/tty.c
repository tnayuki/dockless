// The terminals of a container's processes: the one it gets with -t (the caller's own, with dockless in its
// foreground), and each docker exec -t's (a pty its client holds as its own controlling terminal: vm/exec.c).
// Darwin's line discipline does the work (echo, line editing, ^C); what Linux programs see of it is kept here:
// each terminal's foreground process group and session as guest ids, termios in Linux's layout, and the
// signals the line discipline sends (^C, ^\, ^Z, a resize) passed on to the guest's foreground group: dockless's
// own for its terminal, an exec's client's, which it hands on, for that one's. Without one the guest has no
// terminal: terminal ioctls answer ENOTTY, as on Docker's pipes.
// And the pseudo-terminals the guest makes itself (/dev/ptmx), each a pty of the Mac's that is no Mac process's
// controlling terminal, so the line discipline has no one to signal: the engine reads the signal characters off
// what is written to the master and sends their signals, and those of a resize and a hangup, itself.
#include "vm.h"
#include <termios.h>
#include <sys/ioctl.h>
#include <dockless_testing.h>

// [0] the engine's own (-t), named /dev/pts/0 inside as on Docker; the others execs', /dev/pts/1 on. Their
// sessions and groups under proc_lock; an entry made or let go under term_mu too (dkl_tty_path reads it so)
#define MAXTERM 256
static struct term {
  int used, index;
  dev_t rdev;
  int sid, fg;  // guest ids; 0 until a session has it (the engine's: the container's first process's)
  char path[1024];
  // a pty the guest made. The Mac forgets a slave's settings when nothing has it open, and has its master read an
  // end before the first open, where Linux keeps the one and waits in the other: so the engine has the slave open
  // too (held), from the start until the guest's last descriptor of it is closed and its output read. The
  // master's read is then the end that Linux's EIO is
  int pty, held;       // held: that descriptor, -1 when let go
  int masters, slaves;  // the host fds the guest has of each end
  int locked, hung, quoted, pkt;  // TIOCSPTLCK's; the master closed; the last character written a VLNEXT; TIOCPKT's
  uint32_t uid, gid, mode;  // the slave's in /dev/pts (term_mu)
  struct termios keep;      // its settings while it is not held
} terms[MAXTERM];
static int npty, ptmx_major = -1;  // how many of them are ptys; the masters' device
static int8_t hpty[HREF_MAX];      // (proc_lock) a host fd of one: 1 its master, 2 its slave
static uint16_t hterm[HREF_MAX];   // which
static pthread_mutex_t term_mu = PTHREAD_MUTEX_INITIALIZER;
static struct termios saved;
static dispatch_source_t sources[4];

static void restore(void) { tcsetattr(0, TCSANOW, &saved); }

// the terminal host fd h is (proc_lock held), or NULL
static struct term *term_fd(int h) {
  struct stat st;
  if (h < 0 || !isatty(h) || fstat(h, &st)) return NULL;
  for (int k = 0; k < MAXTERM; k++) if (terms[k].used && terms[k].rdev == st.st_rdev) return &terms[k];
  return NULL;
}
// the pty host fd h is the master of (proc_lock held), or NULL: the Mac gives both ends one minor
static struct term *master_fd(int h) {
  struct stat st;
  if (!npty || h < 0 || fstat(h, &st) || !S_ISCHR(st.st_mode) || (int)major(st.st_rdev) != ptmx_major) return NULL;
  for (int k = 1; k < MAXTERM; k++) if (terms[k].used && terms[k].pty && !terms[k].hung && minor(terms[k].rdev) == minor(st.st_rdev)) return &terms[k];
  return NULL;
}
// proc_lock held
static int fg_locked(struct term *tm) {
  if (tm == &terms[0] && !tm->sid && init_proc) { tm->sid = init_proc->sid; tm->fg = init_proc->pgid; }
  return tm->fg;
}

// /proc/<pid>/stat's tty_nr and tpgid (proc_lock held). The same devpts
// number that stat reports on the slave, independent of stdin redirection.
int vm_tty_stat_locked(int sid, int *fg) {
  *fg = -1;
  for (int i = 0; i < MAXTERM; i++) {
    struct term *tm = &terms[i];
    if (!tm->used || tm->hung) continue;
    int group = fg_locked(tm);
    if (sid && tm->sid == sid) {
      *fg = group;
      return (136 << 8) | tm->index;
    }
  }
  return 0;
}

int dkl_tty_list(int *indices, int cap) {
  int n = 0;
  pthread_mutex_lock(&term_mu);
  for (int i = 0; i < MAXTERM && n < cap; i++)
    if (terms[i].used && !terms[i].hung) indices[n++] = terms[i].index;
  pthread_mutex_unlock(&term_mu);
  return n;
}

// proc_lock held
static void signal_group_locked(int g, int sig) {
  struct sinfo si = {0x80, 0, 0, 0, 0};  // SI_KERNEL: the terminal's
  for (int i = 0; g && i < MAXPROC; i++)
    if (procs[i] && !procs[i]->zombie && procs[i]->pgid == g && !init_shields_tty_locked(procs[i], sig)) signal_proc_from(procs[i], sig, &si);
}

static void forward(int sig) {
  pthread_mutex_lock(&proc_lock);
  signal_group_locked(fg_locked(&terms[0]), sig);
  pthread_mutex_unlock(&proc_lock);
}

// before the sandbox: stdin must be a terminal; it is put back as it was when dockless ends
int dkl_tty_open(void) {
  if (!isatty(0) || tcgetattr(0, &saved)) return -1;
  // the terminal this process's controlling one, for its line discipline's signals to come here: a monitor's
  // posix_spawn makes it a session's leader with the terminal open, which takes none by itself (taken
  // otherwise only by a host open of it, a guest's of /dev/tty, which not every program makes)
  if (tcgetpgrp(0) < 0) ioctl(0, TIOCSCTTY, 0);
  struct term *tm = &terms[0];
  if (ttyname_r(0, tm->path, sizeof tm->path)) strlcpy(tm->path, "/dev/tty", sizeof tm->path);
  struct stat st;
  if (!fstat(0, &st)) tm->rdev = st.st_rdev;
  tm->used = 1;
  atexit(restore);
  // Darwin's own status line (^T) and delayed suspend (^Y) are not Linux's
  struct termios t = saved;
  t.c_lflag |= NOKERNINFO;
  t.c_cc[VSTATUS] = t.c_cc[VDSUSP] = _POSIX_VDISABLE;
  tcsetattr(0, TCSANOW, &t);
  static const int sigs[4] = {SIGINT, SIGQUIT, SIGTSTP, SIGWINCH};  // Linux numbers 2, 3, 20, 28
  static const int lsigs[4] = {2, 3, 20, 28};
  for (int k = 0; k < 4; k++) {
    signal(sigs[k], SIG_IGN);  // dockless itself neither ends nor stops; the source still sees them
    sources[k] = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, sigs[k], 0, dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0));
    int ls = lsigs[k];
    dispatch_source_set_event_handler(sources[k], ^{ forward(ls); });
    dispatch_resume(sources[k]);
  }
  signal(SIGTTOU, SIG_IGN);  // termios changes go through even if the shell around dockless moved it to the background
  signal(SIGTTIN, SIG_IGN);
  return 0;
}

// The calling process's controlling terminal (host path), or NULL; off a task, the engine's own
const char *dkl_tty_path(void) {
  int sid = self && self->proc ? self->proc->sid : 0;
  const char *r = NULL;
  pthread_mutex_lock(&term_mu);
  if (sid) {
    for (int k = 0; k < MAXTERM && !r; k++) if (terms[k].used && terms[k].sid == sid) r = terms[k].path;
    if (!r && terms[0].used && !terms[0].sid && (!init_proc || init_proc->sid == sid)) r = terms[0].path;  // (not yet claimed: the first process's)
  } else if (terms[0].used) r = terms[0].path;
  pthread_mutex_unlock(&term_mu);
  return r;
}
// a terminal's host path by its number inside (/dev/pts/N; -1: the container's own, -t's), or NULL
const char *dkl_tty_by_index(int n) {
  const char *r = NULL;
  pthread_mutex_lock(&term_mu);
  if (n < 0 && terms[0].used) r = terms[0].path;
  for (int k = 0; k < MAXTERM && !r; k++) if (terms[k].used && !terms[k].hung && terms[k].index == n) r = terms[k].path;
  pthread_mutex_unlock(&term_mu);
  return r;
}
// a terminal's number inside by its host path or device (path NULL: by rdev); -1 for none
int dkl_tty_index(const char *path, dev_t rdev) {
  int r = -1;
  pthread_mutex_lock(&term_mu);
  for (int k = 0; k < MAXTERM && r < 0; k++)
    if (terms[k].used && (path ? !strcmp(terms[k].path, path) : terms[k].rdev == rdev)) r = terms[k].index;
  pthread_mutex_unlock(&term_mu);
  return r;
}

// the lowest number free from n on, as devpts gives them (term_mu held)
static int free_index(int n) {
  for (int busy = 1; busy; n += busy) { busy = 0; for (int k = 0; k < MAXTERM; k++) if (terms[k].used && terms[k].index == n) busy = 1; }
  return n;
}
// An exec's terminal (vm/exec.c): host fd h, the session of its new process sid (its group too) taking it
// (proc_lock held). The entry for a pty whose last session ended is taken again; -1 when none is left
int vm_tty_attach(int h, int sid) {
  struct stat st;
  if (!isatty(h) || fstat(h, &st)) return -1;
  pthread_mutex_lock(&term_mu);
  int at = -1;
  for (int k = 1; k < MAXTERM && at < 0; k++) if (terms[k].used && terms[k].rdev == st.st_rdev) at = k;
  for (int k = 1; k < MAXTERM && at < 0; k++) if (!terms[k].used) at = k;
  if (at < 0) { pthread_mutex_unlock(&term_mu); return -1; }
  struct term *tm = &terms[at];
  if (!tm->used) tm->index = free_index(1);
  tm->rdev = st.st_rdev;
  char p[MAXPATHLEN];  // (its name as the host gives it for the fd: ttyname_r looks in /dev, which the sandbox keeps from it)
  if (fcntl(h, F_GETPATH, p) < 0 && ttyname_r(h, p, sizeof p)) p[0] = 0;
  strlcpy(tm->path, p, sizeof tm->path);
  tm->sid = tm->fg = sid;
  tm->used = 1;
  pthread_mutex_unlock(&term_mu);
  return at;
}
// the exec's done with it (proc_lock held): let go unless a process of its session is still there
void vm_tty_detach(int at) {
  if (at <= 0 || at >= MAXTERM || !terms[at].used || terms[at].pty) return;
  for (int i = 0; i < MAXPROC; i++) if (procs[i] && !procs[i]->zombie && procs[i]->sid == terms[at].sid) return;
  pthread_mutex_lock(&term_mu);
  terms[at].used = 0;
  pthread_mutex_unlock(&term_mu);
}
void vm_tty_session_ended(int sid) {
  for (int k = 1; k < MAXTERM; k++) if (terms[k].used && terms[k].sid == sid) vm_tty_detach(k);
}
static void hangup_locked(struct term *tm) {
  struct sinfo si = {0x80, 0, 0, 0, 0};
  proc_t *lead = tm->sid ? proc_by_pid(tm->sid) : NULL;
  if (lead && !lead->zombie && lead->sid == tm->sid) { signal_proc_from(lead, 1, &si); signal_proc_from(lead, 18, &si); }
  if (tm->fg != tm->sid) signal_group_locked(tm->fg, 1);
}
// what an exec's client hands on (proc_lock held): a signal the line discipline sent it for the terminal's
// foreground group, or its hangup (the pty's other end closed): SIGHUP and SIGCONT to the session's
// leader, SIGHUP to the foreground group, as Linux's tty_vhangup sends them
void vm_tty_signal(int at, int sig, int hangup) {
  if (at <= 0 || at >= MAXTERM || !terms[at].used) return;
  struct term *tm = &terms[at];
  if (hangup) hangup_locked(tm); else signal_group_locked(tm->fg, sig);
}

// ---- termios: Linux's arm64 layout (4 flag words, c_line, 19 control characters; termios2 adds the
// speeds) against Darwin's
struct ltermios { uint32_t iflag, oflag, cflag, lflag; uint8_t line, cc[19]; uint32_t ispeed, ospeed; };
static const struct { uint32_t l; unsigned long d; } iflags[] = {
  {01, IGNBRK}, {02, BRKINT}, {04, IGNPAR}, {010, PARMRK}, {020, INPCK}, {040, ISTRIP}, {0100, INLCR}, {0200, IGNCR},
  {0400, ICRNL}, {02000, IXON}, {04000, IXANY}, {010000, IXOFF}, {020000, IMAXBEL}, {040000, IUTF8}};
static const struct { uint32_t l; unsigned long d; } oflags[] = {
  {01, OPOST}, {04, ONLCR}, {010, OCRNL}, {020, ONOCR}, {040, ONLRET}, {0100, OFILL}, {0200, OFDEL}, {014000, OXTABS}};
static const struct { uint32_t l; unsigned long d; } cflags[] = {
  {0100, CSTOPB}, {0200, CREAD}, {0400, PARENB}, {01000, PARODD}, {02000, HUPCL}, {04000, CLOCAL}, {020000000000, CRTSCTS}};
static const struct { uint32_t l; unsigned long d; } lflags[] = {
  {01, ISIG}, {02, ICANON}, {010, ECHO}, {020, ECHOE}, {040, ECHOK}, {0100, ECHONL}, {0200, NOFLSH}, {0400, TOSTOP},
  {01000, ECHOCTL}, {02000, ECHOPRT}, {04000, ECHOKE}, {010000, FLUSHO}, {040000, PENDIN}, {0100000, IEXTEN}};
// Linux's control character slots, and Darwin's for each (-1: none)
static const int ccmap[19] = {VINTR, VQUIT, VERASE, VKILL, VEOF, VTIME, VMIN, -1, VSTART, VSTOP, VSUSP, VEOL, VREPRINT, VDISCARD, VWERASE, VLNEXT, VEOL2, -1, -1};
static const speed_t speeds[] = {0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400};
static const speed_t hispeeds[] = {57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000};  // 0x1001...
#define N(a) (sizeof(a) / sizeof((a)[0]))

static uint32_t lspeed(speed_t s) {
  for (unsigned k = 0; k < N(speeds); k++) if (speeds[k] == s) return k;
  for (unsigned k = 0; k < N(hispeeds); k++) if (hispeeds[k] == s) return 0x1001 + k;
  return 0xf;  // B38400
}
static speed_t dspeed(uint32_t c) {
  c &= 0x100f;
  if (c < 16) return speeds[c];
  return c - 0x1001 < N(hispeeds) ? hispeeds[c - 0x1001] : 38400;
}
static void to_linux(const struct termios *d, struct ltermios *l) {
  memset(l, 0, sizeof *l);
  for (unsigned k = 0; k < N(iflags); k++) if (d->c_iflag & iflags[k].d) l->iflag |= iflags[k].l;
  for (unsigned k = 0; k < N(oflags); k++) if ((d->c_oflag & oflags[k].d) == oflags[k].d) l->oflag |= oflags[k].l;
  for (unsigned k = 0; k < N(cflags); k++) if ((d->c_cflag & cflags[k].d) == cflags[k].d) l->cflag |= cflags[k].l;
  for (unsigned k = 0; k < N(lflags); k++) if (d->c_lflag & lflags[k].d) l->lflag |= lflags[k].l;
  l->cflag |= (uint32_t)((d->c_cflag & CSIZE) >> 4);  // CS5..CS8: 0x000..0x300 on Darwin, 0..060 on Linux
  l->cflag |= lspeed(cfgetospeed(d));
  for (int k = 0; k < 19; k++) {
    if (ccmap[k] < 0) continue;
    cc_t v = d->c_cc[ccmap[k]];
    l->cc[k] = (k != 5 && k != 6 && v == _POSIX_VDISABLE) ? 0 : v;  // disabled: 0xff on Darwin, 0 on Linux
  }
  l->ispeed = (uint32_t)cfgetispeed(d);
  l->ospeed = (uint32_t)cfgetospeed(d);
}
static void to_darwin(const struct ltermios *l, struct termios *d) {
  // flags Darwin has and Linux does not keep what they were; the rest follows the guest
  unsigned long ki = 0, ko = 0, kc = 0, kl = 0;
  for (unsigned k = 0; k < N(iflags); k++) ki |= iflags[k].d;
  for (unsigned k = 0; k < N(oflags); k++) ko |= oflags[k].d;
  for (unsigned k = 0; k < N(cflags); k++) kc |= cflags[k].d;
  for (unsigned k = 0; k < N(lflags); k++) kl |= lflags[k].d;
  d->c_iflag &= ~ki; d->c_oflag &= ~ko; d->c_cflag &= ~(kc | CSIZE); d->c_lflag &= ~kl;
  for (unsigned k = 0; k < N(iflags); k++) if (l->iflag & iflags[k].l) d->c_iflag |= iflags[k].d;
  for (unsigned k = 0; k < N(oflags); k++) if ((l->oflag & oflags[k].l) == oflags[k].l) d->c_oflag |= oflags[k].d;
  for (unsigned k = 0; k < N(cflags); k++) if (l->cflag & cflags[k].l) d->c_cflag |= cflags[k].d;
  for (unsigned k = 0; k < N(lflags); k++) if (l->lflag & lflags[k].l) d->c_lflag |= lflags[k].d;
  d->c_cflag |= ((unsigned long)(l->cflag & 060)) << 4;
  d->c_lflag |= NOKERNINFO;
  for (int k = 0; k < 19; k++) {
    if (ccmap[k] < 0) continue;
    d->c_cc[ccmap[k]] = (k != 5 && k != 6 && l->cc[k] == 0) ? _POSIX_VDISABLE : l->cc[k];
  }
  cfsetspeed(d, dspeed(l->cflag));
}
// tests only (dockless_testing.h): the conversions above, on the same layout
_Static_assert(sizeof(struct ltermios) == sizeof(struct dkl_test_ltermios), "termios2 layout");
void dkl_test_termios_to_linux(const struct termios *d, struct dkl_test_ltermios *l) { to_linux(d, (struct ltermios *)l); }
void dkl_test_termios_to_darwin(const struct dkl_test_ltermios *l, struct termios *d) { to_darwin((const struct ltermios *)l, d); }
uint32_t dkl_test_lspeed(speed_t s) { return lspeed(s); }
speed_t dkl_test_dspeed(uint32_t c) { return dspeed(c); }

// ---- the guest's ptys
struct ltermio { uint16_t iflag, oflag, cflag, lflag; uint8_t line, cc[8], pad; };
// a terminal's settings: a pty's through the descriptor held of its slave (set by the master, the Mac would throw
// away the output not read yet), or as kept while there is none
static int term_getattr(int h, struct termios *d) {
  pthread_mutex_lock(&proc_lock);
  struct term *tm = npty ? term_fd(h) : NULL;
  if (npty && !tm) tm = master_fd(h);
  int r = 0;
  if (tm && tm->pty && !tm->hung && tm->held < 0) *d = tm->keep;
  else r = tcgetattr(tm && tm->pty && !tm->hung ? tm->held : h, d);
  int e = errno;
  pthread_mutex_unlock(&proc_lock);
  errno = e;
  return r;
}
static int term_setattr(int h, int when, const struct termios *d) {
  pthread_mutex_lock(&proc_lock);
  struct term *tm = npty ? term_fd(h) : NULL;
  if (npty && !tm) tm = master_fd(h);
  if (!tm || !tm->pty || tm->hung) { pthread_mutex_unlock(&proc_lock); return tcsetattr(h, when, d); }
  // (output not read yet is the master's already on Linux: nothing to wait for)
  int r = 0;
  if (tm->held < 0) tm->keep = *d;
  else {
    if (when == TCSAFLUSH) tcflush(tm->held, TCIFLUSH);
    r = tcsetattr(tm->held, TCSANOW, d);
  }
  int e = errno;
  pthread_mutex_unlock(&proc_lock);
  errno = e;
  return r;
}
// proc_lock held, as for the rest here
static int session_has_tty(int sid) {
  if (sid && terms[0].used && fg_locked(&terms[0]) && terms[0].sid == sid) return 1;
  for (int k = 1; k < MAXTERM; k++) if (terms[k].used && terms[k].sid == sid) return 1;
  return 0;
}
static void disown(struct term *tm) {
  pthread_mutex_lock(&term_mu);
  tm->sid = tm->fg = 0;
  pthread_mutex_unlock(&term_mu);
}
static void term_free(struct term *tm) {
  pthread_mutex_lock(&term_mu);
  tm->used = tm->pty = 0;
  tm->sid = tm->fg = 0;
  __atomic_sub_fetch(&npty, 1, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&term_mu);
}
static void hold(struct term *tm) {
  tm->held = open(tm->path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
  if (tm->held >= 0) tcsetattr(tm->held, TCSANOW, &tm->keep);
}
// the guest's last descriptor of the slave closed: ours too, once the master has read what was written
static void let_go(struct term *tm) {
  int left = 0;
  if (tm->held < 0 || tm->slaves || (!tm->hung && !ioctl(tm->held, TIOCOUTQ, &left) && left > 0)) return;
  tcgetattr(tm->held, &tm->keep);
  close(tm->held);
  tm->held = -1;
}
// the pty of the master h, just opened: its entry, with Linux's settings for a new one
static struct term *pty_made(int h) {
  struct stat st, ss;
  char path[128];
  if (fstat(h, &st) || ptsname_r(h, path, sizeof path)) return NULL;
  int held = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
  if (held < 0 || fstat(held, &ss)) { if (held >= 0) close(held); return NULL; }
  static const struct ltermios fresh = {02400, 05, 0277, 0105073, 0, {3, 034, 0177, 025, 4, 0, 1, 0, 021, 023, 032, 0, 022, 017, 027, 026, 0}, 0, 0};
  struct termios d;
  if (!tcgetattr(held, &d)) {
    d.c_iflag = d.c_oflag = d.c_lflag = 0;
    d.c_cc[VSTATUS] = d.c_cc[VDSUSP] = _POSIX_VDISABLE;
    to_darwin(&fresh, &d);
    tcsetattr(held, TCSANOW, &d);
  }
  pthread_mutex_lock(&term_mu);
  int at = 1;
  while (at < MAXTERM && terms[at].used) at++;
  if (at == MAXTERM) { pthread_mutex_unlock(&term_mu); close(held); return NULL; }
  struct term *tm = &terms[at];
  *tm = (struct term){.index = free_index(terms[0].used), .rdev = ss.st_rdev, .pty = 1, .held = held, .locked = 1, .gid = 5, .mode = 0620, .keep = d};
  tm->uid = self ? self->ids.e_uid : 0;
  strlcpy(tm->path, path, sizeof tm->path);
  tm->used = 1;
  ptmx_major = (int)major(st.st_rdev);
  __atomic_add_fetch(&npty, 1, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&term_mu);
  return tm;
}
// a master for the guest's open of /dev/ptmx (flags Linux's): a host fd, its entry made as it is adopted
// (vm_pty_noted), or -errno
int64_t dkl_ptmx_open(int flags) {
  int h = open("/dev/ptmx", ((flags & 3) == 3 ? O_RDWR : flags & 3) | O_NOCTTY);
  if (h < 0) return errno == EAGAIN || errno == ENXIO ? -ENOSPC : -sys_lerr(errno);
  if (grantpt(h) || unlockpt(h)) { int e = errno; close(h); return -sys_lerr(e); }
  if (flags & 04000) fcntl(h, F_SETFL, O_NONBLOCK);
  if (flags & 02000000) fcntl(h, F_SETFD, FD_CLOEXEC);
  return h;
}
// host fd h is the guest's now (opened, or received in a message): counted if it is an end of a pty; an open of a
// slave (flags Linux's, -1 for none) by a session's leader with no terminal makes it its controlling one. 0, or
// -errno for a new pty there is no room for
int vm_pty_noted(vtask_t *t, int h, int flags) {
  struct stat st;
  if (h < 0 || h >= HREF_MAX || hpty[h] || fstat(h, &st) || !S_ISCHR(st.st_mode)) return 0;
  struct term *tm = term_fd(h);
  if (tm && tm->pty) {
    hpty[h] = 2;
    tm->slaves++;
    if (tm->held < 0 && !tm->hung) hold(tm);
  } else if (tm) {
  } else if ((tm = master_fd(h))) { hpty[h] = 1; tm->masters++; }
  else {
    char p[128];
    if (ptsname_r(h, p, sizeof p)) return 0;  // (no master)
    if (!(tm = pty_made(h))) return -ENOSPC;
    hpty[h] = 1;
    tm->masters = 1;
  }
  if (!tm) return 0;
  hterm[h] = (uint16_t)(tm - terms);
  proc_t *p = t ? t->proc : NULL;
  if (hpty[h] == 2 && p && flags >= 0 && !(flags & (0400 | 010000000)) && !tm->hung && !tm->sid && p->pid == p->sid && !session_has_tty(p->sid)) {
    pthread_mutex_lock(&term_mu);
    tm->sid = p->sid; tm->fg = p->pgid;
    pthread_mutex_unlock(&term_mu);
  }
  return 0;
}
// which end of which pty host fd h is, as it goes (0: none): for vm_pty_closed once it is closed
int vm_pty_take(int h) {
  int r = hpty[h] ? hpty[h] | hterm[h] << 2 : 0;
  hpty[h] = 0;
  return r;
}
void vm_pty_closed(int end) {
  struct term *tm = &terms[end >> 2];
  if ((end & 3) == 1) {
    if (--tm->masters) return;
    pthread_mutex_lock(&term_mu);
    tm->hung = 1;
    pthread_mutex_unlock(&term_mu);
    hangup_locked(tm);
    if (tm->held >= 0) { close(tm->held); tm->held = -1; }
    if (tm->slaves) disown(tm);
  } else {
    tm->slaves--;
    let_go(tm);
  }
  if (tm->hung && !tm->slaves) term_free(tm);
}
// a session's leader has ended: SIGHUP to the foreground group of its pty, which is no one's then
void vm_pty_leader_ended(int sid) {
  for (int k = 1; npty && k < MAXTERM; k++)
    if (terms[k].used && terms[k].pty && terms[k].sid == sid) { signal_group_locked(terms[k].fg, 1); disown(&terms[k]); }
}
// after a read (wrote 0) or a write of n bytes from v by host fd h, r its result: what it is with a master's
int64_t vm_pty_moved(int h, int wrote, const struct iovec *v, int n, size_t size, int64_t r) {
  if (!__atomic_load_n(&npty, __ATOMIC_RELAXED) || h < 0 || h >= HREF_MAX || r < 0 || !size) return r;
  pthread_mutex_lock(&proc_lock);
  struct term *tm = hpty[h] == 1 ? &terms[hterm[h]] : NULL;
  if (tm && !wrote) {
    if (r == 0) r = -EIO;  // (no slave open, and nothing left to read)
    else let_go(tm);
  } else if (tm) {
    struct termios d;
    int have = tm->held >= 0 && !tcgetattr(tm->held, &d);
    int64_t left = r;
    for (int k = 0; k < n && left > 0; k++) {
      const uint8_t *b = v[k].iov_base;
      size_t m = v[k].iov_len < (size_t)left ? v[k].iov_len : (size_t)left;
      left -= (int64_t)m;
      for (size_t i = 0; have && (d.c_lflag & ISIG) && i < m; i++) {
        uint8_t c = b[i];
        if (tm->quoted) { tm->quoted = 0; continue; }
        if (c == _POSIX_VDISABLE) continue;
        if (c == d.c_cc[VINTR]) signal_group_locked(tm->fg, 2);
        else if (c == d.c_cc[VQUIT]) signal_group_locked(tm->fg, 3);
        else if (c == d.c_cc[VSUSP]) signal_group_locked(tm->fg, 20);
        else if (c == d.c_cc[VLNEXT] && (d.c_lflag & IEXTEN) && (d.c_lflag & ICANON)) tm->quoted = 1;
      }
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}
// sys/: the slave at host path p locked still (TIOCSPTLCK): its open is EIO
int dkl_pty_locked(const char *p) {
  int r = 0;
  if (!__atomic_load_n(&npty, __ATOMIC_RELAXED)) return 0;
  pthread_mutex_lock(&term_mu);
  for (int k = 1; k < MAXTERM; k++) if (terms[k].used && terms[k].pty && terms[k].locked && !strcmp(terms[k].path, p)) r = 1;
  pthread_mutex_unlock(&term_mu);
  return r;
}
// sys/: the owner and mode of the slave with this device, as devpts has them; set: those given (-1: left). 0: none
int dkl_pty_attr(dev_t rdev, int64_t *uid, int64_t *gid, int64_t *mode, int set) {
  int r = 0;
  if (!__atomic_load_n(&npty, __ATOMIC_RELAXED)) return 0;
  pthread_mutex_lock(&term_mu);
  for (int k = 1; k < MAXTERM && !r; k++) {
    struct term *tm = &terms[k];
    if (!tm->used || !tm->pty || tm->rdev != rdev) continue;
    r = 1;
    if (set) {
      if (*uid >= 0) tm->uid = (uint32_t)*uid;
      if (*gid >= 0) tm->gid = (uint32_t)*gid;
      if (*mode >= 0) tm->mode = (uint32_t)*mode & 07777;
    } else { *uid = tm->uid; *gid = tm->gid; *mode = tm->mode; }
  }
  pthread_mutex_unlock(&term_mu);
  return r;
}
static int tm_pkt(int h) {
  pthread_mutex_lock(&proc_lock);
  struct term *tm = master_fd(h);
  int r = tm && tm->pkt;
  pthread_mutex_unlock(&proc_lock);
  return r;
}
static void master_ioctl(vtask_t *t, int h, unsigned long req, uint64_t arg, int64_t *r) {
  int v = 0;
  if ((req == 0x5420 || req == 0x40045431) && user_read(t->mm, arg, &v, 4)) { *r = -EFAULT; return; }
  if (req == 0x5420) {
    v = v != 0;
    if ((*r = ioctl(h, TIOCPKT, &v) ? -sys_lerr(errno) : 0)) return;
    // (the Mac tells of what was flushed before packet mode too: that status read away. One byte takes no data)
    struct pollfd pf = {h, POLLIN, 0};
    char status;
    if (v && !tm_pkt(h) && poll(&pf, 1, 0) > 0 && (pf.revents & POLLIN) && read(h, &status, 1) < 0) {}
  }
  pthread_mutex_lock(&proc_lock);
  struct term *tm = master_fd(h);
  *r = 0;
  if (!tm) { pthread_mutex_unlock(&proc_lock); *r = -EIO; return; }
  switch (req) {
    case 0x541B: if (tm->held >= 0) ioctl(tm->held, TIOCOUTQ, &v); break;
    case 0x5420: tm->pkt = v; break;
    case 0x80045430: v = tm->index; break;
    case 0x40045431: pthread_mutex_lock(&term_mu); tm->locked = v != 0; pthread_mutex_unlock(&term_mu); break;
    case 0x80045438: v = tm->pkt; break;
    case 0x80045439: v = tm->locked; break;
    case 0x5441: {  // the slave opened by its master, whatever is mounted at /dev/pts
      int fl = (int)arg, s = tm->locked ? -1 : open(tm->path, oflags_l2d(fl & (3 | 04000 | 02000000)) | O_NOCTTY);
      if (s < 0) { *r = tm->locked ? -EIO : -sys_lerr(errno); break; }
      *r = fd_adopt(t->proc, s, 0);
      if (*r >= 0) vm_pty_noted(t, s, fl);
      break;
    }
  }
  pthread_mutex_unlock(&proc_lock);
  if (!*r && (req >> 30 == 2 || req == 0x541B)) *r = user_write(t->mm, arg, &v, 4);
}
// what a pty's ends do their own way of the ioctls every terminal has: 1 when it was one (its result in *r)
static int pty_ioctl(vtask_t *t, int h, unsigned long req, uint64_t arg, int64_t *r) {
  if (req != 0x5409 && req != 0x5425 && req != 0x540B && req != 0x5414) return 0;
  struct winsize ws, was;
  if (req == 0x5414 && user_read(t->mm, arg, &ws, sizeof ws)) { *r = -EFAULT; return 1; }
  pthread_mutex_lock(&proc_lock);
  struct term *tm = npty ? term_fd(h) : NULL, *of = npty && !tm ? master_fd(h) : NULL;
  if (of) tm = of;
  int is = tm && tm->pty && !tm->hung;
  if (is) switch (req) {
    case 0x5409: case 0x5425: *r = 0; break;  // TCSBRK, TCSBRKP: written is sent
    case 0x540B:  // TCFLSH: the master's input is the slave's output
      *r = arg > 2 ? -EINVAL : 0;
      if (!*r && tm->held >= 0) tcflush(tm->held, arg == 2 ? TCIOFLUSH : (arg == 0) != (of != NULL) ? TCIFLUSH : TCOFLUSH);
      if (!*r) let_go(tm);
      break;
    case 0x5414:
      *r = ioctl(h, TIOCGWINSZ, &was) || ioctl(h, TIOCSWINSZ, &ws) ? -sys_lerr(errno) : 0;
      if (!*r && memcmp(&ws, &was, sizeof ws)) signal_group_locked(tm->fg, 28);
      break;
  }
  pthread_mutex_unlock(&proc_lock);
  return is;
}

// ---- ioctls on a terminal: 1 when req is one (its result in *r), 0 to let sys/ have it
int vm_tty_ioctl(vtask_t *t, int h, unsigned long req, uint64_t arg, int64_t *r) {
  switch (req) {
    case 0x541B: case 0x5420: case 0x80045430: case 0x40045431: case 0x80045438: case 0x80045439: case 0x5441: {
      // FIONREAD, TIOCPKT, TIOCGPTN, TIOCSPTLCK, TIOCGPKT, TIOCGPTLCK, TIOCGPTPEER: a pty's master's (FIONREAD any
      // other's in sys/)
      pthread_mutex_lock(&proc_lock);
      int master = master_fd(h) != NULL;
      pthread_mutex_unlock(&proc_lock);
      if (!master && req == 0x541B) return 0;
      if (!master) *r = -25; else master_ioctl(t, h, req, arg, r);
      return 1;
    }
    case 0x5405: case 0x5406: case 0x5407: case 0x5408:              // TCGETA, TCSETA, TCSETAW, TCSETAF: struct termio's
    case 0x5401: case 0x5402: case 0x5403: case 0x5404:              // TCGETS, TCSETS, TCSETSW, TCSETSF
    case 0x802c542a: case 0x402c542b: case 0x402c542c: case 0x402c542d:  // the termios2 forms
    case 0x5409: case 0x540A: case 0x540B: case 0x540C: case 0x540D: case 0x540E:  // TCSBRK, TCXONC, TCFLSH, TIOCEXCL, TIOCNXCL, TIOCSCTTY
    case 0x540F: case 0x5410: case 0x5411: case 0x5412: case 0x5413: case 0x5414:  // TIOC[GS]PGRP, TIOCOUTQ, TIOCSTI, TIOC[GS]WINSZ
    case 0x5422: case 0x5429: case 0x5425: case 0x5426: case 0x5427: case 0x5428:  // TIOCNOTTY, TIOCGSID, TCSBRKP, TIOCSBRK, TIOCCBRK
      break;
    default: return 0;
  }
  pthread_mutex_lock(&proc_lock);
  int known = term_fd(h) || master_fd(h);
  pthread_mutex_unlock(&proc_lock);
  if (!known) { *r = -25; return 1; }  // ENOTTY: not one of the container's terminals
  proc_t *p = t->proc;
  if (pty_ioctl(t, h, req, arg, r)) return 1;
  int two = (req >> 16) == 0x802c || (req >> 16) == 0x402c;
  size_t lsz = two ? 44 : 36;
  switch (req) {
    case 0x5405: case 0x5406: case 0x5407: case 0x5408: {
      struct termios d;
      struct ltermios l;
      struct ltermio o = {0};
      if (req != 0x5405 && user_read(t->mm, arg, &o, sizeof o)) { *r = -EFAULT; return 1; }
      if (term_getattr(h, &d)) { *r = -sys_lerr(errno); return 1; }
      to_linux(&d, &l);
      if (req == 0x5405) {
        o = (struct ltermio){(uint16_t)l.iflag, (uint16_t)l.oflag, (uint16_t)l.cflag, (uint16_t)l.lflag, l.line, {0}, 0};
        memcpy(o.cc, l.cc, sizeof o.cc);
        *r = user_write(t->mm, arg, &o, sizeof o); return 1;
      }
      l.iflag = (l.iflag & ~0xffffu) | o.iflag; l.oflag = (l.oflag & ~0xffffu) | o.oflag;
      l.cflag = (l.cflag & ~0xffffu) | o.cflag; l.lflag = (l.lflag & ~0xffffu) | o.lflag;
      memcpy(l.cc, o.cc, sizeof o.cc);
      to_darwin(&l, &d);
      *r = term_setattr(h, req == 0x5407 ? TCSADRAIN : req == 0x5408 ? TCSAFLUSH : TCSANOW, &d) ? -sys_lerr(errno) : 0;
      return 1;
    }
    case 0x5401: case 0x802c542a: {
      struct termios d;
      if (term_getattr(h, &d)) { *r = -sys_lerr(errno); return 1; }
      struct ltermios l = {0};
      to_linux(&d, &l);
      *r = user_write(t->mm, arg, &l, lsz); return 1;
    }
    case 0x5402: case 0x5403: case 0x5404: case 0x402c542b: case 0x402c542c: case 0x402c542d: {
      struct termios d;
      struct ltermios l = {0};
      if (user_read(t->mm, arg, &l, lsz)) { *r = -EFAULT; return 1; }
      if (term_getattr(h, &d)) { *r = -sys_lerr(errno); return 1; }
      to_darwin(&l, &d);
      if (two && l.ospeed) cfsetspeed(&d, l.ospeed);
      int k = req & 0xff;  // 02/2b now, 03/2c after output drains, 04/2d after that and flushing input
      int when = (k == 0x03 || k == 0x2c) ? TCSADRAIN : (k == 0x04 || k == 0x2d) ? TCSAFLUSH : TCSANOW;
      *r = term_setattr(h, when, &d) ? -sys_lerr(errno) : 0;
      return 1;
    }
    case 0x5409: case 0x5425: *r = (arg ? tcdrain(h) : tcsendbreak(h, 0)) ? -sys_lerr(errno) : 0; return 1;
    case 0x540A: *r = arg > 3 ? -EINVAL : tcflow(h, (int)arg + 1) ? -sys_lerr(errno) : 0; return 1;  // TCOOFF.. are 0..3, Darwin's 1..4
    case 0x540B: *r = arg > 2 ? -EINVAL : tcflush(h, (int)arg + 1) ? -sys_lerr(errno) : 0; return 1;  // TCIFLUSH.. likewise
    case 0x5411: {
      int v;
      if (ioctl(h, TIOCOUTQ, &v) < 0) { *r = -sys_lerr(errno); return 1; }
      *r = user_write(t->mm, arg, &v, 4); return 1;
    }
    case 0x5412: *r = -1; return 1;  // TIOCSTI: EPERM, as for an unprivileged Linux process
    case 0x5413: case 0x5414: {
      struct winsize ws = {0};
      if (req == 0x5414 && user_read(t->mm, arg, &ws, sizeof ws)) { *r = -EFAULT; return 1; }
      *r = ioctl(h, req == 0x5413 ? TIOCGWINSZ : TIOCSWINSZ, &ws) < 0 ? -sys_lerr(errno) : 0;
      if (!*r && req == 0x5413) *r = user_write(t->mm, arg, &ws, sizeof ws);
      return 1;
    }
    case 0x540C: case 0x540D: case 0x5426: case 0x5427: case 0x5428: *r = 0; return 1;
  }
  // the guest's job control: which group is in the foreground, of which session
  pthread_mutex_lock(&proc_lock);
  struct term *tm = term_fd(h), *of = tm ? NULL : master_fd(h);
  int own = tm && tm->pty && (tm->sid != p->sid || !p->sid);  // (a pty asked by its slave: by its own session only)
  if (of) tm = of;
  if (!tm || (own && req != 0x540E)) { pthread_mutex_unlock(&proc_lock); *r = -25; return 1; }  // (a terminal none of the container's is)
  int fg = fg_locked(tm);
  switch (req) {
    case 0x540F: *r = user_write(t->mm, arg, &fg, 4); break;
    case 0x5429: if (!tm->sid) { *r = -25; break; }
      *r = user_write(t->mm, arg, &tm->sid, 4); break;
    case 0x5410: {
      int g;
      if (user_read(t->mm, arg, &g, 4)) { *r = -EFAULT; break; }
      int found = 0;
      for (int i = 0; i < MAXPROC && !found; i++) if (procs[i] && !procs[i]->zombie && procs[i]->pgid == g && procs[i]->sid == p->sid) found = 1;
      if (g <= 0) *r = -EINVAL;
      else if (p->sid != tm->sid) *r = -25;
      else if (!found) *r = -1;  // EPERM
      else if (p->pgid != fg && !(t->blocked & SIGBIT(22)) && !dropped(p, 22)) {
        // a background group taking the terminal stops, unless SIGTTOU is blocked or ignored (as shells do)
        for (int i = 0; i < MAXPROC; i++) if (procs[i] && !procs[i]->zombie && procs[i]->pgid == p->pgid) signal_proc_locked(procs[i], 22);
        *r = -4;
      } else { tm->fg = g; *r = 0; }
      break;
    }
    case 0x540E:  // TIOCSCTTY: a session leader takes the terminal
      if (tm->pty && p->sid == p->pid && tm->sid == p->sid) { *r = 0; break; }  // (its own already)
      if (p->sid != p->pid || (tm->pty && (tm->sid ? arg != 1 || !dkl_cap(&t->caps, 21) : session_has_tty(p->sid)))) *r = -1;  // (another's: CAP_SYS_ADMIN takes it)
      else { tm->sid = p->sid; tm->fg = p->pgid; *r = 0; }
      break;
    case 0x5422:  // TIOCNOTTY: the engine's own and an exec's stay (no SIGHUP to send); a pty is let go by its leader
      *r = p->sid == tm->sid ? 0 : -25;
      if (!*r && tm->pty && p->pid == p->sid) {
        signal_group_locked(tm->fg, 1); signal_group_locked(tm->fg, 18);
        disown(tm);
      }
      break;
  }
  pthread_mutex_unlock(&proc_lock);
  return 1;
}

// Background reads stop the process group with SIGTTIN. With TOSTOP set,
// writes do too (SIGTTOU), unless the writer blocks or ignores it. proc_lock held.
int vm_tty_io_locked(vtask_t *t, int h, int writing) {
  proc_t *p = t->proc;
  if ((!npty && !terms[0].used) || h < 0 || h >= MAXHOSTFD || hkind[h] == 1) return 0;
  struct term *tm = term_fd(h);
  int fg = tm ? fg_locked(tm) : 0;
  if (!tm || p->sid != tm->sid || p->pgid == fg) return 0;
  if (writing) {
    struct termios d;
    if (tcgetattr(h, &d) || !(d.c_lflag & TOSTOP)) return 0;
  }
  int sig = writing ? 22 : 21;
  if ((t->blocked & SIGBIT(sig)) || dropped(p, sig)) return writing ? 0 : -5;
  if (pgrp_orphaned(p->pgid)) return -5;
  signal_group_locked(p->pgid, sig);
  return -4;
}

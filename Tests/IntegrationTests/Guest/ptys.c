// the program's own pseudo-terminals (/dev/ptmx), as Linux's devpts and tty layer have them: names, numbers and
// modes, the lock, settings, end of file, signals from the line discipline, hangups, poll, epoll, packet mode
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#ifndef TIOCGPTPEER
#define TIOCGPTPEER 0x5441
#endif

static const char *e(long r) {
  static char b[4][24];
  static int k;
  k = (k + 1) % 4;
  if (r >= 0) snprintf(b[k], sizeof b[k], "%ld", r);
  else return errno == EIO ? "EIO" : errno == EAGAIN ? "EAGAIN" : errno == ENOTTY ? "ENOTTY" : errno == EFAULT ? "EFAULT" : errno == EPERM ? "EPERM" : strerror(errno);
  return b[k];
}
static volatile sig_atomic_t got[65];
static void on(int s) { got[s]++; }
static char buf[4096];
static int events(int fd) { struct pollfd p = {fd, POLLIN, 0}; poll(&p, 1, 0); return p.revents; }
static const char *text(int fd) {
  int n = (int)read(fd, buf, sizeof buf - 1), o = 0;
  static char out[256];
  if (n < 0) return e(n);
  out[0] = 0;
  for (int i = 0; i < n && o < 250; i++) o += buf[i] < 32 ? snprintf(out + o, sizeof out - (size_t)o, "^%c", buf[i] + 64) : snprintf(out + o, sizeof out - (size_t)o, "%c", buf[i]);
  return n ? out : "end";
}
static int open_pair(int *m, int *s) {
  int zero = 0, n;
  *m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
  if (*m < 0 || ioctl(*m, TIOCSPTLCK, &zero) || ioctl(*m, TIOCGPTN, &n)) return -1;
  snprintf(buf, sizeof buf, "/dev/pts/%d", n);
  *s = open(buf, O_RDWR | O_NOCTTY);
  return *s < 0 ? -1 : n;
}

// A session with a controlling terminal and a second, background process group.
static int background_write(void) {
  int m, s, index;
  if (setsid() < 0 || (index = open_pair(&m, &s)) < 0) return 1;
  signal(SIGHUP, SIG_IGN);
  DIR *dir = opendir("/dev/pts");
  if (!dir) return 2;
  int seen = 0;
  char name[32];
  snprintf(name, sizeof name, "%d", index);
  for (struct dirent *x; (x = readdir(dir));) {
    if (x->d_type != DT_CHR) continue;
    if (!strcmp(x->d_name, "ptmx")) seen |= 1;
    if (!strcmp(x->d_name, name)) seen |= 2;
  }
  int slave = openat(dirfd(dir), name, O_RDWR);
  closedir(dir);
  if (seen != 3 || slave < 0 || tcgetsid(slave) != getpid()) return 3;
  struct stat st;
  int fd = open("/proc/self/stat", O_RDONLY), tty, fg;
  if (fd < 0 || fstat(s, &st)) return 4;
  ssize_t len = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (len <= 0) return 5;
  buf[len] = 0;
  char *end = strrchr(buf, ')');
  if (!end || sscanf(end + 1, " %*c %*d %*d %*d %d %d", &tty, &fg) != 2 ||
      tty != (int)st.st_rdev || fg != getpgrp()) return 6;
  struct termios t;
  if (tcgetattr(s, &t)) return 7;
  t.c_lflag |= TOSTOP;
  if (tcsetattr(s, TCSANOW, &t)) return 8;
  pid_t child = fork();
  if (!child) {
    struct sigaction sa = {.sa_handler = on};
    if (setpgid(0, 0) || sigaction(SIGTTOU, &sa, NULL)) _exit(10);
    if (write(s, "x", 1) != -1 || errno != EINTR || !got[SIGTTOU]) _exit(11);
    signal(SIGTTOU, SIG_IGN);
    _exit(write(s, "y", 1) == 1 ? 0 : 12);
  }
  int status;
  if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 9;
  if (WEXITSTATUS(status)) return WEXITSTATUS(status);
  if (read(m, buf, 1) != 1 || buf[0] != 'y') return 13;
  // With the default action the write stops, then completes in the foreground.
  child = fork();
  if (!child) {
    if (setpgid(0, 0) || signal(SIGTTOU, SIG_DFL) == SIG_ERR) _exit(14);
    struct iovec iov[] = {{"z", 1}, {"!", 1}};
    _exit(writev(s, iov, 2) == 2 ? 0 : 15);
  }
  if (child < 0 || waitpid(child, &status, WUNTRACED) != child || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGTTOU) return 16;
  if (tcsetpgrp(s, child)) return 17;
  // The session leader is now in an orphaned background group.
  if (write(s, "x", 1) != -1 || errno != EIO) return 20;
  if (kill(child, SIGCONT)) return 21;
  if (waitpid(child, &status, 0) != child || status) return 18;
  if (read(m, buf, 2) != 2 || memcmp(buf, "z!", 2)) return 19;
  return 0;
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  alarm(40);
  pid_t leader = fork();
  if (!leader) _exit(background_write());
  int status = 0;
  if (leader < 0 || waitpid(leader, &status, 0) != leader || status) {
    fprintf(stderr, "background write failed with status %#x\n", status);
    return 1;
  }
  struct stat st;
  struct termios t;
  int m = open("/dev/ptmx", O_RDWR | O_NOCTTY), n = -1, zero = 0, one = 1;
  printf("open %d gptn %s %d", m >= 0, e(ioctl(m, TIOCGPTN, &n)), n);
  char name[32];
  snprintf(name, sizeof name, "/dev/pts/%d", n);
  printf(" locked %s", e(open(name, O_RDWR | O_NOCTTY)));
  ioctl(m, TIOCSPTLCK, &zero);
  fcntl(m, F_SETFL, O_NONBLOCK);
  printf(" early %s %x", text(m), events(m));
  int s = open(name, O_RDWR | O_NOCTTY);
  fstat(m, &st);
  printf(" master %u:%u", major(st.st_rdev), minor(st.st_rdev));
  fstat(s, &st);
  printf(" slave %u:%u %o %u:%u %s\n", major(st.st_rdev), minor(st.st_rdev), st.st_mode, st.st_uid, st.st_gid, ttyname(s) ? ttyname(s) : "?");

  tcgetattr(m, &t);
  printf("termios %x %x %x %x %d", t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag, t.c_cc[VINTR]);
  printf(" bad %s %s %s", e(ioctl(m, TCGETA, NULL)), e(ioctl(m, TCGETS, NULL)), e(ioctl(m, 9999999, buf)));
  char termio[18];
  printf(" termio %s\n", e(ioctl(s, TCGETA, termio)));

  write(m, "ab\n", 3);
  printf("line %s", text(s));
  printf(" echo %s", text(m));
  write(s, "x\n", 2);
  ioctl(m, FIONREAD, &n);
  t.c_lflag &= ~(tcflag_t)ECHO;
  printf(" pending %d set %s", n, e(tcsetattr(m, TCSADRAIN, &t)));
  printf(" kept %s", text(m));
  int ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLIN, .data.fd = m}, out[2];
  epoll_ctl(ep, EPOLL_CTL_ADD, m, &ev);
  printf(" epoll %d", epoll_wait(ep, out, 2, 0));
  write(s, "last", 4);
  close(s);
  printf(" closed %x %s", events(m) & POLLIN, text(m));
  printf(" then %x %s", events(m) & (POLLIN | POLLHUP), text(m));
  out[0].events = 0;
  n = epoll_wait(ep, out, 2, 1000);
  printf(" epoll %d %x", n, out[0].events & EPOLLHUP);
  s = open(name, O_RDWR | O_NOCTTY);
  tcgetattr(s, &t);
  printf(" again %s echo %d\n", text(m), !!(t.c_lflag & ECHO));

  ioctl(m, TIOCPKT, &one);
  write(s, "p", 1);
  printf("packet %s", text(m));
  ioctl(m, TIOCPKT, &zero);
  int peer = ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY);
  printf(" peer %s", peer >= 0 && ttyname(peer) ? ttyname(peer) : e(peer));
  printf(" chown %s chmod %s", e(fchown(s, 1000, -1)), e(chmod(name, 0600)));
  stat(name, &st);
  printf(" %u:%u %o", st.st_uid, st.st_gid, st.st_mode & 07777);
  pid_t g;
  printf(" pgrp %s %s\n", e(ioctl(s, TIOCGPGRP, &g)), e(ioctl(m, TIOCGPGRP, &g)));
  close(peer); close(s); close(m);
  printf("gone %s\n", e(open(name, O_RDWR | O_NOCTTY)));

  // a session on it: job control, the signal characters, a resize, the hangup
  int up[2];
  if (open_pair(&m, &s) < 0 || pipe(up)) return 1;
  pid_t pid = fork();
  if (!pid) {
    struct sigaction sa = {.sa_handler = on};
    int sigs[] = {SIGINT, SIGQUIT, SIGTSTP, SIGWINCH, SIGHUP, SIGCONT};
    sigset_t all, none;
    for (int i = 0; i < 6; i++) sigaction(sigs[i], &sa, NULL);
    sigfillset(&all); sigemptyset(&none);
    sigdelset(&all, SIGALRM);
    sigprocmask(SIG_SETMASK, &all, NULL);
    close(m); close(s);
    dprintf(up[1], "ctty none %s", e(open("/dev/tty", O_RDWR)) );
    setsid();
    s = open(buf, O_RDWR);  // (buf: open_pair's name) its controlling terminal by the open
    int tty = open("/dev/tty", O_RDWR);
    dprintf(up[1], " open %d %d %d scty %s", tty >= 0, tcgetsid(s) == getpid(), tcgetpgrp(s) == getpid(), e(ioctl(s, TIOCSCTTY, 0)));
    close(tty);
    dprintf(up[1], "\n");
    for (int i = 0; i < 5; i++) {
      while (!got[sigs[i]]) sigsuspend(&none);
      dprintf(up[1], "%d", i);
    }
    n = (int)read(s, buf, sizeof buf);
    dprintf(up[1], " hung read %d write %s\n", n, e(write(s, "x", 1)));
    _exit(0);
  }
  close(s);
  close(up[1]);
  FILE *f = fdopen(up[0], "r");
  char line[256];
  printf("%s", fgets(line, sizeof line, f));
  const char *keys = "\003\034\032";
  char ok[8] = "";
  for (int i = 0; i < 4; i++) {
    struct winsize ws = {40, 100, 0, 0};
    if (i < 3) write(m, keys + i, 1); else ioctl(m, TIOCSWINSZ, &ws);
    ok[i] = (char)fgetc(f);
  }
  printf("signals %s sid %d", ok, ioctl(m, TIOCGSID, &g) == 0 && g == pid);
  close(m);
  printf(" hup %s", fgets(line, sizeof line, f));
  waitpid(pid, &n, 0);

  // ^C ends a program that has no handler; its end is the master's EIO; a leader's end hangs its group up
  if (open_pair(&m, &s) < 0) return 1;
  if (!(pid = fork())) { setsid(); ioctl(s, TIOCSCTTY, 0); close(m); write(s, "up", 2); for (;;) pause(); }
  close(s);
  printf("run %s", text(m));
  write(m, "\026\003\003", 3);
  waitpid(pid, &n, 0);
  printf(" ended by %d", WTERMSIG(n));
  while ((n = (int)read(m, buf, sizeof buf)) > 0) {}
  printf(" read %s\n", e(n));
  close(m);

  // both ends passed in a message, the only descriptor of the slave the one received
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  if ((n = open_pair(&m, &s)) < 0) return 1;
  union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr h; } c = {0};
  struct iovec io = {"f", 1};
  struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof c};
  c.h.cmsg_level = SOL_SOCKET; c.h.cmsg_type = SCM_RIGHTS; c.h.cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(&c.h), &s, sizeof s);
  sendmsg(sv[0], &msg, 0);
  io.iov_base = buf;
  recvmsg(sv[1], &msg, 0);
  int r;
  memcpy(&r, CMSG_DATA(&c.h), sizeof r);
  close(s);
  write(r, "rights", 6);
  printf("number %d %s", n, text(m));
  close(r);
  printf(" %s\n", text(m));
  close(m);

  // a master opened to read or to write only
  printf("modes");
  for (int k = O_RDONLY; k <= O_WRONLY; k++) {
    m = open("/dev/ptmx", k | O_NOCTTY);
    ioctl(m, TIOCSPTLCK, &zero); ioctl(m, TIOCGPTN, &n);
    snprintf(name, sizeof name, "/dev/pts/%d", n);
    s = open(name, O_RDWR | O_NOCTTY);
    write(s, "out", 3);
    printf(" %d write %s", fcntl(m, F_GETFL) & O_ACCMODE, e(write(m, "in\n", 3)));
    printf(" read %s", e(read(m, buf, sizeof buf)));
    if (k == O_WRONLY) printf(" slave %d", (int)read(s, buf, sizeof buf));
    close(s); close(m);
  }
  printf("\n");
  return 0;
}

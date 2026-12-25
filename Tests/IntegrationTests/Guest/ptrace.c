// ptrace's stops as their tracer waits for them, what it reads there (registers, memory, siginfo, the system
// call), what it may trace, and what becomes of a tracee let go
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SEIZE_ 0x4206
#define INTERRUPT_ 0x4207
#define LISTEN_ 0x4208
#define SYSINFO_ 0x420e
#define ALL 0x40000000  // __WALL
#if defined(__aarch64__)
#define ARCH 0xC00000B7u
#define PC 32
#elif defined(__x86_64__)
#define ARCH 0xC000003Eu
#define PC 16
#else
#define ARCH 0x40000003u
#define PC 12
#endif
struct info { uint8_t op, pad[3]; uint32_t arch; uint64_t ip, sp; union { struct { uint64_t nr, args[6]; } entry; struct { int64_t rval; uint8_t err; } exit; }; };

static long pt(long req, int pid, long addr, void *data) { return syscall(SYS_ptrace, req, pid, addr, data); }
static const char *er(long r) {
  return r >= 0 ? "ok" : errno == EPERM ? "EPERM" : errno == ESRCH ? "ESRCH" : errno == EIO ? "EIO" : errno == EINVAL ? "EINVAL" : errno == ECHILD ? "ECHILD" : strerror(errno);
}
// a status, short: "x3" exited with 3, "k9" killed, "s19" stopped, "s5.4" at event 4
static const char *st(int s) {
  static char b[4][24];
  static int k;
  char *o = b[k = (k + 1) & 3];
  if (WIFEXITED(s)) sprintf(o, "x%d", WEXITSTATUS(s));
  else if (WIFSIGNALED(s)) sprintf(o, "k%d", WTERMSIG(s));
  else if (s == 0xffff) strcpy(o, "c");
  else if (s >> 16) sprintf(o, "s%d.%d", WSTOPSIG(s), s >> 16);
  else sprintf(o, "s%d", WSTOPSIG(s));
  return o;
}
static const char *waits(int pid) {
  int s = 0;
  long r = waitpid(pid, &s, ALL);
  return r < 0 ? er(r) : st(s);
}
static void msleep(int ms) { struct timespec t = {ms / 1000, ms % 1000 * 1000000L}; while (nanosleep(&t, &t)) {} }
static long word(int pid, void *at) { long v = 0; return pt(PTRACE_PEEKDATA, pid, (long)at, &v) ? -1 : v; }
static void regs(int pid, unsigned long r[40], size_t *n) {
  struct iovec v = {r, 40 * sizeof *r};
  *n = pt(0x4204, pid, 1, &v) ? 0 : v.iov_len;
}
static const char *field(int pid, const char *name) {
  static char b[64], line[256];
  char path[64];
  sprintf(path, "/proc/%d/status", pid);
  FILE *f = fopen(path, "r");
  strcpy(b, "?");
  while (f && fgets(line, sizeof line, f)) if (!strncmp(line, name, strlen(name))) { sscanf(line + strlen(name), ":%63s", b); break; }
  if (f) fclose(f);
  return b;
}

// until pid waits in a call
static void asleep(int pid) {
  char path[64], c = 0;
  sprintf(path, "/proc/%d/stat", pid);
  while (c != 'S') {
    msleep(5);
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (fscanf(f, "%*d (%*[^)]) %c", &c) != 1) c = 0;
    fclose(f);
  }
}

static volatile long mark = 1;
static volatile int took;
static void on(int s) { took = s; }

// every signal stops, whatever is done about it, and goes no further with 0
static void signals(void) {
  int pid = fork(), n = 0, same = 0;
  if (!pid) {
    pt(PTRACE_TRACEME, 0, 0, 0);
    signal(SIGUSR2, SIG_IGN);
    for (int s = 1; s <= 64; s++) if (s != 9) syscall(SYS_tkill, syscall(SYS_gettid), s);
    _exit(7);
  }
  int s;
  while (waitpid(pid, &s, 0) == pid && WIFSTOPPED(s)) {
    siginfo_t si;
    n++;
    if (!pt(PTRACE_GETSIGINFO, pid, 0, &si) && si.si_signo == WSTOPSIG(s) && si.si_code == SI_TKILL && si.si_pid == pid) same++;
    pt(PTRACE_CONT, pid, 0, 0);
  }
  printf("signals %d %d %s\n", n, same, st(s));
  // another in its place, its handler run; then a death by the one it had
  if (!(pid = fork())) {
    pt(PTRACE_TRACEME, 0, 0, 0);
    signal(SIGUSR1, on);
    kill(getpid(), SIGUSR2);
    if (took == SIGUSR1) kill(getpid(), SIGTERM);
    _exit(1);
  }
  printf("swapped %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, (void *)SIGUSR1);
  printf(" %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, (void *)SIGTERM);
  printf(" %s\n", waits(pid));
  // a fault: its tracer first
  if (!(pid = fork())) { pt(PTRACE_TRACEME, 0, 0, 0); *(volatile int *)16 = 1; _exit(1); }
  siginfo_t si;
  memset(&si, 0, sizeof si);
  printf("fault %s", waits(pid));
  pt(PTRACE_GETSIGINFO, pid, 0, &si);
  printf(" %d %d %ld", si.si_signo, si.si_code, (long)si.si_addr);
  pt(PTRACE_CONT, pid, 0, (void *)SIGSEGV);
  printf(" %s\n", waits(pid));
}

// a system call's entry and exit
static void calls(void) {
  int pid = fork();
  if (!pid) {
    pt(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    syscall(SYS_dup3, -1, 77, 0x123);
    _exit(3);
  }
  printf("calls %s", waits(pid));
  printf(" %s", er(pt(PTRACE_SETOPTIONS, pid, 0, (void *)1L)));
  int s, seen = 0;
  for (;;) {
    pt(PTRACE_SYSCALL, pid, 0, 0);
    if (waitpid(pid, &s, 0) != pid || !WIFSTOPPED(s)) break;
    struct info in;
    unsigned long r[40] = {0}, msg = 0;
    size_t n;
    memset(&in, 0, sizeof in);
    long size = pt(SYSINFO_, pid, sizeof in, &in);
    pt(PTRACE_GETEVENTMSG, pid, 0, &msg);
    regs(pid, r, &n);
    if (in.op == 1 && in.entry.nr == SYS_dup3) {
      seen = 1;
      printf(" entry %s %ld %d %lu args %d %d %x regs %d", st(s), size, in.arch == ARCH, msg, (int)in.entry.args[0], (int)in.entry.args[1],
             (int)in.entry.args[2], n > 0 && r[PC] == in.ip);
    } else if (in.op == 2 && seen) {
      printf(" exit %ld %lu %d %d", size, msg, (int)in.exit.rval, in.exit.err);
      seen = 0;
    }
  }
  printf(" end %s\n", st(s));
}

static void *thread(void *arg) { syscall(SYS_exit, 9); return arg; }

// the events of a fork, a vfork, an exec, a thread and the ends of each
static void events(const char *me) {
  int pid = fork(), s, got;
  if (!pid) {
    pt(PTRACE_TRACEME, 0, 0, 0);
    raise(SIGSTOP);
    int c = fork();
    if (!c) _exit(4);
    waitpid(c, NULL, 0);
    pthread_t th;
    pthread_create(&th, NULL, thread, NULL);
    msleep(50);  // (not joined: musl's join waits for more than the thread's end)
    if (!vfork()) { execl(me, me, "nothing", (char *)NULL); _exit(1); }
    wait(NULL);
    execl(me, me, "nothing", (char *)NULL);
    _exit(1);
  }
  waitpid(pid, &s, 0);
  printf("events %s", er(pt(PTRACE_SETOPTIONS, pid, 0, (void *)(long)(0x7f))));
  pt(PTRACE_CONT, pid, 0, 0);
  int forks = 0, vforks = 0, clones = 0, execs = 0, vdone = 0, exits = 0, stops = 0, ends = 0, named = 0, msg4 = 0, msg9 = 0;
  static int kids[16];
  int nk = 0;
  while ((got = waitpid(-1, &s, ALL)) > 0) {
    if (!WIFSTOPPED(s)) { ends++; if (got == pid) printf(" last %s", st(s)); if (WIFEXITED(s) && WEXITSTATUS(s) == 9) msg9++; continue; }
    unsigned long msg = 0;
    pt(PTRACE_GETEVENTMSG, got, 0, &msg);
    int e = s >> 16;
    if (e == 1) forks++;
    if (e == 2) vforks++;
    if (e == 3) clones++;
    if (e >= 1 && e <= 3) kids[nk++ & 15] = (int)msg;
    if (e == 4) { execs++; named += msg == (unsigned long)got; }
    if (e == 5) { vdone++; for (int k = 0; k < nk; k++) named += kids[k] == (int)msg; }
    if (e == 6) { exits++; msg4 += msg == 0x400; }
    if (!e && WSTOPSIG(s) == SIGSTOP) stops++;
    pt(PTRACE_CONT, got, 0, (void *)(long)(e || WSTOPSIG(s) == SIGSTOP ? 0 : WSTOPSIG(s)));
  }
  printf(" fork %d vfork %d clone %d exec %d vdone %d exit %d first-stops %d ends %d named %d codes %d %d\n", forks, vforks, clones, execs, vdone,
         exits, stops, ends, named, msg4, msg9);
  // no options: an exec is a SIGTRAP
  if (!(pid = fork())) { pt(PTRACE_TRACEME, 0, 0, 0); execl(me, me, "nothing", (char *)NULL); _exit(1); }
  printf("exec %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s\n", waits(pid));
}

// attached to in a call that waits: the call goes on after, and memory is read
static void attached(void) {
  int p[2];
  if (pipe(p)) return;
  int pid = fork();
  if (!pid) {
    char c = 0;
    mark = 0x1234567;
    _exit(read(p[0], &c, 1) == 1 ? c : 99);
  }
  asleep(pid);
  printf("attached %s", er(pt(PTRACE_ATTACH, pid, 0, 0)));
  printf(" %s %lx", waits(pid), word(pid, (void *)&mark));
  printf(" bad %s", er(pt(PTRACE_PEEKDATA, pid, 8, &(long){0})));
  printf(" state %s", field(pid, "State"));
  printf(" by %d again %s", atoi(field(pid, "TracerPid")) == getpid(), er(pt(PTRACE_ATTACH, pid, 0, 0)));
  printf(" cont %s", er(pt(PTRACE_CONT, pid, 0, 0)));
  msleep(20);
  printf(" running %s", er(pt(PTRACE_CONT, pid, 0, 0)));
  kill(pid, SIGWINCH);  // (nothing of it but the stop)
  printf(" %s detach %s", waits(pid), er(pt(PTRACE_DETACH, pid, 0, 0)));
  printf(" by %s", field(pid, "TracerPid"));
  if (write(p[1], "\5", 1) != 1) return;
  printf(" %s\n", waits(pid));
  close(p[0]); close(p[1]);
}

// seized: PTRACE_INTERRUPT, a stop of the process listened through, its continue told
static void seized(void) {
  int pid = fork();
  if (!pid) {
    signal(SIGUSR1, on);
    sigset_t none, usr;
    sigemptyset(&none); sigemptyset(&usr); sigaddset(&usr, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr, NULL);
    sigsuspend(&none);
    sigset_t now;
    sigprocmask(SIG_BLOCK, NULL, &now);
    _exit(took == SIGUSR1 && sigismember(&now, SIGUSR1) ? 6 : 1);
  }
  asleep(pid);
  printf("seized %s", er(pt(SEIZE_, pid, 0, 0)));
  msleep(20);
  int s = 0;
  printf(" none %d", waitpid(pid, &s, WNOHANG));
  pt(INTERRUPT_, pid, 0, 0);
  printf(" interrupt %s listen %s", waits(pid), er(pt(PTRACE_CONT, pid, 0, 0)));
  kill(pid, SIGSTOP);
  printf(" %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, (void *)SIGSTOP);
  printf(" %s", waits(pid));
  siginfo_t si;
  if (!pt(PTRACE_GETSIGINFO, pid, 0, &si)) printf(" si %d %x", si.si_signo, si.si_code);
  printf(" %s", er(pt(LISTEN_, pid, 0, 0)));
  printf(" none %d busy %s", waitpid(pid, &s, WNOHANG | ALL), er(pt(PTRACE_CONT, pid, 0, 0)));
  kill(pid, SIGCONT);
  printf(" %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, (void *)SIGCONT);
  kill(pid, SIGUSR1);
  printf(" %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, (void *)SIGUSR1);
  printf(" %s\n", waits(pid));
}

// one stopped already is ptrace's at once; let go of, it is stopped still
static void stopped(void) {
  int pid = fork(), s = 0;
  if (!pid) { raise(SIGSTOP); _exit(8); }
  waitpid(pid, &s, WUNTRACED);
  printf("stopped %s %s", st(s), er(pt(PTRACE_ATTACH, pid, 0, 0)));
  siginfo_t si;
  printf(" at once %s", er(pt(PTRACE_GETSIGINFO, pid, 0, &si)));
  printf(" %s", waits(pid));
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s", waits(pid));
  pt(PTRACE_DETACH, pid, 0, 0);
  msleep(20);
  printf(" then %s", field(pid, "State"));
  kill(pid, SIGCONT);
  printf(" %s\n", waits(pid));
}

// a tracer that is not the parent: it has the end first; one that ends lets go, or kills
static void others(void) {
  int p[2], go[2], looked[2];
  char c;
  if (pipe(p) || pipe(go) || pipe(looked)) return;
  int pid = fork();
  if (!pid) { close(go[1]); _exit(read(go[0], &c, 1) == 0 ? 12 : 1); }
  fflush(stdout);
  int by = fork();
  if (!by) {
    close(go[1]);
    long r = pt(SEIZE_, pid, 0, 0);
    if (write(p[1], "a", 1) != 1) _exit(1);
    if (read(looked[0], &c, 1) != 1) _exit(1);
    int s = 0;
    long w = waitpid(pid, &s, ALL);
    printf("others %s %s %s", er(r), w == pid ? "waits" : er(w), st(s));
    fflush(stdout);
    _exit(0);
  }
  if (read(p[0], &c, 1) != 1) return;
  close(go[1]);
  msleep(50);
  int s = 0;
  int early = waitpid(pid, &s, WNOHANG);
  if (write(looked[1], "a", 1) != 1) return;
  waitpid(by, NULL, 0);
  printf(" early %d then %s\n", early, waits(pid));
  for (int kills = 0; kills < 2; kills++) {
    if (pipe(go)) return;
    if (!(pid = fork())) { close(go[1]); _exit(read(go[0], &c, 1) == 0 ? 13 : 1); }
    if (!(by = fork())) { close(go[1]); _exit(pt(SEIZE_, pid, 0, (void *)(long)(kills ? 1 << 20 : 0)) != 0); }
    waitpid(by, &s, 0);
    close(go[1]);
    printf("%s %s %s\n", kills ? "exitkill" : "orphaned", st(s), waits(pid));
    close(go[0]);
  }
}

static void errors(void) {
  int pid = fork();
  if (!pid) { pause(); _exit(1); }
  asleep(pid);
  printf("errors none %s", er(pt(PTRACE_ATTACH, 999999, 0, 0)));
  printf(" self %s", er(pt(PTRACE_ATTACH, getpid(), 0, 0)));
  printf(" untraced %s", er(pt(PTRACE_CONT, pid, 0, 0)));
  printf(" seize-options %s", er(pt(SEIZE_, pid, 0, (void *)0x80000L)));
  printf(" seize-addr %s", er(pt(SEIZE_, pid, 1, 0)));
  pt(PTRACE_ATTACH, pid, 0, 0);
  waits(pid);
  printf(" options %s", er(pt(PTRACE_SETOPTIONS, pid, 0, (void *)0x80000L)));
  printf(" signal %s", er(pt(PTRACE_CONT, pid, 0, (void *)65L)));
  printf(" request %s", er(pt(999, pid, 0, 0)));
  printf(" interrupt %s", er(pt(INTERRUPT_, pid, 0, 0)));
  printf(" listen %s", er(pt(LISTEN_, pid, 0, 0)));
  struct iovec v = {&v, 3};
  printf(" regset %s %s", er(pt(0x4204, pid, 1, &v)), er(pt(0x4204, pid, 0x7777, &v)));
  printf(" kill %s", er(pt(PTRACE_KILL, pid, 0, 0)));
  printf(" %s\n", waits(pid));
  fflush(stdout);
  if (!(pid = fork())) {
    long a = pt(PTRACE_TRACEME, 0, 0, 0);
    printf("traceme %s", er(a));
    printf(" twice %s\n", er(pt(PTRACE_TRACEME, 0, 0, 0)));
    fflush(stdout);
    _exit(0);
  }
  waitpid(pid, NULL, 0);
  // another user's
  if (!(pid = fork())) { pause(); _exit(1); }
  int by = fork();
  if (!by) {
    if (setgid(1000) || setuid(1000)) _exit(1);
    printf("user %s\n", er(pt(PTRACE_ATTACH, pid, 0, 0)));
    fflush(stdout);
    _exit(0);
  }
  waitpid(by, NULL, 0);
  kill(pid, SIGKILL);
  waitpid(pid, NULL, 0);
}

int main(int argc, char **argv) {
  if (argc > 1) return 5;
  setvbuf(stdout, NULL, _IOFBF, 65536);
#define RUN(f) do { fflush(stdout); f; } while (0)
  RUN(signals()); RUN(calls()); RUN(events(argv[0])); RUN(attached()); RUN(seized()); RUN(stopped()); RUN(others()); RUN(errors());
  return 0;
}

// x86: an x86-64 program (built for x86_64-linux-musl), which dockless runs with FEX: the machine it
// sees, a thread counting with another through an atomic, /proc/self/exe, and x86-64 children by exec:
// one with an argv[0] of its own (kept), one by execveat of a descriptor opened close-on-exec.
// "x86 async": signals while the program runs without a system call (a loop waiting for its handler's
// flag; many while it computes, its registers, XMM ones too, as they were after each), a fault to its
// handler (si_addr), and to none (the process ends by it); a handler's ucontext, each register where
// Linux puts it, a change to it the program's (as Go's preemption pushes a call by its rsp and rip).
// "x86 cpuinfo": /proc/cpuinfo as an x86-64 one (each processor's, its flags).
// "x86 seccomp": a filter judges the program's calls as it made them (x86-64's arch and numbers: one the runner
// makes of another, one it answers itself), never the runner's own.
// "x86 smc": code the program writes, run again as it is now: changed by a store (in another block, and just
// ahead in the block running), by read(2) into it, through another view of a shared page (memfd's, as JITs
// that never map a page writable and executable at once have it), by another thread.
// "x86 legacy": x86-64's calls arm64 has not (poll, select, alarm and pause, time, epoll's packed
// events, the old getdents, utime and utimes, mknod), each as Linux answers it.
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <utime.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <sys/utsname.h>
#include <errno.h>
#include <sys/wait.h>
#include <unistd.h>

static atomic_long n;
static void *count(void *a) {
  for (int i = 0; i < 100000; i++) atomic_fetch_add(&n, 1);
  return a;
}

static void on_alarm(int s) { (void)s; }

static int legacy(void) {
  int p[2];
  pipe(p);
  // poll: a pipe with nothing in it times out, with something, readable
  struct pollfd pf = {p[0], POLLIN, 0};
  int a = syscall(SYS_poll, &pf, 1, 10);
  write(p[1], "x", 1);
  int b = syscall(SYS_poll, &pf, 1, -1);
  printf("poll %d %d %d\n", a, b, pf.revents == POLLIN);
  // select: the time left written back (none after a timeout)
  char c;
  read(p[0], &c, 1);
  fd_set rs;
  FD_ZERO(&rs);
  FD_SET(p[0], &rs);
  struct timeval tv = {0, 20000};
  int s = syscall(SYS_select, p[0] + 1, &rs, 0, 0, &tv);
  printf("select %d %ld\n", s, (long)(tv.tv_sec + tv.tv_usec));
  // alarm, pause: the signal ends the pause (EINTR); alarm's seconds left of the one before
  signal(SIGALRM, on_alarm);
  syscall(SYS_alarm, 5);
  long left = syscall(SYS_alarm, 0);
  struct itimerval it = {{0, 0}, {0, 10000}};
  setitimer(ITIMER_REAL, &it, 0);
  long pr = syscall(SYS_pause);
  printf("alarm %ld pause %ld %d\n", left, pr, errno == EINTR);
  // time: the clock's seconds, also where it points
  time_t t2 = 0, t1 = syscall(SYS_time, &t2);
  printf("time %d\n", t1 == t2 && t1 > 1700000000);
  // epoll: the data given back in x86-64's packed event
  int ep = syscall(SYS_epoll_create, 1), bad = syscall(SYS_epoll_create, 0);
  struct epoll_event ev = {EPOLLIN, {.u64 = 0x1122334455667788ULL}}, out[2];
  epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
  write(p[1], "y", 1);
  int n = syscall(SYS_epoll_wait, ep, out, 2, 1000);
  printf("epoll %d %d %d %d\n", bad, n, out[0].events == EPOLLIN, out[0].data.u64 == 0x1122334455667788ULL);
  // getdents: the old struct (its type last), every entry of a directory, a small buffer read again
  mkdir("/tmp/x86dents", 0755);
  for (int i = 0; i < 20; i++) {
    char f[64];
    snprintf(f, sizeof f, "/tmp/x86dents/file-with-a-long-name-%02d", i);
    close(open(f, O_CREAT | O_WRONLY, 0644));
  }
  int d = open("/tmp/x86dents", O_RDONLY | O_DIRECTORY);
  char buf[128];
  int seen = 0, regs = 0, k;
  while ((k = syscall(SYS_getdents, d, buf, sizeof buf)) > 0) {
    for (int at = 0; at < k;) {
      unsigned short rl;
      memcpy(&rl, buf + at + 16, 2);
      seen++;
      regs += buf[at + rl - 1] == DT_REG;
      at += rl;
    }
  }
  printf("getdents %d %d %d\n", k, seen, regs);
  // utime, utimes: the times set
  struct utimbuf ub = {1000000000, 1000000001};
  syscall(SYS_utime, "/tmp/x86dents/file-with-a-long-name-00", &ub);
  struct stat st;
  stat("/tmp/x86dents/file-with-a-long-name-00", &st);
  struct timeval tvs[2] = {{1100000000, 0}, {1100000001, 500000}};
  syscall(SYS_utimes, "/tmp/x86dents/file-with-a-long-name-01", tvs);
  struct stat st2;
  stat("/tmp/x86dents/file-with-a-long-name-01", &st2);
  printf("utime %d %d\n", st.st_mtime == 1000000001, st2.st_mtime == 1100000001 && st2.st_mtim.tv_nsec == 500000000);
  // mknod: a FIFO
  int m = syscall(SYS_mknod, "/tmp/x86dents/fifo", S_IFIFO | 0600, 0);
  struct stat fs;
  stat("/tmp/x86dents/fifo", &fs);
  printf("mknod %d %d\n", m, S_ISFIFO(fs.st_mode));
  return 0;
}

static volatile int ticks, flag;
static void on_tick(int s) { (void)s; ticks++; flag = 1; }
static sigjmp_buf faulted;
static void on_segv(int s, siginfo_t *si, void *uc) { (void)s; (void)uc; siglongjmp(faulted, si->si_addr == (void *)16 ? 1 : 2); }

static volatile long uc_rdi, uc_rsi, uc_rdx, uc_rsp;
static void on_usr1(int s, siginfo_t *si, void *ucv) {
  (void)s; (void)si;
  greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
  uc_rdi = g[REG_RDI]; uc_rsi = g[REG_RSI]; uc_rdx = g[REG_RDX]; uc_rsp = g[REG_RSP];
  g[REG_RAX] = 77;
}

static int async(int die) {
  signal(SIGALRM, on_tick);
  struct itimerval once = {{0, 0}, {0, 20000}}, rep = {{0, 2000}, {0, 2000}}, off = {{0, 0}, {0, 0}};
  setitimer(ITIMER_REAL, &once, 0);
  while (!flag) {}
  printf("spin %d\n", flag);
  ticks = 0;
  setitimer(ITIMER_REAL, &rep, 0);
  long a = 0, b = 1, c = 2, i;
  double x = 0;
  for (i = 1; i < 400000000 && ticks < 50; i++) {
    a += i;
    b ^= a;
    c += b & 7;
    x += 0.5;
  }
  setitimer(ITIMER_REAL, &off, 0);
  long a2 = 0, b2 = 1, c2 = 2;
  double x2 = 0;
  for (long j = 1; j < i; j++) {
    a2 += j;
    b2 ^= a2;
    c2 += b2 & 7;
    x2 += 0.5;
  }
  printf("ticks %d kept %d %d %d %d\n", ticks >= 50, a == a2, b == b2, c == c2, x == x2);
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_segv;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0);
  int r = sigsetjmp(faulted, 1);
  if (!r) *(volatile int *)16 = 1;
  printf("segv %d\n", r);
  // a signal as tgkill returns: the registers it was made with in the handler's ucontext, rax set there its answer
  sa.sa_sigaction = on_usr1;
  sigaction(SIGUSR1, &sa, 0);
  volatile long here = 0;
  long pid = getpid(), tid = syscall(SYS_gettid), ret;
  __asm__ volatile("syscall" : "=a"(ret) : "a"((long)SYS_tgkill), "D"(pid), "S"(tid), "d"((long)SIGUSR1) : "rcx", "r11", "memory");
  long near = uc_rsp - (long)&here;
  printf("ucontext %d %d %d\n", uc_rdi == pid && uc_rsi == tid && uc_rdx == SIGUSR1, near > -65536 && near < 65536, ret == 77);
  fflush(stdout);
  if (die) {
    signal(SIGSEGV, SIG_DFL);
    *(volatile int *)24 = 1;
  }
  return 0;
}

// a filter as x86-64 programs write them: anything not x86-64's killed, getppid EPERM's 42; then what the
// runner does for the program (memory, threads, a child) goes on, its own calls no filter's
static int seccomp_x86(void) {
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xC000003E, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 42),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_poll, 0, 1),  // (one the runner makes of ppoll)
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 43),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_brk, 0, 1),  // (one the runner answers itself)
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 44),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {sizeof f / sizeof *f, f};
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  long r = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
  errno = 0;
  long pp = syscall(SYS_getppid);
  int e = errno;
  errno = 0;
  long pl = syscall(SYS_poll, 0, 0, 0);
  int pe = errno;
  errno = 0;
  long bk = syscall(SYS_brk, 0);
  int be = errno;
  pthread_t t;
  pthread_create(&t, 0, count, 0);
  pthread_join(t, 0);
  pid_t c = fork();
  if (!c) _exit(7);
  int st;
  waitpid(c, &st, 0);
  // an exec keeps the filter: the new program's runner asks it too
  fflush(stdout);
  pid_t x = fork();
  if (!x) {
    char self[256] = {0};
    readlink("/proc/self/exe", self, sizeof self - 1);
    execl(self, self, "ppid", (char *)0);
    _exit(127);
  }
  int xs;
  waitpid(x, &xs, 0);
  printf("seccomp %ld getppid %ld %d poll %ld %d brk %ld %d thread %d child %d\n", r, pp, e, pl, pe, bk, be, n > 0, WEXITSTATUS(st));
  return 0;
}

static int wait_for(pid_t p) {
  int st;
  waitpid(p, &st, 0);
  return WEXITSTATUS(st);
}

typedef int (*smc_fn)(void);
static void smc_put(uint8_t *p, int v) {  // mov eax, v; ret
  p[0] = 0xb8;
  memcpy(p + 1, &v, 4);
  p[5] = 0xc3;
}
static uint8_t *smc_other;
static volatile int smc_phase;
static void *smc_writer(void *a) {
  (void)a;
  while (smc_phase != 1) {}
  smc_put(smc_other, 77);
  smc_phase = 2;
  return 0;
}
static int smc(void) {
  uint8_t *p = mmap(0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int stored = 1;
  for (int i = 0; i < 100; i++) {
    smc_put(p, i);
    if (((smc_fn)p)() != i) stored = 0;
  }
  // mov byte [rip+1], 5 (the next instruction's immediate); mov eax, 1; ret
  static const uint8_t ahead[] = {0xc6, 0x05, 0x01, 0x00, 0x00, 0x00, 0x05, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3};
  int in_block = 1;
  for (int i = 0; i < 3; i++) {
    memcpy(p + 64, ahead, sizeof ahead);
    if (((smc_fn)(p + 64))() != 5) in_block = 0;
  }
  int fds[2];
  pipe(fds);
  smc_put(p + 128, 1);
  int before = ((smc_fn)(p + 128))();
  uint8_t code[6];
  smc_put(code, 2);
  write(fds[1], code, 6);
  int by_read = before == 1 && read(fds[0], p + 128, 6) == 6 && ((smc_fn)(p + 128))() == 2;
  int fd = memfd_create("jit", 0);
  ftruncate(fd, 4096);
  uint8_t *w = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  uint8_t *x = mmap(0, 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
  int by_view = 1;
  for (int i = 0; i < 50; i++) {
    smc_put(w, 1000 + i);
    if (((smc_fn)x)() != 1000 + i) by_view = 0;
  }
  smc_other = p + 192;
  smc_put(smc_other, 7);
  int b = ((smc_fn)smc_other)();
  pthread_t t;
  pthread_create(&t, 0, smc_writer, 0);
  smc_phase = 1;
  while (smc_phase != 2) {}
  pthread_join(t, 0);
  int by_thread = b == 7 && ((smc_fn)smc_other)() == 77;
  printf("smc %d %d %d %d %d\n", stored, in_block, by_read, by_view, by_thread);
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "child")) { printf("child %s\n", argv[0]); return 0; }
  if (argc > 1 && !strcmp(argv[1], "legacy")) return legacy();
  if (argc > 1 && !strcmp(argv[1], "smc")) return smc();
  if (argc > 1 && !strcmp(argv[1], "async")) return async(argc > 2);
  if (argc > 1 && !strcmp(argv[1], "seccomp")) return seccomp_x86();
  if (argc > 1 && !strcmp(argv[1], "ppid")) {  // (seccomp's exec: getppid's answer the filter's)
    errno = 0;
    long r = syscall(SYS_getppid);
    printf("exec getppid %ld %d\n", r, errno);
    return 0;
  }
  if (argc > 1 && !strcmp(argv[1], "cpuinfo")) {  // the CPU FEX shows it: x86-64's lines, SSE2 among its flags
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[2048];
    int vendor = 0, sse2 = 0;
    while (f && fgets(line, sizeof line, f)) {
      vendor += !strncmp(line, "vendor_id", 9);
      sse2 += !strncmp(line, "flags", 5) && strstr(line, " sse2 ");
    }
    printf("cpuinfo %d\n", vendor > 0 && vendor == sse2 && vendor == sysconf(_SC_NPROCESSORS_CONF));
    return 0;
  }
  if (argc > 1 && !strcmp(argv[1], "ids")) { printf("r=%d e=%d\n", getuid(), geteuid()); return 0; }  // (a set-ID copy's)
  struct utsname u;
  uname(&u);
  pthread_t t;
  pthread_create(&t, 0, count, 0);
  count(0);
  pthread_join(t, 0);
  char exe[256] = {0};
  readlink("/proc/self/exe", exe, sizeof exe - 1);
  printf("%s %ld %s\n", u.machine, (long)n, exe);
  fflush(stdout);
  pid_t p = fork();
  if (!p) { execl(exe, "renamed", "child", (char *)0); _exit(127); }
  if (wait_for(p)) return 1;
  int fd = open(exe, O_RDONLY | O_CLOEXEC);
  p = fork();
  if (!p) {
    char *av[] = {"viafd", "child", 0}, *ev[] = {0};
    syscall(SYS_execveat, fd, "", av, ev, AT_EMPTY_PATH);
    _exit(127);
  }
  return wait_for(p);
}

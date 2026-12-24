// x86: an x86-64 program (built for x86_64-linux-musl), which dockless runs with FEX: the machine it
// sees, a thread counting with another through an atomic, /proc/self/exe, and x86-64 children by exec:
// one with an argv[0] of its own (kept), one by execveat of a descriptor opened close-on-exec.
// "x86 async": signals while the program runs without a system call (a loop waiting for its handler's
// flag; many while it computes, its registers, XMM ones too, as they were after each), a fault to its
// handler (si_addr), and to none (the process ends by it); a handler's ucontext, each register where
// Linux puts it, a change to it the program's (as Go's preemption pushes a call by its rsp and rip).
// "x86 cpuinfo": /proc/cpuinfo as an x86-64 one (each processor's, its flags).
// "x86 seccomp" checks the architecture and syscall numbers before ABI conversion.
// "x86 smc": code the program writes, run again as it is now: changed by a store (in another block, and just
// ahead in the block running), by read(2) into it, through another view of a shared page (memfd's, as JITs
// that never map a page writable and executable at once have it), by another thread.
// "x86 moved": the same code on two read-only pages at different addresses, each computing its own RIPs.
// "x86 clock" compares the time across threads and with the duration of a sleep.
// "x86 splitlock": locked operations on values that cross a 16-byte boundary (an alignment fault on arm64,
// performed by the engine), from two threads at once, none lost.
// "x86 splitfault": such an operation across a page it may not write or that is not there faults at that
// page, nothing written; a failing cmpxchg on a read-only page faults too; a misaligned cmpxchg16b is #GP.
// "x86 splitstore": plain stores within the operand of another thread's locked operation, both across 16 bytes, none lost.
// "x86 misaligned": plain loads and stores of every size at every offset across 16-byte and page boundaries, and
// one of each into a page it may not read or write: the fault, at that page, nothing written.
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
#include <stdint.h>
#include <sys/prctl.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <sys/personality.h>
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
  out[1].events = 0x12345678;
  epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
  write(p[1], "y", 1);
  int n = syscall(SYS_epoll_wait, ep, out, 2, 1000);
  if (n == 1 && out[1].events != 0x12345678) return 1;  // only one packed event was returned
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

static void fault_reason(int s, siginfo_t *si, void *uc) {
  (void)s; (void)uc;
  siglongjmp(faulted, si->si_code);
}

// Replacing a reservation with PROT_NONE keeps it mapped. Removing it changes si_code.
static int decommit(void) {
  struct sigaction sa = {.sa_sigaction = fault_reason, .sa_flags = SA_SIGINFO};
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGSEGV, &sa, NULL)) return 1;
  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
  char *p = mmap(NULL, 0x31000, PROT_NONE, flags, -1, 0);
  if (p == MAP_FAILED || mprotect(p + 4096, 65536, PROT_READ | PROT_WRITE)) return 2;
  volatile char *object = p + 0xc008;
  *object = 42;
  if (mmap(p, 0x31000, PROT_NONE, flags | MAP_FIXED, -1, 0) != p) return 3;
  int code = sigsetjmp(faulted, 1);
  if (!code) { (void)*object; return 4; }
  if (code != SEGV_ACCERR || munmap(p, 0x31000)) return 5;
  code = sigsetjmp(faulted, 1);
  if (!code) { (void)*object; return 6; }
  return code == SEGV_MAPERR ? 0 : 7;
}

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

// The filter sees the original syscall numbers and survives exec.
static int seccomp_x86(void) {
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xC000003E, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 42),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_poll, 0, 1),  // (translated to ppoll)
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 43),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_brk, 0, 1),  // (handled by the VM)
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
  // an exec keeps the filter: the new program sees the same result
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
// Exercise a grown lookup table. Five RIPs with the same page number
// XOR page offset fill all four ways and then evict one.
static int lookup(void) {
  const int rw = PROT_READ | PROT_WRITE, rx = PROT_READ | PROT_EXEC;
  uint8_t *p = mmap(NULL, 16 * 4096, rw, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (p == MAP_FAILED) return 1;
  for (int i = 0; i < 1100; ++i) smc_put(p + 8 * i, i);
  if (mprotect(p, 3 * 4096, rx)) return 1;
  for (int i = 0; i < 1100; ++i)
    if (((smc_fn)(p + 8 * i))() != i) return 1;

  uint8_t *q = (uint8_t *)(((uintptr_t)(p + 3 * 4096) + 32767) & ~(uintptr_t)32767);
  for (int i = 0; i < 5; ++i) smc_put(q + 4097 * i, 100 + i);
  if (mprotect(q, 5 * 4096, rx)) return 1;
  for (int round = 0; round < 3; ++round) {
    for (int i = 0; i < 4; ++i)
      if (((smc_fn)(q + 4097 * i))() != 100 + i + (i == 1 ? round * 10 : 0)) return 1;
    // Replace one of the older ways while the others stay valid.
    if (mprotect(q + 4096, 4096, rw)) return 1;
    smc_put(q + 4097, 101 + (round + 1) * 10);
    if (mprotect(q + 4096, 4096, rx)) return 1;
  }
  for (int i = 4; i >= 0; --i)
    if (((smc_fn)(q + 4097 * i))() != (i == 1 ? 131 : 100 + i)) return 1;

  // movabs rax, imm64 with redundant segment overrides, then ret at
  // the end of a page. Change each half of the instruction in turn.
  if (mprotect(p, 4096, rw | PROT_EXEC) || mprotect(p + 4096, 4096, PROT_NONE)) return 1;
  for (int prefixes = 0; prefixes <= 5; ++prefixes) {
    uint8_t *code = p + 4096 - 11 - prefixes;
    memset(code, 0x2e, prefixes);
    memcpy(code + prefixes, "\x48\xb8", 2);
    p[4095] = 0xc3;
    for (int i = 0; i < 3; ++i) {
      uint64_t v = (i ? 1ULL << 63 : 0) + (i == 2);
      memcpy(p + 4087, &v, 8);
      if (((uint64_t (*)(void))code)() != v) return 1;
    }
  }
  puts("lookup ok");
  return 0;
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
// "x86 moved": the same code at the same page offset of two read-only executable pages, as a runtime that
// loads an image wherever its allocator puts it (CoreCLR's ReadyToRun code) has it. The second runs a
// translation moved from the first (docs/x86.md): each RIP it computes, pushes and jumps to is its own,
// and a jump to an absolute address stays there.
static long moved_target(void) { return 42; }
static int moved(void) {
  enum { at = 0x120 };
  uint8_t code[64] = {
    0xe8, 0x05, 0x00, 0x00, 0x00,              // call +5 (a direct exit; pushes its return address)
    0x48, 0x83, 0xc0, 0x01,                    // add rax, 1
    0xc3,                                      // ret
    0x48, 0x8d, 0x05, 0xef, 0xff, 0xff, 0xff,  // lea rax, [rip - 0x11]: the code's start
    0xc3,                                      // ret
  };
  // at + 0x20: mov rax, moved_target; jmp rax (an absolute target, the same from either page)
  code[0x20] = 0x48, code[0x21] = 0xb8;
  uint64_t target = (uint64_t)moved_target;
  memcpy(code + 0x22, &target, 8);
  code[0x2a] = 0xff, code[0x2b] = 0xe0;
  uint8_t *page[2];
  for (int i = 0; i < 2; i++) {
    page[i] = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(page[i] + at, code, sizeof code);
    mprotect(page[i], 4096, PROT_READ | PROT_EXEC);
  }
  int ok = page[0] != page[1];
  for (int round = 0; round < 3; round++)
    for (int i = 0; i < 2; i++) {
      long self = ((long (*)(void))(page[i] + at))();
      long far = ((long (*)(void))(page[i] + at + 0x20))();
      if (self != (long)(page[i] + at) + 1 || far != 42) {
        printf("moved %d: %#lx (want %#lx), %ld\n", i, self, (long)(page[i] + at) + 1, far);
        ok = 0;
      }
    }
  printf("moved %s\n", ok ? "ok" : "wrong");
  return !ok;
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

static uint64_t clk_ns(clockid_t id) {
  struct timespec t;
  clock_gettime(id, &t);
  return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
static uint64_t clk_last;
static int clk_back;
static void *clk_run(void *x) {
  (void)x;
  for (int i = 0; i < 100000; i++) {
    uint64_t prev = __atomic_load_n(&clk_last, __ATOMIC_SEQ_CST), now = clk_ns(CLOCK_MONOTONIC);
    if (now < prev) __atomic_add_fetch(&clk_back, 1, __ATOMIC_SEQ_CST);
    while (now > prev && !__atomic_compare_exchange_n(&clk_last, &prev, now, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {}
  }
  return NULL;
}
static int clock_check(void) {
  pthread_t th[3];
  for (int i = 0; i < 3; i++) pthread_create(&th[i], NULL, clk_run, NULL);
  for (int i = 0; i < 3; i++) pthread_join(th[i], NULL);
  uint64_t a = clk_ns(CLOCK_MONOTONIC);
  struct timespec s = {0, 300000000};
  nanosleep(&s, NULL);
  uint64_t d = clk_ns(CLOCK_MONOTONIC) - a;
  struct timeval tv;
  gettimeofday(&tv, NULL);
  uint64_t re = clk_ns(CLOCK_REALTIME);
  time_t tt = time(NULL);
  long long gap = (long long)(re / 1000) - ((long long)tv.tv_sec * 1000000 + tv.tv_usec);
  struct timespec cpu;  // (a clock the engine keeps: asked of it)
  int c = clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cpu);
  // memory it can't be told to (read-only, unmapped): EFAULT
  void *ro = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  munmap((char *)ro + 4096, 4096);
  int ef = 0;
  ef += syscall(SYS_clock_gettime, CLOCK_MONOTONIC, ro) == -1 && errno == EFAULT;
  ef += syscall(SYS_gettimeofday, (char *)ro + 4096, NULL) == -1 && errno == EFAULT;
  ef += syscall(SYS_time, ro) == -1 && errno == EFAULT;
  printf("clock %d %d %d %d %d %d\n", clk_back, d >= 290000000 && d < 600000000, gap >= 0 && gap < 100000,
         (long long)tt - (long long)(re / 1000000000ull) <= 1 && tt >= (time_t)(re / 1000000000ull), c == 0 && (cpu.tv_sec || cpu.tv_nsec),
         ef);
  return 0;
}

// the YMM registers across a signal: their upper halves the interrupted code's again after the handler
// (which clobbers them, as glibc's AVX memcpy and its vzeroupper would), the frame's FPU state XSAVE's
// (FP_XSTATE_MAGIC1), and a handler's change to the upper half there the register's after it returns
static volatile int ymm_n, ymm_magic;
static void ymm_handler(int sig, siginfo_t *si, void *ucv) {
  (void)sig, (void)si;
  ucontext_t *uc = ucv;
  uint8_t *fx = (uint8_t *)uc->uc_mcontext.fpregs;
  uint32_t m1 = 0;
  if (fx) memcpy(&m1, fx + 464, 4);
  if (m1 == 0x46505853) {
    ymm_magic = 1;
    memset(fx + 576 + 16 * 2, 0x5a, 16);  // ymm2's upper half
  }
  __asm__ volatile("vpcmpeqd %%ymm1, %%ymm1, %%ymm1\n\tvzeroupper" ::: "xmm1");
  ymm_n++;
}
static int ymm_check(void) {
  struct sigaction sa = {0};
  sa.sa_sigaction = ymm_handler;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  sigaction(SIGALRM, &sa, NULL);
  struct itimerval it = {{0, 2000}, {0, 2000}};
  setitimer(ITIMER_REAL, &it, NULL);
  uint8_t in[32], out1[32], out2[32];
  for (int i = 0; i < 32; i++) in[i] = (uint8_t)(i + 1);
  __asm__ volatile(
      "vmovdqu (%2), %%ymm1\n\t"
      "vmovdqu (%2), %%ymm2\n\t"
      "1: cmpl $20, (%3)\n\t"
      "jl 1b\n\t"
      "vmovdqu %%ymm1, (%0)\n\t"
      "vmovdqu %%ymm2, (%1)\n\t"
      "vzeroupper"
      :
      : "r"(out1), "r"(out2), "r"(in), "r"(&ymm_n)
      : "xmm1", "xmm2", "memory", "cc");
  struct itimerval off = {{0, 0}, {0, 0}};
  setitimer(ITIMER_REAL, &off, NULL);
  uint8_t z[16];
  memset(z, 0x5a, 16);
  printf("ymm %d %d %d\n", !memcmp(out1, in, 32), ymm_magic, !memcmp(out2, in, 16) && !memcmp(out2 + 16, z, 16));
  return 0;
}

// Interrupt a copying thread while another changes mappings in the same mm.
static volatile int storm_stop;
static volatile pid_t storm_tid;
static long storm_bad;
static void storm_handler(int sig) { (void)sig; char t[1024]; memset(t, 0x5a, sizeof t); __asm__ volatile("" ::"r"(t) : "memory"); }
static void *storm_worker(void *x) {
  (void)x;
  storm_tid = (pid_t)syscall(SYS_gettid);
  static uint8_t a[8192], b[8192];
  for (uint32_t s = 1; !storm_stop; s = s * 1103515245u + 12345u) {
    size_t len = 256 + s % 7000, sh = 1 + (s >> 9) % 100;
    for (size_t i = 0; i < len + sh; i++) a[i] = b[i] = (uint8_t)(s + i);
    memmove(a + sh, a, len);
    for (size_t i = len; i-- > 0;) b[i + sh] = b[i];
    if (memcmp(a, b, len + sh)) storm_bad++;
  }
  return NULL;
}
static void *storm_mapper(void *x) {
  (void)x;
  while (!storm_stop) {
    void *p = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(p, 1, 1 << 20);
    mprotect(p, 1 << 16, PROT_NONE);
    munmap(p, 1 << 20);
  }
  return NULL;
}
static int storm(void) {
  struct sigaction sa = {0};
  sa.sa_handler = storm_handler;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGUSR1, &sa, NULL);
  pthread_t w, m;
  pthread_create(&w, NULL, storm_worker, NULL);
  pthread_create(&m, NULL, storm_mapper, NULL);
  while (!storm_tid) {}
  struct timespec s = {0, 200000};
  for (time_t end = time(NULL) + 3; time(NULL) < end;) {
    syscall(SYS_tgkill, getpid(), storm_tid, SIGUSR1);
    nanosleep(&s, NULL);
  }
  storm_stop = 1;
  pthread_join(w, NULL);
  pthread_join(m, NULL);
  printf("storm %ld\n", storm_bad);
  return 0;
}

// One page of direct callers survives replacement of the page they jump to.
// Reusing the same RIP with a different result catches stale L1 and direct hits.
enum { functions = 256 };
static atomic_int spinning, finished;
static void *spin_until_done(void *arg) {
  unsigned long i = 0, sum = 0;
  atomic_store(&spinning, 1);
  while (!atomic_load_explicit(&finished, memory_order_relaxed)) {
    ++i;
    sum += i;
  }
  return i && sum == (i & 1 ? i * ((i + 1) / 2) : (i / 2) * (i + 1)) ? NULL : arg;
}

static void *replace_targets(void *arg) {
  uint8_t *p = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (p == MAP_FAILED) return arg;
  for (int i = 0; i < functions; i++) memcpy(p + i * 16, "\xe9\xfb\x0f\0\0", 5); // jmp .+4096
  if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) return arg;
  uint8_t *q = p + 4096;
  for (int round = 0; round < 40; round++) {
    if (mprotect(q, 4096, PROT_READ | PROT_WRITE) || madvise(q, 4096, MADV_DONTNEED)) return arg;
    int base = (int)(uintptr_t)arg * 100000 + round * functions;
    for (int i = 0; i < functions; i++) {
      int v = base + i;
      q[i * 16] = 0xb8; // mov eax, v
      memcpy(q + i * 16 + 1, &v, 4);
      q[i * 16 + 5] = 0xc3; // ret
    }
    if (mprotect(q, 4096, PROT_READ | PROT_EXEC)) return arg;
    for (int i = 0; i < functions; i++) {
      int (*call)(void) = (void *)(p + i * 16);
      if (call() != base + i || call() != base + i) return arg;
    }
  }
  munmap(p, 8192);
  return NULL;
}

static int reset_threads(void) {
  pthread_t spin, workers[3];
  if (pthread_create(&spin, NULL, spin_until_done, (void *)1)) return 1;
  while (!atomic_load(&spinning)) {}
  for (uintptr_t i = 0; i < 3; i++)
    if (pthread_create(&workers[i], NULL, replace_targets, (void *)(i + 1))) return 1;
  void *error;
  for (int i = 0; i < 3; i++)
    if (pthread_join(workers[i], &error) || error) return 1;
  atomic_store(&finished, 1);
  if (pthread_join(spin, &error) || error) return 1;
  puts("reset threads ok");
  return 0;
}

// A stream of distinct translations with no invalidation to free space.
static int reset_stream(void) {
  enum { count = 262144 };
  uint8_t *p = mmap(NULL, count * 8, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (p == MAP_FAILED) return 1;
  for (int i = 0; i < count; i++) {
    p[i * 8] = 0xb8;
    memcpy(p + i * 8 + 1, &i, 4);
    p[i * 8 + 5] = 0xc3;
  }
  if (mprotect(p, count * 8, PROT_READ | PROT_EXEC)) return 1;
  for (int i = 0; i < count; i++)
    if (((int (*)(void))(p + i * 8))() != i) return 1;
  puts("reset stream ok");
  return 0;
}

static _Alignas(64) unsigned char split_buf[128];
static void *split_count(void *arg) {
  (void)arg;
  volatile unsigned *a = (volatile unsigned *)(split_buf + 14);           // bytes 14-17
  volatile unsigned long *b = (volatile unsigned long *)(split_buf + 60);  // bytes 60-67
  for (int k = 0; k < 50000; k++) {
    __asm__ volatile("lock xaddl %0, %1" : "+r"((unsigned){1}), "+m"(*a) : : "memory");
    unsigned long old = *b, want;
    do want = old + 1; while (!__atomic_compare_exchange_n(b, &old, want, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
  }
  return 0;
}
static int splitlock(void) {
  pthread_t t;
  pthread_create(&t, 0, split_count, 0);
  split_count(0);
  pthread_join(t, 0);
  unsigned long x = 5, *c = (unsigned long *)(split_buf + 92);  // bytes 92-99: xchg's implicit lock
  __asm__ volatile("xchgq %0, %1" : "+r"(x), "+m"(*c) : : "memory");
  printf("splitlock %u %lu %d\n", *(volatile unsigned *)(split_buf + 14), *(volatile unsigned long *)(split_buf + 60), *c == 5 && x == 0);
  return 0;
}

static sigjmp_buf sf_jb;
static volatile uintptr_t sf_addr;
static volatile int sf_code;
static void sf_on(int s, siginfo_t *i, void *u) { (void)s; (void)u; sf_addr = (uintptr_t)i->si_addr; sf_code = i->si_code; siglongjmp(sf_jb, 1); }
static int splitfault(void) {
  struct sigaction sa = {0};
  sa.sa_sigaction = sf_on;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0);
  unsigned char *m = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  volatile unsigned *x = (volatile unsigned *)(m + 4094);
  int acc = 0, map = 0, cmp = 0, cx16 = 0;
  mprotect(m + 4096, 4096, PROT_READ);  // the second page read-only: SEGV_ACCERR there, the first half untouched
  if (!sigsetjmp(sf_jb, 1)) __asm__ volatile("lock xaddl %0, %1" : "+r"((unsigned){1}), "+m"(*x) : : "memory");
  else acc = sf_addr == (uintptr_t)(m + 4096) && sf_code == 2 && m[4094] == 0 && m[4095] == 0;
  munmap(m + 4096, 4096);  // gone: SEGV_MAPERR there
  if (!sigsetjmp(sf_jb, 1)) __asm__ volatile("lock xaddl %0, %1" : "+r"((unsigned){1}), "+m"(*x) : : "memory");
  else map = sf_addr == (uintptr_t)(m + 4096) && sf_code == 1 && m[4094] == 0;
  unsigned char *r = mmap(0, 8192, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  volatile unsigned *y = (volatile unsigned *)(r + 4094);
  unsigned want = 7;  // (the value there is 0: the comparison fails, the write is still checked)
  if (!sigsetjmp(sf_jb, 1)) __asm__ volatile("lock cmpxchgl %2, %1" : "+a"(want), "+m"(*y) : "r"(9u) : "memory", "cc");
  else cmp = sf_addr == (uintptr_t)(r + 4094) && sf_code == 2;
  static _Alignas(16) unsigned char pair[48];
  unsigned long lo = 0, hi = 0;
  if (!sigsetjmp(sf_jb, 1))
    __asm__ volatile("lock cmpxchg16b %0" : "+m"(*(volatile unsigned char(*)[16])(pair + 8)), "+a"(lo), "+d"(hi) : "b"(1ul), "c"(2ul) : "memory", "cc");
  else cx16 = sf_addr == 0 && sf_code == 0x80;  // (SI_KERNEL)
  printf("splitfault %d %d %d %d\n", acc, map, cmp, cx16);
  return 0;
}

static atomic_int ss_stop;
static void *ss_add(void *arg) {
  while (!atomic_load_explicit(&ss_stop, memory_order_relaxed)) __asm__ volatile("lock incq %0" : "+m"(*(volatile unsigned long *)(split_buf + 60)) : : "memory", "cc");
  return arg;
}
static int splitstore(void) {
  volatile unsigned short *p = (volatile unsigned short *)(split_buf + 63);  // bytes 63-64 of the operand's 60-67
  int lost = 0;
  for (int k = 0; k < 200000; k++) { *p = (unsigned short)k; if (*p != (unsigned short)k) lost++; }  // (before any locked one)
  pthread_t t;
  pthread_create(&t, 0, ss_add, 0);
  for (int k = 0; k < 100000; k++) {
    *p = (unsigned short)k;
    for (int j = 0; j < 100; j++) __asm__ volatile("pause");  // (time for the other thread to put an old value back)
    if (*p != (unsigned short)k) lost++;
  }
  atomic_store_explicit(&ss_stop, 1, memory_order_relaxed);
  pthread_join(t, 0);
  printf("splitstore %d %d\n", lost, *(volatile unsigned *)(split_buf + 60) << 8 != 0);
  return 0;
}

static int misaligned(void) {
  struct sigaction sa = {0};
  sa.sa_sigaction = sf_on;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &sa, 0);
  unsigned char *m = mmap(0, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int bad = 0;
  for (int round = 0; round < 3; round++)
    for (int at = 4096 - 40; at < 4096 + 40; at++) {
      unsigned char *p = m + at, want[8];
      for (int k = -8; k < 16; k++) p[k] = (unsigned char)((at + k) * 37 + round);
      for (int k = 0; k < 8; k++) want[k] = (unsigned char)((at + k) * 37 + round);
      unsigned long q = 0, sq = 0; unsigned d = 0, sd = 0; unsigned short h = 0;
      __asm__ volatile("movq %1, %0" : "=r"(q) : "m"(*(volatile unsigned long *)p));
      __asm__ volatile("movl %1, %0" : "=r"(d) : "m"(*(volatile unsigned *)p));
      __asm__ volatile("movw %1, %0" : "=r"(h) : "m"(*(volatile unsigned short *)p));
      __asm__ volatile("movslq %1, %0" : "=r"(sq) : "m"(*(volatile unsigned *)p));
      __asm__ volatile("movswl %1, %0" : "=r"(sd) : "m"(*(volatile unsigned short *)p));
      if (memcmp(&q, want, 8) || memcmp(&d, want, 4) || memcmp(&h, want, 2) || sq != (unsigned long)(long)(int)d || sd != (unsigned)(short)h) bad++;
      __asm__ volatile("movq %1, %0" : "=m"(*(volatile unsigned long *)p) : "r"(~q));
      if (*(volatile unsigned long *)p != ~q) bad++;
      __asm__ volatile("movl %1, %0" : "=m"(*(volatile unsigned *)p) : "r"(d));
      __asm__ volatile("movw %1, %0" : "=m"(*(volatile unsigned short *)(p + 4)) : "r"((unsigned short)(q >> 32)));
      for (int k = 0; k < 6; k++) if (p[k] != want[k]) bad++;
      for (int k = 6; k < 8; k++) if (p[k] != (unsigned char)~want[k]) bad++;
      if (p[-1] != (unsigned char)((at - 1) * 37 + round) || p[8] != (unsigned char)((at + 8) * 37 + round)) bad++;
    }
  int load = 0, store = 0;
  memset(m, 1, 2 * 4096);
  mprotect(m + 4096, 4096, PROT_READ);
  if (!sigsetjmp(sf_jb, 1)) __asm__ volatile("movq %1, %0" : "=m"(*(volatile unsigned long *)(m + 4093)) : "r"(0ul));
  else store = sf_addr == (uintptr_t)(m + 4096) && sf_code == 2 && m[4093] == 1 && m[4095] == 1;
  mprotect(m + 4096, 4096, PROT_NONE);
  unsigned long q = 0;
  if (!sigsetjmp(sf_jb, 1)) __asm__ volatile("movq %1, %0" : "=r"(q) : "m"(*(volatile unsigned long *)(m + 4093)));
  else load = sf_addr == (uintptr_t)(m + 4096) && sf_code == 2;
  printf("misaligned %d %d %d\n", bad, store, load);
  return 0;
}

// vfork (musl's: the syscall itself): the child runs in its parent's address space until it execs or exits,
// the parent held until then, so what the child stored late, before _exit, is there as vfork returns. A
// parent held so dies by SIGKILL all the same (Linux's wait is killable), its child left as it was.
static volatile int vforked;
static int vfork_check(char *self) {
  pid_t me = getpid(), c = vfork();
  if (c == 0) { usleep(100000); vforked = getpid() != me; _exit(3); }
  int held = vforked, st = 0;
  waitpid(c, &st, 0);
  printf("vfork held %d status %d\n", held, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  fflush(stdout);
  c = vfork();
  if (c == 0) { execl(self, self, "child", (char *)NULL); _exit(127); }
  waitpid(c, &st, 0);
  printf("vfork exec %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  fflush(stdout);
  int pp[2];
  if (pipe(pp)) return 1;
  pid_t mid = fork();
  if (mid == 0) {  // held by a child that waits on the pipe
    if (vfork() == 0) { char b; read(pp[0], &b, 1); _exit(0); }
    _exit(9);
  }
  usleep(200000);
  kill(mid, SIGKILL);
  int gone = 0;
  for (int i = 0; i < 50 && !gone; i++) { if (waitpid(mid, &st, WNOHANG) == mid) gone = 1; else usleep(20000); }
  write(pp[1], "x", 1);
  if (!gone) waitpid(mid, &st, 0);
  printf("vfork killed %d %d\n", gone, WIFSIGNALED(st) ? WTERMSIG(st) : -1);
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "splitfault")) return splitfault();
  if (argc > 1 && !strcmp(argv[1], "splitstore")) return splitstore();
  if (argc > 1 && !strcmp(argv[1], "misaligned")) return misaligned();
  if (argc > 1 && !strcmp(argv[1], "splitlock")) return splitlock();
  if (argc > 1 && !strcmp(argv[1], "decommit")) return decommit();
  if (argc > 1 && !strcmp(argv[1], "lookup")) return lookup();
  if (argc > 1 && !strcmp(argv[1], "reset")) return reset_threads();
  if (argc > 1 && !strcmp(argv[1], "stream")) return reset_stream();
  if (argc > 1 && !strcmp(argv[1], "child")) { printf("child %s\n", argv[0]); return 0; }
  if (argc > 1 && !strcmp(argv[1], "storm")) return storm();
  if (argc > 1 && !strcmp(argv[1], "vfork")) return vfork_check(argv[0]);
  if (argc > 1 && !strcmp(argv[1], "ymm")) return ymm_check();
  if (argc > 1 && !strcmp(argv[1], "legacy")) return legacy();
  if (argc > 1 && !strcmp(argv[1], "clock")) return clock_check();
  if (argc > 1 && !strcmp(argv[1], "smc")) return smc();
  if (argc > 1 && !strcmp(argv[1], "moved")) return moved();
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
  int saved = personality(PER_LINUX32);
  if (saved < 0 || personality(0xffffffff) != PER_LINUX32 || uname(&u) || strcmp(u.machine, "i686")) return 1;
  if (personality(saved) != PER_LINUX32 || uname(&u) || strcmp(u.machine, "x86_64")) return 1;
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

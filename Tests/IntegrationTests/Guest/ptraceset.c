// what a tracer writes in its tracee (memory, registers, a system call and its result) and single step
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__aarch64__)
enum { RES = 0, ARG = 0, SP = 31, PC = 32, BACK = 0, TRAP = 4 };
#define BREAK "brk #0\n"
static const uint8_t trap[] = {0, 0, 0x20, 0xd4};
#elif defined(__x86_64__)
enum { RES = 10, ARG = 14, NR = 15, PC = 16, SP = 19, BACK = 2, TRAP = 1 };
#define BREAK "int3\n"
static const uint8_t trap[] = {0xcc};
#else
enum { RES = 6, ARG = 0, NR = 11, PC = 12, SP = 15, BACK = 2, TRAP = 1 };
#define BREAK "int3\n"
static const uint8_t trap[] = {0xcc};
#endif
enum { PRSTATUS = 1, XSTATE = 0x202, CALL = 0x404, STEP = 9 };

static long pt(long req, int pid, long addr, void *data) { return syscall(SYS_ptrace, req, pid, addr, data); }
static const char *er(long r) {
  return r >= 0 ? "ok" : errno == EPERM ? "EPERM" : errno == ESRCH ? "ESRCH" : errno == EIO ? "EIO" : errno == EINVAL ? "EINVAL" : errno == EFAULT ? "EFAULT" : strerror(errno);
}
static const char *waits(int pid) {
  static char b[4][24];
  static int k;
  int s = 0;
  char *o = b[k = (k + 1) & 3];
  if (waitpid(pid, &s, 0x40000000) != pid) return er(-1);
  if (WIFEXITED(s)) sprintf(o, "x%d", WEXITSTATUS(s));
  else if (WIFSIGNALED(s)) sprintf(o, "k%d", WTERMSIG(s));
  else if (s >> 16) sprintf(o, "s%d.%d", WSTOPSIG(s), s >> 16);
  else sprintf(o, "s%d", WSTOPSIG(s));
  return o;
}
static long set(int pid, int type, void *at, size_t n) { struct iovec v = {at, n}; return pt(0x4205, pid, type, &v); }
static size_t get(int pid, int type, void *at, size_t n) { struct iovec v = {at, n}; return pt(0x4204, pid, type, &v) ? 0 : v.iov_len; }
static size_t regs(int pid, unsigned long r[40]) { return get(pid, PRSTATUS, r, 40 * sizeof *r); }
// at a call's stop: the call to make instead
static void renumber(int pid, int nr) {
#if defined(__aarch64__)
  set(pid, CALL, &nr, sizeof nr);
#else
  unsigned long r[40];
  size_t n = regs(pid, r);
  r[NR] = (unsigned long)(long)nr;
  set(pid, PRSTATUS, r, n);
#endif
}
static void assign(int pid, int reg, unsigned long v) {
  unsigned long r[40];
  size_t n = regs(pid, r);
  r[reg] = v;
  set(pid, PRSTATUS, r, n);
}
static void put(int pid, unsigned long at, const void *from, size_t n) {
  unsigned long w = 0;
  pt(PTRACE_PEEKTEXT, pid, (long)at, &w);
  memcpy(&w, from, n);
  pt(PTRACE_POKETEXT, pid, (long)at, (void *)w);
}
// (no raise: its last call is another)
static long traced(void) { pt(PTRACE_TRACEME, 0, 0, 0); return syscall(SYS_kill, syscall(SYS_getpid), SIGSTOP); }

static volatile long mark = 1;
static const volatile long fixed = 2;
__attribute__((noinline)) static int plain(int x) { __asm__ volatile("" ::: "memory"); return x + 1; }

// memory: a variable, one that is not to be written, a word over two pages; code
static void memory(void) {
  char *two = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int pid = fork();
  if (!pid) {
    plain(1);
    traced();
    long w;
    memcpy(&w, two + 4096 - 2, sizeof w);
    int a = mark == 0x55 && fixed == 0x66 && w == 0x01020304, b = plain(1) == 2, c = plain(2) == 3;
    _exit(a | b << 1 | c << 2);
  }
  printf("memory %s", waits(pid));
  printf(" %s", er(pt(PTRACE_POKEDATA, pid, (long)&mark, (void *)0x55)));
  printf(" %s", er(pt(PTRACE_POKETEXT, pid, (long)&fixed, (void *)0x66)));
  printf(" %s", er(pt(PTRACE_POKEDATA, pid, (long)(two + 4096 - 2), (void *)0x01020304)));
  printf(" bad %s", er(pt(PTRACE_POKEDATA, pid, 8, 0)));
  // a breakpoint: taken, its instruction put back, run again
  unsigned long r[40], was = 0, at = (unsigned long)&plain;
  pt(PTRACE_PEEKTEXT, pid, (long)at, &was);
  put(pid, at, trap, sizeof trap);
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" break %s", waits(pid));
  size_t n = regs(pid, r);
  if (TRAP == 1) r[PC]--;
  siginfo_t si;
  pt(PTRACE_GETSIGINFO, pid, 0, &si);
  int code = TRAP == 1 ? 0x80 : TRAP_BRKPT;  // (x86's SI_KERNEL, without an address)
  printf(" %d", r[PC] == at && si.si_code == code && (unsigned long)si.si_addr == (TRAP == 1 ? 0 : at));
  put(pid, at, &was, sizeof trap);
  set(pid, PRSTATUS, r, n);
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s own %ld %ld\n", waits(pid), mark, fixed);
}

// a call's number, its argument and its result; a call not made
static void calls(void) {
  int pid = fork();
  if (!pid) {
    int me = getpid(), up = getppid();
    traced();
    int a = syscall(SYS_getppid) == me;
    int b = syscall(SYS_getppid) == 77;
    int c = syscall(SYS_getppid) == -1 && errno == EPERM;
    int d = syscall(SYS_getppid) == up;
    int e = syscall(SYS_getppid) == -1 && errno == ENOSYS;
    int f = syscall(SYS_getpgid, 0x7fffffff) >= 0;
    _exit(a | b << 1 | c << 2 | d << 3 | e << 4 | f << 5);
  }
  waits(pid);
  for (int k = 0; k < 6; k++) {
    pt(PTRACE_SYSCALL, pid, 0, 0);
    waits(pid);
    if (k == 0) renumber(pid, SYS_getpid);
    if (k == 2) { renumber(pid, -1); assign(pid, RES, (unsigned long)-EPERM); }
    if (k == 4) renumber(pid, 100000);
    if (k == 5) assign(pid, ARG, 0);
    pt(PTRACE_SYSCALL, pid, 0, 0);
    waits(pid);
    if (k == 1) assign(pid, RES, 77);
  }
  pt(PTRACE_SYSCALL, pid, 0, 0);
  waits(pid);
  pt(PTRACE_CONT, pid, 0, 0);
  printf("calls %s\n", waits(pid));
}

// the same at a filter's RET_TRACE: what it is made into is judged again
static void filtered(void) {
  int pid = fork();
  if (!pid) {
    int me = getpid(), up = getppid();
    struct sock_filter f[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | 9),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpgid, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EXDEV),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {sizeof f / sizeof *f, f};
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    traced();
    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p);
    int a = syscall(SYS_getppid) == me;
    int b = syscall(SYS_getppid) == 55;
    int c = syscall(SYS_getppid) == -1 && errno == EXDEV;
    int d = syscall(SYS_getppid) == up;
    _exit(a | b << 1 | c << 2 | d << 3);
  }
  waits(pid);
  pt(PTRACE_SETOPTIONS, pid, 0, (void *)0x80L);
  printf("filtered");
  for (int k = 0; k < 4; k++) {
    pt(PTRACE_CONT, pid, 0, 0);
    printf(" %s", waits(pid));
    if (k == 0) renumber(pid, SYS_getpid);
    if (k == 1) { renumber(pid, -1); assign(pid, RES, 55); }
    if (k == 2) renumber(pid, SYS_getpgid);
  }
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s\n", waits(pid));
}

// a function of its own run in one that waits in a call, as a debugger does; the call then goes on
static volatile int called;
static void function(void) {
  called = 41;
  called++;
  __asm__ volatile(BREAK);
}
static void inferior(void) {
  int p[2], s;
  if (pipe(p)) return;
  int pid = fork();
  if (!pid) {
    char c = 0;
    int r = (int)read(p[0], &c, 1);
    _exit(r == 1 && called == 42 ? c : 99);
  }
  usleep(50000);
  pt(PTRACE_ATTACH, pid, 0, 0);
  printf("inferior %s", waits(pid));
  unsigned long r[40], w[40];
  size_t n = regs(pid, r);
  memcpy(w, r, sizeof w);
  w[PC] = (unsigned long)&function;
  w[SP] = ((w[SP] - 1024) & ~15ul) - (TRAP == 1 ? sizeof(long) : 0);
#ifndef __aarch64__
  w[NR] = -1ul;
#endif
  set(pid, PRSTATUS, w, n);
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s", waits(pid));
  long v = 0;
  pt(PTRACE_PEEKDATA, pid, (long)&called, &v);
  printf(" %d", (int)v);
  printf(" %s", er(set(pid, PRSTATUS, r, n)));
  pt(PTRACE_CONT, pid, 0, 0);
  usleep(20000);
  printf(" waits %d", waitpid(pid, &s, WNOHANG));
  if (write(p[1], "\5", 1) != 1) return;
  printf(" %s\n", waits(pid));
}

// a vector register (and, x86's, the upper half of a YMM one)
static void vectors(void) {
  int pid = fork();
  if (!pid) {
    uint64_t v[4] = {1, 2, 3, 4};
    traced();
#if defined(__aarch64__)
    register long nr __asm__("x8") = SYS_getppid;
    register long a __asm__("x0") = 0;
    __asm__ volatile("ldr q9, [%2]\nsvc #0\nstr q9, [%2]" : "+r"(a) : "r"(nr), "r"(v) : "v9", "memory");
    _exit(v[0] == 11 && v[1] == 12 ? 21 : 1);
#elif defined(__x86_64__)
    long a = SYS_getppid;
    __asm__ volatile("vmovups (%1), %%ymm3\nsyscall\nvmovups %%ymm3, (%1)" : "+a"(a) : "r"(v) : "rcx", "r11", "xmm3", "memory");
    _exit(v[0] == 11 && v[1] == 12 && v[2] == 13 && v[3] == 14 ? 21 : 1);
#else
    long a = SYS_getppid;
    __asm__ volatile("vmovups (%1), %%ymm3\nint $0x80\nvmovups %%ymm3, (%1)" : "+a"(a) : "r"(v) : "memory");
    _exit(v[0] == 11 && v[1] == 12 && v[2] == 13 && v[3] == 14 ? 21 : 1);
#endif
  }
  waits(pid);
  pt(PTRACE_SYSCALL, pid, 0, 0);
  waits(pid);
  static uint8_t b[8192];
  uint64_t lo[2] = {11, 12}, hi[2] = {13, 14};
#if defined(__aarch64__)
  size_t n = get(pid, NT_PRFPREG, b, sizeof b);
  (void)hi;
  memcpy(b + 9 * 16, lo, 16);
  const char *partly = "EFAULT";
  long r = set(pid, NT_PRFPREG, b, n);
#else
  size_t n = get(pid, XSTATE, b, sizeof b);
  memcpy(b + 160 + 3 * 16, lo, 16);
  memcpy(b + 576 + 3 * 16, hi, 16);
  const char *partly = er(set(pid, XSTATE, b, 512));
  b[512 + 9] = 1;  // (xcomp_bv: reserved)
  if (!set(pid, XSTATE, b, n) || errno != EINVAL) partly = "reserved";
  b[512 + 9] = 0;
  long r = set(pid, XSTATE, b, n);
  // the same FXSAVE area by the old requests
  static uint8_t fx[512];
#if defined(__x86_64__)
  enum { GETFX = 14, SETFX = 15 };
#else
  enum { GETFX = 18, SETFX = 19 };
#endif
  if (pt(GETFX, pid, 0, fx) || memcmp(fx + 160 + 3 * 16, lo, 16) || pt(SETFX, pid, 0, fx)) partly = "fx";
#endif
  printf("vectors %s %s", er(r), partly);
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s\n", waits(pid));
}

static void errors(void) {
  int pid = fork();
  if (!pid) { traced(); _exit(9); }
  waits(pid);
  unsigned long r[40], w[40];
  size_t n = regs(pid, r);
  memcpy(w, r, sizeof w);
#if defined(__aarch64__)
  w[33] |= 0xd;  // EL3h
  printf("errors mode %s", set(pid, PRSTATUS, w, n) && errno == EINVAL ? "refused" : "taken");
  printf(" user %s", er(pt(PTRACE_POKEUSER, pid, 0, 0)));
#else
  w[TRAP && sizeof(long) == 8 ? 17 : 13] = 0;  // no code selector
  printf("errors mode %s", set(pid, PRSTATUS, w, n) && errno == EIO ? "refused" : "taken");
  // (a register by its offset, and an offset of none)
  long v = 0;
  int ok = !pt(PTRACE_POKEUSER, pid, ARG * sizeof(long), (void *)0x1234L) && !pt(PTRACE_PEEKUSER, pid, ARG * sizeof(long), &v) && v == 0x1234;
  pt(PTRACE_POKEUSER, pid, ARG * sizeof(long), (void *)r[ARG]);
  printf(" user %s", ok ? er(pt(PTRACE_POKEUSER, pid, (sizeof(long) == 8 ? 28 : 18) * sizeof(long), 0)) : "?");
#endif
  printf(" part %s", er(set(pid, PRSTATUS, r, sizeof(long))));
  printf(" odd %s", er(set(pid, PRSTATUS, r, 3)));
  printf(" none %s", er(set(pid, 0x7777, r, 8)));
  printf(" fault %s", er(set(pid, PRSTATUS, (void *)8, n)));
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s\n", waits(pid));
}

static void auxiliary(void) {
  int pid = fork(), n = 0;
  if (!pid) { traced(); _exit(0); }
  waits(pid);
  char path[64];
  unsigned long a[128];
  sprintf(path, "/proc/%d/task/%d/auxv", pid, pid);
  int fd = open(path, O_RDONLY), same = 0;
  ssize_t got = read(fd, a, sizeof a);
  close(fd);
  while (n + 1 < got / (ssize_t)sizeof *a && a[n]) { if (a[n] != 1) same += a[n + 1] == getauxval(a[n]); else same++; n += 2; }
  printf("auxv %d %d %d", n > 20, same == n / 2, got == (n + 2) * (ssize_t)sizeof *a && !a[n]);
  // its memory, by a thread's directory: as a debugger opens it
  long v = 0x77, w = 0;
  sprintf(path, "/proc/%d/task/%d/mem", pid, pid);
  fd = open(path, O_RDWR);
  int wrote = pwrite(fd, &v, sizeof v, (off_t)(uintptr_t)&fixed) == sizeof v && pread(fd, &w, sizeof w, (off_t)(uintptr_t)&fixed) == sizeof w;
  close(fd);
  sprintf(path, "/proc/%d/task/1/mem", pid);
  printf(" mem %d %lx %s\n", wrote, w, er(open(path, O_RDWR)) ? errno == ENOENT ? "ENOENT" : "?" : "?");
  pt(PTRACE_CONT, pid, 0, 0);
  waits(pid);
}

static volatile int took;
static void on(int s) { took = s; }
extern char stepped[], stepped_end[];
// every instruction one stop: branches, both ways of a pair, a load and store over two pages, a call, a loop
#if defined(__aarch64__)
enum { WANT = 103 };
__asm__(".text\n.balign 4096\n.globl stepped\nstepped:\n"
        "mov x9, x0\nmov x0, #0\nmov x1, #3\n"
        "1: add x0, x0, #1\nsubs x1, x1, #1\nb.ne 1b\n"  // 3 times 3
        "bl 2f\nadd x0, x0, #100\nb 3f\n"
        "2: ret\n"
        "3: add x9, x9, #4092\nstr x0, [x9]\nldr x0, [x9]\n"
        "adr x10, 4f\nbr x10\nnop\n"
        "4: mov x8, #172\nmov x11, x0\nmov x10, x30\nsvc #0\nmov x0, x11\n"  // getpid
        "mrs x10, id_aa64isar0_el1\nisb\ndmb ish\n"
        ".globl stepped_end\nstepped_end: ret x12\n");
__attribute__((noinline)) static long go(char *p) {
  register long x0 __asm__("x0") = (long)p;
  __asm__ volatile("adr x12, 9f\nb stepped\n9:" : "+r"(x0) :: "x1", "x8", "x9", "x10", "x11", "x12", "x30", "cc", "memory");
  return x0;
}
#else
// x86's too: a return to itself, x87, cpuid, a string instruction, code changed by the instruction before it
enum { WANT = 10 };
#if defined(__x86_64__)
#define R(n) "%r" n
#define LEA(l) "lea " l "(%rip), %rax\n"
#define GETPID "mov $39, %eax\nsyscall\n"
#else
#define R(n) "%e" n
#define LEA(l) "mov $" l ", %eax\n"
#define GETPID "mov $20, %eax\nint $0x80\n"
#endif
__asm__(".text\n.balign 4096\n.globl stepped\nstepped:\n"
        "mov " R("ax") ", " R("di") "\nxor %esi, %esi\nmov $3, %ecx\n"
        "1: inc %esi\ndec %ecx\njnz 1b\n"  // 3 times 3
        "call 2f\njmp 3f\n"
        "2: ret\n"
        "3: mov %esi, 4094(" R("di") ")\nmov 4094(" R("di") "), %esi\n"
        LEA("4f") "jmp *" R("ax") "\nnop\n"
        "4: " LEA("6f") "push " R("ax") "\n" LEA("5f") "push " R("ax") "\n"
        "5: ret\n"  // twice
        "6: fld1\nfsin\nfstp %st(0)\nxor %eax, %eax\ncpuid\n"
        "mov $1, %ecx\nxor %eax, %eax\npush " R("di") "\nrep stosb\npop " R("di") "\n"
        GETPID
        "lea 64(" R("di") "), " R("ax") "\ncall *" R("ax") "\n"  // 3 more there
        "add %esi, %eax\n"
        ".globl stepped_end\nstepped_end: ret\n");
__attribute__((noinline)) static long go(char *p) {
  static const char code[] = "\xc6\x40\x05\x07\xb8\x01\0\0\0\xc3";  // movb $7, 5(%eax); mov $1, %eax; ret
  long ax = (long)p;
  memcpy(p + 64, code, sizeof code);
#if defined(__x86_64__)
  __asm__ volatile("sub $128, %%rsp\ncall stepped\nadd $128, %%rsp" : "+a"(ax) :: "rbx", "rcx", "rdx", "rsi", "rdi", "r11", "cc", "memory");
#else
  __asm__ volatile("call stepped" : "+a"(ax) :: "ebx", "ecx", "edx", "esi", "edi", "cc", "memory");
#endif
  return ax;
}
#endif
static void step(void) {
  char *two = mmap(NULL, 8192, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int pid = fork();
  if (!pid) {
    signal(SIGUSR1, on);
    traced();
    if (go(two) != WANT) _exit(1);
    raise(SIGUSR1);
    _exit(took == SIGUSR1 ? 14 : 2);
  }
  waits(pid);
  unsigned long r[40], at = (unsigned long)&stepped, was = 0;
  pt(PTRACE_PEEKTEXT, pid, (long)at, &was);
  put(pid, at, trap, sizeof trap);
  pt(PTRACE_CONT, pid, 0, 0);
  printf("step %s", waits(pid));
  put(pid, at, &was, sizeof trap);
  assign(pid, PC, at);
  int steps = 0, traces = 0, others = 0, s = 0;
  siginfo_t si;
  do {
    pt(STEP, pid, 0, 0);
    waitpid(pid, &s, 0);
    if (!WIFSTOPPED(s) || WSTOPSIG(s) != SIGTRAP) break;
    steps++;
    regs(pid, r);
    pt(PTRACE_GETSIGINFO, pid, 0, &si);
    if (si.si_code == 2 && (unsigned long)si.si_addr == r[PC]) traces++; else others++;
  } while (r[PC] != (unsigned long)stepped_end && steps < 1000);
  printf(" %d traced %d call %d x0 %ld", steps, traces, others, r[RES]);
  // a signal: its handler's first instruction, then on
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s", waits(pid));
  pt(STEP, pid, 0, (void *)SIGUSR1);
  printf(" %s", waits(pid));
  regs(pid, r);
  pt(PTRACE_GETSIGINFO, pid, 0, &si);
  printf(" handler %d %d", r[PC] == (unsigned long)&on, si.si_code);
  pt(STEP, pid, 0, 0);
  printf(" %s", waits(pid));
  regs(pid, r);
  printf(" %d", r[PC] - (unsigned long)&on - 1 < 15);  // (one instruction of it)
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" %s\n", waits(pid));
}

int main(void) {
  setvbuf(stdout, NULL, _IOFBF, 65536);
#define RUN(f) do { fflush(stdout); f(); } while (0)
  RUN(memory); RUN(calls); RUN(filtered); RUN(inferior); RUN(vectors); RUN(errors); RUN(auxiliary); RUN(step);
  return 0;
}

// the debug registers a tracer sets in its tracee: watchpoints, breakpoints, what they stop and what they refuse
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

enum { W = 2, RW = 3, X = 4, STEP = 9 };
static long pt(long req, int pid, long addr, void *data) { return syscall(SYS_ptrace, req, pid, addr, data); }
static const char *er(long r) { return r >= 0 ? "ok" : errno == EINVAL ? "EINVAL" : errno == EIO ? "EIO" : errno == ENOSPC ? "ENOSPC" : strerror(errno); }

#if defined(__aarch64__)
struct debug { uint32_t info, pad; struct { uint64_t addr; uint32_t ctrl, pad; } r[16]; };
static long hw(long req, int pid, int watch, struct debug *d, size_t n) { struct iovec v = {d, n}; return pt(req, pid, watch ? 0x403 : 0x402, &v); }
// register n (a breakpoint's or a watchpoint's own number), type 0: off
static long arm(int pid, int n, int type, void *at, int len) {
  struct debug d = {0};
  int watch = type != X && type != 0 ? 1 : n >= 8;
  n &= 7;
  hw(0x4204, pid, watch, &d, sizeof d);
  d.r[n].addr = (uint64_t)at & ~(watch ? 7ull : 3ull);
  uint32_t bas = ((1u << len) - 1) << ((uint64_t)at & (watch ? 7 : 3));
  d.r[n].ctrl = type ? bas << 5 | (watch ? type : 0) << 3 | 1 : 0;
  return hw(0x4205, pid, watch, &d, 8 + 16 * (n + 1));
}
static unsigned long pc_of(int pid) {
  unsigned long r[34];
  struct iovec v = {r, sizeof r};
  pt(0x4204, pid, 1, &v);
  return r[32];
}
static int hits_of(int pid) { (void)pid; return 1; }
#else
#define DR(n) (long)(offsetof(struct user, u_debugreg) + (n) * sizeof(long))
static unsigned long dr(int pid, int n) { unsigned long v = 0; pt(PTRACE_PEEKUSER, pid, DR(n), &v); return v; }
static long arm(int pid, int n, int type, void *at, int len) {
  n &= 7;
  unsigned long c = dr(pid, 7) & ~(3ul << 2 * n | 15ul << (16 + 4 * n));
  pt(PTRACE_POKEUSER, pid, DR(7), (void *)c);
  if (!type) return 0;
  if (pt(PTRACE_POKEUSER, pid, DR(n), at)) return -1;
  c |= 1ul << 2 * n | (unsigned long)((type == X ? 0 : type == W ? 1 : 3) | (type == X || len == 1 ? 0 : len == 2 ? 1 : len == 4 ? 3 : 2) << 2) << (16 + 4 * n);
  return pt(PTRACE_POKEUSER, pid, DR(7), (void *)c);
}
static unsigned long pc_of(int pid) {
  struct user_regs_struct r;
  pt(PTRACE_GETREGS, pid, 0, &r);
#if defined(__x86_64__)
  return r.rip;
#else
  return r.eip;
#endif
}
static int hits_of(int pid) { return (int)(dr(pid, 6) & 0x400f); }
#endif

// accesses, each marked: w watches buf[8..15] for writes, b buf[4096] for both
extern const uintptr_t marks[];
extern const int nmarks;
long accesses(char *buf);
#define M(n) "m" #n ": "
#if defined(__aarch64__)
#define WORD ".quad "
__asm__(".arch_extension lse\n.text\n.globl accesses\naccesses:\nmov x1, #7\nmov x4, x0\nadd x5, x0, #4096\n"
        M(0) "str x1, [x0]\n" M(1) "str x1, [x0, #8]\n" M(2) "ldr x2, [x0, #8]\n" M(3) "stp x1, x1, [x0]\n"
        M(4) "str w1, [x0, #12]\n" M(5) "str x1, [x0, #16]\n" M(6) "str q0, [x0]\n" M(7) "stur x1, [x0, #5]\n"
        "add x3, x0, #8\n" M(8) "swpal x1, x2, [x3]\n"
        "sub x3, x5, #4\n" M(9) "str x1, [x3]\n" M(10) "ldrb w2, [x5]\n" M(11) "ldrb w2, [x5, #1]\n"
        "sub x3, x5, #6\n" M(12) "ldr x2, [x3]\n" M(13) "dc zva, x4\n" M(14) "str x1, [x0, #8]!\n" M(15) "ret\n");
#else
#if defined(__x86_64__)
#define WORD ".quad "
#define B "%rbx"
#define BEGIN "push %rbx\nmov %rdi, %rbx\n"
#define END "pop %rbx\nret\n"
#define MOVE(s, d, n) "lea " s "(%rbx), %rsi\nlea " d "(%rbx), %rdi\nmov $" n ", %ecx\n"
#else
#define WORD ".long "
#define B "%ebx"
#define BEGIN "push %ebx\npush %esi\npush %edi\nmov 16(%esp), %ebx\n"
#define END "pop %edi\npop %esi\npop %ebx\nret\n"
#define MOVE(s, d, n) "lea " s "(%ebx), %esi\nlea " d "(%ebx), %edi\nmov $" n ", %ecx\n"
#endif
__asm__(".text\n.globl accesses\naccesses:\n" BEGIN "mov $7, %eax\n"
        M(0) "mov %eax, (" B ")\n" M(1) "mov %eax, 8(" B ")\n" M(2) "mov 8(" B "), %edx\n" M(3) "movups %xmm0, (" B ")\n"
        M(4) "movb %al, 12(" B ")\n" M(5) "mov %eax, 16(" B ")\n" M(6) "add %eax, 8(" B ")\n" M(7) "mov %eax, 5(" B ")\n"
        M(8) "lock xadd %eax, 8(" B ")\n"
        M(9) "mov %eax, 4094(" B ")\n" M(10) "movb 4096(" B "), %dl\n" M(11) "movb 4097(" B "), %dl\n"
        MOVE("64", "0", "32") M(12) "mov 4093(" B "), %edx\n" M(13) "rep movsb\n" M(14) "lock addl $1, 13(" B ")\n"
        M(15) END);
#endif
__asm__(".section .data.rel.ro,\"aw\"\n.balign 8\n.globl marks\nmarks:\n" WORD "m0,m1,m2,m3,m4,m5,m6,m7,m8,m9,m10,m11,m12,m13,m14,m15\n"
        ".globl nmarks\nnmarks: .long 16\n.text\n");
static int mark(unsigned long pc) {
  for (int k = 0; k < nmarks; k++) if (marks[k] == pc) return k;
  return -1;
}

static char *buf;
static volatile int calls;
__attribute__((noinline, aligned(64))) static int called(int n) { calls += n; __asm__ volatile("" : : : "memory"); return calls; }
static void traced(void) { pt(PTRACE_TRACEME, 0, 0, 0); syscall(SYS_kill, getpid(), SIGSTOP); }

// the tracee let go on until it ends: what stops it
static int stops(int pid, const char *name, int type_at_pc) {
  int s;
  printf("%s", name);
  for (int n = 0; n < 100; n++) {
    if (waitpid(pid, &s, 0) != pid) break;
    if (WIFEXITED(s)) { printf(" x%d\n", WEXITSTATUS(s)); return 0; }
    if (WIFSIGNALED(s)) { printf(" k%d\n", WTERMSIG(s)); return 0; }
    if (WSTOPSIG(s) == SIGCHLD) { pt(PTRACE_CONT, pid, 0, 0); continue; }
    siginfo_t si;
    memset(&si, 0, sizeof si);
    pt(PTRACE_GETSIGINFO, pid, 0, &si);
    unsigned long pc = pc_of(pid);
    if (type_at_pc) printf(" %s", pc == (unsigned long)&called ? "at" : "?");
    else {
#if defined(__aarch64__)
      printf(" %d", mark(pc));
#else
      printf(" %d", mark(pc) - 1);  // (after the instruction)
#endif
    }
    if (si.si_code != 4 || WSTOPSIG(s) != SIGTRAP) printf("(s%d %d)", WSTOPSIG(s), si.si_code);
#if defined(__aarch64__)
    if (type_at_pc ? (unsigned long)si.si_addr != pc : (char *)si.si_addr < buf || (char *)si.si_addr > buf + 4096) printf("(addr)");
    // past it, with the registers off, as a debugger does
    struct debug b = {0}, w = {0}, none = {0};
    hw(0x4204, pid, 0, &b, sizeof b);
    hw(0x4204, pid, 1, &w, sizeof w);
    hw(0x4205, pid, 0, &none, 8 + 16 * 6);
    hw(0x4205, pid, 1, &none, 8 + 16 * 4);
    pt(STEP, pid, 0, 0);
    waitpid(pid, &s, 0);
    hw(0x4205, pid, 0, &b, 8 + 16 * 6);
    hw(0x4205, pid, 1, &w, 8 + 16 * 4);
#else
    if ((unsigned long)si.si_addr != pc) printf("(addr)");
    if (hits_of(pid) != 1) printf("(%x)", hits_of(pid));
#endif
    pt(PTRACE_CONT, pid, 0, 0);
  }
  printf(" lost\n");
  return -1;
}

static void watches(void) {
  int s, pid = fork();
  if (!pid) { traced(); accesses(buf); _exit(buf[0] ? 1 : 3); }
  waitpid(pid, &s, 0);
  printf("set %s %s ", er(arm(pid, 8, W, buf + 8, 8 == sizeof(long) ? 8 : 4)), er(arm(pid, 9, RW, buf + 4096, 1)));
  if (sizeof(long) == 4) printf("%s ", er(arm(pid, 10, W, buf + 12, 4)));
  pt(PTRACE_CONT, pid, 0, 0);
  stops(pid, "watch", 0);
}
static void *other(void *arg) { for (int k = 0; k < 50; k++) called(0); return arg; }
static void breaks(void) {
  int s, pid = fork();
  if (!pid) {
    pthread_t t;
    called(0);
    traced();
    pthread_create(&t, NULL, other, NULL);  // (not stopped: the registers are one thread's)
    pthread_join(t, NULL);
    for (int k = 0; k < 3; k++) called(2);
    if (!fork()) _exit(called(1) != 7);     // (nor is a child)
    wait(&s);
    _exit(calls + s);
  }
  waitpid(pid, &s, 0);
  printf("set %s ", er(arm(pid, 0, X, (void *)&called, 4)));
  pt(PTRACE_CONT, pid, 0, 0);
  stops(pid, "break", 1);
}
// an exec takes them away; a tracer's own step keeps them
static void gone(char *self) {
  int s, pid = fork();
  if (!pid) { traced(); execl(self, self, "called", NULL); _exit(9); }
  waitpid(pid, &s, 0);
  arm(pid, 0, X, (void *)&called, 4);
  pt(PTRACE_CONT, pid, 0, 0);
  waitpid(pid, &s, 0);  // (the exec's SIGTRAP)
  pt(PTRACE_CONT, pid, 0, 0);
  stops(pid, "exec", 1);
}
static void errors(void) {
  int s, pid = fork();
  if (!pid) { traced(); _exit(0); }
  waitpid(pid, &s, 0);
#if defined(__aarch64__)
  struct debug d = {0};
  hw(0x4204, pid, 0, &d, sizeof d);
  printf("info %u", d.info & 255);
  struct iovec v = {&d, sizeof d};
  pt(0x4204, pid, 0x403, &v);
  printf(" %u size %zu", d.info & 255, v.iov_len);
  d = (struct debug){0};
  d.r[0].addr = 1ull << 63;
  printf(" kernel %s", er(hw(0x4205, pid, 1, &d, 24)));
  d.r[0].addr = 4096; d.r[0].ctrl = 2 << 3 | 1;
  printf(" none %s", er(hw(0x4205, pid, 1, &d, 24)));
  d.r[0].ctrl = 5 << 5 | 2 << 3 | 1;
  printf(" holes %s", er(hw(0x4205, pid, 1, &d, 24)));
  d.r[0].ctrl = 0;
  printf(" many %s", er(hw(0x4205, pid, 1, &d, 8 + 16 * 5) ));
  d.r[0].addr = 4099; d.r[0].ctrl = 1 << 5 | 2 << 3 | 1;
  hw(0x4205, pid, 1, &d, 24);
  hw(0x4204, pid, 1, &d, sizeof d);
  printf(" back %lx %x\n", (long)d.r[0].addr, d.r[0].ctrl);
#else
  printf("six %lx", dr(pid, 6) & 0xffffffff);
  printf(" odd %s", er(arm(pid, 0, W, buf + 2, 4)));
  printf(" dr0 %s", er(pt(PTRACE_POKEUSER, pid, DR(0), (void *)1)));
  printf(" %s %lx", er(pt(PTRACE_POKEUSER, pid, DR(0), (void *)2)), dr(pid, 0));
  printf(" dr4 %s", er(pt(PTRACE_POKEUSER, pid, DR(4), 0)));
  printf(" io %s %lx", er(pt(PTRACE_POKEUSER, pid, DR(7), (void *)0x20001)), dr(pid, 7));
  printf(" long %s", er(pt(PTRACE_POKEUSER, pid, DR(7), (void *)0x40001)));
  printf(" kernel %s", sizeof(long) == 8 ? er(pt(PTRACE_POKEUSER, pid, DR(0), (void *)(1ul << (sizeof(long) * 8 - 1)))) : "-");
  printf(" at %lx\n", dr(pid, 0));
#endif
  pt(PTRACE_KILL, pid, 0, 0);
  waitpid(pid, &s, 0);
}
#if !defined(__aarch64__)
// a step onto a hit; a copy whose operands overlap done once; a repeated store; a system call after an access
static void more(void) {
  int s, pid = fork();
  if (!pid) {
    for (int k = 0; k < 256; k++) buf[k] = (char)k;
    traced();
    void *d = buf, *f = buf + 3;
    long n = 200;
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(f), "+c"(n) : : "memory");
    int bad = 0;
    for (int k = 0; k < 200; k++) bad += buf[k] != (char)(k + 3);
    getppid();
    d = buf; n = 50;
    __asm__ volatile("rep stosb\nnop" : "+D"(d), "+c"(n) : "a"(0) : "memory");
    getppid();
    _exit(bad ? 1 : 5);
  }
  waitpid(pid, &s, 0);
  arm(pid, 1, W, buf + 40, 4);
  int hits = 0, wrong = 0;
  pt(PTRACE_CONT, pid, 0, 0);
  while (waitpid(pid, &s, 0) == pid && WIFSTOPPED(s)) {
    hits++;
    wrong += (hits_of(pid) & 15) != 2;
    pt(PTRACE_CONT, pid, 0, 0);
  }
  printf("copy %d wrong %d x%d", hits, wrong, WEXITSTATUS(s));
  // a stack segment loaded from a watched word
  static short segment;
  pid = fork();
  if (!pid) { traced(); __asm__ volatile("mov %%ss, %0\nmov %0, %%ss\nint $3" : "+m"(segment)); _exit(0); }
  waitpid(pid, &s, 0);
  arm(pid, 0, RW, &segment, 1);
  pt(PTRACE_CONT, pid, 0, 0);
  printf(" segment");
  while (waitpid(pid, &s, 0) == pid && WIFSTOPPED(s)) {
    siginfo_t si;
    pt(PTRACE_GETSIGINFO, pid, 0, &si);
    printf(" %d", si.si_code);
    pt(PTRACE_CONT, pid, 0, 0);
  }
  pid = fork();
  if (!pid) { traced(); accesses(buf); _exit(0); }
  waitpid(pid, &s, 0);
  arm(pid, 1, X, (void *)marks[0], 1);
  pt(PTRACE_CONT, pid, 0, 0);
  waitpid(pid, &s, 0);
  printf(" at %d %x", mark(pc_of(pid)), hits_of(pid));
  arm(pid, 0, W, buf + 8, 4);
  for (int k = 0; k < 2; k++) {
    siginfo_t si;
    pt(STEP, pid, 0, 0);
    waitpid(pid, &s, 0);
    pt(PTRACE_GETSIGINFO, pid, 0, &si);
    printf(" step %d %x %d", mark(pc_of(pid)), hits_of(pid), si.si_code);
  }
  pt(PTRACE_KILL, pid, 0, 0);
  waitpid(pid, &s, 0);
  printf("\n");
}
// a breakpoint inside code that has run without one at another address, where FEX's translation comes from
static void moved(void) {
  static const uint8_t code[] = {0xb8, 1, 0, 0, 0, 0x83, 0xc0, 1, 0x83, 0xc0, 2, 0x83, 0xc0, 4, 0xc3};  // 1 + 1 + 2 + 4
  enum { page = 4096, at = 0x40, third = 8 };
  char *p = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  for (int k = 0; k < 2; k++) memcpy(p + k * page + at, code, sizeof code);
  mprotect(p, 2 * page, PROT_READ | PROT_EXEC);
  int s, first = ((int (*)(void))(p + at))(), pid = fork();
  if (!pid) { traced(); _exit(((int (*)(void))(p + page + at))()); }
  waitpid(pid, &s, 0);
  arm(pid, 0, X, p + page + at + third, 1);
  pt(PTRACE_CONT, pid, 0, 0);
  waitpid(pid, &s, 0);
  printf("moved %d", first);
  if (WIFSTOPPED(s)) {
    printf(" at %ld", (long)pc_of(pid) - (long)(p + page + at));
    pt(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &s, 0);
  }
  printf(" x%d\n", WEXITSTATUS(s));
}
#endif

int main(int argc, char **argv) {
  if (argc > 1) return called(4);
  setvbuf(stdout, NULL, _IOFBF, 65536);
  buf = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  memset(buf, 0, 8192);
#define RUN(f) do { fflush(stdout); f; } while (0)
  RUN(errors()); RUN(watches()); RUN(breaks()); RUN(gone(argv[0]));
#if !defined(__aarch64__)
  RUN(more()); RUN(moved());
#endif
  return 0;
}

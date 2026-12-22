// wait4's and waitid's rusage: the child's CPU time and that of the children it waited for (a stopped child's
// too, and WNOWAIT's), nothing written where no child is answered for, EFAULT for a bad pointer with the child
// reaped all the same. Raw calls: the C library's struct rusage is not the kernel's on i386.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct usage { long w[18], after[2]; };  // the kernel's: two timevals and 14 more, all longs; then what is not its

static long wait_4(pid_t p, int *st, int options, void *ru) { return syscall(SYS_wait4, p, st, options, ru); }
static long wait_id(pid_t p, siginfo_t *si, int options, void *ru) { return syscall(SYS_waitid, P_PID, p, si, options, ru); }
static const char *e(long r) { return r >= 0 ? "ok" : errno == EFAULT ? "EFAULT" : errno == ECHILD ? "ECHILD" : "?"; }

static void spin(int ms) {
  struct timespec a, b;
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &a);
  volatile unsigned x = 0;
  do {
    for (int k = 0; k < 100000; k++) x += k;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &b);
  } while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}
static void fill(struct usage *u) { memset(u, 0x5a, sizeof *u); }
static int untouched(const struct usage *u) {
  for (size_t i = 0; i < sizeof *u; i++) if (((const unsigned char *)u)[i] != 0x5a) return 0;
  return 1;
}
// the time in it at least ms and under a minute, its fields sane, and nothing written past it
static int sane(const struct usage *u, long ms) {
  struct usage f;
  fill(&f);
  const long *w = u->w;
  if (w[0] < 0 || w[0] > 60 || w[2] < 0 || w[2] > 60 || w[1] < 0 || w[1] > 999999 || w[3] < 0 || w[3] > 999999) return 0;
  for (int i = 5; i < 18; i++) if (w[i] < 0 || w[i] == f.w[0]) return 0;
  long all = (w[0] + w[2]) * 1000 + (w[1] + w[3]) / 1000;
  return all >= ms && all < 60000 && w[4] >= 0 && w[4] != f.w[0] && !memcmp(u->after, f.after, sizeof f.after);
}
static pid_t child(int ms) {
  pid_t p = fork();
  if (!p) { spin(ms); _exit(3); }
  return p;
}

int main(void) {
  struct usage u;
  siginfo_t si;
  int st;
  void *bad = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  setvbuf(stdout, NULL, _IONBF, 0);

  pid_t p = child(200);
  fill(&u);
  long r = wait_4(p, &st, 0, &u);
  printf("wait4 %d %d %d\n", r == p, WEXITSTATUS(st), sane(&u, 190));

  p = child(0);  // one that did nothing: its own time, not its parent's or its siblings'
  fill(&u);
  r = wait_4(p, NULL, 0, &u);
  printf("idle %d %d %d\n", r == p, sane(&u, 0), !sane(&u, 150));

  if (!(p = fork())) { pid_t q = child(200); wait_4(q, NULL, 0, NULL); _exit(0); }
  fill(&u);
  r = wait_4(p, NULL, 0, &u);
  printf("grandchild %d %d\n", r == p, sane(&u, 190));

  p = child(200);
  fill(&u);
  r = wait_id(p, &si, WEXITED | WNOWAIT, &u);
  printf("waitid nowait %ld %d", r, sane(&u, 190));
  fill(&u);
  r = wait_id(p, &si, WEXITED, &u);
  printf(" reaped %ld %d %d", r, si.si_status, sane(&u, 190));
  p = child(200);
  fill(&u);
  r = wait_id(p, NULL, WEXITED, &u);
  printf(" no info %ld %d\n", r, sane(&u, 190));

  if (!(p = fork())) { spin(200); raise(SIGSTOP); pause(); _exit(0); }
  fill(&u);
  r = wait_4(p, &st, WUNTRACED, &u);
  printf("stopped %d %d %d\n", r == p, WIFSTOPPED(st), sane(&u, 190));
  fill(&u);  // no child to answer for: 0 with WNOHANG, then ECHILD
  r = wait_4(p, NULL, WNOHANG, &u);
  printf("none %ld %d", r, untouched(&u));
  r = wait_4(p, NULL, WNOHANG, bad);
  printf(" %ld", r);
  r = wait_id(p, &si, WEXITED | WNOHANG, &u);
  printf(" waitid %ld %d %d", r, si.si_pid, untouched(&u));
  kill(p, SIGKILL);
  wait_4(p, NULL, 0, NULL);
  r = wait_4(p, NULL, 0, &u);
  printf(" gone %s %d\n", e(r), untouched(&u));

  p = child(0);
  st = -1;
  r = wait_4(p, &st, 0, bad);
  printf("bad %s %d", e(r), st == 3 << 8);
  printf(" %s", e(wait_4(p, NULL, 0, NULL)));
  p = child(0);
  printf(" waitid %s", e(wait_id(p, &si, WEXITED, bad)));
  printf(" %s\n", e(wait_4(p, NULL, 0, NULL)));

  // a tracee's stop, waited for without WUNTRACED, and its end told to a tracer that is not its parent
  if (!(p = fork())) { ptrace(PTRACE_TRACEME, 0, 0, 0); spin(200); raise(SIGSTOP); _exit(5); }
  fill(&u);
  r = wait_4(p, &st, 0, &u);
  printf("traced %d %d %d", r == p, WIFSTOPPED(st), sane(&u, 190));
  ptrace(PTRACE_CONT, p, 0, 0);
  fill(&u);
  r = wait_4(p, &st, 0, &u);
  printf(" end %d %d %d", r == p, WEXITSTATUS(st), sane(&u, 190));
  int go[2];
  pipe(go);
  if (!(p = fork())) { char c; close(go[1]); read(go[0], &c, 1); spin(200); _exit(6); }
  close(go[0]);
  pid_t q = fork();
  if (!q) {
    ptrace(PTRACE_SEIZE, p, 0, 0);
    close(go[1]);
    fill(&u);
    r = wait_4(p, &st, 0, &u);
    printf(" other's %d %d %d", r == p, WEXITSTATUS(st), sane(&u, 190));
    _exit(0);
  }
  close(go[1]);
  wait_4(q, NULL, 0, NULL);
  fill(&u);
  r = wait_4(p, &st, 0, &u);
  printf(" parent %d %d %d\n", r == p, WEXITSTATUS(st), sane(&u, 190));
  return 0;
}

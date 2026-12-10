// secprof: the calls secprof.json's rules are about, each line what it answered (-errno), as a container run
// with that profile (docker run --security-opt seccomp=secprof.json) sees them
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static long e(long r) { return r < 0 ? -errno : r; }
static long ok(long r) { return r < 0 ? -errno : 0; }  // (a value of its own: 0)

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  printf("mkdirat %ld\n", e(syscall(SYS_mkdirat, AT_FDCWD, "/tmp/secprof-dir", 0700)));                 // errnoRet 13
  printf("unlinkat %ld\n", e(syscall(SYS_unlinkat, AT_FDCWD, "/tmp/secprof-none", 0)));                 // caps and minKernel hold: 30
  printf("getpriority 0:%ld 99:%ld\n", ok(syscall(SYS_getpriority, 0, 0)), e(syscall(SYS_getpriority, 0, 99)));  // EQ: EPERM, no errnoRet
  printf("setpriority 3:%ld 6:%ld\n", e(syscall(SYS_setpriority, 0, 0, 3)), e(syscall(SYS_setpriority, 0, 0, 6)));  // GT 5: 22
  printf("getpgid 0x1234:%ld 0:%ld\n", e(syscall(SYS_getpgid, 0x1234)), ok(syscall(SYS_getpgid, 0)));  // MASKED_EQ 0xff00 0x1200: 11
  printf("getsid 0:%ld 4000000:%ld\n", e(syscall(SYS_getsid, 0)), e(syscall(SYS_getsid, 4000000)));    // LT 100: 12
  // LE 2^32: 9 (2^32 + 1 a pid_t of 1, the container's first process: its policy)
  printf("sched_getscheduler 2^32:%ld 2^32+1:%ld\n", e(syscall(SYS_sched_getscheduler, 0x100000000L)), e(syscall(SYS_sched_getscheduler, 0x100000001L)));
  struct sched_param sp;
  printf("sched_getparam big:%ld 0:%ld\n", e(syscall(SYS_sched_getparam, 0x100000000L, &sp)), e(syscall(SYS_sched_getparam, 0, &sp)));  // GE 2^32: 10
  // NE 0: 4 (EINTR, the filter's: returned, the call not made again)
  printf("kill 0:%ld 99:%ld\n", e(syscall(SYS_kill, getpid(), 0)), e(syscall(SYS_kill, getpid(), 99)));
  char b[512];  // (struct utsname is 390 bytes)
  printf("getcwd %ld\n", ok(syscall(SYS_getcwd, b, sizeof b)));  // excluded by CAP_KILL: allowed
  printf("uname %ld\n", ok(syscall(SYS_uname, b)));              // amd64's only: allowed
  printf("fchmodat %ld\n", e(syscall(SYS_fchmodat, AT_FDCWD, "/tmp/secprof-none", 0600)));  // minKernel 99: not applied, ENOENT
  pid_t c = fork();
  if (!c) { syscall(SYS_acct, NULL); _exit(0); }  // KILL_PROCESS
  int st;
  waitpid(c, &st, 0);
  printf("acct %s %d\n", WIFSIGNALED(st) ? "signal" : "exit", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
  return 0;
}

// process and descriptor calls' errors in Linux's order: setgroups past what is kept with a list not readable
// (EFAULT), pwritev2 and pread on a pipe (ESPIPE before the end's mode), sched_setattr of SCHED_DEADLINE with
// a runtime past its deadline (EINVAL before EPERM), setpgid on a child that has run exec (EACCES)
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EFAULT ? "EFAULT" : errno == ESPIPE ? "ESPIPE" : errno == EINVAL ? "EINVAL" : errno == EPERM ? "EPERM"
       : errno == EACCES ? "EACCES" : errno == EBADF ? "EBADF" : "?";
}
#define P(x) do { long r_ = (long)(x); printf(" %s", e(r_)); } while (0)

#ifdef SYS_setgroups32  // (i386: the 32-bit ids' call)
#undef SYS_setgroups
#define SYS_setgroups SYS_setgroups32
#endif

struct sattr {
  uint32_t size, policy;
  uint64_t flags;
  int32_t nice;
  uint32_t priority;
  uint64_t runtime, deadline, period;
};

int main(void) {
  printf("groups");
  P(syscall(SYS_setgroups, 65536, (void *)8));
  int pp[2];
  pipe(pp);
  char b[4] = "x";
  struct iovec iv = {b, 1};
  printf(" pipe");
  P(syscall(SYS_pwritev2, pp[0], &iv, 1, 0, 0, 0));
  P(pread(pp[1], b, 1, 0));
  struct sattr bad = {sizeof bad, 6, 0, 0, 0, 2000000, 1000000, 2000000};
  struct sattr ok = {sizeof ok, 6, 0, 0, 0, 1000000, 2000000, 2000000};
  printf(" deadline");
  P(syscall(SYS_sched_setattr, 0, &bad, 0));
  setuid(65534);
  P(syscall(SYS_sched_setattr, 0, &ok, 0));
  int go[2];
  pipe(go);
  pid_t c = fork();
  if (!c) {
    close(go[1]);
    dup2(go[0], 0);
    execl("/bin/sh", "sh", "-c", "read x", (char *)NULL);
    _exit(1);
  }
  close(go[0]);
  usleep(300000);
  printf(" setpgid");
  P(setpgid(c, c));
  printf("\n");
  close(go[1]);
  waitpid(c, NULL, 0);
  return 0;
}

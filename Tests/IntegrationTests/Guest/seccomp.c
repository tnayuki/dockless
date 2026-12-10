// seccomp: filters as Linux runs them. Each line one case: what Linux on arm64 answers (Docker's own default
// profile aside: it adds a filter of its own, so Seccomp_filters is counted from where the program began).
//   seccomp        the cases, in order
//   seccomp exec   (run by the cases through execve: the filters kept)
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define NR offsetof(struct seccomp_data, nr)
#define ARCH offsetof(struct seccomp_data, arch)
#define ARG0 offsetof(struct seccomp_data, args[0])

static long sc(unsigned op, unsigned flags, void *a) { return syscall(SYS_seccomp, op, flags, a); }
static int err(long r) { return r < 0 ? -errno : (int)r; }
static int install(struct sock_filter *f, unsigned short n, unsigned flags) {
  struct sock_fprog p = {n, f};
  return err(sc(SECCOMP_SET_MODE_FILTER, flags, &p));
}
// one call nr answered by ret, every other one allowed (another architecture's: killed)
static int only(int nr, unsigned ret, unsigned flags) {
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARCH),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, ret),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  return install(f, sizeof f / sizeof *f, flags);
}
// the calling thread's Seccomp and Seccomp_filters
static void status(int *mode, int *filters) {
  char l[256];
  FILE *f = fopen("/proc/thread-self/status", "r");
  *mode = *filters = -1;
  while (f && fgets(l, sizeof l, f)) {
    sscanf(l, "Seccomp:\t%d", mode);
    sscanf(l, "Seccomp_filters:\t%d", filters);
  }
  if (f) fclose(f);
}
static int base;  // Seccomp_filters as the program began (Docker's profile's, if any)

static volatile int t_code, t_errno, t_nr;
static volatile unsigned t_arch;
static volatile void *t_addr;
static void on_sys(int sig, siginfo_t *si, void *uc) {
  (void)sig; (void)uc;
  t_code = si->si_code; t_errno = si->si_errno; t_nr = si->si_syscall; t_arch = si->si_arch; t_addr = si->si_call_addr;
}

// a child's end: its exit status, or its signal
static const char *ended(pid_t c) {
  static char b[32];
  int st;
  if (waitpid(c, &st, 0) != c) return "lost";
  if (WIFSIGNALED(st)) snprintf(b, sizeof b, "signal %d", WTERMSIG(st));
  else snprintf(b, sizeof b, "exit %d", WEXITSTATUS(st));
  return b;
}

static volatile int go, done, t_ppid;
static void *waiter(void *a) {
  (void)a;
  while (!go) usleep(1000);
  t_ppid = syscall(SYS_getppid) < 0 ? -errno : 0;
  done = 1;
  return NULL;
}
static void *killed(void *a) {
  (void)a;
  syscall(SYS_getcwd, NULL, 0);
  return NULL;
}
static void *own(void *a) {  // a thread with a filter of its own: diverged from its process's
  (void)a;
  only(SYS_sched_yield, SECCOMP_RET_ERRNO | 1, 0);
  while (!go) usleep(1000);
  return NULL;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  int mode, n;
  if (argc > 1) {  // after an execve: its filters still, and their actions
    status(&mode, &n);
    printf("exec mode=%d getppid=%d prctl=%d\n", mode, err(syscall(SYS_getppid)), err(prctl(PR_GET_SECCOMP)));
    return 0;
  }
  status(&mode, &base);
  printf("start mode=%d\n", mode == 2 ? 2 : mode);  // (Docker's profile: 2; none: 0)
  // what the calls themselves say
  unsigned acts[] = {SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_TRAP, SECCOMP_RET_ERRNO, SECCOMP_RET_TRACE,
                     SECCOMP_RET_LOG, SECCOMP_RET_ALLOW, 0x12340000};
  printf("avail");
  for (unsigned k = 0; k < sizeof acts / sizeof *acts; k++) printf(" %d", err(sc(SECCOMP_GET_ACTION_AVAIL, 0, &acts[k])));
  struct seccomp_notif_sizes sz;
  int s = err(sc(SECCOMP_GET_NOTIF_SIZES, 0, &sz));
  printf("\nsizes %d %u %u %u\n", s, sz.seccomp_notif, sz.seccomp_notif_resp, sz.seccomp_data);
  printf("ops %d %d %d\n", err(sc(9, 0, NULL)), err(sc(SECCOMP_GET_ACTION_AVAIL, 1, &acts[0])), err(sc(SECCOMP_SET_MODE_STRICT, 1, NULL)));
  // a filter without no_new_privs, as another uid (no CAP_SYS_ADMIN): EACCES
  pid_t c = fork();
  if (!c) {
    if (setresuid(1000, 1000, 1000)) _exit(9);
    _exit(only(SYS_getppid, SECCOMP_RET_ERRNO | 42, 0) == -EACCES ? 0 : 1);
  }
  printf("no-nnp %s\n", ended(c));
  // strict mode: read, write, exit and rt_sigreturn; another call ends it (SIGKILL). (Before any filter: a
  // process with filters cannot go strict, EINVAL)
  c = fork();
  if (!c) {
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)) _exit(8);
    syscall(SYS_write, 1, "strict write ok\n", 16);
    syscall(SYS_getpid);
    syscall(SYS_exit, 0);
  }
  printf("strict %s\n", ended(c));
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return 1;
  // programs Linux refuses: none; too long; a load past seccomp_data, or unaligned; a jump past the end; no
  // RET last; a scratch word read unstored; an instruction seccomp has not (MOD); one nowhere
  struct sock_filter ok = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  struct sock_filter past[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 64), ok};
  struct sock_filter odd[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 2), ok};
  struct sock_filter jump[] = {BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0), ok};
  struct sock_filter noret[] = {ok, BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0)};
  struct sock_filter unset[] = {BPF_STMT(BPF_LD | BPF_MEM, 3), ok};
  struct sock_filter mod[] = {BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, 3), ok};
  struct sock_filter half[] = {BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 0), ok};
  struct sock_fprog nowhere = {1, (struct sock_filter *)8};
  static struct sock_filter big[4097];
  for (int k = 0; k < 4097; k++) big[k] = ok;
  printf("refused %d %d %d %d %d %d %d %d %d %d\n", install(&ok, 0, 0), install(big, 4097, 0), install(past, 2, 0), install(odd, 2, 0),
         install(jump, 2, 0), install(noret, 2, 0), install(unset, 2, 0), install(mod, 2, 0), install(half, 2, 0),
         err(sc(SECCOMP_SET_MODE_FILTER, 0, &nowhere)));
  printf("flags %d\n", install(&ok, 1, 0x40));
  // user notification (dockless has none: USER_NOTIF not available, NEW_LISTENER refused, as a Linux without
  // it; Linux 5.0 and later: 0, and a listener's fd)
  // (in a child: the filter a listener comes with not counted here)
  c = fork();
  if (!c) {
    unsigned notif = SECCOMP_RET_USER_NOTIF;
    int lfd = install(&ok, 1, SECCOMP_FILTER_FLAG_NEW_LISTENER);
    printf("listener avail=%d new=%d\n", err(sc(SECCOMP_GET_ACTION_AVAIL, 0, &notif)), lfd < 0 ? lfd : 0);
    _exit(0);
  }
  ended(c);
  // a thread made before the filters: TSYNC puts them on it too
  pthread_t th;
  pthread_create(&th, NULL, waiter, NULL);
  // ERRNO for getppid (with TSYNC), and TRAP for getpgid with 7 as its data
  printf("errno-filter %d\n", only(SYS_getppid, SECCOMP_RET_ERRNO | 42, SECCOMP_FILTER_FLAG_TSYNC));
  printf("getppid %d getpid-ok %d\n", err(syscall(SYS_getppid)), getpid() > 0);
  go = 1;
  pthread_join(th, NULL);
  printf("tsync thread getppid %d\n", t_ppid);
  printf("trap-filter %d\n", only(SYS_getpgid, SECCOMP_RET_TRAP | 7, 0));
  struct sigaction sa = {.sa_sigaction = on_sys, .sa_flags = SA_SIGINFO};
  sigaction(SIGSYS, &sa, NULL);
  long r = syscall(SYS_getpgid, 1234);
  printf("trap ret=%ld code=%d errno=%d nr=%d arch=%#x addr=%d\n", r, t_code, t_errno, t_nr, t_arch, t_addr != NULL);
  // stacked: the newest of the same action first; a higher one from either wins
  only(SYS_gettid, SECCOMP_RET_ERRNO | 5, 0);
  only(SYS_gettid, SECCOMP_RET_ERRNO | 6, 0);
  only(SYS_getppid, SECCOMP_RET_ALLOW, 0);
  printf("stacked gettid %d getppid %d\n", err(syscall(SYS_gettid)), err(syscall(SYS_getppid)));
  only(SYS_getuid, SECCOMP_RET_TRACE, 0);
  only(SYS_getgid, SECCOMP_RET_LOG, 0);
  only(SYS_geteuid, SECCOMP_RET_USER_NOTIF, 0);
  printf("trace %d log %d notif %d\n", err(syscall(SYS_getuid)), err(syscall(SYS_getgid)), err(syscall(SYS_geteuid)));
  // an argument looked at: getpriority(PRIO_PROCESS, 0) allowed, of who 99 refused
  struct sock_filter argf[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, NR),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpriority, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 99, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 13),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  install(argf, sizeof argf / sizeof *argf, 0);
  printf("arg 0:%d 99:%d\n", err(syscall(SYS_getpriority, 0, 0)) >= 0, err(syscall(SYS_getpriority, 0, 99)));
  status(&mode, &n);
  printf("status mode=%d filters=+%d prctl=%d\n", mode, n - base, err(prctl(PR_GET_SECCOMP)));
  // a fork's: the same filters
  c = fork();
  if (!c) _exit(syscall(SYS_getppid) < 0 && errno == 42 ? 0 : 1);
  printf("fork %s\n", ended(c));
  // an exec's: the same filters
  c = fork();
  if (!c) { execl("/proc/self/exe", argv[0], "exec", (char *)NULL); _exit(127); }
  printf("execve %s\n", ended(c));
  // TSYNC with a thread gone its own way: that thread's tid (or ESRCH with TSYNC_ESRCH), none synced
  go = 0;
  pthread_create(&th, NULL, own, NULL);
  usleep(50000);
  int tr = only(SYS_getsid, SECCOMP_RET_ERRNO | 3, SECCOMP_FILTER_FLAG_TSYNC);
  printf("tsync diverged tid=%d esrch=%d getsid=%d\n", tr > 0, only(SYS_getsid, SECCOMP_RET_ERRNO | 3, SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_TSYNC_ESRCH),
         err(syscall(SYS_getsid, 0)) >= 0);
  go = 1;
  pthread_join(th, NULL);
  // KILL_PROCESS and KILL_THREAD (a process of one thread: the process), and strict mode
  c = fork();
  if (!c) { only(SYS_getcwd, SECCOMP_RET_KILL_PROCESS, 0); syscall(SYS_getcwd, NULL, 0); _exit(0); }
  printf("kill-process %s\n", ended(c));
  c = fork();
  if (!c) { only(SYS_getcwd, SECCOMP_RET_KILL_THREAD, 0); syscall(SYS_getcwd, NULL, 0); _exit(0); }
  printf("kill-thread %s\n", ended(c));
  c = fork();
  if (!c) {  // KILL_THREAD in one of two threads: that thread alone
    only(SYS_getcwd, SECCOMP_RET_KILL_THREAD, 0);
    pthread_t k;
    pthread_create(&k, NULL, killed, NULL);
    // (no join: musl's waits for what the thread itself sets as it returns, which a killed one never does)
    int threads = 0;
    for (int i = 0; i < 100 && threads != 1; i++) {
      usleep(20000);
      char l[256];
      FILE *f = fopen("/proc/self/status", "r");
      while (f && fgets(l, sizeof l, f)) sscanf(l, "Threads:\t%d", &threads);
      if (f) fclose(f);
    }
    _exit(threads == 1 ? 5 : 6);
  }
  printf("kill-thread-of-two %s\n", ended(c));
  c = fork();
  if (!c) {  // a TRAP's SIGSYS blocked: the default, the process ended
    only(SYS_getcwd, SECCOMP_RET_TRAP, 0);
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGSYS);
    sigprocmask(SIG_BLOCK, &m, NULL);
    syscall(SYS_getcwd, NULL, 0);
    _exit(0);
  }
  printf("trap-blocked %s\n", ended(c));
  return 0;
}

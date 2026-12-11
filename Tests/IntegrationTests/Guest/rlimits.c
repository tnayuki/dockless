// rlimits: resource limits and memory locking, as a container's process has them.
//   rlimits        the limits a container starts with (/proc/self/limits too); setrlimit and prlimit64 as Linux
//                  checks them (soft above hard, hard above fs.nr_open's, a hard one raised without
//                  CAP_SYS_RESOURCE, another uid's process); a fork's and an exec's; RLIMIT_NOFILE as the
//                  descriptors meet it (dup2, F_DUPFD, EMFILE); the mlock family and VmLck in
//                  /proc/self/status, as root and as another uid
//   rlimits exec   (run by the cases: its limits after the exec)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static long e(long r) { return r < 0 ? -errno : r; }
static const char *num(unsigned long long v) {
  static char b[4][32];
  static int k;
  k = (k + 1) % 4;
  if (v == RLIM_INFINITY) return "inf";
  snprintf(b[k], sizeof b[k], "%llu", v);
  return b[k];
}
static long vmlck(void) {
  char l[256];
  long kb = -1;
  FILE *f = fopen("/proc/self/status", "r");
  while (f && fgets(l, sizeof l, f)) sscanf(l, "VmLck: %ld kB", &kb);
  if (f) fclose(f);
  return kb;
}
// after mlockall(MCL_FUTURE), new memory locked as it comes: past RLIMIT_MEMLOCK (8 MB) mmap, mremap and shmat
// are EAGAIN and brk stays where it was (CAP_IPC_LOCK: no limit); MAP_LOCKED's the same without mlockall; an
// unlocked area grown stays unlocked, one locked in part is two areas, not one to grow (EFAULT)
static long mapped(void *p) { return p == MAP_FAILED ? -errno : 0; }
static void future(const char *who) {
  const size_t M = 1 << 20;
  char *u = mmap(NULL, M, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);  // (before: not locked)
  long all = e(mlockall(MCL_FUTURE));
  long l0 = vmlck();
  u = mremap(u, M, 2 * M, MREMAP_MAYMOVE);  // (grown: not locked either, as the area it grew from)
  long ul = vmlck() - l0;
  munmap(u, 2 * M);
  char *a = mmap(NULL, 4 * M, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  long ma = mapped(a);
  char *b = mmap(NULL, 6 * M, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  long mb = mapped(b);
  if (b != MAP_FAILED) munmap(b, 6 * M);
  char *c = mremap(a, 4 * M, 6 * M, MREMAP_MAYMOVE);
  long rc = mapped(c);
  if (c == MAP_FAILED) c = a;
  char *d = mremap(c, 6 * M, 12 * M, MREMAP_MAYMOVE);
  long rd = mapped(d);
  size_t clen = d == MAP_FAILED ? (rc ? 4 : 6) * M : 12 * M;
  if (d != MAP_FAILED) c = d;
  long cur = syscall(SYS_brk, 0);
  long big = syscall(SYS_brk, cur + 4 * M) != cur;
  syscall(SYS_brk, cur);
  long small = syscall(SYS_brk, cur + 65536) != cur;
  syscall(SYS_brk, cur);
  int id = shmget(IPC_PRIVATE, 4 * M, IPC_CREAT | 0600);
  void *s = shmat(id, NULL, 0);
  long sa = mapped(s);
  if (s != MAP_FAILED) shmdt(s);
  shmctl(id, IPC_RMID, NULL);
  long ua = e(munlockall());
  munmap(c, clen);
  char *l = mmap(NULL, 16 * M, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0);
  long ml = mapped(l);
  if (l != MAP_FAILED) munmap(l, 16 * M);
  char *k = mmap(NULL, M, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0);
  long mk = mapped(k);
  long lk = vmlck();
  if (k != MAP_FAILED) munmap(k, M);
  char *x = mmap(NULL, M, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  mlock(x, 65536);
  long part = mapped(mremap(x, M, 2 * M, MREMAP_MAYMOVE));  // (locked in part: two areas, EFAULT)
  munmap(x, M);
  printf("%s future=%ld unlocked-grown=%ld mmap-4M=%ld mmap-6M=%ld mremap-6M=%ld mremap-12M=%ld brk-4M=%ld brk-64k=%ld shmat-4M=%ld munlockall=%ld "
         "MAP_LOCKED-16M=%ld MAP_LOCKED-1M=%ld vmlck=%ld mremap-part-locked=%ld\n", who, all, ul, ma, mb, rc, rd, big, small, sa, ua, ml, mk, lk, part);
}
static void mlocks(const char *who) {
  char *p = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  long a = e(mlock(p + 100, 65536 - 100));  // (from the page p + 100 is in: 64 kB)
  long la = vmlck();
  long again = e(mlock(p, 4096));  // (locked already: counted once)
  long lg = vmlck();
  long b = e(munlock(p, 65536));
  long lb = vmlck();
  long c = e(syscall(SYS_mlock2, p, 4096, 1));  // MLOCK_ONFAULT
  long lc = vmlck();
  long d = e(syscall(SYS_mlock2, p, 4096, 8));  // no such flag
  munlock(p, 4096);
  printf("%s mlock=%ld vmlck=%ld again=%ld vmlck=%ld munlock=%ld vmlck=%ld mlock2=%ld vmlck=%ld bad=%ld\n", who, a, la, again, lg, b, lb, c, lc, d);
  long z = e(mlock(p, 0));
  long nowhere = e(mlock((void *)0x1000, 4096));
  long un = e(munlock((void *)0x1000, 4096));
  char *q = mmap(NULL, 16 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  long big = e(mlock(q, 16 << 20));  // (above Docker's RLIMIT_MEMLOCK, 8 MB: CAP_IPC_LOCK's)
  long allbig = e(mlockall(MCL_CURRENT));  // (16 MB mapped: the same)
  long lbig = vmlck();
  munmap(q, 16 << 20);
  printf("%s len0=%ld nowhere=%ld munlock-nowhere=%ld 16M=%ld mlockall-16M=%ld vmlck=%ld\n", who, z, nowhere, un, big, allbig, lbig);
  long all = e(mlockall(MCL_CURRENT | MCL_FUTURE));
  long lall = vmlck() >= 1024;  // (everything mapped: at least the 1 MB)
  char *n = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  long lnew = vmlck();
  munmap(n, 1 << 20);
  long lgone = vmlck();
  long kid = -1;
  int pp[2];
  pipe(pp);
  pid_t c2 = fork();
  if (!c2) { long v = vmlck(); write(pp[1], &v, sizeof v); _exit(0); }
  read(pp[0], &kid, sizeof kid);
  waitpid(c2, NULL, 0);
  close(pp[0]);
  close(pp[1]);
  long none = e(mlockall(0));
  long onfault = e(mlockall(MCL_ONFAULT));
  long ua = e(munlockall());
  long lua = vmlck();
  printf("%s mlockall=%ld all=%ld future-1M=%ld fork=%ld 0=%ld onfault=%ld munlockall=%ld vmlck=%ld\n", who, all, lall, lnew - lgone, kid, none, onfault, ua, lua);
  munmap(p, 1 << 20);
  future(who);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  struct rlimit r;
  if (argc > 1) {
    getrlimit(RLIMIT_NOFILE, &r);
    printf("after exec nofile %s %s\n", num(r.rlim_cur), num(r.rlim_max));
    return 0;
  }
  static const char *names[] = {"cpu", "fsize", "data", "stack", "core", "rss", "nproc", "nofile", "memlock", "as", "locks", "sigpending", "msgqueue", "nice", "rtprio", "rttime"};
  for (int k = 0; k < 16; k++) {
    getrlimit(k, &r);
    printf("%s %s %s\n", names[k], k == RLIMIT_SIGPENDING ? "-" : num(r.rlim_cur), k == RLIMIT_SIGPENDING ? "-" : num(r.rlim_max));  // (sigpending: the host's memory's)
  }
  printf("bad resource=%ld\n", e(getrlimit(16, &r)));
  char l[256];
  FILE *f = fopen("/proc/self/limits", "r");
  while (f && fgets(l, sizeof l, f)) if (!strncmp(l, "Limit ", 6) || strstr(l, "open files") || strstr(l, "locked memory") || strstr(l, "stack") || strstr(l, "nice")) fputs(l, stdout);
  if (f) fclose(f);
  getrlimit(RLIMIT_NOFILE, &r);
  struct rlimit hard = r;
  long s1 = e(setrlimit(RLIMIT_NOFILE, &(struct rlimit){4096, hard.rlim_max}));
  getrlimit(RLIMIT_NOFILE, &r);
  printf("nofile soft=4096 %ld now %s %s\n", s1, num(r.rlim_cur), num(r.rlim_max));
  long s2 = e(setrlimit(RLIMIT_NOFILE, &(struct rlimit){8192, 4096}));
  long s3 = e(setrlimit(RLIMIT_NOFILE, &(struct rlimit){2048, 2048 * 1024}));
  long s4 = e(setrlimit(RLIMIT_NOFILE, &(struct rlimit){2048 * 1024, RLIM_INFINITY}));
  printf("nofile cross=%ld over-nr-open=%ld inf=%ld\n", s2, s3, s4);
  struct rlimit old = {7, 7};
  long p1 = e(prlimit(0, RLIMIT_NOFILE, &(struct rlimit){4000, hard.rlim_max}, &old));
  getrlimit(RLIMIT_NOFILE, &r);
  long p2 = e(prlimit(-1, RLIMIT_NOFILE, NULL, &old));
  long p3 = e(prlimit(getpid(), 99, NULL, &old));
  printf("prlimit %ld old %s now %s negative=%ld bad=%ld\n", p1, num(old.rlim_cur), num(r.rlim_cur), p2, p3);
  pid_t c = fork();
  if (!c) {
    getrlimit(RLIMIT_NOFILE, &r);
    printf("fork nofile %s\n", num(r.rlim_cur));
    execl("/proc/self/exe", "rlimits", "exec", (char *)NULL);
    _exit(127);
  }
  waitpid(c, NULL, 0);
  // descriptors at the limit: dup2 to it EBADF, F_DUPFD from it EINVAL, one below taken; a small limit: EMFILE
  long d1 = e(dup2(0, 3999)), d2 = e(dup2(0, 4000)), d3 = e(fcntl(0, F_DUPFD, 4000)), d4 = e(fcntl(0, F_DUPFD, 3990));
  printf("dup2 3999=%ld 4000=%ld F_DUPFD 4000=%ld 3990=%ld\n", d1, d2, d3, d4);
  close(3999);
  close(3990);
  c = fork();
  if (!c) {
    setrlimit(RLIMIT_NOFILE, &(struct rlimit){8, hard.rlim_max});
    int n = 0, fd;
    while ((fd = open("/dev/null", O_RDONLY)) >= 0) n++;
    printf("soft 8: opened %d, then %ld\n", n, (long)-errno);
    // the hard one lowered, then raised again: CAP_SYS_RESOURCE's
    long down = e(setrlimit(RLIMIT_NOFILE, &(struct rlimit){8, 2048}));
    long up = e(setrlimit(RLIMIT_NOFILE, &(struct rlimit){8, 4096}));
    getrlimit(RLIMIT_NOFILE, &r);
    printf("hard down=%ld up=%ld now %s %s\n", down, up, num(r.rlim_cur), num(r.rlim_max));
    _exit(0);
  }
  waitpid(c, NULL, 0);
  setrlimit(RLIMIT_NOFILE, &hard);
  mlocks("root");
  pid_t parent = getpid();
  c = fork();
  if (!c) {
    long same = e(prlimit(parent, RLIMIT_NOFILE, NULL, &old));
    if (setresuid(1000, 1000, 1000)) _exit(9);
    long other = e(prlimit(parent, RLIMIT_NOFILE, NULL, &old));
    long keep = e(setrlimit(RLIMIT_NOFILE, &hard));  // (the same again: allowed)
    long down = e(setrlimit(RLIMIT_NOFILE, &(struct rlimit){hard.rlim_cur, hard.rlim_max - 1}));
    long up = e(setrlimit(RLIMIT_NOFILE, &hard));
    printf("user prlimit parent: as root=%ld as 1000=%ld; same=%ld hard-down=%ld hard-up=%ld\n", same, other, keep, down, up);
    mlocks("user");
    _exit(0);
  }
  waitpid(c, NULL, 0);
  return 0;
}

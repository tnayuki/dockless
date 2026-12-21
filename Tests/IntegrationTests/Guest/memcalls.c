// memory calls' arguments as Linux checks them: madvise's advice and areas (locked, file, shared, holes),
// mmap's type and the file's access, mprotect's PROT_WRITE of a file not open for writing, msync's flags,
// locked areas and holes; prctl's unused arguments; MADV_WIPEONFORK's zeroed child; sched_setaffinity of another
// user's process
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  if (r == 0 || (r > 0 && r != -1)) return "ok";
  return errno == EINVAL ? "EINVAL" : errno == EACCES ? "EACCES" : errno == ENOMEM ? "ENOMEM" : errno == EBUSY ? "EBUSY"
       : errno == EOPNOTSUPP ? "EOPNOTSUPP" : errno == EPERM ? "EPERM" : "?";
}
#define P(x) do { long r_ = (x); printf(" %s", e(r_)); } while (0)
#define M(x) do { void *p_ = (x); printf(" %s", p_ == MAP_FAILED ? e(-1) : "ok"); } while (0)

int main(void) {
  long pg = getpagesize();
  int fd = open("/tmp/memfile", O_RDWR | O_CREAT | O_TRUNC, 0600);
  ftruncate(fd, 4 * pg);
  char *sh = mmap(NULL, 4 * pg, PROT_READ, MAP_SHARED, fd, 0);
  char *pf = mmap(NULL, 4 * pg, PROT_READ, MAP_PRIVATE, fd, 0);
  char *an = mmap(NULL, 4 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  char *sa = mmap(NULL, 4 * pg, PROT_READ, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  mlock(sh, pg);
  printf("madvise");
  P(madvise(sh + 100, pg, MADV_NORMAL)); P(madvise(sh, pg, 1212)); P(madvise(sh, pg, MADV_DONTNEED));
  P(madvise(sh, pg, MADV_REMOVE)); P(madvise(an, pg, MADV_REMOVE)); P(madvise(pf, pg, MADV_FREE));
  P(madvise(sa, pg, MADV_WIPEONFORK)); P(madvise(an, pg, MADV_MERGEABLE));
  munmap(an + pg, pg);
  P(madvise(an, 3 * pg, MADV_NORMAL)); P(madvise(an, pg, MADV_WIPEONFORK)); P(madvise(an, pg, MADV_DONTNEED));
  int wo = open("/tmp/memfile", O_WRONLY), ro = open("/tmp/memfile", O_RDONLY);
  printf("\nmmap");
  M(mmap(NULL, pg, PROT_READ, MAP_PRIVATE, wo, 0)); M(mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, ro, 0));
  M(mmap(NULL, pg, PROT_READ, 0, fd, 0)); M(mmap(NULL, pg, PROT_READ, MAP_SHARED_VALIDATE | (1 << 10), fd, 0));
  M(mmap(NULL, pg, PROT_READ, MAP_SHARED | MAP_ANONYMOUS | 4, -1, 0));
  char *v = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED_VALIDATE, fd, 0);
  M(v);
  v[0] = 'x';
  char *r = mmap(NULL, pg, PROT_READ, MAP_SHARED, ro, 0);
  char *rp = mmap(NULL, pg, PROT_READ, MAP_PRIVATE, ro, 0);
  printf(" mprotect");
  P(mprotect(r, pg, PROT_READ | PROT_WRITE)); P(mprotect(rp, pg, PROT_READ | PROT_WRITE));
  printf("\nmsync");
  P(msync(sh, pg, MS_INVALIDATE)); P(msync(sh, pg, MS_ASYNC | MS_SYNC)); P(msync(sh, pg, 8));
  P(msync(sh + 1, pg, MS_SYNC)); P(msync(an, 3 * pg, MS_SYNC)); P(msync(v, pg, MS_SYNC));
  printf("\nprctl");
  P(prctl(PR_GET_NO_NEW_PRIVS, 1, 0, 0, 0)); P(prctl(PR_GET_SPECULATION_CTRL, 0, 99, 0, 0));
  printf("\nwipe");
  fflush(stdout);
  char *w = mmap(NULL, 3 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  memset(w, 1, 3 * pg);
  madvise(w + pg, pg, MADV_WIPEONFORK);  // (the middle page: zero in a child, and in its child)
  if (!fork()) {
    printf(" %d %d %d", w[0], w[pg], w[2 * pg]);
    w[pg] = 2;
    fflush(stdout);
    if (!fork()) { printf(" %d", w[pg]); fflush(stdout); _exit(0); }
    wait(NULL);
    _exit(0);
  }
  wait(NULL);
  madvise(w + pg, pg, MADV_KEEPONFORK);
  if (!fork()) { printf(" keep %d\n", w[pg]); fflush(stdout); _exit(0); }
  wait(NULL);
  pid_t c = fork();
  if (!c) { pause(); _exit(0); }
  pid_t d = fork();
  if (!d) {
    cpu_set_t s;
    sched_getaffinity(0, sizeof s, &s);
    seteuid(65534);
    printf("affinity");
    P(sched_setaffinity(c, sizeof s, &s)); P(sched_setaffinity(0, sizeof s, &s));
    P(syscall(SYS_sched_getaffinity, 0, sizeof(long), &s));  // (a long's size: i386's 4 bytes)
    printf(" clone");
    P(syscall(SYS_clone, 0x20000000 | SIGCHLD, 0, 0, 0, 0));  // CLONE_NEWPID without CAP_SYS_ADMIN
    printf("\n");
    fflush(stdout);
    _exit(0);
  }
  waitpid(d, NULL, 0);
  kill(c, SIGKILL);
  waitpid(c, NULL, 0);
  return 0;
}

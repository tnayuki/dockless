// Calls LTP found to differ from Linux's, a line each: splice with an epoll instance or a directory, mlockall within
// the default limit, MAP_32BIT (x86-64's), CPU time in /proc/self/stat, what a unix stream holds unread, a nameless
// file's mode through linkat, setgroups with a full list nowhere
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *e(long r) {
  static char b[4][16];
  static int k;
  k = (k + 1) % 4;
  if (r >= 0) snprintf(b[k], sizeof b[k], "%ld", r);
  else return errno == EINVAL ? "EINVAL" : errno == EBADF ? "EBADF" : errno == EFAULT ? "EFAULT" : errno == ENOMEM ? "ENOMEM" : strerror(errno);
  return b[k];
}
static long locked(void) {
  char line[256];
  long kb = -1;
  FILE *f = fopen("/proc/self/status", "r");
  while (f && fgets(line, sizeof line, f)) sscanf(line, "VmLck: %ld", &kb);
  if (f) fclose(f);
  return kb;
}
static void ticks(unsigned long *t) {
  FILE *f = fopen("/proc/self/stat", "r");
  if (!f || fscanf(f, "%*d %*s %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu %lu %lu", t, t + 1, t + 2, t + 3) != 4) t[0] = 999;
  if (f) fclose(f);
}
static void spin(double s) {
  struct timespec t;
  do clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t); while ((double)t.tv_sec + (double)t.tv_nsec / 1e9 < s);
}

int main(void) {
  int p[2], ep = epoll_create1(0), dir = open("/", O_RDONLY | O_DIRECTORY), zero = open("/dev/zero", O_RDONLY);
  char c = 'x';
  struct iovec v = {&c, 1};
  pipe(p);
  printf("splice zero-epoll %s dir-pipe %s dir-epoll %s vmsplice %s tee %s\n", e(splice(zero, NULL, ep, NULL, 1, 0)), e(splice(dir, NULL, p[1], NULL, 1, 0)),
         e(splice(dir, NULL, ep, NULL, 1, 0)), e(vmsplice(ep, &v, 1, 0)), e(tee(p[0], ep, 1, 0)));

  struct rlimit l = {8 << 20, 8 << 20};
  setrlimit(RLIMIT_MEMLOCK, &l);
  printf("mlockall %s", e(mlockall(MCL_CURRENT)));
  printf(" some %d", locked() > 0 && locked() < 8192);
  printf(" future %s", e(mlockall(MCL_CURRENT | MCL_FUTURE)));
  printf(" munlockall %s left %ld\n", e(munlockall()), locked());

#ifdef __x86_64__
  enum { MiB = 1 << 20 };
  int n = 0, low = 1;
  static void *at[64];
  for (; n < 64; n++) {
    at[n] = mmap(NULL, 32 * MiB, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (at[n] == MAP_FAILED) break;
    low &= (unsigned long)at[n] + 32 * MiB <= 0x80000000ul;
  }
  printf("32bit low %d ends %d %s", low, n >= 16 && n <= 32, n < 64 ? e(-1) : "never");
  printf(" other %d", mmap(NULL, 32 * MiB, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) != MAP_FAILED);
  for (int k = 0; k < n; k++) munmap(at[k], 32 * MiB);
  char *sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
  char *hint = mmap((void *)0x50000000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
  sh[0] = hint[0] = 1;
  printf(" shared %d hint %d", (unsigned long)sh < 0x80000000ul, hint == (char *)0x50000000);
  printf(" 2GiB %s\n", mmap(NULL, 2048ul * MiB, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0) == MAP_FAILED ? e(-1) : "mapped");
#endif

  unsigned long a[4], b[4];
  ticks(a);
  fflush(stdout);
  struct timespec c0, c1;
  if (!fork()) { spin(0.1); _exit(0); }
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0);
  wait(NULL);
  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1);  // (none of the child's)
  long mine = (c1.tv_sec - c0.tv_sec) * 1000 + (c1.tv_nsec - c0.tv_nsec) / 1000000;
  spin(0.1);
  ticks(b);
  printf("ticks %d %d children %d clock %d\n", a[0] + a[1] < 100, b[0] + b[1] >= 9 && b[0] + b[1] < 100, a[2] + a[3] == 0 && b[2] + b[3] >= 9, mine < 50);

  int sv[2];
  static char big[131072];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  fcntl(sv[0], F_SETFL, O_NONBLOCK);
  printf("unread %s", e(write(sv[0], big, sizeof big)));
  long got = 0, r;
  shutdown(sv[0], SHUT_WR);
  while ((r = read(sv[1], big, sizeof big)) > 0) got += r;
  printf(" read %ld\n", got);

  umask(022);
  mkdir("/t/small", 0700);
  chdir("/t/small");
  int fd = open(".", O_TMPFILE | O_RDWR, 07777);
  char path[64];
  struct stat st = {0};
  write(fd, "x", 1);
  snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
  printf("link %s", e(linkat(AT_FDCWD, path, AT_FDCWD, "file", AT_SYMLINK_FOLLOW)));
  lstat("file", &st);
  printf(" mode %o\n", st.st_mode & 07777);
  unlink("file");
  rmdir("/t/small");

#ifdef __i386__
  long full = syscall(81, 65536, (void *)16);  // (the 16-bit ids' setgroups)
  printf("groups16 %s\n", e(full));
#endif
  printf("groups %s\n", e(setgroups(65536, (void *)16)));
  return 0;
}

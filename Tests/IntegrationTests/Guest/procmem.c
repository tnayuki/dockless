// /proc/<pid>/mem and pagemap: another process's memory read and written, past its protection too but never into
// the file behind a private mapping; code changed so is run changed; who may; what is left after an exec
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) {
  static char b[4][24];
  static int k;
  k = (k + 1) % 4;
  if (r >= 0) snprintf(b[k], sizeof b[k], "%ld", r);
  else return errno == EIO ? "EIO" : errno == EACCES ? "EACCES" : errno == EINVAL ? "EINVAL" : errno == EBADF ? "EBADF" : errno == EFAULT ? "EFAULT" : strerror(errno);
  return b[k];
}
static off_t at(const void *p) { return (off_t)(uintptr_t)p; }
static uint64_t entry(int fd, const void *p) { uint64_t v = 0; pread(fd, &v, 8, at(p) / 4096 * 8); return v; }

int main(int argc, char **argv) {
  if (argc > 1) { sleep(20); return 0; }
  setvbuf(stdout, NULL, _IONBF, 0);
  alarm(40);
  static char here[64] = "here";
  char buf[64] = "", want[4096];
  int m = open("/proc/self/mem", O_RDWR), ro = open("/proc/self/mem", O_RDONLY);
  printf("self %s", e(pread(m, buf, 5, at(here))));
  printf(" %s write %s", buf, e(pwrite(m, "there", 6, at(here))));
  printf(" %s seek %d", here, lseek(m, at(here), SEEK_SET) == at(here));
  struct iovec v[2] = {{buf, 2}, {buf + 8, 3}};
  printf(" readv %s %.2s %.3s moved %d", e(readv(m, v, 2)), buf, buf + 8, (int)(lseek(m, 0, SEEK_CUR) - at(here)));
  printf(" rdonly %s null %s\n", e(pwrite(ro, "x", 1, at(here))), e(pread(m, buf, 1, 0)));

  int fd = open("/tmp/procmem", O_RDWR | O_CREAT | O_TRUNC, 0644);
  memset(want, 'f', sizeof want);
  write(fd, want, sizeof want);
  close(fd);
  fd = open("/tmp/procmem", O_RDONLY);
  char *file = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0), *shared = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
  printf("readonly %s", e(pwrite(m, "MEM", 3, at(file))));
  pread(fd, buf, 4, 0);
  printf(" %.4s file %.4s shared %s", file, buf, e(pwrite(m, "MEM", 3, at(shared))));
  char *none = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  strcpy(none, "hidden");
  mprotect(none, 4096, PROT_NONE);
  munmap(none + 4096, 4096);
  printf(" none %s %s", e(pread(m, buf, 7, at(none))), buf);
  char big[8192];
  printf(" cut %s hole %s\n", e(pread(m, big, 8192, at(none))), e(pread(m, big, 1, at(none + 4096))));

  // code: a function patched while it is not writable
#if defined(__aarch64__)
  uint32_t code[2] = {0x52800020, 0xd65f03c0}, two = 0x52800040;  // mov w0, #1; ret
#else
  uint8_t code[6] = {0xb8, 1, 0, 0, 0, 0xc3}, two[2] = {0xb8, 2};  // mov eax, 1; ret
#endif
  char *x = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  memcpy(x, code, sizeof code);
  mprotect(x, 4096, PROT_READ | PROT_EXEC);
  __builtin___clear_cache(x, x + 64);
  int (*f)(void) = (int (*)(void))(uintptr_t)x;
  int first = f() + f();
  pwrite(m, &two, sizeof two, at(x));
  printf("code %d %d\n", first, f());

  int pm = open("/proc/self/pagemap", O_RDONLY);
  char *lazy = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  lazy[0] = 1;
  printf("pagemap %d %d %d", (int)(entry(pm, lazy) >> 63), (int)(entry(pm, lazy + (1 << 19)) >> 63), (int)(entry(pm, file) >> 63));
  // a file's pages: none before the first touch; and a descriptor opened as a place only reads nothing
  int whole = open("/tmp/procmem.big", O_CREAT | O_TRUNC | O_RDWR, 0600), place = open("/proc/self/mem", O_PATH), map = open("/proc/self/pagemap", O_PATH);
  ftruncate(whole, 1 << 20);
  char *far = mmap(NULL, 1 << 20, PROT_READ, MAP_PRIVATE, whole, 0);
  printf(" file %d", (int)(entry(pm, far + (1 << 19)) >> 63));
  volatile char touched = far[1 << 19];
  (void)touched;
  printf(" %d", (int)(entry(pm, far + (1 << 19)) >> 63));
  unlink("/tmp/procmem.big");
  printf(" place %s", e(pread(place, buf, 8, at(here))));
  printf(" %s", e(pwrite(place, buf, 8, at(here))));
  printf(" %s", e(pread(map, buf, 8, 0)));
  printf(" odd %s %s end %s\n", e(pread(pm, buf, 7, 0)), e(pread(pm, buf, 8, 4)), e(pread(pm, buf, 8, (off_t)1 << 60)));

  // another process's; its exec leaves nothing behind the descriptor; one of another user's
  int go[2];
  pipe(go);
  here[0] = 0;
  pid_t pid = fork();
  if (!pid) {
    strcpy(here, "child");
    write(go[1], "x", 1);
    while (((volatile char *)here)[0] == 'c') usleep(1000);
    printf(" child sees %s", here);
    execl("/proc/self/exe", "procmem", "sleep", NULL);
    _exit(1);
  }
  read(go[0], buf, 1);
  char path[64];
  snprintf(path, sizeof path, "/proc/%d/mem", pid);
  int c = open(path, O_RDWR);
  printf("child %s", e(pread(c, buf, 6, at(here))));
  printf(" %s own %d", buf, here[0]);
  pwrite(c, "poked", 6, at(here));
  char cmd[64];
  snprintf(cmd, sizeof cmd, "/proc/%d/cmdline", pid);
  for (int i = 0; i < 5000; i++) {
    int q = open(cmd, O_RDONLY);
    int n = (int)read(q, buf, sizeof buf);
    close(q);
    if (n > 8 && !strcmp(buf + 8, "sleep")) break;
    usleep(1000);
  }
  printf(" after exec %s", e(pread(c, buf, 6, at(here))));
  pid_t o = fork();
  if (!o) {
    setgid(1000); setuid(1000);
    printf(" other %s", e(open(path, O_RDONLY)));
    printf(" self %s\n", open("/proc/self/mem", O_RDWR) >= 0 ? "ok" : e(-1));
    _exit(0);
  }
  waitpid(o, NULL, 0);
  kill(pid, SIGKILL);
  waitpid(pid, NULL, 0);
  unlink("/tmp/procmem");
  return 0;
}

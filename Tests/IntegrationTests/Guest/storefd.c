// a store's file by descriptor, after its last name goes or in another container
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

// O_PATH neither waits for the FIFO's peer nor acts as one, and can reopen the exact FIFO after unlink.
static int fifo_path(void) {
  const char *name = "/tmp/path-fifo";
  if (mkfifo(name, 0600)) return 10;
  int pin = open(name, O_PATH | O_CLOEXEC);
  struct stat s, again;
  if (pin < 0 || fstat(pin, &s) || !S_ISFIFO(s.st_mode)) return 11;
  if (open(name, O_WRONLY | O_NONBLOCK) >= 0 || errno != ENXIO) return 12;
  char ref[64];
  snprintf(ref, sizeof ref, "/proc/self/fd/%d", pin);
  if (unlink(name) || mkfifo(name, 0600)) return 13;
  int dup = open(ref, O_PATH);
  if (dup < 0 || fstat(dup, &again) || again.st_ino != s.st_ino || again.st_nlink != 0) return 14;
  if (open(ref, O_WRONLY | O_NONBLOCK) >= 0 || errno != ENXIO) return 15;
  int dir = open("/proc/self/fd", O_DIRECTORY | O_PATH);
  char number[32];
  snprintf(number, sizeof number, "%d", dup);
  int reader = openat(dir, number, O_RDONLY | O_NONBLOCK);
  int writer = open(ref, O_WRONLY | O_NONBLOCK);
  char byte;
  if (reader < 0 || writer < 0 || fstat(reader, &again) || again.st_ino != s.st_ino) return 16;
  if (write(writer, "x", 1) != 1 || read(reader, &byte, 1) != 1 || byte != 'x') return 17;
  if (open(name, O_WRONLY | O_NONBLOCK) >= 0 || errno != ENXIO) return 18;
  close(writer); close(reader); close(dir); close(dup); close(pin);
  return unlink(name) ? 19 : 0;
}

int main(int argc, char **argv) {
  int fd;
  if (argc > 1) fd = open(argv[1], O_RDONLY);
  else {
    int failure = fifo_path();
    if (failure) { fprintf(stderr, "FIFO path failed at %d\n", failure); return failure; }
    fd = open("/tmp/f", O_CREAT | O_WRONLY, 0644);
    if (fd < 0 || unlink("/tmp/f") || write(fd, "hello", 5) != 5) return 1;
  }
  struct stat s, a;
  struct statx x;
  if (fstat(fd, &s) || fstatat(fd, "", &a, AT_EMPTY_PATH) || statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &x)) return 2;
  if (a.st_size != s.st_size || a.st_ino != s.st_ino || x.stx_size != s.st_size || x.stx_ino != s.st_ino || x.stx_nlink != s.st_nlink) return 3;
  if (argc > 1) printf("%u:%u\n", s.st_uid, s.st_gid);
  else printf("%lld %u\n", (long long)s.st_size, (unsigned)s.st_nlink);
  return 0;
}

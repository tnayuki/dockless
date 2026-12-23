// fsync must not move the file offset. Look for data after a short gap,
// inside a hole, between two writes, and after another fd fills the hole.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
int main(void) {
  char path[] = "/tmp/seekholes.XXXXXX";
  int fd = mkstemp(path), other = open(path, O_RDWR);
  CHECK(fd >= 0 && other >= 0);
  CHECK(pwrite(fd, "a", 1, 4096) == 1 && !fsync(fd));
  CHECK(lseek(fd, 0, SEEK_DATA) == 4096);
  CHECK(lseek(fd, 0, SEEK_HOLE) == 0);
  CHECK(!ftruncate(fd, 0));
  CHECK(!ftruncate(fd, 65536));
  CHECK(write(fd, "x", 1) == 1);
  CHECK(pwrite(fd, "y", 1, 32768) == 1);
  CHECK(pwrite(fd, "z", 1, 65535) == 1);
  CHECK(!fsync(fd) && lseek(fd, 0, SEEK_CUR) == 1);
  CHECK(lseek(fd, 0, SEEK_HOLE) == 4096);
  CHECK(lseek(fd, 5000, SEEK_HOLE) == 5000);
  CHECK(lseek(fd, 32767, SEEK_DATA) == 32768);
  char c;
  CHECK(read(fd, &c, 1) == 1 && c == 'y');
  CHECK(lseek(fd, 32769, SEEK_HOLE) == 36864);
  CHECK(lseek(fd, 65535, SEEK_HOLE) == 65536);
  CHECK(lseek(fd, 65536, SEEK_DATA) == -1 && errno == ENXIO);
  CHECK(pwrite(other, "f", 1, 8192) == 1);
  CHECK(lseek(fd, 8192, SEEK_DATA) == 8192);
  CHECK(read(fd, &c, 1) == 1 && c == 'f');
  CHECK(!ftruncate(fd, 0) && !ftruncate(fd, 65536));
  CHECK(pwrite(fd, "a", 1, 0) == 1 && !fdatasync(fd));
  CHECK(lseek(fd, 4096, SEEK_HOLE) == 4096);
  CHECK(lseek(fd, 4096, SEEK_DATA) == -1 && errno == ENXIO);
  char *map = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  CHECK(map != MAP_FAILED);
  map[8192] = 'm';
  CHECK(lseek(fd, 8192, SEEK_DATA) == 8192);
  CHECK(read(fd, &c, 1) == 1 && c == 'm');
  map[32768] = 'n';
  CHECK(!fsync(fd) && lseek(fd, 32768, SEEK_DATA) == 32768);
  CHECK(!munmap(map, 65536));
  unlink(path);
  puts("sparse seek ok");
  return 0;
}

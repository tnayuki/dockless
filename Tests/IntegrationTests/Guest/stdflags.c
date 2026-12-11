// stdflags: the status flags (F_GETFL) of stdin, stdout and stderr, of /dev/null opened for reading and for
// writing, and of an image's file, directory and O_PATH descriptor, as Linux has them: O_LARGEFILE on what was
// opened by its path (O_PATH aside), not on a pipe
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  int r = open("/dev/null", O_RDONLY), w = open("/dev/null", O_WRONLY);
  int f = open("/etc/alpine-release", O_RDONLY), d = open("/etc", O_RDONLY | O_DIRECTORY), pa = open("/etc/alpine-release", O_PATH);
  printf("0=%#x 1=%#x 2=%#x null-r=%#x null-w=%#x\n", fcntl(0, F_GETFL), fcntl(1, F_GETFL), fcntl(2, F_GETFL), fcntl(r, F_GETFL), fcntl(w, F_GETFL));
  printf("file=%#x dir=%#x path=%#x\n", fcntl(f, F_GETFL), fcntl(d, F_GETFL), fcntl(pa, F_GETFL));
  return 0;
}

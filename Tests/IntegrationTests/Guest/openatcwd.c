// "cwd" opened relative to a descriptor of /proc/self: the working directory's place, and fchmod's errno there
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
  char link[64], at[4096];
  int proc = open("/proc/self", O_RDONLY | O_DIRECTORY), fd = openat(proc, "cwd", O_RDONLY | O_DIRECTORY);
  if (fd < 0) return 1;
  snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
  ssize_t n = readlink(link, at, sizeof at - 1);
  if (n < 0) return 2;
  at[n] = 0;
  printf("%s %d\n", at, fchmod(fd, 0755) ? errno : 0);
  return 0;
}

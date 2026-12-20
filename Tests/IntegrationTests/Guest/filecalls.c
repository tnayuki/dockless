// file calls as Linux's: pwrite on an O_APPEND file appends; fallocate's modes (KEEP_SIZE, PUNCH_HOLE,
// ZERO_RANGE) and refusals; fadvise's advice and a pipe; preadv2 and pwritev2 with a flag there is none of
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  switch (errno) {
    case EINVAL: return "EINVAL"; case EBADF: return "EBADF"; case EOPNOTSUPP: return "EOPNOTSUPP"; case ESPIPE: return "ESPIPE";
  }
  return "?";
}
static long size(int f) { struct stat st; fstat(f, &st); return (long)st.st_size; }

int main(void) {
  int f = open("/tmp/filecalls-a", O_RDWR | O_CREAT | O_TRUNC | O_APPEND, 0600);
  write(f, "aaaa", 4);
  pwrite(f, "bb", 2, 0);
  char b[16] = {0};
  pread(f, b, sizeof b - 1, 0);
  printf("append %s\n", b);
  int g = open("/tmp/filecalls-b", O_RDWR | O_CREAT | O_TRUNC, 0600);
  write(g, "xxxxxxxx", 8);
  printf("keep %s %ld", e(fallocate(g, FALLOC_FL_KEEP_SIZE, 0, 4096)), size(g));
  printf(" punch %s", e(fallocate(g, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 2, 2)));
  memset(b, 0, sizeof b);
  pread(g, b, 8, 0);
  printf(" %d%d%d%d", b[1] == 'x', b[2] == 0, b[3] == 0, b[4] == 'x');
  printf(" nokeep %s zero %s %ld", e(fallocate(g, FALLOC_FL_PUNCH_HOLE, 0, 1)), e(fallocate(g, 0x10, 6, 10)), size(g));
  int r = open("/tmp/filecalls-b", O_RDONLY);
  printf(" rdonly %s neg %s\n", e(fallocate(r, 0, 0, 1)), e(fallocate(g, 0, -1, 1)));
  int p[2];
  pipe(p);
  printf("fadvise %s %s %s", e(syscall(SYS_fadvise64, g, 0L, 0L, (long)POSIX_FADV_DONTNEED)), e(syscall(SYS_fadvise64, g, 0L, 0L, 99L)),
         e(syscall(SYS_fadvise64, p[0], 0L, 0L, 0L)));
  struct iovec v = {b, 1};
  printf(" preadv2 %s pwritev2 %s\n", e(syscall(SYS_preadv2, g, &v, 1, 0L, 0L, 0x10000)), e(syscall(SYS_pwritev2, g, &v, 1, 0L, 0L, 0x10000)));
  return 0;
}

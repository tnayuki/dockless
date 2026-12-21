// memfd seals, as Linux's: added and read on any descriptor of the file (dup'ed, reopened), refused without
// MFD_ALLOW_SEALING or after F_SEAL_SEAL, and what each refuses (EPERM) of writes, truncations, allocations,
// opens with O_TRUNC and shared writable mappings; F_SEAL_WRITE refused while one exists (EBUSY)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define E(call) ((call) < 0 ? strerror(errno) : "ok")

static int reopen(int fd, int flags) {
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
  return open(p, flags, 0600);
}

int main(void) {
  int fd = memfd_create("s", MFD_ALLOW_SEALING), plain = memfd_create("p", 0);
  ftruncate(fd, 8192);
  int file = open("/tmp/memseals-file", O_CREAT | O_RDWR, 0600);
  printf("get %d %d %s\n", fcntl(fd, F_GET_SEALS), fcntl(plain, F_GET_SEALS), E(fcntl(file, F_GET_SEALS)));
  printf("plain %s\n", E(fcntl(plain, F_ADD_SEALS, F_SEAL_WRITE)));
  // F_SEAL_WRITE refused while a shared writable mapping exists; a private one does not count
  void *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  const char *busy = E(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE));
  munmap(m, 8192);
  m = mmap(NULL, 8192, PROT_READ, MAP_PRIVATE, fd, 0);
  printf("busy %s %s\n", busy, E(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE)));
  munmap(m, 8192);
  // what F_SEAL_WRITE refuses: writes, shared writable mappings (and one made so later), a hole punched;
  // a private writable mapping and a resize it lets be
  const char *w = E(write(fd, "x", 1));
  void *sw = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  int swe = errno;
  void *sr = mmap(NULL, 8192, PROT_READ, MAP_SHARED, fd, 0);
  const char *mp = E(mprotect(sr, 8192, PROT_READ | PROT_WRITE));
  void *pw = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  printf("write %s %s %s %d %s %s\n", w, sw == MAP_FAILED ? strerror(swe) : "mapped", mp, pw != MAP_FAILED,
         E(fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4096)), E(ftruncate(fd, 4096)));
  // shrink and grow: on another descriptor of it (seals the file's); O_TRUNC refused, the file kept
  int fd2 = reopen(fd, O_RDWR);
  const char *s1 = E(fcntl(fd2, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW));
  const char *t1 = E(ftruncate(fd, 2048)), *t2 = E(ftruncate(fd, 8192)), *t3 = E(ftruncate(fd, 4096));
  int tr = reopen(fd, O_RDWR | O_TRUNC);
  printf("resize %s %d %s %s %s %s %ld\n", s1, fcntl(fd, F_GET_SEALS), t1, t2, t3, tr < 0 ? strerror(errno) : "opened",
         (long)lseek(fd, 0, SEEK_END));
  // grow by a write past the end, and sealing ended by F_SEAL_SEAL; a read-only descriptor adds none
  int g = memfd_create("g", MFD_ALLOW_SEALING);
  ftruncate(g, 4096);
  fcntl(g, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SEAL);
  char buf[8192] = {0};
  int ro = reopen(g, O_RDONLY);
  printf("grow %ld %s %s %s %s\n", (long)pwrite(g, buf, 4096, 0), E(pwrite(g, buf, 8192, 0)), E(fcntl(g, F_ADD_SEALS, F_SEAL_SHRINK)),
         E(fcntl(g, F_ADD_SEALS, 0)), E(fcntl(ro, F_ADD_SEALS, 0)));
  // O_TRUNC by its /proc link where the seals let it: no seals but another's, F_SEAL_GROW, F_SEAL_WRITE's
  printf("trunc");
  for (int k = 0; k < 3; k++) {
    int c = memfd_create("c", MFD_ALLOW_SEALING);
    ftruncate(c, 4096);
    if (k) fcntl(c, F_ADD_SEALS, k == 1 ? F_SEAL_GROW : F_SEAL_WRITE);
    int cr = reopen(c, O_RDWR | O_CREAT | O_TRUNC);
    struct stat st;
    fstat(c, &st);
    printf(" %d %ld", cr >= 0, (long)st.st_size);
  }
  printf("\n");
  return 0;
}

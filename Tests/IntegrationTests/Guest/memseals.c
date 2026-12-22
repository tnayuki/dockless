// memfd seals, as Linux's: added and read on any descriptor of the file (dup'ed, reopened), refused without
// MFD_ALLOW_SEALING or after F_SEAL_SEAL, and what each refuses (EPERM) of writes, truncations, allocations,
// opens with O_TRUNC and shared writable mappings; F_SEAL_WRITE refused while one exists (EBUSY)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/aio_abi.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 8
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x10
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x20
#endif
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
  // F_SEAL_SHRINK holds against O_RDONLY | O_TRUNC; F_SEAL_GROW against an appending pwrite and what moves bytes
  // between files, a pipe's left in it; F_SEAL_WRITE against native AIO
  {
    int c = memfd_create("c", MFD_ALLOW_SEALING), src = open("/tmp/memseals-file", O_RDWR), p[2];
    write(c, "hello", 5);
    write(src, "0123456789", 10);
    lseek(src, 0, SEEK_SET);
    fcntl(c, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW);
    struct stat st;
    printf("again %s", E(reopen(c, O_RDONLY | O_TRUNC)));
    int ap = reopen(c, O_RDWR | O_APPEND);
    printf(", %s", E(pwrite(ap, "hi", 2, 0)));
    printf(", %s", E(sendfile(c, src, NULL, 2)));
    loff_t at = 4;
    printf(", %s", E(copy_file_range(src, NULL, c, &at, 2, 0)));
    pipe(p);
    write(p[1], "xy", 2);
    at = 4;
    printf(", %s", E(splice(p[0], NULL, c, &at, 2, 0)));
    // (a pipe with nothing in it: that first, then the seals)
    int q[2];
    pipe2(q, O_NONBLOCK);
    at = 5;
    printf(", %s", E(splice(q[0], NULL, c, &at, 2, 0)));
    close(q[1]);
    printf(", %s", E(splice(q[0], NULL, c, &at, 2, 0)));
    // (an end past the largest offset, the pipe's bytes left; /dev/zero, which has no end)
    at = INT64_MAX;
    printf(", %s", E(splice(p[0], NULL, c, &at, 2, 0)));
    lseek(c, 0, SEEK_END);
    printf(", %s", E(sendfile(c, open("/dev/zero", O_RDONLY), NULL, 3)));
    int left = 0;
    ioctl(p[0], FIONREAD, &left);
    at = 3;
    long fits = copy_file_range(src, NULL, c, &at, 2, 0);
    fstat(c, &st);
    printf(" %d %ld %ld", left, fits, (long)st.st_size);
    fcntl(c, F_ADD_SEALS, F_SEAL_WRITE);
    aio_context_t ctx = 0;
    char x = 'x';
    struct iocb cb = {.aio_lio_opcode = IOCB_CMD_PWRITE, .aio_fildes = (unsigned)c, .aio_buf = (uintptr_t)&x, .aio_nbytes = 1}, *cbs[1] = {&cb};
    struct io_event ev = {0};
    syscall(SYS_io_setup, 1, &ctx);
    syscall(SYS_io_submit, ctx, 1, cbs);
    syscall(SYS_io_getevents, ctx, 1, 1, &ev, NULL);
    printf(" aio %lld\n", (long long)ev.res);
  }
  // F_SEAL_EXEC: the execute bits as they are (added to an executable one, it takes the writing ones too); more
  // sealed ones than a table has at first
  {
    int c = memfd_create("e", MFD_NOEXEC_SEAL), d = memfd_create("x", MFD_ALLOW_SEALING);
    printf("exec %d %s %s", fcntl(c, F_GET_SEALS), E(fchmod(c, 0700)), E(fchmod(c, 0600)));
    fchmod(d, 0700);
    fcntl(d, F_ADD_SEALS, F_SEAL_EXEC);
    int ok = 0;
    for (int k = 0; k < 300; k++) ok += !fcntl(memfd_create("m", MFD_ALLOW_SEALING), F_ADD_SEALS, F_SEAL_SEAL);
    printf(" %x many %d", fcntl(d, F_GET_SEALS), ok);
    struct stat st, sx;
    int x = memfd_create("y", MFD_EXEC | MFD_ALLOW_SEALING);
    fstat(memfd_create("n", MFD_NOEXEC_SEAL), &st);
    fstat(x, &sx);
    fcntl(x, F_ADD_SEALS, F_SEAL_EXEC);
    printf(" made %o %o %x %s\n", (unsigned)st.st_mode & 07777, (unsigned)sx.st_mode & 07777, fcntl(x, F_GET_SEALS), E(write(x, "x", 1)));
  }
  return 0;
}

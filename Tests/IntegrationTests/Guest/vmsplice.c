// vmsplice: user memory into a pipe (as much as has room), a pipe into user memory, a full pipe with
// SPLICE_F_NONBLOCK, and Linux's errors
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EBADF ? "EBADF" : errno == EINVAL ? "EINVAL" : errno == EAGAIN ? "EAGAIN" : "?";
}

int main(void) {
  int p[2];
  pipe(p);
  char a[] = "hello ", b[] = "world", got[32] = {0};
  struct iovec in[2] = {{a, 6}, {b, 5}};
  long w = vmsplice(p[1], in, 2, 0);
  long r = read(p[0], got, sizeof got);
  printf("to pipe %ld read %ld %s\n", w, r, got);

  char back1[4] = {0}, back2[8] = {0};
  write(p[1], "abcdefg", 7);
  struct iovec out[2] = {{back1, 3}, {back2, 4}};
  r = vmsplice(p[0], out, 2, 0);
  printf("to memory %ld %s %s\n", r, back1, back2);

  static char big[65536 + 4096];
  struct iovec all = {big, sizeof big};
  w = vmsplice(p[1], &all, 1, 0);
  printf("fill %ld full %s\n", w, e(vmsplice(p[1], &all, 1, SPLICE_F_NONBLOCK)));

  int f = open("/tmp/vmsplice-file", O_RDWR | O_CREAT | O_TRUNC, 0600);
  static struct iovec many[1025];
  for (int k = 0; k < 1025; k++) many[k] = (struct iovec){a, 1};
  printf("badfd %s file %s many %s flags %s\n", e(vmsplice(-1, in, 1, 0)), e(vmsplice(f, in, 1, 0)), e(vmsplice(p[1], many, 1025, 0)),
         e(vmsplice(p[1], in, 1, 0x10)));
  return 0;
}

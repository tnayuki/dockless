// recvmmsg and sendmmsg on a datagram socket pair: what is queued comes in one call, MSG_WAITFORONE stops at
// what is there, a timeout's remainder is written back, bad arguments fail as Linux fails them
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

int main(void) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)) return perror("socketpair"), 1;
  char out[3][8] = {"one", "two", "three"}, in[4][8];
  struct iovec oi[3], ii[4];
  struct mmsghdr om[3], im[4];
  memset(om, 0, sizeof om);
  memset(im, 0, sizeof im);
  for (int k = 0; k < 3; k++) { oi[k] = (struct iovec){out[k], strlen(out[k])}; om[k].msg_hdr.msg_iov = &oi[k]; om[k].msg_hdr.msg_iovlen = 1; }
  for (int k = 0; k < 4; k++) { ii[k] = (struct iovec){in[k], sizeof in[k]}; im[k].msg_hdr.msg_iov = &ii[k]; im[k].msg_hdr.msg_iovlen = 1; }
  int s = sendmmsg(sv[0], om, 3, 0);
  int r = recvmmsg(sv[1], im, 4, MSG_WAITFORONE, NULL);
  printf("sent %d got %d:", s, r);
  for (int k = 0; k < r; k++) printf(" %.*s(%u)", (int)im[k].msg_len, in[k], im[k].msg_len);
  printf("\n");
  sendmmsg(sv[0], om, 2, 0);
  struct timespec t = {5, 0};
  r = recvmmsg(sv[1], im, 2, 0, &t);
  printf("timeout got %d left %s\n", r, t.tv_sec <= 5 && (t.tv_sec > 0 || t.tv_nsec > 0) ? "some" : "none");
  r = recvmmsg(sv[1], im, 1, MSG_DONTWAIT, NULL);
  printf("empty %d %s\n", r, r < 0 && errno == EAGAIN ? "EAGAIN" : "?");
  t = (struct timespec){0, 1000000000};
  r = recvmmsg(sv[1], im, 1, 0, &t);
  printf("badtime %d %s\n", r, r < 0 && errno == EINVAL ? "EINVAL" : "?");
  r = recvmmsg(0, im, 1, MSG_DONTWAIT, NULL);
  printf("notsock %d %s\n", r, r < 0 && errno == ENOTSOCK ? "ENOTSOCK" : "?");
  return 0;
}

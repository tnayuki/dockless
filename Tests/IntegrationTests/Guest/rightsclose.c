// Sockets sent with SCM_RIGHTS and closed by the sender before the receiver takes them, while another process
// closes unix sockets with descriptors in them (Darwin then shuts down sockets only a message holds): each still
// reads what its peer sent. Then the end of one: its peer reads the end as soon as the receiver closes it, or the
// message goes unread. A line each.
// rightsclose send PATH, rightsclose take PATH: the first alone, between containers sharing PATH's directory.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("line %d: %s (errno %d)\n", __LINE__, #x, errno); exit(1); } } while (0)
static void give(int over, int fd, const struct sockaddr_un *to) {
  char c[CMSG_SPACE(sizeof fd)] = {0};
  struct msghdr m = {.msg_iov = &(struct iovec){"x", 1}, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
  if (to) { m.msg_name = (void *)to; m.msg_namelen = sizeof *to; }
  *CMSG_FIRSTHDR(&m) = (struct cmsghdr){.cmsg_len = CMSG_LEN(sizeof fd), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS};
  memcpy(CMSG_DATA(CMSG_FIRSTHDR(&m)), &fd, sizeof fd);
  CHECK(sendmsg(over, &m, 0) == 1);
}
// (room for more than the one sent: no more than it comes)
static int take(int over) {
  char x, c[CMSG_SPACE(4 * sizeof(int))];
  struct msghdr m = {.msg_iov = &(struct iovec){&x, 1}, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
  int fd = -1;
  CHECK(poll(&(struct pollfd){over, POLLIN, 0}, 1, 5000) == 1 && recvmsg(over, &m, 0) == 1);
  CHECK(!(m.msg_flags & MSG_CTRUNC) && CMSG_FIRSTHDR(&m) && CMSG_FIRSTHDR(&m)->cmsg_len == CMSG_LEN(sizeof fd));
  memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
  return fd;
}
static void closing(void) {
  int s[2], p[2];
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, s) && !pipe(p));
  give(s[0], p[0], NULL);
  close(p[0]); close(p[1]); close(s[0]); close(s[1]);
}
enum { TCP, UDP, STREAM, DGRAM, SEQPACKET, NTYPES };
static const char *names[] = {"tcp", "udp", "unix stream", "unix datagram", "unix seqpacket"};
static void ends(int type, int x[2]) {
  if (type >= STREAM) { CHECK(!socketpair(AF_UNIX, type == STREAM ? SOCK_STREAM : type == DGRAM ? SOCK_DGRAM : SOCK_SEQPACKET, 0, x)); return; }
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  socklen_t l = sizeof a;
  int s = socket(AF_INET, type == TCP ? SOCK_STREAM : SOCK_DGRAM, 0);
  x[1] = socket(AF_INET, type == TCP ? SOCK_STREAM : SOCK_DGRAM, 0);
  CHECK(!bind(s, (void *)&a, l) && !getsockname(s, (void *)&a, &l) && (type == UDP || !listen(s, 1)) && !connect(x[1], (void *)&a, l));
  x[0] = type == UDP ? s : accept(s, NULL, NULL);
  if (type == TCP) close(s);
}
static int hears(int fd) {
  char b[8];
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 1000) == 1 && read(fd, b, sizeof b) == 5 && !memcmp(b, "hello", 5);
}
static int ended(int fd) {
  char b;
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 5000) == 1 && read(fd, &b, 1) == 0;
}
static struct sockaddr_un at(const char *path) {
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  strcpy(a.sun_path, path);
  return a;
}
static int between(int sender, const char *path) {
  struct sockaddr_un a = at(path);
  int s = socket(AF_UNIX, SOCK_STREAM, 0), x[2], ok = 0;
  char b;
  if (!sender) {
    CHECK(!bind(s, (void *)&a, sizeof a) && !listen(s, 1));
    int c = accept(s, NULL, NULL);
    CHECK(c >= 0);
    for (int k = 0; k < 20; k++) {
      CHECK(read(c, &b, 1) == 1);  // (all 20 on their way till then)
      int fd = take(c);
      ok += hears(fd);
      close(fd);
    }
    printf("taken %d\n", ok);
    return 0;
  }
  for (int k = 0; connect(s, (void *)&a, sizeof a); k++) { CHECK(k < 1000); usleep(10000); }
  for (int k = 0; k < 20; k++) {
    ends(TCP, x);
    CHECK(write(x[1], "hello", 5) == 5 && write(s, "g", 1) == 1);
    give(s, x[0], NULL);
    close(x[0]);
    for (int i = 0; i < 5; i++) closing();
    ok += ended(x[1]);  // (the other container's close is the last)
    close(x[1]);
  }
  printf("ended %d\n", ok);
  return 0;
}
int main(int argc, char **argv) {
  if (argc == 3) return between(!strcmp(argv[1], "send"), argv[2]);
  int c[2], x[2], rounds = 20;
  pid_t p = fork();
  if (!p) for (;;) closing();
  char dir[] = "/tmp/rightsclose.XXXXXX", path[40];  // (its own: containers run at once share this /tmp)
  CHECK(mkdtemp(dir));
  snprintf(path, sizeof path, "%s/s", dir);
  struct sockaddr_un to = at(path);
  int bound = socket(AF_UNIX, SOCK_DGRAM, 0), from = socket(AF_UNIX, SOCK_DGRAM, 0);
  CHECK(!bind(bound, (void *)&to, sizeof to));
  const char *over[] = {"stream", "datagram", "seqpacket", "datagram to a name"};
  for (int o = 0; o < 4; o++)
    for (int t = 0; t < NTYPES; t++) {
      int ok = 0;
      for (int k = 0; k < rounds; k++) {
        ends(t, x);
        if (o < 3) CHECK(!socketpair(AF_UNIX, o == 0 ? SOCK_STREAM : o == 1 ? SOCK_DGRAM : SOCK_SEQPACKET, 0, c));
        CHECK(write(x[1], "hello", 5) == 5);
        give(o < 3 ? c[0] : from, x[0], o < 3 ? NULL : &to);
        close(x[0]);
        usleep(3000);
        int fd = take(o < 3 ? c[1] : bound);
        ok += hears(fd);
        close(fd); close(x[1]);
        if (o < 3) { close(c[0]); close(c[1]); }
      }
      printf("%s over %s: %d of %d\n", names[t], over[o], ok, rounds);
    }
  kill(p, SIGKILL);
  waitpid(p, NULL, 0);
  unlink(path); rmdir(dir);
  // received and closed; read without room for it, by read and by recv on a SEQPACKET one; gone with its queue
  int n[5] = {0};
  for (int k = 0; k < rounds; k++)
    for (int how = 0; how < 5; how++) {
      char b;
      ends(how == 0 || how == 4 ? STREAM : TCP, x);  // (a TCP one's end takes a moment by itself)
      CHECK(!socketpair(AF_UNIX, how == 2 ? SOCK_SEQPACKET : SOCK_STREAM, 0, c));
      give(c[0], x[0], NULL);
      close(x[0]);
      if (how == 4) {  // a peek brings no descriptor, or its own: the message's comes after it all the same
        char pc[CMSG_SPACE(4 * sizeof(int))];
        struct msghdr m = {.msg_iov = &(struct iovec){&b, 1}, .msg_iovlen = 1, .msg_control = pc, .msg_controllen = sizeof pc};
        CHECK(recvmsg(c[1], &m, MSG_PEEK) == 1);
        int fd = -1;
        struct msghdr none = {.msg_iov = m.msg_iov, .msg_iovlen = 1};  // (with no room for one: said so)
        CHECK(recvmsg(c[1], &none, MSG_PEEK) == 1 && (none.msg_flags & MSG_CTRUNC));
        if (CMSG_FIRSTHDR(&m)) { memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd); close(fd); }
      }
      if (how == 0 || how == 4) {
        close(take(c[1]));
        n[how] += recv(x[1], &b, 1, MSG_DONTWAIT) == 0;  // (at once, no other reference left)
      } else {
        if (how == 3) close(c[1]);
        else CHECK((how == 1 ? read(c[1], &b, 1) : recv(c[1], &b, 1, 0)) == 1);
        n[how] += ended(x[1]);
      }
      close(x[1]); close(c[0]);
      if (how != 3) close(c[1]);
    }
  printf("ended: taken %d, read %d, recv on seqpacket %d, queue closed %d, peeked %d\n", n[0], n[1], n[2], n[3], n[4]);
  return 0;
}

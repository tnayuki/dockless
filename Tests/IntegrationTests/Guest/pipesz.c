// Pipe size, rounding, readiness, preserving the old bytes on growth, both
// ends and a duplicate, the limit exposed in /proc, and non-pipe descriptors.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <stdio.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *e(int r) { return r >= 0 ? "ok" : errno == EBADF ? "EBADF" : errno == EPERM ? "EPERM" : "?"; }

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
static int large(void) {
  enum { size = 1 << 20 };
  static char src[size], dst[size];
  for (int i = 0; i < size; i++) src[i] = (char)(i * 7 + (i >> 10));
  int p[2], n, ep = epoll_create1(0);
  CHECK(!pipe2(p, O_NONBLOCK));
  int w = dup(p[1]);
  CHECK(write(w, src, 4096) == 4096);
  // Leave a prefix held by tee and the rest in the original pipe. New
  // writes after the resize must follow both in order.
  int prefix[2];
  CHECK(!pipe(prefix) && tee(p[0], prefix[1], 1024, 0) == 1024);
  CHECK(read(prefix[0], dst, 1024) == 1024 && !memcmp(src, dst, 1024));
  close(prefix[0]); close(prefix[1]);
  CHECK(fcntl(w, F_SETPIPE_SZ, 65537) == 131072);
  CHECK(fcntl(p[0], F_GETPIPE_SZ) == 131072);
  CHECK(fcntl(p[0], F_SETPIPE_SZ, size) == size);
  CHECK(fcntl(p[1], F_GETPIPE_SZ) == size);
  struct epoll_event ev = {.events = EPOLLOUT | EPOLLET}, got;
  CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, w, &ev));
  CHECK(epoll_wait(ep, &got, 1, 0) == 1);
  struct iovec v[] = {{src + 4096, 4096}, {src + 8192, size - 8192}};
  CHECK(writev(p[1], v, 2) == size - 4096);
  CHECK(write(w, "x", 1) < 0 && errno == EAGAIN);
  CHECK(fcntl(w, F_SETPIPE_SZ, size / 2) < 0 && errno == EBUSY);
  CHECK(!ioctl(p[0], FIONREAD, &n) && n == size);
  CHECK(!ioctl(w, FIONREAD, &n) && n == size);
  struct pollfd pf = {w, POLLOUT, 0};
  CHECK(!poll(&pf, 1, 0) && !epoll_wait(ep, &got, 1, 0));
  CHECK(read(p[0], dst, 4096) == 4096);
  CHECK(poll(&pf, 1, 0) == 1 && epoll_wait(ep, &got, 1, 100) == 1);
  CHECK(read(p[0], dst + 4096, size - 4096) == size - 4096);
  CHECK(!memcmp(src, dst, size));
  CHECK(write(w, src, size) == size);
  int to[2];
  CHECK(!pipe(to));
  CHECK(tee(p[0], to[1], 4096, 0) == 4096);
  CHECK(read(to[0], dst, 4096) == 4096 && !memcmp(src, dst, 4096));
  CHECK(fcntl(to[1], F_SETPIPE_SZ, size) == size);
  CHECK(tee(p[0], to[1], size, SPLICE_F_NONBLOCK) == size);
  CHECK(read(to[0], dst, size) == size && !memcmp(src, dst, size));
  CHECK(!ioctl(p[0], FIONREAD, &n) && n == size);
  CHECK(fcntl(to[1], F_SETPIPE_SZ, 65536) == 65536);
  CHECK(splice(p[0], NULL, to[1], NULL, 512, 0) == 512);
  CHECK(read(to[0], dst, 512) == 512 && !memcmp(src, dst, 512));
  close(w);
  close(p[1]);
  pf = (struct pollfd){p[0], POLLIN, 0};
  CHECK(poll(&pf, 1, 0) == 1 && (pf.revents & (POLLIN | POLLHUP)) == (POLLIN | POLLHUP));
  CHECK(read(p[0], dst, size) == size - 512 && !memcmp(src + 512, dst, size - 512));
  CHECK(!read(p[0], dst, 1));
  close(p[0]);
  CHECK(!pipe(p) && fcntl(p[1], F_SETPIPE_SZ, size) == size);
  int child = fork();
  CHECK(child >= 0);
  if (!child) {
    close(p[0]);
    _exit(write(p[1], src, size) == size ? 0 : 1);
  }
  close(p[1]);
  pf = (struct pollfd){p[0], POLLIN, 0};
  CHECK(poll(&pf, 1, 2000) == 1 && (pf.revents & POLLIN));
  CHECK(read(p[0], dst, size) == size && !memcmp(src, dst, size));
  CHECK(wait(&n) == child && n == 0);
  return 0;
}

// A full native pipe grows under an epoll watch. After one notification,
// EPOLLONESHOT stays disabled even if a reader frees a page.
static int resize(void) {
  enum { native = 65536, size = 2 * native };
  static char b[3 * size];
  int p[2], other[2], ep = epoll_create1(0);
  CHECK(!pipe2(p, O_NONBLOCK) && !pipe(other));
  CHECK(write(p[1], b, native) == native);
  struct epoll_event ev = {.events = EPOLLOUT | EPOLLONESHOT}, got;
  CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, p[1], &ev));
  CHECK(fcntl(p[0], F_SETPIPE_SZ, size) == size);
  struct pollfd pf = {p[1], POLLOUT, 0};
  CHECK(poll(&pf, 1, 0) == 1 && epoll_wait(ep, &got, 1, 100) == 1);
  CHECK(write(p[1], b, native - 3) == native - 3);
  CHECK(write(other[1], "abcdef", 6) == 6);
  int moved = splice(other[0], NULL, p[1], NULL, 6, SPLICE_F_NONBLOCK);
  CHECK(moved == 3 || (moved == -1 && errno == EAGAIN));
  if (moved < 0) moved = 0;
  CHECK(read(other[0], b, 6) == 6 - moved && !memcmp(b, &"abcdef"[moved], 6 - moved));
  CHECK(read(p[0], b, size) == size - 3 + moved);
  CHECK(epoll_wait(ep, &got, 1, 0) == 0);
  CHECK(fcntl(p[1], F_SETPIPE_SZ, native) == native);
  CHECK(write(p[1], b, native) == native && !poll(&pf, 1, 0));
  CHECK(read(p[0], b, native) == native);
  CHECK(!fcntl(p[1], F_SETFL, 0) && !fcntl(p[0], F_SETFL, 0));
  CHECK(fcntl(p[0], F_SETPIPE_SZ, size) == size);
  int child = fork(), status;
  CHECK(child >= 0);
  if (!child) {
    close(p[0]);
    _exit(write(p[1], b, sizeof b) == sizeof b ? 0 : 1);
  }
  close(p[1]);
  size_t total = 0;
  ssize_t n;
  while ((n = read(p[0], b, sizeof b)) > 0) total += n;
  CHECK(wait(&status) == child && !status && total == sizeof b);
  close(p[0]);
  CHECK(!pipe(p));
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    usleep(30000);
    CHECK(fcntl(p[1], F_SETPIPE_SZ, size) == size);
    CHECK(write(p[1], "!", 1) == 1);
    _exit(0);
  }
  CHECK(read(p[0], b, 1) == 1 && b[0] == '!');
  CHECK(wait(&status) == child && !status);
  close(p[0]); close(p[1]);
  // A native read can race the transfer of a full buffer into the queue.
  CHECK(!pipe(p) && write(p[1], b, native) == native);
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    close(p[1]);
    size_t got = 0;
    while (got < native) {
      ssize_t count = read(p[0], b + got, native - got);
      if (count <= 0) _exit(1);
      got += count;
    }
    _exit(read(p[0], b, 1) == 1 && b[0] == '!' ? 0 : 2);
  }
  CHECK(fcntl(p[1], F_SETPIPE_SZ, size) == size);
  CHECK(write(p[1], "!", 1) == 1);
  CHECK(wait(&status) == child && !status);
  close(p[0]); close(p[1]);
  return 0;
}

// The last descriptor of an end may be in an unread SCM_RIGHTS message.
static int transfer(int pair[2], int fd) {
  union { struct cmsghdr align; char data[CMSG_SPACE(sizeof fd)]; } control = {0};
  char byte = 1;
  struct iovec v = {&byte, 1};
  struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control};
  struct cmsghdr *c = CMSG_FIRSTHDR(&m);
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  c->cmsg_len = CMSG_LEN(sizeof fd);
  memcpy(CMSG_DATA(c), &fd, sizeof fd);
  if (sendmsg(pair[0], &m, 0) != 1 || close(fd)) return -1;
  memset(&control, 0, sizeof control);
  if (recvmsg(pair[1], &m, 0) != 1 || !CMSG_FIRSTHDR(&m) || c->cmsg_type != SCM_RIGHTS) return -1;
  memcpy(&fd, CMSG_DATA(c), sizeof fd);
  return fd;
}
static int passed_pipe(void) {
  int p[2], sock[2];
  static char bytes[131072], result[131072];
  memset(bytes, 0x53, sizeof bytes);
  CHECK(!pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, sock));
  int writer = transfer(sock, p[1]);
  CHECK(writer >= 0 && fcntl(writer, F_SETPIPE_SZ, sizeof bytes) == sizeof bytes);
  CHECK(write(writer, bytes, sizeof bytes) == sizeof bytes);
  int reader = transfer(sock, p[0]);
  CHECK(reader >= 0 && !close(writer));
  CHECK(read(reader, result, sizeof result) == sizeof result && !memcmp(bytes, result, sizeof bytes));
  CHECK(!read(reader, result, 1));
  close(reader); close(sock[0]); close(sock[1]);
  CHECK(!pipe(p) && !close(p[1]));
  CHECK(fcntl(p[0], F_SETPIPE_SZ, 131072) == 131072 && fcntl(p[0], F_GETPIPE_SZ) == 131072);
  close(p[0]);
  return 0;
}

// Another reader can take the input while splice waits for room. Waiting
// for the next byte must leave all of the output available to other writers.
static int waiting_splice(int source) {
  enum { size = 131072 };
  static char b[size];
  int p[2], in[2], sync[2], status;
  CHECK(!pipe(p) && !pipe(sync));
  if (source) {
    CHECK(!pipe(in));
    if (source == 2) CHECK(fcntl(in[0], F_SETPIPE_SZ, size) == size);
  } else CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, in));
  CHECK(fcntl(p[1], F_SETPIPE_SZ, size) == size);
  if (source) CHECK(write(in[1], "s", 1) == 1 && write(p[1], b, size) == size);
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    close(in[1]); close(sync[0]);
    CHECK(write(sync[1], "!", 1) == 1);
    _exit(splice(in[0], NULL, p[1], NULL, 65536, 0) == 1 ? 0 : 1);
  }
  close(sync[1]);
  CHECK(read(sync[0], b, 1) == 1);
  usleep(30000);
  if (source) {
    CHECK(read(in[0], b, 1) == 1 && *b == 's');
    CHECK(read(p[0], b, size) == size);
    usleep(30000);
  }
  close(in[0]);
  CHECK(!fcntl(p[1], F_SETFL, O_NONBLOCK));
  CHECK(write(p[1], b, size) == size);
  CHECK(read(p[0], b, size) == size);
  CHECK(write(in[1], "t", 1) == 1);
  CHECK(waitpid(child, &status, 0) == child && !status);
  CHECK(read(p[0], b, 1) == 1 && *b == 't');
  close(p[0]); close(p[1]); close(in[1]); close(sync[0]);
  return 0;
}

int main(void) {
  int p[2];
  if (pipe2(p, O_NONBLOCK)) return perror("pipe2"), 1;
  int got = fcntl(p[1], F_GETPIPE_SZ), set = fcntl(p[0], F_SETPIPE_SZ, 4096), big = fcntl(p[0], F_SETPIPE_SZ, (1 << 20) + 1);
  printf("get %d set %d big %d %s\n", got, set, big, e(big));
  int n = 0;
  while (write(p[1], "x", 1) == 1) n++;
  printf("holds %d %s\n", n, errno == EAGAIN ? "EAGAIN" : "?");
  int rd = -1, wr = -1;
  ioctl(p[0], FIONREAD, &rd);
  ioctl(p[1], FIONREAD, &wr);
  printf("fionread %d %d\n", rd, wr);
  int f = open("/proc/sys/fs/pipe-max-size", O_RDONLY);
  char b[32] = {0};
  printf("max %s", read(f, b, sizeof b - 1) > 0 ? b : "?\n");
  printf("file %s\n", e(fcntl(f, F_GETPIPE_SZ)));
  printf("eventfd %s\n", e(fcntl(eventfd(0, 0), F_GETPIPE_SZ)));
  sigset_t s;
  sigemptyset(&s);
  sigaddset(&s, SIGUSR1);
  printf("signalfd %s\n", e(fcntl(signalfd(-1, &s, 0), F_GETPIPE_SZ)));
  return large() || resize() || waiting_splice(0) || waiting_splice(1) || waiting_splice(2) || passed_pipe();
}

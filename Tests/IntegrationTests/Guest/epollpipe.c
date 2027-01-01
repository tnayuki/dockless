// A read of part of a pipe does not give another read edge. A new write does,
// even when it only replaces the bytes just read. Exclusive waiters share a wake.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
static int watch(int ep, int op, int fd, unsigned events) {
  struct epoll_event e = {.events = events, .data.fd = fd};
  return epoll_ctl(ep, op, fd, &e);
}

static int exercise(int grow) {
  int p[2], ep = epoll_create1(0);
  char b[4096] = {0};
  CHECK(!pipe2(p, O_NONBLOCK));
  CHECK(fcntl(p[1], F_SETPIPE_SZ, sizeof b) == sizeof b);
  CHECK(!watch(ep, EPOLL_CTL_ADD, p[0], EPOLLIN | EPOLLET));
  CHECK(!watch(ep, EPOLL_CTL_ADD, p[1], EPOLLOUT | EPOLLET));
  CHECK(write(p[1], b, sizeof b) == sizeof b);
  struct epoll_event e;
  CHECK(epoll_wait(ep, &e, 1, 0) == 1 && e.events == EPOLLIN && e.data.fd == p[0]);
  CHECK(read(p[0], b, 2048) == 2048);
  CHECK(epoll_wait(ep, &e, 1, 0) == 0);
  CHECK(read(p[0], b, 2048) == 2048);
  CHECK(epoll_wait(ep, &e, 1, 0) == 1 && e.events == EPOLLOUT && e.data.fd == p[1]);
  CHECK(!epoll_ctl(ep, EPOLL_CTL_DEL, p[1], NULL));
  CHECK(write(p[1], b, 4) == 4 && epoll_wait(ep, &e, 1, 0) == 1);
  CHECK(read(p[0], b, 2) == 2 && write(p[1], b, 2) == 2);
  CHECK(epoll_wait(ep, &e, 1, 0) == 1);
  CHECK(read(p[0], b, 2) == 2 && epoll_wait(ep, &e, 1, 10) == 0);
  CHECK(!watch(ep, EPOLL_CTL_MOD, p[0], EPOLLIN | EPOLLET));
  CHECK(epoll_wait(ep, &e, 1, 0) == 1 && read(p[0], b, 2) == 2);
  if (grow) CHECK(fcntl(p[0], F_SETPIPE_SZ, 131072) == 131072);

  int extra = epoll_create1(0), x = EPOLLIN | EPOLLEXCLUSIVE;
  CHECK(watch(extra, EPOLL_CTL_ADD, ep, x) == -1 && errno == EINVAL);
  CHECK(watch(extra, EPOLL_CTL_ADD, p[0], x | EPOLLONESHOT) == -1 && errno == EINVAL);
  CHECK(!watch(extra, EPOLL_CTL_ADD, p[0], x));
  CHECK(watch(extra, EPOLL_CTL_MOD, p[0], EPOLLIN) == -1 && errno == EINVAL);
  CHECK(write(p[1], "x", 1) == 1);
  CHECK(epoll_wait(extra, &e, 1, 100) == 1 && epoll_wait(extra, &e, 1, 0) == 1);
  CHECK(read(p[0], b, 1) == 1 && epoll_wait(extra, &e, 1, 0) == 0);
  CHECK(!close(extra));

  enum { N = 5 };
  int sync[2];
  CHECK(!pipe(sync));
  for (int i = 0; i < N; i++) {
    int pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
      int own = epoll_create1(0);
      CHECK(!watch(own, EPOLL_CTL_ADD, p[0], x | EPOLLET));
      CHECK(write(sync[1], "r", 1) == 1);
      CHECK(epoll_wait(own, &e, 1, 4000) == 1 && e.events == EPOLLIN);
      CHECK(write(sync[1], "w", 1) == 1);
      _exit(0);
    }
  }
  for (int i = 0; i < N; i++) CHECK(read(sync[0], b, 1) == 1 && *b == 'r');
  for (int i = 0; i < N; i++) {
    CHECK(write(p[1], "xy", 2) == 2);
    CHECK(epoll_wait(ep, &e, 1, 1000) == 1 && e.events == EPOLLIN);
    struct pollfd pf = {sync[0], POLLIN, 0};
    CHECK(poll(&pf, 1, 2000) == 1 && read(sync[0], b, 1) == 1 && *b == 'w');
    CHECK(poll(&pf, 1, 20) == 0);
    CHECK(read(p[0], b, 2) == 2 && b[0] == 'x' && b[1] == 'y');
  }
  int status;
  for (int i = 0; i < N; i++) CHECK(wait(&status) > 0 && status == 0);
  close(ep);
  close(p[0]); close(p[1]);
  close(sync[0]); close(sync[1]);
  return 0;
}

// The data is the caller's. Two registrations can use the same value, as
// can an EPOLL_CTL_MOD that rearms one while the pipe is still readable.
static int rearm(void) {
  int p[2], q[2], ep = epoll_create1(0);
  char b[2];
  CHECK(!pipe(p) && !pipe(q));
  CHECK(fcntl(p[1], F_SETPIPE_SZ, 131072) == 131072);
  CHECK(fcntl(q[1], F_SETPIPE_SZ, 131072) == 131072);
  struct epoll_event ev = {.events = EPOLLIN | EPOLLET | EPOLLONESHOT, .data.u64 = 0xfedcba9876543210ULL}, got;
  CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev));
  CHECK(!epoll_ctl(ep, EPOLL_CTL_ADD, q[0], &ev));
  CHECK(write(p[1], "ab", 2) == 2 && write(q[1], "cd", 2) == 2);
  for (int i = 0; i < 2; i++) CHECK(epoll_wait(ep, &got, 1, 200) == 1 && got.data.u64 == ev.data.u64);
  CHECK(!epoll_wait(ep, &got, 1, 0));
  CHECK(!epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev));
  CHECK(epoll_wait(ep, &got, 1, 200) == 1 && got.data.u64 == ev.data.u64);
  CHECK(!epoll_wait(ep, &got, 1, 0));
  CHECK(read(p[0], b, 2) == 2);
  ev.events = EPOLLIN | EPOLLET;
  CHECK(!epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev));
  CHECK(write(p[1], "1", 1) == 1 && epoll_wait(ep, &got, 1, 200) == 1);
  CHECK(write(p[1], "2", 1) == 1 && epoll_wait(ep, &got, 1, 200) == 1);
  CHECK(!epoll_wait(ep, &got, 1, 0));
  CHECK(read(p[0], b, 2) == 2 && b[0] == '1' && b[1] == '2');
  close(ep);
  close(p[0]); close(p[1]);
  close(q[0]); close(q[1]);
  return 0;
}

// Read and write are separate kqueue filters. One notification consumes
// the whole registration and reports both directions when both are ready.
static int both_directions(void) {
  int s[2], ep = epoll_create1(0);
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, s));
  struct epoll_event ev;
  unsigned events = EPOLLIN | EPOLLOUT | EPOLLONESHOT;
  CHECK(!watch(ep, EPOLL_CTL_ADD, s[0], events));
  CHECK(epoll_wait(ep, &ev, 1, 100) == 1 && ev.events == EPOLLOUT);
  CHECK(write(s[1], "x", 1) == 1 && epoll_wait(ep, &ev, 1, 10) == 0);
  CHECK(!watch(ep, EPOLL_CTL_MOD, s[0], events));
  CHECK(epoll_wait(ep, &ev, 1, 100) == 1 && ev.events == (EPOLLIN | EPOLLOUT));
  CHECK(epoll_wait(ep, &ev, 1, 0) == 0);
  close(ep);
  close(s[0]); close(s[1]);
  return 0;
}

// A named FIFO also has a read edge while its writer is still open. In particular,
// the reader must not lose the event just because the writer has not closed yet.
static int named_fifo(void) {
  const char *path = "/tmp/dockless-epoll-fifo";
  if (unlink(path)) CHECK(errno == ENOENT);
  CHECK(!mkfifo(path, 0600));
  int rd = open(path, O_RDONLY | O_NONBLOCK), wr = open(path, O_WRONLY | O_NONBLOCK);
  int ep = epoll_create1(0), count;
  CHECK(rd >= 0 && wr >= 0 && ep >= 0);
  CHECK(!watch(ep, EPOLL_CTL_ADD, rd, EPOLLIN | EPOLLET));
  CHECK(write(wr, "ab", 2) == 2);
  struct epoll_event e;
  CHECK(epoll_wait(ep, &e, 1, 200) == 1 && e.events == EPOLLIN && e.data.fd == rd);
  CHECK(!ioctl(rd, FIONREAD, &count) && count == 2);
  char b[2];
  CHECK(read(rd, b, 1) == 1 && b[0] == 'a');
  CHECK(!epoll_wait(ep, &e, 1, 0));
  CHECK(write(wr, "c", 1) == 1);
  CHECK(epoll_wait(ep, &e, 1, 200) == 1 && e.events == EPOLLIN);
  CHECK(read(rd, b, 2) == 2 && b[0] == 'b' && b[1] == 'c');
  // Closing one writer while another is still open does not hang up the FIFO.
  int other = open(path, O_WRONLY | O_NONBLOCK);
  CHECK(other >= 0 && !close(wr) && !epoll_wait(ep, &e, 1, 0));
  CHECK(read(rd, b, 1) == -1 && errno == EAGAIN);
  CHECK(!close(other));
  CHECK(epoll_wait(ep, &e, 1, 200) == 1 && e.events == EPOLLHUP && e.data.fd == rd);
  CHECK(read(rd, b, 1) == 0 && !epoll_wait(ep, &e, 1, 0));
  // Level-triggered hangup remains readable on subsequent waits; oneshot is rearmed by MOD.
  CHECK(!watch(ep, EPOLL_CTL_MOD, rd, EPOLLIN));
  CHECK(epoll_wait(ep, &e, 1, 0) == 1 && e.events == EPOLLHUP);
  CHECK(epoll_wait(ep, &e, 1, 0) == 1 && e.events == EPOLLHUP);
  CHECK(!watch(ep, EPOLL_CTL_MOD, rd, EPOLLIN | EPOLLONESHOT));
  CHECK(epoll_wait(ep, &e, 1, 0) == 1 && e.events == EPOLLHUP && !epoll_wait(ep, &e, 1, 0));
  CHECK(!watch(ep, EPOLL_CTL_MOD, rd, EPOLLIN | EPOLLET));
  wr = open(path, O_WRONLY | O_NONBLOCK);
  CHECK(wr >= 0 && !epoll_wait(ep, &e, 1, 0));
  CHECK(write(wr, "d", 1) == 1 && epoll_wait(ep, &e, 1, 200) == 1 && e.events == EPOLLIN);
  CHECK(read(rd, b, 1) == 1 && b[0] == 'd');
  close(ep); close(wr); close(rd);
  CHECK(!unlink(path));
  return 0;
}

int main(void) {
  CHECK(!named_fifo() && !exercise(0) && !exercise(1) && !rearm() && !both_directions());
  puts("pipe edges and exclusive wakeups ok");
  return 0;
}

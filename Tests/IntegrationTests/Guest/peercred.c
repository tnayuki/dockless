// SO_PEERCRED as Linux answers it: a socketpair's other end is this process, so is a listening socket's; a
// client sees the listening
// process before and after the accept, the accepted end the client as of its connect (uid 1000, set before
// it); so for a socket made before a fork and connected after it; kept once the peer is gone and many
// sockets came and went, and a connect again (EISCONN); the listener reached when another listened on the
// path before (unlinked), and when its socket file was renamed after listen or before it; a client gone
// before the accept; a listener passed on by SCM_RIGHTS; a datagram socketpair's this process, a datagram
// connect none; one sent by SCM_RIGHTS and swept for before it was received, also on two channels at once
// (one's receiver gone) and by name from an unconnected datagram socket; an
// unconnected socket or a TCP one {0, -1, -1}; a pipe ENOTSOCK; a short buffer what fits
#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static struct ucred peer(int fd) {
  struct ucred c = {-2, 0, 0};
  socklen_t l = sizeof c;
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &l) || l != sizeof c) c.pid = -2;
  return c;
}

// one fd sent in SCM_RIGHTS on s (to a socket file, for an unconnected datagram s), and one received
static void send_fd(int s, int fd, const struct sockaddr_un *to) {
  char cb[CMSG_SPACE(sizeof(int))] = {0}, x = 'x';
  struct iovec io = {&x, 1};
  struct msghdr m = {.msg_name = (void *)to, .msg_namelen = to ? sizeof *to : 0, .msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  struct cmsghdr *h = CMSG_FIRSTHDR(&m);
  h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(h), &fd, sizeof fd);
  sendmsg(s, &m, 0);
}
static int recv_fd(int s) {
  char cb[CMSG_SPACE(sizeof(int))] = {0}, x;
  struct iovec io = {&x, 1};
  struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  int fd = -1;
  if (recvmsg(s, &m, 0) > 0 && CMSG_FIRSTHDR(&m)) memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
  return fd;
}
// sockets open at once, then closed: sweeps (DKL_PEERCRED_SWEEP: one at every note made)
static void overflow(void) {
  int s[64];
  for (int k = 0; k < 64; k++) s[k] = socket(AF_UNIX, SOCK_STREAM, 0);
  for (int k = 0; k < 64; k++) close(s[k]);
}

int main(int argc, char **argv) {
  const char *d = argc > 1 ? argv[1] : "/tmp";  // (where the socket files go: a short host path, macOS's sun_path being 104 bytes)
  umask(0);  // (the socket files writable by uid 1000's children too: connecting needs write permission on them)
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  struct ucred c = peer(sv[0]);
  printf("pair=%d", c.pid == getpid() && c.uid == geteuid() && c.gid == getegid());

  int l = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "%s/peercred.sock", d);
  unlink(a.sun_path);
  bind(l, (struct sockaddr *)&a, sizeof a);
  listen(l, 4);
  c = peer(l);
  printf(" listening=%d", c.pid == getpid());
  int go[2], said[2];
  pipe(go); pipe(said);
  pid_t child = fork();
  if (!child) {
    setresgid(1000, 1000, 1000);
    setresuid(1000, 1000, 1000);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    connect(s, (struct sockaddr *)&a, sizeof a);
    struct ucred before = peer(s);  // not accepted yet
    char b;
    write(said[1], &before, sizeof before);
    read(go[0], &b, 1);
    struct ucred after = peer(s);
    write(said[1], &after, sizeof after);
    _exit(0);
  }
  struct ucred before, after;
  read(said[0], &before, sizeof before);
  int s = accept(l, NULL, NULL);
  int cl0 = socket(AF_UNIX, SOCK_STREAM, 0);  // this process's own client, for EISCONN below
  connect(cl0, (struct sockaddr *)&a, sizeof a);
  close(accept(l, NULL, NULL));
  write(go[1], "x", 1);
  read(said[0], &after, sizeof after);
  c = peer(s);
  waitpid(child, NULL, 0);
  printf(" client=%d,%d accepted=%d,%u,%u", before.pid == getpid(), after.pid == getpid(), c.pid == child, c.uid, c.gid);

  int made = socket(AF_UNIX, SOCK_STREAM, 0);  // made here, connected by a child as uid 1000
  child = fork();
  if (!child) {
    setresgid(1000, 1000, 1000);
    setresuid(1000, 1000, 1000);
    connect(made, (struct sockaddr *)&a, sizeof a);
    char b;
    read(go[0], &b, 1);
    _exit(0);
  }
  int s2 = accept(l, NULL, NULL);
  c = peer(s2);
  write(go[1], "x", 1);
  waitpid(child, NULL, 0);
  printf(" inherited=%d,%u", c.pid == child, c.uid);
  static int lots[300];  // open at once, so the notes overflow (a sweep): the accepted end's kept
  for (int k = 0; k < 300; k++) lots[k] = socket(AF_UNIX, SOCK_STREAM, 0);
  for (int k = 0; k < 300; k++) close(lots[k]);
  c = peer(s);
  printf(" kept=%d,%u", c.pid != 0 && c.pid != getpid(), c.uid);
  connect(cl0, (struct sockaddr *)&a, sizeof a);  // connected already: EISCONN, its peer as it was
  c = peer(cl0);
  printf(" again=%d", c.pid == getpid());

  unlink(a.sun_path);  // another listens on the path now, as uid 2000; this one still listens
  int ready[2];
  pipe(ready);
  child = fork();
  if (!child) {
    setresgid(2000, 2000, 2000);
    setresuid(2000, 2000, 2000);
    int l2 = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(l2, (struct sockaddr *)&a, sizeof a);
    listen(l2, 4);
    write(ready[1], "x", 1);
    char b;
    read(go[0], &b, 1);
    _exit(0);
  }
  char b;
  read(ready[0], &b, 1);
  int cl = socket(AF_UNIX, SOCK_STREAM, 0);
  connect(cl, (struct sockaddr *)&a, sizeof a);
  c = peer(cl);
  write(go[1], "x", 1);
  waitpid(child, NULL, 0);
  printf(" relisten=%d,%u", c.pid == child, c.uid);
  struct sockaddr_un moved = {.sun_family = AF_UNIX};  // the first listener's socket file, bound again and renamed
  snprintf(moved.sun_path, sizeof moved.sun_path, "%s/peercred-moved.sock", d);
  int l3 = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un at = {.sun_family = AF_UNIX};
  snprintf(at.sun_path, sizeof at.sun_path, "%s/peercred-at.sock", d);
  unlink(at.sun_path);
  bind(l3, (struct sockaddr *)&at, sizeof at);
  listen(l3, 4);
  rename(at.sun_path, moved.sun_path);
  int cm = socket(AF_UNIX, SOCK_STREAM, 0);
  connect(cm, (struct sockaddr *)&moved, sizeof moved);
  c = peer(cm);
  printf(" renamed=%d", c.pid == getpid());

  struct sockaddr_un early = {.sun_family = AF_UNIX};  // bound, renamed, then listening
  snprintf(early.sun_path, sizeof early.sun_path, "%s/peercred-early.sock", d);
  int l4 = socket(AF_UNIX, SOCK_STREAM, 0);
  unlink(at.sun_path);
  bind(l4, (struct sockaddr *)&at, sizeof at);
  rename(at.sun_path, early.sun_path);
  listen(l4, 4);
  int cb = socket(AF_UNIX, SOCK_STREAM, 0);
  connect(cb, (struct sockaddr *)&early, sizeof early);
  c = peer(cb);
  printf(" bindmove=%d", c.pid == getpid());
  child = fork();
  if (!child) {  // connects, writes, closes and is gone before the accept
    setresgid(1000, 1000, 1000);
    setresuid(1000, 1000, 1000);
    int e = socket(AF_UNIX, SOCK_STREAM, 0);
    connect(e, (struct sockaddr *)&early, sizeof early);
    write(e, "hi", 2);
    close(e);
    _exit(0);
  }
  waitpid(child, NULL, 0);
  close(accept(l4, NULL, NULL));  // cb's
  int ea = accept(l4, NULL, NULL);
  c = peer(ea);
  printf(" early=%d,%u", c.pid == child, c.uid);

  int pass[2];  // a listener passed on (SCM_RIGHTS) and its first fd closed: still this process's
  socketpair(AF_UNIX, SOCK_STREAM, 0, pass);
  struct sockaddr_un pa = {.sun_family = AF_UNIX};
  snprintf(pa.sun_path, sizeof pa.sun_path, "%s/peercred-pass.sock", d);
  unlink(pa.sun_path);
  int lp = socket(AF_UNIX, SOCK_STREAM, 0);
  bind(lp, (struct sockaddr *)&pa, sizeof pa);
  listen(lp, 4);
  char cbuf[CMSG_SPACE(sizeof(int))] = {0}, byte = 'x';
  struct iovec io = {&byte, 1};
  struct msghdr mh = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
  struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
  ch->cmsg_level = SOL_SOCKET; ch->cmsg_type = SCM_RIGHTS; ch->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(ch), &lp, sizeof lp);
  sendmsg(pass[0], &mh, 0);
  close(lp);
  struct msghdr rh = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
  recvmsg(pass[1], &rh, 0);
  int cp = socket(AF_UNIX, SOCK_STREAM, 0);
  connect(cp, (struct sockaddr *)&pa, sizeof pa);
  c = peer(cp);
  printf(" passed=%d", c.pid == getpid());

  int dg[2];  // datagram: a socketpair's peer this process, a connect's none
  socketpair(AF_UNIX, SOCK_DGRAM, 0, dg);
  c = peer(dg[0]);
  printf(" dgpair=%d", c.pid == getpid());
  struct sockaddr_un da = {.sun_family = AF_UNIX};
  snprintf(da.sun_path, sizeof da.sun_path, "%s/peercred-dg.sock", d);
  unlink(da.sun_path);
  int dl = socket(AF_UNIX, SOCK_DGRAM, 0), dc = socket(AF_UNIX, SOCK_DGRAM, 0);
  bind(dl, (struct sockaddr *)&da, sizeof da);
  connect(dc, (struct sockaddr *)&da, sizeof da);
  c = peer(dc);
  printf(" dgconnect=%d,%d", c.pid, (int)c.uid);
  listen(dl, 1);  // a datagram socket cannot: still no peer
  c = peer(dl);
  printf(",%d", c.pid);

  int carry[2], dg2[2];  // a datagram socketpair's end sent on, its last fd closed, sockets coming and going
  socketpair(AF_UNIX, SOCK_STREAM, 0, carry);  // (a sweep) before it is received: its peer still this process
  socketpair(AF_UNIX, SOCK_DGRAM, 0, dg2);
  char cb2[CMSG_SPACE(sizeof(int))] = {0}, x2 = 'x';
  struct iovec io2 = {&x2, 1};
  struct msghdr m2 = {.msg_iov = &io2, .msg_iovlen = 1, .msg_control = cb2, .msg_controllen = sizeof cb2};
  struct cmsghdr *c2 = CMSG_FIRSTHDR(&m2);
  c2->cmsg_level = SOL_SOCKET; c2->cmsg_type = SCM_RIGHTS; c2->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(c2), &dg2[0], sizeof(int));
  sendmsg(carry[0], &m2, 0);
  close(dg2[0]);
  static int many[900];  // open at once (one closed at once leaves its PCB to the next): the notes overflow, a sweep
  int opened = 0;  // (all of them: else no sweep need have run, and the test says so)
  for (int k = 0; k < 900; k++) opened += (many[k] = socket(AF_UNIX, SOCK_STREAM, 0)) >= 0;
  for (int k = 0; k < 900; k++) close(many[k]);
  struct msghdr r2 = {.msg_iov = &io2, .msg_iovlen = 1, .msg_control = cb2, .msg_controllen = sizeof cb2};
  recvmsg(carry[1], &r2, 0);
  int back = -1;
  memcpy(&back, CMSG_DATA(CMSG_FIRSTHDR(&r2)), sizeof back);
  c = peer(back);
  printf(" in-flight=%d,%d", c.pid == getpid(), opened == 900);

  int ch1[2], ch2[2], dg3[2];  // one socket sent on two channels, one's receiver closed (its message gone): the other's
  socketpair(AF_UNIX, SOCK_STREAM, 0, ch1);
  socketpair(AF_UNIX, SOCK_STREAM, 0, ch2);
  socketpair(AF_UNIX, SOCK_DGRAM, 0, dg3);
  send_fd(ch1[0], dg3[0], NULL);
  send_fd(ch2[0], dg3[0], NULL);
  close(dg3[0]);
  close(ch2[1]);
  overflow();
  c = peer(recv_fd(ch1[1]));
  printf(" two-ways=%d", c.pid == getpid());
  int five[5][2], dg5[2];  // sent on five channels at once, four of them closed: the fifth's still this process's
  socketpair(AF_UNIX, SOCK_DGRAM, 0, dg5);
  for (int k = 0; k < 5; k++) { socketpair(AF_UNIX, SOCK_STREAM, 0, five[k]); send_fd(five[k][0], dg5[0], NULL); }
  close(dg5[0]);
  for (int k = 0; k < 4; k++) close(five[k][1]);
  overflow();
  c = peer(recv_fd(five[4][1]));
  printf(" five-ways=%d", c.pid == getpid());
  struct sockaddr_un na = {.sun_family = AF_UNIX};  // sent by an unconnected datagram socket to a bound one, by name
  snprintf(na.sun_path, sizeof na.sun_path, "%s/peercred-named.sock", d);
  unlink(na.sun_path);
  int rcv = socket(AF_UNIX, SOCK_DGRAM, 0), snd = socket(AF_UNIX, SOCK_DGRAM, 0), dg4[2];
  bind(rcv, (struct sockaddr *)&na, sizeof na);
  socketpair(AF_UNIX, SOCK_DGRAM, 0, dg4);
  send_fd(snd, dg4[0], &na);
  close(dg4[0]);
  overflow();
  c = peer(recv_fd(rcv));
  printf(" named=%d", c.pid == getpid());

  int u = socket(AF_UNIX, SOCK_STREAM, 0);
  c = peer(u);
  printf(" unconnected=%d,%d,%d", c.pid, (int)c.uid, (int)c.gid);
  int t = socket(AF_INET, SOCK_STREAM, 0);
  c = peer(t);
  printf(" tcp=%d,%d,%d", c.pid, (int)c.uid, (int)c.gid);
  int p[2];
  pipe(p);
  socklen_t len = sizeof c;
  printf(" pipe=%s", getsockopt(p[0], SOL_SOCKET, SO_PEERCRED, &c, &len) == -1 && errno == ENOTSOCK ? "ENOTSOCK" : "?");
  int32_t pid = 0;
  len = sizeof pid;
  int ok = getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, &pid, &len) == 0;
  printf(" short=%d,%d\n", ok ? (int)len : -1, pid == getpid());
  return 0;
}

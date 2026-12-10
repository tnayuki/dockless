// abstract: unix sockets with abstract names (a NUL first), each line one check, as Linux has them (the
// same program run there): a connection by name, the name taken from bind on (before listen too), the
// name read back, a second bind of a name in use (and no connection left by it), a name free again once
// its socket is closed, and one nothing has refused (connect, sendmsg). With "serve" and "other", two
// engines on one root (docker exec's case): serve binds and listens, says so, answers one connection
// and closes the listener; other, meanwhile, finds the name taken, connects to it, reads its name back
// as the peer's (the listener closed by then), and binds it once serve has closed it (serve still
// running). With "flight", a listener sent by a process that has ended by the time it is received: in
// flight, it has its name still, and is reached once received; one received without room for it, or
// with no control buffer, or never received (its receiver closed), lets the name go. With "pass-recv"
// and "pass-send", the same between two engines (SCM_RIGHTS over /run/pass/pass.sock): pass-send binds,
// sends a listener and another bound socket, closes them and ends; pass-recv, once it has
// (/run/pass/go), finds the listener's name taken still, drops the other by a receive without room for
// it (its name free), and reaches the listener by its name until it closes it.
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static socklen_t name(struct sockaddr_un *u, const char *n) {
  memset(u, 0, sizeof *u);
  u->sun_family = AF_UNIX;
  memcpy(u->sun_path + 1, n, strlen(n));
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(n));
}

static struct sockaddr_un passpath(socklen_t *l) {
  struct sockaddr_un p = {.sun_family = AF_UNIX};
  strcpy(p.sun_path, "/run/pass/pass.sock");  // (a short host directory mounted there: a socket path is short)
  *l = sizeof p;
  return p;
}

static void send_fd(int s, int fd) {
  char one = 'x', cb[CMSG_SPACE(sizeof(int))] = {0};
  struct iovec io = {&one, 1};
  struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  struct cmsghdr *h = CMSG_FIRSTHDR(&m);
  h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(h), &fd, sizeof fd);
  if (sendmsg(s, &m, 0) != 1) printf("sendmsg %s\n", strerror(errno));
}

static const char *rebind(const char *n) {
  struct sockaddr_un u;
  socklen_t ul = name(&u, n);
  int s = socket(AF_UNIX, SOCK_STREAM, 0), r = bind(s, (struct sockaddr *)&u, ul);
  int e = errno;
  close(s);
  return !r ? "bound" : e == EADDRINUSE ? "EADDRINUSE" : strerror(e);
}

static int pass_send(void) {
  struct sockaddr_un u, u2;
  socklen_t ul = name(&u, "dockless.pass"), ul2 = name(&u2, "dockless.pass2"), pl;
  struct sockaddr_un p = passpath(&pl);
  int srv = socket(AF_UNIX, SOCK_STREAM, 0), srv2 = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
  if (bind(srv, (struct sockaddr *)&u, ul) || listen(srv, 4) || bind(srv2, (struct sockaddr *)&u2, ul2) || connect(c, (struct sockaddr *)&p, pl)) {
    printf("send %s\n", strerror(errno));
    return 1;
  }
  send_fd(c, srv);
  send_fd(c, srv2);
  close(srv); close(srv2); close(c);
  printf("rebind %s\n", rebind("dockless.pass"));  // (sent: on its way there, it has the name still)
  return 0;  // and ends before pass-recv takes them
}

static int pass_recv(void) {
  socklen_t pl;
  struct sockaddr_un p = passpath(&pl);
  unlink(p.sun_path);
  unlink("/run/pass/go");
  int l = socket(AF_UNIX, SOCK_STREAM, 0);
  if (bind(l, (struct sockaddr *)&p, pl) || listen(l, 1)) { printf("recv %s\n", strerror(errno)); return 1; }
  printf("ready\n"); fflush(stdout);
  int c = accept(l, NULL, NULL);
  while (access("/run/pass/go", F_OK)) usleep(20000);  // (pass-send's engine has ended)
  printf("in flight %s\n", rebind("dockless.pass"));
  char one, cb[CMSG_SPACE(sizeof(int))] = {0};
  struct iovec io = {&one, 1};
  struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  if (recvmsg(c, &m, 0) != 1 || !CMSG_FIRSTHDR(&m)) { printf("recvmsg %s\n", strerror(errno)); return 1; }
  int got;
  memcpy(&got, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof got);
  struct msghdr z = {.msg_iov = &io, .msg_iovlen = 1};  // the second, without room for it: dropped
  int n = (int)recvmsg(c, &z, 0);
  printf("dropped %d%s %s\n", n, z.msg_flags & MSG_CTRUNC ? " MSG_CTRUNC" : "", rebind("dockless.pass2"));
  close(c);
  printf("passed %s\n", rebind("dockless.pass"));
  struct sockaddr_un u;
  socklen_t ul = name(&u, "dockless.pass");
  int cl = socket(AF_UNIX, SOCK_STREAM, 0);
  int ok = !connect(cl, (struct sockaddr *)&u, ul) && accept(got, NULL, NULL) >= 0;
  printf("reached %s\n", ok ? "yes" : strerror(errno));
  close(cl); close(got);
  printf("after close %s\n", rebind("dockless.pass"));
  return 0;
}

static int serve(void) {
  struct sockaddr_un u;
  socklen_t ul = name(&u, "dockless.cross");
  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  if (bind(srv, (struct sockaddr *)&u, ul) || listen(srv, 4)) { printf("bind %s\n", strerror(errno)); return 1; }
  printf("listening\n"); fflush(stdout);
  int a = accept(srv, NULL, NULL);
  if (write(a, "hi", 2) != 2) return 1;
  close(srv);  // the listener closed, the connection not
  sleep(5);  // (still running: the name is free because the socket is closed, not the engine gone)
  close(a);
  return 0;
}

static int other(void) {
  struct sockaddr_un u;
  socklen_t ul = name(&u, "dockless.cross");
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("in use %s\n", bind(s, (struct sockaddr *)&u, ul) && errno == EADDRINUSE ? "EADDRINUSE" : "bound");
  int c = socket(AF_UNIX, SOCK_STREAM, 0);
  char b[8] = {0};
  printf("read %s\n", !connect(c, (struct sockaddr *)&u, ul) && read(c, b, sizeof b - 1) == 2 ? b : strerror(errno));
  usleep(200000);  // (serve has closed its listener by now: the peer's name stays all the same)
  struct sockaddr_un v;  // the other engine's name read back
  socklen_t vl = sizeof v;
  memset(&v, 0, sizeof v);
  getpeername(c, (struct sockaddr *)&v, &vl);
  printf("peer %s\n", vl == ul && !v.sun_path[0] && !memcmp(v.sun_path + 1, "dockless.cross", 14) ? "same" : "other");
  close(c);
  int r = -1;
  for (int k = 0; k < 200 && r; k++) { r = bind(s, (struct sockaddr *)&u, ul); if (r) usleep(10000); }
  printf("after close %s\n", r ? strerror(errno) : "bound");
  return 0;
}
// a child binds the name, listens, sends the listener over sp[0] and ends; sp[0] closed here too
static void sent_and_gone(const char *n, int sp[2]) {
  socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
  pid_t pid = fork();
  if (!pid) {
    struct sockaddr_un u;
    socklen_t ul = name(&u, n);
    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(l, (struct sockaddr *)&u, ul) || listen(l, 4)) printf("child bind %s\n", strerror(errno));
    send_fd(sp[0], l);
    _exit(0);
  }
  waitpid(pid, NULL, 0);
  close(sp[0]);
}
static int flight(void) {
  int sp[2];
  sent_and_gone("dockless.flight", sp);
  printf("in flight %s\n", rebind("dockless.flight"));
  char one, cb[CMSG_SPACE(sizeof(int))] = {0};
  struct iovec io = {&one, 1};
  struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  int got = -1;
  if (recvmsg(sp[1], &m, 0) == 1 && CMSG_FIRSTHDR(&m)) memcpy(&got, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof got);
  struct sockaddr_un u;
  socklen_t ul = name(&u, "dockless.flight");
  int c = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("received %s\n", got >= 0 && !connect(c, (struct sockaddr *)&u, ul) && accept(got, NULL, NULL) >= 0 ? "reached" : strerror(errno));
  printf("held %s\n", rebind("dockless.flight"));
  close(c); close(got); close(sp[1]);
  printf("closed %s\n", rebind("dockless.flight"));

  sent_and_gone("dockless.trunc", sp);  // room for no descriptor
  char small[CMSG_LEN(0)];
  struct msghdr t = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = small, .msg_controllen = sizeof small};
  int n = (int)recvmsg(sp[1], &t, 0);
  printf("truncated %d%s %s\n", n, t.msg_flags & MSG_CTRUNC ? " MSG_CTRUNC" : "", rebind("dockless.trunc"));
  close(sp[1]);

  sent_and_gone("dockless.nocontrol", sp);  // no control buffer at all
  struct msghdr z = {.msg_iov = &io, .msg_iovlen = 1};
  n = (int)recvmsg(sp[1], &z, 0);
  printf("no control %d%s %s\n", n, z.msg_flags & MSG_CTRUNC ? " MSG_CTRUNC" : "", rebind("dockless.nocontrol"));
  close(sp[1]);

  sent_and_gone("dockless.unread", sp);  // never received: its receiver closed
  printf("unread %s\n", rebind("dockless.unread"));
  close(sp[1]);
  usleep(100000);
  printf("receiver closed %s\n", rebind("dockless.unread"));
  return 0;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "flight")) return flight();
  if (argc > 1 && !strcmp(argv[1], "pass-send")) return pass_send();
  if (argc > 1 && !strcmp(argv[1], "pass-recv")) return pass_recv();
  if (argc > 1) return !strcmp(argv[1], "serve") ? serve() : other();
  struct sockaddr_un u, v;
  socklen_t ul = name(&u, "dockless.test"), vl;
  int srv = socket(AF_UNIX, SOCK_STREAM, 0);
  if (bind(srv, (struct sockaddr *)&u, ul)) { printf("bind %s\n", strerror(errno)); return 1; }
  int early = socket(AF_UNIX, SOCK_STREAM, 0);  // the name is taken from bind on, before listen
  printf("before listen %s\n", bind(early, (struct sockaddr *)&u, ul) && errno == EADDRINUSE ? "EADDRINUSE" : "bound");
  close(early);
  if (listen(srv, 4)) { printf("listen %s\n", strerror(errno)); return 1; }
  int c = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("connect %s\n", connect(c, (struct sockaddr *)&u, ul) ? strerror(errno) : "ok");
  int a = accept(srv, NULL, NULL);
  if (write(c, "hi", 2) != 2) return 1;
  char b[8] = {0};
  printf("read %s\n", read(a, b, sizeof b - 1) == 2 ? b : "short");
  memset(&v, 0, sizeof v); vl = sizeof v;
  getsockname(srv, (struct sockaddr *)&v, &vl);
  printf("name %s\n", vl == ul && !v.sun_path[0] && !memcmp(v.sun_path + 1, "dockless.test", 13) ? "same" : "other");
  int again = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("second %s\n", bind(again, (struct sockaddr *)&u, ul) ? (errno == EADDRINUSE ? "EADDRINUSE" : strerror(errno)) : "bound");
  fcntl(srv, F_SETFL, O_NONBLOCK);  // and nothing came of it: no connection waiting
  printf("pending %s\n", accept(srv, NULL, NULL) < 0 && errno == EAGAIN ? "none" : "one");
  int d = dup(srv);  // the socket open by another fd: still its name
  close(a); close(c); close(srv);
  printf("dup left %s\n", bind(again, (struct sockaddr *)&u, ul) && errno == EADDRINUSE ? "EADDRINUSE" : "bound");
  close(d);
  printf("after close %s\n", bind(again, (struct sockaddr *)&u, ul) ? strerror(errno) : "bound");
  struct sockaddr_un none;  // a name nothing has: refused, as on Linux
  socklen_t nl = name(&none, "dockless.none");
  int n = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("unbound %s\n", connect(n, (struct sockaddr *)&none, nl) && errno == ECONNREFUSED ? "ECONNREFUSED" : strerror(errno));
  // a bound socket sent, the message read with no room for it: dropped, and the name free once closed here
  int sp[2], held = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un dn;
  socklen_t dnl = name(&dn, "dockless.dropped");
  socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
  bind(held, (struct sockaddr *)&dn, dnl);
  char x = 'x', cb[CMSG_SPACE(sizeof(int))] = {0}, rb;
  struct iovec xo = {&x, 1}, ri = {&rb, 1};
  struct msghdr sm = {.msg_iov = &xo, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb}, rm = {.msg_iov = &ri, .msg_iovlen = 1};
  struct cmsghdr *ch = CMSG_FIRSTHDR(&sm);
  ch->cmsg_level = SOL_SOCKET; ch->cmsg_type = SCM_RIGHTS; ch->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(ch), &held, sizeof held);
  sendmsg(sp[0], &sm, 0);
  recvmsg(sp[1], &rm, 0);
  close(held);
  int nb = socket(AF_UNIX, SOCK_STREAM, 0);
  printf("dropped %s\n", bind(nb, (struct sockaddr *)&dn, dnl) ? strerror(errno) : "bound");
  int dg = socket(AF_UNIX, SOCK_DGRAM, 0);
  char one = 'x';
  struct iovec io = {&one, 1};
  struct msghdr m = {.msg_name = &none, .msg_namelen = nl, .msg_iov = &io, .msg_iovlen = 1};
  printf("unbound sendmsg %s\n", sendmsg(dg, &m, 0) < 0 && errno == ECONNREFUSED ? "ECONNREFUSED" : strerror(errno));
  return 0;
}

// unix sockets at paths up to Linux's 108 bytes, whatever the host path under them is: bind, listen,
// connect, a datagram sent to one, and the names getsockname, getpeername and accept give back
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static socklen_t at(struct sockaddr_un *u, const char *p) {
  memset(u, 0, sizeof *u);
  u->sun_family = AF_UNIX;
  strncpy(u->sun_path, p, sizeof u->sun_path);
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(p) + 1);
}

static void one(int len) {
  char dir[128] = "/tmp/", path[128];
  // a directory whose socket's path is len + 24 bytes (Linux takes up to 107 and the NUL)
  memset(dir + 5, 'd', len);
  dir[5 + len] = 0;
  mkdir(dir, 0755);
  snprintf(path, sizeof path, "%s/%s", dir, "sock-xxxxxxxxxxxxx");
  struct sockaddr_un u, g;
  socklen_t ul = at(&u, path), gl;
  int l = socket(AF_UNIX, SOCK_STREAM, 0);
  int b = bind(l, (void *)&u, ul);
  printf("bind %zu %s\n", strlen(path), b ? strerror(errno) : "ok");
  listen(l, 1);
  gl = sizeof g;
  getsockname(l, (void *)&g, &gl);
  printf("getsockname %s\n", !strcmp(g.sun_path, path) ? "same" : g.sun_path);
  int c = socket(AF_UNIX, SOCK_STREAM, 0);
  int r = connect(c, (void *)&u, ul);
  printf("connect %s\n", r ? strerror(errno) : "ok");
  gl = sizeof g;
  getpeername(c, (void *)&g, &gl);
  printf("getpeername %s\n", !strcmp(g.sun_path, path) ? "same" : g.sun_path);
  int a = accept(l, NULL, NULL);
  write(c, "hi", 2);
  char buf[4] = {0};
  read(a, buf, 2);
  printf("stream %s\n", buf);
  // a datagram socket bound there, sent to by its path
  char dpath[128];
  snprintf(dpath, sizeof dpath, "%s/%s", dir, "dgram-xxxxxxxxxxxx");
  int d = socket(AF_UNIX, SOCK_DGRAM, 0), s = socket(AF_UNIX, SOCK_DGRAM, 0);
  ul = at(&u, dpath);
  printf("dgram bind %s\n", bind(d, (void *)&u, ul) ? strerror(errno) : "ok");
  printf("sendto %zd\n", sendto(s, "yo", 2, 0, (void *)&u, ul));
  struct sockaddr_un from;
  socklen_t fl = sizeof from;
  memset(buf, 0, sizeof buf);
  recvfrom(d, buf, 2, MSG_DONTWAIT, (void *)&from, &fl);
  printf("recvfrom %s\n", buf);
  unlink(path); unlink(dpath);
  rmdir(dir);
  close(l); close(c); close(a); close(d); close(s);
}

// whether what getsockname (or getpeername) gives for s is path
static int is(int s, int peer, const char *path) {
  struct sockaddr_un g;
  socklen_t gl = sizeof g;
  memset(&g, 0, sizeof g);
  return !(peer ? getpeername(s, (void *)&g, &gl) : getsockname(s, (void *)&g, &gl)) && !strcmp(g.sun_path, path);
}

// sockets of one name in three directories, all bound at once: each one's own path given back, by its listener, a
// client, the connection accepted and a datagram's sender; also after the directories' other sockets came
static void namesakes(void) {
  enum { DIRS = 3, MORE = 100 };
  char dir[DIRS][90], path[DIRS][108], dg[DIRS][108], more[MORE][108];
  int l[DIRS], c[DIRS], a[DIRS], d[DIRS], m[MORE], own = 0, peer = 0, accepted = 0, from = 0, later = 0;
  struct sockaddr_un u;
  for (int k = 0; k < DIRS; k++) {
    memset(dir[k], 'a' + k, sizeof dir[k]);
    memcpy(dir[k], "/tmp/", 5);
    dir[k][80] = 0;
    mkdir(dir[k], 0755);
    snprintf(path[k], sizeof path[k], "%s/same.sock", dir[k]);
    snprintf(dg[k], sizeof dg[k], "%s/same.dgram", dir[k]);
    unlink(path[k]); unlink(dg[k]);
    l[k] = socket(AF_UNIX, SOCK_STREAM, 0);
    d[k] = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (bind(l[k], (void *)&u, at(&u, path[k])) || listen(l[k], 4) || bind(d[k], (void *)&u, at(&u, dg[k]))) printf("bind %s\n", strerror(errno));
  }
  for (int k = 0; k < DIRS; k++) {
    c[k] = socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(c[k], (void *)&u, at(&u, path[k]))) printf("connect %s\n", strerror(errno));
    a[k] = accept(l[k], NULL, NULL);
    own += is(l[k], 0, path[k]) && is(d[k], 0, dg[k]);
    peer += is(c[k], 1, path[k]);
    accepted += is(a[k], 0, path[k]);
    int to = (k + 1) % DIRS;  // (each sends to the next)
    struct sockaddr_un s;
    socklen_t sl = sizeof s;
    char b;
    memset(&s, 0, sizeof s);
    sendto(d[k], "x", 1, 0, (void *)&u, at(&u, dg[to]));
    from += recvfrom(d[to], &b, 1, MSG_DONTWAIT, (void *)&s, &sl) == 1 && !strcmp(s.sun_path, dg[k]);
  }
  for (int k = 0; k < MORE; k++) {
    snprintf(more[k], sizeof more[k], "%s/more-%d", dir[0], k);
    unlink(more[k]);
    m[k] = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(m[k], (void *)&u, at(&u, more[k]))) printf("bind %s\n", strerror(errno));
  }
  for (int k = 0; k < MORE; k++) later += is(m[k], 0, more[k]);
  for (int k = 0; k < DIRS; k++) later += is(l[k], 0, path[k]);
  printf("namesakes own=%d peer=%d accepted=%d from=%d later=%d\n", own, peer, accepted, from, later);
  for (int k = 0; k < MORE; k++) { close(m[k]); unlink(more[k]); }
  for (int k = 0; k < DIRS; k++) { close(l[k]); close(c[k]); close(a[k]); close(d[k]); unlink(path[k]); unlink(dg[k]); rmdir(dir[k]); }
}

// three of a name so long that it leaves the host's address next to no room
static void longname(void) {
  char path[3][108], name[101];
  int s[3], own = 0;
  memset(name, 'n', 100);
  name[100] = 0;
  struct sockaddr_un u;
  for (int k = 0; k < 3; k++) {
    snprintf(path[k], sizeof path[k], "/%d/", k + 1);
    mkdir(path[k], 0755);
    strcat(path[k], name);
    unlink(path[k]);
    s[k] = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(s[k], (void *)&u, at(&u, path[k]))) printf("bind %s\n", strerror(errno));
  }
  for (int k = 0; k < 3; k++) own += is(s[k], 0, path[k]);
  printf("longname own=%d\n", own);
  for (int k = 0; k < 3; k++) { close(s[k]); unlink(path[k]); path[k][2] = 0; rmdir(path[k]); }
}

// two containers with /s shared: one listens in two of its directories, the other connects to the second alone
static int serve(void) {
  struct sockaddr_un u;
  int s[2];
  for (int k = 0; k < 2; k++) {
    mkdir(k ? "/s/b" : "/s/a", 0755);
    s[k] = socket(AF_UNIX, SOCK_STREAM, 0);
    if (bind(s[k], (void *)&u, at(&u, k ? "/s/b/sock" : "/s/a/sock")) || listen(s[k], 1)) printf("bind %s\n", strerror(errno));
  }
  close(open("/s/ready", O_CREAT | O_WRONLY, 0644));
  alarm(30);
  return accept(s[1], NULL, NULL) < 0;
}
static int call(void) {
  struct sockaddr_un u;
  for (int k = 0; k < 600 && access("/s/ready", F_OK); k++) usleep(50000);
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (connect(s, (void *)&u, at(&u, "/s/b/sock"))) printf("connect %s\n", strerror(errno));
  printf("shared peer=%d\n", is(s, 1, "/s/b/sock"));
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 1) return strcmp(argv[1], "serve") ? call() : serve();
  one(10);
  one(80);
  namesakes();
  longname();
  return 0;
}

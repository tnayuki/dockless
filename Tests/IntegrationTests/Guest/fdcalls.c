// Descriptors and what is told of their files, in a tmpfs mount argv[1] of 1 MiB, as Linux answers them: O_TMPFILE's
// (its flags, its mappings after linkat, the mount's limit, more than a few), epoll with a pipe not writable yet,
// O_PATH's fcntl calls, O_ASYNC on a file, dnotify by the table that asked, inotify's events in time and of files
// still there, fdinfo, groups by interface, and an i386 program's getgroups16 and old IPC_INFO
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#define E(call) ((call) < 0 ? strerror(errno) : "ok")

static int name_it(int fd, const char *to) {
  char p[64];
  snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
  return linkat(AT_FDCWD, p, AT_FDCWD, to, AT_SYMLINK_FOLLOW);
}
static void events(int in) {
  static const char *const n[] = {"A", "M", "T", "CW", "CN", "O", "MF", "MT", "C", "D", "DS", "MS"};
  char buf[4096];
  long got = read(in, buf, sizeof buf);
  for (long at = 0; at < got;) {
    struct inotify_event *e = (struct inotify_event *)(buf + at);
    printf(" %d:", e->wd);
    for (int k = 0; k < 12; k++) if (e->mask & (1u << k)) printf("%s", n[k]);
    printf("%s%s%s%s", e->mask & IN_IGNORED ? "I" : "", e->mask & IN_ISDIR ? "/" : "", e->len ? ":" : "", e->len ? e->name : "");
    at += (long)sizeof *e + e->len;
  }
  printf(";");
}
static volatile int sigio;
static void on_io(int s) { (void)s; sigio++; }

static void tmpfiles(void) {
  static char big[1 << 19];
  char c = 0;
  int f = open(".", O_TMPFILE | O_WRONLY | O_APPEND, 0600);
  struct stat st;
  write(f, "ab", 2);
  pwrite(f, "c", 1, 0);
  fstat(f, &st);
  printf("tmpfile read %s size %ld links %ld cloexec %d", E(pread(f, &c, 1, 0)), (long)st.st_size, (long)st.st_nlink, fcntl(f, F_GETFD));
  close(f);
  f = open(".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
  printf(" %d", fcntl(f, F_GETFD));
  int dir = O_DIRECTORY;
  printf(" flags %s, %s\n", E(open(".", O_TMPFILE | O_CREAT | O_RDWR, 0600)), E(open(".", (O_TMPFILE & ~dir) | O_RDWR, 0600)));
  // a mapping made before linkat and the file's name after: one file
  ftruncate(f, 4096);
  char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
  m[0] = 'x';
  msync(m, 4096, MS_SYNC);
  const char *l = E(name_it(f, "named"));
  m[1] = 'y';
  msync(m, 4096, MS_SYNC);
  char b[3] = {0};
  int n = open("named", O_RDWR);
  read(n, b, 2);
  pwrite(n, "z", 1, 2);
  fstat(f, &st);
  printf("linked %s %s %c links %ld elsewhere", l, b, m[2], (long)st.st_nlink);
  close(f);
  f = open(".", O_TMPFILE | O_RDWR, 0600);
  printf(" %s\n", E(name_it(f, "/tmp/fdcalls-elsewhere")));
  // the mount's 1 MiB, unnamed files' and a zeroed range's bytes in it too
  printf("limit %s", E(write(f, big, sizeof big)));
  printf(" %s", E(write(f, big, sizeof big)));
  close(f);
  unlink("named");
  f = open("z", O_CREAT | O_RDWR, 0600);
  int g = open("z2", O_CREAT | O_RDWR, 0600);
  write(f, "1", 1);
  printf(" zeroed %s", E(fallocate(f, 0x10, 0, 1 << 20)));
  printf(" %s\n", E(write(g, "x", 1)));
  close(f); close(g); unlink("z"); unlink("z2");
  int many[80], made = 0;
  for (int k = 0; k < 80; k++) many[k] = open(".", O_TMPFILE | O_RDWR, 0600);
  for (int k = 0; k < 80; k++) {
    char to[16];
    snprintf(to, sizeof to, "m%d", k);
    made += !name_it(many[k], to) && !unlink(to);
    close(many[k]);
  }
  printf("many %d", made);
  // in a set-group-ID directory: its group, its link's text there, no link to count by that link either
  mkdir("sg", 0755);
  chown("sg", 0, 321);
  chmod("sg", 02755);
  f = open("sg", O_TMPFILE | O_RDWR, 0600);
  fstat(f, &st);
  char p[64], t[256] = {0};
  snprintf(p, sizeof p, "/proc/self/fd/%d", f);
  readlink(p, t, sizeof t - 1);
  struct stat by;
  stat(p, &by);
  printf(" group %d links %ld %ld in %d\n", (int)st.st_gid, (long)st.st_nlink, (long)by.st_nlink, strstr(t, "/sg/#") != NULL);
  close(f);
  rmdir("sg");
}

static void epolls(void) {
  int w[2], r1[2], r2[2], ep = epoll_create1(0);
  struct epoll_event ev = {.events = EPOLLOUT, .data.u32 = 1}, got[4];
  pipe2(w, O_NONBLOCK); pipe(r1); pipe(r2);
  fcntl(w[1], F_SETPIPE_SZ, 4096);
  while (write(w[1], "x", 1) == 1) {}
  epoll_ctl(ep, EPOLL_CTL_ADD, w[1], &ev);
  ev.events = EPOLLIN; ev.data.u32 = 2;
  epoll_ctl(ep, EPOLL_CTL_ADD, r1[0], &ev);
  write(r1[1], "x", 1);
  int n = epoll_wait(ep, got, 2, 0);
  printf("epoll level %d %u", n, got[0].data.u32);
  epoll_ctl(ep, EPOLL_CTL_DEL, r1[0], NULL);
  printf(" none %d %d", epoll_wait(ep, got, 4, 0), epoll_wait(ep, got, 4, 30));
  ev.events = EPOLLIN | EPOLLET;
  epoll_ctl(ep, EPOLL_CTL_ADD, r1[0], &ev);
  ev.data.u32 = 3;
  epoll_ctl(ep, EPOLL_CTL_ADD, r2[0], &ev);
  write(r2[1], "x", 1);
  int a = epoll_wait(ep, got, 1, 0), at = got[0].data.u32, b = epoll_wait(ep, got, 1, 0), bt = got[0].data.u32;
  printf(" edge %d %d sum %d then %d", a, b, at + bt, epoll_wait(ep, got, 1, 0));
  if (!fork()) {
    char buf[4096];
    usleep(50000);
    read(w[0], buf, sizeof buf);
    _exit(0);
  }
  n = epoll_wait(ep, got, 4, -1);
  printf(" drained %d %u", n, got[0].data.u32);
  wait(NULL);
  // EPOLLONESHOT's one event not spent on a pipe not writable yet
  while (write(w[1], "x", 1) == 1) {}
  epoll_ctl(ep, EPOLL_CTL_DEL, r1[0], NULL);
  epoll_ctl(ep, EPOLL_CTL_DEL, r2[0], NULL);
  ev = (struct epoll_event){.events = EPOLLOUT | EPOLLONESHOT, .data.u32 = 4};
  epoll_ctl(ep, EPOLL_CTL_MOD, w[1], &ev);
  int none = epoll_wait(ep, got, 4, 0);
  if (!fork()) {
    char buf[4096];
    usleep(50000);
    read(w[0], buf, sizeof buf);
    _exit(0);
  }
  n = epoll_wait(ep, got, 4, 5000);
  printf(" oneshot %d %d %u then %d\n", none, n, got[0].data.u32, epoll_wait(ep, got, 4, 0));
  wait(NULL);
}

static void fcntls(void) {
  int o = open(".", O_PATH);
  printf("opath %s", E(fcntl(o, F_SETOWN, getpid())));
  printf(", %s", E(fcntl(o, F_GETOWN)));
  printf(", %s", E(fcntl(o, F_SETSIG, SIGIO)));
  printf(", %s\n", E(fcntl(o, F_NOTIFY, DN_CREATE)));
  signal(SIGIO, on_io);
  int f = open("async", O_CREAT | O_RDWR, 0600);
  write(f, "x", 1);
  fcntl(f, F_SETOWN, getpid());
  const char *s = E(fcntl(f, F_SETFL, O_ASYNC));
  usleep(50000);
  printf("async %s %d %d", s, !!(fcntl(f, F_GETFL) & O_ASYNC), sigio);
  close(f);
  unlink("async");
  // dnotify: gone with any close of the directory in the table that asked, a duplicate left or not; on the root's too
  int d = open(".", O_RDONLY), d2 = dup(d);
  fcntl(d, F_NOTIFY, DN_CREATE | DN_MULTISHOT);
  close(open("n1", O_CREAT | O_WRONLY, 0600));
  int before = sigio;
  close(d);
  close(open("n2", O_CREAT | O_WRONLY, 0600));
  printf(" dnotify %d %d", before, sigio);
  close(d2);
  unlink("n1"); unlink("n2");
  mkdir("/tmp/fdcalls-dir", 0700);
  d = open("/tmp/fdcalls-dir", O_RDONLY);
  printf(" root %s\n", E(fcntl(d, F_NOTIFY, DN_CREATE)));
  close(d);
  rmdir("/tmp/fdcalls-dir");
  int c1 = open("/tmp/fdcalls-made", O_CREAT | O_EXCL | O_RDWR, 0600), c2 = open("/tmp/fdcalls-made", O_CREAT | O_RDWR, 0600);
  printf("created %d %d", fcntl(c1, 1028, 0), fcntl(c2, 1028, 0));
  unlink("/tmp/fdcalls-made");
  // one refused, no descriptor free: nothing of it left to the next
  struct rlimit was, few;
  getrlimit(RLIMIT_NOFILE, &was);
  few = was;
  few.rlim_cur = (rlim_t)dup(0);
  close((int)few.rlim_cur);
  setrlimit(RLIMIT_NOFILE, &few);
  const char *none = E(open("/tmp/fdcalls-made", O_CREAT | O_RDWR, 0600));
  setrlimit(RLIMIT_NOFILE, &was);
  int e = eventfd(0, 0);
  printf(" refused %s %d", none, fcntl(e, 1028, 0));
  close(e);
  unlink("/tmp/fdcalls-made");
  // a device's descriptor opened again by its link: the device, whatever has its name by now
  mknod("nul", S_IFCHR | 0666, makedev(1, 3));
  int n = open("nul", O_RDWR);
  struct stat st;
  chmod("nul", 0620);
  char p[64], b[8];
  snprintf(p, sizeof p, "/proc/self/fd/%d", n);
  stat(p, &st);
  printf(" device %o", (unsigned)st.st_mode & 07777);
  rename("nul", "nul2");
  int r = open("nul", O_CREAT | O_RDWR, 0600), q[2], q2[2];
  write(r, "not it", 6);
  int again = open(p, O_RDONLY);
  fstat(again, &st);
  printf(" %ld %d mode %d\n", (long)read(again, b, sizeof b), S_ISCHR(st.st_mode), fcntl(again, F_GETFL) & O_ACCMODE);
  close(again); close(r); close(n);
  // (between two pipes no offset to check the length against)
  pipe(q); pipe(q2);
  write(q[1], "12345", 5);
  printf("pipes %ld\n", (long)splice(q[0], NULL, q2[1], NULL, (size_t)-1, SPLICE_F_NONBLOCK));
  close(q[0]); close(q[1]); close(q2[0]); close(q2[1]);
  unlink("nul"); unlink("nul2");
}

static void notices(void) {
  int in = inotify_init1(IN_NONBLOCK);
  mkdir("w", 0700);
  inotify_add_watch(in, "w", IN_OPEN);
  int f = open("w/f", O_CREAT | O_RDWR, 0600);
  int fw = inotify_add_watch(in, "w/f", IN_OPEN | IN_ATTRIB | IN_MODIFY | IN_DELETE_SELF | IN_MOVE_SELF);  // (not told of the open before)
  chmod("w/f", 0640);
  inotify_rm_watch(in, fw);  // (told of the chmod before)
  printf("in time"); events(in);
  close(f);
  // a second link's file replaced, then one unlinked while open: there still, until its last close
  link("w/f", "w/g");
  close(open("w/new", O_CREAT | O_WRONLY, 0600));
  int gw = inotify_add_watch(in, "w/g", IN_ATTRIB | IN_MODIFY | IN_DELETE_SELF);
  rename("w/new", "w/f");
  truncate("w/g", 5);
  printf(" links %d", gw > 0); events(in);
  f = open("w/g", O_RDWR);
  unlink("w/g");
  printf(" open"); events(in);
  write(f, "x", 1);
  close(f);
  printf(" closed"); events(in);
  read(in, &(char[4096]){0}, 4096);
  // O_TRUNC without O_CREAT; two names exchanged, and one renamed to itself
  close(in);
  in = inotify_init1(IN_NONBLOCK);
  close(open("w/h", O_CREAT | O_WRONLY, 0600));
  int t = open("w/f", O_RDWR);
  write(t, "abc", 3);
  close(t);
  inotify_add_watch(in, "w/f", IN_MODIFY | IN_MOVE_SELF);
  inotify_add_watch(in, "w/h", IN_MOVE_SELF);
  inotify_add_watch(in, "w", IN_MOVE);
  close(open("w/f", O_RDWR | O_TRUNC));
  printf("\ntrunc"); events(in);
  syscall(SYS_renameat2, AT_FDCWD, "w/f", AT_FDCWD, "w/h", 2);
  printf(" exchange"); events(in);
  rename("w/f", "w/f");
  printf(" itself"); events(in);
  close(in);
  in = inotify_init1(IN_NONBLOCK);
  inotify_add_watch(in, ".", IN_OPEN | IN_CLOSE);
  close(open(".", O_RDONLY));
  printf(" root"); events(in);
  printf("\n");
  close(in);
  // an O_TMPFILE file named while watched, gone with its last close; a one-shot watch spent, then one added
  in = inotify_init1(IN_NONBLOCK);
  inotify_add_watch(in, "w", IN_CREATE);
  t = open("w", O_TMPFILE | O_RDWR, 0600);
  name_it(t, "w/t");
  inotify_add_watch(in, "w/t", IN_ATTRIB | IN_DELETE_SELF);
  unlink("w/t");
  printf("named"); events(in);
  close(t);
  printf(" closed"); events(in);
  int one = inotify_add_watch(in, "w/f", IN_OPEN | IN_ONESHOT);
  close(open("w/f", O_RDONLY));
  int next = inotify_add_watch(in, "w/f", IN_OPEN | IN_MASK_ADD);
  printf(" oneshot %d", next - one); events(in);
  printf("\n");
  close(in);
  unlink("w/f"); unlink("w/h"); rmdir("w");
}

static void infos(void) {
  char p[64], line[128];
  struct stat st;
  int f = open("/tmp/fdcalls-info", O_CREAT | O_RDWR, 0600);
  write(f, "abc", 3);
  fstat(f, &st);
  snprintf(p, sizeof p, "/proc/self/fdinfo/%d", f);
  FILE *i = fopen(p, "r");
  long long pos = -1;
  unsigned long long ino = 0;
  while (i && fgets(line, sizeof line, i)) { sscanf(line, "pos: %lld", &pos); sscanf(line, "ino: %llu", &ino); }
  if (i) fclose(i);
  unlink("/tmp/fdcalls-info");
#ifdef __i386__
  ino = st.st_ino;  // (its stat's is folded to 32 bits)
#endif
  // a process that looked at its own, reaped: gone from /proc
  pid_t c = fork();
  if (!c) _exit(open("/proc/self/fdinfo/0", O_RDONLY) < 0);
  int ws;
  waitpid(c, &ws, 0);
  snprintf(p, sizeof p, "%d", c);
  int seen = 0;
  DIR *d = opendir("/proc");
  for (struct dirent *e; d && (e = readdir(d));) seen += !strcmp(e->d_name, p);
  printf("fdinfo %lld %d reaped %d %d\n", pos, ino == st.st_ino, ws, seen);
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct ip_mreqn g = {.imr_ifindex = 43210};
  inet_aton("224.1.2.3", &g.imr_multiaddr);
  printf("group %s", E(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &g, sizeof g)));
  g.imr_ifindex = 1;
  printf(", %s", E(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &g, sizeof g)));
  g.imr_ifindex = 0;
  inet_aton("127.0.0.1", &g.imr_address);
  printf(", %s\n", E(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &g, sizeof g)));
  // i386: getgroups16 writes what it returns, no more; the old shminfo in five ints
  int groups = 1, shm = 1;
#ifdef __i386__
  unsigned short gs[4] = {7, 7, 7, 7};
  setgroups(1, &(gid_t){5});
  int n = (int)syscall(80, 4, gs);
  for (int k = n; k < 4; k++) groups &= n == 1 && gs[0] == 5 && gs[k] == 7;
  int info[8] = {0, 0, 0, 0, 0, 7, 7, 7};
  shm = (int)syscall(396, 0, 3, info) >= 0 && info[1] == 1 && info[2] > 0 && info[5] == 7;
#endif
  printf("i386 %d %d\n", groups, shm);
}

int main(int argc, char **argv) {
  if (argc < 2 || chdir(argv[1])) return 1;
  umask(0);
  tmpfiles();
  epolls();
  fcntls();
  notices();
  infos();
  return 0;
}

// Calls on names that are no plain files, in directory argv[1], as Linux answers them: a device mknod makes
// (its stat, its directory's entry, what opening it reaches), a socket's file made by mknod;
// name_to_handle_at's handle and its errors; the namespaces of /proc/<pid>/ns and their ioctls;
// a multicast group on a stream socket; setgroups' errors; an internet socket bound to a long unix path.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>

#define E(call) ((call) < 0 ? strerror(errno) : "ok")

static void node(const char *name, mode_t mode, dev_t dev) {
  struct stat st = {0};
  const char *made = E(mknod(name, mode, dev));
  lstat(name, &st);
  int type = -1;
  DIR *d = opendir(".");
  for (struct dirent *e; d && (e = readdir(d));) if (!strcmp(e->d_name, name)) type = e->d_type;
  if (d) closedir(d);
  printf("%s: %s %o %u,%u entry %d", name, made, st.st_mode, major(st.st_rdev), minor(st.st_rdev), type);
  struct statx sx = {0};
  statx(AT_FDCWD, name, AT_SYMLINK_NOFOLLOW, STATX_BASIC_STATS, &sx);
  printf(" statx %o %u,%u", sx.stx_mode, sx.stx_rdev_major, sx.stx_rdev_minor);
  char c = 'x';
  int fd = open(name, O_RDWR);
  printf(" open %s", E(fd));
  if (fd >= 0) printf(" %zd %zd %d", write(fd, "w", 1), read(fd, &c, 1), c);
  if (fd >= 0) {  // (the descriptor's file the node itself, not another device)
    struct stat fs = {0};
    char p[64], l[4096] = "";
    fstat(fd, &fs);
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    readlink(p, l, sizeof l - 1);
    char *n = strrchr(l, '/');
    printf(" own %d %d", fs.st_ino == st.st_ino && fs.st_mode == st.st_mode, n && !strcmp(n + 1, name));
  }
  if (fd >= 0) close(fd);
  printf(" again %s xattr %s", E(mknod(name, mode, dev)), E(setxattr(name, "user.a", "v", 1, 0)));
  printf(" gone %s\n", E(unlink(name)));
}

int main(int argc, char **argv) {
  if (argc < 2 || chdir(argv[1])) return 1;
  umask(0);
  node("null", S_IFCHR | 0640, makedev(1, 3));
  node("zero", S_IFCHR | 0666, makedev(1, 5));
  node("loop", S_IFBLK | 0600, makedev(7, 300));
  node("sock", S_IFSOCK | 0777, 0);

  struct { unsigned bytes; int type; unsigned char h[128]; } a = {.bytes = 0}, b = {.bytes = 128}, c = {.bytes = 128}, big = {.bytes = 129};
  int id = -1, id2 = -1;
  close(open("file", O_CREAT | O_WRONLY, 0600));
#define H(d, p, h, i, f) E(syscall(SYS_name_to_handle_at, d, p, h, i, f))
  printf("handle %s %u", H(AT_FDCWD, "file", &a, &id, 0), a.bytes);
  printf(" %s", H(AT_FDCWD, "file", &b, &id, 0));
  int fd = open("file", O_RDONLY);
  printf(" %s same %d %d", H(fd, "", &c, &id2, AT_EMPTY_PATH), b.bytes == c.bytes && b.type == c.type && !memcmp(b.h, c.h, b.bytes), id == id2);
  printf(" %s", H(AT_FDCWD, ".", &c, &id2, 0));
  printf(" differ %d\n", !!memcmp(b.h, c.h, b.bytes));
  printf("handle errors %s,", H(-1, "file", &b, &id, 0));
  printf(" %s,", H(fd, "file", &b, &id, 0));
  printf(" %s,", H(AT_FDCWD, (char *)8, &b, &id, 0));
  printf(" %s,", H(AT_FDCWD, "file", (void *)8, &id, 0));
  printf(" %s,", H(AT_FDCWD, "file", &big, &id, 0));
  printf(" %s,", H(AT_FDCWD, "file", &b, (int *)8, 0));
  printf(" %s,", H(AT_FDCWD, "file", &b, &id, -1));
  printf(" %s,", H(AT_FDCWD, "", &b, &id, 0));
  b.bytes = 128;
  printf(" fid %s,", H(AT_FDCWD, "/proc/filesystems", &b, &id, 0x200));
  printf(" %s\n", H(AT_FDCWD, "file", &b, &id, 0x202));
  close(fd);
  unlink("file");

  char l[64] = "", want[64], p[64];
  struct stat st;
  long n = readlink("/proc/self/ns/uts", l, sizeof l - 1);
  int uts = open("/proc/self/ns/uts", O_RDONLY), user = open("/proc/self/ns/user", O_RDONLY), un = 0;
  snprintf(p, sizeof p, "/proc/%d/ns", getppid() > 0 ? getppid() : 1);
  fstat(uts, &st);
  snprintf(want, sizeof want, "uts:[%llu]", (unsigned long long)st.st_ino);
  unsigned uid = 7;
  DIR *d = opendir("/proc/self/ns");
  while (d && readdir(d)) un++;
  if (d) closedir(d);
  printf("ns %d %d %d", n > 0 && !strcmp(l, want), un, stat(p, &st));
  printf(" %s,", E(ioctl(uts, 0xb702)));
  printf(" %s,", E(ioctl(uts, 0xb704, &uid)));
  printf(" %s,", E(ioctl(user, 0xb701)));
  printf(" %s,", E(ioctl(user, 0xb702)));
  printf(" %x %s %u", ioctl(uts, 0xb703), E(ioctl(user, 0xb704, &uid)), uid);
  int owner = ioctl(uts, 0xb701);
  struct stat s1 = {0}, s2 = {0};
  fstat(owner, &s1); fstat(user, &s2);
  printf(" owner %d %s\n", owner >= 0 && s1.st_ino == s2.st_ino, E(ioctl(0, 0xb703)));

  struct group_req g = {.gr_interface = 1};
  struct sockaddr_in *ga = (struct sockaddr_in *)&g.gr_group;
  ga->sin_family = AF_INET;
  inet_aton("224.0.0.0", &ga->sin_addr);
  int s = socket(AF_INET, SOCK_STREAM, 0);
  printf("group %s", E(setsockopt(s, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g)));
  printf(", %s", E(setsockopt(s, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g)));
  printf(", %s", E(setsockopt(s, IPPROTO_IP, MCAST_JOIN_GROUP, &g, sizeof g)));
  printf(", %s\n", E(setsockopt(s, IPPROTO_IP, MCAST_LEAVE_GROUP, &g, sizeof g)));

#ifdef __i386__
#define SETGROUPS 81  // (the 16-bit ids')
#else
#define SETGROUPS SYS_setgroups
#endif
  printf("setgroups %s", E(syscall(SETGROUPS, 65537, l)));
  printf(", %s\n", E(syscall(SETGROUPS, 65536, (void *)8)));
  struct sockaddr_un ua = {.sun_family = AF_UNIX};
  memset(ua.sun_path, 'a', 90);  // (longer, the root's path before it, than the Mac's sun_path)
  ua.sun_path[0] = '/';
  printf("bind %s\n", E(bind(s, (struct sockaddr *)&ua, sizeof ua)));
  return 0;
}

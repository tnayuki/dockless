// The guest boundary: what a container's code hands dockless must not reach past its own fds, address
// space, root and mounts. Prints one token per check; tests/run.sh compares the line.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void tok(const char *name, int ok) { printf("%s%s ", name, ok ? "" : "!"); }

int main(void) {
  char buf[64];
  // fd numbers out of range
  tok("fdhigh", syscall(SYS_fcntl, (1L << 40) | 0, F_GETFD) >= 0 || errno == EBADF);
  tok("dupneg", syscall(SYS_fcntl, 0, F_DUPFD, -5L) < 0 && errno == EINVAL);
  tok("dup3big", syscall(SYS_dup3, 0, 1L << 31, 0) < 0 && errno == EBADF);
  // addresses above the 48-bit space
  tok("munmap", syscall(SYS_munmap, 1UL << 50, 4096) < 0);
  tok("mmapwrap", syscall(SYS_mmap, ~0UL & ~4095UL, 8192, PROT_READ, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) < 0);
  tok("mprotect", syscall(SYS_mprotect, 1UL << 52, 4096, PROT_READ) < 0);
  tok("affinity", syscall(SYS_sched_getaffinity, 0, 1UL << 40, buf) == 8);
  // many never-mapped regions named in calls: the window takes their slots back
  int fd = open("/etc/hostname", O_RDONLY);
  int efault = 1;
  for (unsigned long i = 1; i < 1200; i++) efault &= syscall(SYS_pread64, fd, (void *)((i + 4096) << 30), 1, 0) < 0 && errno == EFAULT;
  tok("nowhere", efault);
  char *p = mmap((void *)(3000UL << 30), 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  tok("slots", p != MAP_FAILED && pread(fd, p, 1, 0) == 1);
  // paths: .. from /proc stays in the root, a file made that way too; a file is no base; /proc names are fixed
  int d = open("/proc/self", O_RDONLY | O_DIRECTORY);
  int e = openat(d, "../../../../../etc/hostname", O_RDONLY);
  tok("procdotdot", e >= 0 && read(e, buf, 1) == 1);
  tok("filebase", openat(fd, "x", O_RDONLY) < 0 && errno == ENOTDIR);
  tok("procup", open("/proc/1/../../../../tmp/zz", O_RDONLY | O_CREAT, 0600) >= 0 && !unlink("/tmp/zz"));
  tok("procname", open("/proc/1/zz", O_RDONLY | O_CREAT, 0600) < 0 && open("/proc/zz", O_RDONLY | O_CREAT, 0600) < 0);
  tok("nofollowdir", open("/etc/", O_RDONLY | O_NOFOLLOW | O_DIRECTORY) >= 0);
  tok("mkdirroot", mkdir("/", 0755) < 0 && errno == EEXIST);
  tok("readlinkroot", readlink("/", buf, sizeof buf) < 0 && errno == EINVAL);
  // fds made inside calls, and passed over a socket
  int sv[2], pp[2];
  int paired = !socketpair(AF_UNIX, SOCK_STREAM, 0, sv) && !pipe2(pp, O_CLOEXEC);
  tok("pair", paired);
  if (!paired) { printf("\n"); return 1; }  // the checks below need both
  char c = 'x', cb[CMSG_SPACE(4)] = {0};
  struct iovec io = {&c, 1};
  struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = cb, .msg_controllen = sizeof cb};
  struct cmsghdr *h = CMSG_FIRSTHDR(&m);
  h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(4); memcpy(CMSG_DATA(h), &pp[1], 4);
  int got = -1;
  if (sendmsg(sv[0], &m, 0) == 1) {  // (a failed send would leave the receive waiting)
    memset(cb, 0, sizeof cb); m.msg_controllen = sizeof cb;
    if (recvmsg(sv[1], &m, MSG_DONTWAIT) == 1 && (h = CMSG_FIRSTHDR(&m)) && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(4))
      memcpy(&got, CMSG_DATA(h), 4);
  }
  char r2[3] = {0};
  tok("rights", got >= 0 && write(got, "hi", 2) == 2 && read(pp[0], r2, 2) == 2 && !strcmp(r2, "hi"));
  struct pollfd pf = {pp[0], POLLIN, 0};
  write(pp[1], "z", 1);
  tok("ppoll", poll(&pf, 1, 100) == 1 && (pf.revents & POLLIN) && pf.fd == pp[0]);
  struct pollfd nv = {777, POLLIN, 0};
  tok("pollnval", poll(&nv, 1, -1) == 1 && nv.revents == POLLNVAL);
  tok("pollnull", syscall(SYS_ppoll, NULL, 1, NULL, NULL, 8) < 0 && errno == EFAULT);
  mkfifo("/tmp/ff", 0600);
  tok("fifotrunc", truncate("/tmp/ff", 0) < 0 && errno == EINVAL);
  printf("\n");
  return 0;
}

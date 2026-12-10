// Directory listings (getdents64), ioctls on files (a terminal's are vm/tty.c's), and closing an fd with what this
// layer kept for it.
#include "sys.h"

DIR *dirs[4096];
int64_t do_getdents64(int fd, char *buf, size_t n) {
  if (fd < 0 || fd >= 4096) return -9;
  if (!dirs[fd]) {
    int d = dup(fd);
    if (d < 0) return R(-1);
    dirs[fd] = fdopendir(d);
    if (!dirs[fd]) { close(d); return R(-1); }
  }
  DIR *dp = dirs[fd];
  size_t off = 0;
  for (;;) {
    long pos = telldir(dp);
    errno = 0;
    struct dirent *e = readdir(dp);
    if (!e) break;
    size_t nl = strlen(e->d_name);
    size_t rec = (19 + nl + 1 + 7) & ~7ul;
    if (off + rec > n) { seekdir(dp, pos); if (!off) return -22; break; }
    char *r = buf + off;
    *(uint64_t *)r = e->d_ino;
    *(int64_t *)(r + 8) = telldir(dp);
    *(uint16_t *)(r + 16) = rec;
    r[18] = e->d_type;
    memcpy(r + 19, e->d_name, nl + 1);
    off += rec;
  }
  return off;
}
void fd_closed(int fd) {
  memfd_closing(fd);
  if (fd >= 0 && fd < 4096 && dirs[fd]) { closedir(dirs[fd]); dirs[fd] = NULL; }
  sys_fd_place_clear(fd);
  so_forget(fd);
}

// The interfaces netlink shows (sys/net.c: lo 127.0.0.1/8, and eth0 with the container's address /16;
// indexes 1 and 2, MTU 65536), through the old ioctls on a socket: each answers for the one named in a
// struct ifreq (ENODEV for another; SIOCGIFCONF, which lists them, is vm/syscall.c's). eth0's hardware
// address is Docker's: 02:42 then the address.
static int64_t if_ioctl(int fd, unsigned long req, uint64_t arg) {
  struct stat st;
  if (fstat(fd, &st) || !S_ISSOCK(st.st_mode)) return -25;  // ENOTTY: not a socket
  uint32_t ip = net_my_ip();
  int nif = ip ? 2 : 1;
  char *r = gx(arg);
  int k = -1;
  if (req == 0x8910) k = *(int32_t *)(r + 16) - 1;  // SIOCGIFNAME: by index
  else if (!strncmp(r, "lo", 16)) k = 0;
  else if (!strncmp(r, "eth0", 16)) k = 1;
  if (k < 0 || k >= nif) return -19;  // ENODEV
  if (req == 0x8910) { memset(r, 0, 16); strcpy(r, k ? "eth0" : "lo"); return 0; }
  memset(r + 16, 0, 24);
  uint32_t addr = k ? ip : 0x7f000001, mask = k ? 0xffff0000 : 0xff000000;
  switch (req) {
    case 0x8913: *(int16_t *)(r + 16) = k ? 0x1043 : 0x49; break;  // SIOCGIFFLAGS: UP|BROADCAST|RUNNING|MULTICAST; UP|LOOPBACK|RUNNING
    case 0x8915: case 0x8919: case 0x891b: {  // SIOCGIFADDR, SIOCGIFBRDADDR (none for lo: 0.0.0.0), SIOCGIFNETMASK
      uint32_t v = req == 0x8915 ? addr : req == 0x891b ? mask : k ? (addr | ~mask) : 0;
      *(uint16_t *)(r + 16) = AF_INET;
      *(uint32_t *)(r + 20) = htonl(v);
      break;
    }
    case 0x8921: *(int32_t *)(r + 16) = 65536; break;  // SIOCGIFMTU
    case 0x8927:  // SIOCGIFHWADDR: ARPHRD_ETHER and the address, ARPHRD_LOOPBACK and none
      *(uint16_t *)(r + 16) = k ? 1 : 772;
      if (k) { r[18] = 0x02; r[19] = 0x42; uint32_t be = htonl(ip); memcpy(r + 20, &be, 4); }
      break;
    case 0x8933: *(int32_t *)(r + 16) = k + 1; break;  // SIOCGIFINDEX
  }
  return 0;
}

// FIOASYNC of descriptor h, on its int: a directory or a regular file (an image's too) has no async notice,
// as Linux's with no fasync: on ENOTTY, off nothing to change (its host O_ASYNC is a place's mark,
// untouched: sys/path.c)
int64_t sys_fioasync(int h, int on) {
  struct stat st;
  if (!sys_fd_fstat(h, &st) && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) return on ? -25 : 0;
  return R(ioctl(h, FIOASYNC, &on));
}
int64_t do_ioctl(int fd, unsigned long req, uint64_t arg) {
  switch (req) {
    case 0x8910: case 0x8913: case 0x8915: case 0x8919: case 0x891b: case 0x8921: case 0x8927: case 0x8933:
      return if_ioctl(fd, req, arg);
    case 0x541B: { int v; if (ioctl(fd, FIONREAD, &v) < 0) return R(-1); *(int *)gx(arg) = v; return 0; }
    case 0x5421: return R(ioctl(fd, FIONBIO, (void *)gx(arg)));
    case 0x5452: return sys_fioasync(fd, *(int32_t *)gx(arg));  // FIOASYNC (the VM's, its int copied: vm/syscall.c)
    case 0x8901: case 0x8902: return R(fcntl(fd, F_SETOWN, *(int *)gx(arg)));          // FIOSETOWN, SIOCSPGRP
    case 0x8903: case 0x8904: { int o = fcntl(fd, F_GETOWN); if (o == -1) return R(-1); *(int *)gx(arg) = o; return 0; }  // FIOGETOWN, SIOCGPGRP
    case 0x5451: return R(fcntl(fd, F_SETFD, FD_CLOEXEC));
    case 0x5450: return R(fcntl(fd, F_SETFD, 0));
  }
  DBG("ioctl %d %#lx unsupported\n", fd, req);
  unsupported_note(U_IOCTL, (int64_t)req, 0);
  return -25;
}

// close an fd along with whatever this layer keeps for it (directory streams, eventfd and signalfd
// pipes, netlink peers, SEQPACKET sockets)
int64_t sys_close(int fd) {
  if (vfd_is(fd)) return vfd_close(fd);
  fd_closed(fd);
  sp_forget(fd);
  sockaddr_abs_forget(fd);
  int ei = nefd ? efd_closing(fd) : -1;  // (an eventfd's or timerfd's: over once its pipe has no reader)
  int ni = nnl ? nl_index(fd) : -1; if (ni >= 0) { close(nls[ni].peer); nls[ni].fd = -1; }
  int64_t r = R(close(fd));
  efd_after_close(ei);
  return r;
}

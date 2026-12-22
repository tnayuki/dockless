// errno, signal, wait status and open flag numbers between Linux and Darwin.
#include "sys.h"


int lerr(int e) {
  if (e <= 34) return e;
  switch (e) {
    case EAGAIN: return 11; case EINPROGRESS: return 115; case EALREADY: return 114; case ENOTSOCK: return 88;
    case EDESTADDRREQ: return 89; case EMSGSIZE: return 90; case EPROTOTYPE: return 91; case ENOPROTOOPT: return 92;
    case EPROTONOSUPPORT: return 93; case ESOCKTNOSUPPORT: return 94; case ENOTSUP: return 95; case EPFNOSUPPORT: return 96;
    case EAFNOSUPPORT: return 97; case EADDRINUSE: return 98; case EADDRNOTAVAIL: return 99; case ENETDOWN: return 100;
    case ENETUNREACH: return 101; case ENETRESET: return 102; case ECONNABORTED: return 103; case ECONNRESET: return 104;
    case ENOBUFS: return 105; case EISCONN: return 106; case ENOTCONN: return 107; case ESHUTDOWN: return 108;
    case ETIMEDOUT: return 110; case ECONNREFUSED: return 111; case ELOOP: return 40; case ENAMETOOLONG: return 36;
    case EHOSTDOWN: return 112; case EHOSTUNREACH: return 113; case ENOTEMPTY: return 39; case EDQUOT: return 122;
    case ESTALE: return 116; case ENOLCK: return 37; case ENOSYS: return 38; case EOVERFLOW: return 75;
    case ECANCELED: return 125; case EIDRM: return 43; case ENOMSG: return 42; case EILSEQ: return 84;
    case EOPNOTSUPP: return 95; case ETIME: return 62; case ENODATA: return 61;
    default: return 22;
  }
}

int sys_lerr(int e) { return lerr(e); }

int oflags_l2d(int f) {
  int d = f & 3;
  if (f & 0100) d |= O_CREAT;
  if (f & 0200) d |= O_EXCL;
  if (f & 0400) d |= O_NOCTTY;
  if (f & 01000) d |= O_TRUNC;
  if (f & 02000) d |= O_APPEND;
  if (f & 04000) d |= O_NONBLOCK;
  if ((f & 04010000) == 04010000) d |= O_SYNC;
  else if (f & 010000) d |= O_DSYNC;
  if (f & 040000) d |= O_DIRECTORY;
  if (f & 0100000) d |= O_NOFOLLOW;
  if (f & 02000000) d |= O_CLOEXEC;
  return d;
}
int oflags_d2l(int d) {
  int f = d & 3;
  if (d & O_APPEND) f |= 02000;
  if (d & O_NONBLOCK) f |= 04000;
  if (d & O_DSYNC) f |= 010000;
  return f;
}
static uint64_t dev_l(uint64_t ma, uint64_t mi) { return ((ma & 0xfff) << 8) | (mi & 0xff) | ((mi & ~0xffull) << 12) | ((ma & ~0xfffull) << 32); }
uint64_t dev_d2l(dev_t d) { return dev_l(major(d), minor(d)); }

// The devices a container sees (sys/path.c) are the Mac's, numbered as Linux numbers them: programs
// check /dev/null for 1,3 and a terminal for a pty's major (136). Other numbers pass as they are.
static struct { const char *host; uint32_t ma, mi; dev_t d; int ok; } devs[] = {
  {"/dev/null", 1, 3}, {"/dev/zero", 1, 5}, {"/dev/random", 1, 8}, {"/dev/urandom", 1, 9}, {"/dev/tty", 5, 0}, {"/dev/ptmx", 5, 2}};
static void devs_init(void) {
  for (size_t k = 0; k < sizeof devs / sizeof *devs; k++) {
    struct stat st;
    if (!stat(devs[k].host, &st) && S_ISCHR(st.st_mode)) { devs[k].d = st.st_rdev; devs[k].ok = 1; }
  }
}
void rdev_d2l(dev_t d, uint32_t *ma, uint32_t *mi) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, devs_init);
  int t = dkl_tty_index(NULL, d);  // the container's terminals first (-t's /dev/pts/0, an exec's): a pty's major, its number inside
  if (t >= 0) { *ma = 136; *mi = (uint32_t)t; return; }
  for (size_t k = sizeof devs / sizeof *devs; k-- > 0;)
    if (devs[k].ok && (devs[k].d == d || (devs[k].ma == 5 && devs[k].mi == 2 && major(devs[k].d) == major(d)))) {  // (each open master a minor of its own)
      *ma = devs[k].ma; *mi = devs[k].mi; return; }
  *ma = major(d); *mi = minor(d);
}
uint64_t rdev_d2l64(dev_t d) {
  uint32_t ma, mi;
  rdev_d2l(d, &ma, &mi);
  return dev_l(ma, mi);
}
// As in a rootless container, the Mac user is the guest's root. Guest identities are kept here and
// survive exec; an owner a guest gives a file with chown, or a non-root guest creates it with, is
// recorded in an extended attribute and reported back by stat.

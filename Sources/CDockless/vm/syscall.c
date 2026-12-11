// The system call entry: guest buffers checked and prefaulted, fds translated, then the VM's own
// calls handled here and the rest passed to sys/ (sys_dispatch).
#include "vm.h"
#include <sys/uio.h>

static int span_ok(mm_t *m, uint64_t va, uint64_t len);
static int prefault(mm_t *m, uint64_t va, uint64_t len, int write);
static int user_rw(mm_t *m, uint64_t va, uint64_t len, int write);
static int strict_args(mm_t *m, int nr, const uint64_t *a);
static int prefault_iov(mm_t *m, uint64_t iov, uint64_t n, int write);
static int prefault_msg(mm_t *m, uint64_t msg, int write);
static int prefault_args(mm_t *m, int nr, const uint64_t *a);
static int fd_waits(int h, short ev);
static int may_wait(int nr, const uint64_t *a);

// The host kernel reads and writes guest buffers through the window without faulting them in (it
// returns EFAULT instead of raising a signal), so the buffers of the calls that hand them to it are
// made present first.
// A buffer handed to the host is one host range: each 1 GB region it spans must sit in the next slot
// of the window, or the host would read and write a different region (or past the window).
static int span_ok(mm_t *m, uint64_t va, uint64_t len) {
  if (!len) return 1;
  if (!va_range_ok(va, len)) return 0;
  uint64_t r0 = va >> REGION_BITS, r1 = (va + len - 1) >> REGION_BITS;
  if (r0 == r1) return 1;
  if (r1 - r0 >= 64) return 0;
  // every region it crosses into must be mapped where it starts, before any of them gets a slot:
  // a bad buffer must not use up the window
  pthread_mutex_lock(&m->lock);
  int mapped = vma_find(m, va) != NULL;
  for (uint64_t r = r0 + 1; mapped && r <= r1; r++) mapped = vma_find(m, r << REGION_BITS) != NULL;
  pthread_mutex_unlock(&m->lock);
  if (!mapped) return 0;
  uint64_t h0 = WA(m, r0 << REGION_BITS);
  for (uint64_t r = r0 + 1; r <= r1; r++) if (WA(m, r << REGION_BITS) != h0 + ((r - r0) << REGION_BITS)) return 0;
  return 1;
}
static int prefault(mm_t *m, uint64_t va, uint64_t len, int write) {
  if (!va || !len) return 0;
  if (!span_ok(m, va, len)) return -EFAULT;
  if (len > (64ull << 20)) len = 64ull << 20;
  for (uint64_t p = PG_TRUNC(va); p < va + len; p += PG) {
    uint64_t *e = pte_walk(m, m->root, p, 0);
    if (!write && e && (*e & PTE_VALID)) continue;
    fault_in(m, p, write);  // a write also leaves the window writable, which a valid entry does not promise
  }
  return 0;
}
// a guest range host code reads and writes directly: present and writable, or -EFAULT
static int user_rw(mm_t *m, uint64_t va, uint64_t len, int write) {
  if (!va || !span_ok(m, va, len)) return -EFAULT;
  for (uint64_t p = PG_TRUNC(va); p < va + len; p += PG) if (fault_in(m, p, write)) return -EFAULT;
  return 0;
}
int user_ok(mm_t *m, uint64_t va, uint64_t len) { return user_rw(m, va, len, 1); }
// n bytes of guest memory into out, page by page as each is found readable (a range across regions
// whose window slots are not next to each other too): -EFAULT if not. Each page is read with the address
// space locked from its fault to its copy: another thread's munmap waits, never leaves the host a hole
int user_read(mm_t *m, uint64_t va, void *out, size_t n) {
  for (size_t k = 0; k < n;) {
    uint64_t p = va + k;
    if (!va || !span_ok(m, p, 1)) return -EFAULT;
    size_t c = PG - (p & (PG - 1));
    if (c > n - k) c = n - k;
    pthread_mutex_lock(&m->lock);
    int r = fault_in_locked(m, PG_TRUNC(p), 0);
    if (!r) memcpy((char *)out + k, (const void *)gx(p), c);
    pthread_mutex_unlock(&m->lock);
    if (r) return -EFAULT;
    k += c;
  }
  return 0;
}
// n bytes from in into guest memory, as user_read reads it (each page written with the address space locked
// from its fault to its copy): -EFAULT where not writable
int user_write(mm_t *m, uint64_t va, const void *in, size_t n) {
  for (size_t k = 0; k < n;) {
    uint64_t p = va + k;
    if (!va || !span_ok(m, p, 1)) return -EFAULT;
    size_t c = PG - (p & (PG - 1));
    if (c > n - k) c = n - k;
    pthread_mutex_lock(&m->lock);
    int r = fault_in_locked(m, PG_TRUNC(p), 1);
    if (!r) memcpy((void *)gx(p), (const char *)in + k, c);
    pthread_mutex_unlock(&m->lock);
    if (r) return -EFAULT;
    k += c;
  }
  return 0;
}
// what is left of a timeout (sec, nsec) once elapsed ns have gone, written back where it was read from
// (ppoll's, pselect6's, as Linux's poll_select_finish writes it): seconds and nanoseconds apart, so a
// timeout as long as a timespec holds is not overflowed; none once it is up (up: the call timed out).
// Written as other results are (user_write); one that cannot be leaves the call's result as it is
static void timeout_left(mm_t *m, uint64_t va, const int64_t ts[2], uint64_t elapsed, int up) {
  int64_t left[2] = {0, 0};
  if (!up) {
    int64_t es = (int64_t)(elapsed / 1000000000), en = (int64_t)(elapsed % 1000000000);
    left[0] = ts[0] - es;
    left[1] = ts[1] - en;
    if (left[1] < 0) { left[1] += 1000000000; left[0]--; }
    if (left[0] < 0) left[0] = left[1] = 0;
  }
  (void)user_write(m, va, left, sizeof left);
}
// a guest string into buf (n bytes, NUL included), page by page as each is found readable: -EFAULT for
// one that is not (a null pointer too), ENAMETOOLONG for one longer than buf
int user_str(mm_t *m, uint64_t va, char *buf, size_t n) {
  size_t k = 0;
  while (k < n) {
    uint64_t p = va + k;
    if (!va || !span_ok(m, p, 1)) return -EFAULT;
    pthread_mutex_lock(&m->lock);  // (as user_read: the page stays while it is read)
    if (fault_in_locked(m, PG_TRUNC(p), 0)) { pthread_mutex_unlock(&m->lock); return -EFAULT; }
    const char *s = (const char *)gx(p);
    int end = 0;
    for (size_t i = 0, left = PG - (p & (PG - 1)); i < left && k < n && !end; i++, k++) end = !(buf[k] = s[i]);
    pthread_mutex_unlock(&m->lock);
    if (end) return 0;
  }
  return -36;
}
// the small structures sys/ reads and writes directly for these calls: present (and writable where
// written), or EFAULT before anything happens
// a read or write on a coredump_filter's host fd h (vm/procfs.c answers each piece): a vector one a piece per
// segment, as Linux does a file with only .read and .write; a read from the fd's offset (or the one given)
// moves it as Linux's would; a write leaves it. proc_lock held.
static int64_t dump_io(mm_t *m, int h, int nr, const uint64_t *a) {
  int vec = nr == 65 || nr == 66 || nr == 69 || nr == 70 || nr == 286 || nr == 287, rd = nr == 63 || nr == 65 || nr == 67 || nr == 69 || nr == 286;
  if ((nr == 69 || nr == 70) && (int64_t)a[3] < 0) return -EINVAL;  // (-1, the fd's offset, is preadv2's and pwritev2's only)
  int at = nr == 67 || nr == 68 || nr == 69 || nr == 70 || ((nr == 286 || nr == 287) && (int64_t)a[3] != -1);
  if (vec && a[2] > 1024) return -EINVAL;
  if (vec && a[2] && user_rw(m, a[1], a[2] * 16, 0)) return -EFAULT;
  uint64_t *iov = vec && a[2] ? malloc(a[2] * 16) : NULL;  // the array as it was when the call came (a read may land on it)
  if (vec && a[2] && !iov) return -ENOMEM;
  if (iov) memcpy(iov, (void *)gx(a[1]), a[2] * 16);
  // preadv2's and pwritev2's flags, as Linux 6.8 takes them for this file (a .read and .write one, its vectors
  // gone through one by one): HIPRI alone; any other EOPNOTSUPP, before anything is read or written, after the
  // vectors (EINVAL, EFAULT) and an empty transfer (0, the file not reached), as Linux checks them
  if (nr == 286 || nr == 287) {
    uint64_t total = 0;
    for (uint64_t k = 0; k < a[2]; k++) total += iov[2 * k + 1];
    if (!total) { free(iov); return 0; }
    if (a[5] & ~1ull) { free(iov); return -95; }  // (Linux's EOPNOTSUPP)
  }
  int64_t off = at ? (int64_t)a[3] : rd ? lseek(h, 0, SEEK_CUR) : 0, done = 0;
  if (off < 0) { free(iov); return -EINVAL; }
  uint64_t nseg = vec ? a[2] : 1;
  for (uint64_t k = 0; k < nseg; k++) {
    uint64_t base = vec ? iov[2 * k] : a[1], len = vec ? iov[2 * k + 1] : a[2];
    if (vec && !len) continue;
    int64_t one;
    if (rd) {
      char tmp[16];  // (9 bytes at most to read; only what is read checked as the guest's to write)
      proc_dump_read(h, (uint64_t)off, tmp, (size_t)(len < 16 ? len : 16), &one);
      if (one > 0 && user_rw(m, base, (uint64_t)one, 1)) one = -EFAULT;
      else if (one > 0) memcpy((void *)gx(base), tmp, (size_t)one);
    } else {
      uint64_t n = len < 66 ? len : 66;  // (no more than 66 bytes read, as Linux)
      if (n && user_rw(m, base, n, 0)) one = -EFAULT;
      else proc_dump_write(h, n ? (const char *)gx(base) : "", (size_t)len, &one);
    }
    if (one < 0) { if (!done) { free(iov); return one; } break; }
    done += one;
    if (rd) { off += one; if ((uint64_t)one < len) break; }
  }
  free(iov);
  if (rd && !at) lseek(h, off, SEEK_SET);
  return done;
}

// a name relative to a directory of /proc's (dirfd): its file written fresh first, through the /proc path it
// is, as Linux's are made at each lookup; the name read from guest memory as far as it is there
// (and that path, as the lookup resolved it, is what the open opens: self/status from /proc is <pid>/status)
static void proc_fresh_at(mm_t *m, int dirfd, uint64_t gname, int follow) {
  char name[256], dir[PATH_MAX], guest[4096], out[4096];
  size_t n = 0;
  int whole = 0;  // (read to its end: a name cut short is not resolved here)
  while (n < sizeof name - 1 && !user_rw(m, gname + n, 1, 0) && (name[n] = *(char *)gx(gname + n))) n++;
  if (n < sizeof name - 1 && !user_rw(m, gname + n, 1, 0)) whole = 1;
  name[n] = 0;
  struct stat ds;
  if (!n || name[0] == '/' || fstat(dirfd, &ds) || !S_ISDIR(ds.st_mode) || fcntl(dirfd, F_GETPATH, dir) < 0) return;  // (not a directory: ENOTDIR, the open's)
  const char *rel = proc_root_rel(dir);
  if (!rel) return;
  // walked as a lookup walks it, from the directory's /proc path: . and doubled slashes gone; a .. only from
  // what procfs has as a directory (/proc's own names have no links), else the open fails as Linux's would
  // (what is not there ENOENT, a file ENOTDIR: the path given it is one that fails so)
  char cur[4096];
  snprintf(cur, sizeof cur, "/proc%s", rel);
  size_t o = strlen(cur);
  for (const char *r = name; *r;) {
    while (*r == '/') r++;
    size_t k = strcspn(r, "/");
    if (!k) break;
    if (k == 2 && r[0] == '.' && r[1] == '.') {
      struct stat st;
      int got = proc_path(cur, out, 1);
      if (got || stat(out, &st) || !S_ISDIR(st.st_mode)) {  // not a directory of procfs's
        if (whole) {
          if (got) snprintf(dkl_open_host, sizeof dkl_open_host, "%s/.dockless-none/x", dir);  // ENOENT (out: not set by a failed lookup)
          else snprintf(dkl_open_host, sizeof dkl_open_host, "%s/x", out);  // ENOTDIR
        }
        return;
      }
      while (o && cur[o - 1] != '/') o--;
      if (o) o--;
      cur[o] = 0;
      if (o < 5 || strncmp(cur, "/proc", 5)) return;  // (out of /proc: not its to answer)
    } else if (!(k == 1 && r[0] == '.')) {
      if (o + 1 + k >= sizeof cur) return;
      cur[o++] = '/';
      memcpy(cur + o, r, k);
      o += k;
      cur[o] = 0;
    }
    r += k;
  }
  // a name ending in /, . or .. asks for a directory: a file there is ENOTDIR, as Linux's
  size_t nl = strlen(name);
  int dir_asked = name[nl - 1] == '/' || (nl >= 2 && !strcmp(name + nl - 2, "/.")) || !strcmp(name, ".") ||
                  (nl >= 3 && !strcmp(name + nl - 3, "/..")) || !strcmp(name, "..");
  struct stat fs;
  if (proc_path(cur, out, follow) || !whole) return;
  if (dir_asked && (stat(out, &fs) || !S_ISDIR(fs.st_mode))) snprintf(dkl_open_host, sizeof dkl_open_host, "%s/x", out);
  else strlcpy(dkl_open_host, out, sizeof dkl_open_host);
}

static int strict_args(mm_t *m, int nr, const uint64_t *a) {
  switch (nr) {
    case 86: return user_rw(m, a[2], 32, 0) || (a[3] && user_rw(m, a[3], 32, 1)) ? -EFAULT : 0;  // timerfd_settime
    case 87: return user_rw(m, a[1], 32, 1);                                                    // timerfd_gettime
    // setsockopt and getsockopt: the value as far as sys/sockopt.c reads or writes it itself (no option's is
    // longer than 264 bytes: group_source_req), and getsockopt's length
    case 208: return a[4] && (uint32_t)a[4] <= 0x7fffffff && user_rw(m, a[3], (uint32_t)a[4] < 264 ? (uint32_t)a[4] : 264, 0) ? -EFAULT : 0;
    case 209: {
      if (user_rw(m, a[4], 4, 1)) return -EFAULT;
      int32_t l = *(int32_t *)WA(m, a[4]);
      return l > 0 && user_rw(m, a[3], (uint64_t)(l < 264 ? l : 264), 1) ? -EFAULT : 0;
    }
    case 441: return a[3] && user_rw(m, a[3], 16, 0) ? -EFAULT : 0;  // epoll_pwait2's timeout
    case 285: return (a[1] && user_rw(m, a[1], 8, 1)) || (a[3] && user_rw(m, a[3], 8, 1)) ? -EFAULT : 0;  // copy_file_range
    case 29: {  // ioctl on a socket: the interface requests sys/ answers itself (sys/file.c), a struct ifreq of 40 bytes
                // (on what is not a socket they are ENOTTY, the pointer unread)
      struct stat st;
      if (fstat((int)a[0], &st) || !S_ISSOCK(st.st_mode)) return 0;
      switch (a[1]) {
        case 0x8910: case 0x8913: case 0x8915: case 0x8919: case 0x891b: case 0x8921: case 0x8927: case 0x8933: return user_rw(m, a[2], 40, 1);
      }
      return 0;
    }
  }
  return 0;
}
static int prefault_iov(mm_t *m, uint64_t iov, uint64_t n, int write) {
  if (n > 1024) return 0;  // sys/ refuses it
  if (prefault(m, iov, n * 16, 0)) return -EFAULT;
  for (uint64_t k = 0; k < n; k++) {
    uint64_t *v = (uint64_t *)WA(m, iov + 16 * k);
    if (prefault(m, v[0], v[1], write)) return -EFAULT;
  }
  return 0;
}
static int prefault_msg(mm_t *m, uint64_t msg, int write) {
  if (prefault(m, msg, 56, write)) return -EFAULT;
  uint64_t *h = (uint64_t *)WA(m, msg);  // name, namelen, iov, iovlen, control, controllen, flags
  if (prefault(m, h[0], (uint32_t)h[1], write) || prefault_iov(m, h[2], h[3], write) || prefault(m, h[4], h[5], write)) return -EFAULT;
  return 0;
}
static int prefault_args(mm_t *m, int nr, const uint64_t *a) {
  switch (nr) {
    case 279: {  // memfd_create: its name readable and ended within Linux's 249 bytes (EINVAL past them), copied once
      int r = user_str(m, a[0], dkl_call_name, 250);
      dkl_call_name_set = !r;
      return r == -36 ? -EINVAL : r;
    }
    // (read, write, the vectored ones, pread and pwrite, preadv2 and pwritev2: io_plan; sendto's and recvfrom's
    // buffer too, their addresses here)
    case 206: return prefault(m, a[4], a[5], 0) ? -EFAULT : 0;    // sendto
    case 207: return a[4] && (prefault(m, a[5], 4, 1) || prefault(m, a[4], 128, 1)) ? -EFAULT : 0;  // recvfrom
    case 211: return prefault_msg(m, a[1], 0);
    case 212: return prefault_msg(m, a[1], 1);
    case 269: {  // sendmmsg: the headers (msg_len written back), then each message
      uint64_t n = a[2] > 1024 ? 1024 : a[2];
      if (!n) return 0;
      if (user_rw(m, a[1], n * 64, 1)) return -EFAULT;
      for (uint64_t k = 0; k < n; k++) if (prefault_msg(m, a[1] + 64 * k, 0)) return -EFAULT;
      return 0; }
    case 61: return prefault(m, a[1], a[2], 1);                     // getdents64
    case 78: return prefault(m, a[2], a[3], 1);                     // readlinkat
    case 71: return a[2] ? prefault(m, a[2], 8, 1) : 0;             // sendfile offset
  }
  return 0;
}

// Reads and writes (read, write, readv, writev, pread64, pwrite64, preadv, pwritev, preadv2, pwritev2, sendto,
// recvfrom), their buffers in one place: as host iovecs sys/ hands the host in one call (sys_io_iov), whatever
// their size. A call is cut to Linux's most (0x7ffff000). Of a read's buffers, as much is made ready as it can
// fill: all of them up to 64 MB; past that, what is left of a regular file (a page more, for one growing
// meanwhile), all for a device that is no terminal (/dev/zero), 16 MB for a pipe or socket (more than either
// holds at once). A write's are made ready whole. Pages are made ready in order to the first that cannot be:
// the call is short there, as Linux's stops at a hole, and EFAULT if none could. Each piece lies in one window
// region, so a buffer across regions whose slots are apart is one call still (a has host fds by now).
#define IO_MAX 0x7ffff000ull
static __thread struct iovec io_iov[1024];
static int io_plan(mm_t *m, int nr, const uint64_t *a) {
  int rd, vec;
  switch (nr) {
    case 63: case 67: case 207: rd = 1; vec = 0; break;
    case 64: case 68: case 206: rd = 0; vec = 0; break;
    case 65: case 69: case 286: rd = 1; vec = 1; break;
    case 66: case 70: case 287: rd = 0; vec = 1; break;
    default: return 0;
  }
  uint64_t gb[1024][2];
  int ng = 1;
  if (vec) {
    if (a[2] > 1024) return 0;  // (sys/ answers EINVAL)
    ng = (int)a[2];
    if (ng && user_read(m, a[1], gb, (size_t)ng * 16)) return -EFAULT;
  } else { gb[0][0] = a[1]; gb[0][1] = a[2]; }
  uint64_t total = 0;
  for (int i = 0; i < ng; i++) {
    if ((int64_t)gb[i][1] < 0 || (total += gb[i][1]) > (uint64_t)INT64_MAX) return -EINVAL;  // (Linux's: past SSIZE_MAX)
  }
  if (!total) return 0;
  uint64_t want = total < IO_MAX ? total : IO_MAX;
  if (rd && want > (64ull << 20)) {
    int h = (int)a[0];
    int64_t at = nr == 67 || nr == 69 || (nr == 286 && (int64_t)a[3] != -1) ? (int64_t)a[3] : -1;
    int64_t left = vfd_left(h, at);
    int file = left >= 0;
    struct stat st;
    if (!file && !fstat(h, &st)) {
      if (S_ISREG(st.st_mode)) {
        int64_t pos = at >= 0 ? at : lseek(h, 0, SEEK_CUR);
        left = pos >= 0 && st.st_size > pos ? st.st_size - pos : 0;
        file = 1;
      } else if (S_ISCHR(st.st_mode) && !isatty(h)) left = (int64_t)want;
    }
    if (left < 0) left = 16ll << 20;
    if (file) left += (int64_t)PG;
    if ((uint64_t)left < want) want = (uint64_t)left;
  }
  int n = 0, hole = 0;
  uint64_t done = 0;
  for (int i = 0; i < ng && done < want && !hole; i++) {
    uint64_t va = gb[i][0], len = gb[i][1] < want - done ? gb[i][1] : want - done, end = va + len;
    for (uint64_t p = va; p < end;) {
      uint64_t pg = PG_TRUNC(p), stop = pg + PG < end ? pg + PG : end;
      int ready = va_range_ok(pg, PG);
      if (ready && rd) ready = !fault_in(m, pg, 1);
      else if (ready) { uint64_t *e = pte_walk(m, m->root, pg, 0); ready = (e && (*e & PTE_VALID)) || !fault_in(m, pg, 0); }
      if (!ready) { hole = 1; break; }
      char *hp = (char *)WA(m, p);
      if (n && (char *)io_iov[n - 1].iov_base + io_iov[n - 1].iov_len == hp) io_iov[n - 1].iov_len += stop - p;
      else if (n == 1024) { hole = 1; break; }  // (the host's most iovecs: short there)
      else { io_iov[n].iov_base = hp; io_iov[n].iov_len = stop - p; n++; }
      done += stop - p;
      p = stop;
    }
  }
  if (!done) return hole ? -EFAULT : 0;
  sys_io_iov = io_iov;
  sys_io_n = n;
  return 0;
}

// whether a call through sys/ may wait (a has host fds by now): then it goes without its vCPU
static int fd_waits(int h, short ev) {
  if (h < 0) return 0;
  if (h < HREF_MAX && !hkind[h]) {
    struct stat st;
    int never = fstat(h, &st) || S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || (S_ISCHR(st.st_mode) && !isatty(h));
    hkind[h] = never ? 1 : 2;
  }
  if (h < HREF_MAX && hkind[h] == 1) return 0;
  struct pollfd pf = {h, ev, 0};
  return poll(&pf, 1, 0) == 0;
}
// a call a handled signal ends with EINTR whatever SA_RESTART says, as Linux's (ERESTARTNOHAND, and
// ERESTART_RESTARTBLOCK's with a handler): the waits for readiness, for a signal, the sleeps, a futex
// wait with a timeout
static int never_restarted(int nr, const uint64_t *a) {
  switch (nr) {
    case 73: case 72: case 22: case 441:  // ppoll, pselect6, epoll_pwait (2)
    case 133: case 137:                   // rt_sigsuspend, rt_sigtimedwait
    case 101: case 115:                   // nanosleep, clock_nanosleep
    case 4: case 292:                     // io_getevents, io_pgetevents
      return 1;
    case 98: {  // futex: a wait with a timeout
      int op = (int)a[1] & 0x7f;
      return (op == 0 || op == 9) && a[3];  // FUTEX_WAIT, FUTEX_WAIT_BITSET
    }
  }
  return 0;
}
static int may_wait(int nr, const uint64_t *a) {
  switch (nr) {
    case 63: case 65: case 207: case 212: case 243: case 202: case 242: return fd_waits((int)a[0], POLLIN);   // reads, accept
    case 64: case 66: case 206: case 211: case 269: return fd_waits((int)a[0], POLLOUT);                    // writes
    case 73: return sys_poll_timed != 2 || sys_poll_ts[0] || sys_poll_ts[1];                               // ppoll with a timeout (read)
    case 22: return (int)a[3] != 0;                                                                        // epoll_pwait
    case 441: return !a[3] || ((int64_t *)gx(a[3]))[0] || ((int64_t *)gx(a[3]))[1];                       // epoll_pwait2 (its timespec read: strict_args)
    case 72: case 101: case 115: case 203: case 32: case 137: case 98: return 1;                           // pselect, sleeps, connect, flock
    case 25: return a[1] == 7 || a[1] == 38;                                                               // F_SETLKW, F_OFD_SETLKW
  }
  return 0;
}

// fd arguments: which registers hold a guest fd (bit k: x[k]); dirfds keep AT_FDCWD
static uint8_t fdargs[460];
static uint8_t newfd[460];
void fd_tables_init(void) {
  static const int a0[] = {29, 32, 44, 46, 47, 52, 55, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 82, 83, 84, 86, 87, 22, 200, 201, 203, 204,
                           205, 206, 207, 208, 209, 210, 211, 212, 243, 269, 27, 28, 223, 267, 286, 287, 33, 34, 35, 48, 439, 53, 54, 56,
                           78, 79, 80, 74, 88, 291, 437, 25, 202, 242, 441, 280, 264, 81, 30, 31, 283, 284, 292};
  for (unsigned k = 0; k < sizeof a0 / sizeof *a0; k++) fdargs[a0[k]] |= 1;
  fdargs[285] |= 1 | 4;  // copy_file_range: in and out
  fdargs[37] |= 1 | 4; fdargs[38] |= 1 | 4; fdargs[276] |= 1 | 4; fdargs[36] |= 2; fdargs[21] |= 1 | 4;
  fdargs[71] |= 1 | 2; fdargs[76] |= 1 | 4; fdargs[77] |= 1 | 2; fdargs[285] |= 1 | 4;
  static const int nf[] = {56, 437, 198, 202, 242, 19, 20, 85, 279, 26};
  for (unsigned k = 0; k < sizeof nf / sizeof *nf; k++) newfd[nf[k]] = 1;
}

// a guest system call; 1: this thread is done, 2: the whole process is
int vm_syscall(vtask_t *t) {
  ctx_t *c = &t->ctx;
  for (int k = 0; k < 9; k++) hv_vcpu_get_reg(t->vcpu, HV_REG_X0 + k, &c->x[k]);
  hv_vcpu_get_reg(t->vcpu, HV_REG_X30, &c->x[30]);
  hv_vcpu_get_sys_reg(t->vcpu, HV_SYS_REG_SP_EL0, &c->sp);
  hv_vcpu_get_sys_reg(t->vcpu, HV_SYS_REG_ELR_EL1, &c->pc);
  mm_t *m = t->mm;
  proc_t *p = t->proc;
  uint64_t *a = c->x;
  int x86 = 0;
  uint64_t x86_orig[6];
  memcpy(x86_orig, a, sizeof x86_orig);
  uint64_t x86_nr = a[8] - DKL_X86;  // (an x86-64 call's own number, before x86_call makes it arm64's)
  // (the numbers past DKL_X86 are the runner's alone: an arm64 program's call of one is no x86-64 call, but
  // an ordinary one, its seccomp filter judging it, and ENOSYS)
  int is_x86 = p->x86 && a[8] >= DKL_X86 && a[8] < DKL_X86 + 512;
  // seccomp on an x86-64 program's call as it made it (x86-64's arch, its number, its arguments, x6 its RIP),
  // asked by its runner before the runner does anything of it (a call it makes of another, one it answers
  // itself): 1 to make it, else its answer (an ERRNO's, a TRAP's); a kill ends the thread or the process here.
  // What the runner then hands over (DKL_X86 + a number) is the kernel's own work, no filter's
  if (p->x86 && a[8] >= DKL_X86 + 512 && a[8] < DKL_X86 + 1024) {
    int64_t sr = 1;
    if (t->sc_mode) {
      int s = seccomp_entry(t, AUDIT_ARCH_X86_64, (int)(a[8] - DKL_X86 - 512), x86_orig, a[6], &sr);
      if (s >= 2) return s - 1;
      if (s == 0) sr = 1;
    }
    t->last_nr = -1;
    c->x[0] = (uint64_t)sr;
    hv_vcpu_set_reg(t->vcpu, HV_REG_X0, (uint64_t)sr);
    return 0;
  }
  if (is_x86 && x86_call(a, &x86) < 0) {  // an x86-64 program's (vm/x86.c)
    unsupported_note(U_AMD64_SYSCALL, (int64_t)x86_nr, 0);  // (one it has no answer for: recorded, sys/unsupported.c)
    t->last_nr = -1;
    hv_vcpu_set_reg(t->vcpu, HV_REG_X0, (uint64_t)-38);  // ENOSYS (Linux's)
    return 0;
  }
  int nr = (int)a[8];
  int64_t r;
  dkl_uname26 = (t->persona & 0x0020000) != 0;  // (uname's release as personality's UNAME26 has it: sys/dispatch.c)
  t->orig_x0 = a[0];
  t->last_nr = nr; t->in_call = 1;
  DBG("vm sys %d (%llx, %llx, %llx, %llx) tid %d\n", nr, a[0], a[1], a[2], a[3], t->tid);
  int masked = 0, filtered = 0;  // (filtered: a result a seccomp filter gave, an EINTR too: never the call made again)
  // seccomp (vm/seccomp.c): judged before anything of it is done (its mask not yet taken too; an x86-64 call's
  // above; the runner's own, the kernel's work for it, never: as FEX's on Linux, which filters the program's calls
  // only)
  if (t->sc_mode && !is_x86 && !p->x86) {
    int sc = seccomp_entry(t, AUDIT_ARCH_AARCH64, nr, a, c->pc, &r);
    if (sc >= 2) return sc - 1;
    if (sc == 1) { filtered = 1; goto call_done; }
  }
  // the waits that take a signal mask (ppoll, pselect6, epoll_pwait, epoll_pwait2): it is the thread's while
  // they wait, and for the signal they end with; the caller's again after (after its handler, for EINTR: the
  // signal's frame restores it, as rt_sigsuspend's)
  if (nr == 73 || nr == 72 || nr == 22 || nr == 441) {
    uint64_t mp = nr == 73 ? a[3] : nr == 72 ? 0 : a[4], ms = nr == 73 ? a[4] : nr == 72 ? 0 : a[5];
    if (nr == 72 && a[5]) {  // pselect6's: a pointer and a size, together
      uint64_t d[2];
      if (user_read(m, a[5], d, sizeof d)) { r = -EFAULT; goto call_done; }
      mp = d[0]; ms = d[1];
    }
    if (mp) {
      uint64_t set;
      if (ms != 8) { r = -EINVAL; goto call_done; }
      if (user_read(m, mp, &set, sizeof set)) { r = -EFAULT; goto call_done; }
      pthread_mutex_lock(&proc_lock);
      t->suspend_mask = t->blocked; t->in_suspend = 1;
      t->blocked = set & ~UNBLOCKABLE;
      drop_ignored_locked(t);  // (those its mask lets through, ignored: gone now, as Linux's)
      pthread_mutex_unlock(&proc_lock);
      masked = 1;
    }
  }
  switch (nr) {
    case 93:  // exit: this thread
      return 1;
    case 94:  // exit_group
      pthread_mutex_lock(&proc_lock); p->exiting = 1; proc_exit_locked(p, ((int)a[0] & 255) << 8); pthread_mutex_unlock(&proc_lock);
      return 2;
    case 167:  // prctl: PR_SET_PDEATHSIG and PR_GET_PDEATHSIG, the thread's; PR_GET_SECCOMP and PR_SET_SECCOMP
      // (vm/seccomp.c); the memory model (Asahi Linux's, which FEX asks for) and the x86-64 runner's; the rest in sys/
      if ((int)a[0] == 21 || (int)a[0] == 22) { r = seccomp_prctl(t, (int)a[0], a[1], a[2]); break; }
      if (a[0] == 0x6d4d444c) { r = t->tso; break; }  // PR_GET_MEM_MODEL: 0 default, 1 TSO
      if (a[0] == 0x444b4c58) { p->x86_upcall = a[1]; r = 0; break; }  // 'DKLX': the x86-64 runner's signal entry
      if (a[0] == 0x444b4c59 && p->x86_upcall) {  // 'DKLY': the runner's /proc/cpuinfo lines (FEX's CPU), the engine's for every x86-64 process
        char buf[sizeof dkl_x86_cpuinfo];
        size_t n = a[2] < sizeof buf - 1 ? a[2] : sizeof buf - 1;
        if (user_read(m, a[1], buf, n)) { r = -EFAULT; break; }
        buf[n] = 0;
        pthread_mutex_lock(&proc_lock); strlcpy(dkl_x86_cpuinfo, buf, sizeof dkl_x86_cpuinfo); pthread_mutex_unlock(&proc_lock);
        r = 0;
        break;
      }
      // 'DKLM', 'DKLA': the runner's view of a page, for its code pages (written only through a fault it takes):
      // the protection of the area at a1 (PROT_*, 0x100 if MAP_SHARED), ENOMEM if none; and a shared one's
      // views in this address space, each page's address with its protection in its low bits, into a2 (a3 at most)
      if ((a[0] == 0x444b4c4d || a[0] == 0x444b4c41) && p->x86_upcall) {
        uint64_t va = a[1] & ~0xfffULL, views[16];
        int n = 0;
        pthread_mutex_lock(&m->lock);
        vma_t *v = vma_find(m, va);
        if (!v) r = -ENOMEM;
        else if (a[0] == 0x444b4c4d) r = v->prot | (v->flags & MAP_SHARED ? 0x100 : 0);
        else if (!v->obj) { views[n++] = va | (uint64_t)v->prot; r = 0; }
        else {
          uint64_t off = v->obj_off + (va - v->start);
          for (vma_t *w = m->vmas; w && n < 16; w = w->next)
            if (w->obj == v->obj && off >= w->obj_off && off < w->obj_off + (w->end - w->start)) views[n++] = (w->start + (off - w->obj_off)) | (uint64_t)w->prot;
          r = 0;
        }
        pthread_mutex_unlock(&m->lock);
        if (a[0] == 0x444b4c41 && !r) {
          if ((uint64_t)n > a[3]) n = (int)a[3];
          r = user_write(m, a[2], views, (size_t)n * 8) ? -EFAULT : n;
        }
        break;
      }
      if (a[0] == 0x4d4d444c) {                         // PR_SET_MEM_MODEL
        if (a[1] > 1) { r = -EINVAL; break; }
        // (the task's only once the vCPU took it: a mode it lacks is neither reported nor set again later)
        r = hv_vcpu_set_sys_reg(t->vcpu, HV_SYS_REG_ACTLR_EL1, a[1] ? 2 : 0) == HV_SUCCESS ? 0 : -EINVAL;
        if (!r) t->tso = (int)a[1];
        break;
      }
      if (a[0] == 1) {
        if (a[1] > 64) { r = -EINVAL; break; }
        pthread_mutex_lock(&proc_lock);
        t->pdeath_sig = (int)a[1];
        pthread_mutex_lock(&dkl_ids_mu); t->pdeath_gen = t->ids.cred_gen; pthread_mutex_unlock(&dkl_ids_mu);  // (proc_lock, then this, as exec)
        pthread_mutex_unlock(&proc_lock);
        r = 0;
        break;
      }
      if (a[0] == 2) {  // (one the ids have changed since: gone, as its delivery decides it)
        pthread_mutex_lock(&proc_lock); int32_t v = pdeath_live_locked(t); pthread_mutex_unlock(&proc_lock);
        r = user_write(m, a[1], &v, sizeof v);
        break;
      }
      if (a[0] == 15) {  // PR_SET_NAME: the thread's, 15 bytes of it (the first thread's, its process's name)
        char n[16] = {0};
        for (int k = 0; k < 15; k++) {
          if (user_rw(m, a[1] + k, 1, 0)) { r = -EFAULT; goto prctl_done; }
          if (!(n[k] = *(char *)gx(a[1] + k))) break;
        }
        pthread_mutex_lock(&proc_lock);
        if (t->tid == p->pid) { strlcpy(p->name, n, sizeof p->name); t->comm[0] = 0; peer_publish(p); }
        else memcpy(t->comm, n, sizeof t->comm);
        pthread_mutex_unlock(&proc_lock);
        r = 0;
        break;
      }
      if (a[0] == 16) {  // PR_GET_NAME
        char n[16] = {0};
        pthread_mutex_lock(&proc_lock); strlcpy(n, t->comm[0] ? t->comm : p->name, sizeof n); pthread_mutex_unlock(&proc_lock);
        r = user_write(m, a[1], n, sizeof n);
        break;
      }
      if (a[0] == 36) { pthread_mutex_lock(&proc_lock); p->subreaper = a[1] != 0; pthread_mutex_unlock(&proc_lock); r = 0; break; }
      if (a[0] == 37) { int32_t v = p->subreaper; r = user_write(m, a[1], &v, sizeof v); break; }
      if (a[0] == 40) { uint64_t v = t->clear_tid; r = user_write(m, a[1], &v, sizeof v); break; }  // PR_GET_TID_ADDRESS
      goto through;
    prctl_done:
      break;
    case 92:  // personality: the task's own, returned as it was (0xffffffff only reads it); ENOSYS before
      if ((uint32_t)a[0] != 0xffffffff && (a[0] & 0xff) == 0x0008) { r = -EINVAL; break; }  // PER_LINUX32: no AArch32 here, as arm64 Linux without it
      r = t->persona;
      if ((uint32_t)a[0] != 0xffffffff) t->persona = (uint32_t)a[0];
      break;
    case 214: {  // brk (personality's READ_IMPLIES_EXEC: the new pages executable too)
      int prot = PROT_READ | PROT_WRITE | ((t->persona & 0x0400000) ? PROT_EXEC : 0);
      uint64_t lim = lock_with_limit(t, m, 0, 0);
      uint64_t grow = a[0] > m->brk_cur && a[0] <= VA_SIZE ? PG_ROUND(a[0]) - PG_ROUND(m->brk_cur) : 0;
      r = grow && m->lock_future && !lock_room(m, lim, grow) ? (int64_t)m->brk_cur : vm_brk_prot(m, a[0], prot);  // (MCL_FUTURE)
      pthread_mutex_unlock(&m->lock);
      break;
    }
    case 222: {
      int fd = (int)a[4];
      if (!(a[3] & 0x20)) { pthread_mutex_lock(&proc_lock); fd = fd_host(p, fd); pthread_mutex_unlock(&proc_lock); if (fd < 0) { r = -9; break; } }
      if ((t->persona & 0x0400000) && (a[2] & PROT_READ)) a[2] |= PROT_EXEC;  // personality's READ_IMPLIES_EXEC
      // locked as it is mapped (MAP_LOCKED, or MCL_FUTURE's): within RLIMIT_MEMLOCK, as Linux's mlock_future_ok
      int lockit = (a[3] & 0x2000) != 0;  // MAP_LOCKED
      uint64_t lim = lockit ? lock_limit(t) : 0;
      if (lockit && !lim) { r = -EPERM; break; }
      lim = lock_with_limit(t, m, lockit, lim);
      if (a[1] && a[1] < VA_SIZE && (lockit || m->lock_future) && !lock_room(m, lim, PG_ROUND(a[1]))) r = -11;  // (EAGAIN)
      else {
        r = vm_mmap(m, a[0], a[1], (int)a[2], (int)a[3], fd, a[5]);
        if (lockit && r >= 0) vm_mlock(m, (uint64_t)r, (uint64_t)r + PG_ROUND(a[1]), 1);
      }
      pthread_mutex_unlock(&m->lock);
      break;
    }
    case 215:
      if ((a[0] & (PG - 1)) || !va_range_ok(a[0], a[1])) { r = -EINVAL; break; }
      pthread_mutex_lock(&m->lock); writeback(m, a[0], PG_ROUND(a[0] + a[1])); vma_cut(m, a[0], PG_ROUND(a[0] + a[1])); unmap_range(m, a[0], PG_ROUND(a[0] + a[1])); pthread_mutex_unlock(&m->lock);
      r = 0; break;
    case 226: if (!va_range_ok(a[0], a[1])) { r = -ENOMEM; break; }
      if ((t->persona & 0x0400000) && (a[2] & PROT_READ)) a[2] |= PROT_EXEC;  // (READ_IMPLIES_EXEC)
      pthread_mutex_lock(&m->lock); r = vm_mprotect(m, a[0], a[1], (int)a[2]); pthread_mutex_unlock(&m->lock); break;
    case 233: if (!va_range_ok(a[0], a[1])) { r = -EINVAL; break; } pthread_mutex_lock(&m->lock); r = vm_madvise(m, a[0], a[1], (int)a[2]); pthread_mutex_unlock(&m->lock); break;
    case 216: {  // mremap: a locked area grown within RLIMIT_MEMLOCK (Linux's vma_to_resize)
      uint64_t lim = lock_limit(t);
      pthread_mutex_lock(&m->lock);
      // (the arguments vm_mremap refuses with EINVAL refused so first)
      int bad = (a[0] & (PG - 1)) || !a[1] || !a[2] || a[1] >= VA_SIZE || a[2] >= VA_SIZE || (a[3] & ~3ull) || (a[3] & 3) == 2;
      if (!bad && (a[3] & 2)) bad = (a[4] & (PG - 1)) || PG_ROUND(a[2]) > VA_SIZE - a[4] || (a[4] < a[0] + PG_ROUND(a[1]) && a[0] < a[4] + PG_ROUND(a[2]));  // (MREMAP_FIXED's)
      vma_t *v = bad ? NULL : vma_find(m, a[0]);
      // (as vm_mremap: a shared one ENOMEM, a range not of one area's or of those a growth in place added EFAULT)
      if (v && (v->obj || (v->flags & 3) == MAP_SHARED)) v = NULL;
      for (vma_t *w = v; w && a[0] + PG_ROUND(a[1]) > w->end; w = w->next)
        if (!w->next || w->next->start != w->end || w->fd >= 0 || w->next->fd >= 0 || w->next->obj || w->next->prot != w->prot || w->next->flags != w->flags || w->next->locked != w->locked) { v = NULL; break; }
      uint64_t grow = PG_ROUND(a[2]) > PG_ROUND(a[1]) ? PG_ROUND(a[2]) - PG_ROUND(a[1]) : 0;
      r = v && v->locked && grow && !lock_room(m, lim, grow) ? -11 : vm_mremap(m, a[0], a[1], a[2], (int)a[3], a[4]);  // (EAGAIN)
      pthread_mutex_unlock(&m->lock);
      break;
    }
    case 227: if (!va_range_ok(a[0], a[1])) { r = -ENOMEM; break; } pthread_mutex_lock(&m->lock); writeback(m, a[0], a[0] + a[1]); pthread_mutex_unlock(&m->lock); r = 0; break;  // msync
    case 96: t->clear_tid = a[0]; r = t->tid; break;  // set_tid_address
    case 172: r = p->pid; break;
    case 90: case 91: {  // capget, capset: the header and the data copied in and out once here, as Linux's (EFAULT
      // for either nowhere, not a fault of the engine's; another thread changing them meanwhile changes nothing)
      uint32_t hp[2], d[6] = {0};
      if (user_read(m, a[0], hp, sizeof hp)) { r = -EFAULT; break; }
      int n = hp[0] == 0x19980330 ? 1 : hp[0] == 0x20080522 || hp[0] == 0x20071026 ? 2 : 0;  // (version 1: the low 32)
      if (!n) {  // a version not known: the one to use put there (a probe, with no data, has it so)
        uint32_t v = 0x20080522;
        r = user_write(m, a[0], &v, sizeof v) ? -EFAULT : a[1] ? -EINVAL : 0;
        break;
      }
      if ((int)hp[1] < 0) { r = -EINVAL; break; }
      if (nr == 91 && hp[1] && (int)hp[1] != t->tid) { r = -EPERM; break; }  // another thread's (before its data is looked at)
      if (nr == 90) {  // a thread's, by its tid (0: the calling one's), each its own as Linux's; ESRCH for none here
        uint64_t e = 0, q = 0, i = 0;
        vtask_t *o = NULL;
        pthread_mutex_lock(&proc_lock);
        for (int k = 0; hp[1] && (int)hp[1] != t->tid && k < MAXPROC && !o; k++)
          for (vtask_t *x = procs[k] && !procs[k]->reaped ? procs[k]->tasks : NULL; x && !o; x = x->next) if (x->tid == (int)hp[1] && !x->dead) o = x;
        int none = hp[1] && (int)hp[1] != t->tid && !o;
        // (a first thread ended while others run on: its capabilities as they were, as Linux's zombie leader's)
        if (none && p->leader_gone && (int)hp[1] == p->pid) { none = 0; ids_caps(&p->leader_caps, &e, &q, &i); }
        else if (!none) ids_caps(o ? &o->caps : &t->caps, &e, &q, &i);
        pthread_mutex_unlock(&proc_lock);
        struct thread_state ts;  // (another engine's on the root: asked of it, vm/peers.c; ESRCH if none comes)
        if (none && !peer_state((int)hp[1], &ts, 1)) { none = 0; e = ts.cap_eff; q = ts.cap_prm; i = ts.cap_inh; }
        if (none) { r = -ESRCH; break; }
        for (int k = 0; k < n; k++) { d[3 * k] = (uint32_t)(e >> 32 * k); d[3 * k + 1] = (uint32_t)(q >> 32 * k); d[3 * k + 2] = (uint32_t)(i >> 32 * k); }
        r = !a[1] ? 0 : user_write(m, a[1], d, 12 * (size_t)n) ? -EFAULT : 0;
        break;
      }
      if (user_read(m, a[1], d, 12 * (size_t)n)) { r = -EFAULT; break; }
      uint64_t e = 0, q = 0, i = 0;
      for (int k = 0; k < n; k++) { e |= (uint64_t)d[3 * k] << 32 * k; q |= (uint64_t)d[3 * k + 1] << 32 * k; i |= (uint64_t)d[3 * k + 2] << 32 * k; }
      r = ids_capset(e, q, i);
      break;
    }
    case 145: case 146: case 147: case 151: {  // setreuid, setuid, setresuid, setfsuid (sys/identity.c): this
      // thread's uids and capabilities, as Linux's (libc makes every thread's call itself)
      uint32_t moved[8];
      pthread_mutex_lock(&proc_lock);
      r = ids_change(nr, a[0], a[1], a[2], moved);
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 277: r = do_seccomp(t, (unsigned)a[0], (unsigned)a[1], a[2]); break;  // seccomp (vm/seccomp.c)
    case 178: r = t->tid; break;
    case 173: pthread_mutex_lock(&proc_lock); r = p->parent ? p->parent->pid : 0; pthread_mutex_unlock(&proc_lock); break;
    case 155: case 156: {  // getpgid, getsid: of another engine's process on the root too, as it published them (vm/peers.c)
      pthread_mutex_lock(&proc_lock); proc_t *q = a[0] ? proc_by_pid((int)a[0]) : p; r = !q ? -3 : nr == 155 ? q->pgid : q->sid; pthread_mutex_unlock(&proc_lock);
      struct peer_view v;
      if (r == -3 && peer_find((int)a[0], &v)) r = nr == 155 ? v.pgid : v.sid;
      break;
    }
    case 154: {  // setpgid: the caller or a child of its, into a group of its session (so a group is one engine's, its session's)
      int who = (int)a[0], pg = (int)a[1];
      if (who < 0 || pg < 0) { r = -EINVAL; break; }
      pthread_mutex_lock(&proc_lock);
      proc_t *q = who ? proc_by_pid(who) : p;
      if (!q || q->zombie || (q != p && q->parent != p)) r = -3;
      else if (q->sid == q->pid || q->sid != p->sid) r = -1;  // a session leader, or a child in another session
      else {
        if (!pg) pg = q->pid;
        int ok = pg == q->pid;
        for (int i = 0; i < MAXPROC && !ok; i++) ok = procs[i] && procs[i]->pgid == pg && procs[i]->sid == q->sid;  // (a zombie, until reaped, still in it)
        if (ok) q->pgid = pg;
        r = ok ? 0 : -1;
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 157: {  // setsid: not while a group has the caller's pid for its id (its own, or one it left)
      pthread_mutex_lock(&proc_lock);
      int taken = 0;
      for (int i = 0; i < MAXPROC && !taken; i++) taken = procs[i] && procs[i]->pgid == p->pid;  // (a zombie, until reaped, too)
      if (taken) r = -1;
      else { p->sid = p->pgid = p->pid; r = p->sid; }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 220: r = do_clone(t, a[0], a[1], a[2], a[3], a[4]); break;
    case 435: r = -38; break;  // clone3: libc falls back to clone
    case 221: r = do_execve(t, a[0], a[1], a[2]); if (!r) { call_fds_close(); return 0; } break;  // the registers are the new program's
    case 281: {  // execveat: a path from a directory descriptor, or (AT_EMPTY_PATH) the descriptor's own file
      if (a[4] & ~0x1100ull) { r = -EINVAL; break; }  // AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW
      char rel[4096], gp[4096];
      if ((r = user_str(m, a[1], rel, sizeof rel))) break;
      int dirfd = (int)a[0], hf = -1, cloexec = 0;
      if (!rel[0] && !(a[4] & 0x1000)) { r = -ENOENT; break; }
      if (!rel[0] || (rel[0] != '/' && dirfd != -100)) {  // the descriptor's: held until exec is done with it
        pthread_mutex_lock(&proc_lock);
        if ((hf = fd_host(p, dirfd)) >= 0) { href_get(hf); cloexec = p->files->cloexec[dirfd]; }
        pthread_mutex_unlock(&proc_lock);
        if (hf < 0) { r = -EBADF; break; }
      }
      if (!rel[0]) snprintf(gp, sizeof gp, "/dev/fd/%d", dirfd);  // (Linux's name for it; the open file itself is run)
      else if (hf < 0) strlcpy(gp, rel, sizeof gp);
      else {  // below a directory descriptor: /dev/fd/N/name, as Linux names it (ENOTDIR for another kind;
              // ENAMETOOLONG, not a shorter path's program, when too long)
        struct stat st;
        if (sys_fd_fstat(hf, &st)) r = -EBADF;
        else if (!S_ISDIR(st.st_mode)) r = -20;
        else if (snprintf(gp, sizeof gp, "/dev/fd/%d/%s", dirfd, rel) >= (int)sizeof gp) r = -36;
      }
      if (!r) {
        // the descriptor itself (its file, or the directory a name is looked up in), its close-on-exec
        // (a script's interpreter then has no name to open), AT_SYMLINK_NOFOLLOW (ELOOP from the lookup
        // that picks the file)
        exec_first(rel[0] ? -1 : hf, rel[0] ? hf : -1, hf >= 0 && cloexec, rel[0] && (a[4] & 0x100));
        r = do_execve_path(t, gp, a[2], a[3]);
      }
      if (hf >= 0) { pthread_mutex_lock(&proc_lock); href_put(hf); pthread_mutex_unlock(&proc_lock); }
      if (!r) { call_fds_close(); return 0; }
      break;
    }
    case 260: r = do_wait4(t, (int)a[0], a[1], (int)a[2]); break;
    case 95: r = do_waitid(t, (int)a[0], (int)a[1], a[2], (int)a[3]); break;
    case 140: case 141: r = do_sched(t, nr, a); break;  // setpriority, getpriority (vm/sched.c)
    case 98: r = do_futex(t, a); if (vm_log && (vm_log > 2 || (r < 0 && (vm_log > 1 || (r != -11 && r != -110 && r != -4))))) fprintf(stderr, "[dockless] pid %d tid %d futex %llx op %llx val %llx ts %llx -> %lld\n", p->pid, t->tid, a[0], a[1], a[2], a[3], r); break;
    case 129: r = do_kill(t, (int)a[0], (int)a[1]); break;
    case 130: r = do_tkill(t, 0, (int)a[0], (int)a[1]); break;
    case 131: r = (int)a[0] <= 0 ? -EINVAL : do_tkill(t, (int)a[0], (int)a[1], (int)a[2]); break;
    case 138: case 240: {  // rt_sigqueueinfo, rt_tgsigqueueinfo
      uint8_t info[128];
      if (user_read(m, nr == 138 ? a[2] : a[3], info, sizeof info)) { r = -EFAULT; break; }
      r = nr == 138 ? do_sigqueue(t, (int)a[0], 0, (int)a[1], info) : do_sigqueue(t, (int)a[0], (int)a[1], (int)a[2], info);
      break;
    }
    case 134: {  // rt_sigaction
      int sig = (int)a[0];
      if (sig < 1 || sig > 64 || ((sig == 9 || sig == 19) && a[1])) { r = -EINVAL; break; }
      pthread_mutex_lock(&proc_lock);
      if (a[2]) memcpy((void *)gx(a[2]), &p->act[sig], 32);
      if (a[1]) { memcpy(&p->act[sig], (void *)gx(a[1]), 32); if (dropped(p, sig)) { int q = sig >= 32 ? sig - 32 : 0; p->pending &= ~SIGBIT(sig); p->guest_sent &= ~SIGBIT(sig); if (sig >= 32) p->rtq[q].n = 0; for (vtask_t *o = p->tasks; o; o = o->next) { o->pending &= ~SIGBIT(sig); o->guest_sent &= ~SIGBIT(sig); if (sig >= 32) o->rtq[q].n = 0; } } }  // (a real-time one's queue too)
      pthread_mutex_unlock(&proc_lock);
      r = 0; break;
    }
    case 135: {  // rt_sigprocmask
      pthread_mutex_lock(&proc_lock);
      if (a[2]) *(uint64_t *)gx(a[2]) = t->blocked;
      if (a[1]) {
        uint64_t set = *(uint64_t *)gx(a[1]);
        if (a[0] == 0) t->blocked |= set; else if (a[0] == 1) t->blocked &= ~set; else if (a[0] == 2) t->blocked = set;
        else { pthread_mutex_unlock(&proc_lock); r = -EINVAL; break; }
        t->blocked &= ~UNBLOCKABLE;
      }
      pthread_mutex_unlock(&proc_lock);
      r = 0; break;
    }
    case 136: pthread_mutex_lock(&proc_lock); *(uint64_t *)gx(a[0]) = (t->pending | p->pending) & t->blocked; pthread_mutex_unlock(&proc_lock); r = 0; break;
    case 133: {  // rt_sigsuspend
      uint64_t set = *(uint64_t *)gx(a[0]);
      pthread_mutex_lock(&proc_lock);
      t->suspend_mask = t->blocked; t->in_suspend = 1;
      t->blocked = set & ~UNBLOCKABLE;
      drop_ignored_locked(t);  // (those its mask lets through, ignored: gone now, as Linux's)
      if (!deliverable(t) && !t->dead) { pthread_mutex_unlock(&proc_lock); park(t); pthread_mutex_lock(&proc_lock); }
      while (!deliverable(t) && !t->dead) pthread_cond_wait(&proc_cond, &proc_lock);
      pthread_mutex_unlock(&proc_lock);
      unpark(t);
      r = -4;
      hv_vcpu_set_reg(t->vcpu, HV_REG_X0, (uint64_t)r);
      return 0;  // no restart
    }
    case 137: {  // rt_sigtimedwait
      uint64_t set = *(uint64_t *)gx(a[0]);
      int64_t ts[2] = {0, 0}; if (a[2]) memcpy(ts, (void *)gx(a[2]), 16);
      struct timespec dl; clock_gettime(CLOCK_REALTIME, &dl); dl.tv_sec += ts[0]; dl.tv_nsec += ts[1]; if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
      pthread_mutex_lock(&proc_lock);
      r = -11;
      for (;;) {
        uint64_t hit = (t->pending | p->pending) & set;
        if (hit) {
          int sig = __builtin_ctzll(hit) + 1;
          struct sinfo si = sig_take_locked(t, sig);
          if (a[1]) { uint8_t o[128]; sig_siginfo(o, sig, &si); memcpy((void *)gx(a[1]), o, sizeof o); }
          r = sig; break;
        }
        if (deliverable(t) || t->dead) { r = -4; break; }
        if (a[2] ? pthread_cond_timedwait(&proc_cond, &proc_lock, &dl) == ETIMEDOUT : pthread_cond_wait(&proc_cond, &proc_lock)) break;
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 132: {  // sigaltstack
      if (a[1]) { uint64_t *o = (uint64_t *)gx(a[1]); o[0] = t->alt_sp; o[1] = t->alt_size ? 0 : 2; o[2] = t->alt_size; }
      if (a[0]) { uint64_t *n = (uint64_t *)gx(a[0]); if ((int)n[1] & 2) { t->alt_sp = t->alt_size = 0; } else { t->alt_sp = n[0]; t->alt_size = n[2]; } }
      r = 0; break;
    }
    case 139: do_sigreturn(t); return 0;  // the registers are the interrupted ones
    case 118: case 119: case 120: case 121: case 122: case 123: case 127: case 274: case 275: r = do_sched(t, nr, a); break;  // (vm/sched.c)
    case 30: case 31: r = do_ioprio(t, nr, a); break;  // ioprio_set, ioprio_get (vm/sched.c)
    case 163: case 164: case 261: r = do_rlimit(t, nr, a); break;  // getrlimit, setrlimit, prlimit64 (vm/limits.c)
    case 228: case 229: case 230: case 231: case 284: r = do_mlock(t, nr, a); break;  // mlock, munlock, mlockall, munlockall, mlock2
    case 168: {  // getcpu: one node; the CPU from the thread, so per-CPU caches spread out
      int ncpu = 1; size_t l = sizeof ncpu; sysctlbyname("hw.ncpu", &ncpu, &l, NULL, 0);
      if (a[0]) *(uint32_t *)gx(a[0]) = (uint32_t)(t->tid % (ncpu > 0 ? ncpu : 1));
      if (a[1]) *(uint32_t *)gx(a[1]) = 0;
      r = 0; break;
    }
    case 29: {  // ioctl: a terminal's (vm/tty.c); FIONREAD on an inotify fd is the size of its queued records
      if (a[1] == 0x8912) {  // SIOCGIFCONF on a socket: lo and eth0 as sys/file.c answers for them, a 40-byte struct ifreq
                             // each; struct ifconf {int len; char *buf} read once, the buffer checked as it is used
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h >= 0) href_get(h);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        struct stat st;
        int sock = !fstat(h, &st) && S_ISSOCK(st.st_mode);
        pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
        if (!sock) { r = -ENOTTY; break; }
        if (user_rw(m, a[2], 16, 1)) { r = -EFAULT; break; }
        struct { int32_t len, pad; uint64_t buf; } c;
        memcpy(&c, (void *)gx(a[2]), sizeof c);
        uint32_t ip = net_my_ip();
        int nif = ip ? 2 : 1, k = 0;
        if (!c.buf) c.len = nif * 40;
        else {
          int fits = c.len < 0 ? 0 : c.len / 40 < nif ? c.len / 40 : nif;
          if (fits && user_rw(m, c.buf, (uint64_t)fits * 40, 1)) { r = -EFAULT; break; }
          for (; k < fits; k++) {
            char ifr[40] = {0};
            strcpy(ifr, k ? "eth0" : "lo");
            *(uint16_t *)(ifr + 16) = 2;  // AF_INET
            *(uint32_t *)(ifr + 20) = htonl(k ? ip : 0x7f000001);
            memcpy((void *)gx(c.buf + 40 * (uint64_t)k), ifr, 40);
          }
          c.len = k * 40;
        }
        *(int32_t *)gx(a[2]) = c.len;
        r = 0; break;
      }
      if (a[1] == 0x5421) {  // FIONBIO on an inotify or signalfd fd: its O_NONBLOCK, as F_SETFL's (the host pipe stays nonblocking);
        // the descriptor found and its flag set in one hold of proc_lock (no close and reuse of the number between)
        int32_t on;
        if (user_read(m, a[2], &on, 4)) { r = -EFAULT; break; }  // (copied with the page held: no munmap meanwhile)
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]), ino = h >= 0 ? vino_of(h) : -1, sfd = h >= 0 && ino < 0 ? vsfd_of(h) : -1;
        int *fl = ino >= 0 ? &vinos[ino].fl : sfd >= 0 ? &vsfds[sfd].fl : NULL;
        if (fl && on) __atomic_or_fetch(fl, 04000, __ATOMIC_RELAXED);
        else if (fl) __atomic_and_fetch(fl, ~04000, __ATOMIC_RELAXED);
        pthread_mutex_unlock(&proc_lock);
        if (fl) { r = 0; break; }
      }
      if (a[1] == 0x5452) {  // FIOASYNC: the descriptor (EBADF), then its int copied (EFAULT), as Linux's; an image's file too
        int32_t on;
        pthread_mutex_lock(&proc_lock);
        int h = call_dup_locked(fd_host(p, (int)a[0]));
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        if (user_read(m, a[2], &on, 4)) { r = -EFAULT; break; }
        r = sys_fioasync(h, on);
        break;
      }
      if (((a[1] >> 8) & 0xff) == 0x54) {
        pthread_mutex_lock(&proc_lock);
        int h = call_dup_locked(fd_host(p, (int)a[0]));
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -9; break; }
        if (vm_tty_ioctl(t, h, a[1], a[2], &r)) break;
      }
      pthread_mutex_lock(&proc_lock);
      int ino = a[1] == 0x541B ? vino_of(fd_host(p, (int)a[0])) : -1;
      pthread_mutex_unlock(&proc_lock);
      if (ino < 0) goto through;
      vino_t *v = &vinos[ino];
      pthread_mutex_lock(&v->lock);
      int total = 0;
      for (ino_ev_t *e = v->head; e; e = e->next) total += 16 + (e->name[0] ? (int)((strlen(e->name) + 1 + 15) & ~15ul) : 0);
      pthread_mutex_unlock(&v->lock);
      *(int32_t *)gx(a[2]) = total;
      r = 0; break;
    }
    case 26: r = ino_init(p, (int)a[0]); break;                                  // inotify_init1
    case 27: r = ino_add(p, (int)a[0], (char *)gx(a[1]), (uint32_t)a[2]); break;   // inotify_add_watch
    case 28: r = ino_rm(p, (int)a[0], (int)a[1]); break;                         // inotify_rm_watch
    case 194: r = do_shmget((int)a[0], a[1], (int)a[2]); break;
    case 196: r = do_shmat(t, (int)a[0], a[1], (int)a[2]); break;
    case 197: r = do_shmdt(t, a[0]); break;
    case 195: r = do_shmctl((int)a[0], (int)a[1] & 0xff, a[2]); break;
    case 74: {  // signalfd4(fd, mask, size, flags)
      uint64_t mask = *(uint64_t *)gx(a[1]) & ~UNBLOCKABLE;
      pthread_mutex_lock(&proc_lock);
      if ((int)a[0] >= 0) {
        int i = vsfd_of(fd_host(p, (int)a[0]));
        if (i < 0) r = -EINVAL; else { vsfds[i].mask = mask; r = a[0]; }
        pthread_mutex_unlock(&proc_lock);
        break;
      }
      int i, pp[2];
      for (i = 0; i < MAXSFD && vsfds[i].used; i++) {}
      if (i == MAXSFD || pipe(pp)) { pthread_mutex_unlock(&proc_lock); r = -24; break; }
      fcntl(pp[0], F_SETFL, O_NONBLOCK); fcntl(pp[1], F_SETFL, O_NONBLOCK);
      vsfds[i].used = 1; vsfds[i].rfd = pp[0]; vsfds[i].wfd = pp[1]; vsfds[i].p = p; vsfds[i].mask = mask; vsfds[i].fl = a[3] & 04000;
      r = fd_install(p, pp[0], 0, (a[3] & 02000000) != 0);
      if (r < 0) { close(pp[0]); close(pp[1]); vsfds[i].used = 0; pthread_mutex_unlock(&proc_lock); break; }  // (EMFILE)
      hrefs[pp[0]] = 1;
      if (((t->pending | p->pending) & mask)) { char b = 1; if (write(pp[1], &b, 1)) {} }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 102: r = do_setitimer(p, (int)a[0], NULL, a[1] ? (int64_t *)gx(a[1]) : NULL); break;
    case 103: r = do_setitimer(p, (int)a[0], a[1] ? (int64_t *)gx(a[1]) : NULL, a[2] ? (int64_t *)gx(a[2]) : NULL); break;
    case 107: {  // timer_create(clock, sigevent, &id)
      int notify = 0, signo = 14, tid = t->tid; uint64_t value = 0;
      if (a[1]) { uint8_t *ev = (uint8_t *)gx(a[1]); value = *(uint64_t *)ev; signo = *(int32_t *)(ev + 8); notify = *(int32_t *)(ev + 12); if (notify == 4) tid = *(int32_t *)(ev + 16); }
      if (notify == 2 || (notify != 1 && (signo < 1 || signo > 64))) { r = -EINVAL; break; }  // SIGEV_THREAD is libc's own
      pthread_mutex_lock(&proc_lock);
      int i = vtimer_new(p, notify, signo, tid, a[1] ? value : 0);
      if (i >= 0 && !a[1]) vtimers[i].value = i;
      pthread_mutex_unlock(&proc_lock);
      if (i < 0) { r = i; break; }
      *(int32_t *)gx(a[2]) = i;
      r = 0; break;
    }
    case 110: case 108: {  // timer_settime(id, flags, new, old), timer_gettime(id, cur)
      int i = (int)a[0];
      pthread_mutex_lock(&proc_lock);
      if (i < 0 || i >= MAXVTIMERS || !vtimers[i].used || vtimers[i].p != p) { pthread_mutex_unlock(&proc_lock); r = -EINVAL; break; }
      uint64_t oiv = 0, oleft = 0;
      int64_t *ov = nr == 108 ? (int64_t *)gx(a[1]) : a[3] ? (int64_t *)gx(a[3]) : NULL;
      if (nr == 110) {
        int64_t *nv = (int64_t *)gx(a[2]);
        uint64_t value = nv[2] * 1000000000ull + nv[3], iv = nv[0] * 1000000000ull + nv[1];
        if (value && (a[1] & 1)) {  // TIMER_ABSTIME, against the realtime clock
          struct timespec rt; clock_gettime(CLOCK_REALTIME, &rt);
          uint64_t now = rt.tv_sec * 1000000000ull + rt.tv_nsec;
          value = value > now ? value - now : 1;
        }
        vtimer_set(i, value, iv, &oiv, &oleft);
      } else { uint64_t now = mono_ns(); oiv = vtimers[i].interval_ns; oleft = vtimers[i].expires_ns > now ? vtimers[i].expires_ns - now : 0; }
      pthread_mutex_unlock(&proc_lock);
      if (ov) { ov[0] = oiv / 1000000000; ov[1] = oiv % 1000000000; ov[2] = oleft / 1000000000; ov[3] = oleft % 1000000000; }
      r = 0; break;
    }
    case 109: r = 0; break;  // timer_getoverrun
    case 111: {
      pthread_mutex_lock(&proc_lock);
      int i = (int)a[0];
      if (i < 0 || i >= MAXVTIMERS || !vtimers[i].used || vtimers[i].p != p) r = -EINVAL; else { vtimer_free(i); r = 0; }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 17: {  // getcwd
      char g[4096];
      if (p->gcwd[0] == '/') strlcpy(g, p->gcwd, sizeof g);
      else sys_host_to_guest(p->cwd, g, sizeof g);
      size_t n = strlen(g) + 1;
      if (n > a[1]) { r = -34; break; }
      memcpy((void *)gx(a[0]), g, n);
      r = n; break;
    }
    case 49: case 50: {  // chdir, fchdir
      char h[4096], g[4096];
      if (nr == 49) {
        int e = perm_chdir((char *)gx(a[0]), -1);  // (searchable, and each directory on the way: sys/perm.c)
        if (!e) e = sys_chdir_path((char *)gx(a[0]), h, g);
        if (e) { r = e; break; }
      } else {
        pthread_mutex_lock(&proc_lock); int hf = fd_host(p, (int)a[0]); pthread_mutex_unlock(&proc_lock);
        struct stat st;
        if (hf < 0 || sys_fd_path(hf, h) < 0 || sys_fd_fstat(hf, &st)) { r = -9; break; }
        if (!S_ISDIR(st.st_mode)) { r = -20; break; }
        if ((r = perm_chdir(NULL, hf))) break;
        sys_fd_place(hf, h, g, sizeof g);  // (a directory's descriptor: the place it was opened through)
      }
      strlcpy(p->cwd, h, sizeof p->cwd);
      strlcpy(p->gcwd, g, sizeof p->gcwd);
      r = 0; break;
    }
    case 23: case 24: {  // dup, dup3
      pthread_mutex_lock(&proc_lock);
      int h = fd_host(p, (int)a[0]);
      if (h < 0) r = -9;
      else if (nr == 24 && a[0] == a[1]) r = -EINVAL;
      else if (nr == 23) r = fd_install(p, h, 0, 0);
      else if ((uint64_t)a[1] >= FD_MAX) r = -9;
      else r = fd_install_at(p, h, (int)a[1], (a[2] & 0x80000) != 0);
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 57: {  // close
      pthread_mutex_lock(&proc_lock);
      int h = fd_host(p, (int)a[0]);
      if (h >= 0) fd_drop(p, (int)a[0]);
      pthread_mutex_unlock(&proc_lock);
      r = h < 0 ? -9 : 0;
      break;
    }
    case 436: {  // close_range
      pthread_mutex_lock(&proc_lock);
      for (uint64_t g = a[0]; g <= a[1] && g < (uint64_t)p->files->n; g++) {
        int h = p->files->host[g];
        if (h < 0) continue;
        if (a[2] & 4) p->files->cloexec[g] = 1; else fd_drop(p, (int)g);
      }
      pthread_mutex_unlock(&proc_lock);
      r = 0; break;
    }
    case 65: if ((r = vm_tty_read_check(t, (int)a[0]))) break; goto dumpio;  // readv
    case 63: {  // read: a signalfd's records come from the pending signals; the terminal's stop a background group
      if ((r = vm_tty_read_check(t, (int)a[0]))) break;
      pthread_mutex_lock(&proc_lock);
      int ino = vino_of(fd_host(p, (int)a[0]));
      if (ino >= 0) { pthread_mutex_unlock(&proc_lock); r = ino_read(t, ino, a[1], a[2]); break; }
      int i = vsfd_of(fd_host(p, (int)a[0]));
      if (i < 0) { pthread_mutex_unlock(&proc_lock); goto dumpio; }
      if (a[2] < 128) { pthread_mutex_unlock(&proc_lock); r = -EINVAL; break; }
      for (;;) {
        uint64_t hit = (t->pending | p->pending) & vsfds[i].mask;
        size_t n = 0;
        while (hit && n + 128 <= a[2]) {
          int sig = __builtin_ctzll(hit) + 1;
          hit &= ~SIGBIT(sig);
          struct sinfo si = sig_take_locked(t, sig);
          uint8_t rec[128];
          sig_ssi(rec, sig, &si);
          memcpy((uint8_t *)gx(a[1]) + n, rec, 128);
          n += 128;
        }
        if (n) {
          char d[64];
          while (read(vsfds[i].rfd, d, sizeof d) > 0) {}
          if ((t->pending | p->pending) & vsfds[i].mask) { char b = 1; if (write(vsfds[i].wfd, &b, 1)) {} }
          r = n; break;
        }
        if (__atomic_load_n(&vsfds[i].fl, __ATOMIC_RELAXED) & 04000) { r = -11; break; }
        if (deliverable(t) || t->dead) { r = -4; break; }
        pthread_cond_wait(&proc_cond, &proc_lock);
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 72: {  // pselect6: the sets hold guest fd numbers, so it is a poll of their host fds
      int nfds = (int)a[0];
      if (nfds < 0 || nfds > 1024) { r = -EINVAL; break; }
      uint64_t *sets[3] = {a[1] ? (uint64_t *)gx(a[1]) : NULL, a[2] ? (uint64_t *)gx(a[2]) : NULL, a[3] ? (uint64_t *)gx(a[3]) : NULL};
      struct pollfd pf[1024]; int gfd[1024], n = 0;
      pthread_mutex_lock(&proc_lock);
      int bad = 0;
      for (int g = 0; g < nfds; g++) {
        short ev = 0;
        if (sets[0] && (sets[0][g / 64] >> (g % 64) & 1)) ev |= POLLIN;
        if (sets[1] && (sets[1][g / 64] >> (g % 64) & 1)) ev |= POLLOUT;
        if (sets[2] && (sets[2][g / 64] >> (g % 64) & 1)) ev |= POLLPRI;
        if (!ev) continue;
        int h = fd_host(p, g);
        if (h < 0) { bad = 1; break; }
        pf[n].fd = h; pf[n].events = ev; pf[n].revents = 0; gfd[n++] = g;
      }
      pthread_mutex_unlock(&proc_lock);
      if (bad) { r = -9; break; }
      int64_t ts[2] = {0, 0};
      if (a[4]) {
        if (user_read(m, a[4], ts, sizeof ts)) { r = -EFAULT; break; }
        if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) { r = -EINVAL; break; }
      }
      int ms = a[4] && !ts[0] && !ts[1] ? 0 : -1;
      // a signal pending as it starts (its mask's in force): a look at the fds, then EINTR if none is ready,
      // as Linux's do_select
      pthread_mutex_lock(&proc_lock);
      int pend = deliverable(t) || t->dead;
      pthread_mutex_unlock(&proc_lock);
      static const int64_t zero[2] = {0, 0};
      if (pend) ms = 0;
      uint64_t t0 = mono_ns();
      if (ms) park(t);
      int got = sys_poll_until(pf, n, pend ? zero : a[4] ? ts : NULL);
      if (pend && got == 0) {
        if (a[4]) timeout_left(m, a[4], ts, 0, 0);
        r = -4;
        break;
      }
      int e = errno;
      uint64_t t1 = mono_ns();  // (before unpark, which may wait for a vCPU: not the call's time)
      if (ms) unpark(t);
      if (a[4]) timeout_left(m, a[4], ts, t1 - t0, got == 0);
      if (got < 0) { r = -sys_lerr(e); break; }
      for (int k = 0; k < 3; k++) if (sets[k]) memset(sets[k], 0, ((nfds + 63) / 64) * 8);
      r = 0;
      for (int i = 0; i < n; i++) {
        int g = gfd[i];
        if (sets[0] && (pf[i].revents & (POLLIN | POLLHUP | POLLERR))) { sets[0][g / 64] |= 1ull << (g % 64); r++; }
        if (sets[1] && (pf[i].revents & (POLLOUT | POLLERR))) { sets[1][g / 64] |= 1ull << (g % 64); r++; }
        if (sets[2] && (pf[i].revents & POLLPRI)) { sets[2][g / 64] |= 1ull << (g % 64); r++; }
      }
      break;
    }
    case 25:  // fcntl: F_DUPFD and F_DUPFD_CLOEXEC make guest numbers
      if (a[1] == 0 || a[1] == 1030) {
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h < 0) r = -9;
        else r = fd_install(p, h, (int)a[2], a[1] == 1030);
        pthread_mutex_unlock(&proc_lock);
        break;
      }
      if (a[1] == 1 || a[1] == 2) {  // F_GETFD, F_SETFD: the guest fd's own flag
        pthread_mutex_lock(&proc_lock);
        int g = (int)a[0];
        if (fd_host(p, g) < 0) r = -9;
        else if (a[1] == 1) r = p->files->cloexec[g];
        else { p->files->cloexec[g] = a[2] & 1; r = 0; }
        pthread_mutex_unlock(&proc_lock);
        break;
      }
      // F_GETFL, F_SETFL on an inotify or signalfd fd: its status flags are the guest's own (the host pipe behind
      // it never blocks): what F_SETFL keeps on Linux (arm64's O_APPEND, O_NOATIME, O_NONBLOCK; O_DIRECT is
      // EINVAL, as neither can take it; O_NOATIME root's only; O_ASYNC never set, as no SIGIO comes of either here), and the access
      // mode Linux gives it (inotify O_RDONLY, signalfd O_RDWR)
      if (a[1] == 3 || a[1] == 4) {
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]), ino = h >= 0 ? vino_of(h) : -1, sfd = h >= 0 && ino < 0 ? vsfd_of(h) : -1;
        int *fl = ino >= 0 ? &vinos[ino].fl : sfd >= 0 ? &vsfds[sfd].fl : NULL;
        if (fl && a[1] == 3) r = __atomic_load_n(fl, __ATOMIC_RELAXED) | (sfd >= 0 ? 02 : 0);
        else if (fl && (a[2] & 0200000)) r = -EINVAL;
        else if (fl && (a[2] & 01000000) && !(__atomic_load_n(fl, __ATOMIC_RELAXED) & 01000000) && t->ids.fs_uid) r = -EPERM;  // O_NOATIME added: the owner (root) or CAP_FOWNER only (the fs uid's, as Linux's)
        else if (fl) { __atomic_store_n(fl, (int)(a[2] & (02000 | 01000000 | 04000)), __ATOMIC_RELAXED); r = 0; }
        pthread_mutex_unlock(&proc_lock);
        if (fl) break;
      }
      goto through;  // (not into getsockopt's case below)
    // reads and writes on a coredump_filter: its process's filter as it is now read, and set by each write, as
    // Linux's are (read, write, readv, writev, pread64, pwrite64, preadv, pwritev, preadv2, pwritev2)
    case 64: case 66: case 67: case 68: case 69: case 70: case 286: case 287:  // (read and readv come here from theirs)
    dumpio:
      if (__atomic_load_n(&proc_dump_fds, __ATOMIC_RELAXED)) {
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]), handled = h >= 0 && h < HREF_MAX && proc_dump_fd[h];
        if (handled) r = dump_io(m, h, nr, a);
        pthread_mutex_unlock(&proc_lock);
        if (handled) break;
      }
      goto through;
    case 209:  // getsockopt(SOL_SOCKET, SO_PEERCRED): the peer's credentials as dockless noted them (vm/peercred.c)
      if (a[1] == 1 && a[2] == 17) {
        if (user_rw(m, a[4], 4, 1)) { r = -EFAULT; break; }
        int32_t len = *(int32_t *)gx(a[4]), cred[3];
        if (len < 0) { r = -EINVAL; break; }
        if (len > 12) len = 12;
        if (len && user_rw(m, a[3], (uint64_t)len, 1)) { r = -EFAULT; break; }
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h >= 0) href_get(h);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        r = peercred_get(h, cred);
        pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
        if (!r) { memcpy((void *)gx(a[3]), cred, (size_t)len); *(int32_t *)gx(a[4]) = len; }
        break;
      }
      goto through;
    default: through: {
      uint64_t saved[6];
      memcpy(saved, a, sizeof saved);
      int pinned[6], npin = 0;
      if (nr >= 0 && nr < 460 && fdargs[nr]) {
        pthread_mutex_lock(&proc_lock);
        int bad = 0;
        for (int k = 0; k < 6; k++) {
          if (!(fdargs[nr] & (1 << k))) continue;
          int g = (int)a[k];
          if (g == -100 || g < 0) continue;
          int h = fd_host(p, g);
          if (h < 0) bad = 1;
          else if (npin < 6) { href_get(h); pinned[npin++] = h; }  // a close on another thread must not free the number mid-call
          a[k] = (uint64_t)(int64_t)h;
        }
        if (bad) { while (npin) href_put(pinned[--npin]); }
        pthread_mutex_unlock(&proc_lock);
        if (bad) { r = -9; break; }
      }
      // ppoll: the pollfd array carries fds
      // poll gets dockless's own copy with host fds (pinned): nothing another thread writes to guest
      // memory reaches the host call
      struct pollfd hpf_s[1024], *hpf = hpf_s; int npfd = 0;
      if (nr == 73) {
        // its timeout read once: the one waited for and the one what is left of is written back from
        sys_poll_timed = 1;
        int bad_ts = 0;
        if (a[2]) {
          bad_ts = user_read(m, a[2], sys_poll_ts, sizeof sys_poll_ts) ? -EFAULT
                   : sys_poll_ts[0] < 0 || sys_poll_ts[1] < 0 || sys_poll_ts[1] >= 1000000000 ? -EINVAL : 0;
          sys_poll_timed = 2;
        }
        if (bad_ts || a[1] > FD_MAX || (a[1] && user_ok(m, a[0], a[1] * 8))) {
          r = bad_ts ? bad_ts : a[1] > FD_MAX ? -EINVAL : -EFAULT;
          sys_poll_timed = 0;
          if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); }
          break;
        }
        npfd = (int)a[1];
        if (npfd > 1024 && !(hpf = malloc(npfd * sizeof *hpf))) { r = -ENOMEM; if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); } break; }
        const int32_t *gp = npfd ? (const int32_t *)gx(a[0]) : NULL;
        pthread_mutex_lock(&proc_lock);
        for (int k = 0; k < npfd; k++) {
          int g = gp[2 * k];
          hpf[k].fd = g < 0 ? -1 : fd_host(p, g);
          if (g >= 0 && hpf[k].fd < 0) hpf[k].fd = INT32_MAX;  // not open: the host reports POLLNVAL for it, as Linux does
          hpf[k].events = (short)gp[2 * k + 1]; hpf[k].revents = 0;
          href_get(hpf[k].fd);
        }
        pthread_mutex_unlock(&proc_lock);
        sys_pollfds = hpf;
      }
      dkl_cwd = p->cwd;
      sys_x86 = p->x86_upcall != 0;
      dkl_gcwd = p->gcwd;
      // a buffer the host kernel will write: registered under proc_lock before it is made writable, so a
      // fork either sees it (and copies the chunk for the child) or runs first (and the prefault then
      // breaks the copy-on-write it set up)
      if (nr == 63 || nr == 67 || nr == 207 || nr == 61) {
        pthread_mutex_lock(&proc_lock); t->busy_start = a[1]; t->busy_end = a[1] + a[2]; pthread_mutex_unlock(&proc_lock);
      }
      int pe = prefault_args(m, nr, a);
      if (!pe) pe = io_plan(m, nr, a);
      if (pe || strict_args(m, nr, a)) {
        t->busy_start = t->busy_end = 0;
        r = pe == -EINVAL ? -EINVAL : -EFAULT;  // (EINVAL: memfd_create's name too long, a read's length past SSIZE_MAX)
        sys_io_iov = NULL;
        if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); }
        if (nr == 73) { sys_pollfds = NULL; pthread_mutex_lock(&proc_lock); for (int k = 0; k < npfd; k++) href_put(hpf[k].fd); pthread_mutex_unlock(&proc_lock); if (hpf != hpf_s) free(hpf); }
        break;
      }
      int parked = may_wait(nr, a);
      if (nr == 56) proc_dump_looked(1);  // (cleared: what this open's lookups go through, noted afresh)
      // SO_PEERCRED: the connecting end's process, before an accept can look (its address read only if it is there)
      if (nr == 203 && a[2] >= 3 && a[2] <= 128 && !user_rw(m, a[1], a[2], 0)) peercred_connecting((int)a[0], p, (const void *)gx(a[1]), a[2]);
      if (nr == 201) peercred_listening((int)a[0], p);  // the listener's, before a connect on another vCPU can reach it
      int in_proc = nr == 56 && (int)a[0] >= 0 && proc_under_root((int)a[0]);  // openat relative to an open /proc/<pid>
      if (in_proc) proc_fresh_at(m, (int)a[0], a[1], !(a[2] & 0100000));  // (its file written fresh, as a lookup by /proc's path writes it)
      if (parked) park(t);
      int hfd0 = (int)a[0];  // the host fd, before the result takes x[0]
      int coherent = __atomic_load_n(&nfile_sobjs, __ATOMIC_RELAXED) != 0;
      // copy_file_range (in, &off_in, out, &off_out, len) and sendfile (out, in, &off, count): where they read and write
      int moving = coherent && (nr == 285 || nr == 71);
      int src = nr == 285 ? (int)a[0] : (int)a[1], dst = nr == 285 ? (int)a[2] : (int)a[0];
      uint64_t mlen = nr == 285 ? a[4] : a[3];
      int64_t src_off = 0, dst_off = 0;
      if (moving) {
        uint64_t sp = nr == 285 ? a[1] : a[2];
        src_off = sp ? *(int64_t *)gx(sp) : lseek(src, 0, SEEK_CUR);
        dst_off = nr == 285 && a[3] ? *(int64_t *)gx(a[3]) : lseek(dst, 0, SEEK_CUR);
        if (src_off >= 0) sobj_sync(src, (uint64_t)src_off, mlen, 0);
      }
      // a vectored call's iovec as it was when the call ran (the read may land on the array itself)
      static __thread uint64_t iovs[2 * 1024];
      int niov = 0;
      uint64_t vlen = 0;
      if (coherent && (nr == 65 || nr == 66 || nr == 69 || nr == 70 || nr == 286 || nr == 287) && saved[2] <= 1024) {
        niov = (int)saved[2];
        memcpy(iovs, (void *)gx(saved[1]), (size_t)niov * 16);
        for (int k = 0; k < niov; k++) vlen += iovs[2 * k + 1];
      }
      // a read sees what the mappings hold: those bytes go to the file first (as one page cache would
      // have them already), so the read itself is right wherever it lands, even in the mapping
      if (coherent && (nr == 63 || nr == 67 || nr == 65 || nr == 69 || nr == 286)) {
        int64_t at = (nr == 67 || nr == 69 || (nr == 286 && (int64_t)saved[3] != -1)) ? (int64_t)saved[3] : lseek(hfd0, 0, SEEK_CUR);
        if (at >= 0) sobj_sync(hfd0, (uint64_t)at, nr == 63 || nr == 67 ? saved[2] : vlen, 0);
      }
      if (moving && nr == 71 && (fcntl(dst, F_GETFL) & O_APPEND)) { struct stat ds; if (!fstat(dst, &ds)) dst_off = ds.st_size; }  // appending: at the end
      // a signal already pending and a call that would wait now: not entered, EINTR as the wait would
      // end (kick's retries would interrupt it anyway; this only saves their delay)
      int interrupted = 0;
      if (parked) {
        uint64_t pend = (__atomic_load_n(&t->pending, __ATOMIC_RELAXED) | __atomic_load_n(&t->proc->pending, __ATOMIC_RELAXED)) &
                        ~(__atomic_load_n(&t->blocked, __ATOMIC_RELAXED) & ~UNBLOCKABLE);
        if (pend) {  // (not by one ignored: the actions read under the lock rt_sigaction changes them under)
          pthread_mutex_lock(&proc_lock);
          pend = sig_unignored(t->proc, pend);
          pthread_mutex_unlock(&proc_lock);
        }
        interrupted = pend || __atomic_load_n(&t->dead, __ATOMIC_RELAXED);
      }
      // ppoll's timeout, as it was read: what is left of it written back after (the clock read for it only)
      int has_pts = nr == 73 && sys_poll_timed == 2;
      int64_t pts[2] = {has_pts ? sys_poll_ts[0] : 0, has_pts ? sys_poll_ts[1] : 0};
      uint64_t w0 = has_pts ? mono_ns() : 0, w1 = 0;
      // (ppoll and epoll_pwait: a look first, as Linux's goes over the fds before it sees the signal; what is
      // ready, or POLLNVAL, is the result, EINTR only if nothing is)
      if (interrupted && (nr == 73 || nr == 22 || nr == 441)) {
        sys_poll_now = 1;
        sys_dispatch_fds(c, fdargs[nr]);
        sys_poll_now = 0;
        if ((int64_t)c->x[0] == 0) c->x[0] = (uint64_t)-4;
      } else if (interrupted) c->x[0] = (uint64_t)-4;  // EINTR, as the host call would have returned
      else sys_dispatch_fds(c, nr >= 0 && nr < 460 ? fdargs[nr] : 0);
      sys_io_iov = NULL;
      if (has_pts) w1 = mono_ns();  // (before unpark, which may wait for a vCPU: not the call's time)
      if (nr == 73) sys_poll_timed = 0;
      if (parked) unpark(t);
      if (has_pts && !interrupted && (int64_t)c->x[0] != -EINVAL && (int64_t)c->x[0] != -EFAULT) timeout_left(m, saved[2], pts, w1 - w0, (int64_t)c->x[0] == 0);
      t->busy_start = t->busy_end = 0;
      r = (int64_t)c->x[0];
      dkl_open_host[0] = 0;  // (one an open did not take: not the next's)
      // SO_PEERCRED's notes: a unix socket end made, connected or listening is this process's (r and hfd0: host fds)
      if (nr == 198 && r >= 0) peercred_made((int)r, p, 0);
      if (nr == 203 && (r == 0 || r == -115)) peercred_connected(hfd0, p);
      if (nr == 200 && r == 0) peercred_bound(hfd0, p);
      if ((nr == 202 || nr == 242) && r >= 0) peercred_accepted(hfd0, (int)r);
      if (nr == 201) peercred_listened(hfd0, r == 0);  // its peer its own once listening; not a listener after all if it failed
      if (moving && (int64_t)c->x[0] > 0 && dst_off >= 0) sobj_sync(dst, (uint64_t)dst_off, (uint64_t)c->x[0], 1);
      if (coherent && (r > 0 || ((nr == 46 || nr == 45) && r == 0) || (nr == 56 && r >= 0))) {  // shared file mappings: keep reads and writes in step
        switch (nr) {
          case 64: case 68: {  // write, pwrite64: the bytes go into the mappings too
            uint64_t off = nr == 68 ? saved[3] : (uint64_t)(lseek(hfd0, 0, SEEK_CUR) - r);
            sobj_io(hfd0, off, saved[1], (uint64_t)r, 0);
            break;
          }
          case 66: case 70: case 287: {  // writev, pwritev (2)
            int64_t pos = (nr == 66 || (nr == 287 && (int64_t)saved[3] == -1)) ? lseek(hfd0, 0, SEEK_CUR) - r : (int64_t)saved[3];  // (-1 means here only for pwritev2)
            uint64_t left = (uint64_t)r, *iov = iovs;
            for (int k = 0; k < niov && left; k++) {
              uint64_t n = iov[2 * k + 1] < left ? iov[2 * k + 1] : left;
              sobj_io(hfd0, (uint64_t)pos, iov[2 * k], n, 0);
              pos += n; left -= n;
            }
            break;
          }
          case 46: sobj_truncate(hfd0, saved[1]); break;  // ftruncate
          case 45: {  // truncate by path: the file it named
            char h[4096];
            struct stat st;
            if (!sys_resolve((char *)gx(saved[0]), h, 1) && !stat(h, &st)) sobj_truncate_st(&st, saved[1]);
            break;
          }
          case 56: if (saved[2] & 01000) sobj_truncate((int)r, 0); break;  // openat with O_TRUNC (r: the new host fd)
        }
      }
      if (nr == 73) {
        sys_pollfds = NULL;
        int16_t *gp = npfd ? (int16_t *)gx(saved[0]) : NULL;
        if (r >= 0) for (int k = 0; k < npfd; k++) gp[4 * k + 3] = hpf[k].revents;  // revents only, and only from a poll that ran
        pthread_mutex_lock(&proc_lock); for (int k = 0; k < npfd; k++) href_put(hpf[k].fd); pthread_mutex_unlock(&proc_lock);
        if (hpf != hpf_s) free(hpf);
      }
      if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); }
      // the open went through a coredump_filter, or was relative to a directory of /proc's: it may be one
      int dump_open = nr == 56 && (proc_dump_looked(1) | in_proc) && r >= 0;
      if (dump_open) {
        pthread_mutex_lock(&proc_lock);
        proc_t *to = proc_by_pid(proc_noted_open((int)r));
        if (to) proc_dump_mode((int)r, (int)(saved[2] & 3));  // (what the guest opened it for: the host fd may be read-write)
        // to write it (O_TRUNC too): its process's owner, or root (Linux's 0644, its owner the process's)
        if (to && ((saved[2] & 3) || (saved[2] & 01000)) && t->ids.e_uid && t->ids.e_uid != to->ids.e_uid) { proc_closed_fd((int)r); close((int)r); r = -EACCES; }
        pthread_mutex_unlock(&proc_lock);
      }
      if (r >= 0 && nr < 460 && newfd[nr]) {
        int hr = (int)r;
        pthread_mutex_lock(&proc_lock);
        r = fd_adopt(p, hr, 0);
        if (r < 0 && dump_open) proc_closed_fd(hr);  // (closed by the failed adoption: its number may be another's next)
        pthread_mutex_unlock(&proc_lock);
      }
      if (nr == 74 && r >= 0 && (int)saved[0] >= 0) r = (int)saved[0];  // signalfd4 on an existing fd
      if (r == -32 && (nr == 64 || nr == 66 || nr == 68 || nr == 70 || nr == 206 || nr == 211 || nr == 269 || nr == 287 || nr == 71)) {
        struct sinfo si = {0, p->pid, (int32_t)p->ids.r_uid, 0, 0};  // SI_USER, its own
        pthread_mutex_lock(&proc_lock); signal_task_from(t, 13, &si); pthread_mutex_unlock(&proc_lock);
      }
    }
  }
call_done:
  if (masked) {
    pthread_mutex_lock(&proc_lock);
    drop_ignored_locked(t);  // (those the call's mask let through, ignored: gone, as on Linux)
    if (!(r == -4 && deliverable(t))) { t->blocked = t->suspend_mask; t->in_suspend = 0; }
    pthread_mutex_unlock(&proc_lock);
  }
  t->in_call = 0;
  // what the other engines on the root show of the process: its group, session and ids (vm/peers.c)
  if (peers_on && r >= 0 && (nr == 154 || nr == 157 || (nr >= 143 && nr <= 152))) {
    pthread_mutex_lock(&proc_lock);
    proc_t *q = nr == 154 && a[0] ? proc_by_pid((int)a[0]) : p;
    if (q) peer_publish(q);
    pthread_mutex_unlock(&proc_lock);
  }
  call_fds_close();
  if (r < 0) DBG("vm sys %d tid %d -> %lld\n", nr, t->tid, r);
  if (vm_log && r == -14) fprintf(stderr, "[dockless] tid %d: call %d (%llx, %llx, %llx, %llx) -> EFAULT\n", t->tid, nr, c->x[0], c->x[1], c->x[2], c->x[3]);
  if (vm_log && r < 0 && (nr == 134 || nr == 132 || nr == 135)) fprintf(stderr, "[dockless] tid %d: call %d (%llx, %llx, %llx) -> %lld pc %llx lr %llx\n", t->tid, nr, a[0], a[1], a[2], r, c->pc, c->x[30]);
  if (x86) r = x86_post(x86, m, x86_orig, r);  // (x86-64's results and structures)
  hv_vcpu_set_reg(t->vcpu, HV_REG_X0, (uint64_t)r);
  c->x[0] = (uint64_t)r;  // (read by nothing else: where tests, which have no vCPU, find the result)
  t->restartable = r != -4 || filtered ? 0 : never_restarted(nr, a) ? 2 : 1;  // (a filter's EINTR: never)
  // the first thread's ids changed (setuid and its kin, setgroups, prctl's): its process's as the others see them
  if (t->tid == p->pid && ((nr >= 143 && nr <= 152) || nr == 159 || nr == 167)) {
    pthread_mutex_lock(&dkl_ids_mu); p->ids = t->ids; pthread_mutex_unlock(&dkl_ids_mu);
    if (peers_on && nr != 167) { pthread_mutex_lock(&proc_lock); peer_publish(p); pthread_mutex_unlock(&proc_lock); }
  }
  if (r != -4) t->reruns = 0;
  return 0;
}

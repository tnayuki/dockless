// Directory listings, splice, ioctls on files (a terminal's are vm/tty.c's), and closing an fd.
#include "sys.h"
#include "guestoverlay.h"
#include <libproc.h>

// Darwin gives the ends of an anonymous pipe different inodes. A named FIFO has one inode.
int one_pipe(int a, int b) {
  struct pipe_fdinfo x, y;
  if (proc_pidfdinfo(getpid(), a, PROC_PIDFDPIPEINFO, &x, sizeof x) != sizeof x ||
      proc_pidfdinfo(getpid(), b, PROC_PIDFDPIPEINFO, &y, sizeof y) != sizeof y) return 0;
  return x.pipeinfo.pipe_handle == y.pipeinfo.pipe_peerhandle || x.pipeinfo.pipe_handle == y.pipeinfo.pipe_handle;
}

// Pipe sizes F_SETPIPE_SZ changed from a Mac pipe's 64 KiB, each by the pipe's two kernel handles (either
// end's, whichever is still open). A write meets the size: no more than it has room for, nothing (EAGAIN, or a
// wait) while a write of up to PIPE_BUF would not fit whole; poll's POLLOUT, as Linux's pipe_writable, while a
// buffer of a page is free (a page partly read still holds its buffer). A new pipe takes off an old one's
// size its handle had
static pthread_mutex_t pcap_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { uint64_t h1, h2; uint32_t cap; } pcaps[256];
int npcaps;
static int pipe_handles(int fd, uint64_t *h, uint64_t *peer) {
  struct pipe_fdinfo x;
  if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDPIPEINFO, &x, sizeof x) != sizeof x) return -1;
  *h = x.pipeinfo.pipe_handle; *peer = x.pipeinfo.pipe_peerhandle;
  return 0;
}
static int pcap_find(uint64_t h) {
  for (int k = 0; k < npcaps; k++) if (h && (pcaps[k].h1 == h || pcaps[k].h2 == h)) return k;
  return -1;
}
uint32_t pipe_cap(int fd) {
  uint64_t h, peer;
  if (!__atomic_load_n(&npcaps, __ATOMIC_RELAXED) || pipe_handles(fd, &h, &peer)) return 65536;
  pthread_mutex_lock(&pcap_lock);
  int k = pcap_find(h);
  uint32_t cap = k >= 0 ? pcaps[k].cap : 65536;
  pthread_mutex_unlock(&pcap_lock);
  return cap;
}
// Handles can outlive the last reference we see (e.g. in SCM_RIGHTS).
// Reclaim closed entries when the table fills.
static void pcap_sweep(void) {
  int size = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
  struct proc_fdinfo *fds = size > 0 ? malloc((size_t)size) : NULL;
  if (!fds) return;
  int bytes = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, size);
  if (bytes > 0 && bytes < size) {
    int live[256] = {0};
    for (int j = 0; j < bytes / (int)sizeof *fds; j++) {
      uint64_t h, peer;
      if (fds[j].proc_fdtype != PROX_FDTYPE_PIPE || pipe_handles(fds[j].proc_fd, &h, &peer)) continue;
      int k = pcap_find(h);
      if (k >= 0) live[k] = 1;
    }
    for (int k = npcaps; k-- > 0;) if (!live[k]) pcaps[k] = pcaps[--npcaps];
  }
  free(fds);
}
int pipe_cap_set(int fd, uint32_t cap) {
  uint64_t h, peer;
  if (pipe_handles(fd, &h, &peer)) return cap > 65536 ? -1 : 0;
  pthread_mutex_lock(&pcap_lock);
  if (npcaps == 256) pcap_sweep();
  int k = pcap_find(h);
  // Even a return to the native size can keep a queue. Check for a slot
  // before resizing, since a failed request must leave the pipe intact.
  int buffered = k < 0 && npcaps == 256 ? (cap == 65536 ? 0 : -12) : tee_resize(fd, cap);
  if (buffered >= 0) {
    int keep = buffered || cap != 65536;
    if (k < 0 && keep) k = npcaps++;
    if (k >= 0 && !keep) pcaps[k] = pcaps[--npcaps];
    else if (k >= 0) { pcaps[k].h1 = h; pcaps[k].h2 = peer; pcaps[k].cap = cap; }
  }
  pthread_mutex_unlock(&pcap_lock);
  if (buffered == 2 && dkl_tee_hook) dkl_tee_hook();
  if (buffered > 0) epoll_pipe_space(fd);
  return buffered < 0 ? buffered : 0;
}
int pipe_resized(int fd) {
  uint64_t h, peer;
  if (pipe_handles(fd, &h, &peer)) return 0;
  pthread_mutex_lock(&pcap_lock);
  int found = pcap_find(h) >= 0;
  pthread_mutex_unlock(&pcap_lock);
  return found;
}
void pipe_cap_forget(int fd) {  // (a new pipe: no size an old one's handles had)
  uint64_t h, peer;
  if (!__atomic_load_n(&npcaps, __ATOMIC_RELAXED) || pipe_handles(fd, &h, &peer)) return;
  pthread_mutex_lock(&pcap_lock);
  for (int k = npcaps; k-- > 0;)
    if (pcaps[k].h1 == h || pcaps[k].h2 == h || pcaps[k].h1 == peer || pcaps[k].h2 == peer) pcaps[k] = pcaps[--npcaps];
  pthread_mutex_unlock(&pcap_lock);
}
// what a write of len may put in a pipe of size cap: 1 or more bytes, -EAGAIN, or -EINTR from a wait
int64_t pipe_room(int fd, uint32_t cap, int nonblock, size_t len) {
  for (;;) {
    int used = pipe_bytes(fd, 1);
    if (used < 0) return len;  // (the write's own error)
    size_t room = (uint32_t)used < cap ? cap - used : 0;
    if (room && (len > 4096 || room >= len)) return room < len ? room : len;
    if (nonblock) return -11;
    struct pollfd p = {fd, POLLOUT, 0};
    if (poll(&p, 1, 5) < 0 && errno == EINTR) return -4;
    if (p.revents & (POLLHUP | POLLERR)) return len;  // (no reader: the write's EPIPE)
    // (the Mac's POLLOUT: room in its own 64 KiB, not in this size: a sleep, which a signal's kick ends, not a spin)
    if ((p.revents & POLLOUT) && usleep(500) < 0 && errno == EINTR) return -4;
  }
}
// A write of up to PIPE_BUF (4096) to a pipe goes in whole, never mixed with another's, as Linux has it: put in
// only once the pipe has room for all of it (Darwin's atomic writes are 512 bytes; a larger one is cut where it
// fills the buffer). The room is looked at and the bytes written under one lock (with room, the write never
// waits); a wait is outside it. -1000: not a pipe, written as any other
static pthread_mutex_t pw_lock = PTHREAD_MUTEX_INITIALIZER;
int64_t pipe_write_whole(int fd, const struct iovec *pv, int n, size_t len) {
  struct stat st;
  if (fstat(fd, &st) || !S_ISFIFO(st.st_mode) || device_pipe(fd)) return -1000;
  int fl = sys_fd_getfl(fd);
  uint32_t cap = pipe_cap(fd);
  for (;;) {
    pthread_mutex_lock(&pw_lock);
    if (fstat(fd, &st)) { pthread_mutex_unlock(&pw_lock); return -1000; }
    // (a Mac pipe's buffer, st_blksize, starts at 16 KiB and grows to 64 KiB for a write that doesn't fit: one
    // within the pipe's size is written, the buffer then made big enough to take it whole)
    if ((uint64_t)st.st_size + len <= cap) {
      int64_t r = R(writev(fd, pv, n));
      pthread_mutex_unlock(&pw_lock);
      return r;
    }
    pthread_mutex_unlock(&pw_lock);
    if (fl >= 0 && (fl & O_NONBLOCK)) return -11;
    struct pollfd p = {fd, POLLOUT, 0};
    if (poll(&p, 1, 5) < 0 && errno == EINTR) return -4;
    if (p.revents & (POLLHUP | POLLERR)) return R(writev(fd, pv, n));  // (no reader: the write's EPIPE)
    if ((p.revents & POLLOUT) && usleep(500) < 0 && errno == EINTR) return -4;  // (Darwin's POLLOUT: room for 512 bytes, not for this write)
  }
}
int pipe_writable(int fd) {
  uint32_t cap = pipe_cap(fd);
  int used = pipe_bytes(fd, 1);
  return used < 0 || (uint32_t)used + 4096 <= cap;
}

// Some devices use a pipe for readiness. Its bytes belong to the device.
int device_pipe(int fd) {
  return efd_index(fd) >= 0 || snd_pcm_fd(fd) || gpu_dma_size(fd) >= 0 || gpu_sync_fd(fd);
}

// One no pipe call takes, though the Mac's is a pipe: a device's, or a signalfd, an inotify instance or a pidfd
// (vm/'s, whose bytes only tell that there is something to read)
int not_a_pipe(int fd) { return device_pipe(fd) || is_kqueue(fd) || (dkl_anon_hook && dkl_anon_hook(fd)); }

static int unix_stream(int fd) {
  struct sockaddr_storage a = {0};
  int type = 0;
  socklen_t l = sizeof a, tl = sizeof type;
  return !getsockname(fd, (void *)&a, &l) && a.ss_family == AF_UNIX && !getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) && type == SOCK_STREAM;
}

// GNU grep drains its input this way when stdout is /dev/null. Move a pipe's worth at a time,
// advancing the supplied offsets (or the open files' positions) only by the bytes written.
int64_t do_splice(int in, int64_t *oi, int out, int64_t *oo, size_t len, unsigned flags) {
  if (flags & ~15u) return -22;  // SPLICE_F_MOVE, NONBLOCK, MORE, GIFT
  if (!len) return 0;
  struct stat si, so;
  if (sys_fd_fstat(in, &si) || sys_fd_fstat(out, &so)) return R(-1);
  int fi = sys_fd_getfl(in), fo = sys_fd_getfl(out);
  if (fi < 0 || fo < 0 || (fi & O_ACCMODE) == O_WRONLY || (fo & O_ACCMODE) == O_RDONLY) return -9;
  int pin = S_ISFIFO(si.st_mode), pout = S_ISFIFO(so.st_mode);
  if ((!pin && !pout) || (pin && not_a_pipe(in)) || (pout && not_a_pipe(out))) return -22;
  if (S_ISDIR(si.st_mode)) return -22;
  if ((pin && oi) || (pout && oo)) return -29;  // ESPIPE
  if (pin && pout && ((si.st_dev == so.st_dev && si.st_ino == so.st_ino) || one_pipe(in, out))) return -22;
  if (!pout && !S_ISSOCK(so.st_mode) && (fo & O_APPEND)) return -22;
  if ((oi && !S_ISREG(si.st_mode)) || (oo && !S_ISREG(so.st_mode))) return -22;
  int64_t from = 0, to = 0;
  if (oi) memcpy(&from, oi, sizeof from);
  if (oo) memcpy(&to, oo, sizeof to);
  if (from < 0 || to < 0) return -22;
  // (an end past the largest offset: EINVAL before anything moves, rw_verify_area's)
  int64_t end = S_ISREG(so.st_mode) ? (oo ? to : lseek(out, 0, SEEK_CUR)) : S_ISREG(si.st_mode) ? from : -1;
  if (end >= 0 && len > (uint64_t)(INT64_MAX - end)) return -22;
  int nb = (flags & 2) != 0, nbout = pout && (nb || (fo & O_NONBLOCK));
  int waitout = pin && (pout || (S_ISCHR(so.st_mode) && isatty(out)));
  int nowait = nb || (fi & O_NONBLOCK);
  int held;
wait_input:
  // A pipe has no seek position to restore. Wait for input first (EOF must
  // not block on a full destination), then for room before taking any bytes.
  held = pin ? tee_held(in) : -1;  // (what a tee took of the pipe comes first: sys/tee.c)
  if (held > 0) { if (len > (size_t)held) len = (size_t)held; }
  else if (pin && (nb || waitout || S_ISREG(so.st_mode))) {
    struct pollfd p = {in, POLLIN, 0};
    int rc = poll(&p, 1, nowait ? 0 : held < 0 ? -1 : 5);
    if (!rc && !nowait) goto wait_input;  // a reader may have moved the bytes into the queue
    if (rc <= 0) return rc ? R(-1) : -11;
    int ready = pipe_bytes(in, 0);
    if (ready >= 0) {
      if (!ready && (p.revents & POLLHUP)) return 0;
      if (!ready && !nowait) goto wait_input;
      if (!ready) return -11;
      if (ready > 0 && len > (size_t)ready) len = (size_t)ready;
    }
  }
  if (nbout || waitout) {
    struct pollfd p = {out, POLLOUT, 0};
    int rc = poll(&p, 1, nb || (fo & O_NONBLOCK) ? 0 : -1);
    if (rc <= 0) return rc ? R(-1) : -11;  // EAGAIN before consuming any input
    if (p.revents & (POLLERR | POLLHUP)) return -32;
    if (len > PIPE_BUF) len = PIPE_BUF;  // the space POLLOUT promises
  }
  if (S_ISSOCK(so.st_mode)) {  // (a socket: no more taken from the pipe than its send buffer has room for, waited
    // for unless nonblocking, so what was taken is all sent)
    struct pollfd p = {out, POLLOUT, 0};
    int rc = poll(&p, 1, nb || (fo & O_NONBLOCK) ? 0 : -1);
    if (rc <= 0) return rc ? R(-1) : -11;
    if (p.revents & (POLLERR | POLLHUP)) return -32;
    int sb = 0, queued = 0;
    socklen_t l = sizeof sb;
    getsockopt(out, SOL_SOCKET, SO_SNDBUF, &sb, &l);
    l = sizeof queued;
    getsockopt(out, SOL_SOCKET, SO_NWRITE, &queued, &l);
    size_t room = sb > queued ? (size_t)(sb - queued) : 1;
    if (len > room) len = room;
    // a send that would fail checked before the pipe gives anything up (a Mac pipe can't have it back): a socket
    // with no peer to send to (EDESTADDRREQ; a stream one EPIPE, as its send), or with an error waiting
    struct sockaddr_storage peer;
    socklen_t pl = sizeof peer;
    int type = 0, soerr = 0;
    l = sizeof type;
    getsockopt(out, SOL_SOCKET, SO_TYPE, &type, &l);
    if (getpeername(out, (void *)&peer, &pl)) return type == SOCK_DGRAM ? -89 : -32;
    l = sizeof soerr;
    if (!getsockopt(out, SOL_SOCKET, SO_ERROR, &soerr, &l) && soerr) return -lerr(soerr);
  }
  char buf[1 << 16];
  if (len > sizeof buf) len = sizeof buf;
  if (pin && S_ISREG(so.st_mode)) {
    ssize_t room = tmpfs_splice_room(out, oo ? to : -1, len);
    if (room < 0) return R(-1);
    len = (size_t)room;
    // (a sealed memfd: once there is input, before any of it is taken, as Linux's)
    int64_t at = oo ? to : lseek(out, 0, SEEK_CUR);
    if (memfd_seal_check(out, 1, at < 0 ? -1 : at + (int64_t)len)) return -1;
  }
  // Another reader may take the input while we wait for output. Try the
  // pipe or socket without blocking and release the reservation before retry.
  int socket_in = pout && ntees && S_ISSOCK(si.st_mode) && pipe_resized(out);
  if (socket_in || (pout && ntees && S_ISCHR(si.st_mode) && isatty(in))) {
    struct pollfd p = {in, POLLIN, 0};
    int rc = poll(&p, 1, nowait ? 0 : -1);
    if (rc <= 0) return rc ? R(-1) : -11;
  }
  int64_t reserved = pout && ntees ? tee_reserve(out, len, nbout) : -1000;
  if (reserved != -1000) {
    if (reserved <= 0) return reserved;
    len = (size_t)reserved;
  }
  int64_t teed = pin ? tee_read(in, &(struct iovec){buf, len}, 1, nowait || reserved > 0) : -1000;
  ssize_t got = teed != -1000 ? (ssize_t)teed : oi ? sys_fd_pread(in, buf, len, from)
              : socket_in && reserved > 0 ? recv(in, buf, len, MSG_DONTWAIT) : read(in, buf, len);
  if (reserved > 0) {
    int e = errno;
    int64_t sent = tee_finish(out, (size_t)reserved, buf, got);
    errno = e;
    if (!nowait && (teed == -11 || (socket_in && got < 0 && e == EAGAIN))) goto wait_input;
    if (got > 0) {
      if (sent > 0 && oi) { from += sent; memcpy(oi, &from, sizeof from); }
      if (sent < 0 && !oi && S_ISREG(si.st_mode)) lseek(in, -got, SEEK_CUR);
      return sent;
    }
  }
  if (teed != -1000 && teed <= 0) return teed;
  if (got < 0 && errno == ENOTCONN && unix_stream(in)) return -22;  // (Linux's for a unix stream with no peer, as its recv's)
  if (got <= 0) return got < 0 ? R(-1) : 0;
  ssize_t put = 0;
  int err = 0;
  while (put < got) {
    ssize_t w = tmpfs_write(out, buf + put, got - put, NULL, 0, to + put, oo != NULL);
    if (w <= 0) { err = w < 0 ? lerr(errno) : 5; break; }
    put += w;
  }
  if (put < got && !oi && S_ISREG(si.st_mode)) lseek(in, put - got, SEEK_CUR);
  if (!put) return -err;
  if (oi) { from += put; memcpy(oi, &from, sizeof from); }
  if (oo) { to += put; memcpy(oo, &to, sizeof to); }
  return put;
}

// APFS can allocate the holes in a small file on fsync. Remember the extents
// it reported before the flush, while the file stays unchanged. Walk a new
// open description so a simultaneous read never sees our seek position.
// If any part of the walk fails, leave SEEK_DATA and SEEK_HOLE to the host.
struct sparse_file {
  dev_t dev;
  ino_t ino;
  off_t size;
  struct timespec mtime, ctime;
  int n;
  struct { off_t start, end; } holes[64];
};
static struct sparse_file sparse[64];
static pthread_mutex_t sparse_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned sparse_next;
static int unchanged(const struct sparse_file *s, const struct stat *st) {
  return s->dev == st->st_dev && s->ino == st->st_ino && s->size == st->st_size &&
         s->mtime.tv_sec == st->st_mtimespec.tv_sec && s->mtime.tv_nsec == st->st_mtimespec.tv_nsec &&
         s->ctime.tv_sec == st->st_ctimespec.tv_sec && s->ctime.tv_nsec == st->st_ctimespec.tv_nsec;
}
int sync_file(int fd, const struct stat *st) {
  if (!S_ISREG(st->st_mode) || st->st_size <= 0 || st->st_size > (16 << 20) || st->st_blocks * 512 >= st->st_size)
    return fsync(fd);
  struct sparse_file s = {st->st_dev, st->st_ino, st->st_size, st->st_mtimespec, st->st_ctimespec};
  char path[PATH_MAX];
  int f = fcntl(fd, F_GETPATH, path) < 0 ? -1 : open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW_ANY);
  if (f < 0) return fsync(fd);
  struct stat check;
  if (!fstat(f, &check) && unchanged(&s, &check)) {
    off_t at = 0;
    while (at < s.size) {
      off_t hole = lseek(f, at, SEEK_HOLE);
      if (hole == s.size) break;
      if (hole < at || hole > s.size || s.n == 64) { s.n = 0; break; }
      off_t data = lseek(f, hole, SEEK_DATA);
      if (data < 0 && errno == ENXIO) data = s.size;
      if (data <= hole || data > s.size) { s.n = 0; break; }
      s.holes[s.n].start = hole;
      s.holes[s.n++].end = at = data;
    }
  }
  close(f);
  if (fsync(fd)) return -1;
  if (s.n && !fstat(fd, &check) && unchanged(&s, &check) && check.st_blocks > st->st_blocks) {
    pthread_mutex_lock(&sparse_lock);
    sparse[sparse_next++ % 64] = s;
    pthread_mutex_unlock(&sparse_lock);
  }
  return 0;
}
off_t seek_extent(int fd, off_t off, int whence) {
  struct stat st;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || off < 0 || off >= st.st_size) return lseek(fd, off, whence);
  off_t target = -1, start = 0, end = 0;
  pthread_mutex_lock(&sparse_lock);
  for (unsigned i = 0; i < 64; i++) {
    const struct sparse_file *s = &sparse[i];
    if (!s->n || !unchanged(s, &st)) continue;
    for (int j = 0; j < s->n; j++) {
      if (s->holes[j].end <= off) continue;
      if (whence == SEEK_HOLE) target = off < s->holes[j].start ? s->holes[j].start : off;
      else if (off >= s->holes[j].start) target = s->holes[j].end;
      start = s->holes[j].start;
      end = s->holes[j].end;
      break;
    }
    break;
  }
  pthread_mutex_unlock(&sparse_lock);
  if (target < 0) return lseek(fd, off, whence);
  // A host MAP_SHARED store may precede its timestamp change. Never skip
  // nonzero data, even when size and both timestamps still match.
  static const char zero[16384];
  char buf[sizeof zero];
  for (off_t pos = start; pos < end; ) {
    size_t n = end - pos < (off_t)sizeof buf ? (size_t)(end - pos) : sizeof buf;
    if (pread(fd, buf, n, pos) != (ssize_t)n || memcmp(buf, zero, n))
      return lseek(fd, off, whence);
    pos += n;
  }
  if (target == st.st_size && whence == SEEK_DATA) { errno = ENXIO; return -1; }
  return lseek(fd, target, SEEK_SET);
}

// A directory's stream by its host fd. Host fds are the engine's, every guest process's in one: thousands of them
// in a big program, so the table grows with the highest one listed. The table's lock only finds, adds and takes
// out a stream, and pins it (refs: the table's and each call's); each stream has its own lock for reading it, so
// a slow listing holds up only calls on its own fd. A close takes it out of the table and closes it after a
// listing that has it (dp NULL then: that fd's stream gone). A stream is its directory's (dev, ino): the fd
// number another file's now (a close that raced a listing, or a number given again by dup, a socket, a pipe,
// which do not come here), the stream is closed and the file's own made
// (of a directory of /proc's, read whole, in Linux's order: ent, of which at is the next)
struct listed { uint64_t ino; long num; int type, as_read; char *name; };
typedef struct {
  DIR *dp;
  struct listed *ent;
  int n, at, proc_root, pts, overlay;
  dev_t dev;
  ino_t ino;
  int refs;
  pthread_mutex_t lock;
} dirstream_t;
static dirstream_t **dirs;
static int ndirs;
static pthread_mutex_t dirs_lock = PTHREAD_MUTEX_INITIALIZER;
static void listed_free(dirstream_t *ds) {
  for (int k = 0; k < ds->n; k++) free(ds->ent[k].name);
  free(ds->ent);
  ds->ent = NULL; ds->n = ds->at = 0;
}
// what is no number first, as read; then the numbers (processes, threads, descriptors) as they rise
static int listed_order(const void *a, const void *b) {
  const struct listed *x = a, *y = b;
  return x->num != y->num ? (x->num < y->num ? -1 : 1) : x->as_read - y->as_read;
}
static int listed_add(dirstream_t *ds, const char *s, uint64_t ino, int type) {
  if (!(ds->n % 64)) {
    struct listed *g = realloc(ds->ent, (size_t)(ds->n + 64) * sizeof *g);
    if (!g) return 0;
    ds->ent = g;
  }
  int number = s[0] && strlen(s) < 11 && strspn(s, "0123456789") == strlen(s);
  char *name = strdup(s);
  if (!name) return 0;
  ds->ent[ds->n] = (struct listed){ino, number ? atol(s) : -1, type, ds->n, name};
  ds->n++;
  return 1;
}
static void listed_read(dirstream_t *ds) {
  listed_free(ds);
  for (struct dirent *e; (e = readdir(ds->dp));) {
    const char *s = e->d_name;
    if (ds->pts && s[0] != '.') continue;
    if (ds->proc_root && s[0] != '.' && (s[0] < '0' || s[0] > '9')) continue;
    uint64_t ino = ds->proc_root && (!strcmp(s, ".") || !strcmp(s, "..")) ? 1 : proc_ino(ds->dev, e->d_ino);
    if (!listed_add(ds, s, ino, e->d_type)) break;
  }
  if (ds->proc_root) {  // the files exist before the first lookup generates their contents
    static const char *names[] = {"cgroups", "cpuinfo", "filesystems", "loadavg", "meminfo", "mounts", "stat", "uptime", "version"};
    for (unsigned k = 0; k < sizeof names / sizeof *names; k++) listed_add(ds, names[k], 100 + k, DT_REG);
    listed_add(ds, "sys", 110, DT_DIR);
    listed_add(ds, "net", 111, DT_DIR);
    listed_add(ds, "sysvipc", 112, DT_DIR);
    listed_add(ds, "self", 113, DT_LNK);
    listed_add(ds, "thread-self", 114, DT_LNK);
  }
  if (ds->pts) {
    int indices[256], n = dkl_tty_list(indices, 256);
    listed_add(ds, "ptmx", 2, DT_CHR);
    for (int k = 0; k < n; k++) {
      char name[16];
      snprintf(name, sizeof name, "%d", indices[k]);
      listed_add(ds, name, 3 + indices[k], DT_CHR);
    }
  }
  if (ds->n) qsort(ds->ent, (size_t)ds->n, sizeof *ds->ent, listed_order);
}
static void dir_put(dirstream_t *ds) {
  pthread_mutex_lock(&dirs_lock);
  int last = --ds->refs == 0;
  pthread_mutex_unlock(&dirs_lock);
  if (last) { listed_free(ds); pthread_mutex_destroy(&ds->lock); free(ds); }
}
// a stream out of the table: closed once a listing that has it is done, and the table's pin let go
static void dir_drop(dirstream_t *ds) {
  pthread_mutex_lock(&ds->lock);
  if (ds->dp) closedir(ds->dp);
  ds->dp = NULL;
  pthread_mutex_unlock(&ds->lock);
  dir_put(ds);
}
// fd's stream, pinned and locked; opened if `open` (else NULL without one), an error then as the call's
static dirstream_t *dir_take(int fd, int open, int64_t *err) {
  struct stat st;
  if (fstat(fd, &st)) { *err = R(-1); return NULL; }  // (first: an fd that is not open grows nothing)
  if (!S_ISDIR(st.st_mode)) { *err = -20; return NULL; }  // ENOTDIR, as Linux's getdents64 on a file
  dirstream_t *stale = NULL;
  pthread_mutex_lock(&dirs_lock);
  dirstream_t *ds = fd < ndirs ? dirs[fd] : NULL;
  if (ds && (ds->dev != st.st_dev || ds->ino != st.st_ino)) { stale = ds; dirs[fd] = ds = NULL; }
  if (!ds && open) {
    int d = dup(fd);
    DIR *dp = d < 0 ? NULL : fdopendir(d);
    if (!dp) { *err = R(-1); if (d >= 0) close(d); goto out; }
    if (fd >= ndirs) {
      int nn = ndirs ? ndirs : 256;
      while (nn <= fd) nn *= 2;
      dirstream_t **g = realloc(dirs, nn * sizeof *g);
      if (!g) { closedir(dp); *err = -12; goto out; }
      memset(g + ndirs, 0, (nn - ndirs) * sizeof *g);
      dirs = g, ndirs = nn;
    }
    ds = calloc(1, sizeof *ds);
    if (!ds) { closedir(dp); *err = -12; goto out; }
    ds->dp = dp, ds->dev = st.st_dev, ds->ino = st.st_ino;
    pthread_mutex_init(&ds->lock, NULL);
    ds->refs = 1;  // (the table's)
    char at[PATH_MAX];
    size_t l = strlen(proc_dir);
    if (l && fcntl(fd, F_GETPATH, at) >= 0 && !strncmp(at, proc_dir, l)) {
      const char *relative = at + l;
      ds->proc_root = !*relative || (!strncmp(relative, "/.pidns-", 8) && !strchr(relative + 8, '/'));
      ds->pts = !strcmp(at + l, "-pts");
      if (ds->proc_root || ds->pts || at[l] == '/') listed_read(ds);
    }
    dirs[fd] = ds;
  }
  if (ds) ds->refs++;
out:
  pthread_mutex_unlock(&dirs_lock);
  if (stale) dir_drop(stale);
  if (!ds) return NULL;
  pthread_mutex_lock(&ds->lock);
  if (ds->dp) return ds;
  pthread_mutex_unlock(&ds->lock);  // (closed meanwhile)
  dir_put(ds);
  *err = -9;
  return NULL;
}
static void dir_release(dirstream_t *ds) {
  pthread_mutex_unlock(&ds->lock);
  dir_put(ds);
}
// Host directories and directories still in the image use the same Linux records.
// getdents puts the type at the very end, getdents64 just before the name.
size_t linux_dirent(char *dst, size_t space, uint64_t ino, uint64_t next, int type, const char *name) {
  int old = sys_x86_nr == 78;
  size_t word = old && sys_x86 == X86_32 ? 4 : 8;
  size_t header = 2 * word + 2, len = strlen(name) + 1;
  size_t size = (header + 1 + len + word - 1) & ~(word - 1);
  if (size > space) return size;
  memset(dst, 0, size);
  uint16_t reclen = (uint16_t)size;
  if (sys_x86 == X86_32) ino = (uint32_t)(ino ^ (ino >> 32));  // an i386 program's: 32 bits, as stat gives it (vm/i386.c)
  memcpy(dst, &ino, word);
  memcpy(dst + word, &next, word);
  memcpy(dst + 2 * word, &reclen, 2);
  dst[old ? size - 1 : header] = (char)type;
  memcpy(dst + header + !old, name, len);
  return size;
}
// n bytes of buf can be written, of the room the caller asked for: an entry that fits the room but not n is EFAULT
// (the rest of the guest's buffer not mapped), as Linux faults only on the bytes it writes
int64_t do_getdents64_room(int fd, char *buf, size_t n, size_t room) {
  if (fd < 0) return -9;
  int64_t err = 0;
  dirstream_t *ds = dir_take(fd, 1, &err);
  if (!ds) return err;
  if (!ds->ent && gm_fd(fd, 1)) {
    struct ov_dent *entries = NULL;
    int count = 0, r = go_list_fd(fd, &entries, &count);
    if (r < 0) { dir_release(ds); return r; }
    if (!r) {
      ds->overlay = 1;
      int ok = listed_add(ds, ".", ds->ino, DT_DIR) && listed_add(ds, "..", ds->ino, DT_DIR);
      for (int k = 0; ok && k < count; k++) ok = listed_add(ds, entries[k].name, entries[k].ino, entries[k].type);
      free(entries);
      if (!ok) { listed_free(ds); dir_release(ds); return -12; }
    }
  }
  DIR *dp = ds->dp;
  ino_t node = gpu_node_ino(ds->dev, ds->ino);
  size_t off = 0;
  for (; ds->ent && ds->at < ds->n; ds->at++) {
    struct listed *e = &ds->ent[ds->at];
    size_t rec = linux_dirent(buf + off, n - off, e->ino, (uint64_t)ds->at + 1, e->type, e->name);
    if (rec > n - off) { if (!off) err = rec > room ? -22 : -14; break; }
    off += rec;
  }
  while (!ds->ent) {
    long pos = telldir(dp);
    errno = 0;
    struct dirent *e = readdir(dp);
    if (!e) { if (errno) err = R(-1); break; }  // (an error, not the end: what was read first, else the error)
    int type = (node && e->d_ino == node) || snd_minor(ds->dev, e->d_ino) >= 0 ? DT_CHR : e->d_type;
    int made = tmp_node((uint64_t)ds->dev, e->d_ino, NULL);
    if (made) type = made >> 12;
    size_t rec = linux_dirent(buf + off, n - off, e->d_ino, telldir(dp), type, e->d_name);
    if (rec > n - off) { seekdir(dp, pos); if (!off) err = rec > room ? -22 : -14; break; }
    off += rec;
  }
  dir_release(ds);
  return off ? (int64_t)off : err;
}
int64_t do_getdents64(int fd, char *buf, size_t n) { return do_getdents64_room(fd, buf, n, n); }
void dir_rewound(int fd) {
  if (fd < 0) return;
  int64_t err;
  dirstream_t *ds = dir_take(fd, 0, &err);
  if (!ds) return;
  rewinddir(ds->dp);
  if (ds->overlay) listed_free(ds);
  else if (ds->ent) listed_read(ds);
  dir_release(ds);
}
// File leases (F_SETLEASE): the type each host fd holds, 1 + Linux's F_RDLCK or F_WRLCK, 0 for none. Kept
// and answered only: no other open breaks one here (nothing tells the engine of a Mac process's open)
static uint8_t *leases;
static int nleases;
static pthread_mutex_t leases_lock = PTHREAD_MUTEX_INITIALIZER;
int64_t sys_lease(int fd, int set, int type) {
  struct stat st;
  if (fstat(fd, &st)) return R(-1);
  if (!set) {
    pthread_mutex_lock(&leases_lock);
    int t = fd < nleases ? leases[fd] : 0;
    pthread_mutex_unlock(&leases_lock);
    return t ? t - 1 : 2;  // F_UNLCK
  }
  if (type != 0 && type != 1 && type != 2) return -22;
  if (!S_ISREG(st.st_mode)) return -22;
  int fl = sys_fd_getfl(fd);
  if (type == 0 && (fl & O_ACCMODE) != O_RDONLY) return -11;  // a read lease on a file this fd may write: EAGAIN, as Linux's
  pthread_mutex_lock(&leases_lock);
  if (fd >= nleases && type != 2) {
    int n = fd + 64;
    uint8_t *l = realloc(leases, (size_t)n);
    if (!l) { pthread_mutex_unlock(&leases_lock); return -12; }
    memset(l + nleases, 0, (size_t)(n - nleases));
    leases = l; nleases = n;
  }
  if (fd < nleases) leases[fd] = type == 2 ? 0 : (uint8_t)(type + 1);
  pthread_mutex_unlock(&leases_lock);
  return 0;
}
void fd_closed(int fd) {
  memfd_closing(fd);
  if (fd >= 0) { pthread_mutex_lock(&leases_lock); if (fd < nleases) leases[fd] = 0; pthread_mutex_unlock(&leases_lock); }
  if (fd >= 0) {
    pthread_mutex_lock(&dirs_lock);
    dirstream_t *ds = fd < ndirs ? dirs[fd] : NULL;
    if (ds) dirs[fd] = NULL;
    pthread_mutex_unlock(&dirs_lock);
    if (ds) dir_drop(ds);
  }
  sys_fd_place_clear(fd);
  so_forget(fd);
  cork_closed(fd);
  epoll_fd_closed(fd);
  tee_closing(fd);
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
  _Alignas(8) char r[40];
  size_t len = sys_x86 == X86_32 ? 32 : 40;
  if (copy_from_guest(arg, r, len)) return -14;
  int k = -1;
  if (req == 0x8910) k = *(int32_t *)(r + 16) - 1;  // SIOCGIFNAME: by index
  else if (!strncmp(r, "lo", 16)) k = 0;
  else if (!strncmp(r, "eth0", 16)) k = 1;
  if (k < 0 || k >= nif) return -19;  // ENODEV
  if (req == 0x8910) { memset(r, 0, 16); strcpy(r, k ? "eth0" : "lo"); return copy_to_guest(arg, r, 16); }
  memset(r + 16, 0, len - 16);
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
    case 0x8942: break;  // SIOCGIFTXQLEN: no transmit queue
  }
  return copy_to_guest(arg + 16, r + 16, len - 16);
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
    case 0x80045200: {  // RNDGETENTCNT on /dev/random or /dev/urandom: the pool's 256 bits, as entropy_avail says
      struct stat st;
      uint32_t ma, mi;
      if (fstat(fd, &st) || !S_ISCHR(st.st_mode)) return -25;
      rdev_d2l(st.st_rdev, &ma, &mi);
      if (ma != 1 || (mi != 8 && mi != 9)) return -25;
      int32_t n = 256;
      return copy_to_guest(arg, &n, 4);
    }
    case 0x8910: case 0x8913: case 0x8915: case 0x8919: case 0x891b: case 0x8921: case 0x8927: case 0x8933: case 0x8942:
      return if_ioctl(fd, req, arg);
    case 0x541B: {  // FIONREAD; a pipe's at either end, as Linux's (a Mac pipe's write end says 0, its size what is in it)
      int v = sys_fd_anon(fd) ? -1 : pipe_bytes(fd, 0);
      if (v < 0 && ioctl(fd, FIONREAD, &v) < 0) return R(-1);
      return copy_to_guest(arg, &v, 4);
    }
    case 0x5421: case 0x5452: case 0x8901: case 0x8902: {
      int v;
      if (copy_from_guest(arg, &v, 4)) return -14;
      if (req == 0x5421) return R(ioctl(fd, FIONBIO, &v));
      if (req == 0x5452) return sys_fioasync(fd, v);
      return R(fcntl(fd, F_SETOWN, v));  // FIOSETOWN, SIOCSPGRP
    }
    case 0x8903: case 0x8904: { int o = fcntl(fd, F_GETOWN); if (o == -1) return R(-1); return copy_to_guest(arg, &o, 4); }
    case 0x8905: {  // SIOCATMARK: a stream socket's, the int it answers written (EFAULT nowhere); another's ENOTTY
      struct stat st;
      int v = 0;
      int ty = 0;
      socklen_t tl = sizeof ty;
      if (fstat(fd, &st) || !S_ISSOCK(st.st_mode)) return -25;
      if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &ty, &tl) || ty != SOCK_STREAM) return -25;  // (TCP's alone: tcp_ioctl's)
      if (ioctl(fd, SIOCATMARK, &v) < 0) return R(-1);
      return copy_to_guest(arg, &v, 4);
    }
    // SIOCSIFFLAGS, SIOCSIFADDR, SIOCSIFBRDADDR, SIOCSIFNETMASK, SIOCSIFMTU, SIOCSIFHWADDR: the struct ifreq read
    // (EFAULT), the interface found (ENODEV); none is changed here (EPERM, as without CAP_NET_ADMIN)
    case 0x8914: case 0x8916: case 0x891a: case 0x891c: case 0x8922: case 0x8924: {
      struct stat st;
      char r[40];
      if (fstat(fd, &st) || !S_ISSOCK(st.st_mode)) return -25;
      if (copy_from_guest(arg, r, sys_x86 == X86_32 ? 32 : 40)) return -14;
      if (strncmp(r, "lo", 16) && !(net_my_ip() && !strncmp(r, "eth0", 16))) return -19;
      return -1;
    }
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
  if (nnl) {
    pthread_mutex_lock(&nl_lock);
    int ni = nl_index(fd);
    if (ni >= 0) { close(nls[ni].peer); nls[ni].fd = nls[ni].peer = -1; while (nnl && nls[nnl - 1].fd < 0) nnl--; }
    pthread_mutex_unlock(&nl_lock);
  }
  int64_t r = R(epoll_host_close(fd));
  efd_after_close(ei);
  gpu_after_close();
  return r;
}

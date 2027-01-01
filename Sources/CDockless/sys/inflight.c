// Sockets and guest mount descriptors on their way in SCM_RIGHTS, held here until they are received.
//
// When a unix socket with descriptors in its queue closes, in any process of the Mac, Darwin looks for descriptors
// nothing but queued messages has, and shuts down the receiving side of every socket among them (TCP, UDP or unix).
// It does not look whether the socket whose queue they are in is open. A server that hands a connection to a worker
// and closes its own descriptor before the worker has it (Node's cluster) loses the connection so: its peer reads
// the end, or ECONNRESET.
//
// So each message with sockets holds them open here, a dup of each, until it is received or gone. The message says
// which itself: a pipe's reading end, the receipt, goes in it after the guest's descriptors, and the writing end
// stays here. The engine that receives it takes the receipt off (sockaddr_abs_received), and closes it. A message
// dropped with its queue has it closed by the kernel. Either way the pipe is over, and the dups are closed. A
// guest mount descriptor also keeps a dup (including its mount identity and flags) for the corresponding
// received descriptor. This keeps its mount restrictions even if the original descriptor was closed.
// For private named FIFO writers, the dup lets epoll see that a queued right is still a live writer. An
// engine that receives its own message closes them before the receive returns, so the guest's close of the socket
// is the last one, as on Linux.
//
// Only a receiver that is dockless gets one, as a Mac program would take it for a descriptor of the guest's: what is
// sent to a Mac program is not held.
#include "sys.h"
#include <libproc.h>
#include <signal.h>
#include <sys/event.h>

struct hold {
  struct hold *next;
  uint64_t id, pipe;  // the event's, and the kernel's handle of the receipt
  int wfd, n, fds[];  // indexed by the descriptor's position in the sent control message; -1 if unheld
};
static struct hold *holds;
static uint64_t last_id;
static int watch_kq = -1;
static pthread_mutex_t hold_lock = PTHREAD_MUTEX_INITIALIZER;

// a hold taken out of the list, by its id or its pipe
static struct hold *hold_take(uint64_t id, uint64_t pipe) {
  pthread_mutex_lock(&hold_lock);
  struct hold **p = &holds, *o;
  while (*p && !(id ? (*p)->id == id : (*p)->pipe == pipe)) p = &(*p)->next;
  if ((o = *p)) *p = o->next;
  pthread_mutex_unlock(&hold_lock);
  return o;
}
static void hold_end(struct hold *o) {
  if (!o) return;
  for (int k = 0; k < o->n; k++) if (o->fds[k] >= 0) {
    sys_fd_place_clear(o->fds[k]);
    sockaddr_abs_forget(o->fds[k]);
    epoll_host_close(o->fds[k]);
  }
  if (o->wfd >= 0) close(o->wfd);  // (its event with it)
  free(o);
}

static void *watching(void *arg) {
  for (;;) {
    struct kevent e;
    if (kevent(watch_kq, NULL, 0, &e, 1, NULL) == 1 && (e.flags & EV_EOF)) hold_end(hold_take((uint64_t)(uintptr_t)e.udata, 0));
  }
  return arg;
}
static void watch_start(void) {
  int kq = kqueue();
  if (kq < 0) return;
  fcntl(kq, F_SETFD, FD_CLOEXEC);
  sigset_t all, was;
  pthread_t th;
  watch_kq = kq;
  sigfillset(&all);  // (the guest's signals are its own threads')
  pthread_sigmask(SIG_SETMASK, &all, &was);
  int e = pthread_create(&th, NULL, watching, NULL);
  pthread_sigmask(SIG_SETMASK, &was, NULL);
  if (e) { watch_kq = -1; close(kq); }
  else pthread_detach(th);
}

static int unix_info(int h, struct socket_fdinfo *si) {
  return proc_pidfdinfo(getpid(), h, PROC_PIDFDSOCKETINFO, si, sizeof *si) == sizeof *si && si->psi.soi_kind == SOCKINFO_UN;
}
// the process at the other end of a connected unix socket is an engine, this one or another
static pid_t peer_pid(int via) {
  pid_t pid = 0;
  socklen_t l = sizeof pid;
  return getsockopt(via, SOL_LOCAL, LOCAL_PEERPID, &pid, &l) || pid <= 0 ? 0 : pid;
}
static int to_engine(pid_t pid) {
  if (!pid) return 0;
  if (pid == getpid()) return 1;
  char a[PROC_PIDPATHINFO_MAXSIZE], b[PROC_PIDPATHINFO_MAXSIZE];
  return proc_pidpath(pid, a, sizeof a) > 0 && proc_pidpath(getpid(), b, sizeof b) > 0 && !strcmp(a, b);
}
static uint64_t pipe_of(int h) {
  struct pipe_fdinfo x;
  return proc_pidfdinfo(getpid(), h, PROC_PIDFDPIPEINFO, &x, sizeof x) == sizeof x ? x.pipeinfo.pipe_handle : 0;
}
// Same private FIFO scope as epoll's reader-side workaround: another engine or Mac program cannot
// open an independent writer outside this engine's own filesystem and invalidate its writer scan.
static int private_fifo_writer(int h, const struct stat *st) {
  if (!S_ISFIFO(st->st_mode) || pipe_reader_key(h) || not_a_pipe(h)) return 0;
  int fl = fcntl(h, F_GETFL);
  char path[PATH_MAX];
  return fl >= 0 && (fl & O_ACCMODE) != O_RDONLY && fcntl(h, F_GETPATH, path) >= 0 &&
         sys_host_ours(path) && !in_host_mount(path, h) && !ov_tree_of_host(path, NULL);
}

// Before sendmsg on via: hold sockets and mounted descriptors among m's rights, with a receipt after them.
// Set receipt for inflight_sent (-1 if none is needed), or return a Linux error if the mount metadata cannot be
// conveyed. Mount IDs and their backing objects belong to this engine, so sending one to another engine or
// an external process is unsupported until an inter-engine mount reference protocol exists.
int inflight_sending(int via, struct msghdr *m, size_t cap, int *receipt) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  *receipt = -1;
  struct cmsghdr *c = m->msg_controllen ? CMSG_FIRSTHDR(m) : NULL;
  if (!c) return 0;
  int mounted = 0, fifo = 0, sockets = 0;
  struct stat st;
  for (struct cmsghdr *h = c; h; h = CMSG_NXTHDR(m, h)) {
    if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) continue;
    const int *fds = (const int *)CMSG_DATA(h);
    size_t n = (h->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    for (size_t k = 0; k < n; k++) {
      if (gm_fd(fds[k], 1)) mounted = 1;
      if (!fstat(fds[k], &st)) {
        sockets |= S_ISSOCK(st.st_mode);
        fifo |= private_fifo_writer(fds[k], &st);
      }
    }
  }
  if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || CMSG_NXTHDR(m, c)) return mounted || fifo ? -95 : 0;
  int *fds = (int *)CMSG_DATA(c), n = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
  int probe = -1, p[2] = {-1, -1};
  if (!mounted && !fifo && !sockets) return 0;
  if (m->msg_name) {  // a datagram's destination: asked of a socket connected to it
    // A named destination may be replaced after this probe. Mounted descriptors require a peer
    // whose identity is stable across sendmsg, as on a connected Unix socket.
    if (mounted) return -95;
    if ((probe = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0) return 0;
    if (connect(probe, m->msg_name, m->msg_namelen)) { close(probe); return 0; }
    via = probe;
  }
  pid_t peer = peer_pid(via);
  if (mounted && peer != getpid()) return -95;
  int local = peer == getpid(), required = mounted || (local && fifo);
  struct socket_fdinfo vi, si;
  uint64_t into = unix_info(via, &vi) ? vi.psi.soi_proto.pri_un.unsi_conn_pcb : 0;
  if (probe >= 0) close(probe);
  if (!required && !sockets) return 0;
  if (CMSG_SPACE((n + 1) * sizeof(int)) > cap) return required ? -105 : 0;
  struct hold *o = to_engine(peer) ? malloc(sizeof *o + (size_t)n * sizeof(int)) : NULL;
  if (!o) return required ? -12 : 0;
  o->wfd = -1;
  o->n = n;
  for (int k = 0; k < n; k++) o->fds[k] = -1;
  int kept = 0, error = required ? -105 : 0;
  for (int k = 0; k < n; k++) {
    int from_mount = gm_fd(fds[k], 1) != 0;
    int found = !fstat(fds[k], &st);
    int writer = local && found && private_fifo_writer(fds[k], &st);
    if (!from_mount && !writer && (!found || !S_ISSOCK(st.st_mode))) continue;
    // one sent into its own queue: held, neither would ever go
    if (into && unix_info(fds[k], &si) && si.psi.soi_pcb == into) {
      if (from_mount) { error = -95; goto none; }
      continue;
    }
    int d = fcntl(fds[k], F_DUPFD_CLOEXEC, 0);
    if (d >= 0) {
      o->fds[k] = d;
      if (from_mount) sys_fd_place_copy(d, fds[k]);
      kept++;
    } else if (from_mount || writer) { error = -sys_lerr(errno); goto none; }
  }
  pthread_once(&once, watch_start);
  if (!kept || watch_kq < 0 || pipe(p)) goto none;
  o->wfd = p[1];
  fcntl(p[0], F_SETFD, FD_CLOEXEC); fcntl(p[1], F_SETFD, FD_CLOEXEC);
  // what says it is a receipt, in every process: no guest's pipe has this on its reading end
  if (fcntl(p[0], F_SETNOSIGPIPE, 1) || !(o->pipe = pipe_of(p[0]))) goto none;
  pthread_mutex_lock(&hold_lock);
  o->id = ++last_id;
  struct kevent e;
  EV_SET(&e, p[1], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)(uintptr_t)o->id);
  int bad = kevent(watch_kq, &e, 1, NULL, 0, NULL);
  if (!bad) { o->next = holds; holds = o; }
  pthread_mutex_unlock(&hold_lock);
  if (bad) goto none;
  fds[n] = p[0];
  c->cmsg_len = (socklen_t)CMSG_LEN((n + 1) * sizeof(int));
  m->msg_controllen = (socklen_t)CMSG_SPACE((n + 1) * sizeof(int));
  *receipt = p[0];
  return 0;
none:
  if (p[0] >= 0) close(p[0]);
  hold_end(o);
  return error;
}
// after it: the receipt off m again and closed here, the message's own left; not sent, the sockets let go
void inflight_sent(int receipt, struct msghdr *m, int sent) {
  if (receipt < 0) return;
  struct cmsghdr *c = CMSG_FIRSTHDR(m);
  c->cmsg_len -= sizeof(int);
  m->msg_controllen = (socklen_t)CMSG_SPACE(c->cmsg_len - CMSG_LEN(0));
  if (!sent) hold_end(hold_take(0, pipe_of(receipt)));
  close(receipt);
}
// Whether the last descriptor of a received SCM_RIGHTS message is a receipt (the caller closes it). For a
// local receipt, assign the corresponding mount references before releasing the held copies. A malformed
// descriptor count is an error: the caller must drop the rights rather than return unmarked descriptors.
int inflight_received(const int *fds, int n) {
  if (n < 2) return 0;
  int h = fds[n - 1];
  int fl = fcntl(h, F_GETFL);
  if (fl < 0 || (fl & O_ACCMODE) != O_RDONLY || fcntl(h, F_GETNOSIGPIPE) != 1) return 0;
  uint64_t pipe = pipe_of(h);
  if (!pipe) return 0;
  struct hold *o = hold_take(0, pipe);
  if (!o) return 1;  // (a socket-only receipt from another engine)
  int result = o->n == n - 1 ? 1 : -1;
  if (result > 0) for (int k = 0; k < o->n; k++)
    if (o->fds[k] >= 0 && gm_fd(o->fds[k], 1)) sys_fd_place_copy(fds[k], o->fds[k]);
  hold_end(o);
  return result;
}

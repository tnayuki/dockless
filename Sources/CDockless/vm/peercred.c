// SO_PEERCRED: the credentials of the process at a unix socket's other end, as of its connect, listen or
// socketpair (Linux's), kept once that process is gone. Every guest process is this one host process, so
// the host's own (LOCAL_PEERCRED) cannot tell them apart: each socket end is noted by its kernel PCB with
// its own process's credentials and, once it has a peer, the peer's (a connect takes the listening
// socket's, found by the socket file the connect named, whatever it is called now; an accept the
// connecting one's, found by the PCB it is connected to). A peer outside the container is pid 0, uid and
// gid 65534 (one Linux cannot map).
// The peer's name too (getpeername), which Linux gives as long as this end is open, and macOS only until the
// other is closed.
#include "vm.h"
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/un.h>

int64_t sockaddr_l2d(const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t *dl);  // sys/socket.c
const char *sun_host(const struct sockaddr_storage *ss);
void sun_done(void);
void sockaddr_d2l(struct sockaddr_storage *ss, socklen_t dl, void *la, uint32_t *llen);

typedef struct { int pid; uint32_t uid, gid; } cred_t;
static const cred_t outside = {0, 65534, 65534};
typedef struct { uint8_t n, a[2 + 108 + 1]; } name_t;  // a unix socket's address as the guest sees it, n bytes (0: not known)
static const name_t unnamed = {2, {1}};
typedef struct {
  uint64_t pcb;
  cred_t own, peer;
  name_t peer_name;     // a stream socket's
  int has_peer;
  int peer_unknown;     // a connect whose socket file was swapped meanwhile: its listener known at the accept
  int waiting;          // a connection's end not accepted yet, noted at the connect, and the listening socket's PCB
  uint64_t lpcb;
  int accepted;         // made so by an accept
  // sent in SCM_RIGHTS, not received yet: no fd of this process holds it meanwhile, the sockets its messages wait
  // on do (their PCBs, and how many each; 0: one not known); one closed, its messages go with it
  struct carrier { uint64_t pcb; int n; } *via;  // (as many as there are carriers: each exactly)
  int nvia;
  int h;                // a listening socket's host fd; the socket file its bind made
  int has_file;
  dev_t dev; ino_t ino;
  int has_target;       // a connecting one's: the socket file its connect named
  dev_t tdev; ino_t tino;
} cred_note;
static __thread char target[4096];  // and its whole host path, from peercred_connecting to peercred_connected
static cred_note *notes;
static int nnotes, cap;
static pthread_mutex_t cred_lock = PTHREAD_MUTEX_INITIALIZER;

// a unix socket's own PCB and the one it is connected to (0 when it is not); -1: not a unix socket
static int unix_pcbs(int h, uint64_t *own, uint64_t *conn) {
  struct socket_fdinfo si;
  if (h < 0 || proc_pidfdinfo(getpid(), h, PROC_PIDFDSOCKETINFO, &si, sizeof si) != sizeof si || si.psi.soi_kind != SOCKINFO_UN) return -1;
  *own = si.psi.soi_pcb;
  if (conn) *conn = si.psi.soi_proto.pri_un.unsi_conn_pcb;
  return 0;
}

static cred_note *note_for(uint64_t pcb) {
  for (int k = 0; pcb && k < nnotes; k++) if (notes[k].pcb == pcb) return &notes[k];
  return NULL;
}

// the notes of sockets still open (every guest socket is one of this process's host fds) are kept
static void sweep(void) {
  int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
  if (n <= 0) return;
  struct proc_fdinfo *fds = malloc((size_t)n);
  if (!fds) return;
  n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, n) / (int)sizeof *fds;
  uint64_t *live = calloc(n > 0 ? (size_t)n : 1, sizeof *live);
  int nlive = 0;
  for (int k = 0; live && k < n; k++) {
    uint64_t own;
    if (fds[k].proc_fdtype == PROX_FDTYPE_SOCKET && !unix_pcbs(fds[k].proc_fd, &own, NULL)) live[nlive++] = own;
  }
  free(fds);
  if (!live) return;
  int kept = 0;
  for (int k = 0; k < nnotes; k++) {
    // sends whose carrier is gone (its socket closed, or waiting on a listener closed): their messages gone with
    // it, their counts too, the note's own socket open or not
    int used = 0;
    for (int v = 0; v < notes[k].nvia; v++) {
      uint64_t cp = notes[k].via[v].pcb;
      int alive = notes[k].via[v].n > 0 && !cp;
      for (int j = 0; notes[k].via[v].n > 0 && !alive && j < nlive; j++) alive = live[j] == cp;
      cred_note *w = alive || notes[k].via[v].n <= 0 ? NULL : note_for(cp);
      for (int j = 0; w && w->waiting && !alive && j < nlive; j++) alive = live[j] == w->lpcb;
      for (int u = 0; w && !alive && u < w->nvia; u++) alive = w->via[u].n > 0;  // (the carrier itself on its way, in SCM_RIGHTS)
      if (alive) notes[k].via[used++] = notes[k].via[v];  // (the others gone: their slots too)
    }
    notes[k].nvia = used;
    int open = 0;
    for (int j = 0; !open && j < nlive; j++) open = live[j] == notes[k].pcb;
    for (int j = 0; !open && notes[k].waiting && j < nlive; j++) open = live[j] == notes[k].lpcb;  // waiting (no fd yet): while its listener is open
    // on its way (SCM_RIGHTS): kept while a socket one of its messages waits on is open (or not known), the
    // messages and the rights in them gone with those sockets; read() dropping them says nothing, so they wait
    // for it too. (A carrier waiting to be accepted has no fd yet: alive while its listener is.)
    if (!open) open = notes[k].nvia > 0;  // (its carriers alive, just above)
    if (open) notes[kept++] = notes[k];
    else free(notes[k].via);
  }
  nnotes = kept;
  free(live);
}

// DKL_PEERCRED_SWEEP set (tests): a sweep at every note made, not only when the table is full
static int sweep_always(void) {
  static int v = -1;
  if (v < 0) v = getenv("DKL_PEERCRED_SWEEP") != NULL;
  return v;
}

// pcb's note, made fresh for its own end (a PCB of a closed socket comes back for a new one: the old
// note goes then); NULL only out of memory
static cred_note *note_new(uint64_t pcb, cred_t own) {
  if (sweep_always()) sweep();  // (before the lookup: a sweep moves the notes)
  cred_note *n = note_for(pcb);
  if (!n) {
    if (nnotes == cap) sweep();
    if (nnotes == cap) {
      int ncap = cap ? cap * 2 : 256;
      cred_note *more = realloc(notes, (size_t)ncap * sizeof *notes);
      if (!more) return NULL;
      notes = more; cap = ncap;
    }
    n = &notes[nnotes++];
  } else free(n->via);  // (an old note's carriers: not this socket's)
  memset(n, 0, sizeof *n);
  n->pcb = pcb; n->own = own; n->h = -1;
  return n;
}

// a host fd of this process on the socket with that PCB (one passed on, by SCM_RIGHTS say, is another number), -1
static int fd_of_pcb(uint64_t pcb) {
  int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0), found = -1;
  struct proc_fdinfo *fds = n > 0 ? malloc((size_t)n) : NULL;
  if (!fds) return -1;
  n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, n) / (int)sizeof *fds;
  for (int k = 0; found < 0 && k < n; k++) {
    uint64_t own;
    if (fds[k].proc_fdtype == PROX_FDTYPE_SOCKET && !unix_pcbs(fds[k].proc_fd, &own, NULL) && own == pcb) found = fds[k].proc_fd;
  }
  free(fds);
  return found;
}

// the socket listening on that socket file, if it still is one of ours (open on its fd, or on another)
static cred_note *listener_at(dev_t dev, ino_t ino) {
  for (int k = 0; k < nnotes; k++) {
    if (notes[k].h < 0 || notes[k].dev != dev || notes[k].ino != ino) continue;
    uint64_t own;
    if (!unix_pcbs(notes[k].h, &own, NULL) && own == notes[k].pcb) return &notes[k];
    int h = fd_of_pcb(notes[k].pcb);
    if (h >= 0) { notes[k].h = h; return &notes[k]; }
  }
  return NULL;
}

// the socket file a guest's address names (an abstract name's stand-in too; 0: none): its whole host path in path, as
// one too long for the host's sun_path is there by its last component alone. This thread's directory, which
// sockaddr_l2d moves for such a one, put back
static int named_file(const void *addr, uint64_t len, char path[4096], struct stat *st) {
  struct sockaddr_storage ss;
  socklen_t dl;
  if (len <= 2 || len > sizeof ss || *(const uint16_t *)addr != 1 || !((const char *)addr)[2]) return 0;
  int ok = !sockaddr_l2d(addr, (socklen_t)len, &ss, &dl);
  if (ok) strlcpy(path, sun_host(&ss), 4096);
  sun_done();
  return ok && !stat(path, st);
}

static cred_t cred_of(proc_t *p) { return (cred_t){p->pid, p->ids.e_uid, p->ids.e_gid}; }

// a connection-oriented socket (a stream one; SEQPACKET is one here too): Linux gives a datagram socket a peer
// only from socketpair, none from a connect
static int stream(int h) {
  int t = 0;
  socklen_t l = sizeof t;
  return !getsockopt(h, SOL_SOCKET, SO_TYPE, &t, &l) && t == SOCK_STREAM;
}

// h's name, or its peer's, as the guest sees it now (without cred_lock: it may look the path up)
static name_t name_of(int h, int peer) {
  struct sockaddr_storage ss = {0};
  socklen_t l = sizeof ss;
  name_t n = {0};
  if (peer ? getpeername(h, (struct sockaddr *)&ss, &l) : getsockname(h, (struct sockaddr *)&ss, &l)) return n;
  if (l <= 2 || !((struct sockaddr_un *)&ss)->sun_path[0]) return unnamed;
  uint32_t len = sizeof n.a;
  sockaddr_d2l(&ss, l, n.a, &len);
  n.n = (uint8_t)(len < sizeof n.a ? len : sizeof n.a);
  return n;
}
// the name in an address a guest gave (len bytes)
static name_t name_given(const void *addr, uint64_t len) {
  name_t n = {0};
  if (len <= 2 || len > 2 + 108) return n;
  memcpy(n.a, addr, len);
  if (n.a[2]) {  // (a path: up to its NUL, counted)
    size_t l = strnlen((const char *)n.a + 2, len - 2);
    len = 2 + l + (l < 108);
  }
  n.n = (uint8_t)len;
  return n;
}

// a socket made (socket: its own end; socketpair: each end, the other being this process too)
void peercred_made(int h, proc_t *p, int pair) {
  uint64_t own;
  if (unix_pcbs(h, &own, NULL)) return;
  int named = pair && stream(h);
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_new(own, cred_of(p));
  if (n && pair) { n->peer = n->own; n->has_peer = 1; }
  if (n && named) n->peer_name = unnamed;
  pthread_mutex_unlock(&cred_lock);
}

// bind (to the guest's address, len bytes): the socket file it made (the name it has now: it may be renamed before
// a listen)
void peercred_bound(int h, proc_t *p, const void *addr, uint64_t len) {
  uint64_t own;
  if (unix_pcbs(h, &own, NULL)) return;
  struct sockaddr_un a = {0};
  socklen_t l = sizeof a;
  struct stat st;
  if (getsockname(h, (struct sockaddr *)&a, &l) || !a.sun_path[0]) return;
  char path[4096];
  if (a.sun_path[0] == '/' ? stat(a.sun_path, &st) : !named_file(addr, len, path, &st)) return;  // (one made short: by the address)
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_for(own);
  if (!n) n = note_new(own, cred_of(p));
  if (n) { n->dev = st.st_dev; n->ino = st.st_ino; n->has_file = 1; }
  pthread_mutex_unlock(&cred_lock);
}

// listen: this process's, and the socket file bind made, for a connect to find; SO_PEERCRED on the listening
// socket itself answers these, as Linux's does
// (before the listen: findable by a connect at once, its own credentials this process's; a peer once it listens)
void peercred_listening(int h, proc_t *p) {
  uint64_t own;
  if (unix_pcbs(h, &own, NULL)) return;
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_for(own);
  if (!n) n = note_new(own, cred_of(p));
  if (n) { n->own = cred_of(p); if (n->has_file) n->h = h; }
  pthread_mutex_unlock(&cred_lock);
}
// DKL_PEERCRED_LISTEN_PAUSE=ms (tests): that long between a listen and its note here, while the socket takes
// connections already (a connect in that gap finds the listener all the same)
static void listen_pause(void) {
  static int ms = -1;
  if (ms < 0) { const char *v = getenv("DKL_PEERCRED_LISTEN_PAUSE"); ms = v ? atoi(v) : 0; }
  if (ms > 0) usleep((useconds_t)ms * 1000);
}
void peercred_listened(int h, int ok) {
  if (ok) listen_pause();
  uint64_t own;
  if (unix_pcbs(h, &own, NULL)) return;
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_for(own);
  if (n && ok) { n->peer = n->own; n->has_peer = 1; }
  else if (n) n->h = -1;  // the listen failed: no listener for a connect to find
  pthread_mutex_unlock(&cred_lock);
}

// before connect (the guest's address, len bytes): this process's end, so an accept that returns before
// connect does finds it, and the socket file it names; one connected already (EISCONN) is left as it is
void peercred_connecting(int h, proc_t *p, const void *addr, uint64_t len) {
  uint64_t own;
  if (unix_pcbs(h, &own, NULL)) return;
  struct stat st;
  int named = named_file(addr, len, target, &st);
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_for(own);
  if (!n || !n->has_peer) {
    int has_file = n && n->has_file;  // (what bind made stays: a listen may follow a failed connect)
    dev_t dev = has_file ? n->dev : 0;
    ino_t ino = has_file ? n->ino : 0;
    n = note_new(own, cred_of(p));
    if (n && has_file) { n->has_file = 1; n->dev = dev; n->ino = ino; }
    if (n && named) { n->has_target = 1; n->tdev = st.st_dev; n->tino = st.st_ino; }
  }
  pthread_mutex_unlock(&cred_lock);
}

// connected: its peer the listening socket's process (outside the container: none of ours); and the end
// waiting to be accepted (the PCB it is connected to) noted now, with this process as its peer, so an accept
// after this end is closed (the host forgets the link then) still finds it. addr: the guest's address, len bytes,
// the peer's name if that end is closed already
void peercred_connected(int h, proc_t *p, const void *addr, uint64_t len) {
  uint64_t own, conn;
  if (unix_pcbs(h, &own, &conn) || !stream(h)) return;
  name_t theirs = name_of(h, 1), ours = name_of(h, 0);
  if (!theirs.n) theirs = name_given(addr, len);
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_for(own);
  if (!n) n = note_new(own, cred_of(p));
  // the listener whose queue grew in the connect; none or more than one (another connection, an accept
  // meanwhile): the one at the socket file named, if the name is still that file (else not known: none of ours)
  struct stat st;
  cred_note *ln = NULL;
  int now = n && n->has_target && !stat(target, &st);
  int same = now && st.st_dev == n->tdev && st.st_ino == n->tino;
  if (same) ln = listener_at(n->tdev, n->tino);  // the same file: its listener
  // else (the name swapped meanwhile) not known till the accept, which names its connection's client by PCB
  cred_t listener = ln ? ln->own : outside;
  int unknown = !ln && n && n->has_target && now;  // (one of ours may have it: the accept says)
  uint64_t lpcb = ln ? ln->pcb : 0;  // (copied: making a note may move the table)
  if (n) {
    cred_note *a = conn ? note_for(conn) : NULL;
    if (unknown && a && a->accepted) { listener = a->own; unknown = 0; }  // accepted already, on another vCPU: its listener's
    n->peer = listener; n->has_peer = 1; n->peer_unknown = unknown;
    n->peer_name = theirs;
    cred_t mine = n->own;
    cred_note *w = conn && !(a && a->accepted) ? note_new(conn, listener) : NULL;  // (an accept that came first has it already)
    if (w) { w->peer = mine; w->has_peer = 1; w->waiting = 1; w->lpcb = lpcb; w->peer_name = ours; }
  }
  pthread_mutex_unlock(&cred_lock);
}

// accept: the listening socket's process, its peer the connecting one (as of its connect; noted already
// when the connect's own note came first)
void peercred_accepted(int listener, int h) {
  uint64_t lown, own, conn;
  if (unix_pcbs(listener, &lown, NULL) || unix_pcbs(h, &own, &conn)) return;
  name_t name = name_of(h, 1);
  pthread_mutex_lock(&cred_lock);
  cred_note *w = note_for(own), *l = note_for(lown), *c = note_for(conn);
  if (c && c->peer_unknown && l) { c->peer = l->own; c->peer_unknown = 0; }  // its client's listener, known by PCB now
  if (w && w->waiting) {
    w->waiting = 0; w->accepted = 1;
    if (l) w->own = l->own;  // (its listener's, known now for one whose connect could not tell)
    pthread_mutex_unlock(&cred_lock);
    return;
  }
  cred_t mine = l ? l->own : outside, theirs = c ? c->own : outside;
  cred_note *n = note_new(own, mine);
  if (n) { n->peer = theirs; n->has_peer = 1; n->accepted = 1; n->peer_name = name.n ? name : unnamed; }
  pthread_mutex_unlock(&cred_lock);
}

// the socket a message sent on via to (a socket file's path, for an unconnected datagram one; NULL) waits on:
// its PCB; 0 when that is not known (one outside the container cannot be told from one of ours just bound)
static uint64_t carrier_of(int via, const char *to) {
  uint64_t own, conn = 0;
  if (unix_pcbs(via, &own, &conn) || conn) return conn;
  struct stat st;
  if (!to || !to[0] || stat(to, &st)) return 0;
  for (int k = 0; k < nnotes; k++)  // a bound socket of ours, still open
    if (notes[k].has_file && notes[k].dev == st.st_dev && notes[k].ino == st.st_ino && fd_of_pcb(notes[k].pcb) >= 0) return notes[k].pcb;
  return 0;  // (none of ours bound there yet, or one outside: not known, kept)
}

// SCM_RIGHTS: unix sockets sent on via (to the socket file at to, for an unconnected datagram socket) (sent 1),
// a send of them undone as it failed (-1), or received on via (0): on their way, their notes kept by a sweep
// though no fd holds them, counted by the socket each message waits on
void peercred_rights(int via, const char *to, const int *h, int n, int sent) {
  static __thread uint64_t sent_carrier;  // the send's, for its undoing (the destination may be another by then)
  pthread_mutex_lock(&cred_lock);
  uint64_t rown = 0, carrier = sent == 1 ? (sent_carrier = carrier_of(via, to)) : sent < 0 ? sent_carrier : (unix_pcbs(via, &rown, NULL) ? 0 : rown);
  for (int k = 0; k < n && carrier != 1; k++) {
    uint64_t own;
    cred_note *note = unix_pcbs(h[k], &own, NULL) ? NULL : note_for(own);
    if (!note) continue;
    int v = 0;
    while (v < note->nvia && note->via[v].pcb != carrier) v++;
    if (sent == 1) {
      if (v == note->nvia) {  // a carrier of its own (out of memory: counted with those not known)
        struct carrier *more = realloc(note->via, (size_t)(note->nvia + 1) * sizeof *more);
        if (more) { note->via = more; note->via[note->nvia].pcb = carrier; note->via[note->nvia++].n = 0; }
        else for (v = 0; v < note->nvia && note->via[v].pcb; v++) {}
      }
      if (v < note->nvia) note->via[v].n++;
    } else {
      if (v == note->nvia || note->via[v].n <= 0) for (v = 0; v < note->nvia && !(note->via[v].n > 0 && !note->via[v].pcb); v++) {}  // (one counted as not known)
      if (v < note->nvia) note->via[v].n--;
    }
  }
  pthread_mutex_unlock(&cred_lock);
}

// getsockopt(SO_PEERCRED): {pid, uid, gid} of h's peer; {0, -1, -1} for a socket with none (never
// connected, or not a unix socket), as Linux has them; -ENOTSOCK (Linux's) for what is not a socket
int peercred_get(int h, int32_t out[3]) {
  struct stat st;
  if (fstat(h, &st) || !S_ISSOCK(st.st_mode)) return -88;
  out[0] = 0; out[1] = out[2] = -1;
  uint64_t own, conn;
  if (unix_pcbs(h, &own, &conn)) return 0;
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_for(own);
  cred_t c = {0, (uint32_t)-1, (uint32_t)-1};
  if (n && n->has_peer) c = n->peer;
  else if (conn && stream(h)) {  // a socket dockless did not see made: its peer's process, or outside
    cred_note *pn = note_for(conn);
    c = pn ? pn->own : outside;
  }
  pthread_mutex_unlock(&cred_lock);
  out[0] = guest_pid_local_current(c.pid); out[1] = (int32_t)c.uid; out[2] = (int32_t)c.gid;
  return 0;
}

// getpeername of a unix stream socket the host has no peer for any more: its name as noted, at most 111 bytes
// into out, and its length; 0 for one that never had a peer
uint32_t peercred_name(int h, uint8_t out[111]) {
  uint64_t own;
  if (unix_pcbs(h, &own, NULL)) return 0;
  pthread_mutex_lock(&cred_lock);
  cred_note *n = note_for(own);
  uint32_t len = n ? n->peer_name.n : 0;
  if (len) memcpy(out, n->peer_name.a, len);
  pthread_mutex_unlock(&cred_lock);
  return len;
}

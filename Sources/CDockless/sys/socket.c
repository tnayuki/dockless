// Socket addresses, options and messages between Linux and Darwin, SCM_RIGHTS included.
#include "sys.h"
#include "guestoverlay.h"
#include <net/if.h>
#include <dockless_testing.h>

static int msgf_d2l(int d);

// A unix socket's host path longer than Darwin's sun_path (104 bytes, where Linux's guest path has 108: a
// long DOCKLESS_HOME makes every one so): its directory made this thread's working directory (Darwin's
// per-thread one) for the call, the address its name alone. sun_done puts the thread back after the call;
// what such a name was is remembered, to give the guest its path back (getsockname, accept, recvfrom). The
// host gives an address back as it was spelled: the name is spelled in one of many ways ("./name", ".//name",
// "././name" ...), so that sockets of one name in several directories are told apart.
extern int __pthread_fchdir(int fd);
static __thread int sun_dirfd = -1;
static __thread char sun_full[4096];
#define NSUN 4096  // (past them the oldest go)
static struct sun_name { char name[104], *host; } *sun_names;
static int nsun, sun_next;
static pthread_mutex_t sun_mu = PTHREAD_MUTEX_INITIALIZER;
// A name store publishes a pathname socket after host bind. The lookup and publication
// must be serialized against another pathname binder in this engine. Take this before
// any guest overlay lookup/lock, and release after go_bound has finished.
static pthread_mutex_t pathname_bind_mu = PTHREAD_MUTEX_INITIALIZER;
void socket_bind_done(struct socket_binding *binding) {
  if (binding->locked) {
    binding->locked = 0;
    pthread_mutex_unlock(&pathname_bind_mu);
  }
}
void sun_done(void) {
  if (sun_dirfd < 0) return;
  __pthread_fchdir(-1);
  close(sun_dirfd);
  sun_dirfd = -1;
  sun_full[0] = 0;
}
// the host path of a unix address sockaddr_l2d made (its whole path, for a long one made short)
const char *sun_host(const struct sockaddr_storage *ss) {
  return sun_dirfd >= 0 && sun_full[0] ? sun_full : ((const struct sockaddr_un *)ss)->sun_path;
}
// base spelled the v-th way in out (104 bytes): as it is for 0, else after "./" and a "./" or a "/" for each of
// v's bits below its highest; -1 when that is too long
static int sun_spell(const char *base, unsigned v, char *out) {
  char pre[2 * 32 + 1];
  size_t n = 0;
  if (v) {
    pre[n++] = '.'; pre[n++] = '/';
    for (int b = 30 - __builtin_clz(v); b >= 0; b--) { if (!(v >> b & 1)) pre[n++] = '.'; pre[n++] = '/'; }
  }
  pre[n] = 0;
  return snprintf(out, 104, "%s%s", pre, base) < 104 ? 0 : -1;
}
// the entry with a spelling, -1 (sun_mu held)
static int sun_find(const char *name) {
  for (int i = 0; i < nsun; i++) if (!strcmp(sun_names[i].name, name)) return i;
  return -1;
}
// host's spelling (its last component base), remembered: chosen by the path's hash, so that another container's
// engine sharing the directory spells it the same, whatever each has seen; the first free when that is another path's
static void sun_name(const char *host, const char *base, char *out) {
  uint64_t h = 1469598103934665603ull;
  for (const char *c = host; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ull;
  unsigned first = (unsigned)(h >> 48) | 1u << 16;
  while (sun_spell(base, first, out)) first >>= 1;  // (0 fits: sun_short's to see)
  pthread_mutex_lock(&sun_mu);
  for (int i = 0; i < nsun; i++) if (!strcmp(sun_names[i].host, host)) { strlcpy(out, sun_names[i].name, 104); goto out; }
  int k = sun_find(out);
  if (k >= 0) {
    char other[104];
    int room = 103 - (int)strlen(base);  // (what is put before it: two bytes, and one at least for each bit)
    unsigned v = 0, end = room < 2 ? 1 : 1u << (room < 18 ? room - 1 : 17);
    while (v < end && (sun_spell(base, v, other) || sun_find(other) >= 0)) v++;
    if (v < end) { strlcpy(out, other, 104); k = -1; }  // (else no room for another: the name's last path has it)
  }
  char *own = strdup(host);
  if (k < 0 && own) {
    if (!sun_names) sun_names = calloc(NSUN, sizeof *sun_names);
    if (sun_names) k = nsun < NSUN ? nsun++ : sun_next++ % NSUN;
  }
  if (k >= 0 && own) {
    free(sun_names[k].host);
    strlcpy(sun_names[k].name, out, sizeof sun_names[k].name);
    sun_names[k].host = own;
  } else free(own);
out:
  pthread_mutex_unlock(&sun_mu);
}
static int sun_short(const char *host, struct sockaddr_un *u, struct socket_binding *binding) {
  const char *slash = strrchr(host, '/');
  if (!slash || strlen(slash + 1) >= sizeof u->sun_path || slash - host >= 4096) return -36;
  char dir[4096];
  memcpy(dir, host, (size_t)(slash - host));
  dir[slash - host] = 0;
  int mapped = binding && binding->idmap;
  int fd = open(dir[0] ? dir : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | (mapped ? O_NOFOLLOW_ANY : 0));
  if (fd < 0) return -(int)lerr(errno);
  if (mapped) {
    struct stat st;
    struct lstat l;
    if (fstat(fd, &st)) { int r = -lerr(errno); close(fd); return r; }
    stat_d2l(&st, &l, NULL, fd);
    if (l.dev != binding->parent_dev || l.ino != binding->parent_ino) { close(fd); return -116; }
  }
  sun_done();
  if (__pthread_fchdir(fd)) { close(fd); return -36; }
  sun_dirfd = fd;
  strlcpy(sun_full, host, sizeof sun_full);
  sun_name(host, slash + 1, u->sun_path);
  if (mapped) binding->pinned_path = 1;
  return 0;
}

// Abstract names this engine's sockets are bound to: the socket file standing for each (a.<hash> in the
// private directory), the name (for an address read back: getsockname, accept, recvfrom), the socket
// (one of its host fds, and what fstat says it is) and the name's lock file (<file>.lk, the name in it),
// open with a shared lock on it. A name is its socket's until the socket is closed everywhere, as on
// Linux: the lock is held as long as its open file is, and that goes where the socket goes. Every
// SCM_RIGHTS carrying the socket carries the lock file's descriptor too (after the guest's, taken off
// again where it is received), so a socket in flight holds its name, the engine that sent it ended or
// not, and lets it go when the kernel closes it (received without room for it, or never received). A
// bind takes a name only when it gets the lock exclusively, nobody holding it, and its files go once
// nobody holds it; binds and letting go are serialized across engines by one lock (abstract.lock in
// the private directory), so a file going never lets another in between.
#define NABS 256
static struct abs_ent { char path[104]; uint8_t name[108]; socklen_t len; int sock, lock; dev_t dev; ino_t ino; } abs_ents[NABS];
static pthread_mutex_t abs_lock = PTHREAD_MUTEX_INITIALIZER;
// and the names this engine has turned into files (a connect, a sendto, a bind): what a peer's address
// read back is, whoever bound it and whether it still is, the oldest giving way
#define NSEEN 256
static struct { char path[104]; uint8_t name[108]; socklen_t len; } abs_seen[NSEEN];
static int abs_seen_next;
static void abs_saw(const char *path, const char *name, socklen_t len) {
  pthread_mutex_lock(&abs_lock);
  int k = 0;
  while (k < NSEEN && !(abs_seen[k].len && !strcmp(abs_seen[k].path, path))) k++;
  if (k == NSEEN) { k = abs_seen_next; abs_seen_next = (abs_seen_next + 1) % NSEEN; }
  strlcpy(abs_seen[k].path, path, sizeof abs_seen[k].path);
  memcpy(abs_seen[k].name, name, len); abs_seen[k].len = len;
  pthread_mutex_unlock(&abs_lock);
}
// the engines' one lock over binds and letting go (abs_lock held: this engine's threads one at a time)
static int claim_fd = -1;
static void abs_claim(void) {
  if (claim_fd < 0) {
    const char *dir = sys_private_dir();
    char p[PATH_MAX];
    if (!dir) return;
    snprintf(p, sizeof p, "%s/abstract.lock", dir);
    claim_fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  }
  if (claim_fd >= 0) while (flock(claim_fd, LOCK_EX) && errno == EINTR) {}
}
static void abs_unclaim(void) { if (claim_fd >= 0) flock(claim_fd, LOCK_UN); }
static int abs_is(struct abs_ent *a, int fd) {
  struct stat st;
  return fd >= 0 && fd != a->lock && fd != claim_fd && !fstat(fd, &st) && st.st_dev == a->dev && st.st_ino == a->ino;
}
// another fd here that has the entry's socket (a dup, one SCM_RIGHTS made), but skip; -1: none
static int abs_other(struct abs_ent *a, int skip) {
  // (the open ones listed: the numbers go up to the engine's limit, over a hundred thousand)
  int n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0), found = -1;
  struct proc_fdinfo *fds = n > 0 ? malloc((size_t)n) : NULL;
  if (!fds) return -1;
  n = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, fds, n) / (int)sizeof *fds;
  for (int k = 0; found < 0 && k < n; k++)
    if (fds[k].proc_fdtype == PROX_FDTYPE_SOCKET && fds[k].proc_fd != skip && abs_is(a, fds[k].proc_fd)) found = fds[k].proc_fd;
  free(fds);
  return found;
}

// a name's lock file l (path: the socket file's) let go here: its files gone too if nobody holds it
// now, no socket, here or anywhere, nor one in flight (abs_lock held)
static void abs_release(int l, const char *path) {
  char lk[PATH_MAX];
  snprintf(lk, sizeof lk, "%s.lk", path);
  abs_claim();
  if (l >= 0) close(l);
  int t = open(lk, O_RDWR | O_CLOEXEC);
  if (t >= 0) {
    if (!flock(t, LOCK_EX | LOCK_NB)) { unlink(path); unlink(lk); }
    close(t);
  }
  abs_unclaim();
}
static void abs_drop(struct abs_ent *a) {
  abs_release(a->lock, a->path);
  memset(a, 0, sizeof *a);
  a->lock = -1;
}

// the engine ending (exit: the container done): its holds go, the files too where
// nobody else holds them (a socket sent on and not received yet holds its own), as a name goes with its
// sockets on Linux (a container's root, and so its names' files, being new each time, they would
// otherwise pile up)
static void abs_atexit(void) {
  if (pthread_mutex_trylock(&abs_lock)) return;  // (another thread mid-change: left as it is)
  for (int k = 0; k < NABS; k++) if (abs_ents[k].len) abs_drop(&abs_ents[k]);
  pthread_mutex_unlock(&abs_lock);
}
// and what engines killed (SIGKILL: no atexit) left: the names nobody holds, their files gone at an
// engine's first bind or receipt of one
static void abs_sweep(void) {
  const char *dir = sys_private_dir();
  DIR *d = dir ? opendir(dir) : NULL;
  if (!d) return;
  abs_claim();
  for (struct dirent *e; (e = readdir(d));) {
    size_t n = strlen(e->d_name);
    if (strncmp(e->d_name, "a.", 2) || n < 6 || strcmp(e->d_name + n - 3, ".lk")) continue;
    char lk[PATH_MAX];
    snprintf(lk, sizeof lk, "%s/%s", dir, e->d_name);
    int t = open(lk, O_RDWR | O_CLOEXEC);
    if (t < 0) continue;
    if (!flock(t, LOCK_EX | LOCK_NB)) { unlink(lk); lk[strlen(lk) - 3] = 0; unlink(lk); }
    close(t);
  }
  abs_unclaim();
  closedir(d);
}
static pthread_once_t abs_once = PTHREAD_ONCE_INIT;
static void abs_atexit_set(void) {
  pthread_mutex_lock(&abs_lock);
  abs_sweep();
  pthread_mutex_unlock(&abs_lock);
  atexit(abs_atexit);
}

// bind fd to the abstract name la (len bytes) stands for, at its socket file ss: EADDRINUSE while a
// socket here, in another engine or in flight has it
int64_t sockaddr_abs_bind(int fd, const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t dl) {
  if (len < 3 || len - 2 > sizeof abs_ents[0].name) return -22;  // (the name as sockaddr_l2d took it: 1 to 108 bytes)
  pthread_once(&abs_once, abs_atexit_set);
  const char *path = ((struct sockaddr_un *)ss)->sun_path;
  char lk[PATH_MAX];
  snprintf(lk, sizeof lk, "%s.lk", path);
  pthread_mutex_lock(&abs_lock);
  struct abs_ent *slot = NULL;
  int64_t r = 0;
  for (int k = 0; k < NABS; k++) {
    struct abs_ent *a = &abs_ents[k];
    if (a->len && !strcmp(a->path, path)) {
      if (abs_is(a, a->sock) || (a->sock = abs_other(a, -1)) >= 0) { r = -98; goto out; }  // EADDRINUSE
      abs_drop(a);  // (its socket closed here unseen: held still where it went, if anywhere)
    }
    if (!a->len && !slot) slot = a;
  }
  if (!slot) { r = -105; goto out; }  // ENOBUFS: as many names bound as this keeps
  abs_claim();
  int l = open(lk, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (l < 0) { r = -lerr(errno); abs_unclaim(); goto out; }
  if (flock(l, LOCK_EX | LOCK_NB)) { close(l); abs_unclaim(); r = -98; goto out; }  // held: another engine's, or in flight
  unlink(path);  // what an engine gone left
  struct stat st;
  if (bind(fd, (void *)ss, dl) || fstat(fd, &st)) { r = -lerr(errno); unlink(lk); close(l); abs_unclaim(); goto out; }
  memset(slot, 0, sizeof *slot);
  strlcpy(slot->path, path, sizeof slot->path);
  memcpy(slot->name, (const char *)la + 2, len - 2); slot->len = len - 2;
  slot->sock = fd; slot->lock = l; slot->dev = st.st_dev; slot->ino = st.st_ino;
  // the name in the lock file, for another engine's addresses read back (abs_name); the lock shared now,
  // so wherever the socket goes holds it too
  if (ftruncate(l, 0) || pwrite(l, slot->name, slot->len, 0) != (ssize_t)slot->len) DBG("abstract name %s: not written\n", path);
  flock(l, LOCK_SH);
  abs_unclaim();
out:
  pthread_mutex_unlock(&abs_lock);
  return r;
}

// a socket's fd closing: the name it was bound to is this engine's no more, unless another fd here has
// the socket (one sent on holds it with the lock file's descriptor that went with it). The fd is the
// entry's own, or another of its socket (the one noted closed unseen meanwhile)
void sockaddr_abs_forget(int fd) {
  struct stat st;
  int known = -1;
  pthread_mutex_lock(&abs_lock);
  for (int k = 0; k < NABS; k++) {
    struct abs_ent *a = &abs_ents[k];
    if (!a->len) continue;
    if (a->sock != fd) {
      if (known < 0) known = !fstat(fd, &st) && S_ISSOCK(st.st_mode);
      if (!known || st.st_dev != a->dev || st.st_ino != a->ino) continue;
    }
    if ((a->sock = abs_other(a, fd)) >= 0) continue;
    abs_drop(a);
  }
  pthread_mutex_unlock(&abs_lock);
}

// SCM_RIGHTS sending host fds h (n of them, room for cap): the lock files' descriptors of the abstract
// names among them put after them, each once; how many there are now (-1: no room). (Every engine takes
// them off again; a Mac program, through a socket mounted with -v, would get them as more descriptors
// than were sent: one lock file each, which it may close.)
int sockaddr_abs_send(int *h, int n, int cap) {
  int m = n;
  pthread_mutex_lock(&abs_lock);
  for (int i = 0; i < n; i++)
    for (int k = 0; k < NABS; k++) {
      struct abs_ent *a = &abs_ents[k];
      if (!a->len || a->lock < 0 || !abs_is(a, h[i])) continue;
      int j = n;
      while (j < m && h[j] != a->lock) j++;
      if (j < m) continue;
      if (m == cap) { m = -1; goto out; }
      h[m++] = a->lock;
    }
out:
  pthread_mutex_unlock(&abs_lock);
  return m;
}

// whether a translated address is an abstract name's file (the private directory's a.<hash>)
int sockaddr_abs_is(const struct sockaddr_un *u) {
  const char *dir = sys_private_dir();
  size_t dn = dir ? strlen(dir) : 0;
  return dn && !strncmp(u->sun_path, dir, dn) && !strncmp(u->sun_path + dn, "/a.", 3);
}
// A received file in the private directory: mark a memfd, return an abstract name's lock file (a.<hash>.lk).
static int received_file(int h, char *base, size_t bn) {
  struct stat st;
  char p[PATH_MAX];
  if (fstat(h, &st)) return 0;
  if (S_ISFIFO(st.st_mode)) tee_received(h);
  if (!S_ISREG(st.st_mode) || fcntl(h, F_GETPATH, p)) return 0;
  const char *priv = sys_private_dir();  // (real already, as F_GETPATH says a path)
  if (!priv) return 0;
  size_t dn = strlen(priv), n = strlen(p);
  if (strncmp(p, priv, dn) || p[dn] != '/') {
    const char *stage = sys_stage_for(st.st_dev);
    if (stage && !strncmp(p, stage, strlen(stage)) && !strncmp(p + strlen(stage), "/memfd.", 7))
      memfd_received(h, &st);
    return 0;
  }
  if (!strncmp(p + dn, "/memfd.", 7)) memfd_received(h, &st);
  if (!base || strncmp(p + dn, "/a.", 3) || n < dn + 7 || strcmp(p + n - 3, ".lk") || strchr(p + dn + 1, '/')) return 0;
  strlcpy(base, p + dn + 1, bn);
  return 1;
}

// SCM_RIGHTS bringing host fds h (n): receipts (inflight.c) and the lock files' descriptors taken off (what is left, the
// guest's, is returned), each kept as its socket's hold here, the socket held here already or not
// (one whose socket did not come: let go)
static int sockaddr_abs_received(int *h, int n) {
  char lb[64][128];
  int locks[64], nl = 0, m = 0;
  // Process the receipt before compacting the rights array: its mount references are indexed by the
  // original descriptor order, including any abstract-socket lock descriptors.
  int receipt = inflight_received(h, n);
  if (receipt) close(h[--n]);
  for (int i = 0; i < n; i++) {
    if (received_file(h[i], nl < 64 ? lb[nl] : NULL, sizeof lb[0])) locks[nl++] = h[i];
    else h[m++] = h[i];
  }
  if (receipt < 0) {
    for (int k = 0; k < m; k++) { efd_adopt(h[k]); sys_close(h[k]); }
    for (int k = 0; k < nl; k++) close(locks[k]);
    return -1;
  }
  if (!nl) return m;
  pthread_once(&abs_once, abs_atexit_set);
  pthread_mutex_lock(&abs_lock);
  for (int i = 0; i < m; i++) {
    struct sockaddr_un u;
    socklen_t ul = sizeof u;
    struct stat st;
    memset(&u, 0, sizeof u);
    if (getsockname(h[i], (void *)&u, &ul) || u.sun_family != AF_UNIX || !sockaddr_abs_is(&u) || fstat(h[i], &st)) continue;
    const char *base = strrchr(u.sun_path, '/') + 1;
    int j = 0;
    while (j < nl && !(locks[j] >= 0 && !strncmp(lb[j], base, strlen(base)) && !strcmp(lb[j] + strlen(base), ".lk"))) j++;
    if (j == nl) continue;
    struct abs_ent *slot = NULL, *held = NULL;
    for (int k = 0; k < NABS && !held; k++) {
      struct abs_ent *a = &abs_ents[k];
      if (a->len && a->dev == st.st_dev && a->ino == st.st_ino) held = a;
      else if (!a->len && !slot) slot = a;
    }
    ssize_t got = slot && !held ? pread(locks[j], slot->name, sizeof slot->name, 0) : 0;
    if (held && !abs_is(held, held->sock)) held->sock = h[i];  // (its own fd here closed unseen: this one now)
    if (held || got <= 0) continue;  // (held here already: by its own descriptor, this one let go below)
    strlcpy(slot->path, u.sun_path, sizeof slot->path);
    slot->len = (socklen_t)got; slot->sock = h[i]; slot->lock = locks[j]; slot->dev = st.st_dev; slot->ino = st.st_ino;
    fcntl(locks[j], F_SETFD, FD_CLOEXEC);
    locks[j] = -1;
  }
  char dir[PATH_MAX];
  const char *pd = sys_private_dir();
  for (int j = 0; j < nl; j++)
    if (locks[j] >= 0) {
      snprintf(dir, sizeof dir, "%s/%s", pd ? pd : "", lb[j]);
      dir[strlen(dir) - 3] = 0;
      abs_release(locks[j], dir);
    }
  pthread_mutex_unlock(&abs_lock);
  return m;
}

// an abstract socket's file: the Linux address it stands for, into la (its length; 0: path is none)
static socklen_t abs_name(const char *path, uint8_t *la) {
  socklen_t n = 0;
  pthread_mutex_lock(&abs_lock);
  for (int k = 0; k < NABS; k++)
    if (abs_ents[k].len && !strcmp(abs_ents[k].path, path)) {
      *(uint16_t *)la = 1; memcpy(la + 2, abs_ents[k].name, abs_ents[k].len); n = 2 + abs_ents[k].len;
      break;
    }
  for (int k = 0; !n && k < NSEEN; k++)  // one this engine connected or sent to (its socket maybe closed since)
    if (abs_seen[k].len && !strcmp(abs_seen[k].path, path)) {
      *(uint16_t *)la = 1; memcpy(la + 2, abs_seen[k].name, abs_seen[k].len); n = 2 + abs_seen[k].len;
    }
  pthread_mutex_unlock(&abs_lock);
  if (n) return n;
  // another engine's name (two runs on one root): its lock file says it (an abstract name's file only)
  struct sockaddr_un u = {0};
  strlcpy(u.sun_path, path, sizeof u.sun_path);
  if (!sockaddr_abs_is(&u)) return 0;
  char lk[PATH_MAX];
  snprintf(lk, sizeof lk, "%s.lk", path);
  int l = open(lk, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (l < 0) return 0;
  ssize_t got = pread(l, la + 2, 108, 0);
  close(l);
  if (got <= 0) return 0;
  *(uint16_t *)la = 1;
  return 2 + (socklen_t)got;
}


// Use the path-argument mount lookup to obtain the translated path and its mount ID together.
// A pin prevents read-only transitions and detached ID-map assignment while the socket is published.
static int bind_guest_path(char path[4096], struct socket_binding *binding) {
  sys_args_t args = {0};
  uint64_t x[6] = {0};
  strcpy(args.names[0], path);
  int r = gm_args(&args, 34, x);  // mkdirat's entry-creation lookup, without dispatching it
  if (r) return r;
  if (args.mount_id) {
    if ((r = gm_open_begin(&binding->mount, args.mount_id, -1, 3))) return r;
    binding->idmap = gm_idmap_mount_get(args.mount_id);
    // A lazy detach may remove the entry even while an operation holds it. Never
    // publish with a raw or missing map if the logical path moved to another mount.
    if (gm_id(path) != (int)args.mount_id) return -116;
  }
  if (args.overlay) strcpy(path, args.overlay[0]);
  else strcpy(path, args.names[0]);
  if (binding->idmap && (r = perm_bind_mapped(path, binding))) return r;
  return go_source(path) ? go_bind(path) : 0;
}
static int64_t sockaddr_l2d_mode(const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t *dl,
                                struct socket_binding *binding) {
  // the address copied once, zeros after it: a path is the bytes len gives, ended there as Linux ends it
  // (not read on as a string past them), and another thread changing it meanwhile changes nothing here
  _Alignas(8) uint8_t own[sizeof(struct sockaddr_storage) + 1] = {0};
  if (len > sizeof own - 1) len = sizeof own - 1;
  memcpy(own, la, len);
  la = own;
  uint16_t fam;
  memcpy(&fam, own, sizeof fam);
  memset(ss, 0, sizeof *ss);
  if (len > sizeof *ss) len = sizeof *ss;
  memcpy(ss, la, len);
  ((struct sockaddr *)ss)->sa_family = fam == 10 ? AF_INET6 : fam;
  ((struct sockaddr *)ss)->sa_len = len;
  if (fam == 1) {  // AF_UNIX: path is a guest path
    char host[4096];
    const char *p = (const char *)la + 2;
    if (p[0]) {
      if (binding) {
        pthread_mutex_lock(&pathname_bind_mu);
        binding->locked = 1;
      }
      char rp[4096];
      if (sys_rooted() || gm_active()) {
        int e = sys_chroot_path(-100, p, 0, 0, rp);
        if (e) return e;
        if (binding) {
          if ((e = bind_guest_path(rp, binding))) return e;
        } else {
          if ((e = gm_raw(rp, rp, 0))) return e;
          if (go_source(rp) && (e = go_path(rp))) return e;
        }
        p = rp;
      }
      if (binding && sys_ns_on()) {
        struct lstat existing;
        int e = sys_stat_at(-100, p, 0x100, &existing, NULL);
        if (!e) return -98;  // a preceding pathname binder already published this name
        if (e != -2) return e;
      }
      int e = sys_ns_on() ? ov_ns_sock(p, host) : 1;  // (a name store's: its socket's host object)
      int mapped_host = e == 1 && binding && binding->idmap;
      if (e == 1) e = sys_resolve_w(p, host, 0);  // (bind makes the socket's file)
      if (e) return e;  // (the caller passes it on: nothing was written to host)
      struct sockaddr_un *u = (void *)ss;
      if (mapped_host || strlcpy(u->sun_path, host, sizeof u->sun_path) >= sizeof u->sun_path) {
        e = sun_short(host, u, mapped_host ? binding : NULL);
        if (e) return e;
      }
      len = sizeof *u; u->sun_len = len;
    } else if (len > 2) {  // abstract: a name, not a file; the container's own, as a socket file in the private directory
      if (len > 2 + 108) return -22;  // (Linux's sun_path)
      uint64_t h = 1469598103934665603ull;  // FNV-1a of the container's root and the name (its bytes, NULs too)
      for (const char *c = root; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ull;
      for (socklen_t i = 3; i < len; i++) h = (h ^ (uint8_t)p[i - 2]) * 1099511628211ull;
      const char *dir = sys_private_dir();
      if (!dir) return -2;
      struct sockaddr_un *u = (void *)ss;
      memset(u->sun_path, 0, sizeof u->sun_path);
      if (snprintf(u->sun_path, sizeof u->sun_path, "%s/a.%016llx", dir, (unsigned long long)h) >= (int)sizeof u->sun_path) return -36;
      abs_saw(u->sun_path, p, len - 2);
      len = sizeof *u; u->sun_len = len;
    }
  }
  *dl = len;
  return 0;
}
int64_t sockaddr_l2d(const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t *dl) {
  return sockaddr_l2d_mode(la, len, ss, dl, NULL);
}
int64_t sockaddr_bind_l2d(const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t *dl, struct socket_binding *binding) {
  return sockaddr_l2d_mode(la, len, ss, dl, binding);
}
void sockaddr_d2l(struct sockaddr_storage *ss, socklen_t dl, void *la, uint32_t *llen) {
  if (!la || !llen) return;
  if (dl > sizeof *ss) dl = sizeof *ss;
  struct sockaddr *s = (void *)ss;
  if (s->sa_family == AF_UNIX && dl > 2) {  // an abstract socket's file: its name (before a file's guest path)
    uint8_t ab[2 + 108];
    socklen_t an = abs_name(((struct sockaddr_un *)ss)->sun_path, ab);
    if (an) { uint32_t n = an < *llen ? an : *llen; memcpy(la, ab, n); *llen = an; return; }
  }
  // a unix socket's file: its guest path, as Linux gives the one it was bound to (Darwin gives the host's)
  struct sockaddr_storage g;
  if (s->sa_family == AF_UNIX && dl > 2 && ((struct sockaddr_un *)ss)->sun_path[0]) {
    struct sockaddr_un *u = (void *)ss;
    char host[4096] = "", guest[4096];
    size_t pl = strnlen(u->sun_path, dl - 2 < sizeof u->sun_path ? dl - 2 : sizeof u->sun_path);
    memcpy(host, u->sun_path, pl);
    host[pl] = 0;
    if (host[0] != '/') {  // (one made short: sun_short's)
      pthread_mutex_lock(&sun_mu);
      int k = sun_find(host);
      const char *base = strrchr(host, '/') ? strrchr(host, '/') + 1 : host;  // (spelled so by another engine alone: the name's last path)
      for (int i = nsun - 1; k < 0 && i >= 0; i--) if (!strcmp(strrchr(sun_names[i].host, '/') + 1, base)) k = i;
      if (k >= 0) strlcpy(host, sun_names[k].host, sizeof host);
      pthread_mutex_unlock(&sun_mu);
    }
    if (host[0] == '/') {
      host_to_guest(host, guest, sizeof guest);
      sys_root_view(guest);
      size_t gl = strlen(guest);
      // (its family, then the path and its NUL, as Linux counts them; one past 108 bytes cut there)
      uint8_t lu[2 + 108 + 1] = {0};
      lu[0] = 1;
      if (gl > 108) gl = 108;
      memcpy(lu + 2, guest, gl);
      uint32_t n = (uint32_t)(2 + gl + (gl < 108)), w = n < *llen ? n : *llen;
      memcpy(la, lu, w);
      *llen = n;
      (void)g;
      return;
    }
  }
  uint16_t fam = s->sa_family == AF_INET6 ? 10 : s->sa_family;
  char tmp[sizeof *ss];
  memcpy(tmp, ss, dl);
  *(uint16_t *)tmp = fam;
  uint32_t n = dl < *llen ? dl : *llen;
  memcpy(la, tmp, n);
  *llen = dl;
}
int msgf_l2d(int f) {
  int d = f & 7;  // OOB PEEK DONTROUTE
  if (f & 0x20) d |= MSG_TRUNC;
  if (f & 0x40) d |= MSG_DONTWAIT;
  if (f & 0x80) d |= MSG_EOR;
  if (f & 0x100) d |= MSG_WAITALL;
  return d;  // MSG_NOSIGNAL (0x4000): sockets carry SO_NOSIGPIPE
}
static int msgf_d2l(int d) {
  int f = d & 7;
  if (d & MSG_EOR) f |= 0x80;
  if (d & MSG_TRUNC) f |= 0x20;
  if (d & MSG_CTRUNC) f |= 0x8;
  return f;
}
int dkl_test_msgf_d2l(int d) { return msgf_d2l(d); }  // tests only (dockless_testing.h)

// MSG_MORE (0x8000), which the Mac lacks. A UDP socket's data is held here and goes out as one datagram with
// the next send without it, to the first one's destination (Linux's corked datagram). A TCP socket's is held
// back by TCP_NOPUSH until such a send. Kept by host fd and inode: a number reused is another socket's
static struct cork { int fd, nopush, counted; ino_t ino; size_t n; uint8_t *buf; struct sockaddr_storage to; socklen_t tl; } corks[64];
static int ncork;
static os_unfair_lock cork_lock = OS_UNFAIR_LOCK_INIT;

static struct cork *cork_find(int fd, ino_t ino, int make) {  // (cork_lock held)
  struct cork *free_k = NULL;
  for (int k = 0; k < ncork; k++) {
    if (corks[k].fd == fd && corks[k].ino == ino) return &corks[k];
    if (corks[k].fd == fd || (corks[k].fd < 0 && !free_k)) {  // (a number reused: the old socket's held data gone with it)
      free(corks[k].buf);
      memset(&corks[k], 0, sizeof corks[k]);
      corks[k].fd = -1;
      if (!free_k) free_k = &corks[k];
    }
  }
  if (!make) return NULL;
  if (!free_k && ncork < 64) free_k = &corks[ncork++];
  if (free_k) { memset(free_k, 0, sizeof *free_k); free_k->fd = fd; free_k->ino = ino; }
  return free_k;
}
static void cork_drop(struct cork *k) { free(k->buf); memset(k, 0, sizeof *k); k->fd = -1; }
// the fd closed: what its socket held goes with it (a Mac socket's st_ino is 0: the number reused would match)
void cork_closed(int fd) {
  if (!__atomic_load_n(&ncork, __ATOMIC_RELAXED)) return;
  os_unfair_lock_lock(&cork_lock);
  for (int k = 0; k < ncork; k++) if (corks[k].fd == fd) cork_drop(&corks[k]);
  os_unfair_lock_unlock(&cork_lock);
}

static int64_t send_now(int fd, struct msghdr *m, int lflags, int counted) {
  int64_t r = R(sendmsg(fd, m, msgf_l2d(lflags)));
  if (counted) net_sent(fd, r);  // (docker stats': what was held back with it too)
  return r;
}
int64_t cork_sendmsg(int fd, struct msghdr *m, int lflags, int counted) {
  // Darwin refuses even the current peer as an explicit destination on a
  // connected UDP socket. Compare the translated address before omitting it.
  if (m->msg_name && m->msg_namelen >= sizeof(struct sockaddr_in6) && so_addrform(fd) == SOCK_DGRAM) {
    struct sockaddr_in6 *to = m->msg_name, peer;
    socklen_t n = sizeof peer;
    if (to->sin6_family == AF_INET6 && !getpeername(fd, (void *)&peer, &n) && n == sizeof peer &&
        peer.sin6_family == AF_INET6 && peer.sin6_port == to->sin6_port && IN6_ARE_ADDR_EQUAL(&peer.sin6_addr, &to->sin6_addr)) {
      m->msg_name = NULL;
      m->msg_namelen = 0;
    }
  }
  int more = (lflags & 0x8000) != 0;
  if (!more && !__atomic_load_n(&ncork, __ATOMIC_RELAXED)) return send_now(fd, m, lflags, counted);
  struct stat st;
  int type = 0;
  socklen_t tl = sizeof type;
  struct sockaddr_storage me;
  socklen_t ml = sizeof me;
  if (fstat(fd, &st) || !S_ISSOCK(st.st_mode) || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) || getsockname(fd, (void *)&me, &ml) ||
      (me.ss_family != AF_INET && me.ss_family != AF_INET6) || (type != SOCK_STREAM && type != SOCK_DGRAM))
    return send_now(fd, m, lflags, counted);
  size_t total = 0;
  for (int k = 0; k < (int)m->msg_iovlen; k++) total += m->msg_iov[k].iov_len;
  os_unfair_lock_lock(&cork_lock);
  struct cork *k = cork_find(fd, st.st_ino, more);
  if (type == SOCK_STREAM) {  // (held by the Mac's TCP, unpushed; the send without it pushes it all)
    int on = more;
    if (k && k->nopush != on) { setsockopt(fd, IPPROTO_TCP, TCP_NOPUSH, &on, sizeof on); k->nopush = on; }
    if (k && !more) cork_drop(k);
    os_unfair_lock_unlock(&cork_lock);
    return send_now(fd, m, lflags, counted);
  }
  if (more && k) {
    if (!k->n) k->counted = counted;
    if (!k->n && !m->msg_name) {  // the datagram's first part: somewhere to go, a destination or a connected peer (EDESTADDRREQ)
      struct sockaddr_storage peer;
      socklen_t pl = sizeof peer;
      if (getpeername(fd, (void *)&peer, &pl)) { cork_drop(k); os_unfair_lock_unlock(&cork_lock); return -89; }
    }
    if (k->n + total > 65507) { cork_drop(k); os_unfair_lock_unlock(&cork_lock); return -90; }  // EMSGSIZE, the datagram too large
    uint8_t *nb = realloc(k->buf, k->n + total + 1);
    if (!nb) { os_unfair_lock_unlock(&cork_lock); return -12; }
    k->buf = nb;
    for (int j = 0; j < (int)m->msg_iovlen; j++) { memcpy(k->buf + k->n, m->msg_iov[j].iov_base, m->msg_iov[j].iov_len); k->n += m->msg_iov[j].iov_len; }
    if (!k->tl && m->msg_name && m->msg_namelen <= sizeof k->to) { memcpy(&k->to, m->msg_name, m->msg_namelen); k->tl = m->msg_namelen; }
    os_unfair_lock_unlock(&cork_lock);
    return (int64_t)total;
  }
  if (!k) { os_unfair_lock_unlock(&cork_lock); return send_now(fd, m, lflags, counted); }
  // the held data first, then this send's, one datagram
  struct iovec iov[1025];
  int n = 0;
  iov[n++] = (struct iovec){k->buf, k->n};
  for (int j = 0; j < (int)m->msg_iovlen && n < 1025; j++) iov[n++] = m->msg_iov[j];
  struct msghdr h = *m;
  h.msg_iov = iov;
  h.msg_iovlen = n;
  if (k->tl) { h.msg_name = &k->to; h.msg_namelen = k->tl; }
  int64_t r = send_now(fd, &h, lflags, k->n ? k->counted : counted);
  cork_drop(k);
  os_unfair_lock_unlock(&cork_lock);
  return r < 0 ? r : (int64_t)total;
}

int64_t guest_sockaddr_in(uint64_t addr, uint32_t len, struct sockaddr_storage *ss, socklen_t *dl) {
  uint8_t name[sizeof *ss];
  if (len > sizeof name) return -22;
  if (copy_from_guest(addr, name, len)) return -14;
  return sockaddr_l2d(name, len, ss, dl);
}

// Only as much as the caller can take, but report the address's full length. A netlink
// address has no Darwin form (the pair carrying its messages is local).
// a received datagram's or message's source with no name (an unbound or socketpair AF_UNIX peer): Linux returns
// a name length of 0 and writes nothing
int sockaddr_unnamed(const struct sockaddr_storage *ss, socklen_t dl) {
  return dl < 2 || (ss->ss_family == AF_UNIX && (dl <= 2 || !((const struct sockaddr_un *)ss)->sun_path[0]));
}
int guest_sockaddr_out(uint64_t addr, uint32_t *len, struct sockaddr_storage *ss, socklen_t dl, uint32_t pid) {
  uint8_t name[sizeof *ss] = {0};
  uint32_t n = *len;
  if (ss) sockaddr_d2l(ss, dl, name, len);
  else {
    name[0] = 16;
    memcpy(name + 4, &pid, 4);
    *len = 12;
  }
  return copy_to_guest(addr, name, n < *len ? n : *len);
}

// a control message the guest sends, Linux's level and type to Darwin's (0: one Darwin has not, left out)
static int cmsg_l2d(int lv, int ty, int *dlv, int *dty) {
  *dlv = lv == 1 ? SOL_SOCKET : lv; *dty = ty;
  if (lv == 1) return ty == 1;  // SCM_RIGHTS (SCM_CREDENTIALS: no receiver here reads them)
  if (lv == 0) { *dty = ty == 8 ? IP_PKTINFO : ty == 1 ? IP_TOS : ty == 2 ? IP_TTL : -1; return *dty >= 0; }
  if (lv == 41) { *dty = ty == 50 ? 46 : ty == 52 ? 47 : ty == 67 ? 36 : -1; return *dty >= 0; }
  return 1;
}
// one Darwin gave, as Linux's: its level, type and data written at out (room for 64 bytes); its data's length
static size_t cmsg_d2l(int fd, struct cmsghdr *h, int *lv, int *ty, uint8_t *out) {
  const uint8_t *d = CMSG_DATA(h);
  size_t dlen = h->cmsg_len - CMSG_LEN(0);
  *lv = h->cmsg_level == SOL_SOCKET ? 1 : h->cmsg_level; *ty = h->cmsg_type;
  if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_TIMESTAMP && dlen >= sizeof(struct timeval)) {
    struct timeval tv; memcpy(&tv, d, sizeof tv);
    int t = so_ts(fd);  // as asked: SO_TIMESTAMP's a timeval, SO_TIMESTAMPNS's a timespec (and their _NEW)
    *ty = t ? t : 29;
    int64_t v[2] = {tv.tv_sec, t == 35 || t == 64 ? (int64_t)tv.tv_usec * 1000 : tv.tv_usec};
    if (sys_x86 == X86_32 && *ty < 63) {
      int32_t old[2] = {(int32_t)v[0], (int32_t)v[1]};
      memcpy(out, old, 8);
      return 8;
    }
    memcpy(out, v, 16);
    return 16;
  }
  if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_RECVPKTINFO && dlen >= 12) {
    memcpy(out, d, 12);
    uint32_t i; memcpy(&i, out, 4); i = i == if_nametoindex("lo0") ? 1 : i ? 2 : 0; memcpy(out, &i, 4);
    *ty = 8; return 12;
  }
  if (h->cmsg_level == IPPROTO_IP && (h->cmsg_type == IP_RECVTTL || h->cmsg_type == IP_RECVTOS) && dlen >= 1) {
    if (h->cmsg_type == IP_RECVTOS) { *ty = 1; out[0] = d[0]; return 1; }  // (Linux's TOS a byte, its TTL an int)
    int t = d[0]; memcpy(out, &t, 4); *ty = 2; return 4;
  }
  if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == 46 && dlen >= 20) {  // IPV6_PKTINFO
    memcpy(out, d, 20);
    uint32_t i; memcpy(&i, out + 16, 4); i = i == if_nametoindex("lo0") ? 1 : i ? 2 : 0; memcpy(out + 16, &i, 4);
    *ty = 50; return 20;
  }
  if (h->cmsg_level == IPPROTO_IPV6 && (h->cmsg_type == 47 || h->cmsg_type == 36) && dlen >= 4) {  // HOPLIMIT, TCLASS
    memcpy(out, d, 4); *ty = h->cmsg_type == 47 ? 52 : 67; return 4;
  }
  if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_RECVDSTADDR) return (size_t)-1;  // (never asked for)
  if (dlen > 64) return (size_t)-1;
  memcpy(out, d, dlen);
  return dlen;
}

// descriptors that came with what was read, with nowhere to put them: closed, as Linux drops them, and what
// this engine noted of them let go (SO_PEERCRED's notes, an eventfd's place). A peek brings none: Darwin leaves
// zeros where their numbers go.
void rights_dropped(int fd, struct msghdr *m, int peek) {
  if (!m->msg_controllen) return;
  for (struct cmsghdr *h = CMSG_FIRSTHDR(m); h; h = CMSG_NXTHDR(m, h)) {
    if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) continue;
    m->msg_flags |= MSG_CTRUNC;
    if (peek) continue;
    int *fds = (int *)CMSG_DATA(h), nf = (int)((h->cmsg_len - CMSG_LEN(0)) / 4);
    if (dkl_rights_hook) dkl_rights_hook(fd, NULL, fds, nf, 0);  // (here now: SO_PEERCRED's notes no longer keep theirs)
    nf = sockaddr_abs_received(fds, nf);  // (abstract names' lock files: the engine's, let go)
    for (int k = 0; k < nf; k++) { efd_adopt(fds[k]); sys_close(fds[k]); }
  }
}
// read, readv and recvfrom on a unix socket: a recvmsg whose descriptors are dropped (Darwin's read would
// drop them too, but past what this engine keeps of them)
// recvmsg. With no room at all Darwin's answers 0 at once, where Linux's waits for a datagram (busybox's nc -lu peeks
// so for who is there): one byte of room, given back. Nor does it know MSG_TRUNC asked for, a datagram's whole length:
// waited for and measured first
static int64_t received(int fd, struct msghdr *m, int dflags) {
  size_t room = 0;
  for (int i = 0; i < (int)m->msg_iovlen && !room; i++) room = m->msg_iov[i].iov_len;
  int type = 0, whole = 0, asked = dflags & MSG_TRUNC;
  socklen_t l = sizeof type;
  if ((room && !asked) || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &l) || type != SOCK_DGRAM) return R(recvmsg(fd, m, dflags));
  dflags &= ~MSG_TRUNC;
  char c;
  if (asked) {
    if (recv(fd, &c, 1, dflags | MSG_PEEK) < 0) return R(-1);
    l = sizeof whole;
    getsockopt(fd, SOL_SOCKET, SO_NREAD, &whole, &l);
  }
  struct iovec *v = m->msg_iov, one = {&c, 1};
  int n = (int)m->msg_iovlen;
  if (!room) { m->msg_iov = &one; m->msg_iovlen = 1; }
  int64_t r = R(recvmsg(fd, m, dflags));
  m->msg_iov = v; m->msg_iovlen = n;
  if (r < 0) return r;
  if (!room && r) { m->msg_flags |= MSG_TRUNC; r = 0; }
  return asked && whole > r ? whole : r;
}
int64_t recv_plain(int fd, struct iovec *v, int n, int dflags, struct sockaddr_storage *ss, socklen_t *sl) {
  char cbuf[1024];
  struct msghdr m = {.msg_name = ss, .msg_namelen = ss ? *sl : 0, .msg_iov = v, .msg_iovlen = n, .msg_control = cbuf, .msg_controllen = sizeof cbuf};
  int64_t r = received(fd, &m, dflags);
  if (r < 0) return r;
  rights_dropped(fd, &m, dflags & MSG_PEEK);
  if (ss) *sl = m.msg_namelen;
  return r;
}

// Before sendmsg (a receiver may run at once), undone on failure.
static void rights_sending(int fd, const char *to, struct msghdr *m, int sent) {
  for (struct cmsghdr *h = CMSG_FIRSTHDR(m); h; h = CMSG_NXTHDR(m, h)) {
    if (h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS) continue;
    int *fds = (int *)CMSG_DATA(h), nf = (int)((h->cmsg_len - CMSG_LEN(0)) / 4);
    for (int i = 0; i < nf; i++) {
      memfd_sending(fds[i], sent);
      tee_sending(fds[i], sent);
    }
    if (dkl_rights_hook) dkl_rights_hook(fd, to, fds, nf, sent);
  }
}

// Linux cmsghdr starts with a size_t and rounds each record to that width.
static size_t write_control(uint8_t *p, int lv, int ty, const void *data, size_t len, size_t word) {
  size_t size = word + 8 + len;
  memcpy(p, &size, word);
  memcpy(p + word, &lv, 4);
  memcpy(p + word + 4, &ty, 4);
  memcpy(p + word + 8, data, len);
  return (size + word - 1) & ~(word - 1);
}

static int64_t message(int fd, struct lmsghdr *lm, int flags, int send, guest_io_t *io, guest_io_t *control) {
  size_t word = sys_x86 == X86_32 ? 4 : 8, header = word + 8;
  struct msghdr m = {.msg_iov = io_vec(io), .msg_iovlen = io_count(io)};
  struct sockaddr_storage ss = {0}; socklen_t dl = 0;
  _Alignas(8) char cbuf[1024] = {0};
  int nli = nnl ? nl_index(fd) : -1, away = -1;
  if (nli >= 0 && send) { nl_request(nli, io); return io->size; }
  if (nli >= 0) {
    int64_t n = R(recvmsg(fd, &m, msgf_l2d(flags)));
    if (n >= 0 && lm->name && guest_sockaddr_out(lm->name, &lm->namelen, NULL, 0, 0)) return -14;
    lm->controllen = 0; lm->flags = 0;
    return n;
  }
  if (send && lm->name && so_addrform(fd) != SOCK_STREAM) {
    int64_t e = guest_sockaddr_in(lm->name, lm->namelen, &ss, &dl);
    if (e) return e;
    if (ss.ss_family == AF_INET6 && so_addrform(fd)) return -97;
    any_to_loopback(&ss);
    away = net_away(&ss);
    int port = inet_port(&ss), unreached = net_dest(fd, &ss);
    if (unreached) return unreached == -ENETUNREACH_L ? unreached : io->size;
    if (!away) away = net_answering(port, &ss);
    so_mapped(fd, &ss, &dl);
    m.msg_name = &ss; m.msg_namelen = dl;
  }
  if (!send && (lm->name || (net_kind(fd) & NET_ASK))) { m.msg_name = &ss; m.msg_namelen = sizeof ss; }
  if (send && lm->control && lm->controllen) {  // translate SCM_RIGHTS
    if (lm->controllen > INT32_MAX || lm->control + lm->controllen < lm->control) return -105;
    size_t o = 0;
    for (uint64_t pos = 0; pos + header <= lm->controllen;) {
      uint8_t raw[16];
      uint64_t len = 0;
      int lv, ty;
      if (copy_from_guest(lm->control + pos, raw, header)) return -14;
      memcpy(&len, raw, word);
      memcpy(&lv, raw + word, 4);
      memcpy(&ty, raw + word + 4, 4);
      if (len < header || len > lm->controllen - pos) return -22;
      size_t dlen = len - header;
      if (dlen > sizeof cbuf || o + CMSG_SPACE(dlen) > sizeof cbuf) return -105;
      uint64_t data = lm->control + pos + header;
      pos += (len + word - 1) & ~(word - 1);
      int dlv, dty;
      if (!cmsg_l2d(lv, ty, &dlv, &dty)) continue;
      struct cmsghdr *h = (void *)(cbuf + o);
      h->cmsg_len = (socklen_t)CMSG_LEN(dlen); h->cmsg_level = dlv; h->cmsg_type = dty;
      if (copy_from_guest(data, CMSG_DATA(h), dlen)) return -14;
      if (lv == 1 && ty == 1) {  // SCM_RIGHTS: guest numbers to host fds, in our copy only
        int *fds = (int *)CMSG_DATA(h);
        for (size_t k = 0; k < dlen / 4; k++) if ((fds[k] = host_fd(fds[k])) < 0) return -9;
        // the abstract names' lock files with their sockets (theirs, held in flight too)
        int nf = sockaddr_abs_send(fds, (int)(dlen / 4), (int)((sizeof cbuf - o - CMSG_SPACE(0)) / 4));
        if (nf < 0) return -105;
        dlen = (size_t)nf * 4; h->cmsg_len = (socklen_t)CMSG_LEN(dlen);
      }
      o += CMSG_SPACE(dlen);
    }
    if (o) { m.msg_control = cbuf; m.msg_controllen = (socklen_t)o; }  // (none left, SCM_CREDENTIALS alone: no control at all, as Darwin refuses an empty one)
  } else if (!send) { m.msg_control = cbuf; m.msg_controllen = sizeof cbuf; }  // (none asked for: what comes is dropped here)
  const char *to = send && m.msg_name && ((struct sockaddr *)m.msg_name)->sa_family == AF_UNIX ? sun_host(&ss) : NULL;  // (a datagram's destination)
  if (send && m.msg_controllen) rights_sending(fd, to, &m, 1);
  int receipt = -1;
  if (send && m.msg_controllen) {
    int e = inflight_sending(fd, &m, sizeof cbuf, &receipt);
    if (e) { rights_sending(fd, to, &m, -1); return e; }
  }
  int64_t n;
  if (sp_is(fd)) n = send ? sp_sendmsg(fd, &m, msgf_l2d(flags)) : sp_recvmsg(fd, &m, msgf_l2d(flags));  // a message whole (seqpacket.c)
  else n = send ? cork_sendmsg(fd, &m, flags, net_sending(fd, away)) : received(fd, &m, msgf_l2d(flags));
  inflight_sent(receipt, &m, n >= 0);
  if (!send) net_received(fd, &ss, flags, n);
  if (send && n == -2 && lm->name && ss.ss_family == AF_UNIX && sockaddr_abs_is((struct sockaddr_un *)&ss)) n = -111;  // nothing bound to the name: ECONNREFUSED, as sendto has it
  if (n < 0) {
    if (send && m.msg_controllen) rights_sending(fd, to, &m, -1);
    return n;
  }
  if (!send) {
    if (lm->name) net_from(fd, &ss, &m.msg_namelen);
    if (lm->name) so_addr4(fd, &ss, &m.msg_namelen);
    if (lm->name && sockaddr_unnamed(&ss, m.msg_namelen)) lm->namelen = 0;
    else if (lm->name && guest_sockaddr_out(lm->name, &lm->namelen, &ss, m.msg_namelen, 0)) {
      rights_dropped(fd, &m, flags & MSG_PEEK);
      return -14;
    }
    if (lm->control) {
      size_t o = 0;
      int native_truncated = m.msg_flags & MSG_CTRUNC;
      _Alignas(8) uint8_t out[2048] = {0};  // room for Linux's larger headers and TCP_INQ
      for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        size_t dlen = h->cmsg_len - CMSG_LEN(0);
        int rights = h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS;
        if (rights && (flags & MSG_PEEK)) { m.msg_flags |= MSG_CTRUNC; continue; }  // (zeros, no descriptors: a peek brings none)
        if (rights && dkl_rights_hook) dkl_rights_hook(fd, NULL, (int *)CMSG_DATA(h), (int)(dlen / 4), 0);  // here now, taken or not
        if (rights) {
          int nf = sockaddr_abs_received((int *)CMSG_DATA(h), (int)(dlen / 4));
          if (nf < 0) { m.msg_flags |= MSG_CTRUNC; continue; }
          dlen = (size_t)nf * 4;
        }
        // Other messages may shrink in conversion (an i386 timestamp, for example).
        if (rights && (native_truncated || o + header + dlen > lm->controllen)) {
          // (dropped, the guest's buffer too small: received and closed, so an eventfd it was the last fd of is over)
          for (size_t k = 0; k < dlen / 4; k++) { efd_adopt(((int *)CMSG_DATA(h))[k]); sys_close(((int *)CMSG_DATA(h))[k]); }
          m.msg_flags |= MSG_CTRUNC;
          continue;
        }
        int hs[sizeof cbuf / 4], nh = rights ? (int)(dlen / 4) : 0;
        uint64_t refs[sizeof cbuf / 4];
        // a SEQPACKET socket back; an eventfd or timerfd of this engine's back (its pipe: the same one still)
        for (int k = 0; k < nh; k++) { hs[k] = ((int *)CMSG_DATA(h))[k]; so_note(hs[k]); sp_adopt(hs[k]); refs[k] = sp_ref(hs[k]); efd_adopt(hs[k]); }
        if (rights && adopt((int *)CMSG_DATA(h), nh, (int *)CMSG_DATA(h))) {  // none taken: dropped, as a truncation
          for (int k = 0; k < nh; k++) { sp_forget_if(hs[k], refs[k]); sockaddr_abs_forget(hs[k]); }  // (closed already: their numbers may be another's; what was noted of an eventfd went with the close)
          m.msg_flags |= MSG_CTRUNC;
          continue;
        }
        int llv = 1, lty = 1;
        uint8_t ld[64];
        const uint8_t *data = CMSG_DATA(h);
        if (!rights) {  // (one turned: no larger than Darwin's but for a timestamp, made to fit as Linux's)
          size_t n = cmsg_d2l(fd, h, &llv, &lty, ld);
          if (n == (size_t)-1) continue;
          if (o + header + n > lm->controllen) { m.msg_flags |= MSG_CTRUNC; continue; }
          dlen = n; data = ld;
        }
        o += write_control(out + o, llv, lty, data, dlen, word);
      }
      // TCP_INQ: what is left to read, after each read (a cmsg of its own, as Linux's)
      if (so_kept(fd, 6, 36)) {
        int q = 0;
        ioctl(fd, FIONREAD, &q);
        if (o + header + 4 <= lm->controllen) o += write_control(out + o, 6, 36, &q, 4, word);
        else m.msg_flags |= MSG_CTRUNC;
      }
      if (o > lm->controllen) o = lm->controllen;
      guest_io_deliver(io, n);
      guest_io_copy(control, out, o);
      lm->controllen = o;
    } else {
      rights_dropped(fd, &m, flags & MSG_PEEK);
      lm->controllen = 0;
    }
    lm->flags = msgf_d2l(m.msg_flags);
  }
  return n;
}

int64_t do_msg(int fd, struct lmsghdr *lm, int flags, int send) {
  if (!send && (flags & 0x2000)) return -11;  // MSG_ERRQUEUE: nothing is ever queued there
  // (the name is written after the receive, as far as there is one: an unnamed peer's leaves the buffer untouched)
  guest_io_t io, control = {0};
  int64_t r = guest_io_build(&io, dkl_mm, lm->iov, lm->iovlen, 1, !send, fd, -1);
  // Pin the destination before taking any descriptors. After adopt the copy cannot fail.
  if (!r && !send && lm->control && lm->controllen) {
    if (lm->controllen > 2048) lm->controllen = 2048;
    r = guest_io_build(&control, dkl_mm, lm->control, lm->controllen, 0, 1, fd, -1);
    if (!r && control.size < lm->controllen) r = -14;
  }
  if (!r) r = message(fd, lm, flags, send, &io, &control);
  guest_io_done(&io, r);
  guest_io_done(&control, 0);
  return r;
}

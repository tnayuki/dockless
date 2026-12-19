// Record locks (fcntl's POSIX and open-file-description locks) and flock, kept by the engine as Linux keeps
// them. Every guest process is a thread of this one host process, so the host's POSIX locks could tell none of
// them apart (and one close anywhere in the engine dropped them all): the engine's table here is what the
// guest sees. A file is its host file (an image's file: its entry's lock file, sys_fd_lockfile), by device and
// inode. A lock's owner is, as Linux's:
//   - a POSIX lock: the fd table (files_t; a process's, its threads', CLONE_FILES's), the pid that set it shown
//     by F_GETLK. Any close of the file through the table drops all its locks on it; execve keeps them (bar a
//     close-on-exec close), the table's end drops them, a fork's child has none;
//   - an open-file-description lock: the host fd that stands for the description (dup and fork share it,
//     vm/process.c), dropped with its last reference. It conflicts with POSIX locks, even one process's own;
//   - a flock: the same description, a lock of the whole file, apart from both of those.
// F_SETLKW and a blocking flock wait here on a condition variable that a signal's wake_waiters (and a dying
// process) wakes, as futex waits do: EINTR, and SA_RESTART's restart. A POSIX wait that would close a cycle of
// POSIX owners waiting on each other is EDEADLK, as Linux finds it (ten steps along the chain).
//
// Other host processes (another container's engine, a program on the Mac sharing a bind mount) see the
// engine's locks through one host open-file-description lock per file (F_OFD_SETLK on a holder fd of the
// engine's): the union of every guest lock on it, write where any is a write lock, read where only read locks
// are. A guest lock that needs more of the host file than the holder has is taken there first, without waiting;
// a host conflict is EAGAIN for F_SETLK, a wait (looked at again every 20 ms) for F_SETLKW. macOS lets a flock
// and an OFD lock conflict, so the engine takes no host flock: a guest's flock is the holder's lock too. Only
// regular files on a file system with OFD locks have a holder (docs/usage.md: what other processes see).
//
// Not as Linux's: a description is a host fd number, so one a Unix socket brings in (another number for the
// same description) has locks of its own; a mapping of the file keeps no description lock past its last fd.
#include "vm.h"

enum { K_POSIX, K_OFD, K_FLOCK };
enum { T_UN, T_RD, T_WR };  // (as a host lock's strength: none, read, write)
#define END INT64_MAX       // a range to the end of the file, and on (Linux's OFFSET_MAX)
// Linux's numbers (the Mac's EAGAIN is Linux's EDEADLK, and the other way round)
enum { L_EINTR = 4, L_EBADF = 9, L_EAGAIN = 11, L_EFAULT = 14, L_EINVAL = 22, L_EDEADLK = 35, L_ENOLCK = 37, L_EOVERFLOW = 75 };

typedef struct rl {
  int64_t s, e;  // the bytes [s, e]
  int type, kind;
  uintptr_t owner;
  int pid;       // a POSIX lock's: the process that set it (F_GETLK's l_pid)
  struct rl *next;
} rl_t;
typedef struct { int64_t s, e; int type; } seg_t;
typedef struct rlfile {
  uint64_t dev, ino;
  int regular;        // a regular file: one with a holder (cleared: a file system without OFD locks)
  rl_t *locks;
  int busy;           // calls looking at it (a waiter's): not freed meanwhile
  int holder;         // the host fd its host lock is on (-1: none yet)
  int hold_rd, hold_wr;  // what the holder was opened for
  seg_t *applied;     // what the holder has
  int napplied;
  struct rlfile *next;
} rlfile_t;
// a POSIX owner waiting (EDEADLK's chain)
typedef struct rlwait { uintptr_t owner; rlfile_t *f; int64_t s, e; int wr; struct rlwait *next; } rlwait_t;

static pthread_mutex_t rl_mu = PTHREAD_MUTEX_INITIALIZER;  // after proc_lock
static pthread_cond_t rl_cond = PTHREAD_COND_INITIALIZER;
static rlfile_t *rl_files;
static rlwait_t *rl_waits;
static int rl_count;  // files in the table (atomic: the close hooks' quick look)

void reclock_wake(void) {
  if (!__atomic_load_n(&rl_count, __ATOMIC_ACQUIRE)) return;
  pthread_mutex_lock(&rl_mu);
  pthread_cond_broadcast(&rl_cond);
  pthread_mutex_unlock(&rl_mu);
}

static int overlap(const rl_t *l, int64_t s, int64_t e) { return l->s <= e && s <= l->e; }
static int same_owner(const rl_t *l, int kind, uintptr_t owner) { return l->kind == kind && l->owner == owner; }
// a lock of another owner that conflicts with this one: the one starting first (F_GETLK's)
static rl_t *conflict(rl_t *list, int kind, uintptr_t owner, int64_t s, int64_t e, int wr) {
  rl_t *hit = NULL;
  for (rl_t *l = list; l; l = l->next) {
    if ((l->kind == K_FLOCK) != (kind == K_FLOCK) || same_owner(l, kind, owner) || !overlap(l, s, e)) continue;
    if (!wr && l->type != T_WR) continue;
    if (!hit || l->s < hit->s) hit = l;
  }
  return hit;
}
static rl_t *rl_new(int64_t s, int64_t e, int type, int kind, uintptr_t owner, int pid, rl_t *next) {
  rl_t *l = malloc(sizeof *l);
  if (!l) return NULL;
  *l = (rl_t){s, e, type, kind, owner, pid, next};
  return l;
}
static void rl_free_all(rl_t *l) { while (l) { rl_t *n = l->next; free(l); l = n; } }
// the list with this owner's lock over [s, e] set to type (T_UN: taken away), as POSIX has it: its own locks
// cut where the range covers them, the new one merged with its own of the same type that it touches. A new
// list (the old one as it was); NULL with *nomem for no memory
static rl_t *rl_apply(const rl_t *list, int kind, uintptr_t owner, int pid, int64_t s, int64_t e, int type, int *nomem) {
  rl_t *out = NULL, **tail = &out;
  *nomem = 0;
#define PUT(S, E, L) do { rl_t *n_ = rl_new(S, E, (L)->type, (L)->kind, (L)->owner, (L)->pid, NULL); if (!n_) goto oom; *tail = n_; tail = &n_->next; } while (0)
  for (const rl_t *l = list; l; l = l->next) {
    if (!same_owner(l, kind, owner) || !overlap(l, s, e)) { PUT(l->s, l->e, l); continue; }
    if (l->s < s) PUT(l->s, s - 1, l);
    if (l->e > e) PUT(e + 1, l->e, l);
  }
#undef PUT
  if (type == T_UN) return out;
  for (rl_t **pp = &out; *pp;) {  // (its own of the same type just before or after: one lock)
    rl_t *l = *pp;
    if (same_owner(l, kind, owner) && l->type == type && ((l->e != END && l->e + 1 == s) || (e != END && e + 1 == l->s))) {
      if (l->s < s) s = l->s;
      if (l->e > e) e = l->e;
      *pp = l->next;
      free(l);
    } else pp = &l->next;
  }
  for (tail = &out; *tail; tail = &(*tail)->next) {}  // (the last may have been one merged)
  if (!(*tail = rl_new(s, e, type, kind, owner, pid, NULL))) goto oom;
  return out;
oom:
  rl_free_all(out);
  *nomem = 1;
  return NULL;
}

// ---- the host lock: what the holder is to have, the strongest guest lock at each byte, as sorted segments
// a type as the holder can have it: a write lock needs it open for writing (else a read lock stands for it), a
// read lock for reading (else a write lock: more than it needs, but other processes kept out still)
static int cap_type(const rlfile_t *f, int t) {
  if (t == T_WR && !f->hold_wr) t = f->hold_rd ? T_RD : T_UN;
  if (t == T_RD && !f->hold_rd) t = f->hold_wr ? T_WR : T_UN;
  return t;
}
typedef struct { int64_t at; int rd, wr; } ev_t;
static int ev_cmp(const void *a, const void *b) { int64_t x = ((const ev_t *)a)->at, y = ((const ev_t *)b)->at; return x < y ? -1 : x > y; }
// the segments the lock list makes (capped as the holder can have them), in order, apart and each unlike the next
// that touches it: one sweep over its starts and ends. NULL for no memory (*n 0 and a NULL for none)
static seg_t *cover(const rlfile_t *f, const rl_t *list, int *n, int *nomem) {
  int k = 0;
  *n = 0;
  *nomem = 0;
  for (const rl_t *l = list; l; l = l->next) k += 2;
  if (!k) return NULL;
  ev_t *ev = malloc((size_t)k * sizeof *ev);
  seg_t *v = malloc((size_t)k * sizeof *v);
  if (!ev || !v) { free(ev); free(v); *nomem = 1; return NULL; }
  k = 0;
  for (const rl_t *l = list; l; l = l->next) {
    ev[k++] = (ev_t){l->s, l->type == T_RD, l->type == T_WR};
    if (l->e != END) ev[k++] = (ev_t){l->e + 1, -(l->type == T_RD), -(l->type == T_WR)};
  }
  qsort(ev, (size_t)k, sizeof *ev, ev_cmp);
  int rd = 0, wr = 0, m = 0;
  for (int i = 0; i < k;) {
    int64_t at = ev[i].at;
    for (; i < k && ev[i].at == at; i++) { rd += ev[i].rd; wr += ev[i].wr; }
    int t = cap_type(f, wr ? T_WR : rd ? T_RD : T_UN);
    if (m && v[m - 1].e == END) v[m - 1].e = at - 1;  // (the one before ends here)
    if (m && v[m - 1].type == t && v[m - 1].e + 1 == at) v[m - 1].e = END;  // (the same type on: one)
    else if (t) v[m++] = (seg_t){at, END, t};
  }
  free(ev);
  *n = m;
  return v;
}
static int host_set(int fd, int type, int64_t s, int64_t e) {
  struct flock l = {0};
  l.l_type = type == T_WR ? F_WRLCK : type == T_RD ? F_RDLCK : F_UNLCK;
  l.l_whence = SEEK_SET;
  l.l_start = s;
  l.l_len = e == END ? 0 : e - s + 1;
  return fcntl(fd, F_OFD_SETLK, &l) ? errno : 0;
}
// the pieces where what a holder had (a) and what it is to have (w) differ, walked together in order: each
// with its old and new type
typedef struct { const seg_t *a, *w; int na, nw, i, j; int64_t at; int done; } walk_t;
static int walk_next(walk_t *k, int64_t *s, int64_t *e, int *had, int *want) {
  while (!k->done) {
    while (k->i < k->na && k->a[k->i].e < k->at) k->i++;
    while (k->j < k->nw && k->w[k->j].e < k->at) k->j++;
    const seg_t *x = k->i < k->na ? &k->a[k->i] : NULL, *y = k->j < k->nw ? &k->w[k->j] : NULL;
    if (!x && !y) return 0;
    int64_t at = k->at;
    if ((!x || x->s > at) && (!y || y->s > at)) {  // (a gap in both: on to the next start)
      k->at = x && (!y || x->s < y->s) ? x->s : y->s;
      continue;
    }
    int ta = x && x->s <= at ? x->type : T_UN, tw = y && y->s <= at ? y->type : T_UN;
    int64_t end = END;  // (where either changes next)
    if (x) end = x->s > at ? x->s - 1 : x->e;
    if (y) { int64_t ye = y->s > at ? y->s - 1 : y->e; if (ye < end) end = ye; }
    if (end == END) k->done = 1; else k->at = end + 1;
    if (ta == tw) continue;
    *s = at; *e = end; *had = ta; *want = tw;
    return 1;
  }
  return 0;
}
// the holder made to cover the lock list next: what it needs more of first, none of it if any is refused
// (-EAGAIN: another process's lock; -ENOLCK: no memory, or the host's error), then what it needs less of. A file
// system without OFD locks (the host's EINVAL, ENOTSUP): the holder let go, the file's locks the engine's alone
static int mirror(rlfile_t *f, const rl_t *next) {
  if (f->holder < 0) return 0;
  int nw, nomem;
  seg_t *want = cover(f, next, &nw, &nomem);
  if (nomem) return -L_ENOLCK;
  walk_t k = {f->applied, want, f->napplied, nw, 0, 0, 0, 0};
  int64_t s, e;
  int had, t, err = 0;
  while (walk_next(&k, &s, &e, &had, &t)) if (t > had && (err = host_set(f->holder, t, s, e))) break;
  if (err) {
    walk_t back = {f->applied, want, f->napplied, nw, 0, 0, 0, 0};  // (what was taken so far given back as it was)
    int64_t s2, e2;
    while (walk_next(&back, &s2, &e2, &had, &t) && s2 < s) if (t > had) host_set(f->holder, had, s2, e2);
    free(want);
    if (err == EAGAIN) return -L_EAGAIN;
    if (err != EINVAL && err != ENOTSUP && err != EOPNOTSUPP) return -L_ENOLCK;
    host_set(f->holder, T_UN, 0, END);
    close(f->holder);
    f->holder = -1;
    f->regular = 0;  // (no holder tried again)
    free(f->applied);
    f->applied = NULL;
    f->napplied = 0;
    return 0;
  }
  walk_t down = {f->applied, want, f->napplied, nw, 0, 0, 0, 0};
  while (walk_next(&down, &s, &e, &had, &t)) if (t < had) host_set(f->holder, t, s, e);
  free(f->applied);
  f->applied = want;
  f->napplied = nw;
  return 0;
}
// the holder: a host fd on the file of the engine's own, a description no guest lock uses. Opened by its path for
// reading and writing (a guest's flock on a read-only fd is a write lock to other processes all the same), else
// (no path: unlinked; no right to write: a read-only mount) a dup of the caller's lock file, opened anew when
// a later call's can take more than that: what it had moved onto the new one first. 0, or -ENOLCK for a regular
// file without one (none to be had: no lock is taken that other processes would not see)
static int reopen(int lockfd, const rlfile_t *f) {
  char p[MAXPATHLEN];
  struct stat st;
  if (fcntl(lockfd, F_GETPATH, p) < 0) return -1;
  int h = open(p, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
  if (h >= 0 && (fstat(h, &st) || (uint64_t)st.st_dev != f->dev || st.st_ino != f->ino)) { close(h); h = -1; }  // (another file there now)
  return h;
}
static int hold(rlfile_t *f, int lockfd) {
  if (!f->regular || (f->holder >= 0 && f->hold_rd && f->hold_wr)) return 0;
  int h = reopen(lockfd, f), rd = 1, wr = 1;
  if (h < 0) {
    int fl = fcntl(lockfd, F_GETFL);
    if (fl < 0) return f->holder >= 0 ? 0 : -L_ENOLCK;
    rd = (fl & O_ACCMODE) != O_WRONLY;
    wr = (fl & O_ACCMODE) != O_RDONLY;
    if (f->holder >= 0 && !(wr >= f->hold_wr && rd >= f->hold_rd && (wr > f->hold_wr || rd > f->hold_rd))) return 0;
    if ((h = fcntl(lockfd, F_DUPFD_CLOEXEC, 0)) < 0) return f->holder >= 0 ? 0 : -L_ENOLCK;
  }
  if (f->holder >= 0) {
    for (int k = 0; k < f->napplied; k++) {  // (what the old one could take: the new one can)
      if (!host_set(h, f->applied[k].type, f->applied[k].s, f->applied[k].e)) continue;
      host_set(h, T_UN, 0, END);
      close(h);
      return 0;
    }
    host_set(f->holder, T_UN, 0, END);  // (an OFD lock outlives a close while the description is open elsewhere)
    close(f->holder);
  }
  f->holder = h;
  f->hold_rd = rd;
  f->hold_wr = wr;
  return 0;
}

static rlfile_t *rl_find(uint64_t dev, uint64_t ino) {
  for (rlfile_t *f = rl_files; f; f = f->next) if (f->dev == dev && f->ino == ino) return f;
  return NULL;
}
static rlfile_t *rl_make(const struct stat *st) {
  rlfile_t *f = rl_find((uint64_t)st->st_dev, st->st_ino);
  if (f) return f;
  if (!(f = calloc(1, sizeof *f))) return NULL;
  f->dev = (uint64_t)st->st_dev;
  f->ino = st->st_ino;
  f->regular = S_ISREG(st->st_mode);
  f->holder = -1;
  f->next = rl_files;
  rl_files = f;
  __atomic_add_fetch(&rl_count, 1, __ATOMIC_ACQ_REL);
  return f;
}
// a file without locks or callers: gone, its holder's lock with it
static void rl_settle(rlfile_t *f) {
  if (f->locks || f->busy) return;
  for (rlfile_t **pp = &rl_files; *pp; pp = &(*pp)->next) if (*pp == f) { *pp = f->next; break; }
  if (f->holder >= 0) { host_set(f->holder, T_UN, 0, END); close(f->holder); }
  free(f->applied);
  free(f);
  __atomic_sub_fetch(&rl_count, 1, __ATOMIC_ACQ_REL);
}
// the locks of f that goes picks taken away (a release: the host's need only shrink)
static void rl_drop(rlfile_t *f, int (*goes)(const rl_t *, uintptr_t), uintptr_t arg) {
  int any = 0;
  for (rl_t *l = f->locks; l && !any; l = l->next) any = goes(l, arg);
  if (!any) return;
  rl_t *keep = NULL, **tail = &keep, *gone = NULL;
  for (rl_t *l = f->locks, *n; l; l = n) {
    n = l->next;
    l->next = NULL;
    if (goes(l, arg)) { l->next = gone; gone = l; }
    else { *tail = l; tail = &l->next; }
  }
  f->locks = keep;
  mirror(f, keep);  // (less than it had: never refused; no memory leaves the host lock as it was)
  rl_free_all(gone);
  pthread_cond_broadcast(&rl_cond);
}
// an O_PATH descriptor: no lock through it, and its close drops none, as Linux's
static int opath(int h) { return sys_fd_opath(h) || (h >= 0 && h < HREF_MAX && hopath[h]); }
static int posix_of(const rl_t *l, uintptr_t files) { return l->kind == K_POSIX && l->owner == files; }
static int desc_of(const rl_t *l, uintptr_t h) { return l->kind != K_POSIX && l->owner == h; }
static int flock_of(const rl_t *l, uintptr_t h) { return l->kind == K_FLOCK && l->owner == h; }

// fd table files closed host fd h: its POSIX locks on h's file go (proc_lock held). An O_PATH descriptor's close
// drops none, as Linux's
void reclock_closed(files_t *files, int h) {
  if (!__atomic_load_n(&rl_count, __ATOMIC_ACQUIRE) || h < 0 || opath(h)) return;
  pthread_mutex_lock(&rl_mu);
  int any = 0;
  for (rlfile_t *f = rl_files; f && !any; f = f->next)
    for (rl_t *l = f->locks; l && !any; l = l->next) any = posix_of(l, (uintptr_t)files);
  uint64_t dev, ino;
  rlfile_t *f = any && !sys_fd_lockid(h, &dev, &ino) ? rl_find(dev, ino) : NULL;
  if (f) { rl_drop(f, posix_of, (uintptr_t)files); rl_settle(f); }
  pthread_mutex_unlock(&rl_mu);
}
// fd table files is gone (every fd closed): all its POSIX locks go (proc_lock held)
void reclock_files_gone(files_t *files) {
  if (!__atomic_load_n(&rl_count, __ATOMIC_ACQUIRE)) return;
  pthread_mutex_lock(&rl_mu);
  for (rlfile_t *f = rl_files, *n; f; f = n) { n = f->next; rl_drop(f, posix_of, (uintptr_t)files); rl_settle(f); }
  pthread_mutex_unlock(&rl_mu);
}
// host fd h's last reference went: the description's OFD locks and flock go (proc_lock held)
void reclock_released(int h) {
  if (!__atomic_load_n(&rl_count, __ATOMIC_ACQUIRE)) return;
  pthread_mutex_lock(&rl_mu);
  for (rlfile_t *f = rl_files, *n; f; f = n) { n = f->next; rl_drop(f, desc_of, (uintptr_t)h); rl_settle(f); }
  pthread_mutex_unlock(&rl_mu);
}

// EDEADLK: the POSIX owner blocking a POSIX request is (through the owners each waits on, ten at most) waiting
// on the requester (rl_mu held)
static int deadlock(uintptr_t me, uintptr_t blocker) {
  for (int i = 0; i < 10; i++) {
    if (blocker == me) return 1;
    rlwait_t *w = rl_waits;
    while (w && w->owner != blocker) w = w->next;
    if (!w) return 0;
    rl_t *c = conflict(w->f->locks, K_POSIX, w->owner, w->s, w->e, w->wr);
    if (!c || c->kind != K_POSIX) return 0;
    blocker = c->owner;
  }
  return 0;
}

// a lock set or taken away (type T_UN), waiting for it if wait: 0, or -errno
static int64_t rl_set(vtask_t *t, int lockfd, const struct stat *st, int kind, uintptr_t owner, int pid, int64_t s, int64_t e,
                      int type, int wait) {
  int64_t r = 0;
  int parked = 0;
  pthread_mutex_lock(&rl_mu);
  rlfile_t *f = type == T_UN ? rl_find((uint64_t)st->st_dev, st->st_ino) : rl_make(st);
  if (!f) { pthread_mutex_unlock(&rl_mu); return type == T_UN ? 0 : -L_ENOLCK; }
  f->busy++;
  if (kind == K_FLOCK) {  // a conversion drops the old lock first, as Linux's (not atomic); the same type: done
    for (rl_t *l = f->locks; l; l = l->next)
      if (same_owner(l, kind, owner)) {
        if (l->type == type) goto out;
        rl_drop(f, flock_of, owner);
        break;
      }
    if (type == T_UN) goto out;
  }
  for (;;) {
    int host = 0;
    if (t && t->dead) { r = -L_EINTR; break; }  // (killed: what woke it may have freed the lock, but not for it)
    rl_t *c = type == T_UN ? NULL : conflict(f->locks, kind, owner, s, e, type == T_WR);
    if (c) {
      if (!wait) { r = -L_EAGAIN; break; }
      if (kind == K_POSIX && c->kind == K_POSIX && deadlock(owner, c->owner)) { r = -L_EDEADLK; break; }
    } else {
      if (type != T_UN && (r = hold(f, lockfd))) break;
      int nomem;
      rl_t *next = rl_apply(f->locks, kind, owner, pid, s, e, type, &nomem);
      if (nomem) { r = -L_ENOLCK; break; }
      int m = mirror(f, next);
      if (m == -L_ENOLCK) { rl_free_all(next); r = m; break; }
      if (!m) {
        rl_free_all(f->locks);
        f->locks = next;
        pthread_cond_broadcast(&rl_cond);
        break;
      }
      rl_free_all(next);
      if (!wait) { r = -L_EAGAIN; break; }
      host = 1;  // another process's lock on the host: looked at again shortly
    }
    if (t && (t->dead || deliverable(t))) { r = -L_EINTR; break; }
    if (t && !parked) {  // about to wait: the vCPU let go first, then everything looked at again
      pthread_mutex_unlock(&rl_mu);
      park(t);
      parked = 1;
      pthread_mutex_lock(&rl_mu);
      continue;
    }
    rlwait_t w = {owner, f, s, e, type == T_WR, rl_waits};
    if (kind == K_POSIX) rl_waits = &w;
    if (host) {
      struct timespec dl;
      clock_gettime(CLOCK_REALTIME, &dl);
      dl.tv_nsec += 20000000;
      if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
      sleep_wait(&rl_cond, &rl_mu, &dl);
    } else sleep_wait(&rl_cond, &rl_mu, NULL);
    if (kind == K_POSIX) for (rlwait_t **pp = &rl_waits; *pp; pp = &(*pp)->next) if (*pp == &w) { *pp = w.next; break; }
  }
out:
  f->busy--;
  rl_settle(f);
  pthread_mutex_unlock(&rl_mu);
  if (parked) unpark(t);
  return r;
}

// the guest fd's host fd, pinned for the call, and the caller's fd table (pinned: the struct kept, not its fds,
// nor counted as a user, which an exec meanwhile would take for a table shared) and pid
static int pin(vtask_t *t, int g, files_t **files, int *pid) {
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  int h = fd_host(p, g);
  if (h >= 0 && p->files) {
    href_get(h);
    *files = p->files;
    p->files->pins++;
    *pid = p->pid;
  } else h = -L_EBADF;
  pthread_mutex_unlock(&proc_lock);
  return h;
}
// (posix_set: a POSIX lock was set through guest fd g: if a close took g from the table meanwhile, or the table
// went, the close's release missed it: the table's locks on the file go now, and EBADF, as Linux's fcntl_setlk)
static int64_t unpin(int h, files_t *files, int g, int posix_set) {
  int64_t r = 0;
  pthread_mutex_lock(&proc_lock);
  if (posix_set && !(files->users && g < files->n && files->host[g] == h)) {
    reclock_closed(files, h);
    if (!files->users) reclock_files_gone(files);
    r = -L_EBADF;
  }
  if (!--files->pins && !files->users) free(files);
  href_put(h);
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// fcntl's F_GETLK, F_SETLK, F_SETLKW (5, 6, 7) and F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW (36, 37, 38) on guest
// fd g, va Linux's struct flock (short type, short whence, off_t start, off_t len, pid_t pid; an i386 call's
// made this by vm/i386.c)
int64_t reclock_fcntl(vtask_t *t, int g, int cmd, uint64_t va) {
  files_t *files;
  int pid;
  int h = pin(t, g, &files, &pid);
  if (h < 0) return h;
  int64_t r = 0;
  _Alignas(8) uint8_t b[32];
  int ofd = cmd >= 36, get = cmd == 5 || cmd == 36, posix_set = 0;
  if (opath(h)) { r = -L_EBADF; goto done; }  // (every lock command, F_GETLK and unlocking too: Linux's check_fcntl_cmd)
  if (user_read(t->mm, va, b, sizeof b)) { r = -L_EFAULT; goto done; }
  int ltype = *(int16_t *)b, whence = *(int16_t *)(b + 2);
  int64_t start = *(int64_t *)(b + 8), len = *(int64_t *)(b + 16);
  if (ofd && *(int32_t *)(b + 24)) { r = -L_EINVAL; goto done; }  // an OFD lock's l_pid: 0
  int type = ltype == 0 ? T_RD : ltype == 1 ? T_WR : ltype == 2 ? T_UN : -1;
  if (get && type != T_RD && type != T_WR) { r = -L_EINVAL; goto done; }
  // the range, as Linux's flock64_to_posix_lock makes it
  int64_t base;
  if (whence == SEEK_SET) base = 0;
  else if (whence == SEEK_CUR) base = sys_fd_offset(h);
  else if (whence == SEEK_END) base = sys_fd_size(h);
  else { r = -L_EINVAL; goto done; }
  if (base < 0) { r = -L_EINVAL; goto done; }  // (a pipe's position: ESPIPE on the host)
  if (start > END - base) { r = -L_EOVERFLOW; goto done; }
  int64_t s = base + start, e;
  if (s < 0) { r = -L_EINVAL; goto done; }
  if (len > 0) {
    if (len - 1 > END - s) { r = -L_EOVERFLOW; goto done; }
    e = s + len - 1;
  } else if (len < 0) {
    e = s - 1;
    s += len;
    if (s < 0) { r = -L_EINVAL; goto done; }
  } else e = END;
  if (type < 0) { r = -L_EINVAL; goto done; }
  int lf = sys_fd_lockfile(h);
  struct stat st;
  if (lf < 0 || fstat(lf, &st)) { r = -L_ENOLCK; goto done; }
  uintptr_t owner = ofd ? (uintptr_t)h : (uintptr_t)files;
  int kind = ofd ? K_OFD : K_POSIX;
  if (get) {
    int64_t cs = 0, ce = 0;
    int ct = T_UN, cpid = 0;
    pthread_mutex_lock(&rl_mu);
    rlfile_t *f = rl_find((uint64_t)st.st_dev, st.st_ino);
    rl_t *c = f ? conflict(f->locks, kind, owner, s, e, type == T_WR) : NULL;
    if (c) { cs = c->s; ce = c->e; ct = c->type; cpid = c->kind == K_POSIX ? c->pid : -1; }
    else if (S_ISREG(st.st_mode)) {  // another process's on the host: its pid none in this container, 0 as Linux shows one
                                     // (the host's OFD lock another engine's POSIX lock is, too: its kind not known)
      // (by the holder, whose own locks are no conflict, or by the caller's lock file, which holds none; one the
      // host cannot answer, a file system without its locks: nothing there)
      int q = f && f->holder >= 0 ? f->holder : lf;
      struct flock hl = {0};
      hl.l_type = type == T_WR ? F_WRLCK : F_RDLCK;
      hl.l_whence = SEEK_SET;
      hl.l_start = s;
      hl.l_len = e == END ? 0 : e - s + 1;
      if (!fcntl(q, F_OFD_GETLK, &hl) && hl.l_type != F_UNLCK) {
        cs = hl.l_start;
        ce = hl.l_len ? hl.l_start + hl.l_len - 1 : END;
        ct = hl.l_type == F_WRLCK ? T_WR : T_RD;
        cpid = 0;
      }
    }
    pthread_mutex_unlock(&rl_mu);
    *(int16_t *)b = ct == T_WR ? 1 : ct == T_RD ? 0 : 2;
    if (ct != T_UN) {
      *(int16_t *)(b + 2) = SEEK_SET;
      *(int64_t *)(b + 8) = cs;
      *(int64_t *)(b + 16) = ce == END ? 0 : ce - cs + 1;
      *(int32_t *)(b + 24) = cpid;
    }
    r = user_write(t->mm, va, b, sizeof b);
    goto done;
  }
  int acc = sys_fd_getfl(h) & O_ACCMODE;  // a lock needs its fd open for reading (a read lock), writing (a write one)
  if ((type == T_RD && acc == O_WRONLY) || (type == T_WR && acc == O_RDONLY)) { r = -L_EBADF; goto done; }
  r = rl_set(t, lf, &st, kind, owner, pid, s, e, type, cmd == 7 || cmd == 38);
  posix_set = !r && !ofd && type != T_UN;
done:;
  int64_t u = unpin(h, files, g, posix_set);
  return u ? u : r;
}

// flock(g, op): LOCK_SH 1, LOCK_EX 2, LOCK_UN 8, LOCK_NB 4
int64_t reclock_flock(vtask_t *t, int g, int op) {
  files_t *files;
  int pid;
  int h = pin(t, g, &files, &pid);
  if (h < 0) return h;
  int64_t r;
  int how = op & ~4;
  int type = how == 1 ? T_RD : how == 2 ? T_WR : how == 8 ? T_UN : -1;
  int lf = type < 0 ? -1 : sys_fd_lockfile(h);
  struct stat st;
  if (opath(h)) r = -L_EBADF;
  else if (op & 32) r = 0;  // LOCK_MAND: ignored, as Linux 5.15 and later ignore it
  else if (type < 0) r = -L_EINVAL;
  else if (lf < 0 || fstat(lf, &st)) r = -L_ENOLCK;
  else r = rl_set(t, lf, &st, K_FLOCK, (uintptr_t)h, pid, 0, END, type, !(op & 4));
  unpin(h, files, g, 0);
  return r;
}

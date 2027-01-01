// Futexes: wait queues keyed by (address space, address) for private ones, by frame for shared.
#include "vm.h"

static unsigned fhash(uint64_t a, uint64_t b);
typedef struct { uint64_t space, addr; sobj_t *obj; } fkey_t;
static int pi_queued(fkey_t key);
struct fq_entry fq[FBUCKETS] = {0};
void futex_init(void) { for (int k = 0; k < FBUCKETS; k++) pthread_mutex_init(&fq[k].lock, NULL); }
static unsigned fhash(uint64_t a, uint64_t b) { return (unsigned)((a ^ (b >> 2) ^ (b >> 14)) % FBUCKETS); }

// A shared futex is its page's in a MAP_SHARED mapping, faulted in even for a wake; in a
// private one, as on Linux, the address space's at that address: its page changes when a write
// copies it (a layer's page, a chunk shared after fork), and a waiter keyed by the old one would
// never be woken. Tagged (the low bit of the address space's, as Linux's FUT_OFF_MMSHARED), it stays
// apart from a private futex at the same address: a wake of one kind never takes a waiter of the other.
// The mm lock precedes a bucket lock. Translate, test and enqueue before dropping either
// lock. A waiter holds the shared object (including any GPU backing) until it leaves the
// queue, so unmapping it cannot recycle the frame as a different futex.
static int pa_ok(mm_t *m, uint64_t va) { return guest_pa_locked(m, va, 0) != 0; }
static int key_locked(mm_t *m, uint64_t va, int shared, fkey_t *key, uint32_t **word, int write) {
  if (va & 3) return -EINVAL;
  if (va >= mm_limit(m)) return -EFAULT;
  vma_t *v = shared ? vma_find(m, va) : NULL;
  int by_frame = v && (v->flags & MAP_SHARED);
  uint64_t pa = 0;
  if (word || by_frame) {
    if (!(pa = guest_pa_locked(m, va, write))) return -EFAULT;
    if (word) *word = pa_host(pa);
  }
  // a shared futex's word must be there (Linux's get_user_pages: an address unmapped, PROT_NONE, or past a
  // file's end is EFAULT); a private one's need not be
  else if (shared && !pa_ok(m, va)) return -EFAULT;
  if (by_frame) *key = (fkey_t){0, pa, v->obj};
  else *key = (fkey_t){(uint64_t)m | (shared != 0), va, NULL};
  return 0;
}

// a wait's end as the realtime deadline pthread_cond_timedwait takes: abs_rt 0 a relative time, 1 an absolute
// CLOCK_REALTIME one, 2 an absolute CLOCK_MONOTONIC one
static void deadline(const int64_t *ts, int abs_rt, struct timespec *dl) {
  if (abs_rt == 2) {
    struct timespec mn, rt; clock_gettime(CLOCK_MONOTONIC, &mn); clock_gettime(CLOCK_REALTIME, &rt);
    int64_t secs = ts[0] - mn.tv_sec;  // an infinite wait (Mesa's) mustn't wrap: 100 years at most
    int64_t left = secs > 3153600000ll ? 3153600000000000000ll : secs * 1000000000ll + (ts[1] - mn.tv_nsec);
    if (left < 0) left = 0;
    int64_t d = rt.tv_nsec + left;
    dl->tv_sec = rt.tv_sec + d / 1000000000; dl->tv_nsec = d % 1000000000;
  } else if (abs_rt) { dl->tv_sec = ts[0]; dl->tv_nsec = ts[1]; }
  else { clock_gettime(CLOCK_REALTIME, dl); dl->tv_sec += ts[0]; dl->tv_nsec += ts[1]; if (dl->tv_nsec >= 1000000000) { dl->tv_sec++; dl->tv_nsec -= 1000000000; } }
}

// futex_waitv's group: woken once, by whichever of its futexes is woken first (fgroup_mu, after a bucket lock)
struct fgroup { int woken; pthread_cond_t cond; };
static pthread_mutex_t fgroup_mu = PTHREAD_MUTEX_INITIALIZER;
void fwaiter_kick(fwaiter_t *w) {
  if (!w->g) { pthread_cond_signal(&w->cond); return; }
  pthread_mutex_lock(&fgroup_mu);
  pthread_cond_signal(&w->g->cond);
  pthread_mutex_unlock(&fgroup_mu);
}
// (its bucket's lock held) w woken: 1, or 0 for one of a group woken already (not counted)
static int fwaiter_wake(fwaiter_t *w) {
  if (!w->g) { w->woken = 1; pthread_cond_signal(&w->cond); return 1; }
  pthread_mutex_lock(&fgroup_mu);
  int fresh = !w->g->woken;
  if (fresh) { w->g->woken = 1; w->woken = 1; pthread_cond_signal(&w->g->cond); }
  pthread_mutex_unlock(&fgroup_mu);
  return fresh;
}
// w's bucket locked, whichever it is in by now (a requeue may have moved it): its number
static unsigned fwaiter_lock(fwaiter_t *w) {
  for (;;) {
    unsigned b = __atomic_load_n(&w->b, __ATOMIC_ACQUIRE);
    pthread_mutex_lock(&fq[b].lock);
    if (w->b == b) return b;
    pthread_mutex_unlock(&fq[b].lock);
  }
}
static void fwaiter_unlink(fwaiter_t *w) {  // (its bucket's lock held)
  for (fwaiter_t **pp = &fq[w->b].head; *pp; pp = &(*pp)->next) if (*pp == w) { *pp = w->next; break; }
}

static int64_t futex_wait(mm_t *m, uint64_t va, uint32_t val, const int64_t *ts, int abs_rt, int shared, uint32_t bits) {
  if (!bits) return -EINVAL;
  fkey_t key;
  uint32_t *word;
  pthread_mutex_lock(&m->lock);
  int err = key_locked(m, va, shared, &key, &word, 0);
  if (err) { pthread_mutex_unlock(&m->lock); return err; }
  unsigned b = fhash(key.space, key.addr);
  pthread_mutex_lock(&fq[b].lock);
  if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != val) {
    pthread_mutex_unlock(&fq[b].lock);
    pthread_mutex_unlock(&m->lock);
    return -11;
  }
  sobj_get(key.obj);
  fwaiter_t w = {key.space, key.addr, bits, 0, PTHREAD_COND_INITIALIZER, fq[b].head, b, NULL};
  fq[b].head = &w;
  pthread_mutex_unlock(&m->lock);
  int64_t r = 0;
  pthread_mutex_unlock(&fq[b].lock);
  park_keep(self);
  b = fwaiter_lock(&w);
  struct timespec dl;
  if (ts) deadline(ts, abs_rt, &dl);
  while (!w.woken && !(self && (self->dead || deliverable(self)))) {
    if (w.b != b) { pthread_mutex_unlock(&fq[b].lock); b = fwaiter_lock(&w); continue; }  // requeued: its new bucket's lock
    if (sleep_wait(&w.cond, &fq[b].lock, ts ? &dl : NULL) == ETIMEDOUT) { r = -110; break; }
    if (vcpu_wanted(self)) {  // another task needs its vCPU
      pthread_mutex_unlock(&fq[b].lock); vcpu_yield(self); b = fwaiter_lock(&w);
    }
  }
  if (w.b != b) { pthread_mutex_unlock(&fq[b].lock); b = fwaiter_lock(&w); }
  fwaiter_unlink(&w);
  pthread_mutex_unlock(&fq[b].lock);
  pthread_cond_destroy(&w.cond);
  sobj_put(key.obj);
  if (w.woken) r = 0;
  else if (self && !self->dead && deliverable(self) && r == 0) r = -4;
  unpark(self);
  return r;
}

static int64_t wake_key(fkey_t key, int n, uint32_t bits) {
  unsigned b = fhash(key.space, key.addr);
  int woke = 0;
  if (n < 1) n = 1;  // Linux counts after waking: 0 or less wakes one
  pthread_mutex_lock(&fq[b].lock);
  if (pi_queued(key)) { pthread_mutex_unlock(&fq[b].lock); return -EINVAL; }  // (a PI futex's, or WAIT_REQUEUE_PI's: Linux's EINVAL)
  for (fwaiter_t *w = fq[b].head; w && woke < n; w = w->next)
    if (!w->woken && w->key1 == key.space && w->key2 == key.addr && (w->bits & bits)) woke += fwaiter_wake(w);
  pthread_mutex_unlock(&fq[b].lock);
  return woke;
}

int64_t futex_wake(mm_t *m, uint64_t va, int n, int shared, uint32_t bits) {
  if (!bits || (va & 3)) return -EINVAL;
  if (va >= mm_limit(m)) return -EFAULT;
  if (!shared) return wake_key((fkey_t){(uint64_t)m, va, NULL}, n, bits);
  fkey_t key;
  pthread_mutex_lock(&m->lock);
  int err = key_locked(m, va, 1, &key, NULL, 0);
  int64_t r = err ? err : wake_key(key, n, bits);
  pthread_mutex_unlock(&m->lock);
  return r;
}

static int64_t futex_requeue(mm_t *m, uint64_t va, int nwake, int nmove, uint64_t va2, int shared, int cmp, uint32_t val) {
  fkey_t key, dest;
  uint32_t *word;
  if (nwake < 0 || nmove < 0) return -EINVAL;  // (Linux's futex_requeue: counts that are negative)
  pthread_mutex_lock(&m->lock);
  int err = key_locked(m, va, shared, &key, &word, 0);
  if (!err) err = key_locked(m, va2, shared, &dest, NULL, 0);
  if (err) { pthread_mutex_unlock(&m->lock); return err; }
  unsigned b = fhash(key.space, key.addr);
  pthread_mutex_lock(&fq[b].lock);
  if (cmp && __atomic_load_n(word, __ATOMIC_SEQ_CST) != val) {
    pthread_mutex_unlock(&fq[b].lock);
    pthread_mutex_unlock(&m->lock);
    return -11;
  }
  if (pi_queued(key)) {  // a WAIT_REQUEUE_PI waiter is CMP_REQUEUE_PI's to move, a PI waiter UNLOCK_PI's, as Linux has it
    pthread_mutex_unlock(&fq[b].lock);
    pthread_mutex_unlock(&m->lock);
    return -EINVAL;
  }
  // the first nwake woken, the next nmove moved to the second futex (its bucket's: both locked, the lower first;
  // a moved waiter, told, takes its new bucket's lock to sleep under)
  unsigned b2 = fhash(dest.space, dest.addr);
  if (b2 != b && nmove) {
    if (b2 < b) { pthread_mutex_unlock(&fq[b].lock); pthread_mutex_lock(&fq[b2].lock); pthread_mutex_lock(&fq[b].lock); }
    else pthread_mutex_lock(&fq[b2].lock);
  }
  int woke = 0, moved = 0;
  for (fwaiter_t **pp = &fq[b].head, *w; (w = *pp);) {
    if (w->woken || w->key1 != key.space || w->key2 != key.addr) { pp = &w->next; continue; }
    if (woke < nwake) { woke += fwaiter_wake(w); pp = &w->next; continue; }
    if (moved >= nmove) break;
    moved++;
    w->key1 = dest.space; w->key2 = dest.addr;
    if (b2 != b) {
      *pp = w->next;
      w->next = fq[b2].head; fq[b2].head = w;
      __atomic_store_n(&w->b, b2, __ATOMIC_RELEASE);
      fwaiter_kick(w);
    } else pp = &w->next;
  }
  if (b2 != b && nmove) pthread_mutex_unlock(&fq[b2].lock);
  pthread_mutex_unlock(&fq[b].lock);
  pthread_mutex_unlock(&m->lock);
  return woke + moved;
}

// ---- priority inheritance futexes. The word holds its owner's tid, FUTEX_WAITERS while waiters may be
// queued (an unlock then comes here) and FUTEX_OWNER_DIED. No priority is lent: dockless runs no priorities,
// so what is Linux's here is the lock: who owns it, who gets it next, what an owner's death does.
// Waiters queue in arrival order on pi_head under pi_lock, apart from the buckets: a requeue moves one from
// a condition futex to a PI futex without changing which lock it sleeps under. pi_lock comes last: after an
// mm lock, a bucket lock or proc_lock, and none is taken while it is held.
#define F_WAITERS 0x80000000u
#define F_DIED 0x40000000u
#define F_TID 0x3fffffffu
enum { L_EAGAIN = 11, L_EDEADLK = 35, L_ENOSYS = 38, L_ETIMEDOUT = 110 };  // (Linux's numbers, not the host's)
enum { PI_COND = 1, PI_LOCK };  // on a condition futex (WAIT_REQUEUE_PI), waiting for a PI futex
enum { GOT_LOCK = 1, GOT_HEIR };  // why a waiter was woken; an error (ESRCH) for one to fail
typedef struct piw {
  uint64_t space, addr;    // the futex it waits on now (a key's)
  uint64_t space2, addr2;  // WAIT_REQUEUE_PI's PI futex, the one it may be moved to
  int state, tid, owner;   // owner: the PI futex's, for deadlock detection
  int got, heir;           // GOT_HEIR: the futex of heir, its owner gone, is this waiter's to take (pi_inherit)
  pthread_cond_t cond;
  struct piw *next;
  uint64_t pidns;         // ownership word TIDs are relative to the waiting task's PID namespace
} piw_t;
static pthread_mutex_t pi_lock = PTHREAD_MUTEX_INITIALIZER;
static piw_t *pi_head;

static int pi_on(const piw_t *w, uint64_t space, uint64_t addr) { return w->space == space && w->addr == addr; }
static int pi_waiting(const piw_t *w) { return w->state == PI_LOCK && (!w->got || w->got == GOT_HEIR); }
static void pi_add(piw_t *w) { piw_t **pp = &pi_head; while (*pp) pp = &(*pp)->next; *pp = w; }
static void pi_del(piw_t *w) { for (piw_t **pp = &pi_head; *pp; pp = &(*pp)->next) if (*pp == w) { *pp = w->next; break; } }
static piw_t *pi_first(fkey_t key, const piw_t *but) {  // its first waiter (none: NULL)
  for (piw_t *w = pi_head; w; w = w->next) if (w != but && pi_waiting(w) && pi_on(w, key.space, key.addr)) return w;
  return NULL;
}
static void pi_owner_set(fkey_t key, int owner) {
  for (piw_t *w = pi_head; w; w = w->next) if (pi_waiting(w) && pi_on(w, key.space, key.addr)) w->owner = owner;
}
// the owner waits for a PI futex whose owner waits ... for one tid owns: a deadlock (EDEADLK)
static int pi_deadlock(int owner, int tid, uint64_t ns) {
  for (int k = 0; owner && k < 4096; k++) {
    if (owner == tid) return 1;
    piw_t *w = pi_head;
    while (w && !(w->pidns == ns && w->tid == owner && pi_waiting(w) && !w->got)) w = w->next;
    if (!w) return 0;
    owner = w->owner;
  }
  return 0;
}
// a waiter queued here (a PI futex's, or WAIT_REQUEUE_PI's on its condition futex): FUTEX_WAKE and REQUEUE
// leave them be (EINVAL), as Linux does
static int pi_queued(fkey_t key) {
  int any = 0;
  pthread_mutex_lock(&pi_lock);
  for (piw_t *w = pi_head; w && !any; w = w->next) any = pi_on(w, key.space, key.addr) && (w->state == PI_COND ? !w->got : pi_waiting(w));
  pthread_mutex_unlock(&pi_lock);
  return any;
}
// a dead owner's futex to the first waiter (none yet made its heir), as Linux's exit_pi_state_list hands
// the rt_mutex on (pi_lock held)
static void pi_bequeath(fkey_t key, int owner, uint64_t ns) {
  for (piw_t *w = pi_head; w; w = w->next) if (w->pidns == ns && pi_waiting(w) && pi_on(w, key.space, key.addr) && w->got == GOT_HEIR) return;
  for (piw_t *w = pi_head; w; w = w->next)
    if (w->pidns == ns && pi_waiting(w) && pi_on(w, key.space, key.addr) && w->owner == owner) { w->got = GOT_HEIR; w->heir = owner; pthread_cond_signal(&w->cond); return; }
}
// the task with this tid lives and has not let its PI futexes go (futex_exit): Linux's owner lookup
static int pi_owner_live(int tid) {
  int live = 0;
  pthread_mutex_lock(&proc_lock);
  if (self) tid = guest_pid_global_locked(self->proc, tid);
  for (int i = 0; i < MAXPROC && tid && !live; i++)
    for (vtask_t *u = procs[i] ? procs[i]->tasks : NULL; u && !live; u = u->next) live = u->tid == tid && !__atomic_load_n(&u->pi_gone, __ATOMIC_ACQUIRE);
  pthread_mutex_unlock(&proc_lock);
  return live;
}
void futex_pi_kick(void) {  // every waiter looks again (a signal, a process ending)
  pthread_mutex_lock(&pi_lock);
  for (piw_t *w = pi_head; w; w = w->next) pthread_cond_signal(&w->cond);
  pthread_mutex_unlock(&pi_lock);
}

// pi_lock held: wait till w is woken, the deadline passes (ETIMEDOUT), a signal is to be handled or the
// process dies (-EINTR)
static int pi_sleep(piw_t *w, const struct timespec *dl) {
  int r = 0;
  while (!w->got && !(self && (self->dead || deliverable(self)))) {
    if (sleep_wait(&w->cond, &pi_lock, dl) == ETIMEDOUT) { r = -L_ETIMEDOUT; break; }
    if (vcpu_wanted(self)) {  // another task needs its vCPU
      pthread_mutex_unlock(&pi_lock); vcpu_yield(self); pthread_mutex_lock(&pi_lock);
    }
  }
  return w->got ? 0 : r ? r : -EINTR;
}
// w was made heir to its futex's gone owner: the futex taken with OWNER_DIED and FUTEX_WAITERS, robust or
// not, as Linux's fixup_pi_state_owner writes it for a pi_state whose owner is gone.
// One owned by another since (its owner's robust list let it go and a newcomer took it) is waited for on.
static void pi_inherit(mm_t *m, uint64_t va, int shared, piw_t *w) {
  fkey_t key;
  uint32_t *word;
  pthread_mutex_lock(&m->lock);
  int err = key_locked(m, va, shared, &key, &word, 1);
  pthread_mutex_lock(&pi_lock);
  if (w->got == GOT_HEIR) {
    w->got = err;
    uint32_t v = err ? 0 : __atomic_load_n(word, __ATOMIC_SEQ_CST);
    while (!err) {
      if ((v & F_TID) && (v & F_TID) != (uint32_t)w->heir) {  // (its unlock to come here, for the waiters)
        if (!(v & F_WAITERS) && !__atomic_compare_exchange_n(word, &v, v | F_WAITERS, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
        w->owner = (int)(v & F_TID);
        pi_owner_set(key, w->owner);
        break;
      }
      uint32_t nv = F_DIED | F_WAITERS | (uint32_t)w->tid;
      if (__atomic_compare_exchange_n(word, &v, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) { w->got = GOT_LOCK; pi_owner_set(key, w->tid); break; }
    }
  }
  pthread_mutex_unlock(&pi_lock);
  pthread_mutex_unlock(&m->lock);
}
// the owner of a futex no waiter was queued on was found gone after w queued: ESRCH for w and for those
// queued behind it on that owner, while the word still names it (an owner's death since hands it on)
static void pi_orphaned(mm_t *m, uint64_t va, int shared, int owner, uint64_t ns) {
  fkey_t key;
  uint32_t *word;
  pthread_mutex_lock(&m->lock);
  int err = key_locked(m, va, shared, &key, &word, 0);
  pthread_mutex_lock(&pi_lock);
  if (!err && (__atomic_load_n(word, __ATOMIC_SEQ_CST) & F_TID) == (uint32_t)owner)
    for (piw_t *w = pi_head; w; w = w->next)
      if (w->pidns == ns && pi_waiting(w) && !w->got && pi_on(w, key.space, key.addr) && w->owner == owner) { w->got = -ESRCH; pthread_cond_signal(&w->cond); }
  pthread_mutex_unlock(&pi_lock);
  pthread_mutex_unlock(&m->lock);
}
// a queued waiter's sleep, an heir's takeover included (pi_lock held); then out of the queue
static int pi_wait(piw_t *w, const struct timespec *dl, mm_t *m, uint64_t va2, int shared) {
  int r;
  for (;;) {
    r = pi_sleep(w, dl);
    if (w->got != GOT_HEIR) break;
    pthread_mutex_unlock(&pi_lock);
    pi_inherit(m, va2, shared, w);
    pthread_mutex_lock(&pi_lock);
  }
  pi_del(w);
  return r;
}

// LOCK_PI, LOCK_PI2 and TRYLOCK_PI (try): the futex taken (0), or waited for until its owner hands it on
static int64_t futex_lock_pi(vtask_t *t, uint64_t va, const int64_t *ts, int abs_rt, int shared, int try) {
  mm_t *m = t->mm;
  uint32_t tid = (uint32_t)guest_pid_local_locked(t->proc, t->tid);
  uint64_t ns = guest_pid_namespace(t->proc);
  struct timespec dl;
  if (ts) deadline(ts, abs_rt, &dl);
  for (;;) {
    fkey_t key;
    uint32_t *word;
    pthread_mutex_lock(&m->lock);
    int err = key_locked(m, va, shared, &key, &word, 1);
    if (err) { pthread_mutex_unlock(&m->lock); return err; }
    pthread_mutex_lock(&pi_lock);
    piw_t *first = pi_first(key, NULL);  // waiters queued, or a gone owner's heir not yet in: queue behind them
    uint32_t v = __atomic_load_n(word, __ATOMIC_SEQ_CST), owner = v & F_TID;
    int64_t r = 1;  // 1: wait, 2: the word changed under it, again
    if (first && first->pidns != ns) r = -ESRCH;
    else if (owner == tid) r = -L_EDEADLK;
    else if (!owner && !first) r = __atomic_compare_exchange_n(word, &v, (v & F_DIED) | tid, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) ? 0 : 2;
    else if (try) r = first || !owner ? -L_EAGAIN : 3;  // 3: its owner looked up first
    else if (pi_deadlock(owner ? (int)owner : first->owner, (int)tid, ns)) r = -L_EDEADLK;
    else if (!(v & F_WAITERS) && !__atomic_compare_exchange_n(word, &v, v | F_WAITERS, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) r = 2;
    if (r != 1) {
      pthread_mutex_unlock(&pi_lock);
      pthread_mutex_unlock(&m->lock);
      if (r == 2) continue;
      if (r == 3) {  // TRYLOCK_PI on a futex owned by a task that may be gone (ESRCH, the word still its)
        if (pi_owner_live((int)owner)) return -L_EAGAIN;
        pthread_mutex_lock(&m->lock);
        err = key_locked(m, va, shared, &key, &word, 0);
        int same = !err && __atomic_load_n(word, __ATOMIC_SEQ_CST) == v;
        pthread_mutex_unlock(&m->lock);
        if (err) return err;
        if (same) return -ESRCH;
        continue;
      }
      return r;
    }
    piw_t w = {key.space, key.addr, 0, 0, PI_LOCK, (int)tid, owner ? (int)owner : first->owner, 0, 0, PTHREAD_COND_INITIALIZER, NULL, ns};
    pi_add(&w);
    sobj_get(key.obj);
    pthread_mutex_unlock(&pi_lock);
    pthread_mutex_unlock(&m->lock);
    if (!first && !pi_owner_live((int)owner)) pi_orphaned(m, va, shared, (int)owner, ns);
    park_keep(self);
    pthread_mutex_lock(&pi_lock);
    r = pi_wait(&w, ts ? &dl : NULL, m, va, shared);
    pthread_mutex_unlock(&pi_lock);
    pthread_cond_destroy(&w.cond);
    sobj_put(key.obj);
    unpark(self);
    // (EINTR: run again after the handler whatever SA_RESTART says, Linux's ERESTARTNOINTR; vm/syscall.c)
    return w.got == GOT_LOCK ? 0 : w.got < 0 ? w.got : r;
  }
}

// UNLOCK_PI: to the first waiter, the word its tid with FUTEX_WAITERS (Linux's wake_futex_pi); none, 0
static int64_t futex_unlock_pi(vtask_t *t, uint64_t va, int shared) {
  mm_t *m = t->mm;
  uint32_t tid = (uint32_t)guest_pid_local_locked(t->proc, t->tid);
  uint64_t ns = guest_pid_namespace(t->proc);
  fkey_t key;
  uint32_t *word;
  pthread_mutex_lock(&m->lock);
  int64_t r = key_locked(m, va, shared, &key, &word, 1);
  if (r) { pthread_mutex_unlock(&m->lock); return r; }
  pthread_mutex_lock(&pi_lock);
  uint32_t v = __atomic_load_n(word, __ATOMIC_SEQ_CST);
  for (;;) {
    if ((v & F_TID) != tid) { r = -EPERM; break; }
    piw_t *w = pi_first(key, NULL);
    if (w && w->pidns != ns) { r = -ESRCH; break; }
    if (w && w->got) w = NULL;  // (an heir: its owner was another, gone)
    if (!__atomic_compare_exchange_n(word, &v, w ? F_WAITERS | (uint32_t)w->tid : 0, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) continue;
    if (w) { w->got = GOT_LOCK; pi_owner_set(key, w->tid); pthread_cond_signal(&w->cond); }
    break;
  }
  pthread_mutex_unlock(&pi_lock);
  pthread_mutex_unlock(&m->lock);
  return r;
}

// WAIT_REQUEUE_PI: wait on a condition futex until CMP_REQUEUE_PI hands over the PI futex at va2 (0) or moves
// this waiter there to wait for it
static int64_t futex_wait_requeue_pi(vtask_t *t, uint64_t va, uint32_t val, const int64_t *ts, int abs_rt, uint64_t va2, int shared) {
  mm_t *m = t->mm;
  fkey_t key, key2;
  uint32_t *word;
  struct timespec dl;
  if (ts) deadline(ts, abs_rt, &dl);
  pthread_mutex_lock(&m->lock);
  int err = key_locked(m, va, shared, &key, &word, 0);
  if (!err) err = key_locked(m, va2, shared, &key2, NULL, 0);
  if (!err && key.space == key2.space && key.addr == key2.addr) err = -EINVAL;
  if (err) { pthread_mutex_unlock(&m->lock); return err; }
  pthread_mutex_lock(&pi_lock);  // (a CMP_REQUEUE_PI compares under it)
  if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != val) {
    pthread_mutex_unlock(&pi_lock);
    pthread_mutex_unlock(&m->lock);
    return -L_EAGAIN;
  }
  piw_t w = {key.space, key.addr, key2.space, key2.addr, PI_COND, guest_pid_local_locked(t->proc, t->tid), 0, 0, 0, PTHREAD_COND_INITIALIZER, NULL, guest_pid_namespace(t->proc)};
  pi_add(&w);
  sobj_get(key.obj);
  sobj_get(key2.obj);
  pthread_mutex_unlock(&pi_lock);
  pthread_mutex_unlock(&m->lock);
  park_keep(self);
  pthread_mutex_lock(&pi_lock);
  int r = pi_wait(&w, ts ? &dl : NULL, m, va2, shared);
  pthread_mutex_unlock(&pi_lock);
  pthread_cond_destroy(&w.cond);
  sobj_put(key.obj);
  sobj_put(key2.obj);
  unpark(self);
  if (w.got == GOT_LOCK) return 0;
  if (w.got < 0) return w.got;
  // a signal before the move: run again (ERESTARTNOINTR); after it, EAGAIN as Linux returns it
  return r == -L_ETIMEDOUT ? r : w.state == PI_LOCK ? -L_EAGAIN : -EINTR;
}

// CMP_REQUEUE_PI: the first WAIT_REQUEUE_PI waiter given the PI futex if it is free, then up to nmove
// more (and the first, if it could not have it) moved to wait for it. Returns those woken and moved.
static int64_t futex_cmp_requeue_pi(vtask_t *t, uint64_t va, int nwake, int nmove, uint64_t va2, uint32_t val, int shared) {
  if (nwake != 1 || nmove < 0) return -EINVAL;
  mm_t *m = t->mm;
  uint64_t ns = guest_pid_namespace(t->proc);
  fkey_t key, key2;
  uint32_t *word, *word2;
  pthread_mutex_lock(&m->lock);
  int64_t r = key_locked(m, va, shared, &key, &word, 0);
  if (!r) r = key_locked(m, va2, shared, &key2, &word2, 1);
  if (!r && key.space == key2.space && key.addr == key2.addr) r = -EINVAL;
  if (r) { pthread_mutex_unlock(&m->lock); return r; }
  pthread_mutex_lock(&pi_lock);
  if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != val) r = -L_EAGAIN;
  piw_t *top = NULL;
  int n = 0;
  for (piw_t *w = pi_head; !r && w; w = w->next) {
    if (w->state != PI_COND || w->got || !pi_on(w, key.space, key.addr)) continue;
    if (w->pidns != ns || w->space2 != key2.space || w->addr2 != key2.addr) r = -EINVAL;  // waiting to be moved elsewhere
    if (!top) top = w;
    n++;
  }
  int check = 0;
  if (!r && top && pi_first(key2, NULL) && pi_first(key2, NULL)->pidns != ns) r = -ESRCH;
  if (!r && top) {
    piw_t *first = pi_first(key2, NULL);
    uint32_t v = __atomic_load_n(word2, __ATOMIC_SEQ_CST);
    for (;;) {  // the first waiter takes it if it is free (Linux's futex_proxy_trylock_atomic)
      if ((v & F_TID) == (uint32_t)top->tid) { r = -L_EDEADLK; break; }
      if ((v & F_TID) || first) break;
      uint32_t nv = (v & F_DIED) | (uint32_t)top->tid | (n > 1 && nmove ? F_WAITERS : 0);
      if (__atomic_compare_exchange_n(word2, &v, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        top->got = GOT_LOCK; top->state = PI_LOCK; top->space = key2.space; top->addr = key2.addr;
        pthread_cond_signal(&top->cond);
        v = nv; r = 1;
        break;
      }
    }
    if (r >= 0) {
      int owner = v & F_TID ? (int)(v & F_TID) : first ? first->owner : 0, moved = 0;
      int64_t limit = (int64_t)nmove + (r ? 0 : 1);  // (INT_MAX, a broadcast's, not wrapped)
      for (piw_t *w = pi_head; w && moved < limit; w = w->next) {
        if (w->state != PI_COND || w->got || !pi_on(w, key.space, key.addr)) continue;
        w->state = PI_LOCK; w->space = key2.space; w->addr = key2.addr; w->owner = owner;
        moved++;
      }
      while (moved && !(v & F_WAITERS) && !__atomic_compare_exchange_n(word2, &v, v | F_WAITERS, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {}
      if (moved && !first && !r && owner) check = owner;
      r += moved;
    }
  }
  pthread_mutex_unlock(&pi_lock);
  pthread_mutex_unlock(&m->lock);
  // moved to a futex whose owner is gone: it goes to the first of them as if the owner had died now (Linux
  // would fail the requeue with ESRCH; the waiters are moved already here)
  if (check && !pi_owner_live(check)) { pthread_mutex_lock(&pi_lock); pi_bequeath(key2, check, ns); pthread_mutex_unlock(&pi_lock); }
  return r;
}

// ---- robust lists (set_robust_list): what a thread holds when it ends, or execs, marked OWNER_DIED
// (Linux's exit_robust_list and handle_futex_death); a PI futex's waiters then get it (futex_exit)
static void robust_death(vtask_t *t, uint64_t va, int pi, int pending) {
  mm_t *m = t->mm;
  uint32_t local_tid = (uint32_t)guest_pid_local_locked(t->proc, t->tid);
  fkey_t key;
  uint32_t *word;
  pthread_mutex_lock(&m->lock);
  if (key_locked(m, va, 1, &key, &word, 1)) { pthread_mutex_unlock(&m->lock); return; }
  uint32_t v = __atomic_load_n(word, __ATOMIC_SEQ_CST);
  int wake = pending && !pi && !v;  // (a lock half taken: a waiter may have to look again)
  while (!wake && (v & F_TID) == local_tid)
    if (__atomic_compare_exchange_n(word, &v, (v & F_WAITERS) | F_DIED, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) { wake = !pi && (v & F_WAITERS); break; }
  pthread_mutex_unlock(&m->lock);
  if (wake) { futex_wake(m, va, 1, 1, ~0u); futex_wake(m, va, 1, 0, ~0u); }  // (a robust futex's sharing not known)
}
static void robust_walk(vtask_t *t) {
  mm_t *m = t->mm;
  uint64_t head = t->robust, list, off, pend;
  int c = t->robust_compat;  // (an i386 program's: 32-bit pointers and offset)
  uint64_t mask = c ? 0xffffffffull : ~0ull;
  if (c) {
    uint32_t h[3];
    if (user_read(m, head, h, sizeof h)) return;
    list = h[0]; off = (uint64_t)(int64_t)(int32_t)h[1]; pend = h[2];
  } else {
    uint64_t h[3];
    if (user_read(m, head, h, sizeof h)) return;
    list = h[0]; off = h[1]; pend = h[2];
  }
  int pend_pi = pend & 1;
  pend &= ~1ull;
  for (int k = 0; (list & ~1ull) != head && k < 2048; k++) {  // ROBUST_LIST_LIMIT
    uint64_t entry = list & ~1ull, next = 0;
    int rc = user_read(m, entry, &next, c ? 4 : 8);
    if (entry != pend) robust_death(t, (entry + off) & mask, list & 1, 0);
    if (rc) return;
    list = next;
  }
  if (pend) robust_death(t, (pend + off) & mask, pend_pi, 1);
}
// a thread ending, or execing: its robust list walked, then the PI futexes it owns that have waiters handed
// to the first of each, and none waits for it from now on (pi_owner_live)
void futex_exit(vtask_t *t) {
  if (t->robust) robust_walk(t);
  t->robust = 0;
  pthread_mutex_lock(&pi_lock);
  __atomic_store_n(&t->pi_gone, 1, __ATOMIC_RELEASE);
  int local_tid = guest_pid_local_locked(t->proc, t->tid);
  uint64_t ns = guest_pid_namespace(t->proc);
  for (piw_t *w = pi_head; w; w = w->next)
    if (w->pidns == ns && pi_waiting(w) && !w->got && w->owner == local_tid) pi_bequeath((fkey_t){w->space, w->addr, NULL}, local_tid, ns);
  pthread_mutex_unlock(&pi_lock);
}
int64_t robust_set(vtask_t *t, uint64_t head, uint64_t len) {
  int c = t->mm->x86 == X86_32;
  if (len != (c ? 12u : 24u)) return -EINVAL;
  t->robust = head;
  t->robust_compat = c;
  return 0;
}
int64_t robust_get(vtask_t *t, int tid, uint64_t head_out, uint64_t len_out) {
  uint64_t head = t->robust, len = t->mm->x86 == X86_32 ? 12 : 24;
  if (tid && tid != t->tid) {  // (another's: Linux asks for ptrace access; a container's tasks may look)
    int found = 0;
    pthread_mutex_lock(&proc_lock);
    int may = 0;
    for (int i = 0; i < MAXPROC && !found; i++)
      for (vtask_t *u = procs[i] ? procs[i]->tasks : NULL; u && !found; u = u->next)
        if (u->tid == tid && !u->dead) {
          found = 1; head = u->robust;
          // ptrace's read access (Linux's PTRACE_MODE_READ_REALCREDS): the caller's real ids every id of the
          // target's, or CAP_SYS_PTRACE
          const struct dkl_ids *a = &t->ids, *b = &u->ids;
          may = dkl_cap(&t->caps, 19) || (a->r_uid == b->r_uid && a->r_uid == b->e_uid && a->r_uid == b->s_uid &&
                                          a->r_gid == b->r_gid && a->r_gid == b->e_gid && a->r_gid == b->s_gid);
        }
    pthread_mutex_unlock(&proc_lock);
    if (!found) return -ESRCH;
    if (!may) return -EPERM;
  }
  int w = t->mm->x86 == X86_32 ? 4 : 8;
  if (user_write(t->mm, head_out, &head, w) || user_write(t->mm, len_out, &len, w)) return -EFAULT;
  return 0;
}

// futex_waitv: up to 128 futexes (struct futex_waitv: the value, the address, FUTEX2 flags, reserved), woken by
// any; the index of the one woken (the lowest of those woken), EAGAIN where a value differs when queued,
// ETIMEDOUT at the absolute deadline on clock (CLOCK_MONOTONIC, CLOCK_REALTIME). Only 32-bit futexes (FUTEX2_SIZE_U32),
// as Linux takes
int64_t do_futex_waitv(vtask_t *t, uint64_t va, unsigned nr, unsigned flags, uint64_t tsva, int clock) {
  mm_t *m = t->mm;
  if (flags) return -EINVAL;
  if (!nr || nr > 128 || !va) return -EINVAL;
  int64_t ts[2];
  if (tsva) {
    if (clock != 0 && clock != 1) return -EINVAL;
    if (user_read(m, tsva, ts, sizeof ts)) return -EFAULT;
    if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) return -EINVAL;
  }
  struct { uint64_t val, uaddr; uint32_t flags, reserved; } v[128];
  if (user_read(m, va, v, nr * sizeof *v)) return -EFAULT;
  for (unsigned i = 0; i < nr; i++)
    if ((v[i].flags & ~(3u | 128u)) || (v[i].flags & 3) != 2 || v[i].reserved || (v[i].val >> 32)) return -EINVAL;
  struct fgroup g = {0, PTHREAD_COND_INITIALIZER};
  fwaiter_t *w = calloc(nr, sizeof *w);
  void **objs = calloc(nr, sizeof *objs);
  if (!w || !objs) { free(w); free(objs); return -ENOMEM; }
  int64_t r = 0;
  unsigned queued = 0;
  for (; queued < nr; queued++) {
    fkey_t key;
    uint32_t *word;
    pthread_mutex_lock(&m->lock);
    r = key_locked(m, v[queued].uaddr, !(v[queued].flags & 128), &key, &word, 0);
    if (r) { pthread_mutex_unlock(&m->lock); break; }
    unsigned b = fhash(key.space, key.addr);
    pthread_mutex_lock(&fq[b].lock);
    if (__atomic_load_n(word, __ATOMIC_SEQ_CST) != (uint32_t)v[queued].val) r = -11;
    else {
      sobj_get(key.obj);
      objs[queued] = key.obj;
      w[queued] = (fwaiter_t){key.space, key.addr, ~0u, 0, PTHREAD_COND_INITIALIZER, fq[b].head, b, &g};
      fq[b].head = &w[queued];
    }
    pthread_mutex_unlock(&fq[b].lock);
    pthread_mutex_unlock(&m->lock);
    if (r) break;
  }
  int parked = !r;
  if (parked) {
    park_keep(self);
    struct timespec dl;
    if (tsva) deadline(ts, clock == 0 ? 1 : 2, &dl);
    pthread_mutex_lock(&fgroup_mu);
    while (!g.woken && !(self->dead || deliverable(self))) {
      if (sleep_wait(&g.cond, &fgroup_mu, tsva ? &dl : NULL) == ETIMEDOUT) { r = -110; break; }
      if (vcpu_wanted(self)) { pthread_mutex_unlock(&fgroup_mu); vcpu_yield(self); pthread_mutex_lock(&fgroup_mu); }
    }
    pthread_mutex_unlock(&fgroup_mu);
  }
  for (unsigned i = 0; i < queued; i++) {
    if (!w[i].g) continue;  // (not queued: its value differed)
    unsigned b = fwaiter_lock(&w[i]);
    fwaiter_unlink(&w[i]);
    pthread_mutex_unlock(&fq[b].lock);
    sobj_put(objs[i]);
  }
  int64_t idx = -1;
  pthread_mutex_lock(&fgroup_mu);
  for (unsigned i = 0; i < queued && idx < 0; i++) if (w[i].woken) idx = i;
  pthread_mutex_unlock(&fgroup_mu);
  if (idx >= 0) r = idx;
  else if (!r && !self->dead && deliverable(self)) r = -4;
  if (parked) unpark(self);
  free(w); free(objs);
  pthread_cond_destroy(&g.cond);
  return r;
}

int64_t do_futex(vtask_t *t, uint64_t *a) {
  int op = (int)a[1] & 127, shared = !((int)a[1] & 128), rt = ((int)a[1] & 256) != 0;
  int64_t ts[2], *pts = NULL;
  switch (op) {
    case 0: case 9:  // WAIT, WAIT_BITSET
      if (a[3]) { if (user_read(t->mm, a[3], ts, 16)) return -EFAULT; pts = ts; }  // (a skew area's too: page tables)
      return futex_wait(t->mm, a[0], (uint32_t)a[2], pts, op == 9 ? (rt ? 1 : 2) : 0, shared, op == 9 ? (uint32_t)a[5] : ~0u);
    case 1: case 10: return futex_wake(t->mm, a[0], (int)a[2], shared, op == 10 ? (uint32_t)a[5] : ~0u);
    case 3: case 4: return futex_requeue(t->mm, a[0], (int)a[2], (int)a[3], a[4], shared, op == 4, (uint32_t)a[5]);
    case 6: case 13: case 11: {  // LOCK_PI (an absolute CLOCK_REALTIME time), LOCK_PI2, WAIT_REQUEUE_PI
      if (op == 6 && rt) return -L_ENOSYS;
      if (a[3]) {
        if (user_read(t->mm, a[3], ts, 16)) return -EFAULT;
        if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) return -EINVAL;
        pts = ts;
      }
      int abs_rt = op == 6 || rt ? 1 : 2;
      if (op == 11) return futex_wait_requeue_pi(t, a[0], (uint32_t)a[2], pts, abs_rt, a[4], shared);
      return futex_lock_pi(t, a[0], pts, abs_rt, shared, 0);
    }
    case 7: case 8: case 12:
      if (rt) return -L_ENOSYS;
      if (op == 7) return futex_unlock_pi(t, a[0], shared);
      if (op == 8) return futex_lock_pi(t, a[0], NULL, 0, shared, 1);
      return futex_cmp_requeue_pi(t, a[0], (int)a[2], (int)a[3], a[4], (uint32_t)a[5], shared);
    case 5: {  // WAKE_OP
      uint32_t enc = (uint32_t)a[5];
      fkey_t key, second;
      uint32_t *p2;
      pthread_mutex_lock(&t->mm->lock);
      int err = key_locked(t->mm, a[0], shared, &key, NULL, 0);
      if (!err) err = key_locked(t->mm, a[4], shared, &second, &p2, 1);
      if (err) { pthread_mutex_unlock(&t->mm->lock); return err; }
      int opn = (enc >> 28) & 15, cmp = (enc >> 24) & 15;  // (8 in op: FUTEX_OP_OPARG_SHIFT)
      int32_t oparg = (int32_t)(enc << 8) >> 20, cmparg = (int32_t)(enc << 20) >> 20;  // 12 bits each, signed as Linux takes them
      if (opn & 8) oparg = (int32_t)(1u << (oparg & 31));
      uint32_t old = __atomic_load_n(p2, __ATOMIC_SEQ_CST), nv;
      do {
        switch (opn & 7) { case 0: nv = oparg; break; case 1: nv = old + oparg; break; case 2: nv = old | oparg; break; case 3: nv = old & ~oparg; break; default: nv = old ^ oparg; }
      } while (!__atomic_compare_exchange_n(p2, &old, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
      int64_t n = wake_key(key, (int)a[2], ~0u);
      int hit = cmp == 0 ? (int)old == cmparg : cmp == 1 ? (int)old != cmparg : cmp == 2 ? (int)old < (int)cmparg : cmp == 3 ? (int)old <= (int)cmparg : cmp == 4 ? (int)old > (int)cmparg : (int)old >= (int)cmparg;
      int64_t n2 = n >= 0 && hit ? wake_key(second, (int)a[3], ~0u) : 0;  // (EINVAL from either: a PI futex's)
      n = n < 0 ? n : n2 < 0 ? n2 : n + n2;
      pthread_mutex_unlock(&t->mm->lock);
      return n;
    }
  }
  return -38;
}


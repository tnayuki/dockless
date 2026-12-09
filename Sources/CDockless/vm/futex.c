// Futexes: wait queues keyed by (address space, address) for private ones, by frame for shared.
#include "vm.h"

static unsigned fhash(uint64_t a, uint64_t b);
static void futex_key(mm_t *m, uint64_t va, int shared, uint64_t *k1, uint64_t *k2);
static int64_t futex_wait(mm_t *m, uint64_t va, uint32_t val, const int64_t *ts, int abs_rt, int shared, uint32_t bits);
static int64_t futex_requeue(mm_t *m, uint64_t va, int nwake, int nmove, uint64_t va2, int shared, int cmp, uint32_t val);

struct fq_entry fq[FBUCKETS];
void futex_init(void) { for (int k = 0; k < FBUCKETS; k++) pthread_mutex_init(&fq[k].lock, NULL); }
static unsigned fhash(uint64_t a, uint64_t b) { return (unsigned)((a ^ (b >> 2) ^ (b >> 14)) % FBUCKETS); }

// A shared futex is its page's in a MAP_SHARED mapping, which every process mapping it has; in a
// private one, as on Linux, the address space's at that address: its page changes when a write
// copies it (a layer's page, a chunk shared after fork), and a waiter keyed by the old one would
// never be woken. Tagged (the low bit of the address space's, as Linux's FUT_OFF_MMSHARED), it stays
// apart from a private futex at the same address: a wake of one kind never takes a waiter of the other.
static void futex_key(mm_t *m, uint64_t va, int shared, uint64_t *k1, uint64_t *k2) {
  if (shared) {
    pthread_mutex_lock(&m->lock);
    vma_t *v = vma_find(m, va);
    uint64_t *e = v && (v->flags & MAP_SHARED) ? pte_walk(m, m->root, va, 0) : NULL;
    uint64_t pa = e && has_frame(*e) ? (*e & PTE_ADDR) : 0;
    pthread_mutex_unlock(&m->lock);
    if (pa) { *k1 = 0; *k2 = pa + (va & (PG - 1)); return; }
  }
  *k1 = (uint64_t)m | (shared != 0); *k2 = va;
}

static int64_t futex_wait(mm_t *m, uint64_t va, uint32_t val, const int64_t *ts, int abs_rt, int shared, uint32_t bits) {
  if (va & 3) return -EINVAL;
  if (fault_in(m, va, 0)) return -EFAULT;
  uint64_t k1, k2;
  futex_key(m, va, shared, &k1, &k2);
  unsigned b = fhash(k1, k2);
  pthread_mutex_lock(&fq[b].lock);
  if (__atomic_load_n((uint32_t *)WA(m, va), __ATOMIC_SEQ_CST) != val) { pthread_mutex_unlock(&fq[b].lock); return -11; }
  fwaiter_t w = {k1, k2, bits, 0, PTHREAD_COND_INITIALIZER, fq[b].head};
  fq[b].head = &w;
  int64_t r = 0;
  pthread_mutex_unlock(&fq[b].lock);
  park_keep(self);
  pthread_mutex_lock(&fq[b].lock);
  struct timespec dl;
  if (ts) {
    if (abs_rt == 2) {  // an absolute CLOCK_MONOTONIC time: as a realtime deadline
      struct timespec mn, rt; clock_gettime(CLOCK_MONOTONIC, &mn); clock_gettime(CLOCK_REALTIME, &rt);
      int64_t left = (ts[0] - mn.tv_sec) * 1000000000ll + (ts[1] - mn.tv_nsec);
      if (left < 0) left = 0;
      int64_t d = rt.tv_nsec + left;
      dl.tv_sec = rt.tv_sec + d / 1000000000; dl.tv_nsec = d % 1000000000;
    } else if (abs_rt) { dl.tv_sec = ts[0]; dl.tv_nsec = ts[1]; }
    else { clock_gettime(CLOCK_REALTIME, &dl); dl.tv_sec += ts[0]; dl.tv_nsec += ts[1]; if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; } }
  }
  while (!w.woken && !(self && (self->dead || deliverable(self)))) {
    if (ts) { if (pthread_cond_timedwait(&w.cond, &fq[b].lock, &dl) == ETIMEDOUT) { r = -110; break; } }
    else pthread_cond_wait(&w.cond, &fq[b].lock);
    if (self && self->has_vcpu && __atomic_load_n(&vcpu_demand, __ATOMIC_ACQUIRE)) {  // another task needs it
      pthread_mutex_unlock(&fq[b].lock); vcpu_yield(self); pthread_mutex_lock(&fq[b].lock);
    }
  }
  for (fwaiter_t **pp = &fq[b].head; *pp; pp = &(*pp)->next) if (*pp == &w) { *pp = w.next; break; }
  pthread_mutex_unlock(&fq[b].lock);
  if (w.woken) r = 0;
  else if (self && !self->dead && deliverable(self) && r == 0) r = -4;
  unpark(self);
  return r;
}

int64_t futex_wake(mm_t *m, uint64_t va, int n, int shared, uint32_t bits) {
  uint64_t k1, k2;
  futex_key(m, va, shared, &k1, &k2);
  unsigned b = fhash(k1, k2);
  int woke = 0;
  if (n < 1) n = 1;  // Linux counts after waking: 0 or less wakes one
  pthread_mutex_lock(&fq[b].lock);
  for (fwaiter_t *w = fq[b].head; w && woke < n; w = w->next)
    if (!w->woken && w->key1 == k1 && w->key2 == k2 && (w->bits & bits)) { w->woken = 1; pthread_cond_signal(&w->cond); woke++; }
  pthread_mutex_unlock(&fq[b].lock);
  return woke;
}

static int64_t futex_requeue(mm_t *m, uint64_t va, int nwake, int nmove, uint64_t va2, int shared, int cmp, uint32_t val) {
  uint64_t k1, k2, j1, j2;
  if (fault_in(m, va, 0)) return -EFAULT;
  futex_key(m, va, shared, &k1, &k2);
  futex_key(m, va2, shared, &j1, &j2);
  unsigned b = fhash(k1, k2), b2 = fhash(j1, j2);
  pthread_mutex_lock(&fq[b].lock);
  if (cmp && __atomic_load_n((uint32_t *)WA(m, va), __ATOMIC_SEQ_CST) != val) { pthread_mutex_unlock(&fq[b].lock); return -11; }
  int woke = 0, moved = 0;
  for (fwaiter_t *w = fq[b].head; w; w = w->next) {
    if (w->woken || w->key1 != k1 || w->key2 != k2) continue;
    if (woke < nwake) { w->woken = 1; pthread_cond_signal(&w->cond); woke++; }
    else if (moved < nmove) { w->woken = 1; pthread_cond_signal(&w->cond); moved++; }  // woken instead of moved: they retry
  }
  pthread_mutex_unlock(&fq[b].lock);
  (void)b2;
  return woke + moved;
}

int64_t do_futex(vtask_t *t, uint64_t *a) {
  int op = (int)a[1] & 127, shared = !((int)a[1] & 128), rt = ((int)a[1] & 256) != 0;
  int64_t ts[2], *pts = NULL;
  switch (op) {
    case 0: case 9:  // WAIT, WAIT_BITSET
      if (a[3]) { memcpy(ts, (void *)gx(a[3]), 16); pts = ts; }
      return futex_wait(t->mm, a[0], (uint32_t)a[2], pts, op == 9 ? (rt ? 1 : 2) : 0, shared, op == 9 ? (uint32_t)a[5] : ~0u);
    case 1: case 10: return futex_wake(t->mm, a[0], (int)a[2], shared, op == 10 ? (uint32_t)a[5] : ~0u);
    case 3: case 4: return futex_requeue(t->mm, a[0], (int)a[2], (int)a[3], a[4], shared, op == 4, (uint32_t)a[5]);
    case 5: {  // WAKE_OP
      uint32_t enc = (uint32_t)a[5], *p2 = (uint32_t *)gx(a[4]);
      if (fault_in(t->mm, a[4], 1)) return -EFAULT;
      int opn = (enc >> 28) & 15, cmp = (enc >> 24) & 15;  // (8 in op: FUTEX_OP_OPARG_SHIFT)
      int32_t oparg = (int32_t)(enc << 8) >> 20, cmparg = (int32_t)(enc << 20) >> 20;  // 12 bits each, signed as Linux takes them
      if (opn & 8) oparg = (int32_t)(1u << (oparg & 31));
      uint32_t old = __atomic_load_n(p2, __ATOMIC_SEQ_CST), nv;
      do {
        switch (opn & 7) { case 0: nv = oparg; break; case 1: nv = old + oparg; break; case 2: nv = old | oparg; break; case 3: nv = old & ~oparg; break; default: nv = old ^ oparg; }
      } while (!__atomic_compare_exchange_n(p2, &old, nv, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
      int64_t n = futex_wake(t->mm, a[0], (int)a[2], shared, ~0u);
      int hit = cmp == 0 ? (int)old == cmparg : cmp == 1 ? (int)old != cmparg : cmp == 2 ? (int)old < (int)cmparg : cmp == 3 ? (int)old <= (int)cmparg : cmp == 4 ? (int)old > (int)cmparg : (int)old >= (int)cmparg;
      if (hit) n += futex_wake(t->mm, a[4], (int)a[3], shared, ~0u);
      return n;
    }
  }
  return -38;
}


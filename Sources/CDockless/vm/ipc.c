// SysV message queues and semaphore sets, the container's own: tables in the engine, as Linux keeps them (no
// host IPC: the engine's sandbox allows none, and every guest process is a thread of this one process anyway).
// An id is its slot plus a sequence number times 32768, as Linux's, so an id of a removed object stays invalid.
// Permissions are Linux's ipcperms (owner, group, other; CAP_IPC_OWNER past them), IPC_SET and IPC_RMID the
// owner's or creator's (CAP_SYS_ADMIN past that). A wait (msgsnd on a full queue, msgrcv, semop) sleeps on a
// condition variable of its own that a change to its object, a signal (wake_waiters) and a dying process wake,
// as futex waits do: EIDRM when the object is removed, EINTR for a signal (never restarted, as Linux's),
// EAGAIN when semtimedop's timeout passes. SEM_UNDO's adjustments are the process's, applied when it ends.
#include <sys/socket.h>
#include "vm.h"

#define IPC_MNI 32000      // queues and sets at most (Linux's MSGMNI and SEMMNI)
#define SEQ_MUL 32768      // an id's slot part (Linux's IPCMNI)
#define MSGMAX 8192        // a message's bytes at most
#define MSGMNB 16384       // a queue's bytes at most, by default
#define SEMMSL 32000       // semaphores in a set at most
#define SEMOPM 500         // operations in a semop at most
#define SEMVMX 32767       // a semaphore's value at most
#define L_EAGAIN 11  // (errnos Linux's where a Mac's differ)
#define L_EIDRM 43
#define L_ENOMSG 42
#define L_ERANGE 34
#define L_E2BIG 7
#define L_EFBIG 27


typedef struct ipcmsg { struct ipcmsg *next; int64_t type; size_t len; char data[]; } msg_t;
typedef struct {
  struct iperm perm;
  uint64_t ns;
  msg_t *head, *tail;
  uint64_t bytes, num, qbytes;
  int lspid, lrpid;
  int64_t stime, rtime, ctime;
} msq_t;

typedef struct { int16_t val; int pid; } sem_t_;
typedef struct {
  struct iperm perm;
  uint64_t ns;
  int nsems;
  int64_t otime, ctime;
  sem_t_ *sems;
} semset_t;

// a sleeping caller: what it waits on (a queue or a set, by table and slot), and for a set the semaphore and
// kind (decrease or zero) of the operation that held it (GETNCNT, GETZCNT)
typedef struct waiter { struct waiter *next; pthread_cond_t cond; int table, slot, semnum, zero; } waiter_t;

// SEM_UNDO's adjustments of one process to one set
typedef struct undo { struct undo *next; proc_t *p; int slot; uint16_t seq; int nsems; int16_t adj[]; } undo_t;

static pthread_mutex_t ipc_lock = PTHREAD_MUTEX_INITIALIZER;
static msq_t *msqs[IPC_MNI];
static semset_t *sets[IPC_MNI];
static struct ipc_cycle msq_cyc = {-1, 0}, set_cyc = {-1, 0};
static waiter_t *waiters;
static undo_t *undos;
enum { T_MSG, T_SEM };
static void mq_exit(proc_t *p);

int ipc_cap(int c) { return !dkl_caps_cur || dkl_cap(dkl_caps_cur, c); }
uint32_t ipc_euid(void) { return dkl_ids_cur ? dkl_ids_cur->e_uid : 0; }
uint32_t ipc_egid(void) { return dkl_ids_cur ? dkl_ids_cur->e_gid : 0; }
static int ipc_in_group(uint32_t g) {
  if (!dkl_ids_cur) return 1;
  if (dkl_ids_cur->e_gid == g) return 1;
  for (uint32_t k = 0; k < dkl_ids_cur->ngroups && k < (uint32_t)DKL_NGROUPS; k++) if (dkl_ids_cur->groups[k] == g) return 1;
  return 0;
}
static int ipc_pid(void) { return self ? self->proc->pid : 0; }
static int ipc_x86(void) { return self && self->mm && self->mm->x86; }  // (an x86-64 program's structures where they differ)

// Linux's ipcperms: flag's rwx bits (any of its three triples) against what the caller is granted
int ipc_perms(const struct iperm *p, int flag) {
  int want = (flag >> 6 | flag >> 3 | flag) & 7, granted = (int)p->mode;
  uint32_t eu = ipc_euid();
  if (eu == p->cuid || eu == p->uid) granted >>= 6;
  else if (ipc_in_group(p->cgid) || ipc_in_group(p->gid)) granted >>= 3;
  return (want & ~granted & 7) && !ipc_cap(15) ? -EACCES : 0;  // CAP_IPC_OWNER
}
int ipc_owner(const struct iperm *p) {
  uint32_t eu = ipc_euid();
  return eu == p->uid || eu == p->cuid || ipc_cap(21) ? 0 : -EPERM;  // CAP_SYS_ADMIN
}
void ipc_perm_new(struct iperm *p, int key, int flg, uint16_t seq) {
  p->key = key; p->uid = p->cuid = ipc_euid(); p->gid = p->cgid = ipc_egid(); p->mode = (uint32_t)flg & 0777; p->seq = seq;
}
// struct ipc64_perm, the 64-bit one (arm64 and x86-64 alike): 48 bytes
void ipc_perm_out(uint8_t *d, const struct iperm *p) {
  *(int32_t *)d = p->key;
  *(uint32_t *)(d + 4) = p->uid; *(uint32_t *)(d + 8) = p->gid; *(uint32_t *)(d + 12) = p->cuid; *(uint32_t *)(d + 16) = p->cgid;
  *(uint32_t *)(d + 20) = p->mode; *(uint16_t *)(d + 24) = p->seq;
}
static int id_of(int slot, uint16_t seq) { return slot + SEQ_MUL * (int)seq; }
// A new object's slot and sequence number, as Linux's ipc_idr_alloc gives them: the next free slot after the last
// one given, round the table (idr_alloc_cyclic); the sequence, one for the whole table, moves on when that wraps
// (so the first ids are 0, 1, 2..., MSG_STAT_ANY's and its kin's indexes too). -1: none free
int ipc_cycle_slot(struct ipc_cycle *c, int n, int (*busy)(int)) {
  for (int k = 1; k <= n; k++) {
    int s = (c->last + k) % n;
    if (s < 0 || busy(s)) continue;
    if (s <= c->last) c->seq++;
    c->last = s;
    return s;
  }
  return -1;
}
static int msq_busy(int k) { return msqs[k] != NULL; }
static int set_busy(int k) { return sets[k] != NULL; }

// ipc_lock held: wake the waiters on a table's slot (all of them for slot -1)
static void wake_slot(int table, int slot) {
  for (waiter_t *w = waiters; w; w = w->next) if (slot < 0 || (w->table == table && w->slot == slot)) pthread_cond_signal(&w->cond);
}
void ipc_wake(void) {
  pthread_mutex_lock(&ipc_lock);
  wake_slot(0, -1);
  pthread_mutex_unlock(&ipc_lock);
}

// ipc_lock held: sleep as w until woken, the deadline passes (-ETIMEDOUT) or a signal or death interrupts (-EINTR)
static int ipc_sleep(waiter_t *w, const struct timespec *dl) {
  if (self && (self->dead || deliverable(self))) return -EINTR;
  if (sleep_wait(&w->cond, &ipc_lock, dl) == ETIMEDOUT) return -ETIMEDOUT;
  if (vcpu_wanted(self)) {  // another task needs its vCPU
    pthread_mutex_unlock(&ipc_lock); vcpu_yield(self); pthread_mutex_lock(&ipc_lock);
  }
  return self && (self->dead || deliverable(self)) ? -EINTR : 0;
}
static void waiter_add(waiter_t *w, int table, int slot) {
  *w = (waiter_t){waiters, PTHREAD_COND_INITIALIZER, table, slot, -1, 0};
  waiters = w;
}
static void waiter_del(waiter_t *w) {
  for (waiter_t **pp = &waiters; *pp; pp = &(*pp)->next) if (*pp == w) { *pp = w->next; break; }
  pthread_cond_destroy(&w->cond);
}

// ---- message queues ----

// ipc_lock held: the queue an id names, NULL if none (EINVAL)
static msq_t *msq_get(int id) {
  if (id < 0) return NULL;
  int slot = id % SEQ_MUL;
  msq_t *q = slot < IPC_MNI ? msqs[slot] : NULL;
  return q && q->ns == ipc_namespace() && q->perm.seq == (uint16_t)(id / SEQ_MUL) ? q : NULL;
}
static void msq_free(int slot) {
  msq_t *q = msqs[slot];
  for (msg_t *m = q->head, *n; m; m = n) { n = m->next; free(m); }
  free(q);
  msqs[slot] = NULL;
  wake_slot(T_MSG, slot);
}

int64_t do_msgget(int key, int flg) {
  pthread_mutex_lock(&ipc_lock);
  int64_t r = -ENOSPC;
  int found = -1, used = 0, free_slot = -1;
  for (int k = 0; k < IPC_MNI; k++) {
    if (!msqs[k]) { if (free_slot < 0) free_slot = k; continue; }
    used++;
    if (msqs[k]->ns == ipc_namespace() && key && msqs[k]->perm.key == key) found = k;
  }
  if (found >= 0) {
    if ((flg & 01000) && (flg & 02000)) r = -EEXIST;
    else r = ipc_perms(&msqs[found]->perm, flg);
    if (!r) r = id_of(found, msqs[found]->perm.seq);
  } else if (key && !(flg & 01000)) r = -ENOENT;
  else if (free_slot >= 0 && used < IPC_MNI) {
    msq_t *q = calloc(1, sizeof *q);
    if (!q) r = -ENOMEM;
    else {
      free_slot = ipc_cycle_slot(&msq_cyc, IPC_MNI, msq_busy);
      ipc_perm_new(&q->perm, key, flg, msq_cyc.seq);
      q->ns = ipc_namespace();
      q->qbytes = MSGMNB;
      q->ctime = time(NULL);
      msqs[free_slot] = q;
      r = id_of(free_slot, q->perm.seq);
    }
  }
  pthread_mutex_unlock(&ipc_lock);
  return r;
}

int64_t do_msgsnd(int id, uint64_t va, uint64_t sz, int flg) {
  int64_t type;
  if (copy_from_guest(va, &type, 8)) return -EFAULT;
  if ((int64_t)sz < 0 || sz > MSGMAX || id < 0 || type < 1) return -EINVAL;
  msg_t *m = malloc(sizeof *m + sz);
  if (!m) return -ENOMEM;
  if (copy_from_guest(va + 8, m->data, sz)) { free(m); return -EFAULT; }
  m->next = NULL; m->type = type; m->len = sz;
  pthread_mutex_lock(&ipc_lock);
  msq_t *q = msq_get(id);
  int64_t r = !q ? -EINVAL : ipc_perms(&q->perm, 0222);
  if (r) { pthread_mutex_unlock(&ipc_lock); free(m); return r; }
  waiter_t w;
  int waiting = 0;
  for (;;) {
    if (q->bytes + sz <= q->qbytes && q->num + 1 <= q->qbytes) {
      if (q->tail) q->tail->next = m; else q->head = m;
      q->tail = m;
      q->bytes += sz; q->num++;
      q->lspid = ipc_pid(); q->stime = time(NULL);
      wake_slot(T_MSG, id % SEQ_MUL);
      m = NULL;
      r = 0;
      break;
    }
    if (flg & 04000) { r = -L_EAGAIN; break; }  // IPC_NOWAIT
    if (!waiting) { waiter_add(&w, T_MSG, id % SEQ_MUL); waiting = 1; park_keep(self); }
    int e = ipc_sleep(&w, NULL);
    if ((q = msq_get(id)) == NULL) { r = -L_EIDRM; break; }
    if (e) { r = e; break; }
  }
  if (waiting) waiter_del(&w);
  pthread_mutex_unlock(&ipc_lock);
  if (waiting) unpark(self);
  free(m);
  return r;
}

// ipc_lock held: the message msgrcv would take (its predecessor in *prev), NULL if none
static msg_t *msg_pick(msq_t *q, int64_t type, int flg, msg_t **prev) {
  msg_t *best = NULL, *bp = NULL, *p = NULL;
  int64_t n = 0;
  for (msg_t *m = q->head; m; p = m, m = m->next, n++) {
    int take;
    if (flg & 040000) take = n == type;                // MSG_COPY: the message at that index
    else if (type == 0) take = 1;
    else if (type > 0) take = (flg & 020000) ? m->type != type : m->type == type;  // MSG_EXCEPT
    else { if (m->type <= -type && (!best || m->type < best->type)) { best = m; bp = p; } continue; }
    if (take) { *prev = p; return m; }
  }
  *prev = bp;
  return best;
}

int64_t do_msgrcv(int id, uint64_t va, uint64_t sz, int64_t type, int flg) {
  if (id < 0 || (int64_t)sz < 0) return -EINVAL;
  if ((flg & 040000) && ((flg & 020000) || !(flg & 04000))) return -EINVAL;  // MSG_COPY: with IPC_NOWAIT, no MSG_EXCEPT
  if ((flg & 040000) && type < 0) return -L_ENOMSG;
  pthread_mutex_lock(&ipc_lock);
  msq_t *q = msq_get(id);
  int64_t r = !q ? -EINVAL : ipc_perms(&q->perm, 0444);
  if (r) { pthread_mutex_unlock(&ipc_lock); return r; }
  waiter_t w;
  int waiting = 0;
  msg_t *got = NULL;
  for (;;) {
    msg_t *prev, *m = msg_pick(q, type, flg, &prev);
    if (m) {
      if (m->len > sz && !(flg & 010000)) { r = -L_E2BIG; break; }  // MSG_NOERROR
      if (flg & 040000) {
        got = malloc(sizeof *got + m->len);
        if (!got) { r = -ENOMEM; break; }
        memcpy(got, m, sizeof *got + m->len);
      } else {
        if (prev) prev->next = m->next; else q->head = m->next;
        if (q->tail == m) q->tail = prev;
        q->bytes -= m->len; q->num--;
        q->lrpid = ipc_pid(); q->rtime = time(NULL);
        wake_slot(T_MSG, id % SEQ_MUL);
        got = m;
      }
      break;
    }
    if (flg & 04000) { r = -L_ENOMSG; break; }
    if (!waiting) { waiter_add(&w, T_MSG, id % SEQ_MUL); waiting = 1; park_keep(self); }
    int e = ipc_sleep(&w, NULL);
    if ((q = msq_get(id)) == NULL) { r = -L_EIDRM; break; }
    if (e) { r = e; break; }
  }
  if (waiting) waiter_del(&w);
  pthread_mutex_unlock(&ipc_lock);
  if (waiting) unpark(self);
  if (got) {
    size_t n = got->len < sz ? got->len : sz;
    r = copy_to_guest(va, &got->type, 8) || copy_to_guest(va + 8, got->data, n) ? -EFAULT : (int64_t)n;
    free(got);
  }
  return r;
}

int64_t do_msgctl(int id, int cmd, uint64_t buf) {
  cmd &= ~0x100;  // IPC_64
  if (cmd == 3 || cmd == 12) {  // IPC_INFO, MSG_INFO: struct msginfo; the highest slot in use
    pthread_mutex_lock(&ipc_lock);
    int top = 0, used = 0;
    uint64_t msgs = 0, bytes = 0;
    for (int k = 0; k < IPC_MNI; k++) if (msqs[k] && msqs[k]->ns == ipc_namespace()) { top = k; used++; msgs += msqs[k]->num; bytes += msqs[k]->bytes; }
    pthread_mutex_unlock(&ipc_lock);
    int32_t info[8] = {cmd == 12 ? used : MSGMNB * IPC_MNI / 1024, cmd == 12 ? (int32_t)msgs : MSGMNB, MSGMAX, MSGMNB, IPC_MNI, 16,
                       cmd == 12 ? (int32_t)bytes : MSGMNB, 0xffff};
    return copy_to_guest(buf, info, sizeof info) ? -EFAULT : top;
  }
  pthread_mutex_lock(&ipc_lock);
  int64_t r = 0;
  msq_t *q;
  int slot;
  if (cmd == 11 || cmd == 13) {  // MSG_STAT, MSG_STAT_ANY: id a slot
    slot = id;
    q = id >= 0 && id < IPC_MNI ? msqs[id] : NULL;
    if (q && q->ns != ipc_namespace()) q = NULL;
  } else {
    q = msq_get(id);
    slot = id >= 0 ? id % SEQ_MUL : -1;
  }
  if (!q) r = -EINVAL;
  else if (cmd == 2 || cmd == 11 || cmd == 13) {  // IPC_STAT: struct msqid64_ds, 120 bytes
    if (cmd != 13 && (r = ipc_perms(&q->perm, 0444))) goto out;
    _Alignas(8) uint8_t d[120] = {0};
    ipc_perm_out(d, &q->perm);
    *(int64_t *)(d + 48) = q->stime; *(int64_t *)(d + 56) = q->rtime; *(int64_t *)(d + 64) = q->ctime;
    *(uint64_t *)(d + 72) = q->bytes; *(uint64_t *)(d + 80) = q->num; *(uint64_t *)(d + 88) = q->qbytes;
    *(int32_t *)(d + 96) = guest_pid_local_current(q->lspid); *(int32_t *)(d + 100) = guest_pid_local_current(q->lrpid);
    int qid = id_of(slot, q->perm.seq);  // (under the lock: an IPC_RMID may free q once it is let go)
    pthread_mutex_unlock(&ipc_lock);
    if (copy_to_guest(buf, d, sizeof d)) return -EFAULT;
    return cmd == 2 ? 0 : qid;
  } else if (cmd == 1) {  // IPC_SET: owner, group, mode and queue size
    _Alignas(8) uint8_t d[120];
    pthread_mutex_unlock(&ipc_lock);
    if (copy_from_guest(buf, d, sizeof d)) return -EFAULT;
    pthread_mutex_lock(&ipc_lock);
    if (!(q = msq_get(id))) { r = -EINVAL; goto out; }
    if ((r = ipc_owner(&q->perm))) goto out;
    uint64_t qb = *(uint64_t *)(d + 88);
    if (qb > MSGMNB && !ipc_cap(24)) { r = -EPERM; goto out; }  // CAP_SYS_RESOURCE
    q->perm.uid = *(uint32_t *)(d + 4); q->perm.gid = *(uint32_t *)(d + 8);
    q->perm.mode = (q->perm.mode & ~0777u) | (*(uint32_t *)(d + 20) & 0777);
    q->qbytes = qb;
    q->ctime = time(NULL);
    wake_slot(T_MSG, slot);
  } else if (cmd == 0) {  // IPC_RMID
    if (!(r = ipc_owner(&q->perm))) msq_free(slot);
  } else r = -EINVAL;
out:
  pthread_mutex_unlock(&ipc_lock);
  return r;
}

// ---- semaphore sets ----

static semset_t *set_get(int id) {
  if (id < 0) return NULL;
  int slot = id % SEQ_MUL;
  semset_t *s = slot < IPC_MNI ? sets[slot] : NULL;
  return s && s->ns == ipc_namespace() && s->perm.seq == (uint16_t)(id / SEQ_MUL) ? s : NULL;
}
static void set_free(int slot) {
  for (undo_t **pp = &undos; *pp;) {
    undo_t *u = *pp;
    if (u->slot == slot && u->seq == sets[slot]->perm.seq) { *pp = u->next; free(u); } else pp = &u->next;
  }
  free(sets[slot]->sems);
  free(sets[slot]);
  sets[slot] = NULL;
  wake_slot(T_SEM, slot);
}
// ipc_lock held: the calling process's undo record for a set (made if make), NULL if none
static undo_t *undo_of(int slot, semset_t *s, int make) {
  proc_t *p = self ? self->proc : NULL;
  if (!p) return NULL;
  for (undo_t *u = undos; u; u = u->next) if (u->p == p && u->slot == slot && u->seq == s->perm.seq) return u;
  if (!make) return NULL;
  undo_t *u = calloc(1, sizeof *u + sizeof(int16_t) * (size_t)s->nsems);
  if (!u) return NULL;
  u->p = p; u->slot = slot; u->seq = s->perm.seq; u->nsems = s->nsems;
  u->next = undos;
  undos = u;
  return u;
}
// ipc_lock held: a semaphore's value set outright drops every process's adjustment to it (all of them: -1)
static void undo_clear(int slot, semset_t *s, int semnum) {
  for (undo_t *u = undos; u; u = u->next)
    if (u->slot == slot && u->seq == s->perm.seq) { if (semnum < 0) memset(u->adj, 0, sizeof(int16_t) * (size_t)u->nsems); else u->adj[semnum] = 0; }
}

int64_t do_semget(int key, int nsems, int flg) {
  if (nsems < 0 || nsems > SEMMSL) return -EINVAL;
  pthread_mutex_lock(&ipc_lock);
  int64_t r = -ENOSPC;
  int found = -1, used = 0, free_slot = -1;
  for (int k = 0; k < IPC_MNI; k++) {
    if (!sets[k]) { if (free_slot < 0) free_slot = k; continue; }
    used++;
    if (sets[k]->ns == ipc_namespace() && key && sets[k]->perm.key == key) found = k;
  }
  if (found >= 0) {
    if ((flg & 01000) && (flg & 02000)) r = -EEXIST;
    else if (nsems > sets[found]->nsems) r = -EINVAL;
    else r = ipc_perms(&sets[found]->perm, flg);
    if (!r) r = id_of(found, sets[found]->perm.seq);
  } else if (key && !(flg & 01000)) r = -ENOENT;
  else if (!nsems) r = -EINVAL;
  else if (free_slot >= 0 && used < IPC_MNI) {
    semset_t *s = calloc(1, sizeof *s);
    if (s) s->sems = calloc((size_t)nsems, sizeof *s->sems);
    if (!s || !s->sems) { free(s); r = -ENOMEM; }
    else {
      free_slot = ipc_cycle_slot(&set_cyc, IPC_MNI, set_busy);
      ipc_perm_new(&s->perm, key, flg, set_cyc.seq);
      s->ns = ipc_namespace();
      s->nsems = nsems;
      s->ctime = time(NULL);
      sets[free_slot] = s;
      r = id_of(free_slot, s->perm.seq);
    }
  }
  pthread_mutex_unlock(&ipc_lock);
  return r;
}

struct sembuf_ { uint16_t num; int16_t op, flg; };

// ipc_lock held: the operations done all at once, or none: 0, -L_EAGAIN with the one that would wait in *blk,
// or -ERANGE
static int sem_try(semset_t *s, const struct sembuf_ *ops, int n, int *blk) {
  int16_t v[n];
  for (int k = 0; k < n; k++) {
    int16_t cur = s->sems[ops[k].num].val;
    for (int j = 0; j < k; j++) if (ops[j].num == ops[k].num) cur = v[j];
    int nv = cur + ops[k].op;
    if (ops[k].op == 0 ? cur != 0 : nv < 0) { *blk = k; return -L_EAGAIN; }
    if (nv > SEMVMX) return -L_ERANGE;
    v[k] = (int16_t)nv;
  }
  int pid = ipc_pid();
  for (int k = 0; k < n; k++) { s->sems[ops[k].num].val = v[k]; s->sems[ops[k].num].pid = pid; }
  return 0;
}

int64_t do_semtimedop(int id, uint64_t va, uint64_t nsops, uint64_t tsva, int timed) {
  if (id < 0 || (int64_t)nsops < 1) return -EINVAL;
  if (nsops > SEMOPM) return -L_E2BIG;
  struct sembuf_ ops[SEMOPM];
  if (copy_from_guest(va, ops, sizeof *ops * nsops)) return -EFAULT;
  struct timespec dl, *dlp = NULL;
  if (timed && tsva) {
    int64_t ts[2];
    if (copy_from_guest(tsva, ts, sizeof ts)) return -EFAULT;
    if (ts[0] < 0 || (uint64_t)ts[1] >= 1000000000) return -EINVAL;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += ts[0] > 3153600000ll ? 3153600000ll : ts[0];
    dl.tv_nsec += ts[1];
    if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
    dlp = &dl;
  }
  int alter = 0, undo = 0, n = (int)nsops;
  pthread_mutex_lock(&ipc_lock);
  semset_t *s = set_get(id);
  int64_t r = s ? 0 : -EINVAL;
  for (int k = 0; !r && k < n; k++) {
    if (ops[k].num >= s->nsems) r = -L_EFBIG;
    if (ops[k].op) alter = 1;
    if (ops[k].flg & 0x1000) undo = 1;  // SEM_UNDO
  }
  if (!r) r = ipc_perms(&s->perm, alter ? 0222 : 0444);
  undo_t *u = NULL;
  if (!r && undo && !(u = undo_of(id % SEQ_MUL, s, 1))) r = -ENOMEM;
  waiter_t w;
  int waiting = 0, slot = id % SEQ_MUL;
  while (!r) {
    int blk = 0;
    int e = sem_try(s, ops, n, &blk);
    if (!e) {
      for (int k = 0; k < n; k++) if ((ops[k].flg & 0x1000) && u) u->adj[ops[k].num] -= ops[k].op;
      s->otime = time(NULL);
      if (alter) wake_slot(T_SEM, slot);
      break;
    }
    if (e != -L_EAGAIN || (ops[blk].flg & 04000)) { r = e; break; }  // IPC_NOWAIT
    if (!waiting) { waiter_add(&w, T_SEM, slot); waiting = 1; park_keep(self); }
    w.semnum = ops[blk].num; w.zero = ops[blk].op == 0;
    e = ipc_sleep(&w, dlp);
    if ((s = set_get(id)) == NULL) { r = -L_EIDRM; break; }
    if (e == -ETIMEDOUT) { r = -L_EAGAIN; break; }
    if (e) { r = e; break; }
    if (undo && !(u = undo_of(slot, s, 1))) { r = -ENOMEM; break; }
  }
  if (waiting) waiter_del(&w);
  pthread_mutex_unlock(&ipc_lock);
  if (waiting) unpark(self);
  return r;
}

int64_t do_semctl(int id, int semnum, int cmd, uint64_t arg) {
  cmd &= ~0x100;  // IPC_64
  if (cmd == 3 || cmd == 19) {  // IPC_INFO, SEM_INFO: struct seminfo; the highest slot in use
    pthread_mutex_lock(&ipc_lock);
    int top = 0, used = 0, total = 0;
    for (int k = 0; k < IPC_MNI; k++) if (sets[k] && sets[k]->ns == ipc_namespace()) { top = k; used++; total += sets[k]->nsems; }
    pthread_mutex_unlock(&ipc_lock);
    int32_t info[10] = {IPC_MNI, IPC_MNI, SEMMSL * IPC_MNI, IPC_MNI, SEMMSL, SEMOPM, SEMOPM, cmd == 19 ? used : 16, SEMVMX,
                        cmd == 19 ? total : SEMVMX};
    return copy_to_guest(arg, info, sizeof info) ? -EFAULT : top;
  }
  pthread_mutex_lock(&ipc_lock);
  int64_t r = 0;
  semset_t *s;
  int slot;
  if (cmd == 18 || cmd == 20) {  // SEM_STAT, SEM_STAT_ANY: id a slot
    slot = id;
    s = id >= 0 && id < IPC_MNI ? sets[id] : NULL;
    if (s && s->ns != ipc_namespace()) s = NULL;
  } else {
    s = set_get(id);
    slot = id >= 0 ? id % SEQ_MUL : -1;
  }
  if (!s) { r = -EINVAL; goto out; }
  switch (cmd) {
    case 2: case 18: case 20: {  // IPC_STAT: struct semid64_ds, 88 bytes (x86-64's 104: a word unused after each time)
      if (cmd != 20 && (r = ipc_perms(&s->perm, 0444))) break;
      _Alignas(8) uint8_t d[104] = {0};
      int x86 = ipc_x86();
      ipc_perm_out(d, &s->perm);
      *(int64_t *)(d + 48) = s->otime; *(int64_t *)(d + (x86 ? 64 : 56)) = s->ctime; *(uint64_t *)(d + (x86 ? 80 : 64)) = (uint64_t)s->nsems;
      uint16_t seq = s->perm.seq;
      pthread_mutex_unlock(&ipc_lock);
      if (copy_to_guest(arg, d, x86 ? 104 : 88)) return -EFAULT;
      return cmd == 2 ? 0 : id_of(slot, seq);
    }
    case 1: {  // IPC_SET
      _Alignas(8) uint8_t d[104];
      pthread_mutex_unlock(&ipc_lock);
      if (copy_from_guest(arg, d, ipc_x86() ? 104 : 88)) return -EFAULT;
      pthread_mutex_lock(&ipc_lock);
      if (!(s = set_get(id))) { r = -EINVAL; break; }
      if ((r = ipc_owner(&s->perm))) break;
      s->perm.uid = *(uint32_t *)(d + 4); s->perm.gid = *(uint32_t *)(d + 8);
      s->perm.mode = (s->perm.mode & ~0777u) | (*(uint32_t *)(d + 20) & 0777);
      s->ctime = time(NULL);
      break;
    }
    case 0: if (!(r = ipc_owner(&s->perm))) set_free(slot); break;  // IPC_RMID
    case 11: case 12: case 14: case 15: {  // GETPID, GETVAL, GETNCNT, GETZCNT
      if ((r = ipc_perms(&s->perm, 0444))) break;
      if (semnum < 0 || semnum >= s->nsems) { r = -EINVAL; break; }
      if (cmd == 11) r = guest_pid_local_current(s->sems[semnum].pid);
      else if (cmd == 12) r = s->sems[semnum].val;
      else for (waiter_t *w = waiters; w; w = w->next) r += w->table == T_SEM && w->slot == slot && w->semnum == semnum && w->zero == (cmd == 15);
      break;
    }
    case 13: {  // GETALL
      if ((r = ipc_perms(&s->perm, 0444))) break;
      int n = s->nsems;
      uint16_t *v = malloc(sizeof *v * (size_t)n);
      if (!v) { r = -ENOMEM; break; }
      for (int k = 0; k < n; k++) v[k] = (uint16_t)s->sems[k].val;
      pthread_mutex_unlock(&ipc_lock);
      r = copy_to_guest(arg, v, sizeof *v * (size_t)n) ? -EFAULT : 0;
      free(v);
      return r;
    }
    case 16: {  // SETVAL: the value in the argument itself (union semun by value)
      int val = (int)arg;
      if ((r = ipc_perms(&s->perm, 0222))) break;
      if (semnum < 0 || semnum >= s->nsems) { r = -EINVAL; break; }
      if (val < 0 || val > SEMVMX) { r = -L_ERANGE; break; }
      s->sems[semnum].val = (int16_t)val; s->sems[semnum].pid = ipc_pid();
      undo_clear(slot, s, semnum);
      s->ctime = time(NULL);
      wake_slot(T_SEM, slot);
      break;
    }
    case 17: {  // SETALL
      if ((r = ipc_perms(&s->perm, 0222))) break;
      int n = s->nsems;
      uint16_t *v = malloc(sizeof *v * (size_t)n);
      if (!v) { r = -ENOMEM; break; }
      pthread_mutex_unlock(&ipc_lock);
      int f = copy_from_guest(arg, v, sizeof *v * (size_t)n);
      pthread_mutex_lock(&ipc_lock);
      if (f) r = -EFAULT;
      else if (!(s = set_get(id)) || s->nsems != n) r = -L_EIDRM;
      else {
        for (int k = 0; k < n && !r; k++) if (v[k] > SEMVMX) r = -L_ERANGE;
        if (!r) {
          int pid = ipc_pid();
          for (int k = 0; k < n; k++) { s->sems[k].val = (int16_t)v[k]; s->sems[k].pid = pid; }
          undo_clear(slot, s, -1);
          s->ctime = time(NULL);
          wake_slot(T_SEM, slot);
        }
      }
      free(v);
      break;
    }
    default: r = -EINVAL;
  }
out:
  pthread_mutex_unlock(&ipc_lock);
  return r;
}

// a process ending: its SEM_UNDO adjustments applied (a value below zero is zero, above SEMVMX is SEMVMX)
void ipc_exit(proc_t *p) {
  pthread_mutex_lock(&ipc_lock);
  mq_exit(p);
  for (undo_t **pp = &undos; *pp;) {
    undo_t *u = *pp;
    if (u->p != p) { pp = &u->next; continue; }
    semset_t *s = sets[u->slot];
    if (s && s->perm.seq == u->seq) {
      for (int k = 0; k < u->nsems && k < s->nsems; k++) {
        if (!u->adj[k]) continue;
        int v = s->sems[k].val + u->adj[k];
        s->sems[k].val = (int16_t)(v < 0 ? 0 : v > SEMVMX ? SEMVMX : v);
        s->sems[k].pid = p->pid;
      }
      s->otime = time(NULL);
      wake_slot(T_SEM, u->slot);
    }
    *pp = u->next;
    free(u);
  }
  pthread_mutex_unlock(&ipc_lock);
}

// ---- POSIX message queues ----
// A queue is named (mqueue's names, no file behind them); a descriptor of one is a host socket of a pair whose
// other end the engine keeps: a byte waits in it while the queue has a message, so poll, select and epoll see
// it readable as Linux's mqueue file is. The host socket's O_NONBLOCK is the descriptor's (fcntl reaches it
// as it is). Messages are kept by priority, highest first, in order within one. mq_notify's signal goes to
// the process that asked when a message comes to an empty queue no one waits on.

#define MQ_MAX 256           // queues at most without CAP_SYS_RESOURCE (queues_max)
#define MQ_MSG_MAX 10        // msg_max and msg_default
#define MQ_MSGSIZE_MAX 8192  // msgsize_max and msgsize_default
#define L_ENAMETOOLONG 36
#define L_EMSGSIZE 90
#define L_ETIMEDOUT 110

typedef struct pmsg { struct pmsg *next; unsigned prio; size_t len; char data[]; } pmsg_t;
typedef struct mq {
  struct mq *next;
  char name[256];
  uint64_t ns;
  int unlinked, refs;  // refs: descriptors open on it
  uint32_t uid, gid, mode;
  long maxmsg, msgsize, cur;
  pmsg_t *head;
  int recv_waiting;
  int notify_pid, notify_sig; uint64_t notify_value;  // notify_pid 0: none; notify_sig 0: SIGEV_NONE
  int notify_nl; uint8_t cookie[32];  // SIGEV_THREAD: the netlink socket's other end (a dup), libc's cookie
  int id;  // what waiters wait on (T_MQ, id)
} mq_t;
typedef struct mqd { struct mqd *next; int h, peer, acc; mq_t *q; } mqd_t_;
enum { T_MQ = 2 };
static mq_t *mqs;
static mqd_t_ *mqds;
static int mq_count, mq_ids;
extern mode_t ov_umask;
int nl_peer_dup(int fd);  // (sys/net.c)

// ipc_lock held: q's registration ended; a SIGEV_THREAD one's socket told so (NOTIFY_REMOVED, libc's helper
// thread frees what it kept) unless woken (NOTIFY_WOKENUP: libc runs the function), as Linux's
static void mq_unnotify(mq_t *q, int woken) {
  if (q->notify_nl >= 0) {
    q->cookie[31] = woken ? 1 : 2;
    if (send(q->notify_nl, q->cookie, 32, MSG_DONTWAIT)) {}
    close(q->notify_nl);
    q->notify_nl = -1;
  }
  q->notify_pid = 0;
}
// ipc_lock held: a process's mq_notify registrations dropped as it ends
static void mq_exit(proc_t *p) { for (mq_t *q = mqs; q; q = q->next) if (q->notify_pid == p->pid) mq_unnotify(q, 0); }

static mq_t *mq_named(const char *n) { for (mq_t *q = mqs; q; q = q->next) if (!q->unlinked && q->ns == ipc_namespace() && !strcmp(q->name, n)) return q; return NULL; }
static mqd_t_ *mqd_of(int h) { for (mqd_t_ *d = mqds; d; d = d->next) if (d->h == h) return d; return NULL; }
static void mq_put(mq_t *q) {
  if (--q->refs > 0 || !q->unlinked) return;
  if (q->notify_pid) mq_unnotify(q, 0);
  for (mq_t **pp = &mqs; *pp; pp = &(*pp)->next) if (*pp == q) { *pp = q->next; break; }
  for (pmsg_t *m = q->head, *n; m; m = n) { n = m->next; free(m); }
  free(q);
}
// ipc_lock held: every descriptor of q readable if it has a message, not if not
static void mq_ready(mq_t *q) {
  for (mqd_t_ *d = mqds; d; d = d->next) {
    if (d->q != q) continue;
    char b[64];
    if (q->cur) { if (recv(d->h, b, 1, MSG_DONTWAIT | MSG_PEEK) != 1 && send(d->peer, "m", 1, MSG_DONTWAIT)) {} }
    else while (recv(d->h, b, sizeof b, MSG_DONTWAIT) > 0) {}
  }
}

// a name from the guest, without the leading slash libc took off: 0, or Linux's error for it
static int mq_name(uint64_t va, char *n) {
  memset(n, 0, 256);
  for (int k = 0; k < 256; k++) {
    if (copy_from_guest(va + (uint64_t)k, n + k, 1)) return -EFAULT;
    if (!n[k]) break;
    if (k == 255) return -L_ENAMETOOLONG;
  }
  if (!n[0]) return -ENOENT;
  if (strchr(n, '/') || !strcmp(n, ".") || !strcmp(n, "..")) return -EACCES;
  return 0;
}
static int mq_may(const mq_t *q, int want) {  // want: 4 read, 2 write
  uint32_t eu = ipc_euid(), m = q->mode;
  int granted = (int)(eu == q->uid ? m >> 6 : ipc_in_group(q->gid) ? m >> 3 : m) & 7;
  return (want & ~granted) && !ipc_cap(1) ? -EACCES : 0;  // CAP_DAC_OVERRIDE
}

int64_t do_mq_open(proc_t *p, uint64_t nameva, int oflag, uint32_t mode, uint64_t attrva) {
  char n[256];
  int e = mq_name(nameva, n);
  if (e) return e;
  int acc = oflag & 3;
  if (acc == 3) return -EINVAL;
  long attr[8] = {0, MQ_MSG_MAX, MQ_MSGSIZE_MAX};
  if ((oflag & 0100) && attrva) {
    if (copy_from_guest(attrva, attr, sizeof attr)) return -EFAULT;
    if (attr[1] <= 0 || attr[2] <= 0) return -EINVAL;
    if (ipc_cap(24) ? attr[1] > 65536 || attr[2] > (16 << 20) : attr[1] > MQ_MSG_MAX || attr[2] > MQ_MSGSIZE_MAX) return -EINVAL;
  }
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) return -ENFILE;
  pthread_mutex_lock(&ipc_lock);
  mq_t *q = mq_named(n);
  int64_t r = 0;
  if (q) {
    if ((oflag & 0300) == 0300) r = -EEXIST;  // O_CREAT | O_EXCL
    else r = mq_may(q, acc == 0 ? 4 : acc == 1 ? 2 : 6);
  } else if (!(oflag & 0100)) r = -ENOENT;
  else if (mq_count >= MQ_MAX && !ipc_cap(24)) r = -ENOSPC;
  else if (!(q = calloc(1, sizeof *q))) r = -ENOMEM;
  else {
    strcpy(q->name, n);
    q->ns = ipc_namespace();
    q->uid = ipc_euid(); q->gid = ipc_egid(); q->mode = mode & 0777 & ~(uint32_t)__atomic_load_n(guest_umask(), __ATOMIC_RELAXED);
    q->maxmsg = attr[1]; q->msgsize = attr[2];
    q->id = ++mq_ids;
    q->notify_nl = -1;
    q->next = mqs; mqs = q;
    mq_count++;
  }
  mqd_t_ *d = r ? NULL : calloc(1, sizeof *d);
  if (!r && !d) r = -ENOMEM;
  if (!r) {
    *d = (mqd_t_){mqds, sp[0], sp[1], acc, q};
    mqds = d;
    q->refs++;
    if (oflag & 04000) fcntl(sp[0], F_SETFL, O_NONBLOCK);
    fcntl(sp[1], F_SETFL, O_NONBLOCK);
    mq_ready(q);
  }
  pthread_mutex_unlock(&ipc_lock);
  if (r) { close(sp[0]); close(sp[1]); return r; }
  pthread_mutex_lock(&proc_lock);
  r = fd_install(p, sp[0], 0, (oflag & 02000000) != 0);
  if (r >= 0) hrefs[sp[0]] = 1;
  pthread_mutex_unlock(&proc_lock);
  if (r < 0) { mq_closed(sp[0]); close(sp[0]); }  // (EMFILE)
  return r;
}

// the last reference to host fd h closed (proc_lock held): a descriptor of a queue, if it was one, gone
void mq_closed(int h) {
  pthread_mutex_lock(&ipc_lock);
  for (mqd_t_ **pp = &mqds; *pp; pp = &(*pp)->next) {
    mqd_t_ *d = *pp;
    if (d->h != h) continue;
    *pp = d->next;
    close(d->peer);
    if (d->q->notify_pid && self && d->q->notify_pid == self->proc->pid) mq_unnotify(d->q, 0);
    mq_put(d->q);
    free(d);
    break;
  }
  pthread_mutex_unlock(&ipc_lock);
}
int mq_is(int h) {
  pthread_mutex_lock(&ipc_lock);
  int r = mqd_of(h) != NULL;
  pthread_mutex_unlock(&ipc_lock);
  return r;
}

int64_t do_mq_unlink(uint64_t nameva) {
  char n[256];
  int e = mq_name(nameva, n);
  if (e) return e;
  pthread_mutex_lock(&ipc_lock);
  mq_t *q = mq_named(n);
  int64_t r = 0;
  if (!q) r = -ENOENT;
  else if (ipc_euid() != q->uid && !ipc_cap(3)) r = -EPERM;  // the sticky directory's rule (CAP_FOWNER)
  else { q->unlinked = 1; mq_count--; q->refs++; mq_put(q); }
  pthread_mutex_unlock(&ipc_lock);
  return r;
}

// an absolute CLOCK_REALTIME deadline from the guest (none for 0): 0 or EINVAL, as Linux checks it first
static int mq_deadline(uint64_t va, struct timespec *dl, struct timespec **dlp) {
  *dlp = NULL;
  if (!va) return 0;
  int64_t ts[2];
  if (copy_from_guest(va, ts, sizeof ts)) return -EFAULT;
  if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) return -EINVAL;
  dl->tv_sec = ts[0]; dl->tv_nsec = ts[1];
  *dlp = dl;
  return 0;
}
static int nonblocking(int h) { return (fcntl(h, F_GETFL) & O_NONBLOCK) != 0; }

int64_t do_mq_timedsend(int h, uint64_t va, uint64_t len, uint64_t prio, uint64_t tsva) {
  if (prio >= 32768) return -EINVAL;  // MQ_PRIO_MAX
  struct timespec dl, *dlp;
  int e = mq_deadline(tsva, &dl, &dlp);
  if (e) return e;
  pthread_mutex_lock(&ipc_lock);
  mqd_t_ *d = mqd_of(h);
  int64_t r = !d || d->acc == 0 ? -EBADF : len > (uint64_t)d->q->msgsize ? -L_EMSGSIZE : 0;
  pthread_mutex_unlock(&ipc_lock);
  if (r) return r;
  pmsg_t *m = malloc(sizeof *m + len);
  if (!m) return -ENOMEM;
  if (copy_from_guest(va, m->data, len)) { free(m); return -EFAULT; }
  m->prio = (unsigned)prio; m->len = len;
  struct { int pid, sig; uint64_t value; } note = {0};
  pthread_mutex_lock(&ipc_lock);
  mq_t *q = d->q;  // (h is pinned: d stays)
  q->refs++;
  waiter_t w;
  int waiting = 0;
  for (;;) {
    if (q->cur < q->maxmsg) {
      pmsg_t **pp = &q->head;
      while (*pp && (*pp)->prio >= m->prio) pp = &(*pp)->next;
      m->next = *pp; *pp = m;
      if (!q->cur && !q->recv_waiting && q->notify_pid) {
        note.pid = q->notify_pid; note.sig = q->notify_sig; note.value = q->notify_value;
        mq_unnotify(q, 1);
      }
      q->cur++;
      m = NULL;
      mq_ready(q);
      wake_slot(T_MQ, q->id);
      break;
    }
    if (nonblocking(h)) { r = -L_EAGAIN; break; }
    if (!waiting) { waiter_add(&w, T_MQ, q->id); waiting = 1; park_keep(self); }
    e = ipc_sleep(&w, dlp);
    if (e == -ETIMEDOUT) { r = -L_ETIMEDOUT; break; }
    if (e) { r = e; break; }
  }
  if (waiting) waiter_del(&w);
  mq_put(q);
  pthread_mutex_unlock(&ipc_lock);
  if (waiting) unpark(self);
  free(m);
  if (note.pid && note.sig) {
    struct sinfo si = {-3, ipc_pid(), (int32_t)ipc_euid(), 0, note.value};  // SI_MESGQ
    pthread_mutex_lock(&proc_lock);
    proc_t *t = proc_by_pid(note.pid);
    if (t) { si.pid = guest_pid_local_locked(t, si.pid); signal_proc_from(t, note.sig, &si); }
    pthread_mutex_unlock(&proc_lock);
  }
  return r;
}

int64_t do_mq_timedreceive(int h, uint64_t va, uint64_t len, uint64_t priova, uint64_t tsva) {
  struct timespec dl, *dlp;
  int e = mq_deadline(tsva, &dl, &dlp);
  if (e) return e;
  pthread_mutex_lock(&ipc_lock);
  mqd_t_ *d = mqd_of(h);
  int64_t r = !d || d->acc == 1 ? -EBADF : len < (uint64_t)d->q->msgsize ? -L_EMSGSIZE : 0;
  if (r) { pthread_mutex_unlock(&ipc_lock); return r; }
  mq_t *q = d->q;
  q->refs++;
  waiter_t w;
  int waiting = 0;
  pmsg_t *m = NULL;
  for (;;) {
    if (q->head) {
      m = q->head;
      q->head = m->next;
      q->cur--;
      mq_ready(q);
      wake_slot(T_MQ, q->id);
      break;
    }
    if (nonblocking(h)) { r = -L_EAGAIN; break; }
    if (!waiting) { waiter_add(&w, T_MQ, q->id); waiting = 1; q->recv_waiting++; park_keep(self); }
    e = ipc_sleep(&w, dlp);
    if (e == -ETIMEDOUT) { r = -L_ETIMEDOUT; break; }
    if (e) { r = e; break; }
  }
  if (waiting) { waiter_del(&w); q->recv_waiting--; }
  mq_put(q);
  pthread_mutex_unlock(&ipc_lock);
  if (waiting) unpark(self);
  if (m) {
    uint32_t pr = m->prio;
    r = copy_to_guest(va, m->data, m->len) || (priova && copy_to_guest(priova, &pr, 4)) ? -EFAULT : (int64_t)m->len;
    free(m);
  }
  return r;
}

int64_t do_mq_notify(proc_t *p, int h, uint64_t sevva) {
  int32_t sev[4] = {0};  // sigev_value (8), sigev_signo, sigev_notify
  if (sevva && copy_from_guest(sevva, sev, sizeof sev)) return -EFAULT;
  int notify = sev[3], sig = sev[2], nl = -1;
  uint8_t cookie[32];
  if (sevva) {
    if (notify != 0 && notify != 1 && notify != 2) return -EINVAL;
    if (notify == 0 && (sig < 1 || sig > 64)) return -EINVAL;
    if (notify == 2) {  // SIGEV_THREAD, as libc passes it: sigev_signo a netlink socket, sigev_value its 32-byte cookie
      uint64_t cva;
      memcpy(&cva, sev, 8);
      if (copy_from_guest(cva, cookie, sizeof cookie)) return -EFAULT;
      pthread_mutex_lock(&proc_lock);
      nl = nl_peer_dup(fd_host(p, sig));
      pthread_mutex_unlock(&proc_lock);
      if (nl < 0) return -EBADF;
    }
  }
  pthread_mutex_lock(&ipc_lock);
  mqd_t_ *d = mqd_of(h);
  int64_t r = 0;
  int pid = ipc_pid();
  if (!d) r = -EBADF;
  else if (!sevva) { if (d->q->notify_pid == pid) mq_unnotify(d->q, 0); }
  else if (d->q->notify_pid) r = -EBUSY;
  else {
    d->q->notify_pid = pid;
    d->q->notify_sig = notify == 0 ? sig : 0;
    memcpy(&d->q->notify_value, sev, 8);
    if (nl >= 0) { d->q->notify_nl = nl; memcpy(d->q->cookie, cookie, 32); nl = -1; }
  }
  pthread_mutex_unlock(&ipc_lock);
  if (nl >= 0) close(nl);
  return r;
}

int64_t do_mq_getsetattr(int h, uint64_t newva, uint64_t oldva) {
  long nw[8];
  if (newva) {
    if (copy_from_guest(newva, nw, sizeof nw)) return -EFAULT;
    if (nw[0] & ~04000L) return -EINVAL;
  }
  pthread_mutex_lock(&ipc_lock);
  mqd_t_ *d = mqd_of(h);
  long old[8] = {0};
  if (d) { old[0] = nonblocking(h) ? 04000 : 0; old[1] = d->q->maxmsg; old[2] = d->q->msgsize; old[3] = d->q->cur; }
  pthread_mutex_unlock(&ipc_lock);
  if (!d) return -EBADF;
  if (oldva && copy_to_guest(oldva, old, sizeof old)) return -EFAULT;
  if (newva) { int fl = fcntl(h, F_GETFL); fcntl(h, F_SETFL, (nw[0] & 04000) ? fl | O_NONBLOCK : fl & ~O_NONBLOCK); }
  return 0;
}

// /proc/sysvipc/msg and sem: a line per queue or set, Linux's columns
void ipc_proc_print(FILE *f, int sem) {
  pthread_mutex_lock(&ipc_lock);
  if (!sem) {
    fputs("       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n", f);
    for (int k = 0; k < IPC_MNI; k++) {
      msq_t *q = msqs[k];
      if (q && q->ns == ipc_namespace()) fprintf(f, "%10d %10d  %4o  %10llu %10llu %5d %5d %5u %5u %5u %5u %10lld %10lld %10lld\n", q->perm.key, id_of(k, q->perm.seq), q->perm.mode,
                     q->bytes, q->num, guest_pid_local_current(q->lspid), guest_pid_local_current(q->lrpid), q->perm.uid, q->perm.gid, q->perm.cuid, q->perm.cgid, q->stime, q->rtime, q->ctime);
    }
  } else {
    fputs("       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n", f);
    for (int k = 0; k < IPC_MNI; k++) {
      semset_t *s = sets[k];
      if (s && s->ns == ipc_namespace()) fprintf(f, "%10d %10d  %4o %10d %5u %5u %5u %5u %10lld %10lld\n", s->perm.key, id_of(k, s->perm.seq), s->perm.mode, s->nsems, s->perm.uid,
                     s->perm.gid, s->perm.cuid, s->perm.cgid, s->otime, s->ctime);
    }
  }
  pthread_mutex_unlock(&ipc_lock);
}

// The last attachment to a guest IPC namespace is gone. Descriptor-owned POSIX queues can
// survive unlink; all SysV queue names and semaphore sets are destroyed immediately.
void ipc_namespace_drop_locked(uint64_t id) {
  pthread_mutex_lock(&ipc_lock);
  for (int k = 0; k < IPC_MNI; k++) {
    if (msqs[k] && msqs[k]->ns == id) msq_free(k);
    if (sets[k] && sets[k]->ns == id) set_free(k);
  }
  for (mq_t *q = mqs, *next; q; q = next) {
    next = q->next;
    if (q->ns != id || q->unlinked) continue;
    q->unlinked = 1;
    mq_count--;
    q->refs++;
    mq_put(q);
  }
  pthread_mutex_unlock(&ipc_lock);
}

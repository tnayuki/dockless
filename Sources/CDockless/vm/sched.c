// Scheduling and I/O priorities as a thread asks Linux about its own and another's: sched_getscheduler and
// sched_setscheduler, sched_getparam and sched_setparam, sched_getattr and sched_setattr, the affinity calls,
// sched_rr_get_interval, getpriority and setpriority, ioprio_get and ioprio_set. Each thread's policy
// (SCHED_RESET_ON_FORK with it), real-time priority, nice, utilization clamps and I/O priority are its own,
// kept and answered, a new one's its creator's (SCHED_RESET_ON_FORK's: a real-time policy back to SCHED_OTHER,
// a nice below 0 back to 0, the clamps to their defaults); the host schedules every thread as it will. A pid
// here is a thread's id, as Linux's: 0 the caller, or one of the container's threads, ESRCH for none. Another
// uid's is changed only with CAP_SYS_NICE, as Linux's.
#include "vm.h"

#define POLICY_RESET_ON_FORK 0x40000000
#define CAP_SYS_NICE 23
static int policy_ok(int p) { return p == 0 || p == 1 || p == 2 || p == 3 || p == 5; }  // OTHER, FIFO, RR, BATCH, IDLE
static int realtime(int p) { return p == 1 || p == 2; }
// a policy's priority: 1 to 99 for FIFO and RR, 0 for the others
static int prio_ok(int policy, int prio) { return realtime(policy) ? prio >= 1 && prio <= 99 : prio == 0; }

// a thread named by a call (o), and its real and effective uids (as one state of them: dkl_ids_mu's)
struct target {
  vtask_t *o;
  uint32_t ruid, euid;
};
static void uids_of(proc_t *q, uint32_t *r, uint32_t *e) {
  pthread_mutex_lock(&dkl_ids_mu);
  *r = q->ids.r_uid; *e = q->ids.e_uid;
  pthread_mutex_unlock(&dkl_ids_mu);
}
// (proc_lock held) the thread tid (0: t itself); 0 for none
static int find(vtask_t *t, int tid, struct target *g) {
  memset(g, 0, sizeof *g);
  if (!tid || tid == t->tid) g->o = t;
  for (int i = 0; i < MAXPROC && !g->o; i++) {
    proc_t *q = procs[i];
    if (!q || q->reaped || !guest_pid_visible(t->proc, q)) continue;
    for (vtask_t *o = q->tasks; o; o = o->next) if (o->tid == tid && !o->dead) { g->o = o; break; }
  }
  if (g->o) { uids_of(g->o->proc, &g->ruid, &g->euid); return 1; }
  return 0;
}
// whether t may change g's priorities: its effective uid g's real or effective one (sched_*, setpriority, as
// Linux's check_same_owner), or g's real uid t's real or effective one (ioprio_set); else CAP_SYS_NICE
static int may_change(vtask_t *t, const struct target *g, int io) {
  uint32_t mr, me;
  uids_of(t->proc, &mr, &me);
  if (io ? g->ruid == me || g->ruid == mr : me == g->euid || me == g->ruid) return 1;
  return dkl_cap(&t->caps, CAP_SYS_NICE);
}
// whether t may lower a nice to nice: CAP_SYS_NICE (RLIMIT_NICE is 0 here, as Docker's)
static int may_lower(vtask_t *t) { return dkl_cap(&t->caps, CAP_SYS_NICE); }

// a new thread or process's first one (to), made by from: its priorities, as Linux's fork
void sched_fork(vtask_t *from, vtask_t *to) {
  to->ioprio = from->ioprio;
  to->affinity = from->affinity;
  to->sched_policy = from->sched_policy & ~POLICY_RESET_ON_FORK;
  to->sched_prio = from->sched_prio;
  to->nice = from->nice;
  to->uclamp_min = from->uclamp_min;
  to->uclamp_max = from->uclamp_max;
  if (from->sched_policy & POLICY_RESET_ON_FORK) {
    if (realtime(to->sched_policy)) { to->sched_policy = 0; to->sched_prio = 0; to->nice = 0; }
    else if (to->nice < 0) to->nice = 0;
    to->uclamp_min = 0; to->uclamp_max = 1024;
  }
}
void sched_init(vtask_t *t) { t->uclamp_max = 1024; }  // (a first thread: Linux's defaults, the rest 0)

// struct sched_attr, as far as Linux's has gone (SCHED_ATTR_SIZE_VER1: 56 bytes)
struct sattr {
  uint32_t size, policy;
  uint64_t flags;
  int32_t nice;
  uint32_t priority;
  uint64_t runtime, deadline, period;
  uint32_t util_min, util_max;
};
#define FLAG_RESET_ON_FORK 0x01
#define FLAG_KEEP_POLICY 0x08
#define FLAG_KEEP_PARAMS 0x10
#define FLAG_UTIL_MIN 0x20
#define FLAG_UTIL_MAX 0x40

// a set (sched_setscheduler, sched_setparam, sched_setattr) of s on the thread pid, as Linux's
// __sched_setscheduler checks it: the policy and its priority; then, without CAP_SYS_NICE, a real-time policy,
// leaving SCHED_IDLE, another uid's thread, SCHED_RESET_ON_FORK taken off and a nice below its own refused;
// then the clamps (each to 1024, or -1 for its default; the low not above the high)
static int64_t set_sched(vtask_t *t, int pid, struct sattr *s, int set_policy, int params) {
  pthread_mutex_lock(&proc_lock);
  struct target g;
  int64_t r = 0;
  if (!find(t, pid, &g)) { pthread_mutex_unlock(&proc_lock); return -ESRCH; }
  vtask_t *o = g.o;
  int cur = o->sched_policy, cur_nice = o->nice;
  int policy = set_policy && !(s->flags & FLAG_KEEP_POLICY) ? (int)s->policy : cur & ~POLICY_RESET_ON_FORK;
  int reset = set_policy && !(s->flags & FLAG_KEEP_POLICY) ? (s->flags & FLAG_RESET_ON_FORK) != 0 : (cur & POLICY_RESET_ON_FORK) != 0;
  int keep = !params || (s->flags & FLAG_KEEP_PARAMS);
  int prio = keep ? o->sched_prio : (int)s->priority;
  int nice = s->nice < -20 ? -20 : s->nice > 19 ? 19 : s->nice;
  if (params == 2 && keep) nice = cur_nice;  // (sched_setattr's own nice only when it sets params)
  int sets_nice = params == 2 && !keep && !realtime(policy);
  // (DEADLINE: not here, EPERM, once its parameters pass __checkparam_dl's checks)
  int dl_bad = params == 2 && (!s->deadline || s->runtime < 1024 || (s->deadline >> 63) || (s->period >> 63) ||
                               (s->period && s->period < s->deadline) || s->deadline < s->runtime);
  if (!policy_ok(policy)) r = policy == 6 && !dl_bad ? -EPERM : -EINVAL;
  else if (!prio_ok(policy, prio)) r = -EINVAL;
  else if (!dkl_cap(&t->caps, CAP_SYS_NICE)) {
    if (realtime(policy)) r = -EPERM;                                       // (RLIMIT_RTPRIO 0)
    else if ((cur & ~POLICY_RESET_ON_FORK) == 5 && policy != 5) r = -EPERM;  // (leaving SCHED_IDLE: RLIMIT_NICE 0)
    else if (!may_change(t, &g, 0)) r = -EPERM;
    else if ((cur & POLICY_RESET_ON_FORK) && !reset) r = -EPERM;
    else if (sets_nice && nice < cur_nice && !may_lower(t)) r = -EPERM;
  }
  int umin = o->uclamp_min, umax = o->uclamp_max;
  if (!r && (s->flags & FLAG_UTIL_MIN)) { umin = (int)s->util_min; if ((uint32_t)umin + 1 > 1025) r = -EINVAL; }
  if (!r && (s->flags & FLAG_UTIL_MAX)) { umax = (int)s->util_max; if ((uint32_t)umax + 1 > 1025) r = -EINVAL; }
  if (!r && umin != -1 && umax != -1 && umin > umax) r = -EINVAL;
  if (!r) {
    o->sched_policy = policy | (reset ? POLICY_RESET_ON_FORK : 0);
    o->sched_prio = prio;
    if (sets_nice) o->nice = nice;
    if (s->flags & FLAG_UTIL_MIN) o->uclamp_min = umin == -1 ? 0 : umin;
    if (s->flags & FLAG_UTIL_MAX) o->uclamp_max = umax == -1 ? 1024 : umax;
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// getpriority, setpriority: a thread (PRIO_PROCESS), a process group's threads or a user's (by real uid; who 0:
// the caller's). get: the best of them (20 - nice, the kernel's form); set: each one's, another uid's refused
// (EPERM), a nice below its own without CAP_SYS_NICE (EACCES); ESRCH for none
static int64_t priority(vtask_t *t, int nr, int which, int who, int value) {
  if (which < 0 || which > 2) return -EINVAL;
  int nice = value < -20 ? -20 : value > 19 ? 19 : value;
  pthread_mutex_lock(&proc_lock);
  int64_t r = -ESRCH;
  struct target g;
  if (which == 0) {
    if (find(t, who, &g)) {
      if (nr == 141) r = 20 - g.o->nice;
      else if (!may_change(t, &g, 0)) r = -EPERM;
      else if (nice < g.o->nice && !may_lower(t)) r = -EACCES;
      else { g.o->nice = nice; r = 0; }
    }
  } else {
    int pgid = who ? who : t->proc->pgid;
    uint32_t uid = (uint32_t)who, unused;
    if (!who) uids_of(t->proc, &uid, &unused);
    for (int i = 0; i < MAXPROC; i++) {
      proc_t *q = procs[i];
      if (!q || q->reaped || !guest_pid_visible(t->proc, q)) continue;
      uint32_t qr, qe;
      uids_of(q, &qr, &qe);
      if (which == 1 ? q->pgid != pgid : qr != uid) continue;
      for (vtask_t *o = q->tasks; o; o = o->next) {
        if (o->dead) continue;
        if (nr == 141) { if (20 - o->nice > r) r = 20 - o->nice; continue; }
        struct target one = {.o = o, .ruid = qr, .euid = qe};
        if (!may_change(t, &one, 0)) r = -EPERM;
        else if (nice < o->nice && !may_lower(t)) r = -EACCES;
        else { o->nice = nice; if (r == -ESRCH) r = 0; }
      }
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

int64_t do_sched(vtask_t *t, int nr, const uint64_t *a) {
  int pid = (int)a[0];
  switch (nr) {
    case 140: case 141: return priority(t, nr, (int)a[0], (int)a[1], (int)a[2]);
    case 125: case 126: {  // sched_get_priority_max, _min: FIFO and RR 1 to 99, the others 0 (.NET's Thread.Priority asks)
      int64_t policy = (int64_t)a[0];
      if (policy == 1 || policy == 2) return nr == 125 ? 99 : 1;
      return policy == 0 || policy == 3 || policy == 5 || policy == 6 ? 0 : -EINVAL;
    }
    case 120: case 121: case 127: case 275: {  // sched_getscheduler, sched_getparam, sched_rr_get_interval, sched_getattr
      if (pid < 0 || ((nr == 121 || nr == 275) && !a[1])) return -EINVAL;  // (rr_get_interval: a timespec nowhere, EFAULT once found)
      if (nr == 275 && (a[3] || a[2] < 48 || a[2] > PG)) return -EINVAL;
      pthread_mutex_lock(&proc_lock);
      struct target g;
      int there = find(t, pid, &g);
      vtask_t *o = g.o;
      int policy = o ? o->sched_policy : 0, prio = o ? o->sched_prio : 0, nice = o ? o->nice : 0;
      uint32_t umin = o ? (uint32_t)o->uclamp_min : 0, umax = o ? (uint32_t)o->uclamp_max : 1024;
      pthread_mutex_unlock(&proc_lock);
      if (!there) return -ESRCH;
      if (nr == 120) return policy;
      if (nr == 121) return user_write(t->mm, a[1], &prio, sizeof prio) ? -EFAULT : 0;
      if (nr == 127) {  // FIFO: none; RR: 100 ms; the fair ones: a tick (1 ms), as Linux's
        int p = policy & ~POLICY_RESET_ON_FORK;
        int64_t ts[2] = {0, p == 1 ? 0 : p == 2 ? 100000000 : 1000000};
        return user_write(t->mm, a[1], ts, sizeof ts) ? -EFAULT : 0;
      }
      struct sattr s = {.policy = (uint32_t)(policy & ~POLICY_RESET_ON_FORK), .flags = (policy & POLICY_RESET_ON_FORK) ? FLAG_RESET_ON_FORK : 0,
                        .nice = nice, .priority = (uint32_t)prio, .util_min = umin, .util_max = umax};
      size_t n = a[2] < sizeof s ? (size_t)a[2] : sizeof s;
      s.size = (uint32_t)n;
      return user_write(t->mm, a[1], &s, n) ? -EFAULT : 0;
    }
    case 118: case 119: {  // sched_setparam, sched_setscheduler
      uint64_t param = nr == 119 ? a[2] : a[1];
      if (pid < 0 || !param) return -EINVAL;
      int32_t prio;
      if (user_read(t->mm, param, &prio, sizeof prio)) return -EFAULT;
      int policy = (int)a[1];
      if (nr == 119 && (policy & ~(POLICY_RESET_ON_FORK | 7))) return -EINVAL;
      struct sattr s = {.priority = (uint32_t)prio, .policy = (uint32_t)(policy & ~POLICY_RESET_ON_FORK),
                        .flags = (policy & POLICY_RESET_ON_FORK) ? FLAG_RESET_ON_FORK : 0};
      if (nr == 118) s.flags = FLAG_KEEP_POLICY;
      return set_sched(t, pid, &s, nr == 119, 1);
    }
    case 274: {  // sched_setattr: its size first (below the first version's 48 bytes, or past this one with bytes not
      // 0: E2BIG, and the size Linux has written back), then its flags
      uint64_t param = a[1];
      if (pid < 0 || !param || a[2]) return -EINVAL;
      struct sattr s = {0};
      uint32_t size;
      if (user_read(t->mm, param, &size, sizeof size)) return -EFAULT;
      if (!size) size = 48;
      uint8_t more[64];
      int big = size < 48 || size > PG;
      for (uint32_t at = sizeof s; !big && at < size; at += sizeof more) {
        size_t k = size - at < sizeof more ? size - at : sizeof more;
        if (user_read(t->mm, param + at, more, k)) return -EFAULT;
        for (size_t j = 0; j < k; j++) big |= more[j] != 0;
      }
      if (big) { uint32_t mine = sizeof s; return user_write(t->mm, param, &mine, sizeof mine) ? -EFAULT : -7; }
      if (user_read(t->mm, param, &s, size < sizeof s ? size : sizeof s)) return -EFAULT;
      if (s.flags & ~0x7full) return -EINVAL;
      if ((s.flags & (FLAG_UTIL_MIN | FLAG_UTIL_MAX)) && size < sizeof s) return -EINVAL;  // (clamps the caller has not given: Linux's)
      return set_sched(t, pid, &s, 1, 2);
    }
    case 122: case 123: {  // sched_setaffinity, sched_getaffinity: every CPU of the host's; a mask of none of them EINVAL
      int ncpu = 1;
      size_t l = sizeof ncpu;
      sysctlbyname("hw.ncpu", &ncpu, &l, NULL, 0);
      uint64_t all = ncpu >= 64 ? ~0ull : (1ull << ncpu) - 1;
      // (a size of whole longs, an i386 program's 4 bytes: compat_sys_sched_getaffinity's)
      size_t unit = t->mm->x86 == X86_32 ? 4 : 8, ret = unit == 4 && ncpu <= 32 ? 4 : 8;
      if (nr == 123 && (a[1] * 8 < (uint64_t)ncpu || (a[1] & (unit - 1)))) return -EINVAL;
      if (nr == 123 && a[1] < ret) ret = a[1];
      pthread_mutex_lock(&proc_lock);
      struct target g;
      int there = pid >= 0 && find(t, pid, &g);  // (a negative one is none, as Linux's)
      uint64_t have = there ? g.o->affinity & all : 0;
      pthread_mutex_unlock(&proc_lock);
      if (!there) return -ESRCH;
      if (nr == 123) {
        return user_write(t->mm, a[2], have ? &have : &all, ret) ? -EFAULT : (int64_t)ret;
      }
      uint64_t m = 0;
      if (user_read(t->mm, a[2], &m, a[1] < 8 ? (size_t)a[1] : 8)) return -EFAULT;
      if (!may_change(t, &g, 0)) return -EPERM;  // (another's: its owner's, or CAP_SYS_NICE)
      if (!(m & all)) return -EINVAL;
      // kept, for getaffinity and getcpu: the Mac places its threads itself, on any CPU
      pthread_mutex_lock(&proc_lock);
      if (find(t, pid, &g)) g.o->affinity = (m & all) == all ? 0 : m & all;
      pthread_mutex_unlock(&proc_lock);
      return 0;
    }
  }
  return -38;  // (none other comes here)
}

// ioprio: a class (RT 1, BE 2, IDLE 3; NONE 0) in bits 13 to 15, its level in the low 3 (hints between,
// taken). A thread with none set answers, for a group's or a user's, the one its policy and nice give it
// (as Linux's ioprio_best: the best of them, the lowest value)
static int io_effective(vtask_t *o) {
  if (o->ioprio >> 13) return o->ioprio;
  int p = o->sched_policy & ~POLICY_RESET_ON_FORK;
  return ((p == 5 ? 3 : realtime(p) ? 1 : 2) << 13) | ((o->nice + 20) / 5);
}
// ioprio_set's for a thread: its owner the caller (its real or effective uid that thread's real one), or
// CAP_SYS_NICE; EPERM otherwise
static int io_set(vtask_t *t, const struct target *g, int v) {
  if (!may_change(t, g, 1)) return -EPERM;
  g->o->ioprio = v & 0xffff;
  return 0;
}
int64_t do_ioprio(vtask_t *t, int nr, const uint64_t *a) {
  int which = (int)a[0], who = (int)a[1], v = (int)a[2];
  if (which < 1 || which > 3) return -EINVAL;
  if (nr == 30) {  // ioprio_set: the class one Linux has, RT taking CAP_SYS_NICE (or CAP_SYS_ADMIN), NONE no level
    int cls = (v >> 13) & 7, level = v & 7;
    if (cls > 3 || (cls == 0 && level)) return -EINVAL;
    if (cls == 1 && !dkl_cap(&t->caps, CAP_SYS_NICE) && !dkl_cap(&t->caps, 21)) return -EPERM;
  }
  pthread_mutex_lock(&proc_lock);
  int64_t r = -ESRCH;
  if (which == 1) {
    struct target g;
    if (find(t, who, &g)) r = nr == 31 ? g.o->ioprio : io_set(t, &g, v);
  } else {  // a group's or a user's threads: the first refused ends the set, as Linux's (a user's by who as
    // it is: 0 root's, not the caller's, as Linux's ioprio calls take it)
    int pgid = who ? who : t->proc->pgid;
    uint32_t uid = (uint32_t)who;
    for (int i = 0; i < MAXPROC && !(nr == 30 && r < 0 && r != -ESRCH); i++) {
      proc_t *q = procs[i];
      if (!q || q->reaped || !guest_pid_visible(t->proc, q)) continue;
      uint32_t qr, qe;
      uids_of(q, &qr, &qe);
      if (which == 2 ? q->pgid != pgid : qr != uid) continue;
      for (vtask_t *o = q->tasks; o; o = o->next) {
        if (o->dead) continue;
        if (nr == 31) { int e = io_effective(o); r = r < 0 || e < r ? e : r; continue; }
        struct target one = {.o = o, .ruid = qr, .euid = qe};
        r = io_set(t, &one, v);
        if (r) break;
      }
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

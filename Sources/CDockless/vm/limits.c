// Resource limits and memory locking, as a container's process meets them on Linux.
//
// Limits: getrlimit, setrlimit and prlimit64 keep each process's own (soft and hard), a fork's its parent's,
// kept across exec; a container starts with Docker's (as Docker Engine's on a systemd host gives them:
// RLIMIT_NOFILE 1024 and 524288, RLIMIT_MEMLOCK 8 MB, RLIMIT_STACK 8 MB, RLIMIT_MSGQUEUE 819200, RLIMIT_NICE and
// RLIMIT_RTPRIO 0, RLIMIT_CORE 0 (no core file is ever written), RLIMIT_SIGPENDING the host's memory's, the others unlimited), HostConfig.Ulimits (--ulimit)
// over them. A new soft one above its hard one is EINVAL, RLIMIT_NOFILE's hard above fs.nr_open (1048576)
// EPERM, a hard one raised without CAP_SYS_RESOURCE EPERM; another process's only for one whose uids and
// gids are all the caller's real ones, or with CAP_SYS_RESOURCE. RLIMIT_NOFILE is what descriptors meet (vm/process.c:
// EMFILE, dup2's EBADF, F_DUPFD's EINVAL), RLIMIT_MEMLOCK what locking does and RLIMIT_CPU what a process's CPU time
// meets (xcpu_watch); the others are kept and answered only.
//
// Locking: mlock, mlock2, munlock, mlockall and munlockall mark areas locked (VM_LOCKED) and count them (VmLck),
// as Linux checks them against RLIMIT_MEMLOCK (CAP_IPC_LOCK: no limit); the memory is never swapped out here
// anyway. Memory locked as it is mapped (mlockall's MCL_FUTURE, mmap's MAP_LOCKED, a locked area grown by mremap)
// meets the limit too: mmap, mremap and shmat EAGAIN past it, brk where it was. A fork's areas and an exec's are
// unlocked, MCL_FUTURE gone with them.
#include "vm.h"
#include <sys/sysctl.h>

#define CAP_IPC_LOCK 14
#define CAP_SYS_RESOURCE 24
#define NR_OPEN 1048576  // fs.nr_open's default
#define INF (~0ull)
#define L_MLOCK_ONFAULT 1
#define L_MCL_CURRENT 1
#define L_MCL_FUTURE 2
#define L_MCL_ONFAULT 4

static const char *rl_names[16] = {"cpu", "fsize", "data", "stack", "core", "rss", "nproc", "nofile",
                                   "memlock", "as", "locks", "sigpending", "msgqueue", "nice", "rtprio", "rttime"};
// --ulimit's, set before the first process (a container's engine, and an exec's: the same HostConfig.Ulimits)
static uint64_t given[16][2];
static int given_set[16];

int rlim_option(const char *spec) {
  const char *eq = strchr(spec, '=');
  int k = 0;
  while (eq && k < 16 && (strlen(rl_names[k]) != (size_t)(eq - spec) || strncmp(spec, rl_names[k], (size_t)(eq - spec)))) k++;
  long long soft, hard;
  char tail;
  if (!eq || k == 16 || sscanf(eq + 1, "%lld:%lld%c", &soft, &hard, &tail) != 2 || soft < -1 || hard < -1) {
    fprintf(stderr, "dockless: --ulimit %s: NAME=SOFT:HARD\n", spec);
    return -1;
  }
  given[k][0] = soft < 0 ? INF : (uint64_t)soft;
  given[k][1] = hard < 0 ? INF : (uint64_t)hard;
  given_set[k] = 1;
  return 0;
}

static void first_limits(uint64_t l[16][2]) {
  for (int k = 0; k < 16; k++) l[k][0] = l[k][1] = INF;
  l[3][0] = 8 << 20;                        // stack: 8 MB, its hard one unlimited
  l[4][0] = l[4][1] = 0;                    // core: none is written here (a core signal's death is never CLD_DUMPED)
  l[7][0] = 1024; l[7][1] = 524288;         // nofile
  l[8][0] = l[8][1] = 8 << 20;              // memlock
  l[12][0] = l[12][1] = 819200;             // msgqueue
  l[13][0] = l[13][1] = 0;                  // nice
  l[14][0] = l[14][1] = 0;                  // rtprio
  uint64_t mem = 0;                         // sigpending: Linux's max_threads / 2, its memory over 256 kB
  size_t n = sizeof mem;
  sysctlbyname("hw.memsize", &mem, &n, NULL, 0);
  l[11][0] = l[11][1] = mem ? mem / 262144 : 15333;
  for (int k = 0; k < 16; k++) if (given_set[k]) { l[k][0] = given[k][0]; l[k][1] = given[k][1]; }
}
void rlim_init(proc_t *p) { first_limits(p->rlim); }

int rlim_nofile(proc_t *p) { return p->rlim[7][0] < FD_MAX ? (int)p->rlim[7][0] : FD_MAX; }

// the thread tid names (0: t), as prlimit64 takes it, and whether t may touch its process's limits: its uids
// and gids all t's real ones, or CAP_SYS_RESOURCE (Linux's check_prlimit_permission); proc_lock held.
// 1 (*q its process), -ESRCH, -EPERM
static int target(vtask_t *t, int tid, proc_t **q) {
  if (tid < 0) return -ESRCH;
  vtask_t *o = !tid || tid == t->tid ? t : NULL;
  for (int i = 0; i < MAXPROC && !o; i++) {
    proc_t *c = procs[i];
    if (!c || c->reaped) continue;
    for (vtask_t *u = c->tasks; u; u = u->next) if (u->tid == tid && !u->dead) { o = u; break; }
  }
  if (!o) return -ESRCH;
  *q = o->proc;
  if (o == t) return 1;
  uint32_t uid[3], gid[3];
  pthread_mutex_lock(&dkl_ids_mu);
  uid[0] = o->ids.r_uid; uid[1] = o->ids.e_uid; uid[2] = o->ids.s_uid;
  gid[0] = o->ids.r_gid; gid[1] = o->ids.e_gid; gid[2] = o->ids.s_gid;
  uint32_t ru = t->ids.r_uid, rg = t->ids.r_gid;
  pthread_mutex_unlock(&dkl_ids_mu);
  int same = uid[0] == ru && uid[1] == ru && uid[2] == ru && gid[0] == rg && gid[1] == rg && gid[2] == rg;
  if (!same && !dkl_cap(&t->caps, CAP_SYS_RESOURCE)) return -EPERM;
  return 1;
}

// RLIMIT_CPU, as Linux's check_process_timers: a process whose CPU time (its threads', vm/cputime.c) reaches its
// soft limit gets SIGXCPU, the limit raised by a second (each second more another), and SIGKILL at its hard one.
// Looked at ten times a second by one thread, started once a process first sets a finite limit
static void *xcpu_watch(void *arg) {
  (void)arg;
  for (;;) {
    usleep(100000);
    pthread_mutex_lock(&proc_lock);
    for (int i = 0; i < MAXPROC; i++) {
      proc_t *p = procs[i];
      if (!p || p->zombie || p->rlim[0][0] == ~0ull) continue;
      uint64_t c[4];
      proc_cpu_locked(p, c);
      uint64_t secs = (c[0] + c[1]) / 1000000000ull;
      if (p->rlim[0][1] != ~0ull && secs >= p->rlim[0][1]) signal_proc_locked(p, 9);
      else if (secs >= p->rlim[0][0]) {
        signal_proc_locked(p, 24);  // SIGXCPU
        if (p->rlim[0][0] < p->rlim[0][1]) p->rlim[0][0]++;
      }
    }
    pthread_mutex_unlock(&proc_lock);
  }
  return NULL;
}
static void xcpu_start(void) {
  pthread_t th;
  if (!pthread_create(&th, NULL, xcpu_watch, NULL)) pthread_detach(th);
}

int64_t do_rlimit(vtask_t *t, int nr, const uint64_t *a) {
  mm_t *m = t->mm;
  int res = (int)(nr == 261 ? a[1] : a[0]);
  uint64_t want_old = nr == 163 ? a[1] : nr == 261 ? a[3] : 0, want_new = nr == 164 ? a[1] : nr == 261 ? a[2] : 0;
  uint64_t nl[2], ol[2];
  if (want_new && user_read(m, want_new, nl, sizeof nl)) return -EFAULT;
  pthread_mutex_lock(&proc_lock);
  proc_t *q = t->proc;
  int there = nr == 261 ? target(t, (int)(int32_t)a[0], &q) : 1;
  int64_t r = there < 0 ? there : (uint32_t)res >= 16 ? -EINVAL : 0;
  if (!r && want_new) {
    if (nl[0] > nl[1]) r = -EINVAL;
    else if (res == 7 && nl[1] > NR_OPEN) r = -EPERM;
    else if (nl[1] > q->rlim[res][1] && !dkl_cap(&t->caps, CAP_SYS_RESOURCE)) r = -EPERM;
  }
  if (!r) {
    ol[0] = q->rlim[res][0]; ol[1] = q->rlim[res][1];
    if (want_new) { q->rlim[res][0] = nl[0]; q->rlim[res][1] = nl[1]; }
  }
  pthread_mutex_unlock(&proc_lock);
  if (!r && want_new && res == 0 && nl[0] != ~0ull) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, xcpu_start);
  }
  if (!r && want_old && user_write(m, want_old, ol, sizeof ol)) r = -EFAULT;
  return r;
}

// ---- locking

// an area's start as Linux would have it: the stack's (made whole here, 8 MB) from its lowest page touched, its
// first 132 kB at least (Linux's grows down as it is touched, from that much), else its own
static uint64_t span_start(mm_t *m, vma_t *v) {
  if (!(v->start < mm_stack_top(m) && v->end >= mm_stack_top(m))) return v->start;
  uint64_t va = v->start, floor = v->end - (132 << 10) > v->start ? v->end - (132 << 10) : v->start;
  while (va < floor) {
    uint64_t *e = pte_walk(m, m->root, va, 0);
    if (!e) { va = pte_skip(m, va); continue; }
    if (has_frame(*e)) break;
    va += PG;
  }
  return va < floor ? va : floor;
}
// bytes of m's areas (locked ones only: VmLck) in [start, end), as Linux counts them
static uint64_t vm_in(mm_t *m, uint64_t start, uint64_t end, int locked) {
  uint64_t n = 0;
  for (vma_t *v = m ? vma_from(m, start) : NULL; v && v->start < end; v = v->next) {
    if (locked && !v->locked) continue;
    uint64_t s = span_start(m, v);
    s = s > start ? s : start;
    uint64_t e = v->end < end ? v->end : end;
    if (e > s) n += e - s;
  }
  return n;
}
uint64_t mm_locked(mm_t *m) { return vm_in(m, 0, VA_SIZE, 1); }
static uint64_t locked_in(mm_t *m, uint64_t start, uint64_t end) { return vm_in(m, start, end, 1); }

uint64_t lock_limit(vtask_t *t) {
  if (dkl_cap(&t->caps, CAP_IPC_LOCK)) return INF;
  pthread_mutex_lock(&proc_lock);
  uint64_t limit = t->proc->rlim[8][0];
  pthread_mutex_unlock(&proc_lock);
  return limit;
}
uint64_t lock_with_limit(vtask_t *t, mm_t *m, int have, uint64_t limit) {
  pthread_mutex_lock(&m->lock);
  while (m->lock_future && !have) {  // (MCL_FUTURE set, the limit not read: read, proc_lock never under m->lock)
    pthread_mutex_unlock(&m->lock);
    limit = lock_limit(t);
    have = 1;
    pthread_mutex_lock(&m->lock);
  }
  return limit;
}
int lock_room(mm_t *m, uint64_t limit, uint64_t len) { return limit == INF || (len <= VA_SIZE && mm_locked(m) + len <= (limit & ~(PG - 1))); }

// (m->lock held) the pages of areas in [start, end) faulted in, as Linux's mm_populate makes a range
// present (written to where writable: a private page its own); an inaccessible area's left as they are
void vm_populate(mm_t *m, uint64_t start, uint64_t end, int locked_only) {
  for (vma_t *v = vma_from(m, start); v && v->start < end; v = v->next) {
    if ((locked_only && !v->locked) || v->special || (v->obj && v->obj->fixed) || !(v->prot & (PROT_READ | PROT_WRITE))) continue;
    uint64_t s = span_start(m, v), e = v->end < end ? v->end : end;  // (a stack's reservation below its span left)
    if (s < start) s = start;
    int write = (v->prot & PROT_WRITE) && !(v->flags & MAP_SHARED);
    for (uint64_t va = s; va < e; va += PG) fault_in_locked(m, va, write);
  }
}

int64_t do_mlock(vtask_t *t, int nr, const uint64_t *a) {
  mm_t *m = t->mm;
  pthread_mutex_lock(&proc_lock);
  uint64_t limit = t->proc->rlim[8][0];
  pthread_mutex_unlock(&proc_lock);
  int cap = dkl_cap(&t->caps, CAP_IPC_LOCK);
  if (nr == 231) {  // munlockall
    pthread_mutex_lock(&m->lock);
    m->lock_future = m->lock_onfault = 0;
    vm_mlock_all(m, 0);
    pthread_mutex_unlock(&m->lock);
    return 0;
  }
  if (nr == 230) {  // mlockall
    int fl = (int)a[0];
    if (!fl || (fl & ~(L_MCL_CURRENT | L_MCL_FUTURE | L_MCL_ONFAULT)) || fl == L_MCL_ONFAULT) return -EINVAL;
    if (!limit && !cap) return -EPERM;
    pthread_mutex_lock(&m->lock);
    uint64_t total = vm_in(m, 0, VA_SIZE, 0);  // (total_vm)
    int64_t r = 0;
    if ((fl & L_MCL_CURRENT) && total > (limit & ~(PG - 1)) && !cap) r = -ENOMEM;
    else {
      m->lock_future = (fl & L_MCL_FUTURE) != 0;
      m->lock_onfault = m->lock_future && (fl & L_MCL_ONFAULT);
      if (fl & L_MCL_CURRENT) vm_mlock_all(m, 1);
      if ((fl & L_MCL_CURRENT) && !(fl & L_MCL_ONFAULT)) vm_populate(m, 0, VA_SIZE, 1);
    }
    pthread_mutex_unlock(&m->lock);
    return r;
  }
  // mlock, mlock2 (MLOCK_ONFAULT: locked as well), munlock: from the page addr is in
  if (nr == 284 && (a[2] & ~(uint64_t)L_MLOCK_ONFAULT)) return -EINVAL;
  if (nr != 229 && !limit && !cap) return -EPERM;
  uint64_t start = a[0] & ~(PG - 1), len = PG_ROUND(a[1] + (a[0] & (PG - 1)));
  if (start + len < start) return -EINVAL;
  if (!len) return 0;
  if (!mm_range_ok(m, start, len)) return -ENOMEM;
  pthread_mutex_lock(&m->lock);
  int64_t r = 0;
  if (nr != 229 && !cap) {
    uint64_t locked = len + mm_locked(m);
    if (locked > (limit & ~(PG - 1))) locked -= locked_in(m, start, start + len);
    if (locked > (limit & ~(PG - 1))) r = -ENOMEM;
  }
  if (!r) r = vm_mlock(m, start, start + len, nr != 229);
  if (!r && (nr == 228 || (nr == 284 && !(a[2] & L_MLOCK_ONFAULT)))) vm_populate(m, start, start + len, 1);  // (MLOCK_ONFAULT: as touched)
  pthread_mutex_unlock(&m->lock);
  return r;
}

// ---- /proc/<pid>/limits, as Linux writes it
void limits_lines(FILE *f, proc_t *p) {
  static const char *names[16] = {"Max cpu time", "Max file size", "Max data size", "Max stack size", "Max core file size",
                                  "Max resident set", "Max processes", "Max open files", "Max locked memory", "Max address space",
                                  "Max file locks", "Max pending signals", "Max msgqueue size", "Max nice priority",
                                  "Max realtime priority", "Max realtime timeout"};
  static const char *units[16] = {"seconds", "bytes", "bytes", "bytes", "bytes", "bytes", "processes", "files",
                                  "bytes", "bytes", "locks", "signals", "bytes", NULL, NULL, "us"};
  uint64_t l[16][2];
  memcpy(l, p->rlim, sizeof l);
  fprintf(f, "%-25s %-20s %-20s %-10s\n", "Limit", "Soft Limit", "Hard Limit", "Units");
  for (int k = 0; k < 16; k++) {
    fprintf(f, "%-25s ", names[k]);
    for (int s = 0; s < 2; s++) {
      if (l[k][s] == INF) fprintf(f, "%-20s ", "unlimited");
      else fprintf(f, "%-20llu ", (unsigned long long)l[k][s]);
    }
    if (units[k]) fprintf(f, "%-10s", units[k]);
    fputc('\n', f);
  }
}

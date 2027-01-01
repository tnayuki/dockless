// Tasks: one guest thread on one host thread and one vCPU; the run loop
// that takes the guest's exits and starts a container (vm_start).
#include "vm.h"
const char *dkl_workdir = 0;

static uint64_t now_ns(void);
static void stats_print(void);
static void vm_init(void);
static void vcpu_take(vtask_t *t, const regs_t *r);
static void vcpu_give(vtask_t *t);
static void task_done(vtask_t *t);
static void task_run(vtask_t *t);
static void *task_thread(void *arg);
static void vm_dump(int sig);

__thread vtask_t *self;
// the calling task's process's name, as comm shows it (sys/unsupported.c); "?" off a task (tests)
void vm_task_comm(char *out, size_t n) {
  if (!self || !self->proc) { strlcpy(out, "?", n); return; }
  char c[16];
  memcpy(c, self->proc->name, 15);  // (an exec on another thread may be rewriting it: 15 bytes and a NUL, whatever they hold)
  c[15] = 0;
  for (int k = 0; c[k]; k++) if (c[k] == '\t' || c[k] == '\n') c[k] = ' ';
  strlcpy(out, c, n);
}
// host fds a call borrows for its duration (/dev/fd/N opened by path, the fds sendmsg passes), closed
// when it returns: a close on another thread cannot free the number mid-call
static __thread int call_fds[CALL_FDS], ncall_fds;
int call_dup_locked(int h) {
  if (h < 0 || ncall_fds == CALL_FDS) return -1;
  // (an image's open file is no host fd: one more reference to it, the same number)
  int d = h >= VFD_BASE ? sys_fd_dup(h) : fcntl(h, F_DUPFD_CLOEXEC, 0);
  if (d >= 0) call_fds[ncall_fds++] = d;
  if (d >= 0 && h < VFD_BASE) {
    memfd_copy(h, d);
    tee_copy(h, d);
    sys_fd_place_copy(d, h);  // (the place it was opened through, for the call's lookups)
  }
  return d;
}
void call_fds_close(void) {
  while (ncall_fds) {
    int fd = call_fds[--ncall_fds];
    if (fd < VFD_BASE) tee_closing(fd);
    sys_fd_close(fd);
  }
}
int vm_log = 0;  // DOCKLESS_VMLOG: the few lines worth having without the full trace

// DOCKLESS_STATS=1: where a container's time went, printed when it ends (host nanoseconds, summed over threads)
int vm_stats = 0;
static uint64_t st_guest, st_sys, st_fault, st_park, st_unpark, st_fork, st_exec;
static uint64_t st_nsys, st_nfault, st_ncancel, st_npark, st_nfork, st_nexec;
static uint64_t st_sys_ns[460], st_sys_n[460];
static uint64_t svc_n[9], svc_ns[9];
static uint64_t now_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }
static void stats_print(void) {
  if (!vm_stats) return;
  fprintf(stderr, "[dockless] stats: guest %.2fs | syscalls %llu, %.2fs | faults %llu, %.2fs | canceled exits %llu\n", st_guest / 1e9, st_nsys, st_sys / 1e9, st_nfault, st_fault / 1e9, st_ncancel);
  fprintf(stderr, "[dockless] stats: park %llu, %.2fs + unpark %.2fs | fork %llu, %.2fs | exec %llu, %.2fs\n", st_npark, st_park / 1e9, st_unpark / 1e9, st_nfork, st_fork / 1e9, st_nexec, st_exec / 1e9);
  fprintf(stderr, "[dockless] stats: file chunks: %llu the layer's own, %llu read into memory\n", st_lay, st_fread);
  bt_stats();
  static const char *const ops[] = {"other", "dispatch", "syscall", "cpuid", "exception", "fallback", "xcr", "random", "smc"};
  for (int i = 0; i <= 8; ++i) {
    if (svc_n[i] || (i && svc_n[1]))
      fprintf(stderr, "[dockless] FEX svc %#x %s %llu %.3f ms\n", i ? 0x500 + i : 0, ops[i], svc_n[i], svc_ns[i] / 1e6);
  }
  if (svc_n[1]) fex_print_stats();
  int order[460]; for (int k = 0; k < 460; k++) order[k] = k;
  for (int a = 0; a < 460; a++) for (int b = a + 1; b < 460; b++) if (st_sys_ns[order[b]] > st_sys_ns[order[a]]) { int x = order[a]; order[a] = order[b]; order[b] = x; }
  for (int k = 0; k < 12 && st_sys_ns[order[k]]; k++)
    fprintf(stderr, "[dockless] stats:   sys %3d: %8llu calls %7.2fs (%.1f us each)\n", order[k], st_sys_n[order[k]], st_sys_ns[order[k]] / 1e9, st_sys_ns[order[k]] / 1e3 / (st_sys_n[order[k]] ? st_sys_n[order[k]] : 1));
}

static void vm_init(void) {
  ram = mmap(NULL, RAM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON | MAP_NORESERVE, -1, 0);
  if (ram == MAP_FAILED) DIE("guest memory: %s", strerror(errno));
  chunk_refs = mmap(NULL, RAM_SIZE / CH * sizeof *chunk_refs, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
  vcpu_vm_init();
  tlb_quarantine = 1;
  signal(SIGPIPE, SIG_IGN);
  struct sigaction k = {0};
  k.sa_handler = kick_noop;  // no SA_RESTART: a blocked host call returns EINTR
  sigaction(SIGEMT, &k, NULL);
}

// A VM has at most 64 vCPUs, and one runs only on the thread that made it. Making one takes ~16 us and as long to
// drop, most of a thread handoff, and the hypervisor makes them one at a time: so a task keeps its vCPU while it
// waits (park_keep). Once few are free, the task that has waited longest is asked for its own: vcpu_wait set, and a
// signal that ends its host wait for it to look (vcpu_yield). The tasks that hand work to each other all the time keep
// theirs so, whatever number of others sleep. A wait takes no lock while enough are free.
static vtask_t *vcpu_of[VCPU_SLOTS];  // who has each (vcpu_lock)
static _Atomic int vcpu_free = VCPU_SLOTS, vcpu_asked, vcpu_wanting;  // asked: for and not given yet; wanting: tasks waiting for one
static pthread_mutex_t vcpu_lock = PTHREAD_MUTEX_INITIALIZER;
static struct want { struct want *next; pthread_cond_t cond; int got; } *want_head, **want_tail = &want_head;  // those waiting, in turn
enum { IDLE_LONG = 1000000, ASK_AGAIN = 1000000 };  // ns: a wait long enough to be asked, one asked long ago

int vcpus_held(void) { return VCPU_SLOTS - vcpu_free; }
// as many free as aimed at, those on their way counted
static int vcpu_plenty(void) { return vcpu_free + vcpu_asked - vcpu_wanting >= VCPU_RESERVE; }
// (vcpu_lock held) one waiting task asked for its vCPU: the longest waiting, if for some time (any: however short).
// One asked that has not answered is asked again: its signal came between its last look and its host call. 0: none
static int vcpu_reclaim(int any) {
  // (the translator's costs less to make than to ask for: only when none is free. One asked is asked again all the same)
  if (vcpu_translate && !any && !vcpu_asked) return 0;
  uint64_t now = now_ns(), since = any ? UINT64_MAX : vcpu_translate ? 0 : now - IDLE_LONG;
  vtask_t *o = NULL;
  for (int k = 0; k < VCPU_SLOTS; k++) {
    vtask_t *t = vcpu_of[k];
    int w = t ? __atomic_load_n(&t->vcpu_wait, __ATOMIC_ACQUIRE) : 0;
    if (w == VW_ASKED && now - t->asked_at > ASK_AGAIN) { t->asked_at = now; pthread_kill(t->host, SIGEMT); }
    uint64_t at = w == VW_IDLE ? __atomic_load_n(&t->idle_since, __ATOMIC_RELAXED) : UINT64_MAX;
    if (at < since) { since = at; o = t; }
  }
  int idle = VW_IDLE;
  if (!o) return 0;
  o->asked_at = now;
  vcpu_asked++;  // (before the task can answer)
  if (!__atomic_compare_exchange_n(&o->vcpu_wait, &idle, VW_ASKED, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { vcpu_asked--; return 0; }  // (its wait over just now)
  pthread_kill(o->host, SIGEMT);  // (its thread is there: it has a slot, given up under the lock)
  return 1;
}
// the wait over: asked for its vCPU meanwhile?
static int wait_over(vtask_t *t) {
  int asked = __atomic_exchange_n(&t->vcpu_wait, VW_NOT, __ATOMIC_ACQ_REL) == VW_ASKED;
  if (asked) vcpu_asked--;
  return asked;
}
static void vcpu_take(vtask_t *t, const regs_t *r) {
  pthread_mutex_lock(&vcpu_lock);
  if (vcpu_free && !want_head) vcpu_free--;
  else {  // none free: a waiting task's, and looked for again each millisecond (every one may be running)
    struct want w = {NULL, PTHREAD_COND_INITIALIZER, 0};
    *want_tail = &w;
    want_tail = &w.next;
    vcpu_wanting++;
    while (!w.got) {
      if (__atomic_load_n(&cpu_gate_state, __ATOMIC_SEQ_CST) == GATE_SHUT && !t->dead) {  // (those at the gate keep theirs)
        pthread_mutex_unlock(&vcpu_lock);
        cpu_gate_wait(t, 0);
        pthread_mutex_lock(&vcpu_lock);
        continue;
      }
      vcpu_reclaim(vcpu_asked < vcpu_wanting);
      struct timespec ms = {0, 1000000};
      pthread_cond_timedwait_relative_np(&w.cond, &vcpu_lock, &ms);
    }
    pthread_cond_destroy(&w.cond);
  }
  int k = 0;
  while (vcpu_of[k]) k++;
  vcpu_of[t->vcpu_slot = k] = t;
  if (!vcpu_plenty()) vcpu_reclaim(0);
  pthread_mutex_unlock(&vcpu_lock);
  if (vcpus_held() > __atomic_load_n(&cpu_gate_vcpus, __ATOMIC_SEQ_CST)) cpu_gate_more();
  vcpu_create(&t->vcpu, t->mm, t->tso);
  vcpu_set_regs(&t->vcpu, r);
  t->has_vcpu = 1;
}
static void vcpu_give(vtask_t *t) {
  if (!t->has_vcpu) return;
  t->has_vcpu = 0;
  vcpu_destroy(&t->vcpu);
  pthread_mutex_lock(&vcpu_lock);
  wait_over(t);
  vcpu_of[t->vcpu_slot] = NULL;
  struct want *w = want_head;
  if (w) {  // handed to the first in turn
    if (!(want_head = w->next)) want_tail = &want_head;
    vcpu_wanting--;
    w->got = 1;
    pthread_cond_signal(&w->cond);
  } else vcpu_free++;
  pthread_mutex_unlock(&vcpu_lock);
}
// about to wait: keep the EL0 state (the call's result goes in x0 afterwards) and let the vCPU go
void park(vtask_t *t) {
  if (!t || !t->has_vcpu || !t->vcpu.state) return;
  uint64_t t0 = vm_stats ? now_ns() : 0;
  vcpu_get_regs(&t->vcpu, &t->parked);
  if (t->vcpu.flush_gen) { t->tlb_flush = 1; t->tlb_lo = 0; t->tlb_hi = ~0ull; }  // a flush not yet run is lost with the vCPU: asked again before reentry
  vcpu_give(t);
  ST_ADD(st_npark, 1); ST_ADD(st_park, now_ns() - t0);
}
// about to wait in a loop that calls vcpu_yield whenever its host wait ends: the vCPU stays until it is asked for.
// None is kept while few are free and every other wait is a short one too: those that run need them more
void park_keep(vtask_t *t) {
  if (!t || !t->has_vcpu || !t->vcpu.state) return;
  int keep = vcpu_plenty();
  if (!keep) {
    pthread_mutex_lock(&vcpu_lock);
    keep = vcpu_plenty() || vcpu_reclaim(0);
    pthread_mutex_unlock(&vcpu_lock);
  }
  if (!keep) { park(t); return; }
  __atomic_store_n(&t->idle_since, now_ns(), __ATOMIC_RELAXED);
  __atomic_store_n(&t->vcpu_wait, VW_IDLE, __ATOMIC_RELEASE);
}
// 1: the vCPU was asked for, and is given up now
int vcpu_yield(vtask_t *t) {
  if (!vcpu_wanted(t)) return 0;
  park(t);
  return 1;
}
// a host call of the calling task's ended with EINTR: whether only for its vCPU (given up now), so the wait goes on
int dkl_wait_on(void) { return vcpu_yield(self) && !self->dead && !deliverable(self); }
// a host call of the calling task's is to wait after all, where none was foreseen (may_wait)
void dkl_wait_now(void) { park(self); }
void unpark(vtask_t *t) {
  if (!t) return;
  if (t->has_vcpu) {
    // (asked, and one that has none waits for it still: that one's turn)
    if (!wait_over(t) || !vcpu_wanting) return;
    park(t);
  }
  uint64_t t0 = vm_stats ? now_ns() : 0;
  vcpu_take(t, &t->parked);
  ST_ADD(st_unpark, now_ns() - t0);
}

// room for a mapping: below the stack, or for MAP_32BIT in the second GiB, from its start up, as Linux places it
enum { LOW_START = 0x40000000 };
#define LOW_END 0x80000000ull
static uint64_t gap(mm_t *m, int low, uint64_t len) { return low ? vma_gap_low(m, len, LOW_START, LOW_END) : vma_gap(m, len); }

int64_t vm_mmap(mm_t *m, uint64_t addr, uint64_t len, int prot, int lflags, int fd, uint64_t off) {
  if (!len || (off & (PG - 1))) return -EINVAL;
  if (len > mm_limit(m) - PG) return -ENOMEM;
  len = PG_ROUND(len);
  int low = m->x86 == X86_64 && (lflags & 0x40);  // MAP_32BIT: x86-64's alone, no other type's or flag's meaning changed
  if (low) lflags &= ~0x40;
  // the mapping's type (MAP_SHARED_VALIDATE a file's: MAP_SHARED, no flag Linux's legacy mask lacks, else EOPNOTSUPP;
  // MAP_DROPPABLE anonymous memory's, private here) and the file's access (one open for reading, a shared writable
  // one for writing too, else EACCES; a shared one not open for writing never made writable)
  int type = lflags & 0xf, nowrite = 0, noexec = 0;
  if (lflags & 0x20 ? type != 1 && type != 2 && type != 8 : type != 1 && type != 2 && type != 3) return -EINVAL;
  if (!(lflags & 0x20)) {
    if (type == 3 && (lflags & ~0x407f933)) return -95;  // (EOPNOTSUPP)
    int acc = sys_fd_getfl(fd) & O_ACCMODE;
    if (acc == O_WRONLY || (type != 2 && (prot & PROT_WRITE) && acc != O_RDWR)) return -EACCES;
    noexec = (gm_fd(fd, 0) & GM_NOEXEC) != 0;
    if (noexec && (prot & PROT_EXEC)) return -EPERM;
    nowrite = type != 2 && acc != O_RDWR;
    // a memfd sealed against writes: no shared writable mapping (EPERM), and none made writable later (EACCES)
    if (type != 2 && __atomic_load_n(&memfd_restricting, __ATOMIC_RELAXED) && memfd_seal_check(fd, 4, -1)) {
      if (prot & PROT_WRITE) return -EPERM;
      nowrite = 1;
    }
  }
  lflags = (lflags & ~0xf) | (type == 3 ? MAP_SHARED : type == 8 ? MAP_PRIVATE : type);
  int noreplace = lflags & 0x100000;  // MAP_FIXED_NOREPLACE
  int fixed = (lflags & 0x10) || noreplace, anon = lflags & 0x20;
  if (fixed && ((addr & (PG - 1)) || !mm_range_ok(m, addr, len))) return -EINVAL;
  if (noreplace) {
    if (vma_overlaps(m, addr, addr + len)) return -EEXIST;
  }
  // a shared file's: the phase of its object, if it has one (any offset's mapping at an address its chunks line up
  // with: its pages in 16 KB chunks the other mappings of the object share), else the offset's own
  uint64_t lead = 0, requested = len;
  if ((lflags & 3) == MAP_SHARED && !fixed && !anon) {
    int64_t ph = sobj_phase(fd);
    if (ph >= 0) lead = (off - (uint64_t)ph) & (CH - 1);  // (any offset, below the phase too: sobj_base)
  }
  if ((lflags & 3) == MAP_SHARED && !fixed && !lead) len = (len + CH - 1) & ~(CH - 1);  // whole chunks: copy-on-write never splits them, objects line up
  if (!fixed) {
    addr = PG_TRUNC(addr);
    int clash = !addr || !mm_range_ok(m, addr, len) || (low && addr + len > LOW_END);
    if (!clash && vma_overlaps(m, addr, addr + len)) clash = 1;
    if (clash && !(addr = gap(m, low, len))) return -ENOMEM;
    if (lead) {  // (whole chunks for the object, including both ends, plus room to align the base)
      uint64_t span = (lead + len + CH - 1) & ~(CH - 1);
      if (!(addr = gap(m, low, span + CH))) return -ENOMEM;
      addr = ((addr + CH - 1) & ~(CH - 1)) + lead;
    } else if ((lflags & 3) == MAP_SHARED && (addr & (CH - 1))) {
      if (!(addr = gap(m, low, len + CH))) return -ENOMEM;
      addr = (addr + CH - 1) & ~(CH - 1);
    } else if (clash && !anon && (lflags & 3) == MAP_PRIVATE && ((addr - off) & (CH - 1))) {
      // a private file mapping where its 16 KB chunks line up with the file's 16 KB pages (Linux places
      // file mappings for its large pages too): a chunk of it can then be the layer's own (mm.c, lay_chunk)
      uint64_t a = gap(m, low, len + CH);
      if (a) addr = a + ((off - a) & (CH - 1));
    }
  }
  uint64_t filesz = 0;
  sobj_t *o = NULL;
  if (!anon) {
    struct stat st;
    if (sys_fd_fstat(fd, &st)) return -sys_lerr(errno);
    filesz = (uint64_t)st.st_size > off ? st.st_size - off : 0;
    if (filesz > len) filesz = len;
    int e = gpu_mmap_obj(fd, addr, requested, &off, (lflags & 3) == MAP_SHARED ? &o : NULL);
    if (!e && !o) e = snd_mmap_obj(fd, requested, &off, (lflags & 3) == MAP_SHARED ? &o : NULL);
    if (e) return e;
    if (o) len = requested;  // a device mapping: only placement needs whole chunks
  }
  if (anon && (lflags & 3) == MAP_SHARED) {
    // First touch after a fork must still share the page, even at a fixed 4 KB offset. Its size the area's (Linux's
    // shmem object the mapping's): pages an mremap adds past it are SIGBUS
    sobj_t *ao = sobj_anon();
    ao->size = len;
    vma_add_obj(m, addr, addr + len, prot & 7, ao, 0, (addr | len) & (CH - 1) ? 1 : 0);
    vma_find(m, addr)->pad = len - PG_ROUND(requested);
    return addr;
  }
  if (!anon && (lflags & 3) == MAP_SHARED) {
    // the file's object (one a file, its phase the first mapping's): an area whose 16 KB chunks line up with its
    // chunks (its phase, from a chunk's start or placed so here) shares them whole. Any other is
    // a skew area, each page the object's own 4 KB page (vma_t), the same memory still
    uint64_t phase = (off - addr) & (CH - 1);
    if (!o) o = sobj_file(fd, phase);
    if (o) {
      // (whole chunks of its own: one fixed over part of a chunk could share it with a private neighbour's pages)
      int lined = phase == o->phase && ((!(addr & (CH - 1)) && !(len & (CH - 1))) || (lead && (addr & (CH - 1)) == lead));
      // (the object's offset of start: its chunk of va16, obj_off + va16 - start, when lined up)
      vma_add_obj(m, addr, addr + len, prot & 7, o, (uint64_t)((int64_t)off - sobj_base(o)), !lined);
      vma_find(m, addr)->pad = len - PG_ROUND(requested);
      vma_find(m, addr)->nowrite = nowrite;
      vma_find(m, addr)->noexec = noexec;
      vma_find(m, addr)->shared_mount = gm_shared_mount(fd, !nowrite);
      return addr;
    }
  }
  // shared, but no object for the file: its process's alone (README)
  if ((lflags & 3) == MAP_SHARED) unsupported_note(U_MMAP_SHARED, anon != 0, 0);
  int err = vma_add(m, addr, addr + len, prot & 7, lflags & 3, anon ? -1 : fd, off, filesz);
  if (!err && !anon) {
    vma_t *v = vma_find(m, addr);
    v->noexec = noexec;
    v->nowrite = nowrite;
  }
  return err ? err : (int64_t)addr;
}

// pthread_cond_timedwait until dl on time: the Mac's timer for it may fire late by a quarter of the wait (up
// to some 5 ms), more than Linux's timer slack (50 us) allows a futex's or a semaphore's timeout. Each wait aims
// that much short of dl, so its late end still comes before it; the last few microseconds waited out alone.
int cond_wait_until(pthread_cond_t *c, pthread_mutex_t *mu, const struct timespec *dl) {
  for (;;) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    int64_t left = (int64_t)(dl->tv_sec - now.tv_sec) * 1000000000 + (dl->tv_nsec - now.tv_nsec);
    if (left <= 0) return ETIMEDOUT;
    if (left > 86400ll * 1000000000) return pthread_cond_timedwait(c, mu, dl);
    int64_t early = left < 20000 ? 0 : left / 5 < 5000000 ? left / 5 : 5000000, aim = left - early;
    struct timespec rel = {(time_t)(aim / 1000000000), (long)(aim % 1000000000)};
    int r = pthread_cond_timedwait_relative_np(c, mu, &rel);
    if (r != ETIMEDOUT || !early) return r;
  }
}

vtask_t *task_new(proc_t *p, mm_t *m, regs_t *start, struct guest_fs *fs) {
  static uint64_t serials;
  vtask_t *t = calloc(1, sizeof *t);
  if (!t) return NULL;
  t->private_fs = fs;
  t->serial = __atomic_add_fetch(&serials, 1, __ATOMIC_RELAXED);
  t->proc = p;
  t->mm = m;
  __atomic_add_fetch(&m->users, 1, __ATOMIC_SEQ_CST);
  t->start = start;
  t->next = p->tasks;
  p->tasks = t;
  p->ntasks++;
  return t;
}

int task_start(vtask_t *t) {
  pthread_attr_t a;
  pthread_attr_init(&a);
  pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&a, t->fex ? 8 << 20 : 1 << 20);
  pthread_t th;
  int e = pthread_create(&th, &a, task_thread, t);
  pthread_attr_destroy(&a);
  if (e) { errno = e; return -11; }
  return 0;
}

proc_t *init_proc = 0;
static int container_status = -1;

// u's PR_SET_PDEATHSIG as it stands: none once its process's ids have changed since it was set (setuid's or
// setfsuid's, however far along its call is: their generation, read in a hold of dkl_ids_mu as the change made
// it, after proc_lock as exec takes them), as Linux's commit_creds clears it (proc_lock held)
int pdeath_live_locked(vtask_t *u) {
  pthread_mutex_lock(&dkl_ids_mu);
  uint32_t gen = u->ids.cred_gen;  // (its own: a thread's credentials, as Linux's)
  pthread_mutex_unlock(&dkl_ids_mu);
  if (u->pdeath_sig && u->pdeath_gen != gen) u->pdeath_sig = 0;
  return u->pdeath_sig;
}

// PR_SET_PDEATHSIG: p's thread tid (0: any of p's, the process ending) is gone; each child process it made
// whose threads asked for a signal then is sent it, as Linux sends it as the child is handed on. A child a
// thread of a process still running made is then another live thread's (as Linux hands it to one of the
// group), its signal sent again if that one ends too (proc_lock held; tid's task off p's list already)
static void pdeath_locked(proc_t *p, int tid) {
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (!q || q->parent != p || q->zombie || (tid && q->parent_tid != tid)) continue;
    for (vtask_t *u = q->tasks; u; u = u->next) {
      int sig = pdeath_live_locked(u);
      struct sinfo si = {0, guest_pid_local_locked(q, p->pid), (int32_t)p->ids.r_uid, 0, 0};  // SI_USER, from the parent going
      if (sig) signal_proc_from(q, sig, &si);
    }
    if (tid) q->parent_tid = p->tasks ? p->tasks->tid : 0;
  }
}

// SIGCHLD's of a child ended: CLD_EXITED and its code, CLD_KILLED (CLD_DUMPED) and its signal
static struct sinfo child_si(const proc_t *c) {
  int st = c->status, sig = st & 0x7f;
  struct sinfo si = {sig ? ((st & 0x80) ? 3 : 2) : 1, guest_pid_local_locked(c->parent, c->pid), (int32_t)c->ids.r_uid, sig ? sig : (st >> 8) & 0xff, 0};
  return si;
}
// its parent sent its exit signal (SIGCHLD), as Linux's exit_notify sends it: once it can be waited for, its
// threads all ended (one killed, exit_group's caller, may end after it has become a zombie): a WNOHANG wait the
// signal sets off finds it (tini's for its child, else waiting its next second out) (proc_lock held)
void parent_told(proc_t *p) {
  if (!guest_pid_init_ready_locked(p) || pt_told_first_locked(p)) return;
  proc_t *parent = p->parent;
  if (parent && parent->pidns && guest_pid_is_init(parent) && parent->exiting >= 2 && guest_pid_visible(parent, p)) {
    // The exiting namespace init drains these descendants itself. Its outer parent hears only
    // its eventual exit, after the last descendant has stopped and been reaped.
    if (guest_pid_init_ready_locked(parent) && parent->zombie && !parent->ntasks) parent_told(parent);
    return;
  }  // (traced: its tracer waits for it first, vm/ptrace.c)
  if (p->parent && p->exit_signal) { struct sinfo si = child_si(p); signal_proc_from(p->parent, p->exit_signal, &si); }
}
// the process is gone: wake its parent, hand its children to init (proc_lock held)
void proc_exit_locked(proc_t *p, int status) {
  if (p->zombie || p->exiting > 1) return;
  p->exiting = 2;
  p->status = status;
  for (vtask_t *t = p->tasks; t; t = t->next) if (t != self && !t->dead) { t->dead = 1; kick(t); }
  // futex waiters among them wake up on their own (they check dead)
  for (int b = 0; b < FBUCKETS; b++) { pthread_mutex_lock(&fq[b].lock); for (fwaiter_t *w = fq[b].head; w; w = w->next) fwaiter_kick(w); pthread_mutex_unlock(&fq[b].lock); }
  futex_pi_kick();
  reclock_wake();  // (and record lock waiters)
  ipc_exit(p);     // (SEM_UNDO, and IPC waiters)
  ipc_wake();
  files_put(p->files);
  p->files = NULL;
  for (int i = 0; i < MAXVTIMERS; i++) if (vtimers[i].used && vtimers[i].p == p) vtimer_free(i);
  pdeath_locked(p, 0);  // (every child's PR_SET_PDEATHSIG, as its parent goes)
  // the orphans' new parent: the nearest ancestor that is a subreaper and lives, else init
  guest_pid_exit_locked(p);
  proc_t *reaper = guest_pid_reaper_locked(p);
  for (proc_t *a = p->parent; a && a->pidns == p->pidns; a = a->parent) if (a->subreaper && !a->zombie && a->exiting < 2) { reaper = a; break; }
  for (int i = 0; i < MAXPROC; i++)
    if (procs[i] && procs[i]->parent == p) {
      procs[i]->parent = reaper;
      if (reaper && procs[i]->zombie && !procs[i]->ntasks && !procs[i]->reaped && procs[i]->exit_signal && !pt_held_locked(procs[i])) { struct sinfo si = child_si(procs[i]); signal_proc_from(reaper, procs[i]->exit_signal, &si); }  // (one already ended: its new parent told)
      procs[i]->parent_tid = procs[i]->parent && procs[i]->parent->tasks ? procs[i]->parent->tasks->tid : 0;  // (init's thread that took it)
    }
  p->zombie = 1;
  pidfd_exited_locked(p);  // (its pidfds readable)
  if (p->pid == p->sid) vm_pty_leader_ended(p->sid);
  vm_tty_session_ended(p->sid);  // (an exec's terminal let go with the last of its session)
  vfork_release(p);
  if (!p->ntasks) parent_told(p);  // (else when its last thread has ended: task_done)
  if (p == init_proc) container_status = status;
  pthread_cond_broadcast(&proc_cond);
}

static void task_done(vtask_t *t) {
  if (t->mm) {
    futex_exit(t);  // (its robust list before the tid is cleared, as Linux's mm_release)
    uint32_t zero = 0;
    int cleared = t->clear_tid && !user_write(t->mm, t->clear_tid, &zero, 4);
    // Clearing the tid can break COW. Publish the flush before waking a waiter: this task won't reenter.
    if (t->tlb_flush) __atomic_store_n(&t->mm->tlb_dirty, 1, __ATOMIC_RELEASE);
    if (cleared) {
      futex_wake(t->mm, t->clear_tid, 1, 0, ~0u);
      futex_wake(t->mm, t->clear_tid, 1, 1, ~0u);
    }
  }
  pthread_mutex_lock(&proc_lock);
  proc_t *p = t->proc;
  if (t->mport && pthread_equal(t->host, pthread_self())) cpu_thread_add(t->mport, &p->cpu[0], &p->cpu[1]);  // (its time the process keeps)
  for (vtask_t **pp = &p->tasks; *pp; pp = &(*pp)->next) if (*pp == t) { *pp = t->next; break; }
  if (!p->zombie) retarget_locked(t, ~t->blocked);
  pt_task_done_locked(t);
  pidfd_thread_done_locked(t);
  if (p->ntasks == 1) {  // the last: its capabilities and mask, the zombie's, as Linux shows them till it is reaped
    pthread_mutex_lock(&dkl_ids_mu); p->leader_caps = t->caps; pthread_mutex_unlock(&dkl_ids_mu);
    p->leader_blocked = t->blocked;
  }
  if (t->tid == p->pid && !t->superseded && p->ntasks > 1 && !p->zombie && !p->exiting) {  // the first thread, others running on
    p->leader_gone = 1;
    pthread_mutex_lock(&dkl_ids_mu); p->leader_caps = t->caps; pthread_mutex_unlock(&dkl_ids_mu);
    p->leader_blocked = t->blocked;
  }
  seccomp_drop(t);
  guest_ns_lookup_done_locked(t);
  guest_namespaces_drop_locked(&t->namespaces);
  task_fs_drop(t);
  session_leave_locked(t);
  if (--p->ntasks == 0 && !p->zombie) proc_exit_locked(p, p->exiting ? p->status : 0);
  else if (!p->ntasks) parent_told(p);  // (a zombie already: now one to be waited for)
  else if (!p->zombie) pdeath_locked(p, t->tid);  // (a thread's end: the children it made)
  pthread_cond_broadcast(&proc_cond);  // a waiter may have seen the zombie with this task still counted
  pthread_mutex_unlock(&proc_lock);
  vcpu_give(t);
  x86_stop(t);
  mm_put(t->mm);
  for (int k = 0; k < 33; k++) free(t->rtq[k].v);
  free(t->start);  // only non-NULL for a task whose host thread failed to start
  free(t);
}

static void task_run(vtask_t *t) {
  self = t;
  int retry = 0;  // the last exit was VCPU_RETRY
  int spilled = 0;
  int first = t->pt.tracer != NULL;  // (traced from its start: it stops before it runs)
  for (;;) {
    dkl_mm = t->mm;
    dkl_cwd = task_fs(t)->cwd;
    dkl_gcwd = task_fs(t)->gcwd;
    dkl_groot = task_fs(t)->root;
    dkl_ids_cur = &t->ids;
    dkl_pflags_cur = &t->proc->pflags;
    dkl_caps_cur = &t->caps;
    if (t->dead) return;
    if (first) { first = 0; spilled = 1; goto resume; }
    // (not on the way to an exception already taken, nor with a flush unfinished, which others may wait for: the
    // governor kicks it again)
    if (__atomic_load_n(&cpu_gate_state, __ATOMIC_SEQ_CST) == GATE_SHUT && !retry && !t->vcpu.flush_gen) {
      // (a signal is taken as it comes, without going in: a program that ends by it, or a stop, does not wait its
      // turn. One that interrupted x86 code has to go in first, to the block's end)
      int ready = !t->fex || spilled;
      cpu_gate_wait(t, ready);
      if (t->dead) return;
      if (ready && deliverable(t)) goto resume;
    }
    if (t->fex) {
      fex_step(t->fex, __atomic_load_n(&t->pt.step, __ATOMIC_RELAXED), &t->mm->lock);
      fex_enter(t->fex, &t->mm->lock);
      if (t->dead) return; // killed while waiting for the arena
    }
    uint64_t g0 = vm_stats ? now_ns() : 0;
    __atomic_store_n(&t->in_guest, 1, __ATOMIC_SEQ_CST);
    // (after counting itself in: memory.c frees waiting chunks at once only while no vCPU runs, every one
    // flushing before it runs again while some wait; a flush lost with a vCPU is asked again here too)
    __atomic_add_fetch(&vcpus_in_guest, 1, __ATOMIC_SEQ_CST);
    int gate = __atomic_load_n(&cpu_gate_state, __ATOMIC_SEQ_CST);
    if (gate == GATE_SHUT && !retry && !t->vcpu.flush_gen) {  // (shut since it was looked at: the kick may have come before)
      __atomic_sub_fetch(&vcpus_in_guest, 1, __ATOMIC_SEQ_CST);
      __atomic_store_n(&t->in_guest, 0, __ATOMIC_SEQ_CST);
      spilled = 0;  // (in the translation arena already, fex_enter: as one interrupted there, no stop or wait for long)
      continue;
    }
    if (gate != GATE_OPEN) cpu_gate_entered();
    // Not while going back in to hand the host an exception already taken: a flush now would return past it.
    // That runs no EL0 code, and the flush comes on the next entry.
    if (!retry) {
      uint64_t need = tlb_flush_needed(), must = tlb_flush_required(), done = tlb_flush_completed(), want = 0;
      if (done < need && tlb_flush_current() < need) want = need;
      if (done < must && must > want) want = must;
      // (a flush still pending from before then may be past its tlbi already: it begins again)
      if (t->vcpu.flush_gen < want) vcpu_flush(&t->vcpu, 0, ~0ull);
    }
    int step = t->fex ? t->pt.in_place : __atomic_load_n(&t->pt.step, __ATOMIC_RELAXED);
    if ((t->pt.dbg_gen | t->vcpu.debug) && !retry) pt_debug(t);
    if (step != t->vcpu.step && !retry) vcpu_step(&t->vcpu, step);
    vcpu_exit_t ex = vcpu_run(&t->vcpu);
    retry = ex.kind == VCPU_RETRY;
    __atomic_sub_fetch(&vcpus_in_guest, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&t->in_guest, 0, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&t->guest_runs, 1, __ATOMIC_SEQ_CST);
    uint64_t g1 = vm_stats ? now_ns() : 0;
    ST_ADD(st_guest, g1 - g0);
    spilled = 0;
    t->restartable = 0;
    t->pt.in_call = t->pt.set = 0;
    if (ex.kind != VCPU_EXCEPTION) {
      ST_ADD(st_ncancel, 1);
      if (ex.kind == VCPU_RETRY) continue;
      goto resume;
    }
    uint64_t esr = ex.esr, far = ex.far, pc = ex.pc;
    int ec = (int)(esr >> 26), kill_sig = 0;
    if (ec == 0x15) {  // svc
      if (t->fex) {
        int op = esr & 0xffff;
        // Misses and syscalls have already spilled to the frame. Only
        // the dispatcher arguments and its entry state need updating.
        int dispatch = op == 0x501 || op == 0x502;
        regs_t r;
        if (!dispatch) vcpu_get_regs(&t->vcpu, &r);
        pthread_mutex_lock(&t->mm->lock);
        kill_sig = fex_svc(t->fex, op, &r, &far, &t->mm->lock);
        pthread_mutex_unlock(&t->mm->lock);
        if (dispatch) {
          vcpu_set_x(&t->vcpu, 0, r.x[0]);
          if (r.x[0]) vcpu_set_x(&t->vcpu, 1, r.x[1]);
          vcpu_set_x(&t->vcpu, 28, r.x[28]);
          vcpu_set_sp(&t->vcpu, r.sp);
          vcpu_set_pc(&t->vcpu, r.pc);
        } else vcpu_set_regs(&t->vcpu, &r);
        // Measure through register restoration, including lock contention.
        // The syscall itself is timed separately below.
        if (vm_stats) {
          int i = op >= 0x501 && op <= 0x508 ? op - 0x500 : 0;
          ST_ADD(svc_n[i], 1);
          ST_ADD(svc_ns[i], now_ns() - g1);
        }
        spilled = op != 0x505 && op != 0x506 && op != 0x507;
        if (kill_sig) {
          int code = kill_sig >> 8;
          kill_sig &= 0xff;
          t->fault_sig = kill_sig; t->fault_code = code ? code : 1; t->fault_addr = far;
          if (vm_log) fprintf(stderr, "dockless: x86 signal %d at %#llx (svc %#x)\n", kill_sig, far, op);
          goto fault;
        }
        if (!spilled) goto resume;
        if (op != 0x502) {
          int ev = fex_event(t->fex);
          if (ev != FEX_BREAK) kill_sig = pt_ran(t, ev == FEX_RAN, far);
          else if (!(kill_sig = pt_ran(t, 0, far)) && !(kill_sig = pt_break(t, far))) fex_once(t->fex, 1);
          if (kill_sig) goto fault;
          goto resume;
        }
        if ((kill_sig = pt_ran(t, 0, far))) goto fault;  // (before the call, not made yet)
      }
      int skip = 0;
      if (__atomic_load_n(&t->pt.sys, __ATOMIC_RELAXED)) {
        skip = pt_syscall(t, 0);
        if (pt_killed(t)) goto resume;  // (the call not made)
      }
      t->pt.in_call = 1;
      int done = skip ? 0 : vm_syscall(t);
      if (vm_stats) {
        uint64_t d = now_ns() - g1;
        int nr = t->last_nr >= 0 && t->last_nr < 460 ? t->last_nr : 0;
        ST_ADD(st_nsys, 1); ST_ADD(st_sys, d); ST_ADD(st_sys_ns[nr], d); ST_ADD(st_sys_n[nr], 1);
        if (nr == 220) { ST_ADD(st_nfork, 1); ST_ADD(st_fork, d); }
        if (nr == 221) { ST_ADD(st_nexec, 1); ST_ADD(st_exec, d); }
      }
      if (done) return;
      if (__atomic_load_n(&t->pt.sys, __ATOMIC_RELAXED)) pt_syscall(t, 1);
      if (t->vcpu.step || __atomic_load_n(&t->pt.step, __ATOMIC_RELAXED)) pt_step(t, 0, 0);  // (the instruction stepped)
    } else if (ec == 0x24 && (esr & 0x3F) == 0x21) {  // alignment: an access the CPU will not split, not paging
      uint64_t bad = far;
      int code = 0;
      int r = t->fex ? align_emulate(t, pc, &bad, &code) : -ENOSYS;
      if (r == -EINTR) { pt_watch_exit(t, pc, 0, bad); r = 0; }
      if (r == -EFAULT) { kill_sig = 11; t->fault_sig = 11; t->fault_addr = bad; t->fault_code = code; }  // (the page that failed)
      else if (r == -EINVAL) { kill_sig = 11; t->fault_sig = 11; t->fault_addr = 0; t->fault_code = 0x80; }  // x86's #GP: SI_KERNEL
      else if (r && t->fex) {  // (FEX's code: an access it should not have made)
        kill_sig = 11; t->fault_sig = 11; t->fault_addr = far;
        pthread_mutex_lock(&t->mm->lock);
        t->fault_code = vma_find(t->mm, far) ? 2 : 1;
        pthread_mutex_unlock(&t->mm->lock);
      } else if (r) { kill_sig = 7; t->fault_sig = 7; t->fault_code = 1; t->fault_addr = far; }  // SIGBUS, BUS_ADRALN, as Linux
      if (kill_sig && (vm_log || t->proc->act[kill_sig].handler <= 1)) {
        uint32_t insn = 0;
        if (insn_at(t->mm, pc, &insn)) insn = 0;
        fprintf(stderr, "dockless: pid %d: unaligned access at %#llx (pc %#llx, esr %#llx, instruction %08x)\n", t->proc->pid, far, pc, esr, insn);
      }
    } else if (ec == 0x24 || ec == 0x20) {  // data or instruction abort
      int write = ec == 0x24 && (esr & (1 << 6)) && !(esr & (1 << 8));
      // Decide si_code while the mapping that denied the access is still current.
      pthread_mutex_lock(&t->mm->lock);
      int faulted = (t->fex && ec == 0x20) || far >= VA_SIZE ? -EFAULT : fault_in_locked(t->mm, far, write);
      if (faulted) t->fault_code = far < VA_SIZE && vma_find(t->mm, far) ? 2 : 1;  // SEGV_ACCERR, SEGV_MAPERR
      pthread_mutex_unlock(&t->mm->lock);
      ST_ADD(st_nfault, 1); ST_ADD(st_fault, now_ns() - g1);
      if (faulted == FAULT_SIGBUS) {  // past a shared file's end or its object's size: SIGBUS, BUS_ADRERR, as Linux
        kill_sig = 7;
        t->fault_sig = 7; t->fault_code = 2; t->fault_addr = far;
        if (vm_log || (t->proc->act[7].handler <= 1))
          fprintf(stderr, "dockless: pid %d: bus error at %#llx past the end of a shared mapping's object (pc %#llx)\n", t->proc->pid, far, pc);
      } else if (faulted) {
        kill_sig = 11;
        t->fault_sig = 11; t->fault_addr = far;
        if (vm_log || (t->proc->act[11].handler <= 1))
          fprintf(stderr, "dockless: pid %d: segmentation fault at %#llx (pc %#llx, esr %#llx)\n", t->proc->pid, far, pc, esr);
      }
    } else if (ec == 0x18 && (esr & 1) && ((esr >> 20) & 3) == 3 && !((esr >> 14) & 7) && !((esr >> 10) & 15)) {
      // MRS of an ID register, which Linux emulates for EL0: the vCPU's own value
      int op2 = (esr >> 17) & 7, crm = (esr >> 1) & 15, rt = (esr >> 5) & 31;
      uint64_t v = vcpu_read_id(&t->vcpu, crm, op2);
      if (rt != 31) vcpu_set_x(&t->vcpu, rt, v);
      vcpu_set_pc(&t->vcpu, pc + 4);
      if (t->vcpu.step) pt_step(t, 2, pc + 4);
    } else if (ec == 0x34 && t->fex) pt_watch_exit(t, pc, esr, far);
    else if (ec == 0x32 && t->fex) { t->pt.in_place = 0; fex_poll(t->fex); }  // (past the access: on to the block's end)
    else if (ec == 0x32) pt_step(t, 2, pc);  // an instruction run, let go on to the next (vcpu_step)
    else if (ec == 0x30 || ec == 0x34) { kill_sig = 5; t->fault_sig = 5; t->fault_code = 4; t->fault_addr = ec == 0x30 ? pc : far; }  // TRAP_HWBKPT
    else if (ec == 0x3C) { kill_sig = 5; t->fault_sig = 5; t->fault_code = 1; t->fault_addr = pc; }  // brk: SIGTRAP
    else if (ec == 0x22 || ec == 0x26) { kill_sig = 7; t->fault_sig = 7; t->fault_code = 1; t->fault_addr = ec == 0x22 ? pc : vcpu_sp(&t->vcpu); }  // misaligned pc or sp: SIGBUS at it, as Linux
    else {
      uint32_t insn = 0;
      if (user_read(t->mm, pc, &insn, 4)) insn = 0;
      kill_sig = 4;
      t->fault_sig = 4; t->fault_code = 1; t->fault_addr = pc;  // ILL_ILLOPC
      if (vm_log || (t->proc->act[4].handler <= 1))
        fprintf(stderr, "dockless: pid %d: exception class %#x at %#llx (esr %#llx, instruction %08x)\n", t->proc->pid, ec, pc, esr, insn);
    }
  fault:
    if (kill_sig && t->fex && !spilled) {
      regs_t r;
      vcpu_get_regs(&t->vcpu, &r);
      pthread_mutex_lock(&t->mm->lock);
      fex_spill(t->fex, &r);
      pthread_mutex_unlock(&t->mm->lock);
      vcpu_set_regs(&t->vcpu, &r);
      spilled = 1;
    }
    if (kill_sig) {  // a synchronous signal: to its handler if there is one, else the process ends
      pthread_mutex_lock(&proc_lock);
      proc_t *p = t->proc;
      uint64_t h = p->act[kill_sig].handler;
      if (h > 1 && !(t->blocked & SIGBIT(kill_sig))) {
        t->pending |= SIGBIT(kill_sig);
        pthread_mutex_unlock(&proc_lock);
      } else if (t->pt.tracer) {  // its tracer sees it first; then its default, blocked or ignored (Linux's force_sig)
        if (h == 1 || (t->blocked & SIGBIT(kill_sig))) p->act[kill_sig].handler = 0;
        t->blocked &= ~SIGBIT(kill_sig);
        t->pending |= SIGBIT(kill_sig);
        pthread_mutex_unlock(&proc_lock);
      } else {
        p->exiting = 1; proc_exit_locked(p, kill_sig); pthread_mutex_unlock(&proc_lock);
        return;
      }
    }
  resume:
    if (t->dead) return;
    // deliverable() includes job stops. Poll first if the task would
    // otherwise park with a return PC in the translation arena.
    if ((!t->fex || spilled) && stop_wait(t)) return;
    // a kick interrupted the call but nothing is to be handled: run it again. (A call the host keeps ending with
    // EINTR, no signal behind it: given the EINTR after a thousand runs in a row, not run for ever.)
    if (t->restartable && !deliverable(t) && ++t->reruns > 1000) t->restartable = 0;
    if (t->restartable && !deliverable(t)) {
      if (t->fex) fex_restart(t->fex);
      else {
        vcpu_set_pc(&t->vcpu, vcpu_pc(&t->vcpu) - 4);
        vcpu_set_x(&t->vcpu, 0, t->orig_x0);
      }
      t->restartable = 0;
      if (t->in_suspend) {  // (the mask the call puts in place itself: its caller's again)
        pthread_mutex_lock(&proc_lock);
        set_blocked_locked(t, t->suspend_mask); t->in_suspend = 0;
        pthread_mutex_unlock(&proc_lock);
      }
    }
    if (t->fex && !spilled) {
      // An asynchronous kick may have interrupted a block or an ABI helper.
      if (deliverable(t)) fex_poll(t->fex);
      goto flush;
    }
    int dv = deliver(t);
    if (dv == 1) return;
    if (dv >= 2) goto resume;  // stopped: wait; or no handler run: the interrupted call runs again
  flush: {
    // (its own changes, after the last of them; the mm's from a thread not a task's, their range unknown)
    int dirty = __atomic_exchange_n(&t->mm->tlb_dirty, 0, __ATOMIC_ACQ_REL);
    if (t->tlb_flush | dirty) {
      int known = t->tlb_flush && !dirty;
      t->tlb_flush = 0;
      vcpu_flush(&t->vcpu, known ? t->tlb_lo : 0, known ? t->tlb_hi : ~0ull);
    }
  }
  }
}

static void *task_thread(void *arg) {
  vtask_t *t = arg;
  pthread_mutex_lock(&proc_lock);  // clone publishes PID and CHILD_SETTID before the guest can start
  pthread_mutex_unlock(&proc_lock);
  self = t;
  t->host = pthread_self();
  t->mport = cpu_thread_self();
  vcpu_take(t, t->start);
  free(t->start);
  t->start = NULL;
  task_run(t);
  task_done(t);
  return NULL;
}

// 16 bytes of guest memory at va (16-aligned: in one page) through the page tables, no fault taken: 1, or 0
// where nothing is (the SIGINFO dump's: a handler's, which may not take the mm's lock or fault)
static int peek16(mm_t *m, uint64_t va, uint64_t out[2]) {
  if (va >= VA_SIZE) return 0;
  uint64_t *e = pte_walk(m, m->root, va, 0);
  uint64_t entry = e ? __atomic_load_n(e, __ATOMIC_RELAXED) : 0;
  if (!has_frame(entry)) return 0;
  memcpy(out, (char *)pa_host(entry & PTE_ADDR) + (va & (PG - 1)), 16);
  return 1;
}

// SIGINFO (^T): what every process and thread is doing
static void vm_dump(int sig) {
  (void)sig;
  fprintf(stderr, "[dockless] vcpus free %d\n", vcpu_free);
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];
    if (!p) continue;
    fprintf(stderr, "[dockless] pid %d ppid %d zombie %d exiting %d tasks %d\n", p->pid, p->parent ? p->parent->pid : 0, p->zombie, p->exiting, p->ntasks);
    for (vtask_t *t = p->tasks; t; t = t->next) {
      fprintf(stderr, "[dockless]   tid %d dead %d vcpu %d %s %d\n", t->tid, t->dead, t->has_vcpu, t->in_call ? "in call" : "last call", t->last_nr);
      if ((t->has_vcpu && !t->in_call) || !t->mm) continue;
      // one in a call or parked: where it is, and its callers by the frame records x29 links
      uint64_t pc = t->has_vcpu ? t->ctx.pc : t->parked.pc, lr = t->has_vcpu ? t->ctx.x[30] : t->parked.x[30];
      fprintf(stderr, "[dockless]     pc %llx lr %llx", (unsigned long long)pc, (unsigned long long)lr);
      uint64_t fp = t->has_vcpu ? t->ctx.x[29] : t->parked.x[29], rec[2];
      for (int k = 0; k < 32 && fp && !(fp & 15) && peek16(t->mm, fp, rec); k++, fp = rec[0])
        fprintf(stderr, " %llx", (unsigned long long)rec[1]);
      fprintf(stderr, "\n");
    }
  }
}

// The rest of a process made from outside, the container's first or an exec's (vm/exec.c): p in procs with its
// pid, fds, working directory and ids; path loaded and its first thread started. 0, or setup_exec's error (p
// with no address space then)
int proc_launch(proc_t *p, const char *path, char **argv, char **envp) {
  pthread_mutex_lock(&proc_lock);
  struct guest_fs *fs = guest_fs_copy(&p->fs);
  pthread_mutex_unlock(&proc_lock);
  if (!fs) return -ENOMEM;
  mm_t *m = mm_new();  // (the process's once loaded: till then no /proc reader walks it)
  const char *was_cwd = dkl_cwd, *was_gcwd = dkl_gcwd, *was_root = dkl_groot;
  dkl_cwd = fs->cwd;
  dkl_gcwd = fs->gcwd;
  dkl_groot = fs->root;
  uint64_t entry, sp;
  char ran[4096];  // what was loaded (for a script, its interpreter), whole until /proc normalizes it
  int r = setup_exec(m, path, argv, envp, &entry, &sp, &p->ids, ran, sizeof ran);
  if (!r) exe_canon(fs->cwd, fs->gcwd, ran, sizeof ran);
  dkl_cwd = was_cwd; dkl_gcwd = was_gcwd; dkl_groot = was_root;
  if (r) { guest_fs_put(fs); mm_put(m); return r; }
  p->x86 = m->x86;
  regs_t *start = calloc(1, sizeof *start);
  if (!start) { guest_fs_put(fs); mm_put(m); return -ENOMEM; }
  start->sp = sp; start->pc = entry;
  pthread_mutex_lock(&proc_lock);
  p->mm = m;
  proc_set_args_cwd(p, fs->cwd, fs->gcwd, ran, path, argv, envp);
  p->start_ns = mono_ns();
  vtask_t *t = task_new(p, m, start, fs);  // m's first reference stays with the process
  if (!t) {
    p->mm = NULL;
    pthread_mutex_unlock(&proc_lock);
    guest_fs_put(fs); free(start); mm_put(m);
    return -ENOMEM;
  }
  if (m->x86) x86_start(t, start, NULL, 0, 0, 0);
  t->tid = p->pid;
  t->ids = p->ids;
  t->caps = *sys_caps();  // (its bounding set)
  ids_exec_caps_f(&p->ids, &t->caps, exec_file_caps());  // (as the exec gives them, setup_exec's on this thread)
  __atomic_store_n(&p->pflags.undumpable, exec_took_setid() != 0, __ATOMIC_RELAXED);  // (not dumpable, as do_execve_path's)
  sched_init(t);
  seccomp_start(t);  // (its profile, before it runs)
  pthread_mutex_unlock(&proc_lock);
  if (task_start(t)) {  // no thread for it: ended as a process SIGKILL ended (its task gone, as its own end takes it)
    pthread_mutex_lock(&proc_lock);
    p->exiting = 1;
    p->status = 9;
    pthread_mutex_unlock(&proc_lock);
    task_done(t);
    return -11;
  }
  return 0;
}

// The first process's directory through the mounts, for PATH lookup and startup.
void vm_initial_cwd(const char *workdir, char *host, char *guest) {
  char hc[4096], gc[4096];
  if (!getcwd(hc, sizeof hc)) strlcpy(hc, "/", sizeof hc);
  if (workdir) strlcpy(gc, workdir, sizeof gc);
  else sys_host_to_guest(hc, gc, sizeof gc);
  if (sys_chdir_path(gc, host, guest)) {
    strlcpy(host, hc, 4096);
    strlcpy(guest, gc, 4096);
  }
}

// Runs path as the container's first process in a fresh VM, sys/ already set up (root, ids,
// network); returns its exit status the way a shell reports it.
int vm_start(const char *path, char **argv, char **envp, const char *host, const char *guest) {
  if (getenv("DOCKLESS_DEBUG")) dkl_debug = 1;
  if (getenv("DOCKLESS_VMLOG")) vm_log = atoi(getenv("DOCKLESS_VMLOG")) > 0 ? atoi(getenv("DOCKLESS_VMLOG")) : 1;
  if (getenv("DOCKLESS_STATS")) vm_stats = 1;
  signal(SIGINFO, vm_dump);
  dkl_proc_hook = vm_proc;
  dkl_fd_hook = vm_fd;
  dkl_tee_hook = vm_teed;
  dkl_anon_hook = vm_anon_fd;
  dkl_adopt_hook = vm_adopt;
  dkl_rights_hook = peercred_rights;
  vm_init();
  futex_init();
  fd_tables_init();
  proc_t *p = proc_new_external();
  if (!p) return vm_launch_error(STDERR_FILENO, path, -12, 0);
  strlcpy(p->cwd, host, sizeof p->cwd);
  strlcpy(p->gcwd, guest, sizeof p->gcwd);
  int fds[3];
  for (int k = 0; k < 3; k++) fds[k] = dup(k);
  pthread_mutex_lock(&proc_lock);
  int r = proc_register_locked(p, fds);
  if (r) proc_discard_locked(p);
  else init_proc = p;
  pthread_mutex_unlock(&proc_lock);
  if (r) return vm_launch_error(STDERR_FILENO, path, r, 0);
  host_signals(dkl_tty_path() != NULL);
  host_control();
  cpu_quota_changed();
  r = proc_launch(p, path, argv, envp);
  if (r) {
    dkl_cwd = dkl_gcwd = dkl_groot = NULL;
    pthread_mutex_lock(&proc_lock);
    init_proc = NULL;
    proc_discard_locked(p);
    pthread_mutex_unlock(&proc_lock);
    return vm_launch_error(STDERR_FILENO, path, r, 0);
  }
  vm_exec_serve();  // (docker exec's: vm/exec.c)
  pthread_mutex_lock(&proc_lock);
  while (container_status < 0) pthread_cond_wait(&proc_cond, &proc_lock);
  int st = container_status;
  pthread_mutex_unlock(&proc_lock);
  gpu_drain();
  stats_print();
  return (st & 0x7f) ? 128 + (st & 0x7f) : (st >> 8) & 255;
}

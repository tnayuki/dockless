// /proc for the VM's processes (sys/ keeps the rest: meminfo, cpuinfo, sys/...).
#include "vm.h"

static FILE *proc_file(const char *dir, int pid, const char *name, char *out);
static void maps_lines(FILE *f, proc_t *p, int smaps);
static uint64_t proc_rss_pages(proc_t *p);
static proc_t *dump_target(int h);

static const char *proc_entries[] = {"cmdline", "comm", "environ", "maps", "smaps", "stat", "statm", "status", "cgroup", "mountinfo", "mounts", "oom_score_adj", "limits", "coredump_filter", NULL};
static const char *proc_root;  // the directory vm_proc writes into, once it has

// coredump_filter's writes, as Linux takes one (kstrtouint_from_user, base 0): up to 66 bytes, an optional
// +, digits (0x hex, 0 octal), one optional trailing newline; 0 and the value, or -EINVAL, -ERANGE
int dump_filter_parse(const char *buf, size_t n, uint32_t *out) {
  char b[67];
  if (n > sizeof b - 1) n = sizeof b - 1;
  memcpy(b, buf, n);
  b[n] = 0;
  const char *s = b[0] == '+' ? b + 1 : b;
  unsigned base = 10;
  int prefixed = s[0] == '0' && (s[1] == 'x' || s[1] == 'X');  // (s[2] then is a byte of the write, or its end)
  if (prefixed && ((s[2] >= '0' && s[2] <= '9') || (s[2] >= 'a' && s[2] <= 'f') || (s[2] >= 'A' && s[2] <= 'F'))) { base = 16; s += 2; }
  else if (s[0] == '0') base = 8;
  unsigned long long v = 0;
  const char *d = s;
  for (; *d; d++) {
    unsigned c = *d >= '0' && *d <= '9' ? (unsigned)(*d - '0') : *d >= 'a' && *d <= 'f' ? (unsigned)(*d - 'a' + 10) : *d >= 'A' && *d <= 'F' ? (unsigned)(*d - 'A' + 10) : 99;
    if (c >= base) break;
    if (v > (0xffffffffull - c) / base) return -ERANGE;
    v = v * base + c;
  }
  if (d == s) return -EINVAL;
  if (*d == '\n') d++;
  if (*d) return -EINVAL;
  *out = (uint32_t)v;
  return 0;
}

// host fds open on a process's coredump_filter: that process's pid, so their writes set its filter as Linux
// does on each write (the file, written out fresh on each lookup, only shows it); proc_lock held
int proc_dump_fd[HREF_MAX];
static int8_t dump_fd_mode[HREF_MAX];  // what the guest opened it for (O_ACCMODE + 1; 0: the host fd's own)
static uint64_t dump_fd_start[HREF_MAX];  // and that process's start: one with its pid again later is another
int proc_dump_fds;  // how many there are (atomic): none, and a write need not look
static __thread int dump_looked;  // this thread's lookups went through a coredump_filter since it was cleared
int proc_dump_looked(int clear) { int was = dump_looked; if (clear) dump_looked = 0; return was; }
// /dev/fd/N of a coredump_filter: its file opened anew for the call (the open of /dev/fd/<that> then a
// description of its own, not N's), the open noted as one of it; -2 for another fd. proc_lock held.
int proc_dump_reopen(int h) {
  // (an open's lookup only: an fd sent in SCM_RIGHTS, say, goes as itself)
  if (h < 0 || h >= HREF_MAX || !proc_dump_fd[h] || !proc_root || !self || self->last_nr != 56) return -2;
  if (!dump_target(h)) return -2;  // its process gone: the fd itself (it answers ESRCH), not another's with that pid
  char path[4096];
  snprintf(path, sizeof path, "%s/%d/coredump_filter", proc_root, proc_dump_fd[h]);
  // with the access the open asks for (it is that open's lookup): what the guest opened it for is the host's
  // too, kept wherever the fd goes (SCM_RIGHTS)
  int acc = (int)(self->ctx.x[2] & 3);
  int d = open(path, (acc == 1 ? O_WRONLY : acc == 0 ? O_RDONLY : O_RDWR) | O_NOFOLLOW | O_CLOEXEC);
  if (d < 0) return -2;
  int c = call_dup_locked(d);  // (closed when the call ends)
  close(d);
  dump_looked = 1;
  return c;
}
int proc_noted_open(int h) {  // its process's pid, 0 when h is not one
  char path[PATH_MAX], want[PATH_MAX];
  int pid;
  if (h < 0 || h >= HREF_MAX || !proc_root || fcntl(h, F_GETPATH, path) < 0) return 0;
  size_t l = strlen(proc_root);
  if (strncmp(path, proc_root, l) || path[l] != '/' || sscanf(path + l + 1, "%d/", &pid) != 1 || pid <= 0) return 0;
  snprintf(want, sizeof want, "%s/%d/coredump_filter", proc_root, pid);
  if (strcmp(path, want)) return 0;
  proc_t *p = proc_by_pid(pid);
  if (!p) return 0;
  if (!proc_dump_fd[h]) __atomic_add_fetch(&proc_dump_fds, 1, __ATOMIC_RELAXED);
  proc_dump_fd[h] = pid;
  dump_fd_start[h] = p->start_ns;
  return pid;
}

// coredump_filter's file: written in place, and only when the value changes, so it keeps its inode (an fd being
// opened on it is still the file vm_proc's path names, for proc_noted_open)
static int dump_filter_file(proc_t *p, const char *dir, char *out) {
  char want[16], now[16];
  int l = snprintf(want, sizeof want, "%08x\n", p->dump_filter);
  snprintf(out, 4096, "%s/%d", dir, p->pid);
  mkdir(out, 0700);
  snprintf(out, 4096, "%s/%d/coredump_filter", dir, p->pid);
  int fd = open(out, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
  if (fd < 0) return -2;
  ssize_t n = read(fd, now, sizeof now);
  if (n != l || memcmp(now, want, (size_t)l)) {
    if (ftruncate(fd, 0) || pwrite(fd, want, (size_t)l, 0) != l) { close(fd); return -2; }
  }
  close(fd);
  return 0;
}
int proc_under_root(int h) {  // h is a directory of /proc's (an open /proc/<pid>, say)
  char path[PATH_MAX];
  size_t l = proc_root ? strlen(proc_root) : 0;
  return l && fcntl(h, F_GETPATH, path) >= 0 && !strncmp(path, proc_root, l) && (path[l] == '/' || !path[l]);
}
void proc_dump_mode(int h, int mode) { if (h >= 0 && h < HREF_MAX && proc_dump_fd[h]) dump_fd_mode[h] = (int8_t)(mode + 1); }
static int dump_mode_of(int h) { return dump_fd_mode[h] ? dump_fd_mode[h] - 1 : fcntl(h, F_GETFL) & O_ACCMODE; }
// a host path under /proc's directory: the rest of it ("" for that directory), or NULL
const char *proc_root_rel(const char *path) {
  size_t l = proc_root ? strlen(proc_root) : 0;
  return l && !strncmp(path, proc_root, l) && (path[l] == '/' || !path[l]) ? path + l : NULL;
}
void proc_closed_fd(int h) {
  if (h >= 0 && h < HREF_MAX) dump_fd_mode[h] = 0;
  if (h >= 0 && h < HREF_MAX && proc_dump_fd[h]) { proc_dump_fd[h] = 0; __atomic_sub_fetch(&proc_dump_fds, 1, __ATOMIC_RELAXED); }
}
// the process h's coredump_filter is of, if it is still there (not another with its pid since)
static proc_t *dump_target(int h) {
  proc_t *p = proc_by_pid(proc_dump_fd[h]);
  return p && p->start_ns == dump_fd_start[h] ? p : NULL;
}
// a read of up to n bytes from offset off of h, if h is a coredump_filter: 1, with its result in *r (its
// process's filter as it is now, not the file as it was written out)
int proc_dump_read(int h, uint64_t off, char *buf, size_t n, int64_t *r) {
  if (h < 0 || h >= HREF_MAX || !proc_dump_fd[h]) return 0;
  if (dump_mode_of(h) == O_WRONLY) { *r = -EBADF; return 1; }  // not open for reading
  proc_t *p = dump_target(h);
  if (!p) { *r = -ESRCH; return 1; }
  char now[16];
  int l = snprintf(now, sizeof now, "%08x\n", p->dump_filter);
  size_t got = off < (uint64_t)l ? (size_t)l - (size_t)off : 0;
  if (got > n) got = n;
  memcpy(buf, now + off * (off < (uint64_t)l), got);
  *r = (int64_t)got;
  return 1;
}
// a write of n bytes at buf to h, if h is a coredump_filter: 1, with its result in *r
int proc_dump_write(int h, const char *buf, size_t n, int64_t *r) {
  if (h < 0 || h >= HREF_MAX || !proc_dump_fd[h]) return 0;
  if (dump_mode_of(h) == O_RDONLY) { *r = -EBADF; return 1; }  // not open for writing
  proc_t *p = dump_target(h);
  uint32_t v;
  int e = dump_filter_parse(buf, n, &v);
  if (e) *r = e;
  else if (!p) *r = -ESRCH;  // the process is gone
  else { p->dump_filter = v & 0x1ff; *r = (int64_t)n; }
  return 1;
}
// /proc/thread-self/status: a file of the calling thread's own, so a sibling thread's lookup does not
// replace it before it is opened; beside the /proc directory (dir-threads/<tid>-status), not in it, where
// it would make a partial /proc/<pid>/task. Threads gone have theirs removed. proc_lock held.
static FILE *thread_file(const char *dir, int tid, char *out) {
  char d[4096];
  snprintf(d, sizeof d, "%s-threads", dir);
  mkdir(d, 0700);
  DIR *dd = opendir(d);
  struct dirent *de;
  while (dd && (de = readdir(dd))) {
    int t = atoi(de->d_name), live = 0;
    if (t <= 0) continue;
    for (int i = 0; !live && i < MAXPROC; i++) for (vtask_t *k = procs[i] ? procs[i]->tasks : NULL; k && !live; k = k->next) live = k->tid == t;
    if (!live) { char x[4096]; snprintf(x, sizeof x, "%s/%s", d, de->d_name); unlink(x); }
  }
  if (dd) closedir(dd);
  snprintf(out, 4096, "%s/%d-status", d, tid);
  unlink(out);
  int fd = open(out, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  return fd < 0 ? NULL : fdopen(fd, "w");
}

static FILE *proc_file(const char *dir, int pid, const char *name, char *out) {
  int known = !strcmp(name, "x");
  for (int k = 0; !known && proc_entries[k]; k++) known = !strcmp(name, proc_entries[k]);
  if (!known) return NULL;  // nothing else is made, so no name reaches the host path
  snprintf(out, 4096, "%s/%d", dir, pid);
  mkdir(out, 0700);
  snprintf(out, 4096, "%s/%d/%s", dir, pid, name);
  unlink(out);
  return fopen(out, "w");
}

static void maps_lines(FILE *f, proc_t *p, int smaps) {
  mm_t *m = p->mm;
  if (!m) return;
  pthread_mutex_lock(&m->lock);
  for (vma_t *v = m->vmas; v; v = v->next) {
    char path[4096] = "";
    if (v->fd >= 0) sys_fd_guest(v->fd, path, sizeof path);  // (a memfd's "/memfd:NAME (deleted)" too)
    else if (v->start <= STACK_TOP - 1 && v->end >= STACK_TOP) strcpy(path, "[stack]");
    else if (v->start >= m->brk_base && v->start < PG_ROUND(m->brk_cur) + PG) strcpy(path, "[heap]");
    else if (v->tramp) strcpy(path, "[vdso]");
    fprintf(f, "%010llx-%010llx %c%c%c%c %08llx 00:00 0 %s%s\n", v->start, v->end, v->prot & PROT_READ ? 'r' : '-', v->prot & PROT_WRITE ? 'w' : '-',
            v->prot & PROT_EXEC ? 'x' : '-', v->flags & MAP_SHARED ? 's' : 'p', v->fd >= 0 ? v->off : 0, path[0] ? "                          " : "", path);
    if (!smaps) continue;
    uint64_t rss = 0, shared = 0;
    for (uint64_t va = v->start; va < v->end; va += PG) {
      uint64_t nx = pte_skip(m, va);  // no table here: as far as one is missing (a reservation of terabytes)
      if (nx != va) { va = nx - PG; continue; }
      if (!(va & (CH - 1)) && !chunk_of(m, va, NULL)) { va += CH - PG; continue; }
      uint64_t *e = pte_walk(m, m->root, va, 0);
      if (!has_frame(*e)) continue;
      rss++;
      if (*refs(CH_TRUNC((*e & PTE_ADDR) - RAM_IPA) + RAM_IPA) > 1) shared++;
    }
    fprintf(f, "Size: %llu kB\nKernelPageSize: 4 kB\nMMUPageSize: 4 kB\nRss: %llu kB\nPss: %llu kB\nShared_Clean: 0 kB\nShared_Dirty: %llu kB\n"
               "Private_Clean: 0 kB\nPrivate_Dirty: %llu kB\nReferenced: %llu kB\nAnonymous: %llu kB\nSwap: 0 kB\nSwapPss: 0 kB\nLocked: 0 kB\n",
            (v->end - v->start) / 1024, rss * 4, (rss - shared) * 4 + shared * 2, shared * 4, (rss - shared) * 4, rss * 4, v->fd >= 0 ? 0 : rss * 4);
  }
  pthread_mutex_unlock(&m->lock);
}

static uint64_t proc_rss_pages(proc_t *p) {
  uint64_t n = 0;
  if (!p->mm) return 0;
  for (vma_t *v = p->mm->vmas; v; v = v->next)
    for (uint64_t va16 = CH_TRUNC(v->start); va16 < v->end; va16 += CH) {
      uint64_t *e = pte_walk(p->mm, p->mm->root, va16, 0);
      if (!e) { va16 = pte_skip(p->mm, va16) - CH; continue; }
      for (int k = 0; k < 4; k++) if (has_frame(e[k])) n++;
    }
  return n;
}

static void stat_line(FILE *f, int pid, const char *comm, char state, int ppid, int pgid, int sid, int nth, uint64_t start_ns, uint64_t vsize, uint64_t rss) {
  fprintf(f, "%d (%.15s) %c %d %d %d 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 %d 0 %llu %llu %llu 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
          pid, comm, state, ppid, pgid, sid, nth, start_ns / 10000000, vsize, rss);
}
// (groups: the supplementary ones, as Linux lists them after Gid, each followed by a space; none for another
// engine's process, which does not publish them)
static void status_lines(FILE *f, int pid, int tid, const char *comm, char state, int ppid, const uint32_t *u, const uint32_t *g, const struct dkl_ids *groups, uint64_t lck_kb, uint64_t rss_kb, int nth) {
  fprintf(f, "Name:\t%.15s\nState:\t%s\nTgid:\t%d\nPid:\t%d\nPPid:\t%d\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
          comm, state == 'Z' ? "Z (zombie)" : state == 'T' ? "T (stopped)" : "S (sleeping)", pid, tid, ppid, u[0], u[1], u[2], u[3], g[0], g[1], g[2], g[3]);
  if (groups) {
    fputs("Groups:\t", f);
    for (uint32_t k = 0; k < groups->ngroups; k++) fprintf(f, "%u ", groups->groups[k]);
    fputc('\n', f);
  }
  fprintf(f, "VmLck:\t%llu kB\nVmRSS:\t%llu kB\nThreads:\t%d\n", lck_kb, rss_kb, nth);
}
// the files whose contents are the same for every process
static int fixed_file(FILE *f, const char *name) {
  if (!strcmp(name, "cgroup")) fputs("0::/\n", f);
  else if (!strcmp(name, "mountinfo")) fputs("1 0 0:1 / / rw - overlay overlay rw\n", f);
  else if (!strcmp(name, "mounts")) fputs("overlay / overlay rw 0 0\n", f);
  else if (!strcmp(name, "oom_score_adj")) fputs("0\n", f);
  else return 0;
  return 1;
}

// another engine's process on the root (docker exec's, or the main one's): what it published of itself
// (vm/peers.c). Its memory, open files and working directory are that engine's: not shown.
// thread t of process p (proc_lock held; t NULL: none, its fields 0): its signals, as Linux shows them after
// Threads (its pending and blocked, the process's pending, those ignored and those caught; SigQ the signals
// queued for p's real user, each process's and each thread's, a signal once per queue), its capabilities (as
// setuid and its kin left them: sys/identity.c), and its priorities (vm/sched.c)
void thread_state_of(proc_t *p, vtask_t *t, struct thread_state *s) {
  memset(s, 0, sizeof *s);
  s->umax = 1024;
  pthread_mutex_lock(&dkl_ids_mu);
  uint32_t ruid = p->ids.r_uid;
  pthread_mutex_unlock(&dkl_ids_mu);
  s->sigpnd = t ? __atomic_load_n(&t->pending, __ATOMIC_RELAXED) : 0;
  s->sigblk = t ? __atomic_load_n(&t->blocked, __ATOMIC_RELAXED) : 0;
  s->shdpnd = __atomic_load_n(&p->pending, __ATOMIC_RELAXED);
  for (int k = 1; k <= 64; k++) {
    if (p->act[k].handler == 1) s->sigign |= 1ull << (k - 1);  // SIG_IGN
    else if (p->act[k].handler) s->sigcgt |= 1ull << (k - 1);  // a handler (not SIG_DFL)
  }
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (!q || q->reaped || __atomic_load_n(&q->ids.r_uid, __ATOMIC_RELAXED) != ruid) continue;  // (one word of another's ids, read as it is)
    s->sigq += __builtin_popcountll(__atomic_load_n(&q->pending, __ATOMIC_RELAXED));
    for (vtask_t *k = q->tasks; k; k = k->next) s->sigq += __builtin_popcountll(__atomic_load_n(&k->pending, __ATOMIC_RELAXED));
  }
  if (!t && (p->zombie || p->leader_gone)) {  // (no thread: the last one's, as it ended)
    s->sigblk = p->leader_blocked;
    ids_caps(&p->leader_caps, &s->cap_eff, &s->cap_prm, &s->cap_inh);
    ids_caps_bnd(&p->leader_caps, &s->cap_nobnd, &s->cap_amb);
  }
  if (!t) return;
  ids_caps(&t->caps, &s->cap_eff, &s->cap_prm, &s->cap_inh);
  ids_caps_bnd(&t->caps, &s->cap_nobnd, &s->cap_amb);
  s->policy = t->sched_policy; s->prio = t->sched_prio; s->nice = t->nice; s->ioprio = t->ioprio;
  s->umin = t->uclamp_min; s->umax = t->uclamp_max;
}
// /proc/<pid>/status's lines for them
void status_sig_caps(FILE *f, const struct thread_state *s) {
  fprintf(f, "SigQ:\t%d/18446744073709551615\nSigPnd:\t%016llx\nShdPnd:\t%016llx\nSigBlk:\t%016llx\nSigIgn:\t%016llx\nSigCgt:\t%016llx\n", s->sigq,
          s->sigpnd, s->shdpnd, s->sigblk, s->sigign, s->sigcgt);
  fprintf(f, "CapInh:\t%016llx\nCapPrm:\t%016llx\nCapEff:\t%016llx\nCapBnd:\t%016llx\nCapAmb:\t%016llx\n", s->cap_inh, s->cap_prm, s->cap_eff, CAP_ALL & ~s->cap_nobnd, s->cap_amb);
}

// the pending signals of this engine's processes of real uid uid (SigQ's), for another engine's status
int peer_answer_sigq(uint32_t uid) {
  int n = 0;
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (!q || q->reaped || __atomic_load_n(&q->ids.r_uid, __ATOMIC_RELAXED) != uid) continue;
    n += __builtin_popcountll(__atomic_load_n(&q->pending, __ATOMIC_RELAXED));
    for (vtask_t *k = q->tasks; k; k = k->next) n += __builtin_popcountll(__atomic_load_n(&k->pending, __ATOMIC_RELAXED));
  }
  pthread_mutex_unlock(&proc_lock);
  return n;
}
// one of this engine's processes' /proc files, for another engine's (peer_ask's 'f'): cwd (its guest path),
// environ, maps, smaps, fd (a line per fd: its number and what it is), task (a line per thread)
void peer_answer_file(FILE *f, int pid, const char *name) {
  pthread_mutex_lock(&proc_lock);
  proc_t *p = proc_by_pid(pid);
  if (p && !p->zombie) {
    if (!strcmp(name, "cwd")) {
      char g[4096];
      if (p->gcwd[0] == '/') strlcpy(g, p->gcwd, sizeof g); else sys_host_to_guest(p->cwd, g, sizeof g);
      fputs(g, f);
    } else if (!strcmp(name, "environ")) fwrite(p->environ ? p->environ : "", 1, p->environ ? p->envlen : 0, f);
    else if (!strcmp(name, "maps") || !strcmp(name, "smaps")) maps_lines(f, p, name[0] == 's');
    else if (!strcmp(name, "fd")) {
      for (int g = 0; p->files && g < p->files->n; g++) {
        int h = p->files->host[g];
        if (h < 0) continue;
        char target[4096];
        struct stat st;
        const char *anon = sys_fd_anon(h);
        if (anon) strlcpy(target, anon, sizeof target);
        else if (vsfd_of(h) >= 0) strlcpy(target, "anon_inode:[signalfd]", sizeof target);
        else if (vino_of(h) >= 0) strlcpy(target, "anon_inode:inotify", sizeof target);
        else if (sys_fd_guest(h, target, sizeof target) >= 0) {}
        else snprintf(target, sizeof target, "%s:[%d]", !fstat(h, &st) && S_ISSOCK(st.st_mode) ? "socket" : "pipe", h);
        fprintf(f, "%d %s\n", g, target);
      }
    } else if (!strcmp(name, "task")) {
      for (vtask_t *t = p->tasks; t; t = t->next) if (!t->dead) fprintf(f, "%d\n", t->tid);
      if (p->leader_gone) fprintf(f, "%d\n", p->pid);
    }
  }
  pthread_mutex_unlock(&proc_lock);
}

// a process's /proc directory and the file just made in it (out, if it is in it), as Linux's task_dump_owner
// owns them: the directory by the process's effective uid and gid (which ps shows as its user), the files
// by them too but while it is not dumpable (a setuid without an exec since), root's
static void proc_owned(const char *dir, int pid, const char *out, uint32_t u, uint32_t g, int dumpable) {
  char d[4096];
  int l = snprintf(d, sizeof d, "%s/%d", dir, pid);
  ids_set_owner_path(d, u, g);
  if (out && !strncmp(out, d, (size_t)l) && out[l] == '/') ids_set_owner_path(out, dumpable ? u : 0, dumpable ? g : 0);
}
static int peer_proc(const struct peer_view *v, const char *name, char *out, int follow, const char *dir) {
  int pid = v->pid;
  if (!name[0]) {
    snprintf(out, 4096, "%s/%d", dir, pid);
    mkdir(out, 0700);
    static const char *files[] = {"cmdline", "comm", "environ", "stat", "statm", "status", "cgroup", "mountinfo", "mounts"};
    for (unsigned k = 0; k < sizeof files / sizeof *files; k++) { char x[4096]; snprintf(x, sizeof x, "%s/%s", out, files[k]); int fd = open(x, O_CREAT | O_WRONLY, 0600); if (fd >= 0) close(fd); }
    proc_owned(dir, pid, NULL, v->uid[1], v->gid[1], 1);  // (its directory: its effective ids as it published them)
    return 0;
  }
  if (!strcmp(name, "exe") || !strcmp(name, "root")) {
    const char *target = name[0] == 'e' ? v->exe : "/";
    if (follow) return sys_resolve(target, out, 1);
    FILE *x = proc_file(dir, pid, "x", out);
    if (x) fclose(x);
    unlink(out);
    snprintf(out, 4096, "%s/%d/%s", dir, pid, name);
    unlink(out);
    return symlink(target, out) ? -2 : 0;
  }
  // what only its engine knows: asked of it (vm/peers.c), as Linux shows another process's to root
  if (!strcmp(name, "cwd") || !strcmp(name, "fd") || !strncmp(name, "fd/", 3) || !strcmp(name, "maps") || !strcmp(name, "smaps") ||
      !strcmp(name, "environ") || !strcmp(name, "task")) {
    static char ans[1 << 20];  // (one ask at a time: a lookup holds no lock of the engine's meanwhile)
    static pthread_mutex_t ans_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&ans_mu);
    int k = peer_ask(pid, 'f', !strncmp(name, "fd", 2) ? "fd" : name, ans, sizeof ans);
    int r = 0;
    if (k < 0) r = -13;
    else if (!strcmp(name, "cwd")) {
      if (follow) r = sys_resolve(ans, out, 1);
      else {
        FILE *x = proc_file(dir, pid, "x", out);
        if (x) fclose(x);
        unlink(out);
        snprintf(out, 4096, "%s/%d/cwd", dir, pid);
        unlink(out);
        r = symlink(ans, out) ? -2 : 0;
      }
    } else if (!strcmp(name, "fd") || !strncmp(name, "fd/", 3)) {
      char d[4096], x[4096];
      snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
      snprintf(d, sizeof d, "%s/%d/fd", dir, pid); mkdir(d, 0700);
      DIR *dd = opendir(d); struct dirent *de;
      while (dd && (de = readdir(dd))) if (de->d_name[0] != '.') { snprintf(x, sizeof x, "%s/%s", d, de->d_name); unlink(x); }
      if (dd) closedir(dd);
      for (char *l = ans, *e; *l; l = e + 1) {
        if (!(e = strchr(l, '\n'))) break;
        *e = 0;
        char *sp = strchr(l, ' ');
        if (!sp) continue;
        *sp = 0;
        snprintf(x, sizeof x, "%s/%s", d, l);
        if (symlink(sp + 1, x)) {}
      }
      if (name[2] == '/') {
        snprintf(out, 4096, "%s/%s", d, name + 3);
        char t[4096];
        ssize_t tl = readlink(out, t, sizeof t - 1);
        if (tl < 0) r = -2;
        else if (follow) { t[tl] = 0; r = t[0] == '/' ? sys_resolve(t, out, 1) : -13; }  // (a file by its path; another engine's pipe or socket not here to open)
      } else strlcpy(out, d, 4096);
    } else if (!strcmp(name, "task")) {
      char d[4096], x[4096];
      snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
      snprintf(d, sizeof d, "%s/%d/task", dir, pid); mkdir(d, 0700);
      DIR *dd = opendir(d); struct dirent *de;
      while (dd && (de = readdir(dd))) if (de->d_name[0] != '.') { snprintf(x, sizeof x, "%s/%s", d, de->d_name); rmdir(x); }
      if (dd) closedir(dd);
      for (char *l = ans, *e; *l && (e = strchr(l, '\n')); l = e + 1) { *e = 0; snprintf(x, sizeof x, "%s/%s", d, l); mkdir(x, 0700); }
      strlcpy(out, d, 4096);
    } else {  // environ, maps, smaps
      FILE *f = proc_file(dir, pid, name, out);
      if (!f) r = -2;
      else { fwrite(ans, 1, (size_t)k, f); fclose(f); }
    }
    pthread_mutex_unlock(&ans_mu);
    return r;
  }
  // its status's signals and capabilities, asked of its engine (vm/peers.c) before its file is made anew: another
  // reader's file not taken from under it while this one waits (none from an engine before this one's)
  struct thread_state st;
  int have = !strcmp(name, "status") && !peer_state(pid, &st, 0);
  FILE *f = proc_file(dir, pid, name, out);
  if (!f) return -2;
  int r = 0;
  if (!strcmp(name, "cmdline")) fwrite(v->cmdline, 1, v->cmdlen, f);
  else if (!strcmp(name, "environ")) {}
  else if (!strcmp(name, "comm")) fprintf(f, "%.15s\n", v->comm);
  else if (!strcmp(name, "stat")) stat_line(f, pid, v->comm, v->state, v->ppid, v->pgid, v->sid, v->nth, v->start_ns, 0, 0);
  else if (!strcmp(name, "statm")) fputs("0 0 0 0 0 0 0\n", f);
  else if (!strcmp(name, "status")) {  // (its fs ids not published: its effective ones, which they follow but by setfsuid)
    uint32_t u[4] = {v->uid[0], v->uid[1], v->uid[2], v->uid[1]}, g[4] = {v->gid[0], v->gid[1], v->gid[2], v->gid[1]};
    status_lines(f, pid, pid, v->comm, v->state, v->ppid, u, g, NULL, 0, 0, v->nth);
    if (have) status_sig_caps(f, &st);
  }
  else if (!strcmp(name, "limits")) limits_lines(f, NULL);  // (the container's first ones: that engine's own not published)
  else if (!fixed_file(f, name)) { unlink(out); r = -2; }
  fclose(f);
  if (!r) proc_owned(dir, pid, out, v->uid[1], v->gid[1], 1);  // (another engine's: its effective ids as it published them)
  return r;
}

int vm_proc(const char *guest, char *out, int follow, const char *dir) {
  proc_root = dir;  // (known from any lookup: a relative open from /proc/sys's directories too)
  if (!strcmp(guest, "/proc")) {  // the directory: one entry per live process, the other engines' on the root too
    pthread_mutex_lock(&proc_lock);
    for (int i = 0; i < MAXPROC; i++) if (procs[i] && !procs[i]->reaped) { char d[4096]; snprintf(d, sizeof d, "%s/%d", dir, procs[i]->pid); mkdir(d, 0700); }
    pthread_mutex_unlock(&proc_lock);
    static int others[4096];
    static pthread_mutex_t others_mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&others_mu);
    int no = peer_pids(others, 4096);
    for (int k = 0; k < no; k++) { char d[4096]; snprintf(d, sizeof d, "%s/%d", dir, others[k]); mkdir(d, 0700); }
    DIR *dd = opendir(dir);
    struct dirent *de;
    while (dd && (de = readdir(dd))) {
      if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
      int n = atoi(de->d_name), live = 0;
      for (int k = 0; k < no && !live; k++) live = others[k] == n;
      pthread_mutex_lock(&proc_lock);
      live = live || proc_by_pid(n) != NULL;
      pthread_mutex_unlock(&proc_lock);
      if (live) continue;
      char d[4096]; snprintf(d, sizeof d, "%s/%s", dir, de->d_name);
      DIR *in = opendir(d); struct dirent *fe; char f[4096];
      while (in && (fe = readdir(in))) if (fe->d_name[0] != '.') { snprintf(f, sizeof f, "%s/%s", d, fe->d_name); unlink(f); }
      if (in) closedir(in);
      snprintf(f, sizeof f, "%s/fd", d); rmdir(f);
      rmdir(d);
    }
    if (dd) closedir(dd);
    pthread_mutex_unlock(&others_mu);
    strlcpy(out, dir, 4096);
    return 0;
  }
  const char *rest;
  int pid;
  vtask_t *thread = NULL;  // /proc/thread-self: the calling thread
  if (!strncmp(guest, "/proc/self", 10) && (!guest[10] || guest[10] == '/')) { pid = self ? self->proc->pid : 1; rest = guest + 10; }
  else if (!strncmp(guest, "/proc/thread-self", 17) && (!guest[17] || guest[17] == '/')) { pid = self ? self->proc->pid : 1; rest = guest + 17; thread = self; }
  else if (guest[6] >= '1' && guest[6] <= '9') { char *e; pid = (int)strtol(guest + 6, &e, 10); if (*e && *e != '/') return 1; rest = e; }
  else return 1;
  char name[256];
  strlcpy(name, *rest ? rest + 1 : "", sizeof name);
  for (size_t l = strlen(name); l && name[l - 1] == '/'; l--) name[l - 1] = 0;
  // a status: the other engines' pending signals of its user, asked before the lock is taken (SigQ)
  int sigq_others = 0;
  if (peers_on && (!strcmp(name, "status") || (!strncmp(name, "task/", 5) && strstr(name, "/status")))) {
    pthread_mutex_lock(&proc_lock);
    proc_t *q = proc_by_pid(pid);
    uint32_t ru = q ? q->ids.r_uid : 0;
    pthread_mutex_unlock(&proc_lock);
    if (q) sigq_others = peer_sigq(ru);
  }
  pthread_mutex_lock(&proc_lock);
  proc_t *p = proc_by_pid(pid);
  if (!p) {
    pthread_mutex_unlock(&proc_lock);
    struct peer_view v;
    return peer_find(pid, &v) ? peer_proc(&v, name, out, follow, dir) : -2;
  }
  int r = 0;
  FILE *f = NULL;
  const char *comm = p->name;
  proc_root = dir;
  if (!strcmp(name, "coredump_filter")) dump_looked = 1;  // an open of it, by whatever name (a link to it too), is noted
  int nth = p->ntasks + p->leader_gone, ppid = p->parent ? p->parent->pid : 0;
  char pstate = p->zombie || p->leader_gone ? 'Z' : p->stopped ? 'T' : 'S';  // (an ended first thread's: Z, as Linux shows it)
  // /proc/<pid>/task: a directory per thread (an ended first thread's too), each with its status, stat and
  // comm; task/<tid>/... as that thread's own
  int task_tid = 0;
  if (!strcmp(name, "task") || !strncmp(name, "task/", 5)) {
    char d[4096], x[4096];
    snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
    snprintf(d, sizeof d, "%s/%d/task", dir, pid); mkdir(d, 0700);
    DIR *dd = opendir(d); struct dirent *de;
    while (dd && (de = readdir(dd))) {
      if (de->d_name[0] == '.') continue;
      int k = atoi(de->d_name), live = p->leader_gone && k == pid;
      for (vtask_t *u = p->tasks; u && !live; u = u->next) live = u->tid == k && !u->dead;
      if (live) continue;
      snprintf(x, sizeof x, "%s/%s", d, de->d_name);
      DIR *in = opendir(x); struct dirent *fe; char f2[4096];
      while (in && (fe = readdir(in))) if (fe->d_name[0] != '.') { snprintf(f2, sizeof f2, "%s/%s", x, fe->d_name); unlink(f2); }
      if (in) closedir(in);
      rmdir(x);
    }
    if (dd) closedir(dd);
    for (vtask_t *u = p->tasks; u; u = u->next) if (!u->dead) { snprintf(x, sizeof x, "%s/%d", d, u->tid); mkdir(x, 0700); }
    if (p->leader_gone) { snprintf(x, sizeof x, "%s/%d", d, pid); mkdir(x, 0700); }
    if (!name[4]) { strlcpy(out, d, 4096); pthread_mutex_unlock(&proc_lock); return 0; }
    char *e;
    task_tid = (int)strtol(name + 5, &e, 10);
    vtask_t *u = NULL;
    for (vtask_t *v = p->tasks; v; v = v->next) if (v->tid == task_tid && !v->dead) u = v;
    if (!u && !(p->leader_gone && task_tid == pid)) { pthread_mutex_unlock(&proc_lock); return -2; }
    snprintf(x, sizeof x, "%s/%d", d, task_tid);
    if (!*e || !strcmp(e, "/")) {
      static const char *files[] = {"status", "stat", "comm"};
      for (unsigned k = 0; k < 3; k++) { char f2[4096]; snprintf(f2, sizeof f2, "%s/%s", x, files[k]); int fd = open(f2, O_CREAT | O_WRONLY, 0600); if (fd >= 0) close(fd); }
      strlcpy(out, x, 4096);
      pthread_mutex_unlock(&proc_lock);
      return 0;
    }
    const char *file = e + 1;
    snprintf(out, 4096, "%s/%s", x, file);
    FILE *tf = !strcmp(file, "status") || !strcmp(file, "stat") || !strcmp(file, "comm") ? fopen(out, "w") : NULL;
    if (!tf) { pthread_mutex_unlock(&proc_lock); return -2; }
    char ts = u ? (p->zombie ? 'Z' : p->stopped ? 'T' : 'S') : 'Z';
    const char *tcomm = u && u->comm[0] ? u->comm : comm;
    if (file[1] == 'o') fprintf(tf, "%.15s\n", tcomm);
    else if (file[3] == 't' && file[4] == 0) stat_line(tf, task_tid, tcomm, ts, ppid, p->pgid, p->sid, nth, p->start_ns, 0, 0);
    else {
      pthread_mutex_lock(&dkl_ids_mu);
      struct dkl_ids id = u ? u->ids : p->ids;  // (the thread's own)
      pthread_mutex_unlock(&dkl_ids_mu);
      uint32_t uu[4] = {id.r_uid, id.e_uid, id.s_uid, id.fs_uid}, gg[4] = {id.r_gid, id.e_gid, id.s_gid, id.fs_gid};
      status_lines(tf, pid, task_tid, tcomm, ts, ppid, uu, gg, &id, u ? mm_locked(p->mm) / 1024 : 0, u ? proc_rss_pages(p) * 4 : 0, nth);
      struct thread_state s;
      if (u) thread_state_of(p, u, &s);
      else {  // (the ended first thread's, as it was)
        thread_state_of(p, NULL, &s);
        s.sigblk = p->leader_blocked;
        ids_caps(&p->leader_caps, &s.cap_eff, &s.cap_prm, &s.cap_inh);
        ids_caps_bnd(&p->leader_caps, &s.cap_nobnd, &s.cap_amb);
      }
      status_sig_caps(tf, &s);
    }
    fclose(tf);
    {  // (owned by the thread's own effective ids, as its process's are by its first thread's)
      pthread_mutex_lock(&dkl_ids_mu);
      struct dkl_ids tid_ids = u ? u->ids : p->ids;
      pthread_mutex_unlock(&dkl_ids_mu);
      int dumpable = !__atomic_load_n(&p->pflags.undumpable, __ATOMIC_RELAXED);
      proc_owned(dir, pid, NULL, p->ids.e_uid, p->ids.e_gid, 1);
      ids_set_owner_path(out, dumpable ? tid_ids.e_uid : 0, dumpable ? tid_ids.e_gid : 0);
    }
    pthread_mutex_unlock(&proc_lock);
    return 0;
  }
  if (!name[0]) {  // the process's directory
    snprintf(out, 4096, "%s/%d", dir, pid);
    mkdir(out, 0700);
    static const char *files[] = {"cmdline", "comm", "environ", "maps", "smaps", "stat", "statm", "status", "cgroup", "mountinfo", "mounts"};
    for (unsigned k = 0; k < sizeof files / sizeof *files; k++) { char x[4096]; snprintf(x, sizeof x, "%s/%s", out, files[k]); int fd = open(x, O_CREAT | O_WRONLY, 0600); if (fd >= 0) close(fd); }
    char cf[4096];
    dump_filter_file(p, dir, cf);  // coredump_filter with its value: an open of it relative to this directory finds it
  } else if (!strcmp(name, "exe") || !strcmp(name, "cwd") || !strcmp(name, "root")) {
    char target[4096];
    if (name[0] == 'e') strlcpy(target, p->exe, sizeof target);
    else if (name[0] == 'c' && p->gcwd[0] == '/') strlcpy(target, p->gcwd, sizeof target);
    else if (name[0] == 'c') sys_host_to_guest(p->cwd, target, sizeof target);
    else strcpy(target, "/");
    if (follow) { pthread_mutex_unlock(&proc_lock); return name[0] == 'c' ? (strlcpy(out, p->cwd, 4096), 0) : sys_resolve(target, out, 1); }
    proc_file(dir, pid, "x", out); unlink(out);
    snprintf(out, 4096, "%s/%d/%s", dir, pid, name);
    unlink(out);
    if (symlink(target, out)) r = -2;
  } else if (!strcmp(name, "fd") || !strncmp(name, "fd/", 3)) {
    char d[4096];
    snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
    snprintf(d, sizeof d, "%s/%d/fd", dir, pid); mkdir(d, 0700);
    DIR *dd = opendir(d); struct dirent *de; char x[4096];
    while (dd && (de = readdir(dd))) if (de->d_name[0] != '.') { snprintf(x, sizeof x, "%s/%s", d, de->d_name); unlink(x); }
    if (dd) closedir(dd);
    for (int g = 0; p->files && g < p->files->n; g++) {
      int h = p->files->host[g];
      if (h < 0) continue;
      char target[4096];
      struct stat st;
      const char *anon = sys_fd_anon(h);
      if (anon) strlcpy(target, anon, sizeof target);  // (an eventfd's, a timerfd's: no pipe, as Linux names them)
      else if (vsfd_of(h) >= 0) strlcpy(target, "anon_inode:[signalfd]", sizeof target);
      else if (vino_of(h) >= 0) strlcpy(target, "anon_inode:inotify", sizeof target);
      else if (sys_fd_guest(h, target, sizeof target) >= 0) {}
      else snprintf(target, sizeof target, "%s:[%d]", !fstat(h, &st) && S_ISSOCK(st.st_mode) ? "socket" : "pipe", h);
      snprintf(x, sizeof x, "%s/%d", d, g);
      if (symlink(target, x)) {}
    }
    if (name[2] == '/') {
      int g = strspn(name + 3, "0123456789") == strlen(name + 3) && name[3] ? atoi(name + 3) : -1, h = fd_host(p, g);
      if (h < 0) r = -2;
      else if (follow && h < HREF_MAX && proc_dump_fd[h] && dump_target(h)) {  // a coredump_filter: its file opened anew (an offset and mode of its own)
        snprintf(out, 4096, "%s/%d/coredump_filter", dir, proc_dump_fd[h]);
        dump_looked = 1;
      } else if (follow) {  // the open file itself, wherever it lives (even outside the root)
        int d = call_dup_locked(h);
        if (d < 0) r = -24; else snprintf(out, 4096, "/dev/fd/%d", d);
      }
      else snprintf(out, 4096, "%s/%d", d, g);
    } else strlcpy(out, d, 4096);
  } else if (!strcmp(name, "coredump_filter")) {
    r = dump_filter_file(p, dir, out);
  } else if ((f = thread && !strcmp(name, "status") ? thread_file(dir, thread->tid, out) : proc_file(dir, pid, name, out))) {
    if (!strcmp(name, "cmdline")) fwrite(p->cmdline ? p->cmdline : "", 1, p->cmdline ? p->cmdlen : 0, f);
    else if (!strcmp(name, "environ")) fwrite(p->environ ? p->environ : "", 1, p->environ ? p->envlen : 0, f);
    else if (!strcmp(name, "comm")) fprintf(f, "%.15s\n", comm);
    else if (!strcmp(name, "maps") || !strcmp(name, "smaps")) maps_lines(f, p, name[0] == 's');
    else if (!strcmp(name, "stat")) {
      uint64_t rss = proc_rss_pages(p), vsize = 0;
      for (vma_t *v = p->mm ? p->mm->vmas : NULL; v; v = v->next) vsize += v->end - v->start;
      stat_line(f, pid, comm, thread ? (p->stopped ? 'T' : 'S') : pstate, ppid, p->pgid, p->sid, nth, p->start_ns, vsize, rss);
    } else if (!strcmp(name, "statm")) {
      uint64_t rss = proc_rss_pages(p), vsize = 0;
      for (vma_t *v = p->mm ? p->mm->vmas : NULL; v; v = v->next) vsize += v->end - v->start;
      fprintf(f, "%llu %llu 0 0 0 0 0\n", vsize / PG, rss);
    } else if (!strcmp(name, "status")) {
      pthread_mutex_lock(&dkl_ids_mu);  // (one state of its ids: a thread of it may be changing them; thread-self's its own)
      struct dkl_ids id = thread ? thread->ids : p->ids;
      pthread_mutex_unlock(&dkl_ids_mu);
      uint32_t u[4] = {id.r_uid, id.e_uid, id.s_uid, id.fs_uid}, g[4] = {id.r_gid, id.e_gid, id.s_gid, id.fs_gid};
      status_lines(f, pid, thread ? thread->tid : pid, comm, thread ? (p->stopped ? 'T' : 'S') : pstate, ppid, u, g, &id, mm_locked(p->mm) / 1024, proc_rss_pages(p) * 4, nth);
      // its signals and capabilities: the first thread's (thread-self's: the calling thread's own; an ended
      // first thread's as they were)
      vtask_t *lead = thread ? thread : p->tasks;
      for (vtask_t *k = p->tasks; k && !thread; k = k->next) if (k->tid == pid) { lead = k; break; }
      struct thread_state s;
      thread_state_of(p, lead, &s);
      s.sigq += sigq_others;
      if (!thread && p->leader_gone) {
        s.sigblk = p->leader_blocked;
        ids_caps(&p->leader_caps, &s.cap_eff, &s.cap_prm, &s.cap_inh);
        ids_caps_bnd(&p->leader_caps, &s.cap_nobnd, &s.cap_amb);
      }
      status_sig_caps(f, &s);
      // no_new_privs, and the thread's seccomp mode and its filters (vm/seccomp.c)
      int nf = 0, sm = lead ? seccomp_status(lead, &nf) : 0;
      fprintf(f, "NoNewPrivs:\t%u\nSeccomp:\t%d\nSeccomp_filters:\t%d\n", id.no_new_privs, sm, nf);
    } else if (!strcmp(name, "limits")) limits_lines(f, p);
    else if (!fixed_file(f, name)) { fclose(f); f = NULL; unlink(out); r = -2; }
    if (f) fclose(f);

  } else r = -2;
  if (!r) {  // (followed or not: out is in its directory, or proc_owned leaves it)
    pthread_mutex_lock(&dkl_ids_mu);
    uint32_t ou = p->ids.e_uid, og = p->ids.e_gid;
    struct dkl_ids th = thread ? thread->ids : p->ids;
    int dumpable = !__atomic_load_n(&p->pflags.undumpable, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&dkl_ids_mu);
    proc_owned(dir, pid, out, ou, og, dumpable);
    // thread-self's status, beside the /proc directory: the calling thread's own
    if (thread && !strcmp(name, "status")) ids_set_owner_path(out, dumpable ? th.e_uid : 0, dumpable ? th.e_gid : 0);
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

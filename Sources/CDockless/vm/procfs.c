// /proc for the VM's processes (sys/ keeps the rest: meminfo, cpuinfo, sys/...).
#include "vm.h"
#include <removefile.h>

static FILE *proc_file(const char *dir, int pid, const char *name, char *out);
static void maps_lines(FILE *f, proc_t *p, int smaps);
static proc_t *dump_target(int h);

static const char *proc_entries[] = {"auxv", "cmdline", "comm", "environ", "maps", "smaps", "stat", "statm", "status", "cgroup", "mountinfo", "mounts", "oom_score_adj", "limits", "coredump_filter", "uid_map", "gid_map", "setgroups", NULL};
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
// oom_score_adj's writes, as Linux takes one (oom_score_adj_write): its first 12 bytes, up to a NUL, blanks
// around them dropped (strstrip), then kstrtoint base 0 (an optional - or +, then as dump_filter_parse);
// -1000..1000, else -EINVAL; 0 and the value, or -EINVAL, -ERANGE
int oom_adj_parse(const char *buf, size_t n, int *out) {
  char b[13];
  if (n > sizeof b - 1) n = sizeof b - 1;
  memcpy(b, buf, n);
  b[n] = 0;
  char *s = b, *e = b + strlen(b);
  while (e > s && isspace((unsigned char)e[-1])) *--e = 0;
  while (isspace((unsigned char)*s)) s++;
  int neg = *s == '-';
  uint32_t v;
  int r = dump_filter_parse(s + neg, strlen(s + neg), &v);
  if (r) return r;
  if (v > (neg ? 0x80000000u : 0x7fffffffu)) return -ERANGE;
  int64_t x = neg ? -(int64_t)v : (int64_t)v;
  if (x < -1000 || x > 1000) return -EINVAL;
  *out = (int)x;
  return 0;
}

// the files of a process's whose writes set a value of its: coredump_filter and oom_score_adj (their host fds
// below are "a coredump_filter's" for either, kept apart by dump_fd_kind)
static const char *const tune_names[] = {"coredump_filter", "oom_score_adj", "uid_map", "gid_map", "setgroups"};
enum { TUNE_DUMP, TUNE_OOM, TUNE_UID_MAP, TUNE_GID_MAP, TUNE_SETGROUPS, TUNES };
#define TUNE_TEXT_MAX 12000
static vtask_t *tune_leader(proc_t *p) {
  for (vtask_t *t = p->tasks; t; t = t->next) if (t->tid == p->pid) return t;
  return NULL;
}
static int tune_of(const char *name) { for (int k = 0; k < TUNES; k++) if (!strcmp(name, tune_names[k])) return k; return -1; }
// the file's text for p's value now: its length
static int tune_text(proc_t *p, int kind, char *buf, size_t n) {
  if (kind >= TUNE_UID_MAP) return guest_user_map_text_locked(tune_leader(p), kind - TUNE_UID_MAP, buf, n);
  return kind == TUNE_OOM ? snprintf(buf, n, "%d\n", p->oom_adj) : snprintf(buf, n, "%08x\n", p->dump_filter);
}
// host fds open on a process's coredump_filter: that process's pid, so their writes set its filter as Linux
// does on each write (the file, written out fresh on each lookup, only shows it); proc_lock held
int proc_dump_fd[HREF_MAX] = {0};
static int8_t dump_fd_kind[HREF_MAX];  // which of tune_names it is
static int8_t dump_fd_mode[HREF_MAX];  // what the guest opened it for (O_ACCMODE + 1; 0: the host fd's own)
static uint64_t dump_fd_start[HREF_MAX];  // and that process's start: one with its pid again later is another
int proc_dump_fds = 0;  // how many there are (atomic): none, and a write need not look
static __thread int dump_looked;  // this thread's lookups went through one of tune_names since it was cleared
void proc_looked(void) { dump_looked = 1; }
int proc_dump_looked(int clear) { int was = dump_looked; if (clear) dump_looked = 0; return was; }
// /dev/fd/N of a coredump_filter: its file opened anew for the call (the open of /dev/fd/<that> then a
// description of its own, not N's), the open noted as one of it; -2 for another fd. proc_lock held.
int proc_dump_reopen(int h) {
  // (an open's lookup only: an fd sent in SCM_RIGHTS, say, goes as itself)
  if (h < 0 || h >= HREF_MAX || !proc_dump_fd[h] || !proc_root || !self || self->last_nr != 56) return -2;
  if (!dump_target(h)) return -2;  // its process gone: the fd itself (it answers ESRCH), not another's with that pid
  char path[4096];
  if (fcntl(h, F_GETPATH, path) < 0) return -2;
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
  const char *rel = proc_root_rel(path);
  if (!rel || sscanf(rel, "/%d/", &pid) != 1 || pid <= 0) return 0;
  int kind = TUNES;
  while (kind--) {
    snprintf(want, sizeof want, "/%d/%s", pid, tune_names[kind]);
    if (!strcmp(rel, want)) break;
  }
  pid = guest_pid_at_path_locked(path, pid);
  if (kind < 0) return 0;
  proc_t *p = proc_by_pid(pid);
  if (!p) return 0;
  if (!proc_dump_fd[h]) __atomic_add_fetch(&proc_dump_fds, 1, __ATOMIC_RELAXED);
  proc_dump_fd[h] = pid;
  dump_fd_kind[h] = (int8_t)kind;
  dump_fd_start[h] = p->start_ns;
  return pid;
}

// coredump_filter's file (or oom_score_adj's, kind): written in place, and only when the value changes, so it
// keeps its inode (an fd being opened on it is still the file vm_proc's path names, for proc_noted_open)
static int dump_filter_file(proc_t *p, const char *dir, int kind, char *out) {
  char want[TUNE_TEXT_MAX], now[TUNE_TEXT_MAX];
  int l = tune_text(p, kind, want, sizeof want);
  if (l < 0 || l >= (int)sizeof want) return -EINVAL;
  int pid = guest_pid_view_local_locked(guest_pid_view_at_path(dir), p->pid);
  snprintf(out, 4096, "%s/%d", dir, pid);
  mkdir(out, 0700);
  snprintf(out, 4096, "%s/%d/%s", dir, pid, tune_names[kind]);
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
int proc_dump_user_map(int h) { return h >= 0 && h < HREF_MAX && proc_dump_fd[h] && dump_fd_kind[h] >= TUNE_UID_MAP; }
// a host path under /proc's directory: the rest of it ("" for that directory), or NULL
const char *proc_root_rel(const char *path) {
  size_t l = proc_root ? strlen(proc_root) : 0;
  if (!l || strncmp(path, proc_root, l) || (path[l] && path[l] != '/')) return NULL;
  const char *rel = path + l;
  if (!strncmp(rel, "/.pidns-", 8)) {
    const char *end = rel + 8;
    while (*end >= '0' && *end <= '9') end++;
    if (!*end || *end == '/') rel = end;
  }
  return rel;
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
  char now[TUNE_TEXT_MAX];
  int l = tune_text(p, dump_fd_kind[h], now, sizeof now);
  if (l < 0 || l >= (int)sizeof now) { *r = -EIO; return 1; }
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
  if (dump_fd_kind[h] >= TUNE_UID_MAP) {
    vtask_t *lead = p ? tune_leader(p) : NULL;
    int e = lead ? guest_user_map_write_locked(lead, dump_fd_kind[h] - TUNE_UID_MAP, buf, n) : -ESRCH;
    *r = e ? e : (int64_t)n;
    return 1;
  }
  if (dump_fd_kind[h] == TUNE_OOM) {
    // as Linux's __set_oom_adj: below the process's least only with CAP_SYS_RESOURCE (the writer's), and a
    // writer with it makes what it writes the least
    int v, e = oom_adj_parse(buf, n, &v), cap = self && dkl_cap(&self->caps, 24);
    if (e) *r = e;
    else if (!p) *r = -ESRCH;
    else if (v < p->oom_adj_min && !cap) *r = -EACCES;
    else { p->oom_adj = (int16_t)v; if (cap) p->oom_adj_min = (int16_t)v; *r = (int64_t)n; }
    return 1;
  }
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

// /proc/<pid>/fdinfo/<fd>: its position, status flags (close-on-exec the guest fd's), mount and inode; an inotify
// descriptor's watches after, a line each as Linux's (its wd in hex; inode, device; the mask as given, IN_ONESHOT
// and IN_EXCL_UNLINK with it). proc_lock held
static void fdinfo_lines(FILE *f, proc_t *p, int g, int h) {
  struct stat st;
  int ok = !fstat(h, &st), ino = vino_of(h), sfd = ino < 0 ? vsfd_of(h) : -1;
  int64_t pos = sys_fd_offset(h);
  int fl = ino >= 0 ? __atomic_load_n(&vinos[ino].fl, __ATOMIC_RELAXED) : sfd >= 0 ? __atomic_load_n(&vsfds[sfd].fl, __ATOMIC_RELAXED) | 02 : sys_guest_getfl(h);
  if (fl < 0) fl = 0;
  if (fasync_is(h)) fl |= 020000;
  if (p->files->cloexec[g]) fl |= 02000000;
  unsigned mid = sys_mount_id(NULL, h);
  fprintf(f, "pos:\t%lld\nflags:\t0%o\nmnt_id:\t%u\nino:\t%llu\n", (long long)(pos < 0 ? 0 : pos), fl, mid,
          (unsigned long long)sys_fd_ino(h));
  if (ino < 0) return;
  vino_t *v = &vinos[ino];
  pthread_mutex_lock(&v->lock);
  for (int i = 0; i < v->nw; i++) {
    uint64_t wi = v->w[i].ino & ((1ull << 40) - 1);
    struct stat ws;
    uint32_t dev = ok ? (uint32_t)st.st_dev : 0;
    if (!v->w[i].ino && !stat(v->w[i].path, &ws)) { wi = ws.st_ino; dev = (uint32_t)ws.st_dev; }
    uint32_t m = v->w[i].mask;
    fprintf(f, "inotify wd:%x ino:%llx sdev:%x mask:%x ignored_mask:0\n", v->w[i].wd, (unsigned long long)wi, dev & 0xfffff,
            (m & 0xfff) | (m & (IN_ONESHOT | IN_EXCL_UNLINK)));
  }
  pthread_mutex_unlock(&v->lock);
}

// Linux's procmap_query. The text and ioctl views describe the same guest
// areas, including an object's offset in a shared file and the guest path.
struct maps_query {
  uint64_t size, flags, addr, start, end, prot, page, off, ino;
  uint32_t major, minor, namesz, idsz;
  uint64_t name, id;
};
_Static_assert(sizeof(struct maps_query) == 104, "Linux procmap_query");
static unsigned maps_prot(const vma_t *v) { return (v->prot & 7) | (v->flags & MAP_SHARED ? 8 : 0); }
static void maps_entry(mm_t *m, vma_t *v, struct maps_query *q, char *path, uint8_t *id) {
  q->start = v->start;
  q->end = v->end - v->pad;
  q->prot = maps_prot(v);
  q->page = PG;
  q->off = q->ino = q->major = q->minor = q->idsz = 0;
  int shared = v->obj && v->obj->fd >= 0;
  if (v->file || shared) {
    uint64_t dev = shared ? v->obj->dev : v->file->dev;
    int h = shared ? v->obj->fd : v->file->vfd;
    q->off = shared ? (uint64_t)sobj_base(v->obj) + v->obj_off : v->off;
    q->ino = shared ? v->obj->ino : v->file->ino;
    if (h >= VFD_BASE) {  // a layer's device number is already Linux's
      q->major = (dev >> 8) & 0xfff;
      q->minor = (dev & 255) | ((dev >> 12) & 0xfff00);
    } else {
      q->major = major((dev_t)dev);
      q->minor = minor((dev_t)dev);
    }
    if (path) {
      if (shared) sys_fd_guest(h, path, 4096);
      else mapped_file_guest(v->file, path, 4096);
    }
    if (id) {
      int fd = shared ? h : mapped_file_open(v->file);
      if (fd >= 0) {
        q->idsz = elf_build_id(fd, m->x86, id);
        if (!shared) mapped_file_close(v->file, fd);
      }
    }
  } else if (path) {
    if (v->start < mm_stack_top(m) && v->end >= mm_stack_top(m)) strcpy(path, "[stack]");
    else if (v->start >= m->brk_base && v->start < PG_ROUND(m->brk_cur) + PG) strcpy(path, "[heap]");
    else if (v->special == VMA_VVAR) strcpy(path, "[vvar]");
    else if (v->special && v->special != VMA_TRAMP64) strcpy(path, "[vdso]");
  }
}

int64_t proc_maps_query(mm_t *m, mm_t *of, uint64_t addr) {
  uint64_t size;
  struct maps_query q = {0};
  if (user_read(m, addr, &size, sizeof size)) return -EFAULT;
  if (size > PG) return -E2BIG;
  if (size < offsetof(struct maps_query, start)) return -EINVAL;
  size_t len = size < sizeof q ? size : sizeof q;
  if (user_read(m, addr, &q, len)) return -EFAULT;
  if (size > sizeof q) {  // an extension we do not know must be zero
    uint8_t tail[PG - sizeof q];
    if (user_read(m, addr + sizeof q, tail, size - sizeof q)) return -EFAULT;
    for (size_t k = 0; k < size - sizeof q; k++) if (tail[k]) return -E2BIG;
  }
  if ((q.flags & ~63ull) || !!q.namesz != !!q.name || !!q.idsz != !!q.id) return -EINVAL;
  char path[4096] = "";
  uint8_t id[20];
  uint32_t namesz = q.namesz, idsz = q.idsz;
  int found = 0;
  pthread_mutex_lock(&of->lock);
  for (vma_t *v = vma_from(of, q.addr); v; v = v->next) {
    if (v->start > q.addr && !(q.flags & 16)) break;  // COVERING_OR_NEXT_VMA
    if (v->start >= v->end - v->pad || q.addr >= v->end - v->pad) continue;
    if ((q.flags & 32) && !v->file && !(v->obj && v->obj->fd >= 0)) continue;  // FILE_BACKED_VMA
    if ((maps_prot(v) & q.flags) != (q.flags & 15)) continue;
    maps_entry(of, v, &q, namesz ? path : NULL, idsz ? id : NULL);
    found = 1;
    break;
  }
  pthread_mutex_unlock(&of->lock);
  if (!found) return -ENOENT;
  q.namesz = path[0] ? (uint32_t)strlen(path) + 1 : 0;
  if (q.namesz > namesz || q.idsz > idsz) return -36;  // ENAMETOOLONG
  if ((q.namesz && user_write(m, q.name, path, q.namesz)) || (q.idsz && user_write(m, q.id, id, q.idsz))) return -EFAULT;
  return user_write(m, addr, &q, len);
}

static void maps_lines(FILE *f, proc_t *p, int smaps) {
  mm_t *m = p->mm;
  if (!m) return;
  pthread_mutex_lock(&m->lock);
  for (vma_t *v = m->vmas; v; v = v->next) {
    if (v->start >= v->end - v->pad) continue;
    char path[4096] = "";
    struct maps_query q;
    maps_entry(m, v, &q, path, NULL);
    fprintf(f, "%08llx-%08llx %c%c%c%c %08llx %02x:%02x %llu %s%s\n", q.start, q.end, q.prot & 1 ? 'r' : '-', q.prot & 2 ? 'w' : '-',
            q.prot & 4 ? 'x' : '-', q.prot & 8 ? 's' : 'p', q.off, q.major, q.minor, q.ino, path[0] ? "                          " : "", path);
    if (!smaps) continue;
    uint64_t rss = 0, shared = 0;
    for (uint64_t va = v->start; va < v->end; va += PG) {
      uint64_t nx = pte_skip(m, va);  // no table here: as far as one is missing (a reservation of terabytes)
      if (nx != va) { va = nx - PG; continue; }
      uint64_t *e = pte_walk(m, m->root, va, 0);
      if (!has_frame(*e)) continue;
      rss++;
      if (chunk_owners(*e & PTE_ADDR) > 1) shared++;
    }
    fprintf(f, "Size: %llu kB\nKernelPageSize: 4 kB\nMMUPageSize: 4 kB\nRss: %llu kB\nPss: %llu kB\nShared_Clean: 0 kB\nShared_Dirty: %llu kB\n"
               "Private_Clean: 0 kB\nPrivate_Dirty: %llu kB\nReferenced: %llu kB\nAnonymous: %llu kB\nSwap: 0 kB\nSwapPss: 0 kB\nLocked: %llu kB\n",
            (v->end - v->start) / 1024, rss * 4, (rss - shared) * 4 + shared * 2, shared * 4, (rss - shared) * 4, rss * 4, v->file ? 0 : rss * 4,
            v->locked ? rss * 4 : 0);
  }
  pthread_mutex_unlock(&m->lock);
}

// Read each mapping and its page tables under the same lock. Two adjacent areas can
// cover different pages of a single chunk. Count those pages once, including skew views.
static uint64_t proc_rss_pages(mm_t *m, uint64_t *size, uint64_t *locked) {
  uint64_t n = 0;
  if (size) *size = 0;
  if (locked) *locked = 0;
  if (!m) return 0;
  pthread_mutex_lock(&m->lock);
  if (locked) *locked = mm_locked(m);
  for (vma_t *v = m->vmas; v; v = v->next) {
    if (size) *size += v->end - v->start;
    for (uint64_t va16 = CH_TRUNC(v->start); va16 < v->end; va16 += CH) {
      uint64_t *e = pte_walk(m, m->root, va16, 0);
      if (!e) { va16 = pte_skip(m, va16) - CH; continue; }
      for (int k = 0; k < 4; k++) {
        uint64_t va = va16 + k * PG;
        if (v->start <= va && va < v->end && has_frame(e[k])) n++;
      }
    }
  }
  pthread_mutex_unlock(&m->lock);
  return n;
}

// a thread's state: S while it waits in a call (sleep_wait, or a host call that may wait), R otherwise (LTP and
// others wait for S to know a child sleeps in a call; one shown S before it got there lost the race)
static char run_state(const vtask_t *t) { return t && t != self && __atomic_load_n(&t->asleep, __ATOMIC_RELAXED) ? 'S' : 'R'; }
// (stopped for its tracer: t; by its process's stop: T)
// an exec's auxiliary vector, AT_NULL and all, in its program's words
static void auxv_words(FILE *f, const mm_t *m) {
  if (!m) return;
  size_t n = 0;
  while (n + 2 < sizeof m->auxv / 8 && m->auxv[n]) n += 2;
  for (size_t k = 0; k < n + 2; k++) fwrite(&m->auxv[k], m->x86 == X86_32 ? 4 : 8, 1, f);
}
static char task_state(const proc_t *p, const vtask_t *t) { return t && t->pt.stopped ? 't' : p->stopped ? 'T' : run_state(t); }
static void stat_line(FILE *f, int pid, const char *comm, char state, int ppid, int pgid, int sid, int nth, uint64_t start_ns, uint64_t vsize, uint64_t rss, const uint64_t cpu[4]) {
  // (cpu: its user and system time and its children's, ns, in clock ticks here)
  int fg, tty = vm_tty_stat_locked(sid, &fg);
  fprintf(f, "%d (%.15s) %c %d %d %d %d %d 4194304 0 0 0 0 %llu %llu %llu %llu 20 0 %d 0 %llu %llu %llu 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
          pid, comm, state, ppid, pgid, sid, tty, fg, cpu[0] / 10000000, cpu[1] / 10000000, cpu[2] / 10000000, cpu[3] / 10000000, nth, start_ns / 10000000, vsize, rss);
}
// (groups: the supplementary ones, as Linux lists them after Gid, each followed by a space; NULL: no line)
static void status_lines(FILE *f, int pid, int tid, const char *comm, char state, int ppid, const vtask_t *t, const uint32_t *u, const uint32_t *g, const struct dkl_ids *groups, uint64_t lck_kb, uint64_t rss_kb, int nth) {
  fprintf(f, "Name:\t%.15s\nState:\t%s\nTgid:\t%d\nPid:\t%d\nPPid:\t%d\nTracerPid:\t%d\nUid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n",
          comm, state == 'Z' ? "Z (zombie)" : state == 'T' ? "T (stopped)" : state == 't' ? "t (tracing stop)" : "S (sleeping)",
          pid, tid, ppid, t && t->pt.tracer ? guest_pid_view_local_locked(gm_proc_view, t->pt.tracer->proc->pid) : 0, u[0], u[1], u[2], u[3], g[0], g[1], g[2], g[3]);
  if (groups) {
    fputs("Groups:\t", f);
    for (uint32_t k = 0; k < groups->ngroups; k++) fprintf(f, "%u ", groups->groups[k]);
    fputc('\n', f);
  }
  fprintf(f, "VmLck:\t%llu kB\nVmRSS:\t%llu kB\nThreads:\t%d\n", lck_kb, rss_kb, nth);
}
// Hierarchy membership and the mount table shown to the reader.
static int fixed_file(FILE *f, const char *name, proc_t *p) {
  if (!strcmp(name, "cgroup")) cgroup_proc_print_locked(f, p);
  else if (!strcmp(name, "mountinfo") || !strcmp(name, "mounts")) sys_mounts_print(f, !strcmp(name, "mountinfo"));
  else return 0;
  return 1;
}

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

// a process's /proc directory and the file just made in it (out, if it is in it), as Linux's task_dump_owner
// owns them: the directory by the process's effective uid and gid (which ps shows as its user), the files
// by them too but while it is not dumpable (a setuid without an exec since), root's
static void proc_owned(const char *dir, int pid, const char *out, uint32_t u, uint32_t g, int dumpable) {
  char d[4096];
  int l = snprintf(d, sizeof d, "%s/%d", dir, pid);
  ids_set_owner_path(d, u, g);
  if (out && !strncmp(out, d, (size_t)l) && out[l] == '/') ids_set_owner_path(out, dumpable ? u : 0, dumpable ? g : 0);
}
// gpu_pipe_st replaces the pipe's stat with the node's, so pass a copy.
static int proc_gpu_pipe(struct stat st) { return gpu_pipe_st(&st); }
// /proc/sysvipc: its three files written fresh on each lookup, a temporary file renamed over each (the VM's
// processes share the directory)
static int sysvipc(const char *name, char *out, const char *dir) {
  char n[256], p[4096], tmp[4100];
  strlcpy(n, name, sizeof n);
  size_t l0 = strlen(n);
  for (size_t l = l0; l && n[l - 1] == '/'; l--) n[l - 1] = 0;
  if (strcmp(n, "sysvipc") && strcmp(n, "sysvipc/msg") && strcmp(n, "sysvipc/sem") && strcmp(n, "sysvipc/shm")) return -2;
  if (strlen(n) != l0 && strcmp(n, "sysvipc")) return -20;  // sysvipc/msg/: ENOTDIR
  char base[4096];
  uint64_t ns = ipc_namespace();
  if (ns) {
    snprintf(base, sizeof base, "%s-threads", dir); mkdir(base, 0700);
    snprintf(base, sizeof base, "%s-threads/ipc-%llu", dir, (unsigned long long)ns); mkdir(base, 0700);
  } else strlcpy(base, dir, sizeof base);
  snprintf(p, sizeof p, "%s/sysvipc", base);
  mkdir(p, 0700);
  static const char *const files[] = {"msg", "sem", "shm"};
  for (int k = 0; k < 3; k++) {
    snprintf(p, sizeof p, "%s/sysvipc/%s", base, files[k]);
    snprintf(tmp, sizeof tmp, "%s.XXXXXX", p);
    int fd = mkstemp(tmp);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) { if (fd >= 0) { close(fd); unlink(tmp); } continue; }
    if (k < 2) ipc_proc_print(f, k); else shm_proc_print(f);
    if (fclose(f) || rename(tmp, p)) unlink(tmp);
  }
  snprintf(out, 4096, "%s/%s", base, n);
  return 0;
}
// /proc/<pid>/ns and /proc/<pid>/task/<tid>/ns: each link names its task's namespace.
// A followed link is the private nsfs backing inode, also recognized by setns and the nsfs ioctls.
static const struct { const char *name, *kind; uint32_t clone; } ns_kinds[] = {
    {"cgroup", "cgroup", 0x02000000}, {"ipc", "ipc", 0x08000000}, {"mnt", "mnt", 0x00020000}, {"net", "net", 0x40000000},
    {"pid", "pid", 0x20000000}, {"pid_for_children", "pid", 0x20000000}, {"time", "time", 0x80}, {"time_for_children", "time", 0x80},
    {"user", "user", 0x10000000}, {"uts", "uts", 0x04000000}};
#define NS_KINDS (sizeof ns_kinds / sizeof *ns_kinds)
static int ns_links(const char *dir, proc_t *p, int pid, vtask_t *task, int taskdir, const char *rest, char *out, int follow) {
  if (!task || task->dead) return -ENOENT;
  char d[4096], x[4200], f[4096], t[64], old[64];
  snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
  if (taskdir) {
    snprintf(d, sizeof d, "%s/%d/task", dir, pid); mkdir(d, 0700);
    snprintf(d, sizeof d, "%s/%d/task/%d", dir, pid, guest_pid_view_local_locked(guest_pid_view_at_path(dir), task->tid)); mkdir(d, 0700);
    snprintf(d, sizeof d, "%s/%d/task/%d/ns", dir, pid, guest_pid_view_local_locked(guest_pid_view_at_path(dir), task->tid));
  } else snprintf(d, sizeof d, "%s/%d/ns", dir, pid);
  mkdir(d, 0700);
  snprintf(f, sizeof f, "%s-threads", proc_root); mkdir(f, 0700);
  strlcpy(out, d, 4096);
  int r = rest[0] ? -ENOENT : 0;
  for (size_t k = 0; k < NS_KINDS; k++) {
    int match = rest[0] && !strcmp(rest + 1, ns_kinds[k].name);
    ino_t ino;
    int e = guest_namespace_file_locked(proc_root, task, p, ns_kinds[k].kind, ns_kinds[k].clone, f, &ino, match && follow, !strcmp(ns_kinds[k].name, "pid_for_children"));
    if (e) return e;
    snprintf(x, sizeof x, "%s/%s", d, ns_kinds[k].name);
    snprintf(t, sizeof t, "%s:[%llu]", ns_kinds[k].kind, (unsigned long long)ino);
    ssize_t n = readlink(x, old, sizeof old);
    if (n != (ssize_t)strlen(t) || memcmp(t, old, strlen(t))) {
      unlink(x);
      if (symlink(t, x)) return -EIO;
    }
    if (match) { r = 0; strlcpy(out, follow ? f : x, 4096); }
  }
  return r;
}
int vm_proc(const char *guest, char *out, int follow, const char *dir) {
  proc_root = dir;  // (known from any lookup: a relative open from /proc/sys's directories too)
  uint64_t ns = gm_proc_view;
  char view_dir[PATH_MAX];
  if (ns) {
    snprintf(view_dir, sizeof view_dir, "%s/.pidns-%llu", dir, (unsigned long long)ns);
    mkdir(view_dir, 0700);
    dir = view_dir;
  }
  if (!strcmp(guest, "/proc")) {  // the directory: one entry per live process
    pthread_mutex_lock(&proc_lock);
    for (int i = 0; i < MAXPROC; i++) if (procs[i] && !procs[i]->reaped && guest_pid_view_visible_locked(ns, procs[i])) { char d[PATH_MAX]; snprintf(d, sizeof d, "%s/%d", dir, guest_pid_view_local_locked(ns, procs[i]->pid)); mkdir(d, 0700); }
    pthread_mutex_unlock(&proc_lock);
    DIR *dd = opendir(dir);
    struct dirent *de;
    while (dd && (de = readdir(dd))) {
      if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
      int n = atoi(de->d_name);
      pthread_mutex_lock(&proc_lock);
      int live = proc_by_pid(guest_pid_view_global_locked(ns, n)) != NULL;
      pthread_mutex_unlock(&proc_lock);
      if (live) continue;
      char d[PATH_MAX]; snprintf(d, sizeof d, "%s/%s", dir, de->d_name);
      DIR *in = opendir(d); struct dirent *fe; char f[PATH_MAX];
      while (in && (fe = readdir(in))) if (fe->d_name[0] != '.') { snprintf(f, sizeof f, "%s/%s", d, fe->d_name); unlink(f); }
      if (in) closedir(in);
      static const char *const subs[] = {"fd", "fdinfo", "ns", "task"};
      for (size_t k = 0; k < sizeof subs / sizeof *subs; k++) { snprintf(f, sizeof f, "%s/%s", d, subs[k]); removefile(f, NULL, REMOVEFILE_RECURSIVE); }
      rmdir(d);
    }
    if (dd) closedir(dd);
    char sv[PATH_MAX];
    snprintf(sv, sizeof sv, "%s/sysvipc", dir);
    mkdir(sv, 0700);
    strlcpy(out, dir, 4096);
    return 0;
  }
  if (!strncmp(guest, "/proc/sysvipc", 13) && (!guest[13] || guest[13] == '/')) return sysvipc(guest + 6, out, dir);
  const char *rest;
  int pid;
  vtask_t *thread = NULL;  // /proc/thread-self: the calling thread
  if (!strncmp(guest, "/proc/self", 10) && (!guest[10] || guest[10] == '/')) { pid = 1; if (self) { pthread_mutex_lock(&proc_lock); pid = guest_pid_view_local_locked(ns, self->proc->pid); pthread_mutex_unlock(&proc_lock); } rest = guest + 10; }
  else if (!strncmp(guest, "/proc/thread-self", 17) && (!guest[17] || guest[17] == '/')) { pid = 1; if (self) { pthread_mutex_lock(&proc_lock); pid = guest_pid_view_local_locked(ns, self->proc->pid); pthread_mutex_unlock(&proc_lock); } rest = guest + 17; thread = self; }
  else if (guest[6] >= '1' && guest[6] <= '9') { char *e; pid = (int)strtol(guest + 6, &e, 10); if (*e && *e != '/') return 1; rest = e; }
  else return 1;
  char name[256];
  strlcpy(name, *rest ? rest + 1 : "", sizeof name);
  for (size_t l = strlen(name); l && name[l - 1] == '/'; l--) name[l - 1] = 0;
  pthread_mutex_lock(&proc_lock);
  proc_t *p = pid > 0 ? proc_by_pid(guest_pid_view_global_locked(ns, pid)) : NULL;
  if (!p || !guest_pid_view_visible_locked(ns, p)) {
    pthread_mutex_unlock(&proc_lock);
    return -2;
  }
  if (!follow && !name[0] && self && (!strcmp(guest, "/proc/self") || !strcmp(guest, "/proc/thread-self"))) {
    // A per-thread name keeps a concurrent readlink in another process
    // from changing the answer between lookup and the host readlinkat.
    char target[64];
    if (thread) snprintf(target, sizeof target, "%d/task/%d", pid, guest_pid_view_local_locked(ns, thread->tid));
    else snprintf(target, sizeof target, "%d", pid);
    snprintf(out, 4096, "%s-threads", dir);
    mkdir(out, 0700);
    snprintf(out, 4096, "%s-threads/%d-%s", dir, self->tid, guest + 6);
    unlink(out);
    int result = symlink(target, out) ? -2 : 0;
    pthread_mutex_unlock(&proc_lock);
    return result;
  }
  int r = 0;
  FILE *f = NULL;
  const char *comm = p->name;
  // a file of task/<tid>/ that is the process's whichever thread's directory it is in: the process's own
  static const char *const shared[] = {"auxv", "cmdline", "environ", "maps", "smaps", "statm", "cgroup", "mountinfo", "mounts", "mem", "pagemap"};
  char *sub = !strncmp(name, "task/", 5) ? strchr(name + 5, '/') : NULL;
  for (unsigned k = 0; sub && k < sizeof shared / sizeof *shared; k++) {
    if (strcmp(sub + 1, shared[k])) continue;
    int tid = atoi(name + 5), there = p->leader_gone && tid == pid;
    for (vtask_t *u = p->tasks; u && !there; u = u->next) there = guest_pid_view_local_locked(ns, u->tid) == tid && !u->dead;
    if (!there) { pthread_mutex_unlock(&proc_lock); return -2; }
    strlcpy(name, shared[k], sizeof name);
    break;
  }
  if (tune_of(name) >= 0 || proc_mem_name(name) || !strcmp(name, "maps")) dump_looked = 1;  // an open of one, by whatever name (a link to it too), is noted
  int nth = p->ntasks + p->leader_gone, ppid = p->parent && guest_pid_view_visible_locked(ns, p->parent) ? guest_pid_view_local_locked(ns, p->parent->pid) : 0;
  vtask_t *lead = NULL;
  for (vtask_t *k = p->tasks; k; k = k->next) if (k->tid == p->pid) lead = k;
  // (an ended first thread's: Z, as Linux shows it; a process the first thread's state)
  char pstate = p->zombie || p->leader_gone ? 'Z' : task_state(p, lead);
  // /proc/<pid>/task: a directory per thread (an ended first thread's too), each with its status, stat and
  // comm; task/<tid>/... as that thread's own
  int task_tid = 0;
  if (!strcmp(name, "task") || !strncmp(name, "task/", 5)) {
    char d[PATH_MAX], x[PATH_MAX];
    snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
    snprintf(d, sizeof d, "%s/%d/task", dir, pid); mkdir(d, 0700);
    DIR *dd = opendir(d); struct dirent *de;
    while (dd && (de = readdir(dd))) {
      if (de->d_name[0] == '.') continue;
      int k = atoi(de->d_name), live = p->leader_gone && k == pid;
      for (vtask_t *u = p->tasks; u && !live; u = u->next) live = guest_pid_view_local_locked(ns, u->tid) == k && !u->dead;
      if (live) continue;
      snprintf(x, sizeof x, "%s/%s", d, de->d_name);
      DIR *in = opendir(x); struct dirent *fe; char f2[PATH_MAX];
      while (in && (fe = readdir(in))) if (fe->d_name[0] != '.') { snprintf(f2, sizeof f2, "%s/%s", x, fe->d_name); unlink(f2); }
      if (in) closedir(in);
      rmdir(x);
    }
    if (dd) closedir(dd);
    for (vtask_t *u = p->tasks; u; u = u->next) if (!u->dead) { snprintf(x, sizeof x, "%s/%d", d, guest_pid_view_local_locked(ns, u->tid)); mkdir(x, 0700); }
    if (p->leader_gone) { snprintf(x, sizeof x, "%s/%d", d, pid); mkdir(x, 0700); }
    if (!name[4]) { strlcpy(out, d, 4096); pthread_mutex_unlock(&proc_lock); return 0; }
    char *e;
    task_tid = (int)strtol(name + 5, &e, 10);
    vtask_t *u = NULL;
    for (vtask_t *v = p->tasks; v; v = v->next) if (guest_pid_view_local_locked(ns, v->tid) == task_tid && !v->dead) u = v;
    if (!u && !(p->leader_gone && task_tid == pid)) { pthread_mutex_unlock(&proc_lock); return -2; }
    snprintf(x, sizeof x, "%s/%d", d, task_tid);
    if (!*e || !strcmp(e, "/")) {
      static const char *files[] = {"status", "stat", "comm"};
      for (unsigned k = 0; k < 3; k++) { char f2[PATH_MAX]; snprintf(f2, sizeof f2, "%s/%s", x, files[k]); int fd = open(f2, O_CREAT | O_WRONLY, 0600); if (fd >= 0) close(fd); }
      strlcpy(out, x, 4096);
      pthread_mutex_unlock(&proc_lock);
      return 0;
    }
    const char *file = e + 1;
    if (!strcmp(file, "cwd") || !strcmp(file, "root") || !strcmp(file, "exe")) {
      if (!u) { pthread_mutex_unlock(&proc_lock); return -ENOENT; }
      thread = u;
      memmove(name, file, strlen(file) + 1);
      goto proc_files;
    }
    if (!strcmp(file, "ns") || !strncmp(file, "ns/", 3)) {
      int e = ns_links(dir, p, pid, u, 1, file + 2, out, follow);
      pthread_mutex_unlock(&proc_lock);
      return e;
    }
    snprintf(out, 4096, "%s/%s", x, file);
    FILE *tf = !strcmp(file, "status") || !strcmp(file, "stat") || !strcmp(file, "comm") ? fopen(out, "w") : NULL;
    if (!tf) { pthread_mutex_unlock(&proc_lock); return -2; }
    char ts = u ? (p->zombie ? 'Z' : task_state(p, u)) : 'Z';
    const char *tcomm = u && u->comm[0] ? u->comm : comm;
    if (file[1] == 'o') fprintf(tf, "%.15s\n", tcomm);
    else if (file[3] == 't' && file[4] == 0) {
      uint64_t cpu[4] = {0};  // (the thread's own; its process's children's)
      if (u) cpu_thread_add(u->mport, &cpu[0], &cpu[1]);
      cpu[2] = p->cpu[2]; cpu[3] = p->cpu[3];
      stat_line(tf, task_tid, tcomm, ts, ppid, guest_pid_view_local_locked(ns, p->pgid), guest_pid_view_local_locked(ns, p->sid), nth, p->start_ns, 0, 0, cpu);
    }
    else {
      pthread_mutex_lock(&dkl_ids_mu);
      struct dkl_ids id = u ? u->ids : p->ids;  // (the thread's own)
      pthread_mutex_unlock(&dkl_ids_mu);
      uint32_t uu[4] = {id.r_uid, id.e_uid, id.s_uid, id.fs_uid}, gg[4] = {id.r_gid, id.e_gid, id.s_gid, id.fs_gid};
      for (int k = 0; k < 4; k++) { uu[k] = guest_user_id_export(uu[k], 0); gg[k] = guest_user_id_export(gg[k], 1); }
      for (uint32_t k = 0; k < id.ngroups; k++) id.groups[k] = guest_user_id_export(id.groups[k], 1);
      uint64_t locked, rss = proc_rss_pages(u ? p->mm : NULL, NULL, &locked);
      status_lines(tf, pid, task_tid, tcomm, ts, ppid, u, uu, gg, &id, locked / 1024, rss * 4, nth);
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
proc_files:
  if (!name[0]) {  // the process's directory
    snprintf(out, 4096, "%s/%d", dir, pid);
    mkdir(out, 0700);
    static const char *files[] = {"auxv", "cmdline", "comm", "environ", "maps", "smaps", "stat", "statm", "status", "cgroup", "mountinfo", "mounts", "mem", "pagemap"};
    for (unsigned k = 0; k < sizeof files / sizeof *files; k++) { char x[PATH_MAX]; snprintf(x, sizeof x, "%s/%s", out, files[k]); int fd = open(x, O_CREAT | O_WRONLY, 0600); if (fd >= 0) close(fd); }
    char cf[PATH_MAX];
    snprintf(cf, sizeof cf, "%s/ns", out); mkdir(cf, 0700);
    for (int k = 0; k < TUNES; k++) dump_filter_file(p, dir, k, cf);  // with their values: an open of one relative to this directory finds it
  } else if (!strcmp(name, "exe") || !strcmp(name, "cwd") || !strcmp(name, "root")) {
    char target[4096];
    struct guest_fs *fs = thread ? task_fs(thread) : lead ? task_fs(lead) : &p->fs;
    if (name[0] != 'e' && !thread && !lead && (p->leader_gone || p->zombie)) { pthread_mutex_unlock(&proc_lock); return -ENOENT; }
    if (name[0] == 'e') strlcpy(target, p->exe, sizeof target);
    else if (name[0] == 'c' && fs->gcwd[0] == '/') strlcpy(target, fs->gcwd, sizeof target);
    else if (name[0] == 'c') sys_host_to_guest(fs->cwd, target, sizeof target);
    else strlcpy(target, fs->root[0] ? fs->root : "/", sizeof target);
    if (follow) {
      if (name[0] == 'e' && p->mm && p->mm->execfile) {
        int h = call_dup_locked(sys_fd_unlinked_image(p->mm->execfile->fd));
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) return -24;
        snprintf(out, 4096, "/dev/fd/%d", h);
        return 0;
      }
      int direct = name[0] == 'c' || (name[0] == 'r' && fs->hroot[0]);
      if (direct) strlcpy(out, name[0] == 'c' ? fs->cwd : fs->hroot, 4096);
      pthread_mutex_unlock(&proc_lock);
      int e = direct ? 0 : sys_resolve(target, out, 1);
      if (!e) strlcpy(dkl_proc_place, target, sizeof dkl_proc_place);  // (with out, as the process is now)
      return e;
    }
    snprintf(out, 4096, "%s/%d", dir, pid);
    mkdir(out, 0700);
    if (thread) {
      int tid = guest_pid_view_local_locked(ns, thread->tid);
      snprintf(out, 4096, "%s/%d/task", dir, pid); mkdir(out, 0700);
      snprintf(out, 4096, "%s/%d/task/%d", dir, pid, tid); mkdir(out, 0700);
      snprintf(out, 4096, "%s/%d/task/%d/%s", dir, pid, tid, name);
    } else snprintf(out, 4096, "%s/%d/%s", dir, pid, name);
    unlink(out);
    if (symlink(target, out)) r = -2;
  } else if (!strcmp(name, "ns") || !strncmp(name, "ns/", 3)) {
    r = ns_links(dir, p, pid, thread ? thread : lead, thread != NULL, name + 2, out, follow);
  } else if (!strcmp(name, "fdinfo") || !strncmp(name, "fdinfo/", 7)) {  // each fd's file, written as it is asked for
    char d[PATH_MAX], x[PATH_MAX];
    snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
    snprintf(d, sizeof d, "%s/%d/fdinfo", dir, pid); mkdir(d, 0700);
    if (name[6] == '/') {  // one's: that alone, with its lines
      int want = name[7] && strlen(name + 7) < 10 && strspn(name + 7, "0123456789") == strlen(name + 7) ? atoi(name + 7) : -1, h = want < 0 ? -1 : fd_host(p, want);
      if (h < 0) r = -2;
      else {
        snprintf(out, 4096, "%s/%d", d, want);
        unlink(out);
        FILE *ff = fopen(out, "w");
        if (ff) { fdinfo_lines(ff, p, want, h); fclose(ff); }
      }
    } else {  // the directory: an empty file for each, to be listed
      DIR *dd = opendir(d); struct dirent *de;
      while (dd && (de = readdir(dd))) if (de->d_name[0] != '.') { snprintf(x, sizeof x, "%s/%s", d, de->d_name); unlink(x); }
      if (dd) closedir(dd);
      for (int g = 0; p->files && g < p->files->n; g++) {
        if (p->files->host[g] < 0) continue;
        snprintf(x, sizeof x, "%s/%d", d, g);
        int ff = open(x, O_CREAT | O_WRONLY, 0600);
        if (ff >= 0) close(ff);
      }
      strlcpy(out, d, 4096);
    }
  } else if (!strcmp(name, "fd") || !strncmp(name, "fd/", 3)) {
    char d[PATH_MAX];
    snprintf(d, sizeof d, "%s/%d", dir, pid); mkdir(d, 0700);
    snprintf(d, sizeof d, "%s/%d/fd", dir, pid); mkdir(d, 0700);
    DIR *dd = opendir(d); struct dirent *de; char x[PATH_MAX];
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
      else if (pidfd_of(h) >= 0) strlcpy(target, "anon_inode:[pidfd]", sizeof target);
      else if (vino_of(h) >= 0) strlcpy(target, "anon_inode:inotify", sizeof target);
      else if (sys_fd_guest(h, target, sizeof target) >= 0) {
        if (gm_detached_path(target)) {
          const char *suffix = strchr(target + 1, '/');
          if (suffix) memmove(target, suffix, strlen(suffix) + 1);
          else strcpy(target, "/");
        }
      }
      else {
        int ok = !fstat(h, &st);
        const char *anon;
        if (ok && (anon = snd_pipe(&st))) strlcpy(target, anon, sizeof target);
        else if (ok && proc_gpu_pipe(st)) strlcpy(target, GPU_NODE_PATH, sizeof target);
        else if (ok && (anon = gpu_anon_inode(&st))) strlcpy(target, anon, sizeof target);
        else snprintf(target, sizeof target, "%s:[%d]", ok && S_ISSOCK(st.st_mode) ? "socket" : "pipe", h);
      }
      snprintf(x, sizeof x, "%s/%d", d, g);
      if (symlink(target, x)) {}
    }
    if (name[2] == '/') {
      int g = strspn(name + 3, "0123456789") == strlen(name + 3) && name[3] ? atoi(name + 3) : -1, h = fd_host(p, g);
      if (h < 0) r = -2;
      else if (follow && h < HREF_MAX && proc_dump_fd[h] && dump_target(h)) {  // a coredump_filter: its file opened anew (an offset and mode of its own)
        snprintf(out, 4096, "%s/%d/%s", dir, proc_dump_fd[h], tune_names[dump_fd_kind[h]]);
        dump_looked = 1;
      } else if (follow) {  // the open file itself, wherever it lives (even outside the root)
        int d = call_dup_locked(h);
        if (d < 0) r = -24; else snprintf(out, 4096, "/dev/fd/%d", d);
      }
      else snprintf(out, 4096, "%s/%d", d, g);
    } else strlcpy(out, d, 4096);
  } else if (tune_of(name) >= 0) {
    r = dump_filter_file(p, dir, tune_of(name), out);
  } else if (proc_mem_name(name)) {  // an empty file, the same one each time, for vm_mem_noted to know (vm/procmem.c)
    snprintf(out, 4096, "%s/%d", dir, pid);
    mkdir(out, 0700);
    snprintf(out, 4096, "%s/%d/%s", dir, pid, name);
    int fd = open(out, O_WRONLY | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) r = -2; else close(fd);
  } else if ((f = thread && !strcmp(name, "status") ? thread_file(dir, thread->tid, out) : proc_file(dir, pid, name, out))) {
    if (!strcmp(name, "cmdline")) fwrite(p->cmdline ? p->cmdline : "", 1, p->cmdline ? p->cmdlen : 0, f);
    else if (!strcmp(name, "environ")) fwrite(p->environ ? p->environ : "", 1, p->environ ? p->envlen : 0, f);
    else if (!strcmp(name, "comm")) fprintf(f, "%.15s\n", comm);
    else if (!strcmp(name, "auxv")) auxv_words(f, p->mm);
    else if (!strcmp(name, "maps") || !strcmp(name, "smaps")) maps_lines(f, p, name[0] == 's');
    else if (!strcmp(name, "stat")) {
      uint64_t cpu[4], vsize, rss = proc_rss_pages(p->mm, &vsize, NULL);
      proc_cpu_locked(p, cpu);
      stat_line(f, pid, comm, thread ? task_state(p, thread) : pstate, ppid, guest_pid_view_local_locked(ns, p->pgid), guest_pid_view_local_locked(ns, p->sid), nth, p->start_ns, vsize, rss, cpu);
    } else if (!strcmp(name, "statm")) {
      uint64_t vsize, rss = proc_rss_pages(p->mm, &vsize, NULL);
      fprintf(f, "%llu %llu 0 0 0 0 0\n", vsize / PG, rss);
    } else if (!strcmp(name, "status")) {
      pthread_mutex_lock(&dkl_ids_mu);  // (one state of its ids: a thread of it may be changing them; thread-self's its own)
      struct dkl_ids id = thread ? thread->ids : p->ids;
      pthread_mutex_unlock(&dkl_ids_mu);
      uint32_t u[4] = {id.r_uid, id.e_uid, id.s_uid, id.fs_uid}, g[4] = {id.r_gid, id.e_gid, id.s_gid, id.fs_gid};
      for (int k = 0; k < 4; k++) { u[k] = guest_user_id_export(u[k], 0); g[k] = guest_user_id_export(g[k], 1); }
      for (uint32_t k = 0; k < id.ngroups; k++) id.groups[k] = guest_user_id_export(id.groups[k], 1);
      uint64_t locked, rss = proc_rss_pages(p->mm, NULL, &locked);
      status_lines(f, pid, thread ? guest_pid_view_local_locked(ns, thread->tid) : pid, comm, thread ? task_state(p, thread) : pstate, ppid, thread ? thread : lead, u, g, &id, locked / 1024, rss * 4, nth);
      // its signals and capabilities: the first thread's (thread-self's: the calling thread's own; an ended
      // first thread's as they were)
      vtask_t *lead = thread ? thread : p->tasks;
      for (vtask_t *k = p->tasks; k && !thread; k = k->next) if (k->tid == p->pid) { lead = k; break; }
      struct thread_state s;
      thread_state_of(p, lead, &s);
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
    else if (!fixed_file(f, name, p)) { fclose(f); f = NULL; unlink(out); r = -2; }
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

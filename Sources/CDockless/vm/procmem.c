// /proc/<pid>/mem and /proc/<pid>/pagemap, as Linux's fs/proc/base.c and task_mmu.c answer them: the opener needs
// the access to the process ptrace would (vm/processvm.c), and the descriptor stays the address space's it was
// opened on: once that is gone (an exec, the exit) a read is the end of the file. The host file behind one is
// empty: it keeps the position, and what is read and written goes to the process's memory. So are the cgroup's
// files whose text is made as they are read (vm/cgroup.c): made at a read of the start and kept with the
// descriptor for the reads after it, as Linux's seq_file does, so that one read in pieces is one text's.
#include "vm.h"

enum { MEM = 1, PAGEMAP, MAPS, CGROUP };
static struct memfd_of { uint8_t kind, mode; int pid; uint64_t start, serial; enum cgroup_live live; uint64_t cg_id; char *text; size_t len; } hmem[HREF_MAX];  // (proc_lock)
static int nmem;  // how many (atomic): none, and a read or write need not look

int proc_mem_name(const char *name) { return !strcmp(name, "mem") ? MEM : !strcmp(name, "pagemap") ? PAGEMAP : 0; }

// proc_lock held, as for vm_mem_closed. Host fd h, opened by t (O_ACCMODE mode, or -1: the host fd's): 0, or -EACCES
// when it is one of these and t has no access. One received in a message is judged by its receiver, and one that
// may not is a descriptor of nothing
int vm_mem_noted(vtask_t *t, int h, int mode) {
  char path[PATH_MAX], name[16];
  const char *rel;
  int pid, end = 0;
  if (h < 0 || h >= HREF_MAX || hmem[h].kind || fcntl(h, F_GETPATH, path) < 0) return 0;
  enum cgroup_live live = cgroup_live(path);
  struct stat cg_st;
  if (live && !fstat(h, &cg_st) && S_ISREG(cg_st.st_mode)) {
    uint64_t id;
    int r = cgroup_file_id(h, path, &id);
    if (r) return r;
    hmem[h] = (struct memfd_of){.kind = CGROUP, .mode = (uint8_t)(mode >= 0 ? mode : fcntl(h, F_GETFL) & O_ACCMODE), .live = live, .cg_id = id};
    __atomic_add_fetch(&nmem, 1, __ATOMIC_RELAXED);
    return 0;
  }
  if (!(rel = proc_root_rel(path))) return 0;
  if (sscanf(rel, "/%d/%15[a-z]%n", &pid, name, &end) != 2 || rel[end]) return 0;
  int kind = !strcmp(name, "maps") ? MAPS : proc_mem_name(name);
  if (!kind) return 0;
  pid = guest_pid_at_path_locked(path, pid);
  proc_t *q = proc_by_pid(pid);
  int may = q && !q->zombie && q->mm && t && vm_ptrace_may(t, q);
  if (!may && mode >= 0) return q && !q->zombie ? -EACCES : -ESRCH;
  // (one not dumpable has them root's, 0600 and 0400: not even its own to open, once its ids are not root's)
  if (kind != MAPS && mode >= 0 && __atomic_load_n(&q->pflags.undumpable, __ATOMIC_RELAXED) && t->ids.fs_uid && !dkl_cap(&t->caps, 1) &&
      !(mode == O_RDONLY && dkl_cap(&t->caps, 2)))
    return -EACCES;
  hmem[h] = (struct memfd_of){(uint8_t)kind, (uint8_t)(mode >= 0 ? mode : fcntl(h, F_GETFL) & O_ACCMODE), may ? pid : 0, may ? q->start_ns : 0, may ? q->mm->serial : 0, CG_FIXED, 0, NULL, 0};
  if (kind != MAPS) __atomic_add_fetch(&nmem, 1, __ATOMIC_RELAXED);
  return 0;
}
void vm_mem_closed(int h) {
  if (!hmem[h].kind) return;
  if (hmem[h].kind != MAPS) __atomic_sub_fetch(&nmem, 1, __ATOMIC_RELAXED);
  free(hmem[h].text);
  hmem[h].text = NULL;
  hmem[h].kind = 0;
}
static int mem_kind(vtask_t *t, int fd) {
  if (!__atomic_load_n(&nmem, __ATOMIC_RELAXED)) return 0;
  pthread_mutex_lock(&proc_lock);
  int h = fd_host(t->proc, fd), kind = h >= 0 && h < HREF_MAX ? hmem[h].kind : 0;
  pthread_mutex_unlock(&proc_lock);
  return kind;
}
int vm_mem_source(vtask_t *t, int fd) { int kind = mem_kind(t, fd); return kind && kind != MAPS; }
int vm_cgroup_fd(vtask_t *t, int fd) { return mem_kind(t, fd) == CGROUP; }
// h's text for a read at off (proc_lock held)
static char *text_at(int h, uint64_t off, size_t *len) {
  struct memfd_of *f = &hmem[h];
  if (!off || !f->text) {
    free(f->text);
    f->text = cgroup_text(f->live, f->cg_id, &f->len);
  }
  *len = f->len;
  return f->text;
}

// Pin the address space named at open, never one installed since by exec.
static mm_t *mem_target(struct memfd_of f) {
  proc_t *q = f.pid ? proc_by_pid(f.pid) : NULL;
  if (!q || q->zombie || q->start_ns != f.start || !q->mm || q->mm->serial != f.serial) return NULL;
  __atomic_add_fetch(&q->mm->users, 1, __ATOMIC_SEQ_CST);
  return q->mm;
}

int64_t vm_maps_query(vtask_t *t, int fd, uint64_t addr) {
  pthread_mutex_lock(&proc_lock);
  int h = fd_host(t->proc, fd);
  if (h < 0 || h >= HREF_MAX || hmem[h].kind != MAPS) {
    int bad = h < 0 || (h < HREF_MAX && hopath[h]);
    pthread_mutex_unlock(&proc_lock);
    return bad ? -EBADF : -ENOTTY;
  }
  mm_t *of = mem_target(hmem[h]);
  pthread_mutex_unlock(&proc_lock);
  if (!of) return -ESRCH;
  int64_t r = proc_maps_query(t->mm, of, addr);
  mm_put(of);
  return r;
}

// one transfer at offset off: the bytes moved, or -errno
static int64_t mem_move(mm_t *m, mm_t *of, int rd, uint64_t off, uint64_t va, uint64_t len) {
  char buf[PG];
  uint64_t done = 0;
  while (done < len) {
    uint64_t at = off + done, n = PG - (at & (PG - 1));
    if (n > len - done) n = len - done;
    if (rd ? mm_force(of, at, buf, n, 0) : 0) return done ? (int64_t)done : -EIO;
    if (rd ? user_write(m, va + done, buf, n) : user_read(m, va + done, buf, n)) return done ? (int64_t)done : -EFAULT;
    if (!rd && mm_force(of, at, buf, n, 1)) return done ? (int64_t)done : -EIO;
    done += n;
  }
  return (int64_t)done;
}
// an 8-byte entry a page: bit 63 present, 61 a file's or shared, 56 mapped here alone; frame numbers 0, as Linux
// shows them to a reader without CAP_SYS_ADMIN
static int64_t map_read(mm_t *m, mm_t *of, uint64_t off, uint64_t va, uint64_t len) {
  if ((off | len) & 7) return -EINVAL;
  uint64_t end = mm_limit(of) / PG * 8, done = 0, out[256];
  while (done < len && off + done < end) {
    uint64_t n = (len - done < end - off - done ? len - done : end - off - done) / 8;
    if (n > 256) n = 256;
    mm_pagemap(of, (off + done) / 8 * PG, n, out);
    if (user_write(m, va + done, out, n * 8)) return done ? (int64_t)done : -EFAULT;
    done += n * 8;
  }
  return (int64_t)done;
}

// a read or write call (arm64's number nr, its arguments) on one of these: 1, with its result in *r
int vm_mem_io(vtask_t *t, int nr, const uint64_t *a, int64_t *r) {
  if (!__atomic_load_n(&nmem, __ATOMIC_RELAXED)) return 0;
  mm_t *m = t->mm, *of = NULL;
  pthread_mutex_lock(&proc_lock);
  int h = fd_host(t->proc, (int)a[0]);
  if (h < 0 || h >= HREF_MAX || !hmem[h].kind || hmem[h].kind == MAPS) { pthread_mutex_unlock(&proc_lock); return 0; }
  struct memfd_of f = hmem[h];
  of = mem_target(f);
  href_get(h);
  int rd = nr == 63 || nr == 65 || nr == 67 || nr == 69 || nr == 286, vec = nr == 65 || nr == 66 || nr == 69 || nr == 70 || nr == 286 || nr == 287;
  int at = nr == 67 || nr == 68 || nr == 69 || nr == 70 || ((nr == 286 || nr == 287) && (int64_t)a[3] != -1);
  uint64_t one[2] = {a[1], a[2]}, *iov = one, n = vec ? a[2] : 1, moved = 0;
  int64_t e = 0;
  uint64_t off = at ? a[3] : (uint64_t)lseek(h, 0, SEEK_CUR);
  size_t len = 0;
  char *text = f.kind == CGROUP && rd ? text_at(h, off, &len) : NULL;
  int locked = f.kind == CGROUP;  // (to the end: its text is the descriptor's, and two readers share one position)
  if (!locked) pthread_mutex_unlock(&proc_lock);

  struct stat cg_st;
  if (f.kind == CGROUP && (fstat(h, &cg_st) || !cg_st.st_nlink)) e = -19;
  else if (f.kind == CGROUP && rd && !text) e = -ENOMEM;
  if (f.mode == (rd ? O_WRONLY : O_RDONLY)) e = -EBADF;
  else if (!rd && f.kind == PAGEMAP) e = -EINVAL;  // (a file with no write)
  else if (vec && n > 1024) e = -EINVAL;
  else if (vec && n) {
    if (!(iov = malloc(n * 16))) e = -ENOMEM;
    else if (user_read(m, a[1], iov, n * 16)) e = -EFAULT;
  }
  if (!e && (int64_t)off < 0) e = -EINVAL;
  if (!e && f.kind == CGROUP && !rd) {
    // kernfs takes at most one page of a write, as one command (also for writev). Never pass data to the host file.
    char buf[PG + 1];
    size_t total = 0;
    for (uint64_t k = 0; k < n; k++) {
      uint64_t want = iov[2 * k + 1];
      if (want > PG - total) { e = -22; break; }
      if (want && user_read(m, iov[2 * k], buf + total, want)) { e = -EFAULT; break; }
      total += (size_t)want;
    }
    if (!e && total) {
      e = cgroup_write(t, f.live, f.cg_id, buf, total);
      if (!e) {
        moved = total;
        off += total;
        free(hmem[h].text);
        hmem[h].text = NULL;
        hmem[h].len = 0;
      }
    }
  }
  for (uint64_t k = 0; !e && (of || text) && k < n; k++) {
    uint64_t want = iov[2 * k + 1];
    if (!want) continue;
    if (want > 0x7ffff000) want = 0x7ffff000;
    int64_t got;
    if (text) {
      got = off >= len ? 0 : (int64_t)(want < len - off ? want : len - off);
      if (got && user_write(m, iov[2 * k], text + off, (size_t)got)) got = -EFAULT;
    } else got = f.kind == PAGEMAP ? map_read(m, of, off, iov[2 * k], want) : mem_move(m, of, rd, off, iov[2 * k], want);
    if (got < 0) { e = got; break; }
    moved += (uint64_t)got; off += (uint64_t)got;
    if ((uint64_t)got < want) break;
  }
  if (iov != one) free(iov);
  if (moved && !at) lseek(h, (off_t)off, SEEK_SET);
  *r = moved ? (int64_t)moved : e;
  if (of) mm_put(of);
  if (!locked) pthread_mutex_lock(&proc_lock);
  href_put(h);
  pthread_mutex_unlock(&proc_lock);
  return 1;
}

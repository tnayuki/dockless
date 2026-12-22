// process_vm_readv and process_vm_writev, as Linux's mm/process_vm_access.c answers them: another process's
// memory read or written through its page tables, as far as the first part that faults (the bytes moved so
// far, EFAULT for none). The caller needs ptrace's attach access (PTRACE_MODE_ATTACH_REALCREDS): its real ids
// every id of the target's and the target dumpable, or CAP_SYS_PTRACE; its own process it always has (an
// undumpable one too, as Linux's same_thread_group).
#include "vm.h"

#define UIO_MAXIOV 1024
struct seg { uint64_t base, len; };

// n iovecs at va, the program's (an i386 program's 8 bytes each): their total, EINVAL past SSIZE_MAX
static int64_t read_vec(mm_t *m, uint64_t va, uint64_t n, struct seg *out) {
  if (n > UIO_MAXIOV) return -EINVAL;
  uint64_t total = 0;
  for (uint64_t k = 0; k < n; k++) {
    if (m->x86 == X86_32) {
      uint32_t v[2];
      if (user_read(m, va + 8 * k, v, sizeof v)) return -EFAULT;
      out[k] = (struct seg){v[0], v[1]};
      if ((int32_t)v[1] < 0) return -EINVAL;
    } else if (user_read(m, va + 16 * k, &out[k], sizeof out[k])) return -EFAULT;
    if ((int64_t)out[k].len < 0 || out[k].len > INT64_MAX - total) return -EINVAL;
    total += out[k].len;
  }
  return (int64_t)total;
}

int vm_ptrace_may(vtask_t *t, proc_t *q) {
  const struct dkl_ids *a = &t->ids, *b = &q->ids;
  return q == t->proc || dkl_cap(&t->caps, 19) ||
         (!__atomic_load_n(&q->pflags.undumpable, __ATOMIC_RELAXED) && a->r_uid == b->r_uid && a->r_uid == b->e_uid &&
          a->r_uid == b->s_uid && a->r_gid == b->r_gid && a->r_gid == b->e_gid && a->r_gid == b->s_gid);
}

int64_t do_process_vm(vtask_t *t, int write, int pid, uint64_t lva, uint64_t ln, uint64_t rva, uint64_t rn, uint64_t flags) {
  mm_t *m = t->mm;
  if (flags) return -EINVAL;
  static __thread struct seg lv[UIO_MAXIOV], rv[UIO_MAXIOV];
  int64_t lt = read_vec(m, lva, ln, lv);
  if (lt < 0) return lt;
  int64_t rt = read_vec(m, rva, rn, rv);
  if (rt < 0) return rt;
  if (!lt) return 0;
  pthread_mutex_lock(&proc_lock);
  proc_t *q = pid > 0 ? proc_by_pid(pid) : NULL;
  mm_t *qm = q && !q->zombie ? q->mm : NULL;
  int may = 0;
  if (qm) {
    may = vm_ptrace_may(t, q);
    if (may) __atomic_add_fetch(&qm->users, 1, __ATOMIC_SEQ_CST);
  }
  pthread_mutex_unlock(&proc_lock);
  if (!qm) return -ESRCH;
  if (!may) return -EPERM;
  // the local and remote segments walked together, a page's worth at a time
  char buf[4096];
  int64_t done = 0, err = 0;
  uint64_t li = 0, lo = 0, ri = 0, ro = 0;
  while (li < ln && ri < rn && !err) {
    if (lo == lv[li].len) { li++; lo = 0; continue; }
    if (ro == rv[ri].len) { ri++; ro = 0; continue; }
    uint64_t n = lv[li].len - lo;
    if (n > rv[ri].len - ro) n = rv[ri].len - ro;
    if (n > sizeof buf) n = sizeof buf;
    uint64_t l = lv[li].base + lo, r = rv[ri].base + ro;
    if (write) err = user_read(m, l, buf, n) || user_write(qm, r, buf, n);
    else err = user_read(qm, r, buf, n) || user_write(m, l, buf, n);
    if (err) break;
    done += (int64_t)n; lo += n; ro += n;
  }
  mm_put(qm);
  return done ? done : err ? -EFAULT : 0;
}

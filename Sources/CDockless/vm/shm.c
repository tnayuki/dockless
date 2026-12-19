// SysV shared memory: the container's own namespace, segments as shared objects.
#include "vm.h"

static int seg_nattch(sobj_t *o);

static struct { int used, key, removed, mode; uint64_t size; sobj_t *obj; int cpid, lpid; int64_t ctime; } segs[MAXSEGS];

static int seg_nattch(sobj_t *o) {  // proc_lock held: address spaces with an attachment
  int n = 0;
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];
    if (!p || p->zombie || !p->mm) continue;
    pthread_mutex_lock(&p->mm->lock);
    for (vma_t *v = p->mm->vmas; v; v = v->next) if (v->obj == o && !v->obj_off) { n++; break; }
    pthread_mutex_unlock(&p->mm->lock);
  }
  return n;
}

int64_t do_shmget(int key, uint64_t size, int flags) {
  pthread_mutex_lock(&proc_lock);
  int i = -1;
  if (key) for (int k = 0; k < MAXSEGS; k++) if (segs[k].used && !segs[k].removed && segs[k].key == key) { i = k; break; }
  int64_t r;
  if (i >= 0) r = (flags & 01000) && (flags & 02000) ? -17 : size > segs[i].size ? -EINVAL : i;
  else if (key && !(flags & 01000)) r = -2;
  else if (!size || size > (8ull << 30)) r = -EINVAL;
  else {
    for (i = 0; i < MAXSEGS && segs[i].used; i++) {}
    if (i == MAXSEGS) r = -28;
    else {
      segs[i].used = 1; segs[i].key = key; segs[i].removed = 0; segs[i].mode = flags & 0777;
      segs[i].size = size; segs[i].obj = sobj_anon(); segs[i].obj->size = (size + CH - 1) & ~(CH - 1); segs[i].cpid = self ? self->proc->pid : 0; segs[i].ctime = time(NULL);
      r = i;
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

int64_t do_shmat(vtask_t *t, int id, uint64_t addr, int flags) {
  pthread_mutex_lock(&proc_lock);
  if (id < 0 || id >= MAXSEGS || !segs[id].used) { pthread_mutex_unlock(&proc_lock); return -EINVAL; }
  sobj_t *o = segs[id].obj;
  uint64_t len = (segs[id].size + CH - 1) & ~(CH - 1);
  uint64_t size = PG_ROUND(segs[id].size);
  sobj_get(o);
  pthread_mutex_unlock(&proc_lock);
  mm_t *m = t->mm;
  uint64_t lim = lock_with_limit(t, m, 0, 0);
  if (addr) addr = (flags & 020000) ? addr & ~(CH - 1) : addr;  // SHM_RND
  if ((addr & (CH - 1)) || !mm_range_ok(m, addr, len)) { pthread_mutex_unlock(&m->lock); sobj_put(o); return -EINVAL; }
  if (!addr) { addr = vma_gap(m, len + CH); addr = (addr + CH - 1) & ~(CH - 1); }
  if (!addr || !mm_range_ok(m, addr, len)) { pthread_mutex_unlock(&m->lock); sobj_put(o); return -12; }
  if (m->lock_future && !lock_room(m, lim, size)) { pthread_mutex_unlock(&m->lock); sobj_put(o); return -11; }  // (EAGAIN: MCL_FUTURE)
  vma_add_obj(m, addr, addr + len, (flags & 010000) ? PROT_READ : PROT_READ | PROT_WRITE, o, 0, 0);
  pthread_mutex_unlock(&m->lock);
  pthread_mutex_lock(&proc_lock);
  if (segs[id].used && segs[id].obj == o) segs[id].lpid = t->proc->pid;  // (attached: the last to, as Linux's shm_lprid; the segment still this one)
  pthread_mutex_unlock(&proc_lock);
  return addr;
}

int64_t do_shmdt(vtask_t *t, uint64_t addr) {
  mm_t *m = t->mm;
  pthread_mutex_lock(&m->lock);
  vma_t *v = vma_find(m, addr);
  if (!v || !v->obj || v->start != addr || v->obj_off) { pthread_mutex_unlock(&m->lock); return -EINVAL; }
  sobj_t *o = v->obj;
  uint64_t end = addr;
  for (vma_t *w = v; w && w->obj == o && w->start == end; w = w->next) end = w->end;
  unmap_range(m, addr, end);
  vma_cut(m, addr, end);
  pthread_mutex_unlock(&m->lock);
  return 0;
}

int64_t do_shmctl(int id, int cmd, uint64_t buf) {
  pthread_mutex_lock(&proc_lock);
  int64_t r = 0;
  if (id < 0 || id >= MAXSEGS || !segs[id].used) r = -EINVAL;
  else if (cmd == 0) {  // IPC_RMID: gone from the namespace now, from memory with its last mapping
    sobj_put(segs[id].obj);
    segs[id].used = 0;
  } else if (cmd == 2 || cmd == 13) {  // IPC_STAT, SHM_STAT: struct shmid64_ds
    _Alignas(8) uint8_t d[112] = {0};
    *(int32_t *)d = segs[id].key;
    *(uint32_t *)(d + 20) = segs[id].mode;
    *(uint64_t *)(d + 48) = segs[id].size;
    *(int64_t *)(d + 72) = segs[id].ctime;
    *(int32_t *)(d + 80) = segs[id].cpid;
    *(int32_t *)(d + 84) = segs[id].lpid;
    *(uint64_t *)(d + 88) = seg_nattch(segs[id].obj);
    if (copy_to_guest(buf, d, sizeof d)) r = -EFAULT;
    else if (cmd == 13) r = id;
  } else if (cmd == 1) r = 0;  // IPC_SET
  else r = -EINVAL;
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// /proc/sysvipc/shm: a line per segment, Linux's columns (owners: root's, which the table does not keep)
void shm_proc_print(FILE *f) {
  fputs("       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime"
        "                   rss                  swap\n", f);
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXSEGS; i++) {
    if (!segs[i].used || segs[i].removed) continue;
    fprintf(f, "%10d %10d  %4o %21llu %5d %5d  %5d %5u %5u %5u %5u %10llu %10llu %10lld %21llu %21llu\n", segs[i].key, i, segs[i].mode,
            segs[i].size, segs[i].cpid, segs[i].lpid, seg_nattch(segs[i].obj), 0, 0, 0, 0, 0ull, 0ull, segs[i].ctime, 0ull, 0ull);
  }
  pthread_mutex_unlock(&proc_lock);
}

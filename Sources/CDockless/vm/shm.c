// SysV shared memory: the container's own namespace, segments as shared objects. Ids, owners and permissions
// as Linux's (vm/ipc.c's struct iperm): an id a slot plus a sequence number times 32768; a removed segment
// lives on (SHM_DEST, its key private) while an address space has it attached.
#include "vm.h"

static int seg_nattch(sobj_t *o);

#define SHM_DEST 01000
#define SHM_LOCKED 02000
#define SHMMAX (8ull << 30)
static struct { int used, removed, locked; struct iperm perm; uint64_t ns, size; sobj_t *obj; int cpid, lpid; int64_t atime, dtime, ctime; } segs[MAXSEGS];
static struct ipc_cycle seg_cyc = {-1, 0};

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


// proc_lock held: whether o is a segment IPC_RMID has removed (remap_file_pages on it: EIDRM, as Linux's shm_mmap)
int shm_obj_removed(sobj_t *o) {
  for (int k = 0; k < MAXSEGS; k++) if (segs[k].used && segs[k].obj == o) return segs[k].removed;
  return 0;
}
// proc_lock held: segment k's slot given back (a removed one, with no attachment left)
static void seg_free(int k) {
  sobj_put(segs[k].obj);
  segs[k].used = 0;
}
// proc_lock held: removed segments no address space has attached any more, gone
static void seg_sweep(void) {
  for (int k = 0; k < MAXSEGS; k++) if (segs[k].used && segs[k].removed && !seg_nattch(segs[k].obj)) seg_free(k);
}
// proc_lock held: the slot an id names, -1 if none
static int seg_of(int id) {
  if (id < 0) return -1;
  int k = id % 32768;
  return k < MAXSEGS && segs[k].used && segs[k].ns == ipc_namespace() && segs[k].perm.seq == (uint16_t)(id / 32768) ? k : -1;
}
static int seg_id(int k) { return k + 32768 * (int)segs[k].perm.seq; }
static int seg_busy(int k) { return segs[k].used; }

int64_t do_shmget(int key, uint64_t size, int flags) {
  pthread_mutex_lock(&proc_lock);
  seg_sweep();
  int i = -1;
  if (key) for (int k = 0; k < MAXSEGS; k++) if (segs[k].used && !segs[k].removed && segs[k].ns == ipc_namespace() && segs[k].perm.key == key) { i = k; break; }
  int64_t r;
  if (i >= 0) {
    if ((flags & 01000) && (flags & 02000)) r = -EEXIST;
    else if (size > segs[i].size) r = -EINVAL;
    else r = ipc_perms(&segs[i].perm, flags);
    if (!r) r = seg_id(i);
  } else if (key && !(flags & 01000)) r = -ENOENT;
  else if (size < 1 || size > SHMMAX) r = -EINVAL;
  else {
    i = ipc_cycle_slot(&seg_cyc, MAXSEGS, seg_busy);
    if (i < 0) r = -ENOSPC;
    else {
      segs[i].ns = ipc_namespace();
      segs[i].used = 1; segs[i].removed = 0; segs[i].locked = 0;
      ipc_perm_new(&segs[i].perm, key, flags, seg_cyc.seq);
      segs[i].size = size; segs[i].obj = sobj_anon(); segs[i].obj->size = (size + CH - 1) & ~(CH - 1);
      segs[i].cpid = self ? self->proc->pid : 0; segs[i].lpid = 0;
      segs[i].atime = segs[i].dtime = 0; segs[i].ctime = time(NULL);
      r = seg_id(i);
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

int64_t do_shmat(vtask_t *t, int id, uint64_t addr, int flags) {
  pthread_mutex_lock(&proc_lock);
  int k = seg_of(id);
  // read and write, or only read (SHM_RDONLY), and execute too (SHM_EXEC)
  int64_t e = k < 0 ? -EINVAL : ipc_perms(&segs[k].perm, ((flags & 010000) ? 0444 : 0666) | ((flags & 0100000) ? 0111 : 0));
  if (e) { pthread_mutex_unlock(&proc_lock); return e; }
  sobj_t *o = segs[k].obj;
  uint64_t len = (segs[k].size + CH - 1) & ~(CH - 1);
  uint64_t size = PG_ROUND(segs[k].size);
  sobj_get(o);
  pthread_mutex_unlock(&proc_lock);
  mm_t *m = t->mm;
  uint64_t lim = lock_with_limit(t, m, 0, 0);
  if (addr) addr = (flags & 020000) ? addr & ~(CH - 1) : addr;  // SHM_RND
  if ((flags & 040000) && !addr) { pthread_mutex_unlock(&m->lock); sobj_put(o); return -EINVAL; }  // SHM_REMAP needs an address
  if ((addr & (CH - 1)) || !mm_range_ok(m, addr, len)) { pthread_mutex_unlock(&m->lock); sobj_put(o); return -EINVAL; }
  if (!addr) { addr = vma_gap(m, len + CH); addr = (addr + CH - 1) & ~(CH - 1); }
  if (!addr || !mm_range_ok(m, addr, len)) { pthread_mutex_unlock(&m->lock); sobj_put(o); return -12; }
  if (m->lock_future && !lock_room(m, lim, size)) { pthread_mutex_unlock(&m->lock); sobj_put(o); return -11; }  // (EAGAIN: MCL_FUTURE)
  vma_add_obj(m, addr, addr + len, ((flags & 010000) ? PROT_READ : PROT_READ | PROT_WRITE) | ((flags & 0100000) ? PROT_EXEC : 0), o, 0, 0);
  pthread_mutex_unlock(&m->lock);
  pthread_mutex_lock(&proc_lock);
  if (segs[k].used && segs[k].obj == o) { segs[k].lpid = t->proc->pid; segs[k].atime = time(NULL); }  // (the segment still this one)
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
  pthread_mutex_lock(&proc_lock);
  for (int k = 0; k < MAXSEGS; k++) if (segs[k].used && segs[k].obj == o) { segs[k].lpid = t->proc->pid; segs[k].dtime = time(NULL); }
  seg_sweep();
  pthread_mutex_unlock(&proc_lock);
  return 0;
}

int64_t do_shmctl(int id, int cmd, uint64_t buf) {
  if (cmd == 3 || cmd == 14) {  // IPC_INFO (struct shminfo64), SHM_INFO (struct shm_info): the highest slot in use
    pthread_mutex_lock(&proc_lock);
    seg_sweep();
    int top = 0, used = 0;
    uint64_t pages = 0;
    for (int k = 0; k < MAXSEGS; k++) if (segs[k].used && segs[k].ns == ipc_namespace()) { top = k; used++; pages += PG_ROUND(segs[k].size) / PG; }
    pthread_mutex_unlock(&proc_lock);
    uint64_t info[9] = {SHMMAX, 1, MAXSEGS, MAXSEGS * 32, SHMMAX / PG * MAXSEGS};
    // (SHM_INFO's resident pages: none counted, as /proc/sysvipc/shm's rss column shows none; the total all of them)
    if (cmd == 14) { memset(info, 0, sizeof info); *(int32_t *)info = used; info[1] = pages; }
    return copy_to_guest(buf, info, cmd == 3 ? 72 : 48) ? -EFAULT : top;
  }
  pthread_mutex_lock(&proc_lock);
  int64_t r = 0;
  int k = cmd == 13 || cmd == 15 ? (id >= 0 && id < MAXSEGS && segs[id].used && segs[id].ns == ipc_namespace() ? id : -1) : seg_of(id);  // SHM_STAT, SHM_STAT_ANY: a slot
  if (k < 0) r = -EINVAL;
  else if (cmd == 0) {  // IPC_RMID: gone from the namespace now (its key private), from memory with its last attachment
    if (!(r = ipc_owner(&segs[k].perm))) {
      segs[k].removed = 1; segs[k].perm.key = 0;
      seg_sweep();
    }
  } else if (cmd == 2 || cmd == 13 || cmd == 15) {  // IPC_STAT, SHM_STAT, SHM_STAT_ANY: struct shmid64_ds
    if (cmd != 15) r = ipc_perms(&segs[k].perm, 0444);
    if (!r) {
      _Alignas(8) uint8_t d[112] = {0};
      struct iperm pm = segs[k].perm;
      pm.mode |= (segs[k].removed ? SHM_DEST : 0) | (segs[k].locked ? SHM_LOCKED : 0);
      ipc_perm_out(d, &pm);
      *(uint64_t *)(d + 48) = segs[k].size;
      *(int64_t *)(d + 56) = segs[k].atime; *(int64_t *)(d + 64) = segs[k].dtime; *(int64_t *)(d + 72) = segs[k].ctime;
      *(int32_t *)(d + 80) = guest_pid_local_current(segs[k].cpid);
      *(int32_t *)(d + 84) = guest_pid_local_current(segs[k].lpid);
      *(uint64_t *)(d + 88) = seg_nattch(segs[k].obj);
      int sid = seg_id(k);
      pthread_mutex_unlock(&proc_lock);
      if (copy_to_guest(buf, d, sizeof d)) return -EFAULT;
      return cmd == 2 ? 0 : sid;
    }
  } else if (cmd == 1) {  // IPC_SET: owner, group and mode
    _Alignas(8) uint8_t d[112];
    pthread_mutex_unlock(&proc_lock);
    if (copy_from_guest(buf, d, sizeof d)) return -EFAULT;
    pthread_mutex_lock(&proc_lock);
    if ((k = seg_of(id)) < 0) r = -EINVAL;
    else if (!(r = ipc_owner(&segs[k].perm))) {
      segs[k].perm.uid = *(uint32_t *)(d + 4); segs[k].perm.gid = *(uint32_t *)(d + 8);
      segs[k].perm.mode = (segs[k].perm.mode & ~0777u) | (*(uint32_t *)(d + 20) & 0777);
      segs[k].ctime = time(NULL);
    }
  } else if (cmd == 11 || cmd == 12) {  // SHM_LOCK, SHM_UNLOCK: noted only (the Mac's memory is not swapped for it)
    if (!ipc_cap(14) && ipc_euid() != segs[k].perm.uid && ipc_euid() != segs[k].perm.cuid) r = -EPERM;  // CAP_IPC_LOCK, or the owner's
    else segs[k].locked = cmd == 11;
  } else r = -EINVAL;
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// /proc/sysvipc/shm: a line per segment, Linux's columns
void shm_proc_print(FILE *f) {
  fputs("       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime"
        "                   rss                  swap\n", f);
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXSEGS; i++) {
    if (!segs[i].used || segs[i].ns != ipc_namespace()) continue;
    const struct iperm *pm = &segs[i].perm;
    fprintf(f, "%10d %10d  %4o %21llu %5d %5d  %5d %5u %5u %5u %5u %10lld %10lld %10lld %21llu %21llu\n", pm->key, seg_id(i),
            pm->mode | (segs[i].removed ? SHM_DEST : 0) | (segs[i].locked ? SHM_LOCKED : 0), segs[i].size, guest_pid_local_current(segs[i].cpid), guest_pid_local_current(segs[i].lpid),
            seg_nattch(segs[i].obj), pm->uid, pm->gid, pm->cuid, pm->cgid, segs[i].atime, segs[i].dtime, segs[i].ctime, 0ull, 0ull);
  }
  pthread_mutex_unlock(&proc_lock);
}

void shm_namespace_drop_locked(uint64_t id) {
  for (int k = 0; k < MAXSEGS; k++) {
    if (!segs[k].used || segs[k].ns != id) continue;
    segs[k].removed = 1;
    segs[k].perm.key = 0;
  }
  seg_sweep();
}

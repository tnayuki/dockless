// Guest namespaces live in the engine. A task and an open nsfs descriptor each hold references.
#include "vm.h"

#define NEW_MNT 0x00020000u
#define NEW_CGROUP 0x02000000u
#define NEW_UTS 0x04000000u
#define NEW_IPC 0x08000000u
#define NEW_USER 0x10000000u
#define NEW_PID 0x20000000u
#define NEW_NET 0x40000000u
#define NEW_TIME 0x00000080u
#define L_NOTSUP 95
#define MAP_RANGES 340
#define MAP_UNMAPPED UINT32_MAX
#define MAP_OVERFLOW 65534u
struct id_range { uint32_t first, outside, count; };
struct id_ranges { unsigned n; struct id_range v[MAP_RANGES]; };
struct guest_idmap { unsigned refs; struct id_ranges ids[2]; };
struct guest_idmap *guest_idmap_get(struct guest_idmap *map) {
  if (map) __atomic_add_fetch(&map->refs, 1, __ATOMIC_RELAXED);
  return map;
}
void guest_idmap_put(struct guest_idmap *map) {
  if (map && !__atomic_sub_fetch(&map->refs, 1, __ATOMIC_ACQ_REL)) free(map);
}
static uint32_t map_id(const struct guest_idmap *map, uint32_t id, int gid, int reverse) {
  if (!map || id == MAP_UNMAPPED) return id;
  const struct id_ranges *r = &map->ids[!!gid];
  unsigned n = __atomic_load_n(&r->n, __ATOMIC_ACQUIRE);
  for (unsigned i = 0; i < n; i++) {
    const struct id_range *v = &r->v[i];
    uint32_t first = reverse ? v->outside : v->first;
    if (id >= first && id - first < v->count) return (reverse ? v->first : v->outside) + id - first;
  }
  return MAP_UNMAPPED;
}
uint32_t guest_idmap_to_vfs(const struct guest_idmap *map, uint32_t id, int gid) { return map_id(map, id, gid, 0); }
uint32_t guest_idmap_from_vfs(const struct guest_idmap *map, uint32_t id, int gid) { return map_id(map, id, gid, 1); }

struct pid_mapping { struct pid_mapping *next; int global, local, canceled; };
struct guest_namespace {
  struct guest_namespace *next;
  uint32_t type;
  uint64_t id;
  unsigned refs;
  dev_t dev;
  ino_t ino;
  char hostname[65], domainname[65];
  char *path;
  struct guest_namespace *pid_parent;
  struct pid_mapping *pids;
  int next_pid, init_pid, pid_dead;
  unsigned mount_refs;
  struct guest_idmap *idmap;
  uint32_t user_owner, user_group;
  int setgroups_deny, owner_setfcap;
};
static struct guest_namespace *live_namespaces;
static struct guest_namespace *namespace_fds[HREF_MAX];
static uint64_t next_namespace_id;
static int sweep_pid_mounts;
static pthread_mutex_t uts_lock = PTHREAD_MUTEX_INITIALIZER;
static char initial_hostname[65], initial_domainname[65] = "(none)";
static int initial_name_set;

uint64_t gm_namespace(void) { return self && self->namespaces.mnt ? self->namespaces.mnt->id : 0; }
uint64_t ipc_namespace(void) { return self && self->namespaces.ipc ? self->namespaces.ipc->id : 0; }
uint64_t pid_namespace(void) { return self && self->proc->pidns ? self->proc->pidns->id : 0; }
uint64_t uts_namespace(void) { return self && self->namespaces.uts ? self->namespaces.uts->id : 0; }
int guest_userns_active(void) { return self && self->namespaces.user; }
static const struct guest_idmap *current_map(void) { return guest_userns_active() ? self->namespaces.user->idmap : NULL; }
uint32_t guest_user_id_export(uint32_t id, int gid) {
  uint32_t v = guest_idmap_from_vfs(current_map(), id, gid);
  return v == MAP_UNMAPPED ? MAP_OVERFLOW : v;
}
uint32_t guest_user_id_import(uint32_t id, int gid) { return guest_idmap_to_vfs(current_map(), id, gid); }
// Until capabilities are scoped to every user namespace object, a child namespace cannot gain
// capabilities over the initial namespace. This also prevents an exec or capset regaining them.
void guest_userns_restrict(vtask_t *t) {
  pthread_mutex_lock(&dkl_ids_mu);
  t->caps.nobnd = t->caps.noeff = t->caps.noprm = CAP_ALL;
  t->caps.inh = t->caps.amb = 0;
  t->ids.no_new_privs = 1;
  if (t->tid == t->proc->pid) t->proc->ids = t->ids;
  pthread_mutex_unlock(&dkl_ids_mu);
}

void sys_set_hostname(const char *h) {
  pthread_mutex_lock(&uts_lock);
  strlcpy(initial_hostname, h, sizeof initial_hostname);
  initial_name_set = *h != 0;
  strlcpy(initial_domainname, "(none)", sizeof initial_domainname);
  pthread_mutex_unlock(&uts_lock);
}
static void ns_name(const struct guest_namespace *ns, int domain, char *out, size_t n) {
  if (ns) strlcpy(out, domain ? ns->domainname : ns->hostname, n);
  else if (domain) strlcpy(out, initial_domainname, n);
  else if (initial_name_set) strlcpy(out, initial_hostname, n);
  else if (gethostname(out, n)) strlcpy(out, "localhost", n);
  if (n) out[n - 1] = 0;
}
void sys_hostname(char *out, size_t n) {
  pthread_mutex_lock(&uts_lock);
  ns_name(self ? self->namespaces.uts : NULL, 0, out, n);
  pthread_mutex_unlock(&uts_lock);
}
void sys_domainname(char *out, size_t n) {
  pthread_mutex_lock(&uts_lock);
  ns_name(self ? self->namespaces.uts : NULL, 1, out, n);
  pthread_mutex_unlock(&uts_lock);
}
int64_t do_set_uts(vtask_t *t, uint64_t address, uint64_t len, int domain) {
  if (!dkl_cap(&t->caps, 21)) return -EPERM;
  if (len > 64) return -EINVAL;
  char name[65] = {0};
  if (len && user_read(t->mm, address, name, (size_t)len)) return -EFAULT;
  pthread_mutex_lock(&uts_lock);
  struct guest_namespace *ns = t->namespaces.uts;
  if (ns) memcpy(domain ? ns->domainname : ns->hostname, name, sizeof name);
  else {
    memcpy(domain ? initial_domainname : initial_hostname, name, sizeof name);
    if (!domain) initial_name_set = 1;
  }
  pthread_mutex_unlock(&uts_lock);
  return 0;
}

static struct guest_namespace *ns_find(uint32_t type, uint64_t id) {
  for (struct guest_namespace *ns = live_namespaces; ns; ns = ns->next)
    if (ns->type == type && ns->id == id) return ns;
  return NULL;
}
static struct guest_namespace *ns_get(struct guest_namespace *ns) {
  if (ns) {
    if (ns->type == NEW_CGROUP && !cg_namespace_get_locked(ns->id)) return NULL;
    ns->refs++;
  }
  return ns;
}
static void ns_free(struct guest_namespace *ns) {
  for (struct guest_namespace **link = &live_namespaces; *link; link = &(*link)->next) {
    if (*link == ns) { *link = ns->next; break; }
  }
  if (ns->path) unlink(ns->path);
  free(ns->path);
  guest_idmap_put(ns->idmap);
  while (ns->pids) { struct pid_mapping *m = ns->pids; ns->pids = m->next; free(m); }
  free(ns);
}
void guest_cgroup_namespace_gone_locked(uint64_t id) {
  struct guest_namespace *ns = ns_find(NEW_CGROUP, id);
  if (ns) ns_free(ns);
}
static void ns_put(struct guest_namespace *ns) {
  if (!ns || !ns->refs) return;
  if (ns->type == NEW_CGROUP) { ns->refs--; cg_namespace_put_locked(ns->id); return; }
  if (--ns->refs || !ns->id) return;
  if (ns->type == NEW_PID && __atomic_load_n(&ns->mount_refs, __ATOMIC_ACQUIRE)) return;
  if (ns->type == NEW_MNT) gm_namespace_drop(ns->id);
  else if (ns->type == NEW_IPC) { ipc_namespace_drop_locked(ns->id); shm_namespace_drop_locked(ns->id); }
  struct guest_namespace *parent = ns->pid_parent;
  ns_free(ns);
  ns_put(parent);
}
static struct guest_namespace *ns_create(uint32_t type, uint64_t id) {
  struct guest_namespace *ns = calloc(1, sizeof *ns);
  if (!ns) return NULL;
  ns->type = type;
  ns->id = id;
  ns->next = live_namespaces;
  live_namespaces = ns;
  return ns;
}
static uint64_t ns_id(struct guest_namespace *ns) { return ns ? ns->id : 0; }
static int ns_copy(uint32_t type, struct guest_namespace *old, struct guest_namespace **out) {
  struct guest_namespace *ns = ns_create(type, ++next_namespace_id);
  if (!ns) return -ENOMEM;
  ns->refs = 1;
  if (type == NEW_USER) {
    ns->idmap = calloc(1, sizeof *ns->idmap);
    if (!ns->idmap) { ns_put(ns); return -ENOMEM; }
    ns->idmap->refs = 1;
    pthread_mutex_lock(&dkl_ids_mu);
    ns->user_owner = self ? self->ids.e_uid : 0;
    ns->user_group = self ? self->ids.e_gid : 0;
    ns->owner_setfcap = self && dkl_cap(&self->caps, 31);
    pthread_mutex_unlock(&dkl_ids_mu);
  } else if (type == NEW_MNT) {
    int r = gm_namespace_copy(ns_id(old), ns->id);
    if (r) { ns_put(ns); return r; }
  } else if (type == NEW_PID) {
    ns->pid_parent = ns_get(old);
    ns->next_pid = 1;
  } else if (type == NEW_UTS) {
    pthread_mutex_lock(&uts_lock);
    ns_name(old, 0, ns->hostname, sizeof ns->hostname);
    ns_name(old, 1, ns->domainname, sizeof ns->domainname);
    pthread_mutex_unlock(&uts_lock);
  }
  *out = ns;
  return 0;
}
void guest_namespaces_drop_locked(struct guest_nsset *set) {
  ns_put(set->mnt); ns_put(set->uts); ns_put(set->ipc); ns_put(set->pid_children); ns_put(set->user);
  *set = (struct guest_nsset){0};
}
int guest_namespaces_prepare_locked(vtask_t *t, uint64_t flags, struct guest_nsset *out) {
  int result;
  *out = (struct guest_nsset){0};
  if (flags & NEW_MNT) result = ns_copy(NEW_MNT, t->namespaces.mnt, &out->mnt);
  else { out->mnt = ns_get(t->namespaces.mnt); result = 0; }
  if (!result) {
    if (flags & NEW_UTS) result = ns_copy(NEW_UTS, t->namespaces.uts, &out->uts);
    else out->uts = ns_get(t->namespaces.uts);
  }
  if (!result) {
    if (flags & NEW_IPC) result = ns_copy(NEW_IPC, NULL, &out->ipc);
    else out->ipc = ns_get(t->namespaces.ipc);
  }
  if (!result) {
    if (flags & NEW_PID) {
      if (t->proc->pidns != t->namespaces.pid_children) result = -EINVAL;
      else result = ns_copy(NEW_PID, t->proc->pidns, &out->pid_children);
    } else out->pid_children = ns_get(t->namespaces.pid_children);
  }
  if (!result) {
    if (flags & NEW_USER) result = ns_copy(NEW_USER, NULL, &out->user);
    else out->user = ns_get(t->namespaces.user);
  }
  if (result) guest_namespaces_drop_locked(out);
  return result;
}
int guest_clone_flags(vtask_t *t, uint64_t flags) {
  uint64_t nsflags = flags & (NEW_MNT | NEW_UTS | NEW_IPC | NEW_USER | NEW_PID | NEW_NET | NEW_CGROUP);
  if ((flags & NEW_MNT) && (flags & 0x200)) return -EINVAL;  // CLONE_FS
  if ((flags & NEW_IPC) && (flags & 0x40000)) return -EINVAL;  // CLONE_SYSVSEM
  if (nsflags && (flags & 0x10000)) return -EINVAL;  // CLONE_THREAD
  if ((nsflags & ~NEW_USER) && !dkl_cap(&t->caps, 21)) return -EPERM;
  if ((flags & NEW_PID) && (flags & 0x8000)) return -EINVAL;  // CLONE_PARENT
  if ((flags & 0x10000) && t->namespaces.pid_children != t->proc->pidns) return -EINVAL;
  if (flags & NEW_USER) {
    if (t->namespaces.user) return -EPERM;
    if (flags & 0x200) return -EINVAL;  // CLONE_FS across user namespaces
  }
  if (nsflags & NEW_NET) return -L_NOTSUP;
  return 0;
}
int64_t do_unshare(vtask_t *t, uint64_t flags) {
  const uint64_t supported = NEW_MNT | NEW_UTS | NEW_IPC | NEW_CGROUP | NEW_PID | NEW_USER | 0x200 | 0x400;
  const uint64_t known = supported | NEW_USER | NEW_PID | NEW_NET | NEW_TIME | 0x40000 | 0x10000 | 0x100 | 0x800;
  if (flags & ~known) return -EINVAL;
  if ((flags & (NEW_MNT | NEW_UTS | NEW_IPC | NEW_CGROUP | NEW_PID | NEW_NET | NEW_TIME)) && !dkl_cap(&t->caps, 21)) return -EPERM;
  if (flags & ~supported) return -L_NOTSUP;
  if ((flags & NEW_USER) && t->namespaces.user) return -EPERM;
  pthread_mutex_lock(&proc_lock);
  if ((flags & NEW_USER) && t->proc->ntasks > 1) { pthread_mutex_unlock(&proc_lock); return -EINVAL; }
  // The descriptor table, IPC and cgroup membership are still process-wide.
  if ((flags & (NEW_IPC | NEW_CGROUP | 0x400)) && t->proc->ntasks > 1) {
    pthread_mutex_unlock(&proc_lock);
    return -L_NOTSUP;
  }
  struct guest_fs *fs = NULL;
  if (flags & (0x200 | NEW_MNT | NEW_USER)) {
    fs = guest_fs_copy(task_fs(t));
    if (!fs) { pthread_mutex_unlock(&proc_lock); return -ENOMEM; }
  }
  struct guest_nsset set;
  int r = guest_namespaces_prepare_locked(t, flags, &set);
  if (!r && (flags & NEW_CGROUP)) r = cg_namespace_unshare_locked(t);
  if (!r) {
    if ((flags & 0x400) && t->proc->files->users > 1) {
      files_t *old = t->proc->files;
      t->proc->files = files_dup(old);
      files_put(old);
    }
    guest_namespaces_drop_locked(&t->namespaces);
    t->namespaces = set;
    if (flags & NEW_USER) guest_userns_restrict(t);
    if (fs) {
      task_fs_drop(t);
      t->private_fs = fs;
      dkl_cwd = fs->cwd; dkl_gcwd = fs->gcwd; dkl_groot = fs->root;
    }
  } else { guest_fs_put(fs); guest_namespaces_drop_locked(&set); }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

// Files on the engine's private proc backing store carry namespace identity, stably across processes
// and across descriptor passing. The inode, not a user-controlled filename, identifies the object.
int guest_namespace_file_locked(const char *dir, vtask_t *t, proc_t *p, const char *kind, uint32_t type, char *file, ino_t *ino, int hold, int for_children) {
  struct guest_namespace *ns = NULL;
  uint64_t id = 0;
  if (type == NEW_MNT) ns = t ? t->namespaces.mnt : NULL;
  else if (type == NEW_UTS) ns = t ? t->namespaces.uts : NULL;
  else if (type == NEW_IPC) ns = t ? t->namespaces.ipc : NULL;
  else if (type == NEW_CGROUP) id = cg_namespace_id(p);
  else if (type == NEW_PID) ns = for_children && t ? t->namespaces.pid_children : p->pidns;
  else if (type == NEW_USER) ns = t ? t->namespaces.user : NULL;
  if (!ns) ns = ns_find(type, id);
  if (!ns) ns = ns_create(type, id);
  if (!ns) return -ENOMEM;
  snprintf(file, 4096, "%s-threads/ns-%s-%llu", dir, kind, (unsigned long long)ns->id);
  struct stat st;
  int fd = open(file, O_CREAT | O_RDONLY | O_CLOEXEC, 0444);
  if (fd < 0 || fstat(fd, &st)) { if (fd >= 0) close(fd); return -EIO; }
  close(fd);
  if (!ns->path || strcmp(ns->path, file)) {
    free(ns->path);
    ns->path = strdup(file);
    if (!ns->path) return -ENOMEM;
  }
  ns->ino = st.st_ino; ns->dev = st.st_dev;
  *ino = st.st_ino;
  // Hold a followed namespace through its host open and fd adoption, even if its owner exits meantime.
  if (hold && self && self->ns_lookup != ns) { ns_put(self->ns_lookup); self->ns_lookup = ns_get(ns); }
  return 0;
}
void guest_ns_lookup_done_locked(vtask_t *t) { ns_put(t->ns_lookup); t->ns_lookup = NULL; }
void guest_ns_fd_open_locked(int h) {
  if (h < 0 || h >= HREF_MAX) return;
  struct stat st;
  if (fstat(h, &st)) return;
  for (struct guest_namespace *ns = live_namespaces; ns; ns = ns->next) {
    if (ns->ino && ns->dev == st.st_dev && ns->ino == st.st_ino) {
      namespace_fds[h] = ns_get(ns);
      return;
    }
  }
}
void guest_ns_fd_close_locked(int h) {
  if (h < 0 || h >= HREF_MAX) return;
  struct guest_namespace *ns = namespace_fds[h];
  namespace_fds[h] = NULL;
  ns_put(ns);
}
static struct guest_namespace *ns_of_fd(int h) { return h >= 0 && h < HREF_MAX ? namespace_fds[h] : NULL; }
int guest_idmap_acquire(int guest_fd, struct guest_idmap **out) {
  *out = NULL;
  if (!self) return -EBADF;
  pthread_mutex_lock(&proc_lock);
  int fd = fd_host(self->proc, guest_fd);
  struct guest_namespace *ns = ns_of_fd(fd);
  int r = fd < 0 ? -EBADF : !ns || ns->type != NEW_USER || !ns->id || !ns->idmap ? -EINVAL : 0;
  if (!r && (!ns->idmap->ids[0].n || !ns->idmap->ids[1].n)) r = -EINVAL;
  if (!r) *out = guest_idmap_get(ns->idmap);
  pthread_mutex_unlock(&proc_lock);
  return r;
}
// /proc/<pid>/{uid_map,gid_map,setgroups}. The initial namespace uses all valid IDs;
// a child starts empty, and each map is published once, in the parent's global ID space.
int guest_user_map_text_locked(vtask_t *t, int kind, char *out, size_t size) {
  struct guest_namespace *ns = t ? t->namespaces.user : NULL;
  if (kind == USER_SETGROUPS) return snprintf(out, size, "%s\n", ns && ns->setgroups_deny ? "deny" : "allow");
  if (!ns) return snprintf(out, size, "%10u %10u %10u\n", 0u, 0u, UINT32_MAX);
  const struct id_ranges *r = &ns->idmap->ids[kind == USER_GID_MAP];
  size_t used = 0;
  for (unsigned i = 0; i < r->n; i++) {
    const struct id_range *v = &r->v[i];
    int n = snprintf(out + used, size - used, "%10u %10u %10u\n", v->first, v->outside, v->count);
    if (n < 0 || (size_t)n >= size - used) return -E2BIG;
    used += (size_t)n;
  }
  return (int)used;
}
static int number(const char **at, const char *end, uint32_t *out) {
  const char *p = *at;
  if (p == end || *p < '0' || *p > '9') return -EINVAL;
  uint64_t n = 0;
  while (p < end && *p >= '0' && *p <= '9') {
    n = n * 10 + (unsigned)(*p++ - '0');
    if (n > UINT32_MAX) return -EINVAL;
  }
  *at = p; *out = (uint32_t)n;
  return 0;
}
static int horizontal(const char **at, const char *end) {
  const char *start = *at;
  while (*at < end && (**at == ' ' || **at == '\t')) (*at)++;
  return *at != start;
}
static int ranges_overlap(uint32_t a, uint32_t an, uint32_t b, uint32_t bn) {
  return (uint64_t)a + an > b && (uint64_t)b + bn > a;
}
int guest_user_map_write_locked(vtask_t *t, int kind, const char *text, size_t size) {
  struct guest_namespace *ns = t ? t->namespaces.user : NULL;
  if (!ns || !self || (self->namespaces.user && self->namespaces.user != ns)) return -EPERM;
  int privileged = !self->namespaces.user && dkl_cap(&self->caps, kind == USER_UID_MAP ? 7 : 6);
  if (!privileged && self->ids.e_uid != ns->user_owner) return -EPERM;
  if (kind == USER_SETGROUPS) {
    int deny = (size == 4 && !memcmp(text, "deny", 4)) || (size == 5 && !memcmp(text, "deny\n", 5));
    int allow = (size == 5 && !memcmp(text, "allow", 5)) || (size == 6 && !memcmp(text, "allow\n", 6));
    if (!deny && !allow) return -EINVAL;
    if (ns->idmap->ids[1].n || (ns->setgroups_deny && allow)) return -EPERM;
    if (deny) ns->setgroups_deny = 1;
    return 0;
  }
  struct id_ranges *r = &ns->idmap->ids[kind == USER_GID_MAP];
  if (r->n) return -EPERM;
  if (!size || size >= 4096) return -EINVAL;
  struct id_ranges temp = {0};
  const char *p = text, *end = text + size;
  while (p < end) {
    horizontal(&p, end);
    if (temp.n == MAP_RANGES) return -EINVAL;
    struct id_range *v = &temp.v[temp.n];
    if (number(&p, end, &v->first) || !horizontal(&p, end) || number(&p, end, &v->outside) ||
        !horizontal(&p, end) || number(&p, end, &v->count)) return -EINVAL;
    if (!v->count || (uint64_t)v->first + v->count > UINT32_MAX || (uint64_t)v->outside + v->count > UINT32_MAX) return -EINVAL;
    if (kind == USER_UID_MAP && !v->outside && !(self->namespaces.user ? ns->owner_setfcap : dkl_cap(&self->caps, 31))) return -EPERM;
    for (unsigned i = 0; i < temp.n; i++) {
      const struct id_range *old = &temp.v[i];
      if (ranges_overlap(v->first, v->count, old->first, old->count) ||
          ranges_overlap(v->outside, v->count, old->outside, old->count)) return -EINVAL;
    }
    temp.n++;
    horizontal(&p, end);
    if (p < end && *p++ != '\n') return -EINVAL;
  }
  if (!privileged) {
    uint32_t owner = kind == USER_UID_MAP ? ns->user_owner : ns->user_group;
    uint32_t caller = kind == USER_UID_MAP ? self->ids.e_uid : self->ids.e_gid;
    if (temp.n != 1 || temp.v[0].count != 1 || temp.v[0].outside != owner || caller != owner ||
        (kind == USER_GID_MAP && !ns->setgroups_deny)) return -EPERM;
  }
  memcpy(r->v, temp.v, temp.n * sizeof *r->v);
  __atomic_store_n(&r->n, temp.n, __ATOMIC_RELEASE);
  return 0;
}

int64_t do_setns(vtask_t *t, int fd, uint64_t type) {
  pthread_mutex_lock(&proc_lock);
  int h = fd_host(t->proc, fd);
  struct guest_namespace *ns = ns_of_fd(h);
  int r = h < 0 ? -EBADF : !ns || (type && type != ns->type) ? -EINVAL : 0;
  if (!r && !dkl_cap(&t->caps, 21)) r = -EPERM;
  if (!r && (ns->type == NEW_IPC || ns->type == NEW_CGROUP) && t->proc->ntasks > 1) r = -L_NOTSUP;
  if (!r && ns->type == NEW_MNT && (t->private_fs ? t->private_fs->users > 1 : t->proc->ntasks > 1)) r = -EINVAL;
  if (!r) {
    struct guest_namespace **where = NULL;
    switch (ns->type) {
      case NEW_MNT: where = &t->namespaces.mnt; break;
      case NEW_UTS: where = &t->namespaces.uts; break;
      case NEW_IPC: where = &t->namespaces.ipc; break;
      case NEW_CGROUP: r = cg_namespace_set_locked(t, ns->id); break;
      case NEW_USER:
        if (!ns->id || t->namespaces.user || t->proc->ntasks > 1 || task_fs(t)->users > 1) r = -EINVAL;
        else where = &t->namespaces.user;
        break;
      case NEW_PID: {
        struct guest_namespace *target = ns->id ? ns : NULL, *ancestor = target;
        while (ancestor && ancestor != t->proc->pidns) ancestor = ancestor->pid_parent;
        if (ancestor != t->proc->pidns) r = -EINVAL;
        else where = &t->namespaces.pid_children;
        break;
      }
      case NEW_TIME: case NEW_NET: if (ns->id) r = -L_NOTSUP; break;
      default: r = -L_NOTSUP; break;
    }
    if (where) {
      struct guest_namespace *old = *where;
      *where = ns->id ? ns_get(ns) : NULL;
      ns_put(old);
      if (ns->type == NEW_USER) guest_userns_restrict(t);
    }
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}
int vm_ns_ioctl(mm_t *m, int h, uint32_t req, uint64_t arg, int64_t *res, int *is_fd) {
  pthread_mutex_lock(&proc_lock);
  struct guest_namespace *ns = ns_of_fd(h);
  *is_fd = 0;
  if (!ns) { pthread_mutex_unlock(&proc_lock); return 0; }
  switch (req) {
    case 0xb701: {  // NS_GET_USERNS
      if (ns->type == NEW_USER) { *res = -EPERM; break; }
      struct guest_namespace *user = ns_find(NEW_USER, 0);
      int fd = user && user->path ? open(user->path, O_RDONLY | O_CLOEXEC) : -1;
      *res = fd < 0 ? -EIO : fd; *is_fd = fd >= 0;
      break;
    }
    case 0xb702:
      if (ns->type == NEW_USER && ns->id) {
        struct guest_namespace *parent = ns_find(NEW_USER, 0);
        int fd = parent && parent->path ? open(parent->path, O_RDONLY | O_CLOEXEC) : -1;
        *res = fd < 0 ? -EPERM : fd; *is_fd = fd >= 0;
        break;
      }
      if (ns->type != NEW_PID) { *res = ns->type == NEW_USER ? -EPERM : -EINVAL; break; }
      if (!ns->id) { *res = -EPERM; break; }
      {
        struct guest_namespace *parent = ns->pid_parent ? ns->pid_parent : ns_find(NEW_PID, 0);
        int fd = parent && parent->path ? open(parent->path, O_RDONLY | O_CLOEXEC) : -1;
        *res = fd < 0 ? -ENOENT : fd; *is_fd = fd >= 0;
      }
      break;
    case 0xb703: *res = ns->type; break;
    case 0xb704: {  // NS_GET_OWNER_UID
      uint32_t uid = guest_user_id_export(ns->user_owner, 0);
      *res = ns->type != NEW_USER ? -EINVAL : user_write(m, arg, &uid, 4) ? -EFAULT : 0;
      break;
    }
    default: *res = -EINVAL; break;
  }
  pthread_mutex_unlock(&proc_lock);
  return 1;
}

// PIDs and TIDs are allocated in the active namespace and each ancestor. The engine keeps its
// own globally unique numbers in process tables; translate across each Linux API boundary.
uint64_t guest_pid_namespace(const proc_t *p) { return p && p->pidns ? p->pidns->id : 0; }
int guest_pid_visible(const proc_t *viewer, const proc_t *target) {
  struct guest_namespace *ns = viewer ? viewer->pidns : NULL;
  if (!ns) return 1;
  for (struct guest_namespace *q = target->pidns; q; q = q->pid_parent) if (q == ns) return 1;
  return 0;
}
int guest_pid_is_init(const proc_t *p) { return p->pidns ? p->pidns->init_pid == p->pid : p == init_proc && p->pid == 1; }
static int local_pid(const struct guest_namespace *ns, int global) {
  if (!ns || !global) return global;
  for (const struct pid_mapping *m = __atomic_load_n(&ns->pids, __ATOMIC_ACQUIRE); m; m = m->next) if (m->global == global && !__atomic_load_n(&m->canceled, __ATOMIC_ACQUIRE)) return m->local;
  return 0;
}
static int global_pid(const struct guest_namespace *ns, int local) {
  if (!ns || !local) return local;
  for (const struct pid_mapping *m = ns->pids; m; m = m->next) if (m->local == local && !__atomic_load_n(&m->canceled, __ATOMIC_ACQUIRE)) {
    if (local_pid(ns, m->global) != local) return 0;
    // A global number can wrap and be assigned to an outside namespace. Only return IDs still
    // used by a visible process, thread, process group or session.
    for (int i = 0; i < MAXPROC; i++) {
      proc_t *p = procs[i];
      if (!p || p->reaped) continue;
      struct guest_namespace *q = p->pidns;
      while (q && q != ns) q = q->pid_parent;
      if (q != ns) continue;
      if (p->pid == m->global || p->pgid == m->global || p->sid == m->global) return m->global;
      for (vtask_t *t = p->tasks; t; t = t->next) if (t->tid == m->global) return m->global;
    }
    break;
  }
  return 0;
}
int guest_pid_local_locked(const proc_t *viewer, int global) { return local_pid(viewer ? viewer->pidns : NULL, global); }
// The current process holds its namespace throughout the call; map entries are immutable after publication.
int guest_pid_local_current(int global) { return local_pid(self ? self->proc->pidns : NULL, global); }
int guest_pid_global_locked(const proc_t *viewer, int local) { return global_pid(viewer ? viewer->pidns : NULL, local); }
int guest_pid_local(const proc_t *viewer, int global) {
  pthread_mutex_lock(&proc_lock); int n = guest_pid_local_locked(viewer, global); pthread_mutex_unlock(&proc_lock); return n;
}
int guest_pid_global(const proc_t *viewer, int local) {
  pthread_mutex_lock(&proc_lock); int n = guest_pid_global_locked(viewer, local); pthread_mutex_unlock(&proc_lock); return n;
}
int guest_pid_assign_locked(proc_t *p, const struct guest_nsset *set, int tid, int new_process) {
  struct guest_namespace *ns = new_process ? set->pid_children : p->pidns;
  struct pid_mapping *entries[32];
  int depth = 0;
  for (struct guest_namespace *q = ns; q; q = q->pid_parent) {
    if (q->pid_dead) { for (int n = 0; n < depth; n++) free(entries[n]); return -ENOMEM; }
    if (depth == 32 || q->next_pid >= 4194304) { for (int n = 0; n < depth; n++) free(entries[n]); return -ENOSPC; }
    entries[depth] = calloc(1, sizeof *entries[depth]);
    if (!entries[depth]) { for (int n = 0; n < depth; n++) free(entries[n]); return -ENOMEM; }
    depth++;
  }
  int at = 0;
  for (struct guest_namespace *q = ns; q; q = q->pid_parent) {
    struct pid_mapping *m = entries[at++];
    m->global = tid; m->local = q->next_pid++;
    if (m->local == 1) q->init_pid = tid;
    m->next = q->pids; __atomic_store_n(&q->pids, m, __ATOMIC_RELEASE);
  }
  if (new_process) p->pidns = ns_get(ns);
  return 0;
}
void guest_pid_cancel_locked(proc_t *p, int tid) {
  // No later clone can allocate a PID while this clone still holds proc_lock. Readers may already
  // have traversed the new entry, so invalidate it atomically and retain its storage.
  for (struct guest_namespace *ns = p->pidns; ns; ns = ns->pid_parent) {
    struct pid_mapping *m = ns->pids;
    if (!m || m->global != tid) continue;
    __atomic_store_n(&m->canceled, 1, __ATOMIC_RELEASE);
    if (ns->next_pid == m->local + 1) ns->next_pid--;
    if (ns->init_pid == tid) ns->init_pid = 0;
  }
}
void guest_pid_proc_drop_locked(proc_t *p) { ns_put(p->pidns); p->pidns = NULL; }
proc_t *guest_pid_reaper_locked(proc_t *p) {
  if (!p->pidns) return init_proc != p ? init_proc : NULL;
  if (guest_pid_is_init(p)) return p;  // drains its children before it is reaped
  proc_t *r = proc_by_pid(p->pidns->init_pid);
  return r ? r : p->parent;
}
void guest_pid_exit_locked(proc_t *p) {
  if (!p->pidns || !guest_pid_is_init(p)) return;
  p->pidns->pid_dead = 1;
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (q && q != p && !q->zombie && guest_pid_visible(p, q)) signal_proc_locked(q, 9);
  }
}
uint64_t guest_pid_view_at_path(const char *path) {
  const char *tag = strstr(path, "/.pidns-");
  if (!tag) return 0;
  char *end;
  uint64_t id = strtoull(tag + 8, &end, 10);
  return (*end && *end != '/') ? 0 : id;
}
int guest_pid_view_local_locked(uint64_t view, int global) {
  struct guest_namespace *ns = view ? ns_find(NEW_PID, view) : NULL;
  return view && !ns ? 0 : local_pid(ns, global);
}
int guest_pid_view_global_locked(uint64_t view, int local) {
  struct guest_namespace *ns = view ? ns_find(NEW_PID, view) : NULL;
  return view && !ns ? 0 : global_pid(ns, local);
}
int guest_pid_view_visible_locked(uint64_t view, const proc_t *target) {
  if (!view) return 1;
  for (const struct guest_namespace *ns = target->pidns; ns; ns = ns->pid_parent) if (ns->id == view) return 1;
  return 0;
}
int guest_pid_init_ready_locked(proc_t *p) {
  if (!p->pidns || !guest_pid_is_init(p) || !p->pidns->pid_dead) return 1;
  // PID 1's death kills the whole namespace. Do not expose its exit to the ancestor until all
  // descendants are gone. Reap only ended descendants with no process still pointing to them.
  for (;;) {
    int remaining = 0, progress = 0;
    for (int i = 0; i < MAXPROC; i++) {
      proc_t *q = procs[i];
      if (!q || q == p || !guest_pid_visible(p, q)) continue;
      remaining = 1;
      if (!q->zombie || q->ntasks || pt_held_locked(q)) continue;
      int parent = 0;
      for (int j = 0; j < MAXPROC && !parent; j++) parent = procs[j] && procs[j] != q && procs[j]->parent == q;
      if (parent) continue;
      proc_reap_locked(q);
      progress = 1;
    }
    if (!remaining) return 1;
    if (!progress) return 0;
  }
}
int guest_pid_at_path_locked(const char *path, int local) { return guest_pid_view_global_locked(guest_pid_view_at_path(path), local); }
int guest_pid_at_path(const char *path, int local) {
  pthread_mutex_lock(&proc_lock); int n = guest_pid_at_path_locked(path, local); pthread_mutex_unlock(&proc_lock); return n;
}
struct guest_namespace *guest_pid_mount_current(void) { return self ? self->proc->pidns : NULL; }
void guest_pid_mount_get(struct guest_namespace *ns) { if (ns) __atomic_add_fetch(&ns->mount_refs, 1, __ATOMIC_ACQ_REL); }
void guest_pid_mount_put(struct guest_namespace *ns) {
  if (ns && !__atomic_sub_fetch(&ns->mount_refs, 1, __ATOMIC_RELEASE)) __atomic_store_n(&sweep_pid_mounts, 1, __ATOMIC_RELEASE);
}
int guest_pid_sweep_needed(void) { return __atomic_load_n(&sweep_pid_mounts, __ATOMIC_ACQUIRE); }
uint64_t guest_pid_mount_id(struct guest_namespace *ns) { return ns_id(ns); }
void guest_pid_sweep_locked(void) {
  __atomic_store_n(&sweep_pid_mounts, 0, __ATOMIC_RELAXED);
  // The mount lock only drops an atomic pin. Final destruction is deferred here so no path
  // inside the mount lock needs the process lock, including copy on unshare.
  for (;;) {
    struct guest_namespace *gone = NULL;
    for (struct guest_namespace *ns = live_namespaces; ns; ns = ns->next) {
      if (ns->type == NEW_PID && ns->id && !ns->refs && !__atomic_load_n(&ns->mount_refs, __ATOMIC_ACQUIRE)) { gone = ns; break; }
    }
    if (!gone) break;
    struct guest_namespace *parent = gone->pid_parent;
    ns_free(gone);
    ns_put(parent);
  }
}

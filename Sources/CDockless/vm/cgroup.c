// Values for the live files in sys/cgroup.c. The monitor supplies the limits, vm/cpu_quota.c the throttling counters.
// Usage covers the entire engine, including execs and health checks, as in DklCore/API/Stats.swift.
#include "vm.h"
#include <libproc.h>
#include <ctype.h>
#include <mach/mach_time.h>

#include <sys/mman.h>
#include <sys/stat.h>

dkl_resources *engine_resources;

// Replace the file at each start. Never truncate a file a previous engine could still have mapped.
static dkl_resources *resources_map(const char *path, int create) {
  if (create && unlink(path) && errno != ENOENT) return NULL;
  int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | (create ? O_CREAT | O_EXCL : 0), 0600);
  if (fd < 0) return NULL;
  struct stat st;
  void *p = MAP_FAILED;
  if ((!create || !ftruncate(fd, sizeof(dkl_resources))) && !fstat(fd, &st)) {
    if (!S_ISREG(st.st_mode) || st.st_size != sizeof(dkl_resources)) errno = EINVAL;
    else p = mmap(NULL, sizeof(dkl_resources), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  }
  int e = errno;
  close(fd);
  errno = e;
  return p == MAP_FAILED ? NULL : p;
}
dkl_resources *dkl_resources_create(const char *path) { return resources_map(path, 1); }
void dkl_resources_close(dkl_resources *p) { if (p) munmap(p, sizeof *p); }
int resources_open(const char *path) {
  if (engine_resources) { errno = EINVAL; return -1; }
  engine_resources = resources_map(path, 0);
  return engine_resources ? 0 : -1;
}

#define RESOURCE(field) (engine_resources ? __atomic_load_n(&engine_resources->field, __ATOMIC_ACQUIRE) : 0)

static uint64_t usec(uint64_t ticks) {
  mach_timebase_info_data_t tb;
  mach_timebase_info(&tb);
  return ticks * tb.numer / tb.denom / 1000;
}

// A single hierarchy belongs to the engine. IDs are never reused, so an open control file of an
// emptied, removed group cannot affect a subsequent group created at the same path. proc_lock guards
// membership, controller limits and tree updates (including the host directories that expose it).
struct cg {
  struct cg *next, *parent;
  uint64_t id, pids_max, pids_events, max_depth, max_desc;
  int pids_enabled;
  unsigned mounts, pids_file_mounts;  // mount lifetime references (atomic)
  char path[PATH_MAX];  // relative to the hierarchy, with initial slash
};
static struct cg cg_root = {.pids_max = UINT64_MAX, .max_depth = UINT64_MAX, .max_desc = UINT64_MAX, .path = "/"};
static struct cg *groups = &cg_root;
static uint64_t next_cg_id;
static unsigned count_groups = 1;

struct cg_namespace { struct cg_namespace *next; uint64_t id, root; unsigned refs; };
#define CG_NS_INITIAL 0xeffffff0ull
static struct cg_namespace *namespaces;
static uint64_t next_namespace = CG_NS_INITIAL;
static unsigned count_namespaces;

static struct cg *group_by_id(uint64_t id) {
  for (struct cg *g = groups; g; g = g->next) if (g->id == id) return g;
  return NULL;
}
static struct cg *group_at(const char *rel, size_t len) {
  while (len > 1 && rel[len - 1] == '/') len--;
  for (struct cg *g = groups; g; g = g->next) if (strlen(g->path) == len && !strncmp(g->path, rel, len)) return g;
  return NULL;
}
static int contains(struct cg *g, struct cg *child) {
  for (; child; child = child->parent) if (g == child) return 1;
  return 0;
}
static struct cg_namespace *ns_by_id(uint64_t id) {
  for (struct cg_namespace *ns = namespaces; ns; ns = ns->next) if (ns->id == id) return ns;
  return NULL;
}
static struct cg *namespace_root(proc_t *p) {
  struct cg_namespace *ns = p ? ns_by_id(p->cg_namespace) : NULL;
  return ns ? group_by_id(ns->root) : &cg_root;
}
uint64_t cg_namespace_id(proc_t *p) { return p && p->cg_namespace ? p->cg_namespace : CG_NS_INITIAL; }
int cg_namespace_get_locked(uint64_t id) {
  if (id == CG_NS_INITIAL || !id) return 1;
  struct cg_namespace *ns = ns_by_id(id);
  if (!ns) return 0;
  ns->refs++;
  return 1;
}
void cg_namespace_put_locked(uint64_t id) {
  if (id == CG_NS_INITIAL || !id) return;
  struct cg_namespace **where = &namespaces;
  while (*where && (*where)->id != id) where = &(*where)->next;
  if (!*where || --(*where)->refs) return;
  struct cg_namespace *ns = *where;
  *where = ns->next;
  count_namespaces--;
  guest_cgroup_namespace_gone_locked(ns->id);
  free(ns);
}
static int ns_new(proc_t *p) {
  if (count_namespaces >= 4096) return -28;
  struct cg_namespace *ns = calloc(1, sizeof *ns);
  if (!ns) return -ENOMEM;
  ns->id = ++next_namespace;
  ns->root = p->cg_id;
  ns->refs = 1;
  ns->next = namespaces;
  namespaces = ns;
  count_namespaces++;
  cg_namespace_put_locked(p->cg_namespace);
  p->cg_namespace = ns->id;
  return 0;
}
int cg_namespace_copy_locked(proc_t *from, proc_t *to, uint64_t flags) {
  if (from == to) return flags & 0x02000000 ? -EINVAL : 0;
  to->cg_namespace = from->cg_namespace;
  cg_namespace_get_locked(to->cg_namespace);
  if (flags & 0x02000000) {
    int r = ns_new(to);
    if (r) { cg_namespace_put_locked(to->cg_namespace); to->cg_namespace = 0; }
    return r;
  }
  return 0;
}
int cg_namespace_unshare_locked(vtask_t *t) { return ns_new(t->proc); }
int cg_namespace_set_locked(vtask_t *t, uint64_t id) {
  if (!cg_namespace_get_locked(id)) return -ENOENT;
  cg_namespace_put_locked(t->proc->cg_namespace);
  t->proc->cg_namespace = id == CG_NS_INITIAL ? 0 : id;
  return 0;
}

static uint64_t tasks_in(struct cg *g, int recursive) {
  uint64_t n = 0;
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];
    if (!p || p->reaped) continue;
    struct cg *pg = group_by_id(p->cg_id);
    if (pg != g && (!recursive || !contains(g, pg))) continue;
    int tasks = p->ntasks + p->leader_gone;
    n += tasks ? (uint64_t)tasks : 1;
  }
  return n;
}
static uint64_t descendants(struct cg *g) {
  uint64_t n = 0;
  for (struct cg *q = groups; q; q = q->next) if (g != q && contains(g, q)) n++;
  return n;
}
int cgroup_fork_locked(proc_t *p) {
  for (struct cg *g = group_by_id(p->cg_id); g; g = g->parent) {
    if (g->pids_max != UINT64_MAX && tasks_in(g, 1) >= g->pids_max) {
      for (struct cg *q = g; q; q = q->parent) q->pids_events++;
      return -11;
    }
  }
  return 0;
}
static int backing_path(struct cg *g, char *host) {
  return cgroup_backing_path(g->path, host);
}
// Mount entries retain the identity at their source, even after the creating task and its namespace go away.
// A mount namespace copy takes another reference under the mount lock, so get/put must not take proc_lock.
struct cgroup_mount_ref { struct cg *group; unsigned refs; int pids_file; };
static int mount_pin_locked(struct cg *g, int pids_file, struct cgroup_mount_ref **out) {
  struct cgroup_mount_ref *ref = calloc(1, sizeof *ref);
  if (!ref) return -ENOMEM;
  ref->group = g;
  ref->refs = 1;
  ref->pids_file = pids_file;
  __atomic_add_fetch(&g->mounts, 1, __ATOMIC_RELAXED);
  if (pids_file) __atomic_add_fetch(&g->pids_file_mounts, 1, __ATOMIC_RELAXED);
  *out = ref;
  return 0;
}
struct cgroup_mount_ref *cgroup_mount_get(struct cgroup_mount_ref *ref) {
  if (ref) __atomic_add_fetch(&ref->refs, 1, __ATOMIC_RELAXED);
  return ref;
}
void cgroup_mount_put(struct cgroup_mount_ref *ref) {
  if (!ref || __atomic_sub_fetch(&ref->refs, 1, __ATOMIC_ACQ_REL)) return;
  struct cg *g = ref->group;
  if (ref->pids_file) __atomic_sub_fetch(&g->pids_file_mounts, 1, __ATOMIC_RELEASE);
  // The group may be freed by rmdir as soon as its last mount reference is released.
  __atomic_sub_fetch(&g->mounts, 1, __ATOMIC_RELEASE);
  free(ref);
}
int cgroup_mount_namespace(char *out, struct cgroup_mount_ref **ref) {
  pthread_mutex_lock(&proc_lock);
  struct cg *g = namespace_root(self ? self->proc : NULL);
  int n = g ? snprintf(out, 4096, "/sys/fs/cgroup%s", g == &cg_root ? "" : g->path) : -1;
  int r = n < 0 ? -ENOENT : n >= 4096 ? -36 : mount_pin_locked(g, 0, ref);
  pthread_mutex_unlock(&proc_lock);
  return r;
}
int cgroup_mount_source(const char *source, const struct lstat *st, struct cgroup_mount_ref **ref) {
  const char root[] = "/sys/fs/cgroup";
  size_t n = sizeof root - 1;
  if (strncmp(source, root, n) || (source[n] && source[n] != '/') || !cgroup_on()) return 0;
  const char *rel = source[n] ? source + n : "/";
  const char *base = strrchr(rel, '/');
  int dir = S_ISDIR(st->mode);
  size_t len = dir ? strlen(rel) : base == rel ? 1 : (size_t)(base - rel);
  pthread_mutex_lock(&proc_lock);
  struct cg *g = group_at(rel, len);
  struct stat found;
  char host[4096];
  int r = !g ? -ENOENT : cgroup_backing_path(rel, host);
  // Check that the name still denotes the object looked up by mount's source walk.
  if (!r && (lstat(host, &found) || found.st_ino != st->ino)) r = -ENOENT;
  if (!r) {
    enum cgroup_live live = dir ? CG_FIXED : cgroup_live(host);
    int pids_file = g->parent && (live == CG_PIDS || live == CG_PIDS_MAX || live == CG_PIDS_EVENTS);
    r = mount_pin_locked(g, pids_file, ref);
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}
void cgroup_proc_print_locked(FILE *f, proc_t *p) {
  struct cg *g = group_by_id(p->cg_id), *ns = namespace_root(self ? self->proc : NULL), *common = ns;
  if (!g || !ns) { fputs("0::/\n", f); return; }
  while (common && !contains(common, g)) common = common->parent;
  fputs("0::", f);
  for (struct cg *x = ns; x != common; x = x->parent) fputs("/..", f);
  const char *path = common == &cg_root ? g->path : g->path + strlen(common->path);
  if (g != common) fputs(path, f); else if (ns == common) fputc('/', f);
  fputc('\n', f);
}

int cgroup_mkdir(const char *host) {
  if (!cgroup_can_write()) return -30;
  const char *rel = cgroup_host_rel(host);
  if (!rel) return -EINVAL;
  char path[PATH_MAX];
  size_t len = strlcpy(path, rel, sizeof path);
  if (len >= sizeof path) return -36;
  while (len > 1 && path[len - 1] == '/') path[--len] = 0;
  if (len == 1) return -EEXIST;
  char *base = strrchr(path, '/');
  if (!base || !base[1] || !strcmp(base + 1, ".") || !strcmp(base + 1, "..")) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  int r = 0;
  struct cg *parent = group_at(path, base == path ? 1 : (size_t)(base - path));
  if (!parent) r = -ENOENT;
  else if (!contains(namespace_root(self ? self->proc : NULL), parent)) r = -EPERM;
  else if (group_at(path, len)) r = -EEXIST;
  else if (count_groups >= 4096) r = -28;
  else {
    uint64_t depth = 1;
    for (struct cg *g = parent; g; g = g->parent, depth++) {
      if (depth > g->max_depth || descendants(g) >= g->max_desc) { r = -11; break; }
    }
  }
  struct cg *g = NULL;
  if (!r && !(g = calloc(1, sizeof *g))) r = -ENOMEM;
  if (!r) {
    r = cgroup_dir_create(host, parent->pids_enabled);
    if (!r) {
      strlcpy(g->path, path, sizeof g->path);
      g->id = ++next_cg_id;
      g->parent = parent;
      g->pids_max = g->max_depth = g->max_desc = UINT64_MAX;
      g->next = groups;
      groups = g;
      count_groups++;
    } else free(g);
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}
int cgroup_rmdir(const char *host) {
  if (!cgroup_can_write()) return -30;
  const char *rel = cgroup_host_rel(host);
  if (!rel) return -EINVAL;
  pthread_mutex_lock(&proc_lock);
  struct cg *g = group_at(rel, strlen(rel));
  int r = 0;
  if (!g) r = -ENOENT;
  else if (!g->parent || !contains(namespace_root(self ? self->proc : NULL), g)) r = -EBUSY;
  else if (__atomic_load_n(&g->mounts, __ATOMIC_ACQUIRE) || tasks_in(g, 1) || descendants(g)) r = -EBUSY;
  for (struct cg_namespace *ns = namespaces; !r && ns; ns = ns->next) if (ns->root == g->id) r = -EBUSY;
  if (!r && !(r = cgroup_dir_remove(host))) {
    struct cg **where = &groups;
    while (*where != g) where = &(*where)->next;
    *where = g->next;
    count_groups--;
    free(g);
  }
  pthread_mutex_unlock(&proc_lock);
  return r;
}

int cgroup_file_id(int fd, const char *path, uint64_t *id) {
  const char *rel = cgroup_host_rel(path), *base = rel ? strrchr(rel, '/') : NULL;
  if (!base) return -ENOENT;
  struct cg *g = group_at(rel, base == rel ? 1 : (size_t)(base - rel));
  struct stat opened, current;
  if (!g || fstat(fd, &opened) || lstat(path, &current) || opened.st_ino != current.st_ino || opened.st_dev != current.st_dev) return -19;
  *id = g->id;
  return 0;
}

static int parse_max(const char *s, uint64_t *value) {
  if (!strcmp(s, "max")) { *value = UINT64_MAX; return 0; }
  if (!*s || !isdigit((unsigned char)*s)) return -EINVAL;
  char *end;
  errno = 0;
  uint64_t n = strtoull(s, &end, 10);
  if (errno || *end) return -EINVAL;
  *value = n;
  return 0;
}
static int write_subtree(struct cg *g, char *arg) {
  int enabled = g->pids_enabled;
  char *save;
  for (char *part = strtok_r(arg, " \t\n", &save); part; part = strtok_r(NULL, " \t\n", &save)) {
    if (!strcmp(part, "+pids")) enabled = 1;
    else if (!strcmp(part, "-pids")) enabled = 0;
    else return -EINVAL;
  }
  if (enabled == g->pids_enabled) return 0;
  if (enabled && ((g->parent && !g->parent->pids_enabled) || (g->parent && tasks_in(g, 0)))) return -EBUSY;
  for (struct cg *q = groups; !enabled && q; q = q->next) {
    if (q->parent == g && (q->pids_enabled || __atomic_load_n(&q->pids_file_mounts, __ATOMIC_ACQUIRE))) return -EBUSY;
  }
  struct cg *q;
  for (q = groups; q; q = q->next) {
    if (q->parent != g) continue;
    char path[4096];
    int r = backing_path(q, path);
    if (!r) r = cgroup_pids_files(path, enabled);
    if (r) {
      for (struct cg *undo = groups; undo != q; undo = undo->next) {
        if (undo->parent == g && !backing_path(undo, path)) cgroup_pids_files(path, !enabled);
      }
      return r;
    }
  }
  g->pids_enabled = enabled;
  if (!enabled) for (q = groups; q; q = q->next) if (q->parent == g) q->pids_max = UINT64_MAX;
  return 0;
}

int cgroup_write(vtask_t *t, enum cgroup_live file, uint64_t id, char *text, size_t len) {
  if (!cgroup_can_write() || !dkl_cap(&t->caps, 21)) return -EPERM;
  struct cg *g = group_by_id(id), *ns = namespace_root(t->proc);
  if (!g) return -19;
  if (!contains(ns, g)) return -EPERM;
  if (!len || memchr(text, 0, len)) return -EINVAL;
  text[len] = 0;
  while (len && isspace((unsigned char)text[len - 1])) text[--len] = 0;
  while (isspace((unsigned char)*text)) text++;
  if (!*text) return -EINVAL;
  uint64_t n;
  switch (file) {
    case CG_PROCS: case CG_THREADS: {
      if (parse_max(text, &n) || n > INT32_MAX) return -EINVAL;
      int pid = n ? guest_pid_global_locked(t->proc, (int)n) : 0;
      if (n && !pid) return -ESRCH;
      proc_t *p = n ? proc_by_pid(pid) : t->proc;
      if (n && !p) {
        for (int i = 0; i < MAXPROC && !p; i++) {
          proc_t *q = procs[i];
          for (vtask_t *th = q && !q->reaped ? q->tasks : NULL; th; th = th->next) if (th->tid == pid && !th->dead) { p = q; break; }
        }
      }
      if (!p || p->zombie || p->reaped || !guest_pid_visible(t->proc, p)) return -ESRCH;
      if (!contains(ns, group_by_id(p->cg_id))) return -EPERM;
      if (file == CG_THREADS && p->cg_id != id) return -95;  // no threaded cgroup domains
      if (g->parent && g->pids_enabled) return -EBUSY;  // no internal processes in a non-root domain
      p->cg_id = id;
      return 0;
    }
    case CG_SUBTREE: return write_subtree(g, text);
    case CG_PIDS_MAX:
      if (!g->parent || !g->parent->pids_enabled) return -95;
      if (parse_max(text, &n)) return -EINVAL;
      g->pids_max = n;
      return 0;
    case CG_MAX_DEPTH: case CG_MAX_DESC:
      if (parse_max(text, &n)) return -EINVAL;
      if (file == CG_MAX_DEPTH) g->max_depth = n; else g->max_desc = n;
      return 0;
    case CG_KILL:
      if (!g->parent || strcmp(text, "1")) return -EINVAL;
      // Do not let an inner PID namespace signal invisible tasks through the cgroup hierarchy.
      // Reject the whole operation before sending any signals if such a task is present.
      for (int i = 0; i < MAXPROC; i++) {
        proc_t *p = procs[i];
        if (p && !p->reaped && !p->zombie && contains(g, group_by_id(p->cg_id)) && !guest_pid_visible(t->proc, p)) return -EPERM;
      }
      for (int i = 0; i < MAXPROC; i++) {
        proc_t *p = procs[i];
        if (p && !p->reaped && !p->zombie && contains(g, group_by_id(p->cg_id))) signal_proc_locked(p, 9);
      }
      return 0;
    default: return -95;
  }
}

static void print_max(FILE *f, uint64_t n) {
  if (n == UINT64_MAX) fputs("max\n", f); else fprintf(f, "%llu\n", n);
}

char *cgroup_text(enum cgroup_live file, uint64_t id, size_t *len) {
  struct cg *g = group_by_id(id);
  if (!g) return NULL;
  char *text = NULL;
  FILE *f = open_memstream(&text, len);
  if (!f) return NULL;
  struct rusage_info_v4 u = {0};
  if (file == CG_CPU_STAT || file == CG_MEM_CURRENT || file == CG_MEM_PEAK || file == CG_MEM_STAT)
    proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&u);
  uint64_t tasks = 0;
  switch (file) {
    case CG_PROCS: case CG_THREADS: case CG_PIDS:
      for (int i = 0; i < MAXPROC; i++) {
        proc_t *p = procs[i];
        if (!p || p->reaped) continue;
        struct cg *pg = group_by_id(p->cg_id);
        if (pg != g && (file != CG_PIDS || !contains(g, pg))) continue;
        int n = p->ntasks + p->leader_gone;
        tasks += n ? (uint64_t)n : 1;  // (a zombie counts until it is waited for, and is in neither list)
        proc_t *viewer = self ? self->proc : NULL;
        if (p->zombie || !guest_pid_visible(viewer, p)) continue;
        if (file == CG_PROCS) {
          int pid = guest_pid_local_locked(viewer, p->pid);
          if (pid) fprintf(f, "%d\n", pid);
        }
        for (vtask_t *t = p->tasks; t && file == CG_THREADS; t = t->next) {
          int tid = t->dead ? 0 : guest_pid_local_locked(viewer, t->tid);
          if (tid) fprintf(f, "%d\n", tid);
        }
      }
      if (file == CG_PIDS) fprintf(f, "%llu\n", tasks);
      break;
    case CG_MEM_MAX: {
      uint64_t limit = RESOURCE(memory);
      if (limit) fprintf(f, "%llu\n", limit); else fputs("max\n", f);
      break;
    }
    case CG_CPU_MAX: {
      uint64_t quota = RESOURCE(quota), period = RESOURCE(period);
      if (quota) fprintf(f, "%llu ", quota); else fputs("max ", f);
      fprintf(f, "%llu\n", period ? period : 100000);
      break;
    }
    case CG_CPU_STAT: {
      uint64_t user = usec(u.ri_user_time), system = usec(u.ri_system_time);
      fprintf(f, "usage_usec %llu\nuser_usec %llu\nsystem_usec %llu\nnr_periods %llu\nnr_throttled %llu\nthrottled_usec %llu\nnr_bursts 0\nburst_usec 0\n",
              user + system, user, system, RESOURCE(periods), RESOURCE(throttled), RESOURCE(nanos) / 1000);
      break;
    }
    case CG_MEM_CURRENT: fprintf(f, "%llu\n", u.ri_phys_footprint); break;
    case CG_MEM_PEAK: fprintf(f, "%llu\n", u.ri_lifetime_max_phys_footprint); break;
    case CG_MEM_STAT: {
      // anon: guest memory in use, a file's mapped pages too, which are copies there. The files themselves are
      // in the Mac's cache and not in memory.current, so none of it is a cache that could be given back
      uint64_t used = ram_used();
      fprintf(f, "anon %llu\nfile 0\ninactive_file 0\nactive_file 0\n", used < u.ri_phys_footprint ? used : u.ri_phys_footprint);
      break;
    }
    case CG_CONTROLLERS:
      fputs(!cgroup_writable() ? "cpuset cpu memory pids\n" : !g->parent || g->parent->pids_enabled ? "pids\n" : "\n", f);
      break;
    case CG_EVENTS: fprintf(f, "populated %d\nfrozen 0\n", tasks_in(g, 1) != 0); break;
    case CG_STAT: fprintf(f, "nr_descendants %llu\nnr_dying_descendants 0\n", descendants(g)); break;
    case CG_SUBTREE: fputs(g->pids_enabled ? "pids\n" : "\n", f); break;
    case CG_PIDS_MAX: print_max(f, g->pids_max); break;
    case CG_PIDS_EVENTS: fprintf(f, "max %llu\n", g->pids_events); break;
    case CG_MAX_DEPTH: print_max(f, g->max_depth); break;
    case CG_MAX_DESC: print_max(f, g->max_desc); break;
    case CG_KILL: case CG_FIXED: break;
  }
  if (fclose(f)) { free(text); return NULL; }
  return text;
}

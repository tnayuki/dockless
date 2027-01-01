// Mounts created by a guest. The endpoints are paths in the container's filesystem. In particular,
// a bind of a directory inside a named volume must still go through that volume's Linux name store.
// Resolve the source once when installing a mount. Walk links and ".." at the destination (chroot.c).
#include "sys.h"
#include "guestoverlay.h"

enum { GM_REMOUNT = 32, GM_BIND = 4096, GM_MOVE = 8192,
       GM_REC = 16384, GM_PRIVATE = 1 << 18, GM_SLAVE = 1 << 19, GM_SHARED = 1 << 20,
       GM_UNBINDABLE = 1 << 17, GM_WRITER = 1u << 31,
       GM_NOSYMFOLLOW = 0x200000, GM_NOATIME = 0x10, GM_STRICTATIME = 0x20, GM_NODIRATIME = 0x80,
       GM_ATTR = GM_RDONLY | GM_NOSUID | GM_NODEV | GM_NOEXEC | GM_NOATIME | GM_STRICTATIME | GM_NODIRATIME | GM_NOSYMFOLLOW };
#define DETACHED_NS UINT64_MAX
#define DETACHED_PREFIX "/.dkl-tree-"
#define GM_LIMIT 4096
#define GM_PROPAGATION (GM_PRIVATE | GM_SLAVE | GM_SHARED | GM_UNBINDABLE)
struct mount_entry {
  uint64_t ns;
  struct guest_namespace *pid_view;  // the proc superblock's PID namespace
  unsigned id, flags, refs, pending, shared_writers;
  unsigned peer, master, removing;
  int stacked_root, base, unbindable, bind_clone;
  const char *type;
  struct cgroup_mount_ref *cgroup;
  struct guest_idmap *idmap;
  char *target, *source;
  struct mount_entry *next;
};
static struct mount_entry *entries;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned serial = 100, total, bases, open_count, group_serial, remove_serial;
static int temporary_created;
struct fs_layer_fd {
  struct fs_layer_fd *next;
  struct mount_entry *pin;
  int fd, write;
  unsigned mount;
  uint64_t dev, ino;
  char *path, *visible;
};
struct fs_context {
  pthread_mutex_t mutex;
  unsigned refs, flags;
  int phase;
  const char *type;
  char options[4096], source[4096];
  struct guest_namespace *view;
  struct cgroup_mount_ref *cgroup;
  struct mount_entry *picked;
  struct fs_layer_fd *layers;
};
enum { FS_PARAMS, FS_CREATED, FS_MOUNTED, FS_PICKED, FS_FAILED };
static void context_put(struct fs_context *c);
static void collect_detached(const char *target);
__thread uint64_t gm_proc_view;
static int below(const char *p, const char *dir) {
  size_t n = strlen(dir);
  return !strncmp(p, dir, n) && (!p[n] || p[n] == '/' || n == 1);
}
static struct mount_entry *find(uint64_t ns, const char *p) {
  if (gm_detached_path(p)) ns = DETACHED_NS;
  for (struct mount_entry *m = entries; m; m = m->next)
    if (m->ns == ns && !m->stacked_root && !m->base && below(p, m->target)) return m;
  return NULL;
}
static struct mount_entry *base_find(uint64_t ns, const char *path) {
  struct mount_entry *best = NULL;
  for (struct mount_entry *m = entries; m; m = m->next)
    if (m->ns == ns && m->base && below(path, m->target) && (!best || strlen(m->target) > strlen(best->target))) best = m;
  return best;
}
static struct mount_entry *mount_at(uint64_t ns, const char *path) {
  struct mount_entry *m = find(ns, path);
  return m ? m : base_find(ns, path);
}
static struct mount_entry *parent_of(struct mount_entry *m) {
  if (!m->base) for (struct mount_entry *p = m->next; p; p = p->next)
    if (p->ns == m->ns && !p->base && !p->stacked_root && below(m->target, p->target)) return p;
  struct mount_entry *best = NULL;
  for (struct mount_entry *p = entries; p; p = p->next)
    if (p != m && p->ns == m->ns && p->base && below(m->target, p->target) &&
        (!best || strlen(p->target) > strlen(best->target))) best = p;
  return best;
}
static int in_tree(struct mount_entry *root, struct mount_entry *m) {
  if (!root || m->ns != root->ns) return 0;
  for (; m; m = parent_of(m)) if (m == root) return 1;
  return 0;
}
static void leave_peer(struct mount_entry *m) {
  unsigned group = m->peer;
  if (!group) return;
  m->peer = 0;
  for (struct mount_entry *e = entries; e; e = e->next) if (e->peer == group) return;
  for (struct mount_entry *e = entries; e; e = e->next) if (e->master == group) e->master = m->master;
}
static void change_propagation(struct mount_entry *m, unsigned f) {
  if (f == GM_SHARED) {
    if (!m->peer) m->peer = ++group_serial;
    m->unbindable = 0;
  } else if (f == GM_SLAVE) {
    unsigned group = m->peer;
    leave_peer(m);
    if (group) for (struct mount_entry *e = entries; e; e = e->next)
      if (e->peer == group) { m->master = group; break; }
  } else {
    leave_peer(m);
    m->master = 0;
    m->unbindable = f == GM_UNBINDABLE;
  }
}
static void release(struct mount_entry *m) {
  if (m->source) go_put(m->source);
  guest_idmap_put(m->idmap);
  guest_pid_mount_put(m->pid_view);
  cgroup_mount_put(m->cgroup);
  free(m->target); free(m->source); free(m);
}
static int add(struct mount_entry **list, uint64_t ns, const char *target, const char *source, const char *type,
               unsigned flags, struct guest_namespace *view, struct cgroup_mount_ref *cgroup) {
  if (__atomic_load_n(&total, __ATOMIC_RELAXED) >= GM_LIMIT) return -28;
  struct mount_entry *m = calloc(1, sizeof *m);
  if (!m) return -12;
  m->target = strdup(target); m->source = strdup(source);
  if (!m->target || !m->source) { free(m->target); free(m->source); free(m); return -12; }
  go_get(m->source);
  m->refs = 1;
  m->id = ++serial; m->ns = ns; m->type = type; m->flags = flags;
  m->pid_view = view; guest_pid_mount_get(view);
  m->cgroup = cgroup_mount_get(cgroup);
  m->next = *list; *list = m;
  __atomic_add_fetch(&total, 1, __ATOMIC_RELEASE);
  return 0;
}
static void destroy(struct mount_entry **at) {
  struct mount_entry *m = *at;
  *at = m->next;
  leave_peer(m);
  if (m->base) __atomic_sub_fetch(&bases, 1, __ATOMIC_RELEASE);
  if (!--m->refs) release(m);
  __atomic_sub_fetch(&total, 1, __ATOMIC_RELEASE);
}
static void copy_mount_state(struct mount_entry *to, const struct mount_entry *from, int new_namespace, int detached) {
  if (!from) return;
  to->idmap = guest_idmap_get(from->idmap);
  to->bind_clone = new_namespace ? from->bind_clone : 1;
  if (new_namespace) {
    to->base = from->base; to->stacked_root = from->stacked_root;
    if (to->base) { to->id = from->id; __atomic_add_fetch(&bases, 1, __ATOMIC_RELEASE); }
  }
  if (!detached) { to->peer = from->peer; to->master = from->master; to->unbindable = from->unbindable; }
}
static int pruned(struct mount_entry *m, struct mount_entry *root) {
  for (; m && m != root; m = parent_of(m)) if (m->unbindable) return 1;
  return 0;
}
// Prepend the copy in the same order. No namespace operation takes the process lock under lock.
static int copy_tree(uint64_t old, uint64_t ns, const char *from, const char *to, struct mount_entry **list) {
  struct mount_entry **tail = list;
  struct mount_entry *root = from ? mount_at(old, from) : NULL;
  for (int pass = 0; pass <= (from != NULL); pass++) {
    for (struct mount_entry *m = entries; m; m = m->next) {
      if (m->ns != old || (from && (m->base != 0) != pass)) continue;
      const char *name = m->target;
      char path[4096];
      if (from) {
        if (!below(name, from) || m == root || !in_tree(root, m) || pruned(m, root)) continue;
        const char *suffix = name + (strcmp(from, "/") ? strlen(from) : 0);
        if (snprintf(path, sizeof path, "%s%s", to, suffix) >= (int)sizeof path) return -36;
        name = path;
      }
      int r = add(tail, ns, name, m->source, m->type, m->flags, m->pid_view, m->cgroup);
      if (r) return r;
      copy_mount_state(*tail, m, !from, ns == DETACHED_NS);
      tail = &(*tail)->next;
    }
  }
  return 0;
}
static int commit(struct mount_entry *list, int error) {
  if (error) while (list) destroy(&list);
  if (list) {
    struct mount_entry *end = list;
    while (end->next) end = end->next;
    end->next = entries;
    entries = list;
  }
  return error;
}
static int base_add(struct mount_entry **list, uint64_t ns, const char *path, const char *type, unsigned id, unsigned flags, int printed) {
  if (gm_internal(path)) return 0;
  for (struct mount_entry *m = *list; m; m = m->next) if (!strcmp(m->target, path)) return 0;
  int r = add(list, ns, path, path, type, flags, NULL, NULL);
  if (!r) { (*list)->base = printed ? 1 : 2; (*list)->id = id; __atomic_add_fetch(&bases, 1, __ATOMIC_RELEASE); }
  return r;
}
// Startup mounts already have backing and stable statx IDs. Keep their propagation state in
// anchors, without inserting a second layer into the file lookup path.
static int base_setup(uint64_t ns) {
  if (ns == DETACHED_NS || base_find(ns, "/")) return 0;
  struct mount_entry *list = NULL;
  int r = base_add(&list, ns, "/", "overlay", 1, 0, 1);
  if (!r) r = base_add(&list, ns, "/proc", "proc", 66, GM_NOSUID | GM_NODEV | GM_NOEXEC, 1);
  if (!r && cgroup_on()) r = base_add(&list, ns, "/sys/fs/cgroup", "cgroup2", 67,
                                    (cgroup_writable() ? 0 : GM_RDONLY) | GM_NOSUID | GM_NODEV | GM_NOEXEC, 1);
  for (int i = 0; !r && tmpfs_host(i); i++) {
    char path[4096];
    tmpfs_to_guest(i, tmpfs_host(i), path, sizeof path);
    r = base_add(&list, ns, path, "tmpfs", (unsigned)i + 2, 0, 1);
  }
  for (int i = 0; !r && i < sys_mount_count(); i++) {
    const char *path = sys_mount_guest(i);
    int ro;
    sys_mount_host(i, &ro);
    r = base_add(&list, ns, path, "overlay", sys_mount_id_guest(path), ro ? GM_RDONLY : 0, 0);
  }
  for (int i = 1; !r && i <= ov_tree_count(); i++) {
    const char *path = ov_tree_guest(i);
    int ro;
    ov_tree_host(i, &ro);
    r = base_add(&list, ns, path, "overlay", sys_mount_id_guest(path), ro ? GM_RDONLY : 0, 0);
  }
  // When startup mounts become actual bind replicas, deeper mounts must precede their parents.
  struct mount_entry *ordered = NULL;
  while (list) {
    struct mount_entry *m = list;
    list = m->next;
    struct mount_entry **at = &ordered;
    while (*at && strlen((*at)->target) >= strlen(m->target)) at = &(*at)->next;
    m->next = *at; *at = m;
  }
  list = ordered;
  return commit(list, r);
}
static int set_propagation(struct mount_entry *root, unsigned f, int recursive) {
  if (!root) return -22;
  for (struct mount_entry *m = entries; m; m = m->next)
    if (m == root || (recursive && in_tree(root, m)))
      change_propagation(m, f);
  return 0;
}
int gm_namespace_copy(uint64_t old, uint64_t ns) {
  struct mount_entry *list = NULL;
  pthread_mutex_lock(&lock);
  int r = copy_tree(old, ns, NULL, NULL, &list);
  commit(list, r);
  pthread_mutex_unlock(&lock);
  return r;
}
void gm_namespace_drop(uint64_t ns) {
  pthread_mutex_lock(&lock);
  for (struct mount_entry **at = &entries; *at;) {
    if ((*at)->ns == ns) destroy(at);
    else at = &(*at)->next;
  }
  pthread_mutex_unlock(&lock);
}

// Even after the last lazy unmount, a retained descriptor can still refer to a lower
// layer. Never let a relative lookup through it bypass mount and overlay resolution.
int gm_active(void) {
  return __atomic_load_n(&total, __ATOMIC_ACQUIRE) > __atomic_load_n(&bases, __ATOMIC_ACQUIRE) ||
         __atomic_load_n(&open_count, __ATOMIC_ACQUIRE) ||
         __atomic_load_n(&temporary_created, __ATOMIC_ACQUIRE);
}

// Translate a canonical guest path. in and out may be the same buffer.
static int translate(uint64_t ns, const char *in, char *out, unsigned *flags, int *point, uint64_t *view) {
  struct mount_entry *m = find(ns, in);
  if (view) *view = m ? guest_pid_mount_id(m->pid_view) : 0;
  if (!m) { if (in != out) strcpy(out, in); return 0; }
  if (flags) *flags = m->flags;
  size_t n = !strcmp(m->target, "/") ? 0 : strlen(m->target);
  const char *rest = in + n;
  if (point) *point = !rest[strspn(rest, "/")];
  size_t k = !strcmp(m->source, "/") && *rest ? 0 : strlen(m->source), len = strlen(rest);
  if (k + len >= 4096) return -36;
  memmove(out + k, rest, len + 1);
  memcpy(out, m->source, k);
  return (int)m->id;
}
int gm_raw(const char *in, char *out, int exec) {
  if (gm_internal(in)) return -2;
  if (!gm_active()) { if (in != out) strcpy(out, in); gm_proc_view = 0; return 0; }
  uint64_t ns = gm_namespace();
  unsigned flags = 0;
  pthread_mutex_lock(&lock);
  int id = translate(ns, in, out, &flags, NULL, &gm_proc_view);
  pthread_mutex_unlock(&lock);
  return id < 0 ? id : exec && (flags & GM_NOEXEC) ? -13 : 0;
}
int gm_path(const char *in, char *out, int exec) {
  int r = gm_raw(in, out, exec);
  return r || !go_source(out) ? r : go_path(out);
}
int gm_detached_path(const char *g) { return !strncmp(g, DETACHED_PREFIX, sizeof DETACHED_PREFIX - 1); }
int gm_id(const char *g) {
  if (!gm_active()) return 0;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  struct mount_entry *m = find(ns, g);
  int id = m ? (int)m->id : 0;
  pthread_mutex_unlock(&lock);
  return id;
}
unsigned gm_flags(const char *g) {
  if (!gm_active()) return 0;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  struct mount_entry *m = find(ns, g);
  unsigned flags = m ? m->flags : 0;
  pthread_mutex_unlock(&lock);
  return flags;
}

// statfs has the MS_* attribute numbering, which differs from mount_attr's atime bits.
unsigned gm_statfs_flags(unsigned flags, int mounted) {
  unsigned stat = flags & (GM_RDONLY | GM_NOSUID | GM_NODEV | GM_NOEXEC);
  if (flags & GM_NOATIME) stat |= 1024;
  if (flags & GM_NODIRATIME) stat |= 2048;
  if (mounted && !(flags & (GM_NOATIME | GM_STRICTATIME))) stat |= 4096;
  if (flags & GM_NOSYMFOLLOW) stat |= 8192;
  return stat;
}
// Descriptor references survive lazy detach and namespace changes. A remount updates existing
// references as well. A writable open prevents switching that mount to read-only.
#define GM_FDS (VFD_BASE + 65536)
static uint64_t descriptors[GM_FDS];
static struct mount_entry *handles[GM_FDS];  // protected by lock, pins the proc or cgroup view
static struct fs_context *contexts[GM_FDS];
struct guest_idmap *gm_idmap_mount_get(unsigned id) {
  if (!id) return NULL;
  pthread_mutex_lock(&lock);
  struct mount_entry *m;
  for (m = entries; m && (m->id != id || m->base); m = m->next) {}
  struct guest_idmap *map = guest_idmap_get(m ? m->idmap : NULL);
  pthread_mutex_unlock(&lock);
  return map;
}
struct guest_idmap *gm_idmap_fd_get(int h) {
  if ((unsigned)h >= GM_FDS || !gm_fd(h, 1)) return NULL;
  pthread_mutex_lock(&lock);
  struct mount_entry *m = handles[h];
  struct guest_idmap *map = guest_idmap_get(m ? m->idmap : NULL);
  pthread_mutex_unlock(&lock);
  return map;
}
struct guest_idmap *gm_idmap_path_get(const char *canonical_guest) {
  if (!canonical_guest || !gm_active()) return NULL;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  struct mount_entry *m = find(ns, canonical_guest);
  struct guest_idmap *map = guest_idmap_get(m ? m->idmap : NULL);
  pthread_mutex_unlock(&lock);
  return map;
}
static void set_fd(int h, struct mount_entry *m, int writable) {
  struct mount_entry *old = handles[h];
  if (m) m->refs++;
  handles[h] = m;
  uint64_t value = m ? ((uint64_t)m->id << 32) | m->flags | (writable ? GM_WRITER : 0) : 0;
  __atomic_store_n(&descriptors[h], value, __ATOMIC_RELAXED);
  if (!old && m) __atomic_add_fetch(&open_count, 1, __ATOMIC_RELEASE);
  if (old && !m) __atomic_sub_fetch(&open_count, 1, __ATOMIC_RELEASE);
  if (old && !--old->refs) release(old);
}
int gm_origin(int fd, char *source, char *target) {
  pthread_mutex_lock(&lock);
  struct mount_entry *m = (unsigned)fd < GM_FDS ? handles[fd] : NULL;
  if (m && source) strcpy(source, m->source);
  if (m && target) strcpy(target, m->target);
  pthread_mutex_unlock(&lock);
  return m != NULL;
}
unsigned gm_fd(int fd, int id) {
  if ((unsigned)fd >= GM_FDS) return 0;
  uint64_t v = __atomic_load_n(&descriptors[fd], __ATOMIC_RELAXED);
  return id ? (unsigned)(v >> 32) : (unsigned)v & GM_ATTR;
}
static void finish_open(struct mount_entry *m) {
  char target[4096] = "";
  if (m->ns == DETACHED_NS) strcpy(target, m->target);
  m->pending--;
  if (!--m->refs) release(m);
  if (*target) collect_detached(target);
}
// Pin the mount through a possibly blocking open without holding the mount lock during host I/O.
// Reopening /proc/.../fd/N uses the retained mount of N and the new access mode.
int gm_open_begin(struct mount_entry **slot, unsigned id, int from, unsigned flags) {
  pthread_mutex_lock(&lock);
  struct mount_entry *m;
  if (id) {
    for (m = entries; m && m->id != id; m = m->next) {}
  } else m = (unsigned)from < GM_FDS ? handles[from] : NULL;
  int r = id && !m ? -116 : 0;
  if (m && (m->flags & GM_RDONLY) && !(flags & 010000000) && (flags & (3 | 0100 | 01000 | 020000000))) r = -30;
  if (m && !r) { m->pending++; m->refs++; }
  if (*slot) finish_open(*slot);
  *slot = r ? NULL : m;
  pthread_mutex_unlock(&lock);
  return r;
}
void gm_open_end(struct mount_entry *m, int h, const char *place, unsigned flags) {
  if (place && (unsigned)h < GM_FDS) gm_place(h, place);
  pthread_mutex_lock(&lock);
  if ((unsigned)h < GM_FDS) set_fd(h, m, (flags & 3) && !(flags & 010000000));
  finish_open(m);
  pthread_mutex_unlock(&lock);
}
// A read-only transition must also exclude mutations that need no writable open file, such as
// rename, unlink or chmod on an O_RDONLY descriptor. Pin the mount through the operation.
int gm_change_begin(struct mount_entry **slot, ctx_t *c) {
  int nr = (int)c->x[8], from = -1;
  unsigned id = 0;
  switch (nr) {
    case 7: case 16: case 52: case 55: from = (int)c->x[0]; break;
    case 56:
      if (!c->args->overlay) return 0;
      id = c->args->mount_id;  // pin before preparatory copy-up, too
      break;
    case 53: case 54: case 88:
      if (!c->args->path[1] || !c->args->path[1][0]) { from = (int)c->x[0]; break; }
      // fall through
    case 5: case 6: case 14: case 15: case 33: case 34: case 35: case 36:
    case 37: case 38: case 45: case 276: id = c->args->mount_id; break;
    default: return 0;
  }
  if (!id && !gm_fd(from, 1)) return 0;
  return gm_open_begin(slot, id, from, 3);
}
void gm_change_end(struct mount_entry *m) {
  if (!m) return;
  pthread_mutex_lock(&lock);
  finish_open(m);
  pthread_mutex_unlock(&lock);
}
void gm_close(int h) {
  if ((unsigned)h >= GM_FDS || (!gm_fd(h, 1) && !gm_context_fd(h))) return;
  pthread_mutex_lock(&lock);
  char target[4096] = "";
  struct mount_entry *m = handles[h];
  if (m && m->ns == DETACHED_NS) strcpy(target, m->target);
  set_fd(h, NULL, 0);
  if (*target) collect_detached(target);
  struct fs_context *c = contexts[h];
  __atomic_store_n(&contexts[h], NULL, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&lock);
  context_put(c);
}
void gm_dup(int to, int from) {
  if ((unsigned)to >= GM_FDS || (unsigned)from >= GM_FDS || to == from) return;
  pthread_mutex_lock(&lock);
  char target[4096] = "";
  struct mount_entry *m = handles[to];
  if (m && m->ns == DETACHED_NS) strcpy(target, m->target);
  set_fd(to, handles[from], __atomic_load_n(&descriptors[from], __ATOMIC_RELAXED) & GM_WRITER);
  if (*target) collect_detached(target);
  struct fs_context *old = contexts[to], *c = contexts[from];
  if (c) c->refs++;
  __atomic_store_n(&contexts[to], c, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&lock);
  context_put(old);
}
// Shared pages are keyed by inode, but every mapping pins its own mount, even across bind aliases.
static struct mount_entry *shared_get(struct mount_entry *m, int writable) {
  if (m) { m->refs++; if (writable) m->shared_writers++; }
  return m;
}
struct mount_entry *gm_shared_mount(int h, int writable) {
  if (!gm_fd(h, 1)) return NULL;
  pthread_mutex_lock(&lock);
  struct mount_entry *m = shared_get(handles[h], writable);
  pthread_mutex_unlock(&lock);
  return m;
}
struct mount_entry *gm_shared_get(struct mount_entry *m, int writable) {
  if (m) {
    pthread_mutex_lock(&lock);
    shared_get(m, writable);
    pthread_mutex_unlock(&lock);
  }
  return m;
}
void gm_shared_put(struct mount_entry *m, int writable) {
  if (!m) return;
  pthread_mutex_lock(&lock);
  if (writable) m->shared_writers--;
  char target[4096] = "";
  if (m->ns == DETACHED_NS) strcpy(target, m->target);
  if (!--m->refs) release(m);
  if (*target) collect_detached(target);
  pthread_mutex_unlock(&lock);
}
static int has_writer(unsigned id) {
  if (open_count) for (int i = 0; i < GM_FDS; i++) {
    uint64_t v = __atomic_load_n(&descriptors[i], __ATOMIC_RELAXED);
    if ((v >> 32) == id && (v & GM_WRITER)) return 1;
  }
  return 0;
}
static int can_remount(struct mount_entry *m, unsigned f) {
  if (!(f & GM_RDONLY) && go_readonly(m->source)) return -30;
  if ((f & GM_RDONLY) && !(m->flags & GM_RDONLY) && (m->pending || m->shared_writers || has_writer(m->id))) return -16;
  return 0;
}
static void apply_flags(struct mount_entry *m, unsigned f) {
  m->flags = f & GM_ATTR;
  if (open_count) for (int i = 0; i < GM_FDS; i++) {
    uint64_t v = __atomic_load_n(&descriptors[i], __ATOMIC_RELAXED);
    if ((v >> 32) == m->id) __atomic_store_n(&descriptors[i], (v & ~(uint64_t)GM_ATTR) | m->flags, __ATOMIC_RELAXED);
  }
}
static int remount(struct mount_entry *m, unsigned f) {
  int r = can_remount(m, f);
  if (!r) apply_flags(m, f);
  return r;
}
static unsigned legacy_attrs(unsigned f) {
  return (f & (GM_RDONLY | GM_NOSUID | GM_NODEV | GM_NOEXEC)) |
         (f & 1024 ? GM_NOATIME : 0) | (f & (1u << 24) ? GM_STRICTATIME : 0) |
         (f & 2048 ? GM_NODIRATIME : 0) | (f & 256 ? GM_NOSYMFOLLOW : 0);
}
static void moved_path(char **path, const char *from, const char *to, int exchange) {
  const char *dst = below(*path, from) ? to : exchange && below(*path, to) ? from : NULL;
  if (!dst) return;
  char *new = NULL;
  const char *rest = *path + strlen(dst == to ? from : to);
  if (asprintf(&new, "%s%s", dst, rest) >= 0) { free(*path); *path = new; }
}
void gm_rename(const char *from, const char *to, int exchange) {
  if (!gm_active()) return;
  pthread_mutex_lock(&lock);
  for (struct mount_entry *m = entries; m; m = m->next) {
    moved_path(&m->source, from, to, exchange);
    moved_path(&m->target, from, to, exchange);
  }
  pthread_mutex_unlock(&lock);
}

int gm_args(sys_args_t *a, int nr, const uint64_t *x) {
  if ((nr != 36 && gm_internal(a->names[0])) ||
      ((nr == 36 || nr == 37 || nr == 38 || nr == 276) && gm_internal(a->names[1]))) return -2;
  int pair = nr == 37 || nr == 38 || nr == 276, entry = nr == 35 || nr == 38 || nr == 276;
  int write = entry || nr == 33 || nr == 34 || nr == 5 || nr == 6 || nr == 14 || nr == 15 ||
              nr == 45 || nr == 53 || nr == 54 || nr == 88 ||
              (nr == 56 && !(x[2] & 010000000) && (x[2] & (3 | 0100 | 01000 | 020000000))) ||
              ((nr == 48 || nr == 439) && (x[2] & 2));
  uint64_t ns = gm_namespace();
  unsigned flags = 0, dest = 0;
  int point = 0, target = 0;
  if (nr == 56) strcpy(a->names[1], a->names[0]);
  pthread_mutex_lock(&lock);
  int id = nr == 36 ? 0 : translate(ns, a->names[0], a->names[0], &flags, &point, &gm_proc_view);
  int second = pair || nr == 36 ? translate(ns, a->names[1], a->names[1], &dest, &target, NULL) : 0;
  pthread_mutex_unlock(&lock);
  if ((nr == 54 || nr == 88 || nr == 53) && !a->names[0][0]) flags = gm_fd((int)x[0], 0);
  if (nr == 37 && (x[4] & 0x1000) && !a->names[0][0]) id = (int)gm_fd((int)x[0], 1);
  if (nr == 37 && (x[4] & 0x400) && !strncmp(a->names[0], "/proc/", 6) && strstr(a->names[0], "/fd/")) {
    char link[4096];
    if (!proc_path(a->names[0], link, 1) && !strncmp(link, "/dev/fd/", 8)) id = (int)gm_fd(atoi(link + 8), 1);
  }
  a->mount_flags = flags;
  a->mount_id = nr == 36 && second > 0 ? (unsigned)second : id > 0 ? (unsigned)id : 0;
  if (id < 0 || second < 0) return id < 0 ? id : second;
  if ((entry && point) || (pair && target)) return -16;
  if (pair && id != second) return -18;
  if ((write && (flags & GM_RDONLY)) || (dest & GM_RDONLY)) return -30;
  int r = go_args(a, nr, x);
  if (r) return r;
  if (nr == 56 && (flags & GM_NODEV) && !(x[2] & 010000000)) {
    struct lstat l;
    if (!sys_stat_at(-100, a->names[0], 0, &l, NULL) && (S_ISCHR(l.mode) || S_ISBLK(l.mode))) return -13;
  }
  return 0;
}

// The one engine-private host mount is set up before the sandbox and the first task. Each tmpfs gets
// a fresh directory there, independent of the image and of any build cache. Never use a guest name
// for a host path. Keep the directory alive for open files and other namespaces until engine exit.
#include <removefile.h>
static char tmpdir[320], tmpguest[80];
const char *gm_private(void) { return *tmpguest ? tmpguest : NULL; }
int gm_internal(const char *g) { return *tmpguest && below(g, tmpguest); }
static void cleanup(void) {
  if (*tmpdir) removefile(tmpdir, NULL, REMOVEFILE_RECURSIVE);
}
void gm_setup(void) {
  if (sys_caps()->nobnd & (1ull << 21)) return;
  const char *base = sys_private_dir();
  if (!base) return;
  snprintf(tmpdir, sizeof tmpdir, "%s/mounts-%d-XXXXXX", base, getpid());
  if (!mkdtemp(tmpdir)) { tmpdir[0] = 0; return; }
  snprintf(tmpguest, sizeof tmpguest, "/.mnt-%08x%08x%08x%08x", arc4random(), arc4random(), arc4random(), arc4random());
  if (sys_mount(tmpdir, tmpguest, 0)) { cleanup(); tmpdir[0] = 0; return; }
  atexit(cleanup);
}

static int temporary(char *out, char *options, const char *target) {
  unsigned long bits = 01777;
  uint64_t size = 0;
  char *save, *option;
  for (option = strtok_r(options, ",", &save); option; option = strtok_r(NULL, ",", &save)) {
    char *end;
    if (!strncmp(option, "mode=", 5)) {
      bits = strtoul(option + 5, &end, 8);
      if (end == option + 5 || *end || bits > 07777) return -22;
    } else if (!strncmp(option, "size=", 5)) {
      uint64_t value = strtoull(option + 5, &end, 10);
      if (end == option + 5 || (*end && end[1])) return -22;
      int shift = !*end ? 0 : strchr("kK", *end) ? 10 : strchr("mM", *end) ? 20 : strchr("gG", *end) ? 30 : -1;
      if (shift < 0 || value > ((uint64_t)INT64_MAX >> shift)) return -22;
      size = value << shift;
    } else if (strcmp(option, "noswap") && strcmp(option, "uid=0") && strcmp(option, "gid=0")) return -95;
  }
  if (!*tmpdir) return -28;
  char host[384];
  snprintf(host, sizeof host, "%s/fs-XXXXXX", tmpdir);
  __atomic_store_n(&temporary_created, 1, __ATOMIC_RELEASE);
  if (!mkdtemp(host)) return -lerr(errno);
  if (chmod(host, (mode_t)bits)) { int r = -lerr(errno); rmdir(host); return r; }
  int r = tmpfs_guest_add(host, target, size);
  if (r) { rmdir(host); return r; }
  snprintf(out, 4096, "%s%s", tmpguest, host + strlen(tmpdir));
  return 0;
}
static int endpoint_back(const char *at, char *back, unsigned *mount) {
  if (gm_internal(at)) return -2;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  int id = translate(ns, at, back, NULL, NULL, &gm_proc_view);
  pthread_mutex_unlock(&lock);
  if (id < 0) return id;
  *mount = (unsigned)id;
  return go_source(back) ? go_path(back) : 0;
}
static int endpoint_text(int dirfd, const char *name, int follow, int empty, char *at, char *back, struct lstat *l, unsigned *mount) {
  int r;
  if (!*name && !empty) return -2;
  if (!*name && dirfd != -100) {
    if (dirfd < 0 || sys_fd_guest(dirfd, at, 4096)) return -9;
    if (gm_context_fd(dirfd)) return -22;
    if (*at != '/') return -22;
    if ((r = endpoint_back(at, back, mount))) return r;
    if (*mount != gm_fd(dirfd, 1)) return -116;
    if (!sys_same_file(dirfd, back)) return -116;
    return sys_stat_at(dirfd, "", 0x1000, l, NULL);
  }
  if (*name != '/' && dirfd != -100 && dirfd < 0) return -9;
  if (*name != '/' && gm_context_fd(dirfd)) return -20;
  if (!*name) name = ".";
  char link[4096];
  const char *num = !strncmp(name, "/proc/thread-self/fd/", 21) ? name + 21 :
                    !strncmp(name, "/proc/self/fd/", 14) ? name + 14 : NULL;
  if (follow && num && *num && !sys_rooted() && !num[strspn(num, "0123456789")]) {
    int fd = host_fd(atoi(num));
    if (fd < 0 || sys_fd_guest(fd, at, 4096) || *at != '/') return -2;
    if (gm_context_fd(fd)) return -22;
    if ((r = endpoint_back(at, back, mount))) return r;
    if (*mount != gm_fd(fd, 1)) return -116;
    if (!sys_same_file(fd, back)) return -116;  // ESTALE, a different object was put in its place
    return sys_stat_at(-100, back, 0, l, NULL);
  }
  if ((r = sys_chroot_path(dirfd, name, follow, 0, at))) return r;
  if (*at != '/') return dirfd == -100 ? -2 : -20;
  size_t n = strlen(at);
  while (n > 1 && at[n - 1] == '/') at[--n] = 0;
  if ((r = endpoint_back(at, back, mount))) return r;
  // runc pins the mountpoint with O_PATH. Resolve its magic link to the same guest object.
  if (follow && !strncmp(back, "/proc/", 6) && strstr(back, "/fd/")) {
    if (!proc_path(back, link, 1) && !strncmp(link, "/dev/fd/", 8)) {
      int fd = atoi(link + 8);
      if (gm_context_fd(fd) || sys_fd_guest(fd, at, 4096) || *at != '/') return -22;
      if ((r = endpoint_back(at, back, mount))) return r;
      if (*mount != gm_fd(fd, 1)) return -116;
      if (!sys_same_file(fd, back)) return -116;
    } else return -22;
  }
  return sys_stat_at(-100, back, follow ? 0 : 0x100, l, NULL);
}
static int endpoint_at(int dirfd, uint64_t va, int follow, int empty, char *at, char *back, struct lstat *l, unsigned *mount) {
  char name[4096];
  int r = guest_str(va, name, sizeof name);
  return r ? r : endpoint_text(dirfd, name, follow, empty, at, back, l, mount);
}
static int endpoint(uint64_t va, int follow, char *at, char *back, struct lstat *l, unsigned *mount) {
  return endpoint_at(-100, va, follow, 0, at, back, l, mount);
}

static int rebase(const char *path, const char *from, const char *to, char *out) {
  if (!below(path, from)) return -22;
  const char *rest = path + (!strcmp(from, "/") ? (*path && path[1] ? 0 : 1) : strlen(from));
  return snprintf(out, 4096, "%s%s", !strcmp(to, "/") && *rest ? "" : to, rest) >= 4096 ? -36 : 0;
}
struct prop_target {
  struct mount_entry *parent, *copy;
  char *path;
  size_t from;
  int slave;
};
struct prop_targets { struct prop_target *v; size_t n, cap; };
static void free_targets(struct prop_targets *targets) {
  for (size_t i = 0; i < targets->n; i++) free(targets->v[i].path);
  free(targets->v);
}
static int target_add(struct prop_targets *targets, struct mount_entry *parent, const char *path, size_t from, int slave) {
  if (targets->n == targets->cap) {
    size_t cap = targets->cap ? targets->cap * 2 : 8;
    struct prop_target *v = realloc(targets->v, cap * sizeof *v);
    if (!v) return -12;
    targets->v = v; targets->cap = cap;
  }
  char *name = strdup(path);
  if (!name) return -12;
  targets->v[targets->n++] = (struct prop_target){parent, NULL, name, from, slave};
  return 0;
}
// Peers can be binds of different subdirectories of the same backing tree. Use the backing-relative
// mountpoint, and propagate down the master-to-slave graph without sending events upstream.
static int propagation_targets(struct mount_entry *parent, const char *target, struct prop_targets *targets) {
  if (!parent || !parent->peer) return 0;
  char back[4096], path[4096];
  int r = rebase(target, parent->target, parent->source, back);
  if (!r) r = target_add(targets, parent, target, 0, 0);
  for (size_t i = 0; !r && i < targets->n; i++) {
    unsigned group = targets->v[i].parent->peer;
    if (!group) continue;
    size_t previous = 0;
    while (previous < i && targets->v[previous].parent->peer != group) previous++;
    if (previous < i) continue;
    for (struct mount_entry *m = entries; !r && m; m = m->next) {
      if ((m->peer != group && m->master != group) || !below(back, m->source) || mount_at(m->ns, m->target) != m ||
          ((m->ns == DETACHED_NS) != (parent->ns == DETACHED_NS))) continue;
      size_t j, from = i;
      int slave = m->peer != group;
      for (j = 0; j < targets->n; j++) {
        if (targets->v[j].parent == m) break;
        if (m->peer && targets->v[j].parent->peer == m->peer) { from = j; slave = 0; }
      }
      if (j < targets->n) continue;
      if ((r = rebase(back, m->source, m->target, path))) break;
      r = target_add(targets, m, path, from, slave);
    }
  }
  return r;
}

struct prop_node { struct mount_entry *m; unsigned peer; };
struct prop_plan { struct mount_entry *copies; struct prop_node *nodes; size_t n; };
static void propagation_finish(struct prop_plan *plan, int error) {
  if (!error) for (size_t i = 0; i < plan->n; i++) plan->nodes[i].m->peer = plan->nodes[i].peer;
  commit(plan->copies, error);
  free(plan->nodes);
}
// Prepare every propagated replica before publishing any mounts. The input may be a newly built
// list or a tree that move_mount is about to relocate. The original mount objects keep their IDs.
static int propagation_prepare(struct mount_entry *list, struct mount_entry *root, struct mount_entry *dest,
                               const char *target, struct prop_plan *plan) {
  if (!dest || !dest->peer) return 0;
  struct prop_targets targets = {0};
  int r = propagation_targets(dest, target, &targets);
  if (r) { free_targets(&targets); return r; }
  size_t count = 0;
  for (struct mount_entry *m = list; m; m = m->next) {
    if (m->ns == root->ns && !m->base && below(m->target, root->target)) {
      if (m->unbindable) { free_targets(&targets); return -22; }
      count++;
    }
    if (m == root) break;
  }
  plan->nodes = calloc(count, sizeof *plan->nodes);
  if (!plan->nodes) { free_targets(&targets); return -12; }
  for (struct mount_entry *m = list; plan->n < count; m = m->next)
    if (m->ns == root->ns && !m->base && below(m->target, root->target))
      plan->nodes[plan->n++] = (struct prop_node){m, m->peer ? m->peer : ++group_serial};
  struct mount_entry **tail = &plan->copies;
  for (size_t i = 1; !r && i < targets.n; i++) {
    struct prop_target *t = &targets.v[i];
    struct mount_entry *model = targets.v[t->from].copy;
    for (size_t k = 0; !r && k < count; k++) {
      struct prop_node node = plan->nodes[k];
      struct mount_entry *m = node.m;
      char path[4096];
      r = rebase(m->target, root->target, t->path, path);
      if (!r) r = add(tail, t->parent->ns, path, m->source, m->type, m->flags, m->pid_view, m->cgroup);
      if (r) break;
      struct mount_entry *copy = *tail;
      copy_mount_state(copy, m, 0, 0);
      if (!k) t->copy = copy;
      unsigned peer = model ? model->peer : node.peer;
      copy->peer = t->slave ? t->parent->peer ? ++group_serial : 0 : peer;
      copy->master = t->slave ? peer : model ? model->master : m->master;
      tail = &copy->next;
      if (model) model = model->next;
    }
  }
  free_targets(&targets);
  return r;
}
static int detach(uint64_t ns, struct mount_entry *m, int lazy) {
  if (!m) return -22;
  if (m->stacked_root) {
    struct mount_entry **at = &entries;
    while (*at != m) at = &(*at)->next;
    destroy(at);
    return 0;
  }
  if (!lazy) {
    if (m->refs > 1) return -16;
    for (struct mount_entry *e = entries; e != m; e = e->next)
      if (e->ns == ns && below(e->target, m->target)) return -16;
  }
  struct mount_entry **at = &entries;
  while (*at != m) {
    if ((*at)->ns == ns && below((*at)->target, m->target)) destroy(at);
    else at = &(*at)->next;
  }
  destroy(at);
  return 0;
}

static int detached_busy(struct mount_entry *m) {
  if (m->refs > 1) return 1;
  for (struct mount_entry *e = entries; e != m; e = e->next)
    if (e->ns == m->ns && !e->base && below(e->target, m->target)) return 1;
  return 0;
}
static void mark_removal(struct mount_entry *root, unsigned mark, int lazy, struct mount_entry **queue, size_t *n) {
  for (struct mount_entry *m = lazy ? entries : root; m; m = m->next) {
    if (m->ns == root->ns && !m->base && below(m->target, root->target) && m->removing != mark) {
      m->removing = mark;
      queue[(*n)++] = m;
    }
    if (m == root) break;
  }
}
static int detach_propagating(struct mount_entry *root, int lazy) {
  if (!root || root->base) return -22;
  if (root->stacked_root || root->ns == DETACHED_NS) return detach(root->ns, root, lazy);
  struct mount_entry **queue = calloc(GM_LIMIT, sizeof *queue);
  if (!queue) return -12;
  unsigned mark = ++remove_serial;
  size_t n = 0;
  int r = 0;
  mark_removal(root, mark, lazy, queue, &n);
  for (size_t i = 0; !r && i < n; i++) {
    struct mount_entry *m = queue[i];
    if (!lazy && detached_busy(m)) { r = -16; break; }
    struct mount_entry *parent = parent_of(m);
    struct prop_targets targets = {0};
    r = propagation_targets(parent, m->target, &targets);
    for (size_t j = 1; !r && j < targets.n; j++) {
      struct prop_target *t = &targets.v[j];
      struct mount_entry *other = find(t->parent->ns, t->path);
      if (other && other != t->parent && !strcmp(other->target, t->path)) mark_removal(other, mark, lazy, queue, &n);
    }
    free_targets(&targets);
  }
  if (!r) for (struct mount_entry **at = &entries; *at;) {
    if ((*at)->removing == mark) destroy(at);
    else at = &(*at)->next;
  }
  free(queue);
  return r;
}

// A detached tree is kept by its open path descriptors, not by the mount namespace.
static void collect_detached(const char *target) {
  char parent[4096];
  strlcpy(parent, target, sizeof parent);
  char *slash = strchr(parent + 1, '/');
  if (slash) *slash = 0;
  struct mount_entry *root = NULL;
  for (struct mount_entry *m = entries; m; m = m->next) {
    if (m->ns != DETACHED_NS || !below(m->target, parent)) continue;
    if (m->refs > 1) return;
    if (!strcmp(m->target, parent)) root = m;
  }
  if (root) detach(DETACHED_NS, root, 1);
}

// Move the entire subtree as one transaction, including covered mounts underneath its visible ones.
// Descriptors and pending opens continue to refer to the same objects and mount IDs.
static int move_tree(struct mount_entry *root, uint64_t ns, const char *to) {
  size_t len = strlen(root->target);
  struct change { struct mount_entry *m; char *path; };
  size_t count = 0;
  for (struct mount_entry *m = entries; m; m = m->next) {
    if (m->ns == root->ns && !m->base && below(m->target, root->target)) {
      if (m->pending) return -16;
      count++;
    }
    if (m == root) break;
  }
  struct change *moves = calloc(count, sizeof *moves);
  if (!moves) return -12;
  size_t i = 0;
  for (struct mount_entry *m = entries; i < count; m = m->next) {
    if (m->ns != root->ns || m->base || !below(m->target, root->target)) continue;
    int n = asprintf(&moves[i].path, "%s%s", !strcmp(to, "/") && m != root ? "" : to, m->target + len);
    if (n < 0 || n >= 4096) {
      if (n >= 0) free(moves[i].path);
      while (i) free(moves[--i].path);
      free(moves);
      return n < 0 ? -12 : -36;
    }
    moves[i++].m = m;
  }
  struct mount_entry **at = &entries, *list = NULL, **tail = &list;
  for (i = 0; i < count; i++) {
    struct mount_entry *m = moves[i].m;
    while (*at != m) at = &(*at)->next;
    *at = m->next;
    *tail = m;
    tail = &m->next;
    if (m->refs > 1) for (int h = 0; h < GM_FDS; h++)
      if (handles[h] == m) gm_move_place(h, m->target, moves[i].path);
    free(m->target);
    m->target = moves[i].path; m->ns = ns;
  }
  *tail = entries;
  entries = list;
  free(moves);
  return 0;
}
static int move_propagating(struct mount_entry *root, uint64_t ns, const char *to, struct mount_entry *dest) {
  struct mount_entry *parent = parent_of(root);
  if (root->ns != DETACHED_NS && parent && parent->peer) return -22;
  struct prop_plan plan = {0};
  int r = propagation_prepare(entries, root, dest, to, &plan);
  if (!r) r = move_tree(root, ns, to);
  propagation_finish(&plan, r);
  return r;
}

// The new mount API has two kinds of file: a context in which parameters are collected,
// and an O_PATH reference to a mount. Only the latter is usable as a directory descriptor.
// A detached tree lives at an engine-private logical alias until move_mount changes its name.
static struct fs_context *context_get(int h) {
  pthread_mutex_lock(&lock);
  struct fs_context *c = (unsigned)h < GM_FDS ? contexts[h] : NULL;
  if (c) c->refs++;
  pthread_mutex_unlock(&lock);
  return c;
}
int gm_context_fd(int h) {
  return (unsigned)h < GM_FDS && __atomic_load_n(&contexts[h], __ATOMIC_ACQUIRE) != NULL;
}
static void release_layers(struct fs_context *c) {
  while (c->layers) {
    struct fs_layer_fd *l = c->layers;
    c->layers = l->next;
    gm_change_end(l->pin);
    sys_fd_close(l->fd);
    free(l->path); free(l->visible); free(l);
  }
}
static void context_put(struct fs_context *c) {
  if (!c) return;
  pthread_mutex_lock(&lock);
  if (--c->refs) { pthread_mutex_unlock(&lock); return; }
  if (c->picked) {
    char target[4096] = "";
    if (c->picked->ns == DETACHED_NS) strcpy(target, c->picked->target);
    if (!--c->picked->refs) release(c->picked);
    if (*target) collect_detached(target);
  }
  pthread_mutex_unlock(&lock);
  release_layers(c);
  if (*c->source) go_put(c->source);
  guest_pid_mount_put(c->view);
  cgroup_mount_put(c->cgroup);
  pthread_mutex_destroy(&c->mutex);
  free(c);
}
static int context_file(struct fs_context *c, int cloexec) {
  // The host descriptor is just a reference token. All context operations are dispatched here.
  int h = open("/dev/null", O_RDWR | (cloexec ? O_CLOEXEC : 0));
  if (h < 0) { context_put(c); return -lerr(errno); }
  if ((unsigned)h >= GM_FDS) { close(h); context_put(c); return -24; }
  fd_closed(h);
  pthread_mutex_lock(&lock);
  __atomic_store_n(&contexts[h], c, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&lock);
  return h;
}
static struct fs_context *context_new(const char *type) {
  struct fs_context *c = calloc(1, sizeof *c);
  if (c) { c->type = type; c->refs = 1; pthread_mutex_init(&c->mutex, NULL); }
  return c;
}
static const char *filesystem_type(const char *name) {
  static const char *const types[] = {"tmpfs", "proc", "sysfs", "mqueue", "devpts", "cgroup2", "overlay"};
  for (size_t i = 0; i < sizeof types / sizeof *types; i++) {
    if (!strcmp(name, types[i])) return !strcmp(name, "cgroup2") && !cgroup_on() ? NULL : types[i];
  }
  return NULL;
}
static void private_target(char *out) {
  snprintf(out, 80, DETACHED_PREFIX "%08x%08x%08x%08x", arc4random(), arc4random(), arc4random(), arc4random());
}

// The overlay backend's layers are directory names. An FD parameter must still name that same
// directory through the caller's root and mount view, rather than a detached, covered or stale name.
static int layer_fd_path(int fd, int write, char path[4096], char visible[4096], struct lstat *st, unsigned *mount) {
  struct stat fs;
  if (fd < 0 || sys_fd_fstat(fd, &fs)) return -9;
  if (gm_context_fd(fd) || !S_ISDIR(fs.st_mode)) return -22;
  char back[4096], walked[4096], raw[4096];
  int r = endpoint_text(fd, "", 1, 1, path, back, st, mount);
  if (r) return r == -9 ? -116 : r;
  if (!S_ISDIR(st->mode)) return -22;
  if (gm_detached_path(path)) return -95;
  strcpy(visible, path);
  if (sys_rooted() && strcmp(dkl_groot, "/") && sys_root_view(visible)) return -18;
  if ((r = sys_chroot_path(-100, visible, 1, 0, walked))) return r;
  if (strcmp(walked, path)) return -116;
  if ((r = gm_raw(path, raw, 0))) return r;
  if ((go_source(raw) && write) || !sys_path_plain(back)) return -95;
  int ro = 0;
  sys_guest_mount(back, &ro);
  if (write && (ro || (gm_fd(fd, 0) & GM_RDONLY) || (gm_flags(path) & GM_RDONLY))) return -30;
  return perm_search(back, 0);
}
static int check_layers(struct fs_context *c, int pin) {
  for (struct fs_layer_fd *l = c->layers; l; l = l->next) {
    char path[4096], visible[4096];
    unsigned mount;
    struct lstat st;
    int r = layer_fd_path(l->fd, l->write, path, visible, &st, &mount);
    if (r) return r;
    if (mount != l->mount || st.dev != l->dev || st.ino != l->ino || strcmp(path, l->path) || strcmp(visible, l->visible)) return -116;
    if (pin && mount && (r = gm_open_begin(&l->pin, mount, l->fd, l->write ? 3 : 0))) return r;
  }
  return 0;
}
static int prepare_overlay(struct fs_context *c) {
  int r = check_layers(c, 1);
  if (!r) r = go_mount(c->options, c->source, &c->flags);
  if (!r && (r = check_layers(c, 0))) {
    go_put(c->source);
    c->source[0] = 0;
  }
  release_layers(c);
  return r;
}
static int prepare_fs(struct fs_context *c, const char *target) {
  const char *type = c->type;
  int r = 0;
  if (!strcmp(type, "tmpfs")) {
    char options[4096];
    strcpy(options, c->options);
    r = temporary(c->source, options, target);
  } else if (!strcmp(type, "overlay")) r = prepare_overlay(c);
  else if (!strcmp(type, "proc")) {
    strcpy(c->source, "/proc");
    c->view = guest_pid_mount_current(); guest_pid_mount_get(c->view);
  } else if (!strcmp(type, "sysfs")) strcpy(c->source, "/sys");
  else if (!strcmp(type, "mqueue")) strcpy(c->source, "/dev/mqueue");
  else if (!strcmp(type, "devpts")) strcpy(c->source, "/dev/pts");
  else if (!strcmp(type, "cgroup2")) {
    if (!cgroup_writable() && !(c->flags & GM_RDONLY)) return -30;
    r = cgroup_mount_namespace(c->source, &c->cgroup);
  } else r = -19;
  return r;
}

static int open_mount_path(const char *target, int follow, int cloexec) {
  ctx_t call = {0};
  sys_args_t args = {0};
  call.args = &args;
  call.x[8] = 56;
  call.x[0] = (uint64_t)-100;
  call.x[2] = 010000000 | (follow ? 0 : 0100000) | (cloexec ? 02000000 : 0);
  strcpy(args.names[0], target);
  args.path[1] = args.names[0];
  int r = gm_args(&args, 56, call.x);
  if (r) return r;
  sys_dispatch_fds(&call, 1);
  return (int)call.x[0];
}
static int path_clone(const char *from, const char *source, const struct lstat *st, unsigned source_id, int recursive,
                      char *target) {
  struct cgroup_mount_ref *cgroup = NULL;
  int r = cgroup_mount_source(source, st, &cgroup);
  if (r) return r;
  char raw[4096];
  uint64_t ns = gm_namespace();
  struct mount_entry *list = NULL;
  pthread_mutex_lock(&lock);
  struct mount_entry *orig = find(ns, from);
  if ((orig ? orig->id : 0) != source_id) r = -116;
  else {
    int id = translate(ns, from, raw, NULL, NULL, NULL);
    if (id < 0) r = id;
  }
  if (!r && recursive) r = base_setup(ns);
  struct mount_entry *anchor = orig ? orig : base_find(ns, from);
  if (!r && anchor && anchor->unbindable) r = -22;
  const char *type = cgroup ? "cgroup2" : anchor ? anchor->type : below(source, "/proc") ? "proc" : "overlay";
  unsigned flags = anchor ? anchor->flags : 0;
  struct guest_namespace *view = orig ? orig->pid_view : !strcmp(type, "proc") ? guest_pid_mount_current() : NULL;
  if (!r && recursive) r = copy_tree(orig && orig->ns == DETACHED_NS ? DETACHED_NS : ns, DETACHED_NS, from, target, &list);
  struct mount_entry **tail = &list;
  while (*tail) tail = &(*tail)->next;
  if (!r) r = add(tail, DETACHED_NS, target, raw, type, flags, view, cgroup ? cgroup : orig ? orig->cgroup : NULL);
  if (!r) { copy_mount_state(*tail, anchor, 0, 1); (*tail)->bind_clone = 1; }
  commit(list, r);
  pthread_mutex_unlock(&lock);
  cgroup_mount_put(cgroup);
  return r;
}
static int open_tree(const uint64_t *x) {
  unsigned flags = (unsigned)x[2];
  const unsigned clone = 1, nofollow = 0x100, noautomount = 0x800, empty = 0x1000, rec = 0x8000, cloexec = 0x80000;
  if (flags & ~(clone | nofollow | noautomount | empty | rec | cloexec) || ((flags & rec) && !(flags & clone))) return -22;
  if ((flags & clone) && !ids_cap(21)) return -1;
  char from[4096], back[4096], target[4096];
  struct lstat st;
  unsigned source_id;
  int r = endpoint_at((int)x[0], x[1], !(flags & nofollow), flags & empty, from, back, &st, &source_id);
  if (r) return r;
  if (!(flags & clone)) return open_mount_path(from, !(flags & nofollow), flags & cloexec);
  if (S_ISLNK(st.mode)) return -22;
  private_target(target);
  r = path_clone(from, back, &st, source_id, flags & rec, target);
  if (r) return r;
  r = open_mount_path(target, 1, flags & cloexec);
  if (r < 0) { pthread_mutex_lock(&lock); collect_detached(target); pthread_mutex_unlock(&lock); }
  return r;
}
static int move_mount(const uint64_t *x) {
  const unsigned follow_from = 1, automount_from = 2, empty_from = 4, follow_to = 0x10, automount_to = 0x20, empty_to = 0x40;
  unsigned flags = (unsigned)x[4];
  if (flags & ~(follow_from | automount_from | empty_from | follow_to | automount_to | empty_to)) return -22;
  if (!ids_cap(21)) return -1;
  char from[4096], source[4096], to[4096], dest[4096];
  struct lstat a, b;
  unsigned source_id, dest_id;
  int r = endpoint_at((int)x[0], x[1], flags & follow_from, flags & empty_from, from, source, &a, &source_id);
  if (r) return r;
  if ((r = endpoint_at((int)x[2], x[3], flags & follow_to, flags & empty_to, to, dest, &b, &dest_id))) return r;
  if (S_ISDIR(a.mode) != S_ISDIR(b.mode)) return -20;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  struct mount_entry *m = find(ns, from), *dst = find(ns, to);
  if ((m ? m->id : 0) != source_id || (dst ? dst->id : 0) != dest_id) r = -116;
  else if (!m || strcmp(m->target, from) || below(to, from)) r = -22;
  else r = move_propagating(m, dst && dst->ns == DETACHED_NS ? DETACHED_NS : ns, to, dst ? dst : base_find(ns, to));
  pthread_mutex_unlock(&lock);
  if (!r) guest_mount_moved(from, to);
  return r;
}

static int fsopen(const uint64_t *x) {
  unsigned flags = (unsigned)x[1];
  if (flags & ~1u) return -22;
  if (!ids_cap(21)) return -1;
  char name[64];
  int r = guest_str(x[0], name, sizeof name);
  if (r) return r;
  const char *type = filesystem_type(name);
  if (!type) return -19;
  struct fs_context *c = context_new(type);
  return c ? context_file(c, flags & 1) : -12;
}
static int fsparam(struct fs_context *c, unsigned cmd, const char *key, const char *value) {
  char option[4096];
  int len;
  unsigned bit = !strcmp(key, "ro") || !strcmp(key, "rw") ? GM_RDONLY :
                 !strcmp(key, "nosuid") || !strcmp(key, "suid") ? GM_NOSUID :
                 !strcmp(key, "nodev") || !strcmp(key, "dev") ? GM_NODEV :
                 !strcmp(key, "noexec") || !strcmp(key, "exec") ? GM_NOEXEC : 0;
  if (bit) {
    if (cmd) return -22;
    if (!strcmp(key, "ro") || !strncmp(key, "no", 2)) c->flags |= bit;
    else c->flags &= ~bit;
    return 0;
  }
  if (!strcmp(key, "source")) return cmd == 1 ? 0 : -22;
  if (!strcmp(c->type, "tmpfs")) {
    if (!strcmp(key, "noswap")) { if (cmd) return -22; }
    else if (!strcmp(key, "mode") || !strcmp(key, "size") || !strcmp(key, "uid") || !strcmp(key, "gid")) {
      if (cmd != 1 || !value || !*value) return -22;
      if (!strcmp(key, "mode")) {
        char *end;
        unsigned long mode = strtoul(value, &end, 8);
        if (*end || mode > 07777 || *value == '-') return -22;
      }
    } else return -22;
  } else if (!strcmp(c->type, "overlay")) {
    if ((!strcmp(key, "userxattr") || !strcmp(key, "volatile")) && cmd == 0) goto append;
    if (cmd != 1 || !value || !*value) return -22;
    if (strcmp(key, "lowerdir") && strcmp(key, "lowerdir+") && strcmp(key, "datadir+") && strcmp(key, "upperdir") && strcmp(key, "workdir") &&
        strcmp(key, "index") && strcmp(key, "metacopy") && strcmp(key, "redirect_dir") && strcmp(key, "xino") && strcmp(key, "uuid")) return -22;
  } else if (!strcmp(c->type, "proc")) {
    if (strcmp(key, "hidepid") && strcmp(key, "gid") && strcmp(key, "subset")) return -22;
    // The global synthetic proc filesystem cannot enforce different visibility policies per superblock.
    if (cmd != 1 || strcmp(key, "hidepid") || strcmp(value, "0")) return -95;
    return 0;
  } else return -22;
append:
  len = snprintf(option, sizeof option, "%s%s%s", *c->options ? "," : "", key, value ? "=" : "");
  if (len < 0 || (size_t)len >= sizeof option) return -7;
  if (value) for (const char *v = value; *v; v++) {
    int esc = *v == ',' || (*v == '\\' && strcmp(key, "lowerdir")) || (*v == ':' && (!strcmp(key, "lowerdir+") || !strcmp(key, "datadir+")));
    if (esc && strcmp(c->type, "overlay")) return -22;
    if ((size_t)len + esc + 1 >= sizeof option) return -7;
    if (esc) option[len++] = '\\';
    option[len++] = *v;
  }
  option[len] = 0;
  if (strlen(c->options) + (size_t)len >= sizeof c->options) return -7;
  strcat(c->options, option);
  return 0;
}
static int fsparam_fd(struct fs_context *c, const char *key, int fd) {
  if (strcmp(c->type, "overlay") || c->phase != FS_PARAMS) return -95;
  int write = !strcmp(key, "upperdir") || !strcmp(key, "workdir");
  if (!write && strcmp(key, "lowerdir+") && strcmp(key, "datadir+")) return -22;
  char path[4096], visible[4096];
  unsigned mount;
  struct lstat st;
  int r = layer_fd_path(fd, write, path, visible, &st, &mount);
  if (r) return r;
  struct fs_layer_fd *l = calloc(1, sizeof *l);
  if (!l) return -12;
  l->path = strdup(path); l->visible = strdup(visible);
  l->fd = -1;
  if (!l->path || !l->visible) r = -12;
  else {
    // Keep an independent reference until CMD_CREATE, even if the guest closes or reuses its fd.
    int h = vfd_is(fd) ? sys_fd_dup(fd) : fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (h < 0) r = -lerr(errno);
    else if (!vfd_is(fd) && h >= VFD_BASE) { close(h); r = -24; }
    else {
      l->fd = h;
      if (h != fd) sys_fd_place_copy(h, fd);
      l->write = write; l->mount = mount; l->dev = st.dev; l->ino = st.ino;
      r = fsparam(c, 1, key, visible);
    }
  }
  if (r) {
    if (l->fd >= 0) sys_fd_close(l->fd);
    free(l->path); free(l->visible); free(l);
    return r;
  }
  l->next = c->layers;
  c->layers = l;
  return 0;
}
static int reconfigure(struct fs_context *c) {
  if (*c->options) return -95;
  pthread_mutex_lock(&lock);
  int r = remount(c->picked, c->flags);
  pthread_mutex_unlock(&lock);
  return r;
}
static int fsconfig(const uint64_t *x) {
  int h = (int)x[0];
  if (h < 0) return -9;
  struct fs_context *c = context_get(h);
  if (!c) return -22;
  unsigned cmd = (unsigned)x[1];
  int r = 0;
  char key[256], value[4096];
  if (cmd > 7 || (cmd <= 1 && (!x[2] || (x[3] != 0) != (cmd == 1) || (int)x[4])) ||
      (cmd == 2 && (!x[2] || !x[3] || (int)x[4] <= 0)) || ((cmd == 3 || cmd == 4) && (!x[2] || !x[3])) ||
      (cmd == 5 && (!x[2] || x[3] || (int)x[4] < 0)) || (cmd >= 6 && (x[2] || x[3] || (int)x[4]))) r = -22;
  else if (cmd < 6 && (r = guest_str(x[2], key, sizeof key))) {}
  else if (cmd == 1 && (r = guest_str(x[3], value, sizeof value))) {}
  else {
    pthread_mutex_lock(&c->mutex);
    if (cmd < 6) {
      if (c->phase != FS_PARAMS && c->phase != FS_PICKED) r = -16;
      else if (cmd == 5) r = fsparam_fd(c, key, (int)x[4]);
      else if (cmd > 1) r = -95;
      else r = fsparam(c, cmd, key, cmd == 1 ? value : NULL);
    } else if (cmd == 6) {
      if (c->phase != FS_PARAMS) r = -16;
      else {
        char target[80]; private_target(target);
        r = prepare_fs(c, target);
        c->phase = r ? FS_FAILED : FS_CREATED;
      }
    } else {
      if (c->phase != FS_PICKED) r = -16;
      else { r = reconfigure(c); c->phase = r ? FS_FAILED : FS_PICKED; }
    }
    pthread_mutex_unlock(&c->mutex);
  }
  context_put(c);
  return r;
}
static int fsmount(const uint64_t *x) {
  unsigned flags = (unsigned)x[1], attrs = (unsigned)x[2];
  if (flags & ~1u || (attrs & ~GM_ATTR) || (attrs & GM_NOATIME && attrs & GM_STRICTATIME)) return -22;
  if (!ids_cap(21)) return -1;
  if ((int)x[0] < 0) return -9;
  struct fs_context *c = context_get((int)x[0]);
  if (!c) return -22;
  int r;
  pthread_mutex_lock(&c->mutex);
  if (c->phase != FS_CREATED) r = -16;
  else {
    char target[80]; private_target(target);
    pthread_mutex_lock(&lock);
    r = add(&entries, DETACHED_NS, target, c->source, c->type, c->flags | attrs, c->view, c->cgroup);
    pthread_mutex_unlock(&lock);
    if (!r) {
      r = open_mount_path(target, 1, flags & 1);
      if (r < 0) { pthread_mutex_lock(&lock); collect_detached(target); pthread_mutex_unlock(&lock); }
      else c->phase = FS_MOUNTED;
    }
  }
  pthread_mutex_unlock(&c->mutex);
  context_put(c);
  return r;
}
static int fspick(const uint64_t *x) {
  const unsigned cloexec = 1, nofollow = 2, noautomount = 4, empty = 8;
  unsigned flags = (unsigned)x[2];
  if (flags & ~(cloexec | nofollow | noautomount | empty)) return -22;
  if (!ids_cap(21)) return -1;
  struct lstat st;
  char target[4096], source[4096];
  unsigned target_id;
  int r = endpoint_at((int)x[0], x[1], !(flags & nofollow), flags & empty, target, source, &st, &target_id);
  if (r) return r;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  struct mount_entry *m = find(ns, target);
  if ((m ? m->id : 0) != target_id) { pthread_mutex_unlock(&lock); return -116; }
  if (!m || strcmp(m->target, target)) { pthread_mutex_unlock(&lock); return -22; }
  struct fs_context *c = context_new(m->type);
  if (c) { c->picked = m; m->refs++; c->phase = FS_PICKED; c->flags = m->flags; }
  pthread_mutex_unlock(&lock);
  return c ? context_file(c, flags & cloexec) : -12;
}

static unsigned changed_attrs(const struct mount_entry *m, unsigned set, unsigned clear) {
  return (m->flags & ~clear) | set;
}
static int selected_mount(struct mount_entry *root, struct mount_entry *m, int recursive) {
  return m == root || (recursive && in_tree(root, m));
}
static int can_idmap(struct mount_entry *m) {
  if (m->ns != DETACHED_NS || !m->bind_clone || m->idmap || m->peer || m->master) return -22;
  if (go_source(m->source) || !sys_path_plain(m->source) || (strcmp(m->type, "overlay") && strcmp(m->type, "tmpfs"))) return -95;
  if (m->pending || m->shared_writers || has_writer(m->id)) return -16;
  return 0;
}
static int mount_setattr(const uint64_t *x) {
  const unsigned nofollow = 0x100, noautomount = 0x800, empty = 0x1000, rec = 0x8000, atime = 0x70, idmap = 0x100000;
  unsigned flags = (unsigned)x[2];
  if (flags & ~(nofollow | noautomount | empty | rec)) return -22;
  if (x[4] < 32) return -22;
  if (x[4] > 4096) return -7;
  uint64_t attr[4];
  if (copy_from_guest(x[3], attr, sizeof attr)) return -14;
  for (uint64_t i = sizeof attr; i < x[4]; i++) {
    unsigned char b;
    if (copy_from_guest(x[3] + i, &b, 1)) return -14;
    if (b) return -7;
  }
  if (!ids_cap(21)) return -1;
  if (attr[2] && attr[2] != GM_PRIVATE && attr[2] != GM_SLAVE && attr[2] != GM_SHARED && attr[2] != GM_UNBINDABLE) return -22;
  if ((attr[0] & ~(uint64_t)(GM_ATTR | idmap)) || (attr[1] & ~(uint64_t)(GM_ATTR | atime))) return -22;
  unsigned set = (unsigned)attr[0] & GM_ATTR, clear = (unsigned)attr[1];
  if (((set & atime) && (clear & atime) != atime) || ((clear & atime) && (clear & atime) != atime) ||
      ((set & atime) == (GM_NOATIME | GM_STRICTATIME))) return -22;
  char target[4096], source[4096];
  struct lstat st;
  unsigned target_id;
  int r = endpoint_at((int)x[0], x[1], !(flags & nofollow), flags & empty, target, source, &st, &target_id);
  if (r) return r;
  struct guest_idmap *map = NULL;
  if (attr[0] & idmap) {
    if (attr[3] > INT_MAX) return -22;
    if ((r = guest_idmap_acquire((int)attr[3], &map))) return r;
  }
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  struct mount_entry *root = find(ns, target);
  if ((root ? root->id : 0) != target_id) r = -116;
  else if (!root && attr[2]) {
    r = base_setup(ns);
    if (!r) root = base_find(ns, target);
  }
  if (!r && (!root || strcmp(root->target, target))) r = -22;
  if (!r) {
    // Check an entire selected tree first so a busy writable child does not leave a partial update.
    for (struct mount_entry *m = entries; m; m = m->next) {
      if (selected_mount(root, m, flags & rec)) {
        if (m->base && (set || clear || map)) r = -95;
        if (!r && map) r = can_idmap(m);
        if (!r && (set || clear)) r = can_remount(m, changed_attrs(m, set, clear));
        if (r) break;
      }
    }
    if (!r) for (struct mount_entry *m = entries; m; m = m->next) {
      if (!selected_mount(root, m, flags & rec)) continue;
      if (set || clear) apply_flags(m, changed_attrs(m, set, clear));
      if (map) m->idmap = guest_idmap_get(map);
      if (attr[2]) change_propagation(m, (unsigned)attr[2]);
    }
  }
  pthread_mutex_unlock(&lock);
  guest_idmap_put(map);
  return r;
}
int gm_mount_api(int nr, const uint64_t *x) {
  switch (nr) {
    case 428: return open_tree(x);
    case 429: return move_mount(x);
    case 430: return fsopen(x);
    case 431: return fsconfig(x);
    case 432: return fsmount(x);
    case 433: return fspick(x);
    case 442: return mount_setattr(x);
  }
  return -38;
}

int gm_mount(int nr, const uint64_t *x) {
  if (!ids_cap(21)) return -1;
  int unmount = nr == 39;
  unsigned f = (unsigned)x[unmount ? 1 : 3];
  if (unmount && (f & ~11u)) return -22;
  if ((f & 0xffff0000) == 0xc0ed0000) f &= 0xffff;
  unsigned prop = f & GM_PROPAGATION;
  if (!unmount && (f & GM_MOVE) && (f & (GM_BIND | GM_REMOUNT | GM_PROPAGATION))) return -22;
  if (!unmount && prop && ((f & ~(GM_PROPAGATION | GM_REC)) || (prop & (prop - 1)))) return -22;
  char target[4096], physical[4096], source[4096], from[4096], fs[64] = "";
  struct lstat dest, src;
  uint64_t ns = gm_namespace();
  unsigned target_id, source_id = 0;
  int r = endpoint(x[unmount ? 0 : 1], !(unmount && (f & 8)), target, physical, &dest, &target_id);
  if (r) return r;
  if (unmount || (f & GM_REMOUNT) || prop) {
    pthread_mutex_lock(&lock);
    struct mount_entry *m = find(ns, target);
    if ((m ? m->id : 0) != target_id) { pthread_mutex_unlock(&lock); return -116; }
    if (m && strcmp(m->target, target)) m = NULL;
    if (unmount) {
      for (struct mount_entry *e = entries; e; e = e->next) {
        if (e->ns == ns && e->stacked_root && (!strcmp(e->target, target) ||
            (sys_rooted() && !strcmp(target, dkl_groot)))) { m = e; break; }
      }
      r = detach_propagating(m, f & 2);
    }
    else if (f & GM_REMOUNT) {
      if (!m) r = -22;
      else r = remount(m, legacy_attrs(f));
    } else {
      r = base_setup(ns);
      if (!r) {
        m = mount_at(ns, target);
        if (m && strcmp(m->target, target)) m = NULL;
        r = set_propagation(m, prop, f & GM_REC);
      }
    }
    pthread_mutex_unlock(&lock);
    return r;
  }
  if (!strcmp(target, "/")) return -16;
  const char *type = "overlay";
  struct cgroup_mount_ref *cgroup = NULL;
  unsigned flags = legacy_attrs(f);
  struct fs_context prepared = {0};
  if (f & (GM_BIND | GM_MOVE)) {
    if ((r = endpoint(x[0], 1, from, source, &src, &source_id))) return r;
    if (S_ISDIR(src.mode) != S_ISDIR(dest.mode)) return -20;
    if ((r = cgroup_mount_source(source, &src, &cgroup))) return r;
    if (cgroup) type = "cgroup2";
  } else {
    if (!S_ISDIR(dest.mode)) return -20;
    if (!x[2]) return -22;
    if ((r = guest_str(x[2], fs, sizeof fs))) return r;
    type = filesystem_type(fs);
    if (!type) return -19;
    prepared.type = type; prepared.flags = flags;
    if (x[4] && (r = guest_str(x[4], prepared.options, sizeof prepared.options))) return r;
    if ((r = prepare_fs(&prepared, target))) return r;
    strcpy(source, prepared.source);
    flags = prepared.flags; cgroup = prepared.cgroup;
  }
  struct mount_entry *list = NULL;
  pthread_mutex_lock(&lock);
  struct mount_entry *orig = (f & (GM_BIND | GM_MOVE)) ? find(ns, from) : NULL;
  struct mount_entry *dst = find(ns, target);
  if ((orig ? orig->id : 0) != source_id || (dst ? dst->id : 0) != target_id) r = -116;
  else if (f & (GM_BIND | GM_MOVE)) {
    int id = translate(ns, from, source, NULL, NULL, NULL);
    if (id < 0) r = id;
  }
  if (!r && (f & GM_BIND) && (f & GM_REC)) r = base_setup(ns);
  struct mount_entry *anchor = orig ? orig : (f & (GM_BIND | GM_MOVE)) ? base_find(ns, from) : NULL;
  struct mount_entry *dest_mount = dst ? dst : base_find(ns, target);
  if (anchor && !cgroup) type = anchor->type;
  struct guest_namespace *view = orig ? orig->pid_view : prepared.view ? prepared.view : !strcmp(type, "proc") ? guest_pid_mount_current() : NULL;
  if (f & (GM_BIND | GM_MOVE)) flags = anchor ? anchor->flags : 0;
  if (!r && (f & GM_BIND) && anchor && anchor->unbindable) r = -22;
  if (!r && (f & GM_MOVE)) {
    r = !orig || strcmp(from, orig->target) || below(target, from) ? -22 : move_propagating(orig, ns, target, dest_mount);
  } else if (!r) {
    if ((f & GM_BIND) && (f & GM_REC)) r = copy_tree(orig && orig->ns == DETACHED_NS ? DETACHED_NS : ns, ns, from, target, &list);
    struct mount_entry **tail = &list;
    while (*tail) tail = &(*tail)->next;
    if (!r) r = add(tail, ns, target, source, type, flags, view, cgroup ? cgroup : orig ? orig->cgroup : NULL);
    struct prop_plan plan = {0};
    if (!r) {
      if (f & GM_BIND) { copy_mount_state(*tail, anchor, 0, 0); (*tail)->bind_clone = 1; }
      r = propagation_prepare(list, *tail, dest_mount, target, &plan);
    }
    propagation_finish(&plan, r);
    commit(list, r);
  }
  pthread_mutex_unlock(&lock);
  cgroup_mount_put(cgroup);
  if (*prepared.source) go_put(prepared.source);
  guest_pid_mount_put(prepared.view);
  if (!r && (f & GM_MOVE)) guest_mount_moved(from, target);
  return r;
}

int gm_pivot(const uint64_t *x, char *g, char *h) {
  if (!ids_cap(21)) return -1;
  uint64_t ns = gm_namespace();
  if (!ns) return -22;
  char back[4096], put[4096], old[4096], canon[4096];
  struct lstat l;
  unsigned root_id, put_id;
  int r = endpoint(x[0], 1, g, back, &l, &root_id);
  if (r) return r;
  if (!S_ISDIR(l.mode)) return -20;
  if ((r = endpoint(x[1], 1, put, old, &l, &put_id))) return r;
  if (!S_ISDIR(l.mode)) return -20;
  if (!below(put, g) || !strcmp(g, "/") || (sys_rooted() && !strcmp(g, dkl_groot))) return -22;
  if ((r = sys_chdir_path(back, h, canon))) return r;
  pthread_mutex_lock(&lock);
  struct mount_entry *m = find(ns, g);
  struct mount_entry *dst = find(ns, put);
  if ((m ? m->id : 0) != root_id || (dst ? dst->id : 0) != put_id) r = -116;
  else if (!m || strcmp(m->target, g)) r = -22;
  // pivot_root(".", ".") leaves the previous root reachable by an existing descriptor until
  // umount2(".", MNT_DETACH); a distinct put_old exposes it under the new root as well.
  else {
    const char *prev = sys_rooted() ? dkl_groot : "/";
    const char *at = !strcmp(put, g) ? prev : put;
    r = add(&entries, ns, at, prev, "overlay", 0, NULL, NULL);
    if (!r && at == prev) entries->stacked_root = 1;
  }
  pthread_mutex_unlock(&lock);
  return r;
}

static void escape(FILE *f, const char *p) {
  for (; *p; p++) {
    if (strchr(" \t\n\\", *p)) fprintf(f, "\\%03o", (unsigned char)*p);
    else fputc(*p, f);
  }
}
static void propagation_tags(FILE *f, const struct mount_entry *m) {
  if (m->peer) fprintf(f, " shared:%u", m->peer);
  if (m->master) fprintf(f, " master:%u", m->master);
  if (m->unbindable) fputs(" unbindable", f);
}
void gm_print_base_tags(FILE *f, const char *path) {
  if (!__atomic_load_n(&bases, __ATOMIC_ACQUIRE)) return;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  struct mount_entry *m = base_find(ns, path);
  if (m) propagation_tags(f, m);
  pthread_mutex_unlock(&lock);
}
void gm_print(FILE *f, int info) {
  if (!gm_active() && !__atomic_load_n(&bases, __ATOMIC_ACQUIRE)) return;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  for (struct mount_entry *m = entries; m; m = m->next) {
    if (m->ns != ns || m->stacked_root || m->base == 1 || mount_at(ns, m->target) != m) continue;
    char target[4096];
    if (strlcpy(target, m->target, sizeof target) >= sizeof target) continue;
    if (sys_root_view(target)) continue;
    struct mount_entry *parent = parent_of(m);
    if (info) {
      fprintf(f, "%u %u 0:%u ", m->id, !strcmp(target, "/") ? 0 : parent ? parent->id : 1, !strcmp(m->type, "overlay") ? 1 : !strcmp(m->type, "cgroup2") ? 67 : !strcmp(m->type, "proc") ? 66 : m->id);
      escape(f, !m->base && !strcmp(m->type, "overlay") && !go_source(m->source) ? m->source : "/");
    } else fputs(m->type, f);
    fputc(' ', f); escape(f, target);
    if (!info) fprintf(f, " %s", m->type);
    fputs(m->flags & GM_RDONLY ? " ro" : " rw", f);
    if (m->flags & GM_NOSUID) fputs(",nosuid", f);
    if (m->flags & GM_NODEV) fputs(",nodev", f);
    if (m->flags & GM_NOEXEC) fputs(",noexec", f);
    if (m->flags & GM_NOATIME) fputs(",noatime", f);
    if (m->flags & GM_STRICTATIME) fputs(",strictatime", f);
    if (!(m->flags & (GM_NOATIME | GM_STRICTATIME))) fputs(",relatime", f);
    if (m->flags & GM_NODIRATIME) fputs(",nodiratime", f);
    if (m->flags & GM_NOSYMFOLLOW) fputs(",nosymfollow", f);
    if (info) {
      propagation_tags(f, m);
      fprintf(f, " - %s %s rw", m->type, m->type);
      if (go_source(m->source)) go_options(f, m->source);
      fputc('\n', f);
    }
    else fputs(" 0 0\n", f);
  }
  pthread_mutex_unlock(&lock);
}

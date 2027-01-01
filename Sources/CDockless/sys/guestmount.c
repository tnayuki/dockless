// Mounts created by a guest. The endpoints are paths in the container's filesystem. In particular,
// a bind of a directory inside a named volume must still go through that volume's Linux name store.
// Resolve the source once when installing a mount. Walk links and ".." at the destination (chroot.c).
#include "sys.h"

enum { GM_REMOUNT = 32, GM_BIND = 4096, GM_MOVE = 8192,
       GM_REC = 16384, GM_PRIVATE = 1 << 18, GM_SLAVE = 1 << 19, GM_ATTR = GM_RDONLY | GM_NOSUID | GM_NODEV | GM_NOEXEC };
struct mount_entry {
  uint64_t ns;
  struct guest_namespace *pid_view;  // the proc superblock's PID namespace
  unsigned id, flags, refs, pending, shared_writers;
  int stacked_root;
  const char *type;
  struct cgroup_mount_ref *cgroup;
  char *target, *source;
  struct mount_entry *next;
};
static struct mount_entry *entries;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned serial = 100, total;
static int temporary_created;
__thread uint64_t gm_proc_view;
static int below(const char *p, const char *dir) {
  size_t n = strlen(dir);
  return !strncmp(p, dir, n) && (!p[n] || p[n] == '/' || n == 1);
}
static struct mount_entry *find(uint64_t ns, const char *p) {
  for (struct mount_entry *m = entries; m; m = m->next) if (m->ns == ns && !m->stacked_root && below(p, m->target)) return m;
  return NULL;
}
static void release(struct mount_entry *m) {
  guest_pid_mount_put(m->pid_view);
  cgroup_mount_put(m->cgroup);
  free(m->target); free(m->source); free(m);
}
static int add(struct mount_entry **list, uint64_t ns, const char *target, const char *source, const char *type,
               unsigned flags, struct guest_namespace *view, struct cgroup_mount_ref *cgroup) {
  if (__atomic_load_n(&total, __ATOMIC_RELAXED) >= 4096) return -28;
  struct mount_entry *m = calloc(1, sizeof *m);
  if (!m) return -12;
  m->target = strdup(target); m->source = strdup(source);
  if (!m->target || !m->source) { release(m); return -12; }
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
  if (!--m->refs) release(m);
  __atomic_sub_fetch(&total, 1, __ATOMIC_RELEASE);
}
// Prepend the copy in the same order. No namespace operation takes the process lock under lock.
static int copy_tree(uint64_t old, uint64_t ns, const char *from, const char *to, struct mount_entry **list) {
  struct mount_entry **tail = list;
  for (struct mount_entry *m = entries; m; m = m->next) {
    if (m->ns != old) continue;
    const char *name = m->target;
    char path[4096];
    if (from) {
      if (!below(name, from) || !strcmp(name, from) || find(old, name) != m) continue;
      const char *suffix = name + (strcmp(from, "/") ? strlen(from) : 0);
      if (snprintf(path, sizeof path, "%s%s", to, suffix) >= (int)sizeof path) return -36;
      name = path;
    }
    int r = add(tail, ns, name, m->source, m->type, m->flags, m->pid_view, m->cgroup);
    if (r) return r;
    (*tail)->stacked_root = m->stacked_root;
    tail = &(*tail)->next;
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

int gm_active(void) { return __atomic_load_n(&total, __ATOMIC_ACQUIRE) != 0 || __atomic_load_n(&temporary_created, __ATOMIC_ACQUIRE); }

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
int gm_path(const char *in, char *out, int exec) {
  if (gm_internal(in)) return -2;
  if (!gm_active()) { if (in != out) strcpy(out, in); gm_proc_view = 0; return 0; }
  uint64_t ns = gm_namespace();
  unsigned flags = 0;
  pthread_mutex_lock(&lock);
  int id = translate(ns, in, out, &flags, NULL, &gm_proc_view);
  pthread_mutex_unlock(&lock);
  return id < 0 ? id : exec && (flags & GM_NOEXEC) ? -13 : 0;
}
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

// Descriptor references survive lazy detach and namespace changes. A remount updates existing
// references as well. A writable open prevents switching that mount to read-only.
#define GM_FDS (VFD_BASE + 65536)
static uint64_t descriptors[GM_FDS];
static struct mount_entry *handles[GM_FDS];  // protected by lock, pins the proc or cgroup view
static unsigned open_count;
static void set_fd(int h, struct mount_entry *m, int writable) {
  struct mount_entry *old = handles[h];
  if (m) m->refs++;
  handles[h] = m;
  uint64_t value = m ? ((uint64_t)m->id << 32) | m->flags | (writable ? 16 : 0) : 0;
  __atomic_store_n(&descriptors[h], value, __ATOMIC_RELAXED);
  open_count += (m != NULL) - (old != NULL);
  if (old && !--old->refs) release(old);
}
unsigned gm_fd(int fd, int id) {
  if ((unsigned)fd >= GM_FDS) return 0;
  uint64_t v = __atomic_load_n(&descriptors[fd], __ATOMIC_RELAXED);
  return id ? (unsigned)(v >> 32) : (unsigned)v & GM_ATTR;
}
static void finish_open(struct mount_entry *m) {
  m->pending--;
  if (!--m->refs) release(m);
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
void gm_close(int h) {
  if (!gm_fd(h, 1)) return;
  pthread_mutex_lock(&lock);
  set_fd(h, NULL, 0);
  pthread_mutex_unlock(&lock);
}
void gm_dup(int to, int from) {
  if ((unsigned)to >= GM_FDS || (unsigned)from >= GM_FDS || (!gm_fd(from, 1) && !gm_fd(to, 1))) return;
  pthread_mutex_lock(&lock);
  set_fd(to, handles[from], __atomic_load_n(&descriptors[from], __ATOMIC_RELAXED) & 16);
  pthread_mutex_unlock(&lock);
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
  if (!--m->refs) release(m);
  pthread_mutex_unlock(&lock);
}
static int has_writer(unsigned id) {
  if (open_count) for (int i = 0; i < GM_FDS; i++) {
    uint64_t v = __atomic_load_n(&descriptors[i], __ATOMIC_RELAXED);
    if ((v >> 32) == id && (v & 16)) return 1;
  }
  return 0;
}
static int remount(struct mount_entry *m, unsigned f) {
  if (m->pending || ((f & GM_RDONLY) && (m->shared_writers || has_writer(m->id)))) return -16;
  m->flags = f & GM_ATTR;
  if (open_count) for (int i = 0; i < GM_FDS; i++) {
    uint64_t v = __atomic_load_n(&descriptors[i], __ATOMIC_RELAXED);
    if ((v >> 32) == m->id) __atomic_store_n(&descriptors[i], (v & ~(uint64_t)GM_ATTR) | m->flags, __ATOMIC_RELAXED);
  }
  return 0;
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
  a->mount_id = id > 0 ? (unsigned)id : 0;
  if (id < 0 || second < 0) return id < 0 ? id : second;
  if ((entry && point) || (pair && target)) return -16;
  if (pair && id != second) return -18;
  if ((write && (flags & GM_RDONLY)) || (dest & GM_RDONLY)) return -30;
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
static int endpoint(uint64_t va, int follow, char *at, char *back, struct lstat *l) {
  char name[4096];
  int r = guest_str(va, name, sizeof name);
  if (r) return r;
  if (!*name) return -2;
  const char *num = !strncmp(name, "/proc/thread-self/fd/", 21) ? name + 21 :
                    !strncmp(name, "/proc/self/fd/", 14) ? name + 14 : NULL;
  if (follow && num && *num && !sys_rooted() && !num[strspn(num, "0123456789")]) {
    int fd = host_fd(atoi(num));
    if (fd < 0 || sys_fd_guest(fd, at, 4096) || *at != '/') return -2;
    if ((r = gm_path(at, back, 0))) return r;
    if (!sys_same_file(fd, back)) return -116;  // ESTALE, a different object was put in its place
    return sys_stat_at(-100, back, 0, l, NULL);
  }
  if ((r = sys_chroot_path(-100, name, follow, 0, at))) return r;
  if (*at != '/') return -2;
  size_t n = strlen(at);
  while (n > 1 && at[n - 1] == '/') at[--n] = 0;
  if ((r = gm_path(at, back, 0))) return r;
  // runc pins the mountpoint with O_PATH. Resolve its magic link to the same guest object.
  if (follow && !strncmp(back, "/proc/", 6) && strstr(back, "/fd/")) {
    int k = sys_readlink_at(-100, back, name, sizeof name - 1);
    if (k < 0) return k;
    name[k] = 0;
    if (*name != '/') return -22;
    strcpy(at, name);
    if ((r = gm_path(at, back, 0))) return r;
  }
  return sys_stat_at(-100, back, follow ? 0 : 0x100, l, NULL);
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

// Move the entire subtree as one transaction, including covered mounts underneath its visible ones.
// Descriptors and pending opens continue to refer to the same objects and mount IDs.
static int move_tree(struct mount_entry *root, const char *to) {
  size_t len = strlen(root->target);
  struct change { struct mount_entry *m; char *path; };
  size_t count = 0;
  for (struct mount_entry *m = entries; m; m = m->next) {
    if (m->ns == root->ns && below(m->target, root->target)) {
      if (m->pending) return -16;
      count++;
    }
    if (m == root) break;
  }
  struct change *moves = calloc(count, sizeof *moves);
  if (!moves) return -12;
  size_t i = 0;
  for (struct mount_entry *m = entries; i < count; m = m->next) {
    if (m->ns != root->ns || !below(m->target, root->target)) continue;
    int n = asprintf(&moves[i].path, "%s%s", to, m->target + len);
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
    m->target = moves[i].path;
  }
  *tail = entries;
  entries = list;
  free(moves);
  return 0;
}

int gm_mount(int nr, const uint64_t *x) {
  if (!ids_cap(21)) return -1;
  int unmount = nr == 39;
  unsigned f = (unsigned)x[unmount ? 1 : 3];
  if (unmount && (f & ~11u)) return -22;
  if (!unmount && (f & (1u << 20 | 1u << 17))) return -95;  // shared peers and unbindable trees
  if (!unmount && (f & GM_MOVE) && (f & (GM_BIND | GM_REMOUNT | GM_PRIVATE | GM_SLAVE))) return -22;
  if (!unmount && (f & (GM_PRIVATE | GM_SLAVE)) &&
      ((f & ~(GM_PRIVATE | GM_SLAVE | GM_REC)) || (f & GM_PRIVATE && f & GM_SLAVE))) return -22;
  if ((f & 0xffff0000) == 0xc0ed0000) f &= 0xffff;
  char target[4096], physical[4096], source[4096], from[4096], fs[64] = "", data[4096] = "";
  struct lstat dest, src;
  uint64_t ns = gm_namespace();
  int r = endpoint(x[unmount ? 0 : 1], !(unmount && (f & 8)), target, physical, &dest);
  if (r) return r;
  if (unmount || (f & (GM_REMOUNT | GM_PRIVATE | GM_SLAVE))) {
    pthread_mutex_lock(&lock);
    struct mount_entry *m = find(ns, target);
    if (m && strcmp(m->target, target)) m = NULL;
    if (unmount) {
      for (struct mount_entry *e = entries; e; e = e->next) {
        if (e->ns == ns && e->stacked_root && (!strcmp(e->target, target) ||
            (sys_rooted() && !strcmp(target, dkl_groot)))) { m = e; break; }
      }
      r = detach(ns, m, f & 2);
    }
    else if (f & GM_REMOUNT) {
      if (!m) r = -22;
      else r = remount(m, f);
    } else if (!m && strcmp(target, "/") && (!sys_rooted() || strcmp(target, dkl_groot))) r = -22;
    // Private and slave mounts already receive no propagation from any peer.
    pthread_mutex_unlock(&lock);
    return r;
  }
  if (!strcmp(target, "/")) return -16;
  const char *type = "overlay";
  struct cgroup_mount_ref *cgroup = NULL;
  if (f & (GM_BIND | GM_MOVE)) {
    if ((r = endpoint(x[0], 1, from, source, &src))) return r;
    if (S_ISDIR(src.mode) != S_ISDIR(dest.mode)) return -20;
    if ((r = cgroup_mount_source(source, &src, &cgroup))) return r;
    if (cgroup) type = "cgroup2";
  } else {
    if (!S_ISDIR(dest.mode)) return -20;
    if (!x[2]) return -22;
    if ((r = guest_str(x[2], fs, sizeof fs))) return r;
    if (!strcmp(fs, "tmpfs")) {
      type = "tmpfs";
      if (x[4] && (r = guest_str(x[4], data, sizeof data))) return r;
      if ((r = temporary(source, data, target))) return r;
    } else if (!strcmp(fs, "proc")) { type = "proc"; strcpy(source, "/proc"); }
    else if (!strcmp(fs, "sysfs")) { type = "sysfs"; strcpy(source, "/sys"); }
    else if (!strcmp(fs, "mqueue")) { type = "mqueue"; strcpy(source, "/dev/mqueue"); }
    else if (!strcmp(fs, "devpts")) { type = "devpts"; strcpy(source, "/dev/pts"); }
    else if (!strcmp(fs, "cgroup2") && cgroup_on()) {
      type = "cgroup2";
      if (!cgroup_writable() && !(f & GM_RDONLY)) return -30;
      if ((r = cgroup_mount_namespace(source, &cgroup))) return r;
    }
    else return -19;
  }
  struct mount_entry *list = NULL;
  pthread_mutex_lock(&lock);
  struct mount_entry *orig = (f & (GM_BIND | GM_MOVE)) ? find(ns, from) : NULL;
  if (orig && !cgroup) type = orig->type;
  struct guest_namespace *view = orig ? orig->pid_view : !strcmp(type, "proc") ? guest_pid_mount_current() : NULL;
  unsigned flags = f & GM_ATTR;
  if (f & (GM_BIND | GM_MOVE)) flags = orig ? orig->flags : 0;
  if (f & GM_MOVE) {
    r = !orig || strcmp(from, orig->target) || below(target, from) ? -22 : move_tree(orig, target);
  } else {
    if ((f & GM_BIND) && (f & GM_REC)) r = copy_tree(ns, ns, from, target, &list);
    struct mount_entry **tail = &list;
    while (*tail) tail = &(*tail)->next;
    if (!r) r = add(tail, ns, target, source, type, flags, view, cgroup);
    commit(list, r);
  }
  pthread_mutex_unlock(&lock);
  cgroup_mount_put(cgroup);
  if (!r && (f & GM_MOVE)) guest_mount_moved(from, target);
  return r;
}

int gm_pivot(const uint64_t *x, char *g, char *h) {
  if (!ids_cap(21)) return -1;
  uint64_t ns = gm_namespace();
  if (!ns) return -22;
  char back[4096], put[4096], old[4096], canon[4096];
  struct lstat l;
  int r = endpoint(x[0], 1, g, back, &l);
  if (r) return r;
  if (!S_ISDIR(l.mode)) return -20;
  if ((r = endpoint(x[1], 1, put, old, &l))) return r;
  if (!S_ISDIR(l.mode)) return -20;
  if (!below(put, g) || !strcmp(g, "/") || (sys_rooted() && !strcmp(g, dkl_groot))) return -22;
  if ((r = sys_chdir_path(back, h, canon))) return r;
  pthread_mutex_lock(&lock);
  struct mount_entry *m = find(ns, g);
  if (!m || strcmp(m->target, g)) r = -22;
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
void gm_print(FILE *f, int info) {
  if (!gm_active()) return;
  uint64_t ns = gm_namespace();
  pthread_mutex_lock(&lock);
  for (struct mount_entry *m = entries; m; m = m->next) {
    if (m->ns != ns || m->stacked_root || find(ns, m->target) != m) continue;
    char target[4096];
    if (strlcpy(target, m->target, sizeof target) >= sizeof target) continue;
    if (sys_root_view(target)) continue;
    struct mount_entry *parent = m->next;
    while (parent && (parent->ns != ns || !below(m->target, parent->target))) parent = parent->next;
    if (info) {
      fprintf(f, "%u %u 0:%u ", m->id, !strcmp(target, "/") ? 0 : parent ? parent->id : 1, !strcmp(m->type, "overlay") ? 1 : !strcmp(m->type, "cgroup2") ? 67 : !strcmp(m->type, "proc") ? 66 : m->id);
      escape(f, !strcmp(m->type, "overlay") ? m->source : "/");
    } else fputs(m->type, f);
    fputc(' ', f); escape(f, target);
    if (!info) fprintf(f, " %s", m->type);
    fputs(m->flags & GM_RDONLY ? " ro" : " rw", f);
    if (m->flags & GM_NOSUID) fputs(",nosuid", f);
    if (m->flags & GM_NODEV) fputs(",nodev", f);
    if (m->flags & GM_NOEXEC) fputs(",noexec", f);
    if (info) fprintf(f, " - %s %s rw\n", m->type, m->type);
    else fputs(" 0 0\n", f);
  }
  pthread_mutex_unlock(&lock);
}

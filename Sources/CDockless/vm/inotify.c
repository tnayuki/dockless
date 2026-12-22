// inotify on FSEvents: watches by path, events matched against what each watch has seen. In a name store
// (a container's root, a volume) watches by inode, its events from the store's ring, which every process
// that changes the store writes (sys/overlay.c; a write's and a last close's from vm/syscall.c and href_put).
// In a tmpfs or bind mount, by the host inode, its events from the mount's ring (sys/tmpfs.c's hostev_event,
// from vm/syscall.c's calls: opens, reads, writes, closes and every change), a watch counted there so that
// nothing is written while none is. A bind mount's watch also has its path in the FSEvents stream, for what
// the Mac or another process changes: the stream marks this process's own (MarkSelf), heard from the ring.
#include "vm.h"

static void ino_push(vino_t *v, int wd, uint32_t mask, uint32_t cookie, const char *name);
static int known_find(vino_t *v, int i, const char *name);
static void known_add(vino_t *v, int i, const char *name);
static void known_del(vino_t *v, int i, int k);
static void known_scan(vino_t *v, int i);
static void ino_callback(ConstFSEventStreamRef ref, void *info, size_t n, void *paths, const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]);
static void ino_restart(vino_t *v);

static void ino_push(vino_t *v, int wd, uint32_t mask, uint32_t cookie, const char *name) {  // v->lock held
  ino_ev_t *l = v->tail;
  // a full queue (/proc/sys/fs/inotify/max_queued_events) takes one IN_Q_OVERFLOW, then nothing, as Linux's
  if (v->queued >= 16384) {
    if (l && l->mask == IN_Q_OVERFLOW) return;
    wd = -1; mask = IN_Q_OVERFLOW; cookie = 0; name = NULL;
  }  // (the same as the last one not read yet: one, as Linux merges them)
  if (l && l->wd == wd && l->mask == mask && l->cookie == cookie && !strcmp(l->name, name ? name : "")) return;
  ino_ev_t *e = calloc(1, sizeof *e);
  e->wd = wd; e->mask = mask; e->cookie = cookie;
  if (name) strlcpy(e->name, name, sizeof e->name);
  if (v->tail) v->tail->next = e; else v->head = e;
  v->tail = e;
  if (!v->queued++) { char b = 1; if (write(v->wfd, &b, 1)) {} }
  // an IN_ONESHOT watch: spent with its first event (nothing more), gone at the end of the batch (oneshot_sweep)
  if (mask != IN_IGNORED && mask != IN_Q_OVERFLOW)
    for (int i = 0; i < v->nw; i++) if (v->w[i].wd == wd && (v->w[i].mask & IN_ONESHOT)) v->w[i].mask = IN_ONESHOT;
}

// the names a watched directory had when last looked at: FSEvents flags accumulate over an item's
// recent history, so whether it is new or gone comes from this set, not from the flags
static int known_find(vino_t *v, int i, const char *name) {
  for (int k = 0; k < v->w[i].nknown; k++) if (!strcmp(v->w[i].known[k], name)) return k;
  return -1;
}
static void known_add(vino_t *v, int i, const char *name) {
  if (known_find(v, i, name) >= 0) return;
  if (v->w[i].nknown == v->w[i].capknown) { v->w[i].capknown = v->w[i].capknown ? v->w[i].capknown * 2 : 64; v->w[i].known = realloc(v->w[i].known, v->w[i].capknown * sizeof(char *)); }
  v->w[i].known[v->w[i].nknown++] = strdup(name);
}
static void known_del(vino_t *v, int i, int k) { free(v->w[i].known[k]); v->w[i].known[k] = v->w[i].known[--v->w[i].nknown]; }
void known_free(vino_t *v, int i) { for (int k = 0; k < v->w[i].nknown; k++) free(v->w[i].known[k]); free(v->w[i].known); v->w[i].known = NULL; v->w[i].nknown = v->w[i].capknown = 0; }
static void known_scan(vino_t *v, int i) {
  DIR *d = opendir(v->w[i].path);
  struct dirent *e;
  while (d && (e = readdir(d))) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) known_add(v, i, e->d_name);
  if (d) closedir(d);
}

// ---- store watches (v->lock held)
void ino_unwatch(vino_t *v, int i) {  // (a watch by inode: no longer counted on its tree)
  if (v->w[i].ino) ov_ev_watch((int)(v->w[i].ino >> 40), -1);
}
static void ino_forget(vino_t *v, int i) {  // the watch gone, as when its inode is (IN_IGNORED)
  ino_push(v, v->w[i].wd, IN_IGNORED, 0, NULL);
  ino_unwatch(v, i);
  known_free(v, i);
  v->w[i] = v->w[--v->nw];
}
static void oneshot_sweep(vino_t *v) {  // (the stream and timer left as they are: rebuilt with the next change)
  for (int i = 0; i < v->nw; i++) if (v->w[i].mask == IN_ONESHOT) ino_forget(v, i--);
}
// what happened to inode ino itself (no name): to its watch, and to those on the directory it is named in
static void ino_self(vino_t *v, uint64_t ino, uint32_t mask, uint32_t mode) {
  int dirs = 0;
  for (int i = 0; i < v->nw; i++) if (v->w[i].ino && v->w[i].ino >> 40 == ino >> 40 && v->w[i].ino != ino) dirs = 1;
  uint64_t dir = 0;
  char name[256];
  if (dirs && ((int)(ino >> 40) >= OV_TMP_T || ov_ns_name(ino, &dir, name, sizeof name, &mode))) dir = 0;
  uint32_t isdir = S_ISDIR(mode) ? IN_ISDIR : 0;
  for (uint32_t bit = 1; bit < IN_ISDIR; bit <<= 1) {
    if (!(mask & bit)) continue;
    for (int i = 0; dir && i < v->nw; i++)  // (the directory's first, as Linux's fsnotify_parent)
      if (v->w[i].ino == dir && (v->w[i].mask & bit)) ino_push(v, v->w[i].wd, bit | isdir, 0, name);
    for (int i = 0; i < v->nw; i++)
      if (v->w[i].ino == ino && (v->w[i].mask & bit)) ino_push(v, v->w[i].wd, bit | isdir, 0, NULL);
  }
}
static void ino_store_event(vino_t *v, const struct ov_event *e) {
  uint32_t isdir = S_ISDIR(e->mode) ? IN_ISDIR : 0;
  if (e->mask == IN_ATTRIB || e->mask == IN_MODIFY || e->mask == IN_CLOSE_WRITE || e->mask == IN_OPEN || e->mask == IN_ACCESS ||
      e->mask == IN_CLOSE_NOWRITE) {
    if (!e->dir) { ino_self(v, e->ino, e->mask, e->mode); return; }
    for (int i = 0; i < v->nw; i++)  // (the name it had when written: the directory's first, then its own; one unlinked
                                     // since, last, not to a watch with IN_EXCL_UNLINK)
      if (v->w[i].ino == e->dir && (v->w[i].mask & e->mask) && !(e->last && (v->w[i].mask & IN_EXCL_UNLINK))) ino_push(v, v->w[i].wd, e->mask | isdir, 0, e->name);
    for (int i = 0; i < v->nw; i++)
      if (v->w[i].ino == e->ino && (v->w[i].mask & e->mask)) ino_push(v, v->w[i].wd, e->mask | isdir, 0, NULL);
    return;
  }
  if (e->mask == IN_DELETE_SELF) {  // (a file a rename replaced, its name taken by another, or an unlinked one's last
    // close, its cookie 1: its own watches only)
    for (int i = 0; i < v->nw; i++)
      if (v->w[i].ino == e->ino) {
        if (!isdir && !e->cookie && (v->w[i].mask & IN_ATTRIB)) ino_push(v, v->w[i].wd, IN_ATTRIB, 0, NULL);
        if (!e->last) continue;
        if (v->w[i].mask & IN_DELETE_SELF) ino_push(v, v->w[i].wd, IN_DELETE_SELF, 0, NULL);
        ino_forget(v, i--);
      }
    return;
  }
  if (e->mask == IN_DELETE && e->ino) {  // its own watch first: the link count, then gone with its last name
    for (int i = 0; i < v->nw; i++) {
      if (v->w[i].ino != e->ino) continue;
      if (!isdir && (v->w[i].mask & IN_ATTRIB)) ino_push(v, v->w[i].wd, IN_ATTRIB, 0, NULL);
      if (e->last) {
        if (v->w[i].mask & IN_DELETE_SELF) ino_push(v, v->w[i].wd, IN_DELETE_SELF, 0, NULL);
        ino_forget(v, i--);
      }
    }
  }
  if (e->dir && e->name[0])
    for (int i = 0; i < v->nw; i++) {
      if (v->w[i].ino != e->dir) continue;
      if (v->w[i].fse) {  // (the names FSEvents' changes are told against)
        int k = known_find(v, i, e->name);
        if (e->mask == IN_CREATE || e->mask == IN_MOVED_TO) known_add(v, i, e->name);
        else if (k >= 0 && (e->mask == IN_DELETE || e->mask == IN_MOVED_FROM)) known_del(v, i, k);
      }
      if (v->w[i].mask & e->mask) ino_push(v, v->w[i].wd, e->mask | isdir, e->cookie, e->name);
    }
  if (e->mask == IN_MOVED_TO && e->ino)
    for (int i = 0; i < v->nw; i++)
      if (v->w[i].ino == e->ino && (v->w[i].mask & IN_MOVE_SELF)) ino_push(v, v->w[i].wd, IN_MOVE_SELF, 0, NULL);
}
static void ino_take(vino_t *v) {  // the rings' events since, against the watches as they are (v->lock held)
  for (int t = 0; t < 128; t++) {
    if (!v->posset[t]) continue;
    struct ov_event e;
    int r;
    while ((r = ov_ev_get(t, &v->pos[t], &e))) {
      if (r < 0) { ino_push(v, -1, IN_Q_OVERFLOW, 0, NULL); continue; }
      ino_store_event(v, &e);
    }
  }
  oneshot_sweep(v);  // (one told is gone before the watches change)
}
static void ino_tick(void *info) {
  vino_t *v = info;
  pthread_mutex_lock(&v->lock);
  ino_take(v);
  pthread_mutex_unlock(&v->lock);
}
// at a call's end, no lock held: calls that filled a good part of a ring within a tick have it read now, so that
// nothing is lost and a queue takes its 16,384 events, then its IN_Q_OVERFLOW last, as Linux's
void ino_drain(void) {
  if (!__atomic_load_n(&ov_ev_filled, __ATOMIC_ACQUIRE) || !__atomic_exchange_n(&ov_ev_filled, 0, __ATOMIC_ACQ_REL)) return;
  for (int i = 0; i < MAXINO; i++) if (vinos[i].used && vinos[i].timer) ino_tick(&vinos[i]);
}

static void ino_callback(ConstFSEventStreamRef ref, void *info, size_t n, void *paths, const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
  (void)ref; (void)ids;
  vino_t *v = info;
  char **ps = paths;
  pthread_mutex_lock(&v->lock);
  for (size_t k = 0; k < n; k++) {
    const char *path = ps[k];
    FSEventStreamEventFlags f = flags[k];
    uint32_t isdir = (f & kFSEventStreamEventFlagItemIsDir) ? IN_ISDIR : 0;
    struct stat st;
    int exists = !lstat(path, &st);
    for (int i = 0; i < v->nw; i++) {
      if (v->w[i].ino && (!v->w[i].fse || (f & kFSEventStreamEventFlagOwnEvent))) continue;  // (a store's: by its events)
      const char *wp = v->w[i].path;
      size_t l = strlen(wp);
      uint32_t want = v->w[i].mask, m = 0;
      if (!strcmp(path, wp)) {  // the watched path itself
        if ((f & kFSEventStreamEventFlagItemRemoved) && !exists) m |= IN_DELETE_SELF;
        else if (f & kFSEventStreamEventFlagItemRenamed) m |= exists ? 0 : IN_MOVE_SELF;
        else if (!isdir && (f & (kFSEventStreamEventFlagItemModified))) m |= IN_MODIFY | IN_CLOSE_WRITE;
        if (f & (kFSEventStreamEventFlagItemInodeMetaMod | kFSEventStreamEventFlagItemChangeOwner | kFSEventStreamEventFlagItemXattrMod)) m |= IN_ATTRIB;
        m &= want | IN_DELETE_SELF | IN_MOVE_SELF;
        if (v->w[i].fse) {  // (by its inode too: gone only when deleted, a rename's the path's alone)
          m &= want;
          if (m) ino_push(v, v->w[i].wd, m | isdir, 0, NULL);
          if ((f & kFSEventStreamEventFlagItemRemoved) && !exists) ino_forget(v, i--);
          continue;
        }
        if (m) ino_push(v, v->w[i].wd, m | isdir, 0, NULL);
        if (m & (IN_DELETE_SELF | IN_MOVE_SELF)) ino_push(v, v->w[i].wd, IN_IGNORED, 0, NULL);
        continue;
      }
      if (strncmp(path, wp, l) || path[l] != '/' || strchr(path + l + 1, '/')) continue;  // only direct entries
      const char *name = path + l + 1;
      int k = known_find(v, i, name);
      if (exists && S_ISDIR(st.st_mode)) isdir = IN_ISDIR;
      uint32_t first = 0;  // a new or gone entry comes before what happened to it
      if (exists && k < 0) { first = (f & kFSEventStreamEventFlagItemRenamed) && !(f & kFSEventStreamEventFlagItemCreated) ? IN_MOVED_TO : IN_CREATE; known_add(v, i, name); }
      else if (!exists && k >= 0) { first = (f & kFSEventStreamEventFlagItemRemoved) || !(f & kFSEventStreamEventFlagItemRenamed) ? IN_DELETE : IN_MOVED_FROM; known_del(v, i, k); }
      if (exists && !isdir && (f & kFSEventStreamEventFlagItemModified) && !(first & IN_CREATE && st.st_size == 0)) m |= IN_MODIFY | IN_CLOSE_WRITE;
      if (exists && (f & (kFSEventStreamEventFlagItemInodeMetaMod | kFSEventStreamEventFlagItemChangeOwner | kFSEventStreamEventFlagItemXattrMod)) && !first) m |= IN_ATTRIB;
      if (first & want) ino_push(v, v->w[i].wd, first | isdir, 0, name);
      for (uint32_t bit = 1; bit < IN_ISDIR; bit <<= 1)
        if ((m & want & bit)) ino_push(v, v->w[i].wd, bit | isdir, 0, name);
    }
  }
  oneshot_sweep(v);
  pthread_mutex_unlock(&v->lock);
}

// the stream follows the watch list: rebuilt when it changed (v->lock held)
static void ino_restart(vino_t *v) {
  if (v->stream) { FSEventStreamStop(v->stream); FSEventStreamInvalidate(v->stream); FSEventStreamRelease(v->stream); v->stream = NULL; }
  if (!ino_queue) ino_queue = dispatch_queue_create("dockless.inotify", NULL);
  int stores = 0, paths = 0;
  for (int i = 0; i < v->nw; i++) { if (v->w[i].ino) stores = 1; if (!v->w[i].ino || v->w[i].fse) paths = 1; }
  if (stores && !v->timer) {  // (the stores' events read every 20 ms, FSEvents' latency)
    v->timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, ino_queue);
    dispatch_set_context(v->timer, v);
    dispatch_source_set_event_handler_f(v->timer, ino_tick);
    dispatch_source_set_timer(v->timer, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC), 20 * NSEC_PER_MSEC, 5 * NSEC_PER_MSEC);
    dispatch_resume(v->timer);
  } else if (!stores && v->timer) {
    dispatch_source_cancel(v->timer);
    dispatch_release(v->timer);
    v->timer = NULL;
    memset(v->posset, 0, sizeof v->posset);
  }
  if (!paths) return;
  CFMutableArrayRef arr = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
  for (int i = 0; i < v->nw; i++) {
    if (v->w[i].ino && !v->w[i].fse) continue;
    char dir[1024];
    struct stat st;
    strlcpy(dir, v->w[i].path, sizeof dir);
    if (!stat(dir, &st) && !S_ISDIR(st.st_mode)) { char *s0 = strrchr(dir, '/'); if (s0 && s0 != dir) *s0 = 0; }  // a file: its directory
    CFStringRef cs = CFStringCreateWithCString(NULL, dir, kCFStringEncodingUTF8);
    CFArrayAppendValue(arr, cs);
    CFRelease(cs);
  }
  FSEventStreamContext ctx = {0, v, NULL, NULL, NULL};
  v->stream = FSEventStreamCreate(NULL, ino_callback, &ctx, arr, kFSEventStreamEventIdSinceNow, 0.02,
                                  kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagMarkSelf);
  CFRelease(arr);
  if (!v->stream) return;
  FSEventStreamSetDispatchQueue(v->stream, ino_queue);
  FSEventStreamStart(v->stream);
}

int64_t ino_init(proc_t *p, int flags) {
  int i, pp[2];
  for (i = 0; i < MAXINO && vinos[i].used; i++) {}
  if (i == MAXINO || pipe(pp)) return -24;
  fcntl(pp[0], F_SETFL, O_NONBLOCK); fcntl(pp[1], F_SETFL, O_NONBLOCK);
  vino_t *v = &vinos[i];
  memset(v, 0, sizeof *v);
  pthread_mutex_init(&v->lock, NULL);
  v->used = 1; v->rfd = pp[0]; v->wfd = pp[1]; v->fl = flags & 04000; v->next_wd = 1;
  pthread_mutex_lock(&proc_lock);
  int g = fd_install(p, pp[0], 0, (flags & 02000000) != 0);
  if (g >= 0) hrefs[pp[0]] = 1;
  pthread_mutex_unlock(&proc_lock);
  if (g < 0) {  // (EMFILE: nothing kept)
    close(pp[0]); close(pp[1]);
    pthread_mutex_destroy(&v->lock);
    v->used = 0;
  }
  return g;
}

int64_t ino_add(proc_t *p, int fd, const char *guest, uint32_t mask) {
  pthread_mutex_lock(&proc_lock);
  int n = vino_of(fd_host(p, fd));
  pthread_mutex_unlock(&proc_lock);
  if (n < 0) return -EINVAL;
  char host[4096], real[PATH_MAX], rooted[4096];
  int r;
  if (sys_rooted()) {
    if ((r = sys_chroot_path(-100, guest, !(mask & IN_DONT_FOLLOW), 0, rooted))) return r;
    guest = rooted;
  }
  if (sys_ns_on()) {  // in a name store: by its inode (one of the image's copied up)
    struct stat ns;
    uint64_t ino;
    if ((r = perm_watch(guest, mask))) return r;
    if ((r = ov_ns_entry(-100, guest, !(mask & IN_DONT_FOLLOW), &ino, &ns)) < 0) return r;
    if (r == 0) {
      if ((mask & IN_ONLYDIR) && !S_ISDIR(ns.st_mode)) return -20;
      vino_t *v = &vinos[n];
      pthread_mutex_lock(&v->lock);
      ino_take(v);  // (what happened before is the watches' as they were)
      int wd = -1, t = (int)(ino >> 40);
      for (int i = 0; i < v->nw; i++) if (v->w[i].ino == ino) { wd = v->w[i].wd; v->w[i].mask = (mask & IN_MASK_ADD) ? v->w[i].mask | mask : mask; }
      if (wd < 0) {
        if (v->nw == MAXWATCH) { pthread_mutex_unlock(&v->lock); return -28; }
        wd = v->next_wd++;
        memset(&v->w[v->nw], 0, sizeof v->w[v->nw]);
        v->w[v->nw].wd = wd; v->w[v->nw].mask = mask; v->w[v->nw].ino = ino;
        v->nw++;
        ov_ev_watch(t, 1);
        if (t < 64 && !v->posset[t]) { v->pos[t] = ov_ev_head(t); v->posset[t] = 1; }
        if (!v->timer) ino_restart(v);
      }
      pthread_mutex_unlock(&v->lock);
      return wd;
    }
  }
  r = sys_resolve(guest, host, !(mask & IN_DONT_FOLLOW));
  if (r) return r;
  if ((r = perm_watch(guest, mask))) return r;  // (the guest's read, as Linux's inode_permission asks)
  struct stat st;
  if ((mask & IN_DONT_FOLLOW) ? lstat(host, &st) : stat(host, &st)) return -2;
  if ((mask & IN_ONLYDIR) && !S_ISDIR(st.st_mode)) return -20;
  int tm = hostev_slot(host, -1);
  if (tm >= 0) {  // a tmpfs or bind mount's: by the host inode, tagged with the mount's ring
    int t = OV_TMP_T + tm;
    uint64_t ino = ((uint64_t)t << 40) | ((uint64_t)st.st_ino & ((1ull << 40) - 1));
    vino_t *v = &vinos[n];
    pthread_mutex_lock(&v->lock);
    ino_take(v);
    int wd = -1;
    for (int i = 0; i < v->nw; i++) if (v->w[i].ino == ino) { wd = v->w[i].wd; v->w[i].mask = (mask & IN_MASK_ADD) ? v->w[i].mask | mask : mask; }
    if (wd < 0) {
      if (v->nw == MAXWATCH) { pthread_mutex_unlock(&v->lock); return -28; }
      wd = v->next_wd++;
      memset(&v->w[v->nw], 0, sizeof v->w[v->nw]);
      v->w[v->nw].wd = wd; v->w[v->nw].mask = mask; v->w[v->nw].ino = ino;
      if ((v->w[v->nw].fse = hostev_bind(tm))) {  // (and by its path, for the Mac's changes)
        if (!realpath(host, real)) strlcpy(real, host, sizeof real);
        strlcpy(v->w[v->nw].path, real, sizeof v->w[v->nw].path);
        if (S_ISDIR(st.st_mode)) known_scan(v, v->nw);
      }
      v->nw++;
      ov_ev_watch(t, 1);
      if (!v->posset[t]) { v->pos[t] = ov_ev_head(t); v->posset[t] = 1; }
      if (!v->timer || hostev_bind(tm)) ino_restart(v);
    }
    pthread_mutex_unlock(&v->lock);
    return wd;
  }
  if (!realpath(host, real)) strlcpy(real, host, sizeof real);  // FSEvents reports resolved paths
  vino_t *v = &vinos[n];
  pthread_mutex_lock(&v->lock);
  int wd = -1;
  for (int i = 0; i < v->nw; i++) if (!strcmp(v->w[i].path, real)) { wd = v->w[i].wd; v->w[i].mask = (mask & IN_MASK_ADD) ? v->w[i].mask | mask : mask; }
  if (wd < 0) {
    if (v->nw == MAXWATCH) { pthread_mutex_unlock(&v->lock); return -28; }
    wd = v->next_wd++;
    v->w[v->nw].wd = wd; v->w[v->nw].mask = mask; strlcpy(v->w[v->nw].path, real, sizeof v->w[v->nw].path);
    v->w[v->nw].known = NULL; v->w[v->nw].nknown = v->w[v->nw].capknown = 0;
    if (S_ISDIR(st.st_mode)) known_scan(v, v->nw);
    v->nw++;
    ino_restart(v);
  }
  pthread_mutex_unlock(&v->lock);
  return wd;
}

int64_t ino_rm(proc_t *p, int fd, int wd) {
  pthread_mutex_lock(&proc_lock);
  int n = vino_of(fd_host(p, fd));
  pthread_mutex_unlock(&proc_lock);
  if (n < 0) return -EINVAL;
  vino_t *v = &vinos[n];
  pthread_mutex_lock(&v->lock);
  ino_take(v);
  int k;
  for (k = 0; k < v->nw && v->w[k].wd != wd; k++) {}
  if (k == v->nw) { pthread_mutex_unlock(&v->lock); return -EINVAL; }
  ino_unwatch(v, k);
  known_free(v, k);
  v->w[k] = v->w[--v->nw];
  ino_push(v, wd, IN_IGNORED, 0, NULL);
  ino_restart(v);
  pthread_mutex_unlock(&v->lock);
  return 0;
}

// read: records as Linux lays them out ({wd, mask, cookie, len, name padded to 16})
int64_t ino_read(vtask_t *t, int n, uint64_t buf, uint64_t size) {
  vino_t *v = &vinos[n];
  for (;;) {
    if (v->timer) ino_tick(v);  // (what the stores' rings have now, not at the next tick: a change made just before is read)
    pthread_mutex_lock(&v->lock);
    size_t off = 0;
    while (v->head) {
      ino_ev_t *e = v->head;
      size_t nl = e->name[0] ? ((strlen(e->name) + 1 + 15) & ~15ul) : 0;
      if (off + 16 + nl > size) break;
      uint8_t rec[16 + 272] = {0};
      *(int32_t *)rec = e->wd; *(uint32_t *)(rec + 4) = e->mask; *(uint32_t *)(rec + 8) = e->cookie; *(uint32_t *)(rec + 12) = (uint32_t)nl;
      if (nl) memcpy(rec + 16, e->name, strlen(e->name));
      if (user_write(t->mm, buf + off, rec, 16 + nl)) {
        pthread_mutex_unlock(&v->lock);
        return off ? (int64_t)off : -EFAULT;
      }
      off += 16 + nl;
      v->head = e->next; if (!v->head) v->tail = NULL;
      free(e);
      v->queued--;
    }
    if (!v->head) { char d[64]; while (read(v->rfd, d, sizeof d) > 0) {} }
    int empty_and_small = !off && v->head;
    pthread_mutex_unlock(&v->lock);
    if (off) return off;
    if (empty_and_small) return -EINVAL;  // the next record does not fit
    if (__atomic_load_n(&v->fl, __ATOMIC_RELAXED) & 04000) return -11;
    struct pollfd pf = {v->rfd, POLLIN, 0};
    park(t);
    int pr = poll(&pf, 1, -1);
    unpark(t);
    if (pr < 0 && errno == EINTR) return -4;
  }
}

// ---- dnotify (fcntl's F_NOTIFY): a directory's changes as a signal to the process that asked, sent within the
// call that made them, as Linux's comes before that call returns. Only where the engine sees each change as it
// is made: a name store's (its events, sys/overlay.c) and a tmpfs or bind mount's (sys/tmpfs.c); elsewhere none comes
#define DN_ACCESS 0x1
#define DN_MODIFY 0x2
#define DN_CREATE 0x4
#define DN_DELETE 0x8
#define DN_RENAME 0x10
#define DN_ATTRIB 0x20
#define DN_MULTISHOT 0x80000000u
struct dn { const files_t *files; int pid, fd, h; uint64_t ino; uint32_t mask; };  // (files: the table it was asked through)
static struct dn dns[64];
static int ndn;
// what the changes made in a call owe: each a signal for a process, sent as the call ends (dn_flush), where no
// lock is held (an event can come with proc_lock held: a descriptor's last close)
static struct { int pid, fd, sig; } dn_owed[64];
static int nowed;
static pthread_mutex_t dn_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t dn_from_dir;  // a rename's first half: the directory it left (its second's cookie the same)
static uint32_t dn_from_cookie;

static int dn_tree(uint64_t ino) { return (int)(ino >> 40); }
static void dn_drop(int i) {  // dn_lock held
  ov_ev_watch(dn_tree(dns[i].ino), -1);
  dns[i] = dns[--ndn];
}
static void dn_owe(int i, uint32_t bits) {  // dn_lock held; entry i hit by bits: owed, and gone if it was once only
  if (!(dns[i].mask & bits)) return;
  if (nowed < 64) {
    dn_owed[nowed].pid = dns[i].pid; dn_owed[nowed].fd = dns[i].fd;
    dn_owed[nowed].sig = dns[i].h >= 0 && dns[i].h < HREF_MAX ? hsig[dns[i].h] : 0;
    nowed++;
  }
  if (!(dns[i].mask & DN_MULTISHOT)) dns[i].mask = 0;
}
static void dn_event(uint32_t mask, uint64_t dir, uint64_t ino, uint32_t mode, uint32_t cookie) {
  if (!__atomic_load_n(&ndn, __ATOMIC_ACQUIRE)) return;
  (void)mode;
  uint32_t on_dir = 0, on_self = 0;  // a name's changes the directory's; an inode's its own and its directory's
  switch (mask) {
    case IN_ACCESS: on_self = DN_ACCESS; break;
    case IN_MODIFY: on_self = DN_MODIFY; break;
    case IN_ATTRIB: on_self = DN_ATTRIB; break;
    case IN_CREATE: on_dir = DN_CREATE; break;
    case IN_DELETE: on_dir = DN_DELETE; break;
    case IN_MOVED_FROM: on_dir = DN_DELETE; break;
    case IN_MOVED_TO: on_dir = DN_CREATE; break;
    default: return;
  }
  if (on_self && !dir && ino && (int)(ino >> 40) < OV_TMP_T) {  // (a store's: the directory it is named in)
    char name[256];
    uint32_t m;
    if (ov_ns_name(ino, &dir, name, sizeof name, &m)) dir = 0;
  }
  pthread_mutex_lock(&dn_lock);
  uint64_t renamed = 0;  // (a rename within one directory: DN_RENAME there, as Linux's fsnotify_move)
  if (mask == IN_MOVED_FROM) { dn_from_dir = dir; dn_from_cookie = cookie; }
  else if (mask == IN_MOVED_TO && cookie && cookie == dn_from_cookie && dir == dn_from_dir) renamed = dir;
  for (int i = 0; i < ndn; i++) {
    if (dir && dns[i].ino == dir) dn_owe(i, on_dir | on_self);
    if (renamed && dns[i].ino == renamed) dn_owe(i, DN_RENAME);
    if (on_self && ino && dns[i].ino == ino) dn_owe(i, on_self);
  }
  for (int i = 0; i < ndn; i++) if (!(dns[i].mask & ~DN_MULTISHOT)) dn_drop(i--);  // (once only, and that was it)
  pthread_mutex_unlock(&dn_lock);
}
void dn_flush(void) {
  if (!__atomic_load_n(&nowed, __ATOMIC_ACQUIRE)) return;
  pthread_mutex_lock(&dn_lock);
  int n = nowed;
  __typeof__(dn_owed[0]) owed[64];
  memcpy(owed, dn_owed, sizeof owed[0] * (size_t)n);
  nowed = 0;
  pthread_mutex_unlock(&dn_lock);
  pthread_mutex_lock(&proc_lock);
  for (int k = 0; k < n; k++) {
    proc_t *q = proc_by_pid(owed[k].pid);
    if (!q || q->zombie) continue;
    // F_SETSIG's signal: POLL_MSG, its band and the descriptor (si_band, si_fd); else SIGIO, the kernel's
    struct sinfo si = owed[k].sig ? (struct sinfo){3, POLLIN | POLLRDNORM | 0x400, 0, 0, (uint64_t)owed[k].fd} : (struct sinfo){0x80, 0, 0, 0, 0};
    signal_proc_from(q, owed[k].sig ? owed[k].sig : 29, &si);
  }
  pthread_mutex_unlock(&proc_lock);
}
// F_NOTIFY on guest fd (host fd h) of process p: mask added to what p has there (0: removed)
int64_t dn_notify(proc_t *p, int fd, int h, uint32_t mask) {
  struct stat st;
  if (sys_fd_fstat(h, &st)) return -9;
  if (!S_ISDIR(st.st_mode)) return -20;
  uint64_t ino = 0;
  int tm = hostev_slot(NULL, h);
  if (tm >= 0) ino = ((uint64_t)(OV_TMP_T + tm) << 40) | ((uint64_t)st.st_ino & ((1ull << 40) - 1));
  else if (sys_ns_on()) { uint32_t mode; ino = ov_ns_opened(h, &mode); }
  static int hooked;
  if (!__atomic_exchange_n(&hooked, 1, __ATOMIC_ACQ_REL)) ov_ev_hook = dn_event;
  pthread_mutex_lock(&dn_lock);
  int i;
  for (i = 0; i < ndn && !(dns[i].files == p->files && dns[i].h == h); i++) {}
  if (!(mask & ~DN_MULTISHOT)) {
    if (i < ndn) dn_drop(i);
  } else if (i < ndn) {
    dns[i].mask |= mask;
    dns[i].fd = fd;
  } else if (ino) {  // (nowhere the engine sees changes: taken, and nothing comes)
    if (ndn == 64) { pthread_mutex_unlock(&dn_lock); return -28; }
    dns[ndn++] = (struct dn){p->files, p->pid, fd, h, ino, mask};
    ov_ev_watch(dn_tree(ino), 1);
  }
  pthread_mutex_unlock(&dn_lock);
  return 0;
}
void dn_close(const files_t *f, int h) {  // a descriptor of host fd h closed in table f (NULL: its last anywhere): the notices asked through that table gone, whatever duplicate is left (Linux's dnotify_flush)
  if (!__atomic_load_n(&ndn, __ATOMIC_ACQUIRE)) return;
  pthread_mutex_lock(&dn_lock);
  for (int i = 0; i < ndn; i++) if (dns[i].h == h && (!f || dns[i].files == f)) dn_drop(i--);
  pthread_mutex_unlock(&dn_lock);
}

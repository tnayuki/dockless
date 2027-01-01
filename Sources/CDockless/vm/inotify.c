// inotify on FSEvents: watches by path, events matched against what each watch has seen. In a name store
// (a container's root, a volume) watches by inode, its events from the store's ring, which every process
// that changes the store writes (sys/overlay.c; a write's and a last close's from vm/syscall.c and href_put).
// In a tmpfs or bind mount, by the host inode, its events from the mount's ring (sys/tmpfs.c's hostev_event,
// from vm/syscall.c's calls: opens, reads, writes, closes and every change), a watch counted there so that
// nothing is written while none is. A bind mount's watch also has its path under an FSEvents stream, for what
// the Mac or another process changes: the stream marks this process's own (MarkSelf), heard from the ring.
// The streams outlive the watches' changes (ino_cover): one a mount, on the directory its watches are all under.
#include "vm.h"
#include <sys/mount.h>

static void ino_push(vino_t *v, int wd, uint32_t mask, uint32_t cookie, const char *name);
static int known_find(vino_t *v, int i, const char *name);
static void known_add(vino_t *v, int i, const char *name);
static void known_del(vino_t *v, int i, int k);
static void known_scan(vino_t *v, int i);
static void ino_callback(ConstFSEventStreamRef ref, void *info, size_t n, void *paths, const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]);
static void ino_timer(vino_t *v);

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
static void known_free(vino_t *v, int i) { for (int k = 0; k < v->w[i].nknown; k++) free(v->w[i].known[k]); free(v->w[i].known); v->w[i].known = NULL; v->w[i].nknown = v->w[i].capknown = 0; }
static void known_scan(vino_t *v, int i) {
  DIR *d = opendir(v->w[i].path);
  struct dirent *e;
  while (d && (e = readdir(d))) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) known_add(v, i, e->d_name);
  if (d) closedir(d);
}

// ---- FSEvents streams (v->lock held)
// Watches with a path are heard through a tree: a stream on the directory that all those of one mount (or of the
// container's root) are under. FSEvents is recursive, so a watch added there needs no new stream, and none is stopped
// until the tree's last watch goes. One added outside widens the tree to the directory both are in, at most as
// often as the path is deep: the wider stream is started first, then the event id to change over at is taken, up
// to which the old stream is heard and past which the new one, so that no change is lost between them or told twice.
struct ino_stream {
  struct ino_stream *next;  // the tree's one before
  vino_t *v;
  struct ino_tree *tree;    // NULL: heard no more
  FSEventStreamRef ref;
  uint64_t from, until;     // the events it is heard for, by id: past from, up to until
};
struct ino_tree {
  struct ino_tree *next;
  int key, n;               // whose watches (hostev_slot's, or below), and how many
  char root[1024];
  int behind;               // no stream on root could be started: tried again with the next watch
  struct ino_stream *streams;  // the newest, then those being changed over from
};
#define TREE_ROOT (-1)  // paths in the container's root
#define TREE_ELSE (-2)  // others: a tree for each not under one there is

static dispatch_once_t ino_once;
static void ino_queue_make(void *none) { (void)none; ino_queue = dispatch_queue_create("dockless.inotify", NULL); }

// on ino_queue, where the callbacks run: none is under way, and none comes after
static void stream_free(void *info) {
  struct ino_stream *s = info;
  pthread_mutex_lock(&s->v->lock);
  if (s->tree) {
    struct ino_stream **at = &s->tree->streams;
    while (*at != s) at = &(*at)->next;
    *at = s->next;
  }
  pthread_mutex_unlock(&s->v->lock);
  FSEventStreamStop(s->ref);
  FSEventStreamInvalidate(s->ref);
  FSEventStreamRelease(s->ref);
  free(s);
}
static void stream_drain(void *info) {  // not on ino_queue: waits for the callbacks of all that has happened
  struct ino_stream *s = info;
  FSEventStreamFlushSync(s->ref);
  dispatch_async_f(ino_queue, s, stream_free);
}
static int path_in(const char *path, const char *dir) {
  size_t l = strlen(dir);
  return !strcmp(dir, "/") || (!strncmp(path, dir, l) && (!path[l] || path[l] == '/'));
}
static void tree_listen(vino_t *v, struct ino_tree *t) {  // a stream on t's root, in place of what it has
  struct ino_stream *s = calloc(1, sizeof *s), *old = t->streams;
  CFStringRef dir = CFStringCreateWithCString(NULL, t->root, kCFStringEncodingUTF8);
  CFArrayRef dirs = dir ? CFArrayCreate(NULL, (const void **)&dir, 1, &kCFTypeArrayCallBacks) : NULL;
  FSEventStreamContext ctx = {0, s, NULL, NULL, NULL};
  if (s && dirs)
    s->ref = FSEventStreamCreate(NULL, ino_callback, &ctx, dirs, kFSEventStreamEventIdSinceNow, 0.02,
                                 kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagMarkSelf);
  if (dirs) CFRelease(dirs);
  if (dir) CFRelease(dir);
  t->behind = 1;
  if (!s || !s->ref) { free(s); return; }  // (what it has, if any, is kept)
  s->v = v; s->tree = t; s->until = UINT64_MAX;
  FSEventStreamSetDispatchQueue(s->ref, ino_queue);
  if (!FSEventStreamStart(s->ref)) {
    FSEventStreamInvalidate(s->ref);
    FSEventStreamRelease(s->ref);
    free(s);
    return;
  }
  if (old) {  // (its last events are some 30 ms on their way)
    old->until = s->from = FSEventsGetCurrentEventId();
    dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), old, stream_drain);
  }
  s->next = old;
  t->streams = s;
  t->behind = 0;
}
static void ino_cover(vino_t *v, int i, int key, int isdir) {  // watch i heard by its path, from now on
  char dir[1024];
  strlcpy(dir, v->w[i].path, sizeof dir);
  char *cut = strrchr(dir, '/');
  if (!isdir && cut && cut != dir) *cut = 0;  // a file: its directory
  struct statfs fs;  // (APFS's times are the Mac's clock's, to the ns; another's may be coarse, or a server's)
  v->w[i].added = !statfs(v->w[i].path, &fs) && !strcmp(fs.f_fstypename, "apfs") ? clock_gettime_nsec_np(CLOCK_REALTIME) : 0;
  v->w[i].at = clock_gettime_nsec_np(CLOCK_MONOTONIC);
  v->w[i].since = FSEventsGetCurrentEventId();  // (what a stream there already has yet to tell is not this watch's)
  struct ino_tree *t = v->trees;
  while (t && !(t->key == key && (key != TREE_ELSE || path_in(dir, t->root)))) t = t->next;
  if (!t) {
    if (!(t = calloc(1, sizeof *t))) return;
    t->key = key;
    t->next = v->trees;
    v->trees = t;
    strlcpy(t->root, dir, sizeof t->root);
    t->behind = 1;
  }
  if (!path_in(dir, t->root)) {
    size_t l = 0;  // the directory both are in
    for (size_t k = 0; dir[k] && dir[k] == t->root[k]; k++) if (dir[k] == '/') l = k;
    if (path_in(t->root, dir)) l = strlen(dir);
    t->root[l ? l : 1] = 0;
    t->behind = 1;
  }
  if (t->behind) tree_listen(v, t);
  t->n++;
  v->w[i].tree = t;
}
static void ino_uncover(vino_t *v, int i) {
  struct ino_tree *t = v->w[i].tree, **at = &v->trees;
  v->w[i].tree = NULL;
  if (!t || --t->n) return;
  for (struct ino_stream *s = t->streams, *next; s; s = next) {
    next = s->next;
    s->tree = NULL;
    if (s == t->streams) dispatch_async_f(ino_queue, s, stream_free);  // (an older one is to be freed already)
  }
  while (*at != t) at = &(*at)->next;
  *at = t->next;
  free(t);
}
// whether a file as it is now last changed before watch i was added: FSEvents gives a change its id some 10 ms late,
// so one just before the watch can have an id past since. Asked only of a new watch: the clock may be set later
static int seen_before(const vino_t *v, int i, const struct stat *st) {
  if (!v->w[i].added || clock_gettime_nsec_np(CLOCK_MONOTONIC) - v->w[i].at > NSEC_PER_SEC) return 0;
  return (uint64_t)st->st_ctimespec.tv_sec * NSEC_PER_SEC + (uint64_t)st->st_ctimespec.tv_nsec < v->w[i].added;
}
// FSEvents dropped events under dir: the names there looked at anew, and the reader told to do the same, as Linux's
static void tree_missed(vino_t *v, const struct ino_tree *t, const char *path) {
  char dir[PATH_MAX];
  size_t l = strlcpy(dir, path, sizeof dir);
  while (l > 1 && l < sizeof dir && dir[l - 1] == '/') dir[--l] = 0;
  int any = 0;
  for (int i = 0; i < v->nw; i++) {
    if (v->w[i].tree != t || !path_in(v->w[i].path, dir)) continue;
    any = 1;
    known_free(v, i);
    known_scan(v, i);
  }
  if (any) ino_push(v, -1, IN_Q_OVERFLOW, 0, NULL);
}
// a path's hash, never 0, and its directory's
static uint32_t path_hash(const char *p, uint32_t *dir) {
  uint32_t h = 2166136261u, d = 0;
  for (; *p; p++) {
    if (*p == '/') d = h | 1;
    h = (h ^ (uint8_t)*p) * 16777619u;
  }
  if (dir) *dir = d;
  return h | 1;
}

// ---- the watches (v->lock held)
static void ino_drop(vino_t *v, int i) {  // watch i gone: the last in its place
  if (v->w[i].ino) { ov_ev_watch((int)(v->w[i].ino >> 40), -1); v->ninos--; }
  ino_uncover(v, i);
  known_free(v, i);
  v->w[i] = v->w[--v->nw];
  v->ph[i] = v->ph[v->nw];
}
void ino_close(vino_t *v) {
  pthread_mutex_lock(&v->lock);
  while (v->nw) ino_drop(v, v->nw - 1);
  ino_timer(v);
  for (ino_ev_t *e = v->head; e;) { ino_ev_t *x = e->next; free(e); e = x; }
  v->head = v->tail = NULL; v->queued = 0; v->used = 0;
  close(v->wfd);
  pthread_mutex_unlock(&v->lock);
}

// ---- store watches (v->lock held)
static void ino_forget(vino_t *v, int i) {  // the watch gone, as when its inode is (IN_IGNORED)
  ino_push(v, v->w[i].wd, IN_IGNORED, 0, NULL);
  ino_drop(v, i);
}
static void oneshot_sweep(vino_t *v) {  // (the timer left as it is, till the watches next change)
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
  (void)ref;
  struct ino_stream *s = info;
  vino_t *v = s->v;
  char **ps = paths;
  pthread_mutex_lock(&v->lock);
  for (size_t k = 0; k < n && s->tree; k++) {  // (the tree goes with its last watch)
    if (flags[k] & kFSEventStreamEventFlagMustScanSubDirs) { tree_missed(v, s->tree, ps[k]); continue; }
    if (ids[k] <= s->from || ids[k] > s->until) continue;  // (another stream's of the tree to tell)
    const char *path = ps[k];
    uint32_t dirh, h = path_hash(path, &dirh);
    FSEventStreamEventFlags f = flags[k];
    uint32_t isdir = (f & kFSEventStreamEventFlagItemIsDir) ? IN_ISDIR : 0;
    struct stat st;
    int looked = 0, exists = 0;
    for (int i = 0; i < v->nw; i++) {
      if (v->ph[i] != h && v->ph[i] != dirh) continue;
      if (v->w[i].tree != s->tree || ids[k] <= v->w[i].since) continue;
      if (v->w[i].fse && (f & kFSEventStreamEventFlagOwnEvent)) continue;  // (told by the mount's ring)
      if (!looked) { looked = 1; exists = !lstat(path, &st); }
      const char *wp = v->w[i].path;
      size_t l = strlen(wp);
      uint32_t want = v->w[i].mask, m = 0, skip = exists && seen_before(v, i, &st) ? IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB : 0;
      if (!strcmp(path, wp)) {  // the watched path itself
        if ((f & kFSEventStreamEventFlagItemRemoved) && !exists) m |= IN_DELETE_SELF;
        else if (f & kFSEventStreamEventFlagItemRenamed) m |= exists ? 0 : IN_MOVE_SELF;
        else if (!isdir && (f & (kFSEventStreamEventFlagItemModified))) m |= IN_MODIFY | IN_CLOSE_WRITE;
        if (f & (kFSEventStreamEventFlagItemInodeMetaMod | kFSEventStreamEventFlagItemChangeOwner | kFSEventStreamEventFlagItemXattrMod)) m |= IN_ATTRIB;
        m &= (want | IN_DELETE_SELF | IN_MOVE_SELF) & ~skip;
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
      m &= ~skip;
      if (first & want) ino_push(v, v->w[i].wd, first | isdir, 0, name);
      for (uint32_t bit = 1; bit < IN_ISDIR; bit <<= 1)
        if (m & v->w[i].mask & bit) ino_push(v, v->w[i].wd, bit | isdir, 0, name);  // (an IN_ONESHOT watch's: until its first)
    }
  }
  oneshot_sweep(v);
  pthread_mutex_unlock(&v->lock);
}

// the stores' and mounts' events read every 20 ms, FSEvents' latency, while a watch is by inode (v->lock held)
static void ino_timer(vino_t *v) {
  if (v->ninos && !v->timer) {
    v->timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, ino_queue);
    dispatch_set_context(v->timer, v);
    dispatch_source_set_event_handler_f(v->timer, ino_tick);
    dispatch_source_set_timer(v->timer, dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_MSEC), 20 * NSEC_PER_MSEC, 5 * NSEC_PER_MSEC);
    dispatch_resume(v->timer);
  } else if (!v->ninos && v->timer) {
    dispatch_source_cancel(v->timer);
    dispatch_release(v->timer);
    v->timer = NULL;
    memset(v->posset, 0, sizeof v->posset);
  }
}

int64_t ino_init(proc_t *p, int flags) {
  int i, pp[2];
  if (pipe(pp)) return -24;
  fcntl(pp[0], F_SETFL, O_NONBLOCK); fcntl(pp[1], F_SETFL, O_NONBLOCK);
  dispatch_once_f(&ino_once, NULL, ino_queue_make);
  pthread_mutex_lock(&proc_lock);  // (the slot taken and its descriptor there in one hold)
  for (i = 0; i < MAXINO && vinos[i].used; i++) {}
  int g = i < MAXINO ? fd_install(p, pp[0], 0, (flags & 02000000) != 0) : -24;
  if (g >= 0) {
    vino_t *v = &vinos[i];
    if (!v->made) { pthread_mutex_init(&v->lock, NULL); v->made = 1; }
    v->rfd = pp[0]; v->wfd = pp[1]; v->fl = flags & 04000; v->next_wd = 1;  // (the rest as ino_close left it: empty)
    v->used = 1;
    hrefs[pp[0]] = 1;
  }
  pthread_mutex_unlock(&proc_lock);
  if (g < 0) { close(pp[0]); close(pp[1]); }  // (EMFILE: nothing kept)
  return g;
}

// guest fd's instance, held for a call, as ino_read's is: a close by another thread meanwhile leaves it till the
// call's end (its host fd in *h, for ino_put)
static vino_t *ino_get(proc_t *p, int fd, int *h) {
  pthread_mutex_lock(&proc_lock);
  *h = fd_host(p, fd);
  int n = vino_of(*h);
  if (n >= 0) href_get(*h);
  pthread_mutex_unlock(&proc_lock);
  return n >= 0 ? &vinos[n] : NULL;
}
static void ino_put(int h) {
  pthread_mutex_lock(&proc_lock);
  href_put(h);
  pthread_mutex_unlock(&proc_lock);
}

static int64_t ino_watch(vino_t *v, const char *guest, uint32_t mask) {
  char host[4096], real[PATH_MAX], rooted[4096], place[4096] = "";
  int r;
  if (sys_rooted() || gm_active()) {
    if ((r = sys_chroot_path(-100, guest, !(mask & IN_DONT_FOLLOW), 0, place)) ||
        (r = gm_path(place, rooted, 0))) return r;
    guest = rooted;
  }
  if (sys_ns_on()) {  // in a name store: by its inode (one of the image's copied up)
    struct stat ns;
    uint64_t ino;
    if ((r = perm_watch_mapped(guest, mask, place[0] ? place : NULL))) return r;
    if ((r = ov_ns_entry(-100, guest, !(mask & IN_DONT_FOLLOW), &ino, &ns)) < 0) return r;
    if (r == 0) {
      if ((mask & IN_ONLYDIR) && !S_ISDIR(ns.st_mode)) return -20;
      pthread_mutex_lock(&v->lock);
      ino_take(v);  // (what happened before is the watches' as they were)
      int wd = -1, t = (int)(ino >> 40);
      for (int i = 0; i < v->nw; i++) if (v->w[i].ino == ino) { wd = v->w[i].wd; v->w[i].mask = (mask & IN_MASK_ADD) ? v->w[i].mask | mask : mask; }
      if (wd < 0) {
        if (v->nw == MAXWATCH) { pthread_mutex_unlock(&v->lock); return -28; }
        wd = v->next_wd++;
        memset(&v->w[v->nw], 0, sizeof v->w[v->nw]);
        v->w[v->nw].wd = wd; v->w[v->nw].mask = mask; v->w[v->nw].ino = ino;
        v->ph[v->nw] = 0;
        v->nw++;
        v->ninos++;
        ov_ev_watch(t, 1);
        if (t < 64 && !v->posset[t]) { v->pos[t] = ov_ev_head(t); v->posset[t] = 1; }
        ino_timer(v);
      }
      pthread_mutex_unlock(&v->lock);
      return wd;
    }
  }
  r = sys_resolve(guest, host, !(mask & IN_DONT_FOLLOW));
  if (r) return r;
  if ((r = perm_watch_mapped(guest, mask, place[0] ? place : NULL))) return r;  // (the guest's read, as Linux's inode_permission asks)
  struct stat st;
  if ((mask & IN_DONT_FOLLOW) ? lstat(host, &st) : stat(host, &st)) return -2;
  if ((mask & IN_ONLYDIR) && !S_ISDIR(st.st_mode)) return -20;
  int tm = hostev_slot(host, -1);
  if (tm >= 0) {  // a tmpfs or bind mount's: by the host inode, tagged with the mount's ring
    int t = OV_TMP_T + tm;
    uint64_t ino = ((uint64_t)t << 40) | ((uint64_t)st.st_ino & ((1ull << 40) - 1));
    pthread_mutex_lock(&v->lock);
    ino_take(v);
    int wd = -1;
    for (int i = 0; i < v->nw; i++) if (v->w[i].ino == ino) { wd = v->w[i].wd; v->w[i].mask = (mask & IN_MASK_ADD) ? v->w[i].mask | mask : mask; }
    if (wd < 0) {
      if (v->nw == MAXWATCH) { pthread_mutex_unlock(&v->lock); return -28; }
      wd = v->next_wd++;
      memset(&v->w[v->nw], 0, sizeof v->w[v->nw]);
      v->w[v->nw].wd = wd; v->w[v->nw].mask = mask; v->w[v->nw].ino = ino;
      v->ph[v->nw] = 0;
      if ((v->w[v->nw].fse = hostev_bind(tm))) {  // (and by its path, for the Mac's changes)
        if (!realpath(host, real)) strlcpy(real, host, sizeof real);
        strlcpy(v->w[v->nw].path, real, sizeof v->w[v->nw].path);
        v->ph[v->nw] = path_hash(v->w[v->nw].path, NULL);
        ino_cover(v, v->nw, tm, S_ISDIR(st.st_mode));
        if (S_ISDIR(st.st_mode)) known_scan(v, v->nw);
      }
      v->nw++;
      v->ninos++;
      ov_ev_watch(t, 1);
      if (!v->posset[t]) { v->pos[t] = ov_ev_head(t); v->posset[t] = 1; }
      ino_timer(v);
    }
    pthread_mutex_unlock(&v->lock);
    return wd;
  }
  if (!realpath(host, real)) strlcpy(real, host, sizeof real);  // FSEvents reports resolved paths
  pthread_mutex_lock(&v->lock);
  int wd = -1;
  for (int i = 0; i < v->nw; i++) if (!strcmp(v->w[i].path, real)) { wd = v->w[i].wd; v->w[i].mask = (mask & IN_MASK_ADD) ? v->w[i].mask | mask : mask; }
  if (wd < 0) {
    if (v->nw == MAXWATCH) { pthread_mutex_unlock(&v->lock); return -28; }
    wd = v->next_wd++;
    memset(&v->w[v->nw], 0, sizeof v->w[v->nw]);
    v->w[v->nw].wd = wd; v->w[v->nw].mask = mask; strlcpy(v->w[v->nw].path, real, sizeof v->w[v->nw].path);
    v->ph[v->nw] = path_hash(v->w[v->nw].path, NULL);
    const char *root = sys_root_path();
    ino_cover(v, v->nw, root && root[0] && path_in(real, root) ? TREE_ROOT : TREE_ELSE, S_ISDIR(st.st_mode));
    if (S_ISDIR(st.st_mode)) known_scan(v, v->nw);
    v->nw++;
  }
  pthread_mutex_unlock(&v->lock);
  return wd;
}

int64_t ino_add(proc_t *p, int fd, const char *guest, uint32_t mask) {
  int h;
  vino_t *v = ino_get(p, fd, &h);
  if (!v) return -EINVAL;
  int64_t r = ino_watch(v, guest, mask);
  ino_put(h);
  return r;
}

int64_t ino_rm(proc_t *p, int fd, int wd) {
  int h;
  vino_t *v = ino_get(p, fd, &h);
  if (!v) return -EINVAL;
  pthread_mutex_lock(&v->lock);
  ino_take(v);
  int k;
  for (k = 0; k < v->nw && v->w[k].wd != wd; k++) {}
  int found = k < v->nw;
  if (found) {
    ino_drop(v, k);
    ino_push(v, wd, IN_IGNORED, 0, NULL);
    ino_timer(v);
  }
  pthread_mutex_unlock(&v->lock);
  ino_put(h);
  return found ? 0 : -EINVAL;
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

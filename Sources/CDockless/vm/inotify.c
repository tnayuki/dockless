// inotify on FSEvents: watches by path, events matched against what each watch has seen.
#include "vm.h"

static void ino_push(vino_t *v, int wd, uint32_t mask, uint32_t cookie, const char *name);
static int known_find(vino_t *v, int i, const char *name);
static void known_add(vino_t *v, int i, const char *name);
static void known_del(vino_t *v, int i, int k);
static void known_scan(vino_t *v, int i);
static void ino_callback(ConstFSEventStreamRef ref, void *info, size_t n, void *paths, const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]);
static void ino_restart(vino_t *v);

static void ino_push(vino_t *v, int wd, uint32_t mask, uint32_t cookie, const char *name) {  // v->lock held
  if (v->queued > 16384) return;
  ino_ev_t *e = calloc(1, sizeof *e);
  e->wd = wd; e->mask = mask; e->cookie = cookie;
  if (name) strlcpy(e->name, name, sizeof e->name);
  if (v->tail) v->tail->next = e; else v->head = e;
  v->tail = e;
  if (!v->queued++) { char b = 1; if (write(v->wfd, &b, 1)) {} }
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
      const char *wp = v->w[i].path;
      size_t l = strlen(wp);
      uint32_t want = v->w[i].mask, m = 0;
      if (!strcmp(path, wp)) {  // the watched path itself
        if ((f & kFSEventStreamEventFlagItemRemoved) && !exists) m |= IN_DELETE_SELF;
        else if (f & kFSEventStreamEventFlagItemRenamed) m |= exists ? 0 : IN_MOVE_SELF;
        else if (!isdir && (f & (kFSEventStreamEventFlagItemModified))) m |= IN_MODIFY | IN_CLOSE_WRITE;
        if (f & (kFSEventStreamEventFlagItemInodeMetaMod | kFSEventStreamEventFlagItemChangeOwner | kFSEventStreamEventFlagItemXattrMod)) m |= IN_ATTRIB;
        m &= want | IN_DELETE_SELF | IN_MOVE_SELF;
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
  pthread_mutex_unlock(&v->lock);
}

// the stream follows the watch list: rebuilt when it changed (v->lock held)
static void ino_restart(vino_t *v) {
  if (v->stream) { FSEventStreamStop(v->stream); FSEventStreamInvalidate(v->stream); FSEventStreamRelease(v->stream); v->stream = NULL; }
  if (!v->nw) return;
  CFMutableArrayRef arr = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
  for (int i = 0; i < v->nw; i++) {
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
                                  kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagUseCFTypes * 0);
  CFRelease(arr);
  if (!v->stream) return;
  if (!ino_queue) ino_queue = dispatch_queue_create("dockless.inotify", NULL);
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
  char host[4096], real[PATH_MAX];
  int r = sys_resolve(guest, host, !(mask & IN_DONT_FOLLOW));
  if (r) return r;
  if ((r = perm_watch(guest, mask))) return r;  // (the guest's read, as Linux's inode_permission asks)
  struct stat st;
  if (stat(host, &st)) return -2;
  if ((mask & IN_ONLYDIR) && !S_ISDIR(st.st_mode)) return -20;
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
  int k;
  for (k = 0; k < v->nw && v->w[k].wd != wd; k++) {}
  if (k == v->nw) { pthread_mutex_unlock(&v->lock); return -EINVAL; }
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
    pthread_mutex_lock(&v->lock);
    size_t off = 0;
    while (v->head) {
      ino_ev_t *e = v->head;
      size_t nl = e->name[0] ? ((strlen(e->name) + 1 + 15) & ~15ul) : 0;
      if (off + 16 + nl > size) break;
      uint8_t rec[16 + 272] = {0};
      *(int32_t *)rec = e->wd; *(uint32_t *)(rec + 4) = e->mask; *(uint32_t *)(rec + 8) = e->cookie; *(uint32_t *)(rec + 12) = (uint32_t)nl;
      if (nl) memcpy(rec + 16, e->name, strlen(e->name));
      memcpy((void *)gx(buf + off), rec, 16 + nl);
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

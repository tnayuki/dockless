// Directory change notifications (NtNotifyChangeDirectoryFile: ReadDirectoryChangesW, FindFirstChangeNotification,
// .NET's FileSystemWatcher, IIS's and ASP.NET's configuration). A container's processes all run in this engine, so
// what they change is told here where it is done (nt/file.c); a file's data as the handle that wrote it is closed
// or flushed. In a bind mount, what the Mac's programs change is told by FSEvents, which leaves out this process's
// own.
//
// A directory's first watch on a handle says what is watched (the filter, the subtree, the buffer's size); from
// then on its changes are kept between one request and the next, and when they do not fit, the next is done with
// STATUS_NOTIFY_ENUM_DIR: look for yourself.
#include "nt.h"
#include <CoreServices/CoreServices.h>
#include <dispatch/dispatch.h>

#define ENUM_DIR 0x10cu
#define CLEANUP 0x10bu

typedef struct nt_watch {
  struct nt_watch *next;
  int refs;  // the handles to the directory's file object
  uint64_t id;
  char dir[NT_PATH];  // under C:, "" for C:\ itself
  uint32_t filter, cap, n, last;  // (cap: the first request's buffer; last: where the last entry kept is)
  int gone;  // the directory was removed: its requests end with STATUS_DELETE_PENDING
  int subtree, over;  // over: changes lost, as they did not fit
  uint8_t *buf;
  nt_op *ops;  // the requests pending, the oldest first: a change ends one
  FSEventStreamRef stream;  // a bind mount's, of its host directory
  char host[1024];
  time_t since;
  uint32_t added[256];  // the names (hashed) FSEvents told of as made: its flags say so again at each later change
  int nadded;
} nt_watch;

static nt_watch *watches;

static void tell(nt_watch *w) {
  nt_op *op = w->ops;
  if (!op || (!w->n && !w->over)) return;
  w->ops = op->qnext;
  uint32_t n = w->n, st = 0;
  if (w->over || n > op->len) n = 0, st = ENUM_DIR;
  else if (user_write(op->mm, op->buf, w->buf, n)) n = 0, st = NT_FAULT;
  w->n = w->last = 0, w->over = 0;
  nt_op_done(op, st, n);
}

// a FILE_NOTIFY_INFORMATION kept: {next, action, name's length, name}
static void keep(nt_watch *w, uint32_t action, const char *name) {
  uint16_t u[NT_PATH];
  uint32_t nl = 2 * (uint32_t)nt_utf16(name, u, sizeof u / sizeof *u), at = (w->n + 3) & ~3u;
  for (uint32_t i = 0; i < nl / 2; i++) if (u[i] == '/') u[i] = '\\';
  if (w->over) return;
  if (w->n) {  // (the last one again: once)
    uint32_t h[3];
    memcpy(h, w->buf + w->last, sizeof h);
    if (h[1] == action && h[2] == nl && !memcmp(w->buf + w->last + 12, u, nl)) return;
  }
  if (at + 12 + nl > w->cap) { w->over = 1; w->n = w->last = 0; return; }
  uint32_t h[3] = {0, action, nl}, next = at - w->last;
  if (w->n) memcpy(w->buf + w->last, &next, 4);
  memcpy(w->buf + at, h, sizeof h);
  memcpy(w->buf + at + 12, u, nl);
  w->last = at;
  w->n = at + 12 + nl;
}

// the name w has for rel, NULL when it does not watch it
static const char *watched(const nt_watch *w, const char *rel) {
  size_t n = strlen(w->dir);
  if (n && (strncasecmp(rel, w->dir, n) || rel[n] != '/')) return NULL;
  const char *name = n ? rel + n + 1 : rel;
  return !*name || (!w->subtree && strchr(name, '/')) ? NULL : name;
}

// (nt_lock held) rel (under C:) changed: action, for those who watch for one of filter's kinds
void nt_notify(const char *rel, uint32_t action, uint32_t filter) {
  for (nt_watch *w = watches; w; w = w->next) {
    if (action == NT_ACTION_REMOVED && filter == NT_CHANGE_DIR_NAME && !strcasecmp(w->dir, rel)) {
      w->gone = 1;
      for (nt_op *op; (op = w->ops);) { w->ops = op->qnext; nt_op_done(op, 0xc0000056u, 0); }
      continue;
    }
    const char *name = w->filter & filter ? watched(w, rel) : NULL;
    if (name) { keep(w, action, name); tell(w); }
  }
}

void nt_notify_renamed(const char *from, const char *to, int dir) {
  uint32_t filter = dir ? NT_CHANGE_DIR_NAME : NT_CHANGE_FILE_NAME;
  const char *a = strrchr(from, '/'), *b = strrchr(to, '/');
  size_t na = a ? (size_t)(a - from) : 0, nb = b ? (size_t)(b - to) : 0;
  int moved = na != nb || strncasecmp(from, to, na);  // (to another directory: gone from one, made in the other)
  for (nt_watch *w = watches; w; w = w->next) {
    if (!(w->filter & filter)) continue;
    const char *old = watched(w, from), *new = watched(w, to);
    if (old) keep(w, moved ? NT_ACTION_REMOVED : NT_ACTION_RENAMED_OLD, old);
    if (new) keep(w, moved ? NT_ACTION_ADDED : NT_ACTION_RENAMED_NEW, new);
    if (old || new) tell(w);  // (both in one: a watcher pairs them)
  }
}

// ---- a bind mount's changes by the Mac

static int was_added(nt_watch *w, const char *name, int set) {
  uint32_t h = 2166136261u;
  for (const char *c = name; *c; c++) h = (h ^ (uint8_t)*c) * 16777619u;
  int n = w->nadded < 256 ? w->nadded : 256;
  for (int i = 0; i < n; i++)
    if (w->added[i] == h) { if (!set) w->added[i] = 0; return 1; }
  if (set) w->added[w->nadded++ % 256] = h;
  return 0;
}

static void host_changes(ConstFSEventStreamRef ref, void *info, size_t n, void *paths, const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
  (void)ref, (void)ids;
  nt_lock();
  nt_watch *w = watches;
  while (w && w->id != (uint64_t)(uintptr_t)info) w = w->next;
  size_t hl = w ? strlen(w->host) : 0;
  for (size_t k = 0; w && k < n; k++) {
    const char *p = ((char **)paths)[k];
    uint32_t f = flags[k];
    if (f & (kFSEventStreamEventFlagMustScanSubDirs | kFSEventStreamEventFlagRootChanged)) { w->over = 1; continue; }
    if (strncmp(p, w->host, hl) || p[hl] != '/' || !p[hl + 1]) continue;
    const char *name = p + hl + 1;
    if (!w->subtree && strchr(name, '/')) continue;
    int dir = (f & kFSEventStreamEventFlagItemIsDir) != 0;
    uint32_t named = w->filter & (dir ? NT_CHANGE_DIR_NAME : NT_CHANGE_FILE_NAME);
    struct stat st;
    if (lstat(p, &st)) {
      was_added(w, name, 0);
      if (named) keep(w, NT_ACTION_REMOVED, name);
      continue;
    }
    // (renamed: a new name, or another file under one that was there, as an editor saves)
    int made = (f & kFSEventStreamEventFlagItemRenamed) || ((f & kFSEventStreamEventFlagItemCreated) && st.st_birthtime >= w->since);
    if (made && !was_added(w, name, 1) && named) keep(w, NT_ACTION_ADDED, name);
    uint32_t what = 0;
    if (f & (kFSEventStreamEventFlagItemModified | kFSEventStreamEventFlagItemRenamed)) what |= NT_CHANGE_SIZE | NT_CHANGE_LAST_WRITE;
    if (f & (kFSEventStreamEventFlagItemInodeMetaMod | kFSEventStreamEventFlagItemChangeOwner)) what |= NT_CHANGE_ATTRIBUTES;
    if (!dir && (w->filter & what)) keep(w, NT_ACTION_MODIFIED, name);
  }
  if (w) tell(w);
  nt_unlock();
}

static void watch_host(nt_watch *w) {
  char host[4096], real[PATH_MAX];
  if (nt_fs_mounted(w->dir, host, sizeof host)) return;
  // its resolved path, as FSEvents tells it (asked of the open directory: realpath looks at those above it too, which
  // the sandbox refuses)
  int fd = open(host, O_RDONLY | O_DIRECTORY | O_CLOEXEC), r = fd < 0 ? -1 : fcntl(fd, F_GETPATH, real);
  if (fd >= 0) close(fd);
  if (r || strlcpy(w->host, real, sizeof w->host) >= sizeof w->host) return;
  static dispatch_queue_t queue;
  if (!queue) queue = dispatch_queue_create("dockless.notify", DISPATCH_QUEUE_SERIAL);
  CFStringRef s = CFStringCreateWithFileSystemRepresentation(NULL, w->host);
  CFArrayRef list = s ? CFArrayCreate(NULL, (const void **)&s, 1, &kCFTypeArrayCallBacks) : NULL;
  FSEventStreamContext ctx = {0, (void *)(uintptr_t)w->id, NULL, NULL, NULL};
  if (list)
    w->stream = FSEventStreamCreate(NULL, host_changes, &ctx, list, kFSEventStreamEventIdSinceNow, 0.05,
                                    kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagIgnoreSelf);
  if (w->stream) {
    FSEventStreamSetDispatchQueue(w->stream, queue);
    FSEventStreamStart(w->stream);
  }
  if (list) CFRelease(list);
  if (s) CFRelease(s);
  NT_LOG("  watching %s on the host%s\n", w->host, w->stream ? "" : ": failed");
}

// ---- the requests

static void op_off(nt_op *op) {
  for (nt_op **p = &((nt_watch *)op->data)->ops; *p; p = &(*p)->qnext) if (*p == op) { *p = op->qnext; break; }
}

// (h, event, APC, APC context, IOSB, buffer, length, filter, subtree[, class: 1 FILE_NOTIFY_INFORMATION])
uint32_t nt_notify_watch(nt_handle *o, uint64_t *a, int ex) {
  if (!o->dir) return NT_INVALID;
  if (ex && (uint32_t)a[9] != 1) return 0xc0000003u;  // STATUS_INVALID_INFO_CLASS
  nt_watch *w = o->watch;
  if (!w) {
    static uint64_t next = 1;
    uint32_t len = (uint32_t)a[6];
    if (!(w = calloc(1, sizeof *w))) return NT_NOMEM;
    w->cap = len > 65536 ? 65536 : len;
    if (!(w->buf = malloc(w->cap + 1))) { free(w); return NT_NOMEM; }
    w->refs = 1;
    w->id = next++;
    w->filter = (uint32_t)a[7];
    w->subtree = (a[8] & 0xff) != 0;
    w->since = time(NULL);
    strlcpy(w->dir, o->path, sizeof w->dir);
    w->next = watches;
    watches = w;
    o->watch = w;
    watch_host(w);
    NT_LOG("  [%llx] watching %s%s for %#x\n", (unsigned long long)self->nt->pid, w->dir, w->subtree ? " and below" : "", w->filter);
  }
  if (w->gone) return 0xc0000056u;
  nt_op *op = nt_op_new(o, a);
  if (!op) return NT_NOMEM;
  op->buf = a[5], op->len = a[5] ? (uint32_t)a[6] : 0;
  op->data = w, op->cancel = op_off;
  nt_op_keep(op);
  op->qnext = NULL;
  nt_op **end = &w->ops;
  while (*end) end = &(*end)->qnext;
  *end = op;
  tell(w);  // (what changed since the request before)
  return 0x103;
}

// a wait on the directory's handle: ended by a change
int nt_notify_pending(const nt_handle *o) { return o->watch && ((nt_watch *)o->watch)->ops; }

void nt_notify_retain(nt_handle *o) { if (o->watch) ((nt_watch *)o->watch)->refs++; }

void nt_notify_closed(nt_handle *o) {
  nt_watch *w = o->watch;
  if (!w) return;
  o->watch = NULL;
  for (nt_op *op = w->ops, *next; op; op = next) {
    next = op->qnext;
    if (op->h == o) { op_off(op); nt_op_done(op, CLEANUP, 0); }
  }
  if (--w->refs > 0) return;
  for (nt_watch **p = &watches; *p; p = &(*p)->next) if (*p == w) { *p = w->next; break; }
  if (w->stream) { FSEventStreamStop(w->stream); FSEventStreamInvalidate(w->stream); FSEventStreamRelease(w->stream); }
  free(w->buf);
  free(w);
}

// A process's own root (chroot). Everything else here sees the container's whole tree: a call's paths are
// made paths of that tree as they come in (sys_chroot_path, from sys_prepare_args and the few calls that read
// their own), walked a name at a time as Linux's walk goes, links followed and ".." held at the root, so none
// is left on the way for a later lookup to follow out of it. What a call answers with a path (getcwd, a unix
// socket's address, /proc's links) has the root taken off again. The same walk resolves dynamic guest
// mounts, where the path visible to the caller can differ from the path in the backing filesystem.
#include "sys.h"
#include "guestoverlay.h"

__thread const char *dkl_groot;  // the current process's root, a canonical guest path; "" or NULL the container's own

int sys_rooted(void) { return dkl_groot && dkl_groot[0]; }

static int below(const char *g, const char *dir) {
  size_t n = strlen(dir);
  return !strncmp(g, dir, n) && (!g[n] || g[n] == '/');
}
static void parent(char *cur) {
  char *s = strrchr(cur, '/');
  if (s) s[s == cur] = 0;
}

// Where a relative path starts: 1 when it has no place in the tree (one of /proc's directories, or no directory:
// the call's own lookup from the descriptor says so)
static int start_of(int dirfd, char *cur, size_t n) {
  if (dirfd == -100) {
    if (!dkl_cwd || !sys_host_ours(dkl_cwd)) return 1;
    if (dkl_gcwd && dkl_gcwd[0] == '/') strlcpy(cur, dkl_gcwd, n);
    else sys_host_to_guest(dkl_cwd, cur, n);
    return cur[0] != '/';
  }
  struct stat st;
  char h[4096];
  if (sys_fd_fstat(dirfd, &st) || !S_ISDIR(st.st_mode)) return 1;
  if (!vfd_is(dirfd) && !gm_fd(dirfd, 1) && (fcntl(dirfd, F_GETPATH, h) < 0 || !sys_host_ours(h))) return 1;
  return sys_fd_guest(dirfd, cur, n) || cur[0] != '/';
}

// Walks that got through, remembered with where they led, as sys/perm.c remembers directories found searchable:
// by the root, the start, the path and who walked, until a chmod, a chown, a rename, a removal, a link or a
// symlink starts a new generation (sys_perm_gen). Not one through /proc, nor one with long paths.
#define WC_SIZE 512
#define WC_LEN 240
static struct walked { uint64_t who; uint32_t gen; int how; char key[WC_LEN], out[WC_LEN]; } wcache[WC_SIZE];
static pthread_mutex_t wc_mu = PTHREAD_MUTEX_INITIALIZER;
// the walk's key (its root, start and path, each ended by a NUL): its slot, or -1 (too long)
static int wc_key(const char *from, const char *path, uint64_t who, char key[WC_LEN]) {
  memset(key, 0, WC_LEN);
  size_t a = strlen(dkl_groot) + 1, b = strlen(from) + 1, c = strlen(path) + 1;
  if (a + b + c > WC_LEN) return -1;
  memcpy(key, dkl_groot, a); memcpy(key + a, from, b); memcpy(key + a + b, path, c);
  uint64_t h = who;
  for (size_t i = 0; i < a + b + c; i++) h = (h ^ (uint8_t)key[i]) * 1099511628211ull;
  return (int)((h ^ h >> 32) % WC_SIZE);
}

// A procfs descriptor is a reference to the open file. Only take its named shortcut when both
// the mount and the object are still the ones held, even if a different mount now covers the name.
static int mounted_link(const char *actual, char *out) {
  char link[4096], place[4096], back[4096];
  if (!gm_active() || !strstr(actual, "/fd/") || proc_path(actual, link, 1) || strncmp(link, "/dev/fd/", 8)) return 0;
  int h = atoi(link + 8);
  unsigned id = gm_fd(h, 1);
  // Reopen through an overlay's merged name or the retained ID map, never through an
  // unrelated physical backing path whose permissions and reported owners would differ.
  struct guest_idmap *map = gm_idmap_fd_get(h);
  int mapped = map != NULL;
  guest_idmap_put(map);
  if (!vfd_is(h) && !go_fd(h) && !mapped) return 0;
  if (!id || sys_fd_guest(h, place, sizeof place) || place[0] != '/' || gm_id(place) != (int)id) return mapped ? -116 : 0;
  uint64_t view = gm_proc_view;
  int same = !gm_path(place, back, 0) && sys_same_file(h, back);
  gm_proc_view = view;
  if (same) strcpy(out, place);
  return !same && mapped ? -116 : same;
}

// path, as a call of the rooted process names it from dirfd (a host fd, or -100), in the container's tree: 0 or
// -errno. follow: 1 the last link followed, 0 not (one with a slash after it is), -1 never (a call that makes or
// removes the entry itself). real: searched as access asks, by the real ids.
int sys_chroot_path(int dirfd, const char *path, int follow, int real, char out[4096]) {
  char cur[4096], rest[8192], actual[4096], detached[80] = "";
  const char *top = sys_rooted() ? dkl_groot : "/";
  size_t n = strlen(path);
  if (n >= 4096) return -36;
  if (!n) { out[0] = 0; return 0; }  // (AT_EMPTY_PATH's, or ENOENT: the call's)
  int entry = follow < 0, trail = path[n - 1] == '/', links = 0, r;
  if (entry && strspn(path, "/") == n) { strcpy(out, "/"); return 0; }  // (the root itself, made or removed: refused as the container's is)
  if (path[0] == '/') strlcpy(cur, top, sizeof cur);
  else if (start_of(dirfd, cur, sizeof cur)) {
    if (go_fd(dirfd)) return -20;
    memcpy(out, path, n + 1); return 0;
  } else if (gm_fd(dirfd, 1) && (int)gm_fd(dirfd, 1) != gm_id(cur)) {
    // A lazy detach or overmount must never redirect a relative mutation into the
    // newly visible directory. A namespace clone can retain the same backing directory.
    if (gm_path(cur, actual, 0) || !sys_same_file(dirfd, actual)) return -116;
  }
  if (gm_detached_path(cur)) {
    size_t k = strcspn(cur + 1, "/") + 1;
    if (k >= sizeof detached) return -36;
    memcpy(detached, cur, k); detached[k] = 0;
  }
  char key[WC_LEN];
  uint32_t gen = sys_perm_gen();  // (before the walk: a change during it leaves an old one)
  uint64_t who = perm_who(real);
  int how = follow + 1, through = 0, slot = !sys_rooted() || gm_active() ? -1 : wc_key(cur, path, who, key);
  if (slot >= 0) {
    struct walked *w = &wcache[slot];
    pthread_mutex_lock(&wc_mu);
    int hit = w->who == who && w->gen == gen && w->how == how && w->out[0] && !memcmp(w->key, key, sizeof key);
    if (hit) strcpy(out, w->out);
    pthread_mutex_unlock(&wc_mu);
    if (hit) return 0;
  }
  memcpy(rest, path, n + 1);
  for (char *p = rest;;) {
    while (*p == '/') p++;
    if (!*p) break;
    char *e = strchr(p, '/'), next[4096];
    size_t k = e ? (size_t)(e - p) : strlen(p);
    const char *after = p + k;
    while (*after == '/') after++;
    int last = !*after;
    if (k > 255) return -36;
    if ((r = gm_path(cur, actual, 0)) || (r = perm_search_mapped(actual, real, cur))) return r;  // (a directory, and searchable)
    if (snprintf(next, sizeof next, "%s/%.*s", strcmp(cur, "/") ? cur : "", (int)k, p) >= (int)sizeof next) return -36;
    int dots = k == 1 && p[0] == '.' ? 1 : k == 2 && p[0] == '.' && p[1] == '.' ? 2 : 0;
    if (dots && last && entry) { strcpy(out, next); return 0; }  // (refused by its name: rmdir's EINVAL, unlink's EISDIR)
    p += k;
    if (dots == 2 && strcmp(cur, top) && strcmp(cur, detached)) parent(cur);
    if (dots) continue;
    // (a process's links in /proc are to files, not to names; the last one is the call's to follow)
    if (gm_detached_path(next) && (!*detached || !below(next, detached))) return -2;
    if ((r = gm_path(next, actual, 0))) return r;
    int proc = !strncmp(actual, "/proc/", 6);
    through |= proc;
    if (last && (entry || (!follow && !trail))) { strcpy(cur, next); break; }
    if (last && proc) {
      int found = mounted_link(actual, cur);
      if (found < 0) return found;
      if (!found) strcpy(cur, next);
      break;
    }
    char t[4096];
    int64_t tl = sys_guest_readlink(actual, t, sizeof t - 1);
    if (tl < 0) { strcpy(cur, next); continue; }  // (not there: the next name's search says so, or the call)
    t[tl] = 0;
    if (gm_flags(next) & 0x200000) return -40;  // MOUNT_ATTR_NOSYMFOLLOW
    if (++links > 40) return -40;
    if (last && (r = perm_link_mapped(actual, real, next))) return r;
    if (last && tl && t[tl - 1] == '/') trail = 1;  // (what the link names is to be a directory)
    if (proc && t[0] == '/') { strlcpy(cur, t, sizeof cur); continue; }
    if (t[0] == '/') { strlcpy(cur, top, sizeof cur); detached[0] = 0; }
    char more[8192];
    if (snprintf(more, sizeof more, "%s%s", t, p) >= (int)sizeof more) return -36;
    memcpy(rest, more, strlen(more) + 1);
    p = rest;
  }
  if (trail && strcmp(cur, "/") && strlcat(cur, "/", sizeof cur) >= sizeof cur) return -36;
  strcpy(out, cur);
  if (slot >= 0 && !through && strlen(out) < WC_LEN) {
    struct walked *w = &wcache[slot];
    pthread_mutex_lock(&wc_mu);
    w->who = who; w->gen = gen; w->how = how;
    memcpy(w->key, key, sizeof key);
    strcpy(w->out, out);
    pthread_mutex_unlock(&wc_mu);
  }
  return 0;
}

// a call's path arguments (sys_prepare_args), each in its buffer in args
int sys_root_args(sys_args_t *args, int nr, const uint64_t *x) {
  char out[4096];
  int first = -1, dirfd = -100, follow = 1, real = 0, r;
  switch (nr) {
    case 5: case 8: case 11: case 14: case 43: case 45: first = 0; break;
    case 6: case 9: case 12: case 15: first = 0; follow = 0; break;
    case 33: case 34: case 35: case 38: case 276: first = 1; follow = -1; break;
    case 36: break;  // (a symlink's target: its text)
    case 37: case 264: first = 1; follow = (x[4] & 0x400) != 0; break;
    case 48: first = 1; real = 1; break;
    case 439: first = 1; follow = !(x[3] & 0x100); real = !(x[3] & 0x200); break;
    case 53: first = 1; follow = !sys_nofollow; break;
    case 54: first = 1; follow = !(x[4] & 0x100); break;
    case 56: first = 1; follow = !(x[2] & 0100000) && (x[2] & 0300) != 0300; break;
    case 78: first = 1; follow = 0; break;
    case 79: case 88: first = 1; follow = !(x[3] & 0x100); break;
    case 291: first = 1; follow = !(x[2] & 0x100); break;
    default: return 0;
  }
  if (first == 1) dirfd = (int)x[0];
  if (first >= 0) {
    if ((r = sys_chroot_path(dirfd, args->names[0], follow, real, out))) return r;
    strcpy(args->names[0], out);
  }
  if (nr == 36 || nr == 37 || nr == 38 || nr == 276) {
    if ((r = sys_chroot_path((int)x[nr == 36 ? 1 : 2], args->names[1], -1, 0, out))) return r;
    strcpy(args->names[1], out);
  }
  return 0;
}

// path g of the container's tree as the rooted process names it, in place: 0, or -1 (outside its root, left as it is)
int sys_root_view(char *g) {
  if (!sys_rooted()) return 0;
  if (!below(g, dkl_groot)) return -1;
  size_t n = strlen(dkl_groot);
  if (!g[n]) strcpy(g, "/");
  else memmove(g, g + n, strlen(g + n) + 1);
  return 0;
}

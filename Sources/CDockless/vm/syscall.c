// The system call entry: answer the VM's own calls, translate descriptors and prepare
// checked arguments and pinned buffers for calls passed to sys/ (sys_dispatch).
#include "vm.h"
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>

static int fd_waits(int h, short ev);
static int may_wait(int nr, const uint64_t *a, const sys_args_t *args);

// what is left of a timeout (sec, nsec) once elapsed ns have gone, written back where it was read from
// (ppoll's, pselect6's, as Linux's poll_select_finish writes it): seconds and nanoseconds apart, so a
// timeout as long as a timespec holds is not overflowed; none once it is up (up: the call timed out).
// Written as other results are (user_write); one that cannot be leaves the call's result as it is
static void timeout_left(mm_t *m, uint64_t va, const int64_t ts[2], uint64_t elapsed, int up, int timeval) {
  int64_t left[2] = {0, 0};
  if (!up) {
    int64_t es = (int64_t)(elapsed / 1000000000), en = (int64_t)(elapsed % 1000000000);
    left[0] = ts[0] - es;
    left[1] = ts[1] - en;
    if (left[1] < 0) { left[1] += 1000000000; left[0]--; }
    if (left[0] < 0) left[0] = left[1] = 0;
  }
  if (timeval) left[1] /= 1000;
  (void)user_write(m, va, left, sizeof left);
}
// a read or write on a coredump_filter's host fd h (vm/procfs.c answers each piece): a vector one a piece per
// segment, as Linux does a file with only .read and .write; a read from the fd's offset (or the one given)
// moves it as Linux's would; a write leaves it. proc_lock held.
static int user_map_fd(vtask_t *t, int fd) {
  pthread_mutex_lock(&proc_lock);
  int result = proc_dump_user_map(fd_host(t->proc, fd));
  pthread_mutex_unlock(&proc_lock);
  return result;
}
static int64_t dump_io(mm_t *m, int h, int nr, const uint64_t *a) {
  int vec = nr == 65 || nr == 66 || nr == 69 || nr == 70 || nr == 286 || nr == 287, rd = nr == 63 || nr == 65 || nr == 67 || nr == 69 || nr == 286;
  if ((nr == 69 || nr == 70) && (int64_t)a[3] < 0) return -EINVAL;  // (-1, the fd's offset, is preadv2's and pwritev2's only)
  int at = nr == 67 || nr == 68 || nr == 69 || nr == 70 || ((nr == 286 || nr == 287) && (int64_t)a[3] != -1);
  if (vec && a[2] > 1024) return -EINVAL;
  uint64_t *iov = vec && a[2] ? malloc(a[2] * 16) : NULL;  // the array as it was when the call came (a read may land on it)
  if (vec && a[2] && !iov) return -ENOMEM;
  if (iov && user_read(m, a[1], iov, a[2] * 16)) { free(iov); return -EFAULT; }
  // preadv2's and pwritev2's flags, as Linux 6.8 takes them for this file (a .read and .write one, its vectors
  // gone through one by one): HIPRI alone; any other EOPNOTSUPP, before anything is read or written, after the
  // vectors (EINVAL, EFAULT) and an empty transfer (0, the file not reached), as Linux checks them
  if (nr == 286 || nr == 287) {
    uint64_t total = 0;
    for (uint64_t k = 0; k < a[2]; k++) total += iov[2 * k + 1];
    if (!total) { free(iov); return 0; }
    if (a[5] & ~1ull) { free(iov); return -95; }  // (Linux's EOPNOTSUPP)
  }
  int user_map = proc_dump_user_map(h);
  int64_t off = at ? (int64_t)a[3] : rd || user_map ? lseek(h, 0, SEEK_CUR) : 0, done = 0;
  if (user_map && !rd) {
    if (off != 0) { free(iov); return -EINVAL; }
    char text[4096]; size_t size = 0;
    for (uint64_t k = 0; k < (vec ? a[2] : 1); k++) {
      uint64_t base = vec ? iov[2 * k] : a[1], len = vec ? iov[2 * k + 1] : a[2];
      if (len >= sizeof text - size) { free(iov); return -EINVAL; }
      if (len && user_read(m, base, text + size, len)) { free(iov); return -EFAULT; }
      size += (size_t)len;
    }
    free(iov);
    proc_dump_write(h, text, size, &done);
    if (done > 0 && !at) lseek(h, done, SEEK_SET);
    return done;
  }
  if (off < 0) { free(iov); return -EINVAL; }
  uint64_t nseg = vec ? a[2] : 1;
  for (uint64_t k = 0; k < nseg; k++) {
    uint64_t base = vec ? iov[2 * k] : a[1], len = vec ? iov[2 * k + 1] : a[2];
    if (vec && !len) continue;
    int64_t one;
    if (rd) {
      char tmp[12000];  // includes a text UID/GID map; only returned bytes need writable guest memory
      size_t cap = user_map ? sizeof tmp : 16;
      proc_dump_read(h, (uint64_t)off, tmp, (size_t)(len < cap ? len : cap), &one);
      if (one > 0 && user_write(m, base, tmp, (size_t)one)) one = -EFAULT;
    } else {
      char tmp[66];  // proc_dump_write parses at most these bytes, even for a longer write
      if (user_read(m, base, tmp, len < sizeof tmp ? len : sizeof tmp)) one = -EFAULT;
      else proc_dump_write(h, tmp, (size_t)len, &one);
    }
    if (one < 0) { if (!done) { free(iov); return one; } break; }
    done += one;
    if (rd) { off += one; if ((uint64_t)one < len) break; }
  }
  free(iov);
  if (rd && !at) lseek(h, off, SEEK_SET);
  return done;
}

// a name relative to a directory of /proc's (dirfd): its file written fresh first, through the /proc path it
// is, as Linux's are made at each lookup. Use the very name the permission check and open see.
static void proc_fresh_at(int dirfd, sys_args_t *args, const uint64_t *a, int follow) {
  const char *name = args->path[1];
  dkl_open_place[0] = 0;
  char dir[PATH_MAX], out[4096];
  struct stat ds;
  if (!name[0] || name[0] == '/' || fstat(dirfd, &ds) || !S_ISDIR(ds.st_mode) || fcntl(dirfd, F_GETPATH, dir) < 0) return;  // (not a directory: ENOTDIR, the open's)
  const char *rel = proc_root_rel(dir);
  if (!rel) return;
  gm_proc_view = guest_pid_view_at_path(dir);
  // walked as a lookup walks it, from the directory's /proc path: . and doubled slashes gone; a .. only from
  // what procfs has as a directory (/proc's own names have no links), else the open fails as Linux's would
  // (what is not there ENOENT, a file ENOTDIR: the path given it is one that fails so)
  char cur[4096];
  snprintf(cur, sizeof cur, "/proc%s", rel);
  size_t o = strlen(cur);
  for (const char *r = name; *r;) {
    while (*r == '/') r++;
    size_t k = strcspn(r, "/");
    if (!k) break;
    if (k == 2 && r[0] == '.' && r[1] == '.') {
      struct stat st;
      int got = proc_path(cur, out, 1);
      if (got || stat(out, &st) || !S_ISDIR(st.st_mode)) {  // not a directory of procfs's
        if (got) snprintf(dkl_open_host, sizeof dkl_open_host, "%s/.dockless-none/x", dir);
        else snprintf(dkl_open_host, sizeof dkl_open_host, "%s/x", out);
        return;
      }
      while (o && cur[o - 1] != '/') o--;
      if (o) o--;
      cur[o] = 0;
      if (o < 5 || strncmp(cur, "/proc", 5)) return;  // (out of /proc: not its to answer)
    } else if (!(k == 1 && r[0] == '.')) {
      if (o + 1 + k >= sizeof cur) return;
      cur[o++] = '/';
      memcpy(cur + o, r, k);
      o += k;
      cur[o] = 0;
    }
    r += k;
  }
  // a name ending in /, . or .. asks for a directory: a file there is ENOTDIR, as Linux's
  size_t nl = strlen(name);
  int dir_asked = name[nl - 1] == '/' || (nl >= 2 && !strcmp(name + nl - 2, "/.")) || !strcmp(name, ".") ||
                  (nl >= 3 && !strcmp(name + nl - 3, "/..")) || !strcmp(name, "..");
  struct stat fs;
  if (proc_path(cur, out, follow)) return;
  if (follow && !strncmp(out, "/dev/fd/", 8) && vfd_is(atoi(out + 8))) {
    // A name-store directory has no host descriptor. Reopen through its own mount, checking
    // both the retained object and its current place before using that path.
    int h = atoi(out + 8);
    char place[4096], back[4096];
    if (gm_fd(h, 1) && !sys_fd_guest(h, place, sizeof place) && gm_id(place) == (int)gm_fd(h, 1) &&
        !gm_path(place, back, 0) && sys_same_file(h, back) && !(a[2] & (3 | 01000 | 0100))) {
      strcpy(args->names[0], place);
      if (gm_args(args, 56, a)) args->names[0][0] = 0;
    }
    return;
  }
  if (dir_asked && (stat(out, &fs) || !S_ISDIR(fs.st_mode))) snprintf(dkl_open_host, sizeof dkl_open_host, "%s/x", out);
  else {
    strlcpy(dkl_open_host, out, sizeof dkl_open_host);
    strlcpy(dkl_open_place, dkl_proc_place, sizeof dkl_open_place);
  }
}

// openat2's resolve restrictions (RESOLVE_NO_XDEV 1, NO_MAGICLINKS 2, NO_SYMLINKS 4, BENEATH 8, IN_ROOT 16), kept
// as the path is walked a name at a time in the guest's view from dir (its guest path): ".." and links followed
// here, the path they lead to in out (absolute) for the open. A mount crossed: into or out of /proc, /sys, /dev
static int mnt_class(const char *g) {
  int mount = gm_id(g);
  if (mount) return mount;
  static const char *const m[] = {"/proc", "/sys/fs/cgroup", "/sys", "/dev/shm", "/dev/pts", "/dev"};
  for (int k = 0; k < 6; k++) {
    size_t l = strlen(m[k]);
    if (!strncmp(g, m[k], l) && (!g[l] || g[l] == '/')) return k + 1;
  }
  return 0;
}
static int magic_link(const char *g) {  // /proc/<pid>/{exe,cwd,root}, /proc/<pid>/fd/<n> and its kin: no link's text
  if (strncmp(g, "/proc/", 6)) return 0;
  const char *s = strchr(g + 6, '/');
  if (!s) return 0;
  s++;
  return !strcmp(s, "exe") || !strcmp(s, "cwd") || !strcmp(s, "root") || !strncmp(s, "fd/", 3) || !strncmp(s, "map_files/", 10) ||
         (!strncmp(s, "task/", 5) && strchr(s + 5, '/') && (strstr(s, "/fd/") || strstr(s, "/exe") || strstr(s, "/cwd") || strstr(s, "/root")));
}
static int resolve_walk(const char *dir, const char *path, uint64_t res, int nofollow_last, char *out, size_t n) {
  const char *top = sys_rooted() ? dkl_groot : "/";
  char rest[8192], cur[4096], R[4096], detached[80] = "";
  strlcpy(R, dir, sizeof R);
  if (gm_detached_path(dir) && (path[0] != '/' || (res & 16))) {
    size_t k = strcspn(dir + 1, "/") + 1;
    if (k >= sizeof detached) return -36;
    memcpy(detached, dir, k); detached[k] = 0;
  }
  int beneath = (res & 8) != 0, inroot = (res & 16) != 0, links = 0, cls = mnt_class(dir);
  if (path[0] == '/' && beneath) return -18;  // (EXDEV)
  strlcpy(cur, path[0] == '/' && !inroot ? top : dir, sizeof cur);
  if ((res & 1) && mnt_class(cur) != cls) return -18;
  if (strlcpy(rest, path, sizeof rest) >= sizeof rest) return -36;
  char *p = rest;
  for (;;) {
    while (*p == '/') p++;
    if (!*p) break;
    char *e = strchr(p, '/');
    size_t k = e ? (size_t)(e - p) : strlen(p);
    char name[256];
    if (k >= sizeof name) return -36;
    memcpy(name, p, k); name[k] = 0;
    p += k;
    while (*p == '/') p++;
    char actual[4096];
    int last = !*p, bad = gm_path(cur, actual, 0);
    if (!bad) bad = perm_search_mapped(actual, 0, cur);  // (a directory, and searchable: the open looks at the resolved path alone)
    if (bad) return bad;
    if (!strcmp(name, ".")) continue;
    if (!strcmp(name, "..")) {
      if ((beneath || inroot) && !strcmp(cur, R)) { if (beneath) return -18; continue; }
      if (!strcmp(cur, top) || !strcmp(cur, detached)) continue;
      char *s = strrchr(cur, '/');
      if (s && s != cur) *s = 0; else strlcpy(cur, "/", sizeof cur);
    } else {
      char next[4096];
      if (snprintf(next, sizeof next, "%s%s%s", cur, strcmp(cur, "/") ? "/" : "", name) >= (int)sizeof next) return -36;
      if (gm_detached_path(next) && (!*detached || strncmp(next, detached, strlen(detached)))) return -2;
      if ((bad = gm_path(next, actual, 0))) return bad;
      if (magic_link(actual) && !(last && nofollow_last)) {
        if (res & 2) return -40;   // (ELOOP)
        if (beneath || inroot) return -18;
      } else if (strncmp(actual, "/proc/", 6)) {
        char lt[4096];
        int64_t l = sys_guest_readlink(actual, lt, sizeof lt - 1);
        if (l >= 0 && !(last && nofollow_last)) {
          if ((res & 4) || (gm_flags(next) & 0x200000)) return -40;
          if (++links > 40) return -40;
          if (last && (bad = perm_link_mapped(actual, 0, next))) return bad;
          lt[l] = 0;
          if (lt[0] == '/') {
            if (beneath) return -18;
            strlcpy(cur, inroot ? R : top, sizeof cur);
            if (!inroot) detached[0] = 0;
          }
          char more[8192];
          if (snprintf(more, sizeof more, "%s/%s", lt, p) >= (int)sizeof more) return -36;
          strlcpy(rest, more, sizeof rest);
          p = rest;
          if ((res & 1) && mnt_class(cur) != cls) return -18;
          continue;
        }
      }
      strlcpy(cur, next, sizeof cur);
    }
    if ((res & 1) && mnt_class(cur) != cls) return -18;
  }
  strlcpy(out, cur, n);
  return 0;
}

// where a write of r bytes went: from the descriptor's offset (here), else at pos; an O_APPEND file's at its end,
// a positioned one's too (sys/tmpfs.c appends it, as Linux's)
static uint64_t written_at(int h, int here, uint64_t pos, int64_t r) {
  if (!here && (fcntl(h, F_GETFL) & O_APPEND)) {
    struct stat st;
    if (!fstat(h, &st)) return (uint64_t)(st.st_size - r);
  }
  return here ? (uint64_t)(lseek(h, 0, SEEK_CUR) - r) : pos;
}
// a rename's guest path: from the working directory or the directory descriptor's host fd h (raw: the call's
// own dirfd), its directory's links followed, its last name kept; -1 when it has none (a name store's directory)
static int rename_guest(proc_t *p, int raw, int h, const char *path, char *out) {
  char g[4096], dir[4096], c[4096];
  struct guest_fs *fs = self && self->proc == p ? task_fs(self) : &p->fs;
  if (path[0] == '/' || raw == -100) exe_path(fs->cwd, fs->gcwd, path, g, sizeof g);
  else if (!sys_fd_guest(h, dir, sizeof dir) && dir[0] == '/') {
    snprintf(dir + strlen(dir), sizeof dir - strlen(dir), "/%s", path);
    exe_path(fs->cwd, fs->gcwd, dir, g, sizeof g);
  } else return -1;
  char *slash = strrchr(g, '/');
  if (!slash || !slash[1]) return -1;
  *slash = 0;
  if (sys_guest_canon(g[0] ? g : "/", c, sizeof c)) return -1;
  snprintf(out, 4096, "%s/%s", strcmp(c, "/") ? c : "", slash + 1);
  return 0;
}
// what the seals of the memfd sendfile or copy_file_range writes to refuse: F_SEAL_GROW a transfer whose bytes there
// now would end past its size (splice's from a pipe: looked at once the pipe has some, sys/file.c do_splice)
static int seal_moves(int nr, uint64_t *a, const sys_args_t *args) {
  int in = (int)a[nr == 71 ? 1 : 0], out = (int)a[nr == 71 ? 0 : 2], ln = nr == 71 ? 3 : 4;
  if (memfd_seal_check(out, 1, -1)) return -1;
  int seals = memfd_seals(out);
  struct stat is, os;
  if (seals < 0 || !(seals & MS_GROW) || !a[ln] || fstat(out, &os) || sys_fd_fstat(in, &is)) return 0;
  int64_t at = nr != 71 && a[3] ? args->out : lseek(out, 0, SEEK_CUR);
  if (at < 0) return 0;
  int64_t have = INT64_MAX;  // (/dev/zero's)
  if (S_ISREG(is.st_mode)) have = is.st_size - (a[nr == 71 ? 2 : 1] ? args->in : sys_fd_offset(in));
  else if (nr != 71 || !S_ISCHR(is.st_mode) || is.st_rdev == makedev(3, 2) || (sys_fd_getfl(out) & O_APPEND)) return 0;  // (the call's own EINVAL; nothing to read of /dev/null)
  if (have <= 0) return 0;
  uint64_t room = at < os.st_size ? (uint64_t)(os.st_size - at) : 0;
  if ((a[ln] < (uint64_t)have ? a[ln] : (uint64_t)have) > room) return -1;
  if (a[ln] > room) a[ln] = room;
  return 0;
}
// what a memfd's seals refuse of a call (sys/path.c memfd_seal_check): its writes, truncations and allocations
static int seal_refuses(int nr, uint64_t *a, const uint64_t *saved, uint64_t size, const sys_args_t *args) {
  int h = (int)a[0];
  switch (nr) {
    case 64: case 66: case 68: case 70: case 287: {  // (pwritev2's offset -1: the position, as write's)
      struct stat st;
      int64_t at = nr == 64 || nr == 66 || (nr == 287 && (int64_t)saved[3] == -1) ? lseek(h, 0, SEEK_CUR) : (int64_t)saved[3];
      if ((sys_fd_getfl(h) & O_APPEND) && !fstat(h, &st)) at = st.st_size;  // (a positioned one's too: tmpfs_write)
      return size ? memfd_seal_check(h, 1, at < 0 ? -1 : at + (int64_t)size) : 0;
    }
    case 46: return memfd_seal_check(h, 0, (int64_t)saved[1]);
    case 47:  // fallocate: PUNCH_HOLE and ZERO_RANGE change bytes; without KEEP_SIZE one may grow it
      if ((saved[1] & 0x12) && memfd_seal_check(h, 3, -1)) return -1;
      return saved[1] & 1 ? 0 : memfd_seal_check(h, 2, (int64_t)(saved[2] + saved[3]));
    case 71: case 285: return seal_moves(nr, a, args);
  }
  return 0;
}
// a tmpfs or bind mount change's file (inotify, sys/tmpfs.c's hostev_event): the host path a call names (raw: its dirfd as
// given, h that descriptor's host fd), its last link followed or not; -1 when it has none
static int tev_path(proc_t *p, int raw, int h, const char *path, int follow, char *out) {
  char g[4096], dir[4096];
  struct guest_fs *fs = self && self->proc == p ? task_fs(self) : &p->fs;
  if (!path || !path[0]) return -1;
  if (path[0] == '/' || raw == -100) exe_path(fs->cwd, fs->gcwd, path, g, sizeof g);
  else if (!sys_fd_guest(h, dir, sizeof dir) && dir[0] == '/') {
    snprintf(dir + strlen(dir), sizeof dir - strlen(dir), "/%s", path);
    exe_path(fs->cwd, fs->gcwd, dir, g, sizeof g);
  } else return -1;
  return sys_resolve(g, out, follow) || hostev_slot(out, -1) < 0 ? -1 : 0;
}
static void tev_fd(int h, uint32_t mask) {
  htmp_event(h, mask);
}
// a directory renamed from guest path from to to (exchange: each to the other's): the working directories and the
// roots (chroot) at it or below follow it, as Linux's follow the directory itself
static int guest_under(const char *g, const char *dir) {
  size_t n = strlen(dir);
  return !strncmp(g, dir, n) && (!g[n] || g[n] == '/');
}
// A renamed directory's physical location is independent of the caller's mount namespace.
// Resolve the parents (the source name may already be gone) before taking proc_lock.
static int rename_backing(const char *g, char *out) {
  char parent[4096], host[4096], canon[4096];
  strlcpy(parent, g, sizeof parent);
  char *leaf = strrchr(parent, '/');
  if (!leaf || !leaf[1]) return -EINVAL;
  size_t at = (size_t)(leaf - parent);
  if (!at) strcpy(parent, "/"); else *leaf = 0;
  int r = sys_chdir_path(parent, host, canon);
  if (r) return r;
  return snprintf(out, 4096, "%s%s", !strcmp(host, "/") ? "" : host, g + at) >= 4096 ? -36 : 0;
}
static void replace_prefix(char *path, size_t prefix, const char *to) {
  size_t size = strlen(path);
  if (prefix > size) return;
  size_t len = strlen(to), tail = size - prefix;
  if (len + tail >= 4096) return;
  memmove(path + len, path + prefix, tail + 1);
  memcpy(path, to, len);
}
static size_t common_directory(const char *a, const char *b) {
  size_t dir = 0;
  for (size_t i = 0; a[i] && a[i] == b[i]; i++) if (a[i] == '/') dir = i;
  size_t n = strlen(a);
  if (n && !strncmp(a, b, n) && (!b[n] || b[n] == '/')) return n;
  n = strlen(b);
  if (n && !strncmp(a, b, n) && (!a[n] || a[n] == '/')) return n;
  return dir;
}
// fs->gcwd/root names the place in the task's own mount view; fs->cwd/hroot names the physical
// directory. The physical match prevents renaming one private tmpfs from changing a sibling's
// identically named cwd. When a directory is named through a bind mount, preserve that alias.
static void follow_directory(char *guest, char *host, const char *from, const char *to,
                             const char *hfrom, const char *hto, int exchange, int same_view) {
  if (!guest[0]) return;
  if (host[0] && hfrom[0] && hto[0]) {
    if (!guest_under(host, hfrom)) {
      if (!exchange || !guest_under(host, hto)) return;
      const char *swap = from; from = to; to = swap;
      swap = hfrom; hfrom = hto; hto = swap;
    }
    if (guest_under(guest, from)) replace_prefix(guest, strlen(from), to);
    else {
      size_t common = common_directory(hfrom, hto), old = strlen(host + common), size = strlen(guest);
      if (size >= old && !strcmp(guest + size - old, host + common)) {
        char prefix[4096];
        if (snprintf(prefix, sizeof prefix, "%.*s%s", (int)(size - old), guest, hto + common) < 4096)
          replace_prefix(guest, size - strlen(host + strlen(hfrom)), prefix);
      }
    }
    replace_prefix(host, strlen(hfrom), hto);
  } else if (same_view) {
    if (guest_under(guest, from)) replace_prefix(guest, strlen(from), to);
    else if (exchange && guest_under(guest, to)) replace_prefix(guest, strlen(to), from);
  }
}
static void cwd_follow(const char *from, const char *to, int exchange) {
  struct rename_paths { char from[4096], to[4096]; } *paths = calloc(1, sizeof *paths);
  if (paths) {
    if (rename_backing(from, paths->from) || rename_backing(to, paths->to)) paths->from[0] = paths->to[0] = 0;
  }
  gm_rename(from, to, exchange);
  struct guest_namespace *mnt = self ? self->namespaces.mnt : NULL;
  static uint64_t serial;
  pthread_mutex_lock(&proc_lock);
  uint64_t event = ++serial;
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *q = procs[i];
    if (!q || q->reaped) continue;
    if (!q->tasks && !q->zombie) {  // registered external exec, still launching
      follow_directory(q->fs.root, q->fs.hroot, from, to, paths ? paths->from : "", paths ? paths->to : "", exchange, !mnt);
      follow_directory(q->fs.gcwd, q->fs.cwd, from, to, paths ? paths->from : "", paths ? paths->to : "", exchange, !mnt);
    }
    for (vtask_t *u = q->tasks; u; u = u->next) {
      struct guest_fs *fs = task_fs(u);
      if (fs->rename_serial == event) continue;  // CLONE_FS can share a context across processes
      fs->rename_serial = event;
      const char *hfrom = paths ? paths->from : "", *hto = paths ? paths->to : "";
      follow_directory(fs->root, fs->hroot, from, to, hfrom, hto, exchange, u->namespaces.mnt == mnt);
      follow_directory(fs->gcwd, fs->cwd, from, to, hfrom, hto, exchange, u->namespaces.mnt == mnt);
    }
  }
  pthread_mutex_unlock(&proc_lock);
  free(paths);
}
// MS_MOVE changes the name of the mount in this namespace. The backing path stays the same.
void guest_mount_moved(const char *from, const char *to) {
  struct guest_namespace *mnt = self ? self->namespaces.mnt : NULL;
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC; i++) {
    proc_t *p = procs[i];
    if (!p || p->reaped) continue;
    for (vtask_t *t = p->tasks; t; t = t->next) {
      if (t->namespaces.mnt != mnt) continue;
      struct guest_fs *fs = task_fs(t);
      if (guest_under(fs->gcwd, from)) replace_prefix(fs->gcwd, strlen(from), to);
      if (guest_under(fs->root, from)) replace_prefix(fs->root, strlen(from), to);
    }
  }
  pthread_mutex_unlock(&proc_lock);
}
// whether a live process runs the program at guest path g (last: only its last name compared)
static int exe_named(const char *g, int last) {
  const char *b = strrchr(g, '/');
  b = b ? b + 1 : g;
  int found = 0;
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC && !found; i++) {
    proc_t *q = procs[i];
    if (!q || q->reaped || !q->tasks || !q->exe[0]) continue;
    const char *e = strrchr(q->exe, '/');
    found = last ? !strcmp(e ? e + 1 : q->exe, b) : !strcmp(q->exe, g);
  }
  pthread_mutex_unlock(&proc_lock);
  return found;
}

// the calls an O_PATH descriptor is good for (Linux's fdget_raw): closing and duplicating it, fstat, fstatfs,
// fchdir, fcntl's F_DUPFD, F_GETFD, F_SETFD, F_GETFL and F_DUPFD_CLOEXEC, and as the directory of an *at call;
// every other one's EBADF
static int opath_takes(int nr, const uint64_t *a) {
  switch (nr) {
    case 23: case 24: case 57: case 80: case 44: case 50:
    case 33: case 34: case 35: case 36: case 37: case 38: case 276: case 48: case 439: case 452: case 53: case 54:
    case 56: case 437: case 78: case 79: case 88: case 291: case 264: case 281: case 428: case 429: case 433:
    case 263: case 442: case 463: case 464: case 465: case 466:
      return 1;
    case 25: return a[1] <= 3 || a[1] == 1030;
    default: return 0;
  }
}

static int strict_args(mm_t *m, int nr, const uint64_t *a) {
  switch (nr) {
    case 86: return user_rw(m, a[2], 32, 0) || (a[3] && user_rw(m, a[3], 32, 1)) ? -EFAULT : 0;  // timerfd_settime
    // (timerfd_gettime: the fd first, a timerfd or EINVAL, then the buffer, as Linux's; sys/dispatch.c)
    // setsockopt and getsockopt: the value as far as sys/sockopt.c reads or writes it itself (no option's is
    // longer than 264 bytes: group_source_req), and getsockopt's length
    case 208: return a[4] && (uint32_t)a[4] <= 0x7fffffff && user_rw(m, a[3], (uint32_t)a[4] < 264 ? (uint32_t)a[4] : 264, 0) ? -EFAULT : 0;
    case 209: {
      if (user_rw(m, a[4], 4, 1)) return -EFAULT;
      int32_t l;
      if (user_read(m, a[4], &l, 4)) return -EFAULT;
      return l > 0 && user_rw(m, a[3], (uint64_t)(l < 264 ? l : 264), 1) ? -EFAULT : 0;
    }
    case 29: {  // ioctl on a socket: the interface requests sys/ answers itself (sys/file.c), a struct ifreq of 40 bytes
                // (on what is not a socket they are ENOTTY, the pointer unread)
      struct stat st;
      if (fstat((int)a[0], &st) || !S_ISSOCK(st.st_mode)) return 0;
      switch (a[1]) {
        case 0x8910: case 0x8913: case 0x8915: case 0x8919: case 0x891b: case 0x8921: case 0x8927: case 0x8933: case 0x8942:
          return user_rw(m, a[2], m->x86 == X86_32 ? 32 : 40, 1);
      }
      return 0;
    }
  }
  return 0;
}
// Plan the transfer after fd translation, before dropping the vCPU. The pinned vectors and
// their lengths are the same ones used by the file mapping updates on either side of the call.
int io_plan(mm_t *m, int nr, const uint64_t *a, guest_io_t *io) {
  int rd, vec;
  io->iov = NULL;
  switch (nr) {
    case 59: case 199: {  // pipe2 and socketpair: guarantee room before adopting the descriptors
      int r = guest_io_build(io, m, nr == 59 ? a[0] : a[3], 8, 0, 1, -1, -1);
      return r || io->size == 8 ? r : -EFAULT;
    }
    case 61: {  // getdents64 fills a bounded buffer of whole directory entries
      size_t n = a[2] < 65536 ? a[2] : 65536;
      // as far as the buffer is mapped: do_getdents64_room faults only for an entry that falls past it
      if (m && !mm_range_ok(m, a[1], n)) return -EFAULT;
      int r = guest_io_build(io, m, a[1], n, 0, 1, (int)a[0], -1);
      if (r == -EFAULT && !io->size) { guest_io_done(io, 0); return guest_io_build(io, m, 0, 0, 0, 1, (int)a[0], -1); }
      return r ? r : guest_io_flatten(io);
    }
    case 63: case 67: case 207: rd = 1; vec = 0; break;
    case 64: case 68: case 206: rd = 0; vec = 0; break;
    case 65: case 69: case 286: rd = 1; vec = 1; break;
    case 66: case 70: case 287: rd = 0; vec = 1; break;
    default: return 0;
  }
  int64_t at = nr == 67 || nr == 69 || nr == 286 ? (int64_t)a[3] : -1;
  int r = guest_io_build(io, m, a[1], a[2], vec, rd, (int)a[0], at);
  if (r) return r;
  // Snapshot exactly the bytes being written, even when the source aliases the mapped file.
  if (m && !rd && nr != 206 && __atomic_load_n(&nfile_sobjs, __ATOMIC_RELAXED) && sobj_phase((int)a[0]) >= 0)
    return guest_io_flatten(io);
  return 0;
}

// whether a call through sys/ may wait (a has host fds by now): then it goes without its vCPU
static int fd_waits(int h, short ev) {
  if (h < 0) return 0;
  if (h < HREF_MAX && !hkind[h]) {
    struct stat st;
    int never = fstat(h, &st) || S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || (S_ISCHR(st.st_mode) && !isatty(h));
    if (!never && S_ISFIFO(st.st_mode) && (snd_pcm_fd(h) || gpu_dma_size(h) >= 0 || gpu_sync_fd(h))) never = 1;  // PCM, dma-buf and sync file I/O fails immediately
    hkind[h] = never ? 1 : 2;
  }
  if (h < HREF_MAX && hkind[h] == 1) return 0;
  // (a resized pipe: the Mac can say writable while a write still has to wait)
  if (ev == POLLOUT && __atomic_load_n(&npcaps, __ATOMIC_RELAXED) && pipe_resized(h)) return 1;
  struct pollfd pf = {h, ev, 0};
  return poll(&pf, 1, 0) == 0;
}
// a call a handled signal ends with EINTR whatever SA_RESTART says, as Linux's (ERESTARTNOHAND, and
// ERESTART_RESTARTBLOCK's with a handler): the waits for readiness, for a signal, the sleeps, a futex
// wait with a timeout
// a clock id from the guest: linux_clock_check's answer, and a CPU clock's process or thread there (one of the
// calling process's, for a thread)
static int cpu_clock_check(proc_t *p, int id) {
  int r = linux_clock_check(id);
  if (r || id >= 0) return r;
  int who = ~(id >> 3);
  if (!who) return 0;
  pthread_mutex_lock(&proc_lock);
  who = guest_pid_global_locked(p, who);
  int found = 0;
  if (id & 4) { for (vtask_t *k = p->tasks; k; k = k->next) found |= k->tid == who; }
  else found = proc_by_pid(who) != NULL;
  pthread_mutex_unlock(&proc_lock);
  return found ? 0 : -EINVAL;
}
// CLOCK_PROCESS_CPUTIME_ID, and a CPU clock of a process or a thread by its id (cpu_clock_check's): the guest's own
// threads' time, not the Mac process's, which every process here runs in. -1: another clock
static int64_t cpu_clock_ns(vtask_t *t, int id) {
  if (id >= 0 && id != 2) return -1;
  int who = id < 0 ? ~(id >> 3) : 0;
  uint64_t c[4] = {0};
  pthread_mutex_lock(&proc_lock);
  who = guest_pid_global_locked(t->proc, who);
  if (id < 0 && (id & 4)) {
    for (vtask_t *k = t->proc->tasks; k; k = k->next) if (who ? k->tid == who : k == t) cpu_thread_add(k->mport, &c[0], &c[1]);
  } else {
    proc_t *q = who ? proc_by_pid(who) : t->proc;
    if (q) proc_cpu_locked(q, c);
  }
  pthread_mutex_unlock(&proc_lock);
  return (int64_t)(c[0] + (id < 0 && (id & 3) == 1 ? 0 : c[1]));  // (CPUCLOCK_VIRT: its user time)
}
static int never_restarted(int nr, const uint64_t *a) {
  switch (nr) {
    case 73: case 72: case 22: case 441:  // ppoll, pselect6, epoll_pwait (2)
    case 133: case 137:                   // rt_sigsuspend, rt_sigtimedwait
    case 101: case 115:                   // nanosleep, clock_nanosleep
    case 4: case 292:                     // io_getevents, io_pgetevents
    case 188: case 189: case 192: case 193:  // msgrcv, msgsnd, semtimedop, semop
      return 1;
    case 98: {  // futex: a wait with a timeout
      int op = (int)a[1] & 0x7f;
      return (op == 0 || op == 9) && a[3];  // FUTEX_WAIT, FUTEX_WAIT_BITSET
    }
  }
  return 0;
}
// one run again after a handler whatever SA_RESTART says (Linux's ERESTARTNOINTR): a PI futex's lock, and
// WAIT_REQUEUE_PI before it is moved
static int always_restarted(int nr, const uint64_t *a) {
  int op = (int)a[1] & 0x7f;
  return nr == 98 && (op == 6 || op == 11 || op == 13);
}
static int may_wait(int nr, const uint64_t *a, const sys_args_t *args) {
  switch (nr) {
    case 63: case 65: case 207: case 212: case 243: case 202: case 242: return fd_waits((int)a[0], POLLIN);  // reads, accept
    case 64: {  // write
      int e = efd_write_waits((int)a[0], a[1]);
      return e >= 0 ? e : fd_waits((int)a[0], POLLOUT);
    }
    case 66: case 206: case 211: case 269: return fd_waits((int)a[0], POLLOUT);                             // the other writes
    case 73: return sys_poll_timed != 2 || sys_poll_ts[0] || sys_poll_ts[1];                               // ppoll with a timeout (read)
    case 22: return (int)a[3] != 0;                                                                        // epoll_pwait
    case 441: return !a[3] || args->times[0] || args->times[1];                                             // epoll_pwait2
    case 72: case 101: case 115: case 203: case 137: case 98: return 1;                                    // pselect, sleeps, connect
    case 76: return !(a[5] & 2);  // splice: either end may wait unless SPLICE_F_NONBLOCK
    case 75: case 77: return !(a[3] & 2);  // vmsplice, tee: likewise
  }
  return 0;
}

// a first tee on a pipe: those waiting in a read look again (sys/tee.c), the pipe's bytes held there now
void vm_teed(void) {
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC; i++)
    for (vtask_t *o = procs[i] ? procs[i]->tasks : NULL; o; o = o->next)
      if (__atomic_load_n(&o->asleep, __ATOMIC_RELAXED) == 2) kick(o);
  pthread_mutex_unlock(&proc_lock);
}

// fd arguments: which registers hold a guest fd (bit k: x[k]); dirfds keep AT_FDCWD
static uint8_t fdargs[460];
static uint8_t newfd[460];
void fd_tables_init(void) {
  static const int a0[] = {29, 32, 44, 46, 47, 52, 55, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 82, 83, 84, 86, 87, 22, 200, 201, 203, 204,
                           205, 206, 207, 208, 209, 210, 211, 212, 243, 269, 223, 286, 287, 33, 34, 35, 48, 439, 53, 54, 56,
                           78, 79, 80, 88, 264, 291, 25, 202, 242, 441, 7, 10, 13, 16};
  for (unsigned k = 0; k < sizeof a0 / sizeof *a0; k++) fdargs[a0[k]] |= 1;
  fdargs[75] |= 1;
  fdargs[21] = fdargs[37] = fdargs[38] = fdargs[76] = fdargs[276] = fdargs[285] = 1 | 4;
  fdargs[36] = 2;
  fdargs[71] = fdargs[77] = 1 | 2;
  static const int nf[] = {56, 198, 202, 242, 19, 20, 85, 279, 26};
  for (unsigned k = 0; k < sizeof nf / sizeof *nf; k++) newfd[nf[k]] = 1;
}

// membarrier: a full barrier on every other thread of this address space (all = every process's) that runs
// in the guest now. Linux interrupts them (an IPI); here each is made to leave its vCPU and
// waited for until it has (an exit: what an interrupt is, a barrier and a context synchronization). One in a
// host call or waiting has been out already. CoreCLR's FlushProcessWriteBuffers is this (its GC's suspension
// of threads rests on it); without it, it fell back to mprotect, whose IPIs dockless has none of: no barrier
static int barrier_all(vtask_t *self_t, int all) {
  struct want { int tid; uint64_t serial, runs; } *w = NULL;
  int n = 0, cap = 0, short_of = 0;
  pthread_mutex_lock(&proc_lock);
  for (int i = 0; i < MAXPROC; i++) {
    if (!procs[i]) continue;
    for (vtask_t *o = procs[i]->tasks; o; o = o->next) {
      if (o == self_t || (!all && o->mm != self_t->mm) || !o->has_vcpu || !__atomic_load_n(&o->in_guest, __ATOMIC_SEQ_CST)) continue;
      if (n == cap) {  // (no memory for one more: ENOMEM, Linux's answer when it can't, not half a barrier)
        int ncap = cap ? 2 * cap : 32;
        struct want *nw = realloc(w, (size_t)ncap * sizeof *w);
        if (!nw) { short_of = 1; break; }
        w = nw;
        cap = ncap;
      }
      w[n++] = (struct want){o->tid, o->serial, __atomic_load_n(&o->guest_runs, __ATOMIC_SEQ_CST)};
      vcpu_kick(&o->vcpu);
    }
    if (short_of) break;
  }
  pthread_mutex_unlock(&proc_lock);
  if (short_of) { free(w); return -ENOMEM; }
  // each, until it has been out of the guest since (or is gone: looked up again by tid and serial)
  for (int left = n, round = 0; left; round++) {
    if (round) usleep(round < 100 ? 0 : 50);
    pthread_mutex_lock(&proc_lock);
    left = 0;
    for (int k = 0; k < n; k++) {
      if (!w[k].tid) continue;
      vtask_t *o = NULL;
      for (int i = 0; i < MAXPROC && !o; i++)
        if (procs[i]) for (vtask_t *q = procs[i]->tasks; q; q = q->next) if (q->tid == w[k].tid && q->serial == w[k].serial) { o = q; break; }
      if (!o || !__atomic_load_n(&o->in_guest, __ATOMIC_SEQ_CST) || __atomic_load_n(&o->guest_runs, __ATOMIC_SEQ_CST) != w[k].runs) w[k].tid = 0;
      else {
        left++;
        if (round % 1000 == 999 && o->has_vcpu) vcpu_kick(&o->vcpu);  // (asked again, in case)
      }
    }
    pthread_mutex_unlock(&proc_lock);
  }
  free(w);
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  return 0;
}
static int64_t do_membarrier(vtask_t *t, int cmd, unsigned flags) {
  enum { QUERY = 0, GLOBAL = 1, GLOBAL_EXP = 2, REG_GLOBAL_EXP = 4, PRIV_EXP = 8, REG_PRIV_EXP = 16, PRIV_SYNC = 32, REG_PRIV_SYNC = 64 };
  if (flags) return -EINVAL;
  switch (cmd) {
    case QUERY: return GLOBAL | GLOBAL_EXP | REG_GLOBAL_EXP | PRIV_EXP | REG_PRIV_EXP | PRIV_SYNC | REG_PRIV_SYNC;
    case GLOBAL: case GLOBAL_EXP: return barrier_all(t, 1);
    case REG_GLOBAL_EXP: return 0;
    case REG_PRIV_EXP: __atomic_or_fetch(&t->mm->membarrier, 1, __ATOMIC_SEQ_CST); return 0;
    case REG_PRIV_SYNC: __atomic_or_fetch(&t->mm->membarrier, 2, __ATOMIC_SEQ_CST); return 0;
    case PRIV_EXP: case PRIV_SYNC:
      if (!(__atomic_load_n(&t->mm->membarrier, __ATOMIC_SEQ_CST) & (cmd == PRIV_EXP ? 1 : 2))) return -EPERM;  // (not registered: Linux's)
      return barrier_all(t, 0);
  }
  return -EINVAL;
}

// a guest system call; 1: this thread is done, 2: the whole process is
int64_t vm_munmap(mm_t *m, uint64_t addr, uint64_t len) {
  if (!len || (addr & (PG - 1)) || !mm_range_ok(m, addr, len)) return -EINVAL;
  uint64_t end = PG_ROUND(addr + len);
  pthread_mutex_lock(&m->lock);
  end = vma_pad_end(m, end);  // (a shared mapping's: the chunk's rest mmap added goes with the program's part)
  writeback(m, addr, end);
  unmap_range(m, addr, end);
  vma_cut(m, addr, end);
  pthread_mutex_unlock(&m->lock);
  return 0;
}

int64_t vm_fdcall(vtask_t *t, int nr, int fd, uint64_t a1, uint64_t a2, uint64_t a3) {
  mm_t *m = t->mm;
  proc_t *p = t->proc;
  pthread_mutex_lock(&proc_lock);
  int h = fd_host(p, fd);
  if (h >= 0 && h < HREF_MAX && hopath[h]) h = -1;  // (O_PATH: EBADF)
  if (h >= 0) href_get(h);
  pthread_mutex_unlock(&proc_lock);
  if (h < 0) return -EBADF;
  ctx_t c = {0};
  c.x[0] = (uint64_t)h; c.x[1] = a1; c.x[2] = a2; c.x[3] = a3; c.x[8] = (uint64_t)nr;
  dkl_cwd = task_fs(t)->cwd; dkl_gcwd = task_fs(t)->gcwd;
  sys_fsize = p->rlim[1][0]; sys_xfsz = 0;
  sys_x86 = 0; sys_x86_nr = -1;
  guest_io_t io;
  sys_args_t args;
  int64_t r = io_plan(m, nr, c.x, &io);
  if (!r) r = sys_prepare_args(&args, nr, c.x);
  if (!r && __atomic_load_n(&memfd_restricting, __ATOMIC_RELAXED) && seal_refuses(nr, c.x, c.x, io.size, &args)) r = -EPERM;
  if (!r) {
    int parked = may_wait(nr, c.x, &args);
    int coherent = (nr == 64 || nr == 68) && __atomic_load_n(&nfile_sobjs, __ATOMIC_RELAXED) != 0;
    if (parked) { park(t); __atomic_store_n(&t->asleep, nr == 63 ? 2 : 1, __ATOMIC_RELAXED); }
    c.io = &io; c.args = &args;
    sys_dispatch_fds(&c, fdargs[nr]);
    c.io = NULL; c.args = NULL;
    if (parked || !t->has_vcpu) { __atomic_store_n(&t->asleep, 0, __ATOMIC_RELAXED); unpark(t); }
    r = (int64_t)c.x[0];
    if (sys_xfsz) { pthread_mutex_lock(&proc_lock); signal_task_locked(t, 25); pthread_mutex_unlock(&proc_lock); }  // SIGXFSZ
    if (coherent && r > 0) {  // shared file mappings kept in step, as vm_syscall's writes
      uint64_t off = written_at(h, nr != 68, a3, (int64_t)r);
      if (io.flat.iov_base) sobj_written(h, off, (uint64_t)r, io.flat.iov_base);
      else sobj_sync(h, off, (uint64_t)r, 1);
    }
  }
  guest_io_done(&io, r);
  pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
  return r;
}

// the call judged, its tracer having changed it at a filter's RET_TRACE (sc, seccomp_entry's): made anew, or not at all
static int call_traced(vtask_t *t, int sc) {
  if (sc == 5) { t->last_nr = -1; t->in_call = 0; return 0; }
  if (t->fex) fex_restart(t->fex);
  t->pt.rechecked = 1;
  int r = vm_syscall(t);
  t->pt.rechecked = 0;
  return r;
}

// whether h is a socket whose receives and accepts end after a time (SO_RCVTIMEO)
static int rcv_limited(int h) {
  struct timeval tv = {0};
  socklen_t l = sizeof tv;
  return !getsockopt(h, SOL_SOCKET, SO_RCVTIMEO, &tv, &l) && (tv.tv_sec || tv.tv_usec);
}
// Keep the directory-walk buffers off the common syscall stack, also used by deep /proc lookups.
static int change_directory(vtask_t *t, int nr, const uint64_t *a) {
  proc_t *p = t->proc;
  struct guest_fs *fs = task_fs(t);
  char h[4096], g[4096];
  int r;
  if (nr == 41) {
    if ((r = gm_pivot(a, g, h))) return r;
    pthread_mutex_lock(&proc_lock);
    char old[4096];
    strcpy(old, *fs->root ? fs->root : "/");
    for (int i = 0; i < MAXPROC; i++) {
      if (!procs[i]) continue;
      for (vtask_t *u = procs[i]->tasks; u; u = u->next) {
        if (u->namespaces.mnt != t->namespaces.mnt) continue;
        struct guest_fs *other = task_fs(u);
        if (!strcmp(other->gcwd, old)) { strcpy(other->gcwd, g); strcpy(other->cwd, h); }
        if (!strcmp(*other->root ? other->root : "/", old)) { strcpy(other->root, g); strcpy(other->hroot, h); }
      }
    }
    pthread_mutex_unlock(&proc_lock);
    return 0;
  }
  if (nr == 50) {
    pthread_mutex_lock(&proc_lock);
    int hf = fd_host(p, (int)a[0]);
    if (hf >= 0) href_get(hf);
    pthread_mutex_unlock(&proc_lock);
    if (hf < 0) return -9;
    struct stat st;
    r = sys_fd_path(hf, h) < 0 || sys_fd_fstat(hf, &st) ? -9 : !S_ISDIR(st.st_mode) ? -20 : perm_chdir_mapped(NULL, hf, NULL);
    if (!r) sys_fd_place(hf, h, g, sizeof g);
    pthread_mutex_lock(&proc_lock); href_put(hf); pthread_mutex_unlock(&proc_lock);
    if (r) return r;
  } else {
    char path[4096], canon[4096];
    if ((r = user_str(t->mm, a[0], path, sizeof path))) return r;
    int mounted = gm_active();
    if ((sys_rooted() || mounted) && ((r = sys_chroot_path(-100, path, 1, 0, g)) || (r = gm_path(g, path, 0)))) return r;
    if ((r = perm_chdir_mapped(path, -1, mounted ? g : NULL)) || (r = sys_chdir_path(path, h, mounted ? canon : g))) return r;
    if (mounted) {
      size_t n = strlen(g);
      while (n > 1 && g[n - 1] == '/') g[--n] = 0;
    }
    if (nr == 51 && !dkl_cap(&t->caps, 18)) return -EPERM;
  }
  pthread_mutex_lock(&proc_lock);
  if (nr == 51) { strcpy(fs->root, strcmp(g, "/") ? g : ""); strcpy(fs->hroot, fs->root[0] ? h : ""); }
  else { strcpy(fs->cwd, h); strcpy(fs->gcwd, g); }
  pthread_mutex_unlock(&proc_lock);
  return 0;
}

int vm_syscall(vtask_t *t) {
  ctx_t *c = &t->ctx;
  dkl_cwd = task_fs(t)->cwd; dkl_gcwd = task_fs(t)->gcwd; dkl_groot = task_fs(t)->root;
  gm_proc_view = 0;
  if (t->ns_lookup || guest_pid_sweep_needed()) { pthread_mutex_lock(&proc_lock); guest_ns_lookup_done_locked(t); guest_pid_sweep_locked(); pthread_mutex_unlock(&proc_lock); }
  sys_path_override = NULL;  // (openat2's, for its own open only: none left by one that stopped short of it)
  if (t->fex) {
    c->x[8] = DKL_X86 + fex_call(t->fex, c->x, &c->sp);
    c->pc = c->x[6];
  } else {
    vcpu_get_call(&t->vcpu, c);
    if (t->pt.set) c->x[8] = (uint32_t)t->pt.nr;  // (its tracer's)
  }
  mm_t *m = t->mm;
  proc_t *p = t->proc;
  uint64_t *a = c->x;
  int x86 = 0;
  uint64_t x86_orig[6];
  memcpy(x86_orig, a, sizeof x86_orig);
  uint64_t x86_nr = a[8] - DKL_X86;  // (an x86-64 call's own number, before x86_call makes it arm64's)
  int is_x86 = t->fex != NULL;
  int compat = is_x86 && m->x86 == X86_32;
  uint64_t guest_nr = x86_nr;
  if (is_x86 && t->sc_mode) {
    int64_t sr;
    int sc = seccomp_entry(t, compat ? AUDIT_ARCH_I386 : AUDIT_ARCH_X86_64, (int)guest_nr, a, c->pc, &sr);
    if (sc >= 4) return call_traced(t, sc);
    if (sc >= 2) return sc - 1;
    if (sc == 1) { fex_result(t->fex, sr); return 0; }
  }
  if (compat) {
    DBG("i386 sys %llu (%llx, %llx, %llx, %llx, %llx, %llx) tid %d\n", guest_nr, a[0], a[1], a[2], a[3], a[4], a[5], t->tid);
    if (guest_nr == 123) {
      fex_result(t->fex, fex_modify_ldt(t->fex, (unsigned)a[0], a[1], a[2], &m->lock));
      return 0;
    }
    if (guest_nr == 243 || guest_nr == 244) {
      fex_result(t->fex, fex_thread_area(t->fex, a[0], guest_nr == 243));
      return 0;
    }
    int n = i386_call(t, guest_nr, a);
    if (n < 0) {
      if (n == -38) unsupported_note(U_I386_SYSCALL, guest_nr, 0);
      t->last_nr = -1;
      fex_result(t->fex, n);
      return 0;
    }
    x86_nr = n;
    a[8] = DKL_X86 + n;
  }
  if (is_x86 && x86_nr == 37) {  // alarm
    int64_t next[4] = {0, 0, (unsigned)a[0], 0}, prev[4];
    int64_t err = do_setitimer(p, 0, next, prev);
    fex_result(t->fex, err ? err : prev[2] + (prev[3] >= 500000 || (!prev[2] && prev[3])));
    return 0;
  }
  if (is_x86 && x86_nr == 201) {  // time
    int64_t now = time(NULL);
    fex_result(t->fex, a[0] && user_write(m, a[0], &now, compat ? 4 : 8) ? -EFAULT : now);
    return 0;
  }
  if (is_x86 && x86_nr == 213 && (int)a[0] <= 0) {
    fex_result(t->fex, -EINVAL);
    return 0;
  }
  if (is_x86 && x86_nr == 158) {  // (ARCH_GET_CPUID: CPUID allowed; ARCH_SET_CPUID: no CPUID faulting to turn on)
    fex_result(t->fex, a[0] == 0x1011 ? 1 : a[0] == 0x1012 ? -ENODEV : fex_arch_prctl(t->fex, a[0], a[1]));
    return 0;
  }
  if (is_x86 && x86_nr == 15) {
    uint64_t mask, alt = t->alt_sp, size = t->alt_size;
    int bad = fex_sigreturn(t->fex, &mask, &alt, &size);
    pthread_mutex_lock(&proc_lock);
    if (bad) proc_exit_locked(p, 11);
    else { set_blocked_locked(t, mask & ~UNBLOCKABLE); t->alt_sp = alt; t->alt_size = size; }
    pthread_mutex_unlock(&proc_lock);
    return bad != 0;
  }
  if (is_x86 && x86_call(a, &x86) < 0) {  // an x86-64 program's (vm/x86.c)
    unsupported_note(compat ? U_I386_SYSCALL : U_AMD64_SYSCALL, (int64_t)guest_nr, 0);
    t->last_nr = -1;
    fex_result(t->fex, (uint64_t)-38);  // ENOSYS (Linux's)
    return 0;
  }
  int nr = (int)a[8];
  int64_t r;
  dkl_uname26 = (t->persona & 0x0020000) != 0;  // (uname's release as personality's UNAME26 has it: sys/dispatch.c)
  t->orig_x0 = t->pt.set ? t->pt.x0 : a[0];
  t->last_nr = nr; t->in_call = 1;
  DBG("vm sys %d (%llx, %llx, %llx, %llx) tid %d\n", nr, a[0], a[1], a[2], a[3], t->tid);
  int masked = 0, filtered = 0;  // (filtered: a result a seccomp filter gave, an EINTR too: never the call made again)
  if (t->sc_mode && !is_x86) {
    int sc = seccomp_entry(t, AUDIT_ARCH_AARCH64, nr, a, c->pc, &r);
    if (sc >= 4) return call_traced(t, sc);
    if (sc >= 2) return sc - 1;
    if (sc == 1) { filtered = 1; goto call_done; }
  }
  // the waits that take a signal mask (ppoll, pselect6, epoll_pwait, epoll_pwait2): it is the thread's while
  // they wait, and for the signal they end with; the caller's again after (after its handler, for EINTR: the
  // signal's frame restores it, as rt_sigsuspend's)
  if (nr == 73 || nr == 72 || nr == 22 || nr == 441) {
    uint64_t mp = nr == 73 ? a[3] : nr == 72 ? 0 : a[4], ms = nr == 73 ? a[4] : nr == 72 ? 0 : a[5];
    if (nr == 72 && a[5]) {  // pselect6's: a pointer and a size, together
      uint64_t d[2];
      if (user_read(m, a[5], d, sizeof d)) { r = -EFAULT; goto call_done; }
      mp = d[0]; ms = d[1];
    }
    if (mp) {
      uint64_t set;
      if (ms != 8) { r = -EINVAL; goto call_done; }
      if (user_read(m, mp, &set, sizeof set)) { r = -EFAULT; goto call_done; }
      pthread_mutex_lock(&proc_lock);
      t->suspend_mask = t->blocked; t->in_suspend = 1;
      set_blocked_locked(t, set & ~UNBLOCKABLE);
      drop_ignored_locked(t);  // (those its mask lets through, ignored: gone now, as Linux's)
      pthread_mutex_unlock(&proc_lock);
      masked = 1;
    }
  }
  if (p->pidns) {
    // These handlers use the engine's process numbers internally. Translate the PID/TID at the ABI
    // boundary, before any lookup can address a process outside the caller's PID namespace.
    int which = -1, second = -1;
    switch (nr) {
      case 100: case 118: case 119: case 120: case 121: case 122: case 123: case 127:
      case 155: case 156: case 261: case 270: case 271: case 274: case 275: case 434: which = 0; break;
      case 117: which = 1; break;
      case 154: which = 0; second = 1; break;
      case 140: case 141: if (a[0] <= 1) which = 1; break;
      case 30: case 31: if (a[0] == 1 || a[0] == 2) which = 1; break;
    }
    if (which >= 0 && (int)a[which] > 0) {
      int global = guest_pid_global(p, (int)a[which]);
      if (!global) { r = -ESRCH; goto call_done; }
      a[which] = global;
    }
    if (second >= 0 && (int)a[second] > 0) {
      int global = guest_pid_global(p, (int)a[second]);
      if (!global) { r = -EPERM; goto call_done; }
      a[second] = global;
    }
  }
  switch (nr) {
    case 93:  // exit: this thread
      t->exit_status = ((int)a[0] & 255) << 8;
      pt_event(t, PT_EXIT, (uint64_t)t->exit_status);
      return 1;
    case 94:  // exit_group
      pt_event(t, PT_EXIT, (uint64_t)((int)a[0] & 255) << 8);
      pthread_mutex_lock(&proc_lock); p->exiting = 1; proc_exit_locked(p, ((int)a[0] & 255) << 8); pthread_mutex_unlock(&proc_lock);
      return 2;
    case 167:  // prctl: PR_SET_PDEATHSIG and PR_GET_PDEATHSIG, the thread's; PR_GET_SECCOMP and PR_SET_SECCOMP
      // (vm/seccomp.c); the memory model; the rest in sys/
      if ((int)a[0] == 21 || (int)a[0] == 22) { r = seccomp_prctl(t, (int)a[0], a[1], a[2]); break; }
      if (is_x86 && (int)a[0] == 25) {  // PR_GET_TSC
        uint32_t mode = t->trap_tsc ? 2 : 1;
        r = user_write(m, a[1], &mode, sizeof mode);
        break;
      }
      if (is_x86 && (int)a[0] == 26) {  // PR_SET_TSC
        if ((unsigned)a[1] != 1 && (unsigned)a[1] != 2) { r = -EINVAL; break; }
        t->trap_tsc = (unsigned)a[1] == 2;
        fex_trap_tsc(t->fex, t->trap_tsc);
        r = 0;
        break;
      }
      if (a[0] == 0x6d4d444c) { r = t->tso; break; }  // PR_GET_MEM_MODEL: 0 default, 1 TSO
      if (a[0] == 0x4d4d444c) {                         // PR_SET_MEM_MODEL
        if (a[1] > 1 || (is_x86 && !a[1])) { r = -EINVAL; break; }
        // (the task's only once the vCPU took it: a mode it lacks is neither reported nor set again later)
        r = vcpu_set_tso(&t->vcpu, (int)a[1]) ? -EINVAL : 0;
        if (!r) t->tso = (int)a[1];
        break;
      }
      if (a[0] == 1) {
        if (a[1] > 64) { r = -EINVAL; break; }
        pthread_mutex_lock(&proc_lock);
        t->pdeath_sig = (int)a[1];
        pthread_mutex_lock(&dkl_ids_mu); t->pdeath_gen = t->ids.cred_gen; pthread_mutex_unlock(&dkl_ids_mu);  // (proc_lock, then this, as exec)
        pthread_mutex_unlock(&proc_lock);
        r = 0;
        break;
      }
      if (a[0] == 2) {  // (one the ids have changed since: gone, as its delivery decides it)
        pthread_mutex_lock(&proc_lock); int32_t v = pdeath_live_locked(t); pthread_mutex_unlock(&proc_lock);
        r = user_write(m, a[1], &v, sizeof v);
        break;
      }
      if (a[0] == 15) {  // PR_SET_NAME: the thread's, 15 bytes of it (the first thread's, its process's name)
        char n[16] = {0};
        if (user_str(m, a[1], n, 15) == -EFAULT) { r = -EFAULT; break; }
        pthread_mutex_lock(&proc_lock);
        if (t->tid == p->pid) { strlcpy(p->name, n, sizeof p->name); t->comm[0] = 0; }
        else memcpy(t->comm, n, sizeof t->comm);
        pthread_mutex_unlock(&proc_lock);
        r = 0;
        break;
      }
      if (a[0] == 16) {  // PR_GET_NAME
        char n[16] = {0};
        pthread_mutex_lock(&proc_lock); strlcpy(n, t->comm[0] ? t->comm : p->name, sizeof n); pthread_mutex_unlock(&proc_lock);
        r = user_write(m, a[1], n, sizeof n);
        break;
      }
      if (a[0] == 36) { pthread_mutex_lock(&proc_lock); p->subreaper = a[1] != 0; pthread_mutex_unlock(&proc_lock); r = 0; break; }
      if (a[0] == 37) { int32_t v = p->subreaper; r = user_write(m, a[1], &v, sizeof v); break; }
      if (a[0] == 40) { uint64_t v = t->clear_tid; r = user_write(m, a[1], &v, compat ? 4 : 8); break; }  // PR_GET_TID_ADDRESS
      goto through;
    case 92:  // personality: the task's own, returned as it was (0xffffffff only reads it); ENOSYS before
      if (!is_x86 && (a[0] & 0xff) == 8) { r = -EINVAL; break; }  // PER_LINUX32: no AArch32 here
      r = t->persona;
      if ((uint32_t)a[0] != 0xffffffff) t->persona = (uint32_t)a[0];
      break;
    case 214: {  // brk (personality's READ_IMPLIES_EXEC: the new pages executable too)
      int prot = PROT_READ | PROT_WRITE | ((t->persona & 0x0400000) ? PROT_EXEC : 0);
      uint64_t lim = lock_with_limit(t, m, 0, 0);
      uint64_t grow = a[0] > m->brk_cur && a[0] <= mm_limit(m) ? PG_ROUND(a[0]) - PG_ROUND(m->brk_cur) : 0;
      r = grow && m->lock_future && !lock_room(m, lim, grow) ? (int64_t)m->brk_cur : vm_brk_prot(m, a[0], prot);  // (MCL_FUTURE)
      pthread_mutex_unlock(&m->lock);
      break;
    }
    case 222: {
      int fd = (int)a[4];
      int file = !(a[3] & 0x20);
      if (file && vm_cgroup_fd(t, fd)) { r = -19; break; }
      if (file) {  // keep the file (including a PRIME reader) pinned until the VMA owns its backing
        pthread_mutex_lock(&proc_lock);
        fd = fd_host(p, fd);
        if (proc_dump_user_map(fd)) { pthread_mutex_unlock(&proc_lock); r = -ENODEV; break; }
        if (fd >= 0 && fd < HREF_MAX && (hopath[fd] || gm_context_fd(fd))) fd = -1;  // (an O_PATH or fscontext descriptor: EBADF)
        href_get(fd);
        pthread_mutex_unlock(&proc_lock);
        if (fd < 0) { r = -9; break; }
      }
      if ((t->persona & 0x0400000) && (a[2] & PROT_READ)) a[2] |= PROT_EXEC;  // personality's READ_IMPLIES_EXEC
      // locked as it is mapped (MAP_LOCKED, or MCL_FUTURE's): within RLIMIT_MEMLOCK, as Linux's mlock_future_ok
      int lockit = (a[3] & 0x2000) != 0;  // MAP_LOCKED
      uint64_t lim = lockit ? lock_limit(t) : 0;
      if (lockit && !lim) { r = -EPERM; goto mmap_done; }
      lim = lock_with_limit(t, m, lockit, lim);
      if (a[1] && a[1] < mm_limit(m) && (lockit || m->lock_future) && !lock_room(m, lim, PG_ROUND(a[1]))) r = -11;  // (EAGAIN)
      else {
        r = vm_mmap(m, a[0], a[1], (int)a[2], (int)a[3], fd, a[5]);
        if (lockit && r >= 0) vm_mlock(m, (uint64_t)r, (uint64_t)r + PG_ROUND(a[1]), 1);
        int locked = lockit || m->lock_future;
        if (r >= 0 && !m->lock_onfault && (locked || (a[3] & 0x18000) == 0x8000)) {  // MAP_POPULATE without MAP_NONBLOCK
          // Bound speculative work for a large reservation. Locked mappings
          // have already been charged in full against the lock limit.
          uint64_t n = PG_ROUND(a[1]);
          if (!locked && n > (64u << 20)) n = 64u << 20;
          vm_populate(m, r, r + n, 0);
        }
        DBG("  mmap fd %d (host %d) off %llx -> %llx\n", (int)a[4], fd, (unsigned long long)a[5], (unsigned long long)r);
      }
      pthread_mutex_unlock(&m->lock);
    mmap_done:
      if (file) { pthread_mutex_lock(&proc_lock); href_put(fd); pthread_mutex_unlock(&proc_lock); }
      break;
    }
    case 215: r = vm_munmap(m, a[0], a[1]); break;
    case 0: case 1: case 2: case 3: case 4: case 292: r = do_aio(t, nr, a); break;  // native AIO (vm/aio.c)
    case 226:
      if ((t->persona & 0x0400000) && (a[2] & PROT_READ)) a[2] |= PROT_EXEC;  // (READ_IMPLIES_EXEC)
      pthread_mutex_lock(&m->lock); r = vm_mprotect(m, a[0], a[1], (int)a[2]); pthread_mutex_unlock(&m->lock); break;
    case 232: r = vm_mincore(m, a[0], a[1], a[2]); break;
    case 233:  // (MADV_HWPOISON, MADV_SOFT_OFFLINE: CAP_SYS_ADMIN, else EPERM)
      if ((a[2] == 100 || a[2] == 101) && a[1] && !dkl_cap(&t->caps, 21)) { r = -EPERM; break; }
      pthread_mutex_lock(&m->lock); r = vm_madvise(m, a[0], a[1], (int)a[2]); pthread_mutex_unlock(&m->lock); break;
    case 216: {  // mremap: a locked area grown within RLIMIT_MEMLOCK (Linux's vma_to_resize)
      uint64_t lim = lock_limit(t);
      pthread_mutex_lock(&m->lock);
      r = vm_mremap_lim(m, a[0], a[1], a[2], (int)a[3], a[4], lim);
      pthread_mutex_unlock(&m->lock);
      break;
    }
    case 227: pthread_mutex_lock(&m->lock); r = mm_msync(m, a[0], a[1], (int)a[2]); pthread_mutex_unlock(&m->lock); break;
    case 97: r = do_unshare(t, a[0]); break;
    case 161: case 162: r = do_set_uts(t, a[0], a[1], nr == 162); break;
    case 268: r = do_setns(t, (int)a[0], a[1]); break;
    case 96: t->clear_tid = a[0]; r = guest_pid_local(p, t->tid); break;  // set_tid_address
    case 99: r = robust_set(t, a[0], a[1]); break;
    case 100: r = robust_get(t, (int)a[0], a[1], a[2]); break;
    case 172: r = guest_pid_local(p, p->pid); break;
    case 90: case 91: {  // capget, capset: the header and the data copied in and out once here, as Linux's (EFAULT
      // for either nowhere, not a fault of the engine's; another thread changing them meanwhile changes nothing)
      uint32_t hp[2], d[6] = {0};
      if (user_read(m, a[0], hp, sizeof hp)) { r = -EFAULT; break; }
      int n = hp[0] == 0x19980330 ? 1 : hp[0] == 0x20080522 || hp[0] == 0x20071026 ? 2 : 0;  // (version 1: the low 32)
      if (!n) {  // a version not known: the one to use put there (a probe, with no data, has it so)
        uint32_t v = 0x20080522;
        r = user_write(m, a[0], &v, sizeof v) ? -EFAULT : a[1] ? -EINVAL : 0;
        break;
      }
      if ((int)hp[1] < 0) { r = -EINVAL; break; }
      if (hp[1] && p->pidns) { hp[1] = (uint32_t)guest_pid_global(p, (int)hp[1]); if (!hp[1]) { r = -ESRCH; break; } }
      if (nr == 91 && hp[1] && (int)hp[1] != t->tid) { r = -EPERM; break; }  // another thread's (before its data is looked at)
      if (nr == 90) {  // a thread's, by its tid (0: the calling one's), each its own as Linux's; ESRCH for none here
        uint64_t e = 0, q = 0, i = 0;
        vtask_t *o = NULL;
        pthread_mutex_lock(&proc_lock);
        for (int k = 0; hp[1] && (int)hp[1] != t->tid && k < MAXPROC && !o; k++)
          for (vtask_t *x = procs[k] && !procs[k]->reaped ? procs[k]->tasks : NULL; x && !o; x = x->next) if (x->tid == (int)hp[1] && !x->dead) o = x;
        int none = hp[1] && (int)hp[1] != t->tid && !o;
        // (a first thread ended while others run on: its capabilities as they were, as Linux's zombie leader's)
        if (none && p->leader_gone && (int)hp[1] == p->pid) { none = 0; ids_caps(&p->leader_caps, &e, &q, &i); }
        else if (!none) ids_caps(o ? &o->caps : &t->caps, &e, &q, &i);
        pthread_mutex_unlock(&proc_lock);
        if (none) { r = -ESRCH; break; }
        for (int k = 0; k < n; k++) { d[3 * k] = (uint32_t)(e >> 32 * k); d[3 * k + 1] = (uint32_t)(q >> 32 * k); d[3 * k + 2] = (uint32_t)(i >> 32 * k); }
        r = !a[1] ? 0 : user_write(m, a[1], d, 12 * (size_t)n) ? -EFAULT : 0;
        break;
      }
      if (user_read(m, a[1], d, 12 * (size_t)n)) { r = -EFAULT; break; }
      uint64_t e = 0, q = 0, i = 0;
      for (int k = 0; k < n; k++) { e |= (uint64_t)d[3 * k] << 32 * k; q |= (uint64_t)d[3 * k + 1] << 32 * k; i |= (uint64_t)d[3 * k + 2] << 32 * k; }
      r = ids_capset(e, q, i);
      break;
    }
    case 145: case 146: case 147: case 151: {  // setreuid, setuid, setresuid, setfsuid (sys/identity.c): this
      // thread's uids and capabilities, as Linux's (libc makes every thread's call itself)
      uint32_t moved[8];
      pthread_mutex_lock(&proc_lock);
      r = ids_change(nr, a[0], a[1], a[2], moved);
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 277: r = do_seccomp(t, (unsigned)a[0], (unsigned)a[1], a[2]); break;  // seccomp (vm/seccomp.c)
    case 178: r = guest_pid_local(p, t->tid); break;
    case 173: pthread_mutex_lock(&proc_lock); r = p->parent && guest_pid_visible(p, p->parent) ? guest_pid_local_locked(p, p->parent->pid) : 0; pthread_mutex_unlock(&proc_lock); break;
    case 155: case 156: {  // getpgid, getsid
      pthread_mutex_lock(&proc_lock); proc_t *q = a[0] ? proc_by_pid((int)a[0]) : p; r = !q ? -3 : guest_pid_local_locked(p, nr == 155 ? q->pgid : q->sid); pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 154: {  // setpgid: the caller or a child of its, into a group of its session
      int who = (int)a[0], pg = (int)a[1];
      if (who < 0 || pg < 0) { r = -EINVAL; break; }
      pthread_mutex_lock(&proc_lock);
      proc_t *q = who ? proc_by_pid(who) : p;
      if (!q || q->zombie || (q != p && q->parent != p)) r = -3;
      else if (q->sid == q->pid || q->sid != p->sid) r = -1;  // a session leader, or a child in another session
      else if (q != p && q->execed) r = -EACCES;  // a child that has run exec
      else {
        if (!pg) pg = q->pid;
        int ok = pg == q->pid;
        for (int i = 0; i < MAXPROC && !ok; i++) ok = procs[i] && procs[i]->pgid == pg && procs[i]->sid == q->sid;  // (a zombie, until reaped, still in it)
        if (ok) q->pgid = pg;
        r = ok ? 0 : -1;
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 157: {  // setsid: not while a group has the caller's pid for its id (its own, or one it left)
      pthread_mutex_lock(&proc_lock);
      int taken = 0;
      for (int i = 0; i < MAXPROC && !taken; i++) taken = procs[i] && procs[i]->pgid == p->pid;  // (a zombie, until reaped, too)
      if (taken) r = -1;
      else { p->sid = p->pgid = p->pid; r = guest_pid_local_locked(p, p->sid); }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 220: r = do_clone(t, a[0], a[1], a[2], a[3], a[4]); break;
    case 435: r = -38; break;  // clone3: libc falls back to clone
    case 221: r = do_execve(t, a[0], a[1], a[2]); if (!r) { call_fds_close(); return 0; } break;  // the registers are the new program's
    case 281: {  // execveat: a path from a directory descriptor, or (AT_EMPTY_PATH) the descriptor's own file
      if (a[4] & ~0x1100ull) { r = -EINVAL; break; }  // AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW
      char rel[4096], gp[4096];
      if ((r = user_str(m, a[1], rel, sizeof rel))) break;
      int dirfd = (int)a[0], hf = -1, cloexec = 0;
      if (!rel[0] && !(a[4] & 0x1000)) { r = -ENOENT; break; }
      if (!rel[0] || (rel[0] != '/' && dirfd != -100)) {  // the descriptor's: held until exec is done with it
        pthread_mutex_lock(&proc_lock);
        if ((hf = fd_host(p, dirfd)) >= 0) { href_get(hf); cloexec = p->files->cloexec[dirfd]; }
        pthread_mutex_unlock(&proc_lock);
        if (hf < 0) { r = -EBADF; break; }
      }
      if (!rel[0]) snprintf(gp, sizeof gp, "/dev/fd/%d", dirfd);  // (Linux's name for it; the open file itself is run)
      else if (hf < 0) strlcpy(gp, rel, sizeof gp);
      else {  // below a directory descriptor: /dev/fd/N/name, as Linux names it (ENOTDIR for another kind;
              // ENAMETOOLONG, not a shorter path's program, when too long)
        struct stat st;
        if (sys_fd_fstat(hf, &st)) r = -EBADF;
        else if (!S_ISDIR(st.st_mode)) r = -20;
        else if (snprintf(gp, sizeof gp, "/dev/fd/%d/%s", dirfd, rel) >= (int)sizeof gp) r = -36;
      }
      if (!r) {
        // the descriptor itself (its file, or the directory a name is looked up in), its close-on-exec
        // (a script's interpreter then has no name to open), AT_SYMLINK_NOFOLLOW (ELOOP from the lookup
        // that picks the file)
        exec_first(rel[0] ? -1 : hf, rel[0] ? hf : -1, hf >= 0 && cloexec, rel[0] && (a[4] & 0x100));
        r = do_execve_path(t, gp, a[2], a[3]);
      }
      if (hf >= 0) { pthread_mutex_lock(&proc_lock); href_put(hf); pthread_mutex_unlock(&proc_lock); }
      if (!r) { call_fds_close(); return 0; }
      break;
    }
    case 260: r = do_wait4(t, (int)a[0], a[1], (int)a[2], a[3]); break;
    case 95: r = do_waitid(t, (int)a[0], (int)a[1], a[2], (int)a[3], a[4]); break;
    case 140: case 141: r = do_sched(t, nr, a); break;  // setpriority, getpriority (vm/sched.c)
    case 283: r = do_membarrier(t, (int)a[0], (unsigned)a[1]); break;
    case 98: r = do_futex(t, a); if (vm_log && (vm_log > 2 || (r < 0 && (vm_log > 1 || (r != -11 && r != -110 && r != -4))))) fprintf(stderr, "[dockless] pid %d tid %d futex %llx op %llx val %llx ts %llx -> %lld\n", p->pid, t->tid, a[0], a[1], a[2], a[3], r); break;
    case 129: r = do_kill(t, (int)a[0], (int)a[1]); break;
    case 449: r = do_futex_waitv(t, a[0], (unsigned)a[1], (unsigned)a[2], a[3], (int)a[4]); break;  // (vm/futex.c)
    case 117: r = do_ptrace(t, a[0], (int)a[1], a[2], a[3]); break;  // ptrace (vm/ptrace.c)
    case 270: case 271: r = do_process_vm(t, nr == 271, (int)a[0], a[1], a[2], a[3], a[4], a[5]); break;  // process_vm_readv, _writev
    case 217: case 218: r = -EPERM; break;  // add_key, request_key
    case 219: r = do_keyctl(t, a); break;
    case 234: r = vm_remap_file_pages(m, a[0], a[1], a[2], a[3]); break;  // remap_file_pages (vm/mm.c)
    case 434: r = do_pidfd_open(t, (int)a[0], (unsigned)a[1]); break;  // pidfd_open (vm/pidfd.c)
    case 438: r = do_pidfd_getfd(t, (int)a[0], (int)a[1], (unsigned)a[2]); break;
    case 424: r = do_pidfd_send_signal(t, (int)a[0], (int)a[1], a[2], (unsigned)a[3]); break;  // pidfd_send_signal
    case 130: r = do_tkill(t, 0, (int)a[0], (int)a[1]); break;
    case 131: r = (int)a[0] <= 0 ? -EINVAL : do_tkill(t, (int)a[0], (int)a[1], (int)a[2]); break;
    case 138: case 240: {  // rt_sigqueueinfo, rt_tgsigqueueinfo
      uint8_t info[128];
      if (user_read(m, nr == 138 ? a[2] : a[3], info, sizeof info)) { r = -EFAULT; break; }
      r = nr == 138 ? do_sigqueue(t, (int)a[0], 0, (int)a[1], info) : do_sigqueue(t, (int)a[0], (int)a[1], (int)a[2], info);
      break;
    }
    case 134: {  // rt_sigaction
      int sig = (int)a[0];
      if (a[3] != 8) { r = -EINVAL; break; }  // sigsetsize: Linux's sigset_t, first of all
      if (sig < 1 || sig > 64 || ((sig == 9 || sig == 19) && a[1])) { r = -EINVAL; break; }
      __typeof__(p->act[sig]) act;
      if (a[1] && user_read(m, a[1], &act, sizeof act)) { r = -EFAULT; break; }
      pthread_mutex_lock(&proc_lock);
      r = a[2] ? user_write(m, a[2], &p->act[sig], sizeof act) : 0;
      if (!r && a[1]) {
        p->act[sig] = act;
        if (dropped(p, sig)) {  // discard an ignored signal, including its real-time queue
          p->pending &= ~SIGBIT(sig); p->guest_sent &= ~SIGBIT(sig);
          if (sig >= 32) p->rtq[sig - 32].n = 0;
          for (vtask_t *o = p->tasks; o; o = o->next) {
            o->pending &= ~SIGBIT(sig); o->guest_sent &= ~SIGBIT(sig);
            if (sig >= 32) o->rtq[sig - 32].n = 0;
          }
        }
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 135: {  // rt_sigprocmask
      uint64_t set;
      if (a[3] != 8) { r = -EINVAL; break; }  // sigsetsize
      if (a[1] && user_read(m, a[1], &set, 8)) { r = -EFAULT; break; }
      if (a[1] && a[0] > 2) { r = -EINVAL; break; }
      pthread_mutex_lock(&proc_lock);
      r = a[2] ? user_write(m, a[2], &t->blocked, 8) : 0;
      if (!r && a[1]) {
        set_blocked_locked(t, (a[0] == 0 ? t->blocked | set : a[0] == 1 ? t->blocked & ~set : set) & ~UNBLOCKABLE);
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 136: {
      if (a[1] > 8) { r = -EINVAL; break; }  // sigsetsize: at most Linux's sigset_t
      pthread_mutex_lock(&proc_lock);
      uint64_t pending = (t->pending | p->pending) & t->blocked;
      pthread_mutex_unlock(&proc_lock);
      r = user_write(m, a[0], &pending, 8);
      break;
    }
    case 133: {  // rt_sigsuspend
      uint64_t set;
      if (a[1] != 8) { r = -EINVAL; break; }  // sigsetsize
      if (user_read(m, a[0], &set, 8)) { r = -EFAULT; break; }
      pthread_mutex_lock(&proc_lock);
      t->suspend_mask = t->blocked; t->in_suspend = 1;
      set_blocked_locked(t, set & ~UNBLOCKABLE);
      drop_ignored_locked(t);  // (those its mask lets through, ignored: gone now, as Linux's)
      if (!deliverable(t) && !t->dead) { pthread_mutex_unlock(&proc_lock); park(t); pthread_mutex_lock(&proc_lock); }
      while (!deliverable(t) && !t->dead) sleep_wait(&proc_cond, &proc_lock, NULL);
      pthread_mutex_unlock(&proc_lock);
      unpark(t);
      r = -4;
      if (is_x86) fex_result(t->fex, r); else vcpu_set_x(&t->vcpu, 0, (uint64_t)r);
      t->restartable = 2;  // (once a handler has run it returns; stopped and continued, it waits on)
      t->in_call = 0;
      return 0;
    }
    case 137: {  // rt_sigtimedwait
      uint64_t set;
      if (a[3] != 8) { r = -EINVAL; break; }  // sigsetsize
      int64_t ts[2] = {0, 0};
      if (user_read(m, a[0], &set, 8) || (a[2] && user_read(m, a[2], ts, 16))) { r = -EFAULT; break; }
      struct timespec dl; clock_gettime(CLOCK_REALTIME, &dl); dl.tv_sec += ts[0]; dl.tv_nsec += ts[1]; if (dl.tv_nsec >= 1000000000) { dl.tv_sec++; dl.tv_nsec -= 1000000000; }
      pthread_mutex_lock(&proc_lock);
      r = -11;
      for (;;) {
        uint64_t hit = (t->pending | p->pending) & set;
        if (hit) {
          int sig = __builtin_ctzll(hit) + 1;
          struct sinfo si = sig_take_locked(t, sig);
          if (a[1]) { uint8_t o[128]; sig_siginfo(o, sig, &si); if (user_write(m, a[1], o, sizeof o)) { r = -EFAULT; break; } }
          r = sig; break;
        }
        if (deliverable(t) || t->dead) { r = -4; break; }
        if (sleep_wait(&proc_cond, &proc_lock, a[2] ? &dl : NULL) == ETIMEDOUT) break;
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 132: {  // sigaltstack
      uint64_t n[3], old[3] = {t->alt_sp, t->alt_size ? 0 : 2, t->alt_size};
      if (a[0] && user_read(m, a[0], n, sizeof n)) { r = -EFAULT; break; }
      // (ss_flags: 0, SS_ONSTACK or SS_DISABLE, with SS_AUTODISARM or not, as Linux takes them; checked before
      // the old one is written, as Linux's)
      int mode = a[0] ? (int)n[1] & ~(int)0x80000000 : 0;
      if (a[0] && mode != 0 && mode != 1 && mode != 2) { r = -EINVAL; break; }
      // (a stack smaller than MINSIGSTKSZ, Linux's for the architecture: ENOMEM)
      if (a[0] && !((int)n[1] & 2) && n[2] < (is_x86 ? 2048u : 5120u)) { r = -ENOMEM; break; }
      if (a[1] && user_write(m, a[1], old, sizeof old)) { r = -EFAULT; break; }
      if (a[0]) {
        if ((int)n[1] & 2) t->alt_sp = t->alt_size = 0;
        else { t->alt_sp = n[0]; t->alt_size = n[2]; }
      }
      r = 0; break;
    }
    case 139: do_sigreturn(t); return 0;  // the registers are the interrupted ones
    case 118: case 119: case 120: case 121: case 122: case 123: case 125: case 126: case 127: case 274: case 275: r = do_sched(t, nr, a); break;  // (vm/sched.c)
    case 30: case 31: r = do_ioprio(t, nr, a); break;  // ioprio_set, ioprio_get (vm/sched.c)
    case 163: case 164: case 261: r = do_rlimit(t, nr, a); break;  // getrlimit, setrlimit, prlimit64 (vm/limits.c)
    case 228: case 229: case 230: case 231: case 284: r = do_mlock(t, nr, a); break;  // mlock, munlock, mlockall, munlockall, mlock2
    case 168: {  // getcpu: one node; the CPU from the thread, so per-CPU caches spread out (one its affinity allows)
      int ncpu = 1; size_t l = sizeof ncpu; sysctlbyname("hw.ncpu", &ncpu, &l, NULL, 0);
      uint32_t cpu = (uint32_t)(t->tid % (ncpu > 0 ? ncpu : 1));
      uint64_t aff = t->affinity;
      if (aff) {
        int k = t->tid % __builtin_popcountll(aff);
        while (k--) aff &= aff - 1;
        cpu = (uint32_t)__builtin_ctzll(aff);
      }
      r = a[0] ? user_write(m, a[0], &cpu, 4) : 0;
      if (!r && a[1]) r = user_write(m, a[1], &(uint32_t){0}, 4);
      break;
    }
    case 29: {  // ioctl: a terminal's (vm/tty.c); FIONREAD on an inotify fd is the size of its queued records
      a[1] = (uint32_t)a[1];  // (Linux's is an unsigned int: musl's int comes with its sign extended)
      if (a[1] == 0xc0686611) { r = vm_maps_query(t, (int)a[0], a[2]); break; }  // PROCMAP_QUERY
      if ((a[1] & 0xc000ffff) == 0xc000ff0b) { r = pidfd_info(t, (int)a[0], (a[1] >> 16) & 0x3fff, a[2]); break; }
      if (snd_ioctl(t, (int)a[0], a[1], a[2], &r)) break;
      if (gpu_ioctl(t, (int)a[0], a[1], a[2], &r)) break;  // the GPU's node, a sync file (vm/gpu.c)
      if ((uint32_t)a[1] >= 0xb701 && (uint32_t)a[1] <= 0xb704) {  // a namespace's (vm/procfs.c)
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h >= 0) href_get(h);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        int is_fd, ns = vm_ns_ioctl(m, h, (uint32_t)a[1], a[2], &r, &is_fd);
        pthread_mutex_lock(&proc_lock);
        href_put(h);
        if (ns && is_fd) r = fd_adopt(p, (int)r, 0);
        pthread_mutex_unlock(&proc_lock);
        if (!ns) r = -25;
        break;
      }
      if (a[1] == 0x5452 || a[1] == 0x8901 || a[1] == 0x8902 || a[1] == 0x8903 || a[1] == 0x8904) {
        // FIOASYNC, and FIOSETOWN, SIOCSPGRP, FIOGETOWN, SIOCGPGRP: O_ASYNC and the owner, the engine's (vm/fasync.c)
        int32_t v = 0;
        if (a[1] <= 0x8902 && user_read(m, a[2], &v, 4)) { r = -EFAULT; break; }
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h >= 0) href_get(h);
        if (h >= 0 && (a[1] == 0x8901 || a[1] == 0x8902)) r = fown_set(h, v < 0 ? 2 : 1, v < 0 ? -v : v);
        else if (h >= 0 && a[1] != 0x5452) { int ty, pid; fown_get(h, &ty, &pid); v = ty == 2 ? -pid : pid; r = 0; }
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        struct stat st;
        if (a[1] == 0x5452) {  // (a directory or a regular file: no input to tell of, ENOTTY, as Linux's without fasync)
          if (!sys_fd_fstat(h, &st) && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))) r = v ? -25 : 0;
          else { fasync_set(h, (int)a[0], v != 0); r = 0; }
        }
        if (r == 0 && (a[1] == 0x8903 || a[1] == 0x8904) && user_write(m, a[2], &v, 4)) r = -EFAULT;
        pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
        break;
      }
      if (a[1] == 0x8912) {  // SIOCGIFCONF on a socket: lo and eth0 as sys/file.c answers for them, a struct ifreq
                             // each; struct ifconf {int len; char *buf} read once, the buffer checked as it is used
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h >= 0) href_get(h);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        struct stat st;
        int sock = !fstat(h, &st) && S_ISSOCK(st.st_mode);
        pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
        if (!sock) { r = -ENOTTY; break; }
        int stride = compat ? 32 : 40;
        if (user_rw(m, a[2], compat ? 8 : 16, 1)) { r = -EFAULT; break; }
        struct { int32_t len, pad; uint64_t buf; } c;
        if (compat) {
          uint32_t in[2];
          if (user_read(m, a[2], in, sizeof in)) { r = -EFAULT; break; }
          c.len = (int32_t)in[0]; c.buf = in[1];
        } else if (user_read(m, a[2], &c, sizeof c)) { r = -EFAULT; break; }
        uint32_t ip = net_my_ip();
        int nif = ip ? 2 : 1, k = 0;
        if (!c.buf) c.len = nif * stride;
        else {
          int fits = c.len < 0 ? 0 : c.len / stride < nif ? c.len / stride : nif;
          if (fits && user_rw(m, c.buf, (uint64_t)fits * stride, 1)) { r = -EFAULT; break; }
          for (; k < fits; k++) {
            char ifr[40] = {0};
            strcpy(ifr, k ? "eth0" : "lo");
            *(uint16_t *)(ifr + 16) = 2;  // AF_INET
            *(uint32_t *)(ifr + 20) = htonl(k ? ip : 0x7f000001);
            if (user_write(m, c.buf + stride * (uint64_t)k, ifr, stride)) break;
          }
          if (k != fits) { r = -EFAULT; break; }
          c.len = k * stride;
        }
        r = user_write(m, a[2], &c.len, 4); break;
      }
      if (a[1] == 0x5421) {  // FIONBIO on an inotify or signalfd fd: its O_NONBLOCK, as F_SETFL's (the host pipe stays nonblocking);
        // the descriptor found and its flag set in one hold of proc_lock (no close and reuse of the number between)
        int32_t on;
        if (user_read(m, a[2], &on, 4)) { r = -EFAULT; break; }  // (copied with the page held: no munmap meanwhile)
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]), ino = h >= 0 ? vino_of(h) : -1, sfd = h >= 0 && ino < 0 ? vsfd_of(h) : -1;
        int *fl = ino >= 0 ? &vinos[ino].fl : sfd >= 0 ? &vsfds[sfd].fl : NULL;
        if (fl && on) __atomic_or_fetch(fl, 04000, __ATOMIC_RELAXED);
        else if (fl) __atomic_and_fetch(fl, ~04000, __ATOMIC_RELAXED);
        pthread_mutex_unlock(&proc_lock);
        if (fl) { r = 0; break; }
      }
      if (a[1] == 0x5452) {  // FIOASYNC: the descriptor (EBADF), then its int copied (EFAULT), as Linux's; an image's file too
        int32_t on;
        pthread_mutex_lock(&proc_lock);
        int h = call_dup_locked(fd_host(p, (int)a[0]));
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        if (user_read(m, a[2], &on, 4)) { r = -EFAULT; break; }
        r = sys_fioasync(h, on);
        break;
      }
      if (((a[1] >> 8) & 0xff) == 0x54) {
        pthread_mutex_lock(&proc_lock);
        int h = call_dup_locked(fd_host(p, (int)a[0]));
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -9; break; }
        if (vm_tty_ioctl(t, h, a[1], a[2], &r)) break;
      }
      pthread_mutex_lock(&proc_lock);
      int ino = a[1] == 0x541B ? vino_of(fd_host(p, (int)a[0])) : -1;
      pthread_mutex_unlock(&proc_lock);
      if (ino < 0) goto through;
      vino_t *v = &vinos[ino];
      pthread_mutex_lock(&v->lock);
      int total = 0;
      for (ino_ev_t *e = v->head; e; e = e->next) total += 16 + (e->name[0] ? (int)((strlen(e->name) + 1 + 15) & ~15ul) : 0);
      pthread_mutex_unlock(&v->lock);
      r = user_write(m, a[2], &total, 4); break;
    }
    case 26: r = ino_init(p, (int)a[0]); break;                                  // inotify_init1
    case 27: {  // inotify_add_watch
      char path[4096];
      r = user_str(m, a[1], path, sizeof path);
      if (!r) r = ino_add(p, (int)a[0], path, (uint32_t)a[2]);
      break;
    }
    case 28: r = ino_rm(p, (int)a[0], (int)a[1]); break;                         // inotify_rm_watch
    case 194: r = do_shmget((int)a[0], a[1], (int)a[2]); break;
    case 196: r = do_shmat(t, (int)a[0], a[1], (int)a[2]); break;
    case 197: r = do_shmdt(t, a[0]); break;
    case 195: r = do_shmctl((int)a[0], (int)a[1] & 0xff, a[2]); break;
    case 180: r = do_mq_open(p, a[0], (int)a[1], (uint32_t)a[2], a[3]); break;
    case 181: r = do_mq_unlink(a[0]); break;
    case 182: case 183: case 184: case 185: {  // mq_timedsend, mq_timedreceive, mq_notify, mq_getsetattr: on its host fd, pinned
      pthread_mutex_lock(&proc_lock);
      int h = fd_host(p, (int)a[0]);
      if (h >= 0) href_get(h);
      pthread_mutex_unlock(&proc_lock);
      if (h < 0) { r = -EBADF; break; }
      r = nr == 182 ? do_mq_timedsend(h, a[1], a[2], a[3], a[4]) : nr == 183 ? do_mq_timedreceive(h, a[1], a[2], a[3], a[4])
        : nr == 184 ? do_mq_notify(p, h, a[1]) : do_mq_getsetattr(h, a[1], a[2]);
      pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 186: r = do_msgget((int)a[0], (int)a[1]); break;
    case 187: r = do_msgctl((int)a[0], (int)a[1], a[2]); break;
    case 188: r = do_msgrcv((int)a[0], a[1], a[2], (int64_t)a[3], (int)a[4]); break;
    case 189: r = do_msgsnd((int)a[0], a[1], a[2], (int)a[3]); break;
    case 190: r = do_semget((int)a[0], (int)a[1], (int)a[2]); break;
    case 191: r = do_semctl((int)a[0], (int)a[1], (int)a[2], a[3]); break;
    case 192: r = do_semtimedop((int)a[0], a[1], a[2], a[3], 1); break;
    case 193: r = do_semtimedop((int)a[0], a[1], a[2], 0, 0); break;
    case 74: {  // signalfd4(fd, mask, size, flags): Linux's checks in its order (flags, size, mask, then the fd:
      // -1 a new one, another not open EBADF, one that is no signalfd EINVAL)
      uint64_t mask;
      if ((a[3] & ~(04000ull | 02000000ull)) || a[2] != 8) { r = -EINVAL; break; }
      if (user_read(m, a[1], &mask, 8)) { r = -EFAULT; break; }
      mask &= ~UNBLOCKABLE;
      pthread_mutex_lock(&proc_lock);
      if ((int)a[0] != -1) {
        int h = fd_host(p, (int)a[0]), i = h >= 0 ? vsfd_of(h) : -1;
        if (h < 0) r = -EBADF;
        else if (i < 0) r = -EINVAL; else { vsfds[i].mask = mask; r = a[0]; }
        pthread_mutex_unlock(&proc_lock);
        break;
      }
      int i, pp[2];
      for (i = 0; i < MAXSFD && vsfds[i].used; i++) {}
      if (i == MAXSFD || pipe(pp)) { pthread_mutex_unlock(&proc_lock); r = -24; break; }
      fcntl(pp[0], F_SETFL, O_NONBLOCK); fcntl(pp[1], F_SETFL, O_NONBLOCK);
      vsfds[i].used = 1; vsfds[i].rfd = pp[0]; vsfds[i].wfd = pp[1]; vsfds[i].p = p; vsfds[i].mask = mask; vsfds[i].fl = a[3] & 04000;
      r = fd_install(p, pp[0], 0, (a[3] & 02000000) != 0);
      if (r < 0) { close(pp[0]); close(pp[1]); vsfds[i].used = 0; pthread_mutex_unlock(&proc_lock); break; }  // (EMFILE)
      hrefs[pp[0]] = 1;
      if (((t->pending | p->pending) & mask)) { char b = 1; if (write(pp[1], &b, 1)) {} }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 113: {  // clock_gettime: the vDSO's clocks from its lines (vm/vdso.c), as the vDSO reads them
      uint64_t ns;
      int lid = (int)a[0];  // (a clockid_t: the register's upper half is not the caller's, as Linux's int argument)
      if ((r = cpu_clock_check(p, lid))) break;
      if (!vdso_now(lid, &ns)) { int64_t ts[2] = {(int64_t)(ns / 1000000000), (int64_t)(ns % 1000000000)}; r = user_write(m, a[1], ts, sizeof ts); break; }
      int64_t cpu = cpu_clock_ns(t, lid);
      if (cpu >= 0) { int64_t ts[2] = {cpu / 1000000000, cpu % 1000000000}; r = user_write(m, a[1], ts, sizeof ts) ? -EFAULT : 0; break; }
      clockid_t id = linux_clock_mac(lid);
      struct timespec ts;
      r = clock_gettime(id, &ts) < 0 ? -sys_lerr(errno) : user_write(m, a[1], &ts, sizeof ts);
      break;
    }
    case 114: {  // clock_getres
      struct timespec ts = {0, 1000};
      if ((r = cpu_clock_check(p, (int)a[0]))) break;
      r = a[1] ? user_write(m, a[1], &ts, sizeof ts) : 0;
      break;
    }
    case 58: r = dkl_cap(&t->caps, 26) ? 0 : -EPERM; break;  // vhangup: CAP_SYS_TTY_CONFIG's (no terminal of its to hang up)
    case 170: {  // settimeofday: Linux's checks (the time read, its microseconds in range, CAP_SYS_TIME); the Mac's
      // clock is not the container's to set (EPERM, as a container without CAP_SYS_TIME has)
      int64_t tv[2];
      if (a[0] && user_read(m, a[0], tv, sizeof tv)) { r = -EFAULT; break; }
      if (a[1] && user_ok(m, a[1], 8)) { r = -EFAULT; break; }
      r = a[0] && (tv[1] < 0 || tv[1] >= 1000000) ? -EINVAL : -EPERM;
      break;
    }
    case 213: case 451: {  // readahead (a regular file's: nothing to do), cachestat (a regular file's pages all
      // cached, none dirty: the Mac's cache is not looked into)
      pthread_mutex_lock(&proc_lock);
      int h = fd_host(p, (int)a[0]);
      if (h >= 0 && h < HREF_MAX && hopath[h]) h = -1;  // (O_PATH: EBADF)
      if (h >= 0) href_get(h);
      pthread_mutex_unlock(&proc_lock);
      if (h < 0) { r = -EBADF; break; }
      struct stat st;
      int reg = !fstat(h, &st) && S_ISREG(st.st_mode);
      pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
      if (nr == 213) { r = reg ? 0 : -EINVAL; break; }
      uint64_t range[2], out[5] = {0};
      if (a[3]) { r = -EINVAL; break; }
      if (user_read(m, a[1], range, sizeof range)) { r = -EFAULT; break; }
      if (reg && (uint64_t)st.st_size > range[0]) {
        uint64_t end = (uint64_t)st.st_size;
        if (range[1] && range[1] < end - range[0]) end = range[0] + range[1];
        out[0] = (end + 4095) / 4096 - range[0] / 4096;
      }
      r = user_write(m, a[2], out, sizeof out) ? -EFAULT : 0;
      break;
    }
    case 53: a[3] = 0; sys_nofollow = 0; goto through;  // fchmodat has no AT_EMPTY_PATH flags
    case 437: {  // openat2: struct open_how's checks as Linux's (its size, flags, mode, resolve), then openat; of
      // resolve's restrictions RESOLVE_BENEATH (no absolute path, no "..": EXDEV), RESOLVE_IN_ROOT (an absolute path
      // taken from the directory) and RESOLVE_NO_SYMLINKS (for the last component: O_NOFOLLOW) are kept
      uint64_t how[3], size = a[3];
      if (size < 24) { r = -EINVAL; break; }
      if (size > PG) { r = -7; break; }  // (Linux's E2BIG)
      if (user_read(m, a[2], how, sizeof how)) { r = -EFAULT; break; }
      uint8_t rest[64];
      r = 0;
      for (uint64_t k = 24; k < size && !r; k += sizeof rest) {  // a bigger struct's tail: zero, or E2BIG
        uint64_t n = size - k < sizeof rest ? size - k : sizeof rest;
        if (user_read(m, a[2] + k, rest, n)) { r = -EFAULT; break; }
        for (uint64_t j = 0; j < n; j++) if (rest[j]) { r = -7; break; }
      }
      if (r) break;
      uint64_t fl = is_x86 ? x86_oflags(how[0]) : how[0], mode = how[1], res = how[2];
      const uint64_t valid = 03 | 0100 | 0200 | 0400 | 01000 | 02000 | 04000 | 04010000 | 020000 | 040000 | 0100000 | 0200000 |
                             0400000 | 01000000 | 02000000 | 010000000 | 020000000;
      if ((fl >> 32) || (fl & ~valid)) { r = -EINVAL; break; }
      if ((fl & (0100 | 020000000)) ? (mode & ~07777ull) != 0 : mode != 0) { r = -EINVAL; break; }
      if ((res & ~0x3full) || (res & 0x18) == 0x18) { r = -EINVAL; break; }
      if ((fl & 010000000) && (fl & ~(010000000ull | 040000 | 0100000 | 02000000))) { r = -EINVAL; break; }  // O_PATH's few
      if (res & 0x1f) {  // the path walked here, as resolve has it, and opened by where it led
        static __thread char resolved[4096];
        char g[4096], dir[4096];
        int e = user_str(m, a[1], g, sizeof g);
        if (e) { r = e; break; }
        if (!g[0]) { r = -ENOENT; break; }
        if ((int)a[0] == -100) {
          if (task_fs(t)->gcwd[0] == '/') strlcpy(dir, task_fs(t)->gcwd, sizeof dir);
          else sys_host_to_guest(task_fs(t)->cwd, dir, sizeof dir);
        } else {
          pthread_mutex_lock(&proc_lock);
          int h = fd_host(p, (int)a[0]);
          if (h >= 0) href_get(h);
          pthread_mutex_unlock(&proc_lock);
          struct stat st;
          int bad = h < 0 ? -EBADF : sys_fd_fstat(h, &st) ? -EBADF : !S_ISDIR(st.st_mode) ? -ENOTDIR : 0;  // (sys/'s: an image's file too)
          if (!bad && sys_fd_guest(h, dir, sizeof dir)) dir[0] = 0;  // (no guest path for it: a name store's directory)
          if (h >= 0) { pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock); }
          if (bad && !(g[0] == '/' && !(res & 0x18))) { r = bad; break; }
          if (bad) strlcpy(dir, "/", sizeof dir);
        }
        if (dir[0]) {
          if ((r = resolve_walk(dir, g, res, (fl & 0100000) != 0, resolved, sizeof resolved))) break;
          sys_path_override = resolved;
          a[0] = (uint64_t)-100;
        } else if (res & 0x18) {  // a directory walked from without its path: the name alone looked at, opened from it
          if (g[0] == '/' && (res & 8)) { r = -18; break; }
          int up = 0;
          for (char *q = g; *q && !up; q = strchr(q, '/') ? strchr(q, '/') + 1 : q + strlen(q))
            up = q[0] == '.' && q[1] == '.' && (!q[2] || q[2] == '/');
          if (up && (res & 8)) { r = -18; break; }
          uint64_t k = 0;
          while (g[k] == '/') k++;
          if (g[k]) a[1] += k;  // (IN_ROOT: an absolute name from the directory)
        }
      }
      if (res & 4) fl |= 0100000;  // RESOLVE_NO_SYMLINKS
      a[2] = fl; a[3] = mode;
      nr = 56; a[8] = 56;
      goto through;
    }
    case 452:  // fchmodat2: fchmodat with flags (AT_SYMLINK_NOFOLLOW: EOPNOTSUPP for a symlink, as Linux's)
      if (a[3] & ~0x1100ull) { r = -EINVAL; break; }
      sys_nofollow = (a[3] & 0x100) != 0;
      nr = 53; a[8] = 53;
      goto through;
    case 169: {  // gettimeofday
      uint64_t ns;
      vdso_now(0, &ns);  // (CLOCK_REALTIME's line, as the vDSO's gettimeofday)
      int64_t out[2] = {(int64_t)(ns / 1000000000), (int64_t)(ns % 1000000000 / 1000)}, tz = 0;
      r = a[0] ? user_write(m, a[0], out, sizeof out) : 0;
      if (!r && a[1]) r = user_write(m, a[1], &tz, sizeof tz);
      break;
    }
    case 102: case 103: {  // getitimer, setitimer
      int64_t nv[4], ov[4];
      uint64_t in = nr == 103 ? a[1] : 0, out = nr == 103 ? a[2] : a[1];
      if (in && user_read(m, in, nv, sizeof nv)) { r = -EFAULT; break; }
      r = do_setitimer(p, (int)a[0], in ? nv : NULL, ov);
      if (!r && (out || nr == 102)) r = user_write(m, out, ov, sizeof ov);
      break;
    }
    case 107: {  // timer_create(clock, sigevent, &id)
      int notify = 0, signo = 14, tid = t->tid; uint64_t value = 0;
      if (a[1]) {
        size_t width = compat ? 4 : 8;
        int32_t ev[3];
        if (user_read(m, a[1], &value, width) || user_read(m, a[1] + width, ev, sizeof ev)) { r = -EFAULT; break; }
        signo = ev[0]; notify = ev[1]; if (notify == 4) tid = ev[2];
      }
      // (SIGEV_SIGNAL, SIGEV_NONE, SIGEV_THREAD_ID; SIGEV_THREAD as SIGEV_SIGNAL, as Linux's: what libc does with it is its own)
      int clk = (int)a[0];
      if (cpu_clock_check(p, clk)) { r = -EINVAL; break; }
      if (clk == 4 || clk == 5 || clk == 6) { r = -95; break; }  // EOPNOTSUPP: the raw and coarse ones: clocks without timers
      if ((notify != 0 && notify != 1 && notify != 2 && notify != 4) || (notify != 1 && (signo < 1 || signo > 64))) { r = -EINVAL; break; }
      if (clk == 8 || clk == 9) { r = -95; break; }  // EOPNOTSUPP: the alarm ones: no RTC to wake the machine, as on a VM without one
      if (notify == 4) {
        pthread_mutex_lock(&proc_lock);
        int mine = 0;
        tid = guest_pid_global_locked(p, tid);
        for (vtask_t *k = p->tasks; k; k = k->next) mine |= k->tid == tid && !k->dead;
        pthread_mutex_unlock(&proc_lock);
        if (!mine) { r = -EINVAL; break; }
      }
      pthread_mutex_lock(&proc_lock);
      int i = vtimer_new(p, notify, signo, tid, a[1] ? value : 0);
      if (i >= 0 && !a[1]) vtimers[i].value = i;
      if (i >= 0) {
        vtimers[i].clock = clk;
        vtimers[i].cpu_tid = clk == 3 ? t->tid : clk < 0 && (clk & 4) ? (~(clk >> 3) ? ~(clk >> 3) : t->tid) : 0;
      }
      r = i < 0 ? i : user_write(m, a[2], &i, 4);
      if (i >= 0 && r) vtimer_free(i);
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 110: case 108: {  // timer_settime(id, flags, new, old), timer_gettime(id, cur)
      int i = (int)a[0];
      pthread_mutex_lock(&proc_lock);
      if (i < 0 || i >= MAXVTIMERS || !vtimers[i].used || vtimers[i].p != p) { pthread_mutex_unlock(&proc_lock); r = -EINVAL; break; }
      uint64_t oiv = 0, oleft = 0;
      uint64_t out = nr == 108 ? a[1] : a[3];
      if (nr == 110) {
        int64_t nv[4];
        if (!a[2]) { pthread_mutex_unlock(&proc_lock); r = -EINVAL; break; }  // no new setting: EINVAL, as Linux's
        if (user_read(m, a[2], nv, sizeof nv)) { pthread_mutex_unlock(&proc_lock); r = -EFAULT; break; }
        if (nv[0] < 0 || nv[1] < 0 || nv[1] >= 1000000000 || nv[2] < 0 || nv[3] < 0 || nv[3] >= 1000000000) { pthread_mutex_unlock(&proc_lock); r = -EINVAL; break; }
        uint64_t value = nv[2] * 1000000000ull + nv[3], iv = nv[0] * 1000000000ull + nv[1], missed = 0;
        if (value && (a[1] & 1)) {  // TIMER_ABSTIME, against the timer's clock as clock_gettime reads it (one long past: its periods since, overruns)
          uint64_t now;
          if (vdso_now(vtimers[i].clock, &now)) now = vtimer_clock_now(&vtimers[i]);
          if (value <= now && iv) missed = (now - value) / iv;
          value = value > now ? value - now : 1;
        }
        vtimer_set(i, value, iv, &oiv, &oleft);
        vtimers[i].overrun_acc = missed;
      } else { uint64_t now = mono_ns(); oiv = vtimers[i].interval_ns; oleft = vtimers[i].expires_ns > now ? vtimers[i].expires_ns - now : 0; }
      pthread_mutex_unlock(&proc_lock);
      uint64_t ov[4] = {oiv / 1000000000, oiv % 1000000000, oleft / 1000000000, oleft % 1000000000};
      r = out || nr == 108 ? user_write(m, out, ov, sizeof ov) : 0;
      break;
    }
    case 109: {  // timer_getoverrun: the last signal's count
      int i = (int)a[0];
      pthread_mutex_lock(&proc_lock);
      r = i < 0 || i >= MAXVTIMERS || !vtimers[i].used || vtimers[i].p != p ? -EINVAL : vtimers[i].overrun_last;
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 111: {
      pthread_mutex_lock(&proc_lock);
      int i = (int)a[0];
      if (i < 0 || i >= MAXVTIMERS || !vtimers[i].used || vtimers[i].p != p) r = -EINVAL; else { vtimer_free(i); r = 0; }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 17: {  // getcwd
      char g[4096];
      if (task_fs(t)->gcwd[0] == '/') strlcpy(g, task_fs(t)->gcwd, sizeof g);
      else sys_host_to_guest(task_fs(t)->cwd, g, sizeof g);
      if (sys_root_view(g)) {  // (outside its root: as Linux says it, no path to be used)
        char was[4096];
        strcpy(was, g);
        if (snprintf(g, sizeof g, "(unreachable)%s", was) >= (int)sizeof g) { r = -36; break; }
      }
      size_t n = strlen(g) + 1;
      if (n > a[1]) { r = -34; break; }
      r = user_write(m, a[0], g, n) ? -EFAULT : (int64_t)n; break;
    }
    case 153: case 165: {  // times, getrusage: the process's own threads' CPU time (vm/cputime.c), its children's
      // as its waits took them in; getrusage's RUSAGE_THREAD the caller's alone; the rest the host's (maxrss)
      if (nr == 165 && (int)a[0] != 0 && (int)a[0] != -1 && (int)a[0] != 1) { r = -EINVAL; break; }
      uint64_t c4[4];
      pthread_mutex_lock(&proc_lock);
      proc_cpu_locked(p, c4);
      pthread_mutex_unlock(&proc_lock);
      if (nr == 153) {
        struct tms h;
        clock_t up = times(&h);
        int64_t o[4] = {(int64_t)(c4[0] / 10000000), (int64_t)(c4[1] / 10000000), (int64_t)(c4[2] / 10000000), (int64_t)(c4[3] / 10000000)};
        r = a[0] && user_write(m, a[0], o, sizeof o) ? -EFAULT : (int64_t)up;  // (an i386 program's: vm/i386.c's)
        break;
      }
      uint64_t u = c4[0], s = c4[1];
      if ((int)a[0] == -1) { u = c4[2]; s = c4[3]; }
      if ((int)a[0] == 1) { u = s = 0; cpu_thread_add(t->mport, &u, &s); }
      int64_t o[18];
      rusage_words(o, u, s, (int)a[0] == -1);
      r = user_write(m, a[1], o, sizeof o) ? -EFAULT : 0;
      break;
    }
    case 39: case 40:  // umount2, mount
      r = gm_mount(nr, a);
      break;
    case 428: case 429: case 430: case 431: case 432: case 433: case 442: {
      uint64_t args[6]; memcpy(args, a, sizeof args);
      int pinned[2], npin = 0, bad_aux = 0;
      if (nr != 430) {
        pthread_mutex_lock(&proc_lock);
        int set_fd = nr == 431 && (unsigned)args[1] == 5 && (int)args[4] >= 0;
        int which[2] = {0, set_fd ? 4 : 2}, count = nr == 429 || set_fd ? 2 : 1;
        for (int i = 0; i < count; i++) {
          int k = which[i], fd = (int)args[k];
          if (fd == -100 && nr != 431 && nr != 432) continue;
          int h = fd_host(p, fd);
          if (h >= 0) { href_get(h); pinned[npin++] = h; }
          else if (k == 4) bad_aux = 1;
          args[k] = (uint64_t)(int64_t)h;
        }
        pthread_mutex_unlock(&proc_lock);
      }
      r = bad_aux && args[2] && !args[3] ? -EBADF : gm_mount_api(nr, args);
      pthread_mutex_lock(&proc_lock);
      while (npin) href_put(pinned[--npin]);
      if (r >= 0 && (nr == 428 || nr == 430 || nr == 432 || nr == 433)) {
        int h = (int)r;
        r = fd_adopt(p, h, 0);
        if (r >= 0 && (nr == 428 || nr == 432)) hopath[h] = 010000000;
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 41: case 49: case 50: case 51:
      r = change_directory(t, nr, a);
      break;
    case 23: case 24: {  // dup, dup3 (its flags and the same fd twice looked at first, as Linux's)
      if (nr == 24 && ((a[2] & ~0x80000ull) || (int)a[0] == (int)a[1])) { r = -EINVAL; break; }
      pthread_mutex_lock(&proc_lock);
      int h = fd_host(p, (int)a[0]);
      if (h < 0) r = -9;
      else if (nr == 23) r = fd_install(p, h, 0, 0);
      else if ((uint64_t)a[1] >= FD_MAX) r = -9;
      else r = fd_install_at(p, h, (int)a[1], (a[2] & 0x80000) != 0);
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 32: r = reclock_flock(t, (int)a[0], (int)a[1]); break;  // flock: the engine's (vm/reclock.c)
    case 57: {  // close
      pthread_mutex_lock(&proc_lock);
      int h = fd_host(p, (int)a[0]);
      if (h >= 0) fd_drop(p, (int)a[0]);
      pthread_mutex_unlock(&proc_lock);
      r = h < 0 ? -9 : 0;
      break;
    }
    case 436: {  // close_range (CLOSE_RANGE_UNSHARE: a table shared with another process, CLONE_FILES's, copied first)
      if ((uint32_t)a[0] > (uint32_t)a[1] || (a[2] & ~6ull)) { r = -EINVAL; break; }
      pthread_mutex_lock(&proc_lock);
      if ((a[2] & 2) && p->files->users > 1) { files_t *f = files_dup(p->files); p->files->users--; p->files = f; }
      for (uint64_t g = a[0]; g <= a[1] && g < (uint64_t)p->files->n; g++) {
        int h = p->files->host[g];
        if (h < 0) continue;
        if (a[2] & 4) p->files->cloexec[g] = 1; else fd_drop(p, (int)g);
      }
      pthread_mutex_unlock(&proc_lock);
      r = 0; break;
    }
    case 63: {  // read: a signalfd's records come from the pending signals; the terminal's stop a background group
      pthread_mutex_lock(&proc_lock);
      int ino = vino_of(fd_host(p, (int)a[0]));
      if (ino >= 0) {
        // the instance held while the read waits, as Linux's fdget holds the file: a close by another thread
        // meanwhile drops the descriptor, not the instance under the read (its pipe, its slot)
        int h = fd_host(p, (int)a[0]);
        href_get(h);
        pthread_mutex_unlock(&proc_lock);
        r = ino_read(t, ino, a[1], a[2]);
        pthread_mutex_lock(&proc_lock);
        href_put(h);
        pthread_mutex_unlock(&proc_lock);
        break;
      }
      int i = vsfd_of(fd_host(p, (int)a[0]));
      if (i < 0) { pthread_mutex_unlock(&proc_lock); goto dumpio; }
      if (a[2] < 128) { pthread_mutex_unlock(&proc_lock); r = -EINVAL; break; }
      for (;;) {
        uint64_t hit = (t->pending | p->pending) & vsfds[i].mask;
        size_t n = 0;
        int fault = 0;
        while (hit && n + 128 <= a[2]) {
          if (user_ok(m, a[1] + n, 128)) { fault = 1; break; }
          int sig = __builtin_ctzll(hit) + 1;
          hit &= ~SIGBIT(sig);
          struct sinfo si = sig_take_locked(t, sig);
          uint8_t rec[128];
          sig_ssi(rec, sig, &si);
          if (user_write(m, a[1] + n, rec, 128)) { fault = 1; break; }
          n += 128;
        }
        if (n) {
          char d[64];
          while (read(vsfds[i].rfd, d, sizeof d) > 0) {}
          if ((t->pending | p->pending) & vsfds[i].mask) { char b = 1; if (write(vsfds[i].wfd, &b, 1)) {} }
          r = n; break;
        }
        if (fault) { r = -EFAULT; break; }
        if (__atomic_load_n(&vsfds[i].fl, __ATOMIC_RELAXED) & 04000) { r = -11; break; }
        if (deliverable(t) || t->dead) { r = -4; break; }
        sleep_wait(&proc_cond, &proc_lock, NULL);
      }
      pthread_mutex_unlock(&proc_lock);
      break;
    }
    case 72: {  // pselect6: the sets hold guest fd numbers, so it is a poll of their host fds
      int timeval = is_x86 && x86_nr == 23;
      int nfds = (int)a[0];
      if (nfds < 0 || nfds > 1024) { r = -EINVAL; break; }
      uint64_t bits[3][16], *sets[3] = {NULL};
      size_t bytes = ((nfds + 63) / 64) * 8;
      r = 0;
      for (int k = 0; k < 3; k++) if (a[k + 1]) {
        sets[k] = bits[k];
        if (user_read(m, a[k + 1], sets[k], bytes)) { r = -EFAULT; break; }
      }
      if (r) break;
      int64_t ts[2] = {0, 0};
      if (a[4]) {
        if (user_read(m, a[4], ts, sizeof ts)) { r = -EFAULT; break; }
        if (timeval) {
          if (ts[1] < 0 || ts[0] < 0 || ts[0] > INT64_MAX - ts[1] / 1000000) { r = -EINVAL; break; }
          ts[0] += ts[1] / 1000000;
          ts[1] = ts[1] % 1000000 * 1000;
        }
        if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000) { r = -EINVAL; break; }
      }
      struct pollfd pf[1024]; int gfd[1024], n = 0;
      pthread_mutex_lock(&proc_lock);
      int bad = 0;
      for (int g = 0; g < nfds; g++) {
        short ev = 0;
        if (sets[0] && (sets[0][g / 64] >> (g % 64) & 1)) ev |= POLLIN;
        if (sets[1] && (sets[1][g / 64] >> (g % 64) & 1)) ev |= POLLOUT;
        if (sets[2] && (sets[2][g / 64] >> (g % 64) & 1)) ev |= POLLPRI;
        if (!ev) continue;
        int h = fd_host(p, g);
        if (h < 0) { bad = 1; break; }
        pf[n].fd = h; pf[n].events = ev; pf[n].revents = 0; gfd[n++] = g;
      }
      if (!bad) for (int i = 0; i < n; i++) href_get(pf[i].fd);
      pthread_mutex_unlock(&proc_lock);
      if (bad) { r = -9; break; }
      int ms = a[4] && !ts[0] && !ts[1] ? 0 : -1;
      // a signal pending as it starts (its mask's in force): a look at the fds, then EINTR if none is ready,
      // as Linux's do_select
      pthread_mutex_lock(&proc_lock);
      int pend = deliverable(t) || t->dead;
      pthread_mutex_unlock(&proc_lock);
      static const int64_t zero[2] = {0, 0};
      if (pend) ms = 0;
      uint64_t t0 = mono_ns();
      if (ms) park_keep(t);
      int got = sys_poll_each(pf, n, !ms, pend ? zero : a[4] ? ts : NULL);
      int e = errno;
      pthread_mutex_lock(&proc_lock);
      for (int i = 0; i < n; i++) href_put(pf[i].fd);
      pthread_mutex_unlock(&proc_lock);
      if (pend && got == 0) {
        if (a[4]) timeout_left(m, a[4], ts, 0, 0, timeval);
        r = -4;
        break;
      }
      uint64_t t1 = mono_ns();  // (before unpark, which may wait for a vCPU: not the call's time)
      if (ms) unpark(t);
      if (a[4]) timeout_left(m, a[4], ts, t1 - t0, got == 0, timeval);
      if (got < 0) { r = -sys_lerr(e); break; }
      memset(bits, 0, sizeof bits);
      r = 0;
      for (int i = 0; i < n; i++) {  // (each set only the fds it asked about: an error is told whatever was asked)
        int g = gfd[i];
        if ((pf[i].events & POLLIN) && (pf[i].revents & (POLLIN | POLLHUP | POLLERR))) { sets[0][g / 64] |= 1ull << (g % 64); r++; }
        if ((pf[i].events & POLLOUT) && (pf[i].revents & (POLLOUT | POLLERR))) { sets[1][g / 64] |= 1ull << (g % 64); r++; }
        if ((pf[i].events & POLLPRI) && (pf[i].revents & POLLPRI)) { sets[2][g / 64] |= 1ull << (g % 64); r++; }
      }
      for (int k = 0; k < 3; k++)
        if (sets[k] && user_write(m, a[k + 1], sets[k], bytes)) { r = -EFAULT; break; }
      break;
    }
    case 25:  // fcntl: F_DUPFD and F_DUPFD_CLOEXEC make guest numbers
      if ((int)a[1] == 5 || (int)a[1] == 6 || (int)a[1] == 7 || (int)a[1] == 36 || (int)a[1] == 37 || (int)a[1] == 38) {  // record locks: the engine's (vm/reclock.c; the command an int, as Linux takes it)
        r = reclock_fcntl(t, (int)a[0], (int)a[1], a[2]);
        break;
      }
      if (a[1] == 4 || (a[1] >= 8 && a[1] <= 11) || a[1] == 15 || a[1] == 16 || a[1] == 1026 || (a[1] >= 1031 && a[1] <= 1034)) {
        pthread_mutex_lock(&proc_lock);  // (an O_PATH descriptor takes none of these: EBADF, as opath_takes has the rest)
        int h = fd_host(p, (int)a[0]), path = h >= 0 && h < HREF_MAX && hopath[h];
        pthread_mutex_unlock(&proc_lock);
        if (path) { r = -9; break; }
      }
      if (a[1] == 1031 || a[1] == 1032) {  // F_SETPIPE_SZ, F_GETPIPE_SZ: a signalfd or inotify fd is no pipe (EBADF),
        pthread_mutex_lock(&proc_lock);     // whatever its host fd is; a pipe's: sys/dispatch.c
        int h = fd_host(p, (int)a[0]), other = h >= 0 && (vsfd_of(h) >= 0 || vino_of(h) >= 0);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0 || other) { r = -9; break; }
      }
      if (a[1] == 8 || a[1] == 9 || a[1] == 15 || a[1] == 16) {  // F_SETOWN, F_GETOWN, F_SETOWN_EX, F_GETOWN_EX (vm/fasync.c)
        int32_t ex[2] = {0, 0};
        if (a[1] == 15 && user_read(m, a[2], ex, sizeof ex)) { r = -EFAULT; break; }
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]), ty, pid;
        if (h < 0) r = -9;
        else if (a[1] == 8) r = (int32_t)a[2] == INT32_MIN ? -EINVAL : fown_set(h, (int32_t)a[2] < 0 ? 2 : 1, abs((int32_t)a[2]));
        else if (a[1] == 15) r = fown_set(h, ex[0], ex[1]);
        else { fown_get(h, &ty, &pid); r = a[1] == 9 ? (ty == 2 ? -pid : pid) : 0; ex[0] = pid ? ty : 1; ex[1] = pid; }
        pthread_mutex_unlock(&proc_lock);
        if (r == 0 && a[1] == 16 && user_write(m, a[2], ex, sizeof ex)) r = -EFAULT;
        break;
      }
      if (a[1] == 1033 || a[1] == 1034) {  // F_ADD_SEALS, F_GET_SEALS: a memfd's (sys/path.c)
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h >= 0) href_get(h);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -9; break; }
        r = a[1] == 1034 ? memfd_seals(h) : memfd_seal_add(h, (unsigned)a[2], file_shared_writable);
        pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
        break;
      }
      if (a[1] == 1028) {  // F_CREATED_QUERY: whether the open that made this descriptor made its file
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        pthread_mutex_unlock(&proc_lock);
        r = h < 0 ? -9 : h < HREF_MAX && hmade[h];
        break;
      }
      if (a[1] == 10 || a[1] == 11 || a[1] == 1026) {  // F_SETSIG, F_GETSIG (the signal a descriptor's notices send), F_NOTIFY
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0 || h >= HREF_MAX) r = -9;
        else if (a[1] == 11) r = hsig[h];
        else if (a[1] == 10) { if (a[2] > 64) r = -EINVAL; else { hsig[h] = (uint8_t)a[2]; r = 0; } }
        else r = dn_notify(p, (int)a[0], h, (uint32_t)a[2]);
        break;
      }
      if (a[1] == 0 || a[1] == 1030) {
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h < 0) r = -9;
        else r = fd_install(p, h, (int)a[2], a[1] == 1030);
        pthread_mutex_unlock(&proc_lock);
        break;
      }
      if (a[1] == 1 || a[1] == 2) {  // F_GETFD, F_SETFD: the guest fd's own flag
        pthread_mutex_lock(&proc_lock);
        int g = (int)a[0];
        if (fd_host(p, g) < 0) r = -9;
        else if (a[1] == 1) r = p->files->cloexec[g];
        else { p->files->cloexec[g] = a[2] & 1; r = 0; }
        pthread_mutex_unlock(&proc_lock);
        break;
      }
      // F_GETFL, F_SETFL on an inotify or signalfd fd: its status flags are the guest's own (the host pipe behind
      // it never blocks): what F_SETFL keeps on Linux (arm64's O_APPEND, O_NOATIME, O_NONBLOCK; O_DIRECT is
      // EINVAL, as neither can take it; O_NOATIME root's only; O_ASYNC never set, as no SIGIO comes of either here), and the access
      // mode Linux gives it (inotify O_RDONLY, signalfd O_RDWR)
      if (a[1] == 3 || a[1] == 4) {
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]), ino = h >= 0 ? vino_of(h) : -1, sfd = h >= 0 && ino < 0 ? vsfd_of(h) : -1;
        if (a[1] == 3 && h >= 0 && h < HREF_MAX && hopath[h]) {
          r = hopath[h];
          pthread_mutex_unlock(&proc_lock);
          break;
        }
        int *fl = ino >= 0 ? &vinos[ino].fl : sfd >= 0 ? &vsfds[sfd].fl : NULL, *pfl = !fl && h >= 0 ? pidfd_fl(h) : NULL;
        if (pfl) { fl = pfl; sfd = 0; }  // (a pidfd's: O_RDWR, as a signalfd's)
        if (fl && a[1] == 3) r = __atomic_load_n(fl, __ATOMIC_RELAXED) | (sfd >= 0 ? 02 : 0);
        else if (fl && (a[2] & 0200000)) r = -EINVAL;
        else if (fl && (a[2] & 01000000) && !(__atomic_load_n(fl, __ATOMIC_RELAXED) & 01000000) && t->ids.fs_uid) r = -EPERM;  // O_NOATIME added: the owner (root) or CAP_FOWNER only (the fs uid's, as Linux's)
        else if (fl) { __atomic_store_n(fl, (int)(a[2] & (02000 | 01000000 | 04000)), __ATOMIC_RELAXED); r = 0; }
        pthread_mutex_unlock(&proc_lock);
        if (fl) break;
      }
      goto through;  // (not into getsockopt's case below)
    // reads and writes on a coredump_filter: its process's filter as it is now read, and set by each write, as
    // Linux's are (read, write, readv, writev, pread64, pwrite64, preadv, pwritev, preadv2, pwritev2)
    case 64: case 65: case 66: case 67: case 68: case 69: case 70: case 286: case 287:  // (read comes here from its own)
    dumpio:
      if (vm_mem_io(t, nr, a, &r)) break;
      if (__atomic_load_n(&proc_dump_fds, __ATOMIC_RELAXED)) {
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]), handled = h >= 0 && h < HREF_MAX && proc_dump_fd[h];
        if (handled) r = hopath[h] ? -EBADF : dump_io(m, h, nr, a);
        pthread_mutex_unlock(&proc_lock);
        if (handled) break;
      }
      goto through;
    case 46: case 47:  // ftruncate, fallocate of a kernfs control file
      if (vm_cgroup_fd(t, (int)a[0]) || user_map_fd(t, (int)a[0])) { r = -EINVAL; break; }
      goto through;
    case 71: case 76: case 285:  // sendfile, splice, copy_file_range from one of vm_mem_io's
      if (vm_mem_source(t, (int)a[nr == 71 ? 1 : 0]) || vm_cgroup_fd(t, (int)a[nr == 71 ? 0 : 2]) ||
          user_map_fd(t, (int)a[nr == 71 ? 1 : 0]) || user_map_fd(t, (int)a[nr == 71 ? 0 : 2])) { r = -EINVAL; break; }
      goto through;
    case 209:  // getsockopt(SOL_SOCKET, SO_PEERCRED): the peer's credentials as dockless noted them (vm/peercred.c)
      if (a[1] == 1 && a[2] == 17) {
        if (user_rw(m, a[4], 4, 1)) { r = -EFAULT; break; }
        int32_t len, cred[3];
        if (user_read(m, a[4], &len, 4)) { r = -EFAULT; break; }
        if (len < 0) { r = -EINVAL; break; }
        if (len > 12) len = 12;
        if (len && user_rw(m, a[3], (uint64_t)len, 1)) { r = -EFAULT; break; }
        pthread_mutex_lock(&proc_lock);
        int h = fd_host(p, (int)a[0]);
        if (h >= 0) href_get(h);
        pthread_mutex_unlock(&proc_lock);
        if (h < 0) { r = -EBADF; break; }
        r = peercred_get(h, cred);
        pthread_mutex_lock(&proc_lock); href_put(h); pthread_mutex_unlock(&proc_lock);
        if (!r && (user_write(m, a[3], cred, (size_t)len) || user_write(m, a[4], &len, 4))) r = -EFAULT;
        break;
      }
      goto through;
    default: through: {
      uint64_t saved[6];
      memcpy(saved, a, sizeof saved);
      int pinned[6], npin = 0, full = 0;
      if (nr == 22 || nr == 441) {  // epoll waits: the timeout and maxevents come before the fd, as Linux checks them
        int64_t ts[2];
        if (nr == 441 && a[3] && user_read(m, a[3], ts, sizeof ts)) { r = -EFAULT; break; }
        if ((nr == 441 && a[3] && (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000)) || (int)a[2] <= 0) { r = -EINVAL; break; }
      }
      if (nr >= 0 && nr < 460 && fdargs[nr]) {
        pthread_mutex_lock(&proc_lock);
        int bad = 0;
        for (int k = 0; k < 6; k++) {
          if (!(fdargs[nr] & (1 << k))) continue;
          int g = (int)a[k];
          // (a negative one: AT_FDCWD, or a dirfd an absolute path does without; EBADF where none is a dirfd:
          // timerfd_settime and gettime, epoll_ctl and its waits, sendfile, splice, copy_file_range)
          if (g < 0 && (nr == 86 || nr == 87 || nr == 21 || nr == 22 || nr == 441 || nr == 71 || nr == 76 || nr == 285)) { bad = 1; continue; }
          if (g == -100 || g < 0) continue;
          int h = fd_host(p, g);
          if (h < 0) bad = 1;
          // (an O_PATH descriptor: EBADF but where Linux's fdget_raw takes it; an image's file's, sys/vfd.c's)
          else if (h < HREF_MAX && hopath[h] && !opath_takes(nr, a)) bad = 1;
          else if (gm_context_fd(h) && nr != 80 && nr != 25 && nr != 63) bad = 1;
          else if (npin < 6) { href_get(h); pinned[npin++] = h; }  // a close on another thread must not free the number mid-call
          if (h >= 0 && h < HREF_MAX && hfull[h] && (k == 0 ? nr == 64 || nr == 66 || nr == 68 || nr == 70 || nr == 287 || nr == 71 : k == 2 && nr == 76)) full = h + 1;
          a[k] = (uint64_t)(int64_t)h;
        }
        int tty = !bad && nr >= 63 && nr <= 66 ? vm_tty_io_locked(t, (int)a[0], nr == 64 || nr == 66) : 0;
        if (bad || tty) { while (npin) href_put(pinned[--npin]); }
        pthread_mutex_unlock(&proc_lock);
        if (bad || tty) { r = bad ? -9 : tty; break; }
      }
      // ppoll: the pollfd array carries fds
      // poll gets dockless's own copy with host fds (pinned): nothing another thread writes to guest
      // memory reaches the host call
      struct pollfd hpf_s[1024], *hpf = hpf_s; int npfd = 0;
      if (nr == 63 && gm_context_fd((int)a[0])) {
        pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock);
        r = -61;  // No messages in the context log.
        break;
      }
      if (nr == 73) {
        // its timeout read once: the one waited for and the one what is left of is written back from
        sys_poll_timed = 1;
        int bad_ts = 0;
        if (is_x86 && x86_nr == 7 && (int)x86_orig[2] >= 0) {
          int ms = (int)x86_orig[2];
          sys_poll_ts[0] = ms / 1000;
          sys_poll_ts[1] = ms % 1000 * 1000000;
          sys_poll_timed = 2;
        } else if (a[2]) {
          bad_ts = user_read(m, a[2], sys_poll_ts, sizeof sys_poll_ts) ? -EFAULT
                   : sys_poll_ts[0] < 0 || sys_poll_ts[1] < 0 || sys_poll_ts[1] >= 1000000000 ? -EINVAL : 0;
          sys_poll_timed = 2;
        }
        if (bad_ts || a[1] > FD_MAX || (a[1] && user_ok(m, a[0], a[1] * 8))) {
          r = bad_ts ? bad_ts : a[1] > FD_MAX ? -EINVAL : -EFAULT;
          sys_poll_timed = 0;
          if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); }
          break;
        }
        npfd = (int)a[1];
        if (npfd > 1024 && !(hpf = malloc(npfd * sizeof *hpf))) { r = -ENOMEM; if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); } break; }
        if (user_read(m, a[0], hpf, npfd * sizeof *hpf)) {
          sys_poll_timed = 0;
          if (hpf != hpf_s) free(hpf);
          r = -EFAULT;
          break;
        }
        pthread_mutex_lock(&proc_lock);
        for (int k = 0; k < npfd; k++) {
          int g = hpf[k].fd;
          hpf[k].fd = g < 0 ? -1 : fd_host(p, g);
          if (g >= 0 && hpf[k].fd < 0) hpf[k].fd = INT32_MAX;  // not open: the host reports POLLNVAL for it, as Linux does
          hpf[k].revents = 0;
          href_get(hpf[k].fd);
        }
        pthread_mutex_unlock(&proc_lock);
        sys_pollfds = hpf;
      }
      dkl_cwd = task_fs(t)->cwd;
      sys_fsize = p->rlim[1][0];
      sys_xfsz = 0;
      sys_x86 = is_x86 ? m->x86 : 0;
      sys_x86_nr = is_x86 ? (int)x86_nr : -1;
      dkl_gcwd = task_fs(t)->gcwd;
      guest_io_t io;
      sys_args_t args;
      int pe = io_plan(m, nr, a, &io);
      if (!pe) pe = sys_prepare_args(&args, nr, a);
      sys_path_override = NULL;
      if (!pe) pe = strict_args(m, nr, a);
      // (a running program's file to open for writing: ETXTBSY before anything of it changes. One by its name from
      // here, or any to truncate, by the file the name leads to (its links followed, from its directory descriptor
      // too): O_TRUNC's truncation would come before the look once opened, below)
      if (!pe && nr == 56 && (saved[2] & 3) && !(saved[2] & 010000000) && args.path[1] &&
          (((args.path[1][0] == '/' || (int)saved[0] == -100) && exe_named(args.path[1], 1)) || (saved[2] & 01000))) {
        char g[4096], dir[4096], c[4096];
        if (args.path[1][0] == '/' || (int)saved[0] == -100) {
          exe_path(task_fs(t)->cwd, task_fs(t)->gcwd, args.path[1], g, sizeof g);
        } else if (!sys_fd_guest((int)a[0], dir, sizeof dir)) snprintf(g, sizeof g, "%s/%s", dir, args.path[1]);
        else g[0] = 0;
        if (g[0] && !sys_guest_canon(g, c, sizeof c)) strlcpy(g, c, sizeof g);
        if (g[0] && exe_named(g, 0)) pe = -26;
      }
      // sendfile or splice to /dev/full: ENOSPC before anything moves (its source's data or position left alone)
      if (!pe && full && (nr == 71 || nr == 76)) pe = -28;
      if (!pe && __atomic_load_n(&memfd_restricting, __ATOMIC_RELAXED) && seal_refuses(nr, a, saved, io.size, &args)) pe = -EPERM;
      if (pe) {
        r = pe;
        guest_io_done(&io, 0);
        if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); }
        if (nr == 73) { sys_pollfds = NULL; pthread_mutex_lock(&proc_lock); for (int k = 0; k < npfd; k++) href_put(hpf[k].fd); pthread_mutex_unlock(&proc_lock); if (hpf != hpf_s) free(hpf); }
        break;
      }
      // a change in a tmpfs or bind mount someone watches: the paths it names, and what they were before (inotify)
      int tev = 0, tev_had = 0;
      char tev_a[4096], tev_b[4096];
      struct stat tev_sa, tev_sb;
      if (nr != 56 && hostev_watched()) {
        int fl = !(saved[3] & 0x100);
        switch (nr) {
          case 33: case 34: case 35: tev = !tev_path(p, (int)saved[0], (int)a[0], args.path[1], 0, tev_a); break;
          case 36: tev = !tev_path(p, (int)saved[1], (int)a[1], args.path[2], 0, tev_a); break;
          case 37: tev = !tev_path(p, (int)saved[2], (int)a[2], args.path[3], 0, tev_a); tev_had = !tev_path(p, (int)saved[0], (int)a[0], args.path[1], (saved[4] & 0x400) != 0, tev_b); break;
          case 38: case 276:
            tev = !tev_path(p, (int)saved[0], (int)a[0], args.path[1], 0, tev_a) && !tev_path(p, (int)saved[2], (int)a[2], args.path[3], 0, tev_b);
            tev_had = tev && !lstat(tev_b, &tev_sb);
            break;
          case 53: case 452: tev = !tev_path(p, (int)saved[0], (int)a[0], args.path[1], nr == 53 || !(saved[3] & 0x100), tev_a); break;
          case 54: tev = !tev_path(p, (int)saved[0], (int)a[0], args.path[1], !(saved[4] & 0x100), tev_a); break;
          case 88: tev = args.path[1] && !tev_path(p, (int)saved[0], (int)a[0], args.path[1], fl, tev_a); break;
          case 45: case 5: case 14: tev = !tev_path(p, -100, -1, args.path[0], 1, tev_a); break;
          case 6: case 15: tev = !tev_path(p, -100, -1, args.path[0], 0, tev_a); break;
        }
        if (tev && (nr == 35 || nr == 38 || nr == 276) && lstat(tev_a, &tev_sa)) tev = 0;
        if (tev && (nr == 38 || nr == 276) && tev_had && tev_sb.st_ino == tev_sa.st_ino && tev_sb.st_dev == tev_sa.st_dev) tev = 0;  // (two names of one file: nothing happens)
      }
      // a rename: its two guest paths, for the working directories that follow it
      char rn_from[4096], rn_to[4096];
      int rn = (nr == 38 || nr == 276) && args.path[1] && args.path[3] && !rename_guest(p, (int)saved[0], (int)a[0], args.path[1], rn_from) &&
               !rename_guest(p, (int)saved[2], (int)a[2], args.path[3], rn_to);
      int parked = may_wait(nr, a, &args);
      if (nr == 56) proc_dump_looked(1);  // (cleared: what this open's lookups go through, noted afresh)
      // SO_PEERCRED: the connecting end's process, before an accept can look (its address read only if it is there)
      if (nr == 203 && a[2] >= 3 && a[2] <= sizeof args.addr) peercred_connecting((int)a[0], p, args.addr, a[2]);
      if (nr == 201) peercred_listening((int)a[0], p);  // the listener's, before a connect on another vCPU can reach it
      if (nr == 115 && (a[1] & 1)) sys_cpu_now = cpu_clock_ns(t, (int)a[0]);  // (a CPU clock's, for the time left)
      int in_proc = nr == 56 && (int)a[0] >= 0 && proc_under_root((int)a[0]);  // openat relative to an open /proc/<pid>
      if (in_proc) proc_fresh_at((int)a[0], &args, a, !(a[2] & 0100000));  // (its file written fresh, as a lookup by /proc's path writes it)
      // (a wait that can go on after an EINTR keeps its vCPU till it is asked for: nothing is done yet then)
      // (not a receive with a time limit, which would begin again, nor recvmsg, whose msghdr would be read again)
      int again = parked && (nr == 63 || nr == 65 || nr == 202 || nr == 242 || nr == 207) && !rcv_limited((int)a[0]);
      int keeps = again || nr == 22 || nr == 441 || nr == 73 || nr == 101 || nr == 115;
      if (parked) { if (keeps) park_keep(t); else park(t); __atomic_store_n(&t->asleep, nr == 63 || nr == 65 || nr == 75 || nr == 76 ? 2 : 1, __ATOMIC_RELAXED); }  // (a call that may wait: S meanwhile)
      int hfd0 = (int)a[0];  // the host fd, before the result takes x[0]
      int coherent = __atomic_load_n(&nfile_sobjs, __ATOMIC_RELAXED) != 0;
      // SEEK_DATA and SEEK_HOLE must see stores through shared mappings, including
      // in an extent that was a hole at the last fsync.
      if (coherent && nr == 62 && (a[2] == 3 || a[2] == 4) && (int64_t)a[1] >= 0)
        sobj_sync(hfd0, a[1], INT64_MAX - a[1], 0);
      if (coherent && (nr == 82 || nr == 83)) sobj_sync(hfd0, 0, INT64_MAX, 0);
      // splice and copy_file_range (in, &off_in, out, &off_out, len) and sendfile (out, in, &off, count)
      int inout = nr == 76 || nr == 285;
      int moving = coherent && (inout || nr == 71);
      int src = inout ? (int)a[0] : (int)a[1], dst = inout ? (int)a[2] : (int)a[0];
      uint64_t mlen = inout ? a[4] : a[3];
      int64_t src_off = 0, dst_off = 0;
      if (moving) {
        uint64_t sp = inout ? a[1] : a[2];
        src_off = sp ? args.in : lseek(src, 0, SEEK_CUR);
        dst_off = inout && a[3] ? args.out : lseek(dst, 0, SEEK_CUR);
        if (src_off >= 0) sobj_sync(src, (uint64_t)src_off, mlen, 0);
      }
      // a read sees what the mappings hold: those bytes go to the file first (as one page cache would
      // have them already), so the read itself is right wherever it lands, even in the mapping
      if (coherent && (nr == 63 || nr == 67 || nr == 65 || nr == 69 || nr == 286)) {
        int64_t at = (nr == 67 || nr == 69 || (nr == 286 && (int64_t)saved[3] != -1)) ? (int64_t)saved[3] : lseek(hfd0, 0, SEEK_CUR);
        if (at >= 0) sobj_sync(hfd0, (uint64_t)at, io.size, 0);
      }
      if (moving && nr == 71 && (fcntl(dst, F_GETFL) & O_APPEND)) { struct stat ds; if (!fstat(dst, &ds)) dst_off = ds.st_size; }  // appending: at the end
      // a signal already pending and a call that would wait now: not entered, EINTR as the wait would
      // end (kick's retries would interrupt it anyway; this only saves their delay)
      int interrupted = 0;
      if (parked) {
        uint64_t pend = (__atomic_load_n(&t->pending, __ATOMIC_RELAXED) | __atomic_load_n(&t->proc->pending, __ATOMIC_RELAXED)) &
                        ~(__atomic_load_n(&t->blocked, __ATOMIC_RELAXED) & ~UNBLOCKABLE);
        if (pend) {  // (not by one ignored: the actions read under the lock rt_sigaction changes them under)
          pthread_mutex_lock(&proc_lock);
          pend = sig_unignored(t->proc, pend);
          pthread_mutex_unlock(&proc_lock);
        }
        interrupted = pend || __atomic_load_n(&t->dead, __ATOMIC_RELAXED);
      }
      // ppoll's timeout, as it was read: what is left of it written back after (the clock read for it only)
      int has_pts = nr == 73 && saved[2] && sys_poll_timed == 2;
      int64_t pts[2] = {has_pts ? sys_poll_ts[0] : 0, has_pts ? sys_poll_ts[1] : 0};
      uint64_t w0 = has_pts ? mono_ns() : 0, w1 = 0;
      // (ppoll and epoll_pwait: a look first, as Linux's goes over the fds before it sees the signal; what is
      // ready, or POLLNVAL, is the result, EINTR only if nothing is)
      c->io = &io; c->args = &args;
      if (interrupted && (nr == 73 || nr == 22 || nr == 441)) {
        sys_poll_now = 1;
        sys_dispatch_fds(c, fdargs[nr]);
        sys_poll_now = 0;
        if ((int64_t)c->x[0] == 0) c->x[0] = (uint64_t)-4;
      } else if (interrupted) c->x[0] = (uint64_t)-4;  // EINTR, as the host call would have returned
      else {
        uint64_t x0 = c->x[0];
        sys_dispatch_fds(c, nr >= 0 && nr < 460 ? fdargs[nr] : 0);
        while (again && (int64_t)c->x[0] == -4 && dkl_wait_on()) { c->x[0] = x0; sys_dispatch_fds(c, fdargs[nr]); }
      }
      c->io = NULL; c->args = NULL;
      if (has_pts) w1 = mono_ns();  // (before unpark, which may wait for a vCPU: not the call's time)
      if (nr == 73) sys_poll_timed = 0;
      if (parked || !t->has_vcpu) { __atomic_store_n(&t->asleep, 0, __ATOMIC_RELAXED); unpark(t); }
      if (has_pts && !interrupted && (int64_t)c->x[0] != -EINVAL && (int64_t)c->x[0] != -EFAULT) timeout_left(m, saved[2], pts, w1 - w0, (int64_t)c->x[0] == 0, 0);
      r = (int64_t)c->x[0];
      if (sys_xfsz) { pthread_mutex_lock(&proc_lock); signal_task_locked(t, 25); pthread_mutex_unlock(&proc_lock); }  // SIGXFSZ
      dkl_open_host[0] = 0;  // (one an open did not take: not the next's)
      // SO_PEERCRED's notes: a unix socket end made, connected or listening is this process's (r and hfd0: host fds)
      if (nr == 198 && r >= 0) peercred_made((int)r, p, 0);
      if (nr == 203 && (r == 0 || r == -115)) peercred_connected(hfd0, p, args.addr, saved[2]);
      if (nr == 205 && (r == -EINVAL || r == -107)) {  // the peer closed: the name it had, as Linux's
        uint8_t name[111];
        uint32_t n = peercred_name(hfd0, name), len;
        if (n) r = user_read(m, saved[2], &len, 4) ? -EFAULT : (int32_t)len < 0 ? -EINVAL : user_write(m, saved[1], name, n < len ? n : len) || user_write(m, saved[2], &n, 4) ? -EFAULT : 0;
      }
      if (nr == 203 && !r && saved[2] >= 2 && !*(const uint16_t *)args.addr) fasync_rearm(hfd0);
      if (nr == 200 && r == 0) peercred_bound(hfd0, p, args.addr, saved[2]);
      if ((nr == 202 || nr == 242) && r >= 0) peercred_accepted(hfd0, (int)r);
      if (nr == 201) peercred_listened(hfd0, r == 0);  // its peer its own once listening; not a listener after all if it failed
      if (nr >= 63 && nr <= 66) r = vm_pty_moved(hfd0, nr == 64 || nr == 66, io_vec(&io), io_count(&io), io.size, r);
      if (moving && (int64_t)c->x[0] > 0 && dst_off >= 0) sobj_sync(dst, (uint64_t)dst_off, (uint64_t)c->x[0], 1);
      if (rn && r == 0) cwd_follow(rn_from, rn_to, nr == 276 && (saved[4] & 2));
      if (coherent && (r > 0 || ((nr == 46 || nr == 45 || nr == 47) && r == 0) || (nr == 56 && r >= 0))) {  // shared file mappings: keep reads and writes in step
        switch (nr) {
          case 64: case 68: case 66: case 70: case 287: {  // write, pwrite64, writev, pwritev (2)
            int here = nr == 64 || nr == 66 || (nr == 287 && (int64_t)saved[3] == -1);
            uint64_t off = written_at(hfd0, here, saved[3], r);
            if (io.flat.iov_base) sobj_written(hfd0, off, (uint64_t)r, io.flat.iov_base);
            else sobj_sync(hfd0, off, (uint64_t)r, 1);  // (no snapshot: reload from the file)
            break;
          }
          case 46: sobj_truncate(hfd0, saved[1]); break;  // ftruncate
          case 47: if (saved[1] & 0x12) sobj_sync(hfd0, saved[2], saved[3], 1); break;  // fallocate's PUNCH_HOLE, ZERO_RANGE: the zeros reloaded
          case 45: {  // truncate by path: the file it named
            char h[4096];
            struct stat st;
            if (!sys_resolve(args.path[0], h, 1) && !stat(h, &st)) sobj_truncate_st(&st, saved[1]);
            break;
          }
          case 56: if (saved[2] & 01000) sobj_truncate((int)r, 0); break;  // openat with O_TRUNC (r: the new host fd)
        }
      }
      guest_io_done(&io, r);
      // a name store's file opened (inotify's IN_OPEN, when a store is watched), written (IN_MODIFY; IN_CLOSE_WRITE
      // when its last descriptor goes, href_put), read (IN_ACCESS; IN_CLOSE_NOWRITE)
      if (nr == 56 && r >= 0 && r < HREF_MAX && sys_ns_on() && !(saved[2] & 010000000) && ((saved[2] & 3) || ov_ns_watched())) {
        uint32_t mode = 0;
        int heard = ov_ns_watched();
        uint64_t o = heard ? ov_ns_opened((int)r, &mode) : ov_ns_object((int)r);
        hwino[r] = (saved[2] & 3) ? o : 0;
        hnino[r] = heard ? o : 0;
        hndir[r] = heard && S_ISDIR(mode);
        if (heard && o && ov_ev_watched((int)(o >> 40))) ov_ev_put(IN_OPEN, 0, NULL, 0, o, mode, 0, 0);
        if (hwino[r] && (saved[2] & 01000) && !dkl_open_created) ov_ev_put(IN_MODIFY, 0, NULL, 0, hwino[r], 0, 0, 0);
      }
      if (r >= 0 && (nr == 63 || nr == 65 || nr == 67 || nr == 69 || nr == 286 || nr == 61) && hfd0 >= 0 && hfd0 < HREF_MAX && hnino[hfd0] &&
          (r > 0 || nr == 61) && ov_ev_watched((int)(hnino[hfd0] >> 40)))
        ov_ev_put(IN_ACCESS, 0, NULL, 0, hnino[hfd0], hndir[hfd0] ? S_IFDIR : 0, 0, 0);
      if (dst >= 0 && dst < HREF_MAX && hwino[dst] && ((r > 0 && (nr == 64 || nr == 66 || nr == 68 || nr == 70 || nr == 287 || nr == 71 || inout)) || (r == 0 && (nr == 46 || nr == 47))))
        ov_ev_put(IN_MODIFY, 0, NULL, 0, hwino[dst], 0, 0, 0);
      // a tmpfs or bind mount file's (inotify; hostev_event leaves out the rest, looked at only while watched): its open (made by it: IN_CREATE first), reads, writes, and the changes named above
      if (nr == 56 && r >= 0 && r < HREF_MAX) {
        struct stat ost;
        hmade[r] = (uint8_t)dkl_open_created;
        if (dkl_open_created && hostev_watched()) hostev_event(IN_CREATE, NULL, (int)r, NULL, 0, 0);
        htmp_opened((int)r, hostev_host(0) && !(saved[2] & 010000000) ? 1 | ((saved[2] & 3) ? 2 : 0) : 0);
        htmp_event((int)r, IN_OPEN);
        if (htmp[r] && !dkl_open_created && (saved[2] & 01000) && hostev_watched() && !fstat((int)r, &ost) && S_ISREG(ost.st_mode)) tev_fd((int)r, IN_MODIFY);
      }
      if ((r > 0 && (nr == 63 || nr == 65 || nr == 67 || nr == 69 || nr == 286)) || (r >= 0 && nr == 61)) tev_fd(hfd0, IN_ACCESS);
      if (dst >= 0 && ((r > 0 && (nr == 64 || nr == 66 || nr == 68 || nr == 70 || nr == 287 || nr == 71 || inout)) || (r == 0 && (nr == 46 || nr == 47))))
        tev_fd(dst, IN_MODIFY);
      if (r == 0 && (nr == 52 || nr == 55 || nr == 7 || nr == 16 || (nr == 88 && !args.path[1]))) tev_fd(hfd0, IN_ATTRIB);
      if (tev && r == 0) {
        static uint32_t cookies;
        switch (nr) {
          case 33: case 34: case 36: hostev_event(IN_CREATE, tev_a, -1, NULL, 0, 0); break;
          case 37: if (tev_had) hostev_event(IN_ATTRIB, tev_b, -1, NULL, 0, 0); hostev_event(IN_CREATE, tev_a, -1, NULL, 0, 0); break;
          // (a file still open somewhere is gone, IN_DELETE_SELF, only with its last descriptor: href_put)
          case 35: hostev_event(IN_DELETE, tev_a, -1, &tev_sa, 0, S_ISDIR(tev_sa.st_mode) || (tev_sa.st_nlink <= 1 && !htmp_open(&tev_sa, tev_a))); break;
          case 38: case 276: {
            int swap = nr == 276 && (saved[4] & 2);
            uint32_t ck = __atomic_add_fetch(&cookies, 1, __ATOMIC_RELAXED) | ((uint32_t)p->pid << 20);
            hostev_event(IN_MOVED_FROM, tev_a, -1, &tev_sa, ck, 0);
            hostev_event(IN_MOVED_TO, tev_b, -1, &tev_sa, ck, 0);
            if (tev_had && !swap)  // (the one it replaced: a link less, and gone if that was its last and nothing has it open)
              hostev_event(IN_DELETE_SELF, tev_b, -1, &tev_sb, 0, S_ISDIR(tev_sb.st_mode) || (tev_sb.st_nlink <= 1 && !htmp_open(&tev_sb, tev_b)));
            if (tev_had && swap) {  // (RENAME_EXCHANGE: the other one's move too)
              ck = __atomic_add_fetch(&cookies, 1, __ATOMIC_RELAXED) | ((uint32_t)p->pid << 20);
              hostev_event(IN_MOVED_FROM, tev_b, -1, &tev_sb, ck, 0);
              hostev_event(IN_MOVED_TO, tev_a, -1, &tev_sb, ck, 0);
            }
            break;
          }
          case 45: hostev_event(IN_MODIFY, tev_a, -1, NULL, 0, 0); break;
          default: hostev_event(IN_ATTRIB, tev_a, -1, NULL, 0, 0); break;
        }
      }
      // F_SETFL's O_ASYNC, once it took the rest: the engine's (vm/fasync.c), the host's own left alone (sys/path.c's
      // mark); a regular file or a directory has none, and Linux lets it be
      if (nr == 25 && saved[1] == 4 && r == 0) {
        struct stat fst;
        if (!sys_fd_fstat(hfd0, &fst) && !S_ISREG(fst.st_mode) && !S_ISDIR(fst.st_mode)) fasync_set(hfd0, (int)saved[0], (saved[2] & 020000) != 0);
      }
      if (nr == 25 && saved[1] == 3 && r >= 0 && fasync_is(hfd0)) r |= 020000;  // (F_GETFL: O_ASYNC as set)
      ino_drain();
      dn_flush();  // (dnotify's signals for what this call changed: before it returns, as Linux's)
      if (nr == 73) {
        sys_pollfds = NULL;
        // Only revents is output. The application may have changed its descriptors while blocked.
        if (r >= 0) for (int k = 0; k < npfd; k++)
          if (user_write(m, saved[0] + 8 * k + 6, &hpf[k].revents, 2)) { r = -EFAULT; break; }
        pthread_mutex_lock(&proc_lock); for (int k = 0; k < npfd; k++) href_put(hpf[k].fd); pthread_mutex_unlock(&proc_lock);
        if (hpf != hpf_s) free(hpf);
      }
      // a write to /dev/full: ENOSPC once the call's own checks passed (the Mac's /dev/zero took it, to no effect)
      if (full && r >= 0) r = -28;
      if (npin) { pthread_mutex_lock(&proc_lock); while (npin) href_put(pinned[--npin]); pthread_mutex_unlock(&proc_lock); }
      // the open went through a coredump_filter, or was relative to a directory of /proc's: it may be one
      int dump_open = nr == 56 && (proc_dump_looked(1) | in_proc) && r >= 0;
      if (dump_open) {
        pthread_mutex_lock(&proc_lock);
        proc_t *to = proc_by_pid(proc_noted_open((int)r));
        if (to) proc_dump_mode((int)r, (int)(saved[2] & 3));  // (what the guest opened it for: the host fd may be read-write)
        // to write it (O_TRUNC too): its process's owner, or root (Linux's 0644, its owner the process's)
        if (to && ((saved[2] & 3) || (saved[2] & 01000)) && t->ids.e_uid && t->ids.e_uid != to->ids.e_uid) { proc_closed_fd((int)r); href_refused((int)r); close((int)r); r = -EACCES; }
        pthread_mutex_unlock(&proc_lock);
      }
      // a running program's file opened for writing: ETXTBSY, as Linux's deny_write_access (any process's program,
      // by the name /proc/<pid>/exe gives, the opened file's guest path: a link of another name to it too)
      if (r >= 0 && nr == 56 && (saved[2] & 3) && !(saved[2] & 010000000) && args.path[1] && !dkl_open_created) {  // (one it made is no one's program yet)
        struct stat st;
        char g[4096];
        if (!fstat((int)r, &st) && S_ISREG(st.st_mode) && !sys_fd_guest((int)r, g, sizeof g) && exe_named(g, 0)) {
          pthread_mutex_lock(&proc_lock); href_refused((int)r); pthread_mutex_unlock(&proc_lock);
          sys_fd_close((int)r); r = -26;
        }
      }
      if (r >= 0 && nr < 460 && newfd[nr]) {
        int hr = (int)r;
        pthread_mutex_lock(&proc_lock);
        r = fd_adopt(p, hr, 0);
        // (marked once it is the table's: one refused, EMFILE, is closed as it is, and its number another's next)
        if (r >= 0 && hr < HREF_MAX && nr == 56 && (saved[2] & 010000000))
          hopath[hr] = saved[2] & (010000000 | 040000 | 0100000);  // O_PATH keeps O_DIRECTORY and O_NOFOLLOW
        if (r >= 0 && hr < HREF_MAX && nr == 56 && args.path[1] && !strcmp(args.path[1], "/dev/full")) hfull[hr] = 1;
        if (r >= 0 && nr == 56 && (dump_open || dkl_open_tty)) {  // (/proc/<pid>/mem, by a descriptor's link too)
          int e = saved[2] & 010000000 ? 0 : vm_mem_noted(t, hr, (int)(saved[2] & 3));  // (O_PATH: a place, nothing read)
          if (e) { fd_drop(p, (int)r); r = e; }
        }
        if (r >= 0 && nr == 56 && dkl_open_tty) {
          int e = vm_pty_noted(t, hr, (int)saved[2]);
          if (e) { fd_drop(p, (int)r); r = e; }
        }
        if (r < 0 && dump_open) proc_closed_fd(hr);  // (closed by the failed adoption: its number may be another's next)
        pthread_mutex_unlock(&proc_lock);
      }
      if (nr == 74 && r >= 0 && (int)saved[0] >= 0) r = (int)saved[0];  // signalfd4 on an existing fd
      if (r == -105 && (nr == 64 || nr == 66 || nr == 206 || nr == 211 || nr == 71)) {  // a full unix datagram socket's ENOBUFS (the
        // Mac's): EAGAIN, as Linux's says when it would block
        pthread_mutex_lock(&proc_lock); int h = fd_host(p, (int)saved[0]); pthread_mutex_unlock(&proc_lock);
        int fl = h >= 0 ? fcntl(h, F_GETFL) : -1;
        if (fl >= 0 && (fl & O_NONBLOCK)) r = -11;
      }
      if (r == -32 && ((nr == 206 && (saved[3] & 0x4000)) || (nr == 211 && (saved[2] & 0x4000)))) {}  // MSG_NOSIGNAL: no SIGPIPE
      else if (r == -32 && (nr == 64 || nr == 66 || nr == 68 || nr == 70 || nr == 206 || nr == 211 || nr == 269 || nr == 287 || nr == 71 || nr == 76 || nr == 77)) {
        struct sinfo si = {0, p->pid, (int32_t)p->ids.r_uid, 0, 0};  // SI_USER, its own
        pthread_mutex_lock(&proc_lock); signal_task_from(t, 13, &si); pthread_mutex_unlock(&proc_lock);
      }
    }
  }
call_done:
  sys_x86_nr = -1;
  if (masked) {
    pthread_mutex_lock(&proc_lock);
    drop_ignored_locked(t);  // (those the call's mask let through, ignored: gone, as on Linux)
    if (!(r == -4 && deliverable(t))) { set_blocked_locked(t, t->suspend_mask); t->in_suspend = 0; }
    pthread_mutex_unlock(&proc_lock);
  }
  t->in_call = 0;
  call_fds_close();
  if (r < 0) DBG("vm sys %d tid %d -> %lld\n", nr, t->tid, r);
  if (vm_log && r == -14) fprintf(stderr, "[dockless] tid %d: call %d (%llx, %llx, %llx, %llx) -> EFAULT\n", t->tid, nr, c->x[0], c->x[1], c->x[2], c->x[3]);
  if (vm_log && r < 0 && (nr == 134 || nr == 132 || nr == 135)) fprintf(stderr, "[dockless] tid %d: call %d (%llx, %llx, %llx) -> %lld pc %llx lr %llx\n", t->tid, nr, a[0], a[1], a[2], r, c->pc, c->x[30]);
  if (x86 && !(compat && (x86 == X86_STAT1 || x86 == X86_STAT2))) r = x86_post(x86, t, x86_orig, r);
  if (compat) r = i386_post(m, guest_nr, x86_orig, r);
  if (is_x86) fex_result(t->fex, r); else vcpu_set_x(&t->vcpu, 0, (uint64_t)r);
  c->x[0] = (uint64_t)r;  // (read by nothing else: where tests, which have no vCPU, find the result)
  t->restartable = r != -4 || filtered ? 0 : always_restarted(nr, a) ? 3 : never_restarted(nr, a) ? 2 : 1;  // (a filter's EINTR: never)
  // the first thread's ids changed (setuid and its kin, setgroups, prctl's): its process's as the others see them
  if (t->tid == p->pid && ((nr >= 143 && nr <= 152) || nr == 159 || nr == 167)) {
    pthread_mutex_lock(&dkl_ids_mu); p->ids = t->ids; pthread_mutex_unlock(&dkl_ids_mu);
  }
  if (r != -4) t->reruns = 0;
  return 0;
}

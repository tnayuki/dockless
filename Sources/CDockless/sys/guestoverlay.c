// An overlay mounted by a Linux process. Unlike the container's own image overlay, all its
// layers are existing guest directories (including name stores). Never turn mount data into
// a host path. Lookup picks a layer at each component, before following the next symlink.
#include "guestoverlay.h"
#include "layerio.h"

#define MAX_LOWERS 500
#define MAX_STACK 4
enum redirects { REDIR_DEFAULT, REDIR_OFF, REDIR_FOLLOW, REDIR_ON, REDIR_DATA };
struct layer {
  char *dir;
  uint64_t dev, ino;
  int tree, mount;
  struct overlay *nested;  // owners always point to older mounts, even after detach
};
struct overlay {
  struct overlay *next;
  unsigned refs;
  char source[128], *options;
  pthread_mutex_t mu;  // serializes copy-up and replacement of whiteouts within this overlay
  int n, visible, userxattr, level, metacopy, index, xino;
  enum redirects redirect;
  char index_dir[4096];
  struct layer work, index_root, layers[MAX_LOWERS + 1];  // upper at 0, lowers in lookup order
};
static struct overlay *overlays;
// Mount table operations only take registry, never mu. No filesystem calls under registry.
static pthread_mutex_t registry = PTHREAD_MUTEX_INITIALIZER;
static int inside(const char *p, const char *dir) {
  size_t n = strlen(dir);
  return !strncmp(p, dir, n) && (!p[n] || p[n] == '/' || n == 1);
}
int go_source(const char *p) {
  const char *base = gm_private();
  return base && p && *p == '/' && !strncmp(p, base, strlen(base)) && !strncmp(p + strlen(base), "/overlay-", 9);
}
static struct overlay *lookup(const char *source) {
  for (struct overlay *o = overlays; o; o = o->next) if (inside(source, o->source)) return o;
  return NULL;
}
static struct overlay *retain(const char *source) {
  if (!go_source(source)) return NULL;
  pthread_mutex_lock(&registry);
  struct overlay *o = lookup(source);
  if (o) o->refs++;
  pthread_mutex_unlock(&registry);
  return o;
}
void go_get(const char *source) { retain(source); }
static void dispose(struct overlay *o) {
  for (int i = 0; i <= o->n; i++) {
    if (o->layers[i].nested) go_put(o->layers[i].nested->source);
    free(o->layers[i].dir);
  }
  free(o->work.dir);
  free(o->options);
  pthread_mutex_destroy(&o->mu);
  free(o);
}
void go_put(const char *source) {
  if (!go_source(source)) return;
  pthread_mutex_lock(&registry);
  struct overlay *o = lookup(source);
  if (o && !--o->refs) {
    struct overlay **at = &overlays;
    while (*at != o) at = &(*at)->next;
    *at = o->next;
  } else o = NULL;
  pthread_mutex_unlock(&registry);
  if (o) dispose(o);
}
int go_readonly(const char *source) {
  if (!go_source(source)) return 0;
  pthread_mutex_lock(&registry);
  struct overlay *o = lookup(source);
  int ro = !o || !o->layers[0].dir;
  pthread_mutex_unlock(&registry);
  return ro;
}
void go_options(FILE *f, const char *source) {
  struct overlay *o = retain(source);
  if (!o) return;
  fputc(',', f);
  for (const char *p = o->options; *p; p++) {
    if (strchr(" \t\n\\", *p)) fprintf(f, "\\%03o", (unsigned char)*p);
    else fputc(*p, f);
  }
  go_put(o->source);
}
static int overlaps(const struct layer *a, const struct layer *b) {
  if (b->nested) {
    const struct overlay *inner = b->nested;
    for (int i = 0; i <= inner->n; i++)
      if (overlaps(a, inner->layers + i)) return 1;
    if (overlaps(a, &inner->work)) return 1;
  }
  return a->dir && b->dir && (inside(a->dir, b->dir) || inside(b->dir, a->dir) ||
                              (a->ino == b->ino && a->dev == b->dev && a->tree == b->tree));
}
// Strip the mount option escaping only after splitting the relevant list.
static char *option(char **tail, char sep) {
  char *s = *tail;
  if (!s) return NULL;
  for (char *p = s; *p; p++) {
    if (*p == '\\' && p[1]) p++;
    else if (*p == sep) { *p = 0; *tail = p + 1; return s; }
  }
  *tail = NULL;
  return s;
}
static int layer_open(struct layer *l, char *name, int write) {
  if (!name || !*name || l->dir) return -22;
  char g[4096], back[4096], *to = name;
  for (char *p = name; *p; p++) {
    if (*p == '\\' && !*++p) return -22;
    *to++ = *p;
  }
  *to = 0;
  int r = sys_chroot_path(-100, name, 1, 0, g);
  if (r) return r;
  size_t len = strlen(g);
  while (len > 1 && g[len - 1] == '/') g[--len] = 0;
  if (*g != '/') return -2;
  // Backing operations address physical inodes. Never discard an ID mapping
  // and accidentally interpret the stored owner as the caller-visible one.
  struct guest_idmap *map = gm_idmap_path_get(g);
  if (map) { guest_idmap_put(map); return -95; }
  if ((r = gm_raw(g, back, 0))) return r;
  if (!sys_path_plain(back)) return -95;
  char physical[4096];
  strcpy(physical, back);
  if (go_source(back)) {
    if (write) return -95;
    l->nested = retain(back);
    if (!l->nested) return -116;
    if (l->nested->level >= MAX_STACK) return -40;
    if ((r = go_path(physical))) return r;
  }
  int ro = 0;
  l->tree = sys_guest_mount(back, &ro);
  l->mount = gm_id(g);
  if (write && (ro || (gm_flags(g) & GM_RDONLY))) return -30;
  struct lstat st;
  if ((r = layer_stat(physical, &st))) return r;
  if (!S_ISDIR(st.mode)) return -20;
  if ((r = perm_search(physical, 0))) return r;
  l->dev = st.dev; l->ino = st.ino;
  l->dir = strdup(back);
  return l->dir ? 0 : -12;
}
static int parse(struct overlay *o, char *data) {
  int data_only = 0, explicit_meta = 0;
  o->level = 1;
  char *pair;
  while ((pair = option(&data, ','))) {
    int r = 0;
    if (!strncmp(pair, "upperdir=", 9)) r = layer_open(&o->layers[0], pair + 9, 1);
    else if (!strncmp(pair, "workdir=", 8)) r = layer_open(&o->work, pair + 8, 1);
    else if (!strncmp(pair, "lowerdir=", 9) || !strncmp(pair, "lowerdir+=", 10) || !strncmp(pair, "datadir+=", 9)) {
      int is_data = *pair == 'd', append = !is_data && pair[8] == '+';
      if (is_data && !o->n) return -22;
      if (is_data) data_only = 1;
      else if (data_only) return -22;
      if (o->n && !append && !is_data) return -22;
      char *names = pair + 9 + append, *dir;
      while ((dir = option(&names, ':'))) {
        if (!*dir && o->n && names && *names && !append && !is_data) { data_only = 1; continue; }
        if (o->n == MAX_LOWERS || (names && (append || is_data || (data_only && *names != ':')))) return -22;
        struct layer *l = &o->layers[++o->n];
        if ((r = layer_open(l, dir, 0))) return r;
        if (!data_only) o->visible = o->n;
        if (l->nested && o->level <= l->nested->level) o->level = l->nested->level + 1;
      }
    } else if (!strcmp(pair, "userxattr")) o->userxattr = 1;
    else if (!strcmp(pair, "index=on") || !strcmp(pair, "index=off")) o->index = !strcmp(pair, "index=on");
    else if (!strcmp(pair, "metacopy=on") || !strcmp(pair, "metacopy=off")) {
      explicit_meta = 1; o->metacopy = !strcmp(pair, "metacopy=on");
    } else if (!strcmp(pair, "redirect_dir=on")) o->redirect = REDIR_ON;
    else if (!strcmp(pair, "redirect_dir=follow")) o->redirect = REDIR_FOLLOW;
    else if (!strcmp(pair, "redirect_dir=followdata")) o->redirect = REDIR_DATA;
    else if (!strcmp(pair, "redirect_dir=off") || !strcmp(pair, "redirect_dir=nofollow")) o->redirect = REDIR_OFF;
    else if (!strcmp(pair, "xino=on")) o->xino = 1;
    else if (!strcmp(pair, "xino=off") || !strcmp(pair, "xino=auto")) o->xino = 0;
    else if (*pair && strcmp(pair, "volatile") && strcmp(pair, "uuid=off") &&
             strcmp(pair, "nfs_export=off") && strcmp(pair, "verity=off")) return -95;
    if (r) return r;
  }
  struct layer *upper = o->layers;
  if (!o->visible || !!upper->dir != !!o->work.dir) return -22;
  if (o->metacopy) {
    if (o->redirect == REDIR_DEFAULT) o->redirect = REDIR_ON;
    if (o->userxattr || o->redirect == REDIR_OFF || o->redirect == REDIR_DATA ||
        (upper->dir && o->redirect == REDIR_FOLLOW)) return -22;
  }
  if (data_only && ((explicit_meta && !o->metacopy) || o->redirect == REDIR_OFF)) return -22;
  if (data_only && o->redirect == REDIR_DEFAULT) o->redirect = REDIR_DATA;
  if (o->userxattr && (o->redirect == REDIR_ON || o->redirect == REDIR_FOLLOW)) return -22;
  if (!upper->dir) { o->index = 0; return 0; }
  if (upper->tree != o->work.tree || upper->dev != o->work.dev || upper->mount != o->work.mount ||
      overlaps(upper, &o->work)) return -22;
  for (int i = 1; i <= o->n; i++)
    if (overlaps(upper, &o->layers[i]) || overlaps(&o->work, &o->layers[i])) return -22;
  return 0;
}
static int prepare_index(struct overlay *o) {
  if (snprintf(o->index_dir, sizeof o->index_dir, "%s/index", o->work.dir) >= (int)sizeof o->index_dir) return -36;
  int r = layer_index_dir(o->index_dir);
  if (r) return r;
  struct lstat st;
  if ((r = layer_stat(o->index_dir, &st))) return r;
  o->index_root = (struct layer){.dir = o->index_dir, .tree = o->work.tree, .dev = st.dev, .ino = st.ino};
  // Reusing an index with different lower directories could otherwise substitute a
  // stale hardlink for an unrelated inode. Bind its origin to the entire ordered set.
  size_t size = ((size_t)o->n + 1) * 48 + 1;
  char *origin = malloc(size);
  if (!origin) return -12;
  size_t pos = 0;
  for (int i = 0; i <= o->n; i++) {
    const struct layer *l = o->layers + i;
    int n = snprintf(origin + pos, size - pos, "%08x%016llx%016llx/", (unsigned)l->tree,
                     (unsigned long long)l->dev, (unsigned long long)l->ino);
    if (n < 0 || (size_t)n >= size - pos) { free(origin); return -36; }
    pos += (size_t)n;
  }
  r = layer_index_origin(o->index_dir, origin, o->userxattr);
  free(origin);
  return r;
}
int go_mount(const char *options, char source[4096], unsigned *flags) {
  if (!options || !*options) return -22;
  if (!gm_private()) return -28;
  struct overlay *o = calloc(1, sizeof *o);
  if (!o) return -12;
  pthread_mutex_init(&o->mu, NULL);
  char *data = strdup(options);
  o->options = strdup(options);
  int r = data && o->options ? parse(o, data) : -12;
  free(data);
  if (r) { dispose(o); return r; }
  if (!o->layers[0].dir) *flags |= GM_RDONLY;
  pthread_mutex_lock(&registry);
  for (struct overlay *other = overlays; other; other = other->next) {
    if (overlaps(o->layers, other->layers) || overlaps(&o->work, &other->work) ||
        overlaps(o->layers, &other->work) || overlaps(&o->work, other->layers)) { r = -16; break; }
  }
  if (!r) {
    static uint64_t number;
    snprintf(o->source, sizeof o->source, "%s/overlay-%llu", gm_private(), ++number);
    strcpy(source, o->source);
    o->refs = 1;
    o->next = overlays;
    overlays = o;
  }
  pthread_mutex_unlock(&registry);
  if (r) dispose(o);
  else if (o->index && (r = prepare_index(o))) { go_put(source); *source = 0; }
  return r;
}


// A lookup returns physical guest names. Metadata can live on a different layer from
// the payload. A nested mount has already consumed its own whiteouts and control xattrs.
struct match {
  int top, last, whiteout, indexed, lower_dir, depth;
  struct lstat st;
  char path[4096], data[4096], lower[4096];
};
static int join(const struct layer *l, const char *suffix, size_t length, char out[4096]) {
  int n = snprintf(out, 4096, "%s%.*s", length && !strcmp(l->dir, "/") ? "" : l->dir, (int)length, suffix);
  if (n < 0 || n >= 4096) return -36;
  if (!l->nested && (sys_guest_mount(out, NULL) != l->tree || !sys_path_plain(out))) return -18;
  return 0;
}
static int check_root(const struct layer *l) {
  struct lstat st;
  int r = layer_stat(l->dir, &st);
  if (r) return r;
  return S_ISDIR(st.mode) && st.dev == l->dev && st.ino == l->ino ? 0 : -116;
}
static const char *suffix(const struct overlay *o, const char *raw) { return raw + strlen(o->source); }
static int walk(struct overlay *, const char *, int, struct match *);
static int listing(struct overlay *, const char *, struct ov_dent **, int *);

// Mounts can only refer to older mounts. This makes the order of locks on a nested
// lookup acyclic. Keep the inner mount alive independently of its original attachment.
static int nested_lookup(struct overlay *inner, const char *raw, struct lstat *st,
                         char path[4096], char data[4096], int *depth) {
  struct match m;
  pthread_mutex_lock(&inner->mu);
  int r = walk(inner, suffix(inner, raw), 0, &m);
  if (!r && m.top < 0) r = -2;
  if (!r) { *st = m.st; *depth = m.depth + 1; strcpy(path, m.path); strcpy(data, m.data); }
  pthread_mutex_unlock(&inner->mu);
  return r;
}

// Redirects only change the remaining lower lookup. The upper path, including any
// whiteouts below a moved directory, always stays at the name used by the caller.
struct route {
  struct route *prev;
  size_t cut;
  int first;
  char prefix[];
};
struct search {
  struct route *routes;
  char **dirs;  // requested only for the last component of a directory listing
  int ignore_upper;
};
static int relative_name(struct route *route, int i, const char *rel, size_t len, char name[4096]) {
  while (route && route->first > i) route = route->prev;
  size_t cut = route ? route->cut : 0;
  if (cut > len) return -5;
  int n = snprintf(name, 4096, "%s%.*s", route ? route->prefix : "", (int)(len - cut), rel + cut);
  return n < 0 || n >= 4096 ? -36 : 0;
}
static int redirect(struct search *s, const char *current, const char *target, size_t len, int i) {
  // A relative redirect is a single basename in the current parent. Absolute ones
  // are rooted in the lower layer and never interpreted as guest or host paths.
  if (!*target || !len || (target[0] != '/' && strchr(target, '/'))) return -5;
  for (const char *p = target + (*target == '/');;) {
    size_t n = strcspn(p, "/");
    if (!n || n > 255 || (n == 1 && *p == '.') || (n == 2 && !memcmp(p, "..", 2))) return -5;
    if (!p[n]) break;
    p += n + 1;
  }
  size_t parent = 0;
  if (*target != '/') {
    const char *slash = strrchr(current, '/');
    if (!slash) return -5;
    parent = (size_t)(slash + 1 - current);
  }
  size_t size = parent + strlen(target) + 1;
  if (size > 4096) return -36;
  struct route *r = malloc(sizeof *r + size);
  if (!r) return -12;
  r->first = i + 1; r->cut = len;
  memcpy(r->prefix, current, parent);
  strcpy(r->prefix + parent, target);
  r->prev = s->routes; s->routes = r;
  return 0;
}
static int index_name(const struct overlay *o, const struct lstat *st, char path[4096]) {
  int r = check_root(&o->index_root);
  if (r) return r;
  int n = snprintf(path, 4096, "%s/%016llx%016llx", o->index_dir,
                   (unsigned long long)st->dev, (unsigned long long)st->ino);
  return n < 0 || n >= 4096 ? -36 : 0;
}
// Only explicitly escaped markers pass through a nested overlay. The inner
// filesystem has already interpreted ordinary whiteouts and opacity.
static int nested_marker(const struct overlay *o, const char *path, int depth, const char *key,
                         char *out, size_t size) {
  int n = layer_marker(path, o->userxattr, depth, key, out, size);
  if (n == -61 || n == -95) return 0;
  if (n < 0) return n;
  if (!out) return 1;
  if (!n || (size_t)n > size || memchr(out, 0, (size_t)n)) return -5;
  out[n] = 0;
  return n;
}
static int read_redirect(const struct overlay *o, const char *path, int depth, char target[4096]) {
  return depth ? nested_marker(o, path, depth, "redirect", target, 4095) :
                 layer_get_redirect(path, target, o->userxattr);
}
static int scan(const struct overlay *o, const char *rel, size_t len, int last,
                struct search *s, struct match *m) {
  int final = !rel[len] || !rel[len + 1];
  m->top = -1; m->last = last; m->whiteout = m->indexed = m->lower_dir = 0;
  m->path[0] = m->data[0] = m->lower[0] = 0;
  m->st = (struct lstat){0};
  m->depth = 0;
  int need_data = 0, end = last;
  for (int i = !o->layers[0].dir || (final && s->ignore_upper); i <= end; i++) {
    const struct layer *l = o->layers + i;
    char name[4096], raw[4096], path[4096], data[4096] = "";
    int r = relative_name(s->routes, i, rel, len, name);
    if (!r) r = join(l, name, strlen(name), raw);
    if (r) return r;
    int depth = 0;
    struct lstat st;
    if (l->nested) r = nested_lookup(l->nested, raw, &st, path, data, &depth);
    else { strcpy(path, raw); r = layer_stat(path, &st); }
    if (r == -2 && len) continue;
    if (r) return r;
    if (!len && (st.dev != l->dev || st.ino != l->ino || !S_ISDIR(st.mode))) return -116;
    if (len && (r = depth ? (S_ISREG(st.mode) && !st.size ? nested_marker(o, path, depth, "whiteout", NULL, 0) : 0)
                           : layer_is_whiteout(path, &st, o->userxattr))) {
      if (r < 0) return r;
      m->whiteout = !i;
      m->last = i - 1;
      break;
    }
    int first = m->top < 0, dir = S_ISDIR(st.mode);
    if (!first && !dir && !need_data) { m->last = i - 1; break; }
    if (need_data && !S_ISREG(st.mode)) return -5;
    if (first) {
      m->top = i; m->st = st; m->depth = depth;
      strcpy(m->path, path); strcpy(m->data, data);
      // The index owns an independent link to a copied-up hard link group. The
      // second name can use that inode even before it has an upper directory entry.
      if (i && o->index && S_ISREG(st.mode) && st.nlink > 1) {
        char index[4096];
        if ((r = index_name(o, &st, index))) return r;
        struct lstat upper;
        r = layer_stat(index, &upper);
        if (!r) {
          if (!S_ISREG(upper.mode)) return -5;
          m->indexed = 1; m->st = upper;
          strcpy(m->path, index); m->data[0] = 0;
          break;
        }
        if (r != -2) return r;
      }
    }
    if (!dir) {
      int meta = 0;
      // Even with metacopy disabled a previous mount may have left a stub.
      // Its sparse data fork must never be exposed as the payload.
      if (S_ISREG(st.mode) && (!o->userxattr || o->visible < o->n)) {
        meta = depth ? nested_marker(o, path, depth, "metacopy", NULL, 0) : layer_is_metacopy(path, o->userxattr);
        if (meta < 0) return meta;
      }
      if (!meta) {
        if (need_data) {
          strcpy(m->data, *data ? data : path);
          m->st.size = st.size; m->st.blocks = st.blocks;
          need_data = 0;
        }
        break;
      }
      char target[4096];
      int n = read_redirect(o, path, depth, target);
      if (n < 0) return n;
      if (n && (r = redirect(s, name, target, len, i))) return r;
      if (n && *target == '/' && o->visible < o->n && i <= o->visible) {
        i = o->visible; end = o->n;
      } else if (!o->metacopy) return -5;
      need_data = 1;
      continue;
    }
    if (i && !m->lower_dir) { m->lower_dir = 1; strcpy(m->lower, name); }
    if (final && s->dirs && !(s->dirs[i] = strdup(raw))) return -12;
    if (i == last) continue;
    if (depth) {
      char value[2];
      r = nested_marker(o, path, depth, "opaque", value, 1);
      if (r == 1) r = *value == 'y';
    } else r = layer_opaque(path, 0, o->userxattr);
    if (r) {
      if (r < 0) return r;
      m->last = i;
      break;
    }
    if (len && (o->redirect == REDIR_ON || o->redirect == REDIR_FOLLOW)) {
      char target[4096];
      int n = read_redirect(o, path, depth, target);
      if (n < 0) return n;
      if (n && (r = redirect(s, name, target, len, i))) return r;
    }
  }
  return need_data ? -5 : 0;
}

// A metadata change only needs a sparse upper inode. A data write to an existing
// stub must finish promotion before the guest can observe a writable descriptor.
static int copy_one(struct overlay *o, const char *rel, size_t len, const struct match *m, int metadata) {
  char dst[4096];
  int r = join(o->layers, rel, len, dst);
  if (!r) r = check_root(&o->work);
  if (r) return r;
  if (!m->top) return *m->data && !metadata ? layer_promote(m->data, dst, o->userxattr) : 0;
  if (m->indexed) return layer_link(m->path, dst);
  int indexed = o->index && S_ISREG(m->st.mode) && m->st.nlink > 1;
  if (metadata && o->metacopy && !indexed && S_ISREG(m->st.mode) && !*m->data)
    return layer_copy_meta(m->path, dst, o->work.dir, o->userxattr, NULL);
  r = *m->data ? layer_copy_data(m->path, m->data, dst, o->work.dir) : layer_copy(m->path, dst, o->work.dir);
  if (!r && indexed) {
    char index[4096];
    if (!(r = index_name(o, &m->st, index))) r = layer_link(dst, index);
    if (r) layer_remove(dst, 0);
  }
  return r;
}
static int search(struct overlay *o, const char *rel, int parents, struct match *m, struct search *s) {
  int last = o->visible, r = 0;
  for (const char *p = rel;;) {
    size_t len = (size_t)(p - rel);
    r = scan(o, rel, len, last, s, m);
    if (r || !*p || !p[1]) break;
    if (m->top < 0) { r = -2; break; }
    if (!S_ISDIR(m->st.mode)) { r = -20; break; }
    if (parents && m->top && (r = copy_one(o, rel, len, m, 0))) break;
    last = m->last;
    const char *part = ++p;
    p += strcspn(p, "/");
    if (p == part || (p - part == 1 && part[0] == '.') ||
        (p - part == 2 && part[0] == '.' && part[1] == '.')) { r = -22; break; }
  }
  while (s->routes) {
    struct route *prev = s->routes->prev;
    free(s->routes);
    s->routes = prev;
  }
  return r;
}
static int walk(struct overlay *o, const char *rel, int parents, struct match *m) {
  return search(o, rel, parents, m, &(struct search){0});
}
static int path_in(struct overlay *o, const char *raw, char *out, int must_exist, struct match *m) {
  const char *rel = suffix(o, raw);
  int r = walk(o, rel, 0, m);
  if (r) return r;
  if (m->top < 0) {
    if (must_exist) return -2;
    return join(o->layers + !o->layers[0].dir, rel, strlen(rel), out);
  }
  strcpy(out, m->path);
  if (*rel && rel[strlen(rel) - 1] == '/' && strcmp(out, "/") && strlcat(out, "/", 4096) >= 4096) return -36;
  return 0;
}
int go_path(char *path) {
  if (!go_source(path)) return 0;
  struct overlay *o = retain(path);
  if (!o) return -116;
  struct match m;
  char raw[4096];
  strcpy(raw, path);
  pthread_mutex_lock(&o->mu);
  int r = path_in(o, raw, path, 0, &m);
  pthread_mutex_unlock(&o->mu);
  go_put(o->source);
  return r;
}

static uint64_t xino(const struct overlay *o, uint64_t dev, uint64_t ino);
struct item { struct ov_dent d; int priority; };
static int compare(const void *p, const void *q) {
  const struct item *a = p, *b = q;
  int cmp = strcmp(a->d.name, b->d.name);
  return cmp ? cmp : a->priority - b->priority;
}
// Sort all candidates once. A whiteout participates in the sort but never reaches getdents.
static int listing(struct overlay *o, const char *rel, struct ov_dent **list, int *count) {
  struct match m;
  char **dirs = calloc((size_t)o->visible + 1, sizeof *dirs);
  if (!dirs) return -12;
  struct item *items = NULL;
  int used = 0;
  int r = search(o, rel, 0, &m, &(struct search){.dirs = dirs});
  if (!r && (m.top < 0 || !S_ISDIR(m.st.mode))) r = m.top < 0 ? -2 : -20;
  if (r) goto out;
  for (int i = m.top; i <= m.last; i++) {
    if (!dirs[i]) continue;
    struct ov_dent *entries = NULL;
    int n = 0;
    struct overlay *inner = o->layers[i].nested;
    if (inner) {
      pthread_mutex_lock(&inner->mu);
      r = listing(inner, suffix(inner, dirs[i]), &entries, &n);
      pthread_mutex_unlock(&inner->mu);
    } else r = layer_list(dirs[i], &entries, &n);
    if (r == -2) { r = 0; continue; }
    if (r) goto out;
    if (!n) { free(entries); continue; }
    struct item *next = n > INT_MAX - used ? NULL : realloc(items, (size_t)(used + n) * sizeof *next);
    if (!next) { free(entries); r = -12; goto out; }
    items = next;
    for (int j = 0; j < n; j++) {
      items[used].d = entries[j];
      items[used++].priority = i;
    }
    free(entries);
  }
  if (used > 1) qsort(items, used, sizeof *items, compare);
  *list = used ? malloc((size_t)used * sizeof **list) : NULL;
  if (used && !*list) { r = -12; goto out; }
  *count = 0;
  size_t parent_len = strlen(rel);
  if (parent_len && rel[parent_len - 1] == '/') parent_len--;
  for (int j = 0; j < used; j++) {
    struct ov_dent *d = &items[j].d;
    if (j && !strcmp(items[j - 1].d.name, d->name)) continue;
    if (o->layers[items[j].priority].nested || o->index || o->xino) {
      char child[4096];
      if (snprintf(child, sizeof child, "%.*s/%s", (int)parent_len, rel, d->name) >= (int)sizeof child) { r = -36; break; }
      struct match visible;
      r = walk(o, child, 0, &visible);
      if (r) break;
      if (visible.top < 0) continue;
      d->ino = xino(o, visible.st.dev, visible.st.ino);
      d->type = (visible.st.mode >> 12) & 15;
    } else if (d->type == DT_REG || d->type == DT_CHR || d->type == DT_UNKNOWN) {
      char path[4096];
      struct lstat st;
      const char *dir = dirs[items[j].priority];
      if (snprintf(path, sizeof path, "%s/%s", strcmp(dir, "/") ? dir : "", d->name) >= (int)sizeof path) { r = -36; break; }
      r = layer_stat(path, &st);
      if (r == -2) { r = 0; continue; }
      if (r) break;
      r = layer_is_whiteout(path, &st, o->userxattr);
      if (r < 0) break;
      if (r) { r = 0; continue; }
      d->type = (st.mode >> 12) & 15;
    }
    (*list)[(*count)++] = *d;
  }
  if (r) { free(*list); *list = NULL; }
out:
  for (int i = 0; i <= o->visible; i++) free(dirs[i]);
  free(dirs);
  free(items);
  return r;
}
int go_fd(int fd) {
  char source[4096];
  return gm_fd(fd, 1) && gm_origin(fd, source, NULL) && go_source(source);
}
static int fd_source(int fd, char raw[4096]) {
  if (!gm_fd(fd, 1)) return 1;
  char target[4096], place[4096];
  if (!gm_origin(fd, raw, target) || !go_source(raw)) return 1;
  if (sys_fd_guest(fd, place, sizeof place) || !inside(place, target)) return -116;
  return strlcat(raw, place + (strcmp(target, "/") ? strlen(target) : 0), 4096) >= 4096 ? -36 : 0;
}
// Exec must consume the lower bytes, but execution rights come from the visible inode.
static int exec_path(char *raw, int fd, struct lstat *meta) {
  meta->mode = 0;
  if (!go_source(raw)) return 0;
  struct overlay *o = retain(raw);
  if (!o) return -116;
  struct match m;
  pthread_mutex_lock(&o->mu);
  int r = walk(o, suffix(o, raw), 0, &m);
  if (!r && m.top < 0) r = -2;
  if (!r) {
    const char *data = *m.data ? m.data : m.path;
    // A promoted or replaced file may no longer correspond to this descriptor.
    // In particular, never execute a stale lower file using its original set-ID bits.
    if (fd >= 0 && !sys_same_file(fd, data)) r = -116;
    else {
      if (*m.data) *meta = m.st;
      strcpy(raw, data);
    }
  }
  pthread_mutex_unlock(&o->mu);
  go_put(o->source);
  return r;
}
int go_exec_path(char *path, struct lstat *meta) {
  int r = gm_raw(path, path, 1);
  return r ? r : exec_path(path, -1, meta);
}
int go_exec_fd(int fd, struct lstat *meta) {
  char raw[4096];
  int r = fd_source(fd, raw);
  return r == 1 ? 0 : r ? r : exec_path(raw, fd, meta);
}
int go_list_fd(int fd, struct ov_dent **list, int *count) {
  char raw[4096];
  int r = fd_source(fd, raw);
  if (r) return r;
  struct overlay *o = retain(raw);
  if (!o) return -116;
  pthread_mutex_lock(&o->mu);
  r = listing(o, suffix(o, raw), list, count);
  pthread_mutex_unlock(&o->mu);
  go_put(o->source);
  return r;
}

// Remember the guest overlay names for the mutating calls. The preparatory walk and permission
// checks see the file as it is. Copy-up waits until dispatch, after the syscall can be interrupted.
static __thread char pending[2][4096], payload[4096];
static __thread struct lstat merged_stat;

// Reserve the high inode bits for the underlying filesystem, with the same
// overflow fallback as xino. A physical hard link receives the same prefix.
static uint64_t xino(const struct overlay *o, uint64_t dev, uint64_t ino) {
  if (!o->xino || ino >> 54) return ino;
  for (int i = !o->layers->dir; i <= o->n; i++)
    if (o->layers[i].dev == dev) return ino | ((uint64_t)(i + 1) << 54);
  return ino;
}
int go_args(sys_args_t *a, int nr, const uint64_t *x) {
  int pair = nr == 37 || nr == 38 || nr == 276;
  int i = nr == 36;
  int fd = -1;
  if (nr == 37 && (x[4] & 0x1000) && !a->names[0][0]) fd = (int)x[0];
  if (!i && !strncmp(a->names[0], "/proc/", 6) && strstr(a->names[0], "/fd/") &&
      ((nr == 37 && (x[4] & 0x400)) || nr == 5 || nr == 14 || nr == 45 || nr == 53 || nr == 54 || nr == 88)) {
    char link[4096];
    if (!proc_path(a->names[0], link, 1) && !strncmp(link, "/dev/fd/", 8)) fd = atoi(link + 8);
    // A live named fd has already been resolved by mounted_link. A stale proc reference
    // must not provide a second route to change the physical backing file.
    if (nr != 37 && fd >= 0 && go_fd(fd)) return -116;
  }
  if (nr == 37 && fd >= 0 && go_source(a->names[1])) {
    if (memfd_tmpfile_any() && memfd_tmpfile_mount(fd) >= 0) i = 1;
    else if (fd_source(fd, a->names[0])) return -116;
  }
  if (!go_source(a->names[i])) {
    if (pair && go_source(a->names[1])) return -18;
    return 0;
  }
  struct overlay *o = retain(a->names[i]);
  if (!o) return -116;
  int create = nr == 33 || nr == 34 || nr == 36 || (nr == 56 && (x[2] & 0100) && !(x[2] & 010000000));
  int mutate = create || pair || nr == 35 || nr == 5 || nr == 6 || nr == 14 || nr == 15 ||
               nr == 45 || nr == 53 || nr == 54 || nr == 88 ||
               (nr == 56 && !(x[2] & 010000000) && (x[2] & (3 | 01000 | 020000000)));
  int r = mutate && !o->layers->dir ? -30 : 0;
  // Validate these before a possible copy-up. Dispatch also checks the actual attribute
  // it receives, in case the caller has changed its buffer in the meantime.
  if (!r && (nr == 5 || nr == 6 || nr == 14 || nr == 15)) {
    char name[257];
    r = sys_xattr_args(nr <= 6, x[1], x[2], x[3], x[4], name, NULL);
    if (!r && sys_overlay_attr(name)) r = -1;
  }
  if (pair && !inside(a->names[1], o->source)) r = -18;
  pthread_mutex_lock(&o->mu);
  for (int j = i; !r && j <= (pair || nr == 36); j++) {
    strcpy(pending[j], a->names[j]);
    struct match m;
    r = path_in(o, pending[j], a->names[j], !create && !j, &m);
    if (!r && !j && m.top >= 0) {
      if (*m.data) { strcpy(payload, m.data); a->overlay_data = payload; }
      if ((*m.data || o->xino) && (nr == 79 || nr == 264 || nr == 291)) {
        merged_stat = m.st;
        merged_stat.ino = xino(o, m.st.dev, m.st.ino);
        if (o->xino && !(m.st.ino >> 54)) merged_stat.dev = o->layers[!o->layers->dir].dev;
        a->overlay_stat = &merged_stat;
      }
    }
  }
  pthread_mutex_unlock(&o->mu);
  if (!r && nr == 37 && fd >= 0 && !i && !sys_same_file(fd, a->names[0]) &&
      (!a->overlay_data || !sys_same_file(fd, a->overlay_data))) r = -116;
  if (i) pending[0][0] = 0;
  a->on_overlay = 1;
  if (mutate) a->overlay = pending;
  go_put(o->source);
  return r;
}

// Removing an upper file might uncover another layer. A lower file also needs a whiteout if the
// upper file is a different type, or the upper directory opaque. Nothing under a lower is changed.
static int lower_exists(struct overlay *o, const char *rel) {
  struct match m;
  int r = search(o, rel, 0, &m, &(struct search){.ignore_upper = 1});
  return r ? r : m.top > 0;
}
static int empty_dir(struct overlay *o, const char *rel) {
  struct ov_dent *l;
  int n, r = listing(o, rel, &l, &n);
  if (r) return r;
  free(l);
  return n ? -39 : 0;
}
static int scratch(struct overlay *o, char name[4096]) {
  int r = check_root(&o->work);
  if (r) return r;
  int n = snprintf(name, 4096, "%s/.dkl-%08x%08x%08x", o->work.dir, arc4random(), arc4random(), arc4random());
  return n < 0 || n >= 4096 ? -36 : 0;
}
// A directory that appears empty may still contain whiteouts. Remove only those markers,
// after the directory is out of the way, without following a symlink or traversing a tree.
static int discard_dir(const struct overlay *o, const char *dir) {
  struct ov_dent *l;
  int n, r = layer_list(dir, &l, &n);
  if (r) return r;
  for (int i = 0; i < n; i++) {
    char path[4096];
    struct lstat st;
    if (snprintf(path, sizeof path, "%s/%s", dir, l[i].name) >= (int)sizeof path) { r = -36; break; }
    if ((r = layer_stat(path, &st))) break;
    r = layer_is_whiteout(path, &st, o->userxattr);
    if (r <= 0) { if (!r) r = -39; break; }
    if ((r = layer_remove(path, 0))) break;
  }
  free(l);
  return r ? r : layer_remove(dir, 1);
}
static int remove_entry(struct overlay *o, const char *rel, const char *upper, const struct match *m, int dir) {
  if (m->top < 0) return -2;
  if (!*rel) return -16;
  if (dir != !!S_ISDIR(m->st.mode)) return dir ? -20 : -21;
  int r;
  if (dir && (r = empty_dir(o, rel))) return r;
  if (m->top) return layer_whiteout(upper, o->userxattr);
  int hide = lower_exists(o, rel);
  if (hide < 0) return hide;
  if (!hide && !dir) return layer_remove(upper, 0);
  char saved[4096];
  if ((r = scratch(o, saved))) return r;
  if (hide) {
    if ((r = layer_whiteout(saved, o->userxattr))) return r;
    if ((r = layer_move(saved, upper, 1))) { layer_remove(saved, 0); return r; }
  } else if ((r = layer_move(upper, saved, 0))) return r;
  r = dir ? discard_dir(o, saved) : layer_remove(saved, 0);
  if (r && !layer_move(saved, upper, hide) && hide) layer_remove(saved, 0);
  return r;
}
static int copy_for_write(struct overlay *o, const char *rel, const struct match *m) {
  if (m->top < 0) return -2;
  size_t len = strlen(rel);
  if (len && rel[len - 1] == '/') len--;
  return copy_one(o, rel, len, m, 0);
}
static int movable_dir(struct overlay *o, const char *rel, const char *upper, const struct match *m) {
  if (!S_ISDIR(m->st.mode)) return 0;
  if (o->redirect == REDIR_ON) return 0;
  // Without redirect creation, Linux returns EXDEV for a lower or merged directory.
  if (m->top) return -18;
  int r = layer_opaque(upper, 0, o->userxattr);
  if (r) return r < 0 ? r : 0;
  r = lower_exists(o, rel);
  return r < 0 ? r : r ? -18 : 0;
}
// Move only the upper directory. Its lower contents stay at the original name.
// Preserve an existing absolute redirect across repeated moves. A relative redirect
// must be made absolute when the new parent differs.
static int redirect_move(struct overlay *o, const char *path, const struct match *m, int cover) {
  if (!S_ISDIR(m->st.mode)) return 0;
  int r = layer_opaque(path, 0, o->userxattr);
  if (r) return r < 0 ? r : 0;
  if (o->redirect == REDIR_ON && *m->lower) {
    char target[4096];
    int n = layer_get_redirect(path, target, o->userxattr);
    if (n < 0) return n;
    if (n && *target == '/') return 0;
    if (n) {
      char absolute[4096];
      size_t parent = (size_t)(strrchr(m->lower, '/') + 1 - m->lower);
      if (snprintf(absolute, sizeof absolute, "%.*s%s", (int)parent, m->lower, target) >= (int)sizeof absolute) return -36;
      return layer_set_redirect(path, absolute, o->userxattr);
    }
    if (m->lower_dir) return layer_set_redirect(path, m->lower, o->userxattr);
  }
  return cover ? layer_opaque(path, 1, o->userxattr) : 0;
}
// Rename in upper. Prepare the replacement whiteout before publishing the new name. In
// particular, an overwritten lower entry must never get renamed in its original layer.
static int rename_entry(struct overlay *o, const char *from, char *src, const struct match *a,
                        const char *to, char *dst, const struct match *b, unsigned flags) {
  int exchange = flags & 2, dir = S_ISDIR(a->st.mode);
  if (a->top < 0 || (exchange && b->top < 0)) return -2;
  if (!*from || !*to) return -16;
  if ((flags & 1) && b->top >= 0) return -17;
  if (!strcmp(from, to) || (a->top == b->top && a->st.ino == b->st.ino && a->st.dev == b->st.dev)) return 0;
  if ((dir && inside(to, from)) || (exchange && S_ISDIR(b->st.mode) && inside(from, to))) return -22;
  if (!exchange && b->top >= 0 && dir != !!S_ISDIR(b->st.mode)) return dir ? -20 : -21;
  int r = movable_dir(o, from, src, a);
  if (!r && exchange) r = movable_dir(o, to, dst, b);
  if (!r && !exchange && b->top >= 0 && dir) r = empty_dir(o, to);
  if (r) return r;
  if ((r = copy_for_write(o, from, a))) return r;
  if (exchange) {
    if ((r = copy_for_write(o, to, b))) return r;
    if ((r = redirect_move(o, src, a, 1)) || (r = redirect_move(o, dst, b, 1))) return r;
    return layer_move(src, dst, 1);
  }
  int hide = (flags & 4) || a->top ? 1 : lower_exists(o, from);
  if (hide < 0) return hide;
  char white[4096], old[4096];
  int backup = b->whiteout || (dir && !b->top);
  if (hide && ((r = scratch(o, white)) || (r = layer_whiteout(white, o->userxattr)))) return r;
  if (backup && ((r = scratch(o, old)) || (r = layer_move(dst, old, 0)))) goto fail;
  if (dir) r = redirect_move(o, src, a, b->whiteout || b->top >= 0);
  // Exchange first so the old name cannot uncover a lower, even if publication fails.
  int swapped = 0;
  if (!r && hide) {
    r = layer_move(white, src, 1);
    swapped = !r;
  }
  if (!r) r = layer_move(swapped ? white : src, dst, 0);
  if (r) {
    if (swapped && layer_move(white, src, 1)) hide = 0;  // never discard the original
    if (backup) layer_move(old, dst, 0);
    goto fail;
  }
  if (backup) {
    if (b->whiteout) layer_remove(old, 0);
    else discard_dir(o, old);
  }
  return 0;
fail:
  if (hide) layer_remove(white, 0);
  return r;
}

static int upper_path(struct overlay *o, const char *rel, char *path, struct match *m) {
  int r = walk(o, rel, 1, m);
  if (r) return r;
  size_t len = strlen(rel);
  if (len && rel[len - 1] == '/') {
    if (m->top >= 0 && !S_ISDIR(m->st.mode)) return -20;
    len--;
  }
  return join(o->layers, rel, len, path);
}
// Check the merged parent before materializing any directories. The parent of the
// physical lower file need not have the same owner or mode as the visible parent.
static int check_entry(struct overlay *o, const char *rel, int create, int moving) {
  struct match m, d;
  int r = walk(o, rel, 0, &m);
  if (r || (create && m.top >= 0)) return r;
  if (!*rel) return -16;
  char parent[4096];
  strcpy(parent, rel);
  size_t end = strlen(parent) - 1;
  if (parent[end] == '/') parent[end] = 0;
  char *slash = strrchr(parent, '/');
  if (!slash) return -16;
  *slash = 0;
  if ((r = walk(o, parent, 0, &d))) return r;
  if (d.top < 0) return -2;
  idmap_stat_to_vfs(&d.st);
  if (m.top >= 0) idmap_stat_to_vfs(&m.st);
  return perm_overlay_entry(&d.st, m.top < 0 ? NULL : &m.st, moving);
}
static size_t parent_length(const char *rel) {
  size_t n = strlen(rel);
  if (n && rel[n - 1] == '/') n--;
  while (n && rel[n - 1] != '/') n--;
  return n;
}
static int64_t change(struct overlay *o, ctx_t *c, uint8_t mask, void (*perform)(ctx_t *, uint8_t), int *locked) {
  int nr = (int)c->x[8], i = !c->args->overlay[0][0];
  int pair = !i && (nr == 37 || nr == 38 || nr == 276);
  sys_args_t *args = c->args;
  const char *rel = suffix(o, args->overlay[i]);
  char *path = args->names[i];
  struct match m;
  int r = 0;
  const char *to = pair ? suffix(o, args->overlay[1]) : NULL;
  size_t parent = parent_length(rel);
  int moving = pair && (parent != parent_length(to) || strncmp(rel, to, parent));
  if (args->overlay_fd) {
    int fd = args->overlay_fd - 1;
    if ((r = walk(o, rel, 0, &m))) return r;
    if (m.top < 0 || (!sys_same_file(fd, m.path) && (!*m.data || !sys_same_file(fd, m.data)))) return -116;
  }
  if (nr == 35 || nr == 38 || nr == 276) r = check_entry(o, rel, 0, moving);
  if (nr == 33 || nr == 34 || i || (nr == 56 && (c->x[2] & 0100)))
    r = check_entry(o, rel, 1, 0);
  if (!r && pair) r = check_entry(o, to, nr == 37, moving && nr == 276 && (c->x[4] & 2));
  if (r) return r;
  if (nr == 56 && (c->x[2] & 0100) && *rel && rel[strlen(rel) - 1] == '/') return -21;
  // An existing file opened with O_RDONLY | O_CREAT needs no writable copy. Drop
  // O_CREAT before handing its resolved path to the physical store.
  if (nr == 56 && (c->x[2] & (3 | 0300 | 01000 | 020000000)) == 0100) {
    if ((r = walk(o, rel, 0, &m))) return r;
    if (m.top >= 0) {
      if (S_ISDIR(m.st.mode)) return -21;
      strcpy(path, m.path);
      c->x[2] &= ~0100ull;
      int64_t denied = perm_gate(c);
      if (*m.data) strcpy(path, m.data);
      pthread_mutex_unlock(&o->mu);
      *locked = 0;
      if (!denied) perform(c, mask);
      c->x[2] |= 0100;
      return denied ? denied : (int64_t)c->x[0];
    }
  }
  if ((r = upper_path(o, rel, path, &m))) return r;
  if (nr == 35) return remove_entry(o, rel, path, &m, !!(c->x[2] & 0x200));
  if (pair) {
    struct match d;
    char *dest = args->names[1];
    if ((r = upper_path(o, to, dest, &d))) return r;
    if (nr != 37) return rename_entry(o, rel, path, &m, to, dest, &d, nr == 276 ? (unsigned)c->x[4] : 0);
    if (d.top >= 0) return -17;
    if (S_ISDIR(m.st.mode)) return -1;
    if ((r = copy_for_write(o, rel, &m))) return r;
    m = d;
    path = dest;
  } else if (nr == 33 || nr == 34 || i) {
    if (m.top >= 0) return -17;
  } else if (nr == 56) {
    unsigned flags = (unsigned)c->x[2];
    if (m.top >= 0 && (flags & 0300) == 0300) return -17;
    if (m.top < 0 && !(flags & 0100)) return -2;
    if (m.top >= 0) {
      if (S_ISDIR(m.st.mode) && !(flags & 020000000)) return -21;
      if (S_ISLNK(m.st.mode)) return -40;
      if ((r = copy_for_write(o, rel, &m))) return r;
    }
  } else {
    if (m.top < 0) return -2;
    if ((r = copy_one(o, rel, strlen(rel), &m, nr != 45))) return r;
  }
  // Keep the marker until all checks have succeeded, and restore it if creation fails.
  char saved[4096];
  if (m.whiteout && ((r = scratch(o, saved)) || (r = layer_move(path, saved, 0)))) return r;
  // Opening a FIFO can wait for another task in this same mount.
  if (nr == 56 && !m.whiteout && m.top >= 0 && !S_ISREG(m.st.mode) && !S_ISDIR(m.st.mode)) {
    pthread_mutex_unlock(&o->mu);
    *locked = 0;
  }
  int64_t result = perm_gate(c);
  if (!result) { perform(c, mask); result = (int64_t)c->x[0]; }
  if (m.whiteout) {
    if (!result && nr == 34 && (r = layer_opaque(path, 1, o->userxattr))) {
      layer_remove(path, 1);
      result = r;
    }
    if (result < 0) layer_move(saved, path, 0);
    else layer_remove(saved, 0);
  }
  return result;
}
void go_dispatch(ctx_t *c, uint8_t mask, void (*perform)(ctx_t *, uint8_t)) {
  struct overlay *o = retain(c->args->overlay[!c->args->overlay[0][0]]);
  if (!o) { c->x[0] = (uint64_t)-116; return; }
  int locked = 1;
  pthread_mutex_lock(&o->mu);
  int64_t r = o->layers->dir ? change(o, c, mask, perform, &locked) : -30;
  if (locked) pthread_mutex_unlock(&o->mu);
  go_put(o->source);
  c->x[0] = (uint64_t)r;
}
// bind(2) resolves its sockaddr before the host bind. Keep the whiteout recoverable
// until dispatch reports whether the socket was actually created.
static __thread struct overlay *binding;
int go_bind(char *path) {
  struct overlay *o = retain(path);
  if (!o) return -116;
  char raw[4096];
  strcpy(raw, path);
  struct match m;
  pthread_mutex_lock(&o->mu);
  int r = o->layers->dir ? check_entry(o, suffix(o, raw), 1, 0) : -30;
  if (!r) r = upper_path(o, suffix(o, raw), path, &m);
  if (!r && m.top >= 0) r = -98;
  pending[1][0] = 0;
  if (!r && m.whiteout) {
    strcpy(pending[0], path);
    if (!(r = scratch(o, pending[1]))) r = layer_move(path, pending[1], 0);
  }
  if (!r) binding = o;
  else {
    pthread_mutex_unlock(&o->mu);
    go_put(o->source);
  }
  return r;
}
void go_bound(int success) {
  struct overlay *o = binding;
  if (!o) return;
  binding = NULL;
  if (pending[1][0]) {
    if (success) layer_remove(pending[1], 0);
    else layer_move(pending[1], pending[0], 0);
  }
  pthread_mutex_unlock(&o->mu);
  go_put(o->source);
}

// A read-only descriptor may refer to a lower inode even on a writable mount. Route metadata
// updates through the merged name and normal copy-up path. Never mutate a stale backing inode.
int go_metadata(ctx_t *c) {
  int fd = (int)c->x[0], nr = (int)c->x[8];
  sys_args_t args = {0};
  int r = fd_source(fd, args.names[0]);
  if (r == 1) return 0;
  int reading = nr == 10 || nr == 13 || nr == 79 || nr == 80 || nr == 291;
  if ((nr == 53 && !(c->x[3] & 0x1000)) || (nr == 54 && !(c->x[4] & 0x1000)) ||
      (nr == 88 && c->x[1] && !(c->x[3] & 0x1000))) r = -2;
  args.mount_id = gm_fd(fd, 1);
  args.mount_flags = gm_fd(fd, 0);
  if (!r && !reading && (args.mount_flags & GM_RDONLY)) r = -30;
  ctx_t call = *c;
  call.args = &args;
  if (nr == 7 || nr == 10 || nr == 13 || nr == 16) {
    call.x[8] = (uint64_t)(nr - 2);  // fsetxattr/fremovexattr to their path forms
    call.x[0] = 1;  // the path was already copied
    args.path[0] = args.names[0];
  } else {
    if (nr == 80) {
      call.x[8] = 79; call.x[2] = c->x[1]; call.x[3] = 0;
    } else if (nr == 52) {
      call.x[8] = 53; call.x[2] = c->x[1];
    } else if (nr == 55) {
      call.x[8] = 54; call.x[2] = c->x[1]; call.x[3] = c->x[2]; call.x[4] = 0;
    } else if (nr == 54) call.x[4] &= ~0x1000ull;
    else if (nr == 88) {
      call.x[3] &= ~0x1000ull;
      if (c->x[2]) memcpy(args.times, c->args->times, sizeof args.times);
    }
    call.x[0] = (uint64_t)-100; call.x[1] = 1;
    args.path[1] = args.names[0];
  }
  if (!r) r = go_args(&args, (int)call.x[8], call.x);
  if (!r && !sys_same_file(fd, args.names[0]) && (!args.overlay_data || !sys_same_file(fd, args.overlay_data))) r = -116;
  // Unlinked or replaced objects still have a valid open descriptor.
  if (reading && (r || (!args.overlay_data && !args.overlay_stat))) return 0;
  if (!reading) args.overlay_fd = fd + 1;
  if (!r) sys_dispatch_fds(&call, 0);
  c->x[0] = r ? (uint64_t)r : call.x[0];
  return 1;
}

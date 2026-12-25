// The render node's /dev and /sys tree and its path and stat hooks.
#include "vm.h"
#include "gpu.h"
#include <removefile.h>

#define SLOT "0000:00:02.0"
#define PCI_ROOT "/sys/devices/pci0000:00"
#define PCI PCI_ROOT "/" SLOT
#define VIRTIO PCI "/virtio0"
#define RENDER VIRTIO "/drm/renderD128"
#define CHAR_NODE "/sys/dev/char/226:128"

// readlink returns the relative spelling. Path lookup needs the resolved guest name before any ..
static const struct { const char *path, *relative, *target; } links[] = {
  {CHAR_NODE, "../../devices/pci0000:00/" SLOT "/virtio0/drm/renderD128", RENDER},
  {RENDER "/device", "../..", VIRTIO},
  {VIRTIO "/subsystem", "../../../../bus/virtio", "/sys/bus/virtio"},
  {PCI "/subsystem", "../../../bus/pci", "/sys/bus/pci"},
  {"/sys/bus/pci/devices/" SLOT, "../../../devices/pci0000:00/" SLOT, PCI},
  {"/sys/bus/virtio/devices/virtio0", "../../../devices/pci0000:00/" SLOT "/virtio0", VIRTIO},
};
static char gpu_dir[1024];
static struct stat node_st, dri_st;

static void gpu_cleanup(void) { removefile(gpu_dir, NULL, REMOVEFILE_RECURSIVE); }
static int mkfile(const char *path, const char *text) {
  char p[1200];
  snprintf(p, sizeof p, "%s%s", gpu_dir, path);
  FILE *f = fopen(p, "w");
  if (!f) return -1;
  fputs(text, f);
  fclose(f);
  return 0;
}
static void mkdirs(const char *path) {
  char p[1200];
  snprintf(p, sizeof p, "%s%s", gpu_dir, path);
  for (char *s = p + strlen(gpu_dir) + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(p, 0755); *s = '/'; }
  mkdir(p, 0755);
}

int gpu_make_tree(const char *priv, int cleanup) {
  int ok = 1;
  snprintf(gpu_dir, sizeof gpu_dir, "%s/gpu-XXXXXX", priv);
  if (!mkdtemp(gpu_dir)) return 0;
  if (cleanup) atexit(gpu_cleanup);
  mkdirs("/dev/dri");
  mkdirs("/sys/dev/char");
  mkdirs(RENDER);
  mkdirs("/sys/bus/pci/devices");
  mkdirs("/sys/bus/virtio/devices");
  for (size_t i = 0; i < sizeof links / sizeof links[0]; i++) {
    char path[1200];
    snprintf(path, sizeof path, "%s%s", gpu_dir, links[i].path);
    if (symlink(links[i].relative, path)) ok = 0;
  }
  if (mkfile(PCI "/vendor", "0x1af4\n") || mkfile(PCI "/device", "0x1050\n") ||
      mkfile(PCI "/subsystem_vendor", "0x1af4\n") || mkfile(PCI "/subsystem_device", "0x1100\n") ||
      mkfile(PCI "/class", "0x038000\n") || mkfile(PCI "/revision", "0x01\n") ||
      mkfile(PCI "/uevent", "DRIVER=virtio-pci\nPCI_CLASS=38000\nPCI_ID=1AF4:1050\nPCI_SUBSYS_ID=1AF4:1100\n"
                            "PCI_SLOT_NAME=" SLOT "\nMODALIAS=pci:v00001AF4d00001050sv00001AF4sd00001100bc03sc80i00\n") ||
      mkfile(VIRTIO "/uevent", "DRIVER=virtio_gpu\nMODALIAS=virtio:d00000010v00001AF4\n") ||
      mkfile(RENDER "/dev", "226:128\n") || mkfile(RENDER "/uevent", "MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\n") ||
      mkfile(GPU_NODE_PATH, "")) ok = 0;
  char node[1200];
  snprintf(node, sizeof node, "%s/dev/dri", gpu_dir);
  if (stat(node, &dri_st)) ok = 0;
  snprintf(node, sizeof node, "%s%s", gpu_dir, GPU_NODE_PATH);
  if (stat(node, &node_st)) ok = 0;
  if (!ok) fprintf(stderr, "[dockless gpu] no node in %s: %s\n", gpu_dir, strerror(errno));
  return ok;
}

// libc realpath probes every ancestor with readlink. An image may have an empty /sys.
int gpu_sys_parent(const char *g) {
  return (!strcmp(g, "/sys") || !strcmp(g, "/sys/dev") || !strcmp(g, "/sys/dev/char") ||
          !strcmp(g, "/sys/devices") || !strcmp(g, "/sys/bus")) && gpu_on();
}

static int gpu_tree(const char *g) {
  static const char *roots[] = {"/dev/dri", CHAR_NODE, PCI_ROOT, "/sys/bus/pci", "/sys/bus/virtio"};
  // The roots' parents, exactly: realpath reads each one (the rest of /sys/devices stays the guest's).
  static const char *parents[] = {"/sys/dev", "/sys/dev/char", "/sys/devices", "/sys/bus"};
  if (*g != '/') return 0;
  for (size_t i = 0; i < sizeof parents / sizeof parents[0]; i++) if (!strcmp(g, parents[i])) return 1;
  for (size_t i = 0; i < sizeof roots / sizeof roots[0]; i++) {
    size_t n = strlen(roots[i]);
    if (!strncmp(g, roots[i], n) && (!g[n] || g[n] == '/')) return 1;
  }
  return 0;
}
// A .. leaving the tree goes back through the guest's lookup (e.g. /dev/dri/../null).
int gpu_clean(const char *guest, char *buf, int follow) {
  int sound = snd_path(guest, NULL) || cgroup_path(guest, NULL);  // (trees of the same kind, below)
  if (!sound && strncmp(guest, "/dev/", 5) && strncmp(guest, "/sys/", 5)) return 0;
  int inside = gpu_tree(guest);
  if (!inside && !strstr(guest, "/.") && !strstr(guest, "//")) return 0;
  if (strlen(guest) >= 4096 || (inside && !gpu_on())) return 0;
  const char *g = guest;
  char *w = buf;
  while (*g) {
    g += strspn(g, "/");
    size_t n = strcspn(g, "/");
    if (!n) break;
    if ((n == 2 && !strncmp(g, "..", 2)) || (n == 1 && *g == '.')) {
      *w = 0;
      char host[4096];
      int snd = snd_path(buf, host) || cgroup_path(buf, host);
      if (snd || (gpu_tree(buf) && gpu_on())) {
        struct stat st;
        if (!snd && snprintf(host, sizeof host, "%s%s", gpu_dir, buf) >= (int)sizeof host) return -36;
        if (stat(host, &st)) return -sys_lerr(errno);
        if (!S_ISDIR(st.st_mode)) return -20;
      }
      if (n == 2) while (w > buf && *--w != '/') {}
    } else {
      if (w - buf + 1 + n >= 4096) return -36;
      *w++ = '/';
      memcpy(w, g, n);
      w += n;
      *w = 0;
      if (follow > 0 || g[n]) {
        for (size_t i = 0; i < sizeof links / sizeof links[0]; i++) {
          if (!strcmp(buf, links[i].path) && gpu_on()) {
            w = buf + strlcpy(buf, links[i].target, 4096);
            inside = 1;
            break;
          }
        }
      }
    }
    g += n;
  }
  if (w == buf || g[-1] == '/') {
    if (w - buf >= 4095) return -36;
    *w++ = '/';
  }
  *w = 0;
  return sound || snd_path(buf, NULL) || cgroup_path(buf, NULL) || inside || (gpu_tree(buf) && gpu_on());
}
// sys/: the node's tree in place of the image's (out NULL: only whether)
int gpu_path(const char *g, char *out) {
  if (!gpu_tree(g) || !gpu_on() || strlen(g) >= 4096) return 0;
  if (out) snprintf(out, 4096, "%s%s", gpu_dir, g);
  return 1;
}
const char *gpu_guest(const char *host) {
  if (gpu_state_load() <= 0) return NULL;
  size_t n = strlen(gpu_dir);
  return !strncmp(host, gpu_dir, n) && gpu_tree(host + n) ? host + n : NULL;
}
// sys/: whether a host file is the node (open makes one, stat says a character device 226:128)
uint64_t gpu_node_ino(dev_t dev, uint64_t dir) {
  return gpu_state_load() > 0 && dev == dri_st.st_dev && dir == dri_st.st_ino ? node_st.st_ino : 0;
}
int gpu_node_st(const struct stat *s) { return gpu_state_load() > 0 && s->st_dev == node_st.st_dev && s->st_ino == node_st.st_ino; }
int gpu_node(const char *host) {
  struct stat st;
  return gpu_state_load() > 0 && !stat(host, &st) && gpu_node_st(&st);
}
// A node's pipe, including the dup behind /proc/self/fd/N: stat the node itself.
int gpu_pipe_st(struct stat *s) {
  if (!S_ISFIFO(s->st_mode) || gpu_state_load() <= 0) return 0;
  if (!gpu_is_pipe(s->st_dev, s->st_ino)) return 0;
  *s = node_st;
  return 1;
}

void gpu_node_reset(void) {
  if (*gpu_dir) gpu_cleanup();
  *gpu_dir = 0;
  node_st = dri_st = (struct stat){0};
}

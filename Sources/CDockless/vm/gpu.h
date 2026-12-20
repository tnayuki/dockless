// The render node's renderer and private VM hooks.
#pragma once
#include <pthread.h>
#include <stdint.h>
#include <sys/types.h>

// Fixed-width renderer arguments, also sent over the private socket.
struct gpu_image {
  uint32_t target, format, bind, width, height, depth, array_size, last_level, nr_samples, flags;
};
struct gpu_layout {
  struct gpu_image image;
  uint32_t size, stride, bpp;
};
struct gpu_box { uint32_t x, y, z, w, h, d; };
struct gpu_transfer {
  uint32_t handle;
  struct gpu_box box;
  uint32_t level, offset, stride, layer_stride;
};
// Virgl supplies the first byte of the box. DrmVirtGpuBlob leaves
// offset zero and addresses the backing with the same x,y as the image.
static inline uint32_t gpu_box_offset(const struct gpu_layout *l, const struct gpu_transfer *t) {
  return t->offset ? t->offset : t->box.y * l->stride + t->box.x * l->bpp;
}
void gpu_copy_box(const struct gpu_layout *l, const struct gpu_transfer *t, int write,
                  uint8_t *backing, uint8_t *image);

// Commands and names are host copies. A mapped blob stays valid until resource_unmap.
struct gpu_renderer {
  void (*get_cap_set)(uint32_t id, uint32_t *max_version, uint32_t *size);
  void (*fill_caps)(uint32_t id, uint32_t version, void *buf);
  int (*context_create)(uint32_t ctx, uint32_t name_len, const char *name, uint32_t capset);
  void (*context_destroy)(uint32_t ctx);
  void (*ctx_attach_resource)(uint32_t ctx, uint32_t res);
  void (*ctx_detach_resource)(uint32_t ctx, uint32_t res);
  int (*submit_cmd)(uint32_t ctx, const void *cmd, uint32_t size);
  int (*create_blob)(uint32_t ctx, uint32_t res, uint32_t mem, uint32_t flags, uint64_t blob_id, uint64_t size);
  int (*resource_map)(uint32_t res, void **hva, uint64_t *size);
  int (*resource_unmap)(uint32_t res);
  void (*resource_unref)(uint32_t res);
  int (*resource_create)(uint32_t res, const struct gpu_layout *layout);
  int (*transfer)(uint32_t ctx, uint32_t res, int write, const struct gpu_transfer *t);
  int (*create_fence)(uint32_t ctx, uint32_t ring, int ringed, uint64_t id);
};
// Completion can be synchronous. Unringed fences share one global timeline.
typedef void (*gpu_done_fn)(uint32_t ctx, uint32_t ring, int ringed, uint64_t id);
int gpu_renderer_load(const char *dir, int verbose, gpu_done_fn done, struct gpu_renderer *out);

int gpu_remote_renderer(struct gpu_renderer *out);
void gpu_device_lost(void);
int gpu_dead(void);
int gpu_res_chunk(uint64_t pa);  // 1 a resource's chunk of guest RAM, 0 not, -1 unknown (gpu_lock busy)

#define MAXRES 4096
void gpu_fence_done(uint32_t ctx, uint32_t ring, int ringed, uint64_t id);
int gpu_make_tree(const char *priv, int cleanup);
int gpu_on(void);
int gpu_state_load(void);
int gpu_readers_gone(int wfd);
void gpu_nodes_after_close(void);
int gpu_is_pipe(dev_t dev, ino_t ino);

#define MAXGPUFD 1024
struct point { uint32_t ctx, ring; uint64_t id; int slot; };  // slot only for unfenced global work, else -1
struct point_set {
  struct point *points;
  int n, cap;
};
// Shared by every GEM handle and dma-buf alias.
struct res {
  int used, handles, closing;  // references transferred to queued contexts
  struct { int files, access; } dma;  // shared export state, access mode + 1
  void *mapped;  // renderer mapping held until res_drop, across guest munmaps
  uint64_t size, serial;
  struct gpu_layout layout;  // zero for blobs
  struct sobj *obj;
  struct point_set writers, readers;  // latest fence per timeline
  int next;
};

// Lock order: proc_lock, mm, gpu_lock, fence_lock. Renderer callbacks take only fence_lock.
// Never call the renderer under proc_lock or fence_lock. gpu_lock still
// serializes caps, context creation, attach/detach, submit, fence creation,
// blob creation, map and map rollback. The FIFO worker drops it for destroy,
// unmap and unref. A slot stays reserved through fence retirement and cleanup.
extern pthread_mutex_t gpu_lock, fence_lock;
extern struct gpu_device {
  struct gpu_renderer renderer;
  int trace;
  struct res res[MAXRES];
  uint64_t res_next, backing_bytes, blob_bytes;
} gpu;

int gfd_of(int h);
int gpu_context(int slot);
int gpu_context_create(int slot, const char *name, uint32_t capset);
int gem_resource(int slot, uint32_t handle);
int gem_install(int slot, int r, int imported);
int gem_close(int slot, uint32_t handle);
int dma_resource(int h);
struct proc;
int dma_export(struct proc *p, int r, unsigned flags);
void dma_reap(void);  // gpu_lock held
void res_drop(int r);
void res_reap(void);
void res_prune(struct res *r);
int points_reserve(struct point_set *set, int count);
void points_add(struct point_set *set, struct point f);
void dma_poll_update(struct res *r);  // fence_lock held

struct gpu_request {
  struct vtask *t;
  struct proc *p;
  struct mm *m;
  int h, slot, ctx;  // pinned node or sync-file slot
  uint64_t arg;
  size_t out;
  int skip_out;
  unsigned nr;
  _Alignas(uint64_t) uint8_t a[128];
};
#define MAX_SYNC_POINTS 64
// Merge into a MAX_SYNC_POINTS buffer. Return the new count or -ENOMEM.
int point_union(struct point *unique, unsigned n, const struct point *points, size_t count);
// proc_lock held through fd copyout. Returns a guest fd or -errno.
int sync_file_create(struct proc *p, const struct point *points, size_t count, const char *name, int cloexec);
// Keep h pinned. Copies up to MAX_SYNC_POINTS and returns the count or -ENOENT.
int sync_file_points(int h, struct point *out);
int sync_file_info(struct gpu_request *q);
int sync_file_slot(int h);
void sync_file_close(int h);
int sync_file_reap(void);
int sync_file_wait(struct vtask *t, int fd);
void fence_retire(int slot, uint32_t ctx);
int fence_wait(struct vtask *t, struct point p);
void fence_cancel(void);
void fence_set_slot(int h, int slot);
// fence_lock held
extern pthread_cond_t gpu_cond;
struct syncobj;
void syncobj_get(struct syncobj *obj);
void syncobj_put(struct syncobj *obj);
struct syncobj *syncobj_from_fd(int h);
int point_done(struct point p);
int fence_reserve(struct point *p, int *added);

// Syncobj descriptors share the sync file pipe registry. Creation takes its own reference.
int syncobj_fd_create(struct proc *p, struct syncobj *obj);
int sync_copy_out(struct gpu_request *q, int fd, int32_t *result, int e);
void syncobj_close(int slot);
int syncobj_ioctl(struct gpu_request *q);
enum {
  SO_CREATE = 0xbf, SO_DESTROY, SO_HANDLE_TO_FD, SO_FD_TO_HANDLE, SO_WAIT, SO_RESET, SO_SIGNAL,
  SO_TIMELINE_WAIT = 0xca, SO_QUERY, SO_TRANSFER, SO_TIMELINE_SIGNAL
};
#define MAX_SYNCOBJ_ARRAY 1024
struct sync_exec;
int syncobj_prepare(struct gpu_request *q, struct sync_exec **out, uint32_t stride,
                    uint32_t ni, uint32_t no, uint64_t in, uint64_t dst);
void syncobj_finish(struct sync_exec *s, const struct point *submitted);

// Test SPI
void gpu_fence_reset(void);
void gpu_ioctl_reset(void);
extern int (*gpu_vm_unmap)(uint64_t, uint64_t);
extern int (*gpu_vm_map)(void *, uint64_t, uint64_t, int);
extern int (*gpu_remap)(void *, void *);
extern uint64_t (*gpu_chunk)(void);
int gpu_install(const struct gpu_renderer *renderer);
void gpu_reset(void);
void gpu_node_reset(void);

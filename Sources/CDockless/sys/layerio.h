#pragma once
#include <sys/types.h>

// Backing paths are canonical guest paths in the engine's original filesystem, after guest mount
// translation. The final component is never followed; ordinary root/image whiteouts stay hidden.
struct lstat;
struct ov_dent;
int layer_stat(const char *path, struct lstat *st);
int layer_copy(const char *src, const char *dst, const char *work);
int layer_copy_data(const char *src, const char *data, const char *dst, const char *work);
// An empty (sparse) upper file with the source metadata, plus its data-layer redirect if given.
int layer_copy_meta(const char *src, const char *dst, const char *work, int userxattr, const char *redirect);
int layer_is_metacopy(const char *path, int userxattr);
// Depth zero reads the ordinary marker; every extra depth adds one escaped overlay namespace.
int layer_marker(const char *path, int userxattr, int depth, const char *key, void *out, size_t capacity);
int layer_promote(const char *src, const char *dst, int userxattr);
// Get's return is the redirect's byte length (0 absent); set with NULL removes the marker.
int layer_get_redirect(const char *path, char out[4096], int userxattr);
int layer_set_redirect(const char *path, const char *redirect, int userxattr);
// Marker xattrs use the namespace selected by the overlay mount. Device 0:0 is always a whiteout.
int layer_whiteout(const char *path, int userxattr);
int layer_is_whiteout(const char *path, const struct lstat *st, int userxattr);
int layer_opaque(const char *path, int set, int userxattr);
int layer_remove(const char *path, int dir);
int layer_list(const char *dir, struct ov_dent **list, int *count);
int layer_move(const char *src, const char *dst, int exchange);
int layer_link(const char *src, const char *dst);
int layer_index_dir(const char *path);
int layer_index_origin(const char *dir, const char *origin, int userxattr);
// Resize a sparse metacopy stub, or make its entire logical size count against tmpfs before promotion.
// This also punches away any partially written data left by an interrupted promotion.
int tmpfs_metacopy_resize(int fd, off_t size, int promote);

#pragma once
#include "sys.h"

// A guest OverlayFS mount has an engine-private source name. It follows bind mounts, detached
// mount descriptors and namespaces just as a tmpfs source does. Only go_path resolves a layer.
const char *gm_private(void);
int go_mount(const char *options, char source[4096], unsigned *flags);
int go_source(const char *source);
int go_readonly(const char *source);
void go_get(const char *source);
void go_put(const char *source);
void go_options(FILE *f, const char *source);
int go_path(char *path);
int go_args(sys_args_t *a, int nr, const uint64_t *x);
void go_dispatch(ctx_t *c, uint8_t mask, void (*perform)(ctx_t *, uint8_t));
int go_list_fd(int fd, struct ov_dent **list, int *count);  // 1 for an ordinary descriptor
int go_fd(int fd);
int go_metadata(ctx_t *c);
int go_bind(char *path);
void go_bound(int success);

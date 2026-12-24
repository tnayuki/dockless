// libdockless: run Linux arm64 containers on macOS, each in a Hypervisor.framework VM with no kernel
// in it: the calling process is their kernel.
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dkl_options {
  const char *root;                // directory holding the Linux root filesystem
  const char *argv0;               // guest argv[0]; NULL keeps argv[0]
  const char *net_dir;             // virtual network state directory (with ip), or NULL

  const char *ip;                  // this container's address in 10.89.0.0/16
  const char *const *publish;      // "GUEST_PORT:HOST_PORT[:any]" entries (any: at every address of the Mac's, not loopback alone)
  int npublish;
  char *const *envp;               // NULL: a minimal container environment
  int uid, gid;                    // the guest's identity; 0 is root (the Mac user)
  const char *const *mounts;       // "HOST:GUEST[:ro]": HOST (absolute, a directory or a file) seen at GUEST
  int nmounts;
  int tty;                         // the caller's stdin, a terminal, is the container's too (-t)
  const char *gpu;                 // --gpu-dir DIR: host renderer libraries, NULL disables the GPU
  int sound;                       // --device /dev/snd
  const char *egress;              // --egress FILE: what no_outbound still lets out, through a helper process
  const char *egress_log;          // --egress-log FILE: where the helper writes what it connected and refused, or NULL
  int no_outbound;                 // --no-outbound (with net_dir and ip): no connection leaves the containers' network
} dkl_options;

// Runs the guest program at `path` (a path inside root) as the container's first process and exits
// with its status. Returns only on failure, with a negative Linux errno.
__attribute__((visibility("default"))) int dkl_exec(const dkl_options *o, const char *path, char *const argv[]);

// Entry for `run [-t] [--ids U:U:U:G:G:G] [--env-fd N] [--path-cache 1] [--lower CHAIN]
// [--net DIR --ip IP [--hosts FILE] [--no-outbound [--egress FILE [--egress-log FILE]]]] [-p G:H]... [-e K=V]... [-v HOST:GUEST[:ro]]... ROOT PATH [ARGS...]`: argv[0] is the
// program name and argv[1] is "run". --lower: ROOT holds only what the container changed, over an
// image's chain (sys/overlay.c). -t: stdin is a terminal the container takes as its own; --env-fd
// reads NUL-separated -e entries from an inherited fd (off the command line); --path-cache is for a
// root only dockless changes; --hosts names the file of DIR that is /etc/hosts (DIR/hosts otherwise);
// --no-outbound keeps the container from everything but the containers DIR/reach/IP lists;
// --egress FILE lists what outside it may still reach (HOST PORT a line, egress.c), outside what the engine can write;
// --net-counts FILE (made anew): what the container's sockets send and receive over eth0, for docker stats (sys/netcount.c);
// --hostname is the name uname gives (the Mac's otherwise); --control-fd: an inherited fd a server writes
// Linux signal numbers to, a line each, for the container's first process (with --exec, the exec's).
// --accept-execs: the engine makes docker exec's processes (vm/exec.c); --exec: PATH run in ROOT's engine instead, as its client (client.c).
__attribute__((visibility("default"))) int dkl_winx64_main(int argc, char **argv);
__attribute__((visibility("default"))) int dkl_main(int argc, char **argv);
__attribute__((visibility("default"))) int dkl_audio_main(void);
__attribute__((visibility("default"))) int dkl_egress_main(const char *rules, const char *log);
__attribute__((visibility("default"))) int dkl_gpu_renderer_main(const char *dir, const char *name);

// 1 when the calling process is in a sandbox already (an app's App Sandbox): an engine it starts inherits
// it and cannot put on the container's own profile (sandbox.c), so the container would have the app's
// reach, not its root's and mounts'
__attribute__((visibility("default"))) int dkl_sandboxed(void);

// Images as layers (sys/index.c): a layer's files' contents once, at layers/<diffID>, and the tree up
// to each layer as a table, at chains/<chainID>; a container's root (UPPER, its directory) over its
// image's top chain (LOWER). For the server; safe to call from several threads at once.
// A layer's tar (BLOB: gzip, zstd or plain; DIFFID: its uncompressed digest, hex) on PARENT (a chain's
// table, or NULL): its data at layers/DIFFID beside OUT's directory, the chain's table at OUT.
__attribute__((visibility("default"))) int dkl_layer_import(const char *parent, const char *blob, const char *diffid, const char *out, char *err, size_t errlen);
// a windows/amd64 layer: Files/ as the tree, Hives/'s files written into the directory hives (sys/index.c)
__attribute__((visibility("default"))) int dkl_windows_layer_import(const char *parent, const char *blob, const char *diffid, const char *out, const char *hives, char *err, size_t errlen);
// The lower table for a root without an image chain: / alone, no blobs.
__attribute__((visibility("default"))) int dkl_empty_index(const char *path);
// 1 when PATH is a chain's table of the format this dockless reads (0.2's, with layers not laid out in
// pages, are not; nor a later dockless's, in a store it left)
__attribute__((visibility("default"))) int dkl_chain_ok(const char *path);
// UPPER (a build stage's root over PARENT, or NULL) made a layer on PARENT, its chain's table in CHAINS:
// its diff ID and chain ID (hex) in DIFF and CHAIN, 65 bytes each.
__attribute__((visibility("default"))) int dkl_layer_commit(const char *parent, const char *upper, const char *chains, char *diff, char *chain, char *err, size_t errlen);
// a file of the root at G, UPPER's or else LOWER's (links followed): malloc'd, its length in LEN; NULL if none
__attribute__((visibility("default"))) char *dkl_layers_read(const char *lower, const char *upper, const char *g, size_t *len);
// the tree at G (UPPER over LOWER; UPPER "": the image's alone) written as DST; DEPTH0: a directory's own metadata only
__attribute__((visibility("default"))) int dkl_layers_export(const char *lower, const char *upper, const char *g, const char *dst, int depth0);
// G made present in UPPER: its directories copied up (ALL: G and all below it too; MKDIRS: missing ones
// made), its host path in OUT
__attribute__((visibility("default"))) int dkl_layers_up(const char *lower, const char *upper, const char *g, int all, int mkdirs, char *out, size_t outlen);
// a new container root at DIR (docs/storage.md), with /dev and its directories as Docker makes them
__attribute__((visibility("default"))) int dkl_store_create(const char *dir);
// an archive (TAR: plain, gzip or zstd) extracted into the directory at G of the name store UPPER over
// LOWER, as docker cp's daemon does (OWN_UID, OWN_GID: every entry's owner, -1 for the archive's; FMODE:
// every regular file's mode, -1 for the archive's); why not in ERR
__attribute__((visibility("default"))) int dkl_store_put(const char *lower, const char *upper, const char *g, const char *tar, int64_t own_uid, int64_t own_gid, int32_t fmode, int keep_dir_modes, char *err, size_t errlen);
// a new name store at DST (a volume), a copy of the directory at G of the name store UPPER over LOWER (UPPER
// NULL: LOWER's alone; an empty one when there is none, or LOWER is NULL); why not in ERR
__attribute__((visibility("default"))) int dkl_store_volume(const char *lower, const char *upper, const char *g, const char *dst, char *err, size_t errlen);
// Read-only view for BuildKit FileSend. Names and link targets borrow the open chain.
typedef struct dkl_export_entry {
  const char *path, *link;
  uint32_t path_len, link_len, mode, uid, gid;
  int64_t size, mtime;
  uint64_t ino;
} dkl_export_entry;
int dkl_export_gzip(const char *metadata, const char *layer, const char *diff, const char *dest);
// the size of a layer's contents: its regular files' bytes, as tar-metadata references them (-1: none)
__attribute__((visibility("default"))) int64_t dkl_layer_content_size(const char *metadata);
void *dkl_export_open(const char *chain, uint32_t *count);
void dkl_export_close(void *view);
int dkl_export_stat(void *view, uint32_t index, dkl_export_entry *entry);
int64_t dkl_export_read(void *view, uint32_t index, void *buf, size_t count, uint64_t offset);
// the tree at G of the name store UPPER over LOWER (UPPER NULL: LOWER's alone) written to FD as a tar, its top entry named TOP
// With an empty TOP, write the contents of a directory at the archive root.
__attribute__((visibility("default"))) int dkl_store_tar(const char *lower, const char *upper, const char *g, const char *top, int fd);
// COPY source mode, -1 if unreadable, -2 for an unsupported first-layer type, -3 if missing; optional digest or wildcard candidates
__attribute__((visibility("default"))) int dkl_copy_source(const char *lower, const char *g, int first_copy, unsigned char *digest,
                    void (*child)(void *, const char *, size_t), void *ctx);
// COPY --from into the first layer: each name a new copy, with its creation time and root ownership
__attribute__((visibility("default"))) int dkl_first_copy_tar(const char *lower, const char *g, const char *top, int fd);
// A COPY filter gets the source-relative name and Linux mode, returning the new permission bits,
// -1 to skip this entry (still visit its children), or -2 to fail.
typedef int (*dkl_copy_filter)(void *, const char *, uint32_t);
__attribute__((visibility("default"))) int dkl_copy_tar(const char *lower, const char *g, const char *top, int fd, int first_copy, dkl_copy_filter filter, void *ctx);
// the entry at G (no link followed): Linux's mode, its size, mtime (s) and a link's target; -1: none
__attribute__((visibility("default"))) int dkl_store_resolve(const char *lower, const char *upper, const char *g, int last, char *out, size_t ln);
__attribute__((visibility("default"))) int dkl_store_stat(const char *lower, const char *upper, const char *g, uint32_t *mode, int64_t *size, int64_t *mtime, char *link, size_t ln);
// a build stage's name store UPPER over LOWER, opened for the builder's writes (NULL: not readable)
__attribute__((visibility("default"))) void *dkl_stage_open(const char *lower, const char *upper);
__attribute__((visibility("default"))) void dkl_stage_close(void *stage);
// the entry at P (no link followed): its Linux mode, 0 for none
__attribute__((visibility("default"))) uint32_t dkl_stage_mode(void *stage, const char *p);
// a directory at P: one there kept (its owner set unless UID is -1), the image's copied up, else made with MODE
__attribute__((visibility("default"))) int dkl_stage_mkdir(void *stage, const char *p, uint32_t mode, int64_t uid, int64_t gid);
// a symlink, or a regular file with what FD reads, at P in place of what is there (not a directory)
__attribute__((visibility("default"))) int dkl_stage_symlink(void *stage, const char *p, const char *target, uint32_t uid, uint32_t gid);
__attribute__((visibility("default"))) int dkl_stage_file(void *stage, const char *p, int fd, uint32_t mode, uint32_t uid, uint32_t gid);
// the same with a modification time (ns since 1970, -1: now); a directory's, once its entries are in it
__attribute__((visibility("default"))) int dkl_stage_file_at(void *stage, const char *p, int fd, uint32_t mode, uint32_t uid, uint32_t gid, int64_t mtime);
__attribute__((visibility("default"))) int dkl_stage_symlink_at(void *stage, const char *p, const char *target, uint32_t uid, uint32_t gid, int64_t mtime);
__attribute__((visibility("default"))) int dkl_stage_dir_time(void *stage, const char *p, int64_t mtime);
// a mount point made at P removed if nothing was put in it (1: removed)
__attribute__((visibility("default"))) int dkl_stage_remove_empty(void *stage, const char *p);
// 1 when the store holds nothing
__attribute__((visibility("default"))) int dkl_stage_empty(void *stage);
// Shared generations and event ring of a discarded root or mount (its resolved directory)
__attribute__((visibility("default"))) void dkl_root_destroy(const char *dir);
// ROOT's engines forget what they knew of it (the server changed it)
__attribute__((visibility("default"))) int dkl_layers_touch(const char *root);
// the layers a chain reads (diff IDs, a line each), malloc'd (a 0.2 chain's too: the sweep keeps them)
__attribute__((visibility("default"))) char *dkl_layers_blobs(const char *chain);
// whether LOWER has an entry at G (no link followed)
__attribute__((visibility("default"))) int dkl_layers_has(const char *lower, const char *g);

#ifdef __cplusplus
}
#endif

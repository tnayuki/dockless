// libdockless: run Linux arm64 containers on macOS, each in a Hypervisor.framework VM with no kernel
// in it: the calling process is their kernel.
#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dkl_options {
  const char *root;                // directory holding the Linux root filesystem
  const char *argv0;               // guest argv[0]; NULL keeps argv[0]
  const char *net_dir;             // virtual network state directory (with ip), or NULL
  const char *ip;                  // this container's address in 10.89.0.0/16
  const char *const *publish;      // "GUEST_PORT:HOST_PORT" entries
  int npublish;
  char *const *envp;               // NULL: a minimal container environment
  int uid, gid;                    // the guest's identity; 0 is root (the Mac user)
  const char *const *mounts;       // "HOST:GUEST[:ro]": HOST (absolute, a directory or a file) seen at GUEST
  int nmounts;
  int tty;                         // the caller's stdin, a terminal, is the container's too (-t)
} dkl_options;

// Runs the guest program at `path` (a path inside root) as the container's first process and exits
// with its status. Returns only on failure, with a negative Linux errno.
__attribute__((visibility("default"))) int dkl_exec(const dkl_options *o, const char *path, char *const argv[]);

// Entry for `run [-t] [--ids U:U:U:G:G:G] [--env-fd N] [--path-cache 1] [--shared-pids | --join-pids] [--lower CHAIN]
// [--net DIR --ip IP [--hosts FILE]] [-p G:H]... [-e K=V]... [-v HOST:GUEST[:ro]]... ROOT PATH [ARGS...]`: argv[0] is the
// program name and argv[1] is "run". --lower: ROOT holds only what the container changed, over an
// image's chain (sys/overlay.c). -t: stdin is a terminal the container takes as its own; --env-fd
// reads NUL-separated -e entries from an inherited fd (off the command line); --path-cache is for a
// root only dockless changes; --hosts names the file of DIR that is /etc/hosts (DIR/hosts otherwise);
// --hostname is the name uname gives (the Mac's otherwise); --control-fd: an inherited fd a server writes
// Linux signal numbers to, a line each, for the container's first process; --shared-pids: a pid namespace
// for ROOT, its process pid 1, that engines run --join-pids on ROOT join (a container's execs).
__attribute__((visibility("default"))) int dkl_main(int argc, char **argv);

// Images as layers (sys/index.c): a layer's files' contents once, at layers/<diffID>, and the tree up
// to each layer as a table, at chains/<chainID>; a container's root (UPPER, its directory) over its
// image's top chain (LOWER). For the server; safe to call from several threads at once.
// A layer's tar (BLOB: gzip, zstd or plain; DIFFID: its uncompressed digest, hex) on PARENT (a chain's
// table, or NULL): its data at layers/DIFFID beside OUT's directory, the chain's table at OUT.
__attribute__((visibility("default"))) int dkl_layer_import(const char *parent, const char *blob, const char *diffid, const char *out, char *err, size_t errlen);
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
// ROOT's engines forget what they knew of it (the server changed it)
__attribute__((visibility("default"))) int dkl_layers_touch(const char *root);
// the layers a chain reads (diff IDs, a line each), malloc'd (a 0.2 chain's too: the sweep keeps them)
__attribute__((visibility("default"))) char *dkl_layers_blobs(const char *chain);
// whether LOWER has an entry at G (no link followed)
__attribute__((visibility("default"))) int dkl_layers_has(const char *lower, const char *g);

#ifdef __cplusplus
}
#endif

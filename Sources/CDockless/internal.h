// dockless internals: Linux arm64 containers on macOS, in a Hypervisor.framework VM with dockless as their kernel.
#pragma once
// static helpers a file includes but does not call are not a warning (no -Wno-unused-function flag in
// Package.swift: a package an app depends on by version may carry no unsafe flags)
#pragma clang diagnostic ignored "-Wunused-function"
#include <stdint.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/uio.h>

// What sys/ sees of a system call: the caller's registers (x[8] is the number, x[0] gets the result).
typedef struct ctx {
  uint64_t x[31];
  uint64_t sp, pc, nzcv, tpidr;
  uint64_t last_stub;
  uint64_t tid;
  uint64_t sigmask, pending;
  pthread_t host;
  struct guest_io *io;  // only for the duration of sys_dispatch_fds
  struct sys_args *args;
} ctx_t;

extern int dkl_debug;
#define DBG(...) do { if (dkl_debug) { fprintf(stderr, "[dockless %d] ", getpid()); fprintf(stderr, __VA_ARGS__); } } while (0)
#define DIE(...) do { fprintf(stderr, "[dockless] fatal: " __VA_ARGS__); fputc('\n', stderr); abort(); } while (0)

enum { X86_64 = 1, X86_32 = 2 };  // mm.x86 and proc.x86, zero on arm64
extern __thread int sys_x86;               // the calling process's x86 mode, if any
extern __thread int sys_x86_nr;            // x86 syscall number after i386 widening, before arm64 translation
extern char dkl_x86_cpuinfo[4096];         // the x86-64 CPU's /proc/cpuinfo lines for one processor
extern __thread const char *dkl_cwd;  // the current process's working directory (host path)
extern __thread uint64_t sys_fsize;  // the current process's RLIMIT_FSIZE (soft; ~0 none)
extern __thread int sys_xfsz;        // a call went past it: SIGXFSZ for the thread
extern __thread int sys_nofollow;    // fchmodat2's AT_SYMLINK_NOFOLLOW, for its fchmodat
void efd_signal(int h);              // an eventfd's counter up by one (sys/event.c)
int efd_write_waits(int h, uint64_t va);  // whether a write to one would wait; -1: h is none
int efd_is(int h);                   // whether h is an eventfd's (not a timerfd's)
extern __thread const char *dkl_gcwd;  // the same, its guest path
extern __thread const char *dkl_groot;  // its root when it has one of its own (chroot; a guest path), else "" or NULL (sys/chroot.c)
int sys_rooted(void);                // whether it has
int sys_chroot_path(int dirfd, const char *path, int follow, int real, char out[4096]);  // its path in the container's tree
int sys_root_view(char *g);          // the other way, in place: -1 outside its root
// Linux arm64's struct stat, shared with the x86 ABI converters.
struct lstat {
  uint64_t dev, ino; uint32_t mode, nlink, uid, gid; uint64_t rdev, pad1; int64_t size; int32_t blksize, pad2;
  int64_t blocks, atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns; uint32_t unused[2];
};
extern __thread struct mm *dkl_mm;
int user_write(struct mm *m, uint64_t va, const void *in, size_t n);  // n bytes into guest memory, -EFAULT where not writable
int user_read(struct mm *m, uint64_t va, void *out, size_t n);  // guest memory copied out, -EFAULT where not readable
int user_str(struct mm *m, uint64_t va, char *buf, size_t n);
int user_ok(struct mm *m, uint64_t va, uint64_t len);

// In sys/, use the address space of the calling task. The standalone sys/ tests pass native buffers.
int copy_from_guest(uint64_t va, void *dst, size_t n);
int copy_to_guest(uint64_t va, const void *src, size_t n);
int guest_str(uint64_t va, char *dst, size_t n);
int guest_writable(uint64_t va, size_t n);

// A call's host vectors. Small transfers need no allocation. Larger ones may also need one
// contiguous snapshot (mapped file writes) or a gather/scatter buffer (too many fragments).
typedef struct { uint64_t pa; struct sobj *blob; } guest_pin_t;
typedef struct guest_io {
  struct iovec *iov, small[8], flat;
  int n, cap, write;
  size_t size;
  guest_pin_t *pins, local[8];
  int npins, cap_pins;
} guest_io_t;
static inline struct iovec *io_vec(guest_io_t *io) { return io->flat.iov_base ? &io->flat : io->iov; }
static inline int io_count(const guest_io_t *io) { return io->flat.iov_base ? 1 : io->n; }
int guest_io_build(guest_io_t *io, struct mm *m, uint64_t addr, uint64_t len, int vector, int write, int fd, int64_t at);
int io_plan(struct mm *m, int nr, const uint64_t *a, guest_io_t *io);
int guest_io_flatten(guest_io_t *io);
void guest_io_copy(guest_io_t *io, void *buf, size_t n);
void guest_io_deliver(guest_io_t *io, int64_t result);
void guest_io_done(guest_io_t *io, int64_t result);
int sys_record_socket(int fd);

// Inputs shared by permission checks, dispatch, and file coherence. path[k] is x[k]'s copy.
// At most two paths in one call. Keep their storage on the host thread's stack.
typedef struct sys_args {
  const char *path[4];
  unsigned mount_flags, mount_id;  // openat keeps its place in names[1]
  char (*overlay)[4096];  // untranslated overlay names for this thread's pending mutation
  int on_overlay;
  const char *overlay_data;  // lower payload when the visible inode holds only metadata
  const struct lstat *overlay_stat;
  int overlay_fd;  // descriptor + 1 when a metadata update must recheck the original inode
  union {
    char names[2][4096];
    _Alignas(8) uint8_t addr[128];  // bind or connect, also used by peer credential tracking
    uint32_t namelen;  // recvfrom, before the payload can overwrite the length
  };
  int64_t times[4], in, out;
} sys_args_t;
extern mode_t ov_umask;
mode_t *guest_umask(void);
enum { GM_RDONLY = 1, GM_NOSUID = 2, GM_NODEV = 4, GM_NOEXEC = 8 };
int gm_active(void);
int gm_id(const char *g);
int gm_path(const char *in, char *out, int exec);
int go_exec_path(char *path, struct lstat *meta);
int go_exec_fd(int fd, struct lstat *meta);
int gm_raw(const char *in, char *out, int exec);
int gm_detached_path(const char *g);
int gm_context_fd(int h);
// User namespace ID maps are immutable once populated. Mounts hold their own references.
struct guest_idmap;
int guest_idmap_acquire(int guest_fd, struct guest_idmap **out);
struct guest_idmap *guest_idmap_get(struct guest_idmap *map);
void guest_idmap_put(struct guest_idmap *map);
struct guest_idmap *gm_idmap_mount_get(unsigned id);
struct guest_idmap *gm_idmap_fd_get(int h);
struct guest_idmap *gm_idmap_path_get(const char *canonical_guest);
uint32_t guest_idmap_to_vfs(const struct guest_idmap *map, uint32_t id, int gid);
uint32_t guest_idmap_from_vfs(const struct guest_idmap *map, uint32_t id, int gid);
uint32_t guest_user_id_export(uint32_t id, int gid);
uint32_t guest_user_id_import(uint32_t id, int gid);
int guest_userns_active(void);
int gm_origin(int fd, char *source, char *target);
int gm_args(sys_args_t *a, int nr, const uint64_t *x);
int gm_mount(int nr, const uint64_t *x);
int gm_mount_api(int nr, const uint64_t *x);
void guest_mount_moved(const char *from, const char *to);
void gm_print(FILE *f, int info);
void gm_setup(void);
int gm_pivot(const uint64_t *x, char *g, char *h);
struct mount_entry;
int gm_open_begin(struct mount_entry **slot, unsigned id, int from, unsigned flags);
void gm_open_end(struct mount_entry *m, int h, const char *place, unsigned flags);
int gm_change_begin(struct mount_entry **slot, ctx_t *c);
void gm_change_end(struct mount_entry *m);
// The Linux mount ID for an already resolved path, descriptor, or name-store entry.
unsigned sys_mount_id(const char *host, int fd);
unsigned sys_mount_id_guest(const char *guest);
unsigned gm_fd(int fd, int id);
unsigned gm_flags(const char *g);
unsigned gm_statfs_flags(unsigned flags, int mounted);
struct mount_entry *gm_shared_mount(int h, int writable);
struct mount_entry *gm_shared_get(struct mount_entry *m, int writable);
void gm_shared_put(struct mount_entry *m, int writable);
void gm_close(int h);
void gm_dup(int to, int from);
void gm_rename(const char *from, const char *to, int exchange);
int gm_internal(const char *g);
int sys_prepare_args(sys_args_t *args, int nr, const uint64_t *x);
extern __thread struct pollfd *sys_pollfds;  // vm/: a ppoll's host copy

int64_t vfd_left(int h, int64_t at);  // an image's file: what is left of it past at (-1: its position); -1 not one
void dkl_wait_now(void);                     // vm/task.c: a host call not foreseen to wait does: the vCPU given up
int dkl_wait_on(void);                       // vm/task.c: a host wait ended with EINTR only for the task's vCPU: wait on
extern __thread int sys_poll_now;            // vm/: ppoll and epoll_pwait look without waiting (a signal pending)
extern __thread int sys_poll_timed;          // vm/: ppoll's timeout read already: 1 none, 2 sys_poll_ts (0: not read)
extern __thread int64_t sys_poll_ts[2];
extern __thread int64_t sys_cpu_now;
int sys_poll_each(struct pollfd *pf, unsigned int n, int now, const int64_t *to);

// vm/tty.c: the caller's terminal as the container's (-t), opened before the sandbox; and execs' (-t)
int dkl_tty_open(void);
const char *dkl_tty_path(void);                   // the calling process's controlling terminal (host path), or NULL
const char *dkl_tty_by_index(int n);              // the container's terminal /dev/pts/n (host path), or NULL
int64_t dkl_ptmx_open(int flags);                 // /dev/ptmx: a new pty's master, or -errno
int dkl_pty_locked(const char *path);             // whether the slave at this host path is locked
int dkl_pty_attr(dev_t rdev, int64_t *uid, int64_t *gid, int64_t *mode, int set);  // a slave's owner and mode in /dev/pts
extern __thread int dkl_open_tty;                 // set by an open: a terminal's end, or a descriptor opened again
int dkl_tty_index(const char *path, dev_t rdev);  // a terminal's n in /dev/pts/n, by host path (rdev: path NULL); -1 none
int dkl_tty_list(int *indices, int cap);

int sys_guest_executable(const char *guest);  // sys/dispatch.c: a regular file the guest's mode lets someone run (a name store's host objects are 0600 on the Mac)
extern const char *dkl_workdir;  // vm/task.c: the first process's working directory as a guest path (--workdir: a name store's root has no host directory for it), or NULL
extern int dkl_control_fd;  // vm/signal.c: a server's control fd (--control-fd), or -1
extern int dkl_accept_execs;  // vm/exec.c: --accept-execs, docker exec's processes made in this engine
int dkl_exec_socket_path(const char *root, char *out, size_t n);  // vm/exec.c: the socket of root's engine (0, or -1)
int vm_exec_listen(void);  // vm/exec.c: before the sandbox, with --accept-execs: the socket bound (-1: said, no execs)
const char *vm_exec_socket(void);  // its path, NULL for none (the sandbox lets it be listened on)
int vm_launch_error(int fd, const char *name, int r, int is_exec);  // negative Linux errno to diagnostic and exit status
void vm_initial_cwd(const char *workdir, char *host, char *guest);
int vm_start(const char *path, char **argv, char **envp, const char *host, const char *guest);
int vm_find_program(const char *name, char **envp, const char *cwd, char *found, size_t n);  // vm/exec.c: a bare command in envp's PATH (0, or -2)
// client.c (`dockless run --exec`): argv run in ROOT's engine, with these ids and groups (--ids's, --groups's forms),
// environment, a terminal or not (its stdin), this process's stdio and working directory; its exit code a shell's
int dkl_exec_client(pid_t engine, const char *root, const char *ids, const char *groups, int tty, char **envp, char *const argv[]);
int seccomp_load(const char *path);  // vm/seccomp.c: --seccomp's file, a classic BPF program, the first process's filter (0, or -1 said)
int rlim_option(const char *spec);  // vm/limits.c: --ulimit NAME=SOFT:HARD (-1 unlimited), a limit the container starts with (0, or -1 said)

// sys/unsupported.c: what the container asked for that dockless lacks, recorded (--unsupported FILE)
enum { U_SYSCALL, U_IOCTL, U_FCNTL, U_PRCTL, U_SOCKOPT, U_MMAP_SHARED, U_AMD64_SYSCALL, U_SOCKOPT_KEPT, U_I386_SYSCALL, U_KINDS };
int net_count_open(const char *path);  // --net-counts: docker stats' network numbers (sys/netcount.c), before the sandbox
int unsupported_open(const char *path);  // before the sandbox (DOCKLESS_UNIMPL=1: the lines on stderr too)
void unsupported_note(int kind, int64_t a, int64_t b);  // a: the number asked (b: a socket option's name)
void vm_task_comm(char *out, size_t n);  // vm/task.c: the calling task's process's name ("?" outside one)

// sys/
void sys_init(const char *root, const char *self);
int sys_resolve(const char *guest, char *out, int follow);
void sys_path_cache(int on);  // remember symlink-free directories: for roots only dockless changes
void sys_set_ids(const char *spec);
void sys_set_groups(const char *list);  // the supplementary groups, "g1,g2,..."
void sys_set_caps(uint64_t bnd);  // the bounding set (Docker's default, CapAdd's and CapDrop's; all for --privileged)
const char *sys_private_dir(void);
void memfd_cleanup(void);
void memfd_copy(int from, int to);
void tee_copy(int from, int to);
void tee_closing(int fd);
int memfd_unnamed(int fd);
#define GPU_NODE_MAJOR 226
#define GPU_NODE_MINOR 128
#define GPU_NODE_MODE 020666
#define GPU_NODE_PATH "/dev/dri/renderD128"

struct stat;
// The ALSA card (vm/snd*.c). Node indices start at 1.
int snd_prepare(void);
int snd_path(const char *guest, char *out);
const char *snd_guest(const char *host);
int snd_node(const char *host);
int snd_minor(dev_t dev, uint64_t ino);
const char *snd_pipe(struct stat *st);
int snd_open(int node, int flags);
int snd_getfl(int h, int flags);
int snd_pcm_fd(int h);
int snd_poll_fd(int h, short events);
int snd_revents(int h);
int snd_fd_node(int h);
void snd_closed(int h);

// sys/cgroup.c: the container's cgroup v2 hierarchy at /sys/fs/cgroup. Live control files read and write
// engine state (vm/cgroup.c); the others hold fixed text.
enum cgroup_live {
  CG_FIXED, CG_PROCS, CG_THREADS, CG_CPU_STAT, CG_MEM_CURRENT, CG_MEM_PEAK, CG_MEM_STAT, CG_PIDS, CG_MEM_MAX, CG_CPU_MAX,
  CG_CONTROLLERS, CG_EVENTS, CG_STAT, CG_SUBTREE, CG_PIDS_MAX, CG_PIDS_EVENTS, CG_MAX_DEPTH, CG_MAX_DESC, CG_KILL
};
int cgroup_writable(void);  // the engine was given CAP_SYS_ADMIN explicitly
int cgroup_can_write(void);  // this guest thread may administer the hierarchy
void cgroup_set_writable(int enabled);
const char *cgroup_host_rel(const char *host);  // absolute path within hierarchy, including / for root
int cgroup_backing_path(const char *rel, char *out);
struct cgroup_mount_ref;
int cgroup_mount_namespace(char *out, struct cgroup_mount_ref **ref);
int cgroup_mount_source(const char *source, const struct lstat *st, struct cgroup_mount_ref **ref);
struct cgroup_mount_ref *cgroup_mount_get(struct cgroup_mount_ref *ref);
void cgroup_mount_put(struct cgroup_mount_ref *ref);
int cgroup_dir_create(const char *host, int pids);
int cgroup_dir_remove(const char *host);
int cgroup_pids_files(const char *host, int enable);
int cgroup_mkdir(const char *host);
int cgroup_rmdir(const char *host);
int cgroup_control_writable(const char *host);
int cgroup_control_open(const char *host, int flags);
int resources_open(const char *path);
int cgroup_path(const char *guest, char *out);  // its host file (out NULL: only whether the path is the view's)
int cgroup_on(void);  // 0: a mount of the container's own is there instead
enum cgroup_live cgroup_live(const char *host);
void proc_looked(void);  // vm/procfs.c: this lookup's open is to be noted (vm_mem_noted)

// vm/gpu.c: the GPU's render node: its tree in place of the image's (/dev/dri and parts of /sys;
// out NULL: only whether), the node's host file (opened as the node; stat a character device 226:128)
int gpu_prepare(const char *dir);
int gpu_sys_parent(const char *guest);
int gpu_clean(const char *guest, char *buf, int follow);
int gpu_getfl(int h, int fl);
const char *gpu_guest(const char *host);
int gpu_path(const char *guest, char *out);
int gpu_node(const char *host);
uint64_t gpu_node_ino(dev_t dev, uint64_t dir);
int gpu_node_st(const struct stat *s);
int gpu_pipe_st(struct stat *s);
const char *gpu_anon_inode(struct stat *st);
int64_t gpu_dma_size(int h);
int gpu_sync_fd(int h);  // a sync file or syncobj fd: no read or write
int gpu_dma_poll_fd(int h);  // pinned h or its dma-buf readiness socket, -1 on error
void gpu_after_close(void);
int gpu_open(int flags);
const char *sys_root_path(void);  // the container's root (host path), once sys_init has it
void sys_set_private_dir(const char *d);  // per-user scratch directory, made before sandboxing
const char *sys_net_dir(void);
void sys_net_close(void);  // --no-outbound: only the containers it shares a network with
int sys_net_closed(void);
int sys_net_hosts(const char *name);  // --hosts: which file of the network directory is /etc/hosts
void sys_prepare_resolv(void);  // "ruid:euid:suid:rgid:egid:sgid"
void sys_dispatch(ctx_t *c);
int64_t sys_close(int fd);  // close and forget what sys/ kept for the fd
struct stat;
// The image as a lower layer (sys/overlay.c). Its open files are numbers past the host's
// fds (sys/vfd.c); vm/ holds them in its tables as host fds and uses these on them.
#define VFD_BASE 65536
int vfd_is(int h);
int sys_fd_unlinked_image(int h);
#define DKL_RELEASE "6.8.0-dockless"     // uname's release
#define DKL_VERSION "#1 SMP dockless"  // uname's version, /proc/sys/kernel/version
// a Linux clockid_t: 0 if it names a clock, -EINVAL (-22) if not. The fixed ones (CLOCK_REALTIME to
// CLOCK_BOOTTIME_ALARM, CLOCK_TAI), and CPU clocks of a process or thread by its id (negative: ~id << 3 | the
// kind, the kind 3 none, 7 a posix clock's fd, which there are none of)
static inline int linux_clock_check(int id) {
  if (id >= 0) return id <= 9 || id == 11 ? 0 : -22;
  return (id & 3) == 3 || (id & 7) == 7 ? -22 : 0;
}
// a Linux clock's Mac clock (the CPU clocks the calling process's or thread's)
static inline clockid_t linux_clock_mac(int id) {
  if (id < 0) return id & 4 ? CLOCK_THREAD_CPUTIME_ID : CLOCK_PROCESS_CPUTIME_ID;
  return id == 1 || id == 4 || id == 6 || id == 7 || id == 9 ? CLOCK_MONOTONIC : id == 2 ? CLOCK_PROCESS_CPUTIME_ID : id == 3 ? CLOCK_THREAD_CPUTIME_ID : CLOCK_REALTIME;
}
#define DKL_RELEASE26 "2.6.68-dockless"  // the same as personality's UNAME26 has it (2.6.<minor + 60>)
extern __thread int dkl_uname26;         // the calling task's personality has UNAME26 (vm/syscall.c sets it)
void sys_set_lower(const char *path);
const char *sys_lower_path(void);
const char *sys_lower_layers(void);
void sys_dispatch_fds(ctx_t *c, uint8_t mask);  // sys_dispatch, mask: which of x[0..5] are fds
int sys_fd_dup(int h);
int sys_fd_close(int h);
ssize_t sys_fd_pread(int h, void *buf, size_t n, off_t off);
int sys_fd_layer(int h, int *fd, uint64_t *data, uint64_t *size);
int sys_pipe_obj(int fds[2], int flags, struct stat *st);  // Linux open flags, optional read-end stat
int sys_fd_fstat(int h, struct stat *st);
int sys_fd_getfl(int h);
uint64_t sys_fd_ino(int h);
int sys_fd_cloexec(int h);
int sys_fd_path(int h, char *out);
int sys_fd_lockfile(int h);   // the host file fd h's record locks and flock are kept on (an image file's: its lock file); -1 none
int sys_fd_lockid(int h, uint64_t *dev, uint64_t *ino);  // that file's identity, for a close (nothing made, nothing waited for)
int sys_fd_opath(int h);      // an O_PATH descriptor (an image file's)
int64_t sys_fd_offset(int h);  // its position
int64_t sys_fd_size(int h);    // its size


const char *sys_fd_anon(int h);  // an eventfd's or timerfd's /proc link: anon_inode:[eventfd], [timerfd]; NULL else
int sys_fd_guest(int h, char *out, size_t n);  // its guest path: the place it was opened through (a directory mounted twice)
void sys_fd_place(int h, const char *hp, char *out, size_t n);  // the same, its host path hp given
void sys_fd_place_note(int h, const char *host, const char *g);
void sys_fd_place_copy(int to, int from);
void sys_fd_place_clear(int h);
int sys_guest_getfl(int h);  // F_GETFL's answer for host fd h (sys/dispatch.c)
int sys_fd_marks(int h);  // the status flags its place's mark is in (hidden from the guest's F_GETFL, kept through F_SETFL)
int64_t sys_fioasync(int h, int on);  // FIOASYNC, its int copied by the VM (sys/file.c)
int sys_fd_setfl(int h, int want);  // the guest's F_SETFL (host flags): a place's mark kept, unless O_APPEND is asked for
int sys_mount_aliased(const char *host);
int sys_mount_alias_any(void);  // two mounts with one host directory, or one in another's
int sys_resolved_place(const char *host, char *out, size_t n);  // without the layers: the place the last lookup reached
int sys_fd_dir_path(const char *guest, char *out, size_t n);  // /dev/fd/N/name as a path below the descriptor's directory: 1; 0: not one; -ENOTDIR, -EBADF
int sys_exec_open(const char *guest, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid, int flags);  // 1: executable; 2: no link last
// a program's file capabilities (security.capability) as commoncap's get_vfs_caps_from_disk reads them, of what fd
// (sys_exec_open's) has open: 0 (has: none, or another user namespace root's), or -EINVAL for a value no
// capabilities read from
struct dkl_fcaps { int has, eff; uint64_t prm, inh; };
int sys_exec_fcaps(int fd, struct dkl_fcaps *f);
int sys_exec_open_fd(int h, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid, uint32_t visible_mode);  // execveat's AT_EMPTY_PATH
int sys_exec_open_below(int dirh, const char *name, int nofollow, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid);  // execveat below a directory's descriptor, from the directory itself; 1: not so (look up by path)
int sys_same_file(int h, const char *guest);  // a guest path names what host fd h has open
int sys_chdir_path(const char *g, char *out, char *gout);
int sys_ov_on(void);
int ov_mount_point(const char *guest, int dir, size_t from);
int ov_ns_mount(const char *host, const char *g, int ro);
int ov_tree_count(void);
const char *ov_tree_host(int t, int *ro);
// (inherited and kept across exec; fs_*: the ids files are reached as, the effective ones' but by setfsuid and setfsgid)
// (capabilities: those not permitted and not effective, so that all zero is root's every one; the inheritable held)
// (cred_gen: moved by each change of the effective or fs ids, under dkl_ids_mu: PR_SET_PDEATHSIG's, vm/task.c)
// (a thread's own, as Linux's credentials are: a new one its creator's; the process's as /proc shows it, its
// first thread's)
// (groups: the supplementary ones, as setgroups left them; at most DKL_NGROUPS here, Linux's NGROUPS_MAX far more)
#define DKL_NGROUPS 64
struct dkl_ids { uint32_t r_uid, e_uid, s_uid, r_gid, e_gid, s_gid, no_new_privs, fs_uid, fs_gid, cred_gen, ngroups, groups[DKL_NGROUPS]; };
// what prctl keeps of a process (its memory's, on Linux): PR_SET_DUMPABLE's 0, PR_SET_THP_DISABLE's
struct dkl_pflags { uint32_t undumpable, thp_disable; };
extern __thread struct dkl_pflags *dkl_pflags_cur;  // a VM thread's process's (sys/identity.c's own else)
// capabilities, a thread's own, as Linux keeps them (each thread its own, a new one its creator's): those not
// permitted and not effective, so that all zero is root's every one; the inheritable held
// (securebits: Linux's SECBIT_*, the thread's; nobnd: those the bounding set has not; amb: the ambient set). And
// what prctl keeps of a thread, as a new one takes its creator's: its timer slack (ns, 0: the default), its
// memory-error kill policy (PR_MCE_KILL: 0 the default, else 1 + early), PR_SET_IO_FLUSHER's
struct dkl_caps { uint64_t noprm, noeff, inh; uint32_t securebits; uint64_t nobnd, amb, timerslack, slack_default; uint32_t mce, io_flusher; };  // (timer slacks: 0 for Linux's 50 us)
extern __thread struct dkl_caps *dkl_caps_cur;  // a VM thread's while its task runs (sys/identity.c's own else)
#define CAP_ALL 0x1ffffffffffull  // Linux's 41 (to CAP_CHECKPOINT_RESTORE)
#define CAP_FSETID 4
#define CAP_KILL 5
// whether ids have capability c effective
static inline int dkl_cap(const struct dkl_caps *c, int cap) { return (int)(((CAP_ALL & ~c->noeff) >> cap) & 1); }
// (sys/identity.c) an exec's, its ids decided; capget's (c, or the calling thread's for NULL); capset's (the
// calling thread's: 0, or -EPERM); setuid and its kin, the calling thread's (moved: the uids before and after, r,
// e, s and fs)
void ids_exec_caps(const struct dkl_ids *id, struct dkl_caps *c);
// the same with a program's file capabilities (f: none for NULL): -EPERM for a program whose file permitted ones,
// effective, are not all permitted (Linux's legacy check); else 1 for a secure exec (AT_SECURE: one that raised
// what its real uid has) and 2 for one whose permitted ones grew
int ids_exec_caps_f(const struct dkl_ids *id, struct dkl_caps *c, const struct dkl_fcaps *f);
void ids_set(struct dkl_ids *id, const char *spec);         // --ids's form ("ruid:euid:suid:rgid:egid:sgid") into id
void ids_set_groups(struct dkl_ids *id, const char *list);  // --groups's ("g1,g2,...")
struct dkl_caps *sys_caps(void);  // the container's first process's (its bounding set: sys_set_caps)
// (sys/perm.c) exec's permission to run a program (path: each directory on the way searched; NULL for a
// descriptor's) and chdir's (a path) or fchdir's (fd): 0, or -EACCES
int perm_exec(const char *path, uint32_t mode, uint32_t uid, uint32_t gid);
int perm_chdir(const char *path, int fd);
int perm_chdir_mapped(const char *path, int fd, const char *place);
int perm_watch(const char *path, uint32_t mask);
int perm_watch_mapped(const char *path, uint32_t mask, const char *place);
// inotify in a name store (sys/overlay.c): an entry's inode (copied up first; 1: not the store's), the stores'
// changes, one name of an inode, a store's directory (0: root's, then each mounted one's)
struct stat;
int sys_ns_on(void);
int ov_ns_entry(int dirfd, const char *guest, int follow, uint64_t *ino, struct stat *st);
struct ov_event { uint32_t mask, cookie, mode; int last; uint64_t dir, ino; char name[256]; };
#define OV_TMP_T 64  // the event rings' trees from here: tmpfs and bind mounts' (sys/tmpfs.c's hostev; their inodes the host's)
void ov_ev_watch(int t, int delta);  // a watch on tree t's events added (1) or gone (-1)
int ov_ev_watched(int t);
extern int ov_ev_filled;
int ov_ns_watched(void);  // whether this engine watches any name store (its opens, reads and closes then told)
const char *tmpfs_host(int i);  // tmpfs mount i's host directory, NULL past the last
int tmpfs_index(const char *path, int fd);  // the tmpfs mount a host path's or descriptor's file is in, -1 none
// the host trees (tmpfs mounts, then bind mounts) whose changes inotify hears from the engine's own calls
int hostev_slot(const char *path, int fd);  // the tree a host path's or descriptor's file is in (ring OV_TMP_T + it), -1 none
const char *hostev_host(int k);  // tree k's host path, NULL past the last
int hostev_bind(int k);  // whether tree k is a bind mount (its Mac-side changes from FSEvents)
void hostev_event(uint32_t mask, const char *path, int fd, const struct stat *obj, uint32_t cookie, int last);
int tmp_node_add(const char *path, uint32_t type, uint64_t rdev);  // a device or socket mknod made in a tmpfs mount: 0, or -errno
int tmp_node_add_fd(int fd, uint32_t type, uint64_t rdev);  // the same, using a pinned host file
int tmp_node_any(void);
int tmp_node(uint64_t dev, uint64_t ino, uint64_t *rdev);  // the type of one (S_IFCHR, S_IFBLK, S_IFSOCK), 0 another file
int hostev_watched(void);  // whether any tree's events are watched
uint64_t ov_ev_head(int t);
// memfd seals (sys/path.c): F_SEAL_*
enum { MS_SEAL = 1, MS_SHRINK = 2, MS_GROW = 4, MS_WRITE = 8, MS_FUTURE_WRITE = 0x10, MS_EXEC = 0x20 };
extern int memfd_restricting;
void memfd_seal_init(int fd, unsigned seals);
int memfd_seals(int h);
int memfd_seal_add(int h, unsigned add, int (*busy)(int h));
int memfd_seal_check(int h, int kind, int64_t to);
extern void (*ov_ev_hook)(uint32_t mask, uint64_t dir, uint64_t ino, uint32_t mode, uint32_t cookie);
void ov_ev_put(uint32_t mask, uint64_t dir, const char *name, size_t nl, uint64_t ino, uint32_t mode, int last, uint32_t cookie);
uint64_t ov_ns_object(int h);
uint64_t ov_ns_opened(int h, uint32_t *mode);
int ov_ev_get(int t, uint64_t *pos, struct ov_event *out);
int ov_ns_name(uint64_t ino, uint64_t *dir, char *name, size_t n, uint32_t *mode);
const char *ov_store_dir(int t);  // inotify_add_watch's: read (0, or -EACCES)
void ids_caps(const struct dkl_caps *c, uint64_t *eff, uint64_t *prm, uint64_t *inh);
void ids_caps_bnd(const struct dkl_caps *c, uint64_t *nobnd, uint64_t *amb);  // (the bounding set's missing, the ambient)
int64_t ids_capset(uint64_t eff, uint64_t prm, uint64_t inh);
int64_t ids_change(int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint32_t moved[8]);
void ids_set_owner_path(const char *path, uint32_t u, uint32_t g);  // (sys/identity.c) a file /proc shows: its owner
int64_t ids_prctl_caps(int option, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);  // prctl's PR_GET/SET_KEEPCAPS and PR_GET/SET_SECUREBITS (sys/identity.c)
// getgroups (n: the room in out, 0 to ask how many) and setgroups (-EPERM without CAP_SETGID, -EINVAL for too many)
int64_t ids_getgroups(int n, uint32_t *out);
int64_t ids_setgroups(int n, const uint32_t *in);
extern pthread_mutex_t dkl_ids_mu;  // sys/identity.c: held while a process's ids change, or are copied (one state of them)
extern __thread struct dkl_ids *dkl_ids_cur;  // a VM process's identities while its task runs
struct dkl_ids *sys_ids(void);  // the container's starting identities
struct stat;
uint32_t guest_mode(const struct stat *st, const char *path, int fd);  // the mode and owner the guest sees
void guest_owner(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g);
int sys_lerr(int e);  // a Darwin errno as Linux numbers it
void sys_host_to_guest(const char *host, char *out, size_t n);
int64_t sys_guest_readlink(const char *guest, char *out, size_t n);  // readlinkat(AT_FDCWD)'s answer (sys/path.c)
int sys_guest_canon(const char *path, char *out, size_t n);
extern __thread const char *sys_path_override;  // openat's path, in place of the guest's (openat2's resolved one)
int perm_search(const char *dir, int real);  // a directory of a walk of its own (a rooted process's, openat2's), searchable: 0, -EACCES, -ENOTDIR (or a lookup's error)
int perm_link(const char *link, int real);  // its last link, followed as protected_symlinks lets it
int perm_search_mapped(const char *dir, int real, const char *place);
int perm_link_mapped(const char *link, int real, const char *place);
int proc_path(const char *guest, char *out, int follow);
extern __thread int dkl_open_created;  // whether this call's open made its file
extern __thread char dkl_proc_place[4096];  // the guest path of what the last /proc lookup followed a process's cwd, root or exe link to ("": none)
extern __thread char dkl_open_place[4096];  // the guest path of dkl_open_host, when a /proc link led there
extern __thread char dkl_open_host[4096];  // the host path this call's open opens, resolved already by vm/ (sys/dispatch.c)  // a /proc path's file, written fresh (sys/procfs.c)  // as Linux's d_path has it: links followed, no . or ..
uint32_t net_my_ip(void);  // the container's address (host byte order), 0 without one (sys/net.c)
int sys_tmpfs_add(const char *host, const char *guest, const char *size);
extern int npcaps;  // pipes resized by F_SETPIPE_SZ (sys/file.c)
int pipe_resized(int fd);
uint32_t pipe_cap(int fd);
void sys_mounts_print(FILE *f, int info);
int sys_mount(const char *host, const char *guest, int flags);  // before sys_init's root is used: bind mounts
int sys_mount_count(void);
const char *sys_mount_host(int i, int *ro);
void sys_set_hostname(const char *h);
void sys_hostname(char *out, size_t n);
void sys_domainname(char *out, size_t n);
uint64_t gm_namespace(void);
uint64_t uts_namespace(void);
uint64_t ipc_namespace(void);
uint64_t pid_namespace(void);
extern __thread uint64_t gm_proc_view;  // PID namespace of the proc filesystem selected by mount path translation
struct guest_namespace *guest_pid_mount_current(void);
void guest_pid_mount_get(struct guest_namespace *ns);
void guest_pid_mount_put(struct guest_namespace *ns);
uint64_t guest_pid_mount_id(struct guest_namespace *ns);
int gm_namespace_copy(uint64_t oldid, uint64_t newid);
void gm_namespace_drop(uint64_t id);
int sys_net_public(int i);  // published port i's, when it is listened on at every address (0: on loopback; -1: no such)
void sys_net_config(const char *dir, const char *ip, char **publish, int n);

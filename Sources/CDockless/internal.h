// dockless internals: Linux arm64 containers on macOS, in a Hypervisor.framework VM with dockless as their kernel.
#pragma once
#include <stdint.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

// What sys/ sees of a system call: the caller's registers (x[8] is the number, x[0] gets the result).
typedef struct ctx {
  uint64_t x[31];
  uint64_t sp, pc, nzcv, tpidr;
  uint64_t last_stub;
  uint64_t tid;
  uint64_t sigmask, pending;
  pthread_t host;
} ctx_t;

extern int dkl_debug;
#define DBG(...) do { if (dkl_debug) { fprintf(stderr, "[dockless %d] ", getpid()); fprintf(stderr, __VA_ARGS__); } } while (0)
#define DIE(...) do { fprintf(stderr, "[dockless] fatal: " __VA_ARGS__); fputc('\n', stderr); abort(); } while (0)

// A guest address space is mirrored at a host window (vm/memory.c), 1 GB region by region: gx() turns a guest
// address of the process the current thread serves into the host address of the same byte.
extern __thread int sys_x86;               // vm/: the calling process an x86-64 program's (its runner's)
extern char dkl_x86_cpuinfo[4096];         // the x86-64 CPU's /proc/cpuinfo lines for one processor (the runner's)
extern __thread const char *dkl_cwd;  // the current process's working directory (host path)
extern __thread const char *dkl_gcwd;  // the same, its guest path
uint64_t vm_gx(uint64_t a);
extern __thread struct pollfd *sys_pollfds;  // vm/: a ppoll's host copy
// eventfds between engines on a root (vm/peers.c sets these; NULL: none shared): an eventfd's counter moved into
// the root's shared table as one of them is sent (its slot, or -1), found by its pipe's inode where it arrives,
// the table locked around a change of one, and the engine whose pipe it is asked to write its readiness byte
struct efd_share {
  int (*export)(uint64_t ino, uint64_t count, int sem, int nonblock);
  int (*find)(uint64_t ino);
  uint64_t *(*count)(int slot);
  int *(*flags)(int slot);  // its sem (1) and nonblock (2)
  void (*lock)(void), (*unlock)(void);
  void (*poke)(int slot);
  void (*release)(int slot);
};
extern struct efd_share *dkl_efd_share;
void efd_poked(int slot);  // (another engine's ask: the readiness byte of the shared eventfd slot, if it is this engine's)

// vm/: a read's or write's buffers as host iovecs, what of them is ready (vm/syscall.c, io_plan); sys/ hands
// the host these and nothing else of the guest's buffers (NULL: none planned, the guest's as they are)
extern __thread struct iovec *sys_io_iov;
extern __thread int sys_io_n;
int64_t vfd_left(int h, int64_t at);  // an image's file: what is left of it past at (-1: its position); -1 not one
extern __thread int sys_poll_now;            // vm/: ppoll and epoll_pwait look without waiting (a signal pending)
extern __thread int sys_poll_timed;          // vm/: ppoll's timeout read already: 1 none, 2 sys_poll_ts (0: not read)
extern __thread int64_t sys_poll_ts[2];
int sys_poll_until(struct pollfd *pf, unsigned int n, const int64_t *ts);  // poll until a timeout (sec, nsec) is up
static inline uint64_t gx(uint64_t a) { return a ? vm_gx(a) : 0; }

// vm/tty.c: the caller's terminal as the container's (-t), opened before the sandbox
int dkl_tty_open(void);
const char *dkl_tty_path(void);

extern int dkl_control_fd;  // vm/signal.c: a server's control fd (--control-fd), or -1
int seccomp_load(const char *path);  // vm/seccomp.c: --seccomp's file, a classic BPF program, the first process's filter (0, or -1 said)
int rlim_option(const char *spec);  // vm/limits.c: --ulimit NAME=SOFT:HARD (-1 unlimited), a limit the container starts with (0, or -1 said)
extern int dkl_shared_pids;  // vm/peers.c: a container's engines in one pid namespace: 1 its first process's (--shared-pids), 2 an exec's (--join-pids)

// sys/unsupported.c: what the container asked for that dockless lacks, recorded (--unsupported FILE)
enum { U_SYSCALL, U_IOCTL, U_FCNTL, U_PRCTL, U_SOCKOPT, U_MMAP_SHARED, U_AMD64_SYSCALL, U_SOCKOPT_KEPT, U_KINDS };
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
const char *sys_root_path(void);  // the container's root (host path), once sys_init has it
void sys_set_private_dir(const char *d);  // per-user scratch directory, made before sandboxing
const char *sys_net_dir(void);
int sys_net_hosts(const char *name);  // --hosts: which file of the network directory is /etc/hosts
void sys_prepare_resolv(void);  // "ruid:euid:suid:rgid:egid:sgid"
void sys_dispatch(ctx_t *c);
int64_t sys_close(int fd);  // close and forget what sys/ kept for the fd
struct stat;
// The image as a lower layer (sys/overlay.c). Its open files are numbers past the host's
// fds (sys/vfd.c); vm/ holds them in its tables as host fds and uses these on them.
#define VFD_BASE 65536
#define DKL_RELEASE "6.8.0-dockless"     // uname's release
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
int sys_fd_fstat(int h, struct stat *st);
int sys_fd_getfl(int h);
int sys_fd_cloexec(int h);
int sys_fd_path(int h, char *out);
extern __thread char dkl_call_name[256];  // sys/dispatch.c: memfd_create's name as the VM copied it from guest memory
extern __thread int dkl_call_name_set;     // (set: that copy, for this call; not: tests, guest memory read here)
const char *sys_fd_anon(int h);  // an eventfd's or timerfd's /proc link: anon_inode:[eventfd], [timerfd]; NULL else
int sys_fd_guest(int h, char *out, size_t n);  // its guest path: the place it was opened through (a directory mounted twice)
void sys_fd_place(int h, const char *hp, char *out, size_t n);  // the same, its host path hp given
void sys_fd_place_note(int h, const char *host, const char *g);
void sys_fd_place_copy(int to, int from);
void sys_fd_place_clear(int h);
int sys_fd_marks(int h);  // the status flags its place's mark is in (hidden from the guest's F_GETFL, kept through F_SETFL)
int64_t sys_fioasync(int h, int on);  // FIOASYNC, its int copied by the VM (sys/file.c)
int sys_fd_setfl(int h, int want);  // the guest's F_SETFL (host flags): a place's mark kept, unless O_APPEND is asked for
int sys_mount_aliased(const char *host);
int sys_mount_alias_any(void);  // two mounts with one host directory, or one in another's
int sys_resolved_place(const char *host, char *out, size_t n);  // without the layers: the place the last lookup reached
int sys_fd_dir_path(const char *guest, char *out, size_t n);  // /dev/fd/N/name as a path below the descriptor's directory: 1; 0: not one; -ENOTDIR, -EBADF
int sys_exec_open(const char *guest, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid, int flags);  // 1: executable; 2: no link last
int sys_exec_open_fd(int h, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid);  // execveat's AT_EMPTY_PATH
int sys_exec_open_below(int dirh, const char *name, int nofollow, int *fd, uint32_t *mode, uint32_t *uid, uint32_t *gid);  // execveat below a directory's descriptor, from the directory itself; 1: not so (look up by path)
int sys_same_file(int h, const char *guest);  // a guest path names what host fd h has open
int sys_chdir_path(const char *g, char *out, char *gout);
int sys_ov_on(void);
int ov_mount_point(const char *guest, int dir);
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
struct dkl_caps { uint64_t noprm, noeff, inh; uint32_t securebits; uint64_t nobnd, amb, timerslack; uint32_t mce, io_flusher; };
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
struct dkl_caps *sys_caps(void);  // the container's first process's (its bounding set: sys_set_caps)
// (sys/perm.c) exec's permission to run a program (path: each directory on the way searched; NULL for a
// descriptor's) and chdir's (a path) or fchdir's (fd): 0, or -EACCES
int perm_exec(const char *path, uint32_t mode, uint32_t uid, uint32_t gid);
int perm_chdir(const char *path, int fd);
int perm_watch(const char *path, uint32_t mask);  // inotify_add_watch's: read (0, or -EACCES)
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
int proc_path(const char *guest, char *out, int follow);
extern __thread char dkl_open_host[4096];  // the host path this call's open opens, resolved already by vm/ (sys/dispatch.c)  // a /proc path's file, written fresh (sys/procfs.c)  // as Linux's d_path has it: links followed, no . or ..
uint32_t net_my_ip(void);  // the container's address (host byte order), 0 without one (sys/net.c)
int sys_mount(const char *host, const char *guest, int ro);  // before sys_init's root is used: bind mounts
int sys_mount_count(void);
const char *sys_mount_host(int i, int *ro);
void sys_set_hostname(const char *h);
void sys_hostname(char *out, size_t n);
void sys_net_config(const char *dir, const char *ip, char **publish, int n);

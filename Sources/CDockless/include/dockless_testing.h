// Test-only SPI: what Tests/CDocklessTests reaches of libdockless's internals. dockless never calls any of
// it; the engine's own files include this header only so that each declaration here is checked
// against its definition. Most entries are the internal functions themselves (their prototypes as in
// sys/sys.h and vm/vm.h, with the engine's own types left opaque); the dkl_test_* ones are thin
// wrappers (testing.c) for what needs an internal type, a thread-local or a static.
//
// Standalone sys/ tests use native buffers. VM syscall tests use guest addresses in real page tables.
#pragma once
#include <stdint.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <termios.h>

#ifdef __cplusplus
extern "C" {
#endif

struct mm;
struct proc;
struct vtask;

// ---- setup: the sys/ state a test starts from
// root as the container's root and private_dir as dockless's private directory (both host paths the test
// owns); no mounts, no path cache, no network, the guest's identities all 0, no hostname, no /proc dir
int root_touch_fd(int fd, int permissions);
void dkl_test_root_name(const char *dir, int kind, char name[40]);
int dkl_test_root_open(const char *dir, int kind, int create);
void dkl_test_reset(const char *root, const char *private_dir);
void dkl_test_set_cwd(const char *host);  // this thread's working directory (copied), as vm/ sets it; NULL: none
void dkl_test_set_exe(const char *guest);  // the program /proc/self/exe names
void dkl_test_path_reset(void);  // sys/path.c's part of dkl_test_reset
void dkl_test_net_reset(void);  // sys/net.c's part
void dkl_test_dc_unlink(void);  // the path cache's shared generation for the current root, removed
void dkl_test_overlay_open(const char *lower);
// an exec's capabilities (sys/identity.c's ids_exec_caps_f) for ids (--ids's form) and a thread's permitted,
// inheritable, ambient and bounding sets, with no_new_privs nnp and the program's file capabilities (file:
// {effective bit, permitted, inheritable}; NULL: none): its result, and the new effective, permitted and
// ambient sets in out
int dkl_test_exec_caps(const char *ids, uint64_t prm, uint64_t inh, uint64_t amb, uint64_t bnd, int nnp, const uint64_t *file, uint64_t out[3]);
void dkl_test_overlay_close(void);
void dkl_test_index_close(void);
// a system call through sys_dispatch_fds, as vm/ passes one on: its result (a negative Linux errno)
int64_t dkl_test_syscall(int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);

int64_t dkl_test_syscall_fds(int nr, uint8_t mask, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);
// ---- vm/snd.c: manually clocked PCM device
int dkl_test_snd_install(void);
void dkl_test_snd_reset(void);
void dkl_test_snd_input(int16_t sample);
void dkl_test_snd_advance(uint64_t ns);
unsigned dkl_test_snd_recording(int16_t *dst, unsigned size);

// ---- vm/gpu.c: serialized tests, reset after releasing the guest's files and mappings
enum dkl_test_gpu_op {
  DKL_GPU_CONTEXT_CREATE, DKL_GPU_CONTEXT_DESTROY, DKL_GPU_ATTACH, DKL_GPU_DETACH, DKL_GPU_SUBMIT,
  DKL_GPU_CREATE_BLOB, DKL_GPU_MAP, DKL_GPU_UNMAP, DKL_GPU_UNREF, DKL_GPU_CREATE_FENCE,
  DKL_GPU_GET_CAP_SET, DKL_GPU_FILL_CAPS, DKL_GPU_VM_UNMAP, DKL_GPU_VM_MAP, DKL_GPU_REMAP, DKL_GPU_CHUNK,
  DKL_GPU_RESOURCE_CREATE, DKL_GPU_TRANSFER, DKL_GPU_NOPS
};
int dkl_test_gpu_install(int on);  // 0: force off
int dkl_test_gpu_remote(void);
void dkl_test_gpu_disconnect(void);
void dkl_test_gpu_reset(void);
void dkl_test_gpu_drain(void);
void dkl_test_gpu_block(enum dkl_test_gpu_op op, int nth);
int dkl_test_gpu_blocked(void);
void dkl_test_gpu_unblock(void);
int dkl_test_gpu_slot(struct proc *p, int fd);
int dkl_test_gpu_calls(enum dkl_test_gpu_op op);
void dkl_test_gpu_fail(enum dkl_test_gpu_op op, int nth);  // nth subsequent call, -n fails the next n calls, 0 cancels
int dkl_test_gpu_contexts(void);
int dkl_test_gpu_resources(void);
int dkl_test_gpu_fences(void);
int dkl_test_gpu_syncobjs(void);
int dkl_test_gpu_empty_sync_file(struct proc *p);
uint64_t dkl_test_chunks_in_use(void);
// ---- vm/memory.c's chunks: at most this many more never handed out yet (~0: all of guest memory)
void dkl_test_ram_limit(uint64_t chunks);
void dkl_test_tlb_quarantine(int on);  // freed chunks wait for a completed flush, as with vCPUs about
uint64_t chunk_try_alloc(void);  // 0 when none is left
void chunk_put(uint64_t pa);
uint8_t *dkl_test_gpu_image(uint32_t r);
uint8_t *dkl_test_gpu_buffer(uint32_t res);  // borrowed until unref
int dkl_test_gpu_signal(uint64_t id);  // 1 if recorded

// ---- sys/path.c
void sys_init(const char *root, const char *self);
int sys_resolve(const char *guest, char *out, int follow);
int resolve_at(const char *base_host, const char *guest, char *out, int follow, int depth);
int at_path(int dirfd, const char *guest, char *out, int follow);
int at_path_w(int dirfd, const char *guest, char *out, int follow);
int sys_mount(const char *host, const char *guest, int flags);
int sys_mount_count(void);
const char *sys_mount_host(int i, int *ro);
int read_only(const char *host);
int read_only_at(const char *host, const char *g);
int sys_mount_aliased(const char *host);
void sys_fd_place(int h, const char *hp, char *out, size_t n);
int fd_read_only(int fd);
int in_caller_mount(const char *path, int fd);
int vm_launch_error(int fd, const char *name, int r, int is_exec);  // negative Linux errno to diagnostic and exit status
void vm_initial_cwd(const char *workdir, char *host, char *guest);
int vm_find_program(const char *name, char **envp, const char *cwd, char *found, size_t n);
void sys_host_to_guest(const char *host, char *out, size_t n);
void sys_path_cache(int on);
void sys_dc_invalidate(void);
int parent_fd(const char *path, const char **base);
int top_exists(const char *p);
int mkdir_nfa(const char *p, mode_t m);
int symlink_nfa(const char *t, const char *p);
ssize_t readlink_nfa(const char *p, char *buf, size_t n);
int truncate_nfa(const char *p, off_t len);

// ---- sys/convert.c, sys/socket.c
int lerr(int e);
int oflags_l2d(int f);
int oflags_d2l(int d);
uint64_t dev_d2l(dev_t d);
int msgf_l2d(int f);
int dkl_test_msgf_d2l(int d);
// setsockopt (set) or getsockopt at Linux's level and option on host fd fd (sys/sockopt.c)
int64_t so_opt(int set, int fd, int lv, int o, void *v, uint32_t len, uint32_t *lenp);
int64_t sockaddr_l2d(const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t *dl);
void sockaddr_d2l(struct sockaddr_storage *ss, socklen_t dl, void *la, uint32_t *llen);

// ---- sys/identity.c
void sys_set_ids(const char *spec);
void sys_set_groups(const char *list);
void sys_set_caps(uint64_t bnd);
void guest_owner(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g);
int set_owner(const char *path, int fd, int64_t u, int64_t g);
void owned_by_creator(const char *path, int fd);
uint32_t guest_mode(const struct stat *st, const char *path, int fd);
int set_mode(const char *path, int fd, mode_t m);
void sys_set_hostname(const char *h);
void sys_hostname(char *out, size_t n);

// ---- sys/net.c
void sys_net_config(const char *dir, const char *ip, char **publish, int n);
int sys_net_hosts(const char *name);
const char *sys_net_dir(void);
void sys_net_close(void);
int net_dest(int fd, struct sockaddr_storage *ss);
int64_t net_bind(int fd, struct sockaddr_storage *ss, socklen_t dl);
void net_view(int fd, struct sockaddr_storage *ss, int local);

// ---- egress.c
int egress_rules(const char *text);
int egress_name_ok(const char *name, int port);
int egress_ip_ok(uint32_t ip, int port);
int egress_public(const struct sockaddr *sa);

// ---- sys/procfs.c
void sys_set_private_dir(const char *d);
const char *sys_private_dir(void);
void memfd_sweep(void);
void memfd_sweep_if(int (*open_elsewhere)(const char *path));
void memfd_cleanup(void);
pid_t dkl_test_dead_pid(void);
int proc_dir_ready(void);
void proc_cleanup(void);
int proc_path(const char *guest, char *out, int follow);
int sys_cpu_path(const char *name, char *out);
int resolv_path(char *out);
void sys_prepare_resolv(void);

// ---- sys/file.c, sys/event.c
int64_t do_getdents64(int fd, char *buf, size_t n);
int64_t do_ioctl(int fd, unsigned long req, uint64_t arg);
int64_t sys_close(int fd);
int sys_fd_close(int h);
int efd_index(int fd);
int64_t do_eventfd(unsigned init, int flags);
int64_t eventfd_write(int i, const void *buf, size_t n);
int64_t eventfd_read(int i, void *buf, size_t n);
int64_t do_timerfd_create(int clock, int flags);
int64_t do_timerfd_settime(int fd, int flags, const int64_t *nvp, int64_t *old);
int64_t do_timerfd_gettime(int fd, int64_t *cur);

// ---- vm/tty.c: termios in Linux's arm64 layout (struct termios2: termios plus the speeds)
struct dkl_test_ltermios { uint32_t iflag, oflag, cflag, lflag; uint8_t line, cc[19]; uint32_t ispeed, ospeed; };
void dkl_test_termios_to_linux(const struct termios *d, struct dkl_test_ltermios *l);
void dkl_test_termios_to_darwin(const struct dkl_test_ltermios *l, struct termios *d);
uint32_t dkl_test_lspeed(speed_t s);
speed_t dkl_test_dspeed(uint32_t c);

// ---- vm/memory.c, vm/mm.c, vm/elf.c: address spaces without a VM. Guest memory is made as vm_init
// makes it, minus the hypervisor's mapping of it.
int dkl_test_exec_protocol(void);
int dkl_test_exec_versions(void);
int dkl_test_exec_watch(void);
int dkl_test_external_process(void);
int vm_exec_cwd(int err, const char *cwd, char *host, char *guest);
void dkl_test_vm_memory(void);  // once; every call below needs it
struct mm *mm_new(void);
void mm_put(struct mm *m);
struct mm *mm_fork(struct mm *p);
int64_t vm_mmap(struct mm *m, uint64_t addr, uint64_t len, int prot, int lflags, int fd, uint64_t off);
int64_t vm_mremap(struct mm *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr);
int64_t vm_mprotect(struct mm *m, uint64_t addr, uint64_t len, int prot);
int64_t vm_brk(struct mm *m, uint64_t want);
int64_t vm_madvise(struct mm *m, uint64_t addr, uint64_t len, int advice);
int fault_in(struct mm *m, uint64_t va, int write);
uint64_t vma_gap(struct mm *m, uint64_t len);
void writeback(struct mm *m, uint64_t start, uint64_t end);
void vma_cut(struct mm *m, uint64_t start, uint64_t end);
void unmap_range(struct mm *m, uint64_t start, uint64_t end);
int setup_process(struct mm *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out);
int user_write(struct mm *m, uint64_t va, const void *in, size_t n);
int user_read(struct mm *m, uint64_t va, void *out, size_t n);
int user_ok(struct mm *m, uint64_t va, uint64_t len);
// dkl_test_x86_compile with a write fault at write_va (taking the mm lock) while the compiler runs unlocked.
int dkl_test_x86_compile_writing(struct mm *m, uint64_t pc, uint64_t write_va, uint64_t *entry, uint64_t *frame);
int dkl_test_x86_compile(struct mm *m, uint64_t pc, uint64_t *entry, uint64_t *frame);
// Link every later exit of m's translations through its literal, as if beyond B's reach.
void dkl_test_x86_far(struct mm *m);
// The translated exit's destination, through its B or its literal; zero for the dispatcher,
// UINT64_MAX for no such exit.
uint64_t dkl_test_x86_branch(struct mm *m, uint64_t from, uint64_t to);
int user_str(struct mm *m, uint64_t va, char *buf, size_t n);
// the area holding va: 1 and its range, protection (PROT_*), flags (MAP_*) and file offset; 0 if none
int dkl_test_vma(struct mm *m, uint64_t va, uint64_t *start, uint64_t *end, int *prot, int *flags, uint64_t *off);
int dkl_test_vma_count(struct mm *m);
int dkl_test_vma_check(struct mm *m);
uint64_t dkl_test_vma_gap_ref(struct mm *m, uint64_t len);
void dkl_test_mm_set_top(struct mm *m, uint64_t top);
int64_t dkl_test_vm_mlock(struct mm *m, uint64_t addr, uint64_t end, int lock);
void dkl_test_mm_brk(struct mm *m, uint64_t *base, uint64_t *cur);
int dkl_test_pinned(struct mm *m, uint64_t va);  // a host call holds this frame's chunk
// the page entry of va: 0 without one; else 1, with its frame's reference count and whether the entry
// is valid, writable at EL0, and copy-on-write
int dkl_test_pte(struct mm *m, uint64_t va, uint32_t *refs, int *valid, int *writable, int *executable, int *cow);

// ---- vm/process.c, vm/signal.c, vm/procfs.c, vm/shm.c, vm/futex.c: processes and tasks without
// threads or vCPUs (a task here never runs: it is what calls are made for)
void dkl_test_files_fork(struct proc *child, struct proc *parent);
void dkl_test_files_exec(struct proc *p);
struct proc *dkl_test_proc_new(int pid, int pgid, int sid, struct proc *parent, struct mm *m);  // in the process table
void dkl_test_proc_free(struct proc *p);  // out of it, its fds dropped (its mm stays the caller's)
struct vtask *dkl_test_task_new(struct proc *p, int tid);
uint64_t dkl_test_proc_pending(struct proc *p);
uint64_t dkl_test_task_pending(struct vtask *t);
void dkl_test_task_block(struct vtask *t, uint64_t mask);
void dkl_test_proc_handler(struct proc *p, int sig, uint64_t handler);  // 0: default, 1: ignored
void dkl_test_proc_state(struct proc *p, int zombie, int stopped);
void dkl_test_set_init(struct proc *p);  // the container's first process (NULL: none)
void dkl_test_set_control_fd(int fd);  // --control-fd's
void control_signal(int sig);
void host_control(void);
int dkl_test_proc_stopped(struct proc *p, int *wait_event);
void proc_set_args(struct proc *p, const char *exe, char **av, char **ev);
int dump_filter_parse(const char *buf, size_t n, uint32_t *out);  // a coredump_filter write, as Linux takes it
int oom_adj_parse(const char *buf, size_t n, int *out);  // an oom_score_adj write, as Linux takes it
int alloc_pid(void);
struct proc *proc_by_pid(int pid);
int fd_host(struct proc *p, int g);
int fd_install(struct proc *p, int h, int min, int cloexec);
int fd_install_at(struct proc *p, int h, int g, int cloexec);
void fd_drop(struct proc *p, int g);
int fd_adopt(struct proc *p, int h, int min);
int dropped(struct proc *p, int sig);
int pgrp_orphaned(int pgid);
void signal_proc_locked(struct proc *p, int sig);
void signal_task_locked(struct vtask *t, int sig);
uint64_t deliverable(struct vtask *t);
int dkl_test_deliver_dropped(struct vtask *t);  // a pending signal taken and dropped (none to run, the process alive): 1
uint64_t dkl_test_proc_guest_sent(struct proc *p);  // pid 1's pending signals its own processes sent, to drop if unhandled
int vm_proc(const char *guest, char *out, int follow, const char *dir);
int64_t do_shmget(int key, uint64_t size, int flags);
int64_t do_shmat(struct vtask *t, int id, uint64_t addr, int flags);
int64_t do_shmdt(struct vtask *t, uint64_t addr);
int64_t do_shmctl(int id, int cmd, uint64_t buf);
int64_t dkl_test_futex(struct vtask *t, uint64_t *a);  // do_futex with the task's address space as the thread's
void dkl_test_proc_set_cwd(struct proc *p, const char *host);
void dkl_test_set_next_pid(int pid);
int dkl_test_proc_nice(struct proc *p);
uint64_t dkl_test_task_altstack(struct vtask *t);
uint64_t dkl_test_task_clear_tid(struct vtask *t);
void dkl_test_proc_exit(struct proc *p, int status, int exit_signal);  // a zombie for its parent to wait for

// ---- sys/unsupported.c: the record of what a container lacks (kinds as internal.h's U_*: 0 a system
// call, 1 an ioctl, 2 fcntl, 3 prctl, 4 a socket option refused, 5 a shared mapping, 6 an x86 system call, 7 a
// socket option kept but not applied)
int unsupported_open(const char *path);
void unsupported_note(int kind, int64_t a, int64_t b);
void dkl_test_unsupported_reset(void);  // no file, nothing seen, DOCKLESS_UNIMPL to be looked at again

// ---- vm/syscall.c: a call as the task makes it (its addresses are guest ones, in the task's mm), and
// its result. done, if given, is vm_syscall's own answer (1: thread ends, 2: process).
// A task with no vCPU backend may block in host calls. Use one test process at a time.
int64_t dkl_test_vm_syscall(struct vtask *t, int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, int *done);

#ifdef __cplusplus
}
#endif

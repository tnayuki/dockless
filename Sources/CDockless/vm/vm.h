// The VM side of libdockless: each container's processes run in one Hypervisor.framework VM whose
// kernel is this process. What the files of vm/ share; the rest stays static to each.
//
// Containers in a VM: Hypervisor.framework runs Linux code natively at EL0, and this host process is
// its kernel. The guest's EL1 holds nothing but a vector table that hands every exception to the host
// (hvc), so page tables, faults, scheduling and system calls are all host code.
//
// Memory. Guest physical memory is one shared host region mapped at RAM_IPA, handed out in 16 KB
// chunks (the host's page size) although the guest's pages are 4 KB. Each address space (mm) also has
// a host window: a 512 GB reservation of 1 GB slots, each guest region given one as it comes into use
// (a slot table translates; a region's neighbours get the neighbouring slots where those are free,
// so a buffer across a region edge is contiguous only then, which span_ok checks). The system-call
// layer (sys/) reaches guest memory with plain pointers through gx().
// A window page the guest has not touched yet faults in from the host side too (host_fault).
#pragma once
#include "../internal.h"
#include <dockless.h>
#include <CoreServices/CoreServices.h>
#include <Hypervisor/Hypervisor.h>
#include <dispatch/dispatch.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <poll.h>
#include <os/lock.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#define PG 4096ull
#define CH 16384ull  // a chunk: one host page, four guest pages
#define PG_TRUNC(x) ((x) & ~(PG - 1))
#define PG_ROUND(x) PG_TRUNC((x) + PG - 1)
#define CH_TRUNC(x) ((x) & ~(CH - 1))
#define RAM_IPA 0x100000000ull
#define RAM_SIZE (16ull << 30)
#define VA_BITS 48
#define VA_SIZE (1ull << VA_BITS)
#define REGION_BITS 30                       // the window maps the address space 1 GB at a time
#define WIN_SLOTS 512                        // a 512 GB window per address space
#define WIN_SIZE ((uint64_t)WIN_SLOTS << REGION_BITS)
#define NREGIONS (1u << (VA_BITS - REGION_BITS))
#define KERNEL_VA 0xFFFFFFFFFFE00000ull  // the vector page, through TTBR1
#define HV(x) do { hv_return_t r_ = (x); if (r_) DIE("%s: %#x", #x, r_); } while (0)
#define PTE_VALID 1ull
#define PTE_TABLE 3ull
#define PTE_PAGE 3ull
#define PTE_AF (1ull << 10)
#define PTE_SH (3ull << 8)
#define PTE_NG (1ull << 11)
#define PTE_AP_EL0 (1ull << 6)
#define PTE_AP_RO (1ull << 7)
#define PTE_PXN (1ull << 53)
#define PTE_UXN (1ull << 54)
#define PTE_COW (1ull << 55)  // software: write-protected until the chunk is copied
#define PTE_SWF (1ull << 56)  // software, in an invalid entry: the page has its frame and contents, no access yet
#define PTE_ADDR 0x0000FFFFFFFFF000ull

typedef struct mm mm_t;

typedef struct vma {
  uint64_t start, end;
  int prot, flags;  // PROT_*, and MAP_SHARED/MAP_PRIVATE
  int fd;           // file read on fault (a private copy), or -1
  uint64_t off;     // file offset of start
  uint64_t filesz;  // bytes of file behind start; the rest reads as zero
  int tramp;        // the signal return page
  int locked;       // mlock's, mlockall's (VM_LOCKED): only counted (VmLck, RLIMIT_MEMLOCK), nothing here is swapped out
  struct sobj *obj; // MAP_SHARED file or SysV segment: its pages are the object's, shared by every mapping
  uint64_t obj_off; // object offset of start
  struct vma *next;
} vma_t;

// A shared object: memory every MAP_SHARED mapping of one file (or one SysV segment) uses, in chunks
// made on first touch. A file's chunks start as its bytes and go back to it on writeback.
typedef struct sobj {
  int refs;                 // areas mapping it, plus one for a SysV segment that still exists
  uint64_t dev, ino;        // a file's identity (ino 0: a segment)
  int fd;                   // the file, or -1
  int fd_old;               // a read-only fd fd replaced, kept open until the object goes (writeback may be using it)
  uint64_t *chunks; size_t nchunks;
  struct sobj *next;
} sobj_t;

struct mm {
  pthread_mutex_t lock;  // recursive: a host fault may come while this thread works on the mm
  uint64_t root;         // level-1 table PA
  int asid;
  uint64_t window;       // host address of a 512 GB reservation; each 1 GB slot holds one guest region
  uint16_t *slot_tab[NREGIONS >> 10];  // region -> slot + 1, in blocks of 1024 regions
  uint32_t slot_region[WIN_SLOTS];     // slot -> region + 1
  int slot_hint;
  os_unfair_lock slot_lock;
  vma_t *vmas;
  uint64_t brk_base, brk_cur, mmap_top;
  uint64_t *tables;      // chunks holding page tables, freed with the mm
  size_t ntables, cap_tables;
  uint64_t table_next;   // next free 4 KB in the last table chunk (0: none)
  int users;
  int tlb_dirty;
  int dying;             // being torn down: its window is reset whole afterwards, not chunk by chunk
  int lock_future;       // mlockall's MCL_FUTURE: its new areas locked (none after a fork or an exec)
};
#define WA(m, va) win_va((m), (va), 1)
#define WIN_POOL 8

// ---- tasks: one guest thread on one host thread and one vCPU
typedef struct proc proc_t;
// what a pending signal carries, as Linux's siginfo has it: si_code, and at offsets 16, 20 and 24 the pid and
// uid of who sent it (a timer's id and overrun, SI_TIMER), its value (sigqueue's, a timer's) or a child's
// status (SIGCHLD's CLD_*)
struct sinfo { int32_t code, pid, uid, status; uint64_t value; };
// a real-time signal's instances after the first (pending with si[sig]), each its own, as Linux queues them
struct rtq { struct sinfo *v; int n, cap; };
typedef struct regs { uint64_t x[31], sp, pc, pstate, tpidr, tpidrro, fpcr, fpsr; uint8_t q[32][16]; } regs_t;
typedef struct vtask {
  int tid;
  uint64_t guest_sent;  // pid 1's threads': as its process's guest_sent, for what is pending on the thread
  proc_t *proc;
  mm_t *mm;
  hv_vcpu_t vcpu;
  hv_vcpu_exit_t *exit;
  ctx_t ctx;           // what sys/ sees of a system call
  uint64_t clear_tid;  // CLONE_CHILD_CLEARTID / set_tid_address
  int dead;            // its process exited: stop at the next exit
  regs_t *start;       // the EL0 state a new task begins with
  int tso;             // PR_SET_MEM_MODEL: x86's memory order (ACTLR_EL1.EnTSO), for FEX
  uint32_t persona;    // personality(2): the task's, inherited on clone
  char comm[16];       // PR_SET_NAME's, a thread but its process's first (that one's is its process's name); "" none
  struct sinfo si[65]; // what each signal pending on it carries (the first, while it stays pending; proc_lock)
  struct rtq rtq[33];  // its real-time signals' (32 to 64) further instances
  int pdeath_sig;      // PR_SET_PDEATHSIG: sent to the process when the thread that made it ends (0: none; never inherited; proc_lock)
  uint32_t pdeath_gen; // the ids' generation it was set under: one changed since (setuid and its kin) has it gone
  int has_vcpu;        // a vCPU is held only while the task runs guest code or a call that does not wait
  regs_t parked;       // the EL0 state while it is not
  struct vtask *next;  // in its process
  int peer;            // a thread but its process's first: its slot in the root's shared table of them (vm/peers.c), +1
  struct dkl_caps caps;  // its capabilities (sys/identity.c), its own as Linux's (a new one its creator's)
  struct dkl_ids ids;    // its uids and gids, its own as Linux's: sys/'s while it runs (dkl_ids_cur); the first
                         // thread's are its process's too (proc_t's ids, kept the same: ids_sync)
  int sched_policy, sched_prio, ioprio;  // its scheduling policy (with SCHED_RESET_ON_FORK) and priority, its I/O priority (vm/sched.c)
  int nice, uclamp_min, uclamp_max;      // its nice, and its utilization clamps (sched_setattr's), its own as Linux's
  pthread_t host;
  uint64_t blocked, pending;     // signal masks (bit n-1: signal n)
  uint64_t suspend_mask; int in_suspend;  // rt_sigsuspend: the mask to restore after the handler
  uint64_t alt_sp, alt_size;     // sigaltstack
  uint64_t orig_x0;              // for restarting an interrupted call
  int restartable;               // the last call returned EINTR: 1, SA_RESTART runs it again; 2, not (vm/syscall.c)
  int reruns;                    // the same call run again in a row for an EINTR no signal came with (vm/task.c)
  int last_nr, in_call;          // for the SIGINFO dump
  int rekicking;                 // a retry chain for this task is running (atomic)
  uint64_t serial;               // unique for the dockless process's life: a tid may come back
  uint64_t busy_start, busy_end; // a buffer the host kernel may be writing while this task waits in a call
  int in_stop;                   // waiting while its process is stopped
  int fault_sig, fault_code;     // a synchronous signal being delivered: its siginfo
  uint64_t fault_addr;
  int fault_errno, fault_sysno;  // (SIGSYS's from seccomp: si_errno, si_syscall and si_arch)
  uint32_t fault_arch;
  int sc_mode;                   // seccomp (vm/seccomp.c): 0 none, 1 strict, 2 filters
  struct sc_filter *sc_filter;   // the top of its stack of filters (a reference)
} vtask_t;
#define CALL_FDS 272  // SCM_MAX_FD (253) and a few paths
#define ST_ADD(var, v) do { if (vm_stats) __atomic_add_fetch(&(var), (v), __ATOMIC_RELAXED); } while (0)

// ---- ELF into an address space
typedef struct { unsigned char e_ident[16]; uint16_t e_type, e_machine; uint32_t e_version; uint64_t e_entry, e_phoff, e_shoff;
  uint32_t e_flags; uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx; } ehdr_t;
typedef struct { uint32_t p_type, p_flags; uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align; } phdr_t;
typedef struct { uint64_t bias, entry, phdr; int phnum; } image_t;
#define STACK_TOP 0xFFFFFFFFF000ull
#define TRAMP_VA STACK_TOP  // where a handler without SA_RESTORER returns (Linux's vDSO sigreturn)
#define STACK_SIZE (8ull << 20)
#define FLUSH_STUB 0x800  // in the vector page: tlbi, then eret
#define ERET_STUB 0x900   // eret alone: resume EL0 at ELR_EL1
#define VCPU_SLOTS 60
#define VCPU_RESERVE 16

// ---- processes
// A guest fd names a host fd; dup and fork share the host fd (a Linux open file description) with a
// count, so one file has one host number and sys/'s per-fd state (eventfd, signalfd, directory
// streams) stays with it. Close-on-exec belongs to the guest fd.
typedef struct files { int users, n; int *host; uint8_t *cloexec; } files_t;  // -1: free
#define MAXHOSTFD 65536
#define HREF_MAX (MAXHOSTFD + 65536)  // host fds, then the image's open files (sys/vfd.c, VFD_BASE)
#define MAXSFD 128
#define MAXINO 64
#define MAXWATCH 4096
typedef struct ino_ev { struct ino_ev *next; int wd; uint32_t mask, cookie; char name[256]; } ino_ev_t;
typedef struct {
  int used, rfd, wfd, fl, next_wd, dirty;  // fl: the guest's file status flags (O_NONBLOCK, ...); atomic
  int nw;
  struct { int wd; uint32_t mask; char path[1024]; char **known; int nknown, capknown; } w[MAXWATCH];  // host paths, resolved; entries seen
  ino_ev_t *head, *tail;
  int queued;
  FSEventStreamRef stream;
  pthread_mutex_t lock;
} vino_t;

struct proc {
  int pid, pgid, sid;
  proc_t *parent;
  mm_t *mm;
  files_t *files;
  char cwd[4096];       // host path
  char gcwd[4096];      // guest path (the place: a directory mounted twice has one host path)
  int zombie, reaped;
  int status;           // wait status
  int exiting;
  int vfork_waiting;    // the parent waits for this child's exec or exit
  vtask_t *tasks;
  int ntasks;
  struct { uint64_t handler, flags, restorer, mask; } act[65];
  uint64_t pending;     // process-directed signals
  int exit_signal;      // sent to the parent at exit (clone's low byte)
  int parent_tid;       // the parent's thread that made it (fork's caller; 0: CLONE_PARENT's, the parent's process only)
  struct sinfo si[65];  // what each signal pending on it carries (the first, while it stays pending; proc_lock)
  struct rtq rtq[33];   // its real-time signals' (32 to 64) further instances
  int itimer[3];        // setitimer's three timers: their slots in vtimers, +1
  struct dkl_ids ids;   // uid and gid, real, effective and saved: its first thread's, as /proc and the others see it
  struct dkl_pflags pflags;  // what prctl keeps of it (dumpable, THP)
  uint64_t x86_upcall;  // an x86-64 program's runner: where its handlers' signals go (vm/signal.c); 0: none
  int x86;              // the program is an x86-64 one (its runner what runs): the runner's own calls are no seccomp filter's
  char exe[1024];       // for /proc: the program (guest path), its arguments and environment (NUL-separated)
  char name[256];       // and its name (comm, stat, status): the file exec was given, a script's own for a script
  uint32_t dump_filter;  // /proc/<pid>/coredump_filter's bits (Linux's 9): kept across exec, a fork's from its parent
  char *cmdline, *environ;
  size_t cmdlen, envlen;
  uint64_t start_ns;
  int stopped, stop_sig;  // job control: stopped by stop_sig until a SIGCONT
  uint64_t guest_sent;  // pid 1's: signals pending that its own processes sent, while it blocked them (vm/process.c)
  int peer;             // its slot in the root's shared table (vm/peers.c), +1; 0: none
  int wait_event;       // a stop (1) or a continue (2) its parent has yet to see in wait (WUNTRACED, WCONTINUED)
  int subreaper;        // PR_SET_CHILD_SUBREAPER: its descendants' orphans come to it, not to init
  // its first thread ended (pthread_exit) while others run on: kept as Linux keeps it, a zombie counted among
  // its threads, its capabilities and mask as they were (proc_lock), until the process ends or an exec
  int leader_gone;
  struct dkl_caps leader_caps;
  uint64_t leader_blocked;
  uint64_t rlim[16][2];  // its resource limits (soft, hard; ~0 unlimited), kept across exec, a fork's its parent's (vm/limits.c; proc_lock)
};
#define STOPSIGS (SIGBIT(19) | SIGBIT(20) | SIGBIT(21) | SIGBIT(22))  // SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU
#define MAXPROC 4096
#define FD_MAX 1048576  // guest fd numbers, as Linux's default nr_open

// ---- futexes: wait queues keyed by (mm, address) for private ones, by host address for shared ones
typedef struct fwaiter { uint64_t key1, key2; uint32_t bits; int woken; pthread_cond_t cond; struct fwaiter *next; } fwaiter_t;
#define FBUCKETS 256
#define SIGBIT(n) (1ull << ((n) - 1))
#define UNBLOCKABLE (SIGBIT(9) | SIGBIT(19))

struct fpsimd_rec { uint32_t magic, size, fpsr, fpcr; uint8_t v[32][16]; };
struct sigframe {
  uint8_t siginfo[128];
  uint64_t uc_flags, uc_link, ss_sp; uint32_t ss_flags, ss_pad; uint64_t ss_size;
  uint64_t uc_sigmask[16];
  uint64_t mc_pad;
  uint64_t fault, regs[31], sp, pc, pstate;
  uint64_t res_pad;
  struct fpsimd_rec fp;
  uint32_t end_magic, end_size;
  uint64_t tpidr;
};
#define MAXVTIMERS 512
typedef struct { int used; proc_t *p; int tid, notify, signo; uint64_t value, interval_ns, expires_ns; dispatch_source_t src; } vtimer_t;
#define MAXSEGS 256
#define IN_ACCESS 0x1
#define IN_MODIFY 0x2
#define IN_ATTRIB 0x4
#define IN_CLOSE_WRITE 0x8
#define IN_MOVED_FROM 0x40
#define IN_MOVED_TO 0x80
#define IN_CREATE 0x100
#define IN_DELETE 0x200
#define IN_DELETE_SELF 0x400
#define IN_MOVE_SELF 0x800
#define IN_IGNORED 0x8000
#define IN_ISDIR 0x40000000
#define IN_ONLYDIR 0x01000000
#define IN_DONT_FOLLOW 0x02000000
#define IN_MASK_ADD 0x20000000
#define IN_ONESHOT 0x80000000

// ---- /proc for the VM's processes (sys/procfs.c keeps the rest: meminfo, cpuinfo, sys/...)
extern int (*dkl_proc_hook)(const char *guest, char *out, int follow, const char *dir);

extern int (*dkl_fd_hook)(int fd);
extern int (*dkl_adopt_hook)(const int *h, int n, int *g);
extern void (*dkl_rights_hook)(int via, const char *to, const int *h, int n, int sent);

// shared between this module's files
extern __thread struct mm *dkl_mm;
extern uint8_t *ram;
extern uint32_t *chunk_refs;
extern int nfile_sobjs;
extern int next_asid;
extern __thread vtask_t *self;
extern int vm_log;
extern int vm_stats;
extern uint64_t kernel_root, vectors_pa;
extern int vcpu_demand;
extern int hrefs[HREF_MAX];
extern uint8_t hkind[HREF_MAX];
struct vsfds_entry { int used, rfd, wfd, fl; proc_t *p; uint64_t mask; };  // fl: as vino_t's
extern struct vsfds_entry vsfds[MAXSFD];
extern vino_t vinos[MAXINO];
extern dispatch_queue_t ino_queue;
extern proc_t *procs[MAXPROC];
extern pthread_mutex_t proc_lock;
extern pthread_cond_t proc_cond;
struct fq_entry { pthread_mutex_t lock; fwaiter_t *head; };
extern struct fq_entry fq[FBUCKETS];
extern vtimer_t vtimers[MAXVTIMERS];
extern proc_t *init_proc;
uint64_t chunk_alloc(void);
void chunk_put(uint64_t pa);
sobj_t *sobj_file(int fd);
sobj_t *sobj_anon(void);
void sobj_get(sobj_t *o);
void sobj_put(sobj_t *o);
uint64_t sobj_chunk(sobj_t *o, size_t i);
void sobj_io(int hfd, uint64_t fileoff, uint64_t va, uint64_t len, int to_guest);
void sobj_sync(int hfd, uint64_t off, uint64_t len, int reload);
void sobj_truncate_st(const struct stat *stp, uint64_t size);
void sobj_truncate(int hfd, uint64_t size);
void vma_hold(vma_t *v);
void vma_release(vma_t *v);
uint64_t win_va(mm_t *m, uint64_t va, int alloc);
uint64_t win_guest(mm_t *m, uint64_t h);
uint64_t table_alloc(mm_t *m);
uint64_t *pte_walk(mm_t *m, uint64_t root, uint64_t va, int alloc);
uint64_t pte_skip(mm_t *m, uint64_t va);
uint64_t pte_bits(int prot, int cow);
void win_protect(mm_t *m, uint64_t va16, int ro);
void win_map(mm_t *m, uint64_t va16, uint64_t pa16, int ro);
void win_unmap(mm_t *m, uint64_t va16);
mm_t *mm_new(void);
vma_t *vma_find(mm_t *m, uint64_t va);
uint64_t chunk_of(mm_t *m, uint64_t va16, uint64_t **ptes);
void unmap_range(mm_t *m, uint64_t start, uint64_t end);
void writeback(mm_t *m, uint64_t start, uint64_t end);
void vma_cut(mm_t *m, uint64_t start, uint64_t end);
void vma_add(mm_t *m, uint64_t start, uint64_t end, int prot, int flags, int fd, uint64_t off, uint64_t filesz);
uint64_t vma_gap(mm_t *m, uint64_t len);
int fault_in(mm_t *m, uint64_t va, int write);
int fault_in_locked(mm_t *m, uint64_t va, int write);
mm_t *mm_fork(mm_t *p);
void mm_put(mm_t *m);
int call_dup_locked(int h);
void call_fds_close(void);
int setup_process(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out);
// the same for a process with identities ids, which a setuid or setgid program changes (on success only)
int setup_exec(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out, struct dkl_ids *ids, char *ran, size_t rn);
int pdeath_live_locked(vtask_t *u);  // u's PR_SET_PDEATHSIG, none once its process's ids changed since (proc_lock held)
int exec_took_setid(void);  // the last setup_exec on this thread took its program's set-ID bits
int exec_ran_runner(void);  // the last setup_exec on this thread loaded the x86-64 runner (an x86-64 program)
void exec_first(int fd, int dir, int cloexec, int nofollow);  // the next setup_exec on this thread, as execveat asks: the file host fd fd has open, or a name below host fd dir (path /dev/fd/N/name); the guest fd close-on-exec; AT_SYMLINK_NOFOLLOW
void exec_pass_fd(proc_t *p, mm_t *m);  // after setup_exec and exec's closing: an x86-64 program's file for FEX (AT_EXECFD)
int exec_passing(void);  // setup_exec left an x86-64 program's file for exec_pass_fd
int exec_pass_room(proc_t *p);  // a number for it once exec's descriptors close (proc_lock held)
void exec_pass_drop(void);  // let it go (exec failing)
void park(vtask_t *t);
void park_keep(vtask_t *t);
void vcpu_yield(vtask_t *t);
void unpark(vtask_t *t);
int64_t vm_mmap(mm_t *m, uint64_t addr, uint64_t len, int prot, int lflags, int fd, uint64_t off);
int64_t vm_mremap(mm_t *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr);
int64_t vm_mprotect(mm_t *m, uint64_t addr, uint64_t len, int prot);
int va_range_ok(uint64_t va, uint64_t len);
int64_t vm_brk(mm_t *m, uint64_t want);
int64_t vm_brk_prot(mm_t *m, uint64_t want, int prot);
int64_t vm_madvise(mm_t *m, uint64_t addr, uint64_t len, int advice);
void regs_get(hv_vcpu_t c, regs_t *r);
void regs_set(hv_vcpu_t c, const regs_t *r);
int vsfd_of(int h);
int vino_of(int h);
void proc_set_args(proc_t *p, const char *exe, char **av, char **ev);
void exe_canon(const char *cwd, const char *gcwd, char *ran, size_t n);  // /proc/<pid>/exe's path, as d_path (no proc_lock held)
// coredump_filter's writes (vm/procfs.c; proc_lock held): a host fd opened on one noted, closed, written
extern int proc_dump_fds, proc_dump_fd[HREF_MAX];
int proc_noted_open(int h);  // its process's pid, 0 when h is not one
int proc_dump_looked(int clear);  // this thread's lookups went through one (since cleared)
int proc_dump_reopen(int h);  // /dev/fd/N of a coredump_filter: its file opened anew for the call; -2 for another
void proc_closed_fd(int h);
void proc_dump_mode(int h, int mode);  // the O_ACCMODE the guest opened it with
const char *proc_root_rel(const char *path);  // a host path under /proc's directory: the rest of it, or NULL
int proc_under_root(int h);  // h is a directory of /proc's
int proc_dump_read(int h, uint64_t off, char *buf, size_t n, int64_t *r);
int proc_dump_write(int h, const char *buf, size_t n, int64_t *r);
// SO_PEERCRED (vm/peercred.c): a unix socket end's process and its peer's, noted as they are made so
void peercred_made(int h, proc_t *p, int pair);
void peercred_bound(int h, proc_t *p);
void peercred_listening(int h, proc_t *p);
void peercred_listened(int h, int ok);
void peercred_connecting(int h, proc_t *p, const void *addr, uint64_t len);
void peercred_connected(int h, proc_t *p);
void peercred_accepted(int listener, int h);
int peercred_get(int h, int32_t out[3]);
void peercred_rights(int via, const char *to, const int *h, int n, int sent);  // sockets sent in SCM_RIGHTS on via, on their way until received
void proc_set_args_cwd(proc_t *p, const char *cwd, const char *gcwd, const char *exe, const char *given, char **av, char **ev);  // (exe relative: from gcwd, else cwd)
int alloc_pid(void);
proc_t *proc_by_pid(int pid);
int proc_add(proc_t *p);
void href_get(int h);
void href_put(int h);
int fd_host(proc_t *p, int g);
int fd_install(proc_t *p, int h, int min, int cloexec);
int fd_install_at(proc_t *p, int h, int g, int cloexec);
void fd_drop(proc_t *p, int g);
int fd_adopt(proc_t *p, int h, int min);
void files_put(files_t *f);
void futex_init(void);
int64_t futex_wake(mm_t *m, uint64_t va, int n, int shared, uint32_t bits);
int64_t do_futex(vtask_t *t, uint64_t *a);
uint64_t deliverable(vtask_t *t);
void wake_waiters(void);
void kick(vtask_t *t);
int dropped(proc_t *p, int sig);
uint64_t sig_unignored(proc_t *p, uint64_t d);  // d without the signals p ignores now
void drop_ignored_locked(vtask_t *t);
void signal_task_locked(vtask_t *t, int sig);
void signal_proc_locked(proc_t *p, int sig);
void signal_task_from(vtask_t *t, int sig, const struct sinfo *si);  // (si: what it carries; NULL none, SI_USER from outside)
void signal_proc_from(proc_t *p, int sig, const struct sinfo *si);
struct sinfo sig_take_locked(vtask_t *t, int sig);  // a pending signal taken (the thread's, else its process's): what it carries
void sig_siginfo(uint8_t *out, int sig, const struct sinfo *s);   // as a siginfo_t (128 bytes, zeroed first)
void sig_ssi(uint8_t *out, int sig, const struct sinfo *s);       // as a signalfd_siginfo (128 bytes)
void kick_noop(int sig);
void host_signals(int tty);
void host_control(void);
void control_signal(int sig);
void to_el1(vtask_t *t);
int deliver(vtask_t *t, int restart);
int stop_wait(vtask_t *t);
int vm_tty_ioctl(vtask_t *t, int h, unsigned long req, uint64_t arg, int64_t *r);
int64_t vm_tty_read_check(vtask_t *t, int g);
int pgrp_orphaned(int pgid);
void do_sigreturn(vtask_t *t);
uint64_t mono_ns(void);
int vtimer_new(proc_t *p, int notify, int signo, int tid, uint64_t value);
void vtimer_free(int i);
void vtimer_set(int i, uint64_t value_ns, uint64_t interval_ns, uint64_t *old_iv, uint64_t *old_left);
int64_t do_setitimer(proc_t *p, int which, const int64_t *nv, int64_t *ov);
int64_t do_shmget(int key, uint64_t size, int flags);
int64_t do_shmat(vtask_t *t, int id, uint64_t addr, int flags);
int64_t do_shmdt(vtask_t *t, uint64_t addr);
int64_t do_shmctl(int id, int cmd, uint64_t buf);
int busy_ranges(mm_t *m, uint64_t *out, int max);
int busy_in(mm_t *m, uint64_t va16);
void known_free(vino_t *v, int i);
int64_t ino_init(proc_t *p, int flags);
int64_t ino_add(proc_t *p, int fd, const char *guest, uint32_t mask);
int64_t ino_rm(proc_t *p, int fd, int wd);
int64_t ino_read(vtask_t *t, int n, uint64_t buf, uint64_t size);
vtask_t *task_new(proc_t *p, mm_t *m, regs_t *start);
int task_start(vtask_t *t);
void proc_exit_locked(proc_t *p, int status);
int64_t do_clone(vtask_t *t, uint64_t flags, uint64_t newsp, uint64_t ptid, uint64_t tls, uint64_t ctid);
int64_t do_execve(vtask_t *t, uint64_t gpath, uint64_t gargv, uint64_t genv);
int64_t do_execve_path(vtask_t *t, const char *path, uint64_t gargv, uint64_t genv);
int64_t do_wait4(vtask_t *t, int pid, uint64_t gstatus, int options);
int64_t do_waitid(vtask_t *t, int idtype, int id, uint64_t infop, int options);
int64_t do_kill(vtask_t *t, int pid, int sig);
int64_t do_tkill(vtask_t *by, int tgid, int tid, int sig);
int64_t do_sigqueue(vtask_t *by, int tgid, int tid, int sig, const uint8_t info[128]);
int user_ok(mm_t *m, uint64_t va, uint64_t len);
int user_write(mm_t *m, uint64_t va, const void *in, size_t n);  // n bytes into guest memory, -EFAULT where not writable
// seccomp (vm/seccomp.c): a call's judgement at its entry (0: made; 1: not, *ret its result; 2: the thread is
// done; 3: the whole process), by its architecture's AUDIT_ARCH_* and its number there
#define AUDIT_ARCH_AARCH64 0xC00000B7u
#define AUDIT_ARCH_X86_64 0xC000003Eu
int seccomp_entry(vtask_t *t, uint32_t arch, int nr, const uint64_t args[6], uint64_t ip, int64_t *ret);
int64_t do_seccomp(vtask_t *t, unsigned op, unsigned flags, uint64_t uargs);
int64_t seccomp_prctl(vtask_t *t, int option, uint64_t a1, uint64_t a2);
void seccomp_fork(vtask_t *from, vtask_t *to);
void seccomp_start(vtask_t *t);  // the --seccomp filter (seccomp_load's) on the first process
void seccomp_drop(vtask_t *t);
int seccomp_status(vtask_t *t, int *filters);
int user_read(mm_t *m, uint64_t va, void *out, size_t n);  // guest memory copied out, -EFAULT where not readable
int user_str(mm_t *m, uint64_t va, char *buf, size_t n);  // a guest string copied out: -EFAULT, or -ENAMETOOLONG past n
void fd_tables_init(void);
int vm_syscall(vtask_t *t);
#define DKL_X86 0x10000  // x8 = DKL_X86 + an x86-64 system call's number: the x86-64 runner's (vm/x86.c)
enum { X86_SAME_FD = 1, X86_STAT1, X86_STAT2, X86_UNAME, X86_GETFL };  // x86_post's
int x86_call(uint64_t *a, int *post);
int64_t x86_post(int post, mm_t *m, const uint64_t *orig, int64_t r);
extern int dkl_amd64_runner;  // the x86-64 runner (dkl-amd64), open on the Mac before the sandbox; -1: none
int vm_proc(const char *guest, char *out, int follow, const char *dir);
int vm_adopt(const int *h, int n, int *g);
int vm_fd(int g);
// the container's processes in the other engines on its root (docker exec's): vm/peers.c
// a thread's state, as /proc/<pid>/status and capget show it and the priority calls answer it (vm/procfs.c),
// another engine's too (vm/peers.c: asked of its engine)
struct thread_state {
  uint64_t sigpnd, shdpnd, sigblk, sigign, sigcgt;
  int32_t sigq;
  uint64_t cap_inh, cap_prm, cap_eff;
  int32_t policy, prio, nice, ioprio, umin, umax;
  uint64_t cap_nobnd, cap_amb;  // (the bounding set's missing ones, the ambient: 0, every one bounded and none ambient)
};
void thread_state_of(proc_t *p, vtask_t *t, struct thread_state *s);  // (proc_lock held)
void status_sig_caps(FILE *f, const struct thread_state *s);           // its Sig* and Cap* lines
int peer_state(int tid, struct thread_state *s, int live);
int peer_ask(int tid, char op, const char *args, char *out, size_t n);  // another engine's answer (vm/peers.c): its length, or -1
int peer_sigq(uint32_t uid);                                            // the others' pending signals of uid's processes
int peer_answer_sigq(uint32_t uid);                                     // (vm/procfs.c) this engine's, for another
void peer_answer_file(FILE *f, int pid, const char *name);              // (vm/procfs.c) a /proc file of this engine's process, for another
int64_t peer_answer_priority(int pid, int nice, uint32_t ruid, uint32_t euid, int cap);  // (vm/sched.c) setpriority for another  // another engine's thread's (live: a thread there), fresh from it: 0, or -1 for none come
struct peer_view { int pid, ppid, pgid, sid, nth, engine; uint32_t uid[3], gid[3]; char state, comm[16]; uint64_t start_ns; uint32_t cmdlen; char exe[1024]; char cmdline[1024]; };
extern int peers_on;
int peer_setup(void);
int peer_alloc_pid(int (*used_here)(int));
int peer_publish(proc_t *p);
int peer_attached(void);
void peer_ready(void);
void peer_gone(proc_t *p);
int peer_find(int pid, struct peer_view *v);
int64_t do_sched(vtask_t *t, int nr, const uint64_t *a);   // the sched_* calls that name a thread (vm/sched.c)
int64_t do_ioprio(vtask_t *t, int nr, const uint64_t *a);  // ioprio_set, ioprio_get
void sched_fork(vtask_t *from, vtask_t *to);
void sched_init(vtask_t *t);                   // a first thread's: Linux's defaults
// resource limits and memory locking (vm/limits.c)
void rlim_init(proc_t *p);  // a new container's first process's: Docker's defaults, --ulimit's over them
int rlim_nofile(proc_t *p);  // its RLIMIT_NOFILE's soft one: the guest fd numbers it may have (proc_lock held)
int64_t do_rlimit(vtask_t *t, int nr, const uint64_t *a);  // getrlimit, setrlimit, prlimit64
int64_t do_mlock(vtask_t *t, int nr, const uint64_t *a);   // mlock, munlock, mlockall, munlockall, mlock2
int64_t vm_mlock(mm_t *m, uint64_t addr, uint64_t end, int lock);  // the areas of [addr, end) locked or not (m->lock held; -ENOMEM: a hole)
void vm_mlock_all(mm_t *m, int lock);  // every area of m
uint64_t mm_locked(mm_t *m);  // bytes locked (VmLck)
// memory locked as it is mapped (MCL_FUTURE, MAP_LOCKED, a locked area grown), as Linux's mlock_future_ok: lock_limit
// the bytes t may lock (RLIMIT_MEMLOCK's soft one, ~0: CAP_IPC_LOCK's no limit; proc_lock not held), lock_room whether
// len more fit in it (m->lock held). Past it mmap, mremap and shmat are EAGAIN, brk stays where it was.
uint64_t lock_limit(vtask_t *t);
int lock_room(mm_t *m, uint64_t limit, uint64_t len);
// m->lock taken, with the limit lock_room needs if m's new areas are locked: limit itself if have (read already),
// else lock_limit's, read when MCL_FUTURE is found set (another thread's mlockall meanwhile seen)
uint64_t lock_with_limit(vtask_t *t, mm_t *m, int have, uint64_t limit);
void limits_lines(FILE *f, proc_t *p);  // /proc/<pid>/limits (p NULL: another engine's process, the container's first limits)
int peer_pids(int *out, int max);
void peer_cred_put(uint32_t kind, uint64_t k1, uint64_t k2, int pid, uint32_t uid, uint32_t gid);
void peer_cred_drop(uint32_t kind, uint64_t k1, uint64_t k2);
int peer_cred_get(uint32_t kind, uint64_t k1, uint64_t k2, int *pid, uint32_t *uid, uint32_t *gid);
int peer_cred_accept(uint64_t own, uint64_t conn, uint64_t lino, int *pid, uint32_t *uid, uint32_t *gid);
void peer_cred_pending(uint64_t end, uint64_t mine, uint64_t lino, int pid, uint32_t uid, uint32_t gid);
int64_t peer_kill(int pid, int sig, const struct dkl_ids *by, int kill, int thread, int tgid, int from);
int peer_tid_add(int tid, int tgid);
void peer_tid_gone(int slot);
void kill_here(int pid, int tgid, int sig, int thread, uint32_t ruid, uint32_t euid, int kill, int from);

// Layers. Past RAM, guest physical memory holds the image's layer data files (sys/index.c), each
// mapped whole and read-only as it is needed: a private mapping of an image's file can then have the
// layer's own pages (mm.c, lay_chunk), shared by every process and container that maps them and the
// Mac's page cache, never copied. A layer chunk counts no references: refs gives a count no one
// changes (chunk_put and fork leave a layer's alone), more than one, so a write always copies it, as
// a chunk shared copy-on-write is copied.
#define LAY_IPA (RAM_IPA + RAM_SIZE)
#define LAY_SIZE (32ull << 30)
extern uint8_t *lay;
extern uint32_t lay_refs;
uint64_t lay_ipa(int fd, uint64_t *len);
extern uint64_t st_lay, st_fread;  // (DOCKLESS_STATS) file chunks given the layer's pages, and read into memory
static inline int is_lay(uint64_t pa) { return pa >= LAY_IPA; }
static inline void *pa_host(uint64_t pa) { return is_lay(pa) ? lay + (pa - LAY_IPA) : ram + (pa - RAM_IPA); }
static inline uint32_t *refs(uint64_t pa) { return is_lay(pa) ? &lay_refs : &chunk_refs[(pa - RAM_IPA) / CH]; }
// The window maps whole chunks, so the host can write any page of a mapped chunk. Every page of a
// mapped chunk that an area covers therefore has its contents from the moment the chunk is mapped
// (a valid entry, or an invalid one carrying the frame), and a chunk shared copy-on-write is mapped
// read-only in the window so that a host write faults and copies it too.
static inline int has_frame(uint64_t e) { return (e & PTE_VALID) || (e & PTE_SWF); }

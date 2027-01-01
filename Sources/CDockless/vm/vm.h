// One container's processes share a VM. The host is their kernel: page tables, faults, scheduling
// and system calls are host code. vcpu.h supplies EL0 execution.
//
// Memory. Guest physical memory is one shared host region mapped at RAM_IPA, handed out in 16 KB
// chunks. A guest page is 4 KB. Host code walks the same page tables as the guest CPU and
// accesses each frame through pa_host. vm/guest.c handles checked copies and pinned I/O.
#pragma once
#include "../internal.h"
#include "vcpu.h"
#include "fex_host.h"
#include <dockless.h>
#include <CoreServices/CoreServices.h>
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
#include <sys/fileport.h>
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
#define PTE_SINGLE (1ull << 57) // software: own frame reference, for a skew object page or a private page
                                // replacing part of a chunk held by a host call
#define PTE_FEX (1ull << 58)  // private JIT chunk, guarded until the next write
#define PTE_ADDR 0x0000FFFFFFFFF000ull

// Split areas and fork share one reference to the original open file. Image
// files already have virtual descriptors. A host file needs no live fd.
typedef struct mapped_file {
  int refs;
  int vfd;
  fileport_t port;
  uint64_t dev, ino;  // the file's identity, as its shared object (sobj_t) has it
} mapped_file_t;

int mapped_file_new(int fd, mapped_file_t **out);
mapped_file_t *mapped_file_get(mapped_file_t *file);
void mapped_file_put(mapped_file_t *file);
int mapped_file_open(mapped_file_t *file);
void mapped_file_close(mapped_file_t *file, int fd);
ssize_t mapped_file_read(mapped_file_t *file, void *buf, size_t size, off_t offset);
void mapped_file_guest(mapped_file_t *file, char *out, size_t n);

enum {  // vma_t's special
  VMA_VDSO = 1,      // an arm64 vDSO's pages (vm/vdso.c)
  VMA_TRAMP64 = 2,   // the x86-64 signal return page
  VMA_VDSO_I386 = 3, // an i386 vDSO's pages
  VMA_VVAR = 4,      // the vDSO's time data page: the engine's, mapped read-only
  VMA_VDSO_X86 = 5,  // an x86-64 vDSO's pages
};
typedef struct vma {
  uint64_t start, end;
  int prot, flags;  // PROT_*, and MAP_SHARED/MAP_PRIVATE
  mapped_file_t *file;  // private file contents, loaded on fault
  uint64_t off;     // file offset of start
  uint64_t filesz;  // bytes of file behind start; the rest reads as zero
  int special;      // VMA_*: a page the engine fills, not memory the program asked for
  int locked;       // mlock's, mlockall's (VM_LOCKED): only counted (VmLck, RLIMIT_MEMLOCK), nothing here is swapped out
  struct mount_entry *shared_mount;  // the mount through which this shared mapping was made
  int noexec;       // files mapped through MS_NOEXEC cannot gain execute permission later
  int nowrite;      // a shared mapping of a file not open for writing (Linux's VM_MAYWRITE unset): mprotect's PROT_WRITE EACCES
  int wipe;         // MADV_WIPEONFORK's (VM_WIPEONFORK): a fork's child gets it zero-filled, its grandchildren too
  struct sobj *obj; // MAP_SHARED file or SysV segment: its pages are the object's, shared by every mapping
  uint64_t obj_off; // object offset of start
  int skew;         // the object's area at an address its 16 KB chunks do not line up with (another 4 KB phase in a
                    // chunk: CoreCLR's W^X views of its memfd): its pages are each the object's 4 KB page (PTE_SINGLE),
                    // the same physical page as in all the other views
  uint64_t pad;     // bytes at its end mmap added for whole chunks (a shared mapping's): not the program's, so an munmap
                    // or mremap of the program's range takes them too
  struct vma *next;
} vma_t;

// adjacent anonymous ranges that form one mapping (vma_merge joins them, mremap takes a run of them)
static inline int vma_continues(const vma_t *v) {
  const vma_t *n = v->next;
  return n && n->start == v->end && !v->file && !n->file && !v->obj && !n->obj &&
         n->prot == v->prot && n->flags == v->flags && n->locked == v->locked && n->wipe == v->wipe;
}

// A shared object: memory every MAP_SHARED mapping of one file (or one SysV segment) uses, in chunks
// made on first touch. A file's chunks start as its bytes and go back to it on writeback.
typedef struct sobj {
  int refs;                 // areas, live SysV segments, shared futex waiters and device I/O pins
  uint64_t dev, ino;        // a file's identity (ino 0: a segment)
  int fd;                   // the file, or -1
  int fd_old;               // a read-only fd fd replaced, kept open until the object goes (writeback may be using it)
  uint64_t phase;           // the file offsets its chunks start at, modulo 16 KB: the first mapping's. One object a
                            // file: a mapping at another phase is a skew area of it (vma_t), its pages the same memory
  uint64_t *chunks; size_t nchunks;
  uint8_t **clean;           // writable shared files only, the bytes last loaded or written (NULL chunk for zeros)
  void (*release)(struct sobj *o);  // a device's memory (vm/gpu.c): its chunks given back by it, not chunk_put
  int fixed;                // a device's memory (Linux's VM_DONTEXPAND | VM_PFNMAP): mremap neither grows a mapping of it nor
                            // leaves one behind (MREMAP_DONTUNMAP)
  uint64_t size;            // an anonymous object's size (shmem's i_size): a page from there on is SIGBUS (0: no end)
  uint64_t size_seen;       // a file's size, page-rounded, as last looked at: a page below it needs no new look
  struct sobj *next;
} sobj_t;
// the file offset chunk 0 starts at: the phase's 16 KB before it (0 for phase 0), so every offset of the file, those
// below the phase too, is in a chunk of the object
static inline int64_t sobj_base(const sobj_t *o) { return o->phase ? (int64_t)o->phase - (int64_t)CH : 0; }

struct mm {
  int x86;
  fex_context *fex;
  struct bt_mm *bt;  // the translator's blocks for this address space (vcpu_bt.c), NULL without it
  uint64_t watch_seq;  // protection changes pending a vCPU TLB flush
  uint64_t *jit_chunks;
  size_t njit, cap_jit;
  pthread_mutex_t lock;  // areas, page tables and the transition from translation to a pin
  uint64_t root;         // root table IPA
  int asid;
  int asid_stale;        // a recycled ASID no flush has cleared since its last mm went: the first to run flushes
  uint64_t serial;       // unique for the lifetime of any cached leaf table
  vma_t *vmas, *last_vma;  // the last hit, cleared before cutting or merging areas
  vma_t **vidx;          // vmas in order, for binary searches: each link and unlink changes both (mm.c)
  size_t nvidx, cap_vidx;
  uint64_t gap_floor, gap_top;  // no page of [gap_floor, gap_top) free, for vma_gap to start below (0: not known)
  uint64_t brk_base, brk_cur, mmap_top;
  uint64_t *tables;      // chunks holding page tables, freed with the mm
  size_t ntables, cap_tables;
  uint64_t table_next;   // next free 4 KB in the last table chunk (0: none)
  int users;
  struct exec_file { int fd; unsigned refs; } *execfile;  // a memfd or image executable retained for /proc/<pid>/exe
  int tlb_dirty;         // changes by a non-task thread or an exiting task: the next to go in flushes
  int lock_future;       // mlockall's MCL_FUTURE: its new areas locked (none after a fork or an exec)
  int lock_onfault;      // MCL_ONFAULT with MCL_FUTURE: charge them but let the program fault them in
  int membarrier;        // membarrier's registrations: PRIVATE_EXPEDITED 1, its SYNC_CORE 2 (none after an exec)
  int blobs;             // a device object has been mapped here
  uint64_t vdso;         // the vDSO's ELF header (arm64 and x86-64; 0 for i386)
  uint64_t auxv[48];     // the exec's auxiliary vector, to its AT_NULL (/proc/<pid>/auxv)
};
static inline uint64_t mm_limit(const mm_t *m) {
  return m->x86 == X86_32 ? I386_LIMIT : m->x86 ? X86_LIMIT : VA_SIZE;
}
// pte_walk uses only the low 48 bits. x86 programs also have to stay below
// the engine's own stage-1 mappings. All three limits are page aligned.
static inline int mm_range_ok(const mm_t *m, uint64_t va, uint64_t len) {
  return va < mm_limit(m) && len <= mm_limit(m) - va;
}
static inline uint64_t mm_stack_top(const mm_t *m) { return mm_limit(m) - PG; }

// ---- tasks: one guest thread on one host thread and one vCPU
typedef struct proc proc_t;
// what a pending signal carries, as Linux's siginfo has it: si_code, and at offsets 16, 20 and 24 the pid and
// uid of who sent it (a timer's id and overrun, SI_TIMER), its value (sigqueue's, a timer's) or a child's
// status (SIGCHLD's CLD_*)
struct sinfo { int32_t code, pid, uid, status; uint64_t value; };
// a real-time signal's instances after the first (pending with si[sig]), each its own, as Linux queues them
struct rtq { struct sinfo *v; int n, cap; };
// a task as ptrace's tracee (vm/ptrace.c; proc_lock, but what its own thread puts there before it stops)
struct pt {
  struct vtask *tracer;  // the task that traces it (NULL: none)
  int seized;            // by PTRACE_SEIZE
  int unsafe;            // its tracer without CAP_SYS_PTRACE: an exec takes no set-ID bits
  uint32_t opts;         // PTRACE_O_*
  int sys;               // PTRACE_SYSCALL: stopped at a system call's entry and exit
  int step;              // PTRACE_SINGLESTEP: stopped after an instruction
  int in_call;           // the last thing it left the guest for was a system call
  int trap;              // a stop asked for (PTRACE_INTERRUPT), or its process's stop or continue to tell of
  int group_seen;        // let go on though its process is stopped
  int stopped, listening;  // in a stop, waiting for the tracer; PTRACE_LISTEN's
  int code;              // the stop, not waited for yet: the signal, an event above it
  int let, data;         // let go on by the tracer, with this signal
  int at, nr;            // where it stopped, the system call's number there (-1: none)
  int has_si;
  uint64_t msg;          // PTRACE_GETEVENTMSG's
  uint8_t si[128];
  uint64_t regs[34];     // user_pt_regs, or x86-64's user_regs_struct
  int dirty;             // the tracer wrote regs or nr: t's own once it is let go on
  // (t's own thread's) the last stop's were written; arm64's: the call to make is nr's, restarted with x0; the
  // call is made anew after a seccomp filter's stop, the filters' RET_TRACE let through
  int written, set, rechecked;
  uint64_t x0;
  // the debug registers: arm64's 6 breakpoints then 4 watchpoints, or x86's 4 of either kind (type: 1 read, 2 write,
  // 4 execute); as a vCPU has them, with a number that changes as they do, and whether any is on
  struct hwbp { uint64_t addr; uint8_t len, type, on, used; } bp[10];
  uint64_t dr6, dr7;     // x86's, dr6 the bits set
  vcpu_debug_t dbg;
  uint32_t dbg_gen;
  int dbg_on;
  // (t's own thread's) dbg_gen last told to the backend; x86's: the watchpoints hit by an instruction not reported yet
  // (over: run again alone without them, 1, or let go on, 2, past the access for now with in_place); rf: the
  // breakpoint at the next instruction has been reported
  uint32_t dbg_seen;
  int hits, over, in_place, rf;
};
struct guest_namespace;
// Shared by every task cloned with CLONE_FS, even across process groups. Real tasks own one
// reference each; the process's embedded state is only used before the first task starts.
struct guest_fs {
  char cwd[4096], gcwd[4096], root[4096];
  mode_t mask;
  unsigned users;
  char hroot[4096];
  uint64_t rename_serial;
};
struct guest_nsset { struct guest_namespace *mnt, *uts, *ipc, *pid_children, *user; };
typedef struct vtask {
  int tid;
  unsigned mport;      // its host thread's Mach port, once it runs: its CPU time (vm/cputime.c)
  uint64_t guest_sent;  // pid 1's threads': as its process's guest_sent, for what is pending on the thread
  proc_t *proc;
  struct guest_nsset namespaces;
  struct guest_fs *private_fs;
  struct session_ring *session_ring;
  struct guest_namespace *ns_lookup;
  mm_t *mm;
  vcpu_t vcpu;
  fex_thread *fex;
  ctx_t ctx;           // what sys/ sees of a system call
  uint64_t clear_tid;  // CLONE_CHILD_CLEARTID / set_tid_address
  uint64_t robust;     // set_robust_list's head (0: none; not inherited, gone with an exec)
  int robust_compat;   // an i386 program's list: 32-bit pointers
  int pi_gone;         // its PI futexes handed on as it ends or execs (vm/futex.c; atomic)
  int dead;            // its process exited: stop at the next exit
  int vfork_held;      // in vfork, until the child execs or exits (or this task is killed)
  regs_t *start;       // the EL0 state a new task begins with
  int tso;             // PR_SET_MEM_MODEL: x86's memory order, for FEX
  int trap_tsc;        // PR_SET_TSC: SIGSEGV on RDTSC and RDTSCP, inherited across clone and exec
  uint32_t persona;    // personality(2): the task's, inherited on clone
  char comm[16];       // PR_SET_NAME's, a thread but its process's first (that one's is its process's name); "" none
  struct sinfo si[65]; // what each signal pending on it carries (the first, while it stays pending; proc_lock)
  struct rtq rtq[33];  // its real-time signals' (32 to 64) further instances
  int pdeath_sig;      // PR_SET_PDEATHSIG: sent to the process when the thread that made it ends (0: none; never inherited; proc_lock)
  uint32_t pdeath_gen; // the ids' generation it was set under: one changed since (setuid and its kin) has it gone
  _Atomic int has_vcpu;  // held while the task runs guest code or a call, a wait too while there are enough (park_keep)
  regs_t parked;       // the EL0 state while it is not
  int vcpu_wait;       // (__atomic) whether it waits with its vCPU, and was asked for it: VW_ (park_keep)
  int vcpu_slot;       // its vCPU's in vm/task.c's table
  uint64_t idle_since, asked_at;  // since when it waits (__atomic); when it was asked (vcpu_lock)
  struct vtask *next;  // in its process
  struct dkl_caps caps;  // its capabilities (sys/identity.c), its own as Linux's (a new one its creator's)
  struct dkl_ids ids;    // its uids and gids, its own as Linux's: sys/'s while it runs (dkl_ids_cur); the first
                         // thread's are its process's too (proc_t's ids, kept the same: ids_sync)
  uint64_t affinity;  // sched_setaffinity's CPUs (0: every one); getcpu answers one of them (vm/sched.c)
  int sched_policy, sched_prio, ioprio;  // its scheduling policy (with SCHED_RESET_ON_FORK) and priority, its I/O priority (vm/sched.c)
  int nice, uclamp_min, uclamp_max;      // its nice, and its utilization clamps (sched_setattr's), its own as Linux's
  pthread_t host;
  uint64_t blocked, pending;     // signal masks (bit n-1: signal n)
  uint64_t suspend_mask; int in_suspend;  // rt_sigsuspend: the mask to restore after the handler
  uint64_t alt_sp, alt_size;     // sigaltstack
  uint64_t orig_x0;              // for restarting an interrupted call
  int tlb_flush;                 // entries this thread changed: flushed before it goes back in (tlb_changed)
  uint64_t tlb_lo, tlb_hi;       // their range, [0, ~0) when not known
  int in_guest;                  // in vcpu_run now (membarrier: a barrier asked of it there)
  int asleep;                    // (__atomic) waiting in a call: S in /proc, else R (sleep_wait); 2: in a read or a splice
  uint64_t guest_runs;           // times vcpu_run returned (membarrier: it has been out since)
  int restartable;               // the last call returned EINTR: 1, SA_RESTART runs it again; 2, not (vm/syscall.c)
  int reruns;                    // the same call run again in a row for an EINTR no signal came with (vm/task.c)
  int last_nr, in_call;          // for the SIGINFO dump
  int rekicking;                 // a retry chain for this task is running (atomic)
  uint64_t serial;               // unique for the dockless process's life: a tid may come back

  int in_stop;                   // waiting while its process is stopped
  int fault_sig, fault_code;     // a synchronous signal being delivered: its siginfo
  uint64_t fault_addr;
  int fault_errno, fault_sysno;  // (SIGSYS's from seccomp: si_errno, si_syscall and si_arch)
  uint32_t fault_arch;
  int sc_mode;                   // seccomp (vm/seccomp.c): 0 none, 1 strict, 2 filters
  struct sc_filter *sc_filter;   // the top of its stack of filters (a reference)
  int exit_status;               // its own end's wait status, its process going on
  int superseded;                // the first thread, another's exec having taken its place and its id
  struct pt pt;
} vtask_t;
#define CALL_FDS 272  // SCM_MAX_FD (253) and a few paths
#define ST_ADD(var, v) do { if (vm_stats) __atomic_add_fetch(&(var), (v), __ATOMIC_RELAXED); } while (0)

// ---- ELF into an address space
typedef struct { unsigned char e_ident[16]; uint16_t e_type, e_machine; uint32_t e_version; uint64_t e_entry, e_phoff, e_shoff;
  uint32_t e_flags; uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx; } ehdr_t;
typedef struct { uint32_t p_type, p_flags; uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align; } phdr_t;
typedef struct { uint64_t bias, entry, phdr; int phnum; } image_t;
#define STACK_TOP 0xFFFFFFFFF000ull
#define STACK_SIZE (8ull << 20)
#define VCPU_SLOTS 60
#define VCPU_RESERVE 8  // free ones aimed at: below, tasks waiting long are asked for theirs (vm/task.c)

// ---- processes
// A guest fd names a host fd; dup and fork share the host fd (a Linux open file description) with a
// count, so one file has one host number and sys/'s per-fd state (eventfd, signalfd, directory
// streams) stays with it. Close-on-exec belongs to the guest fd.
#define FD_RESERVED (-2)  // private until EXECBUFFER publishes its sync file
// users: the processes sharing it (its fds closed when the last goes); pins: calls holding it as a record lock's
// owner (vm/reclock.c), which keep the struct alone
typedef struct files { int users, n; int *host; uint8_t *cloexec; int pins; } files_t;  // -1: free
#define MAXHOSTFD 65536
#define HREF_MAX (MAXHOSTFD + 65536)  // host fds, then the image's open files (sys/vfd.c, VFD_BASE)
#define MAXSFD 128
#define MAXINO 64
#define MAXWATCH 4096
typedef struct ino_ev { struct ino_ev *next; int wd; uint32_t mask, cookie; char name[256]; } ino_ev_t;
typedef struct {
  int used, rfd, wfd, fl, next_wd, dirty;  // fl: the guest's file status flags (O_NONBLOCK, ...); atomic
  int nw, ninos;  // watches, and those by inode
  // host paths, resolved; entries seen. Or (ino set) a name store's inode, tagged with its tree (sys/overlay.c),
  // or a tmpfs or bind mount's host inode; a bind mount's (fse) with its path too, for the Mac's own changes.
  // With a path: the tree whose stream it hears, from the event after since on; when it was added, by the clock
  // files' times are by (0: not to be compared with them) and by one never set
  struct { int wd; uint32_t mask; char path[1024]; char **known; int nknown, capknown; uint64_t ino; int fse; struct ino_tree *tree; uint64_t since, added, at; } w[MAXWATCH];
  uint32_t ph[MAXWATCH];  // each watch's path hashed (0: none), side by side: an FSEvents path looked up
  struct ino_tree *trees;
  ino_ev_t *head, *tail;
  int queued;
  dispatch_source_t timer;  // with store watches: their stores' events read
  uint64_t pos[128];        // (each store's next event to read, a tmpfs mount's from OV_TMP_T; posset: read from)
  uint8_t posset[128];
  pthread_mutex_t lock;  // made with the slot's first instance and kept, with what follows it: a callback of a closed one may still take it
  int made;
} vino_t;

struct proc {
  int pid, pgid, sid;
  struct guest_namespace *pidns;
  proc_t *parent;
  mm_t *mm;
  files_t *files;
  union {
    struct guest_fs fs;
    struct { char cwd[4096], gcwd[4096], root[4096]; mode_t mask; unsigned fs_users; };
  };
  uint64_t cg_id, cg_namespace;  // cgroup membership and namespace (proc_lock)
  int zombie, reaped;
  int execed;           // exec has run in it (setpgid on it from its parent: EACCES)
  uint64_t cpu[4];      // CPU time (ns): user and system of its ended threads; of its children waited for, theirs and their children's
  int status;           // wait status
  int exiting;
  vtask_t *vfork_parent;  // the task held by its vfork until this child execs or exits (vfork_release)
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
  int x86;
  char exe[1024];       // for /proc: the program (guest path), its arguments and environment (NUL-separated)
  char name[256];       // and its name (comm, stat, status): the file exec was given, a script's own for a script
  uint32_t dump_filter;  // /proc/<pid>/coredump_filter's bits (Linux's 9): kept across exec, a fork's from its parent
  int16_t oom_adj, oom_adj_min;  // /proc/<pid>/oom_score_adj and the least it may be set to without CAP_SYS_RESOURCE (as dump_filter)
  char *cmdline, *environ;
  size_t cmdlen, envlen;
  uint64_t start_ns;
  int stopped, stop_sig;  // job control: stopped by stop_sig until a SIGCONT
  uint64_t guest_sent;  // pid 1's: signals pending that its own processes sent, while it blocked them (vm/process.c)
  int wait_event;       // a stop (1) or a continue (2) its parent has yet to see in wait (WUNTRACED, WCONTINUED)
  vtask_t *ptracer;     // its first thread ended traced: the tracer, that waits for the process before its parent
  int subreaper;        // PR_SET_CHILD_SUBREAPER: its descendants' orphans come to it, not to init
  // its first thread ended (pthread_exit) while others run on: kept as Linux keeps it, a zombie counted among
  // its threads, its capabilities and mask as they were (proc_lock), until the process ends or an exec
  int leader_gone;
  struct dkl_caps leader_caps;
  uint64_t leader_blocked;
  uint64_t rlim[16][2];  // its resource limits (soft, hard; ~0 unlimited), kept across exec, a fork's its parent's (vm/limits.c; proc_lock)
};
static inline struct guest_fs *task_fs(vtask_t *t) { return t->private_fs ? t->private_fs : &t->proc->fs; }
struct guest_fs *guest_fs_copy(const struct guest_fs *from);
static inline struct guest_fs *guest_fs_get(struct guest_fs *fs) { if (fs) fs->users++; return fs; }
static inline void guest_fs_put(struct guest_fs *fs) { if (fs && !--fs->users) free(fs); }
static inline void task_fs_drop(vtask_t *t) {
  guest_fs_put(t->private_fs);
  t->private_fs = NULL;
}
#define STOPSIGS (SIGBIT(19) | SIGBIT(20) | SIGBIT(21) | SIGBIT(22))  // SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU
#define MAXPROC 4096
#define FD_MAX 1048576  // guest fd numbers, as Linux's default nr_open

// ---- futexes: (mm, guest VA) for private memory, frame IPA and offset for shared memory
// a futex waiter, in bucket b (a requeue moves it); g: futex_waitv's, one of a group that sleeps as one
typedef struct fwaiter { uint64_t key1, key2; uint32_t bits; int woken; pthread_cond_t cond; struct fwaiter *next; unsigned b; struct fgroup *g; } fwaiter_t;
void fwaiter_kick(fwaiter_t *w);  // (its bucket's lock held) a look again: a signal, a death
#define FBUCKETS 256
#define SIGBIT(n) (1ull << ((n) - 1))
// a vforked child's exec or exit: its parent's task let go (proc_lock held)
#define vfork_release(p) do { if ((p)->vfork_parent) { (p)->vfork_parent->vfork_held = 0; (p)->vfork_parent = NULL; pthread_cond_broadcast(&proc_cond); } } while (0)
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
typedef struct {
  int used; proc_t *p; int tid, notify, signo; uint64_t value, interval_ns, expires_ns; dispatch_source_t src;
  uint64_t overrun_acc; int overrun_last;  // expirations no signal went for since the last one; that one's count (timer_getoverrun)
  int inflight;  // its signal sent and not yet taken: expirations meanwhile are overruns, counted when it is (Linux's dequeue)
  int clock, cpu_tid;  // its Linux clock; a CPU clock's thread (0: its process's)
  uint64_t cpu_due;    // a CPU clock's: the process's or thread's CPU time it fires at (the host timer only a look)
  unsigned gen;        // its slot's use: a host timer's firing for an earlier one (in flight as it went) is ignored
} vtimer_t;
#define MAXSEGS 4096  // (Linux's SHMMNI; /proc/sys/kernel/shmmni)
#define IN_ACCESS 0x1
#define IN_MODIFY 0x2
#define IN_ATTRIB 0x4
#define IN_CLOSE_WRITE 0x8
#define IN_CLOSE_NOWRITE 0x10
#define IN_OPEN 0x20
#define IN_MOVED_FROM 0x40
#define IN_MOVED_TO 0x80
#define IN_CREATE 0x100
#define IN_DELETE 0x200
#define IN_DELETE_SELF 0x400
#define IN_MOVE_SELF 0x800
#define IN_Q_OVERFLOW 0x4000
#define IN_IGNORED 0x8000
#define IN_ISDIR 0x40000000
#define IN_ONLYDIR 0x01000000
#define IN_DONT_FOLLOW 0x02000000
#define IN_MASK_ADD 0x20000000
#define IN_ONESHOT 0x80000000
#define IN_EXCL_UNLINK 0x04000000

// ---- /proc for the VM's processes (sys/procfs.c keeps the rest: meminfo, cpuinfo, sys/...)
extern int (*dkl_proc_hook)(const char *guest, char *out, int follow, const char *dir);

extern int (*dkl_fd_hook)(int fd);
extern void (*dkl_tee_hook)(void);
extern int (*dkl_anon_hook)(int fd);
int vm_anon_fd(int h);  // (vm/process.c)
void vm_teed(void);  // (vm/syscall.c)
extern int (*dkl_adopt_hook)(const int *h, int n, int *g);
extern void (*dkl_rights_hook)(int via, const char *to, const int *h, int n, int sent);

// shared between this module's files
extern uint8_t *ram;
extern uint64_t *chunk_refs;
extern int nfile_sobjs;
extern __thread vtask_t *self;
// a valid entry of m changed or taken away: the TLBs flushed before the thread that did it goes back in. Its
// own flag, not the mm's: a flag another thread took down while entries were still being changed, or before its
// flush had run, let this one back in with the old ones (FEX's watch on its code relies on a write to a page made
// read-only faulting). The flush is every vCPU's.
static inline void tlb_changed(mm_t *m) {
  if (self) { self->tlb_flush = 1; self->tlb_lo = 0; self->tlb_hi = ~0ull; }
  else __atomic_store_n(&m->tlb_dirty, 1, __ATOMIC_RELEASE);
}
// the same for the entries of [va, va + len) alone (a translator can drop just those)
static inline void tlb_changed_at(mm_t *m, uint64_t va, uint64_t len) {
  if (!self) { __atomic_store_n(&m->tlb_dirty, 1, __ATOMIC_RELEASE); return; }
  if (!self->tlb_flush) { self->tlb_lo = va; self->tlb_hi = va + len; }
  else { if (va < self->tlb_lo) self->tlb_lo = va; if (va + len > self->tlb_hi) self->tlb_hi = va + len; }
  self->tlb_flush = 1;
}
extern int vm_log;
extern int hrefs[HREF_MAX];
extern uint64_t hwino[HREF_MAX];
extern uint64_t hnino[HREF_MAX];
extern uint8_t hndir[HREF_MAX];
extern uint8_t hkind[HREF_MAX];
extern uint32_t hopath[HREF_MAX];
extern uint8_t htmp[HREF_MAX];
extern uint8_t hmade[HREF_MAX];
extern uint8_t hsig[HREF_MAX];
void htmp_event(int h, uint32_t mask);
void htmp_opened(int h, int how);
void href_refused(int h);
int htmp_open(const struct stat *st, const char *path);
int64_t dn_notify(proc_t *p, int fd, int h, uint32_t mask);  // F_NOTIFY (vm/inotify.c)
void dn_close(const files_t *f, int h);
void dn_flush(void);
void ino_drain(void);
int file_shared_writable(int h);  // (vm/mm.c)
void fasync_set(int h, int fd, int on);  // (vm/fasync.c)
void fasync_rearm(int h);
int fasync_is(int h);
void fasync_close(int h);
int64_t fown_set(int h, int type, int pid);
void fown_get(int h, int *type, int *pid);
extern uint8_t hfull[HREF_MAX];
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
uint64_t chunk_try_alloc(void);  // 0 if exhausted
uint64_t chunk_alloc(void);
void chunk_put(uint64_t pa);
extern int tlb_quarantine;       // vCPUs exist: freed chunks wait for a completed flush (memory.c)
uint64_t tlb_flush_issue(void);  // a flush about to be requested: its generation
void tlb_flush_done(uint64_t gen);  // that flush completed on every vCPU
uint64_t tlb_flush_current(void);  // the latest flush issued
uint64_t tlb_flush_completed(void);  // the latest flush completed on every vCPU
uint64_t tlb_flush_needed(void);  // freed chunks wait: a vCPU about to run flushes while none issued reaches this
void tlb_flush_lost(void);  // a vCPU went with its flush unfinished
uint64_t tlb_flush_required(void);  // chunks freed early: every vCPU about to run flushes while completed is below this
extern int vcpus_in_guest;  // (__atomic) tasks inside vcpu_run now (task.c)
// the translator's blocks for code in [start, end) dropped (vcpu_bt.c); no-ops without it
void bt_mm_invalidate(mm_t *m, uint64_t start, uint64_t end);
void bt_mm_destroy(mm_t *m);
void bt_stats(void);  // DOCKLESS_STATS: its exits
int align_emulate(vtask_t *t, uint64_t pc, uint64_t *addr, int *code);
int insn_at(mm_t *m, uint64_t pc, uint32_t *insn);  // an executable instruction through the page tables: 0 or -EFAULT  // an alignment fault in FEX's code performed (align.c): 0, -ENOSYS, -EFAULT
sobj_t *sobj_file(int fd, uint64_t phase);  // the file's object (made with this phase if it has none yet)
int64_t sobj_phase(int fd);  // the phase of the file's object, or -1 for none
sobj_t *sobj_try_anon(void);
sobj_t *sobj_anon(void);
void sobj_get(sobj_t *o);
int sobj_tryget(sobj_t *o);
void sobj_put(sobj_t *o);
uint64_t sobj_chunk(sobj_t *o, size_t i);
void sobj_overlay(uint64_t dev, uint64_t ino, uint64_t fileoff, uint8_t *dst, size_t len);
void sobj_written(int hfd, uint64_t fileoff, uint64_t len, const uint8_t *src);
void sobj_sync(int hfd, uint64_t off, uint64_t len, int reload);
void sobj_truncate_st(const struct stat *stp, uint64_t size);
void sobj_truncate(int hfd, uint64_t size);
void vma_hold(vma_t *v);
void vma_release(vma_t *v);
uint64_t table_alloc(mm_t *m);
uint64_t *pte_walk(mm_t *m, uint64_t root, uint64_t va, int alloc);
uint64_t pte_skip(mm_t *m, uint64_t va);
uint64_t pte_bits(int prot, int cow);
// Share src's pages at the fixed address dst in this task for len bytes. Returns 0 or the Mach error code.
int host_remap(void *dst, const void *src, uint64_t len);
mm_t *mm_new(void);
vma_t *vma_find(mm_t *m, uint64_t va);
// the first area ending after va (NULL: none), to walk a range from with next
vma_t *vma_from(mm_t *m, uint64_t va);
// whether some area has a page in [start, end)
int vma_overlaps(mm_t *m, uint64_t start, uint64_t end);
uint64_t chunk_of(mm_t *m, uint64_t va16, uint64_t **ptes);
void unmap_range(mm_t *m, uint64_t start, uint64_t end);
void writeback(mm_t *m, uint64_t start, uint64_t end);
void vma_cut(mm_t *m, uint64_t start, uint64_t end);
int vma_add(mm_t *m, uint64_t start, uint64_t end, int prot, int flags, int fd, uint64_t off, uint64_t filesz);
// the same for a shared object's area (o at obj_off, skew as vma_t's): the object set before any page of it is given one
void vma_add_obj(mm_t *m, uint64_t start, uint64_t end, int prot, sobj_t *o, uint64_t obj_off, int skew);
uint64_t vma_gap(mm_t *m, uint64_t len);
uint64_t vma_gap_low(mm_t *m, uint64_t len, uint64_t lo, uint64_t hi);
int vdso_now(int64_t id, uint64_t *ns);
int64_t vdso_map(mm_t *m);
void vdso_page(int special, uint64_t rel, void *page);
uint64_t vdso_sigreturn(mm_t *m, int siginfo);
uint64_t vdso_vsyscall(mm_t *m);
int fault_in(mm_t *m, uint64_t va, int write);
int fault_in_locked(mm_t *m, uint64_t va, int write);  // 0, -EFAULT, or FAULT_SIGBUS
#define FAULT_SIGBUS (-EIO)  // a shared page past its file's end or its object's size (Linux's VM_FAULT_SIGBUS)
mm_t *mm_fork(mm_t *p);
void mm_put(mm_t *m);
int call_dup_locked(int h);
void call_fds_close(void);
int setup_process(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out);
// the same for a process with identities ids, which a setuid or setgid program changes (on success only)
int setup_exec(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out, struct dkl_ids *ids, char *ran, size_t rn);
int pdeath_live_locked(vtask_t *u);  // u's PR_SET_PDEATHSIG, none once its process's ids changed since (proc_lock held)
int exec_took_setid(void);  // the last setup_exec on this thread took its program's set-ID bits (or its file capabilities raised it)
const struct dkl_fcaps *exec_file_caps(void);  // the file capabilities the last setup_exec on this thread found
void exec_first(int fd, int dir, int cloexec, int nofollow);  // the next setup_exec on this thread, as execveat asks: the file host fd fd has open, or a name below host fd dir (path /dev/fd/N/name); the guest fd close-on-exec; AT_SYMLINK_NOFOLLOW
void park(vtask_t *t);
void park_keep(vtask_t *t);
void x86_start(vtask_t *t, regs_t *r, vtask_t *parent, uint64_t flags, uint64_t sp, uint64_t tls);
void x86_stop(vtask_t *t);
enum { VW_NOT, VW_IDLE, VW_ASKED };
static inline int vcpu_wanted(vtask_t *t) { return t && __atomic_load_n(&t->vcpu_wait, __ATOMIC_ACQUIRE) == VW_ASKED; }
int vcpu_yield(vtask_t *t);
void unpark(vtask_t *t);
int64_t vm_mmap(mm_t *m, uint64_t addr, uint64_t len, int prot, int lflags, int fd, uint64_t off);
// the ALSA card (vm/snd.c)
int snd_mmap_obj(int h, uint64_t len, uint64_t *off, sobj_t **obj);
int snd_ioctl(vtask_t *t, int g, uint64_t req, uint64_t arg, int64_t *r);
// the GPU's render node (vm/gpu.c)
int gpu_mmap_obj(int h, uint64_t addr, uint64_t len, uint64_t *off, sobj_t **obj);  // 0 and no object for ordinary files
int gpu_ioctl(vtask_t *t, int g, uint64_t req, uint64_t arg, int64_t *r);  // the node's ioctls, a sync file's (1: answered)
void gpu_wake(void);  // signals and task exit
void gpu_node_adopt(int h);
void gpu_dma_adopt(int h);  // identify a received pipe before publishing the descriptor
void gpu_drain(void);  // no engine locks held
void gpu_closed(int h);  // a host fd's last reference gone
int64_t vm_mremap(mm_t *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr);
// the same with lim the bytes the caller may lock (lock_limit's: a locked mapping grows within it, else EAGAIN)
int64_t vm_mremap_lim(mm_t *m, uint64_t old, uint64_t olen, uint64_t nlen, int flags, uint64_t naddr, uint64_t lim);
// the end of an munmap of [.., end): past an area's pad when end is where the program's part of it ends
uint64_t vma_pad_end(mm_t *m, uint64_t end);
int64_t vm_mprotect(mm_t *m, uint64_t addr, uint64_t len, int prot);
int64_t vm_remap_file_pages(mm_t *m, uint64_t start, uint64_t size, uint64_t prot, uint64_t pgoff);
int shm_obj_removed(sobj_t *o);  // (proc_lock held) a SysV segment removed (vm/shm.c)
int64_t vm_brk(mm_t *m, uint64_t want);
int64_t vm_brk_prot(mm_t *m, uint64_t want, int prot);
int64_t vm_mincore(mm_t *m, uint64_t start, uint64_t len, uint64_t vec);
int64_t vm_madvise(mm_t *m, uint64_t addr, uint64_t len, int advice);
int64_t mm_msync(mm_t *m, uint64_t addr, uint64_t len, int flags);  // (m->lock held)
int vsfd_of(int h);
int vino_of(int h);
void proc_set_args(proc_t *p, const char *exe, char **av, char **ev);
void exe_canon(const char *cwd, const char *gcwd, char *ran, size_t n);  // /proc/<pid>/exe's path, as d_path (no proc_lock held)
void exe_path(const char *cwd, const char *gcwd, const char *exe, char *out, size_t n);  // a path made absolute from the working directory, . and doubled slashes gone
// writes to coredump_filter and oom_score_adj (vm/procfs.c; proc_lock held): a host fd opened on one noted, closed, written
extern int proc_dump_fds, proc_dump_fd[HREF_MAX];
int proc_noted_open(int h);  // its process's pid, 0 when h is not one
int proc_dump_looked(int clear);  // this thread's lookups went through one (since cleared)
int proc_dump_reopen(int h);  // /dev/fd/N of one: its file opened anew for the call; -2 for another
void proc_closed_fd(int h);
void proc_dump_mode(int h, int mode);  // the O_ACCMODE the guest opened it with
const char *proc_root_rel(const char *path);  // a host path under /proc's directory: the rest of it, or NULL
int proc_under_root(int h);  // h is a directory of /proc's
int proc_dump_read(int h, uint64_t off, char *buf, size_t n, int64_t *r);
int proc_dump_write(int h, const char *buf, size_t n, int64_t *r);
int proc_dump_user_map(int h);
// SO_PEERCRED (vm/peercred.c): a unix socket end's process and its peer's, noted as they are made so
void peercred_made(int h, proc_t *p, int pair);
void peercred_bound(int h, proc_t *p, const void *addr, uint64_t len);
void peercred_listening(int h, proc_t *p);
void peercred_listened(int h, int ok);
void peercred_connecting(int h, proc_t *p, const void *addr, uint64_t len);
void peercred_connected(int h, proc_t *p, const void *addr, uint64_t len);
void peercred_accepted(int listener, int h);
int peercred_get(int h, int32_t out[3]);
uint32_t peercred_name(int h, uint8_t out[111]);
void peercred_rights(int via, const char *to, const int *h, int n, int sent);  // sockets sent in SCM_RIGHTS on via, on their way until received
void proc_set_args_cwd(proc_t *p, const char *cwd, const char *gcwd, const char *exe, const char *given, char **av, char **ev);  // (exe relative: from gcwd, else cwd)
int alloc_pid(void);
proc_t *proc_by_pid(int pid);
int proc_add(proc_t *p);
proc_t *proc_new_external(void);  // container init or an exec, before registration
int proc_register_locked(proc_t *p, int fds[3]);  // consumes all three descriptors, including on failure
void proc_discard_locked(proc_t *p);  // failed setup or launch, no running tasks
void proc_reap_locked(proc_t *c);  // a zombie with no thread left, waited for: gone
int proc_launch(proc_t *p, const char *path, char **argv, char **envp);  // vm/task.c: a new process from outside, in procs with its pid, fds, cwd and ids: path loaded, its first thread started (0, or setup_exec's error)
// docker exec (vm/exec.c, internal.h's too): processes the container's engine makes for its clients (`dockless run --exec`)
void vm_exec_serve(void);  // once the first process runs: execs taken
int vm_tty_attach(int h, int sid);       // vm/tty.c: an exec's terminal (host fd h) for its new session: its slot, -1 none
void vm_tty_detach(int at);              // the exec over: the slot let go once its session has no process
void vm_tty_session_ended(int sid);  // (proc_lock held) a process of session sid ended: its exec terminal let go if it was the last
int init_shields_tty_locked(proc_t *q, int sig);  // vm/process.c: pid 1 drops sig from its terminal (proc_lock held)
void vm_tty_signal(int at, int sig, int hangup);  // what the exec's client hands on: sig for the foreground group, or a hangup
void href_get(int h);
void href_put(int h);
int fd_host(proc_t *p, int g);
int fd_install(proc_t *p, int h, int min, int cloexec);
int fd_install_at(proc_t *p, int h, int g, int cloexec);
void fd_drop(proc_t *p, int g);
int fd_adopt(proc_t *p, int h, int min);
files_t *files_dup(files_t *o);
void files_exec(proc_t *p);
void files_put(files_t *f);
void futex_init(void);
int64_t futex_wake(mm_t *m, uint64_t va, int n, int shared, uint32_t bits);
int64_t do_futex(vtask_t *t, uint64_t *a);
int64_t do_futex_waitv(vtask_t *t, uint64_t va, unsigned nr, unsigned flags, uint64_t tsva, int clock);
void futex_exit(vtask_t *t);  // a thread ending or execing: its robust list, the PI futexes it owns
int cond_wait_until(pthread_cond_t *c, pthread_mutex_t *mu, const struct timespec *dl);
// a wait of the calling task's on c (until dl, a realtime deadline, if dl): /proc shows it S while it waits
static inline int sleep_wait(pthread_cond_t *c, pthread_mutex_t *mu, const struct timespec *dl) {
  if (self) __atomic_store_n(&self->asleep, 1, __ATOMIC_RELAXED);
  int r = dl ? cond_wait_until(c, mu, dl) : pthread_cond_wait(c, mu);
  if (self) __atomic_store_n(&self->asleep, 0, __ATOMIC_RELAXED);
  return r;
}
void futex_pi_kick(void);     // PI futex waiters look again (a signal, a process ending)
int64_t robust_set(vtask_t *t, uint64_t head, uint64_t len);
int64_t robust_get(vtask_t *t, int tid, uint64_t head_out, uint64_t len_out);
uint64_t deliverable(vtask_t *t);
void wake_waiters(void);
// native AIO (vm/aio.c): arm64's io_* numbers; an mm's contexts gone with it; their waiters woken (a signal)
int64_t do_aio(vtask_t *t, int nr, const uint64_t *a);
void aio_mm_gone(mm_t *m);
// pidfds (vm/pidfd.c; proc_lock held for the _locked ones and pidfd_of, pidfd_fl)
int64_t do_pidfd_open(vtask_t *t, int pid, unsigned flags);
int64_t do_pidfd_getfd(vtask_t *t, int fd, int targetfd, unsigned flags);
int64_t pidfd_info(vtask_t *t, int fd, unsigned size, uint64_t addr);
uint64_t x86_oflags(uint64_t f);  // an x86 program's open flags as arm64's (vm/x86.c)
// process_vm_readv (write 0), process_vm_writev (vm/processvm.c)
int64_t do_process_vm(vtask_t *t, int write, int pid, uint64_t lva, uint64_t ln, uint64_t rva, uint64_t rn, uint64_t flags);
int64_t do_pidfd_send_signal(vtask_t *t, int fd, int sig, uint64_t infova, unsigned flags);
int64_t pidfd_wait_pid(vtask_t *t, int fd, int *nonblock);
int pidfd_of(int h);
int *pidfd_fl(int h);
void pidfd_exited_locked(proc_t *p);
void pidfd_thread_done_locked(vtask_t *t);
void pidfd_reaped_locked(proc_t *p);
void pidfd_closed_locked(int h);
void aio_wake(void);
unsigned aio_events_in_use(void);
// a call on one of the calling task's descriptors (guest fd), as vm_syscall passes it to sys/: read, write,
// pread64, pwrite64, fcntl, fsync, fdatasync, with the buffer the program's
int64_t vm_fdcall(vtask_t *t, int nr, int fd, uint64_t a1, uint64_t a2, uint64_t a3);
int64_t vm_munmap(mm_t *m, uint64_t addr, uint64_t len);
// record locks and flock (vm/reclock.c)
int64_t reclock_fcntl(vtask_t *t, int g, int cmd, uint64_t va);
int64_t reclock_flock(vtask_t *t, int g, int op);
void reclock_closed(files_t *files, int h);  // (proc_lock held, as the three below but reclock_wake)
void reclock_files_gone(files_t *files);
void reclock_released(int h);
void reclock_wake(void);
void kick(vtask_t *t);
int dropped(proc_t *p, int sig);
uint64_t sig_unignored(proc_t *p, uint64_t d);  // d without the signals p ignores now
void drop_ignored_locked(vtask_t *t);
void signal_task_locked(vtask_t *t, int sig);
void signal_proc_locked(proc_t *p, int sig);
void signal_task_from(vtask_t *t, int sig, const struct sinfo *si);  // (si: what it carries; NULL none, SI_USER from outside)
void signal_proc_from(proc_t *p, int sig, const struct sinfo *si);
void retarget_locked(vtask_t *t, uint64_t lost);
void set_blocked_locked(vtask_t *t, uint64_t mask);
struct sinfo sig_take_locked(vtask_t *t, int sig);  // a pending signal taken (the thread's, else its process's): what it carries
void sig_siginfo(uint8_t *out, int sig, const struct sinfo *s);   // as a siginfo_t (128 bytes, zeroed first)
void sig_ssi(uint8_t *out, int sig, const struct sinfo *s);       // as a signalfd_siginfo (128 bytes)
void kick_noop(int sig);
void host_signals(int tty);
void host_control(void);
void control_signal(int sig);
int deliver(vtask_t *t);
int stop_wait(vtask_t *t);
int vm_tty_ioctl(vtask_t *t, int h, unsigned long req, uint64_t arg, int64_t *r);
int vm_tty_io_locked(vtask_t *t, int h, int writing);
int vm_tty_stat_locked(int sid, int *fg);
int vm_ptrace_may(vtask_t *t, proc_t *q);  // vm/processvm.c: whether t has ptrace's access to q (proc_lock held)
// /proc/<pid>/mem and pagemap (vm/procmem.c)
int proc_mem_name(const char *name);
int vm_mem_noted(vtask_t *t, int h, int mode);
void vm_mem_closed(int h);
int vm_mem_io(vtask_t *t, int nr, const uint64_t *a, int64_t *r);
int vm_cgroup_fd(vtask_t *t, int fd);
int vm_mem_source(vtask_t *t, int fd);  // fd is one: its host file is empty, so no call moves bytes from that
char *cgroup_text(enum cgroup_live file, uint64_t id, size_t *len);  // vm/cgroup.c, proc_lock held
int cgroup_file_id(int fd, const char *path, uint64_t *id);
int cgroup_write(vtask_t *t, enum cgroup_live file, uint64_t id, char *text, size_t len);
int cgroup_fork_locked(proc_t *p);
void cgroup_proc_print_locked(FILE *f, proc_t *p);
int cg_namespace_copy_locked(proc_t *from, proc_t *to, uint64_t flags);
int cg_namespace_unshare_locked(vtask_t *t);
uint64_t cg_namespace_id(proc_t *p);
int cg_namespace_set_locked(vtask_t *t, uint64_t id);
int cg_namespace_get_locked(uint64_t id);
void cg_namespace_put_locked(uint64_t id);
// vm/cpu_quota.c: a guest thread goes in by OPEN, waits at SHUT, and wakes the governor at QUIET (or in spite of SHUT)
enum { GATE_OPEN, GATE_SHUT, GATE_QUIET };
extern int cpu_gate_state, cpu_gate_vcpus;
void cpu_gate_wait(vtask_t *t, int signals);  // until it opens, the task is to end or, with signals, has one to take
void cpu_gate_entered(void);      // one is in guest code, while not OPEN
void cpu_gate_more(void);         // more vCPUs than cpu_gate_vcpus
void cpu_gate_look(void);         // those waiting look at what has come for them
void cpu_quota_changed(void);     // the page's quota is new, or the engine is (the governor made with the first one)
int vcpus_held(void);             // how many vCPUs tasks have (task.c)
extern dkl_resources *engine_resources;  // --resources, NULL for an engine without a monitor
uint64_t ram_used(void);  // bytes of guest memory in use
int64_t vm_maps_query(vtask_t *t, int fd, uint64_t addr);
int64_t proc_maps_query(mm_t *m, mm_t *of, uint64_t addr);
unsigned elf_build_id(int fd, int x86, uint8_t id[20]);
int mm_force(mm_t *m, uint64_t va, void *buf, size_t n, int write);  // vm/mm.c
void mm_pagemap(mm_t *m, uint64_t va, uint64_t n, uint64_t *out);
// the guest's ptys (vm/tty.c; proc_lock held but for vm_pty_moved)
int vm_pty_noted(vtask_t *t, int h, int flags);
int vm_pty_take(int h);
void vm_pty_closed(int end);
void vm_pty_leader_ended(int sid);
int64_t vm_pty_moved(int h, int wrote, const struct iovec *v, int n, size_t size, int64_t r);
int pgrp_orphaned(int pgid);
void do_sigreturn(vtask_t *t);
// ptrace (vm/ptrace.c). The tracee's own thread, proc_lock not held: a system call's entry or exit; an event (1:
// it was asked for); an exec done; a signal about to be taken (the one to take instead, 0 none); its process's
// stop or a trap waited out (0: none)
enum { PT_FORK = 1, PT_VFORK, PT_CLONE, PT_EXEC, PT_VFORK_DONE, PT_EXIT, PT_SECCOMP };
int pt_syscall(vtask_t *t, int exit);  // 1: an entry whose call its tracer has not made
void pt_step(vtask_t *t, int code, uint64_t at);
void pt_handler(vtask_t *t);
void pt_debug(vtask_t *t);  // its debug registers in place, before it enters the guest
int pt_break(vtask_t *t, uint64_t rip);                               // x86: 5 for a breakpoint of its own there
int pt_watched(vtask_t *t, uint64_t va, int size, int write);         // x86: 1 for an access that touches a watched byte
void pt_watch_exit(vtask_t *t, uint64_t pc, uint64_t esr, uint64_t far);  // x86: a watchpoint's exception
int pt_ran(vtask_t *t, int ran, uint64_t rip);                        // x86: at a boundary: 5 for hits to report
int pt_event(vtask_t *t, int event, uint64_t msg);
void pt_exec(vtask_t *t, int old_tid);
int pt_signal(vtask_t *t, int sig, uint8_t info[128]);
int pt_stop_wait(vtask_t *t);
int pt_killed(vtask_t *t);
int64_t do_ptrace(vtask_t *t, uint64_t req, int pid, uint64_t addr, uint64_t data);
int pt_may_attach(const vtask_t *t, const proc_t *q, const struct dkl_ids *ids, const struct dkl_caps *caps);
void pt_regs32(const uint64_t r[FEX_USER_REGS], uint32_t w[17]);
void pt_job_locked(proc_t *p, int continued);
int pt_first_traced_locked(const proc_t *p);
int pt_by_parent_locked(const proc_t *p);
int pt_clone_locked(vtask_t *t, vtask_t *nt, uint64_t flags);
int pt_wait_locked(vtask_t *t, int kind, int id, int options, int exits, int *any, int *status, uint64_t cpu[2]);
void pt_task_done_locked(vtask_t *t);
int pt_held_locked(const proc_t *p);       // p's end not its parent's to see yet
int pt_told_first_locked(proc_t *p);       // p ended: 1 if its tracer is told of it before its parent
int pt_tid_kept_locked(int tid);           // an ended thread's, its tracer has yet to wait for
void pt_reaped_locked(const proc_t *p);
void parent_told(proc_t *p);               // (vm/task.c) p's parent sent its exit signal
uint64_t mono_ns(void);
int vtimer_new(proc_t *p, int notify, int signo, int tid, uint64_t value);
void vtimer_free(int i);
void vtimer_set(int i, uint64_t value_ns, uint64_t interval_ns, uint64_t *old_iv, uint64_t *old_left);
uint64_t vtimer_clock_now(vtimer_t *v);  // (proc_lock held) its clock's time: a CPU clock's as the timer counts it
int64_t do_setitimer(proc_t *p, int which, const int64_t *nv, int64_t *ov);
int64_t do_shmget(int key, uint64_t size, int flags);
int64_t do_shmat(vtask_t *t, int id, uint64_t addr, int flags);
int64_t do_shmdt(vtask_t *t, uint64_t addr);
int64_t do_shmctl(int id, int cmd, uint64_t buf);
// a SysV object's owner and mode (vm/ipc.c's, vm/shm.c's): Linux's kern_ipc_perm; seq its id's upper part
struct iperm { int key; uint32_t uid, gid, cuid, cgid, mode; uint16_t seq; };
int ipc_cap(int c);                                  // the calling task's capability c
uint32_t ipc_euid(void);
uint32_t ipc_egid(void);
int ipc_perms(const struct iperm *p, int flag);      // Linux's ipcperms: 0 or -EACCES
int ipc_owner(const struct iperm *p);                // IPC_SET and IPC_RMID's check: 0 or -EPERM
void ipc_perm_new(struct iperm *p, int key, int flg, uint16_t seq);
struct ipc_cycle { int last; uint16_t seq; };
int ipc_cycle_slot(struct ipc_cycle *c, int n, int (*busy)(int));  // (the lock of its table held)
void ipc_perm_out(uint8_t *d, const struct iperm *p);  // struct ipc64_perm, 48 bytes
int64_t do_msgget(int key, int flg);  // SysV message queues and semaphores (vm/ipc.c)
int64_t do_msgsnd(int id, uint64_t va, uint64_t sz, int flg);
int64_t do_msgrcv(int id, uint64_t va, uint64_t sz, int64_t type, int flg);
int64_t do_msgctl(int id, int cmd, uint64_t buf);
int64_t do_semget(int key, int nsems, int flg);
int64_t do_semtimedop(int id, uint64_t va, uint64_t nsops, uint64_t tsva, int timed);
int64_t do_semctl(int id, int semnum, int cmd, uint64_t arg);
void ipc_wake(void);          // their waiters look again (a signal, a process ending)
void ipc_exit(proc_t *p);     // a process ending: its SEM_UNDO adjustments applied
int64_t do_mq_open(proc_t *p, uint64_t nameva, int oflag, uint32_t mode, uint64_t attrva);  // POSIX message queues
int64_t do_mq_unlink(uint64_t nameva);
int64_t do_mq_timedsend(int h, uint64_t va, uint64_t len, uint64_t prio, uint64_t tsva);  // (h: a host fd, pinned)
int64_t do_mq_timedreceive(int h, uint64_t va, uint64_t len, uint64_t priova, uint64_t tsva);
int64_t do_mq_notify(proc_t *p, int h, uint64_t sevva);
int64_t do_mq_getsetattr(int h, uint64_t newva, uint64_t oldva);
void mq_closed(int h);        // the last reference to host fd h gone (proc_lock held)
int mq_is(int h);
void ipc_proc_print(FILE *f, int sem);  // /proc/sysvipc's msg (0) and sem (1)
void shm_proc_print(FILE *f);           // and its shm (vm/shm.c)
void ino_close(vino_t *v);  // the instance's last descriptor closed (proc_lock held)
int64_t ino_init(proc_t *p, int flags);
int64_t ino_add(proc_t *p, int fd, const char *guest, uint32_t mask);
int64_t ino_rm(proc_t *p, int fd, int wd);
int64_t ino_read(vtask_t *t, int n, uint64_t buf, uint64_t size);
vtask_t *task_new(proc_t *p, mm_t *m, regs_t *start, struct guest_fs *fs);
int task_start(vtask_t *t);
void proc_exit_locked(proc_t *p, int status);
int64_t do_clone(vtask_t *t, uint64_t flags, uint64_t newsp, uint64_t ptid, uint64_t tls, uint64_t ctid);
int64_t do_execve(vtask_t *t, uint64_t gpath, uint64_t gargv, uint64_t genv);
int exe_writers(int fd);
unsigned cpu_thread_self(void);
void cpu_thread_add(unsigned port, uint64_t *u, uint64_t *s);
void proc_cpu_locked(proc_t *p, uint64_t out[4]);
void proc_cpu_both_locked(proc_t *p, uint64_t out[2]);  // its user, system, children's user and system time (ns)  // a descriptor here has the file fd has open for writing
int64_t do_execve_path(vtask_t *t, const char *path, uint64_t gargv, uint64_t genv);
void rusage_words(int64_t o[18], uint64_t user, uint64_t sys, int children);  // struct rusage, its times given (ns)
int64_t do_wait4(vtask_t *t, int pid, uint64_t gstatus, int options, uint64_t gru);
int64_t do_waitid(vtask_t *t, int idtype, int id, uint64_t infop, int options, uint64_t gru);
int64_t do_kill(vtask_t *t, int pid, int sig);
int64_t do_kill_pgrp_of(vtask_t *t, int pid, int sig);
int64_t do_tkill(vtask_t *by, int tgid, int tid, int sig);
int64_t do_sigqueue(vtask_t *by, int tgid, int tid, int sig, const uint8_t info[128]);
// One guest byte through the PTE, with m->lock held, valid only to this page's end. NULL on fault.
uint64_t guest_pa_locked(mm_t *m, uint64_t va, int write);
void *guest_ptr_locked(mm_t *m, uint64_t va, int write);
int user_rw(mm_t *m, uint64_t va, uint64_t len, int write);
// seccomp (vm/seccomp.c): a call's judgement at its entry (0: made; 1: not, *ret its result; 2: the thread is
// done; 3: the whole process; 4: made anew, its tracer having changed it; 5: not, the registers its tracer's), by its architecture's AUDIT_ARCH_* and its number there
#define AUDIT_ARCH_AARCH64 0xC00000B7u
#define AUDIT_ARCH_X86_64 0xC000003Eu
#define AUDIT_ARCH_I386 0x40000003u
int seccomp_entry(vtask_t *t, uint32_t arch, int nr, const uint64_t args[6], uint64_t ip, int64_t *ret);
int64_t do_seccomp(vtask_t *t, unsigned op, unsigned flags, uint64_t uargs);
int64_t seccomp_prctl(vtask_t *t, int option, uint64_t a1, uint64_t a2);
void seccomp_fork(vtask_t *from, vtask_t *to);
void seccomp_start(vtask_t *t);  // the --seccomp filter (seccomp_load's) on the first process
void seccomp_drop(vtask_t *t);
int seccomp_status(vtask_t *t, int *filters);
void fd_tables_init(void);
int vm_syscall(vtask_t *t);
#define DKL_X86 0x10000  // x8 = DKL_X86 + an x86-64 system call's number: internal to vm/x86.c
enum { X86_SAME_FD = 1, X86_STAT1, X86_STAT2, X86_UNAME, X86_GETFL };  // x86_post's
int x86_call(uint64_t *a, int *post);
int i386_call(vtask_t *t, uint64_t n, uint64_t *a);
int64_t i386_post(mm_t *m, uint64_t n, const uint64_t *orig, int64_t r);
// ABI conversion buffers are local to the host thread, outside all guest address spaces.
#define I386_ARGS (1ull << 60)
void *i386_buffer(uint64_t va, size_t n);
int64_t x86_post(int post, vtask_t *task, const uint64_t *orig, int64_t r);
int vm_proc(const char *guest, char *out, int follow, const char *dir);
int vm_ns_ioctl(mm_t *m, int h, uint32_t req, uint64_t arg, int64_t *res, int *is_fd);
int guest_clone_flags(vtask_t *t, uint64_t flags);
int guest_namespaces_prepare_locked(vtask_t *t, uint64_t flags, struct guest_nsset *out);
void guest_namespaces_drop_locked(struct guest_nsset *set);
void guest_userns_restrict(vtask_t *t);
int guest_user_map_text_locked(vtask_t *t, int kind, char *out, size_t size);
int guest_user_map_write_locked(vtask_t *t, int kind, const char *text, size_t size);
enum { USER_UID_MAP, USER_GID_MAP, USER_SETGROUPS };
int guest_namespace_file_locked(const char *dir, vtask_t *t, proc_t *p, const char *kind, uint32_t type, char *file, ino_t *ino, int hold, int for_children);
void guest_ns_lookup_done_locked(vtask_t *t);
void guest_ns_fd_open_locked(int h);
void guest_ns_fd_close_locked(int h);
void guest_cgroup_namespace_gone_locked(uint64_t id);
uint64_t guest_pid_namespace(const proc_t *p);
int guest_pid_local_locked(const proc_t *viewer, int global);
int guest_pid_global_locked(const proc_t *viewer, int local);
int guest_pid_local(const proc_t *viewer, int global);
int guest_pid_local_current(int global);
int guest_pid_global(const proc_t *viewer, int local);
int guest_pid_visible(const proc_t *viewer, const proc_t *target);
int guest_pid_is_init(const proc_t *p);
int guest_pid_assign_locked(proc_t *p, const struct guest_nsset *set, int tid, int new_process);
void guest_pid_proc_drop_locked(proc_t *p);
void guest_pid_cancel_locked(proc_t *p, int tid);
int guest_pid_init_ready_locked(proc_t *p);
proc_t *guest_pid_reaper_locked(proc_t *p);
void guest_pid_exit_locked(proc_t *p);
int guest_pid_at_path_locked(const char *path, int local);
int guest_pid_at_path(const char *path, int local);
uint64_t guest_pid_view_at_path(const char *path);
int guest_pid_view_local_locked(uint64_t view, int global);
int guest_pid_view_global_locked(uint64_t view, int local);
int guest_pid_view_visible_locked(uint64_t view, const proc_t *target);
void guest_pid_sweep_locked(void);
int guest_pid_sweep_needed(void);
void session_inherit_locked(vtask_t *t, vtask_t *parent);
void session_leave_locked(vtask_t *t);
int64_t do_keyctl(vtask_t *t, const uint64_t *a);
int64_t do_unshare(vtask_t *t, uint64_t flags);
int64_t do_setns(vtask_t *t, int fd, uint64_t type);
int64_t do_set_uts(vtask_t *t, uint64_t address, uint64_t len, int domain);
void ipc_namespace_drop_locked(uint64_t id);
void shm_namespace_drop_locked(uint64_t id);
int vm_adopt(const int *h, int n, int *g);
int vm_fd(int g);
// a thread's state, as /proc/<pid>/status and capget show it and the priority calls answer it (vm/procfs.c)
struct thread_state {
  uint64_t sigpnd, shdpnd, sigblk, sigign, sigcgt;
  int32_t sigq;
  uint64_t cap_inh, cap_prm, cap_eff;
  int32_t policy, prio, nice, ioprio, umin, umax;
  uint64_t cap_nobnd, cap_amb;  // (the bounding set's missing ones, the ambient: 0, every one bounded and none ambient)
};
void thread_state_of(proc_t *p, vtask_t *t, struct thread_state *s);  // (proc_lock held)
void status_sig_caps(FILE *f, const struct thread_state *s);           // its Sig* and Cap* lines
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
void vm_populate(mm_t *m, uint64_t start, uint64_t end, int locked_only);
uint64_t mm_locked(mm_t *m);  // bytes locked (VmLck)
// memory locked as it is mapped (MCL_FUTURE, MAP_LOCKED, a locked area grown), as Linux's mlock_future_ok: lock_limit
// the bytes t may lock (RLIMIT_MEMLOCK's soft one, ~0: CAP_IPC_LOCK's no limit; proc_lock not held), lock_room whether
// len more fit in it (m->lock held). Past it mmap, mremap and shmat are EAGAIN, brk stays where it was.
uint64_t lock_limit(vtask_t *t);
int lock_room(mm_t *m, uint64_t limit, uint64_t len);
// m->lock taken, with the limit lock_room needs if m's new areas are locked: limit itself if have (read already),
// else lock_limit's, read when MCL_FUTURE is found set (another thread's mlockall meanwhile seen)
uint64_t lock_with_limit(vtask_t *t, mm_t *m, int have, uint64_t limit);
void limits_lines(FILE *f, proc_t *p);  // /proc/<pid>/limits

// Layers. Past RAM, guest physical memory holds the image's layer data files (sys/index.c), each
// mapped whole and read-only as it is needed: a private mapping of an image's file can then have the
// layer's own pages (mm.c, lay_chunk), shared by every process and container that maps them and the
// Mac's page cache, never copied. A layer chunk counts no references: refs gives a count no one
// changes (chunk_put and fork leave a layer's alone), more than one, so a write always copies it, as
// a chunk shared copy-on-write is copied.
#define LAY_IPA (RAM_IPA + RAM_SIZE)
#define LAY_SIZE (32ull << 30)
extern uint8_t *lay;
extern uint64_t lay_refs;
uint64_t lay_ipa(int fd, uint64_t *len);
extern uint64_t st_lay, st_fread;  // (DOCKLESS_STATS) file chunks given the layer's pages, and read into memory
static inline int is_lay(uint64_t pa) { return pa >= LAY_IPA; }
static inline void *pa_host(uint64_t pa) { return is_lay(pa) ? lay + (pa - LAY_IPA) : ram + (pa - RAM_IPA); }
static inline uint64_t *refs(uint64_t pa) { return is_lay(pa) ? &lay_refs : &chunk_refs[(pa - RAM_IPA) / CH]; }
// Low word: backing owners. High word: temporary I/O pins. A single atomic decrement of
// either frees the chunk only when both counts reach zero. Pins never imply COW ownership.
#define CHUNK_PIN (1ull << 32)
static inline uint32_t chunk_owners(uint64_t pa) { return (uint32_t)__atomic_load_n(refs(pa), __ATOMIC_SEQ_CST); }
static inline int chunk_pinned(uint64_t pa) { return __atomic_load_n(refs(pa), __ATOMIC_SEQ_CST) >= CHUNK_PIN; }
void chunk_unpin(uint64_t pa);
// An invalid PTE can retain its frame across a PROT_NONE interval.
static inline int has_frame(uint64_t e) { return (e & PTE_VALID) || (e & PTE_SWF); }

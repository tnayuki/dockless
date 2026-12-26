// NT personality. All guest memory goes through CDockless's
// checked copies. The mm owns the pages, NT keeps the allocation boundaries.
#pragma once
#include "../vm/vm.h"
#include <dirent.h>
#include <sys/mount.h>
#include <sys/sysctl.h>

#define NT_SYS "Windows/System32/"
#define NT_KUSER 0x7ffe0000ull
#define NT_PRIVATE 0x20000
#define NT_MAPPED 0x40000
#define NT_IMAGE 0x1000000
#define NT_MISSING 0xc0000034u
#define NT_INVALID 0xc000000du
#define NT_BAD_HANDLE 0xc0000008u
#define NT_BAD_CLASS 0xc0000003u
#define NT_LENGTH 0xc0000004u
#define NT_FAULT 0xc0000005u
#define NT_UNIMPLEMENTED 0xc0000002u
#define NT_PENDING 0x103u
#define NT_NOMEM 0xc0000017u
#define NT_LOG(...) do { if (self->nt->debug) fprintf(stderr, __VA_ARGS__); } while (0)

typedef struct nt_region {
  uint64_t base, size;
  uint32_t type, prot;
  struct nt_region *next;
  int file;       // a writable view of a file's section: its descriptor + 1 (0 none), written back to it
  uint64_t foff;  // on flush and unmap, from this offset of the file
} nt_region;

// an NT thread of this process (nt/thread.c): its task while it runs
typedef struct nt_thread {
  uint64_t tid, teb, start, pid;
  vtask_t *t;
  int first, running, suspended, done, alerted, refs;
  int stopping;  // to stop at its next system call (nt_end_others)
  int suspend, parked, in_call;  // NtSuspendThread's count; stopped where it can be looked at; in a system call
  const char *call;  // its last system call, how many it has made, where it was made from (DOCKLESS_WINDOWS_WATCH)
  uint64_t ncalls, call_rip, call_stack[8], call_args[5];
  char call_obj[160];  // what a wait's first handle is
  uint32_t status;
  uint64_t imp_pid;  // whose token it impersonates: a client process (an ALPC message's sender), 0 its own
  uint8_t imp_level;  // the level it impersonates at (2: SecurityImpersonation)
  int impersonating;  // a token set on it (NtSetInformationThread's ThreadImpersonationToken): NtOpenThreadToken's
  struct nt_apc *apcs;  // user APCs queued to it, given in its next alertable wait (NtQueueApcThread)
  // its message queue (win32k's posted messages, oldest first from msg_head), and whether one came since it
  // last looked (what MsgWaitForMultipleObjects wakes for)
  struct nt_msg { uint64_t hwnd, wparam, lparam; uint32_t msg, time; } msgs[64];
  uint32_t msg_head, msg_count;
  int msg_new;
  int32_t base;  // its priority within its process (ThreadBasePriority)
  uint64_t affinity;  // the processors it may run on, as it was told (0: all); kept, the host schedules it
  uint16_t *name;  // its description (ThreadNameInformation), its length in bytes; the maker's of a thread's to free
  uint16_t name_len;
  struct nt_op *sync_op;  // the synchronous request it waits for (nt_op_wait)
  int wide;  // its system call's result is wide_result, all 64 bits (a win32k call's LONG_PTR), not the status
  uint64_t wide_result;
} nt_thread;

// a user APC: the routine and its three arguments, as KiUserApcDispatcher calls it
typedef struct nt_apc {
  uint64_t routine, arg[3];
  struct nt_apc *next;
} nt_apc;

// an event's, a semaphore's, a mutant's or a timer's state, which every handle to the object shares; a named
// one is in the object namespace (nt_sync_new) as long as a handle holds it
typedef struct nt_sync {
  int type, refs;  // NT_SEMAPHORE..; the handles to it
  int64_t count, max;  // a semaphore's
  uint64_t owner;  // a mutant's owner (a thread id) and how many times it took it
  uint32_t depth;
  int signaled, resets;  // an event's or a timer's state, and whether a wait resets it (synchronization)
  uint64_t due, period;  // when it is signalled next (nt_now_ms, 0 none), and again after that (ms, 0 once)
  char name[600];  // its name (its directory's path before it), "" for none
  struct sobj *memory;  // a section's of the page file: the memory all its views share
  struct nt_handle *section;  // a named section's: a handle of its own, which those opened by the name are copies of
  struct nt_sync *next;
} nt_sync;
enum { NT_SEMAPHORE = 1, NT_MUTANT, NT_TIMER, NT_EVENT_OBJ, NT_SECTION_OBJ };
// an object of the type, named or not: a named one already there is that one (*existed set), NULL if it is of
// another type or memory is short. nt_sync_put lets a handle's reference go
nt_sync *nt_sync_new(int type, const char *name, int *existed);
void nt_object_name(uint64_t oa, char *out, size_t n);  // the name OBJECT_ATTRIBUTES give, "" for none
nt_sync *nt_sync_find(const char *name);  // the named object there, or NULL (no reference taken)
void nt_sync_put(nt_sync *s);

enum nt_kind { NT_NONE, NT_FILE, NT_SECTION, NT_SHARED, NT_KEY, NT_DIR, NT_LINK, NT_EVENT, NT_PORT, NT_TOKEN, NT_STD, NT_OBJ, NT_ALPC };
#define NT_PATH 4096  // a path under C:, as UTF-8 (the layers' limit, Linux's PATH_MAX)
typedef struct nt_handle {
  enum nt_kind kind;
  int fd, image;
  uint32_t prot;
  uint64_t size;
  const char *path;  // never NULL in a handle in use: "", or its own copy (nt_path_set)
  char mask[256];  // a directory scan's pattern, from its first query
  struct nt_dent *list;  // a directory scan's entries (nlist), from its first query
  int link;  // a link's own handle (FILE_OPEN_REPARSE_POINT), not its target's
  int nlist, dir;  // dir: a directory's handle (no descriptor in the layers)
  uint32_t access;  // a file's access as opened (0: not checked)
  uint64_t base, len, pos;  // a file's: where it starts in fd and its length (an image's file, in its layer's data), the position
  void *data;  // a process not started yet (process.c)
  void *port;  // the completion port the file is tied to (FileCompletionInformation), and its key
  uint64_t key;
  uint8_t hflags;  // ObjectHandleFlagInformation's: 1 inherit, 2 protected from close; 4 a WSAEventSelect's event
  uint8_t impersonation, level;  // a token's: an impersonation token, not a primary one, and its SECURITY_IMPERSONATION_LEVEL
  uint8_t copied;  // a token's: a duplicate, not the process's own
  uint32_t token;  // a token's, if lsass made it (token.c), 1 up
  uint32_t notify;  // FileIoCompletionNotificationInformation's modes (1: no packet for what succeeds at once)
  uint32_t mode;  // as opened (FILE_MODE_INFORMATION's): 0x30 synchronous, its requests done before they return
  int wrote;  // a file's data was written through it: told to those who watch its directory as it is closed
  void *watch;  // a directory's changes watched (nt/notify.c)
  struct nt_share *share;  // how its file is open and shared (nt/file.c)
  struct nt_pipe *pipe;  // a named pipe's server end (nt/file.c)
  nt_thread *thread;  // a thread of this process's handle
  nt_sync *sync;  // an event's, semaphore's, mutant's or timer's
  struct nt_proc *proc;  // a process's
  struct alpc_port *alpc;  // an ALPC port's (nt/alpc.c)
} nt_handle;
typedef struct nt_dent { char name[256]; struct stat st; } nt_dent;
void nt_path_set(nt_handle *o, const char *path);
void nt_event_set(nt_handle *o, int state);  // an event handle's state (an I/O's done); other handles ignored

// a process of the container's (every one runs in this engine, nt/process.c): what its handles refer to, kept
// after it ends for its status
typedef struct nt_proc {
  int refs;  // the handles to it, and its own while it runs
  int loaded, done;  // 1 once loaded (-1: it could not be), once ended
  uint64_t pid, parent;  // (parent: the id of the process that made it)
  uint32_t status;
  uint8_t priority;  // its priority class (PROCESS_PRIORITY_CLASS; 0: normal), kept, not applied
  int suspended;  // made suspended: its first thread waits for NtResumeThread
  struct nt_task *nt;  // while it runs
  nt_thread *first;  // its first thread (kept, as its handle is)
  int argc;  // what it is loaded with (nt_load's arguments)
  char **argv;
  struct nt_proc *next;
} nt_proc;

struct nt_task {
  int root, debug, status_fd;
  int service;  // started by the SCM (a service's process): its token in the SERVICE group
  int system;  // its token LocalSystem's (the services' processes), not a container user's
  int admin;  // its token ContainerAdministrator's, not ContainerUser's (--user)
  uint64_t held, enabled;  // the privileges in its token (a bit each, 1 << its number), and those enabled
  int child;  // a process another made (its C: descriptor and the registry are the first one's)
  int std_fd[3];  // the host descriptors its standard handles start as (each its handle's, -1 once that is closed)
  uint64_t std_h[3];  // those handles: the maker's, inherited (0: not, the lowest free ones)
  nt_proc *proc;
  nt_thread **threads;  // its threads (nt/thread.c)
  int nthreads;
  uint64_t *guards;  // its pages given PAGE_GUARD (nt/memory.c)
  size_t nguards, guards_room;
  void *kuser_page;  // the host's view of its KUSER_SHARED_DATA
  struct { uint32_t type, id; uint64_t base, size; } nls[16];  // the code pages' tables mapped (nt/file.c)
  int nnls, kernelbase_seen;
  uint64_t affinity;  // the processors it may run on, as it was told (0: all); kept, the host schedules it
  uint64_t locale;
  uint64_t gdi_table, user_si, user_he, user_disp, user_wnd, winsta, desktop;  // win32k's blocks (the windows' objects among them), window station and desktop (nt/win32k.c, nt/csr.c)
  char root_path[1024];
  uint32_t status, cookie, build;
  uint64_t pid, tid, start_time, start_address;
  uint64_t peb, teb, ntdll, thunk, start, apiset;
  uint64_t dispatcher;  // ntdll's KiUserExceptionDispatcher, where a fault is handed to the process
  uint64_t apc_dispatcher;  // ntdll's KiUserApcDispatcher, where a user APC is given
  uint64_t ctrl_routine;  // kernelbase's CtrlRoutine, where a console control event is handed to the process
  int ctrl_seen;  // the console control events given it so far (nt_ctrl_count's)
  char image[NT_PATH];
  char hostname[64];  // the container's (--hostname), the registry's computer name ("" for the image's own)
  char deltas[16][1024];  // the image's layers' registry deltas (--hives DIR each, the lowest first: nt/reg.c)
  int ndeltas;
  char calls[1024][64];
  char calls32k[2048][64];  // win32k's (win32u's stubs), from 0x1000
  nt_region *regions;
  nt_handle handles[4096];
  uint64_t io[6];  // its reads, writes and other I/O requests, and their bytes (IO_COUNTERS)
  uint8_t *runtime;  // the RuntimeData of its process parameters, from its maker
  uint16_t nruntime;
  struct nt_thread *ender;  // the thread that ends the process (NtTerminateProcess(NULL)), NULL before
  char *dll_dir;  // its maker's SetDllDirectory (its process parameters' DllPath), NULL for none
  struct nt_hive *hives;
};

static inline uint64_t nt_u64(uint64_t a) {
  uint64_t v = 0;
  user_read(self->mm, a, &v, 8);
  return v;
}
static inline uint32_t nt_u32(uint64_t a) {
  uint32_t v = 0;
  user_read(self->mm, a, &v, 4);
  return v;
}
static inline void nt_put64(uint64_t a, uint64_t v) { if (a) user_write(self->mm, a, &v, 8); }
static inline void nt_put32(uint64_t a, uint32_t v) { if (a) user_write(self->mm, a, &v, 4); }
static inline void nt_put16(uint64_t a, uint16_t v) { if (a) user_write(self->mm, a, &v, 2); }
static inline void nt_iosb(uint64_t a, uint32_t status, uint64_t n) {
  if (a) { nt_put64(a, status); nt_put64(a + 8, n); }
}
int nt_load(vtask_t *t, int argc, char **argv, regs_t *r);
#define NT_ADMIN_SID "S-1-5-93-2-1"  // ContainerAdministrator's, and ContainerUser's
#define NT_USER_SID "S-1-5-93-2-2"
void nt_token_user(struct nt_task *nt, int admin);  // the container user its token is (nt/token.c)
int nt_token_is_admin(const nt_handle *h);
int nt_token_session(void);
int nt_syscall(vtask_t *t);
// a fault of the process's code (SIGSEGV, SIGBUS, SIGILL from the run loop) raised in it as an exception, as
// the kernel raises one: 0 when it is, so the thread runs on; -1 when it cannot be
int nt_exception(vtask_t *t, int sig, uint64_t addr, int write);
void nt_cleanup(struct nt_task *nt);
int nt_fs_find(char *rel, size_t n, struct stat *st);
int nt_fs_stat(const char *rel, struct stat *st);
enum { NT_LINK_DIR = 1 };  // a link's st_flags from nt_fs_entry and nt_fs_list: a directory's (its st_gen the reparse tag)
int nt_fs_entry(char *rel, size_t n, struct stat *st);  // the entry itself, a link not followed
ssize_t nt_fs_reparse(const char *rel, uint8_t *b, size_t n);
int nt_fs_set_reparse(const char *rel, const uint8_t *b, size_t n, int dir);
int nt_fs_mkdir(const char *rel);
int nt_fs_mounted(const char *rel, char *host, size_t n);  // a bind mount's path: its host one; -1 for another
int nt_fs_open(const char *rel, int flags, uint64_t *base, uint64_t *len);
int nt_fs_remove(const char *rel);
int nt_fs_rename(const char *from, const char *to);
int nt_fs_link(const char *from, const char *to);  // a hard link
uint32_t nt_jobs(const char *name, uint64_t *a);
void nt_job_retain(nt_handle *o);
void nt_job_release(nt_handle *o);
int nt_fs_utimes(const char *rel, const struct timespec ts[2]);
int nt_fs_read_only(const char *rel, int on);  // FILE_ATTRIBUTE_READONLY: the mode without its owner's writing
int nt_fs_link_slash(const char *rel);  // whether a link leads by a name only a directory can have
#define NT_VOLUME "Volume{12345678-0000-0000-0000-100000000000}"  // C:'s volume, by its name of its own
int nt_fs_undeletable(const char *rel);  // a mount's place, a read-only mount's file
int nt_fs_list(const char *rel, nt_dent **out, int *n);
void *nt_view(int fd, uint64_t base, uint64_t len);
void *nt_fs_load(const char *rel, uint64_t *len);
uint64_t nt_alloc(uint64_t addr, uint64_t size, uint32_t prot, uint32_t type);
uint64_t nt_alloc_shared(uint64_t addr, uint64_t size, uint32_t prot, struct sobj *memory, uint64_t off);  // a view of a section's
int nt_protect(uint64_t addr, uint64_t len, uint32_t prot);
int nt_release(uint64_t addr);
nt_region *nt_find(uint64_t addr);
void nt_write_back(nt_region *r, uint64_t from, uint64_t len);
uint32_t nt_memory(const char *name, uint64_t *a);
uint64_t nt_pe(const uint8_t *f, uint64_t n, const char *name, uint64_t *entry);
uint64_t nt_pe_file(const char *rel, uint64_t *entry);
uint64_t nt_data(const uint8_t *f, uint64_t n, uint64_t *size);
uint64_t nt_nls(const char *path, uint64_t *size);
int nt_string(uint64_t us, char *out, size_t cap);
void nt_wide(uint64_t addr, const char *s);
size_t nt_utf16(const char *s, uint16_t *w, size_t cap);
ssize_t nt_utf8(const uint16_t *w, size_t n, char *out, size_t cap);
void nt_ustr(uint64_t us, uint64_t addr, const char *s);
uint32_t nt_remote_none(uint64_t h);  // where that is NULL: 0 if h is this process, else why it is no other's
vtask_t *nt_remote_task(uint64_t h);  // a running thread's of the other process h is a handle to, or NULL
uint64_t nt_new(enum nt_kind kind, const char *path, int fd);
nt_handle *nt_get(uint64_t h);
#define NT_PROCESS ((uint64_t)-1)
#define NT_THREAD ((uint64_t)-2)
void nt_close(nt_handle *o);
int nt_handle_copy(const nt_handle *o, nt_handle *copy);
uint64_t nt_handle_put(nt_handle *copy);
uint32_t nt_files(const char *name, uint64_t *a);
void nt_driver_loaded(const char *name, int loaded);  // NtLoadDriver's (a driver object listed in \Driver)
uint32_t nt_registry(const char *name, uint64_t *a);
uint32_t nt_reg_read(const char *path, const char *name, void *out, uint32_t cap);
int nt_reg_subkey(const char *path, uint32_t index, char *out, size_t n);
int nt_reg_values(const char *path, void (*fn)(const char *name, uint32_t type, const uint8_t *data, uint32_t len, void *arg), void *arg);
void nt_hives_free(struct nt_task *nt);
uint32_t nt_build(void);
int nt_cpus(void);
int nt_relative(const char *win, char *out, size_t n);
void nt_file_closed(nt_handle *o);
int nt_file_socket(const char *name, int make, struct stat *st);  // an AF_UNIX socket's name
void nt_file_name(nt_handle *o, char *out, size_t n);  // its path from its volume's root ("\Windows\x.dll")
void nt_pipe_retain(nt_handle *o);
void nt_share_retain(nt_handle *o);
uint64_t nt_system_time(void);
uint64_t nt_interrupt_time(void);
uint32_t nt_csr(const char *name, uint64_t *a);
uint32_t nt_win32k(const char *name, uint64_t *a);  // win32k's calls (nt/win32k.c)
#define NT_USER_HANDLES 0x10000  // win32k's handle table, as user32 sees it (nt/csr.c), and an entry's size
#define NT_USER_ENTRY 0x20
void nt_windows_drop(struct nt_task *nt);  // a process's windows forgotten as it ends
int nt_msg_waiting(int any);  // a message for the thread: one come since it last looked, or (any) any queued
extern pthread_mutex_t nt_big;
void nt_wake(void);
void nt_wake_for(const void *key);
int nt_wake_one(const void *key);
void nt_wake_own(const struct nt_task *nt);
void nt_signaled(const nt_sync *s);  // an event, a semaphore, a mutant or a timer signalled (nt_lock held)
void nt_wait_changed(const nt_sync *s);  // when it is to be looked at next changed: a timer's time, an event's sockets
void nt_unlock(void);
void nt_lock(void);
void nt_nap(int ms);
void nt_nap_on(int ms, int n, const void *const *keys);
void nt_unlock_rest(void);
void nt_go_on(vtask_t *t);
int nt_wait_fd(int fd, short what, int ms);
int nt_poll_own(void);
int64_t nt_timeout_ms(uint64_t timeout);
uint64_t nt_now_ms(void);
nt_thread *nt_me(void);
int nt_others(void);
nt_thread *nt_thread_of(uint64_t tid);
uint32_t nt_tls_information(uint64_t buf, uint32_t len);
uint32_t nt_create_thread(uint64_t *a);
nt_thread *nt_new_thread(uint64_t start, uint64_t param, uint64_t flags, uint64_t reserve, uint64_t commit);
uint32_t nt_resume_thread(nt_thread *th, uint64_t count);
uint32_t nt_suspend_thread(nt_thread *th, uint64_t count);
uint32_t nt_thread_context(nt_thread *th, uint64_t ctx, int set);
void nt_park_locked(vtask_t *t);
void nt_park(vtask_t *t);
int nt_thread_exit(uint32_t status);
void nt_stop_others(void);
void nt_end_others(void);
void nt_await_ender(void);
void nt_exit_now(uint32_t status);
uint32_t nt_wait_alert(uint64_t timeout);
uint32_t nt_alert(uint64_t tid);
int nt_thread_regs(fex_thread *f, uint64_t stack, uint64_t start, uint64_t arg, uint64_t teb);
const char *nt_nsp_path(void);
const char *nt_icmp_path(void);
uint32_t nt_icmp_ioctl(nt_handle *o, uint64_t *a);
uint32_t nt_nsi_ioctl(uint64_t *a);
uint32_t nt_console_ioctl(nt_handle *o, uint64_t *a);
int nt_console_ready(nt_handle *o);  // its input has something to read; -1 for another handle
uint32_t nt_console_open(const char *leaf, uint64_t hp, uint64_t io);
uint32_t nt_dns_ioctl(uint64_t *a);
void nt_port_post(void *port, uint64_t key, uint64_t apc, uint32_t st, uint64_t info);
void nt_io_done(nt_handle *o, uint64_t *a, uint32_t st);
uint32_t nt_afd_open(const char *name, uint64_t hp, uint64_t io, uint64_t ea, uint32_t ealen);
uint32_t nt_afd_ioctl(nt_handle *o, uint64_t *a);
// a port of the container's taken for a socket (AF_INET or AF_INET6; 1 a stream, 2 datagrams): 0, or -1 and errno
int nt_afd_claim(int family, int type, uint16_t port);
void nt_afd_unclaim(int family, int type, uint16_t port);
int nt_afd_is(const nt_handle *o);
// a request left pending, done later from any thread (nt/pend.c)
typedef struct nt_op {
  struct nt_op *next, *qnext;  // all pending requests'; a module's own list's
  nt_handle *h;  // the handle it was asked on (cancelled as it is closed)
  int fd, kind;
  mm_t *mm;
  nt_sync *event;
  void *port;
  uint64_t key, apc, iosb, buf, id;
  uint32_t len, flags;
  short events;    // what fd is polled for (POLLIN)
  uint64_t until;  // (nt_now_ms) ready is called by then, readable or not (0: no limit)
  uint64_t rest;   // (nt_now_ms) not polled before then
  void (*ready)(struct nt_op *op);  // fd readable (nt_op_wait_fd)
  void (*cancel)(struct nt_op *op);  // before it is done cancelled: off a module's list
  void *data;
  struct nt_op_result *wait;  // told its end (nt_op_wait)
} nt_op;
typedef struct nt_op_result { int done; uint32_t st; uint64_t info; } nt_op_result;
// a synchronous request: the calling thread waits for its end (its status and *info), or for its thread's
// (NtCancelSynchronousIoFile cancels it)
uint32_t nt_op_wait(nt_op *op, nt_op_result *r, uint64_t *info);
uint32_t nt_op_cancel_sync(nt_thread *th);
nt_op *nt_op_new(nt_handle *h, uint64_t *a);
void nt_op_done(nt_op *op, uint32_t st, uint64_t info);
void nt_op_keep(nt_op *op);
nt_op *nt_op_find(const nt_handle *h, void (*ready)(nt_op *op));
void nt_op_wait_fd(nt_op *op, int fd, void (*ready)(nt_op *op));
int nt_op_cancel(nt_handle *h, uint64_t iosb);
// directory change notifications (nt/notify.c): what is watched for (FILE_NOTIFY_CHANGE_*), what is told
// (FILE_ACTION_*); paths under C:
enum { NT_CHANGE_FILE_NAME = 1, NT_CHANGE_DIR_NAME = 2, NT_CHANGE_ATTRIBUTES = 4, NT_CHANGE_SIZE = 8, NT_CHANGE_LAST_WRITE = 0x10 };
enum { NT_ACTION_ADDED = 1, NT_ACTION_REMOVED, NT_ACTION_MODIFIED, NT_ACTION_RENAMED_OLD, NT_ACTION_RENAMED_NEW };
void nt_notify(const char *rel, uint32_t action, uint32_t filter);
void nt_notify_renamed(const char *from, const char *to, int dir);
uint32_t nt_notify_watch(nt_handle *o, uint64_t *a, int ex);
int nt_notify_pending(const nt_handle *o);
void nt_notify_retain(nt_handle *o);
void nt_notify_closed(nt_handle *o);
// http.sys (nt/http.c)
uint32_t nt_http_open(const char *full, uint64_t hp, uint64_t io, uint32_t disp, uint64_t ea, uint32_t ealen);
uint32_t nt_http_ioctl(nt_handle *o, uint64_t *a);
int nt_http_is(const nt_handle *o);
void nt_http_retain(nt_handle *o);
void nt_http_closed(nt_handle *o);
uint32_t nt_tls_open(uint64_t hp, uint64_t io);  // the TLS program's device (nt/http.c), and what it asks there
uint32_t nt_tls_ioctl(uint64_t *a);
const char *nt_tls_path(void);  // the program (make windows), NULL if it is not there
const char *nt_logon_path(void);  // the program that logs a container's user on (nt/token.c), the same
// a program of System32 (or the engine's own) started as LocalSystem (nt_lock held), with an argument or NULL, its
// process id to *id if not NULL
int nt_start_own(const char *name, const char *arg, uint64_t *id);
// its certificate bindings (nt/httpcfg.c)
typedef struct { uint8_t hash[64]; uint32_t hash_len, flags; uint16_t store[128]; } nt_ssl_bind;
uint32_t nt_http_config(uint32_t code, uint64_t in, uint32_t inlen, uint64_t out, uint32_t outlen, uint64_t *info);
struct sockaddr_storage;
int nt_ssl_binding(const struct sockaddr_storage *local, uint16_t port, const char *sni, nt_ssl_bind *b);
void nt_afd_retain(nt_handle *o);
void nt_afd_release(nt_handle *o);
int nt_afd_event_ready(uint64_t event, int ms);
uint32_t nt_trace_control(uint64_t *a);  // event tracing (nt/etw.c)
uint32_t nt_trace_event(uint64_t *a);
void nt_etw_closed(nt_handle *o);
void nt_etw_drop(struct nt_task *nt);
uint32_t nt_wnf(const char *call, uint64_t *a);  // notification states (nt/wnf.c)
void nt_wnf_drop(struct nt_task *nt);
uint32_t nt_token(const char *name, uint64_t *a);
uint32_t nt_process(const char *name, uint64_t *a);
int nt_image_info_file(const char *rel, uint8_t q[0x40]);
uint64_t nt_csr_map(uint64_t want, uint64_t *size);
uint64_t nt_new_id(void);  // a process or thread id, unique in the engine
nt_proc *nt_proc_of(uint64_t pid);  // a running process by id
nt_proc *nt_proc_add(uint64_t pid, struct nt_task *nt);
void nt_proc_put(nt_proc *p);
void nt_proc_kill(nt_proc *p, uint32_t status);
// what a new process inherits of its maker's handles (self's): those marked so, or of them those listed; std: the
// maker's standard handles, as it gives them
// (and what its C runtime tells the new one's of them: STARTUPINFO's lpReserved2)
typedef struct nt_inherit { uint64_t std[3]; const uint64_t *list; uint32_t n; uint8_t *runtime; uint16_t nruntime; } nt_inherit;
nt_proc *nt_spawn(struct nt_task *nt, char **argv, int n, const int fds[3], const nt_inherit *inherit, int suspended, uint64_t pid, char *dll_dir, uint32_t *err);
void nt_exec_start(struct nt_task *first);  // docker exec's processes (nt/exec.c), once the first is loaded
void nt_thread_ended(vtask_t *t);  // an NT thread's task ending (vm/task.c)
void nt_task_run(vtask_t *t, regs_t *r);  // a process's first thread run till it ends (vm/task.c)
void nt_cleanup_process(struct nt_task *nt);
void nt_kuser_drop(void *page);
uint32_t nt_alpc_send(uint64_t port, uint32_t flags, uint64_t msg);
uint32_t nt_alpc(const char *name, uint64_t *a);
void nt_alpc_close(nt_handle *o);
void nt_alpc_retain(nt_handle *o);
void nt_start_services(void);
void nt_control_start(void);  // a server's signals as console control events (nt/thread.c)
void nt_control_give(void);
int nt_control_due(vtask_t *t);
void nt_kick_each(struct nt_task *first);
int nt_system_starting(void);  // automatic services still starting (nt/syscall.c)
extern uint64_t nt_scm_started, nt_lsass_pid;  // when services.exe started; lsass.exe's id (nt/process.c)
extern int nt_scm_running;  // services.exe started beside the first process (nt/process.c)
extern void nt_reg_set_dword(const char *key, const char *name, uint32_t v);
void nt_reg_set(const char *key, const char *name, uint32_t type, const void *d, uint32_t n);
void nt_reg_make(const char *key);
void nt_reg_delete(const char *key);
int nt_procs_running(void);
uint64_t nt_committed(struct nt_task *nt);
uint32_t nt_process_list(uint64_t buf, uint32_t len, uint64_t rl);
uint32_t nt_basic_processes(uint64_t buf, uint32_t len, uint64_t rl);
nt_thread *nt_thread_anywhere(uint64_t tid);
void nt_watch_start(void);  // the processes besides the first still running
int nt_engine_others(void);  // threads running in other processes or this one besides the caller
int nt_release_part(uint64_t addr, uint64_t len);

// The system call layer of libdockless: Linux calls answered with macOS ones (paths inside the
// container's root, files, sockets, events). What the files of sys/ share; the rest stays static.
#pragma once
#include "../internal.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <signal.h>
#include <poll.h>
#include <sched.h>
#include <time.h>
#include <termios.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <netinet/tcp.h>
#include <sys/file.h>
#include <sys/xattr.h>
#include <sys/mount.h>
#include <sys/event.h>
#include <sys/shm.h>
#include <pthread.h>
#include <os/lock.h>
#include <os/os_sync_wait_on_address.h>
#include <mach/mach_time.h>
#include <mach/mach.h>
#include <libproc.h>
#include <dispatch/dispatch.h>
#include <mach/mach_vm.h>
#define R(x) ({ int64_t _v = (int64_t)(x); _v < 0 ? -(int64_t)lerr(errno) : _v; })
#define HOST_GATEWAY 0x0A59FFFEu  // 10.89.255.254: the Mac itself
#define IDS (dkl_ids_cur ? dkl_ids_cur : &ids_global)
// Linux's securebits (a thread's, struct dkl_caps's): the bits, and their locks one above each
#define SECBIT_NOROOT 0x01
#define SECBIT_NO_SETUID_FIXUP 0x04
#define SECBIT_KEEP_CAPS 0x10
#define SECBIT_KEEP_CAPS_LOCKED 0x20
#define SECBIT_NO_CAP_AMBIENT_RAISE 0x40
#define SECBIT_ALL_BITS (SECBIT_NOROOT | SECBIT_NO_SETUID_FIXUP | SECBIT_KEEP_CAPS | SECBIT_NO_CAP_AMBIENT_RAISE)
#define SECBIT_ALL_LOCKS (SECBIT_ALL_BITS << 1)
#define CAPS (dkl_caps_cur ? dkl_caps_cur : sys_caps())  // the calling thread's capabilities
#define ruid (IDS->r_uid)
#define euid (IDS->e_uid)
#define suid (IDS->s_uid)
#define rgid (IDS->r_gid)
#define egid (IDS->e_gid)
#define sgid (IDS->s_gid)
#define fsuid (IDS->fs_uid)
#define fsgid (IDS->fs_gid)
#define MAXMNT 64  // (run.c's -v limit: --init's besides a container's own)
#define DC_SIZE 8192
#define dc_gen (*dcg)
#define NFA AT_SYMLINK_NOFOLLOW_ANY

struct lstat {
  uint64_t dev, ino; uint32_t mode, nlink, uid, gid; uint64_t rdev, pad1; int64_t size; int32_t blksize, pad2;
  int64_t blocks, atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns; uint32_t unused[2];
};
#define OWNER_XATTR "dev.tnayuki.dockless.owner"
#define XC_SIZE 16384
#define MODE_XATTR "dev.tnayuki.dockless.mode"
#define ORIGIN_XATTR "dev.tnayuki.dockless.origin"  // a file copied up: the image's entry it came from (its inode, hex)
#define MAXEFD 16384  // eventfds and timerfds (one sent and never received holds its place: event.c); two host fds each

struct lutsname { char s[6][65]; };

struct lmsghdr { uint64_t name; uint32_t namelen, pad; uint64_t iov, iovlen, control, controllen; int32_t flags; };
#define MAXNL 16
#define EPOLLIN 1u
#define EPOLLPRI 2u
#define EPOLLOUT 4u
#define EPOLLERR 8u
#define EPOLLHUP 0x10u
#define EPOLLRDHUP 0x2000u
#define EPOLLONESHOT (1u << 30)
#define EPOLLET (1u << 31)
struct lepoll_event { uint32_t events; uint32_t pad; uint64_t data; };

// shared between this module's files
extern char root[1024];
extern size_t rootlen;
extern char self_exe[1024];
extern char net_dir[1024];
extern char net_hosts[256];
extern struct dkl_ids ids_global;
extern __thread struct dkl_ids *dkl_ids_cur;
extern char dkl_exe_guest[4096];
extern char proc_dir[256];
extern int (*dkl_proc_hook)(const char *guest, char *out, int follow, const char *dir);
extern void (*dkl_rights_hook)(int via, const char *to, const int *h, int n, int sent);
void efd_sending(const int *h, int n);  // eventfds among host fds about to be sent: their counters shared
int efd_remote_slot(int h);
int64_t efd_remote_read(int slot, int fd, void *buf, size_t n);
int64_t efd_remote_write(int slot, const void *buf, size_t n);
extern int dc_wanted;
extern DIR *dirs[4096];
struct efds_entry {
  int rfd, wfd, sem, nonblock;
  int refs;      // host fds here standing for it: rfd, and those SCM_RIGHTS brought back (efd_adopt)
  int shared;    // sent to another engine's process: its counter in the shared table (slot + 1; count unused)
  uint64_t ino;  // its pipe's read end (fstat): the same pipe wherever an fd of it arrives
  uint64_t count;
  dispatch_source_t timer;  // a timerfd: expirations add to count
  int clock;
  uint64_t next_ns, interval_ns;  // on that clock; next 0: disarmed
};
extern struct efds_entry efds[MAXEFD];
extern int nefd;
extern pthread_mutex_t efd_lock;
struct nls_entry { int fd, peer; };
extern struct nls_entry nls[MAXNL];
extern int nnl;
int lerr(int e);
int net_dest(int fd, struct sockaddr_storage *ss);
int64_t net_bind(int fd, struct sockaddr_storage *ss, socklen_t dl);
void net_view(int fd, struct sockaddr_storage *ss, int local);
void net_listening(int fd);
void net_asked(int fd, int on);
void net_connected(int fd, const struct sockaddr_storage *asked_to, const struct sockaddr_storage *to);
void net_tcp(FILE *f, int v6);
const char *sys_private_dir(void);
int proc_dir_ready(void);
int sys_cpu_path(const char *name, char *out);
int resolv_path(char *out);
int adopt(const int *h, int n, int *g);
int host_fd(int fd);
int proc_path(const char *guest, char *out, int follow);
int read_only(const char *host);
void dc_setup(void);
void sys_dc_invalidate(void);
int resolve_at(const char *base_host, const char *guest, char *out, int follow, int depth);
int sys_mount_path(const char *g, char *out);
int sys_path_plain(const char *g);  // no special path of resolve_at's
int sys_mount_point(const char *g);  // a mount's place, g itself
int sys_slash_entry(int dirfd, const char *guest);
int sys_create_slash(int dirfd, const char *guest);
int sys_resolve(const char *guest, char *out, int follow);
int at_path(int dirfd, const char *guest, char *out, int follow);
int parent_fd(const char *path, const char **base);
int top_exists(const char *p);
int mkdir_nfa(const char *p, mode_t m);
int symlink_nfa(const char *t, const char *p);
ssize_t readlink_nfa(const char *p, char *buf, size_t n);
int truncate_nfa(const char *p, off_t len);
int fd_read_only(int fd);
int at_path_w(int dirfd, const char *guest, char *out, int follow);
void host_to_guest(const char *host, char *out, size_t n);
int oflags_l2d(int f);
int oflags_d2l(int d);
uint64_t dev_d2l(dev_t d);
void rdev_d2l(dev_t d, uint32_t *ma, uint32_t *mi);  // a device's number as Linux gives it
uint64_t rdev_d2l64(dev_t d);
void guest_owner(const struct stat *st, const char *path, int fd, uint32_t *u, uint32_t *g);
int set_owner(const char *path, int fd, int64_t u, int64_t g);
void ids_snapshot(int u, uint32_t *out);
void created_set_id(int fd, mode_t m);
void owned_by_creator(const char *path, int fd);
void owned_by_creator_asked(const char *path, int fd, int asked);
void setid_opened(int fd, int truncated);  // a non-root guest's write takes set-ID bits away (identity.c)
void setid_written(int fd);
void setid_truncated(const char *path);
uint32_t guest_mode(const struct stat *st, const char *path, int fd);
int set_mode(const char *path, int fd, mode_t m);
void stat_d2l(const struct stat *s, struct lstat *l, const char *path, int fd);
int sys_stat_at(int dirfd, const char *gp, int flags, struct lstat *out, int *special);  // newfstatat's (dispatch.c)
int sys_readlink_at(int dirfd, const char *gp, char *out, size_t cap);  // readlinkat's (dispatch.c)
int sys_host_ours(const char *host);  // the root's or a mount's (path.c)
int64_t perm_gate(ctx_t *c);  // a call refused as Linux's permissions refuse it (perm.c)
uint32_t sys_perm_gen(void);  // owners' and modes' generation, and the paths' (path.c)
void sys_perm_changed(void);  // a chmod or a chown done
int perm_moves(int nr);  // whether call nr may change what perm.c has cached (perm.c)
int64_t do_getdents64(int fd, char *buf, size_t n);
void fd_closed(int fd);
int efd_index(int fd);
void memfd_named(int fd, const char *name);  // memfd_create's file, its name (path.c)
void efd_adopt(int h);   // a host fd SCM_RIGHTS brought: one of an eventfd's or timerfd's here, it is that one too
int efd_closing(int h);       // a host fd going (sys_close): an eventfd's or timerfd's, its entry
void efd_after_close(int i);  // that fd closed: no reader of the pipe left anywhere, the entry ends
int64_t do_eventfd(unsigned init, int flags);
int64_t eventfd_write(int i, const void *buf, size_t n);
int64_t eventfd_read(int i, void *buf, size_t n);
int64_t eventfd_read_on(int i, int fd, void *buf, size_t n);
int64_t do_timerfd_create(int clock, int flags);
int64_t do_timerfd_settime(int fd, int flags, const int64_t *nvp, int64_t *old);
int64_t do_timerfd_gettime(int fd, int64_t *cur);
int64_t do_ioctl(int fd, unsigned long req, uint64_t arg);
int64_t sockaddr_l2d(const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t *dl);
int64_t sockaddr_abs_bind(int fd, const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t dl);
void sockaddr_abs_forget(int fd);
int sockaddr_abs_send(int *h, int n, int cap);  // SCM_RIGHTS sending host fds h: their abstract names' lock files added
int sockaddr_abs_received(int *h, int n);       // SCM_RIGHTS bringing host fds h: those taken off again, kept
int sockaddr_abs_is(const struct sockaddr_un *u);
void sockaddr_d2l(struct sockaddr_storage *ss, socklen_t dl, void *la, uint32_t *llen);
int64_t so_opt(int set, int fd, int lv, int o, void *v, uint32_t len, uint32_t *lenp);
void so_new(int fd, int fam, int type, int proto);
void so_accepted(int listener, int fd);
void so_listening(int fd);
void sun_done(void);
void memfd_made(int fd);
void memfd_closing(int fd);
const char *sun_host(const struct sockaddr_storage *ss);
void so_note(int fd);
int so_unix(int fd);
int64_t recv_plain(int fd, struct iovec *v, int n, int dflags, struct sockaddr_storage *ss, socklen_t *sl);
void so_forget(int fd);
void so_copy(int from, int to);
int so_ts(int fd);
int so_kept(int fd, int lv, int o);
int ids_cap(int cap);
struct dkl_caps *ids_caps_cur(void);
struct dkl_pflags *ids_pflags(void);
int msgf_l2d(int f);
struct iovec *iov_in(uint64_t p, int n, struct iovec *buf, int cap);
int nl_index(int fd);
void nl_answer(int i, const char *req, size_t n);
int64_t do_msg(int fd, struct lmsghdr *lm, int flags, int send);
// AF_UNIX SOCK_SEQPACKET on stream sockets (seqpacket.c)
extern int sp_count;
int sp_new(int h);
int sp_is(int h);
void sp_adopt(int h);
void sp_rcvbuf(int h);
void sp_bound(int h, const char *p);
int sp_connecting(int h, const char *p);
void sp_forget(int h);
uint64_t sp_ref(int h);
void sp_forget_if(int h, uint64_t ref);
int64_t sp_sendmsg(int h, const struct msghdr *m, int dflags);
int64_t sp_recvmsg(int h, struct msghdr *m, int dflags);
int sp_call(ctx_t *c, int64_t *r);
int64_t do_epoll_ctl(int ep, int op, int fd, struct lepoll_event *ev);
int64_t do_epoll_wait(int ep, struct lepoll_event *out, int max, int ms);
// the image as a lower layer (index.c), the layers (overlay.c), its open files (vfd.c)
struct idx_hdr { uint64_t magic; uint32_t nbuckets, nentries; uint64_t entries_off, buckets_off, children_off, strings_off, data_off, size, blobs_off; uint32_t nchildren, nblobs; };
struct idx_blob { char name[72]; };  // a layer's data file in layers/ (its diff id); "": the table's own
struct idx_ent { uint64_t hash; uint32_t path_off, path_len, link_off, link_len, child_start, child_count, name_off, blob; uint64_t data; struct lstat st; };
int idx_setup(void);
int idx_on(void);
const char *sys_lower_path(void);
const char *sys_lower_layers(void);
const struct idx_ent *idx_find(const char *p, size_t n);
const struct idx_ent *idx_find_h(const char *p, size_t n, uint64_t st);
uint64_t idx_hash_more(uint64_t st, const char *s, size_t n);
#define IDX_HASH0 1469598103934665603ull
void idx_stat(const struct idx_ent *e, struct lstat *out);
uint32_t idx_mode(const struct idx_ent *e);
const char *idx_link(const struct idx_ent *e, size_t *n);
const char *idx_name(const struct idx_ent *e, size_t *n);
uint32_t idx_nchildren(const struct idx_ent *e);
const struct idx_ent *idx_child(const struct idx_ent *e, uint32_t i);
ssize_t idx_pread(const struct idx_ent *e, void *buf, size_t n, uint64_t off);
int idx_where(const struct idx_ent *e, int *fd, uint64_t *data, uint64_t *size);
struct ovr { int where; const struct idx_ent *e; int lower_vis; struct stat ust; char canon[4096]; size_t cl; char host[4096]; int held; };  // where: 0 missing, 1 root, 2 image; host: (not the layers', in a mount) its host path, if resolved
struct ov_dent { char name[256]; uint8_t type; uint64_t ino; };
void ov_setup(void);
int sys_ov_on(void);
void ov_bump(void);
uint32_t ov_gen(void);
void ov_settle(void);
extern __thread int ov_pending;
int up_get(const char *c, size_t n, struct stat *st);
int ov_resolve(const char *guest, int follow, struct ovr *o);
#define OV_ENTRY (-1)   // follow: the entry itself, for unlink, rmdir and rename (its last link never followed; a trailing
                       // slash: ENOTDIR unless a directory is there)
#define OV_CREATE (-2)  // follow: an entry to make (mkdir, mknod, symlink, link): its last link never followed, a
                       // trailing slash or not (one there: EEXIST, the host call's)
int ov_at(int dirfd, const char *guest, int follow, struct ovr *o);
int ov_copy_up(const char *c, size_t n);
int ov_whiteout(const char *c, size_t n);
int ov_host_path(int dirfd, const char *guest, int follow, int write, char *out);
void ov_made_dir(const char *h);
int ov_list(const char *c, size_t n, struct ov_dent **out, int *count);
int ov_lower_visible(const char *c, size_t n);
void ov_merged_stat(const char *c, size_t n, const struct stat *ust, struct lstat *l);
int ov_unlink(int dirfd, const char *guest, int dir);
int ov_rename(int fd1, const char *g1, int fd2, const char *g2, unsigned fl);
int ov_mount_point(const char *guest, int dir);
const char *sys_mount_guest(int i);
extern __thread const char *dkl_cwd, *dkl_gcwd;
int vfd_is(int h);
int vfd_is_dir(int h);
int vfd_canon(int h, char *out);  // its path now (4096 bytes): 0, -1 if h is none
void vfd_renamed(const char *from, const char *to, int swap, int replaced);
void vfd_removed(const char *path);
void vfd_pin(const char *path);
void ov_names_lock(int write);  // a rename's or removal's move and its open files' bookkeeping (write), against a lookup and the vfd it makes (read)
void ov_names_unlock(void);
int vfd_entry(int h, struct ovr *o);  // an image's file h has open, as ov_resolve's entry: 1; its copy in root, o->host: 2 (-ENOENT, gone from there); 0 not one
int vfd_open(const struct ovr *o, int lflags);
int vfd_close(int h);
void vfd_lstat(int h, struct lstat *l);
void statx_lstat(uint8_t *o, const struct lstat *l);
int sys_resolve_w(const char *guest, char *out, int follow);

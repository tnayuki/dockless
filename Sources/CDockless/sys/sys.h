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
#define ENETUNREACH_L 101  // Linux's number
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

#define OWNER_XATTR "dev.tnayuki.dockless.owner"
#define XC_SIZE 16384
#define MODE_XATTR "dev.tnayuki.dockless.mode"
#define ORIGIN_XATTR "dev.tnayuki.dockless.origin"  // a file copied up: the image's entry it came from (its inode, hex)
#define INO_XATTR "dev.tnayuki.dockless.ino"  // a name store's host object: its inode in the store (hex)
#define NS_GINO(i) ((uint64_t)(i) | (1ull << 48))  // a store's inode as the guest sees its number (apart from the image's)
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
#define EPOLLEXCLUSIVE (1u << 28)
#define EPOLLWAKEUP (1u << 29)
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
extern int (*dkl_anon_hook)(int fd);
extern void (*dkl_rights_hook)(int via, const char *to, const int *h, int n, int sent);
extern int dc_wanted;
int sync_file(int fd, const struct stat *st);
off_t seek_extent(int fd, off_t off, int whence);
void dir_rewound(int fd);  // sys/file.c: lseek(fd, 0, SEEK_SET) on a directory, its listing from the start
struct efds_entry {
  int rfd, wfd, sem, nonblock;
  int refs;      // host fds here standing for it: rfd, and those SCM_RIGHTS brought back (efd_adopt)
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
extern pthread_mutex_t nl_lock;
int lerr(int e);
int net_dest(int fd, struct sockaddr_storage *ss);
int64_t net_bind(int fd, struct sockaddr_storage *ss, socklen_t dl);
void any_to_loopback(struct sockaddr_storage *ss);
void net_view(int fd, struct sockaddr_storage *ss, int local);
void net_from(int fd, struct sockaddr_storage *ss, socklen_t *len);
void net_listening(int fd);
void net_asked(int fd, int on);
void net_connected(int fd, const struct sockaddr_storage *asked_to, const struct sockaddr_storage *to);
void net_tcp(FILE *f, int v6);
const char *sys_private_dir(void);
void dkl_test_proc_reset(void);
int proc_dir_ready(void);
dev_t proc_dev(dev_t dev, const char *path, int fd);
uint64_t proc_ino(dev_t dev, ino_t ino);
void proc_statfs(const char *path, int fd, uint64_t *out);
void proc_cleanup(void);
int sys_cpu_path(const char *name, char *out);
int sys_mm_path(const char *path, char *out);
int proc_begin(int populate);  // proc_dir there (0: not, or going): with populate, kept until proc_end
int proc_end(int result);
void remove_tree(const char *dir);
void cgroup_reset(void);  // sys/cgroup.c
int cgroup_made(void);
int resolv_path(char *out);
int adopt(const int *h, int n, int *g);
int host_fd(int fd);
int proc_path(const char *guest, char *out, int follow);
int proc_plain(const char *guest, char out[4096]);
int proc_up(const char *guest, char *out);
int read_only(const char *host);
int read_only_at(const char *host, const char *g);  // reached at guest path g
int read_only_found(const char *host);              // where the last walk found it
enum root_shm { ROOT_PATH, ROOT_OVERLAY, ROOT_EVENTS, ROOT_SHM_KINDS };
int root_shm_open(const char *dir, enum root_shm kind, int flags);
void root_shm_name(const char *dir, enum root_shm kind, char name[40]);  // the POSIX shared memory name of dir's kind
void dc_setup(void);
void sys_dc_invalidate(void);
int resolve_at(const char *base_host, const char *guest, char *out, int follow, int depth);
int sys_mount_path(const char *g, char *out);
int sys_path_plain(const char *g);  // no special path of resolve_at's
int sys_mount_point(const char *g);  // a mount's place, g itself
int sys_mount_top(const char *g);  // a bind's or a mounted store's place, g itself
#define MNT_TREE 1024  // (sys_guest_mount: a mounted name store's number above it, a bind's index below)
int sys_guest_mount(const char *g, int *ro);  // the innermost mount g is in (-1: root)
void sys_mount_net_file(const char *given);  // a -v's GUEST as given: /etc/hosts or /etc/resolv.conf the mount's
int sys_net_file_mounted(const char *g);
// an entry a call removes or renames: whether it is a mount's place (top; tid that mount), the mount its
// parent is in (pm, sys_guest_mount's) and its read-only (pro); exists and dir, from host when not known
struct mtop { int top, tid, pm, pro, known, exists, dir, err; const char *host; };  // (err: the walk to it failed)
void sys_lookup_note(const char *canon);  // (sys/overlay.c's lookup for at_path_w: in a bind, at canon)
void sys_lookup_place(const char *host, struct mtop *m);
void sys_place(const char *g, struct mtop *m);
int sys_busy_unlink(struct mtop *m, int dir);
int sys_busy_rename(struct mtop *a, struct mtop *b, int ta, int tb, unsigned fl);
int sys_last_dot(int dirfd, const char *guest);
int sys_parent_err(int dirfd, const char *guest);
int sys_slash_entry(int dirfd, const char *guest);
int sys_create_slash(int dirfd, const char *guest);
int sys_resolve(const char *guest, char *out, int follow);
int at_path(int dirfd, const char *guest, char *out, int follow);
int parent_fd(const char *path, const char **base);
int top_exists(const char *p);
int mkdir_nfa(const char *p, mode_t m);
int symlink_nfa(const char *t, const char *p);
ssize_t readlink_nfa(const char *p, char *buf, size_t n);
int tmpfs_truncate(int fd, off_t len, int allocate);
ssize_t tmpfs_splice_room(int fd, off_t offset, size_t len);
ssize_t tmpfs_write(int fd, const void *buf, size_t len, const struct iovec *iov, int n, off_t offset, int positioned);
void tmpfs_statfs(const char *path, int fd, uint64_t *out);
int tmpfs_holds(const char *path, int fd);  // a host path's or descriptor's file in a tmpfs mount
int truncate_nfa(const char *p, off_t len);
int fd_read_only(int fd);
int in_host_mount(const char *path, int fd);
int in_caller_mount(const char *path, int fd);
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
void owned_by_creator_in(const char *dir, int fd, int asked);
void guest_made_mode(const char *path, int fd, mode_t asked);
void setid_opened(int fd, int truncated);  // a non-root guest's write takes set-ID bits away (identity.c)
void setid_written(int fd);
void caps_given(uint64_t ino);  // (a store's inode just given security.capability)
void setid_truncated(const char *path);
uint32_t guest_mode(const struct stat *st, const char *path, int fd);
int set_mode(const char *path, int fd, mode_t m);
int stat_ns(const struct stat *s, struct lstat *l, const char *path, int fd);
void stat_d2l(const struct stat *s, struct lstat *l, const char *path, int fd);
extern __thread struct guest_idmap *sys_active_idmap;
void idmap_stat_to_vfs(struct lstat *l);
void idmap_export_stat(struct lstat *l);
void idmap_export_ids(uint32_t *uid, uint32_t *gid);
int idmap_creator_ids(uint32_t *uid, uint32_t *gid);
int perm_search_mapped(const char *dir, int real, const char *place);
int perm_link_mapped(const char *link, int real, const char *place);
int sys_stat_at(int dirfd, const char *gp, int flags, struct lstat *out, int *special);  // newfstatat's (dispatch.c)
int sys_readlink_at(int dirfd, const char *gp, char *out, size_t cap);  // readlinkat's (dispatch.c)
void sys_stage_prepare(const char *rootdir);
const char *sys_stage_path(int i);
const char *sys_stage_for(dev_t dev);
int sys_host_ours(const char *host);  // the root's or a mount's (path.c)
int64_t perm_gate(ctx_t *c);  // a call refused as Linux's permissions refuse it (perm.c)
uint32_t sys_perm_gen(void);  // owners' and modes' generation, and the paths' (path.c)
void sys_perm_changed(void);  // a chmod or a chown done
int perm_moves(int nr);  // whether call nr may change what perm.c has cached (perm.c)
size_t linux_dirent(char *dst, size_t space, uint64_t ino, uint64_t next, int type, const char *name);
int64_t do_getdents64(int fd, char *buf, size_t n);
int64_t do_splice(int in, int64_t *oi, int out, int64_t *oo, size_t len, unsigned flags);
int64_t sys_lease(int fd, int set, int type);
void epoll_fd_closed(int fd);
int epoll_host_close(int fd);  // close a host fd, notifying private named FIFO readers at the last writer
int epoll_replace_socket(int fd, int replacement);
void epoll_pipe_read(int fd, size_t n);
void epoll_created(int ep);  // (sys/event.c: a new epoll instance's serial)
int efd_flags(int fd, int set, int nonblock);  // (sys/event.c: an eventfd's or timerfd's F_GETFL, F_SETFL; -1: none)  // (sys/event.c: an fd gone from the epoll instances' interest lists)  // F_SETLEASE (set) and F_GETLEASE
int device_pipe(int fd);
int not_a_pipe(int fd);
int is_kqueue(int fd);  // an epoll instance, which fstat says is a FIFO (sys/event.c)
int one_pipe(int a, int b);  // two ends of one anonymous pipe
// tee (sys/tee.c): the bytes it took from a pipe, held for the pipe's readers
extern int ntees;                 // pipes a tee was used on
int64_t do_tee(int in, int out, size_t len, unsigned flags);
int tee_held(int fd);             // -1: none was used on fd's pipe
int64_t tee_read(int fd, const struct iovec *v, int n, int nonblock);  // -1000: likewise, read as any other
int tee_poll(struct pollfd *pf, unsigned n, int *any);
void tee_forget(int fd);
void epoll_tee_held(int fd);      // (sys/event.c)
int pipe_cap_set(int fd, uint32_t cap);
extern void (*dkl_tee_hook)(void);
void tee_created(int r, int w);
void tee_sending(int fd, int sent);
void tee_received(int fd);
int tee_resize(int fd, uint32_t cap);
int64_t tee_reserve(int fd, size_t len, int nonblock);
int64_t tee_finish(int fd, size_t reserved, char *buf, ssize_t n);
int pipe_bytes(int fd, int reserved);  // readable (or occupied) bytes at either end, -1 for other fds
uint64_t pipe_reader_key(int fd);
int64_t tee_write(int fd, const struct iovec *v, int n, size_t len, int nonblock, int all);
void epoll_pipe_space(int fd);
void pipe_cap_forget(int fd);
int64_t pipe_room(int fd, uint32_t cap, int nonblock, size_t len);
int64_t pipe_write_whole(int fd, const struct iovec *pv, int n, size_t len);
int pipe_writable(int fd);  // a pipe standing for a device (eventfd, a PCM, a GPU fence): its bytes the device's
int sockaddr_unnamed(const struct sockaddr_storage *ss, socklen_t dl);
int64_t do_getdents64_room(int fd, char *buf, size_t n, size_t room);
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
// A pathname bind retains its mount through ownership publication. The map is borrowed by the
// permission check and becomes the dispatch scope only after address conversion succeeds.
struct socket_binding {
  struct mount_entry *mount;
  struct guest_idmap *idmap;
  uint32_t uid, gid;
  uint64_t parent_dev, parent_ino;
  int locked, pinned_path;
};
void socket_bind_done(struct socket_binding *binding);
int64_t sockaddr_bind_l2d(const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t *dl, struct socket_binding *binding);
int64_t sockaddr_abs_bind(int fd, const void *la, socklen_t len, struct sockaddr_storage *ss, socklen_t dl);
void sockaddr_abs_forget(int fd);
int sockaddr_abs_send(int *h, int n, int cap);  // SCM_RIGHTS sending host fds h: their abstract names' lock files added
int sockaddr_abs_is(const struct sockaddr_un *u);
int inflight_sending(int via, struct msghdr *m, size_t cap, int *receipt);  // hold sockets and mounted descriptors until received
void inflight_sent(int receipt, struct msghdr *m, int sent);
int inflight_received(const int *fds, int n);
void rights_dropped(int fd, struct msghdr *m, int peek);
void sockaddr_d2l(struct sockaddr_storage *ss, socklen_t dl, void *la, uint32_t *llen);
int64_t so_opt(int set, int fd, int lv, int o, void *v, uint32_t len, uint32_t *lenp);
void so_new(int fd, int fam, int type, int proto);
int so_addrform(int fd);  // converted host socket's type, zero otherwise
void so_bound6(int fd, const struct sockaddr_in6 *a);
int so_disconnect4(int fd);
void so_addr4(int fd, struct sockaddr_storage *ss, socklen_t *len);
void so_mapped(int fd, struct sockaddr_storage *ss, socklen_t *len);
void so_unix_room(int fd, int fam, int type);
void so_accepted(int listener, int fd);
void so_listening(int fd);
void sun_done(void);
int memfd_made(int fd, const char *path);
void memfd_tmpfile(int fd, int mount, int excl, const char *dir);
int memfd_tmpfile_any(void);
int memfd_tmpfile_mount(int fd);
uint64_t memfd_tmpfile_used(int mount);
int memfd_tmpfile_name(int fd, const char *to);
int memfd_unnamed_at(const char *path, int fd);
void tmpfs_to_guest(int i, const char *host, char *out, size_t n);
void gm_print_base_tags(FILE *f, const char *path);  // propagation fields on startup mountinfo rows
int ov_node_now(const char *g, struct lstat *l);
void node_fd_note(int fd, const struct lstat *l, const char *guest);  // a device node's descriptor, the Mac's device behind it
void node_fd_copy(int to, int from);
void node_fd_clear(int fd);
int node_fd(int fd, struct lstat *l, char *guest, size_t n);
int node_fd_at(const struct stat *s, const char *path, int fd, struct lstat *l);  // the same of a descriptor, or /dev/fd/N
int memfd_mode_sealed(const struct stat *st, mode_t was, mode_t m);
void tmpfs_grown(int fd);  // a file grown by other than tmpfs_write: its mount counted again
void memfd_sending(int fd, int sent);
void memfd_received(int fd, const struct stat *st);
void memfd_closing(int fd);
void memfd_sweep(void);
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
int64_t guest_sockaddr_in(uint64_t addr, uint32_t len, struct sockaddr_storage *ss, socklen_t *dl);
int guest_sockaddr_out(uint64_t addr, uint32_t *len, struct sockaddr_storage *ss, socklen_t dl, uint32_t pid);
int nl_index(int fd);
void nl_request(int i, guest_io_t *io);
int64_t do_msg(int fd, struct lmsghdr *lm, int flags, int send);
void cork_closed(int fd);
// docker stats' network numbers (netcount.c): what an fd is to them, looked at without a lock
#define NET_FDS (1 << 20)
enum { NET_ETH0 = 1, NET_ASK = 2, NET_DGRAM = 4, NET_INET = 8, NET_OWN = 16 };  // its peer over eth0, or the container itself; a datagram one with none: each address asked
extern struct net_slot *net_counts;
extern uint8_t net_kinds[NET_FDS];
static inline int net_kind(int fd) { return net_counts && (unsigned)fd < NET_FDS ? net_kinds[fd] : 0; }
void net_count_new(int fd, int fam, int type, int proto);
void net_count_closed(int fd);
void net_count_copy(int from, int to);
void net_count_passed(int fd);
int net_count_connecting(int fd, const struct sockaddr_storage *asked, const struct sockaddr_storage *to);
void net_count_connected(int fd, int own, const struct sockaddr_storage *to, int64_t r);
void net_count_accepted(int fd, const struct sockaddr_storage *peer);
int net_away(const struct sockaddr_storage *ss);
int inet_port(const struct sockaddr_storage *ss);
int net_answering(int asked, const struct sockaddr_storage *to);
int net_sending(int fd, int away);
void net_sent(int fd, int64_t r);
void net_received(int fd, const struct sockaddr_storage *from, int lflags, int64_t r);
void net_count_call(int nr, const uint64_t *x, int64_t r);
int64_t cork_sendmsg(int fd, struct msghdr *m, int lflags, int counted);  // sendmsg with Linux's MSG_MORE; net_sending's answer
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
int exact_timer_arm(uint64_t ns);
void exact_timer_disarm(int kq);
// the image as a lower layer (index.c), the layers (overlay.c), its open files (vfd.c)
// xattrs_off: nentries struct idx_xattr, the entries' extended attributes in the string area, in their own
// section (an entry stays as a lookup reads it); 0 when no entry has any
struct idx_hdr { uint64_t magic; uint32_t nbuckets, nentries; uint64_t entries_off, buckets_off, children_off, strings_off, data_off, size, blobs_off; uint32_t nchildren, nblobs; uint64_t xattrs_off; };
// records of a name, its NUL, the value's length (a host uint32_t, unaligned) and the value (none: length 0)
struct idx_xattr { uint32_t off, len; };
struct idx_blob { char name[72]; };  // a layer's data file in layers/ (its diff id); "": the table's own
struct idx_ent { uint64_t hash; uint32_t path_off, path_len, link_off, link_len, child_start, child_count, name_off, blob; uint64_t data; struct lstat st; };
int idx_setup(void);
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
int64_t idx_getxattr(const struct idx_ent *e, const char *name, void *out, size_t n);
int64_t idx_listxattr(const struct idx_ent *e, char *out, size_t n);
struct nstore;
struct ns_xattr;
int idx_xattrs(const struct idx_ent *e, struct ns_xattr **xs, size_t *n);
int perm_read(const struct lstat *l);
int perm_overlay_entry(const struct lstat *parent, const struct lstat *entry, int moving);
int perm_connect(const char *path);  // a socket's file: 0, -EACCES (or a lookup's error)
int perm_connect_mapped(const char *path, const char *place);
int perm_bind_mapped(const char *path, struct socket_binding *binding);
int perm_xattr_write(const struct lstat *l, const char *name);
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
int ov_host_of(const struct ovr *o, int write, char *out);
void ov_made_dir(const char *h);
int ov_list(const char *c, size_t n, struct ov_dent **out, int *count);
int ov_lower_visible(const char *c, size_t n);
void ov_merged_stat(const char *c, size_t n, const struct stat *ust, struct lstat *l);
int ov_unlink(int dirfd, const char *guest, int dir);
int ov_rename(int fd1, const char *g1, int fd2, const char *g2, unsigned fl);
int ov_mount_point(const char *guest, int dir, size_t from);
// the upper layer as a name store (root holds names.db: sys/store.c); its stats' st_ino the store's inode
#include <dockless_store.h>
int sys_ns_on(void);
nstore *ov_ns(void);
void ov_ns_lstat(const struct stat *st, struct lstat *l);
void ns_mark(const char *hp, uint64_t ino);
uint64_t ov_ns_inode(const struct stat *st, const char *path, int fd);
uint64_t ov_ns_known(const struct stat *st);
int ov_ns_getattr(uint64_t ino, struct stat *st);
int ov_ns_getrow(uint64_t ino, struct stat *st);
int ov_ns_walk(const char *c, size_t n, uint64_t *ino);
int ov_ns_parent(const char *c, size_t n, uint64_t *pino, const char **name, size_t *nl);
extern __thread int ov_open_fl, ov_opened;
int ov_ns_make(const char *c, size_t n, uint32_t mode, uint32_t uid, uint32_t gid, uint64_t rdev, uint64_t data, const char *target, size_t tl, uint64_t *ino, char *hp);
int ov_ns_sock(const char *guest, char *host);
int ov_ns_sock_bound(void);
int ov_ns_host(const char *c, size_t n, char *hp, uint64_t *ino, struct ns_attr *a);
// stores mounted in root's tree (volumes): by guest path, by host path (a host object's), read-only
extern int ov_ntrees;
const char *ov_store_dir(int t);
int ov_ns_mount(const char *host, const char *g, int ro);
int ov_tree_of(const char *c, size_t n);
int ov_tree_point(const char *c, size_t n);
int ov_tree_ro(const char *c, size_t n);
int ov_tree_of_host(const char *host, int *ro);
int ov_tree_count(void);
const char *ov_tree_host(int t, int *ro);
const char *ov_tree_guest(int t);
extern mode_t ov_umask;  // the guest's umask (the store's entries are made with it)
int ov_ns_create_at(struct ovr *o, uint32_t mode, uint64_t rdev, const char *target, char *hp, uint64_t *ino);
int ov_ns_create(int dirfd, const char *guest, uint32_t mode, uint64_t rdev, const char *target, char *hp);
int ov_ns_entry(int dirfd, const char *guest, int follow, uint64_t *ino, struct stat *st);
int ov_ns_entry_of(const struct ovr *o, uint64_t *ino);
// extended attributes (xattr.c): what a value is read from (the image's entry e, a store's inode ino; neither:
// no place for any, nox a bind mount's file, which has none: EOPNOTSUPP), and what a change is made to
// (XT_LAYERS: the store's inode ino, the entry o names or up gives, copied up first; XT_HOST: a bind mount's
// file, EOPNOTSUPP; XT_NONE: none), its stat l as the guest sees it, ro in a read-only mount
// (XT_TMP: a tmpfs's file, by its host path hp or descriptor hfd, its attributes the host file's, under a prefix)
struct xsrc { const struct idx_ent *e; uint64_t ino; int nox; const char *hp; int hfd; };
enum { XT_NONE, XT_LAYERS, XT_HOST, XT_TMP };
struct xtgt {
  int kind, ro;
  uint64_t ino;
  const struct ovr *o;
  int (*up)(struct xtgt *t, uint64_t *ino);
  void *ctx;
  const struct idx_ent *e;  // the image's entry, while not copied up
  const char *hp;           // XT_TMP: the host path (NULL: hfd's)
  int hfd;
  struct lstat l;
  char canon[4096];
};
int64_t sys_xattr_answer(int get, int overlay, const struct xsrc *s, const struct lstat *l, uint64_t name_va, uint64_t buf, uint64_t size);
int sys_xattr_args(int set, uint64_t name_va, uint64_t val_va, uint64_t size, uint64_t flags, char name[257], uint8_t **v);
int sys_xattr_root_own(uint64_t ino);
int sys_xattr_kept(const char *n);
int64_t sys_xattr_apply(int set, struct xtgt *t, const char *name, uint8_t *v, size_t n, int flags);
int sys_overlay_attr(const char *name);
int64_t sys_xattr_path(int nr, const char *gp, const uint64_t *x, int overlay);
int64_t sys_xattr_fd(int nr, int h, const uint64_t *x);
int stat_host(int fd, const char *path, struct stat *st);
void ov_upper_lstat(const struct ovr *o, struct lstat *l);
const char *sys_mount_guest(int i);
extern __thread const char *dkl_cwd, *dkl_gcwd;
int sys_root_args(sys_args_t *args, int nr, const uint64_t *x);  // sys/chroot.c
uint64_t perm_who(int real);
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
int statx_lstat(uint64_t addr, const struct lstat *l, unsigned mount_id);
int64_t handle_out(uint64_t va, uint64_t id_va, int unique, const struct lstat *l, unsigned mount_id);
int sys_resolve_w(const char *guest, char *out, int follow);

int tmpfs_guest_add(const char *host, const char *guest, uint64_t limit);
void gm_place(int h, const char *g);
void gm_move_place(int h, const char *from, const char *to);

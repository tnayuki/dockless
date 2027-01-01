#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/keyctl.h>
#include <linux/futex.h>
#include <linux/fs.h>
#include <pthread.h>
#include <sched.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char base[] = "/tmp/dockless-fs-XXXXXX";
static char shared_dir[128], private_dir[128], mount_dir[128], jail_dir[128];
static pthread_barrier_t stage;
static _Atomic int worker_tid;

static void check(int ok, const char *what) {
  if (!ok) { fprintf(stderr, "%s: %s\n", what, strerror(errno)); exit(1); }
}
static void sync_stage(void) {
  int result = pthread_barrier_wait(&stage);
  check(result == 0 || result == PTHREAD_BARRIER_SERIAL_THREAD, "barrier");
}
static void cwd_is(const char *want) {
  char got[256];
  check(getcwd(got, sizeof got) != NULL, "getcwd");
  if (strcmp(got, want)) { fprintf(stderr, "cwd expected %s, got %s\n", want, got); exit(1); }
}
static void link_is(const char *path, const char *want) {
  char got[256];
  ssize_t len = readlink(path, got, sizeof got - 1);
  check(len >= 0, path);
  got[len] = 0;
  if (strcmp(got, want)) { fprintf(stderr, "%s expected %s, got %s\n", path, want, got); exit(1); }
}
static void mode_is(const char *path, mode_t want) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0666);
  check(fd >= 0, "create file under umask");
  struct stat st;
  check(!fstat(fd, &st), "stat file under umask");
  close(fd);
  if ((st.st_mode & 0777) != want) { fprintf(stderr, "%s expected mode %03o, got %03o\n", path, want, st.st_mode & 0777); exit(1); }
}
static void wait_ok(pid_t pid, const char *what) {
  int status;
  check(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, what);
}
static void *nested_thread(void *unused) {
  (void)unused;
  cwd_is(mount_dir);
  check(umask(0027) == 0002, "nested pthread inherits private umask");
  check(!chdir(".."), "nested pthread changes shared private cwd");
  cwd_is(base);
  return NULL;
}
// Musl's public clone wrapper refuses CLONE_THREAD and CHILD_CLEARTID on purpose.
// This probe uses its static syscall trampoline directly, with an explicit child stack.
extern int __clone(int (*entry)(void *), void *stack, int flags, void *arg, void *ptid, void *tls, void *ctid);
struct thread_clone {
  int ready[2], release[2];
  _Atomic int tid;
};
static int raw_thread(void *opaque) {
  struct thread_clone *sync = opaque;
  cwd_is(private_dir);
  check(umask(0066) == 0002, "CLONE_THREAD without CLONE_FS inherits mask");
  check(!chdir(shared_dir), "raw thread's independent cwd");
  mode_is("raw-thread-file", 0600);
  check(write(sync->ready[1], "x", 1) == 1, "raw thread ready");
  char byte;
  check(read(sync->release[0], &byte, 1) == 1, "raw thread release");
  cwd_is(shared_dir);
  syscall(SYS_exit, 0);
  return 0;
}
static void thread_clone_without_fs(void) {
  struct thread_clone sync;
  check(!pipe(sync.ready) && !pipe(sync.release), "raw thread pipes");
  atomic_init(&sync.tid, 0);
  size_t size = 1 << 20;
  void *stack = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  check(stack != MAP_FAILED, "raw thread stack");
  int flags = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_FILES |
              CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
  int result = __clone(raw_thread, (char *)stack + size, flags, &sync, &sync.tid, NULL, &sync.tid);
  if (result < 0) errno = -result;
  check(result > 0, "CLONE_THREAD without CLONE_FS from private context");
  char byte;
  check(read(sync.ready[0], &byte, 1) == 1, "wait raw thread");
  cwd_is(private_dir);
  check(umask(0002) == 0002, "raw thread did not change creator's umask");
  check(write(sync.release[1], "x", 1) == 1, "release raw thread");
  int tid;
  while ((tid = atomic_load(&sync.tid)) != 0) {
    struct timespec timeout = {2, 0};
    long rc = syscall(SYS_futex, &sync.tid, FUTEX_WAIT, tid, &timeout, NULL, 0);
    check(rc == 0 || errno == EAGAIN || errno == EINTR, "raw thread exit clears TID");
  }
  munmap(stack, size);
  close(sync.ready[0]); close(sync.ready[1]); close(sync.release[0]); close(sync.release[1]);
}
static void *filesystem_thread(void *unused) {
  (void)unused;
  atomic_store(&worker_tid, (int)syscall(SYS_gettid));
  cwd_is(base);
  check(!chdir(shared_dir), "shared thread chdir");
  check(umask(0077) == 0022, "shared thread changes umask");
  sync_stage();             // before unshare: all tasks share fs_struct
  sync_stage();
  check(!unshare(CLONE_FS), "pthread unshare(CLONE_FS)");
  cwd_is(shared_dir);
  check(!chdir(private_dir) && umask(0002) == 0077, "private cwd and umask");
  mode_is("private-file", 0664);
  link_is("/proc/self/cwd", shared_dir);
  link_is("/proc/thread-self/cwd", private_dir);
  char thread_cwd[128];
  snprintf(thread_cwd, sizeof thread_cwd, "/proc/self/task/%d/cwd", atomic_load(&worker_tid));
  link_is(thread_cwd, private_dir);
  int cwd_fd = open(thread_cwd, O_DIRECTORY | O_RDONLY);
  check(cwd_fd >= 0, "open private thread cwd through proc");
  int file = openat(cwd_fd, "proc-cwd-file", O_WRONLY | O_CREAT | O_EXCL, 0666);
  check(file >= 0, "open relative to private proc cwd fd");
  close(file); close(cwd_fd);
  check(!access("proc-cwd-file", F_OK), "proc cwd fd names private filesystem");
  thread_clone_without_fs();
  sync_stage();             // after unshare: main must retain its cwd and umask
  sync_stage();
  char renamed[128];
  snprintf(renamed, sizeof renamed, "%s/private-renamed", base);
  cwd_is(renamed);
  link_is(thread_cwd, renamed);
  mode_is("relative-after-rename", 0664);
  check(!unshare(CLONE_NEWNS), "pthread unshare(CLONE_NEWNS)");
  cwd_is(renamed);
  check(umask(0002) == 0002, "new mount namespace retains private umask");
  check(!mount("tmpfs", mount_dir, "tmpfs", 0, "size=64k"), "mount private tmpfs");
  check(!chdir(mount_dir), "private mounted cwd");
  mode_is("mount-file", 0664);
  pid_t child = fork();
  check(child >= 0, "fork from private filesystem thread");
  if (!child) {
    cwd_is(mount_dir);
    check(!access("mount-file", F_OK), "fork inherited mount namespace");
    mode_is("fork-file", 0664);
    _exit(0);
  }
  wait_ok(child, "fork inherited filesystem result");
  check(!access("fork-file", F_OK), "fork writes visible in inherited mount");
  pthread_t nested;
  check(!pthread_create(&nested, NULL, nested_thread, NULL), "pthread in private filesystem");
  check(!pthread_join(nested, NULL), "join nested pthread");
  cwd_is(base);
  check(umask(0027) == 0027, "nested pthread shares private umask");
  sync_stage();             // private mount must remain inaccessible from main
  sync_stage();
  char hold[256], moved[256];
  snprintf(hold, sizeof hold, "%s/hold", mount_dir);
  snprintf(moved, sizeof moved, "%s/moved", mount_dir);
  check(!mkdir(hold, 0755) && !chdir(hold), "private mounted cwd shared spelling");
  sync_stage();
  check(!rename(hold, moved), "rename only private mounted cwd");
  cwd_is(moved);
  mode_is("worker-only", 0640);
  sync_stage();
  sync_stage();
  check(!chroot(jail_dir) && !chdir("/"), "private thread chroot");
  cwd_is("/");
  mode_is("/inside-jail", 0640);
  child = fork();
  check(child >= 0, "fork after thread chroot");
  if (!child) { cwd_is("/"); check(!access("/inside-jail", F_OK), "fork inherited root"); _exit(0); }
  wait_ok(child, "fork inherited root result");
  sync_stage();             // root of main thread remains unchanged
  sync_stage();
  cwd_is("/");
  check(!access("/inside-jail", F_OK), "private root follows rename by main");
  return NULL;
}
static void filesystem(void) {
  check(umask(0022) <= 0777, "initial umask");
  check(mkdtemp(base) != NULL, "create filesystem test root");
  snprintf(shared_dir, sizeof shared_dir, "%s/shared", base);
  snprintf(private_dir, sizeof private_dir, "%s/private", base);
  snprintf(mount_dir, sizeof mount_dir, "%s/mount", base);
  snprintf(jail_dir, sizeof jail_dir, "%s/jail", base);
  check(!mkdir(shared_dir, 0777) && !mkdir(private_dir, 0777) && !mkdir(mount_dir, 0777) && !mkdir(jail_dir, 0777), "prepare directories");
  check(!chdir(base), "initial cwd");
  check(!pthread_barrier_init(&stage, NULL, 2), "initialize barrier");
  pthread_t worker;
  check(!pthread_create(&worker, NULL, filesystem_thread, NULL), "create filesystem pthread");
  sync_stage();
  cwd_is(shared_dir);
  mode_is("shared-file", 0600);
  sync_stage();
  sync_stage();
  cwd_is(shared_dir);
  mode_is("main-private-file", 0600);
  char renamed[128];
  snprintf(renamed, sizeof renamed, "%s/private-renamed", base);
  check(!rename(private_dir, renamed), "rename privately owned cwd from main thread");
  sync_stage();
  sync_stage();
  cwd_is(shared_dir);
  char marker[256];
  snprintf(marker, sizeof marker, "%s/mount-file", mount_dir);
  check(access(marker, F_OK) == -1 && errno == ENOENT, "private tmpfs hidden from main thread");
  check(umask(0077) == 0077, "main umask unchanged by private thread");
  sync_stage();
  check(!mount("tmpfs", mount_dir, "tmpfs", 0, "size=64k"), "main thread's separate tmpfs");
  char hold[256]; snprintf(hold, sizeof hold, "%s/hold", mount_dir);
  check(!mkdir(hold, 0755) && !chdir(hold), "main mounted cwd with same spelling");
  sync_stage();
  sync_stage();
  cwd_is(hold);
  check(access("worker-only", F_OK) == -1 && errno == ENOENT, "private rename does not affect other mount view");
  check(!chdir(shared_dir) && !umount(mount_dir), "leave main tmpfs");
  sync_stage();
  sync_stage();
  cwd_is(shared_dir);
  snprintf(marker, sizeof marker, "%s/inside-jail", jail_dir);
  check(!access(marker, F_OK), "main thread root unchanged after worker chroot");
  check(access("/inside-jail", F_OK) == -1 && errno == ENOENT, "main root does not follow private chroot");
  char moved_jail[128], thread_root[128];
  snprintf(moved_jail, sizeof moved_jail, "%s/jail-moved", base);
  snprintf(thread_root, sizeof thread_root, "/proc/self/task/%d/root", atomic_load(&worker_tid));
  link_is(thread_root, jail_dir);
  check(!rename(jail_dir, moved_jail), "rename worker's private root");
  link_is(thread_root, moved_jail);
  sync_stage();
  check(!pthread_join(worker, NULL), "join filesystem pthread");
  check(!pthread_barrier_destroy(&stage), "destroy barrier");
  check(!chdir("/"), "restore original cwd");
  umask(0022);
  puts("thread filesystem state and mount namespace passed");
}
struct process_clone {
  char first[128], second[128];
  int ready[2], advance[2];
};
static int shared_fs_child(void *opaque) {
  struct process_clone *sync = opaque;
  close(sync->ready[0]); close(sync->advance[1]);
  cwd_is(sync->first);
  check(!chdir(sync->second) && umask(0002) == 0077, "CLONE_FS child updates caller's cwd and umask");
  check(write(sync->ready[1], "x", 1) == 1, "CLONE_FS child ready");
  char byte;
  check(read(sync->advance[0], &byte, 1) == 1, "directory exchange complete");
  cwd_is(sync->first);
  check(umask(0002) == 0027, "CLONE_FS child sees parent update");
  mode_is("shared-relative-after-exchange", 0664);
  check(!unshare(CLONE_FS), "child detaches from cross-process fs");
  check(!chdir(shared_dir) && umask(0077) == 0002, "detached child modifies its own cwd and mode");
  check(write(sync->ready[1], "x", 1) == 1, "child detached");
  return 0;
}
static void process_clone_sharing(void) {
  struct process_clone sync;
  snprintf(sync.first, sizeof sync.first, "%s/clone-first", base);
  snprintf(sync.second, sizeof sync.second, "%s/clone-second", base);
  check(!mkdir(sync.first, 0755) && !mkdir(sync.second, 0755), "prepare CLONE_FS directories");
  check(!chdir(sync.first), "CLONE_FS initial cwd"); umask(0077);
  check(!pipe(sync.ready) && !pipe(sync.advance), "CLONE_FS pipes");
  size_t size = 1 << 20;
  void *stack = malloc(size);
  check(stack != NULL, "CLONE_FS child stack");
  pid_t child = clone(shared_fs_child, (char *)stack + size, CLONE_FS | SIGCHLD, &sync);
  check(child > 0, "CLONE_FS without CLONE_THREAD");
  close(sync.ready[1]); close(sync.advance[0]);
  char byte;
  check(read(sync.ready[0], &byte, 1) == 1, "CLONE_FS child updates available");
  cwd_is(sync.second);
  check(umask(0027) == 0002, "CLONE_FS parent sees child update");
  check(!syscall(SYS_renameat2, AT_FDCWD, sync.first, AT_FDCWD, sync.second, RENAME_EXCHANGE), "exchange shared cwd directories");
  cwd_is(sync.first);
  check(write(sync.advance[1], "x", 1) == 1, "CLONE_FS directory exchange published");
  check(read(sync.ready[0], &byte, 1) == 1, "CLONE_FS child detached");
  cwd_is(sync.first);
  check(umask(0002) == 0002, "detached child does not change parent's mask");
  wait_ok(child, "CLONE_FS child result");
  check(!access("shared-relative-after-exchange", F_OK), "exchange-followed relative file");
  mode_is("parent-after-child-exit", 0664);
  close(sync.ready[0]); close(sync.advance[1]); free(stack);
  check(!chdir("/"), "restore process cwd"); umask(0022);
  puts("CLONE_FS sharing across processes and directory exchange passed");
}
struct abandoned_fs { char path[128]; int go[2], done[2]; };
static int shared_orphan(void *opaque) {
  struct abandoned_fs *sync = opaque;
  close(sync->go[1]); close(sync->done[0]);
  char byte;
  check(read(sync->go[0], &byte, 1) == 1, "original fs owner exited");
  cwd_is(sync->path);
  mode_is("orphan-file", 0660);
  check(write(sync->done[1], "x", 1) == 1, "orphan retained filesystem");
  return 0;
}
static void owner_exit(void) {
  struct abandoned_fs sync;
  snprintf(sync.path, sizeof sync.path, "%s/owner-exit", base);
  check(!mkdir(sync.path, 0755), "prepare original fs owner cwd");
  check(!pipe(sync.go) && !pipe(sync.done), "orphan fs pipes");
  check(!prctl(PR_SET_CHILD_SUBREAPER, 1), "reap cloned orphan");
  pid_t owner = fork();
  check(owner >= 0, "fork original fs owner");
  if (!owner) {
    close(sync.go[1]); close(sync.done[0]);
    check(!chdir(sync.path), "owner's cwd"); umask(0006);
    size_t size = 1 << 20; void *stack = malloc(size);
    check(stack != NULL, "orphan clone stack");
    pid_t orphan = clone(shared_orphan, (char *)stack + size, CLONE_FS | SIGCHLD, &sync);
    check(orphan > 0, "orphan shares original process fs");
    check(write(sync.done[1], &orphan, sizeof orphan) == sizeof orphan, "publish orphan PID");
    _exit(0);
  }
  close(sync.go[0]); close(sync.done[1]);
  pid_t orphan;
  check(read(sync.done[0], &orphan, sizeof orphan) == sizeof orphan, "read orphan PID");
  wait_ok(owner, "original fs owner exited and reaped");
  check(write(sync.go[1], "x", 1) == 1, "release orphan after original owner reaped");
  char byte;
  check(read(sync.done[0], &byte, 1) == 1, "orphan retained shared filesystem");
  wait_ok(orphan, "reap shared fs orphan");
  close(sync.go[1]); close(sync.done[0]);
  puts("CLONE_FS lifetime after owner's exit passed");
}
static void shutdown_socket(void) {
  int fd[2];
  check(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd), "unix socketpair");
  check(!close(fd[1]), "close peer");
  check(!shutdown(fd[0], SHUT_RDWR), "unix shutdown after peer close");
  check(shutdown(fd[0], 3) == -1 && errno == EINVAL, "reject invalid shutdown mode");
  close(fd[0]);
  puts("AF_UNIX shutdown after peer close passed");
}
static long ring_id(void) { return syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, (long)KEY_SPEC_SESSION_KEYRING, 0L); }
static void ring_description(long id, const char *perm) {
  char desc[256];
  long len = syscall(SYS_keyctl, KEYCTL_DESCRIBE, id, desc, sizeof desc);
  check(len > 0 && len <= (long)sizeof desc && desc[len - 1] == 0, "describe session keyring");
  char want[128];
  snprintf(want, sizeof want, "keyring;0;0;%s;dockless-fs-test", perm);
  if (strcmp(desc, want)) { fprintf(stderr, "keyring description expected %s, got %s\n", want, desc); exit(1); }
}
static void keyring(const char *program) {
  long id = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, "dockless-fs-test");
  check(id > 0 && ring_id() == id, "create named session keyring");
  ring_description(id, "3f030000");
  check(!syscall(SYS_keyctl, KEYCTL_SETPERM, id, 0x3f010000L), "set keyring permissions");
  ring_description(id, "3f010000");
  pid_t child = fork();
  check(child >= 0, "fork keyring");
  if (!child) {
    check(ring_id() == id, "fork inherited session keyring");
    ring_description(id, "3f010000");
    char serial[32]; snprintf(serial, sizeof serial, "%ld", id);
    char *args[] = {(char *)program, "--verify-ring", serial, NULL};
    execv(args[0], args);
    check(0, "exec with session keyring");
  }
  wait_ok(child, "exec inherited session keyring result");
  child = fork();
  check(child >= 0, "fork anonymous keyring");
  if (!child) {
    long different = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL);
    check(different > 0 && different != id && ring_id() == different, "new child session keyring");
    _exit(0);
  }
  wait_ok(child, "anonymous keyring result");
  check(ring_id() == id, "parent keyring unchanged by child");
  check(!syscall(SYS_keyctl, KEYCTL_SETPERM, id, 0x01000000L), "restrict keyring to view");
  ring_description(id, "01000000");
  check(syscall(SYS_keyctl, KEYCTL_SETPERM, id, 0x3f010000L) == -1 && errno == EACCES, "keyring permission prevents setattr");
  puts("session keyring and permissions passed");
}
int main(int argc, char **argv) {
  if (argc == 3 && !strcmp(argv[1], "--verify-ring")) {
    long id = strtol(argv[2], NULL, 10);
    check(ring_id() == id, "exec inherited session keyring");
    ring_description(id, "3f010000");
    return 0;
  }
  filesystem();
  process_clone_sharing();
  owner_exit();
  shutdown_socket();
  keyring(argv[0]);
  return 0;
}

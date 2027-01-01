// Test-only SPI (include/dockless_testing.h): sys/'s state reset between tests, and a system call made
// the way vm/ passes one on. Nothing in dockless calls these.
#include "sys.h"
#include <dockless_testing.h>

int dkl_test_root_open(const char *dir, int kind, int create) {
  if (kind < ROOT_PATH || kind > ROOT_EVENTS) return -1;
  return root_shm_open(dir, kind, O_RDWR | (create ? O_CREAT : 0));
}

pid_t dkl_test_dead_pid(void) {
  pid_t pid = fork();
  if (!pid) _exit(0);
  return pid < 0 ? -1 : waitpid(pid, NULL, 0);
}

void dkl_test_reset(const char *r, const char *private_dir) {
  dkl_test_path_reset();
  dkl_test_net_reset();
  memset(&ids_global, 0, sizeof ids_global);
  memset(sys_caps(), 0, sizeof *sys_caps());
  cgroup_set_writable(0);
  sys_perm_changed();  // (a new root: what perm.c remembers of another's paths goes)
  dkl_ids_cur = NULL;
  __atomic_store_n(&ids_pflags()->undumpable, 0, __ATOMIC_RELAXED);  // (a test before changed its ids: dumpable again)
  sys_set_hostname("");
  dkl_exe_guest[0] = 0;
  dkl_test_proc_reset();
  dkl_proc_hook = NULL;
  sys_set_private_dir(private_dir);
  sys_init(r, "/dockless");
  dkl_cwd = NULL;
}

static char test_cwd[4096];
void dkl_test_set_cwd(const char *host) {
  if (!host) { dkl_cwd = NULL; return; }
  strlcpy(test_cwd, host, sizeof test_cwd);
  dkl_cwd = test_cwd;  // (static: a thread a later test runs on never holds a dangling one)
}
void dkl_test_set_exe(const char *guest) { strlcpy(dkl_exe_guest, guest, sizeof dkl_exe_guest); }

// the name dc_setup gives the root's shared generation
void dkl_test_dc_unlink(void) {
  uint64_t h = 1469598103934665603ull;
  for (const char *s = root; *s; s++) h = (h ^ (uint8_t)*s) * 1099511628211ull;
  char name[40];
  snprintf(name, sizeof name, "/dkl.%016llx", (unsigned long long)h);
  shm_unlink(name);
}

void dkl_test_overlay_open(const char *lower) {
  sys_set_lower(lower);
  ov_setup();
}

int64_t dkl_test_syscall_fds(int nr, uint8_t mask, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
  ctx_t c = {0};
  struct pollfd *saved_pollfds = sys_pollfds;
  if (nr == 73) sys_pollfds = (struct pollfd *)a0;  // already host fds, as vm_syscall passes them
  c.x[0] = a0; c.x[1] = a1; c.x[2] = a2; c.x[3] = a3; c.x[4] = a4; c.x[5] = a5; c.x[8] = (uint64_t)nr;
  guest_io_t io;
  sys_args_t args;
  int err = io_plan(NULL, nr, c.x, &io);
  if (!err) err = sys_prepare_args(&args, nr, c.x);
  if (err) c.x[0] = (uint64_t)err;
  else { c.args = &args; c.io = &io; sys_dispatch_fds(&c, mask); }
  guest_io_done(&io, (int64_t)c.x[0]);
  sys_pollfds = saved_pollfds;
  return (int64_t)c.x[0];
}

int64_t dkl_test_syscall(int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
  return dkl_test_syscall_fds(nr, 0, a0, a1, a2, a3, a4, a5);
}

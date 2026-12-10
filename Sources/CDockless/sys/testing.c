// Test-only SPI (include/dockless_testing.h): sys/'s state reset between tests, and a system call made
// the way vm/ passes one on. Nothing in dockless calls these.
#include "sys.h"
#include <dockless_testing.h>

void dkl_test_reset(const char *r, const char *private_dir) {
  dkl_test_path_reset();
  dkl_test_net_reset();
  memset(&ids_global, 0, sizeof ids_global);
  memset(sys_caps(), 0, sizeof *sys_caps());
  sys_perm_changed();  // (a new root: what perm.c remembers of another's paths goes)
  dkl_ids_cur = NULL;
  sys_set_hostname("");
  dkl_exe_guest[0] = 0;
  proc_dir[0] = 0;  // (made again, under private_dir, when a /proc file is first asked for)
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

int64_t dkl_test_syscall(int nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
  ctx_t c = {0};
  c.x[0] = a0; c.x[1] = a1; c.x[2] = a2; c.x[3] = a3; c.x[4] = a4; c.x[5] = a5; c.x[8] = (uint64_t)nr;
  int64_t denied = perm_gate(&c);  // (as sys_dispatch_fds judges it first)
  if (denied) return denied;
  if (perm_moves(nr)) sys_perm_changed();
  sys_dispatch(&c);
  if (perm_moves(nr)) sys_perm_changed();
  return (int64_t)c.x[0];
}

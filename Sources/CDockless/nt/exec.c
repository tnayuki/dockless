// docker exec in a Windows container: a process the container's engine makes, as NtCreateUserProcess makes one,
// beside the container's first. The engine (--accept-execs) listens on the socket a Linux container's engine
// listens on (vm/exec.c: its path, its protocol), and its client (`dockless run --exec ROOT ARGV`) is the same:
// it hands the engine its stdin, stdout and stderr with the command, its environment and its working directory
// (a C: path, '=' before it). The process is the container's like the rest: C:, the host name, the registry and
// the token the first process's (or --user's, which its client sends where a Linux exec's
// ids are), the kernel's objects the others'. Its
// environment is a logon's with the request's set over it, as the first process's is. The engine tells the
// client its process id, then its exit code (its low byte, as a wait status's: the client's exit code); a
// signal the client is sent ends the process, as a terminal's Ctrl-C ends a console program with no handler.
// It ends with the container, as an exec does.
#include "nt.h"
#include "../internal.h"
#include "../exec_protocol.h"
#include <poll.h>
#include <sys/socket.h>

static struct nt_task *first;  // the container's first process: what an exec's is made as

// nt_load's arguments for the request: its working directory, a process id, its environment, its command
static char **arguments(const struct exec_request *req, uint64_t pid, int *n) {
  int argc = 0, envc = 0;
  while (req->argv[argc]) argc++;
  while (req->envp && req->envp[envc]) envc++;
  char **a = calloc((size_t)(2 * envc + argc + 7), sizeof *a), num[32];
  if (!a) return NULL;
  int k = 0;
  if (req->cwd[0] == '=' && req->cwd[1]) {
    a[k++] = strdup("--cwd");
    a[k++] = strdup(req->cwd + 1);
  }
  if (*req->ids && !strchr(req->ids, ':')) {  // (as given: a Linux exec's, "0:0:...", without --user)
    a[k++] = strdup("--user");
    a[k++] = strdup(req->ids);
  }
  snprintf(num, sizeof num, "%#llx", (unsigned long long)pid);
  a[k++] = strdup("--pid");
  a[k++] = strdup(num);
  for (int i = 0; i < envc; i++) {
    a[k++] = strdup("--setenv");
    a[k++] = strdup(req->envp[i]);
  }
  for (int i = 0; i < argc; i++) a[k++] = strdup(req->argv[i]);
  *n = k;
  return a;
}

static void *serve(void *arg) {
  int c = (int)(intptr_t)arg, one = 1;
  uid_t u;
  gid_t g;
  setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
  struct exec_request req;
  if (getpeereid(c, &u, &g) || u != getuid() || exec_read_request(c, &req)) {
    close(c);
    return NULL;
  }
  uint32_t err = 0;
  int n = 0;
  nt_lock();
  uint64_t pid = nt_new_id();
  nt_new_id();  // (its first thread's)
  char **argv = first ? arguments(&req, pid, &n) : NULL;
  nt_proc *pr = argv ? nt_spawn(first, argv, n, req.fds, NULL, 0, pid, NULL, &err) : NULL;
  nt_unlock();
  if (!pr) {
    // (nt_load said why on its stderr, the exec's): 127 as Docker's for a program not found, which is what it
    // mostly is
    dprintf(req.fds[2], "dockless: exec: %s: cannot start (%#x)\n", req.argv[0], err);
    exec_send_record(c, 'e', err == 0xc0000142u ? 127 : 126);
    goto out;
  }
  exec_send_record(c, 'p', (int32_t)pid);
  // till it ends: what the client sends meanwhile (each a record: an op and a number) read, a signal ending it
  struct dkl_xrec rec;
  size_t have = 0;
  int reading = 1;
  for (;;) {
    nt_lock();
    int done = pr->done;
    nt_unlock();
    if (done) break;
    struct pollfd pf = {.fd = c, .events = POLLIN};
    if (!reading || poll(&pf, 1, 200) <= 0) {
      if (!reading) usleep(200000);
      continue;
    }
    ssize_t k = read(c, (char *)&rec + have, sizeof rec - have);
    if (k <= 0) { reading = 0; continue; }  // (the client gone: the process runs on, as a docker exec's)
    if ((have += (size_t)k) < sizeof rec) continue;
    have = 0;
    if ((rec.op == 's' && rec.v) || rec.op == 'h') {  // (as the console's close or Ctrl-C: STATUS_CONTROL_C_EXIT)
      nt_lock();
      nt_proc_kill(pr, 0xc000013au);
      nt_unlock();
    }
  }
  nt_lock();
  uint32_t status = pr->status;
  nt_proc_put(pr);
  nt_unlock();
  exec_send_record(c, 'x', (int32_t)((status & 0xff) << 8));
out:
  close(c);
  exec_dispose_request(&req);
  return NULL;
}

static void *accepting(void *arg) {
  int s = (int)(intptr_t)arg;
  for (;;) {
    int c = accept(s, NULL, NULL);
    if (c < 0 && (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM)) { usleep(100000); continue; }
    if (c < 0) { if (errno == EINTR || errno == ECONNABORTED) continue; return NULL; }
    fcntl(c, F_SETFD, FD_CLOEXEC);
    pthread_t th;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 1 << 20);
    if (pthread_create(&th, &at, serve, (void *)(intptr_t)c)) close(c);
    pthread_attr_destroy(&at);
  }
}

// with --accept-execs, once the first process is loaded (its template set): execs taken on the socket, bound before the
// sandbox (run.c)
void nt_exec_start(struct nt_task *f) {
  first = f;
  if (vm_exec_fd() < 0) return;
  pthread_t th;
  if (!pthread_create(&th, NULL, accepting, (void *)(intptr_t)vm_exec_fd())) pthread_detach(th);
}

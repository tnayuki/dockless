// Processes: every Windows process of the container runs in this engine, as its first one does, each with an
// address space of its own (an mm) and its NT state (its handles, its memory's allocations). One a process makes
// (NtCreateUserProcess) gets a host thread for its first thread, which loads it (nt_load, given what a program
// named on the command line is given: its command line, directory and environment) and runs it. The kernel's
// objects (the named ones, pipes) are the engine's, so the processes see each other's. One made suspended
// starts when its first thread is resumed.
#include "nt.h"
#include "../sys/sys.h"

static nt_proc *nt_procs;  // every process, running or kept for its handles

nt_proc *nt_proc_add(uint64_t pid, struct nt_task *nt) {
  nt_proc *p = calloc(1, sizeof *p);
  if (!p) return NULL;
  p->refs = 1;  // (its own, while it runs)
  p->pid = pid;
  p->nt = nt;
  p->next = nt_procs;
  nt_procs = p;
  return p;
}

nt_proc *nt_proc_of(uint64_t pid) {
  for (nt_proc *p = nt_procs; p; p = p->next)
    if (p->pid == pid && p->nt && !p->done) return p;
  return NULL;
}

// a thread of any of the engine's processes, by its id (a message's sender's, which NtAlpcOpenSenderThread opens)
nt_thread *nt_thread_anywhere(uint64_t tid) {
  for (nt_proc *p = nt_procs; p; p = p->next)
    if (p->nt && !p->done)
      for (int k = 0; k < p->nt->nthreads; k++)
        if (p->nt->threads[k]->tid == tid && !p->nt->threads[k]->done) return p->nt->threads[k];
  return NULL;
}

// (nt_big held) a running thread of each of the container's processes (first, the first's, and the others not
// the services') kicked out of its code, to look at what it is to do between blocks (nt/thread.c's events)
static void kick_one(struct nt_task *nt) {
  if (!nt || nt->system) return;
  for (int k = 0; k < nt->nthreads; k++) {
    nt_thread *th = nt->threads[k];
    if (th->t && !th->done && !th->t->dead) { kick(th->t); return; }
  }
}
void nt_kick_each(struct nt_task *first) {
  kick_one(first);
  for (nt_proc *p = nt_procs; p; p = p->next)
    if (!p->done) kick_one(p->nt);
}

int nt_procs_running(void) {
  int n = 0;
  for (nt_proc *p = nt_procs; p; p = p->next) n += p->nt && !p->done && p->nt->child;
  return n;
}

void nt_proc_put(nt_proc *p) {
  if (--p->refs > 0) return;
  for (nt_proc **q = &nt_procs; *q; q = &(*q)->next)
    if (*q == p) { *q = p->next; break; }
  if (p->argv) {
    for (int i = 0; i < p->argc; i++) free(p->argv[i]);
    free(p->argv);
  }
  free(p);
}

// a process ended by another (NtTerminateProcess): each of its threads stops at its next system call or block,
// one not started yet before it starts
void nt_proc_kill(nt_proc *p, uint32_t status) {
  if (p->done || !p->nt) return;
  struct nt_task *nt = p->nt;
  nt->status = status;
  for (int k = 0; k < nt->nthreads; k++) {
    nt_thread *th = nt->threads[k];
    if (!th->t || th->done) continue;
    th->t->dead = 1;
    if (th->first) th->suspended = 0;
    kick(th->t);
  }
  nt_wake();
}

// a UNICODE_STRING of the parameters, an offset into them when they are not normalized
static int param_string(uint64_t p, uint32_t field, int normalized, char *out, size_t cap) {
  uint16_t len = 0;
  uint64_t buf = 0;
  if (user_read(self->mm, p + field, &len, 2) || user_read(self->mm, p + field + 8, &buf, 8)) return -1;
  if (!normalized && buf) buf += p;
  uint64_t us[2] = {len | ((uint64_t)len << 16), buf};
  uint64_t tmp = nt_alloc(0, 16, 4, NT_PRIVATE);  // (nt_string reads a UNICODE_STRING in guest memory)
  if (!tmp) return -1;
  user_write(self->mm, tmp, us, 16);
  int r = nt_string(tmp, out, cap);
  nt_release(tmp);
  return r;
}

static char *dupstr(const char *s) { return strdup(s); }

static int fd_of(uint64_t h, int which) {
  nt_handle *o = nt_get(h);
  if (o && o->kind == NT_FILE && o->base) {  // an image's file, in its layer's data: a copy of it for the process
    char t[] = "/tmp/dockless-nt.XXXXXX";
    int c = mkstemp(t);
    if (c < 0) return which;
    unlink(t);
    uint8_t buf[65536];
    for (uint64_t done = 0; done < o->len;) {
      size_t k = o->len - done < sizeof buf ? (size_t)(o->len - done) : sizeof buf;
      ssize_t r = pread(o->fd, buf, k, (off_t)(o->base + done));
      if (r <= 0 || write(c, buf, (size_t)r) != r) break;
      done += (uint64_t)r;
    }
    lseek(c, (off_t)o->pos, SEEK_SET);
    fcntl(c, F_SETFD, FD_CLOEXEC);
    close(o->fd);
    o->fd = c;
    o->base = 0;
  }
  if (o && (o->kind == NT_FILE || o->kind == NT_STD) && o->fd >= 0) return o->fd;
  return self->nt->std_fd[which];  // (none given: this process's own)
}

// a made process's first thread: it loads the process (nt_big held), waits to be resumed if it was made
// suspended, runs it, and ends it: its other threads stopped, its status kept, its handles closed
static void *proc_main(void *arg) {
  nt_proc *pr = arg;
  struct nt_task *nt = pr->nt;
  proc_t *p = calloc(1, sizeof *p);
  p->pid = (int)pr->pid;
  p->mm = mm_new();
  p->x86 = p->mm->x86 = X86_64;
  regs_t r = {0};
  pthread_mutex_lock(&proc_lock);
  vtask_t *t = task_new(p, p->mm, &r);
  pthread_mutex_unlock(&proc_lock);
  self = t;
  t->host = pthread_self();
  t->tid = (int)pr->pid + 4;
  t->nt = nt;
  nt_lock();
  int ok = nt_load(t, pr->argc, pr->argv, &r);
  nt_thread *th = ok ? nt_me() : NULL;
  if (th) {
    th->refs++;  // (its process's)
    th->suspended = pr->suspended;
    pr->first = th;
  }
  pr->loaded = ok ? 1 : -1;
  nt_wake();
  while (th && th->suspended && !t->dead) nt_nap(-1);
  nt_unlock();
  if (ok) {
    nt_task_run(t, &r);
    nt_thread_ended(t);
  }
  nt_lock();
  if (ok) {
    nt_stop_others();
    while (nt_others()) nt_nap(100);
  }
  pr->status = ok ? nt->status : 0xc0000142u;  // (STATUS_DLL_INIT_FAILED: it could not be loaded)
  pr->done = 1;
  NT_LOG("  process %#llx ended: %#x\n", (unsigned long long)pr->pid, pr->status);
  nt_cleanup_process(nt);
  pr->nt = NULL;
  nt_wake();
  nt_proc_put(pr);
  nt_unlock();
  free(nt);
  mm_put(t->mm);
  mm_put(p->mm);
  self = NULL;
  free(t);
  free(p);
  return NULL;
}

// a process loaded on a host thread of its own (proc_main), from nt_load's arguments (argv, taken), its C:, host
// name, registry deltas and token as nt's (its maker's; an exec's, the container's first process's): it, with a
// reference for the caller, once it is loaded; NULL (*err) if it could not be. fds: its standard descriptors
// (copied). nt_big held
nt_proc *nt_spawn(struct nt_task *nt, char **argv, int n, const int fds[3], int suspended, uint64_t pid, uint32_t *err) {
  struct nt_task *cn = calloc(1, sizeof *cn);
  nt_proc *pr = cn ? nt_proc_add(pid, cn) : NULL;
  if (!pr) { free(cn); for (int i = 0; i < n; i++) free(argv[i]); free(argv); *err = NT_NOMEM; return NULL; }
  cn->proc = pr;
  cn->child = 1;
  cn->root = nt->root;
  cn->debug = nt->debug;
  strlcpy(cn->root_path, nt->root_path, sizeof cn->root_path);
  strlcpy(cn->hostname, nt->hostname, sizeof cn->hostname);
  memcpy(cn->deltas, nt->deltas, sizeof cn->deltas);
  cn->ndeltas = nt->ndeltas;
  cn->system = nt->system;
  cn->service = strcasestr(nt->image, "\\services.exe") != NULL;
  for (int i = 0; i < 3; i++) cn->std_fd[i] = fcntl(fds[i], F_DUPFD_CLOEXEC, 10);
  pr->argc = n;
  pr->argv = argv;
  pr->suspended = suspended;
  pr->refs++;  // (the caller's)
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&at, 8 << 20);
  pthread_t host;
  if (pthread_create(&host, &at, proc_main, pr)) {
    pr->done = 1, pr->status = 0xc000009au, pr->nt = NULL;
    for (int i = 0; i < 3; i++) if (cn->std_fd[i] >= 0) close(cn->std_fd[i]);
    free(cn);
    nt_proc_put(pr);
    nt_proc_put(pr);
    *err = 0xc000009au;
    return NULL;
  }
  while (!pr->loaded) nt_nap(-1);
  if (pr->loaded < 0) { nt_proc_put(pr); *err = 0xc0000142u; return NULL; }
  return pr;
}

static nt_proc *spawn(char **argv, int n, const int fds[3], int suspended, uint64_t pid, uint32_t *err) {
  return nt_spawn(self->nt, argv, n, fds, suspended, pid, err);
}

int nt_scm_running;  // services.exe was started (its "started" event is then its own to set)
uint64_t nt_scm_started;  // (nt_now_ms) when
uint64_t nt_lsass_pid;    // lsass.exe's process id

// one of the system's processes (lsass.exe, services.exe), beside the container's first; none if the image has
// no such file (nanoserver's own set)
static void start_service(const char *name) {
  char rel[300];
  struct stat st;
  snprintf(rel, sizeof rel, "Windows/System32/%s", name);
  if (nt_fs_find(rel, sizeof rel, &st) || !S_ISREG(st.st_mode)) return;
  char **argv = calloc(8, sizeof *argv), num[32];
  uint64_t pid = nt_new_id();
  nt_new_id();
  snprintf(num, sizeof num, "%#llx", (unsigned long long)pid);
  int n = 0;
  argv[n++] = dupstr("--cwd");
  argv[n++] = dupstr("C:\\Windows\\system32");
  argv[n++] = dupstr("--pid");
  argv[n++] = dupstr(num);
  char exe[256];
  snprintf(exe, sizeof exe, "C:\\Windows\\system32\\%s", name);
  argv[n++] = dupstr(exe);
  int null = open("/dev/null", O_RDWR | O_CLOEXEC), fds[3] = {null, 2, 2};
  uint32_t err = 0;
  nt_lock();
  if (!strcasecmp(name, "lsass.exe"))  // (its process id, which wininit writes before lsass reads it)
    nt_lsass_pid = pid, nt_reg_set_dword("\\REGISTRY\\MACHINE\\System\\ControlSet001\\Control\\Lsa", "LsaPid", (uint32_t)pid);
  int was = self->nt->system;
  self->nt->system = 1;  // (LocalSystem's, which it gives the processes it starts)
  nt_proc *pr = spawn(argv, n, fds, 0, pid, &err);
  self->nt->system = was;
  if (pr) nt_proc_put(pr);
  if (pr && !strcasecmp(name, "services.exe")) nt_scm_running = 1, nt_scm_started = nt_now_ms();
  nt_unlock();
  close(null);
  NT_LOG("  %s: %s (%#x)\n", name, pr ? "started" : "not started", err);
}

// the system's processes beside the first, as LocalSystem, as a Windows container starts them: lsass (logons,
// tokens) and the service control manager, which starts the image's automatic services (RPCSS among them, which
// COM needs). DOCKLESS_WINDOWS_SERVICES: "0" none, or the exes (in System32, by commas) instead
void nt_start_services(void) {
  const char *what = getenv("DOCKLESS_WINDOWS_SERVICES");
  char list[512];
  strlcpy(list, what && strchr(what, '.') ? what : "lsass.exe,services.exe", sizeof list);
  for (char *save = NULL, *name = strtok_r(list, ",", &save); name; name = strtok_r(NULL, ",", &save)) start_service(name);
}

// whether a file starts as an executable does
static int is_image(const char *rel) {
  uint64_t base, len;
  char mz[2] = "";
  int fd = nt_fs_open(rel, O_RDONLY, &base, &len);
  if (fd < 0) return 0;
  ssize_t n = pread(fd, mz, 2, (off_t)base);
  close(fd);
  return n == 2 && mz[0] == 'M' && mz[1] == 'Z';
}

static uint32_t create(uint64_t *a) {
  uint64_t pp = a[8], info = a[9], attrs = a[10];
  uint32_t tflags = (uint32_t)a[7];
  char image[NT_PATH] = "";
  uint64_t image_info = 0, cid = 0;
  if (attrs) {
    uint64_t total = nt_u64(attrs);
    for (uint64_t at = attrs + 8; at + 32 <= attrs + total && at < attrs + 8 + 32 * 64; at += 32) {
      uint64_t id = nt_u64(at), size = nt_u64(at + 8), v = nt_u64(at + 16);
      if (id == 0x20005) {  // PS_ATTRIBUTE_IMAGE_NAME
        uint64_t us = nt_alloc(0, 16, 4, NT_PRIVATE);
        if (us) {
          uint64_t q[2] = {(size & 0xffff) | ((size & 0xffff) << 16), v};
          user_write(self->mm, us, q, 16);
          nt_string(us, image, sizeof image);
          nt_release(us);
        }
      } else if (id == 0x6) image_info = v;  // PS_ATTRIBUTE_IMAGE_INFO
      else if (id == 0x10003) cid = v;      // PS_ATTRIBUTE_CLIENT_ID
    }
  }
  if (!*image || !pp) return NT_INVALID;
  // the image as a C: path
  const char *win = image;
  if (!strncasecmp(win, "\\??\\", 4)) win += 4;
  char rel[NT_PATH];
  if (nt_relative(win, rel, sizeof rel)) return NT_MISSING;
  struct stat st;
  if (nt_fs_find(rel, sizeof rel, &st) || !S_ISREG(st.st_mode)) return NT_MISSING;
  if (!is_image(rel)) {  // (a .bat among them: kernel32 then runs it by cmd /c)
    if (info) nt_put32(info + 8, 2);  // PS_CREATE_INFO's state: PsCreateFailOnSectionCreate
    NT_LOG("  %s: no image\n", win);
    return 0xc000012fu;  // STATUS_INVALID_IMAGE_NOT_MZ
  }
  int normalized = nt_u32(pp + 8) & 1;
  char cmd[32768], cwd[1024];
  if (param_string(pp, 0x70, normalized, cmd, sizeof cmd)) strlcpy(cmd, win, sizeof cmd);
  if (param_string(pp, 0x38, normalized, cwd, sizeof cwd) || !*cwd) strlcpy(cwd, "C:\\", sizeof cwd);
  // what it is loaded with: its command line, directory, id, the environment block (UTF-16 strings, an empty
  // one last), the image
  char **argv = calloc(2048, sizeof *argv);
  if (!argv) return NT_NOMEM;
  int n = 0;
  char num[32];
  argv[n++] = dupstr("--cmdline");
  argv[n++] = dupstr(cmd);
  argv[n++] = dupstr("--cwd");
  argv[n++] = dupstr(cwd);
  uint64_t pid = nt_new_id();
  nt_new_id();  // (its first thread's: pid + 4)
  snprintf(num, sizeof num, "%#llx", (unsigned long long)pid);
  argv[n++] = dupstr("--pid");
  argv[n++] = dupstr(num);
  uint64_t env = nt_u64(pp + 0x80), env_size = nt_u64(pp + 0x3F0);
  if (env) {
    if (!env_size || env_size > 1 << 20) env_size = 1 << 16;
    uint16_t *w = malloc(env_size + 2);
    if (w && !user_read(self->mm, env, w, env_size)) {
      size_t count = env_size / 2;
      w[count] = 0;
      for (size_t i = 0; i < count && w[i] && n < 2040;) {
        size_t j = i;
        while (j < count && w[j]) j++;
        char *s = malloc(3 * (j - i) + 1), *o = s;
        for (size_t k = i; k < j; k++) {
          uint32_t c = w[k];
          if (c < 0x80) *o++ = (char)c;
          else if (c < 0x800) { *o++ = (char)(0xc0 | c >> 6); *o++ = (char)(0x80 | (c & 63)); }
          else { *o++ = (char)(0xe0 | c >> 12); *o++ = (char)(0x80 | ((c >> 6) & 63)); *o++ = (char)(0x80 | (c & 63)); }
        }
        *o = 0;
        argv[n++] = dupstr("--env");
        argv[n++] = s;
        i = j + 1;
      }
    }
    free(w);
  }
  argv[n++] = dupstr(win);
  argv[n] = NULL;
  int fds[3];
  for (int i = 0; i < 3; i++) fds[i] = fd_of(nt_u64(pp + 0x20 + 8 * (uint64_t)i), i);
  NT_LOG("  std handles %#llx %#llx %#llx\n", nt_u64(pp + 0x20), nt_u64(pp + 0x28), nt_u64(pp + 0x30));
  uint32_t err = 0;
  nt_proc *pr = spawn(argv, n, fds, tflags & 1, pid, &err);
  if (!pr) return err;
  uint64_t ph = nt_new(NT_OBJ, "Process", -1), th = nt_new(NT_OBJ, "Thread", -1);
  if (!ph || !th) { nt_proc_kill(pr, 0xc000009au); nt_proc_put(pr); return 0xc000009au; }
  nt_get(ph)->proc = pr;
  nt_get(th)->thread = pr->first;
  pr->first->refs++;
  nt_put64(a[0], ph);
  nt_put64(a[1], th);
  if (info) {  // PS_CREATE_INFO: PsCreateSuccess
    uint8_t q[0x58] = {0};
    uint64_t size = 0x58;
    memcpy(q, &size, 8);
    uint32_t state = 6;
    memcpy(q + 8, &state, 4);
    uint32_t pflags = 1;
    memcpy(q + 0x34, &pflags, 4);
    uint64_t peb = pr->nt ? pr->nt->peb : 0;  // PebAddressNative (which CreateProcessAsUser reads the image base from)
    memcpy(q + 0x38, &peb, 8);
    user_write(self->mm, info + 8, q + 8, 0x50 - 8);
  }
  if (image_info) {
    uint8_t ii[0x40];
    if (!nt_image_info_file(rel, ii)) user_write(self->mm, image_info, ii, sizeof ii);
  }
  if (cid) { nt_put64(cid, pid); nt_put64(cid + 8, pid + 4); }
  NT_LOG("  process %#llx for %s: %s\n", (unsigned long long)pid, win, cmd);
  return 0;
}

uint32_t nt_process(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtCreateUserProcess")) return create(a);
  if (!strcmp(name, "NtResumeThread") || !strcmp(name, "NtAlertResumeThread")) {
    nt_handle *t = nt_get(a[0]);
    if (a[0] == (uint64_t)-2) { nt_put32(a[1], 0); return 0; }
    if (!t || t->kind != NT_OBJ || strcmp(t->path, "Thread")) return NT_BAD_HANDLE;
    if (t->thread) return nt_resume_thread(t->thread, a[1]);
    return NT_BAD_HANDLE;
  }
  if (!strcmp(name, "NtSuspendThread") || !strcmp(name, "NtGetContextThread") || !strcmp(name, "NtSetContextThread")) {
    nt_handle *t = a[0] == (uint64_t)-2 ? NULL : nt_get(a[0]);
    nt_thread *th = a[0] == (uint64_t)-2 ? nt_me() : t && t->kind == NT_OBJ && !strcmp(t->path, "Thread") ? t->thread : NULL;
    if (!th) return NT_BAD_HANDLE;
    if (name[2] == 'S' && name[3] == 'u') return nt_suspend_thread(th, a[1]);
    return nt_thread_context(th, a[1], name[2] == 'S');
  }
  return NT_UNIMPLEMENTED;
}

// DOCKLESS_WINDOWS_WATCH=SECONDS: every so often, each process's threads (to stderr): whether each is in a system
// call, its last one and from where, and how many it has made (one that makes none while running is in its own
// code). Read without the lock: a picture, not a consistent one
void nt_watch_pools(struct nt_task *nt);
static void *watch(void *arg) {
  int secs = (int)(intptr_t)arg;
  for (;;) {
    sleep((unsigned)secs);
    fprintf(stderr, "[dockless] watch\n");
    for (nt_proc *p = nt_procs; p; p = p->next) {
      struct nt_task *nt = p->nt;
      if (!nt || p->done) continue;
      fprintf(stderr, "[dockless]  process %#llx %s\n", (unsigned long long)p->pid, nt->image);
      for (int k = 0; k < nt->nthreads && nt->threads; k++) {
        nt_thread *th = nt->threads[k];
        if (th->done) continue;
        fprintf(stderr, "[dockless]   thread %#llx%s%s%s calls %llu, last %s from %#llx, stack %#llx %#llx %#llx %#llx %#llx %#llx %#llx %#llx, args %#llx %#llx %#llx %#llx %#llx, %s\n",
                (unsigned long long)th->tid, th->in_call ? " in a call" : "", th->suspended ? " not started" : "",
                th->parked ? " parked" : "", (unsigned long long)th->ncalls, th->call ? th->call : "-",
                (unsigned long long)th->call_rip, (unsigned long long)th->call_stack[0], (unsigned long long)th->call_stack[1],
                (unsigned long long)th->call_stack[2], (unsigned long long)th->call_stack[3],
                (unsigned long long)th->call_stack[4], (unsigned long long)th->call_stack[5],
                (unsigned long long)th->call_stack[6], (unsigned long long)th->call_stack[7],
                (unsigned long long)th->call_args[0], (unsigned long long)th->call_args[1], (unsigned long long)th->call_args[2],
                (unsigned long long)th->call_args[3], (unsigned long long)th->call_args[4], th->call_obj);
      }
      nt_watch_pools(nt);
    }
  }
  return NULL;
}

void nt_watch_start(void) {
  const char *e = getenv("DOCKLESS_WINDOWS_WATCH");
  if (!e || atoi(e) <= 0) return;
  pthread_t t;
  pthread_create(&t, NULL, watch, (void *)(intptr_t)atoi(e));
  pthread_detach(t);
}

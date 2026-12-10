// Loading ELF executables (and their interpreter) into an address space, and the initial stack.
#include "vm.h"

static int load_elf(mm_t *m, const char *guest, uint64_t want_base, image_t *im, char *interp, size_t ilen);
static int load_elf_fd(mm_t *m, int fd, uint64_t want_base, image_t *im, char *interp, size_t ilen);
static int setup_depth(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out, int depth, struct dkl_ids *ids,
                       char *ran, size_t rn);

// the last file loaded's PT_GNU_STACK: 1 executable, 0 not, -1 none (the program's decides its stack)
static __thread int load_gnu_stack = -1;
// personality's READ_IMPLIES_EXEC for what this exec loads (the task's, unless a set-ID program's exec
// clears it)
static __thread int load_rie;

static int load_elf(mm_t *m, const char *guest, uint64_t want_base, image_t *im, char *interp, size_t ilen) {
  int fd; uint32_t mode, u, g;
  int r = sys_exec_open(guest, &fd, &mode, &u, &g, 0);  // (a host fd, or the image's file: sys/vfd.c)
  if (r) return r;
  r = load_elf_fd(m, fd, want_base, im, interp, ilen);
  sys_fd_close(fd);
  return r;
}
// from an open file: the one exec checked (vma_add maps what it needs while the file is open)
static int load_elf_fd(mm_t *m, int fd, uint64_t want_base, image_t *im, char *interp, size_t ilen) {
  ehdr_t eh; phdr_t ph[64];
  if (sys_fd_pread(fd, &eh, sizeof eh, 0) != sizeof eh || memcmp(eh.e_ident, "\177ELF", 4) || eh.e_machine != 183 ||
      !eh.e_phnum || eh.e_phnum > 64 || eh.e_phentsize != sizeof *ph ||
      sys_fd_pread(fd, ph, eh.e_phnum * sizeof *ph, eh.e_phoff) != (ssize_t)(eh.e_phnum * sizeof *ph)) return -ENOEXEC;
  uint64_t lo = ~0ull, hi = 0, phdr = 0;
  if (interp) interp[0] = 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type == 1) {
      if (ph[i].p_filesz > ph[i].p_memsz || ph[i].p_vaddr + ph[i].p_memsz < ph[i].p_vaddr || ph[i].p_vaddr + ph[i].p_memsz > VA_SIZE) return -ENOEXEC;
      if (ph[i].p_vaddr < lo) lo = ph[i].p_vaddr;
      if (ph[i].p_vaddr + ph[i].p_memsz > hi) hi = ph[i].p_vaddr + ph[i].p_memsz;
    } else if (ph[i].p_type == 3 && interp) {
      size_t n = ph[i].p_filesz < ilen ? ph[i].p_filesz : ilen - 1;
      if (sys_fd_pread(fd, interp, n, ph[i].p_offset) != (ssize_t)n) return -ENOEXEC;
      interp[n] = 0;
    } else if (ph[i].p_type == 6) phdr = ph[i].p_vaddr;
    else if (ph[i].p_type == 0x6474e551) load_gnu_stack = (ph[i].p_flags & 1) != 0;  // PT_GNU_STACK
  }
  if (hi <= lo) return -ENOEXEC;
  if (eh.e_type == 3 && !want_base) want_base = vma_gap(m, PG_ROUND(hi) - PG_TRUNC(lo));
  uint64_t bias = eh.e_type == 3 ? want_base - PG_TRUNC(lo) : 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type != 1) continue;
    int prot = (ph[i].p_flags & 4 ? PROT_READ : 0) | (ph[i].p_flags & 2 ? PROT_WRITE : 0) | (ph[i].p_flags & 1 ? PROT_EXEC : 0);
    if (load_rie && (prot & PROT_READ)) prot |= PROT_EXEC;  // personality's READ_IMPLIES_EXEC, as for its mmap
    uint64_t start = PG_TRUNC(ph[i].p_vaddr + bias), end = PG_ROUND(ph[i].p_vaddr + bias + ph[i].p_memsz);
    uint64_t lead = (ph[i].p_vaddr + bias) - start;
    vma_add(m, start, end, prot, MAP_PRIVATE, fd, ph[i].p_offset - lead, ph[i].p_filesz + lead);
  }
  if (!phdr)
    for (int i = 0; i < eh.e_phnum; i++)
      if (ph[i].p_type == 1 && eh.e_phoff >= ph[i].p_offset && eh.e_phoff < ph[i].p_offset + ph[i].p_filesz)
        phdr = ph[i].p_vaddr + (eh.e_phoff - ph[i].p_offset);
  im->bias = bias; im->entry = eh.e_entry + bias; im->phdr = phdr + bias; im->phnum = eh.e_phnum;
  uint64_t end = PG_ROUND(hi + bias);
  if (end > m->brk_base) m->brk_base = end;
  return 0;
}

// whether the last setup_exec on this thread took its program's set-ID bits (exec runs on the task's thread)
static __thread int exec_setid;
int exec_took_setid(void) { return exec_setid; }
static __thread int exec_runner;
int exec_ran_runner(void) { return exec_runner; }

int dkl_amd64_runner = -1;
static __thread int by_runner;  // (the next setup_depth: the runner's file, not path's)
// how execveat asked for the next exec on this thread (exec_first; exec runs on the task's own thread)
static __thread int from_fd = -1, from_dir = -1, from_cloexec, from_nofollow;
void exec_first(int fd, int dir, int cloexec, int nofollow) { from_fd = fd; from_dir = dir; from_cloexec = cloexec; from_nofollow = nofollow; }

// an x86-64 program's file, open, for FEX (AT_EXECFD), and where in the new stack its number goes
static __thread int pass_fd = -1;
static __thread uint64_t pass_slot;

// after exec's descriptors closed: the x86-64 program's file a descriptor of the new program, its
// number in AT_EXECFD (binfmt_misc's 'O'); proc_lock held
int exec_passing(void) { return pass_fd >= 0; }
void exec_pass_drop(void) { if (pass_fd >= 0) sys_fd_close(pass_fd); pass_fd = -1; }
// whether p's table will have a number (1 and up) for it once exec's descriptors are closed; before
// exec commits, proc_lock held
int exec_pass_room(proc_t *p) {
  files_t *f = p->files;
  int lim = rlim_nofile(p);  // (fd_install's bound: RLIMIT_NOFILE's soft one)
  for (int g = 1; g < lim; g++) if (!f || g >= f->n || f->host[g] < 0 || f->cloexec[g]) return 1;
  return 0;
}
void exec_pass_fd(proc_t *p, mm_t *m) {
  if (pass_fd < 0) return;
  // (an image's file the process already has open is the same handle, sys_exec_open_fd's reference to
  // it one more than the process's tables count: let go once they hold it)
  int held = pass_fd < HREF_MAX && hrefs[pass_fd] > 0;
  int g = fd_install(p, pass_fd, 1, 0);  // (not 0: FEX takes AT_EXECFD 0 for none)
  if (g < 0) sys_fd_close(pass_fd);
  else {
    *(uint64_t *)WA(m, pass_slot) = (uint64_t)g;
    if (held) sys_fd_close(pass_fd);
  }
  pass_fd = -1;
}

// ran (when given): the program loaded, a script's interpreter for a script, as /proc/<pid>/exe names it
static int setup_depth(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out, int depth, struct dkl_ids *ids,
                       char *ran, size_t rn) {
  char interp[512];
  // one open file for all exec looks at (its kind, its set-ID bits and owner, its first bytes) and loads:
  // a file put in its place meanwhile is never run with another's credentials (sys/vfd.c)
  int fd; uint32_t mode, fu, fg;
  // (exec_first: the program is the file a descriptor has open, path its name, /dev/fd/N; or a name
  // below a directory descriptor, held (host fd dir), path its name, /dev/fd/N/name, the lookup from the
  // directory itself, not whatever N is now. Either way, a close-on-exec one leaves a script's
  // interpreter nothing to open)
  int byfd = !depth && from_fd >= 0, name_goes = !depth && from_cloexec, r;
  int xflags = 1 | (!depth && from_nofollow ? 2 : 0);
  int runner = depth && by_runner;
  by_runner = 0;
  if (runner) r = sys_exec_open_fd(dkl_amd64_runner, &fd, &mode, &fu, &fg);
  else if (byfd) r = sys_exec_open_fd(from_fd, &fd, &mode, &fu, &fg);
  else if (!depth && from_dir >= 0) {
    // the name looked up from the directory held itself, as Linux does (sys_exec_open_below); where it
    // cannot be (one of the image's directories, whose identity here is its path; a link, "..", a mount
    // or a special path on the way), by the place the directory was opened through, checked to name the
    // directory held before and after: one put in its place meanwhile is never where the program is
    // found (tried again; ENOENT if it stays so)
    const char *name = strchr(path + 8, '/');  // (path: /dev/fd/N/name)
    r = name ? sys_exec_open_below(from_dir, name + 1, xflags & 2, &fd, &mode, &fu, &fg) : -EBADF;
    for (int tries = 0, by_path = r == 1; by_path && tries < 8; tries++) {
      char dir[4096], below[4096];
      if (sys_fd_guest(from_dir, dir, sizeof dir) < 0) { r = -EBADF; break; }  // (the place it was opened through)
      if (snprintf(below, sizeof below, "%s%s", strcmp(dir, "/") ? dir : "", name) >= (int)sizeof below) { r = -36; break; }
      if (!sys_same_file(from_dir, dir)) { r = -2; continue; }
      if ((r = sys_exec_open(below, &fd, &mode, &fu, &fg, xflags))) break;
      if (sys_same_file(from_dir, dir)) break;
      sys_fd_close(fd);
      r = -2;
    }
    if (r == 1) r = -2;
  } else r = sys_exec_open(path, &fd, &mode, &fu, &fg, xflags);
  int whole = !byfd && !(!depth && from_dir >= 0);  // (path the program's own, each directory on it searched)
  if (!depth) { from_fd = from_dir = -1; from_cloexec = from_nofollow = 0; }
  if (r) return r;
  if ((r = perm_exec(whole ? path : NULL, mode, fu, fg))) { sys_fd_close(fd); return r; }  // (the caller's x: sys/perm.c)
  // a script: its interpreter, with the script's path in front of the arguments
  char head[256] = {0};
  ssize_t hn = sys_fd_pread(fd, head, sizeof head - 1, 0);
  if (hn > 2 && head[0] == '#' && head[1] == '!') {
    sys_fd_close(fd);
    if (depth >= 4) return -40;
    if (name_goes) return -ENOENT;  // Linux's ENOENT: the name is gone once exec has closed the descriptor
    char *e = strchr(head, '\n'); if (e) *e = 0;
    char *ip = head + 2; while (*ip == ' ' || *ip == '\t') ip++;
    char *arg = ip; while (*arg && *arg != ' ' && *arg != '\t') arg++;
    if (*arg) { *arg++ = 0; while (*arg == ' ' || *arg == '\t') arg++; }
    int argc = 0;
    while (argv[argc]) argc++;
    char **nv = calloc(argc + 4, sizeof *nv);
    int k = 0;
    nv[k++] = ip;
    if (*arg) nv[k++] = arg;
    nv[k++] = (char *)path;
    for (int i = 1; i < argc; i++) nv[k++] = argv[i];
    r = setup_depth(m, ip, nv, envp, entry, sp_out, depth + 1, ids, ran, rn);
    free(nv);
    return r;
  }
  // an x86-64 program: the runner (dkl-amd64, FEX's JIT: --amd64) runs it, as binfmt_misc (flags POF) would
  // have Linux run it: the file open for it (AT_EXECFD), argv the runner, the path, the original argv[0]
  // (AT_FLAGS_PRESERVE_ARGV0), the rest; the program's own path its /proc/self/exe. The runner is the
  // Mac's, never the image's: loaded from the descriptor run.c opened. Without it, ENOEXEC, as Linux's
  // for a program it has no binfmt for
  if (hn >= 20 && !memcmp(head, "\177ELF", 4) && *(uint16_t *)(head + 18) == 62) {
    if (dkl_amd64_runner < 0) { sys_fd_close(fd); return -ENOEXEC; }
    if (depth >= 4 || pass_fd >= 0) { sys_fd_close(fd); return -40; }
    int argc = 0;
    while (argv[argc]) argc++;
    char **nv = calloc(argc + 4, sizeof *nv);
    int k = 0;
    nv[k++] = "dkl-amd64";
    nv[k++] = (char *)path;
    nv[k++] = argc ? argv[0] : (char *)path;
    for (int i = 1; i < argc; i++) nv[k++] = argv[i];
    if (ran && sys_fd_guest(fd, ran, rn) < 0) strlcpy(ran, path, rn);  // (/proc/self/exe the program's, not the runner's)
    pass_fd = fd;
    by_runner = 1;
    r = setup_depth(m, path, nv, envp, entry, sp_out, depth + 1, ids, NULL, 0);
    by_runner = 0;
    free(nv);
    if (r) { sys_fd_close(fd); pass_fd = -1; }
    return r;
  }
  // a setuid or setgid program runs as its owner (as Linux, not a script: its interpreter is what runs;
  // setgid only with group execute, and neither once no_new_privs is set); the saved ids follow the
  // effective ones
  int su = (mode & S_ISUID) != 0, sg = (mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP);
  exec_setid = 0;
  if ((su || sg) && !ids->no_new_privs) {
    if (su) ids->e_uid = fu;
    if (sg) ids->e_gid = fg;
    exec_setid = 1;
  }
  load_rie = self && (self->persona & 0x0400000) && !exec_setid;
  ids->s_uid = ids->e_uid; ids->s_gid = ids->e_gid;
  ids->fs_uid = ids->e_uid; ids->fs_gid = ids->e_gid;  // (the fs ones too, as Linux's)
  // the file loaded, as /proc/<pid>/exe names it: its own path, from the descriptor the loader has it by (as
  // Linux's d_path of it), not the name looked up again (a link changed meanwhile would lead elsewhere); the
  // name only where the descriptor tells none
  if (ran && sys_fd_guest(fd, ran, rn) < 0) strlcpy(ran, path, rn);
  image_t exe, ld = {0};
  vma_add(m, STACK_TOP - STACK_SIZE, STACK_TOP, PROT_READ | PROT_WRITE, MAP_PRIVATE, -1, 0, 0);
  vma_add(m, TRAMP_VA, TRAMP_VA + PG, PROT_READ | PROT_EXEC, MAP_PRIVATE, -1, 0, 0);
  vma_find(m, TRAMP_VA)->tramp = 1;
  load_gnu_stack = -1;
  exec_runner = runner;
  r = load_elf_fd(m, fd, runner ? 0xB00000000000ull : 0xAAAAAAAA0000ull, &exe, interp, sizeof interp);
  if (runner && m->mmap_top > (1ull << 47)) m->mmap_top = 1ull << 47;  // (mappings asked anywhere: x86-64's, below its top)  // (the x86-64 runner above x86-64's addresses)
  sys_fd_close(fd);
  if (r) return r;
  // the stack executable as Linux makes it: PT_GNU_STACK's X; without one, personality's READ_IMPLIES_EXEC
  if (load_gnu_stack == 1 || (load_gnu_stack < 0 && load_rie)) {
    pthread_mutex_lock(&m->lock);
    vm_mprotect(m, STACK_TOP - STACK_SIZE, STACK_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC);
    pthread_mutex_unlock(&m->lock);
  }
  // personality's MMAP_PAGE_ZERO (kept by an exec that took no set-ID bits): page 0 mapped, to read and run,
  // as Linux's loader maps it, for a program the new ids give CAP_SYS_RAWIO (an address below mmap_min_addr
  // asks for it); without, nothing mapped and the exec goes on, as Linux's does
  struct dkl_caps nc = self ? self->caps : *sys_caps();  // (the bounding set kept)
  ids_exec_caps(ids, &nc);  // (the ones the exec gives: its task's, once it is done)
  if (self && (self->persona & 0x0100000) && !exec_setid && dkl_cap(&nc, 17)) {
    pthread_mutex_lock(&m->lock);
    vma_add(m, 0, PG, PROT_READ | PROT_EXEC, MAP_PRIVATE, -1, 0, 0);
    pthread_mutex_unlock(&m->lock);
  }
  *entry = exe.entry;
  if (interp[0]) {
    if ((r = load_elf(m, interp, 0, &ld, NULL, 0))) return r;
    *entry = ld.entry;
  }
  m->brk_base = m->brk_cur = PG_ROUND(m->brk_base) + 0x100000;
  // strings, then argv, envp and auxv, written through m's window after faulting the pages in
  int argc = 0, envc = 0;
  while (argv[argc]) argc++;
  while (envp[envc]) envc++;
  size_t need = strlen(path) + 64 + 16 * 8 * 2 + 256;
  for (int i = 0; i < argc; i++) need += strlen(argv[i]) + 9;
  for (int i = 0; i < envc; i++) need += strlen(envp[i]) + 9;
  if (need > STACK_SIZE / 4) return -E2BIG;
  for (uint64_t va = PG_TRUNC(STACK_TOP - need - 64); va < STACK_TOP; va += PG) if (fault_in(m, va, 1)) return -EFAULT;
  uint64_t sp = STACK_TOP;
#define PUSH(src, n) (sp -= (n), memcpy((void *)WA(m, sp), (src), (n)), sp)
  uint64_t *aptr = calloc(argc + 1, 8), *eptr = calloc(envc + 1, 8);
  uint64_t execfn = PUSH(path, strlen(path) + 1);
  for (int i = envc - 1; i >= 0; i--) eptr[i] = PUSH(envp[i], strlen(envp[i]) + 1);
  for (int i = argc - 1; i >= 0; i--) aptr[i] = PUSH(argv[i], strlen(argv[i]) + 1);
  uint8_t rnd[16]; arc4random_buf(rnd, 16);
  uint64_t rndp = PUSH(rnd, 16);
  uint64_t platform = PUSH("aarch64", 8);
  sp &= ~15ull;
  // (FEX for an x86-64 program: AT_FLAGS_PRESERVE_ARGV0, and AT_EXECFD, its number set by exec_pass_fd;
  // otherwise that entry is AT_IGNORE)
  int passing = depth && pass_fd >= 0;
  uint64_t aux[] = {3, exe.phdr, 4, sizeof(phdr_t), 5, (uint64_t)exe.phnum, 6, PG, 7, interp[0] ? ld.bias : 0, 8, (uint64_t)passing, 9, exe.entry,
                    11, ids->r_uid, 12, ids->e_uid, 13, ids->r_gid, 14, ids->e_gid, 15, platform,
                    16, (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8),
                    17, 100, 23, ids->e_uid != ids->r_uid || ids->e_gid != ids->r_gid, 25, rndp, 26, 0, 31, execfn,
                    passing ? 2 : 1, 0, 0, 0};
  size_t words = 1 + (argc + 1) + (envc + 1) + sizeof aux / 8;
  if (words & 1) sp -= 8;
  PUSH(aux, sizeof aux);
  if (passing) pass_slot = sp + sizeof aux - 3 * 8;  // (the AT_EXECFD entry's value)
  PUSH(eptr, (envc + 1) * 8);
  PUSH(aptr, (argc + 1) * 8);
  uint64_t a = argc;
  PUSH(&a, 8);
#undef PUSH
  free(aptr); free(eptr);
  *sp_out = sp;
  return 0;
}

int setup_exec(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out, struct dkl_ids *ids, char *ran, size_t rn) {
  struct dkl_ids n = *ids;
  int r = setup_depth(m, path, argv, envp, entry, sp_out, 0, &n, ran, rn);
  if (!r) *ids = n;
  return r;
}
int setup_process(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out) {
  struct dkl_ids n = *sys_ids();
  return setup_exec(m, path, argv, envp, entry, sp_out, &n, NULL, 0);
}

uint64_t kernel_root, vectors_pa;

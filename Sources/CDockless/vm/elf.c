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
// Normalize the two on-disk layouts before doing address arithmetic or mapping segments.
typedef struct {
  uint8_t ident[16];
  uint16_t type, machine;
  uint32_t version, entry, phoff, shoff, flags;
  uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
} ehdr32_t;
typedef struct { uint32_t type, offset, vaddr, paddr, filesz, memsz, flags, align; } phdr32_t;

static int read_headers(int fd, int x86, ehdr_t *eh, phdr_t ph[64]) {
  if (x86 == X86_32) {
    ehdr32_t h;
    phdr32_t p[64];
    if (sys_fd_pread(fd, &h, sizeof h, 0) != sizeof h || memcmp(h.ident, "\177ELF\1\1", 6) || h.machine != 3 ||
        !h.phnum || h.phnum > 64 || h.phentsize != sizeof *p ||
        sys_fd_pread(fd, p, h.phnum * sizeof *p, h.phoff) != (ssize_t)(h.phnum * sizeof *p)) return -ENOEXEC;
    *eh = (ehdr_t){.e_type = h.type, .e_entry = h.entry, .e_phoff = h.phoff, .e_phnum = h.phnum};
    for (int i = 0; i < h.phnum; ++i)
      ph[i] = (phdr_t){p[i].type, p[i].flags, p[i].offset, p[i].vaddr, p[i].paddr, p[i].filesz, p[i].memsz, p[i].align};
  } else if (sys_fd_pread(fd, eh, sizeof *eh, 0) != sizeof *eh || memcmp(eh->e_ident, "\177ELF\2\1", 6) ||
             eh->e_machine != (x86 ? 62 : 183) || !eh->e_phnum || eh->e_phnum > 64 || eh->e_phentsize != sizeof *ph ||
             sys_fd_pread(fd, ph, eh->e_phnum * sizeof *ph, eh->e_phoff) != (ssize_t)(eh->e_phnum * sizeof *ph)) return -ENOEXEC;
  return eh->e_type == 2 || eh->e_type == 3 ? 0 : -ENOEXEC;
}

// The GNU build ID in a mapped ELF's PT_NOTE, for PROCMAP_QUERY. As in
// Linux's build_id_parse_file, an unavailable or malformed note gives no ID.
unsigned elf_build_id(int fd, int x86, uint8_t id[20]) {
  ehdr_t eh;
  phdr_t ph[64];
  if (read_headers(fd, x86, &eh, ph)) return 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type != 4 || ph[i].p_offset > INT64_MAX - PG) continue;
    uint8_t buf[PG];
    size_t n = ph[i].p_filesz < PG ? ph[i].p_filesz : PG;
    if (sys_fd_pread(fd, buf, n, ph[i].p_offset) != (ssize_t)n) continue;
    for (size_t at = 0; at + 12 <= n;) {
      uint32_t note[3];
      memcpy(note, buf + at, sizeof note);
      at += sizeof note;
      size_t name = ((size_t)note[0] + 3) & ~3ull, data = ((size_t)note[1] + 3) & ~3ull;
      if (name + data > n - at) break;
      if (note[2] == 3 && note[0] == 4 && !memcmp(buf + at, "GNU", 4) && note[1] && note[1] <= 20) {
        memcpy(id, buf + at + name, note[1]);
        return note[1];
      }
      at += name + data;
    }
  }
  return 0;
}

// from an open file: the one exec checked (vma_add maps what it needs while the file is open)
static int load_elf_fd(mm_t *m, int fd, uint64_t want_base, image_t *im, char *interp, size_t ilen) {
  ehdr_t eh; phdr_t ph[64];
  if (read_headers(fd, m->x86, &eh, ph)) return -ENOEXEC;
  uint64_t lo = ~0ull, hi = 0, phdr = 0;
  if (interp) interp[0] = 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type == 1) {
      if (ph[i].p_filesz > ph[i].p_memsz || ph[i].p_vaddr + ph[i].p_memsz < ph[i].p_vaddr || ph[i].p_vaddr + ph[i].p_memsz > mm_limit(m)) return -ENOEXEC;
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
  if (eh.e_type == 3 && (!want_base || PG_ROUND(hi) - PG_TRUNC(lo) > mm_limit(m) - want_base)) return -ENOEXEC;
  uint64_t bias = eh.e_type == 3 ? want_base - PG_TRUNC(lo) : 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type != 1) continue;
    int prot = (ph[i].p_flags & 4 ? PROT_READ : 0) | (ph[i].p_flags & 2 ? PROT_WRITE : 0) | (ph[i].p_flags & 1 ? PROT_EXEC : 0);
    if (load_rie && (prot & PROT_READ)) prot |= PROT_EXEC;  // personality's READ_IMPLIES_EXEC, as for its mmap
    uint64_t start = PG_TRUNC(ph[i].p_vaddr + bias), end = PG_ROUND(ph[i].p_vaddr + bias + ph[i].p_memsz);
    uint64_t lead = (ph[i].p_vaddr + bias) - start;
    int err = vma_add(m, start, end, prot, MAP_PRIVATE, fd, ph[i].p_offset - lead, ph[i].p_filesz + lead);
    if (err) return err;
  }
  if (!phdr)
    for (int i = 0; i < eh.e_phnum; i++)
      if (ph[i].p_type == 1 && eh.e_phoff >= ph[i].p_offset && eh.e_phoff < ph[i].p_offset + ph[i].p_filesz)
        phdr = ph[i].p_vaddr + (eh.e_phoff - ph[i].p_offset);
  im->bias = bias; im->entry = eh.e_entry + bias; im->phdr = phdr + bias; im->phnum = eh.e_phnum;
  uint64_t end = PG_ROUND(hi + bias);
  if (end > m->brk_base && (interp || m->x86 != X86_32)) m->brk_base = end;
  return 0;
}

// whether the last setup_exec on this thread took its program's set-ID bits, or its file capabilities raised
// the permitted set (exec runs on the task's thread); the file capabilities it found
static __thread int exec_setid;
static __thread struct dkl_fcaps exec_fc;
int exec_took_setid(void) { return exec_setid; }
const struct dkl_fcaps *exec_file_caps(void) { return &exec_fc; }
// how execveat asked for the next exec on this thread (exec_first; exec runs on the task's own thread)
static __thread int from_fd = -1, from_dir = -1, from_cloexec, from_nofollow;
void exec_first(int fd, int dir, int cloexec, int nofollow) { from_fd = fd; from_dir = dir; from_cloexec = cloexec; from_nofollow = nofollow; }

// ran (when given): the program loaded, a script's interpreter for a script, as /proc/<pid>/exe names it
static int setup_depth(mm_t *m, const char *path, char **argv, char **envp, uint64_t *entry, uint64_t *sp_out, int depth, struct dkl_ids *ids,
                       char *ran, size_t rn) {
  char interp[512], at[4096];  // (at: path in the container's tree, a chrooted process's)
  // one open file for all exec looks at (its kind, its set-ID bits and owner, its first bytes) and loads:
  // a file put in its place meanwhile is never run with another's credentials (sys/vfd.c)
  int fd; uint32_t mode, fu, fg;
  // (exec_first: the program is the file a descriptor has open, path its name, /dev/fd/N; or a name
  // below a directory descriptor, held (host fd dir), path its name, /dev/fd/N/name, the lookup from the
  // directory itself, not whatever N is now. Either way, a close-on-exec one leaves a script's
  // interpreter nothing to open)
  int byfd = !depth && from_fd >= 0, name_goes = !depth && from_cloexec, r;
  int xflags = 1 | (!depth && from_nofollow ? 2 : 0);
  struct lstat meta = {0};
  unsigned mount_flags = byfd ? gm_fd(from_fd, 0) : 0;
  struct guest_idmap *mapping = byfd ? gm_idmap_fd_get(from_fd) : NULL;
  if (byfd) {
    r = mount_flags & GM_NOEXEC ? -EACCES : go_exec_fd(from_fd, &meta);
    if (!r) r = sys_exec_open_fd(from_fd, &fd, &mode, &fu, &fg, meta.mode);
  }
  else if (!depth && from_dir >= 0) {
    // the name looked up from the directory held itself, as Linux does (sys_exec_open_below); where it
    // cannot be (one of the image's directories, whose identity here is its path; a link, "..", a mount
    // or a special path on the way), by the place the directory was opened through, checked to name the
    // directory held before and after: one put in its place meanwhile is never where the program is
    // found (tried again; ENOENT if it stays so)
    const char *name = strchr(path + 8, '/');  // (path: /dev/fd/N/name)
    r = !name ? -EBADF : gm_active() || gm_fd(from_dir, 1) ? 1 : sys_exec_open_below(from_dir, name + 1, xflags & 2, &fd, &mode, &fu, &fg);
    for (int tries = 0, by_path = r == 1; by_path && tries < 8; tries++) {
      char dir[4096], below[4096];
      if (sys_fd_guest(from_dir, dir, sizeof dir) < 0) { r = -EBADF; break; }  // (the place it was opened through)
      if (sys_rooted() || gm_active() || gm_fd(from_dir, 1)) {
        if ((r = sys_chroot_path(from_dir, name + 1, !(xflags & 2), 0, below))) break;
        mount_flags = gm_flags(below);
        guest_idmap_put(mapping);
        mapping = gm_idmap_path_get(below);
        if (gm_fd(from_dir, 1) && (int)gm_fd(from_dir, 1) != gm_id(dir)) { r = -116; break; }
        if ((r = go_exec_path(below, &meta)) || (r = gm_path(dir, dir, 0))) break;
      }
      else if (snprintf(below, sizeof below, "%s%s", strcmp(dir, "/") ? dir : "", name) >= (int)sizeof below) { r = -36; break; }
      if (!sys_same_file(from_dir, dir)) { r = -2; continue; }
      if ((r = sys_exec_open(below, &fd, &mode, &fu, &fg, meta.mode ? 0 : xflags))) break;
      if (sys_same_file(from_dir, dir)) break;
      sys_fd_close(fd);
      r = -2;
    }
    if (r == 1) r = -2;
  } else {
    r = (sys_rooted() || gm_active()) ? sys_chroot_path(-100, path, !(xflags & 2), 0, at) : (int)(strlcpy(at, path, sizeof at) >= sizeof at) * -36;
    if (!r) { mount_flags = gm_flags(at); mapping = gm_idmap_path_get(at); r = go_exec_path(at, &meta); }
    if (!r) r = sys_exec_open(at, &fd, &mode, &fu, &fg, meta.mode ? 0 : xflags);
  }
  int whole = !byfd && !(!depth && from_dir >= 0);  // (path the program's own, each directory on it searched)
  if (!depth) { from_fd = from_dir = -1; from_cloexec = from_nofollow = 0; }
  if (r) { guest_idmap_put(mapping); return r; }
  mount_flags |= gm_fd(fd, 0);  // the retained mount of a procfs descriptor
  if (!mapping) mapping = gm_idmap_fd_get(fd);  // reopen of a retained file descriptor
  int idmapped = mapping != NULL;
  if (meta.mode) {
    // Separate metadata and payload cannot attest one another's set-ID bits or capabilities.
    mount_flags |= GM_NOSUID;
    mode = meta.mode; fu = meta.uid; fg = meta.gid;
  }
  fu = guest_idmap_to_vfs(mapping, fu, 0);
  fg = guest_idmap_to_vfs(mapping, fg, 1);
  guest_idmap_put(mapping);
  // The mapped final ownership belongs to the logical mount; its ancestors were searched during the walk.
  if ((r = perm_exec(whole && !meta.mode && !idmapped ? at : NULL, mode, fu, fg))) { sys_fd_close(fd); return r; }  // (the caller's x: sys/perm.c)
  if (exe_writers(fd)) { sys_fd_close(fd); return -26; }  // ETXTBSY: open for writing somewhere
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
  int machine = hn >= 20 && !memcmp(head, "\177ELF", 4) ? (unsigned char)head[18] | (unsigned char)head[19] << 8 : 0;
  m->x86 = machine == 62 ? X86_64 : machine == 3 ? X86_32 : 0;
  int compat = m->x86 == X86_32;
  if (m->x86) m->mmap_top = compat ? 0xf7000000 : X86_LIMIT - (1ull << 31);
  // a setuid or setgid program runs as its owner (as Linux, not a script: its interpreter is what runs;
  // setgid only with group execute, and neither once no_new_privs is set, nor for a tracee whose tracer
  // lacks CAP_SYS_PTRACE); the saved ids follow the
  // effective ones
  int su = (mode & S_ISUID) != 0 && fu != UINT32_MAX;
  int sg = (mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP) && fg != UINT32_MAX;
  exec_setid = 0;
  if (!m->x86 && !(mount_flags & GM_NOSUID) && (su || sg) && !ids->no_new_privs && !(self && self->pt.unsafe)) {
    if (su) ids->e_uid = fu;
    if (sg) ids->e_gid = fg;
    exec_setid = 1;
  }
  ids->s_uid = ids->e_uid; ids->s_gid = ids->e_gid;
  ids->fs_uid = ids->e_uid; ids->fs_gid = ids->e_gid;  // (the fs ones too, as Linux's)
  // its file capabilities (an x86 program's not, as its set-ID bits: the translator in its address space
  // takes settings from its environment); the capabilities the exec gives, its task's once it is done. A
  // program that needs more than the bounding set gives (effective ones) is not run, EPERM; one whose
  // capabilities raised its permitted set clears what a set-ID one clears
  // File capability root IDs also need mount/user namespace translation. Until that is supported,
  // do not grant capabilities from an ID-mapped mount's backing inode.
  if (m->x86 || idmapped || guest_userns_active() || (mount_flags & GM_NOSUID)) memset(&exec_fc, 0, sizeof exec_fc);
  else if ((r = sys_exec_fcaps(fd, &exec_fc))) { sys_fd_close(fd); return r; }
  struct dkl_caps nc = self ? self->caps : *sys_caps();  // (the bounding set kept)
  int how = ids_exec_caps_f(ids, &nc, &exec_fc);
  if (how < 0) { sys_fd_close(fd); return -EPERM; }
  if (how & 2) exec_setid = 1;
  load_rie = self && (self->persona & 0x0400000) && !exec_setid;
  // the file loaded, as /proc/<pid>/exe names it: its own path, from the descriptor the loader has it by (as
  // Linux's d_path of it), not the name looked up again (a link changed meanwhile would lead elsewhere); the
  // name only where the descriptor tells none
  if (ran && sys_fd_guest(fd, ran, rn) < 0) strlcpy(ran, whole ? at : path, rn);
  image_t exe, ld = {0};
  uint64_t stack_top = mm_stack_top(m);
  vma_add(m, stack_top - STACK_SIZE, stack_top, PROT_READ | PROT_WRITE, MAP_PRIVATE, -1, 0, 0);
  if (m->x86 == X86_64) {  // x86-64's signal return stub (arm64's and i386's are in the vDSO)
    vma_add(m, stack_top, stack_top + PG, PROT_READ | PROT_EXEC, MAP_PRIVATE, -1, 0, 0);
    vma_find(m, stack_top)->special = VMA_TRAMP64;
  }
  load_gnu_stack = -1;
  r = load_elf_fd(m, fd, compat ? 0x56555000 : m->x86 ? 0x555555554000ull : 0xAAAAAAAA0000ull, &exe, interp, sizeof interp);
  // Keep the virtual image entry for /proc/<pid>/exe. Resolving its name to a
  // host file would copy the executable into the upper layer even on a read.
  if (!r && (vfd_is(fd) || memfd_seals(fd) >= 0)) {
    m->execfile = malloc(sizeof *m->execfile);
    if (!m->execfile) r = -ENOMEM;
    else { *m->execfile = (struct exec_file){fd, 1}; fd = -1; }
  }
  if (fd >= 0) sys_fd_close(fd);
  if (r) return r;
  // the stack executable as Linux makes it: PT_GNU_STACK's X; without one, personality's READ_IMPLIES_EXEC
  if (load_gnu_stack == 1 || (load_gnu_stack < 0 && load_rie)) {
    pthread_mutex_lock(&m->lock);
    vm_mprotect(m, stack_top - STACK_SIZE, STACK_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC);
    pthread_mutex_unlock(&m->lock);
  }
  // personality's MMAP_PAGE_ZERO (kept by an exec that took no set-ID bits): page 0 mapped, to read and run,
  // as Linux's loader maps it, for a program the new ids give CAP_SYS_RAWIO (an address below mmap_min_addr
  // asks for it); without, nothing mapped and the exec goes on, as Linux's does
  if (self && (self->persona & 0x0100000) && !exec_setid && dkl_cap(&nc, 17)) {
    pthread_mutex_lock(&m->lock);
    vma_add(m, 0, PG, PROT_READ | PROT_EXEC, MAP_PRIVATE, -1, 0, 0);
    pthread_mutex_unlock(&m->lock);
  }
  *entry = exe.entry;
  if (interp[0]) {
    int walk = sys_rooted() || gm_active();
    if (walk && ((r = sys_chroot_path(-100, interp, 1, 0, at)) || (r = go_exec_path(at, &meta)))) return r;
    if ((r = load_elf(m, walk ? at : interp, 0, &ld, NULL, 0))) return r;
    *entry = ld.entry;
  }
  int64_t vdso = vdso_map(m);  // (after the program and its interpreter, below them, as Linux places it)
  if (vdso < 0) return (int)vdso;
  m->brk_base = m->brk_cur = PG_ROUND(m->brk_base) + 0x100000;
  // strings, then argv, envp and auxv, in the new mm (the calling task still uses the old one)
  int argc = 0, envc = 0;
  while (argv[argc]) argc++;
  while (envp[envc]) envc++;
  size_t need = strlen(path) + 64 + 16 * 8 * 2 + 256;
  for (int i = 0; i < argc; i++) need += strlen(argv[i]) + 9;
  for (int i = 0; i < envc; i++) need += strlen(envp[i]) + 9;
  if (need > STACK_SIZE / 4) return -E2BIG;
  uint64_t sp = stack_top;
#define PUSH(src, n) ({ size_t len_ = (n); sp -= len_; if ((r = user_write(m, sp, (src), len_))) goto out; sp; })
  uint64_t *aptr = calloc(argc + 1, 8), *eptr = calloc(envc + 1, 8);
  if (!aptr || !eptr) { r = -ENOMEM; goto out; }
  uint64_t execfn = PUSH(path, strlen(path) + 1);
  for (int i = envc - 1; i >= 0; i--) eptr[i] = PUSH(envp[i], strlen(envp[i]) + 1);
  for (int i = argc - 1; i >= 0; i--) aptr[i] = PUSH(argv[i], strlen(argv[i]) + 1);
  uint8_t rnd[16]; arc4random_buf(rnd, 16);
  uint64_t rndp = PUSH(rnd, 16);
  const char *arch = compat ? "i686" : m->x86 ? "x86_64" : "aarch64";
  uint64_t platform = PUSH(arch, strlen(arch) + 1);
  sp &= ~15ull;
  uint64_t aux[] = {3, exe.phdr, 4, compat ? sizeof(phdr32_t) : sizeof(phdr_t), 5, (uint64_t)exe.phnum, 6, PG, 7, interp[0] ? ld.bias : 0, 8, 0, 9, exe.entry,
                    11, guest_user_id_export(ids->r_uid, 0), 12, guest_user_id_export(ids->e_uid, 0),
                    13, guest_user_id_export(ids->r_gid, 1), 14, guest_user_id_export(ids->e_gid, 1), 15, platform,
                    16, compat ? 0x078bfbff : m->x86 ? 6 : (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8),
                    17, 100, 23, ids->e_uid != ids->r_uid || ids->e_gid != ids->r_gid || (how & 1), 25, rndp, 26, 0, 31, execfn,
                    33, (uint64_t)vdso, compat ? 32 : 1, compat ? vdso_vsyscall(m) : 0,  // AT_SYSINFO_EHDR; i386's AT_SYSINFO (else AT_IGNORE)
                    0, 0};
  _Static_assert(sizeof aux <= sizeof m->auxv, "auxv");
  memcpy(m->auxv, aux, sizeof aux);
  size_t words = 1 + (argc + 1) + (envc + 1) + sizeof aux / 8;
  size_t width = compat ? 4 : 8;
  sp = (sp - words * width) & ~15ull;
  void *stack = malloc(words * width);
  if (!stack) { r = -ENOMEM; goto out; }
  if (compat) {
    uint32_t *w = stack;
    *w++ = argc;
    for (int i = 0; i <= argc; ++i) *w++ = (uint32_t)aptr[i];
    for (int i = 0; i <= envc; ++i) *w++ = (uint32_t)eptr[i];
    for (size_t i = 0; i < sizeof aux / sizeof *aux; ++i) *w++ = (uint32_t)aux[i];
  } else {
    uint64_t *w = stack;
    *w++ = argc;
    memcpy(w, aptr, (argc + 1) * 8); w += argc + 1;
    memcpy(w, eptr, (envc + 1) * 8); w += envc + 1;
    memcpy(w, aux, sizeof aux);
  }
#undef PUSH
  r = user_write(m, sp, stack, words * width);
  free(stack);
  if (!r) *sp_out = sp;
out:
  free(aptr); free(eptr);
  return r;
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

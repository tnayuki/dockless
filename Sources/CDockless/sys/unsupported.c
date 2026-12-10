// What a container asked for that dockless does not have, or answered only in part: a system call it
// has no case for, an ioctl, fcntl, prctl or socket option it does not know, a mapping it shares less
// than Linux would. Each kind of thing once per engine, as a line appended to --unsupported's file
// (the server's container directory: an exec's engine appends to the same one), for the server to show
// (docker inspect's Dockless.Unsupported, dockless unsupported) and make compat to list:
//
//   kind TAB code TAB name TAB comm
//
// code the number(s) as asked, name what Linux calls it (empty when unknown here), comm the process's.
// What callers do as well without (quiet, below) is not written. DOCKLESS_UNIMPL=1 puts the same lines
// on stderr too.
#include "sys.h"
#include <dockless_testing.h>
#include <os/lock.h>

// Linux 6.8 arm64 (asm-generic) system call names by number; NULL where none
static const char *const call_names[462] = {
  [0] = "io_setup", [1] = "io_destroy", [2] = "io_submit", [3] = "io_cancel", [4] = "io_getevents", [5] = "setxattr",
  [6] = "lsetxattr", [7] = "fsetxattr", [8] = "getxattr", [9] = "lgetxattr", [10] = "fgetxattr", [11] = "listxattr",
  [12] = "llistxattr", [13] = "flistxattr", [14] = "removexattr", [15] = "lremovexattr", [16] = "fremovexattr",
  [17] = "getcwd", [18] = "lookup_dcookie", [19] = "eventfd2", [20] = "epoll_create1", [21] = "epoll_ctl",
  [22] = "epoll_pwait", [23] = "dup", [24] = "dup3", [25] = "fcntl", [26] = "inotify_init1",
  [27] = "inotify_add_watch", [28] = "inotify_rm_watch", [29] = "ioctl", [30] = "ioprio_set", [31] = "ioprio_get",
  [32] = "flock", [33] = "mknodat", [34] = "mkdirat", [35] = "unlinkat", [36] = "symlinkat", [37] = "linkat",
  [38] = "renameat", [39] = "umount2", [40] = "mount", [41] = "pivot_root", [42] = "nfsservctl", [43] = "statfs",
  [44] = "fstatfs", [45] = "truncate", [46] = "ftruncate", [47] = "fallocate", [48] = "faccessat", [49] = "chdir",
  [50] = "fchdir", [51] = "chroot", [52] = "fchmod", [53] = "fchmodat", [54] = "fchownat", [55] = "fchown",
  [56] = "openat", [57] = "close", [58] = "vhangup", [59] = "pipe2", [60] = "quotactl", [61] = "getdents64",
  [62] = "lseek", [63] = "read", [64] = "write", [65] = "readv", [66] = "writev", [67] = "pread64", [68] = "pwrite64",
  [69] = "preadv", [70] = "pwritev", [71] = "sendfile", [72] = "pselect6", [73] = "ppoll", [74] = "signalfd4",
  [75] = "vmsplice", [76] = "splice", [77] = "tee", [78] = "readlinkat", [79] = "newfstatat", [80] = "fstat",
  [81] = "sync", [82] = "fsync", [83] = "fdatasync", [84] = "sync_file_range2", [85] = "timerfd_create",
  [86] = "timerfd_settime", [87] = "timerfd_gettime", [88] = "utimensat", [89] = "acct", [90] = "capget",
  [91] = "capset", [92] = "personality", [93] = "exit", [94] = "exit_group", [95] = "waitid",
  [96] = "set_tid_address", [97] = "unshare", [98] = "futex", [99] = "set_robust_list", [100] = "get_robust_list",
  [101] = "nanosleep", [102] = "getitimer", [103] = "setitimer", [104] = "kexec_load", [105] = "init_module",
  [106] = "delete_module", [107] = "timer_create", [108] = "timer_gettime", [109] = "timer_getoverrun",
  [110] = "timer_settime", [111] = "timer_delete", [112] = "clock_settime", [113] = "clock_gettime",
  [114] = "clock_getres", [115] = "clock_nanosleep", [116] = "syslog", [117] = "ptrace", [118] = "sched_setparam",
  [119] = "sched_setscheduler", [120] = "sched_getscheduler", [121] = "sched_getparam", [122] = "sched_setaffinity",
  [123] = "sched_getaffinity", [124] = "sched_yield", [125] = "sched_get_priority_max",
  [126] = "sched_get_priority_min", [127] = "sched_rr_get_interval", [128] = "restart_syscall", [129] = "kill",
  [130] = "tkill", [131] = "tgkill", [132] = "sigaltstack", [133] = "rt_sigsuspend", [134] = "rt_sigaction",
  [135] = "rt_sigprocmask", [136] = "rt_sigpending", [137] = "rt_sigtimedwait", [138] = "rt_sigqueueinfo",
  [139] = "rt_sigreturn", [140] = "setpriority", [141] = "getpriority", [142] = "reboot", [143] = "setregid",
  [144] = "setgid", [145] = "setreuid", [146] = "setuid", [147] = "setresuid", [148] = "getresuid",
  [149] = "setresgid", [150] = "getresgid", [151] = "setfsuid", [152] = "setfsgid", [153] = "times",
  [154] = "setpgid", [155] = "getpgid", [156] = "getsid", [157] = "setsid", [158] = "getgroups", [159] = "setgroups",
  [160] = "uname", [161] = "sethostname", [162] = "setdomainname", [163] = "getrlimit", [164] = "setrlimit",
  [165] = "getrusage", [166] = "umask", [167] = "prctl", [168] = "getcpu", [169] = "gettimeofday",
  [170] = "settimeofday", [171] = "adjtimex", [172] = "getpid", [173] = "getppid", [174] = "getuid",
  [175] = "geteuid", [176] = "getgid", [177] = "getegid", [178] = "gettid", [179] = "sysinfo", [180] = "mq_open",
  [181] = "mq_unlink", [182] = "mq_timedsend", [183] = "mq_timedreceive", [184] = "mq_notify",
  [185] = "mq_getsetattr", [186] = "msgget", [187] = "msgctl", [188] = "msgrcv", [189] = "msgsnd", [190] = "semget",
  [191] = "semctl", [192] = "semtimedop", [193] = "semop", [194] = "shmget", [195] = "shmctl", [196] = "shmat",
  [197] = "shmdt", [198] = "socket", [199] = "socketpair", [200] = "bind", [201] = "listen", [202] = "accept",
  [203] = "connect", [204] = "getsockname", [205] = "getpeername", [206] = "sendto", [207] = "recvfrom",
  [208] = "setsockopt", [209] = "getsockopt", [210] = "shutdown", [211] = "sendmsg", [212] = "recvmsg",
  [213] = "readahead", [214] = "brk", [215] = "munmap", [216] = "mremap", [217] = "add_key", [218] = "request_key",
  [219] = "keyctl", [220] = "clone", [221] = "execve", [222] = "mmap", [223] = "fadvise64", [224] = "swapon",
  [225] = "swapoff", [226] = "mprotect", [227] = "msync", [228] = "mlock", [229] = "munlock", [230] = "mlockall",
  [231] = "munlockall", [232] = "mincore", [233] = "madvise", [234] = "remap_file_pages", [235] = "mbind",
  [236] = "get_mempolicy", [237] = "set_mempolicy", [238] = "migrate_pages", [239] = "move_pages",
  [240] = "rt_tgsigqueueinfo", [241] = "perf_event_open", [242] = "accept4", [243] = "recvmmsg",
  [244] = "arch_specific_syscall", [260] = "wait4", [261] = "prlimit64", [262] = "fanotify_init",
  [263] = "fanotify_mark", [264] = "name_to_handle_at", [265] = "open_by_handle_at", [266] = "clock_adjtime",
  [267] = "syncfs", [268] = "setns", [269] = "sendmmsg", [270] = "process_vm_readv", [271] = "process_vm_writev",
  [272] = "kcmp", [273] = "finit_module", [274] = "sched_setattr", [275] = "sched_getattr", [276] = "renameat2",
  [277] = "seccomp", [278] = "getrandom", [279] = "memfd_create", [280] = "bpf", [281] = "execveat",
  [282] = "userfaultfd", [283] = "membarrier", [284] = "mlock2", [285] = "copy_file_range", [286] = "preadv2",
  [287] = "pwritev2", [288] = "pkey_mprotect", [289] = "pkey_alloc", [290] = "pkey_free", [291] = "statx",
  [292] = "io_pgetevents", [293] = "rseq", [294] = "kexec_file_load", [403] = "clock_gettime64",
  [404] = "clock_settime64", [405] = "clock_adjtime64", [406] = "clock_getres_time64",
  [407] = "clock_nanosleep_time64", [408] = "timer_gettime64", [409] = "timer_settime64", [410] = "timerfd_gettime64",
  [411] = "timerfd_settime64", [412] = "utimensat_time64", [413] = "pselect6_time64", [414] = "ppoll_time64",
  [416] = "io_pgetevents_time64", [417] = "recvmmsg_time64", [418] = "mq_timedsend_time64",
  [419] = "mq_timedreceive_time64", [420] = "semtimedop_time64", [421] = "rt_sigtimedwait_time64",
  [422] = "futex_time64", [423] = "sched_rr_get_interval_time64", [424] = "pidfd_send_signal",
  [425] = "io_uring_setup", [426] = "io_uring_enter", [427] = "io_uring_register", [428] = "open_tree",
  [429] = "move_mount", [430] = "fsopen", [431] = "fsconfig", [432] = "fsmount", [433] = "fspick",
  [434] = "pidfd_open", [435] = "clone3", [436] = "close_range", [437] = "openat2", [438] = "pidfd_getfd",
  [439] = "faccessat2", [440] = "process_madvise", [441] = "epoll_pwait2", [442] = "mount_setattr",
  [443] = "quotactl_fd", [444] = "landlock_create_ruleset", [445] = "landlock_add_rule",
  [446] = "landlock_restrict_self", [447] = "memfd_secret", [448] = "process_mrelease", [449] = "futex_waitv",
  [450] = "set_mempolicy_home_node", [451] = "cachestat", [452] = "fchmodat2", [453] = "map_shadow_stack",
  [454] = "futex_wake", [455] = "futex_wait", [456] = "futex_requeue", [457] = "statmount", [458] = "listmount",
  [459] = "lsm_get_self_attr", [460] = "lsm_set_self_attr", [461] = "lsm_list_modules",
};

static const char *const kinds[] = {
  [U_SYSCALL] = "syscall", [U_IOCTL] = "ioctl", [U_FCNTL] = "fcntl", [U_PRCTL] = "prctl",
  [U_SOCKOPT] = "sockopt", [U_MMAP_SHARED] = "mmap-shared", [U_AMD64_SYSCALL] = "amd64-syscall",
  [U_SOCKOPT_KEPT] = "sockopt-kept",
};
_Static_assert(sizeof kinds / sizeof *kinds == U_KINDS, "a name for every kind");

// not marks against the container (from make compat's 33 images): what its callers try first and do as
// well without, and hints whose loss changes how fast, not what comes out. Not here: a socket option
// dockless keeps and reads back but does not apply whose effect a program counts on (TCP_USER_TIMEOUT: a
// dead peer found later, IP_TRANSPARENT)
static const struct { uint8_t kind; int64_t a, b; } quiet[] = {
  {U_SYSCALL, 0, 0},    // io_setup: MariaDB, MySQL and nginx go on with threads
  {U_SYSCALL, 425, 0},  // io_uring_setup: MariaDB, Node (libuv) go on with epoll and threads
  {U_SYSCALL, 434, 0},  // pidfd_open: Go waits for its children as before
  {U_SYSCALL, 452, 0},  // fchmodat2: glibc and tar go on with fchmodat
  {U_SYSCALL, 76, 0},   // splice: cat copies with read and write
  {U_FCNTL, 1031, 0},   // F_SETPIPE_SZ: a pipe of the size it has (cat)
  {U_FCNTL, 1032, 0},   // F_GETPIPE_SZ: bash puts a here-document in a file rather than a pipe
  {U_SOCKOPT, 6, 31},   // TCP_ULP "tls": OpenSSL encrypts its records itself (MariaDB)
  {U_SOCKOPT, 17, 103}, {U_SOCKOPT, 17, 104},  // UDP_SEGMENT, UDP_GRO: haproxy sends a datagram at a time
  {U_SOCKOPT, 6, 14},   // TCP_MD5SIG: haproxy's probe at start (one configured to sign fails, and says so)
  {U_SOCKOPT_KEPT, 6, 3},   // TCP_CORK: segments go as written
  {U_SOCKOPT_KEPT, 6, 9},   // TCP_DEFER_ACCEPT: accept as soon as connected, not at the first data (Apache)
  {U_SOCKOPT_KEPT, 6, 12},  // TCP_QUICKACK: when ACKs go (the JVM)
  {U_SOCKOPT_KEPT, 6, 36},  // TCP_INQ: applied (sys/socket.c reads it)
  {U_SOCKOPT_KEPT, 0, 10},  // IP_MTU_DISCOVER: path MTU discovery on the loopback and the Mac's own
  {U_SOCKOPT_KEPT, 0, 11},  // IP_RECVERR: no ICMP errors to queue (Apache, glibc's resolver)
  {U_SOCKOPT_KEPT, 0, 15},  // IP_FREEBIND: a bind to an address not the container's fails, and says so (MariaDB)
  {U_SOCKOPT_KEPT, 1, 12},  // SO_PRIORITY: no queueing disciplines to order
};

// prctl's options Linux 6.8 has on arm64 that sys_prctl refuses (EINVAL, as a kernel without them); an
// option number Linux has not either is not recorded (programs probing the kernel ask one)
static const char *prctl_name(int64_t o) {
  switch (o) {
    case 21: return "PR_GET_SECCOMP"; case 22: return "PR_SET_SECCOMP"; case 54: return "PR_PAC_RESET_KEYS";
    case 55: return "PR_SET_TAGGED_ADDR_CTRL"; case 56: return "PR_GET_TAGGED_ADDR_CTRL"; case 59: return "PR_SET_SYSCALL_USER_DISPATCH";
    case 60: return "PR_PAC_SET_ENABLED_KEYS"; case 61: return "PR_PAC_GET_ENABLED_KEYS"; case 62: return "PR_SCHED_CORE";
    case 65: return "PR_SET_MDWE"; case 66: return "PR_GET_MDWE"; case 67: return "PR_SET_MEMORY_MERGE"; case 68: return "PR_GET_MEMORY_MERGE";
    case 0x41555856: return "PR_GET_AUXV";
  }
  return "";
}

static int out_fd = -1, to_stderr = -1;  // (-1: DOCKLESS_UNIMPL not looked at yet)
static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
#define SEEN 4096
static struct { uint8_t used, kind; int64_t a, b; } seen[SEEN];

int unsupported_open(const char *path) {
  if (!path) return 0;
  out_fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
  return out_fd < 0 ? -1 : 0;
}

// 1 the first time this engine sees (kind, a, b), 0 after (and once the table is full)
static int first(int kind, int64_t a, int64_t b) {
  uint64_t h = ((uint64_t)kind * 0x9E3779B97F4A7C15ull) ^ ((uint64_t)a * 0xC2B2AE3D27D4EB4Full) ^ (uint64_t)b;
  h ^= h >> 29;
  int r = 0;
  os_unfair_lock_lock(&lock);
  for (unsigned k = 0; k < SEEN; k++) {
    unsigned i = (unsigned)(h + k) % SEEN;
    if (!seen[i].used) { seen[i].used = 1; seen[i].kind = (uint8_t)kind; seen[i].a = a; seen[i].b = b; r = 1; break; }
    if (seen[i].kind == kind && seen[i].a == a && seen[i].b == b) break;
  }
  os_unfair_lock_unlock(&lock);
  return r;
}

static const char *fcntl_name(int64_t c) {
  switch (c) {
    case 10: return "F_SETSIG"; case 11: return "F_GETSIG"; case 15: return "F_SETOWN_EX"; case 16: return "F_GETOWN_EX";
    case 17: return "F_GETOWNER_UIDS"; case 1024: return "F_SETLEASE"; case 1025: return "F_GETLEASE"; case 1026: return "F_NOTIFY";
    case 1029: return "F_CANCELLK"; case 1031: return "F_SETPIPE_SZ"; case 1032: return "F_GETPIPE_SZ"; case 1033: return "F_ADD_SEALS";
    case 1034: return "F_GET_SEALS"; case 1035: return "F_GET_RW_HINT"; case 1036: return "F_SET_RW_HINT";
    case 1037: return "F_GET_FILE_RW_HINT"; case 1038: return "F_SET_FILE_RW_HINT";
  }
  return "";
}

void unsupported_note(int kind, int64_t a, int64_t b) {
  if (to_stderr < 0) to_stderr = getenv("DOCKLESS_UNIMPL") != NULL;
  if (kind == U_PRCTL && !*prctl_name(a)) return;  // (an option Linux has not either: its answer too)
  if ((out_fd < 0 && !to_stderr) || kind < 0 || kind >= U_KINDS) return;
  for (unsigned k = 0; k < sizeof quiet / sizeof *quiet; k++) if (quiet[k].kind == kind && quiet[k].a == a && quiet[k].b == b) return;
  if (!first(kind, a, b)) return;
  char code[64];
  const char *name = "";
  switch (kind) {
    case U_SYSCALL:
      snprintf(code, sizeof code, "%lld", (long long)a);
      if (a >= 0 && a < (int64_t)(sizeof call_names / sizeof *call_names) && call_names[a]) name = call_names[a];
      break;
    case U_IOCTL: snprintf(code, sizeof code, "%#llx", (unsigned long long)a); break;
    case U_FCNTL: snprintf(code, sizeof code, "%lld", (long long)a); name = fcntl_name(a); break;
    case U_PRCTL: snprintf(code, sizeof code, "%lld", (long long)a); name = prctl_name(a); break;
    case U_SOCKOPT: case U_SOCKOPT_KEPT: snprintf(code, sizeof code, "%lld:%lld", (long long)a, (long long)b); break;  // level:name
    case U_MMAP_SHARED: snprintf(code, sizeof code, "%s", a ? "anonymous" : "file"); break;
    default: snprintf(code, sizeof code, "%lld", (long long)a);
  }
  char comm[16];
  vm_task_comm(comm, sizeof comm);
  char line[256];
  int n = snprintf(line, sizeof line, "%s\t%s\t%s\t%s\n", kinds[kind], code, name, comm);
  if (n <= 0 || n >= (int)sizeof line) return;
  if (out_fd >= 0) (void)!write(out_fd, line, (size_t)n);  // (one write: O_APPEND keeps engines' lines whole)
  if (to_stderr) fprintf(stderr, "[dockless] unsupported %s", line);
}

void dkl_test_unsupported_reset(void) {
  os_unfair_lock_lock(&lock);
  memset(seen, 0, sizeof seen);
  os_unfair_lock_unlock(&lock);
  if (out_fd >= 0) close(out_fd);
  out_fd = -1;
  to_stderr = -1;
}

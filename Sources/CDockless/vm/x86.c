// The engine translates x86-64 syscall arguments to the arm64 Linux ABI.
// Each becomes its arm64 counterpart, the same call where Linux has one under another number, the *at
// form of an old one (open, access, ...); the rest ENOSYS (vm_syscall).
#include "vm.h"

// x86-64's number to arm64's for the calls that are the same on both (0: none)
static const uint16_t same[335] = {
  [0] = 63,    [1] = 64,    [3] = 57,    [8] = 62,    [9] = 222,   [10] = 226,  [11] = 215,  [12] = 214,  [13] = 134,
  [14] = 135,  [16] = 29,   [17] = 67,   [18] = 68,   [19] = 65,   [20] = 66,   [24] = 124,  [25] = 216,  [26] = 227,
  [27] = 232,  [28] = 233,  [29] = 194,  [30] = 196,  [31] = 195,  [32] = 23,   [35] = 101,  [36] = 102,  [38] = 103,
  [39] = 172,  [40] = 71,   [41] = 198,  [42] = 203,  [43] = 202,  [44] = 206,  [45] = 207,  [46] = 211,  [47] = 212,
  [48] = 210,  [49] = 200,  [50] = 201,  [51] = 204,  [52] = 205,  [53] = 199,  [54] = 208,  [55] = 209,  [59] = 221,
  [60] = 93,   [61] = 260,  [62] = 129,  [64] = 190,  [65] = 193,  [66] = 191,  [67] = 197,  [68] = 186,  [69] = 189,
  [70] = 188,  [71] = 187,  [72] = 25,   [73] = 32,   [74] = 82,   [75] = 83,   [76] = 45,   [77] = 46,   [79] = 17,
  [80] = 49,   [81] = 50,   [91] = 52,   [93] = 55,   [95] = 166,  [96] = 169,  [97] = 163,  [98] = 165,  [99] = 179,
  [100] = 153, [101] = 117, [102] = 174, [103] = 116, [104] = 176, [105] = 146, [106] = 144, [107] = 175, [108] = 177,
  [109] = 154, [110] = 173, [112] = 157, [113] = 145, [114] = 143, [115] = 158, [116] = 159, [117] = 147, [118] = 148,
  [119] = 149, [120] = 150, [121] = 155, [122] = 151, [123] = 152, [124] = 156, [125] = 90,  [126] = 91,  [127] = 136,
  [128] = 137, [129] = 138, [130] = 133, [131] = 132, [135] = 92,  [137] = 43,  [138] = 44,  [140] = 141, [141] = 140,
  [142] = 118, [143] = 121, [144] = 119, [145] = 120, [146] = 125, [147] = 126, [148] = 127, [149] = 228, [150] = 229,
  [151] = 230, [152] = 231, [153] = 58,  [155] = 41,  [157] = 167, [159] = 171, [160] = 164, [161] = 51,  [162] = 81,
  [163] = 89,  [164] = 170, [165] = 40,  [166] = 39,  [167] = 224, [168] = 225, [169] = 142, [170] = 161, [171] = 162,
  [175] = 105, [176] = 106, [179] = 60,  [186] = 178, [187] = 213, [188] = 5,   [189] = 6,   [190] = 7,   [191] = 8,
  [192] = 9,   [193] = 10,  [194] = 11,  [195] = 12,  [196] = 13,  [197] = 14,  [198] = 15,  [199] = 16,  [200] = 130,
  [202] = 98,  [203] = 122, [204] = 123, [206] = 0,   [207] = 1,   [208] = 4,   [209] = 2,   [210] = 3,   [212] = 18,
  [216] = 234, [217] = 61,  [218] = 96,  [219] = 128, [220] = 192, [221] = 223, [222] = 107, [223] = 110, [224] = 108,
  [225] = 109, [226] = 111, [227] = 112, [228] = 113, [229] = 114, [230] = 115, [231] = 94,  [233] = 21,  [234] = 131,
  [237] = 235, [238] = 237, [239] = 236, [240] = 180, [241] = 181, [242] = 182, [243] = 183, [244] = 184, [245] = 185,
  [246] = 104, [247] = 95,  [248] = 217, [249] = 218, [250] = 219, [251] = 30,  [252] = 31,  [254] = 27,  [255] = 28,
  [256] = 238, [257] = 56,  [258] = 34,  [259] = 33,  [260] = 54,  [263] = 35,  [264] = 38,  [265] = 37,  [266] = 36,
  [267] = 78,  [268] = 53,  [269] = 48,  [270] = 72,  [271] = 73,  [272] = 97,  [273] = 99,  [274] = 100, [275] = 76,
  [276] = 77,  [277] = 84,  [278] = 75,  [279] = 239, [280] = 88,  [281] = 22,  [283] = 85,  [285] = 47,  [286] = 86,
  [287] = 87,  [288] = 242, [289] = 74,  [290] = 19,  [291] = 20,  [292] = 24,  [293] = 59,  [294] = 26,  [295] = 69,
  [296] = 70,  [297] = 240, [298] = 241, [299] = 243, [300] = 262, [301] = 263, [302] = 261, [303] = 264, [304] = 265,
  [305] = 266, [306] = 267, [307] = 269, [308] = 268, [309] = 168, [310] = 270, [311] = 271, [312] = 272, [313] = 273,
  [314] = 274, [315] = 275, [316] = 276, [317] = 277, [318] = 278, [319] = 279, [320] = 294, [321] = 280, [322] = 281,
  [323] = 282, [324] = 283, [325] = 284, [326] = 285, [327] = 286, [328] = 287, [329] = 288, [330] = 289, [331] = 290,
  [332] = 291, [333] = 292, [334] = 293,
};

// open's flags: four bits are elsewhere on x86-64 (O_DIRECT, O_LARGEFILE, O_DIRECTORY, O_NOFOLLOW)
static const uint64_t OFL[][2] = {{0x4000, 0x10000}, {0x8000, 0x20000}, {0x10000, 0x4000}, {0x20000, 0x8000}};
static uint64_t oflags(uint64_t f, int to_arm) {
  uint64_t out = f;
  for (int k = 0; k < 4; k++) out &= ~OFL[k][to_arm ? 0 : 1];
  for (int k = 0; k < 4; k++) if (f & OFL[k][to_arm ? 0 : 1]) out |= OFL[k][to_arm ? 1 : 0];
  return out;
}

uint64_t x86_oflags(uint64_t f) { return oflags(f, 1); }

// a[]: the call's registers (x0..x5, x8 its number); made the arm64 call's in place: its number, or -1
// (none: ENOSYS); *post: what x86_post does with the result (X86_*)
int x86_call(uint64_t *a, int *post) {
  uint64_t n = a[8] - DKL_X86;
  int r = -1;
  *post = 0;
  if (n < sizeof same / sizeof *same && same[n]) r = same[n];
  if (n >= 424 && n < 470) r = (int)n;  // (from pidfd_send_signal on, one numbering for both)
  if (n == 257) a[2] = oflags(a[2], 1);  // openat's flags
  if (n == 72 && a[1] == 4) a[2] = oflags(a[2], 1);  // fcntl F_SETFL
  if (n == 72 && a[1] == 3) *post = X86_GETFL;  // F_GETFL: x86-64's bits back
  if (r < 0) switch (n) {  // an old call: its *at form, the working directory's (AT_FDCWD)
    case 7:  // poll with a millisecond timeout, converted by vm_syscall
      a[2] = a[3] = 0; r = 73; break;
    case 23:  // select with a timeval
      a[5] = 0; r = 72; break;
    case 34:  // pause
      a[0] = a[1] = a[2] = a[3] = 0; r = 73; break;
    case 78: r = 61; break;  // getdents, type at the end
    case 132: case 235:  // utime, utimes
      a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100;
      // fall through
    case 261: a[3] = 0; r = 88; break;  // futimesat
    case 213: a[0] = 0; r = 20; break;  // epoll_create
    case 232: a[4] = 0; r = 22; break;  // epoll_wait
    case 2:  // open (path, flags, mode)
      a[3] = a[2]; a[2] = oflags(a[1], 1); a[1] = a[0]; a[0] = (uint64_t)-100; r = 56; break;
    case 85:  // creat (path, mode): openat O_CREAT|O_WRONLY|O_TRUNC
      a[3] = a[1]; a[2] = 01101; a[1] = a[0]; a[0] = (uint64_t)-100; r = 56; break;
    case 21:  // access (path, mode)
      a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100; a[3] = 0; r = 48; break;
    case 89:  // readlink (path, buf, size)
      a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100; r = 78; break;
    case 87:  // unlink (path)
      a[1] = a[0]; a[0] = (uint64_t)-100; a[2] = 0; r = 35; break;
    case 84:  // rmdir (path): unlinkat AT_REMOVEDIR
      a[1] = a[0]; a[0] = (uint64_t)-100; a[2] = 0x200; r = 35; break;
    case 83:  // mkdir (path, mode)
      a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100; r = 34; break;
    case 82:  // rename (old, new): renameat2
      a[3] = a[1]; a[2] = (uint64_t)-100; a[1] = a[0]; a[0] = (uint64_t)-100; a[4] = 0; r = 276; break;
    case 86:  // link (old, new)
      a[3] = a[1]; a[2] = (uint64_t)-100; a[1] = a[0]; a[0] = (uint64_t)-100; a[4] = 0; r = 37; break;
    case 88:  // symlink (target, path)
      a[2] = a[1]; a[1] = (uint64_t)-100; r = 36; break;
    case 90:  // chmod (path, mode)
      a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100; r = 53; break;
    case 92: case 94:  // chown, lchown (path, uid, gid)
      a[4] = n == 94 ? 0x100 : 0; a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100; r = 54; break;
    case 22:  // pipe (fds)
      a[1] = 0; r = 59; break;
    case 33:  // dup2 (old, new): dup3, but for old == new (dup3 says EINVAL): fcntl F_GETFD, EBADF if
              // not open, the fd if it is (*same_fd)
      if (a[0] == a[1]) { *post = X86_SAME_FD; a[1] = 1; r = 25; }
      else { a[2] = 0; r = 24; }
      break;
    case 56:  // clone (flags, stack, parent_tid, child_tid, tls): arm64's has tls before child_tid
      { uint64_t c = a[3]; a[3] = a[4]; a[4] = c; } r = 220; break;
    case 253:  // inotify_init
      a[0] = 0; r = 26; break;
    case 282:  // signalfd (fd, mask, size)
      a[3] = 0; r = 74; break;
    case 284:  // eventfd (count)
      a[1] = 0; r = 19; break;
    case 57: case 58:  // fork: clone with SIGCHLD; vfork: CLONE_VM | CLONE_VFORK as well (no copy of the address space)
      a[0] = n == 58 ? 0x4111 : 17; a[1] = a[2] = a[3] = a[4] = 0; r = 220; break;
    case 4: case 6:  // stat, lstat (path, buf): newfstatat, x86-64's struct stat made of arm64's
      a[3] = n == 6 ? 0x100 : 0; a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100; *post = X86_STAT1; r = 79; break;
    case 5:  // fstat (fd, buf)
      *post = X86_STAT1; r = 80; break;
    case 262:  // newfstatat (dirfd, path, buf, flags)
      *post = X86_STAT2; r = 79; break;
    case 63:  // uname: the machine x86-64's
      *post = X86_UNAME; r = 160; break;
    case 206:  // io_setup: arm64's 0 (the table's none)
      r = 0; break;
    case 133:  // mknod (path, mode, dev)
      a[3] = a[2]; a[2] = a[1]; a[1] = a[0]; a[0] = (uint64_t)-100; r = 33; break;
    case 111:  // getpgrp
      a[0] = 0; r = 155; break;
  }
  a[8] = r < 0 ? 0 : (uint64_t)r;
  return r;
}

// after the arm64 call (its result r; orig: x0..x5 as the program gave them): x86-64's result and
// structures
int64_t x86_post(int post, vtask_t *task, const uint64_t *orig, int64_t r) {
  if (r < 0) return r;
  mm_t *m = task->mm;
  switch (post) {
    case X86_SAME_FD: return (int64_t)orig[0];  // (dup2 of an open fd to itself)
    case X86_STAT1: case X86_STAT2: {  // arm64's struct stat (128 bytes) where x86-64's (144) goes
      // (each read and written as other results are: all 144 bytes x86-64's, EFAULT where they are not writable)
      uint64_t va = post == X86_STAT1 ? orig[1] : orig[2];  // (STAT1: the buffer the second argument)
      uint8_t s[128], b[144];
      if (user_read(m, va, s, sizeof s)) return -EFAULT;
      uint64_t dev, ino, rdev, size, blocks, t[6];
      uint32_t mode, nlink, uid, gid, blksize;
      memcpy(&dev, s, 8); memcpy(&ino, s + 8, 8); memcpy(&mode, s + 16, 4); memcpy(&nlink, s + 20, 4); memcpy(&uid, s + 24, 4);
      memcpy(&gid, s + 28, 4); memcpy(&rdev, s + 32, 8); memcpy(&size, s + 48, 8); memcpy(&blksize, s + 56, 4); memcpy(&blocks, s + 64, 8);
      memcpy(t, s + 72, 48);
      uint64_t nl = nlink, bs = blksize, zero[3] = {0, 0, 0};
      uint32_t pad = 0;
      memcpy(b, &dev, 8); memcpy(b + 8, &ino, 8); memcpy(b + 16, &nl, 8); memcpy(b + 24, &mode, 4); memcpy(b + 28, &uid, 4);
      memcpy(b + 32, &gid, 4); memcpy(b + 36, &pad, 4); memcpy(b + 40, &rdev, 8); memcpy(b + 48, &size, 8); memcpy(b + 56, &bs, 8);
      memcpy(b + 64, &blocks, 8); memcpy(b + 72, t, 48); memcpy(b + 120, zero, 24);
      return user_write(m, va, b, sizeof b) ? -EFAULT : r;
    }
    case X86_GETFL: return (int64_t)oflags((uint64_t)r, 0);
    case X86_UNAME: {  // struct utsname: 6 fields of 65 bytes, machine the fifth
      char mach[65] = {0};
      strcpy(mach, m->x86 == X86_32 || (task->persona & 0xff) == 8 ? "i686" : "x86_64");
      return user_write(m, orig[0] + 4 * 65, mach, sizeof mach) ? -EFAULT : r;
    }
  }
  return r;
}

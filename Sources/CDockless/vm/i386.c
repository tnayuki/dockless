// Linux i386 int 0x80. Translate widths before the shared x86 dispatch so
// the two modes agree on open flags and legacy calls. The numbers here
// are asm/unistd_32.h -> asm/unistd_64.h. Zero is missing except for read.
#include "vm.h"

static const uint16_t numbers[424] = {
  [1] = 60,    [2] = 57,    [4] = 1,     [5] = 2,     [6] = 3,     [7] = 61,    [8] = 85,    [9] = 86,    [10] = 87,
  [11] = 59,   [12] = 80,   [13] = 201,  [14] = 133,  [15] = 90,   [16] = 94,   [19] = 8,    [20] = 39,   [21] = 165,
  [22] = 166,  [23] = 105,  [24] = 102,  [26] = 101,  [27] = 37,   [29] = 34,   [30] = 132,  [33] = 21,   [36] = 162,
  [37] = 62,   [38] = 82,   [39] = 83,   [40] = 84,   [41] = 32,   [42] = 22,   [43] = 100,  [45] = 12,   [46] = 106,
  [47] = 104,  [49] = 107,  [50] = 108,  [51] = 163,  [52] = 166,  [54] = 16,   [55] = 72,   [57] = 109,  [60] = 95,
  [61] = 161,  [63] = 33,   [64] = 110,  [65] = 111,  [66] = 112,  [70] = 113,  [71] = 114,  [74] = 170,  [75] = 160,
  [76] = 97,   [77] = 98,   [78] = 96,   [79] = 164,  [83] = 88,   [85] = 89,   [87] = 167,  [88] = 169,  [90] = 9,
  [91] = 11,   [92] = 76,   [93] = 77,   [94] = 91,   [95] = 93,   [96] = 140,  [97] = 141,  [99] = 137,  [100] = 138,
  [103] = 103, [104] = 38,  [105] = 36,  [106] = 4,   [107] = 6,   [108] = 5,   [111] = 153, [114] = 61,  [115] = 168,
  [116] = 99,  [118] = 74,  [120] = 56,  [121] = 171, [122] = 63,  [124] = 159, [125] = 10,  [128] = 175, [129] = 176, [132] = 121,
  [133] = 81,  [136] = 135, [138] = 122, [139] = 123, [140] = 8,   [141] = 78,  [142] = 23,  [143] = 73,  [144] = 26,
  [145] = 19,  [146] = 20,  [147] = 124, [148] = 75,  [150] = 149, [151] = 150, [152] = 151, [153] = 152, [154] = 142,
  [155] = 143, [156] = 144, [157] = 145, [158] = 24,  [159] = 146, [160] = 147, [161] = 148, [162] = 35,  [163] = 25,
  [168] = 7,   [172] = 157, [173] = 15,  [174] = 13,  [175] = 14,  [176] = 127, [177] = 128, [178] = 129, [179] = 130,
  [180] = 17,  [181] = 18,  [183] = 79,  [184] = 125, [185] = 126, [186] = 131, [187] = 40,  [190] = 58,  [191] = 97,
  [192] = 9,   [193] = 76,  [194] = 77,  [195] = 4,   [196] = 6,   [197] = 5,   [198] = 94,  [199] = 102, [200] = 104,
  [201] = 107, [202] = 108, [203] = 113, [204] = 114, [205] = 115, [206] = 116, [207] = 93,  [208] = 117, [209] = 118,
  [210] = 119, [211] = 120, [212] = 92,  [213] = 105, [214] = 106, [215] = 122, [216] = 123, [217] = 155, [218] = 27,
  [219] = 28,  [220] = 217, [221] = 72,  [224] = 186, [225] = 187, [226] = 188, [227] = 189, [228] = 190, [229] = 191,
  [230] = 192, [231] = 193, [232] = 194, [233] = 195, [234] = 196, [235] = 197, [236] = 198, [237] = 199, [238] = 200,
  [239] = 40,  [240] = 202, [241] = 203, [242] = 204, [250] = 221, [252] = 231, [254] = 213, [255] = 233, [256] = 232,
  [258] = 218, [259] = 222, [260] = 223, [261] = 224, [262] = 225, [263] = 226, [264] = 227, [265] = 228, [266] = 229, [267] = 230,
  [268] = 137, [269] = 138, [270] = 234, [271] = 235, [272] = 221, [278] = 241, [284] = 247, [289] = 251, [290] = 252,
  [291] = 253, [292] = 254, [293] = 255, [295] = 257, [296] = 258, [297] = 259, [298] = 260, [299] = 261, [300] = 262,
  [301] = 263, [302] = 264, [303] = 265, [304] = 266, [305] = 267, [306] = 268, [307] = 269, [308] = 270, [309] = 271,
  [310] = 272, [311] = 273, [312] = 274, [313] = 275, [314] = 277, [315] = 276, [316] = 278, [318] = 309, [319] = 281,
  [320] = 280, [321] = 282, [322] = 283, [323] = 284, [324] = 285, [325] = 286, [326] = 287, [327] = 289, [328] = 290,
  [329] = 291, [330] = 292, [331] = 293, [332] = 294, [333] = 295, [334] = 296, [335] = 297, [340] = 302, [341] = 303,
  [342] = 304, [343] = 305, [344] = 306, [346] = 308, [350] = 313, [351] = 314, [352] = 315, [353] = 316, [354] = 317, [355] = 318,
  [356] = 319, [358] = 322, [359] = 41,  [360] = 53,  [361] = 49,  [362] = 42,  [363] = 50,  [364] = 288, [365] = 55,
  [366] = 54,  [367] = 51,  [368] = 52,  [369] = 44,  [371] = 45,  [373] = 48,  [375] = 324, [376] = 325, [377] = 326,
  [378] = 327, [379] = 328, [383] = 332, [384] = 158, [386] = 334, [395] = 29,  [396] = 31,  [397] = 30,  [398] = 67,
  [403] = 228, [404] = 227, [406] = 229, [407] = 230, [408] = 224,
  [409] = 223, [410] = 287, [411] = 286, [412] = 280, [413] = 270, [414] = 271, [257] = 216, [286] = 248, [287] = 249, [288] = 250, [347] = 310, [348] = 311, [245] = 206, [246] = 207, [247] = 208, [248] = 209, [249] = 210, [421] = 128, [422] = 202, [423] = 148,
  [393] = 64,  [394] = 66,  [399] = 68,  [400] = 69,  [401] = 70,  [402] = 71,  [420] = 220, [277] = 240, [279] = 242,
  [280] = 243, [281] = 244, [282] = 245, [337] = 299, [417] = 299, [418] = 242, [419] = 243,
  [80] = 115,  [81] = 116,  [164] = 117, [165] = 118, [170] = 119, [171] = 120, [182] = 92,  // the 16-bit id calls
};

// A converted pointer is an offset into this call's scratch space, never
// a host address or a guest mapping. A 32-bit pointer cannot name it.
// Keep the original guest range separate, including when an output aliases
// an input. Nothing here survives as a guest pointer across a syscall.
enum format { WORDS, TIME32, LIMIT, OLDLIMIT, ACTION, STAT, STAT64, INFO, SYSINFO, STATFS, STATFS64, SET, MSG, LOCK, LOCK64, SHM, SEM, MSQ, OSHM, OSEM, OMSQ, SIGEV, U16, SHMINFO };
enum { IN = 1, OUT = 2, INOUT = 3, INTERRUPTED = 4, FEWER = 8 };  // (FEWER: as many as the answer says)
struct result32 {
  uint64_t va, *buf;
  enum format fmt;
  size_t count;
  int flags;
};
static __thread struct {
  size_t used, count;
  struct result32 results[8];
  uint64_t batch, *messages;
  uint64_t msgbuf, *msg;  // msgrcv's buffer: the guest's, and the 64-bit one the call fills
  uint64_t *mask;         // sgetmask's and ssetmask's old mask, their answer
  uint64_t data[4096];
} temp;

void *i386_buffer(uint64_t va, size_t n) {
  uint64_t off = va - I386_ARGS;
  if (off > temp.used || n > temp.used - off) return NULL;
  return (uint8_t *)temp.data + off;
}

static uint64_t *reserve(uint64_t *arg, size_t bytes) {
  size_t len = (bytes + 7) & ~(size_t)7;
  if (len < bytes || len > sizeof temp.data - temp.used) return NULL;
  uint64_t *p = temp.data + temp.used / 8;
  memset(p, 0, len);
  *arg = I386_ARGS + temp.used;
  temp.used += len;
  return p;
}

static uint64_t pair(uint64_t lo, uint64_t hi) { return (hi << 32) | (uint32_t)lo; }
static uint64_t id16(uint64_t v) { return (uint16_t)v == 0xffff ? 0xffffffffull : (uint16_t)v; }

static int vector32(mm_t *m, uint64_t *addr, uint64_t count) {
  if (count > 1024) return -EINVAL;
  if (!count) return 0;
  uint64_t va = *addr;
  uint64_t *v = reserve(addr, 16 * count);
  if (!v) return -ENOMEM;
  // Expand backwards so the input and output can use the same allocation.
  if (user_read(m, va, v, count * 8)) return -EFAULT;
  for (size_t i = count; i--;) {
    uint64_t entry = v[i];
    v[2 * i] = (uint32_t)entry;
    v[2 * i + 1] = (uint64_t)(int64_t)(int32_t)(entry >> 32);  // (a length past INT32_MAX: negative, EINVAL as Linux's ssize_t)
  }
  return 0;
}

static int convert(mm_t *m, uint64_t *arg, enum format fmt, size_t count, int flags) {
  if (!*arg) return 0;
  uint64_t va = *arg;
  size_t bytes = count * 4, native = count * 8;
  switch (fmt) {
    case ACTION: bytes = 20; native = 32; break;
    case STAT: case STAT64: bytes = fmt == STAT ? 64 : 96; native = sizeof(struct lstat); break;
    case INFO: bytes = native = 128; break;
    case SYSINFO: bytes = 64; native = 112; break;
    case STATFS: case STATFS64: bytes = fmt == STATFS ? 64 : 84; native = 120; break;
    case SET: native = bytes; break;
    case LOCK: case LOCK64: bytes = fmt == LOCK ? 16 : 24; native = 32; break;
    case SHM: bytes = 84; native = 112; break;
    case SEM: bytes = 64; native = 104; break;   // semid64_ds (x86-64's, a word unused after each time)
    case MSQ: bytes = 88; native = 120; break;   // msqid64_ds
    case OSHM: bytes = 48; native = 112; break;  // without IPC_64: the old shmid_ds, semid_ds, msqid_ds
    case OSEM: bytes = 44; native = 104; break;
    case OMSQ: bytes = 56; native = 120; break;
    case SIGEV: bytes = native = 64; break;      // sigevent
    case SHMINFO: native = 72; break;            // the old shminfo's five ints of shminfo64's nine longs
    case U16: bytes = count * 2; native = count * 4; break;  // 16-bit ids, the calls' old uid_t and gid_t (32-bit ones here)
    default: break;
  }
  uint64_t *buf = reserve(arg, native);
  if (!buf || temp.count == sizeof temp.results / sizeof *temp.results) return -ENOMEM;
  if (fmt == U16 && (flags & IN)) {  // 0xffff: -1, as Linux's low2highuid
    uint16_t ids[4096];
    if (count > 4096) return -EINVAL;
    if (user_read(m, va, ids, bytes)) return -EFAULT;
    for (size_t i = 0; i < count; i++) ((uint32_t *)buf)[i] = ids[i] == 0xffff ? 0xffffffffu : ids[i];
  } else if (flags & IN) {
    uint32_t raw[32];
    if (bytes > sizeof raw || user_read(m, va, raw, bytes)) return -EFAULT;
    if (fmt == ACTION) {
      buf[0] = raw[0]; buf[1] = raw[1]; buf[2] = raw[2]; buf[3] = pair(raw[3], raw[4]);
    } else if (fmt == INFO) {
      memcpy(buf, raw, 12);
      memcpy(buf + 2, raw + 3, 112);
    } else if (fmt == SET) {
      memcpy(buf, raw, bytes);
    } else if (fmt == SEM || fmt == MSQ) {  // ipc64_perm's first 28 bytes alike; then each long a word
      uint8_t *d = (uint8_t *)buf;
      memcpy(d, raw, 28);
      if (fmt == SEM) {
        buf[6] = pair(raw[9], raw[10]); buf[8] = pair(raw[11], raw[12]); buf[10] = raw[13];
      } else {
        buf[6] = pair(raw[9], raw[10]); buf[7] = pair(raw[11], raw[12]); buf[8] = pair(raw[13], raw[14]);
        buf[9] = raw[15]; buf[10] = raw[16]; buf[11] = raw[17];
        memcpy(d + 96, raw + 18, 8);  // lspid, lrpid
      }
    } else if (fmt == OSHM || fmt == OSEM || fmt == OMSQ) {  // the old ipc_perm: 16-bit ids and mode
      const uint16_t *h = (const uint16_t *)raw;
      uint32_t *w = (uint32_t *)buf;
      memset(buf, 0, native);
      w[0] = raw[0];
      for (int i = 0; i < 5; i++) w[1 + i] = h[2 + i];
      ((uint16_t *)buf)[12] = h[7];
      if (fmt == OMSQ) buf[11] = h[24] ? h[24] : raw[10];  // msg_qbytes, or msg_lqbytes when that is 0 (as Linux)
    } else if (fmt == SHM) {  // IPC_SET: ipc64_perm's first 28 bytes alike, all it reads
      memset(buf, 0, native);
      memcpy(buf, raw, 28);
    } else if (fmt == SIGEV) {  // sigval, signo, notify, then the union (a tid; a function and its attributes)
      buf[0] = raw[0];
      memcpy((uint8_t *)buf + 8, raw + 1, 8);
      buf[2] = raw[3]; buf[3] = raw[4];
    } else if (fmt == LOCK || fmt == LOCK64) {
      buf[0] = raw[0];  // type and whence
      buf[1] = fmt == LOCK ? (uint64_t)(int32_t)raw[1] : pair(raw[1], raw[2]);
      buf[2] = fmt == LOCK ? (uint64_t)(int32_t)raw[2] : pair(raw[3], raw[4]);
      buf[3] = raw[fmt == LOCK ? 3 : 5];
    } else {
      for (size_t i = 0; i < count; ++i) {
        buf[i] = raw[i];
        if (fmt == TIME32) buf[i] = (uint64_t)(int32_t)raw[i];
        if (fmt == LIMIT && raw[i] == UINT32_MAX) buf[i] = UINT64_MAX;
      }
    }
  }
  if (flags & OUT) {
    if (!(flags & FEWER) && user_ok(m, va, bytes)) return -EFAULT;
    temp.results[temp.count++] = (struct result32){va, buf, fmt, count, flags};
  }
  return 0;
}

// Old libc uses socketcall(op, words) for these, newer releases have
// individual calls. Copy exactly the words consumed by the selected op.
static int socketcall(mm_t *m, uint64_t *a) {
  static const uint16_t calls[] = {0, 359, 361, 362, 363, 364, 367, 368, 360, 369, 371, 369, 371, 373, 366, 365, 370, 372, 364, 337, 345};
  static const uint8_t argc[] = {0, 3, 3, 3, 2, 3, 3, 3, 4, 4, 4, 6, 6, 2, 5, 5, 3, 3, 4, 5, 4};
  unsigned op = (unsigned)a[0];
  if (!op || op >= sizeof argc) return -EINVAL;
  uint32_t v[6] = {0};
  if (user_read(m, a[1], v, 4 * argc[op])) return -EFAULT;
  for (int i = 0; i < 6; i++) a[i] = v[i];
  return calls[op];
}

static int messages(mm_t *m, uint64_t *a, int receive, int batch) {
  uint64_t addr = a[1];
  size_t count = batch ? a[2] : 1;
  if (!count) return 0;
  // Each mmsghdr and its vectors share this call's allocation. sendmmsg
  // can return a short batch, with msg_len set only for completed messages.
  if (count > 256) count = 256;
  if (receive && batch && count > 6) count = 6;  // (a result each, and the timeout's: recvmmsg may return fewer)
  uint64_t *v = reserve(a + 1, count * 64);
  if (!v) return -ENOMEM;
  if (batch) {
    temp.batch = addr;
    temp.messages = v;
    a[2] = count;
  }
  for (size_t i = 0; i < count; i++) {
    uint32_t raw[7];
    uint64_t *h = v + i * 8;
    int err = user_read(m, addr + 32 * i, raw, sizeof raw);
    if (!err) {
      for (int j = 0; j < 7; ++j) h[j] = raw[j];
      err = h[3] > 1024 ? -90 : vector32(m, h + 2, h[3]);  // (past UIO_MAXIOV: a message's EMSGSIZE)
    }
    if (err) {
      if (!i) return err;
      a[2] = i;
      break;
    }
    if (receive) {
      if (user_ok(m, addr + 32 * i, sizeof raw)) return -EFAULT;
      temp.results[temp.count++] = (struct result32){addr + 32 * i, h, MSG, 0, OUT};
    }
  }
  return 0;
}

// An i386 program's inode numbers are 32 bits, folded from the engine's wider ones: an ext4 one fits, and
// glibc's non-LFS stat (stat64, then narrowed) fails with EOVERFLOW on one that doesn't. stat, stat64, statx
// and getdents all give the same (sys/file.c's linux_dirent too)
static uint64_t ino32(uint64_t ino) { return (uint32_t)(ino ^ (ino >> 32)); }
static int stat32(mm_t *m, uint64_t va, const struct lstat *s, int large) {
  uint32_t b[24] = {0};
  uint64_t ino = ino32(s->ino);
  if (large) {
    memcpy(b, &s->dev, 8);
    b[3] = (uint32_t)ino;  // the old inode field, repeated in full at offset 88
    b[4] = s->mode; b[5] = s->nlink; b[6] = s->uid; b[7] = s->gid;
    memcpy(b + 8, &s->rdev, 8);
    memcpy(b + 11, &s->size, 8);
    b[13] = s->blksize;
    memcpy(b + 14, &s->blocks, 8);
    memcpy(b + 22, &ino, 8);
  } else {
    if (s->size > INT32_MAX || s->nlink > UINT16_MAX) return -75;
    b[0] = (uint32_t)s->dev; b[1] = (uint32_t)ino;
    b[2] = (s->mode & 65535) | (s->nlink << 16);
    b[3] = (s->uid > 65535 ? 65534 : s->uid) | ((s->gid > 65535 ? 65534 : s->gid) << 16);
    b[4] = (uint32_t)s->rdev; b[5] = (uint32_t)s->size;
    b[6] = s->blksize; b[7] = (uint32_t)s->blocks;
  }
  uint32_t *ts = b + (large ? 16 : 8);
  ts[0] = (uint32_t)s->atime; ts[1] = (uint32_t)s->atime_ns;
  ts[2] = (uint32_t)s->mtime; ts[3] = (uint32_t)s->mtime_ns;
  ts[4] = (uint32_t)s->ctime; ts[5] = (uint32_t)s->ctime_ns;
  return user_write(m, va, b, large ? 96 : 64);
}

static int copyout32(mm_t *m, const struct result32 *o) {
  uint32_t b[32] = {0};
  const uint64_t *v = o->buf;
  size_t bytes = o->count * 4;
  switch (o->fmt) {
    case SET: return user_write(m, o->va, v, bytes);
    case U16: {  // one past 16 bits: the overflow id, 65534 (high2lowuid)
      uint16_t ids[4096];
      for (size_t i = 0; i < o->count && i < 4096; i++) { uint32_t id = ((const uint32_t *)v)[i]; ids[i] = id > 0xffff ? 65534 : (uint16_t)id; }
      return user_write(m, o->va, ids, o->count * 2);
    }
    case SHM:  // ipc64_perm, segment size, split timestamps, creator and last pid, attachment count
      memcpy(b, v, 28);
      b[9] = (uint32_t)v[6];
      memcpy(b + 10, v + 7, 32);
      b[18] = (uint32_t)v[11];
      bytes = 84;
      break;
    case SEM: case MSQ:
      memcpy(b, v, 28);
      if (o->fmt == SEM) {
        b[9] = (uint32_t)v[6]; b[10] = (uint32_t)(v[6] >> 32); b[11] = (uint32_t)v[8]; b[12] = (uint32_t)(v[8] >> 32);
        b[13] = (uint32_t)v[10];
        bytes = 64;
      } else {
        for (int i = 0; i < 3; i++) { b[9 + 2 * i] = (uint32_t)v[6 + i]; b[10 + 2 * i] = (uint32_t)(v[6 + i] >> 32); }
        b[15] = (uint32_t)v[9]; b[16] = (uint32_t)v[10]; b[17] = (uint32_t)v[11];
        memcpy(b + 18, (const uint8_t *)v + 96, 8);
        bytes = 88;
      }
      break;
    case OSHM: case OSEM: case OMSQ: {  // the old ipc_perm, then the fields each one held, 16-bit ones capped
      const uint32_t *w = (const uint32_t *)v;
      uint16_t *h = (uint16_t *)b;
      b[0] = w[0];
      for (int i = 0; i < 4; i++) h[2 + i] = w[1 + i] > 0xffff ? 65534 : (uint16_t)w[1 + i];
      h[6] = (uint16_t)w[5]; h[7] = ((const uint16_t *)v)[12];
      if (o->fmt == OSEM) {
        b[4] = (uint32_t)v[6]; b[5] = (uint32_t)v[8]; h[20] = (uint16_t)v[10];
        bytes = 44;
      } else if (o->fmt == OMSQ) {
        for (int i = 0; i < 3; i++) b[6 + i] = (uint32_t)v[6 + i];
        b[9] = (uint32_t)v[9]; b[10] = (uint32_t)v[11];  // msg_lcbytes, msg_lqbytes: in full
        for (int i = 0; i < 3; i++) h[22 + i] = v[9 + i] > 0xffff ? 0xffff : (uint16_t)v[9 + i];
        h[25] = (uint16_t)w[24]; h[26] = (uint16_t)w[25];
        bytes = 56;
      } else {
        for (int i = 0; i < 4; i++) b[4 + i] = (uint32_t)v[6 + i];
        h[16] = (uint16_t)w[20]; h[17] = (uint16_t)w[21]; h[18] = (uint16_t)v[11];
        bytes = 48;
      }
      break;
    }
    case MSG:
      if (user_write(m, o->va + 4, v + 1, 4) || user_write(m, o->va + 20, v + 5, 4)) return -EFAULT;
      return user_write(m, o->va + 24, v + 6, 4);
    case LOCK:
      if ((int32_t)v[1] != (int64_t)v[1] || (int32_t)v[2] != (int64_t)v[2]) return -75;
      for (int i = 0; i < 4; ++i) b[i] = (uint32_t)v[i];
      bytes = 16;
      break;
    case LOCK64:
      b[0] = (uint32_t)v[0];
      memcpy(b + 1, v + 1, 20);
      bytes = 24;
      break;
    case STAT: case STAT64:
      return stat32(m, o->va, (const struct lstat *)v, o->fmt == STAT64);
    case ACTION:
      b[0] = (uint32_t)v[0]; b[1] = (uint32_t)v[1]; b[2] = (uint32_t)v[2];
      memcpy(b + 3, v + 3, 8);
      bytes = 20;
      break;
    case INFO: {
      memcpy(b, v, 12);
      memcpy(b + 3, v + 2, 112);
      // a POLL_* code's (SIGIO's, F_SETSIG's: Linux's SIL_POLL for a signal with no codes of its own): si_band a
      // long, then si_fd, each a word here
      int32_t sig = (int32_t)v[0], code = (int32_t)(v[1] & 0xffffffff);
      if (code >= 1 && code <= 6 && sig != 4 && sig != 5 && sig != 7 && sig != 8 && sig != 11 && sig != 17 && sig != 31) {
        b[3] = (uint32_t)v[2];
        b[4] = (uint32_t)v[3];
        memset(b + 5, 0, 128 - 20);
      }
      bytes = 128;
      break;
    }
    case SYSINFO: {
      // sysinfo on 32-bit Linux scales large memory counts with mem_unit.
      uint32_t scale = 1;
      while (v[4] / scale > UINT32_MAX && scale < 4096) scale *= 2;
      for (int i = 0; i < 4; ++i) b[i] = (uint32_t)v[i];
      for (int i = 4; i < 10; ++i) b[i] = (uint32_t)(v[i] / scale);
      b[10] = (uint16_t)v[10];
      b[11] = (uint32_t)(v[11] / scale); b[12] = (uint32_t)(v[12] / scale);
      b[13] = (uint32_t)v[13] * scale;
      bytes = 64;
      break;
    }
    case STATFS: case STATFS64: {
      size_t at = 2;
      b[0] = (uint32_t)v[0]; b[1] = (uint32_t)v[1];
      for (int i = 2; i <= 6; ++i) {
        b[at++] = (uint32_t)v[i];
        if (o->fmt == STATFS64) b[at++] = (uint32_t)(v[i] >> 32);
        else if (v[i] > UINT32_MAX && v[i] != UINT64_MAX) return -75;
      }
      memcpy(b + at, v + 7, 8); at += 2;
      for (int i = 8; i <= 10; ++i) b[at++] = (uint32_t)v[i];
      bytes = o->fmt == STATFS ? 64 : 84;
      break;
    }
    default:
      for (size_t i = 0; i < o->count; ++i)
        b[i] = o->fmt == LIMIT && v[i] > UINT32_MAX ? UINT32_MAX : (o->fmt == OLDLIMIT || o->fmt == SHMINFO) && v[i] > INT32_MAX ? INT32_MAX : (uint32_t)v[i];
      break;
  }
  return user_write(m, o->va, b, bytes);
}

int64_t i386_post(mm_t *m, uint64_t n, const uint64_t *orig, int64_t r) {
  for (size_t i = 0; i < temp.count; ++i) {
    struct result32 *o = &temp.results[i];
    if (r < 0 && !(r == -4 && (o->flags & INTERRUPTED))) continue;
    if (o->flags & FEWER) o->count = (size_t)r;
    int err = copyout32(m, o);
    if (err) return err;
  }
  if (r < 0) return r;
  if (temp.batch) {
    for (int64_t i = 0; i < r; ++i)
      if (user_write(m, temp.batch + 32 * i + 28, temp.messages + 8 * i + 7, 4)) return -EFAULT;
  }
  if (temp.msgbuf) {  // msgrcv: the type, a word here, and the bytes received
    int32_t type = (int32_t)temp.msg[0];
    if (user_write(m, temp.msgbuf, &type, 4) || user_write(m, temp.msgbuf + 4, temp.msg + 1, (size_t)r)) return -EFAULT;
  }
  // the 16-bit id calls' answers: one past 16 bits the overflow id (getuid, getgid, geteuid, getegid; setfsuid's
  // and setfsgid's old one)
  if ((n == 24 || n == 47 || n == 49 || n == 50 || n == 138 || n == 139) && r > 0xffff) return 65534;
  if (n == 383 && orig[4]) {  // statx: its inode as stat's
    uint64_t ino;
    if (user_read(m, orig[4] + 32, &ino, 8)) return -EFAULT;
    ino = ino32(ino);
    if (user_write(m, orig[4] + 32, &ino, 8)) return -EFAULT;
  }
  if (temp.mask) return (int32_t)*temp.mask;  // sgetmask, ssetmask
  if (n == 140) return user_write(m, orig[3], &r, 8);  // _llseek
  if (n == 117 && (orig[0] & 65535) == 21) return user_write(m, orig[3], &r, 4);  // ipc(SHMAT)
  if (n == 19 && r > INT32_MAX) return -75;
  return r;
}

#define CHECK(expr) do { int err = (expr); if (err) return err; } while (0)
#define ARG(i, fmt, count, flags) CHECK(convert(m, &a[i], fmt, count, flags))
#define TS(i, flags) ARG(i, TIME32, 2, flags)
int i386_call(vtask_t *t, uint64_t n, uint64_t *a) {
  mm_t *m = t->mm;
  temp.batch = temp.count = temp.used = 0;
  temp.msgbuf = 0;
  temp.mask = NULL;
  if (n == 424 && a[2]) ARG(2, INFO, 0, IN);  // pidfd_send_signal's siginfo
  if (n >= 424 && n < 470) return (int)n;  // shared numbering
  if (n == 3) return 0;  // read
  if (n == 119) return 15;  // legacy sigreturn, distinguished from rt_sigreturn by FEX
  // the old signal mask calls: a word of the mask, through rt_sigprocmask, rt_sigpending and rt_sigsuspend
  if (n == 126) {  // sigprocmask(how, set, oldset)
    if (a[1]) ARG(1, WORDS, 1, IN);
    if (a[2]) ARG(2, WORDS, 1, OUT);
    a[3] = 8;
    return 14;
  }
  if (n == 73) {  // sigpending(set)
    ARG(0, WORDS, 1, OUT);
    a[1] = 8;
    return 127;
  }
  if (n == 72) {  // sigsuspend(unused, unused, mask)
    uint64_t mask = (uint32_t)a[2], *b = reserve(&a[0], 8);
    if (!b) return -ENOMEM;
    b[0] = mask;
    a[1] = 8;
    return 130;
  }
  if (n == 68 || n == 69) {  // sgetmask(), ssetmask(mask): the old mask their answer (i386_post)
    uint64_t mask = (uint32_t)a[0], *b = reserve(&a[1], 16);
    if (!b) return -ENOMEM;
    b[0] = mask;
    temp.mask = b + 1;
    a[2] = a[1] + 8;
    if (n == 68) a[1] = 0;
    a[0] = n == 68 ? 0 : 2;  // SIG_BLOCK (nothing), SIG_SETMASK
    a[3] = 8;
    return 14;
  }
  if (n == 384 && a[0] >= 0x1001 && a[0] <= 0x1004) return -EINVAL;  // arch_prctl: no FS or GS bases here
  if (n == 102) {
    int call = socketcall(m, a);
    if (call < 0) return call;
    n = (uint64_t)call;
  }
  if (n == 117) {  // ipc(call, first, second, third, ptr, fifth)
    switch (a[0] & 65535) {
      case 21:
        if (user_ok(m, a[3], 4)) return -EFAULT;
        a[0] = a[1]; a[1] = a[4]; n = 397; break;
      case 22: a[0] = a[4]; n = 398; break;
      case 23: a[0] = a[1]; a[1] = a[2]; a[2] = a[3]; n = 395; break;
      case 24:
        a[0] = a[1]; a[1] = a[2]; a[2] = a[4]; n = 396; break;
      case 1: a[0] = a[1]; a[1] = a[4]; a[3] = 0; n = 420; break;  // SEMOP: semtimedop, no timeout
      case 2: a[0] = a[1]; a[1] = a[2]; a[2] = a[3]; n = 393; break;
      case 3: {  // SEMCTL: the union by its address
        uint32_t arg = 0;
        if (a[4] && user_read(m, a[4], &arg, 4)) return -EFAULT;
        a[0] = a[1]; a[1] = a[2]; a[2] = a[3]; a[3] = arg; n = 394; break;
      }
      case 4: a[0] = a[1]; a[1] = a[4]; a[3] = a[5]; TS(3, IN); n = 420; break;  // SEMTIMEDOP (a 32-bit timeout)
      case 11: a[0] = a[1]; a[1] = a[4]; n = 400; break;
      case 12: {  // MSGRCV: version 0 passes the buffer and type in a struct ipc_kludge
        uint32_t k[2] = {(uint32_t)a[4], (uint32_t)a[5]};
        if (!(a[0] >> 16) && user_read(m, a[4], k, 8)) return -EFAULT;
        a[0] = a[1]; a[4] = a[3]; a[1] = k[0]; a[3] = k[1]; n = 401; break;
      }
      case 13: a[0] = a[1]; a[1] = a[2]; n = 399; break;
      case 14: a[0] = a[1]; a[1] = a[2]; a[2] = a[4]; n = 402; break;
      default: return -38;
    }
  }
  if (n == 370 || n == 372 || n == 345 || n == 337 || n == 417) {  // (417: recvmmsg_time64, the timeout 64-bit already)
    int rmm = n == 337 || n == 417;
    CHECK(messages(m, a, n == 372 || rmm, n == 345 || rmm));
    if (n == 337) TS(4, IN);
    return n == 370 ? 46 : n == 372 ? 47 : n == 345 ? 307 : 299;
  }
  if (n == 82) {  // old_select
    uint32_t v[5];
    CHECK(user_read(m, a[0], v, sizeof v));
    for (int i = 0; i < 5; i++) a[i] = v[i];
    n = 142;
  }
  if (n == 142 || n == 308 || n == 413) {
    if (a[0] > 1024) return -EINVAL;
    for (int i = 1; i <= 3; ++i) if (a[0]) ARG(i, SET, (a[0] + 31) / 32, INOUT);
  }
  if (n >= 424 || !numbers[n]) return -38;
  switch (n) {
    // the 16-bit id calls: an id of 0xffff is -1 (left alone), the ids read and written 16 bits each
    case 16: case 95: case 182: a[1] = id16(a[1]); a[2] = id16(a[2]); break;  // lchown, fchown, chown
    case 23: case 46: case 138: case 139: a[0] = id16(a[0]); break;            // setuid, setgid, setfsuid, setfsgid
    case 70: case 71: a[0] = id16(a[0]); a[1] = id16(a[1]); break;             // setreuid, setregid
    case 164: case 170: for (int i = 0; i < 3; i++) a[i] = id16(a[i]); break;  // setresuid, setresgid
    case 165: case 171: for (int i = 0; i < 3; i++) ARG(i, U16, 1, OUT); break; // getresuid, getresgid
    case 80: case 81:  // getgroups, setgroups
      if ((int32_t)a[0] < 0) return -EINVAL;
      if (a[0] > 4096 && n == 81) {  // (more than kept here: Linux's checks, then ENOMEM, as sys/dispatch.c's 32-bit one)
        if (!dkl_cap(&t->caps, 6)) return -EPERM;
        if (a[0] > 65536) return -EINVAL;
        uint16_t g[1024];
        for (uint64_t k = 0; k < a[0]; k += 1024) if (user_read(m, a[1] + k * 2, g, (a[0] - k < 1024 ? a[0] - k : 1024) * 2)) return -EFAULT;
        return -ENOMEM;
      }
      if (a[0] > 4096) a[0] = 4096;
      if (a[0]) ARG(1, U16, a[0], n == 80 ? OUT | FEWER : IN);
      break;
    case 7: a[3] = 0; break;  // waitpid
    case 19: case 92: case 93: a[1] = (uint64_t)(int32_t)a[1]; break;
    case 22: a[1] = 0; break;
    case 30: TS(1, IN); break;  // utime
    case 43: ARG(0, WORDS, 4, OUT); break;
    case 55: case 221: {  // fcntl, fcntl64
      unsigned cmd = (unsigned)a[1];
      if (cmd >= 5 && cmd <= 7) ARG(2, LOCK, 0, cmd == 5 ? INOUT : IN);
      if ((cmd >= 12 && cmd <= 14) || (cmd >= 36 && cmd <= 38)) {
        ARG(2, LOCK64, 0, cmd == 12 || cmd == 36 ? INOUT : IN);
        if (cmd <= 14) a[1] -= 7;
      }
      break;
    }
    case 75: ARG(1, LIMIT, 2, IN); break;
    case 76: ARG(1, OLDLIMIT, 2, OUT); break;  // (the old getrlimit: past INT32_MAX, INT32_MAX)
    case 191: ARG(1, LIMIT, 2, OUT); break;
    case 77: ARG(1, WORDS, 18, OUT); break;
    case 78: TS(0, OUT); break;
    case 79: TS(0, IN); break;
    case 90: {  // old_mmap takes a pointer to the six words
      uint32_t v[6];
      CHECK(user_read(m, a[0], v, sizeof v));
      for (int i = 0; i < 6; ++i) a[i] = v[i];
      break;
    }
    case 99: case 100: ARG(1, STATFS, 0, OUT); break;
    case 104: ARG(1, TIME32, 4, IN); ARG(2, TIME32, 4, OUT); break;
    case 105: ARG(1, TIME32, 4, OUT); break;
    case 106: case 107: case 108: ARG(1, STAT, 0, OUT); break;
    case 116: ARG(0, SYSINFO, 0, OUT); break;
    case 120: { uint64_t tls = a[3]; a[3] = a[4]; a[4] = tls; break; }
    case 140: a[1] = pair(a[2], a[1]); a[2] = a[4]; break;
    case 142: TS(4, INOUT | INTERRUPTED); break;
    case 145: case 146: case 316: case 333: case 334: case 378: case 379:
      CHECK(vector32(m, a + 1, a[2]));
      if (n >= 333) a[3] = pair(a[3], a[4]);
      break;
    case 161: TS(1, OUT); break;
    case 162: TS(0, IN); TS(1, OUT | INTERRUPTED); break;
    case 174:  // rt_sigaction
      if (a[3] != 8) return -EINVAL;
      ARG(1, ACTION, 0, IN); ARG(2, ACTION, 0, OUT); break;
    case 177: case 421:
      if (n == 177) TS(2, IN);
      ARG(1, INFO, 0, OUT); break;
    case 178: ARG(2, INFO, 0, IN); break;
    case 180: case 181: a[3] = pair(a[3], a[4]); break;
    case 186: ARG(0, WORDS, 3, IN); ARG(1, WORDS, 3, OUT); break;
    case 187: ARG(2, TIME32, 1, INOUT); break;
    case 192: a[5] <<= 12; break;  // mmap2 offsets are in pages
    case 193: case 194: a[1] = pair(a[1], a[2]); break;
    case 195: case 196: case 197: ARG(1, STAT64, 0, OUT); break;
    case 225: a[1] = pair(a[1], a[2]); a[2] = a[3]; break;
    case 240: { int op = (int)a[1] & 127; if (op == 0 || op == 9 || op == 6 || op == 11 || op == 13) TS(3, IN); break; }
    case 250: a[1] = pair(a[1], a[2]); a[2] = a[3]; a[3] = a[4]; break;
    case 260: case 325: ARG(2, TIME32, 4, IN); ARG(3, TIME32, 4, OUT); break;
    case 261: case 326: ARG(1, TIME32, 4, OUT); break;
    case 264: TS(1, IN); break;
    case 265: case 266: TS(1, OUT); break;
    case 267: TS(2, IN); TS(3, OUT | INTERRUPTED); break;
    case 268: case 269:
      if (a[1] != 84) return -EINVAL;
      a[1] = a[2]; ARG(1, STATFS64, 0, OUT); break;
    case 271: ARG(1, TIME32, 4, IN); break;
    case 272: a[1] = pair(a[1], a[2]); a[2] = pair(a[3], a[4]); a[3] = a[5]; break;
    case 284: ARG(2, INFO, 0, OUT); break;
    case 299: case 320: ARG(2, TIME32, 4, IN); break;
    case 300: ARG(2, STAT64, 0, OUT); break;
    case 308: case 413:
      if (n == 308) TS(4, INOUT | INTERRUPTED);
      ARG(5, WORDS, 2, IN); break;
    case 309: TS(2, INOUT | INTERRUPTED); break;
    case 314: a[1] = pair(a[1], a[2]); a[2] = pair(a[3], a[4]); a[3] = a[5]; break;
    case 324: a[2] = pair(a[2], a[3]); a[3] = pair(a[4], a[5]); break;
    case 335: ARG(3, INFO, 0, IN); break;
    case 396: {  // shmctl
      int cmd = (int)a[1] & 255, v64 = a[1] & 0x100;  // (without IPC_64: the old layouts)
      if (cmd == 2 || cmd == 13 || cmd == 15) ARG(2, v64 ? SHM : OSHM, 0, OUT);  // IPC_STAT, SHM_STAT, SHM_STAT_ANY
      if (cmd == 1) ARG(2, v64 ? SHM : OSHM, 0, IN);                             // IPC_SET
      if (cmd == 3) ARG(2, v64 ? WORDS : SHMINFO, v64 ? 9 : 5, OUT);  // IPC_INFO: shminfo64's nine longs; shminfo's five ints
      if (cmd == 14) ARG(2, WORDS, 6, OUT);                         // SHM_INFO: an int, then five longs
      break;
    }
    case 394: {  // semctl: IPC_STAT, SEM_STAT, SEM_STAT_ANY out; IPC_SET in (without IPC_64: the old layouts)
      int cmd = (int)a[2] & 255, v64 = a[2] & 0x100;
      if (cmd == 2 || cmd == 18 || cmd == 20) ARG(3, v64 ? SEM : OSEM, 0, OUT);
      if (cmd == 1) ARG(3, v64 ? SEM : OSEM, 0, IN);
      break;
    }
    case 402: {  // msgctl: IPC_STAT, MSG_STAT, MSG_STAT_ANY out; IPC_SET in
      int cmd = (int)a[1] & 255, v64 = a[1] & 0x100;
      if (cmd == 2 || cmd == 11 || cmd == 13) ARG(2, v64 ? MSQ : OMSQ, 0, OUT);
      if (cmd == 1) ARG(2, v64 ? MSQ : OMSQ, 0, IN);
      break;
    }
    case 400: {  // msgsnd: a long type, a word here (the bytes too while the size can be right)
      a[2] = (uint64_t)(int64_t)(int32_t)a[2];
      int32_t type;
      uint64_t va = a[1];
      if (user_read(m, va, &type, 4)) return -EFAULT;
      size_t len = a[2] <= 8192 ? a[2] : 0;
      uint64_t *buf = reserve(&a[1], 8 + len);
      if (!buf) return -ENOMEM;
      buf[0] = (uint64_t)(int64_t)type;
      if (len && user_read(m, va + 4, buf + 1, len)) return -EFAULT;
      break;
    }
    case 401: {  // msgrcv: filled here, copied out with the type made a word (i386_post)
      a[2] = (uint64_t)(int64_t)(int32_t)a[2];
      a[3] = (uint64_t)(int64_t)(int32_t)a[3];
      if ((int64_t)a[2] < 0) break;
      if (a[2] > 8192) a[2] = 8192;  // (no message is larger)
      if (user_ok(m, a[1], 4 + a[2])) return -EFAULT;
      temp.msgbuf = a[1];
      temp.msg = reserve(&a[1], 8 + a[2]);
      if (!temp.msg) { temp.msgbuf = 0; return -ENOMEM; }
      break;
    }
    case 277: ARG(3, WORDS, 8, IN); break;  // mq_open's mq_attr
    case 279: case 280: TS(4, IN); break;
    case 281: ARG(1, SIGEV, 0, IN); break;
    case 282: ARG(1, WORDS, 8, IN); ARG(2, WORDS, 8, OUT); break;
  }
  return numbers[n];
}

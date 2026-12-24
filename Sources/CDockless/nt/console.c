// The console: \Device\ConDrv, answered here as conhost would answer it, for a console with no window. Every
// process is attached (ProcessParameters.ConsoleHandle is a \Device\ConDrv\Reference handle, under which
// KernelBase opens \Connect); its standard handles stay the host's descriptors, which the console does not
// own (asked about them, it says they are not its handles, so programs see their output redirected, as
// they do under docker run without a terminal). Console handles proper, CONIN$ and CONOUT$, read and write
// the host's descriptors 0 and 1. The layouts are the console driver's (IOCTL_CONDRV_ISSUE_USER_IO, a
// CD_USER_DEFINED_IO: the object's handle, the counts of input and output buffers, then the buffers; the
// first input is the message header and the API's descriptor, the first output the descriptor back), as
// Windows Terminal's sources (MIT) give them.
#include "nt.h"

#define CON_INVALID_HANDLE 0xc0000008u
#define CON_NOT_SUPPORTED 0xc00000bbu

static uint32_t input_mode = 0x1f7;  // processed, line, echo, insert, quick edit, extended flags
static uint32_t output_mode = 0x3;   // processed, wrap at the end of a line
static uint32_t input_cp = 437, output_cp = 437;
static uint16_t attributes = 7;
static int16_t cursor_x, cursor_y;
static uint16_t title[256];
static uint32_t title_len;

#define CON_COLUMNS 120
#define CON_ROWS 30
#define CON_BUFFER_ROWS 9001

// a console object's handle: 1 input, 2 output, 0 not the console's
static int object(uint64_t h) {
  nt_handle *o = h ? nt_get(h) : NULL;
  if (!o || strncmp(o->path, "\\Device\\ConDrv\\", 15)) return 0;
  const char *leaf = o->path + 15;
  if (!strcasecmp(leaf, "CurrentIn") || !strcasecmp(leaf, "Input")) return 1;
  if (!strcasecmp(leaf, "CurrentOut") || !strcasecmp(leaf, "Output") || !strcasecmp(leaf, "ScreenBuffer")) return 2;
  return 0;
}

// a console object opened: \Connect and \Reference are the connection, the rest objects with a descriptor
// (input 0, output 1); CONIN$ and CONOUT$ come here as \CurrentIn and \CurrentOut
uint32_t nt_console_open(const char *leaf, uint64_t hp, uint64_t io) {
  char path[300];
  snprintf(path, sizeof path, "\\Device\\ConDrv\\%s", leaf);
  int kind = !strcasecmp(leaf, "CurrentIn") || !strcasecmp(leaf, "Input")      ? 0
             : !strcasecmp(leaf, "CurrentOut") || !strcasecmp(leaf, "Output") ? 1
             : !strcasecmp(leaf, "ScreenBuffer")                               ? 1
                                                                               : -1;
  int fd = -1;
  if (kind >= 0) {
    fd = self->nt->std_fd[kind] < 0 ? open("/dev/null", O_RDWR) : dup(self->nt->std_fd[kind]);  // (closed since)
    if (fd < 0) return 0xc000009au;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
  }
  uint64_t h = nt_new(kind >= 0 ? NT_STD : NT_FILE, path, fd);
  if (!h) {
    if (fd >= 0) close(fd);
    return 0xc000009au;
  }
  NT_LOG("  console %s opened as %#llx\n", path, (unsigned long long)h);
  nt_put64(hp, h);
  nt_iosb(io, 0, 1);
  return 0;
}

// UTF-16 (n units at p in the process) to UTF-8 in out (room for 3 bytes a unit)
static size_t narrow(uint64_t p, uint32_t n, char *out) {
  size_t k = 0;
  for (uint32_t i = 0; i < n; i++) {
    uint32_t c = nt_u32(p + 2 * i) & 0xffff;
    if (c >= 0xd800 && c < 0xdc00 && i + 1 < n) {
      uint32_t lo = nt_u32(p + 2 * i + 2) & 0xffff;
      if (lo >= 0xdc00 && lo < 0xe000) { c = 0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00); i++; }
    }
    if (c < 0x80) out[k++] = (char)c;
    else if (c < 0x800) { out[k++] = (char)(0xc0 | c >> 6); out[k++] = (char)(0x80 | (c & 0x3f)); }
    else if (c < 0x10000) {
      out[k++] = (char)(0xe0 | c >> 12); out[k++] = (char)(0x80 | ((c >> 6) & 0x3f)); out[k++] = (char)(0x80 | (c & 0x3f));
    } else {
      out[k++] = (char)(0xf0 | c >> 18); out[k++] = (char)(0x80 | ((c >> 12) & 0x3f));
      out[k++] = (char)(0x80 | ((c >> 6) & 0x3f)); out[k++] = (char)(0x80 | (c & 0x3f));
    }
  }
  return k;
}

// UTF-8 to UTF-16, at most room units; the units made
static size_t widen(const char *s, size_t n, uint16_t *w, size_t room) {
  size_t k = 0;
  for (size_t i = 0; i < n && k < room;) {
    uint8_t b = (uint8_t)s[i];
    uint32_t c = b, extra = b >= 0xf0 ? 3 : b >= 0xe0 ? 2 : b >= 0xc0 ? 1 : 0;
    if (extra) c = b & (0x3f >> extra);
    for (uint32_t j = 1; j <= extra && i + j < n; j++) c = c << 6 | ((uint8_t)s[i + j] & 0x3f);
    i += 1 + extra;
    if (c >= 0x10000 && k + 1 < room) { c -= 0x10000; w[k++] = (uint16_t)(0xd800 + (c >> 10)); w[k++] = (uint16_t)(0xdc00 + (c & 0x3ff)); }
    else w[k++] = (uint16_t)c;
  }
  return k;
}

static void advance(const char *s, size_t n) {  // (where the cursor goes, for GetConsoleScreenBufferInfo)
  for (size_t i = 0; i < n; i++) {
    if (s[i] == '\n') { cursor_x = 0; if (cursor_y < CON_BUFFER_ROWS - 1) cursor_y++; }
    else if (s[i] == '\r') cursor_x = 0;
    else if (((uint8_t)s[i] & 0xc0) != 0x80 && ++cursor_x >= CON_COLUMNS) { cursor_x = 0; if (cursor_y < CON_BUFFER_ROWS - 1) cursor_y++; }
  }
}

static uint32_t write_out(uint64_t h, const char *s, size_t n) {
  nt_handle *o = nt_get(h);
  int fd = o && o->fd >= 0 ? o->fd : 1;
  for (size_t done = 0; done < n;) {
    ssize_t r = write(fd, s + done, n - done);
    if (r <= 0) break;
    done += (size_t)r;
  }
  advance(s, n);
  return 0;
}

// one API call: d the descriptor (dsize bytes, read in and written back), the extra input and output buffers
typedef struct { uint64_t p; uint32_t size; } con_buf;
static uint32_t api(uint32_t number, uint64_t client, uint8_t *d, uint32_t dsize, con_buf *in, con_buf *out, uint32_t *info) {
  int obj = object(client);
#define D32(o) (*(uint32_t *)(d + (o)))
#define D16(o) (*(uint16_t *)(d + (o)))
  switch (number) {
    case 0x01000000:  // GetCP {code page; output}
      D32(0) = d[4] ? output_cp : input_cp;
      return 0;
    case 0x01000001:  // GetMode
      if (!obj) return CON_INVALID_HANDLE;
      D32(0) = obj == 1 ? input_mode : output_mode;
      return 0;
    case 0x01000002:  // SetMode
      if (!obj) return CON_INVALID_HANDLE;
      if (obj == 1) input_mode = D32(0); else output_mode = D32(0);
      return 0;
    case 0x01000003:  // GetNumberOfInputEvents
      if (obj != 1) return CON_INVALID_HANDLE;
      D32(0) = 0;
      return 0;
    case 0x01000005: {  // ReadConsole {unicode, ^Z, exe name length, initial bytes, wakeup mask; control keys, bytes}
      if (obj != 1) return CON_INVALID_HANDLE;
      if (!out || !out->size) return 0xc000000du;
      char tmp[4096];
      size_t room = d[0] ? out->size / 2 : out->size;
      if (room > sizeof tmp) room = sizeof tmp;
      nt_handle *o = nt_get(client);
      int fd = o && o->fd >= 0 ? o->fd : 0;
      if (nt_wait_fd(fd, POLLIN, -1) < 0 && self->dead) return 0xc000004bu;  // STATUS_THREAD_IS_TERMINATING
      nt_unlock();
      ssize_t r = read(fd, tmp, room);
      nt_lock();
      if (r < 0) r = 0;
      uint32_t bytes;
      if (d[0]) {
        uint16_t w[4096];
        size_t k = widen(tmp, (size_t)r, w, room);
        user_write(self->mm, out->p, w, 2 * k);
        bytes = (uint32_t)(2 * k);
      } else {
        user_write(self->mm, out->p, tmp, (size_t)r);
        bytes = (uint32_t)r;
      }
      D32(16) = bytes;
      *info = bytes;
      return 0;
    }
    case 0x01000006: {  // WriteConsole {bytes; unicode}: the text in the next input
      if (obj != 2) return CON_INVALID_HANDLE;
      if (!in) { D32(0) = 0; return 0; }
      uint32_t n = in->size;
      char *s = malloc((size_t)n * 2 + 4);
      if (!s) return 0xc000009au;
      size_t k;
      if (d[4]) k = narrow(in->p, n / 2, s);
      else { user_read(self->mm, in->p, s, n); k = n; }
      write_out(client, s, k);
      free(s);
      D32(0) = n;
      return 0;
    }
    case 0x01000007: return 0;  // NotifyLastClose
    case 0x01000008: D16(0) = 0x409; return 0;  // GetLangId
    case 0x02000000:  // FillConsoleOutput {where, element type, element; length}: done, as far as it is asked
      if (obj != 2) return CON_INVALID_HANDLE;
      return 0;
    case 0x02000001: case 0x02000002: case 0x02000003: return 0;  // GenerateCtrlEvent, SetActiveScreenBuffer, FlushInputBuffer
    case 0x02000004:  // SetCP
      if (d[4]) output_cp = D32(0); else input_cp = D32(0);
      return 0;
    case 0x02000005:  // GetCursorInfo {size; visible}
      if (obj != 2) return CON_INVALID_HANDLE;
      D32(0) = 25, d[4] = 1;
      return 0;
    case 0x02000006: return obj == 2 ? 0 : CON_INVALID_HANDLE;  // SetCursorInfo
    case 0x02000007: {  // GetScreenBufferInfo
      if (obj != 2) return CON_INVALID_HANDLE;
      int16_t top = cursor_y >= CON_ROWS ? (int16_t)(cursor_y - CON_ROWS + 1) : 0;
      int16_t v[] = {CON_COLUMNS, CON_BUFFER_ROWS, cursor_x, cursor_y, 0, top};
      memset(d, 0, dsize);
      memcpy(d, v, sizeof v);
      D16(12) = attributes;
      int16_t win[] = {CON_COLUMNS, CON_ROWS, CON_COLUMNS, CON_ROWS};
      memcpy(d + 14, win, sizeof win);
      D16(22) = 0xf5;
      static const uint32_t colors[16] = {0x0c0c0c, 0xda3700, 0x0ea113, 0xdd963a, 0x1f0fc5, 0x981788, 0x009cc1, 0xcccccc,
                                          0x767676, 0xff783b, 0x0cc616, 0xd6d661, 0x5648e7, 0x9e00b4, 0xa5f1f9, 0xf2f2f2};
      if (dsize >= 28 + sizeof colors) memcpy(d + 28, colors, sizeof colors);
      return 0;
    }
    case 0x02000008: case 0x02000009: case 0x0200000e: return obj == 2 ? 0 : CON_INVALID_HANDLE;  // screen buffer, size, window
    case 0x0200000a:  // SetCursorPosition {where}
      if (obj != 2) return CON_INVALID_HANDLE;
      cursor_x = (int16_t)D16(0), cursor_y = (int16_t)D16(2);
      return 0;
    case 0x0200000b:  // GetLargestWindowSize
      if (obj != 2) return CON_INVALID_HANDLE;
      D16(0) = CON_COLUMNS, D16(2) = CON_ROWS;
      return 0;
    case 0x0200000c: return obj == 2 ? 0 : CON_INVALID_HANDLE;  // ScrollScreenBuffer
    case 0x0200000d:  // SetTextAttribute
      if (obj != 2) return CON_INVALID_HANDLE;
      attributes = D16(0);
      return 0;
    case 0x02000011: case 0x02000013: {
      // WriteConsoleOutput, ReadConsoleOutput {region; unicode}: cells (a character and its attributes each) of a
      // screen this console keeps none of. Written ones go nowhere (PowerShell's progress, drawn over what it
      // read), read ones are blanks; the region is clipped to the buffer, as the console answers it
      if (obj != 2) return CON_INVALID_HANDLE;
      int16_t r[4];
      memcpy(r, d, sizeof r);
      int16_t w = (int16_t)(r[2] - r[0] + 1), h = (int16_t)(r[3] - r[1] + 1);
      if (r[0] < 0) r[0] = 0;
      if (r[1] < 0) r[1] = 0;
      if (r[2] >= CON_COLUMNS) r[2] = CON_COLUMNS - 1;
      if (r[3] >= CON_BUFFER_ROWS) r[3] = CON_BUFFER_ROWS - 1;
      if (w <= 0 || h <= 0 || r[2] < r[0] || r[3] < r[1]) { memset(d, 0, 8); return 0; }
      memcpy(d, r, sizeof r);
      if (number == 0x02000013 && out && out->size) {
        uint32_t n = (uint32_t)(r[2] - r[0] + 1) * (uint32_t)(r[3] - r[1] + 1);
        if (n > out->size / 4) n = out->size / 4;
        for (uint32_t i = 0; i < n; i++) nt_put32(out->p + 4ull * i, 0x20u | (uint32_t)attributes << 16);
        *info = 4 * n;
      }
      return 0;
    }
    case 0x02000014: {  // GetTitle {length; unicode, original}: the text in the next output
      uint32_t n = title_len;
      if (d[4]) {
        if (out && out->size) {
          uint32_t k = n < out->size / 2 - 1 ? n : out->size / 2 - 1;
          uint16_t w[257];
          memcpy(w, title, 2 * k), w[k] = 0;
          user_write(self->mm, out->p, w, 2 * k + 2);
          *info = 2 * k;
        }
      } else if (out && out->size) {
        char s[257];
        uint32_t k = n < out->size - 1 ? n : out->size - 1;
        for (uint32_t i = 0; i < k; i++) s[i] = title[i] < 0x80 ? (char)title[i] : '?';
        s[k] = 0;
        user_write(self->mm, out->p, s, k + 1);
        *info = k;
      }
      D32(0) = n;
      return 0;
    }
    case 0x02000015: {  // SetTitle {unicode}: the text in the next input
      if (!in) { title_len = 0; return 0; }
      uint32_t n = d[0] ? in->size / 2 : in->size;
      if (n > 255) n = 255;
      for (uint32_t i = 0; i < n; i++) title[i] = d[0] ? (uint16_t)nt_u32(in->p + 2 * i) : (uint8_t)nt_u32(in->p + i);
      title_len = n;
      return 0;
    }
    case 0x03000024: {  // GetConsoleProcessList {count}: this process
      D32(0) = 1;
      if (out && out->size >= 4) { uint32_t pid = (uint32_t)self->nt->pid; user_write(self->mm, out->p, &pid, 4); *info = 4; }
      return 0;
    }
  }
#undef D32
#undef D16
  if (number >> 24 == 3) {  // the window's (fonts, cursor modes, history, aliases...): there is no window, nothing
    memset(d, 0, dsize);
    return 0;
  }
  return CON_NOT_SUPPORTED;
}

uint32_t nt_console_ioctl(nt_handle *o, uint64_t *a) {
  uint32_t code = (uint32_t)a[5], inlen = (uint32_t)a[7], outlen = (uint32_t)a[9];
  uint64_t in = a[6], out = a[8];
  if (code == 0x500023) {  // IOCTL_CONDRV_GET_SERVER_PID: no conhost, this process stands in
    if (outlen < 8) return 0xc0000023u;
    nt_put64(out, self->nt->pid);
    nt_iosb(a[4], 0, 8);
    return 0;
  }
  if (code != 0x500016 || inlen < 16) {
    NT_LOG("  console %s: code %#x (%u in, %u out) not handled\n", o->path, code, inlen, outlen);
    return 0xc0000010u;
  }
  uint64_t client = nt_u64(in);
  uint32_t nin = nt_u32(in + 8), nout = nt_u32(in + 12);
  if (!nin || !nout || nin + nout > 8 || 16 + 16ull * (nin + nout) > inlen) return 0xc000000du;
  con_buf b[8];
  for (uint32_t i = 0; i < nin + nout; i++) b[i].size = nt_u32(in + 16 + 16 * i), b[i].p = nt_u64(in + 24 + 16 * i);
  if (b[0].size < 8) return 0xc000000du;
  uint32_t number = nt_u32(b[0].p), dsize = nt_u32(b[0].p + 4);
  uint8_t d[1024] = {0};
  if (dsize > sizeof d || 8 + dsize > b[0].size) return 0xc000000du;
  user_read(self->mm, b[0].p + 8, d, dsize);
  uint32_t info = 0;
  uint32_t st = api(number, client, d, dsize, nin > 1 ? &b[1] : NULL, nout > 1 ? &b[nin + 1] : NULL, &info);
  NT_LOG("  console API %#x on %#llx: %#x\n", number, (unsigned long long)client, st);
  if (!st) user_write(self->mm, b[nin].p, d, dsize < b[nin].size ? dsize : b[nin].size);
  nt_iosb(a[4], st, info);
  return st;
}

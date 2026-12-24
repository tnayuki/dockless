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
#include <sys/ioctl.h>

#define CON_INVALID_HANDLE 0xc0000008u
#define CON_NOT_SUPPORTED 0xc00000bbu

static uint32_t input_mode = 0x1f7;  // processed, line, echo, insert, quick edit, extended flags
static uint32_t output_mode = 0x3;   // processed, wrap at the end of a line
static uint32_t input_cp = 437, output_cp = 437;
static uint16_t attributes = 7;
static int16_t cursor_x, cursor_y;
static int16_t window_top;  // the buffer's first row the window shows
static uint32_t cursor_size = 25;
static int cursor_visible = 1;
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

// ---- input events: those written (WriteConsoleInput), and the terminal's characters as key events once a program
// reads events (a line editor's raw mode); ReadConsole takes the characters of the ones there first
#define KEY_EVENT 1
typedef struct { uint16_t type, pad; uint32_t down; uint16_t repeat, vk, scan, ch; uint32_t ctrl; } con_event;  // INPUT_RECORD
static con_event events[1024];
static uint32_t event_head, event_n;
static int input_end;  // the host's input is at its end
static void event_put(const con_event *e) {
  if (event_n < 1024) events[(event_head + event_n++) % 1024] = *e;
}
static void key(uint16_t vk, uint16_t ch, uint32_t ctrl) {
  con_event e = {KEY_EVENT, 0, 1, 1, vk, 0, ch, ctrl};
  event_put(&e);
  if (input_mode & 0x200) return;  // ENABLE_VIRTUAL_TERMINAL_INPUT: characters
  e.down = 0;
  event_put(&e);
}
static void key_of(uint16_t c) {
  uint16_t vk = 0;
  uint32_t ctrl = 0;
  if (c == '\r' || c == '\n') vk = 0x0d, c = '\r';
  else if (c == 0x7f || c == 8) vk = 8, c = 8;
  else if (c == '\t' || c == 0x1b || c == ' ') vk = c;
  else if (c < 0x20) vk = c + 0x40, ctrl = 8;  // LEFT_CTRL_PRESSED
  else if (c < 0x80 && isalnum(c)) vk = (uint16_t)toupper(c), ctrl = isupper(c) ? 0x10 : 0;
  key(vk, c, ctrl);
}
// a terminal's escape sequence at s as the key it is for (0: not one known): its length
static size_t sequence(const char *s, size_t n) {
  static const struct { const char *s; uint8_t vk; } map[] = {
    {"[A", 0x26}, {"[B", 0x28}, {"[C", 0x27}, {"[D", 0x25}, {"[H", 0x24}, {"[F", 0x23}, {"OA", 0x26}, {"OB", 0x28}, {"OC", 0x27},
    {"OD", 0x25}, {"OP", 0x70}, {"OQ", 0x71}, {"OR", 0x72}, {"OS", 0x73}, {"[2~", 0x2d}, {"[3~", 0x2e}, {"[5~", 0x21}, {"[6~", 0x22},
    {"[1~", 0x24}, {"[4~", 0x23}, {"[15~", 0x74}, {"[17~", 0x75}, {"[18~", 0x76}, {"[19~", 0x77}, {"[20~", 0x78}, {"[21~", 0x79},
    {"[23~", 0x7a}, {"[24~", 0x7b}};
  for (size_t i = 0; i < sizeof map / sizeof *map; i++) {
    size_t l = strlen(map[i].s);
    if (n > l && !memcmp(s + 1, map[i].s, l)) { key(map[i].vk, 0, 0x100); return l + 1; }  // ENHANCED_KEY
  }
  return 0;
}
static size_t widen(const char *s, size_t n, uint16_t *w, size_t room);
// what the terminal has, as events
static void take_input(int fd) {
  struct pollfd p = {fd, POLLIN, 0};
  if (input_end || event_n > 512 || poll(&p, 1, 0) <= 0) return;
  char s[200];
  ssize_t n = read(fd, s, sizeof s);
  if (n <= 0) { input_end = n == 0 || errno != EAGAIN; return; }
  for (size_t i = 0; i < (size_t)n;) {
    size_t k = s[i] == 0x1b && !(input_mode & 0x200) ? sequence(s + i, (size_t)n - i) : 0;
    if (!k) {
      uint8_t b = (uint8_t)s[i];
      uint16_t w[2];
      k = b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : b >= 0xc0 ? 2 : 1;
      if (k > (size_t)n - i) k = (size_t)n - i;
      size_t m = widen(s + i, k, w, 2);
      for (size_t j = 0; j < m; j++) key_of(w[j]);
    }
    i += k;
  }
}
int nt_console_ready(nt_handle *o) {
  if (o->kind != NT_STD || strncmp(o->path, "\\Device\\ConDrv\\", 15) || !strstr(o->path + 15, "In")) return -1;
  struct pollfd p = {o->fd, POLLIN, 0};
  if (event_n) return 1;
  if (input_end || poll(&p, 1, 0) <= 0) return 0;
  // (an input that is no terminal's, readable for its end: no event)
  int n = 0;
  if (!isatty(o->fd) && (ioctl(o->fd, FIONREAD, &n) || !n)) input_end = 1;
  return !input_end;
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

// the terminal's sequences that change what the console tells of its cursor: ESC [ ? 25 h and l, ESC [ N SP q
static void sequences(const char *s, size_t n) {
  for (size_t i = 0; i + 3 < n; i++) {
    if (s[i] != 0x1b || s[i + 1] != '[') continue;
    if (i + 5 < n && !memcmp(s + i + 2, "?25", 3) && (s[i + 5] == 'h' || s[i + 5] == 'l')) cursor_visible = s[i + 5] == 'h';
    size_t at = i + 2;
    int v = 0;
    while (at < n && isdigit((uint8_t)s[at]) && v < 100) v = 10 * v + s[at++] - '0';
    if (at + 1 < n && s[at] == ' ' && s[at + 1] == 'q' && v <= 6) cursor_size = v <= 2 ? 100 : 25;  // (a block; an underline, a bar)
  }
}

static void follow(void) {  // (the window, moved as far as shows the cursor)
  if (cursor_y < window_top) window_top = cursor_y;
  if (cursor_y >= window_top + CON_ROWS) window_top = (int16_t)(cursor_y - CON_ROWS + 1);
}
static void advance(const char *s, size_t n) {  // (where the cursor goes, for GetConsoleScreenBufferInfo)
  for (size_t i = 0; i < n; i++) {
    if (s[i] == '\n') { cursor_x = 0; if (cursor_y < CON_BUFFER_ROWS - 1) cursor_y++; }
    else if (s[i] == '\r') cursor_x = 0;
    else if (((uint8_t)s[i] & 0xc0) != 0x80 && ++cursor_x >= CON_COLUMNS) { cursor_x = 0; if (cursor_y < CON_BUFFER_ROWS - 1) cursor_y++; }
  }
  follow();
}

static uint32_t write_out(uint64_t h, const char *s, size_t n) {
  nt_handle *o = nt_get(h);
  int fd = o && o->fd >= 0 ? o->fd : 1;
  for (size_t done = 0; done < n;) {
    ssize_t r = write(fd, s + done, n - done);
    if (r <= 0) break;
    done += (size_t)r;
  }
  if (output_mode & 4) sequences(s, n);  // ENABLE_VIRTUAL_TERMINAL_PROCESSING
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
      take_input(nt_get(client)->fd);
      D32(0) = event_n;
      return 0;
    case 0x01000004: {  // GetConsoleInput {events; 1 left there, 2 not waited for; unicode}: them in the next output
      if (obj != 1) return CON_INVALID_HANDLE;
      uint32_t room = out ? out->size / sizeof(con_event) : 0, n;
      int fd = nt_get(client)->fd, flags = D16(4);
      for (;;) {
        take_input(fd);
        if (event_n || !room || (flags & 2)) break;
        if (self->dead) return 0xc000004bu;
        if (input_end) nt_nap(1000);
        else nt_wait_fd(fd, POLLIN, 50);
        if (!nt_get(client) || nt_get(client)->fd != fd) return NT_BAD_HANDLE;  // (closed meanwhile)
      }
      for (n = 0; n < room && n < event_n; n++) {
        con_event e = events[(event_head + n) % 1024];
        if (!d[6] && e.type == KEY_EVENT && e.ch > 0xff) e.ch = '?';
        user_write(self->mm, out->p + n * sizeof e, &e, sizeof e);
      }
      if (!(flags & 1)) event_head = (event_head + n) % 1024, event_n -= n;
      D32(0) = n;
      *info = n * (uint32_t)sizeof(con_event);
      return 0;
    }
    case 0x02000010: {  // WriteConsoleInput {events; unicode, after those there}: them in the next input
      if (obj != 1) return CON_INVALID_HANDLE;
      uint32_t n = in ? in->size / sizeof(con_event) : 0, k = 0;
      for (con_event e; k < n && event_n < 1024 && !user_read(self->mm, in->p + k * sizeof e, &e, sizeof e); k++) event_put(&e);
      D32(0) = k;
      nt_wake();
      return 0;
    }
    case 0x01000005: {  // ReadConsole {unicode, ^Z, exe name length, initial bytes, wakeup mask; control keys, bytes}
      if (obj != 1) return CON_INVALID_HANDLE;
      if (!out || !out->size) return 0xc000000du;
      char tmp[4096];
      size_t room = d[0] ? out->size / 2 : out->size;
      if (room > sizeof tmp) room = sizeof tmp;
      nt_handle *o = nt_get(client);
      int fd = o && o->fd >= 0 ? o->fd : 0;
      // (the events' characters, to the end of a line when lines are read; else what the terminal gives)
      ssize_t r = 0;
      for (int ended = 0; !ended;) {
        while (event_n && !ended && (size_t)r + 4 < sizeof tmp) {
          con_event e = events[event_head];
          event_head = (event_head + 1) % 1024, event_n--;
          if (e.type != KEY_EVENT || !e.down || !e.ch) continue;
          uint16_t c[2] = {e.ch, '\n'};
          int line = e.ch == '\r' && (input_mode & 2);  // ENABLE_LINE_INPUT
          for (int i = 0; i <= line; i++)
            if (c[i] < 0x80) tmp[r++] = (char)c[i];
            else if (c[i] < 0x800) tmp[r++] = (char)(0xc0 | c[i] >> 6), tmp[r++] = (char)(0x80 | (c[i] & 0x3f));
            else tmp[r++] = (char)(0xe0 | c[i] >> 12), tmp[r++] = (char)(0x80 | ((c[i] >> 6) & 0x3f)), tmp[r++] = (char)(0x80 | (c[i] & 0x3f));
          ended = line;
        }
        if (ended || (r && !(input_mode & 2)) || (size_t)r + 4 >= sizeof tmp) break;
        struct pollfd p = {fd, POLLIN, 0};
        if (!input_end && poll(&p, 1, 0) > 0) {
          ssize_t m = room > (size_t)r ? read(fd, tmp + r, room - (size_t)r) : 0;
          if (m > 0) r += m;
          input_end = m == 0 && room > (size_t)r && !isatty(fd);
          if (!input_end) break;  // (a pipe at its end, docker run -i's: the console goes on, with no one at it)
        }
        if (self->dead) return 0xc000004bu;  // STATUS_THREAD_IS_TERMINATING
        if (input_end) nt_nap(1000);
        else nt_wait_fd(fd, POLLIN, 50);
        if (!(o = nt_get(client)) || o->fd != fd) return NT_BAD_HANDLE;  // (closed meanwhile)
      }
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
    case 0x02000001: case 0x02000002: return 0;  // GenerateCtrlEvent, SetActiveScreenBuffer
    case 0x02000003:  // FlushInputBuffer
      if (obj != 1) return CON_INVALID_HANDLE;
      take_input(nt_get(client)->fd);
      event_n = 0;
      return 0;
    case 0x02000004:  // SetCP
      if (d[4]) output_cp = D32(0); else input_cp = D32(0);
      return 0;
    case 0x02000005:  // GetCursorInfo {size; visible}
      if (obj != 2) return CON_INVALID_HANDLE;
      D32(0) = cursor_size, d[4] = (uint8_t)cursor_visible;
      return 0;
    case 0x02000006:  // SetCursorInfo {size; visible}
      if (obj != 2) return CON_INVALID_HANDLE;
      if (D32(0) < 1 || D32(0) > 100) return NT_INVALID;
      cursor_size = D32(0), cursor_visible = d[4] != 0;
      return 0;
    case 0x02000007: {  // GetScreenBufferInfo
      if (obj != 2) return CON_INVALID_HANDLE;
      int16_t v[] = {CON_COLUMNS, CON_BUFFER_ROWS, cursor_x, cursor_y, 0, window_top};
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
      follow();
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
  uint64_t client = nt_u64(in);  // (none named: the handle it was asked on, as ReadConsole and WriteConsole do)
  if (!client && object(a[0])) client = a[0];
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

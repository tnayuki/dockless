// win32k, as much of it as user32 and gdi32 need in a process with no windows (a container's): its system
// calls (win32u's, numbered from 0x1000) answered here. Its kernel side is not run; what the calls give and
// what the DLLs then read is learned from their behaviour at this boundary (the calls made, the faults met,
// the memory read), not from their code. Most return a value of their own (BOOL, a handle, an atom), not an
// NTSTATUS, so a call with no answer here gets 0 (FALSE, NULL): no object, no state.
#include "nt.h"

#define GDI_SHARED 0x200000  // the GDI handle table the kernel maps into the process (PEB's GdiSharedHandleTable)
// After the table (0x10000 entries of 0x18 bytes) comes what the kernel shares besides; gdi32full reads two
// handles there as user32 starts (the stock objects', as it looks) and fails user32's start while they are 0.
// Two non-zero handles of the stock kind are enough; nothing reads their entries.
#define GDI_STOCK 0x180140

// the process's GDI shared memory: no GDI objects but the two handles, read-only
static uint64_t gdi_shared(void) {
  uint64_t table = self->nt->gdi_table;
  if (!table && (table = self->nt->gdi_table = nt_alloc(0, GDI_SHARED, 4, NT_MAPPED))) {
    nt_put64(table + GDI_STOCK, 0x8a0010);
    nt_put64(table + GDI_STOCK + 8, 0x8a0011);
    nt_protect(table, GDI_SHARED, 2);
    nt_put64(self->nt->peb + 0xF8, table);
  }
  return table;
}

// a GUI thread's information: what win32k makes for a thread at its first call, which the TEB's
// Win32ThreadInfo points to (here an empty block of the thread's own; user32 checks it is there). In the same
// block, its desktop's information, which the TEB's client information points to (+0x820, its delta from the
// kernel's view +0x828, none): the desktop's window (+8) a window whose handle (its first field) is DESKTOP_HWND
#define DESKTOP_HWND 0x10010
static uint64_t gui_thread(void) {
  nt_thread *th = nt_me();
  uint64_t ti = nt_u64(th->teb + 0x78);
  if (!ti && (ti = nt_alloc(0, 0x1000, 4, NT_MAPPED))) {
    uint64_t desk = ti + 0x800, wnd = ti + 0xc00;
    nt_put64(desk + 8, wnd);
    nt_put64(wnd, DESKTOP_HWND);
    nt_put64(th->teb + 0x78, ti);
    nt_put64(th->teb + 0x820, desk);
    nt_put64(th->teb + 0x828, 0);
  }
  return ti;
}

// registered window messages and window classes: atoms from 0xC000, by name (case-insensitive), the process's own
static char atom_names[256][64];
static uint64_t atom_procs[256];  // a window class's procedure (WNDCLASSEX's lpfnWndProc)
static unsigned atoms;
static uint32_t window_message(uint64_t us) {
  char s[64];
  if (nt_string(us, s, sizeof s) || !*s) return 0;
  for (unsigned i = 0; i < atoms; i++)
    if (!strcasecmp(atom_names[i], s)) return 0xC000 + i;
  if (atoms == sizeof atom_names / sizeof *atom_names) return 0;
  strlcpy(atom_names[atoms], s, sizeof atom_names[atoms]);
  return 0xC000 + atoms++;
}

// a window class's atom by a CreateWindowEx's class: an atom itself, or a LARGE_STRING of an atom or its name
static uint32_t class_atom(uint64_t cls) {
  if (cls < 0x10000) return (uint32_t)cls;
  uint64_t b = nt_u64(cls + 8);
  if (b < 0x10000) return (uint32_t)b;
  char n[64];  // (a LARGE_STRING's length, its low 16 bits, and buffer where a UNICODE_STRING has them)
  if (nt_string(cls, n, sizeof n)) return 0;
  for (unsigned i = 0; i < atoms; i++)
    if (!strcasecmp(atom_names[i], n)) return 0xC000 + i;
  return 0;
}

// an atom's name into a UNICODE_STRING's buffer (its maximum length the room); the characters, 0 if none
static uint32_t atom_name(uint32_t atom, uint64_t us) {
  if (atom < 0xC000 || atom - 0xC000 >= atoms || !us) return 0;
  const char *n = atom_names[atom - 0xC000];
  uint32_t len = (uint32_t)strlen(n), room = nt_u32(us) >> 16, k = 0;
  uint64_t b = nt_u64(us + 8);
  for (; k < len && 2 * (k + 1) < room; k++) nt_put16(b + 2 * k, (uint16_t)(uint8_t)n[k]);
  if (room >= 2) nt_put16(b + 2 * k, 0);
  nt_put16(us, (uint16_t)(2 * k));
  return k;
}

// windows. A window is a handle (its index in win32k's handle table, the low word, and the entry's
// uniqueness, the high word) and its object, which user32 reads itself as it validates a handle (IsWindow,
// DispatchMessage, GetWindowThreadProcessId...). What it reads was learned at this boundary, from the reads of
// the blocks given it: a handle entry (NT_USER_ENTRY bytes) is {the object, its owner, 0, type (1: a window),
// flags, uniqueness (+0x1a)}; of a window's object, its handle (+0), its procedure (+0x78, which
// DispatchMessage calls) and its thread's and process's ids (+0x148, +0x14c), the rest 0. The objects are the
// process's, read-only (as win32k's desktop heap is), WND_SIZE bytes an entry. Nothing else of a window is
// kept: no window manager draws or orders them. Its messages go to its thread's queue
#define WND_SIZE 0x200
#define WND_FIRST 0x12  // (the first index: after the desktop's, DESKTOP_HWND)
static struct { struct nt_task *nt; uint64_t hwnd, tid; } windows[256];
static unsigned nwindows;
static int window_of(uint64_t hwnd) {
  for (unsigned i = 0; i < nwindows; i++)
    if (windows[i].nt == self->nt && windows[i].hwnd == hwnd) return (int)i;
  return -1;
}

// a process's windows forgotten as it ends
void nt_windows_drop(struct nt_task *nt) {
  for (unsigned i = 0; i < nwindows;)
    if (windows[i].nt == nt) windows[i] = windows[--nwindows];
    else i++;
}

// bytes written into a read-only block of the process's (the handle table, the windows' objects)
static void put_shared(uint64_t at, const void *p, size_t n) {
  uint64_t page = at & ~0xfffull, len = ((at + n + 0xfff) & ~0xfffull) - page;
  nt_protect(page, len, 4);
  user_write(self->mm, at, p, n);
  nt_protect(page, len, 2);
}

// a new window of the thread's, its procedure proc: its handle, 0 if the table is full
static uint64_t window_new(uint64_t proc) {
  struct nt_task *nt = self->nt;
  nt_thread *th = nt_me();
  uint32_t n = NT_USER_HANDLES / NT_USER_ENTRY, i = WND_FIRST;
  if (!nt->user_he || nwindows == sizeof windows / sizeof *windows) return 0;
  if (!nt->user_wnd && !(nt->user_wnd = nt_alloc(0, (uint64_t)n * WND_SIZE, 2, NT_MAPPED))) return 0;
  while (i < n && (nt_u32(nt->user_he + i * NT_USER_ENTRY + 0x18) & 0xff)) i++;
  if (i == n) return 0;
  uint64_t e = nt->user_he + i * NT_USER_ENTRY, obj = nt->user_wnd + i * WND_SIZE;
  uint16_t uniq = (uint16_t)((nt_u32(e + 0x18) >> 16) + 1);
  uint64_t hwnd = (uint64_t)uniq << 16 | i;
  uint8_t w[WND_SIZE] = {0};
  uint32_t ids[2] = {(uint32_t)th->tid, (uint32_t)nt->pid};
  memcpy(w, &hwnd, 8);
  memcpy(w + 0x78, &proc, 8);
  memcpy(w + 0x148, ids, 8);
  put_shared(obj, w, sizeof w);
  uint64_t ent[4] = {obj, nt_u64(th->teb + 0x78), 0, 1 | (uint64_t)uniq << 16};
  put_shared(e, ent, sizeof ent);
  windows[nwindows].nt = nt, windows[nwindows].hwnd = hwnd, windows[nwindows++].tid = th->tid;
  return hwnd;
}

// a message posted to a thread's queue: FALSE if it is full
static uint32_t post(nt_thread *th, uint64_t hwnd, uint32_t msg, uint64_t w, uint64_t l) {
  uint32_t cap = sizeof th->msgs / sizeof *th->msgs;
  if (!th || th->done || th->msg_count == cap) return 0;
  struct nt_msg *m = &th->msgs[(th->msg_head + th->msg_count++) % cap];
  *m = (struct nt_msg){hwnd, w, l, msg, (uint32_t)nt_now_ms()};
  th->msg_new = 1;
  nt_wake_for(th);
  return 1;
}

// the thread's first message for the window (0 any, -1 the thread's own, none) in [min, max] (both 0: any)
// into a MSG {hwnd, message, wParam, lParam, time, pt}, taken out of the queue if remove; FALSE if none
static uint32_t take(uint64_t out, uint64_t hwnd, uint32_t min, uint32_t max, int remove) {
  nt_thread *th = nt_me();
  uint32_t cap = sizeof th->msgs / sizeof *th->msgs;
  th->msg_new = 0;
  for (uint32_t i = 0; i < th->msg_count; i++) {
    struct nt_msg m = th->msgs[(th->msg_head + i) % cap];
    if (hwnd && (hwnd == (uint64_t)-1 ? m.hwnd != 0 : m.hwnd != hwnd)) continue;
    if ((min || max) && (m.msg < min || m.msg > max)) continue;
    if (remove) {
      for (uint32_t k = i; k + 1 < th->msg_count; k++) th->msgs[(th->msg_head + k) % cap] = th->msgs[(th->msg_head + k + 1) % cap];
      th->msg_count--;
    }
    nt_put64(out, m.hwnd), nt_put32(out + 8, m.msg), nt_put32(out + 12, 0);
    nt_put64(out + 16, m.wparam), nt_put64(out + 24, m.lparam);
    nt_put32(out + 32, m.time), nt_put64(out + 36, 0), nt_put32(out + 44, 0);
    return 1;
  }
  return 0;
}

int nt_msg_waiting(int any) {
  nt_thread *th = nt_me();
  return th && (any ? th->msg_count > 0 : th->msg_new);
}

// ---- the keyboard: the US layout (KBDUS), by scan code (0: none). A letter's key is its capital, a digit's its digit
static const struct { uint8_t vk; char plain, shifted; } keys[] = {
  [0x01] = {0x1b, 0x1b, 0x1b}, [0x02] = {'1', '1', '!'}, {'2', '2', '@'}, {'3', '3', '#'}, {'4', '4', '$'}, {'5', '5', '%'},
  {'6', '6', '^'}, {'7', '7', '&'}, {'8', '8', '*'}, {'9', '9', '('}, {'0', '0', ')'}, {0xbd, '-', '_'}, {0xbb, '=', '+'},
  {0x08, 8, 8}, {0x09, 9, 9}, {'Q', 'q', 'Q'}, {'W', 'w', 'W'}, {'E', 'e', 'E'}, {'R', 'r', 'R'}, {'T', 't', 'T'},
  {'Y', 'y', 'Y'}, {'U', 'u', 'U'}, {'I', 'i', 'I'}, {'O', 'o', 'O'}, {'P', 'p', 'P'}, {0xdb, '[', '{'}, {0xdd, ']', '}'},
  {0x0d, 13, 13}, {0x11, 0, 0}, {'A', 'a', 'A'}, {'S', 's', 'S'}, {'D', 'd', 'D'}, {'F', 'f', 'F'}, {'G', 'g', 'G'},
  {'H', 'h', 'H'}, {'J', 'j', 'J'}, {'K', 'k', 'K'}, {'L', 'l', 'L'}, {0xba, ';', ':'}, {0xde, '\'', '"'}, {0xc0, '`', '~'},
  {0x10, 0, 0}, {0xdc, '\\', '|'}, {'Z', 'z', 'Z'}, {'X', 'x', 'X'}, {'C', 'c', 'C'}, {'V', 'v', 'V'}, {'B', 'b', 'B'},
  {'N', 'n', 'N'}, {'M', 'm', 'M'}, {0xbc, ',', '<'}, {0xbe, '.', '>'}, {0xbf, '/', '?'}, {0xa1, 0, 0}, {0x6a, '*', '*'},
  {0x12, 0, 0}, {0x20, ' ', ' '}, {0x14, 0, 0}, {0x70, 0, 0}, {0x71, 0, 0}, {0x72, 0, 0}, {0x73, 0, 0}, {0x74, 0, 0},
  {0x75, 0, 0}, {0x76, 0, 0}, {0x77, 0, 0}, {0x78, 0, 0}, {0x79, 0, 0}, {0x90, 0, 0}, {0x91, 0, 0}, {0x24, 0, 0},
  {0x26, 0, 0}, {0x21, 0, 0}, {0x6d, '-', '-'}, {0x25, 0, 0}, {0x0c, 0, 0}, {0x27, 0, 0}, {0x6b, '+', '+'}, {0x23, 0, 0},
  {0x28, 0, 0}, {0x22, 0, 0}, {0x2d, 0, 0}, {0x2e, 0, 0}, [0x57] = {0x7a, 0, 0}, {0x7b, 0, 0}};
enum { NKEYS = sizeof keys / sizeof *keys };
static uint32_t scan_of(uint32_t vk) {
  if (vk == 0xa0 || vk == 0xa2 || vk == 0xa4) vk = 0x10 + (vk - 0xa0) / 2;  // (the left ones of shift, control, alt)
  for (uint32_t k = 1; vk && k < NKEYS; k++)
    if (keys[k].vk == vk) return k;
  return 0;
}
// MapVirtualKeyEx(code, what of: 0 a key's scan code, 1 a scan code's key, 2 a key's character, 3 as 1 with left and
// right told apart, 4 as 0)
static uint32_t map_key(uint32_t code, uint32_t type) {
  if (type == 0 || type == 4) return scan_of(code);
  if (type == 2) {
    uint32_t k = scan_of(code);
    return !k ? 0 : code >= 'A' && code <= 'Z' ? code : (uint8_t)keys[k].plain;
  }
  if ((type != 1 && type != 3) || !code || code >= NKEYS) return 0;
  uint32_t vk = keys[code].vk;
  if (type == 1) return vk == 0xa1 ? 0x10 : vk;
  return vk >= 0x10 && vk <= 0x12 && code != 0x36 ? 0xa0 + 2 * (vk - 0x10) : vk;
}
// ToUnicodeEx(key, scan code, the 256 keys' state, buffer, its characters, flags, layout): the characters made
static uint32_t to_unicode(uint64_t *a) {
  uint8_t state[256];
  uint32_t k = scan_of((uint32_t)a[0]), vk = (uint32_t)a[0];
  if (!k || (a[1] & 0x8000) || (int32_t)a[4] <= 0 || user_read(self->mm, a[2], state, sizeof state)) return 0;
  int shift = state[0x10] >> 7, ctrl = state[0x11] >> 7, letter = vk >= 'A' && vk <= 'Z';
  if (letter && (state[0x14] & 1)) shift = !shift;
  uint16_t c = (uint8_t)(shift ? keys[k].shifted : keys[k].plain);
  if (ctrl && !(state[0x12] >> 7)) c = letter ? vk - 0x40 : vk == 0xdb ? 0x1b : vk == 0xdc ? 0x1c : vk == 0xdd ? 0x1d : vk == 0x0d ? 10 : vk == 8 ? 0x7f : vk == 0x20 ? ' ' : 0;
  if (!c) return 0;
  uint16_t w[2] = {c, 0};
  user_write(self->mm, a[3], w, (int32_t)a[4] > 1 ? 4 : 2);
  return 1;
}

uint32_t nt_win32k(const char *name, uint64_t *a) {
  if (strncmp(name, "NtUser", 6) && strncmp(name, "NtGdi", 5)) return NT_UNIMPLEMENTED;
  gui_thread();
  if (!strcmp(name, "NtGdiInit") || !strcmp(name, "NtGdiInit2")) return gdi_shared() ? 1 : 0;  // (TRUE)
  // a thread's state (its focus, its active window, its desktop's and the like): none, with no windows
  if (!strcmp(name, "NtUserGetThreadState")) return 0;
  if (!strcmp(name, "NtUserMapVirtualKeyEx")) return map_key((uint32_t)a[0], (uint32_t)a[1]);
  if (!strcmp(name, "NtUserToUnicodeEx")) return to_unicode(a);
  if (!strcmp(name, "NtUserRegisterWindowMessage")) return window_message(a[0]);
  // window classes (the class, its name, its version...): an atom for the name, from the same table; an
  // integer atom (the name's buffer under 0x10000) is its own. Unregistering always succeeds
  if (!strcmp(name, "NtUserRegisterClassExWOW")) {
    uint64_t b = a[1] ? nt_u64(a[1] + 8) : 0;
    uint32_t atom = b && b < 0x10000 ? (uint32_t)b : window_message(a[1]);
    if (atom >= 0xC000 && atom - 0xC000 < atoms && a[0]) atom_procs[atom - 0xC000] = nt_u64(a[0] + 8);
    NT_LOG("  window class %#x%s%s\n", atom, atom >= 0xC000 ? " " : "", atom >= 0xC000 && atom - 0xC000 < atoms ? atom_names[atom - 0xC000] : "");
    return atom;
  }
  if (!strcmp(name, "NtUserUnregisterClass")) return 1;
  if (!strcmp(name, "NtUserGetAtomName")) return atom_name((uint32_t)a[0], a[1]);
  // a window (extended style, class, its version, name, style...): its class's procedure its own
  if (!strcmp(name, "NtUserCreateWindowEx")) {
    uint32_t atom = class_atom(a[1]);
    return (uint32_t)window_new(atom >= 0xC000 && atom - 0xC000 < atoms ? atom_procs[atom - 0xC000] : 0);
  }
  if (!strcmp(name, "NtUserDestroyWindow")) {
    int w = window_of(a[0]);
    if (w < 0) return 0;
    uint64_t e = self->nt->user_he + (a[0] & 0xffff) * NT_USER_ENTRY, none[3] = {0};
    put_shared(e, none, sizeof none);  // (its uniqueness kept for the index's next window)
    put_shared(e + 0x18, none, 2);
    windows[w] = windows[--nwindows];
    return 1;
  }
  // (window, index, value, ANSI): a window's procedure (GWLP_WNDPROC, -4) replaced, the old one returned (COM
  // subclasses its apartment's window so); nothing else of a window is kept
  if (!strcmp(name, "NtUserSetWindowLongPtr")) {
    if (window_of(a[0]) < 0 || (int32_t)a[1] != -4) return 0;
    nt_thread *th = nt_me();
    uint64_t at = self->nt->user_wnd + (a[0] & 0xffff) * WND_SIZE + 0x78;
    th->wide_result = nt_u64(at), th->wide = 1;
    put_shared(at, &a[2], 8);
    return 0;
  }
  // posted messages: to a window's thread (no window: the poster's own), or to a thread by its id
  if (!strcmp(name, "NtUserPostMessage") || !strcmp(name, "NtUserPostThreadMessage")) {
    int to_thread = name[10] == 'T';
    int w = to_thread || !a[0] ? -1 : window_of(a[0]);
    uint64_t tid = to_thread ? a[0] : !a[0] ? nt_me()->tid : w >= 0 ? windows[w].tid : 0;
    uint32_t ok = tid ? post(nt_thread_of(tid), to_thread ? 0 : a[0], (uint32_t)a[1], a[2], a[3]) : 0;
    NT_LOG("  win32k: message %#x posted to window %#llx, thread %#llx: %s\n", (uint32_t)a[1], (unsigned long long)(to_thread ? 0 : a[0]), (unsigned long long)tid, ok ? "queued" : "dropped");
    return ok;
  }
  // (message, window, min, max, flags: PM_REMOVE 1)
  if (!strcmp(name, "NtUserPeekMessage")) return take(a[0], a[1], (uint32_t)a[2], (uint32_t)a[3], (int)(a[4] & 1));
  // (message, window, min, max): the next one, waited for; FALSE for WM_QUIT, -1 if the thread is ending
  if (!strcmp(name, "NtUserGetMessage")) {
    while (!take(a[0], a[1], (uint32_t)a[2], (uint32_t)a[3], 1)) {
      if (self->dead) return (uint32_t)-1;
      nt_nap_on(-1, 1, (const void *[]){nt_me()});
    }
    return nt_u32(a[0] + 8) != 0x12;
  }
  // (flags): the kinds of message queued (low word) and come since the thread last looked (high word); only
  // posted ones (QS_POSTMESSAGE, QS_ALLPOSTMESSAGE) are ever queued
  if (!strcmp(name, "NtUserGetQueueStatus")) {
    nt_thread *th = nt_me();
    uint32_t flags = (uint32_t)a[0] & 0x108, now = th->msg_count ? flags : 0, came = th->msg_new ? flags : 0;
    th->msg_new = 0;
    return came << 16 | now;
  }
  // the process's window station: one, WinSta0, visible (as a console process's is)
  if (!strcmp(name, "NtUserGetProcessWindowStation")) {
    uint64_t *winsta = &self->nt->winsta;
    if (!*winsta || !nt_get(*winsta)) *winsta = nt_new(NT_OBJ, "WindowStation", -1);
    return (uint32_t)*winsta;
  }
  // a thread's desktop: WinSta0's Default, one for the process (COM names it to RPCSS as it connects)
  if (!strcmp(name, "NtUserGetThreadDesktop")) {
    uint64_t *desk = &self->nt->desktop;
    if (!*desk || !nt_get(*desk)) *desk = nt_new(NT_OBJ, "Desktop", -1);
    return (uint32_t)*desk;
  }
  if (!strcmp(name, "NtUserGetObjectInformation")) {  // (object, index, buffer, its length, length needed)
    uint32_t idx = (uint32_t)a[1], len = (uint32_t)a[3];
    nt_handle *o = nt_get(a[0]);
    int desktop = o && o->kind == NT_OBJ && !strcmp(o->path, "Desktop");
    if (idx == 1) {  // UOI_FLAGS {fInherit, fReserved, dwFlags: WSF_VISIBLE}
      if (a[4]) nt_put32(a[4], 12);
      if (len < 12) return 0;
      nt_put32(a[2], 0), nt_put32(a[2] + 4, 0), nt_put32(a[2] + 8, 1);
      return 1;
    }
    if (idx == 2 || idx == 3) {  // UOI_NAME, UOI_TYPE
      const char *v = idx == 2 ? (desktop ? "Default" : "WinSta0") : desktop ? "Desktop" : "WindowStation";
      uint32_t need = 2 * ((uint32_t)strlen(v) + 1);
      if (a[4]) nt_put32(a[4], need);
      if (len < need) return 0;
      nt_wide(a[2], v);
      return 1;
    }
    return 0;
  }
  NT_LOG("  win32k: %s answered 0\n", name);
  return 0;
}

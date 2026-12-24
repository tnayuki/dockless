// The ICMP functions of iphlpapi.dll (IcmpSendEcho and its kin: ping, .NET's Ping), which the engine forwards here
// (nt/pe.c). An echo is a request to the engine's device DocklessIcmp (nt/net.c), which sends it on a socket of the
// Mac's and fills the caller's reply buffer in.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>

typedef struct {  // (nt/net.c's echo_ask)
  DWORD v6, timeout;
  UCHAR ttl, tos, df, pad[5];
  UCHAR from[16], to[16];
  DWORD scope, pad2;
} ask;
typedef struct { UCHAR ttl, tos, flags, size; UCHAR *data; } options;  // IP_OPTION_INFORMATION
typedef VOID(NTAPI *apc_routine)(void *context, IO_STATUS_BLOCK *iosb, ULONG reserved);

NTSTATUS NTAPI NtQueueApcThread(HANDLE thread, void *routine, void *a, void *b, void *c);

enum { HEAD4 = 0x28, HEAD6 = 0x24, BAD_OPTION = 11007 };

__declspec(dllexport) HANDLE WINAPI IcmpCreateFile(void) {
  return CreateFileW(L"\\\\.\\DocklessIcmp", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                     OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
}
__declspec(dllexport) HANDLE WINAPI Icmp6CreateFile(void) { return IcmpCreateFile(); }
__declspec(dllexport) BOOL WINAPI IcmpCloseHandle(HANDLE h) { return CloseHandle(h); }

// how many replies the buffer holds: one, or none when nobody answered (the last error is why). The size the parse
// functions are given is not looked at: WMI's Win32_PingStatus gives that of the data it sent
static DWORD parse(const UCHAR *reply, int v6) {
  if (!reply) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
  DWORD status = *(const DWORD *)(reply + (v6 ? 0x1c : 4));
  UCHAR who = 0;
  for (int i = 0; i < (v6 ? 16 : 4); i++) who |= reply[(v6 ? 6 : 0) + i];
  if (status) SetLastError(status);
  return !status || who;
}
__declspec(dllexport) DWORD WINAPI IcmpParseReplies(void *reply, DWORD size) { return parse(reply, 0); }
__declspec(dllexport) DWORD WINAPI Icmp6ParseReplies(void *reply, DWORD size) { return parse(reply, 1); }

// a request whose end is told by an APC: a thread of the pool waits for it, and queues the caller's
typedef struct {
  HANDLE thread, done, wait;
  apc_routine routine;
  void *context;
  IO_STATUS_BLOCK *iosb;
} told;
static void drop(told *t) {
  if (t->wait) UnregisterWaitEx(t->wait, NULL);
  if (t->thread) CloseHandle(t->thread);
  if (t->done) CloseHandle(t->done);
  HeapFree(GetProcessHeap(), 0, t);
}
static VOID CALLBACK tell(void *p, BOOLEAN timed_out) {
  told *t = p;
  NtQueueApcThread(t->thread, (void *)t->routine, t->context, t->iosb, NULL);
  drop(t);
}

// The status block of a request the caller does not wait for here: nobody looks at it (the reply buffer has the
// status), and it has to be there still when the request ends.
static IO_STATUS_BLOCK unread;

static DWORD send_echo(HANDLE h, HANDLE event, apc_routine routine, void *context, ask *head, const void *data,
                       WORD size, const options *o, UCHAR *reply, DWORD room, DWORD timeout) {
  if (!reply || room < (head->v6 ? HEAD6 : HEAD4)) {
    SetLastError(reply ? ERROR_INSUFFICIENT_BUFFER : ERROR_INVALID_PARAMETER);
    return 0;
  }
  if (o && o->size) { SetLastError(BAD_OPTION); return 0; }  // (no record route or timestamps)
  head->timeout = timeout;
  if (o) head->ttl = o->ttl, head->tos = o->tos, head->df = (o->flags & 2) != 0;  // IP_FLAG_DF
  UCHAR *in = HeapAlloc(GetProcessHeap(), 0, sizeof *head + size);
  told *t = routine ? HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *t) : NULL;
  IO_STATUS_BLOCK iosb = {0};
  int wait = !event && !routine;
  if (wait) event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (routine && t) {
    t->routine = routine, t->context = context, t->iosb = &unread;
    t->done = event = CreateEventW(NULL, TRUE, FALSE, NULL);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &t->thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
    // (before the request, whose end may come at once)
    if (event && !RegisterWaitForSingleObject(&t->wait, event, tell, t, INFINITE, WT_EXECUTEONLYONCE)) t->wait = NULL;
  }
  if (!in || !event || (routine && (!t || !t->thread || !t->wait))) {
    if (in) HeapFree(GetProcessHeap(), 0, in);
    if (t) drop(t);
    else if (wait && event) CloseHandle(event);
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return 0;
  }
  memcpy(in, head, sizeof *head);
  memcpy(in + sizeof *head, data, size);
  NTSTATUS st = NtDeviceIoControlFile(h, event, NULL, NULL, wait ? &iosb : &unread, 0x222000, in, sizeof *head + size, reply, room);
  HeapFree(GetProcessHeap(), 0, in);  // (sent already)
  DWORD n = 0, error = 0;
  if (st < 0) error = RtlNtStatusToDosError(st);
  else if (!wait) error = ERROR_IO_PENDING;
  else {
    WaitForSingleObject(event, INFINITE);
    if (iosb.Status < 0) error = RtlNtStatusToDosError(iosb.Status);
    else n = parse(reply, head->v6);
  }
  if (wait) CloseHandle(event);
  if (t && st < 0) drop(t);
  if (error) SetLastError(error);
  return n;
}

__declspec(dllexport) DWORD WINAPI IcmpSendEcho2Ex(HANDLE h, HANDLE event, apc_routine routine, void *context, ULONG from,
                                                   ULONG to, void *data, WORD size, options *o, void *reply, DWORD room,
                                                   DWORD timeout) {
  ask a = {0};
  *(ULONG *)a.from = from;
  *(ULONG *)a.to = to;
  return send_echo(h, event, routine, context, &a, data, size, o, reply, room, timeout);
}
__declspec(dllexport) DWORD WINAPI IcmpSendEcho2(HANDLE h, HANDLE event, apc_routine routine, void *context, ULONG to,
                                                 void *data, WORD size, options *o, void *reply, DWORD room, DWORD timeout) {
  return IcmpSendEcho2Ex(h, event, routine, context, 0, to, data, size, o, reply, room, timeout);
}
__declspec(dllexport) DWORD WINAPI IcmpSendEcho(HANDLE h, ULONG to, void *data, WORD size, options *o, void *reply, DWORD room,
                                                DWORD timeout) {
  return IcmpSendEcho2Ex(h, NULL, NULL, NULL, 0, to, data, size, o, reply, room, timeout);
}
__declspec(dllexport) DWORD WINAPI Icmp6SendEcho2(HANDLE h, HANDLE event, apc_routine routine, void *context,
                                                  struct sockaddr_in6 *from, struct sockaddr_in6 *to, void *data, WORD size,
                                                  options *o, void *reply, DWORD room, DWORD timeout) {
  ask a = {.v6 = 1};
  if (from) memcpy(a.from, &from->sin6_addr, 16);
  memcpy(a.to, &to->sin6_addr, 16);
  a.scope = to->sin6_scope_id;
  return send_echo(h, event, routine, context, &a, data, size, o, reply, room, timeout);
}

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) { return TRUE; }

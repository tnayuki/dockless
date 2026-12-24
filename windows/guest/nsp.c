// Winsock namespace provider for forward lookups. The Mac does the lookup through
// DocklessDns and Winsock consumes the results through its normal service provider API.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ws2spi.h>

typedef struct {
  GUID id, service;
  WCHAR name[256];
  DWORD count;
  SOCKADDR_IN6 addresses[32];
} lookup;

// (SVCID_HOSTNAME: gethostname's question, with no name; without an answer it says the NetBIOS name, in capitals)
static const GUID host_name = {0x2a800, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
static const GUID service_name = {0x2a802, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0, 0x46}};  // SVCID_INET_SERVICEBYNAME
static int same(const GUID *a, const GUID *b) {
  const ULONG *x = (const ULONG *)a, *y = (const ULONG *)b;
  return x[0] == y[0] && x[1] == y[1] && x[2] == y[2] && x[3] == y[3];
}

static int fail(int error) { WSASetLastError(error); return SOCKET_ERROR; }

static int WSAAPI begin(GUID *id, WSAQUERYSETW *query, WSASERVICECLASSINFOW *info, DWORD flags, HANDLE *handle) {
  int own = query->lpServiceClassId && same(query->lpServiceClassId, &host_name);
  if (!own && (!query->lpszServiceInstanceName || !*query->lpszServiceInstanceName || !query->lpServiceClassId))
    return fail(WSASERVICE_NOT_FOUND);
  lookup *l = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *l);
  if (!l) return fail(WSA_NOT_ENOUGH_MEMORY);
  l->id = *id;
  l->service = *query->lpServiceClassId;
  if (own) {
    DWORD n = 256;
    *handle = l;
    if (GetComputerNameExW(ComputerNameDnsHostname, l->name, &n)) return 0;
    HeapFree(GetProcessHeap(), 0, l);
    return fail(WSASERVICE_NOT_FOUND);
  }
  DWORD i = 0;
  for (; i < 255 && query->lpszServiceInstanceName[i]; i++) l->name[i] = query->lpszServiceInstanceName[i];
  if (query->lpszServiceInstanceName[i]) {
    HeapFree(GetProcessHeap(), 0, l);
    return fail(WSAEINVAL);
  }
  *handle = l;
  return 0;
}

static int WSAAPI next(HANDLE handle, DWORD flags, DWORD *length, WSAQUERYSETW *result) {
  lookup *l = handle;
  if (l->count == MAXDWORD) return fail(WSA_E_NO_MORE);
  if (!l->count && !same(&l->service, &host_name)) {
    HANDLE dev = CreateFileW(L"\\\\.\\DocklessDns", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (dev == INVALID_HANDLE_VALUE) return fail(WSASERVICE_NOT_FOUND);
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(dev, 0x222000, &l->service, sizeof l->service + sizeof l->name,
                              l->addresses, sizeof l->addresses, &bytes, NULL);
    CloseHandle(dev);
    if (!ok || !bytes) return fail(same(&l->service, &service_name) ? WSATYPE_NOT_FOUND : WSAHOST_NOT_FOUND);
    l->count = bytes / sizeof(SOCKADDR_IN6);
  }
  DWORD need = sizeof *result + sizeof *l + l->count * sizeof(CSADDR_INFO);
  if (*length < need) { *length = need; return fail(WSAEFAULT); }
  *length = need;
  ZeroMemory(result, need);
  CSADDR_INFO *cs = (CSADDR_INFO *)(result + 1);
  lookup *out = (lookup *)(cs + l->count);
  *out = *l;
  result->dwSize = sizeof *result;
  result->dwNameSpace = NS_DNS;
  result->lpNSProviderId = &out->id;
  result->lpServiceClassId = &out->service;
  result->lpszServiceInstanceName = out->name;
  result->dwNumberOfCsAddrs = out->count;
  result->lpcsaBuffer = cs;
  for (DWORD i = 0; i < out->count; i++) {
    SOCKADDR *addr = (SOCKADDR *)&out->addresses[i];
    cs[i].RemoteAddr.lpSockaddr = addr;
    cs[i].RemoteAddr.iSockaddrLength = addr->sa_family == AF_INET ? sizeof(SOCKADDR_IN) : sizeof(SOCKADDR_IN6);
    cs[i].iSocketType = SOCK_STREAM;
    cs[i].iProtocol = IPPROTO_TCP;
  }
  l->count = MAXDWORD;
  return 0;
}
static int WSAAPI end(HANDLE handle) { HeapFree(GetProcessHeap(), 0, handle); return 0; }
static int WSAAPI cleanup(GUID *id) { return 0; }
static int WSAAPI set_service(GUID *id, WSASERVICECLASSINFOW *si, WSAQUERYSETW *q, WSAESETSERVICEOP op, DWORD flags) { return fail(WSAEOPNOTSUPP); }
static int WSAAPI install(GUID *id, WSASERVICECLASSINFOW *si) { return fail(WSAEOPNOTSUPP); }
static int WSAAPI remove_class(GUID *id, GUID *cls) { return fail(WSAEOPNOTSUPP); }
static int WSAAPI get_class(GUID *id, DWORD *len, WSASERVICECLASSINFOW *si) { return fail(WSATYPE_NOT_FOUND); }
static int WSAAPI control(HANDLE h, DWORD code, void *in, DWORD ilen, void *out, DWORD olen, DWORD *len, WSACOMPLETION *completion, WSATHREADID *tid) {
  return fail(WSAEOPNOTSUPP);
}
int WSAAPI NSPStartup(GUID *id, NSP_ROUTINE *r) {
  *r = (NSP_ROUTINE){ sizeof *r, 1, 1, cleanup, begin, next, end, set_service, install, remove_class, get_class, control };
  return 0;
}

// No per-thread state or CRT initialization is needed by this provider.
BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) { return TRUE; }

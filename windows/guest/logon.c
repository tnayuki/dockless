// The logon of a Windows container's user (nt/token.c), run by the engine in the container as LocalSystem when one of
// its programs first turns to lsass: `dockless-logon.exe ContainerAdministrator`. lsass logs the user on as the
// virtual account it is and makes its session, whose id the engine sees in the token lsass asks it for; what lsass
// answers of the session (GetUserName) is then the user's. On Windows the Container Execution Agent does this. Built
// with no C runtime.
#include <windows.h>

typedef BOOL(WINAPI *logon_fn)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD, PTOKEN_GROUPS, PHANDLE, PSID *, PVOID *, LPDWORD, PQUOTA_LIMITS);
enum { PROVIDER_VIRTUAL = 4 };

void start(void) {
  WCHAR *user = GetCommandLineW(), *p = user;
  for (; *p; p++)
    if (*p == ' ') user = p + 1;
  // an administrator's as a service, as on Windows; ContainerUser has the right to an interactive one only
  DWORD type = lstrcmpiW(user, L"ContainerAdministrator") ? LOGON32_LOGON_INTERACTIVE : LOGON32_LOGON_SERVICE;
  HMODULE m = LoadLibraryW(L"advapi32.dll");
  logon_fn logon = m ? (logon_fn)(void *)GetProcAddress(m, "LogonUserExExW") : NULL;
  DWORD e = ERROR_PROC_NOT_FOUND;
  for (int i = 0; logon && i < 100; i++) {  // (lsass may be starting yet)
    HANDLE token;
    if (logon(user, L"User Manager", NULL, type, PROVIDER_VIRTUAL, NULL, &token, NULL, NULL, NULL, NULL)) ExitProcess(0);
    e = GetLastError();
    if (e == ERROR_LOGON_FAILURE || e == ERROR_LOGON_TYPE_NOT_GRANTED) break;
    Sleep(100);
  }
  ExitProcess(e);
}

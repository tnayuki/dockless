// The TLS side of http.sys (nt/http.c), run by the engine in the container as LocalSystem: Schannel does the
// handshakes and the encryption with the certificate bound to the port, found by its hash in the machine's store,
// so its private key is used where Windows keeps it, by the container's lsass and KeyIso. The connections and
// their data come from the engine and go back to it through \\.\DocklessTls, each request {connection, what,
// length} and data: a thread per connection asks for what is next on it. Built with no C runtime.
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#include <windows.h>
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>

enum { T_ACCEPT, T_WAIT, T_CIPHER, T_PLAIN, T_INFO, T_END };  // (as nt/http.c's)
enum { ROOM = 32768, HELD = 128 * 1024, RECORDS = ROOM + 1024 };
typedef struct { ULONGLONG id; DWORD what, len; } head;
typedef struct { head h; BYTE data[RECORDS]; } message;
typedef struct { BYTE hash[64]; DWORD hash_len, flags; WCHAR store[128]; } binding;
typedef struct { binding b; CredHandle cred; DWORD info_len; BYTE info[12 + 2048]; } identity;

typedef struct {
  ULONGLONG id;
  identity *who;
  CtxtHandle ctx;
  BOOL has_ctx;
  SecPkgContext_StreamSizes sizes;
  DWORD held;  // what came and is not decrypted yet
  message in, out;
  BYTE hold[HELD];
} conn;

// what the compiler emits for structure copies, and the copies' own (memmove: only ever down here)
void *memset(void *d, int c, size_t n) {
  void *p = d;
  __asm__ volatile("rep stosb" : "+D"(p), "+c"(n) : "a"(c) : "memory");
  return d;
}
void *memcpy(void *d, const void *s, size_t n) {
  void *p = d;
  __asm__ volatile("rep movsb" : "+D"(p), "+S"(s), "+c"(n) : : "memory");
  return d;
}
void *memmove(void *d, const void *s, size_t n) { return memcpy(d, s, n); }

static HANDLE dev;
static SRWLOCK lock = SRWLOCK_INIT;
static identity *ids[32];
static DWORD nids;

static BOOL ask(message *m, message *r) {
  DWORD n = 0;
  return DeviceIoControl(dev, 0x222004, m, sizeof(head) + m->h.len, r, r ? sizeof(head) + ROOM : 0, &n, NULL);
}
static BOOL tell(conn *c, DWORD what, const void *d, DWORD n) {
  if (d) CopyMemory(c->out.data, d, n);
  c->out.h = (head){c->id, what, n};
  return ask(&c->out, NULL);
}

// the certificate of a binding, with a credential made for it: kept, as opening its key asks lsass
static identity *identity_of(const binding *b) {
  AcquireSRWLockExclusive(&lock);
  identity *found = NULL;
  for (DWORD i = 0; i < nids && !found; i++) {
    const BYTE *x = (const BYTE *)&ids[i]->b, *y = (const BYTE *)b;
    DWORD k = 0;
    while (k < sizeof *b && x[k] == y[k]) k++;
    if (k == sizeof *b) found = ids[i];
  }
  if (found || nids == 32) goto out;
  HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, b->store);
  CRYPT_HASH_BLOB hash = {b->hash_len, (BYTE *)b->hash};
  PCCERT_CONTEXT cert = store ? CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_HASH, &hash, NULL) : NULL;
  if (!cert) goto out;
  identity *n = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *n);
  if (!n) goto out;
  n->b = *b;
  SCH_CREDENTIALS sc = {.dwVersion = SCH_CREDENTIALS_VERSION, .cCreds = 1, .paCred = &cert, .dwFlags = SCH_CRED_NO_SYSTEM_MAPPER};
  TimeStamp expiry;
  SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &n->cred, &expiry);
  if (st != SEC_E_OK) { HeapFree(GetProcessHeap(), 0, n); goto out; }
  // HTTP_SSL_INFO's: the certificate's key size (the connection's is put in later), its issuer and subject
  WORD bits = (WORD)CertGetPublicKeyLength(X509_ASN_ENCODING, &cert->pCertInfo->SubjectPublicKeyInfo);
  DWORD il = CertNameToStrA(X509_ASN_ENCODING, &cert->pCertInfo->Issuer, CERT_X500_NAME_STR, (char *)n->info + 12, 1024) - 1;
  DWORD sl = CertNameToStrA(X509_ASN_ENCODING, &cert->pCertInfo->Subject, CERT_X500_NAME_STR, (char *)n->info + 12 + il, 1024) - 1;
  CopyMemory(n->info, &bits, 2);
  CopyMemory(n->info + 4, &il, 4);
  CopyMemory(n->info + 8, &sl, 4);
  n->info_len = 12 + il + sl;
  found = ids[nids++] = n;
out:
  ReleaseSRWLockExclusive(&lock);
  return found;
}

static void keep(conn *c, DWORD left) {  // the last bytes of what is held only
  MoveMemory(c->hold, c->hold + c->held - left, left);
  c->held = left;
}

// a step of the handshake with what is held: 1 done, 0 more to come, -1 failed
static int handshake(conn *c) {
  while (c->held) {
    SecBuffer in[2] = {{c->held, SECBUFFER_TOKEN, c->hold}, {0, SECBUFFER_EMPTY, NULL}}, out[1] = {{0, SECBUFFER_TOKEN, NULL}};
    SecBufferDesc id = {SECBUFFER_VERSION, 2, in}, od = {SECBUFFER_VERSION, 1, out};
    DWORD got = 0;
    TimeStamp expiry;
    SECURITY_STATUS st = AcceptSecurityContext(&c->who->cred, c->has_ctx ? &c->ctx : NULL, &id,
      ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM,
      0, &c->ctx, &od, &got, &expiry);
    if (st == SEC_E_INCOMPLETE_MESSAGE) return 0;
    if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) c->has_ctx = TRUE;
    BOOL sent = TRUE;
    if (out[0].pvBuffer) {
      if (out[0].cbBuffer) sent = out[0].cbBuffer <= RECORDS && tell(c, T_CIPHER, out[0].pvBuffer, out[0].cbBuffer);
      FreeContextBuffer(out[0].pvBuffer);
    }
    if (!sent || (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED)) return -1;
    keep(c, in[1].BufferType == SECBUFFER_EXTRA ? in[1].cbBuffer : 0);
    if (st == SEC_E_OK) return 1;
  }
  return 0;
}

static BOOL established(conn *c) {
  SecPkgContext_ConnectionInfo ci = {0};
  if (QueryContextAttributesW(&c->ctx, SECPKG_ATTR_STREAM_SIZES, &c->sizes) != SEC_E_OK) return FALSE;
  QueryContextAttributesW(&c->ctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
  WORD bits = (WORD)ci.dwCipherStrength;
  CopyMemory(c->out.data, c->who->info, c->who->info_len);
  CopyMemory(c->out.data + 2, &bits, 2);
  return tell(c, T_INFO, NULL, c->who->info_len);
}

// what is held decrypted, record by record, and given to the engine
static BOOL decrypt(conn *c) {
  while (c->held) {
    SecBuffer b[4] = {{c->held, SECBUFFER_DATA, c->hold}, {0, SECBUFFER_EMPTY, NULL}, {0, SECBUFFER_EMPTY, NULL}, {0, SECBUFFER_EMPTY, NULL}};
    SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
    SECURITY_STATUS st = DecryptMessage(&c->ctx, &d, 0, NULL);
    if (st == SEC_E_INCOMPLETE_MESSAGE) return TRUE;
    if (st != SEC_E_OK && st != SEC_I_RENEGOTIATE) return FALSE;  // (SEC_I_CONTEXT_EXPIRED: the client closes)
    DWORD extra = 0;
    for (int i = 0; i < 4; i++) {
      if (b[i].BufferType == SECBUFFER_EXTRA) extra = b[i].cbBuffer;
      if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer && !tell(c, T_PLAIN, b[i].pvBuffer, b[i].cbBuffer)) return FALSE;
    }
    keep(c, extra);
    if (st == SEC_I_RENEGOTIATE && handshake(c) < 0) return FALSE;  // (a new handshake, TLS 1.3's key update)
  }
  return TRUE;
}

static BOOL encrypt(conn *c, BYTE *p, DWORD n) {
  while (n) {
    DWORD k = n < c->sizes.cbMaximumMessage ? n : c->sizes.cbMaximumMessage;
    BYTE *at = c->out.data;
    CopyMemory(at + c->sizes.cbHeader, p, k);
    SecBuffer b[4] = {{c->sizes.cbHeader, SECBUFFER_STREAM_HEADER, at}, {k, SECBUFFER_DATA, at + c->sizes.cbHeader},
                      {c->sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, at + c->sizes.cbHeader + k}, {0, SECBUFFER_EMPTY, NULL}};
    SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
    if (EncryptMessage(&c->ctx, 0, &d, 0) != SEC_E_OK) return FALSE;
    if (!tell(c, T_CIPHER, NULL, b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer)) return FALSE;
    p += k, n -= k;
  }
  return TRUE;
}

static void close_notify(conn *c) {
  DWORD what = SCHANNEL_SHUTDOWN, got = 0;
  SecBuffer in = {sizeof what, SECBUFFER_TOKEN, &what}, out = {0, SECBUFFER_TOKEN, NULL};
  SecBufferDesc id = {SECBUFFER_VERSION, 1, &in}, od = {SECBUFFER_VERSION, 1, &out};
  TimeStamp expiry;
  if (ApplyControlToken(&c->ctx, &id) != SEC_E_OK) return;
  AcceptSecurityContext(&c->who->cred, &c->ctx, NULL, ASC_REQ_CONFIDENTIALITY | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM, 0, NULL, &od, &got, &expiry);
  if (!out.pvBuffer) return;
  if (out.cbBuffer && out.cbBuffer <= RECORDS) tell(c, T_CIPHER, out.pvBuffer, out.cbBuffer);
  FreeContextBuffer(out.pvBuffer);
}

static DWORD WINAPI serve(void *arg) {
  conn *c = arg;
  binding b;
  CopyMemory(&b, c->in.data, sizeof b);
  BOOL up = FALSE;
  c->who = identity_of(&b);
  while (c->who) {
    c->out.h = (head){c->id, T_WAIT, 0};
    if (!ask(&c->out, &c->in) || c->in.h.what == T_END) break;
    if (c->in.h.what == T_PLAIN) {
      if (!up || !encrypt(c, c->in.data, c->in.h.len)) break;
      continue;
    }
    if (c->in.h.len > HELD - c->held) break;
    CopyMemory(c->hold + c->held, c->in.data, c->in.h.len);
    c->held += c->in.h.len;
    if (!up) {
      int k = handshake(c);
      if (k < 0 || (k && !established(c))) break;
      up = k;
    }
    if (up && !decrypt(c)) break;
  }
  if (up) close_notify(c);
  tell(c, T_END, NULL, 0);
  if (c->has_ctx) DeleteSecurityContext(&c->ctx);
  VirtualFree(c, 0, MEM_RELEASE);
  return 0;
}

void WINAPI start(void) {
  dev = CreateFileW(L"\\\\.\\DocklessTls", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
  if (dev == INVALID_HANDLE_VALUE) ExitProcess(1);
  for (;;) {
    conn *c = VirtualAlloc(NULL, sizeof *c, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!c) ExitProcess(2);
    if (!ask(&c->out, &c->in)) ExitProcess(3);  // (T_ACCEPT)
    c->id = c->in.h.id;
    HANDLE t = CreateThread(NULL, 256 * 1024, serve, c, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (t) { CloseHandle(t); continue; }
    tell(c, T_END, NULL, 0);
    VirtualFree(c, 0, MEM_RELEASE);
  }
}

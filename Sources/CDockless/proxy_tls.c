#include "proxy_tls.h"
#include <Security/SecureTransport.h>
#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>

// SecureTransport accepts a connected socket, so it can terminate CONNECT
// without another listening surface or a keychain identity.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static OSStatus proxy_read(SSLConnectionRef conn, void *out, size_t *len) {
  int fd = (int)(intptr_t)conn;
  size_t need = *len;
  *len = 0;
  while (*len < need) {
    ssize_t n = recv(fd, (char *)out + *len, need - *len, 0);
    if (n > 0) { *len += (size_t)n; continue; }
    if (n < 0 && errno == EINTR) continue;
    return n == 0 ? errSSLClosedGraceful : errSSLClosedAbort;
  }
  return noErr;
}

static OSStatus proxy_write(SSLConnectionRef conn, const void *data, size_t *len) {
  int fd = (int)(intptr_t)conn;
  size_t need = *len;
  *len = 0;
  while (*len < need) {
    ssize_t n = send(fd, (const char *)data + *len, need - *len, 0);
    if (n > 0) { *len += (size_t)n; continue; }
    if (n < 0 && errno == EINTR) continue;
    return errSSLClosedAbort;
  }
  return noErr;
}

void *dkl_proxy_tls_open(int fd, const void *identity) {
  SSLContextRef tls = SSLCreateContext(NULL, kSSLServerSide, kSSLStreamType);
  if (!tls) return NULL;
  const void *item = identity;
  CFArrayRef certs = CFArrayCreate(NULL, &item, 1, &kCFTypeArrayCallBacks);
  OSStatus status = !certs ? errSecAllocate : SSLSetCertificate(tls, certs);
  if (certs) CFRelease(certs);
  if (!status) status = SSLSetProtocolVersionMin(tls, kTLSProtocol12);
  if (!status) status = SSLSetIOFuncs(tls, proxy_read, proxy_write);
  if (!status) status = SSLSetConnection(tls, (SSLConnectionRef)(intptr_t)fd);
  if (!status) status = SSLHandshake(tls);
  if (status) { CFRelease(tls); return NULL; }
  return tls;
}

ssize_t dkl_proxy_tls_read(void *tls, void *data, size_t count) {
  size_t done = 0;
  OSStatus status = SSLRead(tls, data, count, &done);
  if (done) return (ssize_t)done;
  return status == noErr || status == errSSLClosedGraceful ? 0 : -1;
}

ssize_t dkl_proxy_tls_write(void *tls, const void *data, size_t count) {
  size_t done = 0;
  OSStatus status = SSLWrite(tls, data, count, &done);
  return status ? -1 : (ssize_t)done;
}

void dkl_proxy_tls_close(void *tls) {
  SSLClose(tls);
  CFRelease(tls);
}
#pragma clang diagnostic pop

#pragma once
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// A server TLS connection over an already connected socket. The caller owns
// the socket and the in-memory identity. No certificates enter the keychain.
void *dkl_proxy_tls_open(int fd, const void *identity);
ssize_t dkl_proxy_tls_read(void *tls, void *data, size_t count);
ssize_t dkl_proxy_tls_write(void *tls, const void *data, size_t count);
void dkl_proxy_tls_close(void *tls);

#ifdef __cplusplus
}
#endif

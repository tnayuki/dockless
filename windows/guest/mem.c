// memset and memcpy for the name provider (nsp.c), which is built without a C runtime: what the compiler
// emits for structure copies and ZeroMemory, and nothing else. (A provider that brings the C runtime with it
// loads ucrtbase into every process that resolves a name.)
#include <stddef.h>

void *memset(void *d, int c, size_t n) {
  volatile unsigned char *p = d;  // (volatile: not turned back into a call to memset)
  while (n--) *p++ = (unsigned char)c;
  return d;
}

void *memcpy(void *d, const void *s, size_t n) {
  volatile unsigned char *p = d;
  const unsigned char *q = s;
  while (n--) *p++ = *q++;
  return d;
}

// generated code, rewritten in place: the second call must run the new instructions. Also through a second,
// writable mapping of the same memory (a W^X JIT's alias), flushed at that alias; in memory another process
// shares, rewritten there; and a load-exclusive into xzr still arms the store-exclusive after it.
// Several pieces in one page, one cache line at a time rewritten: the others stay as they are.
// "churn": threads rewriting their own code over and over (the translator's arena filled and flushed again).
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
// the cache maintenance a JIT does (CTR_EL0: IDC set, DIC clear). Not __builtin___clear_cache: zig 0.17's
// leaves out the dsb between ic ivau and isb, and the old instructions then run now and then on hardware.
static void flush(void *p, size_t n) {
  __asm__ volatile("dsb ish" ::: "memory");
  for (uintptr_t q = (uintptr_t)p & ~63ul; q < (uintptr_t)p + n; q += 64) __asm__ volatile("ic ivau, %0" ::"r"(q) : "memory");
  __asm__ volatile("dsb ish\nisb" ::: "memory");
}
static void *churn(void *arg) {
  uint32_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  long bad = 0;
  for (int k = 0; k < 20000; k++) {
    for (int j = 0; j < 32; j++) code[j] = 0x91000400;  // add x0, x0, #1
    code[0] = 0xD2800000 | ((uint32_t)(k & 0xFFFF) << 5);  // mov x0, #k
    code[32] = 0xD65F03C0;
    flush(code, 33 * 4);
    if (((long (*)(void))code)() != (k & 0xFFFF) + 31) bad++;
  }
  return (void *)bad;
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "churn")) {
    pthread_t t[4];
    long bad = 0;
    for (int k = 0; k < 4; k++) pthread_create(&t[k], NULL, churn, NULL);
    for (int k = 0; k < 4; k++) { void *r; pthread_join(t[k], &r); bad += (long)r; }
    printf(bad ? "churn FAIL %ld\n" : "churn ok\n", bad);
    return bad != 0;
  }
  uint32_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (code == MAP_FAILED) { perror("mmap"); return 1; }
  int bad = 0;
  for (int k = 0; k < 1000; k++) {
    code[0] = 0xD2800000 | ((uint32_t)(k & 0xFFFF) << 5);  // mov x0, #k
    code[1] = 0xD65F03C0;  // ret
    flush(code, 8);
    long r = ((long (*)(void))code)();
    if (r != k) { printf("k=%d got %ld\n", k, r); bad++; if (bad > 5) break; }
  }
  // W^X: write while not executable, then executable again
  mprotect(code, 4096, PROT_READ | PROT_WRITE);
  code[0] = 0xD2800540;  // mov x0, #42
  mprotect(code, 4096, PROT_READ | PROT_EXEC);
  flush(code, 8);
  long r = ((long (*)(void))code)();
  if (r != 42) { printf("after mprotect got %ld\n", r); bad++; }
  // two mappings of one memfd: written and flushed through the writable one, run through the other
  int fd = memfd_create("jit", 0);
  uint32_t *w = MAP_FAILED, *x = MAP_FAILED;
  if (fd >= 0 && !ftruncate(fd, 16384)) {
    w = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    x = mmap(NULL, 16384, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
  }
  if (w == MAP_FAILED || x == MAP_FAILED) { printf("memfd mappings\n"); bad++; }
  else
    for (int k = 1; k <= 3; k++) {
      w[0] = 0xD2800000 | ((uint32_t)k << 5);
      w[1] = 0xD65F03C0;
      flush(w, 8);
      long a = ((long (*)(void))x)();
      if (a != k) { printf("alias k=%d got %ld\n", k, a); bad++; }
    }
  // pieces of one page: f(x) at word 32 goes on past a branch into the next two lines, g at word 128. The last word
  // of f's fall-through alone is rewritten and its line flushed, through either mapping
  if (w != MAP_FAILED && x != MAP_FAILED) {
    uint32_t *views[] = {w, x};
    uint32_t *priv = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (int v = 0; v < 3; v++) {
      uint32_t *to = v == 2 ? priv : views[0], *run = v == 2 ? priv : views[1];
      to[32] = 0xB4000000 | (70u << 5);  // cbz x0, word 102
      for (int j = 33; j < 98; j++) to[j] = 0xD503201F;  // nop
      to[99] = 0xD65F03C0;
      to[102] = 0xD2800000 | (7u << 5);  // mov x0, #7
      to[103] = 0xD65F03C0;
      to[128] = 0xD2800000 | (9u << 5);
      to[129] = 0xD65F03C0;
      to[98] = 0xD2800000;
      flush(to + 32, 98 * 4);
      long (*f)(long) = (long (*)(long))(run + 32), (*tail)(long) = (long (*)(long))(run + 60);
      for (int k = 1; k <= 50; k++) {
        to[98] = 0xD2800000 | ((uint32_t)k << 5);
        flush(v == 1 ? run + 98 : to + 98, 4);
        long a = f(1), z = f(0), t = tail(1), g = ((long (*)(void))(run + 128))();
        if (a != k || z != 7 || t != k || g != 9) { printf("pieces view %d k=%d: %ld %ld %ld %ld\n", v, k, a, z, t, g); bad++; break; }
      }
    }
  }
  // shared with a child that has run it: rewritten and flushed here, the child runs the new instructions
  uint32_t *sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  int go[2], done[2];
  if (sh == MAP_FAILED || pipe(go) || pipe(done)) { printf("shared mapping\n"); bad++; }
  else {
    sh[0] = 0xD2800020;  // mov x0, #1
    sh[1] = 0xD65F03C0;
    flush(sh, 8);
    pid_t pid = fork();
    if (!pid) {
      char ch;
      long a = ((long (*)(void))sh)();
      if (write(done[1], "x", 1) != 1 || read(go[0], &ch, 1) != 1) _exit(3);
      long b = ((long (*)(void))sh)();
      _exit(a == 1 && b == 2 ? 0 : 1);
    }
    char ch;
    if (read(done[0], &ch, 1) != 1) bad++;
    sh[0] = 0xD2800040;  // mov x0, #2
    flush(sh, 8);
    if (write(go[1], "x", 1) != 1) bad++;
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) { printf("shared: child status %#x\n", st); bad++; }
  }
  volatile uint64_t word = 37;
  unsigned status = 1;
  for (int tries = 0; status && tries < 100; tries++)
    __asm__ volatile("ldxr xzr, [%1]\nstxr %w0, %2, [%1]" : "=&r"(status) : "r"(&word), "r"(123ull) : "memory");
  if (status || word != 123) { printf("ldxr xzr: status %u word %llu\n", status, (unsigned long long)word); bad++; }
  printf(bad ? "jit FAIL\n" : "jit ok\n");
  return bad != 0;
}

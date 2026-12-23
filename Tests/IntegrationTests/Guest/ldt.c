// i386: load FS through a local descriptor, change it in a sibling, fork
// with the selector live, then give the child a table of its own.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
static uint64_t table[8192 + 1];
static int value = 42, other = 99;
static long ldt(int op, void *p, size_t n) { return syscall(SYS_modify_ldt, op, p, n); }
static int put(unsigned i, int *p) {
  unsigned d[] = {i, (unsigned)p, 0xfff, 0x41};
  return ldt(0x11, d, sizeof d);
}
static int get(void) {
  int v;
  asm volatile("movl %%fs:0, %0" : "=r"(v) :: "memory");
  return v;
}
static void load(unsigned i) {
  unsigned short sel = (i << 3) | 7;
  asm volatile("movw %0, %%fs" :: "r"(sel) : "memory");
}
static void *sibling(void *arg) { return (void *)(long)put(8191, arg); }
static int ready, changed;
static void *replace(void *arg) {
  while (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) {}
  int r = put(5, arg);
  __atomic_store_n(&changed, 1, __ATOMIC_RELEASE);
  return (void *)(long)r;
}
static void caught(int sig) { (void)sig; }
int main(void) {
  CHECK(ldt(0, table, 8) == 0);
  CHECK(ldt(2, table, 256) == 128);
  CHECK(ldt(1, NULL, 0) == -1 && errno == EINVAL);
  CHECK(ldt(1, NULL, 16) == -1 && errno == EFAULT);
  CHECK(put(8192, &value) == -1 && errno == EINVAL);
  unsigned d[] = {0, (unsigned)&value, 4, 7};
  CHECK(ldt(0x11, d, 16) == -1 && errno == EINVAL);
  d[3] |= 32;
  CHECK(ldt(1, d, 16) == -1 && errno == EINVAL);
  CHECK(!ldt(0x11, d, 16));
  unsigned clear[] = {0, 0, 0, 0x28};
  CHECK(!ldt(0x11, clear, 16) && ldt(0, table, 8) == 8 && !table[0]);
  CHECK(!put(0, &value));
  clear[3] = 0;
  CHECK(!ldt(1, clear, 16) && ldt(0, table, 8) == 8 && !table[0]);
  d[3] = 0x41;
  CHECK(!ldt(1, d, 16));
  CHECK(ldt(0, NULL, 8) == -1 && errno == EFAULT);
  CHECK(ldt(0, table, 8) == 8 && !(table[0] & (1ULL << 52)));
  load(0);
  CHECK(get() == value);
  pthread_t th;
  void *result;
  CHECK(!pthread_create(&th, NULL, sibling, &other));
  CHECK(!pthread_join(th, &result) && !result);
  // Keep ES live across the other thread's update and a trip to the kernel.
  CHECK(!put(5, &value) && !pthread_create(&th, NULL, replace, &other));
  unsigned short saved, sel = (5 << 3) | 7;
  int seen;
  asm volatile("mov %%es,%0; mov %1,%%es" : "=&r"(saved) : "r"(sel) : "memory");
  __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
  while (!__atomic_load_n(&changed, __ATOMIC_ACQUIRE)) {}
  asm volatile("int $0x80; movl %%es:0,%%eax; mov %1,%%es" : "=a"(seen) : "r"(saved), "0"(SYS_getpid) : "memory", "cc");
  CHECK(!pthread_join(th, &result) && !result && seen == other);
  CHECK(ldt(0, table, sizeof table) == 65536 && (table[8191] & (1ULL << 52)));
  load(8191);
  CHECK(get() == other);
  signal(SIGUSR1, caught);
  raise(SIGUSR1);
  CHECK(get() == other);
  int child = fork(), st;
  CHECK(child >= 0);
  if (!child) {
    CHECK(get() == other);
    load(0);
    CHECK(get() == value);
    CHECK(!put(8191, &value));
    load(8191);
    _exit(get() == value ? 0 : 2);
  }
  CHECK(wait(&st) == child && st == 0);
  load(8191);
  CHECK(get() == other);
  CHECK(!put(0, NULL));
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    load(0);
    _exit(get());
  }
  CHECK(wait(&st) == child && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
  puts("LDT ok");
  return 0;
}

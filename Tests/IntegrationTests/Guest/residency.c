// Guest pages are 4 KiB. Check eager and on-fault locking, populating a
// mapping, dropping a file page and the huge page sizes sysfs advertises.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
enum { page = 4096, size = 8 * page };
static int present(int fd, void *p) {
  uint64_t entry;
  return pread(fd, &entry, 8, (uintptr_t)p / page * 8) == 8 ? (int)(entry >> 63) : -1;
}

int main(void) {
  int pm = open("/proc/self/pagemap", O_RDONLY);
  CHECK(pm >= 0);
  for (int lazy = 0; lazy < 2; lazy++) {
    char *p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    CHECK(p != MAP_FAILED);
    p[page * 6] = 1;
    CHECK(!syscall(SYS_mlock2, p + page, page + 1, lazy));
    unsigned char vec[8];
    CHECK(!mincore(p, size, vec));
    for (int i = 0; i < 8; i++) CHECK((vec[i] & 1) == (i == 6 || (!lazy && (i == 1 || i == 2))));
    CHECK(!munlock(p + page, page + 1) && !munmap(p, size));
  }

  int fd = memfd_create("pages", 0);
  CHECK(fd >= 0 && !ftruncate(fd, size));
  CHECK(pwrite(fd, "a", 1, page) == 1);
  for (int shared = 0; shared < 2; shared++) {
    char *p = mmap(NULL, size, PROT_READ | PROT_WRITE, (shared ? MAP_SHARED : MAP_PRIVATE) | MAP_POPULATE, fd, 0);
    CHECK(p != MAP_FAILED && present(pm, p + page) == 1 && present(pm, p + 7 * page) == 1);
    CHECK(p[page] == 'a');
    p[page] = 'b';
    CHECK(!madvise(p + page, page, MADV_DONTNEED));
    CHECK(present(pm, p) == 1 && present(pm, p + page) == 0 && present(pm, p + 2 * page) == 1);
    CHECK(p[page] == (shared ? 'b' : 'a'));
    CHECK(!munmap(p, size));
  }
  char *q = mmap(NULL, size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE | MAP_NONBLOCK, -1, 0);
  CHECK(q != MAP_FAILED && present(pm, q + 4 * page) == 0);
  CHECK(!munmap(q, size));
  for (int lazy = 0; lazy < 2; lazy++) {
    CHECK(!mlockall(MCL_FUTURE | (lazy ? 4 : 0)));
    q = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(q != MAP_FAILED && present(pm, q + 4 * page) == !lazy);
    CHECK(!munlockall() && !munmap(q, size));
  }

  DIR *dir = opendir("/sys/kernel/mm/hugepages/");
  CHECK(dir);
  struct dirent *de;
  while ((de = readdir(dir))) CHECK(!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."));
  closedir(dir);
  CHECK(access("/sys/kernel/mm/hugepages/hugepages-2048kB", F_OK) < 0 && errno == ENOENT);
  CHECK(memfd_create("huge", 4 | (21u << 26)) < 0 && errno == ENODEV);
  CHECK(memfd_create("bad", 21u << 26) < 0 && errno == EINVAL);

  int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW;
  int place = open(".", flags | O_NONBLOCK | O_CLOEXEC);
  CHECK(place >= 0 && fcntl(dup(place), F_GETFL) == flags);
  puts("page residency ok");
  return 0;
}

// A maps fd queries the live address space even after another open has
// refreshed its text. A pidfd keeps the exit status past the final wait.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%d: %s (errno %d)\n", __LINE__, #x, errno); return 1; } } while (0)
struct query {
  uint64_t size, flags, addr, start, end, prot, page, off, ino;
  uint32_t maj, min, namesz, idsz;
  uint64_t name, id;
};
struct info {
  uint64_t mask, cgroup;
  uint32_t pid, tgid, ppid, ruid, rgid, euid, egid, suid, sgid, fsuid, fsgid;
  int32_t status;
  uint32_t core, sig;
  uint64_t supported;
};
#define MAP_QUERY _IOWR('f', 17, struct query)
#define PID_INFO _IOWR(0xff, 11, struct info)

static int maps(void) {
  int fd = open("/proc/self/maps", O_RDONLY);
  CHECK(fd >= 0);
  char path[] = "/tmp/query.XXXXXX", name[4096];
  int file = mkstemp(path);
  struct stat st;
  CHECK(file >= 0 && !ftruncate(file, 65536) && !fstat(file, &st));
  struct query q = {.size = sizeof q};
  CHECK(ioctl(file, MAP_QUERY, &q) < 0 && errno == ENOTTY);
  CHECK(ioctl(fd, MAP_QUERY, &q) < 0 && errno == ENOENT);
  q.flags = 16;
  CHECK(!ioctl(fd, MAP_QUERY, &q) && q.start && q.start < q.end && q.page == 4096);
  q.flags = 64;
  CHECK(ioctl(fd, MAP_QUERY, &q) < 0 && errno == EINVAL);
  q.size = 16;
  q.flags = 0;
  CHECK(ioctl(fd, MAP_QUERY, &q) < 0 && errno == EINVAL);
  q.size = sizeof q;
  struct { struct query q; uint64_t extra; } ext = {{.size = sizeof ext, .flags = 16}, 1};
  CHECK(ioctl(fd, MAP_QUERY, &ext) == -1 && errno == E2BIG);
  ext.extra = 0;
  CHECK(!ioctl(fd, MAP_QUERY, &ext) && ext.q.start);
  q.addr = (uintptr_t)&maps;
  q.name = (uintptr_t)name;
  q.namesz = sizeof name;
  CHECK(!ioctl(fd, MAP_QUERY, &q) && q.prot & 4 && q.namesz > 1 && q.namesz == strlen(name) + 1);
  char exe[4096];
  ssize_t n = readlink("/proc/self/exe", exe, sizeof exe);
  CHECK(n > 0 && q.namesz == n + 1 && !memcmp(name, exe, n));
  // Give the file one PT_NOTE with a known build ID, independent of linker defaults.
  struct image {
    ElfW(Ehdr) header;
    ElfW(Phdr) ph;
    uint32_t note[3];
    char owner[4];
    unsigned char id[20];
  } image = {.note = {4, 20, NT_GNU_BUILD_ID}, .owner = "GNU", .id = {1, 2, [19] = 42}};
  int self = open("/proc/self/exe", O_RDONLY);
  CHECK(self >= 0 && read(self, &image.header, sizeof image.header) == sizeof image.header);
  close(self);
  image.header.e_phoff = offsetof(struct image, ph);
  image.header.e_phnum = 1;
  image.ph.p_type = PT_NOTE;
  image.ph.p_offset = offsetof(struct image, note);
  image.ph.p_filesz = sizeof image.note + sizeof image.owner + sizeof image.id;
  CHECK(pwrite(file, &image, sizeof image, 0) == sizeof image);
  CHECK(!close(open("/proc/self/maps", O_RDONLY)));
  for (int shared = 0; shared < 2; shared++) {
    void *p = mmap(NULL, 8192, PROT_READ, shared ? MAP_SHARED : MAP_PRIVATE, file, 16384);
    CHECK(p != MAP_FAILED);
    q.addr = (uintptr_t)p + 1;
    q.flags = 32 | 1;
    q.namesz = 2;
    CHECK(ioctl(fd, MAP_QUERY, &q) < 0 && errno == ENAMETOOLONG);
    q.namesz = sizeof name;
    CHECK(!ioctl(fd, MAP_QUERY, &q));
    CHECK(q.start == (uintptr_t)p && q.end == q.start + 8192 && q.off == 16384 && q.ino == st.st_ino);
    CHECK(q.maj == major(st.st_dev) && q.min == minor(st.st_dev));
    CHECK(q.prot == (shared ? 9 : 1) && !strcmp(name, path));
    unsigned char id[32];
    q.id = (uintptr_t)id;
    q.idsz = 1;
    CHECK(ioctl(fd, MAP_QUERY, &q) < 0 && errno == ENAMETOOLONG);
    q.idsz = sizeof id;
    CHECK(!ioctl(fd, MAP_QUERY, &q) && q.idsz == sizeof image.id && !memcmp(id, image.id, q.idsz));
    q.id = q.idsz = 0;
    q.flags = 2;
    CHECK(ioctl(fd, MAP_QUERY, &q) < 0 && errno == ENOENT);
    CHECK(!mprotect(p, 8192, PROT_READ | PROT_WRITE));
    CHECK(!ioctl(fd, MAP_QUERY, &q) && q.prot & 2);
    CHECK(!munmap(p, 8192));
    CHECK(ioctl(fd, MAP_QUERY, &q) < 0 && errno == ENOENT);
  }
  unlink(path);
  close(file);
  close(fd);
  return 0;
}
static void *worker(void *arg) {
  int *fd = arg;
  *fd = syscall(SYS_pidfd_open, syscall(SYS_gettid), 0200);
  return NULL;
}
static void *exit_thread(void *arg) {
  int fd = syscall(SYS_pidfd_open, syscall(SYS_gettid), 0200);
  if (write(*(int *)arg, &fd, sizeof fd) != sizeof fd) _exit(2);
  syscall(SYS_exit, 29);
  _exit(3);
}
static int pidinfo(void) {
  struct info v = {.mask = 8 | 32};
  int p[2];
  CHECK(!pipe(p));
  CHECK(ioctl(p[0], PID_INFO, &v) == -1 && errno == ENOTTY);
  int child = fork(), status;
  CHECK(child >= 0);
  if (!child) {
    close(p[1]);
    char c;
    _exit(read(p[0], &c, 1) == 0 ? 37 : 1);
  }
  int fd = syscall(SYS_pidfd_open, child, 0);
  CHECK(fd >= 0 && !ioctl(fd, PID_INFO, &v));
  CHECK((v.mask & 43) == 35 && (v.supported & 8));
  CHECK(v.pid == child && v.tgid == child && v.ppid == getpid());
  CHECK(v.euid == geteuid() && v.egid == getegid());
  close(p[1]);
  struct pollfd event = {fd, POLLIN, 0};
  CHECK(poll(&event, 1, 3000) == 1);
  v.mask = 8;
  CHECK(!ioctl(fd, PID_INFO, &v) && !(v.mask & 8) && v.pid == child);
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 37);
  v.mask = 8;
  v.supported = 123;
  CHECK(!ioctl(fd, _IOWR(0xff, 11, char[64]), &v) && v.status == status && (v.mask & 8) && v.supported == 123);
  v.mask = 0;
  CHECK(ioctl(fd, PID_INFO, &v) < 0 && errno == ESRCH);
  pthread_t thread;
  int threadfd = -1;
  CHECK(!pthread_create(&thread, NULL, worker, &threadfd) && !pthread_join(thread, NULL));
  event.fd = threadfd;
  CHECK(threadfd >= 0 && poll(&event, 1, 3000) == 1);
  CHECK(ioctl(threadfd, PID_INFO, &v) < 0 && errno == ESRCH);
  v.mask = 8;
  CHECK(!ioctl(threadfd, PID_INFO, &v) && (v.mask & 8) && !v.status);
  close(threadfd);
  close(p[0]);
  // This thread exits directly with a nonzero code. Wait on its pidfd, not pthread_join.
  CHECK(!pipe(p));
  CHECK(!pthread_create(&thread, NULL, exit_thread, &p[1]));
  CHECK(read(p[0], &event.fd, sizeof event.fd) == sizeof event.fd);
  CHECK(event.fd >= 0 && poll(&event, 1, 3000) == 1);
  v.mask = 8;
  CHECK(!ioctl(event.fd, PID_INFO, &v) && (v.mask & 8) && v.status == (29 << 8));
  return 0;
}
int main(void) {
  CHECK(!maps() && !pidinfo());
  puts("proc ioctls ok");
  return 0;
}

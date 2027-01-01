// Exercise metadata-only overlay copy-up, remount persistence and in-place data promotion.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/xattr.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #x, strerror(errno)); exit(1); } } while (0)
#define PAYLOAD (64 * 1024)
#define MARKER "trusted.overlay.metacopy"
static unsigned char expected[PAYLOAD];

static void fill(const char *path, size_t size) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
  CHECK(fd >= 0);
  size_t offset = 0;
  while (offset < size) {
    size_t n = size - offset > sizeof expected ? sizeof expected : size - offset;
    ssize_t k = write(fd, expected, n);
    CHECK(k > 0);
    offset += (size_t)k;
  }
  CHECK(!close(fd));
}
static void data_is(const char *path, const unsigned char *data) {
  unsigned char got[PAYLOAD];
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  CHECK(fd >= 0);
  size_t offset = 0;
  while (offset < sizeof got) {
    ssize_t n = read(fd, got + offset, sizeof got - offset);
    CHECK(n > 0);
    offset += (size_t)n;
  }
  unsigned char extra;
  CHECK(!read(fd, &extra, 1) && !close(fd));
  CHECK(!memcmp(got, data, sizeof got));
}
static void attr_is(const char *path, const char *value) {
  char got[64];
  CHECK(getxattr(path, "user.overlay-test", got, sizeof got) == (ssize_t)strlen(value));
  CHECK(!memcmp(got, value, strlen(value)));
}
static void marker_is(const char *path, int present) {
  ssize_t n = getxattr(path, MARKER, NULL, 0);
  if (present) CHECK(n >= 0);
  else CHECK(n == -1 && errno == ENODATA);
}
static struct stat sparse_file(const char *path) {
  struct stat st;
  CHECK(!stat(path, &st) && S_ISREG(st.st_mode));
  CHECK(st.st_size == PAYLOAD && st.st_blocks == 0);
  CHECK((st.st_mode & 0777) == 0600);
  marker_is(path, 1);
  return st;
}
static void options(char *out, size_t cap, const char *base, int tmpfs) {
  const char *prefix = tmpfs ? "stage/" : "";
  int n = snprintf(out, cap, "lowerdir=%s/lower,upperdir=%s/%supper,workdir=%s/%swork,metacopy=on,redirect_dir=on",
                   base, base, prefix, base, prefix);
  CHECK(n >= 0 && (size_t)n < cap);
}

static void run(const char *base, int tmpfs) {
  CHECK(!chdir(base));
  CHECK(!mkdir("lower", 0755) && !mkdir("merged", 0755));
  const char *upper = tmpfs ? "stage/upper" : "upper";
  const char *work = tmpfs ? "stage/work" : "work";
  const char *stub = tmpfs ? "stage/upper/payload" : "upper/payload";
  struct statfs before = {0}, after;
  if (tmpfs) {
    CHECK(!mkdir("stage", 0755));
    // The lower stays outside tmpfs. There is room for the metadata stub but no room for
    // all its data until the filler is removed.
    CHECK(!mount("tmpfs", "stage", "tmpfs", 0, "mode=755,size=96k"));
    fill("stage/filler", 48 * 1024);
  }
  CHECK(!mkdir(upper, 0755) && !mkdir(work, 0755));
  fill("lower/payload", sizeof expected);
  CHECK(!setxattr("lower/payload", "user.overlay-test", "before", 6, 0));
  char opts[4096];
  options(opts, sizeof opts, base, tmpfs);
  CHECK(!mount("overlay", "merged", "overlay", 0, opts));
  if (tmpfs) CHECK(!statfs("stage", &before));

  // A metadata-only chmod and setxattr keep the contents in lower. The physical upper inode
  // has the logical size and metadata, but its sparse data fork consumes no data blocks.
  CHECK(!chmod("merged/payload", 0600));
  CHECK(!setxattr("merged/payload", "user.overlay-test", "after", 5, 0));
  struct stat stub_stat = sparse_file(stub);
  struct stat lower, merged;
  CHECK(!stat("lower/payload", &lower) && (lower.st_mode & 0777) == 0644);
  CHECK(!stat("merged/payload", &merged) && merged.st_size == PAYLOAD && (merged.st_mode & 0777) == 0600);
  attr_is("lower/payload", "before");
  attr_is(stub, "after");
  attr_is("merged/payload", "after");
  marker_is("merged/payload", 0);
  data_is("merged/payload", expected);
  data_is("lower/payload", expected);
  if (tmpfs) {
    CHECK(!statfs("stage", &after));
    CHECK(before.f_bfree == after.f_bfree);
  }

  // Remounting with metacopy disabled must not expose the sparse stub as zero bytes.
  CHECK(!umount("merged"));
  char *mode = strstr(opts, "metacopy=on");
  CHECK(mode);
  strcpy(mode, "metacopy=off");
  CHECK(!mount("overlay", "merged", "overlay", 0, opts));
  CHECK(open("merged/payload", O_RDONLY) == -1 && errno == EIO);
  CHECK(!umount("merged"));
  options(opts, sizeof opts, base, tmpfs);
  // No volatile bookkeeping should be required to read a metacopy file after remount.
  CHECK(!mount("overlay", "merged", "overlay", 0, opts));
  data_is("merged/payload", expected);
  attr_is("merged/payload", "after");
  CHECK(sparse_file(stub).st_ino == stub_stat.st_ino);

  if (tmpfs) {
    int fd = open("merged/payload", O_RDWR | O_CLOEXEC);
    CHECK(fd == -1 && errno == ENOSPC);
    CHECK(sparse_file(stub).st_ino == stub_stat.st_ino);
    data_is("merged/payload", expected);
    CHECK(!unlink("stage/filler"));
  }
  // Data promotion preserves this upper inode, its mode and xattrs. Only the data and the
  // private metacopy marker change. The lower file is not altered by the write.
  static const unsigned char changed[] = "data-promoted";
  int fd = open("merged/payload", O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0);
  CHECK(pwrite(fd, changed, sizeof changed - 1, 123) == (ssize_t)sizeof changed - 1);
  CHECK(!close(fd));
  struct stat promoted;
  CHECK(!stat(stub, &promoted) && promoted.st_ino == stub_stat.st_ino && promoted.st_size == PAYLOAD);
  CHECK(promoted.st_blocks > 0 && (promoted.st_mode & 0777) == 0600);
  marker_is(stub, 0);
  attr_is(stub, "after");
  data_is("lower/payload", expected);
  unsigned char updated[PAYLOAD];
  memcpy(updated, expected, sizeof updated);
  memcpy(updated + 123, changed, sizeof changed - 1);
  data_is(stub, updated);
  data_is("merged/payload", updated);
  CHECK(!umount("merged"));
  CHECK(!mount("overlay", "merged", "overlay", 0, opts));
  data_is("merged/payload", updated);
  CHECK(!umount("merged"));
  if (tmpfs) CHECK(!umount("stage"));
  CHECK(!chdir("/"));
  printf("Metacopy metadata, remount and promotion passed at %s\n", base);
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "denied")) {
    CHECK(mount("overlay", "/tmp", "overlay", MS_RDONLY, "lowerdir=/,metacopy=on,redirect_dir=on") == -1 && errno == EPERM);
    puts("Unprivileged metacopy mount denied");
    return 0;
  }
  for (size_t i = 0; i < sizeof expected; i++) expected[i] = (unsigned char)(i % 251 + 1);
  char store[] = "/tmp/metacopy-store-XXXXXX", memory[] = "/tmp/metacopy-tmpfs-XXXXXX";
  CHECK(mkdtemp(store) != NULL && mkdtemp(memory) != NULL);
  run(store, 0);
  run(memory, 1);
  return 0;
}

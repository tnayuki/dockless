// Guest mount restrictions must follow file descriptors, including queued SCM_RIGHTS.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/un.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "line %d, %s: %s\n", __LINE__, #test, strerror(errno)); exit(1); } } while (0)
#define ERROR(call, code) do { errno = 0; CHECK((call) == -1 && errno == (code)); } while (0)

static void send_rights(int sock, const int *fds, size_t count) {
  char byte = 'd';
  struct iovec data = {&byte, 1};
  union { struct cmsghdr align; char bytes[CMSG_SPACE(3 * sizeof(int))]; } control = {0};
  struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1,
      .msg_control = control.bytes, .msg_controllen = CMSG_SPACE(count * sizeof(int))};
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  CHECK(count <= 3 && header);
  header->cmsg_level = SOL_SOCKET;
  header->cmsg_type = SCM_RIGHTS;
  header->cmsg_len = CMSG_LEN(count * sizeof(int));
  memcpy(CMSG_DATA(header), fds, count * sizeof(int));
  CHECK(sendmsg(sock, &message, 0) == 1);
}

static void receive_rights(int sock, int *fds, size_t count) {
  char byte = 0;
  struct iovec data = {&byte, 1};
  union { struct cmsghdr align; char bytes[CMSG_SPACE(3 * sizeof(int))]; } control = {0};
  struct msghdr message = {.msg_iov = &data, .msg_iovlen = 1,
      .msg_control = control.bytes, .msg_controllen = sizeof control.bytes};
  CHECK(recvmsg(sock, &message, 0) == 1 && byte == 'd' && !(message.msg_flags & MSG_CTRUNC));
  struct cmsghdr *header = CMSG_FIRSTHDR(&message);
  CHECK(header && header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_RIGHTS);
  CHECK(header->cmsg_len == CMSG_LEN(count * sizeof(int)) && message.msg_controllen <= CMSG_SPACE(count * sizeof(int)));
  memcpy(fds, CMSG_DATA(header), count * sizeof(int));
}

static void unix_mount_path(void) {
  int client = socket(AF_UNIX, SOCK_STREAM, 0);
  CHECK(client >= 0);
  struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "mounted/denied.sock"};
  ERROR(bind(client, (struct sockaddr *)&address, sizeof address), EROFS);
  CHECK(!close(client));
}

static void mounted_file(void) {
  struct statvfs fs;
  int fd = open("mounted/file", O_CREAT | O_WRONLY, 0600);
  CHECK(fd >= 0 && write(fd, "data", 4) == 4 && !close(fd));
  CHECK(!mount(NULL, "mounted", NULL, MS_REMOUNT | MS_RDONLY | MS_NOEXEC | MS_NOSUID, NULL));
  CHECK(!statvfs("mounted/file", &fs) && (fs.f_flag & (ST_RDONLY | ST_NOEXEC)) == (ST_RDONLY | ST_NOEXEC));
}

static void transferred(int kind) {
  int pair[2];
  CHECK(!mount("tmpfs", "mounted", "tmpfs", MS_NOSUID | MS_NOEXEC, NULL));
  mounted_file();
  unix_mount_path();
  CHECK(!socketpair(AF_UNIX, kind, 0, pair));
  int sent[3] = {open("mounted/file", O_RDONLY), open("plain", O_RDWR), open("mounted/file", O_RDONLY)};
  CHECK(sent[0] >= 0 && sent[1] >= 0 && sent[2] >= 0);
  send_rights(pair[0], sent, 3);
  for (int i = 0; i < 3; i++) CHECK(!close(sent[i]));
  // The queued descriptors hold the mount even after the sender has closed its own copies.
  ERROR(umount("mounted"), EBUSY);
  CHECK(!umount2("mounted", MNT_DETACH));
  int got[3];
  receive_rights(pair[1], got, 3);
  for (int i = 0; i < 3; i += 2) {
    char content[4];
    CHECK(read(got[i], content, sizeof content) == 4 && !memcmp(content, "data", 4));
    ERROR(fchmod(got[i], 0700), EROFS);
    errno = 0;
    CHECK(mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, got[i], 0) == MAP_FAILED && errno == EPERM);
    CHECK(!close(got[i]));
  }
  // An unmounted descriptor in the same control record has none of the mount's restrictions.
  CHECK(!fchmod(got[1], 0600) && !close(got[1]));
  CHECK(!close(pair[0]) && !close(pair[1]));
}

static void dropped(void) {
  int pair[2], fd;
  CHECK(!mount("tmpfs", "mounted", "tmpfs", MS_NOSUID | MS_NOEXEC, NULL));
  mounted_file();
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  CHECK((fd = open("mounted/file", O_RDONLY)) >= 0);
  send_rights(pair[0], &fd, 1);
  CHECK(!close(fd));
  ERROR(umount("mounted"), EBUSY);
  char byte;
  CHECK(read(pair[1], &byte, 1) == 1 && byte == 'd');  // discards the queued rights
  CHECK(!umount("mounted"));
  CHECK(!close(pair[0]) && !close(pair[1]));
}

static void transfer_unnamed(const char *dir) {
  int pair[2], sent, received;
  CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  sent = open(dir, O_TMPFILE | O_RDWR, 0600);
  CHECK(sent >= 0 && write(sent, "ok", 2) == 2);
  send_rights(pair[0], &sent, 1);
  CHECK(!close(sent));
  receive_rights(pair[1], &received, 1);
  struct stat st;
  CHECK(!fstat(received, &st) && st.st_nlink == 0);
  char path[256];
  snprintf(path, sizeof path, "%s/received", dir);
  CHECK(!linkat(received, "", AT_FDCWD, path, AT_EMPTY_PATH));
  CHECK(!stat(path, &st) && st.st_size == 2);
  CHECK(!unlink(path) && !close(received) && !close(pair[0]) && !close(pair[1]));
}

int main(int argc, char **argv) {
  if (argc == 2) transfer_unnamed(argv[1]);
  char work[] = "/tmp/mount-rights-XXXXXX";
  CHECK(mkdtemp(work) && !chdir(work));
  CHECK(!unshare(CLONE_NEWNS));
  CHECK(!mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
  CHECK(!mkdir("mounted", 0755));
  int fd = open("plain", O_CREAT | O_RDWR, 0600);
  CHECK(fd >= 0 && !close(fd));
  transferred(SOCK_STREAM);
  transferred(SOCK_DGRAM);
  dropped();
  CHECK(!unlink("plain") && !rmdir("mounted") && !chdir("/") && !rmdir(work));
  puts("mount descriptor rights, queued references and read-only socket bind passed");
  return 0;
}

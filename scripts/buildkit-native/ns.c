#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static void check(int ok, const char *what) {
  if (!ok) { fprintf(stderr, "%s: %s\n", what, strerror(errno)); exit(1); }
}
static int nsfd(pid_t pid, const char *name, int type) {
  char path[128];
  snprintf(path, sizeof path, "/proc/%d/ns/%s", pid, name);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  check(fd >= 0, "open namespace");
  check(ioctl(fd, NS_GET_NSTYPE) == type, "NS_GET_NSTYPE");
  struct statfs fs;
  check(!fstatfs(fd, &fs) && fs.f_type == 0x6e736673, "namespace filesystem");
  return fd;
}
static int different(int a, int b) {
  struct stat s, t;
  check(!fstat(a, &s) && !fstat(b, &t), "stat namespaces");
  return s.st_dev != t.st_dev || s.st_ino != t.st_ino;
}
static void hostname_is(const char *want) {
  struct utsname name;
  check(!uname(&name) && !strcmp(name.nodename, want), "namespace hostname");
}
static void domain_is(const char *want) {
  struct utsname name;
  check(!uname(&name) && !strcmp(name.domainname, want), "namespace domainname");
}
int main(void) {
  struct utsname original;
  check(!uname(&original), "uname");
  int old_uts = nsfd(getpid(), "uts", CLONE_NEWUTS);
  int old_mnt = nsfd(getpid(), "mnt", CLONE_NEWNS);
  int old_ipc = nsfd(getpid(), "ipc", CLONE_NEWIPC);
  char dir[] = "/tmp/dockless-ns-XXXXXX";
  check(mkdtemp(dir) != NULL, "mount target");
  char marker[128];
  snprintf(marker, sizeof marker, "%s/private", dir);
  int queue = msgget(IPC_PRIVATE, 0600 | IPC_CREAT);
  check(queue >= 0, "original queue");
  int ready[2], release[2];
  check(!pipe(ready) && !pipe(release), "pipes");
  pid_t child = fork();
  check(child >= 0, "fork");
  if (!child) {
    close(ready[0]); close(release[1]);
    check(!unshare(CLONE_NEWUTS | CLONE_NEWNS | CLONE_NEWIPC), "unshare namespaces");
    check(!sethostname("child-ns", 8) && !setdomainname("private", 7), "change UTS identity");
    hostname_is("child-ns"); domain_is("private");
    struct msqid_ds info;
    check(msgctl(queue, IPC_STAT, &info) == -1 && errno == EINVAL, "foreign IPC id invisible");
    check(!mount("tmpfs", dir, "tmpfs", 0, "size=64k"), "private tmpfs mount");
    int fd = open(marker, O_CREAT | O_WRONLY, 0600);
    check(fd >= 0, "private marker"); close(fd);
    pid_t grandchild = fork();
    check(grandchild >= 0, "fork in namespaces");
    if (!grandchild) { hostname_is("child-ns"); check(!access(marker, F_OK), "inherited mount"); _exit(0); }
    int status;
    check(waitpid(grandchild, &status, 0) == grandchild && !status, "inherited namespace result");
    check(write(ready[1], "x", 1) == 1, "publish namespaces");
    char byte;
    check(read(release[0], &byte, 1) == 1, "hold namespaces");
    _exit(0);
  }
  close(ready[1]); close(release[0]);
  char byte;
  check(read(ready[0], &byte, 1) == 1, "child ready");
  hostname_is(original.nodename); domain_is(original.domainname);
  check(access(marker, F_OK) == -1 && errno == ENOENT, "mount isolated");
  int uts = nsfd(child, "uts", CLONE_NEWUTS), mnt = nsfd(child, "mnt", CLONE_NEWNS), ipc = nsfd(child, "ipc", CLONE_NEWIPC);
  check(different(old_uts, uts) && different(old_mnt, mnt) && different(old_ipc, ipc), "different namespace inodes");
  check(write(release[1], "x", 1) == 1, "release child");
  int status;
  check(waitpid(child, &status, 0) == child && !status, "child result");
  check(!setns(uts, CLONE_NEWUTS), "join retained UTS");
  hostname_is("child-ns"); domain_is("private");
  check(!setns(mnt, CLONE_NEWNS), "join retained mount namespace");
  check(!access(marker, F_OK), "joined mount");
  check(!setns(ipc, CLONE_NEWIPC), "join retained IPC");
  struct msqid_ds info;
  check(msgctl(queue, IPC_STAT, &info) == -1 && errno == EINVAL, "joined IPC isolated");
  check(!setns(old_ipc, CLONE_NEWIPC), "return to original IPC");
  check(!msgctl(queue, IPC_RMID, NULL), "remove original queue");
  check(!setns(old_mnt, CLONE_NEWNS), "return to original mount namespace");
  check(access(marker, F_OK) == -1 && errno == ENOENT, "mount still isolated");
  check(!setns(old_uts, CLONE_NEWUTS), "return to original UTS");
  hostname_is(original.nodename); domain_is(original.domainname);
  close(ipc); close(mnt); close(uts);
  close(old_ipc); close(old_mnt); close(old_uts);
  check(!rmdir(dir), "remove original mount target");
  puts("namespace isolation and retained nsfs handles passed");
  return 0;
}

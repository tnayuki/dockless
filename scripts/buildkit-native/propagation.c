// Exercise Linux mount propagation, including peers in another mount namespace.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "line %d, %s: %s\n", __LINE__, #test, strerror(errno)); exit(1); } } while (0)
#define ERROR(call, code) do { errno = 0; CHECK((call) == -1 && errno == (code)); } while (0)

static char base[4096];
static void directory(const char *p) { CHECK(!mkdir(p, 0755)); }
static void file(const char *p) {
  int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0644);
  CHECK(fd >= 0 && write(fd, "x", 1) == 1 && !close(fd));
}
static void present(const char *p) { CHECK(!access(p, F_OK)); }
static void absent(const char *p) { ERROR(access(p, F_OK), ENOENT); }
static void temporary(const char *p) { CHECK(!mount("tmpfs", p, "tmpfs", 0, "mode=755,size=128k")); }
static void propagate(const char *p, unsigned long mode) { CHECK(!mount(NULL, p, NULL, mode, NULL)); }
static void bind(const char *from, const char *to, unsigned long flags) { CHECK(!mount(from, to, NULL, MS_BIND | flags, NULL)); }
static void set_propagation(const char *p, unsigned flags, unsigned long mode) {
  struct mount_attr attr = {.propagation = mode};
  CHECK(!syscall(SYS_mount_setattr, AT_FDCWD, p, flags, &attr, sizeof attr));
}
static unsigned mount_tag(const char *p, const char *tag) {
  char path[8192], name[4096], *line = NULL;
  if (!strcmp(p, "/")) strcpy(path, p);
  else CHECK(snprintf(path, sizeof path, "%s/%s", base, p) < (int)sizeof path);
  FILE *f = fopen("/proc/self/mountinfo", "r");
  CHECK(f != NULL);
  size_t cap = 0;
  unsigned value = 0;
  int found = 0;
  while (getline(&line, &cap, f) >= 0) {
    if (sscanf(line, "%*u %*u %*s %*s %4095s", name) != 1 || strcmp(path, name)) continue;
    char *end = strstr(line, " - ");
    CHECK(end != NULL);
    *end = 0;
    char *match = strstr(line, tag);
    value = match ? (unsigned)strtoul(match + strlen(tag), NULL, 10) : 0;
    if (!strcmp(tag, " unbindable")) value = match != NULL;
    found = 1;
  }
  free(line);
  CHECK(!fclose(f) && found);
  return value;
}
static void signal_byte(int fd) { CHECK(write(fd, "x", 1) == 1); }
static void wait_byte(int fd) { char c; CHECK(read(fd, &c, 1) == 1 && c == 'x'); }
static void namespace_events(void) {
  int ready[2], go[2];
  CHECK(!pipe(ready) && !pipe(go));
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!close(ready[0]) && !close(go[1]));
    CHECK(!unshare(CLONE_NEWNS));
    signal_byte(ready[1]);
    wait_byte(go[0]);
    present("a/from-parent/file");
    temporary("a/from-child"); file("a/from-child/file");
    signal_byte(ready[1]);
    wait_byte(go[0]);
    absent("a/from-parent/file");
    CHECK(!umount("a/from-child"));
    signal_byte(ready[1]);
    _exit(0);
  }
  CHECK(!close(ready[1]) && !close(go[0]));
  wait_byte(ready[0]);
  temporary("a/from-parent"); file("a/from-parent/file");
  signal_byte(go[1]);
  wait_byte(ready[0]);
  present("a/from-child/file");
  CHECK(!umount("a/from-parent"));
  signal_byte(go[1]);
  wait_byte(ready[0]); absent("a/from-child/file");
  int status;
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(!close(ready[0]) && !close(go[1]));
}
static void root_peer(void) {
  directory("at-root");
  set_propagation("/", 0, MS_SHARED);
  CHECK(mount_tag("/", " shared:") > 0);
  int ready[2], go[2];
  CHECK(!pipe(ready) && !pipe(go));
  pid_t child = fork();
  CHECK(child >= 0);
  if (!child) {
    CHECK(!close(ready[0]) && !close(go[1]));
    CHECK(!unshare(CLONE_NEWNS)); signal_byte(ready[1]); wait_byte(go[0]);
    present("at-root/file"); CHECK(!umount("at-root")); signal_byte(ready[1]);
    _exit(0);
  }
  CHECK(!close(ready[1]) && !close(go[0])); wait_byte(ready[0]);
  temporary("at-root"); file("at-root/file"); signal_byte(go[1]); wait_byte(ready[0]);
  absent("at-root/file");
  int status;
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  CHECK(!close(ready[0]) && !close(go[1]));
  propagate("/", MS_PRIVATE | MS_REC);
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "denied")) {
    struct mount_attr attr = {.propagation = MS_SHARED};
    ERROR(mount(NULL, "/", NULL, MS_SHARED, NULL), EPERM);
    ERROR(syscall(SYS_mount_setattr, AT_FDCWD, "/", 0, &attr, sizeof attr), EPERM);
    return 0;
  }
  char work[] = "/tmp/propagation-XXXXXX";
  CHECK(mkdtemp(work) != NULL && !chdir(work) && getcwd(base, sizeof base) != NULL);
  propagate("/", MS_PRIVATE | MS_REC);
  directory("a"); directory("b"); directory("slave"); directory("slave-peer"); directory("recursive"); directory("reject");
  temporary("a");
  const char *children[] = {"a/event", "a/local", "a/downstream", "a/moved", "a/branch", "a/from-parent", "a/from-child"};
  for (size_t i = 0; i < sizeof children / sizeof *children; i++) directory(children[i]);
  file("a/branch/underneath");
  propagate("a", MS_SHARED);
  bind("a", "b", 0); bind("a", "slave", 0);
  unsigned group = mount_tag("a", " shared:");
  CHECK(group && mount_tag("b", " shared:") == group && mount_tag("slave", " shared:") == group);
  propagate("slave", MS_SLAVE);
  CHECK(!mount_tag("slave", " shared:") && mount_tag("slave", " master:") == group);
  temporary("a/event"); file("a/event/file");
  present("b/event/file"); present("slave/event/file");
  CHECK(!umount("b/event")); absent("a/event/file"); absent("slave/event/file");
  temporary("slave/local"); file("slave/local/file");
  absent("a/local/file"); absent("b/local/file");
  set_propagation("slave", 0, MS_SHARED);
  unsigned slave_group = mount_tag("slave", " shared:");
  CHECK(slave_group && slave_group != group && mount_tag("slave", " master:") == group);
  bind("slave", "slave-peer", 0);
  CHECK(mount_tag("slave-peer", " shared:") == slave_group);
  temporary("slave/downstream"); file("slave/downstream/file");
  present("slave-peer/downstream/file"); absent("a/downstream/file");
  temporary("b/event"); file("b/event/file");
  present("a/event/file"); present("slave/event/file"); present("slave-peer/event/file");
  unsigned event = mount_tag("a/event", " shared:");
  CHECK(event && mount_tag("b/event", " shared:") == event && mount_tag("slave/event", " master:") == event);
  CHECK(mount_tag("slave/event", " shared:") == mount_tag("slave-peer/event", " shared:"));
  set_propagation("b", AT_RECURSIVE, MS_PRIVATE);
  CHECK(!mount_tag("b", " shared:") && !mount_tag("b/event", " shared:"));
  CHECK(!umount("a/event")); absent("a/event/file"); absent("slave/event/file"); present("b/event/file");
  CHECK(!umount("b/event"));
  // Detached mount attachment must use the destination's propagation graph.
  int context = syscall(SYS_fsopen, "tmpfs", FSOPEN_CLOEXEC);
  CHECK(context >= 0 && !syscall(SYS_fsconfig, context, FSCONFIG_CMD_CREATE, NULL, NULL, 0));
  int tree = syscall(SYS_fsmount, context, FSMOUNT_CLOEXEC, 0);
  CHECK(tree >= 0 && !close(context));
  CHECK(!syscall(SYS_move_mount, tree, "", AT_FDCWD, "a/moved", MOVE_MOUNT_F_EMPTY_PATH));
  CHECK(!close(tree)); file("a/moved/file"); present("slave/moved/file"); present("slave-peer/moved/file"); absent("b/moved/file");
  ERROR(mount("a/moved", "a/event", NULL, MS_MOVE, NULL), EINVAL);
  CHECK(!umount("a/moved")); absent("slave/moved/file");
  temporary("a/branch"); file("a/branch/covered");
  set_propagation("a/branch", 0, MS_UNBINDABLE);
  CHECK(mount_tag("a/branch", " unbindable"));
  ERROR(mount("a/branch", "reject", NULL, MS_BIND, NULL), EINVAL);
  bind("a", "recursive", MS_REC);
  present("recursive/branch/underneath"); absent("recursive/branch/covered");
  namespace_events();
  propagate("/", MS_PRIVATE | MS_REC);
  CHECK(!umount2("recursive", MNT_DETACH) && !umount2("slave-peer", MNT_DETACH) &&
        !umount2("slave", MNT_DETACH) && !umount2("b", MNT_DETACH) && !umount2("a", MNT_DETACH));
  root_peer();
  puts("Shared, slave, private and unbindable mount propagation passed");
  return 0;
}

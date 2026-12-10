// who owns a process's /proc entries, as Linux has them (ps shows the directory's owner as the process's
// user): its effective uid and gid once an exec made it dumpable again after it left root (setpriv, gosu);
// root's while it is not (a setuid alone), as task_dump_owner gives them
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void show(const char *what, const char *p) {
  struct stat st;
  if (stat(p, &st)) printf("%s missing\n", what);
  else printf("%s %u:%u\n", what, st.st_uid, st.st_gid);
}
static void child(int ex, const char *self) {
  int p[2];
  pipe(p);
  pid_t c = fork();
  if (!c) {
    setresgid(1000, 1000, 1000);
    setresuid(1000, 1000, 1000);
    if (ex) { dup2(p[1], 3); execl(self, self, "ready", (char *)NULL); }
    write(p[1], "r", 1);
    pause();
    _exit(0);
  }
  char b, path[64];
  read(p[0], &b, 1);
  snprintf(path, sizeof path, "/proc/%d", c);
  show(ex ? "exec'd dir" : "setuid dir", path);
  snprintf(path, sizeof path, "/proc/%d/status", c);
  show(ex ? "exec'd status" : "setuid status", path);
  kill(c, SIGKILL);
  waitpid(c, NULL, 0);
  close(p[0]); close(p[1]);
}

int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "ready")) { write(3, "r", 1); pause(); return 0; }
  setvbuf(stdout, NULL, _IONBF, 0);
  child(0, argv[0]);
  child(1, argv[0]);
  show("self dir", "/proc/self/");
  return 0;
}

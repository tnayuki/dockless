// issue #6's: a grandchild ended as an orphan, reparented to pid 1, which (this program, not reaping it) leaves a
// zombie, and docker run --init's docker-init reaps
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

int main(void) {
  int fds[2];
  if (pipe(fds)) return 1;
  if (!fork()) {
    pid_t g = fork();
    if (g) { dprintf(fds[1], "%d\n", g); _exit(0); }
    _exit(0);
  }
  close(fds[1]);
  char b[32] = "";
  if (read(fds[0], b, sizeof b - 1) <= 0) return 1;
  int g = atoi(b);
  wait(NULL);
  sleep(1);
  char comm[64] = "", path[64], stat[512] = "";
  FILE *f = fopen("/proc/1/comm", "r");
  if (f) { if (!fgets(comm, sizeof comm, f)) comm[0] = 0; fclose(f); }
  printf("PID 1: %s", comm);
  snprintf(path, sizeof path, "/proc/%d/stat", g);
  f = fopen(path, "r");
  if (!f) { printf("orphan: gone\n"); return 0; }
  if (!fgets(stat, sizeof stat, f)) stat[0] = 0;
  fclose(f);
  char st = 0;
  int ppid = 0;
  char *e = strrchr(stat, ')');
  if (e) sscanf(e + 2, "%c %d", &st, &ppid);
  printf("orphan: state=%c ppid=%d\n", st, ppid);
  return 0;
}

// a running program's file opened for writing: ETXTBSY (and O_RDONLY still opens), as Linux has it; once
// nothing runs it, it opens for writing again; a file open for writing is not exec'd (ETXTBSY)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *e(long r) { return r >= 0 ? "ok" : errno == ETXTBSY ? "ETXTBSY" : "?"; }

int main(int argc, char **argv) {
  if (argc > 1) { pause(); return 0; }
  int in = open(argv[0], O_RDONLY), out = open("/tmp/txtbusy-run", O_WRONLY | O_CREAT | O_TRUNC, 0755);
  char b[65536];
  ssize_t n;
  while ((n = read(in, b, sizeof b)) > 0) write(out, b, n);
  close(in);
  close(out);
  pid_t c = fork();
  if (!c) { execl("/tmp/txtbusy-run", "txtbusy-run", "run", (char *)NULL); _exit(127); }
  usleep(300000);
  int w = open("/tmp/txtbusy-run", O_WRONLY), r = open("/tmp/txtbusy-run", O_RDONLY);
  printf("busy %s %s", e(w), e(r));
  printf(" %s", e(creat("/tmp/txtbusy-run", 0755)));
  printf(" %s", e(open("/tmp/txtbusy-run", O_RDWR | O_TRUNC)));
  struct stat st;
  stat("/tmp/txtbusy-run", &st);
  printf(" kept %d", st.st_size > 0);
  kill(c, SIGKILL);
  waitpid(c, NULL, 0);
  printf(" after %s", e(open("/tmp/txtbusy-run", O_WRONLY)));
  fflush(stdout);
  if (!fork()) {  // (the descriptor just opened for writing, this child's too: exec refuses the file)
    execl("/tmp/txtbusy-run", "txtbusy-run", "run", (char *)NULL);
    printf(" exec %s\n", e(-1));
    fflush(stdout);
    _exit(0);
  }
  wait(NULL);
  return 0;
}

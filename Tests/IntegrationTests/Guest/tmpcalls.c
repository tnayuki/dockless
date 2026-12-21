// Calls on a tmpfs mount (/t), as Linux's tmpfs answers them: extended attributes kept, a working directory
// renamed followed.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

// a call's answer, its error's name taken at once
#define E(call) ((call) < 0 ? strerror(errno) : "ok")

int main(void) {
  // extended attributes: user., trusted. and security. ones kept, listed, replaced and removed
  int fd = open("/t/x", O_CREAT | O_RDWR, 0644);
  const char *s1 = E(setxattr("/t/x", "user.a", "hello", 5, XATTR_CREATE));
  const char *s2 = E(setxattr("/t/x", "user.a", "hi", 2, XATTR_CREATE));
  const char *s3 = E(setxattr("/t/x", "user.b", "v", 1, XATTR_REPLACE));
  const char *s4 = E(fsetxattr(fd, "trusted.t", "tt", 2, 0));
  char v[64] = {0}, l[256];
  long g1 = getxattr("/t/x", "user.a", v, sizeof v);
  long g2 = fgetxattr(fd, "user.a", NULL, 0);
  long g3 = getxattr("/t/x", "user.a", v, 2);
  int ge3 = errno;
  long g4 = getxattr("/t/x", "user.none", v, sizeof v);
  int ge4 = errno;
  long n = listxattr("/t/x", l, sizeof l);
  int names = 0;
  for (long at = 0; n > 0 && at < n; at += (long)strlen(l + at) + 1) names += !strcmp(l + at, "user.a") || !strcmp(l + at, "trusted.t");
  const char *r1 = E(removexattr("/t/x", "user.a"));
  const char *r2 = E(fremovexattr(fd, "user.a"));
  printf("xattr %s %s %s %s %ld %.5s %ld %ld %s %ld %s %ld %d %s %s\n", s1, s2, s3, s4, g1, v, g2, g3,
         strerror(ge3), g4, strerror(ge4), n, names, r1, r2);
  close(fd);
  // the working directory renamed: it follows the directory (relative names, getcwd)
  mkdir("/t/d", 0755);
  chdir("/t/d");
  rename("/t/d", "/t/e");
  int rf = open("f", O_CREAT | O_WRONLY, 0644);
  char cwd[256] = "";
  getcwd(cwd, sizeof cwd);
  printf("cwd %d %s %s\n", rf >= 0, cwd, E(access("/t/e/f", F_OK)));
  return 0;
}

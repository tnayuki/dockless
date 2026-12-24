// Seatbelt around the whole process: the host side that acts for the guest (files, sockets) is kept
// to the container's files, loopback listening, outgoing IP connections, the unix sockets it was
// given, and re-executing dockless.
#include "run.h"
#include <sys/un.h>
#include "sys/sys.h"

extern int vcpu_translate;  // (vm/vcpu.h)
extern char root[1024];  // (sys/path.c: the root as the engine has it, which names its shared memory)

static void sandbox_fail(const char *why);
static void sbpl_quote(char *out, size_t n, const char *s);
static void nofirmlink(const char *path, char *out, size_t n);

// Seatbelt around the whole process: the host side that acts for the guest (files, sockets) is kept
// to the container's files, loopback listening, outgoing IP connections, the unix sockets it was
// given, and re-executing dockless.
// A rule cut short would allow more than it names (a subpath of a prefix): any truncation stops dockless.
static void sandbox_fail(const char *why) { fprintf(stderr, "dockless: sandbox: %s\n", why); exit(125); }
static void sbpl_quote(char *out, size_t n, const char *s) {
  size_t k = 0;
  out[k++] = '"';
  for (; *s; s++) { if (k + 4 >= n) sandbox_fail("path too long for a rule"); if (*s == '"' || *s == '\\') out[k++] = '\\'; out[k++] = *s; }
  out[k++] = '"';
  out[k] = 0;
}

// the same path without firmlinks (/Users is /System/Volumes/Data/Users underneath): the sandbox
// may check either spelling, so rules carry both
static void nofirmlink(const char *path, char *out, size_t n) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  char p[PATH_MAX];
  if (fd >= 0 && fcntl(fd, F_GETPATH_NOFIRMLINK, p) == 0) strlcpy(out, p, n);
  else strlcpy(out, path, n);
  if (fd >= 0) close(fd);
}

static const char *reads[24];
static int nreads, resolver;
void sandbox_read(const char *path) {
  if (nreads == sizeof reads / sizeof *reads) sandbox_fail("too many paths to read");
  reads[nreads++] = path;
}
void sandbox_resolver(void) { resolver = 1; }

void enter_sandbox(const char *rootdir, const char *self) {
  if (getenv("DOCKLESS_NO_SANDBOX")) return;
  if (sandbox_check(getpid(), NULL, 0) == 1) return;  // a re-executed dockless keeps its parent's
  static char prof[262144];  // (a rule or two for each bind mount and volume: room for many of them)
  char qroot[2100], qself[2100], qpriv[2100], qnet[2100], alt[PATH_MAX], qroot2[2100], qself2[2100];
  sbpl_quote(qroot, sizeof qroot, rootdir);
  sbpl_quote(qself, sizeof qself, self);
  nofirmlink(rootdir, alt, sizeof alt); sbpl_quote(qroot2, sizeof qroot2, alt);
  nofirmlink(self, alt, sizeof alt); sbpl_quote(qself2, sizeof qself2, alt);
  // the sandbox matches resolved paths: /var/folders is /private/var/folders
  char rpriv[PATH_MAX], rnet[PATH_MAX];
  const char *priv = sys_private_dir();
  if (!priv || !realpath(priv, rpriv)) strlcpy(rpriv, "/nonexistent", sizeof rpriv);
  sbpl_quote(qpriv, sizeof qpriv, rpriv);
  char rabs[PATH_MAX + 4], qabs[2100];
  snprintf(rabs, sizeof rabs, "%s/a.", rpriv); sbpl_quote(qabs, sizeof qabs, rabs);
  const char *net = sys_net_dir();
  if (!net || !net[0] || !realpath(net, rnet)) strlcpy(rnet, "/nonexistent", sizeof rnet);
  sbpl_quote(qnet, sizeof qnet, rnet);
  int pn = snprintf(prof, sizeof prof,
           "(version 1)(deny default)"
           "(allow process-fork)(allow process-exec (literal %s) (literal %s))(allow signal (target same-sandbox) (target children))"
           "(allow file-map-executable (literal %s) (literal %s) (subpath \"/usr/lib\") (subpath \"/System\"))"
           "(allow sysctl-read)%s"
           "(allow mach-lookup (global-name \"com.apple.FSEvents\"))"
           "(allow file-read* (subpath \"/usr/lib\") (subpath \"/System/Library\") (subpath \"/System/Cryptexes\")"
           "  (subpath \"/private/var/db/dyld\") (literal \"/\") (literal %s) (literal %s))"
           "(allow file-read* file-write* (subpath %s) (subpath %s) (subpath %s) (subpath %s) (subpath \"/dev/fd\")"
           "  (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/tty\"))"
           "(allow file-ioctl (literal \"/dev/tty\") (subpath \"/dev/fd\"))"
           // the guest's own ptys (vm/tty.c): of the Mac's /dev/ttys*, those grantpt gave this process alone
           "(allow pseudo-tty)(allow file-read* file-write* file-ioctl (literal \"/dev/ptmx\"))"
           "(allow file-read* file-write* file-ioctl (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))"
           // IP only: an unfiltered network-outbound also connects to every unix socket on the Mac
           // (dockless serve's docker.sock, ssh-agent). --no-outbound: loopback, where the other containers
           // are (a rule names no other address: which of them, and not the Mac, is net_dest's, sys/net.c)
           "(allow network-outbound (remote ip \"%s:*\"))"
           "(allow network-bind (local ip \"localhost:*\"))(allow network-inbound (local ip \"localhost:*\"))"
           "(allow network* (local unix-socket (subpath %s)) (remote unix-socket (subpath %s)))"
           // abstract unix sockets: files a.<hash> in the private directory (sys/socket.c)
           "(allow network* (local unix-socket (prefix %s)) (remote unix-socket (prefix %s)))",
           qself, qself2, qself, qself2,
           // code made at run time only for the translator's arena: under Hypervisor.framework all of it,
           // FEX's included, is guest code in guest memory
           vcpu_translate ? "(allow dynamic-code-generation)" : "",
           qself, qself2, qroot, qroot2, qpriv, qnet, sys_net_closed() ? "localhost" : "*", qroot, qroot, qabs, qabs);
  if (pn < 0 || pn >= (int)sizeof prof) sandbox_fail("profile too long");
  for (int k = 0, port; (port = sys_net_public(k)) >= 0; k++) {  // ports published on every address (-p 0.0.0.0:...)
    char rule[160];
    if (!port) continue;
    snprintf(rule, sizeof rule, "(allow network-bind (local ip \"*:%d\"))(allow network-inbound (local ip \"*:%d\"))", port, port);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  // the files dockless's own stdin, stdout and stderr were opened on (a shell's redirections, often outside
  // the container): already open, but fstat on them still asks the sandbox
  for (int k = 0; k < sys_mount_count(); k++) {  // bind mounts: their sources
    int ro;
    const char *h = sys_mount_host(k, &ro);
    char q[2100], q2[2100], alt2[PATH_MAX], rule[8800];
    sbpl_quote(q, sizeof q, h);
    nofirmlink(h, alt2, sizeof alt2); sbpl_quote(q2, sizeof q2, alt2);
    if (snprintf(rule, sizeof rule, "(allow %s (subpath %s) (subpath %s))", ro ? "file-read*" : "file-read* file-write*", q, q2) >= (int)sizeof rule) sandbox_fail("rule too long");
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
    // a server keeps its socket in its data directory (mysqld in /var/lib/mysql); a socket shared
    // read-only (-v /var/run/docker.sock:/var/run/docker.sock:ro) is still connected to, as in Docker
    int rn = !ro ? snprintf(rule, sizeof rule, "(allow network* (local unix-socket (subpath %s) (subpath %s)) (remote unix-socket (subpath %s) (subpath %s)))", q, q2, q, q2)
                 : snprintf(rule, sizeof rule, "(allow network-outbound (remote unix-socket (subpath %s) (subpath %s)))", q, q2);
    if (rn < 0 || rn >= (int)sizeof rule) sandbox_fail("rule too long");
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  for (int t = 1; t <= ov_tree_count(); t++) {  // volumes of names: the store, read and written (SQLite writes its
    // journal even to read; a read-only one's entries refused by the engine), sockets bound in its data
    const char *h = ov_tree_host(t, NULL);
    char q[2100], q2[2100], alt2[PATH_MAX], rule[8800];
    sbpl_quote(q, sizeof q, h);
    nofirmlink(h, alt2, sizeof alt2); sbpl_quote(q2, sizeof q2, alt2);
    int rn = snprintf(rule, sizeof rule, "(allow file-read* file-write* (subpath %s) (subpath %s))(allow network* (local unix-socket (subpath %s) (subpath %s)) (remote unix-socket (subpath %s) (subpath %s)))", q, q2, q, q2, q, q2);
    if (rn < 0 || rn >= (int)sizeof rule) sandbox_fail("rule too long");
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  // POSIX shared memory only by the names of this root's and its volumes' generations, path caches and
  // event rings (sys/path.c), so a compromised engine cannot open another container's; no SysV IPC (the
  // guest's is the engine's own, vm/shm.c)
  for (int t = 0; t <= ov_tree_count(); t++) {
    const char *dir = t ? ov_tree_host(t, NULL) : root[0] ? root : rootdir;
    char rule[100 + 60 * ROOT_SHM_KINDS] = "(allow ipc-posix-shm*";
    for (int kind = 0; kind < ROOT_SHM_KINDS; kind++) {
      char name[40], q[100], one[130];
      root_shm_name(dir, kind, name);
      sbpl_quote(q, sizeof q, name);
      snprintf(one, sizeof one, " (ipc-posix-name %s)", q);
      strlcat(rule, one, sizeof rule);
    }
    strlcat(rule, ")", sizeof rule);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  if (sys_lower_path()) {  // the image read as a layer (sys/overlay.c)
    char q[2100], rule[2300];
    sbpl_quote(q, sizeof q, sys_lower_path());
    snprintf(rule, sizeof rule, "(allow file-read* (literal %s))", q);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
    if (sys_lower_layers()) {  // its layers' data files
      sbpl_quote(q, sizeof q, sys_lower_layers());
      snprintf(rule, sizeof rule, "(allow file-read* (subpath %s))", q);
      if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
    }
  }
  for (int k = 0; k < nreads; k++) {
    char real[PATH_MAX], q[2100], q2[2100], alt2[PATH_MAX], rule[4400];
    if (!realpath(reads[k], real)) continue;  // (not there: nothing to read)
    sbpl_quote(q, sizeof q, real);
    nofirmlink(real, alt2, sizeof alt2); sbpl_quote(q2, sizeof q2, alt2);
    snprintf(rule, sizeof rule, "(allow file-read* (subpath %s) (subpath %s))", q, q2);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  if (resolver && strlcat(prof, "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
                                "(allow file-read* (literal \"/private/etc/hosts\") (literal \"/private/etc/resolv.conf\") (literal \"/private/var/run/resolv.conf\")"
                                " (literal \"/private/etc/services\"))"
                                // (/var and /etc are links: followed to the files above)
                                "(allow file-read-metadata (literal \"/var\") (literal \"/etc\") (literal \"/private/var\") (literal \"/private/var/run\") (literal \"/private/etc\"))", sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  if (fex_cache_path()) {  // x86 translations kept across runs: this image's directory only (run.c)
    char q[2100], q2[2100], alt2[PATH_MAX], rule[4400];
    sbpl_quote(q, sizeof q, fex_cache_path());
    nofirmlink(fex_cache_path(), alt2, sizeof alt2); sbpl_quote(q2, sizeof q2, alt2);
    snprintf(rule, sizeof rule, "(allow file-read* file-write* (subpath %s) (subpath %s))", q, q2);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  if (dkl_tty_path()) {  // -t: the terminal dockless was started in
    char q[2100], rule[2300];
    sbpl_quote(q, sizeof q, dkl_tty_path());
    snprintf(rule, sizeof rule, "(allow file-read* file-write* file-ioctl (literal %s))", q);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  if (vm_exec_socket()) {  // docker exec's (vm/exec.c): its socket listened on; an exec's terminal, a pty its client holds
    // (only the container's terminals have a name inside: vm/tty.c)
    char q[2100], rule[2400];
    sbpl_quote(q, sizeof q, vm_exec_socket());
    snprintf(rule, sizeof rule, "(allow network* (local unix-socket (literal %s)))(allow file-read* file-write* file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))", q);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  for (int fd = 0; fd < 3; fd++) {
    char path[PATH_MAX], q[2100], rule[2300];
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || fcntl(fd, F_GETPATH, path) < 0) continue;
    sbpl_quote(q, sizeof q, path);
    snprintf(rule, sizeof rule, "(allow file-read* file-write* (literal %s))", q);
    if (strlcat(prof, rule, sizeof prof) >= sizeof prof) sandbox_fail("profile too long");
  }
  if (getenv("DOCKLESS_SANDBOX_EXTRA") && strlcat(prof, getenv("DOCKLESS_SANDBOX_EXTRA"), sizeof prof) >= sizeof prof) sandbox_fail("profile too long");  // for working out rules
  char *err = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  if (sandbox_init(prof, 0, &err)) {  // (an already sandboxed dockless returned above)
    fprintf(stderr, "dockless: sandbox not entered: %s\n", err ? err : "?");
    exit(125);
  }
  if (getenv("DOCKLESS_SANDBOX_SELFTEST")) {  // what host code acting for a guest could still do
    char p[1024];
    snprintf(p, sizeof p, "%s/.zshrc", getenv("HOME") ? getenv("HOME") : "/");
    int fd = open(p, O_RDONLY);
    fprintf(stderr, "[dockless] selftest: open %s from host code: %s\n", p, fd >= 0 ? "ALLOWED" : strerror(errno));
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_port = htons(47123)};
    fprintf(stderr, "[dockless] selftest: bind 0.0.0.0 from host code: %s\n", bind(s, (void *)&a, sizeof a) ? strerror(errno) : "ALLOWED");
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); close(s); s = socket(AF_INET, SOCK_STREAM, 0);
    fprintf(stderr, "[dockless] selftest: bind 127.0.0.1 from host code: %s\n", bind(s, (void *)&a, sizeof a) ? strerror(errno) : "allowed");
    close(s);
    // an address outside (one for documentation; a datagram socket's connect sends nothing)
    s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in out = {.sin_len = sizeof out, .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(0xC0000201)};
    fprintf(stderr, "[dockless] selftest: connect 192.0.2.1 from host code: %s\n", connect(s, (void *)&out, sizeof out) ? strerror(errno) : "allowed");
    close(s);
    // a unix socket nobody passed in: dockless serve's (or the one DOCKLESS_SANDBOX_SELFTEST names)
    struct sockaddr_un u = {.sun_len = sizeof u, .sun_family = AF_UNIX};
    const char *t = getenv("DOCKLESS_SANDBOX_SELFTEST"), *dh = getenv("DOCKLESS_HOME");
    char sp[PATH_MAX];
    if (t[0] == '/') strlcpy(sp, t, sizeof sp);
    else if (dh && dh[0]) snprintf(sp, sizeof sp, "%s/docker.sock", dh);
    else snprintf(sp, sizeof sp, "%s/.dockless/docker.sock", getenv("HOME") ? getenv("HOME") : "");
    if (strlcpy(u.sun_path, sp, sizeof u.sun_path) >= sizeof u.sun_path) {  // not a shorter path's socket
      fprintf(stderr, "[dockless] selftest: connect %s from host code: skipped, too long for a unix socket\n", sp);
    } else {
      s = socket(AF_UNIX, SOCK_STREAM, 0);
      fprintf(stderr, "[dockless] selftest: connect %s from host code: %s\n", sp, connect(s, (void *)&u, sizeof u) ? strerror(errno) : "ALLOWED");
      close(s);
    }
  }
#pragma clang diagnostic pop
}

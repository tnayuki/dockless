// What run.c and sandbox.c share.
#pragma once
#include "internal.h"
#include <dockless.h>
#include <string.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <unistd.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <sys/ucontext.h>
#include <mach/mach.h>
#include <pthread.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <sandbox.h>
#pragma clang diagnostic pop
extern char **environ;

extern int sandbox_check(pid_t pid, const char *operation, int type, ...);  // libsystem_sandbox

// shared between this module's files
void enter_sandbox(const char *root, const char *self);
// asked for before it: a file or directory outside the root to read, and the Mac's name resolution
void sandbox_read(const char *path);
void sandbox_resolver(void);
void fex_cache_dir(const char *dir);  // (FEXCore: x86 translations kept across runs)
const char *fex_cache_path(void);

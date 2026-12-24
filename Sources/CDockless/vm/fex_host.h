// Interface between the engine and the native FEXCore library. The engine
// serializes compilation, task lifetime and invalidation with mm.lock.
#pragma once
#include <stddef.h>
#include <pthread.h>
#ifdef __cplusplus
extern "C" {
#endif
#include "vcpu.h"
#ifdef __cplusplus
}
#endif
#define X86_LIMIT (1ull << 47)
#define I386_LIMIT 0xfffff000ull  // leave the Linux error-pointer range unmapped
#define FEX_BASE 0xb00000000000ull
#define FEX_CHUNK 16384
typedef struct fex_context fex_context;
typedef struct fex_thread fex_thread;
typedef struct { uint32_t entry, base, limit, flags; } fex_tls;  // i386 user_desc
// Exported from FEXCore, whose own definitions are hidden (Sources/FEXCore/SwiftPM.h)
#define FEX_API __attribute__((visibility("default")))
#ifdef __cplusplus
extern "C" {
#endif
extern int vm_stats;
FEX_API void fex_print_stats(void);
// Translations kept across runs under dir, set before the sandbox (docs/x86.md); NULL: none
FEX_API void fex_cache_dir(const char *dir);
FEX_API void fex_cache_flush(void);
FEX_API const char *fex_cache_path(void);
void *fex_map_frame(mm_t *m, uint64_t va);
FEX_API void fex_enter(fex_thread *t, pthread_mutex_t *lock);
FEX_API void fex_trap_tsc(fex_thread *t, int on);
void *fex_map(mm_t *m, uint64_t va, int prot);
int fex_watch(mm_t *m, uint64_t pc, uint64_t *seen);
const uint8_t *fex_fetch(mm_t *m, uint64_t va, int *writable);
int user_read(mm_t *m, uint64_t va, void *data, size_t n);
int user_write(mm_t *m, uint64_t va, const void *data, size_t n);
void bt_mm_invalidate(mm_t *m, uint64_t start, uint64_t end);  // code FEX wrote: the translator's copies go (vcpu_bt.c)
FEX_API fex_context *fex_create(mm_t *m, int compat);
FEX_API void fex_destroy(fex_context *c);
FEX_API fex_thread *fex_start(fex_context *c, regs_t *r, fex_thread *parent, uint64_t flags, uint64_t sp, uint64_t tls);
FEX_API void fex_stop(fex_thread *t);
FEX_API void fex_invalidate(fex_context *c, uint64_t begin, uint64_t end);
// Frames under [begin, end) replaced or released with the translations still valid:
// only a compilation running without the mm lock that read them is discarded.
FEX_API void fex_moved(fex_context *c, uint64_t begin, uint64_t end);
// Tests: called by a miss while it compiles with the mm lock released
FEX_API extern void (*fex_test_compiling)(mm_t *m);
FEX_API void fex_poll(fex_thread *t);
// Run one instruction at a time (on), set before each fex_enter; fex_once: the next one alone, breakpoint or not
FEX_API void fex_step(fex_thread *t, int on, pthread_mutex_t *lock);
FEX_API void fex_once(fex_thread *t, int on);
// Where the context's tasks have execution breakpoints
FEX_API void fex_breaks(fex_context *c, const uint64_t *pc, int n, pthread_mutex_t *lock);
// After fex_svc, once, with the address it gave: an instruction so run has ended, a system call apart (the next one's
// address), or the task has come to a breakpoint, its own or another's (its address)
enum { FEX_RAN = 1, FEX_BREAK };
FEX_API int fex_event(fex_thread *t);
// In a block at a MOVS repeated, of size bytes: its source and destination overlap
FEX_API int fex_overlaps(fex_thread *t, const regs_t *r, int size);
FEX_API uint64_t fex_rip(fex_thread *t, uint64_t arm);  // the x86 instruction of an Arm address in a block (mm lock)
FEX_API uint64_t fex_site(fex_context *c, uint64_t from, uint64_t to);
FEX_API uint64_t fex_target(fex_thread *t, uint64_t pc);
FEX_API void fex_test_far(fex_context *c);  // every later link through the exit's literal
// Called with *lock (the mm lock) held, and returns with it held. A miss compiles with it released. A signal for the
// program, its si_code above it (none: 1), or 0
FEX_API int fex_svc(fex_thread *t, int op, regs_t *r, uint64_t *addr, pthread_mutex_t *lock);
FEX_API void fex_spill(fex_thread *t, regs_t *r);
FEX_API uint64_t fex_call(fex_thread *t, uint64_t *args, uint64_t *sp);
// AMD64 CONTEXT integer registers in encoding order, followed by RIP.
FEX_API void fex_resume64(fex_thread *t, const uint64_t *regs, uint32_t flags, const uint8_t *fx);
FEX_API uint64_t fex_rip64(fex_thread *t);
FEX_API uint32_t fex_state64(fex_thread *t, uint64_t *regs, uint8_t *fx);
FEX_API void fex_set64(fex_thread *t, int reg, uint64_t value);
// The x86 state at an instruction's boundary, for ptrace: x86-64's user_regs_struct (an i386 program's in it too),
// orig_rax the last system call's number; and the XSAVE area (x87, SSE, the YMM registers' upper halves)
enum { FEX_RAX = 10, FEX_ORIG_RAX = 15, FEX_RIP = 16, FEX_RSP = 19, FEX_USER_REGS = 27, FEX_XSTATE = 832 };
FEX_API void fex_user_regs(fex_thread *t, uint64_t out[FEX_USER_REGS]);
FEX_API void fex_user_fp(fex_thread *t, uint8_t out[FEX_XSTATE]);
FEX_API void fex_set_user_regs(fex_thread *t, const uint64_t in[FEX_USER_REGS]);
FEX_API int fex_set_user_fp(fex_thread *t, const uint8_t *in, size_t size);  // FEX_XSTATE bytes, or FXSAVE's 512: 0, or -EINVAL
FEX_API void fex_result(fex_thread *t, uint64_t value);
FEX_API void fex_restart(fex_thread *t);
FEX_API int fex_arch_prctl(fex_thread *t, uint64_t op, uint64_t arg);
FEX_API int fex_read_tls(fex_thread *t, uint64_t addr, fex_tls *desc, int allocate);
FEX_API void fex_set_tls(fex_thread *t, const fex_tls *desc);
FEX_API int fex_modify_ldt(fex_thread *t, unsigned op, uint64_t addr, uint64_t count, pthread_mutex_t *lock);
FEX_API int fex_thread_area(fex_thread *t, uint64_t addr, int set);
FEX_API int fex_signal(fex_thread *t, int sig, uint64_t handler, uint64_t flags, uint64_t restorer,
               uint64_t mask, uint64_t alt, uint64_t size, const void *info);
FEX_API int fex_sigreturn(fex_thread *t, uint64_t *mask, uint64_t *alt, uint64_t *size);
#ifdef __cplusplus
}
#endif

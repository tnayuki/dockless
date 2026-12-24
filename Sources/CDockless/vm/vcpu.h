// One task's EL0 execution. Only kick may run on another thread.
#pragma once
#include <stdint.h>

typedef struct mm mm_t;
struct ctx;
typedef struct regs { uint64_t x[31], sp, pc, pstate, tpidr, tpidrro, fpcr, fpsr; uint8_t q[32][16]; } regs_t;
// backend private, lives with the task; flush_gen: a flush requested (vcpu_flush) and not yet completed;
// step: vcpu_step's; debug: vcpu_debug's gen, 0 none in use; asid_flush: the mm switched to has an ASID whose old entries may still be cached, flushed before it runs
typedef struct { uint64_t id; void *state; uint64_t flush_gen; int asid_flush, step; uint32_t debug; } vcpu_t;
// the breakpoint and watchpoint registers, as DBGBVR/DBGBCR and DBGWVR/DBGWCR have them (EL0's alone, none linked)
enum { VCPU_BPS = 6, VCPU_WPS = 4 };
typedef struct { uint64_t bvr[VCPU_BPS], wvr[VCPU_WPS]; uint32_t bcr[VCPU_BPS], wcr[VCPU_WPS]; } vcpu_debug_t;
typedef struct {
  enum { VCPU_EXCEPTION, VCPU_KICK, VCPU_RETRY } kind;
  uint64_t esr, far, pc;  // exception only: faulting instruction, or after svc
} vcpu_exit_t;

extern int vcpu_translate;  // the translator instead of Hypervisor.framework (vcpu_bt.c): set before vcpu_vm_init
void vcpu_vm_init(void);  // RAM allocated
int vcpu_vm_map_layer(void *base, uint64_t ipa, uint64_t len);  // read and execute, 0 on success
// guest RAM given other host pages (a device's memory, vm/gpu.c): the range unmapped, its host pages replaced, mapped again
int vcpu_vm_unmap(uint64_t ipa, uint64_t len);  // 0 on success
int vcpu_vm_map(void *host, uint64_t ipa, uint64_t len, int exec);  // read and write, execute too if exec, 0 on success
void vcpu_create(vcpu_t *cpu, mm_t *m, int tso);
void vcpu_destroy(vcpu_t *cpu);
void vcpu_switch_mm(vcpu_t *cpu, mm_t *m);
int vcpu_set_tso(vcpu_t *cpu, int tso);  // 0 on success
vcpu_exit_t vcpu_run(vcpu_t *cpu);  // retry: run again before delivering signals
void vcpu_step(vcpu_t *cpu, int on);  // vcpu_run gives an exception of class 0x32 after one instruction
// d in use, told from another by gen (0: none): vcpu_run gives an exception of class 0x30 before an instruction with a
// breakpoint, of class 0x34 before an access that touches a watched byte
void vcpu_debug(vcpu_t *cpu, const vcpu_debug_t *d, uint32_t gen);
// the breakpoints any task of m has: the translator's blocks end before them (vcpu_bt.c)
void vcpu_breaks(mm_t *m, const uint64_t *pc, int n);
void vcpu_kick(vcpu_t *cpu);
void vcpu_kick_all(void);  // every vCPU out of guest code once (memory pressure: their flushes, memory.c)
void vcpu_split_lock(vcpu_t *cpu);  // the engine is about to make a locked operation the CPU would not: no vCPU makes a misaligned ordered access itself from here on (Hypervisor.framework's make plain ones, which this does not stop)
void vcpu_flush(vcpu_t *cpu, uint64_t lo, uint64_t hi);  // invalidate translations (those of [lo, hi) at least) before resuming EL0; tlb_flush_done once every vCPU has

void vcpu_get_regs(vcpu_t *cpu, regs_t *r);
void vcpu_set_regs(vcpu_t *cpu, const regs_t *r);
void vcpu_get_call(vcpu_t *cpu, struct ctx *ctx);  // x0-x8, fp, lr, sp, pc
void vcpu_set_x(vcpu_t *cpu, int k, uint64_t x);
uint64_t vcpu_sp(vcpu_t *cpu);
void vcpu_set_sp(vcpu_t *cpu, uint64_t sp);
uint64_t vcpu_pc(vcpu_t *cpu);
void vcpu_set_pc(vcpu_t *cpu, uint64_t pc);
void vcpu_set_pstate(vcpu_t *cpu, uint64_t pstate);
void vcpu_set_fp(vcpu_t *cpu, uint64_t fpcr, uint64_t fpsr, const uint8_t q[32][16]);
uint64_t vcpu_read_id(vcpu_t *cpu, int crm, int op2);  // MRS S3_0_C0_Cm_op2, 0 if unavailable

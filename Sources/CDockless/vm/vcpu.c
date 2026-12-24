// vcpu.h answered by the backend chosen before vm_init: Hypervisor.framework (vcpu_hvf.c), or the
// translator (vcpu_bt.c) for Macs without it.
#include "vm.h"
#include "vcpu_backends.h"

int vcpu_translate;

void vcpu_vm_init(void) { if (vcpu_translate) bt_vm_init(); else hvf_vm_init(); }
int vcpu_vm_map_layer(void *base, uint64_t ipa, uint64_t len) { return vcpu_translate ? bt_vm_map_layer(base, ipa, len) : hvf_vm_map_layer(base, ipa, len); }
int vcpu_vm_unmap(uint64_t ipa, uint64_t len) { return vcpu_translate ? bt_vm_unmap(ipa, len) : hvf_vm_unmap(ipa, len); }
int vcpu_vm_map(void *host, uint64_t ipa, uint64_t len, int exec) { return vcpu_translate ? bt_vm_map(host, ipa, len, exec) : hvf_vm_map(host, ipa, len, exec); }
void vcpu_create(vcpu_t *cpu, mm_t *m, int tso) { cpu->step = 0; cpu->debug = 0; vcpu_translate ? bt_create(cpu, m, tso) : hvf_create(cpu, m, tso); }
void vcpu_destroy(vcpu_t *cpu) { vcpu_translate ? bt_destroy(cpu) : hvf_destroy(cpu); }
void vcpu_switch_mm(vcpu_t *cpu, mm_t *m) { vcpu_translate ? bt_switch_mm(cpu, m) : hvf_switch_mm(cpu, m); }
int vcpu_set_tso(vcpu_t *cpu, int tso) { return vcpu_translate ? bt_set_tso(cpu, tso) : hvf_set_tso(cpu, tso); }
vcpu_exit_t vcpu_run(vcpu_t *cpu) { return vcpu_translate ? bt_run(cpu) : hvf_run(cpu); }
void vcpu_step(vcpu_t *cpu, int on) { vcpu_translate ? bt_step(cpu, on) : hvf_step(cpu, on); }
void vcpu_debug(vcpu_t *cpu, const vcpu_debug_t *d, uint32_t gen) { vcpu_translate ? bt_debug(cpu, d, gen) : hvf_debug(cpu, d, gen); }
void vcpu_breaks(mm_t *m, const uint64_t *pc, int n) { if (vcpu_translate) bt_breaks(m, pc, n); }
void vcpu_kick(vcpu_t *cpu) { vcpu_translate ? bt_kick(cpu) : hvf_kick(cpu); }
void vcpu_kick_all(void) { vcpu_translate ? bt_kick_all() : hvf_kick_all(); }
void vcpu_split_lock(vcpu_t *cpu) { if (vcpu_translate) bt_split_lock(cpu); }
void vcpu_flush(vcpu_t *cpu, uint64_t lo, uint64_t hi) { vcpu_translate ? bt_flush(cpu, lo, hi) : hvf_flush(cpu, lo, hi); }
void vcpu_get_regs(vcpu_t *cpu, regs_t *r) { vcpu_translate ? bt_get_regs(cpu, r) : hvf_get_regs(cpu, r); }
void vcpu_set_regs(vcpu_t *cpu, const regs_t *r) { vcpu_translate ? bt_set_regs(cpu, r) : hvf_set_regs(cpu, r); }
void vcpu_get_call(vcpu_t *cpu, struct ctx *ctx) { vcpu_translate ? bt_get_call(cpu, ctx) : hvf_get_call(cpu, ctx); }
void vcpu_set_x(vcpu_t *cpu, int k, uint64_t x) { vcpu_translate ? bt_set_x(cpu, k, x) : hvf_set_x(cpu, k, x); }
uint64_t vcpu_sp(vcpu_t *cpu) { return vcpu_translate ? bt_sp(cpu) : hvf_sp(cpu); }
void vcpu_set_sp(vcpu_t *cpu, uint64_t sp) { vcpu_translate ? bt_set_sp(cpu, sp) : hvf_set_sp(cpu, sp); }
uint64_t vcpu_pc(vcpu_t *cpu) { return vcpu_translate ? bt_pc(cpu) : hvf_pc(cpu); }
void vcpu_set_pc(vcpu_t *cpu, uint64_t pc) { vcpu_translate ? bt_set_pc(cpu, pc) : hvf_set_pc(cpu, pc); }
void vcpu_set_pstate(vcpu_t *cpu, uint64_t pstate) { vcpu_translate ? bt_set_pstate(cpu, pstate) : hvf_set_pstate(cpu, pstate); }
void vcpu_set_fp(vcpu_t *cpu, uint64_t fpcr, uint64_t fpsr, const uint8_t q[32][16]) { vcpu_translate ? bt_set_fp(cpu, fpcr, fpsr, q) : hvf_set_fp(cpu, fpcr, fpsr, q); }
uint64_t vcpu_read_id(vcpu_t *cpu, int crm, int op2) { return vcpu_translate ? bt_read_id(cpu, crm, op2) : hvf_read_id(cpu, crm, op2); }

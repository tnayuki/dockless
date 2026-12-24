// The two backends behind vcpu.h (vcpu.c picks one at startup). Not for the rest of vm/.
#pragma once
#include "vcpu.h"

void hvf_vm_init(void);
int hvf_vm_map_layer(void *base, uint64_t ipa, uint64_t len);
int hvf_vm_unmap(uint64_t ipa, uint64_t len);
int hvf_vm_map(void *host, uint64_t ipa, uint64_t len, int exec);
void hvf_create(vcpu_t *cpu, mm_t *m, int tso);
void hvf_destroy(vcpu_t *cpu);
void hvf_switch_mm(vcpu_t *cpu, mm_t *m);
int hvf_set_tso(vcpu_t *cpu, int tso);
vcpu_exit_t hvf_run(vcpu_t *cpu);
void hvf_step(vcpu_t *cpu, int on);
void hvf_debug(vcpu_t *cpu, const vcpu_debug_t *d, uint32_t gen);
void hvf_kick(vcpu_t *cpu);
void hvf_kick_all(void);
void hvf_flush(vcpu_t *cpu, uint64_t lo, uint64_t hi);
void hvf_get_regs(vcpu_t *cpu, regs_t *r);
void hvf_set_regs(vcpu_t *cpu, const regs_t *r);
void hvf_get_call(vcpu_t *cpu, struct ctx *ctx);
void hvf_set_x(vcpu_t *cpu, int k, uint64_t x);
uint64_t hvf_sp(vcpu_t *cpu);
void hvf_set_sp(vcpu_t *cpu, uint64_t sp);
uint64_t hvf_pc(vcpu_t *cpu);
void hvf_set_pc(vcpu_t *cpu, uint64_t pc);
void hvf_set_pstate(vcpu_t *cpu, uint64_t pstate);
void hvf_set_fp(vcpu_t *cpu, uint64_t fpcr, uint64_t fpsr, const uint8_t q[32][16]);
uint64_t hvf_read_id(vcpu_t *cpu, int crm, int op2);

void bt_vm_init(void);
int bt_vm_map_layer(void *base, uint64_t ipa, uint64_t len);
int bt_vm_unmap(uint64_t ipa, uint64_t len);
int bt_vm_map(void *host, uint64_t ipa, uint64_t len, int exec);
void bt_create(vcpu_t *cpu, mm_t *m, int tso);
void bt_destroy(vcpu_t *cpu);
void bt_switch_mm(vcpu_t *cpu, mm_t *m);
int bt_set_tso(vcpu_t *cpu, int tso);
vcpu_exit_t bt_run(vcpu_t *cpu);
void bt_step(vcpu_t *cpu, int on);
void bt_debug(vcpu_t *cpu, const vcpu_debug_t *d, uint32_t gen);
void bt_breaks(mm_t *m, const uint64_t *pc, int n);
void bt_kick(vcpu_t *cpu);
void bt_kick_all(void);
void bt_flush(vcpu_t *cpu, uint64_t lo, uint64_t hi);
void bt_split_lock(vcpu_t *cpu);
void bt_get_regs(vcpu_t *cpu, regs_t *r);
void bt_set_regs(vcpu_t *cpu, const regs_t *r);
void bt_get_call(vcpu_t *cpu, struct ctx *ctx);
void bt_set_x(vcpu_t *cpu, int k, uint64_t x);
uint64_t bt_sp(vcpu_t *cpu);
void bt_set_sp(vcpu_t *cpu, uint64_t sp);
uint64_t bt_pc(vcpu_t *cpu);
void bt_set_pc(vcpu_t *cpu, uint64_t pc);
void bt_set_pstate(vcpu_t *cpu, uint64_t pstate);
void bt_set_fp(vcpu_t *cpu, uint64_t fpcr, uint64_t fpsr, const uint8_t q[32][16]);
uint64_t bt_read_id(vcpu_t *cpu, int crm, int op2);

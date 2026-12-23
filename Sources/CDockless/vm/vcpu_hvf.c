// Hypervisor.framework: the guest's EL1 hands each EL0 exception to the host.
#include "vm.h"
#include "vcpu_backends.h"
#include "gpu.h"
#include <Hypervisor/Hypervisor.h>

#define KERNEL_VA 0xFFFFFFFFFFE00000ull  // the vector page, through TTBR1
#define HV(x) do { hv_return_t r_ = (x); if (r_) DIE("%s: %#x", #x, r_); } while (0)
#define FLUSH_STUB 0x800  // in the vector page: tlbi, then eret
#define ERET_STUB 0x900   // eret alone: resume EL0 at ELR_EL1

static uint64_t kernel_root;
static mm_t kernel_mm;

void hvf_vm_init(void) {
  hv_return_t r = hv_vm_create(NULL);
  if (r == HV_UNSUPPORTED || r == HV_DENIED || r == HV_NO_DEVICE)  // (no Hypervisor.framework here: a VM, or no entitlement)
    DIE("Hypervisor.framework is unavailable (%#x); run with DOCKLESS_TRANSLATE=1 for the translator", r);
  HV(r);
  HV(hv_vm_map(ram, RAM_IPA, RAM_SIZE, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC));
  // vector table: each of the 16 entries is hvc #index, then eret
  uint64_t vectors_pa = chunk_alloc();
  uint32_t *v = pa_host(vectors_pa);
  for (int k = 0; k < 16; k++) { v[k * 32] = 0xD4000002 | (k << 5); v[k * 32 + 1] = 0xD69F03E0; }
  uint32_t *f = v + FLUSH_STUB / 4;
  f[1] = 0xD5033B9F;  // dsb ish
  f[2] = 0xD5033FDF;  // isb
  f[3] = 0xD69F03E0;  // eret
  v[ERET_STUB / 4] = 0xD69F03E0;
  f[0] = 0xD508831F;  // tlbi vmalle1is (inner shareable: every vCPU)
  sys_icache_invalidate(v, PG);
  pthread_mutex_init(&kernel_mm.lock, NULL);
  kernel_root = table_alloc(&kernel_mm);
  uint64_t *e = pte_walk(&kernel_mm, kernel_root, KERNEL_VA, 1);
  *e = vectors_pa | PTE_PAGE | PTE_AF | PTE_SH | PTE_UXN | PTE_AP_RO;  // EL1 read and execute only
}

int hvf_vm_map_layer(void *base, uint64_t ipa, uint64_t len) {
  return hv_vm_map(base, ipa, len, HV_MEMORY_READ | HV_MEMORY_EXEC) != HV_SUCCESS;
}

int hvf_vm_unmap(uint64_t ipa, uint64_t len) { return hv_vm_unmap(ipa, len) != HV_SUCCESS; }
int hvf_vm_map(void *host, uint64_t ipa, uint64_t len, int exec) {
  return hv_vm_map(host, ipa, len, HV_MEMORY_READ | HV_MEMORY_WRITE | (exec ? HV_MEMORY_EXEC : 0)) != HV_SUCCESS;
}

// (only the mm's first task can run before its flush: its other threads come from its own clone calls)
void hvf_switch_mm(vcpu_t *cpu, mm_t *m) {
  HV(hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_TTBR0_EL1, m->root | ((uint64_t)m->asid << 48)));
  if (__atomic_load_n(&m->asid_stale, __ATOMIC_ACQUIRE) && __atomic_exchange_n(&m->asid_stale, 0, __ATOMIC_ACQ_REL))
    cpu->asid_flush = 1;
}

int hvf_set_tso(vcpu_t *cpu, int tso) {
  return hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_ACTLR_EL1, tso ? 2 : 0) != HV_SUCCESS;
}

// every live vCPU, for hvf_kick_all
static pthread_mutex_t live_lock = PTHREAD_MUTEX_INITIALIZER;
static hv_vcpu_t live[VCPU_SLOTS + 8];
static uint32_t nlive;

void hvf_create(vcpu_t *cpu, mm_t *m, int tso) {
  hv_vcpu_t c;
  hv_vcpu_exit_t *exit;
  HV(hv_vcpu_create(&c, &exit, NULL));
  cpu->state = exit;
  __atomic_store_n(&cpu->id, c, __ATOMIC_RELEASE);
  pthread_mutex_lock(&live_lock);
  if (nlive < sizeof live / sizeof *live) live[nlive++] = c;
  pthread_mutex_unlock(&live_lock);
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_MAIR_EL1, 0x00FF));  // attr0 normal write-back, attr1 device
  // T0SZ=T1SZ=16 (48-bit), 4 KB granules, inner-shareable write-back walks, 40-bit IPA, 16-bit ASIDs
  uint64_t tcr = 16 | (1ull << 8) | (1ull << 10) | (3ull << 12) | (16ull << 16) | (1ull << 24) | (1ull << 26) | (3ull << 28) |
                 (2ull << 30) | (2ull << 32) | (1ull << 36);
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_TCR_EL1, tcr));
  hvf_switch_mm(cpu, m);
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_TTBR1_EL1, kernel_root));
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_VBAR_EL1, KERNEL_VA));
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_CPACR_EL1, 3ull << 20));  // FP and SIMD at EL0 and EL1
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_CNTKCTL_EL1, 3));         // EL0 reads the counters
  HV(hv_vcpu_set_vtimer_offset(c, 0));  // every vCPU's virtual counter mach_absolute_time
  // M, C, SA, SA0, I, DZE, UCT, nTWI, nTWE, UCI, plus the RES1 bits Linux sets
  uint64_t sctlr = 1 | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 12) | (1 << 14) | (1 << 15) | (1 << 16) | (1 << 18) | (1 << 26) |
                   (1 << 11) | (1 << 20) | (1 << 22) | (1 << 23) | (1 << 28) | (1 << 29);
  HV(hv_vcpu_set_sys_reg(c, HV_SYS_REG_SCTLR_EL1, sctlr));
  if (tso && hvf_set_tso(cpu, 1)) DIE("hardware TSO unavailable");
}

void hvf_destroy(vcpu_t *cpu) {
  pthread_mutex_lock(&live_lock);
  for (uint32_t k = 0; k < nlive; k++) if (live[k] == cpu->id) { live[k] = live[--nlive]; break; }
  pthread_mutex_unlock(&live_lock);
  hv_vcpu_destroy(cpu->id);
  cpu->state = NULL;
  if (cpu->flush_gen) tlb_flush_lost();  // (an unfinished flush: the task asks again, park; and the next vCPU to run)
  cpu->flush_gen = 0;
}

void hvf_kick_all(void) {
  pthread_mutex_lock(&live_lock);
  if (nlive) hv_vcpus_exit(live, nlive);
  pthread_mutex_unlock(&live_lock);
}

// A kick racing park needs only the handle, never the owner's exit record.
void hvf_kick(vcpu_t *cpu) {
  hv_vcpu_t c = __atomic_load_n(&cpu->id, __ATOMIC_ACQUIRE);
  hv_vcpus_exit(&c, 1);
}

// FLUSH_STUB done once the vCPU is past its dsb: the tlbi has completed on every vCPU
static void flush_check(vcpu_t *cpu) {
  if (!cpu->flush_gen) return;
  uint64_t cpsr, pc;
  hv_vcpu_get_reg(cpu->id, HV_REG_CPSR, &cpsr);
  hv_vcpu_get_reg(cpu->id, HV_REG_PC, &pc);
  if ((cpsr & 0xF) && (pc == KERNEL_VA + FLUSH_STUB || pc == KERNEL_VA + FLUSH_STUB + 4)) return;
  tlb_flush_done(cpu->flush_gen);
  cpu->flush_gen = 0;
}

// an IPA as guest memory sees it: a GPU resource's pages in a RAM chunk, other RAM, a layer, or none of these
static const char *ipa_kind(uint64_t ipa) {
  if (!ipa) return "none";  // (the exit gave none)
  if (ipa >= LAY_IPA) return "layer";
  if (ipa < RAM_IPA) return "below RAM";
  switch (gpu_res_chunk(ipa)) {
  case 1: return "GPU resource";
  case -1: return "RAM (GPU lock busy)";
  default: return "RAM";
  }
}

// An exit hv_vcpu_run should never give: all the vCPU and its task can tell, then abort.
__attribute__((noreturn)) static void die_exit(hv_vcpu_t c, const hv_vcpu_exit_t *ex) {
  uint64_t pc = 0, cpsr = 0, esr = 0, far = 0, elr = 0, spsr = 0;
  hv_vcpu_get_reg(c, HV_REG_PC, &pc);
  hv_vcpu_get_reg(c, HV_REG_CPSR, &cpsr);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_ESR_EL1, &esr);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_FAR_EL1, &far);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_ELR_EL1, &elr);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_SPSR_EL1, &spsr);
  uint64_t ipa = ex->exception.physical_address;
  fprintf(stderr,
          "[dockless] vm: exit %d: syndrome %#llx va %#llx ipa %#llx (%s) pc %#llx cpsr %#llx (EL%llu) "
          "esr_el1 %#llx far_el1 %#llx elr_el1 %#llx spsr_el1 %#llx\n",
          ex->reason, ex->exception.syndrome, ex->exception.virtual_address, ipa, ipa_kind(ipa), pc, cpsr,
          (cpsr >> 2) & 3, esr, far, elr, spsr);
  if (self)
    fprintf(stderr, "[dockless] vm: exit %d in tid %d (pid %d, %s)\n", ex->reason, self->tid,
            self->proc ? self->proc->pid : 0, self->comm[0] ? self->comm : self->proc ? self->proc->name : "?");
  if (gpu_state_load() > 0) fprintf(stderr, "[dockless] vm: GPU renderer %s\n", gpu_dead() ? "lost" : "alive");
  DIE("vm: exit %d syndrome %#llx at %#llx", ex->reason, ex->exception.syndrome, pc);
}

// Single step, the architecture's: with MDSCR_EL1.SS set, an eret to EL0 with SPSR_EL1.SS set runs one
// instruction, then comes the software step exception. SPSR_EL1.SS is set here once: an exception or a kick
// before the instruction has run keeps it set, and one after it leaves the step's own to come.
static void to_el1(hv_vcpu_t c);
static void mdscr(vcpu_t *cpu) {
  HV(hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_MDSCR_EL1, (cpu->step ? 1 : 0) | (cpu->debug ? 1u << 15 : 0)));
}
void hvf_step(vcpu_t *cpu, int on) {
  uint64_t spsr;
  to_el1(cpu->id);
  hv_vcpu_get_sys_reg(cpu->id, HV_SYS_REG_SPSR_EL1, &spsr);
  hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_SPSR_EL1, on ? spsr | (1u << 21) : spsr & ~(1ull << 21));
  cpu->step = on;
  mdscr(cpu);
}

// Breakpoints and watchpoints, the CPU's: MDSCR_EL1.MDE lets them fire at EL0
void hvf_debug(vcpu_t *cpu, const vcpu_debug_t *d, uint32_t gen) {
  for (int k = 0; gen && k < VCPU_BPS; k++) {
    HV(hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_DBGBVR0_EL1 + 8 * k, d->bvr[k]));
    HV(hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_DBGBCR0_EL1 + 8 * k, d->bcr[k]));
  }
  for (int k = 0; gen && k < VCPU_WPS; k++) {
    HV(hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_DBGWVR0_EL1 + 8 * k, d->wvr[k]));
    HV(hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_DBGWCR0_EL1 + 8 * k, d->wcr[k]));
  }
  cpu->debug = gen;
  mdscr(cpu);
}

vcpu_exit_t hvf_run(vcpu_t *cpu) {
  hv_vcpu_t c = cpu->id;
  if (cpu->asid_flush) { cpu->asid_flush = 0; hvf_flush(cpu, 0, ~0ull); }
  if (cpu->step) to_el1(c);  // (through an eret: SPSR_EL1.SS)
  HV(hv_vcpu_run(c));
  flush_check(cpu);
  hv_vcpu_exit_t *ex = cpu->state;
  if (ex->reason == HV_EXIT_REASON_CANCELED) {
    // An exception already taken must reach the host before a signal can change its registers.
    uint64_t cpsr, pc;
    hv_vcpu_get_reg(c, HV_REG_CPSR, &cpsr);
    hv_vcpu_get_reg(c, HV_REG_PC, &pc);
    if ((cpsr & 0xF) && pc >= KERNEL_VA && pc < KERNEL_VA + 0x800 && !((pc - KERNEL_VA) & 0x7F))
      return (vcpu_exit_t){.kind = VCPU_RETRY};
    return (vcpu_exit_t){.kind = VCPU_KICK};
  }
  // a system register access the hypervisor traps (SSBS, say) from EL0: the guest's undefined instruction
  if (ex->reason == HV_EXIT_REASON_EXCEPTION && (ex->exception.syndrome >> 26) == 0x18) {
    uint64_t cpsr, pc;
    hv_vcpu_get_reg(c, HV_REG_CPSR, &cpsr);
    hv_vcpu_get_reg(c, HV_REG_PC, &pc);
    if (!(cpsr & 0xF)) return (vcpu_exit_t){.kind = VCPU_EXCEPTION, .esr = 1ull << 25, .far = 0, .pc = pc};
  }
  if (ex->reason != HV_EXIT_REASON_EXCEPTION || (ex->exception.syndrome >> 26) != 0x16) die_exit(c, ex);
  int vec = ex->exception.syndrome & 0xffff;
  vcpu_exit_t e = {.kind = VCPU_EXCEPTION};
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_ESR_EL1, &e.esr);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_FAR_EL1, &e.far);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_ELR_EL1, &e.pc);
  if (vec != 8) DIE("vm: exception vector %d (esr %#llx far %#llx elr %#llx)", vec, e.esr, e.far, e.pc);
  return e;
}

// the vCPU stopped at EL0 (an asynchronous exit): park it at EL1 so ELR/SPSR describe where EL0 resumes
static void to_el1(hv_vcpu_t c) {
  uint64_t cpsr;
  hv_vcpu_get_reg(c, HV_REG_CPSR, &cpsr);
  if (cpsr & 0xF) return;
  uint64_t pc;
  hv_vcpu_get_reg(c, HV_REG_PC, &pc);
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_ELR_EL1, pc);
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_SPSR_EL1, cpsr);
  hv_vcpu_set_reg(c, HV_REG_CPSR, 0x3c5);
  hv_vcpu_set_reg(c, HV_REG_PC, KERNEL_VA + ERET_STUB);
}

void hvf_flush(vcpu_t *cpu, uint64_t lo, uint64_t hi) {
  (void)lo, (void)hi;  // (tlbi vmalle1is: all of them)
  to_el1(cpu->id);  // (already in FLUSH_STUB, a pending flush: it begins again, its eret to the same place)
  hv_vcpu_set_reg(cpu->id, HV_REG_PC, KERNEL_VA + FLUSH_STUB);
  cpu->flush_gen = tlb_flush_issue();
}

uint64_t hvf_read_id(vcpu_t *cpu, int crm, int op2) {
  uint64_t v;
  if (hv_vcpu_get_sys_reg(cpu->id, (hv_sys_reg_t)((3 << 14) | (crm << 3) | op2), &v)) return 0;
  return v;
}

void hvf_set_x(vcpu_t *cpu, int k, uint64_t x) {
  if (cpu->state) hv_vcpu_set_reg(cpu->id, HV_REG_X0 + k, x);
}
uint64_t hvf_sp(vcpu_t *cpu) {
  uint64_t sp;
  hv_vcpu_get_sys_reg(cpu->id, HV_SYS_REG_SP_EL0, &sp);
  return sp;
}
void hvf_set_sp(vcpu_t *cpu, uint64_t sp) { hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_SP_EL0, sp); }
uint64_t hvf_pc(vcpu_t *cpu) {
  uint64_t pc;
  to_el1(cpu->id);
  hv_vcpu_get_sys_reg(cpu->id, HV_SYS_REG_ELR_EL1, &pc);
  return pc;
}
void hvf_set_pc(vcpu_t *cpu, uint64_t pc) {
  to_el1(cpu->id);
  hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_ELR_EL1, pc);
}
void hvf_set_pstate(vcpu_t *cpu, uint64_t pstate) {
  to_el1(cpu->id);
  hv_vcpu_set_sys_reg(cpu->id, HV_SYS_REG_SPSR_EL1, pstate & ~0xFull);
}

void hvf_set_fp(vcpu_t *cpu, uint64_t fpcr, uint64_t fpsr, const uint8_t q[32][16]) {
  hv_vcpu_set_reg(cpu->id, HV_REG_FPCR, fpcr);
  hv_vcpu_set_reg(cpu->id, HV_REG_FPSR, fpsr);
  for (int k = 0; k < 32; k++) {
    hv_simd_fp_uchar16_t v;
    memcpy(&v, q[k], 16);
    hv_vcpu_set_simd_fp_reg(cpu->id, HV_SIMD_FP_REG_Q0 + k, v);
  }
}

void hvf_get_call(vcpu_t *cpu, ctx_t *c) {
  if (!cpu->state) return;  // tests supply the context directly
  for (int k = 0; k < 9; k++) hv_vcpu_get_reg(cpu->id, HV_REG_X0 + k, &c->x[k]);
  hv_vcpu_get_reg(cpu->id, HV_REG_X29, &c->x[29]);  // (the frame record: SIGINFO's dump of a thread waiting here)
  hv_vcpu_get_reg(cpu->id, HV_REG_X30, &c->x[30]);
  hv_vcpu_get_sys_reg(cpu->id, HV_SYS_REG_SP_EL0, &c->sp);
  hv_vcpu_get_sys_reg(cpu->id, HV_SYS_REG_ELR_EL1, &c->pc);
}

void hvf_get_regs(vcpu_t *cpu, regs_t *r) {
  hv_vcpu_t c = cpu->id;
  to_el1(c);
  for (int k = 0; k < 31; k++) hv_vcpu_get_reg(c, HV_REG_X0 + k, &r->x[k]);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_SP_EL0, &r->sp);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_ELR_EL1, &r->pc);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_SPSR_EL1, &r->pstate);
  r->pstate &= ~(1ull << 21);  // (a step's: hvf_step sets it)
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_TPIDR_EL0, &r->tpidr);
  hv_vcpu_get_sys_reg(c, HV_SYS_REG_TPIDRRO_EL0, &r->tpidrro);
  hv_vcpu_get_reg(c, HV_REG_FPCR, &r->fpcr);
  hv_vcpu_get_reg(c, HV_REG_FPSR, &r->fpsr);
  for (int k = 0; k < 32; k++) { hv_simd_fp_uchar16_t v; hv_vcpu_get_simd_fp_reg(c, HV_SIMD_FP_REG_Q0 + k, &v); memcpy(r->q[k], &v, 16); }
}

// start (or restart) at EL0 with this state
void hvf_set_regs(vcpu_t *cpu, const regs_t *r) {
  hv_vcpu_t c = cpu->id;
  for (int k = 0; k < 31; k++) hv_vcpu_set_reg(c, HV_REG_X0 + k, r->x[k]);
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_SP_EL0, r->sp);
  hv_vcpu_set_reg(c, HV_REG_PC, r->pc);
  hv_vcpu_set_reg(c, HV_REG_CPSR, r->pstate & ~0xFull);  // EL0t
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_TPIDR_EL0, r->tpidr);
  hv_vcpu_set_sys_reg(c, HV_SYS_REG_TPIDRRO_EL0, r->tpidrro);
  hvf_set_fp(cpu, r->fpcr, r->fpsr, r->q);
}

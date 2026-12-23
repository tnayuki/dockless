// The translator (vcpu_bt.c, bt_translate.c): arm64 EL0 code run on the host thread, for Macs without
// Hypervisor.framework. Guest x0-x30 except x18 live in the same host registers while translated code
// runs. The host SP points at the vCPU's context (bt_ctx_t below), so every slot is an SP-relative load or
// store and no general register is stolen: guest SP and x18 live in the context. Memory accesses go
// through a software TLB over dockless's own page tables (guest RAM is one host region, pa_host).
#pragma once
#include "vm.h"

// Context layout, shared with the assembly in vcpu_bt.c and the code bt_translate.c emits.
#define BT_X(n) ((n) * 8)  // guest x0-x30 (x18's slot is where x18 lives; x15-x17 are the dispatcher's)
#define BT_SP 248
#define BT_PC 256
#define BT_NZCV 264
#define BT_FPCR 272
#define BT_FPSR 280
#define BT_TPIDR 288
#define BT_TPIDRRO 296
#define BT_POLL 304     // nonzero: leave at the next dispatch (a kick, or work for the host)
#define BT_REASON 312   // why translated code left (BT_EXIT_*)
#define BT_DISPATCH 320 // host address of bt_dispatch
#define BT_EXIT 328     // host address of bt_exit
#define BT_TLB 336      // the vCPU's software TLB
#define BT_FVA 344      // a memory exit's guest address
#define BT_FINFO 352    // a memory exit's size and kind; an exception's syndrome
#define BT_BOUNCE_VA 360  // an access crossing pages: its guest address while the bounce buffer holds it
#define BT_EXCL_VA 368  // the exclusive monitor: host address of the last load-exclusive, 0 none
#define BT_EXCL_V0 376
#define BT_EXCL_V1 384
#define BT_BOUNCE_ON 392  // nonzero: the bounce buffer holds BT_BOUNCE_VA's access (every address is some access's)
#define BT_SPILL 400    // 16 slots for temporaries
#define BT_BOUNCE 528   // 64 bytes
#define BT_HOST 592     // host x19-x30, d8-d15, sp, fpcr, fpsr
#define BT_Q 784        // guest q0-q31
#define BT_LINK 1296    // a direct exit not yet chained: its site (bt_chain), 0 none; nonzero past a stepped instruction
#define BT_WB_OLD 1304  // a bounced store's base register before its writeback (BT_MEM_WB)
#define BT_JC 2048      // jump cache: 16384 x {guest pc, host code}, by bt_jc_index
#define BT_JC_BITS 14
#define BT_JC_FOLD 14   // higher PC bits folded in: blocks at one page offset in different pages
#define BT_CTX_SIZE (BT_JC + (16 << BT_JC_BITS))

enum { BT_EXIT_MISS = 1, BT_EXIT_POLL, BT_EXIT_MEM, BT_EXIT_SVC, BT_EXIT_BRK, BT_EXIT_UNDEF, BT_EXIT_SYSREG, BT_EXIT_ICIVAU,
       BT_EXIT_BOUNCE_STORE, BT_EXIT_FAULT };

// A direct exit's site: "b +4" until chained to its target ("b target"), or "b +12" when the target is out
// of reach (straight to the dispatcher); either way one B replacing another, safe while other threads run it.
// An exit with guest x15-x17 still in their registers has a first site before it saves them: chained there
// to a block that starts at a higher address, straight to its fast entry. A loop must take some other way
// back, through a site after the save, into a block's entry with its POLL check. BT_LINK holds the site
// after the save, with bit 0 set when the first one is 12 bytes before it.
#define BT_SITE_OPEN 0x14000001u
#define BT_SITE_FAR 0x14000003u

// BT_FINFO of a memory exit: the access size, and what it needs
#define BT_MEM_WRITE (1u << 8)
#define BT_MEM_ALIGN (1u << 9)  // crossing a 16-byte granule faults (atomics, exclusives, ordered accesses)
#define BT_MEM_BOUNCE (1u << 10)  // may cross pages through the bounce buffer
#define BT_MEM_MISALIGNED (1u << 11)  // the alignment check failed
#define BT_MEM_SPALIGN (1u << 12)  // SP, the base, not 16-byte aligned (SCTLR_EL1.SA0, as Linux sets it)
#define BT_MEM_WB (1u << 13)  // a bounced store that wrote its base back: the register (bits 16-20) was BT_WB_OLD

#define BT_TLB_BITS 12
typedef struct { uint64_t rtag, addend, wtag, waddend; } bt_tlbe_t;  // tags: page number, ~0 none; each beside its addend (one ldp)
// the TLB entry of va: the page number's bits 12 on added in, so pages 16 MB apart (a stack's and a library's)
// do not collide. Added, not XORed: two neighbouring pages never share an entry (their indexes differ by 1 or
// 2), which the generated check relies on, since it compares the entry at the first byte's index with the page
// of the access's last byte.
static inline uint64_t bt_tlb_index(uint64_t va) {
  uint64_t p = va >> 12;
  return (p + (p >> 12)) & ((1u << BT_TLB_BITS) - 1);
}

typedef struct bt_cpu {
  uint8_t *ctx;  // BT_CTX_SIZE bytes, the host stack below it
  void *region;
  size_t region_size;
  bt_tlbe_t *tlb;
  mm_t *mm;
  uint64_t tlb_seen;  // flush generation it last synchronized with
  uint64_t jc_gen;    // its mm's translation generation in the jump cache
  int kicked;  // (these three: __atomic builtins)
  int in_code;  // in translated code, or reading guest memory for it: a flush waits for it
  int in_step;  // between the run loop's gate and the end of that pass: an arena flush waits for it
  vcpu_debug_t dbg;  // bt_debug's
  int nbreak, nwatch;  // of them in use
  int once;  // the next pass runs one instruction, its breakpoint and its accesses to watched pages checked already
  struct bt_cpu *next;  // every vCPU (bt_lock)
} bt_cpu_t;

#define CTX64(c, off) (*(uint64_t *)((c)->ctx + (off)))
// the jump cache slot of pc, as the dispatcher computes it
static inline uint64_t bt_jc_slot(uint64_t pc) { return BT_JC + 16 * (((pc ^ (pc >> BT_JC_FOLD)) >> 2) & ((1u << BT_JC_BITS) - 1)); }

#define BT_ONE 1ull
typedef struct bt_block {
  uint64_t pc;       // guest address of its first instruction; +1 (BT_ONE), a block of that instruction alone
  uint64_t pa;       // the physical page its code was read from
  void *code;
  uint32_t ninsns;
  uint32_t ncopied;  // natively copied instructions: where a host SIGILL maps back to the guest
  uint32_t *copied;  // host offset << 8 | guest instruction index
  uint32_t *copied_temps;  // each one's temporaries, spilled in order to BT_SPILL (5 bits each, 31 none)
  struct bt_block *hnext;  // hash chain in its mm
  struct bt_block *pnext;  // its page's blocks
  void *entry;             // where it is entered (after its poll stub); code is where its allocation starts
  void *fast;              // entered from a direct exit to a later block: no POLL check, x15-x17 as they are
  uint32_t **in;           // direct exits chained to it: unchained when it goes
  uint32_t nin, capin;
} bt_block_t;

typedef struct bt_mm {
  pthread_mutex_t lock;
  mm_t *m;
  struct bt_mm *next;  // every address space's (vcpu_bt.c's mms_lock)
  bt_block_t **hash;
  size_t nhash, nblocks;
  uint64_t gen;  // bumped when blocks go away: jump caches drop their entries
  struct { uint64_t gen, lo, hi; } dropped[16];  // (lock) the pages each generation took, by gen % 16
  struct bt_page { uint64_t page; bt_block_t *blocks; } *pages;  // sorted: guest pages holding translated code
  size_t npages, cappages;
  uint64_t *breaks;  // where a task of it has a breakpoint: no block goes past one or, but for one of BT_ONE, starts at one
  int nbreaks;
  // those pages by the physical page their code came from: an ic ivau through another mapping of it (a JIT's
  // writable alias) drops them too, as the hardware's physically indexed instruction cache would
  struct bt_alias { uint64_t pa, page; struct bt_alias *next; } *alias[1024];
} bt_mm_t;

// bt_translate.c
// The block at pc (+BT_ONE: one instruction, for a step) translated into the arena: NULL with *esr and *far set for an instruction abort.
bt_block_t *bt_translate(mm_t *m, uint64_t pc, uint64_t *esr, uint64_t *far);
uint64_t bt_ctr_el0(void);

// vcpu_bt.c
void *bt_code_alloc(size_t n, bt_block_t *b);  // arena space for b's code, b recorded for host faults
int bt_break_at(const bt_mm_t *b, uint64_t pc);  // (b->lock)
uint64_t bt_walk(mm_t *m, uint64_t va);  // the leaf entry for EL0, 0 none
extern void bt_dispatch(void);
extern void bt_exit(void);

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
#define BT_FINFO 352    // an exception's syndrome
#define BT_MEM 360      // a memory exit's bt_mem_t
#define BT_EXCL_VA 368  // the exclusive monitor: host address of the last load-exclusive, 0 none
#define BT_EXCL_V0 376
#define BT_EXCL_V1 384
#define BT_MEMX 392     // host address of bt_memx
#define BT_SPILL 400    // 16 slots for temporaries
#define BT_BOUNCE 528   // 64 bytes: an access crossing pages, on its way between them and the registers
#define BT_HOST 592     // host x19-x30, d8-d15, sp, fpcr, fpsr
#define BT_Q 784        // guest q0-q31
#define BT_LINK 1296    // a direct exit not yet chained: its site (bt_chain), 0 none; nonzero past a stepped instruction
#define BT_STOREX 1304  // host address of bt_storex
#define BT_RESUME 1312  // the host address bt_resume goes to
#define BT_NOSPLIT 1320  // nonzero: misaligned ordered accesses are the engine's too (bt_split_lock)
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

// What the run loop needs to know of an access that came to it. In the code, after the branch out. BT_FVA has the
// guest address, and the registers in temps their guest values in BT_SPILL.
typedef struct {
  uint32_t info;   // BT_MEM_*, the access size in the low byte
  uint32_t temps;  // 5 bits each, 31 none
  uint32_t pc[2];
  uint32_t stored;  // a store run on the bounce buffer: where it goes on, in words from here
} bt_mem_t;
#define BT_MEM_BACK 5   // in words from the bt_mem_t: makes the access
#define BT_MEM_CROSS 8  // makes it on the bounce buffer
#define BT_MEM_WRITE (1u << 8)
#define BT_MEM_ALIGN (1u << 9)  // crossing a 16-byte granule faults (atomics, exclusives, ordered accesses)
#define BT_MEM_BOUNCE (1u << 10)  // may cross pages through the bounce buffer
#define BT_MEM_SPBASE (1u << 12)  // its base is SP, which must be 16-byte aligned (SCTLR_EL1.SA0, as Linux sets it)
#define BT_MEM_WB (1u << 13)  // it writes its base back: the register in bits 16-20
#define BT_MEM_SPLIT (1u << 14)  // misaligned, it is made in the translated code if its page is in the TLB and BT_NOSPLIT 0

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
  uint64_t mm_id;  // the bt_mm_t whose TLB and jump cache it has, also as a spare
  uint64_t tlb_seen;  // flush generation it last synchronized with
  uint64_t jc_gen;    // its mm's translation generation in the jump cache
  int kicked;  // (these three: __atomic builtins)
  int in_code;  // in translated code, or reading guest memory for it: a flush waits for it
  int in_step;  // between the run loop's gate and the end of that pass: an arena flush waits for it
  vcpu_debug_t dbg;  // bt_debug's
  int nbreak, nwatch;  // of them in use
  uint64_t wb_old;  // a store on the bounce buffer: its base register before the writeback
  int once;  // the next pass runs one instruction, its breakpoint and its accesses to watched pages checked already
  struct bt_cpu *next;  // every vCPU (bt_lock)
} bt_cpu_t;

#define CTX64(c, off) (*(uint64_t *)((c)->ctx + (off)))
// the jump cache slot of pc, as the dispatcher computes it
static inline uint64_t bt_jc_slot(uint64_t pc) { return BT_JC + 16 * (((pc ^ (pc >> BT_JC_FOLD)) >> 2) & ((1u << BT_JC_BITS) - 1)); }

#define BT_ONE 1ull
#define BT_DROPS 1024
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
  uint64_t id;  // no other address space's, ever
  struct bt_mm *next;  // every address space's (vcpu_bt.c's mms_lock)
  // Read without the lock too (find): a table outgrown stays until the address space goes, and a block until the
  // arena is flushed, no vCPU looking.
  struct bt_hash { size_t n; struct bt_hash *old; bt_block_t *slot[]; } *hash;
  size_t nblocks;
  uint64_t seq;  // bumped at each invalidation, whatever it took: a translation made meanwhile may be of the old code
  uint64_t gen;  // bumped when blocks go away: jump caches drop their entries
  struct { uint64_t lo, hi; } dropped[BT_DROPS];  // (lock) where the blocks each generation took started, first to last, by gen % BT_DROPS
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
// breaks: it ends before any breakpoint (the mm's lock held, for their list).
bt_block_t *bt_translate(mm_t *m, uint64_t pc, int breaks, uint64_t *esr, uint64_t *far);
uint64_t bt_ctr_el0(void);

// vcpu_bt.c
void *bt_code_alloc(size_t n, bt_block_t *b);  // arena space for b's code, b recorded for host faults
int bt_break_at(const bt_mm_t *b, uint64_t pc);  // (b->lock)
uint64_t bt_walk(mm_t *m, uint64_t va);  // the leaf entry for EL0, 0 none
extern void bt_dispatch(void);
extern void bt_exit(void);

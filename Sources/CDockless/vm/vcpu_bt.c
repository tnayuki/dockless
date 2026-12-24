// The translator's runtime (bt.h): vcpu.h for Macs without Hypervisor.framework. Guest code runs on the task's
// own host thread, translated a block at a time (bt_translate.c), entering through bt_enter and leaving
// through bt_exit with a reason the run loop below turns into the exits vcpu.h describes.
#include "bt.h"
#include "vcpu_backends.h"
#include <signal.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <libkern/OSCacheControl.h>

#define S_(x) #x
#define S(x) S_(x)

// host callee-saved state into the context, SP onto the context, the guest's registers loaded but x15-x17
#define ENTER \
  "add x9, x0, #" S(BT_HOST) "\n" \
  "stp x19, x20, [x9]\n" \
  "stp x21, x22, [x9, #16]\n" \
  "stp x23, x24, [x9, #32]\n" \
  "stp x25, x26, [x9, #48]\n" \
  "stp x27, x28, [x9, #64]\n" \
  "stp x29, x30, [x9, #80]\n" \
  "stp d8, d9, [x9, #96]\n" \
  "stp d10, d11, [x9, #112]\n" \
  "stp d12, d13, [x9, #128]\n" \
  "stp d14, d15, [x9, #144]\n" \
  "mov x1, sp\nstr x1, [x9, #160]\n" \
  "mrs x1, fpcr\nstr x1, [x9, #168]\n" \
  "mrs x1, fpsr\nstr x1, [x9, #176]\n" \
  "mov sp, x0\n" \
  "add x1, sp, #" S(BT_Q) "\n" \
  "ldp q0, q1, [x1, #0]\nldp q2, q3, [x1, #32]\nldp q4, q5, [x1, #64]\nldp q6, q7, [x1, #96]\n" \
  "ldp q8, q9, [x1, #128]\nldp q10, q11, [x1, #160]\nldp q12, q13, [x1, #192]\nldp q14, q15, [x1, #224]\n" \
  "ldp q16, q17, [x1, #256]\nldp q18, q19, [x1, #288]\nldp q20, q21, [x1, #320]\nldp q22, q23, [x1, #352]\n" \
  "ldp q24, q25, [x1, #384]\nldp q26, q27, [x1, #416]\nldp q28, q29, [x1, #448]\nldp q30, q31, [x1, #480]\n" \
  "ldr x1, [sp, #" S(BT_FPCR) "]\nmsr fpcr, x1\n" \
  "ldr x1, [sp, #" S(BT_FPSR) "]\nmsr fpsr, x1\n" \
  "ldr x1, [sp, #" S(BT_NZCV) "]\nmsr nzcv, x1\n" \
  "isb\n" \
  "ldp x0, x1, [sp, #0]\nldp x2, x3, [sp, #16]\nldp x4, x5, [sp, #32]\nldp x6, x7, [sp, #48]\n" \
  "ldp x8, x9, [sp, #64]\nldp x10, x11, [sp, #80]\nldp x12, x13, [sp, #96]\nldr x14, [sp, #112]\n" \
  "ldp x19, x20, [sp, #152]\nldp x21, x22, [sp, #168]\nldp x23, x24, [sp, #184]\nldp x25, x26, [sp, #200]\n" \
  "ldp x27, x28, [sp, #216]\nldp x29, x30, [sp, #232]\n"

// bt_enter(ctx): in at the guest PC, through the dispatcher. bt_resume(ctx): back in after a memory exit, at BT_RESUME.
// bt_exit: the guest's registers saved, the host's back, the reason returned.
__asm__(
    ".text\n.p2align 2\n"
    ".globl _bt_resume\n_bt_resume:\n"
    ENTER
    "ldr x16, [sp, #" S(BT_RESUME) "]\n"
    "br x16\n"
    // out of a memory access, x15-x17 saved, x16 its bt_mem_t
    ".globl _bt_storex\n_bt_storex:\n"
    "mov x17, #9\nb 4f\n"  // BT_EXIT_BOUNCE_STORE
    ".globl _bt_memx\n_bt_memx:\n"
    "mov x17, #3\n"  // BT_EXIT_MEM
    "4: str x16, [sp, #" S(BT_MEM) "]\n"
    "str x17, [sp, #" S(BT_REASON) "]\n"
    "b _bt_exit\n"
    ".globl _bt_enter\n_bt_enter:\n"
    ENTER
    "ldr x16, [sp, #" S(BT_PC) "]\n"
    // the dispatcher: x16 the guest PC, guest x15-x17 in the context
    ".globl _bt_dispatch\n_bt_dispatch:\n"
    "ldr x17, [sp, #" S(BT_POLL) "]\n"
    "cbnz x17, 1f\n"
    "ldr x17, [sp, #" S(BT_LINK) "]\n"  // (a direct exit to chain: the run loop's)
    "cbnz x17, 2f\n"
    "eor x15, x16, x16, lsr #" S(BT_JC_FOLD) "\n"
    "ubfx x15, x15, #2, #" S(BT_JC_BITS) "\n"
    "add x15, sp, x15, uxtx #4\n"
    "add x15, x15, #" S(BT_JC) "\n"
    "ldp x17, x15, [x15]\n"
    "eor x17, x17, x16\n"
    "cbnz x17, 2f\n"
    "br x15\n"
    "1: mov x17, #2\nb 3f\n"  // BT_EXIT_POLL
    // (also where an emptied jump cache entry leads: its PC field 1 is a branch target too, if a misaligned one)
    ".globl _bt_miss\n_bt_miss:\n"
    "2: mov x17, #1\n"  // BT_EXIT_MISS
    "3: str x16, [sp, #" S(BT_PC) "]\n"
    "str x17, [sp, #" S(BT_REASON) "]\n"
    ".globl _bt_exit\n_bt_exit:\n"
    "stp x0, x1, [sp, #0]\nstp x2, x3, [sp, #16]\nstp x4, x5, [sp, #32]\nstp x6, x7, [sp, #48]\n"
    "stp x8, x9, [sp, #64]\nstp x10, x11, [sp, #80]\nstp x12, x13, [sp, #96]\nstr x14, [sp, #112]\n"
    "stp x19, x20, [sp, #152]\nstp x21, x22, [sp, #168]\nstp x23, x24, [sp, #184]\nstp x25, x26, [sp, #200]\n"
    "stp x27, x28, [sp, #216]\nstp x29, x30, [sp, #232]\n"
    "mrs x0, nzcv\nstr x0, [sp, #" S(BT_NZCV) "]\n"
    "mrs x0, fpcr\nstr x0, [sp, #" S(BT_FPCR) "]\n"
    "mrs x0, fpsr\nstr x0, [sp, #" S(BT_FPSR) "]\n"
    "add x1, sp, #" S(BT_Q) "\n"
    "stp q0, q1, [x1, #0]\nstp q2, q3, [x1, #32]\nstp q4, q5, [x1, #64]\nstp q6, q7, [x1, #96]\n"
    "stp q8, q9, [x1, #128]\nstp q10, q11, [x1, #160]\nstp q12, q13, [x1, #192]\nstp q14, q15, [x1, #224]\n"
    "stp q16, q17, [x1, #256]\nstp q18, q19, [x1, #288]\nstp q20, q21, [x1, #320]\nstp q22, q23, [x1, #352]\n"
    "stp q24, q25, [x1, #384]\nstp q26, q27, [x1, #416]\nstp q28, q29, [x1, #448]\nstp q30, q31, [x1, #480]\n"
    // (a host fault in translated code resumes here, the guest's state saved by the handler)
    ".globl _bt_exit_restore\n_bt_exit_restore:\n"
    "mov x0, sp\n"
    "add x9, x0, #" S(BT_HOST) "\n"
    "ldr x1, [x9, #168]\nmsr fpcr, x1\n"
    "ldr x1, [x9, #176]\nmsr fpsr, x1\n"
    "ldr x1, [x9, #160]\nmov sp, x1\n"
    "ldp x19, x20, [x9]\n"
    "ldp x21, x22, [x9, #16]\n"
    "ldp x23, x24, [x9, #32]\n"
    "ldp x25, x26, [x9, #48]\n"
    "ldp x27, x28, [x9, #64]\n"
    "ldp x29, x30, [x9, #80]\n"
    "ldp d8, d9, [x9, #96]\n"
    "ldp d10, d11, [x9, #112]\n"
    "ldp d12, d13, [x9, #128]\n"
    "ldp d14, d15, [x9, #144]\n"
    "ldr x0, [x0, #" S(BT_REASON) "]\n"
    "ret\n");
uint64_t bt_enter(uint8_t *ctx);
uint64_t bt_resume(uint8_t *ctx);
extern void bt_exit_restore(void), bt_miss(void), bt_memx(void), bt_storex(void);
_Static_assert(BT_EXIT_MEM == 3 && BT_EXIT_BOUNCE_STORE == 9, "bt_memx, bt_storex");

static pthread_mutex_t bt_lock = PTHREAD_MUTEX_INITIALIZER;
static bt_cpu_t *cpus, *spare;  // contexts are never freed: a late kick finds memory, at worst another task's
static __thread bt_cpu_t *bt_self;
static uint64_t no_split_new;  // (bt_lock) a new vCPU's BT_NOSPLIT

// ---- the code arena: one MAP_JIT region, written with this thread's JIT protection lifted

// When it runs low the whole translation cache goes at once (arena_flush), every vCPU out of it.
static size_t arena_size = 1ull << 30;  // (DOCKLESS_BT_ARENA_MB: a small one, for the tests)
static uint8_t *arena;
static size_t arena_used;
static int arena_low;  // (__atomic) past its last eighth: flushed at the next pass of any run loop
static struct { uintptr_t start; bt_block_t *b; } *notes;
static size_t nnotes, capnotes;
static size_t nnotes_pub;

void *bt_code_alloc(size_t n, bt_block_t *b) {
  pthread_mutex_lock(&bt_lock);
  n = (n + 15) & ~15ul;
  if (arena_used + n > arena_size) DIE("bt: the translation arena is full");  // (its last eighth taken in one pass)
  void *p = arena + arena_used;
  arena_used += n;
  if (arena_used > arena_size - arena_size / 8) __atomic_store_n(&arena_low, 1, __ATOMIC_SEQ_CST);
  if (nnotes == capnotes) {
    // (grown into a new array: a handler may be reading the old one, which stays)
    size_t cap = capnotes ? capnotes * 2 : 65536;
    void *nn = malloc(cap * sizeof *notes);
    if (nnotes) memcpy(nn, notes, nnotes * sizeof *notes);
    notes = nn;
    capnotes = cap;
  }
  notes[nnotes].start = (uintptr_t)p;
  notes[nnotes].b = b;
  nnotes++;
  __atomic_store_n(&nnotes_pub, nnotes, __ATOMIC_RELEASE);
  pthread_mutex_unlock(&bt_lock);
  return p;
}

static bt_block_t *block_at(uintptr_t pc) {
  size_t n = __atomic_load_n(&nnotes_pub, __ATOMIC_ACQUIRE), lo = 0, hi = n;
  if (!n || pc < notes[0].start) return NULL;
  while (hi - lo > 1) {
    size_t mid = (lo + hi) / 2;
    if (notes[mid].start <= pc) lo = mid; else hi = mid;
  }
  return notes[lo].b;
}

// ---- page tables, as the MMU walks them for EL0

// the level 3 entry for va as it stands, 0 when a table above it is missing
static uint64_t walk_leaf(mm_t *m, uint64_t va) {
  if (va >= VA_SIZE) return 0;
  uint64_t t = m->root;
  for (int l = 0; l < 4; l++) {
    if (t < RAM_IPA || t >= RAM_IPA + RAM_SIZE) return 0;
    uint64_t e = __atomic_load_n((uint64_t *)pa_host(t) + ((va >> (39 - 9 * l)) & 511), __ATOMIC_ACQUIRE);
    if (l == 3) return e;
    if ((e & 3) != 3) return 0;
    t = e & PTE_ADDR;
  }
  return 0;
}

uint64_t bt_walk(mm_t *m, uint64_t va) {
  uint64_t e = walk_leaf(m, va);
  return (e & 3) == 3 && (e & PTE_AF) && (e & PTE_AP_EL0) ? e : 0;
}

static int ipa_ok(uint64_t pa) {
  return (pa >= RAM_IPA && pa < RAM_IPA + RAM_SIZE) || (pa >= LAY_IPA && pa < LAY_IPA + LAY_SIZE);
}

static uint64_t n_jcclear, n_tlbclear, n_drop, n_arena;
static void tlb_clear(bt_cpu_t *c) {
  __atomic_add_fetch(&n_tlbclear, 1, __ATOMIC_RELAXED);
  memset(c->tlb, 0xFF, sizeof(bt_tlbe_t) << BT_TLB_BITS);
}
// an entry no aligned PC matches; a branch to PC 1 that does finds the miss exit, which faults it
static void jc_empty(bt_cpu_t *c, int k) {
  CTX64(c, BT_JC + 16 * k) = 1;
  CTX64(c, BT_JC + 16 * k + 8) = (uint64_t)(uintptr_t)bt_miss;
}
static void jc_clear(bt_cpu_t *c) {
  __atomic_add_fetch(&n_jcclear, 1, __ATOMIC_RELAXED);
  for (int k = 0; k < 1 << BT_JC_BITS; k++) jc_empty(c, k);
}

// the entry for va: 0 when filled, else the fault status (DFSC)
static int tlb_fill(bt_cpu_t *c, uint64_t va, int write) {
  uint64_t e = walk_leaf(c->mm, va);  // (the fault status as the MMU gives it, level 3)
  if ((e & 3) != 3) return 0x07;
  if (!(e & PTE_AF)) return 0x0B;
  if (!(e & PTE_AP_EL0)) return 0x0F;
  uint64_t pa = e & PTE_ADDR;
  if (!ipa_ok(pa)) return 0x07;
  int writable = !(e & PTE_AP_RO) && !is_lay(pa);
  if (write && !writable) return 0x0F;
  bt_tlbe_t *t = &c->tlb[bt_tlb_index(va)];
  t->rtag = va >> 12;
  t->wtag = writable ? va >> 12 : ~0ull;
  t->addend = t->waddend = (uint64_t)(uintptr_t)pa_host(pa) - (va & ~(PG - 1));
  return 0;
}

// ---- translated blocks of an address space

// (lock order: mms_lock, then a bt_mm's lock, then bt_lock)
static pthread_mutex_t mms_lock = PTHREAD_MUTEX_INITIALIZER;
static bt_mm_t *mms;

static bt_mm_t *bt_mm(mm_t *m) {
  if (m->bt) return m->bt;
  pthread_mutex_lock(&mms_lock);
  if (!m->bt) {
    bt_mm_t *b = calloc(1, sizeof *b);
    pthread_mutex_init(&b->lock, NULL);
    b->hash = calloc(1, sizeof *b->hash + 4096 * sizeof *b->hash->slot);
    b->hash->n = 4096;
    b->gen = 1;
    b->m = m;
    static uint64_t ids;
    b->id = ++ids;
    b->next = mms;
    mms = b;
    __atomic_store_n(&m->bt, b, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&mms_lock);
  return m->bt;
}

static size_t page_find(bt_mm_t *b, uint64_t page) {
  size_t lo = 0, hi = b->npages;
  while (lo < hi) { size_t mid = (lo + hi) / 2; if (b->pages[mid].page < page) lo = mid + 1; else hi = mid; }
  return lo;
}

static bt_block_t **hash_slot(struct bt_hash *h, uint64_t pc) { return &h->slot[(pc >> 2) & (h->n - 1)]; }

// The block at pc. Without the lock it may miss one, being moved to a larger table, or find one just dropped. That is
// one the vCPU could have entered before: its jump cache loses it with the drop's generation, not seen yet.
static bt_block_t *find(bt_mm_t *b, uint64_t pc) {
  bt_block_t *x = __atomic_load_n(hash_slot(__atomic_load_n(&b->hash, __ATOMIC_ACQUIRE), pc), __ATOMIC_ACQUIRE);
  while (x && x->pc != pc) x = __atomic_load_n(&x->hnext, __ATOMIC_ACQUIRE);
  return x;
}

int bt_break_at(const bt_mm_t *b, uint64_t pc) {
  for (int k = 0; k < b->nbreaks; k++) if (b->breaks[k] == pc) return 1;
  return 0;
}

static struct bt_alias **alias_slot(bt_mm_t *b, uint64_t pa) { return &b->alias[(pa >> 12) & 1023]; }
static void alias_add(bt_mm_t *b, uint64_t pa, uint64_t page) {
  for (struct bt_alias *a = *alias_slot(b, pa); a; a = a->next) if (a->pa == pa && a->page == page) return;
  struct bt_alias *a = malloc(sizeof *a);
  a->pa = pa;
  a->page = page;
  a->next = *alias_slot(b, pa);
  *alias_slot(b, pa) = a;
}
static void alias_remove(bt_mm_t *b, uint64_t pa, uint64_t page) {
  for (struct bt_alias **pp = alias_slot(b, pa); *pp; pp = &(*pp)->next)
    if ((*pp)->pa == pa && (*pp)->page == page) { struct bt_alias *a = *pp; *pp = a->next; free(a); return; }
}

static void insert_locked(bt_mm_t *b, bt_block_t *x) {
  if (b->nblocks >= b->hash->n * 2) {
    struct bt_hash *o = b->hash, *h = calloc(1, sizeof *h + o->n * 4 * sizeof *h->slot);
    h->n = o->n * 4;
    h->old = o;
    for (size_t k = 0; k < o->n; k++)
      for (bt_block_t *y = o->slot[k], *nx; y; y = nx) {
        nx = y->hnext;
        __atomic_store_n(&y->hnext, *hash_slot(h, y->pc), __ATOMIC_RELEASE);
        *hash_slot(h, y->pc) = y;
      }
    __atomic_store_n(&b->hash, h, __ATOMIC_RELEASE);
  }
  bt_block_t **slot = hash_slot(b->hash, x->pc);
  x->hnext = *slot;
  __atomic_store_n(slot, x, __ATOMIC_RELEASE);
  b->nblocks++;
  uint64_t page = x->pc >> 12;
  size_t i = page_find(b, page);
  if (i == b->npages || b->pages[i].page != page) {
    if (b->npages == b->cappages) { b->cappages = b->cappages ? b->cappages * 2 : 256; b->pages = realloc(b->pages, b->cappages * sizeof *b->pages); }
    memmove(b->pages + i + 1, b->pages + i, (b->npages - i) * sizeof *b->pages);
    b->pages[i].page = page;
    b->pages[i].blocks = NULL;
    b->npages++;
  }
  alias_add(b, x->pa, page);
  x->pnext = b->pages[i].blocks;
  b->pages[i].blocks = x;
}

// The breakpoints of m's tasks (bt_debug has this vCPU's own). Blocks end before each and none starts there, so a
// task comes to one through a miss, which sees whether it is its own (bt_pass). The rest of the block at one that
// goes away stays cut in two.
void bt_breaks(mm_t *m, const uint64_t *pc, int n) {
  bt_mm_t *b = bt_mm(m);
  uint64_t *now = malloc((size_t)(n ? n : 1) * sizeof *now);
  memcpy(now, pc, (size_t)n * sizeof *now);
  pthread_mutex_lock(&b->lock);
  free(b->breaks);
  b->breaks = now;
  b->nbreaks = n;
  pthread_mutex_unlock(&b->lock);
  for (int k = 0; k < n; k++) bt_mm_invalidate(m, pc[k], pc[k] + 4);
}

static void poke_mm(mm_t *m) {
  pthread_mutex_lock(&bt_lock);
  for (bt_cpu_t *c = cpus; c; c = c->next)
    if (c->mm == m) __atomic_store_n(&CTX64(c, BT_POLL), 1, __ATOMIC_SEQ_CST);
  pthread_mutex_unlock(&bt_lock);
}

static void site_write(uint32_t *site, uint32_t w) {
  pthread_jit_write_protect_np(0);
  __atomic_store_n(site, w, __ATOMIC_RELEASE);
  pthread_jit_write_protect_np(1);
  sys_icache_invalidate(site, 4);
}

// a direct exit's site straight to x (b->lock): or, out of a branch's reach, straight to the dispatcher.
// link: BT_LINK, the site after the save and whether one before it can skip the save and x's POLL check
static void chain_locked(uint64_t link, bt_block_t *x) {
  uint32_t *site = (uint32_t *)(uintptr_t)(link & ~3ull);
  bt_block_t *from = (link & 1) ? block_at((uintptr_t)site) : NULL;
  if (from && x->pc > from->pc) {
    uint32_t *first = site - 3;
    int64_t d = (int64_t)((uintptr_t)x->fast - (uintptr_t)first);
    if (d >= -(1ll << 27) && d < (1ll << 27)) {
      if (x->nin == x->capin) { x->capin = x->capin ? x->capin * 2 : 4; x->in = realloc(x->in, x->capin * sizeof *x->in); }
      x->in[x->nin++] = first;
      site_write(first, 0x14000000u | ((uint32_t)(d >> 2) & 0x3FFFFFF));
      return;
    }
  }
  int64_t d = (int64_t)((uintptr_t)x->entry - (uintptr_t)site);
  if (d < -(1ll << 27) || d >= (1ll << 27)) { site_write(site, BT_SITE_FAR); return; }
  if (x->nin == x->capin) { x->capin = x->capin ? x->capin * 2 : 4; x->in = realloc(x->in, x->capin * sizeof *x->in); }
  x->in[x->nin++] = site;
  site_write(site, 0x14000000u | ((uint32_t)(d >> 2) & 0x3FFFFFF));
}

// the blocks with code in [start, end) go; vCPUs running the address space refill their jump caches
void bt_mm_invalidate(mm_t *m, uint64_t start, uint64_t end) {
  bt_mm_t *b = __atomic_load_n(&m->bt, __ATOMIC_ACQUIRE);
  if (!b || start >= end) return;
  pthread_mutex_lock(&b->lock);
  b->seq++;
  uint64_t lo = ~0ull, hi = 0;
  size_t i = page_find(b, start >> 12), kept = i, j = i;
  for (; j < b->npages && b->pages[j].page <= (end - 1) >> 12; j++) {
    struct bt_page p = b->pages[j];
    bt_block_t *gone = NULL;
    for (bt_block_t **pp = &p.blocks, *x; (x = *pp);) {  // (a block lies within its page)
      uint64_t pc = x->pc & ~BT_ONE;
      if (pc >= end || pc + 4 * (uint64_t)x->ninsns <= start) { pp = &x->pnext; continue; }
      *pp = x->pnext;
      x->pnext = gone;
      gone = x;
    }
    for (bt_block_t *x = gone; x; x = x->pnext) {  // (the block itself stays: code may still run it)
      const bt_block_t *y = p.blocks;
      while (y && y->pa != x->pa) y = y->pnext;
      if (!y) alias_remove(b, x->pa, p.page);
      bt_block_t **pp = hash_slot(b->hash, x->pc);
      while (*pp != x) pp = &(*pp)->hnext;
      __atomic_store_n(pp, x->hnext, __ATOMIC_RELEASE);
      b->nblocks--;
      for (uint32_t k = 0; k < x->nin; k++) site_write(x->in[k], BT_SITE_OPEN);  // (no exit jumps to it any more)
      x->nin = 0;
      uint64_t pc = x->pc & ~BT_ONE;
      if (pc < lo) lo = pc;
      if (pc > hi) hi = pc;
    }
    if (p.blocks) b->pages[kept++] = p;
  }
  if (kept != j) memmove(b->pages + kept, b->pages + j, (b->npages - j) * sizeof *b->pages);
  b->npages -= j - kept;
  if (lo > hi) { pthread_mutex_unlock(&b->lock); return; }
  uint64_t g = b->gen + 1;
  b->dropped[g % BT_DROPS].lo = lo;
  b->dropped[g % BT_DROPS].hi = hi;
  __atomic_store_n(&b->gen, g, __ATOMIC_SEQ_CST);
  __atomic_add_fetch(&n_drop, 1, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&b->lock);
  poke_mm(m);
}

static void alias_free(bt_mm_t *b) {
  for (int k = 0; k < 1024; k++) {
    for (struct bt_alias *a = b->alias[k], *n; a; a = n) { n = a->next; free(a); }
    b->alias[k] = NULL;
  }
}

void bt_mm_destroy(mm_t *m) {
  pthread_mutex_lock(&mms_lock);
  bt_mm_t *b = m->bt;
  if (!b) { pthread_mutex_unlock(&mms_lock); return; }
  for (bt_mm_t **pp = &mms; *pp; pp = &(*pp)->next) if (*pp == b) { *pp = b->next; break; }
  m->bt = NULL;
  pthread_mutex_unlock(&mms_lock);
  for (struct bt_hash *h = b->hash, *o; h; h = o) { o = h->old; free(h); }
  free(b->pages);
  free(b->breaks);
  alias_free(b);
  pthread_mutex_destroy(&b->lock);
  free(b);  // (its blocks stay until the arena is flushed: a stale note maps host faults, the arena holds their code)
}

// The arena low: every vCPU held at the run loop's gate, out of translated code, while every block of every
// address space goes and the arena starts again. Jump caches empty themselves by generation.
static int gate_closed;  // (__atomic)
static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_open = PTHREAD_COND_INITIALIZER;

static void arena_flush(void) {
  pthread_mutex_lock(&bt_lock);
  for (bt_cpu_t *c = cpus; c; c = c->next) __atomic_store_n(&CTX64(c, BT_POLL), 1, __ATOMIC_SEQ_CST);
  pthread_mutex_unlock(&bt_lock);
  for (;;) {  // (a pass under way may still take bt_lock, to allocate: not held while waiting)
    int busy = 0;
    pthread_mutex_lock(&bt_lock);
    for (bt_cpu_t *c = cpus; c && !busy; c = c->next) busy = __atomic_load_n(&c->in_step, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&bt_lock);
    if (!busy) break;
    sched_yield();
  }
  pthread_mutex_lock(&mms_lock);
  for (bt_mm_t *b = mms; b; b = b->next) {
    pthread_mutex_lock(&b->lock);
    memset(b->hash->slot, 0, b->hash->n * sizeof *b->hash->slot);
    b->seq++;
    b->nblocks = b->npages = 0;
    alias_free(b);
    uint64_t g = b->gen + 1;
    b->dropped[g % BT_DROPS].lo = 0;
    b->dropped[g % BT_DROPS].hi = ~0ull;
    __atomic_store_n(&b->gen, g, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&b->lock);
  }
  pthread_mutex_lock(&bt_lock);
  for (size_t k = 0; k < nnotes; k++) {
    bt_block_t *x = notes[k].b;
    free(x->copied);
    free(x->in);
    free(x);
  }
  __atomic_store_n(&nnotes_pub, 0, __ATOMIC_RELEASE);
  nnotes = 0;
  arena_used = 0;
  __atomic_store_n(&arena_low, 0, __ATOMIC_SEQ_CST);
  __atomic_add_fetch(&n_arena, 1, __ATOMIC_RELAXED);
  pthread_mutex_unlock(&bt_lock);
  pthread_mutex_unlock(&mms_lock);
}

// a pass of the run loop begins: after an arena flush, when one is wanted or under way
static void gate_enter(bt_cpu_t *c) {
  for (;;) {
    __atomic_store_n(&c->in_step, 1, __ATOMIC_SEQ_CST);
    if (!__atomic_load_n(&gate_closed, __ATOMIC_SEQ_CST) && !__atomic_load_n(&arena_low, __ATOMIC_SEQ_CST)) return;
    __atomic_store_n(&c->in_step, 0, __ATOMIC_SEQ_CST);
    pthread_mutex_lock(&gate_lock);
    if (!gate_closed && __atomic_load_n(&arena_low, __ATOMIC_SEQ_CST)) {
      __atomic_store_n(&gate_closed, 1, __ATOMIC_SEQ_CST);
      pthread_mutex_unlock(&gate_lock);
      arena_flush();
      pthread_mutex_lock(&gate_lock);
      __atomic_store_n(&gate_closed, 0, __ATOMIC_SEQ_CST);
      pthread_cond_broadcast(&gate_open);
    } else
      while (gate_closed) pthread_cond_wait(&gate_open, &gate_lock);
    pthread_mutex_unlock(&gate_lock);
  }
}

// ---- TLB flushes across vCPUs (memory.c's generations)

static void flush_progress(void) {
  uint64_t min = tlb_flush_current();
  pthread_mutex_lock(&bt_lock);
  for (bt_cpu_t *c = cpus; c; c = c->next)
    if (__atomic_load_n(&c->in_code, __ATOMIC_SEQ_CST) && c->tlb_seen < min) min = c->tlb_seen;
  pthread_mutex_unlock(&bt_lock);
  tlb_flush_done(min);
}

// each flush's range, by generation, for the vCPUs that take it in later: [0, ~0) all of them. A slot is
// written after its generation is issued, and may be written again 64 generations on: a reader that finds
// another generation there before or after reading the range clears its whole TLB instead.
#define RING 64
static struct { uint64_t gen, lo, hi; } ring[RING];

static void ring_put(uint64_t g, uint64_t lo, uint64_t hi) {
  __atomic_store_n(&ring[g % RING].gen, 0, __ATOMIC_SEQ_CST);
  __atomic_store_n(&ring[g % RING].lo, lo, __ATOMIC_RELAXED);
  __atomic_store_n(&ring[g % RING].hi, hi, __ATOMIC_RELAXED);
  __atomic_store_n(&ring[g % RING].gen, g, __ATOMIC_RELEASE);
}

// the entries of [lo, hi) gone, or all of them for a wide range
static void tlb_drop(bt_cpu_t *c, uint64_t lo, uint64_t hi) {
  if (hi <= lo || hi - lo > 256 * PG) { tlb_clear(c); return; }
  for (uint64_t p = lo >> 12; p <= (hi - 1) >> 12; p++) {
    bt_tlbe_t *t = &c->tlb[bt_tlb_index(p << 12)];
    if (t->rtag == p) t->rtag = t->wtag = ~0ull;
  }
}

// every flush up to generation g taken in
static void tlb_catch_up(bt_cpu_t *c, uint64_t g) {
  if (g - c->tlb_seen > RING / 2) tlb_clear(c);
  else
    for (uint64_t k = c->tlb_seen + 1; k <= g; k++) {
      uint64_t g1 = __atomic_load_n(&ring[k % RING].gen, __ATOMIC_ACQUIRE);
      uint64_t lo = __atomic_load_n(&ring[k % RING].lo, __ATOMIC_RELAXED), hi = __atomic_load_n(&ring[k % RING].hi, __ATOMIC_RELAXED);
      __atomic_thread_fence(__ATOMIC_ACQUIRE);
      if (g1 != k || __atomic_load_n(&ring[k % RING].gen, __ATOMIC_RELAXED) != k) { tlb_clear(c); break; }
      tlb_drop(c, lo, hi);
    }
  __atomic_store_n(&c->tlb_seen, g, __ATOMIC_SEQ_CST);
}

// the jump cache's entries for the blocks dropped since it was last current; all of them when it is far behind
static void jc_catch_up(bt_cpu_t *c, bt_mm_t *b) {
  struct { uint64_t lo, hi; } r[BT_DROPS];
  pthread_mutex_lock(&b->lock);
  uint64_t g = b->gen, n = g - c->jc_gen;
  for (uint64_t k = 0; n <= BT_DROPS && k < n; k++) {
    r[k].lo = b->dropped[(g - k) % BT_DROPS].lo;
    r[k].hi = b->dropped[(g - k) % BT_DROPS].hi;
  }
  pthread_mutex_unlock(&b->lock);
  c->jc_gen = g;
  if (n > BT_DROPS) { jc_clear(c); return; }
  uint64_t lo = ~0ull, hi = 0;  // the wide ranges, looked for in one pass over the cache
  for (uint64_t k = 0; k < n; k++) {
    if (r[k].hi - r[k].lo < PG)
      for (uint64_t pc = r[k].lo; pc <= r[k].hi; pc += 4) {
        uint64_t slot = bt_jc_slot(pc);
        if (CTX64(c, slot) == pc) jc_empty(c, (int)((slot - BT_JC) / 16));
      }
    else {
      if (r[k].lo < lo) lo = r[k].lo;
      if (r[k].hi > hi) hi = r[k].hi;
    }
  }
  if (!lo && hi == ~0ull) { jc_clear(c); return; }
  for (int k = 0; lo <= hi && k < 1 << BT_JC_BITS; k++) {
    uint64_t pc = CTX64(c, BT_JC + 16 * k);
    if (pc >= lo && pc <= hi) jc_empty(c, k);
  }
}

// before running: this vCPU's TLB and jump cache as current as every flush and invalidation so far
static void bt_sync(bt_cpu_t *c) {
  uint64_t g = tlb_flush_current();
  if (c->tlb_seen != g) { tlb_catch_up(c, g); flush_progress(); }
  bt_mm_t *b = bt_mm(c->mm);
  if (c->jc_gen != __atomic_load_n(&b->gen, __ATOMIC_ACQUIRE)) jc_catch_up(c, b);
}

// ---- host faults in translated code: an instruction the host lacks is the guest's undefined instruction

static struct sigaction old_ill, old_segv, old_bus, old_trap;

static void on_fault(int sig, siginfo_t *si, void *uv) {
  ucontext_t *uc = uv;
  uintptr_t pc = (uintptr_t)uc->uc_mcontext->__ss.__pc;
  bt_cpu_t *c = bt_self;
  if (c && arena && pc >= (uintptr_t)arena && pc < (uintptr_t)arena + arena_size) {
    bt_block_t *b = block_at(pc);
    uint32_t off = b ? (uint32_t)((pc - (uintptr_t)b->code) / 4) : 0;
    for (uint32_t k = 0; b && sig == SIGILL && k < b->ncopied; k++) {
      if ((b->copied[k] >> 8) != off) continue;
      for (int r = 0; r < 29; r++) if (r != 18) CTX64(c, BT_X(r)) = uc->uc_mcontext->__ss.__x[r];
      CTX64(c, BT_X(29)) = uc->uc_mcontext->__ss.__fp;
      CTX64(c, BT_X(30)) = uc->uc_mcontext->__ss.__lr;
      for (int j = 0; j < 5; j++) {  // (the registers the translator had borrowed: the guest's values back)
        int r = (b->copied_temps[k] >> 5 * j) & 31;
        if (r != 31 && r != 18) CTX64(c, BT_X(r)) = CTX64(c, BT_SPILL + 8 * j);
      }
      CTX64(c, BT_NZCV) = uc->uc_mcontext->__ss.__cpsr & 0xF0000000u;
      memcpy(c->ctx + BT_Q, uc->uc_mcontext->__ns.__v, 512);
      CTX64(c, BT_FPCR) = uc->uc_mcontext->__ns.__fpcr;
      CTX64(c, BT_FPSR) = uc->uc_mcontext->__ns.__fpsr;
      CTX64(c, BT_PC) = (b->pc & ~BT_ONE) + 4 * (b->copied[k] & 0xFF);
      CTX64(c, BT_REASON) = BT_EXIT_UNDEF;
      uc->uc_mcontext->__ss.__pc = (uint64_t)(uintptr_t)bt_exit_restore;
      uc->uc_mcontext->__ss.__sp = (uint64_t)(uintptr_t)c->ctx;
      return;
    }
    fprintf(stderr, "dockless: translator: signal %d at %#lx in the block for %#llx (+%u), address %p\n", sig, (unsigned long)pc,
            b ? b->pc : 0, off, si->si_addr);
    abort();
  }
  struct sigaction *o = sig == SIGILL ? &old_ill : sig == SIGSEGV ? &old_segv : sig == SIGBUS ? &old_bus : &old_trap;
  if (o->sa_flags & SA_SIGINFO) { if (o->sa_sigaction) o->sa_sigaction(sig, si, uv); return; }
  if (o->sa_handler == SIG_IGN) return;
  if (o->sa_handler && o->sa_handler != SIG_DFL) { o->sa_handler(sig); return; }
  sigaction(sig, o, NULL);  // (the default: the instruction runs again and the process ends by it)
}

// ---- vcpu.h

static uint64_t id_regs[8][8];  // ID_AA64* and friends by CRm, op2: what the translator lets a program see

static int feat(const char *name) {
  int v = 0;
  size_t sz = sizeof v;
  char full[96];
  snprintf(full, sizeof full, "hw.optional.arm.%s", name);
  if (sysctlbyname(full, &v, &sz, NULL, 0)) return 0;
  return v;
}

static void id_init(void) {
  uint64_t isar0 = 0, isar1 = 0, pfr0 = 0, pfr1 = 0, mmfr2 = 0;
  if (feat("FEAT_AES")) isar0 |= (feat("FEAT_PMULL") ? 2ull : 1ull) << 4;
  if (feat("FEAT_SHA1")) isar0 |= 1ull << 8;
  if (feat("FEAT_SHA256")) isar0 |= (feat("FEAT_SHA512") ? 2ull : 1ull) << 12;
  int crc = 0; size_t sz = sizeof crc;
  if (!sysctlbyname("hw.optional.armv8_crc32", &crc, &sz, NULL, 0) && crc) isar0 |= 1ull << 16;
  if (feat("FEAT_LSE")) isar0 |= 2ull << 20;
  if (feat("FEAT_RDM")) isar0 |= 1ull << 28;
  if (feat("FEAT_SHA3")) isar0 |= 1ull << 32;
  if (feat("FEAT_DotProd")) isar0 |= 1ull << 44;
  if (feat("FEAT_FHM")) isar0 |= 1ull << 48;
  if (feat("FEAT_FlagM")) isar0 |= (feat("FEAT_FlagM2") ? 2ull : 1ull) << 52;
  if (feat("FEAT_DPB")) isar1 |= (feat("FEAT_DPB2") ? 2ull : 1ull);
  if (feat("FEAT_JSCVT")) isar1 |= 1ull << 12;
  if (feat("FEAT_FCMA")) isar1 |= 1ull << 16;
  if (feat("FEAT_LRCPC")) isar1 |= (feat("FEAT_LRCPC2") ? 2ull : 1ull) << 20;
  if (feat("FEAT_FRINTTS")) isar1 |= 1ull << 32;
  if (feat("FEAT_SB")) isar1 |= 1ull << 36;
  if (feat("FEAT_BF16")) isar1 |= 1ull << 44;
  if (feat("FEAT_I8MM")) isar1 |= 1ull << 52;
  pfr0 = 1 | (1ull << 4);  // EL0 and EL1, AArch64 only
  if (feat("FEAT_FP16")) pfr0 |= (1ull << 16) | (1ull << 20); else pfr0 |= 0;
  if (feat("FEAT_DIT")) pfr0 |= 1ull << 48;
  if (feat("FEAT_CSV2")) pfr0 |= 1ull << 56;
  if (feat("FEAT_CSV3")) pfr0 |= 1ull << 60;
  if (feat("FEAT_SSBS")) pfr1 |= 2ull << 4;
  if (feat("FEAT_LSE2")) mmfr2 |= 1ull << 32;
  id_regs[0][0] = 0x611F0220;  // MIDR_EL1: an Apple core
  id_regs[0][5] = 0x80000000;  // MPIDR_EL1
  id_regs[4][0] = pfr0;
  id_regs[4][1] = pfr1;
  id_regs[6][0] = isar0;
  id_regs[6][1] = isar1;
  id_regs[7][2] = mmfr2;
}

void bt_vm_init(void) {
  const char *mb = getenv("DOCKLESS_BT_ARENA_MB");
  if (mb && atoi(mb) > 0) arena_size = (size_t)atoi(mb) << 20;
  arena = mmap(NULL, arena_size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
  if (arena == MAP_FAILED) DIE("bt: translation arena: %s", strerror(errno));
  id_init();
  bt_ctr_el0();
  struct sigaction sa = {0};
  sa.sa_sigaction = on_fault;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGILL, &sa, &old_ill);
  sigaction(SIGSEGV, &sa, &old_segv);
  sigaction(SIGBUS, &sa, &old_bus);
  sigaction(SIGTRAP, &sa, &old_trap);
}

int bt_vm_map_layer(void *base, uint64_t ipa, uint64_t len) { (void)base; (void)ipa; (void)len; return 0; }
int bt_vm_unmap(uint64_t ipa, uint64_t len) { (void)ipa; (void)len; return 0; }
int bt_vm_map(void *host, uint64_t ipa, uint64_t len, int exec) { (void)host; (void)ipa; (void)len; (void)exec; return 0; }

#define STACK (256u << 10)

// nothing cached yet of c->mm
static void fresh(bt_cpu_t *c, uint64_t id) {
  c->mm_id = id;
  c->tlb_seen = tlb_flush_current();
  c->jc_gen = __atomic_load_n(&c->mm->bt->gen, __ATOMIC_ACQUIRE);
  tlb_clear(c);
  jc_clear(c);
}

void bt_create(vcpu_t *cpu, mm_t *m, int tso) {
  if (tso) DIE("x86-64 needs Hypervisor.framework's memory ordering, which the translator does not have yet");
  uint64_t id = bt_mm(m)->id;
  pthread_mutex_lock(&bt_lock);
  // (one that ran this address space before a wait, if there is one: it catches up like a vCPU that only stood still)
  bt_cpu_t **pp = &spare;
  while (*pp && (*pp)->mm_id != id) pp = &(*pp)->next;
  if (!*pp) pp = &spare;
  bt_cpu_t *c = *pp;
  if (c) *pp = c->next;
  pthread_mutex_unlock(&bt_lock);
  if (!c) {
    c = calloc(1, sizeof *c);
    c->region_size = STACK + BT_CTX_SIZE;
    c->region = mmap(NULL, c->region_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (c->region == MAP_FAILED) DIE("bt: context: %s", strerror(errno));
    c->ctx = (uint8_t *)c->region + STACK;
    c->tlb = malloc(sizeof(bt_tlbe_t) << BT_TLB_BITS);
  }
  memset(c->ctx, 0, BT_JC);
  CTX64(c, BT_DISPATCH) = (uint64_t)(uintptr_t)bt_dispatch;
  CTX64(c, BT_EXIT) = (uint64_t)(uintptr_t)bt_exit;
  CTX64(c, BT_TLB) = (uint64_t)(uintptr_t)c->tlb;
  CTX64(c, BT_MEMX) = (uint64_t)(uintptr_t)bt_memx;
  CTX64(c, BT_STOREX) = (uint64_t)(uintptr_t)bt_storex;
  c->mm = m;
  if (c->mm_id != id) fresh(c, id);
  c->kicked = 0;
  c->in_code = 0;
  c->nbreak = c->nwatch = c->once = 0;
  pthread_mutex_lock(&bt_lock);
  CTX64(c, BT_NOSPLIT) = no_split_new;
  c->next = cpus;
  cpus = c;
  pthread_mutex_unlock(&bt_lock);
  cpu->state = c;
  cpu->flush_gen = 0;
  __atomic_store_n(&cpu->id, (uint64_t)(uintptr_t)c, __ATOMIC_RELEASE);
  bt_self = c;
}

void bt_destroy(vcpu_t *cpu) {
  bt_cpu_t *c = cpu->state;
  pthread_mutex_lock(&bt_lock);
  for (bt_cpu_t **pp = &cpus; *pp; pp = &(*pp)->next) if (*pp == c) { *pp = c->next; break; }
  c->next = spare;
  spare = c;
  pthread_mutex_unlock(&bt_lock);
  cpu->state = NULL;
  cpu->flush_gen = 0;
  if (bt_self == c) bt_self = NULL;
  flush_progress();
}

void bt_switch_mm(vcpu_t *cpu, mm_t *m) {
  bt_cpu_t *c = cpu->state;
  pthread_mutex_lock(&bt_lock);
  c->mm = m;
  pthread_mutex_unlock(&bt_lock);
  fresh(c, bt_mm(m)->id);
}

int bt_set_tso(vcpu_t *cpu, int tso) { (void)cpu; return tso ? -1 : 0; }

void bt_kick(vcpu_t *cpu) {
  bt_cpu_t *c = (bt_cpu_t *)(uintptr_t)__atomic_load_n(&cpu->id, __ATOMIC_ACQUIRE);
  if (!c) return;
  __atomic_store_n(&c->kicked, 1, __ATOMIC_SEQ_CST);
  __atomic_store_n(&CTX64(c, BT_POLL), 1, __ATOMIC_SEQ_CST);
}

void bt_kick_all(void) {
  pthread_mutex_lock(&bt_lock);
  for (bt_cpu_t *c = cpus; c; c = c->next) {
    __atomic_store_n(&c->kicked, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&CTX64(c, BT_POLL), 1, __ATOMIC_SEQ_CST);
  }
  pthread_mutex_unlock(&bt_lock);
}

void bt_flush(vcpu_t *cpu, uint64_t lo, uint64_t hi) {
  bt_cpu_t *c = cpu->state;
  uint64_t g = tlb_flush_issue();
  ring_put(g, lo, hi);
  tlb_catch_up(c, g);
  pthread_mutex_lock(&bt_lock);
  for (bt_cpu_t *o = cpus; o; o = o->next)
    if (o != c && __atomic_load_n(&o->in_code, __ATOMIC_SEQ_CST)) __atomic_store_n(&CTX64(o, BT_POLL), 1, __ATOMIC_SEQ_CST);
  pthread_mutex_unlock(&bt_lock);
  // As tlbi ... is; dsb ish: none of them past this point with an old entry. A direct exit to a later block skips
  // the POLL check, so a vCPU may run on a while; each one in code is waited for until it has taken the flush in.
  for (;;) {
    int behind = 0;
    pthread_mutex_lock(&bt_lock);
    for (bt_cpu_t *o = cpus; o && !behind; o = o->next)
      behind = o != c && __atomic_load_n(&o->in_code, __ATOMIC_SEQ_CST) && __atomic_load_n(&o->tlb_seen, __ATOMIC_SEQ_CST) < g;
    pthread_mutex_unlock(&bt_lock);
    if (!behind) break;
    sched_yield();
  }
  cpu->flush_gen = 0;
  flush_progress();
}

// Set on every vCPU before the first locked operation the engine makes, for good: programs that have one are few.
// Each vCPU in code is waited for (the flush), as one may have looked at its flag already.
static int no_split;  // (__atomic)
void bt_split_lock(vcpu_t *cpu) {
  static pthread_mutex_t first = PTHREAD_MUTEX_INITIALIZER;
  if (__atomic_load_n(&no_split, __ATOMIC_ACQUIRE)) return;
  pthread_mutex_lock(&first);
  if (!no_split) {
    pthread_mutex_lock(&bt_lock);
    no_split_new = 1;
    for (bt_cpu_t *c = cpus; c; c = c->next) __atomic_store_n(&CTX64(c, BT_NOSPLIT), 1, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&bt_lock);
    bt_flush(cpu, 0, ~0ull);
    __atomic_store_n(&no_split, 1, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&first);
}

static vcpu_exit_t fault(uint64_t esr, uint64_t far, uint64_t pc) {
  return (vcpu_exit_t){.kind = VCPU_EXCEPTION, .esr = esr, .far = far, .pc = pc};
}

// ---- breakpoints and watchpoints
// No page with a watched byte stays in the TLB, so each access to one comes to mem_exit. One that touches no watched
// byte gets the page for that instruction alone (c->once).
void bt_debug(vcpu_t *cpu, const vcpu_debug_t *d, uint32_t gen) {
  bt_cpu_t *c = cpu->state;
  c->nbreak = c->nwatch = c->once = 0;
  if (gen) c->dbg = *d;
  for (int k = 0; gen && k < VCPU_BPS; k++) c->nbreak += d->bcr[k] & 1;
  for (int k = 0; gen && k < VCPU_WPS; k++) c->nwatch += d->wcr[k] & 1;
  cpu->debug = gen;
}
static int own_break(const bt_cpu_t *c, uint64_t pc) {
  for (int k = 0; c->nbreak && k < VCPU_BPS; k++) if ((c->dbg.bcr[k] & 1) && c->dbg.bvr[k] == pc) return 1;
  return 0;
}
// the first watched byte an access of size at va touches, in *at; 0 if none, and then *page: whether a page of it has one
static int watched(const bt_cpu_t *c, uint64_t va, int size, int write, uint64_t *at, int *page) {
  int hit = 0;
  *page = 0;
  for (int k = 0; c->nwatch && k < VCPU_WPS; k++) {
    uint32_t w = c->dbg.wcr[k], bas = (w >> 5) & 0xFF;
    uint64_t base = c->dbg.wvr[k];
    if (!(w & 1) || !bas) continue;
    *page |= base >> 12 >= va >> 12 && base >> 12 <= (va + size - 1) >> 12;
    if (!((w >> 3) & (write ? 2 : 1))) continue;
    for (int j = 0; j < 8; j++) {
      if (!((bas >> j) & 1) || base + j < va || base + j >= va + size) continue;
      if (!hit || base + j < *at) *at = base + j;
      hit = 1;
      break;
    }
  }
  return hit;
}

// A memory exit: where to go back in (words from the bt_mem_t) once the TLB is filled, or the bounce buffer has an
// access that crosses pages; 0 for the guest's fault, in *out.
static uint32_t mem_exit(bt_cpu_t *c, const bt_mem_t *x, vcpu_exit_t *out) {
  uint64_t va = CTX64(c, BT_FVA), pc = x->pc[0] | (uint64_t)x->pc[1] << 32;
  uint32_t info = x->info;
  int size = info & 0xFF, write = (info & BT_MEM_WRITE) != 0;
  uint64_t last = va + size - 1, dabt = (0x24ull << 26) | (1ull << 25) | (write ? 1ull << 6 : 0);
  if ((info & BT_MEM_SPBASE) && (CTX64(c, BT_SP) & 15)) { *out = fault((0x26ull << 26) | (1ull << 25), 0, pc); return 0; }
  if ((info & BT_MEM_ALIGN) && (va >> 4) != (last >> 4)) {
    // (back in with its page there, when it lies in one and the engine need not see it)
    if ((info & BT_MEM_SPLIT) && (va >> 12) == (last >> 12) && !c->nwatch && !__atomic_load_n(&CTX64(c, BT_NOSPLIT), __ATOMIC_RELAXED) && !tlb_fill(c, va, write)) return BT_MEM_BACK;
    *out = fault(dabt | 0x21, va, pc);
    return 0;
  }
  int st = tlb_fill(c, va, write);
  if (st) { *out = fault(dabt | (uint64_t)st, va, pc); return 0; }
  if ((va >> 12) != (last >> 12)) st = tlb_fill(c, last, write);
  if (st) { *out = fault(dabt | (uint64_t)st, last & ~(PG - 1), pc); return 0; }
  uint64_t at;
  if (watched(c, va, size, write, &at, &c->once)) {
    c->once = 0;
    *out = fault((0x34ull << 26) | (1ull << 25) | (write ? 1ull << 6 : 0) | 0x22, at, pc);
    return 0;
  }
  if ((va >> 12) == (last >> 12)) return BT_MEM_BACK;
  if (!(info & BT_MEM_BOUNCE)) { *out = fault(dabt | 0x21, va, pc); return 0; }  // (cannot happen: aligned within a granule)
  if (!write) {  // (through the host addresses just filled in, as bounce_store)
    uint8_t *h0 = (uint8_t *)(uintptr_t)(va + c->tlb[bt_tlb_index(va)].addend);
    uint8_t *h1 = (uint8_t *)(uintptr_t)(last + c->tlb[bt_tlb_index(last)].addend);
    for (int k = 0; k < size; k++) {
      uint64_t a = va + k;
      c->ctx[BT_BOUNCE + k] = *((a >> 12) == (va >> 12) ? h0 + k : h1 - (last - a));
    }
  } else if (info & BT_MEM_WB) {
    int n = (info >> 16) & 31;
    c->wb_old = CTX64(c, n == 31 ? BT_SP : BT_X(n));
  }
  return BT_MEM_CROSS;
}

// a store run on the bounce buffer: its bytes out of it, both pages checked again. If one has gone meanwhile
// (another thread's munmap or mprotect), the store faults as itself, its base as it was.
static uint32_t bounce_store(bt_cpu_t *c, const bt_mem_t *x, vcpu_exit_t *out) {
  uint64_t va = CTX64(c, BT_FVA), size = x->info & 0xFF, last = va + size - 1, far = va;
  int st = tlb_fill(c, va, 1);
  if (!st && (st = tlb_fill(c, last, 1))) far = last & ~(PG - 1);
  if (st) {
    if (x->info & BT_MEM_WB) {
      int n = (x->info >> 16) & 31;
      CTX64(c, n == 31 ? BT_SP : BT_X(n)) = c->wb_old;
    }
    *out = fault((0x24ull << 26) | (1ull << 25) | (1ull << 6) | (uint64_t)st, far, x->pc[0] | (uint64_t)x->pc[1] << 32);
    return 0;
  }
  // (through the host addresses just checked, not the page tables again: the chunks stay, this vCPU in code)
  uint8_t *h0 = (uint8_t *)(uintptr_t)(va + c->tlb[bt_tlb_index(va)].waddend);
  uint8_t *h1 = (uint8_t *)(uintptr_t)(last + c->tlb[bt_tlb_index(last)].waddend);
  for (uint64_t k = 0; k < size; k++) {
    uint64_t a = va + k;
    *((a >> 12) == (va >> 12) ? h0 + k : h1 - (last - a)) = c->ctx[BT_BOUNCE + k];
  }
  return x->stored;
}

static uint64_t exits[16], translated;
void bt_stats(void) {
  if (!translated) return;
  fprintf(stderr, "[dockless] translator: %llu blocks, %llu jump cache and %llu TLB clears, %llu invalidations, %llu arena flushes; exits: miss %llu "
          "poll %llu mem %llu svc %llu brk %llu undef %llu sysreg %llu icivau %llu bounce %llu\n",
          translated, n_jcclear, n_tlbclear, n_drop, n_arena, exits[BT_EXIT_MISS], exits[BT_EXIT_POLL], exits[BT_EXIT_MEM], exits[BT_EXIT_SVC], exits[BT_EXIT_BRK],
          exits[BT_EXIT_UNDEF], exits[BT_EXIT_SYSREG], exits[BT_EXIT_ICIVAU], exits[BT_EXIT_BOUNCE_STORE]);
}

// ic ivau: the blocks with code in that cache line of the physical page go, in every address space and through every
// mapping of it (a JIT's writable alias, memory another process shares), as from the hardware's instruction cache
static void ic_ivau(bt_cpu_t *c, uint64_t va) {
  uint64_t line = 4ull << (bt_ctr_el0() & 15), at = va & (PG - 1) & ~(line - 1);
  uint64_t e = walk_leaf(c->mm, va);
  va &= ~(PG - 1);
  bt_mm_invalidate(c->mm, va + at, va + at + line);
  if ((e & 3) != 3) return;
  uint64_t pa = e & PTE_ADDR, *pages = NULL;
  size_t n, cap = 0;
  pthread_mutex_lock(&mms_lock);  // (held: no address space goes meanwhile)
  for (bt_mm_t *b = mms; b; b = b->next) {
    n = 0;
    pthread_mutex_lock(&b->lock);
    b->seq++;
    for (struct bt_alias *a = *alias_slot(b, pa); a; a = a->next) {
      if (a->pa != pa) continue;
      if (n == cap) { cap = cap ? cap * 2 : 16; pages = realloc(pages, cap * sizeof *pages); }
      pages[n++] = a->page;
    }
    pthread_mutex_unlock(&b->lock);
    for (size_t k = 0; k < n; k++) bt_mm_invalidate(b->m, (pages[k] << 12) + at, (pages[k] << 12) + at + line);
  }
  pthread_mutex_unlock(&mms_lock);
  free(pages);
}

// one pass of the run loop: translated code entered once and its exit taken; 1 with *out for the caller
// step: of a block of one instruction, 1 as well once that has run (c->once: such a block too, 0 once it has)
static int one_block(bt_cpu_t *c, vcpu_exit_t *out);
static int stepped(bt_cpu_t *c, vcpu_exit_t *out) {
  *out = fault((0x32ull << 26) | (1ull << 25) | 0x22, 0, CTX64(c, BT_PC));
  return 1;
}
static int bt_pass(bt_cpu_t *c, int step, vcpu_exit_t *out) {
  // (in this order: a flush, invalidation or kick after the POLL reset sets it again, one before is seen here)
  __atomic_store_n(&c->in_code, 1, __ATOMIC_SEQ_CST);
  __atomic_store_n(&CTX64(c, BT_POLL), 0, __ATOMIC_SEQ_CST);
  bt_sync(c);
  if (__atomic_exchange_n(&c->kicked, 0, __ATOMIC_SEQ_CST)) {
    __atomic_store_n(&c->in_code, 0, __ATOMIC_SEQ_CST);
    c->once = 0;  // (a signal may send it elsewhere)
    *out = (vcpu_exit_t){.kind = VCPU_KICK};
    return 1;
  }
  uint64_t from = CTX64(c, BT_PC);
  int one = step || c->once;
  if (step && !c->once && own_break(c, from)) {
    __atomic_store_n(&c->in_code, 0, __ATOMIC_SEQ_CST);
    *out = fault((0x30ull << 26) | (1ull << 25) | 0x22, 0, from);
    return 1;
  }
  for (int k = 0; !c->once && c->nwatch && k < VCPU_WPS; k++)
    if (c->dbg.wcr[k] & 1) tlb_drop(c, c->dbg.wvr[k], c->dbg.wvr[k] + 1);
  c->once = 0;
  if (one && !one_block(c, out)) { __atomic_store_n(&c->in_code, 0, __ATOMIC_SEQ_CST); return 1; }
  CTX64(c, BT_LINK) = 0;
  uint64_t reason = bt_enter(c->ctx);
  if (one) jc_empty(c, (int)((bt_jc_slot(from) - BT_JC) / 16));
  if (vm_stats) __atomic_add_fetch(&exits[reason & 15], 1, __ATOMIC_RELAXED);
  // A memory exit goes back to the access, still in code: what it has not seen since the pass began (a flush, a
  // kick) it sees at its next POLL check, as it would have without the exit. (It reads and writes guest memory
  // through the page tables, which a chunk freed meanwhile must not be handed on under: in code for that too.)
  while (reason == BT_EXIT_MEM || reason == BT_EXIT_BOUNCE_STORE) {
    const bt_mem_t *x = (const bt_mem_t *)(uintptr_t)CTX64(c, BT_MEM);
    uint32_t back = reason == BT_EXIT_MEM ? mem_exit(c, x, out) : bounce_store(c, x, out);
    if (!back || (c->once && !one)) {  // (once: from its PC again, in a block of its own, a watched page in the TLB for it)
      for (int k = 0; k < 5; k++) {
        uint32_t t = (x->temps >> 5 * k) & 31;
        if (t != 31) CTX64(c, BT_X(t)) = CTX64(c, BT_SPILL + 8 * k);
      }
      CTX64(c, BT_PC) = x->pc[0] | (uint64_t)x->pc[1] << 32;
      __atomic_store_n(&c->in_code, 0, __ATOMIC_SEQ_CST);
      if (c->tlb_seen != tlb_flush_current()) flush_progress();
      return !back;
    }
    c->once = 0;
    CTX64(c, BT_RESUME) = (uint64_t)(uintptr_t)((const uint32_t *)x + back);
    reason = bt_resume(c->ctx);
    if (vm_stats) __atomic_add_fetch(&exits[reason & 15], 1, __ATOMIC_RELAXED);
  }
  uint64_t pc = CTX64(c, BT_PC), info = CTX64(c, BT_FINFO);
  __atomic_store_n(&c->in_code, 0, __ATOMIC_SEQ_CST);
  if (c->tlb_seen != tlb_flush_current()) flush_progress();
  if (one && (reason == BT_EXIT_POLL || reason == BT_EXIT_MISS)) return step && CTX64(c, BT_LINK) ? stepped(c, out) : 0;
  switch (reason) {
  case BT_EXIT_POLL: return 0;  // (a kick is seen above; otherwise a flush, invalidation or arena flush to take in)
  case BT_EXIT_MISS: {
    uint64_t site = CTX64(c, BT_LINK);
    if (pc & 3) { *out = fault((0x22ull << 26) | (1ull << 25), pc, pc); return 1; }
    bt_mm_t *b = bt_mm(c->mm);
    bt_block_t *x = find(b, pc);
    if (!x || site) {
      uint64_t esr = 0, far = 0;
      int fresh = 0;
      pthread_mutex_lock(&b->lock);
      if (bt_break_at(b, pc)) {
        pthread_mutex_unlock(&b->lock);
        if (own_break(c, pc)) { *out = fault((0x30ull << 26) | (1ull << 25) | 0x22, 0, pc); return 1; }
        c->once = 1;  // (another task's)
        return 0;
      }
      x = find(b, pc);
      if (!x && !b->nbreaks) {  // (other vCPUs go on meanwhile)
        uint64_t seq = b->seq;
        pthread_mutex_unlock(&b->lock);
        bt_block_t *made = bt_translate(c->mm, pc, 0, &esr, &far);
        pthread_mutex_lock(&b->lock);
        x = find(b, pc);
        if (!x && made && b->seq == seq) x = made, fresh = 1;
        // (else one left in the arena until its flush)
      }
      if (!x && bt_break_at(b, pc)) { pthread_mutex_unlock(&b->lock); return 0; }
      if (!x && (x = bt_translate(c->mm, pc, 1, &esr, &far))) fresh = 1;
      if (fresh) { insert_locked(b, x); __atomic_add_fetch(&translated, 1, __ATOMIC_RELAXED); }
      if (x && site) chain_locked(site, x);
      pthread_mutex_unlock(&b->lock);
      if (!x) { *out = fault(esr, far, pc); return 1; }
    }
    CTX64(c, bt_jc_slot(pc)) = pc;
    CTX64(c, bt_jc_slot(pc) + 8) = (uint64_t)(uintptr_t)x->entry;
    return 0;
  }
  case BT_EXIT_ICIVAU: ic_ivau(c, CTX64(c, BT_FVA)); return step ? stepped(c, out) : 0;
  case BT_EXIT_SVC: *out = fault((0x15ull << 26) | (1ull << 25) | (info & 0xFFFF), 0, pc); return 1;
  case BT_EXIT_BRK: *out = fault((0x3Cull << 26) | (1ull << 25) | (info & 0xFFFF), 0, pc); return 1;
  case BT_EXIT_SYSREG: *out = fault(info, 0, pc); return 1;
  case BT_EXIT_UNDEF: *out = fault(1ull << 25, 0, pc); return 1;
  default: DIE("bt: exit %llu at %#llx", reason, pc);
  }
}

// the block of the instruction at the guest PC alone where the dispatcher finds it: 0 with the guest's fault in *out
static int one_block(bt_cpu_t *c, vcpu_exit_t *out) {
  uint64_t pc = CTX64(c, BT_PC), esr = 0, far = 0;
  if (pc & 3) { *out = fault((0x22ull << 26) | (1ull << 25), pc, pc); return 0; }
  bt_mm_t *b = bt_mm(c->mm);
  pthread_mutex_lock(&b->lock);
  bt_block_t *x = find(b, pc | BT_ONE);
  if (!x && (x = bt_translate(c->mm, pc | BT_ONE, 1, &esr, &far))) insert_locked(b, x);
  pthread_mutex_unlock(&b->lock);
  if (!x) { *out = fault(esr, far, pc); return 0; }
  CTX64(c, bt_jc_slot(pc)) = pc;
  CTX64(c, bt_jc_slot(pc) + 8) = (uint64_t)(uintptr_t)x->entry;
  return 1;
}
void bt_step(vcpu_t *cpu, int on) { cpu->step = on; }

vcpu_exit_t bt_run(vcpu_t *cpu) {
  bt_cpu_t *c = cpu->state;
  bt_self = c;
  vcpu_exit_t out;
  for (;;) {
    gate_enter(c);
    int r = bt_pass(c, cpu->step, &out);
    __atomic_store_n(&c->in_step, 0, __ATOMIC_SEQ_CST);
    if (r) return out;
  }
}

void bt_get_regs(vcpu_t *cpu, regs_t *r) {
  bt_cpu_t *c = cpu->state;
  for (int k = 0; k < 31; k++) r->x[k] = CTX64(c, BT_X(k));
  r->sp = CTX64(c, BT_SP);
  r->pc = CTX64(c, BT_PC);
  r->pstate = CTX64(c, BT_NZCV);
  r->tpidr = CTX64(c, BT_TPIDR);
  r->tpidrro = CTX64(c, BT_TPIDRRO);
  r->fpcr = CTX64(c, BT_FPCR);
  r->fpsr = CTX64(c, BT_FPSR);
  memcpy(r->q, c->ctx + BT_Q, 512);
}
void bt_set_regs(vcpu_t *cpu, const regs_t *r) {
  bt_cpu_t *c = cpu->state;
  for (int k = 0; k < 31; k++) CTX64(c, BT_X(k)) = r->x[k];
  CTX64(c, BT_SP) = r->sp;
  CTX64(c, BT_PC) = r->pc;
  CTX64(c, BT_NZCV) = r->pstate & 0xF0000000u;
  CTX64(c, BT_TPIDR) = r->tpidr;
  CTX64(c, BT_TPIDRRO) = r->tpidrro;
  CTX64(c, BT_FPCR) = r->fpcr;
  CTX64(c, BT_FPSR) = r->fpsr;
  memcpy(c->ctx + BT_Q, r->q, 512);
}
void bt_get_call(vcpu_t *cpu, struct ctx *x) {
  bt_cpu_t *c = cpu->state;
  if (!c) return;
  for (int k = 0; k < 9; k++) x->x[k] = CTX64(c, BT_X(k));
  x->x[29] = CTX64(c, BT_X(29));
  x->x[30] = CTX64(c, BT_X(30));
  x->sp = CTX64(c, BT_SP);
  x->pc = CTX64(c, BT_PC);
}
void bt_set_x(vcpu_t *cpu, int k, uint64_t v) { bt_cpu_t *c = cpu->state; if (c) CTX64(c, BT_X(k)) = v; }
uint64_t bt_sp(vcpu_t *cpu) { return CTX64((bt_cpu_t *)cpu->state, BT_SP); }
void bt_set_sp(vcpu_t *cpu, uint64_t sp) { CTX64((bt_cpu_t *)cpu->state, BT_SP) = sp; }
uint64_t bt_pc(vcpu_t *cpu) { return CTX64((bt_cpu_t *)cpu->state, BT_PC); }
void bt_set_pc(vcpu_t *cpu, uint64_t pc) { CTX64((bt_cpu_t *)cpu->state, BT_PC) = pc; }
void bt_set_pstate(vcpu_t *cpu, uint64_t pstate) { CTX64((bt_cpu_t *)cpu->state, BT_NZCV) = pstate & 0xF0000000u; }
void bt_set_fp(vcpu_t *cpu, uint64_t fpcr, uint64_t fpsr, const uint8_t q[32][16]) {
  bt_cpu_t *c = cpu->state;
  CTX64(c, BT_FPCR) = fpcr;
  CTX64(c, BT_FPSR) = fpsr;
  memcpy(c->ctx + BT_Q, q, 512);
}
uint64_t bt_read_id(vcpu_t *cpu, int crm, int op2) { (void)cpu; return crm < 8 && op2 < 8 ? id_regs[crm][op2] : 0; }

// The translator's code generator (bt.h). A block is the guest code from one address to the first branch,
// exception, system access needing the host, or the end of its 4 KB page, at most 64 instructions.
//
// Every instruction is classified against an allowlist. Data processing without a reference to x18 or to SP
// is copied as it is. Anything that accesses memory goes through the software TLB with the access rewritten
// to a host address. Branches leave through the dispatcher. An instruction no rule covers becomes an
// undefined instruction exception, so nothing reaches the host that was not understood: the isolation of
// this backend rests on this file.
#include "bt.h"

#define MAXW 12288
typedef struct { int shift, sp, rw; } field_t;  // a register field: bit position, 31 means SP, read 1 / write 2
enum { CORE_PLAIN, CORE_ZVA, CORE_CASP18, CORE_LDX, CORE_LDXP, CORE_STX, CORE_STXP };
enum { WB_NONE, WB_PRE, WB_POST };

typedef struct {
  uint32_t core;  // the access with its base register field to be replaced
  int kind;       // CORE_*
  int size, write, align, bounce;
  int base;       // Rn, 31 = SP
  int idx, opt, amt;  // register offset: Rm, extend option, shift (idx -1: none)
  int64_t imm;    // offset (pre-index or plain), or the post-index amount
  int wb, wbreg;  // writeback; post-index by a register (SIMD structures), -1 none
  int lit;        // address is the constant litaddr
  uint64_t litaddr;
  field_t f[4];   // general registers the core names besides the base
  int nf;
  int rt, rt2, rs, acq, rel, pair8;  // exclusives
  uint32_t split;  // an ordered access that may be made a plain one with a barrier: that one's opcode, 0 not
  uint32_t xused;  // registers named implicitly (CASP's second of each pair)
} memop_t;

typedef struct {
  int start, at, next;   // body positions: past the spill, the TLB-miss branch, after the instruction
  int misat;             // the alignment check's branch, -1 none
  int spat;              // the SP alignment check's, -1 none
  memop_t op;
  int A, B, C, D, R;     // temporaries (R: x18's stand-in, -1 none)
  int ntemps, temps[8];
  uint64_t pc;
} slow_t;

typedef struct {
  uint32_t w[MAXW];
  int n;
  struct { int at, label; } fix[1024];
  int nfix;
  int label[1024];
  int nlabel;
  slow_t slow[64];
  int nslow;
  struct { int label; uint64_t to; } side[64];  // the block's conditional branches when taken
  int nside;
  uint32_t copied[192], copied_temps[192];  // (an access has up to three)
  int ncopied;
  uint32_t cur_temps;  // the open run's temporaries, as bt_block_t's copied_temps (NO_TEMPS: none)
  // a run: memory accesses and the instructions between them that name none of its temporaries share one
  // spill of them, restored when something needs them or the guest's state (an exit, a branch)
  int run_n, run_t[8], run_R;
  uint32_t run_mask;
  uint64_t pc;
  int idx;
  int overflow;
  int fex;  // FEX's code
  int one;  // a step's block: it leaves with BT_LINK set, for the run loop to see it ran
} em_t;

// the next instruction a copy of the guest's (a host SIGILL there is the guest's undefined instruction),
// temps the registers spilled to BT_SPILL's slots in order, 5 bits each, 31 none
static void note_copied(em_t *e, uint32_t temps) {
  if (e->ncopied == 192) return;
  e->copied_temps[e->ncopied] = temps;
  e->copied[e->ncopied++] = ((uint32_t)e->n << 8) | (uint32_t)e->idx;
}
#define NO_TEMPS 0x1FFFFFFu


static void E(em_t *e, uint32_t w) { if (e->n < MAXW) e->w[e->n++] = w; else e->overflow = 1; }
static int newlabel(em_t *e) { e->label[e->nlabel] = -1; return e->nlabel++; }
static void bind(em_t *e, int l) { e->label[l] = e->n; }
static void branch_to(em_t *e, uint32_t w, int l) { e->fix[e->nfix].at = e->n; e->fix[e->nfix++].label = l; E(e, w); }

static uint32_t ldr_x(int t, int n, int off) { return 0xF9400000 | ((uint32_t)(off / 8) << 10) | (n << 5) | t; }
static uint32_t str_x(int t, int n, int off) { return 0xF9000000 | ((uint32_t)(off / 8) << 10) | (n << 5) | t; }
static uint32_t mov_x(int d, int m) { return 0xAA0003E0 | (m << 16) | d; }
static uint32_t add_ext(int d, int n, int m, int opt, int amt) { return 0x8B200000 | (m << 16) | (opt << 13) | (amt << 10) | (n << 5) | d; }
static uint32_t add_lsl(int d, int n, int m, int s) { return 0x8B000000 | (m << 16) | (s << 10) | (n << 5) | d; }
static uint32_t eor_x(int d, int n, int m) { return 0xCA000000 | (m << 16) | (n << 5) | d; }
static uint32_t lsr_x(int d, int n, int s) { return 0xD340FC00 | (s << 16) | (n << 5) | d; }
static uint32_t ubfx_x(int d, int n, int lsb, int w) { return 0xD3400000 | (lsb << 16) | ((lsb + w - 1) << 10) | (n << 5) | d; }
static uint32_t addi(int d, int n, int imm) { return 0x91000000 | (imm << 10) | (n << 5) | d; }
static void ldr_sp(em_t *e, int t, int off) { E(e, ldr_x(t, 31, off)); }
static void str_sp(em_t *e, int t, int off) { E(e, str_x(t, 31, off)); }

static void mov_imm(em_t *e, int d, uint64_t v) {
  int first = 1;
  for (int hw = 0; hw < 4; hw++) {
    uint32_t h = (v >> (16 * hw)) & 0xFFFF;
    if (!h && !(first && hw == 3)) continue;
    E(e, (first ? 0xD2800000 : 0xF2800000) | (hw << 21) | (h << 5) | d);
    first = 0;
  }
  if (first) E(e, 0xD2800000 | d);
}
// d = n + imm, n and d not SP; scratch for an immediate that does not fit
static void add_imm(em_t *e, int d, int n, int64_t imm, int scratch) {
  if (!imm) { if (d != n) E(e, mov_x(d, n)); return; }
  if (imm > 0 && imm < 4096) { E(e, addi(d, n, (int)imm)); return; }
  if (imm < 0 && imm > -4096) { E(e, 0xD1000000 | ((uint32_t)-imm << 10) | (n << 5) | d); return; }
  mov_imm(e, scratch, (uint64_t)imm);
  E(e, add_lsl(d, n, scratch, 0));
}

// guest x15-x17 into the context: the dispatcher's registers from here on
static void save3(em_t *e) {
  E(e, 0xA9000000 | ((BT_X(15) / 8) << 15) | (16 << 10) | (31 << 5) | 15);  // stp x15, x16, [sp, #X15]
  str_sp(e, 17, BT_X(17));
}
// the stepped instruction has run: BT_LINK 2 (movz x17, #2), no site, so nothing is chained
static void step_over(em_t *e) { E(e, 0xD2800040 | 17); str_sp(e, 17, BT_LINK); }
// to pc through the dispatcher, x15-x17 saved
static void goto_dispatch(em_t *e, uint64_t pc) {
  if (e->one) step_over(e);
  mov_imm(e, 16, pc);
  ldr_sp(e, 17, BT_DISPATCH);
  E(e, 0xD61F0220);  // br x17
}
// a direct exit to pc through sites the run loop chains straight to pc's block (BT_SITE_OPEN). intact: guest
// x15-x17 still in their registers, saved here, and a first site before that (bt.h, BT_LINK's bit 0)
static void goto_direct(em_t *e, uint64_t pc, int intact) {
  if (intact) {
    E(e, BT_SITE_OPEN);
    save3(e);
  }
  E(e, BT_SITE_OPEN);
  E(e, 0x10000000 | ((intact ? 1u : 0u) << 29) | (0x7FFFFu << 5) | 17);  // adr x17, the site (+1: intact)
  str_sp(e, 17, BT_LINK);
  goto_dispatch(e, pc);
}
static void exit_saved(em_t *e, int reason, uint64_t pc, int has_info, uint64_t info) {
  if (has_info) { mov_imm(e, 17, info); str_sp(e, 17, BT_FINFO); }
  mov_imm(e, 16, pc);
  str_sp(e, 16, BT_PC);
  mov_imm(e, 17, reason);
  str_sp(e, 17, BT_REASON);
  ldr_sp(e, 17, BT_EXIT);
  E(e, 0xD61F0220);
}
static void exit_now(em_t *e, int reason, uint64_t pc, int has_info, uint64_t info) {
  save3(e);
  exit_saved(e, reason, pc, has_info, info);
}

// ---- temporaries: registers the instruction does not name, saved around their use

static int pick(uint32_t *used) {
  static const int order[] = {9, 10, 11, 12, 13, 14, 8, 7, 6, 5, 4, 3, 2, 1, 0, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30};
  for (size_t k = 0; k < sizeof order / sizeof *order; k++)
    if (!(*used & (1u << order[k]))) { *used |= 1u << order[k]; return order[k]; }
  return -1;
}
static int pick_pair(uint32_t *used) {
  for (int r = 0; r < 30; r += 2) {
    if (r == 18 || r == 16) continue;
    if (!(*used & (3u << r))) { *used |= 3u << r; return r; }
  }
  return -1;
}

// ---- memory accesses

static int reg_slot(int r) { return r == 31 ? BT_SP : BT_X(18); }

static uint32_t subst(uint32_t w, const field_t *f, int nf, int R) {
  for (int k = 0; k < nf; k++)
    if (((w >> f[k].shift) & 31) == 18) w = (w & ~(31u << f[k].shift)) | ((uint32_t)R << f[k].shift);
  return w;
}
static int names18(const memop_t *op, int rw) {
  for (int k = 0; k < op->nf; k++)
    if (((op->core >> op->f[k].shift) & 31) == 18 && (op->f[k].rw & rw)) return 1;
  return 0;
}

static void emit_core(em_t *e, const memop_t *op, int A, int B, int C, int R, uint32_t *used) {
  int fail, done;
  switch (op->kind) {
  case CORE_PLAIN:
    if (R >= 0 && names18(op, 1)) ldr_sp(e, R, BT_X(18));
    note_copied(e, e->cur_temps);
    E(e, (subst(op->core, op->f, op->nf, R) & ~(31u << 5)) | (A << 5));
    if (R >= 0 && names18(op, 2)) str_sp(e, R, BT_X(18));
    break;
  case CORE_CASP18: {
    int P = pick_pair(used), Q = pick_pair(used), rs = (op->core >> 16) & 31, rt = op->core & 31;
    if (P < 0 || Q < 0) { E(e, 0); break; }  // (cannot happen: few registers named)
    for (int k = 0; k < 4; k++) str_sp(e, k < 2 ? P + k : Q + k - 2, BT_SPILL + 8 * (8 + k));
    if (rs == 18) ldr_sp(e, P, BT_X(18)); else E(e, mov_x(P, rs));
    E(e, mov_x(P + 1, rs + 1));
    if (rt == 18) ldr_sp(e, Q, BT_X(18)); else E(e, mov_x(Q, rt));
    E(e, mov_x(Q + 1, rt + 1));
    E(e, (op->core & ~((31u << 16) | (31u << 5) | 31u)) | ((uint32_t)P << 16) | (A << 5) | (uint32_t)Q);
    if (rs == 18) str_sp(e, P, BT_X(18)); else E(e, mov_x(rs, P));
    E(e, mov_x(rs + 1, P + 1));
    for (int k = 0; k < 4; k++) ldr_sp(e, k < 2 ? P + k : Q + k - 2, BT_SPILL + 8 * (8 + k));
    break;
  }
  case CORE_ZVA:
    for (int k = 0; k < 4; k++) E(e, 0xA9000000 | ((uint32_t)(k * 2) << 15) | (31 << 10) | (A << 5) | 31);  // stp xzr, xzr
    break;
  case CORE_LDX: {
    // (into xzr: the value still read, for the store-exclusive to compare with)
    int t = op->rt == 18 ? R : op->rt == 31 ? B : op->rt;
    uint32_t sz = (uint32_t)__builtin_ctz(op->size) << 30;
    E(e, (op->acq ? 0x08DFFC00 : 0x39400000) | sz | (A << 5) | t);
    if (op->rt == 18) str_sp(e, R, BT_X(18));
    str_sp(e, A, BT_EXCL_VA);
    str_sp(e, t, BT_EXCL_V0);
    break;
  }
  case CORE_LDXP: {
    int t1 = op->rt == 18 ? R : op->rt == 31 ? B : op->rt;  // (not both x18: rt == rt2 is undefined)
    int t2 = op->rt2 == 18 ? R : op->rt2 == 31 ? C : op->rt2;
    E(e, (op->pair8 ? 0xA9400000 : 0x29400000) | ((uint32_t)t2 << 10) | (A << 5) | (uint32_t)t1);
    if (op->acq) E(e, 0xD50339BF);  // dmb ishld
    str_sp(e, A, BT_EXCL_VA);
    str_sp(e, t1, BT_EXCL_V0);
    str_sp(e, t2, BT_EXCL_V1);
    if (op->rt == 18 || op->rt2 == 18) str_sp(e, R, BT_X(18));
    break;
  }
  case CORE_STX: {
    // a store-exclusive succeeds when memory still holds what the load-exclusive read: a compare and swap
    fail = newlabel(e), done = newlabel(e);
    int t = op->rt;
    if (t == 18) { ldr_sp(e, R, BT_X(18)); t = R; }
    ldr_sp(e, B, BT_EXCL_VA);
    E(e, eor_x(B, B, A));
    branch_to(e, 0xB5000000 | B, fail);  // cbnz
    ldr_sp(e, B, BT_EXCL_V0);
    E(e, mov_x(C, B));
    uint32_t sz = (uint32_t)__builtin_ctz(op->size) << 30;
    E(e, 0x08A07C00 | sz | (op->rel ? 1u << 15 : 0) | (C << 16) | (A << 5) | t);  // cas{l} C, t, [A]
    E(e, eor_x(C, C, B));
    branch_to(e, 0xB5000000 | C, fail);
    int s = op->rs == 18 ? (R >= 0 ? R : B) : op->rs;
    E(e, 0x52800000 | s);  // movz ws, #0
    if (op->rs == 18) str_sp(e, s, BT_X(18));
    branch_to(e, 0x14000000, done);
    bind(e, fail);
    E(e, 0x52800020 | s);  // movz ws, #1
    if (op->rs == 18) str_sp(e, s, BT_X(18));
    bind(e, done);
    E(e, str_x(31, 31, BT_EXCL_VA));
    break;
  }
  case CORE_STXP: {
    fail = newlabel(e), done = newlabel(e);
    int P = pick_pair(used), Q = pick_pair(used);
    if (P < 0 || Q < 0) { E(e, 0); break; }  // (cannot happen: few registers named)
    for (int k = 0; k < 4; k++) str_sp(e, k < 2 ? P + k : Q + k - 2, BT_SPILL + 8 * (8 + k));
    ldr_sp(e, B, BT_EXCL_VA);
    E(e, eor_x(B, B, A));
    branch_to(e, 0xB5000000 | B, fail);
    ldr_sp(e, P, BT_EXCL_V0);
    ldr_sp(e, P + 1, BT_EXCL_V1);
    if (op->rt == 18) ldr_sp(e, Q, BT_X(18)); else E(e, mov_x(Q, op->rt));
    if (op->rt2 == 18) ldr_sp(e, Q + 1, BT_X(18)); else E(e, mov_x(Q + 1, op->rt2));
    E(e, 0x08207C00 | (op->pair8 ? 1u << 30 : 0) | (op->rel ? 1u << 15 : 0) | (P << 16) | (A << 5) | Q);  // casp{l}
    ldr_sp(e, B, BT_EXCL_V0);
    E(e, eor_x(B, B, P));
    branch_to(e, 0xB5000000 | B, fail);
    ldr_sp(e, B, BT_EXCL_V1);
    E(e, eor_x(B, B, P + 1));
    branch_to(e, 0xB5000000 | B, fail);
    for (int k = 0; k < 4; k++) ldr_sp(e, k < 2 ? P + k : Q + k - 2, BT_SPILL + 8 * (8 + k));
    int st = op->rs == 18 ? R : op->rs;
    E(e, 0x52800000 | st);
    branch_to(e, 0x14000000, done);
    bind(e, fail);
    for (int k = 0; k < 4; k++) ldr_sp(e, k < 2 ? P + k : Q + k - 2, BT_SPILL + 8 * (8 + k));
    E(e, 0x52800020 | st);
    bind(e, done);
    if (op->rs == 18) str_sp(e, R, BT_X(18));
    E(e, str_x(31, 31, BT_EXCL_VA));
    break;
  }
  }
}

static void emit_wb(em_t *e, const memop_t *op, int B, int C) {
  if (op->wb == WB_NONE) return;
  int64_t delta = op->wb == WB_POST || op->idx < 0 ? op->imm : 0;
  int n = op->base;
  if (n == 31 || n == 18) {
    ldr_sp(e, B, reg_slot(n));
    if (op->wbreg >= 0) {
      int m = op->wbreg == 18 ? (ldr_sp(e, C, BT_X(18)), C) : op->wbreg;
      E(e, add_lsl(B, B, m, 0));
    } else add_imm(e, B, B, delta, C);
    str_sp(e, B, reg_slot(n));
  } else if (op->wbreg >= 0) {
    int m = op->wbreg == 18 ? (ldr_sp(e, C, BT_X(18)), C) : op->wbreg;
    E(e, add_lsl(n, n, m, 0));
  } else add_imm(e, n, n, delta, C);
}

static uint32_t op_used(const memop_t *op) {
  uint32_t u = (1u << 18) | (1u << 16) | (1u << 17) | (1u << 15) | op->xused;  // (x15-x17: the exit stubs' own)
  if (op->base != 31 && !op->lit) u |= 1u << op->base;
  if (op->idx >= 0) u |= 1u << op->idx;
  if (op->wbreg >= 0) u |= 1u << op->wbreg;
  for (int k = 0; k < op->nf; k++) {
    int r = (op->core >> op->f[k].shift) & 31;
    if (r != 31) u |= 1u << r;
  }
  if (op->kind >= CORE_LDX) {
    if (op->rt != 31) u |= 1u << op->rt;
    if (op->rt2 != 31) u |= 1u << op->rt2;
    if (op->rs != 31) u |= 1u << op->rs;
  }
  return u & 0x7FFFFFFF;
}

static int op_names18(const memop_t *op) {
  if (op->kind >= CORE_LDX) return op->rt == 18 || op->rs == 18 || op->rt2 == 18;
  return names18(op, 3);
}

// temporaries to and from BT_SPILL (one at a time: pairs measured slower here)
static void spill(em_t *e, const int *temps, int n, int load) {
  for (int k = 0; k < n; k++) {
    if (load) ldr_sp(e, temps[k], BT_SPILL + 8 * k);
    else str_sp(e, temps[k], BT_SPILL + 8 * k);
  }
}
static void restore(em_t *e, const int *temps, int n) { spill(e, temps, n, 1); }

static void run_close(em_t *e) {
  if (!e->run_n) return;
  restore(e, e->run_t, e->run_n);
  e->run_n = 0;
  e->run_mask = 0;
  e->run_R = -1;
  e->cur_temps = NO_TEMPS;
}
// before an instruction naming the registers in mask (bit 31: one that needs the guest's state as it is)
static void run_needs(em_t *e, uint32_t mask) {
  if (e->run_n && (e->run_mask & mask)) run_close(e);
}
static void run_open(em_t *e, uint32_t used, int needR) {
  e->run_n = 0;
  for (int k = 0; k < 4; k++) e->run_t[e->run_n++] = pick(&used);
  e->run_R = needR ? pick(&used) : -1;
  if (needR) e->run_t[e->run_n++] = e->run_R;
  spill(e, e->run_t, e->run_n, 0);
  e->run_mask = 0;
  e->cur_temps = NO_TEMPS;
  for (int k = 0; k < e->run_n; k++) {
    e->run_mask |= 1u << e->run_t[k];
    e->cur_temps = (e->cur_temps & ~(31u << 5 * k)) | (uint32_t)e->run_t[k] << 5 * k;
  }
}

// guest address A looked up in the TLB, A the host address then; the position of the branch out on a miss, A as it was
static int emit_probe(em_t *e, const memop_t *op, int A, int B, int C, int D) {
  E(e, lsr_x(B, A, 12));
  E(e, 0x8B400000 | ((uint32_t)B << 16) | (12u << 10) | ((uint32_t)B << 5) | (uint32_t)B);  // add B, B, B, lsr #12
  E(e, ubfx_x(B, B, 0, BT_TLB_BITS));  // (bt_tlb_index)
  ldr_sp(e, C, BT_TLB);
  E(e, add_lsl(C, C, B, 5));
  if (op->size > 1) { E(e, addi(B, A, op->size - 1)); E(e, lsr_x(B, B, 12)); }
  else E(e, lsr_x(B, A, 12));
  E(e, 0xA9400000 | ((op->write ? 2u : 0u) << 15) | ((uint32_t)C << 10) | ((uint32_t)C << 5) | (uint32_t)D);  // ldp D, C, [C, #tag]
  E(e, eor_x(B, B, D));
  int at = e->n;
  E(e, 0xB5000000 | B);  // cbnz B, (miss)
  E(e, add_lsl(A, A, C, 0));
  // past a mispredicted miss, the host address 0 (below the host's __PAGEZERO), not a guess at one: no
  // flags to spare (they are the guest's), so a mask from B, zero on a hit, rather than CSEL and CSDB
  E(e, 0xDAC01000 | ((uint32_t)B << 5) | (uint32_t)D);  // clz D, B
  E(e, 0x93400000 | (6u << 16) | (6u << 10) | ((uint32_t)D << 5) | (uint32_t)D);  // sbfx D, D, #6, #1
  E(e, 0x8A000000 | ((uint32_t)D << 16) | ((uint32_t)A << 5) | (uint32_t)A);  // and A, A, D
  return at;
}

static void emit_memop(em_t *e, const memop_t *op) {
  uint32_t used = op_used(op);
  int needR = op_names18(op);
  if (e->run_n && ((e->run_mask & used) || (needR && e->run_R < 0))) run_close(e);
  if (!e->run_n) run_open(e, used, needR);
  used |= e->run_mask;
  slow_t *s = &e->slow[e->nslow++];
  memset(s, 0, sizeof *s);
  s->spat = -1;
  s->op = *op;
  s->pc = e->pc;
  s->A = e->run_t[0]; s->B = e->run_t[1]; s->C = e->run_t[2]; s->D = e->run_t[3];
  s->R = needR ? e->run_R : -1;
  s->ntemps = e->run_n;
  memcpy(s->temps, e->run_t, sizeof s->temps);
  int A = s->A, B = s->B, C = s->C, D = s->D;
  s->start = e->n;
  if (op->lit) mov_imm(e, A, op->litaddr);
  else {
    int base = op->base;
    if (base == 31 || base == 18) { ldr_sp(e, A, reg_slot(base)); base = A; }
    if (op->base == 31) {
      E(e, 0x92400C00 | ((uint32_t)A << 5) | (uint32_t)B);  // and B, A, #15
      s->spat = e->n;
      E(e, 0xB5000000 | B);  // cbnz B, (SP misaligned)
    }
    if (op->wb == WB_POST) { if (base != A) E(e, mov_x(A, base)); }
    else if (op->idx >= 0) {
      int m = op->idx == 18 ? (ldr_sp(e, B, BT_X(18)), B) : op->idx;
      E(e, add_ext(A, base, m, op->opt, op->amt));
    } else add_imm(e, A, base, op->imm, B);
  }
  if (op->kind == CORE_ZVA) E(e, 0x9240E400 | (58 << 16) | (A << 5) | A);  // and A, A, #~63 (N=1 immr=58 imms=57)
  s->misat = -1;
  if (op->align && op->size > 1) {
    E(e, addi(B, A, op->size - 1));
    E(e, eor_x(B, B, A));
    E(e, lsr_x(B, B, 4));
    s->misat = e->n;
    E(e, 0xB5000000 | B);  // cbnz B, (misaligned)
  }
  s->at = emit_probe(e, op, A, B, C, D);
  emit_core(e, op, A, B, C, s->R, &used);
  emit_wb(e, op, B, C);
  s->next = e->n;  // (the run goes on: its temporaries stay spilled)
}

static void patch19(em_t *e, int at, int to) { e->w[at] |= ((uint32_t)(to - at) & 0x7FFFF) << 5; }

// The code for an access that does not go straight through, short since every access has it: out to the run loop
// (bt_memx, x16 the bt_mem_t), and the two ways back in from there, right behind the bt_mem_t: to make the access,
// or its body on the bounce buffer. The run's temporaries stay spilled; the run loop restores them if it goes elsewhere.
static void reload3(em_t *e) {
  E(e, 0xA9400000 | ((BT_X(15) / 8) << 15) | (16 << 10) | (31 << 5) | 15);  // ldp x15, x16, [sp, #X15]
  ldr_sp(e, 17, BT_X(17));
}
static void jump(em_t *e, int to) { E(e, 0x14000000 | ((uint32_t)(to - e->n) & 0x3FFFFFF)); }
static void emit_slow(em_t *e, slow_t *s) {
  const memop_t *op = &s->op;
  uint32_t info = (uint32_t)op->size | (op->write ? BT_MEM_WRITE : 0) | (op->align ? BT_MEM_ALIGN : 0) | (op->bounce ? BT_MEM_BOUNCE : 0) |
                  (s->spat >= 0 ? BT_MEM_SPBASE : 0) | (op->wb != WB_NONE ? BT_MEM_WB | (uint32_t)op->base << 16 : 0);
  uint32_t temps = NO_TEMPS, used = op_used(op);
  for (int k = 0; k < s->ntemps; k++) {
    temps = (temps & ~(31u << 5 * k)) | (uint32_t)s->temps[k] << 5 * k;
    used |= 1u << s->temps[k];
  }
  int split = -1, off = -1;
  if (s->misat >= 0 && e->fex && op->split) {
    // x86 allows it: done here as FEX's own handler does on Linux, a plain access and a barrier. One that
    // crosses pages finds one of them missing, and the engine makes it (align.c), as all of them once it has made
    // a locked operation across 16 bytes: only the engine's lock keeps a store from being lost within one
    patch19(e, s->misat, e->n);
    s->misat = -1;
    info |= BT_MEM_SPLIT;
    ldr_sp(e, s->B, BT_NOSPLIT);
    off = e->n;
    E(e, 0xB5000000 | s->B);  // cbnz
    split = emit_probe(e, op, s->A, s->B, s->C, s->D);
    memop_t plain = *op;
    plain.core = op->split | (op->core & (3u << 30 | 31u));
    e->cur_temps = temps;
    if (op->write) E(e, 0xD5033BBF);  // dmb ish
    emit_core(e, &plain, s->A, s->B, s->C, s->R, &used);
    if (!op->write) E(e, 0xD50339BF);  // dmb ishld
    jump(e, s->next);  // (in the run still)
  }
  if (split >= 0) patch19(e, split, e->n), patch19(e, off, e->n);
  if (s->spat >= 0) patch19(e, s->spat, e->n);
  if (s->misat >= 0) patch19(e, s->misat, e->n);
  patch19(e, s->at, e->n);
  str_sp(e, s->A, BT_FVA);
  save3(e);
  E(e, 0x10000000 | (3u << 5) | 16);  // adr x16, the bt_mem_t
  ldr_sp(e, 17, BT_MEMX);
  E(e, 0xD61F0220);  // br x17
  int meta = e->n;
  E(e, info);
  E(e, temps);
  E(e, (uint32_t)s->pc);
  E(e, (uint32_t)(s->pc >> 32));
  E(e, 0);
  reload3(e);  // BT_MEM_BACK
  jump(e, s->start);
  if (!op->bounce) return;
  reload3(e);  // BT_MEM_CROSS
  E(e, addi(s->A, 31, BT_BOUNCE));
  e->cur_temps = temps;
  emit_core(e, op, s->A, s->B, s->C, s->R, &used);
  emit_wb(e, op, s->B, s->C);
  if (op->write) {  // (the host copies the buffer out)
    save3(e);
    E(e, 0x10000000 | ((uint32_t)(meta - e->n) & 0x7FFFF) << 5 | 16);  // adr x16, the bt_mem_t
    ldr_sp(e, 17, BT_STOREX);
    E(e, 0xD61F0220);
    if (e->n < MAXW) e->w[meta + 4] = (uint32_t)(e->n - meta);
    reload3(e);
  }
  jump(e, s->next);
}

static int64_t sext(uint64_t v, int bits) { return (int64_t)(v << (64 - bits)) >> (64 - bits); }

static void field(memop_t *op, int shift, int rw) { op->f[op->nf].shift = shift; op->f[op->nf].sp = 0; op->f[op->nf++].rw = rw; }

static void memop_init(memop_t *op, uint32_t insn) {
  memset(op, 0, sizeof *op);
  op->base = (insn >> 5) & 31;
  op->idx = -1;
  op->wbreg = -1;
  op->rt = op->rt2 = op->rs = 31;
}

// 1: an access decoded into op, 0: a prefetch (nothing to do), -1: not allowed
static int decode_mem(uint32_t insn, uint64_t pc, memop_t *op) {
  memop_init(op, insn);
  int size = insn >> 30, V = (insn >> 26) & 1, rt = insn & 31;
  if ((insn & 0x3B000000) == 0x39000000 || (insn & 0x3B200000) == 0x38000000 || (insn & 0x3B200C00) == 0x38200800) {
    int opc = (insn >> 22) & 3, scale;
    if (!V) {
      if (opc == 2 && size == 3) {  // PRFM, PRFUM; with writeback or unprivileged, unallocated
        int op4 = (insn >> 10) & 3;
        if ((insn & 0x3B200C00) == 0x38200800) return (insn >> 13) & 2 ? 0 : -1;  // (register offset: its extend checked)
        return (insn & 0x3B200000) == 0x38000000 && op4 ? -1 : 0;
      }
      if (opc == 3 && size >= 2) return -1;
      op->size = 1 << size; scale = size;
      op->write = opc == 0;
      field(op, 0, op->write ? 1 : 2);
    } else {
      if (opc & 2) { if (size) return -1; op->size = 16; scale = 4; op->write = opc == 2; }
      else { op->size = 1 << size; scale = size; op->write = opc == 0; }
    }
    op->core = (insn & 0xC4C0001F) | 0x39000000;
    op->bounce = 1;
    if ((insn & 0x3B000000) == 0x39000000) op->imm = (int64_t)(((insn >> 10) & 0xFFF) << scale);
    else if ((insn & 0x3B200C00) == 0x38200800) {
      op->idx = (insn >> 16) & 31;
      op->opt = (insn >> 13) & 7;
      if (!(op->opt & 2)) return -1;
      op->amt = (insn >> 12) & 1 ? scale : 0;
    } else {
      int64_t imm9 = sext((insn >> 12) & 0x1FF, 9);
      int op4 = (insn >> 10) & 3;
      if (op4 == 2 && V) return -1;
      op->imm = imm9;
      op->wb = op4 == 1 ? WB_POST : op4 == 3 ? WB_PRE : WB_NONE;
      if (op->wb && !V && op->base == rt && rt != 31) return -1;  // (unpredictable: the hardware's undefined)
    }
    return 1;
  }
  if ((insn & 0x3A000000) == 0x28000000) {  // pairs
    int opc = insn >> 30, L = (insn >> 22) & 1, idx = (insn >> 23) & 3, elem;
    if (!V) {
      if (opc == 0) elem = 4;
      else if (opc == 2) elem = 8;
      else if (opc == 1 && L && idx) elem = 4;  // LDPSW
      else return -1;
      field(op, 0, L ? 2 : 1);
      field(op, 10, L ? 2 : 1);
    } else {
      if (opc == 3) return -1;
      elem = 4 << opc;
    }
    int rt2 = (insn >> 10) & 31, rn = (insn >> 5) & 31;
    if (L && rt == rt2) return -1;  // (as the hardware takes these unpredictable forms: undefined)
    if (!V && idx != 2 && idx && rn != 31 && (rn == rt || rn == rt2)) return -1;
    op->size = 2 * elem;
    op->write = !L;
    op->imm = sext((insn >> 15) & 0x7F, 7) * elem;
    op->wb = idx == 1 ? WB_POST : idx == 3 ? WB_PRE : WB_NONE;
    op->core = (insn & 0xC4407C1F) | 0x29000000;
    op->bounce = 1;
    return 1;
  }
  if ((insn & 0x3B000000) == 0x18000000) {  // literal
    int opc = insn >> 30;
    static const uint32_t gp[3] = {0xB9400000, 0xF9400000, 0xB9800000}, fp[3] = {0xBD400000, 0xFD400000, 0x3DC00000};
    static const int gsz[3] = {4, 8, 4}, fsz[3] = {4, 8, 16};
    if (opc == 3) { if (!V) return 0; return -1; }
    op->core = (V ? fp[opc] : gp[opc]) | rt;
    op->size = V ? fsz[opc] : gsz[opc];
    if (!V) field(op, 0, 2);
    op->lit = 1;
    op->litaddr = pc + (uint64_t)(sext((insn >> 5) & 0x7FFFF, 19) * 4);
    op->bounce = 1;
    return 1;
  }
  if ((insn & 0x3F000000) == 0x08000000) {  // exclusives, ordered, compare and swap
    int o2 = (insn >> 23) & 1, L = (insn >> 22) & 1, o1 = (insn >> 21) & 1, o0 = (insn >> 15) & 1;
    int rs = (insn >> 16) & 31, rt2 = (insn >> 10) & 31;
    op->align = 1;
    // (fields the architecture says should be ones: required for CAS and CASP, ignored for the others, as
    // the hardware does)
    if (o2 && o1) {  // CAS
      if (rt2 != 31) return -1;
      op->size = 1 << size; op->write = 1;
      op->core = insn;
      field(op, 16, 3); field(op, 0, 1);
      return 1;
    }
    if (!o2 && o1 && size < 2) {  // CASP
      if (rt2 != 31 || (rs & 1) || (rt & 1)) return -1;  // (x30's pair: x30 and xzr)
      if (rs == 18 || rt == 18) op->kind = CORE_CASP18;  // (a pair naming x18: through a pair of temporaries)
      op->size = 2 * (4 << size); op->write = 1;
      op->core = insn;
      field(op, 16, 3); field(op, 0, 1);
      op->xused = (1u << (rs + 1)) | (1u << (rt + 1));
      return 1;
    }
    if (o2) {  // LDAR, STLR; LDLAR, STLLR (no LORegions: the same)
      if (!L) op->split = 0x39000000;
      op->size = 1 << size; op->write = !L;
      op->core = insn | (31u << 16) | (31u << 10) | (1u << 15);
      field(op, 0, L ? 2 : 1);
      return 1;
    }
    if (L || !o1) rs = L ? 31 : rs, rt2 = o1 ? rt2 : 31;
    op->rt = rt; op->rs = rs; op->rt2 = rt2; op->acq = L && o0; op->rel = !L && o0;
    if (!o1) {
      op->size = 1 << size;
      if (L) op->kind = CORE_LDX;
      else { op->kind = CORE_STX; op->write = 1; }
    } else {
      op->pair8 = size == 3;
      op->size = 2 * (size == 3 ? 8 : 4);
      if (L) { if (rt == rt2) return -1; op->kind = CORE_LDXP; }
      else { op->kind = CORE_STXP; op->write = 1; }
    }
    return 1;
  }
  if ((insn & 0x3F200C00) == 0x38200000) {  // atomics, LDAPR
    int o3 = (insn >> 15) & 1, opc = (insn >> 12) & 7;
    op->size = 1 << size; op->align = 1; op->core = insn;
    if (o3 && opc == 4) {  // LDAPR: A set, R clear
      if (((insn >> 16) & 31) != 31 || ((insn >> 22) & 3) != 2) return -1;
      op->split = 0x39400000;
      field(op, 0, 2);
      return 1;
    }
    if (o3 && opc) return -1;
    op->write = 1;
    field(op, 16, 1); field(op, 0, 2);
    return 1;
  }
  if ((insn & 0x3F200C00) == 0x19000000) {  // LDAPUR, STLUR
    int opc = (insn >> 22) & 3;
    if ((opc == 2 && size == 3) || (opc == 3 && size >= 2)) return -1;
    op->size = 1 << size; op->write = opc == 0; op->align = 1;
    op->imm = sext((insn >> 12) & 0x1FF, 9);
    op->core = insn & ~(0x1FFu << 12);
    op->split = 0x39000000 | (uint32_t)opc << 22;
    field(op, 0, op->write ? 1 : 2);
    return 1;
  }
  if ((insn & 0xFF200400) == 0xF8200400) {  // LDRAA, LDRAB: pointer authentication is off, a plain load
    op->size = 8;
    op->imm = sext((((insn >> 22) & 1) << 9) | ((insn >> 12) & 0x1FF), 10) * 8;
    op->wb = (insn >> 11) & 1 ? WB_PRE : WB_NONE;
    if (op->wb && op->base == rt && rt != 31) return -1;
    op->core = 0xF9400000 | rt;
    field(op, 0, 2);
    op->bounce = 1;
    return 1;
  }
  if ((insn & 0xBFBF0000) == 0x0C000000 || (insn & 0xBFA00000) == 0x0C800000) {  // SIMD multiple structures
    int opcode = (insn >> 12) & 15, n;
    switch (opcode) {
    case 0: case 2: n = 4; break;
    case 4: case 6: n = 3; break;
    case 7: n = 1; break;
    case 8: case 10: n = 2; break;
    default: return -1;
    }
    if (opcode != 7 && opcode != 10 && opcode != 6 && opcode != 2 && ((insn >> 10) & 3) == 3 && !((insn >> 30) & 1)) return -1;  // 1D: LD1/ST1 only
    op->size = n * ((insn >> 30) & 1 ? 16 : 8);
    op->write = !((insn >> 22) & 1);
    op->core = insn & ~((1u << 23) | (0x3Fu << 16));
    op->bounce = 1;
    if ((insn >> 23) & 1) {
      int rm = (insn >> 16) & 31;
      op->wb = WB_POST;
      if (rm == 31) op->imm = op->size; else op->wbreg = rm;
    }
    return 1;
  }
  if ((insn & 0xBF9F0000) == 0x0D000000 || (insn & 0xBF800000) == 0x0D800000) {  // SIMD single structure
    int L = (insn >> 22) & 1, R = (insn >> 21) & 1, opcode = (insn >> 13) & 7, S = (insn >> 12) & 1, sz = (insn >> 10) & 3;
    int selem = (((opcode & 1) << 1) | R) + 1, esize;
    switch (opcode >> 1) {
    case 0: esize = 1; break;
    case 1: if (sz & 1) return -1; esize = 2; break;
    case 2: if (sz & 2) return -1; if (sz & 1) { if (S) return -1; esize = 8; } else esize = 4; break;
    default: if (!L || S) return -1; esize = 1 << sz; break;
    }
    op->size = selem * esize;
    op->write = !L;
    op->core = insn & ~((1u << 23) | (0x1Fu << 16));
    op->bounce = 1;
    if ((insn >> 23) & 1) {
      int rm = (insn >> 16) & 31;
      op->wb = WB_POST;
      if (rm == 31) op->imm = op->size; else op->wbreg = rm;
    }
    return 1;
  }
  return -1;
}

// ---- data processing: the general register fields, so x18 and SP can be stood in for

// n fields, 0 none, -1 not allowed, -2 an instruction with no effect here (pointer authentication off)
static int dp_fields(uint32_t insn, field_t *f) {
  int n = 0;
#define F(sh, s, r) (f[n].shift = (sh), f[n].sp = (s), f[n++].rw = (r))
  if (((insn >> 26) & 7) == 4) {  // data processing, immediate
    int op = (insn >> 23) & 7, opc = (insn >> 29) & 3;
    switch (op) {
    case 2: F(0, !((insn >> 29) & 1), 2); F(5, 1, 1); return n;  // add/sub immediate
    case 4: F(0, opc != 3, 2); F(5, 0, 1); return n;            // logical immediate
    case 5: if (opc == 1) return -1; F(0, 0, opc == 3 ? 3 : 2); return n;  // move wide
    case 6: if (opc == 3) return -1; F(0, 0, opc == 1 ? 3 : 2); F(5, 0, 1); return n;  // bitfield
    case 7: F(0, 0, 2); F(5, 0, 1); F(16, 0, 1); return n;     // extract
    default: return -1;
    }
  }
  if (((insn >> 25) & 7) == 5) {  // data processing, register
    int op0 = (insn >> 30) & 1, op1 = (insn >> 28) & 1, op2 = (insn >> 21) & 15, op3 = (insn >> 10) & 63;
    if (!op1) {
      if (op2 & 8 && op2 & 1) { F(0, !((insn >> 29) & 1), 2); F(5, 1, 1); F(16, 0, 1); return n; }  // add/sub extended
      F(0, 0, 2); F(5, 0, 1); F(16, 0, 1); return n;  // logical, add/sub shifted
    }
    if (op2 & 8) { F(0, 0, 2); F(5, 0, 1); F(16, 0, 1); F(10, 0, 1); return n; }  // 3-source
    switch (op2) {
    case 0:
      if (op3 == 0) { F(0, 0, 2); F(5, 0, 1); F(16, 0, 1); return n; }  // ADC, SBC
      if ((op3 & 0x1F) == 1 || (op3 & 0xF) == 2) { F(5, 0, 1); return n; }  // RMIF, SETF
      return -1;
    case 2:  // conditional compare
      if ((insn >> 11) & 1) { F(5, 0, 1); return n; }
      F(5, 0, 1); F(16, 0, 1); return n;
    case 4: F(0, 0, 2); F(5, 0, 1); F(16, 0, 1); return n;  // conditional select
    case 6:
      if ((insn >> 29) & 1) return -1;  // (S: SUBPS, the tag instruction, or unallocated)
      if (!op0) {  // 2-source: PACGA and the tag instructions are not offered
        int opcode = (insn >> 10) & 63;
        if (opcode == 0 || opcode == 4 || opcode == 5 || opcode == 12) return -1;
        F(0, 0, 2); F(5, 0, 1); F(16, 0, 1); return n;
      }
      if (((insn >> 16) & 31) == 1) {  // PAC*, AUT*, XPAC*: keys off, no effect
        int opcode = (insn >> 10) & 63, rn = (insn >> 5) & 31;
        if (!(insn >> 31) || opcode > 17 || (opcode >= 8 && rn != 31)) return -1;
        return -2;
      }
      if ((insn >> 16) & 31) return -1;
      F(0, 0, 2); F(5, 0, 1); return n;  // 1-source
    default: return -1;
    }
  }
  if (((insn >> 25) & 7) == 7) {  // SIMD and floating point: only a few name general registers
    if ((insn & 0x5F20FC00) == 0x1E200000) {  // conversion between floating point and integer
      int opcode = (insn >> 16) & 7;
      if (opcode == 2 || opcode == 3 || opcode == 7) F(5, 0, 1); else F(0, 0, 2);
      return n;
    }
    if ((insn & 0x5F200000) == 0x1E000000) {  // to and from fixed point
      int opcode = (insn >> 16) & 7;
      if (opcode == 2 || opcode == 3) F(5, 0, 1); else F(0, 0, 2);
      return n;
    }
    if ((insn & 0x9FE08400) == 0x0E000400 && !((insn >> 29) & 1)) {  // copy
      int imm4 = (insn >> 11) & 15;
      if (imm4 == 1 || imm4 == 3) F(5, 0, 1);
      else if (imm4 == 5 || imm4 == 7) F(0, 0, 2);
      return n;
    }
    return 0;
  }
  return -1;
#undef F
}

// an instruction copied, x18 and SP replaced by temporaries loaded from and stored back to the context
static void emit_copy(em_t *e, uint32_t insn, const field_t *f, int nf) {
  int need18 = 0, needsp = 0;
  uint32_t used = (1u << 18) | (1u << 15) | (1u << 16) | (1u << 17);
  for (int k = 0; k < nf; k++) {
    int r = (insn >> f[k].shift) & 31;
    if (r == 18) need18 |= f[k].rw;
    else if (r == 31 && f[k].sp) needsp |= f[k].rw;
    else if (r != 31) used |= 1u << r;
  }
  if (!need18 && !needsp) {
    run_needs(e, used & ~((1u << 18) | (1u << 15) | (1u << 16) | (1u << 17)));
    note_copied(e, e->cur_temps);
    E(e, insn);
    return;
  }
  run_close(e);  // (its own temporaries use the spill slots)
  int T18 = need18 ? pick(&used) : -1, TSP = needsp ? pick(&used) : -1;
  if (T18 >= 0) str_sp(e, T18, BT_SPILL);
  if (TSP >= 0) str_sp(e, TSP, BT_SPILL + 8);
  if (need18 & 1) ldr_sp(e, T18, BT_X(18));
  if (needsp & 1) ldr_sp(e, TSP, BT_SP);
  for (int k = 0; k < nf; k++) {
    int r = (insn >> f[k].shift) & 31;
    if (r == 18) insn = (insn & ~(31u << f[k].shift)) | ((uint32_t)T18 << f[k].shift);
    else if (r == 31 && f[k].sp) insn = (insn & ~(31u << f[k].shift)) | ((uint32_t)TSP << f[k].shift);
  }
  note_copied(e, (NO_TEMPS & ~0x3FFu) | (uint32_t)(T18 >= 0 ? T18 : 31) | (uint32_t)(TSP >= 0 ? TSP : 31) << 5);
  E(e, insn);
  if (need18 & 2) str_sp(e, T18, BT_X(18));
  if (needsp & 2) str_sp(e, TSP, BT_SP);
  if (T18 >= 0) ldr_sp(e, T18, BT_SPILL);
  if (TSP >= 0) ldr_sp(e, TSP, BT_SPILL + 8);
}

// a general register's value into or out of the context-held x18 through a temporary
static void set_reg_imm(em_t *e, int d, uint64_t v) {
  if (d == 31) return;
  if (d != 18) { mov_imm(e, d, v); return; }
  str_sp(e, 9, BT_SPILL);
  mov_imm(e, 9, v);
  str_sp(e, 9, BT_X(18));
  ldr_sp(e, 9, BT_SPILL);
}

static uint64_t ctr_value;
uint64_t bt_ctr_el0(void) {
  if (!ctr_value) {
    uint64_t line = 0;
    size_t sz = sizeof line;
    if (sysctlbyname("hw.cachelinesize", &line, &sz, NULL, 0) || line < 16 || (line & (line - 1))) line = 64;
    uint64_t l = (uint64_t)__builtin_ctzll(line) - 2;
    // IDC (no clean to the point of unification needed); DIC clear, so JITs invalidate with ic ivau
    ctr_value = (1ull << 31) | (1ull << 28) | (4ull << 24) | (4ull << 20) | (l << 16) | (3ull << 14) | l;
  }
  return ctr_value;
}

enum { CONT, END };

static int sysreg_key(uint32_t insn) {
  int o0 = (insn >> 19) & 1, op1 = (insn >> 16) & 7, crn = (insn >> 12) & 15, crm = (insn >> 8) & 15, op2 = (insn >> 5) & 7;
  return ((2 + o0) << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2;
}
#define SR(op0, op1, crn, crm, op2) (((op0) << 14) | ((op1) << 11) | ((crn) << 7) | ((crm) << 3) | (op2))

static uint32_t sysreg_iss(uint32_t insn) {
  uint32_t o0 = (insn >> 19) & 1, op1 = (insn >> 16) & 7, crn = (insn >> 12) & 15, crm = (insn >> 8) & 15, op2 = (insn >> 5) & 7;
  uint32_t rt = insn & 31, L = (insn >> 21) & 1;
  return ((2 + o0) << 20) | (op2 << 17) | (op1 << 14) | (crn << 10) | (rt << 5) | (crm << 1) | L;
}

static int translate_system(em_t *e, uint32_t insn, uint64_t pc) {
  int rt = insn & 31;
  if ((insn & 0xFFFFF01F) == 0xD503201F) {  // hints
    int h = (insn >> 5) & 0x7F;
    if (h == 2 || h == 3) E(e, 0xD503203F);  // WFE, WFI: yield (no monitor arms an event here)
    else if (h == 0 || h == 1 || h == 4 || h == 5 || (h >= 16 && h <= 20)) E(e, insn);
    return CONT;  // others, PAC and BTI included: no effect
  }
  if ((insn & 0xFFFFF01F) == 0xD503301F) {  // barriers, CLREX
    int op2 = (insn >> 5) & 7;
    if (op2 == 2) { E(e, str_x(31, 31, BT_EXCL_VA)); return CONT; }
    // (copies: one the host lacks, SB for instance, is the guest's undefined instruction)
    if (op2 == 4 || op2 == 5 || op2 == 7 || op2 == 1) { note_copied(e, e->cur_temps); E(e, insn); return CONT; }
    if (op2 == 6) { note_copied(e, e->cur_temps); E(e, insn); save3(e); goto_dispatch(e, pc + 4); return END; }  // ISB: back through the dispatcher
    exit_now(e, BT_EXIT_UNDEF, pc, 0, 0);
    return END;
  }
  if ((insn & 0xFFF8F01F) == 0xD500401F) {  // MSR (immediate)
    int op1 = (insn >> 16) & 7, op2 = (insn >> 5) & 7;
    if ((op1 == 0 && op2 <= 2) || (op1 == 3 && (op2 == 1 || op2 == 2))) { note_copied(e, e->cur_temps); E(e, insn); return CONT; }
    exit_now(e, BT_EXIT_UNDEF, pc, 0, 0);
    return END;
  }
  if ((insn & 0xFFD80000) == 0xD5080000) {  // SYS, SYSL
    int L = (insn >> 21) & 1, op1 = (insn >> 16) & 7, crn = (insn >> 12) & 15, crm = (insn >> 8) & 15, op2 = (insn >> 5) & 7;
    if (!L && op1 == 3 && crn == 7 && op2 == 1) {
      if (crm == 4) {  // DC ZVA
        memop_t op;
        memop_init(&op, insn);
        op.base = rt == 31 ? -1 : rt;
        if (rt == 31) { op.lit = 1; op.litaddr = 0; }
        op.size = 64; op.write = 1; op.kind = CORE_ZVA;
        emit_memop(e, &op);
        return CONT;
      }
      if (crm == 5) {  // IC IVAU: the translations of that code go
        save3(e);
        if (rt == 18) ldr_sp(e, 16, BT_X(18)); else if (rt == 31) E(e, 0xD2800010); else E(e, mov_x(16, rt));
        str_sp(e, 16, BT_FVA);
        exit_saved(e, BT_EXIT_ICIVAU, pc + 4, 0, 0);
        return END;
      }
      if (crm == 10 || crm == 11 || crm == 12 || crm == 13 || crm == 14) return CONT;  // cleans: coherent here
    }
    exit_now(e, BT_EXIT_SYSREG, pc, 1, (0x18ull << 26) | (1ull << 25) | sysreg_iss(insn));
    return END;
  }
  if ((insn & 0xFFD00000) == 0xD5100000) {  // MRS, MSR (register)
    int L = (insn >> 21) & 1, key = sysreg_key(insn);
    if (key == SR(3, 3, 13, 0, 2) || (key == SR(3, 3, 13, 0, 3) && L)) {  // TPIDR_EL0, TPIDRRO_EL0
      int slot = key == SR(3, 3, 13, 0, 2) ? BT_TPIDR : BT_TPIDRRO;
      if (rt == 18) {
        str_sp(e, 9, BT_SPILL);
        if (L) { ldr_sp(e, 9, slot); str_sp(e, 9, BT_X(18)); } else { ldr_sp(e, 9, BT_X(18)); str_sp(e, 9, slot); }
        ldr_sp(e, 9, BT_SPILL);
      } else if (L) { if (rt != 31) ldr_sp(e, rt, slot); }
      else str_sp(e, rt, slot);
      return CONT;
    }
    if (key == SR(3, 3, 0, 0, 1) && L) { set_reg_imm(e, rt, bt_ctr_el0()); return CONT; }  // CTR_EL0
    if (key == SR(3, 3, 14, 0, 1) || key == SR(3, 3, 14, 0, 5)) insn += 1 << 5;  // CNTPCT(SS): the virtual counter
    key = sysreg_key(insn);
    int rw_ok = key == SR(3, 3, 4, 2, 0) || key == SR(3, 3, 4, 4, 0) || key == SR(3, 3, 4, 4, 1) || key == SR(3, 3, 4, 2, 5) ||
                key == SR(3, 3, 4, 2, 6);
    int r_ok = key == SR(3, 3, 0, 0, 7) || key == SR(3, 3, 14, 0, 0) || key == SR(3, 3, 14, 0, 2) || key == SR(3, 3, 14, 0, 6);
    if (rw_ok || (r_ok && L)) {
      field_t f = {0, 0, L ? 2 : 1};
      emit_copy(e, insn, &f, 1);
      return CONT;
    }
    exit_now(e, BT_EXIT_SYSREG, pc, 1, (0x18ull << 26) | (1ull << 25) | sysreg_iss(insn));
    return END;
  }
  if ((insn & 0xFFE0001F) == 0xD4000001) { exit_now(e, BT_EXIT_SVC, pc + 4, 1, (insn >> 5) & 0xFFFF); return END; }
  if ((insn & 0xFFE0001F) == 0xD4200000) { exit_now(e, BT_EXIT_BRK, pc, 1, (insn >> 5) & 0xFFFF); return END; }
  exit_now(e, BT_EXIT_UNDEF, pc, 0, 0);
  return END;
}

// a conditional branch when taken: a direct exit after the block's code, which goes on past the branch
static int side_exit(em_t *e, uint64_t to) {
  int l = newlabel(e);
  e->side[e->nside].label = l;
  e->side[e->nside++].to = to;
  return l;
}

static int translate_branch(em_t *e, uint32_t insn, uint64_t pc) {
  if (insn == 0x14000001 && !e->one) return CONT;  // (FEX's exits not linked yet)
  if ((insn & 0x7C000000) == 0x14000000) {  // B, BL
    uint64_t to = pc + (uint64_t)(sext(insn & 0x3FFFFFF, 26) * 4);
    if (insn >> 31) mov_imm(e, 30, pc + 4);
    goto_direct(e, to, 1);
    return END;
  }
  if ((insn & 0xFF000000) == 0x54000000) {  // B.cond, BC.cond
    uint64_t to = pc + (uint64_t)(sext((insn >> 5) & 0x7FFFF, 19) * 4);
    if (!e->one) { branch_to(e, 0x54000000 | (insn & 15), side_exit(e, to)); return CONT; }
    int taken = newlabel(e);
    branch_to(e, 0x54000000 | (insn & 15), taken);
    goto_direct(e, pc + 4, 1);
    bind(e, taken);
    goto_direct(e, to, 1);
    return END;
  }
  if ((insn & 0x7E000000) == 0x34000000 || (insn & 0x7E000000) == 0x36000000) {  // CBZ, CBNZ, TBZ, TBNZ
    int tb = (insn & 0x7E000000) == 0x36000000, rt = insn & 31;
    uint64_t to = tb ? pc + (uint64_t)(sext((insn >> 5) & 0x3FFF, 14) * 4) : pc + (uint64_t)(sext((insn >> 5) & 0x7FFFF, 19) * 4);
    int intact = rt != 18;
    if (!e->one && intact) {
      if (tb) {  // (its reach is short of a long block's end)
        E(e, ((insn & 0xFFF80000) ^ (1u << 24)) | (2u << 5) | (uint32_t)rt);
        branch_to(e, 0x14000000, side_exit(e, to));
      } else branch_to(e, (insn & 0xFF000000) | (uint32_t)rt, side_exit(e, to));
      return CONT;
    }
    if (!intact) { save3(e); ldr_sp(e, 16, BT_X(18)); rt = 16; }
    int taken = newlabel(e);
    uint32_t w = tb ? (insn & 0xFFF80000) : (insn & 0xFF000000);
    branch_to(e, w | (uint32_t)rt, taken);
    goto_direct(e, pc + 4, intact);
    bind(e, taken);
    goto_direct(e, to, intact);
    return END;
  }
  if ((insn & 0xFE000000) == 0xD6000000) {  // branch to register
    int opc = (insn >> 21) & 15, op2 = (insn >> 16) & 31, op3 = (insn >> 10) & 63, rn = (insn >> 5) & 31, op4 = insn & 31;
    int ok = op2 == 31 && (op3 == 0 ? op4 == 0 : (op3 == 2 || op3 == 3));
    if (!ok || !(opc == 0 || opc == 1 || opc == 2 || opc == 8 || opc == 9)) { exit_now(e, BT_EXIT_UNDEF, pc, 0, 0); return END; }
    if (opc == 2 && op3) rn = 30;  // RETAA, RETAB
    save3(e);
    if (rn == 18) ldr_sp(e, 16, BT_X(18));
    else if (rn == 31) E(e, 0xD2800010);
    else if (rn != 16) E(e, mov_x(16, rn));
    if (opc == 1 || opc == 9) mov_imm(e, 30, pc + 4);
    if (e->one) { step_over(e); ldr_sp(e, 17, BT_DISPATCH); E(e, 0xD61F0220); return END; }
    // the jump cache looked up here, not in the dispatcher: an indirect branch of its own for each site
    // predicts far better than the one all of them share (no POLL check: the block's entry has one)
    E(e, 0xCA400000 | (16u << 16) | ((uint32_t)BT_JC_FOLD << 10) | (16u << 5) | 15u);  // eor x15, x16, x16, lsr #FOLD
    E(e, ubfx_x(15, 15, 2, BT_JC_BITS));
    E(e, add_ext(15, 31, 15, 3, 4));  // add x15, sp, x15, uxtx #4
    E(e, addi(15, 15, BT_JC));
    E(e, 0xA9400000 | (15u << 10) | (15u << 5) | 17u);  // ldp x17, x15, [x15]
    E(e, eor_x(17, 17, 16));
    E(e, 0xB5000000 | (2u << 5) | 17u);  // cbnz x17, +2
    E(e, 0xD61F01E0);  // br x15
    ldr_sp(e, 17, BT_DISPATCH);
    E(e, 0xD61F0220);
    return END;
  }
  return translate_system(e, insn, pc);
}

static int translate_one(em_t *e, uint32_t insn, uint64_t pc) {
  int g26 = (insn >> 26) & 7, g25 = (insn >> 25) & 7;
  if (!((insn >> 27) & 3)) { run_close(e); exit_now(e, BT_EXIT_UNDEF, pc, 0, 0); return END; }
  if (g26 == 5) {
    // hints, CLREX and the barriers but ISB name no register: a run goes on across them
    int quiet = (insn & 0xFFFFF01F) == 0xD503201F || ((insn & 0xFFFFF01F) == 0xD503301F && (0xB6 >> ((insn >> 5) & 7) & 1));  // (op2 1, 2, 4, 5, 7)
    if (!quiet) run_close(e);
    return translate_branch(e, insn, pc);
  }
  if (((insn >> 27) & 1) && !((insn >> 25) & 1)) {  // loads and stores
    memop_t op;
    int r = decode_mem(insn, pc, &op);
    if (r < 0) { run_close(e); exit_now(e, BT_EXIT_UNDEF, pc, 0, 0); return END; }
    if (r) emit_memop(e, &op);
    return CONT;
  }
  if (g26 == 4 && ((insn >> 24) & 3) == 0) {  // ADR, ADRP (op 00x)
    int rd = insn & 31;
    int64_t imm = sext(((insn >> 5) & 0x7FFFF) << 2 | ((insn >> 29) & 3), 21);
    uint64_t v = insn >> 31 ? (pc & ~0xFFFull) + (uint64_t)(imm << 12) : pc + (uint64_t)imm;
    if (rd == 18) run_close(e); else if (rd != 31) run_needs(e, 1u << rd);
    set_reg_imm(e, rd, v);
    return CONT;
  }
  (void)g25;
  field_t f[4];
  int n = dp_fields(insn, f);
  if (n == -2) return CONT;
  if (n < 0) { run_close(e); exit_now(e, BT_EXIT_UNDEF, pc, 0, 0); return END; }
  emit_copy(e, insn, f, n);
  return CONT;
}

static void resolve(em_t *e) {
  for (int k = 0; k < e->nfix; k++) {
    int at = e->fix[k].at, to = e->label[e->fix[k].label];
    uint32_t w = e->w[at];
    int32_t d = to - at;
    if ((w & 0x7C000000) == 0x14000000) e->w[at] = (w & 0xFC000000) | ((uint32_t)d & 0x3FFFFFF);
    else if ((w & 0x7E000000) == 0x36000000) e->w[at] = w | (((uint32_t)d & 0x3FFF) << 5);
    else e->w[at] = w | (((uint32_t)d & 0x7FFFF) << 5);
  }
}

bt_block_t *bt_translate(mm_t *m, uint64_t pc, int breaks, uint64_t *esr, uint64_t *far) {
  uint64_t one = pc & BT_ONE;
  pc &= ~BT_ONE;
  uint64_t e0 = bt_walk(m, pc);
  if (!e0 || (e0 & PTE_UXN)) {
    *esr = (0x20ull << 26) | (1ull << 25) | (e0 ? 0x0F : 0x07);
    *far = pc;
    return NULL;
  }
  const uint32_t *code = (const uint32_t *)((uint8_t *)pa_host(e0 & PTE_ADDR) + (pc & (PG - 1)));
  static __thread em_t *em;
  if (!em) em = malloc(sizeof *em);
  em_t *e = em;
  e->n = e->nfix = e->nlabel = e->nslow = e->nside = e->ncopied = e->overflow = e->one = 0;
  e->run_n = 0, e->run_mask = 0, e->run_R = -1, e->cur_temps = NO_TEMPS;
  // the poll stub, then the entry: chained blocks pass no dispatcher, so each checks POLL itself (a kick, a flush)
  goto_dispatch(e, pc);
  int entry = e->n;
  ldr_sp(e, 17, BT_POLL);
  E(e, 0xB5000000 | ((uint32_t)(-(entry + 1) & 0x7FFFF) << 5) | 17);  // cbnz x17, the stub
  E(e, 0xA9400000 | ((BT_X(15) / 8) << 15) | (16 << 10) | (31 << 5) | 15);  // ldp x15, x16, [sp, #X15]
  ldr_sp(e, 17, BT_X(17));
  e->one = one != 0;
  e->fex = m->fex != NULL;
  int k = 0;
  for (;; k++) {
    uint64_t at = pc + 4 * (uint64_t)k;
    if (k == (one ? 1 : 64) || (k && breaks && bt_break_at(m->bt, at)) || (at & ~(PG - 1)) != (pc & ~(PG - 1)) || e->nslow >= 60 || e->n > MAXW - 2048) {
      run_close(e);
      goto_direct(e, at, 1);
      break;
    }
    e->pc = at;
    e->idx = k;
    uint32_t insn = __atomic_load_n(&code[k], __ATOMIC_RELAXED);
    if (translate_one(e, insn, at) == END) { k++; break; }
  }
  for (int s = 0; s < e->nside; s++) { bind(e, e->side[s].label); goto_direct(e, e->side[s].to, 1); }
  for (int s = 0; s < e->nslow; s++) emit_slow(e, &e->slow[s]);
  resolve(e);
  if (e->overflow) DIE("bt: block at %#llx too large", pc);
  bt_block_t *b = calloc(1, sizeof *b);
  b->pc = pc | one;
  b->pa = e0 & PTE_ADDR;
  b->ninsns = (uint32_t)k;
  b->ncopied = (uint32_t)e->ncopied;
  if (e->ncopied) {
    b->copied = malloc(e->ncopied * 8);
    memcpy(b->copied, e->copied, e->ncopied * 4);
    b->copied_temps = b->copied + e->ncopied;
    memcpy(b->copied_temps, e->copied_temps, e->ncopied * 4);
  }
  size_t bytes = (size_t)e->n * 4;
  b->code = bt_code_alloc(bytes, b);
  b->entry = (uint32_t *)b->code + entry;
  b->fast = (uint32_t *)b->entry + 4;  // (past the POLL check and the reload of x15-x17)
  pthread_jit_write_protect_np(0);
  memcpy(b->code, e->w, bytes);
  pthread_jit_write_protect_np(1);
  sys_icache_invalidate(b->code, bytes);
  return b;
}

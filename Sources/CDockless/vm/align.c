// Alignment faults (DFSC 0x21) in translated x86 code. An ordered access or an atomic that crosses a 16-byte
// granule faults even with FEAT_LSE2: x86 allows it (a split lock, or with software TSO any load or store), so
// the engine performs the one instruction itself and resumes after it, as FEX's unaligned handler does on
// Linux. Like that handler it is atomic only against other emulated accesses (split_lock), not against a
// vCPU touching the same bytes at the same time. (The translator makes an ordered load or store that stays in a page
// itself until the first locked operation made here: vcpu_split_lock.) Native arm64 code gets Linux's SIGBUS instead (task.c).
#include "vm.h"

static pthread_mutex_t split_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t st_nalign = 0;

static uint64_t get(const uint8_t *b, int n) { uint64_t v = 0; memcpy(&v, b, n); return v; }
static void put(uint8_t *b, uint64_t v, int n) { memcpy(b, &v, n); }
static uint64_t trunc_to(uint64_t v, int n) { return n == 8 ? v : v & ((1ull << (n * 8)) - 1); }
static int64_t sext(uint64_t v, int n) { return n == 8 ? (int64_t)v : (int64_t)(v << (64 - n * 8)) >> (64 - n * 8); }

static uint64_t rmw(int o3, int opc, uint64_t old, uint64_t s, int n) {
  if (o3) return s;  // SWP
  switch (opc) {
  case 0: return old + s;   // ADD
  case 1: return old & ~s;  // CLR
  case 2: return old ^ s;   // EOR
  case 3: return old | s;   // SET
  case 4: return sext(old, n) > sext(s, n) ? old : s;  // SMAX
  case 5: return sext(old, n) < sext(s, n) ? old : s;  // SMIN
  case 6: return trunc_to(old, n) > trunc_to(s, n) ? old : s;  // UMAX
  default: return trunc_to(old, n) < trunc_to(s, n) ? old : s;  // UMIN
  }
}

// the instruction at pc as the CPU fetched it: FEX's runtime pages lie above the program's address limit,
// outside what user_read reaches
int insn_at(mm_t *m, uint64_t pc, uint32_t *insn) {
  if (pc & 3) return -EFAULT;
  pthread_mutex_lock(&m->lock);
  uint64_t *e = pte_walk(m, m->root, pc, 0);
  int ok = e && (*e & PTE_VALID) && !(*e & PTE_UXN);
  if (ok) memcpy(insn, pa_host((*e & PTE_ADDR) + (pc & (PG - 1))), 4);
  pthread_mutex_unlock(&m->lock);
  return ok ? 0 : -EFAULT;
}

// 0: done, PC advanced; -ENOSYS: not an instruction handled here; -EFAULT: a byte not accessible as the
// instruction needs, *addr where (the page that failed) and *code SEGV_MAPERR (1) or SEGV_ACCERR (2); -EINVAL:
// a fault of x86's own, CMPXCHG16B on an operand not 16-byte aligned (#GP); -EINTR: a watchpoint is on it
int align_emulate(vtask_t *t, uint64_t pc, uint64_t *addr, int *code) {
  uint32_t insn;
  if (insn_at(t->mm, pc, &insn)) return -ENOSYS;
  regs_t r;
  vcpu_get_regs(&t->vcpu, &r);
  int rn = (insn >> 5) & 31, rt = insn & 31, rs = (insn >> 16) & 31;
  uint64_t base = rn == 31 ? r.sp : r.x[rn];
  uint64_t *xt = rt == 31 ? NULL : &r.x[rt];
  int n = 1 << (insn >> 30);
  enum { LOAD, LOADS64, LOADS32, STORE, RMW, CAS, CASP } kind;
  uint64_t va = base;
  if ((insn & 0x3FFFFC00) == 0x38BFC000 || (insn & 0x3FFFFC00) == 0x08DFFC00) kind = LOAD;  // LDAPR, LDAR
  else if ((insn & 0x3FFFFC00) == 0x089FFC00) kind = STORE;                              // STLR
  else if ((insn & 0x3F200C00) == 0x19000000) {                                          // LDAPUR*, STLUR
    va = base + (uint64_t)((int64_t)((uint64_t)((insn >> 12) & 0x1FF) << 55) >> 55);
    int opc = (insn >> 22) & 3;
    kind = opc == 0 ? STORE : opc == 1 ? LOAD : opc == 2 ? LOADS64 : LOADS32;
    if (n == 8 && opc >= 2) return -ENOSYS;
  } else if ((insn & 0x3F200C00) == 0x38200000) kind = RMW;  // LDADD, LDCLR, LDEOR, LDSET, LD[SU]MAX/MIN, SWP
  else if ((insn & 0x3FA07C00) == 0x08A07C00) kind = CAS;
  else if ((insn & 0xBFA07C00) == 0x08207C00) { kind = CASP; n = insn & (1u << 30) ? 8 : 4; }
  else return -ENOSYS;
  if (kind == RMW && ((insn >> 15) & 1) && ((insn >> 12) & 7)) return -ENOSYS;  // (o3 with another opc: not an RMW)
  if (kind == CASP && ((rs & 1) || (rt & 1))) return -ENOSYS;
  int len = kind == CASP ? 2 * n : n;
  // (FEX's CMPXCHG16B is a 64-bit CASP: x86 requires its operand aligned, a general protection fault otherwise;
  // CMPXCHG8B, a 32-bit pair, has no such rule)
  if (kind == CASP && n == 8 && (va & 15)) return -EINVAL;
  // Every page the instruction touches, resolved and checked before a byte moves, and the address space held
  // to the end: no half-done write, none landing in a page mapped there meanwhile. A compare-and-swap needs
  // its operand writable whatever the comparison (x86's CMPXCHG).
  int write = kind == STORE || kind == RMW || kind == CAS || kind == CASP;
  if (pt_watched(t, va, len, write)) { *addr = va; return -EINTR; }
  if (kind >= RMW) vcpu_split_lock(&t->vcpu);
  uint64_t last = va + len - 1;
  uint8_t b[16], *h0, *h1 = NULL;
  mm_t *m = t->mm;
  pthread_mutex_lock(&split_lock);
  pthread_mutex_lock(&m->lock);
  uint64_t bad = va;
  int ok = mm_range_ok(m, va, len) && (h0 = guest_ptr_locked(m, va, write));
  if (ok && (last >> 12) != (va >> 12) && !(h1 = guest_ptr_locked(m, last & ~(PG - 1), write))) ok = 0, bad = last & ~(PG - 1);
  if (!ok) {
    *addr = bad;
    *code = vma_find(m, bad) ? 2 : 1;
    pthread_mutex_unlock(&m->lock);
    pthread_mutex_unlock(&split_lock);
    return -EFAULT;
  }
  size_t first = h1 ? PG - (va & (PG - 1)) : (size_t)len;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if (kind != STORE) { memcpy(b, h0, first); if (h1) memcpy(b + first, h1, len - first); }
  int put_back = 0;
  if (kind == LOAD) { if (xt) *xt = get(b, n); }
  else if (kind == LOADS64) { if (xt) *xt = (uint64_t)sext(get(b, n), n); }
  else if (kind == LOADS32) { if (xt) *xt = (uint32_t)sext(get(b, n), n); }
  else if (kind == STORE) { put(b, rt == 31 ? 0 : r.x[rt], n); put_back = 1; }
  else if (kind == RMW) {
    uint64_t old = get(b, n), s = rs == 31 ? 0 : r.x[rs];
    put(b, rmw((insn >> 15) & 1, (insn >> 12) & 7, old, s, n), n);
    put_back = 1;
    if (xt) *xt = old;
  } else if (kind == CAS) {
    uint64_t old = get(b, n), cmp = rs == 31 ? 0 : trunc_to(r.x[rs], n);
    if (old == cmp) { put(b, rt == 31 ? 0 : r.x[rt], n); put_back = 1; }
    if (rs != 31) r.x[rs] = old;
  } else {  // CASP: Rs, Rs+1 compared and given the old pair; Rt, Rt+1 stored
    uint64_t o0 = get(b, n), o1 = get(b + n, n);
    uint64_t c0 = rs == 31 ? 0 : trunc_to(r.x[rs], n), c1 = rs == 31 ? 0 : trunc_to(r.x[rs + 1], n);
    if (o0 == c0 && o1 == c1) {
      put(b, rt == 31 ? 0 : r.x[rt], n);
      put(b + n, rt == 31 ? 0 : r.x[rt + 1], n);
      put_back = 1;
    }
    if (rs != 31) { r.x[rs] = o0; r.x[rs + 1] = o1; }
  }
  if (put_back) { memcpy(h0, b, first); if (h1) memcpy(h1, b + first, len - first); }
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  pthread_mutex_unlock(&m->lock);
  pthread_mutex_unlock(&split_lock);
  r.pc = pc + 4;
  vcpu_set_regs(&t->vcpu, &r);
  __atomic_add_fetch(&st_nalign, 1, __ATOMIC_RELAXED);
  return 0;
}

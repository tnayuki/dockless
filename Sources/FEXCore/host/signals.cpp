// Linux x86 signal frames and the register state shared by both ABIs.
#include "FEXHost.h"
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/X86Enums.h>
#include <algorithm>

using namespace FEXCore::X86State;

namespace Frame64 {  // the kernel's x86-64 layouts
  constexpr size_t UC_MCONTEXT = 40, UC_SIGMASK = 296, UC_SIZE = 304;
  constexpr size_t FRAME_SIZE = 8 + UC_SIZE + 128;  // pretcode, ucontext, siginfo
  // sigcontext's registers in order (r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp), FEX's numbering of
  // them (an instruction's: rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi)
  using namespace FEXCore::X86State;
  constexpr int ORDER[] = {8, 9, 10, 11, 12, 13, 14, 15, REG_RDI, REG_RSI, REG_RBP, REG_RBX, REG_RDX, REG_RAX, REG_RCX, REG_RSP};
} // namespace Frame64

// FEX indexes the physical x87 register file. FXSAVE stores it in stack
// order, but the tag bits still identify physical registers.
static uint16_t x87_status(const CPU &s) {
  uint16_t sw = (s.flags[X87FLAG_TOP_LOC] & 7) << 11;
  for (unsigned i = 0; i < 16; ++i)
    if (i < 11 || i > 13) sw |= (s.flags[X87FLAG_BASE + i] & 1) << i;
  return sw;
}
static void set_x87_status(CPU &s, uint16_t sw) {
  s.flags[X87FLAG_TOP_LOC] = (sw >> 11) & 7;
  for (unsigned i = 0; i < 16; ++i)
    if (i < 11 || i > 13) s.flags[X87FLAG_BASE + i] = (sw >> i) & 1;
}
static void fxsave(FEXCore::Core::CPUState& S, uint8_t* fx) {
  memset(fx, 0, 512);
  memcpy(fx, &S.FCW, 2);
  uint16_t sw = x87_status(S);
  memcpy(fx + 2, &sw, 2);
  fx[4] = S.AbridgedFTW;
  memcpy(fx + 8, &S.FIP, 8);
  memcpy(fx + 24, &S.mxcsr, 4);
  uint32_t mask = 0xffff;
  memcpy(fx + 28, &mask, 4);
  for (int i = 0; i < 8; i++) memcpy(fx + 32 + 16 * i, S.mm[(S.flags[X87FLAG_TOP_LOC] + i) & 7], 16);
  for (int i = 0; i < 16; i++) memcpy(fx + 160 + 16 * i, S.xmm.sse.data[i], 16);
}
static void fxrstor(FEXCore::Core::CPUState& S, const uint8_t* fx) {
  memcpy(&S.FCW, fx, 2);
  uint16_t sw;
  memcpy(&sw, fx + 2, 2);
  set_x87_status(S, sw);
  S.AbridgedFTW = fx[4];
  memcpy(&S.FIP, fx + 8, 8);
  memcpy(&S.mxcsr, fx + 24, 4);
  for (int i = 0; i < 8; i++) memcpy(S.mm[(S.flags[X87FLAG_TOP_LOC] + i) & 7], fx + 32 + 16 * i, 16);
  for (int i = 0; i < 16; i++) memcpy(S.xmm.sse.data[i], fx + 160 + 16 * i, 16);
}

// the YMM registers' upper halves too, as Linux's frame has them (XSAVE's layout: x87 and SSE, the header,
// then YMM_Hi128; the magic numbers that say it is there): FEX's AVX, which a handler's own AVX code (glibc's
// memcpy, its vzeroupper) would otherwise change under the code it interrupted, an AVX memmove's vectors
// halfway through. FEX keeps them in avx_high (Arm without SVE256, all dockless runs on)
namespace XState {
  constexpr uint32_t MAGIC1 = 0x46505853, MAGIC2 = 0x46505845;  // FP_XSTATE_MAGIC1, 2
  constexpr size_t SW = 464, HDR = 512, YMMH = 576, SIZE = YMMH + 256, TOTAL = SIZE + 4;
  constexpr uint64_t FEATURES = 7;  // x87, SSE, YMM
} // namespace XState
static void xsave(FEXCore::Core::CPUState& S, uint8_t* fx) {
  using namespace XState;
  fxsave(S, fx);
  uint32_t sw[12] = {MAGIC1, (uint32_t)TOTAL, (uint32_t)FEATURES, 0, (uint32_t)SIZE};  // magic1, extended_size, xfeatures (64-bit), xstate_size
  memcpy(fx + SW, sw, sizeof sw);
  memset(fx + HDR, 0, 64);
  memcpy(fx + HDR, &FEATURES, 8);  // xstate_bv
  for (int i = 0; i < 16; i++) memcpy(fx + YMMH + 16 * i, S.avx_high[i], 16);
  memcpy(fx + SIZE, &MAGIC2, 4);
}
static void xrstor(FEXCore::Core::CPUState& S, const uint8_t* fx) {
  using namespace XState;
  fxrstor(S, fx);
  uint32_t m1, size, m2;
  memcpy(&m1, fx + SW, 4);
  memcpy(&size, fx + SW + 4, 4);
  if (m1 != MAGIC1 || size < TOTAL) return;  // (a frame of x87 and SSE alone: the upper halves left as they are)
  memcpy(&m2, fx + SIZE, 4);
  if (m2 != MAGIC2) return;
  uint64_t bv;
  memcpy(&bv, fx + HDR, 8);
  for (int i = 0; i < 16; i++) {
    if (bv & 4) memcpy(S.avx_high[i], fx + YMMH + 16 * i, 16);
    else memset(S.avx_high[i], 0, 16);  // (YMM's state not in it: its initial one, zeros)
  }
}

static U flags_of(fex_thread *t) {
  auto &h = t->jit->CurrentFrame->State;
  auto &s = t->cpu();
  memcpy(h.flags, s.flags, sizeof s.flags);
  h.pf_raw = s.pf_raw;
  h.af_raw = s.af_raw;
  return t->context()->ReconstructCompactedEFLAGS(t->jit, false, nullptr, 0);
}

static void set_flags(fex_thread *t, U flags) {
  auto &h = t->jit->CurrentFrame->State;
  auto &s = t->cpu();
  memcpy(h.flags, s.flags, sizeof s.flags);
  t->context()->SetFlagsFromCompactedEFLAGS(t->jit, flags);
  memcpy(s.flags, h.flags, sizeof s.flags);
  s.pf_raw = h.pf_raw;
  s.af_raw = h.af_raw;
}

namespace Frame32 {
using Word = uint32_t;
struct Machine {
  Word gs, fs, es, ds, regs[8], trap, error, ip, cs, flags, sp, ss, fp, mask, cr2;
};
struct User {
  Word flags, link, stack, status, size;
  Machine mc;
  Word mask[2];
};
struct Legacy {
  Word ret, sig;
  Machine mc;
  uint8_t unused[624];  // sizeof(_fpstate_32), retained for extramask's offset
  Word high;
  uint8_t code[8];
};
struct Realtime {
  Word ret, sig, pinfo, puc;
  Word info[32];
  User uc;
  uint8_t code[8];
};
static_assert(sizeof(Machine) == 88 && sizeof(Legacy) == 732 && sizeof(Realtime) == 268);
constexpr int order[] = {REG_RDI, REG_RSI, REG_RBP, REG_RSP, REG_RBX, REG_RDX, REG_RCX, REG_RAX};
// On i386 the 64-byte-aligned XSAVE area is preceded by the i387 environment.
constexpr size_t prefix = 112;
constexpr Word fp_size = prefix + XState::TOTAL;
static int deliver(fex_thread *t, int sig, U handler, U flags, U restorer, U mask, U alt, U size, const void *info) {
  auto &s = t->cpu();
  auto m = t->space();
  bool rt = flags & 4;  // SA_SIGINFO
  U rsp = uint32_t(s.gregs[REG_RSP]);
  bool on_alt = size && rsp > alt && rsp - alt <= size;
  U top = (flags & 0x08000000) && size && !on_alt ? alt + size : rsp;
  size_t bytes = rt ? sizeof(Realtime) : sizeof(Legacy);
  U fp = ((top - XState::TOTAL) & ~63ULL) - prefix;
  U sp = ((fp - bytes + 4) & ~15ULL) - 4;
  if (top > I386_LIMIT || sp >= top || (on_alt && sp < alt)) return -1;
  Word env[fp_size / 4]{};
  auto fx = reinterpret_cast<uint8_t *>(env) + prefix;
  xsave(s, fx);
  memcpy(fx + XState::SW + 4, &fp_size, 4);
  env[0] = 0xffff0000 | s.FCW;
  env[1] = 0xffff0000 | x87_status(s);
  env[2] = 0xffff0000;
  env[3] = s.FIP;
  env[4] = s.cs_idx;
  env[6] = 0xffff0000 | s.ds_idx;
  env[27] = env[1] & 0xffff;  // status and FXSR magic
  for (unsigned i = 0; i < 8; ++i) {
    unsigned exponent = s.mm[i][1] & 0x7fff;
    U significand = s.mm[i][0];
    unsigned tag = 3;  // empty
    if (s.AbridgedFTW & (1 << i)) {
      if (!exponent && !significand) tag = 1;  // zero
      else tag = exponent && exponent != 0x7fff && (significand >> 63) ? 0 : 2;
    }
    env[2] |= tag << (i * 2);
    memcpy(reinterpret_cast<uint8_t *>(env) + 28 + 10 * i, fx + 32 + 16 * i, 10);
  }
  Machine mc{};
  mc.gs = s.gs_idx; mc.fs = s.fs_idx; mc.es = s.es_idx; mc.ds = s.ds_idx;
  for (int i = 0; i < 8; ++i) mc.regs[i] = s.gregs[order[i]];
  mc.ip = s.rip; mc.cs = s.cs_idx; mc.flags = flags_of(t); mc.sp = rsp; mc.ss = s.ss_idx;
  mc.fp = fp; mc.mask = mask;
  if (sig == 11) memcpy(&mc.cr2, static_cast<const uint8_t *>(info) + 16, 4);
  if (user_write(m, fp, env, sizeof env)) return -1;
  Word pinfo = 0, puc = 0;
  if (rt) {
    Realtime f{};
    f.ret = restorer; f.sig = sig;
    f.pinfo = pinfo = sp + offsetof(Realtime, info);
    f.puc = puc = sp + offsetof(Realtime, uc);
    auto src = static_cast<const uint8_t *>(info);
    memcpy(f.info, src, 12);
    memcpy(f.info + 3, src + 16, 112);
    if (sig == 31 && f.info[2] == 1) memcpy(f.info + 4, src + 24, 8);  // SIGSYS
    // a POLL_* code's (SIGIO's, F_SETSIG's; vm/i386.c's INFO the same): si_band a word, then si_fd
    else if (f.info[2] >= 1 && f.info[2] <= 6 && sig != 4 && sig != 5 && sig != 7 && sig != 8 && sig != 11 && sig != 17 && sig != 31) memcpy(f.info + 4, src + 24, 4);
    f.uc.flags = 1;
    f.uc.stack = alt; f.uc.status = size ? on_alt : 2; f.uc.size = size;
    f.uc.mc = mc;
    memcpy(f.uc.mask, &mask, 8);
    memcpy(f.code, "\xb8\xad\0\0\0\xcd\x80", 8);
    if (user_write(m, sp, &f, sizeof f)) return -1;
  } else {
    Legacy f{};
    f.ret = restorer; f.sig = sig; f.mc = mc; f.high = mask >> 32;
    memcpy(f.code, "\x58\xb8\x77\0\0\0\xcd\x80", 8);
    if (user_write(m, sp, &f, sizeof f)) return -1;
  }
  s.gregs[REG_RSP] = sp;
  s.gregs[REG_RAX] = sig;
  s.gregs[REG_RDX] = pinfo;
  s.gregs[REG_RCX] = puc;
  s.rip = handler;
  set_flags(t, mc.flags & ~0x700U);
  return 0;
}

static int restore(fex_thread *t, U *mask, U *alt, U *size) {
  auto &s = t->cpu();
  auto m = t->space();
  U sp = uint32_t(s.gregs[REG_RSP]);
  Machine mc;
  if (t->number == 173) {
    User uc;
    if (sp < 4 || user_read(m, sp - 4 + offsetof(Realtime, uc), &uc, sizeof uc)) return -1;
    mc = uc.mc;
    memcpy(mask, uc.mask, 8);
    *alt = uc.stack;
    *size = uc.status & 2 ? 0 : uc.size;
  } else {
    Word high;
    if (sp < 8 || user_read(m, sp, &mc, sizeof mc) || user_read(m, sp - 8 + offsetof(Legacy, high), &high, 4)) return -1;
    *mask = mc.mask | (U(high) << 32);
  }
  if (mc.fp) {
    uint8_t buf[fp_size]{};
    auto fx = buf + prefix;
    if (user_read(m, mc.fp, buf, prefix + 512)) return -1;
    Word magic;
    memcpy(&magic, fx + XState::SW, 4);
    if (magic == XState::MAGIC1 && user_read(m, U(mc.fp) + prefix + 512, fx + 512, XState::TOTAL - 512)) return -1;
    // The handler can edit the i387 fields in the legacy prefix.
    memcpy(fx, buf, 2);
    memcpy(fx + 2, buf + 4, 2);
    memcpy(fx + 8, buf + 12, 4);
    memset(fx + 12, 0, 4);
    uint16_t tags;
    memcpy(&tags, buf + 8, 2);
    fx[4] = 0;
    for (int i = 0; i < 8; ++i) {
      if (((tags >> (2 * i)) & 3) != 3) fx[4] |= 1 << i;
      memcpy(fx + 32 + 16 * i, buf + 28 + 10 * i, 10);
    }
    xrstor(s, fx);
  }
  for (int i = 0; i < 8; ++i) s.gregs[order[i]] = mc.regs[i];
  s.gs_idx = mc.gs; s.fs_idx = mc.fs; s.es_idx = mc.es; s.ds_idx = mc.ds;
  t->restore_segment_bases();
  s.rip = mc.ip;
  set_flags(t, mc.flags);
  return 0;
}
} // namespace Frame32

int fex_signal(fex_thread *t, int sig, U handler, U flags, U restorer, U mask, U alt, U size, const void *info) {
  if (t->compat()) return Frame32::deliver(t, sig, handler, flags, restorer, mask, alt, size, info);
  using namespace Frame64;
  auto &s = t->cpu();
  auto m = t->space();
  U rsp = s.gregs[REG_RSP];
  bool on_alt = size && rsp > alt && rsp - alt <= size;
  U top = ((flags & 0x08000000) && size && !on_alt) ? alt + size : rsp - 128;
  U fx = (top - XState::TOTAL) & ~63ULL, sp = ((fx - FRAME_SIZE) & ~15ULL) - 8;
  U frame[FRAME_SIZE / 8]{};
  uint8_t fp[XState::TOTAL];
  xsave(s, fp);
  frame[0] = restorer;
  auto uc = frame + 1;
  uc[0] = 1;
  uc[2] = alt;
  uc[3] = size ? on_alt : 2;
  uc[4] = size;
  uc[UC_SIGMASK / 8] = mask;
  auto mc = uc + UC_MCONTEXT / 8;
  for (int i = 0; i < 16; i++) mc[i] = s.gregs[ORDER[i]];
  mc[16] = s.rip;
  mc[17] = flags_of(t);
  mc[18] = 0x002b000000000033ULL;
  mc[23] = fx;
  memcpy(uc + UC_SIZE / 8, info, 128);
  if (top >= X86_LIMIT || sp >= top || user_write(m, fx, fp, sizeof fp) || user_write(m, sp, frame, sizeof frame)) return -1;
  s.gregs[REG_RSP] = sp;
  s.gregs[REG_RDI] = sig;
  s.gregs[REG_RSI] = sp + 8 + UC_SIZE;
  s.gregs[REG_RDX] = sp + 8;
  s.gregs[REG_RAX] = 0;
  s.rip = handler;
  set_flags(t, mc[17] & ~0x700ULL);
  return 0;
}

// user_regs_struct's first: r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi
static constexpr int user_order[] = {15, 14, 13, 12, REG_RBP, REG_RBX, 11, 10, 9, 8, REG_RAX, REG_RCX, REG_RDX, REG_RSI, REG_RDI};
void fex_user_regs(fex_thread *t, U *out) {
  auto &s = t->cpu();
  U mask = t->compat() ? UINT32_MAX : UINT64_MAX;
  for (int i = 0; i < 15; i++) out[i] = s.gregs[user_order[i]] & mask;
  out[15] = t->number;
  out[16] = s.rip & mask;
  out[18] = flags_of(t);
  out[19] = s.gregs[REG_RSP] & mask;
  out[21] = t->compat() ? 0 : s.fs_cached;
  out[22] = t->compat() ? 0 : s.gs_cached;
  if (t->compat()) {
    out[17] = s.cs_idx; out[20] = s.ss_idx;
    out[23] = s.ds_idx; out[24] = s.es_idx; out[25] = s.fs_idx; out[26] = s.gs_idx;
  } else {  // Linux's selectors for 64-bit code and its stack
    out[17] = 0x33; out[20] = 0x2b;
    out[23] = out[24] = out[25] = out[26] = 0;
  }
}
void fex_user_fp(fex_thread *t, uint8_t *out) {
  static_assert(FEX_XSTATE == XState::SIZE);
  uint8_t fx[XState::TOTAL];
  xsave(t->cpu(), fx);
  memset(fx + XState::SW, 0, 48);
  memcpy(fx + XState::SW, &XState::FEATURES, 8);  // (XCR0, where a signal's frame has its magic number)
  memcpy(out, fx, XState::SIZE);
}

// what a tracer wrote (its selectors checked already). The flags a program may set, as Linux's FLAG_MASK, but TF:
// a step is PTRACE_SINGLESTEP's alone (fex_step)
void fex_set_user_regs(fex_thread *t, const U *in) {
  constexpr U FLAGS = 0x40cd5;  // CF PF AF ZF SF DF OF AC
  auto &s = t->cpu();
  U mask = t->compat() ? UINT32_MAX : UINT64_MAX;
  for (int i = 0; i < 15; i++) s.gregs[user_order[i]] = in[i] & mask;
  t->number = in[15] & mask;
  s.rip = in[16] & mask;
  s.gregs[REG_RSP] = in[19] & mask;
  set_flags(t, (flags_of(t) & ~FLAGS) | (in[18] & FLAGS));
  if (t->compat()) {
    s.cs_idx = in[17]; s.ss_idx = in[20];
    s.ds_idx = in[23]; s.es_idx = in[24]; s.fs_idx = in[25]; s.gs_idx = in[26];
    t->restore_segment_bases();
  } else {
    s.fs_cached = in[21];
    s.gs_cached = in[22];
  }
}
int fex_set_user_fp(fex_thread *t, const uint8_t *in, size_t size) {
  using namespace XState;
  uint8_t fx[TOTAL]{};
  memcpy(fx, in, size);
  uint32_t mxcsr, sw[2] = {0, (uint32_t)TOTAL};
  memcpy(&mxcsr, fx + 24, 4);
  if (mxcsr >> 16) return -22;
  if (size == SIZE) {
    U hdr[8], bv;
    memcpy(hdr, fx + HDR, 64);
    if ((hdr[0] & ~FEATURES) || std::any_of(hdr + 1, hdr + 8, [](U w) { return w; })) return -22;  // (reserved; no compact form)
    bv = hdr[0];
    if (!(bv & 1)) {  // (not in it: its initial state)
      uint16_t fcw = 0x37f;
      memset(fx, 0, 24);
      memset(fx + 32, 0, 128);
      memcpy(fx, &fcw, 2);
    }
    if (!(bv & 2)) memset(fx + 160, 0, 256);
    sw[0] = MAGIC1;
    memcpy(fx + SIZE, &MAGIC2, 4);
  }
  memcpy(fx + SW, sw, sizeof sw);
  xrstor(t->cpu(), fx);
  return 0;
}

int fex_sigreturn(fex_thread *t, U *mask, U *alt, U *size) {
  if (t->compat()) return Frame32::restore(t, mask, alt, size);
  using namespace Frame64;
  auto &s = t->cpu();
  auto m = t->space();
  U uc[UC_SIZE / 8];
  if (user_read(m, s.gregs[REG_RSP], uc, sizeof uc)) return -1;
  auto mc = uc + UC_MCONTEXT / 8;
  if (mc[23]) {
    uint8_t fp[XState::TOTAL]{};
    if (user_read(m, mc[23], fp, 512)) return -1;
    uint32_t magic;
    memcpy(&magic, fp + XState::SW, 4);
    if (magic == XState::MAGIC1 && user_read(m, mc[23] + 512, fp + 512, sizeof fp - 512)) return -1;
    xrstor(s, fp);
  }
  for (int i = 0; i < 16; i++) s.gregs[ORDER[i]] = mc[i];
  s.rip = mc[16];
  set_flags(t, mc[17]);
  *mask = uc[UC_SIGMASK / 8];
  *alt = uc[2];
  *size = (uc[3] & 2) ? 0 : uc[4];
  return 0;
}

// A Windows x64 thread's registers in CONTEXT's order (rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8-r15), then
// rip; fx (512 bytes, optional) gets the FXSAVE image. Returns EFLAGS.
uint32_t fex_state64(fex_thread *t, U *regs, uint8_t *fx) {
  auto &s = t->cpu();
  memcpy(regs, s.gregs, 16 * sizeof(U));
  regs[16] = s.rip;
  if (fx) fxsave(s, fx);
  return uint32_t(flags_of(t));
}

// One register by that index (16: rip).
void fex_set64(fex_thread *t, int reg, U value) {
  auto &s = t->cpu();
  if (reg == 16) s.rip = value;
  else if (reg >= 0 && reg < 16) s.gregs[reg] = value;
}

void fex_resume64(fex_thread *t, const U *regs, uint32_t flags, const uint8_t *fx) {
  auto &s = t->cpu();
  memcpy(s.gregs, regs, 16 * sizeof(U));
  s.rip = regs[16];
  s.callret_sp = 0;
  set_flags(t, flags);
  if (fx) fxrstor(s, fx);
}

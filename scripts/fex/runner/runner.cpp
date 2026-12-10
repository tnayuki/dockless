// dkl-amd64: dockless's x86-64 runner. FEX's JIT (FEXCore) runs an x86-64 program here, an arm64 program
// in the container's VM that the engine loads from the Mac (never a file the container sees), as
// binfmt_misc's F has Linux open its interpreter; the program's file comes open (AT_EXECFD), argv as
// binfmt_misc's P gives it (this runner, the path, the original argv[0], the rest). FEX's own Linux
// layer is not here: the program's system calls go to the engine as they are, x86-64's numbers and
// structures, which the engine (the kernel) takes (svc with x8 = DKL_X86 + the number); only what is
// the CPU's, FS and GS (arch_prctl), stays here.
#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/AllocatorHooks.h>
#include <FEXCore/Utils/WritePriorityMutex.h>

#include "Common/HostFeatures.h"
#include "Tools/CommonTools/DummyHandlers.h"

#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <vector>
#include <atomic>
#include <elf.h>
#include <linux/futex.h>
#include <pthread.h>
#include <setjmp.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

namespace {

constexpr uint64_t DKL_X86 = 0x10000;  // (the engine's: x8 = DKL_X86 + an x86-64 system call's number)
constexpr uint64_t USER_TOP = 1ULL << 47;  // x86-64's user addresses

int64_t engine_call(uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {
  register uint64_t x8 asm("x8") = DKL_X86 + nr;
  register uint64_t x0 asm("x0") = a0;
  register uint64_t x1 asm("x1") = a1;
  register uint64_t x2 asm("x2") = a2;
  register uint64_t x3 asm("x3") = a3;
  register uint64_t x4 asm("x4") = a4;
  register uint64_t x5 asm("x5") = a5;
  asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
  return (int64_t)x0;
}

// seccomp on the program's call as it made it, before anything of it is done here: the engine's answer, 1
// to make it, else the call's answer (a filter's ERRNO, TRAP's); a filter's kill never comes back. Asked
// only once a filter can be there (seccomp_maybe: one there at the start, one set since): the calls this
// runner then makes for it are the kernel's own work, no filter's, as FEX's own are on Linux
std::atomic<bool> seccomp_maybe {false};
int64_t engine_judge(uint64_t nr, const uint64_t* a, uint64_t rip) {
  register uint64_t x8 asm("x8") = DKL_X86 + 512 + nr;
  register uint64_t x0 asm("x0") = a[0];
  register uint64_t x1 asm("x1") = a[1];
  register uint64_t x2 asm("x2") = a[2];
  register uint64_t x3 asm("x3") = a[3];
  register uint64_t x4 asm("x4") = a[4];
  register uint64_t x5 asm("x5") = a[5];
  register uint64_t x6 asm("x6") = rip;
  asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6) : "memory");
  return (int64_t)x0;
}

[[noreturn]] void die(const char* what) {
  dprintf(2, "dockless: x86-64: %s\n", what);
  _exit(127);
}

// the program's break: just past its image, the process's own (the runner's, far above) not its
uint64_t brk_start, brk_cur;
pthread_mutex_t brk_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t program_brk_locked(uint64_t want);
uint64_t program_brk(uint64_t want) {
  pthread_mutex_lock(&brk_lock);
  uint64_t r = program_brk_locked(want);
  pthread_mutex_unlock(&brk_lock);
  return r;
}
uint64_t program_brk_locked(uint64_t want) {
  if (want <= brk_cur) return want >= brk_start ? (brk_cur = want) : brk_cur;
  uint64_t from = (brk_cur + 0xfff) & ~0xfffULL, to = (want + 0xfff) & ~0xfffULL;
  if (to > from && mmap((void*)from, to - from, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != (void*)from) {
    return brk_cur;
  }
  return brk_cur = want;
}

// ---- signals. The engine (the kernel) keeps the program's dispositions, masks, what is pending; a
// signal for one of its handlers comes here (upcall, an arm64 handler on the runner's stack), is held,
// and goes to the program where its x86-64 state can be had: as a system call returns, or at once
// when the thread is in FEX's JIT code (its state then the host's registers', as FEX's own Linux
// layer takes it), else at the JIT's next safe point (a block's start, a backward branch), which a page
// made unwritable (InterruptFaultPage) brings back here. The x86-64 frame
// is the kernel's (rt_sigframe: the return address, the ucontext, the siginfo; the FPU's state apart,
// fxsave's), rt_sigreturn takes it back
FEXCore::Context::Context* CTX;
struct XAct {
  uint64_t handler, flags, restorer, mask;
};
XAct x86_act[65];  // (as rt_sigaction set them: the engine has them too)
struct Alt {
  uint64_t sp, flags, size;
};
thread_local Alt x86_alt;  // (sigaltstack's: a thread's own, none in a new one, as Linux's)
struct Held {
  int sig, restart;
  uint64_t oldmask;
  uint8_t info[128];
};
thread_local Held held[8];
thread_local volatile int nheld;

void hold(int sig, siginfo_t* info, ucontext_t* uc, uint64_t restart) {
  if (nheld == 8) return;  // (a ninth before any is delivered: dropped, as a standard signal pending twice is)
  Held& h = held[nheld];
  h.sig = sig;
  h.restart = (int)restart;
  memcpy(&h.oldmask, &uc->uc_sigmask, 8);
  memcpy(h.info, info, sizeof h.info);
  // the mask the engine set for the handler (its sa_mask, the signal) kept past this upcall's return,
  // until the program's rt_sigreturn
  uint64_t cur = 0;
  syscall(SYS_rt_sigprocmask, SIG_BLOCK, nullptr, &cur, 8);
  memcpy(&uc->uc_sigmask, &cur, 8);
  nheld = nheld + 1;
}

namespace Frame64 {  // the kernel's x86-64 layouts
  constexpr size_t UC_STACK = 16, UC_MCONTEXT = 40, UC_SIGMASK = 296, UC_SIZE = 304;
  constexpr size_t FRAME_SIZE = 8 + UC_SIZE + 128;  // pretcode, ucontext, siginfo
  // sigcontext's registers in order (r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp), FEX's numbering of
  // them (an instruction's: rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi)
  using namespace FEXCore::X86State;
  constexpr int ORDER[] = {8, 9, 10, 11, 12, 13, 14, 15, REG_RDI, REG_RSI, REG_RBP, REG_RBX, REG_RDX, REG_RAX, REG_RCX, REG_RSP};
} // namespace Frame64

void fxsave(FEXCore::Core::CPUState& S, uint8_t* fx) {
  memset(fx, 0, 512);
  memcpy(fx, &S.FCW, 2);
  fx[4] = S.AbridgedFTW;
  memcpy(fx + 24, &S.mxcsr, 4);
  uint32_t mask = 0xffff;
  memcpy(fx + 28, &mask, 4);
  for (int i = 0; i < 8; i++) memcpy(fx + 32 + 16 * i, S.mm[i], 16);
  for (int i = 0; i < 16; i++) memcpy(fx + 160 + 16 * i, S.xmm.sse.data[i], 16);
}
void fxrstor(FEXCore::Core::CPUState& S, const uint8_t* fx) {
  memcpy(&S.FCW, fx, 2);
  S.AbridgedFTW = fx[4];
  memcpy(&S.mxcsr, fx + 24, 4);
  for (int i = 0; i < 8; i++) memcpy(S.mm[i], fx + 32 + 16 * i, 16);
  for (int i = 0; i < 16; i++) memcpy(S.xmm.sse.data[i], fx + 160 + 16 * i, 16);
}

// the oldest held signal to the program: its frame on the stack (or its altstack), the handler next
void deliver(FEXCore::Core::CpuStateFrame* Frame) {
  using namespace FEXCore::X86State;
  auto& S = Frame->State;
  Held h = held[0];
  for (int i = 1; i < nheld; i++) held[i - 1] = held[i];
  nheld = nheld - 1;
  XAct a = x86_act[h.sig];
  if (a.flags & 0x80000000) x86_act[h.sig].handler = 0;  // SA_RESETHAND (the engine's reset too)
  uint64_t rsp = S.gregs[REG_RSP], sp = rsp - 128;  // (the red zone kept)
  bool on_alt = x86_alt.size && rsp > x86_alt.sp && rsp <= x86_alt.sp + x86_alt.size;
  if ((a.flags & 0x08000000) && x86_alt.size && !(x86_alt.flags & 2) && !on_alt) sp = x86_alt.sp + x86_alt.size;  // SA_ONSTACK
  sp = (sp - 512) & ~63ULL;
  uint8_t* fx = (uint8_t*)sp;
  fxsave(S, fx);
  sp = ((sp - Frame64::FRAME_SIZE) & ~15ULL) - 8;  // (as if called: rsp + 8 a multiple of 16)
  uint8_t* f = (uint8_t*)sp;
  memset(f, 0, Frame64::FRAME_SIZE);
  memcpy(f, &a.restorer, 8);
  uint8_t* uc = f + 8;
  uint64_t ss[3] = {x86_alt.sp, x86_alt.size ? (on_alt ? 1ULL : 0ULL) : 2ULL, x86_alt.size};  // SS_ONSTACK 1, SS_DISABLE 2
  memcpy(uc + Frame64::UC_STACK, ss, 24);
  uint64_t* mc = (uint64_t*)(uc + Frame64::UC_MCONTEXT);
  for (int i = 0; i < 16; i++) mc[i] = S.gregs[Frame64::ORDER[i]];
  mc[16] = S.rip;
  mc[17] = CTX->ReconstructCompactedEFLAGS(Frame->Thread, false, nullptr, 0);
  uint16_t segs[4] = {0x33, 0, 0, 0x2b};  // cs, gs, fs, ss
  memcpy(&mc[18], segs, 8);
  mc[23] = (uint64_t)fx;  // fpstate
  memcpy(uc + Frame64::UC_SIGMASK, &h.oldmask, 8);
  memcpy(f + 8 + Frame64::UC_SIZE, h.info, 128);
  S.gregs[REG_RSP] = sp;
  S.gregs[REG_RDI] = (uint64_t)h.sig;
  S.gregs[REG_RSI] = sp + 8 + Frame64::UC_SIZE;
  S.gregs[REG_RDX] = sp + 8;
  S.gregs[REG_RAX] = 0;
  S.rip = a.handler;
  CTX->SetFlagsFromCompactedEFLAGS(Frame->Thread, (uint32_t)(mc[17] & ~0x700ULL));  // (DF, TF and IF cleared: a handler's start)
}

// rt_sigreturn: the state the frame at rsp (the ucontext: the handler's ret took the return address)
// holds, back; the mask with it
void sigreturn(FEXCore::Core::CpuStateFrame* Frame) {
  using namespace FEXCore::X86State;
  auto& S = Frame->State;
  uint8_t* uc = (uint8_t*)S.gregs[REG_RSP];
  uint64_t* mc = (uint64_t*)(uc + Frame64::UC_MCONTEXT);
  for (int i = 0; i < 16; i++) S.gregs[Frame64::ORDER[i]] = mc[i];
  S.rip = mc[16];
  CTX->SetFlagsFromCompactedEFLAGS(Frame->Thread, (uint32_t)mc[17]);
  if (mc[23]) fxrstor(S, (const uint8_t*)mc[23]);
  engine_call(14, 2, (uint64_t)(uc + Frame64::UC_SIGMASK), 0, 8, 0, 0);  // rt_sigprocmask SIG_SETMASK
}

// ---- threads. An x86-64 thread is a thread of the runner's (a pthread: the engine's task, its tid the
// program's) running its own FEX thread; CLONE_SETTLS its FS base, the tids clone sets and clears kept
// here (clear_tid: 0 and a futex wake there as it ends, before the runner's thread goes). exit ends one
// (its FEX thread destroyed, out of the JIT by a longjmp, as FEX's own Linux layer leaves it); the last
// one's ends the process with its status, as Linux's last thread's does
thread_local uint64_t clear_tid;
thread_local jmp_buf thread_end;
thread_local FEXCore::Core::InternalThreadState* self_thread;
std::atomic<int> live{1};
// every FEX thread of the process's (code dropped is dropped from each one's caches too)
std::mutex threads_mu;
std::vector<FEXCore::Core::InternalThreadState*> threads;

// a FEX thread with the runner's per-thread parts: the JIT's call-ret stack (its return-address
// prediction, guard pages on both sides, its pointer a quarter in, as FEX's Linux layer gives it) and a
// GDT of its own, a copy of its parent's (from) or the default one
constexpr uint64_t PG = 4096, CALLRET = FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE;
FEXCore::Core::InternalThreadState* new_thread(const FEXCore::Core::CPUState* from) {
  auto T = CTX->CreateThread(from);
  {
    std::lock_guard g(threads_mu);
    threads.push_back(T);
  }
  auto base = (uint64_t)FEXCore::Allocator::mmap(nullptr, CALLRET + 2 * PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  T->CallRetStackBase = (void*)(base + PG);
  mprotect(T->CallRetStackBase, CALLRET, PROT_READ | PROT_WRITE);
  auto& S = T->CurrentFrame->State;
  S.callret_sp = base + PG + CALLRET / 4;
  auto gdt = new FEXCore::Core::CPUState::gdt_segment[32] {};
  if (from) memcpy(gdt, from->segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT], 32 * sizeof *gdt);
  S.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = gdt;
  S.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = gdt;
  if (!from) {
    S.cs_idx = FEXCore::Core::CPUState::DEFAULT_USER_CS << 3;
    auto GDT = FEXCore::Core::CPUState::GetSegmentFromIndex(S, S.cs_idx);
    FEXCore::Core::CPUState::SetGDTBase(GDT, 0);
    FEXCore::Core::CPUState::SetGDTLimit(GDT, 0xF'FFFFU);
    GDT->L = 1;  // 64-bit
    S.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(*GDT);
  }
  return T;
}
void free_thread(FEXCore::Core::InternalThreadState* T) {
  auto gdt = T->CurrentFrame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT];
  FEXCore::Allocator::munmap((uint8_t*)T->CallRetStackBase - PG, CALLRET + 2 * PG);
  {
    std::lock_guard g(threads_mu);
    threads.erase(std::remove(threads.begin(), threads.end(), T), threads.end());
  }
  CTX->DestroyThread(T);
  delete[] gdt;
}

// the thread runs the program until its exit (1, the longjmp back here) or the process's end
void run_thread(FEXCore::Core::InternalThreadState* T) {
  self_thread = T;
  if (!setjmp(thread_end)) CTX->ExecuteThread(T);
  free_thread(T);
}

struct Start {
  FEXCore::Core::InternalThreadState* T;
  uint64_t flags, ctid;
  std::atomic<int> tid;
};
void* thread_main(void* a) {
  Start* s = (Start*)a;
  FEXCore::Allocator::InitializeThread();
  auto T = s->T;
  int tid = (int)engine_call(186, 0, 0, 0, 0, 0, 0);  // gettid
  if (s->flags & 0x01000000) *(int*)s->ctid = tid;      // CLONE_CHILD_SETTID
  if (s->flags & 0x00200000) clear_tid = s->ctid;       // CLONE_CHILD_CLEARTID
  s->tid.store(tid);
  syscall(SYS_futex, &s->tid, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);  // (s is the parent's: not used past this)
  run_thread(T);
  return nullptr;
}

// ---- the upcall: a signal for one of the program's handlers, or a fault of the runner's code
thread_local bool in_call;   // (in HandleSyscall: held to its return)
thread_local bool armed;     // (InterruptFaultPage unwritable: a safe point asked for)
FEXCore::SignalDelegator* Delegator;

void arm(FEXCore::Core::InternalThreadState* T, bool on) {
  if (armed == on) return;
  mprotect(T->InterruptFaultPage, sizeof T->InterruptFaultPage, on ? PROT_NONE : PROT_READ | PROT_WRITE);
  armed = on;
}

// the ucontext's FPSIMD record (its v registers at +16), or null
uint8_t* fpsimd(ucontext_t* uc) {
  auto& mc = uc->uc_mcontext;
  uint8_t* res = (uint8_t*)mc.__reserved;  // (bytes: musl's __reserved is of long doubles)
  for (size_t at = 0; at + 8 <= sizeof mc.__reserved;) {
    uint32_t magic, size;
    memcpy(&magic, res + at, 4);
    memcpy(&size, res + at + 4, 4);
    if (!magic || size < 8) break;
    if (magic == 0x46508001) return res + at;
    at += size;
  }
  return nullptr;
}

// the thread's x86-64 state at a point in the JIT's code, from the host's registers into its frame:
// the statically allocated ones (FEX's SRA), the instruction's RIP, the flags
void spill(FEXCore::Core::InternalThreadState* T, ucontext_t* uc) {
  const auto& C = Delegator->GetConfig();
  auto& S = T->CurrentFrame->State;
  auto& mc = uc->uc_mcontext;
  S.rip = CTX->RestoreRIPFromHostPC(T, mc.pc);
  for (int i = 0; i < C.SRAGPRCount; i++) S.gregs[i] = mc.regs[C.SRAGPRMapping[i]];
  if (uint8_t* fp = fpsimd(uc)) {  // xmm0..15 in their v registers
    for (int i = 0; i < C.SRAFPRCount; i++) memcpy(S.xmm.sse.data[i], fp + 16 + 16 * C.SRAFPRMapping[i], 16);
  }
  uint32_t ef = CTX->ReconstructCompactedEFLAGS(T, true, (uint64_t*)mc.regs, mc.pstate);
  CTX->SetFlagsFromCompactedEFLAGS(T, ef);
}

// the JIT's own code: the host's registers its state; its host frames abandoned for the dispatcher's
// loop top, which takes the state again at its RIP: its GPRs filled there, its XMM ones (which the loop
// top leaves as they are) put in the v registers this upcall's return gives back
void resume_loop_top(FEXCore::Core::InternalThreadState* T, ucontext_t* uc) {
  const auto& C = Delegator->GetConfig();
  if (uint8_t* fp = fpsimd(uc)) {
    auto& S = T->CurrentFrame->State;
    for (int i = 0; i < C.SRAFPRCount; i++) memcpy(fp + 16 + 16 * C.SRAFPRMapping[i], S.xmm.sse.data[i], 16);
  }
  uc->uc_mcontext.pc = C.AbsoluteLoopTopAddressFillSRA;
  uc->uc_mcontext.regs[1] = 0;                              // (not a single instruction's block)
  uc->uc_mcontext.regs[28] = (uint64_t)T->CurrentFrame;     // STATE
  uc->uc_mcontext.sp = T->CurrentFrame->ReturningStackLocation;
  // (the loop top is in no section that defers signals: one the frames abandoned were in is over)
  auto& rc = T->CurrentFrame->State.DeferredSignalRefCount;
  rc.Decrement(rc.Load());
  T->CurrentFrame->InSyscallInfo = 0;  // (nor in a system call of the JIT's: one left by the frames abandoned)
}

// ---- code the program writes (FEX's MTrack). A page FEX compiles code from (MarkGuestExecutableRange) that
// the program could write is made unwritable, each view of it for a shared one; the first write to it
// faults here: the code compiled from it dropped (from every thread's caches), the page given back its
// protection, the write made again (the one instruction alone, if it may be changing the block it is in).
// What else changes the program's memory drops code there too (mmap, munmap, mprotect, mremap, madvise,
// shmdt, as they return); and the program's memory the engine writes for a call (read's, as the kernel
// writes it past any protection there) is given back first. FEX's own Linux layer does as much
constexpr uint64_t DKLM = 0x444b4c4d, DKLA = 0x444b4c41;  // (the engine's: a page's protection, a shared one's views)
struct Views {  // a page watched: its views (one but for a shared page), their protections as the program set them
  int n = 0;
  uint64_t at[16];
  int prot[16];
};
std::mutex code_mu;                                  // (under FEX's code invalidation lock when both are held)
std::set<uint64_t> code_pages;                       // the pages FEX compiled code from
std::map<uint64_t, std::shared_ptr<Views>> watched;  // each view of a page watched

// code from [start, end) dropped: FEX's and each thread's (FEX's code invalidation lock held)
void drop_code(uint64_t start, uint64_t end) {
  CTX->InvalidateCodeBuffersCodeRange(start, end - start);
  std::lock_guard g(threads_mu);
  for (auto T : threads) CTX->InvalidateThreadCachedCodeRange(T, start, end - start);
}

// a watched page let go: its code dropped, every view of it as the program had it again (keep: views in
// [keep, keep_end) left as they are, the program's own call having just set them); both locks held
void let_go(const std::shared_ptr<Views>& v, uint64_t keep = 0, uint64_t keep_end = 0) {
  for (int i = 0; i < v->n; i++) {
    drop_code(v->at[i], v->at[i] + PG);
    code_pages.erase(v->at[i]);
    watched.erase(v->at[i]);
    if ((v->prot[i] & PROT_WRITE) && !(v->at[i] >= keep && v->at[i] < keep_end)) mprotect((void*)v->at[i], PG, v->prot[i]);
  }
}

// FEX compiled code from [start, start + len): each page the program could write, watched
void watch_code(uint64_t start, uint64_t len) {
  std::lock_guard l(code_mu);
  for (uint64_t pg = start & ~(PG - 1); pg < start + len; pg += PG) {
    code_pages.insert(pg);
    if (watched.count(pg)) continue;
    int64_t pr = prctl(DKLM, pg, 0, 0, 0);
    if (pr < 0) continue;
    auto v = std::make_shared<Views>();
    if (pr & 0x100) {  // shared: every view of it (one written through another changes this one's code)
      uint64_t at[16];
      int n = (int)prctl(DKLA, pg, (uint64_t)at, 16, 0);
      for (int i = 0; i < n; i++) {
        v->at[v->n] = at[i] & ~(PG - 1);
        v->prot[v->n++] = (int)(at[i] & 7);
      }
    } else {
      v->at[0] = pg;
      v->prot[0] = (int)(pr & 7);
      v->n = 1;
    }
    bool writable = false;
    for (int i = 0; i < v->n; i++) writable |= (v->prot[i] & PROT_WRITE) != 0;
    if (!writable) continue;  // (nothing can write it: nothing to watch)
    for (int i = 0; i < v->n; i++) {
      watched[v->at[i]] = v;
      if (v->prot[i] & PROT_WRITE) mprotect((void*)v->at[i], PG, v->prot[i] & ~PROT_WRITE);
    }
  }
}

// the program's memory in [start, start + len) changed by a call of its (unmapped, mapped anew,
// protected otherwise, its contents dropped): the code there dropped, the pages watched there let go
// (restore: their protection given back, the call having left it as it was)
void code_changed(uint64_t start, uint64_t len, bool restore) {
  uint64_t s = start & ~(PG - 1), e = (start + len + PG - 1) & ~(PG - 1);
  if (e <= s) return;
  std::unique_lock inv(CTX->GetCodeInvalidationMutex());
  std::lock_guard l(code_mu);
  std::vector<std::shared_ptr<Views>> hit;
  for (auto it = watched.lower_bound(s); it != watched.end() && it->first < e; ++it) hit.push_back(it->second);
  for (auto& v : hit) let_go(v, restore ? 0 : s, restore ? 0 : e);
  auto c = code_pages.lower_bound(s);
  if (c != code_pages.end() && *c < e) {
    drop_code(s, e);
    code_pages.erase(c, code_pages.lower_bound(e));
  }
}

// before a call the engine writes the program's memory for: the watched pages in [start, start + len)
// given back (the engine's write is not seen as the program's would be)
void code_written(uint64_t start, uint64_t len) {
  if (!len) return;
  {
    std::lock_guard l(code_mu);
    auto it = watched.lower_bound(start & ~(PG - 1));
    if (it == watched.end() || it->first >= start + len) return;
  }
  code_changed(start, len, true);
}

// a write fault: one of a watched page (true: let go, the write to be made again), or one a thread let go
// of meanwhile (true, the page writable again); false for any other
bool code_fault(FEXCore::Core::InternalThreadState* T, siginfo_t* info, ucontext_t* uc) {
  if (info->si_code != SEGV_ACCERR) return false;
  uint64_t pg = (uint64_t)info->si_addr & ~(PG - 1);
  {
    std::unique_lock inv(CTX->GetCodeInvalidationMutex());
    std::lock_guard l(code_mu);
    auto it = watched.find(pg);
    if (it == watched.end()) {
      int64_t pr = prctl(DKLM, pg, 0, 0, 0);
      return pr >= 0 && (pr & PROT_WRITE);
    }
    auto v = it->second;
    let_go(v);
  }
  // in the JIT's code, a block of more than one instruction that may be the one written: that instruction
  // again, alone (its block compiled from the page as it is after it), as FEX's own Linux layer has it
  if (T && T->CurrentFrame->State.DeferredSignalRefCount.Load() == 0 && CTX->IsAddressInCodeBuffer(T, uc->uc_mcontext.pc) &&
      !CTX->IsCurrentBlockSingleInst(T) && CTX->IsAddressInCurrentBlock(T, pg, PG)) {
    spill(T, uc);
    resume_loop_top(T, uc);
    uc->uc_mcontext.regs[1] = 1;  // (ENTRY_FILL_SRA_SINGLE_INST_REG: one instruction's block)
  }
  return true;
}

// a signal or fault the program cannot be given: the process ends by it, as by its default action
[[noreturn]] void die_by(int sig) {
  uint64_t dfl[4] = {0, 0, 0, 0};
  engine_call(13, sig, (uint64_t)dfl, 0, 8, 0, 0);  // rt_sigaction SIG_DFL
  uint64_t m = 1ULL << (sig - 1);
  engine_call(14, 1, (uint64_t)&m, 0, 8, 0, 0);       // rt_sigprocmask SIG_UNBLOCK
  engine_call(234, engine_call(39, 0, 0, 0, 0, 0, 0), engine_call(186, 0, 0, 0, 0, 0, 0), sig, 0, 0, 0);  // tgkill
  _exit(128 + sig);
}

// x0..x4: the signal, its siginfo, the runner's ucontext, whether the call it interrupted runs again
// (SA_RESTART's), whether the program has a handler for it (a fault comes whatever its disposition)
void upcall(int sig, siginfo_t* info, void* ucv, uint64_t restart, uint64_t handled) {
  ucontext_t* uc = (ucontext_t*)ucv;
  auto T = self_thread;
  bool fault = info->si_code > 0 && (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP);
  if (!fault) {
    // a signal: held; delivered as the system call it is in returns, else at the JIT's next safe point
    // (InterruptFaultPage: a block's start, a backward branch), where the x86-64 state is whole (within
    // a block, what the host's registers hold is not always an instruction's: FEX's own Linux layer takes
    // it as it is, and loses what was under way). Nothing of FEX's is asked here: it may be in its own
    // code, a lock held
    hold(sig, info, uc, restart);
    if (!in_call && T) arm(T, true);
    return;
  }
  // a fault: in FEX's code with nothing deferred (no lock of FEX's held), or the process's end
  bool deferred = T && T->CurrentFrame->State.DeferredSignalRefCount.Load() != 0;
  bool in_jit = T && !deferred && CTX->IsAddressInCodeBuffer(T, uc->uc_mcontext.pc);
  bool safe = in_jit && !T->CurrentFrame->InSyscallInfo;
  if (sig == SIGILL && T && uc->uc_mcontext.pc == Delegator->GetConfig().SignalHandlerReturnAddressRT) {
    resume_loop_top(T, uc);  // (rt_sigreturn's: the state its frame held, the XMM ones too)
    return;
  }
  if (fault && sig == SIGSEGV && T && info->si_addr == (void*)T->InterruptFaultPage) {
    // the safe point asked for: the held signals to the program now, if it is one (the JIT's, nothing
    // deferred); else on (the store skipped) to the next
    if (!safe) {
      uc->uc_mcontext.pc += 4;
      return;
    }
    arm(T, false);
    if (!nheld) return;
    spill(T, uc);
    deliver(T->CurrentFrame);
    resume_loop_top(T, uc);
    return;
  }
  if (sig == SIGSEGV && code_fault(T, info, uc)) return;  // (a write to code: let go, the write made again)
  if (sig == SIGSEGV && T) {
    // the JIT's call-ret stack run off either end (more returns than calls, or the other way): its pointer
    // (x25, REG_CALLRET_SP) where it starts again, as FEX's own Linux layer has it
    uint64_t a = (uint64_t)info->si_addr, base = (uint64_t)T->CallRetStackBase;
    if (a >= base - PG && a < base + CALLRET + PG) {
      uc->uc_mcontext.regs[25] = base + CALLRET / 4;
      return;
    }
  }
  {  // the program's fault, in the JIT's code: its handler now (the instruction again after it)
    uint64_t was;  // (blocked by the program, or a fault of this runner's own upcall: the process ends, as Linux's)
    memcpy(&was, &uc->uc_sigmask, 8);
    if (!in_jit || !handled || (was & (1ULL << (sig - 1)))) die_by(sig);
    spill(T, uc);
    hold(sig, info, uc, 0);
    // (the engine left the handler's mask and SA_RESETHAND to this: its sa_mask, the signal unless SA_NODEFER)
    const XAct& a = x86_act[sig];
    uint64_t m = held[nheld - 1].oldmask | a.mask | ((a.flags & 0x40000000) ? 0 : 1ULL << (sig - 1));
    memcpy(&uc->uc_sigmask, &m, 8);
    if (a.flags & 0x80000000) {
      uint64_t dfl[4] = {0, 0, 0, 0};
      engine_call(13, sig, (uint64_t)dfl, 0, 8, 0, 0);
    }
    deliver(T->CurrentFrame);
    resume_loop_top(T, uc);
    return;
  }
  die_by(sig);
}

// clone of a thread (CLONE_VM and CLONE_THREAD): the new FEX thread from the caller's state, past the
// syscall with rax 0, on the stack it was given; the caller's return its tid
int64_t clone_thread(FEXCore::Core::CpuStateFrame* Frame, uint64_t flags, uint64_t stack, uint64_t ptid, uint64_t ctid, uint64_t tls) {
  using namespace FEXCore::X86State;
  if (!(flags & 0x100) || !(flags & 0x800)) return -EINVAL;  // (CLONE_THREAD needs CLONE_VM and CLONE_SIGHAND, as Linux's)
  auto T = new_thread(&Frame->State);
  auto& S = T->CurrentFrame->State;
  S.gregs[REG_RAX] = 0;
  if (stack) S.gregs[REG_RSP] = stack;
  if (flags & 0x80000) S.fs_cached = tls;  // CLONE_SETTLS
  S.rip += 2;                              // (past syscall)
  Start s {T, flags, ctid, {0}};
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&at, 8 << 20);  // (FEX's JIT wants glibc's 8 MB, as the main thread has)
  pthread_t pt;
  live.fetch_add(1);
  int e = pthread_create(&pt, &at, thread_main, &s);
  pthread_attr_destroy(&at);
  if (e) {
    live.fetch_sub(1);
    free_thread(T);
    return -e;
  }
  while (!s.tid.load()) syscall(SYS_futex, &s.tid, FUTEX_WAIT_PRIVATE, 0, nullptr, nullptr, 0);
  int tid = s.tid.load();
  if (flags & 0x100000) *(int*)ptid = tid;  // CLONE_PARENT_SETTID
  return tid;
}

// exit: the thread's end (the process's, the last one's)
[[noreturn]] void thread_exit(int status) {
  if (clear_tid) {
    __atomic_store_n((int*)clear_tid, 0, __ATOMIC_SEQ_CST);
    engine_call(202, clear_tid, FUTEX_WAKE, INT32_MAX, 0, 0, 0);  // futex
  }
  if (live.fetch_sub(1) == 1) engine_call(231, status, 0, 0, 0, 0, 0);  // exit_group
  longjmp(thread_end, 1);
}

// ---- x86-64's calls that arm64 has not, made of those it has here, where there is memory to make
// their arguments in (the engine's x86.c turns the rest, those of the same arguments): poll, select,
// pause, alarm, time, the old getdents, utime, utimes, futimesat; and epoll's, whose struct epoll_event
// is packed on x86-64 (12 bytes, 16 on arm64). handled: false for any other
struct Ts {
  int64_t sec, nsec;
};
struct Tv {
  int64_t sec, usec;
};
struct __attribute__((packed)) XEpollEvent {
  uint32_t events;
  uint64_t data;
};
struct EpollEvent {
  uint32_t events;
  uint64_t data;
};
// epoll_pwait2's (wait: a timespec or none) with x86-64's events: the engine's into arm64's, copied over
int64_t epoll_wait_x86(uint64_t epfd, uint64_t evs, int64_t max, uint64_t wait, bool ts, uint64_t mask, uint64_t masksize) {
  if (max <= 0 || max > (int64_t)(INT32_MAX / sizeof(EpollEvent))) return -EINVAL;
  EpollEvent* tmp = (EpollEvent*)malloc(max * sizeof *tmp);
  if (!tmp) return -ENOMEM;
  int64_t r = ts ? engine_call(441, epfd, (uint64_t)tmp, max, wait, mask, masksize)
                 : engine_call(281, epfd, (uint64_t)tmp, max, wait, mask, masksize);
  for (int64_t i = 0; i < r; i++) {
    XEpollEvent x {tmp[i].events, tmp[i].data};
    memcpy((uint8_t*)evs + i * sizeof x, &x, sizeof x);
  }
  free(tmp);
  return r;
}
int64_t legacy(uint64_t nr, const uint64_t* a, bool& handled) {
  handled = true;
  switch (nr) {
  case 7: {  // poll (fds, n, timeout ms): ppoll
    Ts t {(int64_t)(int)a[2] / 1000, (int64_t)(int)a[2] % 1000 * 1000000};
    return engine_call(271, a[0], a[1], (int)a[2] < 0 ? 0 : (uint64_t)&t, 0, 8, 0);
  }
  case 23: {  // select (n, r, w, e, timeval): pselect6, the time left back in the timeval, as Linux's
    Tv* tv = (Tv*)a[4];
    Ts t {};
    if (tv) {
      if (tv->sec < 0 || tv->usec < 0) return -EINVAL;
      t = {tv->sec + tv->usec / 1000000, tv->usec % 1000000 * 1000};
    }
    int64_t r = engine_call(270, a[0], a[1], a[2], a[3], tv ? (uint64_t)&t : 0, 0);
    if (tv) *tv = {t.sec, t.nsec / 1000};
    return r;
  }
  case 34:  // pause: ppoll of nothing, until a signal
    return engine_call(271, 0, 0, 0, 0, 8, 0);
  case 37: {  // alarm (seconds): setitimer ITIMER_REAL, the seconds left of the one before (rounded, as Linux's)
    Tv nv[2] = {{0, 0}, {(int64_t)(unsigned)a[0], 0}}, ov[2] {};
    engine_call(38, 0, (uint64_t)nv, (uint64_t)ov, 0, 0, 0);
    return ov[1].sec + (ov[1].usec >= 500000 || (!ov[1].sec && ov[1].usec));
  }
  case 201: {  // time (t): CLOCK_REALTIME's seconds
    Ts t {};
    int64_t r = engine_call(228, 0, (uint64_t)&t, 0, 0, 0, 0);
    if (r) return r;
    if (a[0]) *(int64_t*)a[0] = t.sec;
    return t.sec;
  }
  case 213:  // epoll_create (size): epoll_create1, a size above 0 asked
    return (int)a[0] <= 0 ? -EINVAL : engine_call(291, 0, 0, 0, 0, 0, 0);
  case 233: {  // epoll_ctl (epfd, op, fd, event)
    EpollEvent e {};
    if (a[3]) {
      XEpollEvent x;
      memcpy(&x, (void*)a[3], sizeof x);
      e = {x.events, x.data};
    }
    return engine_call(233, a[0], a[1], a[2], a[3] ? (uint64_t)&e : 0, 0, 0);
  }
  case 232:  // epoll_wait (epfd, events, max, timeout)
    return epoll_wait_x86(a[0], a[1], (int)a[2], a[3], false, 0, 8);
  case 281:  // epoll_pwait (epfd, events, max, timeout, mask, size)
    return epoll_wait_x86(a[0], a[1], (int)a[2], a[3], false, a[4], a[5]);
  case 441:  // epoll_pwait2 (epfd, events, max, timespec, mask, size)
    return epoll_wait_x86(a[0], a[1], (int)a[2], a[3], true, a[4], a[5]);
  case 78: {  // getdents (fd, buf, count): getdents64's entries as the old struct linux_dirent (its type
              // last, after the name's NUL); one that does not fit read again by the next call
    uint64_t count = a[2];
    if (count > (1u << 30)) count = 1u << 30;
    uint8_t* tmp = (uint8_t*)malloc(count ? count : 1);
    if (!tmp) return -ENOMEM;
    int64_t n = engine_call(217, a[0], (uint64_t)tmp, count, 0, 0, 0);
    if (n <= 0) {
      free(tmp);
      return n;
    }
    uint8_t* out = (uint8_t*)a[1];
    uint64_t at = 0, prev_off = 0;
    bool first = true;
    for (int64_t k = 0; k < n;) {
      uint64_t ino, off;
      uint16_t reclen;
      memcpy(&ino, tmp + k, 8);
      memcpy(&off, tmp + k + 8, 8);
      memcpy(&reclen, tmp + k + 16, 2);
      uint8_t type = tmp[k + 18];
      const char* name = (const char*)tmp + k + 19;
      size_t len = strlen(name);
      uint16_t rl = (uint16_t)((18 + len + 2 + 7) & ~7ULL);
      if (at + rl > a[2]) {  // (no room: from this one next time)
        if (first) {
          free(tmp);
          return -EINVAL;
        }
        engine_call(8, a[0], prev_off, 0, 0, 0, 0);  // lseek SEEK_SET
        break;
      }
      memset(out + at, 0, rl);
      memcpy(out + at, &ino, 8);
      memcpy(out + at + 8, &off, 8);
      memcpy(out + at + 16, &rl, 2);
      memcpy(out + at + 18, name, len);
      out[at + rl - 1] = type;
      at += rl;
      prev_off = off;
      first = false;
      k += reclen;
    }
    free(tmp);
    return (int64_t)at;
  }
  case 132: {  // utime (path, utimbuf {actime, modtime}): utimensat
    Ts t[2];
    if (a[1]) {
      int64_t* u = (int64_t*)a[1];
      t[0] = {u[0], 0};
      t[1] = {u[1], 0};
    }
    return engine_call(280, (uint64_t)-100, a[0], a[1] ? (uint64_t)t : 0, 0, 0, 0);
  }
  case 235: case 261: {  // utimes (path, timeval[2]), futimesat (dirfd, path, timeval[2]): utimensat
    uint64_t dirfd = nr == 261 ? a[0] : (uint64_t)-100, path = nr == 261 ? a[1] : a[0], tv = nr == 261 ? a[2] : a[1];
    Ts t[2];
    if (tv) {
      Tv* v = (Tv*)tv;
      for (int i = 0; i < 2; i++) {
        if (v[i].usec < 0 || v[i].usec >= 1000000) return -EINVAL;
        t[i] = {v[i].sec, v[i].usec * 1000};
      }
    }
    return engine_call(280, dirfd, path, tv ? (uint64_t)t : 0, 0, 0, 0);
  }
  }
  handled = false;
  return 0;
}

// a call that has the engine write the program's memory (read's and recv's buffers): watched pages there
// given back first. iovecs: x86-64's struct iovec is arm64's
void iov_written(uint64_t iov, uint64_t n) {
  for (uint64_t i = 0; iov && i < n && i < 1024; i++) code_written(((uint64_t*)iov)[2 * i], ((uint64_t*)iov)[2 * i + 1]);
}
void before_call(uint64_t nr, const uint64_t* a) {
  switch (nr) {
  case 0: case 17: case 45: code_written(a[1], a[2]); break;      // read, pread64, recvfrom
  case 19: case 295: case 327: iov_written(a[1], a[2]); break;    // readv, preadv, preadv2
  case 47: if (a[1]) iov_written(((uint64_t*)a[1])[2], ((uint64_t*)a[1])[3]); break;  // recvmsg: msg_iov, msg_iovlen
  }
}
// a call that changed the program's memory: the code there dropped (FEX's own Linux layer does it as these return)
void after_call(uint64_t nr, const uint64_t* a, int64_t r) {
  if (r < 0 && r > -4096) return;
  switch (nr) {
  case 9: if (a[3] & MAP_FIXED) code_changed((uint64_t)r, a[1], false); break;  // mmap over what was there
  case 10: case 11: code_changed(a[0], a[1], false); break;                    // mprotect, munmap
  case 25:                                                                     // mremap: the old place, the new one
    code_changed(a[0], a[1], false);
    if ((uint64_t)r != a[0]) code_changed((uint64_t)r, a[2], false);
    break;
  case 28: if (a[2] == MADV_DONTNEED || a[2] == MADV_FREE || a[2] == MADV_REMOVE) code_changed(a[0], a[1], true); break;
  }
}

// the program's system calls: the engine's, but for the CPU's own state
class Syscalls final : public FEXCore::HLE::SyscallHandler, public FEXCore::Allocator::FEXAllocOperators {
public:
  void HandleSyscall(FEXCore::Core::CpuStateFrame* Frame) override {
    auto& S = Frame->State;
    using namespace FEXCore::X86State;
    uint64_t nr = S.gregs[REG_RAX], a0 = S.gregs[REG_RDI], a1 = S.gregs[REG_RSI];
    int64_t r;
    in_call = true;
    if (seccomp_maybe.load(std::memory_order_relaxed) && nr < 512) {
      uint64_t ja[6] = {a0, a1, S.gregs[REG_RDX], S.gregs[REG_R10], S.gregs[REG_R8], S.gregs[REG_R9]};
      int64_t v = engine_judge(nr, ja, S.rip);
      if (v != 1) {  // (not made: the filter's answer the call's)
        S.gregs[REG_RAX] = (uint64_t)v;
        S.rip += 2;
        in_call = false;
        if (nheld) deliver(Frame);
        if (!nheld) arm(self_thread, false);
        return;
      }
    }
    if (nr == 57 || nr == 58) {  // fork, vfork: clone with SIGCHLD (vfork's as a fork: the child a copy)
      nr = 56;
      a0 = 17;
      a1 = 0;
    }
    if (nr == 15) {  // rt_sigreturn: the frame's state, and nothing past it (its rip, its rax)
      sigreturn(Frame);
      in_call = false;
      if (nheld) deliver(Frame);
      if (!nheld) arm(self_thread, false);
      // back by the dispatcher's loop top, not this call's return (which would leave the XMM registers
      // the handler's): FEX's hlt there, which the upcall takes (SIGILL at it)
      ((void (*)())Delegator->GetConfig().SignalHandlerReturnAddressRT)();
      return;
    }
    if (nr == 12) {  // brk: the program's own (above)
      r = (int64_t)program_brk(a0);
    } else if (nr == 13) {  // rt_sigaction: the engine's, the handler noted here too
      XAct na;
      if (a1 && a0 < 65) memcpy(&na, (void*)a1, sizeof na);
      r = engine_call(13, a0, a1, S.gregs[REG_RDX], S.gregs[REG_R10], 0, 0);
      if (!r && a1 && a0 < 65) x86_act[a0] = na;
    } else if (nr == 131) {  // sigaltstack: the engine's, noted here (where x86-64 frames go)
      r = engine_call(131, a0, a1, 0, 0, 0, 0);
      if (!r && a0) memcpy(&x86_alt, (void*)a0, sizeof x86_alt);
    } else if (nr == 60) {  // exit: this thread's
      thread_exit((int)a0);
    } else if (nr == 218) {  // set_tid_address: cleared here as the thread ends
      clear_tid = a0;
      r = engine_call(186, 0, 0, 0, 0, 0, 0);
    } else if (nr == 56 && !(a0 & 0x10000)) {  // clone of a process (not CLONE_THREAD): a fork here
      // (CLONE_VM and CLONE_VFORK, posix_spawn's, too: the child a copy, the JIT's state with it, running
      // on the stack it was given; the parent not waiting for its exec. CLONE_SETTLS its FS base)
      uint64_t flags = a0 & ~0x100ULL & ~0x4000ULL & ~0x80000ULL, stack = a1, tls = S.gregs[REG_R8];
      // (no other thread in the middle of FEX's code invalidation, its allocator, or this runner's code pages as it
      // forks: the child would find them locked by a thread it has not; as FEX's own Linux layer forks)
      CTX->LockBeforeFork(self_thread);
      code_mu.lock();
      threads_mu.lock();
      r = engine_call(56, flags, 0, S.gregs[REG_RDX], S.gregs[REG_R10], 0, 0);
      if (r == 0) {
        new (&threads_mu) std::mutex();
        new (&code_mu) std::mutex();
        CTX->UnlockAfterFork(self_thread, true);
        threads.assign(1, self_thread);  // (the child: this thread only)
        live.store(1);
        if (stack) S.gregs[REG_RSP] = stack;
        if (a0 & 0x80000) S.fs_cached = tls;
        if (a0 & 0x01000000) *(int*)S.gregs[REG_R10] = (int)engine_call(186, 0, 0, 0, 0, 0, 0);  // CLONE_CHILD_SETTID
        clear_tid = (a0 & 0x00200000) ? S.gregs[REG_R10] : 0;  // CLONE_CHILD_CLEARTID
      } else {
        threads_mu.unlock();
        code_mu.unlock();
        CTX->UnlockAfterFork(self_thread, false);
      }
      if (r > 0 && (a0 & 0x100000)) {
        *(int*)S.gregs[REG_RDX] = (int)r;  // CLONE_PARENT_SETTID
      }
    } else if (nr == 435) {  // clone3: ENOSYS, which glibc and others take for clone's (the cases above)
      r = -ENOSYS;
    } else if (nr == 56) {  // a thread
      r = clone_thread(Frame, a0, a1, S.gregs[REG_RDX], S.gregs[REG_R10], S.gregs[REG_R8]);
    } else if (nr == 158) {  // arch_prctl: FS and GS bases (the CPU's here)
      switch (a0) {
      case 0x1001: S.gs_cached = a1; r = 0; break;                         // ARCH_SET_GS
      case 0x1002: S.fs_cached = a1; r = 0; break;                         // ARCH_SET_FS
      case 0x1003: *(uint64_t*)a1 = S.fs_cached; r = 0; break;              // ARCH_GET_FS (one address space with it)
      case 0x1004: *(uint64_t*)a1 = S.gs_cached; r = 0; break;              // ARCH_GET_GS
      default: r = -EINVAL;
      }
    } else {
      uint64_t a[6] = {a0, a1, S.gregs[REG_RDX], S.gregs[REG_R10], S.gregs[REG_R8], S.gregs[REG_R9]};
      bool handled;
      before_call(nr, a);
      r = legacy(nr, a, handled);
      if (!handled) r = engine_call(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
      after_call(nr, a, r);
      // (seccomp(2), prctl's PR_SET_SECCOMP: a filter or strict mode there now, its calls asked from now on)
      if (r == 0 && (nr == 317 || (nr == 157 && a[0] == 22))) seccomp_maybe.store(true);
    }
    if (r == -EINTR && nheld && held[0].restart) {
      // interrupted, its handler's SA_RESTART: the call again once the handler returns (rax its number)
    } else {
      S.gregs[REG_RAX] = (uint64_t)r;
      S.rip += 2;  // (past syscall)
    }
    in_call = false;
    if (nheld) deliver(Frame);
    if (!nheld) arm(self_thread, false);
  }
  void MarkGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t Start, uint64_t Length) override {
    watch_code(Start, Length);
  }
  void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState*, uint64_t Start, uint64_t Length) override {
    std::unique_lock inv(CTX->GetCodeInvalidationMutex());
    drop_code(Start, Start + Length);
  }
  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return std::nullopt;
  }
  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState*, uint64_t) override {
    return {0, UINT64_MAX, true};
  }
};

// an ELF file mapped, as Linux's loader maps it: its entry, where its program headers are, the base a
// position-independent one got (want: where one goes if it can, else wherever the engine puts it,
// below x86-64's top), its end (the break's start); interp: its PT_INTERP's path, if any
struct Image {
  uint64_t entry, phdr, phnum, base, brk;
};
Image load(int fd, uint64_t want, char* interp, size_t ilen) {
  Elf64_Ehdr eh;
  if (pread(fd, &eh, sizeof eh, 0) != sizeof eh || memcmp(eh.e_ident, ELFMAG, SELFMAG) || eh.e_ident[EI_CLASS] != ELFCLASS64 ||
      eh.e_machine != EM_X86_64 || eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 64) {
    die("not an x86-64 ELF file");
  }
  Elf64_Phdr ph[64];
  if (pread(fd, ph, eh.e_phnum * sizeof *ph, eh.e_phoff) != (ssize_t)(eh.e_phnum * sizeof *ph)) die("short ELF file");
  uint64_t lo = UINT64_MAX, hi = 0, phdr = 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type == PT_INTERP) {
      if (!interp || ph[i].p_filesz >= ilen || pread(fd, interp, ph[i].p_filesz, ph[i].p_offset) != (ssize_t)ph[i].p_filesz) die("bad PT_INTERP");
      interp[ph[i].p_filesz] = 0;
    }
    if (ph[i].p_type == PT_LOAD) {
      lo = std::min<uint64_t>(lo, ph[i].p_vaddr & ~0xfffULL);
      hi = std::max<uint64_t>(hi, ph[i].p_vaddr + ph[i].p_memsz);
      if (eh.e_phoff >= ph[i].p_offset && eh.e_phoff < ph[i].p_offset + ph[i].p_filesz) phdr = ph[i].p_vaddr + (eh.e_phoff - ph[i].p_offset);
    }
    if (ph[i].p_type == PT_PHDR) phdr = ph[i].p_vaddr;
  }
  if (hi <= lo) die("nothing to load");
  uint64_t base = 0;
  if (eh.e_type == ET_DYN) {
    void* p = want ? mmap((void*)want, hi - lo, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) : MAP_FAILED;
    if (p == MAP_FAILED) p = mmap(nullptr, hi - lo, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || (uint64_t)p + (hi - lo) > USER_TOP) die("no room for the program");
    base = (uint64_t)p - lo;
  }
  uint64_t brk = 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) continue;
    const auto& p = ph[i];
    int prot = (p.p_flags & PF_R ? PROT_READ : 0) | (p.p_flags & PF_W ? PROT_WRITE : 0) | (p.p_flags & PF_X ? PROT_EXEC : 0);
    uint64_t va = base + p.p_vaddr, start = va & ~0xfffULL, off = p.p_offset - (va - start);
    uint64_t fend = va + p.p_filesz, mend = va + p.p_memsz;
    if (p.p_filesz && mmap((void*)start, fend - start, prot | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, off) == MAP_FAILED) die("mapping");
    uint64_t fpage = (fend + 0xfff) & ~0xfffULL;
    if (p.p_memsz > p.p_filesz) {
      if (p.p_filesz && fpage > fend) memset((void*)fend, 0, fpage - fend);  // (the rest of the file's last page: bss)
      uint64_t from = p.p_filesz ? fpage : start;
      if (mend > from && mmap((void*)from, ((mend + 0xfff) & ~0xfffULL) - from, prot | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) == MAP_FAILED) {
        die("mapping bss");
      }
    }
    if (!(prot & PROT_WRITE)) mprotect((void*)start, ((mend + 0xfff) & ~0xfffULL) - start, prot);
    brk = std::max<uint64_t>(brk, (mend + 0xfff) & ~0xfffULL);
  }
  return {base + eh.e_entry, base + phdr, eh.e_phnum, base, brk};
}

// the program's first stack, as Linux lays it out for x86-64: argc, argv, envp, the auxiliary vector,
// the strings above
uint64_t stack(const Image& im, uint64_t interp_base, const char* path, int argc, char** argv, char** envp) {
  constexpr size_t SIZE = 8 << 20;
  void* p = mmap(nullptr, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
  if (p == MAP_FAILED || (uint64_t)p + SIZE > USER_TOP) die("no room for the stack");
  uint64_t sp = (uint64_t)p + SIZE;
  auto push = [&](const void* d, size_t n) {
    sp -= n;
    memcpy((void*)sp, d, n);
    return sp;
  };
  int envc = 0;
  while (envp[envc]) envc++;
  uint64_t* av = (uint64_t*)alloca((argc + 1) * 8);
  uint64_t* ev = (uint64_t*)alloca((envc + 1) * 8);
  uint64_t fn = push(path, strlen(path) + 1);
  for (int i = envc - 1; i >= 0; i--) ev[i] = push(envp[i], strlen(envp[i]) + 1);
  for (int i = argc - 1; i >= 0; i--) av[i] = push(argv[i], strlen(argv[i]) + 1);
  av[argc] = ev[envc] = 0;
  uint64_t plat = push("x86_64", 7);
  uint8_t rnd[16];
  getentropy(rnd, sizeof rnd);
  uint64_t rp = push(rnd, sizeof rnd);
  sp &= ~15ULL;
  uint64_t aux[] = {AT_PHDR, im.phdr, AT_PHENT, sizeof(Elf64_Phdr), AT_PHNUM, im.phnum, AT_PAGESZ, 4096, AT_BASE, interp_base, AT_FLAGS, 0,
                    AT_ENTRY, im.entry, AT_UID, getuid(), AT_EUID, geteuid(), AT_GID, getgid(), AT_EGID, getegid(), AT_SECURE, 0,
                    AT_RANDOM, rp, AT_EXECFN, fn, AT_PLATFORM, plat, AT_HWCAP, 0, AT_NULL, 0};
  size_t words = 1 + (argc + 1) + (envc + 1) + sizeof aux / 8;
  if (words & 1) sp -= 8;
  push(aux, sizeof aux);
  push(ev, (envc + 1) * 8);
  push(av, (argc + 1) * 8);
  uint64_t n = argc;
  return push(&n, 8);
}

// ---- /proc/cpuinfo: the CPU FEX shows the program (its CPUID), as Linux words it for one processor;
// the engine repeats it for each (prctl 'DKLY')
struct Flag {
  uint32_t leaf;
  char reg;  // 'c', 'd', 'b' (CPUID's ecx, edx, ebx)
  int bit;
  const char* name;
};
constexpr Flag FLAGS[] = {
  {1, 'd', 0, "fpu"},       {1, 'd', 1, "vme"},          {1, 'd', 2, "de"},          {1, 'd', 3, "pse"},          {1, 'd', 4, "tsc"},
  {1, 'd', 5, "msr"},       {1, 'd', 6, "pae"},          {1, 'd', 7, "mce"},         {1, 'd', 8, "cx8"},          {1, 'd', 9, "apic"},
  {1, 'd', 11, "sep"},      {1, 'd', 12, "mtrr"},        {1, 'd', 13, "pge"},        {1, 'd', 14, "mca"},         {1, 'd', 15, "cmov"},
  {1, 'd', 16, "pat"},      {1, 'd', 17, "pse36"},       {1, 'd', 19, "clflush"},    {1, 'd', 23, "mmx"},         {1, 'd', 24, "fxsr"},
  {1, 'd', 25, "sse"},      {1, 'd', 26, "sse2"},        {1, 'd', 28, "ht"},         {0x80000001, 'd', 11, "syscall"},
  {0x80000001, 'd', 20, "nx"}, {0x80000001, 'd', 26, "pdpe1gb"}, {0x80000001, 'd', 27, "rdtscp"}, {0x80000001, 'd', 29, "lm"},
  {1, 'c', 0, "pni"},       {1, 'c', 1, "pclmulqdq"},    {1, 'c', 3, "monitor"},     {1, 'c', 9, "ssse3"},        {1, 'c', 12, "fma"},
  {1, 'c', 13, "cx16"},     {1, 'c', 19, "sse4_1"},      {1, 'c', 20, "sse4_2"},     {1, 'c', 22, "movbe"},       {1, 'c', 23, "popcnt"},
  {1, 'c', 25, "aes"},      {1, 'c', 26, "xsave"},       {1, 'c', 28, "avx"},        {1, 'c', 29, "f16c"},        {1, 'c', 30, "rdrand"},
  {1, 'c', 31, "hypervisor"}, {0x80000001, 'c', 0, "lahf_lm"}, {0x80000001, 'c', 5, "abm"}, {0x80000001, 'c', 6, "sse4a"},
  {0x80000001, 'c', 8, "3dnowprefetch"}, {7, 'b', 0, "fsgsbase"}, {7, 'b', 3, "bmi1"}, {7, 'b', 5, "avx2"}, {7, 'b', 8, "bmi2"},
  {7, 'b', 9, "erms"},      {7, 'b', 18, "rdseed"},      {7, 'b', 19, "adx"},        {7, 'b', 23, "clflushopt"},  {7, 'b', 24, "clwb"},
  {7, 'b', 29, "sha_ni"},   {7, 'c', 9, "vaes"},         {7, 'c', 10, "vpclmulqdq"}, {7, 'c', 22, "rdpid"},       {7, 'd', 4, "fsrm"},
};
void tell_cpuinfo() {
  auto id = [](uint32_t f, uint32_t l = 0) { return CTX->RunCPUIDFunction(f, l); };
  auto r0 = id(0), r1 = id(1);
  char vendor[13] = {0}, model[49] = {0};
  memcpy(vendor, &r0.ebx, 4);
  memcpy(vendor + 4, &r0.edx, 4);
  memcpy(vendor + 8, &r0.ecx, 4);
  if (id(0x80000000).eax >= 0x80000004) {
    for (uint32_t k = 0; k < 3; k++) {
      auto r = id(0x80000002 + k);
      memcpy(model + 16 * k, &r, 16);
    }
  }
  const char* name = model;
  while (*name == ' ') name++;
  uint32_t family = (r1.eax >> 8) & 0xf, mdl = (r1.eax >> 4) & 0xf, stepping = r1.eax & 0xf;
  if (family == 0xf) family += (r1.eax >> 20) & 0xff;
  if (family >= 6) mdl |= ((r1.eax >> 16) & 0xf) << 4;
  char flags[1024] = "";
  for (const auto& f : FLAGS) {
    if (f.leaf == 7 && r0.eax < 7) continue;
    auto r = id(f.leaf, 0);
    uint32_t v = f.reg == 'c' ? r.ecx : f.reg == 'd' ? r.edx : r.ebx;
    if (v >> f.bit & 1) {
      if (flags[0]) strlcat(flags, " ", sizeof flags);
      strlcat(flags, f.name, sizeof flags);
    }
  }
  char text[2048];
  int n = snprintf(text, sizeof text,
                   "vendor_id\t: %s\ncpu family\t: %u\nmodel\t\t: %u\nmodel name\t: %s\nstepping\t: %u\ncpu MHz\t\t: 3000.000\n"
                   "fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: %u\nwp\t\t: yes\nflags\t\t: %s\nbogomips\t: 6000.00\n"
                   "clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 48 bits physical, 48 bits virtual\npower management:\n",
                   vendor, family, mdl, name, stepping, r0.eax, flags);
  if (n > 0) prctl(0x444b4c59, (unsigned long)text, (unsigned long)n, 0, 0);  // 'DKLY'
}

} // namespace

int main(int argc, char** argv, char** envp) {
  // (argv: this runner, the program's path, its argv[0], the rest)
  int fd = (int)getauxval(AT_EXECFD);
  if (!fd || argc < 3) die("run by the engine only");
  const char* path = argv[1];
  char interp[256] = "";
  Image im = load(fd, 0x555555554000ULL, interp, sizeof interp);  // (a PIE where Linux puts one)
  close(fd);
  brk_start = brk_cur = im.brk;
  uint64_t start = im.entry, interp_base = 0;
  if (interp[0]) {  // the dynamic loader: the image's own x86-64 one, by its path in the container
    int ifd = open(interp, O_RDONLY | O_CLOEXEC);
    if (ifd < 0) { dprintf(2, "dockless: x86-64: %s: %s\n", interp, strerror(errno)); _exit(127); }
    Image ld = load(ifd, 0, nullptr, 0);
    close(ifd);
    start = ld.entry;
    interp_base = ld.base;
  }
  uint64_t sp = stack(im, interp_base, path, argc - 2, argv + 2, envp);  // (its argv: argv[0] as exec was given it, then the rest)

  FEXCore::Config::Initialize();
  FEXCore::Config::ReloadMetaLayer();
  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");
  // code the program writes: MTrack's (above), not Full's (each block's code compared as it is entered: a JVM,
  // whose own JIT writes code all the time, would hardly move)
  FEXCore::Config::Set(FEXCore::Config::CONFIG_SMCCHECKS, "1");
  // the JIT's safe points (a store to InterruptFaultPage at each block's start and backward branch, the
  // conditional ones too: scripts/fex/safepoints.patch), as FEX has them for its gdbserver: where a
  // signal goes to the program while it runs in the JIT (upcall)
  FEXCore::Config::Set(FEXCore::Config::CONFIG_GDBSERVER, "1");
  FEXCore::Config::Set(FEXCore::Config::CONFIG_APP_FILENAME, path);
  auto regions = FEXCore::Allocator::Setup48BitAllocatorIfExists(4096);  // FEX's own memory above x86-64's

  auto CTX = FEXCore::Context::Context::CreateNewContext(FEX::FetchHostFeatures(true));
  CTX->SetCPUIDHostFeatures(FEX::FetchCPUFeatures().GetCPUIDFeatureRegisters());
  if (prctl(0x4d4d444c, 1, 0, 0, 0) == 0) CTX->SetHardwareTSOSupport(true);  // PR_SET_MEM_MODEL TSO: x86's order, the hardware's
  auto Signals = FEX::DummyHandlers::CreateSignalDelegator();
  Delegator = Signals.get();
  Syscalls calls;
  CTX->SetSignalDelegator(Signals.get());
  CTX->SetSyscallHandler(&calls);
  if (!CTX->InitCore()) die("FEX did not start");
  ::CTX = CTX.get();
  prctl(0x444b4c58, (unsigned long)upcall, 0, 0, 0);  // 'DKLX': the engine's signals for the program's handlers, here
  tell_cpuinfo();
  if (engine_call(157, 21, 0, 0, 0, 0, 0) > 0) seccomp_maybe.store(true);  // PR_GET_SECCOMP: a filter kept by the exec

  auto T = new_thread(nullptr);
  auto& S = T->CurrentFrame->State;
  S.rip = start;
  S.gregs[FEXCore::X86State::REG_RSP] = sp;
  if (getenv("DKL_AMD64_DEBUG")) dprintf(2, "dkl-amd64: entry %llx sp %llx fs %llx\n", (unsigned long long)im.entry, (unsigned long long)sp, (unsigned long long)S.fs_cached);
  run_thread(T);
  (void)regions;
  pthread_exit(nullptr);  // (the first thread's exit, others running: the process goes on with them)
}

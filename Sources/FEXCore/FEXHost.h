// Private to the C++ bridge. The engine sees only the opaque types in fex_host.h.
#pragma once
#include "SwiftPM.h"
#include "fex_host.h"
#include <mutex>
#include <FEXCore/Debug/InternalThreadState.h>

using U = uint64_t;
using Context = FEXCore::Context::Context;
using Thread = FEXCore::Core::InternalThreadState;
using CPU = FEXCore::Core::CPUState;
using Frame = FEXCore::Core::CpuStateFrame;

void tell_cpuinfo(Context *ctx);

constexpr U table_chunks = 256;  // of the lookup table each address space shares

// All i386 threads in an address space use the same local descriptor table.
// Its four guest chunks need not be contiguous in the host alias.
struct fex_ldt {
  static constexpr size_t size = 8192 * sizeof(U);
  std::mutex lock;
  bool installed = false;
  U *part[size / FEX_CHUNK]{};
  U &entry(unsigned i) { return part[i / (FEX_CHUNK / 8)][i % (FEX_CHUNK / 8)]; }
};

struct fex_thread {
  fex_context *owner;
  Thread *jit;
  Frame *frame;
  U base, number;
  CPU::gdt_segment *gdt = nullptr;  // host alias of this thread's i386 GDT
  fex_ldt *ldt = nullptr;
  U watch_seq = 0;
  bool active = false;
  bool changed = false; // its code failed a check: compile what is there now
  // Single step: this task looks up in a set of its own, holding one block of one instruction (host.cpp, step).
  bool step = false, once = false; // once: for the one instruction, whatever fex_step asks
  int event = 0;                   // fex_event's
  U step_rip = 0, step_end = 0;
  U *poll() { return reinterpret_cast<U *>(reinterpret_cast<uint8_t *>(frame) + FEXCore::Core::GuestPollOffset); }
  CPU &cpu() { return frame->State; }

  mm *space() const;
  bool compat() const;
  Context *context() const;
  void restore_segment_bases();
  void ldt_changed(pthread_mutex_t *lock);
};

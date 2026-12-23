// Private to the C++ bridge. The engine sees only the opaque types in fex_host.h.
#pragma once
#include "SwiftPM.h"
#include "fex_host.h"
#include <FEXCore/Debug/InternalThreadState.h>

using U = uint64_t;
using Context = FEXCore::Context::Context;
using Thread = FEXCore::Core::InternalThreadState;
using CPU = FEXCore::Core::CPUState;
using Frame = FEXCore::Core::CpuStateFrame;

void tell_cpuinfo(Context *ctx);

constexpr U table_chunks = 256;  // of the lookup table each address space shares

struct fex_thread {
  fex_context *owner;
  Thread *jit;
  Frame *frame;
  U base, number;
  CPU::gdt_segment *gdt = nullptr;  // host alias of this thread's i386 GDT
  U watch_seq = 0;
  bool active = false;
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
};

// Translations kept across separate engine processes, one directory per image (docs/x86.md).
#pragma once
#include "FEXHost.h"
#include "Interface/Core/JIT/DebugData.h"
#include <span>

namespace disk {
using Exit = FEXCore::Core::DebugData::DirectExit;
using Op = FEXCore::Core::DebugDataGuestOpcode;

// A guest RIP the Arm code holds, as an offset from pc: a fixed four-instruction
// move into reg, or an 8-byte literal. Moving the translation to another RIP adds
// the difference to each.
struct Reloc {
  uint32_t offset;  // into the Arm code
  uint8_t kind, reg;
  uint16_t pad;
  U rel;  // value - pc
  enum : uint8_t { move, literal };
};
static_assert(sizeof(Reloc) == 16);

// An unlinked translation of the bytes [low, low + input.size()) of one
// non-writable executable page, compiled at pc in one x86 mode. A movable
// one lists every guest RIP derived from pc and can serve the same bytes at
// the same page offset elsewhere.
struct Entry {
  U pc, end, entry, low;
  bool compat, movable;
  std::span<const uint8_t> input, arm;
  std::span<const Exit> exits;
  std::span<const Op> ops;
  std::span<const Reloc> relocs;
};

// The lookup key for code at pc: its mode, page offset and first bytes, wherever the page is mapped.
U content_key(bool compat, U pc, const uint8_t *page);

enum Mode { off, on, verify };
Mode mode();
// Map the segments written under the same build and CPU key. Once, from fex_create.
void open(const uint8_t key[16]);
// An entry for code at pc whose bytes match page (the page's host alias) exactly: compiled
// at pc, or movable and compiled at the same page offset. The caller moves it to pc.
bool find(U key, bool compat, U pc, const uint8_t *page, Entry &out);
// Queue a new entry under its content_key, written as a new segment at exit or once enough accumulate.
void save(U key, const Entry &e);
void stats();
}  // namespace disk

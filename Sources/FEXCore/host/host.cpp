#include "FEXHost.h"
#include "Disk.h"
#include "DarwinFeatures.h"
#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/HostFeatures.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/LogManager.h>
#include <Hypervisor/hv_vcpu_config.h>
#include <algorithm>
#include <bit>
#include <span>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <malloc/malloc.h>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <utility>
#include <vector>
#include <xxhash.h>

#include "Interface/Context/Context.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/Dispatcher/Dispatcher.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/JIT/DebugData.h"
#include "Interface/Core/JIT/Relocations.h"
#include <libkern/OSCacheControl.h>
#include <unordered_map>
#include <unordered_set>

using namespace FEXCore::X86State;
constexpr U page = 4096;
using Impl = FEXCore::Context::ContextImpl;
constexpr U chunk = FEX_CHUNK, dispatcher = FEX_BASE, vectors = dispatcher + 0x40000;
constexpr U segments = vectors + 0x10000, code = segments + 0x10000, tasks = dispatcher + (2ULL << 30);
// Frame, guard and five chunks of spill stack.
constexpr U stack_chunk = 2, stride = (stack_chunk + 5) * chunk;
// JIT compilers that rewrite their code keep translating; a bigger arena
// resets less often. B imm26 reaches 128 MiB, so farther exits link through
// a literal holding the low half of the target (BranchOps.cpp, ExitFunction).
constexpr U arena = 1ULL << 30, reach = 1ULL << 27;
constexpr U lookup_table = code + arena; // one per address space, shared by its tasks
static_assert(lookup_table + table_chunks * chunk <= tasks);
static_assert(dispatcher == FEXCore::Core::GuestRuntimeBase && (code + arena - 1) >> 32 == dispatcher >> 32);
static_assert(sizeof(Frame) <= FEXCore::Core::GuestPollOffset);
static_assert(FEXCore::Core::GuestPollOffset == chunk - page);
struct Link { U target, rip; };
struct CacheSet { Link ways[4]; };
static_assert(sizeof(CacheSet) == 64);
constexpr U per_chunk = chunk / sizeof(CacheSet);
static_assert(std::has_single_bit(per_chunk * table_chunks));
// Two sets at the end of the frame's writable part, for a task that single-steps: the
// instruction's block, then none.
constexpr U step_set = FEXCore::Core::GuestPollOffset - 2 * sizeof(CacheSet), no_set = step_set + sizeof(CacheSet);
static_assert(sizeof(Frame) <= step_set);

// Every task of an address space looks up in the same table while the engine
// changes it, always under the mm lock. A task reads a way with one 16-byte
// aligned LDP, single-copy atomic with FEAT_LSE2 (as is the STP here), so it
// sees a link whole: its target and RIP from the same store. An invalidation
// clears just the aligned target word.
static void store(Link &way, Link value) {
  __asm__ volatile("stp %x0, %x1, [%2]" ::"r"(value.target), "r"(value.rip), "r"(&way) : "memory");
}

struct LookupTable {
  CacheSet *sets[table_chunks]{};
  size_t chunks = 0, fills = 0;
  U mask() const { return (chunks * per_chunk - 1) * sizeof(CacheSet); }
  void map(mm *space, size_t n) {
    for (size_t i = chunks; i < n; ++i)
      sets[i] = static_cast<CacheSet *>(fex_map(space, lookup_table + i * chunk, PROT_READ));
    chunks = n;
    clear();
  }
  CacheSet &bucket(U pc) {
    U index = ((pc * 0x9e3779b1ULL) >> 32) & (chunks * per_chunk - 1); // as EmitGuestLookup
    return sets[index / per_chunk][index % per_chunk];
  }
  // Insert at the front. A way being shifted is briefly in two places, and a
  // task may miss on the one dropped: both are harmless.
  void insert(U pc, U entry) {
    auto &ways = bucket(pc).ways;
    size_t i = 0;
    while (i + 1 < std::size(ways) && ways[i].target && ways[i].rip != pc) ++i;
    while (i) {
      store(ways[i], ways[i - 1]);
      --i;
    }
    store(ways[0], {entry, pc});
  }
  void clear() {
    for (size_t i = 0; i < chunks; ++i)
      for (auto &set : std::span(sets[i], per_chunk))
        for (auto &way : set.ways) store(way, {});
  }
};

// Nested timings under the mm lock, summed over address spaces. Keep
// distinct RIPs per mm even across invalidation and arena reuse.
struct Sample {
  U count{}, ns{};
  void add(U start) {
    if (!vm_stats) return;
    __atomic_fetch_add(&ns, clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start, __ATOMIC_RELAXED);
    __atomic_fetch_add(&count, 1, __ATOMIC_RELAXED);
  }
  void print(const char *name) const {
    fprintf(stderr, "[dockless] FEX %s %llu %.3f ms\n", name, count, ns / 1e6);
  }
};
static U start_time() { return vm_stats ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) : 0; }
static Sample misses, hits, reused, loaded, moves, compiles, polls, resets, invalidations;
static U distinct, retired;
static void translation_stats();
void fex_print_stats() {
  misses.print("miss");
  hits.print("host hit");
  reused.print("reuse");
  loaded.print("disk hit");
  moves.print("moved");
  translation_stats();
  disk::stats();
  compiles.print("compile");
  polls.print("poll");
  resets.print("reset");
  invalidations.print("invalidate");
  fprintf(stderr, "[dockless] FEX distinct %llu retired %llu\n", distinct, retired);
}

// The guest pages a compilation running without the mm lock has read. A
// mapping change or invalidation overlapping one of them discards its result.
struct Pending {
  std::vector<U> pages;
  bool stale = false;
};

// Cache the host alias of the page being decoded for the decoder's individual
// byte reads. RAM stays mapped in the host, so reading it without the mm lock
// is safe; a change to the guest mapping meanwhile marks the compile stale.
// Another page is looked up under the mm lock (lock is set while unlocked).
struct DecodePage {
  mm *space;
  U base{};
  const uint8_t *bytes{};
  int writable{};
  bool crossed{}, watched{};
  U low{page}, high{};
  pthread_mutex_t *lock{};
  Pending *pending{};
  bool load(U pc) {
    if (bytes && pc - base < page) return true;
    if (bytes) crossed = true;
    base = pc & ~(page - 1);
    if (lock) pthread_mutex_lock(lock);
    bytes = fex_fetch(space, base, &writable);
    if (pending) pending->pages.push_back(base);
    if (lock) pthread_mutex_unlock(lock);
    return bytes != nullptr;
  }
};
static thread_local DecodePage decoding;
void (*fex_test_compiling)(mm *);
bool fex_watched_code() { return decoding.watched && !decoding.crossed; }
static uint8_t fetch(U va, U) {
  if (!decoding.load(va)) return 0;
  U off = va - decoding.base;
  decoding.low = std::min(decoding.low, off);
  decoding.high = std::max(decoding.high, off + 1);
  return decoding.bytes[off];
}
struct Calls final : FEXCore::HLE::SyscallHandler {
  void HandleSyscall(Frame *) override { std::abort(); } // never execute on the host
  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(Thread *, U pc) override {
    if (!decoding.load(pc)) return {};
    return {decoding.base, page, bool(decoding.writable)};
  }
  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(Thread *, U) override {
    return std::nullopt;
  }
};

// A direct exit's B, the stub it takes until linked and the literal its far
// link goes through.
struct Site {
  U site, stub, literal;
  bool operator==(const Site &) const = default;
};
struct Exit { U rip; Site at; };

// The stub that an unlinked exit's B names, as an offset into the block, or 0
// if it is no such branch.
static U exit_stub(std::span<const uint8_t> arm, U site) {
  uint32_t insn;
  if (site % 4 || site + 4 > arm.size()) return 0;
  memcpy(&insn, arm.data() + site, 4);
  if ((insn & 0xfe000000) != 0x14000000) return 0; // B, forward
  U stub = site + U(insn & 0x01ffffff) * 4;
  return stub != site && stub + 4 <= arm.size() ? stub : 0;
}

// The literal named by the LDR w1 that begins the stub, or 0 if the code is
// not laid out as EmitExitStubs has it.
static U exit_literal(std::span<const uint8_t> arm, U site) {
  uint32_t insn;
  U stub = exit_stub(arm, site);
  if (!stub) return 0;
  memcpy(&insn, arm.data() + stub, 4);
  if ((insn & 0xff00001f) != 0x18000001) return 0;
  int64_t offset = int64_t(insn << 8) >> 11; // imm19 * 4
  U literal = stub + offset;
  return offset > 0 && literal + 4 <= arm.size() ? literal : 0;
}
static bool exits_valid(std::span<const uint8_t> arm, std::span<const FEXCore::Core::DebugData::DirectExit> exits) {
  return std::all_of(exits.begin(), exits.end(), [&](auto &e) { return exit_literal(arm, e.HostOffset) != 0; });
}
struct Block {
  U entry, end;
  std::vector<Exit> exits;
};
struct FaultPC { U arm, rip; };
struct CacheRange { U lines, start; };
constexpr size_t max_ranges = (page - 16) / sizeof(CacheRange) - 1; // leave a zero terminator
struct fex_context {
  mm *space;
  bool compat;
  Calls calls;
  FEXCore::SignalDelegator signals{};
  CPU::gdt_segment gdt[8192]{};
  fex_ldt ldt;
  decltype(Context::CreateNewContext(FEXCore::HostFeatures{})) ctx;
  std::vector<fex_thread *> live;
  LookupTable table;
  std::vector<U> free_slots;
  std::unordered_map<U, Block> blocks;
  std::unordered_map<U, std::vector<Site>> incoming; // target RIP -> exits, including unresolved ones
  std::vector<FaultPC> fault_pc; // appended in Arm PC order
  std::vector<CacheRange> patches;
  std::vector<U> breaks;           // where a task has an execution breakpoint: no block starts at or goes past one
  std::vector<Pending *> pending;  // compilations running without the mm lock
  std::shared_mutex compiling;     // shared to compile, exclusive to rewind FEX's staging buffer
  pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
  size_t active = 0;
  bool draining = false;
  bool stress = getenv("DKL_TEST_FEX_RESET") != nullptr;
  bool far = getenv("DKL_TEST_FEX_FAR") != nullptr; // link every exit through its literal
  uint32_t loop_top = 0;                             // low half of the dispatcher's DispatcherLoopTop
  std::unordered_set<U> compiled; // stats only, across resets
  // Guest page -> RIPs of the blocks whose source bytes touch it. An
  // invalidation visits only the blocks on its pages, not the whole map.
  std::map<U, std::vector<U>> page_blocks;
  U reset_count = 0, reset_start = 0;
  U next_code = code, next_task = tasks;
  // The stack, an i386 task's GDT and a chunk for the instruction it steps.
  U task_size() const { return stride + (compat ? sizeof gdt : 0) + chunk; }
  U step_code(fex_thread *t) const { return t->base + task_size() - chunk; }
  // The first breakpoint inside the code [pc, end), or 0. At pc itself a task never looks for a block.
  U cut(U pc, U end) const {
    auto at = std::upper_bound(breaks.begin(), breaks.end(), pc);
    return at != breaks.end() && *at < end ? *at : 0;
  }
  Impl *core() { return static_cast<Impl *>(ctx.get()); }
  // Add a block to or remove it from the pages its source spans. Even an
  // empty block is on its first page, so a range around it still finds it.
  void index(U rip, U end, bool add) {
    for (U addr = rip & ~(page - 1); addr < std::max(end, rip + 1); addr += page) {
      if (add) {
        page_blocks[addr].push_back(rip);
        continue;
      }
      auto at = page_blocks.find(addr);
      if (at == page_blocks.end()) continue;
      auto &v = at->second;
      if (auto k = std::find(v.begin(), v.end(), rip); k != v.end()) {
        *k = v.back();
        v.pop_back();
      }
      if (v.empty()) page_blocks.erase(at);
    }
  }

  // mm.lock protects admission and retirement. Only a restart from the
  // dispatcher (or destruction) releases a task's reference to the arena.
  void reset() {
    if (!draining) reset_start = start_time();
    if (active) {
      draining = true;
      for (auto t : live) if (t->active) fex_poll(t);
      return;
    }
    table.clear();
    incoming.clear();
    blocks.clear();
    page_blocks.clear();
    fault_pc.clear();
    patches.clear();
    resets.add(reset_start);
    if (stress || vm_stats)
      fprintf(stderr, "[dockless] %llu translated bytes, FEX reset %llu\n", next_code - code, ++reset_count);
    next_code = code;
    if (draining) {
      draining = false;
      pthread_cond_broadcast(&ready);
    }
  }

  void leave(fex_thread *t) {
    if (!t->active) return;
    t->active = false;
    --active;
    if (!active && draining) reset();
  }

  static uint32_t branch(U site, U target) {
    return 0x14000000u | (((target - site) >> 2) & 0x03ffffffu);
  }
  bool near(U site, U target) const { return !far && target - site + reach < 2 * reach; }
  // An exit's B and literal: B to a target within reach, or to the stub and the
  // literal naming a farther target or (target 0) the dispatcher.
  std::pair<uint32_t, uint32_t> encode(const Site &at, U target) const {
    if (target && near(at.site, target)) return {branch(at.site, target), loop_top};
    return {branch(at.site, at.stub), target ? uint32_t(target) : loop_top};
  }
  uint32_t *word(U va) {
    U off = va % chunk;
    return static_cast<uint32_t *>(fex_map(space, va - off, PROT_READ | PROT_EXEC)) + off / 4;
  }

  // Link an exit to target, or unlink it (target 0). Either way the old
  // destination stays valid for a task that has already read it.
  void link(Site at, U target) {
    auto [insn, literal] = encode(at, target);
    __atomic_store_n(word(at.literal), literal, __ATOMIC_RELEASE);
    auto dest = word(at.site);
    if (__atomic_load_n(dest, __ATOMIC_RELAXED) == insn) return;
    __atomic_store_n(dest, insn, __ATOMIC_RELEASE);
    U site = at.site;
    sys_icache_invalidate(dest, sizeof *dest);
    bt_mm_invalidate(space, site, site + 4);
    if (vcpu_translate) return;  // (no guest alias to synchronize: the translator's copies are gone)
    // Also synchronize the guest alias on the next dispatcher entry. Bound
    // the list even for a single munmap affecting many thousands of exits.
    U line = site & ~63ULL;
    if (patches.size() < max_ranges) {
      patches.push_back({1, line});
    } else {
      auto &last = patches.back();
      U end = std::max(last.start + last.lines * 64, line + 64);
      last.start = std::min(last.start, line);
      last.lines = (end - last.start) / 64;
    }
  }

  void publish(U va, const void *source, size_t n, int prot) {
    auto p = static_cast<const uint8_t *>(source);
    while (n) {
      size_t off = va % chunk, part = std::min(n, size_t(chunk - off));
      auto dest = static_cast<uint8_t *>(fex_map(space, va - off, prot)) + off;
      memcpy(dest, p, part);
      if (prot & PROT_EXEC) {
        sys_icache_invalidate(dest, part);
        bt_mm_invalidate(space, va, va + part);  // (a range used again after a reset)
      }
      n -= part;
      p += part;
      va += part;
    }
  }
};

// Read the configuration used by hv_vcpu_create(..., nullptr), or under the
// translator what it lets a program see (its code runs there too, and a Mac
// without Hypervisor.framework has no configuration to read). FEX owns the
// register fields and the mapping to JIT and x86 CPUID capabilities.
struct GuestCPU final : FEX::CPUFeatures {
  FEXCore::HostFeatures host{};
  FEXCore::CPUID::ARMFeatureRegisters registers{};

  GuestCPU() {
    if (vcpu_translate) {
      auto id = [](int crm, int op2, FeatureReg &dest) { dest.SetReg(vcpu_read_id(nullptr, crm, op2)); };
      id(6, 0, ISAR0);
      id(6, 1, ISAR1);
      id(6, 2, ISAR2);
      id(7, 0, MMFR0);
      id(7, 1, MMFR1);
      id(7, 2, MMFR2);
      id(7, 3, MMFR3);
      id(4, 0, PFR0);
      id(4, 1, PFR1);
      id(4, 2, PFR2);
      uint64_t dczid;
      __asm__("mrs %0, dczid_el0" : "=r"(dczid));  // (the translator runs dc zva as it is)
      DCZID.SetReg(dczid);
    } else {
      Hypervisor();
    }
    Finish();
  }

  void Hypervisor() {
    auto config = hv_vcpu_config_create();
    auto read = [config](hv_feature_reg_t reg, FeatureReg &dest) {
      uint64_t value;
      if (hv_vcpu_config_get_feature_reg(config, reg, &value) == HV_SUCCESS) dest.SetReg(value);
    };
    read(HV_FEATURE_REG_ID_AA64ISAR0_EL1, ISAR0);
    read(HV_FEATURE_REG_ID_AA64ISAR1_EL1, ISAR1);
    read(HV_FEATURE_REG_ID_AA64MMFR0_EL1, MMFR0);
    read(HV_FEATURE_REG_ID_AA64MMFR1_EL1, MMFR1);
    read(HV_FEATURE_REG_ID_AA64MMFR2_EL1, MMFR2);
    read(HV_FEATURE_REG_ID_AA64PFR0_EL1, PFR0);
    read(HV_FEATURE_REG_ID_AA64PFR1_EL1, PFR1);
    read(HV_FEATURE_REG_DCZID_EL0, DCZID);
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
    if (__builtin_available(macOS 27.0, *)) {
      read(HV_FEATURE_REG_ID_AA64ISAR2_EL1, ISAR2);
      read(HV_FEATURE_REG_ID_AA64PFR2_EL1, PFR2);
      read(HV_FEATURE_REG_ID_AA64MMFR3_EL1, MMFR3);
    }
#endif
    os_release(config);
  }

  void Finish() {
    // No SVE register state in the engine. Leave ZFR0 and SVEVL zero.
    FillFeatureFlags();
    uint64_t line{};
    size_t size = sizeof(line);
    if (sysctlbyname("hw.cachelinesize", &line, &size, nullptr, 0) != 0 || !std::has_single_bit(line) || line < 4)
      line = 64;
    uint64_t ctr = uint64_t(std::countr_zero(line) - 2) << 16;
    registers = GetCPUIDFeatureRegisters(ctr);
    host.ProcessFeatures.HostType = FEXCore::HostFeatures::HostTypeEnum::Linux;
    host.ProcessFeatures.Is64BitMode = true;
    host.CPUMIDRs.push_back(0);
    host.ProcessPID = getpid();
    host.GuestFetch = fetch;
    // SCTLR_EL1.UCI and DZE are enabled in vcpu_create.
    FEX::FetchHostFeatures(*this, host, true, ctr, 0);
  }
};

static void configure() {
  LogMan::Msg::InstallHandler([](LogMan::DebugLevels, const char *msg) { fprintf(stderr, "FEX %s\n", msg); });
  LogMan::Throw::InstallHandler([](const char *msg) { fprintf(stderr, "FEX fatal %s\n", msg); });
  using namespace FEXCore::Config;
  Initialize();
  ReloadMetaLayer();
  Set(CONFIG_IS64BIT_MODE, "1");
  // Hypervisor.framework gives x86 tasks the hardware's TSO; the translator has none, so FEX orders accesses itself
  Set(CONFIG_TSOENABLED, vcpu_translate ? "1" : "0");
  Set(CONFIG_VECTORTSOENABLED, "0");
  Set(CONFIG_MEMCPYSETTSOENABLED, "0");
  Set(CONFIG_SMCCHECKS, "0");
  Set(CONFIG_MULTIBLOCK, "1");
  Set(CONFIG_MAXINST, "32");
  Set(CONFIG_DISKCACHE, "0");
}

// A translation depends on this build of FEXCore and the engine, how they are
// configured and the CPU features FEX sees: the disk cache's key.
static void open_disk(const GuestCPU &cpu) {
  Dl_info info{};
  if (!dladdr(reinterpret_cast<void *>(&fex_create), &info) || !info.dli_fbase) return;
  auto header = static_cast<const mach_header_64 *>(info.dli_fbase);
  auto cmd = reinterpret_cast<const load_command *>(header + 1);
  uint8_t key[16 + 4 + 4 + sizeof cpu.registers]{};
  bool found = false;
  for (uint32_t i = 0; i < header->ncmds; i++) {
    if (cmd->cmd == LC_UUID) {
      memcpy(key, reinterpret_cast<const uuid_command *>(cmd)->uuid, 16);
      found = true;
    }
    cmd = reinterpret_cast<const load_command *>(reinterpret_cast<const uint8_t *>(cmd) + cmd->cmdsize);
  }
  if (!found) return;
  uint32_t format = 1, translate = vcpu_translate;
  memcpy(key + 16, &format, 4);
  memcpy(key + 20, &translate, 4);
  memcpy(key + 24, &cpu.registers, sizeof cpu.registers);
  auto hash = XXH3_128bits(key, sizeof key);
  uint8_t out[16];
  memcpy(out, &hash.low64, 8);
  memcpy(out + 8, &hash.high64, 8);
  disk::open(out);
}

fex_context *fex_create(mm *m, int compat) {
  static std::once_flag once;
  std::call_once(once, configure);
  auto c = new fex_context{};
  c->space = m;
  c->compat = compat;
  static const GuestCPU cpu;
  static std::once_flag disk_once;
  std::call_once(disk_once, open_disk, cpu);
  auto features = cpu.host;
  features.ProcessFeatures.Is64BitMode = !compat;
  c->ctx = Context::CreateNewContext(features);
  // The process-wide option stays constant. Different address spaces can
  // compile 32- and 64-bit code concurrently, including on opposite sides of exec.
  if (compat) {
    FEXCore::Config::Value<bool> &mode = c->core()->Config.Is64BitMode;
    mode = false;
    c->core()->Config.VirtualMemSize = 1ULL << 32;
  }
  c->ctx->SetCPUIDHostFeatures(cpu.registers);
  c->ctx->SetHardwareTSOSupport(!vcpu_translate);
  c->ctx->SetSignalDelegator(&c->signals);
  c->ctx->SetSyscallHandler(&c->calls);
  if (!c->ctx->InitCore()) std::abort();
  static std::once_flag cpuinfo;
  std::call_once(cpuinfo, tell_cpuinfo, c->ctx.get());
  auto &d = *c->core()->Dispatcher;
  if (d.GuestSize() > vectors - dispatcher) std::abort();
  c->publish(dispatcher, reinterpret_cast<void *>(d.GuestStart()), d.GuestSize(), PROT_READ | PROT_EXEC);
  auto cs = &c->gdt[compat ? 4 : CPU::DEFAULT_USER_CS];
  CPU::SetGDTLimit(cs, 0xfffff);
  cs->L = !compat;
  if (compat) {
    cs->D = cs->G = cs->P = cs->S = 1;
    cs->DPL = 3;
    cs->Type = 11;
    c->gdt[5] = *cs;
    c->gdt[5].Type = 3;
  }
  if (compat) {
    // The GDT lives in each task's slot. The shared segment area is its LDT.
    for (size_t i = 0; i < std::size(c->ldt.part); i++) {
      c->ldt.part[i] = static_cast<U *>(fex_map(m, segments + i * chunk, PROT_READ));
      memset(c->ldt.part[i], 0, chunk);
    }
  } else c->publish(segments, c->gdt, sizeof c->gdt, PROT_READ);
  c->table.map(m, 1);
  return c;
}

void fex_destroy(fex_context *c) {
  if (c) pthread_cond_destroy(&c->ready);
  delete c;
}

mm *fex_thread::space() const { return owner->space; }
bool fex_thread::compat() const { return owner->compat; }
Context *fex_thread::context() const { return owner->ctx.get(); }

// Linux reloads DS and ES on the CPUs using this mm. Bring running threads
// back to the dispatcher so each can refresh its own saved bases there.
void fex_thread::ldt_changed(pthread_mutex_t *lock) {
  pthread_mutex_lock(lock);
  for (auto t : owner->live) if (t->active) fex_poll(t);
  pthread_mutex_unlock(lock);
}

void fex_enter(fex_thread *t, pthread_mutex_t *lock) {
  if (t->active) return; // resume a helper, retried fault or interrupted instruction
  auto c = t->owner;
  pthread_mutex_lock(lock);
  while (c->draining) pthread_cond_wait(&c->ready, lock);
  if (t->ldt) {
    auto &s = t->cpu();
    auto base = [&](unsigned sel) {
      auto bits = __atomic_load_n(&t->ldt->entry(sel >> 3), __ATOMIC_ACQUIRE);
      return CPU::CalculateGDTBase(std::bit_cast<CPU::gdt_segment>(bits));
    };
    if (s.ds_idx & 4) s.ds_cached = base(s.ds_idx);
    if (s.es_idx & 4) s.es_cached = base(s.es_idx);
  }
  auto ranges = reinterpret_cast<CacheRange *>(t->poll() + 2);
  *std::copy(c->patches.begin(), c->patches.end(), ranges) = {};
  c->patches.clear();
  t->active = true;
  ++c->active;
  pthread_mutex_unlock(lock);
}

// The next instruction to step has no block yet, and the one before has ended.
static Link &step_way(fex_thread *t) {
  return reinterpret_cast<CacheSet *>(reinterpret_cast<uint8_t *>(t->frame) + step_set)->ways[0];
}
static void step_reset(fex_thread *t) {
  store(step_way(t), {});
  t->cpu().L1Pointer = t->base + step_set;
  t->cpu().L1Mask = 0;
}
static bool step_ran(fex_thread *t) { return t->step && t->cpu().L1Pointer == t->base + no_set; }

// Inside a block (its tracer gone meanwhile) the change waits for the next dispatch: the block's first
// instructions may not have run yet.
void fex_step(fex_thread *t, int on, pthread_mutex_t *lock) {
  on = on || t->once;
  if (t->step == !!on || t->active) return;
  pthread_mutex_lock(lock);
  t->step = on;
  if (on) {
    step_reset(t);
  } else {
    t->cpu().L1Pointer = lookup_table;
    t->cpu().L1Mask = t->owner->table.mask();
  }
  pthread_mutex_unlock(lock);
}
void fex_once(fex_thread *t, int on) { t->once = on; }
int fex_event(fex_thread *t) { return std::exchange(t->event, 0); }
void fex_breaks(fex_context *c, const U *pc, int n, pthread_mutex_t *lock) {
  pthread_mutex_lock(lock);
  c->breaks.assign(pc, pc + n);
  std::sort(c->breaks.begin(), c->breaks.end());
  for (auto p : c->pending) p->stale = true;
  for (U at : c->breaks) fex_invalidate(c, at, at + 1);
  pthread_mutex_unlock(lock);
}

static void resume(fex_thread *t, regs_t *r) {
  t->owner->leave(t);
  if (t->step) step_reset(t);
  r->x[0] = 0; // no new code to synchronize
  r->pc = dispatcher;
  r->x[28] = t->base;
  r->sp = t->base + stride;
}

fex_thread *fex_start(fex_context *c, regs_t *r, fex_thread *parent, U flags, U sp, U tls) {
  FEXCore::Allocator::InitializeThread();
  auto jit = c->ctx->CreateThread(nullptr);
  auto &host = *jit->CurrentFrame;
  host.State.segment_arrays[0] = host.State.segment_arrays[1] = c->gdt;
  host.State.cs_idx = c->compat ? 0x23 : CPU::DEFAULT_USER_CS << 3;
  if (c->compat) host.State.ds_idx = host.State.es_idx = host.State.ss_idx = 0x2b;
  U base;
  if (c->free_slots.empty()) {
    base = c->next_task;
    c->next_task += c->task_size();
  } else {
    base = c->free_slots.back();
    c->free_slots.pop_back();
  }
  auto frame = static_cast<Frame *>(fex_map_frame(c->space, base));
  auto t = new fex_thread{c, jit, frame, base, 0};
  // Leave a guard below the spill stack.
  for (U i = stack_chunk; i < stride / chunk; i++)
    memset(fex_map(c->space, base + i * chunk, PROT_READ | PROT_WRITE), 0, chunk);
  *t->poll() = 0;
  new (frame) Frame{};
  auto &s = frame->State;
  memcpy(&s, parent ? &parent->cpu() : &host.State, sizeof s);
  if (parent) {
    s.gregs[REG_RAX] = 0;
    if (sp) s.gregs[REG_RSP] = sp;
    if ((flags & 0x80000) && !c->compat) s.fs_cached = tls;
  } else {
    s.rip = r->pc;
    s.gregs[REG_RSP] = r->sp;
  }
  s.L1Pointer = lookup_table;
  s.L1Mask = c->table.mask();
  s.callret_sp = 0;
  s.segment_arrays[0] = s.segment_arrays[1] = reinterpret_cast<CPU::gdt_segment *>(segments);
  if (c->compat) {
    t->ldt = &c->ldt;
    if (parent && parent->ldt != t->ldt) {
      std::lock_guard guard(parent->ldt->lock);
      t->ldt->installed = parent->ldt->installed;
      if (t->ldt->installed)
        for (size_t i = 0; i < std::size(t->ldt->part); i++) memcpy(t->ldt->part[i], parent->ldt->part[i], chunk);
    }
    // mov %ax,%gs loads the base from this table in generated code. Keep
    // all 8192 selector offsets clear of other tasks, even invalid ones.
    t->gdt = static_cast<CPU::gdt_segment *>(fex_map(c->space, base + stride, PROT_READ));
    memcpy(t->gdt, parent ? parent->gdt : c->gdt, chunk);
    s.segment_arrays[0] = reinterpret_cast<CPU::gdt_segment *>(base + stride);
  }
  auto &p = frame->Pointers;
  auto &hp = host.Pointers;
  auto &d = *c->core()->Dispatcher;
  auto relocate = [&](U ptr) { return ptr ? ptr - d.GuestStart() + dispatcher : 0; };
#define RELOC(field) p.field = relocate(hp.field)
  RELOC(DispatcherLoopTop);
  RELOC(DispatcherLoopTopFillSRA);
  RELOC(ThreadDispatchSyscallHandler);
  RELOC(ThreadDispatchCPUIDHandler);
  RELOC(ThreadDispatchRemoveCodeEntry);
  RELOC(GuestSignal_SynchronousFault);
  RELOC(F64SinHandler);
  RELOC(F64CosHandler);
  RELOC(F64TanHandler);
  RELOC(F64F2XM1Handler);
  RELOC(F64ScaleHandler);
  RELOC(F64AtanHandler);
  RELOC(F64FYL2XHandler);
  RELOC(F64FYL2XP1Handler);
  RELOC(F64FPREMHandler);
  RELOC(F64FPREM1Handler);
#undef RELOC
  c->loop_top = uint32_t(p.DispatcherLoopTop);
  for (size_t i = 0; i < std::size(p.FallbackHandlerPointers); i++) {
    auto &f = hp.FallbackHandlerPointers[i];
    p.FallbackHandlerPointers[i] = {relocate(f.ABIHandler), i};
  }
  memcpy(p.NamedVectorConstants, hp.NamedVectorConstants, sizeof p.NamedVectorConstants);
  for (size_t i = 0; i < std::size(p.NamedVectorConstantPointers); i++)
    p.NamedVectorConstantPointers[i] = base + offsetof(Frame, Pointers.NamedVectorConstants) + i * 16;
  for (size_t i = 0; i < std::size(p.IndexedNamedVectorConstantPointers); i++) {
    using namespace FEXCore::IR;
    size_t count = i == INDEXED_NAMED_VECTOR_DPPS_MASK ? 16 : i == INDEXED_NAMED_VECTOR_DPPD_MASK ? 4 : 256;
    p.IndexedNamedVectorConstantPointers[i] = vectors + i * page;
    if (base == tasks && c->next_task == tasks + c->task_size())
      c->publish(vectors + i * page, reinterpret_cast<void *>(hp.IndexedNamedVectorConstantPointers[i]), count * 16, PROT_READ);
  }
  c->live.push_back(t);
  resume(t, r);
  return t;
}

void fex_stop(fex_thread *t) {
  auto c = t->owner;
  c->leave(t);
  std::erase(c->live, t);
  c->free_slots.push_back(t->base);
  c->ctx->DestroyThread(t->jit);
  delete t;
}

// The decoder reads a page through its frame's host alias. A frame replaced
// or released under it may change before the compilation ends.
void fex_moved(fex_context *c, U begin, U end) {
  if (!c) return;
  for (auto p : c->pending)
    for (U addr : p->pages)
      if (addr < end && addr + page > begin) p->stale = true;
}

void fex_invalidate(fex_context *c, U begin, U end) {
  if (!c || begin >= end) return;
  U start = start_time();
  fex_moved(c, begin, end);
  for (auto t : c->live)
    if (t->step && t->step_rip < end && t->step_end > begin) __atomic_store_n(&step_way(t).target, 0, __ATOMIC_RELEASE);
  // Most mapping changes touch only data and find no indexed page.
  std::vector<U> hit;
  for (auto at = c->page_blocks.lower_bound(begin & ~(page - 1)); at != c->page_blocks.end() && at->first < end; ++at)
    hit.insert(hit.end(), at->second.begin(), at->second.end());
  if (hit.empty()) {
    invalidations.add(start);
    return;
  }
  // A block spanning several pages in the range is listed on each.
  std::sort(hit.begin(), hit.end());
  hit.erase(std::unique(hit.begin(), hit.end()), hit.end());
  size_t removed = 0;
  for (U rip : hit) {
    auto i = c->blocks.find(rip);
    if (i == c->blocks.end() || rip >= end || i->second.end <= begin) continue;
    // A retired source may still be running. Disconnect its exits too, so
    // it cannot keep looping through a retired target or be linked again.
    if (auto in = c->incoming.find(rip); in != c->incoming.end())
      for (Site at : in->second) c->link(at, 0);
    for (auto [to, at] : i->second.exits) {
      auto in = c->incoming.find(to);
      std::erase(in->second, at);
      if (in->second.empty()) c->incoming.erase(in);
      c->link(at, 0);
    }
    for (auto &link : c->table.bucket(rip).ways)
      if (link.rip == rip) __atomic_store_n(&link.target, 0, __ATOMIC_RELEASE);
    c->index(rip, i->second.end, false);
    c->blocks.erase(i);
    removed++;
  }
  if (vm_stats) __atomic_fetch_add(&retired, removed, __ATOMIC_RELAXED);
  invalidations.add(start);
}

// Share immutable, unlinked translations across guest fork/exec in this host
// process. No guest mappings, compiler pointers or patched branches survive.
// A single read-only page makes every decoder byte and range query verifiable.
struct Translation {
  U pc, end, entry, low;
  bool compat, movable;
  int checks; // how the code checks its bytes (code_checks)
  std::vector<uint8_t> input, arm;
  std::vector<FEXCore::Core::DebugData::DirectExit> exits;
  std::vector<FEXCore::Core::DebugDataGuestOpcode> ops;
  std::vector<disk::Reloc> relocs;
  disk::Entry view() const { return {pc, end, entry, low, compat, movable, input, arm, exits, ops, relocs}; }
};
// How a translation from this page checks its source as it runs: not at all, each group of
// instructions, or those after its first store (a watched page). One cannot stand for another.
static int code_checks() { return !decoding.writable ? 0 : decoding.watched ? 2 : 1; }
struct TranslationSlot {
  std::unique_ptr<Translation> block;
  // Half for code in read-only pages, half for what JIT compilers write.
  static constexpr size_t half = 16384, count = 2 * half, lock_count = 64;
  // Never destroyed: guest tasks still compiling when the engine calls exit()
  // keep using them while static destructors run.
  static TranslationSlot *const slots;
  static std::mutex *const locks;
  std::mutex &mutex() { return locks[(this - slots) % lock_count]; }
  static TranslationSlot &at(U key, int checks) { return slots[key % half + (checks ? half : 0)]; }
  // Keep the first block in each slot. An executable larger than the
  // cache would otherwise evict its own startup code on every launch.
  const Translation *get() {
    std::lock_guard guard(mutex());
    return block.get();
  }
  void save(const disk::Entry &e, int checks) {
    if (e.arm.size() + e.input.size() + e.exits.size_bytes() + e.ops.size_bytes() + e.relocs.size_bytes() > 2048) return;
    auto copy = std::unique_ptr<Translation>(new Translation{
      e.pc, e.end, e.entry, e.low, e.compat, e.movable, checks, {e.input.begin(), e.input.end()}, {e.arm.begin(), e.arm.end()},
      {e.exits.begin(), e.exits.end()}, {e.ops.begin(), e.ops.end()}, {e.relocs.begin(), e.relocs.end()}});
    std::lock_guard guard(mutex());
    if (!block) block.swap(copy);
  }
};

TranslationSlot *const TranslationSlot::slots = new TranslationSlot[TranslationSlot::count];
std::mutex *const TranslationSlot::locks = new std::mutex[TranslationSlot::lock_count];

// Only a decode confined to one page is checked by its bytes alone.
static bool stable_source(U end) {
  auto &d = decoding;
  return !d.crossed && d.low < d.high && end <= d.base + page;
}

// Whether code a JIT compiler wrote has been compiled before, by its content key. Most of it never
// is again, and making it movable costs padding in the code it runs, so only what returns is kept:
// for .NET the stubs every method has, half of its blocks.
static bool seen_before(U key) {
  static constexpr size_t size = 32768;
  static std::atomic<U> *const seen = new std::atomic<U>[size]{};
  return seen[key % size].exchange(key, std::memory_order_relaxed) == key;
}

// DOCKLESS_X86_CACHE=verify: a translation found on disk, compiled again.
static void verify(const disk::Entry &a, const disk::Entry &b) {
  auto same = [](auto x, auto y) { return x.size_bytes() == y.size_bytes() && !memcmp(x.data(), y.data(), x.size_bytes()); };
  if (a.end == b.end && a.entry == b.entry && a.low == b.low && a.movable == b.movable && same(a.input, b.input) &&
      same(a.arm, b.arm) && same(a.exits, b.exits) && same(a.ops, b.ops) && same(a.relocs, b.relocs))
    return;
  size_t at = 0;
  while (at < std::min(a.arm.size(), b.arm.size()) && a.arm[at] == b.arm[at]) at++;
  fprintf(stderr, "[dockless] x86 disk cache: %#llx differs (Arm %zu/%zu bytes, first at %zu)\n", a.pc, a.arm.size(),
          b.arm.size(), at);
}

static void translation_stats() {
  U count = 0, bytes = TranslationSlot::count * sizeof(TranslationSlot) + TranslationSlot::lock_count * sizeof(std::mutex);
  for (auto &slot : std::span(TranslationSlot::slots, TranslationSlot::count)) {
    std::lock_guard guard(slot.mutex());
    if (auto *b = slot.block.get()) {
      ++count;
      bytes += malloc_size(b) + malloc_size(b->input.data()) + malloc_size(b->arm.data());
      if (!b->exits.empty()) bytes += malloc_size(b->exits.data());
      if (!b->ops.empty()) bytes += malloc_size(b->ops.data());
      if (!b->relocs.empty()) bytes += malloc_size(b->relocs.data());
    }
  }
  fprintf(stderr, "[dockless] FEX cache %llu blocks %llu bytes\n", count, bytes);
}

// A guest RIP move as FEX pads it for relocation: always four instructions.
static bool encode_move(uint8_t out[16], uint8_t reg, U value) {
  ARMEmitter::Emitter e(out, 16);
  FEXCore::CPU::EmitConstant(e, ARMEmitter::Size::i64Bit, ARMEmitter::Register(reg), value, true);
  return e.GetCursorOffset() == 16;
}

// The guest RIPs FEX recorded in a compilation at pc, if the engine can move each one: a
// padded move or a literal. A literal naming the engine's exit linker is a fixed address.
static bool movable_relocs(const fextl::vector<FEXCore::CPU::Relocation> *in, std::span<const uint8_t> arm, U pc,
                           std::vector<disk::Reloc> &out) {
  using T = FEXCore::CPU::RelocationTypes;
  if (!in) return false;
  for (auto &x : *in) {
    if (x.Header.Type == T::RELOC_NAMED_SYMBOL_LITERAL) continue;
    U offset = x.Header.Offset, value = x.GuestRIP.GuestRIP;
    if (x.Header.Type == T::RELOC_GUEST_RIP_MOVE) {
      uint8_t want[16];
      if (offset % 4 || offset + 16 > arm.size() || !encode_move(want, x.GuestRIP.RegisterIndex, value) ||
          memcmp(want, arm.data() + offset, 16))
        return false;
      out.push_back({uint32_t(offset), disk::Reloc::move, x.GuestRIP.RegisterIndex, 0, value - pc});
    } else if (x.Header.Type == T::RELOC_GUEST_RIP_LITERAL) {
      U held;
      if (offset % 4 || offset + 8 > arm.size()) return false;
      memcpy(&held, arm.data() + offset, 8);
      if (held != value) return false;
      out.push_back({uint32_t(offset), disk::Reloc::literal, 0, 0, value - pc});
    } else {
      return false;
    }
  }
  return true;
}

// The offset of the RIP literal a direct exit's stub loads after its LDR w, MOVK: 0 if not laid out so.
static U exit_rip_literal(std::span<const uint8_t> arm, U site) {
  uint32_t insn;
  U stub = exit_stub(arm, site), load = stub + 8;
  if (!stub || load + 4 > arm.size()) return 0;
  memcpy(&insn, arm.data() + load, 4);
  if ((insn & 0xff000000) != 0x58000000) return 0;  // LDR Xt, literal
  int64_t offset = int64_t(insn << 8) >> 11;
  U literal = load + offset;
  return offset > 0 && literal + 8 <= arm.size() ? literal : 0;
}

// A translation compiled at e.pc, moved to pc: each recorded RIP and each exit to an
// entry point offset shifted by the difference. False if a site is not as recorded.
struct Moved {
  std::vector<uint8_t> arm;
  std::vector<FEXCore::Core::DebugData::DirectExit> exits;
  U end = 0;
  disk::Entry view(const disk::Entry &e, U pc) const {
    return {pc, end, e.entry, e.low, e.compat, e.movable, e.input, arm, exits, e.ops, e.relocs};
  }
};
static bool relocate(const disk::Entry &e, U pc, Moved &m) {
  m.arm.assign(e.arm.begin(), e.arm.end());
  m.exits.assign(e.exits.begin(), e.exits.end());
  m.end = e.end;
  U delta = pc - e.pc;
  if (!delta) return true;
  if (!e.movable || e.compat) return false;
  for (auto &x : e.relocs) {
    U was = e.pc + x.rel, now = pc + x.rel;
    if (x.kind == disk::Reloc::move) {
      uint8_t old[16], want[16];
      if (!encode_move(old, x.reg, was) || memcmp(old, m.arm.data() + x.offset, 16) || !encode_move(want, x.reg, now))
        return false;
      memcpy(m.arm.data() + x.offset, want, 16);
    } else {
      U held;
      memcpy(&held, m.arm.data() + x.offset, 8);
      if (held != was) return false;
      memcpy(m.arm.data() + x.offset, &now, 8);
    }
  }
  for (auto &exit : m.exits) {
    U literal = exit_rip_literal(m.arm, exit.HostOffset);
    if (!literal) return false;
    bool moves = std::any_of(e.relocs.begin(), e.relocs.end(),
                             [&](auto &x) { return x.kind == disk::Reloc::literal && x.offset == literal; });
    if (moves) exit.GuestRIP += delta;
  }
  m.end += delta;
  return true;
}

// Compile pc into a private copy, without the mm lock if one is given.
struct Compiled {
  int error = 0;
  bool stale = false; // what it was read from has changed
  U end = 0, offset = 0;
  std::vector<uint8_t> arm;
  fextl::unique_ptr<FEXCore::Core::DebugData> debug;
  std::vector<disk::Reloc> relocs;
  bool movable = false;
};
// most: at most so many instructions, or 0 for a whole block. relocatable: pad guest RIP moves so the result
// can serve the same bytes elsewhere.
static Compiled compile(fex_context *c, fex_thread *t, U pc, U most, bool relocatable) {
  // Tasks compile in parallel, each on its own FEX thread, appending to FEX's
  // shared staging buffer. Nothing executes there or retains its pointers once
  // a block is copied out, so rewinding it replaces FEX's native cache and
  // shadow stack reset. Rewind it only while no compilation is using it: at
  // half full, so concurrent compilations never reach FEX's own reset.
  std::shared_lock shared(c->compiling);
  for (;;) {
    auto buffer = c->core()->GetLatest();
    if (buffer->AllocatedSpaceUsed() <= buffer->UsableSize() / 2) break;
    shared.unlock();
    {
      std::unique_lock only(c->compiling);
      buffer = c->core()->GetLatest();
      if (buffer->AllocatedSpaceUsed() > buffer->UsableSize() / 2) buffer->Reset();
    }
    shared.lock();
  }
  FEXCore::Allocator::InitializeThread();
  t->jit->CurrentFrame->State.rip = pc;
  t->jit->FrontendDecoder->ResetExecutableRangeCache();
  t->jit->FrontendDecoder->SetupDecodeInstructionsAtEntry(t->jit, pc, most);
  t->jit->CPUBackend->RelocatableConstants(relocatable);
  auto result = c->core()->CompileCode(t->jit, pc, most);
  auto &b = result.CompiledCode;
  auto entry = b.EntryPoints.find(pc);
  if (!b.BlockBegin || entry == b.EntryPoints.end() || !result.DebugData || b.Size > arena ||
      !exits_valid({b.BlockBegin, b.Size}, result.DebugData->DirectExits)) {
    t->jit->CPUBackend->ClearRelocations();
    return {4};
  }
  Compiled out{0, false, std::max(pc + 1, result.StartAddr + result.Length), U(entry->second - b.BlockBegin),
               {b.BlockBegin, b.BlockBegin + b.Size}, std::move(result.DebugData)};
  out.movable = relocatable && !c->compat && movable_relocs(out.debug->Relocations, out.arm, pc, out.relocs);
  if (!out.movable) out.relocs.clear();
  out.debug->Relocations = nullptr;
  t->jit->CPUBackend->ClearRelocations();
  return out;
}

// Open the page of pc for the decoder: 1, 0 to retry from RIP, or -1 where nothing can run.
static int open_source(fex_context *c, fex_thread *t, U pc) {
  decoding = {c->space};
  if (!decoding.load(pc)) return -1;
  if (decoding.writable) {
    int watch = fex_watch(c->space, pc, &t->watch_seq);
    if (watch < 0) return 0;
    decoding.watched = watch != 0;
    // Nothing tells when such a page changes. Decode a copy, so that the instructions, the bytes their
    // checks compare and the source kept with the translation are the same; the checks compare the page.
    if (!watch) {
      static thread_local uint8_t copy[page];
      memcpy(copy, decoding.bytes, page);
      decoding.bytes = copy;
    }
  }
  return 1;
}

// Compile the opened pc, at most so many instructions (0: a whole block).
static Compiled compile_unlocked(fex_context *c, fex_thread *t, U pc, U most, bool movable, pthread_mutex_t *lock) {
  // Other tasks keep running, faulting and changing mappings meanwhile.
  // Anything that overlaps the pages read discards this result.
  Pending pending{{decoding.base}};
  c->pending.push_back(&pending);
  decoding.pending = &pending;
  decoding.lock = lock;
  if (lock) pthread_mutex_unlock(lock);
  if (fex_test_compiling) fex_test_compiling(c->space);
  // Only a whole block is kept for other addresses.
  auto out = compile(c, t, pc, most, !most && movable);
  if (lock) pthread_mutex_lock(lock);
  decoding.lock = nullptr;
  decoding.pending = nullptr;
  std::erase(c->pending, &pending);
  out.stale = pending.stale;
  return out;
}

// The instruction at RIP as a block of the task's own, outside the arena and every cache. Its exits stay
// unlinked and the task finds no other block, so it is back at the dispatcher after the one instruction.
static int step(fex_thread *t, regs_t *r, pthread_mutex_t *lock) {
  auto c = t->owner;
  U pc = t->cpu().rip;
  int open = open_source(c, t, pc);
  if (open <= 0) return open ? 11 : 0;
  auto out = compile_unlocked(c, t, pc, 1, false, lock);
  decoding = {};
  if (out.error) return out.error;
  if (out.stale) return 0; // retry from RIP
  // First note that it runs, by leaving the task the set with no block:
  // movz x0, #no_set; add x0, x28, x0; str x0, [x28, #L1Pointer]; b entry
  constexpr U pointer = offsetof(Frame, State.L1Pointer);
  static_assert(no_set < 65536 && pointer % 8 == 0 && pointer / 8 < 4096);
  const uint32_t head[4] = {uint32_t(0xd2800000 | no_set << 5), 0x8b000380, uint32_t(0xf9000380 | pointer / 8 << 10),
                            uint32_t(0x14000000 | (4 + out.offset) / 4)};
  static_assert(offsetof(Frame, State) == 0 && sizeof head == 16);
  if (sizeof head + out.arm.size() > chunk) return 4;
  for (auto &e : out.debug->DirectExits) {
    memcpy(out.arm.data() + exit_literal(out.arm, e.HostOffset), &c->loop_top, sizeof c->loop_top);
  }
  out.arm.insert(out.arm.begin(), reinterpret_cast<const uint8_t *>(head), reinterpret_cast<const uint8_t *>(head + 4));
  U dest = c->step_code(t);
  c->publish(dest, out.arm.data(), out.arm.size(), PROT_READ | PROT_EXEC);
  r->x[1] = dest;
  r->x[0] = vcpu_translate ? 0 : (out.arm.size() + 63) / 64;
  t->step_rip = pc;
  t->step_end = out.end;
  store(step_way(t), {dest, pc});
  return 0;
}

// A translation another address space, run or address made, ready to publish at pc.
struct Cached {
  U pc;
  disk::Entry entry{};
  Moved moved;
  bool reused = false, on_disk = false; // from the process-wide cache, or a segment
  bool returned = false;                // where a call returns: an indirect branch, through the lookup table
};

// One for the bytes now at pc, on the page that is open. Keyed by content: the same bytes at the same page
// offset, wherever the page is mapped.
static bool find_cached(fex_context *c, U pc, int checks, Cached &out) {
  U key = disk::content_key(c->compat, pc, decoding.bytes) + checks;
  auto &slot = TranslationSlot::at(key, checks);
  const Translation *saved = slot.get();
  out.pc = pc;
  if (saved && saved->compat == c->compat && saved->checks == checks &&
      (saved->pc == pc || (saved->movable && !c->compat && ((saved->pc ^ pc) & (page - 1)) == 0)) &&
      !memcmp(saved->input.data(), decoding.bytes + saved->low, saved->input.size())) {
    out.entry = saved->view();
    out.reused = true;
  } else if (!checks && disk::find(key, c->compat, pc, decoding.bytes, out.entry) &&
             exits_valid(out.entry.arm, out.entry.exits)) {
    out.on_disk = true;
  } else {
    return false;
  }
  // (a breakpoint: where it would end here, not where it was compiled)
  if (!relocate(out.entry, pc, out.moved) || c->cut(pc, out.moved.end)) return false;
  if (out.on_disk && !saved && disk::mode() != disk::verify) slot.save(out.entry, checks);
  return true;
}

// The cached translations that a block leads to on the open page, and that those do: by a direct exit, or at its
// end, where a call returns. The program is about to run most of them, and each found here saves it a miss, an
// exit to the engine.
static void find_ahead(fex_context *c, int checks, U root, U end,
                       std::span<const FEXCore::Core::DebugData::DirectExit> exits, std::vector<Cached> &found) {
  constexpr size_t most = 32;
  if (disk::mode() == disk::verify) return;
  auto add = [&](U pc, bool returned) {
    if (auto f = std::find_if(found.begin(), found.end(), [&](auto &f) { return f.pc == pc; }); f != found.end()) {
      f->returned |= returned;
      return;
    }
    if (found.size() >= most || pc == root || pc - decoding.base >= page || c->blocks.contains(pc) ||
        std::binary_search(c->breaks.begin(), c->breaks.end(), pc))
      return;
    Cached next;
    next.returned = returned;
    if (find_cached(c, pc, checks, next)) found.push_back(std::move(next));
  };
  static_assert(std::is_nothrow_move_constructible_v<Cached>); // exits may be found[0]'s
  size_t at = found.size();
  for (auto &exit : exits) add(exit.GuestRIP, false);
  add(end, true);
  for (; at < found.size(); at++) {
    auto from = found[at].moved.exits; // (found grows)
    U after = found[at].moved.end;
    for (auto &exit : from) add(exit.GuestRIP, false);
    add(after, true);
  }
}

// Put a translation in the arena. False if it has to be reset first, and waits for the other tasks.
static bool publish(fex_context *c, U pc, U end, U offset, std::span<uint8_t> arm,
                    std::span<const FEXCore::Core::DebugData::DirectExit> exits,
                    std::span<const FEXCore::Core::DebugDataGuestOpcode> ops) {
  // Even a single block larger than the test threshold can make progress.
  U limit = c->stress ? 64 * 1024 : arena;
  if (c->next_code != code && c->next_code - code + arm.size() > limit) {
    c->reset();
    if (c->draining) return false; // retry from RIP after the last task leaves
  }
  U dest = c->next_code;
  U target = dest + offset;
  auto &block = c->blocks.emplace(pc, Block{target, end, {}}).first->second;
  c->index(pc, end, true);
  // Resolve backward and self links in the private copy. No other vCPU
  // can enter this block until publication and cache maintenance finish.
  for (auto [rip, off] : exits) {
    U literal = exit_literal(arm, off);
    Site at{dest + off, dest + exit_stub(arm, off), dest + literal};
    block.exits.push_back({rip, at});
    auto to = c->blocks.find(rip);
    auto [insn, low] = c->encode(at, to != c->blocks.end() ? to->second.entry : 0);
    memcpy(arm.data() + off, &insn, sizeof insn);
    memcpy(arm.data() + literal, &low, sizeof low);
  }
  c->publish(dest, arm.data(), arm.size(), PROT_READ | PROT_EXEC);
  c->next_code += arm.size();
  for (auto &op : ops)
    c->fault_pc.push_back({dest + op.HostEntryOffset, pc + op.GuestEntryOffset});
  if (auto in = c->incoming.find(pc); in != c->incoming.end())
    for (Site at : in->second) c->link(at, target);
  for (auto [rip, at] : block.exits) c->incoming[rip].push_back(at);
  return true;
}

static int lookup(fex_thread *t, regs_t *r, pthread_mutex_t *lock) {
  auto c = t->owner;
  if (c->draining) return 0;
  U start = start_time();
  U pc = t->cpu().rip;
  auto enter = [c](U pc) {
    // Keep short-lived processes at one chunk. Changing the index mask discards
    // the old contents, so refill the requested RIP last. A task still using the
    // old mask indexes the first chunk, which stays mapped, and finds it cleared.
    auto &table = c->table;
    if (table.chunks == 1 && ++table.fills > chunk / sizeof(Link)) {
      table.map(c->space, table_chunks);
      for (auto u : c->live) if (!u->step) u->cpu().L1Mask = table.mask();
    }
    table.insert(pc, c->blocks.find(pc)->second.entry);
  };
  bool changed = std::exchange(t->changed, false);
  auto it = c->blocks.find(pc);
  if (it == c->blocks.end()) {
    int open = open_source(c, t, pc);
    if (open <= 0) return open ? 11 : 0;
    int checks = code_checks();
    std::vector<Cached> ready; // to publish with it, the last first: an exit then finds its target there
    // Code that has just failed its own check may be one kept with other bytes than it was compiled from.
    Cached hit;
    bool cached = !changed && find_cached(c, pc, checks, hit);
    U first = 0;
    auto note = [&] { // what this task has to synchronize on its way in
      // A 64-byte step covers both 64 and 128 byte I-cache lines. The translator has none: publish
      // has dropped its copies.
      r->x[1] = first & ~63ULL;
      r->x[0] = vcpu_translate ? 0 : (c->next_code - r->x[1] + 63) / 64;
    };
    U since = start; // the time each is counted from: what came before it is another's
    auto put = [&](Cached &f) {
      // The arena has to hold all of them: only the first may reset it.
      if (!publish(c, f.pc, f.moved.end, f.entry.entry, f.moved.arm, f.moved.exits, f.entry.ops)) return false;
      (f.reused ? reused : loaded).add(since);
      if (f.entry.pc != f.pc) moves.add(since);
      since = start_time();
      if (f.returned) enter(f.pc);
      return true;
    };
    auto fits = [&](U size) {
      for (auto &f : ready) size += f.moved.arm.size();
      return c->next_code - code + size <= (c->stress ? 64 * 1024 : arena);
    };
    if (cached && (hit.reused || disk::mode() != disk::verify)) {
      ready.push_back(std::move(hit));
      find_ahead(c, checks, pc, ready[0].moved.end, ready[0].moved.exits, ready);
      if (!fits(0)) ready.resize(1);
      first = c->next_code;
      for (size_t i = ready.size(); i--;) {
        if (!put(ready[i])) break;
        if (!i && c->next_code - ready[i].moved.arm.size() < first) first = code; // (it reset the arena)
      }
      if (!c->draining) note();
    } else {
      // A JIT compiler's code is made to be moved and kept the second time it is seen.
      U key = disk::content_key(c->compat, pc, decoding.bytes) + checks;
      bool keep = !checks || seen_before(key);
      auto out = compile_unlocked(c, t, pc, 0, keep, lock);
      bool whole = true;
      // One that goes past a breakpoint again, with the instructions before it, or with one if that jumps past it too.
      while (U at = out.error || out.stale || c->draining ? 0 : c->cut(pc, out.end)) {
        U most = 1;
        if (whole) {
          std::vector<U> before;
          for (auto &op : out.debug->GuestOpcodes)
            if (U(op.GuestEntryOffset) < at - pc) before.push_back(op.GuestEntryOffset);
          std::sort(before.begin(), before.end());
          most = std::max<U>(1, std::unique(before.begin(), before.end()) - before.begin());
        }
        whole = false;
        decoding = {};
        int again = open_source(c, t, pc);
        if (again <= 0) return again ? 11 : 0;
        out = compile_unlocked(c, t, pc, most, keep, lock);
        if (most == 1) break; // (a breakpoint in the middle of the instruction)
      }
      compiles.add(start);
      if (out.error) {
        decoding = {};
        return out.error;
      }
      if (out.stale || c->draining) {
        decoding = {};
        return 0; // retry from RIP, through the dispatcher
      }
      // Another task may have published the same RIP meanwhile.
      if (!c->blocks.contains(pc)) {
        if (vm_stats && c->compiled.insert(pc).second) __atomic_fetch_add(&distinct, 1, __ATOMIC_RELAXED);
        auto &debug = *out.debug;
        bool stable = stable_source(out.end);
        // Not stale, so a non-writable page still holds the bytes decoded. Of a writable one
        // these are the copy's: if it has changed, the code fails its check.
        if (whole && keep && stable) {
          auto &d = decoding;
          disk::Entry made{pc,
                           out.end,
                           out.offset,
                           d.low,
                           c->compat,
                           out.movable,
                           {d.bytes + d.low, d.high - d.low},
                           {out.arm.data(), out.arm.size()},
                           {debug.DirectExits.data(), debug.DirectExits.size()},
                           {debug.GuestOpcodes.data(), debug.GuestOpcodes.size()},
                           out.relocs};
          TranslationSlot::at(key, checks).save(made, checks);
          // Found on disk and moved here: only verify mode compiles it again. A record whose
          // sites are not as it says is replaced by this compilation.
          if (cached) {
            if (hit.entry.pc != pc) moves.add(start);
            verify(hit.moved.view(hit.entry, pc), made);
          } else if (!checks) {
            if (hit.on_disk && disk::mode() == disk::verify)
              fprintf(stderr, "[dockless] x86 disk cache: %#llx cannot be moved from %#llx\n", pc, hit.entry.pc);
            disk::save(key, made);
          }
        }
        since = start_time();
        if (stable && code_checks() == checks)
          find_ahead(c, checks, pc, out.end, {debug.DirectExits.data(), debug.DirectExits.size()}, ready);
        if (!fits(out.arm.size())) ready.clear();
        first = c->next_code;
        for (size_t i = ready.size(); i--;) put(ready[i]);
        if (publish(c, pc, out.end, out.offset, out.arm, {debug.DirectExits.data(), debug.DirectExits.size()},
                    {debug.GuestOpcodes.data(), debug.GuestOpcodes.size()})) {
          if (c->next_code - out.arm.size() < first) first = code; // (it reset the arena)
          note();
        }
      }
    }
    decoding = {};
    if (c->draining) return 0;
  } else {
    hits.add(start);
  }
  enter(pc);
  return 0;
}

void fex_poll(fex_thread *t) { __atomic_store_n(t->poll(), 1, __ATOMIC_RELEASE); }
// Second word of the read-only poll page, before the list of cache ranges.
void fex_trap_tsc(fex_thread *t, int on) { t->poll()[1] = on; }

extern "C" U fex_fallback(U func, U a, U b, U c, void *vectors);
static int fallback(fex_thread *t, regs_t *r) {
  using namespace FEXCore::Core;
  U index = r->x[3];
  if (index >= OPINDEX_VPCMPESTRX || index == OPINDEX_F80CVTTOINT_2 || index == OPINDEX_F80CVTTOINT_4) return 4;
  auto frame = t->jit->CurrentFrame;
  U func = frame->Pointers.FallbackHandlerPointers[index].Func;
  if (!func) return 4;
  U a = r->x[0], b = r->x[1];
  if (index < OPINDEX_F64SIN) b = U(frame);
  else a = U(frame);
  memcpy(frame->State.flags, t->cpu().flags, sizeof frame->State.flags);
  r->x[0] = fex_fallback(func, a, b, r->x[2], r->q);
  memcpy(t->cpu().flags, frame->State.flags, sizeof frame->State.flags);
  return 0;
}

int fex_svc(fex_thread *t, int op, regs_t *r, U *addr, pthread_mutex_t *lock) {
  auto &s = t->cpu();
  *addr = s.rip;
  switch (op) {
    case 0x501: {
      U start = start_time();
      if (step_ran(t)) {
        t->event = FEX_RAN;
        t->once = false;
      }
      resume(t, r);
      if (__atomic_exchange_n(t->poll(), 0, __ATOMIC_ACQ_REL)) {
        polls.add(start);
        return 0;
      }
      if (t->event) return 0;
      if (!t->once && std::binary_search(t->owner->breaks.begin(), t->owner->breaks.end(), s.rip)) {
        t->event = FEX_BREAK;
        return 0;
      }
      int sig = t->step ? step(t, r, lock) : lookup(t, r, lock);
      misses.add(start);
      return sig;
    }
    case 0x502:
      t->once = false;
      resume(t, r);
      return 0;
    case 0x503: {
      auto v = t->owner->ctx->RunCPUIDFunction(s.gregs[REG_RAX], s.gregs[REG_RCX]);
      s.gregs[REG_RAX] = v.eax;
      s.gregs[REG_RBX] = v.ebx;
      s.gregs[REG_RCX] = v.ecx;
      s.gregs[REG_RDX] = v.edx;
      s.rip += r->x[0];
      *addr = s.rip;
      if (t->step) t->event = FEX_RAN;
      t->once = false;
      resume(t, r);
      return 0;
    }
    case 0x504: {
      auto &info = t->frame->SynchronousFaultData;
      *addr = info.FaultAddress;
      t->once = false;
      resume(t, r);
      return info.Signal > 0 && info.Signal <= 64 ? info.Signal | info.si_code << 8 : 4;
    }
    case 0x505: return fallback(t, r);
    case 0x506: {
      auto v = t->owner->ctx->RunXCRFunction(r->x[1]);
      r->x[0] = v.eax | U(v.edx) << 32;
      return 0;
    }
    case 0x507:
      arc4random_buf(&r->x[0], sizeof(U));
      r->x[1] = 1;
      return 0;
    case 0x508:
      fex_invalidate(t->owner, r->x[1], r->x[1] + 1);
      t->changed = true;
      resume(t, r);
      return 0;
    default: return 4;
  }
}

U fex_call(fex_thread *t, U *args, U *sp) {
  auto &s = t->cpu();
  constexpr int regs[] = {REG_RDI, REG_RSI, REG_RDX, REG_R10, REG_R8, REG_R9};
  constexpr int regs32[] = {REG_RBX, REG_RCX, REG_RDX, REG_RSI, REG_RDI, REG_RBP};
  auto map = t->owner->compat ? regs32 : regs;
  U mask = t->owner->compat ? UINT32_MAX : UINT64_MAX;
  for (int i = 0; i < 6; i++) args[i] = s.gregs[map[i]] & mask;
  *sp = s.gregs[REG_RSP] & mask;
  t->number = s.gregs[REG_RAX] & mask;
  s.rip = (s.rip + 2) & mask;
  args[6] = s.rip;
  return t->number;
}
void fex_result(fex_thread *t, U value) { t->cpu().gregs[REG_RAX] = t->owner->compat ? uint32_t(value) : value; }
void fex_restart(fex_thread *t) {
  t->cpu().rip -= 2;
  fex_result(t, t->number);
}

U fex_rip(fex_thread *t, U arm) {
  auto &pc = t->owner->fault_pc;
  auto it = std::upper_bound(pc.begin(), pc.end(), arm, [](U key, FaultPC op) { return key < op.arm; });
  if (arm - t->owner->step_code(t) < chunk) return t->step_rip;
  return it != pc.begin() && arm < t->owner->next_code ? std::prev(it)->rip : t->cpu().rip;
}

int fex_overlaps(fex_thread *t, const regs_t *r, int size) {
  auto &c = t->owner->signals.GetConfig();
  U mask = t->compat() ? UINT32_MAX : UINT64_MAX;
  auto reg = [&](int i) { return r->x[c.SRAGPRMapping[i]] & mask; };
  U a = reg(REG_RSI), b = reg(REG_RDI);
  return (a > b ? a - b : b - a) / size < reg(REG_RCX);
}

void fex_spill(fex_thread *t, regs_t *r) {
  auto &s = t->cpu();
  auto &c = t->owner->signals.GetConfig();
  s.rip = fex_rip(t, r->pc);
  t->once = false;
  for (int i = 0; i < c.SRAGPRCount; i++) s.gregs[i] = r->x[c.SRAGPRMapping[i]];
  for (int i = 0; i < c.SRAFPRCount; i++) memcpy(s.xmm.sse.data[i], r->q[c.SRAFPRMapping[i]], 16);
  memcpy(s.flags + RFLAG_NZCV_LOC, &r->pstate, 4);
  s.pf_raw = r->x[26];
  s.af_raw = r->x[27];
  resume(t, r);
}

U fex_site(fex_context *c, U from, U to) {
  auto it = c->blocks.find(from);
  if (it != c->blocks.end())
    for (auto [rip, at] : it->second.exits) if (rip == to) return at.site;
  return 0;
}

U fex_target(fex_thread *t, U pc) {
  for (auto link : t->owner->table.bucket(pc).ways)
    if (link.rip == pc && link.target) return link.target;
  return 0;
}

void fex_test_far(fex_context *c) { c->far = true; }

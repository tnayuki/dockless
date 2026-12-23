// x86-64 FS/GS bases and the i386 TLS descriptors in each thread's GDT.
#include "FEXHost.h"
#include <algorithm>
#include <bit>
#include <cstring>
#include <vector>

int fex_arch_prctl(fex_thread *t, U op, U arg) {
  if (op < 0x1001 || op > 0x1004) return -22;
  auto &s = t->cpu();
  auto &base = (op == 0x1001 || op == 0x1004) ? s.gs_cached : s.fs_cached;
  if (op > 0x1002) return user_write(t->space(), arg, &base, 8);
  if (arg >= X86_LIMIT) return -1;
  base = arg;
  return 0;
}

// Three per-thread Linux TLS slots. Clone first snapshots the caller's
// descriptor, then installs it in the child before the child can run.
static constexpr uint32_t first_tls = 6, end_tls = first_tls + 3;
static bool clear_tls(const fex_tls &d) {
  return !d.base && !d.limit && (!d.flags || d.flags == 0x28);
}
int fex_read_tls(fex_thread *t, U addr, fex_tls *d, int allocate) {
  if (user_read(t->space(), addr, d, sizeof *d)) return -14;
  d->flags &= 0x7f;
  if (!clear_tls(*d) && (!(d->flags & 1) || (d->flags & 0x24))) return -22;
  if (d->entry == UINT32_MAX && allocate) {
    for (d->entry = first_tls; d->entry < end_tls; ++d->entry)
      if (!t->gdt[d->entry].P) return user_write(t->space(), addr, &d->entry, 4);
    return -3;
  }
  return d->entry >= first_tls && d->entry < end_tls ? 0 : -22;
}
void fex_set_tls(fex_thread *t, const fex_tls *d) {
  auto &g = t->gdt[d->entry];
  g = {};
  if (!clear_tls(*d)) {
    CPU::SetGDTBase(&g, d->base);
    CPU::SetGDTLimit(&g, d->limit);
    g.D = g.P = g.S = 1;
    g.DPL = 3;
    g.Type = 1 | ((d->flags & 2) << 1) | ((d->flags & 8) ? 0 : 2);
    g.G = !!(d->flags & 16);
    g.AVL = !!(d->flags & 64);
  }
  auto &s = t->cpu();
  if (!(s.gs_idx & 4) && (s.gs_idx >> 3) == d->entry) s.gs_cached = d->base;
  if (!(s.fs_idx & 4) && (s.fs_idx >> 3) == d->entry) s.fs_cached = d->base;
}
int fex_thread_area(fex_thread *t, U addr, int set) {
  fex_tls d{};
  if (set) {
    int r = fex_read_tls(t, addr, &d, 1);
    if (!r) fex_set_tls(t, &d);
    return r;
  }
  auto m = t->space();
  if (user_read(m, addr, &d.entry, 4)) return -14;
  if (d.entry < first_tls || d.entry >= end_tls) return -22;
  auto g = t->gdt[d.entry];
  d.base = CPU::CalculateGDTBase(g);
  d.limit = CPU::CalculateGDTLimit(g);
  d.flags = g.D | ((g.Type & 4) >> 1) | ((g.Type & 2) ? 0 : 8) | (g.G << 4) | (!g.P << 5) | (g.AVL << 6);
  return user_write(m, addr, &d, sizeof d);
}

void fex_thread::restore_segment_bases() {
  auto &s = cpu();
  auto base = [&](uint16_t selector) {
    unsigned i = selector >> 3;
    if (selector & 4) {
      std::lock_guard guard(ldt->lock);
      return CPU::CalculateGDTBase(std::bit_cast<CPU::gdt_segment>(ldt->entry(i)));
    }
    return i >= first_tls && i < end_tls ? CPU::CalculateGDTBase(gdt[i]) : 0U;
  };
  s.gs_cached = base(s.gs_idx); s.fs_cached = base(s.fs_idx);
  s.es_cached = base(s.es_idx); s.ds_cached = base(s.ds_idx);
}

// modify_ldt reads packed descriptors but writes a struct user_desc. Take a
// snapshot before copying to guest memory: user_write can take the mm lock.
int fex_modify_ldt(fex_thread *t, unsigned op, U addr, U count, pthread_mutex_t *lock) {
  auto &table = *t->ldt;
  if (op == 0 || op == 2) {
    size_t n = std::min<U>(count, op ? 128 : fex_ldt::size);
    std::vector<uint8_t> bytes(n);
    if (!op) {
      std::lock_guard guard(table.lock);
      if (!table.installed) return 0;
      for (size_t at = 0; at < n; at += FEX_CHUNK)
        memcpy(bytes.data() + at, table.part[at / FEX_CHUNK], std::min<size_t>(FEX_CHUNK, n - at));
    }
    return n && user_write(t->space(), addr, bytes.data(), n) ? -14 : int(n);
  }
  if (op != 1 && op != 0x11) return -38;
  fex_tls d{};
  if (count != sizeof d) return -22;
  if (user_read(t->space(), addr, &d, sizeof d)) return -14;
  d.flags &= 0x7f;
  if (d.entry >= 8192 || ((d.flags & 6) == 6 && (op == 1 || !(d.flags & 32)))) return -22;
  CPU::gdt_segment g{};
  if (d.base || d.limit || (op != 1 && d.flags != 0x28)) {
    CPU::SetGDTBase(&g, d.base);
    CPU::SetGDTLimit(&g, d.limit);
    g.Type = 1 | ((d.flags & 6) << 1) | ((d.flags & 8) ? 0 : 2);
    g.S = 1;
    g.DPL = 3;
    g.D = d.flags & 1;
    g.G = !!(d.flags & 16);
    g.P = !(d.flags & 32);
    g.AVL = op != 1 && (d.flags & 64);
  }
  {
    std::lock_guard guard(table.lock);
    // The translated selector load reads all eight bytes at once.
    __atomic_store_n(&table.entry(d.entry), std::bit_cast<U>(g), __ATOMIC_RELEASE);
    table.installed = true;
  }
  t->ldt_changed(lock);
  return 0;
}

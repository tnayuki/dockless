// Address spaces without a VM (vm/memory.c, vm/mm.c, vm/elf.c): areas, page tables, guest copies,
// copy-on-write fork, shared objects, and programs loaded with their initial stack.
import CDockless
import Foundation
import Testing

private let rw: Int32 = 3
private let anonPrivate: Int32 = 0x22
private let anonShared: Int32 = 0x21

/// a byte of guest memory, faulted in first as the guest's access would be
private func poke(_ m: OpaquePointer, _ va: UInt64, _ v: UInt8) {
    guestStore(m, va, v)
}

private func peek<T: FixedWidthInteger>(_ m: OpaquePointer, _ va: UInt64, as: T.Type = UInt8.self) -> T {
    guestLoad(m, va, as: T.self)
}

private struct Area: Equatable {
    var start: UInt64 = 0
    var end: UInt64 = 0
    var prot: Int32 = 0
    var flags: Int32 = 0
}

private func area(_ m: OpaquePointer, _ va: UInt64) -> Area? {
    var a = Area()
    var off: UInt64 = 0
    return dkl_test_vma(m, va, &a.start, &a.end, &a.prot, &a.flags, &off) == 1 ? a : nil
}

private struct Pte {
    var refs: UInt32 = 0
    var valid: Int32 = 0
    var writable: Int32 = 0
    var executable: Int32 = 0
    var cow: Int32 = 0
}

private func pte(_ m: OpaquePointer, _ va: UInt64) -> Pte? {
    var p = Pte()
    return dkl_test_pte(m, va, &p.refs, &p.valid, &p.writable, &p.executable, &p.cow) == 1 ? p : nil
}

private func munmap(_ m: OpaquePointer, _ a: UInt64, _ len: UInt64) {
    writeback(m, a, a + len)
    vma_cut(m, a, a + len)
    unmap_range(m, a, a + len)
}

/// a count bumped from several threads
private final class SharedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func add() { lock.withLock { n += 1 } }
    var value: Int { lock.withLock { n } }
}

/// xorshift: the same areas every run, so a broken rule found once repeats
private struct Rng {
    var s: UInt64
    mutating func next(_ n: Int) -> Int {
        s ^= s << 13
        s ^= s >> 7
        s ^= s << 17
        return Int(s % UInt64(n))
    }
}

/// a minimal ELF: one PT_LOAD of the whole file (and some bss), maybe a PT_INTERP
private func elf(type: UInt16, vaddr: UInt64, entry: UInt64, interp: String? = nil, machine: UInt16 = 183) -> Data {
    var d = Data(count: 0x200)
    func put<T: FixedWidthInteger>(_ v: T, _ at: Int) { withUnsafeBytes(of: v.littleEndian) { d.replaceSubrange(at..<at + MemoryLayout<T>.size, with: $0) } }
    d.replaceSubrange(0..<7, with: [0x7f, 0x45, 0x4c, 0x46, 2, 1, 1])
    let nph: UInt16 = interp == nil ? 1 : 2
    put(type, 16)
    put(machine, 18)
    put(UInt32(1), 20)
    put(entry, 24)
    put(UInt64(64), 32)  // e_phoff
    put(UInt16(64), 52)  // e_ehsize
    put(UInt16(56), 54)  // e_phentsize
    put(nph, 56)
    var ph = 64
    if let interp {
        let at = 64 + 56 * 2
        d.replaceSubrange(at..<at + interp.utf8.count, with: Array(interp.utf8))
        put(UInt32(3), ph)  // PT_INTERP
        put(UInt64(at), ph + 8)
        put(UInt64(interp.utf8.count + 1), ph + 32)
        ph += 56
    }
    put(UInt32(1), ph)  // PT_LOAD
    put(UInt32(5), ph + 4)  // R X
    put(vaddr, ph + 16)
    put(UInt64(0x200), ph + 32)  // p_filesz
    put(UInt64(0x3000), ph + 40)  // p_memsz
    put(UInt64(0x1000), ph + 48)
    return d
}

/// what setup_process left on the stack: argc, argv, envp and the auxiliary vector
private struct InitialStack {
    var argv: [String] = []
    var envp: [String] = []
    var aux: [UInt64: UInt64] = [:]

    init(_ m: OpaquePointer, _ sp: UInt64) {
        var p = sp
        let argc = peek(m, p, as: UInt64.self)
        p += 8
        for _ in 0..<argc {
            argv.append(guestString(m, peek(m, p, as: UInt64.self)))
            p += 8
        }
        p += 8
        while case let e = peek(m, p, as: UInt64.self), e != 0 {
            envp.append(guestString(m, e))
            p += 8
        }
        p += 8
        while case let k = peek(m, p, as: UInt64.self), k != 0 {
            aux[k] = peek(m, p + 8, as: UInt64.self)
            p += 16
        }
    }
}

extension Engine {
    @Suite struct MemoryTests {
        init() { dkl_test_vm_memory() }

        /// every chunk left taken (held: those body has not given back), with no fresh ones to come and freed
        /// ones waiting for a flush; undone afterwards
        private func withMemoryFull(_ body: (inout [UInt64]) -> Void) {
            dkl_test_ram_limit(4)
            dkl_test_tlb_quarantine(1)
            var held: [UInt64] = []
            while case let pa = chunk_try_alloc(), pa != 0 { held.append(pa) }
            body(&held)
            dkl_test_tlb_quarantine(0)
            while case let pa = chunk_try_alloc(), pa != 0 { held.append(pa) }  // (the ones still waiting)
            for pa in held { chunk_put(pa) }
            dkl_test_ram_limit(~0)
        }

        @Test func chunksWaitingForAFlushAreTakenBackWhenMemoryRunsOut() {
            withMemoryFull { held in
                #expect(held.count >= 2)
                let first = held.removeFirst()
                chunk_put(first)
                // no vCPU runs here: the waiting chunk goes at once rather than the allocation failing
                let pa = chunk_try_alloc()
                #expect(pa == first)
                if pa != 0 { held.append(pa) }
                #expect(chunk_try_alloc() == 0)
            }
        }

        @Test func chunkTakenBackIsNotLostToAnotherAllocator() {
            withMemoryFull { held in
                // two chunks between two allocators, each holding at most one: neither may ever find none
                chunk_put(held.removeFirst())
                chunk_put(held.removeFirst())
                let failures = SharedCounter()
                DispatchQueue.concurrentPerform(iterations: 2) { _ in
                    for _ in 0..<200_000 {
                        let pa = chunk_try_alloc()
                        if pa == 0 {
                            failures.add()
                        } else {
                            chunk_put(pa)
                        }
                    }
                }
                #expect(failures.value == 0)
            }
        }

        @Test func anonymousMemoryThroughPageTables() {
            let m = mm_new()!
            defer { mm_put(m) }
            let a = UInt64(bitPattern: vm_mmap(m, 0, 3 * 4096, rw, anonPrivate, -1, 0))
            #expect(a != 0 && a % 4096 == 0 && a < 0xFFFF_8000_0000)
            #expect(area(m, a + 4096) == Area(start: a, end: a + 3 * 4096, prot: rw, flags: MAP_PRIVATE))
            #expect(pte(m, a) == nil)  // nothing until touched
            poke(m, a + 5, 0xAB)
            #expect(peek(m, a + 5) == 0xAB)
            #expect(peek(m, a + 4096 + 7) == 0)  // the chunk's other pages: zero
            let p = pte(m, a)
            #expect(p?.refs == 1 && p?.valid == 1 && p?.writable == 1 && p?.cow == 0)
            var x: UInt8 = 0
            #expect(user_read(m, 0x7000_0000, &x, 1) == -14)
            #expect(user_read(m, a | (1 << 48), &x, 1) == -14)
            #expect(user_write(m, UInt64.max, &x, 2) == -14)
            #expect(user_read(m, 0, nil, 0) == 0)
            #expect(fault_in(m, 0x1000, 0) == -14)
            #expect(user_ok(m, a, 100) == 0)
            #expect(user_ok(m, 0, 1) == -14)
            #expect(user_ok(m, 0x1000, 1) == -14)
        }

        @Test func copiesAcrossChunksAndProtectionChanges() {
            let m = mm_new()!
            defer { mm_put(m) }
            let a: UInt64 = (1 << 30) - 16384
            #expect(vm_mmap(m, a, 32768, rw, anonPrivate | 0x10, -1, 0) == Int64(a))
            // Fault the second chunk first. Adjacent VAs cannot be treated as one host span.
            poke(m, a + 16384, 1)
            let edge = a + 16384 - 3
            #expect(user_write(m, edge, "abcdef", 7) == 0)
            #expect(guestString(m, edge) == "abcdef")
            var text = [CChar](repeating: 0, count: 7)
            #expect(user_str(m, edge, &text, 6) == -36)
            #expect(vm_mprotect(m, a + 16384, 4096, 0) == 0)
            #expect(user_str(m, edge, &text, 7) == -14)
            #expect(user_read(m, edge, &text, 4) == -14)
            #expect(user_write(m, edge, "ok", 3) == 0)
            #expect(guestString(m, edge) == "ok")
            #expect(vm_mprotect(m, a + 16384, 4096, 1) == 0)
            #expect(user_write(m, a + 16384, "x", 1) == -14)
            #expect(guestString(m, a + 16384) == "def")
            #expect(vm_mmap(m, a + 16384, 4096, rw, anonPrivate | 0x10, -1, 0) == Int64(a + 16384))
            #expect(peek(m, a + 16384) == 0)
            // A warm leaf must observe fork protection and subsequent ownership changes.
            let c = mm_fork(m)!
            defer { mm_put(c) }
            poke(m, a + 16384, 9)
            #expect(peek(c, a + 16384) == 0)
            #expect(peek(m, a + 16384) == 9)
            munmap(m, a + 16384, 4096)
            #expect(user_read(m, a + 16384, &text, 1) == -14)
        }

        @Test func mmapArguments() {
            let m = mm_new()!
            defer { mm_put(m) }
            #expect(vm_mmap(m, 0, 0, rw, anonPrivate, -1, 0) == -22)
            #expect(vm_mmap(m, 0, 4096, rw, anonPrivate, -1, 100) == -22)
            #expect(vm_mmap(m, 0, 1 << 48, rw, anonPrivate, -1, 0) == -12)
            #expect(vm_mmap(m, 0x1001, 4096, rw, anonPrivate | 0x10, -1, 0) == -22)  // MAP_FIXED, unaligned
            #expect(vm_mmap(m, 0x1000_0000, 4096, rw, anonPrivate, -1, 0) == 0x1000_0000)  // a free hint is taken
            let again = vm_mmap(m, 0x1000_0000, 4096, rw, anonPrivate, -1, 0)
            #expect(again > 0 && again != 0x1000_0000)  // a taken one is not
            #expect(vm_mmap(m, 0x1000_0000, 8192, 1, anonPrivate | 0x10, -1, 0) == 0x1000_0000)  // MAP_FIXED replaces
            #expect(area(m, 0x1000_0000)?.prot == 1)
            #expect(vm_mmap(m, 0, 4096, rw, 0x02, 9999, 0) == -9)  // a file mapping of no file
            let limit: UInt64 = 1 << 48
            #expect(vm_mmap(m, limit - 4096, 4096, rw, anonPrivate | 0x10, -1, 0) == Int64(limit - 4096))
            #expect(vm_mmap(m, limit - 4096, 4097, rw, anonPrivate | 0x10, -1, 0) == -22)
            #expect(vm_mmap(m, limit, 1, rw, anonPrivate | 0x10, -1, 0) == -22)
            #expect(vm_mmap(m, UInt64.max - 4095, 8192, rw, anonPrivate | 0x10, -1, 0) == -22)
            let top = vma_gap(m, 4096)
            #expect(top > 0 && top < 0xFFFF_8000_0000)
            #expect(vma_gap(m, 1 << 47) == 0 || vma_gap(m, 1 << 47) < top)
        }

        @Test func protectionSplitsAndMerges() {
            let m = mm_new()!
            defer { mm_put(m) }
            let a = UInt64(bitPattern: vm_mmap(m, 0, 3 * 4096, rw, anonPrivate, -1, 0))
            for k in 0..<3 { poke(m, a + UInt64(k) * 4096, UInt8(k + 1)) }
            let n = dkl_test_vma_count(m)
            #expect(vm_mprotect(m, a + 4096, 4096, 1) == 0)
            #expect(dkl_test_vma_count(m) == n + 2)
            #expect(area(m, a + 4096) == Area(start: a + 4096, end: a + 8192, prot: 1, flags: MAP_PRIVATE))
            #expect(pte(m, a + 4096)?.writable == 0)
            #expect(fault_in(m, a + 4096, 1) == -14)
            #expect(peek(m, a + 4096) == 2)
            #expect(vm_mprotect(m, a + 4096, 4096, 0) == 0)  // PROT_NONE: the page keeps its contents
            #expect(pte(m, a + 4096)?.valid == 0)
            #expect(fault_in(m, a + 4096, 0) == -14)
            #expect(vm_mprotect(m, a, 3 * 4096, rw) == 0)
            #expect(dkl_test_vma_count(m) == n)  // one area again
            #expect(peek(m, a + 4096) == 2)
            #expect(vm_mprotect(m, a + 1, 4096, 1) == -22)
            #expect(vm_mprotect(m, a, 4 * 4096, 1) == -12)  // past the area
            munmap(m, a + 4096, 4096)
            #expect(dkl_test_vma_count(m) == n + 1)
            #expect(fault_in(m, a + 4096, 0) == -14)
            #expect(peek(m, a + 8192) == 3)
        }

        // The area list and its sorted index change together, one area at a time (mm.c): after every mmap,
        // mprotect, munmap and mlock they hold the same areas in order, and each page's protection is the one
        // last given it.
        @Test func areaIndexStaysInStepWithTheList() {
            let m = mm_new()!
            defer { mm_put(m) }
            let pages = 512
            let base = UInt64(bitPattern: vm_mmap(m, 0, UInt64(pages) * 4096, rw, anonPrivate, -1, 0))
            var model = [Int32?](repeating: rw, count: pages)
            var rng = Rng(s: 0x9E37_79B9_7F4A_7C15)
            for step in 0..<4000 {
                let at = rng.next(pages)
                let n = 1 + rng.next(min(16, pages - at))
                let a = base + UInt64(at) * 4096
                let len = UInt64(n) * 4096
                let mapped = model[at..<at + n].allSatisfy { $0 != nil }
                switch rng.next(6) {
                case 0, 1:
                    let prot = [0, 1, 3, 5][rng.next(4)] as Int32
                    #expect(vm_mprotect(m, a, len, prot) == (mapped ? 0 : -12))
                    if mapped { for k in at..<at + n { model[k] = prot } }
                case 2:
                    munmap(m, a, len)
                    for k in at..<at + n { model[k] = nil }
                case 3:
                    #expect(vm_mmap(m, a, len, rw, anonPrivate | 0x10, -1, 0) == Int64(a))
                    for k in at..<at + n { model[k] = rw }
                case 4:
                    #expect(dkl_test_vm_mlock(m, a, a + len, Int32(rng.next(2))) == (mapped ? 0 : -12))
                default:
                    _ = area(m, a)  // (a last hit for the next change to clear)
                }
                let broken = dkl_test_vma_check(m)
                let gap = vma_gap(m, len)  // (the floor it keeps, raised by every cut)
                if gap != dkl_test_vma_gap_ref(m, len) {
                    Issue.record("step \(step): gap \(String(gap, radix: 16)) for \(n) pages, one pass \(String(dkl_test_vma_gap_ref(m, len), radix: 16))")
                    return
                }
                if broken != 0 {
                    Issue.record("step \(step): rule \(broken) broken")
                    return
                }
            }
            for k in 0..<pages { #expect(area(m, base + UInt64(k) * 4096)?.prot == model[k], "page \(k)") }
            // one protection over the whole window: what is left of it merges into one area a hole
            for k in 0..<pages where model[k] == nil { #expect(vm_mmap(m, base + UInt64(k) * 4096, 4096, rw, anonPrivate | 0x10, -1, 0) > 0) }
            #expect(dkl_test_vm_mlock(m, base, base + UInt64(pages) * 4096, 0) == 0)
            #expect(vm_mprotect(m, base, UInt64(pages) * 4096, 1) == 0)
            #expect(area(m, base) == Area(start: base, end: base + UInt64(pages) * 4096, prot: 1, flags: MAP_PRIVATE))
            #expect(dkl_test_vma_check(m) == 0)
            let child = mm_fork(m)!  // (a fork's index: its own copy of the list's order)
            defer { mm_put(child) }
            #expect(dkl_test_vma_check(child) == 0)
            #expect(dkl_test_vma_count(child) == dkl_test_vma_count(m))
            #expect(area(child, base + 4096) == area(m, base + 4096))
        }

        // A W^X JIT's address space: tens of thousands of areas, each page its own after a protection flip,
        // and one area again once they all have the same protection. The gap search passes them once.
        @Test func manyAreasSplitAndMergeBack() {
            let m = mm_new()!
            defer { mm_put(m) }
            let pages: UInt64 = 20000
            let base = UInt64(bitPattern: vm_mmap(m, 0, pages * 4096, rw, anonPrivate, -1, 0))
            let n = dkl_test_vma_count(m)
            for k in stride(from: 1, to: pages, by: 2) { #expect(vm_mprotect(m, base + k * 4096, 4096, 5) == 0) }
            #expect(dkl_test_vma_count(m) == n - 1 + Int32(pages))
            #expect(dkl_test_vma_check(m) == 0)
            #expect(area(m, base + 12345 * 4096) == Area(start: base + 12345 * 4096, end: base + 12346 * 4096, prot: 5, flags: MAP_PRIVATE))
            #expect(vma_gap(m, 4096) == dkl_test_vma_gap_ref(m, 4096))
            munmap(m, base + 100 * 4096, 4096)  // (a page freed above the floor the last search kept)
            #expect(vma_gap(m, 4096) == dkl_test_vma_gap_ref(m, 4096))
            #expect(vma_gap(m, 4096) >= base + 100 * 4096)
            munmap(m, base + 4096, (pages - 2) * 4096)  // (thousands of areas gone in one cut)
            #expect(dkl_test_vma_count(m) == n + 1)
            #expect(dkl_test_vma_check(m) == 0)
            #expect(vm_mmap(m, base + 4096, (pages - 2) * 4096, 5, anonPrivate | 0x10, -1, 0) > 0)
            #expect(vm_mprotect(m, base, pages * 4096, rw) == 0)
            #expect(dkl_test_vma_count(m) == n)
            #expect(dkl_test_vma_check(m) == 0)
        }

        // vma_gap searches from the top and stops at the first fit; it has to find what one pass up the list
        // keeping the highest gap found, with a shared object's areas rounded out to whole chunks.
        @Test func gapSearchFromTheTopAgreesWithOnePass() {
            do {  // an object's rounded end reaching past the private area after it, to the gap above that
                let m = mm_new()!
                defer { mm_put(m) }
                let top: UInt64 = 0x40_0000_0000
                dkl_test_mm_set_top(m, top)
                #expect(vm_mmap(m, top - 0x10000, 0x1000, rw, anonShared | 0x10, -1, 0) == Int64(top - 0x10000))  // rounds up to top - 0xC000
                #expect(vm_mmap(m, top - 0xF000, 0x1000, rw, anonPrivate | 0x10, -1, 0) == Int64(top - 0xF000))
                #expect(vm_mmap(m, top - 0x8000, 0x8000, rw, anonPrivate | 0x10, -1, 0) == Int64(top - 0x8000))
                #expect(vma_gap(m, 0x4000) == top - 0xC000)
                #expect(vma_gap(m, 0x5000) == top - 0x15000)  // (not the 0x6000 after the private area)
                #expect(vma_gap(m, 0x5000) == dkl_test_vma_gap_ref(m, 0x5000))
            }
            var rng = Rng(s: 0x2545_F491_4F6C_DD1D)
            for layout in 0..<200 {
                let m = mm_new()!
                defer { mm_put(m) }
                let top: UInt64 = 0x40_0000_0000
                dkl_test_mm_set_top(m, top)
                var a = top - UInt64(1 + rng.next(256)) * 4096 * 4  // (some layouts reach past the top)
                if layout % 4 == 0 { a = top - 4096 * 3 }
                for _ in 0..<(1 + rng.next(40)) {
                    let len = UInt64(1 + rng.next(12)) * 4096
                    let flags = rng.next(3) == 0 ? anonShared : anonPrivate
                    #expect(vm_mmap(m, a, len, rw, flags | 0x10, -1, 0) == Int64(a))
                    let hole = UInt64(rng.next(3) == 0 ? 0 : rng.next(10)) * 4096
                    if a < len + hole + 0x10_0000 { break }
                    a -= len + hole
                }
                for len in [1, 2, 3, 4, 5, 7, 8, 12, 16, 33, 1 << 20].map({ UInt64($0) * 4096 }) {
                    let got = vma_gap(m, len)
                    let want = dkl_test_vma_gap_ref(m, len)
                    if got != want {
                        Issue.record("layout \(layout), \(len / 4096) pages: \(String(got, radix: 16)), one pass \(String(want, radix: 16))")
                        return
                    }
                }
            }
        }

        @Test func madviseDontneedZeroes() {
            let m = mm_new()!
            defer { mm_put(m) }
            let a = UInt64(bitPattern: vm_mmap(m, 0, 2 * 4096, rw, anonPrivate, -1, 0))
            poke(m, a, 9)
            poke(m, a + 4096, 9)
            #expect(vm_madvise(m, a, 4096, 0) == 0)  // MADV_NORMAL: nothing
            #expect(peek(m, a) == 9)
            #expect(vm_madvise(m, a, 4096, 4) == 0)  // MADV_DONTNEED
            #expect(peek(m, a) == 0)
            #expect(peek(m, a + 4096) == 9)
            #expect(vm_madvise(m, a + 1, 4096, 4) == -22)  // unaligned: EINVAL
            #expect(peek(m, a + 4096) == 9)
        }

        @Test func mremapShrinksGrowsAndMoves() {
            let m = mm_new()!
            defer { mm_put(m) }
            let a = UInt64(bitPattern: vm_mmap(m, 0x2000_0000, 2 * 4096, rw, anonPrivate, -1, 0))
            poke(m, a, 0x5A)
            #expect(vm_mremap(m, a, 8192, 4096, 0, 0) == Int64(a))
            #expect(area(m, a)?.end == a + 4096)
            #expect(vm_mremap(m, a, 4096, 4 * 4096, 0, 0) == Int64(a))  // grown in place
            #expect(fault_in(m, a + 3 * 4096, 1) == 0)
            _ = vm_mmap(m, a + 4 * 4096, 4096, rw, anonPrivate | 0x10, -1, 0)  // something right after
            #expect(vm_mremap(m, a, 4 * 4096, 8 * 4096, 0, 0) == -12)  // no room, may not move
            let moved = UInt64(bitPattern: vm_mremap(m, a, 4 * 4096, 8 * 4096, 1, 0))  // MREMAP_MAYMOVE
            #expect(moved != a && moved % 4096 == 0)
            #expect(peek(m, moved) == 0x5A)
            #expect(area(m, a) == nil)
            #expect(vm_mremap(m, moved, 4096, 4096, 2, 0x3000_0000) == -22)  // FIXED without MAYMOVE
            let fixed = vm_mremap(m, moved, 8 * 4096, 8 * 4096, 3, 0x3000_0000)
            #expect(fixed == 0x3000_0000)
            #expect(peek(m, 0x3000_0000) == 0x5A)
            #expect(vm_mremap(m, 0x3000_0001, 4096, 4096, 0, 0) == -22)
            #expect(vm_mremap(m, 0x5000_0000, 4096, 8192, 1, 0) == -14)  // nothing there
            let s = UInt64(bitPattern: vm_mmap(m, 0, 16384, rw, anonShared, -1, 0))
            #expect(vm_mremap(m, s, 16384, 32768, 1, 0) > 0)  // shared: grown or moved too
            // a duplicate (old size 0) onto its own address: the old one unmapped first, so EFAULT, as Linux
            let d = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, anonShared, -1, 0))
            #expect(vm_mremap(m, d, 0, 4096, 3, d) == -14)
            // a protected mapping moves with its protection
            let ro = UInt64(bitPattern: vm_mmap(m, 0x4000_0000, 4096, 1, anonPrivate, -1, 0))
            _ = vm_mmap(m, ro + 4096, 4096, rw, anonPrivate | 0x10, -1, 0)
            #expect(fault_in(m, ro, 0) == 0)
            let rmoved = UInt64(bitPattern: vm_mremap(m, ro, 4096, 8192, 1, 0))
            #expect(area(m, rmoved)?.prot == 1)
        }

        @Test func mremapOfSharedMemory() throws {
            let m = mm_new()!
            defer { mm_put(m) }
            // shared anonymous memory: grown in place (the pages past its object's size SIGBUS), moved with its object
            // (a fork's mapping of it the same memory still)
            let s: UInt64 = 0x2000_0000
            try #require(vm_mmap(m, s, 0x10000, rw, anonShared | 0x10, -1, 0) == Int64(s))
            poke(m, s, 0x31)
            let c = mm_fork(m)!
            defer { mm_put(c) }
            #expect(vm_mremap(m, s, 0x10000, 0x20000, 0, 0) == Int64(s))
            #expect(area(m, s)?.end == s + 0x20000)
            #expect(fault_in(m, s + 0xF000, 1) == 0)
            #expect(fault_in(m, s + 0x10000, 0) == -5)  // FAULT_SIGBUS
            _ = vm_mmap(m, s + 0x20000, 4096, rw, anonPrivate | 0x10, -1, 0)  // no room after it
            let moved = UInt64(bitPattern: vm_mremap(m, s, 0x20000, 0x24000, 1, 0))
            #expect(moved != s && moved % 16384 == 0)
            #expect(area(m, s) == nil)
            #expect(peek(m, moved) == 0x31)
            poke(c, s + 8, 0x32)
            #expect(peek(m, moved + 8) == 0x32)
            poke(m, moved + 16, 0x33)
            #expect(peek(c, s + 16) == 0x33)
            #expect(fault_in(m, moved + 0x10000, 0) == -5)
            // MREMAP_FIXED to an address off the object's chunks: each page the object's own (skew), the same memory
            let fixed = UInt64(0x3000_1000)
            #expect(vm_mremap(m, moved, 0x8000, 0x8000, 3, fixed) == Int64(fixed))
            #expect(peek(m, fixed + 8) == 0x32)
            poke(c, s + 0x5000, 0x34)
            #expect(peek(m, fixed + 0x5000) == 0x34)
            #expect(area(m, moved + 0x8000) != nil)  // (the rest stays where it was)
            // an old length of 0: the object mapped again
            let again = UInt64(bitPattern: vm_mremap(m, fixed, 0, 0x4000, 1, 0))
            #expect(again != fixed && peek(m, again + 8) == 0x32 && area(m, fixed) != nil)
            // the chunk's rest an mmap added to a shared mapping goes with the program's part
            let p = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, anonShared, -1, 0))
            #expect(area(m, p)?.end == p + 16384)
            #expect(vm_mremap(m, p, 4096, 8192, 0, 0) == Int64(p))
            #expect(area(m, p)?.end == p + 8192)
            poke(m, p + 4096, 0x35)
            let pm = UInt64(bitPattern: vm_mremap(m, p, 8192, 0x40000, 1, 0))
            #expect(peek(m, pm + 4096) == 0x35)
            #expect(pm == p || area(m, p) == nil)
            #expect(dkl_test_vma_check(m) == 0)
        }

        @Test func mremapDontUnmap() throws {
            let m = mm_new()!
            defer { mm_put(m) }
            // private anonymous memory: the pages moved, the old range still mapped, zero
            let a = UInt64(bitPattern: vm_mmap(m, 0, 0x8000, rw, anonPrivate, -1, 0))
            poke(m, a + 0x4000, 7)
            #expect(vm_mremap(m, a, 0x8000, 0x8000, 4, 0) == -22)  // without MREMAP_MAYMOVE
            #expect(vm_mremap(m, a, 0x4000, 0x8000, 5, 0) == -22)  // another length
            #expect(vm_mremap(m, a, 0x8000, 0x8000, 5, a + 0x4000) == -22)  // the hint overlapping it
            #expect(vm_mremap(m, a, 0, 0x4000, 1, 0) == -22)  // an old length of 0, a private mapping
            let d = UInt64(bitPattern: vm_mremap(m, a, 0x8000, 0x8000, 5, 0))
            #expect(d != a && peek(m, d + 0x4000) == 7)
            #expect(area(m, a)?.end == a + 0x8000)
            #expect(peek(m, a + 0x4000) == 0)
            // a hint that is free is taken
            let hint = UInt64(0x4400_0000)
            #expect(vm_mremap(m, d, 0x8000, 0x8000, 5, hint) == Int64(hint))
            #expect(peek(m, hint + 0x4000) == 7)
            // shared memory: the old range the object's again, the same memory as the new one
            let s = UInt64(bitPattern: vm_mmap(m, 0, 0x8000, rw, anonShared, -1, 0))
            poke(m, s + 0x10, 9)
            let n = UInt64(bitPattern: vm_mremap(m, s, 0x8000, 0x8000, 5, 0))
            #expect(n != s && peek(m, n + 0x10) == 9 && peek(m, s + 0x10) == 9)
            poke(m, s + 0x20, 10)
            #expect(peek(m, n + 0x20) == 10)
            #expect(dkl_test_vma_check(m) == 0)
        }

        @Test func sharedFileGrownPastItsEnd() throws {
            let b = Box()
            let path = b.host("/grown")
            FileManager.default.createFile(atPath: path, contents: Data(repeating: 0x44, count: 0x6000))
            let fd = open(path, O_RDWR)
            defer { close(fd) }
            let m = mm_new()!
            defer { mm_put(m) }
            let f: UInt64 = 0x3000_0000
            try #require(vm_mmap(m, f, 0x4000, rw, 1 | 0x10, fd, 0) == Int64(f))
            #expect(vm_mremap(m, f, 0x4000, 0x10000, 0, 0) == Int64(f))  // in place
            #expect(peek(m, f + 0x5000) == 0x44)
            #expect(fault_in(m, f + 0x6000, 0) == -5)  // past the file's end: SIGBUS
            #expect(ftruncate(fd, 0x8000) == 0)
            #expect(fault_in(m, f + 0x7000, 1) == 0 && peek(m, f + 0x7000) == 0)
            #expect(fault_in(m, f + 0x8000, 0) == -5)
            // a private mapping grown takes the file's bytes past what its mmap had
            let p: UInt64 = 0x3100_0000
            try #require(vm_mmap(m, p, 0x2000, 1, 2 | 0x10, fd, 0) == Int64(p))
            #expect(vm_mremap(m, p, 0x2000, 0x8000, 0, 0) == Int64(p))
            #expect(peek(m, p + 0x5000) == 0x44)
        }

        @Test func forkCopiesOnWrite() {
            let m = mm_new()!
            defer { mm_put(m) }
            let a = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, anonPrivate, -1, 0))
            let s = UInt64(bitPattern: vm_mmap(m, 0, 16384, rw, anonShared, -1, 0))
            poke(m, a, 0x41)
            poke(m, s, 0x53)
            let c = mm_fork(m)!
            #expect(pte(m, a)?.cow == 1 && pte(m, a)?.writable == 0 && pte(m, a)?.refs == 2)
            #expect(pte(c, a)?.cow == 1)
            #expect(pte(c, s)?.cow == 0)  // shared memory stays shared
            #expect(peek(c, a) == 0x41)
            poke(c, a, 0x42)  // the child's copy
            #expect(pte(c, a)?.refs == 1 && pte(m, a)?.refs == 1)
            #expect(peek(m, a) == 0x41)
            poke(m, a, 0x43)  // the parent takes its chunk back
            #expect(peek(c, a) == 0x42)
            poke(c, s, 0x54)
            #expect(peek(m, s) == 0x54)
            // a page first touched after the fork is still shared
            poke(c, s + 4096, 0x55)
            #expect(peek(m, s + 4096) == 0x55)
            mm_put(c)
            #expect(peek(m, s) == 0x54)
        }

        @Test func privateFileSurvivesCloseSplitForkAndMove() throws {
            let b = Box()
            let path = b.host("/mapped")
            var bytes = Data(repeating: 0x11, count: 0x11000)
            bytes[0x5000] = 0x22
            bytes[0x9000] = 0x33
            try bytes.write(to: URL(fileURLWithPath: path))
            let fd = open(path, O_RDONLY)
            try #require(fd >= 0)
            let m = mm_new()!
            defer { mm_put(m) }
            let a: UInt64 = 0x4000_0000
            let mapped = vm_mmap(m, a, 0x10000, rw, 0x12, fd, 4096)
            close(fd)
            try #require(mapped == Int64(a))
            try #require(unlink(path) == 0)
            try Data(repeating: 0xff, count: bytes.count).write(to: URL(fileURLWithPath: path))

            // No page has faulted in. All pieces must still refer to the unlinked file.
            try #require(vm_mprotect(m, a + 0x4000, 0x4000, 1) == 0)
            let c = mm_fork(m)!
            defer { mm_put(c) }
            munmap(m, a, 0x10000)
            let dst = a + 0x20000
            try #require(vm_mremap(c, a + 0x4000, 0x4000, 0x4000, 3, dst) == Int64(dst))
            #expect(peek(c, dst) == 0x22)
            #expect(peek(c, a) == 0x11)
            #expect(peek(c, a + 0x8000) == 0x33)
        }

        @Test func privateMappingsDoNotKeepHostDescriptors() throws {
            let b = Box()
            let path = b.host("/mapped")
            try Data([0x41]).write(to: URL(fileURLWithPath: path))
            let fd = open(path, O_RDWR)
            try #require(fd >= 0)
            defer { close(fd) }
            var original = stat()
            try #require(fstat(fd, &original) == 0)
            let m = mm_new()!
            defer { mm_put(m) }
            let base: UInt64 = 0x2000_0000
            for i in 0..<64 {
                let a = base + UInt64(i) * 0x10000
                try #require(vm_mmap(m, a, 4096, 1, 0x12, fd, 0) == Int64(a))
            }
            let child = mm_fork(m)!
            defer { mm_put(child) }
            var value: UInt8 = 0x42
            try #require(pwrite(fd, &value, 1, 0) == 1)
            #expect(peek(child, base) == 0x42)
            #expect(peek(m, base + 63 * 0x10000) == 0x42)
            // Count only this file's descriptors. Other tests can be doing I/O.
            let extra = try FileManager.default.contentsOfDirectory(atPath: "/dev/fd").compactMap { Int32($0) }.filter { n in
                var info = stat()
                return n != fd && fstat(n, &info) == 0 && info.st_dev == original.st_dev && info.st_ino == original.st_ino
            }
            #expect(extra.isEmpty)
        }

        @Test func fileMappings() throws {
            let b = Box()
            var bytes = [UInt8](repeating: 0, count: 3 * 16384 + 100)
            for i in 0..<bytes.count { bytes[i] = UInt8(truncatingIfNeeded: i / 4096 + 1) }
            let path = b.host("/data")
            FileManager.default.createFile(atPath: path, contents: Data(bytes))
            let fd = open(path, O_RDWR)
            defer { close(fd) }
            let m = mm_new()!
            defer { mm_put(m) }
            // private: the file's bytes, then zeros past its end
            let p = UInt64(bitPattern: vm_mmap(m, 0, 4 * 16384, 1, 2, fd, 0))
            #expect(peek(m, p) == 1)
            #expect(pte(m, p + 16384) != nil)  // read ahead with the first fault
            #expect(peek(m, p + 3 * 4096 + 1) == 4)
            #expect(peek(m, p + 3 * 16384 + 99) == bytes[3 * 16384 + 99])
            #expect(peek(m, p + 3 * 16384 + 100) == 0)
            let off = UInt64(bitPattern: vm_mmap(m, 0, 4096, 1, 2, fd, 8192))
            #expect(peek(m, off) == 3)
            // shared: one object, written back to the file
            let s1 = UInt64(bitPattern: vm_mmap(m, 0, 16384, rw, 1, fd, 0))
            let m2 = mm_new()!
            defer { mm_put(m2) }
            let s2 = UInt64(bitPattern: vm_mmap(m2, 0, 16384, rw, 1, fd, 0))
            poke(m, s1 + 10, 0xEE)
            #expect(peek(m2, s2 + 10) == 0xEE)  // the same pages
            writeback(m, s1, s1 + 16384)
            var c: UInt8 = 0
            pread(fd, &c, 1, 10)
            #expect(c == 0xEE)
            // shared at an offset that is no chunk's: the area keeps the file itself
            let s3 = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, 1, fd, 4096))
            poke(m, s3, 0xDD)
            writeback(m, s3, s3 + 4096)
            pread(fd, &c, 1, 4096)
            #expect(c == 0xDD)
        }

        @Test func sharedWritebackKeepsHostEdits() throws {
            let b = Box()
            let path = b.file("/shared", "abcd")
            let fd = open(path, O_RDWR)
            defer { close(fd) }
            let m = mm_new()!
            defer { mm_put(m) }
            let s = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, 1, fd, 0))
            #expect(peek(m, s) == 97)
            // Edits on the Mac bypass the guest's write path, including on a page the guest later changes.
            var edit: UInt8 = 88
            try #require(pwrite(fd, &edit, 1, 0) == 1)
            writeback(m, s, s + 4096)
            #expect(b.text(path) == "Xbcd")
            poke(m, s + 1, 89)
            #expect(vm_madvise(m, s, 4096, 4) == 0)
            writeback(m, s, s + 4096)
            #expect(b.text(path) == "XYcd")
            try #require(pwrite(fd, &edit, 1, 1) == 1)
            munmap(m, s, 4096)
            #expect(b.text(path) == "XXcd")
        }

        @Test func readOnlySharedFileGainsAWriter() throws {
            let b = Box()
            let path = b.host("/promoted")
            try Data(repeating: 65, count: 4096 + 32768).write(to: URL(fileURLWithPath: path))
            let reader = open(path, O_RDONLY)
            let writer = open(path, O_RDWR)
            defer {
                close(reader)
                close(writer)
            }
            let m = mm_new()!
            defer { mm_put(m) }
            let first = UInt64(bitPattern: vm_mmap(m, 0, 32768, 1, 1, reader, 4096))
            #expect(peek(m, first + 16383) == 65 && peek(m, first + 16384) == 65)
            // Both chunks were in memory before there was a writable view.
            var edit: UInt8 = 88
            try #require(pwrite(writer, &edit, 1, 4096 + 16382) == 1)
            try #require(pwrite(writer, &edit, 1, 4096 + 16385) == 1)
            let second = UInt64(bitPattern: vm_mmap(m, 0, 32768, rw, 1, writer, 4096))
            poke(m, second + 16383, 89)
            poke(m, second + 16384, 90)
            writeback(m, second, second + 32768)
            var bytes = [UInt8](repeating: 0, count: 4)
            try #require(pread(writer, &bytes, 4, 4096 + 16382) == 4)
            #expect(bytes == [88, 89, 90, 88])
        }

        // CoreCLR's double mapping: a memfd mapped RX at a fixed address from an offset of a 4 KB page, and each page
        // written through a RW view of its own offset: all of them one object's pages
        @Test func sharedViewsAtPageOffsets() throws {
            let b = Box()
            let path = b.host("/memfd")
            FileManager.default.createFile(atPath: path, contents: Data(count: 2 << 20))  // (past its end: SIGBUS, as Linux's)
            let fd = open(path, O_RDWR)
            defer { close(fd) }
            let m = mm_new()!
            defer { mm_put(m) }
            let rx = UInt64(0x5000_0000)
            #expect(vm_mmap(m, rx, 0x80000, 5, 1 | 0x10, fd, 0x131000) == Int64(rx))  // MAP_SHARED | MAP_FIXED
            let rwView = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, 1, fd, 0x132000))  // the second page, another phase
            #expect(rwView % 16384 == 0x1000)  // where the object's chunks line up
            poke(m, rwView + 0x18, 0xC3)
            #expect(peek(m, rx + 0x1018) == 0xC3)
            let first = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, 1, fd, 0x131000))
            poke(m, first + 0x18, 0x90)
            #expect(peek(m, rx + 0x18) == 0x90)
            // the rest of a view's chunk is the object's: nothing else is put there
            let other = UInt64(bitPattern: vm_mmap(m, 0, 4096, rw, anonPrivate, -1, 0))
            #expect(other / 16384 != rwView / 16384 && other / 16384 != first / 16384)
            poke(m, other, 0x55)
            #expect(peek(m, rx + 0x100) == 0)
        }

        @Test func programsAreLoadedWithTheirStack() throws {
            let b = Box()
            b.dir("/bin")
            b.dir("/lib")
            try elf(type: 2, vaddr: 0x40_0000, entry: 0x40_0100).write(to: URL(fileURLWithPath: b.host("/bin/app")))
            chmod(b.host("/bin/app"), 0o755)
            let m = mm_new()!
            defer { mm_put(m) }
            var argv = cArgs(["app", "x"])
            var envp = cArgs(["A=1"])
            defer { (argv + envp).forEach { free($0) } }
            var entry: UInt64 = 0
            var sp: UInt64 = 0
            #expect(setup_process(m, "/bin/app", &argv, &envp, &entry, &sp) == 0)
            #expect(entry == 0x40_0100)
            #expect(sp % 16 == 0)
            let st = InitialStack(m, sp)
            #expect(st.argv == ["app", "x"])
            #expect(st.envp == ["A=1"])
            #expect(st.aux[9] == 0x40_0100)  // AT_ENTRY
            #expect(st.aux[6] == 4096)  // AT_PAGESZ
            #expect(st.aux[5] == 1)  // AT_PHNUM
            #expect(st.aux[3] == 0x40_0040)  // AT_PHDR: in the loaded segment
            #expect(st.aux[7] == 0)  // AT_BASE: no interpreter
            #expect(guestString(m, st.aux[31] ?? 0) == "/bin/app")  // AT_EXECFN
            #expect(guestString(m, st.aux[15] ?? 0) == "aarch64")  // AT_PLATFORM
            #expect(area(m, 0x40_0000)?.prot == 5)
            #expect(peek(m, 0x40_0000, as: UInt32.self) == 0x464c_457f)  // the file's bytes
            #expect(peek(m, 0x40_0000 + 0x2000) == 0)  // bss
            // the break starts a megabyte past the image
            var base: UInt64 = 0
            var cur: UInt64 = 0
            dkl_test_mm_brk(m, &base, &cur)
            #expect(base == 0x40_3000 + 0x10_0000 && cur == base)
            #expect(vm_brk(m, base + 10000) == Int64(base + 10000))
            poke(m, base + 9999, 1)
            #expect(vm_brk(m, base - 1) == Int64(base + 10000))  // below the start: unchanged
            #expect(vm_brk(m, base) == Int64(base))
            #expect(fault_in(m, base + 4096, 0) == -14)
            _ = vm_mmap(m, base + 8192, 4096, rw, anonPrivate | 0x10, -1, 0)
            #expect(vm_brk(m, base + 16384) == Int64(base))  // a mapping in the way
        }

        @Test func x86ForwardBranchKeepsLoopExit() throws {
            let m = mm_new()!
            defer { mm_put(m) }
            let src: UInt64 = 0x2000_0000
            try #require(vm_mmap(m, src, 4096, rw, anonPrivate | 0x10, -1, 0) == Int64(src))
            // jz src+3, ret, jmp src. Include the forward target in this translation
            // and leave the backward jump as a linkable exit that polls for signals.
            let bytes: [UInt8] = [0x74, 0x01, 0xc3, 0xeb, 0xfb]
            for (i, byte) in bytes.enumerated() { poke(m, src + UInt64(i), byte) }
            try #require(vm_mprotect(m, src, 4096, 5) == 0)
            var entry: UInt64 = 0
            var frame: UInt64 = 0
            try #require(dkl_test_x86_compile(m, src, &entry, &frame) == 0 && entry != 0)
            #expect(dkl_test_x86_branch(m, src, src) == entry)
        }

        // Within B's reach, and through each exit's literal as for a target beyond it.
        @Test(arguments: [false, true]) func x86DirectLinks(far: Bool) throws {
            let m = mm_new()!
            defer { mm_put(m) }
            if far { dkl_test_x86_far(m) }
            let src: UInt64 = 0x2000_0000
            let dst = src + 4096
            try #require(vm_mmap(m, src, 8192, rw, anonPrivate | 0x10, -1, 0) == Int64(src))
            // jz dst, call dst, jmp dst and a self loop. The conditional falls through to the call.
            let bytes: [UInt8] = [0x0f, 0x84, 0xfa, 0x0f, 0, 0, 0xe8, 0xf5, 0x0f, 0, 0, 0xe9, 0xf0, 0x0f, 0, 0, 0xeb, 0xfe]
            for (i, byte) in bytes.enumerated() { poke(m, src + UInt64(i), byte) }
            poke(m, dst, 0xc3)
            try #require(vm_mprotect(m, src, 8192, 5) == 0)
            var frame: UInt64 = 0
            func compile(_ pc: UInt64) throws -> UInt64 {
                var entry: UInt64 = 0
                let result = dkl_test_x86_compile(m, pc, &entry, &frame)
                try #require(result == 0 && entry != 0)
                return entry
            }
            _ = try compile(src)
            #expect(pte(m, frame + 12288)?.writable == 0)
            #expect(pte(m, frame + 16384) == nil)  // the guard below the spill stack
            // The address space's lookup table, after the translation arena, shared by its tasks
            let table = frame - (2 << 30) + 0x6_0000 + (1 << 30)
            #expect(pte(m, table)?.writable == 0)
            #expect(pte(m, table)?.executable == 0)
            #expect(pte(m, table + 16384) == nil)  // the rest of the table is allocated on growth
            #expect(dkl_test_x86_branch(m, src, dst) == 0)
            let call = try compile(src + 6)
            #expect(dkl_test_x86_branch(m, src, src + 6) == call)
            let target = try compile(dst)
            _ = try compile(src + 11)  // target already published
            let loop = try compile(src + 16)
            #expect(dkl_test_x86_branch(m, src + 16, src + 16) == loop)
            let callers = [src, src + 6, src + 11]
            for pc in callers { #expect(dkl_test_x86_branch(m, pc, dst) == target) }
            #expect(vm_madvise(m, dst, 4096, 4) == 0)
            for pc in callers { #expect(dkl_test_x86_branch(m, pc, dst) == 0) }
            #expect(dkl_test_x86_branch(m, src, src + 6) == call)
            #expect(vm_mprotect(m, dst, 4096, rw) == 0)
            poke(m, dst, 0xc3)
            #expect(vm_mprotect(m, dst, 4096, 5) == 0)
            let replacement = try compile(dst)
            #expect(replacement != target)
            for pc in callers { #expect(dkl_test_x86_branch(m, pc, dst) == replacement) }
        }

        // Another address space with the same code gets what a block leads to along with it.
        @Test func x86PublishesAhead() throws {
            let src: UInt64 = 0x2300_0000
            let loop = src + 0x40
            func space() throws -> OpaquePointer {
                let m = mm_new()!
                try #require(vm_mmap(m, src, 4096, rw, anonPrivate | 0x10, -1, 0) == Int64(src))
                // call +0x3b (the loop), ret; at 0x40 dec ecx, jnz loop, ret
                for (i, byte) in ([0xe8, 0x3b, 0, 0, 0, 0xc3] as [UInt8]).enumerated() { poke(m, src + UInt64(i), byte) }
                for (i, byte) in ([0xff, 0xc9, 0x75, 0xfc, 0xc3] as [UInt8]).enumerated() { poke(m, loop + UInt64(i), byte) }
                try #require(vm_mprotect(m, src, 4096, 5) == 0)
                return m
            }
            var entry: UInt64 = 0
            var frame: UInt64 = 0
            let first = try space()
            defer { mm_put(first) }
            try #require(dkl_test_x86_compile(first, src, &entry, &frame) == 0 && entry != 0)
            #expect(dkl_test_x86_branch(first, src, loop) == 0)
            try #require(dkl_test_x86_compile(first, loop, &entry, &frame) == 0 && entry != 0)
            #expect(dkl_test_x86_branch(first, loop, loop) == entry)
            let second = try space()
            defer { mm_put(second) }
            try #require(dkl_test_x86_compile(second, src, &entry, &frame) == 0 && entry != 0)
            let ahead = dkl_test_x86_branch(second, src, loop)
            #expect(ahead != 0 && ahead != UInt64.max)
            #expect(dkl_test_x86_branch(second, loop, loop) == ahead)
            // A change to the page retires it with the rest.
            #expect(vm_mprotect(second, src, 4096, rw) == 0)
            #expect(dkl_test_x86_branch(second, src, loop) == UInt64.max)
        }

        // After a fork, a write to a data page beside the code copies their whole chunk. The child
        // may then write the old frame, which the compiler running unlocked still reads.
        @Test func x86CompileDropsAMovedFrame() throws {
            let m = mm_new()!
            defer { mm_put(m) }
            let page: UInt64 = 0x2200_0000
            try #require(vm_mmap(m, page, 16384, rw, anonPrivate | 0x10, -1, 0) == Int64(page))
            let bytes: [UInt8] = [0xb8, 0xde, 0xc0, 0x17, 0x5a, 0xc3, 0xb8, 0x11, 0x22, 0x33, 0x44, 0xc3]
            for (i, byte) in bytes.enumerated() { poke(m, page + UInt64(i), byte) }
            poke(m, page + 4096, 1)
            try #require(vm_mprotect(m, page, 4096, 5) == 0)
            let child = mm_fork(m)!
            defer { mm_put(child) }
            var entry: UInt64 = 0
            var frame: UInt64 = 0
            try #require(dkl_test_x86_compile_writing(m, page, page + 4096, &entry, &frame) == 0)
            #expect(entry == 0)  // dropped: retried from RIP
            try #require(dkl_test_x86_compile(m, page, &entry, &frame) == 0)
            #expect(entry != 0)
            // The chunk is this mm's alone now: a write keeps its frame and the result.
            try #require(dkl_test_x86_compile_writing(m, page + 6, page + 4096, &entry, &frame) == 0)
            #expect(entry != 0)
        }

        @Test func x86SecondPageInvalidatesEntry() throws {
            let m = mm_new()!
            defer { mm_put(m) }
            let page: UInt64 = 0x2100_0000
            try #require(vm_mmap(m, page, 8192, rw, anonPrivate | 0x10, -1, 0) == Int64(page))
            let pc = page + 4093
            let bytes: [UInt8] = [0xb8, 1, 2, 3, 4, 0xc3]  // mov eax, imm32 across the boundary, then ret
            for (i, byte) in bytes.enumerated() { poke(m, pc + UInt64(i), byte) }
            try #require(vm_mprotect(m, page, 8192, 5) == 0)
            var first: UInt64 = 0
            var next: UInt64 = 0
            var frame: UInt64 = 0
            try #require(dkl_test_x86_compile(m, pc, &first, &frame) == 0)
            try #require(dkl_test_x86_compile(m, pc, &next, &frame) == 0)
            #expect(next == first)
            try #require(vm_mprotect(m, page + 4096, 4096, rw) == 0)
            poke(m, page + 4096, 5)
            try #require(vm_mprotect(m, page + 4096, 4096, 5) == 0)
            try #require(dkl_test_x86_compile(m, pc, &next, &frame) == 0)
            #expect(next != first)
        }

        @Test func x86LoadAndCompile() throws {
            let b = Box()
            b.dir("/bin")
            var data = elf(type: 3, vaddr: 0, entry: 0x100, machine: 62)
            data.replaceSubrange(0x100..<0x103, with: [0x31, 0xc0, 0xc3])  // xor eax,eax; ret
            try data.write(to: URL(fileURLWithPath: b.host("/bin/x")))
            chmod(b.host("/bin/x"), 0o755)
            let m = mm_new()!
            defer { mm_put(m) }
            var argv = cArgs(["custom", "arg"])
            var envp = cArgs([])
            defer { (argv + envp).forEach { free($0) } }
            var pc: UInt64 = 0
            var sp: UInt64 = 0
            try #require(setup_process(m, "/bin/x", &argv, &envp, &pc, &sp) == 0)
            let st = InitialStack(m, sp)
            #expect(st.argv == ["custom", "arg"] && st.aux[2] == nil && st.aux[9] == pc)
            #expect(guestString(m, st.aux[15] ?? 0) == "x86_64")
            #expect(sp < 1 << 47 && pc < 1 << 47)
            var target: UInt64 = 0
            var frame: UInt64 = 0
            try #require(dkl_test_x86_compile(m, pc, &target, &frame) == 0)
            #expect(target >= 1 << 47 && pte(m, target)?.writable == 0)
            #expect(frame >= 1 << 47 && pte(m, frame)?.writable == 1)
            #expect(pte(m, pc)?.executable == 0 && pte(m, target)?.executable == 1 && pte(m, frame)?.executable == 0)
            #expect(area(m, target) == nil && area(m, frame) == nil)
            // The engine's own PTEs are present but outside the program's address range.
            var byte: UInt8 = 0
            #expect(user_read(m, target, &byte, 1) == -14)
            #expect(user_ok(m, frame, 1) == -14)
            #expect(vm_mmap(m, frame, 4096, rw, anonPrivate | 0x10, -1, 0) < 0)
            #expect(vm_mmap(m, frame, 4096, rw, anonPrivate | 0x10_0000, -1, 0) < 0)
            #expect(vm_mmap(m, (1 << 47) - 4096, 8192, rw, anonPrivate | 0x10, -1, 0) < 0)
            let child = mm_fork(m)!
            defer { mm_put(child) }
            #expect(pte(child, frame) == nil && pte(child, target) == nil)
            let page = pc & ~UInt64(4095)
            #expect(vm_mprotect(m, page, 4096, rw) == 0)
            #expect(dkl_test_x86_compile(m, pc, &target, &frame) == 11)
        }

        @Test func anInterpreterRunsFirst() throws {
            let b = Box()
            b.dir("/bin")
            b.dir("/lib")
            try elf(type: 3, vaddr: 0, entry: 0x100).write(to: URL(fileURLWithPath: b.host("/lib/ld.so")))
            try elf(type: 3, vaddr: 0, entry: 0x180, interp: "/lib/ld.so").write(to: URL(fileURLWithPath: b.host("/bin/pie")))
            chmod(b.host("/bin/pie"), 0o755)
            let m = mm_new()!
            defer { mm_put(m) }
            var argv = cArgs(["pie"])
            var envp = cArgs([])
            defer { (argv + envp).forEach { free($0) } }
            var entry: UInt64 = 0
            var sp: UInt64 = 0
            #expect(setup_process(m, "/bin/pie", &argv, &envp, &entry, &sp) == 0)
            let st = InitialStack(m, sp)
            #expect(st.aux[9] == 0xAAAA_AAAA_0000 + 0x180)  // the program's entry, at its base
            let ldBase = st.aux[7] ?? 0
            #expect(ldBase != 0 && entry == ldBase + 0x100)  // the interpreter's is where it starts
            #expect(st.aux[5] == 2)
        }

        @Test func scriptsRunTheirInterpreter() throws {
            let b = Box()
            b.dir("/bin")
            try elf(type: 2, vaddr: 0x40_0000, entry: 0x40_0100).write(to: URL(fileURLWithPath: b.host("/bin/sh")))
            chmod(b.host("/bin/sh"), 0o755)
            b.file("/bin/script", "#!  /bin/sh   -e\necho\n", mode: 0o755)
            b.file("/bin/loop1", "#!/bin/loop2\n", mode: 0o755)
            b.file("/bin/loop2", "#!/bin/loop1\n", mode: 0o755)
            b.file("/bin/text", "hello there\n", mode: 0o755)
            b.file("/bin/plain", "#!/bin/sh\n", mode: 0o644)
            try elf(type: 2, vaddr: 0x40_0000, entry: 0x40_0100, machine: 62).write(to: URL(fileURLWithPath: b.host("/bin/x86")))
            chmod(b.host("/bin/x86"), 0o755)
            var argv = cArgs(["script", "arg"])
            var envp = cArgs([])
            defer { (argv + envp).forEach { free($0) } }
            func load(_ path: String, env: inout [UnsafeMutablePointer<CChar>?]) -> (Int32, [String]) {
                let m = mm_new()!
                defer { mm_put(m) }
                var entry: UInt64 = 0
                var sp: UInt64 = 0
                let r = setup_process(m, path, &argv, &env, &entry, &sp)
                return (r, r == 0 ? InitialStack(m, sp).argv : [])
            }
            #expect(load("/bin/script", env: &envp) == (0, ["/bin/sh", "-e", "/bin/script", "arg"]))
            #expect(load("/bin/loop1", env: &envp).0 == -40)  // ELOOP
            #expect(load("/bin/text", env: &envp).0 == -8)  // ENOEXEC
            #expect(load("/bin/x86", env: &envp).0 == 0)
            #expect(load("/bin/plain", env: &envp).0 == -13)  // EACCES
            #expect(load("/bin", env: &envp).0 == -13)
            #expect(load("/bin/none", env: &envp).0 == -2)
            var big = cArgs([String(repeating: "x", count: 3 << 20)])
            defer { big.forEach { free($0) } }
            #expect(load("/bin/sh", env: &big).0 == -7)  // E2BIG
        }
    }
}

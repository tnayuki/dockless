// SOCK_SEQPACKET unix sockets on stream ones (sys/seqpacket.c): messages whole, their ends, what does
// not fit, descriptors, non-blocking sends, listeners, and other families refused as on Linux.
import CDockless
import Foundation
import Testing

private func seqPair(_ b: Box, flags: UInt64 = 0) -> (Int32, Int32) {
    let sv = b.buf(8)
    #expect(sys(199, 1, 5 | flags, 0, addr(sv)) == 0)
    return (sv.load(as: Int32.self), sv.load(fromByteOffset: 4, as: Int32.self))
}

private func soType(_ b: Box, _ fd: Int32) -> Int32 {
    let v = b.buf(4)
    #expect(sys(209, reg(fd), 1, 3, addr(v), b.u32(4)) == 0)
    return v.load(as: Int32.self)
}

extension Engine {
    @Suite struct SeqpacketTests {
        @Test func messagesStayWhole() {
            let b = Box()
            let (x, y) = seqPair(b)
            defer {
                sys_close(x)
                sys_close(y)
            }
            #expect(soType(b, x) == 5)
            let short = b.buf(4)
            short.storeBytes(of: UInt32(0xffff_ffff), as: UInt32.self)
            let l2 = b.u32(2)
            #expect(sys(209, reg(x), 1, 3, addr(short), l2) == 0)  // no more of the int than asked for
            #expect(short.load(as: UInt32.self) == 0xffff_0005)
            #expect(UnsafeRawPointer(bitPattern: UInt(l2))!.load(as: UInt32.self) == 2)
            #expect(sys(63, reg(y), addr(b.buf(1)), 0) == 0)  // a read of nothing, none queued: no wait
            #expect(sys(64, reg(x), b.c("ab"), 2) == 2)
            #expect(sys(63, reg(y), addr(b.buf(1)), 0) == 0)  // nor a message taken
            #expect(sys(64, reg(x), b.c(""), 0) == 0)
            #expect(sys(206, reg(x), b.c("cdefgh"), 6, 0, 0, 0) == 6)
            let n = b.buf(4)
            #expect(sys(29, reg(y), 0x541B, addr(n)) == 0)  // FIONREAD: the bytes, not their lengths
            #expect(n.load(as: Int32.self) == 8)
            let got = b.buf(16)
            #expect(sys(63, reg(y), addr(got), 16) == 2)  // one message, though more is queued
            #expect(cstring(got, 2) == "ab")
            #expect(sys(63, reg(y), addr(got), 16) == 0)  // the empty one
            #expect(sys(207, reg(y), addr(got), 16, 0x2, 0, 0) == 6)  // MSG_PEEK: left where it is
            #expect(sys(207, reg(y), addr(got), 4, 0x20, 0, 0) == 6)  // MSG_TRUNC: its whole length, the rest dropped
            #expect(cstring(got, 4) == "cdef")
            #expect(sys(207, reg(y), addr(got), 16, 0x40, 0, 0) == -11)  // MSG_DONTWAIT, none queued
            #expect(sys(64, reg(x), addr(b.buf(300_000)), 300_000) == -90)  // EMSGSIZE
            let file = open("/dev/null", O_RDONLY)
            #expect(sys(71, reg(x), reg(file), 0, 1) == -22)  // sendfile: bytes without messages
            close(file)
            #expect(sys(210, reg(x), 1) == 0)  // SHUT_WR
            #expect(sys(63, reg(y), addr(got), 16) == 0)
        }

        @Test func recvmsgTruncatesAndCarriesRights() {
            let b = Box()
            let (x, y) = seqPair(b)
            defer {
                sys_close(x)
                sys_close(y)
            }
            #expect(sys(64, reg(x), b.c("0123456789"), 10) == 10)
            let m = b.msghdr(b.buf(4), 4)
            #expect(sys(212, reg(y), addr(m), 0) == 4)
            #expect(m.load(fromByteOffset: 48, as: Int32.self) & 0x20 != 0)  // MSG_TRUNC
            // a SEQPACKET socket through one: one still at the other end, its own fd closed meanwhile. What
            // goes out is a dup of the guest's fd, as vm/ hands sys/ one for the call
            let (p, q) = seqPair(b)
            let d = dup(p)
            let data = b.buf(8)
            data.storeBytes(of: UInt8(ascii: "!"), as: UInt8.self)
            let sm = b.msghdr(data, 1, control: 24)
            let cm = UnsafeMutableRawPointer(bitPattern: UInt(sm.load(fromByteOffset: 32, as: UInt64.self)))!
            cm.storeBytes(of: UInt64(20), as: UInt64.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 8, as: Int32.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 12, as: Int32.self)
            cm.storeBytes(of: d, toByteOffset: 16, as: Int32.self)
            #expect(sys(211, reg(x), addr(sm), 0) == 1)
            close(d)
            sys_close(p)
            #expect(sys(64, reg(x), b.c("next"), 4) == 4)
            let rm = b.msghdr(b.buf(8), 8, control: 64)
            #expect(sys(212, reg(y), addr(rm), 0) == 1)  // the message the rights came with, and no more
            let rc = UnsafeMutableRawPointer(bitPattern: UInt(rm.load(fromByteOffset: 32, as: UInt64.self)))!
            let passed = rc.load(fromByteOffset: 16, as: Int32.self)
            defer {
                sys_close(passed)
                sys_close(q)
            }
            #expect(soType(b, passed) == 5)
            #expect(sys(64, reg(q), b.c("hi"), 2) == 2)
            #expect(sys(64, reg(q), b.c("there"), 5) == 5)
            let got = b.buf(16)
            #expect(sys(63, reg(passed), addr(got), 16) == 2)
            #expect(sys(63, reg(passed), addr(got), 16) == 5)
            #expect(sys(63, reg(y), addr(got), 16) == 4)
        }

        @Test func vectoredCallsAndReceiveTimeouts() {
            let b = Box()
            let (x, y) = seqPair(b)
            defer {
                sys_close(x)
                sys_close(y)
            }
            func iov(_ p: UnsafeMutableRawPointer, _ n: Int) -> UInt64 {
                let v = b.buf(16)
                v.storeBytes(of: addr(p), as: UInt64.self)
                v.storeBytes(of: UInt64(n), toByteOffset: 8, as: UInt64.self)
                return addr(v)
            }
            let data = b.buf(8)
            memcpy(data, "abc", 3)
            #expect(sys(287, reg(x), iov(data, 3), 1, UInt64(bitPattern: -1), 0, 0) == 3)  // pwritev2 at -1: a write
            #expect(sys(287, reg(x), iov(data, 3), 1, 0, 0, 0) == -29)  // at an offset: ESPIPE
            #expect(sys(64, reg(x), b.c("de"), 2) == 2)
            let got = b.buf(8)
            #expect(sys(286, reg(y), iov(got, 8), 1, UInt64(bitPattern: -1), 0, 0) == 3)  // one message
            #expect(sys(65, reg(y), iov(got, 8), 1) == 2)
            // SO_RCVTIMEO: a receive with nothing queued gives up with EAGAIN
            let tv = b.buf(16)
            tv.storeBytes(of: Int64(0), as: Int64.self)
            tv.storeBytes(of: Int64(50_000), toByteOffset: 8, as: Int64.self)
            #expect(sys(208, reg(y), 1, 20, addr(tv), 16) == 0)
            let start = Date()
            #expect(sys(63, reg(y), addr(got), 8) == -11)
            #expect(Date().timeIntervalSince(start) < 2)
        }

        @Test func aBadBufferLeavesTheMessage() {
            let b = Box()
            let (x, y) = seqPair(b)
            defer {
                sys_close(x)
                sys_close(y)
            }
            let pg = Int(getpagesize())
            let gone = mmap(nil, pg, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0)!  // (kept, so nothing else gets the address)
            defer { munmap(gone, pg) }
            #expect(sys(64, reg(x), b.c("first"), 5) == 5)
            #expect(sys(64, reg(x), b.c("second"), 6) == 6)
            #expect(sys(63, reg(y), addr(gone), 16) == -14)  // EFAULT, and the message is still there
            #expect(sys(207, reg(y), addr(gone), 16, 0x2, 0, 0) == -14)  // a peek too
            let got = b.buf(16)
            #expect(sys(63, reg(y), addr(got), 16) == 5)
            #expect(cstring(got, 5) == "first")
            #expect(sys(63, reg(y), addr(got), 16) == 6)
            // a connect to no file: ENOENT, not the other type's EPROTOTYPE
            let c = Int32(truncatingIfNeeded: sys(198, 1, 5, 0))
            #expect(sys(203, reg(c), b.sun("/nothing"), 110) == -2)
            sys_close(c)
        }

        @Test func nonBlockingSendsWithRightsAreWholeOrNone() {
            let b = Box()
            let (x, y) = seqPair(b, flags: 0o4000)
            defer {
                sys_close(x)
                sys_close(y)
            }
            let (r, w) = pipePair()
            defer {
                close(r)
                close(w)
            }
            let data = b.buf(1000)
            let m = b.msghdr(data, 1000, control: 24)
            let cm = UnsafeMutableRawPointer(bitPattern: UInt(m.load(fromByteOffset: 32, as: UInt64.self)))!
            cm.storeBytes(of: UInt64(20), as: UInt64.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 8, as: Int32.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 12, as: Int32.self)
            cm.storeBytes(of: r, toByteOffset: 16, as: Int32.self)
            var sent = 0
            var last: Int64 = 0
            while sent < 1000 {
                last = sys(211, reg(x), addr(m), 0)
                if last != 1000 { break }
                sent += 1
            }
            #expect(last == -11)  // EAGAIN at the end, never a part of a message
            for _ in 0..<sent {
                let rm = b.msghdr(b.buf(2000), 2000, control: 64)
                #expect(sys(212, reg(y), addr(rm), 0) == 1000)
                let rc = UnsafeMutableRawPointer(bitPattern: UInt(rm.load(fromByteOffset: 32, as: UInt64.self)))!
                #expect(rm.load(fromByteOffset: 40, as: UInt64.self) == 24)
                close(rc.load(fromByteOffset: 16, as: Int32.self))
            }
        }

        @Test func aFullIovecAndSendTimeouts() {
            let b = Box()
            let (x, y) = seqPair(b)
            defer {
                sys_close(x)
                sys_close(y)
            }
            // 1024 buffers, one byte each: one message; one of them bad: EFAULT, nothing sent
            let bytes = b.buf(1024)
            memset(bytes, 0x61, 1024)
            let vec = b.buf(1024 * 16)
            for k in 0..<1024 {
                vec.storeBytes(of: addr(bytes + k), toByteOffset: 16 * k, as: UInt64.self)
                vec.storeBytes(of: UInt64(1), toByteOffset: 16 * k + 8, as: UInt64.self)
            }
            #expect(sys(66, reg(x), addr(vec), 1024) == 1024)
            let pg = Int(getpagesize())
            let gone = mmap(nil, pg, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0)!  // (kept, so nothing else gets the address)
            defer { munmap(gone, pg) }
            vec.storeBytes(of: addr(gone), toByteOffset: 16 * 500, as: UInt64.self)
            #expect(sys(66, reg(x), addr(vec), 1024) == -14)
            let got = b.buf(2048)
            #expect(sys(63, reg(y), addr(got), 2048) == 1024)
            #expect(sys(207, reg(y), addr(got), 2048, 0x40, 0, 0) == -11)
            // SO_SNDTIMEO: sends with descriptors into a full buffer give up with EAGAIN
            let tv = b.buf(16)
            tv.storeBytes(of: Int64(0), as: Int64.self)
            tv.storeBytes(of: Int64(50_000), toByteOffset: 8, as: Int64.self)
            #expect(sys(208, reg(x), 1, 21, addr(tv), 16) == 0)
            let (r, w) = pipePair()
            defer {
                close(r)
                close(w)
            }
            let m = b.msghdr(b.buf(1000), 1000, control: 24)
            let cm = UnsafeMutableRawPointer(bitPattern: UInt(m.load(fromByteOffset: 32, as: UInt64.self)))!
            cm.storeBytes(of: UInt64(20), as: UInt64.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 8, as: Int32.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 12, as: Int32.self)
            cm.storeBytes(of: r, toByteOffset: 16, as: Int32.self)
            var last: Int64 = 0
            for _ in 0..<1000 {
                last = sys(211, reg(x), addr(m), 0)
                if last != 1000 { break }
            }
            #expect(last == -11)
            while sys(207, reg(y), addr(got), 2048, 0x40, 0, 0) > 0 {}
        }

        @Test func nonBlockingSendsAreWholeOrNone() {
            let b = Box()
            let (x, y) = seqPair(b, flags: 0o4000)
            defer {
                sys_close(x)
                sys_close(y)
            }
            let big = b.buf(50_000)
            var sent = 0
            var last: Int64 = 0
            while sent < 100 {
                last = sys(64, reg(x), addr(big), 50_000)
                if last != 50_000 { break }
                sent += 1
            }
            #expect(last == -11)  // EAGAIN, not a part of one
            #expect(sent >= 4)
            let got = b.buf(60_000)
            for _ in 0..<sent { #expect(sys(63, reg(y), addr(got), 60_000) == 50_000) }
            #expect(sys(63, reg(y), addr(got), 60_000) == -11)
        }

        @Test func sendersNeverInterleave() async {
            let b = Box()
            let (x, y) = seqPair(b)
            defer {
                sys_close(x)
                sys_close(y)
            }
            let size = 150_000  // more than half the buffer: sends go in parts, the receiver sees them half there
            let bufs = (0..<2).map { k in
                let p = b.buf(size)
                memset(p, Int32(65 + k), size)
                return addr(p)
            }
            let senders = (0..<2).map { k in
                Thread {
                    for _ in 0..<10 { _ = sys(64, reg(x), bufs[k], UInt64(size)) }
                }
            }
            senders.forEach { $0.start() }
            let got = b.buf(size + 1)
            for _ in 0..<20 {
                let n = sys(63, reg(y), addr(got), UInt64(size + 1))
                #expect(n == Int64(size))
                let first = got.load(as: UInt8.self)
                let bytes = UnsafeRawBufferPointer(start: got, count: size)
                #expect(bytes.allSatisfy { $0 == first })
            }
        }

        @Test func listenersAcceptThemAndOtherFamiliesAreRefused() {
            let b = Box()
            #expect(sys(198, 2, 5, 0) == -94)  // AF_INET: ESOCKTNOSUPPORT, as Linux without SCTP (not the sandbox's EPERM)
            #expect(sys(198, 10, 5, 0) == -94)  // AF_INET6
            let s = Int32(truncatingIfNeeded: sys(198, 1, 5, 0))
            #expect(sys(200, reg(s), b.sun("/seq"), 110) == 0)
            #expect(sys(201, reg(s), 4) == 0)
            let c = Int32(truncatingIfNeeded: sys(198, 1, 5 | 0o2000000, 0))
            #expect(sys(203, reg(c), b.sun("/seq"), 110) == 0)
            let a = Int32(truncatingIfNeeded: sys(202, reg(s), 0, 0))
            defer { for fd in [s, c, a] { sys_close(fd) } }
            #expect(a >= 0)
            #expect(soType(b, c) == 5)
            #expect(soType(b, a) == 5)
            #expect(sys(64, reg(c), b.c("ab"), 2) == 2)
            #expect(sys(64, reg(c), b.c("cd"), 2) == 2)
            let got = b.buf(16)
            #expect(sys(63, reg(a), addr(got), 16) == 2)
            #expect(sys(63, reg(a), addr(got), 16) == 2)
            // the other type, either way: EPROTOTYPE, as Linux (the listener's file says which it is)
            let st = Int32(truncatingIfNeeded: sys(198, 1, 1, 0))
            #expect(sys(203, reg(st), b.sun("/seq"), 110) == -91)
            let sl = Int32(truncatingIfNeeded: sys(198, 1, 1, 0))
            #expect(sys(200, reg(sl), b.sun("/stream"), 110) == 0)
            #expect(sys(201, reg(sl), 4) == 0)
            let sc = Int32(truncatingIfNeeded: sys(198, 1, 5, 0))
            #expect(sys(203, reg(sc), b.sun("/stream"), 110) == -91)
            // a stream socket's receive buffer is never the size that marks a SEQPACKET one
            let v = b.buf(4)
            v.storeBytes(of: Int32(262_147), as: Int32.self)
            #expect(sys(208, reg(st), 1, 8, addr(v), 4) == 0)  // SO_RCVBUF
            var host: Int32 = 0
            var hl = socklen_t(4)
            getsockopt(st, SOL_SOCKET, SO_RCVBUF, &host, &hl)
            #expect(host != 262_147)
            for fd in [st, sl, sc] { sys_close(fd) }
        }
    }
}

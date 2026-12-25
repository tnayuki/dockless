// Sockets through sys_dispatch (sys/socket.c, sys/net.c): Linux addresses and messages, SCM_RIGHTS,
// AF_UNIX paths inside the root, the netlink answers, and the virtual network's registry.
import CDockless
import Foundation
import Testing

/// Linux socket addresses and message headers, built in a box's memory
extension Box {
    func sin(_ ip: String, _ port: UInt16) -> UInt64 {
        let p = buf(16)
        p.storeBytes(of: UInt16(2), as: UInt16.self)
        p.storeBytes(of: port.bigEndian, toByteOffset: 2, as: UInt16.self)
        var a = in_addr()
        inet_pton(AF_INET, ip, &a)
        p.storeBytes(of: a.s_addr, toByteOffset: 4, as: UInt32.self)
        return addr(p)
    }

    func sin6(_ ip: String, _ port: UInt16) -> UInt64 {
        let p = buf(28)
        p.storeBytes(of: UInt16(10), as: UInt16.self)
        p.storeBytes(of: port.bigEndian, toByteOffset: 2, as: UInt16.self)
        inet_pton(AF_INET6, ip, p + 8)
        return addr(p)
    }

    func sun(_ path: String) -> UInt64 {
        let p = buf(110)
        p.storeBytes(of: UInt16(1), as: UInt16.self)
        _ = path.withCString { strcpy((p + 2).assumingMemoryBound(to: CChar.self), $0) }
        return addr(p)
    }

    func u32(_ v: UInt32) -> UInt64 {
        let p = buf(4)
        p.storeBytes(of: v, as: UInt32.self)
        return addr(p)
    }

    /// a struct msghdr (Linux's layout) over one buffer, with room for a name and control data
    func msghdr(_ data: UnsafeMutableRawPointer, _ len: Int, name: Int = 0, control: Int = 0) -> UnsafeMutableRawPointer {
        let m = buf(64)
        let iov = buf(16)
        iov.storeBytes(of: addr(data), as: UInt64.self)
        iov.storeBytes(of: UInt64(len), toByteOffset: 8, as: UInt64.self)
        if name > 0 {
            m.storeBytes(of: addr(buf(name)), as: UInt64.self)
            m.storeBytes(of: UInt32(name), toByteOffset: 8, as: UInt32.self)
        }
        m.storeBytes(of: addr(iov), toByteOffset: 16, as: UInt64.self)
        m.storeBytes(of: UInt64(1), toByteOffset: 24, as: UInt64.self)
        if control > 0 {
            m.storeBytes(of: addr(buf(control)), toByteOffset: 32, as: UInt64.self)
            m.storeBytes(of: UInt64(control), toByteOffset: 40, as: UInt64.self)
        }
        return m
    }
}

/// the port of a socket as the host has it bound
/// whether a connected socket's peer is gone (reset) within a second
private func peerGone(_ fd: Int32) -> Bool {
    for _ in 0..<200 {
        var ss = sockaddr_storage()
        var l = socklen_t(MemoryLayout<sockaddr_storage>.size)
        if withUnsafeMutablePointer(to: &ss, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &l) } }) != 0 { return true }
        usleep(5000)
    }
    return false
}

private func hostPort(_ fd: Int32) -> UInt16 {
    var ss = sockaddr_storage()
    var l = socklen_t(MemoryLayout<sockaddr_storage>.size)
    withUnsafeMutablePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = getsockname(fd, $0, &l) } }
    return withUnsafeBytes(of: &ss) { UInt16(bigEndian: $0.load(fromByteOffset: 2, as: UInt16.self)) }
}

/// a loopback port nothing listens on right now
private func freePort() -> UInt16 {
    let s = socket(AF_INET, SOCK_STREAM, 0)
    var a = sockaddr_in(sin_len: 16, sin_family: sa_family_t(AF_INET), sin_port: 0, sin_addr: in_addr(s_addr: UInt32(0x7f00_0001).bigEndian), sin_zero: (0, 0, 0, 0, 0, 0, 0, 0))
    withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = bind(s, $0, 16) } }
    let p = hostPort(s)
    close(s)
    return p
}

private func port(_ sa: UnsafeRawPointer) -> UInt16 { UInt16(bigEndian: sa.load(fromByteOffset: 2, as: UInt16.self)) }

private func socketFd(_ family: UInt64, _ type: UInt64) -> Int32 { Int32(truncatingIfNeeded: sys(198, family, type, 0)) }

extension Engine {
    @Suite struct SocketTests {
        @Test func ipv4EchoSocket() {
            let b = Box()
            sys_set_ids("0:0:0:0:0:0")
            defer { sys_set_ids("0:0:0:0:0:0") }
            let fd = Int32(sys(198, 2, 3, 1))
            #expect(fd >= 0)
            guard fd >= 0 else { return }
            defer { sys_close(fd) }
            let v = b.buf(4)
            #expect(sys(209, reg(fd), 1, 3, addr(v), b.u32(4)) == 0)
            #expect(v.load(as: Int32.self) == 3)  // Linux SOCK_RAW
            #expect(sys(147, reg(-1), 1000, reg(-1)) == 0)
            #expect(sys(198, 2, 3, 1) == -1)  // EPERM without CAP_NET_RAW
        }

        @Test func pairsMessagesAndOptions() {
            let b = Box()
            let sv = b.buf(8)
            #expect(sys(199, 1, 1 | 0o2000000 | 0o4000, 0, addr(sv)) == 0)
            let (x, y) = (sv.load(as: Int32.self), sv.load(fromByteOffset: 4, as: Int32.self))
            defer {
                sys_close(x)
                sys_close(y)
            }
            #expect(fcntl(x, F_GETFD) & FD_CLOEXEC != 0)
            #expect(fcntl(y, F_GETFL) & O_NONBLOCK != 0)
            #expect(sys(206, reg(x), b.c("ping"), 4, 0, 0, 0) == 4)
            let got = b.buf(16)
            #expect(sys(207, reg(y), addr(got), 16, 0x40, 0, 0) == 4)  // MSG_DONTWAIT
            #expect(cstring(got, 4) == "ping")
            #expect(sys(207, reg(y), addr(got), 16, 0x40, 0, 0) == -11)
            let v = b.buf(4)
            let l = b.u32(4)
            #expect(sys(209, reg(x), 1, 3, addr(v), l) == 0)  // SO_TYPE
            #expect(v.load(as: Int32.self) == 1)  // SOCK_STREAM
            #expect(sys(209, reg(x), 1, 4, addr(v), l) == 0)  // SO_ERROR
            #expect(v.load(as: Int32.self) == 0)
            #expect(sys(208, reg(x), 1, 99, addr(v), 4) == -92)  // unknown: ENOPROTOOPT, as Linux's
            #expect(sys(209, reg(x), 1, 99, addr(v), l) == -92)  // ENOPROTOOPT
            v.storeBytes(of: Int32(65536), as: Int32.self)
            #expect(sys(208, reg(x), 1, 7, addr(v), 4) == 0)  // SO_SNDBUF
            #expect(sys(210, reg(x), 1) == 0)  // shutdown SHUT_WR
            #expect(sys(207, reg(y), addr(got), 16, 0, 0, 0) == 0)  // the end
        }

        @Test func rightsTravelAsGuestNumbers() {
            let b = Box()
            let sv = b.buf(8)
            #expect(sys(199, 1, 2, 0, addr(sv)) == 0)  // SOCK_DGRAM
            let (x, y) = (sv.load(as: Int32.self), sv.load(fromByteOffset: 4, as: Int32.self))
            defer {
                sys_close(x)
                sys_close(y)
            }
            let (r, w) = pipePair()
            defer { close(w) }
            let data = b.buf(8)
            data.storeBytes(of: UInt8(ascii: "!"), as: UInt8.self)
            let m = b.msghdr(data, 1, control: 24)
            let cm = UnsafeMutableRawPointer(bitPattern: UInt(m.load(fromByteOffset: 32, as: UInt64.self)))!
            cm.storeBytes(of: UInt64(20), as: UInt64.self)  // cmsg_len
            cm.storeBytes(of: Int32(1), toByteOffset: 8, as: Int32.self)  // SOL_SOCKET
            cm.storeBytes(of: Int32(1), toByteOffset: 12, as: Int32.self)  // SCM_RIGHTS
            cm.storeBytes(of: r, toByteOffset: 16, as: Int32.self)
            #expect(sys(211, reg(x), addr(m), 0) == 1)
            close(r)
            let rm = b.msghdr(b.buf(8), 8, control: 64)
            #expect(sys(212, reg(y), addr(rm), 0) == 1)
            #expect(rm.load(fromByteOffset: 40, as: UInt64.self) == 24)  // controllen: one record, aligned
            let rc = UnsafeMutableRawPointer(bitPattern: UInt(rm.load(fromByteOffset: 32, as: UInt64.self)))!
            #expect(rc.load(as: UInt64.self) == 20)
            #expect(rc.load(fromByteOffset: 8, as: Int32.self) == 1)
            let passed = rc.load(fromByteOffset: 16, as: Int32.self)
            _ = write(w, "z", 1)
            var c: UInt8 = 0
            #expect(read(passed, &c, 1) == 1 && c == UInt8(ascii: "z"))
            close(passed)
            // no room for the descriptor: it is closed, and the message says so
            let (r2, w2) = pipePair()
            cm.storeBytes(of: r2, toByteOffset: 16, as: Int32.self)
            #expect(sys(211, reg(x), addr(m), 0) == 1)
            close(r2)
            close(w2)
            let small = b.msghdr(b.buf(8), 8, control: 8)
            #expect(sys(212, reg(y), addr(small), 0) == 1)
            #expect(small.load(fromByteOffset: 48, as: Int32.self) & 0x8 != 0)  // MSG_CTRUNC
            #expect(small.load(fromByteOffset: 40, as: UInt64.self) == 0)
            // a control record longer than what was handed over
            cm.storeBytes(of: UInt64(200), as: UInt64.self)
            #expect(sys(211, reg(x), addr(m), 0) == -22)
            m.storeBytes(of: UInt64(2000), toByteOffset: 24, as: UInt64.self)  // iovlen past UIO_MAXIOV: EMSGSIZE
            #expect(sys(211, reg(x), addr(m), 0) == -90)
        }

        @Test func sendmmsgSendsEach() {
            let b = Box()
            let sv = b.buf(8)
            #expect(sys(199, 1, 2, 0, addr(sv)) == 0)  // SOCK_DGRAM
            let (x, y) = (sv.load(as: Int32.self), sv.load(fromByteOffset: 4, as: Int32.self))
            defer {
                sys_close(x)
                sys_close(y)
            }
            let vec = b.buf(128)
            for k in 0..<2 {
                let d = b.buf(8)
                d.storeBytes(of: UInt8(65 + k), as: UInt8.self)
                (vec + 64 * k).copyMemory(from: b.msghdr(d, k + 1), byteCount: 56)
            }
            #expect(sys(269, reg(x), addr(vec), 2, 0) == 2)
            #expect(vec.load(fromByteOffset: 56, as: UInt32.self) == 1)
            #expect(vec.load(fromByteOffset: 64 + 56, as: UInt32.self) == 2)
            let got = b.buf(8)
            #expect(sys(207, reg(y), addr(got), 8, 0, 0, 0) == 1)
            #expect(sys(207, reg(y), addr(got), 8, 0, 0, 0) == 2)
            #expect(sys(269, 9999, addr(vec), 1, 0) == -9)
        }

        @Test func unixSocketsLiveInTheRoot() {
            let b = Box()
            let s = socketFd(1, 1)
            #expect(sys(200, reg(s), b.sun("/sock"), 110) == 0)
            var st = stat()
            #expect(lstat(b.host("/sock"), &st) == 0 && st.st_mode & S_IFMT == S_IFSOCK)
            #expect(sys(201, reg(s), 4) == 0)
            let c = socketFd(1, 1)
            #expect(sys(203, reg(c), b.sun("/sock"), 110) == 0)
            let a = Int32(sys(242, reg(s), 0, 0, 0o2000000 | 0o4000))  // accept4
            #expect(a >= 0)
            #expect(fcntl(a, F_GETFD) & FD_CLOEXEC != 0)
            #expect(fcntl(a, F_GETFL) & O_NONBLOCK != 0)
            b.link("/l1", to: "/l2")
            b.link("/l2", to: "/l1")
            let d = socketFd(1, 1)
            let loop = b.sun("/l1/sock")
            #expect(onTaskStack { sys(200, reg(d), loop, 110) } == -40)  // resolving failed: nothing bound
            #expect(sys(200, reg(d), b.sun("/missing/sock"), 110) == -2)
            // a host path too long for Darwin's sun_path: bound at it all the same (by its name, under its directory)
            let long = "/" + String(repeating: "s", count: 100)
            #expect(sys(200, reg(d), b.sun(long), 110) == 0)
            #expect(lstat(b.host(long), &st) == 0 && st.st_mode & S_IFMT == S_IFSOCK)
            for fd in [s, c, a, d] { sys_close(fd) }
        }

        @Test func withoutANetworkListeningStaysOnLoopback() {
            let b = Box()
            let s = socketFd(2, 1)
            let p = freePort()
            #expect(sys(200, reg(s), b.sin("0.0.0.0", p), 16) == 0)
            var ss = sockaddr_in()
            var l = socklen_t(16)
            withUnsafeMutablePointer(to: &ss) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = getsockname(s, $0, &l) } }
            #expect(ss.sin_addr.s_addr == UInt32(0x7f00_0001).bigEndian)
            #expect(sys(201, reg(s), 4) == 0)
            let c = socketFd(2, 1 | 0o2000000)
            #expect(sys(203, reg(c), b.sin("127.0.0.1", p), 16) == 0)
            let peer = b.buf(16)
            let pl = b.u32(16)
            let a = Int32(sys(202, reg(s), addr(peer), pl))
            #expect(a >= 0)
            #expect(peer.load(as: UInt16.self) == 2)
            let name = b.buf(16)
            #expect(sys(205, reg(a), addr(name), pl) == 0)  // getpeername
            #expect(port(name) == hostPort(c))
            let v = b.buf(8)
            v.storeBytes(of: Int32(1), as: Int32.self)
            #expect(sys(208, reg(c), 6, 1, addr(v), 4) == 0)  // TCP_NODELAY
            #expect(sys(209, reg(c), 6, 1, addr(v), b.u32(4)) == 0)
            #expect(v.load(as: Int32.self) != 0)
            #expect(sys(208, reg(c), 6, 3, addr(v), 4) == 0)  // TCP_CORK: ignored
            // the same on IPv6: [::] becomes [::1]
            let s6 = socketFd(10, 1)
            #expect(sys(200, reg(s6), b.sin6("::", freePort()), 28) == 0)
            var s6a = sockaddr_in6()
            var l6 = socklen_t(28)
            withUnsafeMutablePointer(to: &s6a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = getsockname(s6, $0, &l6) } }
            #expect(s6a.sin6_addr.__u6_addr.__u6_addr8.15 == 1)
            // a datagram to itself, with the sender's address
            let u = socketFd(2, 2)
            #expect(sys(200, reg(u), b.sin("127.0.0.1", 0), 16) == 0)
            #expect(sys(206, reg(u), b.c("dg"), 2, 0, b.sin("127.0.0.1", hostPort(u)), 16) == 2)
            let from = b.buf(16)
            #expect(sys(207, reg(u), addr(b.buf(8)), 8, 0, addr(from), b.u32(16)) == 2)
            #expect(port(from) == hostPort(u))
            let rm = b.msghdr(b.buf(8), 8, name: 16)
            #expect(sys(206, reg(u), b.c("m"), 1, 0, b.sin("127.0.0.1", hostPort(u)), 16) == 1)
            #expect(sys(212, reg(u), addr(rm), 0) == 1)
            #expect(rm.load(fromByteOffset: 8, as: UInt32.self) == 16)
            let sm = b.msghdr(b.buf(8), 1, name: 16)
            UnsafeMutableRawPointer(bitPattern: UInt(sm.load(as: UInt64.self)))!.copyMemory(
                from: UnsafeRawPointer(bitPattern: UInt(b.sin("127.0.0.1", hostPort(u))))!, byteCount: 16)
            #expect(sys(211, reg(u), addr(sm), 0) == 1)
            for fd in [s, c, a, s6, u] { sys_close(fd) }
        }

        @Test func credentialsAloneAreSent() throws {  // (PulseAudio's clients: SCM_CREDENTIALS and nothing else)
            let b = Box()
            let sv = b.buf(8)
            #expect(sys(199, 1, 1, 0, addr(sv)) == 0)
            let (x, y) = (sv.load(as: Int32.self), sv.load(fromByteOffset: 4, as: Int32.self))
            defer {
                sys_close(x)
                sys_close(y)
            }
            let d = b.buf(8)
            d.storeBytes(of: UInt8(65), as: UInt8.self)
            let m = b.msghdr(d, 1, control: 32)
            let c = UnsafeMutableRawPointer(bitPattern: UInt(m.load(fromByteOffset: 32, as: UInt64.self)))!
            c.storeBytes(of: UInt64(28), as: UInt64.self)  // cmsg_len: struct ucred
            c.storeBytes(of: Int32(1), toByteOffset: 8, as: Int32.self)  // SOL_SOCKET
            c.storeBytes(of: Int32(2), toByteOffset: 12, as: Int32.self)  // SCM_CREDENTIALS
            c.storeBytes(of: UInt32(getpid()), toByteOffset: 16, as: UInt32.self)
            try #require(sys(211, reg(x), addr(m), 0) == 1)  // (failed: no receive to wait on)
            #expect(sys(207, reg(y), addr(b.buf(8)), 8, 0x40, 0, 0) == 1)  // MSG_DONTWAIT
        }

        @Test func netlinkSocketsClosedFreeTheirSlots() {
            for _ in 0..<40 {  // more than the table holds, one at a time
                let nl = socketFd(16, 3)
                #expect(nl >= 0)
                sys_close(nl)
            }
            let held = (0..<16).map { _ in socketFd(16, 3) }  // a full table, then none more
            #expect(held.allSatisfy { $0 >= 0 })
            #expect(sys(198, 16, 3, 0) == -93)
            sys_close(held[3])
            let again = socketFd(16, 3)  // the slot a closed one left
            #expect(again >= 0)
            for fd in held where fd != held[3] { sys_close(fd) }
            sys_close(again)
        }

        @Test func netlinkAnswersForLoAndEth0() {
            let b = Box()
            #expect(sys(198, 16, 3, 9) == -93)  // only NETLINK_ROUTE
            let nl = socketFd(16, 3 | 0o2000000 | 0o4000)
            #expect(nl >= 0)
            defer { sys_close(nl) }
            #expect(sys(200, reg(nl), b.sin("0.0.0.0", 0), 12) == 0)  // bind and connect: nothing to do
            #expect(sys(203, reg(nl), b.sin("0.0.0.0", 0), 12) == 0)
            let sa = b.buf(12)
            let sl = b.u32(12)
            #expect(sys(204, reg(nl), addr(sa), sl) == 0)
            #expect(sa.load(as: UInt16.self) == 16 && sa.load(fromByteOffset: 4, as: UInt32.self) == UInt32(getpid()))
            #expect(sys(205, reg(nl), addr(sa), sl) == 0)
            #expect(sa.load(fromByteOffset: 4, as: UInt32.self) == 0)
            func ask(_ type: UInt16) -> [(UInt16, [UInt8])] {
                let req = b.buf(20)
                req.storeBytes(of: UInt32(20), as: UInt32.self)
                req.storeBytes(of: type, toByteOffset: 4, as: UInt16.self)
                req.storeBytes(of: UInt32(7), toByteOffset: 8, as: UInt32.self)
                #expect(sys(206, reg(nl), addr(req), 20, 0, 0, 0) == 20)
                let out = b.buf(4096)
                let from = b.buf(12)
                let n = Int(sys(207, reg(nl), addr(out), 4096, 0, addr(from), b.u32(12)))
                #expect(from.load(as: UInt16.self) == 16)
                var msgs: [(UInt16, [UInt8])] = []
                var off = 0
                while off + 16 <= n {
                    let len = Int(out.load(fromByteOffset: off, as: UInt32.self))
                    #expect(out.load(fromByteOffset: off + 8, as: UInt32.self) == 7)  // the request's sequence
                    msgs.append((out.load(fromByteOffset: off + 4, as: UInt16.self), Array(UnsafeRawBufferPointer(start: out + off + 16, count: len - 16))))
                    off += (len + 3) & ~3
                }
                return msgs
            }
            let links = ask(18)  // RTM_GETLINK, no network: lo alone
            #expect(links.map { $0.0 } == [16, 3])
            #expect(String(decoding: links[0].1[20..<22], as: UTF8.self) == "lo")
            let net = b.base + "/net"
            mkdir(net, 0o755)
            sys_net_config(net, "10.89.0.5", nil, 0)
            #expect(ask(18).map { $0.0 } == [16, 16, 3])
            let addrs = ask(22)  // RTM_GETADDR
            #expect(addrs.map { $0.0 } == [20, 20, 3])
            #expect(Array(addrs[1].1[12..<16]) == [10, 89, 0, 5])
            #expect(ask(99).map { $0.0 } == [3])  // anything else: done at once
            // sendmsg and recvmsg say the same
            let req = b.buf(20)
            req.storeBytes(of: UInt32(20), as: UInt32.self)
            req.storeBytes(of: UInt16(18), toByteOffset: 4, as: UInt16.self)
            #expect(sys(211, reg(nl), addr(b.msghdr(req, 20)), 0) == 20)
            let rm = b.msghdr(b.buf(4096), 4096, name: 12)
            #expect(sys(212, reg(nl), addr(rm), 0) > 16)
            #expect(rm.load(fromByteOffset: 8, as: UInt32.self) == 12)
        }

        // ports published on every address of the Mac's: listened on there, but by what the guest keeps to its own
        // loopback; and the guest sees the address it gave
        @Test func portsPublishedOnEveryAddress() throws {
            let b = Box()
            let net = b.base + "/net"
            mkdir(net, 0o755)
            let host = (0..<4).map { _ in freePort() }
            var publish = [strdup("80:\(host[0]):any"), strdup("81:\(host[1]):any"), strdup("82:\(host[2]):any"), strdup("82:\(host[3])")]
            sys_net_config(net, "10.89.0.5", &publish, 4)
            defer { dkl_test_net_reset() }
            for p in publish { free(p) }
            func address(_ fd: Int32) -> UInt32 {
                var a = sockaddr_in()
                var l: socklen_t = 16
                withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = getsockname(fd, $0, &l) } }
                return UInt32(bigEndian: a.sin_addr.s_addr)
            }
            let name = b.buf(16)
            for (ip, guest, real, at) in [("127.0.0.1", 80, 0, 0x7f00_0001), ("10.89.0.5", 81, 1, 0), ("0.0.0.0", 82, 2, 0)] as [(String, UInt16, Int, UInt32)] {
                let s = socketFd(2, 1)
                #expect(sys(200, reg(s), b.sin(ip, guest), 16) == 0 && sys(201, reg(s), 4) == 0)
                #expect(hostPort(s) == host[real] && address(s) == at, "\(ip)")
                #expect(sys(204, reg(s), addr(name), b.u32(16)) == 0)
                if ip != "127.0.0.1" {
                    #expect(port(name) == guest && UInt32(bigEndian: name.load(fromByteOffset: 4, as: UInt32.self)) == (at == 0 && guest == 81 ? 0x0A59_0005 : 0))
                }
            }
            var out = [CChar](repeating: 0, count: 4096)
            let rows = proc_path("/proc/net/tcp", &out, 1) == 0 ? b.text(str(out)) ?? "" : ""
            #expect(rows.contains("0500590A:0051") && rows.contains("00000000:0052") && rows.contains("0100007F:0050"), "\(rows)")
        }

        @Test func theVirtualNetworkRegistersAndTranslates() throws {
            let b = Box()
            let net = b.base + "/net"
            mkdir(net, 0o755)
            let pub = freePort()
            var publish: [UnsafeMutablePointer<CChar>?] = [strdup("8080:\(pub)"), strdup("9000")]
            sys_net_config(net, "10.89.0.5", &publish, 2)
            for p in publish { free(p) }
            #expect(String(cString: sys_net_dir()) == net)
            #expect(sys_net_hosts("../x") == -22)
            #expect(sys_net_hosts(".hidden") == -22)
            #expect(sys_net_hosts("") == -22)
            #expect(sys_net_hosts("hosts-web") == 0)
            #expect(b.resolve("/etc/hosts") == (0, net + "/hosts-web"))
            // a listener on a guest port: a free loopback port, recorded
            let s = socketFd(2, 1)
            #expect(sys(200, reg(s), b.sin("0.0.0.0", 80), 16) == 0)
            #expect(sys(201, reg(s), 4) == 0)
            let actual = hostPort(s)
            // (each record last names its engine: its pid and when it started)
            #expect(b.text(net + "/ports/tcp-10.89.0.5-80")?.hasPrefix("\(actual) \(getpid()) ") == true)
            #expect(b.text(net + "/rev/tcp-\(actual)")?.hasPrefix("0 80 \(0x0A59_0005) \(getpid()) ") == true)  // (and the container's address)
            let name = b.buf(16)
            #expect(sys(204, reg(s), addr(name), b.u32(16)) == 0)
            #expect(port(name) == 80)  // the guest's own view
            // reached by the container's address, or by loopback
            let c = socketFd(2, 1)
            #expect(sys(203, reg(c), b.sin("10.89.0.5", 80), 16) == 0)
            #expect(sys(205, reg(c), addr(name), b.u32(16)) == 0)
            #expect(port(name) == 80)
            let c2 = socketFd(2, 1)
            #expect(sys(203, reg(c2), b.sin("127.0.0.1", 80), 16) == 0)
            #expect(sys(203, reg(socketFd(2, 1)), b.sin("10.89.0.5", 81), 16) == -111)  // nothing there: ECONNREFUSED
            // the peer where the connect went, as Linux has it: the address asked for, loopback for the
            // wildcard (the listener's own being the wildcard), another container's address
            let c3 = socketFd(2, 1)
            #expect(sys(203, reg(c3), b.sin("0.0.0.0", 80), 16) == 0)
            let other = socket(AF_INET, SOCK_STREAM, 0)
            var at = sockaddr_in()
            at.sin_len = 16
            at.sin_family = sa_family_t(AF_INET)
            at.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
            _ = withUnsafePointer(to: &at) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(other, $0, 16) } }
            listen(other, 4)
            #expect(FileManager.default.createFile(atPath: net + "/ports/tcp-10.89.0.7-90", contents: Data("\(hostPort(other))\n".utf8)))
            #expect(FileManager.default.createFile(atPath: net + "/rev/tcp-\(hostPort(other))", contents: Data("0 90 \(0x0A59_0007)\n".utf8)))
            let c4 = socketFd(2, 1)
            #expect(sys(203, reg(c4), b.sin("10.89.0.7", 90), 16) == 0)
            let c5 = socketFd(2, 1)  // another loopback address: that one
            #expect(sys(203, reg(c5), b.sin("127.0.0.2", 80), 16) == 0)
            let c6 = dup(c)  // the same socket by another descriptor
            defer { for fd in [c5, c6] { sys_close(fd) } }
            let peers: [(Int32, String, UInt16)] = [
                (c, "10.89.0.5", 80), (c2, "127.0.0.1", 80), (c3, "127.0.0.1", 80), (c4, "10.89.0.7", 90), (c5, "127.0.0.2", 80), (c6, "10.89.0.5", 80),
            ]
            for (fd, ip, vport) in peers {
                let peer = b.buf(16)
                #expect(sys(205, reg(fd), addr(peer), b.u32(16)) == 0)
                var text = [CChar](repeating: 0, count: 32)
                inet_ntop(AF_INET, peer.advanced(by: 4), &text, 32)
                #expect(str(text) == ip && port(peer) == vport, "\(ip)")
            }
            for fd in [c3, c4] { sys_close(fd) }
            close(other)
            // a published port is the host port asked for
            let p = socketFd(2, 1)
            #expect(sys(200, reg(p), b.sin("0.0.0.0", 8080), 16) == 0)
            #expect(hostPort(p) == pub)
            // taken already (by the other family's socket, say): a free one instead
            let q = socketFd(2, 1)
            #expect(sys(200, reg(q), b.sin("10.89.0.5", 8080), 16) == 0)
            #expect(hostPort(q) != pub)
            #expect(sys(200, reg(socketFd(2, 1)), b.sin("10.89.0.9", 1), 16) == -99)  // another's address
            // a client's wildcard socket stays as it is
            let w = socketFd(2, 2)
            #expect(sys(200, reg(w), b.sin("0.0.0.0", 0), 16) == 0)
            // destinations
            func dest(_ ip: String, _ port: UInt16, udp: Bool = false) -> (Int32, String, UInt16) {
                let fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0)
                defer { close(fd) }
                var ss = sockaddr_storage()
                var a = in_addr()
                inet_pton(AF_INET, ip, &a)
                withUnsafeMutableBytes(of: &ss) {
                    $0.storeBytes(of: UInt8(16), as: UInt8.self)
                    $0.storeBytes(of: UInt8(AF_INET), toByteOffset: 1, as: UInt8.self)
                    $0.storeBytes(of: port.bigEndian, toByteOffset: 2, as: UInt16.self)
                    $0.storeBytes(of: a.s_addr, toByteOffset: 4, as: UInt32.self)
                }
                let r = net_dest(fd, &ss)
                net_view(fd, &ss, 1)  // (a host address the registry does not know stays)
                var out = [CChar](repeating: 0, count: 32)
                let ip = withUnsafeBytes(of: &ss) { raw -> String in
                    var x = in_addr(s_addr: raw.load(fromByteOffset: 4, as: UInt32.self))
                    inet_ntop(AF_INET, &x, &out, 32)
                    return str(out)
                }
                return (r, ip, withUnsafeBytes(of: &ss) { UInt16(bigEndian: $0.load(fromByteOffset: 2, as: UInt16.self)) })
            }
            #expect(dest("10.89.255.254", 5000) == (0, "127.0.0.1", 5000))  // the Mac
            #expect(dest("8.8.8.8", 53) == (0, "8.8.8.8", 53))  // the outside world
            #expect(dest("10.89.0.7", 53, udp: true) == (0, "10.89.0.7", 53))  // UDP: sent, nobody hears
            #expect(dest("10.89.0.5", 80).0 == 0)
            for fd in [s, c, c2, p, q, w] { sys_close(fd) }
        }

        // who a container reaches: reach/ADDRESS lists the others for one kept in, asked for both ends; the
        // outside and the Mac are refused to it, and a datagram for nobody goes to no port of the Mac's
        @Test func aContainerKeptInReachesItsNetworksOnly() throws {
            let b = Box()
            let net = b.base + "/net"
            for d in [net, net + "/reach"] { mkdir(d, 0o755) }
            sys_net_config(net, "10.89.0.5", nil, 0)
            defer { dkl_test_net_reset() }
            func file(_ name: String, _ text: String) { #expect(FileManager.default.createFile(atPath: net + "/" + name, contents: Data(text.utf8))) }
            for (ip, port) in [("10.89.0.6", 6006), ("10.89.0.7", 6007)] { file("ports/tcp-\(ip)-80", "\(port)\n") }
            func dest(_ ip: String, _ to: UInt16, udp: Bool = false) -> (Int32, String, UInt16) {
                let v6 = ip.contains(":")
                let fd = socket(v6 ? AF_INET6 : AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0)
                defer { close(fd) }
                var ss = sockaddr_storage()
                return withUnsafeMutableBytes(of: &ss) { raw in
                    raw.storeBytes(of: UInt8(v6 ? 28 : 16), as: UInt8.self)
                    raw.storeBytes(of: UInt8(v6 ? AF_INET6 : AF_INET), toByteOffset: 1, as: UInt8.self)
                    raw.storeBytes(of: to.bigEndian, toByteOffset: 2, as: UInt16.self)
                    let at = raw.baseAddress!.advanced(by: v6 ? 8 : 4)
                    inet_pton(v6 ? AF_INET6 : AF_INET, ip, at)
                    let r = net_dest(fd, raw.baseAddress!.assumingMemoryBound(to: sockaddr_storage.self))
                    var out = [CChar](repeating: 0, count: 64)
                    inet_ntop(v6 ? AF_INET6 : AF_INET, at, &out, 64)
                    return (r, str(out), port(raw.baseAddress!))
                }
            }
            let outside = ["8.8.8.8", "10.89.255.254", "192.168.1.1", "2001:db8::1", "::ffff:8.8.8.8", "::ffff:10.89.255.254"]
            // kept from nothing: but from another kept in that does not list it
            #expect(dest("8.8.8.8", 443).0 == 0 && dest("10.89.255.254", 443).0 == 0)
            #expect(dest("10.89.0.6", 80) == (0, "127.0.0.1", 6006))
            file("reach/10.89.0.6", "10.89.0.50\n")  // (not this one, whose address begins alike)
            #expect(dest("10.89.0.6", 80).0 == -101)
            #expect(dest("::ffff:10.89.0.6", 80).0 == -101)
            file("reach/10.89.0.6", "10.89.0.5\n")
            #expect(dest("10.89.0.6", 80).0 == 0)
            // taken off its networks while it runs: seen by the next connection, by datagrams within a tenth of a second
            #expect(dest("8.8.8.8", 53, udp: true).0 == 0)
            file("reach/10.89.0.5", "10.89.0.6\n")
            for ip in outside { #expect(dest(ip, 443).0 == -101, "\(ip)") }
            usleep(150_000)
            #expect(dest("8.8.8.8", 53, udp: true).0 == -101)
            // on a network that leads outside: out, and to those of its networks alone
            file("reach/10.89.0.5", "outside\n10.89.0.6\n")
            usleep(150_000)
            for ip in outside { #expect(dest(ip, 443).0 == 0, "\(ip)") }
            #expect(dest("10.89.0.6", 80).0 == 0 && dest("10.89.0.7", 80).0 == -101 && dest("::ffff:10.89.0.7", 80).0 == -101)
            // the Mac's own ports are reached there; a container's that is not published is none of them
            func record(_ port: UInt16, _ published: Int) { file("rev/tcp-\(port)", "0 80 \(0x0A59_0007) \(getpid()) \(start) \(published)\n") }
            var info = proc_bsdinfo()
            #expect(proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0)
            let start = info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec
            let listener = socket(AF_INET, SOCK_STREAM, 0)
            defer { close(listener) }
            var me = sockaddr_in(sin_len: 16, sin_family: 2, sin_port: 0, sin_addr: in_addr(s_addr: INADDR_LOOPBACK.bigEndian), sin_zero: (0, 0, 0, 0, 0, 0, 0, 0))
            var size: socklen_t = 16
            withUnsafeMutablePointer(to: &me) { p in
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { #expect(bind(listener, $0, 16) == 0 && listen(listener, 1) == 0 && getsockname(listener, $0, &size) == 0) }
            }
            let hidden = UInt16(bigEndian: me.sin_port)
            record(hidden, 0)
            record(6008, 1)
            record(6010, 0)  // (closed since: the port is the Mac's again)
            for host in ["10.89.255.254", "::ffff:10.89.255.254"] {
                #expect(dest(host, hidden).0 == -111 && dest(host, 6008).0 == 0 && dest(host, 6009).0 == 0 && dest(host, 6010).0 == 0, "\(host)")
            }
            // changed in place of the file kept, by one of the same length
            file("reach/10.89.0.5", "outside\n10.89.0.7\n")
            #expect(dest("10.89.0.6", 80).0 == -101 && dest("10.89.0.7", 80).0 == 0)
            file("reach/10.89.0.5", "outside\n10.89.0.6\n")
            // started kept in, with its file and without
            sys_net_close()
            for ip in outside {
                #expect(dest(ip, 443).0 == -101, "\(ip)")
                #expect(dest(ip, 53, udp: true).0 == -101, "\(ip)")
            }
            #expect(dest("10.89.0.6", 80) == (0, "127.0.0.1", 6006))
            #expect(dest("10.89.0.7", 80).0 == -101)
            #expect(dest("127.0.0.1", 81).0 == -111)  // itself: reached, nothing there
            #expect(dest("127.0.0.1", 53, udp: true) == (0, "127.0.0.1", 9))
            #expect(dest("::1", 53, udp: true) == (0, "::1", 9))
            #expect(dest("10.89.0.6", 53, udp: true) == (0, "127.0.0.1", 9))
            // a datagram from a socket never bound is answered where it came from; a program of the Mac's is not reached
            for (family, ip) in [(2, "127.0.0.1"), (2, "10.89.0.5"), (10, "::1")] as [(UInt64, String)] {
                let (server, client) = (socketFd(family, 2), socketFd(family, 2))
                var wait = timeval(tv_sec: 5, tv_usec: 0)
                for fd in [server, client] { setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, 16) }
                func at(_ port: UInt16) -> UInt64 { family == 2 ? b.sin(ip, port) : b.sin6(ip, port) }
                let (size, got, from) = (family == 2 ? 16 : 28, b.buf(8), b.buf(28)) as (UInt64, UnsafeMutableRawPointer, UnsafeMutableRawPointer)
                #expect(sys(200, reg(server), at(5353), size) == 0)
                // (no room for one: waited for all the same, and peeked at)
                #expect(sys(207, reg(server), addr(got), 0, 0x42, addr(from), b.u32(28)) == -11)
                #expect(sys(206, reg(client), b.c("ask"), 3, 0, at(5353), size) == 3)
                #expect(sys(207, reg(server), addr(got), 0, 0x2, addr(from), b.u32(28)) == 0)
                // (MSG_TRUNC: how long it is)
                #expect(sys(207, reg(server), addr(got), 0, 0x22, 0, 0) == 3 && sys(207, reg(server), addr(got), 1, 0x22, 0, 0) == 3)
                #expect(sys(207, reg(server), addr(got), 8, 0, addr(from), b.u32(28)) == 3)
                #expect(sys(206, reg(server), b.c("told"), 4, 0, addr(from), size) == 4)
                #expect(sys(207, reg(client), addr(got), 8, 0, 0, 0) == 4, "\(ip)")
                for fd in [server, client] { sys_close(fd) }
            }
            let mine = socket(AF_INET, SOCK_DGRAM, 0)
            defer { close(mine) }
            withUnsafeMutablePointer(to: &me) { p in
                p.pointee.sin_port = 0
                p.withMemoryRebound(to: sockaddr.self, capacity: 1) { #expect(bind(mine, $0, 16) == 0) }
            }
            #expect(dest("127.0.0.1", hostPort(mine), udp: true) == (0, "127.0.0.1", 9))
            unlink(net + "/reach/10.89.0.5")
            #expect(dest("10.89.0.6", 80).0 == -101)
            // and as a program sees it, connecting and sending
            #expect(sys(203, reg(socketFd(2, 1)), b.sin("8.8.8.8", 443), 16) == -101)
            #expect(sys(206, reg(socketFd(2, 2)), addr(b.buf(4)), 4, 0, b.sin("8.8.8.8", 53), 16) == -101)
        }

        // the egress helper's rules, and the addresses a name allowed is followed to
        @Test func egressRules() {
            defer { _ = egress_rules("") }
            #expect(egress_rules("example.com web\n*.npmjs.org 443\ndb.test 5432\nany.test *\n10.1.0.0/16 22\n192.168.1.9 web\nbad\n") == 6)
            for (name, port, ok) in [
                ("example.com", 80, true), ("EXAMPLE.com", 443, true), ("example.com", 22, false), ("example.com", 0, true), ("www.example.com", 443, false),
                ("notexample.com", 443, false), ("registry.npmjs.org", 443, true), ("a.b.npmjs.org", 443, true), ("npmjs.org", 443, false), ("evilnpmjs.org", 443, false),
                ("registry.npmjs.org", 80, false), ("db.test", 5432, true), ("db.test", 443, false), ("any.test", 9, true), ("10.1.0.0", 22, false), ("", 443, false),
            ] as [(String, Int32, Bool)] { #expect((egress_name_ok(name, port) == 1) == ok, "\(name):\(port)") }
            for (ip, port, ok) in [(0x0A01_0203, 22, true), (0x0A02_0203, 22, false), (0x0A01_0203, 80, false), (0xC0A8_0109, 80, true), (0xC0A8_0108, 80, false)]
                as [(UInt32, Int32, Bool)]
            {
                #expect((egress_ip_ok(ip, port) == 1) == ok, "\(String(ip, radix: 16)):\(port)")
            }
            #expect(egress_rules("* web\n") == 1 && egress_name_ok("a.b", 443) == 1 && egress_ip_ok(0x0808_0808, 443) == 0)
            // (the Mac by its own name only)
            #expect(egress_name_ok("host.docker.internal", 443) == 0)
            #expect(egress_rules("*.docker.internal *\nhost.docker.internal 3000\n") == 2)
            #expect(egress_name_ok("host.docker.internal", 3000) == 1 && egress_name_ok("host.docker.internal", 443) == 0 && egress_name_ok("x.docker.internal", 443) == 1)
            #expect(egress_rules("") == 0 && egress_name_ok("a.b", 443) == 0)

            func isPublic(_ ip: String) -> Bool {
                var ss = sockaddr_storage()
                return withUnsafeMutableBytes(of: &ss) { raw in
                    let v6 = ip.contains(":")
                    raw.storeBytes(of: UInt8(v6 ? AF_INET6 : AF_INET), toByteOffset: 1, as: UInt8.self)
                    #expect(inet_pton(v6 ? AF_INET6 : AF_INET, ip, raw.baseAddress!.advanced(by: v6 ? 8 : 4)) == 1)
                    return egress_public(raw.baseAddress!.assumingMemoryBound(to: sockaddr.self)) == 1
                }
            }
            for ip in ["1.1.1.1", "172.32.0.1", "100.128.0.1", "198.18.0.5", "2606:4700::1", "64:ff9b::101:101", "::ffff:1.1.1.1"] { #expect(isPublic(ip), "\(ip)") }
            for ip in [
                "0.0.0.0", "10.0.0.1", "127.0.0.1", "100.64.0.1", "169.254.169.254", "172.31.0.1", "192.168.0.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd00::1",
                "ff02::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "2001::1",
            ] { #expect(!isPublic(ip), "\(ip)") }
        }

        // two UDP sockets on one published port (SO_REUSEPORT), connected to two places: each its own peer
        @Test func aPeerIsTheConnections() throws {
            let b = Box()
            let net = b.base + "/net"
            mkdir(net, 0o755)
            // a UDP port free on the host, taken by the two first (the listeners after them take others)
            let probe = socket(AF_INET, SOCK_DGRAM, 0)
            var at = sockaddr_in()
            at.sin_len = 16
            at.sin_family = sa_family_t(AF_INET)
            at.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
            _ = withUnsafePointer(to: &at) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(probe, $0, 16) } }
            let pub = hostPort(probe)
            close(probe)
            var publish: [UnsafeMutablePointer<CChar>?] = [strdup("7000:\(pub)")]
            sys_net_config(net, "10.89.0.5", &publish, 1)
            for p in publish { free(p) }
            defer { dkl_test_net_reset() }
            let u1 = socketFd(2, 2)
            let u2 = socketFd(2, 2)
            let l1 = socketFd(2, 2)
            let l2 = socketFd(2, 2)
            defer { for fd in [l1, l2, u1, u2] { sys_close(fd) } }
            var one: Int32 = 1
            for fd in [u1, u2] { setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, 4) }
            #expect(sys(200, reg(u1), b.sin("0.0.0.0", 7000), 16) == 0 && sys(200, reg(u2), b.sin("0.0.0.0", 7000), 16) == 0)
            try #require(hostPort(u1) == pub && hostPort(u2) == pub)  // (one host port both)
            #expect(sys(200, reg(l1), b.sin("0.0.0.0", 9001), 16) == 0 && sys(200, reg(l2), b.sin("0.0.0.0", 9002), 16) == 0)
            #expect(sys(203, reg(u1), b.sin("127.0.0.2", 9001), 16) == 0)
            #expect(sys(203, reg(u2), b.sin("10.89.0.5", 9002), 16) == 0)
            for (fd, ip, vport) in [(u1, "127.0.0.2", UInt16(9001)), (u2, "10.89.0.5", 9002)] {
                let peer = b.buf(16)
                #expect(sys(205, reg(fd), addr(peer), b.u32(16)) == 0)
                var text = [CChar](repeating: 0, count: 32)
                inet_ntop(AF_INET, peer.advanced(by: 4), &text, 32)
                #expect(str(text) == ip && port(peer) == vport, "\(ip)")
            }
            // connected again and again from the one port: one file for it, its newest lines alone
            // (to loopback, no one bound there: the Mac's connect needs no route, as one to 10.89.0.5 does)
            for k in 0..<12 { _ = sys(203, reg(u2), b.sin("127.0.0.1", UInt16(9100 + k)), 16) }
            let files = (try? FileManager.default.contentsOfDirectory(atPath: net + "/peers")) ?? []
            #expect(files.filter { $0.hasPrefix("udp-\(pub)") } == ["udp-\(pub)"])
            #expect((b.text(net + "/peers/udp-\(pub)") ?? "").split(separator: "\n").count == 8)
            // the record changed by one at a time, of any engine (flock on peers/lock): a connect waits for
            // the lock another holds
            let held = open(net + "/peers/lock", O_RDWR | O_CREAT, 0o644)
            try #require(held >= 0 && flock(held, LOCK_EX) == 0)
            let done = DispatchSemaphore(value: 0)
            DispatchQueue.global().async {
                _ = sys(203, reg(u1), b.sin("127.0.0.2", 9001), 16)
                done.signal()
            }
            #expect(done.wait(timeout: .now() + 0.2) == .timedOut)  // (waiting)
            close(held)
            #expect(done.wait(timeout: .now() + 5) == .success)
            #expect((b.text(net + "/peers/udp-\(pub)") ?? "").hasPrefix("\(hostPort(l1)) 4 127.0.0.2\n"))  // (then written)
            // the lock file not to be had (a directory there): this engine's threads one at a time still, each
            // connect's line kept
            unlink(net + "/peers/lock")
            mkdir(net + "/peers/lock", 0o755)
            // (the addresses made first: Box is not to be used by two threads at once)
            let to = [(u1, b.sin("127.0.0.2", 9001)), (u2, b.sin("10.89.0.5", 9002))]
            DispatchQueue.concurrentPerform(iterations: 2) { k in
                for _ in 0..<50 { _ = sys(203, reg(to[k].0), to[k].1, 16) }
            }
            let lines = (b.text(net + "/peers/udp-\(pub)") ?? "").split(separator: "\n")
            #expect(lines.contains("\(hostPort(l1)) 4 127.0.0.2"[...]) && lines.contains("\(hostPort(l2)) 4 10.89.0.5"[...]))
        }

        @Test func theVirtualNetworkOnIPv6() {
            let b = Box()
            let net = b.base + "/net"
            mkdir(net, 0o755)
            sys_net_config(net, "10.89.0.5", nil, 0)
            let s = socketFd(10, 1)
            #expect(sys(200, reg(s), b.sin6("::", 82), 28) == 0)
            #expect(sys(201, reg(s), 4) == 0)
            #expect(b.text(net + "/ports/tcp-10.89.0.5-82")?.hasPrefix("\(hostPort(s)) ") == true)
            let name = b.buf(28)
            #expect(sys(204, reg(s), addr(name), b.u32(28)) == 0)
            #expect(name.load(as: UInt16.self) == 10)
            #expect(port(name) == 82)
            let c = socketFd(10, 1)
            #expect(sys(203, reg(c), b.sin6("::1", 82), 28) == 0)
            let c4 = socketFd(10, 1)
            #expect(sys(203, reg(c4), b.sin6("::ffff:10.89.0.5", 82), 28) == 0)
            #expect(sys(203, reg(socketFd(10, 1)), b.sin6("::1", 83), 28) == -111)
            #expect(sys(200, reg(socketFd(10, 1)), b.sin6("2001:db8::1", 83), 28) == -99)
            // the peer where the connect went, as Linux has it ("::" is "::1" there), not "::"
            let cu = socketFd(10, 1)
            #expect(sys(203, reg(cu), b.sin6("::", 82), 28) == 0)
            let cm = socketFd(10, 1)  // v4-mapped loopback: that one, not "::1"
            #expect(sys(203, reg(cm), b.sin6("::ffff:127.0.0.1", 82), 28) == 0)
            defer { sys_close(cm) }
            for (fd, ip) in [(c, "::1"), (c4, "::ffff:10.89.0.5"), (cu, "::1"), (cm, "::ffff:127.0.0.1")] {
                let peer = b.buf(28)
                #expect(sys(205, reg(fd), addr(peer), b.u32(28)) == 0)
                var text = [CChar](repeating: 0, count: 64)
                inet_ntop(AF_INET6, peer.advanced(by: 8), &text, 64)
                #expect(str(text) == ip && port(peer) == 82, "\(ip)")
            }
            sys_close(cu)
            let w = socketFd(10, 2)
            #expect(sys(200, reg(w), b.sin6("::", 0), 28) == 0)  // a client's socket
            // bound to "::1", then connected (v4-mapped, to the container's address): its own still "::1"
            let u = socketFd(10, 2)
            defer { sys_close(u) }
            #expect(sys(200, reg(u), b.sin6("::1", 5353), 28) == 0)
            #expect(sys(203, reg(u), b.sin6("::ffff:10.89.0.5", 82), 28) == 0)
            let own = b.buf(28)
            #expect(sys(204, reg(u), addr(own), b.u32(28)) == 0)
            #expect(port(own) == 5353 && own.load(fromByteOffset: 8 + 15, as: UInt8.self) == 1 && own.load(fromByteOffset: 8, as: UInt64.self) == 0)
            func dest(_ ip: String) -> (Int32, String) {
                let fd = socket(AF_INET6, SOCK_STREAM, 0)
                defer { close(fd) }
                var ss = sockaddr_storage()
                withUnsafeMutableBytes(of: &ss) {
                    $0.storeBytes(of: UInt8(28), as: UInt8.self)
                    $0.storeBytes(of: UInt8(AF_INET6), toByteOffset: 1, as: UInt8.self)
                    $0.storeBytes(of: UInt16(80).bigEndian, toByteOffset: 2, as: UInt16.self)
                    inet_pton(AF_INET6, ip, $0.baseAddress! + 8)
                }
                let r = net_dest(fd, &ss)
                var out = [CChar](repeating: 0, count: 64)
                withUnsafeBytes(of: &ss) { _ = inet_ntop(AF_INET6, $0.baseAddress! + 8, &out, 64) }
                return (r, str(out))
            }
            #expect(dest("::ffff:10.89.255.254") == (0, "::ffff:127.0.0.1"))  // the Mac
            #expect(dest("2001:db8::1") == (0, "2001:db8::1"))
            #expect(dest("::ffff:10.89.0.9") == (-111, "::ffff:10.89.0.9"))
            for fd in [s, c, c4, w] { sys_close(fd) }
        }

        @Test func procNetTcpListsTheContainersListeners() {
            let b = Box()
            let net = b.base + "/net"
            mkdir(net, 0o755)
            sys_net_config(net, "10.89.0.5", nil, 0)
            func file(_ guest: String) -> String? {
                var out = [CChar](repeating: 0, count: 4096)
                return proc_path(guest, &out, 1) == 0 ? b.text(str(out)) : nil
            }
            // testcontainers' wait.ForListeningPort, run by docker exec in the container
            func waitSees(_ port: UInt16) -> Bool {
                ((file("/proc/net/tcp") ?? "") + (file("/proc/net/tcp6") ?? "")).split(separator: "\n")
                    .contains { $0.split(separator: " ", omittingEmptySubsequences: true).dropFirst().first?.lowercased().hasSuffix(String(format: ":%04x", port)) == true }
            }
            // the rows of the guest ports used here (this process's other sockets, other tests', listed too)
            func ours(_ text: String?) -> [String] {
                (text ?? "").split(separator: "\n").map(String.init).filter { $0.contains(":1F90 ") || $0.contains(":1538 ") }
            }
            func rows() -> [String] { ours(file("/proc/net/tcp")) }
            let empty = file("/proc/net/tcp")
            #expect(ours(empty).isEmpty)
            #expect(empty?.hasPrefix("  sl  local_address rem_address   st ") == true)
            #expect(empty?.split(separator: "\n").first?.count == 149)  // padded as Linux pads it
            #expect(file("/proc/net/tcp6")?.hasPrefix("  sl  local_address                         remote_address ") == true)
            #expect(file("/proc/net/udp") == nil)
            // a directory, for a shell's /proc/net/tcp*
            var out = [CChar](repeating: 0, count: 4096)
            #expect(proc_path("/proc/net/", &out, 1) == 0)
            #expect((try? FileManager.default.contentsOfDirectory(atPath: str(out)))?.sorted() == ["tcp", "tcp6"])
            #expect(proc_path("/proc/net/tcp/", &out, 1) == -20)  // a file: ENOTDIR
            #expect(proc_path("/proc", &out, 1) == 0)
            #expect((try? FileManager.default.contentsOfDirectory(atPath: str(out)))?.contains("net") == true)
            // bound is not listening
            let s = socketFd(2, 1)
            #expect(sys(200, reg(s), b.sin("0.0.0.0", 8080), 16) == 0)
            #expect(!waitSees(8080))
            #expect(sys(201, reg(s), 4) == 0)
            let line = rows().first
            #expect(line?.contains(": 00000000:1F90 00000000:0000 0A ") == true)  // the guest's port, LISTEN
            #expect(line?.count == 149)
            let v6 = socketFd(10, 1)
            #expect(sys(200, reg(v6), b.sin6("::", 443), 28) == 0)
            #expect(sys(201, reg(v6), 4) == 0)
            #expect(file("/proc/net/tcp6")?.contains(": 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A ") == true)
            #expect(!(file("/proc/net/tcp")?.contains(":01BB") ?? true))
            let lo = socketFd(2, 1)
            #expect(sys(200, reg(lo), b.sin("127.0.0.1", 5432), 16) == 0)
            #expect(sys(201, reg(lo), 4) == 0)
            #expect(file("/proc/net/tcp")?.contains(": 0100007F:1538 00000000:0000 0A ") == true)
            #expect(waitSees(8080) && waitSees(443) && waitSees(5432))
            #expect(rows().count == 2)
            // this engine is recorded for the container's others (docker exec); one that has exited is
            // dropped, and another container's engines are not this one's
            let engines = try? FileManager.default.contentsOfDirectory(atPath: net + "/engines")
            #expect(engines?.count == 1 && engines?.first?.hasPrefix("10.89.0.5-\(getpid())-") == true)  // and its start time
            func engine(_ name: String) -> String { net + "/engines/" + name + "-12345" }  // started then: none of them
            let exited = Process()
            exited.executableURL = URL(fileURLWithPath: "/usr/bin/true")
            try? exited.run()
            exited.waitUntilExit()
            let other = Process()  // alive, but not started when its record says: its pid used again
            other.executableURL = URL(fileURLWithPath: "/bin/sleep")
            other.arguments = ["10"]
            try? other.run()
            defer { other.terminate() }
            let names = ["10.89.0.5-\(exited.processIdentifier)", "10.89.0.5-\(other.processIdentifier)", "10.89.0.5-1", "10.89.0.6-1"]
            for name in names { FileManager.default.createFile(atPath: engine(name), contents: Data("\n".utf8)) }
            #expect(rows().count == 2)
            #expect(!FileManager.default.fileExists(atPath: engine("10.89.0.5-\(exited.processIdentifier)")))
            #expect(!FileManager.default.fileExists(atPath: engine("10.89.0.5-\(other.processIdentifier)")))
            #expect(FileManager.default.fileExists(atPath: engine("10.89.0.5-1")))  // root's, not to be read: kept, not known to have exited
            #expect(FileManager.default.fileExists(atPath: engine("10.89.0.6-1")))  // another container's
            // two listeners on one guest port, on two addresses: each its own row; a descriptor dup'd: one
            let mine = socketFd(2, 1)
            #expect(sys(200, reg(mine), b.sin("10.89.0.5", 8080), 16) == 0)
            #expect(sys(201, reg(mine), 4) == 0)
            #expect(file("/proc/net/tcp")?.contains(": 0500590A:1F90 00000000:0000 0A ") == true)
            let twin = dup(mine)
            #expect(rows().count == 3)
            // closed: gone (a dup'd one once both are)
            sys_close(s)
            #expect(rows().count == 2 && waitSees(8080))
            sys_close(mine)
            #expect(rows().count == 2)
            close(twin)
            #expect(!waitSees(8080))
            #expect(waitSees(443))
            for fd in [v6, lo] { sys_close(fd) }
            #expect(!waitSees(443) && !waitSees(5432))
        }

        // a published port closed and bound again, not listening yet: not listed (the port is held, and
        // the registry says it is the guest's 8080, but the socket does not listen)
        @Test func procNetTcpLeavesARebindThatDoesNotListen() {
            let b = Box()
            let net = b.base + "/net"
            mkdir(net, 0o755)
            let pub = freePort()
            var publish: [UnsafeMutablePointer<CChar>?] = [strdup("8080:\(pub)")]
            sys_net_config(net, "10.89.0.5", &publish, 1)
            for p in publish { free(p) }
            func listed() -> Bool {
                var out = [CChar](repeating: 0, count: 4096)
                return proc_path("/proc/net/tcp", &out, 1) == 0 && b.text(str(out))?.contains(":1F90 00000000:0000 0A ") == true
            }
            let s = socketFd(2, 1)
            #expect(sys(200, reg(s), b.sin("0.0.0.0", 8080), 16) == 0)
            #expect(sys(201, reg(s), 4) == 0)
            #expect(hostPort(s) == pub && listed())
            sys_close(s)
            let again = socketFd(2, 1)
            #expect(sys(200, reg(again), b.sin("0.0.0.0", 8080), 16) == 0)
            #expect(hostPort(again) == pub && !listed())
            #expect(sys(201, reg(again), 4) == 0)
            #expect(listed())
            sys_close(again)
        }

        // a server on a port the system picks (bind to the wildcard's port 0, then listen), and one with no
        // virtual network: listed by the socket's own address and port
        @Test func procNetTcpListsPortZeroAndNoNetwork() {
            let b = Box()
            func row(_ which: String, _ port: UInt16) -> String? {
                var out = [CChar](repeating: 0, count: 4096)
                guard proc_path("/proc/net/" + which, &out, 1) == 0 else { return nil }
                return b.text(str(out))?.split(separator: "\n").map(String.init).first { $0.contains(String(format: ":%04X ", port)) }
            }
            let plain = socketFd(2, 1)  // no network: the port asked for (on loopback, where sys/ puts a wildcard)
            let p = freePort()
            #expect(sys(200, reg(plain), b.sin("0.0.0.0", p), 16) == 0)
            #expect(row("tcp", p) == nil)
            #expect(sys(201, reg(plain), 4) == 0)
            #expect(row("tcp", p)?.contains(String(format: ": 00000000:%04X 00000000:0000 0A ", p)) == true)
            sys_close(plain)
            #expect(row("tcp", p) == nil)
            let net = b.base + "/net"
            mkdir(net, 0o755)
            sys_net_config(net, "10.89.0.5", nil, 0)
            for (fam, any, which) in [(UInt64(2), b.sin("0.0.0.0", 0), "tcp"), (UInt64(10), b.sin6("::", 0), "tcp6")] {
                let s = socketFd(fam, 1)
                #expect(sys(200, reg(s), any, fam == 2 ? 16 : 28) == 0)
                #expect(sys(201, reg(s), 4) == 0)
                let port = hostPort(s)
                let zero = fam == 2 ? "00000000" : "00000000000000000000000000000000"
                #expect(row(which, port)?.contains(String(format: ": %@:%04X %@:0000 0A ", zero, port, zero)) == true)
                sys_close(s)
                #expect(row(which, port) == nil)
            }
            let engines = try? FileManager.default.contentsOfDirectory(atPath: net + "/engines")
            #expect(engines?.count == 1 && engines?.first?.hasPrefix("10.89.0.5-\(getpid())-") == true)
        }

        // the local address as the guest asked for it, as Linux shows it, whether sys/ moved the socket to
        // loopback (no virtual network: a wildcard) or net_bind did (v4-mapped loopback for "::" and "::1")
        @Test func procNetTcpShowsTheAddressAsked() throws {
            let b = Box()
            func local(_ fam: UInt64, _ ip: String, _ port: UInt16) -> String? {
                let s = socketFd(fam, 1)
                defer { sys_close(s) }
                guard sys(200, reg(s), fam == 2 ? b.sin(ip, port) : b.sin6(ip, port), fam == 2 ? 16 : 28) == 0, sys(201, reg(s), 4) == 0 else { return nil }
                var out = [CChar](repeating: 0, count: 4096)
                guard proc_path(fam == 2 ? "/proc/net/tcp" : "/proc/net/tcp6", &out, 1) == 0 else { return nil }
                let tail = String(format: ":%04X ", port)
                let line = b.text(str(out))?.split(separator: "\n").first { $0.split(separator: " ").dropFirst().first?.hasSuffix(tail.dropLast()) == true }
                return line?.split(separator: " ").dropFirst().first.map(String.init)
            }
            let any6 = "00000000000000000000000000000000"
            let lo6 = "00000000000000000000000001000000"
            // no network: a UDP socket on the same port, on loopback, leaves the TCP listener's row as it is
            let tcp = socketFd(2, 1)
            let udp = socketFd(2, 2)
            let q = freePort()
            #expect(sys(200, reg(tcp), b.sin("0.0.0.0", q), 16) == 0 && sys(201, reg(tcp), 4) == 0)
            #expect(sys(200, reg(udp), b.sin("127.0.0.1", q), 16) == 0)
            var table = [CChar](repeating: 0, count: 4096)
            #expect(proc_path("/proc/net/tcp", &table, 1) == 0)
            #expect(b.text(str(table))?.contains(String(format: ": 00000000:%04X 00000000:0000 0A ", q)) == true)
            for fd in [tcp, udp] { sys_close(fd) }
            // nor does another TCP listener on it (SO_REUSEPORT), asked for on loopback: each its own row
            let any = socketFd(2, 1)
            let lo = socketFd(2, 1)
            var one: Int32 = 1
            for fd in [any, lo] { setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, 4) }
            let r = freePort()
            #expect(sys(200, reg(any), b.sin("0.0.0.0", r), 16) == 0 && sys(201, reg(any), 4) == 0)
            #expect(sys(200, reg(lo), b.sin("127.0.0.1", r), 16) == 0 && sys(201, reg(lo), 4) == 0)
            #expect(proc_path("/proc/net/tcp", &table, 1) == 0)
            let both = b.text(str(table)) ?? ""
            #expect(both.contains(String(format: ": 00000000:%04X 00000000:0000 0A ", r)) && both.contains(String(format: ": 0100007F:%04X 00000000:0000 0A ", r)))
            for fd in [any, lo] { sys_close(fd) }
            // one that goes on (dup'd, then sent in SCM_RIGHTS, no descriptor of it open on the way) while
            // others come and go: still on the wildcard once received
            let stays = socketFd(2, 1)
            let s1 = freePort()
            #expect(sys(200, reg(stays), b.sin("0.0.0.0", s1), 16) == 0 && sys(201, reg(stays), 4) == 0)
            let kept = dup(stays)
            sys_close(stays)
            try #require(kept >= 0)
            let sv = b.buf(8)
            try #require(sys(199, 1, 1, 0, addr(sv)) == 0)
            let (x, y) = (sv.load(as: Int32.self), sv.load(fromByteOffset: 4, as: Int32.self))
            defer { for fd in [x, y] { sys_close(fd) } }
            let data = b.buf(8)
            let m = b.msghdr(data, 1, control: 24)
            let cm = UnsafeMutableRawPointer(bitPattern: UInt(m.load(fromByteOffset: 32, as: UInt64.self)))!
            cm.storeBytes(of: UInt64(20), as: UInt64.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 8, as: Int32.self)
            cm.storeBytes(of: Int32(1), toByteOffset: 12, as: Int32.self)
            cm.storeBytes(of: kept, toByteOffset: 16, as: Int32.self)
            let sent = sys(211, reg(x), addr(m), 0)
            close(kept)
            try #require(sent == 1)  // (else the receive below would wait for ever)
            for _ in 0..<40 {
                let t = socketFd(2, 1)
                _ = sys(200, reg(t), b.sin("0.0.0.0", freePort()), 16)
                sys_close(t)
            }
            let rm = b.msghdr(b.buf(8), 8, control: 64)
            try #require(sys(212, reg(y), addr(rm), 0) == 1)
            let rc = UnsafeMutableRawPointer(bitPattern: UInt(rm.load(fromByteOffset: 32, as: UInt64.self)))!
            try #require(rm.load(fromByteOffset: 40, as: UInt64.self) >= 20 && rc.load(as: UInt64.self) == 20)
            try #require(rc.load(fromByteOffset: 8, as: Int32.self) == 1 && rc.load(fromByteOffset: 12, as: Int32.self) == 1)  // SOL_SOCKET, SCM_RIGHTS
            let passed = rc.load(fromByteOffset: 16, as: Int32.self)
            #expect(proc_path("/proc/net/tcp", &table, 1) == 0)
            #expect(b.text(str(table))?.contains(String(format: ": 00000000:%04X 00000000:0000 0A ", s1)) == true)
            close(passed)
            // getsockname as /proc/net/tcp has it: the wildcard as asked, loopback when asked for, and a
            // connection accepted from the wildcard its own address
            for (fam, ip, shown) in [(UInt64(2), "0.0.0.0", "0.0.0.0"), (2, "127.0.0.1", "127.0.0.1"), (10, "::", "::"), (10, "::1", "::1")] {
                let s = socketFd(fam, 1)
                defer { sys_close(s) }  // (a listener left open would be in the next test's /proc/net/tcp)
                let p = freePort()
                #expect(sys(200, reg(s), fam == 2 ? b.sin(ip, p) : b.sin6(ip, p), fam == 2 ? 16 : 28) == 0 && sys(201, reg(s), 4) == 0)
                let got = b.buf(28)
                #expect(sys(204, reg(s), addr(got), b.u32(28)) == 0 && port(got) == p)
                var text = [CChar](repeating: 0, count: 64)
                inet_ntop(fam == 2 ? AF_INET : AF_INET6, got.advanced(by: fam == 2 ? 4 : 8), &text, 64)
                #expect(str(text) == shown, "\(ip)")
                if ip == "0.0.0.0" {
                    var c = socket(AF_INET, SOCK_STREAM, 0)
                    defer { if c >= 0 { close(c) } }
                    var to = sockaddr_in()
                    to.sin_len = 16
                    to.sin_family = sa_family_t(AF_INET)
                    to.sin_port = p.bigEndian
                    to.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
                    let ok = withUnsafePointer(to: &to) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(c, $0, 16) } }
                    try #require(ok == 0)  // (else the accept below would wait for ever)
                    let a = Int32(truncatingIfNeeded: sys(202, reg(s), 0, 0))
                    try #require(a >= 0)
                    defer { sys_close(a) }
                    let mine = b.buf(16)
                    #expect(sys(204, reg(a), addr(mine), b.u32(16)) == 0)
                    #expect(mine.load(fromByteOffset: 4, as: UInt32.self) == UInt32(0x7f00_0001).bigEndian)
                    // and once the connection is reset (no peer then): its own address still
                    var off = linger(l_onoff: 1, l_linger: 0)
                    setsockopt(c, SOL_SOCKET, SO_LINGER, &off, socklen_t(MemoryLayout<linger>.size))
                    close(c)
                    c = -1
                    try #require(peerGone(a))
                    #expect(sys(204, reg(a), addr(mine), b.u32(16)) == 0)
                    #expect(mine.load(fromByteOffset: 4, as: UInt32.self) == UInt32(0x7f00_0001).bigEndian)
                }
            }
            // a client bound on the wildcard, then connected: its own address, the connection reset or not
            let srv = socket(AF_INET, SOCK_STREAM, 0)
            let sp = freePort()
            var at = sockaddr_in()
            at.sin_len = 16
            at.sin_family = sa_family_t(AF_INET)
            at.sin_port = sp.bigEndian
            at.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
            try #require(withUnsafePointer(to: &at) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(srv, $0, 16) } } == 0 && listen(srv, 4) == 0)
            defer { close(srv) }
            let cl = socketFd(2, 1)
            defer { sys_close(cl) }
            #expect(sys(200, reg(cl), b.sin("0.0.0.0", freePort()), 16) == 0)
            try #require(sys(203, reg(cl), b.sin("127.0.0.1", sp), 16) == 0)
            let peerEnd = accept(srv, nil, nil)
            try #require(peerEnd >= 0)
            let mine = b.buf(16)
            #expect(sys(204, reg(cl), addr(mine), b.u32(16)) == 0)
            #expect(mine.load(fromByteOffset: 4, as: UInt32.self) == UInt32(0x7f00_0001).bigEndian)
            var off = linger(l_onoff: 1, l_linger: 0)
            setsockopt(peerEnd, SOL_SOCKET, SO_LINGER, &off, socklen_t(MemoryLayout<linger>.size))
            close(peerEnd)
            try #require(peerGone(cl))
            #expect(sys(204, reg(cl), addr(mine), b.u32(16)) == 0)
            #expect(mine.load(fromByteOffset: 4, as: UInt32.self) == UInt32(0x7f00_0001).bigEndian)
            for net in [false, true] {
                if net {
                    mkdir(b.base + "/net", 0o755)
                    sys_net_config(b.base + "/net", "10.89.0.5", nil, 0)
                }
                var p = freePort()
                #expect(local(2, "0.0.0.0", p) == String(format: "00000000:%04X", p), "net \(net)")
                p = freePort()
                #expect(local(2, "127.0.0.1", p) == String(format: "0100007F:%04X", p), "net \(net)")
                p = freePort()
                #expect(local(10, "::", p) == String(format: "%@:%04X", any6, p), "net \(net)")
                p = freePort()
                #expect(local(10, "::1", p) == String(format: "%@:%04X", lo6, p), "net \(net)")
            }
            #expect(local(2, "10.89.0.5", 8081) == "0500590A:1F91")
            // "::" and "::1" on one published port (SO_REUSEPORT): each as it was asked, whichever came last
            let hp = freePort()
            dkl_test_net_reset()
            var publish: [UnsafeMutablePointer<CChar>?] = [strdup("8083:\(hp)")]
            sys_net_config(b.base + "/net", "10.89.0.5", &publish, 1)
            for p in publish { free(p) }
            let w6 = socketFd(10, 1)
            let l6 = socketFd(10, 1)
            for fd in [w6, l6] { setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, 4) }
            #expect(sys(200, reg(w6), b.sin6("::", 8083), 28) == 0 && sys(201, reg(w6), 4) == 0)
            #expect(sys(200, reg(l6), b.sin6("::1", 8083), 28) == 0 && sys(201, reg(l6), 4) == 0)
            #expect(hostPort(w6) == hp && hostPort(l6) == hp)  // the one host port both (not a free one for the second)
            #expect(proc_path("/proc/net/tcp6", &table, 1) == 0)
            let pair = b.text(str(table)) ?? ""
            #expect(pair.contains(": \(any6):1F93 ") && pair.contains(": \(lo6):1F93 "))
            for (fd, last) in [(w6, UInt8(0)), (l6, UInt8(1))] {
                let got = b.buf(28)
                #expect(sys(204, reg(fd), addr(got), b.u32(28)) == 0)
                #expect(port(got) == 8083 && got.load(fromByteOffset: 8 + 15, as: UInt8.self) == last)
            }
            for fd in [w6, l6] { sys_close(fd) }
            // and getsockname as bound: "::1", not "::"
            let s = socketFd(10, 1)
            #expect(sys(200, reg(s), b.sin6("::1", 8082), 28) == 0)
            let name = b.buf(28)
            #expect(sys(204, reg(s), addr(name), b.u32(28)) == 0)
            #expect(port(name) == 8082 && name.load(fromByteOffset: 8 + 15, as: UInt8.self) == 1 && name.load(fromByteOffset: 8, as: UInt64.self) == 0)
            sys_close(s)
        }
    }
}

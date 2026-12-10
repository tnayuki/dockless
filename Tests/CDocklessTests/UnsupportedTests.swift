// The record of what a container lacks (sys/unsupported.c): a line per kind of thing, once per engine,
// Linux's name where the engine knows one; and the calls dispatch answers with it.
import CDockless
import Darwin
import Foundation
import Testing

@Suite(.serialized) struct UnsupportedTests {
    let path = NSTemporaryDirectory() + "dkl-unsupported-\(UUID().uuidString)"

    // the file's lines among these (suites running beside this one may note their own calls meanwhile)
    func lines(of these: [String]) -> [String] {
        ((try? String(contentsOfFile: path, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init).filter { these.contains($0) }
    }

    @Test func eachThingOnceWithItsName() {
        dkl_test_unsupported_reset()
        defer {
            dkl_test_unsupported_reset()
            unlink(path)
        }
        #expect(unsupported_open(path) == 0)
        unsupported_note(0, 424, 0)
        unsupported_note(0, 424, 0)  // (seen: not again)
        unsupported_note(1, 0x8008_6601, 0)
        unsupported_note(2, 1033, 0)
        unsupported_note(4, 6, 3)
        unsupported_note(4, 6, 4)  // another option of the same level is another thing
        unsupported_note(5, 1, 0)
        unsupported_note(0, 9999, 0)  // a number Linux has no name for
        let want = [
            "syscall\t424\tpidfd_send_signal\t?", "ioctl\t0x80086601\t\t?", "fcntl\t1033\tF_ADD_SEALS\t?", "sockopt\t6:3\t\t?", "sockopt\t6:4\t\t?",
            "mmap-shared\tanonymous\t\t?", "syscall\t9999\t\t?",
        ]
        #expect(lines(of: want) == want)
    }

    @Test func nothingWithoutAFile() {
        dkl_test_unsupported_reset()
        defer { dkl_test_unsupported_reset() }
        unsupported_note(0, 424, 0)  // (no file, no DOCKLESS_UNIMPL: nowhere to go, and no crash)
        #expect(unsupported_open(path + "/no/such/dir") == -1)
    }

    @Test func dispatchNotesWhatItHasNoCaseFor() {
        dkl_test_unsupported_reset()
        defer {
            dkl_test_unsupported_reset()
            unlink(path)
        }
        #expect(unsupported_open(path) == 0)
        #expect(dkl_test_syscall(424, 1, 0, 0, 0, 0, 0) == -38)  // pidfd_send_signal
        #expect(dkl_test_syscall(25, 0, 1033, 1, 0, 0, 0) == -22)  // fcntl(F_ADD_SEALS)
        let want = ["syscall\t424\tpidfd_send_signal\t?", "fcntl\t1033\tF_ADD_SEALS\t?"]
        #expect(lines(of: want) == want)
    }

    @Test func whatCallersDoWithoutIsNotWritten() {
        dkl_test_unsupported_reset()
        defer {
            dkl_test_unsupported_reset()
            unlink(path)
        }
        #expect(unsupported_open(path) == 0)
        unsupported_note(0, 425, 0)  // io_uring_setup: epoll and threads instead
        unsupported_note(3, 999, 0)  // a prctl option Linux has not either: its answer is Linux's
        unsupported_note(3, 22, 0)  // PR_SET_SECCOMP: Linux has it, so written
        let all = ["syscall\t425\tio_uring_setup\t?", "prctl\t999\t\t?", "prctl\t22\tPR_SET_SECCOMP\t?"]
        #expect(lines(of: all) == ["prctl\t22\tPR_SET_SECCOMP\t?"])
    }

    // a socket option refused (ENOPROTOOPT) and one kept but not applied, each written; a hint kept, and one
    // at another protocol's level (Linux's answer too), not
    @Test func socketOptionsRefusedOrKept() {
        dkl_test_unsupported_reset()
        defer {
            dkl_test_unsupported_reset()
            unlink(path)
        }
        #expect(unsupported_open(path) == 0)
        let fd = dkl_test_syscall(198, 2, 1, 0, 0, 0, 0)  // socket(AF_INET, SOCK_STREAM)
        #expect(fd >= 0)
        defer { _ = dkl_test_syscall(57, UInt64(fd), 0, 0, 0, 0, 0) }
        var v: Int32 = 1000
        withUnsafeMutablePointer(to: &v) { p in
            let a = UInt64(UInt(bitPattern: p))
            #expect(dkl_test_syscall(208, UInt64(fd), 6, 18, a, 4, 0) == 0)  // TCP_USER_TIMEOUT: kept
            #expect(dkl_test_syscall(208, UInt64(fd), 6, 12, a, 4, 0) == 0)  // TCP_QUICKACK: kept, a hint
            #expect(dkl_test_syscall(208, UInt64(fd), 6, 99, a, 4, 0) == -92)  // none: ENOPROTOOPT
            #expect(dkl_test_syscall(208, UInt64(fd), 41, 26, a, 4, 0) == -92)  // IPV6_V6ONLY on IPv4: Linux's answer too
        }
        let all = ["sockopt-kept\t6:18\t\t?", "sockopt-kept\t6:12\t\t?", "sockopt\t6:99\t\t?", "sockopt\t41:26\t\t?"]
        #expect(lines(of: all) == ["sockopt-kept\t6:18\t\t?", "sockopt\t6:99\t\t?"])
    }
}

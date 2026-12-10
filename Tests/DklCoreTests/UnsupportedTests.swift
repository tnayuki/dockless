// The record of what a container lacks, read back (Unsupported.swift): the engines' lines merged by
// what was asked, the processes and engines that asked it counted.
import Testing

@testable import DklCore

@Suite struct UnsupportedReadTests {
    @Test func linesMergedByWhatWasAsked() {
        let s = "syscall\t425\tio_uring_setup\tnode\nioctl\t0x5401\t\tsh\nsyscall\t425\tio_uring_setup\tnode\nsyscall\t425\tio_uring_setup\tnpm\nsock"
        let es = Unsupported.parse(s)  // (the last line cut short: an engine killed mid-write)
        #expect(
            es == [
                .init(kind: "syscall", code: "425", name: "io_uring_setup", processes: ["node", "npm"], engines: 3),
                .init(kind: "ioctl", code: "0x5401", name: "", processes: ["sh"], engines: 1),
            ])
        #expect(Unsupported.summary(es) == "syscall io_uring_setup (node, npm), ioctl 0x5401 (sh)")
    }

    @Test func noFileIsNothing() {
        #expect(Unsupported.read("/nonexistent/unsupported").isEmpty)
        #expect((Unsupported.inspect("/nonexistent/unsupported")["Unsupported"] as? [Any])?.isEmpty == true)
    }
}

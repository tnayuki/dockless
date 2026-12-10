// The record of what a container lacks, read back (Unsupported.swift): the engines' lines merged by
// what was asked, the processes and engines that asked it counted.
import Foundation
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

    // serve --unsupported-log's: a container's lines appended after its image and name, whole lines only,
    // the log's earlier lines kept; a container with no record adds nothing
    @Test func archivedAfterImageAndContainer() throws {
        let d = NSTemporaryDirectory() + "dkl-unsupported-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: d, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: d) }
        try "syscall\t425\tio_uring_setup\tnode\nsock".write(toFile: "\(d)/a", atomically: true, encoding: .utf8)
        try "earlier\n".write(toFile: "\(d)/log", atomically: true, encoding: .utf8)
        Unsupported.archive("\(d)/a", image: "node:22", container: "web\t1", to: "\(d)/log")
        Unsupported.archive("\(d)/none", image: "x", container: "y", to: "\(d)/log")
        #expect(try String(contentsOfFile: "\(d)/log", encoding: .utf8) == "earlier\nnode:22\tweb 1\tsyscall\t425\tio_uring_setup\tnode\n")
    }

    @Test func noFileIsNothing() {
        #expect(Unsupported.read("/nonexistent/unsupported").isEmpty)
        #expect((Unsupported.inspect("/nonexistent/unsupported")["Unsupported"] as? [Any])?.isEmpty == true)
    }
}

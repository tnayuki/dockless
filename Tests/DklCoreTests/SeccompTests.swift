// A Docker seccomp profile as a BPF program (Seccomp.swift): what it is made of, and the profiles Docker refuses.
// (What the program does, a container's calls under it, is IntegrationTests' ApiTests.seccompProfile.)
import Foundation
import Testing

@testable import DklCore

@Suite struct SeccompTests {
    func compile(_ json: String, caps: Set<String> = ["CAP_CHOWN", "CAP_KILL"]) throws -> Data {
        try SeccompProfile.compile(Data(json.utf8), caps: caps)
    }

    @Test func secprofCompiles() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("IntegrationTests/Guest/secprof.json")
        let d = try SeccompProfile.compile(try Data(contentsOf: url), caps: ["CAP_CHOWN", "CAP_KILL"])
        #expect(d.count % 8 == 0 && d.count > 0 && d.count <= 4096 * 8)
        #expect(d[d.count - 8] == 0x06 && d[d.count - 7] == 0)  // a RET last
    }

    // names an architecture has not (or none has) are left out; a rule for the default's action too
    @Test func namesNoneHasAndDefaultsLeftOut() throws {
        let empty = try compile(#"{"defaultAction":"SCMP_ACT_ALLOW"}"#)
        #expect(try compile(#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["no_such_call"],"action":"SCMP_ACT_ERRNO"}]}"#) == empty)
        #expect(try compile(#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ALLOW"}]}"#) == empty)
        // arch_prctl: x86-64's alone (in its part only)
        let x86 = try compile(#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["arch_prctl"],"action":"SCMP_ACT_ERRNO"}]}"#)
        #expect(x86.count == empty.count + 3 * 8)  // (its JEQ and JA, and its RET)
    }

    // a rule's includes and excludes: the container's capabilities, its architecture, the kernel
    @Test func includesAndExcludes() throws {
        let empty = try compile(#"{"defaultAction":"SCMP_ACT_ALLOW"}"#)
        let admin = #"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ERRNO","includes":{"caps":["CAP_SYS_ADMIN"]}}]}"#
        #expect(try compile(admin) == empty)
        #expect(try compile(admin, caps: ["CAP_SYS_ADMIN"]) != empty)
        let notKill = #"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ERRNO","excludes":{"caps":["CAP_KILL"]}}]}"#
        #expect(try compile(notKill) == empty)
        #expect(try compile(notKill, caps: []) != empty)
        let later = #"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ERRNO","includes":{"minKernel":"6.9"}}]}"#
        #expect(try compile(later) == empty)
        let amd64 = #"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ERRNO","includes":{"arches":["amd64"]}}]}"#
        #expect(try compile(amd64).count == empty.count + 3 * 8)  // (x86-64's part only)
    }

    // what Docker refuses, refused with its words
    @Test func refused() {
        for (bad, why) in [
            (#"{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_AARCH64"],"archMap":[]}"#, "'architectures' and 'archMap'"),
            (#"{"defaultAction":"SCMP_ACT_NOTIFY"}"#, "SCMP_ACT_NOTIFY"),
            (#"{"defaultAction":"SCMP_ACT_SOMETIMES"}"#, "unknown action"),
            (#"{"syscalls":[]}"#, "no defaultAction"),
            (#"[]"#, "not a JSON object"),
            (#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ERRNO","args":[{"index":6,"value":1,"op":"SCMP_CMP_EQ"}]}]}"#, "index"),
            (#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpid"],"action":"SCMP_ACT_ERRNO","args":[{"index":0,"value":1,"op":"SCMP_CMP_ODD"}]}]}"#, "SCMP_CMP_ODD"),
        ] {
            do {
                _ = try compile(bad)
                Issue.record("\(bad): not refused")
            } catch {
                #expect("\(error)".hasPrefix("Decoding seccomp profile failed: ") && "\(error)".contains(why), "\(error)")
            }
        }
    }

    // a program's answer for an arm64 call nr with its arguments (classic BPF, as the engine runs it)
    func run(_ d: Data, nr: Int, _ args: [UInt64]) -> UInt32 {
        let b = [UInt8](d)
        var words: [UInt32] = [UInt32(nr), 0xC000_00B7, 0, 0]
        for k in 0..<6 {
            let v = k < args.count ? args[k] : 0
            words += [UInt32(truncatingIfNeeded: v), UInt32(truncatingIfNeeded: v >> 32)]
        }
        var acc: UInt32 = 0
        var pc = 0
        while pc * 8 < b.count {
            let o = pc * 8
            let code = UInt16(b[o]) | UInt16(b[o + 1]) << 8
            let jt = Int(b[o + 2])
            let jf = Int(b[o + 3])
            let k = UInt32(b[o + 4]) | UInt32(b[o + 5]) << 8 | UInt32(b[o + 6]) << 16 | UInt32(b[o + 7]) << 24
            switch code {
            case 0x20: acc = words[Int(k) / 4]
            case 0x54: acc &= k
            case 0x05: pc += Int(k)
            case 0x15: pc += acc == k ? jt : jf
            case 0x25: pc += acc > k ? jt : jf
            case 0x35: pc += acc >= k ? jt : jf
            case 0x06: return k
            default: return 0xdead
            }
            pc += 1
        }
        return 0xdead
    }

    // tests of one argument more than once: any of them, as runc gives libseccomp each as a rule of its own
    // (Docker on arm64: getpgid(0) and getpgid(4660) refused, getpgid(70) not); of each argument once: all
    @Test func testsOfOneArgumentAreAnyOfThem() throws {
        let d = try compile(
            #"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpgid"],"action":"SCMP_ACT_ERRNO","errnoRet":11,"args":[{"index":0,"value":100,"op":"SCMP_CMP_GE"},{"index":0,"value":50,"op":"SCMP_CMP_LE"}]},{"names":["getsid"],"action":"SCMP_ACT_ERRNO","errnoRet":12,"args":[{"index":0,"value":100,"op":"SCMP_CMP_GE"},{"index":1,"value":50,"op":"SCMP_CMP_LE"}]}]}"#
        )
        let allow: UInt32 = 0x7fff_0000
        #expect(run(d, nr: 155, [0]) == 0x0005_000b && run(d, nr: 155, [70]) == allow && run(d, nr: 155, [4660]) == 0x0005_000b)
        #expect(run(d, nr: 156, [4660, 0]) == 0x0005_000c && run(d, nr: 156, [4660, 99]) == allow && run(d, nr: 156, [0, 0]) == allow)
        // as many tests of one argument as a profile gives (Docker takes 60): each its own rule, no jump far
        let many = Array(repeating: #"{"index":0,"value":7,"op":"SCMP_CMP_EQ"}"#, count: 60).joined(separator: ",")
        let m = try compile(#"{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["getpgid"],"action":"SCMP_ACT_ERRNO","args":["# + many + "]}]}")
        #expect(run(m, nr: 155, [7]) == 0x0005_0001 && run(m, nr: 155, [8]) == allow)
    }

    // a field of another type than Docker's: refused in Docker's words; null and a field Docker has not: taken
    @Test func typesAsDockerDecodesThem() throws {
        let allow = #""defaultAction":"SCMP_ACT_ALLOW""#
        let rule = #""names":["getpid"],"action":"SCMP_ACT_ERRNO""#
        for (bad, why) in [
            ("{\(allow),\"syscalls\":{}}", "cannot unmarshal object into Go struct field Seccomp.syscalls of type []*seccomp.Syscall"),
            ("{\(allow),\"syscalls\":[\"getpid\"]}", "cannot unmarshal string into Seccomp.syscalls.0 of type seccomp.Syscall"),
            (
                "{\(allow),\"syscalls\":[{\"names\":\"getpid\",\"action\":\"SCMP_ACT_ERRNO\"}]}",
                "cannot unmarshal string into Go struct field Seccomp.syscalls.0.names of type []string"
            ),
            ("{\(allow),\"syscalls\":[{\(rule),\"args\":{}}]}", "cannot unmarshal object into Go struct field Seccomp.syscalls.0.args of type []specs.LinuxSeccompArg"),
            ("{\(allow),\"syscalls\":[{\(rule),\"errnoRet\":\"1\"}]}", "cannot unmarshal string into Go struct field Seccomp.syscalls.0.errnoRet of type uint"),
            (
                "{\(allow),\"syscalls\":[{\(rule),\"includes\":{\"caps\":\"CAP_KILL\"}}]}",
                "cannot unmarshal string into Go struct field Seccomp.syscalls.0.includes.caps of type []string"
            ),
            (#"{"defaultAction":1}"#, "cannot unmarshal number into Go struct field Seccomp.defaultAction of type specs.LinuxSeccompAction"),
            ("{\(allow),\"architectures\":\"SCMP_ARCH_AARCH64\"}", "cannot unmarshal string into Go struct field Seccomp.architectures of type []specs.Arch"),
            (
                "{\(allow),\"syscalls\":[{\(rule),\"args\":[{\"index\":\"0\",\"value\":1,\"op\":\"SCMP_CMP_EQ\"}]}]}",
                "cannot unmarshal string into Go struct field Seccomp.syscalls.0.args.0.index of type uint"
            ),
            (
                "{\(allow),\"syscalls\":[{\(rule),\"args\":[{\"index\":0,\"value\":-1,\"op\":\"SCMP_CMP_EQ\"}]}]}",
                "cannot unmarshal number -1 into Go struct field Seccomp.syscalls.0.args.0.value of type uint64"
            ),
        ] {
            do {
                _ = try compile(bad)
                Issue.record("\(bad): not refused")
            } catch {
                #expect("\(error)" == "Decoding seccomp profile failed: json: " + why, "\(error)")
            }
        }
        let empty = try compile("{\(allow)}")
        #expect(try compile("{\(allow),\"syscalls\":null}") == empty)
        #expect(try compile("{\(allow),\"nonsense\":5}") == empty)
        #expect(try compile("{\(allow),\"syscalls\":[{\(rule),\"args\":[{\"index\":0,\"value\":18446744073709551615,\"op\":\"SCMP_CMP_EQ\"}]}]}") != empty)
    }
}

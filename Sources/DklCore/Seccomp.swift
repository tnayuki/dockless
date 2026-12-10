// A Docker seccomp profile (the JSON `docker run --security-opt seccomp=FILE` sends in HostConfig.SecurityOpt)
// as one classic BPF program, for the engine to put on a container's first process (dockless run --seccomp):
// what runc makes of one through libseccomp. Its rules for the system calls it names, in the profile's order,
// each with its action (ERRNO with its errnoRet, else EPERM) when every argument it tests holds; another call,
// or one no rule took, the default action. A rule counts where its includes hold and its excludes do not: the
// container's capabilities, the architecture (arm64, amd64) and the kernel (6.8, as dockless's uname says).
// A container's processes are arm64 programs and, under FEX, x86-64 ones: the program has a part for each
// (AUDIT_ARCH_AARCH64 with arm64's numbers, AUDIT_ARCH_X86_64 with x86-64's), and kills a call of another
// architecture, as libseccomp's does.
import Foundation

enum SeccompProfile {
    struct Failure: Error, CustomStringConvertible {
        let description: String
        init(_ d: String) { description = "Decoding seccomp profile failed: \(d)" }
    }

    // classic BPF and seccomp's values
    private static let ldAbs: UInt16 = 0x20, jeq: UInt16 = 0x15, jgt: UInt16 = 0x25, jge: UInt16 = 0x35, ja: UInt16 = 0x05
    private static let andK: UInt16 = 0x54, retK: UInt16 = 0x06
    private static let archAArch64: UInt32 = 0xC000_00B7, archX86_64: UInt32 = 0xC000_003E
    private static let retKillThread: UInt32 = 0, retKillProcess: UInt32 = 0x8000_0000, retTrap: UInt32 = 0x0003_0000
    private static let retErrno: UInt32 = 0x0005_0000, retTrace: UInt32 = 0x7ff0_0000, retLog: UInt32 = 0x7ffc_0000, retAllow: UInt32 = 0x7fff_0000

    private struct Insn {
        var code: UInt16
        var jt: Int = 0
        var jf: Int = 0
        var k: UInt32 = 0
    }
    private static let fail = -1  // (a jump to the rule's end: the next rule)

    private struct Cond {
        var index: Int
        var value: UInt64
        var valueTwo: UInt64
        var op: String
    }
    private struct Rule {
        var ret: UInt32
        var conds: [Cond]
    }

    // the program (struct sock_filter's, 8 bytes each) for a profile, given the container's capabilities
    // ("CAP_SYS_ADMIN" and the like); Failure for one Docker would refuse
    static func compile(_ json: Data, caps: Set<String>, kernel: (Int, Int) = (6, 8)) throws -> Data {
        guard let p = (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] else { throw Failure("not a JSON object") }
        try typed(p, profileShape, path: "Seccomp")
        if p["architectures"] != nil && p["archMap"] != nil {
            throw Failure("'architectures' and 'archMap' were specified in the seccomp profile, use either 'architectures' or 'archMap'")
        }
        guard let da = p["defaultAction"] as? String else { throw Failure("no defaultAction") }
        let defaultRet = try action(da, p["defaultErrnoRet"] as? Int)
        let calls = p["syscalls"] as? [[String: Any]] ?? []
        // each architecture's part: the rules for its numbers
        func part(_ table: [String: Int], arch: String) throws -> [Insn] {
            var rules: [(nr: Int, rule: Rule)] = []
            for c in calls {
                guard let act = c["action"] as? String else { throw Failure("a rule without an action") }
                let ret = try action(act, c["errnoRet"] as? Int)
                if ret == defaultRet { continue }  // (the default's own: runc leaves it out)
                if !holds(c["includes"] as? [String: Any], arch: arch, caps: caps, kernel: kernel, include: true)
                    || !holds(c["excludes"] as? [String: Any], arch: arch, caps: caps, kernel: kernel, include: false)
                {
                    continue
                }
                var conds: [Cond] = []
                for a in c["args"] as? [[String: Any]] ?? [] {
                    guard let i = a["index"] as? Int, (0...5).contains(i), let op = a["op"] as? String else { throw Failure("an argument without an index of 0 to 5, or an op") }
                    guard ["SCMP_CMP_NE", "SCMP_CMP_LT", "SCMP_CMP_LE", "SCMP_CMP_EQ", "SCMP_CMP_GE", "SCMP_CMP_GT", "SCMP_CMP_MASKED_EQ"].contains(op) else {
                        throw Failure("unknown op \(op)")
                    }
                    conds.append(Cond(index: i, value: u64(a["value"]), valueTwo: u64(a["valueTwo"]), op: op))
                }
                // tests of one argument more than once: each a rule of its own (any of them, not all), as runc
                // gives them to libseccomp; of each argument once: one rule, all of them
                let each = Set(conds.map(\.index)).count < conds.count ? conds.map { [$0] } : [conds]
                var names = c["names"] as? [String] ?? []
                if let n = c["name"] as? String { names.append(n) }
                for n in names {
                    guard let nr = table[n] else { continue }  // (one this architecture has not: left out)
                    for cs in each { rules.append((nr, Rule(ret: ret, conds: cs))) }
                }
            }
            // a JEQ and a JA a call, its rules after them all
            var order: [Int] = []
            var byNr: [Int: [Rule]] = [:]
            for (nr, r) in rules {
                if byNr[nr] == nil { order.append(nr) }
                byNr[nr, default: []].append(r)
            }
            var blocks: [[Insn]] = order.map { block(byNr[$0]!, defaultRet: defaultRet) }
            var out: [Insn] = [Insn(code: ldAbs, k: 0)]  // nr
            let chainEnd = 1 + 2 * order.count + 1  // (after the chain and the default's RET)
            var at = chainEnd
            for (i, nr) in order.enumerated() {
                out.append(Insn(code: jeq, jt: 0, jf: 1, k: UInt32(truncatingIfNeeded: nr)))
                out.append(Insn(code: ja, k: UInt32(at - (out.count + 1))))
                at += blocks[i].count
            }
            out.append(Insn(code: retK, k: defaultRet))
            for b in blocks { out += b }
            blocks.removeAll()
            return out
        }
        let a64 = try part(SyscallNames.aarch64, arch: "arm64")
        let x64 = try part(SyscallNames.x86_64, arch: "amd64")
        var prog: [Insn] = [
            Insn(code: ldAbs, k: 4),  // arch
            Insn(code: jeq, jt: 0, jf: 1, k: archAArch64),
            Insn(code: ja, k: 3),
            Insn(code: jeq, jt: 0, jf: 1, k: archX86_64),
            Insn(code: ja, k: UInt32(1 + a64.count)),
            Insn(code: retK, k: retKillThread),  // another architecture's: killed, as libseccomp's
        ]
        prog += a64
        prog += x64
        guard prog.count <= 4096 else { throw Failure("the profile makes a program of \(prog.count) instructions, more than 4096") }
        var d = Data(capacity: prog.count * 8)
        for i in prog {
            // (a jump of a rule's tests: within a rule of six arguments' at most, never past 255; were one, a
            // program not made rather than a server down)
            guard i.jt >= 0 && i.jt <= 255 && i.jf >= 0 && i.jf <= 255 else { throw Failure("the profile makes a jump past 255 instructions") }
            withUnsafeBytes(of: i.code.littleEndian) { d.append(contentsOf: $0) }
            d.append(UInt8(i.jt))
            d.append(UInt8(i.jf))
            withUnsafeBytes(of: i.k.littleEndian) { d.append(contentsOf: $0) }
        }
        return d
    }

    // What Docker (Go's encoding/json) decodes a profile into: a field of another type is refused as Docker
    // refuses it, in its words ("json: cannot unmarshal string into Go struct field Seccomp.syscalls.0.names of
    // type []string"); null is none; a field Docker has not is passed over, as Docker's.
    private indirect enum Shape {
        case string(String)  // (Go's type, for the message)
        case uint(String)
        case strings(String)
        case object([String: Shape], String)
        case objects([String: Shape], String, String)  // (the array's Go type, an element's)
    }
    private static let filterShape: [String: Shape] = ["caps": .strings("[]string"), "arches": .strings("[]string"), "minKernel": .string("*seccomp.KernelVersion")]
    private static let argShape: [String: Shape] = ["index": .uint("uint"), "value": .uint("uint64"), "valueTwo": .uint("uint64"), "op": .string("specs.LinuxSeccompOperator")]
    private static let syscallShape: [String: Shape] = [
        "names": .strings("[]string"), "name": .string("string"), "action": .string("specs.LinuxSeccompAction"), "errnoRet": .uint("uint"),
        "args": .objects(argShape, "[]specs.LinuxSeccompArg", "specs.LinuxSeccompArg"), "comment": .string("string"),
        "includes": .object(filterShape, "seccomp.Filter"), "excludes": .object(filterShape, "seccomp.Filter"),
    ]
    private static let profileShape: [String: Shape] = [
        "defaultAction": .string("specs.LinuxSeccompAction"), "defaultErrnoRet": .uint("uint"), "architectures": .strings("[]specs.Arch"),
        "archMap": .objects(["architecture": .string("specs.Arch"), "subArchitectures": .strings("[]specs.Arch")], "[]seccomp.Architecture", "seccomp.Architecture"),
        "syscalls": .objects(syscallShape, "[]*seccomp.Syscall", "seccomp.Syscall"), "flags": .strings("[]specs.LinuxSeccompFlag"),
        "listenerPath": .string("string"), "listenerMetadata": .string("string"),
    ]
    // a whole number from 0 to max (exactly: Decimal, not Double, which has no 2^64 - 1)
    private static func whole(_ d: Decimal, max: String) -> Bool {
        var v = d
        var r = Decimal()
        NSDecimalRound(&r, &v, 0, .plain)
        return d >= 0 && r == d && d <= Decimal(string: max)!
    }
    // a JSON value's kind, as Go's errors name it
    private static func kind(_ v: Any) -> String {
        if let n = v as? NSNumber { return CFGetTypeID(n) == CFBooleanGetTypeID() ? "bool" : "number" }
        return v is String ? "string" : v is [Any] ? "array" : v is [String: Any] ? "object" : "null"
    }
    private static func typed(_ o: [String: Any], _ shape: [String: Shape], path: String) throws {
        // (a number that does not fit a number's type named with its value: Go's "number -1")
        func wrong(_ v: Any, _ field: String, _ type: String, struct isField: Bool = true, fit: Bool = false) -> Failure {
            var what = kind(v)
            if fit, what == "number", let n = v as? NSNumber { what += " \(n)" }
            return Failure("json: cannot unmarshal \(what) into \(isField ? "Go struct field " : "")\(field) of type \(type)")
        }
        for (k, sh) in shape {
            guard let v = o[k], !(v is NSNull) else { continue }
            let field = "\(path).\(k)"
            switch sh {
            case .string(let t): if !(v is String) { throw wrong(v, field, t) }
            case .uint(let t):  // (a whole number, not below 0, within the type: Go's)
                guard let n = v as? NSNumber, kind(v) == "number" else { throw wrong(v, field, t) }
                if !whole(n.decimalValue, max: t == "uint64" ? "18446744073709551615" : "4294967295") { throw wrong(v, field, t, fit: true) }
            case .strings(let t):
                guard let a = v as? [Any] else { throw wrong(v, field, t) }
                for (i, e) in a.enumerated() where !(e is String) { throw wrong(e, "\(field).\(i)", "string") }
            case .object(let inner, let t):
                guard let d = v as? [String: Any] else { throw wrong(v, field, t) }
                try typed(d, inner, path: field)
            case .objects(let inner, let t, let elem):
                guard let a = v as? [Any] else { throw wrong(v, field, t) }
                for (i, e) in a.enumerated() {
                    if e is NSNull { continue }
                    guard let d = e as? [String: Any] else { throw wrong(e, "\(field).\(i)", elem, struct: false) }
                    try typed(d, inner, path: "\(field).\(i)")
                }
            }
        }
    }

    // the return value of a profile's action (SCMP_ACT_*)
    private static func action(_ a: String, _ errnoRet: Int?) throws -> UInt32 {
        let data = UInt32(truncatingIfNeeded: errnoRet ?? 1) & 0xffff  // (EPERM when none is given, as runc's)
        switch a {
        case "SCMP_ACT_KILL", "SCMP_ACT_KILL_THREAD": return retKillThread
        case "SCMP_ACT_KILL_PROCESS": return retKillProcess
        case "SCMP_ACT_TRAP": return retTrap
        case "SCMP_ACT_ERRNO": return retErrno | data
        case "SCMP_ACT_TRACE": return retTrace | data
        case "SCMP_ACT_LOG": return retLog
        case "SCMP_ACT_ALLOW": return retAllow
        case "SCMP_ACT_NOTIFY": throw Failure("SCMP_ACT_NOTIFY is not supported: dockless has no seccomp user notification")
        default: throw Failure("unknown action \(a)")
        }
    }

    private static func u64(_ v: Any?) -> UInt64 {
        if let n = v as? NSNumber { return n.uint64Value }
        return 0
    }

    // a rule's includes (all of them hold) or excludes (none of them holds)
    private static func holds(_ f: [String: Any]?, arch: String, caps: Set<String>, kernel: (Int, Int), include: Bool) -> Bool {
        guard let f else { return true }
        let cs = f["caps"] as? [String] ?? []
        let arches = f["arches"] as? [String] ?? []
        if include {
            if !cs.allSatisfy({ caps.contains($0) }) { return false }
            if !arches.isEmpty && !arches.contains(arch) { return false }
            if let mk = f["minKernel"] as? String, !mk.isEmpty {
                let v = mk.split(separator: ".").map { Int($0.prefix { $0.isNumber }) ?? 0 }
                let need = (v.first ?? 0, v.count > 1 ? v[1] : 0)
                if kernel.0 < need.0 || (kernel.0 == need.0 && kernel.1 < need.1) { return false }
            }
            return true
        }
        return !cs.contains { caps.contains($0) } && !arches.contains(arch)
    }

    // a call's rules, each its tests then its RET, a failed test going to the next; the default's RET last
    private static func block(_ rules: [Rule], defaultRet: UInt32) -> [Insn] {
        var out: [Insn] = []
        for r in rules {
            var code: [Insn] = []
            for c in r.conds { code += cond(c) }
            code.append(Insn(code: retK, k: r.ret))
            for i in code.indices {  // a failure: past this rule's RET
                if code[i].jt == fail { code[i].jt = code.count - i - 1 }
                if code[i].jf == fail { code[i].jf = code.count - i - 1 }
            }
            out += code
            if r.conds.isEmpty { return out }  // (one that always holds: none after it is reached)
        }
        out.append(Insn(code: retK, k: defaultRet))
        return out
    }

    // a 64-bit argument's test, its high word then its low one (seccomp_data's args, little-endian)
    private static func cond(_ c: Cond) -> [Insn] {
        let lo = UInt32(16 + 8 * c.index)
        let hi = lo + 4
        let vh = UInt32(truncatingIfNeeded: c.value >> 32)
        let vl = UInt32(truncatingIfNeeded: c.value)
        switch c.op {
        case "SCMP_CMP_EQ":
            return [Insn(code: ldAbs, k: hi), Insn(code: jeq, jt: 0, jf: fail, k: vh), Insn(code: ldAbs, k: lo), Insn(code: jeq, jt: 0, jf: fail, k: vl)]
        case "SCMP_CMP_NE":  // (the high words apart: it holds, the low ones not tested)
            return [Insn(code: ldAbs, k: hi), Insn(code: jeq, jt: 0, jf: 2, k: vh), Insn(code: ldAbs, k: lo), Insn(code: jeq, jt: fail, jf: 0, k: vl)]
        case "SCMP_CMP_MASKED_EQ":  // (value the mask, valueTwo what the masked argument is to be)
            let dh = UInt32(truncatingIfNeeded: c.valueTwo >> 32)
            let dl = UInt32(truncatingIfNeeded: c.valueTwo)
            return [
                Insn(code: ldAbs, k: hi), Insn(code: andK, k: vh), Insn(code: jeq, jt: 0, jf: fail, k: dh),
                Insn(code: ldAbs, k: lo), Insn(code: andK, k: vl), Insn(code: jeq, jt: 0, jf: fail, k: dl),
            ]
        case "SCMP_CMP_GT", "SCMP_CMP_GE":  // high above: holds; below: fails; the same: the low words decide
            return [
                Insn(code: ldAbs, k: hi), Insn(code: jgt, jt: 3, jf: 0, k: vh), Insn(code: jeq, jt: 0, jf: fail, k: vh),
                Insn(code: ldAbs, k: lo), Insn(code: c.op == "SCMP_CMP_GT" ? jgt : jge, jt: 0, jf: fail, k: vl),
            ]
        default:  // SCMP_CMP_LT, SCMP_CMP_LE: high above: fails; below: holds; the same: the low words decide
            return [
                Insn(code: ldAbs, k: hi), Insn(code: jgt, jt: fail, jf: 0, k: vh), Insn(code: jeq, jt: 0, jf: 2, k: vh),
                Insn(code: ldAbs, k: lo), Insn(code: c.op == "SCMP_CMP_LT" ? jge : jgt, jt: fail, jf: 0, k: vl),
            ]
        }
    }
}

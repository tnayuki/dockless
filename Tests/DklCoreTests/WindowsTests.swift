import DocklessKit
import Foundation
import Testing

@testable import DklCore

struct WindowsLayerTests {
    // a layer's tar.gz made from a directory: its blob path and diff ID
    func layer(_ name: String, _ files: [String: String], dirs: [String] = []) throws -> (blob: String, diffID: String) {
        let src = TestEnv.dir("winlayer-\(name)")
        for d in dirs { try FileManager.default.createDirectory(atPath: src + "/" + d, withIntermediateDirectories: true) }
        for (path, text) in files {
            try FileManager.default.createDirectory(atPath: src + "/" + (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            try Data(text.utf8).write(to: URL(fileURLWithPath: src + "/" + path))
        }
        let tar = src + ".tar"
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        p.arguments = ["-c", "-f", tar, "-C", src] + ((try? FileManager.default.contentsOfDirectory(atPath: src)) ?? []).sorted()
        try p.run()
        p.waitUntilExit()
        let raw = try Data(contentsOf: URL(fileURLWithPath: tar))
        let gz = Process()
        gz.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        gz.arguments = ["-kf", tar]
        try gz.run()
        gz.waitUntilExit()
        return (tar + ".gz", "sha256:" + Store.sha256(raw))
    }

    // a layer's Files/ is the tree (C:), its Hives/ kept beside, UtilityVM/ left out; whiteouts as a Linux layer's
    @Test func layersBecomeAChain() throws {
        _ = TestEnv.home
        let base = try layer(
            "base",
            [
                "Files/Windows/System32/ntdll.dll": "x64", "Files/Windows/System32/old.dll": "old", "Files/ProgramData/keep/a": "a",
                "Files/ProgramData/gone/b": "b", "UtilityVM/Files/vm.sys": "vm", "Files/Windows/System32/config/SOFTWARE": "hive",
            ],
            dirs: ["Files/Users"])
        let top = try layer(
            "top",
            [
                "Files/Windows/System32/new.dll": "new", "Files/Windows/System32/.wh.old.dll": "", "Files/ProgramData/.wh.gone": "",
                "Files/ProgramData/keep/.wh..wh..opq": "", "Files/ProgramData/keep/c": "c", "Hives/Software_Delta": "delta",
                "Files/Windows/System32/config/.wh.SOFTWARE": "",
            ])
        let w = TestEnv.dir("winchains")
        let empty = TestEnv.dir("winchains-upper")
        let one = w + "/one"
        let two = w + "/two"
        try WindowsImage.importLayer(parent: nil, blob: base.blob, diffID: base.diffID, out: one, hives: w + "/one.hives")
        try WindowsImage.importLayer(parent: one, blob: top.blob, diffID: top.diffID, out: two, hives: w + "/two.hives")
        func text(_ chain: String, _ p: String) -> String? {
            Layers.readData(lower: chain, upper: empty, p).map { String(decoding: $0, as: UTF8.self) }
        }
        #expect(text(one, "/Windows/System32/old.dll") == "old" && text(one, "/ProgramData/gone/b") == "b")
        #expect(!Layers.has(lower: one, "/UtilityVM") && !Layers.has(lower: one, "/Files") && Layers.has(lower: one, "/Users"))
        #expect(!Layers.has(lower: one, "/Hives"))
        #expect(text(two, "/Windows/System32/new.dll") == "new" && text(two, "/Windows/System32/ntdll.dll") == "x64")
        #expect(!Layers.has(lower: two, "/Windows/System32/old.dll") && !Layers.has(lower: two, "/ProgramData/gone"))
        #expect(!Layers.has(lower: two, "/ProgramData/keep/a") && text(two, "/ProgramData/keep/c") == "c")
        #expect(FileManager.default.contents(atPath: w + "/two.hives/Software_Delta") == Data("delta".utf8))
        // a hive's whiteout, with its delta in Hives/: the hive below is kept, the delta read over it
        #expect(text(two, "/Windows/System32/config/SOFTWARE") == "hive")
        // a layer whose bytes are not its diff ID's is refused, and nothing is published
        #expect(throws: (any Error).self) {
            try WindowsImage.importLayer(parent: one, blob: top.blob, diffID: base.diffID, out: w + "/bad", hives: w + "/bad.hives")
        }
        #expect(!Store.exists(w + "/bad"))
        #expect(try FileManager.default.contentsOfDirectory(atPath: w).filter { $0.hasPrefix("bad.hives") || $0.contains(".tmp.") }.isEmpty)
        // read in again (its chain was swept): the same, in the place of the one there
        try WindowsImage.importLayer(parent: one, blob: top.blob, diffID: top.diffID, out: w + "/again", hives: w + "/two.hives")
        #expect(try FileManager.default.contentsOfDirectory(atPath: w + "/two.hives") == ["Software_Delta"])
        #expect(!(try FileManager.default.contentsOfDirectory(atPath: w)).contains { $0.contains(".tmp.") })
    }
}

struct WindowsHealthTests {
    // a shell-form check is the image's shell's, not /bin/sh's
    @Test func shellForm() {
        let h: [String: Any] = ["Test": ["CMD-SHELL", "exit 0"]]
        #expect(API.healthTest(h, shell: ["cmd", "/S", "/C"]) == ["cmd", "/S", "/C", "exit 0"])
        #expect(API.healthTest(h) == ["/bin/sh", "-c", "exit 0"])
    }
}

struct WindowsMountTests {
    // a Windows container's bind: its destination's drive kept with it, its mode after
    @Test func bindsWithADrive() {
        let ms = ContainerMount.parse(["Binds": ["/Users/me/src:C:\\app", "/Users/me/ro:c:/data:ro", "vol:C:\\vol"]])
        #expect(ms.map(\.target) == ["C:\\app", "c:/data", "C:\\vol"])
        #expect(ms.map(\.readOnly) == [false, true, false])
        #expect(ms[2].volumeName == "vol")
        #expect(ContainerMount.parse(["Binds": ["/a:/b:ro"]]).map(\.target) == ["/b"])  // (a Linux one as before)
    }

    // a destination on C: as the overlay has it, lowercased as Windows Server makes it; another drive or C:\ refused
    @Test func destinations() throws {
        #expect(try API.windowsGuest("C:\\Data\\Sub") == "/data/sub")
        #expect(try API.windowsGuest("c:/app/") == "/app")
        #expect(try API.windowsGuest("\\logs") == "/logs")
        for bad in ["D:\\data", "C:\\", "C:", "data", "C:\\a\\..\\b"] {
            #expect(throws: APIError.self) { try API.windowsGuest(bad) }
        }
    }
}

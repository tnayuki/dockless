// Images as layers, through CDockless's sys/index.c: a pulled layer read in, a build step's changes
// made a layer, and a container's root of two layers (its own directory over its image's chain) read,
// written out and made present for the server's own work (users, WORKDIR, volumes, docker cp), or an
// embedding app's (a root filesystem's tar made an image without a registry). Safe from several threads.
import CDockless
import Foundation

public enum Layers {
    // whether dir is a name store: a directory that keeps Linux's names, owners and modes in its names.db
    // (docs/storage.md), as a container's root over an image or as a mount in one
    public static func isStore(_ dir: String) -> Bool { ns_is_store(dir) == 1 }
    // a new store at dir (made if it is not there; its parent has to be): dev for a container's root, with /dev and
    // its directories in it; without, empty (a volume), its top directory root's with mode 755. False when it cannot
    // be made (with dev, when dir is a store already, too).
    public static func createStore(_ dir: String, dev: Bool = true) -> Bool {
        if dev { return dkl_store_create(dir) == 0 }
        var s: OpaquePointer?
        guard ns_open(dir, 1, &s) == 0 else { return false }
        ns_close(s)
        return true
    }
    // the store's top directory given a mode and an owner, no container on it: a volume for a user other than root,
    // who could write nothing in it otherwise (unlike a directory of the Mac's, whoever asks owns it)
    public static func setRoot(_ dir: String, mode: mode_t = 0o755, uid: Int, gid: Int) -> Bool {
        var s: OpaquePointer?
        guard let uid = UInt32(exactly: uid), let gid = UInt32(exactly: gid), ns_open(dir, 0, &s) == 0 else { return false }
        defer { ns_close(s) }
        return ns_chmod(s, UInt64(NS_ROOT), UInt32(mode)) == 0 && ns_chown(s, UInt64(NS_ROOT), uid, gid) == 0
    }

    static func errorText(_ e: [CChar]) -> String { String(decoding: e.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) }

    // a layer's tar (gzip, zstd or plain) on parent's chain: its data and the chain's table at out
    public static func importLayer(parent: String?, blob: String, diffID: String, out: String) throws {
        var err = [CChar](repeating: 0, count: 512)
        guard dkl_layer_import(parent, blob, String(diffID.dropFirst(diffID.hasPrefix("sha256:") ? 7 : 0)), out, &err, err.count) == 0 else {
            throw DocklessError(errorText(err))
        }
    }
    // The runtime lower for a root without layers. The first commit still has a nil parent.
    public static func emptyIndex(at path: String) throws {
        guard dkl_empty_index(path) == 0 else { throw DocklessError("\(path): cannot make an empty index") }
    }
    // a chain's table of the format this dockless reads (0.2's, of the format before, and a later
    // dockless's, in a store it left, are not)
    public static func chainOK(_ path: String) -> Bool { dkl_chain_ok(path) == 1 }
    // a stage's root (its changes over parent's chain) made a layer: its diff ID and chain ID (hex)
    public static func commit(parent: String?, upper: String, chains: String) throws -> (diff: String, chain: String) {
        var err = [CChar](repeating: 0, count: 512)
        var diff = [CChar](repeating: 0, count: 65)
        var chain = [CChar](repeating: 0, count: 65)
        guard dkl_layer_commit(parent, upper, chains, &diff, &chain, &err, err.count) == 0 else { throw DocklessError(errorText(err)) }
        return (errorText(diff), errorText(chain))
    }
    // a file of the root (upper's, else the image's), as text; "" when there is none
    public static func read(lower: String, upper: String, _ path: String) -> String {
        readData(lower: lower, upper: upper, path).map { String(decoding: $0, as: UTF8.self) } ?? ""
    }
    // the same file's bytes; nil when there is none
    public static func readData(lower: String, upper: String, _ path: String) -> Data? {
        var n = 0
        guard let p = dkl_layers_read(lower, upper, path, &n) else { return nil }
        defer { free(p) }
        return Data(bytes: p, count: n)
    }
    // the tree at path (upper over lower; upper nil: the image's alone) written as dst
    @discardableResult
    public static func export(lower: String, upper: String?, _ path: String, to dst: String, depth0: Bool = false) -> Bool {
        dkl_layers_export(lower, upper ?? "", path, dst, depth0 ? 1 : 0) == 0
    }
    // path made present in upper (the image's directories on the way copied up); its host path
    public static func up(lower: String, upper: String, _ path: String, all: Bool = false, mkdirs: Bool = false) -> String? {
        var out = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard dkl_layers_up(lower, upper, path, all ? 1 : 0, mkdirs ? 1 : 0, &out, out.count) == 0 else { return nil }
        return errorText(out)
    }
    // Advance the path, permission and overlay generations of any engines on this root.
    public static func touch(_ root: String) { _ = dkl_layers_touch(root) }
    public static func blobs(_ chain: String) -> [String] {
        guard let p = dkl_layers_blobs(chain) else { return [] }
        defer { free(p) }
        return String(cString: p).split(separator: "\n").map(String.init)
    }
    public static func has(lower: String, _ path: String) -> Bool { dkl_layers_has(lower, path) == 0 }
}

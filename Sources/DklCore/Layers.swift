// Images as layers, through CDockless's sys/index.c: a pulled layer read in, a build step's changes
// made a layer, and a container's root of two layers (its own directory over its image's chain) read,
// written out and made present for the server's own work (users, WORKDIR, volumes, docker cp).
import CDockless
import Foundation

enum Layers {
    static func errorText(_ e: [CChar]) -> String { String(decoding: e.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) }

    // a layer's tar (gzip, zstd or plain) on parent's chain: its data and the chain's table at out
    static func importLayer(parent: String?, blob: String, diffID: String, out: String) throws {
        var err = [CChar](repeating: 0, count: 512)
        guard dkl_layer_import(parent, blob, String(diffID.dropFirst(diffID.hasPrefix("sha256:") ? 7 : 0)), out, &err, err.count) == 0 else {
            throw Failure(errorText(err))
        }
    }
    // a chain's table of the format this dockless reads (0.2's, of the format before, and a later
    // dockless's, in a store it left, are not)
    static func chainOK(_ path: String) -> Bool { dkl_chain_ok(path) == 1 }
    // a stage's root (its changes over parent's chain) made a layer: its diff ID and chain ID (hex)
    static func commit(parent: String?, upper: String, chains: String) throws -> (diff: String, chain: String) {
        var err = [CChar](repeating: 0, count: 512)
        var diff = [CChar](repeating: 0, count: 65)
        var chain = [CChar](repeating: 0, count: 65)
        guard dkl_layer_commit(parent, upper, chains, &diff, &chain, &err, err.count) == 0 else { throw Failure(errorText(err)) }
        return (errorText(diff), errorText(chain))
    }
    // a file of the root (upper's, else the image's), as text; "" when there is none
    static func read(lower: String, upper: String, _ path: String) -> String {
        var n = 0
        guard let p = dkl_layers_read(lower, upper, path, &n) else { return "" }
        defer { free(p) }
        return String(decoding: UnsafeRawBufferPointer(start: p, count: n), as: UTF8.self)
    }
    // the tree at path (upper over lower; upper nil: the image's alone) written as dst
    @discardableResult
    static func export(lower: String, upper: String?, _ path: String, to dst: String, depth0: Bool = false) -> Bool {
        dkl_layers_export(lower, upper ?? "", path, dst, depth0 ? 1 : 0) == 0
    }
    // path made present in upper (the image's directories on the way copied up); its host path
    static func up(lower: String, upper: String, _ path: String, all: Bool = false, mkdirs: Bool = false) -> String? {
        var out = [CChar](repeating: 0, count: Int(PATH_MAX))
        guard dkl_layers_up(lower, upper, path, all ? 1 : 0, mkdirs ? 1 : 0, &out, out.count) == 0 else { return nil }
        return errorText(out)
    }
    static func touch(_ root: String) { _ = dkl_layers_touch(root) }
    static func blobs(_ chain: String) -> [String] {
        guard let p = dkl_layers_blobs(chain) else { return [] }
        defer { free(p) }
        return String(cString: p).split(separator: "\n").map(String.init)
    }
    static func has(lower: String, _ path: String) -> Bool { dkl_layers_has(lower, path) == 0 }
}

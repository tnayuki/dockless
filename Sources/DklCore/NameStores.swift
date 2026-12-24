// The container file system (docs/storage.md) through CDockless. The server works on roots, volumes
// and build stages here. These operations are private to dockless.
import CDockless
import DocklessKit
import Foundation

extension Layers {
    static func storeError(_ e: [CChar]) -> String { String(decoding: e.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) }

    // a new store at dst (a volume): a copy of the container's directory at path (lower nil, or nothing there: empty)
    static func volume(lower: String?, upper: String?, _ path: String, at dst: String) throws {
        var err = [CChar](repeating: 0, count: 1024)
        guard dkl_store_volume(lower, upper, path, dst, &err, err.count) == 0 else { throw Failure(storeError(err)) }
    }
    // a store no process uses tidied (ns_gc): what a crash or an unlinked file still open left
    static func gc(_ dir: String) {
        var s: OpaquePointer?
        guard ns_open(dir, 0, &s) == 0 else { return }
        _ = ns_gc(s)
        ns_close(s)
    }
    // an archive extracted into the directory at path, as docker cp's daemon does
    static func put(lower: String, upper: String, _ path: String, tar: String, owner: (uid: Int, gid: Int)? = nil, keepDirModes: Bool = false) throws {
        var err = [CChar](repeating: 0, count: 1024)
        let uid = Int64(owner?.uid ?? -1)
        let gid = Int64(owner?.gid ?? -1)
        guard dkl_store_put(lower, upper, path, tar, uid, gid, -1, keepDirModes ? 1 : 0, &err, err.count) == 0 else {
            throw Failure(storeError(err))
        }
    }
    // the tree at path as a tar on fd, its top entry named top
    static func tar(lower: String, upper: String?, _ path: String, top: String, to fd: Int32) -> Bool {
        dkl_store_tar(lower, upper, path, top, fd) == 0
    }
    static func copyNames(_ chain: String, _ path: String, matching pattern: String, firstLayer: Bool) throws -> [String] {
        var names: [[CChar]] = []
        withUnsafeMutablePointer(to: &names) { ptr in
            _ = dkl_copy_source(
                chain, path, firstLayer ? 1 : 0, nil,
                { ctx, name, count in
                    let bytes = UnsafeBufferPointer(start: name, count: count)
                    ctx!.assumingMemoryBound(to: [[CChar]].self).pointee.append(Array(bytes) + [0])
                }, ptr)
        }
        return try names.compactMap { bytes in
            guard fnmatch(pattern, bytes, 0) == 0 else { return nil }
            guard let name = bytes.withUnsafeBufferPointer({ String(validatingCString: $0.baseAddress!) }) else {
                throw Failure("COPY --from: invalid UTF-8 filename in \(path)")
            }
            return name
        }
    }
    static func copySource(_ chain: String, _ path: String, firstLayer: Bool, dry: Bool) throws -> (directory: Bool, digest: [UInt8]) {
        var digest = [UInt8](repeating: 0, count: 32)
        let mode = dry ? dkl_copy_source(chain, path, firstLayer ? 1 : 0, &digest, nil, nil) : dkl_copy_source(chain, path, firstLayer ? 1 : 0, nil, nil, nil)
        if mode == -3 { throw Failure("\(path): no such file or directory") }
        if mode == -2 { throw Failure("\(path): unsupported file type for first-layer COPY --from") }
        guard mode >= 0 else { throw Failure("\(path): not found or unreadable") }
        return (mode_t(mode) & S_IFMT == S_IFDIR, digest)
    }
    typealias CopyFilter = (String, mode_t) -> Int32
    static func copyTar(_ chain: String, _ path: String, top: String, to fd: Int32, firstLayer: Bool, filter: CopyFilter? = nil) -> Bool {
        guard var filter else { return dkl_copy_tar(chain, path, top, fd, firstLayer ? 1 : 0, nil, nil) == 0 }
        return withUnsafeMutablePointer(to: &filter) { ptr in
            dkl_copy_tar(
                chain, path, top, fd, firstLayer ? 1 : 0,
                { ctx, name, mode in
                    guard let rel = String(validatingCString: name!) else { return -2 }
                    return ctx!.assumingMemoryBound(to: CopyFilter.self).pointee(rel, mode_t(truncatingIfNeeded: mode))
                }, ptr) == 0
        }
    }
    // a build stage's store, open for the builder's writes (paths are the guest's)
    final class Stage {
        let h: UnsafeMutableRawPointer
        init(lower: String, upper: String) throws {
            guard let h = dkl_stage_open(lower, upper) else { throw Failure("cannot open stage store at \(upper) over \(lower)") }
            self.h = h
        }
        deinit { dkl_stage_close(h) }
        func mode(_ p: String) -> UInt32 { dkl_stage_mode(h, p) }
        func mkdir(_ p: String, mode: mode_t, uid: Int = -1, gid: Int = -1) -> Int32 { dkl_stage_mkdir(h, p, UInt32(mode), Int64(uid), Int64(gid)) }
        func symlink(_ p: String, _ target: String, uid: Int, gid: Int) -> Int32 { dkl_stage_symlink(h, p, target, UInt32(uid), UInt32(gid)) }
        func file(_ p: String, from fd: Int32, mode: mode_t, uid: Int, gid: Int) -> Int32 { dkl_stage_file(h, p, fd, UInt32(mode), UInt32(uid), UInt32(gid)) }
        // with a modification time (ns since 1970)
        func file(_ p: String, from fd: Int32, mode: mode_t, uid: Int, gid: Int, mtime: Int64) -> Int32 {
            dkl_stage_file_at(h, p, fd, UInt32(mode), UInt32(uid), UInt32(gid), mtime)
        }
        func symlink(_ p: String, _ target: String, uid: Int, gid: Int, mtime: Int64) -> Int32 { dkl_stage_symlink_at(h, p, target, UInt32(uid), UInt32(gid), mtime) }
        func dirTime(_ p: String, _ mtime: Int64) -> Int32 { dkl_stage_dir_time(h, p, mtime) }
        func removeEmpty(_ p: String) -> Bool { dkl_stage_remove_empty(h, p) == 1 }
        var isEmpty: Bool { dkl_stage_empty(h) == 1 }
    }
    // path with the links on the way followed inside the root, the last one too when last (BuildKit's
    // RootPath: what is missing kept as written); an error when it cannot be walked (a loop of links)
    static func resolve(lower: String, upper: String, _ path: String, last: Bool) throws -> String {
        var out = [CChar](repeating: 0, count: 4096)
        let r = dkl_store_resolve(lower, upper, path, last ? 1 : 0, &out, out.count)
        guard r == 0 else { throw Failure("\(path): \(r < -1 ? String(cString: strerror(-r)) : "cannot be resolved")") }
        guard let resolved = String(validating: out.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) else {
            throw Failure("\(path): a link on the way names an invalid UTF-8 filename")
        }
        return Build.Builder.cleanPath(resolved)
    }
    // the entry at path (no link followed): Linux's mode, size, mtime and a link's target
    static func stat(lower: String, upper: String, _ path: String) -> (mode: UInt32, size: Int64, mtime: Int64, link: String)? {
        var mode: UInt32 = 0
        var size: Int64 = 0
        var mtime: Int64 = 0
        var link = [CChar](repeating: 0, count: 4096)
        guard dkl_store_stat(lower, upper, path, &mode, &size, &mtime, &link, link.count) == 0 else { return nil }
        return (mode, size, mtime, storeError(link))
    }
}

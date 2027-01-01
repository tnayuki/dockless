import Darwin
import Foundation

// A private, opt-in BuildKit listener. Use a user-only directory as well as a
// socket mode and peer credential check: the BuildKit API can execute builds.
final class BuildKitSocket: @unchecked Sendable {
    let fd: Int32
    let path: String
    private let identity: stat

    init(_ requested: String) throws {
        guard requested.hasPrefix("/"), !requested.hasSuffix("/"), !requested.utf8.contains(0) else {
            throw Failure("--buildkit-socket needs an absolute socket path")
        }
        let parent = (requested as NSString).deletingLastPathComponent
        let name = (requested as NSString).lastPathComponent
        guard name != ".", name != "..", let resolved = realpath(parent, nil) else {
            throw Failure("--buildkit-socket: parent directory must exist")
        }
        defer { free(resolved) }
        let directory = String(cString: resolved)
        let dir = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dir >= 0 else { throw Failure("--buildkit-socket: cannot open parent directory") }
        defer { close(dir) }
        var st = stat()
        guard fstat(dir, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid(), (st.st_mode & 0o077) == 0 else {
            throw Failure("--buildkit-socket: parent directory must be private and owned by you (chmod 700)")
        }
        // Serialize the stale-socket check and bind between dockless servers
        // that share this directory, even if they have different image stores.
        guard flock(dir, LOCK_EX | LOCK_NB) == 0 else { throw Failure("\(directory): another listener is being started") }
        let path = directory + "/" + name
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        guard path.utf8.count < MemoryLayout.size(ofValue: addr.sun_path), requested.utf8.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw Failure("\(requested): path too long for a unix socket")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: path.utf8) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure("socket: \(String(cString: strerror(errno)))") }
        var keep = false
        defer { if !keep { close(fd) } }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw Failure("--buildkit-socket: cannot configure descriptor") }
        if lstat(path, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == getuid(), (st.st_mode & 0o077) == 0 else {
                throw Failure("\(path): refusing to replace an existing file or another user's socket")
            }
            // Probe a stale socket without blocking on a live server's accept queue.
            let probe = socket(AF_UNIX, SOCK_STREAM, 0)
            guard probe >= 0 else { throw Failure("\(path): cannot probe existing socket") }
            defer { close(probe) }
            guard fcntl(probe, F_SETFL, O_NONBLOCK) == 0 else { throw Failure("\(path): cannot probe existing socket") }
            let connection = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(probe, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            guard connection < 0, errno == ECONNREFUSED, Self.matches(path, st), unlink(path) == 0 else {
                throw Failure("\(path): another server is listening or the socket cannot safely be removed")
            }
        } else if errno != ENOENT {
            throw Failure("\(path): \(String(cString: strerror(errno)))")
        }
        let old = umask(0o077)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        umask(old)
        guard bound == 0 else { throw Failure("\(path): \(String(cString: strerror(errno)))") }
        guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == getuid() else {
            throw Failure("\(path): cannot verify bound socket")
        }
        guard chmod(path, 0o600) == 0, Darwin.listen(fd, 128) == 0 else {
            let reason = String(cString: strerror(errno))
            if Self.matches(path, st) { unlink(path) }
            throw Failure("\(path): \(reason)")
        }
        self.fd = fd
        self.path = path
        self.identity = st
        keep = true
    }

    private static func matches(_ path: String, _ original: stat) -> Bool {
        var current = stat()
        return lstat(path, &current) == 0 && current.st_dev == original.st_dev && current.st_ino == original.st_ino
            && (current.st_mode & S_IFMT) == S_IFSOCK && current.st_uid == getuid()
    }

    func removeSocket() {
        if Self.matches(path, identity) { unlink(path) }
    }

    deinit {
        removeSocket()
        close(fd)
    }
}

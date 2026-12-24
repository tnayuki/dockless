// Guest paths resolved inside the container's root as a chroot would (sys/path.c): symlinks followed by
// hand and kept inside, "..", bind mounts, the passthrough paths, and the directory cache.
import CDockless
import Foundation
import Testing

extension Engine {
    @Suite struct PathTests {
        @Test func absolutePathsAreUnderTheRoot() {
            let b = Box()
            b.dir("/etc")
            #expect(b.resolve("/etc/passwd") == (0, b.host("/etc/passwd")))
            #expect(b.resolve("/") == (0, b.root))
            #expect(b.resolve("//etc/./") == (0, b.host("/etc")))
        }

        @Test func execRequiresAWorkingDirectory() throws {
            let b = Box()
            b.file("/file")
            var host = [CChar](repeating: 0, count: 4096)
            var guest = host
            let pipe = Pipe()
            let fd = pipe.fileHandleForWriting.fileDescriptor
            #expect(vm_exec_cwd(fd, "/missing", &host, &guest) == 127)
            #expect(vm_exec_cwd(fd, "/file", &host, &guest) == 127)
            #expect(vm_exec_cwd(fd, "/", &host, &guest) == 0)
            try pipe.fileHandleForWriting.close()
            let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            #expect(text.contains("chdir to cwd \"/missing\" failed: No such file or directory"))
            #expect(text.contains("chdir to cwd \"/file\" failed: Not a directory"))
        }

        @Test func dotDotStopsAtTheRoot() {
            let b = Box()
            b.dir("/etc")
            #expect(b.resolve("/../../etc") == (0, b.host("/etc")))
            #expect(b.resolve("/etc/../..") == (0, b.root))
        }

        @Test func symlinksAreFollowedInsideTheRoot() {
            let b = Box()
            b.dir("/usr/lib")
            b.dir("/a")
            b.dir("/b")
            b.link("/lib", to: "/usr/lib")
            b.link("/a/rel", to: "../b")
            b.link("/escape", to: "../../../../../etc")
            #expect(b.resolve("/lib/libc.so") == (0, b.host("/usr/lib/libc.so")))
            #expect(b.resolve("/a/rel/f") == (0, b.host("/b/f")))
            #expect(b.resolve("/escape/passwd") == (0, b.host("/etc/passwd")))
            #expect(b.resolve("/lib", follow: false) == (0, b.host("/lib")))  // the link itself
            #expect(b.resolve("/lib/x", follow: false) == (0, b.host("/usr/lib/x")))  // (only the last is not followed)
        }

        @Test func aSymlinkAtTheTopGoesBackToTheRoot() {
            let b = Box()
            b.dir("/real")
            b.link("/top", to: "real")
            #expect(b.resolve("/top/x") == (0, b.host("/real/x")))
        }

        @Test func loopsAndLongPathsFail() {
            let b = Box()
            b.link("/a", to: "/b")
            b.link("/b", to: "/a")
            // 40 links deep, each level a frame of its own: on a stack the size of a task thread's (a
            // test's own thread has half as much)
            #expect(onTaskStack { b.resolve("/a").0 } == -40)  // ELOOP
            #expect(b.resolve("/" + String(repeating: "x", count: 5000)).0 == -36)  // ENAMETOOLONG
            #expect(b.resolve("").0 == -2)
        }

        @Test func aMissingDirectoryHasNoParent() {
            let b = Box()
            b.dir("/etc")
            #expect(b.resolve("/nope/../etc").0 == -2)
            #expect(b.resolve("/nope/deeper/file") == (0, b.host("/nope/deeper/file")))
        }

        @Test func launchErrors() throws {
            let cases: [(Int32, Int32, Int32)] = [(-2, ENOENT, 127), (-20, ENOTDIR, 127), (-13, EACCES, 126), (-8, ENOEXEC, 126), (-40, ELOOP, 126)]
            for (r, host, status) in cases {
                let pipe = Pipe()
                let fd = pipe.fileHandleForWriting.fileDescriptor
                #expect(vm_launch_error(fd, "/tool", r, 0) == 127)
                #expect(vm_launch_error(fd, "/tool", r, 1) == status)
                try pipe.fileHandleForWriting.close()
                let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                let message = String(cString: strerror(host))
                #expect(text == "dockless: /tool: \(message)\ndockless: exec: \"/tool\": \(message)\n")
            }
        }

        @Test func initialCommandInWorkingDirectory() {
            let b = Box()
            b.dir("/work/bin")
            b.file("/work/bin/tool", mode: 0o755)
            b.file("/work/tool", mode: 0o644)
            b.file("/tool", mode: 0o755)
            var host = [CChar](repeating: 0, count: 4096)
            var guest = host
            vm_initial_cwd("/work", &host, &guest)
            #expect(str(host) == b.host("/work"))
            #expect(str(guest) == "/work")
            func find(_ path: String) -> String? {
                var env = cArgs(["PATH=" + path])
                defer { for p in env { free(p) } }
                var found = [CChar](repeating: 0, count: 4096)
                return vm_find_program("tool", &env, guest, &found, 4096) == 0 ? str(found) : nil
            }
            #expect(find(".:bin") == "/work/bin/tool")
            #expect(find(":") == nil)
            chmod(b.host("/work/tool"), 0o755)
            #expect(find(":bin") == "/work/tool")
            #expect(find("bin:") == "/work/bin/tool")
            #expect(find("") == "/work/tool")
        }

        @Test func relativePathsUseTheWorkingDirectory() {
            let b = Box()
            b.dir("/home/u")
            dkl_test_set_cwd(b.host("/home/u"))
            #expect(b.resolve("notes") == (0, b.host("/home/u/notes")))
            #expect(b.resolve("../..") == (0, b.root))
            #expect(b.resolve("../../..") == (0, b.root))
            // a working directory outside the root and the mounts (a synthetic /proc one): .. is the root
            dkl_test_set_cwd(b.priv)
            #expect(b.resolve("..") == (0, b.root))
        }

        @Test func atPathUsesTheDirectory() {
            let b = Box()
            b.dir("/d/sub")
            let f = b.file("/d/f")
            let d = Darwin.open(b.host("/d"), O_RDONLY)
            let ff = Darwin.open(f, O_RDONLY)
            defer {
                close(d)
                close(ff)
            }
            var out = [CChar](repeating: 0, count: 4096)
            #expect(at_path(d, "sub/x", &out, 1) == 0)
            #expect(str(out) == b.host("/d/sub/x"))
            #expect(at_path(d, "/abs", &out, 1) == 0)
            #expect(str(out) == b.host("/abs"))
            #expect(at_path(ff, "x", &out, 1) == -20)  // ENOTDIR
            #expect(at_path(9999, "x", &out, 1) == -9)  // EBADF
        }

        @Test func bindMountsAreSeenAtTheirPlace() {
            let b = Box()
            b.dir("/mnt")
            let outside = b.base + "/outside"
            try? FileManager.default.createDirectory(atPath: outside + "/sub", withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: b.base + "/single", contents: Data("one".utf8))
            symlink("/etc/conf", outside + "/abs")
            #expect(sys_mount(outside, "/mnt/data/", 0) == 0)
            #expect(sys_mount(b.base + "/single", "/etc/one", 1) == 0)
            #expect(sys_mount("relative", "/x", 0) == -1)
            #expect(sys_mount_count() == 2)
            var ro: Int32 = 0
            #expect(String(cString: sys_mount_host(1, &ro)) == b.base + "/single")
            #expect(ro == 1)
            #expect(b.resolve("/mnt/data/sub/f") == (0, outside + "/sub/f"))
            #expect(b.resolve("/mnt/data/sub/../..") == (0, b.host("/mnt")))
            #expect(b.resolve("/mnt/data/..") == (0, b.host("/mnt")))
            #expect(b.resolve("/mnt/data/abs") == (0, b.host("/etc/conf")))  // a mount's absolute link: the container's
            #expect(b.resolve("/etc/one") == (0, b.base + "/single"))
            #expect(read_only(b.base + "/single") == 1)
            #expect(read_only(outside + "/sub") == 0)
            var out = [CChar](repeating: 0, count: 4096)
            #expect(at_path_w(-100, "/etc/one", &out, 1) == -30)  // EROFS
            #expect(at_path_w(-100, "/mnt/data/w", &out, 1) == 0)
            let fd = Darwin.open(b.base + "/single", O_RDONLY)
            #expect(fd_read_only(fd) == 1)
            close(fd)
            sys_host_to_guest(outside + "/sub/f", &out, 4096)
            #expect(str(out) == "/mnt/data/sub/f")
            // a working directory at the mount's top: .. leaves it
            dkl_test_set_cwd(outside)
            #expect(b.resolve("..") == (0, b.host("/mnt")))
        }

        @Test func hostPathsAsTheGuestSeesThem() {
            let b = Box()
            var out = [CChar](repeating: 0, count: 4096)
            sys_host_to_guest(b.root, &out, 4096)
            #expect(str(out) == "/")
            sys_host_to_guest(b.root + "/etc/x", &out, 4096)
            #expect(str(out) == "/etc/x")
            sys_host_to_guest(b.root + "x", &out, 4096)  // a sibling with the root's name as a prefix
            #expect(str(out) == b.root + "x")
            #expect(fd_read_only(0) == 0)  // no mounts: nothing to look up
        }

        // -v ~:/home/me with the container's root under ~: the root's files are the root's, unless reached through the mount
        @Test func aMountThatHoldsTheRootLeavesItsFilesTheRoots() {
            let b = Box()
            b.dir("/tmp")
            b.dir("/etc")
            b.file("/etc/x")
            let inside = "/m" + b.root.dropFirst(b.base.count)
            #expect(sys_mount(b.base, "/m", 1) == 0)
            var out = [CChar](repeating: 0, count: 4096)
            func guest(_ host: String) -> String {
                sys_host_to_guest(host, &out, 4096)
                return str(out)
            }
            #expect(guest(b.root) == "/")
            #expect(guest(b.host("/etc/x")) == "/etc/x")
            #expect(guest(b.base + "/other") == "/m/other")
            #expect(sys_mount_aliased(b.host("/etc/x")) == 1)
            #expect(sys_mount_aliased(b.base + "/other") == 0)

            // the mount's read-only is not the root's
            #expect(at_path_w(-100, "/etc/x", &out, 1) == 0)
            #expect(at_path_w(-100, "/tmp/new", &out, 1) == 0)
            #expect(at_path_w(-100, inside + "/etc/x", &out, 1) == -30)  // EROFS
            #expect(at_path_w(-100, "/m/other", &out, 1) == -30)

            #expect(read_only_at(b.host("/tmp"), inside + "/tmp") == 1)
            #expect(read_only_at(b.host("/tmp"), inside + "/tmp/") == 1)
            #expect(read_only_at(b.host("/tmp"), "/tmp/") == 0)

            // a descriptor is at the place it was opened through
            for (path, ro) in [("/etc/x", 0), (inside + "/etc/x", 1), ("/tmp", 0), (inside + "/tmp", 1)] {
                let fd = Int32(b.open(path, 0))
                #expect(fd >= 0)
                #expect(fcntl(fd, F_GETPATH, &out) == 0)
                let host = str(out)
                sys_fd_place(fd, host, &out, 4096)
                #expect(str(out) == path)
                #expect(fd_read_only(fd) == Int32(ro))
                close(fd)
            }
        }

        // opened with O_SYNC (no mark on the open file), then renamed through the root: still the mount's
        @Test func aRenamedFileStaysInItsMount() {
            let b = Box()
            b.file("/a")
            let inside = "/m" + b.root.dropFirst(b.base.count)
            #expect(sys_mount(b.base, "/m", 1) == 0)
            let fd = Int32(b.open(inside + "/a", 0o4010000))
            #expect(fd >= 0)
            #expect(rename(b.host("/a"), b.host("/b")) == 0)
            #expect(fd_read_only(fd) == 1)
            var out = [CChar](repeating: 0, count: 4096)
            sys_fd_place(fd, b.host("/b"), &out, 4096)
            #expect(str(out) == inside + "/b")
            close(fd)
        }

        // and a mount of a directory inside the root is that mount's
        @Test func aMountInsideTheRootIsTheMounts() {
            let b = Box()
            b.dir("/data")
            b.file("/data/x")
            #expect(sys_mount(b.host("/data"), "/m", 1) == 0)
            var out = [CChar](repeating: 0, count: 4096)
            sys_host_to_guest(b.host("/data/x"), &out, 4096)
            #expect(str(out) == "/m/x")
            #expect(at_path_w(-100, "/m/x", &out, 1) == -30)  // EROFS
        }

        @Test func devicesAndTheTerminal() {
            let b = Box()
            #expect(b.resolve("/dev/null") == (0, "/dev/null"))
            #expect(b.resolve("/dev/urandom") == (0, "/dev/urandom"))
            #expect(b.resolve("/dev/tty") == (0, "/dev/tty"))  // no terminal (-t): there, but opening it is ENXIO
            #expect(b.open("/dev/tty", 2) == -6)
            #expect(b.resolve("/dev/console").0 == -6)
            #expect(b.resolve("/dev/stdin") == (0, "/dev/fd/0"))
            #expect(b.resolve("/dev/stderr") == (0, "/dev/fd/2"))
            #expect(b.resolve("/dev/fd/7") == (0, "/dev/fd/7"))
            #expect(b.resolve("/dev/fd") == (0, "/dev/fd"))
            #expect(b.resolve("/dev/fd/x") == (0, b.host("/dev/fd/x")))
            #expect(b.resolve("/dev/shm/a") == (0, b.host("/dev/shm/a")))  // the rest of /dev is the image's
        }

        @Test func resolvConfAndCpusAreDkls() {
            let b = Box()
            #expect(b.resolve("/etc/resolv.conf") == (0, b.priv + "/resolv.conf"))
            let (r, p) = b.resolve("/sys/devices/system/cpu/online")
            #expect(r == 0)
            #expect(p.hasPrefix(b.priv + "/proc-"))
            let n = ProcessInfo.processInfo.processorCount
            #expect(b.text(p) == (n > 1 ? "0-\(n - 1)\n" : "0\n"))
            #expect(b.resolve("/sys/devices/system/cpu/possible").0 == 0)
            #expect(b.resolve("/sys/devices/system/cpu/cpu0").0 == -2)
        }

        @Test func thePathCacheSeesARemoval() {
            let b = Box()
            b.dir("/a/b")
            b.dir("/c/b")
            sys_path_cache(1)
            sys_init(b.root, "/dockless")
            defer {
                dkl_test_dc_unlink()
                dkl_test_path_reset()
            }
            #expect(b.resolve("/a/b/f") == (0, b.host("/a/b/f")))
            #expect(b.resolve("/a/b/f") == (0, b.host("/a/b/f")))  // from the cache this time
            // /a becomes a link: once something is removed or renamed, the cache no longer vouches for it
            try? FileManager.default.removeItem(atPath: b.host("/a"))
            sys_dc_invalidate()
            b.link("/a", to: "/c")
            #expect(b.resolve("/a/b/f") == (0, b.host("/c/b/f")))
        }

        @Test func helpersRefuseSymlinksOnTheWay() throws {
            let b = Box()
            b.dir("/real")
            b.link("/via", to: "real")
            let f = b.file("/real/f", "hello")
            #expect(mkdir_nfa(b.host("/real/d"), 0o755) == 0)
            #expect(mkdir_nfa(b.host("/via/d2"), 0o755) == -1)  // a link on the way
            #expect(mkdir_nfa(b.root, 0o755) == -1 && errno == EEXIST)
            #expect(symlink_nfa("f", b.host("/real/l")) == 0)
            var buf = [CChar](repeating: 0, count: 64)
            #expect(readlink_nfa(b.host("/real/l"), &buf, 64) == 1)
            #expect(readlink_nfa(b.root, &buf, 64) == -1 && errno == EINVAL)
            #expect(symlink_nfa("x", b.root) == -1 && errno == EEXIST)
            #expect(truncate_nfa(f, 2) == 0)
            #expect(b.text(f) == "he")
            #expect(truncate_nfa(b.host("/real"), 0) == -1)
            #expect(truncate_nfa(b.host("/via/f"), 0) == -1)
            mkfifo(b.host("/real/fifo"), 0o644)
            #expect(truncate_nfa(b.host("/real/fifo"), 0) == -1 && errno == EINVAL)
            var base: UnsafePointer<CChar>?
            #expect(parent_fd("noslash", &base) == -1 && errno == ENOENT)
            let d = parent_fd("/tmp", &base)
            #expect(d >= 0)
            close(d)
            #expect(top_exists(b.root) == 1)
            #expect(top_exists(b.host("/via")) == 0)
        }
    }
}

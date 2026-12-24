// dockless: the dockless command line. The engine (libdockless, C) runs a container; this decides which.
import CDockless
import DklCore
import Foundation

let version = "0.6.2"

func usage(_ code: Int32) -> Int32 {
    warn(
        """
        dockless \(version) runs Linux arm64, amd64 and 386 containers on macOS

        Docker's own tools (docker, docker compose, devcontainers, Testcontainers) run containers on dockless
        through the Docker Engine API it serves:

          dockless service install          dockless serve, started by launchd when a client connects to
                                       ~/.dockless/docker.sock, ended when idle (uninstall, status)
          dockless serve [--socket PATH] [--idle SECONDS]
                                       the server in the foreground
          dockless run [-t] [options] ROOTFS_DIR PATH [ARGS...]
                                       the engine, on a root directory (what each container runs)
          dockless egress COMMAND      what a network's containers may reach outside, and what they asked for
          dockless unsupported [--json] CONTAINER
                                       what the container asked for that dockless lacks or only
                                       approximates: its results may not be Linux's
          dockless manifest IMAGE OS/ARCH [OS_VERSION]
                                       a registry manifest and its platform, without the layers
          dockless version
        """)
    return code
}

// a command's failure: its message, and the status Docker gives that kind of failure
func command(_ failStatus: Int32, _ body: () throws -> Int32) -> Int32 {
    do {
        return try body()
    } catch {
        warn("dockless: \(error)")
        return failStatus
    }
}

func dispatch(_ args: [String]) -> Int32 {
    guard args.count >= 2 else { return usage(2) }
    let rest = Array(args.dropFirst(2))
    switch args[1] {
    case "run":  // the engine's entry: a container's first process, an exec, a build's RUN
        var cargs = args.map { strdup($0) } + [nil]
        return dkl_main(Int32(args.count), &cargs)
    case "serve": return command(1) { try Serve.main(rest) }
    case "service": return command(1) { try Service.main(rest) }
    case "egress": return command(1) { try Egress.main(rest) }
    case "unsupported": return command(1) { try Unsupported.main(rest) }
    case "manifest":
        guard (2...3).contains(rest.count) else { return usage(2) }
        let parts = rest[1].split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, parts.allSatisfy({ !$0.isEmpty }) else { return usage(2) }
        return command(1) {
            let data = try Registry.inspectManifest(rest[0], os: String(parts[0]), arch: String(parts[1]), version: rest.count == 3 ? rest[2] : nil)
            print(String(decoding: data, as: UTF8.self))
            return 0
        }
    case "__winx64":
        var wargs = rest.map { strdup($0) } + [nil]
        return dkl_winx64_main(Int32(rest.count), &wargs)
    case "__audio": return dkl_audio_main()
    case "__egress":  // what a container kept in may reach outside, decided and connected (CDockless/egress.c)
        guard rest.count == 1 || rest.count == 2 else { return usage(2) }
        return dkl_egress_main(rest[0], rest.count == 2 ? rest[1] : nil)
    case "__gpu":
        guard rest.count == 2 else { return usage(2) }
        return dkl_gpu_renderer_main(rest[0], rest[1])
    case "__monitor":  // a container's monitor, started by the server (API/Monitor.swift)
        guard rest.count == 1 else { return usage(2) }
        return Serve.monitor(rest[0])
    case "version", "--version":
        print("dockless \(version)")
        return 0
    case "help", "--help", "-h": return usage(0)
    default: return usage(2)
    }
}

exit(dispatch(CommandLine.arguments))

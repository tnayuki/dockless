// dockless: the dockless command line. The engine (libdockless, C) runs a container; this decides which.
import CDockless
import DklCore
import Foundation

let version = "0.3.1"

func usage(_ code: Int32) -> Int32 {
    warn(
        """
        dockless \(version): Linux arm64 containers on macOS, each in a VM with no kernel: dockless is their kernel

        Docker's own tools (docker, docker compose, devcontainers, Testcontainers) run containers on dockless
        through the Docker Engine API it serves:

          dockless service install          dockless serve, started by launchd when a client connects to
                                       ~/.dockless/docker.sock, ended when idle (uninstall, status)
          dockless serve [--socket PATH] [--idle SECONDS]
                                       the server in the foreground
          dockless run [-t] [options] ROOTFS_DIR PATH [ARGS...]
                                       the engine, on a root directory (what each container runs)
          dockless build [-t TAG] [-f Dockerfile] [--build-arg K=V]... [--secret id=ID,src=PATH|env=VAR]...
                    [--target STAGE] [--no-cache] CONTEXT
                                       the builder docker build uses
          dockless unsupported [--json] CONTAINER
                                       what the container asked for that dockless lacks or only
                                       approximates: its results may not be Linux's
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
    case "build": return command(1) { try Build.main(rest) }
    case "serve": return command(1) { try Serve.main(rest) }
    case "service": return command(1) { try Service.main(rest) }
    case "unsupported": return command(1) { try Unsupported.main(rest) }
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

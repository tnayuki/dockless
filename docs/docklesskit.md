# Run a container from a Swift app

Add the [`DocklessKit` product](../Package.swift) to your app to run a Linux
program without starting the Docker API server. Each container runs in a
separate engine process. SwiftPM links [FEXCore](x86.md) for x86 programs.

The app can use its own executable as the engine. Sign it with the
[`com.apple.security.hypervisor` entitlement](../signing/dockless.entitlements).
Call `Engine.runIfInvoked()` before starting threads or AppKit. The engine
installs its own sandbox, so `Container.start` rejects a sandboxed parent app.

## Import a root filesystem and run a command

Place a trusted `rootfs.tar.gz` in the working directory. The archive must
contain `/bin/uname`. Pass the SHA-256 digest of the **uncompressed tar**
as the only argument. Use 64 lowercase hex characters without a prefix.

```swift
import DocklessKit
import Foundation

Engine.runIfInvoked()

guard CommandLine.arguments.count == 2 else {
    throw DocklessError("Expected the root filesystem diff ID")
}
let digest = CommandLine.arguments[1]
let image = "store/chains/\(digest)"
for directory in ["store/chains", "store/upper"] {
    try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
}
try Layers.importLayer(parent: nil, blob: "rootfs.tar.gz", diffID: digest, out: image)

let config = Configuration(root: "store/upper", image: image, command: ["/bin/uname", "-m"])
let container = try Container.start(config)
FileHandle.standardOutput.write(container.output.readDataToEndOfFile())
exit(container.waitUntilExit())
```

The image is read-only. The container writes changes to `store/upper`. To mount a
project, declare `config` with `var` and set
`config.mounts = [.init(host: projectDir, guest: "/project")]` before starting.

## Name stores

A name store keeps Linux names, owners and modes in SQLite, so names that differ only in
case stay apart. [Storage](storage.md) describes the layout.
`Layers.createStore(path)` makes one for a container's root and
`Layers.createStore(path, dev: false)` an empty one to mount as a volume. The parent
directory must exist. `Layers.isStore(path)` tells a store from an ordinary directory. A
store works as a root only with an `image`, and as a mount only in a container whose root
is a store.

A new volume belongs to root with mode 755. If the container runs as another user, give the
volume to that user before starting, or the program cannot write to it:

```swift
guard Layers.createStore(volume, dev: false),
    Layers.setRoot(volume, uid: 1000, gid: 1000)
else { throw DocklessError("Cannot make \(volume)") }
```

An ordinary directory in `mounts` needs no such step. Whoever asks sees its files as their own.

## Run a command in a running container

```swift
let command = try container.exec(["/bin/ls", "-l", "/project"])
FileHandle.standardOutput.write(command.output.readDataToEndOfFile())
let status = command.waitUntilExit()
```

The command gets the container's environment, user and working directory. To change them, or
to give the command input or a terminal, edit `container.execConfiguration(command)` and pass
it to `Exec.start`. Another process of the same Mac user, such as a command line tool beside
the app, can use `ExecConfiguration(root:command:)` with the running container's `root`.
Set its `engine` if the tool is not an engine itself. The working directory must exist.

Commands find the container by its root, so run one container at a time on a root. With two,
commands reach only the one started last.

An `Exec` has the same streams, `signal(_:)` and waits as a `Container`. Its status is 127 for
a missing command, 126 if no running container on that root accepts commands (after 5
seconds of retries) and 137 if the container ends first. [exec](exec.md) has the design.

## GPU

Set `config.gpu` to the directory with `libgfxstream_backend.dylib` and
`libvulkan_kosmickrisp.dylib`. The [GPU document](gpu.md) covers building them and the driver
the image needs. `Container.start` then waits for the renderer. If the renderer does not
start within 25 seconds, `start` ends the engine and throws `GPU renderer failed to start`.

## Streams, signals and limits

[`Container`](../Sources/DocklessKit/Container.swift) exposes standard streams,
`signal(_:)` and synchronous or asynchronous waits. For commands that can produce
substantial output, drain stdout and stderr concurrently. Listening sockets use
the Mac's loopback interface. The engine raises its own soft limit on open files, which is
256 for apps started by launchd, to the most the Mac allows. Registry pulls and [builds](builds.md) require
the server.

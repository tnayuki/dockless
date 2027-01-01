# How dockless works

Each container has its own Hypervisor.framework VM. The VM runs Linux user programs
without a Linux kernel. A macOS process, the engine, handles the programs' system
calls and page faults. This lets a container start without booting a guest OS,
use files directly on the Mac and release its memory when it exits.

The [Buildx docker-container driver](buildkit-native.md) uses the same engine for the
BuildKit daemon and its child processes. Linux mount operations, namespaces and
cgroup files are implemented in CDockless.

## From a Docker command to a process

1. The Docker CLI connects to `~/.dockless/docker.sock`. With the
   [service installed](../README.md#install), launchd starts `dockless serve`
   on demand. The [server](../Sources/DklCore/API) handles the Docker Engine API,
   pulls and [builds](builds.md).
2. Each container has a monitor in a separate session. It starts the engine,
   records logs and state, applies the restart policy and runs health checks.
   Before launching it, the server watches the container directory with kqueue.
   The monitor replaces `state.json` on success or failure. The server checks
   the generation on each change, releasing its lock while it waits. If the
   directory goes away, it can still see an auto-removed container's record disappear.
   On a failed first start, the server removes the container after reading the
   error. After a successful start, the monitor handles automatic removal.
   The server can exit when idle and reconnect to the monitor later.
   Docker's events go into [a log](#events) that both write.
3. The engine runs the first process. It also creates processes for
   [`docker exec` and health checks](exec.md). They share the container's
   process IDs, sockets, eventfds and futexes. A client passes the command and
   standard streams over a Unix socket, forwards signals and returns the exit code.

### Events

`docker events` reads [a log on disk](../Sources/DklCore/API/Events.swift), `api/events` in the data
directory, so that `--since` also tells what happened while no server ran. Whoever does a thing writes its
event, once: a container's monitor its starts, ends, health and automatic removal, an exec's monitor the
exec's end, the server everything else. Of two that remove a container at once, `docker rm -f` and an
automatic removal, the one that took its record tells it.

The server passes on nothing of its own. A `/events` request reads the log from its oldest event
(from its end without `since` and `until`), then follows it with kqueue, so there is no seam between past
and live events where one could be lost or told twice. Past events are sorted by `timeNano`, in case the
Mac's clock was set back.

An event is one line, written with one `write` under a `flock`. The state it tells of is saved under the same
lock: a client that saw a container running finds its start in the log. A writer that dies leaves at most one
line cut off, which the next writer ends and readers skip. Nothing is synced, so a Mac that loses power
can lose its last events. A monitor killed with SIGKILL writes no `die`.

The log is made of numbered files of up to 1 MiB, of which the last two are kept: a few thousand events of the
usual size. A client that falls so far behind that a file it had not read is gone is disconnected.

## Running Linux programs

- **CPU.** [Arm64 code](vcpu.md) runs directly at EL0. The guest's EL1 exception
  vectors return control to the engine. [FEXCore](x86.md) translates 64-bit
  and 32-bit x86 programs. Each guest thread has a host thread. When vCPUs
  run short, threads blocked in system calls give theirs back, so the number
  of threads can exceed the VM's limit of 64 vCPUs.
- **Memory.** [Page tables](memory.md) cover a sparse 48-bit address space with
  4 KiB guest pages. The engine allocates 16 KiB chunks from a 16 GiB region
  for resident memory and page tables. It pins memory during bulk I/O.
  Private chunks use copy-on-write across `fork`. Shared anonymous mappings,
  files and SysV segments share backing objects.
- **Processes.** The [engine](../Sources/CDockless/vm) manages guest threads,
  processes, signals, timers, job control, file descriptors and `/proc`.
  The generated files in `/proc` have their own filesystem device number,
  so a walk of the root with `find / -xdev` skips the changing process tree.
  `statfs` gives `/proc` its Linux type, by which systemd tells that it is mounted.
  Its root also has Linux's reserved procfs inode number 1. `statx` reports
  the mount ID used by `mountinfo` and `fdinfo`.
  Following a link out of `/proc` gives the target's device number.
  `/sys/fs/cgroup` is a [cgroup v2 mount](../Sources/CDockless/sys/cgroup.c), read-only for ordinary
  containers. A container explicitly given `CAP_SYS_ADMIN` can create child cgroups, move guest processes
  and delegate the `pids` controller. Membership is inherited by fork and exposed in `/proc/<pid>/cgroup`.
  A cgroup namespace sets the root of that view and newly mounted cgroup2 filesystems. A mount retains its
  source cgroup until it and descriptors opened through it are released. The engine enforces hierarchical
  process and thread count limits, tracks controller delegation and implements `cgroup.kill`.
  CPU and memory accounting covers the entire container, so nested CPU and memory limits are unavailable.
  The monitor holds the [limits](usage.md#cpu-and-memory-limits) and
  shows them, with its throttle counters, in a file mapped afresh for each run, which the engine reads
  (and can write: the monitor never takes a limit back from it). The memory limit is the guest's RAM:
  the engine holds itself to it when it hands out 16 KiB chunks, and an allocation over it ends the
  container with the out-of-memory mark in the file. The monitor kills the engine's group only when
  its macOS footprint passes the limit by 256 MiB more. The CPU quota the
  [engine](../Sources/CDockless/vm/cpu_quota.c) keeps too: one thread looks at the CPU time of the whole
  engine, next when what is left of the period's quota could be spent at the earliest, and not at all while
  no guest thread runs. Once it is spent, every vCPU is kicked out of guest code and the guest's threads
  wait to go back in until the next period (a signal is taken meanwhile), while the engine's own go on. The monitor looks about once a
  second, and stops with `SIGSTOP` an engine that uses half more than the quota and a fifth of a CPU:
  one that no longer holds its guest. That ending leaves a user-paused container paused.
  The [live cgroup files](../Sources/CDockless/vm/cgroup.c) include `cpu.max`, `cpu.stat`,
  `memory.max`, `memory.current`, `pids.current` and the process lists.
  CPU time and memory are the engine process's. A mount of the container's own at that path covers the view. Faults
  can reach programs as signals, which matters for JITs and CPU feature probes.
  [Record locks and `flock`](../Sources/CDockless/vm/reclock.c) are the engine's
  own, so a container's processes exclude each other as on Linux, and a host
  lock per file shows them to [other processes](usage.md#shared-files).
  [`ptrace`](../Sources/CDockless/vm/ptrace.c) stops a tracee on its own host
  thread: it gives its vCPU up, publishes its registers and waits. The tracer
  only reads and sets that state, under the process lock; what it wrote the
  tracee takes over itself as it goes on, a system call's number, arguments and
  result included. An arm64 single step is the CPU's own (`MDSCR_EL1.SS`), and
  in the translator a block of one instruction; an x86 one is
  [FEX's block of one](x86.md#calls-into-the-engine). Debug registers are the
  CPU's too (`MDSCR_EL1.MDE`). The translator ends its blocks before a breakpoint
  and keeps pages with a watched byte out of its TLB, so that every access to
  them reaches the host, which checks it; x86 programs are
  [in between](x86.md#calls-into-the-engine).
  A [terminal](../Sources/CDockless/vm/tty.c) uses the Mac's line discipline
  and guest process groups and sessions. So do the pseudo-terminals programs
  open with `/dev/ptmx`: each is one of the Mac's, whose signals, hangups and
  `/dev/pts` name, owner and mode are the engine's. That same table supplies the
  live names in `/dev/pts` and the controlling terminal and foreground process
  group in `/proc/<pid>/stat`. The engine checks the caller's group on a read
  and, with `TOSTOP`, on a write. The sandbox lets the engine
  use the ones it made, not the Mac's other terminals. A [vDSO](vdso.md) answers the time
  calls of arm64 and x86 programs from a data page, without a system call.
- **System calls.** The [system call layer](../Sources/CDockless/sys) converts
  Linux errors, flags, signals and structures. It implements epoll with kqueue,
  eventfd with a pipe, timerfd with dispatch timers and inotify with the
  engine's own events and, for the Mac's changes, FSEvents.
  This is how a container can see edits to a project on the Mac. `O_ASYNC`
  [watches](../Sources/CDockless/vm/fasync.c) its descriptors with one kqueue and
  signals the owner `F_SETOWN` gave, kept as guest ids, whoever wrote the input.
  A [pidfd](../Sources/CDockless/vm/pidfd.c) keeps the identity of the process or
  thread it was opened for. `PIDFD_GET_INFO` can return its wait status even
  after the process has been reaped. `pidfd_getfd` shares a target descriptor
  with a caller that has ptrace attach access to it. A sealed memfd can be
  executed through its procfs link, and the executable remains available
  through `/proc/<pid>/exe` after its close-on-exec descriptor is closed.
  When the program comes from an image layer, the loader retains the image
  descriptor. Reading the running executable through procfs leaves the
  container's writable layer empty until an operation changes the file.

An anonymous pipe starts with 64 KiB. `F_SETPIPE_SZ` can grow one made by
the guest up to the 1 MiB in `/proc/sys/fs/pipe-max-size`. The [queue used
by tee](../Sources/CDockless/sys/tee.c) holds the extra bytes, leaving a byte
in an empty host pipe to wake readers. A read merges any bytes already in the
host pipe in order. A guest pipe's readers wait outside the queue lock,
then check and take bytes under that lock, including during a resize. For
pipe and socket input, `splice` waits for data before reserving space and
returns any unused space after a nonblocking read. The engine tracks
the pipe across descriptor passing and the close of either end. Pipes to host
processes keep their host capacity. For an edge-triggered pipe
read, [epoll](../Sources/CDockless/sys/event.c) tracks how many announced bytes
are still unread. Reading only part of them leaves the edge consumed. Exclusive
registrations for that pipe share the announcement. Pipe edges and one-shot
registrations have a new kqueue token each time they are armed, even when
their user data stays the same. A one-shot event consumes the read and write
filters together.
For named FIFO readers, `FIONREAD` supplies the byte count because Darwin's
`st_size` is zero. When the last writer of a container-private FIFO closes,
epoll also queues a kqueue user event for a hangup; Darwin's FIFO filter would
otherwise miss the transition to EOF. Local queued descriptor rights retain
an open writer until they are received or discarded.

For `IPV6_ADDRFORM` on a connected IPv4-mapped socket, the engine retains the
host connection and translates the addresses and socket family seen by the guest.
Disconnecting with `AF_UNSPEC` replaces the TCP or UDP socket with an IPv4
socket at the same host descriptor. The engine resets the old TCP connection,
restores socket options and an explicitly bound port, and reinstalls the
epoll and signal-driven I/O filters.

### A unix socket's peer

macOS forgets a stream socket's peer once the other end closes, where Linux still answers
`SO_PEERCRED` and `getpeername`. The [engine](../Sources/CDockless/vm/peercred.c) notes both the
credentials and the name at the connect, the accept or the `socketpair`, under the socket itself, so a
duplicate, a child's descriptor and one received by `SCM_RIGHTS` have them too. The notes are the
engine's own: a socket passed to another container loses them.

### Sockets passed between processes

macOS shuts down a TCP, UDP or unix socket that only an undelivered `SCM_RIGHTS` message holds
whenever some process on the Mac closes a unix socket with descriptors in its queue. A server that
passes a connection to a worker and closes its own copy would lose the connection.
The [engine](../Sources/CDockless/sys/inflight.c) therefore keeps a duplicate of each socket a
message carries. It adds the reading end of a pipe to the message as a receipt, which the receiving
engine takes off, and closes the duplicates once that end is closed: at the receipt of the message,
or when the kernel drops it with its queue.

On connected Unix sockets within an engine, the same receipt keeps references to
guest mounts and private FIFO writers alive. The receiver inherits the mount
identity and its restrictions even if the sender closed the file or detached the
mount before receipt. A guest mount belongs to one engine. Sending a descriptor
opened through it to a different engine or an explicitly addressed datagram
destination returns `EOPNOTSUPP`.

Two cases are left as macOS has them. A socket sent to a Mac program is not held, as the program
would see the receipt. Neither is a socket sent into its own queue, which would never go. Sockets
that wait in each other's queues in a longer cycle stay open until the container ends.

A `recvmsg` with `MSG_PEEK` brings no descriptors, because macOS does not give them to a peek. It
sets `MSG_CTRUNC` instead.

### Network counters

For [`docker stats`](usage.md#stats), the [engine](../Sources/CDockless/sys/netcount.c)
counts what the container's sockets send and receive over `eth0` in `net-counts`, a page in the
container's directory that both sides open: the engine maps it, and the server reads it.
An engine makes the file anew as it starts and puts its pid in it, so the server does not take
an ended engine's numbers for the next one's.

A send or receive looks its descriptor up in a table of bytes, then makes two relaxed atomic
additions in the slot of the CPU it runs on, so it takes no lock and makes no system call.
The byte is set when the socket connects or is accepted, because on the Mac every container
is on 127.0.0.1 and a peer's address does not say whose it is. Connections of the container
with itself are noted by their port before they connect, and the accepting side looks for the note.
The socket carries the answer in an option (`SO_DEBUG`) when `SCM_RIGHTS` takes it elsewhere.
Only a datagram socket without a peer has the address of each datagram checked.

## Files and images

The [image store](storage.md) reads each layer's tar stream on pull. It stores file
contents once per layer and maps an index of the tree up to each layer. An open
image file can refer to a byte range in a layer instead of a separate host file
descriptor. The engine maps layer data read-only into guest memory as needed.
Executables and libraries can share the same pages across containers through the
Mac's page cache. ELF files and files of at least 1 MiB get their own 16 KiB pages.

Each container has a writable directory over its image. The first write or
metadata change copies an image entry into that directory. An `O_PATH` descriptor
for a FIFO in a name store retains its inode via a private hardlink without
opening a reader or writer. A whiteout hides a deleted entry. Bind mounts use the original Mac files. A mount's source can hold
the container's own root, as `-v ~:/home/me` does. A root file then has two guest
paths: the engine reports the one it was reached by, or the root's when it does
not know, and the mount's read-only option applies only through the mount. See
[shared files](usage.md#shared-files) for visibility across mappings and hosts.

Outside the image index, the engine checks path components for symlinks. It caches
verified directories in roots only dockless changes until a removal or rename.
It also caches whether a file has dockless attributes against its change time.
A concurrent directory swap during attribute lookup can make a file show the
Mac's owner and mode until the file's change time advances.

A process can have a root of its own (`chroot`,
[chroot.c](../Sources/CDockless/sys/chroot.c)). Its calls' paths are made paths
of the container's tree as they come in, walked a name at a time as Linux walks
them: links are followed and `..` is held at the root, so nothing further in
knows of it. The paths a call answers with have the root taken off. Finished
walks are remembered until an owner, a mode or a name changes. As on Linux, a
working directory or a descriptor left outside the root still leads out of it.

### Guest mount descriptors

The guest mount table is shared by the legacy mount calls and the modern mount
API ([guestmount.c](../Sources/CDockless/sys/guestmount.c)). `fsopen` creates a
filesystem context, `fsconfig` collects parameters and creates its backing
filesystem, and `fsmount` returns an `O_PATH` descriptor for a detached mount.
Overlay contexts accept `FSCONFIG_SET_FD` for `lowerdir+`, `datadir+`, `upperdir` and
`workdir`. The context keeps its own directory references until creation and
checks that each still resolves to the same object and mount through the
caller's root. The overlay backend retains its checked directory names, so
detached, out-of-root or stale layer paths cannot be supplied by descriptor.
`open_tree` can open a mounted path or clone it, including visible guest
submounts when `AT_RECURSIVE` is given. A detached tree has a private logical
root that is reachable through its file descriptors. `move_mount` changes the
root's guest path and attaches the tree, retaining its mount IDs and the
references already opened inside it. Closing the filesystem context does not
close the mount, and duplicating or inheriting a descriptor retains its mount.

`mount_setattr` changes read-only, nosuid, nodev, noexec, atime and nosymfollow
mount attributes. Recursive updates check the affected guest mount tree for
writable descriptors and shared writable mappings before applying any changes.
`fspick` opens a context for an existing guest mount. Reconfiguration supports
mount attributes, while filesystem-specific reconfiguration such as changing the
size of an existing tmpfs is not implemented.

A shared mount joins a peer group. Cloning a mount namespace or an attached bind
retains the group's identity, while a slave mount receives events from its master
without sending events back. Mount and unmount events fan out through the group
and its descendant slave groups using the corresponding path in each backing
tree. The engine constructs all propagated mount replicas before publishing them.
`mount`, `mount_setattr` and `/proc/self/mountinfo` share these propagation states.
An unbindable mount cannot be a bind source, and its subtree is omitted by a
recursive bind. Startup mounts retain their original backing and mount IDs while
acquiring propagation state. Propagated events reach peers that can be resolved
in the mount table. The engine cannot independently address a peer hidden
behind an unrelated overmount.

[ID mappings](idmapped-mounts.md) apply to a detached bind clone of an ordinary guest
filesystem, including tmpfs. The mount retains its user namespace's UID and GID
mapping, and binds, namespace copies and propagated replicas preserve that
mapping. Guest permission checks and ownership operations interpret the file's
stored IDs through the mapping. An attached mount or a previously ID-mapped
mount cannot acquire a different mapping, and synthetic filesystems and guest
OverlayFS mounts are excluded.

New mount operations use the existing guest path walk, descriptor table, and
capability checks. They use the same backing filesystems as traditional mounts,
including tmpfs, procfs and a guest-created overlay. Atime attributes are
recorded as mount attributes, with timestamp behavior supplied by the backing
filesystem. Per-descriptor attribute changes apply to guest-created mounts.
The root and host mounts configured at container startup participate in
propagation but continue to use the engine's existing path and permission
mechanisms for their other attributes.

## Security

**Run only trusted images and builds.** dockless is experimental and unaudited.
Its processes run with your macOS account's rights. The Docker socket has mode
`0600`. Anyone who can connect to it can run commands as you. Even a socket
mounted read-only still accepts connections.

- Guest memory belongs to the VM. The engine handles Linux calls in user space,
  checking file descriptors, address ranges and buffers. It resolves paths
  inside the container root and rejects unexpected symlinks during host operations.
  See the [boundary tests](../Tests/IntegrationTests/Guest/boundary.c).
  With the [translator](usage.md#without-hypervisorframework), guest code runs in
  the engine's own process instead, kept to its memory by the translated code's
  checks alone: a translator bug is a way into the engine's rights, which the
  Seatbelt profile below still bounds.
- Before running guest code, the engine enters a Seatbelt profile. It allows
  the container root, bind mounts with their requested permissions, the network
  directory, private scratch space and read-only system libraries, and POSIX
  shared memory only by the names of its own root's and volumes' caches (no
  SysV IPC on the Mac). It allows execution of dockless itself, and code made at
  run time only in the translator mode, for its own translations. If the profile cannot be installed in full,
  startup fails. The [GPU](gpu.md) and [audio](audio.md) helpers run outside
  this profile.
- The engine allows Unix sockets in the root and bind mounts. A container can
  make outgoing IP connections, including to the Mac at `10.89.255.254`.
  Inbound connections are limited to loopback, except to a port published with
  `-p 0.0.0.0:...`, for which the profile opens that one port on every address.
- Containers reach each other only on a network they share, by address too. They
  connect through the Mac's loopback, and a Seatbelt rule cannot name one address,
  so the [engine](../Sources/CDockless/sys/net.c) checks each destination and answers
  `ENETUNREACH` for a container on another network. The server writes the addresses
  a container may reach to `net/api/reach/ADDRESS`. The engine keeps the list in
  memory and checks the file for changes at each connection, and at most ten times
  a second for datagrams. Containers that share an address
  (`--network container:NAME`) share its file. Through `10.89.255.254`, the engine
  refuses Mac ports that are another container's unpublished sockets. The guest
  cannot change the list, as root or with `--privileged`, but a guest that took
  over its engine could reach every container.
- A container on `--network none`, or on `--internal` networks alone, is kept in.
  Its Seatbelt profile allows IP connections to loopback only, and the engine
  answers `ENETUNREACH` for the Mac too. A datagram to loopback goes only to a port
  that the network's records and the port's owner show to be a container's. The guest cannot change
  the profile, as root or with `--privileged`. A guest that took over
  its engine could still reach the Mac's loopback, but not the outside.
  A Unix socket mounted into the container, such as the Docker socket, is a way out.
- A container whose networks all [list what they allow](usage.md#allowing-only-some-hosts)
  is kept in the same way. Its engine starts a [helper](../Sources/CDockless/egress.c)
  before entering the sandbox, and the helper decides and makes the outside connections. The rules are in
  `api/egress/CONTAINER`, which the engine's profile does not open, and the helper
  reads them again when they change.
  - The helper's name server, `10.89.255.253` to the guest, gives each allowed name an
    address of its own in `198.18.0.0/15`. The address a program connects to
    tells which name it meant, without reading TLS or HTTP. Other names do not exist,
    and nothing is looked up outside until a program connects, so queries carry no data out.
  - On `connect`, the engine tells the helper the socket's local port and destination,
    then connects the socket to the helper on loopback. The helper checks the rules, resolves the name
    and relays the data. It takes no connection the engine did not announce.
  - A name that resolves to a private, link-local or loopback address, or to one of the Mac's own,
    is not followed unless a rule allows that address.
  - It logs each connection and refusal to `egress.log` in the container's directory.
  - If the container joins an ordinary network while it runs, its engine's profile cannot open
    again. The server then writes rules that allow everything, and connections still go through the helper.
  - The helper parses the guest's DNS queries, so it runs in a Seatbelt profile that allows
    IP connections, the system resolver, reading the rules and writing the log. If the helper
    ends, the container reaches nothing outside.
- **No seccomp profile is applied by default.** Use
  `docker run --security-opt seccomp=FILE` to apply a Docker profile to a
  container and its execs. Programs can install their own filters through
  `seccomp` or `prctl`. User notification (`SCMP_ACT_NOTIFY`) is unsupported.
- Pulls check SHA-256 manifest, configuration and layer digests, including the
  uncompressed diff ID. The reader enforces descriptor sizes and rejects
  paths and whiteouts that escape the root. Device nodes remain guest entries.
  Registry traffic uses HTTPS, including redirects, with an HTTP fallback for
  loopback registries. Registry tokens stay with the original host.

## Performance

Image files use the shared index. Accessing a bind mount or a container's own
files also requires host filesystem calls. To measure the difference on your Mac,
run [`make bench`](../BUILDING.md#compatibility-and-benchmarks).

## Related work

[Noah](https://github.com/linux-noah/noah) ran Linux x86_64 programs on Intel Macs
using a Hypervisor.framework VM without a Linux kernel. WSL 1 and gVisor also
implement Linux system calls, in the Windows kernel and in user space on Linux
respectively. Docker Desktop, OrbStack, Colima and Apple's `container` run a Linux
kernel in a VM, which supports [workloads that need kernel features](usage.md#known-limitations).

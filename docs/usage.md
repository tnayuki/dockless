# Using dockless

Follow the [installation steps](../README.md#install) first. To check which engine the
Docker CLI is using, run `docker context show`. Use `docker context ls` to list your
contexts and `docker context use NAME` to switch back to another one.

## Docker plugins

The Homebrew cask includes the Docker CLI and Compose. For
[image builds](builds.md), install Buildx with `brew install docker-buildx`.
Check that Docker can find the plugins you need.

```sh
docker compose version
docker buildx version
```

If Docker can't find an installed Homebrew plugin, print the plugin directory.

```sh
printf '%s/lib/docker/cli-plugins\n' "$(brew --prefix)"
```

Add the printed path to the `cliPluginsExtraDirs` array in your Docker CLI
configuration (`~/.docker/config.json` by default). Keep any existing entries.

## Connecting clients

`dockless service install` lets launchd start the server on the first connection.
Check it with `dockless service status`. To run the server in the foreground
without installing the service, use `dockless serve`.

For tools that read Docker contexts, run `docker context use dockless` or set
`DOCKER_CONTEXT=dockless`. Many libraries, including Docker clients for Go,
Python and Node.js, look for `DOCKER_HOST` and otherwise try `/var/run/docker.sock`.
Set `DOCKER_HOST` in the environment of your IDE, application or test runner.

```sh
export DOCKER_HOST=unix://$HOME/.dockless/docker.sock
```

When switching back to another engine, unset any `DOCKER_HOST` or `DOCKER_CONTEXT`
override in that environment. Testcontainers can reach published ports at
`127.0.0.1`. Its Ryuk cleanup container connects through the mounted Docker socket.

For clients with a socket setting, use the path reported by `dockless service install`
or `dockless serve`. The default is `~/.dockless/docker.sock`.

## Running containers

Start PostgreSQL, then wait for it to finish initializing before running `docker exec`.

```sh
docker run -d --name db -e POSTGRES_PASSWORD=pw -p 15432:5432 postgres:17-alpine
docker exec -it db psql -U postgres
```

From the Mac, connect to `127.0.0.1:15432`. Other containers on the same network can use
`db:5432`. Each container has its own `localhost`. Use `host.docker.internal`
for services on the Mac.

- `-t` provides a terminal with job control, terminal settings and window resizing.
- `--init` or Compose's `init: true` runs the bundled `docker-init` (tini) as PID 1
  to reap orphaned processes. For a source install, [build it with Zig](../BUILDING.md#docker-init).
- `--gpus all` or `--device /dev/dri` enables the experimental [GPU](gpu.md).
  `--device /dev/snd` enables experimental [audio](audio.md), including microphone
  capture with macOS permission. Both helpers run outside the engine sandbox.
  Use them only with trusted images.

### Containers without outside access

```sh
docker run --network none IMAGE              # its own loopback only
docker network create --internal backend     # the containers on it, and nothing else
```

Such a container cannot reach the internet, your LAN, the Mac (`host.docker.internal`)
or containers on other networks, and its ports are not published. `docker build --network none`
and `RUN --network=none` do the same for build steps. A container that is also on
an ordinary network keeps that network's access.

- To give a running container outside access, stop it, `docker network connect` it and start
  it again. dockless refuses the connect while it runs.
- `docker network disconnect` stops new connections at once. Existing ones stay open, and
  the ports published at the start stay published until the container stops.

### Allowing only some hosts

Give a network a list of what its containers may reach outside. Everything else is refused.

```sh
docker network create \
  -o dockless.egress.allow='api.github.com,*.npmjs.org,db.example.com:5432' agent
docker run --rm -it --network agent IMAGE
```

In Compose, set it as a driver option.

```yaml
networks:
  agent:
    driver_opts:
      dockless.egress.allow: "api.github.com, *.npmjs.org"
```

Separate entries with commas or spaces.

| Entry | Allows |
|---|---|
| `example.com` | That name on ports 80 and 443 |
| `example.com:5432`, `example.com:*` | One port, or every port |
| `*.example.com` | The names below it, not `example.com` itself |
| `*` | Every name except the Mac's |
| `192.168.1.9:22`, `10.0.0.0/8:*` | IPv4 addresses, for programs that connect to an address and for names that resolve to a private one |
| `host.docker.internal:3000` | A service on the Mac |

Programs need no proxy settings. An allowed name resolves to an address in `198.18.0.0/15`
that stands for it. Containers on the network reach each other, and published ports work as usual.
A container on several such networks may use all their lists. Joining an ordinary network
too gives it full access.

- An allowed host can still receive anything the container sends it. Servers behind the
  same CDN may answer for other sites over a connection to an allowed name.
- Only TCP is supported. UDP, including QUIC, and `ping` are refused.
- The name server answers A queries. Programs that need SRV, TXT or MX records will not find them.
- dockless connects to the host after the program's own connect has succeeded. If the host
  cannot be reached, the program sees a connection reset.
- A container started with a list can join and leave other networks while it runs, and
  what it may reach changes at once. On an ordinary network it reaches everything outside except by UDP, until it is restarted.
  A container started without outside access must be stopped first.
- A container started on an ordinary network and a network with a list has full access and no use for the list.
  If it leaves the ordinary network while it runs, it reaches nothing outside, listed hosts included, until it is restarted.
- The lists do not apply to `docker build`.

See what a container connected to and what was refused, then change the list. Changes
apply to running containers at once. Connections already open stay open.

```sh
dockless egress log CONTAINER              # --refused: only what was refused
dockless egress list agent
dockless egress allow agent pypi.org files.pythonhosted.org
dockless egress remove agent db.example.com:5432
```

To find out what a program needs, start with an empty list (`dockless.egress.allow=`) and
allow what the log shows. The log leaves out refused UDP, keeps the latest 4 to 8 MB and goes with the container.
A changed list is not written back to a Compose file.

### Platforms

dockless pulls OCI images with gzip or zstd layers. One tag can refer to several
platforms. With no explicit choice, dockless prefers `linux/arm64`, then
`linux/amd64`, then `linux/386` among the available images.

```sh
docker run --rm --platform linux/amd64 alpine:3.22 uname -m  # x86_64
docker run --rm --platform linux/386 alpine:3.22 uname -m    # i686
```

The [x86 translator](x86.md) can run a 32-bit binary inside an amd64 image if
the image has its interpreter and libraries. Repeated program launches and JIT
compilation can be slower on x86. Set-ID x86 programs run as their caller.

### Without Hypervisor.framework

Where there is no Hypervisor.framework (a macOS VM, a CI runner, a Mac without the
entitlement), dockless can run the containers' code through its own arm64-to-arm64
translator instead:

```sh
DOCKLESS_TRANSLATE=1 dockless serve             # every container this server starts
DOCKLESS_TRANSLATE=1 dockless service install   # launchd's server too
```

Programs see the same Linux, and x86 images run as before, with FEX ordering their
memory accesses itself. Code that is mostly memory accesses (an interpreter, a shell,
a JIT's compiler) runs about five to eight times slower than in a VM. System calls are faster, with no
VM to leave. SVE, SME, MTE and pointer authentication are not offered. The translator
is tested against the hardware with random instruction sequences ([vcpu.md](vcpu.md)).
Prefer the default wherever the hypervisor is available: see [Security](architecture.md#security).

### Files and volumes

`-v "$PWD:/app"` mounts the Mac directory directly. You can also mount a single
file or add `:ro` for read-only access. File watchers inside a container can
see edits made on the Mac. A new [named volume](storage.md#volumes-and-cache-mounts)
starts with the contents of the directory it covers and preserves Linux filenames.

The [data directory](storage.md#the-home-directory) defaults to `~/.dockless`.
Keep `DOCKLESS_HOME` short if you change it. macOS limits Unix socket paths to
104 bytes. Time Machine normally backs up named volumes, but dockless excludes
image data, container filesystems and build caches. Store persistent data in
volumes or bind mounts. Check a path's Time Machine status with `tmutil isexcluded PATH`.

### Docker API

The API supports container lifecycle operations, exec, attach, logs, wait, signals,
pause, [stats](#stats), restart policies, health checks, published ports,
networks, volumes, `docker cp`, image pulls, [Docker archive loading](buildkit-remote.md),
tagging and removal, `docker system df`,
BuildKit sessions and events. `docker events --since` also tells what happened while the server
was stopped, from [a log](architecture.md#events) of the last few thousand events. An image's size is the bytes of its layers' files, as in
Docker's classic image store. Docker's containerd image store also counts the compressed
layers. `RepoDigests` lists the digest that a pull or push recorded for each name. The [compatibility suite](../BUILDING.md#compatibility-and-benchmarks)
runs Docker's official tests for [popular images](../scripts/compat.sh), including
PostgreSQL, MySQL, Redis, Node.js and Python. It skips the registry push and pull
test because that test runs Docker itself inside a privileged container.

### CPU and memory limits

```sh
docker run -d --name limited --cpus=0.5 --memory=256m alpine:3.22 sleep 300
docker exec limited cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max
docker update --cpus=1 --memory=384m limited
docker rm -f limited
```

Compose's `cpus` and `mem_limit` set the same limits. They cover all the processes in
the engine, including health checks and commands started by `docker exec`. Changes
take effect while the container runs and persist across restarts.

- `--cpus=0.5` gives the engine 50 ms of CPU time per 100 ms of elapsed time. Two busy
  threads can spend it in 25 ms. Alternatively, use `--cpu-period` and `--cpu-quota` in
  microseconds. Set the quota to `-1` to remove it. CPU time of the engine's own counts
  too, and a system call under way is not cut short: what goes over the quota is taken from the
  next periods. While throttled, the container's programs wait and the engine still carries its
  connections.
- `--memory` limits the guest's RAM. What the engine needs on top of it (some 15 to 25 MiB,
  more with the translator's code) is not counted, up to 256 MiB more; past that the container
  is killed too. When the guest runs out of memory, the whole container exits with code 137
  (not only the process that asked, as Linux's OOM killer would) and `docker inspect` reports
  `State.OOMKilled`. Lowering the limit below current usage ends the container at its next
  allocation. The guest RAM ceiling remains 16 GiB.
- These controls apply to containers started through the Docker API. The CPU time and memory
  of separate host helpers such as the GPU renderer are not counted. The root cgroup files report the CPU quota
  and memory limit, including changes made by `docker update`.

### Stats

`docker stats` shows the numbers of the container's engine process, which runs its execs too.
They start at 0 again when the container restarts, as in Docker.

- Block I/O is what macOS read from and wrote to the disk for the container. Data already in the
  Mac's file cache costs no read, and a write counts when it goes to the disk.
- Network I/O is what TCP, UDP and ICMP sockets sent and received over `eth0`: to and from other containers,
  the Mac, the outside, and clients of published ports. Traffic over the container's own loopback or to its
  own address does not count, nor do Unix sockets.
- Network bytes are payload, without headers. A datagram is one packet, and a TCP call one packet for each
  64 KiB begun, because macOS does not say how it cut the stream.
- When containers share a network (`--network container:NAME`), each shows its own traffic, not the sum.
  A connection between the two over their shared loopback counts at the accepting end.

## Checking a result

A program can finish successfully even if dockless approximated a Linux operation.
Before removing a container, check what its processes and execs asked for.

```sh
dockless unsupported db
docker inspect -f '{{json .Dockless.Unsupported}}' db
```

The report lists unsupported system calls, ioctl and fcntl requests, prctl options,
socket options and some shared mappings. An empty list means there were no recorded
requests. Common probes with fallbacks, such as testing for io_uring before using
epoll, are omitted. Builds print warnings after the affected `RUN` step.

## Known limitations

- Use [trusted images](architecture.md#security). The `--privileged` flag grants guest
  capabilities. With `CAP_SYS_ADMIN`, programs can mount filesystems within the guest,
  create mount, UTS, IPC, PID and cgroup namespaces and manage child cgroups with
  the `pids` controller. See [guest OverlayFS](storage.md#guest-overlayfs) and
  [guest mount descriptors](architecture.md#guest-mount-descriptors) for the supported
  mount options. [User namespaces](idmapped-mounts.md) support UID and GID
  maps for bind mounts. Nested user namespaces and namespace-scoped capabilities
  are unavailable. Network and time namespaces, iptables, FUSE, raw sockets
  and io_uring remain unsupported.
- The Docker API does not support CPU affinity (`--cpuset-cpus`), CPU shares,
  memory reservations, swap limits or `--pids-limit`. See
  [CPU and memory limits](#cpu-and-memory-limits) for supported options.
- `ptrace` covers what `strace`, LeakSanitizer and `gdb` use: stops, system call
  tracing, events, reading and writing registers and memory, single-step, and
  hardware breakpoints and watchpoints. A watchpoint does not see what a system
  call reads or writes.
- macOS allows 128 VMs shared across hypervisor users. In practice, plan for
  about a hundred simultaneous containers at most.
- Docker networks control which names and aliases appear in each container's
  `/etc/hosts`, and which containers it reaches. All addresses are in `10.89.0.0/16`. A container
  on another network gets `ENETUNREACH`, where Docker drops the packets. The resolver uses the Mac's IPv4 name servers or public
  fallbacks. A file bind-mounted on `/etc/resolv.conf` or `/etc/hosts` replaces
  the generated one, as in Docker.
- Published ports listen on loopback, unlike Docker's. `-p 0.0.0.0:8080:80` opens one to other machines
  (TCP over IPv4; macOS may ask whether to accept incoming connections). Other addresses in `-p` are ignored.
  `docker ps` and `docker port` show where a port really listens. A container port is published at one host
  port: of several, only one listens.
- [Image builds](builds.md) use the built-in worker with the `docker` and `remote`
  drivers. The experimental [`docker-container` driver](buildkit-native.md) has
  its own cache and requires a privileged builder container.

### File permissions

Container root maps to your macOS account. Guest permissions include Linux user and
group IDs, supplementary groups, mode bits, sticky and set-group-ID directories,
and capabilities selected with `--cap-add` and `--cap-drop`. Files you own in a bind
mount appear to be owned by whichever container user looks at them, as Docker Desktop
shows them: a dev container's `vscode` user can read and write your project, and root
sees the same files as root's. A `chown` inside the container is recorded and applies from
then on. dockless records guest ownership and modes separately when
needed so the Mac user can still access the files. Mac programs run outside these
guest permission checks. A directory mode change made on the Mac may take effect
inside the container only after a chmod, chown, rename or removal there.

Extended attributes behave as on Linux in the container's own files and volumes, and they are kept in
image layers. File capabilities set with `setcap` apply when the program runs, so
`setcap cap_net_raw+ep` lets a non-root user ping with a copy of busybox. A bind mount has none, as with
Docker Desktop (`EOPNOTSUPP`), so a program that needs them uses a volume. See
[Extended attributes](storage.md#extended-attributes).

### Shared files

Inside a container, `read`, `write` and a new private mapping see changes made
through `MAP_SHARED`. A private mapping's page already read in keeps what it had,
where Linux would show the change until the page is written. The Mac and other
containers may see the changes only after `msync` or `munmap`. A guest read can
flush mapped bytes to disk, overwriting a concurrent Mac edit to the same
bind-mounted range. Simultaneous operations on a shared file offset can apply a
write to the wrong offset in the mapping.

Record locks (`fcntl`'s POSIX and open file description locks) and `flock` behave
as on Linux between a container's processes. Other containers and Mac programs see
all of a container's locks on a regular file as locks of one process. There,
`fcntl` locks and `flock` conflict with each other, as macOS treats them, and
`F_GETLK` reports such a lock's process as pid 0. A write lock on a file the
container cannot open for writing, such as one in a read-only mount, appears to
them as a read lock, and a read lock on a file it cannot read as a write lock.
Locks on directories, devices and file systems without macOS locks stay inside
the container. A descriptor received through a Unix socket does not share the
sender's open file description locks or `flock`, and those locks end with a
file's last descriptor even while a shared mapping of it remains.

A lock on a read-only image file does not follow the file when a write copies it
into the container.

## Upgrading and uninstalling

After `brew upgrade`, the old server exits when it finishes handling requests.
The next connection starts the new version. Running containers continue.
Restart containers started before 0.4 to enable `docker exec`. Images and containers
created by 0.2 need to be pulled or built again after the 0.3 storage change.
[Volumes created before 0.4](storage.md#the-layout-before-040) stay in `~/.dockless/volumes`.

Use `dockless service uninstall` to remove the launch agent before a normal
`brew uninstall --cask dockless`. **Adding `--zap` also removes `~/.dockless`,
including named volumes.** Back up data you need first.

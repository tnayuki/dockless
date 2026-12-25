# exec

The design and protocol for `docker exec` and healthchecks (since 0.4.0). Items are marked
**Implemented** or **Planned**.
The [engine](../Sources/CDockless/vm/exec.c) and [client](../Sources/CDockless/client.c)
share the [message layouts](../Sources/CDockless/exec_protocol.h) and the
[code for sending and receiving them](../Sources/CDockless/exec_protocol.c).

## Overview

Each container has one engine (`dockless run`). All its guest processes are tasks in that
engine. An exec creates a new process in the engine, as runc creates one in the container's
namespaces.

```
docker CLI ─ API ─ dockless serve
                     │ exec monitor (dockless __monitor)
                     │   └ client: dockless run --exec ROOT ARGV
                     │        │ unix socket: first message + fd 0/1/2 (SCM_RIGHTS), then 8-byte records both ways
                     │ container monitor
                     │   └ engine: dockless run --accept-execs ... ROOT CMD
                     │        └ vm/exec.c: receive on the socket, create the process and wait for it to exit
```

- **Implemented** The exec shares the container's pid namespace, `/proc`, sockets, eventfds and
  futexes. An exec can see the container's processes with `ps` and signal them
  (`nginx -s reload`, `pg_ctl reload` and the like).
  The engine builds the `/proc` tree in a temporary directory on first use and removes it and
  the adjacent `-threads` directory on normal exit.
- **Implemented** Engines do not synchronize state. In 0.3.x an exec runs in a separate engine
  and the engines synchronize the pid table and other state through shared files (`vm/peers.c`).
  That mechanism is gone in 0.4.0.

## The socket

- **Implemented** An engine with `--accept-execs` creates a unix socket and listens on it before
  entering the sandbox. Its path is
  `<dockless private directory>/x.<64-bit FNV-1a of the root path in hex>`. The client computes
  the same path.
- **Implemented** Before bind the engine removes any socket a previous engine left behind (if
  killed, for instance). On normal exit it removes only the socket it created, checking dev and
  ino.
- **Implemented** The sandbox rules allow connections to this socket and reads and writes on
  `/dev/ttys[0-9]+` (exec terminals).
- **Implemented** The engine checks the peer with `getpeereid` and accepts only its own uid.
- **Implemented** One thread accepts connections. If it runs out of fds (EMFILE, ENFILE and the
  like), it waits 100 ms and continues. Each connection gets a thread with a 1 MB stack.

## Protocol

### First message (client → engine)

The header `struct dkl_xhdr { uint32_t magic, proto, len, pad; }` precedes `len` bytes of
fields. The first `sendmsg` of the header passes the client's fds 0, 1 and 2 with `SCM_RIGHTS`.

- `magic` is `0x786c6b64` ("dklx").
- `proto` is `DKL_EXEC_PROTO` (now 1). Increment it if any of the following changes.
- The fields are NUL-terminated strings in order.
  1. Flags. A `t` means a terminal (`-t`).
  2. ids. `ruid:euid:suid:rgid:egid:sgid` (as for `--ids`).
  3. Supplementary groups, comma-separated (as for `--groups`).
  4. Working directory. A leading `=` marks a guest path. Otherwise the client sends
     its host working directory if inside the root, or the root itself.
  5. argc.
  6. argc entries of argv.
  7. All remaining strings are environment variables (`KEY=VALUE`).
- On a magic mismatch the engine disconnects silently. On a proto mismatch it sends its own
  proto in a `'v'` record and disconnects. It also disconnects if it lacks any of the 3 fds or
  `len` exceeds 64 MB.

### Records (both ways)

`struct dkl_xrec { char op, pad[3]; int32_t v; }` (8 bytes).

Engine → client

| op | v | Meaning |
|---|---|---|
| `p` | pid | Process created (pid inside the container) |
| `x` | wait status | Process exited and the engine reaped it |
| `e` | exit code | Process creation failed (reason on the exec's stderr) |
| `v` | proto | Protocol version mismatch |

Client → engine (valid after `'p'` until the engine reaps the process)

| op | v | Meaning |
|---|---|---|
| `s` | signal (Linux number) | Send to the process (SI_USER, no sender pid, as from outside the container) |
| `f` | signal | Send to the foreground process group of the exec's terminal (SI_KERNEL, as from the terminal's line discipline) |
| `h` | 0 | Hang up the exec's terminal. Send SIGHUP and SIGCONT to the session leader and SIGHUP to the foreground group (as in Linux's `tty_vhangup`) |

### Client exit codes

| Case | Exit code |
|---|---|
| Receives `x` | As in the shell (exit value or 128 + signal number) |
| Receives `e` | Its value (below) |
| Receives `v` | 126 (reports the version mismatch and asks for a container restart) |
| Engine disappears after connection | 137 (as when a container stops and Docker kills the exec) |
| Cannot connect | 126 ("takes no execs", asks for a container restart). On ENOENT or ECONNREFUSED retries up to 100 times at 50 ms intervals (5 seconds) |

The values of `e` follow runc.

- 127 for a PATH lookup failure (`executable file not found in $PATH`), a missing file or a
  directory the process cannot traverse.
- 126 if permissions or format prevent execution, the container reaches its process limit or
  thread creation fails.

## How the engine creates a process

The first process and each exec share [process registration](../Sources/CDockless/vm/process.c)
and [program loading](../Sources/CDockless/vm/task.c).

- **Implemented** Program lookup. If `argv[0]` contains no `/`, the engine searches PATH from
  the supplied environment or Linux's default if absent. For both the first process and an exec,
  relative and empty PATH entries resolve from the process's guest working directory.
- **Implemented** Credentials. The engine starts with the container's initial credentials and
  applies the supplied ids and supplementary groups. It sets capabilities as for an exec with
  those ids (`ids_exec_caps`). It changes directory and checks execute permission as that user,
  as runc does after switching to the exec user.
- **Implemented** Working directory. The engine resolves the guest path before searching
  `PATH`. A missing directory or a non-directory component returns 127. Other failures return 126.
- **Implemented** Limits start at the container's initial values, as in runc. The 3 fds received
  go directly into slots 0, 1 and 2.
- **Implemented** One newly allocated number serves as pid, pgid and sid. The exec has its own
  session and no parent (ppid 0, as the container sees a runc exec). Init (pid 1) adopts any
  orphans the exec leaves behind.
- **Implemented** The engine attaches the address space to the process only after loading
  finishes so `/proc` readers never see a partial load. If thread creation fails, it cleans up
  as for a process killed by SIGKILL.
- **Implemented** The engine waits for the process, reaps it and sends the wait status in `'x'`.
  If the client goes away first, the process keeps running, as in Docker.

## The terminal (`docker exec -t`)

- **Implemented** If the client's fd 0 is a terminal (the monitor's pty), it becomes the exec's
  terminal. The engine enters it in the terminal table (`vm/tty.c`) under the lowest free number
  from 1 up. Number 0 is the container's own `-t` terminal.
- **Implemented** The guest sees `/dev/pts/N` (major 136, minor N). `/dev/tty` is the terminal
  of the caller's session. The exec process leads the session and its group is the terminal's
  foreground group. Job control (`TIOCSPGRP` and the like) operates on the table without
  reaching the host terminal. Termios and window size apply directly to the host pty.
- **Implemented** The terminal number becomes free when the last process in the session exits.
- **Implemented** The host pty's line discipline sends signals (^C, ^\, ^Z) and resize events to
  the client. The client forwards them with `'f'` (SIGWINCH only with a terminal). It forwards
  SIGHUP with `'h'`. Without a terminal it sends SIGINT, SIGQUIT, SIGTSTP and SIGHUP to the
  process with `'s'`.
- **Implemented** The client takes the terminal as its controlling terminal with `TIOCSCTTY` if
  it does not already have it. The monitor's `posix_spawn` (`SETSID` and a file action to open
  the pty) alone does not make it the controlling terminal. The container's own `-t`
  (`dkl_tty_open`) works the same way.
- **Implemented** As on Linux, pid 1 discards terminal signals for which it has no handler
  (`sig_task_ignored`).
- **Implemented** The client disables Darwin's status line (^T) and delayed suspend (^Y).

## Forwarding signals (client)

- **Implemented** The client ignores the signals it forwards (TERM, USR1, INT, QUIT, TSTP,
  WINCH, HUP, TTIN, TTOU) with SIG_IGN and receives them through dispatch signal sources
  (kqueue). This catches even SIGWINCH, ignored by default, and signals the kernel would
  discard. None of these signals kills or stops the client itself.
- **Implemented** Forwarding starts only after the client sends the whole first message. A
  record in the middle would corrupt it. The sources hold signals that arrive before then.
- **Implemented** SIGTERM becomes `'s'` 15 and SIGUSR1 becomes `'s'` 9 (SIGKILL to the process).
  The monitor uses SIGUSR1 because the client cannot forward a SIGKILL sent to it.

## The server (DklCore)

The monitor retries `waitpid` if a signal interrupts it. If it cannot get the exit status, it
logs an error and uses exit code 125 for the engine or an exec client. A healthcheck counts as
failed (-1).

- **Implemented** At container creation the server gives the engine `--accept-execs`.
- **Implemented** An exec starts with
  `dockless run --engine-pid PID --exec --ids U:U:U:G:G:G --groups ... ROOT CMD...`. The
  environment comes through the read end of a pipe made for each launch (`--env-fd 3`).
  The monitor passes the guest directory with `--workdir` for a name store and uses a host
  working directory for a legacy root. The exec monitor records the final state (exited,
  exit code and exit time) when the process exits. Like dockerd it waits only 2 more seconds for
  output, even if processes the exec leaves behind hold the output pipe or terminal open.
- **Implemented** Execs and healthchecks specify the engine's pid at startup. If the peer's pid
  differs, the client exits with 137 without handing the command to a restarted engine. Once
  connected, it learns of the engine's exit when the socket disconnects. Each monitor waits for
  its own client without searching host processes.
- **Implemented** A healthcheck runs as an exec. On timeout the monitor sends the client SIGTERM
  (SIGTERM to the process), after 10 seconds SIGUSR1 (SIGKILL to the process) and after 15
  seconds SIGKILL to the client itself. A timeout counts as failure even if the process later
  exits with 0. The output takes the form `Health check exceeded timeout (30s)`, as in Docker.
  The output reader thread stops 2 seconds after the process exits.
- **Implemented** `pause` need only stop the container's engine. The healthcheck process runs
  inside it too.
- **Implemented** Stats use only the engine's pid and its [network counters](architecture.md#network-counters), which include execs.

## DocklessKit

- **Implemented** `Container.start` gives the engine `--accept-execs`.
  [`Exec`](../Sources/DocklessKit/Container.swift) spawns the client with no monitor and passes
  the working directory with `--workdir` for every kind of root.
- **Implemented** The client accepts `--control-fd` as an engine does: a Linux signal number per
  line, sent on as `'s'`. Any of Linux's 64 signals can reach the process this way.

## Containers running under older engines

Engines from 0.3.x and earlier do not recognize `--accept-execs`. Their containers take no
execs.

- **Implemented** If the running container's monitor arguments lack `--accept-execs`, the server
  returns 409 (`... was started by an older dockless ... restart it to exec in it`).
- **Implemented** Used directly, the client also exits with 126 and asks for a restart if the
  socket is missing. A version mismatch gives 126 too (`'v'` above).

## Open issues

- **Planned** `Pid` in `ExecInspect` is currently the client's host pid. The container pid
  received in `'p'` goes unused.
- **Planned** End of output when using the client directly (`dockless run --exec`). Processes
  the exec leaves behind hold the caller's fds open, so the caller sees no EOF until they close.
  This affects only direct use. Through the API the monitor cuts off output after 2 seconds.
- **Planned** Connection retries. The 5 seconds of retries cover a race with engine startup but
  also cost 5 seconds when the engine is absent.
- **Planned** Increment `DKL_EXEC_PROTO` when the protocol changes. An old client with a new
  engine or the reverse gets a restart prompt through `'v'`.

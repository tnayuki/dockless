# Experimental Windows support

This support is experimental and may change or go away in any release. dockless provides no
Windows files: the images, pulled from their registry, bring them. Nothing here activates or
licenses Windows, and nothing here bypasses activation.

dockless pulls windows/amd64 images and runs them with `docker run`. Their x64 user mode (ntdll and
up, the image's own) is translated by FEXCore in dockless's engine, which answers the NT system
calls itself (`Sources/CDockless/nt`). (Windows container images are made for amd64 only, so there is
no arm64 Windows engine; the one dockless had, from zake, is gone.)

## Windows containers

dockless needs no Windows installation and no Windows license of its own to run them: an image
carries its whole user mode, and the engine stands in for the kernel. The images come with
Microsoft's license terms, which tie their use to a licensed Windows host; whether your use is
covered is yours to make sure of.

With the Docker CLI connected to dockless:

    docker pull --platform windows/amd64 mcr.microsoft.com/windows/nanoserver:ltsc2025
    docker run --rm --platform windows/amd64 mcr.microsoft.com/windows/nanoserver:ltsc2025 cmd /c ver

`--platform` may be left out when no Linux image has the name. What works:

- servercore's Windows PowerShell 5.1 (`powershell -NoProfile -Command ...`), single-threaded
  apartment (the default) or `-Mta`, on .NET Framework's CLR.
- `cmd.exe` and the image's console programs (`sort`, `findstr`, `reg`, `xcopy`, `tar`,
  `hostname`, `ipconfig`): `/c` commands, pipes between programs, redirection, files on C:,
  child processes, exit codes. `-i` gives the container's stdin (`cmd.exe` with no arguments reads
  commands from it).
- `--user` and the image's `USER`: `ContainerAdministrator`, what a container runs as without either (servercore),
  and `ContainerUser` (nanoserver's own). `docker exec -u` too.
- `-e`, `-w`, `--hostname` (the computer name the registry reports), `-d`, `docker logs`,
  `docker wait`, `docker stop`, `docker rm`, `--rm`. Signals (`docker stop`'s, `docker kill -s`'s and
  those `docker run` passes on) reach the program as console control events: SIGINT is Ctrl-C,
  SIGQUIT Ctrl-Break, SIGHUP the console closed and SIGTERM shutdown, so a program with no handler
  ends at once and one with a handler (PowerShell) handles it.
- The registry: changes last (on C:, so as long as the container does), and the image's layers'
  registry deltas apply, so an image built on Nano Server (`mcr.microsoft.com/dotnet/runtime`'s,
  whose `Path` is in its delta) runs as built. The environment is a logon's, from the registry.
- Outbound networking: TCP to the Mac's network, and host names resolved as the Mac resolves them
  (`curl http://example.com/`). HTTPS through Schannel (`curl https://...`, PowerShell's
  `Invoke-WebRequest`), roots the image lacks fetched by Windows as it fetches them, also from the
  container's first program (`docker run ... curl https://...`). UDP, `ping`.
- Docker networks: other containers by name, `host.docker.internal` for the Mac, `--network none` and
  `--internal` networks enforced as for [Linux containers](usage.md#containers-without-outside-access).
- Threads (each NT thread a thread of the engine), so programs that resolve names or wait on
  helper threads run, and the thread pool (worker factories, wait completion packets, timers).
- lsass and the service control manager, started with the container as Windows starts them, and the
  image's automatic services the SCM starts in their svchosts (RPCSS and DCOM's launcher among
  them, which COM needs).
- It also runs without Hypervisor.framework, with `DOCKLESS_TRANSLATE=1`.
- Bind mounts and volumes on C: (`-v /Users/me/src:C:\app`, `-v name:C:\data`, `:ro`, `--mount`), and
  `docker exec` (below).

What does not, yet: `docker cp`, tmpfs mounts, a terminal (`-t`), GUI programs, services that need
drivers or the network beyond the loopback (some fail to start, which the SCM logs and goes past), and
DiagTrack (telemetry), which fails fast as it starts (a `Windows hard error 0xd0000409` on stderr).
IIS (`mcr.microsoft.com/windows/servercore/iis`) serves pages through the engine's http.sys
(below): `docker run -d -p 8080:80` with its own entry point (ServiceMonitor), and the default site
answers at `http://localhost:8080/` (the first request takes some ten seconds, while WAS starts the
worker process). ASP.NET (`mcr.microsoft.com/dotnet/framework/aspnet`) compiles and runs its pages:
request bodies are read (with a length or chunked) and responses flushed in parts. HTTPS bindings
work (`New-IISSiteBinding`, `netsh http add sslcert`, HttpListener's `https://` prefixes), by address
or by name (SNI), with a certificate of the container's own LocalMachine store; they need
`make windows`. IIS takes up a binding, a `web.config` or a page changed while it runs, on the Mac in
a bind mount too (Directory changes, below). A worker process of IIS runs one request at a time, and a
slow page holds back the others: most likely (seen from outside only) as IIS asks for Windows's license policy
(`NtQuerySystemInformation(SystemPolicyInformation)`) as it sets up its requests, which dockless has no
answer to and makes none up for. More worker processes run more requests at once, as an application
pool's `maxProcesses` sets (`appcmd set apppool DefaultAppPool /processModel.maxProcesses:4`), each with
an application state and in-process sessions of its own. Not yet: client certificates, HTTP/2, and http.sys's
logging and response cache.

Creating, starting and removing containers refuses what a Windows container does not have
rather than ignoring it.

### Images

`dockless manifest` reads an image's manifest and config without downloading its layers.

    dockless manifest mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022 windows/amd64

An optional third argument selects an exact os.version. The command works with any OS/ARCH,
and it verifies the digests of the manifest and the config.

`docker pull --platform windows/amd64` reads each layer into the store Linux images use
(`layers/<diffID>` and `chains/<chainID>`, [storage.md](storage.md)) as it is downloaded, and the
compressed blob is not kept. A Windows layer's `Files/` becomes the tree (C:), with its whiteouts as a
Linux layer's; its `Hives/` (the registry deltas a Windows build writes) is kept beside, under
`windows/images/amd64/hives/<chainID>`; `UtilityVM/` (Hyper-V isolation's) is left out. A layer that
carries a hive as a delta whites out the hive file below it (`config/SOFTWARE` and the like,
servercore's update layer does): that whiteout is skipped, so the hive below stays for the delta to
be read over. Each layer's
uncompressed bytes are checked against its diff ID, and a reference (under
`windows/images/amd64/refs`) becomes visible only after every layer is in. `docker image inspect`
finds the image (without `--platform` too, when no Linux image has that name). Linux image listing,
removal and prune do not list these images; the layer sweep keeps their chains.

A container's C: is its image's top chain with a name store of its own over it, as a Linux
container's root. The image's files are read where their layer keeps them (an executable's data
page-aligned there, so it is mapped), and a file is copied up to the container's store when it is
written. Windows names are case-insensitive and the layers keep them as the image has them: a name
not found as given is looked up in its directory's listing.

### How it works

`docker run` starts the engine as for a Linux container, with `--windows`:

    dockless run --lower CHAIN --net DIR --ip IP --hosts FILE --windows C_DIR --cwd DIR --hostname NAME PROGRAM ARGS...

The engine finds the program as CreateProcess finds it (a bare name through the container's PATH,
`.exe` added). The engine maps the image's ntdll, the program and the API set schema, builds the PEB,
the TEB and the process parameters as the kernel lays them out, and starts the thread in
ntdll's `LdrInitializeThunk`. From there on, ntdll and everything above it is Windows' own x64
code, translated by FEXCore. A `syscall` leaves the translated code for the engine, which answers
it (`nt/syscall.c`): memory and sections (images mapped from their PE, `nt/memory.c`,
`nt/file.c`), files on C: (`nt/fs.c`) and named pipes, http.sys (`nt/http.c`), the registry (`nt/reg.c`), threads, events,
completion ports and the other waitable objects (`nt/thread.c`, `nt/syscall.c`), event tracing
(`nt/etw.c`) and notification states (`nt/wnf.c`), sockets (`nt/afd.c`), the network store and name lookups (`nt/net.c`), the token (`nt/token.c`,
below), and csrss's shared section and API port (`nt/csr.c`). A fault of the translated
code (an access violation, an illegal instruction, a breakpoint) is raised in the process as the kernel raises
it: the faulting CONTEXT and its EXCEPTION_RECORD on the thread's stack, the thread resumed in
ntdll's `KiUserExceptionDispatcher`, so structured exception handling (and .NET's null
references) works. A fast fail (`int 29h`, `__fastfail`) ends the process with STATUS_STACK_BUFFER_OVERRUN
(0xC0000409), no handler asked.

win32k is not run: its system calls (win32u's, from 0x1000, named from win32u's exports) are
answered in `nt/win32k.c`, and USERSRV's connect gives user32 the shared information (SHAREDINFO
from USERCONNECT's +8): a server information empty but for the handle table's size and the two
tables between the ANSI and the OEM code page (256 bytes each at +0x564 and +0x664, by the process's
code page tables; `CharToOem` and `OemToChar` read them, and `findstr` its arguments through them), the
handle table, an empty display information. `NtGdiInit2` gives the GDI shared memory (PEB's
GdiSharedHandleTable): no objects, but two non-zero handles after the handle table (at +0x180140,
the stock objects' as it looks), which gdi32full reads as user32 starts and without which user32's
DLL_PROCESS_ATTACH fails. A thread's first call gets its Win32ThreadInfo; the process has one window
station (WinSta0, visible), registered window messages and window classes get atoms, and any other
win32k call gets 0 (FALSE, NULL).

There is no window manager, but a window is enough of one for user32 to take it for a window: an
entry in the handle table (0x20 bytes: its object, its owner, 0, then type 1, flags and uniqueness at
+0x18) and its object in a read-only block of the process's, as win32k's desktop heap is (its handle
at +0, its procedure at +0x78, its thread's and process's ids at +0x148). That is what user32 reads
as it validates a handle (`IsWindow`, `GetWindowThreadProcessId`), and `DispatchMessage` calls the
procedure there; it was learned from user32's reads of the blocks given it. `SetWindowLongPtr` can
replace the procedure (its old one returned, all 64 bits) and nothing else. Messages are posted only
(`PostMessage` to a window's thread, `PostThreadMessage`), to the thread's queue of 64;
`PeekMessage` and `GetMessage` take them (by window and range), `GetQueueStatus` tells of them
(QS_POSTMESSAGE), and `MsgWaitForMultipleObjects` wakes for one come since the thread last looked
(any, with MWMO_INPUTAVAILABLE). With that, user32 starts, and so does .NET Framework's CLR in servercore's PowerShell
(COM needs `\Device\CNG` to open, the CLR a private namespace, the logical processor information,
and the GAC's IL-only PE32 assemblies mapped as images). The CLR's strong-name check opens RSA
through bcrypt, which asks the kernel's CNG which provider serves it (KsecDD's ioctl 0x390400: a
packed block, pointers as offsets from its start); the answer, packed the same way, names Microsoft
Primitive Provider in bcryptprimitives.dll for whatever algorithm is asked. Schannel's ask more of
it, read from the image's registry (`Control\Cryptography\Configuration` and `Providers`): a context's
functions (its cipher suites), a provider's registration, NCrypt's providers (Microsoft Software Key
Storage Provider, Microsoft SSL Protocol Provider). bcrypt hands 0x180 bytes for each answer and asks
no more, so a longer list is cut to what fits, the registry's first (preferred) entries.

A waiting thread gives its vCPU back when they run short, as the Linux side's waits do, and takes
one again only as it goes back to its code, not each time it is woken to look again: a VM has 60,
and a container's processes, all in one engine, have more threads than that, most of them waiting. A
DLL with static TLS loaded after the process starts (clrjit, gdi32full, combase) gets its block
through ProcessTlsInformation: each thread's TLS vector (TEB+0x58) takes the new block at the index,
or a new vector, and the entry is marked taken (flags 1; an entry left 0 is one the loader frees,
and it hands out no more TLS after that). The CLR's thread pool reads the processors' times
(SystemProcessorPerformanceInformation, from the host's ticks).

Every process has a console with no window: `\Device\ConDrv` is answered in `nt/console.c` as
conhost answers it (the console driver's layouts, as Windows Terminal's MIT sources give them).
`CONIN$` and `CONOUT$` read and write the host's descriptors 0 and 1; the standard handles, opened for
synchronous use as a container's are (FILE_SYNCHRONOUS_IO_NONALERT), stay the
host's descriptors, which the console says are not its own, so programs see their output
redirected, as they do under `docker run` without a terminal. The console keeps no screen: cells
written to it (PowerShell's progress) go nowhere, and cells read from it are blanks. It keeps the
cursor (where it is, its size, whether it is seen) and the window, which moves as far as shows the
cursor. Input is a queue of events (`ReadConsoleInput`): those a program writes, and the terminal's
characters as key events, its escape sequences for the arrows and the like as those keys. `ReadConsole`
takes the characters of the queue's events first; at the end of an input that is no terminal's it goes
on waiting, as with no one at the keyboard. Keys are translated by the US layout (`nt/win32k.c`).

`DOCKLESS_WINDOWS_DEBUG` (in the engine's environment) logs to stderr: 1 what the engine does
(files, keys and objects looked up, long waits, ALPC messages, processes and threads started) and
the system calls that fail, 2 every system call and the return
addresses of an exception raised (by the images' unwind data), 3 the loader's messages as well
(FLG_SHOW_LDR_SNAPS, the debugger said to be there, DbgPrint's `int 2d` printed by the engine).
`DOCKLESS_WINDOWS_WATCH=SECONDS` prints each process's threads every so often: whether each is in a
system call, its last one and from where, and how many it has made.
`DOCKLESS_WINDOWS_ALPC_DUMP=NAME` prints, in hex, the messages sent to an ALPC port whose name has
NAME in it and the replies to them (with the views they carry).

All of a container's processes run in one engine (one host process): a process another starts
(`NtCreateUserProcess`, `nt/process.c`) is a new address space there, given its command line,
directory, environment, standard handles and token. A file that is no
executable is refused (STATUS_INVALID_IMAGE_NOT_MZ), and kernel32 then runs a `.bat` by `cmd /c`. Its maker's inheritable handles (OBJ_INHERIT,
`SetHandleInformation`; those listed, when `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` lists some) are copied to
it at the same values if it is made to inherit, which `cmd` counts on: it closes, in a pipeline's left
side, the pipe's other end by the value it has itself. Named objects (events, semaphores, mutants,
timers, sections, ALPC ports) are one namespace, and a process's handle to another process or its
threads (NtOpenThread, by its id) reaches it: memory calls on another process, views of a page file's section, its
threads' contexts, suspension, handles duplicated into it. A process's affinity (SetProcessAffinityMask) is kept, told
and given to those it makes, not applied: the Mac schedules the threads. An image whose preferred base is taken lands in a 16 MB slot its name's hash
picks, so it is at the same address run after run, and FEXCore's translations, kept on disk across
runs ([x86.md](x86.md)), find it again.

`NtTerminateProcess` with no handle, ntdll's first step as a process ends, comes back when the process's other
threads have stopped: one waiting in a system call at once, one in its own code at its next system call, or by a
kick after 50 ms. Stopped anywhere, it could end with a lock ntdll then waits for, and that ends the process with
STATUS_THREAD_IS_TERMINATING.

ALPC (`nt/alpc.c`) carries the RPC between them: a server's connection port in the object namespace
and a pair of communication ports for each client it accepts. A message is copied when it is sent
and when it is received (its PORT_MESSAGE header and data, a section view's contents copied into
memory the receiver gets), with the attributes RPC reads: the context (which client), the sender's
token for impersonation, a request's message id for its reply, and handles: the sender's are copied
with the message, and the receiver's own are made as it takes them, from the attribute (one) or by
`NtAlpcQueryInformationMessage` (any of several, by its index), an untaken one closed as the message
goes. The RPC runtime answers a reply that brought handles once it took them: that ends the message
and is not passed on to the server, which let go of it as it replied (inferred from what the runtime
sends and expects). A request that is not synchronous
(RPC's asynchronous calls, the SCM's control waits) is answered later: the reply is queued to the
client's port, where its completion port finds it. So is a connection asked for without
ALPC_SYNC_CONNECTION (RPC's asynchronous binds, the endpoint mapper's from the LSA): the server's
answer is queued to the new port as a connection reply, which RPC takes through the completion port
it associates next, and only then sends its bind. A connection to an RPC endpoint not made yet,
while the SCM still starts the automatic services, waits for it (a minute after the SCM's start at
most): a Windows program starts once they have started, and finds their endpoints there. The
container's programs wait so for any endpoint (RPCSS's endpoint mapper, which COM and RPC's
lookups need), lsass only for CryptSvc's (`keysvc`, which Schannel's certificate checks call for a
program); the services otherwise do not, as they start in an order of their own and one may be
what another's start waits for.

Named pipes are host socket pairs: the server's end when the pipe is made, the client's when its name
is opened. A pipe's instances are counted against its limit, and are there while a server's handle to
them is; one disconnected gets a new pair for its next client. The server's wait for its client (FSCTL_PIPE_LISTEN, ConnectNamedPipe) is pending till a
client opens the name, and told as STATUS_PIPE_CONNECTED when one came first. A client gets the first
made of the instances whose server waits, else the first made; the names in npfs's `Aliases` key are the
pipe's they stand for (`lsarpc` and `samr` are `lsass`). FSCTL_PIPE_TRANSCEIVE writes and then reads, as
RPC's clients do, and FSCTL_PIPE_IMPERSONATE gives the server's thread its client's token. A message pipe's
messages (PIPE_TYPE_MESSAGE) keep their bounds: each is a length and its bytes on the stream, read a
message at a time; one longer than the buffer is read in parts, STATUS_BUFFER_OVERFLOW till its
last, and FSCTL_PIPE_PEEK tells how much is left of it; an end in byte read mode (a client's, till it says
PIPE_READMODE_MESSAGE) reads the messages' bytes with no bounds. What an end writes with no quota for it (a pipe
made with buffers of size 0) is done when the other end has read it. An overlapped read (an event or a completion
port to tell) with nothing to read, or a write the pipe has no room for, is left pending (`nt/pend.c`):
a thread of the engine's polls the descriptors of such requests and does each when it can be, a handle's
oldest first, writing the process's status block, setting its event and posting its completion packet
from there, and a request done at once posts its packet too. A synchronous handle's request is the same
request, waited for by its thread, so `CancelSynchronousIo` ends it as `CancelIoEx` ends the others. A thread pool's wait packet on an event is posted when one of the process's threads
next waits, even when the pool has no worker yet (IIS's worker process waits so on its pipe to WAS).

A file handle keeps the access it was opened with: a read without FILE_READ_DATA, or a write without
FILE_WRITE_DATA, is refused (STATUS_ACCESS_DENIED), and a handle with only FILE_APPEND_DATA writes at the
file's end whatever offset it is given. A directory's handle has no data (STATUS_INVALID_DEVICE_REQUEST).
A name with a wildcard, `<>"|`, a control character or a colon (no alternate data streams) is not a
file's (STATUS_OBJECT_NAME_INVALID), nor is a whole one with `.` or `..` in it (`\\?\C:\a\.\b`; Win32 resolves
them before). A name that ends in a separator is a directory's alone: a file's is refused
(STATUS_NOT_A_DIRECTORY), also at the end of a link whose target is written so or of a junction. Sharing modes hold among the container's processes: an open another's
does not share is refused (STATUS_SHARING_VIOLATION); a program being run or a DLL loaded is not counted as
an open. FileBasicInformation sets the access and write times (on the host
file, copied up, or in the name store for what has none) and the read-only attribute, which is the mode without
its owner's write bit, so Linux's tools see it too: such a file is not opened to be written
(STATUS_ACCESS_DENIED), deleted (STATUS_CANNOT_DELETE) or replaced, but where the request says to ignore it. A
mount keeps it for its files, not for directories. Every file has the archive attribute; the others are not kept.
FileLinkInformation makes a hard link of a file. A view
of a file's section is a copy of its pages; a writable one's changed pages go back to the file when it is
flushed (FlushViewOfFile) and unmapped, and a writable section longer than its file lengthens it. Two
processes' views of one file are not shared. A section of the page file is one memory (a shared object, as Linux's
MAP_SHARED has) that all its views show, at any address and in any process, as long as a handle or a view of it
is there; all of it is committed from the start (SEC_RESERVE's too). A copy-on-write view (FILE_MAP_COPY) is a copy made
as it is mapped: what other views write later is not seen in it.

A rename may be relative to a directory's handle, and change only a name's case. A directory is not replaced by
one, except an empty one by another directory with FILE_RENAME_POSIX_SEMANTICS. OBJ_DONT_REPARSE refuses a name
with a link on its way or at its end (STATUS_REPARSE_POINT_ENCOUNTERED).

A reparse point (`mklink`, junctions) is a symbolic link of the name store's, or of the host's in a mount, so
the lookups follow it as they do the image's links; a target written in another case is looked for in any.
The data it was made with is kept beside it in an extended attribute (`user.dockless.reparse`), and a link of
the image's gets data made up from its target. A reparse point with a tag of neither kind leads nowhere
(STATUS_IO_REPARSE_TAG_NOT_HANDLED) and can be read back; one on a file with data in it is not made.

C: is the one volume, `\\?\Volume{12345678-0000-0000-0000-100000000000}\` by its own name, which the mount manager's
device tells (IOCTL_MOUNTMGR_QUERY_POINTS; `mountvol C: /L`). The volume itself (`\\.\C:`) is not opened for its data
(STATUS_ACCESS_DENIED, as to one who is no administrator). It says that it supports object ids and opening by file
id, for programs take that as directory listings having the files' ids, which they do; neither can be asked for.
Paths are up to 4095 bytes of UTF-8 long; a longer one is refused (STATUS_NAME_TOO_LONG).

The pipes' own directory, `\\.\pipe\`, is opened as one: it has a directory's attributes and lists the names of the
container's pipes.

Job objects (`nt/job.c`) hold their processes and limits; of the limits only
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE acts (the job's other processes ended when its last handle closes),
the rest read back as set.

A completion port's last handle closed ends the waits on it (STATUS_ABANDONED_WAIT_0). A file is tied to one port
alone; FileReplaceCompletionInformation gives it another, or none, while no request of its is pending.
A handle's low two bits are the caller's tags, ignored when it is looked up; an overlapped request whose
event has bit 0 set sets the event and posts no packet to the file's completion port (as
GetOverlappedResult's callers ask). A thread pool's wait on a process (RegisterWaitForSingleObject on a
child) is posted when the process ends, even with no worker waiting.

### http.sys

`\Device\Http` is answered in `nt/http.c`, for the image's own `httpapi.dll`. What httpapi asks
was learned at this boundary, looking at what it sends: the control channel
(`\Device\Http\Communication`) makes a server session, URL groups (an id each, their properties
set; HttpServerBindingProperty binds one to a request queue's handle) and adds their URLs, each with
its context (IIS's site); a request queue is a file `\Device\Http\ReqQueue\<name>`, made by WAS and
opened by the worker processes by its name. A URL's port is listened on, on the Mac's loopback as a
socket of the container's is (below). A thread of the engine's accepts the
connections and reads the requests; each goes to the queue of the group with the longest URL path it
falls under (404 when none), to a receive pending on the queue, or kept for the next; and a demand
start pending on the queue (WAS's) is done when a request finds no receiver, so WAS starts a worker
process. A receive gets HTTP_REQUEST_V2 (http.h) built in its buffer, the pointers its buffer's
addresses (a buffer too small gets the size it needs and the request's id, and receives it again by
the id); a response is HTTP_RESPONSE_V2, its headers and its entity's chunks (from memory, from a
file handle) written to the connection, with a Date, a Server and a Content-Length (chunked when
more is to come) when the response has none, and the rest of its entity sent the same way. A
request's body is read from what the connection has (a chunked one's chunks' data), a read left
pending till more comes, STATUS_END_OF_FILE at its end; what of it is not read when the request is
answered is dropped as it comes (a chunked body's connection closed). A wait for a connection's
end (HttpWaitForDisconnect) is done when it closes. A connection's next request is read once the
one before is answered. What a client is slow to take of a response waits with the connection, the send
done already (IIS's worker process receives the next request only when it is), but for a response sent in
parts: with over 4 MiB waiting, a part's send stays pending till most of it has gone.

The certificates bound to ports (HttpSetServiceConfiguration's SSLCertInfo and SslSniCertInfo, their
query and deletion) are kept where Windows keeps them, under the HTTP service's `Parameters` in the
registry (`SslBindingInfo\0.0.0.0:443`, `SslSniBindingInfo\name:443`; `nt/httpcfg.c`), so a layer
carries those made as an image was built. Unlike on Windows, a certificate that is not in the store
can be bound: its connections are closed.

TLS is Windows' own. The first `https://` URL starts a program of dockless's own in the container as
LocalSystem, `dockless-tls-x86_64.exe` (`windows/guest/tls.c`, built by `make windows` beside
`bin/dockless`, with no C runtime; `C:\Windows\System32\dockless-tls.exe` there, by its name only),
which finds the certificate by its hash and has Schannel do the handshakes and the encryption: the
private key stays with the container's lsass and KeyIso. The engine accepts a connection and reads
its ClientHello, for the name in it, by which the binding is chosen: the name's, the wildcard name's,
the address's, any address's. The program takes the connection at `\\.\DocklessTls` (which opens for it
only), a thread for each, and asks for what is next on it: ciphertext from the socket, plaintext to
encrypt, or its end. It gives back what it decrypts, which is read as a plain connection's data is,
ciphertext to send, and the certificate's details for the requests' HTTP_SSL_INFO. A connection that
sends no ClientHello, whose port has no binding, or whose handshake takes over 30 seconds is closed.
If the program ends, its connections are closed, and the next URL starts it again.

### Directory changes

`NtNotifyChangeDirectoryFile` (`nt/notify.c`) is what `ReadDirectoryChangesW`, `FindFirstChangeNotification`,
.NET's `FileSystemWatcher` and IIS's configuration watch directories with. A container's processes all run in
one engine, so a change is told where it is done: a file made, renamed, deleted or given other times as that
happens, its data as the handle that wrote it is closed or flushed. In a bind mount, what the Mac's programs
change is told by FSEvents (a stream for each watch, without the engine's own changes); a rename there comes as
a removal and an addition.

A directory handle's first request sets its filter, whether the directories below count, and the size of the
buffer that keeps changes between one request and the next. More than fits is lost: the next request ends with
`STATUS_NOTIFY_ENUM_DIR` and no entries, and the watcher lists the directory again. Several requests may be
pending; each change ends the oldest.

Not told: writes through a mapped section, a directory's own change as an entry is made in it, what the Mac
changes in a mount below the watched directory, and `ReadDirectoryChangesExW`'s extended entries.

### Console control events

The server's control descriptor (`--control-fd`: a Linux signal number per line) is read by a thread
of the engine. An event is given as csrss gives one: each of the container's processes on the console
(the first and those it starts, not the services) gets a new thread at kernelbase's `CtrlRoutine`
(found among its exports when kernelbase is mapped), with the event as its argument, which calls the
process's handlers or ends it. A process takes the event at its next system call or wait, or, when it
makes none (a loop), at the next block after a kick, as a thread being suspended stops.

### System processes

A Windows container runs smss, csrss, wininit, lsass, the SCM (services.exe) and the services before
its program; Docker's command comes through the Container Execution Agent, a service. dockless
starts the program itself and, beside it, lsass and services.exe (as LocalSystem, in session 0),
when the image has them; csrss is the engine's (`nt/csr.c`; the activation context it makes of a DLL's
manifest redirects nothing: what a manifest depends on is not looked for in WinSxS) and what wininit does for lsass (its
LsaPid, its events) the engine does, but for SECURITY_SERVICES_STARTED, which lsass's service
dispatcher waits for and the SCM itself sets once it would take that dispatcher (set earlier, the SCM
turns lsass away, and the start of lsass's SamSs waits its 45 seconds for nothing, holding back every
automatic service after it). They start at once with the program, which is not held back:
a program that needs a service waits for it as it would (COM for RPCSS), or for its endpoint (ALPC
above). RPCSS's endpoint mapper is there before the interfaces COM needs, so a program's connection to
it waits, while the system starts, until both of RPCSS's services have told the SCM that they run (seen
in the RPC call that says so). `DOCKLESS_WINDOWS_SERVICES`
in the engine's environment changes this: `0` for none, or the executables in System32 (by commas)
to start instead.

`NtQuerySystemInformation` lists all of the container's processes, with their threads, parents, sessions
and memory (what is committed, not what is reserved). `tasklist`, `taskkill` and `Get-CimInstance` ask
WMI, whose services COM starts: its calls impersonate their clients, so a token knows its type and
impersonation level, as the pipe, the ALPC message or `NtDuplicateToken` gave it.

lsass opens the image's SAM and SECURITY hives, logs the services' accounts on (`NtCreateTokenEx`:
a token keeps the user and groups lsass gives it, with the service SIDs the SCM looks for in the
process it would start a service in) and answers the LSA's RPC. The SCM reads the services from the
registry and starts the automatic ones in order, each svchost group a process with its token; the
SCM's own checks (a caller in the SERVICE group: the SCM's children are) pass as they would. Drivers are said loaded
(`NtLoadDriver`; the Mac is the kernel) and listed in `\Driver` and `\FileSystem`, where the SCM
looks for a driver's object after it loads one (missing, the driver's service counts as failed, and so
do those that depend on it: nsi, the Container Execution Agent, IIS's). A service that fails to start is
logged by the SCM, which goes on with the next.

A service with a trigger (KeyIso, gpsvc: a call to its RPC interface) starts as something asks for it.
The endpoint mapper holds the client's call and writes an ETW event with the interface's id; the event
reaches the broker's session, UBPM, whose consumer has the SCM start the service. The engine's part is
the kernel's:

- Event tracing (`nt/etw.c`): the sessions, started by a program or, those of the registry's
  `WMI\Autologger` with `Start` 1, by the engine before the first request (the event log's); what each
  enables, kept by provider id and told to the processes which register it (a packet each, taken as the
  process's event is set); and `NtTraceEvent`'s events, given to a session's real-time consumer. The
  consumer lends memory of its own: a flush writes the events there in the kernel's buffers, puts them on
  the consumer's list and sets its event, once the consumer has given all of the last flush's back. A
  buffer marked empty ends each flush, as the consumer holds the events, to order them, until it sees one.
- Notification states (`nt/wnf.c`): the SCM makes one for each service, which its trigger publishes, and
  the brokers subscribe to theirs. A process is told by an event, and takes the changes one by one.

Not done: log files, the providers an autologger's key lists, classic (MOF) and the security log's
events, a second consumer of a session, a state's security descriptor. Triggers on a device's arrival do
not register, as there is no plug and play.

COM in a single-threaded apartment connects to RPCSS (`ILocalObjectExporter`, which wants the
thread's desktop: WinSta0's Default) and waits for its calls with
`NtUserMsgWaitForMultipleObjectsEx`. A call into the apartment from another (the CLR's finalizer
releasing an object, a call from another process) is posted to the apartment's window, which COM
subclasses with its own procedure, and given to it as the apartment's thread pumps its messages.

Nano Server keeps kernel32, advapi32 and the like only as reverse forwarders
(`System32/forwarders`). The engine serves them as known DLLs, except kernel32 for ntdll's lookup at
process start, which has to miss as it does in a Nano container.

The registry is the image's hives with an overlay over them. Each layer's registry deltas
(`Hives/*_Delta`: regf hives whose keys say whether they replace, or delete, what is below) are
applied in order, the lowest first, at process start (`--hives DIR`, one for each layer that has
them); the overlay is indexed by key, as a delta can hold tens of thousands of keys, and a key's
subkey is looked up through its list's hints (an `lh` list's name hashes, an `lf` list's first
characters), which rule most siblings out unread: a delta's keys look up the hive's below them, and
read name by name, servercore's took seconds at every container's start. A change a program makes (a key made, with its class name, or deleted, a value set or deleted) is appended to
`Windows/System32/config/DocklessChanges.journal` on C: and replayed by every process, so it is
seen by the processes after it and lasts as long as the container; volatile keys are not written
there. The environment is built as a logon builds it, from `Session Manager\Environment` and the
user's `Environment` (`HKU\S-1-5-93-2-1`, ContainerAdministrator's, or `-2-2`, ContainerUser's, both from the
image's default user's hive), with the container's `-e` over it.

A Windows container has two users of its own, and the first process's token (`nt/token.c`) is that of the one
`--user` names (`USER` or `DOMAIN\USER`, in any case), else the image's `USER`, else ContainerAdministrator.
ContainerAdministrator (S-1-5-93-2-1) is in the Administrators group, elevated, at high integrity, with an
administrator's privileges; ContainerUser (S-1-5-93-2-2) is a standard user at medium integrity. A process keeps
which of its privileges are enabled (`NtAdjustPrivilegesToken`) and gives them to those it starts; an adjusted
copy of its token is answered but not kept. The profile (`USERPROFILE`, `APPDATA`, `TEMP`) is the user's, which
the image has. A token opened from another process, or of a client a service impersonates, is that process's.
Files are not kept from ContainerUser: `NtAccessCheck` tells the two apart where it is asked whether a token is in
the Administrators group (`CheckTokenMembership`), and otherwise grants what is asked. Another name, an account
the image made, gets its own name and profile path with ContainerUser's token, as its password is not known.
The privileges are those the image's lsass gives each as it logs it on.

The user has a logon session in lsass, as on Windows, where the Container Execution Agent logs it on. Here a program
of dockless's own does, as LocalSystem: `dockless-logon-x86_64.exe` (`windows/guest/logon.c`, built by `make windows`
beside `bin/dockless`; `C:\Windows\System32\dockless-logon.exe` there, by its name only) has lsass log on the virtual
account `User Manager\ContainerAdministrator` (a service's logon) or `ContainerUser` (an interactive one, the only kind
it has the right to). It runs when a program of the user's first connects to lsass, which waits for it (about a
second, once in a container), so a program that asks lsass nothing starts no later. The session's id is that of the
token lsass asks the engine for (`NtCreateTokenEx`), and the container's tokens name it from then on: `GetUserName`
and `whoami` give the user's name.
Before that, and without lsass or the program, they name the system's session, whose user is SYSTEM.

Each NT thread is an engine thread (a task with a FEXCore thread of its own on the process's address
space), as the arm64 engine makes them. One lock is held through every system call, so the NT state
stays one process's as it was with one thread; a call that waits (an object, an alert by thread id,
a completion port, a socket, a child, a read of a pipe) gives it up while it waits.

A waiting thread says what it waits for (an event, a timer, a completion port, a worker factory, a message's
reply, itself for an alert, an APC or a window message), and what changes that wakes it alone: for a packet
or a worker's release, one of the threads that wait. An event with a wait packet on it wakes a thread
waiting on the packet's port, or, with none, any waiting thread of the process, which posts the packet and makes
the pool a worker. A thread's or a process's end wakes them all. A wait sleeps till the first timer it has to
do with is due, a second at most; only an event of `WSAEventSelect`'s and the console's input, whose changes no one
tells of, are looked at every 20 ms (`nt/thread.c`, `nt/syscall.c`).

A socket (`\Device\Afd\Endpoint`) is a host socket. A request that can be done is done when it is made;
an overlapped one that cannot (a receive, a send, a connect, `AcceptEx`, a poll) is left pending as a pipe's
is, and a connect that is not overlapped is found done by a select or an event. `\Device\Nsi` answers as a machine with only a loopback interface,
of index 1 and named `Loopback Pseudo-Interface 1`.

A UNIX socket has no name on the Mac: the engine finds who listens at one. A name is a file with Windows's own reparse
point, relative to the program's current directory, or, with a NUL first, no file. A connection is a pair of host sockets,
one end kept with the listener until it is accepted; the listener's own descriptor is readable while one waits. So a UNIX
socket spans one container, also when its file is in a mount.

The network is a Linux container's (`sys/net.c`, [architecture.md](architecture.md#security)). A container has an address
in 10.89.0.0/16. A socket it binds is on the Mac's loopback (on every address for `-p 0.0.0.0:...`), at the port `-p`
publishes or one the host picks, and
is recorded for the containers that may connect to it. A connection to the container's own loopback finds only the
container's own ports, not the Mac's: those are at `host.docker.internal`. A datagram to one nothing holds goes nowhere.
A port Windows is to pick is a free one of the container's from 49152 up. IPv4's port and IPv6's are bound apart,
but for a dual-stack socket's at `[::]` (IPV6_V6ONLY off), which holds both and has IPv4's peers as mapped addresses.
An IPv4 multicast group is the engine's: which sockets joined it, and from which source, is kept there, and a datagram
to it goes to each at its own port, with nothing joined on the Mac. So a group spans one container; a datagram also
goes to the Mac's network when the container may reach it, but none comes from there. IPv6's groups are not there.

The engine enters the Linux engine's Seatbelt profile before it reads the image. The profile also lets it read
the registry deltas (`--hives`) and the guest programs beside `bin/dockless`, and ask the Mac's resolver.
All of the container's processes, its services and its execs run in that one engine. On `--network none` or `--internal`
networks alone (`--no-outbound`) the profile allows the loopback only and not the resolver; the engine
refuses the Mac and other networks' containers, and names it cannot find in the hosts file. Networks with a list of allowed
hosts (`dockless.egress.allow`) are refused for Windows containers, as there is no helper for them yet.

Names resolve through a Winsock name provider of dockless's own, `dockless-nsp-x86_64.dll`
(`windows/guest/nsp.c`, built by `make windows` beside `bin/dockless`, with no C runtime), which
the engine puts in the Winsock catalog in place of the DNS one; it asks the engine
(`\\.\DocklessDns`), which looks in the container's hosts file (its own name, the containers it shares a network with,
`host.docker.internal`) and then asks the Mac's resolver. It also answers `gethostname` with the DNS host
name (`hostname`; `COMPUTERNAME` is the NetBIOS one, in capitals). Only addresses are looked up: a question for a port's service
or an address's name finds nothing, at once, and `getnameinfo` gives the numbers.

`ping`, `tracert`, .NET's `Ping` and WMI's `Win32_PingStatus` (`Test-Connection`) use iphlpapi's ICMP functions
(`IcmpSendEcho` and its kin), which on Windows are answered by the kernel's network stack through the NSI service's
RPC interface. Here they are `dockless-icmp-x86_64.dll`'s (`windows/guest/icmp.c`, built as the name provider is):
`nt/pe.c`, as it maps `iphlpapi.dll`, makes its exports of them forwarders to that DLL (without it they stay
Microsoft's, which fail). It asks the engine (`\\.\DocklessIcmp`, `nt/net.c`), which sends the echo, IPv4's or
IPv6's, on an unprivileged ICMP socket of the Mac's, and fills the caller's reply buffer in when the answer, an error
about it (unreachable, TTL expired) or the end of the time comes. macOS does not mark such packets not to be
fragmented: with `ping -f`, one larger than the interface's MTU is told as too big, but a smaller MTU on the way is
not found. Another container answers once it has listened on a port; before that it is told as unreachable.
IP options (`ping -r`, `-s`) are refused. The thread pool's workers wait alertably, so an APC queued to
one while it did a work item runs, which is how the WMI provider is told of its answer.

A Windows container's processes run with the engine's access to the Mac, which its Seatbelt profile bounds. Nothing
here is audited against untrusted code: use trusted images only. `NtQueryLicenseValue` answers that no value is there.

### Mounts and exec

A Windows container's mounts are given to the engine as a Linux container's are (`-v HOST:GUEST`, the overlay's
bind mounts and mounted name stores, [storage.md](storage.md)), GUEST the destination's path on C: as the overlay
has it: `C:\App` is `/app`, lowercased as Windows Server makes a destination. A destination off C:, or C:\
itself, is refused. `nt/fs.c` acts on a path in a bind mount at its host path (the Mac's file), so its names
are as case-insensitive as the Mac's volume; a read-only mount's file is not written, made or deleted
(`STATUS_ACCESS_DENIED`), a rename out of a mount or into one is another volume's (`STATUS_NOT_SAME_DEVICE`,
which MoveFile answers by copying), and a mount's place is not deleted.

`docker exec` is a process the container's engine makes (`nt/exec.c`), as a Linux container's (`vm/exec.c`):
the engine, started with `--accept-execs`, listens on the same socket, and the client (`dockless run --exec`)
is the same. The process is made as NtCreateUserProcess makes one, from the first process's C:, host name,
registry deltas and token (`-u`'s user's instead, if given), with the client's stdin, stdout and stderr, the container's environment with the
exec's over it (Windows' own under both, as for the first), and its working directory (`-w`, else the
container's). The client exits with its exit code's low byte (127 for a program not found); a signal it is
sent ends the process. An exec ends with the container.

### Conformance

`.github/workflows/windows-conformance.yml` runs Windows test suites on Windows and on dockless and
reports the cases that pass on Windows and not on dockless, as the Linux conformance run does for
gVisor's and LTP's (`scripts/conformance/report.py` compares both). Its suites are libuv's tests
(`uv_run_tests_a.exe`: files, pipes, sockets, IOCP, processes, the console), cross-built with mingw-w64
on Linux (`scripts/conformance/windows/build-libuv.sh`), and those of Go's `os`, `os/exec`, `net` and `runtime`
(`build-go.sh`: threads, exceptions, timers too), each test in a process of its own. The baseline runs in Docker on a windows-2025
runner, in process isolation, in servercore ltsc2025 pinned by digest (`windows/versions.sh`): Windows
runs a container in process isolation only when its own build is at least the image's.

Neither side mounts anything, so the run depends on nothing but `docker run -i`:
`scripts/conformance/windows/run.py` gives the container the suite on its stdin, a tar its `tar.exe`
unpacks at `C:\c`, and reads the results on its stdout, where the script in the container marks each
test's begin and end. A test that does not end in time is noted as hung, its container removed, and the
rest run in a new one.

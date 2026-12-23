# How dockless reaches guest memory

The VM uses 48-bit virtual addresses. Arm64 programs can use the full range. The
[x86 translator](x86.md) limits amd64 programs to addresses below 2^47 and i386 programs
to addresses below `0xfffff000`. The CPU and dockless use the same guest page tables.
A reservation costs a virtual memory area (VMA). Touching a page can
allocate page tables and backing, wherever the page lies. Two addresses a terabyte apart need
no intervening host mappings.

```text
guest virtual address
        |
        |  four levels of 512 entries, 4 KiB pages
        v
page table entry (PTE) + offset within the page
        |
        v
intermediate physical address (IPA)
        |                              |
        |  pa_host                     |  Hypervisor.framework stage 2
        v                              v
host pointer for dockless          memory accessed by the guest CPU
```

The two paths reach the same bytes. The VM has 16 GiB of RAM starting at IPA 4 GiB. The
allocator hands out 16 KiB chunks, one host page each. Four guest pages or four page tables fit
in a chunk. A further 32 GiB of IPA space can hold read-only image layer data. `pa_host` adds
the offset in either range to its host base. A GPU blob can supply the backing for a RAM chunk.
The Mach remap in [gpu.c](../Sources/CDockless/vm/gpu.c) installs that backing at the chunk's
physical location and the renderer holds it until release.

There is no per-process host window or limit on the number of 1 GiB regions touched. RAM still
limits live backing and page tables. A leaf table covers 2 MiB. Scattered faults can cost more
table memory than adjacent faults. Unmapping releases data references, while table pages stay
with the address space until the last `mm_put`. The allocator can still exhaust guest RAM.

## Access from the host

The distinction that matters is how long the bytes must be accessible.
[guest.c](../Sources/CDockless/vm/guest.c) supplies the following operations.

| Need | Operation and lifetime |
| --- | --- |
| Scalar, struct, path or nested syscall argument | `copy_from_guest`, `copy_to_guest`, `guest_str` use the calling task's address space. Only the host copy survives a wait. |
| A specific address space, including the stack of a new executable | `user_read`, `user_write`, `user_str` take an explicit `mm_t`. |
| Permission check before a side effect | `user_rw`, `user_ok`, `guest_writable` check the requested bytes. A later copy checks again. |
| Atomic access or an internal page move | `guest_pa_locked` returns an IPA or zero. `guest_ptr_locked` returns a pointer or NULL. Both require the mm lock or exclusive construction and cover only the rest of that page. |
| File or socket data that Darwin can hold while the task sleeps | `guest_io_build` on a call-local `guest_io_t`, then `guest_io_done` on every exit, including a failed build. |

A small copy checks the program's address limit before adding lengths, takes the mm lock and walks one
page at a time. An inaccessible byte returns `-EFAULT`. A copy can already have transferred
a prefix. A string stops at the first NUL, even at the last byte before a hole. Running out of
space first returns Linux `-ENAMETOOLONG`. The standalone `sys/` tests pass native buffers
with no current mm. VM tasks always set the current mm, including after exec.

The per-thread software TLB caches eight **leaf table pointers**. Its key combines a unique mm
serial with the virtual address above bit 20. A recycled mm pointer, root chunk or hardware ASID
cannot turn a previous entry into a hit. Table pages stay put while the mm lives. A hit still
reads the current PTE and checks validity and write permission under the lock. Unmap, protection
changes and fork therefore take effect on the next lookup. The hardware TLB follows the separate
`tlb_changed` and `vcpu_flush` path when a valid PTE changes.

`sys_prepare_args` snapshots arguments needed more than once. For instance, permission checks,
relative `/proc` lookups and the actual open see the same pathname. The structures passed to
Darwin contain host buffers or pinned vectors. Linux fd numbers, times, offsets and pointer
fields are decoded from local copies. The guest can still change the contents of its memory
concurrently. The lock stabilizes mappings, and a pin stabilizes storage. Neither freezes the
bytes against stores by a running guest CPU.

## Faults and writes

[fault_in_locked](../Sources/CDockless/vm/mm.c) checks the VMA on a miss or protection fault.
`vma_find` tries the last area it returned, then binary-searches an array of the sorted VMA
list. Linking or unlinking an area marks the array stale and the next lookup rebuilds it.
It populates the chunk and installs the permitted PTEs. For an ordinary file read fault it can
also populate up to three following chunks in the same area. An aligned private mapping can
initially use the layer's own immutable pages. Guest CPU faults and host copies share this
logic. An unresolved CPU fault goes through guest signal delivery. A failed host lookup returns
an error directly. Host SIGSEGV and SIGBUS play no part in translation.

An invalid entry with `PTE_SWF` retains a frame, for example during `PROT_NONE`. Its contents
remain available for an internal `mremap` or fork. A user access still requires permission.
`mincore` inspects VMAs and PTEs without faulting in the queried pages and returns one byte per
4 KiB guest page. Walks of sparse ranges skip missing subtrees with `pte_skip`.
Shared anonymous memory takes backing a chunk at a time, but only the touched
4 KiB page becomes resident. `mlock2(MLOCK_ONFAULT)` charges the range without
touching it. Ordinary locking and `MAP_LOCKED` populate accessible pages.
`MAP_POPULATE` without `MAP_NONBLOCK` makes a best-effort pass over up to
64 MiB of an unlocked mapping. The engine offers no huge page sizes, so
`/sys/kernel/mm/hugepages` is empty and a huge-page memfd returns `ENODEV`.

An open `/proc/<pid>/maps` descriptor records the process start time and address
space serial. `PROCMAP_QUERY` looks up a live mapping there, using the same
description as the text listing. A later exec or reuse of the pid cannot
redirect the query to a different address space.

A host write, including a file read into guest memory, asks for write access **before** it gets
a pointer. `PTE_COW` or read-only permission sends it through the fault path. A writable private
VMA gets a copy if another owner still needs the original. A sole owner can recover write
permission in place. A layer page always needs a private copy. A read-only VMA fails. All
ordinary pages of the affected chunk get PTEs consistent with their own protections.

Shared mappings name a `sobj_t`. Each view reaches the same object offset, including a fixed
4 KiB mapping whose boundaries do not line up with the object's 16 KiB chunks. Such pages carry
`PTE_SINGLE` and own a reference individually. A private replacement next to a pinned page can
also use an independent frame. This lets an old read finish on its original storage without
overwriting the replacement or losing writes to neighbors that stayed mapped.

A non-fixed shared `mmap` rounds its area up to whole chunks. The area records that padding, and
an `munmap` or `mremap` of the program's own length takes the padding along. Otherwise the
padding would keep the object alive after the program let it go.

`mremap` follows Linux's rules for every kind of mapping. A shared mapping that moves maps the same
object at the same offsets, so no page is copied and every other mapping keeps seeing the same
memory. The new area lines up with the object's chunks when it can and is a skew area otherwise.
A private mapping's pages are copied into the new range. A shared mapping that grows reaches its
object's next pages. Past the end of its file, or past the size of an anonymous object, a touch
raises SIGBUS with `BUS_ADRERR`, as Linux's page cache and shmem do. An anonymous object's size is
that of the `MAP_SHARED | MAP_ANONYMOUS` mapping or SysV segment that made it. The file's size is
looked up again only for a page past the size seen last, and a truncation through the engine lowers
that size. `MREMAP_DONTUNMAP` leaves the old range mapped without its pages: private anonymous pages
read zero, and other pages come from the file or object again. A device's memory and the vDSO's
areas neither grow nor take `MREMAP_DONTUNMAP`, as with Linux's `VM_DONTEXPAND`.

A file's object holds what its shared mappings wrote. Unmapping, `msync`, a file
sync and a search for data or holes can write it back. A writable shared file
keeps the bytes last loaded or written for each resident chunk, with a null
entry for an all-zero initial chunk. Writeback compares each 4 KiB page with
that snapshot. It skips clean pages and sparse holes. If the Mac also edited
a dirty page, it writes only the runs of bytes changed by the guest. A host
edit does not by itself refresh an already resident mapping. `MADV_DONTNEED`
drops the file mapping's PTEs. A shared object retains its contents for the next
fault, while a private mapping loses its private changes to those pages.
A private mapping of the same file reads its first contents from the file, then overlays the
bytes any shared object of the file holds (`sobj_overlay`, keyed by the device and inode
`mapped_file_t` records). On Linux an untouched private page is the page cache's, so it sees
the shared writes; Weston hands Xwayland a memfd written so, never synced. The overlay happens
once, when the page is filled. After that the page is the process's own, so a later shared write
does not reach it. Linux would still show it until the page is written. Pages are filled a
16 KiB chunk at a time, with fault-around read-ahead, so this covers more pages than Linux's
copy-on-write would. Layer pages mapped in place (`lay_chunk`) take no overlay. An image file
cannot be written in place, since a write copies it up first, so its object only ever holds
the file's own bytes.

A memfd's seals (`F_ADD_SEALS`) are kept by the engine, keyed by the file's device and inode like its
objects, so every descriptor of it has them, a reopen through `/proc/self/fd` too. While no seal
that refuses anything exists, no call looks. Otherwise the engine checks before the host call:
`F_SEAL_WRITE` refuses writes, punched holes and shared writable mappings (`EPERM`), and makes a
shared read-only mapping unable to become writable (`EACCES` from `mprotect`). `F_SEAL_SHRINK` and
`F_SEAL_GROW` refuse truncations (an `O_TRUNC` open's too), allocations, writes, native AIO and transfers
between files that would change the size, before any byte moves. `F_SEAL_WRITE` itself is refused
(`EBUSY`) while any process has a shared mapping that may write the file; while it is being added, no
new one is made. `F_SEAL_EXEC` keeps the execute bits as they are.

`/proc/<pid>/mem` ([procmem.c](../Sources/CDockless/vm/procmem.c)) reaches a process's pages past their
protection, as Linux's `FOLL_FORCE` does. A write to a private area goes to a chunk of the process's own,
never to the file, and leaves the area as protected as it was. A write to a shared area needs the area
writable. After a write to code, FEX's and the translator's copies of that page are dropped. The descriptor
belongs to the address space it was opened on, so it reads nothing after an exec. `/proc/<pid>/pagemap`
tells which pages are resident; its frame numbers are 0.

## Blocking I/O

1. [io_plan](../Sources/CDockless/vm/syscall.c) runs after fd translation. The message paths
   also use the builder for nested iovecs and receive control data. A vector is a single
   snapshot of up to 1,024 Linux pairs of 64-bit base and length. The builder checks the total,
   observes the Linux transfer limit and resolves writes before taking pins.
2. With the mm locked, extend a run only over individually accessible, physically consecutive
   pages in the same chunk. Pin each backing chunk before unlocking. Adjacent host runs can
   share one Darwin iovec. An immutable layer is live for the VM's lifetime. A GPU chunk also
   needs a reference to its object, since releasing the object restores ordinary RAM at its IPA.
3. Drop the mm lock before the call can block. A stream can transfer a valid prefix ending at a
   hole. A datagram or SEQPACKET operation rejects an incomplete buffer before sending or taking
   the record. If the vector exceeds Darwin's limit, or reaches it on a record socket, gather
   or scatter through one temporary buffer. This leaves room for SEQPACKET framing.
   A write to a file with shared mappings takes
   a snapshot so the file and its mapped copies get the same bytes even when they overlap.
4. Finish the call using the original plan. Scatter only the returned bytes, bounded by capacity
   even with `MSG_TRUNC`. Release all chunk and device references and any allocated arrays.
   A concurrent `munmap` or `MAP_FIXED` cannot redirect a completed transfer to a new mapping.

The low 32 bits of each chunk's atomic count track owners. The high 32 bits track I/O pins.
Only a decrement that leaves both counts zero returns a chunk to the allocator. A pin by
itself never triggers COW. Large, fragmented transfers can need temporary storage proportional
to the transfer size. Regular file coherence, including the existing limitation on simultaneous
uses of one file offset, is described under [Shared files](usage.md#shared-files).

## Fork and futexes

`mm_fork` holds the parent mm lock, duplicates the sorted VMAs and builds child page tables
directly from resident entries. Untouched pages remain lazy. Shared mappings retain their
object even if first touched after fork. Ordinary private chunks gain an owner and COW bits in
both tables, including retained entries. A private chunk held by an in-flight call gets an
immediate copy in the child. This keeps the parent's pinned destination valid while isolating
the child from a late write. Independent private pages are copied individually. The parent
requests a hardware TLB flush before resuming.

[futex.c](../Sources/CDockless/vm/futex.c) keys private operations by mm and guest address.
A shared operation on private memory uses the same pair with a distinct tag so COW cannot
strand its waiter. On shared memory the key is the resolved frame IPA plus the word offset.
Aliases in different processes or at different addresses therefore agree. The waiter retains
the shared object until removal from the queue, preventing reuse of its frame as a different
key. The mm lock precedes the bucket lock. WAIT checks the aligned word and enqueues under
both locks, then drops the mm lock before sleeping. WAKE_OP resolves its second word for
writing before the atomic update. No translated pointer is needed across sleep.

### Priority inheritance futexes and robust lists

LOCK_PI, LOCK_PI2, TRYLOCK_PI, UNLOCK_PI, WAIT_REQUEUE_PI and CMP_REQUEUE_PI follow Linux's lock
semantics. The word holds the owner's tid, FUTEX_WAITERS and FUTEX_OWNER_DIED. No priority is
lent, since the engine schedules no priorities. The keys are the ones described above. PI waiters
queue in arrival order on one list under `pi_lock`, apart from the buckets. A CMP_REQUEUE_PI then
moves a waiter from its condition futex to the PI futex by changing its key, without changing
the lock it sleeps under. `pi_lock` comes last: after an mm lock, a bucket lock or `proc_lock`.
Nothing else is taken while it is held.

- A free word is taken with a compare-and-swap. A held one gets FUTEX_WAITERS and the caller
  queues. UNLOCK_PI hands the futex to the first waiter by writing `FUTEX_WAITERS | tid`
  (Linux's `wake_futex_pi`), and the waiter returns owning it.
- When no waiter is queued yet, the owner's tid is looked up under `proc_lock`, after the waiter
  has queued and with no lock held. If no such tid exists and the word still names it, the waiter
  fails with ESRCH. So does anyone queued behind it on that owner. Own tid, or a chain of owners
  waiting on PI futexes back to the caller, is EDEADLK. LOCK_PI's timeout is an absolute
  CLOCK_REALTIME time. LOCK_PI2 and WAIT_REQUEUE_PI use CLOCK_MONOTONIC unless
  FUTEX_CLOCK_REALTIME is given, which LOCK_PI refuses with ENOSYS.
- A lock is never ended by a signal. The call returns EINTR to the engine, and `restartable` 3
  runs it again after the handler whatever SA_RESTART says (Linux's ERESTARTNOINTR). A
  WAIT_REQUEUE_PI that has already been moved returns EAGAIN instead, as Linux's does.
- CMP_REQUEUE_PI gives the PI futex to the first waiter if it is free, then moves up to
  `nr_requeue` more (and the first, if it could not have it). FUTEX_WAKE and the plain requeues
  return EINVAL for a futex with PI or requeue-PI waiters.
- `set_robust_list` records the head (24 bytes, or 12 for an i386 program, whose list uses 32-bit
  pointers). `futex_exit` runs when a thread ends and when it execs, before clear_child_tid. It
  walks the list as Linux's `exit_robust_list` does. Each word the thread still owns becomes
  `FUTEX_WAITERS | FUTEX_OWNER_DIED` with the tid cleared, and a non-PI waiter is woken. Then each
  PI futex the thread owns that has waiters goes to its first waiter as heir. The heir takes the
  word under its own mm lock as `tid | FUTEX_WAITERS | FUTEX_OWNER_DIED`, robust or not, as Linux's
  `fixup_pi_state_owner` writes it. If somebody else took the word first, the heir waits on.

x86-64 programs reach the same code, because FEXCore's syscalls go through the engine's table
(futex 202 to 98, set_robust_list 273 to 99). i386 programs reach it through the compat table,
with the PI timeouts converted from 32-bit timespecs. `get_robust_list` lets any task in the
container read another's head; Linux would ask for ptrace access.

## Staged removal of the host window

The dependency order below also gives the checks for changes to each part. All four stages
are in effect.

| Stage | Change | Check |
| --- | --- | --- |
| A | Introduce locked translation, the leaf cache and checked copies. | Cross discontiguous pages and a protection change, then reuse an mm address. |
| B | Make faults and read-ahead populate only backing and PTEs. | Touch more than 512 widely spaced regions. Check read-ahead, layer COW and holes. |
| C | Move bulk transfers to pinned plans. | Block in a pipe, fork, remap part of the destination and resume. Check a fragmented datagram, fd passing and GPU release. |
| D | Convert the remaining structures, atomics, ELF stack and fork. Delete aliases, region bookkeeping, the reservation pool and host fault retry. | Exercise the real syscall dispatcher with guest addresses, shared futex aliases and a fresh executable stack. |

The memory tests use `dockless_testing.h` without a vCPU. From the repository root, for example,
run `timeout 300 swift test --filter 'GuestAccessTests|MemoryTests'`. The real container checks
also exercise the hardware page tables, signal delivery and vCPU transitions.

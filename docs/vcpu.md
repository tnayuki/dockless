# EL0 execution

Dockless is the kernel. A backend executes one arm64 user thread until the host has work to do.
[vcpu.h](../Sources/CDockless/vm/vcpu.h) declares direct C functions. There are two
implementations: [vcpu_hvf.c](../Sources/CDockless/vm/vcpu_hvf.c) on Hypervisor.framework, and
the translator in [vcpu_bt.c](../Sources/CDockless/vm/vcpu_bt.c) and
[bt_translate.c](../Sources/CDockless/vm/bt_translate.c) for Macs without it.
[vcpu.c](../Sources/CDockless/vm/vcpu.c) picks one by `vcpu_translate`, set by the engine's
`--translate` option (or `DOCKLESS_TRANSLATE`) before `vcpu_vm_init`. The fields of the
task's embedded `vcpu_t` belong to the backend.

## Lifetime and state

The startup thread allocates RAM and its chunk counts, then calls `vcpu_vm_init` once before
starting tasks. Later, `lay_ipa` calls `vcpu_vm_map_layer` under the layer lock to expose a
file mapping for reads and execution. Failure leaves the file on the ordinary read path.

Each task has a host thread. It acquires a slot, calls `vcpu_create` with its address space
and memory order, restores registers, then publishes `has_vcpu`. Only that thread runs the
vCPU, accesses its registers, changes its settings or calls `vcpu_destroy`. Parking saves the
registers and releases the vCPU and slot. Unparking creates a fresh vCPU. Some waits keep
the slot while enough are free. A task can therefore finish a syscall on a different vCPU.

* `vcpu_get_regs` and `vcpu_set_regs` transfer X0–X30, SP_EL0, PC, PSTATE including NZCV,
  TPIDR_EL0, TPIDRRO_EL0, FPCR, FPSR and Q0–Q31. Fork copies this state. Exec installs a
  fresh image and calls `vcpu_switch_mm` to select its address space.
* At an SVC, `vcpu_get_call` reads X0–X8, X29, X30, SP and PC. The frame pointer and link
  register let the host dump a blocked thread. `vcpu_set_x` writes individual results.
  Tests without a VM supply the call context directly and read the result there.
* `vcpu_sp`, `vcpu_set_sp`, `vcpu_pc`, `vcpu_set_pc`, `vcpu_set_pstate` and `vcpu_set_fp`
  support syscall restart and signal frames. Sigreturn accepts only NZCV from the saved
  PSTATE and restores FP and SIMD state when the frame has an FPSIMD record. The next
  `vcpu_run` resumes with the edits.
* `vcpu_read_id` supplies the value for an emulated ID register read, or zero if unavailable.
  The kernel decodes the MRS, writes the destination unless it is XZR and advances PC by four.
* `vcpu_set_tso` selects Arm ordering or x86-64 ordering for FEX. PR_SET_MEM_MODEL records
  the choice only on success and returns EINVAL on failure. Clone inherits the choice,
  recreation must honor it and exec selects the mode for the new image.
  [x86-64 tasks](x86.md) require TSO throughout execution.

## Exits and synchronization

The task loop calls `vcpu_run` once per exit. It sets `in_guest` before entry, clears it on
return and increments `guest_runs` on every return, including retries. All three operations
are sequentially consistent.

| Exit | Action |
| --- | --- |
| `VCPU_EXCEPTION` | Dispatch the arm64 syndrome (ESR), fault address (FAR when valid) and EL0 PC. PC points past SVC and at the faulting instruction for a retryable fault. |
| `VCPU_KICK` | Check for stop, death and pending signals at a resumable instruction boundary. |
| `VCPU_RETRY` | A cancellation caught an exception in progress. Run again before changing registers or delivering signals. |

`vcpu_kick` is the cross-thread operation. Signal senders and membarrier hold `proc_lock`
to keep the task alive. A kick requests a prompt exit and may race with parking or a
natural exit. It carries no signal data and does not wait. Signal code also interrupts
blocked host calls and retries while necessary. Membarrier waits until each target has
left guest execution, changed its run count or disappeared. A backend must provide the
memory barrier and instruction synchronization that this exit represents.

The task loop consumes its own `tlb_flush` and the address space's `tlb_dirty` after signal
delivery. `vcpu_flush` must invalidate stale translations across vCPUs before the caller
executes another EL0 instruction. A task keeps its own request through parking so another
thread cannot consume it early. An exiting task passes outstanding work to the shared flag.
Parking before a requested flush has run loses it with the vCPU, so the task requests it again.

Another vCPU can hold a stale translation until the flush runs. A chunk whose last reference
goes therefore waits in a quarantine, tagged with the latest flush generation from
`tlb_flush_issue`. `vcpu_flush` takes a new generation, and the backend calls `tlb_flush_done`
once that flush has completed on every vCPU. Chunks released before it then return to the
allocator. This is Linux's order: flush, then free. A release that asks for no flush (the entries
already invalid, a pin let go) or a flush lost with its vCPU still gets one: while chunks wait and
no flush issued since covers them, the next vCPU to run flushes first. With all of guest memory in
use and some of it waiting, the allocator first requires every vCPU to flush before it runs again
until a flush issued after the last of those chunks began waiting completes (an older pending
flush, which may be past its `tlbi`, begins again), then
checks whether any is in guest code. With none, the waiting chunks go at once. Otherwise it kicks
every vCPU out, so each flushes going back in and reports it at its next exit, and the allocator
takes the first chunk let go before it drops its lock. A vCPU going back in only to hand the host
an exception it has already taken does not flush: that would return past the exception.

## Hypervisor.framework

HVF maps RAM read/write/execute. TTBR0 selects the mm's root and ASID. ASIDs are 16 bits; a
dead mm's ASID is queued, in a ring, with the flush generation of its release and handed out
again once the 65535 fresh ones are used. If no flush has completed since, the new mm's first task flushes the
TLBs before it runs, so the old entries cannot serve it. TTBR1 maps a single
EL1 vector page at KERNEL_VA, also used for VBAR. Creation configures 4 KB page walks,
memory attributes, EL0 FP/SIMD and counter access, a zero virtual timer offset (the guest's
CNTVCT_EL0 is `mach_absolute_time`, which the [vDSO](vdso.md)'s data page assumes) and, for
TSO, ACTLR_EL1.EnTSO.

Each of 16 entries executes `hvc #index` then `eret`. Vector 8 reports a synchronous EL0
exception. The backend reads ESR_EL1, FAR_EL1 and ELR_EL1. A cancellation at the first
instruction of a vector returns `VCPU_RETRY` so a signal handler cannot replace the
registers of a pending syscall. Unexpected vectors and other exits, including a virtual
timer exit, are fatal. Guest signal timers use host scheduling.

ELR_EL1 and SPSR_EL1 hold the return PC and PSTATE after an exception. A fresh vCPU or
one canceled at EL0 has live PC and PSTATE instead. When needed, the backend copies them
into the return registers and selects ERET_STUB. A pending flush selects FLUSH_STUB,
which runs `tlbi vmalle1is`, `dsb ish`, `isb` and `eret`. The flush has completed once the
vCPU has passed the `dsb`.

## The translator

The translator runs guest code on the task's own host thread, a block at a time. A block is
up to 64 instructions of one guest page, ending at an unconditional branch, `isb`, `svc` or `brk`.
It goes on past a conditional branch, whose taken side is an exit after the block's code. A direct
branch's exit is a site the run loop chains straight to the target's block once it has been
translated (one `b` replacing another, safe while other threads run it); an indirect branch
looks the PC up in a 16384-entry jump cache in the vCPU's context right at its own site, so
each has its own host branch to predict, and takes the dispatcher, which leaves for the run
loop, on a miss. Each block checks `POLL` on entry, since chained blocks pass no dispatcher.
An exit to a block at a higher address skips that check and the reload of x15-x17 (its fast
entry): every loop still passes a check, on the way back. Blocks live in a 1 GiB `MAP_JIT`
arena; an address space indexes its own, by PC and by page. Nothing in the arena is freed
alone. Once its last eighth is in use, the next pass of any run loop closes a gate, sets `POLL`
everywhere and waits until every vCPU is out of translated code. Then every block of every
address space goes, the arena starts again, and the jump caches empty themselves by generation.

Guest x0-x30 except x18 stay in the same host registers. The host SP points at the vCPU's
context ([bt.h](../Sources/CDockless/vm/bt.h)), so the guest SP, x18, x15-x17 while the
dispatcher runs, PC, flags, TPIDR and the exit fields are SP-relative slots; the host stack
lies below the context, where a host signal frame lands. `bt_enter` saves the host's
callee-saved state in the context and loads the guest's; `bt_exit` reverses it and returns
the exit reason.

Instructions the decoder knows are copied as they are, with x18 and SP renamed through
temporaries; anything else is an undefined-instruction exit. A copied instruction the host
does not implement raises SIGILL, which maps back through the block's notes to the guest
PC as an undefined instruction. Branches compute the next PC into x16. ID registers come
from the host's `hw.optional.arm.*` features with SVE, SME, MTE, pointer authentication and
the random-number instructions hidden; pointer-authentication hints are NOPs. Counter reads (`CNTVCT_EL0`, `CNTFRQ_EL0`, and
`CNTPCT_EL0` turned into `CNTVCT_EL0`) are copied, so the guest reads the dockless process's own counter, whose base
need not be `mach_absolute_time`'s; the [vDSO](vdso.md)'s data page is drawn against that counter in this mode. `CTR_EL0`
says DIC=0, so a JIT issues `ic ivau`, which drops the blocks with code in that cache line, and
those of any other page, in any address space, whose code came from the same physical line. A W^X JIT
writes and flushes through one mapping and runs another, and processes share a JIT's buffer,
as a physically indexed, inner-shareable instruction cache allows.
`wfe` and `wfi` become `yield`. TSO is refused: x86 tasks get FEX's own ordering instead
(`CONFIG_TSOENABLED`), and the code FEX publishes or patches drops the blocks made of those
bytes from the host, so FEX's dispatcher is given no lines to `ic ivau`. FEX takes the features it may emit from the same ID
registers the translator shows a program, not from Hypervisor.framework's configuration, which a
Mac without it does not have. A CI runner is such a Mac: the integration tests run there under
the translator, and only the comparison with the hardware is skipped.

Memory accesses go through a 4096-entry software TLB, each tag beside its host addend so one
`ldp` loads both (indexed by page number with its higher bits folded in, so a stack page and a
library's 16 MB apart do not evict each other),
filled by walking the mm's own page tables (`bt_walk`) with the same fault status the MMU
would give, so the paging code sees the syndromes and fault addresses it gets from HVF. Past a
TLB miss the host predicted as a hit, the access goes to host address 0, under the host's
`__PAGEZERO`, not to one computed from another page's addend: a mask made from the tag
comparison (the flags are the guest's, so not CSEL and CSDB) keeps a speculative access from
reading the engine's memory.
Accesses that must stay within 16 bytes (atomics, exclusives, ordered accesses) are checked
and fault with an alignment status, as does an access based on an SP that is not 16-byte
aligned (SCTLR_EL1.SA0, as Linux sets it); an ordinary access crossing a page goes through a
bounce buffer in the context: the host fills it for a load, and copies it out after a store,
once both pages check writable; should another thread have taken one away meanwhile, the
store faults as itself, its base register put back from before its writeback. Exclusives become compare-and-swap on the host address the load-exclusive saw. The
registers an access borrows are spilled to the context once for a run of accesses and of the
instructions between them that name none of them; a branch, an exit or an instruction naming
one restores them. A run's exits restore them too, and a copied instruction's SIGILL takes them
from the spill slots.

An access that misses leaves for the run loop with little code of its own: its description
(`bt_mem_t`) lies in the arena behind the branch out, and the host reads there what the access
is and which registers are spilled. Once the TLB has the page the vCPU goes back in behind
that description, to the access itself, still in the pass it was in. Only a fault, or an access
to a page with a watched byte, restores the guest's state and starts again from its PC.
In FEX's code an ordered load or store (`ldapr`, `ldapur`, `stlr`, `stlur`) that crosses 16
bytes within a page becomes a plain access with a `dmb`, as FEX's own handler makes it on
Linux. Across pages, and for atomics, it still faults and the engine performs it
([x86.md](x86.md)). The engine's lock is what keeps a store from being lost inside such an atomic,
so before the first one every vCPU is told to leave all of these accesses to the engine, for good
(`vcpu_split_lock`).

A kick sets `POLL`, which the next dispatch sees, so a tight loop leaves within a block.
`vcpu_flush` carries the range of the entries the task changed (`tlb_changed_at`; all of them
when another thread changed some, or the range is not known). The translator takes a flush
generation, records the range in a ring by generation and sets `POLL` on every vCPU in
translated code. Each vCPU takes in the flushes since the generation it last saw, dropping the
entries of each range, or its whole TLB for a wide range or one the ring no longer holds; a flush
has completed once every vCPU in translated code has seen it, and `tlb_flush_done` is called
with that minimum. The flushing vCPU waits for that before it runs again, as `dsb ish` after a
broadcast `tlbi` would, since a fast entry lets another vCPU run on past its `POLL`. A memory
exit that reads or writes guest memory from the host counts as being in translated code, so a
chunk freed meanwhile waits for it too. Code invalidation (unmapping, copy-on-write, `madvise`, `ic ivau`) drops blocks
from the address space's index, unchains the exits chained to them and bumps its generation,
recording where the blocks each generation took start. Only blocks with code in the changed bytes
go. FEX appends its translations to a page that already runs and patches a branch at a time, and
dropping the whole page each time had most of a starting JVM's code translated over and over.
A vCPU that sees a new generation drops its jump cache entries for those blocks, or all of them
when it is more than 1024 generations behind. A dropped block's code stays in the arena, since a
vCPU may still be running it. A task that gives its vCPU up for a wait gets one back that ran the
same address space, if there is one, and catches up from there instead of with both caches empty.

A miss looks its target up in the address space's index without the lock. A new block is translated
outside the lock too, and thrown away if any code of the address space was invalidated meanwhile
(`seq`): then it is made again under the lock, as it always is while there are breakpoints.

The decoder follows the hardware where the architecture leaves a choice: fields that should be
ones are ignored for exclusive and ordered accesses and required for compare-and-swap, and the
unpredictable writeback and pair forms the hardware rejects are undefined. A test runs random
instruction sequences (Guest/insnfuzz.c) under both backends and compares the signal, registers,
flags, vector registers and memory after each.

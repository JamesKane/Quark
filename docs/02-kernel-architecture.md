# 02. Kernel Core Architecture (`quark.core`)

`quark.core` (`src/core/`) is a portable, hardware-agnostic freestanding C++26 micro-kernel core parameterized solely over any type satisfying the `HwDevice` C++26 concept.

---

## 1. Entry & Exit Model (`src/core/kernel.cppm`)

The architecture layer enters the core exclusively through:

```cpp
template <HwDevice H>
Exit Kernel::entry(H& hw, CpuId cpu, Entry event);
```

- **`Entry`** (`qstd::Variant`, `src/core/hw.cppm`): `EntrySyscall{ number, args }`, `EntryFault{ info }`, `EntryTimer{}`, `EntryLine{ SlotIdx<LineTag> }`, `EntryIoFault{}`, `EntryCrossCpu{}`.
- **`Exit`** (`qstd::Variant`): `ExitRun{ GenId<ThreadTag> }`, `ExitIdle{}`, `ExitHalt{ uint8_t code }`.
- **Single-entry discipline:** A halt (`DEBUG_OP` 1 from the root domain) is sticky: every later entry returns the same `ExitHalt`. Otherwise every entry samples `hw.now()`, sweeps draining frames and DMA loans, handles the event (timers also expire blocked-call deadlines and lease grace deadlines), destroys endpoints, signals and WaitSets left without a reference, advances dying-domain teardown by a bounded budget, settles stops and suspend waiters, selects the highest-priority runnable thread on `cpu`, and re-arms `hw.set_timer(cpu, deadline)` with the earliest deadline. **Cross-CPU kicks:** `hw.notify(cpu)` is sent at most once until that CPU next finishes an entry. At the end of every entry, each other CPU that needs one is kicked: an idle CPU with an eligible ready thread, a CPU whose thread must stop, or a CPU running below the best ready thread it may take. A CPU whose running thread is killed is also kicked. Right after sampling `hw.now()`, `account_running(cpu)` charges the time since that CPU's previous entry to the thread that was running on it (idle time is not charged).

---

## 2. Domains, Quotas & Capability Directory

- **Hierarchical Domains:** Root domain starts with unlimited frames/objects and permissive `DomainPolicy`. Child domains carve `FrameCount` and `ObjectCount` quotas from their parent and may only narrow `DomainPolicy` (`exec_mint`, `spawn_domain`, `hardware_lease`, `bad_handle`). Enforcement:
  - **Rule checks:** `exec_mint` (`MEM_CLONE_COW` to `ReadExec`), `spawn_domain` (`DOMAIN_CREATE`) and `hardware_lease` (`LEASE_MINT`, `PART_MINT`, `HW_MINT`) are checked against the **calling** domain's own policy through `policy_denies`. `Deny` fails the call with `POLICY_DENIED`.
  - **`DenyAndKill`:** also fails the call with `POLICY_DENIED`, then `begin_domain_teardown` runs on the calling domain once the syscall completes. A rule therefore never kills any domain other than the one that tried the operation.
  - **`bad_handle = Kill`:** tears down the calling domain after any syscall whose completion, or any of whose batch items, reports `BAD_HANDLE`, meaning a handle that was never valid (unallocated slot, future generation, or malformed value). `REVOKED` (a stale handle) does not count, since it is a normal race with a peer's death. The policy in force when the call started applies.
  - **The root domain** is subject to the same rules if it narrows its own policy.
- **Two-level Capability Directory:** Each domain owns a tree of `CapDirRecord` nodes (fan-out `kCapDirFanout = 16`) over `CapChunkRecord`s (`kCapChunkSlots = 16` slots each), scaling past 256 handles per domain while staying fixed-capacity and zero-heap. Handle `SELF = (1ULL << 32)` (`HandleId::self_handle()`) always resolves to slot 0, generation 1.
- **Bounded Domain Teardown (`DomainPhase`):** `Alive -> Dying -> Dead`. While `Dying`, teardown advances on every kernel entry by at most `kTeardownBudgetPerEntry = 64` units. It drains capabilities (running close actions), kills threads, destroys owned endpoints/signals/waitsets/scheds, unmaps regions, re-parents surviving externally-mapped memories to the parent domain (preserving exact quota conservation), and refunds unused quota. Teardown does not touch lease objects by owner (Swift, LX6): the leases a domain minted, the windows, lines, streams, traps and parts minted from them, and its DMA loans go with their handles (closed by the drain) or with their lease. A `Dead` domain's slot is reaped (`try_reap_dead_domain`) once it has no children and no surviving owned memories; leases, streams and loans do not hold it, and their owner ids go stale. A loan that outlives its charged domain refunds nothing when it ends (C++ deviation: Swift refunds the slot, which may by then hold another domain). Outstanding handles then resolve to `REVOKED`.

---

## 3. Execution, Suspension, Faults & Scheduling

- **Orthogonal Thread State (`ThreadLifecycle`, `src/core/records.cppm`):**
  - `ThreadCreated{ entry_pc, stack_sp, arg0 }`
  - `ThreadActive{ sched, exec, arrival, stop }`
  - `ThreadDying{ exit_code }`

  The fault binding, CPU placement (`PlacementFloating`/`PlacementPinned`), priority-inheritance state and last syscall `Completion` live on `ThreadRecord` itself.
- **Execution (`ExecState`):** `ExecReady{ queued_level }`, `ExecRunning{ cpu, needs_init_frame }`, `ExecBlocked{ reason, deadline }`, `ExecInFault{ token }`. `BlockReason` is `BlockIpcReply`, `BlockIpcReceive`, `BlockWaitSet`, `BlockAddrWait`, `BlockStopped`, `BlockThrottled` (budgets) or `BlockSuspending` (a `THREAD_SUSPEND` caller waiting for its target to stop).
- **Suspension (`StopOverlay`):** `StopRunning{}`, `StopStopping{ active_tokens, settle }`, `StopStopped{ active_tokens }`.
  - A `Stopping` thread becomes `Stopped` (`ExecBlocked{ BlockStopped }`) the next time its CPU passes through `Kernel::entry`; a remote CPU is kicked with `hw.notify`.
  - **`THREAD_SUSPEND` of a thread running on another CPU blocks the caller** (`BlockSuspending`) until the target has stopped. The token is then the caller's completion: `REVOKED` if the target was resumed or is dying first, or `PEER_DEAD` if it is gone. A target that is not running stops at once, and the token is returned immediately. Suspending a dying thread is `REVOKED`.
  - `SuspendMode::SettleSyscall` is recorded in `settle`, but has no distinct effect yet: there are no restartable syscall continuations to wait for.
  - `THREAD_WRITE_STATE` returns `NOT_STOPPED` unless the stop overlay is `StopStopped` or the thread is `InFault`. It returns `BUSY` if the overlay is `StopStopped` but the thread is not yet parked in `ExecBlocked{ BlockStopped }`.
  - Closing the last `SuspendToken` resumes the thread.
- **Fault Handling:** Faults escalate through `FaultStage::Thread` (thread binding) and then `FaultStage::Domain` (domain binding). With no binding left, the owning domain is torn down. The handler receives a `ThreadCap` with `Suspend | StateRead | StateWrite`.
  - **Preallocated records (Swift parity):** `THREAD_CREATE` charges 3 objects: the thread plus a `FaultRecord` and a kernel-fault `CallRecord` that it owns until it is reaped (`ThreadRecord::fault_slot`/`fault_call_slot`). Between faults they are unnamed placeholders. Delivery releases and reallocates them, which takes the same slot back off the LIFO free list under a new generation, so delivery never fails for lack of arena space. Resolving a fault, or consuming its call, only revokes the record's handles. Interrupting or reaping a thread whose fault call is still queued withdraws that call, so no server receives a stale fault.
  - `FAULT_RESOLVE` dispositions: `Resume` (0) continues at the trap frame's resume address; `EmulateReturn` (1, `a2 = r0`, `a3 = r1`, `a4 = carry ∈ {0,1}`) first writes a foreign-syscall return through `hw.thread_emulate_return`, then continues the same way; `TryNext` (2) escalates to the domain stage, or tears the domain down from there; `TerminateThread` (3) kills the thread.
  - `EmulateReturn` targets are, per arch: amd64 `rax`/`rdx` and `RFLAGS.CF`; arm64 `x0`/`x1` and `PSTATE.C`; rv64 `a0`/`a1` and `t0`, which is set to 0 or 1 because RISC-V has no flags register (the FreeBSD/riscv error-flag convention).
  - `EmulateReturn` is accepted for any fault class. For `ForeignTrap` the resume address is already past the trap instruction; for other classes the faulting instruction re-executes with the new register values.
- **Scheduling (`SchedRecord`):**
  - `Fixed` priority (`0..=63`), with a per-context `SchedCeiling` and an intrusive O(1) priority-bitmap run queue (`run_queue.cppm`).
  - **Order within a level** is by `arrival`, then thread index. `THREAD_START` and the end of a throttle set `arrival = now`; a preempted thread is re-queued at `now`; `THREAD_YIELD` sets `max(arrival, now) + 1`, so a yield always goes behind its peers even when no time has passed; a woken thread takes `max(arrival, now)`; resuming a suspended thread and resolving a fault keep `arrival`.
  - Futex priority inheritance (`PriorityState{ base, boost }`, `propagate_pi_boost`). Ownership lives only in each wait record's `owner_thread`, and a thread's boost is recomputed from every record that names it, so it may own any number of waits. A displaced or handed-off owner is recomputed without the record. The invariant `OwnedWaitMismatch` checks that a record's owner is a live thread.
  - **CPU-time accounting:** each entry adds the elapsed interval to `runtime_ns` of the running thread's context, then of each ancestor reached through `charge_parent` (at most 16 levels).
  - **Replenishing budgets** (`Replenishment{ budget, period }`, set by `SCHED_CREATE` or `SCHED_CONFIGURE` op 1):
    - **Charging:** every budgeted context in the chain is charged too. A window opens at the first charge at or after the previous window's end and lasts `period` from the end of that charged interval. Use within a window is capped at `budget`.
    - **Throttling:** when any context in a thread's chain has spent its budget, the thread is throttled on that context. This applies to the running thread (it is descheduled, and its completion is delivered when it runs again) and to ready threads. A throttled thread is blocked (`BlockThrottled`) on the context's head-inserted throttle list, and `SCHED_INFO(Time).r1` counts these throttles.
    - **Release:** when a window ends, the context's throttled threads become ready, or stopped if suspended meanwhile. A thread whose chain is still spent elsewhere is moved to that context without counting again.
    - **Timer:** each entry arms the timer for the earliest of: the end of each spent window that has throttled threads, and the moment the running thread's chain runs out.
    - **Policy rules:** under a budgeted parent, `SCHED_CREATE` requires `charge_parent` and a budget (`POLICY_DENIED`), and a charging context cannot be set unlimited.
    - **Changing a budget** starts it afresh (use, window and throttle count reset) and releases the context's throttled threads.
    - **Other interactions:** `SCHED_BIND` takes a throttled thread off its list. Killing a thread unlinks it. `THREAD_INTERRUPT` leaves a throttled thread alone.
  - **Destroying a context with charged children** revokes its handles and refunds its quota, but keeps the record, retired: its children still charge it and can be throttled on it. It is freed, releasing any threads throttled on it, when its last charged child goes. The cascade frees every retired ancestor left without children, however deep the chain (charging stops at 16 levels; nesting does not). A parent link exists only when the child charges it.
  - The last live thread of a domain exiting (`THREAD_EXIT`, or the `TerminateThread` fault disposition) tears the domain down; an unstarted thread counts as live. `THREAD_START` range-checks a pinned CPU before checking the thread's state; a floating thread's home is the boot CPU. A `SuspendRecord` outlives a killed target until its token is closed.
  - `SCHED_BIND` requires a started (`Active`) thread; a created-but-unstarted or dying one returns `INVALID`.
  - **Destroying a context unbinds its threads** (`ThreadActive::sched` becomes empty), following the original kernel's "unscheduled" state. An unbound thread is parked: the run queue never holds it, even when it is `ExecReady`. A running one is descheduled at once, and its completion is delivered when it runs again; a blocked one parks when woken. `SCHED_BIND` to a live context resumes it. A context that later reuses the slot neither counts, charges nor re-prioritises such a thread.
  - **`SCHED_INFO`** (requires `SchedRight::Info`) returns the original Quark ABI v1 layout: `Time` → (`runtime_ns`, throttles, started threads bound to the context), `Class` → (`0` `Fixed`, priority, `0`), `Feedback` → (runnable, blocked, raises) of bound workqueue feedback.
  - **TimeConstraint** (`SCHED_CONFIGURE` op 2: budget ≤ constraint ≤ period):
    - **Priority:** the context's threads run at base priority 97, above every fixed priority.
    - **Admission:** needs `SchedCeiling.allow_time_constraint` (`POLICY_DENIED`). The summed density (budget / constraint, in ppm, rounded up) of all live TimeConstraint contexts must stay within `BootConfig.tc_density_ppm` (default 700 000) × `cpus`, otherwise `CONFLICT`.
    - **Windows:** a window opens when work is waiting, or on a charge after the previous window, and sets a deadline `constraint` after its start. A deadline that passes while work waits and budget is unspent counts a miss (`SCHED_INFO(Class)` = `(misses, 97, 1)`). The budget throttles like a replenishing budget, and pending deadlines arm the timer.
    - **Switching back:** setting a fixed priority turns the context into a fixed, unlimited context; setting a budget turns it into a fixed context at the default priority.
  - **Workqueue feedback:** op 3 binds a signal (requires `Raise`) and a target concurrency; op 4 clears the binding. `SCHED_INFO(Feedback)` reports the binding's counters, which, as in the original kernel, nothing updates yet.

---

## 4. Memory, Virtual Regions & CoW

- **Strict `W^X` Memory Objects:** `mem_create` accepts only `ReadOnly` or `ReadWrite` (the decoder rejects `ReadExec` and `None` with `WxViolation`). Executable memory is minted exclusively via `mem_clone_cow` with `ReadExec`, which requires the `Read` right and `DomainPolicy.exec_mint == PolicyRule::Allow`. The clone copies frames and calls `hw.sync_instructions(frame)` on each. A memory's `max_prot` bounds every mapping of it, and `check_invariants()` re-verifies this (`WxViolation`).
- **Hierarchical `Region` AVL Tree (`range_tree.cppm`):** Each region tracks child subregions and mappings in an intrusive AVL tree augmented with `max_gap` for O(log N) first-fit kernel placement.
- **Range semantics of `REGION_UNMAP` / `REGION_PROTECT` / `REGION_MAP`:**
  - `REGION_UNMAP` removes every mapping lying wholly inside the range and leaves partly covered ones. An empty range is `OK`. A range overlapping a subregion is `INVALID` and removes nothing.
  - `REGION_PROTECT` may span several mappings. The range must be covered without holes (`OUT_OF_RANGE`), may not overlap a subregion (`INVALID`), and every covered mapping must allow the new protection (`WX_VIOLATION`). Nothing changes unless all checks pass. A mapping that straddles an edge of the range is first split, so the part outside keeps its protection. Each new record is one object charged to the region's owner, and both pieces keep their memory or window reference. Each covered page is then unmapped and, unless the new protection is `None`, re-installed from its backing. This makes `None` to readable reachable, and keeps a CoW page read-only in hardware so its first write still faults.
  - `REGION_MAP` with `prot=None` installs no PTEs. The frames still count the mapping.
  - `REGION_MAP` treats the backing handle as a window only if it resolves with the map right the protection needs (`MapRw` for writable, else `MapRo`). Otherwise it is resolved as a memory, so a window handle lacking that right fails `KIND_MISMATCH`.
- **Fail-Closed Frame Reuse After TLB Flush:** Every path that removes live PTEs of pool frames calls `hw.flush(space)` and records the returned `FlushEpoch` as each affected frame's `pending_flush`:
  - region unmap and region destroy (`unmap_and_free_mapping`);
  - `REGION_PROTECT`, since another CPU may keep the old, possibly more permissive PTE cached until the shootdown completes;
  - a partially installed `REGION_MAP` that is rolled back.

  An epoch that has already reported `Failed` is sticky; a later epoch never overwrites it (`note_frame_flush`). `FrameTable` has a single zero-reference transition, shared by dropping the last sharer, map ref or DMA loan. A frame with a `pending_flush` that `hw.flush_status` does not report `Done` enters `FrameDraining{ flush_epoch }` instead of the free list. `Kernel::entry` (and `MEM_CREATE`) sweeps draining frames back to `FrameFree` once the epoch reports `Done`. A `Failed` epoch keeps the frame quarantined permanently. The `HwDevice` contract requires strictly increasing epochs that complete in issue order, with `Failed` terminal.
  - A failed `REGION_PROTECT` shootdown is not reported to the caller (flushes may complete asynchronously). It only guarantees that the affected frames are never reused.
- *Not yet implemented:* resumable `K`-page step machines. CoW clone and bulk region map/unmap/protect currently complete within one entry, bounded only by the 64-item batch limit and arena/frame capacities.

---

## 5. Synchronous IPC, Signals, WaitSets & Address Waits

- **Synchronous `Endpoint`/`Call`/`ReplyToken`:**
  - `ipc_call` validates all arguments and capabilities before allocating a `CallRecord`; moved capabilities are marked `CapSlotReserved` and transferred atomically at `ipc_recv`.
  - Failed `ipc_reply` consumes nothing (linear capabilities cannot be lost).
  - `ipc_reply_recv` validates the receive endpoint and buffer before replying; if receive fails post-reply, `r1 = 1`, whether it fails at once or later (timeout, endpoint destroyed, `THREAD_INTERRUPT`). Every wake of a post-reply receive with a non-`OK` status goes through `with_replied_prior`.
  - Caller timeout or death moves an in-progress call to `Abandoned`; server/endpoint death wakes callers with `Status::PeerDead` and restores reserved moved caps.
- **Last reference (Swift c145a81):** an endpoint, signal or WaitSet is destroyed at the end of the entry that dropped its last reference (`reap_unreachable_waitables`, before dying-domain teardown advances). A reference dropped by teardown itself is reaped on the next entry, as in Swift. A copy carried by a queued `IPC_CALL` counts as a reference: the object survives until the call is delivered, which installs a handle, or discarded (timeout, endpoint destroyed, caller killed), when it is checked again. Destroying an endpoint can discard calls carrying the last copies of other objects, so the reap repeats until nothing changes. On destroy, blocked receivers get `PEER_DEAD`, WaitSet waiters `REVOKED`, and watchers a source-dead event.
- **Coalescing `Signal` & `WaitSet`:** Registrations are stored in an intrusive AVL tree keyed by unique `RegKey`; events coalesce in place on a ready queue so notifications are never dropped.
- **Futex (`AddrWait` / `AddrWake`):** Supports private and shared 32/64-bit waits with priority-inheritance owner handoff.

---

## 6. Hardware Leases & Fail-Closed DMA

- **Boot (Swift `createBootLease`, `installBootInfo`):** the root table holds, in order: self, the root region, the root sched, the init thread (all rights), then the boot lease's manage handle (`copy|manage|watch`, 0x0D) and hold handle (every right but `manage`, 0x3FB). The boot lease spans MMIO `[0x1000_0000, +16 MiB)`, RIDs 0-0xFFFF, buses 0-255, ports 0x100-0x3FF, wires 0-63, 32 MSIs and 64 objects. `BootInfo.pci` carries both handles and the MMIO ranges; `pci_rid_*` and `pci_bus_*` carry the ranges; `pci_flags` sets `MSI` (budget > 0), `WIRED` (has wires) and `MASTERS_CONFINED` (the IOMMU confines). The BootInfo page's memory handle is closed before init runs.
- **Lease phases (`LeaseState`, Swift `LeasePhase`, numbered as `LEASE_QUERY` 0 reports them):** `Minted (1) -> Held (2) -> Quiescing (3) -> Severing (4) -> Clear (5) -> Ended (6)`. Only a `Held` lease can mint children, hardware objects or parts (`LEASE_ENDING` otherwise).
- **Ending a lease (Swift `beginLeaseEnd`):** `LEASE_END` (manage; the manager must finish it) and `LEASE_RELEASE` (hold; the kernel finishes it, `ack` Auto) end the subtree children first, each child with the kernel's ack. Every lease ended announces `lease_quiescing`. A `Held` lease given a grace (`LEASE_END` r1 != 0, an absolute time) goes `Quiescing` until that time passes on a timer entry or a holder calls `LEASE_DONE`; anything else starts severing at once. A second `LEASE_END` with a grace while quiescing is ignored; one without a grace severs now. A lease already `Severing`, `Clear` or `Ended` is left alone (the call still succeeds).
- **The sever (Swift `advanceLeaseSever`, at most 32 steps per call, resumed on timer entries):** release its traps; block each stream (function to `Decode`, `io_block`, `revoked` event, handles revoked); release its parts; unmap each window (handles revoked) and wait for the TLB flush; mask and unroute each line (`revoked` event, handles revoked); turn the lease's first RID `Off`; wait for every stream's block to sync and for every child to end; then free every loan on its streams (whatever the loan's state), its streams, windows and lines, go `Clear` (`lease_clear` event) and, with the kernel's ack, `Ended` at once. Severed objects do not refund the lease (so `LEASE_QUERY` 4 keeps the MSIs its lines used). A failed flush or sync stalls the sever for good (`HardwareStalled`, `LEASE_QUERY` 0 answers `0x104`, `revoked` event): nothing it still pins is released.
- **Finishing (Swift `finishLeaseEnded`, `tryReleaseLease`):** `LEASE_DONE` needs `hold` while `Quiescing` (it ends the grace) and `manage` while `Clear` (it finishes); in any other phase it answers `LEASE_ENDING`, and a missing right answers `NO_RIGHTS`. An `Ended` lease returns its MSI budget and quota + 1 to its parent and moves on a parent waiting in its sever. It is freed (source-dead event) once it has no handles and no children, and its parent may then be freed in turn.
- **Closing lease handles (Swift `onLeaseHandleClosed`):** closing the last `hold` handle of a `Held` or `Quiescing` lease ends it (kernel's ack); closing the last `manage` handle ends a `Minted` lease, and otherwise hands the finish to the kernel, finishing a `Clear` lease at once. Attenuation only adjusts the counts. A dying owner's leases are still ended directly by teardown (LX6 pending).
- **`LEASE_MINT` (Swift `sysLeaseMint`):** needs `MintChild` on a `Held` parent. The whole spec is decoded first (`len == 0` with a nonzero base, misalignment, or `lo > hi` fail `INVALID`), then containment in the parent (`INVALID`), then overlap with a live sibling (`CONFLICT`, before any budget), then the parent's MSI budget and `quota + 1` of the parent's object quota (`BUDGET_EXCEEDED`). The caller's domain is not charged: leases and the windows, lines, streams, traps and parts minted from them count only against their lease (L3); DMA loans still charge the attaching domain. The child starts `Minted` with `grantable` = the parent handle's `mint_child|mint_part|mmio|irq|dma|trap`, and the caller gets a `copy|manage|watch` handle. Ending a child returns `quota + 1` to the parent.
- **`LEASE_GRANT`:** the mask is checked first (`INVALID`); the lease must be `Minted` (`LEASE_ENDING` otherwise, so a lease is granted once) and becomes `Held`. The holder handle carries `copy|hold|watch | (grantable & mask)`. Each lease counts its handles, its `hold` handles and its `manage` handles across insert, close, copy, transfer and attenuation; `LEASE_QUERY` 5 answers `(holders, managers, 0)`, and the invariant checker recounts all three. It also recounts each lease's `objects_used` (quota + 1 per child plus one per window, line, stream, trap and part) and `msi_used` (child MSI budgets plus MSI lines). If the handle insert fails, `LEASE_MINT` releases the child and `LEASE_GRANT` returns the lease to `Minted`.
- **Minting from a lease (`HW_MINT`, Swift results):** a resource outside the lease's spec fails with `INVALID`, checked before the lease's object budget. Results by kind:
  - **Window:** `(handle)`.
  - **MSI:** the MSI budget is checked first; the line uses the lease's first RID. It returns `(handle, 0, 0)`; the MSI message is not reported. The index is not bounded by the budget.
  - **Wire:** `(handle)`.
  - **Stream:** `UNSUPPORTED` when the IOMMU does not confine; otherwise `(handle, iova_bits, granule bytes)`. The handle is inserted before `io_bind`, since the hardware has no synchronous unbind to undo; a failed bind takes the handle back. The RID's function then gets bus mastering (`function_control(rid, DecodeAndMaster)`).
  - **Config trap:** scoped by the lease's **bus** range (`INVALID` without one); `TRAP_QUERY` returns `(0, bus_lo, bus_hi)`.
  - **Port trap:** `(handle, 1)`.

  No kind rejects a duplicate (same MSI (RID, index), wire or stream RID), as in Swift.
- **Trap access (`HW_OP` read/write):** a config read needs the RID's bus (`rid >> 8`) inside the trap's bus range; a port access needs RID 0. Both fail with `INVALID`. Config writes are `POLICY_DENIED`. Two C++ deviations, both keeping an access inside the lease: a config access must stay inside the function's 4 KiB space, and a port access must fit in the range for its whole width (Swift checks only the start port).
- **Lines:** an interrupt on an armed line makes it pending (masking a level line) and raises the line event. An interrupt on a line that is already pending only records `again`, with no new event. `LINE_ACK` on a line with `again` clears the flag, keeps the line pending, and writes `again = 1` at item offset +4. Otherwise the ack re-arms the line (unmasking it) and writes 0.
- **`LEASE_QUERY` ranges (selectors 1-7, Swift layouts):** an absent range answers `(0, 0, 0)`; a present RID, bus, port or wire range answers `(lo, hi, 1)`; MMIO answers `(base, len)`; MSI answers `(remaining)`. An MMIO index ≥ 4 or a port index ≥ 2 is `INVALID`.
- **Parts (Swift `sysPartMint`, `sysPartClaim`, `sysPartRevoke`):** `PART_MINT` needs `MintPart` on a `Held` lease whose RID range holds the RID (`INVALID`) and one object of its quota; it answers `(handle, rid)`. Several parts may share a RID. A part is `Offered`, `Claimed` (naming its child lease) or `Spent` (that lease freed), and it lives until its lease's sever releases it: closing its handle changes nothing. `PART_CLAIM` needs `Claim` on an offered part of a `Held` lease (`LEASE_ENDING` otherwise). It makes a `Held` child lease for the part's RID, with the part's MSI lines as its MSI budget and quota 8, consumes the part handle, and answers a holder handle with `copy|hold|watch` plus the parent's grantable `mmio|irq|dma`. The function goes to `Decode`. The child has no manager; closing its holder ends it with the kernel's ack. The parent is not charged for this child and nothing is refunded when it ends (C++ deviation: Swift refunds `quota + 1` and the MSI budget it never charged, so the parent forgets its parts). `PART_REVOKE` needs `MintPart` and takes the lease's most recently minted part with that RID (`INVALID` if none): a claimed part's child lease ends with the kernel's ack, and the part's handles are revoked.
- **Teardown of Leased Objects:** Destroying a `Line` masks it (`hw.line_mask`). Destroying a `Stream` detaches its DMA loans and blocks the IOMMU context (`hw.io_block`). Destroying a `Window` unmaps its pages and calls `hw.flush`, but discards the returned epoch (no draining is needed: window frames are device MMIO, not pool frames).
- **DMA loans (`LoanState`, Swift parity):** a loan is `Active`, `Detaching`, `Quarantining` or `Quarantined`, plus the C++-only `Draining`.
  - **`DMA_ATTACH`** needs the stream not quarantined (`QUARANTINED`) and the memory's `Dma | Read` rights (plus `Write` for a writable access, which also needs `max_prot == ReadWrite`, else `INVALID`). The IOVA range must be clear of every loan on the stream in any state (`CONFLICT`). A page with no frame fails `NO_MEMORY`. Every frame is pinned and the loan handle inserted before the IOMMU is programmed, so a full cap table needs no device-side undo. If `io_map` fails on the first page, the loan is freed outright. If it fails later, the mapped pages are unmapped and an invalidation started. When that is already done, the loan is freed. Otherwise the loan stays pinned (`Quarantining`) and the stream is quarantined until `HW_OP` ReleaseQuarantine finds the invalidation drained. Either way the call fails `NO_MEMORY` with no handle.
  - **`DMA_DETACH` is polled.** The first call unmaps the pages, advances the stream's `unmap_epoch` and starts an invalidation (`Detaching`). While the invalidation is pending the call answers `BUSY` and the handle stays live. When it is done the handle is consumed, the frames are unpinned and the call answers `OK`. If it fails, the loan becomes `Quarantined`, the stream is quarantined, the loan's handles are revoked and the call answers `BUSY`. C++ also blocks the device context (`io_block`), a deviation.
  - **Closing a loan handle without a detach fails closed** (`close_loan_token`). The pages are unmapped (a detach in progress keeps its token), the loan becomes `Quarantining`, and the stream is quarantined, so new attaches answer `QUARANTINED`. The frames stay pinned until `HW_OP(ReleaseQuarantine)`.
  - **`HW_OP(ReleaseQuarantine)`** frees each `Quarantining` loan whose invalidation is done; one still pending (or a `Draining` loan) answers `BUSY`. C++ deviation: a `Quarantined` loan (failed invalidation) is freed only after a fresh invalidation, issued at or after the stream's latest unmap (`pending_release_sync`), completes; Swift frees it at once, while the IOTLB may still hold its pages. When nothing is left unsettled, the stream is rebound (undoing any `io_block`) and leaves quarantine.
  - **The per-entry sweep** finishes only `Draining` loans, and `Quarantining` ones whose stream is revoked (the charged domain's death does not release a quarantine, as in Swift). It never finishes a polled detach. Destroying a stream moves its loans to `Draining` and blocks its context. Failed invalidations of loans on streams destroyed by a last close are retried with a rotating budget (C++ deviation). A lease's sever does not use this path: it frees its streams' loans itself once their contexts are blocked, or stalls.
  - Only `Active` loans count as IOMMU translations in the hardware-agreement check.
- **IOMMU faults (`EntryIoFault`, Swift `handleIoFaults`):** at most 4 faults per entry (Swift `workK`), then `hw.notify(cpu)` to come back for the rest. A fault is recorded on every stream of its device context: saturating `fault_count`, last IOVA, reason and direction. It is signalled with `streamFault`, and it does not quarantine the stream. `STREAM_QUERY` 0 answers `(fault_count, last_fault_iova, loans | write << 32)`, where `loans` counts the stream's loans in any state; 1 answers `(last_fault_reason)`; 2 answers `(0, 0, 0)`.

---

## 7. Continuous Invariant Verification (`Kernel::check_invariants()`)

`Kernel::check_invariants()` returns `qstd::Expected<void, InvariantError>` (28 error kinds, `src/core/records.cppm`). Host unit and fuzz tests call it after operations, and the bare-metal smoke kernels call it after mapping init and before reporting success. It verifies:
- Run-queue and per-CPU running-state consistency, suspend-token counts, and that no `Stopped` thread is running (`RunQueueMalformed`, `CpuStateMismatch`, `StopCountMismatch`, `StoppedThreadRunning`)
- Strict `W^X` across all mappings and memories (`WxViolation`)
- Frame table structure, memory map counts, and DMA loan/pin counts (`FrameTableMalformed`, `MemoryMapRefsMismatch`, `DmaLoanMismatch`, `FrameLoanMismatch`)
- Region AVL tree ordering, balance, and gap bookkeeping (`RegionTreeMalformed`)
- Capability handle reference counts and endpoint/wait-set queue integrity (`HandleRefsMismatch`, `EndpointQueueMalformed`, `WaitSetMalformed`)
- Exact frame and object quota conservation across nested domains, and live-thread counts (`QuotaMismatch`, `LiveThreadsMismatch`)
- Dead-domain hygiene: no live threads in dead domains, no orphaned IPC callers, no dead domain left unreaped when it could be reaped, and consistent priority-inheritance wait ownership (`LiveThreadInDeadDomain`, `OrphanedIpcCaller`, `ReclaimableDeadDomain`, `OwnedWaitMismatch`)
- Lease tree well-formedness and non-overlapping sibling resources (`LeaseMalformed`, `LeaseOverlap`)
- SchedContexts: throttle lists, charged-children counts and retirement (`SchedMalformed`); budgets within their windows, time-constraint density within `tc_density_ppm × cpus`, deadlines inside their windows, no charged child with more runtime than its parent, and throttling only while spent (`BudgetViolation`)
- Scheduling: a ready thread queued at its effective priority (`SchedulingInversion`); a `Stopping` thread running on a kicked CPU (`StoppingWithoutKick`); no CPU that needs an entry left unkicked (`CpuNotKicked`, or `SchedulingInversion` when it is running something)
- A blocked thread's reason names a live call it made (not abandoned), endpoint, wait set or address record (`DanglingBlockReason`)
- No arena holds a record above its high-water mark (`LiveAboveHighWater`)

The host simulator adds a hardware-agreement check, `quark::sim::hw_disagreement(kernel, hw)`, matching Swift's `checkHwAgreement`. It compares every page in `SimHw`'s page tables, except pages a test mapped with `map_direct`, against the kernel's `for_each_translation` view. It compares every IOMMU entry against `for_each_io_translation`. The result codes are:
- 1: a page no mapping covers.
- 2: a different frame.
- 3: device and ordinary mappings disagree.
- 4: wider permission than the mapping.
- 5: an active loan page is missing or different.
- 6: an IOMMU page no loan accounts for.

`swift_parity` and `hw_caps` run the check after every syscall.

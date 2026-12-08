# 02. Kernel Core Architecture (`quark.core`)

`quark.core` (`src/core/`) is a portable, hardware-agnostic freestanding C++26 micro-kernel core parameterized solely over any type satisfying the `HwDevice` C++26 concept.

---

## 1. Entry & Exit Model (`src/core/kernel.cppm`)

The architecture layer enters the core exclusively through:

```cpp
template <HwDevice H>
Exit Kernel::entry(H& hw, CpuId cpu, Entry event);
```

- **`Entry`** (`qstd::Variant`): `Syscall{ number, args }`, `Fault{ info }`, `Timer{}`, `Line{ SlotIdx<LineTag> }`, `IoFault{}`, `CrossCpu{}`.
- **`Exit`** (`qstd::Variant`): `Run{ GenId<ThreadTag> }`, `Idle{}`, `Halt{ uint8_t code }`.
- **Single-entry discipline:** Every entry accounts CPU time, handles the event, advances `K`-bounded background teardown/sever work, settles stops and suspend waiters, selects the highest-priority runnable thread on `cpu`, updates `hw.set_timer(cpu, deadline)` with the earliest deadline, and sends `hw.notify(cpu)` kicks to other CPUs that need rescheduling.

---

## 2. Domains, Quotas & Capability Directory

- **Hierarchical Domains:** Root domain starts with unlimited frames/objects and permissive `DomainPolicy`. Child domains carve `FrameCount` and `ObjectCount` quotas from their parent and may only narrow `DomainPolicy` (`exec_mint`, `spawn_domain`, `hardware_lease`, `bad_handle`).
- **Two-level Capability Directory:** Each domain owns a tree of `CapDirNode` -> `CapChunk` (16 slots/chunk), scaling past 256 handles per domain while staying fixed-capacity and zero-heap. Handle `SELF = (1ULL << 32)` always resolves to slot 0, generation 1.
- **`K`-Bounded Domain Teardown (`DomainPhase`):** `Alive -> TearingDown{ TeardownStep } -> Dead`. Teardown drains capabilities (running close actions), kills threads, destroys owned endpoints/signals/waitsets/scheds, unmaps regions, re-parents surviving externally-mapped memories to the parent domain (preserving exact quota conservation), and refunds unused quota.

---

## 3. Execution, Suspension, Faults & Scheduling

- **Orthogonal Thread State (`ThreadLifecycle`):**
  - `Created{ entry_pc, stack_sp, arg0 }`
  - `Active{ sched, exec, stop, continuation, arrival, fault_binding }`
  - `Dying{ sched, on_cpu }`
- **Execution (`ExecState`):** `Ready{}`, `Running{ cpu, needs_init_frame }`, `Blocked{ reason, deadline }`, `InFault{ token }`.
- **RAII Suspension (`StopOverlay`):** `Running{}`, `Stopping{ active_tokens, settle }`, `Stopped{ active_tokens }`.
  - `SuspendMode::SettleSyscall` holds the transition to `Stopped` until any `Restarting` syscall continuation finishes, re-kicking the CPU so the thread makes progress.
  - Closing the last `SuspendToken` automatically resumes the thread.
- **Fault Handling:** Faults chain `Thread` binding -> `Domain` binding -> domain teardown, using pre-reserved `FaultRecord` + `CallRecord` slots so fault delivery cannot fail from arena exhaustion.
- **Scheduling (`SchedContext`):**
  - `Fixed` priority (`0..=63`) or `TimeConstraint` (EDF-style real-time with system-wide density admission bound, default 70% per CPU, and miss tracking).
  - Hierarchical replenishing budgets (`BudgetSpec::Replenishing`) with parent charging and automatic throttling/unthrottling on period expiry.
  - Intrusive O(1) priority bitmap `RunQueue`.

---

## 4. Memory, Virtual Regions, CoW & Step Machines

- **Strict `W^X` Memory Objects:** `mem_create` accepts only `ReadOnly` or `ReadWrite`. Executable memory is minted exclusively via `mem_clone_cow` with `ReadExec` (requiring `DomainPolicy::exec_mint == ExecMint::Allow`), which copies frames and invokes `hw.sync_instructions(frame)` (unless `QUARK_BENCH_NO_WX_SYNC` is defined in host benchmarks).
- **Hierarchical `Region` AVL Tree (`range_tree.cppm`):** Each region tracks child subregions and mappings in an intrusive AVL tree augmented with `max_gap` for O(log N) first-fit kernel placement.
- **`K`-Bounded Step Machines (`step_ops.cppm`):** CoW clone, CoW page break, and bulk region map/unmap/protect execute at most `K` pages per step, yielding cleanly and polling `hw.flush_status(epoch)`. If a TLB shootdown reports `FlushStatus::Failed`, the operation fails closed without claiming the flush succeeded.

---

## 5. Synchronous IPC, Signals, WaitSets & Address Waits

- **Synchronous `Endpoint`/`Call`/`ReplyToken`:**
  - `ipc_call` validates all arguments and capabilities before allocating a `CallRecord`; moved capabilities are marked `CapSlot::Reserved` and transferred atomically at `ipc_recv`.
  - Failed `ipc_reply` consumes nothing (linear capabilities cannot be lost).
  - `ipc_reply_recv` validates the receive endpoint and buffer before replying; if receive fails post-reply, `r1 = 1`.
  - Caller timeout or death moves an in-progress call to `Abandoned`; server/endpoint death wakes callers with `Status::PeerDead` and restores reserved moved caps.
- **Coalescing `Signal` & `WaitSet`:** Registrations are stored in an intrusive AVL tree keyed by unique `RegKey`; events coalesce in place on a ready queue so notifications are never dropped.
- **Futex (`AddrWait` / `AddrWake`):** Supports private and shared 32/64-bit waits with priority-inheritance owner handoff.

---

## 6. Hardware Leases & Fail-Closed DMA

- **Lease Tree Lifecycle:** `Minted -> Held -> Quiescing -> Severing{ SeverStep } -> Clear -> Ended`.
- **Ordered Sever (`SeverStep`):** Recursively severs child leases, disables bus mastering (`function_control(FunctionState::Decode)`), blocks IOMMU streams (`io_block`), unmaps MMIO windows + flushes TLB (stalling fail-closed if `flush_status == FlushStatus::Failed`), masks/unroutes IRQ lines, turns PCI function off (`function_control(FunctionState::Off)`), and drains pending IOMMU sync tokens before releasing DMA pins.
- **Fail-Closed Quarantine:** Abnormal close of a `LoanToken` unmaps IOVA entries, triggers `io_invalidate`, moves the `Stream` to `StreamState::Quarantined`, and keeps frames pinned until explicit `ReleaseQuarantine` completes invalidation or the lease reaches `Clear`.

---

## 7. Continuous Invariant Verification (`Kernel::check_invariants()`)

`Kernel::check_invariants()` returns `qstd::Expected<void, InvariantError>` and verifies on every host simulator transition and bare-metal smoke test:
- Thread stop/kick/run-queue consistency across all CPUs
- Strict `W^X` across all mappings and memories
- Exact frame share counts, map counts, and DMA pin counts
- Region AVL tree ordering, balance, and gap bookkeeping
- Capability handle counts, affine token uniqueness, and endpoint/waitset list integrity
- Exact frame and object quota conservation across nested domains
- Lease tree containment and budget/time-constraint admissibility

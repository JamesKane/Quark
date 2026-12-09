# Swift Parity Ledger

Tracks functional parity of quark-cpp with the Embedded Swift reference kernel (`../quark`). **Acceptance criterion:** every one of the 88 Swift test cases maps to a passing C++ test, or to a recorded deliberate deviation. Where the two disagree on wire-visible behaviour, Swift wins (doc 05 §15 item 5). C++-only hardening is kept unless a Swift test pins the opposite, and is recorded under *Deviations*.

Status: `todo`, `partial`, `done` (C++ test named), `deviation` (see below).

## Gaps (from the comparison passes)

| # | Area | Gap | Size | Status |
|---|---|---|---|---|
| Q1 | Boot | `BootConfig` validate: base ≥ granule, granule-aligned user range (`UnalignedAddress`), pc/sp inside `user`, CPU count (`OutOfRange`) (Swift `Kernel.swift:31-46`) | S | done |
| Q2 | Threads | `THREAD_CREATE` pc/sp must be `< user.end` (Swift `belowUserHi`), not `< user_va_limit` | S | done |
| Q3 | Threads | `THREAD_SET_TLS`: `InvalidRange` if a pointer is `>= user.end`; tls stored in the thread record (`Kernel.swift:589-599`) | S | done |
| Q4 | Sched | `SCHED_BIND` on a non-Active thread → `InvalidRange` (`ThreadOps.swift:990`) | S | done |
| Q5 | Entry | Halt is sticky: every entry after a halt returns halt (`Kernel.swift:335`) | S | done |
| Q6 | Boot | Root region and root sched handles lack `Destroy` (`Kernel.swift:273-291`) | S | todo |
| Q7 | Boot | Boot lease: manage handle (copy\|manage\|watch) + hold handle (all but manage); ports 0x100-0x3FF, wires 0-63, msi 32, quota 64 (`LeaseOps.swift:1729-1772`) | S | todo |
| Q8 | Boot | BootInfo fills `pci.hold`, mmio base/len[4], rid/bus lo/hi, `pciMsi`/`pciWired` (`BootInfo.swift:6-49`) | S | todo |
| Q9 | Threads | `THREAD_CREATE` charges 3 objects and preallocates Fault + Call records (`ThreadOps.swift:60-137`) | S-M | todo |
| A | Sched | Replenishing budget enforcement: windows, throttling, replenish, throttle lists, `chargedChildren` deferred release (replaces the child sever in `cb42786`), budgeted-parent creation rules, budget-aware timer arming, `SCHED_INFO` throttles | L | todo |
| B | Sched | TimeConstraint: priority 97, density admission (`tcDensityPpm` 700000 × cpus), deadline misses, `SCHED_INFO` Class `(misses, 97, 1)` | M | todo |
| C | Sched | Workqueue feedback ops 3/4 store/clear the binding (Raise right on the signal) instead of `UNSUPPORTED` | S | todo |
| SMP | Sched | Per-CPU kick flags, `kick_others` on every entry, kick on kill; `THREAD_SUSPEND` of a thread running elsewhere blocks the caller until stopped (`settleSuspendWaiters`) | M | todo |
| D | Memory | Real copy-on-write: frame sharing, CoW write-fault break, loaned pages copied, source write-protect + flush, `DMA_ATTACH` breaks CoW | L | todo |
| E | Memory | K-bounded step machines (`startMemCloneOp`, `startMemBreakOp`, `startRegionInstallOp`): library API only, no syscall uses them in Swift | M | todo |
| L1 | Hardware | Six-state lease lifecycle with ordered resumable sever steps and `hardwareStalled` fail-closed; timer-driven quiesce/sever | L | todo |
| L2 | Hardware | `LEASE_QUERY` / `STREAM_QUERY` result layouts | S | todo |
| L3 | Hardware | Hardware object charging to lease quota only; `LEASE_MINT` charges parent `quota+1`, not the domain | S | todo |
| L4 | Hardware | IOMMU fault entry: at most 4 faults per entry, direction recorded, all matching streams, `hw.notify` to continue | S-M | todo |
| G | Tooling | BFS model checker over cloneable, hashable kernel states | M-L | todo |
| H | Tooling | HW-agreement check: core translation views vs SimHw page tables | M | todo |
| I | Tooling | `quark_bench` with a counting HW wrapper, JSON percentiles | M | todo |
| J | Invariants | cpuNotKicked, schedulingInversion, stoppingWithoutKick, budgetViolation, liveAboveHighWater, mappingExceedsCeiling, danglingBlockReason, recomputed objectQuotaMismatch | M | todo |

Second comparison pass (CapOps, DomainOps, AddrOps, IPC, remaining lease/DMA ops, regions, entry events, `arch/`, reverse direction): pending.

## Swift test → C++ coverage

| Swift test | C++ test | Status |
|---|---|---|
| QuarkAbiTests (12) | `abi_*` suites | todo (verify each) |
| ArenaHighWaterTests (2) | `arena_exhaustion_and_high_water` | partial |
| BootChecksTests (8) | `swift_parity::boot_checks_*` (8) | done |
| BootInfoTests (2) | | todo (Q8) |
| BudgetTests (4) | | todo (A) |
| CapDirectoryTests (1) | | todo (verify) |
| HwAgreementTests (5) | | todo (H) |
| HwAndAddrTests (6) | | todo (D, L1) |
| IoFaultsTests (3) | | todo (L4) |
| IpcValidationTests (4) | | todo (verify) |
| KillMidCallTests (7) | | todo (verify) |
| ModelCheckTests (2) | | todo (G) |
| QuotaTests (1) | seeded fuzz | partial |
| RegionTreeTests (1) | | todo (verify) |
| RegisterStateTests (2) | `thread_suspend_state_tls_and_interrupt` | partial (Q3) |
| SettleSuspendTests (2) | | todo (verify) |
| SmpTests (6) | | todo (SMP) |
| StepMachinesTests (4) | | todo (E, G) |
| TeardownTests (2) | | todo (verify) |
| TimeConstraintTests (3) | | todo (B) |
| TimeoutsTests (4) | | todo (verify) |
| UserPointersTests (2) | `swift_parity::user_pointers_*` (2) | done |
| VerticalSliceTests (5) | `vertical_slice_*` | partial (D) |

## Deviations (kept deliberately)

| C++ behaviour | Swift behaviour | Reason |
|---|---|---|
| `THREAD_SET_TLS` does not store tls0/tls1 in the thread record | Stores them in `Thread.tls0/tls1` | Swift never reads them back (only hashing); the HAL frame holds the values |

# Swift Parity Ledger

Tracks functional parity of quark-cpp with the Embedded Swift reference kernel (`../quark`). **Acceptance criterion:** every one of the 134 Swift test cases (Swift `339fd33`, counted: the original 88 plus 2 new `SmpTests`, 26 `AuditFixTests`, 12 `RollbackTests` and 6 `ParityBugTests`) maps to a passing C++ test, or to a recorded deliberate deviation. Where the two disagree on wire-visible behaviour, Swift wins (doc 05 §15 item 5). C++-only hardening is kept unless a Swift test pins the opposite, and is recorded under *Deviations*.

Status: `todo`, `partial`, `done` (C++ test named), `deviation` (see below).

## Gaps (from the comparison passes)

| # | Area | Gap | Size | Status |
|---|---|---|---|---|
| Q1 | Boot | `BootConfig` validate: base ≥ granule, granule-aligned user range (`UnalignedAddress`), pc/sp inside `user`, CPU count (`OutOfRange`) (Swift `Kernel.swift:31-46`) | S | done |
| Q2 | Threads | `THREAD_CREATE` pc/sp must be `< user.end` (Swift `belowUserHi`), not `< user_va_limit` | S | done |
| Q3 | Threads | `THREAD_SET_TLS`: `InvalidRange` if a pointer is `>= user.end`; tls stored in the thread record (`Kernel.swift:589-599`) | S | done |
| Q4 | Sched | `SCHED_BIND` on a non-Active thread → `InvalidRange` (`ThreadOps.swift:990`) | S | done |
| Q5 | Entry | Halt is sticky: every entry after a halt returns halt (`Kernel.swift:335`) | S | done |
| Q6 | Boot | Root region and root sched handles lack `Destroy` (`Kernel.swift:273-291`) | S | done |
| Q7 | Boot | Boot lease: manage handle (copy\|manage\|watch) + hold handle (all but manage); ports 0x100-0x3FF, wires 0-63, msi 32, quota 64 (`LeaseOps.swift:1729-1772`) | S | done except the held phase, which comes with the phase model (`swift_parity::boot_handles_follow_the_swift_root_table_order`, `init_starts_with_boot_info_naming_boot_resources`; mutation-checked) |
| Q8 | Boot | BootInfo fills `pci.hold`, mmio base/len[4], rid/bus lo/hi, `pciMsi`/`pciWired` (`BootInfo.swift:6-49`) | S | done (`swift_parity::init_starts_with_boot_info_naming_boot_resources`) |
| Q9 | Threads | `THREAD_CREATE` charges 3 objects and preallocates Fault + Call records (`ThreadOps.swift:60-137`) | S-M | done |
| A | Sched | Replenishing budget enforcement: windows, throttling, replenish, throttle lists, `chargedChildren` deferred release (replaces the child sever in `cb42786`), budgeted-parent creation rules, budget-aware timer arming, `SCHED_INFO` throttles | L | done |
| B | Sched | TimeConstraint: priority 97, density admission (`tcDensityPpm` 700000 × cpus), deadline misses, `SCHED_INFO` Class `(misses, 97, 1)` | M | done |
| C | Sched | Workqueue feedback ops 3/4 store/clear the binding (Raise right on the signal) instead of `UNSUPPORTED` | S | done |
| SMP | Sched | Per-CPU kick flags, `kick_others` on every entry, kick on kill; `THREAD_SUSPEND` of a thread running elsewhere blocks the caller until stopped (`settleSuspendWaiters`) | M | done |
| RQ | Sched | Run-queue arrival: yield `max(arrival, now) + 1`, preempt `now`, wake `max(arrival, now)`, resume and fault resolution keep `arrival` (`ThreadOps.swift:218-233, 1109-1134, 1205-1224`) | S | done |
| D | Memory | Real copy-on-write: frame sharing, CoW write-fault break, loaned pages copied, source write-protect + flush, `DMA_ATTACH` breaks CoW | L | done: `a_cow_clone_shares_frames_until_a_write_fault_copies_one`, `a_cow_write_fault_with_no_free_frame_is_delivered`, `memory_regions_wx_and_cow`, `dma_attach_detach_and_fail_closed_quarantine` (un-gated), SU3 (un-gated); three deviations below; sharer and map-count invariants added; mutation-checked |
| E | Memory | K-bounded step machines (`startMemCloneOp`, `startMemBreakOp`, `startRegionInstallOp`): library API only, no syscall uses them in Swift | M | done: `mem_clone_cow_k_bounded_yield_and_pending_hw`, `mem_break_cow_k_bounded_step_machine`, `region_install_and_rollback_k_bounded_step_machine`, `a_clone_op_copies_a_loaned_page`; one deviation below; mutation-checked. The `apply`/`check` region kinds and the memory/region thread restarts are never constructed in Swift (unreachable, not modelled) |
| L1 | Hardware | Six-state lease lifecycle with ordered resumable sever steps and `hardwareStalled` fail-closed; timer-driven quiesce/sever | L | done: `begin_lease_end` / `advance_lease_sever` / `finish_lease_ended` / `on_lease_handle_closed` / `try_release_lease` port the Swift machine (32 steps per advance, timer-driven); `swift_parity::lease_tree_containment_and_ordered_sever` (end half), `lease_hardware_stalled_fail_closed`, `lease_end_release_and_done_follow_the_swift_phases`, `closing_the_last_lease_handles_ends_the_lease`, `a_parent_sever_waits_for_its_children`, `a_sever_waits_for_the_window_tlb_flush`, `a_stalled_sever_keeps_its_loans_pinned`; mutation-checked. Objects of one kind are severed in arena order (Swift: newest first), which only orders their `revoked` events |
| L2 | Hardware | `LEASE_QUERY` / `STREAM_QUERY` result layouts | S | done: selector 0 `(phase, grace, quiescing in subtree)`, stalled `0x104`; selector 5 `(holders, managers, 0)` |
| L3 | Hardware | Hardware object charging to lease quota only; `LEASE_MINT` charges parent `quota+1`, not the domain | S | done (`swift_parity::lease_objects_do_not_charge_the_domain`, `lease_mint_charges_the_parent_quota_plus_one_and_checks_overlap_first`, mutation-checked) |
| L4 | Hardware | IOMMU fault entry: at most 4 faults per entry, direction recorded, all matching streams, `hw.notify` to continue | S-M | done (`swift_parity::io_fault_*` (3), `hw_caps::dma_attach_detach_and_io_fault_quarantine`; mutation-checked) |
| G | Tooling | BFS model checker over cloneable, hashable kernel states | M-L | done: `quark.sim.checker` (`SimMachine::clone`, `bfs_explore`, `Rng`); dedup buckets by a hash and confirms with `SimMachine::state_equals` (Swift dedups on the hash alone). The key matches Swift's (arena slots and scheduler state, no clock). A thread's `last_completion` counts only while it is pending, from the entry that writes it (a syscall finishing, or a wake) to the entry that runs the thread: Swift's `continuation .completing`; Swift's `lastCompletion[cpu]` is not in its state. Counts equal Swift `a1f3ae4` exactly and are pinned: mem-op 37/92, IPC 1102/1913, suspend/fault 155/317. `a_cloned_machine_equals_its_source_and_shares_nothing`, `bfs_dedups_states_and_reports_a_counterexample_trace`; mutation-checked |
| H | Tooling | HW-agreement check: core translation views vs SimHw page tables | M | done (`sim::hw_disagreement`; checked after every syscall in `swift_parity` and `hw_caps`) |
| I | Tooling | `quark_bench` with a counting HW wrapper, JSON percentiles | M | done: `quark_bench` (`src/bench/main.cpp`, same benchmarks, flags and JSON keys), `CountingHw`/`HwCounts` (`quark.sim.counting`), `HardeningKnobs` (reporting only, as in Swift). Hardware counts per op equal Swift's `a1f3ae4` run on all five benchmarks (`bench_ops_request_the_same_hardware_operations_as_swift`); `quark_bench_smoke` ctest |
| J | Invariants | cpuNotKicked, schedulingInversion, stoppingWithoutKick, budgetViolation, liveAboveHighWater, mappingExceedsCeiling, danglingBlockReason, recomputed objectQuotaMismatch | M | done (`swift_parity::invariant_*`; the recomputed quota check already existed as `QuotaMismatch`) |

### Second pass (CapOps, DomainOps, AddrOps, IPC, regions, lease/Part/DMA, entry, `arch/`)

Swift refs are `../quark/Sources/QuarkCore/Kernel/<file>:<line>`.

| # | Area | Gap (Swift behaviour to adopt) | Size | Status |
|---|---|---|---|---|
| BA1 | Batch | All batch ops return `(succeeded, processed, 0)`; C++ leaves r1 = 0 (`Kernel.swift:849`) | S | done |
| BA2 | Batch | A fault on a later item (or a failed status write) returns `INVALID` with `r0`=succeeded, `r1`=processed; only a first-item fault is a plain error (`Kernel.swift:774-783, 836`) | S | done |
| BA3 | Batch | `count*size` overflow rejected before any handle is resolved (`Kernel.swift:748-753`) | S | n/a (count ≤ 64 and items are user pointers: the product cannot overflow) |
| BA4 | Batch | `REGION_*` batches resolve the region before the loop: a bad handle fails the call (`Kernel.swift:758-759`) | S | done |
| BA5 | Batch | A failed item gets only its 4-byte status written; the output field is written on success only (`Kernel.swift:792-835`) | S | done |
| BA6 | Batch | One `hw.flush` per `REGION_UNMAP`/`PROTECT` batch, not per item (`Kernel.swift:845`) | S | deviation (kept) |
| CA1 | Caps | `CAP_ATTENUATE` bad mask → `INVALID` (`CapOps.swift:580`) | S | done |
| CA2 | Caps | `CAP_ATTENUATE` on a lease drops holder/manager counts for removed rights (`CapOps.swift:515-520`, `dropLeaseRights`) | M | done: holder and manager counts (`swift_parity::lease_handle_counts_track_manager_handles`). Swift runs no phase reaction on attenuation (only a close does), and neither does C++ |
| CA3 | Caps | `CAP_COPY`: non-copyable → `NOT_TRANSFERABLE`, bad mask → `INVALID` (`CapOps.swift:604-605`) | S | done |
| CA4 | Caps | `CAP_INFO` r1 = `rights \| badge<<32` (`CapOps.swift:627`) | S | done |
| CA5 | Caps | `CAP_DESTROY` on a region takes the handle first, then destroys (`CapOps.swift:548-551`) | S | done |
| CA6 | Caps | Closing the last handle destroys nothing except memory reap, loan, lease, reply, fault and suspend tokens; endpoints, signals, waitsets, windows, lines, streams, traps and parts persist until `CAP_DESTROY` or domain death (`CapOps.swift:522-532`) | M | done for endpoints, signals and WaitSets (Swift c145a81: SU27-SU29); deviation for windows, lines, streams, traps and parts |
| CA7 | Caps | Handles resolve in Dying domains (`CapOps.swift:191`); C++ returns `PEER_DEAD` | S | done (no syscall-level test. A domain now stays Dying across entries, but the kill revokes other domains' handles to it, and its own threads are stopped first, eight per entry; a thread still running on another CPU can: `a_dying_domains_running_thread_gets_swifts_answers` (its call's entry ends it, in Swift too, so only side effects are visible and checked)) |
| DO1 | Domains | `DOMAIN_INFO` on a Dying target reports 0 live threads (`DomainOps.swift:165`) | S | done (untested: through another domain's handle the answer is `REVOKED`, since the kill revokes it, as in Swift (`a_killed_domain_tears_down_eight_units_per_entry` checks it); `DOMAIN_INFO(SELF)` from a still-running thread is `REVOKED` in Swift (probed); its entry ends the thread, so the answer is never delivered) |
| TH1 | Threads | The last live thread exiting (`THREAD_EXIT`, `TerminateThread`) tears the domain down (`ThreadOps.swift:206-216, 772-781`) | M | done |
| TH2 | Threads | Interrupting or killing an InFault thread unlinks its queued kernel-fault call (`ThreadOps.swift:452-459, 1099-1103`); C++ leaves a stale call queued (bug) | M | done |
| TH3 | Threads | `THREAD_START` checks the pinned-CPU range before `AlreadyStarted`; floating home is the boot CPU (`ThreadOps.swift:165-185`) | S | done |
| TH4 | Threads | Killing a thread keeps SuspendRecords until their token is closed (C++ frees them, leaving dangling SuspendCaps) | S | done |
| IP1 | IPC | `r1` (replied_prior) is 0 on timeout and endpoint-destroy wakes; 1 only on the synchronous `REPLY_RECV` failure path (`IpcOps.swift:529, 567`) | S | done (Swift d9189ad now reports `r1 = 1` on asynchronous failures too: SU8) |
| IP2 | IPC | Waiters on a destroyed WaitSet wake with `REVOKED` (`IpcOps.swift:1129`) | S | done |
| IP3 | IPC | `WAITSET_WATCH` sets no initial bits (`IpcOps.swift:817-829`) | S | deviation (kept) |
| IP4 | IPC | After a source's final event (`closingFinal`) later events are dropped and `since` is refreshed (`IpcOps.swift:1043, 1082-1087`) | S | done (restamp tested; dropping later events is untestable: a dead source raises nothing) |
| IP5 | IPC | Endpoint destroy wakes every serving caller with `PEER_DEAD`, whatever the phase (`IpcOps.swift:571-577`) | S | done (Swift d9189ad skips abandoned callers: SU9) |
| AD1 | Addr | Device-backed mappings make `ADDR_WAIT`/`WAKE` `INVALID` for both scopes (`AddrOps.swift:22-23`) | S | done |
| RG1 | Regions | `REGION_UNMAP` removes every mapping wholly inside the range (≤16), `INVALID` if a subregion overlaps, OK on an empty range (`MemOps.swift:762-788`) | M | done (Swift d9189ad dropped the 16-mapping cap: SU1) |
| RG2 | Regions | `REGION_PROTECT` spans several mappings: `OUT_OF_RANGE` for holes, `INVALID` for subregions (`MemOps.swift:816-864`) | M | done |
| RG3 | Regions | `REGION_MAP`: a Window lacking map rights → `KIND_MISMATCH`; rights before exec check; no PTEs for `prot=None` (`MemOps.swift:619, 651, 714`) | S | done (no PTEs for `None`; `REGION_PROTECT` re-installs from the backing: SU2) |
| LE1 | Leases | `LEASE_GRANT` once, only while minted; grants `copy\|hold\|watch \| (grantable & mask)` (`LeaseOps.swift:221-241`) | M | done (`swift_parity::lease_grant_is_once_while_minted_and_capped_by_grantable`, mutation-checked) |
| LE2 | Leases | `LEASE_DONE` right depends on phase (Hold while quiescing, Manage when clear); wrong phase → `LEASE_ENDING` (`LeaseOps.swift:263-289`) | S | done (`swift_parity::lease_end_release_and_done_follow_the_swift_phases`, mutation-checked) |
| PA1 | Parts | `PART_MINT`: MintPart only, phase held, bad RID → `INVALID`, charged to lease quota, r1 = rid (`LeaseOps.swift:1297-1341`) | M | done: `part_mint_claim_and_end_follow_swift` (MintPart only, `INVALID` for a RID outside the range, no MSI or duplicate-RID check, `r1 = rid`) |
| PA2 | Parts | `PART_CLAIM` creates a child lease (rid, msi, quota 8), consumes the Part handle, returns the lease handle, FunctionMode decode, lease policy check (`LeaseOps.swift:1343-1408`) | L | done: `part_mint_claim_and_end_follow_swift`, `rb_part_claim_whose_insert_fails_undoes_the_child_lease`, `hw_caps::part_mint_claim_and_revoke` (child lease quota 8, MSI budget = the part's lines, Decode; parent accounting is a deviation, below) |
| PA3 | Parts | `PART_REVOKE`: MintPart right, first match, ends the child lease, OK or `INVALID` (`LeaseOps.swift:1411-1434`) | M | done: `part_revoke_takes_the_latest_match_and_parts_outlive_their_handles`, `hw_caps::part_revoke_with_live_dma_loans` (latest match, child ended with Auto, handles revoked; the stream path is gone) |
| HO1 | HW_OP | Trap read/write: config space checks the bus range (`INVALID`); ports require rid 0, start port only; Firmware `UNSUPPORTED` (`LeaseOps.swift:1126-1163`) | S | done except Firmware traps (no C++ trap class); config accesses bounded to 4 KiB and ports checked over the whole width, as Swift `bd9095f` (`a_config_trap_access_must_stay_inside_the_config_space`, `a_port_trap_access_must_fit_in_the_range_for_its_whole_width`, `hw_caps::hw_window_mmio_and_traps`, `hw_bugs_regression_and_pending_io_sync`) |
| DM1 | DMA | `DMA_DETACH` is polled: `BUSY` while the IOTLB sync is pending (handle kept); a failed sync quarantines, revokes and returns `BUSY` (`LeaseOps.swift:1577-1615`) | M | done (`swift_parity::dma_detach_keeps_pins_until_invalidation_drains`, `hw_caps::release_quarantine_retry_outcomes`; mutation-checked). `io_block` on failure kept (deviation: see below) |
| DM2 | DMA | Closing a loan handle without detaching fails closed: quarantines the stream (`LeaseOps.swift:1618-1651`) | M | done (`swift_parity::dma_attach_detach_and_fail_closed_quarantine`, `quarantine_release_waits_for_invalidation_drain`, `hw_caps::dma_attach_detach_and_io_fault_quarantine`; mutation-checked). Release of a failed loan needs a fresh invalidation, issued in the same release, as Swift `bd9095f` (`releasing_a_quarantined_loan_waits_for_a_fresh_invalidation`, `releasing_a_loan_closed_with_a_failed_invalidation_issues_a_fresh_one`; mutation-checked) |
| DM3 | DMA | `DMA_ATTACH` requires memory Read, `WX` for writable access unless `maxProt==RW`, `BUSY` on a busy stream (`LeaseOps.swift:1452-1469`) | S | done except the busy stream (Swift never sets `busy`) (`swift_parity::dma_attach_rights_and_overlap_with_a_detaching_loan`; checked against the Swift kernel). The `max_prot` rule is implemented but unreachable from memory handles today: a read-only memory lacks `Write`. Missing frame → `NO_MEMORY` |
| LN1 | Lines | `LINE_ACK` tracks re-pending (`again`), writes r at +4, `LEASE_ENDING` while draining; IRQ latches `again` (`LeaseOps.swift:1167-1199`) | S | again and +4 done (`hw_caps::interrupt_lines_entry_line_and_ack`); done. The `LEASE_ENDING` arm matches Swift's `.draining` line state, which nothing in Swift sets (unreachable); a severed line's handles are revoked, so `LINE_ACK` answers `REVOKED` |
| EN1 | Entry | Timer entry also expires quiescing leases, steps restarting threads, advances severing leases (with L1, E) | S | done (`swift_parity::lease_grace_expires_on_a_timer_entry`, `a_sever_waits_for_the_window_tlb_flush`). Swift's restart step only advances threads parked on a memory or region op, which nothing in Swift constructs (unreachable) |
| LX1 | Leases | `OUT_OF_RANGE` → `INVALID` wherever Swift rejects with `invalidRange` (LEASE_MINT containment, HW_MINT, PART_MINT, trap ops, LEASE_QUERY) (`swift-lease-spec.md` §2.1, §4, §5, §8) | S | partly: HW_MINT, trap ops and LEASE_QUERY done; LEASE_MINT and PART_MINT come with LX5 and PA |
| LX2 | HW_MINT | Stream: `UNSUPPORTED` before the rid check, `functionControl(.decodeAndMaster)`, r1 = iovaBits, r2 = granule; port trap r1 = 1; MSI r1 = r2 = 0; budget after validity (§4) | S | done (`hw_caps::interrupt_lines_entry_line_and_ack`, mutation-checked) |
| LX3 | Traps | Config traps scoped by bus range: mint needs `spec.bus`, TRAP_QUERY returns the bus range, reads check `rid.bus` (§4.5, §5.2, §7.3) | S | done (`hw_caps::hw_window_mmio_and_traps`, mutation-checked) |
| LX4 | HW_MINT | C++-only `CONFLICT` checks (MSI (rid, index), wire, stream rid, part rid) and the MSI index bound: keep only if an escape test justifies them (§4, §8.1) | S | done: the MSI and wire conflict checks and the MSI index bound are removed (every backend's routing is a stub, so no escape test exists; `hw_caps::cross_lease_same_msi_is_allowed`). Stream RIDs follow Swift: one device context per stream, no uniqueness check. The part-RID conflict is removed with PA1 (Swift has none) |
| LX5 | Leases | LEASE_MINT: returns `copy\|manage\|watch`, `grantable` from the parent handle, parent must be held, quota `+1`, `len == 0 && base != 0` rejected, overlap before budgets; `LEASE_QUERY` 5 answers `(holder, manager, 0)` (§2.1) | M | done: phases Minted/Held/Quiescing/Ended (Severing and Clear wait on the end path); `swift_parity::lease_mint_*`, `lease_handle_counts_track_manager_handles`, `lease_tree_containment_and_ordered_sever` (end half gated by `kLeaseEndPath`); mutation-checked |
| LX6 | Teardown | A dying domain's leases end only through handle close; reaping does not wait on leases or streams (§11) | M | done: `a_killed_lease_user_is_reaped_while_its_loan_still_drains`, `a_killed_last_holder_ends_the_lease`, `a_killed_holders_lease_stalls_on_a_failed_sync`, `a_killed_domains_stalled_lease_does_not_hold_it` (teardown's by-owner loops for loans, traps, streams, lines, windows and leases are gone; reap waits only on children and memories; the sweep no longer frees a dead owner's quarantined loan, unobservable until CA6 is decided; mutation-checked) |
| LX7 | Lines | A line IRQ raises its event only on armed → pending (§6.2) | S | done (`hw_caps::interrupt_lines_entry_line_and_ack`, mutation-checked) |
| LX8 | Boot | Init's root table holds a handle to the init thread before the lease handles (`ThreadOps.swift:127`) | S | done (`swift_parity::boot_handles_follow_the_swift_root_table_order`) |
| LX9 | Leases | LEASE_MINT / LEASE_GRANT roll back when the handle insert fails | S | done: Swift d9189ad now rolls back too (grant inserts before going `Held`); `swift_parity::lease_mint_and_grant_roll_back_when_the_table_is_full` |
| EN2 | Entry | Halt returns before teardown/settle; a syscall with no current thread exits at once (`Kernel.swift:351-352`) | S | done (syscall with no current thread already returned without dispatch) |
| TD1 | Teardown | Domain teardown is Swift's resumable step machine (`DomainOps.swift:242-360`, `advanceDyingDomains` / `stepDomainTeardown`): `teardownK = 8` units per dying domain per entry, dying domains newest first, per-domain owned lists (threads, scheds, memories, endpoints, signals, waitsets; push-head), steps stop threads → close endpoints → drain the cap table (one cap per unit) → destroy signals then waitsets → release scheds → unmap → release memory → retire space → finalize | L | done: replaces the C++ whole-object budget sweep, which reused slots earlier than Swift (first fuzz divergence, seed 23). `a_killed_domain_tears_down_eight_units_per_entry`, `a_killed_domain_spends_swifts_units_on_every_teardown_step` (entries end inside every step and once exactly on `Finalize`; states probed in Swift), the fuzz digest; every unit charge mutation-checked |
| TD2 | Teardown | Owned memory of a dying domain: freed if no mapping and no loan refers to it (handle references are revoked, not counted), else moved to the immediate parent (even a dying one) and shed from the dying domain's budget (`orphanOrReapOwnedMemory`) | M | done (C++ walked up to a live ancestor and counted handle refs): `a_killed_lease_user_is_reaped_while_its_loan_still_drains` (the loaned memory moves to the parent), the fuzz digest; mutation-checked |
| CA8 | Caps | A live or reserved slot with any other generation is `REVOKED`, a newer handle generation included (`capLookupFailed`); C++ answered `BAD_HANDLE` for a newer one | S | done: `cap_dir::cap_error_semantics_match_swift_table` (new rows); fuzz seed 44 |
| RQ2 | Sched | `THREAD_SUSPEND` parking a ready target leaves its run-queue entry for the picker / `rqSync` to drop lazily (`ThreadOps.swift:306-317`) | S | done: not wire-visible (order of ready threads is unchanged); the checked state is, so the suspend/fault BFS count needed it. `a_suspended_ready_threads_stale_run_queue_entry_survives_every_release` (sched destroy, resume, domain kill with the entry stale; statuses probed in Swift); C++ reads the run-queue bitmap only through `rq_best_for`, which validates each entry |
| HC1 | Invariants | `handle_refs` recount covers every cap chunk, a dying domain's table included (`countHandles`) | S | done: C++ counted only Alive domains' tables, which a multi-entry teardown exposes |
| TD3 | Teardown | An orphaned memory still referenced by a handle elsewhere keeps its `handle_refs` (the revoked slot still names it for counting) and stays usable through that handle; it is freed when the handle closes, not when its last mapping goes | S | done: `an_orphaned_memory_with_a_live_handle_is_freed_when_the_handle_closes` (outcomes probed in Swift); mutation-checked |
| TD4 | Invariants | A `Dying` domain may hold live threads across entries; `LiveThreadInDeadDomain` fires only for a `Dead` or missing domain (Swift has no such check) | S | done: the C++ check assumed teardown stopped every thread in one entry; `a_dying_domains_running_thread_gets_swifts_answers`; mutation-checked |

## Swift test → C++ coverage

| Swift test | C++ test | Status |
|---|---|---|
| QuarkAbiTests (12) | `abi_*` suites | done (`abi_tests`: all twelve by name; the BootInfo field set grows with Q8) |
| ArenaHighWaterTests (2) | `arena_exhaustion_and_high_water`, `arena_high_water_never_falls_and_live_above_it_is_detected` | done (the clone half goes with G) |
| BootChecksTests (8) | `swift_parity::boot_checks_*` (8) | done |
| BootInfoTests (2) | `swift_parity::init_starts_with_boot_info_*`, `boot_info_page_is_read_only_*` | done |
| BudgetTests (4) | | done (`swift_parity`: four ports plus policy, retire, kill and rebind tests) |
| CapDirectoryTests (1) | | done (`swift_parity`) |
| HwAgreementTests (5) | | done (`swift_parity`) |
| HwAndAddrTests (6) | `swift_parity::dma_*`, `quarantine_release_*`, `loaned_pages_*` | done: all six ported and passing (`lease_tree_containment_and_ordered_sever`, `lease_hardware_stalled_fail_closed` and four DMA tests) |
| IoFaultsTests (3) | `swift_parity::io_fault_*` | done |
| IpcValidationTests (4) | | done (`swift_parity`: all four, including `lease_handle_counts_survive_copy_transfer_and_attenuation`) |
| KillMidCallTests (7) | | done (`swift_parity`; exposed the run-queue arrival rules, now Swift's) |
| ModelCheckTests (2) | `bfs_suspend_fault_interleavings`, `bfs_ipc_move_and_teardown_interleavings` | done |
| QuotaTests (1) | `fuzz_quota_conservation_across_domains` | done: same seeds, `Rng`, `SimMachine` (Swift `ArenaCapacities.standard`) and scratch page. Every one of the 12614 calls returns the status and `r0` Swift `a1f3ae4` returns (a digest of Swift's trace is pinned), so the counters match too: creates/child/kills/clones/maps 844/193/330/240/99 |
| RegionTreeTests (1) | | done (`swift_parity`) |
| RegisterStateTests (2) | `register_access_needs_stopped_thread_and_validates_image`, `new_thread_starts_with_entry_state_and_tls_reaches_frame` | done |
| SettleSuspendTests (2) | | done (`swift_parity`; `defaultBuildIsFullyHardened` belongs to I, the bench knobs) |
| BlockSuspendingInterrupt | | done (`swift_parity::an_interrupted_suspend_waiter_completes_interrupted_and_the_target_still_stops`, outcome checked against the Swift kernel) |
| SmpTests (6) | | done (`swift_parity`: five ports; the fuzzer maps to `lifecycle_fault::multi_domain_two_cpu_fuzz`) |
| StepMachinesTests (4) | `mem_clone_cow_k_bounded_yield_and_pending_hw`, `mem_break_cow_k_bounded_step_machine`, `region_install_and_rollback_k_bounded_step_machine`, `bfs_mem_op_step_interleavings` | done |
| TeardownTests (2) | | done (`swift_parity`) |
| TimeConstraintTests (3) | | done (`swift_parity`: three ports plus admission rounding, no-miss, ceiling and feedback tests) |
| TimeoutsTests (4) | | done (`swift_parity`) |
| UserPointersTests (2) | `swift_parity::user_pointers_*` (2) | done |
| VerticalSliceTests (5) | `boot_and_capability_lifecycle`, `domain_policy_quota_and_teardown`, `threads_scheduling_suspend_and_faults`, `memory_regions_wx_and_cow`, `ipc_badges_caps_signals_and_waitsets` | done |

## Swift reference updates (d9189ad .. a1f3ae4)

Superseded by the next section's reference.

The Swift kernel at `../quark` became a git repository with fixes made after the parity audit. The pre-existing Swift tests are unchanged; these are the new ones (`AuditFixTests.swift`, `RollbackTests.swift`) plus one behaviour change with no test. Several deviations below are expected to become parity once these are ported.

| # | Area | Swift test / change | Status |
|---|---|---|---|
| SU1 | AuditFix | `unmapRemovesEveryMappingInTheRangeNotJustSixteen` (RG1 now Swift behaviour) | done: `af_unmap_removes_every_mapping_in_the_range_not_just_sixteen` |
| SU2 | AuditFix | `aNoneMappingBecomesAccessibleAfterProtect` (RG3: Swift still installs no PTE for None, but protect re-installs) | done: `af_a_none_mapping_becomes_accessible_after_protect` (REGION_MAP installs no PTE for `None`; protect unmaps and re-installs each page from its backing) |
| SU3 | AuditFix | `protectingACowPageToReadWriteKeepsItReadOnlyInHardware` | done: `af_protecting_a_cow_page_to_read_write_keeps_it_read_only_in_hardware` (un-gated with D) |
| SU4 | AuditFix | `aBatchThatStopsOnALaterFaultStillFlushes` (BA6) | done: `af_a_batch_that_stops_on_a_later_fault_still_flushes` |
| SU5 | AuditFix | `framesWaitForAnIncompleteShootdownBeforeReuse` (48aa339 `flushHeld` frames vs C++ draining frames) | done: `af_frames_wait_for_an_incomplete_shootdown_before_reuse` |
| SU6 | AuditFix | `aRetiredSchedIsRefundedAndFreedWithItsLastChild` (A retire) | done: `af_a_retired_sched_is_refunded_and_freed_with_its_last_child` |
| SU7 | AuditFix | `aLongRetiredChainIsFreedEntirely` (A retire, no depth bound) | done: `af_a_long_retired_chain_is_freed_entirely` (the free cascade is no longer capped at the 16-level charge depth) |
| SU8 | AuditFix | `replyRecvThatTimesOutAfterReplyingReportsRepliedPrior` (IP1) | done: `af_reply_recv_that_times_out_after_replying_reports_replied_prior` |
| SU9 | AuditFix | `destroyingAnEndpointDoesNotWakeAnAbandonedCaller` (IP5) | done: `af_destroying_an_endpoint_does_not_wake_an_abandoned_caller` |
| SU10 | AuditFix | `aDisplacedAddrWaitOwnerLosesTheRecord` (PI detach) | done: `af_a_displaced_addr_wait_owner_loses_the_record` |
| SU11 | AuditFix | `aThreadOwningMoreThanFourWaitsKeepsEveryBoost` (b017234: no four-wait limit) | done: `af_a_thread_owning_more_than_four_waits_keeps_every_boost`, `a_handoff_wake_drops_the_old_owners_boost` (ownership lives only on the record; boost recomputed from every record naming the thread) |
| SU12 | AuditFix | `protectingPartOfAMappingSplitsIt` (b017234: REGION_PROTECT splits; one object per new record) | done: `af_protecting_part_of_a_mapping_splits_it` (straddling mappings split; one object per new record) |
| SU13 | AuditFix | `emulateReturnWritesTheReturnRegisters` (`Hw.threadEmulateReturn`) | done: `af_emulate_return_writes_the_return_registers` |
| SU14 | Rollback | `createsIntoAFullCapTableLeaveNothingBehind` | done: `rb_creates_into_a_full_cap_table_leave_nothing_behind` (HW_MINT(stream) now inserts the handle before `io_bind`, as Swift, so a full cap table leaves no context bound) |
| SU15 | Rollback | `domainCreateUndoesTheChildWhenTheCallersHandlesDoNotFit` | done: `rb_domain_create_undoes_the_child_when_the_callers_handles_do_not_fit` |
| SU16 | Rollback | `ipcCallNamingOneMoveHandleTwiceReservesNothingAndRefunds` | done: `rb_ipc_call_naming_one_move_handle_twice_reserves_nothing_and_refunds` |
| SU17 | Rollback | `leaseMintIntoAFullCapTableUndoesTheChild` | done: `rb_lease_mint_into_a_full_cap_table_undoes_the_child` |
| SU18 | Rollback | `leaseGrantIntoAFullCapTableLeavesTheLeaseGrantable` | done: `rb_lease_grant_into_a_full_cap_table_leaves_the_lease_grantable` |
| SU19 | Rollback | `partClaimWhoseInsertFailsUndoesTheChildLease` | done: `rb_part_claim_whose_insert_fails_undoes_the_child_lease` |
| SU20 | Rollback | `hwMintRoutingAndBindFailuresLeaveNothingBehind` (SimHw failure knobs) | done: `rb_hw_mint_routing_and_bind_failures_leave_nothing_behind` (SimHw `fail_msi_route`, `fail_wire_route`, `fail_io_bind`) |
| SU21 | Rollback | `dmaAttachIntoAFullCapTableUnpinsAndFrees` | done: `rb_dma_attach_into_a_full_cap_table_unpins_and_frees` |
| SU22 | Rollback | `dmaAttachIoMapFailureOnFirstPageFreesOutright` | done: `rb_dma_attach_io_map_failure_on_first_page_frees_outright` |
| SU23 | Rollback | `dmaAttachIoMapFailureAfterADrainedInvalidateFreesOutright` | done: `rb_dma_attach_io_map_failure_after_a_drained_invalidate_frees_outright` |
| SU24 | Rollback | `dmaAttachIoMapFailureWithAPendingInvalidateQuarantines` | done: `rb_dma_attach_io_map_failure_with_a_pending_invalidate_quarantines` (DMA_ATTACH now pins every frame and inserts before `io_map`; a later-page failure with a pending invalidate quarantines the loan and stream; `hw_caps::dma_attach_partial_rollback_waits_for_io_sync` re-seated) |
| SU25 | Rollback | `regionMapHardwareFailurePartWayRollsBack` | done: `rb_region_map_hardware_failure_part_way_rolls_back` (SimHw `fail_map_device_after`) |
| SU27 | Objects | `closingTheLastHandleDestroysAnEndpointAndWakesItsReceiver` (c145a81: Swift adopts CA6 for endpoints, signals, WaitSets) | done: `af_closing_the_last_handle_destroys_an_endpoint_and_wakes_its_receiver` |
| SU28 | Objects | `aCopiedCapInAQueuedCallKeepsItsObjectUntilDelivered` (c145a81: a cap copied into a queued `IPC_CALL` counts as a reference; C++ `ipc.cppm` `CallCapCopied` does not) | done: `af_a_copied_cap_in_a_queued_call_keeps_its_object_until_delivered` (destroy deferred to the end of the entry, `reap_unreachable_waitables`; a queued call's copy counts as a reference) |
| SU29 | Objects | `aCopiedCapDiscardedWithItsCallReleasesTheObject` | done: `af_a_copied_cap_discarded_with_its_call_releases_the_object`, `destroying_an_endpoint_releases_an_endpoint_only_its_queued_call_carried` (the reap repeats) |
| SU26 | IPC | REPLY_RECV ended by THREAD_SUSPEND / interrupt after replying reports `r1 = 1` (d9189ad; C++ hard-codes 0 in `lifecycle.cppm`) | done: `an_interrupted_reply_recv_after_replying_reports_replied_prior` (`with_replied_prior` on every wake and on THREAD_INTERRUPT) |

## Swift reference updates (a1f3ae4 .. 339fd33)

Ledger last checked against Swift `339fd33` (the rows below through SU40 against `bd9095f`; `0867bf8` + `bd9095f`: Swift fixed the bugs this port found against `a1f3ae4`; the quota fuzz trace and all three BFS counts are unchanged there). The C++ behaviour those rows kept as deviations is now Swift's, and their tests are parity tests.

| # | Area | Swift test / change | Status |
|---|---|---|---|
| SU30 | HO1 | `aConfigTrapAccessMustStayInsideTheConfigSpace` | done: `a_config_trap_access_must_stay_inside_the_config_space` |
| SU31 | HO1 | `aPortTrapAccessMustFitInTheRangeForItsWholeWidth` | done: `a_port_trap_access_must_fit_in_the_range_for_its_whole_width` |
| SU32 | DM2 | `releasingAQuarantinedLoanWaitsForAFreshInvalidation` | done: `releasing_a_quarantined_loan_waits_for_a_fresh_invalidation` (SimHw `io_invalidates`) |
| SU33 | DM2 | `releasingALoanClosedWithAFailedInvalidationIssuesAFreshOne` | done: `releasing_a_loan_closed_with_a_failed_invalidation_issues_a_fresh_one`. C++ issued the fresh invalidation one release late (it first moved the loan to `Quarantined`); it now issues it in the same release, and frees the loan at once if that one is already done. Mutation-checked |
| SU34 | Loans | `aLoanOutlivingItsDomainDoesNotRefundTheSlotsNextDomain` (`LoanRecord.charged` a GenId) | done: `a_dead_domains_loan_does_not_refund_its_slots_next_domain` |
| SU35 | Parts | `anEndedClaimDoesNotRefundItsParent` (neither quota nor MSI) | done: `an_ended_claim_does_not_refund_its_parent` |
| SU36 | CoW | `aCowBreakRepointsEveryMappingOfThePage` | done: `a_cow_break_repoints_every_mapping_of_the_page` |
| SU37 | CoW | `aSoleOwnerCowBreakHoldsTheOldFrameUntilItsShootdown` (bd9095f: the old share is dropped after the shootdown) | done: `a_sole_owner_cow_break_holds_the_old_frame_until_its_shootdown` (C++ already dropped it after the flush) |
| SU38 | CoW | `aDmaAttachCowBreakKeepsCpuAndDeviceOnOneFrame` | done: `a_dma_attach_cow_break_keeps_cpu_and_device_on_one_frame` |
| SU39 | CoW | `aCowCloneLeavesALoanedPageWritable` | done: `a_cow_clone_leaves_a_loaned_page_writable` |
| SU40 | Break op | `aBreakOpOnAPageThatIsNotCowKeepsItMapped`, `aBreakOpWhoseFlushFailsKeepsThePageMapped`, `aBreakOpWithNoFreeFrameKeepsThePageMapped` | done: `a_break_op_on_a_page_that_is_not_cow_keeps_it_mapped`, `a_break_op_whose_flush_fails_keeps_the_page_mapped`, `a_break_op_with_no_free_frame_keeps_the_page_mapped` (each `reinstall_page` call mutation-checked). A page that is not CoW and has no frame now succeeds, as Swift (unreachable: no entry loses its frame) |
| SU40a | CoW | The bd9095f CoW tests ported with Swift's own setups (two mappings of one CoW page, `DMA_ATTACH` flags 1, every frame compared, `hwClean`), next to the older escape tests | done: `swift_a_dma_attach_cow_break_keeps_cpu_and_device_on_one_frame`, `swift_a_cow_clone_leaves_a_loaned_page_writable`, `swift_a_break_op_on_a_page_that_is_not_cow_keeps_it_mapped`, `swift_a_break_op_whose_flush_fails_keeps_the_page_mapped`, `swift_a_break_op_with_no_free_frame_keeps_the_page_mapped`; and `a_loan_outliving_its_domain_does_not_refund_the_slots_next_domain` as Swift writes it (the older `a_dead_domains_loan_...` covers a lease end instead) |
| SU33a | DM2 | A release whose fresh invalidation is already done frees the loan and answers OK in the same call (Swift by source: `releaseQuarantinedLoans`; its SimHw gives every invalidation one token, so no Swift test can fail only the old one) | done: `a_release_whose_fresh_invalidation_is_done_frees_the_loan_at_once` (SimHw `fail_next_io_invalidate`). Commit `35c6096` called this path mutation-checked before it had a test; it is now |
| SU41 | SMP | `aBudgetSpentOnOneCpuKicksTheCpuStillRunningOnIt` (339fd33: `cpuNeedsEntry` reports a CPU running a thread whose chain is spent; the budget invariant allows that only while the CPU is kicked) | done: `a_budget_spent_on_one_cpu_kicks_the_cpu_still_running_on_it`, `a_running_thread_on_a_spent_budget_without_a_kick_is_a_violation`. C++ had the same bug. Mutation-checked |
| SU42 | SMP | `aSuspendWaiterWokenOnASpentBudgetDoesNotRun` (339fd33: throttling after the settles) | done: `a_suspend_waiter_woken_on_a_spent_budget_does_not_run`. C++ had the same bug, and also lacked Swift `rqInsert`'s `spentCheck` (queuing a thread on a spent chain), without which the moved throttle pass skips the woken waiter; every run-queue insert now goes through `rq_sync_k`, and `THREAD_START` sets the flag as Swift does (not observable: only a charge spends a budget, and every charge sets it; kept so the kernel state matches Swift's). Mutation-checked; quota fuzz trace and BFS counts unchanged at `339fd33` |

## Deviations (kept deliberately)

| C++ behaviour | Swift behaviour | Reason |
|---|---|---|
| DenyAndKill teardown runs after dispatch | Inline before the error returns | Same status to the caller; deferral keeps teardown out of handler bodies |
| DM1: a failed invalidation also blocks the device context (`io_block`); the release rebinds it | Leaves the context translating | Fail-closed while the IOTLB state is unknown; no Swift test observes `iommuBlocked`. Kept: the user's choice as relayed by another session (quark-b5); not confirmed in this one |
| Per-entry draining-frame/loan sweeps | Swift (48aa339) holds a freed frame until its flush completes, checked on timer entries | C++ hardening (commits `d69333c`, `701e2ef`); same outcome as `framesWaitForAnIncompleteShootdownBeforeReuse` (SU5) |
| Untagged traps raise a `ForeignTrap` fault into the kernel | HAL prints and powers off | C++ follows the ABI spec (`7e4c3e4`). Kept: the user's choice as relayed by another session (quark-b5); not confirmed in this one |
| No ELF loader in `arch/` | `ElfLoader.swift` compiled but never called | Not functional (no caller) |
| BA6: one TLB flush per `REGION_UNMAP`/`REGION_PROTECT` item | One flush per batch | Each item's frames record that item's flush epoch before they can be reused; deferring the flush would mean releasing frames before their shootdown. Not visible on the wire. Kept: the user's choice as relayed by another session (quark-b5); not confirmed in this one |
| CA6 (remainder): closing the last handle of a window, line, stream or trap destroys it | The object persists until its lease ends, `CAP_DESTROY` or owner teardown (c145a81 left these lease-owned objects alone) | Not yet justified by an escape test; Swift ends them with their lease's sever. Parts now follow Swift (they persist until their lease's sever). Kept: the user's choice as relayed by another session (quark-b5); not confirmed in this one |
| A: throttled-thread scans walk the thread arena, and replenish walks the context arena | Intrusive `th` index of contexts with throttled threads; `quietRunning` fast path | Same order and outcomes; Swift's indices are only an optimisation |
| IP3: `WAITSET_WATCH` also sets initial bits for a lease past `Held` (`lease_quiescing` while Quiescing/Severing, `lease_clear` once Clear/Ended; streams follow Swift: no initial bits) | Only endpoint-readable and line-pending initial bits | Avoids a lost event for a watcher that registers after the transition. Kept: the user's choice as relayed by another session (quark-b5); not confirmed in this one |
| `THREAD_SET_TLS` does not store tls0/tls1 in the thread record | Stores them in `Thread.tls0/tls1` | Swift never reads them back (only hashing); the HAL frame holds the values |

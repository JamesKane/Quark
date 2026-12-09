# Hardware-lease subsystem: Swift reference vs C++ port, behavioural diff

Reference (ground truth): `/Users/jkane/Projects/OS/kernel/quark` (Swift).
Port: `/Users/jkane/Projects/OS/kernel/quark-cpp` (C++), branch `swift-parity` @ `0cbc800`.

## 0. Conventions

File abbreviations used in citations:

| Tag | File |
|---|---|
| `S:LO` | `quark/Sources/QuarkCore/Kernel/LeaseOps.swift` |
| `S:L` | `quark/Sources/QuarkCore/Lease.swift` |
| `S:CO` | `quark/Sources/QuarkCore/Kernel/CapOps.swift` |
| `S:K` | `quark/Sources/QuarkCore/Kernel/Kernel.swift` |
| `S:DO` | `quark/Sources/QuarkCore/Kernel/DomainOps.swift` |
| `S:BI` | `quark/Sources/QuarkCore/Kernel/BootInfo.swift` |
| `S:RQ` | `quark/Sources/QuarkAbi/Request.swift` |
| `S:MO` | `quark/Sources/QuarkCore/Kernel/MemOps.swift` |
| `S:IO` | `quark/Sources/QuarkCore/Kernel/IpcOps.swift` (notifySourceEvent 1035-1053, notifySourceDead 1055+) |
| `C:HW` | `quark-cpp/src/core/kernel/hw_caps.cppm` |
| `C:R` | `quark-cpp/src/core/records.cppm` |
| `C:RQ` | `quark-cpp/src/abi/request.cppm` |
| `C:K` | `quark-cpp/src/core/kernel.cppm` |
| `C:LC` | `quark-cpp/src/core/kernel/lifecycle.cppm` |
| `C:ST` | `quark-cpp/src/core/kernel/state.cppm` |
| `C:W` | `quark-cpp/src/abi/wire.cppm` |
| `C:T` | `quark-cpp/tests/hw_caps_tests.cpp` |

**Status folding (wire-visible).** Swift `SyscallError.status` (`quark/Sources/QuarkAbi/Error.swift:61-87`):
`validation(.invalidOpcode|.invalidFlags|.invalidRange|.wxViolation|.unalignedAddress)` -> `INVALID (0x11)`;
`validation(.outOfRange)` -> `OUT_OF_RANGE (0x16)`; `validation(.unsupported)` -> `UNSUPPORTED (0x13)`;
`validation(.conflict)` -> `CONFLICT (0x14)`; `cap(.insufficientRights)` -> `NO_RIGHTS (0x03)`; `cap(.revoked)` -> `REVOKED (0x02)`;
`cap(.badHandle)` -> `BAD_HANDLE (0x01)`; `cap(.kindMismatch)` -> `KIND_MISMATCH (0x04)`; `state(.leaseEnding)` -> `LEASE_ENDING (0x0C)`;
`state(.busy)` -> `BUSY (0x0D)`; `state(.quarantined)` -> `QUARANTINED (0x0B)`; `state(.peerDead)` -> `PEER_DEAD (0x06)`;
`resource(.arenaExhausted)` -> `NO_MEMORY (0x0E)`; `resource(.budgetExceeded)` -> `BUDGET_EXCEEDED (0x0F)`; `policy(.denied)` -> `POLICY_DENIED (0x12)`.
C++ folds identically (`src/abi/error.cppm:125-135`; `OutOfRange` -> `Status::OutOfRange` 0x16).
**Consequence: every place where C++ returns `ValidationError::OutOfRange` and Swift returns `.validation(.invalidRange)` is a wire difference (`0x16` vs `0x11`).** C++ uses `OutOfRange` pervasively in the lease code; Swift never uses `.outOfRange` in LeaseOps.swift.

**Error registers.** Both kernels return r0=r1=r2=0 on any error (Swift `Completion.err`, C++ `err` lambda `C:HW:509-511`).

**Event bits** (`quark/Sources/QuarkAbi/Wire.swift:92-96`): `leaseQuiescing=0x04`, `leaseClear=0x08`, `line=0x10`, `revoked=0x20`, `streamFault=0x40`. "Source dead" is a separate delivery (`notifySourceDead`, `S:IO:1055`; C++ `notify_source_dead`).

**Lease rights bits** (`quark/Sources/QuarkAbi/Rights.swift:239-254`): copy=1<<0, hold=1<<1, manage=1<<2, watch=1<<3, mintChild=1<<4, mintPart=1<<5, mmio=1<<6, irq=1<<7, dma=1<<8, trap=1<<9, all=0x3FF. Same bit values in C++.

**Handle resolution** (identical order in both): cap lookup (BAD_HANDLE / REVOKED per slot state) -> kind check (KIND_MISMATCH) -> rights `contains(req)` (NO_RIGHTS) -> record generation live (REVOKED). Swift `S:CO:431-478`; C++ `C:ST:373-382` (and siblings).

---

## 1. Lease record model

### 1.1 Swift (`S:L:166-231`)

`LeasePhase` (6 phases):

| Phase | Payload | Meaning |
|---|---|---|
| `.minted` | - | Created by LEASE_MINT; only a manager handle exists. LEASE_GRANT moves it to `.held` (one-shot). |
| `.held` | - | In use. Only phase in which LEASE_MINT (as parent), HW_MINT, PART_MINT, PART_CLAIM (on part's lease) succeed. |
| `.quiescing(endRoot, graceEnd: Instant, ack)` | absolute deadline | Grace period; on `ql` index list. Holder acks with LEASE_DONE or grace expires on a timer entry. |
| `.severing(endRoot, step: SeverStep, ack)` | resumable step | Ordered fail-closed teardown machine (sec. 5). `step == .hardwareStalled(at:)` is terminal ("STUCK"). |
| `.clear(ack)` | - | Hardware fully drained. If `ack == .manager`, waits for the manager's LEASE_DONE; if `.auto`, immediately becomes `.ended`. |
| `.ended` | - | Logically dead; record freed by `tryReleaseLease` once `handleRefs == 0 && firstChild == nil`. |

`EndAck` = `.manager | .auto` (`S:L:143-146`). `SeverStep` (`S:L:154-164`), in order: `revokeTraps`, `blockStreams(cursor)`, `revokeParts`, `unmapWindows(cursor)`, `flushTlb`, `maskAndDrainLines(cursor)`, `functionOff`, `drainStreams(pendingSyncs)`, `hardwareStalled(at: .tlbFlush|.lineDrain|.streamDrain)`.

`LeaseRecord` fields (`S:L:175-231`):

- `owner: GenId<Domain>` - minting domain. **Not used for teardown or reaping** (no code path reads it for lifecycle).
- `spec: LeaseSpec` - mmio[4], rid?, bus?, msiBudget, ports[2], wires?, objectQuota.
- `msiUsed` - MSI budget carved by child leases (`S:LO:214`) **and** by MSI lines (`S:LO:951`). Never decremented when a line goes away; refunded to the parent only in `finishLeaseEnded` (`S:LO:745`).
- `objectsUsed` - charged by child leases (`quota+1`, `S:LO:169-172`) and by every derived object (window/line/stream/trap/part: +1 via `chargeLeaseObject`, `S:LO:115-129`). Not decremented when derived objects are released during sever. Child's `quota+1` refunded in `finishLeaseEnded` (`S:LO:746`).
- `pendingFlush: FlushEpoch?` - max TLB-flush epoch from window unmaps during sever.
- `holderHandles` / `managerHandles` / `handleRefs` - counted by `incHandleRef` (`S:CO:490-495`, at `capInsert`, `S:CO:182`) and `decHandleRef`/`dropLeaseRights` (`S:CO:508-520`, at `capTake` `S:CO:276`, before the close action runs). `handleRefs` counts every lease handle; `holderHandles` those with `.hold`; `managerHandles` those with `.manage`. A handle with both counts in both.
- `grantable: LeaseRights` - ceiling on use rights LEASE_GRANT may confer. Child: `parentHandleRights & (mintChild|mintPart|mmio|irq|dma|trap)` (`S:LO:174-176`). Claimed-part child: `parent.grantable & (mmio|irq|dma)` (`S:LO:1383`). Boot: `.all` (`S:LO:1757`).
- `watchers` - unused (events go through the reg arena scan in `notifySourceEvent`).
- `origin: .standard | .board | .claimedPart(GenId<Part>)` - `.claimedPart` makes `tryReleaseLease` mark the part `.spent` (`S:LO:835-839`).
- `parent`, `firstChild`, `siblings: Links` - intrusive doubly linked child list. **New children are pushed at the head** (`S:LO:178, 196, 207-215`; PART_CLAIM `S:LO:1369, 1388, 1395-1402`), so iteration (`firstChild -> next`) is newest-first. `beginLeaseEndUnder` ends children in that order (`S:LO:385-390`).
- `derived: LeaseDerived` - heads of intrusive lists of windows, lines, streams, traps, parts (each pushed at head).

### 1.2 C++ (`C:R:699-756`)

`LeaseState { Active=0, Ending=1, Ended=2 }` plus `grace_deadline: Optional<Instant>`, `released: bool`, `done: bool`. Fields: `parent`, `owner`, spec fields flattened (`mmio_ranges[4]`, `rid_range`, `bus_range`, `port_ranges[2]`, `wire_range`, `msi_budget`, `object_quota`), `msi_used`, `objects_used`, `children` (count only, no list), `holder_handles`, `total_handles` (no manager count). No `grantable`, no `origin`, no `pendingFlush`, no derived lists (derived objects point at `lease` and are found by arena scans). Counts maintained in `inc_cap_handle_ref`/`dec_cap_handle_ref` (`C:ST:169-173, 194-198`).

### 1.3 Mapping C++ state -> Swift phase (not 1:1)

| C++ (`state`, `released`, `done`, other) | Nearest Swift phase | Notes on non-equivalence |
|---|---|---|
| `Active`, `released=false`, only manager handle(s) exist | `.minted` | C++ has no minted/held split. C++ lease is usable as LEASE_MINT parent and for HW_MINT immediately if any handle with Hold exists; Swift requires `.held` (i.e. LEASE_GRANT done). |
| `Active`, `released=false`, after LEASE_GRANT | `.held` | C++ LEASE_GRANT can be repeated indefinitely; Swift second GRANT -> `LEASE_ENDING`. |
| `Active`, `released=true` | **no Swift equivalent** | C++ LEASE_RELEASE on an Active lease only sets the flag and raises `leaseClear`; lease stays fully usable (`C:HW:690-695`). Swift LEASE_RELEASE always starts the end (severing, ack auto) and reaches `.ended` on the same syscall if hardware drains synchronously. |
| `Ending`, `grace_deadline` set | `.quiescing(endRoot, graceEnd, ack)` | C++: only the named lease is Ending (children untouched, no quiescing event on children); Swift puts the whole subtree into quiescing (held descendants) or severing (non-held descendants). C++ has no `ack`. |
| (none) | `.severing(... step ...)` | C++ never exposes an in-progress sever: `force_end_lease` sets `Ended` synchronously and leaves draining work (pending/failed IOTLB syncs) to per-entry sweeps on loans/streams, not on the lease. |
| (none) | `.severing(..., .hardwareStalled(at:), ...)` | C++ has no stall: failed syncs are retried (`sweep_draining_loans`, `C:HW:155-233`). |
| `Ended`, `done=false` | `.clear(ack: .manager)` **or** `.ended` | C++ Ended is reached without waiting for hardware drain and without manager ack; `done` is a cosmetic flag set by LEASE_DONE that gates nothing. Swift `.clear(.manager)` blocks `.ended` (and record release, and parent's drain) until manager LEASE_DONE or last manager handle close. |
| `Ended`, `done=true` | `.ended` | |
| record released | record released | C++: `total_handles==0 && children==0 && objects_used==0 && parent` (`C:HW:420-449`). Swift: `.ended && handleRefs==0 && firstChild==nil` (`S:LO:813-845`); the root/board lease can be released in Swift in principle (it has no parent but the check doesn't require one), never in C++ (`!lr->parent` returns). |

LEASE_QUERY(lifecycle) encodes these differently (sec. 2.6).

### 1.4 Quota/charging model differences (summary)

| Item | Swift | C++ |
|---|---|---|
| LEASE_MINT | charges **parent lease** `objectsUsed += quota+1` (budget check `> objectQuota`), carves `msiUsed += msiBudget`; **domain not charged** (`S:LO:164-172, 212-215`) | checks `sw.object_quota <= parent.object_quota - parent.objects_used` (no +1), charges **domain** 1 object, parent `objects_used += quota`, `msi_used += msi`, `children++` (`C:HW:606-648`) |
| window/line/stream/trap/part | parent lease `objectsUsed += 1` (`> objectQuota` -> BUDGET_EXCEEDED); domain not charged | pre-check `objects_used >= object_quota` -> BUDGET_EXCEEDED, domain charged 1, lease `objects_used += 1` after insert |
| MSI line | lease `msiUsed += 1`, never returned | `msi_used += 1`, returned on `destroy_line` (`C:HW:285`) |
| DMA loan | domain `chargeObject(callerDom, 1)` (`S:LO:1508`) | domain `charge_objects(dom, 1)` (`C:HW:1247`) - same |
| lease end refund | `finishLeaseEnded`: parent `msiUsed -= spec.msiBudget`, `objectsUsed -= quota+1` (saturating) (`S:LO:743-747`) | on record release: parent `msi_used -= msi_budget`, `objects_used -= object_quota`, `children--`, domain refund 1 (`C:HW:438-445`) |
| PART_CLAIM child | **not charged to parent** at claim, but refunded `msiBudget` and `quota+1 = 9` at end (saturating) - Swift quirk | n/a (no child lease) |

---

## 2. Lease syscalls

### 2.0 Decode (both kernels; `S:RQ:724-911`, `C:RQ:891-1163`)

Decode order is **identical** for all lease/hw syscalls (per-syscall bodies compared line by line; helpers `req_handle`/`req_ptr`/`req_batch` (`C:RQ:304-360`) and `device_access_from_wire` (`src/abi/types.cppm:440-445`, rejects anything but 0/1 -> INVALID) match Swift `reqHandle`/`reqPtr`/`reqBatch` (`S:RQ:245-290`) and `a[5] > 1` check (`S:RQ:846-847`)): MBZ check on trailing args first (`INVALID` via invalidFlags), then selector/opcode (`INVALID` via invalidOpcode), then per-selector MBZ/range checks, then `reqHandle(a[0])` last for LEASE_QUERY / HW_MINT / STREAM_QUERY (so a bad selector beats a bad handle), but `reqHandle(a[0])` first for HW_OP (`S:RQ:824`, `C:RQ:1039`).

| Syscall (nr) | Args | Notes (same in both) |
|---|---|---|
| LEASE_MINT 0x2C | a0 parent h, a1 spec ptr (non-null); mbz a2.. | |
| LEASE_GRANT 0x2D | a0 lease h, a1 mask (u16 exact else INVALID); mbz a2.. | |
| LEASE_END 0x2E | a0 lease h, a1 grace: 0 = none, else **absolute** `Instant(ns: a1)`; mbz a2.. | grace is an absolute deadline, not a duration |
| LEASE_RELEASE 0x2F / LEASE_DONE 0x30 | a0; mbz a1.. | |
| LEASE_QUERY 0x31 | a0 h, a1 selector 0..7, a2 index for sel 1 and 6 (u8 exact else INVALID), mbz a2 for other selectors; mbz a3.. | |
| PART_MINT 0x32 | a0 lease, a1 rid (u16), a2 bars (u8 exact else INVALID), a3 msiLines (u16); mbz a4.. | |
| PART_CLAIM 0x33 | a0 part h; mbz a1.. | |
| HW_MINT 0x34 | a0 lease, a1 kind: 0 window(a2 base, a3 len; PhysRange create fails -> INVALID), 1 msi(a2 idx u16; mbz a3), 2 wire(a2 wire u16, a3 trigger u8 + fromWire else INVALID), 3 stream(a2 rid; mbz a3), 4 configTrap(mbz a2,a3), 5 portTrap(a2 u8 exact else INVALID; mbz a3); mbz a4,a5 | |
| HW_OP 0x35 | a0 h; a1 op: 1 releaseQuarantine (mbz a2..), 2 trapRead(a2 rid, a3 offset u16, a4 width; mbz a5), 3 trapWrite(a2 rid, a3 off, a4 width, a5 value u32 exact else INVALID; no MBZ) | |
| DMA_ATTACH 0x36 | a0 stream, a1 mem, a2 page u32, a3 iovaPage, a4 pages nz u32, a5 access (0/1 else INVALID) | |
| DMA_DETACH 0x37 | a0; mbz a1.. | |
| STREAM_QUERY 0x3D | a0, a1 sel 0 faults / 1 lastFaultReason (mbz a2) / 2 reservedRange(a2 u32); mbz a3.. | |
| TRAP_QUERY 0x3E | a0; mbz a1.. | |
| PART_REVOKE 0x3F | a0 lease, a1 rid; mbz a2.. | |
| LINE_ACK 0x40 | a0 items ptr (8-aligned, else INVALID), a1 count 1..maxBatch; mbz a2..; item = AckItem (status u32 @0, again u32 @4, line h @8) | |

No decode differences found.

### 2.1 LEASE_MINT

**(a) Swift** `sysLeaseMint` `S:LO:131-219`; dispatch `S:K:674-676` -> `.ok(h, 0, 0)`.

1. `checkHwLeasePolicy` (`S:LO:6-22`): caller domain missing -> `PEER_DEAD`; policy `.hardwareLease == .deny` -> `POLICY_DENIED`; `.denyAndKill` -> `beginDomainTeardown(caller)` **inline**, then `POLICY_DENIED`.
2. `resolveLease(parentH, .mintChild)` -> BAD_HANDLE/REVOKED/KIND_MISMATCH/NO_RIGHTS/REVOKED.
3. Parent phase must be `.held` else `LEASE_ENDING` (`S:LO:142-144`). (Minted, quiescing, severing, clear, ended all fail.)
4. `decodeLeaseSpec` (`S:LO:24-113`), in order:
   - `hw.readUser(96 bytes)` fault -> `INVALID` (invalidRange).
   - `reserved != 0` or `flags & ~0x1F` -> `INVALID` (invalidFlags).
   - for i in 0..<4: `len == 0 && base != 0` -> `INVALID` (invalidFlags); `len != 0`: base or len not granule-aligned -> `INVALID` (unalignedAddress); `PhysRange(base,len)` nil (overflow) -> `INVALID` (invalidRange).
   - flagHasRid: `lo > hi` -> INVALID; flagHasBus: same; flagHasPort0; flagHasPort1; flagHasWire: same (all invalidRange).
   - msiBudget, objectQuota copied verbatim.
5. `spec.containedIn(parent.spec)` (`S:L:64-91`) false -> `INVALID` (invalidRange). Checked **after** full decode, as one predicate: each child mmio range inside some parent mmio range; rid/bus/wires inside parent's (parent absent -> fail); each port range inside some parent port range.
6. Sibling overlap: walk `parent.firstChild` list; skip `.ended` siblings; `spec.overlaps(s.spec)` -> `CONFLICT` (`S:LO:150-162`). Overlap = any mmio/rid/bus/port/wire intersection (`S:L:93-110`).
7. MSI: `parent.msiUsed + spec.msiBudget` overflow or `> parent.spec.msiBudget` -> `BUDGET_EXCEEDED`.
8. `objCharge = spec.objectQuota + 1` overflow -> `BUDGET_EXCEEDED`; `chargeLeaseObject(parent, objCharge)`: `parent.objectsUsed + objCharge > parent.spec.objectQuota` -> `BUDGET_EXCEEDED`.
9. Alloc LeaseRecord: owner=caller, phase `.minted`, `grantable = parentHandleRights & (mintChild|mintPart|mmio|irq|dma|trap)`, origin `.standard`, parent link, pushed at head of parent's child list. Alloc failure -> parent `objectsUsed -= objCharge`, `NO_MEMORY`.
10. Parent: `firstChild = child`, `msiUsed = msiNext`.
11. `capInsert(.lease(child, copy|manage|watch))` (= 0x0D). Insert failure -> error propagated; **child record and charges are left in place** (Swift quirk).
- r0 = handle, r1 = r2 = 0. No events. No hw calls besides `readUser`.

**(b) C++** `C:HW:516-650`.

1. Policy: `policy_denies(dom, hardware_lease)` (`C:ST:853-857`) -> `POLICY_DENIED`; DenyAndKill records `policy_kill_` and teardown begins **after** dispatch (`C:K:138-141`). Missing domain -> `POLICY_DENIED` (Swift PEER_DEAD; unreachable in practice).
2. `resolve_lease(parent, MintChild)`.
3. `parent.state != Active` -> `LEASE_ENDING`.
4. `read_user` fault -> `INVALID`; `reserved != 0 || flags & ~0x1F` -> `INVALID`.
5. Per mmio i, **interleaved validation**: `len == 0` -> skip (**no `base != 0` check**); alignment -> `INVALID` (unaligned); create -> `INVALID`; not covered by a parent mmio range -> **`OUT_OF_RANGE`**.
6. Rid: `lo > hi` -> INVALID; not contained -> `OUT_OF_RANGE`. Then bus, ports[0..1], wire the same.
7. MSI: `sw.msi_budget > parent.msi_budget - parent.msi_used` -> `BUDGET_EXCEEDED`.
8. Objects: `sw.object_quota > parent.object_quota - parent.objects_used` -> `BUDGET_EXCEEDED` (no +1).
9. Overlap: scan **all leases in arena order** with `parent == this parent && state != Ended`; overlap -> `CONFLICT` (after budget checks).
10. `charge_objects(dom, 1)` (domain quota) -> its error; alloc (fail -> refund, error).
11. `cap_insert(LeaseCap{child, copy|manage|watch|mintChild})` (= 0x1D); failure -> release + refund (full rollback).
12. Parent `children++`, `msi_used += msi`, `objects_used += quota`. r0 = handle.

**(c) Differences**
- Wire: child containment failure -> Swift `INVALID (0x11)`, C++ `OUT_OF_RANGE (0x16)` (C++ test `C:T:134-139` pins OUT_OF_RANGE).
- Wire: mmio entry with `len == 0 && base != 0` -> Swift `INVALID`; C++ accepts.
- Wire: validation order. Swift validates **all** decode rules (incl. later ranges' `lo>hi`) before containment; C++ checks containment of mmio[0] before decoding rid etc. E.g. mmio[0] uncontained + rid lo>hi: Swift INVALID (decode), C++ OUT_OF_RANGE.
- Wire: order of CONFLICT vs BUDGET_EXCEEDED: Swift overlap (CONFLICT) is checked **before** budgets; C++ budgets first.
- Wire: object budget. Swift requires `objectsUsed + quota + 1 <= parent.objectQuota`; C++ `quota <= parent.object_quota - objects_used`. A child with `quota == remaining` succeeds in C++, fails BUDGET_EXCEEDED in Swift. C++ also charges the caller domain's object quota (can fail BUDGET_EXCEEDED where Swift succeeds).
- Wire: parent must be `.held` in Swift; C++ accepts any Active parent (incl. a never-granted lease, Swift `.minted` -> `LEASE_ENDING`) and an Active+released parent.
- Wire: returned handle rights: Swift `0x0D` (copy|manage|watch); C++ `0x1D` (adds mintChild). Visible via CAP_INFO, and C++ allows LEASE_MINT from a manager handle where Swift returns `NO_RIGHTS` (C++ test `cross_lease_msi_conflict_rejected` relies on this, `C:T:1327`).
- Wire: initial lifecycle: Swift `.minted` (LEASE_QUERY r0=1), C++ Active (r0=0).
- Internal: Swift records `grantable` from the parent **handle's** rights; C++ has no ceiling (sec. 2.2).
- Internal: child list order (Swift head-insert, newest first) vs C++ arena-index scans; affects order of end events and sever.
- DenyAndKill: Swift begins teardown before returning; C++ after dispatch. Same status (ledger "Deviations": DenyAndKill).

### 2.2 LEASE_GRANT

**(a) Swift** `S:LO:221-242`; `.ok(h,0,0)`.
1. `resolveLease(leaseH, .manage)`.
2. `LeaseRights.fromBits(mask)` nil (bits outside 0x3FF) -> `INVALID` (invalidFlags).
3. Phase must be `.minted` else `LEASE_ENDING` (so held, quiescing, ... all fail; **one-shot**). Sets phase `.held`.
4. `capInsert(.lease(lid, copy|hold|watch | (grantable & mask)))`. Note `manage` and `copy`/`watch` in mask are irrelevant: copy|hold|watch always present; manage never (grantable never includes manage).
- If capInsert fails the phase is already `.held` (quirk).
- No events, no hw.

**(b) C++** `C:HW:652-667`.
1. `resolve_lease(Manage)`. 2. `state != Active` -> `LEASE_ENDING`. 3. `mask & ~0x3FF` -> `INVALID`. 4. `granted = (mask & ~Manage) | Hold`; `cap_insert`. r0 = handle.

**(c) Differences**
- Wire: Swift is one-shot (second GRANT -> `LEASE_ENDING`); C++ unlimited while Active.
- Wire: Swift always includes copy|watch; C++ includes them only if requested (e.g. C++ test mask `Hold|Watch` -> no copy).
- Wire: Swift caps use rights at `grantable` (= rights of the parent handle used for LEASE_MINT, masked to mintChild|mintPart|mmio|irq|dma|trap; claimed-part child: mmio|irq|dma). C++ grants any requested right except Manage.
- Wire: check order: Swift mask (INVALID) before phase (LEASE_ENDING); C++ phase before mask.
- Wire: Swift moves the lease `.minted -> .held` (visible in LEASE_QUERY r0 1->2 and enables HW_MINT/LEASE_MINT/PART_MINT); C++ has no state change.

### 2.3 LEASE_END

**(a) Swift** `S:LO:244-252`; `.ok()` (r0..r2 = 0).
1. `resolveLease(leaseH, .manage)`.
2. `beginLeaseEnd(lid, grace, ack: .manager)` (sec. 3). **Never returns an error after resolution**, regardless of phase (no-op if already severing/clear/ended, or quiescing with a grace given).

**(b) C++** `C:HW:669-683`.
1. `resolve_lease(Manage)`; record missing -> REVOKED.
2. `Ended` -> OK, no-op.
3. If `grace && *grace > now_ && !released`: `state = Ending`, `grace_deadline = grace` (overwrites any earlier deadline), `notify_source_event(lease, leaseQuiescing)` on **this lease only**.
4. Else `force_end_lease` (sec. 3.9).

**(c) Differences**
- Wire/timing: Swift with grace whose deadline is already past (`graceEnd <= now`) still enters `.quiescing` and only severs at the next **timer** entry (`expireQuiescingLeases` runs only on `.timer`, `S:K:367-372`); C++ force-ends immediately.
- Wire: Swift quiescing applies to the whole held subtree (children get quiescing with same deadline, ack .auto) and raises `leaseQuiescing` on every lease of the subtree (children first, newest first) - see 3.1. C++ marks only the named lease Ending and notifies only it; descendants stay Active (still mintable/usable) until deadline.
- Wire: Swift LEASE_END on a quiescing lease with a grace is a no-op (deadline not moved); C++ moves the deadline.
- Wire: Swift LEASE_END without grace on a quiescing lease proceeds to sever with **ack .manager** (ending root = this lease). C++ force-ends.
- Wire: after LEASE_END(no grace) Swift lease is `.severing` or `.clear(.manager)` (needs manager LEASE_DONE to reach `.ended`); C++ is `Ended` immediately.
- Wire: Swift with grace on a `.minted` lease goes straight to severing (grace only applies to `.held`); C++ enters Ending.
- Wire: Swift on an Active+`released` C++-style lease: n/a. C++ ignores grace when `released`.
- Events: Swift raises `leaseQuiescing` even on the direct-to-severing path (`S:LO:392-394`), then `leaseClear` at clear, `revoked` on stall; C++ raises `leaseQuiescing` only on the grace path and `leaseClear` (not quiescing) for every lease force-ended.

### 2.4 LEASE_RELEASE

**(a) Swift** `S:LO:254-261`; `.ok()`.
1. `resolveLease(leaseH, .hold)`.
2. `beginLeaseEnd(lid, grace: nil, ack: .auto)`. On `.minted`/`.held`/`.quiescing`: subtree goes to severing with ack `.auto` and endRoot = this lease (overriding a stored `.manager` ack and endRoot of a quiescing lease, `S:LO:376-383, 401-405`); events per 3.1; if hardware drains synchronously the lease reaches `.clear` -> `.ended` within the syscall. On severing/clear/ended: no-op, OK.

**(b) C++** `C:HW:685-697`.
1. `resolve_lease(Hold)`; missing -> REVOKED.
2. `released = true`.
3. If `Ending` -> `force_end_lease` (Ended, `leaseClear` on subtree). Else (Active **or Ended**) -> `notify_source_event(lease, leaseClear)` only; **state unchanged**.

**(c) Differences**
- Wire: on an Active (Swift held) lease, Swift ends the lease (severs all hardware objects, revokes their handles, ends children); C++ only sets `released` and raises `leaseClear` - all objects stay live and usable.
- Wire: Swift clears `.manager` ack -> lease reaches `.ended` without manager LEASE_DONE; C++ LEASE_DONE afterwards still allowed (and needed only for the `done` flag).
- Events: Swift raises `leaseQuiescing` (again) then `leaseClear` (if drained); C++ raises only `leaseClear`. On an already-Ended lease C++ re-raises `leaseClear`; Swift raises nothing.

### 2.5 LEASE_DONE

**(a) Swift** `S:LO:263-289`; `.ok()`.
1. `resolveLease(leaseH, .empty)` (any rights).
2. Phase:
   - `.quiescing(endRoot, _, ack)`: handle must have `.hold` else `NO_RIGHTS`; phase -> `.severing(endRoot, .revokeTraps, ack)` (keeps endRoot and ack), `advanceLeaseSever`. Only this lease (not children: children were put in quiescing themselves and are acked or expire independently).
   - `.clear`: handle must have `.manage` else `NO_RIGHTS`; `finishLeaseEnded` (-> `.ended`, refunds parent, may resume parent sever, may release record).
   - anything else (`.minted`, `.held`, `.severing` incl. stalled, `.ended`) -> `LEASE_ENDING`.

**(b) C++** `C:HW:699-709`.
1. `resolve_lease(Manage)`.
2. `state != Ended && !released` -> `BUSY`.
3. `done = true`; OK.

**(c) Differences**
- Wire: rights. Swift needs Hold (quiescing) or Manage (clear), resolved with empty rights so the NO_RIGHTS is phase-dependent; C++ always needs Manage (NO_RIGHTS at resolve for a holder handle).
- Wire: Swift's holder ack in quiescing starts the sever; C++ has no holder ack (a holder's LEASE_DONE -> NO_RIGHTS).
- Wire: wrong phase -> Swift `LEASE_ENDING`; C++ `BUSY` (Active, not released).
- Wire: Swift LEASE_DONE on `.ended` -> `LEASE_ENDING`; C++ OK (sets done). C++ also returns OK on an Active+released lease.
- Wire: Swift manager LEASE_DONE in `.clear` transitions to `.ended` (refund parent, `notifySourceDead` if releasable, may advance parent's sever); C++ only sets a flag.

### 2.6 LEASE_QUERY (selectors)

**(a) Swift** `S:LO:291-355`; dispatch `.ok(r0,r1,r2)` `S:K:689-691`. `resolveLease(leaseH, .empty)`; record missing -> REVOKED.

| sel | Swift r0, r1, r2 | errors |
|---|---|---|
| 0 lifecycle | minted (1,0,0); held (2,0,0); quiescing (3, graceEnd.ns, `quiescingInSubtree(lease)` = number of leases in subtree incl. self currently quiescing, `S:LO:642-677`); severing+hardwareStalled (4 \| 1<<8 = 0x104, 0, 0); severing (4,0,0); clear (5,0,0); ended (6,0,0) | - |
| 1 mmio(index) | (base, len, 0) if `spec.mmio[index]`; (0,0,0) if absent | index >= 4 -> `INVALID` (invalidRange) |
| 2 rid | (lo, hi, 1) or (0,0,0) | - |
| 3 bus | (lo, hi, 1) or (0,0,0) | - |
| 4 msiRemaining | (max(msiBudget - msiUsed, 0), 0, 0) | - |
| 5 handleCounts | (holderHandles, managerHandles, 0) | - |
| 6 port(index) | (lo, hi, 1) or (0,0,0) | index >= 2 -> `INVALID` |
| 7 wire | (lo, hi, 1) or (0,0,0) | - |

**(b) C++** `C:HW:711-757`. `resolve_lease(empty)`; missing -> REVOKED.

| sel | C++ r0, r1, r2 | errors |
|---|---|---|
| 0 | (state 0/1/2, released, done) | - |
| 1 | (base, len, 0) | index >= 4 **or absent** -> `OUT_OF_RANGE` |
| 2 | (lo, hi, 0) | absent -> `OUT_OF_RANGE` |
| 3 | (lo, hi, 0) | absent -> `OUT_OF_RANGE` |
| 4 | (remaining, msi_budget, 0) | - |
| 5 | (holder_handles, total_handles, children) | - |
| 6 | (lo, hi, 0) | index >= 2 or absent -> `OUT_OF_RANGE` |
| 7 | (lo, hi, 0) | absent -> `OUT_OF_RANGE` |

**(c) Differences** (all wire-visible)
- sel 0: entirely different encoding (Swift 1..6 + STUCK bit 8 + graceEnd + quiescing count; C++ 0..2, released, done).
- sel 1/6: index out of bounds -> Swift `INVALID`, C++ `OUT_OF_RANGE`; absent entry -> Swift OK (0,0,0), C++ `OUT_OF_RANGE`.
- sel 2/3/7 (and 6): present -> Swift r2 = 1, C++ r2 = 0; absent -> Swift OK (0,0,0), C++ `OUT_OF_RANGE`.
- sel 4: Swift r1 = 0; C++ r1 = msi_budget. Swift `msiUsed` includes MSI lines and is never decremented per line; C++ decrements on line destroy.
- sel 5: Swift r1 = manager-handle count, r2 = 0; C++ r1 = total handle count, r2 = child count.

---

## 3. Lease end path

### 3.1 Swift `beginLeaseEnd` / `beginLeaseEndUnder` (`S:LO:357-407`)

`beginLeaseEnd(lease, grace, ack)` = `beginLeaseEndUnder(lease, endRoot: lease, grace, ack)`.

`beginLeaseEndUnder(idx, endRoot, grace, ack)`:
1. Record missing -> return.
2. Phase `.severing`, `.clear`, `.ended` -> return (no event). Phase `.quiescing` **and** `grace != nil` -> return.
3. Recurse over children first: for each child in list order (head = newest first; `next` captured before recursion), `beginLeaseEndUnder(child, endRoot, grace, ack: .auto)`. Children always get `ack: .auto`.
4. `notifySourceEvent(.lease(id), .leaseQuiescing)` - raised for **every** lease that gets past step 2, including those going straight to severing (child-before-parent order).
5. If `grace != nil` and phase is `.held` -> `.quiescing(endRoot, graceEnd: grace, ack)`, `qlPush` (index list for timer scan). Else (minted; held without grace; quiescing without grace) -> `.severing(endRoot, .revokeTraps, ack)` then `advanceLeaseSever`.

Callers: LEASE_END (ack .manager), LEASE_RELEASE (nil, .auto), `onLeaseHandleClosed` (nil, .auto), PART_REVOKE on a claimed part's child (nil, .auto).

### 3.2 Swift `advanceLeaseSever` - every `SeverStep` in order (`S:LO:409-606`)

Loop at most **32 iterations per call** (`S:LO:411`); each iteration reads the current phase; non-severing -> return. Each step writes the next step with `setSeverStep` (`S:LO:713-722`). Remaining work resumes only on: each `.timer` entry via `advanceSeveringLeases` (`S:LO:695-711`, all severing non-stalled leases in arena index order, `S:K:372`), and a child reaching `.ended` (`finishLeaseEnded`, `S:LO:748-758`). (LEASE_DONE in quiescing *starts* a sever; it does not resume one.)

1. `.revokeTraps` (`S:LO:417-426`): pop and `arenas.traps.release` every trap on `derived.traps` (no hw call, no event, no explicit handle revoke - released generation makes handles resolve `REVOKED`). Next: `.blockStreams(cursor: derived.streams)`.
2. `.blockStreams(cursor)` (`S:LO:428-449`), one stream per iteration: if its device context exists: `hw.functionControl(rid: ctx.rid, mode: .decode)` (bus-master off, decode on; compiled out under `BENCH_NO_PCI_SEVER`), `sync = hw.ioBlock(context)`, ctx state `.blocking(sync)`. Then `notifySourceEvent(.stream, .revoked)` and `arenas.streams.revokeHandles`. Cursor -> next; when nil -> `.revokeParts`.
3. `.revokeParts` (`S:LO:451-460`): pop and release every part (no hw, no event; does not touch claimed child leases - those were ended in 3.1 as children). Next: `.unmapWindows(cursor: derived.windows)`.
4. `.unmapWindows(cursor)` (`S:LO:462-479`), one window per iteration: `unmapAllWindowMappings` (`S:MO:525-541`: per mapping, region entry removed, `hw.unmap` each page, `hw.flush(owner)`), lease `pendingFlush = max(pendingFlush, epoch)`, `windows.revokeHandles`. When nil -> `.flushTlb`. (Window records not released yet.)
5. `.flushTlb` (`S:LO:481-497`): if `pendingFlush`: `hw.flushStatus(epoch)`: `.pending` -> return (stays at flushTlb); `.failed` -> `stallLease(at: .tlbFlush)`, return; `.done` -> clear `pendingFlush`. Next: `.maskAndDrainLines(cursor: derived.lines)`.
6. `.maskAndDrainLines(cursor)` (`S:LO:499-519`), one line per iteration: `hw.lineMask(line)`, `token = hw.lineUnroute(line)`, `hw.syncStatus(token)`: `.done` -> `notifySourceEvent(.line, .revoked)`, `lines.revokeHandles`, cursor -> next; `.pending` -> return **without advancing** (next attempt re-issues lineMask + lineUnroute for the same line); `.failed` -> `stallLease(at: .lineDrain)`. When nil -> `.functionOff`.
7. `.functionOff` (`S:LO:521-527`): if `spec.rid`: `hw.functionControl(rid: rid.lo, mode: .off)` (**only rid.lo**; compiled out under BENCH_NO_PCI_SEVER). Next: `.drainStreams(pendingSyncs: 0)` (payload unused).
8. `.drainStreams` (`S:LO:529-600`): for each stream whose ctx is `.blocking(sync)`: `hw.syncStatus(sync)`: done -> ctx `.blocked`; pending -> remember; failed -> stop scanning, `stallLease(at: .streamDrain)`, return. Any pending -> return. `!allChildrenEnded(lease)` -> return (waits for every child to be `.ended`). Then release, in order: each stream (`releaseAllStreamLoans`: per loan `hw.ioUnmap` each page then `unpinAndFreeLoan` (frames `decDmaLoan`, unlink, memory loans-1, loan record released, **domain refund 1**, `maybeReapMemory`) - includes quarantined/detaching loans and **issues no further IOTLB invalidation**; device ctx released; stream released); every window record; every line record. Phase -> `.clear(ack)`; `notifySourceEvent(.lease, .leaseClear)`; if `ack == .auto` -> `finishLeaseEnded`. Return.
9. `.hardwareStalled` -> return. **Terminal**: nothing ever leaves this step (not advanced by timer, `advanceSeveringLeases` and `finishLeaseEnded` explicitly skip it, LEASE_DONE rejects it with LEASE_ENDING). The lease, its streams/windows/lines and pinned loans stay forever.

`stallLease` (`S:LO:724-735`): step = `.hardwareStalled(at)`, `notifySourceEvent(.lease, .revoked)` (0x20).

`allChildrenEnded` (`S:LO:608-616`): true iff every lease on the child list is `.ended` (record missing breaks the walk = true).

### 3.3 Swift `expireQuiescingLeases` (`S:LO:618-640`) / `nextGraceEnd` (`S:LO:679-693`)

Run only on `.timer` entries (`S:K:367-372`: `checkDeadlines`, then `expireQuiescingLeases(now)`, `stepRestartingThreads`, `advanceSeveringLeases`). Repeatedly: walk `ql` list, unlinking any entry no longer `.quiescing`; first entry with `graceEnd <= now` -> `qlUnlink`, phase -> `.severing(endRoot, .revokeTraps, ack)` (keeps stored ack/endRoot), `advanceLeaseSever`; restart scan. `nextGraceEnd` = min graceEnd over `ql`, used to arm the timer (`quark/Sources/QuarkCore/Kernel/BudgetOps.swift:345`). Each quiescing lease (incl. descendants) expires independently; expiry of the parent does not expire children (they have their own graceEnd; same value when set by one LEASE_END).

### 3.4 Swift `finishLeaseEnded` (`S:LO:737-761`)

Phase -> `.ended`. If parent: parent `msiUsed -= spec.msiBudget` (sat.), `objectsUsed -= spec.objectQuota + 1` (sat.); if parent is `.severing` and not stalled -> `advanceLeaseSever(parent)` (parent may be waiting in drainStreams for children). Then `tryReleaseLease(self)`. No event of its own (the clear event was raised in drainStreams).

### 3.5 Swift `tryReleaseLease` (`S:LO:813-845`)

Requires `.ended && handleRefs == 0 && firstChild == nil`. Then `notifySourceDead(.lease)`, unlink from sibling list (fix parent's `firstChild` if head), if origin `.claimedPart(pid)` -> part state `.spent`, `qlUnlink`, release record, recurse `tryReleaseLease(parent)` (a parent that is ended and now childless is freed).

### 3.6 Swift `onLeaseHandleClosed` (`S:LO:763-811`)

Called from `onCapabilityClosed` (`S:CO:529`) after `capTake` already ran `decHandleRef` (counts already decremented, `S:CO:276, 508-520`), from domain teardown cap drain (`S:DO:306-308`), and from CAP_ATTENUATE with `rights = old - new` after `dropLeaseRights` (`S:CO:589-593`).
1. If closed rights contain `.hold` and `holderHandles == 0` and phase is `.held` or `.quiescing` -> endNow.
2. If closed rights contain `.manage` and `managerHandles == 0`: phase `.minted` -> endNow; otherwise setAuto: quiescing/severing/clear get `ack: .auto`; if now `.clear` -> `finishLeaseEnded`.
3. endNow -> `beginLeaseEnd(grace: nil, ack: .auto)`.
4. `tryReleaseLease`.
Consequences: closing the last holder handle of a held or quiescing lease ends it (even if managers remain); closing the last manager handle of a held lease does not change the phase (the lease lives on while holders exist; any later end completes with ack .auto); closing the last manager handle of a minted lease ends it. A lease is never ended merely because `handleRefs` reached 0: a held lease with no holder handles (reachable only via the LEASE_GRANT capInsert-failure quirk, sec. 13) is not ended when its last manager closes; it stays held until something else ends it.

### 3.7 C++ end path (`C:HW:353-449, 488-498`; `C:LC:812-813`)

- `force_end_lease(root)` (`C:HW:353-417`): if root missing or Ended -> return. Root -> `Ended`, `grace_deadline` reset, `notify_source_event(root, leaseClear)`. Then fixpoint loop over the lease arena: any non-Ended lease whose parent is Ended -> Ended, notify `leaseClear` (order = arena index order per pass). Then arena scans over all descendants' objects, in this order: windows (`destroy_window`, `C:HW:235-268`: per mapping `hw.unmap` each page, `hw.flush(region owner)` (epoch not awaited), refund region owner 1, release mapping; release window; lease `objects_used--`; refund window owner 1), lines (`destroy_line`, `C:HW:270-288`: `notify_source_dead(line)`, `hw.line_mask`, `hw.line_unroute` (token ignored), release, lease `objects_used--`, `msi_used--` for MSI, refund owner), streams (`destroy_stream`, `C:HW:290-325`: `notify_source_dead(stream)`, `detach_dma_loan` each loan (io_unmap pages, `++unmap_epoch`, `io_invalidate`, Pending -> keep loan draining; Failed -> loan `sync_failed`, stream quarantined, `io_block`; Done -> `finish_detach_loan`), stream `revoked=quarantined=true`, `hw.io_block(ctx)` (token ignored), revoke handles; if no loans pinned -> release, lease `objects_used--`, refund, `destroy_lease_if_unreferenced`, `try_reap_dead_domain`), traps (`destroy_trap`), parts (`destroy_part`: `function_control(rid, Off)` if claimed).
- No `functionControl(.decode)` per stream and no `functionControl(rid.lo, .off)` for the lease's rid range (only for claimed parts).
- `destroy_lease_if_unreferenced(lidx)` (`C:HW:419-449`): loop up the parent chain: stop if missing, `total_handles > 0`, `children > 0`, or **no parent**; `force_end_lease`; stop if `objects_used > 0`; `notify_source_dead(lease)`; release; parent `children--`, `msi_used -= msi_budget`, `objects_used -= object_quota`; refund owner domain 1; `try_reap_dead_domain(owner)`; continue with parent.
- Handle close (`C:LC:812-813`): any LeaseCap close -> `destroy_lease_if_unreferenced` (only acts at total_handles == 0). CAP_ATTENUATE dropping Hold only decrements `holder_handles` (`C:LC:899-908`); no lifecycle reaction.
- Grace expiry: `expire_lease_grace_deadlines` (`C:HW:488-498`) on `.timer` entries only (`C:K:63-66`), arena order, `Ending && grace_deadline <= now` -> `force_end_lease`. Timer armed from earliest Ending deadline (`C:ST:957-964`).
- Background work every entry: `sweep_draining_loans` (`C:K:57`, `C:HW:154-233`) completes draining loans, retries failed invalidations on revoked streams / dead-owner loans (rotating cursor, 4 streams per sweep); frees streams and leases that were pinned by loans.

### 3.8 Differences (end path)

- Wire: Swift has 6 phases incl. `.severing` (observable as LEASE_QUERY r0=4) and `.clear` (r0=5, needs manager LEASE_DONE when ack=.manager); C++ jumps straight to Ended. Any Swift test that observes 3 -> 5 -> 6 (e.g. `HwAndAddrTests.leaseTreeContainmentAndOrderedSever`, quark `Tests/QuarkSimTests/HwAndAddrTests.swift:101-110`) cannot pass on C++.
- Wire: Swift fail-closed stall (`leaseQuery` r0 = 0x104, `revoked` event on the lease, everything pinned forever, pinned by `HwAndAddrTests.leaseHardwareStalledFailClosed`, lines 187-200); C++ never stalls and retries failed IOTLB syncs until they succeed, then frees.
- Wire: Swift ends the subtree child-first and the **parent waits** (drainStreams) until every child is `.ended`; a child left in `.clear(.manager)` blocks the parent's sever indefinitely. C++ ends the whole subtree in one call with no ordering dependency.
- Wire/events: per-object events. Swift: streams and lines get `revoked` (0x20) bit events at block/drain time; windows/traps/parts get none; lease gets `leaseQuiescing` at begin, `leaseClear` at clear, `revoked` at stall, source-dead at record release. C++: lines and streams get **source-dead** (not `revoked` bits); every ended lease gets `leaseClear` at force-end (no `leaseQuiescing` on the force path); lease source-dead at record release.
- Wire/hw: Swift turns bus mastering off per stream at block time (`.decode`) and the whole function off (`rid.lo`, `.off`) after lines drain; C++ only calls `function_control(Off)` for claimed parts.
- Wire/hw: Swift waits for TLB flush of window unmaps (`flushTlb`) and line unroute syncs before continuing; C++ issues them and does not wait (lines/windows released immediately).
- Wire/timing: Swift resumes pending steps only on timer entries or when a child reaches `.ended`; C++ completes deferred loan/stream frees on **every** entry (incl. a syscall like TIME_NOW).
- Wire: last-handle semantics. Swift ends a held/quiescing lease when its last **holder** handle closes (or attenuated away), regardless of managers; a minted lease when its last manager closes. C++ ends a lease only when **all** handles are gone (and it has no live children), via `destroy_lease_if_unreferenced`.
- Wire: Swift `.clear(.manager)` + last manager handle closed -> `finishLeaseEnded` immediately; C++ n/a.
- Internal: Swift record release requires `firstChild == nil`; C++ requires `children == 0 && objects_used == 0 && parent` (root never released).
- Internal: Swift releases all derived records (streams/windows/lines) only at the end of drainStreams; C++ releases windows/lines/traps/parts immediately and streams once their loans drain.

---

## 4. HW_MINT (`S:LO:849-1107`, dispatch `.ok(h, r1, r2)` `S:K:701-703`; C++ `C:HW:855-1102`)

### 4.0 Common prefix

**Swift:** `checkHwLeasePolicy` (as 2.1) -> required rights by kind: window `hold|mmio`; msi, wire `hold|irq`; stream `hold|dma`; configTrap, portTrap `hold|trap` -> `resolveLease` -> phase must be `.held` else `LEASE_ENDING` -> per kind. Derived objects are charged with `chargeLeaseObject(lease, 1)` (`objectsUsed + 1 > objectQuota` -> `BUDGET_EXCEEDED`); **domain object quota not charged**. New objects pushed at head of the lease's derived list.

**C++:** policy -> (per kind) `resolve_lease(Hold|X)` -> `state != Active` -> `LEASE_ENDING` -> per kind. Each kind charges the domain (`charge_objects(dom,1)`) and increments lease `objects_used` after successful insert; failures roll back.

Swift returns objects with rights `.all` (window, line, stream, trap); C++ the same (`WindowRights::all()` etc.).

### 4.1 Window (kind 0)

- **Swift** `S:LO:876-912`: base/len not granule aligned -> `INVALID` (unaligned); not contained in any `spec.mmio[i]` -> `INVALID` (invalidRange); `chargeLeaseObject` -> BUDGET_EXCEEDED; alloc (NO_MEMORY; charge not returned); link; `capInsert(.window(.all))`. r = (h, 0, 0). No hw calls.
- **C++** `C:HW:863-898`: alignment -> INVALID; `objects_used >= object_quota` -> BUDGET_EXCEEDED; containment -> `OUT_OF_RANGE`; domain charge; alloc; insert. r = (h, 0, 0).
- **Diff:** containment failure INVALID vs OUT_OF_RANGE; budget checked before containment in C++ (after in Swift); C++ domain BUDGET_EXCEEDED possible.

### 4.2 MSI line (kind 1)

- **Swift** `S:LO:914-954`: `msiUsed >= spec.msiBudget` -> BUDGET_EXCEEDED; `spec.rid == nil` -> `INVALID`; `chargeLeaseObject`; alloc LineRecord (source `.msi(index)`, trigger `.edge`, home `.boot`, state `.armed`); `hw.msiRoute(line, rid: rid.lo, index, home: .boot)` error -> `.validation(error)` (line record leaked, charge kept - quirk); link; `msiUsed += 1`; `capInsert(.line(.all))`. r = (h, **0, 0**). **No check of `index` against msiBudget, no (rid,index) uniqueness check.**
- **C++** `C:HW:899-948`: rid absent -> `OUT_OF_RANGE`; `index >= msi_budget` -> `OUT_OF_RANGE`; `msi_used >= msi_budget || objects_used >= object_quota` -> BUDGET_EXCEEDED; any live MSI line (any lease) with same (rid.lo, index) -> `CONFLICT`; domain charge; alloc; `hw.msi_route` (error -> rollback, its error); insert (fail -> `line_unroute` + rollback); `objects_used++`, `msi_used++`. r = (h, **msi address, msi data**).
- **Diff:** order (Swift budget before rid check; C++ rid, index, then budget); missing rid INVALID vs OUT_OF_RANGE; C++-only index bound (OUT_OF_RANGE) and CONFLICT; r1/r2 (Swift 0,0; C++ test pins r1 == 0xFEE0_0000, `C:T:455`).

### 4.3 Wire line (kind 2)

- **Swift** `S:LO:956-991`: `spec.wires` absent or not containing wire -> `INVALID`; charge; alloc (`.wired(wire)`, trigger, home .boot); `hw.wireRoute(line, wire, trigger, home .boot)` error -> `.validation(error)` (leak); link; insert. r = (h,0,0). No uniqueness check.
- **C++** `C:HW:949-992`: -> `OUT_OF_RANGE`; budget pre-check; any live wire line with same wire number (any lease) -> `CONFLICT`; domain charge; alloc; `wire_route`; insert. r = (h,0,0).
- **Diff:** INVALID vs OUT_OF_RANGE; C++-only CONFLICT; C++ budget pre-check ordering.

### 4.4 Stream (kind 3)

- **Swift** `S:LO:993-1048`: `hw.ioCaps().confines == false` -> `UNSUPPORTED` (**checked before the rid**); rid absent or not in `spec.rid` -> `INVALID`; charge; alloc DeviceContextRecord(rid, refs 1, `.translating`) (separate deviceCtx arena; NO_MEMORY); `hw.ioBind(context: ctx, rid)` error -> `.resource(error)`; **`hw.functionControl(rid, .decodeAndMaster)`** (bus master on); alloc StreamRecord (state `.ready`, iovaBits from caps); link; `capInsert(.stream(.all))`. r = (h, **caps.iovaBits**, **granule bytes**) (sim: 48, 4096; pinned `HwAndAddrTests.swift:68-71`). No uniqueness check per rid. Failures after charge leak (quirk).
- **C++** `C:HW:993-1040`: rid -> `OUT_OF_RANGE`; `!confines` -> **`POLICY_DENIED`**; budget pre-check; any live non-revoked stream with same rid (any lease) -> `CONFLICT`; domain charge; alloc stream; device ctx index = stream slot index; `hw.io_bind` (error -> rollback); insert (fail -> `io_block` + rollback). **No `function_control`.** r = (h, 0, 0).
- **Diff:** status for non-confining IOMMU (UNSUPPORTED vs POLICY_DENIED) and its order vs rid check; INVALID vs OUT_OF_RANGE; C++-only CONFLICT; bus-master enable missing in C++; r1/r2 (iovaBits, granule) missing in C++.

### 4.5 Config trap (kind 4)

- **Swift** `S:LO:1050-1075`: `spec.bus` absent -> `INVALID`; charge; alloc TrapRecord class `.pciConfig(buses: spec.bus)`; insert. r = (h,0,0).
- **C++** `C:HW:1041-1068`: `rid_range` absent -> `OUT_OF_RANGE`; budget; domain charge; TrapRecord `{Config, range_lo/hi = rid_range}`. r = (h,0,0).
- **Diff:** Swift config traps are scoped by **bus range**; C++ by **RID range**. Different prerequisite field (lease with bus but no rid: Swift OK, C++ OUT_OF_RANGE; rid but no bus: Swift INVALID, C++ OK). Affects TRAP_QUERY and trap reads.

### 4.6 Port trap (kind 5)

- **Swift** `S:LO:1077-1105`: `rangeIndex >= 2` -> INVALID; `spec.ports[i]` absent -> INVALID; charge; class `.ports(range)`; insert. r = (h, **1**, 0).
- **C++** `C:HW:1069-1099`: -> `OUT_OF_RANGE`; budget; ... r = (h, **0**, 0).
- **Diff:** INVALID vs OUT_OF_RANGE; r1 = 1 vs 0.

(Swift `TrapClass.firmware` is never minted; unreachable.)

---

## 5. HW_OP (`S:LO:1109-1165`, dispatch `.ok(r0,0,0)` `S:K:704-706`; C++ `C:HW:1104-1204`)

### 5.1 op 1 releaseQuarantine

- **Swift** `S:LO:1116-1124`: `resolveStream(h, .releaseQ)`; `releaseQuarantinedLoans(stream)` (`S:LO:1689-1715`): walk stream's loan list: `.quarantined` -> `unpinAndFreeLoan` (immediately, **no sync check**); `.quarantining(sync)` -> `hw.syncStatus(sync)`: done -> unpin/free; pending or failed -> `all = false`; other states untouched. If not all -> `BUSY`. Else stream `.state = .ready` -> OK, r0 = 0. **No new `ioInvalidate`, no `ioBind`/unblock**, no event.
- **C++** `C:HW:1107-1158`: `resolve_stream(ReleaseQ)`; `revoked` -> `REVOKED`; reuse the stream's `pending_release_sync` token only if its `unmap_epoch` equals the stream's current `unmap_epoch`, else `hw.io_invalidate(ctx)`; `sync_status`: Pending -> store token. For each loan on stream: draining (`pending_sync`) -> unsettled; `sync_failed`: Done -> finish detach (free); Pending -> move to draining with this token, unsettled; Failed -> unsettled. If `ss != Done` or unsettled -> `BUSY`. `hw.io_bind(ctx, rid)` (re-enable translation; error -> its status). `quarantined = false`. OK.
- **Diff:**
  - Swift frees a loan whose invalidation **failed** (`.quarantined` state set by DMA_DETACH failure / closeLoanToken without stream) on release without any further flush; C++ requires a fresh invalidation to complete Done first (reuse-safety hardening).
  - C++ always issues/awaits an invalidation even when the stream has no quarantined loans (BUSY while pending); Swift returns OK immediately in that case.
  - C++ re-binds the IOMMU context (`io_bind`); Swift never blocks the context on quarantine, so has nothing to undo.
  - C++ returns `REVOKED` for a revoked stream record whose handle still resolves (handles are revoked in C++ too, so practically unreachable); Swift has no such check.

### 5.2 op 2 trapRead

- **Swift** `S:LO:1126-1145`: `resolveTrap(h, .read)`; trap missing -> REVOKED. `.pciConfig(buses)`: `rid.bus` (`raw >> 8`, `quark/Sources/QuarkAbi/Types.swift:413`) not in buses -> `INVALID`; r0 = `hw.configRead(rid, offset, width)` (**no offset/width bounds or alignment checks**). `.ports(range)`: `rid.raw != 0` or `offset` not in range -> `INVALID` (only the **start** port is checked); r0 = `hw.portRead(offset, width)`. `.firmware` -> UNSUPPORTED.
- **C++** `C:HW:1159-1182`: `resolve_trap(Read)`. Config: rid outside `[range_lo, range_hi]` (RID range) or `offset + width > 4096` -> `OUT_OF_RANGE`; `offset % width != 0` -> `INVALID` (unaligned); r0 = `config_read`. Port: `offset < lo || offset + width - 1 > hi` -> `OUT_OF_RANGE` (**rid not checked**); r0 = `port_read`.
- **Diff:** config scope bus vs RID (e.g. lease bus 1..2, rid 0x0100..0x010F: rid 0x0200 (bus 2) -> Swift OK, C++ OUT_OF_RANGE - pinned by `C:T:334-335`); INVALID vs OUT_OF_RANGE; C++-only offset+width<=4096, alignment, port end-of-access check; Swift-only `rid == 0` requirement for port traps.

### 5.3 op 3 trapWrite

- **Swift** `S:LO:1147-1163`: `resolveTrap(h, .write)`; `.pciConfig` -> `POLICY_DENIED`; `.ports`: rid != 0 or offset not in range -> `INVALID`; `hw.portWrite`; r0 = 0. `.firmware` -> UNSUPPORTED.
- **C++** `C:HW:1183-1201`: Config -> `POLICY_DENIED`; Port: end-of-access bounds -> `OUT_OF_RANGE` (no rid check); `port_write`; OK.
- **Diff:** as 5.2 (INVALID vs OUT_OF_RANGE, rid==0 check, width-end check).

---

## 6. LINE_ACK and line IRQ entry

### 6.1 LINE_ACK

- **Swift** batch via `runBatch` (`S:K:741-850`), op `.lineAck` mode `.continue` (`S:RQ:115-121`), item size `AckItem.size`. Upfront: `count*size` overflow or `base + total` overflow -> `INVALID`. Per item: read fault -> if first item, error `INVALID` (r0..2 = 0), else `.done(status INVALID, r0 succeeded, r1 processed)`; decode `line` handle (BAD_HANDLE item status); `sysLineAckOne` (`S:LO:1167-1199`): `resolveLine(.ack)`; state `.pending(again: true)` -> `.pending(again: false)`, out = 1; `.pending(again: false)` -> `.armed`, out = 0, level trigger -> `hw.lineUnmask`; `.armed` -> out = 0 (no hw); `.draining` -> `LEASE_ENDING` (unreachable: nothing produces `.draining`). On success Swift writes **u32 out at item+0x04** ("again"), then status u32 at item+0x00 (`S:K:813-822, 831-838`). Final: OK, r0 = succeeded, r1 = processed, r2 = 0.
- **C++** `C:HW:1343-1371`: per item `checked_add` ptr, read fault -> `bc.partial()` = (INVALID, succeeded, processed) even for the first item; decode; `resolve_line(Ack)`; `pending = false`; if `masked` -> `masked = false`, `hw.line_unmask`. `batch_finish_item` writes only the status word (**no +0x04 output**). Final (OK, succeeded, processed, 0).
- **Diff:**
  - Wire: Swift tracks re-assertion while pending (`again`) and returns it at item+0x04 (pinned by `HwAndAddrTests.swift:93-99`: two IRQs then ack -> again = 1); C++ never writes +0x04 and has no `again` state.
  - Wire: Swift's ack of a `pending(again:true)` line keeps it pending (no unmask); C++ always clears pending and unmasks.
  - Wire: Swift unmasks only for level-triggered lines when going to armed; C++ unmasks whenever its `masked` flag is set (which is only set for level lines - equivalent there).
  - Edge: first-item read fault -> both report INVALID; Swift r0=r1=0 via error path, C++ (INVALID, 0, 0): same wire.
  - Edge: Swift rejects the whole batch up front (`INVALID`, r0=r1=0) if `count*itemSize` or `base + total` overflows (`S:K:748-753`) and stops with partial INVALID if an item pointer is not a valid `UserPtr` (`S:K:773-775`); C++ only does a per-item `checked_add` (`C:HW:1346-1347`) and reports partial INVALID at the first overflowing item.

### 6.2 `handleLineIrq` (`.line(idx)` entry)

- **Swift** `S:LO:1201-1225`, entry `S:K:373-374`: `.armed` -> `.pending(again:false)`, level -> `hw.lineMask`, `notifySourceEvent(.line, .line)`; `.pending` -> `.pending(again: true)` (**no event, no mask**); `.draining` -> nothing.
- **C++** `C:HW:454-466`: `pending = true`; level && !masked -> mask; **always** `notify_source_event(line, line)`.
- **Diff:** C++ raises a `line` event for every IRQ including while pending; Swift only on armed->pending and records `again`.

---

## 7. IOMMU fault entry, STREAM_QUERY, TRAP_QUERY

### 7.1 `handleIoFaults` (`.ioFault` entry)

- **Swift** `S:LO:1227-1250`, entry `S:K:375-376`: up to `workK` iterations: `hw.ioNextFault()` nil -> **return (no notify)**; for **every** stream (arena order) whose `context == f.context`: `faultCount` (saturating u64) += 1, `lastFaultIova`, `lastFaultDirection`, `lastFaultReason` set; `notifySourceEvent(.stream, .streamFault)`. **No quarantine, no ioBlock.** After `workK` faults processed -> `hw.notify(cpu: cpu)` (re-raise entry to continue). Pinned by `IoFaultsTests.swift:78-92` (r0 == workK after one entry, `notified > 0`).
- **C++** `C:HW:468-486`: `while (io_next_fault())` (unbounded); first stream matching `device_ctx`: `quarantined = true`, `fault_count++` (u32), `last_fault_reason`, `last_fault_iova` (direction not recorded), `hw.io_block(ctx)`, `notify_source_event(stream, streamFault)`; `break`.
- **Diff:** C++ quarantines and blocks the device on any fault (subsequent DMA_ATTACH -> QUARANTINED, needs HW_OP release); Swift only records. C++ drains unboundedly, Swift at most `workK` per entry and then `hw.notify`. C++ drops direction. C++ counter u32 vs u64 (visible past 2^32).

### 7.2 STREAM_QUERY

- **Swift** `S:LO:1252-1277`: `resolveStream(.empty)`. sel 0 faults -> (faultCount, lastFaultIova, `liveLoans | (dirIsWrite << 32)`) where liveLoans = length of the stream's loan list (incl. quarantining/quarantined/detaching loans). sel 1 -> (lastFaultReason, 0, 0). sel 2 reservedRange(index) -> (0,0,0) OK.
- **C++** `C:HW:1314-1333`: sel 0 -> (fault_count, quarantined ? 1 : 0, dma_loans); sel 1 -> (last_fault_reason, last_fault_iova, 0); sel 2 -> `OUT_OF_RANGE`.
- **Diff:** sel 0 r1 (Swift last fault IOVA vs C++ quarantined flag); sel 0 r2 (Swift `loanCount | dirIsWrite<<32`, loanCount = loans still on the stream list in any state; C++ `dma_loans` = loans still pinning the stream incl. draining/failed, no direction bit); sel 1 r1 (Swift 0 vs C++ IOVA); sel 2 (Swift OK (0,0,0) vs C++ OUT_OF_RANGE). Pinned on the Swift side by `IoFaultsTests.swift:58-75` (r1 == 0xDEAD_0000, r2 == 1<<32 with no loans).

### 7.3 TRAP_QUERY

- **Swift** `S:LO:1279-1295`: `resolveTrap(.empty)`; `.pciConfig(buses)` -> (0, bus.lo, bus.hi); `.ports(range)` -> (1, lo, hi); `.firmware(id)` -> (2, id, 0).
- **C++** `C:HW:1335-1341`: (kind 0/1, range_lo, range_hi) with Config ranges = **RID** range.
- **Diff:** config trap r1/r2 = bus range (Swift) vs RID range (C++). C++ test pins `(0, 0x0100, 0x010F)` (`C:T:325-327`); Swift would return `(0, 1, 2)` for that spec.

---

## 8. Parts

### 8.1 PART_MINT

- **Swift** `S:LO:1297-1341`, dispatch `.ok(h, fn, 0)` `S:K:692-694`: policy (2.1) -> `resolveLease(.mintPart)` (**Hold not required**) -> phase `.held` else LEASE_ENDING -> rid not in `spec.rid` -> `INVALID` -> `chargeLeaseObject(1)` -> alloc PartRecord(rid, bars, msiLines, `.offered`) -> link at head of `derived.parts` -> `capInsert(.part(.all))`. r = (h, **rid.raw**, 0). No msiLines check, no duplicate-rid check, no hw.
- **C++** `C:HW:759-809`: policy -> `resolve_lease(Hold|MintPart)` -> Active -> rid -> `OUT_OF_RANGE` -> `objects_used >= object_quota` -> BUDGET_EXCEEDED -> `msi_lines > msi_budget` -> BUDGET_EXCEEDED -> any live non-revoked part with same rid (any lease) -> `CONFLICT` -> domain charge -> alloc -> insert -> `objects_used++`. r = (h, 0, 0).
- **Diff:** rights (mintPart vs hold|mintPart); INVALID vs OUT_OF_RANGE; C++-only msi_lines and duplicate checks; r1 = rid vs 0.

### 8.2 PART_CLAIM

- **Swift** `S:LO:1343-1409`, `.ok(h,0,0)`: policy (2.1) -> `resolvePart(.claim)` -> part missing REVOKED -> `part.state != .offered` -> `LEASE_ENDING` -> parent lease missing -> REVOKED -> parent not `.held` -> `LEASE_ENDING` -> `hw.functionControl(part.rid, .decode)` -> child LeaseSpec `{rid: [rid, rid], msiBudget: msiLines, objectQuota: 8}` (no mmio/bus/ports/wires) -> alloc child LeaseRecord(owner caller, grantable `parent.grantable & (mmio|irq|dma)`, origin `.claimedPart(pid)`, parent `part.lease`, phase **`.held`**), pushed at head of parent's child list (**no msi/object charge to parent**; no overlap check) -> part state `.claimed(child)` -> `capTake(partH)` (**part handle consumed**, no close action for parts) -> `capInsert(.lease(child, copy|hold|watch | (parent.grantable & (mmio|irq|dma))))`. r0 = new lease handle. When this child later ends, `finishLeaseEnded` refunds parent `msiUsed -= msiLines`, `objectsUsed -= 9` (saturating), and `tryReleaseLease` marks the part `.spent`.
- **C++** `C:HW:811-824`: **no policy check**; `resolve_part(Claim)`; `revoked` -> REVOKED; `claimed` -> `BUSY`; lease not Active -> LEASE_ENDING; `claimed = true`; `hw.function_control(rid, DecodeAndMaster)`; r = (rid, bars, msi_lines). No child lease; part handle kept.
- **Diff:** everything: r0 (lease handle vs rid), r1/r2 (0 vs bars, msi_lines); Swift creates a held child lease and consumes the part handle; FunctionMode `.decode` vs `DecodeAndMaster`; second claim: Swift `REVOKED` (consumed handle's slot reused at a newer generation, `S:CO:212-231`) vs C++ `BUSY`; policy check Swift-only.

### 8.3 PART_REVOKE

- **Swift** `S:LO:1411-1434`, `.ok()`: `resolveLease(.mintPart)`; lease missing REVOKED; walk **only this lease's** `derived.parts` from head; first part with `p.rid == rid`: if `.claimed(child)` -> `beginLeaseEnd(child, nil, .auto)`; `parts.revokeHandles(part)`; return OK (r0 = 0). Part record stays (state unchanged). No match -> `INVALID`.
- **C++** `C:HW:826-853`: `resolve_lease(Manage)`; every non-revoked part with that rid in the **subtree**: `revoked = true`, `claimed = false`, `function_control(rid, Off)`, revoke handles, count++; then `destroy_stream` every non-revoked stream with that rid in the subtree. OK with r0 = count (0 if none).
- **Diff:** rights (mintPart vs manage); scope (own parts vs subtree); first-match vs all; not-found INVALID vs OK(0); r0 0 vs count; Swift ends the claimed child lease (full ordered sever incl. function off), C++ turns the function off and destroys same-rid streams directly.

---

## 9. DMA

### 9.1 DMA_ATTACH

- **Swift** `S:LO:1438-1562`, `.ok(h,0,0)`: `resolveStream(.dmaAttach)` -> stream missing REVOKED -> `state == .quarantined` -> `QUARANTINED` -> `busy != nil` -> BUSY (unreachable; never set) -> `resolveMemory(dma|read [|write if writable])` -> mem missing REVOKED -> writable && `maxProt != .readWrite` -> `INVALID` (wxViolation) -> `pageOff + pages` overflow or `> pageCount` -> INVALID -> iova end overflow -> INVALID -> overlap with **any** loan on the stream's list (any state) -> CONFLICT -> break CoW for each page (alloc/copy; `NO_MEMORY` on failure) -> `chargeObject(caller, 1)` -> alloc LoanRecord(`.active`) (fail: refund, NO_MEMORY) -> per page: frame missing -> NO_MEMORY; `incDmaLoan`; `hw.ioMap(ctx, iovaPage+p, phys, access)` error -> `.resource(error)` (**no rollback**: earlier pages stay mapped+pinned, loan unlinked, charge kept) -> link -> memory lifecycle loans+1 -> `capInsert(.loan(.all))`. **No lease-phase check** (but stream handles are revoked during sever).
- **C++** `C:HW:1206-1304`: `resolve_stream(DmaAttach)` -> `quarantined` -> QUARANTINED -> stream's lease not Active -> `LEASE_ENDING` -> `resolve_memory(Dma [|Write])` (**no Read**) -> (no maxProt check) -> page range -> iova overflow -> overlap with loans on the stream **excluding draining/failed** -> CONFLICT -> domain charge -> alloc -> per page: frame missing -> INVALID; `inc_dma_loan` fail -> BUDGET_EXCEEDED; `io_map` fail -> its error, rollback via drain (unmap + invalidate, frames stay pinned until sync Done) -> insert (fail -> rollback via drain) -> stream/memory `dma_loans++`.
- **Diff:** memory rights (Swift needs Read; C++ not); W^X `maxProt` check Swift-only; C++-only lease-Active check (LEASE_ENDING); overlap set differs (C++ ignores draining/failed loans); missing frame status (NO_MEMORY vs INVALID); C++ has no CoW break here (ledger item D); C++ rolls back partial maps.

### 9.2 DMA_DETACH

- **Swift** `S:LO:1564-1616`, `.ok()`: `resolveLoan(.detach)` -> loan missing REVOKED -> stream ctx missing REVOKED -> state: `.active` -> `hw.ioUnmap` each page, `s = hw.ioInvalidate(ctx)`, state `.detaching(s)`; `.detaching(s)` -> reuse s; any other state -> `BUSY`. Then `hw.syncStatus(s)`: `.done` -> `capTake(loanH)` (no close action), `unpinAndFreeLoan` -> OK; `.pending` -> **`BUSY`, handle kept** (caller must retry); `.failed` -> loan `.quarantined`, stream `.quarantined`, `loans.revokeHandles` -> **`BUSY`**.
- **C++** `C:HW:1306-1312`: `resolve_loan(Detach)` -> `cap_take` (always) -> `detach_dma_loan` (`C:HW:115-152`: io_unmap pages, `++unmap_epoch`, drop pending release token, `io_invalidate`; Pending -> `pending_sync`, revoke handles, background drain; Failed -> `sync_failed`, stream quarantined, `io_block`; Done -> free) -> **OK always**.
- **Diff:** Swift BUSY on pending/failed sync (pinned by `HwAndAddrTests.dmaDetachKeepsPinsUntilInvalidationDrains`, lines 145-158: BUSY, BUSY, OK); C++ OK and completes in background on later entries. Swift keeps the handle while pending; C++ consumes it. C++ `io_block`s the context on failure; Swift does not.

### 9.3 `closeLoanToken` (loan handle closed without detach)

- **Swift** `S:LO:1618-1651` (via `onCapabilityClosed` `S:CO:528`): loan `.quarantined`/`.quarantining` -> return; `.detaching(s)` -> keep s; else if stream exists: `hw.ioUnmap` each page, `s = hw.ioInvalidate(ctx)`; loan -> `.quarantining(s)` (or `.quarantined` if no stream); **stream -> `.quarantined`** (always); `loans.revokeHandles`. Frames stay pinned until HW_OP releaseQuarantine. Pinned by `HwAndAddrTests.dmaAttachDetachAndFailClosedQuarantine` (lines 113-143: attach after close -> QUARANTINED; release -> frames freed).
- **C++** `C:LC:808-809`: `detach_dma_loan` - identical to DMA_DETACH; stream is **not** quarantined unless the invalidation fails.
- **Diff:** Swift fail-closed quarantine of the stream on every undetached close (DMA_ATTACH -> QUARANTINED until release); C++ treats close like detach.

### 9.4 `releaseQuarantinedLoans` / `unpinAndFreeLoan` / `releaseAllStreamLoans`

Covered in 5.1 / 3.2 step 8. `unpinAndFreeLoan` (`S:LO:1653-1687`): per page `decDmaLoan`, unlink from stream list, memory lifecycle loans-1, release loan, `refundObject(charged, 1)`, `maybeReapMemory`. C++ counterpart `finish_detach_loan` (`C:HW:89-113`) additionally may free the stream (`release_stream_if_drained`) and reap the dead owner domain.

---

## 10. Boot lease and BootInfo

### 10.1 Swift `createBootLease` (`S:LO:1729-1773`), called at `S:K:316` (after root domain, self/region/sched handles and the init thread handle)

Spec: `mmio[0] = [0x1000_0000, +0x0100_0000)`; `rid 0x0000..0xFFFF`; `bus 0..255`; `msiBudget 32`; `ports[0] = 0x0100..0x03FF`; `wires 0..63`; `objectQuota 64`. Record: owner root, grantable `.all`, origin `.board`, parent nil, phase **`.held`**.
Handles inserted into root domain, in order: **manage** = `.lease(lid, copy|manage|watch)` (0x0D), then **hold** = `.lease(lid, all - manage)` (0x3FB). Returned `(manage, hold)` and stored in `BootHandles.bootLeaseManage/bootLeaseHold` (`S:K:317-324`). Handle order in the root table: self, rootRegion, rootSched, initThread (`S:K:294-300`, `ThreadOps.swift:127`), bootLeaseManage, bootLeaseHold; then the BootInfo memory handle (created and closed in `installBootInfo`).

### 10.2 Swift BootInfo lease/PCI fields (`S:BI:6-49`)

`pci = BootLease(manage: bootLeaseManage, hold: bootLeaseHold, mmioBase/mmioLen = spec.mmio[0..3] (absent -> 0))`; `pciRidLo/Hi = spec.rid` (0, 0xFFFF); `pciBusLo/Hi = spec.bus` (0, 255); `pciFlags |= pciMsi (1<<0)` if `msiBudget > 0`; `|= pciMastersConfined (1<<1)` if `hw.ioCaps().confines`; `|= pciWired (1<<2)` if `spec.wires != nil`. `board = BootLease.absent`, `configTrap = 0`, `portTraps = 0`. Pinned by `BootInfoTests.swift:42-59`.

### 10.3 C++ boot (`C:K:286-310`)

Lease created **before** BootInfo memory and before the init thread (which gets no handle). Spec: mmio[0] same; rid 0..0xFFFF; bus 0..0xFF; `ports[0] = 0x0000..0xFFFF`; `wires 0..1023`; `msi_budget 256`; `object_quota 256`. State Active. **One handle** `LeaseCap{lid, LeaseRights::all()}` (0x3FF, manage+hold). BootInfo: `pci.manage = that handle`; `pci.hold = 0`; `pci.mmio_base/len` **not filled** (all 0); `pci_rid_lo/hi`, `pci_bus_lo/hi` **not filled** (0); only `kPciMastersConfined` set (no `kPciMsi`, no `kPciWired`). `BootHandles.root_lease`.

Layout: Swift `BootInfo.toBytes` (`quark/Sources/QuarkAbi/Wire.swift:1094-1102`: pci @0x40, board @0x90, pciFlags @0xE0, pciRidLo/Hi @0xE4/0xE6, pciBusLo/Hi @0xE8/0xE9, configTrap @0xF0) matches C++ `BootInfo::to_bytes` (`C:W:623-658`) offsets and sizes (BootLease 80 bytes, BootInfo 336); flag bit values match (`C:W:591-593`). Only the field *contents* differ.

### 10.4 Differences (all wire-visible to init)

- Two handles (manage 0x0D + hold 0x3FB) vs one all-rights handle; `BootInfo.pci.hold` nonzero vs 0. Handle numbering of everything after the root sched handle differs (Swift has an init-thread handle before the lease handles; C++ has none).
- Spec: ports 0x100-0x3FF vs 0-0xFFFF; wires 0-63 vs 0-1023; msi 32 vs 256; quota 64 vs 256.
- BootInfo: `pci.mmioBase[0]/mmioLen[0]` (0x1000_0000/0x0100_0000) missing in C++; `pciRidLo/Hi`, `pciBusLo/Hi` missing; `pciMsi` and `pciWired` flags missing.
- Boot lease phase `.held` vs Active (LEASE_QUERY r0 2 vs 0).
- Ledger row Q7 (`docs/swift-parity.md:17`) records this as todo.

---

## 11. Domain teardown and leases

### 11.1 Swift

- `beginDomainTeardown` (`S:DO:187-201`) / `stepDomainTeardown` (`S:DO:225-356`): steps stopThreads, closeEndpoints, drainCapTable (per live/reserved slot: `decHandleRef` then `onCapabilityClosed`, `S:DO:306-308`), destroyWaitables, releaseSched, unmapAddressSpace, releaseMemory, retireSpace, finalize. **No lease/window/line/stream/trap/part/loan step.** A dying domain's leases end only through the cap-drain close actions: closing a lease handle runs `onLeaseHandleClosed` (3.6) - so a held lease whose last holder handle lived in the dying domain begins severing (ack .auto); a lease whose holders live in other domains keeps running. Closing loan handles runs `closeLoanToken` (stream quarantined). Windows/lines/streams/traps/parts have no close action and persist until their lease severs.
- Leases are not charged to the domain, so no refund.
- `tryReapDeadDomain` (`S:DO:366-385`): requires `.dead && children == 0 && owned.memories == nil`. **Leases, loans and streams owned by the dead domain do not block reaping**; the lease's `owner` GenId simply goes stale.

### 11.2 C++

- `step_domain_teardown` (`C:LC:380-577`): threads; cap table drain (`dec_cap_handle_ref` + `on_capability_closed`, `C:LC:426-431` - lease close -> `destroy_lease_if_unreferenced`, loan -> detach, part/window/line/stream/trap -> destroy on last handle); dirs; then owner-scans: endpoints, signals, waitsets, scheds, **loans owned (`detach_dma_loan`), parts, traps, streams (non-revoked), lines, windows, leases owned with a parent (`force_end_lease` + `destroy_lease_if_unreferenced`)** (`C:LC:488-546`); root region; memories; `space_retire`; Dead; `try_reap_dead_domain`.
- `try_reap_dead_domain` (`C:ST:1004-1046`): blocks while any memory, **lease, loan or stream** with `owner == dom` exists. Released leases/streams/loans call `try_reap_dead_domain(owner)` (`C:HW:86, 112, 324, 446`) so reaping happens when the last one drains (possibly on a later entry via `sweep_draining_loans`).

Swift tests: `Tests/QuarkSimTests/TeardownTests.swift` (two tests: `childDomainKillDrainsHandlesAndReturnsBudget` lines 27-58, `memoryMappedByABoundedParentSurvivesTheChildAndStaysChargedToIt` line 60+) contain **no lease/hardware assertions**; nothing in the Swift suite pins lease behaviour under domain teardown.

### 11.3 Differences

- Wire: C++ force-ends **every** non-root lease owned by the dying domain (and its subtree), even if other domains hold handles to it; Swift ends a lease only if the dying domain held its last holder handle (or last manager handle of a minted lease). Handles held by survivors: Swift - lease continues; C++ - lease Ended, objects destroyed.
- Wire: C++ destroys owned windows/lines/streams/traps/parts by owner scan; Swift leaves them to the lease sever.
- Wire/timing: C++ delays reaping the Dead domain (and the parent's `children` count / quota refund) until leases, loans and streams owned by it are gone; Swift reaps without regard to them.

---

## 12. Kernel entry interplay

| Entry | Swift (`S:K:334-387`) | C++ (`C:K:47-103`) |
|---|---|---|
| every entry | `replenish`; after event: `advanceDyingDomains` | `sweep_draining_frames`, **`sweep_draining_loans`** (completes/ retries IOTLB syncs, frees loans/streams/leases, reaps domains) before the event; after: `advance_dying_domains` |
| `.timer` | `checkDeadlines`; **`expireQuiescingLeases`**; `stepRestartingThreads`; **`advanceSeveringLeases`** | `process_expired_deadlines`; `expire_lease_grace_deadlines` |
| `.line(idx)` | `handleLineIrq` | `handle_line_entry` |
| `.ioFault` | `handleIoFaults(cpu)` (bounded, `hw.notify`) | `handle_io_fault_entry` (unbounded) |
| timer arming | `nextGraceEnd` included (`BudgetOps.swift:345`) | earliest Ending `grace_deadline` included (`C:ST:957-964`) |

Difference: Swift progresses pending sever steps only on timer entries and child completion; C++ progresses pending IOTLB work on every entry, including syscalls. Ledger EN1 (`docs/swift-parity.md:78`).

---

## 13. Swift quirks and unreachable states (record as-is; do not normalise)

Quirks (reachable):
- LEASE_MINT: capInsert failure leaves the child record linked and parent charged (`S:LO:217-218`).
- LEASE_GRANT: capInsert failure leaves phase `.held` (`S:LO:236, 241`).
- HW_MINT window/msi/wire/stream/trap: alloc/route/bind failure after `chargeLeaseObject` leaves the charge; msi/wire route failure leaves an unlinked line record (`S:LO:939-943, 977-981`); stream bind failure leaves the device ctx (`S:LO:1012-1016`). Ledger "Deviations" row 1 keeps C++ rollback.
- MSI line routing ignores `index` vs budget and duplicate (rid,index).
- PART_CLAIM child is not charged to the parent but is refunded `msiLines` and `9` objects at end (saturating) (`S:LO:1364-1402` vs `743-747`).
- DMA_ATTACH ioMap failure: no rollback (`S:LO:1529-1540`).
- `beginLeaseEndUnder` raises `leaseQuiescing` even when going straight to severing.
- `.maskAndDrainLines` pending retry re-issues `lineMask`/`lineUnroute`.
- `functionOff` turns off only `rid.lo`.
- Swift TrapRead of a config trap does no offset/width/alignment check.
- `handleIoFaults` updates every stream with the faulting context (contexts are unique per stream, so effectively one).

Unreachable (no producer anywhere in `Sources/QuarkCore`):
- `LineState.draining` (so LINE_ACK `LEASE_ENDING` branch `S:LO:1191-1192` and `handleLineIrq` `.draining` are dead).
- `StreamRecord.busy` never set (DMA_ATTACH BUSY branch `S:LO:1455-1457` dead).
- `LoanState.attaching`, `.rollingBack` never produced.
- `TrapClass.firmware` never minted (HW_OP/TRAP_QUERY firmware branches dead).
- `LeaseRecord.watchers`, `StreamRecord.watchers`, `LineRecord.context`, `SeverStep.drainStreams(pendingSyncs:)` payload: unused.

---

## 14. Classification of `tests/hw_caps_tests.cpp` QTESTs

Rules applied uniformly: frames/loans staying pinned while a sync is pending or failed = (3) (Swift pins too); completing that work in the background on a later non-timer entry (TIME_NOW etc.) or retrying a failed sync = (1); a different status/register/phase for the same call = (2). Clusters matching a row of the ledger's "Deviations (kept deliberately)" table (`docs/swift-parity.md:109-130`) are tagged **[DEV: name]** - do not "fix" those toward Swift.

Buckets: **(1)** C++ reuse-safety hardening (gating reuse on completed flush/IOTLB sync, retrying failed syncs) that Swift lacks; **(2)** lifecycle/result shape that Swift contradicts; **(3)** consistent with Swift. **(other)** = C++-only validation or encoding that is not reuse-safety but that Swift contradicts (closest bucket named). Classification is per assertion cluster. "Swift would..." traces the same calls through the reference. Commit = `git log -S 'QTEST(name)' -- tests/hw_caps_tests.cpp` (introducing commit).

Common setup note: every test mints from `h.root_lease` (C++ all-rights handle; Swift equivalent is `bootLeaseHold`, which has mintChild). `grant_full_holder` (`C:T:69-74`) grants mask `all - manage`; in Swift that would yield `copy|hold|watch|(grantable & mask)` where grantable = bootLeaseHold rights & 0x3F0 = all use rights -> same effective rights except Swift lease must be `.minted` (OK, first grant).

### T1 `lease_lifecycle_and_queries` (`C:T:81-188`) - commit `bce8043` (Slice 6)
| Assertions | Bucket | Swift |
|---|---|---|
| mint OK | (3) | OK (r0 handle) |
| lifecycle query `(0,0,0)` (`:104`) | (2) | `(1,0,0)` (minted) |
| mmio query `(0x1000_0000, 0x10000)` | (3) | same, r2=0 |
| rid `(0x100,0x10F)`, bus `(1,2)`, port, wire (r2 not checked) | (3) | same r0/r1 (Swift r2=1) |
| msi `(8, 8)` (`:120`) | (2) | `(8, 0, 0)` |
| handle counts `(0,1,0)` (`:124`) | (3) (coincidence) | `(holders 0, managers 1, 0)` - C++ r1 means total handles, Swift managers |
| sub-mint from child **manager** handle with rid out of parent -> `OUT_OF_RANGE` (`:138-139`) | (other)->(2) | `NO_RIGHTS` (manage handle lacks mintChild); even with rights: parent `.minted` -> `LEASE_ENDING`; containment -> `INVALID` |
| GRANT Hold\|Watch OK | (3) | OK (Swift adds copy) |
| LEASE_DONE while Active -> `BUSY` (`:161`) | (2) | `LEASE_ENDING` (phase held) |
| LEASE_END(grace 5000 @ now 1000) OK + `leaseQuiescing` event on holder handle watch (`:166-174`) | (3) | same event (quiescing; r0 would be 3) |
| LEASE_RELEASE by holder -> `leaseClear` event (`:177-182`) | (3) for the clear bit | Swift: release from quiescing -> severing ack .auto -> clear -> ended; events quiescing+clear coalesce into one record (bits include clear) |
| LEASE_DONE(manager) OK (`:184`) | (2) | `LEASE_ENDING` (lease already `.ended` due to ack .auto) |
| lifecycle `(2,1,1)` (`:187`) | (2) | `(6,0,0)` |

### T2 `part_mint_claim_and_revoke` (`C:T:193-234`) - `bce8043`
| Assertions | Bucket | Swift |
|---|---|---|
| PART_MINT from holder OK | (3) | OK; r1 = rid (unchecked) |
| PART_CLAIM r = (rid, bars, msi) and bus master on (`:221-222`) | (2) | r0 = new child lease handle, r1=r2=0; `functionControl(.decode)` -> bus master **off** |
| second claim `BUSY` (`:225`) | (2) | `REVOKED`: `capTake` empties the slot with the next generation and the following `capInsert` of the lease handle reuses it, so the old part handle hits `.live(gen != h.gen)` -> `.cap(.revoked)` (`S:CO:186-231`) |
| PART_REVOKE via **manager** handle, r0 == 1, bus master off (`:229-231`) | (2) | manage handle lacks mintPart -> `NO_RIGHTS`; with mintPart: OK r0 = 0 and claimed child lease severs (functionOff) |
| claim after revoke -> `REVOKED` (`:232`) | (3) (coincidence) | `REVOKED` (stale generation since the first claim, not because of the revoke) |

### T3 `hw_window_mmio_and_traps` (`C:T:239-345`) - `bce8043`
| Assertions | Bucket | Swift |
|---|---|---|
| window mint, REGION_MAP RW OK, RX rejected, ro-only window -> KIND_MISMATCH, ADDR_WAKE on device map INVALID | (3) | consistent (region rules per ledger RG3) |
| config trap TRAP_QUERY `(0, 0x100, 0x10F)` (`:327`) | (2) | `(0, 1, 2)` (bus range) |
| config read rid 0x0102 -> 0x8086_1234 | (3) | bus 1 in 1..2 -> same value |
| config read rid 0x0200 -> `OUT_OF_RANGE` (`:334-335`) | (2) | bus 2 in 1..2 -> OK with value |
| port trap mint OK; read 0x3F8 w1 -> 0x3F8; write OK | (3) | same (Swift r1 of mint = 1, unchecked) |

### T4 `dma_attach_detach_and_io_fault_quarantine` (`C:T:350-427`) - `bce8043`
| Assertions | Bucket | Swift |
|---|---|---|
| stream mint, attach, 2 IOMMU maps | (3) | same (Swift mint r1=48, r2=4096 unchecked) |
| IO fault -> STREAM_QUERY(0) `(1, 1, 1)` (`:408`) | (2) | `(1, 0xDEAD_0000, 1 \| 1<<32)` (no quarantine flag; r1 = IOVA; write dir) |
| STREAM_QUERY(1) `(0x13, 0xDEAD_0000)` (`:411`) | (2) | `(0x13, 0, 0)` |
| `streamFault` delivered | (3) | same |
| DMA_ATTACH after fault -> `QUARANTINED` (`:417-419`) | (2) | faults don't quarantine -> attach OK |
| HW_OP release OK; DMA_DETACH OK; maps empty | (3) | same (no quarantined loans; sync done) |

### T5 `interrupt_lines_entry_line_and_ack` (`C:T:432-488`) - `bce8043`
| Assertions | Bucket | Swift |
|---|---|---|
| MSI mint r1 == 0xFEE0_0000 (`:455`) | (2) | r1 = 0 |
| level wire mint, IRQ masks, `line` event, ack r0 == 1, unmask, pending cleared | (3) | same (armed -> pending -> armed; `again` written 0 at +4, not checked) |

### T6 `hw_invariants_and_lease_teardown` (`C:T:493-547`) - `bce8043`
| Assertions | Bucket | Swift |
|---|---|---|
| injected `children`/`dma_loans` corruption caught | n/a (C++-internal invariants) | - |
| LEASE_END(grace 0) tears down stream + loan, IOMMU map empty (`:542-546`) | (3) | severing completes synchronously in sim (block/sync Done): streams/loans freed, map unmapped; lease ends in `.clear(.manager)` (not queried) |

### T7 `hw_bugs_regression_and_pending_io_sync` (`C:T:552-753`) - `bce8043`
| Assertions | Bucket | Swift |
|---|---|---|
| HW_MINT via manager handle -> `NO_RIGHTS` (`:579`) | (3) | same |
| overlapping sibling -> `CONFLICT` | (3) | same |
| quota-0 child; PART_MINT -> `BUDGET_EXCEEDED` (`:590-601`) | (3) | same (`0+1 > 0`) |
| unaligned window -> INVALID | (3) | same |
| window attenuate RO, RW protect rejected | (3) | consistent (region rules) |
| close window handle while mapped -> record live; after unmap -> window record reaped (`:638-644`) | (2) [DEV: CA6] | Swift windows persist until the lease severs (no close action; ledger CA6 deviation) |
| config trap write -> `POLICY_DENIED` | (3) | same |
| DMA IOVA overlap -> `CONFLICT`; mem close keeps memory/frames | (3) | same |
| DMA_DETACH with pending sync returns **OK**, loan/frames pinned (`:681-686`) | (2) for status; (3) for pinning | Swift returns `BUSY` (handle kept), frames pinned |
| next entry (TIME_NOW) frees loan/memory/frame (`:689-693`) | (1) [DEV: per-entry loan sweeps] | Swift needs the caller to retry DMA_DETACH; no background sweep |
| attenuate loan to Transfer -> DETACH `NO_RIGHTS` | (3) | same |
| close loan with failed sync: loan/frame pinned (`:711-715`) | (3) | Swift: loan `.quarantining`, frames pinned |
| ... and `iommu_blocked[0]` (`:716`) | (1) | Swift `closeLoanToken` does not `ioBlock` |
| port trap 0x3FC w4 OK; 0x3FD w4 / write 0x3FF w2 -> `OUT_OF_RANGE` (`:722-727`) | (other)->(2) | Swift checks start port only: both OK |
| MSI mint without rid -> `OUT_OF_RANGE`; index 8 >= budget -> `OUT_OF_RANGE` (`:738-741`) | (other)->(2) | `INVALID`; index unchecked -> OK |
| duplicate PART_MINT same rid -> `CONFLICT` (`:747`) | (other)->(2) | Swift OK |
| PART_REVOKE on root lease reaches child's part & stream; HW_OP on stream -> `REVOKED` (`:749-752`) | (2) | root-lease handle: Swift requires mintPart (hold handle has it, manage doesn't); part not in root's own `derived.parts` -> `INVALID`; stream unaffected -> release OK |

### T8 `hw_caps_seeded_fuzz` (`C:T:758-994`) - `bce8043`
Pins only C++ invariants and coverage thresholds (`:989-993`). Uses LEASE_QUERY rid/wire r0 and mmio r0 (consistent layouts for present fields), LEASE_END(0) on manager handles. Thresholds depend on C++ semantics (DMA_ATTACH succeeding after IO-fault quarantine release, background drains). Bucket: n/a / (3) for the API usage; not a parity oracle.

### T9 `stream_and_lease_reap_after_revoked_drain` (`C:T:999-1069`) - `2399618` (Slice 8)
| Assertions | Bucket | Swift |
|---|---|---|
| LEASE_END(0) with pending sync, close mgr+hold: loan, stream, child lease stay (`:1050-1052`) | (3) (pinning) | lease stuck in `.severing(.drainStreams)` while ioBlock sync pending; manager close sets ack .auto; record kept |
| after sync Done, **TIME_NOW** frees loan, stream, lease (`:1056-1060`) | (1) [DEV: per-entry loan sweeps] | progress only on a `.timer` entry (`advanceSeveringLeases`); a syscall entry does not advance the sever |
| close stale stream handle clean | (3) | handle revoked at blockStreams |

### T10 `failed_io_sync_recovers_on_revoked_stream` (`C:T:1074-1116`) - `2399618`
LEASE_END with failing sync pins loan+stream - (3) (Swift pins too: lease `.hardwareStalled(.streamDrain)`, lease `revoked` event, query 0x104); recovery after hardware heals frees both (`:1111-1114`) - **(1)** [DEV: per-entry loan sweeps]: Swift stall is terminal (never retried).

### T11 `release_quarantine_retry_outcomes` (`C:T:1121-1184`) - `2399618`
| Assertions | Bucket | Swift |
|---|---|---|
| DMA_DETACH with failed sync returns OK, loan live (`:1153-1154`) | (2) status | Swift `BUSY`, loan `.quarantined`, stream quarantined, loan handle revoked |
| release while still failing -> `BUSY` (`:1157`) | (1) | Swift frees `.quarantined` loans on release without re-flush -> **OK** |
| pending -> `BUSY`; after drain -> OK (`:1163-1171`) | (1) | Swift would already have freed the loan |
| Case B failed then release with healthy hw -> OK, loan freed | (3) | OK |

### T12 `failed_io_sync_rotating_retry_and_pending` (`C:T:1189-1251`) - `81c2d3a` (Slice 9)
Per-context failure overrides, rotating retry across sweeps, recovery frees streams/loans. **(1)** throughout [DEV: per-entry loan sweeps] (Swift: lease stalls at the first failing stream; no retry).

### T13 `dma_attach_partial_rollback_waits_for_io_sync` (`C:T:1256-1296`) - `81c2d3a`
io_map fails on page 2 -> `NO_MEMORY` (Swift: `.resource(error)` -> same status if the sim error is arenaExhausted: **(3)** for status); page 0 kept pinned in a draining loan until sync Done, then freed (`:1289-1294`) - **(1)** [DEV: full rollback on failure] (Swift: no rollback; page 0 stays mapped and pinned forever, loan record leaked).

### T14 `cross_lease_msi_conflict_rejected` (`C:T:1301-1336`) - `81c2d3a`
Mints a grandchild from a **manager** handle (`:1327`; Swift `NO_RIGHTS`) and pins `CONFLICT` for the same (rid, index) MSI across leases (`:1334`; Swift has no such check -> OK). **(other)->(2)**: C++-only validation, not reuse-safety.

### T15 `failed_io_sync_cursor_rotates_past_budget` (`C:T:1341-1398`) - `8212c5e` (Slice 10)
Rotating retry budget of 4 streams per sweep. **(1)** (Swift stall terminal). Six streams with distinct RIDs under one lease: consistent with Swift (no per-rid uniqueness either way).

### T16 `release_quarantine_async_pending_token_progress` (`C:T:1403-1437`) - `8212c5e`
IO fault quarantines the stream ((2): Swift does not), release issues an invalidation and stays `BUSY` for 2 polls then OK, reusing the stored token ((1)). Swift: release returns OK immediately (no quarantined loans; no invalidation issued).

### T17 `part_revoke_with_live_dma_loans` (`C:T:1442-1489`) - `8212c5e`
PART_REVOKE (manager handle) returns count 1 then 0 and destroys the same-rid stream, which stays pinned until the drain completes. **(2)**: Swift needs mintPart (manager -> `NO_RIGHTS`); with rights: OK r0 = 0 both times, part unclaimed so no lease ends, stream untouched; second revoke finds the part again (record not removed) -> OK. Pinning-until-drain part is (1)-flavoured but only reachable via C++ semantics.

### T18 `release_quarantine_does_not_reuse_stale_flush_after_detach` (`C:T:1494-1565`) - `936bbfe` (Slice 11)
Epoch-tagged release token, failed detach keeps loan pinned and device blocked, release refuses to reuse a pre-unmap flush. **(1)** throughout; prerequisites (IO fault quarantine + `iommu_blocked`, DETACH returning OK on failure) are (2).

### T19 `cap_attenuate_dropping_hold_updates_lease_holder_count` (`C:T:1568-1595`) - `6f2a53f` (Swift parity)
Holder count r0 drops by one after attenuating Hold away (`:1593`). **(3)** for the count. Note Swift additionally runs `onLeaseHandleClosed(lost = hold|...)`: holderHandles reaches 0 on a held lease -> `beginLeaseEnd(nil, .auto)` -> severing -> `.clear(.auto)` -> `.ended` within the syscall (sim syncs Done). The test does not query the lifecycle, so it passes either way; a full-parity version should expect the lease to have ended (ledger CA2 "lease phase reaction is part of L1").

### Summary of buckets
- (1) Swift-lacking reuse-safety hardening: T10 (recovery), T11 (release-while-failed), T12, T13 (partial rollback), T15, T16 (token progress), T18; parts of T7 (background drain, `iommu_blocked`), T9 (background free).
- (2) lifecycle/shape Swift contradicts: T1 (lifecycle encoding, LEASE_DONE semantics, msi query, OUT_OF_RANGE), T2 (Part model; second claim BUSY), T3 (config-trap range), T4 (fault quarantine, STREAM_QUERY layout), T5 (MSI r1), T7 (window reap on close [DEV: CA6], DETACH status, port-width/MSI-index/duplicate-part checks, PART_REVOKE scope), T11 (DETACH OK on failure), T14, T16 (fault quarantine), T17.
- (other) C++-only validation (closest bucket (2)): MSI index bound, MSI/wire/stream/part CONFLICT uniqueness, port end-of-access check, config offset/alignment checks (T7, T14).
- (3) consistent: T6, T19 (count only), pinning clusters of T7/T9/T10, T2 claim-after-revoke (coincidence), and the remaining clusters noted above. T8 (fuzz) is not a parity oracle.

---

## 15. Cross-reference to `quark-cpp/docs/swift-parity.md`

| Ledger ID | Covered here |
|---|---|
| Q7 boot lease (todo) | sec. 10 |
| L1 six-state lifecycle, sever, stall (todo) | sec. 1, 3 |
| L2 LEASE_QUERY / STREAM_QUERY layouts (todo) | 2.6, 7.2 |
| L3 charging to lease quota, quota+1 (todo) | 1.4, 2.1, 4.0 |
| L4 IOMMU fault entry (todo) | 7.1 |
| CA2 attenuate holder count (done, phase reaction pending L1) | 3.6, T19 |
| CA6 destroy on last close (deviation) | 3.8, 11, T7 window reap |
| LE1 GRANT once (todo) | 2.2 |
| LE2 LEASE_DONE rights by phase (todo) | 2.5 |
| PA1/PA2/PA3 parts (todo) | 8 |
| HO1 trap read/write (todo) | 5.2, 5.3 |
| DM1/DM2/DM3 DMA (todo) | 9 |
| LN1 LINE_ACK again (todo) | 6 |
| EN1 timer entry (todo) | 12 |
| Deviations: rollback on failure; per-entry loan sweeps; DenyAndKill after dispatch | 13, 12, 2.1 |
| Deviation IP3: C++ `WAITSET_WATCH` sets initial bits for an Ending/Ended lease and a quarantined stream (Swift only endpoint-readable and line-pending) | not otherwise analysed here; affects which lease/stream events a late watcher sees |

Items found here that the ledger does not list explicitly:
- `OUT_OF_RANGE` vs `INVALID` across LEASE_MINT containment, HW_MINT, PART_MINT, trap ops, LEASE_QUERY.
- HW_MINT stream: `UNSUPPORTED` vs `POLICY_DENIED`; missing `functionControl(.decodeAndMaster)`; r1/r2 (iovaBits, granule). HW_MINT port trap r1 = 1. MSI r1/r2.
- Config traps scoped by bus range (mint prerequisite, TRAP_QUERY, read check) vs RID range.
- C++-only CONFLICT checks (MSI (rid,index), wire number, stream per rid, part per rid) and MSI index bound.
- LEASE_RELEASE on an Active lease must end it (C++ only flags); LEASE_END grace semantics (past deadline, subtree quiescing, no-op when quiescing).
- LEASE_MINT returned rights 0x0D (no mintChild), grantable ceiling, parent must be `.held`, objectQuota `+1`, `len==0 && base!=0` rejection, overlap-before-budget order.
- PART_CLAIM policy check; PART_MINT r1 = rid.
- Domain teardown: Swift does not end leases by owner and does not block reap on leases/loans/streams (sec. 11).
- `handleLineIrq` event only on armed->pending.

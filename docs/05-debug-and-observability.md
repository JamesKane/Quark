# 05. Debugging Hooks & Observability

> **Status:** Proposed (normative once merged into `tools/gen-abi.py`). Nothing in this document is implemented yet unless marked **[existing]**.
>
> **Scope:** The Wire ABI v1 additions, kernel-core behavior, and per-architecture HAL requirements needed for (a) user-level debuggers, (b) post-mortem diagnosis of domain and thread death, (c) kernel resource and performance observability, and (d) bounded kernel event tracing.

This document specifies the debugging and observability surface of Quark. It applies `Q.1`–`Q.8` without exception:

- Every debugging operation goes through a **capability** (`Q.3`). There is no ambient authority, and "is the caller the root domain?" is never a permission check.
- All state lives in **fixed `.bss` arenas** (`Q.2`). Trace rings and counters have compile-time capacity.
- Every operation does work bounded by a small compile-time constant (≤ 64 items, ≤ 2 pages, ≤ `QUARK_TRACE_SESSIONS` ring writes) or by a fixed arena capacity, and completes within one kernel entry. Quark has no resumable step machines yet beyond domain teardown, so nothing here relies on them. The one exception is `DEBUG_OP(CHECK_INVARIANTS)`, which only exists in `QUARK_DEBUG` builds and is listed explicitly.
- Debugging never creates a mapping that is both writable and executable (`Q.5`).
- The simulator and all three bare-metal HALs implement identical semantics (`Q.8`).

---

## 1. Design Summary

| Concern | Mechanism | New ABI surface |
|---|---|---|
| Authority to debug a domain | `DomainRight::Debug` + `DomainPolicy.debug` | Right `DOMAIN 8 DEBUG`, policy byte `0x4` |
| Authority over a thread's debug registers | `ThreadRight::Debug` | Right `THREAD 7 DEBUG` |
| Stop / inspect / modify a thread | **[existing]** `THREAD_SUSPEND`, `THREAD_READ_STATE`, `THREAD_WRITE_STATE`, `FAULT_BIND`, `FAULT_RESOLVE` | — |
| Single-step, hardware breakpoints, watchpoints | `StateFlavor::Debug` register image | Flavor `2`, struct `quark_debug_state_t`, 3 fault classes |
| Software breakpoints under W^X | Kernel-mediated private CoW text patch | `DEBUG_POKE` |
| Read or write a target's memory without mapping it | Kernel-mediated access through the target's mappings | `DEBUG_PEEK`, `DEBUG_POKE` |
| Discover threads, capabilities and mappings | Cursor-based enumeration | `DOMAIN_ENUM`, `DEBUG_ATTACH` |
| Thread state, CPU time, scheduling | Per-thread queries | `THREAD_INFO` |
| Scheduling-context accounting | **[existing, implemented]** `SCHED_INFO` | Original ABI v1 layout, §6 |
| Why a domain or thread died | `DeathRecord` + bounded obituary ring | `DOMAIN_INFO` selectors, `THREAD_INFO(EXIT)`, event `detail` field |
| Arena, frame and per-CPU statistics | Monotonic counters + occupancy snapshots | `KSTATS`, 4 stat structs |
| Kernel event tracing | Bounded trace sessions on a new `TRACE` capability kind | Kind `0x12`, `TRACE_OPEN`, `TRACE_CTL`, `TRACE_READ` |
| Test harness and bring-up hooks | Fully specified `DEBUG_OP` | Sub-opcode table in the manifest |

---

## 2. ABI Revision & Compatibility

All additions are **additive to ABI v1**:

1. The new syscall numbers `0x42`–`0x4A` (`0x42` `DOMAIN_ENUM`, `0x43` `DEBUG_ATTACH`, `0x44` `DEBUG_PEEK`, `0x45` `DEBUG_POKE`, `0x46` `KSTATS`, `0x47`–`0x49` `TRACE_*` and `0x4A` `THREAD_INFO` are implemented) decode to `Status::UNSUPPORTED` (`src/abi/request.cppm`, `default:` arm), except `0x46` `KSTATS`, which is implemented. Existing binaries never issue them. **`THREAD_INFO` is `0x4A`, not `0x41`:** `0x41` is already taken by the C++ extension `LEASE_ADD_RANGE`, and `0x4A` is the next free number after the block this document reserves, so every other assignment stays as written.
2. The new `DomainPolicy.debug` byte occupies offset `0x4`, which was `reserved` and MBZ. `0` decodes to `PolicyRule::Allow`, so existing policy images keep their current meaning.
3. The new rights bits (`DOMAIN 0x0100`, `THREAD 0x0080`) were outside the previous rights masks (`0x00FF`, `0x007F`), so no existing handle carries them. Handles minted with `DomainRights::all()` or `ThreadRights::all()` gain them automatically once the masks grow. That covers every domain's `SELF` (`lifecycle.cppm:1007`), the parent's handle from `domain_create` (`:1012`) and `thread_create` results (`:1191`).
4. The `quark_event_record_t.reserved` field at offset `0x4` becomes `detail`. It is zero for every event that existed before.

**Deliberate behavior changes** (existing binaries observe these):

| Change | Who notices |
|---|---|
| `DEBUG_OP(FINISH)` is authorized by a capability in `a2`, not by caller identity (§10) | The three `user_smoke.S` programs, which must pass `SELF` in `a2` |
| arm64 `EC` `0x30`/`0x32`/`0x34` and amd64 `#DB` (vector 1) are reclassified from `Breakpoint` to `HwBreakpoint`/`SingleStep`/`Watchpoint` (§5.3) | Fault handlers that switch on `FaultClass::Breakpoint`. User code cannot arm these traps today, so in practice only spurious traps move. |
| `SimHw` stops accepting `TF` in the `General` image (§5.4) | Host tests only. This matches what bare-metal amd64 already does. |
| `MARK` with values other than the smoke-test patterns is echoed to the console in `QUARK_DEBUG` builds (§10) | Console output only |

`abi_version` stays `1`. The manifest gains an `abi_revision 1` line (absent = revision 0), so `AbiManifest::sha256` changes and the boot banner becomes `QUARK-ABI v1.1 sha256=...`. User code checks `boot_info.abi_version == 1` and treats `revision >= 1` as "debug/observability available". The revision is exposed through `DEBUG_OP(QUERY_FEATURES)` (§10), not through `BootInfo`, because `BootInfo` has no spare field.

### Manifest additions (`abi/v1.abi`)

`tools/gen-abi.py` gains an **`enum`** fact so that sub-opcode spaces are pinned by the hash. Today the hash covers only syscall names, so `DEBUG_OP` sub-ops, fault classes and query selectors can drift silently:

```text
abi_revision 1
kind 0x12 TRACE
right DOMAIN 8 DEBUG 0x0100
right THREAD 7 DEBUG 0x0080
right TRACE 0 COPY 0x0001
right TRACE 1 READ 0x0002
right TRACE 2 CONTROL 0x0004
right TRACE 3 WATCH 0x0008
syscall 0x42 DOMAIN_ENUM
syscall 0x43 DEBUG_ATTACH
syscall 0x44 DEBUG_PEEK
syscall 0x45 DEBUG_POKE
syscall 0x46 KSTATS
syscall 0x47 TRACE_OPEN
syscall 0x48 TRACE_CTL
syscall 0x49 TRACE_READ
syscall 0x4A THREAD_INFO
enum DEBUG_OP 0x00 MARK
enum DEBUG_OP 0x01 FINISH
enum DEBUG_OP 0x02 CHECK_INVARIANTS
enum DEBUG_OP 0x03 QUERY_FEATURES
enum FAULT_CLASS 0x00 MEMORY_ACCESS
...                                   # every enum listed in §§5–12
event 0x80 TRACE_OVERFLOW
struct quark_debug_state_t size=176 align=8
...                                   # every struct listed in §§5–12
```

The generator emits the enums as `QUARK_<ENUM>_<NAME>` constants in `abi.h` and as `enum class` declarations in `manifest.cppm`. `tests/abi_conformance_tests.cpp` gains `static_assert`s that tie each C++ `enum class` in `src/abi/` to the generated values.

**The following existing enums are also pinned by this change:** `FaultClass`, `SchedQuery`, `StateFlavor`, `SuspendMode`, `PolicyRule`, `BadHandleAction`, `DomainPhase`, and the `wire_event` bits.

---

## 3. Authority Model

### 3.1 `DomainRight::Debug` (`0x0100`)

A `Domain` capability carrying `Debug` authorizes debugging operations **on that domain and on every domain in its subtree**:

- `DOMAIN_ENUM` and `DEBUG_ATTACH` (§7)
- `DEBUG_PEEK` and `DEBUG_POKE` (§8)
- `KSTATS` for the `DOMAIN` set (§9)
- `TRACE_OPEN` scoped to that subtree (§11)

**Kernel-global operations** require a `Domain` capability with `Debug` **whose object is the root domain**. That covers `KSTATS` sets `ARENA`, `FRAMES` and `CPU`, `TRACE_OPEN` with `TRACE_SCOPE_GLOBAL`, and `DEBUG_OP` `FINISH` and `CHECK_INVARIANTS`. The kernel checks the *object* the capability names, never the caller's domain. Root init holds this authority through `SELF` and may delegate it with `CAP_COPY` (e.g., to a supervisor or crash-dump service).

`Debug` is attenuable like every other right. Because `domain_create` mints `DomainRights::all()` for both the parent's handle and the child's `SELF`, a parent can debug its children by default, and **every domain can debug itself and its own subtree**. The parent cannot attenuate the child's `SELF`. To make a child undebuggable, including by itself, the parent sets `DomainPolicy.debug = Deny` at creation (§3.3). Kernel-global operations stay unreachable to non-root domains, because they check the *object*, not the rights on `SELF`.

### 3.2 `ThreadRight::Debug` (`0x0080`)

Required, **in addition to** `StateRead` or `StateWrite`, to read or write `StateFlavor::Debug` (§5). Thread capabilities minted by `DEBUG_ATTACH` carry it, and so do the thread capabilities delivered with a `FaultToken` (`lifecycle.cppm:608`, which today mints `Suspend | StateRead | StateWrite`). `THREAD_CREATE` returns a handle with all thread rights, including `Debug`.

### 3.3 `DomainPolicy.debug` (offset `0x4`, `PolicyRule`)

> **Implemented** for the `DOMAIN` stat set only, since no other debug operation exists yet. The policy image is `exec_mint, spawn_domain, hardware_lease, bad_handle, debug` and three reserved bytes at `0x5`–`0x07` that must be zero (`INVALID_FLAGS` otherwise). A `debug` value above `1` is `INVALID_FLAGS`. `DomainPolicy::narrows` includes `debug`; `DOMAIN_SET_POLICY` with a different `debug` returns `CONFLICT`. `quark_domain_policy_t` is now `uint8_t debug; uint8_t reserved[3];` and has alignment 1.

| Value | Meaning |
|---|---|
| `Allow` (`0`) | Default. The domain can be debugged by any holder of `Debug` on it or an ancestor. |
| `Deny` (`1`) | Debugging operations targeting the domain or its threads return `POLICY_DENIED`. That covers `DOMAIN_ENUM`, `DEBUG_ATTACH`, `DEBUG_PEEK`, `DEBUG_POKE`, `StateFlavor::Debug` access, and the `DOMAIN` stat set. Trace records whose subject is in the domain are **redacted** (§11.4) unless the session is global. |
| `DenyAndKill` (`2`) | **Rejected** with `INVALID`. Killing the *requester* would let a target's policy kill its supervisor or debugger. |

Narrowing follows the existing `DomainPolicy::narrows` rule: a child's value must be `>=` its parent's. Once a domain is `Deny`, every descendant is `Deny`.

**`debug` is fixed at creation.** It is taken from the `domain_create` policy image. `DOMAIN_SET_POLICY` must pass the domain's current `debug` value unchanged, or it returns `CONFLICT`. Without this rule a debuggee could use its own `SELF` (which carries `Policy`) to set `Deny` and lock out its parent's debugger.

`Deny` does **not** block the existing primitives `THREAD_SUSPEND`, `THREAD_READ_STATE`/`THREAD_WRITE_STATE` (`General`/`Float`), or `FAULT_BIND`. Those are governed by thread rights alone, as today. `Deny` blocks *discovery* and *memory/text access*: a holder must already have been given a thread capability.

---

## 4. Build Profiles

| Knob | Default | Effect |
|---|---|---|
| `QUARK_DEBUG` | Off in `*-release` presets, on in `host`/`arm64`/`amd64`/`rv64` | Enables `DEBUG_OP(CHECK_INVARIANTS)` and console echo of `MARK`. Prints `QUARK-DEBUG build` after the ABI banner. Allowed on bare metal, unlike the `QUARK_BENCH_*` knobs, because it weakens no isolation. |
| `QUARK_TRACE_SESSIONS` | `4` (`0` compiles tracing out; max `8`, the width of the `trace_observers` bitmap, §11.4) | Capacity of the `traces` arena. `0` makes `TRACE_OPEN` return `UNSUPPORTED`. |
| `QUARK_OBITUARIES` | `16` | Capacity of the death-record ring (§12.1). |
| `QUARK_TRACE_RING_RECORDS` | `1024` (power of two) | Records per session ring. Total `.bss` = `SESSIONS × RECORDS × 48 B` (192 KiB by default). |

Every other operation in this document is present in every build, because production systems need post-mortem and resource observability. `DEBUG_OP(QUERY_FEATURES)` reports what is compiled in.

---

## 5. Single-Step, Hardware Breakpoints & Watchpoints

### 5.1 `StateFlavor::Debug` (`2`)

`THREAD_READ_STATE` / `THREAD_WRITE_STATE` accept flavor `2` with the same calling convention and stop requirements as `General` and `Float`. The image is **architecture-neutral** and has the same size on all ISAs.

`quark_debug_state_t` (size `176`, align `8`):

| Offset | Field | Type | Notes |
|---|---|---|---|
| `0x00` | `flags` | `u32` | Bit 0 `SINGLE_STEP`. Bits 1–31 MBZ. |
| `0x04` | `bp_count` | `u16` | **Read-only.** Number of usable instruction-breakpoint slots on this CPU. Ignored on write. |
| `0x06` | `wp_count` | `u16` | **Read-only.** Number of usable watchpoint slots. Ignored on write. |
| `0x08` | `shared_slots` | `u8` | **Read-only.** `1` if breakpoints and watchpoints draw from one pool (amd64). Ignored on write. |
| `0x09` | `reserved` | `u8[7]` | MBZ |
| `0x10` | `bp[4]` | `quark_hw_slot_t[4]` | Instruction breakpoints |
| `0x50` | `wp[4]` | `quark_hw_slot_t[4]` | Data watchpoints |
| `0x90` | `reserved2` | `u8[32]` | MBZ. Room for later slot growth without a size change. |

`quark_hw_slot_t` (size `16`, align `8`):

| Offset | Field | Type | Notes |
|---|---|---|---|
| `0x00` | `addr` | `u64` | User VA, must be `< user_hi`. Watchpoints must be aligned to `len`. |
| `0x08` | `ctl` | `u32` | Bit 0 `ENABLE`. Bits 1–2 `ACCESS` (watchpoints only: `1` read, `2` write, `3` read/write; MBZ for breakpoints). Bits 3–6 `LEN` (watchpoints only: `1`, `2`, `4`, `8`). Other bits MBZ. |
| `0x0C` | `reserved` | `u32` | MBZ |

**Write validation** (failure returns `INVALID` and changes nothing):

- Enabled slots with index `>= bp_count` / `>= wp_count` are rejected.
- When `shared_slots == 1`, the total number of enabled breakpoints plus watchpoints must be `<= bp_count`.
- Every enabled `addr` must be `< user_hi` (`BootConfig.user`), and a watchpoint range must not cross `user_hi`.
- `SINGLE_STEP` on hardware that cannot step returns `UNSUPPORTED` (§5.4).

The image is stored in a per-thread `DebugState` record in a new **`debug_states` arena** (capacity = `threads` arena capacity / 4, compile-time). The arena slot is allocated on the first write that enables anything and released when every slot and flag is cleared or the thread dies. Allocation failure returns `NO_MEMORY` and charges the **target** domain's object quota. Threads without a `DebugState` pay **zero** context-switch cost. HALs load debug registers only when switching to or from a thread that has one.

### 5.2 Semantics

- **Scope:** Breakpoints and watchpoints fire on **user-mode** execution and accesses only. Kernel accesses to user memory (`read_user`/`write_user`, IPC copies) **never** trigger them on any architecture.
- **Single-step is one-shot:** When a thread with `SINGLE_STEP` resumes, it retires exactly one user instruction and then raises `FaultClass::SingleStep`. The kernel clears `SINGLE_STEP` before delivering the fault. The debugger re-arms it for each step.
- **Stepping over a syscall instruction:** the syscall completes, including any blocking, and the step fault is raised at the next PC with the syscall's results already in the register image.
- **Delivery:** Through the normal fault chain (thread binding → domain binding → teardown), with the same pre-reserved `FaultRecord` + `CallRecord` guarantee.
- **Resuming past a hardware breakpoint:** `FAULT_RESOLVE(Resume)` after `HwBreakpoint` executes the instruction at `pc` **without re-triggering that slot**, then re-arms it. amd64 sets `RFLAGS.RF`. arm64 and rv64 have no equivalent, so the kernel disables the slot, arms an internal single-step that is **not** delivered to the debugger, and re-enables the slot when that step completes. On rv64 without `icount` support, the slot is left disabled and the debugger must re-enable it (`QUERY_FEATURES` bit 2 tells it which case applies).
- **Watchpoint PC:** `fault_info.pc` is the accessing instruction on arm64 and rv64 (the trap happens before the access, and resuming uses the same step-over as breakpoints). On amd64 the trap happens *after* the access, so `pc` is the next instruction and `fault_info.access` bit 2 (`PC_AFTER`) is set.
- **`TF` and kernel entry:** amd64 `SFMASK` already clears `TF` on `syscall` (`arch/amd64/vectors.S:180`), and interrupt or exception gates clear it on entry. The kernel therefore never single-steps itself. A `#DB` raised at CPL0 is a kernel bug and halts with a diagnostic.

### 5.3 New fault classes

| Value | `FaultClass` | `fault_info.access` | `fault_info.address` | `fault_info.code` |
|---|---|---|---|---|
| `2` | `Breakpoint` **[existing]** | `0` | `0` | Arch syndrome. Now **software** breakpoints only (`brk`, `int3`, `ebreak`). |
| `6` | `SingleStep` | `0` | `0` | Arch syndrome |
| `7` | `HwBreakpoint` | Bits 15:8 = slot index | Slot `addr` | Arch syndrome |
| `8` | `Watchpoint` | Bits 1:0 = access (`1` read, `2` write); bit 2 = `PC_AFTER`; bits 15:8 = slot index | Faulting data address if the architecture reports it, else slot `addr` | Arch syndrome |

`FaultClass::NoMemory` stays `5`.

### 5.4 Per-architecture realization

| | AMD64 | ARM64 | RV64 |
|---|---|---|---|
| **Single-step** | `RFLAGS.TF` set on return to Ring 3. `#DB` with `DR6.BS` → `SingleStep`. `TF` stays **excluded** from `kUserRflagsMask` (`0x08D5`). It is reachable only through the Debug image. | `MDSCR_EL1.SS=1` + `SPSR_EL1.SS=1` on `eret`. `EC=0x32` → `SingleStep`. | Sdtrig `icount` trigger (type 3, `count=1`, `u=1`). Without `icount` support, `SINGLE_STEP` returns `UNSUPPORTED` and debuggers fall back to stepping with breakpoints. |
| **Breakpoints** | `DR0`–`DR3`, `DR7` `Ln` + `RWn=00`. `DR6.Bn` → slot. `shared_slots=1`, `bp_count=wp_count=4`. | `DBGBVRn_EL1`/`DBGBCRn_EL1` with `PMC=EL0`. Count from `ID_AA64DFR0_EL1.BRPs`, capped at 4. `EC=0x30` → `HwBreakpoint`. | Sdtrig `mcontrol6` with `execute=1`, `u=1`. Count discovered by probing `tselect`, capped at 4. `scause=3` + matched trigger → `HwBreakpoint`. |
| **Watchpoints** | `DR7` `RWn=01/11`, `LENn`. Read-only watch is not expressible; `ACCESS=1` returns `UNSUPPORTED`. | `DBGWVRn_EL1`/`DBGWCRn_EL1` with `PAC=EL0`, `LSC`, `BAS`. `EC=0x34` → `Watchpoint`. `FAR_EL1` is reported. | `mcontrol6` with `load`/`store`, `u=1`. `mtval`/`stval` is reported where the hardware provides it. |
| **Kernel isolation** | `DR7` cleared on every kernel entry for threads with a `DebugState`, restored on exit. `#DB` from CPL0 is a kernel bug: halt with a diagnostic. | `MDSCR_EL1.KDE=0`, `MDE=1` only while such a thread runs. `OSLAR_EL1` cleared at boot. | Triggers set `u=1`, `s=0`, `m=0`, so S-mode kernel accesses cannot match. |

**rv64 privilege note.** The Quark rv64 kernel runs in **S-mode** (`arch/rv64/vectors.S` uses `scause`/`sret`), but Sdtrig trigger CSRs (`tselect`, `tdata1`–`tdata3`) are M-mode resources. Today the M-mode boot shim (`arch/rv64/boot.S`) exits for good with `mret` and leaves no M-mode trap handler. It would have to become a small **resident** M-mode monitor that offers trigger programming through the **SBI Debug Triggers extension (`DBTR`, EID `0x44425452`)**:
- `sbi_debug_num_triggers` at boot to fill `bp_count`/`wp_count` and detect `icount`.
- `sbi_debug_install_triggers` / `sbi_debug_update_triggers` / `sbi_debug_uninstall_triggers` when switching to or from a thread with a `DebugState`.

If the shim does not implement `DBTR`, `QUERY_FEATURES` bits 2–4 are clear and `StateFlavor::Debug` writes that enable anything return `UNSUPPORTED`. This keeps M-mode code minimal and matches what a real SBI firmware (OpenSBI) offers on hardware.

**Simulator.** `SimHw` must implement the same validation and report `bp_count=4, wp_count=4, shared_slots=0`. **It must stop accepting `TF` (`0x100`) in the `General` image** (`src/sim/sim_hw.cppm:640`), which today diverges from bare-metal amd64's `kUserRflagsMask = 0x08D5`.

**Current decode to split.** `arch/arm64/main.cpp` already decodes `EC` `0x30`, `0x32`, `0x34` and `0x3C`, but maps all four to `FaultClass::Breakpoint`. amd64 maps `#DB` and `#BP` both to `Breakpoint`. These must split as in §5.3: `0x3C`/`#BP`/`ebreak` stay `Breakpoint`; the others become `HwBreakpoint`, `SingleStep` or `Watchpoint`.

---

## 6. `SCHED_INFO` (`0x17`) — Implemented

`SCHED_INFO` is implemented with the result layout of the original Quark ABI v1 kernel (the Swift `quark` implementation, `sysSchedInfo`). This replaces the layout this section first proposed (see §15, item 5). It requires `SchedRight::Info` (`0x0010`, existing). `a1` is the `SchedQuery`; `a2`–`a5` MBZ.

**CPU-time accounting.** Every `Kernel::entry` charges the time since that CPU's previous entry to the thread that was running on it: the interval is added to `runtime_ns` of the thread's context and of each ancestor reached through `charge_parent` (at most 16 levels). Idle time is not charged.

| `a1` (`SchedQuery`) | `r0` | `r1` | `r2` |
|---|---|---|---|
| `0` `Time` | CPU ns consumed by threads bound to this context, plus those of children created with `charge_parent` | Times throttled by its replenishing budget | Started threads currently bound to it |
| `1` `Class` | `0` `Fixed` | `Fixed`: priority | `0` |
| `2` `Feedback` | Runnable threads counted by bound workqueue feedback | Blocked threads counted by it | Total raises of its signal |

**Current limits:**
- `Time.r1` is always `0`, because replenishing budgets are stored but not enforced.
- `Feedback` is all zeros, because `SCHED_CONFIGURE` cannot yet bind workqueue feedback (`UNSUPPORTED`).
- `Class` reports only `Fixed`, because `TimeConstraint` is unsupported. The original kernel's `TimeConstraint` tuple is not specified here; define it when `TimeConstraint` lands.

The same accounting will feed `THREAD_INFO(TIMES)`, `KSTATS(CPU).idle_ns`/`busy_ns` and the `SCHED.SWITCH` trace.

All counters are monotonic `u64`. Consumers compute deltas.

---

## 7. Discovery & Attach

### 7.1 `THREAD_INFO` (`0x4A`)

> **Implemented** for `STATE`, `TIMES`, `SCHED` and `OWNER`. `EXIT` is implemented with the death records of §12. Differences and additions: lifecycle `3` (Dead) is never reported, since a dead thread's slot is released and its handle then resolves to `REVOKED`; a thread that has been created but not started reports lifecycle `0` and exec `Ready`, and a `Dying` one reports `2`. Block reasons `6` (throttled) and `7` (waiting for another thread to stop) are added to the five listed, and the index in bits 63:8 is the slot index of the call (`1`), endpoint (`2`), wait set (`3`), address record (`4`), throttling scheduling context (`6`) or target thread (`7`). `TIMES.r0` is the time the thread ran, accounted at each kernel entry, so it lags a running thread by the time since that CPU's last entry. `TIMES.r1` is the kernel clock when it was last given a CPU, and `TIMES.r2` the number of times it was; the boot thread counts as dispatched once, at boot. `SCHED.r0` is `0` for a thread with no scheduling context (not started, or its context was destroyed). Like `KSTATS`, the counters live in the thread record and never take part in equality. Tests: `thread_info_queries`, and the dispatch checks in `kstats_cpu_set_counts_entries_by_kind`.

```
THREAD_INFO(thread_h, query) -> (r0, r1, r2)
```

Requires `ThreadRight::StateRead`. `a2`–`a5` MBZ.

| `query` | `r0` | `r1` | `r2` |
|---|---|---|---|
| `0` `STATE` | Packed state, see below | Block reason (see below), or `0` | CPU id if `Running`, else `UINT64_MAX` |
| `1` `TIMES` | CPU ns consumed (from the per-entry accounting in §6) | Absolute ns this thread was last dispatched | Context switches into this thread |
| `2` `SCHED` | Object id of the bound `SchedContext` (`0` if none) | Effective priority after priority inheritance | Base priority |
| `3` `OWNER` | Object id of the owning domain | Thread's own object id | Fault-binding endpoint object id (`0` if none) |
| `4` `EXIT` | Exit cause (§12), `0` while alive | Exit code (`THREAD_EXIT` argument, or the `FaultClass` for fault deaths) | Faulting PC for fault deaths, else `0` |

**Packed state (`r0` for `STATE`):**
- Bits 7:0 lifecycle: `0` Created, `1` Active, `2` Dying, `3` Dead.
- Bits 15:8 exec: `0` Ready, `1` Running, `2` Blocked, `3` InFault.
- Bits 23:16 stop: `0` Running, `1` Stopping, `2` Stopped.
- Bits 39:24 active suspend-token count.

**Block reason (`r1` for `STATE`):** `1` IpcReply, `2` IpcReceive, `3` WaitSet, `4` AddrWait, `5` Stopped. Bits 63:8 hold the object id index of the endpoint, wait set or address record where one applies.

An **object id** is the value `CAP_INFO` returns in `r2`: `(gen << 32) | idx`, which is ABA-safe.

### 7.2 `DOMAIN_ENUM` (`0x42`)

> **Implemented** for all four kinds. Differences: (1) The cursor is the next arena index (the capability slot for `CAPS`), not an ABA-safe value; `0` starts, and a returned `r1` of `0` ends. A call writes at most `buf_items` items and `r1` is the index of the first match that did not fit. (2) `r2` counts every live match in the target, so each call passes over the whole arena (bounded by its fixed capacity). (3) `quark_enum_thread_t.pc` is the entry PC for a thread that has not started and `0` otherwise, because the saved PC lives in the architecture's state image. (4) A destination the caller cannot write fails the call with `INVALID_RANGE`. (5) A `Dying` child is listed with its phase. Tests: `domain_enum_*` in `lifecycle_fault_tests.cpp`.

```
DOMAIN_ENUM(dom_h, what, cursor, buf_ptr, buf_items) -> (r0 = items written, r1 = next cursor, r2 = total live)
```

Requires `DomainRight::Debug` on `dom_h` (or an ancestor), and `DomainPolicy.debug == Allow` on the target. `buf_ptr` must be 8-byte aligned `ReadWrite` user memory. `buf_items` must be `1..=64`, consistent with the batched-call limit. Each call visits at most `64` items. `r1 == 0` means the enumeration is complete. `cursor = 0` starts a new enumeration.

The cursor is an opaque, ABA-safe value encoding an arena index. Concurrent mutation yields **weakly consistent** results: items present for the whole enumeration are reported exactly once; items created or destroyed during it may or may not appear.

| `what` | Item struct | Size |
|---|---|---|
| `0` `THREADS` | `quark_enum_thread_t` | 32 |
| `1` `CAPS` | `quark_enum_cap_t` | 24 |
| `2` `MAPPINGS` | `quark_enum_mapping_t` | 40 |
| `3` `CHILDREN` | `quark_enum_child_t` | 24 |

`quark_enum_thread_t` (32 B):

| Offset | Field |
|---|---|
| `0x00` | `object_id` (`u64`) |
| `0x08` | `state` (`u64`, packed as in `THREAD_INFO(STATE)`) |
| `0x10` | `cpu_ns` (`u64`) |
| `0x18` | `pc` (`u64`): last saved user PC, `0` if never run |

`quark_enum_cap_t` (24 B):

| Offset | Field |
|---|---|
| `0x00` | `handle` (`u64`): the handle value *in the target domain* |
| `0x08` | `kind` (`u16`) |
| `0x0A` | `rights` (`u16`) |
| `0x0C` | `flags` (`u32`): bit 0 = reserved by an in-flight `ipc_call` |
| `0x10` | `object_id` (`u64`) |

`quark_enum_mapping_t` (40 B):

| Offset | Field |
|---|---|
| `0x00` | `va` (`u64`) |
| `0x08` | `pages` (`u32`) |
| `0x0C` | `prot` (`u8`, `PageProt`) |
| `0x0D` | `backing_kind` (`u8`): `0` Memory, `1` Window |
| `0x0E` | `flags` (`u16`): bit 0 = privately patched by `DEBUG_POKE` (§8.2) |
| `0x10` | `backing_object_id` (`u64`) |
| `0x18` | `backing_page` (`u64`) |
| `0x20` | `region_object_id` (`u64`) |

`quark_enum_child_t` (24 B):

| Offset | Field |
|---|---|
| `0x00` | `object_id` (`u64`) |
| `0x08` | `phase` (`u8`, `DomainPhase`) |
| `0x09` | `policy_debug` (`u8`) |
| `0x0A` | `reserved` (`u16`) |
| `0x0C` | `live_threads` (`u32`) |
| `0x10` | `frames_used` (`u32`) |
| `0x14` | `objects_used` (`u32`) |

Enumeration **never reveals capabilities to the caller**. It reports handle values and object ids only. Children whose `policy.debug != Allow` are listed with every field after `policy_debug` zeroed.

### 7.3 `DEBUG_ATTACH` (`0x43`)

> **Implemented** for `THREAD` and `DOMAIN`. Differences: (1) `ThreadRight::Debug` (`0x0080`) now exists, so `ThreadRights::all()` is `0x00FF` and `THREAD_CREATE` and the boot thread handle carry it. (2) The object must belong to the target or its subtree (`OUT_OF_RANGE` otherwise), and a thread's owner or a child domain whose own `policy.debug` is `Deny` returns `POLICY_DENIED`, since a descendant can be stricter than its parent. A `DOMAIN` object must be a strict descendant: the target's own handle is not minted again. (3) The `DOMAIN` rights are `rights_mask` cut to the rights of the handle the caller used. (4) A stale or unknown `object_id` is `REVOKED`; `rights_mask` above `0xFFFF` is `INVALID_FLAGS`. (5) The handle is **not** charged to the object quota, as with `CAP_COPY` (a charge could not be refunded when the handle is closed); it is bounded by the capability-table chunk limit. (6) The thread capabilities delivered with a `FaultToken` do not carry `Debug` yet. Tests: `debug_attach_*` in `lifecycle_fault_tests.cpp`.

```
DEBUG_ATTACH(dom_h, kind, object_id, rights_mask) -> (r0 = new handle)
```

Mints a capability into the **caller's** directory for an object owned by the target domain or its subtree. Requires `DomainRight::Debug` and a target with `policy.debug == Allow`. The new handle's rights are `rights_mask ∩ ceiling(kind)`:

| `kind` | Ceiling |
|---|---|
| `THREAD` | `Suspend | StateRead | StateWrite | FaultBind | Debug` (never `Start`, `SchedBind` or `Copy`) |
| `DOMAIN` (a child) | The parent handle's rights, without `Kill` unless the parent handle has `Kill` |

Any other `kind` returns `KIND_MISMATCH`. `object_id` generation mismatch returns `REVOKED`. The handle is charged to the caller's object quota. Attach does **not** stop the thread; the debugger follows up with `THREAD_SUSPEND`.

---

## 8. Debugger Memory Access

### 8.1 `DEBUG_PEEK` (`0x44`)

> **Implemented.** Differences: (1) The target needs `DomainRight::Debug` on the handle and `policy.debug == Allow`; a `Deny` target returns `POLICY_DENIED`. (2) The first page decides the status; a later page that is unmapped or device-backed ends the call with the bytes copied so far, and nothing copied is `OUT_OF_RANGE`. A destination the caller cannot write shortens the count in the same way. (3) Only pages held by a kernel mapping can be reached, as for `DEBUG_POKE`. (4) The kernel reads the frame through a new `HwDevice::read_frame(frame, offset, bytes)` (simulator and the three architectures), so it needs no user mapping and changes nothing: a page with no frame yet reads as zeros and stays unmaterialized, and a copy-on-write page is not broken. (5) No trace event is emitted. Tests: the `debug_peek_*` tests in `lifecycle_fault_tests.cpp`.

```
DEBUG_PEEK(dom_h, va, dst_ptr, len) -> (r0 = bytes copied)
```

Requires `DomainRight::Debug`. Copies from the target's address space through its **current mappings**, honoring their `PageProt`: any `ReadOnly`, `ReadWrite` or `ReadExec` page is readable. `len` must be `1..=4096`, and `[va, va+len)` must not cross more than **two** pages.

- `Window` (device MMIO) mappings are refused with `POLICY_DENIED`, because reads can have side effects.
- An unmapped page stops the copy. Status is `OK` with `r0` = the prefix copied, so `r0 < len` signals a short read. `OUT_OF_RANGE` is returned only when **no** bytes could be copied. Error completions zero `r0`–`r2` (`src/core/kernel.cppm:121`), so a count cannot be returned alongside an error status.
- Demand-paged or CoW pages are read **without** materializing them (zero pages read as zero).

### 8.2 `DEBUG_POKE` (`0x45`)

> **Implemented**, including the private text patch. Differences: (1) The target needs `DomainRight::Debug` on the handle and `policy.debug == Allow`; a `Deny` target returns `POLICY_DENIED`. (2) The first page decides the status. A later page that is unmapped, device-backed, or not `ReadWrite` ends the call with the bytes written so far, and nothing written is `OUT_OF_RANGE`. (3) Only pages held by a kernel mapping can be reached; a page installed straight into the hardware tables (as the host tests do for scratch memory) is `OUT_OF_RANGE`. (4) A page that is still shared copy-on-write is made private before the write, as a user write fault would, so the poke never reaches the clone or the original. This is unlike `DEBUG_PEEK`, which does not materialize pages. (5) The source buffer is copied in 256-byte chunks, so a fault in it shortens the count. (6) A `ReadExec` page is only patched by a call that starts and ends in that one page (`len <= 16`); anything else is `INVALID_RANGE`, never a short count. (7) The kernel writes the unmapped frame through a new `HwDevice::write_frame(frame, offset, bytes)` (simulator and the three architectures). (8) The patch retargets the single-page mapping **in place** after splitting, instead of freeing it and allocating another, so the target is charged one frame and `1 + splits` objects at most, never a transient fourth. The old frame goes back through the usual flush-epoch path. (9) `check_invariants()` returns `PatchMalformed` unless that a `debug_patched` mapping is one page backed by a single-page `ReadExec` `Memory` whose frame has `sharers == 1`. (10) A target that is out of quota returns `BUDGET_EXCEEDED` (the status every other charge in the kernel uses), and one that is out of arena slots or frames returns `NO_MEMORY`; both leave the target and the arenas unchanged. (11) The QEMU smoke does not run `DEBUG_POKE`, so the architecture `write_frame` implementations are compiled and linked but only the simulator's is exercised. Tests: the `debug_poke_*` tests in `lifecycle_fault_tests.cpp`, including a cross-domain one (debugger and target are different domains), the three split shapes, and an out-of-quota refusal.

```
DEBUG_POKE(dom_h, va, src_ptr, len) -> (r0 = bytes written)
```

Requires `DomainRight::Debug`. Same range limits and short-count convention as `DEBUG_PEEK`.

| Target page `PageProt` | Behavior |
|---|---|
| `ReadWrite` | Writes into the backing `Memory` object. **Visible to every mapper**, like `PTRACE_POKEDATA` on shared memory. |
| `ReadExec` | **Private text patch** (below). `len` must be `<= 16` and must not cross a page boundary. Requires the **caller's** `DomainPolicy.exec_mint == Allow`. |
| `ReadOnly` | `POLICY_DENIED` |
| `None`, `Window` | `POLICY_DENIED` |

**Private text patch.** A `MappingRecord` maps a run of pages from **one** `Memory` object (`MapBackingMemory{memory, page_offset}`), and `invariants.cppm:57` bounds the mapping's `prot` by that object's `max_prot`. A per-page private frame inside an existing mapping is therefore not representable. The patch is built from existing primitives instead. It touches one page and at most three mapping records, so it completes within a single entry:

1. If this page has not been patched before, allocate a **new single-page `Memory`** owned by the **target** domain with `max_prot = ReadExec`. Copy the original page into its frame **while the frame is not mapped anywhere**.
2. Write the patch bytes into that unmapped frame, then call `hw.sync_instructions(frame)`.
3. **Split** the existing mapping around the page: up to two remainder mappings keep the original backing and offsets, and one new mapping backs the page with the new `Memory`. Then flush the TLB for that page through the existing `hw.flush` / `FlushEpoch` path, so the old frame is reused only after `hw.flush_status(epoch) == SyncStatus::Done`, like every other remap.
4. Set `MappingRecord.debug_patched = true` on the new single-page mapping (a new field, reported in §7.2).

If the page is already `debug_patched`, steps 1 and 3 are skipped. The kernel writes the frame through its own physical-memory access (the same path `hw.copy`/`hw.zero` use, never a user mapping) and calls `sync_instructions`. Debuggers should stop the target's threads first; patching text that is running concurrently on another CPU is allowed but has the usual architectural cross-modification hazards.

**No writable mapping of executable memory ever exists**, so `Q.5` holds. The source `Memory` and every other mapper are unchanged. The target is charged **one frame and up to three objects** (the `Memory` plus two extra mappings), and `NO_MEMORY` is returned without side effects if either quota is short. Writing the original bytes back keeps the private page; `REGION_UNMAP` of the range releases it. `check_invariants()` additionally verifies that every `debug_patched` mapping is exactly one page and is backed by a single-page `ReadExec` `Memory` whose frame has `sharers == 1`.

This makes software breakpoints possible under strict `W^X` without giving the debugger a writable view of executable memory. **Hardware breakpoints (§5) remain the preferred mechanism**, because they cost no frames and need no `exec_mint`.

---

## 9. Kernel Statistics — `KSTATS` (`0x46`)

> **Implemented:** all four sets, with `DomainRight::Debug` (`0x0100`), the root-object check of §3.1 for `ARENA`/`FRAMES`/`CPU`, and `DomainPolicy.debug` (§3.3). `DOMAIN` needs `Debug` on the handle's domain only; if that domain's `debug` policy is `Deny` the call returns `POLICY_DENIED`, even through the parent's handle. Its fields: `frames_used`/`objects_used` are the quota's used counts and `*_quota` the limit; an unlimited quota (the root) reads used `0`, quota `0xFFFFFFFF` and high-water `0`, because unlimited quotas are not tracked. The high-waters are the peak of `used`, sampled at each charge. `live_threads` is `0` for a dying domain, as in `DOMAIN_INFO`; `cap_slots_used` is `live_caps`. `faults_delivered` counts faults raised by the domain's threads that entered the fault pipeline (not copy-on-write faults the kernel resolved itself), and `bad_handle_events` counts syscalls by the domain that completed with `BAD_HANDLE` (once per syscall, including a batch with a bad item). These counters sit in the domain record but never take part in equality. The "subtree" authority of §3.1 needs no extra code here: the call names exactly one domain, and a `Debug` handle to it is the authority. `CPU` has one entry per configured CPU (`BootConfig.cpus`), and the index count is that number. `context_switches` counts a thread newly given the CPU; `ipis_sent` counts `hw.notify` calls made while that CPU was in the kernel; `tlb_flushes` counts the core's `hw.flush` calls (not the HAL's own flushes); `deadline_misses` is credited to the CPU whose entry noticed the miss. `idle_ns` and `busy_ns` are the time between that CPU's entries, split by whether a thread was running. `flush_failures` and `step_yields` are always `0`: nothing in the core produces those events yet. An `EntryIoFault` counts only in `entries`. The counters live in the kernel (`CpuStats`), are updated by the one CPU whose entry is running (under the big lock on SMP), and are excluded from equality and clones. The `ARENA` index count is 26. Id 24 (`debug_states`) has no arena yet and reads as an all-zero record, so ids stay stable when it lands; id 25 is `traces` (§11). Id 26 (`obituaries`) does not exist yet. Differences from the text below: `high_water` is the peak of `live` (occupied slots) sampled at each allocation, not of `live + unnamed`; `frames.allocated` includes draining frames; `pt_pages_used` and `pt_pages_capacity` are `0`, because page tables belong to the HAL; and a bad `set` or a misaligned or missing buffer fails in the decoder (`INVALID_OPCODE` or `INVALID_RANGE`). The census of unnamed and retired slots scans the arena, so each call costs O(capacity). Tests: `kstats_arena_and_frames_sets`, `kstats_cpu_set_counts_entries_by_kind`, `kstats_domain_set_and_debug_policy`, `kstats_needs_debug_on_the_root_domain_object`.

```
KSTATS(dom_h, set, index, buf_ptr, buf_len) -> (r0 = bytes written, r1 = index count in set, r2 = 0)
```

`buf_ptr` must be 8-byte aligned. If `buf_len` is smaller than the struct size, the call returns `OK` with `r0 = 0` and `r1` set, so callers can discover the index count with a zero-length call (`buf_ptr` may then be `0`). An out-of-range `index` returns `OUT_OF_RANGE`.

| `set` | Authority | `index` | Struct |
|---|---|---|---|
| `0` `ARENA` | Root `Debug` | Arena id (table below) | `quark_stat_arena_t` |
| `1` `FRAMES` | Root `Debug` | `0` | `quark_stat_frames_t` |
| `2` `CPU` | Root `Debug` | `CpuId` | `quark_stat_cpu_t` |
| `3` `DOMAIN` | `Debug` on `dom_h` | `0` (the domain `dom_h` names) | `quark_stat_domain_t` |

**Rules for all counters:**
- Counters are monotonic `u64` (`u32` for capacities and occupancies). They are never reset.
- Per-CPU counters are written only by their own CPU, so no atomics are needed.
- Counters are **excluded from `operator==`** on `Kernel` and `KernelArenas`, so state-equality checks in tests are unaffected, and so is any future host state-space explorer built on `HostArenaStorage::clone()`.

**Arena ids** follow `KernelArenas` declaration order (`src/core/records.cppm`):

| Id | Arena | Id | Arena | Id | Arena |
|---|---|---|---|---|---|
| 0 | `domains` | 9 | `endpoints` | 18 | `windows` |
| 1 | `threads` | 10 | `calls` | 19 | `lines` |
| 2 | `scheds` | 11 | `signals` | 20 | `streams` |
| 3 | `memories` | 12 | `waitsets` | 21 | `loans` |
| 4 | `page_chunks` | 13 | `regs` | 22 | `traps` |
| 5 | `regions` | 14 | `addr_recs` | 23 | `parts` |
| 6 | `mappings` | 15 | `suspends` | 24 | `debug_states` (§5) |
| 7 | `cap_chunks` | 16 | `faults` | 25 | `traces` (§11) |
| 8 | `cap_dirs` | 17 | `leases` | 26 | `obituaries` (§12) |

Ids are append-only. A new arena takes the next id, and the table is emitted as `enum ARENA_ID` in the manifest.

`quark_stat_arena_t` (32 B):

| Offset | Field |
|---|---|
| `0x00` | `capacity` (`u32`) |
| `0x04` | `live` (`u32`) |
| `0x08` | `unnamed` (`u32`) |
| `0x0C` | `retired` (`u32`) |
| `0x10` | `high_water` (`u32`): max of `live + unnamed` |
| `0x14` | `reserved` (`u32`) |
| `0x18` | `alloc_failures` (`u64`) |

`quark_stat_frames_t` (48 B):

| Offset | Field |
|---|---|
| `0x00` | `total` (`u32`) |
| `0x04` | `free` (`u32`) |
| `0x08` | `allocated` (`u32`) |
| `0x0C` | `reserved_frames` (`u32`) |
| `0x10` | `shared` (`u32`): `FrameAllocated.sharers > 1` |
| `0x14` | `dma_pinned` (`u32`) |
| `0x18` | `high_water` (`u32`) |
| `0x1C` | `pt_pages_used` (`u32`) |
| `0x20` | `pt_pages_capacity` (`u32`) |
| `0x24` | `reserved` (`u32`) |
| `0x28` | `alloc_failures` (`u64`) |

`quark_stat_cpu_t` (112 B, all `u64`):

| Offset | Counter | Offset | Counter |
|---|---|---|---|
| `0x00` | `syscalls` | `0x38` | `ipis_received` |
| `0x08` | `faults` | `0x40` | `tlb_flushes` |
| `0x10` | `timer_irqs` | `0x48` | `flush_failures` |
| `0x18` | `line_irqs` | `0x50` | `step_yields` (`K`-bound continuations) |
| `0x20` | `context_switches` | `0x58` | `idle_ns` |
| `0x28` | `entries` (all `Kernel::entry` calls) | `0x60` | `busy_ns` |
| `0x30` | `ipis_sent` | `0x68` | `deadline_misses` |

`quark_stat_domain_t` (48 B):

| Offset | Field |
|---|---|
| `0x00` | `frames_used`, `frames_quota`, `frames_high_water`, `objects_used` (`u32` each) |
| `0x10` | `objects_quota`, `objects_high_water`, `live_threads`, `cap_slots_used` (`u32` each) |
| `0x20` | `faults_delivered` (`u64`) |
| `0x28` | `bad_handle_events` (`u64`) |

The **`alloc_failures`** and **`high_water`** fields exist specifically to diagnose `NO_MEMORY`, the dominant failure mode of a zero-heap kernel.

---

## 10. `DEBUG_OP` (`0x39`) — Fully Specified

```
DEBUG_OP(op, a, b) -> (r0, r1, r2)
```

`a3`–`a5` MBZ (unchanged from today). Ops `> 0xFF` return `INVALID`. Unassigned ops return `INVALID` (existing `InvalidOpcode` mapping).

| `op` | Name | Args | Authority | Result | Builds |
|---|---|---|---|---|---|
| `0x00` | `MARK` | `a`, `b` = user values | None | Calls `hw.debug_mark(a, b)` **in every build** (unchanged), and writes a `MARK` record (§11) to every trace session observing the caller. Always `OK`. | All |
| `0x01` | `FINISH` | `a` = exit code (low 8 bits); `b` = Domain handle | Root `Debug` on `b` | Requests `Exit::Halt{code}` at the end of this entry | All |
| `0x02` | `CHECK_INVARIANTS` | `a` = Domain handle | Root `Debug` on `a` | `r0` = `0` on success, else `InvariantError` code; `r1` = arena id or object id involved | `QUARK_DEBUG` only, else `UNSUPPORTED` |
| `0x03` | `QUERY_FEATURES` | none | None | `r0` = ABI revision; `r1` = feature bits (below); `r2` = `QUARK_TRACE_RING_RECORDS` | All |

`MARK` needs no authority because it reveals nothing and only reaches observers who already hold trace authority over the caller.

**`hw.debug_mark` stays an unconditional `HwDevice` hook**, because the QEMU smoke gates in every preset, release included, observe stages through `record_smoke_mark` (`arch/common/bare_metal_runtime.hpp:58`). What the HAL does with a mark depends on the build:
- **All builds:** the recognized smoke patterns set `mark_mask` bits and print their fixed lines (today's behavior).
- **`QUARK_DEBUG` builds only:** other values are echoed as `QUARK-MARK <a> <b>`, rate-limited to 64 echoes per second system-wide, which bounds what a hostile domain can do to the console.
- **Release builds:** other values are silently ignored by the HAL. The trace record is still written.

**`FINISH` change:** today it checks `dom != root_domain_` (`src/core/kernel.cppm:134`), i.e. the caller's identity. Under this spec it checks the capability in `b`. Root init passes `SELF` (`1 << 32`).

**`CHECK_INVARIANTS`** is the **only** operation in this document whose cost is not bounded by a small constant. It walks every arena with nested cross-checks. That is why it is confined to `QUARK_DEBUG` builds and requires root authority.

**`QUERY_FEATURES` `r1` bits:**

| Bit | Feature |
|---|---|
| 0 | `QUARK_DEBUG` build |
| 1 | Tracing compiled in |
| 2 | `SINGLE_STEP` supported on this CPU |
| 3 | Hardware breakpoints available |
| 4 | Hardware watchpoints available |
| 5 | Read-only watchpoints available |

---

## 11. Kernel Event Tracing

> **Implemented** (`0x47` `TRACE_OPEN`, `0x48` `TRACE_CTL`, `0x49` `TRACE_READ`): the `TRACE` kind, sessions and rings, both scopes with redaction, the observer bitmaps, wait-set events and every event class except the gaps listed here. Code: `Kind::Trace`/`TraceRight` in `rights.cppm`, `TraceCap` in `cap.cppm`, `TraceRecord`/`TraceEntry` in `records.cppm`, `trace_emit` and its helpers in `state.cppm`, the three handlers and the close hook in `lifecycle.cppm`, `flush_trace_notifications` in `ipc.cppm`. The manifest carries `kind TRACE 0x12`, `enum TRACE_EVENT` and `quark_trace_record_t`. Tests: `tests/trace_tests.cpp` (23 tests), five trace tests in `tests/hw_caps_tests.cpp` (lease phases, line IRQ, flush failure, quarantine), trace operations in `multi_domain_two_cpu_fuzz`, and a QEMU smoke stage on all three ISAs (a `GLOBAL` session records `TIME_NOW`'s `SYSCALL.ENTER`, §13.2 item 6); `check_invariants()` verifies the session rings, each session's handle count, the started/global bitmaps and every domain's `trace_observers`.
>
> **How it works.** Each session owns the slice `slot * (ring_records)` of one static `trace_ring` array. `trace_emit` returns on one branch when no session is started. Otherwise it ORs `domain.trace_observers` with the global bitmap, masks with the started bitmap, and writes one record to each observing session whose class mask matches. Every offered event takes a `seq`, even when the ring drops it, so a reader sees a gap where records were lost. `READABLE` and `TRACE_OVERFLOW` are flagged during the entry and announced once at its end (`flush_trace_notifications`, which runs before the stop settlement and again after `schedule_cpu`), so a waiter they wake can take the CPU in the same entry. A read clears the overflow flag and re-arms `READABLE` when the buffer is below the watermark. `TRACE_READ` copies at most 8 records per `write_user` to bound kernel stack use. A short copy consumes only what reached user memory.
>
> **Configuration.** `QUARK_TRACE_SESSIONS` (CMake cache variable, default 4, `0`–`8`) and `QUARK_TRACE_RING_RECORDS` (default 1024) set the bare-metal capacity; the default is 192 KiB of `.bss` (4 × 1024 × 48 B). With `0` sessions `TRACE_OPEN` returns `UNSUPPORTED`. The host simulator uses 4 sessions of 64 records, so the pinned model-checker state counts are unchanged.
>
> **Deviations from the text below.**
> 1. `MEMORY.POKE` is emitted by `DEBUG_POKE` (§8.2) when at least one byte was written, as `(va, bytes written, 0)`. It is recorded against the **target** domain, so a `SUBTREE` session on the debuggee sees it.
> 2. `DOMAIN.KILL` and `DOMAIN.DEAD` carry the death cause of §12 (`KILL` is `(domain, cause, 0)`, `DEAD` is `(domain, cause, detail)`). `KILL` is recorded when teardown begins, from any path (syscall, fault, policy, bad handle, parent death); `DEAD` when the domain reaches `Dead`, which can be a few entries later.
> 3. Destroying a session clears its observer bits synchronously, in the same entry that closes the last handle, so no `Draining` slot is ever visible and `TRACE_OPEN` never has to treat one as busy. The domain count is small enough for the walk to be done inline.
> 4. `TRACE_OPEN` does not charge the object quota. Instead each session records its opener, and a domain other than the root may hold at most half the slots (`capacity / 2`, at least one); a further open returns `BUDGET_EXCEEDED`. Domains can therefore not starve one another, while the root (which is trusted) may take every free slot. Handles passed to another domain still count against the opener. Test: `a_domain_may_hold_at_most_half_of_the_session_slots`.
> 5. `SYSCALL.EXIT` is recorded only when the call completed in the entry that began it. A call that blocks (`IPC_CALL`, `IPC_RECV`, a wait) has an `ENTER` and no `EXIT`; its completion shows as `SCHED.WAKE` and, for IPC, `IPC.REPLY`. The `TRACE_READ` that drains a session with `SYSCALL` enabled records its own `ENTER` and `EXIT`.
> 6. `SCHED.SWITCH` is `(from thread, to thread, reason)` with `from` the thread last given that CPU (`0` for none) and `reason` always `0`. It is recorded when a thread is newly dispatched; a CPU going idle is not an event. `SCHED.WAKE` is `(thread, waker, 0)` for a thread leaving a blocked state through the IPC/wait-set completion path, with `waker` the thread running on the entering CPU or `0`. A thread leaving a throttle list, or a suspend-token release, has no `WAKE`.
> 7. `FAULT.RESOLVE` actions: `0` resume, `1` emulate-return, `2` try-next, `3` terminate (the `FAULT_RESOLVE` wire dispositions), and `4` for a copy-on-write fault the kernel resolved itself. `FAULT.ESCALATE` is `(0, 1, 0)` (thread level to domain level). `IPC.REPLY` is recorded by the replier and `IPC.ABANDON` by (and for) the abandoning caller thread.
> 8. `ALLOC.FAIL` is found by comparing each arena's failure counter at the start and end of an entry (`alloc_fail_counts`), so it costs nothing while no session runs. `arg0` is the KSTATS arena id, with the frame table as id `26`; `arg1` is the object id of the domain of the thread that was running. A failure of the object quota (no arena involved) is not an `ALLOC.FAIL`.
> 9. `LEASE.FLUSH_FAILED` is `(lease id, 0, 0)` with the lease as subject: it is recorded when the sever machine stalls on a failed TLB flush. `LEASE.PHASE` is `(lease id, from, to)` with the `LeaseState` numbers of `LEASE_QUERY` (1 minted … 6 ended), recorded for every transition after the lease exists (so the first is minted → held). `LEASE.QUARANTINE` is recorded the first time a stream becomes quarantined. `IRQ.IPI` is `(target cpu)` and is recorded at the send (`hw.notify`). `IRQ.TIMER` carries `now_` in `arg0` (the kernel keeps no timer deadline per entry). `DEADLINE_MISS` is `(sched id, deadline, now)` with no domain, so only `GLOBAL` sessions see it.
> 10. Every event with no domain (`SCHED.DEADLINE_MISS`, `IRQ.*`, `LEASE.QUARANTINE`, and `LEASE.*` whose owner is gone) is invisible to `SUBTREE` sessions, by construction. A lease can outlive its owner, whose slot may then hold a different domain, so lease events use the owner's domain only while `domains.names(owner)` holds. Test: `trace_lease_events_after_the_owner_is_reaped_do_not_reach_the_slots_new_domain` (a pending IO sync keeps the sever running past the owner's reap; dropping the guard fails it).
> 11. §11.3 says `subject` is a thread or domain id. For events about another object it is that object's id: `SCHED.DEADLINE_MISS` the scheduling context, `IRQ.LINE` the line, `LEASE.*` the lease or stream. `IRQ.TIMER` and `IRQ.IPI` use `0`.
> 12. Closing the last handle of a **watched** session ends the registration with the source-dead flag (`kEventFlagSourceDead`), once. A session never reports source-dead because a domain it observes died.
>
> **Coverage.** Every event has a test that checks its arguments, (`MEMORY.POKE` in `memory_and_irq_events`). `DOMAIN.DEAD` is checked for a killed child (`domain_kill_syscall_records_kill_then_dead`); teardown takes a few entries, so it follows `KILL` after some further calls. The `ALLOC.FAIL` test exhausts the `endpoints` arena. Mutation checks: skipping the last-handle destroy and disabling redaction each fail a test.

### 11.1 The `TRACE` capability kind (`0x12`)

`Capability` grows from 18 to **19** alternatives:

```cpp
export struct TraceCap { GenId<TraceTag> id; TraceRights rights; };
```

| Right | Bit | Allows |
|---|---|---|
| `Copy` | `0x0001` | `CAP_COPY` |
| `Read` | `0x0002` | `TRACE_READ` |
| `Control` | `0x0004` | `TRACE_CTL` |
| `Watch` | `0x0008` | `WAITSET_WATCH` (`WaitSource` gains `WaitSourceTrace`) |

A `TraceRecord` (arena `traces`, capacity `QUARK_TRACE_SESSIONS`) owns one fixed ring of `QUARK_TRACE_RING_RECORDS` × `quark_trace_record_t`, carved from `.bss` at boot. Destroying the last handle stops the session and returns its slot. The ring memory is never freed, only reused.

### 11.2 Calls

```
TRACE_OPEN(dom_h, scope, class_mask) -> (r0 = trace handle)
```

- `scope = 0` `SUBTREE`: records whose subject is in `dom_h`'s subtree. Requires `Debug` on `dom_h`.
- `scope = 1` `GLOBAL`: every record, including kernel-only events. Requires root `Debug`.
- Returns `BUSY` when every session slot is in use. The new session starts **stopped**.

```
TRACE_CTL(trace_h, op, arg) -> ()
```

Requires `Control`.

| `op` | Effect |
|---|---|
| `0` `START` | Begin recording |
| `1` `STOP` | Stop recording |
| `2` `SET_MASK` | `arg` = class mask |
| `3` `RESET` | Discard buffered records, zero the drop counter |
| `4` `SET_WATERMARK` | `arg` = record count (`1..=RING_RECORDS`) at which `READABLE` is raised |
| `5` `SET_MODE` | `arg = 0` drop-newest when full (default, lossless prefix); `arg = 1` overwrite-oldest (flight recorder) |

```
TRACE_READ(trace_h, buf_ptr, max_records) -> (r0 = records copied, r1 = records dropped since last read, r2 = next sequence number)
```

Requires `Read`. `max_records` must be `1..=64`. Copying consumes the records.

**Events on a watched session:** `READABLE` when the buffered count reaches the watermark. New bit **`TRACE_OVERFLOW` (`0x80`)** on the first drop since the last read. The source-dead flag never fires; a session outlives the domains it observes.

### 11.3 Record format

`quark_trace_record_t` (48 B):

| Offset | Field | Type |
|---|---|---|
| `0x00` | `timestamp_ns` | `u64` (`now_.ns`) |
| `0x08` | `seq` | `u32` (per-session, wraps) |
| `0x0C` | `event` | `u16` |
| `0x0E` | `cpu` | `u16` |
| `0x10` | `subject` | `u64` (thread object id, or domain object id for domain events, `0` for kernel) |
| `0x18` | `arg0` | `u64` |
| `0x20` | `arg1` | `u64` |
| `0x28` | `arg2` | `u64` |

### 11.4 Event classes & events

The class mask selects classes by bit. Event numbers are `(class << 8) | n` and are pinned in the manifest as `enum TRACE_EVENT`.

| Class bit | Class | Events (`arg0`, `arg1`, `arg2`) |
|---|---|---|
| 0 | `SYSCALL` | `ENTER` (number, a0, a1) · `EXIT` (number, status, r0) |
| 1 | `SCHED` | `SWITCH` (from thread, to thread, reason) · `WAKE` (thread, waker, 0) · `THROTTLE` (sched id, 0, 0) · `DEADLINE_MISS` (sched id, deadline, now) |
| 2 | `FAULT` | `RAISE` (class, address, pc) · `RESOLVE` (action, 0, 0) · `ESCALATE` (from level, to level, 0) |
| 3 | `IPC` | `CALL` (endpoint, badge, len) · `RECV` (endpoint, caller, 0) · `REPLY` (status, 0, 0) · `ABANDON` (endpoint, 0, 0) |
| 4 | `IRQ` | `LINE` (line id, 0, 0) · `TIMER` (deadline, 0, 0) · `IPI` (target cpu, 0, 0) |
| 5 | `DOMAIN` | `CREATE` (child, frames, objects) · `KILL` (domain, cause, 0) · `DEAD` (domain, cause, detail) |
| 6 | `MEMORY` | `MAP` (va, pages, prot) · `UNMAP` (va, pages, 0) · `COW_BREAK` (va, 0, 0) · `POKE` (va, len, 0) |
| 7 | `LEASE` | `PHASE` (lease, from, to) · `QUARANTINE` (stream, 0, 0) · `FLUSH_FAILED` (epoch, 0, 0) |
| 8 | `ALLOC` | `FAIL` (arena id, domain, 0) — every arena or frame allocation failure |
| 9 | `MARK` | `MARK` (a, b, 0) from `DEBUG_OP(MARK)` |

**Redaction:** for `SUBTREE` sessions, records whose subject is in a `policy.debug != Allow` domain keep `timestamp_ns`, `seq`, `event`, `cpu` and `subject`, with `arg0`–`arg2` zeroed. `GLOBAL` sessions are never redacted.

**Cost bound.** A naive subtree test walks the parent chain on every event, which is unbounded in domain depth. Instead, each `DomainRecord` caches **`trace_observers`**, a `u8` bitmap of the session slots whose scope covers it:

- `domain_create` copies the parent's bitmap to the child.
- `TRACE_OPEN(SUBTREE)` sets the new slot's bit on the scope domain and all its descendants. This is one pass over the `domains` arena, bounded by its compile-time capacity (4 domains on today's bare-metal builds), done within the `TRACE_OPEN` call. If the `domains` capacity grows enough for this to matter, the walk should become a resumable background job like domain teardown, with the session left stopped until it finishes.
- Destroying a session runs the same walk to clear its bit **before** the slot can be reused. The slot sits in a `Draining` state until then, and `TRACE_OPEN` treats it as busy.
- `GLOBAL` sessions are kept in a separate kernel-wide bitmap and need no walk.

An emission point then computes `domain.trace_observers | global_observers & started_mask` and writes to each set slot. That is at most `QUARK_TRACE_SESSIONS` (≤ 8) ring writes, O(1) for a fixed build. With no session started, the cost is one predictable branch on `started_mask == 0`. `check_invariants()` verifies that every domain's `trace_observers` equals the set computed from its ancestors.

---

## 12. Death Causes & Post-Mortem

### 12.1 `DeathRecord`

> **Implemented** for causes `1`–`4`, `6` and `7`, with `DOMAIN_INFO` selectors `1`–`3`, `THREAD_INFO(EXIT)` and the event `detail` field. Differences: (1) The obituary ring has a fixed 16 entries (`kObituaries`); `QUARK_OBITUARIES` is not a build option and the ring is not a KSTATS arena (id 26 is unassigned). (2) Cause `5` `PARENT_DIED` is never produced, because a dying domain does not kill its children; it stays reserved. (3) A domain that dies because its last thread exited or was terminated by a fault disposition takes that thread's cause (`EXITED`, or `UNHANDLED_FAULT` with the fault). The thread that raised the fatal fault keeps `UNHANDLED_FAULT`; every other thread that dies with its domain reports `KILLED`. (4) `KILLED`'s detail is the object id of the domain whose handle issued `DOMAIN_KILL`, so a self-kill names the domain itself. (5) The first cause wins: a domain that is already `Dying` keeps the cause it started with. (6) `BAD_HANDLE_KILL` records detail `0`, not the offending handle: the kernel tracks only that some handle resolved to `BAD_HANDLE`, not which one. (7) Death records, like the counters, never take part in state equality, so the pinned model-checker counts do not move. An invariant ties them to the phase (`DeathMismatch`). Tests: the `death_cause_*` and `death_obituaries_*` tests in `lifecycle_fault_tests.cpp`, and the event detail check in the domain-kill test.

When a domain enters `Dying`, the kernel records a `DeathRecord` in its `DomainRecord`. `ThreadRecord` gets the same record when a thread dies.

**Handles do not keep a dead object alive.** `try_reap_dead_domain` (`src/core/kernel/state.cppm:565`) releases a `Dead` domain's slot as soon as it has no children and no surviving owned memories, leases, loans or streams. Releasing bumps the generation, so outstanding handles resolve to `REVOKED`. Dead threads are released the same way. The death record would vanish with the slot, so it is copied at reap time into a fixed **`obituaries` arena** (capacity `QUARK_OBITUARIES`, default `16`, `.bss`).

The obituary is a ring keyed by object id `(gen << 32) | idx`, which stays unique because the slot's generation has already advanced. It holds `{object_id, kind, cause, detail, FaultInfo, faulting thread id, timestamp_ns}`. The oldest entry is overwritten when the ring is full.

`DOMAIN_INFO` and `THREAD_INFO` first resolve the handle normally. If the arena lookup fails because of a generation mismatch, they look up the handle's stale object id in `obituaries` before returning `REVOKED`. The lookup is a linear scan of ≤ `QUARK_OBITUARIES` entries, so it is bounded. Watchers never depend on the obituary: the cause also arrives in the death event (§12.3).

| `cause` | Name | `detail` / exit code |
|---|---|---|
| `0` | `NONE` | Alive |
| `1` | `EXITED` | `THREAD_EXIT` argument (threads only) |
| `2` | `KILLED` | Object id of the domain whose handle issued `DOMAIN_KILL`, or `0` for the kernel |
| `3` | `UNHANDLED_FAULT` | `FaultClass`. The full `FaultInfo` is retained (§12.2). |
| `4` | `FAULT_HANDLER_DEAD` | `FaultClass`. A binding existed, but its endpoint died while the fault was pending. |
| `5` | `PARENT_DIED` | Parent domain's object id |
| `6` | `POLICY_KILL` | Which `PolicyRule` byte offset triggered `DenyAndKill` (`0`–`4`) |
| `7` | `BAD_HANDLE_KILL` | Offending handle value |

### 12.2 `DOMAIN_INFO` (`0x09`) selectors

`a1` was MBZ and becomes a selector. `0` keeps today's behavior exactly.

| `a1` | `r0` | `r1` | `r2` |
|---|---|---|---|
| `0` `USAGE` **[existing]** | frames used | objects used | live threads |
| `1` `PHASE` | `DomainPhase` | death `cause` | `detail` |
| `2` `FAULT` | `(fault_class << 32) \| access` | address | pc (of the fatal fault; all `0` unless `cause ∈ {3, 4}`) |
| `3` `FAULT_THREAD` | Object id of the faulting thread | fault `code` | `0` |

Selectors `1`–`3` work on `Dying` and `Dead` domains directly, and on reaped domains through the obituary ring (§12.1) for as long as the entry survives. They need no rights beyond holding the handle, the same as `USAGE` today. For a reaped domain, `USAGE` returns `REVOKED`.

### 12.3 Death event detail

When a watched source dies, `WAITSET_WAIT` today delivers a `quark_event_record_t` with `flags & kEventFlagSourceDead` (`0x0001`, `src/abi/wire.cppm:22`) set, built in `src/core/kernel/ipc.cppm:547`. When that flag is set and `source_kind == DOMAIN`, the record now carries the death `cause` in **`detail`** (offset `0x4`, previously `reserved`, and set to `0` by the current code). Watchers can triage without an extra syscall. `detail` stays `0` for every other source kind. This requires `ReadyLink` to store the cause alongside `source_dead`.

---

## 13. Implementation Requirements

### 13.1 Module & file impact

| Area | Change |
|---|---|
| `tools/gen-abi.py` | `abi_revision`, `enum` and `event` facts; new kind, rights, syscalls and structs; regenerate the four artifacts |
| `src/abi/` | `StateFlavor::Debug`, `FaultClass` 6–8, `PolicyRule debug`, `TraceRights`, decoders for `0x42`–`0x4A`, `DEBUG_OP` 4-arg decode, `DOMAIN_INFO` selector, `TraceTag` |
| `src/core/records.cppm` | `DebugStateRecord`, `TraceRecord`, `DeathRecord`, `ObituaryRecord`, per-CPU `CpuStats`, per-arena `high_water`/`alloc_failures` in `Arena<T, Tag>`; `debug_states`, `traces` and `obituaries` arenas; `MappingRecord.debug_patched`; `DomainRecord.trace_observers`; death cause in `ReadyLink` |
| `src/core/kernel/` | New `debug.cppm` partition (`THREAD_INFO`, `DOMAIN_ENUM`, `DEBUG_ATTACH`, `PEEK`/`POKE`, `KSTATS`, `DEBUG_OP`), new `trace.cppm` partition, emission points in the existing partitions |
| `src/core/hw.cppm` | `HwDevice` additions: `debug_caps() -> DebugCaps`, `debug_load(thread, const DebugImage&)`, `debug_clear(cpu)` |
| `src/core/kernel/invariants.cppm` | Debug-state slots ≤ arena capacity, one per live thread; trace ring indices in range; `trace_observers` matches the ancestor-derived set; `DeathRecord.cause == NONE ⇔ phase == Alive`; every `debug_patched` mapping is one page backed by a single-page `ReadExec` `Memory` whose frame has `sharers == 1` |
| `src/sim/sim_hw.cppm` | Debug-image validation, single-step emulation in the sim interpreter, removal of `TF` from the `General` choosable mask |
| `arch/{arm64,amd64,rv64}` | §5.4 register programming; EC/vector/`scause` decode split; `DR7`/`MDSCR` save and clear on entry; rv64 M-mode shim `DBTR` service; `hw.debug_mark` echo under `QUARK_DEBUG` |
| `arch/*/user_smoke.S` | `FINISH` passes `SELF` in `a2`; new smoke stages (below) |

### 13.2 Verification

- **ABI conformance:** golden vectors for every new decoder (MBZ, ranges, selectors, the 4-arg `DEBUG_OP`). `static_assert` on every new struct offset in C23 and C++26.
- **Host unit tests (`tests/debug_tests.cpp`, `tests/trace_tests.cpp`):** authority matrix (every call × {no right, `Debug` on a sibling, `Debug` on an ancestor, root `Debug`} × `policy.debug` ∈ {Allow, Deny, DenyAndKill}); enumeration under concurrent create/destroy; `POKE` text patch leaves the source `Memory` and other mappers untouched and is never mapped writable; every death cause; counter monotonicity.
- **Fuzz:** add all new syscalls to the seeded fuzzer, with `check_invariants()` after every step.
- **State equality:** confirm counters and trace rings do not affect `Kernel`/`KernelArenas` `operator==`.
- **QEMU smoke, all three ISAs:**
  1. Child thread runs `brk`/`int3`/`ebreak` → parent fault handler receives `Breakpoint`.
  2. Parent sets `SINGLE_STEP` → exactly one `SingleStep` fault, then `Resume`. On rv64, accept `UNSUPPORTED` when `QUERY_FEATURES` bit 2 is clear.
  3. Hardware breakpoint on a known PC → `HwBreakpoint` with the correct slot.
  4. Write watchpoint → `Watchpoint` with access `2`.
  5. `DEBUG_POKE` an `int3`/`brk`/`ebreak` into child text → `Breakpoint`, then restore the bytes and continue.
  6. A `GLOBAL` trace session captures `SYSCALL.ENTER` for `TIME_NOW`.
  7. `KSTATS(CPU)` shows `syscalls > 0`.
  8. An unhandled fault in a child → `DOMAIN_INFO(PHASE)` returns `UNHANDLED_FAULT`.
  9. `CHECK_INVARIANTS` returns `0`.

### 13.3 Suggested slicing

Slice 11 (kernel W^X) is already taken.

1. **Slice 12 (spec hygiene):** `gen-abi.py` enums and revision; `DEBUG_OP` capability authority and `QUERY_FEATURES`; `DOMAIN_INFO` selectors and `DeathRecord`; event `detail`; `SimHw` `TF` fix; `DomainPolicy.debug` (fixed at creation); obituary ring.
2. **Slice 13 (observability):** `KSTATS`, arena high-water and failure counters, `THREAD_INFO`, `DOMAIN_ENUM`, `DEBUG_ATTACH`.
3. **Slice 14 (debugger):** `StateFlavor::Debug` on sim + 3 HALs, new fault classes, `DEBUG_PEEK`/`DEBUG_POKE` including the private text patch.
4. **Slice 15 (tracing):** `TRACE` kind, sessions, emission points, waitset integration.

---

## 14. Non-Goals

- **Kernel-mode debugging** (a kernel GDB stub, kernel breakpoints). Use QEMU's `-s -S` gdbstub. This document covers user-mode debugging and kernel *observability* only.
- **Sampling profilers.** `THREAD_INFO(TIMES)`, `SCHED_INFO(Time)` and `SCHED.SWITCH` traces cover attribution. PC sampling on timer interrupts may be added later as trace class 10.
- **A kernel text console API.** Console output belongs to a user-mode driver holding a UART `Window` lease. `MARK` echo exists only in `QUARK_DEBUG` builds for bring-up.
- **Variable-length or string trace payloads.** All records are fixed 48-byte structs.

## 15. Open Questions

1. Should `DEBUG_POKE` on `ReadExec` require the **target's** `exec_mint == Allow` as well as the caller's? This spec requires only the caller's: the target gains no ability to mint executable memory itself.
2. Should `DomainPolicy.debug = Deny` also block `THREAD_READ_STATE`/`THREAD_WRITE_STATE` through pre-existing thread handles? This spec says no, to keep the existing fault-handler model intact.
3. Should `KSTATS(DOMAIN)` also be granted by `DomainRight::Watch`, letting supervisors monitor quota without full debug authority?
4. Should `TRACE_SESSIONS` be reserved per domain, so one domain cannot exhaust every session slot? Today slots are first-come, first-served behind `Debug` authority. Every domain holds `Debug` on itself, so a hostile domain could open all slots on its own subtree. A per-domain limit of one session, or charging sessions to object quota, would close this.
5. **Reconciliation with the original ABI v1.** Doc 03 states 100% wire compatibility with Quark ABI v1. **Resolved for `SCHED_INFO`:** §6 now follows the original kernel's layout. The `DOMAIN_INFO` selector values (§12.2) are still designed here, because no definition exists in this repository. If the original ABI v1 specification defines them, that definition wins and this document must be amended.
6. Should a shim without `DBTR` fall back to a Quark-private M-mode `ecall`, or is `UNSUPPORTED` enough until the kernel runs on real SBI firmware?

---

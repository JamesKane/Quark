# Quark Micro-Kernel (Modern C++26)

**Quark** is a capability micro-kernel rewritten in **modern C++26** (Clang 23+, C++ Modules, Concepts, Freestanding Algebraic Types), targeting **AArch64 (`arm64`)**, **x86-64 (`amd64`)**, and **RISC-V 64 (`rv64`)**, with a host-side simulator (`quark_sim`) and multi-arch QEMU verification.

> **Implementation status** (details: [docs/swift-parity.md](docs/swift-parity.md)).
>
> **Here:**
> - **Foundations:** freestanding `quark.std`; Wire ABI v1 (`tools/gen-abi.py` + `quark.abi`, C23/C++26 conformance, golden vectors).
> - **Kernel core (`quark.core`):** all 72 syscalls (65 ABI v1, and the `LEASE_ADD_RANGE`, `KSTATS`, `THREAD_INFO`, `DEBUG_POKE` and `TRACE_OPEN`/`TRACE_CTL`/`TRACE_READ` extensions) and all 6 entry events. This covers generational arenas, two-level capability directories, domains, fixed-priority and `TimeConstraint` scheduling with replenishing budgets, memory/CoW/AVL regions, IPC/Signals/WaitSets/AddrWait, suspend/faults, hardware leases/DMA/lines/traps, resumable domain teardown, K-bounded memory step machines (library API) and `Kernel::check_invariants()`.
> - **Host verification:** the `quark_sim` simulator, seeded fuzzers under ASan/UBSan, a BFS state-space checker (`quark.sim.checker`), the `quark_bench` Tier 1 benchmark and Swift-parity tests.
> - **Bare metal (`arm64`, `amd64`, `rv64` on QEMU):** real EL0 / Ring-3 / U-mode kernels with hardware MMU, FP/SIMD isolation, demand paging, timer IRQs, multi-domain IPC, `DomainKill`/`space_retire`, a 4 KiB-granular kernel W^X split with boot-time fault probes, and an ELF64/bootfs init handoff with the `m0` capacity profile.
> - **Platform and I/O:** PCI ECAM with bus-0 BAR assignment and IRQ routing on all three ISAs, and IOMMU drivers (ARM SMMUv3, Intel VT-d, RISC-V IOMMU v1.0) with fail-closed DMA. Board handoff exposes the FDT (arm64/rv64) or a read-only ACPI 6.5 bundle (amd64, PVH/BIOS and UEFI) through `board_mmio1`.
> - **SMP (K2):** secondary CPUs on all three ISAs (PSCI, INIT-SIPI-SIPI, IPI-released harts) behind one ticket lock. It is checked by `tests/smp/run.sh`, which is outside `ctest`.
>
> **Planned / not yet here:**
> - Most of the debugging and observability surface ([docs/05](docs/05-debug-and-observability.md)). Only `KSTATS` (all four sets), `THREAD_INFO`, death causes (`DOMAIN_INFO` selectors, the obituary ring and the event `detail` field), kernel event tracing (`TRACE_OPEN`/`CTL`/`READ`), `DomainRight::Debug`, `DomainPolicy.debug`, `SCHED_INFO` and `DEBUG_POKE` on writable pages exist; `DOMAIN_ENUM`, `DEBUG_ATTACH`, `DEBUG_PEEK`, the executable-page patch of `DEBUG_POKE`, and single-step and breakpoints do not.
> - Hardening knobs that change kernel behavior (`QUARK_BENCH_NO_*` only report today), and their guard on amd64/rv64; `quark_bench` has five benchmarks so far ([docs/03 §4](docs/03-wire-abi-and-tooling.md)).
> - K-bounded step machines on the syscall path (CoW clone/break and bulk region map/unmap/protect still finish within one entry).
> - Firmware traps (no C++ trap class), and DMA offsets for bus masters with no IOMMU.
> - A platform SMMU that also serves PCI (no HAL reports one).
> - Running on real boards; everything above is verified on QEMU, and the platform stream-ID and `LEASE_ADD_RANGE` extensions are not yet accepted as Swift-parity deviations.

Quark combines strict systems discipline — **zero kernel heap, zero exceptions, zero RTTI, zero vtables, zero global constructors, boot-sized generational arenas, and per-entry bounded background work** — with **Algebraic Data Types (ADTs)** and **C++26 Concepts** so illegal kernel states are unrepresentable by construction and remaining invariants are continuously verified by `Kernel::check_invariants()`.

---

## Core Design Principles

| ID | Principle | Modern C++26 Realization |
|---|---|---|
| **Q.1** | **Algebraic Correctness by Construction** | Kernel objects, lifecycles, protections, and decoded syscalls are sum/product types (`Slot<T, Tag>`, `ThreadLifecycle`, `PageProt`, `Request`) built on freestanding `qstd::Variant`, `qstd::Expected`, `qstd::Optional`, `constexpr` exhaustive visitation, and `= delete("reason")`. Sentinel integers and untyped discriminants are forbidden in core state. |
| **Q.2** | **Zero Heap, Zero Exceptions, Zero RTTI & Fixed Arenas** | Bare-metal targets compile with `-ffreestanding -nostdinc++ -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit`. All bare-metal state lives in static `.bss` arenas (`arch/common/bare_metal_arenas.hpp`). Post-build gates (`cmake/CheckNoRuntimeBloat.cmake`, `cmake/CheckKernelDiscipline.cmake`) fail the build if any heap, unwind, RTTI, static-guard, or `.init_array` symbol enters `kernel.elf`. |
| **Q.3** | **Per-Kind Capability Algebra** | `Capability` is a 18-alternative `qstd::Variant` pairing each phantom-tagged `GenId<Tag>` exclusively with its own kind-specific `RightsSet<RightEnum, Mask>` rights type (`DomainRights`, `MemoryRights`, `LeaseRights`, etc.). Cross-kind rights confusion is a compile-time error. |
| **Q.4** | **Affine Protocol Tokens** | Reply, suspend, fault and loan tokens and `Part` capabilities (`ReplyCap`, `SuspendCap`, `FaultCap`, `LoanCap`, `PartCap`) have a `Transfer` right and no `Copy` right, and run mandatory close/cleanup actions on explicit close or holder death. |
| **Q.5** | **Strict `W^X` by Construction** | `PageProt` is a 4-case `enum class PageProt : uint8_t` (`None`, `ReadOnly`, `ReadWrite`, `ReadExec`) encoded as a 2-bit wire discriminant. Hardware PTEs enforce `W^X` on all 3 ISAs (ARM64 `UXN`/`AP`, AMD64 `EFER.NXE`, RV64 Sv39 `R`/`W`/`X`). |
| **Q.6** | **Bounded Work, No Kernel Stacks per Thread** | Domain teardown runs as a resumable background step machine (`kTeardownBudgetPerEntry = 64` units per kernel entry), batched calls are capped at 64 items, and all work is bounded by fixed arena capacities. There are no per-thread kernel stacks. *Not yet on the syscall path:* the `K`-page step machines for CoW clone/break and region install exist as library API (`StepOps`), but CoW clone/break and bulk region map/unmap/protect still complete within a single entry. |
| **Q.7** | **Hardware Leases & Fail-Closed DMA** | Every MMIO `Window`, IRQ `Line`, DMA `Stream`, and `Trap` derives from a `Lease` tree with lifecycle `LeaseState::Active -> Ending (grace deadline) -> Ended`. Ending a lease ends its whole subtree. Loan detach keeps frames pinned until IOMMU invalidation completes; a failed invalidation, stream destruction or IOMMU fault quarantines the stream. |
| **Q.8** | **Host-Verifiable Pure Core** | `Kernel::boot` and `Kernel::entry` are templated over the `HwDevice` C++26 `concept` (zero virtual dispatch). The exact `quark.std` + `quark.abi` + `quark.core` C++26 modules running in bare-metal EL1/Ring-0/S-mode compile and run unmodified on macOS under unit tests, sanitizers (`ASan`/`UBSan`), and seeded fuzzers. |

---

## Toolchain Requirements

- **Compiler:** Clang 23+ (e.g., Homebrew LLVM at `/opt/homebrew/opt/llvm/bin/clang++` with `-std=c++26`, C++ Modules, and `clang-scan-deps`)
- **Linker:** `ld.lld` (e.g., `/opt/homebrew/opt/lld@22/bin/ld.lld` or LLVM's `ld.lld`)
- **Build System:** CMake 4.0+ and Ninja 1.11+ (required for C++26 module dependency scanning)
- **Emulators (bare-metal smoke tests):** `qemu-system-aarch64`, `qemu-system-x86_64`, `qemu-system-riscv64`
- **Codegen:** Python 3.10+ (`tools/gen-abi.py`)

---

## Repository Layout

```text
src/
  qstd/              # Freestanding C++26 vocabulary module (quark.std: Variant, Expected, Optional, Span, Array, BitFlags)
  abi/               # Wire types, rights, Request decoder, AbiManifest SHA-256 (quark.abi)
  core/              # Pure freestanding C++26 micro-kernel core (quark.core: arenas, frames, range_tree, run_queue, cap, kernel/{state,mem,ipc,hw_caps,lifecycle,invariants})
  sim/               # Host simulator (quark.sim: SimHw, HostKernelBacking, sim_boot/sim_entry)
tests/
  qtest.hpp          # Fast zero-dependency C++26 test harness
  *_tests.cpp        # Host unit, ABI conformance, IPC, lifecycle/fault, hw_caps, and seeded fuzz suites (20 test executables + ABI-manifest and kernel-discipline checks = 22 host CTest targets)
arch/
  common/            # Shared bare-metal headers (bare_metal_arenas.hpp, bare_metal_runtime.hpp, kernel_wx.hpp, syscall_abi.hpp, rv64_state_check.hpp) & fallback main.cpp
  arm64/             # AArch64 EL1/EL0 kernel: boot.S, vectors.S, main.cpp, user_smoke.S, hal.c, link.ld
  amd64/             # x86-64 Ring-0/Ring-3 kernel: boot.S, vectors.S, main.cpp, user_smoke.S, hal.c, link.ld
  rv64/              # RISC-V 64 S/U-mode kernel (Sv39 + Sstc): boot.S, vectors.S, main.cpp, user_smoke.S, hal.c, link.ld
rt/                  # Freestanding C23 runtime (string.c, stack_protector.c)
include/quark/       # Generated C23/C++26 wire ABI headers (abi.h, syscall.h)
abi/v1.abi           # Canonical flat-fact ABI v1 manifest
tools/gen-abi.py     # Single-source ABI v1 generator
cmake/               # Multi-arch Clang 23 toolchain, arch flags, CheckNoRuntimeBloat & CheckKernelDiscipline gates
docs/                # Modern C++26 architecture & design documentation
```

---

## Building, Testing & Running

### 1. Host Unit Tests & Sanitizers
```sh
# Debug build with ASan + UBSan
cmake --preset host && cmake --build --preset host && ctest --preset host --output-on-failure

# Optimized release build
cmake --preset host-release && cmake --build --preset host-release && ctest --preset host-release --output-on-failure
```

### 2. Bare-Metal Multi-Arch Builds & QEMU Smoke Tests
```sh
# AArch64 (QEMU virt, EL1 -> EL0 via eret / svc #0x510, 3-level 4 KiB MMU, GICv2 + CNTV)
cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64 --output-on-failure

# AMD64 (QEMU q35, Ring-0 -> Ring-3 via iretq / syscall, 4-level paging, LAPIC timer)
cmake --preset amd64 && cmake --build --preset amd64 && ctest --preset amd64 --output-on-failure

# RISC-V 64 (QEMU virt, M-mode -> S-mode -> U-mode via sret / ecall, Sv39 + Sstc)
cmake --preset rv64 && cmake --build --preset rv64 && ctest --preset rv64 --output-on-failure
```
Release presets (`arm64-release`, `amd64-release`, `rv64-release`) are also defined in [CMakePresets.json](CMakePresets.json).

### 3. Multi-CPU Test
```sh
# tests/smp/run.sh <arm64|amd64|rv64> [cpus, default 4] [boots, default 1]
tests/smp/run.sh arm64 8 10
```
It boots [tests/smp/smp_probe.c](tests/smp/smp_probe.c) as the root task and is not part of `ctest`.

---

## Architecture Documentation

1. **[01. Modern C++26 Algebraic Foundations](docs/01-cpp26-algebraic-foundations.md)** — Compiler constraints, freestanding `quark.std` vocabulary types, C++26 modules, phantom-tagged `NonMaxU32`/`SlotIdx<Tag>`/`GenId<Tag>`, zero-heap `Arena<T, Tag>`, `RightsSet` rights, and compile-time/post-build enforcement gates.
2. **[02. Kernel Core Architecture](docs/02-kernel-architecture.md)** — The 19 capability kinds, two-level capability directory, orthogonal thread state machine, fixed-priority scheduling, `Memory`/CoW/`Region` AVL tree, fail-closed `Lease`/`Stream`/`Loan` DMA, synchronous IPC/WaitSets, and `Kernel::check_invariants()`.
3. **[03. Wire ABI v1, Codegen & Benchmarking](docs/03-wire-abi-and-tooling.md)** — Cross-architecture calling conventions, dispatch table, batched calls, `tools/gen-abi.py` determinism and `--check` drift gate (`QUARK-ABI v1 sha256=...`), and the `quark_bench` harness (its hardening knobs only report so far).
4. **[04. Bare-Metal HAL & Boot Architecture](docs/04-bare-metal-hal-and-boot.md)** — The `HwDevice` concept, per-architecture `Arm64Hw`/`Amd64Hw`/`Rv64Hw` implementations, shared bare-metal headers (`BareMetalArenaBacking`, `bare_metal_runtime.hpp`, `kernel_wx.hpp`), kernel W^X, and the QEMU verification matrix.
5. **[05. Debugging Hooks & Observability](docs/05-debug-and-observability.md)** *(proposed)* — Capability-gated debugger primitives (`Debug` rights, single-step/hardware breakpoints, W^X-safe text patching), discovery & post-mortem death causes, `KSTATS` arena/frame/CPU counters, and bounded `TRACE` sessions.
6. **[RV64 Wire ABI & Register Image Supplement](docs/rv64-abi.md)** — Normative RISC-V 64 calling convention and `General`/`Float` register image layouts.

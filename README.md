# Quark Micro-Kernel (Modern C++26)

**Quark** is a capability micro-kernel rewritten in **modern C++26** (Clang 23+, C++ Modules, Concepts, Freestanding Algebraic Types), targeting **AArch64 (`arm64`)**, **x86-64 (`amd64`)**, and **RISC-V 64 (`rv64`)**, with a host-side simulator (`quark_sim`) and multi-arch QEMU verification.

> **Implementation status:** Implemented: freestanding `quark.std`, Wire ABI v1 (`tools/gen-abi.py` + `quark.abi` + C23/C++26 conformance + golden vectors), full `quark.core` (all 61 syscalls and 6 entry events: generational arenas, two-level capability directories, domains, scheduler, memory/CoW/AVL regions, IPC/Signals/WaitSets/AddrWait, suspend/faults, hardware leases/DMA/lines/traps, and `Kernel::check_invariants()`), `quark_sim` host simulator + seeded fuzzers under ASan/UBSan, and real EL0 / Ring-3 / U-mode QEMU kernels on `arm64`, `amd64`, and `rv64` (hardware MMU, FP/SIMD isolation, page-fault demand paging, hardware timer IRQs, multi-domain IPC, and `DomainKill`/`space_retire`). Planned: kernel W^X text/data split, real PCI/IOMMU drivers, SMP secondary-CPU bringup, and `quark_bench`.

Quark combines strict systems discipline — **zero kernel heap, zero exceptions, zero RTTI, zero vtables, zero global constructors, boot-sized generational arenas, `K`-bounded continuations, and host-side bounded state-space checking** — with **Algebraic Data Types (ADTs)** and **C++26 Concepts** so illegal kernel states are unrepresentable by construction and remaining invariants are continuously verified by `Kernel::check_invariants()`.

---

## Core Design Principles

| ID | Principle | Modern C++26 Realization |
|---|---|---|
| **Q.1** | **Algebraic Correctness by Construction** | Kernel objects, lifecycles, protections, and decoded syscalls are sum/product types (`Slot<T, Tag>`, `ThreadLifecycle`, `PageProt`, `Request`) built on freestanding `qstd::Variant`, `qstd::Expected`, `qstd::Optional`, `constexpr` exhaustive visitation, C++26 `static_assert` messages, and `= delete("reason")`. Sentinel integers and untyped discriminants are forbidden in core state. |
| **Q.2** | **Zero Heap, Zero Exceptions, Zero RTTI & Fixed Arenas** | Bare-metal targets compile with `-ffreestanding -nostdinc++ -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit`. All bare-metal state lives in static `.bss` arenas (`arch/common/bare_metal_arenas.hpp`). Post-build gates (`cmake/CheckNoRuntimeBloat.cmake`, `cmake/CheckKernelDiscipline.cmake`) fail the build if any heap, unwind, RTTI, static-guard, or `.init_array` symbol enters `kernel.elf`. |
| **Q.3** | **Per-Kind Capability Algebra** | `Capability` is a 18-alternative `qstd::Variant` pairing each phantom-tagged `GenId<Tag>` exclusively with its own kind-specific `BitFlags<RightEnum>` rights type (`DomainRights`, `MemoryRights`, `LeaseRights`, etc.). Cross-kind rights confusion is a compile-time error. |
| **Q.4** | **Affine Protocol Tokens** | `ReplyToken`, `SuspendToken`, `FaultToken`, `LoanToken`, and `PartToken` have `Transfer` (never `Copy`), move-only C++ token wrappers where applicable, and mandatory close/cleanup actions on explicit close or holder death. |
| **Q.5** | **Strict `W^X` by Construction** | `PageProt` is a 4-case `enum class PageProt : uint8_t` (`None`, `ReadOnly`, `ReadWrite`, `ReadExec`) encoded as a 2-bit wire discriminant. Hardware PTEs enforce `W^X` on all 3 ISAs (ARM64 `UXN`/`AP`, AMD64 `EFER.NXE`, RV64 Sv39 `R`/`W`/`X`). |
| **Q.6** | **Bounded Work & Continuations** | Long operations (domain teardown, CoW clone/break, region map/unmap/protect, lease sever) are explicit `K`-bounded step machines with no per-thread kernel stacks. |
| **Q.7** | **Hardware Leases & Fail-Closed DMA** | Every MMIO `Window`, IRQ `Line`, DMA `Stream`, and `Trap` derives from a `Lease` tree with ordered teardown (`Minted -> Held -> Quiescing -> Severing -> Clear -> Ended`). Abnormal `LoanToken` close quarantines the stream and keeps frames pinned until drained. |
| **Q.8** | **Host-Verifiable Pure Core** | `Kernel` is parameterized over the `HwDevice` C++26 `concept` (zero virtual dispatch). The exact `quark.std` + `quark.abi` + `quark.core` C++26 modules running in bare-metal EL1/Ring-0/S-mode compile and run unmodified on macOS under unit tests, sanitizers (`ASan`/`UBSan`), and seeded fuzzers. |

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
  abi/               # Wire types, rights, 65-slot Request decoder, AbiManifest SHA-256 (quark.abi)
  core/              # Pure freestanding C++26 micro-kernel core (quark.core: arenas, frames, range_tree, run_queue, cap, kernel/{state,mem,ipc,hw_caps,lifecycle,invariants})
  sim/               # Host simulator (SimHw, SimKernel)
tests/
  qtest.hpp          # Fast zero-dependency C++26 test harness
  *_tests.cpp        # Host unit, ABI conformance, IPC, lifecycle/fault, hw_caps, and seeded fuzz suites (15 CTest targets)
arch/
  common/            # Shared bare-metal headers (bare_metal_arenas.hpp, bare_metal_runtime.hpp) & fallback main.cpp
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

### 1. Host Unit Tests, Sanitizers & Model Checks
```sh
# Debug build with ASan + UBSan
cmake --preset host && cmake --build --preset host && ctest --preset host --output-on-failure

# Optimized release build (for BFS model checks and Tier 1 benchmarks)
cmake --preset host-release && cmake --build --preset host-release && ctest --preset host-release --output-on-failure
```

### 2. Bare-Metal Multi-Arch Builds & QEMU Smoke Tests
```sh
# AArch64 (QEMU virt, EL1 -> EL0 via eret / svc #0, 3-level 4 KiB MMU, GICv2 + CNTV)
cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64 --output-on-failure

# AMD64 (QEMU q35, Ring-0 -> Ring-3 via iretq / syscall, 4-level paging, LAPIC timer)
cmake --preset amd64 && cmake --build --preset amd64 && ctest --preset amd64 --output-on-failure

# RISC-V 64 (QEMU virt, M-mode -> S-mode -> U-mode via sret / ecall, Sv39 + Sstc)
cmake --preset rv64 && cmake --build --preset rv64 && ctest --preset rv64 --output-on-failure
```
Release presets (`arm64-release`, `amd64-release`, `rv64-release`) are also defined in [CMakePresets.json](CMakePresets.json).

---

## Architecture Documentation

1. **[01. Modern C++26 Algebraic Foundations](docs/01-cpp26-algebraic-foundations.md)** — Compiler constraints, freestanding `quark.std` vocabulary types, C++26 modules, phantom-tagged `NonMaxU32`/`SlotIdx<Tag>`/`GenId<Tag>`, zero-heap `Arena<T, Tag>`, `BitFlags<E>`, and compile-time/post-build enforcement gates.
2. **[02. Kernel Core Architecture](docs/02-kernel-architecture.md)** — The 18 capability kinds, two-level capability directory, orthogonal thread state machine, `Fixed`/`TimeConstraint` scheduling, `Memory`/CoW/`Region` AVL tree, fail-closed `Lease`/`Stream`/`Loan` DMA, synchronous IPC/WaitSets, and `Kernel::check_invariants()`.
3. **[03. Wire ABI v1, Codegen & Benchmarking](docs/03-wire-abi-and-tooling.md)** — Cross-architecture calling conventions, 65-call dispatch table, batched calls, `tools/gen-abi.py` determinism (`QUARK-ABI v1 sha256=...`), and `quark_bench` + hardening knobs.
4. **[04. Bare-Metal HAL & Boot Architecture](docs/04-bare-metal-hal-and-boot.md)** — The `HwDevice` concept, `BootInfo` handoff, shared `.bss` infrastructure (`ThreadFrameTable`, `ElfLoader`, `VirtHw`), and per-architecture HAL designs (`arm64`, `amd64`, `rv64`).
5. **[RV64 Wire ABI & Register Image Supplement](docs/rv64-abi.md)** — Normative RISC-V 64 calling convention and `General`/`Float` register image layouts.

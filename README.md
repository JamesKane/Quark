# Quark Micro-Kernel (Modern C++26)

**Quark** is a capability micro-kernel being rewritten in **modern C++26** (Clang 23+, C++ Modules, Concepts, Deducing `this`, Freestanding Algebraic Types), targeting **AArch64 (`arm64`)**, **x86-64 (`amd64`)**, and **RISC-V 64 (`rv64`)**, with a planned host-side simulator, bounded BFS model checker (`quark_sim`), and Tier 1 benchmark harness (`quark_bench`).

> **Implementation status:** Currently implemented: freestanding `quark.std`, complete Wire ABI v1 (`tools/gen-abi.py` + `quark.abi` + C23/C++26 conformance + Swift 6.4 golden vectors), Clang 23 multi-arch toolchain & bloat gates, and minimal QEMU boot smoke stubs on `arm64`/`amd64`/`rv64`. Planned: full `quark.core` (arenas, domains, scheduler, memory/CoW, IPC, DMA leases, `check_invariants()`), `quark_sim` (simulator + BFS checker), `quark_bench`, and full EL0/Ring-3/U-mode HALs.

Quark combines strict systems discipline — **zero kernel heap, zero exceptions, zero RTTI, zero vtables, zero global constructors, boot-sized generational arenas, `K`-bounded continuations, and host-side bounded state-space checking** — with **Algebraic Data Types (ADTs)** and **C++26 Concepts** so illegal kernel states are unrepresentable by construction and remaining invariants are continuously verified by `Kernel::check_invariants()`.

---

## Core Design Principles

| ID | Principle | Modern C++26 Realization |
|---|---|---|
| **Q.1** | **Algebraic Correctness by Construction** | Kernel objects, lifecycles, protections, and decoded syscalls are sum/product types (`Slot<T, Tag>`, `ThreadLifecycle`, `PageProt`, `Request`) built on freestanding `qstd::Variant`, `qstd::Expected`, `qstd::Optional`, `constexpr` exhaustive visitation, C++26 `static_assert` messages, and `= delete("reason")`. Sentinel integers and untyped discriminants are forbidden in core state. |
| **Q.2** | **Zero Heap, Zero Exceptions, Zero RTTI & Fixed Arenas** | Bare-metal targets compile with `-ffreestanding -nostdinc++ -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit`. All bare-metal state lives in static `.bss` arenas (`arch/common/rt_bss.c`). Post-build gates (`cmake/CheckNoRuntimeBloat.cmake`, `cmake/CheckKernelDiscipline.cmake`) fail the build if any heap, unwind, RTTI, static-guard, or `.init_array` symbol enters `kernel.elf`. |
| **Q.3** | **Per-Kind Capability Algebra** | `Capability` is a 18-alternative `qstd::Variant` pairing each phantom-tagged `GenId<Tag>` exclusively with its own kind-specific `BitFlags<RightEnum>` rights type (`DomainRights`, `MemoryRights`, `LeaseRights`, etc.). Cross-kind rights confusion is a compile-time error. |
| **Q.4** | **Affine Protocol Tokens** | `ReplyToken`, `SuspendToken`, `FaultToken`, `LoanToken`, and `PartToken` have `Transfer` (never `Copy`), move-only C++ token wrappers where applicable, and mandatory close/cleanup actions on explicit close or holder death. |
| **Q.5** | **Strict `W^X` by Construction** | `PageProt` is a 4-case `enum class PageProt : uint8_t` (`None`, `ReadOnly`, `ReadWrite`, `ReadExec`) encoded as a 2-bit wire discriminant. Hardware PTEs enforce `W^X` on all 3 ISAs (ARM64 `UXN`/`AP`, AMD64 `EFER.NXE`, RV64 Sv39 `R`/`W`/`X`). |
| **Q.6** | **Bounded Work & Continuations** | Long operations (domain teardown, CoW clone/break, region map/unmap/protect, lease sever) are explicit `K`-bounded step machines with no per-thread kernel stacks. |
| **Q.7** | **Hardware Leases & Fail-Closed DMA** | Every MMIO `Window`, IRQ `Line`, DMA `Stream`, and `Trap` derives from a `Lease` tree with ordered teardown (`Minted -> Held -> Quiescing -> Severing -> Clear -> Ended`). Abnormal `LoanToken` close quarantines the stream and keeps frames pinned until drained. |
| **Q.8** | **Host-Verifiable Pure Core** | `Kernel` is parameterized over the `HwDevice` C++26 `concept` (zero virtual dispatch). The exact `quark.std` + `quark.abi` + `quark.core` C++26 modules running in bare-metal EL1/Ring-0/M-mode compile and run unmodified on macOS under unit tests, sanitizers (`ASan`/`UBSan`), fuzzers, and BFS model checks. |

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
  abi/               # Wire types, rights, 65-call Request decoder, AbiManifest SHA-256 (quark.abi)
  core/              # Pure freestanding C++26 micro-kernel core (quark.core — HwDevice concept; full core planned)
  sim/               # [Planned] Host simulator (SimHw, SimMachine, BFS Checker, Rng)
  bench/             # [Planned] Tier 1 host benchmark harness (CountingHw, JSONL output)
tests/
  qtest.hpp          # Fast zero-dependency C++26 test harness
  qstd_tests.cpp     # Freestanding qstd constexpr, triviality, and move-only tests
  abi_tests.cpp      # Wire ABI, 65-call MBZ, boundary sweep, and Swift 6.4 golden vector tests
  abi_conformance_tests.cpp # Single-source C23 header vs C++26 module static_assert checks
  sim/               # [Planned] Simulator, fuzz, SMP, and BFS model-check suites
arch/
  common/            # Shared bare-metal glue: rt_bss.c, Console, ThreadFrames, ElfLoader, VirtHw, Main
  arm64/             # AArch64 EL1/EL0 HAL: boot.S, vectors.S, hal.c, link.ld
  amd64/             # x86-64 Ring-0/Ring-3 HAL: boot.S, vectors.S, hal.c, link.ld
  rv64/              # RISC-V 64 M/U-mode HAL: boot.S, vectors.S, hal.c, link.ld
rt/                  # Freestanding C23 runtime (string.c, stack_protector.c, int128.c)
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
# AArch64 (QEMU virt, EL1 -> EL0 user mode via eret / svc #0x510)
cmake --preset arm64 && cmake --build --preset arm64 && ctest --preset arm64 --output-on-failure

# AMD64 (QEMU q35, Ring-0 -> Ring-3 user mode via sysretq / syscall)
cmake --preset amd64 && cmake --build --preset amd64 && ctest --preset amd64 --output-on-failure

# RISC-V 64 (QEMU virt, M-mode -> U-mode via mret / ecall + Sv39)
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

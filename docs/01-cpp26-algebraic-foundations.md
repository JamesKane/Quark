# 01. Modern C++26 Algebraic Foundations

This document describes how Quark's algebraic kernel discipline (`Q.1`–`Q.8`) is realized in **modern C++26** (Clang 23+) across `quark.std` (`src/qstd/`), `quark.abi` (`src/abi/`), and `quark.core` (`src/core/`).

---

## 1. Compiler & Runtime Constraints

Every bare-metal C++26 target (`quark_std`, `quark_abi`, `quark_core`, `kernel.elf`) is compiled with Clang 23+ using:

```text
-std=c++26
-ffreestanding
-nostdinc++
-fno-exceptions
-fno-rtti
-fno-threadsafe-statics
-fno-use-cxa-atexit
-fvisibility=hidden
-ffunction-sections
-fdata-sections
-fno-omit-frame-pointer
-fstack-protector-strong
-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
-Wshadow -Wswitch-enum -Wunreachable-code -Werror
```

### Forbidden Constructs in Kernel Targets
1. **No heap, no global `new`/`delete`, no dynamic containers:** Global `operator new` and `operator delete` are never linked; only placement `new` (provided in `quark.std`) is permitted for constructing objects inside static `.bss` arena slots. `cmake/CheckNoRuntimeBloat.cmake` inspects `llvm-nm` on `kernel.elf` and fails the build if any `_Znw*`, `_Zna*`, `_Zdl*`, `_Zda*`, `malloc`, `calloc`, `realloc`, or `free` symbol appears.
2. **No exceptions & no RTTI:** `-fno-exceptions -fno-rtti` eliminates unwind tables and typeinfo metadata. Fallible operations return `qstd::Expected<T, E>` (typed error propagation with zero heap or unwind overhead). `CheckNoRuntimeBloat.cmake` rejects any `__cxa_throw`, `__cxa_begin_catch`, `_Unwind_*`, `_ZTI*`, or `_ZTS*` symbol.
3. **No dynamic static initialization or thread-safe statics:** `-fno-threadsafe-statics -fno-use-cxa-atexit` and linker script checks reject `.init_array`, `.fini_array`, `__cxa_guard_acquire`, and `__cxa_atexit`. All kernel globals are `constinit` or zero-initialized `.bss`.
4. **No virtual dispatch (`virtual` / vtables):** Hardware abstraction (`HwDevice`) and arena iteration use C++26 `concepts` and static templates for full inlining and zero indirect-call overhead. `cmake/CheckKernelDiscipline.cmake` enforces zero `virtual`, `dynamic_cast`, `typeid`, `throw`, `try`, `catch`, or hosted STL headers in `src/qstd/`, `src/abi/`, `src/core/`, and `arch/`.
5. **No raw bitmask integers:** All rights and flag sets use `qstd::BitFlags<Enum>` (a `constexpr`, strongly-typed value wrapper over `uint8_t`/`uint16_t`/`uint64_t` with `operator|`, `operator&`, `contains()`, and `without()`).

---

## 2. C++26 Language Features Used in Quark

Quark leverages Clang 23's C++26 support to make kernel invariants compile-time verifiable and concise:

| Feature | Usage in Quark |
|---|---|
| **C++ Modules (`.cppm`)** | Clean module boundaries (`quark.std`, `quark.abi`, `quark.core`, `quark.arch`) with zero macro leakage, explicit `export` surface, and fast Ninja builds via `clang-scan-deps`. |
| **Concepts & `requires`** | `HwDevice`, `ArenaTag`, `BitFlagEnum`, `WireStruct`, and `StepMachine` concepts replace virtual interfaces and constrain templates with clear diagnostics. |
| **Deducing `this` (P0847)** | Eliminates `const`/non-`const`/rvalue accessor duplication on `Optional`, `Expected`, `Variant`, `Span`, and `Arena::get()`. |
| **Pack Indexing (P2662)** | Direct `Ts...[I]` indexing in `qstd::Variant<Ts...>` without recursive template instantiation bloat. |
| **`= delete("reason")` (P2573)** | Self-documenting compile-time errors on forbidden operations (e.g., copying affine tokens or constructing `W|X` protections). |
| **User-Generated `static_assert` (P2741)** | Rich compile-time layout and ABI diagnostics for wire structs and arena capacities. |
| **Placeholder Variables `_` (P2169)** | Clean structured bindings and scoped guards without unused-variable warnings. |
| **`constexpr` Placement New & `void*` Casts (P2747)** | Enables `constexpr` unit testing of `qstd::Variant`, `qstd::Expected`, and `qstd::Optional` at compile time. |
| **Structured Bindings in Conditions (P0963)** | Concise, zero-nesting extraction of `(idx, gen)` and `Expected` results. |

---

## 3. Freestanding Vocabulary Module (`quark.std`, `src/qstd/`)

Because host `libc++` headers on macOS depend on Darwin availability macros, POSIX threads, and `wchar.h`, bare-metal builds pass `-nostdinc++` and rely solely on Clang's built-in freestanding C headers (`<stdint.h>`, `<stddef.h>`, `<limits.h>`, `<stdarg.h>`) plus Quark's self-contained `quark.std` module:

- **`qstd::Array<T, N>` & `qstd::Span<T>`:** Bounds-checked fixed arrays and non-owning slices (with `subspan()`, `first()`, `last()`, and zero-overhead iteration).
- **`qstd::Optional<T>`:** Compact optional with `constexpr` monadic operations (`and_then`, `transform`, `value_or`) and deducing `this`.
- **`qstd::Expected<T, E>`:** Typed error return replacing C++ exceptions (`SyscallError`, `ValidationError`, `ResourceError`, `InvariantError`).
- **`qstd::Variant<Ts...>` & `qstd::visit`:** Zero-heap tagged union using C++26 pack indexing (`Ts...[I]`), `uint8_t` discriminant, and exhaustive `Overloaded{...}` visitation.
- **`qstd::BitFlags<E>`:** Type-safe `constexpr` bitflag algebra constrained by `BitFlagEnum<E>`.
- **`qstd::bit_cast`, `countl_zero`, `countr_zero`, `popcount`, `has_single_bit`:** Builtin-backed bit manipulation (`__builtin_bit_cast`, `__builtin_clz*`, `__builtin_ctz*`, `__builtin_popcount*`).
- **Freestanding traits & utilities:** `move`, `forward`, `exchange`, `swap`, `declval`, `is_trivially_copyable_v`, `is_same_v`, `PlacementNew`.

The exact same `quark.std` module compiles on both bare-metal targets and macOS host tests, guaranteeing identical layout, semantics, and `constexpr` behavior.

---

## 4. Core Vocabulary Types (`quark.abi`, `src/abi/`)

### Phantom-Tagged Generational Indices
- **`NonMaxU32`:** Wraps `uint32_t` with invariant `raw != UINT32_MAX`, rejecting sentinel values at construction (`from_raw()` returns `qstd::Optional<NonMaxU32>`).
- **`SlotIdx<Tag>`:** Wraps `NonMaxU32` with an empty tag type (`DomainTag`, `ThreadTag`, `MemoryTag`, `RegionTag`, `EndpointTag`, `LeaseTag`, etc.). Indexing a `Memory` arena with a `SlotIdx<ThreadTag>` is a compile-time type error.
- **`Gen<Tag>`:** Wraps `NonZeroU32` (generations start at `1` and wrap skipping `0`).
- **`GenId<Tag>`:** Pairs `{ SlotIdx<Tag> idx; Gen<Tag> gen; }` for O(1) ABA-safe handle validation and revocation.

### Address & Protection Algebra
- **`Va` / `PhysAddr` / `UserPtr`:** Strong 64-bit address types. `UserPtr::try_from(uint64_t)` validates `raw != 0 && raw < (1ULL << 47)` at construction; kernel checks against `BootConfig.user` enforce the configured `[user_lo, user_hi)` window.
- **`PageProt` (`enum class PageProt : uint8_t`):** `None = 0`, `ReadOnly = 1`, `ReadWrite = 2`, `ReadExec = 3`. Writable-and-executable memory cannot be constructed in C++ or decoded from the wire.
- **`ProtSet` (`BitFlags<ProtBit>`):** Region ceilings (`Read`, `Write`, `Exec`) allowing one address space to hold both `RX` code and `RW` data while individual mappings remain strictly `W^X`.
- **`NonEmptyRange<Addr>` / `VaRange` / `PhysRange`:** Non-empty, overflow-checked ranges with granule alignment validation.

---

## 5. Fixed-Capacity Generational Arenas (`quark.core`, `src/core/arena.cppm`)

On bare metal, arenas are backed by static `.bss` storage allocated via `arch_bss_alloc` (`arch/common/rt_bss.c`). On the host, `HostArenaBacking` (`src/sim/`) allocates contiguous backing buffers that support deep `clone()` for BFS state-space exploration.

Each arena slot is a 4-state algebraic envelope `Slot<T, Tag>`:

| Alternative | Meaning |
|---|---|
| `SlotFree{ Gen<Tag> gen; qstd::Optional<SlotIdx<Tag>> next_free; }` | Unallocated; linked onto the O(1) freelist |
| `SlotLive<T>{ Gen<Tag> gen; T value; }` | Active object; handles with matching `gen` resolve |
| `SlotUnnamed<T>{ Gen<Tag> gen; T value; }` | Handles revoked (`cap_destroy`), object kept alive by internal references (mappings, loans, active calls) until last ref drops |
| `SlotRetired{}` | Generation exhausted (or uninitialized sentinel before arena init) |

All 26 kernel arenas are bundled in `KernelArenas` alongside `FrameTable` (physical frame states: `Reserved`, `Free`, `Allocated{ ref_count, dma_loans, ... }`).

---

## 6. Per-Kind Capabilities & Rights (`src/core/cap.cppm`, `src/abi/rights.cppm`)

`Capability` is an 18-alternative `qstd::Variant` where each alternative pairs its typed `GenId<Tag>` with its own kind-specific `BitFlags` rights type:

```cpp
export struct DomainCap   { GenId<DomainTag>   id; DomainRights   rights; };
export struct ThreadCap   { GenId<ThreadTag>   id; ThreadRights   rights; };
export struct SchedCap    { GenId<SchedTag>    id; SchedRights    rights; };
export struct SuspendCap  { GenId<SuspendTag>  id; SuspendRights  rights; };
export struct FaultCap    { GenId<FaultTag>    id; FaultRights    rights; };
export struct MemoryCap   { GenId<MemoryTag>   id; MemoryRights   rights; };
export struct RegionCap   { GenId<RegionTag>   id; RegionRights   rights; };
export struct LoanCap     { GenId<LoanTag>     id; LoanRights     rights; };
export struct EndpointCap { GenId<EndpointTag> id; EndpointRights rights; Badge badge; };
export struct ReplyCap    { GenId<ReplyTag>    id; ReplyRights    rights; };
export struct SignalCap   { GenId<SignalTag>   id; SignalRights   rights; };
export struct WaitSetCap  { GenId<WaitSetTag>  id; WaitSetRights  rights; };
export struct LeaseCap    { GenId<LeaseTag>    id; LeaseRights    rights; };
export struct WindowCap   { GenId<WindowTag>   id; WindowRights   rights; };
export struct LineCap     { GenId<LineTag>     id; LineRights     rights; };
export struct StreamCap   { GenId<StreamTag>   id; StreamRights   rights; };
export struct TrapCap     { GenId<TrapTag>     id; TrapRights     rights; };
export struct PartCap     { GenId<PartTag>     id; PartRights     rights; };

export using Capability = qstd::Variant<
    DomainCap, ThreadCap, SchedCap, SuspendCap, FaultCap,
    MemoryCap, RegionCap, LoanCap, EndpointCap, ReplyCap,
    SignalCap, WaitSetCap, LeaseCap, WindowCap, LineCap,
    StreamCap, TrapCap, PartCap>;
```

Affine tokens (`SuspendCap`, `FaultCap`, `LoanCap`, `ReplyCap`, `PartCap`) expose only `Transfer` (never `Copy`) in their rights enums, enforced at compile time and verified by `Kernel::check_invariants()`.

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
1. **No heap, no global `new`/`delete`, no dynamic containers:** Global `operator new` and `operator delete` are never linked; only placement `new` (provided in `quark.std`) is permitted for constructing objects inside static `.bss` arena slots. `cmake/CheckNoRuntimeBloat.cmake` inspects `llvm-nm` on `kernel.elf` and fails the build if any `_Znw*`, `_Zna*`, `_Zdl*`, `_Zda*`, `malloc`, `calloc`, `realloc`, `free`, or `atexit` symbol appears.
2. **No exceptions & no RTTI:** `-fno-exceptions -fno-rtti` eliminates unwind tables and typeinfo metadata. Fallible operations return `qstd::Expected<T, E>` (typed error propagation with zero heap or unwind overhead). `CheckNoRuntimeBloat.cmake` rejects any `__cxa_throw`, `__cxa_allocate_exception`, `__cxa_begin_catch`, `__cxa_end_catch`, `__gxx_personality_v0`, `_Unwind_*`, `_ZTI*`, `_ZTS*`, `_ZTV*`, or `__cxa_pure_virtual` symbol.
3. **No dynamic static initialization or thread-safe statics:** `-fno-threadsafe-statics -fno-use-cxa-atexit` are set, and `CheckNoRuntimeBloat.cmake` rejects `__cxa_guard_acquire`/`__cxa_guard_release`/`__cxa_atexit` symbols and (via `llvm-readelf`) any `.init_array`, `.fini_array`, `.ctors`, or `.dtors` section. All kernel globals are `constinit` or zero-initialized `.bss`.
4. **No virtual dispatch (`virtual` / vtables):** Hardware abstraction (`HwDevice`) and arena iteration use C++26 `concepts` and static templates for full inlining and zero indirect-call overhead. `cmake/CheckKernelDiscipline.cmake` rejects the tokens `virtual`, `dynamic_cast`, `typeid`, `throw`, and `catch` (comments stripped) and the hosted headers `<vector>`, `<string>`, `<map>`, `<unordered_map>`, `<set>`, `<unordered_set>`, `<memory>`, `<iostream>`, `<fstream>`, `<sstream>`, `<thread>`, `<mutex>`, `<exception>`, and `<stdexcept>`. It scans `src/qstd/`, `src/abi/`, `src/core/`, `arch/common/kernel_wx.hpp`, and the kernel's arch `main.cpp`. The host build runs the same check as the `kernel_discipline_check` CTest.
5. **Typed bitmasks:** Capability rights use `RightsSet<RightEnum, Mask>` (`src/abi/rights.cppm`, a `u16` wrapper that rejects bits outside the kind's mask). Protection ceilings and event bits use the dedicated `ProtSet` (`u8`) and `EventBits` (`u64`) structs. `quark.std` also provides a generic `qstd::BitFlags<Enum>` (`operator|`, `operator&`, `contains()`, `without()`), currently exercised only by `tests/qstd_tests.cpp`.

---

## 2. C++26 Language Features Used in Quark

Quark leverages Clang 23's C++26 support to make kernel invariants compile-time verifiable and concise:

| Feature | Usage in Quark |
|---|---|
| **C++ Modules (`.cppm`)** | Module boundaries `quark.std`, `quark.abi` (partitions `:types`, `:rights`, `:wire`, `:request`, `:error`, `:manifest`), `quark.core` (partitions `:arena`, `:frames`, `:cap`, `:hw`, `:records`, `:range_tree`, `:run_queue`, `:kernel`, `:kernel_state`, `:kernel_mem`, `:kernel_ipc`, `:kernel_lifecycle`, `:kernel_hw`, `:kernel_invariants`), and host-only `quark.sim`. Arch code is plain C++/C23/assembly that imports these modules; there is no `quark.arch` module. Ninja builds scan dependencies with `clang-scan-deps`. |
| **Concepts & `requires`** | `HwDevice` and `BootConsole` (`src/core/hw.cppm`), `RangeStore` (`range_tree.cppm`), `ThreadQueueStore` (`run_queue.cppm`), `BitFlagEnum` and `SameAs` (`quark.std`) replace virtual interfaces and constrain templates. |
| **Deducing `this` (P0847)** | Removes `const`/non-`const`/rvalue accessor duplication on `qstd::Array::operator[]`, the `Optional`/`Expected` `value()`/`operator*`/`error()` accessors, and `qstd::Variant::get`/`get_if`/`visit`. |
| **Pack Indexing (P2662)** | `PackAt = Ts...[I]` indexing in `qstd::Variant<Ts...>` without recursive template instantiation. |
| **`= delete("reason")` (P2573)** | Self-documenting errors on copying owning state: `Kernel`, `Arena`, `FrameTable`, and `KernelArenas` are move-only. |
| **`constexpr` Placement New (P2747)** | `qstd::construct_at` uses `constexpr` placement `new`, so `qstd::Variant`, `qstd::Expected`, and `qstd::Optional` work in constant evaluation. |

---

## 3. Freestanding Vocabulary Module (`quark.std`, `src/qstd/`)

Because host `libc++` headers on macOS depend on Darwin availability macros, POSIX threads, and `wchar.h`, bare-metal builds pass `-nostdinc++` and rely solely on Clang's built-in freestanding C headers (`<stdint.h>`, `<stddef.h>`, `<limits.h>`, `<stdarg.h>`) plus Quark's self-contained `quark.std` module:

- **`qstd::Array<T, N>` & `qstd::Span<T>`:** Bounds-checked fixed arrays and non-owning slices (with `subspan()` and zero-overhead iteration).
- **`qstd::Optional<T>`:** Compact optional with `value_or` and deducing-`this` accessors.
- **`qstd::Expected<T, E>`:** Typed error return replacing C++ exceptions (`SyscallError`, `ValidationError`, `ResourceError`, `InvariantError`).
- **`qstd::Variant<Ts...>` & `qstd::visit`:** Zero-heap tagged union using C++26 pack indexing (`Ts...[I]`), `uint8_t` discriminant, and exhaustive `Overloaded{...}` visitation.
- **`qstd::BitFlags<E>`:** Type-safe `constexpr` bitflag algebra constrained by `BitFlagEnum<E>` (not currently used by kernel code; see §1).
- **`qstd::bit_cast`, `countl_zero`, `countr_zero`, `popcount`, `has_single_bit`:** Builtin-backed bit manipulation (`__builtin_bit_cast`, `__builtin_clz*`, `__builtin_ctz*`, `__builtin_popcount*`).
- **Freestanding traits & utilities:** `move`, `forward`, `exchange`, `swap`, `is_trivially_copyable_v`, `is_same_v`, placement `operator new`, and `construct_at`.

The exact same `quark.std` module compiles on both bare-metal targets and macOS host tests, guaranteeing identical layout, semantics, and `constexpr` behavior.

---

## 4. Core Vocabulary Types (`quark.abi`, `src/abi/`)

### Phantom-Tagged Generational Indices
- **`NonMaxU32`:** Wraps `uint32_t` with invariant `raw != UINT32_MAX`, rejecting sentinel values at construction (`from_raw()` returns `qstd::Optional<NonMaxU32>`).
- **`SlotIdx<Tag>`:** Wraps `NonMaxU32` with an empty tag type (`DomainTag`, `ThreadTag`, `MemoryTag`, `RegionTag`, `EndpointTag`, `LeaseTag`, etc.). Indexing a `Memory` arena with a `SlotIdx<ThreadTag>` is a compile-time type error.
- **`Gen<Tag>`:** Wraps `NonZeroU32` (generations start at `1` and wrap skipping `0`).
- **`GenId<Tag>`:** Pairs `{ SlotIdx<Tag> idx; Gen<Tag> gen; }` for O(1) ABA-safe handle validation and revocation.

### Address & Protection Algebra
- **`Va` / `PhysAddr` / `UserPtr`:** Strong 64-bit address types. `UserPtr::from_raw(uint64_t)` returns `qstd::Optional<UserPtr>` and rejects `raw == 0` and `raw >= kUserVaLimit` (`1ULL << 47`) at construction; kernel checks against `BootConfig.user` enforce the configured `[user_lo, user_hi)` window.
- **`PageProt` (`enum class PageProt : uint8_t`):** `None = 0`, `ReadOnly = 1`, `ReadWrite = 2`, `ReadExec = 3`. Writable-and-executable memory cannot be constructed in C++ or decoded from the wire.
- **`ProtSet` (`struct ProtSet { u8 bits; }`):** Region ceilings (`Read`, `Write`, `Exec`) allowing one address space to hold both `RX` code and `RW` data while individual mappings remain strictly `W^X`.
- **`NonEmptyRange<Addr>` / `VaRange` / `PhysRange`:** Non-empty, overflow-checked ranges with granule alignment validation.

---

## 5. Fixed-Capacity Generational Arenas (`quark.core`, `src/core/arena.cppm`)

On bare metal, arenas are backed by `quark::arch::BareMetalArenaBacking<...>` (`arch/common/bare_metal_arenas.hpp`), a zero-initialized `constinit` struct of fixed `qstd::Array<Slot<T, Tag>, N>` members declared in each arch's `main.cpp`. On the host, `HostArenaStorage` and `HostKernelBacking` (`src/sim/sim_hw.cppm`) allocate backing buffers sized by `HostKernelCapacities`. `HostArenaStorage::clone()` makes deep copies (exercised by `tests/arena_tests.cpp`); host-side BFS state-space exploration on top of it is not yet implemented.

Each arena slot is an envelope `Slot<T, Tag>{ SlotState<Tag> state; qstd::Optional<T> item; }`, where `SlotState` is a 4-state variant:

| Alternative | Meaning |
|---|---|
| `SlotFree<Tag>{ Gen<Tag> next_gen; qstd::Optional<SlotIdx<Tag>> next_free; }` | Unallocated; linked onto the O(1) freelist |
| `SlotOccupied<Tag>{ Gen<Tag> gen; }` | Active object; handles with matching `gen` resolve |
| `SlotUnnamed<Tag>{ qstd::Optional<Gen<Tag>> next_gen; }` | Handles revoked (`revoke_handles()`, e.g. `cap_destroy`); the object stays alive for internal references (mappings, loans, active calls) until the last reference drops |
| `SlotRetired{}` | Generation exhausted (or uninitialized sentinel before arena init) |

The 24 typed kernel arenas are bundled in `KernelArenas` (`src/core/records.cppm`) alongside `FrameTable` (`src/core/frames.cppm`; frame states `FrameReserved`, `FrameFree{ next_free }`, `FrameAllocated{ map_refs, dma_loans, sharers, pending_flush }`, and `FrameDraining{ flush_epoch }`).

---

## 6. Per-Kind Capabilities & Rights (`src/core/cap.cppm`, `src/abi/rights.cppm`)

`Capability` is an 18-alternative `qstd::Variant` where each alternative pairs its typed `GenId<Tag>` with its own kind-specific `RightsSet` rights type (abridged; each struct also defaults `operator==`):

```cpp
struct DomainCap   { GenId<DomainTag>   id; DomainRights   rights; };
struct ThreadCap   { GenId<ThreadTag>   id; ThreadRights   rights; };
struct SchedCap    { GenId<SchedTag>    id; SchedRights    rights; };
struct SuspendCap  { GenId<SuspendTag>  id; TokenRights    rights; };
struct FaultCap    { GenId<FaultTag>    id; FaultRights    rights; };
struct MemoryCap   { GenId<MemoryTag>   id; MemoryRights   rights; };
struct RegionCap   { GenId<RegionTag>   id; RegionRights   rights; };
struct LoanCap     { GenId<LoanTag>     id; LoanRights     rights; };
struct EndpointCap { GenId<EndpointTag> id; EndpointRights rights; Badge badge{Badge::none()}; };
struct ReplyCap    { GenId<CallTag>     id; ReplyRights    rights; };
struct SignalCap   { GenId<SignalTag>   id; SignalRights   rights; };
struct WaitSetCap  { GenId<WaitSetTag>  id; WaitSetRights  rights; };
struct LeaseCap    { GenId<LeaseTag>    id; LeaseRights    rights; };
struct WindowCap   { GenId<WindowTag>   id; WindowRights   rights; };
struct LineCap     { GenId<LineTag>     id; LineRights     rights; };
struct StreamCap   { GenId<StreamTag>   id; StreamRights   rights; };
struct TrapCap     { GenId<TrapTag>     id; TrapRights     rights; };
struct PartCap     { GenId<PartTag>     id; PartRights     rights; };

using Capability = qstd::Variant<
    DomainCap, ThreadCap, SchedCap, SuspendCap, FaultCap,
    MemoryCap, RegionCap, LoanCap, EndpointCap, ReplyCap,
    SignalCap, WaitSetCap, LeaseCap, WindowCap, LineCap,
    StreamCap, TrapCap, PartCap>;
```

Affine tokens (`SuspendCap`, `FaultCap`, `LoanCap`, `ReplyCap`, `PartCap`) have a `Transfer` right and no `Copy` bit in their rights enums (`TokenRight`, `FaultRight`, `LoanRight`, `ReplyRight`, `PartRight`), so they cannot be duplicated with `cap_copy`. `Kernel::check_invariants()` cross-checks handle reference counts (`HandleRefsMismatch`).

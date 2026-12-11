# 03. Wire ABI v1, Codegen & Benchmarking

Quark C++26 defines **wire compatibility** with Quark ABI v1 (`abi/v1.abi`) across all three target architectures. The decoder, wire structs, generated headers and bare-metal trap decoding implement it (§1.1).

---

## 1. Calling Conventions Across All Three Architectures

| Aspect | AMD64 (`x86_64`) | ARM64 (`aarch64`) | RV64 (`riscv64`) |
|---|---|---|---|
| **Trap instruction** | `syscall` | `svc #0x510` | `ecall` |
| **Call number** | `eax = 0x5100_0000 \| n` (upper 32 bits MBZ) | `x16 = n` | `a7 = 0x5100_0000 \| n` (upper 32 bits MBZ) |
| **Arguments (`a0`–`a5`)** | `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9` | `x0`–`x5` | `a0`–`a5` |
| **Return status** | `rax` | `x0` | `a0` |
| **Return results (`r0`–`r2`)** | `rdi`, `rsi`, `rdx` | `x1`–`x3` | `a1`–`a3` |
| **Preserved** | All other GPRs (incl. `r8`–`r10`), FP/vec | All other GPRs (incl. `x18`), NZCV, FP/vec | All other GPRs, FP state |
| **Thread pointers** | `fs_base`, `gs_base` | `TPIDR_EL0`, `TPIDRRO_EL0` | `tp` (`x4`) |
| **Foreign traps** | Other `rax` -> `FaultToken` | Other `svc` imm -> `FaultToken` | Other `a7` -> `FaultToken` |

See [rv64-abi.md](rv64-abi.md) for the normative RV64 register-image layouts.

### 1.1 Bare-Metal Conformance Status

The table above is normative. The generated `include/quark/syscall.h` wrappers (`quark_syscall6`), the bare-metal kernels and `arch/*/user_smoke.S` all follow it. The kernels decode the trap side with the shared, host-tested `arch/common/syscall_abi.hpp` (`decode_tagged_syscall`, `decode_arm64_svc`; `tests/syscall_abi_tests.cpp`):

| Aspect | Normative | AMD64 kernel | ARM64 kernel | RV64 kernel |
|---|---|---|---|---|
| Call number | Tagged `0x5100_0000 \| n` (amd64/rv64); `x16 = n` (arm64) | Conforms | Conforms (`x16`)\* | Conforms |
| Trap instruction check | `svc #0x510` only (arm64) | — | Conforms | — |
| Foreign traps → `FaultClass::ForeignTrap` | Required | Conforms (`code = rax`)\* | Conforms (`code = ESR`)\* | Conforms (`code = a7`)\* |
| Return status / results | As table | Conforms (`rax`; `rdi`, `rsi`, `rdx`) | Conforms (`x0`; `x1`–`x3`) | Conforms (`a0`; `a1`–`a3`) |
| Thread pointers (`THREAD_SET_TLS`) | `tls0`/`tls1` per table | Conforms (`fs_base`, `gs_base`; General image words 18/19)\* | Conforms (`TPIDR_EL0`, `TPIDRRO_EL0`) | `tp` only (`tls1` ignored, as rv64-abi.md specifies) |

\* Implementation choices where §1 is silent:
- **arm64 out-of-range `x16`:** `svc #0x510` with `x16` above 32 bits is still treated as a syscall and decodes to `UNSUPPORTED`. On amd64/rv64, set upper bits fail the tag check and become a `ForeignTrap`.
- **`ForeignTrap` code and pc:** `code` is the raw number register (the ESR on arm64), and `pc` is the address of the trap instruction itself. The trap frame's resume address stays past the instruction, so `FAULT_RESOLVE(Resume)` continues after it with the registers untouched (no syscall completion is written).
- **AMD64 `gs_base`:** `amd64_enter_ring3` loads `IA32_FS_BASE` and `IA32_GS_BASE` from the trap frame with `WRMSR`. The kernel touches `%gs` only inside its `swapgs`-bracketed trap stubs, because `cpu_local` lives in `IA32_KERNEL_GS_BASE`. `CR4.FSGSBASE` is off, so Ring 3 cannot change either base; the frame is authoritative. `THREAD_WRITE_STATE` rejects a `gs_base` or `fs_base` at or above the user limit, because a non-canonical value would make `WRMSR` raise `#GP` in Ring 0.
- **AMD64 and ARM64 `code`:** rv64-abi.md specifies `code = a7` for RV64. No arch-specific document fixes `code` for AMD64 or ARM64.

The QEMU smoke tests exercise this: the child domain issues a legacy untagged trap (`svc #0` with `x8` on arm64, untagged `rax`/`a7` on amd64/rv64), and the root checks the delivered `ForeignTrap` fault and resolves it with `EmulateReturn(0xE0E0, 0x5A5A, carry = 1)`; the child checks that the trap did not run `TIME_NOW` and that it sees exactly the emulated return values and flag. An untagged trap from a thread with no fault binding now escalates through the normal fault stages (ultimately domain teardown) instead of returning `UNSUPPORTED`.

A handler emulates the foreign call with `FAULT_RESOLVE(EmulateReturn)`, which writes two return values and a carry/error flag into the thread's return registers before resuming it (amd64 `rax`/`rdx`/`CF`, arm64 `x0`/`x1`/`PSTATE.C`, rv64 `a0`/`a1`/`t0`; see [02 §3](02-kernel-architecture.md#3-execution-suspension-faults--scheduling)). The register targets are an implementation choice modelled on BSD syscall returns; §1 does not specify them.

---

## 2. Syscall Boundary & Batched Calls (`quark.abi`, `src/abi/`)

`quark::abi::decode(uint32_t number, qstd::Array<uint64_t, 6> args)` validates all 75 syscalls (`0x00`–`0x40`; `0x41` `LEASE_ADD_RANGE`, `0x42` `DOMAIN_ENUM`, `0x43` `DEBUG_ATTACH`, `0x44` `DEBUG_PEEK`, `0x45` `DEBUG_POKE`, `0x46` `KSTATS`, `0x47`–`0x49` `TRACE_OPEN`/`TRACE_CTL`/`TRACE_READ` and `0x4A` `THREAD_INFO` are C++ extensions) into a total algebraic `qstd::Expected<Request, Status>` before `quark.core` touches any arena. Unknown numbers return `UNSUPPORTED`. `quark.core` handles all 75.
- **Capability ops (`0x00`–`0x05`):** `cap_close`*, `cap_destroy`, `cap_attenuate`, `cap_copy`*, `cap_transfer`*, `cap_info`.
- **Domains (`0x06`–`0x09`, `0x3B`):** `domain_create`, `domain_kill`, `domain_set_policy`, `domain_info`, `domain_root_region`.
- **Threads & Faults (`0x0A`–`0x13`, `0x3A`):** `thread_create`, `thread_start`, `thread_exit`, `thread_yield`, `thread_suspend`, `thread_read_state`, `thread_write_state`, `thread_set_tls`, `fault_bind`, `fault_resolve`, `thread_interrupt`.
- **Scheduling (`0x14`–`0x17`):** `sched_create`, `sched_configure`, `sched_bind`, `sched_info`.
- **Memory & Regions (`0x18`–`0x1E`):** `mem_create`, `mem_clone_cow`, `region_create`, `region_destroy`, `region_map`*, `region_unmap`*, `region_protect`*.
- **IPC, Signals, WaitSets & Futex (`0x1F`–`0x2B`, `0x3C`):** `endpoint_create`, `endpoint_mint`, `ipc_call`, `ipc_recv`, `ipc_reply`*, `ipc_reply_recv`, `signal_create`, `signal_raise`*, `waitset_create`, `waitset_watch`*, `waitset_unwatch`*, `waitset_wait`, `addr_wait`, `addr_wake`.
- **Hardware Leases, DMA & System (`0x2C`–`0x39`, `0x3D`–`0x40`):** `lease_mint`, `lease_grant`, `lease_end`, `lease_release`, `lease_done`, `lease_query`, `part_mint`, `part_claim`, `part_revoke`, `hw_mint`, `hw_op`, `dma_attach`, `dma_detach`, `stream_query`, `trap_query`, `line_ack`*, `time_now`, `debug_op` (op `0` = `MARK(a, b)` → `hw.debug_mark`; op `1` = `FINISH(code)` → `Exit::Halt{code}`, currently allowed only for the root domain; other ops → `INVALID`. A capability-gated revision is proposed in [05](05-debug-and-observability.md) §10).

*(Calls marked `*` are batched calls accepting `1..=64` 8-byte-aligned wire items in `ReadWrite` user memory.)*

Batch results:

- A batch returns `OK` with `r0` = items that succeeded and `r1` = items processed.
- Each processed item gets its 4-byte status word written. Its output field (the new handle for `cap_copy`/`cap_transfer`, the mapped VA for `region_map`) is written only on success.
- `cap_copy`, `cap_transfer`, `region_map` and `waitset_watch` stop at the first failed item; the other batches continue.
- The target (`dst` domain, region, WaitSet) is resolved before any item, so a bad target fails the whole call.
- A fault reading an item, or writing its status or output, ends the batch with `INVALID`. If it happens on the first item, `r0` and `r1` are both 0; on a later item they carry the counts so far.

---

## 3. Single-Source ABI Generator (`tools/gen-abi.py`)

Running `python3 tools/gen-abi.py` generates four synchronized artifacts from one definition. `python3 tools/gen-abi.py --check` regenerates them in memory and fails on any difference; host builds run it as the `abi_manifest_check` CTest.

1. `abi/v1.abi` — Canonical flat-fact manifest (version, status codes, kinds, rights bitmasks, 75 syscalls, and all 17 struct layouts/offsets).
2. `include/quark/abi.h` — C23/C++26 constants, wire structs, and `static_assert` / `_Static_assert` checks on every `sizeof`, `alignof`, and `offsetof`.
3. `include/quark/syscall.h` — Syscall numbers and inline `quark_syscall6(...)` wrappers for AMD64, ARM64, and RV64.
4. `src/abi/manifest.cppm` — C++26 module partition exporting `constexpr` `AbiManifest::sha256` printed at kernel boot:
   ```text
   QUARK-ABI v1 sha256=3ec2a304640958611a952bb316b64473986fa806e6137771fb800b135068640f
   ```

---

## 4. Benchmarking & Hardening Attribution (partly implemented)

`quark_bench` (`src/bench/main.cpp`, host builds only) runs Tier 1 syscall benchmarks on the simulator and prints one JSON line per benchmark: hardware operation counts for one op plus wall-clock percentiles. Flags: `--iters`, `--warmup`, `--only`. `ctest` runs it as `quark_bench_smoke` with a few iterations. It currently has five benchmarks: `B1_null_syscall`, `B1_decode_reject`, `B2_cap_info`, `B4_mem_create_clone_wx_destroy` and `B6_signal_raise_1`.

Implemented:
- **`CountingHw<Inner>`** (`src/sim/counting_hw.cppm`, module `quark.sim.counting`), constrained by `HwDevice Inner`. It wraps `SimHw` and counts every hardware operation (`space_create`, `map`, `unmap`, `protect`, `flush`, `zero`, `copy`, `sync_instructions`, `io_invalidate`, etc.) without affecting `Kernel` state.
- **`HardeningKnobs`** (`src/core/core.cppm`): `-DQUARK_BENCH_NO_IOTLB_DRAIN`, `-DQUARK_BENCH_NO_WX_SYNC` and `-DQUARK_BENCH_NO_PCI_SEVER` set `constexpr` flags that `quark_bench` reports (`hardened` and the `bench-no-*` labels). They are **reporting only**: `quark.core` never branches on them, so defining one does not skip the IOTLB wait in `dma_detach`, `sync_instructions` on `ReadExec` clones, or PCI `function_control` during lease teardown.
- **Safety guard against a knob in a kernel image:** `arch/arm64/main.cpp` has `static_assert(HardeningKnobs::is_hardened())`, and the fallback `arch/common/main.cpp` has a `#error`. The fallback is not compiled when an arch provides its own `main.cpp`, and all three do.

Not yet implemented:
- The same guard in `arch/amd64/main.cpp` and `arch/rv64/main.cpp` (or a shared header they include). It must be there before any knob does more than report.
- Knobs that change what the kernel does.
- A `src/core/config.cppm`.

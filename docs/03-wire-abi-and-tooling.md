# 03. Wire ABI v1, Codegen & Benchmarking

Quark C++26 defines **wire compatibility** with Quark ABI v1 (`abi/v1.abi`) across all three target architectures. The decoder, wire structs and generated headers implement it fully; the bare-metal kernels' trap-side decoding of the call number does not yet conform (§1.1).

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

The table above is normative, and the generated `include/quark/syscall.h` wrappers (`quark_syscall6`) follow it. **The bare-metal kernels in `arch/*/main.cpp` do not yet decode the trap side of it**, and `arch/*/user_smoke.S` is written against what the kernels actually do:

| Aspect | Normative | AMD64 kernel | ARM64 kernel | RV64 kernel |
|---|---|---|---|---|
| Call number | Tagged `0x5100_0000 \| n` (amd64/rv64); `x16 = n` (arm64) | Low 32 bits of `rax` passed as-is; tag neither required nor stripped | Taken from **`x8`** | Low 32 bits of `a7` passed as-is; tag neither required nor stripped |
| Trap instruction check | `svc #0x510` only (arm64) | — | Any `svc` immediate accepted | — |
| Foreign traps → `FaultClass::ForeignTrap` | Required | Not implemented (untagged numbers reach the decoder) | Not implemented | Not implemented |
| Return status / results | As table | Conforms (`rax`; `rdi`, `rsi`, `rdx`) | Conforms (`x0`; `x1`–`x3`) | Conforms (`a0`; `a1`–`a3`) |
| Thread pointers (`THREAD_SET_TLS`) | `tls0`/`tls1` per table | `fs_base` only; `tls1` (`gs_base`) ignored | Conforms (`TPIDR_EL0`, `TPIDRRO_EL0`) | `tp` only (`tls1` ignored, as rv64-abi.md specifies) |

Consequence: a user program built with `quark_syscall6` reaches the wrong syscall on all three bare-metal kernels. On amd64 and rv64 the tagged number decodes to `UNSUPPORTED`; on arm64 the number is read from the wrong register. The kernels and `user_smoke.S` have not been brought into conformance yet; the table above remains the specification.

---

## 2. Syscall Boundary & Batched Calls (`quark.abi`, `src/abi/`)

`quark::abi::decode(uint32_t number, qstd::Array<uint64_t, 6> args)` validates all 65 syscalls (`0x00`–`0x40`) into a total algebraic `qstd::Expected<Request, Status>` before `quark.core` touches any arena. Unknown numbers return `UNSUPPORTED`. `quark.core` handles 64 of the 65; `sched_info` is decoded but has no handler yet and returns `UNSUPPORTED`.
- **Capability ops (`0x00`–`0x05`):** `cap_close`*, `cap_destroy`, `cap_attenuate`, `cap_copy`*, `cap_transfer`*, `cap_info`.
- **Domains (`0x06`–`0x09`, `0x3B`):** `domain_create`, `domain_kill`, `domain_set_policy`, `domain_info`, `domain_root_region`.
- **Threads & Faults (`0x0A`–`0x13`, `0x3A`):** `thread_create`, `thread_start`, `thread_exit`, `thread_yield`, `thread_suspend`, `thread_read_state`, `thread_write_state`, `thread_set_tls`, `fault_bind`, `fault_resolve`, `thread_interrupt`.
- **Scheduling (`0x14`–`0x17`):** `sched_create`, `sched_configure`, `sched_bind`, `sched_info`.
- **Memory & Regions (`0x18`–`0x1E`):** `mem_create`, `mem_clone_cow`, `region_create`, `region_destroy`, `region_map`*, `region_unmap`*, `region_protect`*.
- **IPC, Signals, WaitSets & Futex (`0x1F`–`0x2B`, `0x3C`):** `endpoint_create`, `endpoint_mint`, `ipc_call`, `ipc_recv`, `ipc_reply`*, `ipc_reply_recv`, `signal_create`, `signal_raise`*, `waitset_create`, `waitset_watch`*, `waitset_unwatch`*, `waitset_wait`, `addr_wait`, `addr_wake`.
- **Hardware Leases, DMA & System (`0x2C`–`0x39`, `0x3D`–`0x40`):** `lease_mint`, `lease_grant`, `lease_end`, `lease_release`, `lease_done`, `lease_query`, `part_mint`, `part_claim`, `part_revoke`, `hw_mint`, `hw_op`, `dma_attach`, `dma_detach`, `stream_query`, `trap_query`, `line_ack`*, `time_now`, `debug_op` (op `0` = `MARK(a, b)` → `hw.debug_mark`; op `1` = `FINISH(code)` → `Exit::Halt{code}`, currently allowed only for the root domain; other ops → `INVALID`. A capability-gated revision is proposed in [05](05-debug-and-observability.md) §10).

*(Calls marked `*` are batched calls accepting `1..=64` 8-byte-aligned wire items in `ReadWrite` user memory.)*

---

## 3. Single-Source ABI Generator (`tools/gen-abi.py`)

Running `python3 tools/gen-abi.py` generates four synchronized artifacts from one definition. `python3 tools/gen-abi.py --check` regenerates them in memory and fails on any difference; host builds run it as the `abi_manifest_check` CTest.

1. `abi/v1.abi` — Canonical flat-fact manifest (version, status codes, kinds, rights bitmasks, 65 syscalls, and all 16 struct layouts/offsets).
2. `include/quark/abi.h` — C23/C++26 constants, wire structs, and `static_assert` / `_Static_assert` checks on every `sizeof`, `alignof`, and `offsetof`.
3. `include/quark/syscall.h` — Syscall numbers and inline `quark_syscall6(...)` wrappers for AMD64, ARM64, and RV64.
4. `src/abi/manifest.cppm` — C++26 module partition exporting `constexpr` `AbiManifest::sha256` printed at kernel boot:
   ```text
   QUARK-ABI v1 sha256=3ec2a304640958611a952bb316b64473986fa806e6137771fb800b135068640f
   ```

---

## 4. Benchmarking & Hardening Attribution (not yet implemented)

`quark_bench` does not exist yet. There is no `src/bench/`, no `CountingHw`, and no `src/core/config.cppm`. The intended design is:
- **`CountingHw<Inner>`** (constrained by `HwDevice Inner`) wrapping `SimHw` to count every hardware operation (`space_create`, `map`, `unmap`, `protect`, `flush`, `zero`, `copy`, `sync_instructions`, `io_invalidate`, etc.) without affecting `Kernel` state.
- **Compile-time hardening knobs:** `-DQUARK_BENCH_NO_IOTLB_DRAIN` (skip the IOTLB invalidation wait in `dma_detach`), `-DQUARK_BENCH_NO_WX_SYNC` (skip `sync_instructions` on `ReadExec` clones), and `-DQUARK_BENCH_NO_PCI_SEVER` (skip PCI `function_control` during lease teardown). `quark.core` does not consult any of these macros today.
- **Safety guard:** a `#error` rejecting any kernel image built with a knob defined. Today this guard exists only in the fallback `arch/common/main.cpp`, which is not compiled when an arch provides its own `main.cpp`; all three do. It must move into each `arch/*/main.cpp` (or a shared header they include) before the knobs are implemented.

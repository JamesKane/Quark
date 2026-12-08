# 03. Wire ABI v1, Codegen & Benchmarking

Quark C++26 preserves **100% wire compatibility** with Quark ABI v1 (`abi/v1.abi`) across all three target architectures.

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

---

## 2. Syscall Boundary & Batched Calls (`quark.abi`, `src/abi/`)

`quark::abi::decode(uint32_t number, qstd::Array<uint64_t, 6> args)` validates all 65 syscalls (`0x00`–`0x40`) into a total algebraic `qstd::Expected<Request, Status>` before `quark.core` touches any arena:
- **Capability ops (`0x00`–`0x05`):** `cap_close`*, `cap_destroy`, `cap_attenuate`, `cap_copy`*, `cap_transfer`*, `cap_info`.
- **Domains (`0x06`–`0x09`, `0x3B`):** `domain_create`, `domain_kill`, `domain_set_policy`, `domain_info`, `domain_root_region`.
- **Threads & Faults (`0x0A`–`0x13`, `0x3A`):** `thread_create`, `thread_start`, `thread_exit`, `thread_yield`, `thread_suspend`, `thread_read_state`, `thread_write_state`, `thread_set_tls`, `fault_bind`, `fault_resolve`, `thread_interrupt`.
- **Scheduling (`0x14`–`0x17`):** `sched_create`, `sched_configure`, `sched_bind`, `sched_info`.
- **Memory & Regions (`0x18`–`0x1E`):** `mem_create`, `mem_clone_cow`, `region_create`, `region_destroy`, `region_map`*, `region_unmap`*, `region_protect`*.
- **IPC, Signals, WaitSets & Futex (`0x1F`–`0x2B`, `0x3C`):** `endpoint_create`, `endpoint_mint`, `ipc_call`, `ipc_recv`, `ipc_reply`*, `ipc_reply_recv`, `signal_create`, `signal_raise`*, `waitset_create`, `waitset_watch`*, `waitset_unwatch`*, `waitset_wait`, `addr_wait`, `addr_wake`.
- **Hardware Leases, DMA & System (`0x2C`–`0x39`, `0x3D`–`0x40`):** `lease_mint`, `lease_grant`, `lease_end`, `lease_release`, `lease_done`, `lease_query`, `part_mint`, `part_claim`, `part_revoke`, `hw_mint`, `hw_op`, `dma_attach`, `dma_detach`, `stream_query`, `trap_query`, `line_ack`*, `time_now`, `debug_op`.

*(Calls marked `*` are batched calls accepting `1..=64` 8-byte-aligned wire items in `ReadWrite` user memory.)*

---

## 3. Single-Source ABI Generator (`tools/gen-abi.py`)

Running `python3 tools/gen-abi.py` generates four synchronized artifacts from one definition:

1. `abi/v1.abi` — Canonical flat-fact manifest (version, status codes, kinds, rights bitmasks, 65 syscalls, and all 16 struct layouts/offsets).
2. `include/quark/abi.h` — C23/C++26 constants, wire structs, and `static_assert` / `_Static_assert` checks on every `sizeof`, `alignof`, and `offsetof`.
3. `include/quark/syscall.h` — Syscall numbers and inline `quark_syscall6(...)` wrappers for AMD64, ARM64, and RV64.
4. `src/abi/manifest.cppm` — C++26 module partition exporting `constexpr` `AbiManifest::sha256` printed at kernel boot:
   ```text
   QUARK-ABI v1 sha256=3ec2a304640958611a952bb316b64473986fa806e6137771fb800b135068640f
   ```

---

## 4. Benchmarking & Hardening Attribution (`src/bench/`)

`quark_bench` implements the Tier 1 host measurement harness:
- **`CountingHw<Inner>`** (constrained by `HwDevice Inner`) wraps `SimHw` to count every hardware operation (`space_create`, `map`, `unmap`, `protect`, `flush`, `zero`, `copy`, `sync_instructions`, `io_invalidate`, etc.) without affecting model-checker hashing.
- **Compile-time hardening knobs (`src/core/config.cppm`):**
  - `-DQUARK_BENCH_NO_IOTLB_DRAIN`: skips IOTLB invalidation wait in `dma_detach`.
  - `-DQUARK_BENCH_NO_WX_SYNC`: skips `sync_instructions` on `ReadExec` clones.
  - `-DQUARK_BENCH_NO_PCI_SEVER`: skips PCI `function_control` during lease sever.
- **Safety guard:** `arch/common/main.cpp` contains a `#if defined(QUARK_BENCH_NO_...)` `#error` rejecting any bare-metal kernel image build with any benchmark hardening knob enabled.

# RV64 (`riscv64`) Wire ABI & Architecture Supplement

This document defines normative RV64 (`rv64imac_zicsr_zifencei`, LP64) conventions for Quark ABI v1.

## 1. Syscall Calling Convention

| Aspect | RV64 (`riscv64`) |
|---|---|
| **Trap instruction** | `ecall` (from U-mode) |
| **Call number** | `a7 = 0x5100_0000 \| n` (upper 32 bits MUST be zero) |
| **Arguments (`a0`–`a5`)** | `a0` (`x10`), `a1` (`x11`), `a2` (`x12`), `a3` (`x13`), `a4` (`x14`), `a5` (`x15`) |
| **Return status** | `a0` (`x10`) |
| **Return results (`r0`–`r2`)** | `a1` (`x11`), `a2` (`x12`), `a3` (`x13`) |
| **Preserved** | All other GPRs (`ra`, `sp`, `gp`, `tp`, `t0`–`t6`, `s0`–`s11`, `a4`–`a7`), FP state |
| **Thread pointer** | `tp` (`x4`) (maps to `tls0`; `THREAD_SET_TLS` ignores `tls1` on RV64) |
| **Foreign traps** | Any `ecall` with `(a7 >> 32) != 0` or `(a7 & 0xFFFF_0000) != 0x5100_0000` -> reflected via `FaultToken` (`FaultClass::ForeignTrap`, `code = a7`) |

> **Implementation status:** the RV64 kernel enforces the tag with `decode_tagged_syscall` (`arch/common/syscall_abi.hpp`) and reflects any other `ecall` as `ForeignTrap` (`code = a7`, `pc` = the `ecall`; `FAULT_RESOLVE(Resume)` or `EmulateReturn`, which writes `a0`/`a1`/`t0`, continues after it). See [03 §1.1](03-wire-abi-and-tooling.md#11-bare-metal-conformance-status).

## 2. Register Images (`thread_read_state` / `thread_write_state`)

Little-endian words. The image layout is the kernel trap frame (`Rv64TrapFrame` / `Rv64FpState`, `arch/rv64/include/arch_hw.h`). A `buf_len` smaller than the image returns `Status::Invalid`.

| Flavor | RV64 Layout |
|---|---|
| `General` | 34 × `uint64_t` (272 bytes): `x0`–`x31` at offsets `0x000`–`0x0F8` (`x0` reads as `0` and is ignored on write; `x1`–`x31` = `ra`, `sp`, `gp`, `tp`, `t0`–`t2`, `s0`–`s1`, `a0`–`a7`, `s2`–`s11`, `t3`–`t6`), `pc` (`sepc`) at `0x100`, `status` (`sstatus`) at `0x108` |
| `Float` | 33 × `uint64_t` (264 bytes): `f0`–`f31` (8 bytes each, NaN-boxed for single-precision), `fcsr` (low 32 bits valid, upper 32 bits MBZ) |

### Write Validation

`THREAD_WRITE_STATE` rejects any violation with `Status::Invalid` and leaves the thread unchanged. It never silently repairs an image.

- `pc` non-zero and `< user_hi`.
- `sp` (`x2`) and `tp` (`x4`) `< user_hi`.
- `status` must be zero in the privilege, interrupt and access-control bits, and in every reserved bit:
  - `SIE` (1), `UBE` (6), `SPP` (8), `SUM` (18), `MXR` (19);
  - every bit RV64 leaves undefined in `sstatus`.
- `status` kernel-owned bits may hold any value, which is ignored: `SPIE` (5), `VS` (10:9), `FS` (14:13), `XS` (16:15), `UXL` (33:32), `SD` (63). This lets an image from `THREAD_READ_STATE`, which reports the `sstatus` saved at the last trap, be written back unchanged. The kernel never loads the image's `status` into hardware: it enters U-mode with `SPP = U`, `SIE`/`SUM`/`MXR` clear, and `SPIE` and `FS` set.
- `fcsr`: upper 32 bits and reserved bits `[31:8]` are MBZ.

`user_hi` is `BootConfig::user_va_limit` (`1 << 38` under Sv39). The rules are implemented by `arch/common/rv64_state_check.hpp` and unit-tested on the host (`tests/rv64_state_check_tests.cpp`). The rv64 QEMU smoke test also checks them against a real saved frame:
- an unchanged read-back image is accepted;
- `pc = 0`, `status | SUM` and `sp = user_hi` are each rejected.

## 3. Page Granule & Address Space

- **Granule**: 4 KiB (`Sv39` / `Sv48`).
- **User VA range**: `[user_lo, user_hi)` with `user_lo >= 0x1000` and `user_hi <= (1ULL << 38)` (Sv39) or `(1ULL << 47)` (Sv48).

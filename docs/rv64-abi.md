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
- `pc` non-zero and `< user_hi`.
- `sp` (`x2`) and `tp` (`x4`) `< user_hi`.
- `status`: only user-safe bits may be set (all privilege/interrupt-enable/SUM bits are controlled by the kernel and must be zero in the image).
- `fcsr`: upper 32 bits and reserved bits `[31:8]` are MBZ.

> **Implementation status:** `Rv64Hw::state_write` is currently more permissive than these rules:
> - `pc` is checked only as `< 1 << 38` (the Sv39 limit, not `user_hi`), and `pc == 0` is accepted.
> - `sp` is checked as `<= 1 << 38` (an off-by-one against `<`).
> - `tp` is not checked.
> - `status` is silently replaced with the kernel's fixed U-mode value (`SPIE | FS=Dirty`) instead of rejecting non-user bits.
> - `fcsr` is silently masked to bits `[7:0]` instead of rejecting MBZ violations.
>
> These have not been fixed yet; the rules above remain normative.

## 3. Page Granule & Address Space

- **Granule**: 4 KiB (`Sv39` / `Sv48`).
- **User VA range**: `[user_lo, user_hi)` with `user_lo >= 0x1000` and `user_hi <= (1ULL << 38)` (Sv39) or `(1ULL << 47)` (Sv48).

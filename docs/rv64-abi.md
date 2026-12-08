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
| **Thread pointer** | `tp` (`x4`) (maps to `tls0`; `tls1` is stored in kernel thread state and unused by hardware) |
| **Foreign traps** | Any `ecall` with `(a7 >> 32) != 0` or `(a7 & 0xFFFF_0000) != 0x5100_0000` -> reflected via `FaultToken` (`FaultClass::ForeignTrap`, `code = a7`) |

## 2. Register Images (`thread_read_state` / `thread_write_state`)

Little-endian words. `buf_len` smaller than the image returns `Status::Invalid`.

| Flavor | RV64 Layout |
|---|---|
| `General` | 33 × `uint64_t` (264 bytes): `x1`–`x31` (`ra`, `sp`, `gp`, `tp`, `t0`–`t2`, `s0`–`s1`, `a0`–`a7`, `s2`–`s11`, `t3`–`t6`), `pc` (`sepc`/`mepc`), `status` (`sstatus`/`mstatus` user-visible bits) |
| `Float` | 33 × `uint64_t` (264 bytes): `f0`–`f31` (8 bytes each, NaN-boxed for single-precision), `fcsr` (low 32 bits valid, upper 32 bits MBZ) |

### Write Validation
- `pc` non-zero and `< user_hi`.
- `sp` (`x2`) and `tp` (`x4`) `< user_hi`.
- `status`: only user-safe bits may be set (all privilege/interrupt-enable/SUM bits are controlled by the kernel and must be zero in the image).
- `fcsr`: upper 32 bits and reserved bits `[31:8]` are MBZ.

## 3. Page Granule & Address Space

- **Granule**: 4 KiB (`Sv39` / `Sv48`).
- **User VA range**: `[user_lo, user_hi)` with `user_lo >= 0x1000` and `user_hi <= (1ULL << 38)` (Sv39) or `(1ULL << 47)` (Sv48).

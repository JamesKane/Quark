# 04. Bare-Metal HAL & Boot Architecture (`arch/`)

This document describes the boundary between `quark.core` and the bare-metal architecture layer across **ARM64**, **AMD64**, and **RV64**.

---

## 1. The `HwDevice` Concept & Shared Bare-Metal Glue (`arch/common/`)

`quark.core` touches hardware exclusively through the `HwDevice` C++26 concept (`src/core/hw.cppm`). On bare metal, `VirtHw` (`arch/common/virt_hw.cppm`) satisfies `HwDevice` over shared `.bss` infrastructure and delegates low-level operations to per-architecture C23/assembly HALs:

| Component | File | Responsibility |
|---|---|---|
| Static `.bss` pools | `arch/common/rt_bss.c` | 512 KiB kernel arena pool (`arch_bss_alloc`), 64 × 4 KiB physical frame pool (`arch_frame_*`), 64 × 4 KiB zeroed page-table pool (`arch_pt_alloc_page`), weak default HAL hooks |
| Register frames | `arch/common/thread_frames.cppm` | Static `.bss` table of per-thread `General`/`Float` register images with full write validation (`pc`/`sp`/`tls < user_hi`, AMD64 `rflags`, ARM64 `pstate` `NZCV`, RV64 `status`) |
| `W^X` ELF64 loader | `arch/common/elf_loader.cppm` | Zero-heap ELF64 validator and `PT_LOAD` segment parser rejecting `PF_W \| PF_X` and verifying `e_machine` (`EM_AARCH64`, `EM_X86_64`, `EM_RISCV`) |
| Hardware bridge | `arch/common/virt_hw.cppm` | Satisfies `HwDevice`: tracks per-domain mappings for `read_user`/`write_user` (enforcing `UserFault::NotMapped`/`NotPermitted`/`Device`), delegates MMU/timer/IPI/port/config ops to C HAL |
| Kernel entry & trap dispatch | `arch/common/main.cpp` | `extern "C" kmain`, C-ABI trap callbacks (`quark_arch_syscall`, `quark_arch_fault`, `quark_arch_timer_irq`), `BootInfo` setup, and user-mode init launch |

### Unified Virtual Address Layout
All three bare-metal targets place the user address space at `[0x0001_0000_0000, 0x0001_8000_0000)` (`4 GiB..6 GiB`), cleanly above kernel RAM and MMIO on every QEMU machine:
- `0x0001_0000_0000`: Read-only `BootInfo` page (mapped by `Kernel::boot`, handle closed, ceiling locked to `ReadOnly`).
- `0x0001_0001_0000`: User init text page (`ReadExec`, cloned from `ReadWrite` via `MEM_CLONE_COW` + `sync_instructions`).
- `0x0001_0002_0000`: User init stack page (`ReadWrite`, top at `0x0001_0002_1000`).

---

## 2. Per-Architecture HALs

### AArch64 (`arch/arm64/`)
- **Target:** `aarch64-unknown-none-elf`, QEMU `-machine virt -cpu cortex-a76`, linked at `0x40080000`, 512 KiB EL1 stack, `-mgeneral-regs-only`.
- **Boot (`boot.S`):** Enables FP/SIMD, brings up 39-bit identity EL1 MMU (`L1[0]` Device-nGnRnE, `L1[1]` Normal WB RAM), zeroes `.bss`, enters `kmain`.
- **MMU (`hal.c`):** Per-domain 3-level (`L1 -> L2 -> L3`, 4 KiB granule) `TTBR0_EL1` tables; copies EL1-only `L1[0..1]` (`UXN=1`, `AP[1]=0`) and maps user pages at `>= 0x8000_0000` with strict `W^X` (`ReadExec`: `AP_EL0_RO | PXN`, `UXN=0`; `ReadWrite`: `AP_EL0_RW | PXN | UXN`).
- **Traps & User Mode (`vectors.S`, `hal.c`):** 2 KiB-aligned `VBAR_EL1` vector table; `el0_sync_entry` dispatches `svc #0x510` (`EC=0x15`) to `quark_arch_syscall` and reflects foreign `svc` or data/instruction aborts to `quark_arch_fault`; `arch_enter_user` drops to EL0 via `eret`.
- **Devices:** PL011 UART (`0x09000000`), Generic Timer (`CNTPCT_EL0`/`CNTP_CVAL_EL0`/`CNTP_CTL_EL0`), PSCI power-off (`hvc #0`, `0x84000008`).

### AMD64 (`arch/amd64/`)
- **Target:** `x86_64-unknown-none-elf`, QEMU `-machine q35 -cpu max`, PVH `.note.Xen` direct boot at `0x00100000`, 512 KiB Ring-0 stack, `-mno-red-zone -mgeneral-regs-only`.
- **Boot (`boot.S`):** Initializes COM1 (`0x3F8`), sets up 1 GiB identity 2 MiB page tables, enables PAE + Long Mode (`EFER.LME`), far-jumps to 64-bit mode, zeroes `.bss`, enters `kmain`.
- **MMU (`hal.c`):** Enables `EFER.NXE` (bit 11) for hardware `W^X`; builds per-domain 4-level (`PML4 -> PDPT -> PD -> PT`, 4 KiB) `CR3` tables keeping `PDPT[0]` Ring-0-only (`U/S=0`) and mapping user pages at `>= 4 GiB` with `U/S=1` (`ReadExec`: `W=0, NX=0`; `ReadWrite`: `W=1, NX=1`).
- **Traps & User Mode (`vectors.S`, `hal.c`):** Installs 64-bit GDT (Kernel 0x08/0x10, User 0x1B/0x23, 64-bit TSS 0x28), IDT (`#UD`, `#GP`, `#PF`), and `STAR`/`LSTAR`/`FMASK` MSRs (`EFER.SCE`); `amd64_syscall_entry` switches to `amd64_kernel_rsp`, preserves `r8`/`r9`/`r10` and callee-saved GPRs, validates `rax == 0x5100_0000 | n`, and returns via `sysretq`; `arch_enter_user` enters Ring 3 via `sysretq`.
- **Devices:** COM1 (`0x3F8`), `rdtsc`, x86 I/O ports (`inb`/`inw`/`inl`, `outb`/`outw`/`outl`), PCI config mechanism #1 (`0xCF8`/`0xCFC`), q35/pc ACPI power-off (`0x604` / `0xB004`).

### RISC-V 64 (`arch/rv64/`)
- **Target:** `riscv64-unknown-none-elf` (`-march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany`), QEMU `-machine virt -bios none`, linked at `0x80000000`, 512 KiB M-mode stack.
- **Boot (`boot.S`):** Parks secondary harts (`mhartid != 0`), disables interrupts, zeroes `satp`, sets 16-byte-aligned stack, zeroes `.bss`, enters `kmain`.
- **MMU (`hal.c`):** Configures `pmpaddr0`/`pmpcfg0` (NAPOT R|W|X) so U-mode accesses are governed by Sv39; builds per-domain 3-level Sv39 (`L2 -> L1 -> L0`, 4 KiB) `satp` tables with strict `W^X` (`ReadExec`: `V|R|X|U|A|D`; `ReadWrite`: `V|R|W|U|A|D`). M-mode kernel accesses bypass `satp` completely.
- **Traps & User Mode (`vectors.S`, `hal.c`):** Installs `mtvec = rv64_trap_entry`; swaps user/kernel `sp` via `mscratch`, advances `mepc += 4` on U-mode `ecall` (`mcause == 8`), validates `a7 == 0x5100_0000 | n`, and returns via `mret`; `arch_enter_user` clears `mstatus.MPP` and enters U-mode via `mret`.
- **Devices:** NS16550A UART (`0x10000000`), CLINT `mtime` (`0x0200BFF8`, 10 MHz) & `mtimecmp` (`0x02004000`), SiFive Test Finisher power-off (`0x00100000 = 0x5555`).

---

## 3. Verification Matrix

Every bare-metal build is gated by:
1. **`CheckNoRuntimeBloat.cmake`** — Zero heap (`new`/`delete`/`malloc`), exception (`__cxa_throw`/`_Unwind_*`), RTTI (`_ZTI*`/`_ZTS*`), static-guard (`__cxa_guard_*`), or `.init_array` symbols in `kernel.elf`.
2. **`CheckKernelDiscipline.cmake`** — Zero `virtual`, `dynamic_cast`, `typeid`, `throw`, `try`, `catch`, or hosted STL includes in kernel C++26 sources.
3. **`ctest --preset {arm64,amd64,rv64}`** — Boots `kernel.elf` in QEMU, verifies `QUARK-ABI v1 sha256=...`, drops to real user mode (`EL0` / `Ring 3` / `U-mode`), executes 3 user-mode syscalls (`TIME_NOW`, `DEBUG_OP(MARK)`, `DEBUG_OP(FINISH, 0)`), asserts `check_invariants(): OK`, and verifies clean `Exit::Halt(0)` power-off.

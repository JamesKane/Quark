# 04. Bare-Metal HAL & Boot Architecture (`arch/`)

This document describes the boundary between `quark.core` and the bare-metal architecture layer across **ARM64**, **AMD64**, and **RV64**.

---

## 1. The `HwDevice` Concept & Shared Bare-Metal Code (`arch/common/`)

`quark.core` touches hardware exclusively through the `HwDevice` C++26 concept (`src/core/hw.cppm`). Early boot output uses the smaller `BootConsole` concept. `Kernel::boot` and `Kernel::entry` are templates over `HwDevice`, so each architecture supplies one concrete, non-virtual type in its `arch/<arch>/main.cpp`:

| Arch | `HwDevice` type | `static_assert` |
|---|---|---|
| ARM64 | `Arm64Hw` (3-level 4 KiB MMU, EL0 trap frames + FP/SIMD, `CNTVCT_EL0`) | `arch/arm64/main.cpp` |
| AMD64 | `Amd64Hw` (4-level 4 KiB paging, Ring-3 trap frames + `FXSAVE`, LAPIC) | `arch/amd64/main.cpp` |
| RV64 | `Rv64Hw` (Sv39 3-level 4 KiB MMU, U-mode trap frames + FP, Sstc) | `arch/rv64/main.cpp` |

Each type owns its per-domain page tables, per-thread trap frames (the `General`/`Float` register images served by `THREAD_READ_STATE`/`THREAD_WRITE_STATE`), user-memory access for the core (`read_user`/`write_user`), and timer, TLB-flush and I-cache primitives. The device-facing hooks (`function_control`, `io_map`, `io_block`, `io_invalidate`, `line_mask`, PCI config and port access) are **stubs** today: no real PCI or IOMMU driver exists yet.

Shared code:

| Component | File | Responsibility |
|---|---|---|
| Static arena backing | `arch/common/bare_metal_arenas.hpp` | `BareMetalArenaBacking<MaxDomains, MaxThreads, …, MaxFrames>`: a zero-initialized `constinit` struct of fixed `qstd::Array<Slot<…>>` members, instantiated once per arch as `g_arenas`. `init()` produces the `KernelArenas` handed to `Kernel::boot`. |
| Runtime helpers | `arch/common/bare_metal_runtime.hpp` | `static_assert`s tying ABI constants and wire-struct sizes to the values `user_smoke.S` hard-codes; `BareMetalConsole` (`BootConsole`); `write_hex64`; `record_smoke_mark` (turns `DEBUG_OP(MARK)` patterns into console stage lines); `boot_syscall_ok`; and `map_init_image_tracked`, which maps the init text and stack **through the kernel's own `MEM_CREATE`/`MEM_CLONE_COW`/`REGION_MAP` syscalls** so every user mapping is tracked in the core's region tree. |
| Kernel W^X | `arch/common/kernel_wx.hpp` | Arch-neutral builder and verifier for the kernel's own page tables (§3), with per-arch `Arm64KernelWxTraits`, `Amd64KernelWxTraits` and `Rv64KernelWxTraits`. It is unit-tested on the host by `tests/kernel_wx_tests.cpp`. |
| RV64 state-write validation | `arch/common/rv64_state_check.hpp` | `rv64_general_image_valid` and `rv64_fcsr_valid`, the normative rv64-abi.md §2 rules applied by `Rv64Hw::state_write`. It is unit-tested on the host by `tests/rv64_state_check_tests.cpp`. |
| Syscall trap decode | `arch/common/syscall_abi.hpp` | `decode_tagged_syscall` (amd64/rv64) and `decode_arm64_svc`, which split a trap into a Quark syscall or a `ForeignTrap`. It is unit-tested on the host by `tests/syscall_abi_tests.cpp`. |
| Fallback entry | `arch/common/main.cpp` | Minimal stub `HwDevice` that only exercises `Kernel::boot` + `Kernel::entry`. CMake uses it only when an arch has no `main.cpp` of its own; all three current arches do. |
| C runtime | `rt/string.c`, `rt/stack_protector.c` | Freestanding `mem*`/`str*` and `__stack_chk_*` |
| Per-arch C HAL | `arch/<arch>/hal.c` | Console output (`arch_console_write`) and power-off (`arch_poweroff`) only |

Static capacities are identical on all three arches: `kMaxDomains = 4`, `kMaxThreads = 8`, `kMaxFrames = 64` (a 256 KiB 4 KiB-aligned `.bss` physical page pool, `g_phys_pool`), and a page-table pool of 48 pages (arm64, rv64) or 64 pages (amd64).

### Kernel entry & run loop

There are no C-ABI trap callbacks into the core. Each arch's `kmain` owns the run loop:
1. Install the exception vectors (on amd64, the GDT/TSS/IDT via `amd64_init_cpu_tables`).
2. Build, verify and switch to the kernel W^X tables, then run the W^X fault probes (§3).
3. Initialize the timer and interrupt controller (arm64 GICv2; amd64 LAPIC calibration against the PIT; rv64 Sstc).
4. Call `Kernel::boot` and map the init image (`map_init_image_tracked`).
5. Loop on the returned `Exit`:
   - `ExitRun`: enter user mode with `arm64_enter_el0` / `amd64_enter_ring3` / `rv64_enter_umode`. The trap result comes back to the loop, which converts it to `EntrySyscall`, `EntryFault` or `EntryTimer` and calls `Kernel::entry`.
   - `ExitIdle`: wait for the timer interrupt, then deliver `EntryTimer`.
   - `ExitHalt`: verify the smoke-test conditions and power off.

Unexpected kernel-mode exceptions go to `arm64_el1_panic` / `amd64_ring0_panic` / `rv64_s_panic`, which print the syndrome registers and power off.

### Unified Virtual Address Layout

`BootConfig` (`src/core/records.cppm`) places the user window at `[0x0001_0000_0000, 0x0001_8000_0000)` (4 GiB..6 GiB) on all three targets, above kernel RAM and MMIO on every QEMU machine:
- `0x0001_0000_0000`: read-only `BootInfo` page (mapped by `Kernel::boot`, handle closed). Init finds its handles there (self, root region, root sched, boot lease manage and hold); the init thread's own handle sits in the root table between the root sched and the lease handles.
- `0x0001_0001_0000`: user init text page (`ReadExec`, cloned from `ReadWrite` via `MEM_CLONE_COW` + `sync_instructions`).
- `0x0001_0002_0000`: user init stack page (`ReadWrite`, top at `0x0001_0002_1000`).

Each arch also sets `BootConfig.user_va_limit` to its hardware limit: `1 << 39` on arm64 (`TCR_EL1.T0SZ = 25`), `1 << 47` on amd64, `1 << 38` on rv64 (Sv39). Register-image writes validate `pc`/`sp` against this limit. Boot additionally checks the configuration as the Swift reference does: the user range starts at or above one granule (address zero is never mappable) and ends at or below the limit (`INVALID`), is granule-aligned (`UNALIGNED`), holds the first thread's `pc` and `sp` (`INVALID`), and the CPU count is `1..=kMaxCpus` (`OUT_OF_RANGE`). `THREAD_CREATE` (`pc`, `sp`) and `THREAD_SET_TLS` (each present pointer) require addresses below the end of the user range.

---

## 2. Per-Architecture HALs

### AArch64 (`arch/arm64/`)
- **Target:** `aarch64-unknown-none-elf`, `-mgeneral-regs-only`. QEMU `-machine virt -cpu cortex-a76 -m 128M`. Linked at `0x40100000` (QEMU places its device tree at RAM base, below the image), with a 512 KiB EL1 stack above a 4 KiB unmapped guard page.
- **Boot (`boot.S`):** Enables FP/SIMD and brings up a temporary 39-bit identity MMU (`L1[0]` Device MMIO `PXN|UXN`, `L1[1]` kernel RAM `UXN`, both EL1-only), zeroes `.bss`, and enters `kmain`, which immediately switches to the strict W^X kernel tables and enables `SCTLR_EL1.WXN` (`arm64_switch_kernel_ttbr0_and_wxn`).
- **User MMU (`Arm64Hw`):** Per-domain 3-level (`L1 -> L2 -> L3`, 4 KiB) `TTBR0_EL1` tables tagged with an ASID (domain index + 1) and non-global (`nG`) user pages. User PTEs always set `PXN`. `ReadOnly` = `AP_EL0_RO | UXN`, `ReadWrite` = `AP_EL0_RW | UXN`, `ReadExec` = `AP_EL0_RO` with `UXN = 0`.
- **Traps & User Mode (`vectors.S`):** 2 KiB-aligned `VBAR_EL1` table. `arm64_enter_el0` saves EL1 callee-saved state, switches `TTBR0_EL1`, restores EL0 GPRs, FP/SIMD (`v0`–`v31`, `fpcr`, `fpsr`) and system registers, and `eret`s. `svc #0x510` (`EC = 0x15`) returns as a syscall with the number taken from `x16`; any other `svc` immediate is reflected as `ForeignTrap` (`code = ESR`). See [03 §1.1](03-wire-abi-and-tooling.md#11-bare-metal-conformance-status). Other exceptions are decoded into `FaultInfo`: aborts → `MemoryAccess`; `EC` `0x30`/`0x32`/`0x34`/`0x3C` → `Breakpoint`; trapped FP → `Arithmetic`; everything else → `IllegalInstruction`.
- **Devices:** PL011 UART (`0x0900_0000`); GICv2 (`GICD 0x0800_0000`, `GICC 0x0801_0000`) with the virtual timer on PPI 27 (`CNTV`, `CNTVCT_EL0`); PSCI `SYSTEM_OFF` via `hvc #0`.
- **SMP (K2):** CPUs 1..7 are started with PSCI `CPU_ON` until it knows no more (QEMU virt numbers them in `MPIDR` affinity 0; a real board's would come from its device tree or MADT). Each has a 128 KiB stack above a guard page. `arch/common/smp.hpp`'s one ticket lock covers every `Kernel::entry` and what the HAL reads from it; a CPU drops it only to run user code or to sleep. `notify` is SGI 0, delivered as `EntryCrossCpu`. A CPU runs from a private copy of the thread's trap frame, written back only if the thread still exists. `space_retire` first waits for every CPU in user mode on that space to leave it; unmaps rely on the broadcast `tlbi …is`.

### AMD64 (`arch/amd64/`)
- **Target:** `x86_64-unknown-none-elf`, `-mno-red-zone -mgeneral-regs-only`. QEMU `-machine q35 -cpu max -m 128M`. PVH direct boot (`.note.Xen`) at `0x00100000`, with a 512 KiB Ring-0 stack above a 4 KiB guard page.
- **SMP (K2):** the boot CPU sends INIT-SIPI-SIPI to all others; they number themselves as they arrive, so no ACPI table is read, and any past the eighth halt. The trampoline borrows the page at `0x8000` and puts its contents back. Each CPU has its own GDT, TSS, guarded IST and kernel stacks. IPIs use vector 240. The lock and trap-frame copy are as on arm64. TLB flushes and `space_retire` interrupt the other CPUs and wait until they have left Ring 3 and flushed.
- **Boot (`boot.S`):** Initializes COM1 (`0x3F8`, 115200 8N1). Builds temporary page tables: 1 GiB of 2 MiB global kernel pages, plus the LAPIC MMIO page `NX`. Enables `CR4.PAE|PGE|OSFXSR|OSXMMEXCPT`, `EFER.SCE|LME|NXE`, and `CR0.PG|WP`. Enables SMEP, SMAP and UMIP when CPUID reports them. Zeroes `.bss` and enters `kmain`, which switches to the strict W^X kernel tables (`amd64_switch_kernel_cr3`).
- **User MMU (`Amd64Hw`):** Per-domain 4-level (`PML4 -> PDPT -> PD -> PT`, 4 KiB) `CR3` tables. Kernel `PDPT` slots for RAM (`0`) and LAPIC MMIO (`3`) are reserved and never user-accessible. `ReadOnly` = `U|NX`, `ReadWrite` = `U|W|NX`, `ReadExec` = `U` (no `W`, no `NX`).
- **Descriptor tables (`vectors.S`, `amd64_init_cpu_tables`):** GDT with kernel CS `0x08`, kernel DS `0x10`, user DS `0x23`, user CS `0x2B`, and a 64-bit TSS at `0x30`. IST1–3 (4 KiB stacks, each above an unmapped guard page) serve NMI, `#DF` and `#MC`, which always panic. The IDT covers vectors 0–31 plus the LAPIC timer (32); the `#BP` gate has DPL 3 so Ring-3 `int3` delivers `Breakpoint`. The legacy 8259 PIC is remapped to `0xE0`–`0xEF` and masked.
- **Traps & User Mode:** `STAR`/`LSTAR`/`SFMASK`. `SFMASK` clears `TF|IF|DF|IOPL|NT|AC` on `syscall`. `amd64_syscall_entry` saves the user state into the active trap frame (the run loop requires `rax = 0x5100_0000 | n` and reflects any other value as `ForeignTrap` with `code = rax`; see [03 §1.1](03-wire-abi-and-tooling.md#11-bare-metal-conformance-status)), restores the kernel W^X `CR3`, and returns to the run loop. User mode is always (re-)entered through `amd64_enter_ring3` with `iretq`, avoiding non-canonical `SYSRET` hazards; it loads `IA32_FS_BASE`/`IA32_GS_BASE` from the frame's `fs_base`/`gs_base` (`THREAD_SET_TLS` `tls0`/`tls1`). `#PF` and `#AC` → `MemoryAccess`, `#DB`/`#BP` → `Breakpoint`, `#DE`/`#MF`/`#XM` → `Arithmetic`, other exceptions → `IllegalInstruction`. The `General` image's `rflags` is masked to `kUserRflagsMask = 0x08D5` with `IF` forced on.
- **Devices:** COM1, LAPIC one-shot timer on vector 32 with TSC and LAPIC calibrated against PIT channel 2, `rdtsc` clock, and ACPI power-off (`0x604`, then `0xB004`).

### RISC-V 64 (`arch/rv64/`)
- **Target:** `riscv64-unknown-none-elf` (`-march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany`). QEMU `-machine virt -cpu rv64,sstc=on -m 128M -bios none`. Linked at `0x80000000`, with a 512 KiB stack above a 4 KiB guard page.
- **SMP (K2):** harts 1..7 report themselves from the park loop and are released with an IPI; QEMU virt boots with no SBI, so there is no HSM. IPIs are CLINT software interrupts that a small M-mode handler turns into `SSIP`. `tp` holds the hart ID. The lock, trap-frame copy and guard-paged stacks are as on arm64. `sfence.vma` and `fence.i` are local, so every flush, map and `sync_instructions` interrupts the other harts and waits for each to flush; one spinning on the lock answers from the spin.
- **Boot (`boot.S`, M-mode → S-mode):** The only M-mode code is a short boot shim that does not stay resident:
  - configures `PMP` entry 0 (TOR, RWX over all physical memory) so S/U-mode access is governed by Sv39;
  - delegates synchronous exceptions and supervisor interrupts to S-mode;
  - enables `time` CSR reads and Sstc (`menvcfg.STCE`);
  - sets up the stack and zeroes `.bss`;
  - drops to **S-mode** with `mret`.

  In S-mode it installs an early `stvec`, denies U-mode counter access, enables a temporary Sv39 identity map, and enters `kmain`, which switches to the strict W^X kernel root (`rv64_switch_kernel_satp`). An unexpected early trap powers off with code 2.
- **User MMU (`Rv64Hw`):** Per-domain Sv39 (`L2 -> L1 -> L0`, 4 KiB) `satp` tables. `ReadOnly` = `U|R`, `ReadWrite` = `U|R|W|D`, `ReadExec` = `U|R|X`; `None` keeps a `U = 0` leaf so `protect` preserves the physical address.
- **Traps & User Mode (`vectors.S`):** The S-mode kernel runs with `stvec` in Direct mode. `rv64_enter_umode` saves S-mode callee-saved state, sets `sscratch` to the kernel `sp`, switches `satp`, restores U-mode FP, GPRs and `sepc`, derives `sstatus` from the live CSR (`SPP = U`, `SIE`/`SUM`/`MXR` clear, `SPIE` and `FS` set; the frame's saved `sstatus` is never loaded), and `sret`s. `THREAD_WRITE_STATE` validates images with `arch/common/rv64_state_check.hpp` and rejects violations rather than repairing them ([rv64-abi.md §2](rv64-abi.md#write-validation)). The trap vector swaps `sp` with `sscratch`; a zero `sscratch` means the trap came from S-mode and panics. U-mode `ecall` (`scause = 8`) advances `sepc` by 4 and returns as a syscall if `a7 = 0x5100_0000 | n`; any other `a7` is reflected as `ForeignTrap` with `code = a7` (see [03 §1.1](03-wire-abi-and-tooling.md#11-bare-metal-conformance-status)). `scause` decodes to `MemoryAccess` (access faults and page faults), `Breakpoint` (`ebreak`) or `IllegalInstruction`.
- **Devices:** NS16550A UART (`0x1000_0000`), `rdtime` clock and Sstc `stimecmp` timer (10 MHz timebase, 100 ns/tick), and SiFive Test Finisher power-off (`0x0010_0000`).

---

## 3. Kernel W^X

`arch/common/kernel_wx.hpp` builds the kernel's own page tables at 4 KiB granularity for the first 8 MiB of RAM (`kWxFine2mCount = 4` × 2 MiB) and 2 MiB blocks above that, up to a 128 MiB RAM cap (`kWxDefaultRamBytes`, matching QEMU `-m 128M`). Each page is classified (`classify_kernel_page`) by the linker-script symbols:
- `.text` is read-execute.
- `.rodata` is read-only, no-execute.
- `.data`/`.bss` are read-write, no-execute.
- `.bss.ro_after_init`, which holds the kernel's root page-table pointers, becomes read-only after init.
- Guard pages are left unmapped: the kernel stack guard on all arches, plus the IST guards and the NULL page on amd64, whose RAM starts at physical address 0.

Every `link.ld` `ASSERT`s 4 KiB alignment of these boundaries and that the image fits inside the fine-grained 8 MiB window.

`validate_kernel_wx_layout` checks the layout, and the per-arch `verify_*` routines re-walk the built tables before the switch. After switching, each arch runs live hardware fault probes and requires them to fault:
- a write to `.rodata`;
- executing a `ret` placed in `.data`;
- a write to `.bss.ro_after_init`;
- a read of a guard page;
- on arm64 only, executing from a user-writable page, which `SCTLR_EL1.WXN` must block.

Boot prints `KERNEL W^X OK` and `KERNEL W^X PROBE OK` (each prefixed with the arch name).

---

## 4. Verification Matrix

Every bare-metal build is gated by:
1. **`CheckNoRuntimeBloat.cmake`:** no heap, exception, RTTI, vtable, static-guard or `atexit` symbols, and no `.init_array`/`.fini_array`/`.ctors`/`.dtors` sections, in `kernel.elf`.
2. **`CheckKernelDiscipline.cmake`:** no `virtual`, `dynamic_cast`, `typeid`, `throw` or `catch` tokens and no hosted STL includes in the kernel's C++ sources.
3. **`ctest --preset {arm64,amd64,rv64}`:** boots `kernel.elf` in QEMU and requires, in order:
   - `KERNEL W^X OK` and `KERNEL W^X PROBE OK`;
   - five user-mode stage marks, all delivered by `DEBUG_OP(MARK)` from `user_smoke.S` in EL0 / Ring 3 / U-mode: `MARK 0x1337/0xCAFE`, `MARK IPC`, `MARK ASID+FP`, `MARK FAULT` (a demand-paged write fault, resolved with `FAULT_RESOLVE(Resume)`, then a legacy untagged trap reflected as `ForeignTrap` and resolved with `FAULT_RESOLVE(EmulateReturn)`), `MARK TIMER`;
   - the user-mode `OK` line, which `kmain` prints only after `ExitHalt{0}` from `DEBUG_OP(FINISH, 0)` with all five marks seen, at least one user-mode and one idle timer IRQ, and `check_invariants()` passing;
   - `QUARK-ABI v1 sha256=...` and `QUARK-CPP26 v1 toolchain smoke: BOOT OK`.

   Any `FAIL` line or `UNEXPECTED EXCEPTION` fails the test.

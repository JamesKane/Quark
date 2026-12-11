// SPDX-License-Identifier: BSD-2-Clause
    .section .text.boot, "ax"
    .global _start
    .type _start, %function
_start:
    csrr t0, mhartid
    bnez t0, .Lhart_park
    li   tp, 0                 // tp holds the hart ID in S-mode
    mv   s1, a1                // Preserve firmware/QEMU DTB physical address across boot setup

    csrw mie, zero
    csrw mip, zero
    csrw satp, zero
    la   t0, .Learly_trap
    csrw mtvec, t0             // Power off immediately on any unexpected M-mode trap

    // Configure PMP entry 0 (TOR all of physical address space, RWX) so S/U-mode can execute
    li   t0, -1
    srli t0, t0, 10
    csrw pmpaddr0, t0
    li   t0, 0x0F              // A=TOR (0x08) | X (0x04) | W (0x02) | R (0x01)
    csrw pmpcfg0, t0

    // Delegate synchronous exceptions and supervisor interrupts to S-mode
    li   t0, 0xB1FF            // Inst/Load/Store faults, illegal, brk, U-ecall, page faults
    csrw medeleg, t0
    li   t0, 0x0222            // SSIP (1) | STIP (5) | SEIP (9)
    csrw mideleg, t0

    // Allow S-mode to read time CSR; enable Sstc (menvcfg.STCE = bit 63) for stimecmp
    li   t0, (1 << 1)
    csrw mcounteren, t0
    li   t0, 1
    slli t0, t0, 63
    csrw 0x30A, t0             // menvcfg = STCE

    // Set up stack & clear .bss while still in M-mode
    la   sp, __stack_top
    la   t0, __bss_start
    la   t1, __bss_end
1:
    bgeu t0, t1, 2f
    sd   zero, 0(t0)
    addi t0, t0, 8
    j    1b
2:
    // K2: another hart's IPI is a machine software interrupt, forwarded to S-mode below.
    la   t0, rv64_msave
    csrw mscratch, t0
    la   t0, rv64_mtrap
    csrw mtvec, t0
    li   t0, (1 << 3)          // MSIE
    csrs mie, t0
    // Drop from M-mode to S-mode: MPP=01 (S-mode), FS=01 (Initial), MIE=0
    li   t0, (1 << 11) | (1 << 13)
    csrw mstatus, t0
    la   t0, .Ls_mode_entry
    csrw mepc, t0
    mret

.Ls_mode_entry:
    // Now running in S-mode! Install early stvec before touching MMU/kmain.
    la   t0, .Learly_trap
    csrw stvec, t0
    // Deny U-mode direct counter access (use TimeNow syscall) & clear sscratch/sie
    csrw scounteren, zero
    csrw sscratch, zero
    csrw sie, zero

    // Enable Sv39 kernel identity map (boot_l2_table, ASID 0)
    la   t0, boot_l2_table
    srli t0, t0, 12
    li   t1, 8                 // MODE = Sv39
    slli t1, t1, 60
    or   t0, t0, t1
    csrw satp, t0
    sfence.vma zero, zero

    mv   a0, s1
    call kmain

// K2: harts 1..7 report themselves, then sleep until the primary releases them with an IPI.
.Lhart_park:
    csrr s2, mhartid
    li   t0, 8
    bgeu s2, t0, .Lhart_stop
    csrw mie, zero
    csrw satp, zero
    la   t0, .Learly_trap
    csrw mtvec, t0
    li   t0, (1 << 3)          // MSIE: wakes wfi, never taken in M-mode while mstatus.MIE=0
    csrw mie, t0
    la   t0, rv64_hart_present
    add  t0, t0, s2
    li   t1, 1
    sb   t1, 0(t0)
    la   t0, rv64_hart_release
1:
    wfi
    lw   t1, 0(t0)
    beqz t1, 1b
    fence r, rw
    li   t0, 0x02000000        // CLINT msip
    slli t1, s2, 2
    add  t0, t0, t1
    sw   zero, 0(t0)

    // The primary's M-mode setup, for this hart.
    li   t0, -1
    srli t0, t0, 10
    csrw pmpaddr0, t0
    li   t0, 0x0F
    csrw pmpcfg0, t0
    li   t0, 0xB1FF
    csrw medeleg, t0
    li   t0, 0x0222
    csrw mideleg, t0
    li   t0, (1 << 1)
    csrw mcounteren, t0
    li   t0, 1
    slli t0, t0, 63
    csrw 0x30A, t0
    la   t0, rv64_secondary_sp
    slli t1, s2, 3
    add  t0, t0, t1
    ld   sp, 0(t0)
    mv   tp, s2
    la   t0, rv64_msave
    slli t1, s2, 4
    add  t0, t0, t1
    csrw mscratch, t0
    la   t0, rv64_mtrap
    csrw mtvec, t0
    li   t0, (1 << 11) | (1 << 13)
    csrw mstatus, t0
    la   t0, .Lsecondary_s
    csrw mepc, t0
    mret

.Lsecondary_s:
    la   t0, .Learly_trap
    csrw stvec, t0
    csrw scounteren, zero
    csrw sscratch, zero
    csrw sie, zero
    la   t0, boot_l2_table
    srli t0, t0, 12
    li   t1, 8
    slli t1, t1, 60
    or   t0, t0, t1
    csrw satp, t0
    sfence.vma zero, zero
    mv   a0, tp
    call kmain_secondary

.Lhart_stop:
    wfi
    j    .Lhart_stop

// The only M-mode trap that returns: turn another hart's CLINT software interrupt into SSIP.
    .balign 4
rv64_mtrap:
    csrrw t0, mscratch, t0     // t0 = this hart's two-word save area
    sd   t1, 0(t0)
    sd   t2, 8(t0)
    csrr t1, mcause
    li   t2, -1
    slli t2, t2, 63
    addi t2, t2, 3             // interrupt, machine software
    bne  t1, t2, .Learly_trap
    csrr t1, mhartid
    slli t1, t1, 2
    li   t2, 0x02000000
    add  t1, t1, t2
    sw   zero, 0(t1)
    csrsi mip, 2               // SSIP
    ld   t1, 0(t0)
    ld   t2, 8(t0)
    csrrw t0, mscratch, t0
    mret

    .balign 4
.Learly_trap:
    // Unexpected early M-mode or S-mode trap: power off via SiFive Test Finisher (code=2)
    li   t0, 0x00100000
    li   t1, 0x00023333
    sw   t1, 0(t0)
1:
    wfi
    j    1b
    .size _start, . - _start

// ---------------------------------------------------------------------------
// Sv39 Kernel Root Page Table (4 KiB aligned, 1 GiB megapages, U=0, G=1)
//   vpn2[0] (0x0000_0000..0x3FFF_FFFF): MMIO (UART, SiFive Test, CLINT) RW
//   vpn2[2] (0x8000_0000..0xBFFF_FFFF): Kernel RAM RWX
// ---------------------------------------------------------------------------
// Written before .bss is cleared, or while it is being cleared: must not live there.
    .section .data, "aw"
    .balign 8
    .global rv64_hart_present
rv64_hart_present:
    .zero 8
    .global rv64_hart_release
rv64_hart_release:
    .word 0

    .section .bss, "aw", @nobits
    .balign 8
rv64_msave:
    .zero 8 * 16

    .section .rodata.boot_pt, "a"
    .balign 4096
    .global boot_l2_table
boot_l2_table:
    .quad 0x00000000000000E7   // vpn2[0]: pa=0x0000_0000, D|A|G|W|R|V (U=0, X=0)
    .quad 0
    .quad 0x00000000200000EF   // vpn2[2]: pa=0x8000_0000, D|A|G|X|W|R|V (U=0)
    .fill 509, 8, 0

// SPDX-License-Identifier: BSD-2-Clause
    .section .text.boot, "ax"
    .global _start
    .type _start, %function
_start:
    csrr t0, mhartid
    bnez t0, .Lhart_park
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

.Lhart_park:
    wfi
    j    .Lhart_park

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
    .section .rodata.boot_pt, "a"
    .balign 4096
    .global boot_l2_table
boot_l2_table:
    .quad 0x00000000000000E7   // vpn2[0]: pa=0x0000_0000, D|A|G|W|R|V (U=0, X=0)
    .quad 0
    .quad 0x00000000200000EF   // vpn2[2]: pa=0x8000_0000, D|A|G|X|W|R|V (U=0)
    .fill 509, 8, 0

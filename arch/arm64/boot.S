    .section .text.boot, "ax"
    .global _start
    .type _start, %function
_start:
    mov  x19, x0               // Preserve firmware/QEMU DTB pointer across boot setup
    mrs  x0, cpacr_el1
    orr  x0, x0, #(3 << 20)
    msr  cpacr_el1, x0
    isb

    movz x0, #0xFF00
    msr  mair_el1, x0

    movz x0, #0x3519
    movk x0, #0x0080, lsl #16
    movk x0, #0x0002, lsl #32
    msr  tcr_el1, x0

    adrp x0, boot_l1_table
    add  x0, x0, :lo12:boot_l1_table
    msr  ttbr0_el1, x0
    isb
    tlbi vmalle1
    dsb  ish
    isb

    // Write full SCTLR_EL1 (RES1 bits + M|C|I|SA|SA0; A=0, UMA=0, nTWI=0, nTWE=0, WXN=0)
    movz x0, #0x181D
    movk x0, #0x30D0, lsl #16
    msr  sctlr_el1, x0
    isb

    adrp x0, __stack_top
    add  x0, x0, :lo12:__stack_top
    mov  sp, x0

    adrp x1, __bss_start
    add  x1, x1, :lo12:__bss_start
    adrp x2, __bss_end
    add  x2, x2, :lo12:__bss_end
1:
    cmp  x1, x2
    b.hs 2f
    str  xzr, [x1], #8
    b    1b
2:
    mov  x0, x19
    bl   kmain
3:
    wfi
    b    3b
    .size _start, . - _start

// K2: PSCI CPU_ON lands here with the MMU off and the CPU index in x0. Same translation setup as
// the primary, on the boot tables, then the primary's stack choice.
    .section .text.boot, "ax"
    .global arm64_secondary_entry
    .type arm64_secondary_entry, %function
arm64_secondary_entry:
    mov  x19, x0
    msr  daifset, #0xf
    mrs  x0, cpacr_el1
    orr  x0, x0, #(3 << 20)
    msr  cpacr_el1, x0
    isb
    movz x0, #0xFF00
    msr  mair_el1, x0
    movz x0, #0x3519
    movk x0, #0x0080, lsl #16
    movk x0, #0x0002, lsl #32
    msr  tcr_el1, x0
    adrp x0, boot_l1_table
    add  x0, x0, :lo12:boot_l1_table
    msr  ttbr0_el1, x0
    isb
    tlbi vmalle1
    dsb  ish
    isb
    movz x0, #0x181D
    movk x0, #0x30D0, lsl #16
    msr  sctlr_el1, x0
    isb
    adrp x1, arm64_secondary_sp
    add  x1, x1, :lo12:arm64_secondary_sp
    ldr  x1, [x1, x19, lsl #3]
    mov  sp, x1
    mov  x0, x19
    bl   kmain_secondary
1:
    wfi
    b    1b
    .size arm64_secondary_entry, . - arm64_secondary_entry

    .section .rodata.boot_pt, "a"
    .balign 4096
    .global boot_l1_table
boot_l1_table:
    .quad 0x0060000000000401   // 0x0000_0000..0x3FFF_FFFF: Device MMIO, PXN|UXN, EL1-only
    .quad 0x0040000040000705   // 0x4000_0000..0x7FFF_FFFF: Kernel RAM, UXN, EL1-only
    .fill 510, 8, 0

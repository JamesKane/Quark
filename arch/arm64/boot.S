    .section .text.boot, "ax"
    .global _start
    .type _start, %function
_start:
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

    mrs  x0, sctlr_el1
    orr  x0, x0, #(1 << 0)
    orr  x0, x0, #(1 << 2)
    orr  x0, x0, #(1 << 12)
    bic  x0, x0, #(1 << 1)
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
    bl   kmain
3:
    wfi
    b    3b
    .size _start, . - _start

    .section .rodata.boot_pt, "a"
    .balign 4096
    .global boot_l1_table
boot_l1_table:
    .quad 0x0000000000000401
    .quad 0x0000000040000705
    .fill 510, 8, 0

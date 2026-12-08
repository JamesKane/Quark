    .section .text.boot, "ax"
    .global _start
    .type _start, @function
_start:
    csrr t0, mhartid
    bnez t0, .Lpark

    csrw mie, zero
    csrw mip, zero
    csrw satp, zero

    la   sp, __stack_top

    la   t0, __bss_start
    la   t1, __bss_end
1:
    bgeu t0, t1, 2f
    sd   zero, 0(t0)
    addi t0, t0, 8
    j    1b
2:
    call kmain

.Lpark:
    wfi
    j    .Lpark
    .size _start, . - _start

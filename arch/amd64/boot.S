    .section .note.Xen, "a", @note
    .balign 4
    .long 4
    .long 4
    .long 18
    .asciz "Xen"
    .balign 4
    .long _start

    .section .text.boot, "ax"
    .code32
    .global _start
    .type _start, @function
_start:
    cli
    cld

    movw $0x3F9, %dx
    xorl %eax, %eax
    outb %al, %dx
    movw $0x3FB, %dx
    movb $0x80, %al
    outb %al, %dx
    movw $0x3F8, %dx
    movb $0x01, %al
    outb %al, %dx
    movw $0x3F9, %dx
    xorl %eax, %eax
    outb %al, %dx
    movw $0x3FB, %dx
    movb $0x03, %al
    outb %al, %dx
    movw $0x3FA, %dx
    movb $0xC7, %al
    outb %al, %dx
    movw $0x3FC, %dx
    movb $0x0B, %al
    outb %al, %dx

    movl $boot_pml4, %edi
    xorl %eax, %eax
    movl $(4096 * 3 / 4), %ecx
    rep stosl

    movl $boot_pdpt, %eax
    orl  $0x03, %eax
    movl %eax, boot_pml4

    movl $boot_pd, %eax
    orl  $0x03, %eax
    movl %eax, boot_pdpt

    movl $boot_pd, %edi
    movl $0x00000083, %eax
    movl $512, %ecx
1:
    movl %eax, (%edi)
    movl $0, 4(%edi)
    addl $0x00200000, %eax
    addl $8, %edi
    decl %ecx
    jnz  1b

    movl %cr4, %eax
    orl  $(1 << 5), %eax
    movl %eax, %cr4

    movl $boot_pml4, %eax
    movl %eax, %cr3

    movl $0xC0000080, %ecx
    rdmsr
    orl  $(1 << 8), %eax
    wrmsr

    movl %cr0, %eax
    orl  $((1 << 31) | (1 << 0)), %eax
    movl %eax, %cr0

    lgdt gdt_ptr
    ljmp $0x08, $_start64
    .size _start, . - _start

    .code64
    .type _start64, @function
_start64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss

    movq $__bss_start, %rdi
    movq $__bss_end, %rcx
    subq %rdi, %rcx
    shrq $3, %rcx
    xorq %rax, %rax
    rep stosq

    movq $__stack_top, %rsp
    andq $-16, %rsp
    xorq %rbp, %rbp
    call kmain

2:
    cli
    hlt
    jmp  2b
    .size _start64, . - _start64

    .section .rodata.boot_gdt, "a"
    .balign 16
gdt_table:
    .quad 0x0000000000000000
    .quad 0x00AF9A000000FFFF
    .quad 0x00CF92000000FFFF
gdt_end:

gdt_ptr:
    .word gdt_end - gdt_table - 1
    .quad gdt_table

    .section .bss.boot_pt, "aw", @nobits
    .balign 4096
    .global boot_pml4
boot_pml4:
    .skip 4096
    .global boot_pdpt
boot_pdpt:
    .skip 4096
boot_pd:
    .skip 4096

// SPDX-License-Identifier: BSD-2-Clause
    .section .note.Xen, "a", @note
    .balign 4
    .long 4
    .long 4
    .long 18
    .asciz "Xen"
    .balign 4
    .long _start

    .section .note.QuarkUefi, "a", @note
    .balign 4
    .long 10
    .long 8
    .long 0x51554546
    .asciz "QUARKUEFI"
    .balign 4
    .quad _start_uefi

    .section .text.boot, "ax"
    .code32
    .global _start
    .type _start, %function
_start:
    cli
    cld

    // Initialize COM1 (0x3F8) 115200 8N1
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
    movw $0x3FC, %dx
    movb $0x0B, %al
    outb %al, %dx

    // Zero boot_pml4, boot_pdpt, boot_pd, boot_pd_mmio (4 pages = 16 KiB)
    movl $boot_pml4, %edi
    xorl %eax, %eax
    movl $(4096 * 4 / 4), %ecx
    rep stosl

    // boot_pml4[0] -> boot_pdpt (P | W, U=0)
    movl $boot_pdpt, %eax
    orl  $0x03, %eax
    movl %eax, boot_pml4

    // boot_pdpt[0] -> boot_pd (0..1 GiB kernel RAM identity map, P | W, U=0)
    movl $boot_pd, %eax
    orl  $0x03, %eax
    movl %eax, boot_pdpt

    // boot_pdpt[3] -> boot_pd_mmio (3..4 GiB MMIO, maps Local APIC 0xFEE0_0000, U=0)
    movl $boot_pd_mmio, %eax
    orl  $0x03, %eax
    movl %eax, boot_pdpt + 24

    // Fill boot_pd[0..511]: 2 MiB global kernel pages (P|W|PS|G = 0x183, U=0)
    movl $boot_pd, %edi
    movl $0x00000183, %eax
    movl $512, %ecx
1:
    movl %eax, (%edi)
    movl $0, 4(%edi)
    addl $0x00200000, %eax
    addl $8, %edi
    decl %ecx
    jnz  1b

    // Map IOAPIC MMIO 2 MiB page at 0xFEC0_0000 (boot_pd_mmio[502]) and
    // Local APIC MMIO 2 MiB page at 0xFEE0_0000 (boot_pd_mmio[503]):
    // P|W|PWT|PCD|PS|G (0x19B) + NX (bit 63 = 0x80000000 in upper dword), U=0
    movl $(boot_pd_mmio + 502 * 8), %edi
    movl $0xFEC0019B, (%edi)
    movl $0x80000000, 4(%edi)
    movl $(boot_pd_mmio + 503 * 8), %edi
    movl $0xFEE0019B, (%edi)
    movl $0x80000000, 4(%edi)

    // CR4: PAE (5) | PGE (7) | OSFXSR (9) | OSXMMEXCPT (10)
    movl %cr4, %eax
    orl  $((1 << 5) | (1 << 7) | (1 << 9) | (1 << 10)), %eax
    movl %eax, %cr4

    movl $boot_pml4, %eax
    movl %eax, %cr3

    // EFER: SCE (0) | LME (8) | NXE (11)
    movl $0xC0000080, %ecx
    rdmsr
    orl  $((1 << 0) | (1 << 8) | (1 << 11)), %eax
    wrmsr

    // CR0: PE (0) | MP (1) | ET (4) | NE (5) | WP (16) | PG (31); clear EM (2) & TS (3)
    movl %cr0, %eax
    orl  $((1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 31)), %eax
    andl $(~((1 << 2) | (1 << 3))), %eax
    movl %eax, %cr0

    lgdt boot_gdt_ptr
    ljmp $0x08, $_start64
    .size _start, . - _start

    .code64
    .type _start64, %function
_start64:
    movl %ebx, %r12d                  // Preserve PVH hvm_start_info* (zero-extended into r12)
    xorl %r13d, %r13d                 // not a UEFI entry
    jmp  _start64_common
    .size _start64, . - _start64

    // 64-bit Long Mode entry for UEFI bootloader (athboot.efi): rdi = AthanorUefiHandoff PA.
    .global _start_uefi
    .type _start_uefi, %function
_start_uefi:
    cli
    cld
    movq %rdi, %r12
    movl $1, %r13d                    // UEFI entry (kmain's second argument)

    // Initialize COM1 (0x3F8) 115200 8N1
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
    movw $0x3FC, %dx
    movb $0x0B, %al
    outb %al, %dx

    // Zero boot_pml4, boot_pdpt, boot_pd, boot_pd_mmio (4 pages = 16 KiB)
    leaq boot_pml4(%rip), %rdi
    xorq %rax, %rax
    movq $(4096 * 4 / 8), %rcx
    rep stosq

    // boot_pml4[0] -> boot_pdpt (P | W, U=0)
    leaq boot_pdpt(%rip), %rax
    orq  $0x03, %rax
    movq %rax, boot_pml4(%rip)

    // boot_pdpt[0] -> boot_pd (0..1 GiB kernel RAM identity map, P | W, U=0)
    leaq boot_pd(%rip), %rax
    orq  $0x03, %rax
    movq %rax, boot_pdpt(%rip)

    // boot_pdpt[3] -> boot_pd_mmio (3..4 GiB MMIO, maps IOAPIC & Local APIC, U=0)
    leaq boot_pd_mmio(%rip), %rax
    orq  $0x03, %rax
    movq %rax, boot_pdpt+24(%rip)

    // Fill boot_pd[0..511]: 2 MiB global kernel pages (P|W|PS|G = 0x183, U=0)
    leaq boot_pd(%rip), %rdi
    movq $0x00000183, %rax
    movl $512, %ecx
1:
    movq %rax, (%rdi)
    addq $0x00200000, %rax
    addq $8, %rdi
    decl %ecx
    jnz  1b

    // Map IOAPIC (0xFEC0_0000, slot 502) and Local APIC (0xFEE0_0000, slot 503): P|W|PWT|PCD|PS|G|NX
    leaq boot_pd_mmio(%rip), %rdi
    movq $0x80000000FEC0019B, %rax
    movq %rax, (502 * 8)(%rdi)
    movq $0x80000000FEE0019B, %rax
    movq %rax, (503 * 8)(%rdi)

    // Ensure EFER.SCE|LME|NXE, CR4.PAE|PGE|OSFXSR|OSXMMEXCPT, CR0.PE|MP|ET|NE|WP|PG
    movl $0xC0000080, %ecx
    rdmsr
    orl  $((1 << 0) | (1 << 8) | (1 << 11)), %eax
    wrmsr

    movq %cr4, %rax
    orq  $((1 << 5) | (1 << 7) | (1 << 9) | (1 << 10)), %rax
    movq %rax, %cr4

    movq %cr0, %rax
    movl $((1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 31)), %ecx
    orq  %rcx, %rax
    andq $(~((1 << 2) | (1 << 3))), %rax
    movq %rax, %cr0

    // Switch to Quark's identity page tables, kernel stack, and boot GDT
    leaq boot_pml4(%rip), %rax
    movq %rax, %cr3
    leaq __stack_top(%rip), %rsp
    andq $-16, %rsp
    lgdt boot_gdt_ptr(%rip)
    pushq $0x08
    leaq _start64_common(%rip), %rax
    pushq %rax
    lretq
    .size _start_uefi, . - _start_uefi

    .type _start64_common, %function
_start64_common:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss

    // Zero .bss
    movq $__bss_start, %rdi
    movq $__bss_end, %rcx
    subq %rdi, %rcx
    shrq $3, %rcx
    xorq %rax, %rax
    rep stosq

    // Probe CPUID max basic leaf before reading leaf 7 (SMEP/SMAP/UMIP)
    xorl %eax, %eax
    cpuid
    cmpl $7, %eax
    jb   .Lno_leaf7

    movl $7, %eax
    xorl %ecx, %ecx
    cpuid
    movq %cr4, %rax
    testl $(1 << 7), %ebx      // SMEP
    jz   1f
    orq  $(1 << 20), %rax
1:
    testl $(1 << 20), %ebx     // SMAP (safe: isr_common & SFMASK clear AC, kernel walks PTs)
    jz   2f
    orq  $(1 << 21), %rax
2:
    testl $(1 << 2), %ecx      // UMIP (block SGDT/SIDT/SLDT/SMSW/STR in Ring 3)
    jz   3f
    orq  $(1 << 11), %rax
3:
    movq %rax, %cr4
.Lno_leaf7:

    movq $__stack_top, %rsp
    andq $-16, %rsp
    xorq %rbp, %rbp
    movq %r12, %rdi
    movq %r13, %rsi
    call kmain

2:
    cli
    hlt
    jmp  2b
    .size _start64_common, . - _start64_common

    .section .rodata.boot_gdt, "a"
    .balign 16
    .global boot_gdt_table
boot_gdt_table:
    .quad 0x0000000000000000   // 0x00: null
    .quad 0x00AF9A000000FFFF   // 0x08: kernel CS64
    .quad 0x00CF92000000FFFF   // 0x10: kernel DS
boot_gdt_end:

boot_gdt_ptr:
    .word boot_gdt_end - boot_gdt_table - 1
    .quad boot_gdt_table

    .section .bss.boot_pt, "aw", @nobits
    .balign 4096
    .global boot_pml4
boot_pml4:
    .skip 4096
    .global boot_pdpt
boot_pdpt:
    .skip 4096
    .global boot_pd
boot_pd:
    .skip 4096
    .global boot_pd_mmio
boot_pd_mmio:
    .skip 4096

// SPDX-License-Identifier: BSD-2-Clause
    .section .text.vectors, "ax"
    .code64

// ---------------------------------------------------------------------------
// Per-CPU scratch, 64 bytes each (IA32_KERNEL_GS_BASE points at this CPU's while in the kernel)
//   +0 : uint64_t kernel_rsp      (also written into the TSS's rsp0)
//   +8 : uint64_t user_rsp_tmp
//   +16: Amd64TrapFrame* active_tf
//   +24: Amd64TrapResult* active_out
//   +32: uint64_t idle_irq_flag
//   +40: this CPU's TSS
// ---------------------------------------------------------------------------
#define NCPU 8
    .section .bss.amd64_tables, "aw", @nobits
    .balign 64
cpu_local:
    .skip 64 * NCPU

    .balign 16
tss64:
    .skip 112 * NCPU           // 104-byte TSS, padded

    .balign 16
gdt64:
    .skip 64 * NCPU            // 8 slots (0x00..0x3F): null, kcs, kds, ucs32, uds, ucs64, tss(16B)

    .balign 16
idt64:
    .skip 256 * 16             // 256 16-byte interrupt gates, shared by all CPUs

    // IST1..3 stacks (4 KiB each) per CPU, each with an unmapped 4 KiB guard page directly below:
    // CPU n's IST k occupies the 8 KiB at amd64_ist_stacks + (3n + k - 1) * 8 KiB.
    .section .bss.ist_stacks, "aw", @nobits
    .balign 4096
    .global amd64_ist_stacks
amd64_ist_stacks:
    .skip 8192 * 3 * NCPU

    .section .text.vectors, "ax"

// ---------------------------------------------------------------------------
// amd64_init_cpu_tables(cpu)
// For the calling CPU: populates GDT64 + 64-bit TSS, loads GDTR/TR, builds 256-entry IDT64,
// configures STAR/LSTAR/SFMASK/IA32_KERNEL_GS_BASE for Ring 3 syscall.
// ---------------------------------------------------------------------------
    .global amd64_init_cpu_tables
    .type amd64_init_cpu_tables, %function
amd64_init_cpu_tables:
    pushq %rbx
    movl %edi, %ebx                     // cpu index
    // Populate this CPU's GDT
    movl %ebx, %eax
    shll $6, %eax
    leaq gdt64(%rip), %rdi
    addq %rax, %rdi
    movq $0, 0(%rdi)                    // 0x00: Null
    movabsq $0x00AF9A000000FFFF, %rax
    movq %rax, 8(%rdi)                  // 0x08: Kernel 64-bit CS (DPL 0)
    movabsq $0x00CF92000000FFFF, %rax
    movq %rax, 16(%rdi)                 // 0x10: Kernel DS (DPL 0)
    movq $0, 24(%rdi)                   // 0x18: User compat CS placeholder (STAR[63:48]=0x18)
    movabsq $0x00CFF2000000FFFF, %rax
    movq %rax, 32(%rdi)                 // 0x20: User DS (DPL 3 -> sel 0x23)
    movabsq $0x00AFFA000000FFFF, %rax
    movq %rax, 40(%rdi)                 // 0x28: User 64-bit CS (DPL 3 -> sel 0x2B)

    // 16-byte TSS descriptor at slot 0x30 + this CPU's IST1..3 stacks (offsets 36, 44, 52)
    imull $112, %ebx, %eax
    leaq tss64(%rip), %rcx
    addq %rcx, %rax                     // rax = this CPU's TSS
    imull $(8192 * 3), %ebx, %ecx
    leaq amd64_ist_stacks(%rip), %rdx
    addq %rdx, %rcx
    addq $8192, %rcx
    movq %rcx, 36(%rax)                 // tss.ist1 (NMI)
    addq $8192, %rcx
    movq %rcx, 44(%rax)                 // tss.ist2 (#DF)
    addq $8192, %rcx
    movq %rcx, 52(%rax)                 // tss.ist3 (#MC)
    movw $104, 102(%rax)                // iomap_base = sizeof(tss64) (no user IO port bitmap)
    movq $103, %rcx                     // limit = 103
    movq %rax, %rdx
    andq $0xFFFFFF, %rdx
    shlq $16, %rdx
    orq  %rdx, %rcx                     // base[23:0]
    movabsq $0x0000890000000000, %rdx   // P=1, DPL=0, Type=0x9 (64-bit available TSS)
    orq  %rdx, %rcx
    movq %rax, %rdx
    shrq $24, %rdx
    andq $0xFF, %rdx
    shlq $56, %rdx
    orq  %rdx, %rcx                     // base[31:24]
    movq %rcx, 48(%rdi)
    movq %rax, %rdx
    shrq $32, %rdx
    movq %rdx, 56(%rdi)                 // base[63:32]

    // Load GDTR & reload CS/DS/SS/TR
    subq $16, %rsp
    movw $63, 0(%rsp)
    movq %rdi, 2(%rsp)
    lgdt 0(%rsp)
    addq $16, %rsp

    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss

    pushq $0x08
    leaq .Lcs_reloaded(%rip), %rax
    pushq %rax
    lretq
.Lcs_reloaded:
    movw $0x30, %ax
    ltr  %ax

    // The IDT is shared: the boot CPU builds it once.
    testl %ebx, %ebx
    jnz  .Lload_idt

    // Fill all 256 IDT gates with default spurious/unhandled handler, then install 0..32
    leaq idt64(%rip), %rdi
    leaq isr_default(%rip), %rax
    movl $256, %ecx
.Lfill_idt:
    call .Lset_idt_gate
    addq $16, %rdi
    decl %ecx
    jnz  .Lfill_idt

    leaq idt64(%rip), %rdi
    leaq isr_stub_table(%rip), %rsi
    movl $64, %ecx                      // vectors 0..63 (32 = LAPIC timer, 33..63 = device IRQs)
.Linstall_stubs:
    movq (%rsi), %rax
    call .Lset_idt_gate
    addq $16, %rdi
    addq $8, %rsi
    decl %ecx
    jnz  .Linstall_stubs

    // Assign dedicated IST1..3 to NMI (vec 2), #DF (vec 8), #MC (vec 18)
    // and set DPL=3 (type 0xEE) on #BP (vec 3) so Ring 3 int3 delivers Breakpoint instead of #GP.
    leaq idt64(%rip), %rdi
    movb $1, (2 * 16 + 4)(%rdi)
    movb $0xEE, (3 * 16 + 5)(%rdi)
    movb $2, (8 * 16 + 4)(%rdi)
    movb $3, (18 * 16 + 4)(%rdi)

    // Vector 255 = spurious APIC IRQ (just iretq)
    leaq idt64(%rip), %rdi
    addq $(255 * 16), %rdi
    leaq isr_spurious(%rip), %rax
    call .Lset_idt_gate

    // Vector 240 = another CPU's IPI
    leaq idt64(%rip), %rdi
    addq $(240 * 16), %rdi
    leaq isr_240(%rip), %rax
    call .Lset_idt_gate

.Lload_idt:
    // Load IDTR
    subq $16, %rsp
    movw $(256 * 16 - 1), 0(%rsp)
    leaq idt64(%rip), %rax
    movq %rax, 2(%rsp)
    lidt 0(%rsp)
    addq $16, %rsp

    // Configure SYSCALL MSRs:
    //   STAR (0xC0000081): [47:32]=0x0008, [63:48]=0x0018
    movl $0xC0000081, %ecx
    xorl %eax, %eax
    movl $0x00180008, %edx
    wrmsr

    //   LSTAR (0xC0000082): amd64_syscall_entry
    movl $0xC0000082, %ecx
    leaq amd64_syscall_entry(%rip), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    wrmsr

    //   SFMASK (0xC0000084): mask TF(8)|IF(9)|DF(10)|IOPL(13:12)|NT(14)|AC(18) = 0x47700
    movl $0xC0000084, %ecx
    movl $0x00047700, %eax
    xorl %edx, %edx
    wrmsr

    //   IA32_KERNEL_GS_BASE (0xC0000102): this CPU's cpu_local (swapped in on Ring 3 syscall/trap)
    movl %ebx, %eax
    shll $6, %eax
    leaq cpu_local(%rip), %rcx
    addq %rcx, %rax
    imull $112, %ebx, %edx
    leaq tss64(%rip), %rcx
    addq %rdx, %rcx
    movq %rcx, 40(%rax)
    movl $0xC0000102, %ecx
    movq %rax, %rdx
    shrq $32, %rdx
    wrmsr

    //   IA32_GS_BASE (0xC0000101): 0 here; amd64_enter_ring3 loads each thread's tf->gs_base
    movl $0xC0000101, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    popq %rbx
    ret

// Helper: write 64-bit interrupt gate (DPL=0, IST=0, CS=0x08, Type=0x8E) for handler %rax at (%rdi)
.Lset_idt_gate:
    movw %ax, 0(%rdi)                   // offset[15:0]
    movw $0x08, 2(%rdi)                 // selector = kernel CS
    movb $0, 4(%rdi)                    // IST = 0
    movb $0x8E, 5(%rdi)                 // P=1, DPL=0, 64-bit interrupt gate
    movq %rax, %rdx
    shrq $16, %rdx
    movw %dx, 6(%rdi)                   // offset[31:16]
    shrq $16, %rdx
    movl %edx, 8(%rdi)                  // offset[63:32]
    movl $0, 12(%rdi)                   // reserved
    ret
    .size amd64_init_cpu_tables, . - amd64_init_cpu_tables

// ---------------------------------------------------------------------------
// Hardware primitives: invlpg, flush_tlb, rdtsc, wait_idle_irq
// ---------------------------------------------------------------------------
    .global amd64_invlpg
    .type amd64_invlpg, %function
amd64_invlpg:
    invlpg (%rdi)
    ret
    .size amd64_invlpg, . - amd64_invlpg

    .global amd64_flush_tlb
    .type amd64_flush_tlb, %function
amd64_flush_tlb:
    movq %cr3, %rax
    movq %rax, %cr3
    ret
    .size amd64_flush_tlb, . - amd64_flush_tlb

// ---------------------------------------------------------------------------
// amd64_switch_kernel_cr3(uint64_t cr3_val)
// Toggles CR4.PGE (bit 7) across the CR3 load so all stale G=1 RWX boot TLB
// entries are guaranteed invalidated before Ring 0 runs on the W^X tables.
// ---------------------------------------------------------------------------
    .global amd64_switch_kernel_cr3
    .type amd64_switch_kernel_cr3, %function
amd64_switch_kernel_cr3:
    movq %cr4, %rax
    movq %rax, %rcx
    andq $~(1 << 7), %rcx               // Clear CR4.PGE -> flushes global TLB entries
    movq %rcx, %cr4
    movq %rdi, %cr3
    movq %rax, %cr4                     // Restore CR4.PGE
    ret
    .size amd64_switch_kernel_cr3, . - amd64_switch_kernel_cr3

    .global amd64_read_cr0
    .type amd64_read_cr0, %function
amd64_read_cr0:
    movq %cr0, %rax
    ret
    .size amd64_read_cr0, . - amd64_read_cr0

    .global amd64_read_cr3
    .type amd64_read_cr3, %function
amd64_read_cr3:
    movq %cr3, %rax
    ret
    .size amd64_read_cr3, . - amd64_read_cr3

    .global amd64_read_efer
    .type amd64_read_efer, %function
amd64_read_efer:
    movl $0xC0000080, %ecx
    rdmsr
    shlq $32, %rdx
    orq  %rdx, %rax
    ret
    .size amd64_read_efer, . - amd64_read_efer

// ---------------------------------------------------------------------------
// Boot-time hardware W^X fault probes (write / read / exec)
// ---------------------------------------------------------------------------
    .global amd64_wx_probe_write
    .type amd64_wx_probe_write, %function
amd64_wx_probe_write:
    movq %rsi, amd64_wx_probe_ptr(%rip)
    movq $0, 16(%rsi)                   // fired = 0
    leaq .Lamd64_write_done(%rip), %rax
    movq %rax, 8(%rsi)                  // resume_pc
    movq $1, 0(%rsi)                    // active = 1
    movq $0, (%rdi)                     // MUST take Ring 0 #PF (write)!
.Lamd64_write_done:
    movq amd64_wx_probe_ptr(%rip), %rax
    movq $0, 0(%rax)
    movq $0, amd64_wx_probe_ptr(%rip)
    ret
    .size amd64_wx_probe_write, . - amd64_wx_probe_write

    .global amd64_wx_probe_read
    .type amd64_wx_probe_read, %function
amd64_wx_probe_read:
    movq %rsi, amd64_wx_probe_ptr(%rip)
    movq $0, 16(%rsi)                   // fired = 0
    leaq .Lamd64_read_done(%rip), %rax
    movq %rax, 8(%rsi)                  // resume_pc
    movq $1, 0(%rsi)                    // active = 1
    movq (%rdi), %rax                   // MUST take Ring 0 #PF (read)!
.Lamd64_read_done:
    movq amd64_wx_probe_ptr(%rip), %rax
    movq $0, 0(%rax)
    movq $0, amd64_wx_probe_ptr(%rip)
    ret
    .size amd64_wx_probe_read, . - amd64_wx_probe_read

    .global amd64_wx_probe_exec
    .type amd64_wx_probe_exec, %function
amd64_wx_probe_exec:
    pushq %rbp
    movq  %rsp, %rbp
    movq  %rsi, amd64_wx_probe_ptr(%rip)
    movq  $0, 16(%rsi)                  // fired = 0
    leaq  .Lamd64_exec_done(%rip), %rax
    movq  %rax, 8(%rsi)                 // resume_pc
    movq  $1, 0(%rsi)                   // active = 1
    call  *%rdi                         // MUST take Ring 0 #PF (I/D=1)!
.Lamd64_exec_done:
    movq  %rbp, %rsp                    // unwind pushed return address if #PF redirected here
    movq  amd64_wx_probe_ptr(%rip), %rax
    movq  $0, 0(%rax)
    movq  $0, amd64_wx_probe_ptr(%rip)
    popq  %rbp
    ret
    .size amd64_wx_probe_exec, . - amd64_wx_probe_exec

    .global amd64_rdtsc
    .type amd64_rdtsc, %function
amd64_rdtsc:
    lfence
    rdtsc
    shlq $32, %rdx
    orq  %rdx, %rax
    ret
    .size amd64_rdtsc, . - amd64_rdtsc

    .global amd64_wait_idle_irq
    .type amd64_wait_idle_irq, %function
amd64_wait_idle_irq:
    movl $0xC0000102, %ecx
    rdmsr
    shlq $32, %rdx
    orq  %rdx, %rax
    movq %rax, %rcx                     // this CPU's cpu_local
    movq $0, 32(%rcx)
.Lidle_loop:
    sti
    hlt
    cli
    movq 32(%rcx), %rax
    testq %rax, %rax
    jz   .Lidle_loop
    ret
    .size amd64_wait_idle_irq, . - amd64_wait_idle_irq

// ---------------------------------------------------------------------------
// void amd64_enter_ring3(Amd64TrapFrame* tf, uint64_t cr3_val, Amd64TrapResult* out)
// Saves Ring 0 callee-saved regs on kernel RSP, records kernel RSP in TSS.rsp0
// and cpu_local.kernel_rsp, loads FS_BASE + GS_BASE + FXRSTOR + user CR3 + GPRs, and
// transitions to Ring 3 via iretq (immune to non-canonical SYSRET bugs).
// ---------------------------------------------------------------------------
    .global amd64_enter_ring3
    .type amd64_enter_ring3, %function
amd64_enter_ring3:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    // Record kernel_rsp, active_tf, active_out in this CPU's cpu_local and TSS.rsp0
    movq %rdx, %r8                      // out
    movl $0xC0000102, %ecx
    rdmsr
    shlq $32, %rdx
    orq  %rdx, %rax                     // rax = cpu_local
    movq %r8, %rdx
    movq %rsp, 0(%rax)                  // cpu_local.kernel_rsp
    movq %rdi, 16(%rax)                 // cpu_local.active_tf
    movq %rdx, 24(%rax)                 // cpu_local.active_out
    movq 40(%rax), %rcx
    movq %rsp, 4(%rcx)                  // tss.rsp0

    // Load user FS_BASE (TLS) from tf->fs_base (offset 144)
    movq 144(%rdi), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xC0000100, %ecx              // IA32_FS_BASE
    wrmsr

    // Load user GS_BASE (tls1) from tf->gs_base (offset 152). The kernel never uses %gs outside
    // the swapgs-bracketed trap stubs (cpu_local lives in IA32_KERNEL_GS_BASE), so IA32_GS_BASE
    // is the user's GS base whenever Ring 3 runs. CR4.FSGSBASE is off: Ring 3 cannot change it.
    movq 152(%rdi), %rax
    movq %rax, %rdx
    shrq $32, %rdx
    movl $0xC0000101, %ecx              // IA32_GS_BASE
    wrmsr

    // Restore 512-byte FXSAVE SSE/x87 state from tf + 160
    fxrstor 160(%rdi)

    // Switch CR3 to user domain's PML4 (kernel entries are G=1)
    movq %rsi, %cr3

    // Build IRETQ frame on kernel stack: SS=0x23, RSP, RFLAGS, CS=0x2B, RIP
    pushq $0x23
    pushq 128(%rdi)                     // tf->rsp
    pushq 136(%rdi)                     // tf->rflags
    pushq $0x2B
    pushq 120(%rdi)                     // tf->rip

    // Restore Ring 3 GPRs (rdi last!)
    movq 0(%rdi),   %rax
    movq 8(%rdi),   %rbx
    movq 16(%rdi),  %rcx
    movq 24(%rdi),  %rdx
    movq 32(%rdi),  %rsi
    movq 48(%rdi),  %rbp
    movq 56(%rdi),  %r8
    movq 64(%rdi),  %r9
    movq 72(%rdi),  %r10
    movq 80(%rdi),  %r11
    movq 88(%rdi),  %r12
    movq 96(%rdi),  %r13
    movq 104(%rdi), %r14
    movq 112(%rdi), %r15
    movq 40(%rdi),  %rdi
    iretq
    .size amd64_enter_ring3, . - amd64_enter_ring3

// ---------------------------------------------------------------------------
// SYSCALL Entry (LSTAR) from Ring 3:
//   Hardware puts user RIP in %rcx, user RFLAGS in %r11, masks IF/TF/DF/AC.
// ---------------------------------------------------------------------------
    .global amd64_syscall_entry
    .type amd64_syscall_entry, %function
amd64_syscall_entry:
    cld
    swapgs
    movq %rsp, %gs:8                    // save user RSP
    movq %gs:0, %rsp                    // switch to kernel RSP (amd64_enter_ring3 frame)

    pushq %rdi
    movq %gs:16, %rdi                   // %rdi = active_tf
    movq %rax, 0(%rdi)
    movq %rbx, 8(%rdi)
    movq %rcx, 16(%rdi)
    movq %rdx, 24(%rdi)
    movq %rsi, 32(%rdi)
    popq %rax
    movq %rax, 40(%rdi)                 // saved user %rdi
    movq %rbp, 48(%rdi)
    movq %r8,  56(%rdi)
    movq %r9,  64(%rdi)
    movq %r10, 72(%rdi)
    movq %r11, 80(%rdi)
    movq %r12, 88(%rdi)
    movq %r13, 96(%rdi)
    movq %r14, 104(%rdi)
    movq %r15, 112(%rdi)

    movq %rcx, 120(%rdi)                // tf->rip = user RIP (already past syscall!)
    movq %gs:8, %rax
    movq %rax, 128(%rdi)                // tf->rsp = user RSP
    movq %r11, 136(%rdi)                // tf->rflags = user RFLAGS

    fxsave 160(%rdi)

    // Restore hardened W^X kernel PML4 into CR3 so Ring 0 never runs on a user PML4
    movq amd64_kernel_cr3(%rip), %rax
    movq %rax, %cr3

    // Fill *out = {kind=0 (syscall), 0, 0, 0}
    movq %gs:24, %rsi
    movq $0, 0(%rsi)
    movq $0, 8(%rsi)
    movq $0, 16(%rsi)
    movq $0, 24(%rsi)

    swapgs                              // restore kernel GS_BASE = 0, KERNEL_GS_BASE = cpu_local
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
    .size amd64_syscall_entry, . - amd64_syscall_entry

// ---------------------------------------------------------------------------
// IDT Common Stub (Exceptions 0..31 & LAPIC Timer IRQ 32)
// Stack at entry: [rsp+0]=vec, [rsp+8]=err, [rsp+16]=rip, [rsp+24]=cs,
//                 [rsp+32]=rflags, [rsp+40]=rsp (if Ring 3), [rsp+48]=ss (if Ring 3)
// ---------------------------------------------------------------------------
isr_common:
    // Clear DF & AC immediately (interrupt gates do not clear DF or AC!)
    pushq $2
    popfq
    // Fatal hardware exceptions (NMI=2, #DF=8, #MC=18) always panic regardless of CPL
    cmpq $2, 0(%rsp)
    je   .Lring0_panic
    cmpq $8, 0(%rsp)
    je   .Lring0_panic
    cmpq $18, 0(%rsp)
    je   .Lring0_panic
    // Check CS.RPL == 3 (Ring 3) vs 0 (Ring 0)
    testq $3, 24(%rsp)
    jz   .Lring0_trap

    // Ring 3 trap/IRQ: hardware switched RSP to tss64.rsp0 (just above kernel saved frame)
    swapgs
    pushq %rdi
    movq %gs:16, %rdi                   // %rdi = active_tf
    movq %rax, 0(%rdi)
    movq %rbx, 8(%rdi)
    movq %rcx, 16(%rdi)
    movq %rdx, 24(%rdi)
    movq %rsi, 32(%rdi)
    popq %rax
    movq %rax, 40(%rdi)                 // saved user %rdi
    movq %rbp, 48(%rdi)
    movq %r8,  56(%rdi)
    movq %r9,  64(%rdi)
    movq %r10, 72(%rdi)
    movq %r11, 80(%rdi)
    movq %r12, 88(%rdi)
    movq %r13, 96(%rdi)
    movq %r14, 104(%rdi)
    movq %r15, 112(%rdi)

    // Extract RIP, RFLAGS, RSP from hardware interrupt frame
    movq 16(%rsp), %rax
    movq %rax, 120(%rdi)                // tf->rip
    movq 40(%rsp), %rax
    movq %rax, 128(%rdi)                // tf->rsp
    movq 32(%rsp), %rax
    movq %rax, 136(%rdi)                // tf->rflags

    fxsave 160(%rdi)

    // Read CR2 before switching CR3
    movq %cr2, %rdx

    // Restore hardened W^X kernel PML4 into CR3
    movq amd64_kernel_cr3(%rip), %rax
    movq %rax, %cr3

    // Fill *out = {kind = (vec >= 32 ? 2 : 1), vec, err, cr2}
    movq %gs:24, %rsi
    movq 0(%rsp), %rax                  // vec
    movq 8(%rsp), %rcx                  // err
    cmpq $32, %rax
    jae  .Lis_irq
    movq $1, 0(%rsi)
    jmp  .Lfill_out
.Lis_irq:
    movq $2, 0(%rsi)
.Lfill_out:
    movq %rax, 8(%rsi)
    movq %rcx, 16(%rsi)
    movq %rdx, 24(%rsi)

    // Reset RSP to saved kernel_rsp (discarding hardware IRET frame) & return!
    movq %gs:0, %rsp
    swapgs
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret

.Lring0_trap:
    // Vectors 32..63 (LAPIC timer + IOAPIC/MSI device IRQs during ExitIdle sti;hlt)
    cmpq $32, 0(%rsp)
    jb   .Lring0_panic
    cmpq $63, 0(%rsp)
    jbe  .Lring0_irq
    cmpq $240, 0(%rsp)
    jne  .Lring0_panic
.Lring0_irq:
    pushq %rax
    pushq %rcx
    pushq %rdx
    movl $0xC0000102, %ecx
    rdmsr
    shlq $32, %rdx
    orq  %rdx, %rax                     // this CPU's cpu_local
    movq 24(%rsp), %rdx                 // waking vector
    movq %rdx, 32(%rax)
    cmpq $32, %rdx
    je   .Lring0_irq_eoi
    cmpq $240, %rdx
    jne  .Lring0_irq_no_eoi
.Lring0_irq_eoi:
    movl $0xFEE000B0, %eax              // LAPIC EOI for timer and IPI (device IRQs EOI after line_mask)
    movl $0, (%rax)
.Lring0_irq_no_eoi:
    popq %rdx
    popq %rcx
    popq %rax
    addq $16, %rsp                      // drop vec + err
    iretq

.Lring0_panic:
    // If a boot-time W^X probe expects this Ring 0 #PF (vec 14), capture err/CR2 and resume.
    cmpq $14, 0(%rsp)
    jne  .Lring0_real_panic
    movq amd64_wx_probe_ptr(%rip), %rax
    testq %rax, %rax
    jz   .Lring0_real_panic
    cmpq $0, 0(%rax)
    je   .Lring0_real_panic
    movq $0, 0(%rax)                    // active = 0
    movq $1, 16(%rax)                   // fired = 1
    movq 0(%rsp), %rcx                  // vec
    movq %rcx, 24(%rax)
    movq %cr2, %rcx                     // cr2
    movq %rcx, 32(%rax)
    movq 8(%rsp), %rcx                  // err
    movq %rcx, 40(%rax)
    movq 8(%rax), %rcx                  // resume_pc
    movq %rcx, 16(%rsp)                 // redirect IRETQ RIP
    addq $16, %rsp                      // drop vec + err
    iretq
.Lring0_real_panic:
    movq 0(%rsp), %rdi                  // vec
    movq 8(%rsp), %rsi                  // err
    movq 16(%rsp), %rdx                 // rip
    movq %cr2, %rcx                     // cr2
    andq $-16, %rsp
    call amd64_ring0_panic
1:
    cli
    hlt
    jmp  1b

isr_spurious:
    iretq

isr_default:
    pushq $0
    pushq $254
    jmp  isr_common

// Generate ISR stubs 0..32
.macro ISR_NOERR vec
isr_\vec:
    pushq $0
    pushq $\vec
    jmp  isr_common
.endm

.macro ISR_ERR vec
isr_\vec:
    pushq $\vec
    jmp  isr_common
.endm

ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31
ISR_NOERR 32
ISR_NOERR 33
ISR_NOERR 34
ISR_NOERR 35
ISR_NOERR 36
ISR_NOERR 37
ISR_NOERR 38
ISR_NOERR 39
ISR_NOERR 40
ISR_NOERR 41
ISR_NOERR 42
ISR_NOERR 43
ISR_NOERR 44
ISR_NOERR 45
ISR_NOERR 46
ISR_NOERR 47
ISR_NOERR 48
ISR_NOERR 49
ISR_NOERR 50
ISR_NOERR 51
ISR_NOERR 52
ISR_NOERR 53
ISR_NOERR 54
ISR_NOERR 55
ISR_NOERR 56
ISR_NOERR 57
ISR_NOERR 58
ISR_NOERR 59
ISR_NOERR 60
ISR_NOERR 61
ISR_NOERR 62
ISR_NOERR 63
ISR_NOERR 240

    .section .rodata.isr_table, "a"
    .balign 8
isr_stub_table:
    .quad isr_0, isr_1, isr_2, isr_3, isr_4, isr_5, isr_6, isr_7
    .quad isr_8, isr_9, isr_10, isr_11, isr_12, isr_13, isr_14, isr_15
    .quad isr_16, isr_17, isr_18, isr_19, isr_20, isr_21, isr_22, isr_23
    .quad isr_24, isr_25, isr_26, isr_27, isr_28, isr_29, isr_30, isr_31
    .quad isr_32, isr_33, isr_34, isr_35, isr_36, isr_37, isr_38, isr_39
    .quad isr_40, isr_41, isr_42, isr_43, isr_44, isr_45, isr_46, isr_47
    .quad isr_48, isr_49, isr_50, isr_51, isr_52, isr_53, isr_54, isr_55
    .quad isr_56, isr_57, isr_58, isr_59, isr_60, isr_61, isr_62, isr_63

// ---------------------------------------------------------------------------
// Application processor start (K2). The C++ side copies amd64_ap_tramp..amd64_ap_tramp_end to
// the page it names in the SIPI, so only offsets from amd64_ap_tramp are used in real mode.
// The AP turns paging on straight to long mode on the boot tables, as the boot CPU did.
// ---------------------------------------------------------------------------
    .section .rodata.ap_tramp, "a"
    .balign 16
    .global amd64_ap_tramp
amd64_ap_tramp:
    .code16
    cli
    cld
    movw %cs, %ax
    movw %ax, %ds
    movl %cr4, %eax
    orl  $((1 << 5) | (1 << 7) | (1 << 9) | (1 << 10)), %eax
    movl %eax, %cr4
    movl $boot_pml4, %eax
    movl %eax, %cr3
    movl $0xC0000080, %ecx
    rdmsr
    orl  $((1 << 0) | (1 << 8) | (1 << 11)), %eax
    wrmsr
    lgdtl (.Lap_gdt_ptr - amd64_ap_tramp)
    movl %cr0, %eax
    orl  $((1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 31)), %eax
    andl $(~((1 << 2) | (1 << 3) | (1 << 29) | (1 << 30))), %eax
    movl %eax, %cr0
    ljmpl $0x08, $amd64_ap_start64
    .balign 4
.Lap_gdt_ptr:
    .word 23                   // null, 64-bit code, data: the boot GDT
    .long boot_gdt_table
    .global amd64_ap_tramp_end
amd64_ap_tramp_end:

    .section .text.vectors, "ax"
    .code64
amd64_ap_start64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movl $1, %ebx
    lock xaddl %ebx, amd64_ap_next(%rip)   // ebx = this CPU's index
    cmpl $NCPU, %ebx
    jae  .Lap_stop
    movq amd64_ap_sp(,%rbx,8), %rsp
    movq amd64_ap_cr4(%rip), %rax          // the boot CPU's SMEP/SMAP/UMIP choice
    movq %rax, %cr4
    fninit
    movl %ebx, %edi
    xorl %ebp, %ebp
    call kmain_secondary
.Lap_stop:
    cli
    hlt
    jmp  .Lap_stop

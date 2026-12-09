// SPDX-License-Identifier: BSD-2-Clause
    .arch armv8-a+fp+simd
    .section .text.vectors, "ax"

// ---------------------------------------------------------------------------
// arm64_install_vectors()
// ---------------------------------------------------------------------------
    .global arm64_install_vectors
    .type arm64_install_vectors, %function
arm64_install_vectors:
    adrp x0, arm64_vectors
    add  x0, x0, :lo12:arm64_vectors
    msr  vbar_el1, x0
    mov  x1, #(1 << 1)         // CNTKCTL_EL1.EL0VCTEN: EL0 may read CNTVCT_EL0 + CNTFRQ_EL0
    msr  cntkctl_el1, x1       // (benchmark clock); EL0PCTEN and EL0 timer access stay off
    isb
    ret
    .size arm64_install_vectors, . - arm64_install_vectors

    .global arm64_dsb_ishst_isb
    .type arm64_dsb_ishst_isb, %function
arm64_dsb_ishst_isb:
    dsb  ishst
    isb
    ret
    .size arm64_dsb_ishst_isb, . - arm64_dsb_ishst_isb

    .global arm64_tlbi_aside1is
    .type arm64_tlbi_aside1is, %function
arm64_tlbi_aside1is:
    lsl  x0, x0, #48
    dsb  ishst
    tlbi aside1is, x0
    dsb  ish
    isb
    ret
    .size arm64_tlbi_aside1is, . - arm64_tlbi_aside1is

// ---------------------------------------------------------------------------
// arm64_tlbi_vmalle1() / arm64_tlbi_vmalle1is()
// ---------------------------------------------------------------------------
    .global arm64_tlbi_vmalle1
    .type arm64_tlbi_vmalle1, %function
arm64_tlbi_vmalle1:
    dsb  nshst
    tlbi vmalle1
    dsb  nsh
    isb
    ret
    .size arm64_tlbi_vmalle1, . - arm64_tlbi_vmalle1

    .global arm64_tlbi_vmalle1is
    .type arm64_tlbi_vmalle1is, %function
arm64_tlbi_vmalle1is:
    dsb  ishst
    tlbi vmalle1is
    dsb  ish
    isb
    ret
    .size arm64_tlbi_vmalle1is, . - arm64_tlbi_vmalle1is

// ---------------------------------------------------------------------------
// arm64_icache_sync(uint64_t addr, uint64_t len)
// Reads D-cache minimum line size dynamically from CTR_EL0.DminLine.
// ---------------------------------------------------------------------------
    .global arm64_icache_sync
    .type arm64_icache_sync, %function
arm64_icache_sync:
    mrs  x2, ctr_el0
    ubfx x2, x2, #16, #4       // DminLine = log2(words)
    mov  x3, #4
    lsl  x2, x3, x2            // stride = 4 << DminLine bytes
    sub  x3, x2, #1            // mask = stride - 1
    add  x1, x0, x1
    bic  x0, x0, x3
1:
    cmp  x0, x1
    b.hs 2f
    dc   cvau, x0
    add  x0, x0, x2
    b    1b
2:
    dsb  ish
    ic   ialluis
    dsb  ish
    isb
    ret
    .size arm64_icache_sync, . - arm64_icache_sync

// ---------------------------------------------------------------------------
// uint64_t arm64_cntvct_ns(void)
// Overflow-free (t / f) * 1e9 + ((t % f) * 1e9) / f.
// ---------------------------------------------------------------------------
    .global arm64_cntvct_ns
    .type arm64_cntvct_ns, %function
arm64_cntvct_ns:
    isb
    mrs  x0, cntvct_el0
    mrs  x1, cntfrq_el0
    cbz  x1, 1f
    movz x2, #0xCA00
    movk x2, #0x3B9A, lsl #16  // x2 = 1_000_000_000
    udiv x3, x0, x1            // x3 = sec = t / f
    msub x4, x3, x1, x0        // x4 = rem = t % f (< f)
    mul  x3, x3, x2            // x3 = sec * 1e9
    mul  x4, x4, x2            // x4 = rem * 1e9
    udiv x4, x4, x1            // x4 = (rem * 1e9) / f
    add  x0, x3, x4
    ret
1:
    mov  x0, #1
    ret
    .size arm64_cntvct_ns, . - arm64_cntvct_ns

    .global arm64_cntfrq
    .type arm64_cntfrq, %function
arm64_cntfrq:
    mrs  x0, cntfrq_el0
    ret
    .size arm64_cntfrq, . - arm64_cntfrq

    .global arm64_timer_set
    .type arm64_timer_set, %function
arm64_timer_set:
    msr  cntv_cval_el0, x0
    mov  x1, #1
    msr  cntv_ctl_el0, x1
    isb
    ret
    .size arm64_timer_set, . - arm64_timer_set

    .global arm64_timer_disable
    .type arm64_timer_disable, %function
arm64_timer_disable:
    msr  cntv_ctl_el0, xzr
    isb
    ret
    .size arm64_timer_disable, . - arm64_timer_disable

// ---------------------------------------------------------------------------
// GICv3 CPU interface (system registers). QEMU's HVF accelerator only offers a GICv3
// (Hypervisor.framework's in-kernel vGIC), so the image drives whichever GIC `virt` gives.
// ---------------------------------------------------------------------------
    .global arm64_gicv3_cpu_init
    .type arm64_gicv3_cpu_init, %function
arm64_gicv3_cpu_init:
    mrs  x0, S3_0_C12_C12_5    // ICC_SRE_EL1
    orr  x0, x0, #1            // SRE: system register interface
    msr  S3_0_C12_C12_5, x0
    isb
    mov  x0, #0xFF
    msr  S3_0_C4_C6_0, x0      // ICC_PMR_EL1: allow all priorities
    msr  S3_0_C12_C12_3, xzr   // ICC_BPR1_EL1 = 0
    msr  S3_0_C12_C12_4, xzr   // ICC_CTLR_EL1: EOImode = 0 (EOIR also deactivates)
    mov  x0, #1
    msr  S3_0_C12_C12_7, x0    // ICC_IGRPEN1_EL1: enable Group 1 (delivered as IRQ)
    isb
    ret
    .size arm64_gicv3_cpu_init, . - arm64_gicv3_cpu_init

    .global arm64_gicv3_ack
    .type arm64_gicv3_ack, %function
arm64_gicv3_ack:
    mrs  x0, S3_0_C12_C12_0    // ICC_IAR1_EL1
    dsb  sy
    ret
    .size arm64_gicv3_ack, . - arm64_gicv3_ack

    .global arm64_gicv3_eoi
    .type arm64_gicv3_eoi, %function
arm64_gicv3_eoi:
    msr  S3_0_C12_C12_1, x0    // ICC_EOIR1_EL1
    isb
    ret
    .size arm64_gicv3_eoi, . - arm64_gicv3_eoi

    .global arm64_wfi
    .type arm64_wfi, %function
arm64_wfi:
    dsb  sy
    wfi
    ret
    .size arm64_wfi, . - arm64_wfi

// ---------------------------------------------------------------------------
// arm64_switch_kernel_ttbr0_and_wxn(uint64_t ttbr0)
// Switches TTBR0_EL1 to the W^X kernel L1 table, evicts local boot TLB entries,
// enables SCTLR_EL1.WXN (bit 19), and invalidates TLB again (WXN may be cached).
// ---------------------------------------------------------------------------
    .global arm64_switch_kernel_ttbr0_and_wxn
    .type arm64_switch_kernel_ttbr0_and_wxn, %function
arm64_switch_kernel_ttbr0_and_wxn:
    dsb  nshst
    msr  ttbr0_el1, x0
    isb
    tlbi vmalle1
    dsb  nsh
    isb
    mrs  x1, sctlr_el1
    orr  x1, x1, #(1 << 19)    // SCTLR_EL1.WXN = 1 (hardware W^X enforcement)
    msr  sctlr_el1, x1
    isb
    tlbi vmalle1
    dsb  nsh
    isb
    ret
    .size arm64_switch_kernel_ttbr0_and_wxn, . - arm64_switch_kernel_ttbr0_and_wxn

    .global arm64_read_sctlr_el1
    .type arm64_read_sctlr_el1, %function
arm64_read_sctlr_el1:
    mrs  x0, sctlr_el1
    ret
    .size arm64_read_sctlr_el1, . - arm64_read_sctlr_el1

// ---------------------------------------------------------------------------
// Boot-time hardware W^X fault probes (write / read / exec)
// ---------------------------------------------------------------------------
    .global arm64_wx_probe_write
    .type arm64_wx_probe_write, %function
arm64_wx_probe_write:
    adrp x2, arm64_wx_probe_ptr
    str  x1, [x2, :lo12:arm64_wx_probe_ptr]
    str  xzr, [x1, #16]        // fired = 0
    adr  x3, .Larm64_write_done
    str  x3, [x1, #8]          // resume_pc
    mov  x3, #1
    str  x3, [x1, #0]          // active = 1
    str  xzr, [x0]             // MUST take EL1 Data Abort!
.Larm64_write_done:
    str  xzr, [x1, #0]
    adrp x2, arm64_wx_probe_ptr
    str  xzr, [x2, :lo12:arm64_wx_probe_ptr]
    ret
    .size arm64_wx_probe_write, . - arm64_wx_probe_write

    .global arm64_wx_probe_read
    .type arm64_wx_probe_read, %function
arm64_wx_probe_read:
    adrp x2, arm64_wx_probe_ptr
    str  x1, [x2, :lo12:arm64_wx_probe_ptr]
    str  xzr, [x1, #16]        // fired = 0
    adr  x3, .Larm64_read_done
    str  x3, [x1, #8]          // resume_pc
    mov  x3, #1
    str  x3, [x1, #0]          // active = 1
    ldr  x4, [x0]              // MUST take EL1 Data Abort!
.Larm64_read_done:
    str  xzr, [x1, #0]
    adrp x2, arm64_wx_probe_ptr
    str  xzr, [x2, :lo12:arm64_wx_probe_ptr]
    ret
    .size arm64_wx_probe_read, . - arm64_wx_probe_read

    .global arm64_wx_probe_exec
    .type arm64_wx_probe_exec, %function
arm64_wx_probe_exec:
    stp  x29, x30, [sp, #-16]!
    adrp x2, arm64_wx_probe_ptr
    str  x1, [x2, :lo12:arm64_wx_probe_ptr]
    str  xzr, [x1, #16]        // fired = 0
    adr  x3, .Larm64_exec_done
    str  x3, [x1, #8]          // resume_pc
    mov  x3, #1
    str  x3, [x1, #0]          // active = 1
    blr  x0                    // MUST take EL1 Instruction Abort!
.Larm64_exec_done:
    adrp x2, arm64_wx_probe_ptr
    ldr  x1, [x2, :lo12:arm64_wx_probe_ptr]
    str  xzr, [x1, #0]
    str  xzr, [x2, :lo12:arm64_wx_probe_ptr]
    ldp  x29, x30, [sp], #16
    ret
    .size arm64_wx_probe_exec, . - arm64_wx_probe_exec

// ---------------------------------------------------------------------------
// void arm64_enter_el0(Arm64TrapFrame* tf, uint64_t ttbr0, Arm64TrapResult* out)
// Saves EL1 callee-saved registers + (tf, out) on SP_EL1, switches TTBR0_EL1,
// restores EL0 GPRs + FP/SIMD (v0..v31, fpcr, fpsr) + sysregs, and erets to EL0.
// ---------------------------------------------------------------------------
    .global arm64_enter_el0
    .type arm64_enter_el0, %function
arm64_enter_el0:
    stp  x19, x20, [sp, #-112]!
    stp  x21, x22, [sp, #16]
    stp  x23, x24, [sp, #32]
    stp  x25, x26, [sp, #48]
    stp  x27, x28, [sp, #64]
    stp  x29, x30, [sp, #80]
    stp  x0,  x2,  [sp, #96]   // [sp+96] = tf, [sp+104] = out

    // Switch user address space (nG=1 on all user PTEs + per-domain ASID in TTBR0_EL1)
    msr  ttbr0_el1, x1
    isb

    // Restore EL0 FP/SIMD state from tf + 288
    add  x10, x0, #288
    ldp  q0,  q1,  [x10, #0]
    ldp  q2,  q3,  [x10, #32]
    ldp  q4,  q5,  [x10, #64]
    ldp  q6,  q7,  [x10, #96]
    ldp  q8,  q9,  [x10, #128]
    ldp  q10, q11, [x10, #160]
    ldp  q12, q13, [x10, #192]
    ldp  q14, q15, [x10, #224]
    ldp  q16, q17, [x10, #256]
    ldp  q18, q19, [x10, #288]
    ldp  q20, q21, [x10, #320]
    ldp  q22, q23, [x10, #352]
    ldp  q24, q25, [x10, #384]
    ldp  q26, q27, [x10, #416]
    ldp  q28, q29, [x10, #448]
    ldp  q30, q31, [x10, #480]
    ldr  x11, [x10, #512]
    msr  fpcr, x11
    ldr  x11, [x10, #520]
    msr  fpsr, x11

    // Load EL0 system registers from tf (x0)
    ldr  x10, [x0, #248]
    msr  sp_el0, x10
    ldr  x10, [x0, #256]
    msr  elr_el1, x10
    ldr  x10, [x0, #264]
    msr  spsr_el1, x10
    ldr  x10, [x0, #272]
    msr  tpidr_el0, x10
    ldr  x10, [x0, #280]
    msr  tpidrro_el0, x10

    // Restore x0..x30 from tf
    mov  x30, x0
    ldp  x2,  x3,  [x30, #16]
    ldp  x4,  x5,  [x30, #32]
    ldp  x6,  x7,  [x30, #48]
    ldp  x8,  x9,  [x30, #64]
    ldp  x10, x11, [x30, #80]
    ldp  x12, x13, [x30, #96]
    ldp  x14, x15, [x30, #112]
    ldp  x16, x17, [x30, #128]
    ldp  x18, x19, [x30, #144]
    ldp  x20, x21, [x30, #160]
    ldp  x22, x23, [x30, #176]
    ldp  x24, x25, [x30, #192]
    ldp  x26, x27, [x30, #208]
    ldp  x28, x29, [x30, #224]
    ldp  x0,  x1,  [x30, #0]
    ldr  x30,      [x30, #240]
    eret
    .size arm64_enter_el0, . - arm64_enter_el0

.macro SAVE_EL0_AND_RETURN kind_imm
    stp  x0, x1, [sp, #-16]!
    ldr  x0, [sp, #112]       // tf pointer
    stp  x2,  x3,  [x0, #16]
    stp  x4,  x5,  [x0, #32]
    stp  x6,  x7,  [x0, #48]
    stp  x8,  x9,  [x0, #64]
    stp  x10, x11, [x0, #80]
    stp  x12, x13, [x0, #96]
    stp  x14, x15, [x0, #112]
    stp  x16, x17, [x0, #128]
    stp  x18, x19, [x0, #144]
    stp  x20, x21, [x0, #160]
    stp  x22, x23, [x0, #176]
    stp  x24, x25, [x0, #192]
    stp  x26, x27, [x0, #208]
    stp  x28, x29, [x0, #224]
    str  x30,      [x0, #240]
    ldp  x2,  x3,  [sp], #16
    stp  x2,  x3,  [x0, #0]

    mrs  x2, sp_el0
    str  x2, [x0, #248]
    mrs  x2, elr_el1
    str  x2, [x0, #256]
    mrs  x2, spsr_el1
    str  x2, [x0, #264]
    mrs  x2, tpidr_el0
    str  x2, [x0, #272]
    mrs  x2, tpidrro_el0
    str  x2, [x0, #280]

    // Save EL0 FP/SIMD state into tf + 288
    add  x2, x0, #288
    stp  q0,  q1,  [x2, #0]
    stp  q2,  q3,  [x2, #32]
    stp  q4,  q5,  [x2, #64]
    stp  q6,  q7,  [x2, #96]
    stp  q8,  q9,  [x2, #128]
    stp  q10, q11, [x2, #160]
    stp  q12, q13, [x2, #192]
    stp  q14, q15, [x2, #224]
    stp  q16, q17, [x2, #256]
    stp  q18, q19, [x2, #288]
    stp  q20, q21, [x2, #320]
    stp  q22, q23, [x2, #352]
    stp  q24, q25, [x2, #384]
    stp  q26, q27, [x2, #416]
    stp  q28, q29, [x2, #448]
    stp  q30, q31, [x2, #480]
    mrs  x3, fpcr
    str  x3, [x2, #512]
    mrs  x3, fpsr
    str  x3, [x2, #520]

    // Switch TTBR0_EL1 back to hardened kernel L1 table (ASID 0) so EL1 never runs on a
    // user domain's L1 that space_retire() might subsequently free and zero.
    adrp x2, arm64_kernel_ttbr0
    ldr  x2, [x2, :lo12:arm64_kernel_ttbr0]
    msr  ttbr0_el1, x2
    isb

    // Fill *out (at [sp+104])
    ldr  x1, [sp, #104]
    mov  x2, #\kind_imm
    mrs  x3, esr_el1
    mrs  x4, far_el1
    str  x2, [x1, #0]
    str  x3, [x1, #8]
    str  x4, [x1, #16]

    // Restore EL1 callee-saved registers & return
    ldp  x21, x22, [sp, #16]
    ldp  x23, x24, [sp, #32]
    ldp  x25, x26, [sp, #48]
    ldp  x27, x28, [sp, #64]
    ldp  x29, x30, [sp, #80]
    ldp  x19, x20, [sp], #112
    ret
.endm

el0_sync_handler:
    SAVE_EL0_AND_RETURN 0

el0_irq_handler:
    SAVE_EL0_AND_RETURN 1

el0_fiq_handler:
    SAVE_EL0_AND_RETURN 2

el0_serror_handler:
    SAVE_EL0_AND_RETURN 3

el1_unexpected_handler:
    // If a boot-time W^X probe expects this fault, capture ESR/FAR and resume at resume_pc.
    adrp x9, arm64_wx_probe_ptr
    ldr  x9, [x9, :lo12:arm64_wx_probe_ptr]
    cbz  x9, .Lel1_real_panic
    ldr  x10, [x9, #0]
    cbz  x10, .Lel1_real_panic
    str  xzr, [x9, #0]         // active = 0
    mov  x10, #1
    str  x10, [x9, #16]        // fired = 1
    mrs  x10, esr_el1
    str  x10, [x9, #24]        // code = esr_el1
    mrs  x10, far_el1
    str  x10, [x9, #32]        // addr = far_el1
    str  xzr, [x9, #40]        // err = 0
    ldr  x10, [x9, #8]         // resume_pc
    msr  elr_el1, x10
    eret
.Lel1_real_panic:
    mrs  x0, esr_el1
    mrs  x1, elr_el1
    mrs  x2, far_el1
    bl   arm64_el1_panic
    b    .

// ---------------------------------------------------------------------------
// AArch64 Exception Vector Table (2048-byte aligned, 16 slots × 128 bytes)
// ---------------------------------------------------------------------------
    .balign 2048
    .global arm64_vectors
arm64_vectors:
    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler

    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler

    // Lower EL using AArch64 (+0x400..+0x580)
    .balign 128
    b el0_sync_handler        // +0x400: EL0 Sync
    .balign 128
    b el0_irq_handler         // +0x480: EL0 IRQ
    .balign 128
    b el0_fiq_handler         // +0x500: EL0 FIQ
    .balign 128
    b el0_serror_handler      // +0x580: EL0 SError

    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler
    .balign 128
    b el1_unexpected_handler

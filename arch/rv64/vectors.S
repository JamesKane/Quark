// SPDX-License-Identifier: BSD-2-Clause
    .option arch, +f, +d
    .section .text.vectors, "ax"

// ---------------------------------------------------------------------------
// rv64_install_vectors()
// ---------------------------------------------------------------------------
    .global rv64_install_vectors
    .type rv64_install_vectors, %function
rv64_install_vectors:
    la   t0, rv64_trap_entry
    csrw stvec, t0
    ret
    .size rv64_install_vectors, . - rv64_install_vectors

// ---------------------------------------------------------------------------
// Memory / TLB / I-cache / Timer / WFI primitives
// ---------------------------------------------------------------------------
    .global rv64_probe_asid_mask
    .type rv64_probe_asid_mask, %function
rv64_probe_asid_mask:
    csrr t0, satp
    li   t1, 0xFFFF
    slli t1, t1, 44
    or   t2, t0, t1
    csrw satp, t2
    csrr a0, satp
    csrw satp, t0
    sfence.vma zero, zero
    srli a0, a0, 44
    li   t1, 0xFFFF
    and  a0, a0, t1
    ret
    .size rv64_probe_asid_mask, . - rv64_probe_asid_mask

    .global rv64_sfence_vaddr_asid
    .type rv64_sfence_vaddr_asid, %function
rv64_sfence_vaddr_asid:
    sfence.vma a0, a1
    ret
    .size rv64_sfence_vaddr_asid, . - rv64_sfence_vaddr_asid

    .global rv64_sfence_asid
    .type rv64_sfence_asid, %function
rv64_sfence_asid:
    sfence.vma zero, a0
    ret
    .size rv64_sfence_asid, . - rv64_sfence_asid

    .global rv64_sfence_all
    .type rv64_sfence_all, %function
rv64_sfence_all:
    sfence.vma zero, zero
    ret
    .size rv64_sfence_all, . - rv64_sfence_all

    .global rv64_fence_i
    .type rv64_fence_i, %function
rv64_fence_i:
    fence.i
    ret
    .size rv64_fence_i, . - rv64_fence_i

    .global rv64_rdtime
    .type rv64_rdtime, %function
rv64_rdtime:
    csrr a0, time
    ret
    .size rv64_rdtime, . - rv64_rdtime

    .global rv64_timer_set
    .type rv64_timer_set, %function
rv64_timer_set:
    csrw 0x14D, a0             // stimecmp
    li   t0, (1 << 5)          // STIE
    csrs sie, t0
    ret
    .size rv64_timer_set, . - rv64_timer_set

    .global rv64_timer_disable
    .type rv64_timer_disable, %function
rv64_timer_disable:
    li   t0, (1 << 5)          // STIE
    csrc sie, t0
    li   t0, -1
    csrw 0x14D, t0             // stimecmp = UINT64_MAX
    ret
    .size rv64_timer_disable, . - rv64_timer_disable

    .global rv64_sip_read
    .type rv64_sip_read, %function
rv64_sip_read:
    csrr a0, sip
    ret
    .size rv64_sip_read, . - rv64_sip_read

    .global rv64_wfi
    .type rv64_wfi, %function
rv64_wfi:
    wfi
    ret
    .size rv64_wfi, . - rv64_wfi

// ---------------------------------------------------------------------------
// rv64_switch_kernel_satp(uint64_t satp_val)
// Switches satp to the strict W^X kernel Sv39 root and evicts all stale TLB
// entries (including G=1 entries from boot_l2_table).
// ---------------------------------------------------------------------------
    .global rv64_switch_kernel_satp
    .type rv64_switch_kernel_satp, %function
rv64_switch_kernel_satp:
    sfence.vma zero, zero
    csrw satp, a0
    sfence.vma zero, zero
    ret
    .size rv64_switch_kernel_satp, . - rv64_switch_kernel_satp

    .global rv64_read_satp
    .type rv64_read_satp, %function
rv64_read_satp:
    csrr a0, satp
    ret
    .size rv64_read_satp, . - rv64_read_satp

// ---------------------------------------------------------------------------
// Boot-time hardware W^X fault probes (write / read / exec)
// ---------------------------------------------------------------------------
    .global rv64_wx_probe_write
    .type rv64_wx_probe_write, %function
rv64_wx_probe_write:
    la   t2, rv64_wx_probe_ptr
    sd   a1, 0(t2)
    sd   zero, 16(a1)          // fired = 0
    la   t3, .Lrv64_write_done
    sd   t3, 8(a1)             // resume_pc
    li   t3, 1
    sd   t3, 0(a1)             // active = 1
    sd   zero, 0(a0)           // MUST take S-mode Store Page Fault (scause=15)!
.Lrv64_write_done:
    sd   zero, 0(a1)
    la   t2, rv64_wx_probe_ptr
    sd   zero, 0(t2)
    ret
    .size rv64_wx_probe_write, . - rv64_wx_probe_write

    .global rv64_wx_probe_read
    .type rv64_wx_probe_read, %function
rv64_wx_probe_read:
    la   t2, rv64_wx_probe_ptr
    sd   a1, 0(t2)
    sd   zero, 16(a1)          // fired = 0
    la   t3, .Lrv64_read_done
    sd   t3, 8(a1)             // resume_pc
    li   t3, 1
    sd   t3, 0(a1)             // active = 1
    ld   t4, 0(a0)             // MUST take S-mode Load Page Fault (scause=13)!
.Lrv64_read_done:
    sd   zero, 0(a1)
    la   t2, rv64_wx_probe_ptr
    sd   zero, 0(t2)
    ret
    .size rv64_wx_probe_read, . - rv64_wx_probe_read

    .global rv64_wx_probe_exec
    .type rv64_wx_probe_exec, %function
rv64_wx_probe_exec:
    addi sp, sp, -16
    sd   ra, 0(sp)
    la   t2, rv64_wx_probe_ptr
    sd   a1, 0(t2)
    sd   zero, 16(a1)          // fired = 0
    la   t3, .Lrv64_exec_done
    sd   t3, 8(a1)             // resume_pc
    li   t3, 1
    sd   t3, 0(a1)             // active = 1
    jalr ra, a0, 0             // MUST take S-mode Instruction Page Fault (scause=12)!
.Lrv64_exec_done:
    la   t2, rv64_wx_probe_ptr
    ld   a1, 0(t2)
    sd   zero, 0(a1)
    sd   zero, 0(t2)
    ld   ra, 0(sp)
    addi sp, sp, 16
    ret
    .size rv64_wx_probe_exec, . - rv64_wx_probe_exec

// ---------------------------------------------------------------------------
// void rv64_enter_umode(Rv64TrapFrame* tf, uint64_t satp_val, Rv64TrapResult* out)
// Saves S-mode callee-saved regs + (tf, out) on kernel SP, sets sscratch = kernel SP,
// switches satp, restores U-mode FP + GPRs + sepc + sstatus, and srets to U-mode.
// ---------------------------------------------------------------------------
    .global rv64_enter_umode
    .type rv64_enter_umode, %function
rv64_enter_umode:
    addi sp, sp, -144
    sd   ra,  0(sp)
    sd   s0,  8(sp)
    sd   s1,  16(sp)
    sd   s2,  24(sp)
    sd   s3,  32(sp)
    sd   s4,  40(sp)
    sd   s5,  48(sp)
    sd   s6,  56(sp)
    sd   s7,  64(sp)
    sd   s8,  72(sp)
    sd   s9,  80(sp)
    sd   s10, 88(sp)
    sd   s11, 96(sp)
    sd   gp,  104(sp)          // Save S-mode gp & tp so U-mode values never leak into C++
    sd   tp,  112(sp)
    sd   a0,  120(sp)          // tf
    sd   a2,  128(sp)          // out

    // Switch to user address space (Sv39, per-domain ASID; kernel entries are G=1)
    csrw satp, a1

    // Ensure FS=Dirty in S-mode while restoring U-mode FP state
    li   t0, (3 << 13)
    csrs sstatus, t0

    // Restore U-mode FP state from tf + 272
    addi t0, a0, 272
    fld  f0,  0(t0)
    fld  f1,  8(t0)
    fld  f2,  16(t0)
    fld  f3,  24(t0)
    fld  f4,  32(t0)
    fld  f5,  40(t0)
    fld  f6,  48(t0)
    fld  f7,  56(t0)
    fld  f8,  64(t0)
    fld  f9,  72(t0)
    fld  f10, 80(t0)
    fld  f11, 88(t0)
    fld  f12, 96(t0)
    fld  f13, 104(t0)
    fld  f14, 112(t0)
    fld  f15, 120(t0)
    fld  f16, 128(t0)
    fld  f17, 136(t0)
    fld  f18, 144(t0)
    fld  f19, 152(t0)
    fld  f20, 160(t0)
    fld  f21, 168(t0)
    fld  f22, 176(t0)
    fld  f23, 184(t0)
    fld  f24, 192(t0)
    fld  f25, 200(t0)
    fld  f26, 208(t0)
    fld  f27, 216(t0)
    fld  f28, 224(t0)
    fld  f29, 232(t0)
    fld  f30, 240(t0)
    fld  f31, 248(t0)
    ld   t1,  256(t0)
    fscsr t1

    // Load sepc and update sstatus via RMW (preserving UXL and reserved bits!)
    ld   t0, 256(a0)
    csrw sepc, t0
    csrr t0, sstatus
    li   t1, (1 << 1) | (1 << 8) | (3 << 13) | (1 << 18) | (1 << 19)
    not  t1, t1
    and  t0, t0, t1            // Clear SIE, SPP (U-mode), FS, SUM, MXR
    li   t1, (1 << 5) | (3 << 13)
    or   t0, t0, t1            // Set SPIE=1, FS=Dirty
    csrw sstatus, t0

    // Save kernel SP in sscratch for trap entry
    csrw sscratch, sp

    // Restore U-mode x1..x31 from tf (a0 = x10 restored last!)
    ld   ra,  8(a0)
    ld   sp,  16(a0)
    ld   gp,  24(a0)
    ld   tp,  32(a0)
    ld   t0,  40(a0)
    ld   t1,  48(a0)
    ld   t2,  56(a0)
    ld   s0,  64(a0)
    ld   s1,  72(a0)
    ld   a1,  88(a0)
    ld   a2,  96(a0)
    ld   a3,  104(a0)
    ld   a4,  112(a0)
    ld   a5,  120(a0)
    ld   a6,  128(a0)
    ld   a7,  136(a0)
    ld   s2,  144(a0)
    ld   s3,  152(a0)
    ld   s4,  160(a0)
    ld   s5,  168(a0)
    ld   s6,  176(a0)
    ld   s7,  184(a0)
    ld   s8,  192(a0)
    ld   s9,  200(a0)
    ld   s10, 208(a0)
    ld   s11, 216(a0)
    ld   t3,  224(a0)
    ld   t4,  232(a0)
    ld   t5,  240(a0)
    ld   t6,  248(a0)
    ld   a0,  80(a0)
    sret
    .size rv64_enter_umode, . - rv64_enter_umode

// ---------------------------------------------------------------------------
// S-mode Trap Vector (4-byte aligned, Direct mode)
// ---------------------------------------------------------------------------
    .balign 4
    .global rv64_trap_entry
    .type rv64_trap_entry, %function
rv64_trap_entry:
    // Swap SP with sscratch: if 0, this trap came from S-mode -> panic!
    csrrw sp, sscratch, sp
    beqz  sp, .Ls_unexpected_trap

    // Now sp == kernel SP (144-byte frame from rv64_enter_umode), sscratch == user SP.
    // Temporarily stash t0 at 136(sp) so we can load tf from 120(sp).
    sd   t0, 136(sp)
    ld   t0, 120(sp)           // t0 = tf

    sd   ra,  8(t0)
    sd   gp,  24(t0)
    sd   tp,  32(t0)
    sd   t1,  48(t0)
    sd   t2,  56(t0)
    sd   s0,  64(t0)
    sd   s1,  72(t0)
    sd   a0,  80(t0)
    sd   a1,  88(t0)
    sd   a2,  96(t0)
    sd   a3,  104(t0)
    sd   a4,  112(t0)
    sd   a5,  120(t0)
    sd   a6,  128(t0)
    sd   a7,  136(t0)
    sd   s2,  144(t0)
    sd   s3,  152(t0)
    sd   s4,  160(t0)
    sd   s5,  168(t0)
    sd   s6,  176(t0)
    sd   s7,  184(t0)
    sd   s8,  192(t0)
    sd   s9,  200(t0)
    sd   s10, 208(t0)
    sd   s11, 216(t0)
    sd   t3,  224(t0)
    sd   t4,  232(t0)
    sd   t5,  240(t0)
    sd   t6,  248(t0)

    // Save user t0 and user SP (from sscratch), and clear sscratch = 0 (now in S-mode!)
    ld   t1, 136(sp)
    sd   t1, 40(t0)
    csrrw t1, sscratch, zero
    sd   t1, 16(t0)

    // Save sepc and sstatus
    csrr t1, sepc
    sd   t1, 256(t0)
    csrr t1, sstatus
    sd   t1, 264(t0)

    // Ensure FS=Dirty while saving U-mode FP state into tf + 272
    li   t2, (3 << 13)
    csrs sstatus, t2
    addi t1, t0, 272
    fsd  f0,  0(t1)
    fsd  f1,  8(t1)
    fsd  f2,  16(t1)
    fsd  f3,  24(t1)
    fsd  f4,  32(t1)
    fsd  f5,  40(t1)
    fsd  f6,  48(t1)
    fsd  f7,  56(t1)
    fsd  f8,  64(t1)
    fsd  f9,  72(t1)
    fsd  f10, 80(t1)
    fsd  f11, 88(t1)
    fsd  f12, 96(t1)
    fsd  f13, 104(t1)
    fsd  f14, 112(t1)
    fsd  f15, 120(t1)
    fsd  f16, 128(t1)
    fsd  f17, 136(t1)
    fsd  f18, 144(t1)
    fsd  f19, 152(t1)
    fsd  f20, 160(t1)
    fsd  f21, 168(t1)
    fsd  f22, 176(t1)
    fsd  f23, 184(t1)
    fsd  f24, 192(t1)
    fsd  f25, 200(t1)
    fsd  f26, 208(t1)
    fsd  f27, 216(t1)
    fsd  f28, 224(t1)
    fsd  f29, 232(t1)
    fsd  f30, 240(t1)
    fsd  f31, 248(t1)
    frcsr t2
    sd   t2,  256(t1)

    // Restore hardened W^X kernel root page table (ASID 0) into satp so S-mode never runs on a
    // user domain's root page table that space_retire() might subsequently free and zero!
    // Panic loudly if rv64_kernel_satp were ever 0 instead of silently disabling paging.
    la   t1, rv64_kernel_satp
    ld   t1, 0(t1)
    beqz t1, .Ls_real_panic
    csrw satp, t1

    // Fill *out (at 128(sp)) with {scause, stval}
    ld   t1, 128(sp)
    csrr t2, scause
    sd   t2, 0(t1)
    csrr t2, stval
    sd   t2, 8(t1)

    // Restore S-mode callee-saved registers + gp/tp & return from rv64_enter_umode
    ld   ra,  0(sp)
    ld   s0,  8(sp)
    ld   s1,  16(sp)
    ld   s2,  24(sp)
    ld   s3,  32(sp)
    ld   s4,  40(sp)
    ld   s5,  48(sp)
    ld   s6,  56(sp)
    ld   s7,  64(sp)
    ld   s8,  72(sp)
    ld   s9,  80(sp)
    ld   s10, 88(sp)
    ld   s11, 96(sp)
    ld   gp,  104(sp)
    ld   tp,  112(sp)
    addi sp, sp, 144
    ret

.Ls_unexpected_trap:
    csrrw sp, sscratch, sp
    // If a boot-time W^X probe expects this S-mode fault, capture scause/stval & resume.
    la   t0, rv64_wx_probe_ptr
    ld   t0, 0(t0)
    beqz t0, .Ls_real_panic
    ld   t1, 0(t0)
    beqz t1, .Ls_real_panic
    sd   zero, 0(t0)           // active = 0
    li   t1, 1
    sd   t1, 16(t0)            // fired = 1
    csrr t1, scause
    sd   t1, 24(t0)            // code = scause
    csrr t1, stval
    sd   t1, 32(t0)            // addr = stval
    sd   zero, 40(t0)          // err = 0
    ld   t1, 8(t0)             // resume_pc
    csrw sepc, t1
    sret
.Ls_real_panic:
    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    call rv64_s_panic
    j    .
    .size rv64_trap_entry, . - rv64_trap_entry

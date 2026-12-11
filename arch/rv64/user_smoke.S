// SPDX-License-Identifier: BSD-2-Clause
// Position-independent U-mode userspace test suite for QEMU rv64:
//   1. BootInfo + TimeNow + MemCreate + RegionMap + U-mode Sv39 RW (MARK 0x1337/0xCAFE)
//   2. Multi-domain creation + W^X MemCloneCow(ReadExec) + Cross-domain IPC (MARK IPC)
//   3. Per-domain Sv39 ASID TLB isolation (same VA 0x1_0005_0000) + FP isolation (MARK ASID+FP)
//   4. Real U-mode Store Page Fault + FaultBind + demand-map + FaultResolve(Resume), then an
//      untagged ecall reflected as ForeignTrap + FaultResolve(EmulateReturn) (MARK FAULT)
//   5. Real Sstc timer IRQ (U-mode + ExitIdle WFI) + DomainKill/space_retire (MARK TIMER)
    .option arch, +f, +d
    .section .rodata.user_smoke, "a"
    .balign 16
    .global rv64_user_smoke_start
    .global rv64_user_smoke_end
rv64_user_smoke_start:
    mv   s0, a0               // s0 = boot_info_va
    addi sp, sp, -384         // [sp+0..303]=MsgBlock, [sp+304..351]=batch items

    // -----------------------------------------------------------------------
    // 1. Verify BootInfo::magic == "QUARKBOO" (0x515541524B424F4F)
    // -----------------------------------------------------------------------
    ld   t0, 0x00(s0)
    li   t1, 0x515541524B424F4F
    bne  t0, t1, .Lfail_step1

    ld   s1, 0x30(s0)         // s1 = root_region
    ld   s2, 0x38(s0)         // s2 = root_sched

    // TimeNow (0x38)
    li   a7, 0x51000038
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    beqz a1, .Lfail_step1

    // SchedInfo (0x17) on root_sched: Time -> (CPU ns, throttles = 0, bound threads >= 1),
    // Class -> (0 = Fixed, priority, 0); a second Time read is non-zero and monotonic.
    li   a7, 0x51000017
    mv   a0, s2
    li   a1, 0                // SchedQuery::Time
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    bnez a2, .Lfail_step1
    beqz a3, .Lfail_step1
    mv   s3, a1               // s3 = first runtime_ns (s3 is set later to child_dom)
    li   a7, 0x51000017
    mv   a0, s2
    li   a1, 1                // SchedQuery::Class
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    bnez a1, .Lfail_step1
    li   a7, 0x51000017
    mv   a0, s2
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    beqz a1, .Lfail_step1
    bltu a1, s3, .Lfail_step1

    // Tracing (0x47-0x49): a GLOBAL session over class SYSCALL records, in order, START's EXIT,
    // TimeNow's ENTER (number 0x38) and EXIT, and STOP's ENTER. The ring is the kernel's .bss.
    ld   a0, 0x28(s0)         // self_domain
    li   a7, 0x51000047
    li   a1, 1                // GLOBAL
    li   a2, 1                // class mask: SYSCALL
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    sd   a1, 352(sp)          // trace handle
    li   a7, 0x51000048
    ld   a0, 352(sp)
    li   a1, 0                // START
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    li   a7, 0x51000038       // TimeNow
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    li   a7, 0x51000048
    ld   a0, 352(sp)
    li   a1, 1                // STOP
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    li   a7, 0x51000049
    ld   a0, 352(sp)
    mv   a1, sp               // buffer: the MsgBlock area (not yet in use)
    li   a2, 8
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    li   t0, 4
    bne  a1, t0, .Lfail_step1
    lhu  t1, 60(sp)           // record 1: event (SYSCALL.ENTER = 0)
    bnez t1, .Lfail_step1
    ld   t1, 72(sp)           // record 1: arg0 = syscall number
    li   t0, 0x38
    bne  t1, t0, .Lfail_step1

    // MemCreate (0x18): 1 RW page for root private VA 0x0001_0005_0000 (va_page = 0x50)
    li   a7, 0x51000018
    li   a0, 1
    li   a1, 2                // PageProt::ReadWrite
    li   a2, 0                // CoherenceClass::Cached
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1

    mv   a0, s1
    // a1 already holds root_priv_mem
    li   a2, 2
    li   a3, 0x50
    jal  ra, .Lmap_one
    bnez a0, .Lfail_step1

    // Verify U-mode Sv39 read/write at 0x0001_0005_0000
    li   t0, 0x000100050000
    li   t1, 0xCAFEBABE12345678
    sd   t1, 0(t0)
    ld   t2, 0(t0)
    bne  t1, t2, .Lfail_step1

    // MARK 0: 0x1337 / 0xCAFE
    li   a1, 0x1337
    li   a2, 0xCAFE
    jal  ra, .Ldebug_mark

    // -----------------------------------------------------------------------
    // 2. Create child domain, map child code (W^X MemCloneCow), stack, private page
    // -----------------------------------------------------------------------
    // DomainCreate (0x06): frames=16, objects=32, policy=0
    li   a7, 0x51000006
    li   a0, 16
    li   a1, 32
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   s3, a1               // s3 = child_dom

    // DomainRootRegion (0x3B): s4 = child_root_region
    li   a7, 0x5100003B
    mv   a0, s3
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   s4, a1               // s4 = child_root_region

    // Create RW staging page for child code, map at root va_page=0x51 (0x0001_0005_1000)
    li   a7, 0x51000018
    li   a0, 1
    li   a1, 2
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   s9, a1               // s9 = tmp_code_mem

    mv   a0, s1
    mv   a1, s9
    li   a2, 2
    li   a3, 0x51
    jal  ra, .Lmap_one
    bnez a0, .Lfail_step2

    // Copy .Lchild_worker_start..end into 0x0001_0005_1000 using PC-relative lla
    lla  t0, .Lchild_worker_start
    lla  t1, .Lchild_worker_end
    li   t2, 0x000100051000
.Lcopy_child_code:
    bgeu t0, t1, .Lcopy_child_done
    lw   t3, 0(t0)
    sw   t3, 0(t2)
    addi t0, t0, 4
    addi t2, t2, 4
    j    .Lcopy_child_code
.Lcopy_child_done:

    // MemCloneCow (0x19): clone tmp_code_mem as ReadExec (3) -> child_code_mem
    li   a7, 0x51000019
    mv   a0, s9
    li   a1, 3                // PageProt::ReadExec
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2

    // Map child_code_mem into child_root_region at va_page=0x10 (0x0001_0001_0000, RX)
    mv   a0, s4
    // a1 = child_code_mem
    li   a2, 3
    li   a3, 0x10
    jal  ra, .Lmap_one
    bnez a0, .Lfail_step2

    // Create & map child stack at child va_page=0x20 (0x0001_0002_0000, RW)
    li   a7, 0x51000018
    li   a0, 1
    li   a1, 2
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   a0, s4
    li   a2, 2
    li   a3, 0x20
    jal  ra, .Lmap_one
    bnez a0, .Lfail_step2

    // Create & map child private data page at SAME VA 0x0001_0005_0000 (va_page=0x50, RW)
    li   a7, 0x51000018
    li   a0, 1
    li   a1, 2
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   a0, s4
    li   a2, 2
    li   a3, 0x50
    jal  ra, .Lmap_one
    bnez a0, .Lfail_step2

    // EndpointCreate (0x1F): s5 = ipc_ep, s6 = fault_ep
    li   a7, 0x5100001F
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   s5, a1

    li   a7, 0x5100001F
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   s6, a1

    // CapCopy (0x03): copy ipc_ep into child_dom with rights Call|Recv (0x0006)
    addi t0, sp, 304
    sd   zero, 0(t0)
    sd   zero, 8(t0)
    sd   zero, 16(t0)
    li   t1, 0x0006
    sh   t1, 0x04(t0)
    sd   s5, 0x08(t0)
    li   a7, 0x51000003
    mv   a0, s3               // dst_domain = child_dom
    mv   a1, t0               // items_va
    li   a2, 1                // count = 1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    addi t0, sp, 304
    ld   s7, 0x10(t0)         // s7 = child_ep

    // FaultBind (0x12): bind fault_ep to child_dom
    li   a7, 0x51000012
    mv   a0, s3
    mv   a1, s6
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2

    // ThreadCreate (0x0A): child_dom, pc=0x0001_0001_0000, sp=0x0001_0002_1000, arg=child_ep
    li   a7, 0x5100000A
    mv   a0, s3
    li   a1, 0x000100010000
    li   a2, 0x000100021000
    mv   a3, s7
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2
    mv   s8, a1               // s8 = child_thread

    // ThreadStart (0x0B): child_thread, root_sched, cpu=0 (floating)
    li   a7, 0x5100000B
    mv   a0, s8
    mv   a1, s2
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step2

    // -----------------------------------------------------------------------
    // 3. Cross-domain IPC + ASID TLB Isolation + FP Isolation
    // -----------------------------------------------------------------------
    // Write root's private sentinel 0x1111_2222_3333_4444 to VA 0x0001_0005_0000
    li   t0, 0x000100050000
    li   t1, 0x1111222233334444
    sd   t1, 0(t0)

    // Load root's FP sentinels into f0 & f1
    li   t0, 0xAAAABBBBCCCCDDDD
    li   t1, 0x123456789ABCDEF0
    fmv.d.x f0, t0
    fmv.d.x f1, t1

    // Zero MsgBlock header at [sp] and set tag = 0x42
    sd   zero, 0(sp)
    sd   zero, 8(sp)
    sd   zero, 16(sp)
    sd   zero, 24(sp)
    sd   zero, 32(sp)
    sd   zero, 40(sp)
    li   t0, 0x42
    sd   t0, 0(sp)

    // IpcCall (0x20): ep=ipc_ep, msg=sp, deadline=-1 (DeadlineNever)
    li   a7, 0x51000020
    mv   a0, s5
    mv   a1, sp
    li   a2, -1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step3

    // Verify child replied with tag == 0x142
    ld   t0, 0(sp)
    li   t1, 0x142
    bne  t0, t1, .Lfail_step3

    // MARK 1: IPC
    li   a1, 0x1001
    li   a2, 0xABCD
    jal  ra, .Ldebug_mark

    // Verify per-domain address-space isolation & FP save/restore.
    // Note: QEMU flushes its soft TLB on ASID changes, so this validates per-domain page tables
    // and FP context switching rather than hardware ASID TLB retention.
    li   t0, 0x000100050000
    li   t1, 0x1111222233334444
    ld   t2, 0(t0)
    bne  t1, t2, .Lfail_step3

    // Verify FP isolation: root f0 & f1 MUST still hold {0xAAAABBBBCCCCDDDD, 0x123456789ABCDEF0}
    fmv.x.d t2, f0
    fmv.x.d t3, f1
    li   t0, 0xAAAABBBBCCCCDDDD
    li   t1, 0x123456789ABCDEF0
    bne  t2, t0, .Lfail_step3
    bne  t3, t1, .Lfail_step3

    // MARK 2: ASID+FP
    li   a1, 0x1002
    li   a2, 0xF0F0
    jal  ra, .Ldebug_mark

    // -----------------------------------------------------------------------
    // 4. Real U-mode Store Page Fault + FaultBind + Demand-Map + FaultResolve(Resume)
    // -----------------------------------------------------------------------
    // IpcRecv (0x21) on fault_ep (s6), deadline = -1
    li   a7, 0x51000021
    mv   a0, s6
    mv   a1, sp
    li   a2, -1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4
    mv   s9, a1               // s9 = fault_token

    // Verify FaultInfoWire at [sp + 0x30]:
    //   +0x30: fault_class == 0 (MemoryAccess)
    //   +0x34: access == 2 (write)
    //   +0x38: address == 0x0001_0006_0000
    lwu  t0, 0x30(sp)
    bnez t0, .Lfail_step4
    lwu  t0, 0x34(sp)
    li   t1, 2
    bne  t0, t1, .Lfail_step4
    ld   t0, 0x38(sp)
    li   t1, 0x000100060000
    bne  t0, t1, .Lfail_step4

    // Allocate 1 RW page and demand-map into child_root_region at va_page=0x60
    li   a7, 0x51000018
    li   a0, 1
    li   a1, 2
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4
    mv   a0, s4
    li   a2, 2
    li   a3, 0x60
    jal  ra, .Lmap_one
    bnez a0, .Lfail_step4

    // FaultResolve (0x13): token=s9, disposition=0 (FaultResume)
    li   a7, 0x51000013
    mv   a0, s9
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4

    // Second fault: child issues an untagged ecall (a7 = 0x38, no 0x5100_0000 tag), which
    // the kernel MUST reflect as FaultClass::ForeignTrap (4) instead of executing TimeNow.
    li   a7, 0x51000021
    mv   a0, s6
    mv   a1, sp
    li   a2, -1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4
    mv   s9, a1               // s9 = fault_token
    lwu  t0, 0x30(sp)         // fault_class == 4 (ForeignTrap)
    li   t1, 4
    bne  t0, t1, .Lfail_step4
    ld   t0, 0x48(sp)         // code == raw a7
    li   t1, 0x38
    bne  t0, t1, .Lfail_step4
    ld   t0, 0x40(sp)         // pc = the ecall, inside child text page 0x0001_0001_0000
    srli t0, t0, 12
    li   t1, 0x100010     // 0x0001_0001_0000 >> 12
    bne  t0, t1, .Lfail_step4

    // THREAD_WRITE_STATE validation on a real saved frame (rv64-abi.md §2), using the ThreadCap
    // delivered with the fault (caps[0] at msg + 0x10). The MsgBlock area is reused as the
    // 272-byte General image. t3..t5 survive ecalls (all non-result GPRs are preserved).
    ld   t3, 0x10(sp)         // t3 = faulted thread's ThreadCap
    li   a7, 0x5100000F       // ThreadReadState(t3, General, sp, 272)
    mv   a0, t3
    li   a1, 0
    mv   a2, sp
    li   a3, 272
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4
    li   t1, 272
    bne  a1, t1, .Lfail_step4
    jal  ra, .Lwrite_state    // unchanged image (real sstatus: SPIE/FS/UXL/SD) -> Ok
    bnez a0, .Lfail_step4
    ld   t4, 0x100(sp)        // pc = 0 -> Invalid
    sd   zero, 0x100(sp)
    jal  ra, .Lwrite_state
    li   t1, 0x11
    bne  a0, t1, .Lfail_step4
    sd   t4, 0x100(sp)
    ld   t4, 0x108(sp)        // status |= SUM -> Invalid
    li   t5, (1 << 18)
    or   t5, t4, t5
    sd   t5, 0x108(sp)
    jal  ra, .Lwrite_state
    li   t1, 0x11
    bne  a0, t1, .Lfail_step4
    sd   t4, 0x108(sp)
    ld   t4, 0x10(sp)         // sp (x2) = user_hi (1 << 38) -> Invalid (was an off-by-one)
    li   t5, 1
    slli t5, t5, 38
    sd   t5, 0x10(sp)
    jal  ra, .Lwrite_state
    li   t1, 0x11
    bne  a0, t1, .Lfail_step4
    sd   t4, 0x10(sp)
    jal  ra, .Lwrite_state    // restored image -> Ok
    bnez a0, .Lfail_step4
    li   a7, 0x51000013       // FaultResolve(token, EmulateReturn 0xE0E0/0x5A5A, carry=1)
    mv   a0, s9
    li   a1, 1
    li   a2, 0xE0E0
    li   a3, 0x5A5A
    li   a4, 1
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4

    // Wait for child's confirmation IpcCall on ipc_ep (tag == 0xFA17)
    li   a7, 0x51000021
    mv   a0, s5
    mv   a1, sp
    li   a2, -1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4
    mv   s9, a1               // s9 = reply_token
    ld   t0, 0(sp)
    li   t1, 0xFA17
    bne  t0, t1, .Lfail_step4

    // Reply to child
    addi t0, sp, 304
    sd   zero, 0(t0)
    sd   s9, 0x08(t0)
    sd   sp, 0x10(t0)
    li   a7, 0x51000022
    mv   a0, t0
    li   a1, 1
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step4

    // MARK 3: FAULT
    li   a1, 0x1003
    li   a2, 0xFA17
    jal  ra, .Ldebug_mark

    // -----------------------------------------------------------------------
    // 5. Real Sstc Timer IRQ (U-mode spin + ExitIdle WFI) + DomainKill/space_retire
    // -----------------------------------------------------------------------
    // Yield once so child blocks on 1 ms timed IpcRecv (arms stimecmp while root runs in U-mode!)
    li   a7, 0x5100000D
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall

    // Spin in U-mode (exercising U-mode STIP interrupt!) then yield & poll until child sends 0x71E5
.Lwait_umode_irq:
    li   t0, 1024
.Lspin_umode:
    addi t0, t0, -1
    bnez t0, .Lspin_umode
    li   a7, 0x5100000D             // ThreadYield
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    li   a7, 0x51000021             // IpcRecv(ipc_ep, sp, DeadlinePoll=0)
    mv   a0, s5
    mv   a1, sp
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    li   t0, 0x07             // Status::WouldBlock
    beq  a0, t0, .Lwait_umode_irq
    bnez a0, .Lfail_step5
    mv   s9, a1               // s9 = reply_token
    ld   t0, 0(sp)
    li   t1, 0x71E5
    bne  t0, t1, .Lfail_step5

    // Reply to child so it exits cleanly
    addi t0, sp, 304
    sd   zero, 0(t0)
    sd   s9, 0x08(t0)
    sd   sp, 0x10(t0)
    li   a7, 0x51000022
    mv   a0, t0
    li   a1, 1
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step5

    // On several CPUs the child may already have exited, which tears its domain down: Revoked.
    // DomainKill (0x07) child_dom -> exercises space_retire() while S-mode runs on boot_l2_table!
    li   a7, 0x51000007
    mv   a0, s3
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    beqz a0, 9f
    li   t0, 2
    bne  a0, t0, .Lfail_step5
9:

    // t0 = TimeNow()
    li   a7, 0x51000038
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step5
    li   t0, 2000000          // 2 ms
    add  s9, a1, t0           // s9 = deadline

    // Timed IpcRecv (0x21) -> ExitIdle WFI -> Sstc STIP wakeup -> Status::TimedOut (0x08)
    li   a7, 0x51000021
    mv   a0, s5
    mv   a1, sp
    mv   a2, s9
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    li   t0, 0x08             // Status::TimedOut
    bne  a0, t0, .Lfail_step5

    // t1 = TimeNow(); verify t1 >= deadline
    li   a7, 0x51000038
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step5
    bltu a1, s9, .Lfail_step5

    // MARK 4: TIMER
    li   a1, 0x1004
    li   a2, 0x71E5
    jal  ra, .Ldebug_mark

    // DebugOp(finish=1, code=0) -> clean ExitHalt{0}!
    li   a7, 0x51000039
    li   a0, 1
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall

.Lfail_step1:
    li   a1, 1
    j    .Lfail_code
.Lfail_step2:
    li   a1, 2
    j    .Lfail_code
.Lfail_step3:
    li   a1, 3
    j    .Lfail_code
.Lfail_step4:
    li   a1, 4
    j    .Lfail_code
.Lfail_step5:
    li   a1, 5
.Lfail_code:
    li   a7, 0x51000039
    li   a0, 1
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    j    .Lfail_code

// Helper: .Lmap_one(a0=region, a1=mem, a2=prot, a3=va_page) -> a0=status
.Lmap_one:
    addi t0, sp, 304
    sd   zero, 0(t0)
    sd   zero, 8(t0)
    sd   zero, 16(t0)
    sd   zero, 24(t0)
    sd   zero, 32(t0)
    sb   a2,   0x04(t0)       // prot
    sd   a1,   0x08(t0)       // backing
    li   t1,   1
    sw   t1,   0x14(t0)       // pages = 1
    sd   a3,   0x18(t0)       // va_page
    li   a7,   0x5100001C           // RegionMap
    mv   a1,   t0             // items_va
    li   a2,   1              // count = 1
    li   a3,   0
    li   a4,   0
    li   a5,   0
    ecall
    ret

// Helper: .Lwrite_state() -> a0 = status of ThreadWriteState(t3, General, sp, 272)
.Lwrite_state:
    li   a7, 0x51000010
    mv   a0, t3
    li   a1, 0
    mv   a2, sp
    li   a3, 272
    li   a4, 0
    li   a5, 0
    ecall
    ret

// Helper: .Ldebug_mark(a1=a, a2=b)
.Ldebug_mark:
    li   a7, 0x51000039
    li   a0, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lfail_step1
    ret

// ---------------------------------------------------------------------------
// Child Domain Worker (copied into child_dom at 0x0001_0001_0000, ASID 2)
// Entered with a0 = child_ep
// ---------------------------------------------------------------------------
    .balign 16
.Lchild_worker_start:
    mv   s0, a0               // s0 = child_ep
    addi sp, sp, -352         // [sp+0..303]=MsgBlock, [sp+304..327]=ReplyItem

    // Write child's private sentinel 0x5555_6666_7777_8888 to SAME VA 0x0001_0005_0000
    li   t0, 0x000100050000
    li   t1, 0x5555666677778888
    sd   t1, 0(t0)

    // Load child's FP sentinels into f0 & f1 (testing FP isolation vs root!)
    li   t0, 0xDEADBEEFCAFEBABE
    li   t1, 0xFEDCBA9876543210
    fmv.d.x f0, t0
    fmv.d.x f1, t1

    // IpcRecv (0x21) from root on child_ep
    li   a7, 0x51000021
    mv   a0, s0
    mv   a1, sp
    li   a2, -1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lchild_fail
    mv   s1, a1               // s1 = reply_token

    // Verify tag == 0x42
    ld   t0, 0(sp)
    li   t1, 0x42
    bne  t0, t1, .Lchild_fail

    // IpcReply (0x22) with tag = 0x142
    sd   zero, 0(sp)
    sd   zero, 8(sp)
    sd   zero, 16(sp)
    sd   zero, 24(sp)
    sd   zero, 32(sp)
    sd   zero, 40(sp)
    li   t0, 0x142
    sd   t0, 0(sp)
    addi t0, sp, 304
    sd   zero, 0(t0)
    sd   s1, 0x08(t0)
    sd   sp, 0x10(t0)
    li   a7, 0x51000022
    mv   a0, t0
    li   a1, 1
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lchild_fail

    // Trigger real U-mode Store Page Fault by writing to unmapped VA 0x0001_0006_0000!
    li   t0, 0x000100060000
    li   t1, 0xFACEB00C12345678
    sd   t1, 0(t0)            // <-- Faults here! Root demand-maps & FaultResume!
    ld   t2, 0(t0)
    bne  t1, t2, .Lchild_fail

    // Untagged pre-ABI ecall (a7 = 0x38): MUST NOT run TimeNow. Reflected as ForeignTrap;
    // root emulates its return (a0/a1 + t0 error flag) and we continue after the ecall.
    li   a0, 0xBEEF
    li   a1, 0
    li   t0, 0
    li   a7, 0x38
    ecall
    li   t1, 1
    bne  t0, t1, .Lchild_fail
    li   t1, 0xE0E0
    bne  a0, t1, .Lchild_fail
    li   t1, 0x5A5A
    bne  a1, t1, .Lchild_fail

    // Confirm fault recovery to root via IpcCall(tag = 0xFA17)
    sd   zero, 0(sp)
    sd   zero, 8(sp)
    sd   zero, 16(sp)
    sd   zero, 24(sp)
    sd   zero, 32(sp)
    sd   zero, 40(sp)
    li   t0, 0xFA17
    sd   t0, 0(sp)
    li   a7, 0x51000020
    mv   a0, s0
    mv   a1, sp
    li   a2, -1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lchild_fail

    // Sleep 1 ms via timed IpcRecv while root spins in U-mode (exercises U-mode STIP IRQ!)
    li   a7, 0x51000038             // TimeNow
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lchild_fail
    li   t0, 1000000          // 1 ms
    add  a2, a1, t0
    li   a7, 0x51000021             // IpcRecv(child_ep, sp, t0 + 1ms) -> TimedOut (0x08)
    mv   a0, s0
    mv   a1, sp
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    li   t0, 0x08
    bne  a0, t0, .Lchild_fail

    // Notify root that our timer woke us (tag = 0x71E5)
    sd   zero, 0(sp)
    sd   zero, 8(sp)
    sd   zero, 16(sp)
    sd   zero, 24(sp)
    sd   zero, 32(sp)
    sd   zero, 40(sp)
    li   t0, 0x71E5
    sd   t0, 0(sp)
    li   a7, 0x51000020
    mv   a0, s0
    mv   a1, sp
    li   a2, -1
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    bnez a0, .Lchild_fail

    // ThreadExit (0x0C) cleanly
    li   a7, 0x5100000C
    li   a0, 0
    li   a1, 0
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall

    // Fail loudly via DebugOp(finish=1, code=9) instead of letting root hang until timeout
.Lchild_fail:
    li   a7, 0x51000039
    li   a0, 1
    li   a1, 9
    li   a2, 0
    li   a3, 0
    li   a4, 0
    li   a5, 0
    ecall
    j    .Lchild_fail
    .balign 16
.Lchild_worker_end:

    .balign 16
rv64_user_smoke_end:

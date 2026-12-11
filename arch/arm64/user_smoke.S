// SPDX-License-Identifier: BSD-2-Clause
// Position-independent EL0 userspace test suite for QEMU arm64:
//   1. BootInfo + TimeNow + MemCreate + RegionMap + EL0 MMU RW (MARK 0x1337/0xCAFE)
//   2. Multi-domain creation + W^X MemCloneCow(ReadExec) + Cross-domain IPC (MARK IPC)
//   3. Per-domain ASID/nG TLB isolation (same VA 0x1_0005_0000) + FP/SIMD isolation (MARK ASID+FP)
//   4. Real EL0 Data Abort + FaultBind + demand-map + FaultResolve(Resume), then a legacy
//      `svc #0` reflected as ForeignTrap + FaultResolve(EmulateReturn) (MARK FAULT)
//   5. Real GICv2 + CNTV timer IRQ + ExitIdle WFI wakeup via timed IpcRecv (MARK TIMER)
    .arch armv8-a+fp+simd
    .section .rodata.user_smoke, "a"
    .balign 16
    .global arm64_user_smoke_start
    .global arm64_user_smoke_end
arm64_user_smoke_start:
    // Save BootInfo pointer and reserve 384 bytes on stack for MsgBlock (304B) + batch items (48B)
    mov  x19, x0
    sub  sp, sp, #384
    // Stack layout:
    //   [sp + 0..303]   : MsgBlock (304 bytes)
    //   [sp + 304..351] : MapItem (40B) / CopyItem (24B) / ReplyItem (24B)

    // -----------------------------------------------------------------------
    // 1. Verify BootInfo::magic == "QUARKBOO" (0x515541524B424F4F)
    // -----------------------------------------------------------------------
    ldr  x1, [x19, #0x00]
    movz x2, #0x4F4F
    movk x2, #0x4B42, lsl #16
    movk x2, #0x4152, lsl #32
    movk x2, #0x5155, lsl #48
    cmp  x1, x2
    b.ne .Lfail

    ldr  x20, [x19, #0x30]    // x20 = root_region
    ldr  x21, [x19, #0x38]    // x21 = root_sched

    // TimeNow (0x38)
    mov  x16, #0x38
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    cbz  x1, .Lfail

    // SchedInfo (0x17) on root_sched: Time -> (CPU ns, throttles = 0, bound threads >= 1),
    // Class -> (0 = Fixed, priority, 0); a second Time read is non-zero and monotonic.
    mov  x16, #0x17
    mov  x0, x21
    mov  x1, #0               // SchedQuery::Time
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    cbnz x2, .Lfail
    cbz  x3, .Lfail
    mov  x22, x1              // x22 = first runtime_ns (x22 is set later to child_dom)
    mov  x16, #0x17
    mov  x0, x21
    mov  x1, #1               // SchedQuery::Class
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    cbnz x1, .Lfail
    mov  x16, #0x17
    mov  x0, x21
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    cbz  x1, .Lfail
    cmp  x1, x22
    b.lo .Lfail

    // Tracing (0x47-0x49): a GLOBAL session over class SYSCALL records, in order, START's EXIT,
    // TimeNow's ENTER (number 0x38) and EXIT, and STOP's ENTER. The ring is the kernel's .bss.
    ldr  x0, [x19, #0x28]     // self_domain
    mov  x16, #0x47
    mov  x1, #1               // GLOBAL
    mov  x2, #1               // class mask: SYSCALL
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    str  x1, [sp, #352]       // trace handle
    mov  x16, #0x48
    ldr  x0, [sp, #352]
    mov  x1, #0               // START
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x16, #0x38           // TimeNow
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x16, #0x48
    ldr  x0, [sp, #352]
    mov  x1, #1               // STOP
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x16, #0x49
    ldr  x0, [sp, #352]
    mov  x1, sp               // buffer: the MsgBlock area (not yet in use)
    mov  x2, #8
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    cmp  x1, #4
    b.ne .Lfail
    ldrh w9, [sp, #60]        // record 1: event (SYSCALL.ENTER = 0)
    cbnz w9, .Lfail
    ldr  x9, [sp, #72]        // record 1: arg0 = syscall number
    cmp  x9, #0x38
    b.ne .Lfail

    // MemCreate (0x18): 1 RW page for root private VA 0x0001_0005_0000 (va_page = 0x50)
    mov  x16, #0x18
    mov  x0, #1
    mov  x1, #2               // PageProt::ReadWrite
    mov  x2, #0               // CoherenceClass::Cached
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x9, x1               // x9 = root_priv_mem

    // RegionMap root_priv_mem at va_page = 0x50 (0x0001_0005_0000)
    mov  x0, x20
    mov  x1, x9
    mov  x2, #2               // ReadWrite
    mov  x3, #0x50
    bl   .Lmap_one
    cbnz x0, .Lfail

    // Verify EL0 read/write at 0x0001_0005_0000
    movz x10, #0x0000
    movk x10, #0x0005, lsl #16
    movk x10, #0x0001, lsl #32
    movz x11, #0x5678
    movk x11, #0x1234, lsl #16
    movk x11, #0xBABE, lsl #32
    movk x11, #0xCAFE, lsl #48
    str  x11, [x10]
    ldr  x12, [x10]
    cmp  x11, x12
    b.ne .Lfail

    // MARK 0: 0x1337 / 0xCAFE
    movz x1, #0x1337
    movz x2, #0xCAFE
    bl   .Ldebug_mark

    // -----------------------------------------------------------------------
    // 2. Create child domain, map child code (W^X MemCloneCow), stack, private page
    // -----------------------------------------------------------------------
    // DomainCreate (0x06): frames=16, objects=32, policy=0
    mov  x16, #0x06
    mov  x0, #16
    mov  x1, #32
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x22, x1              // x22 = child_dom

    // DomainRootRegion (0x3B): x23 = child_root_region
    mov  x16, #0x3B
    mov  x0, x22
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x23, x1              // x23 = child_root_region

    // Create RW staging page for child code, map at root va_page=0x51 (0x0001_0005_1000)
    mov  x16, #0x18
    mov  x0, #1
    mov  x1, #2               // ReadWrite
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x28, x1              // x28 = tmp_code_mem

    mov  x0, x20
    mov  x1, x28
    mov  x2, #2               // ReadWrite
    mov  x3, #0x51
    bl   .Lmap_one
    cbnz x0, .Lfail

    // Copy child_worker_start..child_worker_end into 0x0001_0005_1000
    adr  x9, .Lchild_worker_start
    adr  x10, .Lchild_worker_end
    movz x11, #0x0000
    movk x11, #0x0005, lsl #16
    movk x11, #0x0001, lsl #32
    add  x11, x11, #0x1000
.Lcopy_child_code:
    cmp  x9, x10
    b.hs .Lcopy_child_done
    ldr  w12, [x9], #4
    str  w12, [x11], #4
    b    .Lcopy_child_code
.Lcopy_child_done:

    // MemCloneCow (0x19): clone tmp_code_mem as ReadExec (3) -> child_code_mem
    mov  x16, #0x19
    mov  x0, x28
    mov  x1, #3               // PageProt::ReadExec
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x9, x1               // x9 = child_code_mem

    // Map child_code_mem into child_root_region at va_page=0x10 (0x0001_0001_0000, RX)
    mov  x0, x23
    mov  x1, x9
    mov  x2, #3               // ReadExec
    mov  x3, #0x10
    bl   .Lmap_one
    cbnz x0, .Lfail

    // Create & map child stack at child va_page=0x20 (0x0001_0002_0000, RW)
    mov  x16, #0x18
    mov  x0, #1
    mov  x1, #2
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x0, x23
    mov  x2, #2
    mov  x3, #0x20
    bl   .Lmap_one
    cbnz x0, .Lfail

    // Create & map child private data page at SAME VA 0x0001_0005_0000 (va_page=0x50, RW)
    mov  x16, #0x18
    mov  x0, #1
    mov  x1, #2
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x0, x23
    mov  x2, #2
    mov  x3, #0x50
    bl   .Lmap_one
    cbnz x0, .Lfail

    // EndpointCreate (0x1F): x24 = ipc_ep, x25 = fault_ep
    mov  x16, #0x1F
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x24, x1

    mov  x16, #0x1F
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x25, x1

    // CapCopy (0x03): copy ipc_ep into child_dom with rights Call|Recv (0x0006)
    add  x9, sp, #304
    stp  xzr, xzr, [x9, #0]
    str  xzr, [x9, #16]
    mov  w10, #0x0006         // Call | Recv
    strh w10, [x9, #0x04]
    str  x24, [x9, #0x08]     // h = ipc_ep
    mov  x16, #0x03
    mov  x0, x22              // dst_domain = child_dom
    mov  x1, x9               // items_va
    mov  x2, #1               // count = 1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    ldr  x26, [x9, #0x10]     // x26 = child_ep

    // FaultBind (0x12): bind fault_ep to child_dom
    mov  x16, #0x12
    mov  x0, x22              // target = child_dom
    mov  x1, x25              // endpoint = fault_ep
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail

    // ThreadCreate (0x0A): child_dom, pc=0x0001_0001_0000, sp=0x0001_0002_1000, arg=child_ep
    mov  x16, #0x0A
    mov  x0, x22
    movz x1, #0x0000
    movk x1, #0x0001, lsl #16
    movk x1, #0x0001, lsl #32
    movz x2, #0x1000
    movk x2, #0x0002, lsl #16
    movk x2, #0x0001, lsl #32
    mov  x3, x26
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x27, x1              // x27 = child_thread

    // ThreadStart (0x0B): child_thread, root_sched, cpu=0 (floating)
    mov  x16, #0x0B
    mov  x0, x27
    mov  x1, x21
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail

    // -----------------------------------------------------------------------
    // 3. Cross-domain IPC + ASID TLB Isolation + FP/SIMD Isolation
    // -----------------------------------------------------------------------
    // Write root's private sentinel 0x1111_2222_3333_4444 to VA 0x0001_0005_0000
    movz x10, #0x0000
    movk x10, #0x0005, lsl #16
    movk x10, #0x0001, lsl #32
    movz x11, #0x4444
    movk x11, #0x3333, lsl #16
    movk x11, #0x2222, lsl #32
    movk x11, #0x1111, lsl #48
    str  x11, [x10]

    // Load root's FP/SIMD sentinel into v0
    movz x12, #0xDDDD
    movk x12, #0xCCCC, lsl #16
    movk x12, #0xBBBB, lsl #32
    movk x12, #0xAAAA, lsl #48
    movz x13, #0xDEF0
    movk x13, #0x9ABC, lsl #16
    movk x13, #0x5678, lsl #32
    movk x13, #0x1234, lsl #48
    fmov d0, x12
    ins  v0.d[1], x13

    // Zero MsgBlock header at [sp] and set tag = 0x42
    stp  xzr, xzr, [sp, #0]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #32]
    mov  x9, #0x42
    str  x9, [sp, #0]

    // IpcCall (0x20): ep=ipc_ep, msg=sp, deadline=-1 (DeadlineNever)
    mov  x16, #0x20
    mov  x0, x24
    mov  x1, sp
    mov  x2, #-1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail

    // Verify child replied with tag == 0x142
    ldr  x9, [sp, #0]
    cmp  x9, #0x142
    b.ne .Lfail

    // MARK 1: IPC
    movz x1, #0x1001
    movz x2, #0xABCD
    bl   .Ldebug_mark

    // Verify per-domain address-space isolation & FP/SIMD save/restore.
    // Note: QEMU flushes its soft TLB on ASID changes, so this validates per-domain page tables
    // and FP context switching rather than hardware ASID TLB retention.
    movz x10, #0x0000
    movk x10, #0x0005, lsl #16
    movk x10, #0x0001, lsl #32
    movz x11, #0x4444
    movk x11, #0x3333, lsl #16
    movk x11, #0x2222, lsl #32
    movk x11, #0x1111, lsl #48
    ldr  x14, [x10]
    cmp  x14, x11
    b.ne .Lfail

    // Verify FP/SIMD isolation: root v0 MUST still hold {0xAAAABBBBCCCCDDDD, 0x123456789ABCDEF0}
    movz x12, #0xDDDD
    movk x12, #0xCCCC, lsl #16
    movk x12, #0xBBBB, lsl #32
    movk x12, #0xAAAA, lsl #48
    movz x13, #0xDEF0
    movk x13, #0x9ABC, lsl #16
    movk x13, #0x5678, lsl #32
    movk x13, #0x1234, lsl #48
    umov x14, v0.d[0]
    umov x15, v0.d[1]
    cmp  x14, x12
    b.ne .Lfail
    cmp  x15, x13
    b.ne .Lfail

    // MARK 2: ASID+FP
    movz x1, #0x1002
    movz x2, #0xF0F0
    bl   .Ldebug_mark

    // -----------------------------------------------------------------------
    // 4. Real EL0 Data Abort + FaultBind + Demand-Map + FaultResolve(Resume)
    // -----------------------------------------------------------------------
    // IpcRecv (0x21) on fault_ep (x25), deadline = -1
    mov  x16, #0x21
    mov  x0, x25
    mov  x1, sp
    mov  x2, #-1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x28, x1              // x28 = fault_token

    // Verify FaultInfoWire at [sp + 0x30]:
    //   +0x30: fault_class == 0 (MemoryAccess)
    //   +0x34: access == 2 (write)
    //   +0x38: address == 0x0001_0006_0000
    ldr  w9, [sp, #0x30]
    cbnz w9, .Lfail
    ldr  w9, [sp, #0x34]
    cmp  w9, #2
    b.ne .Lfail
    ldr  x9, [sp, #0x38]
    movz x10, #0x0000
    movk x10, #0x0006, lsl #16
    movk x10, #0x0001, lsl #32
    cmp  x9, x10
    b.ne .Lfail

    // Allocate 1 RW page and demand-map it into child_root_region at va_page=0x60
    mov  x16, #0x18
    mov  x0, #1
    mov  x1, #2
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x0, x23
    mov  x2, #2
    mov  x3, #0x60
    bl   .Lmap_one
    cbnz x0, .Lfail

    // FaultResolve (0x13): token=x28, disposition=0 (FaultResume)
    mov  x16, #0x13
    mov  x0, x28
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail

    // Second fault: child issues a legacy `svc #0` (not the Quark ABI's `svc #0x510`), which
    // the kernel MUST reflect as FaultClass::ForeignTrap (4) instead of executing a syscall.
    mov  x16, #0x21
    mov  x0, x25
    mov  x1, sp
    mov  x2, #-1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x28, x1              // x28 = fault_token
    ldr  w9, [sp, #0x30]      // fault_class == 4 (ForeignTrap)
    cmp  w9, #4
    b.ne .Lfail
    ldr  x9, [sp, #0x48]      // code = ESR: EC == 0x15 (SVC64), imm16 == 0
    lsr  x10, x9, #26
    and  x10, x10, #0x3F
    cmp  x10, #0x15
    b.ne .Lfail
    and  x10, x9, #0xFFFF
    cbnz x10, .Lfail
    ldr  x9, [sp, #0x40]      // pc = the svc itself, inside child text page 0x0001_0001_0000
    lsr  x9, x9, #12
    movz x10, #0x0010
    movk x10, #0x0010, lsl #16 // 0x0001_0001_0000 >> 12 = 0x10_0010
    cmp  x9, x10
    b.ne .Lfail
    mov  x16, #0x13           // FaultResolve(token, EmulateReturn r0=0xE0E0 r1=0x5A5A carry=1)
    mov  x0, x28
    mov  x1, #1
    movz x2, #0xE0E0
    movz x3, #0x5A5A
    mov  x4, #1
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail

    // Wait for child's confirmation IpcCall on ipc_ep (tag == 0xFA17)
    mov  x16, #0x21
    mov  x0, x24
    mov  x1, sp
    mov  x2, #-1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    mov  x28, x1              // x28 = reply_token
    ldr  x9, [sp, #0]
    movz x10, #0xFA17
    cmp  x9, x10
    b.ne .Lfail

    // Reply to child so it can ThreadExit(0)
    add  x9, sp, #304
    stp  xzr, xzr, [x9, #0]
    str  x28, [x9, #0x08]     // token
    mov  x10, sp
    str  x10, [x9, #0x10]     // msg
    mov  x16, #0x22
    mov  x0, x9
    mov  x1, #1
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail

    // MARK 3: FAULT
    movz x1, #0x1003
    movz x2, #0xFA17
    bl   .Ldebug_mark

    // Yield once so child enters timed IpcRecv (1 ms) -> arms CNTV_CVAL_EL0 while root runs in EL0!
    mov  x16, #0x0D
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510

    // Spin in EL0 (exercising el0_irq_handler kind==1 when child's 1 ms timer fires!)
    // then yield so child can run once its timer wakes it and send IpcCall(tag = 0x71E5).
.Lwait_el0_irq:
    mov  x9, #1024
.Lspin_el0:
    subs x9, x9, #1
    b.ne .Lspin_el0
    mov  x16, #0x0D            // ThreadYield
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    mov  x16, #0x21            // IpcRecv(ipc_ep, sp, DeadlinePoll=0)
    mov  x0, x24
    mov  x1, sp
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cmp  x0, #0x07            // Status::WouldBlock
    b.eq .Lwait_el0_irq
    cbnz x0, .Lfail_step5
    mov  x28, x1              // x28 = reply_token
    ldr  x9, [sp, #0]
    movz x10, #0x71E5
    cmp  x9, x10
    b.ne .Lfail_step5
    // Reply to child so it can exit, then DomainKill(child_dom) to test space_retire!
    add  x9, sp, #304
    stp  xzr, xzr, [x9, #0]
    str  x28, [x9, #0x08]
    mov  x10, sp
    str  x10, [x9, #0x10]
    mov  x16, #0x22
    mov  x0, x9
    mov  x1, #1
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail_step5

    // On several CPUs the child may already have exited, which tears its domain down: Revoked.
    // DomainKill (0x07) child_dom -> exercises space_retire() while EL1 runs on boot_l1_table!
    mov  x16, #0x07
    mov  x0, x22
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbz  x0, 9f
    cmp  x0, #2
    b.ne .Lfail_step5
9:

    // -----------------------------------------------------------------------
    // 5. Real Hardware Timer IRQ + ExitIdle WFI via timed IpcRecv
    // -----------------------------------------------------------------------
    // t0 = TimeNow()
    mov  x16, #0x38
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail_step5
    mov  x28, x1              // x28 = t0

    // deadline = t0 + 2_000_000 ns (2 ms)
    movz x9, #0x8480
    movk x9, #0x001E, lsl #16 // 0x1E8480 = 2,000,000
    add  x28, x28, x9

    // IpcRecv (0x21) on ipc_ep with deadline -> MUST return Status::TimedOut (0x08)!
    mov  x16, #0x21
    mov  x0, x24
    mov  x1, sp
    mov  x2, x28
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cmp  x0, #0x08            // Status::TimedOut
    b.ne .Lfail_step5

    // t1 = TimeNow(); verify t1 >= deadline
    mov  x16, #0x38
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail_step5
    cmp  x1, x28
    b.lo .Lfail_step5

    // MARK 4: TIMER
    movz x1, #0x1004
    movz x2, #0x71E5
    bl   .Ldebug_mark

    // DebugOp(finish=1, code=0) -> clean ExitHalt{0}!
    mov  x16, #0x39
    mov  x0, #1
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510

.Lfail_step5:
    mov  x1, #5
    b    .Lfail_code
.Lfail:
    mov  x1, #1
.Lfail_code:
    mov  x16, #0x39
    mov  x0, #1
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    b    .Lfail_code

// Helper: .Lmap_one(x0=region, x1=mem, x2=prot, x3=va_page) -> x0=status
.Lmap_one:
    add  x9, sp, #304
    stp  xzr, xzr, [x9, #0]
    stp  xzr, xzr, [x9, #16]
    stp  xzr, xzr, [x9, #32]
    strb w2,  [x9, #0x04]     // prot
    str  x1,  [x9, #0x08]     // backing
    mov  w10, #1
    str  w10, [x9, #0x14]     // pages = 1
    str  x3,  [x9, #0x18]     // va_page
    mov  x16, #0x1C
    mov  x1, x9               // items_va
    mov  x2, #1               // count = 1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    ret

// Helper: .Ldebug_mark(x1=a, x2=b)
.Ldebug_mark:
    mov  x16, #0x39
    mov  x0, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lfail
    ret

// ---------------------------------------------------------------------------
// Child Domain Worker (copied into child_dom at 0x0001_0001_0000, ASID 2)
// Entered with x0 = child_ep
// ---------------------------------------------------------------------------
    .balign 16
.Lchild_worker_start:
    mov  x19, x0              // x19 = child_ep
    sub  sp, sp, #352         // [sp+0..303]=MsgBlock, [sp+304..327]=ReplyItem

    // Write child's private sentinel 0x5555_6666_7777_8888 to SAME VA 0x0001_0005_0000
    movz x10, #0x0000
    movk x10, #0x0005, lsl #16
    movk x10, #0x0001, lsl #32
    movz x11, #0x8888
    movk x11, #0x7777, lsl #16
    movk x11, #0x6666, lsl #32
    movk x11, #0x5555, lsl #48
    str  x11, [x10]

    // Load child's FP/SIMD sentinel into v0
    movz x12, #0xBABE
    movk x12, #0xCAFE, lsl #16
    movk x12, #0xBEEF, lsl #32
    movk x12, #0xDEAD, lsl #48
    movz x13, #0x3210
    movk x13, #0x7654, lsl #16
    movk x13, #0xBA98, lsl #32
    movk x13, #0xFEDC, lsl #48
    fmov d0, x12
    ins  v0.d[1], x13

    // IpcRecv (0x21) from root on child_ep
    mov  x16, #0x21
    mov  x0, x19
    mov  x1, sp
    mov  x2, #-1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lchild_fail
    mov  x20, x1              // x20 = reply_token

    // Verify tag == 0x42
    ldr  x9, [sp, #0]
    cmp  x9, #0x42
    b.ne .Lchild_fail

    // Verify child's private VA 0x0001_0005_0000 & v0 are still intact!
    movz x10, #0x0000
    movk x10, #0x0005, lsl #16
    movk x10, #0x0001, lsl #32
    movz x11, #0x8888
    movk x11, #0x7777, lsl #16
    movk x11, #0x6666, lsl #32
    movk x11, #0x5555, lsl #48
    ldr  x14, [x10]
    cmp  x14, x11
    b.ne .Lchild_fail

    movz x12, #0xBABE
    movk x12, #0xCAFE, lsl #16
    movk x12, #0xBEEF, lsl #32
    movk x12, #0xDEAD, lsl #48
    movz x13, #0x3210
    movk x13, #0x7654, lsl #16
    movk x13, #0xBA98, lsl #32
    movk x13, #0xFEDC, lsl #48
    umov x14, v0.d[0]
    umov x15, v0.d[1]
    cmp  x14, x12
    b.ne .Lchild_fail
    cmp  x15, x13
    b.ne .Lchild_fail

    // IpcReply (0x22) with tag = 0x142
    stp  xzr, xzr, [sp, #0]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #32]
    mov  x9, #0x142
    str  x9, [sp, #0]
    add  x9, sp, #304
    stp  xzr, xzr, [x9, #0]
    str  x20, [x9, #0x08]     // token
    mov  x10, sp
    str  x10, [x9, #0x10]     // msg
    mov  x16, #0x22
    mov  x0, x9
    mov  x1, #1
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lchild_fail

    // Trigger real EL0 Data Abort by writing to unmapped VA 0x0001_0006_0000!
    movz x10, #0x0000
    movk x10, #0x0006, lsl #16
    movk x10, #0x0001, lsl #32
    movz x11, #0x5678
    movk x11, #0x1234, lsl #16
    movk x11, #0xB00C, lsl #32
    movk x11, #0xFACE, lsl #48
    str  x11, [x10]           // <-- Faults here! Root demand-maps & FaultResume!
    ldr  x12, [x10]
    cmp  x11, x12
    b.ne .Lchild_fail

    // Legacy pre-ABI trap (`svc #0`, number in x8): MUST NOT run TimeNow. The kernel reflects it
    // as ForeignTrap; root emulates its return (x0/x1 + PSTATE.C) and we continue after the svc.
    movz x0, #0xBEEF
    mov  x8, #0x38
    adds xzr, xzr, xzr        // clear C so the check below proves the kernel set it
    svc  #0
    b.cc .Lchild_fail
    movz x9, #0xE0E0
    cmp  x0, x9
    b.ne .Lchild_fail
    movz x9, #0x5A5A
    cmp  x1, x9
    b.ne .Lchild_fail

    // Confirm fault recovery to root via IpcCall(tag = 0xFA17)
    stp  xzr, xzr, [sp, #0]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #32]
    movz x9, #0xFA17
    str  x9, [sp, #0]
    mov  x16, #0x20
    mov  x0, x19
    mov  x1, sp
    mov  x2, #-1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lchild_fail

    // Sleep 1 ms via timed IpcRecv while root spins in EL0 (exercises el0_irq_handler!)
    mov  x16, #0x38            // TimeNow
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lchild_fail
    movz x9, #0x4240
    movk x9, #0x000F, lsl #16 // 1,000,000 ns (1 ms)
    add  x2, x1, x9
    mov  x16, #0x21            // IpcRecv(child_ep, sp, t0 + 1ms) -> TimedOut (0x08)
    mov  x0, x19
    mov  x1, sp
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cmp  x0, #0x08
    b.ne .Lchild_fail

    // Notify root that our timer woke us (tag = 0x71E5)
    stp  xzr, xzr, [sp, #0]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #32]
    movz x9, #0x71E5
    str  x9, [sp, #0]
    mov  x16, #0x20
    mov  x0, x19
    mov  x1, sp
    mov  x2, #-1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    cbnz x0, .Lchild_fail

    // ThreadExit (0x0C) cleanly
    mov  x16, #0x0C
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510

    // Confirm child failure immediately via DebugOp(finish=1, code=9) instead of hanging root
.Lchild_fail:
    mov  x16, #0x39
    mov  x0, #1
    mov  x1, #9
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0x510
    b    .Lchild_fail
    .balign 16
.Lchild_worker_end:

    .balign 16
arm64_user_smoke_end:

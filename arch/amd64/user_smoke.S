// SPDX-License-Identifier: BSD-2-Clause
// Position-independent Ring 3 userspace test suite for QEMU amd64:
//   1. BootInfo + TimeNow + MemCreate + RegionMap + ThreadSetTls(tls1 -> GS base) + Ring 3 4-level RW (MARK 0x1337/0xCAFE)
//   2. Multi-domain creation + W^X MemCloneCow(ReadExec) + Cross-domain IPC (MARK IPC)
//   3. Per-domain CR3 isolation (same VA 0x1_0005_0000) + FXSAVE SSE isolation (MARK ASID+FP)
//   4. Real Ring 3 Write #PF + FaultBind + demand-map + FaultResolve(Resume), then an untagged
//      SYSCALL reflected as ForeignTrap + FaultResolve(EmulateReturn) (MARK FAULT)
//   5. Real LAPIC timer IRQ (Ring 3 + ExitIdle HLT) + DomainKill/space_retire (MARK TIMER)
    .section .rodata.user_smoke, "a"
    .code64
    .balign 16
    .global amd64_user_smoke_start
    .global amd64_user_smoke_end
amd64_user_smoke_start:
    // Stack layout (464 bytes, keeps 16-byte alignment):
    //   [rsp+0..303]  : MsgBlock (304B)
    //   [rsp+304..351]: batch item (48B)
    //   [rsp+352..424]: saved handles (boot_info, root_reg, root_sched, child_dom,
    //                   child_reg, ipc_ep, fault_ep, child_ep, child_thr, tmp)
    subq $464, %rsp
    movq %rdi, 352(%rsp)

    // -----------------------------------------------------------------------
    // 1. Verify BootInfo::magic == "QUARKBOO" (0x515541524B424F4F)
    // -----------------------------------------------------------------------
    movabsq $0x515541524B424F4F, %rax
    cmpq %rax, 0x00(%rdi)
    jne  .Lfail_step1

    movq 0x30(%rdi), %rax
    movq %rax, 360(%rsp)              // root_region
    movq 0x38(%rdi), %rax
    movq %rax, 368(%rsp)              // root_sched

    // TimeNow (0x38)
    movl $0x51000038, %eax
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    testq %rdi, %rdi
    jz   .Lfail_step1

    // SchedInfo (0x17) on root_sched: Time -> (CPU ns, throttles = 0, bound threads >= 1),
    // Class -> (0 = Fixed, priority, 0); a second Time read is non-zero and monotonic.
    movl $0x51000017, %eax
    movq 368(%rsp), %rdi
    xorl %esi, %esi                   // SchedQuery::Time
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    testq %rsi, %rsi
    jnz  .Lfail_step1
    testq %rdx, %rdx
    jz   .Lfail_step1
    movq %rdi, %r12                   // r12 = first runtime_ns (r12 free until step 3)
    movl $0x51000017, %eax
    movq 368(%rsp), %rdi
    movl $1, %esi                     // SchedQuery::Class
    xorl %edx, %edx
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    testq %rdi, %rdi
    jnz  .Lfail_step1
    movl $0x51000017, %eax
    movq 368(%rsp), %rdi
    xorl %esi, %esi
    xorl %edx, %edx
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    testq %rdi, %rdi
    jz   .Lfail_step1
    cmpq %r12, %rdi
    jb   .Lfail_step1

    // Tracing (0x47-0x49): a GLOBAL session over class SYSCALL records, in order, START's EXIT,
    // TimeNow's ENTER (number 0x38) and EXIT, and STOP's ENTER. The ring is the kernel's .bss.
    movq 352(%rsp), %rax
    movq 0x28(%rax), %rdi             // self_domain
    movl $0x51000047, %eax
    movl $1, %esi                     // GLOBAL
    movl $1, %edx                     // class mask: SYSCALL
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    movq %rdi, 432(%rsp)              // trace handle
    movl $0x51000048, %eax
    movq 432(%rsp), %rdi
    xorl %esi, %esi                   // START
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    movl $0x51000038, %eax            // TimeNow
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    movl $0x51000048, %eax
    movq 432(%rsp), %rdi
    movl $1, %esi                     // STOP
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    movl $0x51000049, %eax
    movq 432(%rsp), %rdi
    movq %rsp, %rsi                   // buffer: the MsgBlock area (not yet in use)
    movl $8, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    cmpq $4, %rdi
    jne  .Lfail_step1
    cmpw $0, 60(%rsp)                 // record 1: event (SYSCALL.ENTER = 0)
    jne  .Lfail_step1
    cmpq $0x38, 72(%rsp)              // record 1: arg0 = syscall number
    jne  .Lfail_step1

    // MemCreate (0x18): 1 RW page for root private VA 0x0001_0005_0000 (va_page=0x50)
    movl $0x51000018, %eax
    movl $1, %edi
    movl $2, %esi                     // PageProt::ReadWrite
    xorl %edx, %edx                   // CoherenceClass::Cached
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1

    movq %rdi, %rsi                   // mem_h
    movq 360(%rsp), %rdi              // root_region
    movl $2, %edx                     // ReadWrite
    movl $0x50, %ecx                  // va_page
    call .Lmap_one
    testq %rax, %rax
    jnz  .Lfail_step1

    // Verify Ring 3 RW at 0x0001_0005_0000
    movabsq $0x000100050000, %rbx
    movabsq $0xCAFEBABE12345678, %rax
    movq %rax, (%rbx)
    cmpq %rax, (%rbx)
    jne  .Lfail_step1

    // ThreadSetTls (0x11): tls0 = 0 (unchanged), tls1 = 0x0001_0005_0000 -> GS base.
    // %gs:0 must then read the sentinel just stored there.
    movl $0x51000011, %eax
    xorl %edi, %edi
    movabsq $0x000100050000, %rsi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    movabsq $0xCAFEBABE12345678, %rax
    cmpq %gs:0, %rax
    jne  .Lfail_step1

    // MARK 0: 0x1337 / 0xCAFE
    movl $0x1337, %esi
    movl $0xCAFE, %edx
    call .Ldebug_mark

    // -----------------------------------------------------------------------
    // 2. Create child domain, map child code (W^X MemCloneCow), stack, private page
    // -----------------------------------------------------------------------
    // DomainCreate (0x06): frames=16, objects=32, policy=0
    movl $0x51000006, %eax
    movl $16, %edi
    movl $32, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, 376(%rsp)              // child_dom

    // DomainRootRegion (0x3B)
    movl $0x5100003B, %eax
    movq 376(%rsp), %rdi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, 384(%rsp)              // child_root_region

    // Create RW staging page for child code, map at root va_page=0x51 (0x0001_0005_1000)
    movl $0x51000018, %eax
    movl $1, %edi
    movl $2, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, 424(%rsp)              // tmp_code_mem

    movq %rdi, %rsi
    movq 360(%rsp), %rdi
    movl $2, %edx
    movl $0x51, %ecx
    call .Lmap_one
    testq %rax, %rax
    jnz  .Lfail_step2

    // Copy .Lchild_worker_start..end into 0x0001_0005_1000
    leaq .Lchild_worker_start(%rip), %rsi
    leaq .Lchild_worker_end(%rip), %rcx
    subq %rsi, %rcx
    movabsq $0x000100051000, %rdi
    cld
    rep movsb

    // MemCloneCow (0x19): clone tmp_code_mem as ReadExec (3)
    movl $0x51000019, %eax
    movq 424(%rsp), %rdi
    movl $3, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2

    // Map child_code_mem into child_root_region at va_page=0x10 (0x0001_0001_0000, RX)
    movq %rdi, %rsi
    movq 384(%rsp), %rdi
    movl $3, %edx
    movl $0x10, %ecx
    call .Lmap_one
    testq %rax, %rax
    jnz  .Lfail_step2

    // Create & map child stack at child va_page=0x20 (0x0001_0002_0000, RW)
    movl $0x51000018, %eax
    movl $1, %edi
    movl $2, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, %rsi
    movq 384(%rsp), %rdi
    movl $2, %edx
    movl $0x20, %ecx
    call .Lmap_one
    testq %rax, %rax
    jnz  .Lfail_step2

    // Create & map child private page at SAME VA 0x0001_0005_0000 (va_page=0x50, RW)
    movl $0x51000018, %eax
    movl $1, %edi
    movl $2, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, %rsi
    movq 384(%rsp), %rdi
    movl $2, %edx
    movl $0x50, %ecx
    call .Lmap_one
    testq %rax, %rax
    jnz  .Lfail_step2

    // EndpointCreate (0x1F): ipc_ep & fault_ep
    movl $0x5100001F, %eax
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, 392(%rsp)              // ipc_ep

    movl $0x5100001F, %eax
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, 400(%rsp)              // fault_ep

    // CapCopy (0x03): copy ipc_ep into child_dom with Call|Recv (0x0006)
    leaq 304(%rsp), %rsi
    movq $0, 0(%rsi)
    movq $0, 8(%rsi)
    movq $0, 16(%rsi)
    movw $0x0006, 0x04(%rsi)
    movq 392(%rsp), %rax
    movq %rax, 0x08(%rsi)
    movl $0x51000003, %eax
    movq 376(%rsp), %rdi              // dst_domain
    movl $1, %edx                     // count = 1
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq 320(%rsp), %rax              // copy_item.new_h (304 + 0x10)
    movq %rax, 408(%rsp)              // child_ep

    // FaultBind (0x12): bind fault_ep to child_dom
    movl $0x51000012, %eax
    movq 376(%rsp), %rdi
    movq 400(%rsp), %rsi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2

    // ThreadCreate (0x0A): child_dom, pc=0x0001_0001_0000, sp=0x0001_0002_1000, arg=child_ep
    movl $0x5100000A, %eax
    movq 376(%rsp), %rdi
    movabsq $0x000100010000, %rsi
    movabsq $0x000100021000, %rdx
    movq 408(%rsp), %r10
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2
    movq %rdi, 416(%rsp)              // child_thread

    // ThreadStart (0x0B): child_thread, root_sched, cpu=0 (floating)
    movl $0x5100000B, %eax
    movq 416(%rsp), %rdi
    movq 368(%rsp), %rsi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step2

    // -----------------------------------------------------------------------
    // 3. Cross-domain IPC + Per-Domain CR3 Isolation + FXSAVE SSE Isolation
    // -----------------------------------------------------------------------
    movabsq $0x000100050000, %rbx
    movabsq $0x1111222233334444, %rax
    movq %rax, (%rbx)

    // Load root's 128-bit SSE sentinel into xmm0
    movabsq $0xAAAABBBBCCCCDDDD, %rax
    movabsq $0x123456789ABCDEF0, %rdx
    movq %rax, %xmm0
    movq %rdx, %xmm1
    punpcklqdq %xmm1, %xmm0

    // Build MsgBlock header at [rsp] with tag = 0x42
    movq $0x42, 0(%rsp)
    movq $0, 8(%rsp)
    movq $0, 16(%rsp)
    movq $0, 24(%rsp)
    movq $0, 32(%rsp)
    movq $0, 40(%rsp)

    // IpcCall (0x20): ep=ipc_ep, msg=rsp, deadline=-1
    movl $0x51000020, %eax
    movq 392(%rsp), %rdi
    movq %rsp, %rsi
    movq $-1, %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step3
    cmpq $0x142, 0(%rsp)
    jne  .Lfail_step3

    // MARK 1: IPC
    movl $0x1001, %esi
    movl $0xABCD, %edx
    call .Ldebug_mark

    // Verify per-domain address-space isolation & SSE FXSAVE/FXRSTOR isolation.
    // Note: CR3 reload flushes non-global TLB entries on x86-64 (without PCID), so this
    // validates per-domain page tables and SSE context switching across threads.
    movabsq $0x000100050000, %rbx
    movabsq $0x1111222233334444, %rax
    cmpq %rax, (%rbx)
    jne  .Lfail_step3
    cmpq %gs:0, %rax                  // GS base (tls1) restored after the child domain ran
    jne  .Lfail_step3

    movq %xmm0, %rax
    psrldq $8, %xmm0
    movq %xmm0, %rdx
    movabsq $0xAAAABBBBCCCCDDDD, %r12
    movabsq $0x123456789ABCDEF0, %r13
    cmpq %r12, %rax
    jne  .Lfail_step3
    cmpq %r13, %rdx
    jne  .Lfail_step3

    // MARK 2: ASID+FP
    movl $0x1002, %esi
    movl $0xF0F0, %edx
    call .Ldebug_mark

    // -----------------------------------------------------------------------
    // 4. Real Ring 3 Write #PF + FaultBind + Demand-Map + FaultResolve(Resume)
    // -----------------------------------------------------------------------
    // IpcRecv (0x21) on fault_ep, deadline=-1
    movl $0x51000021, %eax
    movq 400(%rsp), %rdi
    movq %rsp, %rsi
    movq $-1, %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step4
    movq %rdi, 424(%rsp)              // fault_token

    // Verify FaultInfoWire at [rsp + 0x30]: class=0, access=2, addr=0x0001_0006_0000
    cmpl $0, 0x30(%rsp)
    jne  .Lfail_step4
    cmpl $2, 0x34(%rsp)
    jne  .Lfail_step4
    movabsq $0x000100060000, %rax
    cmpq %rax, 0x38(%rsp)
    jne  .Lfail_step4

    // Allocate 1 RW page and demand-map into child_root_region at va_page=0x60
    movl $0x51000018, %eax
    movl $1, %edi
    movl $2, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step4
    movq %rdi, %rsi
    movq 384(%rsp), %rdi
    movl $2, %edx
    movl $0x60, %ecx
    call .Lmap_one
    testq %rax, %rax
    jnz  .Lfail_step4

    // FaultResolve (0x13): token, disposition=0 (FaultResume)
    movl $0x51000013, %eax
    movq 424(%rsp), %rdi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step4

    // Second fault: child issues an untagged SYSCALL (rax = 0x38, no 0x5100_0000 tag), which
    // the kernel MUST reflect as FaultClass::ForeignTrap (4) instead of executing TimeNow.
    movl $0x51000021, %eax
    movq 400(%rsp), %rdi
    movq %rsp, %rsi
    movq $-1, %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step4
    movq %rdi, 424(%rsp)              // fault_token
    cmpl $4, 0x30(%rsp)               // fault_class == ForeignTrap
    jne  .Lfail_step4
    cmpq $0x38, 0x48(%rsp)            // code == raw rax
    jne  .Lfail_step4
    movq 0x40(%rsp), %rax             // pc = the syscall insn, inside child text page
    shrq $12, %rax
    cmpq $0x100010, %rax              // 0x0001_0001_0000 >> 12
    jne  .Lfail_step4
    movl $0x51000013, %eax            // FaultResolve(token, EmulateReturn 0xE0E0/0x5A5A, carry=1)
    movq 424(%rsp), %rdi
    movl $1, %esi
    movl $0xE0E0, %edx
    movl $0x5A5A, %r10d
    movl $1, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step4

    // Wait for child's confirmation IpcCall on ipc_ep (tag == 0xFA17)
    movl $0x51000021, %eax
    movq 392(%rsp), %rdi
    movq %rsp, %rsi
    movq $-1, %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step4
    movq %rdi, 424(%rsp)              // reply_token
    cmpq $0xFA17, 0(%rsp)
    jne  .Lfail_step4

    // Reply to child
    leaq 304(%rsp), %rdi
    movq $0, 0(%rdi)
    movq 424(%rsp), %rax
    movq %rax, 0x08(%rdi)
    movq %rsp, 0x10(%rdi)
    movl $0x51000022, %eax
    movl $1, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step4

    // MARK 3: FAULT
    movl $0x1003, %esi
    movl $0xFA17, %edx
    call .Ldebug_mark

    // -----------------------------------------------------------------------
    // 5. Real LAPIC Timer IRQ (Ring 3 spin + ExitIdle HLT) + DomainKill/space_retire
    // -----------------------------------------------------------------------
    // Yield once so child blocks on 1 ms timed IpcRecv (arms LAPIC while root runs in Ring 3!)
    movl $0x5100000D, %eax
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall

    // Spin in Ring 3 (exercising Ring 3 vector 32 IRQ!) then yield & poll until child sends 0x71E5
.Lwait_ring3_irq:
    movl $2048, %ebx
.Lspin_ring3:
    pause
    decl %ebx
    jnz  .Lspin_ring3
    movl $0x5100000D, %eax                  // ThreadYield
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    movl $0x51000021, %eax                  // IpcRecv(ipc_ep, rsp, DeadlinePoll=0)
    movq 392(%rsp), %rdi
    movq %rsp, %rsi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    cmpq $0x07, %rax                  // Status::WouldBlock
    je   .Lwait_ring3_irq
    testq %rax, %rax
    jnz  .Lfail_step5
    movq %rdi, 424(%rsp)
    cmpq $0x71E5, 0(%rsp)
    jne  .Lfail_step5

    // Reply to child
    leaq 304(%rsp), %rdi
    movq $0, 0(%rdi)
    movq 424(%rsp), %rax
    movq %rax, 0x08(%rdi)
    movq %rsp, 0x10(%rdi)
    movl $0x51000022, %eax
    movl $1, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step5

    // On several CPUs the child may already have exited, which tears its domain down: Revoked.
    // DomainKill (0x07) child_dom -> exercises space_retire() while Ring 0 runs on boot_pml4!
    movl $0x51000007, %eax
    movq 376(%rsp), %rdi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jz   9f
    cmpq $2, %rax
    jne  .Lfail_step5
9:

    // t0 = TimeNow()
    movl $0x51000038, %eax
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step5
    addq $2000000, %rdi               // deadline = t0 + 2 ms
    movq %rdi, 424(%rsp)

    // Timed IpcRecv (0x21) -> ExitIdle HLT -> LAPIC IRQ wakeup -> Status::TimedOut (0x08)
    movl $0x51000021, %eax
    movq 392(%rsp), %rdi
    movq %rsp, %rsi
    movq 424(%rsp), %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    cmpq $0x08, %rax
    jne  .Lfail_step5

    // t1 = TimeNow(); verify t1 >= deadline
    movl $0x51000038, %eax
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step5
    cmpq 424(%rsp), %rdi
    jb   .Lfail_step5

    // MARK 4: TIMER
    movl $0x1004, %esi
    movl $0x71E5, %edx
    call .Ldebug_mark

    // DebugOp(finish=1, code=0) -> clean ExitHalt{0}!
    movl $0x51000039, %eax
    movl $1, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall

.Lfail_step1:
    movl $1, %esi
    jmp  .Lfail_code
.Lfail_step2:
    movl $2, %esi
    jmp  .Lfail_code
.Lfail_step3:
    movl $3, %esi
    jmp  .Lfail_code
.Lfail_step4:
    movl $4, %esi
    jmp  .Lfail_code
.Lfail_step5:
    movl $5, %esi
.Lfail_code:
    movl $0x51000039, %eax
    movl $1, %edi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    jmp  .Lfail_code

// Helper: .Lmap_one(rdi=region, rsi=mem, rdx=prot, rcx=va_page) -> rax=status
// Note: caller's stack frame is at rsp+8 because call pushed 8-byte return address!
.Lmap_one:
    leaq 312(%rsp), %r11              // caller's [rsp + 304]
    movq $0, 0(%r11)
    movq $0, 8(%r11)
    movq $0, 16(%r11)
    movq $0, 24(%r11)
    movq $0, 32(%r11)
    movb %dl, 0x04(%r11)              // prot
    movq %rsi, 0x08(%r11)             // backing
    movl $1, 0x14(%r11)               // pages = 1
    movq %rcx, 0x18(%r11)             // va_page
    movl $0x5100001C, %eax                  // RegionMap
    movq %r11, %rsi                   // items_va
    movl $1, %edx                     // count = 1
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    ret

// Helper: .Ldebug_mark(rsi=a, rdx=b)
.Ldebug_mark:
    movl $0x51000039, %eax
    xorl %edi, %edi                   // op = mark (0)
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lfail_step1
    ret

// ---------------------------------------------------------------------------
// Child Domain Worker (copied into child_dom at 0x0001_0001_0000)
// Entered with rdi = child_ep
// ---------------------------------------------------------------------------
    .balign 16
.Lchild_worker_start:
    subq $368, %rsp                   // [rsp+0..303]=MsgBlock, [rsp+304..327]=ReplyItem
    movq %rdi, %r12                   // r12 = child_ep

    // Write child's private sentinel 0x5555_6666_7777_8888 to SAME VA 0x0001_0005_0000
    movabsq $0x000100050000, %rbx
    movabsq $0x5555666677778888, %rax
    movq %rax, (%rbx)

    // Load child's 128-bit SSE sentinel into xmm0 (testing FXSAVE/FXRSTOR isolation!)
    movabsq $0xDEADBEEFCAFEBABE, %rax
    movabsq $0xFEDCBA9876543210, %rdx
    movq %rax, %xmm0
    movq %rdx, %xmm1
    punpcklqdq %xmm1, %xmm0

    // IpcRecv (0x21) from root on child_ep
    movl $0x51000021, %eax
    movq %r12, %rdi
    movq %rsp, %rsi
    movq $-1, %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lchild_fail
    movq %rdi, %r13                   // r13 = reply_token
    cmpq $0x42, 0(%rsp)
    jne  .Lchild_fail

    // IpcReply (0x22) with tag = 0x142
    movq $0x142, 0(%rsp)
    movq $0, 8(%rsp)
    movq $0, 16(%rsp)
    movq $0, 24(%rsp)
    movq $0, 32(%rsp)
    movq $0, 40(%rsp)
    leaq 304(%rsp), %rdi
    movq $0, 0(%rdi)
    movq %r13, 0x08(%rdi)
    movq %rsp, 0x10(%rdi)
    movl $0x51000022, %eax
    movl $1, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lchild_fail

    // Trigger real Ring 3 Write #PF on unmapped VA 0x0001_0006_0000!
    movabsq $0x000100060000, %rbx
    movabsq $0xFACEB00C12345678, %rax
    movq %rax, (%rbx)                 // <-- #PF here! Root demand-maps & FaultResume!
    cmpq %rax, (%rbx)
    jne  .Lchild_fail

    // Untagged pre-ABI SYSCALL (rax = 0x38): MUST NOT run TimeNow. Reflected as ForeignTrap;
    // root emulates its return (rax/rdx + RFLAGS.CF) and we continue after the syscall.
    movl $0x38, %eax
    xorl %edx, %edx
    clc
    syscall
    jnc  .Lchild_fail
    cmpq $0xE0E0, %rax
    jne  .Lchild_fail
    cmpq $0x5A5A, %rdx
    jne  .Lchild_fail

    // Confirm fault recovery to root via IpcCall(tag = 0xFA17)
    movq $0xFA17, 0(%rsp)
    movq $0, 8(%rsp)
    movq $0, 16(%rsp)
    movq $0, 24(%rsp)
    movq $0, 32(%rsp)
    movq $0, 40(%rsp)
    movl $0x51000020, %eax
    movq %r12, %rdi
    movq %rsp, %rsi
    movq $-1, %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lchild_fail

    // Sleep 1 ms via timed IpcRecv while root spins in Ring 3 (exercises Ring 3 LAPIC IRQ!)
    movl $0x51000038, %eax                  // TimeNow
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lchild_fail
    addq $1000000, %rdi               // 1 ms
    movq %rdi, %rdx
    movl $0x51000021, %eax                  // IpcRecv(child_ep, rsp, t0 + 1ms) -> TimedOut (0x08)
    movq %r12, %rdi
    movq %rsp, %rsi
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    cmpq $0x08, %rax
    jne  .Lchild_fail

    // Notify root that our timer woke us (tag = 0x71E5)
    movq $0x71E5, 0(%rsp)
    movq $0, 8(%rsp)
    movq $0, 16(%rsp)
    movq $0, 24(%rsp)
    movq $0, 32(%rsp)
    movq $0, 40(%rsp)
    movl $0x51000020, %eax
    movq %r12, %rdi
    movq %rsp, %rsi
    movq $-1, %rdx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    testq %rax, %rax
    jnz  .Lchild_fail

    // ThreadExit (0x0C) cleanly
    movl $0x5100000C, %eax
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall

    // Fail loudly via DebugOp(finish=1, code=9) instead of letting root hang until timeout
.Lchild_fail:
    movl $0x51000039, %eax
    movl $1, %edi
    movl $9, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    syscall
    jmp  .Lchild_fail
    .balign 16
.Lchild_worker_end:

    .balign 16
amd64_user_smoke_end:

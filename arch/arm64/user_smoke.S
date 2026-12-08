// SPDX-License-Identifier: BSD-2-Clause
// Position-independent EL0 userspace smoke program for QEMU arm64.
// Entered at init_pc with x0 = boot_info_va.
    .section .rodata.user_smoke, "a"
    .balign 16
    .global arm64_user_smoke_start
    .global arm64_user_smoke_end
arm64_user_smoke_start:
    // Save BootInfo pointer in x19
    mov  x19, x0

    // 1. Verify BootInfo::magic == 0x515541524B424F4F ("QUARKBOO")
    ldr  x1, [x19, #0x00]
    movz x2, #0x4F4F
    movk x2, #0x4B42, lsl #16
    movk x2, #0x4152, lsl #32
    movk x2, #0x5155, lsl #48
    cmp  x1, x2
    b.ne .Lfail

    // Load root_region handle into x20 (offset 0x30)
    ldr  x20, [x19, #0x30]

    // 2. TimeNow (syscall 0x38): returns status in x0, ns in x1
    mov  x8, #0x38
    mov  x0, #0
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0
    cbnz x0, .Lfail
    cbz  x1, .Lfail

    // 3. MemCreate (syscall 0x18): pages=1, prot=2 (ReadWrite), coh=0 (Cached), target=0
    mov  x8, #0x18
    mov  x0, #1
    mov  x1, #2
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0
    cbnz x0, .Lfail
    mov  x21, x1              // x21 = mem_handle

    // 4. RegionMap (syscall 0x1C): build 40-byte MapItem on EL0 stack
    sub  sp, sp, #48
    stp  xzr, xzr, [sp, #0]
    stp  xzr, xzr, [sp, #16]
    stp  xzr, xzr, [sp, #32]
    mov  w9, #2               // PageProt::ReadWrite = 2 at offset 0x04
    strb w9, [sp, #0x04]
    str  x21, [sp, #0x08]     // backing = mem_handle
    mov  w9, #1
    str  w9, [sp, #0x14]      // pages = 1
    mov  x9, #-1              // va_page = 0xFFFF_FFFF_FFFF_FFFF (auto-gap)
    str  x9, [sp, #0x18]

    mov  x8, #0x1C
    mov  x0, x20              // root_region
    mov  x1, sp               // items_va
    mov  x2, #1               // count = 1
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0
    cbnz x0, .Lfail
    cmp  x1, #1
    b.ne .Lfail

    // 5. Read mapped_va (offset 0x20), write & verify 0xCAFEBABE12345678 through real EL0 MMU!
    ldr  x22, [sp, #0x20]
    add  sp, sp, #48
    cbz  x22, .Lfail

    movz x9, #0x5678
    movk x9, #0x1234, lsl #16
    movk x9, #0xBABE, lsl #32
    movk x9, #0xCAFE, lsl #48
    str  x9, [x22]
    ldr  x10, [x22]
    cmp  x9, x10
    b.ne .Lfail

    // 6. DebugOp(mark=0, a=0x1337, b=0xCAFE) (syscall 0x39)
    mov  x8, #0x39
    mov  x0, #0
    movz x1, #0x1337
    movz x2, #0xCAFE
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0
    cbnz x0, .Lfail

    // 7. DebugOp(finish=1, code=0) (syscall 0x39) -> clean ExitHalt{0}!
    mov  x8, #0x39
    mov  x0, #1
    mov  x1, #0
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0

.Lfail:
    // DebugOp(finish=1, code=1) -> ExitHalt{1}
    mov  x8, #0x39
    mov  x0, #1
    mov  x1, #1
    mov  x2, #0
    mov  x3, #0
    mov  x4, #0
    mov  x5, #0
    svc  #0
    b    .Lfail

    .balign 16
arm64_user_smoke_end:

set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(QUARK_CLANG_TRIPLE x86_64-unknown-none-elf)
# No red zone (interrupts land on the current stack); no SIMD/FP state in kernel.
set(QUARK_ARCH_CFLAGS -mno-red-zone -mgeneral-regs-only)

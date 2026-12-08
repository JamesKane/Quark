set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(QUARK_CLANG_TRIPLE aarch64-unknown-none-elf)
# General-purpose registers only so the kernel never dirties user NEON/FP state.
set(QUARK_ARCH_CFLAGS -mgeneral-regs-only)

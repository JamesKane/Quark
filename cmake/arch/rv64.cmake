set(CMAKE_SYSTEM_PROCESSOR riscv64)
set(QUARK_CLANG_TRIPLE riscv64-unknown-none-elf)
# Integer baseline + compressed/CSR/fencei; soft-float ABI so the kernel never touches FP state.
set(QUARK_ARCH_CFLAGS -march=rv64imac_zicsr_zifencei -mabi=lp64 -mcmodel=medany)

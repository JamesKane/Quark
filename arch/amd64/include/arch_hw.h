#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// 512-byte 16-byte-aligned FXSAVE/FXRSTOR SSE/x87 state
typedef struct __attribute__((aligned(16))) Amd64FpState {
  uint8_t fxsave[512];
} Amd64FpState;

// Ring 3 trap frame (offsets asserted in arch/amd64/main.cpp & used by vectors.S)
typedef struct __attribute__((aligned(16))) Amd64TrapFrame {
  uint64_t rax;      // 0
  uint64_t rbx;      // 8
  uint64_t rcx;      // 16
  uint64_t rdx;      // 24
  uint64_t rsi;      // 32
  uint64_t rdi;      // 40
  uint64_t rbp;      // 48
  uint64_t r8;       // 56
  uint64_t r9;       // 64
  uint64_t r10;      // 72
  uint64_t r11;      // 80
  uint64_t r12;      // 88
  uint64_t r13;      // 96
  uint64_t r14;      // 104
  uint64_t r15;      // 112
  uint64_t rip;      // 120
  uint64_t rsp;      // 128
  uint64_t rflags;   // 136
  uint64_t fs_base;  // 144
  uint64_t gs_base;  // 152 (tls1; also keeps fp 16-byte aligned at 160)
  Amd64FpState fp;   // 160..671 (size 512)
} Amd64TrapFrame;

typedef struct Amd64TrapResult {
  uint64_t kind;  // 0 = syscall, 1 = Ring 3 exception, 2 = Ring 3 IRQ
  uint64_t vec;
  uint64_t err;
  uint64_t cr2;
} Amd64TrapResult;

typedef struct WxProbeTrap {
  uint64_t active;     // +0
  uint64_t resume_pc;  // +8
  uint64_t fired;      // +16
  uint64_t code;       // +24 (vec)
  uint64_t addr;       // +32 (cr2)
  uint64_t err;        // +40 (#PF error code)
} WxProbeTrap;

void arch_console_write(const char* s);
[[noreturn]] void arch_poweroff(uint8_t code);

void amd64_init_cpu_tables(uint32_t cpu);
void amd64_enter_ring3(Amd64TrapFrame* tf, uint64_t cr3_val, Amd64TrapResult* out);
void amd64_invlpg(uint64_t va);
void amd64_flush_tlb(void);
void amd64_switch_kernel_cr3(uint64_t cr3_val);
uint64_t amd64_read_cr0(void);
uint64_t amd64_read_cr3(void);
uint64_t amd64_read_efer(void);
uint64_t amd64_rdtsc(void);
uint64_t amd64_wait_idle_irq(void);
void amd64_wx_probe_write(uint64_t addr, WxProbeTrap* state);
void amd64_wx_probe_read(uint64_t addr, WxProbeTrap* state);
void amd64_wx_probe_exec(uint64_t addr, WxProbeTrap* state);

extern uint64_t amd64_kernel_cr3;
extern WxProbeTrap* amd64_wx_probe_ptr;
extern const uint8_t __text_start[];
extern const uint8_t __text_end[];
extern const uint8_t __rodata_start[];
extern const uint8_t __rodata_end[];
extern uint8_t __ro_after_init_start[];
extern uint8_t __ro_after_init_end[];
extern const uint8_t __rw_start[];
extern const uint8_t __rw_end[];
extern const uint8_t __stack_guard[];
extern const uint8_t amd64_ist_stacks[];  // 8 CPUs x 3 x {guard page, stack page}
extern const uint8_t amd64_ap_tramp[];
extern const uint8_t amd64_ap_tramp_end[];
extern const uint8_t amd64_user_smoke_start[];
extern const uint8_t amd64_user_smoke_end[];
extern uint64_t boot_pdpt[512];

#ifdef __cplusplus
}
#endif

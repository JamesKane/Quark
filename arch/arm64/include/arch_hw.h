#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Arm64FpState {
  uint64_t q[64];  // 32 × 128-bit V0..V31 (512 bytes)
  uint64_t fpcr;   // offset 512
  uint64_t fpsr;   // offset 520
} Arm64FpState;

typedef struct Arm64TrapFrame {
  uint64_t x[31];        // offset 0..240
  uint64_t sp_el0;       // offset 248
  uint64_t elr_el1;      // offset 256
  uint64_t spsr_el1;     // offset 264
  uint64_t tpidr_el0;    // offset 272
  uint64_t tpidrro_el0;  // offset 280
  Arm64FpState fp;       // offset 288..815 (size 528)
} Arm64TrapFrame;

typedef struct Arm64TrapResult {
  uint64_t kind;  // 0 = EL0 Sync, 1 = EL0 IRQ, 2 = EL0 FIQ, 3 = EL0 SError
  uint64_t esr;
  uint64_t far;
} Arm64TrapResult;

typedef struct WxProbeTrap {
  uint64_t active;     // +0
  uint64_t resume_pc;  // +8
  uint64_t fired;      // +16
  uint64_t code;       // +24 (esr_el1)
  uint64_t addr;       // +32 (far_el1)
  uint64_t err;        // +40 (unused on arm64)
} WxProbeTrap;

void arch_console_write(const char* s);
[[noreturn]] void arch_poweroff(uint8_t code);

void arm64_install_vectors(void);
void arm64_enter_el0(Arm64TrapFrame* tf, uint64_t ttbr0, Arm64TrapResult* out);
void arm64_dsb_ishst_isb(void);
void arm64_tlbi_aside1is(uint64_t asid);
void arm64_tlbi_vmalle1(void);
void arm64_tlbi_vmalle1is(void);
void arm64_icache_sync(uint64_t addr, uint64_t len);
uint64_t arm64_cntvct_ns(void);
uint64_t arm64_cntfrq(void);
void arm64_timer_set(uint64_t cval);
void arm64_timer_disable(void);
void arm64_wfi(void);
void arm64_gicv3_cpu_init(void);
uint64_t arm64_gicv3_ack(void);
void arm64_gicv3_eoi(uint64_t iar);
void arm64_switch_kernel_ttbr0_and_wxn(uint64_t ttbr0);
uint64_t arm64_read_sctlr_el1(void);
void arm64_wx_probe_write(uint64_t addr, WxProbeTrap* state);
void arm64_wx_probe_read(uint64_t addr, WxProbeTrap* state);
void arm64_wx_probe_exec(uint64_t addr, WxProbeTrap* state);

extern uint64_t arm64_kernel_ttbr0;
extern WxProbeTrap* arm64_wx_probe_ptr;
extern const uint8_t __text_start[];
extern const uint8_t __text_end[];
extern const uint8_t __rodata_start[];
extern const uint8_t __rodata_end[];
extern uint8_t __ro_after_init_start[];
extern uint8_t __ro_after_init_end[];
extern const uint8_t __rw_start[];
extern const uint8_t __rw_end[];
extern const uint8_t __stack_guard[];
extern const uint8_t arm64_user_smoke_start[];
extern const uint8_t arm64_user_smoke_end[];
extern const uint64_t boot_l1_table[];

#ifdef __cplusplus
}
#endif

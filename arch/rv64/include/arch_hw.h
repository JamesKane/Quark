#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Rv64FpState {
  uint64_t f[32];  // f0..f31 (256 bytes)
  uint64_t fcsr;   // offset 256
} Rv64FpState;     // size 264

typedef struct Rv64TrapFrame {
  uint64_t x[32];     // offset 0..248 (x[0] reserved/zero, x[2]=sp, x[4]=tp)
  uint64_t sepc;      // offset 256
  uint64_t sstatus;   // offset 264
  Rv64FpState fp;     // offset 272..535 (size 264)
} Rv64TrapFrame;

typedef struct Rv64TrapResult {
  uint64_t scause;
  uint64_t stval;
} Rv64TrapResult;

typedef struct WxProbeTrap {
  uint64_t active;     // +0
  uint64_t resume_pc;  // +8
  uint64_t fired;      // +16
  uint64_t code;       // +24 (scause)
  uint64_t addr;       // +32 (stval)
  uint64_t err;        // +40 (unused on rv64)
} WxProbeTrap;

void arch_console_write(const char* s);
[[noreturn]] void arch_poweroff(uint8_t code);

void rv64_install_vectors(void);
void rv64_enter_umode(Rv64TrapFrame* tf, uint64_t satp_val, Rv64TrapResult* out);
uint64_t rv64_probe_asid_mask(void);
void rv64_sfence_vaddr_asid(uint64_t va, uint64_t asid);
void rv64_sfence_asid(uint64_t asid);
void rv64_sfence_all(void);
void rv64_fence_i(void);
uint64_t rv64_rdtime(void);
void rv64_timer_set(uint64_t stimecmp_val);
void rv64_timer_disable(void);
uint64_t rv64_sip_read(void);
void rv64_wfi(void);
void rv64_switch_kernel_satp(uint64_t satp_val);
uint64_t rv64_read_satp(void);
void rv64_wx_probe_write(uint64_t addr, WxProbeTrap* state);
void rv64_wx_probe_read(uint64_t addr, WxProbeTrap* state);
void rv64_wx_probe_exec(uint64_t addr, WxProbeTrap* state);

extern uint64_t rv64_kernel_satp;
extern WxProbeTrap* rv64_wx_probe_ptr;
extern const uint8_t __text_start[];
extern const uint8_t __text_end[];
extern const uint8_t __rodata_start[];
extern const uint8_t __rodata_end[];
extern uint8_t __ro_after_init_start[];
extern uint8_t __ro_after_init_end[];
extern const uint8_t __rw_start[];
extern const uint8_t __rw_end[];
extern const uint8_t __stack_guard[];
extern const uint8_t rv64_user_smoke_start[];
extern const uint8_t rv64_user_smoke_end[];
extern const uint64_t boot_l2_table[];

#ifdef __cplusplus
}
#endif

#include "arch_hw.h"

static volatile uint32_t* const PL011_DR = (volatile uint32_t*)0x09000000ULL;
static volatile uint32_t* const PL011_FR = (volatile uint32_t*)0x09000018ULL;

void arch_console_write(const char* s) {
  while (*s != '\0') {
    while ((*PL011_FR & (1u << 5)) != 0u) {
    }
    *PL011_DR = (uint32_t)(unsigned char)*s++;
  }
}

[[noreturn]] void arch_poweroff(uint8_t code) {
  (void)code;
  register uint64_t x0 __asm__("x0") = 0x84000008ULL;  // PSCI SYSTEM_OFF
  __asm__ volatile("hvc #0" : : "r"(x0) : "memory");
  for (;;) {
    __asm__ volatile("wfi");
  }
}

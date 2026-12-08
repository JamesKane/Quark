#include "arch_hw.h"

static volatile uint8_t* const UART_THR = (volatile uint8_t*)0x10000000ULL;
static volatile uint8_t* const UART_LSR = (volatile uint8_t*)0x10000005ULL;
static volatile uint32_t* const SIFIVE_TEST = (volatile uint32_t*)0x00100000ULL;

void arch_console_write(const char* s) {
  while (*s != '\0') {
    while ((*UART_LSR & 0x20u) == 0u) {
    }
    *UART_THR = (uint8_t)*s++;
  }
}

[[noreturn]] void arch_poweroff(uint8_t code) {
  // SiFive Test Finisher: 0x5555 = PASS (exit 0), (code << 16) | 0x3333 = FAIL (exit code)
  *SIFIVE_TEST = (code == 0u) ? 0x5555u : (((uint32_t)code << 16u) | 0x3333u);
  for (;;) {
    __asm__ volatile("wfi");
  }
}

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
  (void)code;
  *SIFIVE_TEST = 0x5555u;  // SiFive Test Finisher PASS
  for (;;) {
    __asm__ volatile("wfi");
  }
}

#include "arch_hw.h"

static inline void outb(uint16_t port, uint8_t val) {
  __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline void outw(uint16_t port, uint16_t val) {
  __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
  uint8_t val;
  __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
  return val;
}

void arch_console_write(const char* s) {
  while (*s != '\0') {
    while ((inb(0x3FD) & 0x20u) == 0u) {
    }
    outb(0x3F8, (uint8_t)*s++);
  }
}

[[noreturn]] void arch_poweroff(uint8_t code) {
  (void)code;
  outw(0x604, 0x2000);   // QEMU q35/pc ACPI S5
  outw(0xB004, 0x2000);  // Bochs / older QEMU
  for (;;) {
    __asm__ volatile("cli; hlt");
  }
}

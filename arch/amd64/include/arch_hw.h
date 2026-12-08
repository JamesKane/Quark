#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void arch_console_write(const char* s);
[[noreturn]] void arch_poweroff(uint8_t code);

#ifdef __cplusplus
}
#endif

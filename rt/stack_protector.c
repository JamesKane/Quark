// Stack protector hooks referenced by -fstack-protector-strong.

#include <stdint.h>

[[gnu::visibility("default")]] uintptr_t __stack_chk_guard = (uintptr_t)0x595e9fbd94fda766ull;

[[noreturn, gnu::weak, gnu::visibility("default")]] void __stack_chk_fail(void) {
  __builtin_trap();
}

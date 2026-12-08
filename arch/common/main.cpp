#include "arch_hw.h"

import quark.core;

#if defined(QUARK_BENCH_NO_IOTLB_DRAIN) || defined(QUARK_BENCH_NO_WX_SYNC) || \
    defined(QUARK_BENCH_NO_PCI_SEVER)
#error "Benchmark hardening bypass flags are forbidden in bare-metal kernel builds"
#endif

namespace {

struct BareMetalHw {
  void console_write(const char* msg) noexcept { arch_console_write(msg); }
  void poweroff(qstd::u8 code) noexcept { arch_poweroff(code); }
};

static_assert(quark::core::HwDevice<BareMetalHw>, "BareMetalHw must satisfy HwDevice");

}  // namespace

extern "C" [[noreturn]] void kmain(void) {
  BareMetalHw hw{};
  const qstd::u8 rc = quark::core::boot_smoke(hw);
  hw.poweroff(rc);
  for (;;) {
  }
}

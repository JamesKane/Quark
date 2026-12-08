// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"

import quark.core;

#if defined(QUARK_BENCH_NO_IOTLB_DRAIN) || defined(QUARK_BENCH_NO_WX_SYNC) || \
    defined(QUARK_BENCH_NO_PCI_SEVER)
#error "Benchmark hardening bypass flags are forbidden in bare-metal kernel builds"
#endif

namespace {

// Guard against regressions in triviality / .init_array / .data bloat for bare-metal globals.
constinit qstd::Optional<qstd::u32> g_boot_marker{};
constinit qstd::Variant<int, char> g_boot_variant{0};
constinit qstd::Array<quark::core::Slot<qstd::u32, quark::abi::DomainTag>, 256> g_bss_arena_slots{};

struct BareMetalHw {
  void console_write(const char* msg) noexcept { arch_console_write(msg); }
  void poweroff(qstd::u8 code) noexcept { arch_poweroff(code); }
};

static_assert(quark::core::BootConsole<BareMetalHw>, "BareMetalHw must satisfy BootConsole");

}  // namespace

extern "C" [[noreturn]] void kmain(void) {
  g_boot_marker = quark::abi::AbiManifest::kVersion;
  g_boot_variant = 'Q';
  auto boot_arena = quark::core::Arena<qstd::u32, quark::abi::DomainTag>::init(g_bss_arena_slots);
  const auto boot_id = boot_arena.alloc(quark::abi::AbiManifest::kVersion);
  BareMetalHw hw{};
  const qstd::u8 rc = boot_id.has_value() ? quark::core::boot_smoke(hw) : qstd::u8{1};
  hw.poweroff(rc);
  for (;;) {
  }
}

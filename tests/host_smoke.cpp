#include <cstdio>

import quark.core;

namespace {

struct HostSmokeHw {
  qstd::u8 halt_code{0xFF};
  bool saw_banner{false};

  void console_write(const char* msg) noexcept {
    std::fputs(msg, stdout);
    saw_banner = (msg != nullptr && msg[0] == 'Q');
  }
  void poweroff(qstd::u8 code) noexcept { halt_code = code; }
};

static_assert(quark::core::HwDevice<HostSmokeHw>, "HostSmokeHw must satisfy HwDevice");
static_assert(quark::abi::NonMaxU32::from_raw(0xFFFF'FFFFu).has_value() == false,
              "NonMaxU32 must reject UINT32_MAX");
static_assert(quark::abi::NonMaxU32::from_raw(42u).value().raw() == 42u,
              "NonMaxU32 must preserve valid indices");
static_assert(quark::abi::decode_page_prot(4).has_value() == false,
              "W^X PageProt must reject invalid wire values");

}  // namespace

int main() {
  HostSmokeHw hw{};
  const qstd::u8 rc = quark::core::boot_smoke(hw);
  hw.poweroff(rc);
  return (rc == 0 && hw.saw_banner && hw.halt_code == 0) ? 0 : 1;
}

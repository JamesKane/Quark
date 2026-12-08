// SPDX-License-Identifier: BSD-2-Clause
export module quark.core;

export import quark.std;
export import quark.abi;

export namespace quark::core {

template <typename H>
concept HwDevice = requires(H& hw, const char* msg) {
  { hw.console_write(msg) } noexcept;
  { hw.poweroff(qstd::u8{}) } noexcept;
};

template <HwDevice H>
constexpr qstd::u8 boot_smoke(H& hw) noexcept {
  auto prot = abi::page_prot_from_wire(3);
  if (!prot || prot.value() != abi::PageProt::ReadExec) {
    return 1;
  }
  hw.console_write("QUARK-ABI v1 sha256=");
  hw.console_write(abi::AbiManifest::kSha256);
  hw.console_write("\nQUARK-CPP26 v1 toolchain smoke: BOOT OK\n");
  return 0;
}

}  // namespace quark::core

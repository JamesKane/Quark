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
  auto prot = abi::decode_page_prot(3);
  if (!prot || prot.value() != abi::PageProt::ReadExec) {
    return 1;
  }
  hw.console_write("QUARK-CPP26 v1 toolchain smoke: BOOT OK\n");
  return 0;
}

}  // namespace quark::core

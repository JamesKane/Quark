// SPDX-License-Identifier: BSD-2-Clause
export module quark.core;

export import quark.std;
export import quark.abi;
export import :arena;
export import :hw;
export import :cap;
export import :frames;
export import :range_tree;
export import :run_queue;
export import :records;
export import :kernel;

export namespace quark::core {

/// Swift `HardeningKnobs`: build flags a benchmark build can set to report a hardening step as
/// disabled. Reporting only; nothing in the kernel reads them (as in Swift).
struct HardeningKnobs {
#ifdef QUARK_BENCH_NO_IOTLB_DRAIN
  static constexpr bool kNoIotlbDrain = true;
#else
  static constexpr bool kNoIotlbDrain = false;
#endif
#ifdef QUARK_BENCH_NO_WX_SYNC
  static constexpr bool kNoWxSync = true;
#else
  static constexpr bool kNoWxSync = false;
#endif
#ifdef QUARK_BENCH_NO_PCI_SEVER
  static constexpr bool kNoPciSever = true;
#else
  static constexpr bool kNoPciSever = false;
#endif
  static constexpr bool is_hardened() noexcept { return !kNoIotlbDrain && !kNoWxSync && !kNoPciSever; }
};

template <BootConsole H>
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

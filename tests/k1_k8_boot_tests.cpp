// SPDX-License-Identifier: BSD-2-Clause
// Host simulator tests for K1 (scaled arena capacities) and K8 (board MMIO lease,
// BootInfo::root_image handoff, and W^X ELF64 root task + bootfs loading).

#include <quark/abi.h>

#include <cstdio>
#include <cstring>
#include <vector>

import quark.std;
import quark.abi;
import quark.core;
import quark.sim;

// Satisfy bare_metal_runtime.hpp declarations for host testing of parse_init_elf64_entry
extern "C" {
void arch_console_write(const char*) {}
[[noreturn]] void arch_poweroff(uint8_t) { __builtin_trap(); }
}

#include "bare_metal_runtime.hpp"

namespace {

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;

int g_failures = 0;

#define CHECK(expr)                                                                         \
  do {                                                                                      \
    if (!(expr)) {                                                                          \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);                  \
      ++g_failures;                                                                         \
    }                                                                                       \
  } while (false)

std::vector<u8> make_test_elf64(bool bad_rwx) {
  auto put16 = [](std::vector<u8>& b, usize off, u16 v) {
    b[off] = static_cast<u8>(v & 0xFFu);
    b[off + 1] = static_cast<u8>((v >> 8u) & 0xFFu);
  };
  auto put32 = [](std::vector<u8>& b, usize off, u32 v) {
    for (usize i = 0; i < 4; ++i) b[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
  };
  auto put64 = [](std::vector<u8>& b, usize off, u64 v) {
    for (usize i = 0; i < 8; ++i) b[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
  };

  std::vector<u8> img(0x3100u, 0u);
  img[0] = 0x7Fu; img[1] = 'E'; img[2] = 'L'; img[3] = 'F';
  img[4] = 2u; img[5] = 1u; img[6] = 1u;
  put16(img, 16, 2u);                    // ET_EXEC
  put16(img, 18, 183u);                  // EM_AARCH64
  put32(img, 20, 1u);
  put64(img, 24, 0x0001'0020'0000ull);   // e_entry
  put64(img, 32, 64u);                   // e_phoff
  put16(img, 52, 64u);
  put16(img, 54, 56u);
  put16(img, 56, 3u);

  auto ph = [&](usize idx, u32 flags, u64 off, u64 va, u64 fsz, u64 msz) {
    const usize p = 64u + idx * 56u;
    put32(img, p + 0, 1u);
    put32(img, p + 4, flags);
    put64(img, p + 8, off);
    put64(img, p + 16, va);
    put64(img, p + 24, va);
    put64(img, p + 32, fsz);
    put64(img, p + 40, msz);
    put64(img, p + 48, 0x1000u);
  };
  ph(0, bad_rwx ? 7u : 5u, 0x1000u, 0x0001'0020'0000ull, 16u, 16u);
  ph(1, 4u, 0x2000u, 0x0001'0020'1000ull, 16u, 16u);
  ph(2, 6u, 0x3000u, 0x0001'0020'2000ull, 8u, 4096u);
  std::memcpy(&img[0x1000], "QUARK_K8_TEXT_RX", 16);
  std::memcpy(&img[0x2000], "QUARK_K8_RODATA!", 16);
  std::memcpy(&img[0x3000], "K8_DATA!", 8);
  return img;
}

void test_k8_board_lease_and_root_image() {
  HostKernelBacking backing(HostKernelCapacities::standard());
  SimHw hw(Granule::K4);

  const auto good_elf = make_test_elf64(false);
  const auto bad_elf = make_test_elf64(true);
  CHECK(!quark::arch::parse_init_elf64_entry(Span<const u8>{bad_elf.data(), bad_elf.size()}, 183u)
             .has_value());
  auto entry = quark::arch::parse_init_elf64_entry(
      Span<const u8>{good_elf.data(), good_elf.size()}, 183u);
  CHECK(entry.has_value() && *entry == 0x0001'0020'0000ull);

  BootConfig cfg{};
  cfg.init_pc = *UserPtr::from_raw(*entry);
  cfg.init_sp = *UserPtr::from_raw(0x0001'7EF1'0000ull);
  cfg.board_mmio0 = PhysRange::create(PhysAddr{0x0900'0000ull}, 0x1000ull);
  cfg.root_image_va = 0x0001'1000'0000ull;
  const u8 fake_bootfs[16] = {'A','T','H','A','N','O','R','0', 1, 0, 0, 0, 0, 0, 0, 0};
  cfg.root_image_len = sizeof(fake_bootfs);

  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  CHECK(booted.has_value());
  if (!booted) return;
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  CHECK(k.check_invariants().has_value());

  // Read BootInfo and verify K8 board lease + root_image fields
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0u).value();
  Array<u8, BootInfo::kSize> raw{};
  CHECK(hw.read_user(root_dom, h.boot_info_va, Span<u8>{raw.data(), raw.size()}).has_value());
  const BootInfo bi = BootInfo::from_bytes(Span<const u8>{raw.data(), raw.size()});
  CHECK(bi.board.manage != 0u);
  CHECK(bi.board.hold != 0u);
  CHECK(bi.board.mmio_base[0] == 0x0900'0000ull);
  CHECK(bi.board.mmio_len[0] == 0x1000ull);
  CHECK(bi.root_image == cfg.root_image_va);
  CHECK(bi.root_image_len == sizeof(fake_bootfs));

  // Verify root task can mint a 4 KiB WINDOW from BootInfo::board.hold!
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kHwMint, {bi.board.hold, 0u, 0x0900'0000ull, 0x1000ull, 0, 0}});
  auto wc = k.last_completion(h.root_thread);
  CHECK(wc.has_value() && wc->status == Status::Ok && wc->r0 != 0u);
  CHECK(k.check_invariants().has_value());

  // Map a bootstrap scratch page via SimHw::map_direct & verify ELF64 + bootfs mapping
  struct SimBootstrapHw : SimHw {
    explicit SimBootstrapHw(Granule g) : SimHw(g) {}
    bool map_bootstrap_scratch(SlotIdx<DomainTag> sp, Va va) {
      return map_direct(sp, va, PhysFrame{PhysAddr{0xF000'0000ull}},
                        PageProt::ReadWrite, CoherenceClass::Cached)
          .has_value();
    }
    bool unmap_bootstrap_scratch(SlotIdx<DomainTag> sp, Va va) {
      unmap(sp, va);
      return true;
    }
  };

  HostKernelBacking backing2(HostKernelCapacities::standard());
  SimBootstrapHw hw2(Granule::K4);
  auto booted2 = Kernel::boot(hw2, cfg, backing2.make_arenas(cfg.granule));
  CHECK(booted2.has_value());
  if (!booted2) return;
  Kernel k2 = move(booted2->kernel);
  CHECK(quark::arch::map_init_elf_tracked(
      k2, hw2, cfg, booted2->handles,
      Span<const u8>{good_elf.data(), good_elf.size()},
      Span<const u8>{fake_bootfs, sizeof(fake_bootfs)}, 4u));
  CHECK(k2.check_invariants().has_value());

  const auto& rtbl = hw2.spaces[0];
  CHECK(rtbl.contains(0x0001'0020'0000ull) && rtbl.at(0x0001'0020'0000ull).prot == PageProt::ReadExec);
  CHECK(rtbl.contains(0x0001'0020'1000ull) && rtbl.at(0x0001'0020'1000ull).prot == PageProt::ReadOnly);
  CHECK(rtbl.contains(0x0001'0020'2000ull) && rtbl.at(0x0001'0020'2000ull).prot == PageProt::ReadWrite);
  CHECK(rtbl.contains(cfg.root_image_va) && rtbl.at(cfg.root_image_va).prot == PageProt::ReadOnly);

  u8 bf_read[16]{};
  CHECK(hw2.read_user(root_dom, *UserPtr::from_raw(cfg.root_image_va), Span<u8>{bf_read, 16u})
            .has_value());
  CHECK(std::memcmp(bf_read, fake_bootfs, sizeof(fake_bootfs)) == 0);
}

}  // namespace

int main() {
  test_k8_board_lease_and_root_image();
  if (g_failures != 0) {
    std::fprintf(stderr, "k1_k8_boot_tests: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("k1_k8_boot_tests: OK\n");
  return 0;
}

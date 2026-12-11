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

#include "acpi_bundle.hpp"
#include "bare_metal_runtime.hpp"
#include "fdt_window.hpp"
#include "uefi_handoff.hpp"
#include "pci_ecam.hpp"
#include "riscv_iommu.hpp"
#include "smmuv3.hpp"
#include "vtd.hpp"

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

// Firmware supplies the address: one near the top of the address space must not wrap past the check.
void test_uefi_handoff_address_check() {
  using quark::arch::try_parse_uefi_handoff;
  CHECK(try_parse_uefi_handoff(0xFFFF'FFFF'FFFF'FFA0ull, 0x1000ull, 0x800'0000ull) == nullptr);
  CHECK(try_parse_uefi_handoff(0x800'0000ull - 8ull, 0x1000ull, 0x800'0000ull) == nullptr);
  quark::arch::AthanorUefiHandoff h{};
  h.magic = quark::arch::kUefiHandoffMagic;
  h.version = quark::arch::kUefiHandoffVersion;
  h.size = sizeof(h);
  const u64 pa = reinterpret_cast<u64>(&h);
  CHECK(try_parse_uefi_handoff(pa, pa, pa + sizeof(h)) == &h);
  CHECK(try_parse_uefi_handoff(pa, pa, pa + sizeof(h) - 1u) == nullptr);
}

// The above-4 GiB lease is cut to what firmware programmed into BARs and bridge windows, so it
// holds no RAM.
void test_pci_high_mmio_span() {
  struct FakeFn {
    u32 reg[16]{};
    u32 mask[16]{};  // writable bits of the BARs, for sizing
  };
  FakeFn dev[4]{};
  u32 present = 0;
  const auto rd = [&](Rid rid, u16 off, AccessWidth w) noexcept -> u32 {
    const u32 d = rid.raw >> 3u;
    if ((rid.raw & 7u) != 0u || d >= present) return 0xFFFF'FFFFu;
    const u32 v = dev[d].reg[off / 4u] >> ((off & 3u) * 8u);
    return w == AccessWidth::B1 ? (v & 0xFFu) : w == AccessWidth::B2 ? (v & 0xFFFFu) : v;
  };
  const auto wr = [&](Rid rid, u16 off, AccessWidth, u32 v) noexcept {
    const u32 d = rid.raw >> 3u;
    const u32 i = off / 4u;
    if (i >= 4u && i < 10u) dev[d].reg[i] = (v & dev[d].mask[i]) | (dev[d].reg[i] & 0xFu & ~dev[d].mask[i]);
    else dev[d].reg[i] = v;
  };
  const auto endpoint = [&](u32 d, u64 base, u64 size) {
    dev[d].reg[0] = 0x1234'1AF4u;
    dev[d].reg[1] = 0x0007u;  // decode and bus master on
    dev[d].reg[4] = static_cast<u32>(base) | 0x4u;  // 64-bit memory BAR
    dev[d].reg[5] = static_cast<u32>(base >> 32u);
    dev[d].mask[4] = static_cast<u32>(~(size - 1u));
    dev[d].mask[5] = static_cast<u32>(~(size - 1u) >> 32u);
  };

  CHECK(quark::arch::pci_high_mmio_span(rd, wr).hi == 0u);  // no devices
  present = 1;
  endpoint(0, 0xC000'0000ull, 0x4000ull);  // below 4 GiB
  CHECK(quark::arch::pci_high_mmio_span(rd, wr).hi == 0u);
  present = 3;
  endpoint(1, 0x38'0000'4000ull, 0x4000ull);
  dev[2].reg[0] = 0x000C'1B36u;
  dev[2].reg[3] = 0x0001'0000u;  // header type 1: bridge
  dev[2].reg[9] = 0x0011'0001u;  // 64-bit prefetchable window 1 MiB: +0x00_0000 .. +0x1F_FFFF
  dev[2].reg[10] = 0x38u;
  dev[2].reg[11] = 0x38u;
  const auto span = quark::arch::pci_high_mmio_span(rd, wr);
  CHECK(span.lo == 0x38'0000'0000ull);
  CHECK(span.hi == 0x38'0020'0000ull);
  CHECK(dev[1].reg[4] == 0x0000'4004u && dev[1].reg[5] == 0x38u && dev[1].reg[1] == 0x0007u);  // restored
}

void test_k4_pci_ecam_and_boot_config() {
  // 1. Verify ECAM address math (BDF -> bus<<20 | dev<<15 | fn<<12 | off)
  CHECK(quark::arch::pci_ecam_addr(0x3000'0000ull, Rid{0x0000u}, 0x00u) == 0x3000'0000ull);
  CHECK(quark::arch::pci_ecam_addr(0x40'1000'0000ull, Rid{static_cast<u16>((2u << 8u) | (5u << 3u) | 3u)},
                                   0x40u) ==
        0x40'1000'0000ull + (2ull << 20u) + (5ull << 15u) + (3ull << 12u) + 0x40ull);

  // 2. Synthetic bus-0 PCI config space with:
  //    - 00:00.0 host bridge (class 0x06, skipped by BAR allocator)
  //    - 00:01.0 virtio endpoint with 32-bit 4 KiB BAR0 + 64-bit 16 KiB BAR4
  struct FakeDev {
    bool present{false};
    u8 cfg[256]{};
    u32 bar_mask[6]{};
    u32 bar_flags[6]{};
  };
  FakeDev devs[32]{};
  auto put16 = [](u8* p, u16 off, u16 v) {
    p[off] = static_cast<u8>(v & 0xFFu);
    p[off + 1] = static_cast<u8>(v >> 8u);
  };
  auto put32 = [](u8* p, u16 off, u32 v) {
    for (u16 i = 0; i < 4; ++i) p[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
  };
  auto get32 = [](const u8* p, u16 off) -> u32 {
    return static_cast<u32>(p[off]) | (static_cast<u32>(p[off + 1]) << 8u) |
           (static_cast<u32>(p[off + 2]) << 16u) | (static_cast<u32>(p[off + 3]) << 24u);
  };

  // Host bridge 00:00.0
  devs[0].present = true;
  put16(devs[0].cfg, 0x00u, 0x1B36u);
  put16(devs[0].cfg, 0x02u, 0x0008u);
  devs[0].cfg[0x0Bu] = 0x06u;

  // Virtio endpoint 00:01.0
  devs[1].present = true;
  put16(devs[1].cfg, 0x00u, 0x1AF4u);
  put16(devs[1].cfg, 0x02u, 0x1044u);
  put16(devs[1].cfg, 0x04u, 0x0007u);
  devs[1].cfg[0x0Bu] = 0x00u;
  devs[1].bar_mask[0] = 0xFFFF'F000u;  // 4 KiB 32-bit MMIO BAR0
  devs[1].bar_flags[0] = 0x0u;
  devs[1].bar_mask[4] = 0xFFFF'C000u;  // 16 KiB 64-bit MMIO BAR4/5
  devs[1].bar_flags[4] = 0xCu;         // 64-bit prefetchable
  devs[1].bar_mask[5] = 0xFFFF'FFFFu;
  put32(devs[1].cfg, 0x20u, 0xCu);

  // 00:02.0: a 4 GiB 64-bit BAR that cannot fit the window and must be left as found
  devs[2].present = true;
  put16(devs[2].cfg, 0x00u, 0x1AF4u);
  devs[2].bar_flags[0] = 0x4u;
  devs[2].bar_mask[1] = 0xFFFF'FFFFu;
  put32(devs[2].cfg, 0x10u, 0x4u);
  put32(devs[2].cfg, 0x14u, 0x1234u);

  auto rd = [&](Rid rid, u16 off, AccessWidth w) noexcept -> u32 {
    const u16 dev = static_cast<u16>((rid.raw >> 3u) & 0x1Fu);
    const u16 fn = static_cast<u16>(rid.raw & 7u);
    if (rid.bus() != 0u || fn != 0u || !devs[dev].present || off >= 256u) {
      return 0xFFFF'FFFFu;
    }
    const u32 v = get32(devs[dev].cfg, static_cast<u16>(off & ~3u));
    const u32 shift = (off & 3u) * 8u;
    switch (w) {
      case AccessWidth::B1: return (v >> shift) & 0xFFu;
      case AccessWidth::B2: return (v >> shift) & 0xFFFFu;
      case AccessWidth::B4: return v;
    }
    return 0xFFFF'FFFFu;
  };
  auto wr = [&](Rid rid, u16 off, AccessWidth w, u32 val) noexcept {
    const u16 dev = static_cast<u16>((rid.raw >> 3u) & 0x1Fu);
    const u16 fn = static_cast<u16>(rid.raw & 7u);
    if (rid.bus() != 0u || fn != 0u || !devs[dev].present || off >= 256u) return;
    if (w == AccessWidth::B4 && off >= 0x10u && off < 0x28u) {
      const usize b = (off - 0x10u) / 4u;
      const u32 masked = (val & devs[dev].bar_mask[b]) | devs[dev].bar_flags[b];
      put32(devs[dev].cfg, off, masked);
      return;
    }
    if (w == AccessWidth::B2) {
      put16(devs[dev].cfg, off, static_cast<u16>(val));
    } else if (w == AccessWidth::B4) {
      put32(devs[dev].cfg, off, val);
    } else {
      devs[dev].cfg[off] = static_cast<u8>(val);
    }
  };

  const u32 found = quark::arch::pci_assign_bus0_bars(rd, wr, 0x4000'0000ull, 0x4000'0000ull);
  CHECK(found == 3u);
  CHECK(get32(devs[2].cfg, 0x10u) == 0x4u && get32(devs[2].cfg, 0x14u) == 0x1234u);
  // BAR0 assigned at 0x4000'0000 (4 KiB), BAR4 naturally aligned to 16 KiB at 0x4000'4000
  CHECK((get32(devs[1].cfg, 0x10u) & ~0xFu) == 0x4000'0000u);
  CHECK((get32(devs[1].cfg, 0x20u) & ~0xFu) == 0x4000'4000u);
  CHECK(get32(devs[1].cfg, 0x24u) == 0u);
  CHECK((rd(Rid{8u}, 0x04u, AccessWidth::B2) & 0x07u) == 0u);  // Decode disabled until claimed

  // 3. Verify pci_apply_function_control toggles MEM and BUS_MASTER bits
  quark::arch::pci_apply_function_control(rd, wr, Rid{8u}, FunctionMode::Decode);
  CHECK((rd(Rid{8u}, 0x04u, AccessWidth::B2) & 0x07u) == 0x02u);
  quark::arch::pci_apply_function_control(rd, wr, Rid{8u}, FunctionMode::DecodeAndMaster);
  CHECK((rd(Rid{8u}, 0x04u, AccessWidth::B2) & 0x07u) == 0x06u);
  quark::arch::pci_apply_function_control(rd, wr, Rid{8u}, FunctionMode::Off);
  CHECK((rd(Rid{8u}, 0x04u, AccessWidth::B2) & 0x07u) == 0x00u);

  // 4. Verify BootConfig::pci_mmio0 and pci_wire_range propagate into BootInfo::pci
  HostKernelBacking backing(HostKernelCapacities::standard());
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  cfg.pci_mmio0 = PhysRange::create(PhysAddr{0x4000'0000ull}, 0x4000'0000ull);
  cfg.pci_wire_range = WireRange{32u, 127u};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  CHECK(booted.has_value());
  if (!booted) return;
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0u).value();
  Array<u8, BootInfo::kSize> raw{};
  CHECK(hw.read_user(root_dom, booted->handles.boot_info_va, Span<u8>{raw.data(), raw.size()})
            .has_value());
  const BootInfo bi = BootInfo::from_bytes(Span<const u8>{raw.data(), raw.size()});
  CHECK(bi.pci.mmio_base[0] == 0x4000'0000ull);
  CHECK(bi.pci.mmio_len[0] == 0x4000'0000ull);
  // Wire 31 must be rejected (outside [32, 127]); wire 35 must succeed.
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kHwMint, {bi.pci.hold, 2u /* Wire */, 31u, 1u /* Level */, 0, 0}});
  auto wc_bad = k.last_completion(booted->handles.root_thread);
  CHECK(wc_bad.has_value() && wc_bad->status != Status::Ok);
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kHwMint, {bi.pci.hold, 2u /* Wire */, 35u, 1u /* Level */, 0, 0}});
  auto wc_ok = k.last_completion(booted->handles.root_thread);
  CHECK(wc_ok.has_value() && wc_ok->status == Status::Ok && wc_ok->r0 != 0u);
  CHECK(k.check_invariants().has_value());
}

void test_k4_smmuv3_and_vtd_drivers() {
  // 1. Mock ARM SMMUv3 MMIO verifying init, STE/CD encoding, Stage-1 map/unmap/block, CMDQ sync, EVENTQ fault
  struct MockSmmuMmio {
    u32 idr0{(1u << 1u) | (1u << 3u)};  // S1P=1, AArch64 TTF=1
    u32 idr5{2u};                       // OAS=40-bit
    u32 cr0{0};
    u32 irq_ctrl{0};
    u32 cmdq_prod{0};
    u32 cmdq_cons{0};
    u32 eventq_prod{0};
    u32 eventq_cons{0};
    u64 strtab_base{0};
    u32 cmds_executed{0};
    const bool* stuck{nullptr};  // CMDQ stops consuming
    const u32* events{nullptr};  // EVENTQ producer index
    u32* published{nullptr};     // last CMDQ_PROD the driver wrote

    u32 read32(u32 off) const noexcept {
      switch (off) {
        case quark::arch::smmuv3::kRegIdr0: return idr0;
        case quark::arch::smmuv3::kRegIdr5: return idr5;
        case quark::arch::smmuv3::kRegCr0Ack: return cr0;
        case quark::arch::smmuv3::kRegIrqCtrlAck: return irq_ctrl;
        case quark::arch::smmuv3::kRegCmdqCons: return cmdq_cons;
        case quark::arch::smmuv3::kRegEventqProd: return events ? *events : eventq_prod;
        default: return 0u;
      }
    }
    void write32(u32 off, u32 val) noexcept {
      switch (off) {
        case quark::arch::smmuv3::kRegCr0: cr0 = val; break;
        case quark::arch::smmuv3::kRegIrqCtrl: irq_ctrl = val; break;
        case quark::arch::smmuv3::kRegCmdqProd:
          cmdq_prod = val;
          if (published) *published = val;
          if (!stuck || !*stuck) cmdq_cons = val;  // Synchronous execution in mock
          ++cmds_executed;
          break;
        case quark::arch::smmuv3::kRegEventqCons: eventq_cons = val; break;
        default: break;
      }
    }
    void write64(u32 off, u64 val) noexcept {
      if (off == quark::arch::smmuv3::kRegStrtabBase) strtab_base = val;
    }
    void barrier_write() noexcept {}
    void barrier_full() noexcept {}
  };

  auto* smmu_backing = new quark::arch::smmuv3::SmmuV3Backing<8u, 32u>{};
  bool smmu_stuck = false;
  u32 smmu_prod = 0u;
  MockSmmuMmio smmu_mmio{};
  smmu_mmio.stuck = &smmu_stuck;
  smmu_mmio.published = &smmu_prod;
  u32 smmu_events = 0u;
  smmu_mmio.events = &smmu_events;
  quark::arch::smmuv3::SmmuV3Driver<8u, 32u, MockSmmuMmio> smmu{};
  CHECK(smmu.init(smmu_mmio, smmu_backing));
  CHECK(smmu.active());
  CHECK(smmu.io_caps().confines && smmu.io_caps().iova_bits == 39u);

  const auto dctx0 = *SlotIdx<DeviceCtxTag>::from_raw(0u);
  CHECK(smmu.io_bind(dctx0, Rid{0x10u}).has_value());
  CHECK((smmu_backing->strtab[0x10u].dw[0] & 0xFu) == 0xBu);  // V=1, Config=0b101
  CHECK(smmu.io_map(dctx0, IoPage{0x100u}, 0x4200'0000ull, DeviceAccess::ReadWrite).has_value());
  const u64 pte = smmu.debug_read_pte(0u, 0x0010'0000ull);
  CHECK((pte & quark::arch::smmuv3::kPteAddrMask) == 0x4200'0000ull);
  CHECK((pte & quark::arch::smmuv3::kPteApRw) != 0u);
  const IoPage wraps{(1ull << 52u) + 0x100u};  // shifts to the same IOVA as page 0x100
  CHECK(!smmu.io_map(dctx0, wraps, 0x4200'0000ull, DeviceAccess::ReadWrite).has_value());
  smmu.io_unmap(dctx0, wraps);
  CHECK(smmu.debug_read_pte(0u, 0x0010'0000ull) == pte);
  smmu.io_unmap(dctx0, IoPage{0x100u});
  CHECK(smmu.debug_read_pte(0u, 0x0010'0000ull) == 0ull);

  // RID 0x10 moves to context 1; an event from an unbound RID is dropped, not charged to anyone.
  const auto dctx1 = *SlotIdx<DeviceCtxTag>::from_raw(1u);
  CHECK(!smmu.io_bind(dctx1, Rid{0x10u}).has_value());  // context 0 is still live
  (void)smmu.io_block(dctx0);
  CHECK(smmu.io_bind(dctx1, Rid{0x10u}).has_value());
  const u64 ste1 = smmu_backing->strtab[0x10u].dw[0];
  (void)smmu.io_block(dctx0);  // a stale block must not cut off the new owner
  CHECK((ste1 & 1ull) != 0u && smmu_backing->strtab[0x10u].dw[0] == ste1);
  smmu_backing->eventq[0] = {{0x10ull | (0x77ull << 32u), 0ull, 0x1000ull, 0ull}};
  smmu_backing->eventq[1] = {{0x10ull | (0x10ull << 32u), 1ull << 35u, 0x2000ull, 0ull}};
  smmu_backing->eventq[2] = {{0x10ull | (0x10ull << 32u), 1ull << 3u, 0x3000ull, 0ull}};
  smmu_events = 3u;
  const auto f1 = smmu.io_next_fault();
  CHECK(f1 && f1->context.index() == 1u && f1->iova.raw == 0x2000ull &&
        f1->direction == Direction::Read);
  const auto f2 = smmu.io_next_fault();
  CHECK(f2 && f2->iova.raw == 0x3000ull && f2->direction == Direction::Write);
  CHECK(!smmu.io_next_fault());
  (void)smmu.io_block(dctx1);
  CHECK(smmu.io_bind(dctx0, Rid{0x10u}).has_value());
  // Context 0 moves to another RID: events from the old one no longer belong to it.
  (void)smmu.io_block(dctx0);
  CHECK(smmu.io_bind(dctx0, Rid{0x20u}).has_value());
  smmu_backing->eventq[3] = {{0x10ull | (0x10ull << 32u), 0ull, 0x4000ull, 0ull}};
  smmu_events = 4u;
  CHECK(!smmu.io_next_fault());
  (void)smmu.io_block(dctx0);
  CHECK(smmu.io_bind(dctx0, Rid{0x10u}).has_value());
  CHECK(smmu.sync_status(IoSyncToken{0}) == SyncStatus::Done);  // line_unroute token
  CHECK(smmu.sync_status(smmu.io_invalidate(dctx0)) == SyncStatus::Done);
  smmu_stuck = true;
  const u32 stuck_at = smmu_prod;
  CHECK(smmu.sync_status(smmu.io_invalidate(dctx0)) == SyncStatus::Failed);
  CHECK(!smmu.io_bind(dctx0, Rid{0x10u}).has_value());
  CHECK((smmu_backing->strtab[0x10u].dw[0] & 1ull) == 0ull);  // failed bind leaves V=0
  for (u32 i = 0u; i < 40u; ++i) (void)smmu.io_invalidate(dctx0);
  CHECK(((smmu_prod - stuck_at) & 127u) == 64u);  // a full queue is never overwritten
  CHECK(smmu.sync_status(smmu.io_block(dctx0)) == SyncStatus::Failed);
  CHECK((smmu_backing->strtab[0x10u].dw[0] & 1ull) == 0ull);  // V=0 fail-closed
  delete smmu_backing;

  // 2. Mock Intel VT-d MMIO verifying init, Root/Context entries, 4-level SLPT map/unmap/block
  struct MockVtdMmio {
    u32 ver{0x10u};
    u64 cap{(4ull << 8u) | (16ull << 24u) | (1ull << 40u)};  // SAGAW=48b, FRO=0x100, NFR=2
    u64 ecap{(32ull << 8u)};                                 // IRO=0x200
    u32 gsts{0};
    u64 rtaddr{0};
    u64 ccmd{0};
    u64 iotlb{0};
    const bool* stuck{nullptr};  // IVT never clears
    u64* frcd{nullptr};          // one fault record at FRO

    u32 read32(u32 off) const noexcept {
      if (off == quark::arch::vtd::kRegVer) return ver;
      if (off == quark::arch::vtd::kRegGsts) return gsts;
      return 0u;
    }
    u64 read64(u32 off) const noexcept {
      if (off == quark::arch::vtd::kRegCap) return cap;
      if (off == quark::arch::vtd::kRegEcap) return ecap;
      if (off == quark::arch::vtd::kRegCcmd) return ccmd & ~(1ull << 63u);
      if (frcd && off == 0x100u) return frcd[0];
      if (frcd && off == 0x108u) return frcd[1];
      if (off == 0x208u) return (stuck && *stuck) ? iotlb : iotlb & ~(1ull << 63u);
      return 0ull;
    }
    void write32(u32 off, u32 val) noexcept {
      if (off == quark::arch::vtd::kRegGcmd) gsts = val;
    }
    void write64(u32 off, u64 val) noexcept {
      if (off == quark::arch::vtd::kRegRtaddr) rtaddr = val;
      if (off == quark::arch::vtd::kRegCcmd) ccmd = val;
      if (off == 0x208u) iotlb = val;
      if (frcd && off == 0x108u) frcd[1] &= ~val;  // F is write-1-to-clear
    }
    void barrier() noexcept {}
  };

  auto* vtd_backing = new quark::arch::vtd::VtdBacking<8u, 32u>{};
  bool vtd_stuck = false;
  MockVtdMmio vtd_mmio{};
  vtd_mmio.stuck = &vtd_stuck;
  u64 vtd_frcd[2]{};
  vtd_mmio.frcd = vtd_frcd;
  quark::arch::vtd::VtdDriver<8u, 32u, MockVtdMmio> vtd{};
  CHECK(vtd.init(vtd_mmio, vtd_backing));
  CHECK(vtd.active() && vtd.four_level());
  CHECK(vtd.io_caps().confines && vtd.io_caps().iova_bits == 48u);

  CHECK(vtd.io_bind(dctx0, Rid{0x18u}).has_value());
  CHECK((vtd_backing->bus0_ctx[0x18u].lo & 1ull) == 1ull);
  CHECK(vtd.io_map(dctx0, IoPage{0x200u}, 0x0300'0000ull, DeviceAccess::ReadOnly).has_value());
  const u64 spte = vtd.debug_read_pte(0u, 0x0020'0000ull);
  CHECK((spte & quark::arch::vtd::kSlptAddrMask) == 0x0300'0000ull);
  CHECK((spte & (quark::arch::vtd::kSlptRead | quark::arch::vtd::kSlptWrite)) ==
        quark::arch::vtd::kSlptRead);
  const IoPage vwraps{(1ull << 52u) + 0x200u};
  CHECK(!vtd.io_map(dctx0, vwraps, 0x0300'0000ull, DeviceAccess::ReadOnly).has_value());
  vtd.io_unmap(dctx0, vwraps);
  CHECK(vtd.debug_read_pte(0u, 0x0020'0000ull) == spte);
  vtd.io_unmap(dctx0, IoPage{0x200u});
  CHECK(vtd.debug_read_pte(0u, 0x0020'0000ull) == 0ull);
  vtd_frcd[0] = 0x5000ull;
  vtd_frcd[1] = (1ull << 63u) | 0x77ull;  // unbound RID: cleared and dropped
  CHECK(!vtd.io_next_fault() && vtd_frcd[1] == 0x77ull);
  vtd_frcd[1] = (1ull << 63u) | 0x18ull;
  const auto vf = vtd.io_next_fault();
  CHECK(vf && vf->context.index() == 0u && vf->iova.raw == 0x5000ull);
  const auto vdctx1 = *SlotIdx<DeviceCtxTag>::from_raw(1u);
  CHECK(!vtd.io_bind(vdctx1, Rid{0x18u}).has_value());
  (void)vtd.io_block(dctx0);
  CHECK(vtd.io_bind(vdctx1, Rid{0x18u}).has_value());
  (void)vtd.io_block(dctx0);
  CHECK((vtd_backing->bus0_ctx[0x18u].lo & 1ull) == 1ull);
  (void)vtd.io_block(vdctx1);
  CHECK(vtd.io_bind(dctx0, Rid{0x18u}).has_value());
  (void)vtd.io_block(dctx0);
  CHECK(vtd.io_bind(dctx0, Rid{0x20u}).has_value());
  vtd_frcd[1] = (1ull << 63u) | 0x18ull;
  CHECK(!vtd.io_next_fault());
  (void)vtd.io_block(dctx0);
  CHECK(vtd.io_bind(dctx0, Rid{0x18u}).has_value());
  CHECK(vtd.sync_status(IoSyncToken{0}) == SyncStatus::Done);
  CHECK(vtd.sync_status(vtd.io_invalidate(dctx0)) == SyncStatus::Done);
  CHECK(vtd.sync_status(vtd.io_block(dctx0)) == SyncStatus::Done);
  CHECK((vtd_backing->bus0_ctx[0x18u].lo & 1ull) == 0ull);
  vtd_stuck = true;
  CHECK(vtd.sync_status(vtd.io_invalidate(dctx0)) == SyncStatus::Failed);
  CHECK(!vtd.io_bind(dctx0, Rid{0x18u}).has_value());
  CHECK((vtd_backing->bus0_ctx[0x18u].lo & 1ull) == 0ull);
  CHECK(vtd.sync_status(vtd.io_block(dctx0)) == SyncStatus::Failed);
  delete vtd_backing;

  // RISC-V IOMMU v1.0 driver test (Extended 64B DC, Sv39 I/O PT, CMDQ, FQ)
  struct MockRiscvIommuMmio {
    u32 cqh{0};
    u32 cqt{0};
    u32 fqh{0};
    u32 fqt{0};
    u32 cqcsr{0};
    u32 fqcsr{0};
    u64 ddtp{0};
    bool* stuck{nullptr};

    u32 read32(u32 off) const noexcept {
      using namespace quark::arch::riscv_iommu;
      if (off == kRegCqh) return cqh;
      if (off == kRegCqt) return cqt;
      if (off == kRegFqh) return fqh;
      if (off == kRegFqt) return fqt;
      if (off == kRegCqcsr) return cqcsr;
      if (off == kRegFqcsr) return fqcsr;
      return 0u;
    }
    u64 read64(u32 off) const noexcept {
      using namespace quark::arch::riscv_iommu;
      if (off == kRegCaps) return 0x10ull | kCapSv39 | kCapMsiFlat;
      if (off == kRegDdtp) return ddtp;
      return 0ull;
    }
    void write32(u32 off, u32 val) noexcept {
      using namespace quark::arch::riscv_iommu;
      if (off == kRegCqt) {
        cqt = val;
        if (stuck == nullptr || !*stuck) cqh = val;
      } else if (off == kRegFqh) {
        fqh = val;
      } else if (off == kRegCqcsr) {
        cqcsr = ((val & kQcsrEn) != 0u) ? (kQcsrEn | kQcsrOn) : 0u;
      } else if (off == kRegFqcsr) {
        fqcsr = ((val & kQcsrEn) != 0u) ? (kQcsrEn | kQcsrOn) : 0u;
      }
    }
    void write64(u32 off, u64 val) noexcept {
      using namespace quark::arch::riscv_iommu;
      if (off == kRegDdtp) ddtp = val;
    }
    void barrier() noexcept {}
  };

  auto* rv_backing = new quark::arch::riscv_iommu::RiscvIommuBacking<8u, 32u>{};
  bool rv_stuck = false;
  MockRiscvIommuMmio rv_mmio{};
  rv_mmio.stuck = &rv_stuck;
  quark::arch::riscv_iommu::RiscvIommuDriver<8u, 32u, MockRiscvIommuMmio> rviommu{};
  CHECK(rviommu.init(rv_mmio, rv_backing));
  CHECK(rviommu.active() && rviommu.extended_dc());
  CHECK(rviommu.io_caps().confines && rviommu.io_caps().iova_bits == 39u);

  CHECK(rviommu.io_bind(dctx0, Rid{0x18u}).has_value());
  CHECK((rv_backing->ddt_leaves[0][0x18u * 8u] & 1ull) == 1ull);
  CHECK(rviommu.io_map(dctx0, IoPage{0x200u}, 0x8300'0000ull, DeviceAccess::ReadWrite).has_value());
  const u64 rvpte = rviommu.debug_read_pte(0u, 0x0020'0000ull);
  CHECK(quark::arch::riscv_iommu::pte_to_pa(rvpte) == 0x8300'0000ull);
  CHECK((rvpte & (quark::arch::riscv_iommu::kPteV | quark::arch::riscv_iommu::kPteR |
                  quark::arch::riscv_iommu::kPteW | quark::arch::riscv_iommu::kPteU)) ==
        (quark::arch::riscv_iommu::kPteV | quark::arch::riscv_iommu::kPteR |
         quark::arch::riscv_iommu::kPteW | quark::arch::riscv_iommu::kPteU));
  const IoPage rvwraps{(1ull << 52u) + 0x200u};
  CHECK(!rviommu.io_map(dctx0, rvwraps, 0x8300'0000ull, DeviceAccess::ReadOnly).has_value());
  rviommu.io_unmap(dctx0, IoPage{0x200u});
  CHECK(rviommu.debug_read_pte(0u, 0x0020'0000ull) == 0ull);
  CHECK(!rviommu.io_bind(vdctx1, Rid{0x18u}).has_value());
  CHECK(rviommu.sync_status(rviommu.io_invalidate(dctx0)) == SyncStatus::Done);
  CHECK(rviommu.sync_status(rviommu.io_block(dctx0)) == SyncStatus::Done);
  CHECK((rv_backing->ddt_leaves[0][0x18u * 8u] & 1ull) == 0ull);
  rv_stuck = true;
  CHECK(!rviommu.io_bind(dctx0, Rid{0x18u}).has_value());
  CHECK(rviommu.sync_status(rviommu.io_invalidate(dctx0)) == SyncStatus::Failed);
  delete rv_backing;
}

}  // namespace

void test_k8_fdt_placement() {
  using namespace quark::arch;
  const PaRange ram{0x4000'0000ull, 0x4800'0000ull};
  const PaRange reserved[] = {{0x4008'0000ull, 0x4020'0000ull}, {0x4080'0000ull, 0x4560'0000ull}};
  CHECK(fdt_source_ok(0x4000'0000ull, 0x8'0000ull, ram, reserved));  // ends at the kernel
  CHECK(!fdt_source_ok(0x4000'0000ull, 0x10'0000ull, ram, reserved));  // runs into the kernel
  CHECK(!fdt_source_ok(0x4007'FF00ull, 0x101ull, ram, reserved));     // page rounding counts
  CHECK(!fdt_source_ok(0x4070'0000ull, 0x20'0000ull, ram, reserved)); // tail in the arenas
  CHECK(!fdt_source_ok(0x47FF'F000ull, 0x2000ull, ram, reserved));    // past RAM end
  CHECK(!fdt_source_ok(0x4600'0000ull, kFdtWindowBytes + 1u, ram, reserved));
  CHECK(fdt_source_ok(0x4600'0000ull, kFdtWindowBytes, ram, reserved));

  std::vector<qstd::u8> buf(8192u, 0xAAu);
  for (qstd::usize i = 0; i < 100u; ++i) buf[i] = static_cast<qstd::u8>(i);
  copy_fdt(buf.data() + 10, buf.data(), 100u);  // overlapping, dst above src
  CHECK(buf[10] == 0u && buf[109] == 99u);
  CHECK(buf[110] == 0u && buf[10u + 4095u] == 0u && buf[10u + 4096u] == 0xAAu);
}

void test_acpi_bundle_packing() {
  using namespace quark::arch;
  // Build synthetic ACPI 2.0 RAM image with RSDP v2 -> XSDT -> {MCFG, APIC, DMAR}
  std::vector<u8> ram(16384u, 0u);
  auto put32 = [&](usize off, u32 v) {
    for (usize i = 0; i < 4; ++i) ram[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
  };
  auto put64 = [&](usize off, u64 v) {
    for (usize i = 0; i < 8; ++i) ram[off + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
  };
  auto fix_csum = [&](usize off, usize len, usize csum_off) {
    ram[off + csum_off] = 0u;
    u8 s = 0u;
    for (usize i = 0; i < len; ++i) s = static_cast<u8>(s + ram[off + i]);
    ram[off + csum_off] = static_cast<u8>(0u - s);
  };
  auto make_sdt = [&](usize off, const char sig[4], u32 len) {
    for (usize i = 0; i < 4; ++i) ram[off + i] = static_cast<u8>(sig[i]);
    put32(off + 4u, len);
    ram[off + 8u] = 1u;
    std::memcpy(&ram[off + 10u], "ATHNOR", 6u);
    fix_csum(off, len, 9u);
  };

  constexpr u64 kBase = 0x0010'0000ull;
  make_sdt(0x1000u, "MCFG", 60u);
  make_sdt(0x1200u, "APIC", 56u);
  make_sdt(0x1400u, "DMAR", 64u);

  // XSDT at 0x0800 pointing to MCFG, APIC, DMAR
  constexpr u32 kXsdtLen = 36u + 3u * 8u;
  std::memcpy(&ram[0x0800u], "XSDT", 4u);
  put32(0x0800u + 4u, kXsdtLen);
  ram[0x0800u + 8u] = 1u;
  put64(0x0800u + 36u, kBase + 0x1000u);
  put64(0x0800u + 44u, kBase + 0x1200u);
  put64(0x0800u + 52u, kBase + 0x1400u);
  fix_csum(0x0800u, kXsdtLen, 9u);

  // RSDP v2 at 0x0100
  std::memcpy(&ram[0x0100u], "RSD PTR ", 8u);
  std::memcpy(&ram[0x0109u], "QUARK!", 6u);
  ram[0x010Fu] = 2u;
  put32(0x0114u, 36u);
  put64(0x0118u, kBase + 0x0800u);
  fix_csum(0x0100u, 20u, 8u);
  fix_csum(0x0100u, 36u, 32u);

  auto reader = [&](u64 pa, usize len) noexcept -> const u8* {
    if (pa < kBase || pa - kBase + len > ram.size()) return nullptr;
    return ram.data() + (pa - kBase);
  };
  std::vector<u8> bundle(kAcpiBundleMaxBytes, 0xCCu);
  const usize packed = pack_acpi_bundle_with(reader, kBase + 0x0100u, bundle.data(), bundle.size());
  CHECK(packed == 4096u);
  AcpiBundleHeader hdr{};
  std::memcpy(&hdr, bundle.data(), sizeof(hdr));
  CHECK(hdr.magic == kAcpiBundleMagic);
  CHECK(hdr.version == kAcpiBundleVersion);
  CHECK(hdr.table_count == 3u);
  CHECK(hdr.rsdp_rev == 2u);
  CHECK(std::memcmp(hdr.rsdp_oem, "QUARK!", 6u) == 0);

  // Corrupt RSDP checksum must be rejected
  ram[0x0100u + 8u] ^= 0x55u;
  CHECK(pack_acpi_bundle_with(reader, kBase + 0x0100u, bundle.data(), bundle.size()) == 0u);
}

int main() {
  test_k8_fdt_placement();
  test_acpi_bundle_packing();
  test_k8_board_lease_and_root_image();
  test_k4_pci_ecam_and_boot_config();
  test_uefi_handoff_address_check();
  test_pci_high_mmio_span();
  test_k4_smmuv3_and_vtd_drivers();
  if (g_failures != 0) {
    std::fprintf(stderr, "k1_k8_boot_tests: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("k1_k8_boot_tests: OK\n");
  return 0;
}

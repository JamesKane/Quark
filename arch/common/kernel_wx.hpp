// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace quark::arch {

constexpr uint64_t kWxPageSize = 4096ull;
constexpr uint64_t kWxBlockSize = 0x20'0000ull;  // 2 MiB
constexpr uint64_t kWxDefaultRamBytes = 128ull * 1024ull * 1024ull;  // Matches QEMU -m 128M
constexpr size_t kWxFine2mCount = 4;  // First 8 MiB at 4 KiB granularity
constexpr uint64_t kWxFineBytes = static_cast<uint64_t>(kWxFine2mCount) * kWxBlockSize;
constexpr size_t kWxMaxGuardPages = 40;  // amd64: 3 IST stacks and a kernel stack per CPU

enum class KernelPageKind : uint8_t {
  Unmapped = 0,  // Guard page (NULL page, kernel stack guard, IST stack guards)
  Rx,            // .text: kernel RO + Exec, U=0
  Ro,            // .rodata & .bss.ro_after_init: kernel RO + NX, U=0
  Rw,            // .data / .bss / stacks / RAM: kernel RW + NX, U=0
};

struct KernelWxLayout {
  uint64_t ram_base{0};
  uint64_t ram_bytes{kWxDefaultRamBytes};
  size_t fine_2m_count{kWxFine2mCount};
  uint64_t text_start{0};
  uint64_t text_end{0};
  uint64_t rodata_start{0};
  uint64_t rodata_end{0};
  uint64_t ro_after_init_start{0};
  uint64_t ro_after_init_end{0};
  uint64_t rw_start{0};
  uint64_t rw_end{0};
  uint64_t guard_pages[kWxMaxGuardPages]{};
  size_t guard_page_count{0};
};

struct DecodedKernelPte {
  bool valid{false};
  bool user_accessible{false};
  bool writable{false};
  bool executable{false};
  bool uxn_enforced{true};  // arm64 UXN=1; rv64/amd64 true when !user_accessible
  uint64_t phys_addr{0};
};

constexpr bool wx_is_aligned(uint64_t addr, uint64_t align) noexcept {
  return (addr & (align - 1ull)) == 0ull;
}

constexpr bool is_guard_page(const KernelWxLayout& layout, uint64_t pa) noexcept {
  for (size_t i = 0; i < layout.guard_page_count; ++i) {
    if (layout.guard_pages[i] == pa) return true;
  }
  return false;
}

constexpr KernelPageKind classify_kernel_page(const KernelWxLayout& layout, uint64_t pa) noexcept {
  if (is_guard_page(layout, pa)) return KernelPageKind::Unmapped;
  if (pa >= layout.text_start && pa < layout.text_end) return KernelPageKind::Rx;
  if ((pa >= layout.rodata_start && pa < layout.rodata_end) ||
      (pa >= layout.ro_after_init_start && pa < layout.ro_after_init_end)) {
    return KernelPageKind::Ro;
  }
  return KernelPageKind::Rw;
}

constexpr bool validate_kernel_wx_layout(const KernelWxLayout& layout) noexcept {
  if (layout.fine_2m_count == 0u || layout.fine_2m_count > 512u) return false;
  if (layout.guard_page_count > kWxMaxGuardPages) return false;
  if (!wx_is_aligned(layout.ram_base, kWxBlockSize) ||
      !wx_is_aligned(layout.ram_bytes, kWxBlockSize)) {
    return false;
  }
  const uint64_t fine_bytes = static_cast<uint64_t>(layout.fine_2m_count) * kWxBlockSize;
  if (layout.ram_bytes < fine_bytes || layout.ram_bytes > (512ull * kWxBlockSize)) {
    return false;
  }
  if (!wx_is_aligned(layout.text_start, kWxPageSize) ||
      !wx_is_aligned(layout.text_end, kWxPageSize) ||
      !wx_is_aligned(layout.rodata_start, kWxPageSize) ||
      !wx_is_aligned(layout.rodata_end, kWxPageSize) ||
      !wx_is_aligned(layout.ro_after_init_start, kWxPageSize) ||
      !wx_is_aligned(layout.ro_after_init_end, kWxPageSize) ||
      !wx_is_aligned(layout.rw_start, kWxPageSize) ||
      !wx_is_aligned(layout.rw_end, kWxPageSize)) {
    return false;
  }
  if (layout.text_start < layout.ram_base || layout.text_start >= layout.text_end ||
      layout.text_end > layout.rodata_start || layout.rodata_start >= layout.rodata_end ||
      layout.rodata_end > layout.ro_after_init_start ||
      layout.ro_after_init_start >= layout.ro_after_init_end ||
      layout.ro_after_init_end > layout.rw_start || layout.rw_start >= layout.rw_end ||
      layout.rw_end > layout.ram_base + fine_bytes) {
    return false;
  }
  for (size_t i = 0; i < layout.guard_page_count; ++i) {
    const uint64_t gp = layout.guard_pages[i];
    if (!wx_is_aligned(gp, kWxPageSize)) return false;
    if (gp < layout.ram_base || gp >= layout.ram_base + fine_bytes) return false;
    // Guard pages must not overlap executable or read-only sections, nor duplicate each other.
    if ((gp >= layout.text_start && gp < layout.text_end) ||
        (gp >= layout.rodata_start && gp < layout.rodata_end) ||
        (gp >= layout.ro_after_init_start && gp < layout.ro_after_init_end)) {
      return false;
    }
    for (size_t j = 0; j < i; ++j) {
      if (layout.guard_pages[j] == gp) return false;
    }
  }
  return true;
}

template <typename Traits, size_t FineCount>
bool build_kernel_wx_tables(const KernelWxLayout& layout, uint64_t (&dir_table)[512],
                            uint64_t (&fine_tables)[FineCount][512]) noexcept {
  if (layout.fine_2m_count != FineCount || !validate_kernel_wx_layout(layout)) return false;

  const size_t total_2m = static_cast<size_t>(layout.ram_bytes / kWxBlockSize);
  for (size_t i = 0; i < FineCount; ++i) {
    const uint64_t slice_lo = layout.ram_base + (static_cast<uint64_t>(i) << 21u);
    const uint64_t slice_hi = slice_lo + kWxBlockSize;
    const bool slice_has_text = (layout.text_start < slice_hi && layout.text_end > slice_lo);
    for (size_t j = 0; j < 512; ++j) {
      const uint64_t pa = slice_lo + (static_cast<uint64_t>(j) << 12u);
      const KernelPageKind kind = classify_kernel_page(layout, pa);
      fine_tables[i][j] = Traits::encode_page(pa, kind);
    }
    dir_table[i] = Traits::encode_fine_dir(reinterpret_cast<uint64_t>(fine_tables[i]), slice_has_text);
  }
  for (size_t i = FineCount; i < total_2m; ++i) {
    const uint64_t pa = layout.ram_base + (static_cast<uint64_t>(i) << 21u);
    dir_table[i] = Traits::encode_block_rw(pa);
  }
  for (size_t i = total_2m; i < 512; ++i) {
    dir_table[i] = 0ull;
  }
  return true;
}

template <typename Traits, size_t FineCount>
bool verify_kernel_wx_tables(const KernelWxLayout& layout, const uint64_t (&dir_table)[512],
                             const uint64_t (&fine_tables)[FineCount][512]) noexcept {
  if (layout.fine_2m_count != FineCount || !validate_kernel_wx_layout(layout)) return false;

  const size_t total_2m = static_cast<size_t>(layout.ram_bytes / kWxBlockSize);
  bool saw_text = false;
  bool saw_rodata = false;
  bool saw_ro_after_init = false;
  bool saw_rw = false;
  size_t guards_checked = 0;

  for (size_t i = 0; i < FineCount; ++i) {
    const uint64_t slice_lo = layout.ram_base + (static_cast<uint64_t>(i) << 21u);
    const uint64_t slice_hi = slice_lo + kWxBlockSize;
    const bool slice_has_text = (layout.text_start < slice_hi && layout.text_end > slice_lo);
    const uint64_t e = dir_table[i];
    if (!Traits::is_valid_dir(e, slice_has_text)) return false;
    if (Traits::dir_target_pa(e) != reinterpret_cast<uint64_t>(fine_tables[i])) return false;

    for (size_t j = 0; j < 512; ++j) {
      const uint64_t pa = slice_lo + (static_cast<uint64_t>(j) << 12u);
      const KernelPageKind expected = classify_kernel_page(layout, pa);
      const uint64_t pte = fine_tables[i][j];
      if (expected == KernelPageKind::Unmapped) {
        if (pte != 0ull) return false;
        ++guards_checked;
        continue;
      }
      const DecodedKernelPte d = Traits::decode_page(pte);
      if (!d.valid || d.user_accessible || !d.uxn_enforced) return false;
      if (d.phys_addr != pa) return false;
      if (d.writable && d.executable) return false;  // Strict W^X invariant

      switch (expected) {
        case KernelPageKind::Rx:
          if (d.writable || !d.executable) return false;
          saw_text = true;
          break;
        case KernelPageKind::Ro:
          if (d.writable || d.executable) return false;
          if (pa >= layout.rodata_start && pa < layout.rodata_end) saw_rodata = true;
          if (pa >= layout.ro_after_init_start && pa < layout.ro_after_init_end) {
            saw_ro_after_init = true;
          }
          break;
        case KernelPageKind::Rw:
          if (!d.writable || d.executable) return false;
          if (pa >= layout.rw_start && pa < layout.rw_end) saw_rw = true;
          break;
        case KernelPageKind::Unmapped:
          return false;
      }
    }
  }

  for (size_t i = FineCount; i < total_2m; ++i) {
    const uint64_t pa = layout.ram_base + (static_cast<uint64_t>(i) << 21u);
    if (!Traits::is_valid_block_rw(dir_table[i], pa)) return false;
  }

  for (size_t i = total_2m; i < 512; ++i) {
    if (dir_table[i] != 0ull) return false;
  }

  return saw_text && saw_rodata && saw_ro_after_init && saw_rw &&
         guards_checked == layout.guard_page_count;
}

// ---------------------------------------------------------------------------
// Per-architecture kernel W^X page-table traits (used on bare-metal & host tests)
// ---------------------------------------------------------------------------
struct Arm64KernelWxTraits {
  static constexpr uint64_t kTypeMask = 3ull;
  static constexpr uint64_t kTypeBlock = 1ull;
  static constexpr uint64_t kTypeTableOrPage = 3ull;
  static constexpr uint64_t kAttrNormal = 1ull << 2u;  // MAIR Attr1 = Normal WBWA
  static constexpr uint64_t kApEl0Bit = 1ull << 6u;    // AP[1]: 1 = EL0 accessible
  static constexpr uint64_t kApRoBit = 1ull << 7u;     // AP[2]: 1 = Read-Only
  static constexpr uint64_t kShInner = 3ull << 8u;     // Inner Shareable
  static constexpr uint64_t kAf = 1ull << 10u;         // Access Flag
  static constexpr uint64_t kPxn = 1ull << 53u;        // Privileged Execute-Never
  static constexpr uint64_t kUxn = 1ull << 54u;        // Unprivileged Execute-Never
  static constexpr uint64_t kTablePxn = 1ull << 59u;   // Hierarchical PXNTable
  static constexpr uint64_t kTableUxn = 1ull << 60u;   // Hierarchical UXNTable
  static constexpr uint64_t kTableNoEl0 = 1ull << 61u; // Hierarchical APTable[0]=1 (no EL0)
  static constexpr uint64_t kAddrMask = 0x0000'FFFF'FFFF'F000ull;

  static constexpr uint64_t encode_page(uint64_t pa, KernelPageKind kind) noexcept {
    if (kind == KernelPageKind::Unmapped) return 0ull;
    const uint64_t base = (pa & kAddrMask) | kTypeTableOrPage | kAttrNormal | kShInner | kAf | kUxn;
    switch (kind) {
      case KernelPageKind::Rx: return base | kApRoBit;
      case KernelPageKind::Ro: return base | kApRoBit | kPxn;
      case KernelPageKind::Rw: return base | kPxn;
      case KernelPageKind::Unmapped: return 0ull;
    }
    return 0ull;
  }

  static constexpr uint64_t encode_block_rw(uint64_t pa) noexcept {
    return (pa & kAddrMask) | kTypeBlock | kAttrNormal | kShInner | kAf | kPxn | kUxn;
  }

  static constexpr uint64_t encode_fine_dir(uint64_t pt_pa, bool allow_exec) noexcept {
    const uint64_t pxn_tbl = allow_exec ? 0ull : kTablePxn;
    return (pt_pa & kAddrMask) | kTypeTableOrPage | kTableUxn | kTableNoEl0 | pxn_tbl;
  }

  static constexpr bool is_valid_dir(uint64_t entry, bool allow_exec) noexcept {
    if ((entry & kTypeMask) != kTypeTableOrPage) return false;
    if ((entry & kTableUxn) == 0ull || (entry & kTableNoEl0) == 0ull) return false;
    const bool has_pxn_tbl = (entry & kTablePxn) != 0ull;
    return allow_exec ? !has_pxn_tbl : has_pxn_tbl;
  }

  static constexpr uint64_t dir_target_pa(uint64_t entry) noexcept { return entry & kAddrMask; }

  static constexpr bool is_valid_block_rw(uint64_t entry, uint64_t expected_pa) noexcept {
    if ((entry & kTypeMask) != kTypeBlock) return false;
    if ((entry & kAddrMask) != expected_pa) return false;
    if ((entry & kApEl0Bit) != 0ull || (entry & kApRoBit) != 0ull) return false;
    return (entry & kPxn) != 0ull && (entry & kUxn) != 0ull;
  }

  static constexpr DecodedKernelPte decode_page(uint64_t pte) noexcept {
    DecodedKernelPte d{};
    if ((pte & kTypeMask) != kTypeTableOrPage) return d;
    d.valid = true;
    d.user_accessible = (pte & kApEl0Bit) != 0ull;
    d.writable = (pte & kApRoBit) == 0ull;
    d.executable = (pte & kPxn) == 0ull;
    d.uxn_enforced = (pte & kUxn) != 0ull;
    d.phys_addr = pte & kAddrMask;
    return d;
  }
};

struct Rv64KernelWxTraits {
  static constexpr uint64_t kV = 1ull << 0u;
  static constexpr uint64_t kR = 1ull << 1u;
  static constexpr uint64_t kW = 1ull << 2u;
  static constexpr uint64_t kX = 1ull << 3u;
  static constexpr uint64_t kU = 1ull << 4u;
  static constexpr uint64_t kG = 1ull << 5u;
  static constexpr uint64_t kA = 1ull << 6u;
  static constexpr uint64_t kD = 1ull << 7u;
  static constexpr uint64_t kRwxMask = kR | kW | kX;

  static constexpr uint64_t pa_to_ppn(uint64_t pa) noexcept { return (pa >> 12u) << 10u; }
  static constexpr uint64_t pte_to_pa(uint64_t pte) noexcept {
    return ((pte >> 10u) & 0x0000'0FFF'FFFF'FFFFull) << 12u;
  }

  static constexpr uint64_t encode_page(uint64_t pa, KernelPageKind kind) noexcept {
    if (kind == KernelPageKind::Unmapped) return 0ull;
    switch (kind) {
      case KernelPageKind::Rx: return pa_to_ppn(pa) | kV | kR | kX | kA | kG;
      case KernelPageKind::Ro: return pa_to_ppn(pa) | kV | kR | kA | kG;
      case KernelPageKind::Rw: return pa_to_ppn(pa) | kV | kR | kW | kA | kD | kG;
      case KernelPageKind::Unmapped: return 0ull;
    }
    return 0ull;
  }

  static constexpr uint64_t encode_block_rw(uint64_t pa) noexcept {
    return pa_to_ppn(pa) | kV | kR | kW | kA | kD | kG;
  }

  static constexpr uint64_t encode_fine_dir(uint64_t pt_pa, bool) noexcept {
    return pa_to_ppn(pt_pa) | kV;
  }

  static constexpr bool is_valid_dir(uint64_t entry, bool) noexcept {
    return (entry & kV) != 0ull && (entry & (kRwxMask | kU | kG | kA | kD)) == 0ull;
  }

  static constexpr uint64_t dir_target_pa(uint64_t entry) noexcept { return pte_to_pa(entry); }

  static constexpr bool is_valid_block_rw(uint64_t entry, uint64_t expected_pa) noexcept {
    if ((entry & (kV | kR | kW)) != (kV | kR | kW)) return false;
    if ((entry & (kU | kX)) != 0ull) return false;
    return pte_to_pa(entry) == expected_pa;
  }

  static constexpr DecodedKernelPte decode_page(uint64_t pte) noexcept {
    DecodedKernelPte d{};
    if ((pte & (kV | kR)) != (kV | kR)) return d;
    d.valid = true;
    d.user_accessible = (pte & kU) != 0ull;
    d.writable = (pte & kW) != 0ull;
    d.executable = (pte & kX) != 0ull;
    d.uxn_enforced = !d.user_accessible;
    d.phys_addr = pte_to_pa(pte);
    return d;
  }
};

struct Amd64KernelWxTraits {
  static constexpr uint64_t kP = 1ull << 0u;
  static constexpr uint64_t kW = 1ull << 1u;
  static constexpr uint64_t kU = 1ull << 2u;
  static constexpr uint64_t kA = 1ull << 5u;
  static constexpr uint64_t kD = 1ull << 6u;
  static constexpr uint64_t kPs = 1ull << 7u;
  static constexpr uint64_t kG = 1ull << 8u;
  static constexpr uint64_t kNx = 1ull << 63u;
  static constexpr uint64_t kAddrMask = 0x000F'FFFF'FFFF'F000ull;

  static constexpr uint64_t encode_page(uint64_t pa, KernelPageKind kind) noexcept {
    if (kind == KernelPageKind::Unmapped) return 0ull;
    switch (kind) {
      case KernelPageKind::Rx: return (pa & kAddrMask) | kP | kA | kG;
      case KernelPageKind::Ro: return (pa & kAddrMask) | kP | kA | kG | kNx;
      case KernelPageKind::Rw: return (pa & kAddrMask) | kP | kW | kA | kD | kG | kNx;
      case KernelPageKind::Unmapped: return 0ull;
    }
    return 0ull;
  }

  static constexpr uint64_t encode_block_rw(uint64_t pa) noexcept {
    return (pa & kAddrMask) | kP | kW | kA | kD | kPs | kG | kNx;
  }

  static constexpr uint64_t encode_fine_dir(uint64_t pt_pa, bool) noexcept {
    return (pt_pa & kAddrMask) | kP | kW;
  }

  static constexpr bool is_valid_dir(uint64_t entry, bool) noexcept {
    return (entry & kP) != 0ull && (entry & (kU | kPs)) == 0ull;
  }

  static constexpr uint64_t dir_target_pa(uint64_t entry) noexcept { return entry & kAddrMask; }

  static constexpr bool is_valid_block_rw(uint64_t entry, uint64_t expected_pa) noexcept {
    if ((entry & (kP | kW | kPs | kNx)) != (kP | kW | kPs | kNx)) return false;
    if ((entry & kU) != 0ull) return false;
    return (entry & kAddrMask) == expected_pa;
  }

  static constexpr DecodedKernelPte decode_page(uint64_t pte) noexcept {
    DecodedKernelPte d{};
    if ((pte & kP) == 0ull) return d;
    d.valid = true;
    d.user_accessible = (pte & kU) != 0ull;
    d.writable = (pte & kW) != 0ull;
    d.executable = (pte & kNx) == 0ull;
    d.uxn_enforced = !d.user_accessible;
    d.phys_addr = pte & kAddrMask;
    return d;
  }
};

}  // namespace quark::arch

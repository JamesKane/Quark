// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// K4: Freestanding PCIe ECAM configuration access, function control, and firmware-less
// bus-0 BAR assignment helpers (shared by bare-metal arm64/rv64/amd64 and host unit tests).
// Requires prior module imports: `import quark.std; import quark.abi; import quark.core;`

namespace quark::arch {

constexpr qstd::u64 pci_ecam_addr(qstd::u64 ecam_base, quark::abi::Rid rid,
                                  qstd::u16 offset) noexcept {
  const qstd::u64 bus = static_cast<qstd::u64>((rid.raw >> 8u) & 0xFFu);
  const qstd::u64 dev = static_cast<qstd::u64>((rid.raw >> 3u) & 0x1Fu);
  const qstd::u64 fn = static_cast<qstd::u64>(rid.raw & 0x7u);
  return ecam_base + (bus << 20u) + (dev << 15u) + (fn << 12u) + static_cast<qstd::u64>(offset);
}

inline qstd::u32 pci_ecam_read(qstd::u64 ecam_base, qstd::u8 max_bus, quark::abi::Rid rid,
                               qstd::u16 offset, quark::abi::AccessWidth width) noexcept {
  using quark::abi::AccessWidth;
  const qstd::u8 bus = rid.bus();
  const qstd::u32 bytes = static_cast<qstd::u32>(width);
  if (ecam_base == 0u || bus > max_bus || static_cast<qstd::u32>(offset) + bytes > 4096u ||
      (offset & (bytes - 1u)) != 0u) {
    return 0xFFFF'FFFFu;
  }
  const qstd::u64 addr = pci_ecam_addr(ecam_base, rid, offset);
  switch (width) {
    case AccessWidth::B1: return *reinterpret_cast<const volatile qstd::u8*>(addr);
    case AccessWidth::B2: return *reinterpret_cast<const volatile qstd::u16*>(addr);
    case AccessWidth::B4: return *reinterpret_cast<const volatile qstd::u32*>(addr);
  }
  return 0xFFFF'FFFFu;
}

inline void pci_ecam_write(qstd::u64 ecam_base, qstd::u8 max_bus, quark::abi::Rid rid,
                           qstd::u16 offset, quark::abi::AccessWidth width,
                           qstd::u32 val) noexcept {
  using quark::abi::AccessWidth;
  const qstd::u8 bus = rid.bus();
  const qstd::u32 bytes = static_cast<qstd::u32>(width);
  if (ecam_base == 0u || bus > max_bus || static_cast<qstd::u32>(offset) + bytes > 4096u ||
      (offset & (bytes - 1u)) != 0u) {
    return;
  }
  const qstd::u64 addr = pci_ecam_addr(ecam_base, rid, offset);
  switch (width) {
    case AccessWidth::B1:
      *reinterpret_cast<volatile qstd::u8*>(addr) = static_cast<qstd::u8>(val);
      break;
    case AccessWidth::B2:
      *reinterpret_cast<volatile qstd::u16*>(addr) = static_cast<qstd::u16>(val);
      break;
    case AccessWidth::B4:
      *reinterpret_cast<volatile qstd::u32*>(addr) = val;
      break;
  }
}

template <typename ReadFn, typename WriteFn>
inline void pci_apply_function_control(ReadFn&& rd, WriteFn&& wr, quark::abi::Rid rid,
                                       quark::core::FunctionMode mode) noexcept {
  using quark::abi::AccessWidth;
  using quark::core::FunctionMode;
  const qstd::u32 id = rd(rid, 0x00u, AccessWidth::B4);
  if ((id & 0xFFFFu) == 0xFFFFu || (id & 0xFFFFu) == 0x0000u) return;
  qstd::u16 cmd = static_cast<qstd::u16>(rd(rid, 0x04u, AccessWidth::B2));
  constexpr qstd::u16 kCmdIo = 1u << 0u;
  constexpr qstd::u16 kCmdMem = 1u << 1u;
  constexpr qstd::u16 kCmdBusMaster = 1u << 2u;
  switch (mode) {
    case FunctionMode::Off:
      cmd = static_cast<qstd::u16>(cmd & static_cast<qstd::u16>(~(kCmdIo | kCmdMem | kCmdBusMaster)));
      break;
    case FunctionMode::Decode:
      cmd = static_cast<qstd::u16>((cmd & static_cast<qstd::u16>(~kCmdBusMaster)) | kCmdMem);
      break;
    case FunctionMode::DecodeAndMaster:
      cmd = static_cast<qstd::u16>(cmd | kCmdMem | kCmdBusMaster);
      break;
  }
  wr(rid, 0x04u, AccessWidth::B2, cmd);
}

// Firmware-less boot BAR assignment for PCI bus 0 (QEMU arm64/rv64 virt with -kernel).
// Assigns naturally-aligned 32-bit/64-bit MMIO BARs inside [mmio_base, mmio_base + mmio_len)
// while leaving PCI_COMMAND decode disabled until claimed via FunctionMode::Decode.
template <typename ReadFn, typename WriteFn>
inline qstd::u32 pci_assign_bus0_bars(ReadFn&& rd, WriteFn&& wr, qstd::u64 mmio_base,
                                      qstd::u64 mmio_len) noexcept {
  using quark::abi::AccessWidth;
  using quark::abi::Rid;
  qstd::u64 cursor = mmio_base;
  const qstd::u64 mmio_end = mmio_base + mmio_len;
  qstd::u32 devices_found = 0u;

  for (qstd::u16 dev = 0u; dev < 32u; ++dev) {
    for (qstd::u16 fn = 0u; fn < 8u; ++fn) {
      const Rid rid{static_cast<qstd::u16>((dev << 3u) | fn)};
      const qstd::u32 id = rd(rid, 0x00u, AccessWidth::B4);
      const qstd::u16 vendor = static_cast<qstd::u16>(id & 0xFFFFu);
      if (vendor == 0xFFFFu || vendor == 0x0000u) {
        if (fn == 0u) break;
        continue;
      }
      ++devices_found;
      const qstd::u8 hdr = static_cast<qstd::u8>(rd(rid, 0x0Eu, AccessWidth::B1));
      const qstd::u8 layout = static_cast<qstd::u8>(hdr & 0x7Fu);
      const qstd::u8 class_code = static_cast<qstd::u8>(rd(rid, 0x0Bu, AccessWidth::B1));

      if (layout == 0u && class_code != 0x06u) {  // Type-0 non-bridge endpoint
        // Disable IO/MEM/BM while probing BAR sizes
        const qstd::u16 orig_cmd = static_cast<qstd::u16>(rd(rid, 0x04u, AccessWidth::B2));
        wr(rid, 0x04u, AccessWidth::B2, static_cast<qstd::u16>(orig_cmd & ~0x07u));

        for (qstd::u16 bar = 0u; bar < 6u; ++bar) {
          const qstd::u16 off = static_cast<qstd::u16>(0x10u + bar * 4u);
          const qstd::u32 orig = rd(rid, off, AccessWidth::B4);
          if ((orig & 1u) != 0u) continue;  // Skip legacy I/O BARs on MMIO-only platforms

          const bool is_64 = ((orig >> 1u) & 3u) == 2u;
          const bool has_hi = is_64 && bar + 1u < 6u;
          const qstd::u16 off_hi = static_cast<qstd::u16>(off + 4u);
          const qstd::u32 orig_hi = has_hi ? rd(rid, off_hi, AccessWidth::B4) : 0u;
          wr(rid, off, AccessWidth::B4, 0xFFFF'FFFFu);
          const qstd::u32 mask_lo = rd(rid, off, AccessWidth::B4) & ~0xFu;
          qstd::u64 size = 0u;
          if (has_hi) {
            wr(rid, off_hi, AccessWidth::B4, 0xFFFF'FFFFu);
            const qstd::u32 mask_hi = rd(rid, off_hi, AccessWidth::B4);
            const qstd::u64 full_mask =
                (static_cast<qstd::u64>(mask_hi) << 32u) | static_cast<qstd::u64>(mask_lo);
            if (full_mask != 0u) size = (~full_mask) + 1ull;
          } else {
            if (mask_lo != 0u) size = static_cast<qstd::u64>((~mask_lo) + 1u);
          }

          if (size == 0u || size > mmio_len) {
            wr(rid, off, AccessWidth::B4, orig);
            if (has_hi) wr(rid, off_hi, AccessWidth::B4, orig_hi);
            if (is_64) ++bar;
            continue;
          }

          const qstd::u64 align = (size < 4096ull) ? 4096ull : size;
          const qstd::u64 aligned = (cursor + align - 1ull) & ~(align - 1ull);
          if (aligned + size <= mmio_end && aligned < 0x1'0000'0000ull) {
            wr(rid, off, AccessWidth::B4, static_cast<qstd::u32>(aligned & 0xFFFF'FFFFu));
            if (is_64 && bar + 1u < 6u) {
              wr(rid, static_cast<qstd::u16>(off + 4u), AccessWidth::B4,
                 static_cast<qstd::u32>(aligned >> 32u));
            }
            cursor = aligned + size;
          } else {
            wr(rid, off, AccessWidth::B4, orig);
            if (has_hi) wr(rid, off_hi, AccessWidth::B4, orig_hi);
          }
          if (is_64) ++bar;
        }
      }

      if (fn == 0u && (hdr & 0x80u) == 0u) break;
    }
  }
  return devices_found;
}

}  // namespace quark::arch

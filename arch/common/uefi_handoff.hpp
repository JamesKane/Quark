// SPDX-License-Identifier: BSD-2-Clause
// Clean-room UEFI bootloader -> Quark kernel handoff contract (arm64 & amd64).
// Shared fixed-layout ABI between athboot.efi and Quark's bare-metal kmain().
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace quark::arch {

inline constexpr uint64_t kUefiHandoffMagic = 0x4154'4855'4546'4931ull;  // "ATHUEFI1"
inline constexpr uint32_t kUefiHandoffVersion = 1u;

inline constexpr uint64_t kUefiFlagBootedViaUefi = 1ull << 0u;
inline constexpr uint64_t kUefiFlagHasDtb = 1ull << 1u;
inline constexpr uint64_t kUefiFlagHasAcpi = 1ull << 2u;
inline constexpr uint64_t kUefiFlagHasGop = 1ull << 3u;

// ELF note constants used by athboot.efi to locate Quark's 64-bit UEFI entry on amd64.
inline constexpr uint32_t kQuarkUefiNoteType = 0x5155'4546u;  // "QUEF"

struct AthanorUefiHandoff {
  uint64_t magic;
  uint32_t version;
  uint32_t size;
  uint64_t dtb_pa;           // Physical address of live FDT inside low mapped RAM (0 if absent)
  uint32_t dtb_size;         // Size of FDT blob in bytes
  uint32_t mmap_entries;     // Number of UEFI memory map descriptors captured before ExitBootServices
  uint64_t acpi_rsdp_pa;     // Physical address of ACPI 2.0/1.0 RSDP (0 if absent)
  uint64_t fb_pa;            // GOP linear framebuffer physical address (0 if absent)
  uint32_t fb_width;
  uint32_t fb_height;
  uint32_t fb_stride;        // Pixels per scan line
  uint32_t fb_bpp;           // Bits per pixel (32 for BGRA/RGBA)
  uint64_t total_ram_bytes;  // Sum of UEFI conventional/loader/boot-services RAM
  uint64_t bootfs_pa;        // Optional external bootfs physical address (0 if embedded in kernel)
  uint64_t bootfs_len;       // Optional external bootfs length in bytes
  uint64_t flags;
};

static_assert(sizeof(AthanorUefiHandoff) == 96u, "AthanorUefiHandoff size mismatch");
static_assert(offsetof(AthanorUefiHandoff, magic) == 0u);
static_assert(offsetof(AthanorUefiHandoff, dtb_pa) == 16u);
static_assert(offsetof(AthanorUefiHandoff, acpi_rsdp_pa) == 32u);
static_assert(offsetof(AthanorUefiHandoff, fb_pa) == 40u);
static_assert(offsetof(AthanorUefiHandoff, total_ram_bytes) == 64u);
static_assert(offsetof(AthanorUefiHandoff, flags) == 88u);

// The loader must place the whole struct inside [ram_lo, ram_hi), the RAM the kernel can read at
// entry (the first 128 MiB); one placed elsewhere is not used. The same holds for `dtb_pa`.
inline const AthanorUefiHandoff* try_parse_uefi_handoff(uint64_t pa, uint64_t ram_lo,
                                                        uint64_t ram_hi) noexcept {
  // Subtract rather than add: `pa` is untrusted and may be near the top of the address space.
  if (pa < ram_lo || pa > ram_hi || ram_hi - pa < sizeof(AthanorUefiHandoff) || (pa & 7ull) != 0u) {
    return nullptr;
  }
  const auto* h = reinterpret_cast<const AthanorUefiHandoff*>(pa);
  if (h->magic != kUefiHandoffMagic || h->version != kUefiHandoffVersion ||
      h->size < sizeof(AthanorUefiHandoff)) {
    return nullptr;
  }
  return h;
}

}  // namespace quark::arch

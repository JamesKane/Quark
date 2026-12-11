// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// Clean-room ACPI 6.5 RSDP/XSDT/RSDT -> read-only binary bundle packer for Quark K8 handoff.
// Runs early in kmain() before kernel W^X page tables narrow RAM, copying checksum-verified
// ACPI system description tables into a dedicated read-only page window exposed via board_mmio1.
// Freestanding, zero heap allocation, zero exceptions, zero RTTI.
// Requires a prior module import: `import quark.std;`

namespace quark::arch {

inline constexpr qstd::u64 kAcpiBundleMagic = 0x3149'5043'4148'5441ull;  // "ATHACPI1"
inline constexpr qstd::u32 kAcpiBundleVersion = 1u;
inline constexpr qstd::usize kAcpiBundleMaxBytes = 64u * 1024u;
inline constexpr qstd::usize kAcpiBundleMaxTables = 32u;
inline constexpr qstd::u32 kPvhStartInfoMagic = 0x336E'C578u;  // XEN_HVM_START_MAGIC_VALUE

struct AcpiBundleHeader {
  qstd::u64 magic{0};
  qstd::u32 version{0};
  qstd::u32 total_bytes{0};
  qstd::u32 table_count{0};
  qstd::u8 rsdp_rev{0};
  qstd::u8 reserved0{0};
  char rsdp_oem[6]{};
  qstd::u32 reserved1{0};
};

struct AcpiBundleEntry {
  char sig[4]{};
  qstd::u32 offset{0};
  qstd::u32 length{0};
  qstd::u32 flags{0};  // bit 0 = checksum verified
};

static_assert(sizeof(AcpiBundleHeader) == 32u);
static_assert(sizeof(AcpiBundleEntry) == 16u);

namespace detail {

constexpr qstd::u32 acpi_rd32(const qstd::u8* p) noexcept {
  return static_cast<qstd::u32>(p[0]) | (static_cast<qstd::u32>(p[1]) << 8u) |
         (static_cast<qstd::u32>(p[2]) << 16u) | (static_cast<qstd::u32>(p[3]) << 24u);
}

constexpr qstd::u64 acpi_rd64(const qstd::u8* p) noexcept {
  return static_cast<qstd::u64>(acpi_rd32(p)) | (static_cast<qstd::u64>(acpi_rd32(p + 4u)) << 32u);
}

constexpr bool acpi_checksum_ok(const qstd::u8* p, qstd::usize len) noexcept {
  qstd::u8 sum = 0u;
  for (qstd::usize i = 0u; i < len; ++i) sum = static_cast<qstd::u8>(sum + p[i]);
  return sum == 0u;
}

constexpr bool acpi_sig_eq(const qstd::u8* p, const char (&sig)[5]) noexcept {
  return p[0] == static_cast<qstd::u8>(sig[0]) && p[1] == static_cast<qstd::u8>(sig[1]) &&
         p[2] == static_cast<qstd::u8>(sig[2]) && p[3] == static_cast<qstd::u8>(sig[3]);
}

template <typename T>
inline void acpi_write_pod(qstd::u8* dst, const T& v) noexcept {
  const auto* src = reinterpret_cast<const qstd::u8*>(&v);
  for (qstd::usize i = 0u; i < sizeof(T); ++i) dst[i] = src[i];
}

}  // namespace detail

struct ValidatedRsdp {
  qstd::u64 root_pa{0};
  bool is_xsdt{false};
  qstd::u8 rev{0};
  char oem[6]{};
};

// Validates an ACPI 1.0 (20 B) or ACPI 2.0+ (36 B) RSDP buffer.
inline bool validate_rsdp_bytes(const qstd::u8* p, qstd::usize avail, ValidatedRsdp& out) noexcept {
  if (p == nullptr || avail < 20u) return false;
  static constexpr char kRsdpSig[9] = "RSD PTR ";
  for (qstd::usize i = 0u; i < 8u; ++i) {
    if (p[i] != static_cast<qstd::u8>(kRsdpSig[i])) return false;
  }
  if (!detail::acpi_checksum_ok(p, 20u)) return false;

  out = ValidatedRsdp{};
  for (qstd::usize i = 0u; i < 6u; ++i) out.oem[i] = static_cast<char>(p[9u + i]);
  out.rev = p[15u];
  const qstd::u32 rsdt_pa = detail::acpi_rd32(p + 16u);
  out.root_pa = rsdt_pa;
  out.is_xsdt = false;

  if (out.rev >= 2u && avail >= 36u) {
    const qstd::u32 len = detail::acpi_rd32(p + 20u);
    if (len < 36u || len > avail || len > 256u) return false;
    if (!detail::acpi_checksum_ok(p, len)) return false;
    const qstd::u64 xsdt_pa = detail::acpi_rd64(p + 24u);
    if (xsdt_pa != 0u) {
      out.root_pa = xsdt_pa;
      out.is_xsdt = true;
    }
  }
  return out.root_pa != 0u;
}

// Extracts RSDP physical address from Xen/QEMU PVH hvm_start_info if magic matches.
inline qstd::u64 extract_pvh_rsdp(qstd::u64 start_info_pa, qstd::u64 min_pa,
                                  qstd::u64 max_pa) noexcept {
  if (start_info_pa < min_pa || start_info_pa >= max_pa || max_pa - start_info_pa < 24u) {
    return 0u;
  }
  const auto* p = reinterpret_cast<const qstd::u8*>(start_info_pa);
  if (detail::acpi_rd32(p) != kPvhStartInfoMagic) return 0u;
  return detail::acpi_rd64(p + 8u);
}

// Scans legacy BIOS ROM area (0xE0000..0xFFFFF) on 16-byte boundaries for a valid ACPI RSDP.
inline qstd::u64 find_bios_rsdp(qstd::u64 search_lo = 0x000E'0000ull,
                                qstd::u64 search_hi = 0x0010'0000ull) noexcept {
  if (search_lo >= search_hi || search_hi - search_lo < 36u) return 0u;
  for (qstd::u64 pa = (search_lo + 15ull) & ~15ull; pa + 36ull <= search_hi; pa += 16ull) {
    ValidatedRsdp tmp{};
    if (validate_rsdp_bytes(reinterpret_cast<const qstd::u8*>(pa),
                            static_cast<qstd::usize>(search_hi - pa), tmp)) {
      return pa;
    }
  }
  return 0u;
}

// Packs checksum-verified ACPI SDTs reachable from `rsdp_pa` into `dst` (up to `dst_cap` bytes).
// `mem(pa, len)` returns a host/identity-mapped pointer to `[pa, pa + len)` or nullptr if out of range.
// Returns the page-aligned bundle size (>0) on success, or 0 on failure.
template <typename MemReader>
inline qstd::usize pack_acpi_bundle_with(MemReader&& mem, qstd::u64 rsdp_pa, qstd::u8* dst,
                                         qstd::usize dst_cap) noexcept {
  if (dst == nullptr || dst_cap < 4096u || rsdp_pa == 0u) return 0u;
  const qstd::usize cap = (dst_cap > kAcpiBundleMaxBytes) ? kAcpiBundleMaxBytes : dst_cap;

  const qstd::u8* rsdp_ptr = mem(rsdp_pa, 36u);
  qstd::usize rsdp_avail = 36u;
  if (rsdp_ptr == nullptr) {
    rsdp_ptr = mem(rsdp_pa, 20u);
    rsdp_avail = 20u;
  }
  ValidatedRsdp rsdp{};
  if (!validate_rsdp_bytes(rsdp_ptr, rsdp_avail, rsdp)) return 0u;

  const qstd::u8* root_hdr = mem(rsdp.root_pa, 36u);
  if (root_hdr == nullptr) return 0u;
  const bool sig_ok = rsdp.is_xsdt ? detail::acpi_sig_eq(root_hdr, "XSDT")
                                   : detail::acpi_sig_eq(root_hdr, "RSDT");
  if (!sig_ok) return 0u;
  const qstd::u32 root_len = detail::acpi_rd32(root_hdr + 4u);
  if (root_len < 36u || root_len > 16384u) return 0u;
  const qstd::u8* root_full = mem(rsdp.root_pa, root_len);
  if (root_full == nullptr || !detail::acpi_checksum_ok(root_full, root_len)) return 0u;

  const qstd::usize ptr_sz = rsdp.is_xsdt ? 8u : 4u;
  const qstd::usize raw_entries = (root_len - 36u) / ptr_sz;
  const qstd::usize max_scan =
      (raw_entries < kAcpiBundleMaxTables) ? raw_entries : kAcpiBundleMaxTables;

  // Reserve space for header + table directory (fixed upper bound = max_scan entries)
  const qstd::usize hdr_sz = sizeof(AcpiBundleHeader);
  const qstd::usize dir_off = (hdr_sz + 7u) & ~7u;
  qstd::usize payload_cursor = dir_off + max_scan * sizeof(AcpiBundleEntry);
  payload_cursor = (payload_cursor + 7u) & ~7u;
  if (payload_cursor >= cap) return 0u;

  AcpiBundleEntry entries[kAcpiBundleMaxTables]{};
  qstd::u32 packed = 0u;

  for (qstd::usize i = 0u; i < max_scan; ++i) {
    const qstd::u8* ep = root_full + 36u + i * ptr_sz;
    const qstd::u64 tbl_pa = rsdp.is_xsdt ? detail::acpi_rd64(ep)
                                          : static_cast<qstd::u64>(detail::acpi_rd32(ep));
    if (tbl_pa == 0u) continue;
    const qstd::u8* thdr = mem(tbl_pa, 36u);
    if (thdr == nullptr) continue;
    const qstd::u32 tlen = detail::acpi_rd32(thdr + 4u);
    if (tlen < 36u || tlen > 16384u) continue;
    const qstd::u8* tfull = mem(tbl_pa, tlen);
    if (tfull == nullptr || !detail::acpi_checksum_ok(tfull, tlen)) continue;

    // Align table payload to 4 bytes; skip if it would overflow the bundle cap
    const qstd::usize aligned_off = (payload_cursor + 3u) & ~3u;
    if (aligned_off + tlen > cap) continue;

    for (qstd::usize b = 0u; b < tlen; ++b) dst[aligned_off + b] = tfull[b];

    AcpiBundleEntry& e = entries[packed++];
    for (qstd::usize c = 0u; c < 4u; ++c) e.sig[c] = static_cast<char>(tfull[c]);
    e.offset = static_cast<qstd::u32>(aligned_off);
    e.length = tlen;
    e.flags = 1u;  // checksum verified
    payload_cursor = aligned_off + tlen;
  }

  if (packed == 0u) return 0u;

  AcpiBundleHeader hdr{};
  hdr.magic = kAcpiBundleMagic;
  hdr.version = kAcpiBundleVersion;
  hdr.total_bytes = static_cast<qstd::u32>(payload_cursor);
  hdr.table_count = packed;
  hdr.rsdp_rev = rsdp.rev;
  for (qstd::usize i = 0u; i < 6u; ++i) hdr.rsdp_oem[i] = rsdp.oem[i];

  // Zero header/dir gap and write header + packed entries
  for (qstd::usize i = 0u; i < dir_off; ++i) dst[i] = 0u;
  detail::acpi_write_pod(dst, hdr);
  for (qstd::u32 i = 0u; i < packed; ++i) {
    detail::acpi_write_pod(dst + dir_off + static_cast<qstd::usize>(i) * sizeof(AcpiBundleEntry),
                           entries[i]);
  }

  const qstd::usize page_aligned = (payload_cursor + 4095u) & ~4095u;
  for (qstd::usize i = payload_cursor; i < page_aligned && i < cap; ++i) dst[i] = 0u;
  return (page_aligned <= cap) ? page_aligned : cap;
}

// Bare-metal convenience wrapper for identity-mapped physical RAM `[min_pa, max_pa)`.
inline qstd::usize pack_acpi_bundle(qstd::u64 rsdp_pa, qstd::u8* dst, qstd::usize dst_cap,
                                    qstd::u64 min_pa, qstd::u64 max_pa) noexcept {
  auto mem = [min_pa, max_pa](qstd::u64 pa, qstd::usize len) noexcept -> const qstd::u8* {
    if (pa < min_pa || pa >= max_pa || len > max_pa - pa) return nullptr;
    return reinterpret_cast<const qstd::u8*>(pa);
  };
  return pack_acpi_bundle_with(mem, rsdp_pa, dst, dst_cap);
}

}  // namespace quark::arch

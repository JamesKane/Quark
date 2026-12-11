// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// K8: placement rules for the boot FDT handed to the root task via board_mmio1. The blob is never
// exposed where firmware left it: it is copied into a dedicated window, and a blob whose bytes
// touch kernel-owned memory is refused (copying it would leak that memory to EL0/U-mode).
// Requires a prior module import: `import quark.std;`

namespace quark::arch {

constexpr qstd::u64 kFdtWindowBytes = 0x20'0000ull;  // also the largest accepted blob

struct PaRange {
  qstd::u64 lo{0};
  qstd::u64 hi{0};  // exclusive
};

constexpr bool pa_overlaps(PaRange a, PaRange b) noexcept { return a.lo < b.hi && b.lo < a.hi; }

// True when [pa, pa + size), rounded up to whole pages, lies in `ram` and touches nothing reserved.
template <qstd::usize N>
constexpr bool fdt_source_ok(qstd::u64 pa, qstd::u64 size, PaRange ram,
                             const PaRange (&reserved)[N]) noexcept {
  if (size == 0u || size > kFdtWindowBytes || pa < ram.lo || pa >= ram.hi) return false;
  const qstd::u64 len = (size + 4095ull) & ~4095ull;
  if (len > ram.hi - pa) return false;
  for (const PaRange& r : reserved) {
    if (pa_overlaps(PaRange{pa, pa + len}, r)) return false;
  }
  return true;
}

// Overlap-safe copy of `size` bytes into the window, zero-filling the rest of the last page.
inline void copy_fdt(qstd::u8* dst, const qstd::u8* src, qstd::u64 size) noexcept {
  if (reinterpret_cast<qstd::u64>(dst) <= reinterpret_cast<qstd::u64>(src)) {
    for (qstd::u64 i = 0u; i < size; ++i) dst[i] = src[i];
  } else {
    for (qstd::u64 i = size; i > 0u; --i) dst[i - 1u] = src[i - 1u];
  }
  const qstd::u64 len = (size + 4095ull) & ~4095ull;
  for (qstd::u64 i = size; i < len; ++i) dst[i] = 0u;
}

}  // namespace quark::arch

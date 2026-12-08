// SPDX-License-Identifier: BSD-2-Clause
#include "qtest.hpp"
#include "kernel_wx.hpp"

using namespace quark::arch;

namespace {

KernelWxLayout make_valid_layout(uint64_t ram_base, bool include_null_guard) noexcept {
  KernelWxLayout l{};
  l.ram_base = ram_base;
  l.ram_bytes = kWxDefaultRamBytes;
  l.fine_2m_count = kWxFine2mCount;
  l.text_start = ram_base + 0x10'0000ull;
  l.text_end = ram_base + 0x12'0000ull;
  l.rodata_start = ram_base + 0x12'0000ull;
  l.rodata_end = ram_base + 0x13'0000ull;
  l.ro_after_init_start = ram_base + 0x13'0000ull;
  l.ro_after_init_end = ram_base + 0x13'1000ull;
  l.rw_start = ram_base + 0x13'1000ull;
  l.rw_end = ram_base + 0x24'0000ull;
  size_t g = 0;
  if (include_null_guard) {
    l.guard_pages[g++] = ram_base;  // Page 0 NULL guard on amd64
  }
  l.guard_pages[g++] = ram_base + 0x1C'0000ull;  // Stack guard inside RW range
  l.guard_page_count = g;
  return l;
}

template <typename Traits>
struct TableFixture {
  alignas(4096) uint64_t dir[512]{};
  alignas(4096) uint64_t fine[kWxFine2mCount][512]{};
};

}  // namespace

QTEST(arm64_kernel_wx_valid_and_rejects_corruptions) {
  TableFixture<Arm64KernelWxTraits> t{};
  const KernelWxLayout l = make_valid_layout(0x4000'0000ull, false);
  QREQUIRE(build_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
  QREQUIRE(verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));

  // Index of text_start (0x10_0000 -> fine[0][256]), rodata (fine[0][288]),
  // ro_after_init (fine[0][304]), rw (fine[0][305]), guard (fine[0][448]).
  const size_t text_idx = 0x100u;
  const size_t ro_idx = 0x120u;
  const size_t roai_idx = 0x130u;
  const size_t rw_idx = 0x131u;
  const size_t guard_idx = 0x1C0u;

  // 1. W+X on .text (clear RO bit -> writable + executable)
  {
    const uint64_t saved = t.fine[0][text_idx];
    t.fine[0][text_idx] &= ~Arm64KernelWxTraits::kApRoBit;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][text_idx] = saved;
  }
  // 2. W+X on .data (clear PXN -> writable + executable)
  {
    const uint64_t saved = t.fine[0][rw_idx];
    t.fine[0][rw_idx] &= ~Arm64KernelWxTraits::kPxn;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][rw_idx] = saved;
  }
  // 3. Executable .rodata (clear PXN)
  {
    const uint64_t saved = t.fine[0][ro_idx];
    t.fine[0][ro_idx] &= ~Arm64KernelWxTraits::kPxn;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][ro_idx] = saved;
  }
  // 4. Writable .ro_after_init (clear RO bit)
  {
    const uint64_t saved = t.fine[0][roai_idx];
    t.fine[0][roai_idx] &= ~Arm64KernelWxTraits::kApRoBit;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][roai_idx] = saved;
  }
  // 5. User-accessible kernel page (set AP[1])
  {
    const uint64_t saved = t.fine[0][rw_idx];
    t.fine[0][rw_idx] |= Arm64KernelWxTraits::kApEl0Bit;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][rw_idx] = saved;
  }
  // 6. Missing UXN on kernel text page
  {
    const uint64_t saved = t.fine[0][text_idx];
    t.fine[0][text_idx] &= ~Arm64KernelWxTraits::kUxn;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][text_idx] = saved;
  }
  // 7. Wrong physical address (non-identity mapping)
  {
    const uint64_t saved = t.fine[0][text_idx];
    t.fine[0][text_idx] ^= 0x1000ull;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][text_idx] = saved;
  }
  // 8. Mapped guard page
  {
    t.fine[0][guard_idx] = Arm64KernelWxTraits::encode_page(l.guard_pages[0], KernelPageKind::Rw);
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][guard_idx] = 0ull;
  }
  // 9. Missing hierarchical UXNTable / APTable_NoEl0 / PXNTable on non-text L2 entry
  {
    const uint64_t saved = t.dir[0];
    t.dir[0] &= ~Arm64KernelWxTraits::kTableNoEl0;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[0] = saved;

    const uint64_t saved1 = t.dir[1];
    t.dir[1] &= ~Arm64KernelWxTraits::kTablePxn;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[1] = saved1;
  }
  // 10. Executable 2 MiB block & mapped RAM beyond 128 MiB cap
  {
    const uint64_t saved = t.dir[4];
    t.dir[4] &= ~Arm64KernelWxTraits::kPxn;
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[4] = saved;

    t.dir[64] = Arm64KernelWxTraits::encode_block_rw(l.ram_base + (64ull << 21u));
    QEXPECT(!verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[64] = 0ull;
  }
  QEXPECT(verify_kernel_wx_tables<Arm64KernelWxTraits>(l, t.dir, t.fine));
}

QTEST(rv64_kernel_wx_valid_and_rejects_corruptions) {
  TableFixture<Rv64KernelWxTraits> t{};
  const KernelWxLayout l = make_valid_layout(0x8000'0000ull, false);
  QREQUIRE(build_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
  QREQUIRE(verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));

  const size_t text_idx = 0x100u;
  const size_t roai_idx = 0x130u;
  const size_t rw_idx = 0x131u;
  const size_t guard_idx = 0x1C0u;

  // W+X on text
  {
    const uint64_t saved = t.fine[0][text_idx];
    t.fine[0][text_idx] |= Rv64KernelWxTraits::kW;
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][text_idx] = saved;
  }
  // W+X on RW
  {
    const uint64_t saved = t.fine[0][rw_idx];
    t.fine[0][rw_idx] |= Rv64KernelWxTraits::kX;
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][rw_idx] = saved;
  }
  // Writable ro_after_init
  {
    const uint64_t saved = t.fine[0][roai_idx];
    t.fine[0][roai_idx] |= Rv64KernelWxTraits::kW;
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][roai_idx] = saved;
  }
  // User bit set on kernel page
  {
    const uint64_t saved = t.fine[0][rw_idx];
    t.fine[0][rw_idx] |= Rv64KernelWxTraits::kU;
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][rw_idx] = saved;
  }
  // Wrong physical address
  {
    const uint64_t saved = t.fine[0][text_idx];
    t.fine[0][text_idx] ^= (1ull << 10u);
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][text_idx] = saved;
  }
  // Mapped guard page
  {
    t.fine[0][guard_idx] = Rv64KernelWxTraits::encode_page(l.guard_pages[0], KernelPageKind::Rw);
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][guard_idx] = 0ull;
  }
  // Executable 2 MiB megapage & mapped entry past 128 MiB
  {
    const uint64_t saved = t.dir[4];
    t.dir[4] |= Rv64KernelWxTraits::kX;
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[4] = saved;

    t.dir[64] = Rv64KernelWxTraits::encode_block_rw(l.ram_base + (64ull << 21u));
    QEXPECT(!verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[64] = 0ull;
  }
  QEXPECT(verify_kernel_wx_tables<Rv64KernelWxTraits>(l, t.dir, t.fine));
}

QTEST(amd64_kernel_wx_valid_and_rejects_corruptions) {
  TableFixture<Amd64KernelWxTraits> t{};
  const KernelWxLayout l = make_valid_layout(0x0000'0000ull, true);
  QREQUIRE(build_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
  QREQUIRE(verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));

  const size_t text_idx = 0x100u;
  const size_t roai_idx = 0x130u;
  const size_t rw_idx = 0x131u;

  // Mapped NULL page (guard page 0)
  {
    t.fine[0][0] = Amd64KernelWxTraits::encode_page(0ull, KernelPageKind::Rw);
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][0] = 0ull;
  }
  // W+X on .text
  {
    const uint64_t saved = t.fine[0][text_idx];
    t.fine[0][text_idx] |= Amd64KernelWxTraits::kW;
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][text_idx] = saved;
  }
  // W+X on .data (clear NX)
  {
    const uint64_t saved = t.fine[0][rw_idx];
    t.fine[0][rw_idx] &= ~Amd64KernelWxTraits::kNx;
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][rw_idx] = saved;
  }
  // Writable .ro_after_init
  {
    const uint64_t saved = t.fine[0][roai_idx];
    t.fine[0][roai_idx] |= Amd64KernelWxTraits::kW;
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][roai_idx] = saved;
  }
  // User bit set on kernel page or directory
  {
    const uint64_t saved = t.fine[0][rw_idx];
    t.fine[0][rw_idx] |= Amd64KernelWxTraits::kU;
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][rw_idx] = saved;

    const uint64_t saved_dir = t.dir[0];
    t.dir[0] |= Amd64KernelWxTraits::kU;
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[0] = saved_dir;
  }
  // Wrong physical address
  {
    const uint64_t saved = t.fine[0][text_idx];
    t.fine[0][text_idx] ^= 0x1000ull;
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.fine[0][text_idx] = saved;
  }
  // Executable 2 MiB block & mapped RAM beyond 128 MiB
  {
    const uint64_t saved = t.dir[4];
    t.dir[4] &= ~Amd64KernelWxTraits::kNx;
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[4] = saved;

    t.dir[64] = Amd64KernelWxTraits::encode_block_rw(64ull << 21u);
    QEXPECT(!verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
    t.dir[64] = 0ull;
  }
  QEXPECT(verify_kernel_wx_tables<Amd64KernelWxTraits>(l, t.dir, t.fine));
}

QTEST(kernel_wx_layout_validation_rejects_bad_bounds) {
  TableFixture<Amd64KernelWxTraits> t{};
  // Unaligned text_end
  {
    KernelWxLayout bad = make_valid_layout(0ull, true);
    bad.text_end += 16u;
    QEXPECT(!build_kernel_wx_tables<Amd64KernelWxTraits>(bad, t.dir, t.fine));
  }
  // rw_end exceeds fine 8 MiB window
  {
    KernelWxLayout bad = make_valid_layout(0ull, true);
    bad.rw_end = kWxFineBytes + kWxPageSize;
    QEXPECT(!build_kernel_wx_tables<Amd64KernelWxTraits>(bad, t.dir, t.fine));
  }
  // Guard page overlapping .rodata
  {
    KernelWxLayout bad = make_valid_layout(0ull, true);
    bad.guard_pages[bad.guard_page_count++] = bad.rodata_start;
    QEXPECT(!build_kernel_wx_tables<Amd64KernelWxTraits>(bad, t.dir, t.fine));
  }
  // Duplicate guard page
  {
    KernelWxLayout bad = make_valid_layout(0ull, true);
    bad.guard_pages[bad.guard_page_count++] = bad.guard_pages[0];
    QEXPECT(!build_kernel_wx_tables<Amd64KernelWxTraits>(bad, t.dir, t.fine));
  }
}

QTEST_MAIN("kernel_wx")

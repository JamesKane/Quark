// SPDX-License-Identifier: BSD-2-Clause
#include <algorithm>
#include <vector>

#include "qtest.hpp"

import quark.core;

using namespace quark::abi;
using namespace quark::core;

namespace {

struct TestNode {
  bool alive{false};
  VaRange range{*VaRange::create(Va{0x1000}, 0x1000)};
  RangeLink link{};
};

struct TestRangeStore {
  static constexpr usize kMaxMaps = 128;
  static constexpr usize kMaxRegs = 16;

  VaRange reg_range{*VaRange::create(Va{0x1000}, 256ull * 4096ull)};
  qstd::Optional<RangeEntry> root{};
  qstd::Array<TestNode, kMaxMaps> maps{};
  qstd::Array<TestNode, kMaxRegs> subregs{};

  constexpr Granule granule() const noexcept { return Granule::K4; }
  constexpr qstd::Optional<VaRange> region_range(SlotIdx<RegionTag>) const noexcept { return reg_range; }
  constexpr qstd::Optional<RangeEntry> region_root(SlotIdx<RegionTag>) const noexcept { return root; }
  constexpr void set_region_root(SlotIdx<RegionTag>, qstd::Optional<RangeEntry> r) noexcept { root = r; }

  constexpr qstd::Optional<VaRange> entry_range(RangeEntry e) const noexcept {
    if (const auto* m = e.get_if<RangeEntryMapping>()) {
      if (m->id.index() < kMaxMaps && maps[m->id.index()].alive) {
        return maps[m->id.index()].range;
      }
    } else if (const auto* r = e.get_if<RangeEntryRegion>()) {
      if (r->id.index() < kMaxRegs && subregs[r->id.index()].alive) {
        return subregs[r->id.index()].range;
      }
    }
    return qstd::nullopt;
  }

  constexpr RangeLink entry_link(RangeEntry e) const noexcept {
    if (const auto* m = e.get_if<RangeEntryMapping>()) {
      if (m->id.index() < kMaxMaps) return maps[m->id.index()].link;
    } else if (const auto* r = e.get_if<RangeEntryRegion>()) {
      if (r->id.index() < kMaxRegs) return subregs[r->id.index()].link;
    }
    return RangeLink::empty();
  }

  constexpr RangeLink* entry_link_mut(RangeEntry e) noexcept {
    if (const auto* m = e.get_if<RangeEntryMapping>()) {
      if (m->id.index() < kMaxMaps) return &maps[m->id.index()].link;
    } else if (const auto* r = e.get_if<RangeEntryRegion>()) {
      if (r->id.index() < kMaxRegs) return &subregs[r->id.index()].link;
    }
    return nullptr;
  }
};

static_assert(RangeStore<TestRangeStore>, "TestRangeStore must satisfy RangeStore");

constexpr int verify_constexpr_range_tree() noexcept {
  TestRangeStore s{};
  const auto reg = *SlotIdx<RegionTag>::from_raw(0);
  const auto m0 = *SlotIdx<MapRecTag>::from_raw(0);
  const auto r1 = *SlotIdx<RegionTag>::from_raw(1);

  // Mix a Mapping entry and a nested Region entry in the same tree
  s.maps[0] = TestNode{true, *VaRange::create(Va{0x1000}, 0x1000), RangeLink::empty()};
  s.subregs[1] = TestNode{true, *VaRange::create(Va{0x4000}, 0x1000), RangeLink::empty()};

  range_insert_entry(s, reg, RangeEntryMapping{m0});
  range_insert_entry(s, reg, RangeEntryRegion{r1});
  if (!range_check_invariants(s, reg)) return __LINE__;

  // Unaligned length must be rejected (never round down and overlap!)
  if (range_find_gap(s, reg, 0x1001).has_value()) return __LINE__;
  if (range_find_gap(s, reg, 1).has_value()) return __LINE__;

  // 2-page gap fits in [0x2000, 0x4000)
  auto g2 = range_find_gap(s, reg, 2 * 4096);
  if (!g2 || g2->base.raw != 0x2000) return __LINE__;

  // 3-page gap skips to [0x5000, 0x8000)
  auto g3 = range_find_gap(s, reg, 3 * 4096);
  if (!g3 || g3->base.raw != 0x5000) return __LINE__;

  // Overlap detection against both mapping and nested region
  if (!range_has_overlap(s, reg, *VaRange::create(Va{0x1000}, 0x1000))) return __LINE__;
  if (!range_has_overlap(s, reg, *VaRange::create(Va{0x4000}, 0x1000))) return __LINE__;
  if (range_has_overlap(s, reg, *VaRange::create(Va{0x2000}, 0x2000))) return __LINE__;

  // Remove m0 -> now 3-page gap fits at 0x1000!
  range_remove_entry(s, reg, RangeEntryMapping{m0});
  s.maps[0].alive = false;
  if (!range_check_invariants(s, reg)) return __LINE__;
  auto g3_after = range_find_gap(s, reg, 3 * 4096);
  if (!g3_after || g3_after->base.raw != 0x1000) return __LINE__;

  return 0;
}

static_assert(verify_constexpr_range_tree() == 0);

// Brute-force first-fit oracle for verifying range_find_gap
qstd::Optional<VaRange> oracle_find_gap(const TestRangeStore& s, u64 len) {
  std::vector<VaRange> sorted;
  for (usize i = 0; i < TestRangeStore::kMaxMaps; ++i) {
    if (s.maps[i].alive) sorted.push_back(s.maps[i].range);
  }
  for (usize i = 0; i < TestRangeStore::kMaxRegs; ++i) {
    if (s.subregs[i].alive) sorted.push_back(s.subregs[i].range);
  }
  std::sort(sorted.begin(), sorted.end(), [](VaRange a, VaRange b) { return a.base < b.base; });
  Va cursor = s.reg_range.base;
  for (const auto& r : sorted) {
    if (r.base.raw >= cursor.raw && (r.base.raw - cursor.raw) >= len) {
      return VaRange::create(cursor, len);
    }
    cursor = r.end();
  }
  if (s.reg_range.end().raw >= cursor.raw && (s.reg_range.end().raw - cursor.raw) >= len) {
    return VaRange::create(cursor, len);
  }
  return qstd::nullopt;
}

struct XorShift64 {
  u64 state{0xA5A5'5A5A'1234'5678ull};
  u64 next() noexcept {
    u64 x = state;
    x ^= x << 13u;
    x ^= x >> 7u;
    x ^= x << 17u;
    state = x;
    return x;
  }
};

}  // namespace

QTEST(constexpr_range_tree_under_sanitizers) {
  QEXPECT(verify_constexpr_range_tree() == 0);
}

QTEST(range_tree_invariant_checker_catches_corruption) {
  TestRangeStore s{};
  const auto reg = *SlotIdx<RegionTag>::from_raw(0);
  const auto m0 = *SlotIdx<MapRecTag>::from_raw(0);
  const auto m1 = *SlotIdx<MapRecTag>::from_raw(1);
  s.maps[0] = TestNode{true, *VaRange::create(Va{0x2000}, 0x1000), RangeLink::empty()};
  s.maps[1] = TestNode{true, *VaRange::create(Va{0x5000}, 0x1000), RangeLink::empty()};
  range_insert_entry(s, reg, RangeEntryMapping{m0});
  range_insert_entry(s, reg, RangeEntryMapping{m1});
  QREQUIRE(range_check_invariants(s, reg));

  // Corrupt gap
  s.maps[1].link.gap += 1;
  QEXPECT(!range_check_invariants(s, reg));
  s.maps[1].link.gap -= 1;
  QREQUIRE(range_check_invariants(s, reg));

  // Corrupt max_gap
  s.maps[0].link.max_gap += 5;
  QEXPECT(!range_check_invariants(s, reg));
  s.maps[0].link.max_gap -= 5;
  QREQUIRE(range_check_invariants(s, reg));

  // Corrupt parent pointer
  auto saved_up = s.maps[1].link.up;
  s.maps[1].link.up = RangeEntry{RangeEntryMapping{m1}};
  QEXPECT(!range_check_invariants(s, reg));
  s.maps[1].link.up = saved_up;
  QREQUIRE(range_check_invariants(s, reg));
}

QTEST(range_tree_randomized_stress_matches_find_gap_oracle) {
  TestRangeStore s{};
  const auto reg = *SlotIdx<RegionTag>::from_raw(0);
  XorShift64 rng{};

  usize live_count = 0;
  for (usize step = 0; step < 500; ++step) {
    // Compare range_find_gap against brute-force oracle for a random page count
    const u64 probe_len = (1u + (rng.next() % 8u)) * 4096ull;
    QREQUIRE(range_find_gap(s, reg, probe_len) == oracle_find_gap(s, probe_len));

    const u64 op = rng.next() % 3u;
    if (op != 0 || live_count == 0) {
      usize slot = TestRangeStore::kMaxMaps;
      for (usize i = 0; i < TestRangeStore::kMaxMaps; ++i) {
        if (!s.maps[i].alive) {
          slot = i;
          break;
        }
      }
      if (slot < TestRangeStore::kMaxMaps) {
        const u64 pages = 1u + (rng.next() % 6u);
        const u64 len = pages * 4096ull;
        qstd::Optional<VaRange> chosen{};
        if ((rng.next() & 1u) == 0u) {
          chosen = range_find_gap(s, reg, len);
        } else {
          const u64 start_pg = rng.next() % (256u - pages);
          auto cand = VaRange::create(Va{0x1000ull + start_pg * 4096ull}, len);
          if (cand && !range_has_overlap(s, reg, *cand)) {
            chosen = cand;
          }
        }
        if (chosen) {
          QREQUIRE(!range_has_overlap(s, reg, *chosen));
          s.maps[slot] = TestNode{true, *chosen, RangeLink::empty()};
          range_insert_entry(s, reg, RangeEntryMapping{*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(slot))});
          ++live_count;
          QREQUIRE(range_check_invariants(s, reg));
        }
      }
    } else {
      usize pick = static_cast<usize>(rng.next() % live_count);
      for (usize i = 0; i < TestRangeStore::kMaxMaps; ++i) {
        if (s.maps[i].alive) {
          if (pick == 0) {
            range_remove_entry(s, reg, RangeEntryMapping{*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i))});
            s.maps[i].alive = false;
            --live_count;
            QREQUIRE(range_check_invariants(s, reg));
            break;
          }
          --pick;
        }
      }
    }
  }

  for (usize i = 0; i < TestRangeStore::kMaxMaps; ++i) {
    if (s.maps[i].alive) {
      range_remove_entry(s, reg, RangeEntryMapping{*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i))});
      s.maps[i].alive = false;
      QREQUIRE(range_check_invariants(s, reg));
    }
  }
  QEXPECT(!s.root.has_value());
}

QTEST_MAIN("quark_range_tree_tests")

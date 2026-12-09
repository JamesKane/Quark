// SPDX-License-Identifier: BSD-2-Clause
#include "qtest.hpp"

import quark.core;

using namespace quark::abi;
using namespace quark::core;

namespace {

static_assert(qstd::is_trivially_destructible_v<FrameView>);
static_assert(qstd::is_trivially_copyable_v<FrameView>);
static_assert(!qstd::is_copy_constructible_v<FrameTable>);
static_assert(!qstd::is_copy_assignable_v<FrameTable>);
static_assert(qstd::is_move_constructible_v<FrameTable>);

constinit qstd::Array<FrameView, 64> g_bss_frames{};

constexpr int verify_constexpr_frame_table() noexcept {
  qstd::Array<FrameView, 4> backing{};
  if (!backing[0].holds<FrameReserved>() || backing[0].index() != 0) return __LINE__;
  auto ft = FrameTable::init(backing, Granule::K4);
  if (ft.free_count() != 4 || !ft.check_invariants()) return __LINE__;

  auto f0 = ft.alloc();
  auto f1 = ft.alloc();
  if (!f0 || !f1 || ft.free_count() != 2 || !ft.check_invariants()) return __LINE__;
  if (ft.phys_of(*f0).addr.raw != 4096ull || ft.phys_of(*f1).addr.raw != 8192ull) return __LINE__;

  // CoW sharer + map_refs + DMA pin lifecycle
  if (!ft.inc_sharer(*f0) || !ft.inc_map_ref(*f0) || !ft.inc_dma_loan(*f0)) return __LINE__;
  ft.dec_sharer(*f0);
  ft.dec_sharer(*f0);
  // Still pinned by map_refs & dma_loans -> must NOT be freed!
  if (ft.free_count() != 2 || !ft.check_invariants()) return __LINE__;
  ft.dec_dma_loan(*f0);
  // Still pinned by map_refs -> must NOT be freed!
  if (ft.free_count() != 2 || !ft.check_invariants()) return __LINE__;
  ft.dec_map_ref(*f0);
  // All 3 ref counts == 0 -> returned to free list
  if (ft.free_count() != 3 || !ft.check_invariants()) return __LINE__;

  // Move resets source so moved-from FrameTable cannot allocate
  auto moved = qstd::move(ft);
  if (ft.capacity() != 0 || ft.free_count() != 0 || ft.free_head().has_value()) return __LINE__;
  if (ft.alloc().has_value()) return __LINE__;
  if (moved.free_count() != 3 || !moved.alloc().has_value()) return __LINE__;

  return moved.check_invariants() ? 0 : __LINE__;
}

static_assert(verify_constexpr_frame_table() == 0);

}  // namespace

QTEST(constexpr_frame_table_under_sanitizers) {
  QEXPECT(verify_constexpr_frame_table() == 0);
}

QTEST(default_frame_view_is_zero_init_reserved) {
  QEXPECT(g_bss_frames[0].holds<FrameReserved>());
  QEXPECT(g_bss_frames[63].holds<FrameReserved>());
}

QTEST(frame_table_exhaustion_and_reuse) {
  qstd::Array<FrameView, 8> backing{};
  auto ft = FrameTable::init(backing, Granule::K16);
  QEXPECT(ft.free_count() == 8);
  QEXPECT(ft.check_invariants());

  qstd::Array<qstd::Optional<SlotIdx<FrameTag>>, 8> held{};
  for (usize i = 0; i < 8; ++i) {
    held[i] = ft.alloc();
    QREQUIRE(held[i].has_value());
    QEXPECT(ft.phys_of(*held[i]).addr.raw == (static_cast<u64>(i) + 1ull) * 16384ull);
  }
  QEXPECT(ft.free_count() == 0);
  QEXPECT(!ft.alloc().has_value());
  QEXPECT(ft.check_invariants());

  // Pin odd frames with map_refs and drop their sharer count -> they stay allocated!
  for (usize i = 1; i < 8; i += 2) {
    QREQUIRE(ft.inc_map_ref(*held[i]));
    ft.dec_sharer(*held[i]);
  }
  QEXPECT(ft.free_count() == 0);
  QEXPECT(ft.check_invariants());

  // Release even frames
  for (usize i = 0; i < 8; i += 2) {
    ft.dec_sharer(*held[i]);
  }
  QEXPECT(ft.free_count() == 4);
  QEXPECT(ft.check_invariants());

  // Re-allocate all 4
  for (usize i = 0; i < 4; ++i) {
    QREQUIRE(ft.alloc().has_value());
  }
  QEXPECT(ft.free_count() == 0);
  QEXPECT(ft.check_invariants());
}

QTEST(frame_table_drain_transitions_and_corruption_detection) {
  // Valid drain lifecycle
  {
    qstd::Array<FrameView, 2> backing{};
    backing[0] = FrameAllocated{0u, 0u, 0u, qstd::nullopt};
    backing[1] = FrameFree{qstd::nullopt};
    auto ft = FrameTable::restore(backing, *SlotIdx<FrameTag>::from_raw(1), 1u, Granule::K4);
    // Deliberately corrupted: allocated frame with 0 sharers, 0 dma_loans, 0 map_refs!
    QEXPECT(!ft.check_invariants());

    // Transition to draining -> now invariants pass, and finish_drain frees it
    const auto f0 = *SlotIdx<FrameTag>::from_raw(0);
    QREQUIRE(ft.begin_drain(f0, FlushEpoch{1u}));
    QEXPECT(ft.check_invariants());
    QREQUIRE(ft.finish_drain(f0));
    QEXPECT(ft.free_count() == 2);
    QEXPECT(ft.check_invariants());
  }

  // Deliberately corrupted: freelist cycle
  {
    qstd::Array<FrameView, 2> backing{};
    const auto f0 = *SlotIdx<FrameTag>::from_raw(0);
    const auto f1 = *SlotIdx<FrameTag>::from_raw(1);
    backing[0] = FrameFree{f1};
    backing[1] = FrameFree{f0};
    auto ft = FrameTable::restore(backing, f0, 2u, Granule::K4);
    QEXPECT(!ft.check_invariants());
  }
}

// Every zero-ref transition (sharer, map ref, DMA loan) is fail-closed: a frame with a
// recorded pending_flush drains unless the caller proves the epoch Done.
QTEST(zero_ref_with_pending_flush_drains_unless_done) {
  const auto never = FlushNeverKnownDone{};
  const auto always = [](FlushEpoch) noexcept { return true; };
  for (int kind = 0; kind < 3; ++kind) {
    for (int proven_done = 0; proven_done < 2; ++proven_done) {
      qstd::Array<FrameView, 2> backing{};
      auto ft = FrameTable::init(backing, Granule::K4);
      const auto f = ft.alloc();
      QREQUIRE(f.has_value());
      // Pin with the reference under test, drop the Memory sharer, then record an epoch.
      if (kind == 1) QREQUIRE(ft.inc_map_ref(*f));
      if (kind == 2) QREQUIRE(ft.inc_dma_loan(*f));
      if (kind != 0) ft.dec_sharer(*f);
      ft.record_pending_flush(*f, FlushEpoch{7u});
      const auto drop = [&](auto done) {
        if (kind == 0) ft.dec_sharer(*f, done);
        if (kind == 1) ft.dec_map_ref(*f, done);
        if (kind == 2) ft.dec_dma_loan(*f, done);
      };
      if (proven_done != 0) drop(always); else drop(never);
      QEXPECT(ft.check_invariants());
      const auto view = ft.get(*f);
      QREQUIRE(view.has_value());
      if (proven_done != 0) {
        QEXPECT(view->holds<FrameFree>());
        QEXPECT(ft.free_count() == 2u && ft.draining_count() == 0u);
      } else {
        const auto* dr = view->get_if<FrameDraining>();
        QREQUIRE(dr != nullptr);
        QEXPECT(dr->flush_epoch.raw == 7u);
        QEXPECT(ft.free_count() == 1u && ft.draining_count() == 1u);
      }
    }
  }
  // Default predicate, no recorded epoch -> freed immediately (never-mapped frames).
  qstd::Array<FrameView, 1> backing{};
  auto ft = FrameTable::init(backing, Granule::K4);
  const auto f = ft.alloc();
  QREQUIRE(f.has_value());
  ft.dec_sharer(*f);
  QEXPECT(ft.free_count() == 1u && ft.draining_count() == 0u);
}

QTEST_MAIN("quark_frames_tests")

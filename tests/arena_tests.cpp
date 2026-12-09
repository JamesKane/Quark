// SPDX-License-Identifier: BSD-2-Clause
#include "qtest.hpp"

import quark.sim;

using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;

namespace {

// Triviality & move-only guarantees for bare-metal .bss static arenas
static_assert(qstd::is_trivially_destructible_v<Slot<u32, DomainTag>>);
static_assert(qstd::is_trivially_copyable_v<Slot<u32, DomainTag>>);
static_assert(qstd::is_trivially_destructible_v<Arena<u32, DomainTag>>);
static_assert(!qstd::is_copy_constructible_v<Arena<u32, DomainTag>>);
static_assert(!qstd::is_copy_assignable_v<Arena<u32, DomainTag>>);
static_assert(qstd::is_move_constructible_v<Arena<u32, DomainTag>>);
static_assert(qstd::is_move_assignable_v<Arena<u32, DomainTag>>);

constinit qstd::Array<Slot<u32, DomainTag>, 4096> g_zero_init_arena_backing{};

// Compile-time & runtime verification returning 0 on success or __LINE__ on failure
constexpr int verify_constexpr_arena() noexcept {
  qstd::Array<Slot<u32, DomainTag>, 4> backing{};
  if (!backing[0].state.holds<SlotRetired>() || backing[0].state.index() != 0) return __LINE__;
  auto arena = Arena<u32, DomainTag>::init(backing);
  if (arena.capacity() != 4 || arena.live_count() != 0 || arena.high_water() != 0) return __LINE__;

  auto id0 = arena.alloc(100u);
  auto id1 = arena.alloc(200u);
  if (!id0 || !id1 || arena.live_count() != 2 || arena.high_water() != 2) return __LINE__;

  auto v0 = arena.get(*id0);
  if (!v0 || **v0 != 100u) return __LINE__;

  arena.revoke_handles(id0->idx);
  if (arena.get(*id0).has_value()) return __LINE__;
  if (!arena.names(*id0)) return __LINE__;
  if (arena.get_idx(id0->idx) == nullptr || *arena.get_idx(id0->idx) != 100u) return __LINE__;

  arena.release(id0->idx);
  if (arena.live_count() != 1) return __LINE__;
  auto id0_new = arena.alloc(300u);
  if (!id0_new || id0_new->idx != id0->idx || id0_new->gen == id0->gen) return __LINE__;
  if (arena.get(*id0).has_value()) return __LINE__;
  if (!arena.get(*id0_new) || **arena.get(*id0_new) != 300u) return __LINE__;

  // Move resets source so moved-from Arena cannot allocate or alias backing
  auto moved = qstd::move(arena);
  if (arena.capacity() != 0 || arena.live_count() != 0 || arena.free_head().has_value()) return __LINE__;
  if (arena.alloc(999u).has_value()) return __LINE__;
  if (moved.live_count() != 2 || !moved.alloc(400u).has_value()) return __LINE__;

  return moved.live_above_high_water() ? __LINE__ : 0;
}

static_assert(verify_constexpr_arena() == 0);

}  // namespace

QTEST(constexpr_arena_suite_under_sanitizers) {
  QEXPECT(verify_constexpr_arena() == 0);
}

QTEST(default_slot_is_zero_bytes_for_bss) {
  QEXPECT(g_zero_init_arena_backing[0].state.holds<SlotRetired>());
  QEXPECT(g_zero_init_arena_backing[4095].state.holds<SlotRetired>());
}

QTEST(arena_exhaustion_and_high_water) {
  HostArenaStorage<u32, ThreadTag> storage(3);
  auto& a = storage.arena();
  auto t0 = a.alloc(1);
  auto t1 = a.alloc(2);
  auto t2 = a.alloc(3);
  QREQUIRE(t0 && t1 && t2);
  QEXPECT(a.live_count() == 3);
  QEXPECT(a.high_water() == 3);

  auto t3 = a.alloc(4);
  QREQUIRE(!t3);
  QEXPECT(t3.error() == ResourceError::ArenaExhausted);

  a.release(t1->idx);
  QEXPECT(a.live_count() == 2);
  QEXPECT(a.high_water() == 3);
  QEXPECT(!a.live_above_high_water());

  auto t1_reused = a.alloc(22);
  QREQUIRE(t1_reused.has_value());
  QEXPECT(t1_reused->idx == t1->idx);
  QEXPECT(t1_reused->gen.raw() == 2u);
}

// Swift `ArenaHighWaterTests`: the mark never falls, and a record above it is detected.
QTEST(arena_high_water_never_falls_and_live_above_it_is_detected) {
  qstd::Array<Slot<u32, ThreadTag>, 8> backing{};
  auto a = Arena<u32, ThreadTag>::init(backing);
  auto x = a.alloc(1), y = a.alloc(2), z = a.alloc(3);
  QREQUIRE(x && y && z);
  a.release(y->idx);
  QEXPECT(a.high_water() == 3u);
  auto w = a.alloc(4);
  QREQUIRE(w.has_value() && w->idx == y->idx);
  QEXPECT(a.high_water() == 3u);
  QEXPECT(!a.live_above_high_water());
  a.release(x->idx);
  a.release(z->idx);
  a.release(w->idx);
  QEXPECT(!a.live_above_high_water() && a.live_count() == 0u);
  auto bad = Arena<u32, ThreadTag>::restore(qstd::Span<Slot<u32, ThreadTag>>(backing), a.free_head(), 0u, 0u);
  QEXPECT(!bad.live_above_high_water());
  backing[5] = Slot<u32, ThreadTag>{SlotOccupied<ThreadTag>{Gen<ThreadTag>::initial()}, 7u};
  auto bad2 = Arena<u32, ThreadTag>::restore(qstd::Span<Slot<u32, ThreadTag>>(backing), qstd::nullopt, 1u, 3u);
  QEXPECT(bad2.live_above_high_water());
}

QTEST(arena_generation_overflow_retires_slot) {
  qstd::Array<Slot<u32, MemoryTag>, 1> backing{};
  const auto max_gen = Gen<MemoryTag>{*NonZeroU32::from_raw(0xFFFF'FFFFu)};
  backing[0] = Slot<u32, MemoryTag>{SlotOccupied<MemoryTag>{max_gen}, 77u};
  auto arena = Arena<u32, MemoryTag>::restore(backing, qstd::nullopt, 1u, 1u);

  const auto idx0 = *SlotIdx<MemoryTag>::from_raw(0u);
  arena.release(idx0);
  QEXPECT(arena.live_count() == 0);
  QEXPECT(backing[0].state.holds<SlotRetired>());
  QEXPECT(!arena.free_head().has_value());
  QEXPECT(!arena.alloc(88u).has_value());
}

QTEST(host_arena_clone_is_deep_and_independent) {
  HostArenaStorage<u32, EndpointTag> orig(8);
  auto id = orig.arena().alloc(42u);
  QREQUIRE(id.has_value());

  auto copy = orig.clone();
  auto* orig_val = orig.arena().get_idx_mut(id->idx);
  QREQUIRE(orig_val != nullptr);
  *orig_val = 999u;

  auto copy_val = copy.arena().get(*id);
  QREQUIRE(copy_val.has_value());
  QEXPECT(**copy_val == 42u);

  auto id2 = copy.arena().alloc(123u);
  QREQUIRE(id2.has_value());
  QEXPECT(copy.arena().live_count() == 2);
  QEXPECT(orig.arena().live_count() == 1);
}

QTEST_MAIN("quark_arena_tests")

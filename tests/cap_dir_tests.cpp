// SPDX-License-Identifier: BSD-2-Clause
#include <vector>

#include "qtest.hpp"

import quark.sim;

using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;

namespace {

static_assert(qstd::is_trivially_copyable_v<Capability>);
static_assert(qstd::is_trivially_copyable_v<CapSlot>);
static_assert(qstd::is_trivially_copyable_v<CapChunkRecord>);
static_assert(qstd::is_trivially_copyable_v<CapDirRecord>);
static_assert(qstd::is_trivially_copyable_v<CapChunkList>);

constexpr GenId<DomainTag> make_dom_id(u32 idx) noexcept {
  return GenId<DomainTag>{*SlotIdx<DomainTag>::from_raw(idx), Gen<DomainTag>::initial()};
}

constexpr GenId<MemoryTag> make_mem_id(u32 idx) noexcept {
  return GenId<MemoryTag>{*SlotIdx<MemoryTag>::from_raw(idx), Gen<MemoryTag>::initial()};
}

constexpr GenId<CallTag> make_call_id(u32 idx) noexcept {
  return GenId<CallTag>{*SlotIdx<CallTag>::from_raw(idx), Gen<CallTag>::initial()};
}

}  // namespace

QTEST(capability_attenuation_and_affine_tokens) {
  const Capability mem = MemoryCap{make_mem_id(1), MemoryRights::all()};
  QEXPECT(cap_kind(mem) == Kind::Memory);
  QEXPECT(cap_can_copy(mem));
  QEXPECT(cap_can_transfer(mem));

  auto bad_kind = cap_attenuate(mem, RightsMask{static_cast<u8>(Kind::Domain), 0x01});
  QREQUIRE(!bad_kind);
  QEXPECT(bad_kind.error() == CapError::KindMismatch);

  auto bad_bits = cap_attenuate(mem, RightsMask{static_cast<u8>(Kind::Memory), 0x8000});
  QREQUIRE(!bad_bits);
  QEXPECT(bad_bits.error() == CapError::InsufficientRights);

  auto ro_mem = cap_attenuate(mem, RightsMask{static_cast<u8>(Kind::Memory),
                                              static_cast<u16>(MemoryRight::Read)});
  QREQUIRE(ro_mem.has_value());
  QEXPECT(cap_rights_bits(*ro_mem) == static_cast<u16>(MemoryRight::Read));
  QEXPECT(!cap_can_copy(*ro_mem));

  // Affine protocol tokens are transferable, never copyable (Q.4)
  const Capability reply = ReplyCap{make_call_id(0), ReplyRights::all()};
  QEXPECT(!cap_can_copy(reply));
  QEXPECT(cap_can_transfer(reply));

  const Capability susp = SuspendCap{
      GenId<SuspendTag>{*SlotIdx<SuspendTag>::from_raw(0), Gen<SuspendTag>::initial()},
      TokenRights::all()};
  QEXPECT(!cap_can_copy(susp));
  QEXPECT(cap_can_transfer(susp));
}

QTEST(cap_error_semantics_match_swift_table) {
  HostArenaStorage<CapChunkRecord, CapChunkTag> chunks(4);
  HostArenaStorage<CapDirRecord, CapDirTag> dirs(4);
  CapChunkList table = CapChunkList::empty();

  // Slot 0 = SELF
  QREQUIRE(cap_table_insert(table, chunks.arena(), dirs.arena(),
                            DomainCap{make_dom_id(0), DomainRights::all()})
               .has_value());

  // Insert handle at slot 1 (gen=1), then remove it -> Empty(next_gen=2)
  auto h1 = cap_table_insert(table, chunks.arena(), dirs.arena(),
                             MemoryCap{make_mem_id(1), MemoryRights::all()});
  QREQUIRE(h1.has_value());
  QREQUIRE(cap_table_remove(table, chunks.arena(), dirs.arena(), *h1).has_value());

  // Row 3: Empty slot already moved past handle's generation -> Revoked
  auto empty_old = cap_table_lookup(table, chunks.arena(), dirs.arena(), *h1);
  QREQUIRE(!empty_old);
  QEXPECT(empty_old.error() == SyscallError{CapError::Revoked});

  // Empty slot with future/equal gen -> BadHandle
  const HandleId future_h{h1->index, *NonZeroU32::from_raw(2u)};
  auto empty_future = cap_table_lookup(table, chunks.arena(), dirs.arena(), future_h);
  QREQUIRE(!empty_future);
  QEXPECT(empty_future.error() == SyscallError{CapError::BadHandle});

  // Re-insert at slot 1 -> Live(gen=2)
  auto h2 = cap_table_insert(table, chunks.arena(), dirs.arena(),
                             MemoryCap{make_mem_id(2), MemoryRights::all()});
  QREQUIRE(h2.has_value());
  QEXPECT(h2->index == h1->index && h2->gen.raw() == 2u);

  // Row 1a: Live slot with older handle generation -> Revoked
  auto live_old_l = cap_table_lookup(table, chunks.arena(), dirs.arena(), *h1);
  auto live_old_rm = cap_table_remove(table, chunks.arena(), dirs.arena(), *h1);
  auto live_old_res = cap_table_reserve(table, chunks.arena(), dirs.arena(), *h1,
                                        *SlotIdx<CallTag>::from_raw(0));
  QREQUIRE(!live_old_l && !live_old_rm && !live_old_res);
  QEXPECT(live_old_l.error() == SyscallError{CapError::Revoked});
  QEXPECT(live_old_rm.error() == SyscallError{CapError::Revoked});
  QEXPECT(live_old_res.error() == SyscallError{CapError::Revoked});

  // Live slot with a newer handle generation -> Revoked too (Swift `capLookupFailed`).
  const HandleId live_future{h2->index, *NonZeroU32::from_raw(3u)};
  auto live_future_l = cap_table_lookup(table, chunks.arena(), dirs.arena(), live_future);
  QREQUIRE(!live_future_l);
  QEXPECT(live_future_l.error() == SyscallError{CapError::Revoked});

  // Reserve slot 1 (gen=2) -> Reserved(gen=2)
  const auto call_idx = *SlotIdx<CallTag>::from_raw(5);
  QREQUIRE(cap_table_reserve(table, chunks.arena(), dirs.arena(), *h2, call_idx).has_value());

  // Row 1b: Reserved slot with older handle generation -> Revoked
  auto res_old = cap_table_lookup(table, chunks.arena(), dirs.arena(), *h1);
  QREQUIRE(!res_old);
  QEXPECT(res_old.error() == SyscallError{CapError::Revoked});
  auto res_future = cap_table_lookup(table, chunks.arena(), dirs.arena(),
                                     HandleId{h2->index, *NonZeroU32::from_raw(3u)});
  QREQUIRE(!res_future);
  QEXPECT(res_future.error() == SyscallError{CapError::Revoked});

  // Row 2: Reserved slot with matching handle generation -> Busy
  auto res_busy_l = cap_table_lookup(table, chunks.arena(), dirs.arena(), *h2);
  auto res_busy_rm = cap_table_remove(table, chunks.arena(), dirs.arena(), *h2);
  auto res_busy_res = cap_table_reserve(table, chunks.arena(), dirs.arena(), *h2, call_idx);
  QREQUIRE(!res_busy_l && !res_busy_rm && !res_busy_res);
  QEXPECT(res_busy_l.error() == SyscallError{StateError::Busy});
  QEXPECT(res_busy_rm.error() == SyscallError{StateError::Busy});
  QEXPECT(res_busy_res.error() == SyscallError{StateError::Busy});

  // Row 4: Retired slot -> Revoked
  auto loc = cap_slot_loc(table, dirs.arena(), h2->index);
  QREQUIRE(loc.has_value());
  auto* chunk = chunks.arena().get_idx_mut(loc->chunk);
  QREQUIRE(chunk != nullptr);
  chunk->slots[loc->offset] = CapSlotRetired{};
  auto retired_l = cap_table_lookup(table, chunks.arena(), dirs.arena(), *h2);
  QREQUIRE(!retired_l);
  QEXPECT(retired_l.error() == SyscallError{CapError::Revoked});
}

QTEST(cap_directory_scales_to_depth_3_and_protects_self) {
  // 4200 handles = 263 chunks -> radix depth 3 (> 16^2 = 256 chunks = 4096 handles)
  HostArenaStorage<CapChunkRecord, CapChunkTag> chunks(300);
  HostArenaStorage<CapDirRecord, CapDirTag> dirs(64);
  CapChunkList table = CapChunkList::empty();

  auto self_h = cap_table_insert(table, chunks.arena(), dirs.arena(),
                                 DomainCap{make_dom_id(0), DomainRights::all()});
  QREQUIRE(self_h.has_value());
  QEXPECT(*self_h == HandleId::self_handle());

  auto rm_self = cap_table_remove(table, chunks.arena(), dirs.arena(), *self_h);
  QREQUIRE(!rm_self);
  QEXPECT(rm_self.error() == SyscallError{CapError::BadHandle});

  auto res_self = cap_table_reserve(table, chunks.arena(), dirs.arena(), *self_h,
                                    *SlotIdx<CallTag>::from_raw(0));
  QREQUIRE(!res_self);
  QEXPECT(res_self.error() == SyscallError{CapError::NotTransferable});

  constexpr u32 kTotal = 4200;
  std::vector<HandleId> handles;
  handles.reserve(kTotal);
  for (u32 i = 0; i < kTotal; ++i) {
    auto h = cap_table_insert(table, chunks.arena(), dirs.arena(),
                              MemoryCap{make_mem_id(i), MemoryRights::all()});
    QREQUIRE(h.has_value());
    handles.push_back(*h);
  }
  QEXPECT(table.depth == 3);
  QEXPECT(table.chunks == 263);

  // Spot-check handles across depth 0, 1, 2, and 3 boundaries
  const qstd::Array<u32, 8> probes{0, 15, 16, 255, 256, 4095, 4096, 4199};
  for (usize p = 0; p < probes.size(); ++p) {
    const u32 idx = probes[p];
    auto c = cap_table_lookup(table, chunks.arena(), dirs.arena(), handles[idx]);
    QREQUIRE(c.has_value());
    QEXPECT(cap_object_id(*c) == make_mem_id(idx).object_id());
  }
}

QTEST(cap_directory_exhaustion_rolls_back_cleanly) {
  // 1 chunk = 16 slots. On insert #17 (chunk 1), we need 1 dir node + 1 chunk.
  // Case A: dir arena has 0 capacity -> fails cleanly without leaking chunks.
  {
    HostArenaStorage<CapChunkRecord, CapChunkTag> chunks(4);
    HostArenaStorage<CapDirRecord, CapDirTag> dirs(0);
    CapChunkList table = CapChunkList::empty();
    for (u32 i = 0; i < 16; ++i) {
      QREQUIRE(cap_table_insert(table, chunks.arena(), dirs.arena(),
                                MemoryCap{make_mem_id(i), MemoryRights::all()})
                   .has_value());
    }
    auto fail = cap_table_insert(table, chunks.arena(), dirs.arena(),
                                 MemoryCap{make_mem_id(16), MemoryRights::all()});
    QREQUIRE(!fail);
    QEXPECT(fail.error() == ResourceError::ArenaExhausted);
    QEXPECT(chunks.arena().live_count() == 1);
    QEXPECT(dirs.arena().live_count() == 0);
    QEXPECT(table.chunks == 1);
  }

  // Case B: chunk arena has capacity 1, dir arena has capacity 4 -> dir node allocated then rolled back!
  {
    HostArenaStorage<CapChunkRecord, CapChunkTag> chunks(1);
    HostArenaStorage<CapDirRecord, CapDirTag> dirs(4);
    CapChunkList table = CapChunkList::empty();
    for (u32 i = 0; i < 16; ++i) {
      QREQUIRE(cap_table_insert(table, chunks.arena(), dirs.arena(),
                                MemoryCap{make_mem_id(i), MemoryRights::all()})
                   .has_value());
    }
    auto fail = cap_table_insert(table, chunks.arena(), dirs.arena(),
                                 MemoryCap{make_mem_id(16), MemoryRights::all()});
    QREQUIRE(!fail);
    QEXPECT(fail.error() == ResourceError::ArenaExhausted);
    QEXPECT(chunks.arena().live_count() == 1);
    QEXPECT(dirs.arena().live_count() == 0);  // rolled back!
    QEXPECT(table.chunks == 1);
  }
}

QTEST(cap_slot_reserve_unreserve_commit_and_wrong_call_id) {
  HostArenaStorage<CapChunkRecord, CapChunkTag> chunks(4);
  HostArenaStorage<CapDirRecord, CapDirTag> dirs(4);
  CapChunkList table = CapChunkList::empty();

  QREQUIRE(cap_table_insert(table, chunks.arena(), dirs.arena(),
                            DomainCap{make_dom_id(0), DomainRights::all()})
               .has_value());
  auto h = cap_table_insert(table, chunks.arena(), dirs.arena(),
                            ReplyCap{make_call_id(7), ReplyRights::all()});
  QREQUIRE(h.has_value());

  const auto call_a = *SlotIdx<CallTag>::from_raw(3);
  const auto call_b = *SlotIdx<CallTag>::from_raw(4);
  QREQUIRE(cap_table_reserve(table, chunks.arena(), dirs.arena(), *h, call_a).has_value());

  // Wrong call ID must fail both unreserve and commit, leaving slot Reserved
  QEXPECT(!cap_table_unreserve(table, chunks.arena(), dirs.arena(), *h, call_b));
  QEXPECT(!cap_table_commit_reserved(table, chunks.arena(), dirs.arena(), *h, call_b).has_value());
  auto still_busy = cap_table_lookup(table, chunks.arena(), dirs.arena(), *h);
  QREQUIRE(!still_busy);
  QEXPECT(still_busy.error() == SyscallError{StateError::Busy});

  // Correct call ID unreserves cleanly
  QEXPECT(cap_table_unreserve(table, chunks.arena(), dirs.arena(), *h, call_a));
  QEXPECT(cap_table_lookup(table, chunks.arena(), dirs.arena(), *h).has_value());

  // Reserve again and commit with correct call ID
  QREQUIRE(cap_table_reserve(table, chunks.arena(), dirs.arena(), *h, call_a).has_value());
  auto committed = cap_table_commit_reserved(table, chunks.arena(), dirs.arena(), *h, call_a);
  QREQUIRE(committed.has_value());
  auto after = cap_table_lookup(table, chunks.arena(), dirs.arena(), *h);
  QREQUIRE(!after);
  QEXPECT(after.error() == SyscallError{CapError::Revoked});
}

QTEST_MAIN("quark_cap_dir_tests")

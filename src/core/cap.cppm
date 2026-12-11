// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:cap;

import quark.std;
import quark.abi;
import :arena;

export namespace quark::core {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

// ---------------------------------------------------------------------------
// 18 Per-Kind Capability Variants (Q.3: cross-kind rights confusion impossible)
// ---------------------------------------------------------------------------
struct DomainCap { GenId<DomainTag> id; DomainRights rights; constexpr bool operator==(const DomainCap&) const noexcept = default; };
struct ThreadCap { GenId<ThreadTag> id; ThreadRights rights; constexpr bool operator==(const ThreadCap&) const noexcept = default; };
struct SchedCap { GenId<SchedTag> id; SchedRights rights; constexpr bool operator==(const SchedCap&) const noexcept = default; };
struct SuspendCap { GenId<SuspendTag> id; TokenRights rights; constexpr bool operator==(const SuspendCap&) const noexcept = default; };
struct FaultCap { GenId<FaultTag> id; FaultRights rights; constexpr bool operator==(const FaultCap&) const noexcept = default; };
struct MemoryCap { GenId<MemoryTag> id; MemoryRights rights; constexpr bool operator==(const MemoryCap&) const noexcept = default; };
struct RegionCap { GenId<RegionTag> id; RegionRights rights; constexpr bool operator==(const RegionCap&) const noexcept = default; };
struct LoanCap { GenId<LoanTag> id; LoanRights rights; constexpr bool operator==(const LoanCap&) const noexcept = default; };
struct EndpointCap { GenId<EndpointTag> id; EndpointRights rights; Badge badge{Badge::none()}; constexpr bool operator==(const EndpointCap&) const noexcept = default; };
struct ReplyCap { GenId<CallTag> id; ReplyRights rights; constexpr bool operator==(const ReplyCap&) const noexcept = default; };
struct SignalCap { GenId<SignalTag> id; SignalRights rights; constexpr bool operator==(const SignalCap&) const noexcept = default; };
struct WaitSetCap { GenId<WaitSetTag> id; WaitSetRights rights; constexpr bool operator==(const WaitSetCap&) const noexcept = default; };
struct LeaseCap { GenId<LeaseTag> id; LeaseRights rights; constexpr bool operator==(const LeaseCap&) const noexcept = default; };
struct WindowCap { GenId<WindowTag> id; WindowRights rights; constexpr bool operator==(const WindowCap&) const noexcept = default; };
struct LineCap { GenId<LineTag> id; LineRights rights; constexpr bool operator==(const LineCap&) const noexcept = default; };
struct StreamCap { GenId<StreamTag> id; StreamRights rights; constexpr bool operator==(const StreamCap&) const noexcept = default; };
struct TrapCap { GenId<TrapTag> id; TrapRights rights; constexpr bool operator==(const TrapCap&) const noexcept = default; };
struct PartCap { GenId<PartTag> id; PartRights rights; constexpr bool operator==(const PartCap&) const noexcept = default; };
struct TraceCap { GenId<TraceTag> id; TraceRights rights; constexpr bool operator==(const TraceCap&) const noexcept = default; };

using Capability = qstd::Variant<
    DomainCap, ThreadCap, SchedCap, SuspendCap, FaultCap,
    MemoryCap, RegionCap, LoanCap, EndpointCap, ReplyCap,
    SignalCap, WaitSetCap, LeaseCap, WindowCap, LineCap,
    StreamCap, TrapCap, PartCap, TraceCap>;

constexpr Kind cap_kind(const Capability& cap) noexcept {
  return qstd::visit(
      qstd::Overloaded{
          [](const DomainCap&) noexcept { return Kind::Domain; },
          [](const ThreadCap&) noexcept { return Kind::Thread; },
          [](const SchedCap&) noexcept { return Kind::SchedContext; },
          [](const SuspendCap&) noexcept { return Kind::SuspendToken; },
          [](const FaultCap&) noexcept { return Kind::FaultToken; },
          [](const MemoryCap&) noexcept { return Kind::Memory; },
          [](const RegionCap&) noexcept { return Kind::Region; },
          [](const LoanCap&) noexcept { return Kind::LoanToken; },
          [](const EndpointCap&) noexcept { return Kind::Endpoint; },
          [](const ReplyCap&) noexcept { return Kind::ReplyToken; },
          [](const SignalCap&) noexcept { return Kind::Signal; },
          [](const WaitSetCap&) noexcept { return Kind::WaitSet; },
          [](const LeaseCap&) noexcept { return Kind::Lease; },
          [](const WindowCap&) noexcept { return Kind::Window; },
          [](const LineCap&) noexcept { return Kind::Line; },
          [](const StreamCap&) noexcept { return Kind::Stream; },
          [](const TrapCap&) noexcept { return Kind::Trap; },
          [](const PartCap&) noexcept { return Kind::Part; },
          [](const TraceCap&) noexcept { return Kind::Trace; },
      },
      cap);
}

constexpr u16 cap_rights_bits(const Capability& cap) noexcept {
  return qstd::visit([](const auto& c) noexcept { return c.rights.bits; }, cap);
}

constexpr Badge cap_badge(const Capability& cap) noexcept {
  if (const auto* ep = cap.get_if<EndpointCap>()) {
    return ep->badge;
  }
  return Badge::none();
}

constexpr u64 cap_object_id(const Capability& cap) noexcept {
  return qstd::visit([](const auto& c) noexcept { return c.id.object_id(); }, cap);
}

constexpr bool cap_can_copy(const Capability& cap) noexcept {
  return qstd::visit(
      qstd::Overloaded{
          [](const DomainCap& c) noexcept { return c.rights.contains(DomainRight::Copy); },
          [](const ThreadCap& c) noexcept { return c.rights.contains(ThreadRight::Copy); },
          [](const SchedCap& c) noexcept { return c.rights.contains(SchedRight::Copy); },
          [](const MemoryCap& c) noexcept { return c.rights.contains(MemoryRight::Copy); },
          [](const RegionCap& c) noexcept { return c.rights.contains(RegionRight::Copy); },
          [](const EndpointCap& c) noexcept { return c.rights.contains(EndpointRight::Copy); },
          [](const SignalCap& c) noexcept { return c.rights.contains(SignalRight::Copy); },
          [](const WaitSetCap& c) noexcept { return c.rights.contains(WaitSetRight::Copy); },
          [](const LeaseCap& c) noexcept { return c.rights.contains(LeaseRight::Copy); },
          [](const WindowCap& c) noexcept { return c.rights.contains(WindowRight::Copy); },
          [](const LineCap& c) noexcept { return c.rights.contains(LineRight::Copy); },
          [](const StreamCap& c) noexcept { return c.rights.contains(StreamRight::Copy); },
          [](const TrapCap& c) noexcept { return c.rights.contains(TrapRight::Copy); },
          [](const TraceCap& c) noexcept { return c.rights.contains(TraceRight::Copy); },
          // Affine protocol tokens are never copyable (Q.4)
          [](const SuspendCap&) noexcept { return false; },
          [](const FaultCap&) noexcept { return false; },
          [](const LoanCap&) noexcept { return false; },
          [](const ReplyCap&) noexcept { return false; },
          [](const PartCap&) noexcept { return false; },
      },
      cap);
}

constexpr bool cap_can_transfer(const Capability& cap) noexcept {
  return qstd::visit(
      qstd::Overloaded{
          [](const SuspendCap& c) noexcept { return c.rights.contains(TokenRight::Transfer); },
          [](const FaultCap& c) noexcept { return c.rights.contains(FaultRight::Transfer); },
          [](const LoanCap& c) noexcept { return c.rights.contains(LoanRight::Transfer); },
          [](const ReplyCap& c) noexcept { return c.rights.contains(ReplyRight::Transfer); },
          [](const PartCap& c) noexcept { return c.rights.contains(PartRight::Transfer); },
          [&](const auto&) noexcept { return cap_can_copy(cap); },
      },
      cap);
}

constexpr qstd::Optional<Capability> cap_attenuate_bits(const Capability& cap, u16 mask) noexcept {
  if ((mask & static_cast<u16>(~all_rights_bits(cap_kind(cap)))) != 0) {
    return qstd::nullopt;
  }
  return qstd::visit(
      qstd::Overloaded{
          [mask](const DomainCap& c) noexcept -> Capability { return DomainCap{c.id, DomainRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const ThreadCap& c) noexcept -> Capability { return ThreadCap{c.id, ThreadRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const SchedCap& c) noexcept -> Capability { return SchedCap{c.id, SchedRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const SuspendCap& c) noexcept -> Capability { return SuspendCap{c.id, TokenRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const FaultCap& c) noexcept -> Capability { return FaultCap{c.id, FaultRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const MemoryCap& c) noexcept -> Capability { return MemoryCap{c.id, MemoryRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const RegionCap& c) noexcept -> Capability { return RegionCap{c.id, RegionRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const LoanCap& c) noexcept -> Capability { return LoanCap{c.id, LoanRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const EndpointCap& c) noexcept -> Capability { return EndpointCap{c.id, EndpointRights(static_cast<u16>(c.rights.bits & mask)), c.badge}; },
          [mask](const ReplyCap& c) noexcept -> Capability { return ReplyCap{c.id, ReplyRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const SignalCap& c) noexcept -> Capability { return SignalCap{c.id, SignalRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const WaitSetCap& c) noexcept -> Capability { return WaitSetCap{c.id, WaitSetRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const LeaseCap& c) noexcept -> Capability { return LeaseCap{c.id, LeaseRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const WindowCap& c) noexcept -> Capability { return WindowCap{c.id, WindowRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const LineCap& c) noexcept -> Capability { return LineCap{c.id, LineRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const StreamCap& c) noexcept -> Capability { return StreamCap{c.id, StreamRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const TrapCap& c) noexcept -> Capability { return TrapCap{c.id, TrapRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const PartCap& c) noexcept -> Capability { return PartCap{c.id, PartRights(static_cast<u16>(c.rights.bits & mask))}; },
          [mask](const TraceCap& c) noexcept -> Capability { return TraceCap{c.id, TraceRights(static_cast<u16>(c.rights.bits & mask))}; },
      },
      cap);
}

constexpr qstd::Expected<Capability, CapError> cap_attenuate(
    const Capability& cap, RightsMask mask) noexcept {
  if (mask.kind != static_cast<u8>(cap_kind(cap))) {
    return qstd::Unexpected{CapError::KindMismatch};
  }
  auto out = cap_attenuate_bits(cap, mask.bits);
  if (!out) {
    return qstd::Unexpected{CapError::InsufficientRights};
  }
  return *out;
}

// ---------------------------------------------------------------------------
// Two-level (16-ary radix) Capability Directory
// ---------------------------------------------------------------------------
struct CapSlotEmpty {
  Gen<CapSlotTag> next_gen;
  qstd::Optional<SlotIdx<CapSlotTag>> next_free;
  constexpr bool operator==(const CapSlotEmpty&) const noexcept = default;
};
struct CapSlotLive {
  Gen<CapSlotTag> gen;
  Capability cap;
  constexpr bool operator==(const CapSlotLive&) const noexcept = default;
};
struct CapSlotReserved {
  Gen<CapSlotTag> gen;
  Capability cap;
  SlotIdx<CallTag> call;
  constexpr bool operator==(const CapSlotReserved&) const noexcept = default;
};
struct CapSlotRetired {
  constexpr bool operator==(const CapSlotRetired&) const noexcept = default;
};

using CapSlot = qstd::Variant<CapSlotRetired, CapSlotEmpty, CapSlotLive, CapSlotReserved>;

inline constexpr usize kCapChunkSlots = 16;
inline constexpr usize kCapDirFanout = 16;

struct CapChunkRecord {
  qstd::Optional<SlotIdx<CapChunkTag>> next{};
  qstd::Array<CapSlot, kCapChunkSlots> slots{};

  constexpr bool operator==(const CapChunkRecord&) const noexcept = default;
};

struct CapChunkInitResult {
  CapChunkRecord chunk;
  qstd::Optional<SlotIdx<CapSlotTag>> free_head;
};

constexpr CapChunkInitResult make_empty_cap_chunk(
    u32 base_index, qstd::Optional<SlotIdx<CapSlotTag>> next_free_after) noexcept {
  CapChunkRecord rec{};
  auto head = next_free_after;
  usize i = kCapChunkSlots;
  while (i > 0) {
    --i;
    const u32 global_idx = base_index + static_cast<u32>(i);
    if (auto slot_idx = SlotIdx<CapSlotTag>::from_raw(global_idx)) {
      rec.slots[i] = CapSlotEmpty{Gen<CapSlotTag>::initial(), head};
      head = *slot_idx;
    }
  }
  return CapChunkInitResult{rec, head};
}

struct CapDirRecord {
  qstd::Array<qstd::Optional<SlotIdx<CapDirTag>>, kCapDirFanout> kids{};
  qstd::Optional<SlotIdx<CapDirTag>> next{};

  static constexpr CapDirRecord empty() noexcept { return CapDirRecord{}; }
  constexpr bool operator==(const CapDirRecord&) const noexcept = default;
};

constexpr SlotIdx<CapDirTag> chunk_kid(SlotIdx<CapChunkTag> c) noexcept {
  return *SlotIdx<CapDirTag>::from_raw(c.raw());
}

constexpr SlotIdx<CapChunkTag> kid_chunk(SlotIdx<CapDirTag> k) noexcept {
  return *SlotIdx<CapChunkTag>::from_raw(k.raw());
}

struct CapChunkList {
  qstd::Optional<SlotIdx<CapChunkTag>> head{};
  qstd::Optional<SlotIdx<CapChunkTag>> tail{};
  qstd::Optional<SlotIdx<CapSlotTag>> free{};
  u16 chunks{0};
  qstd::Optional<SlotIdx<CapDirTag>> root{};
  u8 depth{0};
  qstd::Optional<SlotIdx<CapDirTag>> dirs{};

  static constexpr CapChunkList empty() noexcept { return CapChunkList{}; }
  constexpr bool operator==(const CapChunkList&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Standalone CapDirectory operations over (CapChunkList, chunks arena, dirs arena)
// ---------------------------------------------------------------------------
struct CapSlotLoc {
  SlotIdx<CapChunkTag> chunk;
  usize offset;
  constexpr bool operator==(const CapSlotLoc&) const noexcept = default;
};

constexpr qstd::Optional<SlotIdx<CapChunkTag>> cap_chunk_of(
    const CapChunkList& table,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    usize n) noexcept {
  if (n >= static_cast<usize>(table.chunks) || !table.root) {
    return qstd::nullopt;
  }
  SlotIdx<CapDirTag> node = *table.root;
  if (table.depth > 0) {
    usize level = static_cast<usize>(table.depth);
    while (level >= 1) {
      const usize slot = (n >> (4u * (level - 1u))) & (kCapDirFanout - 1u);
      const auto* rec = dirs.get_idx(node);
      if (rec == nullptr || !rec->kids[slot]) {
        return qstd::nullopt;
      }
      node = *rec->kids[slot];
      --level;
    }
  }
  return kid_chunk(node);
}

constexpr qstd::Optional<CapSlotLoc> cap_slot_loc(
    const CapChunkList& table,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    u32 index) noexcept {
  const usize chunk_num = static_cast<usize>(index) / kCapChunkSlots;
  const usize offset = static_cast<usize>(index) % kCapChunkSlots;
  auto chunk = cap_chunk_of(table, dirs, chunk_num);
  if (!chunk) {
    return qstd::nullopt;
  }
  return CapSlotLoc{*chunk, offset};
}

constexpr usize cap_dirs_needed(
    const CapChunkList& table,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    usize n) noexcept {
  if (table.chunks == 0) {
    return 0;
  }
  const usize depth = static_cast<usize>(table.depth);
  if (n == (usize{1} << (4u * depth))) {
    return depth + 1u;
  }
  if (!table.root) {
    return 0;
  }
  SlotIdx<CapDirTag> node = *table.root;
  if (depth >= 2) {
    usize level = depth;
    while (level >= 2) {
      const usize slot = (n >> (4u * (level - 1u))) & (kCapDirFanout - 1u);
      const auto* rec = dirs.get_idx(node);
      if (rec != nullptr && rec->kids[slot]) {
        node = *rec->kids[slot];
      } else {
        return level - 1u;
      }
      --level;
    }
  }
  return 0;
}

constexpr void cap_dir_insert(
    CapChunkList& table,
    Arena<CapDirRecord, CapDirTag>& dirs,
    usize n,
    SlotIdx<CapChunkTag> chunk,
    const qstd::Array<qstd::Optional<SlotIdx<CapDirTag>>, 8>& fresh) noexcept {
  usize fresh_pos = 0;
  auto take_fresh = [&]() noexcept -> qstd::Optional<SlotIdx<CapDirTag>> {
    while (fresh_pos < 8) {
      auto cand = fresh[fresh_pos++];
      if (cand) {
        if (auto* rec = dirs.get_idx_mut(*cand)) {
          *rec = CapDirRecord::empty();
          rec->next = table.dirs;
        }
        table.dirs = *cand;
        return cand;
      }
    }
    return qstd::nullopt;
  };

  if (table.chunks == 0) {
    table.root = chunk_kid(chunk);
    table.depth = 0;
    return;
  }
  if (n == (usize{1} << (4u * static_cast<usize>(table.depth)))) {
    auto d = take_fresh();
    if (!d) {
      return;
    }
    if (table.root) {
      if (auto* rec = dirs.get_idx_mut(*d)) {
        rec->kids[0] = *table.root;
      }
    }
    table.root = *d;
    ++table.depth;
  }
  if (!table.root) {
    return;
  }
  SlotIdx<CapDirTag> node = *table.root;
  usize level = static_cast<usize>(table.depth);
  while (level >= 1) {
    const usize slot = (n >> (4u * (level - 1u))) & (kCapDirFanout - 1u);
    if (level == 1) {
      if (auto* rec = dirs.get_idx_mut(node)) {
        rec->kids[slot] = chunk_kid(chunk);
      }
      return;
    }
    const auto* existing = dirs.get_idx(node);
    if (existing != nullptr && existing->kids[slot]) {
      node = *existing->kids[slot];
    } else {
      auto d = take_fresh();
      if (!d) {
        return;
      }
      if (auto* rec = dirs.get_idx_mut(node)) {
        rec->kids[slot] = *d;
      }
      node = *d;
    }
    --level;
  }
}

/// Inserts `cap` into `table`, growing chunks & radix directory nodes as needed.
constexpr qstd::Expected<HandleId, ResourceError> cap_table_insert(
    CapChunkList& table,
    Arena<CapChunkRecord, CapChunkTag>& chunks,
    Arena<CapDirRecord, CapDirTag>& dirs,
    Capability cap) noexcept {
  if (!table.free) {
    if (table.chunks == 0xFFFFu) {
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    const usize n = static_cast<usize>(table.chunks);
    const u32 base_index = static_cast<u32>(table.chunks) * static_cast<u32>(kCapChunkSlots);
    auto [chunk_rec, new_free] = make_empty_cap_chunk(base_index, qstd::nullopt);
    qstd::Array<qstd::Optional<SlotIdx<CapDirTag>>, 8> fresh{};
    const usize needed = qstd::min_val(cap_dirs_needed(table, dirs, n), usize{8});
    for (usize k = 0; k < needed; ++k) {
      auto d = dirs.alloc(CapDirRecord::empty());
      if (!d) {
        for (usize j = 0; j < k; ++j) {
          if (fresh[j]) {
            dirs.release(*fresh[j]);
          }
        }
        return qstd::Unexpected{d.error()};
      }
      fresh[k] = d->idx;
    }
    auto new_chunk = chunks.alloc(chunk_rec);
    if (!new_chunk) {
      for (usize j = 0; j < needed; ++j) {
        if (fresh[j]) {
          dirs.release(*fresh[j]);
        }
      }
      return qstd::Unexpected{new_chunk.error()};
    }
    if (table.tail) {
      if (auto* t = chunks.get_idx_mut(*table.tail)) {
        t->next = new_chunk->idx;
      }
    }
    cap_dir_insert(table, dirs, n, new_chunk->idx, fresh);
    if (!table.head) {
      table.head = new_chunk->idx;
    }
    table.tail = new_chunk->idx;
    table.free = new_free;
    ++table.chunks;
  }

  const SlotIdx<CapSlotTag> slot_idx = *table.free;
  auto loc = cap_slot_loc(table, dirs, slot_idx.raw());
  if (!loc) {
    return qstd::Unexpected{ResourceError::ArenaExhausted};
  }
  auto* chunk = chunks.get_idx_mut(loc->chunk);
  if (chunk == nullptr) {
    return qstd::Unexpected{ResourceError::ArenaExhausted};
  }
  const auto* emp = chunk->slots[loc->offset].get_if<CapSlotEmpty>();
  if (emp == nullptr) {
    return qstd::Unexpected{ResourceError::ArenaExhausted};
  }
  const Gen<CapSlotTag> gen = emp->next_gen;
  table.free = emp->next_free;
  chunk->slots[loc->offset] = CapSlotLive{gen, cap};
  return HandleId{slot_idx.raw(), gen.raw_value};
}

namespace detail {

/// Shared slot-resolution helper matching Swift QuarkCore's exact status semantics:
///   - Live/Reserved with older handle gen -> CapError::Revoked
///   - Reserved with matching gen          -> StateError::Busy
///   - Empty with next_gen > h.gen         -> CapError::Revoked
///   - Retired                             -> CapError::Revoked
///   - Otherwise (unallocated / future gen)-> CapError::BadHandle
constexpr qstd::Expected<const CapSlotLive*, SyscallError> resolve_live_slot(
    const CapSlot& slot, HandleId h) noexcept {
  if (const auto* live = slot.get_if<CapSlotLive>()) {
    if (live->gen.raw_value == h.gen) {
      return live;
    }
    // Swift `capLookupFailed`: any other generation on a live slot is REVOKED.
    return qstd::Unexpected{SyscallError{CapError::Revoked}};
  }
  if (const auto* res = slot.get_if<CapSlotReserved>()) {
    if (res->gen.raw_value == h.gen) {
      return qstd::Unexpected{SyscallError{StateError::Busy}};
    }
    return qstd::Unexpected{SyscallError{CapError::Revoked}};
  }
  if (const auto* emp = slot.get_if<CapSlotEmpty>()) {
    if (h.gen < emp->next_gen.raw_value) {
      return qstd::Unexpected{SyscallError{CapError::Revoked}};
    }
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  // CapSlotRetired
  return qstd::Unexpected{SyscallError{CapError::Revoked}};
}

}  // namespace detail

constexpr qstd::Expected<Capability, SyscallError> cap_table_lookup(
    const CapChunkList& table,
    const Arena<CapChunkRecord, CapChunkTag>& chunks,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    HandleId h) noexcept {
  auto loc = cap_slot_loc(table, dirs, h.index);
  if (!loc) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  const auto* chunk = chunks.get_idx(loc->chunk);
  if (chunk == nullptr) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  auto live = detail::resolve_live_slot(chunk->slots[loc->offset], h);
  if (!live) {
    return qstd::Unexpected{live.error()};
  }
  return (*live)->cap;
}

/// Removes a live handle (rejecting slot 0 `SELF` removal) and returns its Capability.
constexpr qstd::Expected<Capability, SyscallError> cap_table_remove(
    CapChunkList& table,
    Arena<CapChunkRecord, CapChunkTag>& chunks,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    HandleId h) noexcept {
  if (h == HandleId::self_handle()) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  auto loc = cap_slot_loc(table, dirs, h.index);
  if (!loc) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  auto* chunk = chunks.get_idx_mut(loc->chunk);
  if (chunk == nullptr) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  auto live = detail::resolve_live_slot(chunk->slots[loc->offset], h);
  if (!live) {
    return qstd::Unexpected{live.error()};
  }
  const Capability removed = (*live)->cap;
  const Gen<CapSlotTag> gen = (*live)->gen;
  if (auto next_gen = gen.next()) {
    chunk->slots[loc->offset] = CapSlotEmpty{*next_gen, table.free};
    table.free = *SlotIdx<CapSlotTag>::from_raw(h.index);
  } else {
    chunk->slots[loc->offset] = CapSlotRetired{};
  }
  return removed;
}

/// Reserves a live handle for an in-flight IPC move (`Live -> Reserved`).
constexpr qstd::Expected<Capability, SyscallError> cap_table_reserve(
    const CapChunkList& table,
    Arena<CapChunkRecord, CapChunkTag>& chunks,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    HandleId h,
    SlotIdx<CallTag> call) noexcept {
  if (h == HandleId::self_handle()) {
    return qstd::Unexpected{SyscallError{CapError::NotTransferable}};
  }
  auto loc = cap_slot_loc(table, dirs, h.index);
  if (!loc) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  auto* chunk = chunks.get_idx_mut(loc->chunk);
  if (chunk == nullptr) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  auto live = detail::resolve_live_slot(chunk->slots[loc->offset], h);
  if (!live) {
    return qstd::Unexpected{live.error()};
  }
  if (!cap_can_transfer((*live)->cap)) {
    return qstd::Unexpected{SyscallError{CapError::NotTransferable}};
  }
  const Capability cap = (*live)->cap;
  const Gen<CapSlotTag> gen = (*live)->gen;
  chunk->slots[loc->offset] = CapSlotReserved{gen, cap, call};
  return cap;
}

/// Peeks a reserved handle's Capability without mutating the slot.
constexpr qstd::Optional<Capability> cap_table_peek_reserved(
    const CapChunkList& table,
    const Arena<CapChunkRecord, CapChunkTag>& chunks,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    HandleId h,
    SlotIdx<CallTag> call) noexcept {
  auto loc = cap_slot_loc(table, dirs, h.index);
  if (!loc) return qstd::nullopt;
  const auto* chunk = chunks.get_idx(loc->chunk);
  if (chunk == nullptr) return qstd::nullopt;
  const auto* res = chunk->slots[loc->offset].get_if<CapSlotReserved>();
  if (res == nullptr || res->gen.raw_value != h.gen || res->call != call) {
    return qstd::nullopt;
  }
  return res->cap;
}

/// Restores a reserved handle on IPC call failure/peer death (`Reserved -> Live`).
constexpr bool cap_table_unreserve(
    const CapChunkList& table,
    Arena<CapChunkRecord, CapChunkTag>& chunks,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    HandleId h,
    SlotIdx<CallTag> call) noexcept {
  auto loc = cap_slot_loc(table, dirs, h.index);
  if (!loc) {
    return false;
  }
  auto* chunk = chunks.get_idx_mut(loc->chunk);
  if (chunk == nullptr) {
    return false;
  }
  const auto* res = chunk->slots[loc->offset].get_if<CapSlotReserved>();
  if (res == nullptr || res->gen.raw_value != h.gen || res->call != call) {
    return false;
  }
  chunk->slots[loc->offset] = CapSlotLive{res->gen, res->cap};
  return true;
}

/// Commits a reserved handle transfer at `ipc_recv` (`Reserved -> Empty/Retired`).
constexpr qstd::Optional<Capability> cap_table_commit_reserved(
    CapChunkList& table,
    Arena<CapChunkRecord, CapChunkTag>& chunks,
    const Arena<CapDirRecord, CapDirTag>& dirs,
    HandleId h,
    SlotIdx<CallTag> call) noexcept {
  auto loc = cap_slot_loc(table, dirs, h.index);
  if (!loc) {
    return qstd::nullopt;
  }
  auto* chunk = chunks.get_idx_mut(loc->chunk);
  if (chunk == nullptr) {
    return qstd::nullopt;
  }
  const auto* res = chunk->slots[loc->offset].get_if<CapSlotReserved>();
  if (res == nullptr || res->gen.raw_value != h.gen || res->call != call) {
    return qstd::nullopt;
  }
  const Capability cap = res->cap;
  if (auto next_gen = res->gen.next()) {
    chunk->slots[loc->offset] = CapSlotEmpty{*next_gen, table.free};
    table.free = *SlotIdx<CapSlotTag>::from_raw(h.index);
  } else {
    chunk->slots[loc->offset] = CapSlotRetired{};
  }
  return cap;
}

}  // namespace quark::core

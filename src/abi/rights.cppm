// SPDX-License-Identifier: BSD-2-Clause
export module quark.abi:rights;

import quark.std;

export namespace quark::abi {

using qstd::u8;
using qstd::u16;

/// Wire capability kind tags (`0x00`..=`0x11`).
enum class Kind : u8 {
  Domain = 0x00,
  Thread = 0x01,
  SchedContext = 0x02,
  SuspendToken = 0x03,
  FaultToken = 0x04,
  Memory = 0x05,
  Region = 0x06,
  LoanToken = 0x07,
  Endpoint = 0x08,
  ReplyToken = 0x09,
  Signal = 0x0A,
  WaitSet = 0x0B,
  Lease = 0x0C,
  Window = 0x0D,
  Line = 0x0E,
  Stream = 0x0F,
  Trap = 0x10,
  Part = 0x11,
  Trace = 0x12,
};

/// Kind-scoped rights bitset parameterized by a per-kind flag enum and valid bitmask.
template <qstd::BitFlagEnum FlagEnum, u16 AllMask>
struct RightsSet {
  static constexpr u16 kAllMask = AllMask;

  u16 bits{0};

  constexpr RightsSet() noexcept = default;
  constexpr RightsSet(FlagEnum flag) noexcept : bits(static_cast<u16>(flag)) {}
  constexpr explicit RightsSet(u16 raw) noexcept : bits(raw) {}

  static constexpr RightsSet empty() noexcept { return RightsSet(u16{0}); }
  static constexpr RightsSet all() noexcept { return RightsSet(AllMask); }

  static constexpr qstd::Optional<RightsSet> from_bits(u16 raw) noexcept {
    if ((raw & static_cast<u16>(~AllMask)) == 0) {
      return RightsSet(raw);
    }
    return qstd::nullopt;
  }

  constexpr RightsSet intersect(RightsSet other) const noexcept {
    return RightsSet(static_cast<u16>(bits & other.bits));
  }
  constexpr RightsSet union_with(RightsSet other) const noexcept {
    return RightsSet(static_cast<u16>(bits | other.bits));
  }
  constexpr bool contains(RightsSet other) const noexcept {
    return (bits & other.bits) == other.bits;
  }
  constexpr RightsSet without(RightsSet other) const noexcept {
    return RightsSet(static_cast<u16>(bits & static_cast<u16>(~other.bits)));
  }

  constexpr RightsSet operator|(RightsSet rhs) const noexcept { return union_with(rhs); }
  constexpr RightsSet operator&(RightsSet rhs) const noexcept { return intersect(rhs); }
  constexpr bool operator==(const RightsSet&) const noexcept = default;
};

enum class DomainRight : u16 {
  Copy = 1u << 0,
  Kill = 1u << 1,
  Map = 1u << 2,
  Thread = 1u << 3,
  FaultBind = 1u << 4,
  Watch = 1u << 5,
  Policy = 1u << 6,
  Install = 1u << 7,
  Debug = 1u << 8,
};
using DomainRights = RightsSet<DomainRight, 0x01FF>;

enum class ThreadRight : u16 {
  Copy = 1u << 0,
  Start = 1u << 1,
  Suspend = 1u << 2,
  StateRead = 1u << 3,
  StateWrite = 1u << 4,
  SchedBind = 1u << 5,
  FaultBind = 1u << 6,
  Debug = 1u << 7,
};
using ThreadRights = RightsSet<ThreadRight, 0x00FF>;

enum class SchedRight : u16 {
  Copy = 1u << 0,
  Bind = 1u << 1,
  Configure = 1u << 2,
  Derive = 1u << 3,
  Info = 1u << 4,
  Destroy = 1u << 5,
};
using SchedRights = RightsSet<SchedRight, 0x003F>;

enum class TokenRight : u16 {
  Transfer = 1u << 0,
};
using TokenRights = RightsSet<TokenRight, 0x0001>;

enum class FaultRight : u16 {
  Transfer = 1u << 0,
  Resolve = 1u << 1,
};
using FaultRights = RightsSet<FaultRight, 0x0003>;

enum class MemoryRight : u16 {
  Copy = 1u << 0,
  Read = 1u << 1,
  Write = 1u << 2,
  Exec = 1u << 3,
  Clone = 1u << 4,
  Dma = 1u << 5,
  Destroy = 1u << 6,
};
using MemoryRights = RightsSet<MemoryRight, 0x007F>;

enum class RegionRight : u16 {
  Copy = 1u << 0,
  MapRo = 1u << 1,
  MapRw = 1u << 2,
  MapRx = 1u << 3,
  Subregion = 1u << 4,
  Destroy = 1u << 5,
};
using RegionRights = RightsSet<RegionRight, 0x003F>;

enum class LoanRight : u16 {
  Transfer = 1u << 0,
  Detach = 1u << 1,
};
using LoanRights = RightsSet<LoanRight, 0x0003>;

enum class EndpointRight : u16 {
  Copy = 1u << 0,
  Call = 1u << 1,
  Recv = 1u << 2,
  Watch = 1u << 3,
  Destroy = 1u << 4,
};
using EndpointRights = RightsSet<EndpointRight, 0x001F>;

/// Affine one-shot reply token: intentionally has no Copy right.
enum class ReplyRight : u16 {
  Transfer = 1u << 0,
  Reply = 1u << 1,
};
using ReplyRights = RightsSet<ReplyRight, 0x0003>;

enum class SignalRight : u16 {
  Copy = 1u << 0,
  Raise = 1u << 1,
  Watch = 1u << 2,
  Destroy = 1u << 3,
};
using SignalRights = RightsSet<SignalRight, 0x000F>;

enum class WaitSetRight : u16 {
  Copy = 1u << 0,
  WatchCtl = 1u << 1,
  Wait = 1u << 2,
  Destroy = 1u << 3,
};
using WaitSetRights = RightsSet<WaitSetRight, 0x000F>;

enum class LeaseRight : u16 {
  Copy = 1u << 0,
  Hold = 1u << 1,
  Manage = 1u << 2,
  Watch = 1u << 3,
  MintChild = 1u << 4,
  MintPart = 1u << 5,
  Mmio = 1u << 6,
  Irq = 1u << 7,
  Dma = 1u << 8,
  Trap = 1u << 9,
};
using LeaseRights = RightsSet<LeaseRight, 0x03FF>;

enum class WindowRight : u16 {
  Copy = 1u << 0,
  MapRo = 1u << 1,
  MapRw = 1u << 2,
};
using WindowRights = RightsSet<WindowRight, 0x0007>;

enum class LineRight : u16 {
  Copy = 1u << 0,
  Ack = 1u << 1,
  Watch = 1u << 2,
};
using LineRights = RightsSet<LineRight, 0x0007>;

enum class StreamRight : u16 {
  Copy = 1u << 0,
  DmaAttach = 1u << 1,
  Watch = 1u << 2,
  ReleaseQ = 1u << 3,
};
using StreamRights = RightsSet<StreamRight, 0x000F>;

enum class TrapRight : u16 {
  Copy = 1u << 0,
  Read = 1u << 1,
  Write = 1u << 2,
};
using TrapRights = RightsSet<TrapRight, 0x0007>;

enum class PartRight : u16 {
  Transfer = 1u << 0,
  Claim = 1u << 1,
};
using PartRights = RightsSet<PartRight, 0x0003>;

enum class TraceRight : u16 {
  Copy = 1u << 0,
  Read = 1u << 1,
  Control = 1u << 2,
  Watch = 1u << 3,
};
using TraceRights = RightsSet<TraceRight, 0x000F>;

constexpr u16 all_rights_bits(Kind kind) noexcept {
  switch (kind) {
    case Kind::Domain: return DomainRights::kAllMask;
    case Kind::Thread: return ThreadRights::kAllMask;
    case Kind::SchedContext: return SchedRights::kAllMask;
    case Kind::SuspendToken: return TokenRights::kAllMask;
    case Kind::FaultToken: return FaultRights::kAllMask;
    case Kind::Memory: return MemoryRights::kAllMask;
    case Kind::Region: return RegionRights::kAllMask;
    case Kind::LoanToken: return LoanRights::kAllMask;
    case Kind::Endpoint: return EndpointRights::kAllMask;
    case Kind::ReplyToken: return ReplyRights::kAllMask;
    case Kind::Signal: return SignalRights::kAllMask;
    case Kind::WaitSet: return WaitSetRights::kAllMask;
    case Kind::Lease: return LeaseRights::kAllMask;
    case Kind::Window: return WindowRights::kAllMask;
    case Kind::Line: return LineRights::kAllMask;
    case Kind::Stream: return StreamRights::kAllMask;
    case Kind::Trap: return TrapRights::kAllMask;
    case Kind::Part: return PartRights::kAllMask;
    case Kind::Trace: return TraceRights::kAllMask;
  }
}

struct RightsMask {
  u8 kind{0};
  u16 bits{0};
  constexpr bool operator==(const RightsMask&) const noexcept = default;
};

}  // namespace quark::abi

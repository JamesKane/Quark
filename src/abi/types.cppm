// SPDX-License-Identifier: BSD-2-Clause
export module quark.abi:types;

import quark.std;

export namespace quark::abi {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;

// ---------------------------------------------------------------------------
// NonZero integer wrappers
// ---------------------------------------------------------------------------
template <typename T>
struct NonZero {
  static constexpr qstd::Optional<NonZero> from_raw(T raw) noexcept {
    if (raw == 0) {
      return qstd::nullopt;
    }
    return NonZero(raw);
  }

  static consteval NonZero const_unchecked(T raw) noexcept {
    if (raw == 0) {
      __builtin_trap();
    }
    return NonZero(raw);
  }

  constexpr qstd::Optional<NonZero> checked_add(T rhs) const noexcept {
    T sum = 0;
    if (qstd::add_overflow(raw_, rhs, sum) || sum == 0) {
      return qstd::nullopt;
    }
    return NonZero(sum);
  }

  constexpr T raw() const noexcept { return raw_; }
  constexpr bool operator==(const NonZero&) const noexcept = default;
  constexpr bool operator<(const NonZero& o) const noexcept { return raw_ < o.raw_; }
  constexpr bool operator<=(const NonZero& o) const noexcept { return raw_ <= o.raw_; }
  constexpr bool operator>(const NonZero& o) const noexcept { return raw_ > o.raw_; }
  constexpr bool operator>=(const NonZero& o) const noexcept { return raw_ >= o.raw_; }

 private:
  constexpr explicit NonZero(T v) noexcept : raw_(v) {}
  T raw_;
};

using NonZeroU8 = NonZero<u8>;
using NonZeroU16 = NonZero<u16>;
using NonZeroU32 = NonZero<u32>;
using NonZeroU64 = NonZero<u64>;

inline constexpr NonZeroU32 kNonZeroU32Min = NonZeroU32::const_unchecked(1u);

// ---------------------------------------------------------------------------
// Generational Arena Identifiers (phantom-tagged)
// ---------------------------------------------------------------------------
struct NonMaxU32 {
  static constexpr u32 kMax = 0xFFFF'FFFEu;

  static constexpr qstd::Optional<NonMaxU32> from_raw(u32 v) noexcept {
    if (v == 0xFFFF'FFFFu) {
      return qstd::nullopt;
    }
    return NonMaxU32(v);
  }

  static consteval NonMaxU32 const_unchecked(u32 v) noexcept {
    if (v == 0xFFFF'FFFFu) {
      __builtin_trap();
    }
    return NonMaxU32(v);
  }

  constexpr u32 raw() const noexcept { return raw_; }
  constexpr bool operator==(const NonMaxU32&) const noexcept = default;
  constexpr bool operator<(const NonMaxU32& o) const noexcept { return raw_ < o.raw_; }
  constexpr bool operator<=(const NonMaxU32& o) const noexcept { return raw_ <= o.raw_; }
  constexpr bool operator>(const NonMaxU32& o) const noexcept { return raw_ > o.raw_; }
  constexpr bool operator>=(const NonMaxU32& o) const noexcept { return raw_ >= o.raw_; }

 private:
  constexpr explicit NonMaxU32(u32 v) noexcept : raw_(v) {}
  u32 raw_;
};

template <typename Tag>
struct SlotIdx {
  NonMaxU32 raw_value;

  static constexpr qstd::Optional<SlotIdx> from_raw(u32 idx) noexcept {
    auto nm = NonMaxU32::from_raw(idx);
    if (!nm) {
      return qstd::nullopt;
    }
    return SlotIdx{*nm};
  }

  constexpr usize index() const noexcept { return static_cast<usize>(raw_value.raw()); }
  constexpr u32 raw() const noexcept { return raw_value.raw(); }
  constexpr bool operator==(const SlotIdx&) const noexcept = default;
  constexpr bool operator<(const SlotIdx& o) const noexcept { return raw_value < o.raw_value; }
  constexpr bool operator<=(const SlotIdx& o) const noexcept { return raw_value <= o.raw_value; }
  constexpr bool operator>(const SlotIdx& o) const noexcept { return raw_value > o.raw_value; }
  constexpr bool operator>=(const SlotIdx& o) const noexcept { return raw_value >= o.raw_value; }
};

template <typename Tag>
struct Gen {
  NonZeroU32 raw_value;

  static constexpr Gen initial() noexcept { return Gen{kNonZeroU32Min}; }

  constexpr qstd::Optional<Gen> next() const noexcept {
    auto n = raw_value.checked_add(1u);
    if (!n) {
      return qstd::nullopt;
    }
    return Gen{*n};
  }

  constexpr u32 raw() const noexcept { return raw_value.raw(); }
  constexpr bool operator==(const Gen&) const noexcept = default;
};

template <typename Tag>
struct GenId {
  SlotIdx<Tag> idx;
  Gen<Tag> gen;

  constexpr u64 object_id() const noexcept {
    return static_cast<u64>(idx.raw()) | (static_cast<u64>(gen.raw()) << 32u);
  }

  constexpr bool operator==(const GenId&) const noexcept = default;
};

// Object & internal record phantom tags
struct DomainTag {};
struct ThreadTag {};
struct SchedTag {};
struct SuspendTag {};
struct FaultTag {};
struct MemoryTag {};
struct RegionTag {};
struct LoanTag {};
struct EndpointTag {};
struct CallTag {};
struct SignalTag {};
struct WaitSetTag {};
struct LeaseTag {};
struct WindowTag {};
struct LineTag {};
struct StreamTag {};
struct TrapTag {};
struct PartTag {};
struct TraceTag {};

struct CapSlotTag {};
struct CapChunkTag {};
struct MapRecTag {};
struct PageChunkTag {};
struct FrameTag {};
struct DrainTag {};
struct RegTag {};
struct AddrRecTag {};
struct DeviceCtxTag {};
struct CapDirTag {};

// ---------------------------------------------------------------------------
// CPU, Priority, Handle, Badge, Events
// ---------------------------------------------------------------------------
struct CpuId {
  u16 raw{0};

  static constexpr CpuId boot() noexcept { return CpuId{0}; }
  static constexpr qstd::Optional<CpuId> from_index(usize i) noexcept {
    if (i > 0xFFFFu) {
      return qstd::nullopt;
    }
    return CpuId{static_cast<u16>(i)};
  }

  constexpr usize index() const noexcept { return static_cast<usize>(raw); }
  constexpr bool operator==(const CpuId&) const noexcept = default;
  constexpr bool operator<(const CpuId& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const CpuId& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const CpuId& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const CpuId& o) const noexcept { return raw >= o.raw; }
};

struct Priority {
  u8 raw{0};
  constexpr bool operator==(const Priority&) const noexcept = default;
  constexpr bool operator<(const Priority& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const Priority& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const Priority& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const Priority& o) const noexcept { return raw >= o.raw; }
};

struct FixedPriority {
  static constexpr u8 kMax = 95;
  static constexpr FixedPriority default_priority() noexcept { return FixedPriority(31); }

  static constexpr qstd::Optional<FixedPriority> from_raw(u8 p) noexcept {
    if (p > kMax) {
      return qstd::nullopt;
    }
    return FixedPriority(p);
  }

  constexpr u8 raw() const noexcept { return raw_; }
  constexpr Priority as_priority() const noexcept { return Priority{raw_}; }
  constexpr bool operator==(const FixedPriority&) const noexcept = default;
  constexpr bool operator<(const FixedPriority& o) const noexcept { return raw_ < o.raw_; }
  constexpr bool operator<=(const FixedPriority& o) const noexcept { return raw_ <= o.raw_; }
  constexpr bool operator>(const FixedPriority& o) const noexcept { return raw_ > o.raw_; }
  constexpr bool operator>=(const FixedPriority& o) const noexcept { return raw_ >= o.raw_; }

 private:
  constexpr explicit FixedPriority(u8 p) noexcept : raw_(p) {}
  u8 raw_;
};

struct HandleId {
  u32 index;
  NonZeroU32 gen;

  static constexpr HandleId self_handle() noexcept { return HandleId{0u, kNonZeroU32Min}; }

  static constexpr qstd::Optional<HandleId> from_raw(u64 raw) noexcept {
    const u32 idx = static_cast<u32>(raw & 0xFFFF'FFFFu);
    if (idx == 0xFFFF'FFFFu) {
      return qstd::nullopt;
    }
    auto g = NonZeroU32::from_raw(static_cast<u32>(raw >> 32u));
    if (!g) {
      return qstd::nullopt;
    }
    return HandleId{idx, *g};
  }

  constexpr u64 raw() const noexcept {
    return static_cast<u64>(index) | (static_cast<u64>(gen.raw()) << 32u);
  }

  constexpr bool operator==(const HandleId&) const noexcept = default;
};

struct Badge {
  u32 raw{0};
  static constexpr Badge none() noexcept { return Badge{0}; }
  constexpr bool operator==(const Badge&) const noexcept = default;
};

struct IoSyncToken {
  u64 raw{0};
  constexpr bool operator==(const IoSyncToken&) const noexcept = default;
};

enum class Direction : u8 { Read = 0, Write = 1 };

namespace wire_event {
inline constexpr u64 kReadable = 0x01;
inline constexpr u64 kPeerDead = 0x02;
inline constexpr u64 kLeaseQuiescing = 0x04;
inline constexpr u64 kLeaseClear = 0x08;
inline constexpr u64 kLine = 0x10;
inline constexpr u64 kRevoked = 0x20;
inline constexpr u64 kStreamFault = 0x40;
inline constexpr u64 kTraceOverflow = 0x80;
}  // namespace wire_event

struct EventBits {
  u64 raw{0};

  static constexpr EventBits none() noexcept { return EventBits{0}; }
  static constexpr EventBits readable() noexcept { return EventBits{wire_event::kReadable}; }
  static constexpr EventBits lease_quiescing() noexcept { return EventBits{wire_event::kLeaseQuiescing}; }
  static constexpr EventBits lease_clear() noexcept { return EventBits{wire_event::kLeaseClear}; }
  static constexpr EventBits line() noexcept { return EventBits{wire_event::kLine}; }
  static constexpr EventBits revoked() noexcept { return EventBits{wire_event::kRevoked}; }
  static constexpr EventBits stream_fault() noexcept { return EventBits{wire_event::kStreamFault}; }
  static constexpr EventBits trace_overflow() noexcept { return EventBits{wire_event::kTraceOverflow}; }

  constexpr bool empty() const noexcept { return raw == 0; }
  constexpr EventBits union_with(EventBits other) const noexcept { return EventBits{raw | other.raw}; }
  constexpr EventBits intersect(EventBits other) const noexcept { return EventBits{raw & other.raw}; }
  constexpr EventBits operator|(EventBits rhs) const noexcept { return union_with(rhs); }
  constexpr EventBits operator&(EventBits rhs) const noexcept { return intersect(rhs); }
  constexpr bool operator==(const EventBits&) const noexcept = default;
};

struct RegKey {
  u64 raw{0};
  constexpr bool operator==(const RegKey&) const noexcept = default;
  constexpr bool operator<(const RegKey& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const RegKey& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const RegKey& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const RegKey& o) const noexcept { return raw >= o.raw; }
};

// ---------------------------------------------------------------------------
// Typed Counts (Frames / Objects)
// ---------------------------------------------------------------------------
struct FrameUnit {};
struct ObjectUnit {};

template <typename Unit>
struct Count {
  u32 raw{0};

  static constexpr Count zero() noexcept { return Count{0}; }
  static constexpr Count one() noexcept { return Count{1}; }

  constexpr qstd::Optional<Count> checked_add(Count other) const noexcept {
    u32 sum = 0;
    if (qstd::add_overflow(raw, other.raw, sum)) {
      return qstd::nullopt;
    }
    return Count{sum};
  }

  constexpr qstd::Optional<Count> checked_sub(Count other) const noexcept {
    u32 diff = 0;
    if (qstd::sub_overflow(raw, other.raw, diff)) {
      return qstd::nullopt;
    }
    return Count{diff};
  }

  constexpr Count saturating_add(Count other) const noexcept {
    u32 sum = 0;
    return qstd::add_overflow(raw, other.raw, sum) ? Count{0xFFFF'FFFFu} : Count{sum};
  }

  constexpr Count saturating_sub(Count other) const noexcept {
    u32 diff = 0;
    return qstd::sub_overflow(raw, other.raw, diff) ? Count{0} : Count{diff};
  }

  constexpr bool operator==(const Count&) const noexcept = default;
  constexpr bool operator<(const Count& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const Count& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const Count& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const Count& o) const noexcept { return raw >= o.raw; }
};

using FrameCount = Count<FrameUnit>;
using ObjectCount = Count<ObjectUnit>;

// ---------------------------------------------------------------------------
// Strict W^X PageProt & ProtSet
// ---------------------------------------------------------------------------
enum class PageProt : u8 {
  None = 0,
  ReadOnly = 1,
  ReadWrite = 2,
  ReadExec = 3,
};

constexpr qstd::Optional<PageProt> page_prot_from_wire(u8 v) noexcept {
  switch (v) {
    case 0: return PageProt::None;
    case 1: return PageProt::ReadOnly;
    case 2: return PageProt::ReadWrite;
    case 3: return PageProt::ReadExec;
    default: return qstd::nullopt;
  }
}

constexpr bool page_prot_permitted_by(PageProt self, PageProt max_prot) noexcept {
  if (self == PageProt::None) {
    return true;
  }
  if (self == PageProt::ReadOnly) {
    return max_prot != PageProt::None;
  }
  return self == max_prot;
}

constexpr bool page_prot_is_writable(PageProt p) noexcept { return p == PageProt::ReadWrite; }
constexpr bool page_prot_is_executable(PageProt p) noexcept { return p == PageProt::ReadExec; }

struct ProtSet {
  u8 bits{0};

  static constexpr ProtSet empty() noexcept { return ProtSet{0}; }
  static constexpr ProtSet read() noexcept { return ProtSet{1}; }
  static constexpr ProtSet write() noexcept { return ProtSet{2}; }
  static constexpr ProtSet exec() noexcept { return ProtSet{4}; }
  static constexpr ProtSet all() noexcept { return ProtSet{7}; }

  static constexpr qstd::Optional<ProtSet> from_bits(u8 raw) noexcept {
    if ((raw & static_cast<u8>(~0x7u)) != 0) {
      return qstd::nullopt;
    }
    return ProtSet{raw};
  }

  static constexpr ProtSet ceiling_of(PageProt prot) noexcept {
    switch (prot) {
      case PageProt::None: return empty();
      case PageProt::ReadOnly: return read();
      case PageProt::ReadWrite: return ProtSet{1 | 2};
      case PageProt::ReadExec: return ProtSet{1 | 4};
    }
  }

  constexpr ProtSet union_with(ProtSet other) const noexcept { return ProtSet{static_cast<u8>(bits | other.bits)}; }
  constexpr ProtSet intersect(ProtSet other) const noexcept { return ProtSet{static_cast<u8>(bits & other.bits)}; }
  constexpr bool subset_of(ProtSet other) const noexcept { return (bits & static_cast<u8>(~other.bits)) == 0; }

  constexpr bool allows(PageProt prot) const noexcept {
    u8 need = 0;
    switch (prot) {
      case PageProt::None: need = 0; break;
      case PageProt::ReadOnly: need = 1; break;
      case PageProt::ReadWrite: need = 3; break;
      case PageProt::ReadExec: need = 5; break;
    }
    return (need & static_cast<u8>(~bits)) == 0;
  }

  constexpr ProtSet operator|(ProtSet rhs) const noexcept { return union_with(rhs); }
  constexpr ProtSet operator&(ProtSet rhs) const noexcept { return intersect(rhs); }
  constexpr bool operator==(const ProtSet&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// DeviceAccess, Rid, AccessWidth
// ---------------------------------------------------------------------------
enum class DeviceAccess : u8 {
  ReadOnly = 0,
  ReadWrite = 1,
};

constexpr qstd::Optional<DeviceAccess> device_access_from_wire(u64 raw) noexcept {
  switch (raw) {
    case 0: return DeviceAccess::ReadOnly;
    case 1: return DeviceAccess::ReadWrite;
    default: return qstd::nullopt;
  }
}

constexpr bool device_access_permits(DeviceAccess held, DeviceAccess wanted) noexcept {
  return held == DeviceAccess::ReadWrite || wanted == DeviceAccess::ReadOnly;
}

struct Rid {
  u16 raw{0};
  constexpr u8 bus() const noexcept { return static_cast<u8>(raw >> 8u); }
  constexpr bool operator==(const Rid&) const noexcept = default;
  constexpr bool operator<(const Rid& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const Rid& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const Rid& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const Rid& o) const noexcept { return raw >= o.raw; }
};

enum class AccessWidth : u8 {
  B1 = 1,
  B2 = 2,
  B4 = 4,
};

constexpr qstd::Optional<AccessWidth> access_width_from_wire(u64 raw) noexcept {
  switch (raw) {
    case 1: return AccessWidth::B1;
    case 2: return AccessWidth::B2;
    case 4: return AccessWidth::B4;
    default: return qstd::nullopt;
  }
}

// ---------------------------------------------------------------------------
// Typed Addresses, UserPtr, Granule, Ranges, Time
// ---------------------------------------------------------------------------
struct VirtSpace {};
struct PhysSpace {};
struct IoSpace {};

template <typename Space>
struct Addr {
  u64 raw{0};

  constexpr qstd::Optional<Addr> checked_add(u64 bytes) const noexcept {
    u64 sum = 0;
    if (qstd::add_overflow(raw, bytes, sum)) {
      return qstd::nullopt;
    }
    return Addr{sum};
  }

  constexpr qstd::Optional<u64> checked_sub_addr(Addr base) const noexcept {
    u64 diff = 0;
    if (qstd::sub_overflow(raw, base.raw, diff)) {
      return qstd::nullopt;
    }
    return diff;
  }

  constexpr Addr operator+(u64 bytes) const noexcept { return Addr{raw + bytes}; }
  constexpr u64 operator-(Addr base) const noexcept { return raw - base.raw; }
  constexpr bool operator==(const Addr&) const noexcept = default;
  constexpr bool operator<(const Addr& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const Addr& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const Addr& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const Addr& o) const noexcept { return raw >= o.raw; }
};

using Va = Addr<VirtSpace>;
using PhysAddr = Addr<PhysSpace>;
using Iova = Addr<IoSpace>;

inline constexpr u64 kUserVaLimit = u64{1} << 47u;

struct UserPtr {
  NonZeroU64 raw_value;

  static constexpr qstd::Optional<UserPtr> from_raw(u64 raw) noexcept {
    if (raw >= kUserVaLimit) {
      return qstd::nullopt;
    }
    auto nz = NonZeroU64::from_raw(raw);
    if (!nz) {
      return qstd::nullopt;
    }
    return UserPtr{*nz};
  }

  constexpr u64 raw() const noexcept { return raw_value.raw(); }
  constexpr Va va() const noexcept { return Va{raw_value.raw()}; }

  constexpr qstd::Optional<UserPtr> checked_add(u64 bytes) const noexcept {
    u64 sum = 0;
    if (qstd::add_overflow(raw_value.raw(), bytes, sum)) {
      return qstd::nullopt;
    }
    return from_raw(sum);
  }

  constexpr bool operator==(const UserPtr&) const noexcept = default;
  constexpr bool operator<(const UserPtr& o) const noexcept { return raw_value < o.raw_value; }
  constexpr bool operator<=(const UserPtr& o) const noexcept { return raw_value <= o.raw_value; }
  constexpr bool operator>(const UserPtr& o) const noexcept { return raw_value > o.raw_value; }
  constexpr bool operator>=(const UserPtr& o) const noexcept { return raw_value >= o.raw_value; }
};

struct Duration {
  u64 ns{0};

  static constexpr Duration zero() noexcept { return Duration{0}; }
  constexpr bool is_zero() const noexcept { return ns == 0; }

  constexpr Duration saturating_add(Duration other) const noexcept {
    u64 sum = 0;
    return qstd::add_overflow(ns, other.ns, sum) ? Duration{0xFFFF'FFFF'FFFF'FFFFull} : Duration{sum};
  }

  constexpr Duration saturating_sub(Duration other) const noexcept {
    u64 diff = 0;
    return qstd::sub_overflow(ns, other.ns, diff) ? zero() : Duration{diff};
  }

  constexpr Duration min(Duration other) const noexcept { return ns <= other.ns ? *this : other; }
  constexpr bool operator==(const Duration&) const noexcept = default;
  constexpr bool operator<(const Duration& o) const noexcept { return ns < o.ns; }
  constexpr bool operator<=(const Duration& o) const noexcept { return ns <= o.ns; }
  constexpr bool operator>(const Duration& o) const noexcept { return ns > o.ns; }
  constexpr bool operator>=(const Duration& o) const noexcept { return ns >= o.ns; }
};

struct Instant {
  u64 ns{0};

  static constexpr Instant zero() noexcept { return Instant{0}; }

  constexpr Instant saturating_add(Duration d) const noexcept {
    u64 sum = 0;
    return qstd::add_overflow(ns, d.ns, sum) ? Instant{0xFFFF'FFFF'FFFF'FFFFull} : Instant{sum};
  }

  constexpr Duration saturating_since(Instant earlier) const noexcept {
    u64 diff = 0;
    return qstd::sub_overflow(ns, earlier.ns, diff) ? Duration::zero() : Duration{diff};
  }

  constexpr bool operator==(const Instant&) const noexcept = default;
  constexpr bool operator<(const Instant& o) const noexcept { return ns < o.ns; }
  constexpr bool operator<=(const Instant& o) const noexcept { return ns <= o.ns; }
  constexpr bool operator>(const Instant& o) const noexcept { return ns > o.ns; }
  constexpr bool operator>=(const Instant& o) const noexcept { return ns >= o.ns; }
};

struct DeadlinePoll {
  constexpr bool operator==(const DeadlinePoll&) const noexcept = default;
};
struct DeadlineAt {
  Instant instant;
  constexpr bool operator==(const DeadlineAt&) const noexcept = default;
};
struct DeadlineNever {
  constexpr bool operator==(const DeadlineNever&) const noexcept = default;
};

using Deadline = qstd::Variant<DeadlinePoll, DeadlineAt, DeadlineNever>;

constexpr Deadline deadline_from_raw(u64 raw) noexcept {
  if (raw == 0) {
    return DeadlinePoll{};
  }
  if (raw == 0xFFFF'FFFF'FFFF'FFFFull) {
    return DeadlineNever{};
  }
  return DeadlineAt{Instant{raw}};
}

template <typename Tag>
struct Links {
  qstd::Optional<SlotIdx<Tag>> prev{};
  qstd::Optional<SlotIdx<Tag>> next{};
  constexpr bool operator==(const Links&) const noexcept = default;
};

enum class Granule : u8 { K4 = 0, K16 = 1 };

constexpr u64 granule_bytes(Granule g) noexcept {
  return g == Granule::K4 ? 4096ull : 16384ull;
}

constexpr qstd::Optional<Granule> granule_from_bytes(u64 bytes) noexcept {
  switch (bytes) {
    case 4096: return Granule::K4;
    case 16384: return Granule::K16;
    default: return qstd::nullopt;
  }
}

struct MemPage {
  u32 raw{0};
  constexpr MemPage operator+(u32 n) const noexcept { return MemPage{raw + n}; }
  constexpr u32 operator-(MemPage o) const noexcept { return raw - o.raw; }
  constexpr bool operator==(const MemPage&) const noexcept = default;
  constexpr bool operator<(const MemPage& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const MemPage& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const MemPage& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const MemPage& o) const noexcept { return raw >= o.raw; }
};

struct RegionPage {
  u64 raw{0};
  constexpr RegionPage operator+(u64 n) const noexcept { return RegionPage{raw + n}; }
  constexpr u64 operator-(RegionPage o) const noexcept { return raw - o.raw; }
  constexpr bool operator==(const RegionPage&) const noexcept = default;
  constexpr bool operator<(const RegionPage& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const RegionPage& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const RegionPage& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const RegionPage& o) const noexcept { return raw >= o.raw; }
};

struct IoPage {
  u64 raw{0};
  constexpr IoPage operator+(u64 n) const noexcept { return IoPage{raw + n}; }
  constexpr u64 operator-(IoPage o) const noexcept { return raw - o.raw; }
  constexpr bool operator==(const IoPage&) const noexcept = default;
  constexpr bool operator<(const IoPage& o) const noexcept { return raw < o.raw; }
  constexpr bool operator<=(const IoPage& o) const noexcept { return raw <= o.raw; }
  constexpr bool operator>(const IoPage& o) const noexcept { return raw > o.raw; }
  constexpr bool operator>=(const IoPage& o) const noexcept { return raw >= o.raw; }
};

template <typename Space>
struct NonEmptyRange {
  Addr<Space> base;
  NonZeroU64 len_value;

  static constexpr qstd::Optional<NonEmptyRange> create(Addr<Space> base, u64 len) noexcept {
    auto nz = NonZeroU64::from_raw(len);
    if (!nz || !base.checked_add(nz->raw())) {
      return qstd::nullopt;
    }
    return NonEmptyRange{base, *nz};
  }

  constexpr u64 len() const noexcept { return len_value.raw(); }
  constexpr Addr<Space> end() const noexcept { return Addr<Space>{base.raw + len_value.raw()}; }
  constexpr bool contains(NonEmptyRange other) const noexcept {
    return other.base.raw >= base.raw && other.end().raw <= end().raw;
  }
  constexpr bool contains_addr(Addr<Space> a) const noexcept {
    return a.raw >= base.raw && a.raw < end().raw;
  }
  constexpr bool overlaps(NonEmptyRange other) const noexcept {
    return base.raw < other.end().raw && other.base.raw < end().raw;
  }
  constexpr bool operator==(const NonEmptyRange&) const noexcept = default;
};

using VaRange = NonEmptyRange<VirtSpace>;
using PhysRange = NonEmptyRange<PhysSpace>;

template <typename T>
struct InclusiveRange {
  T lo;
  T hi;

  static constexpr qstd::Optional<InclusiveRange> create(T lo, T hi) noexcept {
    if (lo > hi) {
      return qstd::nullopt;
    }
    return InclusiveRange{lo, hi};
  }

  constexpr bool contains_val(T v) const noexcept { return lo <= v && v <= hi; }
  constexpr bool contains(InclusiveRange other) const noexcept { return lo <= other.lo && other.hi <= hi; }
  constexpr bool overlaps(InclusiveRange other) const noexcept { return lo <= other.hi && other.lo <= hi; }
  constexpr bool operator==(const InclusiveRange&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// StepResult, Policy, Faults, TriggerMode
// ---------------------------------------------------------------------------
template <typename NextState>
struct StepYield {
  NextState next;
  constexpr bool operator==(const StepYield&) const noexcept = default;
};
template <typename NextState>
struct StepPendingHw {
  NextState next;
  constexpr bool operator==(const StepPendingHw&) const noexcept = default;
};
template <typename Output>
struct StepDone {
  Output output;
  constexpr bool operator==(const StepDone&) const noexcept = default;
};
template <typename NextState, typename Output>
using StepResult = qstd::Variant<StepYield<NextState>, StepPendingHw<NextState>, StepDone<Output>>;

enum class CoherenceClass : u8 { Cached = 0, WriteCombining = 1, Uncached = 2 };

constexpr qstd::Optional<CoherenceClass> coherence_from_wire(u8 v) noexcept {
  switch (v) {
    case 0: return CoherenceClass::Cached;
    case 1: return CoherenceClass::WriteCombining;
    case 2: return CoherenceClass::Uncached;
    default: return qstd::nullopt;
  }
}

enum class PolicyRule : u8 { Allow = 0, Deny = 1, DenyAndKill = 2 };

constexpr qstd::Optional<PolicyRule> policy_rule_from_wire(u8 v) noexcept {
  switch (v) {
    case 0: return PolicyRule::Allow;
    case 1: return PolicyRule::Deny;
    case 2: return PolicyRule::DenyAndKill;
    default: return qstd::nullopt;
  }
}

enum class BadHandleAction : u8 { ReturnError = 0, Kill = 1 };

constexpr qstd::Optional<BadHandleAction> bad_handle_action_from_wire(u8 v) noexcept {
  switch (v) {
    case 0: return BadHandleAction::ReturnError;
    case 1: return BadHandleAction::Kill;
    default: return qstd::nullopt;
  }
}

struct DomainPolicy {
  PolicyRule exec_mint{PolicyRule::Allow};
  PolicyRule spawn_domain{PolicyRule::Allow};
  PolicyRule hardware_lease{PolicyRule::Allow};
  BadHandleAction bad_handle{BadHandleAction::ReturnError};
  /// Who may debug this domain (docs/05 §3.3): `Allow` or `Deny` only. Fixed at creation.
  PolicyRule debug{PolicyRule::Allow};

  static constexpr DomainPolicy root() noexcept { return DomainPolicy{}; }

  constexpr bool narrows(DomainPolicy parent) const noexcept {
    return static_cast<u8>(exec_mint) >= static_cast<u8>(parent.exec_mint) &&
           static_cast<u8>(spawn_domain) >= static_cast<u8>(parent.spawn_domain) &&
           static_cast<u8>(hardware_lease) >= static_cast<u8>(parent.hardware_lease) &&
           static_cast<u8>(bad_handle) >= static_cast<u8>(parent.bad_handle) &&
           static_cast<u8>(debug) >= static_cast<u8>(parent.debug);
  }

  constexpr bool operator==(const DomainPolicy&) const noexcept = default;
};

enum class SuspendMode : u8 { Immediate = 0, SettleSyscall = 1 };

constexpr qstd::Optional<SuspendMode> suspend_mode_from_wire(u8 v) noexcept {
  switch (v) {
    case 0: return SuspendMode::Immediate;
    case 1: return SuspendMode::SettleSyscall;
    default: return qstd::nullopt;
  }
}

enum class FaultClass : u32 {
  MemoryAccess = 0,
  IllegalInstruction = 1,
  Breakpoint = 2,
  Arithmetic = 3,
  ForeignTrap = 4,
  NoMemory = 5,
};

struct FaultInfo {
  FaultClass fault_class{FaultClass::MemoryAccess};
  u32 access{0};
  u64 address{0};
  u64 pc{0};
  u64 code{0};
  constexpr bool operator==(const FaultInfo&) const noexcept = default;
};

struct FaultResume {
  constexpr bool operator==(const FaultResume&) const noexcept = default;
};
struct FaultEmulateReturn {
  u64 r0{0};
  u64 r1{0};
  bool carry{false};
  constexpr bool operator==(const FaultEmulateReturn&) const noexcept = default;
};
struct FaultTryNext {
  constexpr bool operator==(const FaultTryNext&) const noexcept = default;
};
struct FaultTerminateThread {
  constexpr bool operator==(const FaultTerminateThread&) const noexcept = default;
};

using FaultDisposition =
    qstd::Variant<FaultResume, FaultEmulateReturn, FaultTryNext, FaultTerminateThread>;

enum class TriggerMode : u8 { Edge = 0, Level = 1 };

constexpr qstd::Optional<TriggerMode> trigger_mode_from_wire(u8 v) noexcept {
  switch (v) {
    case 0: return TriggerMode::Edge;
    case 1: return TriggerMode::Level;
    default: return qstd::nullopt;
  }
}

}  // namespace quark::abi

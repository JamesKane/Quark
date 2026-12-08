// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:records;

import quark.std;
import quark.abi;
import :arena;
import :cap;
import :frames;
import :range_tree;
import :run_queue;

export namespace quark::core {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

// ---------------------------------------------------------------------------
// Domain Quotas & Records
// ---------------------------------------------------------------------------
template <typename Unit>
struct Bounded {
  Count<Unit> limit{0};
  Count<Unit> used{0};

  constexpr qstd::Optional<Bounded> charge(Count<Unit> n) const noexcept {
    auto next = used.checked_add(n);
    if (!next || next->raw > limit.raw) return qstd::nullopt;
    return Bounded{limit, *next};
  }

  constexpr qstd::Optional<Bounded> refund(Count<Unit> n) const noexcept {
    auto next = used.checked_sub(n);
    if (!next) return qstd::nullopt;
    return Bounded{limit, *next};
  }

  constexpr bool operator==(const Bounded&) const noexcept = default;
};

struct QuotaUnlimited {
  constexpr bool operator==(const QuotaUnlimited&) const noexcept = default;
};

template <typename Unit>
struct Quota {
  using Inner = qstd::Variant<QuotaUnlimited, Bounded<Unit>>;
  Inner inner{QuotaUnlimited{}};

  static constexpr Quota unlimited() noexcept { return Quota{QuotaUnlimited{}}; }
  static constexpr Quota bounded(Count<Unit> limit) noexcept {
    return Quota{Bounded<Unit>{limit, Count<Unit>::zero()}};
  }

  constexpr Count<Unit> used() const noexcept {
    if (const auto* b = inner.template get_if<Bounded<Unit>>()) {
      return b->used;
    }
    return Count<Unit>::zero();
  }

  constexpr qstd::Optional<Count<Unit>> limit() const noexcept {
    if (const auto* b = inner.template get_if<Bounded<Unit>>()) {
      return b->limit;
    }
    return qstd::nullopt;
  }

  constexpr bool is_bounded() const noexcept {
    return inner.template holds<Bounded<Unit>>();
  }

  constexpr qstd::Optional<Quota> charge(Count<Unit> n) const noexcept {
    if (inner.template holds<QuotaUnlimited>()) {
      return *this;
    }
    const auto* b = inner.template get_if<Bounded<Unit>>();
    auto next = b->charge(n);
    if (!next) return qstd::nullopt;
    return Quota{*next};
  }

  constexpr qstd::Optional<Quota> refund(Count<Unit> n) const noexcept {
    if (inner.template holds<QuotaUnlimited>()) {
      return *this;
    }
    const auto* b = inner.template get_if<Bounded<Unit>>();
    auto next = b->refund(n);
    if (!next) return qstd::nullopt;
    return Quota{*next};
  }

  constexpr bool operator==(const Quota&) const noexcept = default;
};

struct DomainBudget {
  Quota<FrameUnit> frames{Quota<FrameUnit>::unlimited()};
  Quota<ObjectUnit> objects{Quota<ObjectUnit>::unlimited()};

  static constexpr DomainBudget unlimited() noexcept { return DomainBudget{}; }
  static constexpr DomainBudget bounded(FrameCount f, ObjectCount o) noexcept {
    return DomainBudget{Quota<FrameUnit>::bounded(f), Quota<ObjectUnit>::bounded(o)};
  }
  constexpr bool operator==(const DomainBudget&) const noexcept = default;
};

enum class DomainPhase : u8 {
  Alive = 0,
  Dead = 1,
};

struct DomainRecord {
  qstd::Optional<SlotIdx<DomainTag>> parent{};
  DomainPolicy policy{DomainPolicy::root()};
  DomainBudget budget{DomainBudget::unlimited()};
  qstd::Optional<SlotIdx<RegionTag>> root_region{};
  CapChunkList cap_table{CapChunkList::empty()};
  u32 live_caps{0};
  u32 live_threads{0};
  DomainPhase phase{DomainPhase::Alive};

  constexpr bool operator==(const DomainRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Scheduling Context Record
// ---------------------------------------------------------------------------
struct SchedCeiling {
  FixedPriority max_fixed_priority{*FixedPriority::from_raw(FixedPriority::kMax)};
  bool allow_time_constraint{true};

  static constexpr SchedCeiling root() noexcept { return SchedCeiling{}; }
  constexpr bool operator==(const SchedCeiling&) const noexcept = default;
};

struct SchedRecord {
  GenId<DomainTag> owner;
  FixedPriority priority{FixedPriority::default_priority()};
  SchedCeiling ceiling{SchedCeiling::root()};
  BudgetSpec budget{BudgetUnlimited{}};
  bool charge_parent{false};
  qstd::Optional<SlotIdx<SchedTag>> parent{};
  u64 runtime_ns{0};

  constexpr Priority base_priority() const noexcept { return priority.as_priority(); }
  constexpr bool operator==(const SchedRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Thread Execution & Lifecycle Records
// ---------------------------------------------------------------------------
struct PlacementFloating {
  CpuId home{CpuId::boot()};
  constexpr bool operator==(const PlacementFloating&) const noexcept = default;
};
struct PlacementPinned {
  CpuId cpu{CpuId::boot()};
  constexpr bool operator==(const PlacementPinned&) const noexcept = default;
};
using CpuPlacement = qstd::Variant<PlacementFloating, PlacementPinned>;

struct ExecReady {
  Priority queued_level{0};
  constexpr bool operator==(const ExecReady&) const noexcept = default;
};
struct ExecRunning {
  CpuId cpu{CpuId::boot()};
  bool needs_init_frame{true};
  constexpr bool operator==(const ExecRunning&) const noexcept = default;
};
struct ExecBlocked {
  constexpr bool operator==(const ExecBlocked&) const noexcept = default;
};
using ExecState = qstd::Variant<ExecReady, ExecRunning, ExecBlocked>;

struct ThreadCreated {
  UserPtr entry_pc;
  UserPtr stack_sp;
  u64 arg0{0};
  constexpr bool operator==(const ThreadCreated&) const noexcept = default;
};
struct ThreadActive {
  SlotIdx<SchedTag> sched;
  ExecState exec;
  Instant arrival{Instant::zero()};
  constexpr bool operator==(const ThreadActive&) const noexcept = default;
};
struct ThreadDying {
  u8 exit_code{0};
  constexpr bool operator==(const ThreadDying&) const noexcept = default;
};
using ThreadLifecycle = qstd::Variant<ThreadCreated, ThreadActive, ThreadDying>;

struct Completion {
  Status status{Status::Ok};
  u64 r0{0};
  u64 r1{0};
  u64 r2{0};
  constexpr bool operator==(const Completion&) const noexcept = default;
};

struct ThreadRecord {
  GenId<DomainTag> domain;
  CpuPlacement placement{PlacementFloating{CpuId::boot()}};
  ThreadLifecycle lifecycle;
  RqLink rq{RqLink::none()};
  Completion last_completion{};

  constexpr bool operator==(const ThreadRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Memory, PageChunk, Region, and Mapping Records
// ---------------------------------------------------------------------------
inline constexpr usize kPageChunkEntries = 16;
inline constexpr u8 kMaxRegionDepth = 8;

struct PageEntry {
  qstd::Optional<SlotIdx<FrameTag>> frame{};
  bool cow{false};
  constexpr bool operator==(const PageEntry&) const noexcept = default;
};

struct PageChunkRecord {
  qstd::Optional<SlotIdx<PageChunkTag>> next{};
  qstd::Array<PageEntry, kPageChunkEntries> entries{};
  constexpr bool operator==(const PageChunkRecord&) const noexcept = default;
};

struct MemoryRecord {
  GenId<DomainTag> owner;
  NonZeroU32 page_count;
  PageProt max_prot{PageProt::ReadWrite};
  CoherenceClass coherence{CoherenceClass::Cached};
  qstd::Optional<SlotIdx<PageChunkTag>> pages_head{};
  u32 handle_refs{0};
  u32 map_refs{0};
  constexpr bool operator==(const MemoryRecord&) const noexcept = default;
};

struct RegionRecord {
  GenId<DomainTag> owner;
  qstd::Optional<SlotIdx<RegionTag>> parent{};
  VaRange range;
  ProtSet ceiling{ProtSet::all()};
  qstd::Optional<RangeEntry> entries{};
  RangeLink link{RangeLink::empty()};
  u8 depth{0};
  constexpr bool operator==(const RegionRecord&) const noexcept = default;
};

struct MappingRecord {
  SlotIdx<RegionTag> region;
  VaRange va_range;
  RangeLink link{RangeLink::empty()};
  SlotIdx<MemoryTag> memory;
  MemPage page_offset{0};
  PageProt prot{PageProt::None};
  ProtSet max_ceiling{ProtSet::empty()};
  constexpr bool operator==(const MappingRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// BootConfig, BootHandles, InvariantError
// ---------------------------------------------------------------------------
struct BootConfig {
  Granule granule{Granule::K4};
  u16 cpus{1};
  VaRange user{*VaRange::create(Va{0x0001'0000'0000ull}, 0x0000'8000'0000ull)};
  UserPtr init_pc{*UserPtr::from_raw(0x0001'0001'0000ull)};
  UserPtr init_sp{*UserPtr::from_raw(0x0001'0002'1000ull)};
  constexpr bool operator==(const BootConfig&) const noexcept = default;
};

struct BootHandles {
  HandleId self_domain{HandleId::self_handle()};
  HandleId root_region{HandleId::self_handle()};
  HandleId root_sched{HandleId::self_handle()};
  UserPtr boot_info_va{*UserPtr::from_raw(0x0001'0000'0000ull)};
  GenId<ThreadTag> root_thread{
      *SlotIdx<ThreadTag>::from_raw(0), Gen<ThreadTag>::initial()};
  constexpr bool operator==(const BootHandles&) const noexcept = default;
};

enum class InvariantError : u8 {
  FrameTableMalformed = 1,
  RunQueueMalformed = 2,
  RegionTreeMalformed = 3,
  WxViolation = 4,
  QuotaMismatch = 5,
  CpuStateMismatch = 6,
  MemoryMapRefsMismatch = 7,
  LiveThreadsMismatch = 8,
};

constexpr const char* invariant_error_name(InvariantError e) noexcept {
  switch (e) {
    case InvariantError::FrameTableMalformed: return "FrameTableMalformed";
    case InvariantError::RunQueueMalformed: return "RunQueueMalformed";
    case InvariantError::RegionTreeMalformed: return "RegionTreeMalformed";
    case InvariantError::WxViolation: return "WxViolation";
    case InvariantError::QuotaMismatch: return "QuotaMismatch";
    case InvariantError::CpuStateMismatch: return "CpuStateMismatch";
    case InvariantError::MemoryMapRefsMismatch: return "MemoryMapRefsMismatch";
    case InvariantError::LiveThreadsMismatch: return "LiveThreadsMismatch";
  }
  return "Unknown";
}

// ---------------------------------------------------------------------------
// KernelArenas (move-only bundle of boot-sized arenas)
// ---------------------------------------------------------------------------
struct KernelArenas {
  Arena<DomainRecord, DomainTag> domains{};
  Arena<ThreadRecord, ThreadTag> threads{};
  Arena<SchedRecord, SchedTag> scheds{};
  Arena<MemoryRecord, MemoryTag> memories{};
  Arena<PageChunkRecord, PageChunkTag> page_chunks{};
  Arena<RegionRecord, RegionTag> regions{};
  Arena<MappingRecord, MapRecTag> mappings{};
  Arena<CapChunkRecord, CapChunkTag> cap_chunks{};
  Arena<CapDirRecord, CapDirTag> cap_dirs{};
  FrameTable frames{};

  KernelArenas() noexcept = default;
  KernelArenas(const KernelArenas&) = delete("KernelArenas is move-only");
  KernelArenas& operator=(const KernelArenas&) = delete("KernelArenas is move-only");
  KernelArenas(KernelArenas&&) noexcept = default;
  KernelArenas& operator=(KernelArenas&&) noexcept = default;
};

static_assert(qstd::is_trivially_copyable_v<DomainRecord>);
static_assert(qstd::is_trivially_copyable_v<SchedRecord>);
static_assert(qstd::is_trivially_copyable_v<ThreadRecord>);
static_assert(qstd::is_trivially_copyable_v<MemoryRecord>);
static_assert(qstd::is_trivially_copyable_v<RegionRecord>);
static_assert(qstd::is_trivially_copyable_v<MappingRecord>);

}  // namespace quark::core

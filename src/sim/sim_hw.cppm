// SPDX-License-Identifier: BSD-2-Clause
// Host-only deterministic hardware simulator (`SimHw`) and cloneable arena backing.
module;

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <deque>
#include <map>
#include <set>
#include <type_traits>
#include <utility>
#include <vector>

export module quark.sim;

export import quark.core;

export namespace quark::sim {

using namespace quark::abi;
using namespace quark::core;

// ---------------------------------------------------------------------------
// HostArenaStorage<T, Tag> — RAII cloneable backing buffer for Arena<T, Tag>
// ---------------------------------------------------------------------------
template <typename T, typename Tag>
class HostArenaStorage {
 public:
  explicit HostArenaStorage(usize capacity) : storage_(capacity) {
    arena_ = Arena<T, Tag>::init(qstd::Span<Slot<T, Tag>>(storage_.data(), storage_.size()));
  }

  HostArenaStorage(const HostArenaStorage& other) : storage_(other.storage_) {
    arena_ = Arena<T, Tag>::restore(
        qstd::Span<Slot<T, Tag>>(storage_.data(), storage_.size()),
        other.arena_.free_head(),
        other.arena_.live_count(),
        other.arena_.high_water());
  }

  HostArenaStorage& operator=(const HostArenaStorage& other) {
    if (this == &other) {
      return *this;
    }
    storage_ = other.storage_;
    arena_ = Arena<T, Tag>::restore(
        qstd::Span<Slot<T, Tag>>(storage_.data(), storage_.size()),
        other.arena_.free_head(),
        other.arena_.live_count(),
        other.arena_.high_water());
    return *this;
  }

  Arena<T, Tag>& arena() noexcept { return arena_; }
  const Arena<T, Tag>& arena() const noexcept { return arena_; }

  HostArenaStorage clone() const { return HostArenaStorage(*this); }

 private:
  std::vector<Slot<T, Tag>> storage_;
  Arena<T, Tag> arena_{};
};

// ---------------------------------------------------------------------------
// HostKernelBacking — Owns host-allocated backing buffers for KernelArenas
// ---------------------------------------------------------------------------
struct HostKernelCapacities {
  usize domains{16};
  usize threads{32};
  usize scheds{32};
  usize memories{64};
  usize page_chunks{128};
  usize regions{64};
  usize mappings{128};
  usize cap_chunks{64};
  usize cap_dirs{32};
  usize endpoints{32};
  usize calls{64};
  usize signals{32};
  usize waitsets{16};
  usize regs{64};
  usize addr_recs{32};
  usize suspends{32};
  usize faults{32};
  usize leases{32};
  usize windows{32};
  usize lines{32};
  usize streams{32};
  usize loans{64};
  usize traps{32};
  usize parts{32};
  usize traces{4};                // trace sessions (0 = tracing unsupported)
  usize trace_ring_records{64};   // records per session ring (small: the model checker clones them)
  usize frames{256};

  /// Swift `ArenaCapacities.standard` (what Swift's `SimMachine()` and `quark-bench` use).
  static constexpr HostKernelCapacities standard() noexcept {
    HostKernelCapacities c{};
    c.domains = 32; c.threads = 64; c.scheds = 32; c.suspends = 32; c.faults = 64; c.memories = 64;
    c.page_chunks = 128; c.regions = 128; c.mappings = 256; c.frames = 256; c.endpoints = 64;
    c.calls = 128; c.signals = 64; c.waitsets = 32; c.regs = 128; c.cap_chunks = 128; c.cap_dirs = 32;
    c.leases = 32; c.windows = 32; c.lines = 32; c.streams = 32; c.traps = 32; c.parts = 32;
    c.loans = 64; c.addr_recs = 64;
    return c;
  }
};

class HostKernelBacking {
 public:
  explicit HostKernelBacking(HostKernelCapacities caps = {})
      : domains_(caps.domains),
        threads_(caps.threads),
        scheds_(caps.scheds),
        memories_(caps.memories),
        page_chunks_(caps.page_chunks),
        regions_(caps.regions),
        mappings_(caps.mappings),
        cap_chunks_(caps.cap_chunks),
        cap_dirs_(caps.cap_dirs),
        endpoints_(caps.endpoints),
        calls_(caps.calls),
        signals_(caps.signals),
        waitsets_(caps.waitsets),
        regs_(caps.regs),
        addr_recs_(caps.addr_recs),
        suspends_(caps.suspends),
        faults_(caps.faults),
        leases_(caps.leases),
        windows_(caps.windows),
        lines_(caps.lines),
        streams_(caps.streams),
        loans_(caps.loans),
        traps_(caps.traps),
        parts_(caps.parts),
        traces_(caps.traces),
        trace_ring_(caps.traces * caps.trace_ring_records),
        frames_(caps.frames) {}

  /// A backing sized like `src`'s arenas (fill it with `clone_arenas(src)`).
  static HostKernelCapacities capacities_of(const KernelArenas& src) noexcept {
    HostKernelCapacities c{};
    c.domains = src.domains.capacity(); c.threads = src.threads.capacity(); c.scheds = src.scheds.capacity();
    c.memories = src.memories.capacity(); c.page_chunks = src.page_chunks.capacity();
    c.regions = src.regions.capacity(); c.mappings = src.mappings.capacity();
    c.cap_chunks = src.cap_chunks.capacity(); c.cap_dirs = src.cap_dirs.capacity();
    c.endpoints = src.endpoints.capacity(); c.calls = src.calls.capacity(); c.signals = src.signals.capacity();
    c.waitsets = src.waitsets.capacity(); c.regs = src.regs.capacity(); c.addr_recs = src.addr_recs.capacity();
    c.suspends = src.suspends.capacity(); c.faults = src.faults.capacity(); c.leases = src.leases.capacity();
    c.windows = src.windows.capacity(); c.lines = src.lines.capacity(); c.streams = src.streams.capacity();
    c.loans = src.loans.capacity(); c.traps = src.traps.capacity(); c.parts = src.parts.capacity();
    c.traces = src.traces.capacity();
    c.trace_ring_records = c.traces == 0 ? 0 : src.trace_ring.size() / c.traces;
    c.frames = src.frames.capacity();
    return c;
  }

  /// Swift `HostArenaBacking.clone`: copies every slot of `src` into this backing (sized by
  /// `capacities_of(src)`) and returns arenas over the copies with `src`'s free lists.
  KernelArenas clone_arenas(const KernelArenas& src) noexcept {
    KernelArenas a{};
    auto one = [](auto& vec, const auto& arena, auto& out) noexcept {
      const auto from = arena.slots();
      for (usize i = 0; i < from.size(); ++i) vec[i] = from[i];
      using A = std::remove_cvref_t<decltype(arena)>;
      out = A::restore(qstd::Span(vec.data(), vec.size()), arena.free_head(), arena.live_count(),
                       arena.high_water());
    };
    one(domains_, src.domains, a.domains); one(threads_, src.threads, a.threads);
    one(scheds_, src.scheds, a.scheds); one(memories_, src.memories, a.memories);
    one(page_chunks_, src.page_chunks, a.page_chunks); one(regions_, src.regions, a.regions);
    one(mappings_, src.mappings, a.mappings); one(cap_chunks_, src.cap_chunks, a.cap_chunks);
    one(cap_dirs_, src.cap_dirs, a.cap_dirs); one(endpoints_, src.endpoints, a.endpoints);
    one(calls_, src.calls, a.calls); one(signals_, src.signals, a.signals);
    one(waitsets_, src.waitsets, a.waitsets); one(regs_, src.regs, a.regs);
    one(addr_recs_, src.addr_recs, a.addr_recs); one(suspends_, src.suspends, a.suspends);
    one(faults_, src.faults, a.faults); one(leases_, src.leases, a.leases);
    one(windows_, src.windows, a.windows); one(lines_, src.lines, a.lines);
    one(streams_, src.streams, a.streams); one(loans_, src.loans, a.loans);
    one(traps_, src.traps, a.traps); one(parts_, src.parts, a.parts);
    one(traces_, src.traces, a.traces);
    a.obituaries = src.obituaries;
    a.obituary_count = src.obituary_count;
    for (usize i = 0; i < src.trace_ring.size(); ++i) trace_ring_[i] = src.trace_ring[i];
    a.trace_ring = qstd::Span<TraceEntry>(trace_ring_.data(), trace_ring_.size());
    const auto ff = src.frames.frames();
    for (usize i = 0; i < ff.size(); ++i) frames_[i] = ff[i];
    a.frames = FrameTable::restore(qstd::Span<FrameView>(frames_.data(), frames_.size()), src.frames.free_head(),
                                   src.frames.free_count(), src.frames.draining_count(), src.frames.granule());
    return a;
  }

  HostKernelBacking(const HostKernelBacking&) = delete;
  HostKernelBacking& operator=(const HostKernelBacking&) = delete;
  HostKernelBacking(HostKernelBacking&&) = delete;
  HostKernelBacking& operator=(HostKernelBacking&&) = delete;

  KernelArenas make_arenas(Granule granule = Granule::K4) noexcept {
    KernelArenas a{};
    a.domains = Arena<DomainRecord, DomainTag>::init(
        qstd::Span<Slot<DomainRecord, DomainTag>>(domains_.data(), domains_.size()));
    a.threads = Arena<ThreadRecord, ThreadTag>::init(
        qstd::Span<Slot<ThreadRecord, ThreadTag>>(threads_.data(), threads_.size()));
    a.scheds = Arena<SchedRecord, SchedTag>::init(
        qstd::Span<Slot<SchedRecord, SchedTag>>(scheds_.data(), scheds_.size()));
    a.memories = Arena<MemoryRecord, MemoryTag>::init(
        qstd::Span<Slot<MemoryRecord, MemoryTag>>(memories_.data(), memories_.size()));
    a.page_chunks = Arena<PageChunkRecord, PageChunkTag>::init(
        qstd::Span<Slot<PageChunkRecord, PageChunkTag>>(page_chunks_.data(), page_chunks_.size()));
    a.regions = Arena<RegionRecord, RegionTag>::init(
        qstd::Span<Slot<RegionRecord, RegionTag>>(regions_.data(), regions_.size()));
    a.mappings = Arena<MappingRecord, MapRecTag>::init(
        qstd::Span<Slot<MappingRecord, MapRecTag>>(mappings_.data(), mappings_.size()));
    a.cap_chunks = Arena<CapChunkRecord, CapChunkTag>::init(
        qstd::Span<Slot<CapChunkRecord, CapChunkTag>>(cap_chunks_.data(), cap_chunks_.size()));
    a.cap_dirs = Arena<CapDirRecord, CapDirTag>::init(
        qstd::Span<Slot<CapDirRecord, CapDirTag>>(cap_dirs_.data(), cap_dirs_.size()));
    a.endpoints = Arena<EndpointRecord, EndpointTag>::init(
        qstd::Span<Slot<EndpointRecord, EndpointTag>>(endpoints_.data(), endpoints_.size()));
    a.calls = Arena<CallRecord, CallTag>::init(
        qstd::Span<Slot<CallRecord, CallTag>>(calls_.data(), calls_.size()));
    a.signals = Arena<SignalRecord, SignalTag>::init(
        qstd::Span<Slot<SignalRecord, SignalTag>>(signals_.data(), signals_.size()));
    a.waitsets = Arena<WaitSetRecord, WaitSetTag>::init(
        qstd::Span<Slot<WaitSetRecord, WaitSetTag>>(waitsets_.data(), waitsets_.size()));
    a.regs = Arena<RegRecord, RegTag>::init(
        qstd::Span<Slot<RegRecord, RegTag>>(regs_.data(), regs_.size()));
    a.addr_recs = Arena<AddrRec, AddrRecTag>::init(
        qstd::Span<Slot<AddrRec, AddrRecTag>>(addr_recs_.data(), addr_recs_.size()));
    a.suspends = Arena<SuspendRecord, SuspendTag>::init(
        qstd::Span<Slot<SuspendRecord, SuspendTag>>(suspends_.data(), suspends_.size()));
    a.faults = Arena<FaultRecord, FaultTag>::init(
        qstd::Span<Slot<FaultRecord, FaultTag>>(faults_.data(), faults_.size()));
    a.leases = Arena<LeaseRecord, LeaseTag>::init(
        qstd::Span<Slot<LeaseRecord, LeaseTag>>(leases_.data(), leases_.size()));
    a.windows = Arena<WindowRecord, WindowTag>::init(
        qstd::Span<Slot<WindowRecord, WindowTag>>(windows_.data(), windows_.size()));
    a.lines = Arena<LineRecord, LineTag>::init(
        qstd::Span<Slot<LineRecord, LineTag>>(lines_.data(), lines_.size()));
    a.streams = Arena<StreamRecord, StreamTag>::init(
        qstd::Span<Slot<StreamRecord, StreamTag>>(streams_.data(), streams_.size()));
    a.loans = Arena<LoanRecord, LoanTag>::init(
        qstd::Span<Slot<LoanRecord, LoanTag>>(loans_.data(), loans_.size()));
    a.traps = Arena<TrapRecord, TrapTag>::init(
        qstd::Span<Slot<TrapRecord, TrapTag>>(traps_.data(), traps_.size()));
    a.parts = Arena<PartRecord, PartTag>::init(
        qstd::Span<Slot<PartRecord, PartTag>>(parts_.data(), parts_.size()));
    a.traces = Arena<TraceRecord, TraceTag>::init(
        qstd::Span<Slot<TraceRecord, TraceTag>>(traces_.data(), traces_.size()));
    a.trace_ring = qstd::Span<TraceEntry>(trace_ring_.data(), trace_ring_.size());
    a.frames = FrameTable::init(
        qstd::Span<FrameView>(frames_.data(), frames_.size()), granule);
    return a;
  }

 private:
  std::vector<Slot<DomainRecord, DomainTag>> domains_;
  std::vector<Slot<ThreadRecord, ThreadTag>> threads_;
  std::vector<Slot<SchedRecord, SchedTag>> scheds_;
  std::vector<Slot<MemoryRecord, MemoryTag>> memories_;
  std::vector<Slot<PageChunkRecord, PageChunkTag>> page_chunks_;
  std::vector<Slot<RegionRecord, RegionTag>> regions_;
  std::vector<Slot<MappingRecord, MapRecTag>> mappings_;
  std::vector<Slot<CapChunkRecord, CapChunkTag>> cap_chunks_;
  std::vector<Slot<CapDirRecord, CapDirTag>> cap_dirs_;
  std::vector<Slot<EndpointRecord, EndpointTag>> endpoints_;
  std::vector<Slot<CallRecord, CallTag>> calls_;
  std::vector<Slot<SignalRecord, SignalTag>> signals_;
  std::vector<Slot<WaitSetRecord, WaitSetTag>> waitsets_;
  std::vector<Slot<RegRecord, RegTag>> regs_;
  std::vector<Slot<AddrRec, AddrRecTag>> addr_recs_;
  std::vector<Slot<SuspendRecord, SuspendTag>> suspends_;
  std::vector<Slot<FaultRecord, FaultTag>> faults_;
  std::vector<Slot<LeaseRecord, LeaseTag>> leases_;
  std::vector<Slot<WindowRecord, WindowTag>> windows_;
  std::vector<Slot<LineRecord, LineTag>> lines_;
  std::vector<Slot<StreamRecord, StreamTag>> streams_;
  std::vector<Slot<LoanRecord, LoanTag>> loans_;
  std::vector<Slot<TrapRecord, TrapTag>> traps_;
  std::vector<Slot<PartRecord, PartTag>> parts_;
  std::vector<Slot<TraceRecord, TraceTag>> traces_;
  std::vector<TraceEntry> trace_ring_;
  std::vector<FrameView> frames_;
};

// ---------------------------------------------------------------------------
// SimHw — Deterministic host implementation of quark::core::HwDevice
// ---------------------------------------------------------------------------
struct MappedPage {
  PhysFrame frame;
  PageProt prot;
  bool device{false};
  bool operator==(const MappedPage&) const noexcept = default;
};

struct IoMapEntry {
  PhysFrame frame;
  DeviceAccess access;
  bool operator==(const IoMapEntry&) const noexcept = default;
};

struct DebugMark {
  u64 a{0};
  u64 b{0};
  bool operator==(const DebugMark&) const noexcept = default;
};

class SimHw {
 public:
  Granule granule{Granule::K4};
  u64 now_ns{1'000};
  u64 next_epoch{1};
  std::map<u32, std::map<u64, MappedPage>> spaces{};
  // Pages a test mapped straight into a space, outside any kernel mapping (Swift `direct`).
  std::set<std::pair<u32, u64>> direct{};
  std::map<u64, std::vector<u8>> ram{};
  std::vector<DebugMark> marks{};
  u64 sync_icache_count{0};
  u64 flush_count{0};
  std::vector<u32> flushed{};
  std::map<u32, std::map<u64, IoMapEntry>> iommu_maps{};
  std::map<u32, bool> iommu_blocked{};
  std::map<u16, bool> bus_master_enabled{};
  bool fail_io_sync{false};
  bool pending_io_sync{false};
  std::map<u32, SyncStatus> ctx_sync_override{};
  u32 io_sync_pending_polls{0};
  u64 next_io_sync_seq{1};
  u32 io_invalidates{0};  // Swift `ioInvalidates`: IOTLB invalidations issued
  bool fail_next_io_invalidate{false};  // the next io_invalidate's token alone reports Failed
  std::set<u64> failed_io_tokens{};
  mutable std::map<u64, u32> token_pending_polls{};
  qstd::Optional<u32> fail_io_map_after{};
  bool io_confines{true};
  u8 io_platform_smmus{0};
  std::vector<std::pair<u8, u16>> platform_binds{};  // every io_bind_platform (smmu, sid)
  u64 completed_flush_epoch{0xFFFF'FFFF'FFFF'FFFFull};
  bool fail_flushes{false};               // flush() epochs issued while set report Failed
  std::set<u64> failed_flush_epochs{};
  qstd::Optional<u32> fail_map_after{};
  // Swift `failMapDeviceAfter`, `failMsiRoute`, `failWireRoute`, `failIoBind`: failure injection
  // for the create-path rollback tests.
  qstd::Optional<u32> fail_map_device_after{};
  bool fail_msi_route{false};
  bool fail_wire_route{false};
  bool fail_io_bind{false};
  std::vector<qstd::Optional<Instant>> timers{};
  std::map<std::pair<u32, u8>, std::vector<u8>> frames{};
  std::deque<IoFault> io_faults{};
  u64 notified{0};
  std::vector<u16> kicks{};
  u64 violation_count{0};
  bool trap_on_violation{true};

  explicit SimHw(Granule g = Granule::K4) : granule(g), timers(8) {}

  bool operator==(const SimHw&) const = default;

  struct FunctionCall { u16 rid; FunctionMode mode; bool operator==(const FunctionCall&) const = default; };
  std::vector<FunctionCall> function_log{};  // every function_control, in order

  void enable_async_flushes() noexcept {
    completed_flush_epoch = (next_epoch > 0) ? (next_epoch - 1u) : 0u;
  }

  void complete_flushes() noexcept {
    completed_flush_epoch = (next_epoch > 0) ? (next_epoch - 1u) : 0u;
  }

  void advance_time(u64 delta_ns) noexcept { now_ns += delta_ns; }

  qstd::Optional<MappedPage> lookup_mapping(SlotIdx<DomainTag> space, u64 va) const noexcept {
    const u64 mask = ~(granule_bytes(granule) - 1u);
    const u64 page_va = va & mask;
    auto sit = spaces.find(space.raw());
    if (sit == spaces.end()) {
      return qstd::nullopt;
    }
    auto pit = sit->second.find(page_va);
    if (pit == sit->second.end()) {
      return qstd::nullopt;
    }
    return pit->second;
  }

  // -------------------------------------------------------------------------
  // HwDevice: Address spaces
  // -------------------------------------------------------------------------
  qstd::Expected<void, ResourceError> space_create(SlotIdx<DomainTag> space) {
    spaces[space.raw()] = {};
    return {};
  }

  FlushEpoch space_retire(SlotIdx<DomainTag> space) {
    spaces.erase(space.raw());
    ++flush_count;
    return FlushEpoch{next_epoch++};
  }

  qstd::Expected<void, ResourceError> map(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, PageProt prot, CoherenceClass) {
    if (spaces.find(space.raw()) == spaces.end()) {
      record_violation("map on uncreated or retired address space", space.raw(), va.raw);
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    if (!is_granule_aligned(va.raw)) {
      record_violation("map at unaligned virtual address", space.raw(), va.raw);
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    if (fail_map_after) {
      if (*fail_map_after == 0) {
        return qstd::Unexpected{ResourceError::ArenaExhausted};
      }
      fail_map_after = *fail_map_after - 1u;
    }
    const usize pg_bytes = static_cast<usize>(granule_bytes(granule));
    if (ram.find(frame.addr.raw) == ram.end()) {
      ram.emplace(frame.addr.raw, std::vector<u8>(pg_bytes, 0u));
    }
    spaces[space.raw()][va.raw] = MappedPage{frame, prot, false};
    return {};
  }

  /// Maps a page outside the kernel's mappings (test scratch); the agreement check skips it.
  qstd::Expected<void, ResourceError> map_direct(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, PageProt prot, CoherenceClass coh) {
    auto r = map(space, va, frame, prot, coh);
    if (r) direct.emplace(space.raw(), va.raw);
    return r;
  }

  qstd::Expected<void, ResourceError> map_device(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, DeviceAccess access) {
    if (fail_map_device_after) {
      if (*fail_map_device_after == 0u) return qstd::Unexpected{ResourceError::ArenaExhausted};
      --(*fail_map_device_after);
    }
    if (spaces.find(space.raw()) == spaces.end()) {
      record_violation("map_device on uncreated or retired address space", space.raw(), va.raw);
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    if (!is_granule_aligned(va.raw)) {
      record_violation("map_device at unaligned virtual address", space.raw(), va.raw);
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    const PageProt prot = (access == DeviceAccess::ReadWrite) ? PageProt::ReadWrite : PageProt::ReadOnly;
    spaces[space.raw()][va.raw] = MappedPage{frame, prot, true};
    return {};
  }

  void unmap(SlotIdx<DomainTag> space, Va va) {
    if (auto it = spaces.find(space.raw()); it != spaces.end()) {
      it->second.erase(va.raw);
    }
  }

  void protect(SlotIdx<DomainTag> space, Va va, PageProt prot) {
    if (auto sit = spaces.find(space.raw()); sit != spaces.end()) {
      if (auto pit = sit->second.find(va.raw); pit != sit->second.end()) {
        pit->second.prot = prot;
      }
    }
  }

  FlushEpoch flush(SlotIdx<DomainTag> space) {
    ++flush_count;
    flushed.push_back(space.raw());
    if (fail_flushes) failed_flush_epochs.insert(next_epoch);
    return FlushEpoch{next_epoch++};
  }

  SyncStatus flush_status(FlushEpoch epoch) const noexcept {
    if (failed_flush_epochs.count(epoch.raw) != 0u) return SyncStatus::Failed;
    return (epoch.raw <= completed_flush_epoch) ? SyncStatus::Done : SyncStatus::Pending;
  }

  // -------------------------------------------------------------------------
  // HwDevice: Memory contents & user pointer access
  // -------------------------------------------------------------------------
  void zero(PhysFrame frame) {
    ram[frame.addr.raw].assign(static_cast<usize>(granule_bytes(granule)), 0u);
  }

  void copy(PhysFrame src, PhysFrame dst) {
    const usize pg_bytes = static_cast<usize>(granule_bytes(granule));
    auto it = ram.find(src.addr.raw);
    if (it == ram.end()) {
      ram[dst.addr.raw].assign(pg_bytes, 0u);
    } else {
      ram[dst.addr.raw] = it->second;
    }
  }

  void write_frame(PhysFrame frame, usize off, qstd::Span<const u8> bytes) {
    auto& f = ram[frame.addr.raw];
    const usize pg_bytes = static_cast<usize>(granule_bytes(granule));
    if (f.size() < pg_bytes) f.resize(pg_bytes, 0u);
    for (usize i = 0; i < bytes.size() && off + i < pg_bytes; ++i) f[off + i] = bytes[i];
  }

  void read_frame(PhysFrame frame, usize off, qstd::Span<u8> out) const {
    const usize pg_bytes = static_cast<usize>(granule_bytes(granule));
    auto it = ram.find(frame.addr.raw);
    for (usize i = 0; i < out.size(); ++i) {
      out[i] = (it != ram.end() && off + i < it->second.size() && off + i < pg_bytes) ? it->second[off + i] : u8{0};
    }
  }

  void sync_instructions(PhysFrame) noexcept { ++sync_icache_count; }

  qstd::Expected<void, UserFault> read_user(
      SlotIdx<DomainTag> space, UserPtr va, qstd::Span<u8> out) const noexcept {
    auto sit = spaces.find(space.raw());
    if (sit == spaces.end()) {
      return qstd::Unexpected{UserFault::NotMapped};
    }
    const u64 pg_bytes = granule_bytes(granule);
    const u64 pg_mask = ~(pg_bytes - 1u);
    usize rem = out.size();
    u64 cur_va = va.raw();
    usize dst_off = 0;

    while (rem > 0) {
      if (cur_va >= kUserVaLimit) {
        return qstd::Unexpected{UserFault::NotMapped};
      }
      const u64 page_va = cur_va & pg_mask;
      const usize page_off = static_cast<usize>(cur_va - page_va);
      const usize chunk = std::min(rem, static_cast<usize>(pg_bytes) - page_off);

      auto pit = sit->second.find(page_va);
      if (pit == sit->second.end()) {
        return qstd::Unexpected{UserFault::NotMapped};
      }
      const auto& mp = pit->second;
      if (mp.device) {
        return qstd::Unexpected{UserFault::Device};
      }
      if (mp.prot == PageProt::None) {
        return qstd::Unexpected{UserFault::NotPermitted};
      }
      auto rit = ram.find(mp.frame.addr.raw);
      if (rit == ram.end()) {
        return qstd::Unexpected{UserFault::NotMapped};
      }
      for (usize i = 0; i < chunk; ++i) {
        out[dst_off + i] = rit->second[page_off + i];
      }
      cur_va += static_cast<u64>(chunk);
      dst_off += chunk;
      rem -= chunk;
    }
    return {};
  }

  qstd::Expected<void, UserFault> write_user(
      SlotIdx<DomainTag> space, UserPtr va, qstd::Span<const u8> data) {
    auto sit = spaces.find(space.raw());
    if (sit == spaces.end()) {
      return qstd::Unexpected{UserFault::NotMapped};
    }
    const u64 pg_bytes = granule_bytes(granule);
    const u64 pg_mask = ~(pg_bytes - 1u);
    usize rem = data.size();
    u64 cur_va = va.raw();
    usize src_off = 0;

    while (rem > 0) {
      if (cur_va >= kUserVaLimit) {
        return qstd::Unexpected{UserFault::NotMapped};
      }
      const u64 page_va = cur_va & pg_mask;
      const usize page_off = static_cast<usize>(cur_va - page_va);
      const usize chunk = std::min(rem, static_cast<usize>(pg_bytes) - page_off);

      auto pit = sit->second.find(page_va);
      if (pit == sit->second.end()) {
        return qstd::Unexpected{UserFault::NotMapped};
      }
      const auto& mp = pit->second;
      if (mp.device) {
        return qstd::Unexpected{UserFault::Device};
      }
      if (!page_prot_is_writable(mp.prot)) {
        return qstd::Unexpected{UserFault::NotPermitted};
      }
      auto& frame_bytes = ram[mp.frame.addr.raw];
      if (frame_bytes.size() < static_cast<usize>(pg_bytes)) {
        frame_bytes.resize(static_cast<usize>(pg_bytes), 0u);
      }
      for (usize i = 0; i < chunk; ++i) {
        frame_bytes[page_off + i] = data[src_off + i];
      }
      cur_va += static_cast<u64>(chunk);
      src_off += chunk;
      rem -= chunk;
    }
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: Config space & I/O ports
  // -------------------------------------------------------------------------
  u32 config_read(Rid, u16, AccessWidth) noexcept { return 0x8086'1234u; }
  void config_write(Rid, u16, AccessWidth, u32) noexcept {}
  void function_control(Rid rid, FunctionMode mode) {
    bus_master_enabled[rid.raw] = function_mode_is_master(mode);
    function_log.push_back({rid.raw, mode});
  }
  u32 port_read(u16 port, AccessWidth) noexcept { return static_cast<u32>(port); }
  void port_write(u16, AccessWidth, u32) noexcept {}

  // -------------------------------------------------------------------------
  // HwDevice: Interrupt lines
  // -------------------------------------------------------------------------
  qstd::Expected<MsiMessage, ValidationError> msi_route(
      SlotIdx<LineTag>, Rid, u16, CpuId) noexcept {
    if (fail_msi_route) return qstd::Unexpected{ValidationError::InvalidRange};
    return MsiMessage{PhysAddr{0xFEE0'0000ull}, 0u};
  }
  qstd::Expected<void, ValidationError> wire_route(
      SlotIdx<LineTag>, u16, TriggerMode, CpuId) noexcept {
    if (fail_wire_route) return qstd::Unexpected{ValidationError::InvalidRange};
    return {};
  }
  void line_mask(SlotIdx<LineTag>) noexcept {}
  void line_unmask(SlotIdx<LineTag>) noexcept {}
  IoSyncToken line_unroute(SlotIdx<LineTag>) noexcept { return IoSyncToken{0}; }

  // -------------------------------------------------------------------------
  // HwDevice: IOMMU
  // -------------------------------------------------------------------------
  IoCaps io_caps() const noexcept { return IoCaps{io_confines, 48u, true, io_platform_smmus}; }

  qstd::Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag> context, Rid) {
    if (fail_io_bind) return qstd::Unexpected{ResourceError::ArenaExhausted};
    iommu_maps.try_emplace(context.raw());
    iommu_blocked[context.raw()] = false;
    return {};
  }

  qstd::Expected<void, ResourceError> io_bind_platform(SlotIdx<DeviceCtxTag> context, u8 smmu, u16 sid) {
    platform_binds.emplace_back(smmu, sid);
    return io_bind(context, Rid{sid});
  }

  qstd::Expected<void, ResourceError> io_map(
      SlotIdx<DeviceCtxTag> context, IoPage iova_page, PhysFrame frame, DeviceAccess access) {
    if (fail_io_map_after) {
      if (*fail_io_map_after == 0u) {
        return qstd::Unexpected{ResourceError::ArenaExhausted};
      }
      --(*fail_io_map_after);
    }
    iommu_maps[context.raw()][iova_page.raw] = IoMapEntry{frame, access};
    return {};
  }

  void io_unmap(SlotIdx<DeviceCtxTag> context, IoPage iova_page) {
    if (auto it = iommu_maps.find(context.raw()); it != iommu_maps.end()) {
      it->second.erase(iova_page.raw);
    }
  }

  IoSyncToken io_block(SlotIdx<DeviceCtxTag> context) {
    iommu_blocked[context.raw()] = true;
    const u64 seq = (next_io_sync_seq++) & 0xFFFF'FFFFull;
    const u64 ctx_bits = static_cast<u64>(context.raw() & 0x7FFF'FFFFu) << 32u;
    return IoSyncToken{(1ull << 63u) | ctx_bits | seq};
  }

  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag> context) {
    ++io_invalidates;
    const u64 seq = (next_io_sync_seq++) & 0xFFFF'FFFFull;
    const u64 ctx_bits = static_cast<u64>(context.raw() & 0x7FFF'FFFFu) << 32u;
    const IoSyncToken tok{ctx_bits | seq};
    if (fail_next_io_invalidate) {
      fail_next_io_invalidate = false;
      failed_io_tokens.insert(tok.raw);
    }
    if (io_sync_pending_polls > 0u) {
      token_pending_polls[tok.raw] = io_sync_pending_polls;
    }
    return tok;
  }

  SyncStatus sync_status(IoSyncToken tok) const noexcept {
    if (auto pit = token_pending_polls.find(tok.raw); pit != token_pending_polls.end()) {
      if (pit->second > 0u) {
        --(pit->second);
        return SyncStatus::Pending;
      }
      token_pending_polls.erase(pit);
    }
    const u32 ctx = static_cast<u32>((tok.raw >> 32u) & 0x7FFF'FFFFu);
    if (auto it = ctx_sync_override.find(ctx); it != ctx_sync_override.end()) {
      return it->second;
    }
    if (fail_io_sync || failed_io_tokens.contains(tok.raw)) return SyncStatus::Failed;
    if (pending_io_sync) return SyncStatus::Pending;
    return SyncStatus::Done;
  }

  qstd::Optional<IoFault> io_next_fault() {
    if (io_faults.empty()) {
      return qstd::nullopt;
    }
    IoFault f = io_faults.front();
    io_faults.pop_front();
    return f;
  }

  // -------------------------------------------------------------------------
  // HwDevice: Thread frames & register images
  // -------------------------------------------------------------------------
  void thread_init(SlotIdx<ThreadTag> thread, UserPtr pc, UserPtr sp, u64 arg) {
    std::vector<u8> img(160, 0u);
    write_le64(img, 5, arg);
    write_le64(img, 15, pc.raw());
    write_le64(img, 16, sp.raw());
    write_le64(img, 17, 0x202ull);
    frames[{thread.raw(), static_cast<u8>(StateFlavor::General)}] = std::move(img);
    frames[{thread.raw(), static_cast<u8>(StateFlavor::Float)}] = std::vector<u8>(656, 0u);
  }

  void thread_set_tls(SlotIdx<ThreadTag> thread,
                      qstd::Optional<UserPtr> tls0,
                      qstd::Optional<UserPtr> tls1) {
    auto it = frames.find({thread.raw(), static_cast<u8>(StateFlavor::General)});
    if (it != frames.end()) {
      write_le64(it->second, 18, tls0 ? tls0->raw() : 0ull);
      write_le64(it->second, 19, tls1 ? tls1->raw() : 0ull);
    }
  }

  // Sim register image uses the AMD64 General layout: rax = word 0, rdx = word 3, rflags = word 17.
  void thread_emulate_return(SlotIdx<ThreadTag> thread, u64 r0, u64 r1, bool carry) {
    auto it = frames.find({thread.raw(), static_cast<u8>(StateFlavor::General)});
    if (it == frames.end()) return;
    write_le64(it->second, 0, r0);
    write_le64(it->second, 3, r1);
    const u64 rflags = read_le64(it->second, 17);
    write_le64(it->second, 17, carry ? (rflags | 1ull) : (rflags & ~1ull));
  }

  void thread_discard(SlotIdx<ThreadTag> thread) {
    frames.erase({thread.raw(), static_cast<u8>(StateFlavor::General)});
    frames.erase({thread.raw(), static_cast<u8>(StateFlavor::Float)});
  }

  usize state_len(StateFlavor flavor) const noexcept {
    return (flavor == StateFlavor::General) ? 160u : 656u;
  }

  usize state_read(SlotIdx<ThreadTag> thread, StateFlavor flavor, qstd::Span<u8> out) noexcept {
    const usize n = state_len(flavor);
    auto it = frames.find({thread.raw(), static_cast<u8>(flavor)});
    if (it != frames.end()) {
      for (usize i = 0; i < n; ++i) {
        out[i] = it->second[i];
      }
    } else {
      for (usize i = 0; i < n; ++i) {
        out[i] = 0u;
      }
    }
    return n;
  }

  qstd::Expected<void, ValidationError> state_write(
      SlotIdx<ThreadTag> thread, StateFlavor flavor, qstd::Span<const u8> image) {
    if (image.size() < state_len(flavor)) {
      return qstd::Unexpected{ValidationError::InvalidRange};
    }
    std::vector<u8> img(image.begin(), image.end());
    if (flavor == StateFlavor::General) {
      const u64 rip = read_le64(img, 15);
      const u64 rsp = read_le64(img, 16);
      const u64 rflags = read_le64(img, 17);
      const u64 tls0 = read_le64(img, 18);
      const u64 tls1 = read_le64(img, 19);
      if (rip == 0 || rip >= kUserVaLimit || rsp >= kUserVaLimit || tls0 >= kUserVaLimit ||
          tls1 >= kUserVaLimit) {
        return qstd::Unexpected{ValidationError::InvalidRange};
      }
      constexpr u64 kChoosable =
          0x1ull | 0x4ull | 0x10ull | 0x40ull | 0x80ull | 0x100ull | 0x400ull | 0x800ull |
          (u64{1} << 18u) | (u64{1} << 21u);
      write_le64(img, 17, (rflags & kChoosable) | 0x200ull | 0x2ull);
    }
    frames[{thread.raw(), static_cast<u8>(flavor)}] = std::move(img);
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: Time, cross-CPU notify, debug mark
  // -------------------------------------------------------------------------
  Instant now() const noexcept { return Instant{now_ns}; }

  void set_timer(CpuId cpu, qstd::Optional<Instant> at) noexcept {
    if (cpu.index() < timers.size()) {
      timers[cpu.index()] = at;
    }
  }

  void notify(CpuId cpu) {
    ++notified;
    kicks.push_back(cpu.raw);
  }

  void debug_mark(u64 a, u64 b) { marks.push_back(DebugMark{a, b}); }

 private:
  bool is_granule_aligned(u64 addr) const noexcept {
    return (addr & (granule_bytes(granule) - 1u)) == 0;
  }

  void record_violation(const char* reason, u32 space, u64 va) noexcept {
    ++violation_count;
    if (trap_on_violation) {
      std::fprintf(stderr, "SimHw violation: %s (space=%u va=0x%llx)\n",
                   reason, space, static_cast<unsigned long long>(va));
      __builtin_trap();
    }
  }

  static void write_le64(std::vector<u8>& buf, usize word, u64 v) noexcept {
    const usize base = word * 8;
    for (usize i = 0; i < 8; ++i) {
      buf[base + i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
    }
  }

  static u64 read_le64(const std::vector<u8>& buf, usize word) noexcept {
    const usize base = word * 8;
    u64 v = 0;
    for (usize i = 0; i < 8; ++i) {
      v |= static_cast<u64>(buf[base + i]) << (i * 8u);
    }
    return v;
  }
};

static_assert(HwDevice<SimHw>, "SimHw must satisfy quark::core::HwDevice");

// Non-template wrappers instantiated once in quark_sim (src/sim/sim_kernel.cpp)
// so host test files don't re-instantiate Kernel::boot<SimHw> / Kernel::entry<SimHw>.
qstd::Expected<Kernel::BootResult, SyscallError> sim_boot(
    SimHw& hw, BootConfig config, KernelArenas&& arenas) noexcept;

Exit sim_entry(Kernel& k, SimHw& hw, CpuId cpu, Entry event) noexcept;

/// Swift `checkHwAgreement`: the first way `hw` disagrees with the kernel's translations, or
/// none. 1 a page no mapping covers; 2 a different frame; 3 device and ordinary mappings
/// disagree; 4 wider permission than the mapping; 5 an active loan page missing from the
/// IOMMU or different there; 6 an IOMMU page no loan accounts for.
inline qstd::Optional<u8> hw_disagreement(const Kernel& k, const SimHw& hw) {
  std::map<std::pair<u32, u64>, Translation> expected{};
  k.for_each_translation([&](const Translation& t) { expected.emplace(std::pair{t.space.raw(), t.va.raw}, t); });
  for (const auto& [space, pages] : hw.spaces) {
    for (const auto& [va, page] : pages) {
      const std::pair<u32, u64> key{space, va};
      if (hw.direct.contains(key)) continue;
      auto it = expected.find(key);
      if (it == expected.end()) return u8{1};
      const Translation& t = it->second;
      if (!t.frame || *t.frame != page.frame) return u8{2};
      if (page.device != t.device) return u8{3};
      const bool narrower = page.prot == t.prot || page.prot == PageProt::None ||
                            (page.prot == PageProt::ReadOnly &&
                             (t.prot == PageProt::ReadWrite || t.prot == PageProt::ReadExec));
      if (!narrower) return u8{4};
    }
  }
  std::map<std::pair<u32, u64>, IoTranslation> io{};
  k.for_each_io_translation([&](const IoTranslation& t) { io.emplace(std::pair{t.context.raw(), t.iova.raw}, t); });
  for (const auto& [key, t] : io) {
    if (!t.active) continue;
    auto cit = hw.iommu_maps.find(key.first);
    if (cit == hw.iommu_maps.end()) return u8{5};
    auto pit = cit->second.find(key.second);
    if (pit == cit->second.end() || !t.frame || pit->second.frame != *t.frame || pit->second.access != t.access) {
      return u8{5};
    }
  }
  for (const auto& [ctx, pages] : hw.iommu_maps) {
    for (const auto& [iova, entry] : pages) {
      (void)entry;
      if (!io.contains(std::pair{ctx, iova})) return u8{6};
    }
  }
  return qstd::nullopt;
}

}  // namespace quark::sim

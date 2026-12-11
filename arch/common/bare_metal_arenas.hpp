// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// Requires prior module imports: `import quark.std; import quark.abi; import quark.core;`

// Tracing capacity (docs/05 §4). `QUARK_TRACE_SESSIONS` is 0..8 (0 compiles tracing out: TRACE_OPEN
// returns UNSUPPORTED); `QUARK_TRACE_RING_RECORDS` is the number of 48-byte records per session ring.
#ifndef QUARK_TRACE_SESSIONS
#define QUARK_TRACE_SESSIONS 4
#endif
#ifndef QUARK_TRACE_RING_RECORDS
#define QUARK_TRACE_RING_RECORDS 1024
#endif
static_assert(QUARK_TRACE_SESSIONS >= 0 && QUARK_TRACE_SESSIONS <= 8,
              "QUARK_TRACE_SESSIONS is the width of the trace_observers bitmap: 0..8");
static_assert(QUARK_TRACE_RING_RECORDS >= 1, "QUARK_TRACE_RING_RECORDS must be at least 1");

namespace quark::arch {

inline constexpr qstd::usize kTraceSessions = QUARK_TRACE_SESSIONS;
inline constexpr qstd::usize kTraceRingRecords = QUARK_TRACE_RING_RECORDS;
// A zero-length array is not allowed, so storage is at least one session; the arena says how many are used.
inline constexpr qstd::usize kTraceStore = kTraceSessions != 0 ? kTraceSessions : 1;

// Zero-initialized static .bss backing for bare-metal KernelArenas.
// All fields default-initialize to zero so CheckNoRuntimeBloat keeps .data minimal.
template <qstd::usize MaxDomains, qstd::usize MaxThreads, qstd::usize MaxMemories,
          qstd::usize MaxPageChunks, qstd::usize MaxRegions, qstd::usize MaxMappings,
          qstd::usize MaxCapChunks, qstd::usize MaxCapDirs, qstd::usize MaxFrames,
          qstd::usize MaxEndpoints = 8, qstd::usize MaxSignals = 8, qstd::usize MaxScheds = 8,
          qstd::usize MaxSuspends = 8, qstd::usize MaxHwObjects = 4, qstd::usize MaxWaitSets = 4>
struct BareMetalArenaBacking {
  qstd::Array<quark::core::Slot<quark::core::DomainRecord, quark::core::DomainTag>, MaxDomains>
      domains{};
  qstd::Array<quark::core::Slot<quark::core::ThreadRecord, quark::core::ThreadTag>, MaxThreads>
      threads{};
  qstd::Array<quark::core::Slot<quark::core::SchedRecord, quark::core::SchedTag>, MaxScheds> scheds{};
  qstd::Array<quark::core::Slot<quark::core::MemoryRecord, quark::core::MemoryTag>, MaxMemories>
      memories{};
  qstd::Array<quark::core::Slot<quark::core::PageChunkRecord, quark::core::PageChunkTag>,
              MaxPageChunks>
      page_chunks{};
  qstd::Array<quark::core::Slot<quark::core::RegionRecord, quark::core::RegionTag>, MaxRegions>
      regions{};
  qstd::Array<quark::core::Slot<quark::core::MappingRecord, quark::core::MapRecTag>, MaxMappings>
      mappings{};
  qstd::Array<quark::core::Slot<quark::core::CapChunkRecord, quark::core::CapChunkTag>,
              MaxCapChunks>
      cap_chunks{};
  qstd::Array<quark::core::Slot<quark::core::CapDirRecord, quark::core::CapDirTag>, MaxCapDirs>
      cap_dirs{};
  qstd::Array<quark::core::Slot<quark::core::EndpointRecord, quark::core::EndpointTag>,
              MaxEndpoints>
      endpoints{};
  qstd::Array<quark::core::Slot<quark::core::CallRecord, quark::core::CallTag>, 2 * MaxThreads> calls{};  // one fault-call slot per thread + IPC
  qstd::Array<quark::core::Slot<quark::core::SignalRecord, quark::core::SignalTag>, MaxSignals> signals{};
  qstd::Array<quark::core::Slot<quark::core::WaitSetRecord, quark::core::WaitSetTag>, MaxWaitSets>
      waitsets{};
  qstd::Array<quark::core::Slot<quark::core::RegRecord, quark::core::RegTag>, MaxWaitSets * 4u>
      regs{};
  qstd::Array<quark::core::Slot<quark::core::AddrRec, quark::core::AddrRecTag>, 8> addr_recs{};
  qstd::Array<quark::core::Slot<quark::core::SuspendRecord, quark::core::SuspendTag>, MaxSuspends>
      suspends{};
  qstd::Array<quark::core::Slot<quark::core::FaultRecord, quark::core::FaultTag>, MaxThreads> faults{};  // one per thread (preallocated)
  qstd::Array<quark::core::Slot<quark::core::LeaseRecord, quark::core::LeaseTag>, MaxHwObjects>
      leases{};
  qstd::Array<quark::core::Slot<quark::core::WindowRecord, quark::core::WindowTag>, MaxHwObjects>
      windows{};
  qstd::Array<quark::core::Slot<quark::core::LineRecord, quark::core::LineTag>, MaxHwObjects>
      lines{};
  qstd::Array<quark::core::Slot<quark::core::StreamRecord, quark::core::StreamTag>, MaxHwObjects>
      streams{};
  qstd::Array<quark::core::Slot<quark::core::LoanRecord, quark::core::LoanTag>, MaxHwObjects * 2u>
      loans{};
  qstd::Array<quark::core::Slot<quark::core::TrapRecord, quark::core::TrapTag>, MaxHwObjects>
      traps{};
  qstd::Array<quark::core::Slot<quark::core::PartRecord, quark::core::PartTag>, MaxHwObjects>
      parts{};
  qstd::Array<quark::core::Slot<quark::core::TraceRecord, quark::core::TraceTag>, kTraceStore> traces{};
  qstd::Array<quark::core::TraceEntry, kTraceStore * kTraceRingRecords> trace_ring{};
  qstd::Array<quark::core::FrameView, MaxFrames> frames{};

  quark::core::KernelArenas init(quark::abi::Granule g = quark::abi::Granule::K4) noexcept {
    using namespace quark::core;
    KernelArenas a{};
    a.domains = Arena<DomainRecord, DomainTag>::init(domains);
    a.threads = Arena<ThreadRecord, ThreadTag>::init(threads);
    a.scheds = Arena<SchedRecord, SchedTag>::init(scheds);
    a.memories = Arena<MemoryRecord, MemoryTag>::init(memories);
    a.page_chunks = Arena<PageChunkRecord, PageChunkTag>::init(page_chunks);
    a.regions = Arena<RegionRecord, RegionTag>::init(regions);
    a.mappings = Arena<MappingRecord, MapRecTag>::init(mappings);
    a.cap_chunks = Arena<CapChunkRecord, CapChunkTag>::init(cap_chunks);
    a.cap_dirs = Arena<CapDirRecord, CapDirTag>::init(cap_dirs);
    a.endpoints = Arena<EndpointRecord, EndpointTag>::init(endpoints);
    a.calls = Arena<CallRecord, CallTag>::init(calls);
    a.signals = Arena<SignalRecord, SignalTag>::init(signals);
    a.waitsets = Arena<WaitSetRecord, WaitSetTag>::init(waitsets);
    a.regs = Arena<RegRecord, RegTag>::init(regs);
    a.addr_recs = Arena<AddrRec, AddrRecTag>::init(addr_recs);
    a.suspends = Arena<SuspendRecord, SuspendTag>::init(suspends);
    a.faults = Arena<FaultRecord, FaultTag>::init(faults);
    a.leases = Arena<LeaseRecord, LeaseTag>::init(leases);
    a.windows = Arena<WindowRecord, WindowTag>::init(windows);
    a.lines = Arena<LineRecord, LineTag>::init(lines);
    a.streams = Arena<StreamRecord, StreamTag>::init(streams);
    a.loans = Arena<LoanRecord, LoanTag>::init(loans);
    a.traps = Arena<TrapRecord, TrapTag>::init(traps);
    a.parts = Arena<PartRecord, PartTag>::init(parts);
    a.traces = Arena<TraceRecord, TraceTag>::init(
        qstd::Span<Slot<TraceRecord, TraceTag>>(traces.data(), kTraceSessions));
    a.trace_ring = qstd::Span<TraceEntry>(trace_ring.data(), kTraceSessions * kTraceRingRecords);
    a.frames = FrameTable::init(frames, g);
    return a;
  }
};

}  // namespace quark::arch

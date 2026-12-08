// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"

import quark.std;
import quark.abi;
import quark.core;

#if defined(QUARK_BENCH_NO_IOTLB_DRAIN) || defined(QUARK_BENCH_NO_WX_SYNC) || \
    defined(QUARK_BENCH_NO_PCI_SEVER)
#error "Benchmark hardening bypass flags are forbidden in bare-metal kernel builds"
#endif

namespace {

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;

// Static .bss backing for bare-metal Kernel boot verification.
// If any Slot<Record, Tag> or FrameView fails to zero-init, CheckNoRuntimeBloat catches it!
constinit Array<Slot<DomainRecord, DomainTag>, 4> g_domains{};
constinit Array<Slot<ThreadRecord, ThreadTag>, 8> g_threads{};
constinit Array<Slot<SchedRecord, SchedTag>, 8> g_scheds{};
constinit Array<Slot<MemoryRecord, MemoryTag>, 8> g_memories{};
constinit Array<Slot<PageChunkRecord, PageChunkTag>, 16> g_page_chunks{};
constinit Array<Slot<RegionRecord, RegionTag>, 8> g_regions{};
constinit Array<Slot<MappingRecord, MapRecTag>, 16> g_mappings{};
constinit Array<Slot<CapChunkRecord, CapChunkTag>, 8> g_cap_chunks{};
constinit Array<Slot<CapDirRecord, CapDirTag>, 4> g_cap_dirs{};
constinit Array<Slot<EndpointRecord, EndpointTag>, 8> g_endpoints{};
constinit Array<Slot<CallRecord, CallTag>, 8> g_calls{};
constinit Array<Slot<SignalRecord, SignalTag>, 8> g_signals{};
constinit Array<Slot<WaitSetRecord, WaitSetTag>, 4> g_waitsets{};
constinit Array<Slot<RegRecord, RegTag>, 8> g_regs{};
constinit Array<Slot<AddrRec, AddrRecTag>, 8> g_addr_recs{};
constinit Array<Slot<SuspendRecord, SuspendTag>, 8> g_suspends{};
constinit Array<Slot<FaultRecord, FaultTag>, 8> g_faults{};
constinit Array<Slot<LeaseRecord, LeaseTag>, 4> g_leases{};
constinit Array<Slot<WindowRecord, WindowTag>, 4> g_windows{};
constinit Array<Slot<LineRecord, LineTag>, 4> g_lines{};
constinit Array<Slot<StreamRecord, StreamTag>, 4> g_streams{};
constinit Array<Slot<LoanRecord, LoanTag>, 4> g_loans{};
constinit Array<Slot<TrapRecord, TrapTag>, 4> g_traps{};
constinit Array<Slot<PartRecord, PartTag>, 4> g_parts{};
constinit Array<FrameView, 32> g_frames{};

struct BareMetalConsole {
  void console_write(const char* msg) noexcept { arch_console_write(msg); }
  void poweroff(u8 code) noexcept { arch_poweroff(code); }
};

static_assert(BootConsole<BareMetalConsole>, "BareMetalConsole must satisfy BootConsole");

// Minimal bare-metal stub HwDevice to verify Kernel::boot + Kernel::entry on all 3 arches.
struct BareMetalStubHw {
  u64 now_ns{1000};
  u64 next_epoch{1};

  Expected<void, ResourceError> space_create(SlotIdx<DomainTag>) noexcept { return {}; }
  FlushEpoch space_retire(SlotIdx<DomainTag>) noexcept { return FlushEpoch{next_epoch++}; }
  Expected<void, ResourceError> map(
      SlotIdx<DomainTag>, Va, PhysFrame, PageProt, CoherenceClass) noexcept { return {}; }
  Expected<void, ResourceError> map_device(
      SlotIdx<DomainTag>, Va, PhysFrame, DeviceAccess) noexcept { return {}; }
  void unmap(SlotIdx<DomainTag>, Va) noexcept {}
  void protect(SlotIdx<DomainTag>, Va, PageProt) noexcept {}
  FlushEpoch flush(SlotIdx<DomainTag>) noexcept { return FlushEpoch{next_epoch++}; }
  SyncStatus flush_status(FlushEpoch) const noexcept { return SyncStatus::Done; }

  void zero(PhysFrame) noexcept {}
  void copy(PhysFrame, PhysFrame) noexcept {}
  void sync_instructions(PhysFrame) noexcept {}
  Expected<void, UserFault> read_user(SlotIdx<DomainTag>, UserPtr, Span<u8>) const noexcept {
    return {};
  }
  Expected<void, UserFault> write_user(SlotIdx<DomainTag>, UserPtr, Span<const u8>) noexcept {
    return {};
  }

  u32 config_read(Rid, u16, AccessWidth) noexcept { return 0; }
  void config_write(Rid, u16, AccessWidth, u32) noexcept {}
  void function_control(Rid, FunctionMode) noexcept {}
  u32 port_read(u16, AccessWidth) noexcept { return 0; }
  void port_write(u16, AccessWidth, u32) noexcept {}

  Expected<MsiMessage, ValidationError> msi_route(
      SlotIdx<LineTag>, Rid, u16, CpuId) noexcept {
    return MsiMessage{PhysAddr{0}, 0u};
  }
  Expected<void, ValidationError> wire_route(
      SlotIdx<LineTag>, u16, TriggerMode, CpuId) noexcept { return {}; }
  void line_mask(SlotIdx<LineTag>) noexcept {}
  void line_unmask(SlotIdx<LineTag>) noexcept {}
  IoSyncToken line_unroute(SlotIdx<LineTag>) noexcept { return IoSyncToken{0}; }

  IoCaps io_caps() const noexcept { return IoCaps{true, 48u, true}; }
  Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag>, Rid) noexcept { return {}; }
  Expected<void, ResourceError> io_map(
      SlotIdx<DeviceCtxTag>, IoPage, PhysFrame, DeviceAccess) noexcept { return {}; }
  void io_unmap(SlotIdx<DeviceCtxTag>, IoPage) noexcept {}
  IoSyncToken io_block(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  SyncStatus sync_status(IoSyncToken) const noexcept { return SyncStatus::Done; }
  Optional<IoFault> io_next_fault() noexcept { return nullopt; }

  void thread_init(SlotIdx<ThreadTag>, UserPtr, UserPtr, u64) noexcept {}
  void thread_set_tls(SlotIdx<ThreadTag>, Optional<UserPtr>, Optional<UserPtr>) noexcept {}
  void thread_discard(SlotIdx<ThreadTag>) noexcept {}
  usize state_len(StateFlavor) const noexcept { return 160u; }
  usize state_read(SlotIdx<ThreadTag>, StateFlavor, Span<u8>) noexcept { return 0u; }
  Expected<void, ValidationError> state_write(
      SlotIdx<ThreadTag>, StateFlavor, Span<const u8>) noexcept { return {}; }

  Instant now() const noexcept { return Instant{now_ns}; }
  void set_timer(CpuId, Optional<Instant>) noexcept {}
  void notify(CpuId) noexcept {}
  void debug_mark(u64, u64) noexcept {}
};

static_assert(HwDevice<BareMetalStubHw>, "BareMetalStubHw must satisfy HwDevice");

KernelArenas init_bare_metal_arenas() noexcept {
  KernelArenas a{};
  a.domains = Arena<DomainRecord, DomainTag>::init(g_domains);
  a.threads = Arena<ThreadRecord, ThreadTag>::init(g_threads);
  a.scheds = Arena<SchedRecord, SchedTag>::init(g_scheds);
  a.memories = Arena<MemoryRecord, MemoryTag>::init(g_memories);
  a.page_chunks = Arena<PageChunkRecord, PageChunkTag>::init(g_page_chunks);
  a.regions = Arena<RegionRecord, RegionTag>::init(g_regions);
  a.mappings = Arena<MappingRecord, MapRecTag>::init(g_mappings);
  a.cap_chunks = Arena<CapChunkRecord, CapChunkTag>::init(g_cap_chunks);
  a.cap_dirs = Arena<CapDirRecord, CapDirTag>::init(g_cap_dirs);
  a.endpoints = Arena<EndpointRecord, EndpointTag>::init(g_endpoints);
  a.calls = Arena<CallRecord, CallTag>::init(g_calls);
  a.signals = Arena<SignalRecord, SignalTag>::init(g_signals);
  a.waitsets = Arena<WaitSetRecord, WaitSetTag>::init(g_waitsets);
  a.regs = Arena<RegRecord, RegTag>::init(g_regs);
  a.addr_recs = Arena<AddrRec, AddrRecTag>::init(g_addr_recs);
  a.suspends = Arena<SuspendRecord, SuspendTag>::init(g_suspends);
  a.faults = Arena<FaultRecord, FaultTag>::init(g_faults);
  a.leases = Arena<LeaseRecord, LeaseTag>::init(g_leases);
  a.windows = Arena<WindowRecord, WindowTag>::init(g_windows);
  a.lines = Arena<LineRecord, LineTag>::init(g_lines);
  a.streams = Arena<StreamRecord, StreamTag>::init(g_streams);
  a.loans = Arena<LoanRecord, LoanTag>::init(g_loans);
  a.traps = Arena<TrapRecord, TrapTag>::init(g_traps);
  a.parts = Arena<PartRecord, PartTag>::init(g_parts);
  a.frames = FrameTable::init(g_frames, Granule::K4);
  return a;
}

}  // namespace

extern "C" [[noreturn]] void kmain(void) {
  BareMetalConsole console{};
  BareMetalStubHw stub_hw{};
  BootConfig cfg{};

  u8 rc = 1;
  if (auto booted = Kernel::boot(stub_hw, cfg, init_bare_metal_arenas()); booted) {
    Kernel k = move(booted->kernel);
    const auto inv0 = k.check_invariants();
    stub_hw.now_ns = 42'000u;
    const Exit ex = k.entry(stub_hw, CpuId::boot(),
                            EntrySyscall{syscall::kTimeNow, {0, 0, 0, 0, 0, 0}});
    const auto inv1 = k.check_invariants();
    const auto comp = k.last_completion(booted->handles.root_thread);
    if (inv0 && inv1 && ex.holds<ExitRun>() && comp && comp->status == Status::Ok &&
        comp->r0 == 42'000u) {
      rc = boot_smoke(console);
    }
  }
  console.poweroff(rc);
  for (;;) {
  }
}

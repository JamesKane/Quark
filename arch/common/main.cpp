// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"

import quark.std;
import quark.abi;
import quark.core;

#include "bare_metal_arenas.hpp"

#if defined(QUARK_BENCH_NO_IOTLB_DRAIN) || defined(QUARK_BENCH_NO_WX_SYNC) || \
    defined(QUARK_BENCH_NO_PCI_SEVER)
#error "Benchmark hardening bypass flags are forbidden in bare-metal kernel builds"
#endif

namespace {

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;

constinit quark::arch::BareMetalArenaBacking<4, 8, 8, 16, 8, 16, 8, 4, 32> g_arenas{};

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
  void write_frame(PhysFrame, usize, Span<const u8>) noexcept {}
  void read_frame(PhysFrame, usize, Span<u8>) const noexcept {}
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
  // No platform SMMU is driven here (`io_caps().platform_smmus` is 0).
  Expected<void, ResourceError> io_bind_platform(SlotIdx<DeviceCtxTag>, u8, u16) noexcept {
    return Unexpected{ResourceError::ArenaExhausted};
  }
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
  void thread_emulate_return(SlotIdx<ThreadTag>, u64, u64, bool) noexcept {}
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

}  // namespace

extern "C" [[noreturn]] void kmain(void) {
  BareMetalConsole console{};
  BareMetalStubHw stub_hw{};
  BootConfig cfg{};

  u8 rc = 1;
  if (auto booted = Kernel::boot(stub_hw, cfg, g_arenas.init()); booted) {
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

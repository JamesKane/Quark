// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"

#include <stddef.h>
#include <stdint.h>

import quark.std;
import quark.abi;
import quark.core;

namespace {

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;

// Tie C++ struct layout strictly to arch/arm64/vectors.S offsets
static_assert(offsetof(Arm64TrapFrame, x) == 0);
static_assert(offsetof(Arm64TrapFrame, sp_el0) == 248);
static_assert(offsetof(Arm64TrapFrame, elr_el1) == 256);
static_assert(offsetof(Arm64TrapFrame, spsr_el1) == 264);
static_assert(offsetof(Arm64TrapFrame, tpidr_el0) == 272);
static_assert(offsetof(Arm64TrapFrame, tpidrro_el0) == 280);
static_assert(offsetof(Arm64TrapFrame, fp) == 288);
static_assert(offsetof(Arm64FpState, fpcr) == 512);
static_assert(offsetof(Arm64FpState, fpsr) == 520);
static_assert(sizeof(Arm64FpState) == 528);

constexpr usize kMaxDomains = 4;
constexpr usize kMaxThreads = 8;
constexpr usize kMaxFrames = 64;
constexpr usize kMaxPtPages = 32;
constexpr u64 kPageSize = 4096ull;
constexpr u64 kArm64VaLimit = 1ull << 39u;  // Matches TCR_EL1.T0SZ = 25 in boot.S

// Static .bss backing for kernel arenas
constinit Array<Slot<DomainRecord, DomainTag>, kMaxDomains> g_domains{};
constinit Array<Slot<ThreadRecord, ThreadTag>, kMaxThreads> g_threads{};
constinit Array<Slot<SchedRecord, SchedTag>, 8> g_scheds{};
constinit Array<Slot<MemoryRecord, MemoryTag>, 16> g_memories{};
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
constinit Array<FrameView, kMaxFrames> g_frames{};

// Real 4 KiB-aligned physical RAM pool for FrameTable frames, page tables & bootstrap scratch
alignas(4096) u8 g_phys_pool[kMaxFrames * kPageSize]{};
alignas(4096) u64 g_pt_pool[kMaxPtPages][512]{};
alignas(4096) u8 g_boot_scratch_page[kPageSize]{};

void write_hex64(u64 v) noexcept {
  char buf[19];
  buf[0] = '0';
  buf[1] = 'x';
  for (usize i = 0; i < 16; ++i) {
    const u8 nib = static_cast<u8>((v >> ((15u - i) * 4u)) & 0xFu);
    buf[2 + i] = static_cast<char>((nib < 10u) ? ('0' + nib) : ('a' + (nib - 10u)));
  }
  buf[18] = '\0';
  arch_console_write(buf);
}

struct BareMetalConsole {
  void console_write(const char* msg) noexcept { arch_console_write(msg); }
  void poweroff(u8 code) noexcept { arch_poweroff(code); }
};

static_assert(BootConsole<BareMetalConsole>, "BareMetalConsole must satisfy BootConsole");

// ---------------------------------------------------------------------------
// Real AArch64 HwDevice (3-level 4 KiB MMU, EL0 TrapFrames+FP, CNTVCT_EL0)
// ---------------------------------------------------------------------------
struct Arm64Hw {
  static constexpr u64 kPteValid = 1ull << 0;
  static constexpr u64 kPteTableOrPage = 1ull << 1;
  static constexpr u64 kPteAttrNormal = 1ull << 2;   // MAIR Attr1 = Normal WBWA
  static constexpr u64 kPteAttrDevice = 0ull << 2;   // MAIR Attr0 = Device-nGnRnE
  static constexpr u64 kPteApEl0Rw = 1ull << 6;      // AP[2:1] = 01 (EL0+EL1 RW)
  static constexpr u64 kPteApEl0Ro = 3ull << 6;      // AP[2:1] = 11 (EL0+EL1 RO)
  static constexpr u64 kPteShInner = 3ull << 8;      // Inner Shareable
  static constexpr u64 kPteAf = 1ull << 10;          // Access Flag
  static constexpr u64 kPteNg = 1ull << 11;          // Not-Global (per-ASID TLB isolation!)
  static constexpr u64 kPtePxn = 1ull << 53;         // Privileged Execute-Never
  static constexpr u64 kPteUxn = 1ull << 54;         // Unprivileged Execute-Never
  static constexpr u64 kPteAddrMask = 0x0000'FFFF'FFFF'F000ull;

  static constexpr usize kGeneralStateBytes = offsetof(Arm64TrapFrame, fp);
  static constexpr usize kFloatStateBytes = sizeof(Arm64FpState);

  Array<bool, kMaxPtPages> pt_used{};
  Array<u64*, kMaxDomains> domain_l1{};
  Array<Arm64TrapFrame, kMaxThreads> trap_frames{};
  Array<bool, kMaxThreads> completion_pending{};
  u64 next_epoch{0};
  bool saw_expected_mark{false};

  static Optional<u64> frame_to_pa(PhysFrame f) noexcept {
    if (f.addr.raw < kPageSize || (f.addr.raw & (kPageSize - 1ull)) != 0u) return nullopt;
    const u64 offset = f.addr.raw - kPageSize;
    if (offset >= sizeof(g_phys_pool)) return nullopt;
    return reinterpret_cast<u64>(g_phys_pool) + offset;
  }

  static u64 pte_for_normal(u64 pa, PageProt prot) noexcept {
    u64 pte = (pa & kPteAddrMask) | kPteValid | kPteTableOrPage | kPteAttrNormal |
              kPteShInner | kPteAf | kPteNg | kPtePxn;
    switch (prot) {
      case PageProt::ReadOnly:  return pte | kPteApEl0Ro | kPteUxn;
      case PageProt::ReadWrite: return pte | kPteApEl0Rw | kPteUxn;
      case PageProt::ReadExec:  return pte | kPteApEl0Ro;  // UXN=0 (EL0 exec), RO (W^X!)
      case PageProt::None:      return 0ull;
    }
    return 0ull;
  }

  static u64 pte_for_device(u64 pa, DeviceAccess acc) noexcept {
    const u64 ap = (acc == DeviceAccess::ReadWrite) ? kPteApEl0Rw : kPteApEl0Ro;
    return (pa & kPteAddrMask) | kPteValid | kPteTableOrPage | kPteAttrDevice |
           kPteAf | kPteNg | kPtePxn | kPteUxn | ap;
  }

  u64* alloc_pt() noexcept {
    for (usize i = 0; i < kMaxPtPages; ++i) {
      if (!pt_used[i]) {
        pt_used[i] = true;
        for (usize j = 0; j < 512; ++j) g_pt_pool[i][j] = 0ull;
        return g_pt_pool[i];
      }
    }
    return nullptr;
  }

  void free_pt(u64* tbl) noexcept {
    const u64 base = reinterpret_cast<u64>(g_pt_pool);
    const u64 addr = reinterpret_cast<u64>(tbl);
    if (addr < base) return;
    const usize idx = static_cast<usize>((addr - base) / kPageSize);
    if (idx < kMaxPtPages) pt_used[idx] = false;
  }

  u64* walk_or_create_l3(SlotIdx<DomainTag> space, Va va, bool create) noexcept {
    if (va.raw >= kArm64VaLimit) return nullptr;
    if (space.index() >= kMaxDomains || domain_l1[space.index()] == nullptr) return nullptr;
    const usize l1_i = static_cast<usize>((va.raw >> 30u) & 0x1FFu);
    const usize l2_i = static_cast<usize>((va.raw >> 21u) & 0x1FFu);
    const usize l3_i = static_cast<usize>((va.raw >> 12u) & 0x1FFu);
    if (l1_i < 2u) return nullptr;  // Never touch kernel identity map slots 0..1

    u64* l1 = domain_l1[space.index()];
    if ((l1[l1_i] & kPteValid) == 0u) {
      if (!create) return nullptr;
      u64* l2 = alloc_pt();
      if (l2 == nullptr) return nullptr;
      l1[l1_i] = (reinterpret_cast<u64>(l2) & kPteAddrMask) | kPteValid | kPteTableOrPage;
    }
    auto* l2 = reinterpret_cast<u64*>(l1[l1_i] & kPteAddrMask);
    if ((l2[l2_i] & kPteValid) == 0u) {
      if (!create) return nullptr;
      u64* l3 = alloc_pt();
      if (l3 == nullptr) return nullptr;
      l2[l2_i] = (reinterpret_cast<u64>(l3) & kPteAddrMask) | kPteValid | kPteTableOrPage;
    }
    auto* l3 = reinterpret_cast<u64*>(l2[l2_i] & kPteAddrMask);
    return &l3[l3_i];
  }

  const u64* walk_l3_const(SlotIdx<DomainTag> space, Va va) const noexcept {
    if (va.raw >= kArm64VaLimit) return nullptr;
    if (space.index() >= kMaxDomains || domain_l1[space.index()] == nullptr) return nullptr;
    const usize l1_i = static_cast<usize>((va.raw >> 30u) & 0x1FFu);
    const usize l2_i = static_cast<usize>((va.raw >> 21u) & 0x1FFu);
    const usize l3_i = static_cast<usize>((va.raw >> 12u) & 0x1FFu);
    if (l1_i < 2u) return nullptr;
    const u64* l1 = domain_l1[space.index()];
    if ((l1[l1_i] & kPteValid) == 0u) return nullptr;
    const auto* l2 = reinterpret_cast<const u64*>(l1[l1_i] & kPteAddrMask);
    if ((l2[l2_i] & kPteValid) == 0u) return nullptr;
    const auto* l3 = reinterpret_cast<const u64*>(l2[l2_i] & kPteAddrMask);
    return &l3[l3_i];
  }

  u64 ttbr0_for(SlotIdx<DomainTag> space) const noexcept {
    if (space.index() >= kMaxDomains || domain_l1[space.index()] == nullptr) {
      return reinterpret_cast<u64>(boot_l1_table);
    }
    // Use bounded slot index + 1 (guaranteed within 8-bit ASID field)
    const u64 asid = static_cast<u64>(space.index() + 1u) << 48u;
    return asid | (reinterpret_cast<u64>(domain_l1[space.index()]) & kPteAddrMask);
  }

  // -------------------------------------------------------------------------
  // HwDevice: Address spaces
  // -------------------------------------------------------------------------
  Expected<void, ResourceError> space_create(SlotIdx<DomainTag> space) noexcept {
    if (space.index() >= kMaxDomains) return Unexpected{ResourceError::ArenaExhausted};
    u64* l1 = alloc_pt();
    if (l1 == nullptr) return Unexpected{ResourceError::ArenaExhausted};
    l1[0] = boot_l1_table[0] | kPteUxn;
    l1[1] = boot_l1_table[1] | kPteUxn;
    domain_l1[space.index()] = l1;
    return {};
  }

  FlushEpoch space_retire(SlotIdx<DomainTag> space) noexcept {
    if (space.index() < kMaxDomains && domain_l1[space.index()] != nullptr) {
      u64* l1 = domain_l1[space.index()];
      for (usize i = 2; i < 512; ++i) {
        if ((l1[i] & kPteValid) == 0u) continue;
        auto* l2 = reinterpret_cast<u64*>(l1[i] & kPteAddrMask);
        for (usize j = 0; j < 512; ++j) {
          if ((l2[j] & kPteValid) == 0u) continue;
          free_pt(reinterpret_cast<u64*>(l2[j] & kPteAddrMask));
        }
        free_pt(l2);
      }
      free_pt(l1);
      domain_l1[space.index()] = nullptr;
    }
    arm64_tlbi_vmalle1is();
    return FlushEpoch{++next_epoch};
  }

  Expected<void, ResourceError> map(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, PageProt prot, CoherenceClass) noexcept {
    auto pa = frame_to_pa(frame);
    if (!pa) return Unexpected{ResourceError::ArenaExhausted};
    u64* pte = walk_or_create_l3(space, va, true);
    if (pte == nullptr || (*pte & kPteValid) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_normal(*pa, prot);
    arm64_tlbi_vmalle1is();
    return {};
  }

  Expected<void, ResourceError> map_bootstrap_scratch(SlotIdx<DomainTag> space, Va va) noexcept {
    u64* pte = walk_or_create_l3(space, va, true);
    if (pte == nullptr || (*pte & kPteValid) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_normal(reinterpret_cast<u64>(g_boot_scratch_page), PageProt::ReadWrite);
    arm64_tlbi_vmalle1is();
    return {};
  }

  Expected<void, ResourceError> map_device(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, DeviceAccess access) noexcept {
    u64* pte = walk_or_create_l3(space, va, true);
    if (pte == nullptr || (*pte & kPteValid) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_device(frame.addr.raw, access);
    arm64_tlbi_vmalle1is();
    return {};
  }

  void unmap(SlotIdx<DomainTag> space, Va va) noexcept {
    if (u64* pte = walk_or_create_l3(space, va, false)) {
      *pte = 0ull;
    }
  }

  void protect(SlotIdx<DomainTag> space, Va va, PageProt prot) noexcept {
    if (u64* pte = walk_or_create_l3(space, va, false); pte != nullptr && (*pte & kPteValid) != 0u) {
      const u64 pa = *pte & kPteAddrMask;
      if ((*pte & (7ull << 2u)) == kPteAttrDevice) {
        const DeviceAccess acc =
            page_prot_is_writable(prot) ? DeviceAccess::ReadWrite : DeviceAccess::ReadOnly;
        *pte = pte_for_device(pa, acc);
      } else {
        *pte = pte_for_normal(pa, prot);
      }
    }
  }

  FlushEpoch flush(SlotIdx<DomainTag>) noexcept {
    arm64_tlbi_vmalle1is();
    return FlushEpoch{++next_epoch};
  }

  SyncStatus flush_status(FlushEpoch) const noexcept { return SyncStatus::Done; }

  // -------------------------------------------------------------------------
  // HwDevice: Memory contents & safe user-space copy via real page-table walk
  // -------------------------------------------------------------------------
  void zero(PhysFrame f) noexcept {
    auto pa = frame_to_pa(f);
    if (!pa) return;
    auto* p = reinterpret_cast<u8*>(*pa);
    for (usize i = 0; i < kPageSize; ++i) p[i] = 0u;
  }

  void copy(PhysFrame src, PhysFrame dst) noexcept {
    auto spa = frame_to_pa(src);
    auto dpa = frame_to_pa(dst);
    if (!spa || !dpa) return;
    const auto* s = reinterpret_cast<const u8*>(*spa);
    auto* d = reinterpret_cast<u8*>(*dpa);
    for (usize i = 0; i < kPageSize; ++i) d[i] = s[i];
  }

  void sync_instructions(PhysFrame f) noexcept {
    if (auto pa = frame_to_pa(f)) arm64_icache_sync(*pa, kPageSize);
  }

  Expected<void, UserFault> read_user(
      SlotIdx<DomainTag> space, UserPtr uptr, Span<u8> dst) const noexcept {
    u64 cur = uptr.raw();
    usize off = 0;
    while (off < dst.size()) {
      const u64* pte = walk_l3_const(space, Va{cur & ~(kPageSize - 1ull)});
      if (pte == nullptr || (*pte & kPteValid) == 0u) return Unexpected{UserFault::NotMapped};
      if ((*pte & (7ull << 2u)) == kPteAttrDevice) return Unexpected{UserFault::Device};
      const u64 pa = (*pte & kPteAddrMask) + (cur & (kPageSize - 1ull));
      const usize page_rem = static_cast<usize>(kPageSize - (cur & (kPageSize - 1ull)));
      const usize chunk = ((dst.size() - off) < page_rem) ? (dst.size() - off) : page_rem;
      const auto* src = reinterpret_cast<const u8*>(pa);
      for (usize i = 0; i < chunk; ++i) dst[off + i] = src[i];
      cur += chunk;
      off += chunk;
    }
    return {};
  }

  Expected<void, UserFault> write_user(
      SlotIdx<DomainTag> space, UserPtr uptr, Span<const u8> src) noexcept {
    u64 cur = uptr.raw();
    usize off = 0;
    while (off < src.size()) {
      const u64* pte = walk_l3_const(space, Va{cur & ~(kPageSize - 1ull)});
      if (pte == nullptr || (*pte & kPteValid) == 0u) return Unexpected{UserFault::NotMapped};
      if ((*pte & (7ull << 2u)) == kPteAttrDevice) return Unexpected{UserFault::Device};
      if ((*pte & (3ull << 6u)) != kPteApEl0Rw) return Unexpected{UserFault::NotPermitted};
      const u64 pa = (*pte & kPteAddrMask) + (cur & (kPageSize - 1ull));
      const usize page_rem = static_cast<usize>(kPageSize - (cur & (kPageSize - 1ull)));
      const usize chunk = ((src.size() - off) < page_rem) ? (src.size() - off) : page_rem;
      auto* dst = reinterpret_cast<u8*>(pa);
      for (usize i = 0; i < chunk; ++i) dst[i] = src[off + i];
      cur += chunk;
      off += chunk;
    }
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: Config/ports, lines, IOMMU (stubs for QEMU virt bringup)
  // -------------------------------------------------------------------------
  u32 config_read(Rid, u16, AccessWidth) noexcept { return 0xFFFF'FFFFu; }
  void config_write(Rid, u16, AccessWidth, u32) noexcept {}
  void function_control(Rid, FunctionMode) noexcept {}
  u32 port_read(u16, AccessWidth) noexcept { return 0u; }
  void port_write(u16, AccessWidth, u32) noexcept {}

  Expected<MsiMessage, ValidationError> msi_route(SlotIdx<LineTag>, Rid, u16, CpuId) noexcept {
    return MsiMessage{PhysAddr{0}, 0};
  }
  Expected<void, ValidationError> wire_route(SlotIdx<LineTag>, u16, TriggerMode, CpuId) noexcept {
    return {};
  }
  void line_mask(SlotIdx<LineTag>) noexcept {}
  void line_unmask(SlotIdx<LineTag>) noexcept {}
  IoSyncToken line_unroute(SlotIdx<LineTag>) noexcept { return IoSyncToken{0}; }

  IoCaps io_caps() const noexcept { return IoCaps{false, 48, false}; }
  Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag>, Rid) noexcept { return {}; }
  Expected<void, ResourceError> io_map(SlotIdx<DeviceCtxTag>, IoPage, PhysFrame, DeviceAccess) noexcept {
    return {};
  }
  void io_unmap(SlotIdx<DeviceCtxTag>, IoPage) noexcept {}
  IoSyncToken io_block(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  SyncStatus sync_status(IoSyncToken) const noexcept { return SyncStatus::Done; }
  Optional<IoFault> io_next_fault() noexcept { return nullopt; }

  // -------------------------------------------------------------------------
  // HwDevice: Thread TrapFrames (sanitized SPSR_EL1 + user-range PC/SP!)
  // -------------------------------------------------------------------------
  void thread_init(SlotIdx<ThreadTag> thr, UserPtr pc, UserPtr sp, u64 arg0) noexcept {
    if (thr.index() >= kMaxThreads) return;
    Arm64TrapFrame tf{};
    tf.x[0] = arg0;
    tf.sp_el0 = sp.raw();
    tf.elr_el1 = pc.raw();
    tf.spsr_el1 = 0x0ull;  // EL0t, DAIF unmasked
    trap_frames[thr.index()] = tf;
    completion_pending[thr.index()] = false;
  }

  void thread_set_tls(SlotIdx<ThreadTag> thr, Optional<UserPtr> t0, Optional<UserPtr> t1) noexcept {
    if (thr.index() >= kMaxThreads) return;
    if (t0) trap_frames[thr.index()].tpidr_el0 = t0->raw();
    if (t1) trap_frames[thr.index()].tpidrro_el0 = t1->raw();
  }

  void thread_discard(SlotIdx<ThreadTag> thr) noexcept {
    if (thr.index() < kMaxThreads) {
      trap_frames[thr.index()] = Arm64TrapFrame{};
      completion_pending[thr.index()] = false;
    }
  }

  usize state_len(StateFlavor flavor) const noexcept {
    return (flavor == StateFlavor::Float) ? kFloatStateBytes : kGeneralStateBytes;
  }

  usize state_read(SlotIdx<ThreadTag> thr, StateFlavor flavor, Span<u8> dst) noexcept {
    if (thr.index() >= kMaxThreads) return 0u;
    const usize need = state_len(flavor);
    if (dst.size() < need) return 0u;
    const auto* src = (flavor == StateFlavor::Float)
                          ? reinterpret_cast<const u8*>(&trap_frames[thr.index()].fp)
                          : reinterpret_cast<const u8*>(&trap_frames[thr.index()]);
    for (usize i = 0; i < need; ++i) dst[i] = src[i];
    return need;
  }

  Expected<void, ValidationError> state_write(
      SlotIdx<ThreadTag> thr, StateFlavor flavor, Span<const u8> src) noexcept {
    if (thr.index() >= kMaxThreads) return Unexpected{ValidationError::InvalidRange};
    const usize need = state_len(flavor);
    if (src.size() < need) return Unexpected{ValidationError::InvalidRange};

    if (flavor == StateFlavor::Float) {
      Arm64FpState fp_tmp{};
      auto* dst = reinterpret_cast<u8*>(&fp_tmp);
      for (usize i = 0; i < need; ++i) dst[i] = src[i];
      fp_tmp.fpcr &= 0x07FF'FFFFull;
      fp_tmp.fpsr &= 0xF800'00FFull;
      trap_frames[thr.index()].fp = fp_tmp;
      return {};
    }

    // Copy general state into temp, validate user PC/SP, and force SPSR_EL1 to EL0t!
    Arm64TrapFrame tmp = trap_frames[thr.index()];
    auto* dst = reinterpret_cast<u8*>(&tmp);
    for (usize i = 0; i < need; ++i) dst[i] = src[i];
    if (tmp.elr_el1 >= kArm64VaLimit || tmp.sp_el0 >= kArm64VaLimit) {
      return Unexpected{ValidationError::InvalidRange};
    }
    tmp.spsr_el1 &= 0xF000'0000ull;  // Preserve only NZCV flags; mode forced to EL0t (0x0)
    trap_frames[thr.index()] = tmp;
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: Clock, timer, IPI, debug mark
  // -------------------------------------------------------------------------
  Instant now() const noexcept { return Instant{arm64_cntvct_ns()}; }
  void set_timer(CpuId, Optional<Instant>) noexcept {}
  void notify(CpuId) noexcept {}
  void debug_mark(u64 a, u64 b) noexcept {
    if (a == 0x1337u && b == 0xCAFEu) {
      saw_expected_mark = true;
      arch_console_write("QUARK-ARM64 EL0 MARK 0x1337/0xCAFE\n");
    }
  }
};

static_assert(HwDevice<Arm64Hw>, "Arm64Hw must satisfy quark::core::HwDevice");

KernelArenas init_arm64_arenas() noexcept {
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

bool boot_syscall_ok(Kernel& k, Arm64Hw& hw, GenId<ThreadTag> root_thr,
                     u32 num, Array<u64, 6> args, Completion& out) noexcept {
  (void)k.entry(hw, CpuId::boot(), EntrySyscall{num, args});
  auto c = k.last_completion(root_thr);
  if (!c || c->status != Status::Ok) return false;
  out = *c;
  return true;
}

// Map init_pc (ReadExec via MemCloneCow) and init_sp-4096 (ReadWrite) through Kernel's own
// RegionMap so every EL0 mapping is tracked in the core's RegionRecord range tree!
bool map_init_image_tracked(Kernel& k, Arm64Hw& hw, const BootConfig& cfg,
                            const BootHandles& h) noexcept {
  const auto root_dom = *SlotIdx<DomainTag>::from_raw(0);
  Completion c{};

  // 1. Create 1-page RW stack memory & map at init_sp - 4096
  if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCreate,
                       {1u, static_cast<u64>(PageProt::ReadWrite),
                        static_cast<u64>(CoherenceClass::Cached), 0, 0, 0}, c)) {
    return false;
  }
  const u64 stack_mem_h = c.r0;

  // Temporarily map our dedicated static bootstrap scratch page to hold MapItem/RangeItem
  // structs while installing the core-tracked EL0 stack & code mappings, then unmap before EL0.
  const Va scratch_va{cfg.user.base.raw + 0x30000ull};
  if (!hw.map_bootstrap_scratch(root_dom, scratch_va)) {
    return false;
  }
  const auto scratch_ptr = *UserPtr::from_raw(scratch_va.raw);

  auto map_at = [&](u64 mem_h, u64 target_va, PageProt prot) -> bool {
    MapItem mi{};
    mi.prot = static_cast<u8>(prot);
    mi.backing = mem_h;
    mi.pages = 1u;
    mi.va_page = (target_va - cfg.user.base.raw) / kPageSize;
    if (!hw.write_user(root_dom, scratch_ptr, mi.to_bytes())) return false;
    if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kRegionMap,
                         {h.root_region.raw(), scratch_va.raw, 1u, 0, 0, 0}, c)) {
      return false;
    }
    return c.r0 == 1u;
  };

  // Map EL0 stack page at init_sp - 4096 (tracked in core!)
  if (!map_at(stack_mem_h, cfg.init_sp.raw() - kPageSize, PageProt::ReadWrite)) {
    hw.unmap(root_dom, scratch_va);
    (void)hw.flush(root_dom);
    return false;
  }

  // 2. Create 1-page RW staging code memory, map temporarily at init_pc, copy user_smoke, unmap,
  //    then MemCloneCow to ReadExec (which syncs icache!) and map ReadExec at init_pc!
  if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCreate,
                       {1u, static_cast<u64>(PageProt::ReadWrite),
                        static_cast<u64>(CoherenceClass::Cached), 0, 0, 0}, c)) {
    hw.unmap(root_dom, scratch_va);
    (void)hw.flush(root_dom);
    return false;
  }
  const u64 stage_mem_h = c.r0;
  const u64 stage_va = cfg.user.base.raw + 0x40000ull;
  if (!map_at(stage_mem_h, stage_va, PageProt::ReadWrite)) {
    hw.unmap(root_dom, scratch_va);
    (void)hw.flush(root_dom);
    return false;
  }
  const usize smoke_len = static_cast<usize>(arm64_user_smoke_end - arm64_user_smoke_start);
  if (!hw.write_user(root_dom, *UserPtr::from_raw(stage_va),
                     Span<const u8>(arm64_user_smoke_start, smoke_len))) {
    hw.unmap(root_dom, scratch_va);
    (void)hw.flush(root_dom);
    return false;
  }
  // Unmap staging VA
  RangeItem ui{};
  ui.va = stage_va;
  ui.pages = 1u;
  if (!hw.write_user(root_dom, scratch_ptr, ui.to_bytes()) ||
      !boot_syscall_ok(k, hw, h.root_thread, syscall::kRegionUnmap,
                       {h.root_region.raw(), scratch_va.raw, 1u, 0, 0, 0}, c) ||
      c.r0 != 1u) {
    hw.unmap(root_dom, scratch_va);
    (void)hw.flush(root_dom);
    return false;
  }

  // Clone staging memory as ReadExec (strict W^X + icache sync!)
  if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCloneCow,
                       {stage_mem_h, static_cast<u64>(PageProt::ReadExec), 0, 0, 0, 0}, c)) {
    hw.unmap(root_dom, scratch_va);
    (void)hw.flush(root_dom);
    return false;
  }
  const u64 code_mem_h = c.r0;

  // Map ReadExec code at init_pc (tracked in core!)
  const bool ok_code = map_at(code_mem_h, cfg.init_pc.raw(), PageProt::ReadExec);

  // Remove temporary bootstrap scratch PTE before entering EL0!
  hw.unmap(root_dom, scratch_va);
  (void)hw.flush(root_dom);
  return ok_code;
}

Arm64Hw g_hw{};

}  // namespace

extern "C" [[noreturn]] void arm64_el1_panic(uint64_t esr, uint64_t elr, uint64_t far) {
  arch_console_write("QUARK-ARM64 EL1 UNEXPECTED EXCEPTION ESR=");
  write_hex64(esr);
  arch_console_write(" ELR=");
  write_hex64(elr);
  arch_console_write(" FAR=");
  write_hex64(far);
  arch_console_write("\n");
  arch_poweroff(2);
}

extern "C" [[noreturn]] void kmain(void) {
  BareMetalConsole console{};
  arm64_install_vectors();

  BootConfig cfg{};
  cfg.user_va_limit = kArm64VaLimit;
  u8 rc = 1;
  if (auto booted = Kernel::boot(g_hw, cfg, init_arm64_arenas()); booted) {
    Kernel k = move(booted->kernel);

    if (!map_init_image_tracked(k, g_hw, cfg, booted->handles) ||
        !k.check_invariants().has_value()) {
      console.console_write("QUARK-ARM64 EL0 FAIL (init map)\n");
      console.poweroff(1);
    }

    // Real EL0 execution loop with per-thread completion_pending tracking!
    Exit cur_exit = ExitRun{booted->handles.root_thread};
    for (;;) {
      if (const auto* halt = cur_exit.get_if<ExitHalt>()) {
        if (halt->code == 0 && g_hw.saw_expected_mark && k.check_invariants().has_value()) {
          console.console_write("QUARK-ARM64 EL0 OK\n");
          rc = boot_smoke(console);
        } else {
          console.console_write("QUARK-ARM64 EL0 FAIL (halt)\n");
        }
        break;
      }
      const auto* run = cur_exit.get_if<ExitRun>();
      if (run == nullptr) {
        console.console_write("QUARK-ARM64 EL0 FAIL (idle)\n");
        break;
      }

      const SlotIdx<ThreadTag> tidx = run->thread.idx;
      const auto* trec = k.arenas().threads.get_idx(tidx);
      if (trec == nullptr) {
        console.console_write("QUARK-ARM64 EL0 FAIL (thread)\n");
        break;
      }
      Arm64TrapFrame* tf = &g_hw.trap_frames[tidx.index()];

      if (g_hw.completion_pending[tidx.index()]) {
        if (auto comp = k.last_completion(run->thread)) {
          tf->x[0] = static_cast<u64>(comp->status);
          tf->x[1] = comp->r0;
          tf->x[2] = comp->r1;
          tf->x[3] = comp->r2;
        }
        g_hw.completion_pending[tidx.index()] = false;
      }

      Arm64TrapResult tr{};
      arm64_enter_el0(tf, g_hw.ttbr0_for(trec->domain.idx), &tr);

      Entry ev = EntryTimer{};
      if (tr.kind == 0u) {
        const u64 ec = (tr.esr >> 26u) & 0x3Fu;
        if (ec == 0x15u) {  // SVC #0 from AArch64 EL0
          ev = EntrySyscall{
              static_cast<u32>(tf->x[8]),
              {tf->x[0], tf->x[1], tf->x[2], tf->x[3], tf->x[4], tf->x[5]},
          };
          g_hw.completion_pending[tidx.index()] = true;
        } else {
          const FaultClass fc = (ec == 0x20u || ec == 0x24u)
                                    ? FaultClass::MemoryAccess
                                    : FaultClass::IllegalInstruction;
          ev = EntryFault{FaultInfo{fc, static_cast<u32>(ec), tr.far, tf->elr_el1, tr.esr}};
        }
      }
      cur_exit = k.entry(g_hw, CpuId::boot(), ev);
    }
  } else {
    console.console_write("QUARK-ARM64 EL0 FAIL (boot)\n");
  }
  console.poweroff(rc);
  for (;;) {
  }
}

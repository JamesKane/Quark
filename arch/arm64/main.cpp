// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"

#include <stddef.h>
#include <stdint.h>

import quark.std;
import quark.abi;
import quark.core;

#include "bare_metal_arenas.hpp"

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

// Tie ABI wire constants & offsets used by arch/arm64/user_smoke.S to the ABI module
static_assert(syscall::kCapCopy == 0x03u);
static_assert(syscall::kDomainCreate == 0x06u);
static_assert(syscall::kDomainKill == 0x07u);
static_assert(syscall::kThreadCreate == 0x0Au);
static_assert(syscall::kThreadStart == 0x0Bu);
static_assert(syscall::kThreadExit == 0x0Cu);
static_assert(syscall::kThreadYield == 0x0Du);
static_assert(syscall::kFaultBind == 0x12u);
static_assert(syscall::kFaultResolve == 0x13u);
static_assert(syscall::kMemCreate == 0x18u);
static_assert(syscall::kMemCloneCow == 0x19u);
static_assert(syscall::kRegionMap == 0x1Cu);
static_assert(syscall::kEndpointCreate == 0x1Fu);
static_assert(syscall::kIpcCall == 0x20u);
static_assert(syscall::kIpcRecv == 0x21u);
static_assert(syscall::kIpcReply == 0x22u);
static_assert(syscall::kTimeNow == 0x38u);
static_assert(syscall::kDebugOp == 0x39u);
static_assert(syscall::kDomainRootRegion == 0x3Bu);
static_assert(static_cast<u16>(Status::TimedOut) == 0x08u);
static_assert(MsgBlock::kSize == 304u);
static_assert(FaultInfoWire::kSize == 32u);
static_assert(MapItem::kSize == 40u);
static_assert(CopyItem::kSize == 24u);
static_assert(ReplyItem::kSize == 24u);

constexpr usize kMaxDomains = 4;
constexpr usize kMaxThreads = 8;
constexpr usize kMaxFrames = 64;
constexpr usize kMaxPtPages = 48;
constexpr u64 kPageSize = 4096ull;
constexpr u64 kArm64VaLimit = 1ull << 39u;  // Matches TCR_EL1.T0SZ = 25 in boot.S

// QEMU virt GICv2 MMIO bases (identity-mapped as Device-nGnRnE in boot_l1_table[0])
constexpr u64 kGicdBase = 0x0800'0000ull;
constexpr u64 kGiccBase = 0x0801'0000ull;
constexpr u32 kPpiVtimer = 27u;

inline volatile u32* mmio32(u64 addr) noexcept { return reinterpret_cast<volatile u32*>(addr); }
inline volatile u8* mmio8(u64 addr) noexcept { return reinterpret_cast<volatile u8*>(addr); }

void gicv2_init() noexcept {
  *mmio32(kGicdBase + 0x000u) = 0u;  // Disable distributor while configuring
  *mmio32(kGicdBase + 0x100u) = (1u << kPpiVtimer);  // Enable PPI 27 (CNTV)
  *mmio8(kGicdBase + 0x400u + kPpiVtimer) = 0x00u;   // Highest priority
  *mmio32(kGicdBase + 0x000u) = 1u;                  // Enable distributor (Group 0)
  *mmio32(kGiccBase + 0x004u) = 0xFFu;               // Priority mask: allow all
  *mmio32(kGiccBase + 0x000u) = 1u;                  // Enable CPU interface
}

u32 gicv2_ack() noexcept { return *mmio32(kGiccBase + 0x00Cu); }
void gicv2_eoi(u32 iar) noexcept { *mmio32(kGiccBase + 0x010u) = iar; }

u64 ns_to_cntvct_ticks(u64 ns) noexcept {
  const u64 freq = arm64_cntfrq();
  if (freq == 0u) return 1u;
  constexpr u64 kNsPerSec = 1'000'000'000ull;
  constexpr u64 kMaxU64 = ~0ull;
  const u64 sec = ns / kNsPerSec;
  const u64 rem = ns % kNsPerSec;
  u64 sec_ticks = 0;
  if (qstd::mul_overflow(sec, freq, sec_ticks)) return kMaxU64;
  u64 rem_prod = 0;
  if (qstd::mul_overflow(rem, freq, rem_prod)) {
    // Fallback for >= 18 GHz counters: avoid overflow while rounding up
    const u64 rem_ticks = (rem / 1000ull) * (freq / 1'000'000ull) + 1ull;
    u64 total = 0;
    return qstd::add_overflow(sec_ticks, rem_ticks, total) ? kMaxU64 : total;
  }
  const u64 rem_ticks = (rem_prod + (kNsPerSec - 1ull)) / kNsPerSec;
  u64 total = 0;
  return qstd::add_overflow(sec_ticks, rem_ticks, total) ? kMaxU64 : total;
}

FaultInfo decode_el0_sync_fault(u64 esr, u64 far, u64 pc) noexcept {
  const u64 ec = (esr >> 26u) & 0x3Fu;
  switch (ec) {
    case 0x20u:  // Instruction Abort from EL0 (FAR valid)
      return FaultInfo{FaultClass::MemoryAccess, 4u, far, pc, esr};
    case 0x24u: {  // Data Abort from EL0 (FAR valid; CM=bit 8 forces WnR=1 on cache maint)
      const bool cm = (esr & (1ull << 8u)) != 0u;
      const bool wnr = (esr & (1ull << 6u)) != 0u;
      const u32 acc = (wnr && !cm) ? 2u : 1u;
      return FaultInfo{FaultClass::MemoryAccess, acc, far, pc, esr};
    }
    case 0x22u:  // PC alignment fault (FAR valid)
      return FaultInfo{FaultClass::MemoryAccess, 0u, far, pc, esr};
    case 0x26u:  // SP alignment fault (FAR is UNKNOWN)
      return FaultInfo{FaultClass::MemoryAccess, 0u, 0u, pc, esr};
    case 0x34u:  // Watchpoint from EL0 (FAR valid)
      return FaultInfo{FaultClass::Breakpoint, 0u, far, pc, esr};
    case 0x30u:  // Breakpoint from EL0 (FAR is UNKNOWN)
    case 0x32u:  // Software step from EL0 (FAR is UNKNOWN)
    case 0x3Cu:  // BRK instruction in AArch64 (FAR is UNKNOWN)
      return FaultInfo{FaultClass::Breakpoint, 0u, 0u, pc, esr};
    case 0x2Cu:  // Trapped FP exception in AArch64 (FAR is UNKNOWN)
      return FaultInfo{FaultClass::Arithmetic, 0u, 0u, pc, esr};
    default:  // Other ECs: FAR is UNKNOWN
      return FaultInfo{FaultClass::IllegalInstruction, 0u, 0u, pc, esr};
  }
}

// Static .bss backing for kernel arenas
constinit quark::arch::BareMetalArenaBacking<kMaxDomains, kMaxThreads, 24, 24, 16, 32, 16,
                                             kMaxDomains, kMaxFrames>
    g_arenas{};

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
  u32 timer_irqs{0};
  u32 mark_mask{0};
  bool timer_armed{false};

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
    arm64_tlbi_aside1is(static_cast<u64>(space.index() + 1u));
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
    // Invalid -> valid transition only requires write-ordering barrier, no TLBI.
    arm64_dsb_ishst_isb();
    return {};
  }

  Expected<void, ResourceError> map_bootstrap_scratch(SlotIdx<DomainTag> space, Va va) noexcept {
    u64* pte = walk_or_create_l3(space, va, true);
    if (pte == nullptr || (*pte & kPteValid) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_normal(reinterpret_cast<u64>(g_boot_scratch_page), PageProt::ReadWrite);
    arm64_dsb_ishst_isb();
    return {};
  }

  Expected<void, ResourceError> map_device(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, DeviceAccess access) noexcept {
    u64* pte = walk_or_create_l3(space, va, true);
    if (pte == nullptr || (*pte & kPteValid) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_device(frame.addr.raw, access);
    arm64_dsb_ishst_isb();
    return {};
  }

  // Contract: caller (core) invokes flush(space) after unmap/protect batches.
  // Limitation: empty L2/L3 tables are reclaimed on space_retire(), not per-unmap.
  void unmap(SlotIdx<DomainTag> space, Va va) noexcept {
    if (u64* pte = walk_or_create_l3(space, va, false)) {
      *pte = 0ull;
    }
  }

  // Contract: caller (core) invokes flush(space) after protect batches.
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

  FlushEpoch flush(SlotIdx<DomainTag> space) noexcept {
    arm64_tlbi_aside1is(static_cast<u64>(space.index() + 1u));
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
    if (tmp.elr_el1 >= kArm64VaLimit || tmp.sp_el0 > kArm64VaLimit) {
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
  void set_timer(CpuId, Optional<Instant> deadline) noexcept {
    if (!deadline) {
      arm64_timer_disable();
      timer_armed = false;
      return;
    }
    arm64_timer_set(ns_to_cntvct_ticks(deadline->ns));
    timer_armed = true;
  }
  void notify(CpuId) noexcept {}
  void debug_mark(u64 a, u64 b) noexcept {
    if (a == 0x1337u && b == 0xCAFEu) {
      mark_mask |= 1u << 0u;
      arch_console_write("QUARK-ARM64 EL0 MARK 0x1337/0xCAFE\n");
    } else if (a == 0x1001u && b == 0xABCDu) {
      mark_mask |= 1u << 1u;
      arch_console_write("QUARK-ARM64 EL0 MARK IPC\n");
    } else if (a == 0x1002u && b == 0xF0F0u) {
      mark_mask |= 1u << 2u;
      arch_console_write("QUARK-ARM64 EL0 MARK ASID+FP\n");
    } else if (a == 0x1003u && b == 0xFA17u) {
      mark_mask |= 1u << 3u;
      arch_console_write("QUARK-ARM64 EL0 MARK FAULT\n");
    } else if (a == 0x1004u && b == 0x71E5u) {
      mark_mask |= 1u << 4u;
      arch_console_write("QUARK-ARM64 EL0 MARK TIMER\n");
    }
  }
};

static_assert(HwDevice<Arm64Hw>, "Arm64Hw must satisfy quark::core::HwDevice");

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
  arm64_timer_disable();
  gicv2_init();

  BootConfig cfg{};
  cfg.user_va_limit = kArm64VaLimit;
  u8 rc = 1;
  if (auto booted = Kernel::boot(g_hw, cfg, g_arenas.init()); booted) {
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
        if (halt->code == 0 && g_hw.mark_mask == 0x1Fu && g_hw.timer_irqs >= 1u &&
            k.check_invariants().has_value()) {
          console.console_write("QUARK-ARM64 EL0 OK\n");
          rc = boot_smoke(console);
        } else {
          console.console_write("QUARK-ARM64 EL0 FAIL (halt code=");
          write_hex64(halt->code);
          console.console_write(")\n");
        }
        break;
      }
      if (cur_exit.holds<ExitIdle>()) {
        if (!g_hw.timer_armed) {
          console.console_write("QUARK-ARM64 EL0 FAIL (idle no timer)\n");
          break;
        }
        for (;;) {
          arm64_wfi();
          const u32 iar = gicv2_ack();
          const u32 intid = iar & 0x3FFu;
          if (intid == kPpiVtimer) {
            arm64_timer_disable();
            g_hw.timer_armed = false;
            ++g_hw.timer_irqs;
            gicv2_eoi(iar);
            break;
          }
          if (intid < 1020u) gicv2_eoi(iar);
        }
        cur_exit = k.entry(g_hw, CpuId::boot(), EntryTimer{});
        continue;
      }

      const auto* run = cur_exit.get_if<ExitRun>();
      if (run == nullptr) {
        console.console_write("QUARK-ARM64 EL0 FAIL (exit)\n");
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

      if (tr.kind == 1u || tr.kind == 2u) {  // EL0 IRQ / FIQ
        const u32 iar = gicv2_ack();
        const u32 intid = iar & 0x3FFu;
        if (intid == kPpiVtimer) {
          arm64_timer_disable();
          g_hw.timer_armed = false;
          ++g_hw.timer_irqs;
          gicv2_eoi(iar);
          cur_exit = k.entry(g_hw, CpuId::boot(), EntryTimer{});
        } else {
          if (intid < 1020u) gicv2_eoi(iar);
        }
        continue;
      }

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
          ev = EntryFault{decode_el0_sync_fault(tr.esr, tr.far, tf->elr_el1)};
        }
      } else {  // kind == 3: EL0 SError (asynchronous; attributed to interrupted thread for now)
        ev = EntryFault{FaultInfo{FaultClass::ForeignTrap, 0u, 0u, tf->elr_el1, tr.esr}};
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

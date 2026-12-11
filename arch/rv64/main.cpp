// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"

#include <stddef.h>
#include <stdint.h>

import quark.std;
import quark.abi;
import quark.core;

#include "bare_metal_arenas.hpp"
#include "bare_metal_runtime.hpp"
#include "fdt_window.hpp"
#include "kernel_wx.hpp"
#include "pci_ecam.hpp"
#include "riscv_iommu.hpp"
#include "smp.hpp"
#include "syscall_abi.hpp"
#include "rv64_state_check.hpp"

static_assert(quark::core::HardeningKnobs::is_hardened(),
              "bench-no-* hardening knobs must stay off in the rv64 image");

namespace {

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;
using namespace quark::arch;

// Tie C++ struct layout strictly to arch/rv64/vectors.S offsets
static_assert(offsetof(Rv64TrapFrame, x) == 0);
static_assert(offsetof(Rv64TrapFrame, sepc) == 256);
static_assert(offsetof(Rv64TrapFrame, sstatus) == 264);
static_assert(offsetof(Rv64TrapFrame, fp) == 272);
static_assert(offsetof(Rv64FpState, fcsr) == 256);
static_assert(sizeof(Rv64FpState) == 264);
static_assert(offsetof(Rv64TrapResult, scause) == 0);
static_assert(offsetof(Rv64TrapResult, stval) == 8);
static_assert(offsetof(WxProbeTrap, active) == 0);
static_assert(offsetof(WxProbeTrap, resume_pc) == 8);
static_assert(offsetof(WxProbeTrap, fired) == 16);
static_assert(offsetof(WxProbeTrap, code) == 24);
static_assert(offsetof(WxProbeTrap, addr) == 32);
static_assert(offsetof(WxProbeTrap, err) == 40);

#ifndef QUARK_GIT_COMMIT
#define QUARK_GIT_COMMIT "unknown"
#endif
#ifndef QUARK_OPT_PROFILE
#define QUARK_OPT_PROFILE "size"
#endif

// Capacity profile: default smoke/bench-1 or K1 "m0" (64 MiB RAM, 64 domains, 256 threads).
#ifdef QUARK_CAPACITY_M0
constexpr usize kMaxDomains = 64;
constexpr usize kMaxThreads = 256;
constexpr usize kMaxMemories = 256;
constexpr usize kMaxPageChunks = 2048;
constexpr usize kMaxRegions = 128;
constexpr usize kMaxMappings = 512;
constexpr usize kCapSlotsPerDomain = 512;
constexpr usize kMaxCapChunks = kMaxDomains * (kCapSlotsPerDomain / kCapChunkSlots);
constexpr usize kMaxCapDirs = kMaxDomains * 3u;
constexpr usize kMaxEndpoints = 256;
constexpr usize kMaxSignals = 64;
constexpr usize kMaxScheds = 64;
constexpr usize kMaxSuspends = 32;
constexpr usize kMaxHwObjects = 32;
constexpr usize kMaxWaitSets = 32;
constexpr usize kMaxFrames = 16384;   // 64 MiB user physical RAM pool
constexpr usize kMaxPtPages = 1024;   // 4 MiB U-mode page-table pool
#else
constexpr usize kMaxDomains = 4;
constexpr usize kMaxThreads = 8;
constexpr usize kMaxMemories = 24;
constexpr usize kMaxPageChunks = 24;
constexpr usize kMaxRegions = 16;
constexpr usize kMaxMappings = 32;
constexpr usize kCapSlotsPerDomain = 4 * kCapChunkSlots;  // kMaxCapChunks / kMaxDomains
constexpr usize kMaxCapChunks = 16;
constexpr usize kMaxCapDirs = kMaxDomains;
constexpr usize kMaxEndpoints = 8;
constexpr usize kMaxSignals = 8;
constexpr usize kMaxScheds = 8;
constexpr usize kMaxSuspends = 8;
constexpr usize kMaxHwObjects = 4;
constexpr usize kMaxWaitSets = 4;
constexpr usize kMaxFrames = 64;
constexpr usize kMaxPtPages = 48;
#endif
constexpr u64 kPageSize = 4096ull;
constexpr u64 kRv64RamBase = 0x8000'0000ull;
[[maybe_unused]] constexpr u64 kRv64EcamBase = 0x3000'0000ull;
[[maybe_unused]] constexpr u64 kRv64PciMmioBase = 0x4000'0000ull;
[[maybe_unused]] constexpr u64 kRv64PciMmioLen = 0x4000'0000ull;
constexpr u64 kPlicBase = 0x0C00'0000ull;
constexpr usize kMaxPlicIrqs = 128u;
// Sv39 lower canonical half: bit 38 must be 0 -> user VA space is [0, 2^38)
constexpr u64 kRv64VaLimit = 1ull << 38u;

inline volatile u32* plic_mmio(u64 off) noexcept {
  return reinterpret_cast<volatile u32*>(kPlicBase + off);
}

void plic_init_s_hart0() noexcept {
  for (u32 w = 0u; w < kMaxPlicIrqs / 32u; ++w) {
    *plic_mmio(0x2080u + w * 4u) = 0u;  // Disable all IRQs on hart 0 S-mode (context 1)
  }
  *plic_mmio(0x20'1000u) = 0u;  // Threshold = 0 (accept priority >= 1)
}

void plic_enable_irq(u32 irq) noexcept {
  if (irq == 0u || irq >= kMaxPlicIrqs) return;
  *plic_mmio(static_cast<u64>(irq) * 4u) = 1u;
  volatile u32* en = plic_mmio(0x2080u + (irq / 32u) * 4u);
  *en = *en | (1u << (irq % 32u));
  asm volatile("csrs sie, %0" : : "r"(1ull << 9u));  // Enable SEIE
}

void plic_disable_irq(u32 irq) noexcept {
  if (irq == 0u || irq >= kMaxPlicIrqs) return;
  volatile u32* en = plic_mmio(0x2080u + (irq / 32u) * 4u);
  *en = *en & ~(1u << (irq % 32u));
}

u32 plic_claim() noexcept { return *plic_mmio(0x20'1004u); }
// The PLIC ignores completion for a disabled source, and the core masks (disables) a level line
// before we get here, so enable it around the write.
void plic_complete(u32 irq) noexcept {
  if (irq == 0u || irq >= kMaxPlicIrqs) return;
  volatile u32* en = plic_mmio(0x2080u + (irq / 32u) * 4u);
  const u32 saved = *en;
  const u32 bit = 1u << (irq % 32u);
  if ((saved & bit) == 0u) *en = saved | bit;
  *plic_mmio(0x20'1004u) = irq;
  if ((saved & bit) == 0u) *en = saved;
}
// QEMU virt ACLINT timebase = 10 MHz -> 100 ns per tick
constexpr u64 kNsPerTick = 100ull;
// sstatus for U-mode: SPP=0 (U-mode), SPIE=1 (bit 5), FS=Dirty (3 << 13), SUM=0, MXR=0
constexpr u64 kUserSstatus = (1ull << 5u) | (3ull << 13u);
static_assert((kUserSstatus & ~quark::arch::kRv64SstatusKernelOwned) == 0u,
              "state_read images must pass state_write validation unchanged");

u64 ns_to_mtime_ticks(u64 ns) noexcept {
  constexpr u64 kMaxU64 = ~0ull;
  if (ns > kMaxU64 - (kNsPerTick - 1ull)) return kMaxU64 / kNsPerTick;
  return (ns + (kNsPerTick - 1ull)) / kNsPerTick;
}

u64 mtime_ticks_to_ns(u64 ticks) noexcept {
  u64 out = 0;
  if (qstd::mul_overflow(ticks, kNsPerTick, out)) return ~0ull;
  return out;
}

FaultInfo decode_umode_sync_fault(u64 scause, u64 stval, u64 sepc) noexcept {
  switch (scause) {
    case 0u:   // Instruction address misaligned
    case 1u:   // Instruction access fault
    case 12u:  // Instruction page fault
      return FaultInfo{FaultClass::MemoryAccess, 4u, stval, sepc, scause};
    case 4u:   // Load address misaligned
    case 5u:   // Load access fault
    case 13u:  // Load page fault
      return FaultInfo{FaultClass::MemoryAccess, 1u, stval, sepc, scause};
    case 6u:   // Store/AMO address misaligned
    case 7u:   // Store/AMO access fault
    case 15u:  // Store/AMO page fault
      return FaultInfo{FaultClass::MemoryAccess, 2u, stval, sepc, scause};
    case 3u:  // Breakpoint
      return FaultInfo{FaultClass::Breakpoint, 0u, 0u, sepc, scause};
    default:  // Illegal instruction (2) and others
      return FaultInfo{FaultClass::IllegalInstruction, 0u, 0u, sepc, scause};
  }
}

using Rv64ArenaBacking = quark::arch::BareMetalArenaBacking<
    kMaxDomains, kMaxThreads, kMaxMemories, kMaxPageChunks, kMaxRegions, kMaxMappings,
    kMaxCapChunks, kMaxCapDirs, kMaxFrames, kMaxEndpoints, kMaxSignals, kMaxScheds, kMaxSuspends,
    kMaxHwObjects, kMaxWaitSets>;

// Dedicated window for the boot FDT copy. Both profiles leave this RAM otherwise unused.
constexpr u64 kFdtCopyPa = kRv64RamBase + 0x0540'0000ull;
static_assert(kFdtCopyPa + quark::arch::kFdtWindowBytes <= kRv64RamBase + kWxDefaultRamBytes);

#ifdef QUARK_CAPACITY_M0
// K1 m0 profile: place large arenas, PT pool, and 64 MiB frame pool in RW+NX RAM above the 8 MiB
// fine-grained kernel W^X window (0x8080'0000..0x8800'0000, mapped by build_kernel_wx_tables).
constexpr u64 kM0ArenasPa = kRv64RamBase + 0x0080'0000ull;    // 8 MiB arena backing
constexpr u64 kM0PtPoolPa = kRv64RamBase + 0x0100'0000ull;    // 4 MiB page-table pool
constexpr u64 kM0PhysPoolPa = kRv64RamBase + 0x0140'0000ull;  // 64 MiB user physical frames
constexpr u64 kM0IommuPa = kRv64RamBase + 0x0560'0000ull;     // 2 MiB RISC-V IOMMU v1.0 tables
using Rv64IommuBacking = quark::arch::riscv_iommu::RiscvIommuBacking<kMaxHwObjects, 256u>;
using Rv64IommuDriver = quark::arch::riscv_iommu::RiscvIommuDriver<kMaxHwObjects, 256u>;
static_assert(sizeof(Rv64ArenaBacking) <= 0x0080'0000ull, "m0 arenas exceed 8 MiB window");
static_assert(kMaxPtPages * kPageSize <= 0x0040'0000ull, "m0 PT pool exceeds 4 MiB window");
static_assert(sizeof(Rv64IommuBacking) <= 0x0020'0000ull, "m0 IOMMU backing exceeds 2 MiB window");
static_assert(kM0IommuPa + sizeof(Rv64IommuBacking) <= kRv64RamBase + kWxDefaultRamBytes,
              "m0 IOMMU backing exceeds 128 MiB QEMU RAM");
static_assert(kM0PtPoolPa >= kM0ArenasPa + sizeof(Rv64ArenaBacking) &&
              kM0PhysPoolPa >= kM0PtPoolPa + kMaxPtPages * kPageSize &&
              kFdtCopyPa >= kM0PhysPoolPa + kMaxFrames * kPageSize &&
              kM0IommuPa >= kFdtCopyPa + quark::arch::kFdtWindowBytes,
              "m0 memory windows overlap");

inline Rv64ArenaBacking& arenas_backing() noexcept {
  return *reinterpret_cast<Rv64ArenaBacking*>(kM0ArenasPa);
}
inline u64 phys_pool_base() noexcept { return kM0PhysPoolPa; }
inline u64 phys_pool_bytes() noexcept { return static_cast<u64>(kMaxFrames) * kPageSize; }
inline u64* pt_pool_page(usize idx) noexcept {
  return reinterpret_cast<u64*>(kM0PtPoolPa + static_cast<u64>(idx) * kPageSize);
}
inline u64 pt_pool_base() noexcept { return kM0PtPoolPa; }
#else
// Static .bss backing for kernel arenas, frame pool & page-table pool
constinit Rv64ArenaBacking g_arenas{};
alignas(4096) u8 g_phys_pool[kMaxFrames * kPageSize]{};
alignas(4096) u64 g_pt_pool[kMaxPtPages][512]{};

inline Rv64ArenaBacking& arenas_backing() noexcept { return g_arenas; }
inline u64 phys_pool_base() noexcept { return reinterpret_cast<u64>(g_phys_pool); }
inline u64 phys_pool_bytes() noexcept { return sizeof(g_phys_pool); }
inline u64* pt_pool_page(usize idx) noexcept { return g_pt_pool[idx]; }
inline u64 pt_pool_base() noexcept { return reinterpret_cast<u64>(g_pt_pool); }
#endif

alignas(4096) u8 g_boot_scratch_page[kPageSize]{};

// Strict W^X Sv39 kernel page tables (first 8 MiB at 4 KiB granularity + 2 MiB RW+NX up to 128 MiB)
alignas(4096) u64 g_kern_l2[512]{};
alignas(4096) u64 g_kern_l1[512]{};
alignas(4096) u64 g_kern_l0[kWxFine2mCount][512]{};

// Hardware W^X fault probe targets (.rodata and .data containing valid `ret`)
const u64 g_wx_rodata_probe = 0x5155'4152'4B57'5832ull;
u32 g_wx_data_exec_probe = 0x0000'8067u;  // RV64 `jalr x0, ra, 0` (`ret`) in .data

constinit quark::arch::SmpState g_smp{};

u32 this_cpu() noexcept {
  u64 id = 0;
  __asm__ volatile("mv %0, tp" : "=r"(id));
  return static_cast<u32>(id);
}

// QEMU virt CLINT msip, in the kernel's MMIO mapping. Hart n's M-mode turns it into SSIP.
void send_ipi(u32 hart) noexcept {
  __asm__ volatile("fence iorw, iorw" ::: "memory");
  *reinterpret_cast<volatile u32*>(0x0200'0000ull + 4ull * hart) = 1u;
}

void answer_shootdown() noexcept {
  g_smp.answer_shootdown(this_cpu(), [] {
    rv64_sfence_all();
    rv64_fence_i();
  });
}

// `sfence.vma` and `fence.i` reach only this hart.
void shootdown_others() noexcept { g_smp.shootdown(this_cpu(), send_ipi); }

void clear_ssip() noexcept { __asm__ volatile("csrci sip, 2" ::: "memory"); }

void kernel_lock() noexcept { g_smp.lock.lock(answer_shootdown); }

// ---------------------------------------------------------------------------
// Real RISC-V 64 HwDevice (Sv39 3-level 4 KiB MMU, U-mode TrapFrames+FP, Sstc)
// ---------------------------------------------------------------------------
struct Rv64Hw {
  static constexpr u64 kPteV = 1ull << 0u;
  static constexpr u64 kPteR = 1ull << 1u;
  static constexpr u64 kPteW = 1ull << 2u;
  static constexpr u64 kPteX = 1ull << 3u;
  static constexpr u64 kPteU = 1ull << 4u;
  static constexpr u64 kPteA = 1ull << 6u;
  static constexpr u64 kPteD = 1ull << 7u;
  static constexpr u64 kPteSwDevice = 1ull << 8u;  // RSW[0] marks device mappings for protect()
  static constexpr u64 kPteRwxMask = kPteR | kPteW | kPteX;
  static constexpr u64 kSatpSv39 = 8ull << 60u;

  static constexpr usize kGeneralStateBytes = offsetof(Rv64TrapFrame, fp);
  static constexpr usize kFloatStateBytes = sizeof(Rv64FpState);

  Array<bool, kMaxPtPages> pt_used{};
  Array<u64*, kMaxDomains> domain_l2{};
  Array<Rv64TrapFrame, kMaxThreads> trap_frames{};
  Array<bool, kMaxThreads> completion_pending{};
  Array<u16, kMaxHwObjects> line_irq{};
  Array<u8, kMaxPlicIrqs> irq_to_line{};  // 0 = unrouted, else slot_index + 1
  u64 ecam_base{0};
  u8 ecam_max_bus{0};
#ifdef QUARK_CAPACITY_M0
  Rv64IommuDriver iommu{};
#endif
  u64 next_epoch{0};
  u32 umode_timer_irqs{0};
  u32 idle_timer_irqs{0};
  u32 mark_mask{0};
  u16 asid_mask{0};
  bool timer_armed[quark::arch::kSmpMaxCpus]{};
  Array<bool, kMaxThreads> tls_written{};

  bool has_per_domain_asids() const noexcept { return asid_mask >= kMaxDomains; }
  u64 asid_for(SlotIdx<DomainTag> space) const noexcept {
    return has_per_domain_asids() ? static_cast<u64>(space.index() + 1u) : 0ull;
  }

  static constexpr u64 pa_to_ppn(u64 pa) noexcept { return (pa >> 12u) << 10u; }
  static constexpr u64 pte_to_pa(u64 pte) noexcept {
    return ((pte >> 10u) & 0x0000'0FFF'FFFF'FFFFull) << 12u;
  }

  static Optional<u64> frame_to_pa(PhysFrame f) noexcept {
    if (f.addr.raw < kPageSize || (f.addr.raw & (kPageSize - 1ull)) != 0u) return nullopt;
    const u64 offset = f.addr.raw - kPageSize;
    if (offset >= phys_pool_bytes()) return nullopt;
    return phys_pool_base() + offset;
  }

  u64* alloc_pt() noexcept {
    for (usize i = 0; i < kMaxPtPages; ++i) {
      if (!pt_used[i]) {
        pt_used[i] = true;
        u64* pg = pt_pool_page(i);
        for (usize j = 0; j < 512; ++j) pg[j] = 0ull;
        return pg;
      }
    }
    return nullptr;
  }

  void free_pt(u64* pt) noexcept {
    if (pt == nullptr) return;
    const u64 base = pt_pool_base();
    const u64 addr = reinterpret_cast<u64>(pt);
    if (addr < base) return;
    const usize idx = static_cast<usize>((addr - base) / kPageSize);
    if (idx < kMaxPtPages) pt_used[idx] = false;
  }

  static u64 pte_for_normal(u64 pa, PageProt prot) noexcept {
    const u64 base = pa_to_ppn(pa) | kPteV | kPteA;
    switch (prot) {
      case PageProt::None:
        // Valid leaf with U=0 so U-mode faults on any access while protect() preserves PA.
        return base | kPteR;
      case PageProt::ReadOnly:
        return base | kPteU | kPteR;
      case PageProt::ReadWrite:
        return base | kPteU | kPteR | kPteW | kPteD;
      case PageProt::ReadExec:
        return base | kPteU | kPteR | kPteX;
    }
    return base | kPteR;
  }

  static u64 pte_for_device(u64 pa, DeviceAccess access) noexcept {
    const u64 base = pa_to_ppn(pa) | kPteV | kPteA | kPteU | kPteR | kPteSwDevice;
    return (access == DeviceAccess::ReadWrite) ? (base | kPteW | kPteD) : base;
  }

  u64* walk_or_create_l0(SlotIdx<DomainTag> space, Va va, bool create,
                         bool* allocated_nonleaf = nullptr) noexcept {
    if (allocated_nonleaf != nullptr) *allocated_nonleaf = false;
    if (space.index() >= kMaxDomains || va.raw >= kRv64VaLimit) return nullptr;
    u64* l2 = domain_l2[space.index()];
    if (l2 == nullptr) return nullptr;
    const usize i2 = static_cast<usize>((va.raw >> 30u) & 0x1FFu);
    const usize i1 = static_cast<usize>((va.raw >> 21u) & 0x1FFu);
    const usize i0 = static_cast<usize>((va.raw >> 12u) & 0x1FFu);
    // Refuse user walks into kernel megapage slots (0 = MMIO, 2 = Kernel RAM)
    if (i2 == 0u || i2 == 2u) return nullptr;

    u64* l1 = nullptr;
    bool new_l1 = false;
    if ((l2[i2] & kPteV) != 0u) {
      if ((l2[i2] & kPteRwxMask) != 0u) return nullptr;
      l1 = reinterpret_cast<u64*>(pte_to_pa(l2[i2]));
    } else if (create) {
      l1 = alloc_pt();
      if (l1 == nullptr) return nullptr;
      new_l1 = true;
      l2[i2] = pa_to_ppn(reinterpret_cast<u64>(l1)) | kPteV;
    } else {
      return nullptr;
    }

    u64* l0 = nullptr;
    bool new_l0 = false;
    if ((l1[i1] & kPteV) != 0u) {
      if ((l1[i1] & kPteRwxMask) != 0u) {
        if (new_l1) { l2[i2] = 0ull; free_pt(l1); }
        return nullptr;
      }
      l0 = reinterpret_cast<u64*>(pte_to_pa(l1[i1]));
    } else if (create) {
      l0 = alloc_pt();
      if (l0 == nullptr) {
        if (new_l1) { l2[i2] = 0ull; free_pt(l1); }
        return nullptr;
      }
      new_l0 = true;
      l1[i1] = pa_to_ppn(reinterpret_cast<u64>(l0)) | kPteV;
    } else {
      return nullptr;
    }
    if (allocated_nonleaf != nullptr) *allocated_nonleaf = (new_l1 || new_l0);
    return &l0[i0];
  }

  u64* walk_l0_const(SlotIdx<DomainTag> space, u64 va) const noexcept {
    if (space.index() >= kMaxDomains || va >= kRv64VaLimit) return nullptr;
    u64* l2 = domain_l2[space.index()];
    if (l2 == nullptr) return nullptr;
    const usize i2 = static_cast<usize>((va >> 30u) & 0x1FFu);
    const usize i1 = static_cast<usize>((va >> 21u) & 0x1FFu);
    const usize i0 = static_cast<usize>((va >> 12u) & 0x1FFu);
    if (i2 == 0u || i2 == 2u) return nullptr;
    if ((l2[i2] & kPteV) == 0u || (l2[i2] & kPteRwxMask) != 0u) return nullptr;
    auto* l1 = reinterpret_cast<u64*>(pte_to_pa(l2[i2]));
    if ((l1[i1] & kPteV) == 0u || (l1[i1] & kPteRwxMask) != 0u) return nullptr;
    auto* l0 = reinterpret_cast<u64*>(pte_to_pa(l1[i1]));
    return &l0[i0];
  }

  Optional<u64> satp_for(SlotIdx<DomainTag> space) const noexcept {
    if (space.index() >= kMaxDomains || domain_l2[space.index()] == nullptr) {
      return nullopt;
    }
    const u64 asid = asid_for(space) << 44u;
    return kSatpSv39 | asid | (reinterpret_cast<u64>(domain_l2[space.index()]) >> 12u);
  }

  // -------------------------------------------------------------------------
  // HwDevice: Address spaces
  // -------------------------------------------------------------------------
  Expected<void, ResourceError> space_create(SlotIdx<DomainTag> space) noexcept {
    if (space.index() >= kMaxDomains) return Unexpected{ResourceError::ArenaExhausted};
    u64* l2 = alloc_pt();
    if (l2 == nullptr) return Unexpected{ResourceError::ArenaExhausted};
    l2[0] = g_kern_l2[0];  // MMIO (U=0, X=0, G=1)
    l2[2] = g_kern_l2[2];  // Hardened W^X Kernel RAM tree (U=0, G=1)
    domain_l2[space.index()] = l2;
    return {};
  }

  FlushEpoch space_retire(SlotIdx<DomainTag> space) noexcept {
    shootdown_others();  // a hart still in this space would walk the tables freed below
    if (space.index() < kMaxDomains && domain_l2[space.index()] != nullptr) {
      u64* l2 = domain_l2[space.index()];
      for (usize i = 0; i < 256; ++i) {
        if (i == 0u || i == 2u) continue;
        if ((l2[i] & kPteV) == 0u || (l2[i] & kPteRwxMask) != 0u) continue;
        auto* l1 = reinterpret_cast<u64*>(pte_to_pa(l2[i]));
        for (usize j = 0; j < 512; ++j) {
          if ((l1[j] & kPteV) == 0u || (l1[j] & kPteRwxMask) != 0u) continue;
          free_pt(reinterpret_cast<u64*>(pte_to_pa(l1[j])));
        }
        free_pt(l1);
      }
      free_pt(l2);
      domain_l2[space.index()] = nullptr;
    }
    if (has_per_domain_asids()) {
      rv64_sfence_asid(asid_for(space));
    } else {
      rv64_sfence_all();
    }
    shootdown_others();
    return FlushEpoch{++next_epoch};
  }

  void fence_after_map(SlotIdx<DomainTag> space, Va va, bool new_nonleaf) noexcept {
    // Base RISC-V requires full ASID sfence when a non-leaf page-table entry was installed,
    // and single-address sfence for a new leaf entry (without Svvptc).
    if (new_nonleaf) {
      if (has_per_domain_asids()) {
        rv64_sfence_asid(asid_for(space));
      } else {
        rv64_sfence_all();
      }
    } else {
      rv64_sfence_vaddr_asid(va.raw, asid_for(space));
    }
    shootdown_others();  // another hart may cache the invalid entry
  }

  Expected<void, ResourceError> map(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, PageProt prot, CoherenceClass) noexcept {
    auto pa = frame_to_pa(frame);
    if (!pa) return Unexpected{ResourceError::ArenaExhausted};
    bool new_nonleaf = false;
    u64* pte = walk_or_create_l0(space, va, true, &new_nonleaf);
    if (pte == nullptr || (*pte & kPteV) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_normal(*pa, prot);
    fence_after_map(space, va, new_nonleaf);
    return {};
  }

  Expected<void, ResourceError> map_bootstrap_scratch(SlotIdx<DomainTag> space, Va va) noexcept {
    bool new_nonleaf = false;
    u64* pte = walk_or_create_l0(space, va, true, &new_nonleaf);
    if (pte == nullptr || (*pte & kPteV) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_normal(reinterpret_cast<u64>(g_boot_scratch_page), PageProt::ReadWrite);
    fence_after_map(space, va, new_nonleaf);
    return {};
  }

  bool unmap_bootstrap_scratch(SlotIdx<DomainTag> space, Va va) noexcept {
    unmap(space, va);
    (void)flush(space);
    const u64* pte = walk_l0_const(space, va.raw);
    return pte == nullptr || (*pte & kPteV) == 0u;
  }

  Expected<void, ResourceError> map_device(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, DeviceAccess access) noexcept {
    bool new_nonleaf = false;
    u64* pte = walk_or_create_l0(space, va, true, &new_nonleaf);
    if (pte == nullptr || (*pte & kPteV) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_device(frame.addr.raw, access);
    fence_after_map(space, va, new_nonleaf);
    return {};
  }

  // Contract: caller (core) invokes flush(space) after unmap/protect batches.
  // Limitation: empty L1/L0 tables are reclaimed on space_retire(), not per-unmap.
  void unmap(SlotIdx<DomainTag> space, Va va) noexcept {
    if (u64* pte = walk_or_create_l0(space, va, false)) {
      *pte = 0ull;
    }
  }

  // Contract: caller (core) invokes flush(space) after protect batches.
  void protect(SlotIdx<DomainTag> space, Va va, PageProt prot) noexcept {
    if (u64* pte = walk_or_create_l0(space, va, false); pte != nullptr && (*pte & kPteV) != 0u) {
      const u64 pa = pte_to_pa(*pte);
      const bool is_device = ((*pte & kPteSwDevice) != 0u);
      if (prot == PageProt::None) {
        // Clear U bit so U-mode faults on any access while preserving PA & Device marker.
        *pte = pa_to_ppn(pa) | kPteV | kPteA | kPteR | (is_device ? kPteSwDevice : 0ull);
      } else if (is_device) {
        const DeviceAccess acc =
            page_prot_is_writable(prot) ? DeviceAccess::ReadWrite : DeviceAccess::ReadOnly;
        *pte = pte_for_device(pa, acc);
      } else {
        *pte = pte_for_normal(pa, prot);
      }
    }
  }

  FlushEpoch flush(SlotIdx<DomainTag> space) noexcept {
    if (has_per_domain_asids()) {
      rv64_sfence_asid(asid_for(space));
    } else {
      rv64_sfence_all();
    }
    shootdown_others();
    return FlushEpoch{++next_epoch};
  }

  SyncStatus flush_status(FlushEpoch) const noexcept { return SyncStatus::Done; }

  // -------------------------------------------------------------------------
  // HwDevice: Frame operations & user memory access
  // -------------------------------------------------------------------------
  void zero(PhysFrame f) noexcept {
    if (auto pa = frame_to_pa(f)) {
      auto* p = reinterpret_cast<u8*>(*pa);
      for (usize i = 0; i < kPageSize; ++i) p[i] = 0u;
    }
  }

  void write_frame(PhysFrame f, usize off, Span<const u8> bytes) noexcept {
    auto pa = frame_to_pa(f);
    if (!pa || off >= kPageSize) return;
    auto* p = reinterpret_cast<u8*>(*pa) + off;
    const usize n = bytes.size() < kPageSize - off ? bytes.size() : kPageSize - off;
    for (usize i = 0; i < n; ++i) p[i] = bytes[i];
  }

  void read_frame(PhysFrame f, usize off, Span<u8> out) const noexcept {
    auto pa = frame_to_pa(f);
    if (!pa || off >= kPageSize) return;
    const auto* p = reinterpret_cast<const u8*>(*pa) + off;
    const usize n = out.size() < kPageSize - off ? out.size() : kPageSize - off;
    for (usize i = 0; i < n; ++i) out[i] = p[i];
  }

  void copy(PhysFrame src, PhysFrame dst) noexcept {
    auto spa = frame_to_pa(src);
    auto dpa = frame_to_pa(dst);
    if (!spa || !dpa) return;
    auto* d = reinterpret_cast<u8*>(*dpa);
    const auto* s = reinterpret_cast<const u8*>(*spa);
    for (usize i = 0; i < kPageSize; ++i) d[i] = s[i];
  }

  void sync_instructions(PhysFrame) noexcept {
    rv64_fence_i();
    shootdown_others();
  }

  Expected<void, UserFault> read_user(
      SlotIdx<DomainTag> space, UserPtr src, Span<u8> dst) const noexcept {
    u64 cur = src.raw();
    usize done = 0;
    while (done < dst.size()) {
      const u64* pte = walk_l0_const(space, cur);
      if (pte == nullptr || (*pte & kPteSwDevice) != 0u ||
          (*pte & (kPteV | kPteU | kPteR)) != (kPteV | kPteU | kPteR)) {
        return Unexpected{UserFault{}};
      }
      const u64 off = cur & (kPageSize - 1ull);
      const usize rem = dst.size() - done;
      const usize room = static_cast<usize>(kPageSize - off);
      const usize chunk = (rem < room) ? rem : room;
      const auto* pa = reinterpret_cast<const u8*>(pte_to_pa(*pte) + off);
      for (usize i = 0; i < chunk; ++i) dst[done + i] = pa[i];
      done += chunk;
      cur += chunk;
    }
    return {};
  }

  Expected<void, UserFault> write_user(
      SlotIdx<DomainTag> space, UserPtr dst, Span<const u8> src) noexcept {
    u64 cur = dst.raw();
    usize done = 0;
    while (done < src.size()) {
      const u64* pte = walk_l0_const(space, cur);
      if (pte == nullptr || (*pte & kPteSwDevice) != 0u ||
          (*pte & (kPteV | kPteU | kPteW)) != (kPteV | kPteU | kPteW)) {
        return Unexpected{UserFault{}};
      }
      const u64 off = cur & (kPageSize - 1ull);
      const usize rem = src.size() - done;
      const usize room = static_cast<usize>(kPageSize - off);
      const usize chunk = (rem < room) ? rem : room;
      auto* pa = reinterpret_cast<u8*>(pte_to_pa(*pte) + off);
      for (usize i = 0; i < chunk; ++i) pa[i] = src[done + i];
      done += chunk;
      cur += chunk;
    }
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: K4 PCIe ECAM, PLIC wire IRQ routing, IOMMU stubs
  // -------------------------------------------------------------------------
  u32 config_read(Rid rid, u16 offset, AccessWidth width) noexcept {
    return pci_ecam_read(ecam_base, ecam_max_bus, rid, offset, width);
  }
  void config_write(Rid rid, u16 offset, AccessWidth width, u32 val) noexcept {
    pci_ecam_write(ecam_base, ecam_max_bus, rid, offset, width, val);
  }
  void function_control(Rid rid, FunctionMode mode) noexcept {
    pci_apply_function_control(
        [this](Rid r, u16 o, AccessWidth w) noexcept { return config_read(r, o, w); },
        [this](Rid r, u16 o, AccessWidth w, u32 v) noexcept { config_write(r, o, w, v); },
        rid, mode);
  }
  u32 port_read(u16, AccessWidth) noexcept { return 0u; }
  void port_write(u16, AccessWidth, u32) noexcept {}

  Expected<MsiMessage, ValidationError> msi_route(
      SlotIdx<LineTag>, Rid, u16, CpuId) noexcept {
    return Unexpected{ValidationError::Unsupported};
  }
  Expected<void, ValidationError> wire_route(
      SlotIdx<LineTag> line, u16 wire, TriggerMode, CpuId) noexcept {
    if (line.index() >= kMaxHwObjects || wire == 0u || wire >= kMaxPlicIrqs) {
      return Unexpected{ValidationError::InvalidRange};
    }
    if (irq_to_line[wire] != 0u) return Unexpected{ValidationError::Conflict};
    line_irq[line.index()] = wire;
    irq_to_line[wire] = static_cast<u8>(line.index() + 1u);
    plic_enable_irq(wire);
    return {};
  }
  void line_mask(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_irq[line.index()] > 0u) {
      plic_disable_irq(line_irq[line.index()]);
    }
  }
  void line_unmask(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_irq[line.index()] > 0u) {
      plic_enable_irq(line_irq[line.index()]);
    }
  }
  IoSyncToken line_unroute(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects) {
      const u16 irq = line_irq[line.index()];
      if (irq > 0u && irq < kMaxPlicIrqs) {
        plic_disable_irq(irq);
        irq_to_line[irq] = 0u;
      }
      line_irq[line.index()] = 0u;
    }
    return IoSyncToken{0};
  }

#ifdef QUARK_CAPACITY_M0
  IoCaps io_caps() const noexcept { return iommu.io_caps(); }
  // No platform SMMU is driven here (`io_caps().platform_smmus` is 0).
  Expected<void, ResourceError> io_bind_platform(SlotIdx<DeviceCtxTag>, u8, u16) noexcept {
    return Unexpected{ResourceError::ArenaExhausted};
  }
  Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag> dctx, Rid rid) noexcept {
    return iommu.io_bind(dctx, rid);
  }
  Expected<void, ResourceError> io_map(
      SlotIdx<DeviceCtxTag> dctx, IoPage iova_pg, PhysFrame frame, DeviceAccess access) noexcept {
    auto pa = frame_to_pa(frame);
    if (!pa) return Unexpected{ResourceError::ArenaExhausted};
    return iommu.io_map(dctx, iova_pg, *pa, access);
  }
  void io_unmap(SlotIdx<DeviceCtxTag> dctx, IoPage iova_pg) noexcept {
    iommu.io_unmap(dctx, iova_pg);
  }
  IoSyncToken io_block(SlotIdx<DeviceCtxTag> dctx) noexcept { return iommu.io_block(dctx); }
  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag> dctx) noexcept {
    return iommu.io_invalidate(dctx);
  }
  SyncStatus sync_status(IoSyncToken tok) const noexcept { return iommu.sync_status(tok); }
  Optional<IoFault> io_next_fault() noexcept { return iommu.io_next_fault(); }
#else
  // No IOMMU driver on bench-1 smoke profile; do NOT claim DMA confinement!
  IoCaps io_caps() const noexcept { return IoCaps{false, 38u, false}; }
  // No platform SMMU is driven here (`io_caps().platform_smmus` is 0).
  Expected<void, ResourceError> io_bind_platform(SlotIdx<DeviceCtxTag>, u8, u16) noexcept {
    return Unexpected{ResourceError::ArenaExhausted};
  }
  Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag>, Rid) noexcept { return {}; }
  Expected<void, ResourceError> io_map(
      SlotIdx<DeviceCtxTag>, IoPage, PhysFrame, DeviceAccess) noexcept {
    return {};
  }
  void io_unmap(SlotIdx<DeviceCtxTag>, IoPage) noexcept {}
  IoSyncToken io_block(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  SyncStatus sync_status(IoSyncToken) const noexcept { return SyncStatus::Done; }
  Optional<IoFault> io_next_fault() noexcept { return nullopt; }
#endif

  // -------------------------------------------------------------------------
  // HwDevice: Thread state (General GPRs + FP f0..f31/fcsr)
  // -------------------------------------------------------------------------
  void thread_init(SlotIdx<ThreadTag> thr, UserPtr pc, UserPtr sp, u64 arg0) noexcept {
    if (thr.index() >= kMaxThreads) return;
    Rv64TrapFrame& tf = trap_frames[thr.index()];
    tf = Rv64TrapFrame{};
    tf.x[10] = arg0;         // a0 = arg0
    tf.x[2] = sp.raw();      // sp = user stack top
    tf.sepc = pc.raw();      // sepc = entry PC
    tf.sstatus = kUserSstatus;
    completion_pending[thr.index()] = false;
  }

  void thread_set_tls(SlotIdx<ThreadTag> thr, Optional<UserPtr> t0, Optional<UserPtr>) noexcept {
    if (thr.index() >= kMaxThreads) return;
    tls_written[thr.index()] = true;  // a running thread's copy must not overwrite this
    if (t0) trap_frames[thr.index()].x[4] = t0->raw();  // tp
  }

  // EmulateReturn: a0 = r0, a1 = r1, t0 = carry (RISC-V has no flags register; t0 is the
  // FreeBSD/riscv syscall error flag).
  void thread_emulate_return(SlotIdx<ThreadTag> thr, u64 r0, u64 r1, bool carry) noexcept {
    if (thr.index() >= kMaxThreads) return;
    Rv64TrapFrame& tf = trap_frames[thr.index()];
    tf.x[10] = r0;
    tf.x[11] = r1;
    tf.x[5] = carry ? 1u : 0u;
  }

  void thread_discard(SlotIdx<ThreadTag> thr) noexcept {
    if (thr.index() < kMaxThreads) {
      trap_frames[thr.index()] = Rv64TrapFrame{};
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
      Rv64FpState fp_tmp{};
      auto* dst = reinterpret_cast<u8*>(&fp_tmp);
      for (usize i = 0; i < need; ++i) dst[i] = src[i];
      if (!quark::arch::rv64_fcsr_valid(fp_tmp.fcsr)) {  // bits 63:8 MBZ (rv64-abi.md §2)
        return Unexpected{ValidationError::InvalidRange};
      }
      trap_frames[thr.index()].fp = fp_tmp;
      return {};
    }

    // Normative validation (rv64-abi.md §2): reject, never repair. kRv64VaLimit is user_hi
    // (BootConfig::user_va_limit on rv64).
    Rv64TrapFrame tmp = trap_frames[thr.index()];
    auto* dst = reinterpret_cast<u8*>(&tmp);
    for (usize i = 0; i < need; ++i) dst[i] = src[i];
    tmp.x[0] = 0ull;  // x0 is ignored on write
    const quark::arch::Rv64GeneralImage img{tmp.sepc, tmp.x[2], tmp.x[4], tmp.sstatus};
    if (!quark::arch::rv64_general_image_valid(img, kRv64VaLimit)) {
      return Unexpected{ValidationError::InvalidRange};
    }
    tmp.sstatus = kUserSstatus;  // Kernel-owned bits; rv64_enter_umode never loads this field
    trap_frames[thr.index()] = tmp;
    completion_pending[thr.index()] = false;
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: Clock, Sstc timer, IPI, debug mark
  // -------------------------------------------------------------------------
  Instant now() const noexcept { return Instant{mtime_ticks_to_ns(rv64_rdtime())}; }

  // The core arms only the CPU it is entered on, whose `stimecmp` this is.
  void set_timer(CpuId cpu, Optional<Instant> deadline) noexcept {
    if (!deadline) {
      rv64_timer_disable();
      timer_armed[cpu.index()] = false;
      return;
    }
    rv64_timer_set(ns_to_mtime_ticks(deadline->ns));
    timer_armed[cpu.index()] = true;
  }

  void notify(CpuId cpu) noexcept { send_ipi(static_cast<u32>(cpu.index())); }

  void debug_mark(u64 a, u64 b) noexcept {
    arch_console_write("QMARK ");
    write_hex16(a);
    arch_console_write(" ");
    write_hex16(b);
    arch_console_write("\n");
    record_smoke_mark(mark_mask, "QUARK-RV64 UMODE", a, b);
  }
};

static_assert(HwDevice<Rv64Hw>, "Rv64Hw must satisfy quark::core::HwDevice");

constinit Rv64Hw g_hw{};

// K2: a kernel stack with a guard page below it for each secondary hart.
constexpr usize kCpuStackBytes = 0x2'0000u;
struct alignas(4096) CpuStack {
  u8 guard[4096];
  u8 stack[kCpuStackBytes];
};
constinit CpuStack g_cpu_stacks[quark::arch::kSmpMaxCpus - 1u]{};
static_assert(quark::arch::kSmpMaxCpus <= kWxMaxGuardPages);

KernelWxLayout make_rv64_wx_layout() noexcept {
  KernelWxLayout l{};
  l.ram_base = kRv64RamBase;
  l.ram_bytes = kWxDefaultRamBytes;
  l.fine_2m_count = kWxFine2mCount;
  l.text_start = reinterpret_cast<u64>(__text_start);
  l.text_end = reinterpret_cast<u64>(__text_end);
  l.rodata_start = reinterpret_cast<u64>(__rodata_start);
  l.rodata_end = reinterpret_cast<u64>(__rodata_end);
  l.ro_after_init_start = reinterpret_cast<u64>(__ro_after_init_start);
  l.ro_after_init_end = reinterpret_cast<u64>(__ro_after_init_end);
  l.rw_start = reinterpret_cast<u64>(__rw_start);
  l.rw_end = reinterpret_cast<u64>(__rw_end);
  l.guard_pages[0] = reinterpret_cast<u64>(__stack_guard);
  l.guard_page_count = 1;
  for (const CpuStack& c : g_cpu_stacks) {
    l.guard_pages[l.guard_page_count++] = reinterpret_cast<u64>(c.guard);
  }
  return l;
}

bool verify_rv64_root_l2() noexcept {
  for (usize idx = 0u; idx < 2u; ++idx) {
    const u64 mmio = g_kern_l2[idx];
    if ((mmio & (Rv64KernelWxTraits::kV | Rv64KernelWxTraits::kR | Rv64KernelWxTraits::kW)) !=
            (Rv64KernelWxTraits::kV | Rv64KernelWxTraits::kR | Rv64KernelWxTraits::kW) ||
        (mmio & (Rv64KernelWxTraits::kU | Rv64KernelWxTraits::kX)) != 0u) {
      return false;
    }
  }
  if (!Rv64KernelWxTraits::is_valid_dir(g_kern_l2[2], true) ||
      Rv64KernelWxTraits::dir_target_pa(g_kern_l2[2]) != reinterpret_cast<u64>(g_kern_l1)) {
    return false;
  }
  for (usize i = 0; i < 512; ++i) {
    if (i == 0u || i == 1u || i == 2u) continue;
    if (g_kern_l2[i] != 0u) return false;
  }
  return true;
}

bool init_and_verify_kernel_wx() noexcept {
  const KernelWxLayout layout = make_rv64_wx_layout();
  if (!build_kernel_wx_tables<Rv64KernelWxTraits>(layout, g_kern_l1, g_kern_l0)) return false;

  g_kern_l2[0] = boot_l2_table[0];  // 0x0000'0000..0x3FFF'FFFF: MMIO RW+NX, U=0, G=1
  // 0x4000'0000..0x7FFF'FFFF: PCI MMIO window RW+NX, U=0, G=1 (for RISC-V IOMMU BAR0)
  g_kern_l2[1] = ((kRv64PciMmioBase >> 12u) << 10u) | Rv64KernelWxTraits::kV |
                 Rv64KernelWxTraits::kR | Rv64KernelWxTraits::kW | Rv64KernelWxTraits::kG |
                 Rv64KernelWxTraits::kA | Rv64KernelWxTraits::kD;
  g_kern_l2[2] = Rv64KernelWxTraits::encode_fine_dir(reinterpret_cast<u64>(g_kern_l1), true);

  // Verify the entire page table BEFORE switching satp!
  if (!verify_rv64_root_l2() ||
      !verify_kernel_wx_tables<Rv64KernelWxTraits>(layout, g_kern_l1, g_kern_l0)) {
    return false;
  }

  // Zero .bss.ro_after_init and publish rv64_kernel_satp BEFORE the switch makes it RO+NX
  for (u8* p = __ro_after_init_start; p < __ro_after_init_end; ++p) *p = 0u;
  rv64_kernel_satp = Rv64Hw::kSatpSv39 | (reinterpret_cast<u64>(g_kern_l2) >> 12u);
  if (rv64_kernel_satp == 0u) return false;

  rv64_fence_i();
  rv64_switch_kernel_satp(rv64_kernel_satp);
  return rv64_read_satp() == rv64_kernel_satp;
}

bool run_kernel_wx_probes() noexcept {
  // Probe 1: Writing to .rodata MUST take Store/AMO Page Fault (scause=15)
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&g_wx_rodata_probe);
    rv64_wx_probe_write(va, &st);
    if (st.fired != 1u || st.code != 15u || st.addr != va) return false;
  }
  // Probe 2: Executing code in .data MUST take Instruction Page Fault (scause=12)
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&g_wx_data_exec_probe);
    rv64_wx_probe_exec(va, &st);
    if (st.fired != 1u || st.code != 12u || st.addr != va) return false;
  }
  // Probe 3: Writing to .bss.ro_after_init (rv64_kernel_satp) MUST take Store Page Fault (15)
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&rv64_kernel_satp);
    rv64_wx_probe_write(va, &st);
    if (st.fired != 1u || st.code != 15u || st.addr != va) return false;
  }
  // Probe 4: Reading from unmapped __stack_guard MUST take Load Page Fault (scause=13)
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(__stack_guard);
    rv64_wx_probe_read(va, &st);
    if (st.fired != 1u || st.code != 13u || st.addr != va) return false;
  }
  return true;
}

}  // namespace

extern "C" {
uint64_t rv64_secondary_sp[quark::arch::kSmpMaxCpus];
extern uint8_t rv64_hart_present[];
extern uint32_t rv64_hart_release;
__attribute__((section(".bss.ro_after_init"))) uint64_t rv64_kernel_satp;
WxProbeTrap* rv64_wx_probe_ptr = nullptr;
#ifdef QUARK_INIT_ELF_EMBEDDED
extern const uint8_t quark_init_elf_start[];
extern const uint8_t quark_init_elf_end[];
extern const uint8_t quark_bootfs_start[];
extern const uint8_t quark_bootfs_end[];
#endif
}

namespace {

void print_qbench_banner() noexcept {
  arch_console_write("QBENCH KERNEL cpp COMMIT " QUARK_GIT_COMMIT " OPT " QUARK_OPT_PROFILE
                     " FRAMES ");
  write_dec(kMaxFrames);
  arch_console_write(" CNTFRQ 10000000\nQBENCH CAPACITY DOMAINS ");
  write_dec(kMaxDomains);
  arch_console_write(" THREADS ");
  write_dec(kMaxThreads);
  arch_console_write(" MEMORIES ");
  write_dec(kMaxMemories);
  arch_console_write(" MAPPINGS ");
  write_dec(kMaxMappings);
  arch_console_write(" ENDPOINTS ");
  write_dec(kMaxEndpoints);
  arch_console_write(" SIGNALS ");
  write_dec(kMaxSignals);
  arch_console_write(" CAPSLOTS ");
  write_dec(kCapSlotsPerDomain);
  arch_console_write("\n");
}

}  // namespace

extern "C" [[noreturn]] void rv64_s_panic(uint64_t scause, uint64_t sepc, uint64_t stval) {
  arch_console_write("QUARK-RV64 S-MODE UNEXPECTED EXCEPTION SCAUSE=");
  write_hex64(scause);
  arch_console_write(" SEPC=");
  write_hex64(sepc);
  arch_console_write(" STVAL=");
  write_hex64(stval);
  arch_console_write("\nQBENCH FAIL s-mode exception\n");
  arch_poweroff(2);
}

namespace {

constinit Kernel* g_kernel = nullptr;
// What a hart runs from while in user mode: the thread's own frame may be reused meanwhile.
alignas(16) constinit Rv64TrapFrame g_cpu_frames[quark::arch::kSmpMaxCpus]{};

// Every hart's loop. Entered, and re-entering the core, with `g_smp.lock` held.
[[noreturn]] void rv64_run(Kernel& k, u32 hart, Exit cur_exit) noexcept {
  const CpuId me = *CpuId::from_index(static_cast<u16>(hart));
  BareMetalConsole console{};
    for (;;) {
      if (const auto* halt = cur_exit.get_if<ExitHalt>()) {
        const bool invariants_ok = k.check_invariants().has_value();
        u8 rc = 1;
#ifdef QUARK_INIT_ELF_EMBEDDED
        rc = (halt->code == 0 && invariants_ok) ? 0 : 1;
#else
        if (halt->code == 0 && g_hw.mark_mask == 0x1Fu &&
            g_hw.umode_timer_irqs >= 1u && g_hw.idle_timer_irqs >= 1u && invariants_ok) {
          console.console_write("QUARK-RV64 UMODE OK\n");
          rc = boot_smoke(console);
        } else {
          console.console_write("QUARK-RV64 UMODE FAIL (halt code=");
          write_hex64(halt->code);
          console.console_write(")\nQBENCH FAIL smoke verdict\n");
        }
#endif
        console.console_write("QBENCH EXIT ");
        write_hex16(halt->code);
        console.console_write(invariants_ok ? " INVARIANTS OK\n" : " INVARIANTS FAIL\n");
        console.poweroff(rc);  // the lock stays held: the other harts print nothing more
      }

      if (cur_exit.holds<ExitIdle>()) {
        for (;;) {
          g_smp.lock.unlock();
          u64 sip = rv64_sip_read();
          while ((sip & ((1ull << 1u) | (1ull << 5u) | (1ull << 9u))) == 0u) {
            rv64_wfi();
            sip = rv64_sip_read();
          }
          if ((sip & (1ull << 1u)) != 0u) clear_ssip();
          answer_shootdown();
          kernel_lock();
          if ((sip & (1ull << 5u)) != 0u) {
            rv64_timer_disable();
            g_hw.timer_armed[hart] = false;
            ++g_hw.idle_timer_irqs;
            cur_exit = k.entry(g_hw, me, EntryTimer{});
            break;
          }
          if ((sip & (1ull << 1u)) != 0u) {
            cur_exit = k.entry(g_hw, me, EntryCrossCpu{});
            break;
          }
          if ((sip & (1ull << 9u)) != 0u) {
            const u32 irq = plic_claim();
            if (irq > 0u && irq < kMaxPlicIrqs && g_hw.irq_to_line[irq] != 0u) {
              const auto lidx = *SlotIdx<LineTag>::from_raw(
                  static_cast<u32>(g_hw.irq_to_line[irq] - 1u));
              cur_exit = k.entry(g_hw, me, EntryLine{lidx});
              plic_complete(irq);
              break;
            }
            if (irq != 0u) plic_complete(irq);
          }
        }
        continue;
      }

      const auto* run = cur_exit.get_if<ExitRun>();
      if (run == nullptr) {
        console.console_write("QUARK-RV64 UMODE FAIL (exit)\n");
        console.poweroff(1);
      }

      const GenId<ThreadTag> tid = run->thread;
      const SlotIdx<ThreadTag> tidx = tid.idx;
      const auto* trec = k.arenas().threads.get_idx(tidx);
      if (trec == nullptr) {
        console.console_write("QUARK-RV64 UMODE FAIL (thread)\n");
        console.poweroff(1);
      }
      auto satp_val = g_hw.satp_for(trec->domain.idx);
      if (!satp_val) {
        console.console_write("QUARK-RV64 UMODE FAIL (no satp)\n");
        console.poweroff(1);
      }
      if (!g_hw.has_per_domain_asids()) {
        rv64_sfence_all();
      }
      Rv64TrapFrame& shared = g_hw.trap_frames[tidx.index()];

      if (g_hw.completion_pending[tidx.index()]) {
        if (auto comp = k.last_completion(tid)) {
          shared.x[10] = static_cast<u64>(comp->status);  // a0
          shared.x[11] = comp->r0;                        // a1
          shared.x[12] = comp->r1;                        // a2
          shared.x[13] = comp->r2;                        // a3
        }
        g_hw.completion_pending[tidx.index()] = false;
      }

      if (rv64_kernel_satp == 0u) {
        console.console_write("QUARK-RV64 UMODE FAIL (kernel satp unset)\n");
        console.poweroff(1);
      }
      Rv64TrapFrame& frame = g_cpu_frames[hart];
      frame = shared;
      g_hw.tls_written[tidx.index()] = false;
      g_smp.lock.unlock();

      Rv64TrapResult tr{};
      rv64_enter_umode(&frame, *satp_val, &tr);  // returns on the kernel's satp
      const bool is_ipi = tr.scause == ((1ull << 63u) | 1u);
      if (is_ipi) clear_ssip();
      answer_shootdown();
      kernel_lock();

      // A thread destroyed while it ran has no frame to return to; its slot may be another's.
      const bool alive = k.arenas().threads.get(tid).has_value();
      Rv64TrapFrame* const tf = &frame;
      if (alive && tr.scause == 8u) frame.sepc += quark::arch::kRv64EcallBytes;
      if (alive) {
        Rv64TrapFrame& dst = g_hw.trap_frames[tidx.index()];
        if (g_hw.tls_written[tidx.index()]) frame.x[4] = dst.x[4];
        dst = frame;
      }

      if ((tr.scause >> 63u) != 0u) {  // Interrupt from U-mode
        const u64 code = tr.scause & ~(1ull << 63u);
        if (code == 5u) {  // Supervisor Timer Interrupt (Sstc)
          rv64_timer_disable();
          g_hw.timer_armed[hart] = false;
          ++g_hw.umode_timer_irqs;
          cur_exit = k.entry(g_hw, me, EntryTimer{});
        } else if (code == 1u) {  // Another hart: a kick, a shootdown, or both
          cur_exit = k.entry(g_hw, me, EntryCrossCpu{});
        } else if (code == 9u) {  // Supervisor External Interrupt (PLIC)
          const u32 irq = plic_claim();
          if (irq > 0u && irq < kMaxPlicIrqs && g_hw.irq_to_line[irq] != 0u) {
            const auto lidx = *SlotIdx<LineTag>::from_raw(
                static_cast<u32>(g_hw.irq_to_line[irq] - 1u));
            cur_exit = k.entry(g_hw, me, EntryLine{lidx});
          }
          if (irq != 0u) plic_complete(irq);
        } else {
          rv64_s_panic(tr.scause, tf->sepc, tr.stval);
        }
        continue;
      }

      Entry ev = EntryTimer{};
      if (tr.scause == 8u) {  // ecall from U-mode
        if (!alive) tf->sepc += quark::arch::kRv64EcallBytes;
        const auto sc = quark::arch::decode_tagged_syscall(tf->x[17]);
        if (sc.is_syscall) {  // a7 = 0x5100_0000 | n
          ev = EntrySyscall{
              sc.number,
              {tf->x[10], tf->x[11], tf->x[12], tf->x[13], tf->x[14], tf->x[15]},  // a0..a5
          };
          if (alive) g_hw.completion_pending[tidx.index()] = true;
        } else {  // Untagged a7 -> ForeignTrap (code = a7, pc = the ecall; resume after it)
          ev = EntryFault{FaultInfo{FaultClass::ForeignTrap, 0u, 0u,
                                    tf->sepc - quark::arch::kRv64EcallBytes, tf->x[17]}};
        }
      } else {
        ev = EntryFault{decode_umode_sync_fault(tr.scause, tr.stval, tf->sepc)};
      }
      cur_exit = k.entry(g_hw, me, ev);
    }
}

// Releases the harts that reported in, one at a time. QEMU virt numbers them from 0.
void start_secondaries(BareMetalConsole& console) noexcept {
  __asm__ volatile("csrsi sie, 2");  // SSIE
  // Every hart left reset together, so this wait is only for stragglers.
  const u64 settle = rv64_rdtime() + 100'000u;  // 10 ms at 10 MHz
  while (rv64_rdtime() < settle) {
  }
  u32 present = 1u;
  while (present < quark::arch::kSmpMaxCpus &&
         __atomic_load_n(&rv64_hart_present[present], __ATOMIC_ACQUIRE) != 0u) {
    rv64_secondary_sp[present] = reinterpret_cast<u64>(g_cpu_stacks[present - 1u].stack) + kCpuStackBytes;
    ++present;
  }
  if (present == 1u) return;
  __atomic_store_n(&rv64_hart_release, 1u, __ATOMIC_RELEASE);
  for (u32 h = 1; h < present; ++h) send_ipi(h);
  const u64 deadline = rv64_rdtime() + 10'000'000u;  // 1 s
  while (__atomic_load_n(&g_smp.checked_in, __ATOMIC_ACQUIRE) < present) {
    if (rv64_rdtime() > deadline) {
      console.console_write("QUARK-RV64 SMP FAIL (hart did not start)\nQBENCH FAIL smp\n");
      console.poweroff(1);
    }
  }
  g_smp.online = present;
  console.console_write("QUARK-RV64 SMP CPUS ");
  write_dec(g_smp.online);
  console.console_write("\n");
}

}  // namespace

extern "C" [[noreturn]] void kmain_secondary(u64 hart) {
  rv64_switch_kernel_satp(rv64_kernel_satp);
  rv64_install_vectors();
  rv64_timer_disable();
  __asm__ volatile("csrsi sie, 2");  // SSIE
  __atomic_add_fetch(&g_smp.checked_in, 1u, __ATOMIC_RELEASE);
  while (__atomic_load_n(&g_smp.ready, __ATOMIC_ACQUIRE) == 0u) {
  }
  __atomic_fetch_or(&g_smp.active, 1u << hart, __ATOMIC_SEQ_CST);
  kernel_lock();
  const CpuId me = *CpuId::from_index(static_cast<u16>(hart));
  const Exit first = g_kernel->entry(g_hw, me, EntryCrossCpu{});
  rv64_run(*g_kernel, static_cast<u32>(hart), first);
}

extern "C" [[noreturn]] void kmain(uint64_t dtb_pa) {
  (void)dtb_pa;
  BareMetalConsole console{};
  rv64_install_vectors();
  if (!init_and_verify_kernel_wx()) {
    console.console_write("QUARK-RV64 KERNEL W^X FAIL\n");
    console.poweroff(2);
  }
  console.console_write("QUARK-RV64 KERNEL W^X OK\n");
  if (!run_kernel_wx_probes()) {
    console.console_write("QUARK-RV64 KERNEL W^X PROBE FAIL\n");
    console.poweroff(2);
  }
  console.console_write("QUARK-RV64 KERNEL W^X PROBE OK\n");
  rv64_timer_disable();
  plic_init_s_hart0();
  g_hw.asid_mask = static_cast<u16>(rv64_probe_asid_mask());
  print_qbench_banner();

#ifdef QUARK_CAPACITY_M0
  // Zero K1 m0 arena backing in RW+NX RAM above 0x8080'0000 before Kernel::boot
  {
    auto* p = reinterpret_cast<u64*>(kM0ArenasPa);
    const usize words = (sizeof(Rv64ArenaBacking) + 7u) / 8u;
    for (usize i = 0; i < words; ++i) p[i] = 0ull;
  }
  // K4: Enable QEMU virt PCIe ECAM (0x3000_0000) and assign firmware-less bus-0 MMIO BARs
  if ((pci_ecam_read(kRv64EcamBase, 255u, Rid{0u}, 0x00u, AccessWidth::B4) & 0xFFFFu) != 0xFFFFu) {
    g_hw.ecam_base = kRv64EcamBase;
    g_hw.ecam_max_bus = 255u;
    (void)pci_assign_bus0_bars(
        [](Rid r, u16 o, AccessWidth w) noexcept { return g_hw.config_read(r, o, w); },
        [](Rid r, u16 o, AccessWidth w, u32 v) noexcept { g_hw.config_write(r, o, w, v); },
        kRv64PciMmioBase, kRv64PciMmioLen);
    // K4: Probe & initialize RISC-V IOMMU v1.0 PCI device if attached
    const u64 iommu_bar0 = quark::arch::riscv_iommu::probe_pci_riscv_iommu_bar0(
        [](Rid r, u16 o, AccessWidth w) noexcept { return g_hw.config_read(r, o, w); },
        [](Rid r, u16 o, AccessWidth w, u32 v) noexcept { g_hw.config_write(r, o, w, v); });
    if (iommu_bar0 >= kRv64PciMmioBase && iommu_bar0 + 0x1000ull <= kRv64PciMmioBase + kRv64PciMmioLen) {
      if (g_hw.iommu.init(quark::arch::riscv_iommu::DirectRiscvIommuMmio{iommu_bar0},
                          reinterpret_cast<Rv64IommuBacking*>(kM0IommuPa))) {
        console.console_write("QUARK-RV64 IOMMU OK\n");
      }
    }
  }
#endif

  BootConfig cfg{};
  cfg.cap_chunks_per_domain = kCapSlotsPerDomain / kCapChunkSlots;
  cfg.user_va_limit = kRv64VaLimit;
#ifdef QUARK_CAPACITY_M0
  cfg.pci_mmio0 = PhysRange::create(PhysAddr{kRv64PciMmioBase}, kRv64PciMmioLen);
  cfg.pci_wire_range = WireRange{1u, 127u};
#endif
#ifdef QUARK_INIT_ELF_EMBEDDED
  const Span<const u8> init_elf{quark_init_elf_start,
                                static_cast<usize>(quark_init_elf_end - quark_init_elf_start)};
  const Span<const u8> bootfs_img{quark_bootfs_start,
                                  static_cast<usize>(quark_bootfs_end - quark_bootfs_start)};
  auto entry_pc = parse_init_elf64_entry(init_elf, 243u /* EM_RISCV */);
  if (!entry_pc) {
    console.console_write("QUARK-RV64 UMODE FAIL (bad init elf)\nQBENCH FAIL bad init elf\n");
    console.poweroff(1);
  }
  cfg.init_pc = *UserPtr::from_raw(*entry_pc);
  cfg.init_sp = *UserPtr::from_raw(0x0001'7EF1'0000ull);  // 64 KiB U-mode stack below child stacks
  cfg.board_mmio0 = PhysRange::create(PhysAddr{0x1000'0000ull}, 0x1000ull);  // QEMU virt NS16550A
  // Expose live QEMU virt FDT (passed in a1 -> dtb_pa) via board_mmio1 if present in RAM
  if (dtb_pa >= kRv64RamBase && dtb_pa + 64u <= kRv64RamBase + kWxDefaultRamBytes) {
    const auto* dtb = reinterpret_cast<const u8*>(dtb_pa);
    const u32 magic = (static_cast<u32>(dtb[0]) << 24u) | (static_cast<u32>(dtb[1]) << 16u) |
                      (static_cast<u32>(dtb[2]) << 8u) | static_cast<u32>(dtb[3]);
    const u32 tsz = (static_cast<u32>(dtb[4]) << 24u) | (static_cast<u32>(dtb[5]) << 16u) |
                    (static_cast<u32>(dtb[6]) << 8u) | static_cast<u32>(dtb[7]);
    const PaRange reserved[] = {
        {kRv64RamBase, reinterpret_cast<u64>(__rw_end)},  // firmware and kernel image
#ifdef QUARK_CAPACITY_M0
        {kM0ArenasPa, kM0PtPoolPa},  // already zeroed; the pools above are still untouched here
#endif
    };
    if (magic == 0xD00D'FEEDu && tsz >= 40u &&
        fdt_source_ok(dtb_pa, tsz, {kRv64RamBase, kRv64RamBase + kWxDefaultRamBytes}, reserved)) {
      const u64 aligned = (static_cast<u64>(tsz) + 4095ull) & ~4095ull;
      copy_fdt(reinterpret_cast<u8*>(kFdtCopyPa), dtb, tsz);
      cfg.board_mmio1 = PhysRange::create(PhysAddr{kFdtCopyPa}, aligned);
      cfg.board_mmio1_read_only = true;
    }
  }
  if (bootfs_img.size() > 0u) {
    cfg.root_image_va = 0x0001'1000'0000ull;
    cfg.root_image_len = bootfs_img.size();
  }
#endif
  start_secondaries(console);
  cfg.cpus = static_cast<u16>(g_smp.online);
  if (auto booted = Kernel::boot(g_hw, cfg, arenas_backing().init()); booted) {
    Kernel k = move(booted->kernel);

#ifdef QUARK_INIT_ELF_EMBEDDED
    const bool mapped_ok = map_init_elf_tracked(k, g_hw, cfg, booted->handles, init_elf, bootfs_img, 16u);
#else
    const bool mapped_ok = map_init_image_tracked(k, g_hw, cfg, booted->handles,
                                                  rv64_user_smoke_start, rv64_user_smoke_end);
#endif
    if (!mapped_ok || !k.check_invariants().has_value()) {
      console.console_write("QUARK-RV64 UMODE FAIL (init map)\nQBENCH FAIL init map\n");
      console.poweroff(1);
    }

    g_kernel = &k;
    __atomic_store_n(&g_smp.ready, 1u, __ATOMIC_RELEASE);
    __atomic_fetch_or(&g_smp.active, 1u, __ATOMIC_SEQ_CST);
    kernel_lock();
    rv64_run(k, 0u, ExitRun{booted->handles.root_thread});
  } else {
    console.console_write("QUARK-RV64 UMODE FAIL (boot)\n");
  }
  console.poweroff(1);
  for (;;) {
  }
}

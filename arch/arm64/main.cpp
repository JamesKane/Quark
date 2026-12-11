// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"

#include <stddef.h>
#include <stdint.h>

import quark.std;
import quark.abi;
import quark.core;

#include "acpi_bundle.hpp"
#include "bare_metal_arenas.hpp"
#include "bare_metal_runtime.hpp"
#include "fdt_window.hpp"
#include "smp.hpp"
#include "kernel_wx.hpp"
#include "pci_ecam.hpp"
#include "smmuv3.hpp"
#include "syscall_abi.hpp"
#include "uefi_handoff.hpp"

namespace {

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;
using namespace quark::arch;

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
static_assert(offsetof(Arm64TrapResult, kind) == 0);
static_assert(offsetof(Arm64TrapResult, esr) == 8);
static_assert(offsetof(Arm64TrapResult, far) == 16);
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

static_assert(HardeningKnobs::is_hardened(),
              "bench-no-* hardening knobs must stay off in the arm64 image");

// Capacity profile: default "bench-1" (crossbench contract) or K1 "m0" (64 MiB RAM, 64 domains).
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
constexpr usize kMaxPtPages = 1024;   // 4 MiB EL0 page-table pool
#else
constexpr usize kMaxDomains = 16;
constexpr usize kMaxThreads = 64;
constexpr usize kMaxMemories = 64;
constexpr usize kMaxPageChunks = 128;   // 512 frames / 16 entries per chunk, plus one per memory
constexpr usize kMaxRegions = 32;
constexpr usize kMaxMappings = 128;
constexpr usize kCapSlotsPerDomain = 512;
constexpr usize kMaxCapChunks = kMaxDomains * (kCapSlotsPerDomain / kCapChunkSlots);
constexpr usize kMaxCapDirs = kMaxDomains * 3u;  // radix root + 2 leaves for 17..256 chunks
constexpr usize kMaxEndpoints = 32;
constexpr usize kMaxSignals = 32;
constexpr usize kMaxScheds = 16;
constexpr usize kMaxSuspends = 8;
constexpr usize kMaxHwObjects = 4;
constexpr usize kMaxWaitSets = 4;
constexpr usize kMaxFrames = 512;
constexpr usize kMaxPtPages = 160;  // per domain: L1 + L2 + L3s, with room for sparse layouts
#endif
constexpr u64 kPageSize = 4096ull;
constexpr u64 kArm64RamBase = 0x4000'0000ull;
constexpr u64 kArm64VaLimit = 1ull << 39u;  // Matches TCR_EL1.T0SZ = 25 in boot.S
// EL0t (0x0) with FIQ masked (bit 6) and IRQ unmasked (bit 7 = 0)
constexpr u64 kUserSpsrBase = 1ull << 6u;

// QEMU virt GIC. TCG's default `-machine virt` gives a GICv2 (distributor 0x0800_0000, CPU
// interface 0x0801_0000); HVF only offers a GICv3 (Hypervisor.framework's in-kernel vGIC:
// distributor 0x0800_0000, redistributors 0x080A_0000, CPU interface via ICC_* system registers)
// and rejects `gic-version=2`. The image detects the version at boot and drives either one, so
// plain `-machine virt` works under both accelerators.
constexpr u64 kGicdBase = 0x0800'0000ull;
constexpr u64 kGiccBase = 0x0801'0000ull;   // GICv2 only
constexpr u64 kGicrBase = 0x080A'0000ull;   // GICv3 only: redistributor of CPU 0 (RD frame)
constexpr u32 kPpiVtimer = 27u;
constexpr u32 kSgiIpi = 0u;                 // K2: `Hw::notify`
constexpr u64 kGicrStride = 0x2'0000ull;    // GICv3: one RD + SGI frame pair per CPU

constinit quark::arch::SmpState g_smp{};

u32 this_cpu() noexcept {
  u64 mpidr = 0;
  __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
  return static_cast<u32>(mpidr & 0xFFu);  // QEMU virt: Aff0 is the CPU index
}

inline volatile u32* mmio32(u64 addr) noexcept { return reinterpret_cast<volatile u32*>(addr); }
inline volatile u8* mmio8(u64 addr) noexcept { return reinterpret_cast<volatile u8*>(addr); }

// GIC architecture revision from GICD_PIDR2.ArchRev (bits 7:4): 2 = GICv2, 3/4 = GICv3/v4.
// GICv2 has PIDR2 at 0xFE8 in a 4 KiB distributor (QEMU aborts accesses past it); GICv3 has it
// at 0xFFE8 in a 64 KiB distributor, where 0xFE8 is reserved (RAZ). ID_AA64PFR0_EL1.GIC cannot
// decide: HVF reports 0 there even though its vGIC is a GICv3 with system registers.
u32 gic_arch_rev() noexcept {
  const u32 v2_rev = (*mmio32(kGicdBase + 0x0FE8u) >> 4u) & 0xFu;
  if (v2_rev == 2u) return 2u;
  return (*mmio32(kGicdBase + 0xFFE8u) >> 4u) & 0xFu;
}

constinit bool g_gic_v3 = false;

// The banked half of a GICv2: this CPU's PPI and SGI enables and its CPU interface.
void gicv2_cpu_init() noexcept {
  constexpr u32 kBits = (1u << kPpiVtimer) | (1u << kSgiIpi);
  *mmio32(kGicdBase + 0x080u) &= ~kBits;             // Group 0 (non-secure virt)
  *mmio32(kGicdBase + 0x100u) = kBits;               // Enable PPI 27 (CNTV) and the IPI
  *mmio8(kGicdBase + 0x400u + kPpiVtimer) = 0x00u;   // Highest priority
  *mmio8(kGicdBase + 0x400u + kSgiIpi) = 0x00u;
  *mmio32(kGiccBase + 0x004u) = 0xFFu;               // Priority mask: allow all
  *mmio32(kGiccBase + 0x000u) = 1u;                  // Enable CPU interface
}

void gicv2_init() noexcept {
  *mmio32(kGicdBase + 0x000u) = 0u;  // Disable distributor while configuring
  gicv2_cpu_init();
  *mmio32(kGicdBase + 0x000u) = 1u;  // Enable distributor (Group 0)
}

// This CPU's redistributor and system-register interface. False if it never settles.
bool gicv3_cpu_init(u32 cpu) noexcept {
  constexpr u32 kSpinLimit = 1'000'000u;
  const u64 rd = kGicrBase + cpu * kGicrStride;
  const u64 sgi = rd + 0x1'0000ull;
  *mmio32(rd + 0x014u) &= ~(1u << 1u);  // GICR_WAKER.ProcessorSleep
  for (u32 i = 0; (*mmio32(rd + 0x014u) & (1u << 2u)) != 0u; ++i) {  // ChildrenAsleep
    if (i >= kSpinLimit) return false;
  }
  constexpr u32 kBits = (1u << kPpiVtimer) | (1u << kSgiIpi);
  *mmio32(sgi + 0x080u) |= kBits;                  // GICR_IGROUPR0: Group 1
  *mmio8(sgi + 0x400u + kPpiVtimer) = 0x00u;       // GICR_IPRIORITYR
  *mmio8(sgi + 0x400u + kSgiIpi) = 0x00u;
  *mmio32(sgi + 0x100u) = kBits;                   // GICR_ISENABLER0
  for (u32 i = 0; (*mmio32(rd + 0x000u) & (1u << 3u)) != 0u; ++i) {  // GICR_CTLR.RWP
    if (i >= kSpinLimit) return false;
  }
  arm64_gicv3_cpu_init();
  return true;
}

// Returns false if a redistributor or distributor never settles.
bool gicv3_init() noexcept {
  constexpr u32 kSpinLimit = 1'000'000u;
  // Distributor (single security state on QEMU virt without EL3: GICD_CTLR.DS = 1):
  // affinity routing (ARE, bit 4) + Group 1 enable (bit 1). Group 0 would arrive as FIQ.
  *mmio32(kGicdBase + 0x000u) = 0u;
  for (u32 i = 0; (*mmio32(kGicdBase + 0x000u) & (1u << 31u)) != 0u; ++i) {  // RWP
    if (i >= kSpinLimit) return false;
  }
  *mmio32(kGicdBase + 0x000u) = (1u << 4u) | (1u << 1u);
  for (u32 i = 0; (*mmio32(kGicdBase + 0x000u) & (1u << 31u)) != 0u; ++i) {
    if (i >= kSpinLimit) return false;
  }
  return gicv3_cpu_init(0u);
}

bool gic_init() noexcept {
  const u32 rev = gic_arch_rev();
  if (rev == 2u) {
    arch_console_write("QUARK-ARM64 GICv2\n");
    g_gic_v3 = false;
    gicv2_init();
    return true;
  }
  if (rev == 3u || rev == 4u) {
    arch_console_write("QUARK-ARM64 GICv3\n");
    g_gic_v3 = true;
    return gicv3_init();
  }
  return false;
}

u32 gic_ack() noexcept {
  return g_gic_v3 ? static_cast<u32>(arm64_gicv3_ack()) : *mmio32(kGiccBase + 0x00Cu);
}
void gic_eoi(u32 iar) noexcept {
  if (g_gic_v3) {
    arm64_gicv3_eoi(iar);
  } else {
    *mmio32(kGiccBase + 0x010u) = iar;
  }
}

void send_ipi(u32 cpu) noexcept {
  __asm__ volatile("dsb ishst" ::: "memory");
  if (g_gic_v3) {
    const u64 sgi1r = 1ull << cpu;  // ICC_SGI1R_EL1: INTID 0, target list in affinity 0
    __asm__ volatile("msr S3_0_C12_C11_5, %0\n\tisb" : : "r"(sgi1r));
  } else {
    *mmio32(kGicdBase + 0xF00u) = (1u << (16u + cpu)) | kSgiIpi;  // GICD_SGIR
  }
}

// K4: QEMU virt GIC SPI + GICv2m MSI + PCIe ECAM constants & helpers.
constexpr u64 kGicv2mBase = 0x0802'0000ull;       // QEMU virt GICv2m MSI frame (in l1[0])
constexpr u64 kArm64EcamHighBase = 0x40'1000'0000ull;  // Default QEMU virt high PCIe ECAM (256 MiB)
constexpr u64 kArm64EcamLowBase = 0x3F00'0000ull;      // Fallback low PCIe ECAM (16 MiB)
constexpr usize kArm64EcamL1Slot = 256u;               // 0x40'0000'0000..0x40'3FFF'FFFF (1 GiB block)
constexpr u64 kArm64PciMmioBase = 0x1000'0000ull;
constexpr u64 kArm64PciMmioSize = 0x2EFF'0000ull;

constinit u64 g_arm64_ecam_base = 0ull;
constinit u8 g_arm64_ecam_max_bus = 0u;

void gic_spi_enable(u32 intid) noexcept {
  if (intid < 32u || intid >= 1020u) return;
  *mmio32(kGicdBase + 0x100u + (intid / 32u) * 4u) = (1u << (intid & 31u));
}

void gic_spi_disable(u32 intid) noexcept {
  if (intid < 32u || intid >= 1020u) return;
  *mmio32(kGicdBase + 0x180u + (intid / 32u) * 4u) = (1u << (intid & 31u));
}

void gic_spi_clear_pending(u32 intid) noexcept {
  if (intid < 32u || intid >= 1020u) return;
  *mmio32(kGicdBase + 0x280u + (intid / 32u) * 4u) = (1u << (intid & 31u));
}

void gic_spi_configure(u32 intid, TriggerMode trigger) noexcept {
  if (intid < 32u || intid >= 1020u) return;
  gic_spi_disable(intid);
  const u32 word = intid / 32u;
  const u32 bit = 1u << (intid & 31u);
  if (g_gic_v3) {
    *mmio32(kGicdBase + 0x080u + word * 4u) |= bit;   // Group 1 (IRQ on GICv3)
  } else {
    *mmio32(kGicdBase + 0x080u + word * 4u) &= ~bit;  // Group 0 (IRQ on QEMU GICv2)
  }
  // GICD_ICFGR: 2 bits per IRQ; bit 1 = edge (1) vs level (0)
  volatile u32* cfg_reg = mmio32(kGicdBase + 0xC00u + (intid / 16u) * 4u);
  const u32 shift = (intid % 16u) * 2u;
  u32 cfg = *cfg_reg;
  if (trigger == TriggerMode::Edge) {
    cfg |= (2u << shift);
  } else {
    cfg &= ~(2u << shift);
  }
  *cfg_reg = cfg;
  *mmio8(kGicdBase + 0x400u + intid) = 0x40u;  // Priority
  if (g_gic_v3) {
    *reinterpret_cast<volatile u64*>(kGicdBase + 0x6000u + static_cast<u64>(intid) * 8u) = 0ull;
  } else {
    *mmio8(kGicdBase + 0x800u + intid) = 0x01u;  // Route to CPU 0
  }
  gic_spi_clear_pending(intid);
  gic_spi_enable(intid);
}

void arm64_pci_init() noexcept {
  // Probe high ECAM (0x40'1000'0000) first; fall back to low ECAM (0x3F00'0000).
  const u32 hi_id = pci_ecam_read(kArm64EcamHighBase, 255u, Rid{0}, 0x00u, AccessWidth::B4);
  if ((hi_id & 0xFFFFu) != 0xFFFFu && (hi_id & 0xFFFFu) != 0x0000u) {
    g_arm64_ecam_base = kArm64EcamHighBase;
    g_arm64_ecam_max_bus = 255u;
  } else {
    const u32 lo_id = pci_ecam_read(kArm64EcamLowBase, 15u, Rid{0}, 0x00u, AccessWidth::B4);
    if ((lo_id & 0xFFFFu) != 0xFFFFu && (lo_id & 0xFFFFu) != 0x0000u) {
      g_arm64_ecam_base = kArm64EcamLowBase;
      g_arm64_ecam_max_bus = 15u;
    }
  }
  if (g_arm64_ecam_base != 0u) {
    auto rd = [](Rid r, u16 off, AccessWidth w) noexcept {
      return pci_ecam_read(g_arm64_ecam_base, g_arm64_ecam_max_bus, r, off, w);
    };
    auto wr = [](Rid r, u16 off, AccessWidth w, u32 v) noexcept {
      pci_ecam_write(g_arm64_ecam_base, g_arm64_ecam_max_bus, r, off, w, v);
    };
    (void)pci_assign_bus0_bars(rd, wr, kArm64PciMmioBase, kArm64PciMmioSize);
  }
}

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
  const u64 fsc = esr & 0x3Fu;
  const bool fnv = (esr & (1ull << 10u)) != 0u;
  const u64 valid_far = fnv ? 0ull : far;
  const bool is_mmu_fsc = (fsc >= 0x04u && fsc <= 0x0Fu);  // Translation / AccessFlag / Permission
  switch (ec) {
    case 0x20u:  // Instruction Abort from EL0
      if (is_mmu_fsc) return FaultInfo{FaultClass::MemoryAccess, 4u, valid_far, pc, esr};
      return FaultInfo{FaultClass::ForeignTrap, 0u, valid_far, pc, esr};
    case 0x24u: {  // Data Abort from EL0 (CM=bit 8 forces WnR=1 on cache maintenance)
      if (is_mmu_fsc) {
        const bool cm = (esr & (1ull << 8u)) != 0u;
        const bool wnr = (esr & (1ull << 6u)) != 0u;
        const u32 acc = (wnr && !cm) ? 2u : 1u;
        return FaultInfo{FaultClass::MemoryAccess, acc, valid_far, pc, esr};
      }
      if (fsc == 0x21u) {  // Alignment fault (access=0 so handlers don't treat as demand-map)
        return FaultInfo{FaultClass::MemoryAccess, 0u, valid_far, pc, esr};
      }
      return FaultInfo{FaultClass::ForeignTrap, 0u, valid_far, pc, esr};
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

using Arm64ArenaBacking = quark::arch::BareMetalArenaBacking<
    kMaxDomains, kMaxThreads, kMaxMemories, kMaxPageChunks, kMaxRegions, kMaxMappings,
    kMaxCapChunks, kMaxCapDirs, kMaxFrames, kMaxEndpoints, kMaxSignals, kMaxScheds, kMaxSuspends,
    kMaxHwObjects, kMaxWaitSets>;

// Dedicated window for the boot FDT copy. Both profiles leave this RAM otherwise unused.
constexpr u64 kFdtCopyPa = kArm64RamBase + 0x0560'0000ull;
static_assert(kFdtCopyPa + quark::arch::kFdtWindowBytes <= kArm64RamBase + kWxDefaultRamBytes);

#ifdef QUARK_CAPACITY_M0
// K1 m0 profile: place large arenas, PT pool, and 64 MiB frame pool in RW+NX RAM above the 8 MiB
// fine-grained kernel W^X window (0x4080'0000..0x4800'0000, already mapped by build_kernel_wx_tables).
constexpr u64 kM0ArenasPa = kArm64RamBase + 0x0080'0000ull;    // 8 MiB arena backing
constexpr u64 kM0PtPoolPa = kArm64RamBase + 0x0100'0000ull;    // 4 MiB page-table pool
constexpr u64 kM0PhysPoolPa = kArm64RamBase + 0x0140'0000ull;  // 64 MiB user physical frames
constexpr u64 kM0IommuPa = kArm64RamBase + 0x0540'0000ull;     // 2 MiB SMMUv3 tables & PT pool
constexpr u64 kArm64SmmuBase = 0x0905'0000ull;                 // QEMU virt SMMUv3 MMIO (l1[0])
using Arm64SmmuBacking = quark::arch::smmuv3::SmmuV3Backing<kMaxHwObjects, 256u>;
using Arm64SmmuDriver = quark::arch::smmuv3::SmmuV3Driver<kMaxHwObjects, 256u>;
static_assert(sizeof(Arm64ArenaBacking) <= 0x0080'0000ull, "m0 arenas exceed 8 MiB window");
static_assert(kMaxPtPages * kPageSize <= 0x0040'0000ull, "m0 PT pool exceeds 4 MiB window");
static_assert(sizeof(Arm64SmmuBacking) <= 0x0020'0000ull, "m0 SMMUv3 backing exceeds 2 MiB window");
static_assert(kM0IommuPa + sizeof(Arm64SmmuBacking) <= kArm64RamBase + kWxDefaultRamBytes,
              "m0 SMMUv3 backing exceeds 128 MiB QEMU RAM");
static_assert(kM0PtPoolPa >= kM0ArenasPa + sizeof(Arm64ArenaBacking) &&
              kM0PhysPoolPa >= kM0PtPoolPa + kMaxPtPages * kPageSize &&
              kM0IommuPa >= kM0PhysPoolPa + kMaxFrames * kPageSize &&
              kFdtCopyPa >= kM0IommuPa + 0x0020'0000ull,
              "m0 memory windows overlap");

inline Arm64ArenaBacking& arenas_backing() noexcept {
  return *reinterpret_cast<Arm64ArenaBacking*>(kM0ArenasPa);
}
inline u64 phys_pool_base() noexcept { return kM0PhysPoolPa; }
inline u64 phys_pool_bytes() noexcept { return static_cast<u64>(kMaxFrames) * kPageSize; }
inline u64* pt_pool_page(usize idx) noexcept {
  return reinterpret_cast<u64*>(kM0PtPoolPa + static_cast<u64>(idx) * kPageSize);
}
inline u64 pt_pool_base() noexcept { return kM0PtPoolPa; }
#else
// Static .bss backing for bench-1 kernel arenas, frame pool & page-table pool
constinit Arm64ArenaBacking g_arenas{};
alignas(4096) u8 g_phys_pool[kMaxFrames * kPageSize]{};
alignas(4096) u64 g_pt_pool[kMaxPtPages][512]{};

inline Arm64ArenaBacking& arenas_backing() noexcept { return g_arenas; }
inline u64 phys_pool_base() noexcept { return reinterpret_cast<u64>(g_phys_pool); }
inline u64 phys_pool_bytes() noexcept { return sizeof(g_phys_pool); }
inline u64* pt_pool_page(usize idx) noexcept { return g_pt_pool[idx]; }
inline u64 pt_pool_base() noexcept { return reinterpret_cast<u64>(g_pt_pool); }
#endif

alignas(4096) u8 g_boot_scratch_page[kPageSize]{};

// Strict W^X kernel page tables (first 8 MiB at 4 KiB granularity + 2 MiB RW+NX up to 128 MiB)
alignas(4096) u64 g_kern_l1[512]{};
alignas(4096) u64 g_kern_l2[512]{};
alignas(4096) u64 g_kern_l3[kWxFine2mCount][512]{};

// Hardware W^X fault probe targets (.rodata, .data containing valid `ret`, dedicated WXN probe page)
const u64 g_wx_rodata_probe = 0x5155'4152'4B57'5831ull;
u32 g_wx_data_exec_probe = 0xD65F'03C0u;  // AArch64 `ret` instruction in .data
alignas(4096) u32 g_wx_wxn_probe_page[1024]{};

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
  Array<bool, kMaxHwObjects> line_active{};
  Array<u32, kMaxHwObjects> line_intid{};
#ifdef QUARK_CAPACITY_M0
  Arm64SmmuDriver smmu{};
#endif
  u64 next_epoch{0};
  u32 el0_timer_irqs{0};
  u32 idle_timer_irqs{0};
  u32 line_irqs{0};
  u32 mark_mask{0};
  bool timer_armed[quark::arch::kSmpMaxCpus]{};
  bool tls_written[kMaxThreads]{};

  bool has_active_lines() const noexcept {
    for (usize i = 0; i < kMaxHwObjects; ++i) {
      if (line_active[i]) return true;
    }
    return false;
  }

  Optional<SlotIdx<LineTag>> find_line_by_intid(u32 intid) const noexcept {
    for (usize i = 0; i < kMaxHwObjects; ++i) {
      if (line_active[i] && line_intid[i] == intid) {
        return SlotIdx<LineTag>::from_raw(static_cast<u32>(i));
      }
    }
    return nullopt;
  }

  static Optional<u64> frame_to_pa(PhysFrame f) noexcept {
    if (f.addr.raw < kPageSize || (f.addr.raw & (kPageSize - 1ull)) != 0u) return nullopt;
    const u64 offset = f.addr.raw - kPageSize;
    if (offset >= phys_pool_bytes()) return nullopt;
    return phys_pool_base() + offset;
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
    // A window onto DRAM (the FDT copy) must match the kernel's cacheable mapping; Device memory
    // would also fault on the unaligned loads an FDT parser makes.
    const bool dram = pa >= kArm64RamBase && pa < kArm64RamBase + kWxDefaultRamBytes;
    const u64 attr = dram ? (kPteAttrNormal | kPteShInner) : kPteAttrDevice;
    return (pa & kPteAddrMask) | kPteValid | kPteTableOrPage | attr |
           kPteAf | kPteNg | kPtePxn | kPteUxn | ap;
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

  void free_pt(u64* tbl) noexcept {
    const u64 base = pt_pool_base();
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
    if (l1_i < 2u || l1_i == kArm64EcamL1Slot) return nullptr;  // Never touch kernel slots 0..1 or ECAM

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
    if (l1_i < 2u || l1_i == kArm64EcamL1Slot) return nullptr;
    const u64* l1 = domain_l1[space.index()];
    if ((l1[l1_i] & kPteValid) == 0u) return nullptr;
    const auto* l2 = reinterpret_cast<const u64*>(l1[l1_i] & kPteAddrMask);
    if ((l2[l2_i] & kPteValid) == 0u) return nullptr;
    const auto* l3 = reinterpret_cast<const u64*>(l2[l2_i] & kPteAddrMask);
    return &l3[l3_i];
  }

  Optional<u64> ttbr0_for(SlotIdx<DomainTag> space) const noexcept {
    if (space.index() >= kMaxDomains || domain_l1[space.index()] == nullptr) {
      return nullopt;
    }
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
    // Share hardened W^X kernel L1 entries (EL1-only, global, UXN=1, W^X)
    l1[0] = g_kern_l1[0];
    l1[1] = g_kern_l1[1];
    l1[kArm64EcamL1Slot] = g_kern_l1[kArm64EcamL1Slot];
    domain_l1[space.index()] = l1;
    return {};
  }

  // The tables are freed below: first get every other CPU off them. One in user mode takes the
  // IPI, restores the kernel's TTBR0 and then waits for the lock held here.
  void evict_space(SlotIdx<DomainTag> space) noexcept {
    const u32 want = static_cast<u32>(space.index()) + 1u;
    for (u32 c = 0; c < g_smp.online; ++c) {
      if (c == this_cpu() || __atomic_load_n(&g_smp.user_space[c], __ATOMIC_ACQUIRE) != want) continue;
      g_smp.ipi_pending |= 1u << c;
      send_ipi(c);
      while (__atomic_load_n(&g_smp.user_space[c], __ATOMIC_ACQUIRE) == want) {
      }
    }
  }

  FlushEpoch space_retire(SlotIdx<DomainTag> space) noexcept {
    evict_space(space);
    if (space.index() < kMaxDomains && domain_l1[space.index()] != nullptr) {
      u64* l1 = domain_l1[space.index()];
      for (usize i = 2; i < 512; ++i) {
        if (i == kArm64EcamL1Slot) continue;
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

  bool unmap_bootstrap_scratch(SlotIdx<DomainTag> space, Va va) noexcept {
    unmap(space, va);
    (void)flush(space);
    const u64* pte = walk_l3_const(space, va);
    return pte == nullptr || (*pte & kPteValid) == 0u;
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
      const bool is_device = ((*pte & (7ull << 2u)) == kPteAttrDevice);
      if (prot == PageProt::None) {
        // AP=00 (EL1-only, no EL0 R/W) + PXN|UXN; preserves Normal vs Device attribute
        const u64 attr = is_device ? kPteAttrDevice : (kPteAttrNormal | kPteShInner);
        *pte = (pa & kPteAddrMask) | kPteValid | kPteTableOrPage | kPteAf | kPteNg |
               kPtePxn | kPteUxn | attr;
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
      // One bulk copy (chunk <= dst.size() - off): a per-byte Span index is a checked store,
      // which clang cannot turn into memcpy.
      __builtin_memcpy(dst.data() + off, src, chunk);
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
      __builtin_memcpy(dst, src.data() + off, chunk);  // see read_user
      cur += chunk;
      off += chunk;
    }
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: PCIe ECAM config/control, GIC SPI & GICv2m MSI routing (K4)
  // -------------------------------------------------------------------------
  u32 config_read(Rid rid, u16 offset, AccessWidth width) noexcept {
    return pci_ecam_read(g_arm64_ecam_base, g_arm64_ecam_max_bus, rid, offset, width);
  }
  void config_write(Rid rid, u16 offset, AccessWidth width, u32 val) noexcept {
    pci_ecam_write(g_arm64_ecam_base, g_arm64_ecam_max_bus, rid, offset, width, val);
  }
  void function_control(Rid rid, FunctionMode mode) noexcept {
    auto rd = [](Rid r, u16 off, AccessWidth w) noexcept {
      return pci_ecam_read(g_arm64_ecam_base, g_arm64_ecam_max_bus, r, off, w);
    };
    auto wr = [](Rid r, u16 off, AccessWidth w, u32 v) noexcept {
      pci_ecam_write(g_arm64_ecam_base, g_arm64_ecam_max_bus, r, off, w, v);
    };
    pci_apply_function_control(rd, wr, rid, mode);
  }
  u32 port_read(u16, AccessWidth) noexcept { return 0u; }
  void port_write(u16, AccessWidth, u32) noexcept {}

  Expected<MsiMessage, ValidationError> msi_route(
      SlotIdx<LineTag> line, Rid, u16, CpuId) noexcept {
    if (line.index() >= kMaxHwObjects) return Unexpected{ValidationError::InvalidRange};
    if (g_gic_v3) return Unexpected{ValidationError::Unsupported};
    const u32 typer = *mmio32(kGicv2mBase + 0x008u);
    const u32 base_spi = (typer >> 16u) & 0x3FFu;
    const u32 num_spis = typer & 0x3FFu;
    if (base_spi < 32u || num_spis == 0u || line.index() >= num_spis) {
      return Unexpected{ValidationError::Unsupported};
    }
    const u32 spi = base_spi + static_cast<u32>(line.index());
    line_active[line.index()] = true;
    line_intid[line.index()] = spi;
    gic_spi_configure(spi, TriggerMode::Edge);
    return MsiMessage{PhysAddr{kGicv2mBase + 0x040u}, spi};
  }

  Expected<void, ValidationError> wire_route(
      SlotIdx<LineTag> line, u16 wire, TriggerMode trigger, CpuId) noexcept {
    if (line.index() >= kMaxHwObjects || wire < 32u || wire >= 1020u) {
      return Unexpected{ValidationError::InvalidRange};
    }
    for (usize i = 0; i < kMaxHwObjects; ++i) {
      if (line_active[i] && line_intid[i] == wire) return Unexpected{ValidationError::Conflict};
    }
    line_active[line.index()] = true;
    line_intid[line.index()] = wire;
    gic_spi_configure(wire, trigger);
    return {};
  }

  void line_mask(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_active[line.index()]) {
      gic_spi_disable(line_intid[line.index()]);
    }
  }

  void line_unmask(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_active[line.index()]) {
      gic_spi_enable(line_intid[line.index()]);
    }
  }

  IoSyncToken line_unroute(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_active[line.index()]) {
      gic_spi_disable(line_intid[line.index()]);
      gic_spi_clear_pending(line_intid[line.index()]);
      line_active[line.index()] = false;
      line_intid[line.index()] = 0u;
    }
    return IoSyncToken{0};
  }

#ifdef QUARK_CAPACITY_M0
  IoCaps io_caps() const noexcept { return smmu.io_caps(); }
  // No platform SMMU is driven here (`io_caps().platform_smmus` is 0).
  Expected<void, ResourceError> io_bind_platform(SlotIdx<DeviceCtxTag>, u8, u16) noexcept {
    return Unexpected{ResourceError::ArenaExhausted};
  }
  Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag> dctx, Rid rid) noexcept {
    return smmu.io_bind(dctx, rid);
  }
  Expected<void, ResourceError> io_map(SlotIdx<DeviceCtxTag> dctx, IoPage iova_pg,
                                       PhysFrame frame, DeviceAccess access) noexcept {
    auto pa = frame_to_pa(frame);
    if (!pa) return Unexpected{ResourceError::ArenaExhausted};
    return smmu.io_map(dctx, iova_pg, *pa, access);
  }
  void io_unmap(SlotIdx<DeviceCtxTag> dctx, IoPage iova_pg) noexcept {
    smmu.io_unmap(dctx, iova_pg);
  }
  IoSyncToken io_block(SlotIdx<DeviceCtxTag> dctx) noexcept { return smmu.io_block(dctx); }
  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag> dctx) noexcept {
    return smmu.io_invalidate(dctx);
  }
  SyncStatus sync_status(IoSyncToken tok) const noexcept { return smmu.sync_status(tok); }
  Optional<IoFault> io_next_fault() noexcept { return smmu.io_next_fault(); }
#else
  IoCaps io_caps() const noexcept { return IoCaps{false, 48, false}; }
  // No platform SMMU is driven here (`io_caps().platform_smmus` is 0).
  Expected<void, ResourceError> io_bind_platform(SlotIdx<DeviceCtxTag>, u8, u16) noexcept {
    return Unexpected{ResourceError::ArenaExhausted};
  }
  Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag>, Rid) noexcept { return {}; }
  Expected<void, ResourceError> io_map(SlotIdx<DeviceCtxTag>, IoPage, PhysFrame, DeviceAccess) noexcept {
    return {};
  }
  void io_unmap(SlotIdx<DeviceCtxTag>, IoPage) noexcept {}
  IoSyncToken io_block(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag>) noexcept { return IoSyncToken{0}; }
  SyncStatus sync_status(IoSyncToken) const noexcept { return SyncStatus::Done; }
  Optional<IoFault> io_next_fault() noexcept { return nullopt; }
#endif

  // -------------------------------------------------------------------------
  // HwDevice: Thread TrapFrames (sanitized SPSR_EL1 + user-range PC/SP!)
  // -------------------------------------------------------------------------
  void thread_init(SlotIdx<ThreadTag> thr, UserPtr pc, UserPtr sp, u64 arg0) noexcept {
    if (thr.index() >= kMaxThreads) return;
    Arm64TrapFrame tf{};
    tf.x[0] = arg0;
    tf.sp_el0 = sp.raw();
    tf.elr_el1 = pc.raw();
    tf.spsr_el1 = kUserSpsrBase;  // EL0t with FIQ masked (bit 6), IRQ unmasked
    trap_frames[thr.index()] = tf;
    completion_pending[thr.index()] = false;
  }

  void thread_set_tls(SlotIdx<ThreadTag> thr, Optional<UserPtr> t0, Optional<UserPtr> t1) noexcept {
    if (thr.index() >= kMaxThreads) return;
    tls_written[thr.index()] = true;  // a running thread's copy must not overwrite these
    if (t0) trap_frames[thr.index()].tpidr_el0 = t0->raw();
    if (t1) trap_frames[thr.index()].tpidrro_el0 = t1->raw();
  }

  // EmulateReturn: x0 = r0, x1 = r1, PSTATE.C (SPSR bit 29) = carry (BSD-style error flag).
  void thread_emulate_return(SlotIdx<ThreadTag> thr, u64 r0, u64 r1, bool carry) noexcept {
    if (thr.index() >= kMaxThreads) return;
    Arm64TrapFrame& tf = trap_frames[thr.index()];
    tf.x[0] = r0;
    tf.x[1] = r1;
    constexpr u64 kSpsrC = 1ull << 29u;
    tf.spsr_el1 = carry ? (tf.spsr_el1 | kSpsrC) : (tf.spsr_el1 & ~kSpsrC);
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
    tmp.spsr_el1 = (tmp.spsr_el1 & 0xF000'0000ull) | kUserSpsrBase;  // NZCV only; EL0t + FIQ masked
    trap_frames[thr.index()] = tmp;
    completion_pending[thr.index()] = false;
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: Clock, timer, IPI, debug mark
  // -------------------------------------------------------------------------
  Instant now() const noexcept { return Instant{arm64_cntvct_ns()}; }
  // The core arms only the CPU it is entered on, whose timer registers these are.
  void set_timer(CpuId cpu, Optional<Instant> deadline) noexcept {
    if (!deadline) {
      arm64_timer_disable();
      timer_armed[cpu.index()] = false;
      return;
    }
    arm64_timer_set(ns_to_cntvct_ticks(deadline->ns));
    timer_armed[cpu.index()] = true;
  }
  void notify(CpuId cpu) noexcept {
    g_smp.ipi_pending |= 1u << cpu.index();
    send_ipi(static_cast<u32>(cpu.index()));
  }
  void debug_mark(u64 a, u64 b) noexcept {
    arch_console_write("QMARK ");
    write_hex16(a);
    arch_console_write(" ");
    write_hex16(b);
    arch_console_write("\n");
    record_smoke_mark(mark_mask, "QUARK-ARM64 EL0", a, b);
  }
};

static_assert(HwDevice<Arm64Hw>, "Arm64Hw must satisfy quark::core::HwDevice");

constinit Arm64Hw g_hw{};

// K2: a kernel stack with a guard page below it for each secondary CPU.
constexpr usize kCpuStackBytes = 0x2'0000u;
struct alignas(4096) CpuStack {
  u8 guard[4096];
  u8 stack[kCpuStackBytes];
};
constinit CpuStack g_cpu_stacks[quark::arch::kSmpMaxCpus - 1u]{};
static_assert(1u + quark::arch::kSmpMaxCpus - 1u <= kWxMaxGuardPages);

KernelWxLayout make_arm64_wx_layout() noexcept {
  KernelWxLayout l{};
  l.ram_base = kArm64RamBase;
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

bool verify_arm64_root_l1() noexcept {
  const u64 mmio_desc = g_kern_l1[0];
  if ((mmio_desc & Arm64KernelWxTraits::kTypeMask) != Arm64KernelWxTraits::kTypeBlock ||
      (mmio_desc & Arm64KernelWxTraits::kPxn) == 0u ||
      (mmio_desc & Arm64KernelWxTraits::kUxn) == 0u ||
      (mmio_desc & Arm64KernelWxTraits::kApEl0Bit) != 0u) {
    return false;
  }
  const u64 ram_desc = g_kern_l1[1];
  if ((ram_desc & Arm64KernelWxTraits::kTypeMask) != Arm64KernelWxTraits::kTypeTableOrPage ||
      (ram_desc & Arm64KernelWxTraits::kTableUxn) == 0u ||
      (ram_desc & Arm64KernelWxTraits::kTableNoEl0) == 0u ||
      (ram_desc & Arm64KernelWxTraits::kAddrMask) != reinterpret_cast<u64>(g_kern_l2)) {
    return false;
  }
  const u64 ecam_desc = g_kern_l1[kArm64EcamL1Slot];
  if ((ecam_desc & Arm64KernelWxTraits::kTypeMask) != Arm64KernelWxTraits::kTypeBlock ||
      (ecam_desc & Arm64KernelWxTraits::kPxn) == 0u ||
      (ecam_desc & Arm64KernelWxTraits::kUxn) == 0u ||
      (ecam_desc & Arm64KernelWxTraits::kApEl0Bit) != 0u) {
    return false;
  }
  for (usize i = 2; i < 512; ++i) {
    if (i == kArm64EcamL1Slot) continue;
    if (g_kern_l1[i] != 0u) return false;
  }
  return true;
}

bool init_and_verify_kernel_wx() noexcept {
  const KernelWxLayout layout = make_arm64_wx_layout();
  if (!build_kernel_wx_tables<Arm64KernelWxTraits>(layout, g_kern_l2, g_kern_l3)) return false;

  g_kern_l1[0] = boot_l1_table[0];  // 0x0000'0000..0x3FFF'FFFF: Device MMIO, PXN|UXN, EL1-only
  // Defense-in-depth hierarchical UXNTable + APTable[0]=1 (no EL0 access) on kernel RAM L1 table
  g_kern_l1[1] = (reinterpret_cast<u64>(g_kern_l2) & Arm64KernelWxTraits::kAddrMask) |
                 Arm64KernelWxTraits::kTypeTableOrPage | Arm64KernelWxTraits::kTableUxn |
                 Arm64KernelWxTraits::kTableNoEl0;
  // 0x40'0000'0000..0x40'3FFF'FFFF: QEMU virt high PCIe ECAM, Device-nGnRnE, PXN|UXN, EL1-only
  g_kern_l1[kArm64EcamL1Slot] = (0x40'0000'0000ull) | boot_l1_table[0];

  // Verify the entire page table BEFORE switching TTBR0_EL1!
  if (!verify_arm64_root_l1() ||
      !verify_kernel_wx_tables<Arm64KernelWxTraits>(layout, g_kern_l2, g_kern_l3)) {
    return false;
  }

  // Zero .bss.ro_after_init and publish arm64_kernel_ttbr0 BEFORE the switch makes it RO+NX
  for (u8* p = __ro_after_init_start; p < __ro_after_init_end; ++p) *p = 0u;
  arm64_kernel_ttbr0 = reinterpret_cast<u64>(g_kern_l1) & Arm64KernelWxTraits::kAddrMask;
  if (arm64_kernel_ttbr0 == 0u) return false;

  // Prepare WXN probe page instruction & sync icache before switch
  g_wx_wxn_probe_page[0] = 0xD65F'03C0u;  // AArch64 `ret`
  arm64_icache_sync(reinterpret_cast<u64>(&g_wx_data_exec_probe), sizeof(g_wx_data_exec_probe));
  arm64_icache_sync(reinterpret_cast<u64>(g_wx_wxn_probe_page), sizeof(u32));

  arm64_switch_kernel_ttbr0_and_wxn(arm64_kernel_ttbr0);

  // Verify hardware SCTLR_EL1.WXN (bit 19) is active
  return (arm64_read_sctlr_el1() & (1ull << 19u)) != 0u;
}

bool run_kernel_wx_probes() noexcept {
  const auto is_el1_write_perm_fault = [](const WxProbeTrap& st, u64 expected_va) noexcept {
    const u64 ec = (st.code >> 26u) & 0x3Fu;
    const u64 fsc = st.code & 0x3Fu;
    const bool wnr = (st.code & (1ull << 6u)) != 0u;
    return st.fired == 1u && ec == 0x25u && wnr && fsc == 0x0Fu && st.addr == expected_va;
  };
  const auto is_el1_exec_perm_fault = [](const WxProbeTrap& st, u64 expected_va) noexcept {
    const u64 ec = (st.code >> 26u) & 0x3Fu;
    const u64 fsc = st.code & 0x3Fu;
    return st.fired == 1u && ec == 0x21u && fsc == 0x0Fu && st.addr == expected_va;
  };
  const auto is_el1_guard_fault = [](const WxProbeTrap& st, u64 expected_va) noexcept {
    const u64 ec = (st.code >> 26u) & 0x3Fu;
    const u64 fsc = st.code & 0x3Fu;
    return st.fired == 1u && ec == 0x25u && fsc == 0x07u && st.addr == expected_va;
  };

  // Probe 1: Writing to .rodata MUST fault with EL1 Data Abort permission fault
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&g_wx_rodata_probe);
    arm64_wx_probe_write(va, &st);
    if (!is_el1_write_perm_fault(st, va)) return false;
  }
  // Probe 2: Executing code in .data MUST fault with EL1 Instruction Abort permission fault
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&g_wx_data_exec_probe);
    arm64_wx_probe_exec(va, &st);
    if (!is_el1_exec_perm_fault(st, va)) return false;
  }
  // Probe 3: Writing to .bss.ro_after_init (arm64_kernel_ttbr0) MUST fault
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&arm64_kernel_ttbr0);
    arm64_wx_probe_write(va, &st);
    if (!is_el1_write_perm_fault(st, va)) return false;
  }
  // Probe 4: Reading from unmapped __stack_guard MUST fault with L3 translation fault
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(__stack_guard);
    arm64_wx_probe_read(va, &st);
    if (!is_el1_guard_fault(st, va)) return false;
  }
  // Probe 5: Execute from user-writable (AP=01) memory with PXN=0, UXN=0 -> proves hardware
  // SCTLR_EL1.WXN=1 enforces non-execution on writable memory independently of PXN/UXN!
  {
    const u64 va = reinterpret_cast<u64>(g_wx_wxn_probe_page);
    const usize l2_i = static_cast<usize>((va - kArm64RamBase) >> 21u);
    const usize l3_i = static_cast<usize>((va >> 12u) & 0x1FFu);
    if (l2_i >= kWxFine2mCount) return false;
    const u64 saved_l2 = g_kern_l2[l2_i];
    const u64 saved_l3 = g_kern_l3[l2_i][l3_i];
    g_kern_l2[l2_i] = saved_l2 & ~Arm64KernelWxTraits::kTablePxn;
    g_kern_l3[l2_i][l3_i] = (va & Arm64KernelWxTraits::kAddrMask) |
                            Arm64KernelWxTraits::kTypeTableOrPage |
                            Arm64KernelWxTraits::kAttrNormal | Arm64KernelWxTraits::kShInner |
                            Arm64KernelWxTraits::kAf | Arm64KernelWxTraits::kApEl0Bit;
    arm64_tlbi_vmalle1();

    WxProbeTrap st{};
    arm64_wx_probe_exec(va, &st);

    g_kern_l3[l2_i][l3_i] = saved_l3;
    g_kern_l2[l2_i] = saved_l2;
    arm64_tlbi_vmalle1();

    if (!is_el1_exec_perm_fault(st, va)) return false;
    // Re-verify entire page table after restoring probe PTE
    if (!verify_kernel_wx_tables<Arm64KernelWxTraits>(make_arm64_wx_layout(), g_kern_l2, g_kern_l3)) {
      return false;
    }
  }
  return true;
}

}  // namespace

extern "C" {
uint64_t arm64_secondary_sp[quark::arch::kSmpMaxCpus];
void arm64_secondary_entry();
__attribute__((section(".bss.ro_after_init"))) uint64_t arm64_kernel_ttbr0;
WxProbeTrap* arm64_wx_probe_ptr = nullptr;
#ifdef QUARK_INIT_ELF_EMBEDDED
extern const uint8_t quark_init_elf_start[];
extern const uint8_t quark_init_elf_end[];
extern const uint8_t quark_bootfs_start[];
extern const uint8_t quark_bootfs_end[];
#endif
}

extern "C" [[noreturn]] void arm64_el1_panic(uint64_t esr, uint64_t elr, uint64_t far) {
  arch_console_write("QUARK-ARM64 EL1 UNEXPECTED EXCEPTION ESR=");
  write_hex64(esr);
  arch_console_write(" ELR=");
  write_hex64(elr);
  arch_console_write(" FAR=");
  write_hex64(far);
  arch_console_write("\nQBENCH FAIL el1 exception\n");
  arch_poweroff(2);
}

namespace {

// Kernel-side failure: the legacy line (CTest FAIL regex) plus the crossbench `QBENCH FAIL`.
[[noreturn]] void boot_fail(const char* legacy_line, const char* reason, u8 code) noexcept {
  arch_console_write(legacy_line);
  arch_console_write("QBENCH FAIL ");
  arch_console_write(reason);
  arch_console_write("\n");
  arch_poweroff(code);
}

void print_qbench_banner() noexcept {
  arch_console_write("QBENCH KERNEL cpp COMMIT " QUARK_GIT_COMMIT " OPT " QUARK_OPT_PROFILE
                     " FRAMES ");
  write_dec(kMaxFrames);
  arch_console_write(" CNTFRQ ");
  write_dec(arm64_cntfrq());
  arch_console_write("\nQBENCH CAPACITY DOMAINS ");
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

namespace {

constinit Kernel* g_kernel = nullptr;
// What a CPU runs from while in user mode: the thread's own frame may be reused meanwhile.
alignas(16) constinit Arm64TrapFrame g_cpu_frames[quark::arch::kSmpMaxCpus]{};

// Every CPU's loop. Entered, and re-entering the core, with `g_smp.lock` held.
[[noreturn]] void arm64_run(Kernel& k, u32 cpu, Exit cur_exit) noexcept {
  const CpuId me = *CpuId::from_index(static_cast<u16>(cpu));
  const u32 bit = 1u << cpu;
  BareMetalConsole console{};
  for (;;) {
    if (const auto* halt = cur_exit.get_if<ExitHalt>()) {
      const bool invariants_ok = k.check_invariants().has_value();
      u8 rc = 1;
#if defined(QUARK_CUSTOM_USER_BLOB) || defined(QUARK_INIT_ELF_EMBEDDED)
      // A custom user blob or K8 ELF root task: halt code and invariants are the verdict.
      rc = (halt->code == 0 && invariants_ok) ? 0 : 1;
#else
      // The built-in smoke program: it must also have hit every mark and both timer paths.
      if (halt->code == 0 && g_hw.mark_mask == 0x1Fu &&
          g_hw.el0_timer_irqs >= 1u && g_hw.idle_timer_irqs >= 1u && invariants_ok) {
        console.console_write("QUARK-ARM64 EL0 OK\n");
        rc = boot_smoke(console);
      } else {
        console.console_write("QUARK-ARM64 EL0 FAIL (halt code=");
        write_hex64(halt->code);
        console.console_write(")\nQBENCH FAIL smoke verdict\n");
      }
#endif
      console.console_write("QBENCH EXIT ");
      write_hex16(halt->code);
      console.console_write(invariants_ok ? " INVARIANTS OK\n" : " INVARIANTS FAIL\n");
      console.poweroff(rc);  // the lock stays held: the other CPUs print nothing more
      for (;;) {
      }
    }
    if (cur_exit.holds<ExitIdle>()) {
      if (!g_hw.timer_armed[cpu] && !g_hw.has_active_lines()) {
        // Only an IPI can wake this CPU; if that is true of all of them, nothing ever will.
        g_smp.idle_wait |= bit;
        if (g_smp.all_asleep_for_good()) {
          boot_fail("QUARK-ARM64 EL0 FAIL (idle no timer)\n", "idle with no timer armed", 1);
        }
      }
      for (;;) {
        g_smp.lock.unlock();
        arm64_wfi();
        const u32 iar = gic_ack();
        const u32 intid = iar & 0x3FFu;
        g_smp.lock.lock();
        if (intid == kPpiVtimer) {
          arm64_timer_disable();
          g_hw.timer_armed[cpu] = false;
          ++g_hw.idle_timer_irqs;
          gic_eoi(iar);
          g_smp.idle_wait &= ~bit;
          cur_exit = k.entry(g_hw, me, EntryTimer{});
          break;
        }
        if (intid == kSgiIpi) {
          g_smp.ipi_pending &= ~bit;
          gic_eoi(iar);
          g_smp.idle_wait &= ~bit;
          cur_exit = k.entry(g_hw, me, EntryCrossCpu{});
          break;
        }
        if (auto lidx = g_hw.find_line_by_intid(intid)) {
          ++g_hw.line_irqs;
          g_smp.idle_wait &= ~bit;
          cur_exit = k.entry(g_hw, me, EntryLine{*lidx});
          gic_eoi(iar);
          break;
        }
        if (intid < 1020u) gic_eoi(iar);
      }
      continue;
    }

    const auto* run = cur_exit.get_if<ExitRun>();
    if (run == nullptr) {
      boot_fail("QUARK-ARM64 EL0 FAIL (exit)\n", "unexpected exit", 1);
    }

    const GenId<ThreadTag> tid = run->thread;
    const SlotIdx<ThreadTag> tidx = tid.idx;
    const auto* trec = k.arenas().threads.get_idx(tidx);
    if (trec == nullptr) {
      boot_fail("QUARK-ARM64 EL0 FAIL (thread)\n", "no thread record", 1);
    }
    const SlotIdx<DomainTag> space = trec->domain.idx;
    auto ttbr0 = g_hw.ttbr0_for(space);
    if (!ttbr0) {
      boot_fail("QUARK-ARM64 EL0 FAIL (no ttbr0)\n", "no ttbr0", 1);
    }
    Arm64TrapFrame& shared = g_hw.trap_frames[tidx.index()];

    if (g_hw.completion_pending[tidx.index()]) {
      if (auto comp = k.last_completion(tid)) {
        shared.x[0] = static_cast<u64>(comp->status);
        shared.x[1] = comp->r0;
        shared.x[2] = comp->r1;
        shared.x[3] = comp->r2;
      }
      g_hw.completion_pending[tidx.index()] = false;
    }

    if (arm64_kernel_ttbr0 == 0u) {
      boot_fail("QUARK-ARM64 EL0 FAIL (kernel ttbr0 unset)\n", "kernel ttbr0 unset", 1);
    }
    Arm64TrapFrame& frame = g_cpu_frames[cpu];
    frame = shared;
    g_hw.tls_written[tidx.index()] = false;
    __atomic_store_n(&g_smp.user_space[cpu], static_cast<u32>(space.index()) + 1u, __ATOMIC_RELEASE);
    g_smp.lock.unlock();

    Arm64TrapResult tr{};
    arm64_enter_el0(&frame, *ttbr0, &tr);  // returns on the kernel's TTBR0

    __atomic_store_n(&g_smp.user_space[cpu], 0u, __ATOMIC_RELEASE);
    const u32 iar = tr.kind == 1u ? gic_ack() : 0u;
    g_smp.lock.lock();

    // A thread destroyed while it ran has no frame to return to; its slot may be another's.
    const bool alive = k.arenas().threads.get(tid).has_value();
    if (alive) {
      Arm64TrapFrame& dst = g_hw.trap_frames[tidx.index()];
      if (g_hw.tls_written[tidx.index()]) {
        frame.tpidr_el0 = dst.tpidr_el0;
        frame.tpidrro_el0 = dst.tpidrro_el0;
      }
      dst = frame;
    }

    if (tr.kind == 1u) {  // EL0 IRQ
      const u32 intid = iar & 0x3FFu;
      if (intid == kPpiVtimer) {
        arm64_timer_disable();
        g_hw.timer_armed[cpu] = false;
        ++g_hw.el0_timer_irqs;
        gic_eoi(iar);
        cur_exit = k.entry(g_hw, me, EntryTimer{});
      } else if (intid == kSgiIpi) {
        g_smp.ipi_pending &= ~bit;
        gic_eoi(iar);
        cur_exit = k.entry(g_hw, me, EntryCrossCpu{});
      } else if (auto lidx = g_hw.find_line_by_intid(intid)) {
        ++g_hw.line_irqs;
        cur_exit = k.entry(g_hw, me, EntryLine{*lidx});
        gic_eoi(iar);
      } else {
        if (intid < 1020u) gic_eoi(iar);
      }
      continue;
    }
    if (tr.kind == 2u) {  // EL0 FIQ (masked in SPSR.F; unexpected)
      arm64_el1_panic(tr.esr, frame.elr_el1, tr.far);
    }

    Entry ev = EntryTimer{};
    if (tr.kind == 0u) {
      const u64 ec = (tr.esr >> 26u) & 0x3Fu;
      if (ec == quark::arch::kArm64EcSvc64) {  // SVC from AArch64 EL0 (ELR = next insn)
        const auto sc = quark::arch::decode_arm64_svc(tr.esr, frame.x[16]);
        if (sc.is_syscall) {  // svc #0x510, number in x16
          ev = EntrySyscall{
              sc.number,
              {frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5]},
          };
          if (alive) g_hw.completion_pending[tidx.index()] = true;
        } else {  // Any other SVC immediate -> ForeignTrap (code = ESR, pc = the svc)
          ev = EntryFault{FaultInfo{FaultClass::ForeignTrap, 0u, 0u,
                                    frame.elr_el1 - quark::arch::kArm64SvcBytes, tr.esr}};
        }
      } else {
        ev = EntryFault{decode_el0_sync_fault(tr.esr, tr.far, frame.elr_el1)};
      }
    } else {  // kind == 3: EL0 SError (asynchronous; attributed to interrupted thread for now)
      ev = EntryFault{FaultInfo{FaultClass::ForeignTrap, 0u, 0u, frame.elr_el1, tr.esr}};
    }
    cur_exit = k.entry(g_hw, me, ev);
  }
}

// PSCI CPU_ON (SMC64) over HVC, as SYSTEM_OFF is called. 0 is success.
i64 psci_cpu_on(u64 mpidr, u64 entry, u64 context) noexcept {
  register u64 x0 __asm__("x0") = 0xC400'0003ull;
  register u64 x1 __asm__("x1") = mpidr;
  register u64 x2 __asm__("x2") = entry;
  register u64 x3 __asm__("x3") = context;
  __asm__ volatile("hvc #0"
                   : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                   :
                   : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                     "x16", "x17", "memory");
  return static_cast<i64>(x0);
}

// Starts CPUs 1.. in turn until PSCI knows no more. QEMU virt numbers them in affinity 0; a real
// board's MPIDRs would come from its device tree or MADT.
void start_secondaries(BareMetalConsole& console) noexcept {
  for (u32 cpu = 1; cpu < quark::arch::kSmpMaxCpus; ++cpu) {
    arm64_secondary_sp[cpu] =
        reinterpret_cast<u64>(g_cpu_stacks[cpu - 1u].stack) + kCpuStackBytes;
    __asm__ volatile("dsb sy" ::: "memory");
    if (psci_cpu_on(cpu, reinterpret_cast<u64>(arm64_secondary_entry), cpu) != 0) break;
    const u64 deadline = arm64_cntvct_ns() + 1'000'000'000ull;
    while (__atomic_load_n(&g_smp.checked_in, __ATOMIC_ACQUIRE) != cpu + 1u) {
      if (arm64_cntvct_ns() > deadline) break;
    }
    if (__atomic_load_n(&g_smp.checked_in, __ATOMIC_ACQUIRE) != cpu + 1u) break;
    g_smp.online = cpu + 1u;
  }
  if (g_smp.online > 1u) {
    console.console_write("QUARK-ARM64 SMP CPUS ");
    write_dec(g_smp.online);
    console.console_write("\n");
  }
}

}  // namespace

// `arm64_secondary_entry` (boot.S) lands here with the MMU on the boot tables.
extern "C" [[noreturn]] void kmain_secondary(u64 cpu) {
  arm64_switch_kernel_ttbr0_and_wxn(arm64_kernel_ttbr0);
  arm64_install_vectors();
  arm64_timer_disable();
  if (g_gic_v3) {
    if (!gicv3_cpu_init(static_cast<u32>(cpu))) {
      boot_fail("QUARK-ARM64 GIC INIT FAIL\n", "gic init", 2);
    }
  } else {
    gicv2_cpu_init();
  }
  __atomic_add_fetch(&g_smp.checked_in, 1u, __ATOMIC_RELEASE);
  while (__atomic_load_n(&g_smp.ready, __ATOMIC_ACQUIRE) == 0u) {
    __asm__ volatile("yield");
  }
  if (cpu >= g_smp.online) {  // checked in after the primary stopped waiting
    for (;;) arm64_wfi();
  }
  g_smp.lock.lock();
  const CpuId me = *CpuId::from_index(static_cast<u16>(cpu));
  const Exit first = g_kernel->entry(g_hw, me, EntryCrossCpu{});
  arm64_run(*g_kernel, static_cast<u32>(cpu), first);
}

extern "C" [[noreturn]] void kmain(uint64_t boot_arg) {
  BareMetalConsole console{};
  uint64_t dtb_pa = boot_arg;
  uint64_t acpi_rsdp_pa = 0u;
  [[maybe_unused]] bool from_uefi = false;
  if (const auto* uefi =
          try_parse_uefi_handoff(boot_arg, kArm64RamBase, kArm64RamBase + kWxDefaultRamBytes)) {
    console.console_write("QUARK-ARM64 UEFI HANDOFF OK dtb=");
    write_hex64(uefi->dtb_pa);
    console.console_write(" acpi=");
    write_hex64(uefi->acpi_rsdp_pa);
    console.console_write(" mmap=");
    write_dec(uefi->mmap_entries);
    console.console_write("\n");
    // After a handoff the firmware's word is final: no FDT means none, not a leftover in RAM.
    from_uefi = true;
    dtb_pa = (uefi->flags & kUefiFlagHasDtb) != 0u ? uefi->dtb_pa : 0u;
    acpi_rsdp_pa = (uefi->flags & kUefiFlagHasAcpi) != 0u ? uefi->acpi_rsdp_pa : 0u;
  }
  // If UEFI passed ACPI without an FDT, pack verified ACPI tables into kFdtCopyPa BEFORE W^X narrows RAM.
  usize acpi_bundle_bytes = 0u;
  if (from_uefi && dtb_pa == 0u && acpi_rsdp_pa != 0u) {
    acpi_bundle_bytes = pack_acpi_bundle(acpi_rsdp_pa, reinterpret_cast<u8*>(kFdtCopyPa),
                                         kAcpiBundleMaxBytes, kArm64RamBase,
                                         kArm64RamBase + 0x4000'0000ull);
  }
  (void)dtb_pa;
  (void)acpi_bundle_bytes;
  arm64_install_vectors();
  if (!init_and_verify_kernel_wx()) {
    boot_fail("QUARK-ARM64 KERNEL W^X FAIL\n", "kernel w^x", 2);
  }
  console.console_write("QUARK-ARM64 KERNEL W^X OK\n");
  if (!run_kernel_wx_probes()) {
    boot_fail("QUARK-ARM64 KERNEL W^X PROBE FAIL\n", "kernel w^x probe", 2);
  }
  console.console_write("QUARK-ARM64 KERNEL W^X PROBE OK\n");
  arm64_timer_disable();
  if (!gic_init()) {
    boot_fail("QUARK-ARM64 GIC INIT FAIL\n", "gic init", 2);
  }
  arm64_pci_init();
#ifdef QUARK_CAPACITY_M0
  {
    // Safe MMIO presence probe on 64-bit SMMU_STRTAB_BASE (+0x80) so plain `-machine virt`
    // (without `iommu=smmuv3`) does not panic on a Synchronous External Abort.
    WxProbeTrap smmu_probe{};
    arm64_wx_probe_read(kArm64SmmuBase + quark::arch::smmuv3::kRegStrtabBase, &smmu_probe);
    if (smmu_probe.fired == 0u &&
        g_hw.smmu.init(smmuv3::DirectSmmuMmio{kArm64SmmuBase},
                       reinterpret_cast<Arm64SmmuBacking*>(kM0IommuPa))) {
      console.console_write("QUARK-ARM64 SMMUv3 OK\n");
    }
  }
#endif
  print_qbench_banner();

#ifdef QUARK_CAPACITY_M0
  // Zero K1 m0 arena backing in RW+NX RAM above 0x4080'0000 before Kernel::boot
  {
    auto* p = reinterpret_cast<u64*>(kM0ArenasPa);
    const usize words = (sizeof(Arm64ArenaBacking) + 7u) / 8u;
    for (usize i = 0; i < words; ++i) p[i] = 0ull;
  }
#endif

  BootConfig cfg{};
  cfg.cap_chunks_per_domain = kCapSlotsPerDomain / kCapChunkSlots;
  cfg.user_va_limit = kArm64VaLimit;
#ifdef QUARK_INIT_ELF_EMBEDDED
  const Span<const u8> init_elf{quark_init_elf_start,
                                static_cast<usize>(quark_init_elf_end - quark_init_elf_start)};
  const Span<const u8> bootfs_img{quark_bootfs_start,
                                  static_cast<usize>(quark_bootfs_end - quark_bootfs_start)};
  auto entry_pc = parse_init_elf64_entry(init_elf, 183u /* EM_AARCH64 */);
  if (!entry_pc) {
    boot_fail("QUARK-ARM64 EL0 FAIL (bad init elf)\n", "bad init elf", 1);
  }
  cfg.init_pc = *UserPtr::from_raw(*entry_pc);
  cfg.init_sp = *UserPtr::from_raw(0x0001'7EF1'0000ull);  // 64 KiB EL0 stack below child stacks
  cfg.board_mmio0 = PhysRange::create(PhysAddr{0x0900'0000ull}, 0x1000ull);  // QEMU virt PL011 UART
  // Locate live QEMU virt FDT (passed in x0, at RAM base 0x4000_0000, or on a 1 MiB RAM boundary)
  // and expose a page-aligned read-only copy via board_mmio1.
  {
    auto try_fdt = [](u64 pa, u32& out_tsz) noexcept -> bool {
      const PaRange reserved[] = {
          {reinterpret_cast<u64>(__text_start), reinterpret_cast<u64>(__rw_end)},
#ifdef QUARK_CAPACITY_M0
          // Already zeroed for kernel use. The PT and frame pools are still untouched here.
          {kM0ArenasPa, kM0PtPoolPa},
          {kM0IommuPa, kM0IommuPa + 0x0020'0000ull},
#endif
      };
      const u64 ram_end = kArm64RamBase + kWxDefaultRamBytes;
      if (pa < kArm64RamBase || pa > ram_end || ram_end - pa < 64u) return false;
      const auto* dtb = reinterpret_cast<const u8*>(pa);
      const u32 magic = (static_cast<u32>(dtb[0]) << 24u) | (static_cast<u32>(dtb[1]) << 16u) |
                        (static_cast<u32>(dtb[2]) << 8u) | static_cast<u32>(dtb[3]);
      const u32 tsz = (static_cast<u32>(dtb[4]) << 24u) | (static_cast<u32>(dtb[5]) << 16u) |
                      (static_cast<u32>(dtb[6]) << 8u) | static_cast<u32>(dtb[7]);
      if (magic != 0xD00D'FEEDu || tsz < 40u) return false;
      if (!fdt_source_ok(pa, tsz, {kArm64RamBase, kArm64RamBase + kWxDefaultRamBytes}, reserved)) {
        return false;
      }
      out_tsz = tsz;
      return true;
    };
    u64 found_pa = 0u;
    u32 found_tsz = 0u;
    if (try_fdt(dtb_pa, found_tsz)) {
      found_pa = dtb_pa;
    } else if (!from_uefi && try_fdt(kArm64RamBase, found_tsz)) {
      found_pa = kArm64RamBase;
    } else if (!from_uefi) {
      for (u64 cand = kArm64RamBase + 0x10'0000ull; cand < kArm64RamBase + kWxDefaultRamBytes;
           cand += 0x10'0000ull) {
        if (cand >= reinterpret_cast<u64>(__text_start) && cand < reinterpret_cast<u64>(__rw_end)) {
          continue;
        }
        if (try_fdt(cand, found_tsz)) {
          found_pa = cand;
          break;
        }
      }
    }
    if (found_pa != 0u) {
      const u64 aligned = (static_cast<u64>(found_tsz) + 4095ull) & ~4095ull;
      copy_fdt(reinterpret_cast<u8*>(kFdtCopyPa), reinterpret_cast<const u8*>(found_pa), found_tsz);
      cfg.board_mmio1 = PhysRange::create(PhysAddr{kFdtCopyPa}, aligned);
      cfg.board_mmio1_read_only = true;
    } else if (acpi_bundle_bytes >= 4096u) {
      cfg.board_mmio1 = PhysRange::create(PhysAddr{kFdtCopyPa}, acpi_bundle_bytes);
      cfg.board_mmio1_read_only = true;
    }
  }
  cfg.pci_mmio0 = PhysRange::create(PhysAddr{kArm64PciMmioBase}, kArm64PciMmioSize);
  cfg.pci_wire_range = WireRange{32u, 127u};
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
                                                  arm64_user_smoke_start, arm64_user_smoke_end);
#endif
    if (!mapped_ok || !k.check_invariants().has_value()) {
      boot_fail("QUARK-ARM64 EL0 FAIL (init map)\n", "init map", 1);
    }

    g_kernel = &k;
    __atomic_store_n(&g_smp.ready, 1u, __ATOMIC_RELEASE);
    g_smp.lock.lock();
    arm64_run(k, 0u, ExitRun{booted->handles.root_thread});
  } else {
    boot_fail("QUARK-ARM64 EL0 FAIL (boot)\n", "kernel boot", 1);
  }
}

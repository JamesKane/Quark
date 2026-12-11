// SPDX-License-Identifier: BSD-2-Clause
#include "arch_hw.h"
#include "smp.hpp"

#include <stddef.h>
#include <stdint.h>

import quark.std;
import quark.abi;
import quark.core;

#include "acpi_bundle.hpp"
#include "bare_metal_arenas.hpp"
#include "bare_metal_runtime.hpp"
#include "kernel_wx.hpp"
#include "pci_ecam.hpp"
#include "vtd.hpp"
#include "syscall_abi.hpp"
#include "uefi_handoff.hpp"

static_assert(quark::core::HardeningKnobs::is_hardened(),
              "bench-no-* hardening knobs must stay off in the amd64 image");

namespace {

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;
using namespace quark::arch;

// Tie C++ struct layout strictly to arch/amd64/vectors.S offsets
static_assert(offsetof(Amd64TrapFrame, rax) == 0);
static_assert(offsetof(Amd64TrapFrame, rdi) == 40);
static_assert(offsetof(Amd64TrapFrame, r10) == 72);
static_assert(offsetof(Amd64TrapFrame, r15) == 112);
static_assert(offsetof(Amd64TrapFrame, rip) == 120);
static_assert(offsetof(Amd64TrapFrame, rsp) == 128);
static_assert(offsetof(Amd64TrapFrame, rflags) == 136);
static_assert(offsetof(Amd64TrapFrame, fs_base) == 144);
static_assert(offsetof(Amd64TrapFrame, gs_base) == 152);
static_assert(offsetof(Amd64TrapFrame, fp) == 160);
static_assert(sizeof(Amd64FpState) == 512);
static_assert(offsetof(Amd64TrapResult, kind) == 0);
static_assert(offsetof(Amd64TrapResult, vec) == 8);
static_assert(offsetof(Amd64TrapResult, err) == 16);
static_assert(offsetof(Amd64TrapResult, cr2) == 24);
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
constexpr usize kMaxHwObjects = 30;   // Vectors 33..62 (fits IDT 33..63 device IRQ range)
constexpr usize kMaxWaitSets = 32;
constexpr usize kMaxFrames = 16384;   // 64 MiB user physical RAM pool
constexpr usize kMaxPtPages = 1024;   // 4 MiB Ring 3 page-table pool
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
constexpr usize kMaxPtPages = 64;
#endif
constexpr u64 kPageSize = 4096ull;
constexpr u64 kAmd64VaLimit = kUserVaLimit;  // 2^47 (lower canonical half of 4-level paging)
// User RFLAGS: IF=1 (bit 9) | reserved1 (bit 1); user arithmetic mask = CF|PF|AF|ZF|SF|OF (no TF/DF!)
constexpr u64 kUserRflagsBase = 0x202ull;
constexpr u64 kUserRflagsMask = 0x08D5ull;

// Kernel-reserved PDPT[0] slots inside PML4[0]: RAM (0..1 GiB) and LAPIC MMIO (3..4 GiB)
constexpr usize kReservedPdptRam = 0u;
constexpr usize kReservedPdptMmio = 3u;
constexpr bool is_reserved_kernel_pdpt(usize i4, usize i3) noexcept {
  return i4 == 0u && (i3 == kReservedPdptRam || i3 == kReservedPdptMmio);
}

// Local APIC MMIO registers (identity-mapped at 0xFEE0_0000 in boot_pd_mmio[503], U=0, NX)
constexpr u64 kLapicBase = 0xFEE0'0000ull;
constexpr u32 kLapicEoi = 0x0B0u;
constexpr u32 kLapicSvr = 0x0F0u;
constexpr u32 kLapicLvtTimer = 0x320u;
constexpr u32 kLapicInitCnt = 0x380u;
constexpr u32 kLapicCurCnt = 0x390u;
constexpr u32 kLapicDivCfg = 0x3E0u;
constexpr u32 kTimerVec = 32u;
constexpr u32 kDeviceVecBase = 33u;
constexpr u64 kIoapicBase = 0xFEC0'0000ull;  // Mapped in boot_pd_mmio[502], U=0, NX
[[maybe_unused]] constexpr u64 kAmd64PciMmioBase = 0x8000'0000ull;
[[maybe_unused]] constexpr u64 kAmd64PciMmioSize = 0x7EC0'0000ull;  // 0x8000'0000..0xFEBF'FFFF (below IOAPIC)

inline volatile u32* lapic_reg(u32 off) noexcept {
  return reinterpret_cast<volatile u32*>(kLapicBase + off);
}

inline u32 ioapic_read(u32 reg) noexcept {
  *reinterpret_cast<volatile u32*>(kIoapicBase + 0x00u) = reg;
  return *reinterpret_cast<const volatile u32*>(kIoapicBase + 0x10u);
}

inline void ioapic_write(u32 reg, u32 val) noexcept {
  *reinterpret_cast<volatile u32*>(kIoapicBase + 0x00u) = reg;
  *reinterpret_cast<volatile u32*>(kIoapicBase + 0x10u) = val;
}

inline void ioapic_set_mask(u16 gsi, bool masked) noexcept {
  if (gsi >= 24u) return;
  const u32 reg = 0x10u + static_cast<u32>(gsi) * 2u;
  u32 lo = ioapic_read(reg);
  if (masked) {
    lo |= (1u << 16u);
  } else {
    lo &= ~(1u << 16u);
  }
  ioapic_write(reg, lo);
}

inline void ioapic_route(u16 gsi, u32 vec, TriggerMode trigger) noexcept {
  if (gsi >= 24u || vec < kDeviceVecBase || vec > 63u) return;
  const u32 reg_lo = 0x10u + static_cast<u32>(gsi) * 2u;
  const u32 reg_hi = reg_lo + 1u;
  u32 lo = vec & 0xFFu;
  if (trigger == TriggerMode::Level) {
    lo |= (1u << 13u) | (1u << 15u);  // Active-low, level-triggered (PCI INTx)
  }
  ioapic_write(reg_hi, 0u);  // Physical destination: BSP APIC ID 0
  ioapic_write(reg_lo, lo);  // Unmasked
}

inline void outb(u16 port, u8 val) noexcept {
  asm volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

inline void outw(u16 port, u16 val) noexcept {
  asm volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}

inline void outl(u16 port, u32 val) noexcept {
  asm volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}

inline u8 inb(u16 port) noexcept {
  u8 val = 0;
  asm volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
  return val;
}

inline u16 inw(u16 port) noexcept {
  u16 val = 0;
  asm volatile("inw %1, %0" : "=a"(val) : "Nd"(port));
  return val;
}

inline u32 inl(u16 port) noexcept {
  u32 val = 0;
  asm volatile("inl %1, %0" : "=a"(val) : "Nd"(port));
  return val;
}

// Remap legacy 8259 PIC to vectors 0xE0..0xEF and mask all IRQs so only LAPIC delivers vector 32
void pic8259_disable() noexcept {
  outb(0x20u, 0x11u);
  outb(0xA0u, 0x11u);
  outb(0x21u, 0xE0u);
  outb(0xA1u, 0xE8u);
  outb(0x21u, 0x04u);
  outb(0xA1u, 0x02u);
  outb(0x21u, 0x01u);
  outb(0xA1u, 0x01u);
  outb(0x21u, 0xFFu);
  outb(0xA1u, 0xFFu);
}

void lapic_timer_disable() noexcept {
  *lapic_reg(kLapicLvtTimer) = (1u << 16u) | kTimerVec;  // Masked
  *lapic_reg(kLapicInitCnt) = 0u;
}

void lapic_eoi() noexcept { *lapic_reg(kLapicEoi) = 0u; }

struct ClockCalibration {
  u64 boot_tsc{0};
  u64 tsc_per_ms{1'000'000ull};
  u64 lapic_per_ms{100'000ull};
};

// Enable LAPIC and calibrate TSC + LAPIC timer against PIT Channel 2 (1.193182 MHz) over 2 ms.
ClockCalibration lapic_init_and_calibrate() noexcept {
  pic8259_disable();
  *lapic_reg(kLapicSvr) = 0x1FFu;  // APIC enable + spurious vector 0xFF
  *lapic_reg(kLapicDivCfg) = 0x03u;  // Divide by 16
  lapic_timer_disable();

  // Gate PIT Channel 2 for 2 ms (2386 ticks at 1,193,182 Hz)
  constexpr u16 kPit2Ms = 2386u;
  u8 p61 = inb(0x61u);
  outb(0x61u, static_cast<u8>((p61 & 0xFCu) | 0x01u));  // Enable gate, speaker off
  outb(0x43u, 0xB0u);                                    // Ch2, lobyte/hibyte, mode 0
  outb(0x42u, static_cast<u8>(kPit2Ms & 0xFFu));
  outb(0x42u, static_cast<u8>(kPit2Ms >> 8u));

  const u64 t0 = amd64_rdtsc();
  *lapic_reg(kLapicInitCnt) = 0xFFFF'FFFFu;
  while ((inb(0x61u) & 0x20u) == 0u) {
  }
  const u32 cur = *lapic_reg(kLapicCurCnt);
  const u64 t1 = amd64_rdtsc();
  lapic_timer_disable();

  const u64 tsc_delta = (t1 > t0) ? (t1 - t0) : 2'000'000ull;
  const u64 lapic_delta = (0xFFFF'FFFFu - cur);
  ClockCalibration cal{};
  cal.boot_tsc = t1;
  cal.tsc_per_ms = (tsc_delta >= 2000u) ? (tsc_delta / 2u) : 1'000'000ull;
  cal.lapic_per_ms = (lapic_delta >= 200u) ? (lapic_delta / 2u) : 100'000ull;
  return cal;
}

FaultInfo decode_ring3_exception(u64 vec, u64 err, u64 cr2, u64 rip) noexcept {
  switch (vec) {
    case 14u: {  // #PF: bit 4 = I/D (exec), bit 1 = W/R (write), else read
      const u32 acc = ((err & 0x10u) != 0u) ? 4u : (((err & 0x02u) != 0u) ? 2u : 1u);
      return FaultInfo{FaultClass::MemoryAccess, acc, cr2, rip, err};
    }
    case 1u:  // #DB
    case 3u:  // #BP
      return FaultInfo{FaultClass::Breakpoint, 0u, 0u, rip, vec};
    case 0u:   // #DE
    case 16u:  // #MF
    case 19u:  // #XM
      return FaultInfo{FaultClass::Arithmetic, 0u, 0u, rip, vec};
    case 17u:  // #AC
      return FaultInfo{FaultClass::MemoryAccess, 0u, 0u, rip, err};
    default:  // #UD (6), #GP (13), etc.
      return FaultInfo{FaultClass::IllegalInstruction, 0u, 0u, rip, (vec << 32u) | (err & 0xFFFF'FFFFu)};
  }
}

using Amd64ArenaBacking = quark::arch::BareMetalArenaBacking<
    kMaxDomains, kMaxThreads, kMaxMemories, kMaxPageChunks, kMaxRegions, kMaxMappings,
    kMaxCapChunks, kMaxCapDirs, kMaxFrames, kMaxEndpoints, kMaxSignals, kMaxScheds, kMaxSuspends,
    kMaxHwObjects, kMaxWaitSets>;

// Dedicated window for the read-only ACPI bundle copy (both profiles leave this RAM unused).
constexpr u64 kAcpiCopyPa = 0x0560'0000ull;
static_assert(kAcpiCopyPa + quark::arch::kAcpiBundleMaxBytes <= kWxDefaultRamBytes);

#ifdef QUARK_CAPACITY_M0
// K1 m0 profile: place large arenas, PT pool, and 64 MiB frame pool in RW+NX RAM above the 8 MiB
// fine-grained kernel W^X window (0x0080'0000..0x0800'0000, mapped by build_kernel_wx_tables).
constexpr u64 kM0ArenasPa = 0x0080'0000ull;    // 8 MiB arena backing
constexpr u64 kM0PtPoolPa = 0x0100'0000ull;    // 4 MiB page-table pool
constexpr u64 kM0PhysPoolPa = 0x0140'0000ull;  // 64 MiB user physical frames
constexpr u64 kM0IommuPa = 0x0540'0000ull;     // 2 MiB VT-d tables & SLPT pool
constexpr u64 kAmd64VtdBase = 0xFED9'0000ull;  // QEMU q35 Intel VT-d DMAR (in boot_pd_mmio[502])
using Amd64VtdBacking = quark::arch::vtd::VtdBacking<kMaxHwObjects, 256u>;
using Amd64VtdDriver = quark::arch::vtd::VtdDriver<kMaxHwObjects, 256u>;
static_assert(sizeof(Amd64ArenaBacking) <= 0x0080'0000ull, "m0 arenas exceed 8 MiB window");
static_assert(kMaxPtPages * kPageSize <= 0x0040'0000ull, "m0 PT pool exceeds 4 MiB window");
static_assert(sizeof(Amd64VtdBacking) <= 0x0020'0000ull, "m0 VT-d backing exceeds 2 MiB window");
static_assert(kM0IommuPa + sizeof(Amd64VtdBacking) <= kWxDefaultRamBytes,
              "m0 VT-d backing exceeds 128 MiB QEMU RAM");

inline Amd64ArenaBacking& arenas_backing() noexcept {
  return *reinterpret_cast<Amd64ArenaBacking*>(kM0ArenasPa);
}
inline u64 phys_pool_base() noexcept { return kM0PhysPoolPa; }
inline u64 phys_pool_bytes() noexcept { return static_cast<u64>(kMaxFrames) * kPageSize; }
inline u64* pt_pool_page(usize idx) noexcept {
  return reinterpret_cast<u64*>(kM0PtPoolPa + static_cast<u64>(idx) * kPageSize);
}
inline u64 pt_pool_base() noexcept { return kM0PtPoolPa; }
#else
// Static .bss backing for kernel arenas, frame pool & page-table pool
constinit Amd64ArenaBacking g_arenas{};
alignas(4096) u8 g_phys_pool[kMaxFrames * kPageSize]{};
alignas(4096) u64 g_pt_pool[kMaxPtPages][512]{};

inline Amd64ArenaBacking& arenas_backing() noexcept { return g_arenas; }
inline u64 phys_pool_base() noexcept { return reinterpret_cast<u64>(g_phys_pool); }
inline u64 phys_pool_bytes() noexcept { return sizeof(g_phys_pool); }
inline u64* pt_pool_page(usize idx) noexcept { return g_pt_pool[idx]; }
inline u64 pt_pool_base() noexcept { return reinterpret_cast<u64>(g_pt_pool); }
#endif

alignas(4096) u8 g_boot_scratch_page[kPageSize]{};

// Strict W^X 4-level kernel page tables (first 8 MiB at 4 KiB granularity + 2 MiB RW+NX up to 128 MiB)
alignas(4096) u64 g_kern_pml4[512]{};
alignas(4096) u64 g_kern_pdpt[512]{};
alignas(4096) u64 g_kern_pd[512]{};
alignas(4096) u64 g_kern_pt[kWxFine2mCount][512]{};

// Hardware W^X fault probe targets (.rodata and .data containing valid `ret`)
const u64 g_wx_rodata_probe = 0x5155'4152'4B57'5833ull;
u8 g_wx_data_exec_probe = 0xC3u;  // x86-64 `ret` instruction in .data

constinit quark::arch::SmpState g_smp{};
constinit u32 g_apic_id[quark::arch::kSmpMaxCpus]{};
constexpr u32 kIpiVec = 240u;
constexpr u32 kLapicId = 0x020u;
constexpr u32 kLapicIcrLo = 0x300u;
constexpr u32 kLapicIcrHi = 0x310u;

void icr_write(u32 dest_apic_id, u32 low) noexcept {
  *lapic_reg(kLapicIcrHi) = dest_apic_id << 24u;
  *lapic_reg(kLapicIcrLo) = low;
  while ((*lapic_reg(kLapicIcrLo) & (1u << 12u)) != 0u) {  // delivery pending
  }
}

u32 this_cpu() noexcept {
  const u32 id = *lapic_reg(kLapicId) >> 24u;
  for (u32 c = 0; c < quark::arch::kSmpMaxCpus; ++c) {
    if (g_apic_id[c] == id) return c;
  }
  return 0u;
}

void send_ipi(u32 cpu) noexcept {
  __asm__ volatile("mfence" ::: "memory");
  icr_write(g_apic_id[cpu], (1u << 14u) | kIpiVec);  // fixed, assert
}

void answer_shootdown() noexcept {
  g_smp.answer_shootdown(this_cpu(), amd64_flush_tlb);
}

// Reloading CR3 and `invlpg` reach only this CPU. User translations die with every kernel entry,
// so this waits for the CPUs in Ring 3 to come out.
void shootdown_others() noexcept {
  if (g_smp.online > 1u) g_smp.shootdown(this_cpu(), send_ipi);
}

void kernel_lock() noexcept { g_smp.lock.lock(answer_shootdown); }

// ---------------------------------------------------------------------------
// Real x86-64 HwDevice (4-level 4 KiB paging, Ring 3 TrapFrames+FXSAVE, LAPIC)
// ---------------------------------------------------------------------------
struct Amd64Hw {
  static constexpr u64 kPteP = 1ull << 0u;
  static constexpr u64 kPteW = 1ull << 1u;
  static constexpr u64 kPteU = 1ull << 2u;
  static constexpr u64 kPtePwt = 1ull << 3u;
  static constexpr u64 kPtePcd = 1ull << 4u;
  static constexpr u64 kPteA = 1ull << 5u;
  static constexpr u64 kPteD = 1ull << 6u;
  static constexpr u64 kPtePs = 1ull << 7u;
  static constexpr u64 kPteSwDevice = 1ull << 9u;  // Avail bit 9 marks Device pages
  static constexpr u64 kPteNx = 1ull << 63u;
  static constexpr u64 kPteAddrMask = 0x000F'FFFF'FFFF'F000ull;

  static constexpr usize kGeneralStateBytes = offsetof(Amd64TrapFrame, fp);
  static constexpr usize kFloatStateBytes = sizeof(Amd64FpState);

  Array<bool, kMaxPtPages> pt_used{};
  Array<u64*, kMaxDomains> domain_pml4{};
  Array<Amd64TrapFrame, kMaxThreads> trap_frames{};
  Array<bool, kMaxThreads> completion_pending{};
  Array<bool, kMaxHwObjects> line_active{};
  Array<bool, kMaxHwObjects> line_is_wire{};
  Array<u16, kMaxHwObjects> line_gsi{};
  Array<u32, kMaxHwObjects> line_vec{};
#ifdef QUARK_CAPACITY_M0
  Amd64VtdDriver vtd{};
#endif
  u64 boot_tsc{0};
  u64 tsc_per_ms{0};
  u64 lapic_per_ms{0};
  u64 next_epoch{0};
  u32 ring3_timer_irqs{0};
  u32 idle_timer_irqs{0};
  u32 line_irqs{0};
  u32 mark_mask{0};
  bool timer_armed[quark::arch::kSmpMaxCpus]{};
  Array<bool, kMaxThreads> tls_written{};

  bool has_active_lines() const noexcept {
    for (usize i = 0; i < kMaxHwObjects; ++i) {
      if (line_active[i]) return true;
    }
    return false;
  }

  Optional<SlotIdx<LineTag>> find_line_by_vec(u32 vec) const noexcept {
    for (usize i = 0; i < kMaxHwObjects; ++i) {
      if (line_active[i] && line_vec[i] == vec) {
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
    const u64 base = (pa & kPteAddrMask) | kPteP | kPteA;
    switch (prot) {
      case PageProt::None:
        // U=0, W=0, NX=1: Ring 3 faults on any R/W/X; protect() preserves PA.
        return base | kPteNx;
      case PageProt::ReadOnly:
        return base | kPteU | kPteNx;
      case PageProt::ReadWrite:
        return base | kPteU | kPteW | kPteD | kPteNx;
      case PageProt::ReadExec:
        return base | kPteU;
    }
    return base | kPteNx;
  }

  static u64 pte_for_device(u64 pa, DeviceAccess access) noexcept {
    const u64 base = (pa & kPteAddrMask) | kPteP | kPteU | kPtePwt | kPtePcd | kPteA |
                     kPteSwDevice | kPteNx;
    return (access == DeviceAccess::ReadWrite) ? (base | kPteW | kPteD) : base;
  }

  u64* walk_or_create_pt(SlotIdx<DomainTag> space, Va va, bool create) noexcept {
    if (space.index() >= kMaxDomains || va.raw >= kAmd64VaLimit) return nullptr;
    u64* pml4 = domain_pml4[space.index()];
    if (pml4 == nullptr) return nullptr;
    const usize i4 = static_cast<usize>((va.raw >> 39u) & 0x1FFu);
    const usize i3 = static_cast<usize>((va.raw >> 30u) & 0x1FFu);
    const usize i2 = static_cast<usize>((va.raw >> 21u) & 0x1FFu);
    const usize i1 = static_cast<usize>((va.raw >> 12u) & 0x1FFu);
    // Refuse user walks into kernel RAM or LAPIC MMIO
    if (is_reserved_kernel_pdpt(i4, i3)) return nullptr;

    u64* alloc_pdpt = nullptr;
    u64* alloc_pd = nullptr;
    u64* alloc_pt_page = nullptr;
    auto rollback_pts = [&]() noexcept {
      if (alloc_pt_page != nullptr) {
        if (alloc_pd != nullptr) alloc_pd[i2] = 0ull;
        free_pt(alloc_pt_page);
      }
      if (alloc_pd != nullptr) {
        if (alloc_pdpt != nullptr) alloc_pdpt[i3] = 0ull;
        free_pt(alloc_pd);
      }
      if (alloc_pdpt != nullptr) {
        pml4[i4] = 0ull;
        free_pt(alloc_pdpt);
      }
    };

    u64* pdpt = nullptr;
    if ((pml4[i4] & kPteP) != 0u) {
      if ((pml4[i4] & kPtePs) != 0u) return nullptr;
      pdpt = reinterpret_cast<u64*>(pml4[i4] & kPteAddrMask);
    } else if (create) {
      pdpt = alloc_pt();
      if (pdpt == nullptr) return nullptr;
      alloc_pdpt = pdpt;
      pml4[i4] = (reinterpret_cast<u64>(pdpt) & kPteAddrMask) | kPteP | kPteW | kPteU;
    } else {
      return nullptr;
    }

    u64* pd = nullptr;
    if ((pdpt[i3] & kPteP) != 0u) {
      if ((pdpt[i3] & kPtePs) != 0u) { rollback_pts(); return nullptr; }
      pd = reinterpret_cast<u64*>(pdpt[i3] & kPteAddrMask);
    } else if (create) {
      pd = alloc_pt();
      if (pd == nullptr) { rollback_pts(); return nullptr; }
      alloc_pd = pd;
      pdpt[i3] = (reinterpret_cast<u64>(pd) & kPteAddrMask) | kPteP | kPteW | kPteU;
    } else {
      return nullptr;
    }

    u64* pt = nullptr;
    if ((pd[i2] & kPteP) != 0u) {
      if ((pd[i2] & kPtePs) != 0u) { rollback_pts(); return nullptr; }
      pt = reinterpret_cast<u64*>(pd[i2] & kPteAddrMask);
    } else if (create) {
      pt = alloc_pt();
      if (pt == nullptr) {
        if (alloc_pd == nullptr) pd[i2] = 0ull;
        if (alloc_pd != nullptr && alloc_pdpt == nullptr) pdpt[i3] = 0ull;
        rollback_pts();
        return nullptr;
      }
      alloc_pt_page = pt;
      pd[i2] = (reinterpret_cast<u64>(pt) & kPteAddrMask) | kPteP | kPteW | kPteU;
    } else {
      return nullptr;
    }
    return &pt[i1];
  }

  const u64* walk_pt_const(SlotIdx<DomainTag> space, u64 va) const noexcept {
    if (space.index() >= kMaxDomains || va >= kAmd64VaLimit) return nullptr;
    const u64* pml4 = domain_pml4[space.index()];
    if (pml4 == nullptr) return nullptr;
    const usize i4 = static_cast<usize>((va >> 39u) & 0x1FFu);
    const usize i3 = static_cast<usize>((va >> 30u) & 0x1FFu);
    const usize i2 = static_cast<usize>((va >> 21u) & 0x1FFu);
    const usize i1 = static_cast<usize>((va >> 12u) & 0x1FFu);
    if (is_reserved_kernel_pdpt(i4, i3)) return nullptr;
    if ((pml4[i4] & kPteP) == 0u || (pml4[i4] & kPtePs) != 0u) return nullptr;
    const auto* pdpt = reinterpret_cast<const u64*>(pml4[i4] & kPteAddrMask);
    if ((pdpt[i3] & kPteP) == 0u || (pdpt[i3] & kPtePs) != 0u) return nullptr;
    const auto* pd = reinterpret_cast<const u64*>(pdpt[i3] & kPteAddrMask);
    if ((pd[i2] & kPteP) == 0u || (pd[i2] & kPtePs) != 0u) return nullptr;
    const auto* pt = reinterpret_cast<const u64*>(pd[i2] & kPteAddrMask);
    return &pt[i1];
  }

  Optional<u64> cr3_for(SlotIdx<DomainTag> space) const noexcept {
    if (space.index() >= kMaxDomains || domain_pml4[space.index()] == nullptr) return nullopt;
    return reinterpret_cast<u64>(domain_pml4[space.index()]) & kPteAddrMask;
  }

  // -------------------------------------------------------------------------
  // HwDevice: Address spaces
  // -------------------------------------------------------------------------
  Expected<void, ResourceError> space_create(SlotIdx<DomainTag> space) noexcept {
    if (space.index() >= kMaxDomains) return Unexpected{ResourceError::ArenaExhausted};
    u64* pml4 = alloc_pt();
    if (pml4 == nullptr) return Unexpected{ResourceError::ArenaExhausted};
    u64* pdpt0 = alloc_pt();
    if (pdpt0 == nullptr) {
      free_pt(pml4);
      return Unexpected{ResourceError::ArenaExhausted};
    }
    // Share hardened W^X kernel RAM tree and LAPIC MMIO (U=0)
    pdpt0[kReservedPdptRam] = g_kern_pdpt[kReservedPdptRam];
    pdpt0[kReservedPdptMmio] = g_kern_pdpt[kReservedPdptMmio];
    pml4[0] = (reinterpret_cast<u64>(pdpt0) & kPteAddrMask) | kPteP | kPteW | kPteU;
    domain_pml4[space.index()] = pml4;
    return {};
  }

  FlushEpoch space_retire(SlotIdx<DomainTag> space) noexcept {
    shootdown_others();  // a CPU still in this space would walk the tables freed below
    if (space.index() < kMaxDomains && domain_pml4[space.index()] != nullptr) {
      u64* pml4 = domain_pml4[space.index()];
      for (usize i4 = 0; i4 < 256; ++i4) {
        if ((pml4[i4] & kPteP) == 0u || (pml4[i4] & kPtePs) != 0u) continue;
        auto* pdpt = reinterpret_cast<u64*>(pml4[i4] & kPteAddrMask);
        for (usize i3 = 0; i3 < 512; ++i3) {
          if (is_reserved_kernel_pdpt(i4, i3)) continue;  // Shared kernel PD / MMIO PD
          if ((pdpt[i3] & kPteP) == 0u || (pdpt[i3] & kPtePs) != 0u) continue;
          auto* pd = reinterpret_cast<u64*>(pdpt[i3] & kPteAddrMask);
          for (usize i2 = 0; i2 < 512; ++i2) {
            if ((pd[i2] & kPteP) == 0u || (pd[i2] & kPtePs) != 0u) continue;
            free_pt(reinterpret_cast<u64*>(pd[i2] & kPteAddrMask));
          }
          free_pt(pd);
        }
        free_pt(pdpt);
      }
      free_pt(pml4);
      domain_pml4[space.index()] = nullptr;
    }
    amd64_flush_tlb();
    return FlushEpoch{++next_epoch};
  }

  Expected<void, ResourceError> map(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, PageProt prot, CoherenceClass) noexcept {
    auto pa = frame_to_pa(frame);
    if (!pa) return Unexpected{ResourceError::ArenaExhausted};
    u64* pte = walk_or_create_pt(space, va, true);
    if (pte == nullptr || (*pte & kPteP) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_normal(*pa, prot);
    amd64_invlpg(va.raw);
    return {};
  }

  Expected<void, ResourceError> map_bootstrap_scratch(SlotIdx<DomainTag> space, Va va) noexcept {
    u64* pte = walk_or_create_pt(space, va, true);
    if (pte == nullptr || (*pte & kPteP) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_normal(reinterpret_cast<u64>(g_boot_scratch_page), PageProt::ReadWrite);
    amd64_invlpg(va.raw);
    return {};
  }

  bool unmap_bootstrap_scratch(SlotIdx<DomainTag> space, Va va) noexcept {
    unmap(space, va);
    (void)flush(space);
    const u64* pte = walk_pt_const(space, va.raw);
    return pte == nullptr || (*pte & kPteP) == 0u;
  }

  Expected<void, ResourceError> map_device(
      SlotIdx<DomainTag> space, Va va, PhysFrame frame, DeviceAccess access) noexcept {
    u64* pte = walk_or_create_pt(space, va, true);
    if (pte == nullptr || (*pte & kPteP) != 0u) {
      return Unexpected{ResourceError::ArenaExhausted};
    }
    *pte = pte_for_device(frame.addr.raw, access);
    amd64_invlpg(va.raw);
    return {};
  }

  // Contract: caller (core) invokes flush(space) after unmap/protect batches.
  // Limitation: empty PDPT/PD/PT pages are reclaimed on space_retire(), not per-unmap.
  void unmap(SlotIdx<DomainTag> space, Va va) noexcept {
    if (u64* pte = walk_or_create_pt(space, va, false)) {
      *pte = 0ull;
    }
  }

  // Contract: caller (core) invokes flush(space) after protect batches.
  void protect(SlotIdx<DomainTag> space, Va va, PageProt prot) noexcept {
    if (u64* pte = walk_or_create_pt(space, va, false); pte != nullptr && (*pte & kPteP) != 0u) {
      const u64 pa = *pte & kPteAddrMask;
      const bool is_device = ((*pte & kPteSwDevice) != 0u);
      if (prot == PageProt::None) {
        const u64 dev_bits = is_device ? (kPtePwt | kPtePcd | kPteSwDevice) : 0ull;
        *pte = (pa & kPteAddrMask) | kPteP | kPteA | kPteNx | dev_bits;
      } else if (is_device) {
        const DeviceAccess acc =
            page_prot_is_writable(prot) ? DeviceAccess::ReadWrite : DeviceAccess::ReadOnly;
        *pte = pte_for_device(pa, acc);
      } else {
        *pte = pte_for_normal(pa, prot);
      }
    }
  }

  FlushEpoch flush(SlotIdx<DomainTag>) noexcept {
    amd64_flush_tlb();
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
    // x86-64 has coherent I-cache; CR3/iretq serializes instruction fetch
  }

  Expected<void, UserFault> read_user(
      SlotIdx<DomainTag> space, UserPtr src, Span<u8> dst) const noexcept {
    u64 cur = src.raw();
    usize done = 0;
    while (done < dst.size()) {
      const u64* pte = walk_pt_const(space, cur);
      if (pte == nullptr || (*pte & kPteSwDevice) != 0u ||
          (*pte & (kPteP | kPteU)) != (kPteP | kPteU)) {
        return Unexpected{UserFault{}};
      }
      const u64 off = cur & (kPageSize - 1ull);
      const usize rem = dst.size() - done;
      const usize room = static_cast<usize>(kPageSize - off);
      const usize chunk = (rem < room) ? rem : room;
      const auto* pa = reinterpret_cast<const u8*>((*pte & kPteAddrMask) + off);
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
      const u64* pte = walk_pt_const(space, cur);
      if (pte == nullptr || (*pte & kPteSwDevice) != 0u ||
          (*pte & (kPteP | kPteU | kPteW)) != (kPteP | kPteU | kPteW)) {
        return Unexpected{UserFault{}};
      }
      const u64 off = cur & (kPageSize - 1ull);
      const usize rem = src.size() - done;
      const usize room = static_cast<usize>(kPageSize - off);
      const usize chunk = (rem < room) ? rem : room;
      auto* pa = reinterpret_cast<u8*>((*pte & kPteAddrMask) + off);
      for (usize i = 0; i < chunk; ++i) pa[i] = src[done + i];
      done += chunk;
      cur += chunk;
    }
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: PCI Mechanism #1 (0xCF8/0xCFC), Port I/O, IOAPIC & LAPIC MSI (K4)
  // -------------------------------------------------------------------------
  static u32 pci_cf8_addr(Rid rid, u16 offset) noexcept {
    return 0x8000'0000u | (static_cast<u32>(rid.raw) << 8u) | static_cast<u32>(offset & 0xFCu);
  }

  u32 config_read(Rid rid, u16 offset, AccessWidth width) noexcept {
    const u32 bytes = static_cast<u32>(width);
    if (static_cast<u32>(offset) + bytes > 256u || (offset & (bytes - 1u)) != 0u) {
      return 0xFFFF'FFFFu;
    }
    outl(0x0CF8u, pci_cf8_addr(rid, offset));
    const u16 data_port = static_cast<u16>(0x0CFCu + (offset & 3u));
    switch (width) {
      case AccessWidth::B1: return inb(data_port);
      case AccessWidth::B2: return inw(data_port);
      case AccessWidth::B4: return inl(data_port);
    }
    return 0xFFFF'FFFFu;
  }

  void config_write(Rid rid, u16 offset, AccessWidth width, u32 val) noexcept {
    const u32 bytes = static_cast<u32>(width);
    if (static_cast<u32>(offset) + bytes > 256u || (offset & (bytes - 1u)) != 0u) {
      return;
    }
    outl(0x0CF8u, pci_cf8_addr(rid, offset));
    const u16 data_port = static_cast<u16>(0x0CFCu + (offset & 3u));
    switch (width) {
      case AccessWidth::B1: outb(data_port, static_cast<u8>(val)); break;
      case AccessWidth::B2: outw(data_port, static_cast<u16>(val)); break;
      case AccessWidth::B4: outl(data_port, val); break;
    }
  }

  void function_control(Rid rid, FunctionMode mode) noexcept {
    auto rd = [this](Rid r, u16 off, AccessWidth w) noexcept { return config_read(r, off, w); };
    auto wr = [this](Rid r, u16 off, AccessWidth w, u32 v) noexcept { config_write(r, off, w, v); };
    pci_apply_function_control(rd, wr, rid, mode);
  }

  u32 port_read(u16 port, AccessWidth width) noexcept {
    switch (width) {
      case AccessWidth::B1: return inb(port);
      case AccessWidth::B2: return inw(port);
      case AccessWidth::B4: return inl(port);
    }
    return 0u;
  }
  void port_write(u16 port, AccessWidth width, u32 val) noexcept {
    switch (width) {
      case AccessWidth::B1: outb(port, static_cast<u8>(val)); break;
      case AccessWidth::B2: outw(port, static_cast<u16>(val)); break;
      case AccessWidth::B4: outl(port, val); break;
    }
  }

  Expected<MsiMessage, ValidationError> msi_route(
      SlotIdx<LineTag> line, Rid, u16, CpuId) noexcept {
    if (line.index() >= kMaxHwObjects) return Unexpected{ValidationError::InvalidRange};
    const u32 vec = kDeviceVecBase + static_cast<u32>(line.index());
    line_active[line.index()] = true;
    line_is_wire[line.index()] = false;
    line_gsi[line.index()] = 0u;
    line_vec[line.index()] = vec;
    // x86 LAPIC MSI: physical destination APIC ID 0, edge-triggered fixed vector
    return MsiMessage{PhysAddr{kLapicBase}, vec};
  }

  Expected<void, ValidationError> wire_route(
      SlotIdx<LineTag> line, u16 wire, TriggerMode trigger, CpuId) noexcept {
    if (line.index() >= kMaxHwObjects || wire >= 24u) {
      return Unexpected{ValidationError::InvalidRange};
    }
    for (usize i = 0; i < kMaxHwObjects; ++i) {
      if (line_active[i] && line_is_wire[i] && line_gsi[i] == wire) {
        return Unexpected{ValidationError::Conflict};
      }
    }
    const u32 vec = kDeviceVecBase + static_cast<u32>(line.index());
    line_active[line.index()] = true;
    line_is_wire[line.index()] = true;
    line_gsi[line.index()] = wire;
    line_vec[line.index()] = vec;
    ioapic_route(wire, vec, trigger);
    return {};
  }

  void line_mask(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_active[line.index()] && line_is_wire[line.index()]) {
      ioapic_set_mask(line_gsi[line.index()], true);
    }
  }

  void line_unmask(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_active[line.index()] && line_is_wire[line.index()]) {
      ioapic_set_mask(line_gsi[line.index()], false);
    }
  }

  IoSyncToken line_unroute(SlotIdx<LineTag> line) noexcept {
    if (line.index() < kMaxHwObjects && line_active[line.index()]) {
      if (line_is_wire[line.index()]) {
        ioapic_set_mask(line_gsi[line.index()], true);
      }
      line_active[line.index()] = false;
      line_is_wire[line.index()] = false;
      line_gsi[line.index()] = 0u;
      line_vec[line.index()] = 0u;
    }
    return IoSyncToken{0};
  }

#ifdef QUARK_CAPACITY_M0
  IoCaps io_caps() const noexcept { return vtd.io_caps(); }
  // No platform SMMU is driven here (`io_caps().platform_smmus` is 0).
  Expected<void, ResourceError> io_bind_platform(SlotIdx<DeviceCtxTag>, u8, u16) noexcept {
    return Unexpected{ResourceError::ArenaExhausted};
  }
  Expected<void, ResourceError> io_bind(SlotIdx<DeviceCtxTag> dctx, Rid rid) noexcept {
    return vtd.io_bind(dctx, rid);
  }
  Expected<void, ResourceError> io_map(
      SlotIdx<DeviceCtxTag> dctx, IoPage iova_pg, PhysFrame frame, DeviceAccess access) noexcept {
    auto pa = frame_to_pa(frame);
    if (!pa) return Unexpected{ResourceError::ArenaExhausted};
    return vtd.io_map(dctx, iova_pg, *pa, access);
  }
  void io_unmap(SlotIdx<DeviceCtxTag> dctx, IoPage iova_pg) noexcept {
    vtd.io_unmap(dctx, iova_pg);
  }
  IoSyncToken io_block(SlotIdx<DeviceCtxTag> dctx) noexcept { return vtd.io_block(dctx); }
  IoSyncToken io_invalidate(SlotIdx<DeviceCtxTag> dctx) noexcept {
    return vtd.io_invalidate(dctx);
  }
  SyncStatus sync_status(IoSyncToken tok) const noexcept { return vtd.sync_status(tok); }
  Optional<IoFault> io_next_fault() noexcept { return vtd.io_next_fault(); }
#else
  // No IOMMU driver on bench-1 smoke profile; do NOT claim DMA confinement!
  IoCaps io_caps() const noexcept { return IoCaps{false, 47u, false}; }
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
  // HwDevice: Thread state (General GPRs + 512-byte FXSAVE SSE/x87 state)
  // -------------------------------------------------------------------------
  void thread_init(SlotIdx<ThreadTag> thr, UserPtr pc, UserPtr sp, u64 arg0) noexcept {
    if (thr.index() >= kMaxThreads) return;
    Amd64TrapFrame& tf = trap_frames[thr.index()];
    tf = Amd64TrapFrame{};
    tf.rdi = arg0;
    tf.rip = pc.raw();
    tf.rsp = sp.raw();
    tf.rflags = kUserRflagsBase;
    // Architected clean x87 FCW = 0x037F (offset 0) & SSE MXCSR = 0x1F80 (offset 24)
    tf.fp.fxsave[0] = 0x7Fu;
    tf.fp.fxsave[1] = 0x03u;
    tf.fp.fxsave[24] = 0x80u;
    tf.fp.fxsave[25] = 0x1Fu;
    completion_pending[thr.index()] = false;
  }

  void thread_set_tls(SlotIdx<ThreadTag> thr, Optional<UserPtr> t0, Optional<UserPtr> t1) noexcept {
    if (thr.index() >= kMaxThreads) return;
    tls_written[thr.index()] = true;  // a running thread's copy must not overwrite these
    if (t0) trap_frames[thr.index()].fs_base = t0->raw();  // tls0 -> FS base
    if (t1) trap_frames[thr.index()].gs_base = t1->raw();  // tls1 -> GS base
  }

  // EmulateReturn: rax = r0, rdx = r1, RFLAGS.CF = carry (BSD-style error flag).
  void thread_emulate_return(SlotIdx<ThreadTag> thr, u64 r0, u64 r1, bool carry) noexcept {
    if (thr.index() >= kMaxThreads) return;
    Amd64TrapFrame& tf = trap_frames[thr.index()];
    tf.rax = r0;
    tf.rdx = r1;
    tf.rflags = carry ? (tf.rflags | 1ull) : (tf.rflags & ~1ull);
  }

  void thread_discard(SlotIdx<ThreadTag> thr) noexcept {
    if (thr.index() < kMaxThreads) {
      trap_frames[thr.index()] = Amd64TrapFrame{};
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
      Amd64FpState fp_tmp{};
      for (usize i = 0; i < need; ++i) fp_tmp.fxsave[i] = src[i];
      // Mask MXCSR (offset 24..27) to architected bits (0x0000_FFBF) to prevent #GP on FXRSTOR
      fp_tmp.fxsave[24] &= 0xBFu;
      fp_tmp.fxsave[25] &= 0xFFu;
      fp_tmp.fxsave[26] = 0u;
      fp_tmp.fxsave[27] = 0u;
      trap_frames[thr.index()].fp = fp_tmp;
      return {};
    }

    Amd64TrapFrame tmp = trap_frames[thr.index()];
    auto* dst = reinterpret_cast<u8*>(&tmp);
    for (usize i = 0; i < need; ++i) dst[i] = src[i];
    // fs_base/gs_base are loaded with WRMSR: a non-canonical value would #GP in Ring 0.
    if (tmp.rip >= kAmd64VaLimit || tmp.rsp >= kAmd64VaLimit || tmp.fs_base >= kAmd64VaLimit ||
        tmp.gs_base >= kAmd64VaLimit) {
      return Unexpected{ValidationError::InvalidRange};
    }
    tmp.rflags = (tmp.rflags & kUserRflagsMask) | kUserRflagsBase;
    trap_frames[thr.index()] = tmp;
    completion_pending[thr.index()] = false;
    return {};
  }

  // -------------------------------------------------------------------------
  // HwDevice: Clock (TSC), LAPIC one-shot timer, IPI, debug mark
  // -------------------------------------------------------------------------
  Instant now() const noexcept {
    const u64 cur = amd64_rdtsc();
    const u64 delta = (cur > boot_tsc) ? (cur - boot_tsc) : 0ull;
    const u64 rate = (tsc_per_ms > 0u) ? tsc_per_ms : 1'000'000ull;
    const u64 ms = delta / rate;
    const u64 rem = delta % rate;
    constexpr u64 kNsPerMs = 1'000'000u;
    u64 ns_ms = 0;
    if (qstd::mul_overflow(ms, kNsPerMs, ns_ms)) return Instant{~0ull};
    const u64 ns_rem = (rem * kNsPerMs) / rate;
    const u64 rem_plus_base = ns_rem + u64{1000u};
    u64 total = 0;
    if (qstd::add_overflow(ns_ms, rem_plus_base, total)) return Instant{~0ull};
    return Instant{total};
  }

  // The core arms only the CPU it is entered on, whose LAPIC this is.
  void set_timer(CpuId cpu, Optional<Instant> deadline) noexcept {
    if (!deadline) {
      lapic_timer_disable();
      timer_armed[cpu.index()] = false;
      return;
    }
    const u64 cur_ns = now().ns;
    const u64 delta_ns = (deadline->ns > cur_ns) ? (deadline->ns - cur_ns) : 1000ull;
    const u64 rate = (lapic_per_ms > 0u) ? lapic_per_ms : 100'000ull;
    const u64 ms = delta_ns / 1'000'000ull;
    const u64 rem = delta_ns % 1'000'000ull;
    u64 ticks = 0;
    if (qstd::mul_overflow(ms, rate, ticks)) {
      ticks = 0xFFFF'FFFFull;
    } else {
      const u64 rem_ticks = (rem * rate + 999'999ull) / 1'000'000ull;
      u64 sum = 0;
      ticks = qstd::add_overflow(ticks, rem_ticks, sum) ? 0xFFFF'FFFFull : sum;
    }
    if (ticks == 0u) ticks = 1u;
    if (ticks > 0xFFFF'FFFFull) ticks = 0xFFFF'FFFFull;
    *lapic_reg(kLapicLvtTimer) = kTimerVec;  // One-shot, vector 32, unmasked
    *lapic_reg(kLapicInitCnt) = static_cast<u32>(ticks);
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
    record_smoke_mark(mark_mask, "QUARK-AMD64 RING3", a, b);
  }
};

static_assert(HwDevice<Amd64Hw>, "Amd64Hw must satisfy quark::core::HwDevice");

constinit Amd64Hw g_hw{};

// K2: a kernel stack with a guard page below it for each secondary CPU.
constexpr usize kCpuStackBytes = 0x2'0000u;
struct alignas(4096) CpuStack {
  u8 guard[4096];
  u8 stack[kCpuStackBytes];
};
constinit CpuStack g_cpu_stacks[quark::arch::kSmpMaxCpus - 1u]{};
static_assert(2u + 4u * quark::arch::kSmpMaxCpus <= kWxMaxGuardPages + 1u);

KernelWxLayout make_amd64_wx_layout() noexcept {
  KernelWxLayout l{};
  l.ram_base = 0ull;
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
  l.guard_pages[0] = 0ull;                                   // NULL guard page
  l.guard_pages[1] = reinterpret_cast<u64>(__stack_guard);   // Kernel stack guard
  l.guard_page_count = 2;
  for (usize i = 0; i < 3u * quark::arch::kSmpMaxCpus; ++i) {
    l.guard_pages[l.guard_page_count++] = reinterpret_cast<u64>(amd64_ist_stacks) + i * 8192u;
  }
  for (const CpuStack& c : g_cpu_stacks) {
    l.guard_pages[l.guard_page_count++] = reinterpret_cast<u64>(c.guard);
  }
  return l;
}

bool verify_amd64_root_tables() noexcept {
  if (!Amd64KernelWxTraits::is_valid_dir(g_kern_pml4[0], true) ||
      Amd64KernelWxTraits::dir_target_pa(g_kern_pml4[0]) != reinterpret_cast<u64>(g_kern_pdpt)) {
    return false;
  }
  for (usize i = 1; i < 512; ++i) {
    if (g_kern_pml4[i] != 0u) return false;
  }
  for (usize i = 0; i < 512; ++i) {
    if (i == kReservedPdptRam) {
      if (!Amd64KernelWxTraits::is_valid_dir(g_kern_pdpt[i], true) ||
          Amd64KernelWxTraits::dir_target_pa(g_kern_pdpt[i]) != reinterpret_cast<u64>(g_kern_pd)) {
        return false;
      }
    } else if (i == kReservedPdptMmio) {
      if (!Amd64KernelWxTraits::is_valid_dir(g_kern_pdpt[i], false)) return false;
    } else if (g_kern_pdpt[i] != 0u) {
      return false;
    }
  }
  const auto* mmio_pd = reinterpret_cast<const u64*>(
      Amd64KernelWxTraits::dir_target_pa(g_kern_pdpt[kReservedPdptMmio]));
  for (usize i = 0; i < 512; ++i) {
    if ((mmio_pd[i] & Amd64KernelWxTraits::kP) == 0u) continue;
    if ((mmio_pd[i] & Amd64KernelWxTraits::kU) != 0u ||
        (mmio_pd[i] & Amd64KernelWxTraits::kNx) == 0u) {
      return false;
    }
  }
  return true;
}

bool init_and_verify_kernel_wx() noexcept {
  const KernelWxLayout layout = make_amd64_wx_layout();
  if (!build_kernel_wx_tables<Amd64KernelWxTraits>(layout, g_kern_pd, g_kern_pt)) return false;

  g_kern_pdpt[kReservedPdptRam] =
      Amd64KernelWxTraits::encode_fine_dir(reinterpret_cast<u64>(g_kern_pd), true);
  g_kern_pdpt[kReservedPdptMmio] = boot_pdpt[kReservedPdptMmio];
  g_kern_pml4[0] =
      Amd64KernelWxTraits::encode_fine_dir(reinterpret_cast<u64>(g_kern_pdpt), true);

  // Verify the entire page table BEFORE switching CR3!
  if (!verify_amd64_root_tables() ||
      !verify_kernel_wx_tables<Amd64KernelWxTraits>(layout, g_kern_pd, g_kern_pt)) {
    return false;
  }

  // Zero .bss.ro_after_init and publish amd64_kernel_cr3 BEFORE the switch makes it RO+NX
  for (u8* p = __ro_after_init_start; p < __ro_after_init_end; ++p) *p = 0u;
  amd64_kernel_cr3 = reinterpret_cast<u64>(g_kern_pml4) & Amd64KernelWxTraits::kAddrMask;
  if (amd64_kernel_cr3 == 0u) return false;

  amd64_switch_kernel_cr3(amd64_kernel_cr3);

  // Verify hardware CR0.WP (bit 16), EFER.NXE (bit 11), and active CR3
  if ((amd64_read_cr0() & (1ull << 16u)) == 0u) return false;
  if ((amd64_read_efer() & (1ull << 11u)) == 0u) return false;
  return amd64_read_cr3() == amd64_kernel_cr3;
}

bool run_kernel_wx_probes() noexcept {
  // #PF error code bits: bit 0 = P, bit 1 = W/R, bit 2 = U/S, bit 4 = I/D (fetch)
  constexpr u64 kPfMask = 0x17ull;
  // Probe 1: Writing to .rodata MUST take Ring 0 #PF (P=1, W=1, U=0, I/D=0 -> 0x03)
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&g_wx_rodata_probe);
    amd64_wx_probe_write(va, &st);
    if (st.fired != 1u || st.code != 14u || st.addr != va || (st.err & kPfMask) != 0x03u) {
      return false;
    }
  }
  // Probe 2: Executing code in .data MUST take Ring 0 #PF (P=1, W=0, U=0, I/D=1 -> 0x11)
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&g_wx_data_exec_probe);
    amd64_wx_probe_exec(va, &st);
    if (st.fired != 1u || st.code != 14u || st.addr != va || (st.err & kPfMask) != 0x11u) {
      return false;
    }
  }
  // Probe 3: Writing to .bss.ro_after_init (amd64_kernel_cr3) MUST take Ring 0 #PF (0x03)
  {
    WxProbeTrap st{};
    const u64 va = reinterpret_cast<u64>(&amd64_kernel_cr3);
    amd64_wx_probe_write(va, &st);
    if (st.fired != 1u || st.code != 14u || st.addr != va || (st.err & kPfMask) != 0x03u) {
      return false;
    }
  }
  // Probe 4: Reading unmapped guard pages (NULL, kernel stack guard, IST1 guard) -> #PF (P=0)
  const u64 guard_addrs[3] = {
      0ull,
      reinterpret_cast<u64>(__stack_guard),
      reinterpret_cast<u64>(amd64_ist_stacks),
  };
  for (u64 va : guard_addrs) {
    WxProbeTrap st{};
    amd64_wx_probe_read(va, &st);
    if (st.fired != 1u || st.code != 14u || st.addr != va || (st.err & kPfMask) != 0x00u) {
      return false;
    }
  }
  return true;
}

}  // namespace

extern "C" {
__attribute__((section(".bss.ro_after_init"))) uint64_t amd64_kernel_cr3;
uint64_t amd64_ap_sp[quark::arch::kSmpMaxCpus];
uint64_t amd64_ap_cr4;
uint32_t amd64_ap_next;
WxProbeTrap* amd64_wx_probe_ptr = nullptr;
#ifdef QUARK_INIT_ELF_EMBEDDED
extern const uint8_t quark_init_elf_start[];
extern const uint8_t quark_init_elf_end[];
extern const uint8_t quark_bootfs_start[];
extern const uint8_t quark_bootfs_end[];
#endif
}

namespace {

void print_qbench_banner(u64 tsc_per_ms) noexcept {
  arch_console_write("QBENCH KERNEL cpp COMMIT " QUARK_GIT_COMMIT " OPT " QUARK_OPT_PROFILE
                     " FRAMES ");
  write_dec(kMaxFrames);
  arch_console_write(" CNTFRQ ");
  write_dec(tsc_per_ms * 1000ull);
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

extern "C" [[noreturn]] void amd64_ring0_panic(
    uint64_t vec, uint64_t err, uint64_t rip, uint64_t cr2) {
  arch_console_write("QUARK-AMD64 RING0 UNEXPECTED EXCEPTION VEC=");
  write_hex64(vec);
  arch_console_write(" ERR=");
  write_hex64(err);
  arch_console_write(" RIP=");
  write_hex64(rip);
  arch_console_write(" CR2=");
  write_hex64(cr2);
  arch_console_write("\nQBENCH FAIL ring0 exception\n");
  arch_poweroff(2);
}

namespace {

constinit Kernel* g_kernel = nullptr;
// What a CPU runs from while in user mode: the thread's own frame may be reused meanwhile.
alignas(16) constinit Amd64TrapFrame g_cpu_frames[quark::arch::kSmpMaxCpus]{};

// Every CPU's loop. Entered, and re-entering the core, with `g_smp.lock` held.
[[noreturn]] void amd64_run(Kernel& k, u32 cpu, Exit cur_exit) noexcept {
  const CpuId me = *CpuId::from_index(static_cast<u16>(cpu));
  BareMetalConsole console{};
    for (;;) {
      if (const auto* halt = cur_exit.get_if<ExitHalt>()) {
        const bool invariants_ok = k.check_invariants().has_value();
        u8 rc = 1;
#ifdef QUARK_INIT_ELF_EMBEDDED
        rc = (halt->code == 0 && invariants_ok) ? 0 : 1;
#else
        if (halt->code == 0 && g_hw.mark_mask == 0x1Fu &&
            g_hw.ring3_timer_irqs >= 1u && g_hw.idle_timer_irqs >= 1u && invariants_ok) {
          console.console_write("QUARK-AMD64 RING3 OK\n");
          rc = boot_smoke(console);
        } else {
          console.console_write("QUARK-AMD64 RING3 FAIL (halt code=");
          write_hex64(halt->code);
          console.console_write(")\nQBENCH FAIL smoke verdict\n");
        }
#endif
        console.console_write("QBENCH EXIT ");
        write_hex16(halt->code);
        console.console_write(invariants_ok ? " INVARIANTS OK\n" : " INVARIANTS FAIL\n");
        console.poweroff(rc);  // the lock stays held: the other CPUs print nothing more
      }

      if (cur_exit.holds<ExitIdle>()) {
        const u32 bit = 1u << cpu;
        if (!g_hw.timer_armed[cpu] && !g_hw.has_active_lines()) {
          g_smp.idle_wait |= bit;
          if (g_smp.all_asleep_for_good()) {
            console.console_write("QUARK-AMD64 RING3 FAIL (idle no timer)\n");
            console.poweroff(1);
          }
        }
        g_smp.lock.unlock();
        const u64 wake_vec = amd64_wait_idle_irq();  // IF is 0 outside, so no wakeup is lost
        answer_shootdown();
        kernel_lock();
        g_smp.idle_wait &= ~bit;
        if (wake_vec == kTimerVec) {
          lapic_timer_disable();
          g_hw.timer_armed[cpu] = false;
          ++g_hw.idle_timer_irqs;
          cur_exit = k.entry(g_hw, me, EntryTimer{});
        } else if (wake_vec == kIpiVec) {
          g_smp.ipi_pending &= ~bit;
          cur_exit = k.entry(g_hw, me, EntryCrossCpu{});
        } else if (auto lidx = g_hw.find_line_by_vec(static_cast<u32>(wake_vec))) {
          ++g_hw.line_irqs;
          cur_exit = k.entry(g_hw, me, EntryLine{*lidx});
          lapic_eoi();
        } else {
          lapic_eoi();
        }
        continue;
      }

      const auto* run = cur_exit.get_if<ExitRun>();
      if (run == nullptr) {
        console.console_write("QUARK-AMD64 RING3 FAIL (exit)\n");
        console.poweroff(1);
      }

      const GenId<ThreadTag> tid = run->thread;
      const SlotIdx<ThreadTag> tidx = tid.idx;
      const auto* trec = k.arenas().threads.get_idx(tidx);
      if (trec == nullptr) {
        console.console_write("QUARK-AMD64 RING3 FAIL (thread)\n");
        console.poweroff(1);
      }
      auto cr3_val = g_hw.cr3_for(trec->domain.idx);
      if (!cr3_val) {
        console.console_write("QUARK-AMD64 RING3 FAIL (no cr3)\n");
        console.poweroff(1);
      }
      Amd64TrapFrame& shared = g_hw.trap_frames[tidx.index()];
      Amd64TrapFrame* tf = &shared;

      if (g_hw.completion_pending[tidx.index()]) {
        if (auto comp = k.last_completion(tid)) {
          // Syscall return convention: rax=status, rdi=r0, rsi=r1, rdx=r2
          tf->rax = static_cast<u64>(comp->status);
          tf->rdi = comp->r0;
          tf->rsi = comp->r1;
          tf->rdx = comp->r2;
        }
        g_hw.completion_pending[tidx.index()] = false;
      }

      // Guard against non-canonical user RIP before iretq (e.g. 2-byte syscall at 2^47 - 2)
      if (tf->rip >= kAmd64VaLimit) {
        cur_exit = k.entry(
            g_hw, me,
            EntryFault{FaultInfo{FaultClass::MemoryAccess, 4u, tf->rip, tf->rip, 0u}});
        continue;
      }

      Amd64TrapFrame& frame = g_cpu_frames[cpu];
      frame = shared;
      g_hw.tls_written[tidx.index()] = false;
      const u64 user_cr3 = *cr3_val;
      g_smp.lock.unlock();

      Amd64TrapResult tr{};
      amd64_enter_ring3(&frame, user_cr3, &tr);  // returns on the kernel's CR3
      answer_shootdown();
      kernel_lock();
      if (tr.kind == 2u && tr.vec == kIpiVec) g_smp.ipi_pending &= ~(1u << cpu);

      // A thread destroyed while it ran has no frame to return to; its slot may be another's.
      const bool alive = k.arenas().threads.get(tid).has_value();
      if (alive) {
        if (g_hw.tls_written[tidx.index()]) {
          frame.fs_base = shared.fs_base;
          frame.gs_base = shared.gs_base;
        }
        shared = frame;
      }
      tf = &frame;

      if (tr.kind == 2u) {  // Ring 3 IRQ
        if (tr.vec == kTimerVec) {
          lapic_timer_disable();
          g_hw.timer_armed[cpu] = false;
          ++g_hw.ring3_timer_irqs;
          lapic_eoi();
          cur_exit = k.entry(g_hw, me, EntryTimer{});
        } else if (tr.vec == kIpiVec) {  // Another CPU: a kick, a shootdown, or both
          lapic_eoi();
          cur_exit = k.entry(g_hw, me, EntryCrossCpu{});
        } else if (auto lidx = g_hw.find_line_by_vec(static_cast<u32>(tr.vec))) {
          ++g_hw.line_irqs;
          cur_exit = k.entry(g_hw, me, EntryLine{*lidx});
          lapic_eoi();
        } else {
          // Stray vector (e.g. an MSI still firing after its line closed): drop it. The spurious
          // vector 0xFF must not be acknowledged.
          if (tr.vec != 0xFFu) lapic_eoi();
        }
        continue;
      }

      Entry ev = EntryTimer{};
      if (tr.kind == 0u) {  // Ring 3 SYSCALL (rax=0x5100_0000|n, rdi/rsi/rdx/r10/r8/r9 = args)
        const auto sc = quark::arch::decode_tagged_syscall(tf->rax);
        if (sc.is_syscall) {
          ev = EntrySyscall{
              sc.number,
              {tf->rdi, tf->rsi, tf->rdx, tf->r10, tf->r8, tf->r9},
          };
          if (alive) g_hw.completion_pending[tidx.index()] = true;
        } else {  // Untagged rax -> ForeignTrap (code = rax, pc = the syscall; RIP is past it)
          ev = EntryFault{FaultInfo{FaultClass::ForeignTrap, 0u, 0u,
                                    tf->rip - quark::arch::kAmd64SyscallBytes, tf->rax}};
        }
      } else {  // kind == 1: Ring 3 CPU exception
        ev = EntryFault{decode_ring3_exception(tr.vec, tr.err, tr.cr2, tf->rip)};
      }
      cur_exit = k.entry(g_hw, me, ev);
    }
}

void delay_us(u64 us) noexcept {
  const u64 end = amd64_rdtsc() + (g_hw.tsc_per_ms * us) / 1000u + 1u;
  while (amd64_rdtsc() < end) {
    __asm__ volatile("pause");
  }
}

// INIT-SIPI-SIPI to every other CPU. They number themselves in the order they arrive.
void start_secondaries(BareMetalConsole& console) noexcept {
  constexpr u64 kTrampPa = 0x8000u;  // below 1 MiB; its page number is the SIPI vector
  constexpr usize kTrampMax = 256u;
  const usize len = static_cast<usize>(amd64_ap_tramp_end - amd64_ap_tramp);
  if (len > kTrampMax) console.poweroff(2);
  for (u32 c = 1; c < quark::arch::kSmpMaxCpus; ++c) {
    amd64_ap_sp[c] = reinterpret_cast<u64>(g_cpu_stacks[c - 1u].stack) + kCpuStackBytes;
  }
  __asm__ volatile("mov %%cr4, %0" : "=r"(amd64_ap_cr4));
  amd64_ap_next = 1u;

  // Whatever firmware or the loader left at the trampoline's address is put back afterwards.
  volatile u8* tramp = reinterpret_cast<volatile u8*>(kTrampPa);
  u8 saved[kTrampMax];
  for (usize i = 0; i < len; ++i) {
    saved[i] = tramp[i];
    tramp[i] = amd64_ap_tramp[i];
  }
  constexpr u32 kAllButSelf = 3u << 18u;
  icr_write(0u, kAllButSelf | (1u << 14u) | (5u << 8u));  // INIT
  delay_us(10'000u);
  for (int i = 0; i < 2; ++i) {
    icr_write(0u, kAllButSelf | (1u << 14u) | (6u << 8u) | static_cast<u32>(kTrampPa >> 12u));
    delay_us(200u);
  }
  delay_us(100'000u);  // how many there are is not known: wait for them to number themselves
  u32 count = __atomic_exchange_n(&amd64_ap_next, 0x100u, __ATOMIC_SEQ_CST);  // latecomers stop
  if (count > quark::arch::kSmpMaxCpus) count = quark::arch::kSmpMaxCpus;
  const u64 deadline = amd64_rdtsc() + g_hw.tsc_per_ms * 1000u;
  while (__atomic_load_n(&g_smp.checked_in, __ATOMIC_ACQUIRE) < count) {
    if (amd64_rdtsc() > deadline) {
      console.console_write("QUARK-AMD64 SMP FAIL (cpu did not start)\nQBENCH FAIL smp\n");
      console.poweroff(1);
    }
  }
  for (usize i = 0; i < len; ++i) tramp[i] = saved[i];
  if (count == 1u) return;
  g_smp.online = count;
  console.console_write("QUARK-AMD64 SMP CPUS ");
  write_dec(g_smp.online);
  console.console_write("\n");
}

}  // namespace

extern "C" [[noreturn]] void kmain_secondary(u32 cpu) {
  amd64_switch_kernel_cr3(amd64_kernel_cr3);
  amd64_init_cpu_tables(cpu);
  *lapic_reg(kLapicSvr) = 0x1FFu;
  *lapic_reg(kLapicDivCfg) = 0x03u;
  lapic_timer_disable();
  g_apic_id[cpu] = *lapic_reg(kLapicId) >> 24u;
  __atomic_add_fetch(&g_smp.checked_in, 1u, __ATOMIC_RELEASE);
  while (__atomic_load_n(&g_smp.ready, __ATOMIC_ACQUIRE) == 0u) {
    __asm__ volatile("pause");
  }
  __atomic_fetch_or(&g_smp.active, 1u << cpu, __ATOMIC_SEQ_CST);
  kernel_lock();
  const CpuId me = *CpuId::from_index(static_cast<u16>(cpu));
  const Exit first = g_kernel->entry(g_hw, me, EntryCrossCpu{});
  amd64_run(*g_kernel, cpu, first);
}

extern "C" [[noreturn]] void kmain(uint64_t boot_arg, uint64_t via_uefi) {
  BareMetalConsole console{};
  u64 acpi_rsdp_pa = 0u;
  if (via_uefi != 0u) {
    if (const auto* uefi = try_parse_uefi_handoff(boot_arg, 0x0010'0000ull, kWxDefaultRamBytes)) {
      console.console_write("QUARK-AMD64 UEFI HANDOFF OK acpi=");
      write_hex64(uefi->acpi_rsdp_pa);
      console.console_write(" fb=");
      write_hex64(uefi->fb_pa);
      console.console_write(" mmap=");
      write_dec(uefi->mmap_entries);
      console.console_write("\n");
      acpi_rsdp_pa = uefi->acpi_rsdp_pa;
    } else {
      console.console_write("QUARK-AMD64 UEFI HANDOFF REJECTED (bad, or above 128 MiB) at ");
      write_hex64(boot_arg);
      console.console_write("\n");
    }
  } else {
    // PVH hvm_start_info RSDP (if present), else legacy BIOS 0xE0000..0xFFFFF scan.
    acpi_rsdp_pa = extract_pvh_rsdp(boot_arg, 0x0000'1000ull, 0x4000'0000ull);
    if (acpi_rsdp_pa == 0u) acpi_rsdp_pa = find_bios_rsdp();
  }
  // Pack verified ACPI tables into kAcpiCopyPa BEFORE kernel W^X narrows RAM to 128 MiB!
  usize acpi_bundle_bytes = 0u;
  if (acpi_rsdp_pa != 0u) {
    acpi_bundle_bytes = pack_acpi_bundle(acpi_rsdp_pa, reinterpret_cast<u8*>(kAcpiCopyPa),
                                         kAcpiBundleMaxBytes, 0x0000'1000ull, 0x4000'0000ull);
  }
  (void)acpi_bundle_bytes;
  amd64_init_cpu_tables(0u);
  if (!init_and_verify_kernel_wx()) {
    console.console_write("QUARK-AMD64 KERNEL W^X FAIL\n");
    console.poweroff(2);
  }
  console.console_write("QUARK-AMD64 KERNEL W^X OK\n");
  if (!run_kernel_wx_probes()) {
    console.console_write("QUARK-AMD64 KERNEL W^X PROBE FAIL\n");
    console.poweroff(2);
  }
  console.console_write("QUARK-AMD64 KERNEL W^X PROBE OK\n");
  const ClockCalibration cal = lapic_init_and_calibrate();
  g_hw.boot_tsc = cal.boot_tsc;
  g_hw.tsc_per_ms = cal.tsc_per_ms;
  g_hw.lapic_per_ms = cal.lapic_per_ms;
  g_apic_id[0] = *lapic_reg(kLapicId) >> 24u;
#ifdef QUARK_CAPACITY_M0
  if (g_hw.vtd.init(vtd::DirectVtdMmio{kAmd64VtdBase},
                    reinterpret_cast<Amd64VtdBacking*>(kM0IommuPa))) {
    console.console_write("QUARK-AMD64 VT-d OK\n");
  }
#endif
  print_qbench_banner(cal.tsc_per_ms);

#ifdef QUARK_CAPACITY_M0
  // Zero K1 m0 arena backing in RW+NX RAM above 0x0080'0000 before Kernel::boot
  {
    auto* p = reinterpret_cast<u64*>(kM0ArenasPa);
    const usize words = (sizeof(Amd64ArenaBacking) + 7u) / 8u;
    for (usize i = 0; i < words; ++i) p[i] = 0ull;
  }
#endif

  BootConfig cfg{};
  cfg.cap_chunks_per_domain = kCapSlotsPerDomain / kCapChunkSlots;
  cfg.user_va_limit = kAmd64VaLimit;
#ifdef QUARK_INIT_ELF_EMBEDDED
  const Span<const u8> init_elf{quark_init_elf_start,
                                static_cast<usize>(quark_init_elf_end - quark_init_elf_start)};
  const Span<const u8> bootfs_img{quark_bootfs_start,
                                  static_cast<usize>(quark_bootfs_end - quark_bootfs_start)};
  auto entry_pc = parse_init_elf64_entry(init_elf, 62u /* EM_X86_64 */);
  if (!entry_pc) {
    console.console_write("QUARK-AMD64 RING3 FAIL (bad init elf)\nQBENCH FAIL bad init elf\n");
    console.poweroff(1);
  }
  cfg.init_pc = *UserPtr::from_raw(*entry_pc);
  cfg.init_sp = *UserPtr::from_raw(0x0001'7EF1'0000ull);  // 64 KiB Ring 3 stack below child stacks
  if (acpi_bundle_bytes >= 4096u) {
    cfg.board_mmio1 = PhysRange::create(PhysAddr{kAcpiCopyPa}, acpi_bundle_bytes);
    cfg.board_mmio1_read_only = true;
  }
  cfg.pci_mmio0 = PhysRange::create(PhysAddr{kAmd64PciMmioBase}, kAmd64PciMmioSize);
  // Above 4 GiB, lease only what firmware gave PCI: a fixed range there would take in RAM.
  {
    auto rd = [](Rid r, u16 off, AccessWidth w) noexcept { return g_hw.config_read(r, off, w); };
    auto wr = [](Rid r, u16 off, AccessWidth w, u32 v) noexcept { g_hw.config_write(r, off, w, v); };
    const PciSpan high = pci_high_mmio_span(rd, wr);
    if (high.hi != 0u) {
      cfg.pci_mmio1 = PhysRange::create(PhysAddr{high.lo}, high.hi - high.lo);
      console.console_write("QUARK-AMD64 PCI64 WINDOW ");
      write_hex64(high.lo);
      console.console_write("..");
      write_hex64(high.hi);
      console.console_write("\n");
    }
  }
  cfg.pci_wire_range = WireRange{0u, 23u};
  if (bootfs_img.size() > 0u) {
    cfg.root_image_va = 0x0001'1000'0000ull;
    cfg.root_image_len = bootfs_img.size();
  }
#endif
  if (amd64_kernel_cr3 == 0u) console.poweroff(2);
  start_secondaries(console);
  cfg.cpus = static_cast<u16>(g_smp.online);
  if (auto booted = Kernel::boot(g_hw, cfg, arenas_backing().init()); booted) {
    Kernel k = move(booted->kernel);

#ifdef QUARK_INIT_ELF_EMBEDDED
    const bool mapped_ok = map_init_elf_tracked(k, g_hw, cfg, booted->handles, init_elf, bootfs_img, 16u);
#else
    const bool mapped_ok = map_init_image_tracked(k, g_hw, cfg, booted->handles,
                                                  amd64_user_smoke_start, amd64_user_smoke_end);
#endif
    if (!mapped_ok || !k.check_invariants().has_value()) {
      console.console_write("QUARK-AMD64 RING3 FAIL (init map)\nQBENCH FAIL init map\n");
      console.poweroff(1);
    }

    g_kernel = &k;
    __atomic_store_n(&g_smp.ready, 1u, __ATOMIC_RELEASE);
    __atomic_fetch_or(&g_smp.active, 1u, __ATOMIC_SEQ_CST);
    kernel_lock();
    amd64_run(k, 0u, ExitRun{booted->handles.root_thread});
  } else {
    console.console_write("QUARK-AMD64 RING3 FAIL (boot)\n");
  }
  console.poweroff(1);
  for (;;) {
  }
}

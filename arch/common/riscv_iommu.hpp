// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// K4: Freestanding RISC-V IOMMU v1.0 (ratified) First-Stage Sv39 DMA Remapping driver.
// Supports 2-level Device Directory Table (bus 0, 256 RIDs) in both 64-byte Extended DC
// (MSI_FLAT=1) and 32-byte Base DC (MSI_FLAT=0) formats, per-DeviceCtx 3-level 4 KiB
// Sv39 I/O page tables (39-bit IOVA -> 56-bit PA), Command Queue invalidation/fence,
// and Fault Queue capture.
// Requires prior module imports: `import quark.std; import quark.abi; import quark.core;`

namespace quark::arch {

namespace riscv_iommu {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;

// RISC-V IOMMU v1.0 Memory-Mapped Register Offsets (§5.2)
constexpr u32 kRegCaps = 0x000u;
constexpr u32 kRegFctl = 0x008u;
constexpr u32 kRegDdtp = 0x010u;
constexpr u32 kRegCqb = 0x018u;
constexpr u32 kRegCqh = 0x020u;
constexpr u32 kRegCqt = 0x024u;
constexpr u32 kRegFqb = 0x028u;
constexpr u32 kRegFqh = 0x030u;
constexpr u32 kRegFqt = 0x034u;
constexpr u32 kRegCqcsr = 0x048u;
constexpr u32 kRegFqcsr = 0x04Cu;
constexpr u32 kRegIpsr = 0x054u;

// capabilities bits (§5.3)
constexpr u64 kCapVerMask = 0xFFull;
constexpr u64 kCapSv39 = 1ull << 9u;
constexpr u64 kCapMsiFlat = 1ull << 22u;  // MSI_FLAT = bit 22 (64-byte extended DC)

// ddtp bits (§5.5)
constexpr u64 kDdtpModeOff = 0ull;
constexpr u64 kDdtpModeBare = 1ull;
constexpr u64 kDdtpMode1Lvl = 2ull;
constexpr u64 kDdtpMode2Lvl = 3ull;
constexpr u64 kDdtpBusy = 1ull << 4u;
constexpr u64 kPpnMask = 0x0000'0FFF'FFFF'FFFFull;  // 44-bit PPN [53:10]

// cqcsr / fqcsr bits (§5.12, §5.13)
constexpr u32 kQcsrEn = 1u << 0u;
constexpr u32 kQcsrOn = 1u << 16u;
constexpr u32 kQcsrBusy = 1u << 17u;
constexpr u32 kCqcsrErrClear = (1u << 8u) | (1u << 9u) | (1u << 10u) | (1u << 11u);
constexpr u32 kFqcsrErrClear = (1u << 8u) | (1u << 9u);

// Device Context bits (§2.1.4)
constexpr u64 kDcTcValid = 1ull << 0u;
constexpr u64 kIosatpModeSv39 = 8ull;  // Sv39 first-stage translation mode

// Sv39 I/O Page Table Entry bits (identical to RISC-V Privileged Sv39; S-stage PV=0 uses U=1)
constexpr u64 kPteV = 1ull << 0u;
constexpr u64 kPteR = 1ull << 1u;
constexpr u64 kPteW = 1ull << 2u;
constexpr u64 kPteU = 1ull << 4u;
constexpr u64 kPteA = 1ull << 6u;
constexpr u64 kPteD = 1ull << 7u;
constexpr u64 kIovaLimit = 1ull << 39u;

// Queue geometry
constexpr u32 kCmdqLog2 = 6u;  // 64 entries (1 KiB)
constexpr usize kCmdqEntries = 1u << kCmdqLog2;
constexpr u32 kFqLog2 = 6u;  // 64 entries (2 KiB)
constexpr usize kFqEntries = 1u << kFqLog2;
constexpr usize kMaxRids = 256u;  // Bus 0: devfn 0x00..0xFF

// Command Queue opcodes (§3.1)
constexpr u64 kCmdOpIotinval = 1ull;  // func3=0 -> IOTINVAL.VMA
constexpr u64 kCmdOpIofence = 2ull;   // func3=0 -> IOFENCE.C
constexpr u64 kCmdOpIodir = 3ull;     // func3=0 -> IODIR.INVAL_DDT

struct alignas(32) DeviceContextBase {
  u64 dw[4]{};
};

struct alignas(64) DeviceContextExt {
  u64 dw[8]{};
};

struct alignas(16) CommandEntry {
  u64 dw[2]{};
};

struct alignas(32) FaultRecord {
  u64 dw[4]{};
};

static_assert(sizeof(DeviceContextBase) == 32u);
static_assert(sizeof(DeviceContextExt) == 64u);
static_assert(sizeof(CommandEntry) == 16u);
static_assert(sizeof(FaultRecord) == 32u);

constexpr u64 encode_ddte(u64 leaf_pa) noexcept {
  return (((leaf_pa >> 12u) & kPpnMask) << 10u) | 1ull;  // V=1
}

constexpr u64 encode_sv39_nonleaf(u64 next_pa) noexcept {
  return (((next_pa >> 12u) & kPpnMask) << 10u) | kPteV;
}

constexpr u64 encode_sv39_leaf(u64 host_pa, quark::abi::DeviceAccess access) noexcept {
  const bool rw = (access == quark::abi::DeviceAccess::ReadWrite);
  const u64 perms = kPteV | kPteR | kPteU | kPteA | (rw ? (kPteW | kPteD) : 0ull);
  return (((host_pa >> 12u) & kPpnMask) << 10u) | perms;
}

constexpr u64 pte_to_pa(u64 pte) noexcept { return ((pte >> 10u) & kPpnMask) << 12u; }

constexpr DeviceContextExt encode_sv39_dc(u64 root_pt_pa, u32 pscid) noexcept {
  DeviceContextExt dc{};
  dc.dw[0] = kDcTcValid;  // tc: V=1, PDTV=0 (fsc=iosatp), DTF=0, SBE=0, SXL=0
  dc.dw[1] = 0ull;        // iohgatp: Bare
  dc.dw[2] = static_cast<u64>(pscid & 0xFFFFFu) << 12u;  // ta: PSCID
  dc.dw[3] = (kIosatpModeSv39 << 60u) | ((root_pt_pa >> 12u) & kPpnMask);  // fsc: Sv39
  // dw[4..7] = 0 (msiptp.MODE = Off in extended format)
  return dc;
}

constexpr CommandEntry cmd_inval_ddt(bool dv, u32 did) noexcept {
  CommandEntry c{};
  c.dw[0] = kCmdOpIodir | (0ull << 7u) | (dv ? (1ull << 33u) : 0ull) |
            (static_cast<u64>(did & 0xFF'FFFFu) << 40u);
  c.dw[1] = 0ull;
  return c;
}

constexpr CommandEntry cmd_iotinval_vma(bool pscv, u32 pscid) noexcept {
  CommandEntry c{};
  c.dw[0] = kCmdOpIotinval | (0ull << 7u) | (static_cast<u64>(pscid & 0xFFFFFu) << 12u) |
            (pscv ? (1ull << 32u) : 0ull);
  c.dw[1] = 0ull;
  return c;
}

constexpr CommandEntry cmd_iofence_c() noexcept {
  CommandEntry c{};
  // PR=1 (bit 12), PW=1 (bit 13), AV=0, WSI=0
  c.dw[0] = kCmdOpIofence | (0ull << 7u) | (1ull << 12u) | (1ull << 13u);
  c.dw[1] = 0ull;
  return c;
}

template <usize MaxCtx = 32u, usize MaxPtPages = 256u>
struct alignas(4096) RiscvIommuBacking {
  alignas(4096) u64 ddt_root[512]{};                 // 4 KiB 2LVL root DDT
  alignas(4096) u64 ddt_leaves[4][512]{};            // 16 KiB: covers 256 RIDs (ext or base DC)
  alignas(4096) CommandEntry cmdq[kCmdqEntries]{};   // 1 KiB Command Queue
  alignas(4096) FaultRecord fq[kFqEntries]{};        // 2 KiB Fault Queue
  alignas(4096) u64 pt_pages[MaxPtPages][512]{};     // Sv39 I/O page-table pool
  bool pt_used[MaxPtPages]{};
  u64* ctx_root[MaxCtx]{};
  bool ctx_bound[MaxCtx]{};
  u16 ctx_rid[MaxCtx]{};
  u16 rid_owner[kMaxRids]{};  // ctx index + 1 that last bound this RID; 0 = none
};

struct DirectRiscvIommuMmio {
  u64 base{0};

  u32 read32(u32 off) const noexcept {
    return *reinterpret_cast<const volatile u32*>(base + off);
  }
  u64 read64(u32 off) const noexcept {
    return *reinterpret_cast<const volatile u64*>(base + off);
  }
  void write32(u32 off, u32 val) noexcept {
    *reinterpret_cast<volatile u32*>(base + off) = val;
  }
  void write64(u32 off, u64 val) noexcept {
    *reinterpret_cast<volatile u64*>(base + off) = val;
  }
  void barrier() noexcept { __atomic_thread_fence(__ATOMIC_SEQ_CST); }
};

// Probes PCI bus 0 via ECAM for a RISC-V IOMMU PCI device (class 0x08/0x06 or QEMU 0x1B36:0x0014),
// enables its MEM + Bus Master decode bits, and returns its assigned BAR0 MMIO physical base.
template <typename ReadFn, typename WriteFn>
inline u64 probe_pci_riscv_iommu_bar0(ReadFn&& rd, WriteFn&& wr) noexcept {
  using quark::abi::AccessWidth;
  using quark::abi::Rid;
  for (u16 dev = 0u; dev < 32u; ++dev) {
    for (u16 fn = 0u; fn < 8u; ++fn) {
      const Rid rid{static_cast<u16>((dev << 3u) | fn)};
      const u32 id = rd(rid, 0x00u, AccessWidth::B4);
      const u16 vendor = static_cast<u16>(id & 0xFFFFu);
      const u16 device = static_cast<u16>((id >> 16u) & 0xFFFFu);
      if (vendor == 0xFFFFu || vendor == 0x0000u) {
        if (fn == 0u) break;
        continue;
      }
      const u32 cc = rd(rid, 0x08u, AccessWidth::B4);
      const u8 class_code = static_cast<u8>((cc >> 24u) & 0xFFu);
      const u8 subclass = static_cast<u8>((cc >> 16u) & 0xFFu);
      const bool is_iommu =
          (vendor == 0x1B36u && device == 0x0014u) || (class_code == 0x08u && subclass == 0x06u);
      if (is_iommu) {
        const u32 bar0 = rd(rid, 0x10u, AccessWidth::B4);
        if ((bar0 & 1u) != 0u) continue;  // Must be MMIO BAR
        u64 base = static_cast<u64>(bar0 & ~0xFu);
        if (((bar0 >> 1u) & 3u) == 2u) {
          const u32 bar1 = rd(rid, 0x14u, AccessWidth::B4);
          base |= static_cast<u64>(bar1) << 32u;
        }
        if (base == 0u) continue;
        // Enable Memory Space + Bus Master on the IOMMU PCI function itself
        const u16 cmd = static_cast<u16>(rd(rid, 0x04u, AccessWidth::B2));
        wr(rid, 0x04u, AccessWidth::B2, static_cast<u16>(cmd | 0x06u));
        return base;
      }
      const u8 hdr = static_cast<u8>(rd(rid, 0x0Eu, AccessWidth::B1));
      if (fn == 0u && (hdr & 0x80u) == 0u) break;
    }
  }
  return 0u;
}

template <usize MaxCtx = 32u, usize MaxPtPages = 256u, typename Mmio = DirectRiscvIommuMmio>
class RiscvIommuDriver {
 public:
  bool init(Mmio mmio, RiscvIommuBacking<MaxCtx, MaxPtPages>* backing) noexcept {
    mmio_ = mmio;
    backing_ = backing;
    active_ = false;
    msi_flat_ = false;
    cqt_ = 0u;
    fqh_ = 0u;
    next_token_ = 0u;
    if (backing_ == nullptr) return false;

    const u64 caps = mmio_.read64(kRegCaps);
    if (caps == 0ull || caps == ~0ull) return false;
    if ((caps & kCapVerMask) < 0x10ull) return false;
    if ((caps & kCapSv39) == 0ull) return false;

    msi_flat_ = (caps & kCapMsiFlat) != 0ull;

    // Zero all backing tables cleanly
    for (usize i = 0u; i < 512u; ++i) backing_->ddt_root[i] = 0ull;
    for (usize l = 0u; l < 4u; ++l) {
      for (usize i = 0u; i < 512u; ++i) backing_->ddt_leaves[l][i] = 0ull;
    }
    for (usize i = 0u; i < kCmdqEntries; ++i) backing_->cmdq[i] = CommandEntry{};
    for (usize i = 0u; i < kFqEntries; ++i) backing_->fq[i] = FaultRecord{};
    for (usize i = 0u; i < MaxPtPages; ++i) backing_->pt_used[i] = false;
    for (usize i = 0u; i < MaxCtx; ++i) {
      backing_->ctx_root[i] = nullptr;
      backing_->ctx_bound[i] = false;
      backing_->ctx_rid[i] = 0u;
    }
    for (usize i = 0u; i < kMaxRids; ++i) backing_->rid_owner[i] = 0u;

    // Link 2LVL DDT root entries to leaf pages covering all 256 bus-0 RIDs
    const usize leaf_pages = msi_flat_ ? 4u : 2u;
    for (usize l = 0u; l < leaf_pages; ++l) {
      const u64 leaf_pa = reinterpret_cast<u64>(backing_->ddt_leaves[l]);
      backing_->ddt_root[l] = encode_ddte(leaf_pa);
    }

    // Little-endian, RV64 GXL=0, WSI=0 (polling mode)
    mmio_.write32(kRegFctl, 0u);
    mmio_.barrier();

    // Configure & enable Command Queue
    const u64 cq_pa = reinterpret_cast<u64>(backing_->cmdq);
    mmio_.write64(kRegCqb, (((cq_pa >> 12u) & kPpnMask) << 10u) | static_cast<u64>(kCmdqLog2 - 1u));
    mmio_.write32(kRegCqt, 0u);
    mmio_.write32(kRegCqcsr, kCqcsrErrClear | kQcsrEn);
    if (!wait_qcsr_on(kRegCqcsr)) return false;

    // Configure & enable Fault Queue
    const u64 fq_pa = reinterpret_cast<u64>(backing_->fq);
    mmio_.write64(kRegFqb, (((fq_pa >> 12u) & kPpnMask) << 10u) | static_cast<u64>(kFqLog2 - 1u));
    mmio_.write32(kRegFqh, 0u);
    mmio_.write32(kRegFqcsr, kFqcsrErrClear | kQcsrEn);
    if (!wait_qcsr_on(kRegFqcsr)) return false;

    // Install 2LVL Device Directory Table Pointer
    if (!wait_ddtp_idle()) return false;
    const u64 root_pa = reinterpret_cast<u64>(backing_->ddt_root);
    mmio_.barrier();
    mmio_.write64(kRegDdtp, (((root_pa >> 12u) & kPpnMask) << 10u) | kDdtpMode2Lvl);
    if (!wait_ddtp_idle()) return false;

    active_ = true;

    // Global DDT + IOTLB invalidation & fence
    if (!issue_cmd(cmd_inval_ddt(false, 0u)) || !issue_cmd(cmd_iotinval_vma(false, 0u)) ||
        !issue_fence_and_wait()) {
      active_ = false;
      return false;
    }
    return true;
  }

  bool active() const noexcept { return active_; }
  bool extended_dc() const noexcept { return msi_flat_; }

  quark::core::IoCaps io_caps() const noexcept {
    return quark::core::IoCaps{active_, 39u, false};
  }

  static constexpr u64 kFailedSyncToken = ~0ull;

  qstd::Expected<void, quark::core::ResourceError> io_bind(
      quark::core::SlotIdx<quark::core::DeviceCtxTag> dctx, quark::abi::Rid rid) noexcept {
    using quark::core::ResourceError;
    if (!active_ || backing_ == nullptr) return qstd::Unexpected{ResourceError::ArenaExhausted};
    const usize ci = dctx.index();
    if (ci >= MaxCtx || rid.raw >= kMaxRids) {
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    if (backing_->rid_owner[rid.raw] != 0u &&
        backing_->rid_owner[rid.raw] != static_cast<u16>(ci + 1u)) {
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }

    u64* root = backing_->ctx_root[ci];
    if (root == nullptr) {
      root = alloc_pt_page();
      if (root == nullptr) return qstd::Unexpected{ResourceError::ArenaExhausted};
      backing_->ctx_root[ci] = root;
    }

    const u32 pscid = static_cast<u32>(ci + 1u);
    const DeviceContextExt dc = encode_sv39_dc(reinterpret_cast<u64>(root), pscid);
    write_dc(rid.raw, dc);
    mmio_.barrier();

    if (!issue_cmd(cmd_inval_ddt(true, rid.raw)) || !issue_cmd(cmd_iotinval_vma(true, pscid)) ||
        !issue_fence_and_wait()) {
      write_dc(rid.raw, DeviceContextExt{});
      mmio_.barrier();
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }

    backing_->ctx_bound[ci] = true;
    backing_->ctx_rid[ci] = rid.raw;
    backing_->rid_owner[rid.raw] = static_cast<u16>(ci + 1u);
    return {};
  }

  qstd::Expected<void, quark::core::ResourceError> io_map(
      quark::core::SlotIdx<quark::core::DeviceCtxTag> dctx, quark::abi::IoPage iova_page,
      u64 host_pa, quark::abi::DeviceAccess access) noexcept {
    using quark::core::ResourceError;
    if (!active_ || backing_ == nullptr) return qstd::Unexpected{ResourceError::ArenaExhausted};
    const usize ci = dctx.index();
    if (ci >= MaxCtx || backing_->ctx_root[ci] == nullptr) {
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    if (iova_page.raw >= (kIovaLimit >> 12u)) {
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    const u64 iova = iova_page.raw << 12u;

    u64* pte = walk_or_create_l0(backing_->ctx_root[ci], iova, true);
    if (pte == nullptr) return qstd::Unexpected{ResourceError::ArenaExhausted};
    *pte = encode_sv39_leaf(host_pa, access);
    mmio_.barrier();
    return {};
  }

  void io_unmap(quark::core::SlotIdx<quark::core::DeviceCtxTag> dctx,
                quark::abi::IoPage iova_page) noexcept {
    if (!active_ || backing_ == nullptr) return;
    const usize ci = dctx.index();
    if (ci >= MaxCtx || backing_->ctx_root[ci] == nullptr) return;
    if (iova_page.raw >= (kIovaLimit >> 12u)) return;
    const u64 iova = iova_page.raw << 12u;
    if (u64* pte = walk_or_create_l0(backing_->ctx_root[ci], iova, false)) {
      *pte = 0ull;
      mmio_.barrier();
    }
  }

  quark::core::IoSyncToken io_block(
      quark::core::SlotIdx<quark::core::DeviceCtxTag> dctx) noexcept {
    if (!active_ || backing_ == nullptr) return quark::core::IoSyncToken{0};
    const usize ci = dctx.index();
    bool ok = true;
    if (ci < MaxCtx && backing_->ctx_bound[ci]) {
      const u16 rid = backing_->ctx_rid[ci];
      if (rid < kMaxRids && backing_->rid_owner[rid] == static_cast<u16>(ci + 1u)) {
        write_dc(rid, DeviceContextExt{});
        mmio_.barrier();
        backing_->rid_owner[rid] = 0u;
        ok = ok && issue_cmd(cmd_inval_ddt(true, rid));
      }
      const u32 pscid = static_cast<u32>(ci + 1u);
      ok = ok && issue_cmd(cmd_iotinval_vma(true, pscid));
      ok = ok && issue_fence_and_wait();
      backing_->ctx_bound[ci] = false;
    }
    if (!ok) return quark::core::IoSyncToken{kFailedSyncToken};
    return quark::core::IoSyncToken{++next_token_};
  }

  quark::core::IoSyncToken io_invalidate(
      quark::core::SlotIdx<quark::core::DeviceCtxTag> dctx) noexcept {
    if (!active_ || backing_ == nullptr) return quark::core::IoSyncToken{0};
    const usize ci = dctx.index();
    bool ok = true;
    if (ci < MaxCtx) {
      const u32 pscid = static_cast<u32>(ci + 1u);
      ok = issue_cmd(cmd_iotinval_vma(true, pscid)) && issue_fence_and_wait();
    }
    if (!ok) return quark::core::IoSyncToken{kFailedSyncToken};
    return quark::core::IoSyncToken{++next_token_};
  }

  quark::core::SyncStatus sync_status(quark::core::IoSyncToken tok) const noexcept {
    return (tok.raw == kFailedSyncToken) ? quark::core::SyncStatus::Failed
                                         : quark::core::SyncStatus::Done;
  }

  qstd::Optional<quark::core::IoFault> io_next_fault() noexcept {
    if (!active_ || backing_ == nullptr) return qstd::nullopt;
    for (;;) {
      const u32 fqt = mmio_.read32(kRegFqt) & static_cast<u32>(kFqEntries - 1u);
      if (fqh_ == fqt) return qstd::nullopt;

      mmio_.barrier();
      const FaultRecord& rec = backing_->fq[fqh_];
      const u32 cause = static_cast<u32>(rec.dw[0] & 0xFFFu);
      const u8 ttyp = static_cast<u8>((rec.dw[0] >> 34u) & 0x3Fu);
      const u16 rid = static_cast<u16>((rec.dw[0] >> 40u) & 0xFFFFu);
      const u64 iova = rec.dw[2];

      fqh_ = (fqh_ + 1u) & static_cast<u32>(kFqEntries - 1u);
      mmio_.write32(kRegFqh, fqh_);
      mmio_.write32(kRegFqcsr, kFqcsrErrClear | kQcsrEn);

      if (rid >= kMaxRids || backing_->rid_owner[rid] == 0u) continue;
      const u32 ci = static_cast<u32>(backing_->rid_owner[rid] - 1u);
      if (ci >= MaxCtx || !backing_->ctx_bound[ci]) continue;
      auto ctx = quark::core::SlotIdx<quark::core::DeviceCtxTag>::from_raw(ci);
      if (!ctx) continue;
      // TTYP: 2=Untranslated Write/AMO -> Write, else Read
      const quark::abi::Direction dir =
          (ttyp == 2u) ? quark::abi::Direction::Write : quark::abi::Direction::Read;
      return quark::core::IoFault{*ctx, quark::abi::Iova{iova}, dir, cause};
    }
  }

  u64 debug_read_pte(usize ci, u64 iova) const noexcept {
    if (backing_ == nullptr || ci >= MaxCtx || backing_->ctx_root[ci] == nullptr ||
        iova >= kIovaLimit) {
      return 0ull;
    }
    const u64* l2 = backing_->ctx_root[ci];
    const usize i2 = static_cast<usize>((iova >> 30u) & 0x1FFu);
    if ((l2[i2] & kPteV) == 0ull) return 0ull;
    const auto* l1 = reinterpret_cast<const u64*>(pte_to_pa(l2[i2]));
    const usize i1 = static_cast<usize>((iova >> 21u) & 0x1FFu);
    if ((l1[i1] & kPteV) == 0ull) return 0ull;
    const auto* l0 = reinterpret_cast<const u64*>(pte_to_pa(l1[i1]));
    const usize i0 = static_cast<usize>((iova >> 12u) & 0x1FFu);
    return l0[i0];
  }

 private:
  void write_dc(u16 rid, const DeviceContextExt& dc) noexcept {
    if (msi_flat_) {
      // 64-byte Extended DC: 64 entries per 4 KiB leaf page
      const usize leaf = static_cast<usize>((rid >> 6u) & 3u);
      const usize idx = static_cast<usize>(rid & 0x3Fu);
      u64* slot = &backing_->ddt_leaves[leaf][idx * 8u];
      for (usize w = 1u; w < 8u; ++w) slot[w] = dc.dw[w];
      mmio_.barrier();
      slot[0] = dc.dw[0];  // Publish tc.V last
    } else {
      // 32-byte Base DC: 128 entries per 4 KiB leaf page
      const usize leaf = static_cast<usize>((rid >> 7u) & 1u);
      const usize idx = static_cast<usize>(rid & 0x7Fu);
      u64* slot = &backing_->ddt_leaves[leaf][idx * 4u];
      for (usize w = 1u; w < 4u; ++w) slot[w] = dc.dw[w];
      mmio_.barrier();
      slot[0] = dc.dw[0];  // Publish tc.V last
    }
  }

  bool wait_ddtp_idle() const noexcept {
    for (u32 spin = 0u; spin < 200'000u; ++spin) {
      if ((mmio_.read64(kRegDdtp) & kDdtpBusy) == 0ull) return true;
    }
    return false;
  }

  bool wait_qcsr_on(u32 reg) const noexcept {
    for (u32 spin = 0u; spin < 200'000u; ++spin) {
      const u32 v = mmio_.read32(reg);
      if ((v & kQcsrBusy) == 0u && (v & kQcsrOn) != 0u) return true;
    }
    return false;
  }

  bool issue_cmd(const CommandEntry& cmd) noexcept {
    const u32 next = (cqt_ + 1u) & static_cast<u32>(kCmdqEntries - 1u);
    for (u32 spin = 0u; spin < 200'000u; ++spin) {
      const u32 cqh = mmio_.read32(kRegCqh) & static_cast<u32>(kCmdqEntries - 1u);
      if (cqh != next) break;
      if (spin + 1u == 200'000u) return false;
    }
    backing_->cmdq[cqt_] = cmd;
    mmio_.barrier();
    cqt_ = next;
    mmio_.write32(kRegCqt, cqt_);
    return true;
  }

  bool issue_fence_and_wait() noexcept {
    if (!issue_cmd(cmd_iofence_c())) return false;
    for (u32 spin = 0u; spin < 400'000u; ++spin) {
      const u32 cqh = mmio_.read32(kRegCqh) & static_cast<u32>(kCmdqEntries - 1u);
      if (cqh == cqt_) return true;
    }
    return false;
  }

  u64* alloc_pt_page() noexcept {
    for (usize i = 0u; i < MaxPtPages; ++i) {
      if (!backing_->pt_used[i]) {
        backing_->pt_used[i] = true;
        u64* p = backing_->pt_pages[i];
        for (usize j = 0u; j < 512u; ++j) p[j] = 0ull;
        return p;
      }
    }
    return nullptr;
  }

  u64* walk_or_create_l0(u64* l2, u64 iova, bool create) noexcept {
    const usize i2 = static_cast<usize>((iova >> 30u) & 0x1FFu);
    const usize i1 = static_cast<usize>((iova >> 21u) & 0x1FFu);
    const usize i0 = static_cast<usize>((iova >> 12u) & 0x1FFu);

    u64* l1 = nullptr;
    if ((l2[i2] & kPteV) == 0ull) {
      if (!create) return nullptr;
      l1 = alloc_pt_page();
      if (l1 == nullptr) return nullptr;
      l2[i2] = encode_sv39_nonleaf(reinterpret_cast<u64>(l1));
    } else {
      l1 = reinterpret_cast<u64*>(pte_to_pa(l2[i2]));
    }

    u64* l0 = nullptr;
    if ((l1[i1] & kPteV) == 0ull) {
      if (!create) return nullptr;
      l0 = alloc_pt_page();
      if (l0 == nullptr) return nullptr;
      l1[i1] = encode_sv39_nonleaf(reinterpret_cast<u64>(l0));
    } else {
      l0 = reinterpret_cast<u64*>(pte_to_pa(l1[i1]));
    }
    return &l0[i0];
  }

  Mmio mmio_{};
  RiscvIommuBacking<MaxCtx, MaxPtPages>* backing_{nullptr};
  bool active_{false};
  bool msi_flat_{false};
  u32 cqt_{0};
  u32 fqh_{0};
  u64 next_token_{0};
};

}  // namespace riscv_iommu

}  // namespace quark::arch

// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// K4: Freestanding Intel VT-d (DMAR) Second-Level Translation IOMMU driver.
// Supports bus-0 Root/Context tables (256 devfn slots), per-DeviceCtx 3-level (39-bit)
// or 4-level (48-bit) SLPTs, Context-Cache + IOTLB invalidation, and FRCD fault capture.
// Requires prior module imports: `import quark.std; import quark.abi; import quark.core;`

namespace quark::arch {

namespace vtd {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;

// Intel VT-d DMAR MMIO register offsets (Intel VT-d Architecture Spec §10.4)
constexpr u32 kRegVer = 0x00u;
constexpr u32 kRegCap = 0x08u;
constexpr u32 kRegEcap = 0x10u;
constexpr u32 kRegGcmd = 0x18u;
constexpr u32 kRegGsts = 0x1Cu;
constexpr u32 kRegRtaddr = 0x20u;
constexpr u32 kRegCcmd = 0x28u;
constexpr u32 kRegFsts = 0x34u;

constexpr u32 kGcmdTe = 1u << 31u;
constexpr u32 kGcmdSrtp = 1u << 30u;
constexpr u32 kGstsOneShotMask = 0x96FF'FFFFu;

constexpr u64 kSlptRead = 1ull << 0u;
constexpr u64 kSlptWrite = 1ull << 1u;
constexpr u64 kSlptAddrMask = 0x000F'FFFF'FFFF'F000ull;

struct alignas(16) RootEntry {
  u64 lo{0};
  u64 hi{0};
};

struct alignas(16) ContextEntry {
  u64 lo{0};
  u64 hi{0};
};

static_assert(sizeof(RootEntry) == 16u);
static_assert(sizeof(ContextEntry) == 16u);

constexpr RootEntry encode_root_entry(u64 ctx_table_pa) noexcept {
  return RootEntry{(ctx_table_pa & kSlptAddrMask) | 1ull, 0ull};
}

constexpr ContextEntry encode_context_entry(u64 slpt_pa, u16 did, bool four_level) noexcept {
  const u64 aw = four_level ? 2ull : 1ull;  // 0b010 = 48-bit 4-level, 0b001 = 39-bit 3-level
  return ContextEntry{
      (slpt_pa & kSlptAddrMask) | 1ull,  // P=1, FPD=0, T=00 (untranslated SLPT)
      (static_cast<u64>(did) << 8u) | aw,
  };
}

constexpr u64 encode_slpt_leaf(u64 host_pa, quark::abi::DeviceAccess access) noexcept {
  const u64 rw = (access == quark::abi::DeviceAccess::ReadWrite) ? (kSlptRead | kSlptWrite)
                                                                 : kSlptRead;
  return (host_pa & kSlptAddrMask) | rw;
}

template <usize MaxCtx = 30u, usize MaxPtPages = 256u>
struct alignas(4096) VtdBacking {
  alignas(4096) RootEntry root_table[256]{};       // 4 KiB (256 buses)
  alignas(4096) ContextEntry bus0_ctx[256]{};      // 4 KiB (bus 0, 256 devfn slots)
  alignas(4096) u64 pt_pages[MaxPtPages][512]{};   // MaxPtPages * 4 KiB
  bool pt_used[MaxPtPages]{};
  u64* ctx_root[MaxCtx]{};
  bool ctx_bound[MaxCtx]{};
  u16 ctx_rid[MaxCtx]{};
  u16 rid_owner[256]{};  // context index + 1 that last bound this RID; 0 = none
};

struct DirectVtdMmio {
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

template <usize MaxCtx = 30u, usize MaxPtPages = 256u, typename Mmio = DirectVtdMmio>
class VtdDriver {
 public:
  bool init(Mmio mmio, VtdBacking<MaxCtx, MaxPtPages>* backing) noexcept {
    mmio_ = mmio;
    backing_ = backing;
    active_ = false;
    if (backing_ == nullptr) return false;

    const u32 ver = mmio_.read32(kRegVer);
    if (ver == 0u || ver == 0xFFFF'FFFFu) return false;

    const u64 cap = mmio_.read64(kRegCap);
    const u64 ecap = mmio_.read64(kRegEcap);
    if (cap == 0ull || cap == ~0ull) return false;

    const u32 sagaw = static_cast<u32>((cap >> 8u) & 0x1Fu);
    if ((sagaw & (1u << 2u)) != 0u) {
      four_level_ = true;   // 48-bit 4-level SLPT
    } else if ((sagaw & (1u << 1u)) != 0u) {
      four_level_ = false;  // 39-bit 3-level SLPT
    } else {
      return false;
    }

    iro_off_ = static_cast<u32>(((ecap >> 8u) & 0x3FFu) * 16u);
    fro_off_ = static_cast<u32>(((cap >> 24u) & 0x3FFu) * 16u);
    nfr_ = static_cast<u32>(((cap >> 40u) & 0xFFu) + 1u);
    if (iro_off_ == 0u) return false;

    // Zero backing structures cleanly
    auto* raw = reinterpret_cast<u64*>(backing_);
    const usize words = sizeof(*backing_) / sizeof(u64);
    for (usize i = 0u; i < words; ++i) raw[i] = 0ull;

    // Install Root[0] -> bus0_ctx (all bus-0 Context entries start with P=0: fail-closed!)
    backing_->root_table[0] = encode_root_entry(reinterpret_cast<u64>(backing_->bus0_ctx));
    mmio_.barrier();

    // Load Root Table Pointer (GCMD.SRTP -> wait GSTS.RTPS)
    mmio_.write64(kRegRtaddr, reinterpret_cast<u64>(backing_->root_table) & kSlptAddrMask);
    if (!issue_gcmd_wait(kGcmdSrtp, kGcmdSrtp)) return false;

    // Global Context-Cache + IOTLB invalidation before enabling translation
    if (!invalidate_context_global() || !invalidate_iotlb_global()) return false;

    // Enable DMA Remapping (GCMD.TE -> wait GSTS.TES)
    if (!issue_gcmd_wait(kGcmdTe, kGcmdTe)) return false;

    active_ = true;
    return true;
  }

  bool active() const noexcept { return active_; }
  bool four_level() const noexcept { return four_level_; }

  quark::core::IoCaps io_caps() const noexcept {
    if (!active_) return quark::core::IoCaps{false, 47u, false};
    return quark::core::IoCaps{true, static_cast<u8>(four_level_ ? 48u : 39u), false};
  }

  qstd::Expected<void, quark::abi::ResourceError> io_bind(
      quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx, quark::abi::Rid rid) noexcept {
    if (!active_ || backing_ == nullptr) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    const usize ci = dctx.index();
    if (ci >= MaxCtx || rid.bus() != 0u) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    // A reused context slot gives up its previous RID, so that device's faults are not charged here.
    if (backing_->ctx_bound[ci] && backing_->ctx_rid[ci] != rid.raw &&
        backing_->rid_owner[backing_->ctx_rid[ci] & 0xFFu] == ci + 1u) {
      backing_->rid_owner[backing_->ctx_rid[ci] & 0xFFu] = 0u;
    }

    // One live context per RID: a second bind would silently replace the first's translation.
    const u16 owner = backing_->rid_owner[rid.raw & 0xFFu];
    if (owner != 0u && owner != ci + 1u && (backing_->bus0_ctx[rid.raw & 0xFFu].lo & 1ull) != 0u) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    if (backing_->ctx_root[ci] == nullptr) {
      u64* root = alloc_pt();
      if (root == nullptr) return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
      backing_->ctx_root[ci] = root;
    }

    const u16 did = static_cast<u16>(ci + 1u);
    const usize devfn = static_cast<usize>(rid.raw & 0xFFu);
    backing_->bus0_ctx[devfn] =
        encode_context_entry(reinterpret_cast<u64>(backing_->ctx_root[ci]), did, four_level_);
    backing_->ctx_bound[ci] = true;
    backing_->ctx_rid[ci] = rid.raw;
    backing_->rid_owner[rid.raw & 0xFFu] = static_cast<u16>(ci + 1u);
    mmio_.barrier();

    if (!invalidate_context_global() || !invalidate_iotlb_domain(did)) {
      // Stale translations may survive: leave the device blocked rather than report success.
      backing_->bus0_ctx[devfn] = ContextEntry{};
      mmio_.barrier();
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    return {};
  }

  qstd::Expected<void, quark::abi::ResourceError> io_map(
      quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx, quark::abi::IoPage iova_pg,
      u64 host_pa, quark::abi::DeviceAccess access) noexcept {
    if (!active_ || backing_ == nullptr) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    if (iova_pg.raw >= page_limit()) {  // checked before the shift can wrap
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    const u64 iova = iova_pg.raw << 12u;
    u64* pte = walk_or_create_pt(dctx.index(), iova, true);
    if (pte == nullptr || (*pte & (kSlptRead | kSlptWrite)) != 0u) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    *pte = encode_slpt_leaf(host_pa, access);
    mmio_.barrier();
    return {};
  }

  void io_unmap(quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx,
                quark::abi::IoPage iova_pg) noexcept {
    if (!active_ || backing_ == nullptr || iova_pg.raw >= page_limit()) return;
    const u64 iova = iova_pg.raw << 12u;
    if (u64* pte = walk_or_create_pt(dctx.index(), iova, false)) {
      *pte = 0ull;
    }
  }

  quark::abi::IoSyncToken io_invalidate(
      quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx) noexcept {
    bool ok = true;
    if (active_ && backing_ != nullptr && dctx.index() < MaxCtx) {
      mmio_.barrier();
      ok = invalidate_iotlb_domain(static_cast<u16>(dctx.index() + 1u));
    }
    return make_token(ok);
  }

  quark::abi::IoSyncToken io_block(
      quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx) noexcept {
    bool ok = true;
    if (active_ && backing_ != nullptr && dctx.index() < MaxCtx && backing_->ctx_bound[dctx.index()]) {
      const usize devfn = static_cast<usize>(backing_->ctx_rid[dctx.index()] & 0xFFu);
      if (backing_->rid_owner[devfn] == dctx.index() + 1u) {  // not rebound since
        backing_->bus0_ctx[devfn] = ContextEntry{};  // P = 0 -> block all DMA
        mmio_.barrier();
      }
      ok = invalidate_context_global();
      ok = invalidate_iotlb_domain(static_cast<u16>(dctx.index() + 1u)) && ok;
    }
    return make_token(ok);
  }

  // Invalidations complete (or time out) before the token is returned, so its low bit carries the
  // outcome. A raw 0 (no IOMMU work, e.g. line_unroute) reads as Done.
  quark::core::SyncStatus sync_status(quark::abi::IoSyncToken tok) const noexcept {
    return (tok.raw & 1u) != 0u ? quark::core::SyncStatus::Failed : quark::core::SyncStatus::Done;
  }

  qstd::Optional<quark::core::IoFault> io_next_fault() noexcept {
    if (!active_ || backing_ == nullptr || fro_off_ == 0u) return qstd::nullopt;
    for (u32 i = 0u; i < nfr_; ++i) {
      const u32 reg = fro_off_ + i * 16u;
      const u64 hi = mmio_.read64(reg + 8u);
      if ((hi & (1ull << 63u)) == 0u) continue;
      const u64 lo = mmio_.read64(reg);
      mmio_.write64(reg + 8u, 1ull << 63u);  // RW1C clear F bit
      mmio_.write32(kRegFsts, 1u);           // Clear PFO if set

      const u16 sid = static_cast<u16>(hi & 0xFFFFu);
      const u32 reason = static_cast<u32>((hi >> 32u) & 0xFFu);
      const bool is_read = (hi & (1ull << 62u)) != 0u;
      const u64 iova = lo & kSlptAddrMask;

      const u16 owner = (sid < 256u) ? backing_->rid_owner[sid] : u16{0};
      if (owner == 0u) continue;  // no context owns this RID: drop the record
      return quark::core::IoFault{
          *quark::abi::SlotIdx<quark::abi::DeviceCtxTag>::from_raw(owner - 1u),
          quark::abi::Iova{iova},
          is_read ? quark::abi::Direction::Read : quark::abi::Direction::Write,
          reason,
      };
    }
    return qstd::nullopt;
  }

  u64 debug_read_pte(usize ctx_idx, u64 iova) const noexcept {
    if (backing_ == nullptr || ctx_idx >= MaxCtx) return 0ull;
    const u64 limit = four_level_ ? (1ull << 48u) : (1ull << 39u);
    if (iova >= limit) return 0ull;
    const u64* tbl = backing_->ctx_root[ctx_idx];
    if (tbl == nullptr) return 0ull;
    if (four_level_) {
      const usize i4 = static_cast<usize>((iova >> 39u) & 0x1FFu);
      if ((tbl[i4] & kSlptRead) == 0u) return 0ull;
      tbl = reinterpret_cast<const u64*>(tbl[i4] & kSlptAddrMask);
    }
    const usize i3 = static_cast<usize>((iova >> 30u) & 0x1FFu);
    if ((tbl[i3] & kSlptRead) == 0u) return 0ull;
    tbl = reinterpret_cast<const u64*>(tbl[i3] & kSlptAddrMask);
    const usize i2 = static_cast<usize>((iova >> 21u) & 0x1FFu);
    if ((tbl[i2] & kSlptRead) == 0u) return 0ull;
    tbl = reinterpret_cast<const u64*>(tbl[i2] & kSlptAddrMask);
    const usize i1 = static_cast<usize>((iova >> 12u) & 0x1FFu);
    return tbl[i1];
  }

 private:
  u64 page_limit() const noexcept { return 1ull << (four_level_ ? 36u : 27u); }

  bool issue_gcmd_wait(u32 cmd_bit, u32 sts_bit) noexcept {
    const u32 cur = mmio_.read32(kRegGsts) & kGstsOneShotMask;
    mmio_.write32(kRegGcmd, cur | cmd_bit);
    for (u32 spin = 0u; spin < 1'000'000u; ++spin) {
      if ((mmio_.read32(kRegGsts) & sts_bit) != 0u) return true;
    }
    return false;
  }

  bool invalidate_context_global() noexcept {
    if (!wait_clear63(kRegCcmd)) return false;
    // ICC(63) | CIRG=01 (Global, bits 62:61)
    mmio_.write64(kRegCcmd, (1ull << 63u) | (1ull << 61u));
    return wait_clear63(kRegCcmd);
  }

  bool invalidate_iotlb_global() noexcept {
    if (!wait_clear63(iro_off_ + 8u)) return false;
    // IVT(63) | IIRG=01 (Global, bits 61:60) | DR(49) | DW(48)
    mmio_.write64(iro_off_ + 8u, (1ull << 63u) | (1ull << 60u) | (1ull << 49u) | (1ull << 48u));
    return wait_clear63(iro_off_ + 8u);
  }

  bool invalidate_iotlb_domain(u16 did) noexcept {
    // IVT(63) | IIRG=10 (Domain-selective, bits 61:60) | DR(49) | DW(48) | DID(47:32)
    const u64 val = (1ull << 63u) | (2ull << 60u) | (1ull << 49u) | (1ull << 48u) |
                    (static_cast<u64>(did) << 32u);
    if (!wait_clear63(iro_off_ + 8u)) return false;
    mmio_.write64(iro_off_ + 8u, val);
    return wait_clear63(iro_off_ + 8u);
  }

  bool wait_clear63(u32 off) const noexcept {
    for (u32 spin = 0u; spin < 1'000'000u; ++spin) {
      if ((mmio_.read64(off) & (1ull << 63u)) == 0u) return true;
    }
    return false;
  }

  quark::abi::IoSyncToken make_token(bool ok) noexcept {
    return quark::abi::IoSyncToken{(++next_token_ << 1u) | (ok ? 0u : 1u)};
  }

  u64* alloc_pt() noexcept {
    for (usize i = 0u; i < MaxPtPages; ++i) {
      if (!backing_->pt_used[i]) {
        backing_->pt_used[i] = true;
        u64* pg = backing_->pt_pages[i];
        for (usize j = 0u; j < 512u; ++j) pg[j] = 0ull;
        return pg;
      }
    }
    return nullptr;
  }

  u64* walk_or_create_pt(usize ctx_idx, u64 iova, bool create) noexcept {
    if (ctx_idx >= MaxCtx) return nullptr;
    const u64 limit = four_level_ ? (1ull << 48u) : (1ull << 39u);
    if (iova >= limit) return nullptr;
    u64* tbl = backing_->ctx_root[ctx_idx];
    if (tbl == nullptr) return nullptr;

    auto step = [&](u64* cur, usize idx) noexcept -> u64* {
      if ((cur[idx] & kSlptRead) == 0u) {
        if (!create) return nullptr;
        u64* child = alloc_pt();
        if (child == nullptr) return nullptr;
        cur[idx] = (reinterpret_cast<u64>(child) & kSlptAddrMask) | kSlptRead | kSlptWrite;
      }
      return reinterpret_cast<u64*>(cur[idx] & kSlptAddrMask);
    };

    if (four_level_) {
      tbl = step(tbl, static_cast<usize>((iova >> 39u) & 0x1FFu));
      if (tbl == nullptr) return nullptr;
    }
    tbl = step(tbl, static_cast<usize>((iova >> 30u) & 0x1FFu));
    if (tbl == nullptr) return nullptr;
    tbl = step(tbl, static_cast<usize>((iova >> 21u) & 0x1FFu));
    if (tbl == nullptr) return nullptr;
    return &tbl[static_cast<usize>((iova >> 12u) & 0x1FFu)];
  }

  Mmio mmio_{};
  VtdBacking<MaxCtx, MaxPtPages>* backing_{nullptr};
  u32 iro_off_{0};
  u32 fro_off_{0};
  u32 nfr_{0};
  u64 next_token_{0};
  bool four_level_{false};
  bool active_{false};
};

}  // namespace vtd
}  // namespace quark::arch

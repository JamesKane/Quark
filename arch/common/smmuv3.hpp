// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// K4: Freestanding ARM SMMUv3 (ARM IHI 0070) Stage-1 IOMMU driver.
// Supports linear Stream Table (bus 0, 256 SIDs), per-DeviceCtx Context Descriptors,
// 3-level 4 KiB AArch64 Stage-1 IOVA page tables (39-bit IOVA -> 40-bit PA),
// CMDQ invalidation/sync, and EVENTQ fault capture.
// Requires prior module imports: `import quark.std; import quark.abi; import quark.core;`

namespace quark::arch {

namespace smmuv3 {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;

// SMMUv3 Page-0 MMIO register offsets (ARM IHI 0070 §6.3)
constexpr u32 kRegIdr0 = 0x000u;
constexpr u32 kRegIdr1 = 0x004u;
constexpr u32 kRegIdr5 = 0x014u;
constexpr u32 kRegCr0 = 0x020u;
constexpr u32 kRegCr0Ack = 0x024u;
constexpr u32 kRegCr1 = 0x028u;
constexpr u32 kRegCr2 = 0x02Cu;
constexpr u32 kRegIrqCtrl = 0x050u;
constexpr u32 kRegIrqCtrlAck = 0x054u;
constexpr u32 kRegGerror = 0x060u;
constexpr u32 kRegGerrorN = 0x064u;
constexpr u32 kRegStrtabBase = 0x080u;
constexpr u32 kRegStrtabBaseCfg = 0x088u;
constexpr u32 kRegCmdqBase = 0x090u;
constexpr u32 kRegCmdqProd = 0x098u;
constexpr u32 kRegCmdqCons = 0x09Cu;
constexpr u32 kRegEventqBase = 0x0A0u;
constexpr u32 kRegEventqProd = 0x0A8u;
constexpr u32 kRegEventqCons = 0x0ACu;

// SMMU_CR0 bits
constexpr u32 kCr0SmmuEn = 1u << 0u;
constexpr u32 kCr0EventqEn = 1u << 2u;
constexpr u32 kCr0CmdqEn = 1u << 3u;

// Queue & table geometry
constexpr u32 kStrtabLog2 = 8u;                       // 256 StreamIDs (bus 0: 0x00..0xFF)
constexpr usize kMaxStreamIds = 1u << kStrtabLog2;    // 256 STEs (16 KiB)
constexpr u32 kCmdqLog2 = 6u;                         // 64 command entries (1 KiB)
constexpr usize kCmdqEntries = 1u << kCmdqLog2;
constexpr u32 kEventqLog2 = 6u;                       // 64 event entries (2 KiB)
constexpr usize kEventqEntries = 1u << kEventqLog2;
constexpr u64 kIovaLimit = 1ull << 39u;               // T0SZ = 25 -> 39-bit IOVA (3-level 4 KiB)

// SMMUv3 Command Opcodes (ARM IHI 0070 §4)
constexpr u64 kCmdCfgiSte = 0x03ull;
constexpr u64 kCmdCfgiAll = 0x04ull;
constexpr u64 kCmdCfgiCd = 0x05ull;
constexpr u64 kCmdTlbiNhAsid = 0x11ull;
constexpr u64 kCmdTlbiNsnhAll = 0x30ull;
constexpr u64 kCmdSync = 0x46ull;

// AArch64 Stage-1 4 KiB page table descriptor bits (shared with CD.MAIR0 = 0x0000'FF00)
constexpr u64 kPteValid = 1ull << 0u;
constexpr u64 kPteTableOrPage = 1ull << 1u;
constexpr u64 kPteAttrNormal = 1ull << 2u;  // AttrIndx=1 -> Normal WBWA
constexpr u64 kPteApRw = 1ull << 6u;        // AP[2:1] = 01 (unprivileged + privileged RW)
constexpr u64 kPteApRo = 3ull << 6u;        // AP[2:1] = 11 (unprivileged + privileged RO)
constexpr u64 kPteShInner = 3ull << 8u;     // Inner Shareable
constexpr u64 kPteAf = 1ull << 10u;         // Access Flag
constexpr u64 kPteNg = 1ull << 11u;         // Non-Global (tagged by CD.ASID)
constexpr u64 kPtePxn = 1ull << 53u;
constexpr u64 kPteUxn = 1ull << 54u;
constexpr u64 kPteAddrMask = 0x0000'FFFF'FFFF'F000ull;

struct alignas(64) StreamTableEntry {
  u64 dw[8]{};
};

struct alignas(64) ContextDescriptor {
  u64 dw[8]{};
};

struct alignas(16) CommandEntry {
  u64 dw[2]{};
};

struct alignas(32) EventEntry {
  u64 dw[4]{};
};

static_assert(sizeof(StreamTableEntry) == 64u);
static_assert(sizeof(ContextDescriptor) == 64u);
static_assert(sizeof(CommandEntry) == 16u);
static_assert(sizeof(EventEntry) == 32u);

// Encodes a valid Stage-1 Context Descriptor for 3-level 4 KiB AArch64 page tables (39-bit IOVA).
constexpr ContextDescriptor encode_stage1_cd(u64 l1_pa, u16 asid, u32 ips_code = 2u) noexcept {
  ContextDescriptor cd{};
  // dw[0]: T0SZ=25 | TG0=4K(0) | IR0=WBWA(1) | OR0=WBWA(1) | SH0=ISH(3) | EPD0=0 |
  //        T1SZ=25 | TG1=4K(2) | EPD1=1 | V=1 | IPS | AA64=1 | R=1 | A=1 | ASET=1 | ASID
  cd.dw[0] = (25ull << 0u) |
             (0ull << 6u) |
             (1ull << 8u) |
             (1ull << 10u) |
             (3ull << 12u) |
             (25ull << 16u) |
             (2ull << 22u) |
             (1ull << 30u) |  // EPD1 = 1 (TTBR1 disabled)
             (1ull << 31u) |  // V = 1
             (static_cast<u64>(ips_code & 7u) << 32u) |
             (1ull << 41u) |  // AA64 = 1
             (0ull << 44u) |  // S = 0 (no stall; matches STE.S1STALLD = 1)
             (1ull << 45u) |  // R = 1 (record faults in EVENTQ)
             (1ull << 46u) |  // A = 1 (abort on fault)
             (1ull << 47u) |  // ASET = 1 (private ASID set)
             (static_cast<u64>(asid) << 48u);
  cd.dw[1] = l1_pa & 0x000F'FFFF'FFFF'FFF0ull;  // TTB0
  cd.dw[2] = 0ull;                               // TTB1 unused
  cd.dw[3] = 0x0000'FF00ull;                     // MAIR0: Attr0=Device, Attr1=Normal WBWA
  return cd;
}

// Encodes a valid Stage-1-only Stream Table Entry pointing to a single Context Descriptor.
constexpr StreamTableEntry encode_stage1_ste(u64 cd_pa) noexcept {
  StreamTableEntry ste{};
  // dw[0]: V=1 | Config=0b101 (S1 translate, S2 bypass) | S1Fmt=0 (linear) | S1ContextPtr[51:6]
  ste.dw[0] = (1ull << 0u) |
              (5ull << 1u) |
              (cd_pa & 0x000F'FFFF'FFFF'FFC0ull);
  // dw[1]: S1DSS=0b10 (CD[0]) | S1CIR=WBRA(1) | S1COR=WBRA(1) | S1CSH=ISH(3) | S1STALLD=1
  ste.dw[1] = (2ull << 0u) | (1ull << 2u) | (1ull << 4u) | (3ull << 6u) | (1ull << 18u);
  return ste;
}

constexpr u64 encode_stage1_leaf_pte(u64 pa, quark::abi::DeviceAccess access) noexcept {
  const u64 ap = (access == quark::abi::DeviceAccess::ReadWrite) ? kPteApRw : kPteApRo;
  return (pa & kPteAddrMask) | kPteValid | kPteTableOrPage | kPteAttrNormal |
         kPteShInner | kPteAf | kPteNg | kPtePxn | kPteUxn | ap;
}

constexpr CommandEntry make_cmd_cfgi_ste(u32 sid, bool leaf = true) noexcept {
  return CommandEntry{{kCmdCfgiSte | (static_cast<u64>(sid) << 32u), leaf ? 1ull : 0ull}};
}

constexpr CommandEntry make_cmd_cfgi_all() noexcept {
  return CommandEntry{{kCmdCfgiAll, 31ull}};
}

constexpr CommandEntry make_cmd_cfgi_cd(u32 sid) noexcept {
  return CommandEntry{{kCmdCfgiCd | (static_cast<u64>(sid) << 32u), 1ull}};
}

constexpr CommandEntry make_cmd_tlbi_asid(u16 asid) noexcept {
  return CommandEntry{{kCmdTlbiNhAsid | (static_cast<u64>(asid) << 48u), 0ull}};
}

constexpr CommandEntry make_cmd_tlbi_all() noexcept {
  return CommandEntry{{kCmdTlbiNsnhAll, 0ull}};
}

constexpr CommandEntry make_cmd_sync() noexcept {
  return CommandEntry{{kCmdSync, 0ull}};
}

// Backing memory layout for SMMUv3 queues, tables, and per-stream Stage-1 page tables.
// Must reside in 16 KiB-aligned RW+NX physical RAM (identity-mapped in kernel).
template <usize MaxCtx = 32u, usize MaxPtPages = 256u>
struct alignas(16384) SmmuV3Backing {
  alignas(16384) StreamTableEntry strtab[kMaxStreamIds]{};     // 16 KiB
  alignas(4096) CommandEntry cmdq[kCmdqEntries]{};             // 4 KiB
  alignas(4096) EventEntry eventq[kEventqEntries]{};           // 4 KiB
  alignas(4096) ContextDescriptor cds[MaxCtx]{};               // 4 KiB (for MaxCtx <= 64)
  alignas(4096) u64 pt_pages[MaxPtPages][512]{};               // MaxPtPages * 4 KiB
  bool pt_used[MaxPtPages]{};
  u64* ctx_l1[MaxCtx]{};
  bool ctx_bound[MaxCtx]{};
  u16 ctx_rid[MaxCtx]{};
  u16 rid_owner[256]{};  // context index + 1 that last bound this RID; 0 = none
};

// Direct MMIO accessor for bare-metal SMMUv3 registers.
struct DirectSmmuMmio {
  u64 base{0};

  u32 read32(u32 off) const noexcept {
    return *reinterpret_cast<const volatile u32*>(base + off);
  }
  void write32(u32 off, u32 val) noexcept {
    *reinterpret_cast<volatile u32*>(base + off) = val;
  }
  void write64(u32 off, u64 val) noexcept {
    *reinterpret_cast<volatile u64*>(base + off) = val;
  }
  void barrier_write() noexcept {
    __atomic_thread_fence(__ATOMIC_RELEASE);
#if defined(__aarch64__)
    asm volatile("dsb ishst" ::: "memory");
#endif
  }
  void barrier_full() noexcept {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#if defined(__aarch64__)
    asm volatile("dsb ish" ::: "memory");
#endif
  }
};

template <usize MaxCtx = 32u, usize MaxPtPages = 256u, typename Mmio = DirectSmmuMmio>
class SmmuV3Driver {
 public:
  bool init(Mmio mmio, SmmuV3Backing<MaxCtx, MaxPtPages>* backing) noexcept {
    mmio_ = mmio;
    backing_ = backing;
    active_ = false;
    if (backing_ == nullptr) return false;

    const u32 idr0 = mmio_.read32(kRegIdr0);
    if (idr0 == 0u || idr0 == 0xFFFF'FFFFu) return false;
    // Require Stage-1 support (IDR0.S1P = bit 1) and AArch64 TTF (IDR0.TTF[1] = bit 3)
    if ((idr0 & (1u << 1u)) == 0u || (idr0 & (1u << 3u)) == 0u) return false;

    const u32 idr5 = mmio_.read32(kRegIdr5);
    const u32 oas = idr5 & 0x7u;
    ips_code_ = (oas >= 2u) ? 2u : oas;  // 40-bit PA (matches kernel RAM + MMIO)

    // Zero backing structures cleanly
    auto* raw = reinterpret_cast<u64*>(backing_);
    const usize words = sizeof(*backing_) / sizeof(u64);
    for (usize i = 0u; i < words; ++i) raw[i] = 0ull;

    // Disable SMMU while configuring base registers
    mmio_.write32(kRegCr0, 0u);
    if (!wait_reg_eq(kRegCr0Ack, 0u)) return false;

    // Disable SMMU IRQs (we poll CMDQ/EVENTQ synchronously)
    mmio_.write32(kRegIrqCtrl, 0u);
    if (!wait_reg_eq(kRegIrqCtrlAck, 0u)) return false;

    // CR1: WBWA cacheable + Inner Shareable for tables & queues; CR2: RECINVSID=1
    mmio_.write32(kRegCr1, 0x0D75u);
    mmio_.write32(kRegCr2, 1u << 1u);

    // Linear Stream Table (256 entries, all V=0 -> fail-closed abort by default)
    const u64 strtab_pa = reinterpret_cast<u64>(backing_->strtab);
    mmio_.write64(kRegStrtabBase, (1ull << 62u) | (strtab_pa & 0x000F'FFFF'FFFF'FFC0ull));
    mmio_.write32(kRegStrtabBaseCfg, kStrtabLog2);  // FMT=0 (Linear)

    // Command Queue (64 entries)
    const u64 cmdq_pa = reinterpret_cast<u64>(backing_->cmdq);
    cmdq_prod_ = 0u;
    mmio_.write64(kRegCmdqBase, (1ull << 62u) | (cmdq_pa & 0x000F'FFFF'FFFF'FFE0ull) | kCmdqLog2);
    mmio_.write32(kRegCmdqProd, 0u);
    mmio_.write32(kRegCmdqCons, 0u);

    // Event Queue (64 entries)
    const u64 eventq_pa = reinterpret_cast<u64>(backing_->eventq);
    eventq_cons_ = 0u;
    mmio_.write64(kRegEventqBase, (1ull << 62u) | (eventq_pa & 0x000F'FFFF'FFFF'FFE0ull) | kEventqLog2);
    mmio_.write32(kRegEventqProd, 0u);
    mmio_.write32(kRegEventqCons, 0u);

    mmio_.barrier_full();

    // Enable CMDQ and EVENTQ first, flush any cached state, then enable SMMU translation
    const u32 q_en = kCr0CmdqEn | kCr0EventqEn;
    mmio_.write32(kRegCr0, q_en);
    if (!wait_reg_eq(kRegCr0Ack, q_en)) return false;

    if (!submit_cmd(make_cmd_cfgi_all()) || !submit_cmd(make_cmd_tlbi_all()) || !sync_cmdq()) {
      return false;
    }

    const u32 all_en = kCr0SmmuEn | kCr0CmdqEn | kCr0EventqEn;
    mmio_.write32(kRegCr0, all_en);
    if (!wait_reg_eq(kRegCr0Ack, all_en)) return false;

    active_ = true;
    return true;
  }

  bool active() const noexcept { return active_; }

  quark::core::IoCaps io_caps() const noexcept {
    return active_ ? quark::core::IoCaps{true, 39u, false}
                   : quark::core::IoCaps{false, 48u, false};
  }

  qstd::Expected<void, quark::abi::ResourceError> io_bind(
      quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx, quark::abi::Rid rid) noexcept {
    if (!active_ || backing_ == nullptr) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    const usize ci = dctx.index();
    if (ci >= MaxCtx || rid.raw >= kMaxStreamIds) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    // A reused context slot gives up its previous RID, so that device's faults are not charged here.
    if (backing_->ctx_bound[ci] && backing_->ctx_rid[ci] != rid.raw &&
        backing_->rid_owner[backing_->ctx_rid[ci] & 0xFFu] == ci + 1u) {
      backing_->rid_owner[backing_->ctx_rid[ci] & 0xFFu] = 0u;
    }

    // One live context per RID: a second bind would silently replace the first's translation.
    const u16 owner = backing_->rid_owner[rid.raw & 0xFFu];
    if (owner != 0u && owner != ci + 1u && (backing_->strtab[rid.raw].dw[0] & 1ull) != 0u) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    if (backing_->ctx_l1[ci] == nullptr) {
      u64* l1 = alloc_pt();
      if (l1 == nullptr) return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
      backing_->ctx_l1[ci] = l1;
    }

    const u16 asid = static_cast<u16>(ci + 1u);
    backing_->cds[ci] = encode_stage1_cd(reinterpret_cast<u64>(backing_->ctx_l1[ci]), asid, ips_code_);
    mmio_.barrier_write();

    const u64 cd_pa = reinterpret_cast<u64>(&backing_->cds[ci]);
    backing_->strtab[rid.raw] = encode_stage1_ste(cd_pa);
    backing_->ctx_bound[ci] = true;
    backing_->ctx_rid[ci] = rid.raw;
    backing_->rid_owner[rid.raw & 0xFFu] = static_cast<u16>(ci + 1u);
    mmio_.barrier_full();

    bool ok = submit_cmd(make_cmd_cfgi_ste(rid.raw, true));
    ok = ok && submit_cmd(make_cmd_cfgi_cd(rid.raw));
    ok = ok && submit_cmd(make_cmd_tlbi_asid(asid));
    if (!ok || !sync_cmdq()) {
      // Stale translations may survive: leave the stream aborting rather than report success.
      backing_->strtab[rid.raw] = StreamTableEntry{};
      mmio_.barrier_full();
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
    if (iova_pg.raw >= (kIovaLimit >> 12u)) {  // checked before the shift can wrap
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    const u64 iova = iova_pg.raw << 12u;
    u64* pte = walk_or_create_l3(dctx.index(), iova, true);
    if (pte == nullptr || (*pte & kPteValid) != 0u) {
      return qstd::Unexpected{quark::abi::ResourceError::ArenaExhausted};
    }
    *pte = encode_stage1_leaf_pte(host_pa, access);
    mmio_.barrier_write();
    return {};
  }

  void io_unmap(quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx,
                quark::abi::IoPage iova_pg) noexcept {
    if (!active_ || backing_ == nullptr || iova_pg.raw >= (kIovaLimit >> 12u)) return;
    const u64 iova = iova_pg.raw << 12u;
    if (u64* pte = walk_or_create_l3(dctx.index(), iova, false)) {
      *pte = 0ull;
    }
  }

  quark::abi::IoSyncToken io_invalidate(
      quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx) noexcept {
    bool ok = true;
    if (active_ && backing_ != nullptr && dctx.index() < MaxCtx) {
      mmio_.barrier_full();
      ok = submit_cmd(make_cmd_tlbi_asid(static_cast<u16>(dctx.index() + 1u))) && sync_cmdq();
    }
    return make_token(ok);
  }

  quark::abi::IoSyncToken io_block(
      quark::abi::SlotIdx<quark::abi::DeviceCtxTag> dctx) noexcept {
    bool ok = true;
    if (active_ && backing_ != nullptr && dctx.index() < MaxCtx && backing_->ctx_bound[dctx.index()]) {
      const u16 sid = backing_->ctx_rid[dctx.index()];
      if (backing_->rid_owner[sid & 0xFFu] == dctx.index() + 1u) {  // not rebound since
        backing_->strtab[sid] = StreamTableEntry{};  // V = 0 -> abort all DMA
        mmio_.barrier_full();
      }
      ok = submit_cmd(make_cmd_cfgi_ste(sid, true));
      ok = ok && submit_cmd(make_cmd_tlbi_asid(static_cast<u16>(dctx.index() + 1u)));
      ok = ok && sync_cmdq();
    }
    return make_token(ok);
  }

  // Invalidations complete (or time out) before the token is returned, so its low bit carries the
  // outcome. A raw 0 (no IOMMU work, e.g. line_unroute) reads as Done.
  quark::core::SyncStatus sync_status(quark::abi::IoSyncToken tok) const noexcept {
    return (tok.raw & 1u) != 0u ? quark::core::SyncStatus::Failed : quark::core::SyncStatus::Done;
  }

  qstd::Optional<quark::core::IoFault> io_next_fault() noexcept {
    if (!active_ || backing_ == nullptr) return qstd::nullopt;
    // Events from a RID no context owns are consumed and dropped.
    for (usize n = 0u; n < kEventqEntries; ++n) {
      const u32 prod = mmio_.read32(kRegEventqProd);
      if (prod == eventq_cons_) break;

      const usize idx = eventq_cons_ & (kEventqEntries - 1u);
      const EventEntry ev = backing_->eventq[idx];
      eventq_cons_ = advance_qidx(eventq_cons_, kEventqLog2);
      mmio_.write32(kRegEventqCons, eventq_cons_);

      const u32 code = static_cast<u32>(ev.dw[0] & 0xFFu);
      const u32 sid = static_cast<u32>(ev.dw[0] >> 32u);
      const bool is_read = (ev.dw[1] & (1ull << 35u)) != 0u;  // RnW is event bit 99
      const u64 iova = ev.dw[2];

      if (sid >= kMaxStreamIds || backing_->rid_owner[sid] == 0u) continue;
      return quark::core::IoFault{
          *quark::abi::SlotIdx<quark::abi::DeviceCtxTag>::from_raw(backing_->rid_owner[sid] - 1u),
          quark::abi::Iova{iova},
          is_read ? quark::abi::Direction::Read : quark::abi::Direction::Write,
          code,
      };
    }
    return qstd::nullopt;
  }

  // Test/inspection helper: read back leaf PTE for an IOVA
  u64 debug_read_pte(usize ctx_idx, u64 iova) const noexcept {
    if (backing_ == nullptr || ctx_idx >= MaxCtx || iova >= kIovaLimit) return 0ull;
    const u64* l1 = backing_->ctx_l1[ctx_idx];
    if (l1 == nullptr) return 0ull;
    const usize i1 = static_cast<usize>((iova >> 30u) & 0x1FFu);
    const usize i2 = static_cast<usize>((iova >> 21u) & 0x1FFu);
    const usize i3 = static_cast<usize>((iova >> 12u) & 0x1FFu);
    if ((l1[i1] & kPteValid) == 0u) return 0ull;
    const auto* l2 = reinterpret_cast<const u64*>(l1[i1] & kPteAddrMask);
    if ((l2[i2] & kPteValid) == 0u) return 0ull;
    const auto* l3 = reinterpret_cast<const u64*>(l2[i2] & kPteAddrMask);
    return l3[i3];
  }

 private:
  static constexpr u32 advance_qidx(u32 idx, u32 log2sz) noexcept {
    const u32 mask = (1u << (log2sz + 1u)) - 1u;  // includes wrap bit at bit `log2sz`
    return (idx + 1u) & mask;
  }

  bool wait_reg_eq(u32 off, u32 expected) const noexcept {
    for (u32 spin = 0u; spin < 1'000'000u; ++spin) {
      if (mmio_.read32(off) == expected) return true;
    }
    return false;
  }

  bool submit_cmd(const CommandEntry& cmd) noexcept {
    const u32 next_prod = advance_qidx(cmdq_prod_, kCmdqLog2);
    const u32 wrap_bit = 1u << kCmdqLog2;
    bool space = false;
    for (u32 spin = 0u; spin < 1'000'000u && !space; ++spin) {
      const u32 cons = mmio_.read32(kRegCmdqCons) & ((1u << (kCmdqLog2 + 1u)) - 1u);
      // Full iff index matches and wrap bit differs
      space = (cmdq_prod_ ^ cons) != wrap_bit;
    }
    if (!space) return false;
    backing_->cmdq[cmdq_prod_ & (kCmdqEntries - 1u)] = cmd;
    mmio_.barrier_write();
    cmdq_prod_ = next_prod;
    mmio_.write32(kRegCmdqProd, cmdq_prod_);
    return true;
  }

  bool sync_cmdq() noexcept {
    if (!submit_cmd(make_cmd_sync())) return false;
    const u32 mask = (1u << (kCmdqLog2 + 1u)) - 1u;
    for (u32 spin = 0u; spin < 1'000'000u; ++spin) {
      if ((mmio_.read32(kRegCmdqCons) & mask) == cmdq_prod_) return true;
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

  u64* walk_or_create_l3(usize ctx_idx, u64 iova, bool create) noexcept {
    if (ctx_idx >= MaxCtx || iova >= kIovaLimit) return nullptr;
    u64* l1 = backing_->ctx_l1[ctx_idx];
    if (l1 == nullptr) return nullptr;
    const usize i1 = static_cast<usize>((iova >> 30u) & 0x1FFu);
    const usize i2 = static_cast<usize>((iova >> 21u) & 0x1FFu);
    const usize i3 = static_cast<usize>((iova >> 12u) & 0x1FFu);

    if ((l1[i1] & kPteValid) == 0u) {
      if (!create) return nullptr;
      u64* l2 = alloc_pt();
      if (l2 == nullptr) return nullptr;
      l1[i1] = (reinterpret_cast<u64>(l2) & kPteAddrMask) | kPteValid | kPteTableOrPage;
    }
    auto* l2 = reinterpret_cast<u64*>(l1[i1] & kPteAddrMask);
    if ((l2[i2] & kPteValid) == 0u) {
      if (!create) return nullptr;
      u64* l3 = alloc_pt();
      if (l3 == nullptr) return nullptr;
      l2[i2] = (reinterpret_cast<u64>(l3) & kPteAddrMask) | kPteValid | kPteTableOrPage;
    }
    auto* l3 = reinterpret_cast<u64*>(l2[i2] & kPteAddrMask);
    return &l3[i3];
  }

  Mmio mmio_{};
  SmmuV3Backing<MaxCtx, MaxPtPages>* backing_{nullptr};
  u32 cmdq_prod_{0};
  u32 eventq_cons_{0};
  u32 ips_code_{0};
  u64 next_token_{0};
  bool active_{false};
};

}  // namespace smmuv3
}  // namespace quark::arch

// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel;

import quark.std;
import quark.abi;
import :arena;
import :hw;
import :cap;
import :frames;
import :range_tree;
import :run_queue;
import :records;

export namespace quark::core {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

inline constexpr usize kMaxCpus = 8;

// ---------------------------------------------------------------------------
// Zero-overhead concept adapters over KernelArenas
// ---------------------------------------------------------------------------
struct KernelRangeStore {
  KernelArenas* arenas;
  Granule gran;

  constexpr Granule granule() const noexcept { return gran; }

  constexpr qstd::Optional<VaRange> region_range(SlotIdx<RegionTag> reg) const noexcept {
    const auto* r = arenas->regions.get_idx(reg);
    return r ? qstd::Optional<VaRange>{r->range} : qstd::nullopt;
  }

  constexpr qstd::Optional<RangeEntry> region_root(SlotIdx<RegionTag> reg) const noexcept {
    const auto* r = arenas->regions.get_idx(reg);
    return r ? r->entries : qstd::nullopt;
  }

  constexpr void set_region_root(SlotIdx<RegionTag> reg, qstd::Optional<RangeEntry> root) noexcept {
    if (auto* r = arenas->regions.get_idx_mut(reg)) {
      r->entries = root;
    }
  }

  constexpr qstd::Optional<VaRange> entry_range(RangeEntry e) const noexcept {
    if (const auto* reg = e.get_if<RangeEntryRegion>()) {
      const auto* r = arenas->regions.get_idx(reg->id);
      return r ? qstd::Optional<VaRange>{r->range} : qstd::nullopt;
    }
    if (const auto* map = e.get_if<RangeEntryMapping>()) {
      const auto* m = arenas->mappings.get_idx(map->id);
      return m ? qstd::Optional<VaRange>{m->va_range} : qstd::nullopt;
    }
    return qstd::nullopt;
  }

  constexpr RangeLink entry_link(RangeEntry e) const noexcept {
    if (const auto* reg = e.get_if<RangeEntryRegion>()) {
      const auto* r = arenas->regions.get_idx(reg->id);
      return r ? r->link : RangeLink::empty();
    }
    if (const auto* map = e.get_if<RangeEntryMapping>()) {
      const auto* m = arenas->mappings.get_idx(map->id);
      return m ? m->link : RangeLink::empty();
    }
    return RangeLink::empty();
  }

  constexpr RangeLink* entry_link_mut(RangeEntry e) noexcept {
    if (const auto* reg = e.get_if<RangeEntryRegion>()) {
      auto* r = arenas->regions.get_idx_mut(reg->id);
      return r ? &r->link : nullptr;
    }
    if (const auto* map = e.get_if<RangeEntryMapping>()) {
      auto* m = arenas->mappings.get_idx_mut(map->id);
      return m ? &m->link : nullptr;
    }
    return nullptr;
  }
};

static_assert(RangeStore<KernelRangeStore>);

struct KernelThreadStore {
  KernelArenas* arenas;

  constexpr qstd::Optional<RqLink> rq_link(SlotIdx<ThreadTag> idx) const noexcept {
    const auto* t = arenas->threads.get_idx(idx);
    return t ? qstd::Optional<RqLink>{t->rq} : qstd::nullopt;
  }

  constexpr RqLink* rq_link_mut(SlotIdx<ThreadTag> idx) noexcept {
    auto* t = arenas->threads.get_idx_mut(idx);
    return t ? &t->rq : nullptr;
  }

  constexpr qstd::Optional<RqKey> rq_key(SlotIdx<ThreadTag> idx) const noexcept {
    const auto* t = arenas->threads.get_idx(idx);
    if (t == nullptr) return qstd::nullopt;
    const auto* act = t->lifecycle.get_if<ThreadActive>();
    if (act == nullptr) return qstd::nullopt;
    const auto* rdy = act->exec.get_if<ExecReady>();
    if (rdy == nullptr) return qstd::nullopt;
    return RqKey{rdy->queued_level, act->arrival};
  }

  constexpr bool rq_eligible(SlotIdx<ThreadTag> idx, CpuId cpu) const noexcept {
    const auto* t = arenas->threads.get_idx(idx);
    if (t == nullptr) return false;
    const auto* act = t->lifecycle.get_if<ThreadActive>();
    if (act == nullptr || !act->exec.holds<ExecReady>()) return false;
    if (const auto* pin = t->placement.get_if<PlacementPinned>()) {
      return pin->cpu == cpu;
    }
    return true;
  }
};

static_assert(ThreadQueueStore<KernelThreadStore>);

// ---------------------------------------------------------------------------
// Quark Micro-Kernel Core
// ---------------------------------------------------------------------------
class Kernel {
 public:
  struct BootResult;

  Kernel(const Kernel&) = delete("Kernel owns live arenas and cannot be copied");
  Kernel& operator=(const Kernel&) = delete("Kernel owns live arenas and cannot be copied");
  Kernel(Kernel&&) noexcept = default;
  Kernel& operator=(Kernel&&) noexcept = default;

  template <HwDevice H>
  static qstd::Expected<BootResult, SyscallError> boot(
      H& hw, BootConfig config, KernelArenas&& arenas) noexcept;

  // -------------------------------------------------------------------------
  // Single-entry Kernel dispatch
  // -------------------------------------------------------------------------
  template <HwDevice H>
  Exit entry(H& hw, CpuId cpu, Entry event) noexcept {
    if (cpu.index() >= config_.cpus) {
      return ExitIdle{};
    }
    now_ = hw.now();
    halted_.reset();
    sweep_draining_frames(hw);

    qstd::visit(
        qstd::Overloaded{
            [&](const EntrySyscall& sc) noexcept { handle_syscall(hw, cpu, sc.number, sc.args); },
            [&](const EntryTimer&) noexcept {},
            [&](const EntryCrossCpu&) noexcept {},
            [&](const EntryFault&) noexcept {
              if (auto cur = current_[cpu.index()]) {
                terminate_running_thread(hw, cpu, *cur, 1u);
              }
            },
            [&](const EntryLine&) noexcept {},
            [&](const EntryIoFault&) noexcept {},
        },
        event);

    if (halted_) {
      return ExitHalt{*halted_};
    }

    return schedule_cpu(hw, cpu);
  }

  constexpr qstd::Optional<Completion> last_completion(GenId<ThreadTag> tid) const noexcept {
    auto t = arenas_.threads.get(tid);
    if (!t) return qstd::nullopt;
    return (*t)->last_completion;
  }

  constexpr qstd::Optional<GenId<ThreadTag>> current_thread(CpuId cpu) const noexcept {
    if (cpu.index() >= kMaxCpus) return qstd::nullopt;
    return current_[cpu.index()];
  }

  constexpr const KernelArenas& arenas() const noexcept { return arenas_; }
  constexpr const BootConfig& config() const noexcept { return config_; }

  // -------------------------------------------------------------------------
  // Continuous Invariant Verification
  // -------------------------------------------------------------------------
  constexpr qstd::Expected<void, InvariantError> check_invariants() const noexcept {
    if (!arenas_.frames.check_invariants()) {
      return qstd::Unexpected{InvariantError::FrameTableMalformed};
    }
    KernelThreadStore tstore{const_cast<KernelArenas*>(&arenas_)};
    if (!rq_check_invariants(rq_, tstore, arenas_.threads.high_water())) {
      return qstd::Unexpected{InvariantError::RunQueueMalformed};
    }
    KernelRangeStore rstore{const_cast<KernelArenas*>(&arenas_), config_.granule};
    for (usize i = 0; i < arenas_.regions.high_water(); ++i) {
      auto idx = *SlotIdx<RegionTag>::from_raw(static_cast<u32>(i));
      if (arenas_.regions.get_idx(idx) != nullptr) {
        if (!range_check_invariants(rstore, idx)) {
          return qstd::Unexpected{InvariantError::RegionTreeMalformed};
        }
      }
    }
    // Verify strict W^X on all mappings against their backing memory & region ceiling
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      auto idx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      const auto* mr = arenas_.mappings.get_idx(idx);
      if (mr == nullptr) continue;
      if (!mr->max_ceiling.allows(mr->prot)) {
        return qstd::Unexpected{InvariantError::WxViolation};
      }
      const auto* mem = arenas_.memories.get_idx(mr->memory);
      if (mem == nullptr || !page_prot_permitted_by(mr->prot, mem->max_prot)) {
        return qstd::Unexpected{InvariantError::WxViolation};
      }
    }
    // Recompute MemoryRecord::map_refs from live MappingRecords
    for (usize i = 0; i < arenas_.memories.high_water(); ++i) {
      auto midx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(i));
      const auto* mem = arenas_.memories.get_idx(midx);
      if (mem == nullptr) continue;
      u32 actual_maps = 0;
      for (usize j = 0; j < arenas_.mappings.high_water(); ++j) {
        auto map_idx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(j));
        if (const auto* mr = arenas_.mappings.get_idx(map_idx); mr != nullptr && mr->memory == midx) {
          ++actual_maps;
        }
      }
      if (actual_maps != mem->map_refs) {
        return qstd::Unexpected{InvariantError::MemoryMapRefsMismatch};
      }
    }
    // Recompute DomainRecord::live_threads and bounded quotas from live records
    for (usize i = 0; i < arenas_.domains.high_water(); ++i) {
      auto didx = *SlotIdx<DomainTag>::from_raw(static_cast<u32>(i));
      const auto* dom = arenas_.domains.get_idx(didx);
      if (dom == nullptr || dom->phase != DomainPhase::Alive) continue;

      u32 actual_threads = 0;
      u64 actual_objects = 0;
      u64 actual_frames = 0;

      for (usize j = 0; j < arenas_.threads.high_water(); ++j) {
        auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(j));
        if (const auto* t = arenas_.threads.get_idx(tidx); t != nullptr && t->domain.idx == didx) {
          ++actual_threads;
          ++actual_objects;
        }
      }
      if (actual_threads != dom->live_threads) {
        return qstd::Unexpected{InvariantError::LiveThreadsMismatch};
      }

      if (dom->budget.frames.is_bounded() || dom->budget.objects.is_bounded()) {
        for (usize j = 0; j < arenas_.domains.high_water(); ++j) {
          auto cidx = *SlotIdx<DomainTag>::from_raw(static_cast<u32>(j));
          const auto* child = arenas_.domains.get_idx(cidx);
          if (child != nullptr && child->parent && *child->parent == didx) {
            if (auto fl = child->budget.frames.limit()) actual_frames += fl->raw;
            if (auto ol = child->budget.objects.limit()) {
              actual_objects += (ol->raw == 0xFFFF'FFFFu) ? u64{0xFFFF'FFFFu} : (u64{ol->raw} + 1u);
            }
          }
        }
        for (usize j = 0; j < arenas_.scheds.high_water(); ++j) {
          auto sidx = *SlotIdx<SchedTag>::from_raw(static_cast<u32>(j));
          if (const auto* s = arenas_.scheds.get_idx(sidx); s != nullptr && s->owner.idx == didx) {
            ++actual_objects;
          }
        }
        for (usize j = 0; j < arenas_.memories.high_water(); ++j) {
          auto midx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(j));
          if (const auto* m = arenas_.memories.get_idx(midx); m != nullptr && m->owner.idx == didx) {
            ++actual_objects;
            actual_frames += m->page_count.raw();
          }
        }
        for (usize j = 0; j < arenas_.regions.high_water(); ++j) {
          auto ridx = *SlotIdx<RegionTag>::from_raw(static_cast<u32>(j));
          if (const auto* r = arenas_.regions.get_idx(ridx);
              r != nullptr && r->owner.idx == didx && r->parent.has_value()) {
            ++actual_objects;
          }
        }
        for (usize j = 0; j < arenas_.mappings.high_water(); ++j) {
          auto map_idx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(j));
          if (const auto* mr = arenas_.mappings.get_idx(map_idx)) {
            if (const auto* r = arenas_.regions.get_idx(mr->region);
                r != nullptr && r->owner.idx == didx) {
              ++actual_objects;
            }
          }
        }
        if (dom->budget.frames.is_bounded() && actual_frames != dom->budget.frames.used().raw) {
          return qstd::Unexpected{InvariantError::QuotaMismatch};
        }
        if (dom->budget.objects.is_bounded() && actual_objects != dom->budget.objects.used().raw) {
          return qstd::Unexpected{InvariantError::QuotaMismatch};
        }
      }
    }
    // Verify running CPU pointers match ThreadActive(ExecRunning(cpu))
    for (usize c = 0; c < config_.cpus; ++c) {
      if (auto cur = current_[c]) {
        auto t = arenas_.threads.get(*cur);
        if (!t) return qstd::Unexpected{InvariantError::CpuStateMismatch};
        const auto* act = (*t)->lifecycle.get_if<ThreadActive>();
        if (act == nullptr) return qstd::Unexpected{InvariantError::CpuStateMismatch};
        const auto* run = act->exec.get_if<ExecRunning>();
        if (run == nullptr || run->cpu.index() != c) {
          return qstd::Unexpected{InvariantError::CpuStateMismatch};
        }
      }
    }
    return {};
  }

 private:
  explicit Kernel(BootConfig cfg, KernelArenas&& arenas) noexcept
      : config_(cfg), arenas_(qstd::move(arenas)) {}

  // -------------------------------------------------------------------------
  // Capability & Quota helpers
  // -------------------------------------------------------------------------
  qstd::Expected<HandleId, SyscallError> cap_insert(
      SlotIdx<DomainTag> dom_idx, Capability cap) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr || dom->phase != DomainPhase::Alive) {
      return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    }
    auto h = cap_table_insert(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, cap);
    if (!h) return qstd::Unexpected{SyscallError{h.error()}};
    ++dom->live_caps;
    if (const auto* mc = cap.get_if<MemoryCap>()) {
      if (auto* m = arenas_.memories.get_idx_mut(mc->id.idx)) {
        ++m->handle_refs;
      }
    }
    return *h;
  }

  qstd::Expected<Capability, SyscallError> cap_lookup(
      SlotIdx<DomainTag> dom_idx, HandleId h) const noexcept {
    const auto* dom = arenas_.domains.get_idx(dom_idx);
    if (dom == nullptr || dom->phase != DomainPhase::Alive) {
      return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    }
    return cap_table_lookup(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, h);
  }

  // -------------------------------------------------------------------------
  // Typed capability resolvers (mirroring Swift CapOps.swift)
  // -------------------------------------------------------------------------
  template <typename Tag, typename Rights>
  struct ResolvedCap {
    GenId<Tag> id;
    Rights rights;
  };

  qstd::Expected<ResolvedCap<DomainTag, DomainRights>, SyscallError> resolve_domain(
      SlotIdx<DomainTag> dom_idx, HandleId h, DomainRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<DomainCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.domains.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<DomainTag, DomainRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<RegionTag, RegionRights>, SyscallError> resolve_region(
      SlotIdx<DomainTag> dom_idx, HandleId h, RegionRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<RegionCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.regions.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<RegionTag, RegionRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<MemoryTag, MemoryRights>, SyscallError> resolve_memory(
      SlotIdx<DomainTag> dom_idx, HandleId h, MemoryRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<MemoryCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.memories.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<MemoryTag, MemoryRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<ThreadTag, ThreadRights>, SyscallError> resolve_thread(
      SlotIdx<DomainTag> dom_idx, HandleId h, ThreadRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<ThreadCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.threads.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<ThreadTag, ThreadRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<SchedTag, SchedRights>, SyscallError> resolve_sched(
      SlotIdx<DomainTag> dom_idx, HandleId h, SchedRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<SchedCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.scheds.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<SchedTag, SchedRights>{c->id, c->rights};
  }

  static constexpr MemoryRights memory_rights_for(PageProt max_prot) noexcept {
    MemoryRights r = MemoryRights(MemoryRight::Copy) |
                     MemoryRights(MemoryRight::Read) |
                     MemoryRights(MemoryRight::Clone) |
                     MemoryRights(MemoryRight::Dma) |
                     MemoryRights(MemoryRight::Destroy);
    if (max_prot == PageProt::ReadWrite) {
      r = r | MemoryRights(MemoryRight::Write);
    } else if (max_prot == PageProt::ReadExec) {
      r = r | MemoryRights(MemoryRight::Exec);
    }
    return r;
  }

  static constexpr RegionRights region_rights_for(ProtSet ceiling) noexcept {
    RegionRights r = RegionRights(RegionRight::Copy) |
                     RegionRights(RegionRight::Subregion) |
                     RegionRights(RegionRight::Destroy);
    if (ceiling.allows(PageProt::ReadOnly)) {
      r = r | RegionRights(RegionRight::MapRo);
    }
    if (ceiling.allows(PageProt::ReadWrite)) {
      r = r | RegionRights(RegionRight::MapRw);
    }
    if (ceiling.allows(PageProt::ReadExec)) {
      r = r | RegionRights(RegionRight::MapRx);
    }
    return r;
  }

  static constexpr RegionRights region_right_for_prot(PageProt prot) noexcept {
    switch (prot) {
      case PageProt::None:
      case PageProt::ReadOnly: return RegionRights(RegionRight::MapRo);
      case PageProt::ReadWrite: return RegionRights(RegionRight::MapRw);
      case PageProt::ReadExec: return RegionRights(RegionRight::MapRx);
    }
    return RegionRights(RegionRight::MapRo);
  }

  template <HwDevice H>
  void sweep_draining_frames(const H& hw) noexcept {
    for (usize i = 0; i < arenas_.frames.capacity(); ++i) {
      auto fidx = *SlotIdx<FrameTag>::from_raw(static_cast<u32>(i));
      auto view = arenas_.frames.get(fidx);
      if (!view) continue;
      if (const auto* dr = view->get_if<FrameDraining>()) {
        if (hw.flush_status(FlushEpoch{static_cast<u64>(dr->pending_drain.raw())}) == SyncStatus::Done) {
          (void)arenas_.frames.finish_drain(fidx);
        }
      }
    }
  }

  qstd::Expected<void, SyscallError> charge_objects(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr) return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    auto next = dom->budget.objects.charge(ObjectCount{count});
    if (!next) return qstd::Unexpected{SyscallError{ResourceError::BudgetExceeded}};
    dom->budget.objects = *next;
    return {};
  }

  void refund_objects(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    if (auto* dom = arenas_.domains.get_idx_mut(dom_idx)) {
      if (auto next = dom->budget.objects.refund(ObjectCount{count})) {
        dom->budget.objects = *next;
      }
    }
  }

  qstd::Expected<void, SyscallError> charge_frames(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr) return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    auto next = dom->budget.frames.charge(FrameCount{count});
    if (!next) return qstd::Unexpected{SyscallError{ResourceError::BudgetExceeded}};
    dom->budget.frames = *next;
    return {};
  }

  void refund_frames(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    if (auto* dom = arenas_.domains.get_idx_mut(dom_idx)) {
      if (auto next = dom->budget.frames.refund(FrameCount{count})) {
        dom->budget.frames = *next;
      }
    }
  }

  // -------------------------------------------------------------------------
  // Memory page table helpers
  // -------------------------------------------------------------------------
  qstd::Optional<SlotIdx<FrameTag>> mem_get_frame(SlotIdx<MemoryTag> mem_idx, u32 page) const noexcept {
    const auto* m = arenas_.memories.get_idx(mem_idx);
    if (m == nullptr || page >= m->page_count.raw()) return qstd::nullopt;
    auto cur = m->pages_head;
    u32 chunk_num = page / static_cast<u32>(kPageChunkEntries);
    const usize offset = static_cast<usize>(page % static_cast<u32>(kPageChunkEntries));
    while (chunk_num > 0 && cur) {
      const auto* c = arenas_.page_chunks.get_idx(*cur);
      if (c == nullptr) return qstd::nullopt;
      cur = c->next;
      --chunk_num;
    }
    if (!cur) return qstd::nullopt;
    const auto* c = arenas_.page_chunks.get_idx(*cur);
    return c ? c->entries[offset].frame : qstd::nullopt;
  }

  template <HwDevice H>
  void release_memory_if_unreferenced(
      const H& hw,
      SlotIdx<MemoryTag> mem_idx,
      qstd::Optional<FlushEpoch> pending_flush = qstd::nullopt) noexcept {
    auto* m = arenas_.memories.get_idx_mut(mem_idx);
    if (m == nullptr || m->handle_refs > 0 || m->map_refs > 0) return;
    const auto owner = m->owner;
    const u32 pages = m->page_count.raw();
    qstd::Optional<SlotIdx<DrainTag>> drain_tag{};
    if (pending_flush && hw.flush_status(*pending_flush) == SyncStatus::Pending) {
      drain_tag = SlotIdx<DrainTag>::from_raw(static_cast<u32>(pending_flush->raw));
    }
    auto cur = m->pages_head;
    while (cur) {
      const SlotIdx<PageChunkTag> cid = *cur;
      qstd::Optional<SlotIdx<PageChunkTag>> next{};
      if (const auto* chunk = arenas_.page_chunks.get_idx(cid)) {
        next = chunk->next;
        for (usize i = 0; i < kPageChunkEntries; ++i) {
          if (chunk->entries[i].frame) {
            if (drain_tag) {
              arenas_.frames.dec_sharer_or_drain(*chunk->entries[i].frame, *drain_tag);
            } else {
              arenas_.frames.dec_sharer(*chunk->entries[i].frame);
            }
          }
        }
      }
      arenas_.page_chunks.release(cid);
      cur = next;
    }
    arenas_.memories.release(mem_idx);
    refund_frames(owner.idx, pages);
    refund_objects(owner.idx, 1u);
  }

  // -------------------------------------------------------------------------
  // Core Syscall Implementations (Vertical Slice)
  // -------------------------------------------------------------------------
  template <HwDevice H>
  qstd::Expected<void, SyscallError> sys_cap_close_one(
      const H& hw, SlotIdx<DomainTag> dom_idx, HandleId h) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr) return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    auto removed = cap_table_remove(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, h);
    if (!removed) return qstd::Unexpected{removed.error()};
    if (dom->live_caps > 0) --dom->live_caps;
    if (const auto* mc = removed->get_if<MemoryCap>()) {
      if (auto* m = arenas_.memories.get_idx_mut(mc->id.idx)) {
        if (m->handle_refs > 0) --m->handle_refs;
      }
      release_memory_if_unreferenced(hw, mc->id.idx);
    }
    return {};
  }

  template <HwDevice H>
  qstd::Expected<HandleId, SyscallError> sys_mem_create(
      H& hw,
      GenId<DomainTag> dom,
      NonZeroU32 pages,
      PageProt prot,
      CoherenceClass coh,
      qstd::Optional<HandleId> target) noexcept {
    GenId<DomainTag> owner_dom = dom;
    if (target) {
      auto resolved = resolve_domain(dom.idx, *target, DomainRights(DomainRight::Install));
      if (!resolved) return qstd::Unexpected{resolved.error()};
      owner_dom = resolved->id;
    }
    sweep_draining_frames(hw);
    if (auto f = charge_frames(owner_dom.idx, pages.raw()); !f) return qstd::Unexpected{f.error()};
    if (auto c = charge_objects(owner_dom.idx, 1u); !c) {
      refund_frames(owner_dom.idx, pages.raw());
      return qstd::Unexpected{c.error()};
    }

    const u64 num_chunks =
        (static_cast<u64>(pages.raw()) + static_cast<u64>(kPageChunkEntries) - 1u) /
        static_cast<u64>(kPageChunkEntries);
    const usize avail_chunks = arenas_.page_chunks.capacity() - arenas_.page_chunks.live_count();
    if (pages.raw() > arenas_.frames.free_count() || num_chunks > static_cast<u64>(avail_chunks)) {
      refund_frames(owner_dom.idx, pages.raw());
      refund_objects(owner_dom.idx, 1u);
      return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
    }

    qstd::Optional<SlotIdx<PageChunkTag>> head{};
    qstd::Optional<SlotIdx<PageChunkTag>> tail{};
    u32 remaining = pages.raw();

    auto rollback_chunks = [&]() noexcept {
      auto cur = head;
      while (cur) {
        const SlotIdx<PageChunkTag> cid = *cur;
        qstd::Optional<SlotIdx<PageChunkTag>> next{};
        if (const auto* chunk = arenas_.page_chunks.get_idx(cid)) {
          next = chunk->next;
          for (usize i = 0; i < kPageChunkEntries; ++i) {
            if (chunk->entries[i].frame) {
              arenas_.frames.dec_sharer(*chunk->entries[i].frame);
            }
          }
        }
        arenas_.page_chunks.release(cid);
        cur = next;
      }
      refund_frames(owner_dom.idx, pages.raw());
      refund_objects(owner_dom.idx, 1u);
    };

    for (u64 ci = 0; ci < num_chunks; ++ci) {
      PageChunkRecord chunk{};
      const u32 take = qstd::min_val(remaining, static_cast<u32>(kPageChunkEntries));
      for (u32 pi = 0; pi < take; ++pi) {
        auto frame = arenas_.frames.alloc();
        if (!frame) {
          for (u32 k = 0; k < pi; ++k) {
            if (chunk.entries[k].frame) arenas_.frames.dec_sharer(*chunk.entries[k].frame);
          }
          rollback_chunks();
          return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
        }
        hw.zero(arenas_.frames.phys_of(*frame));
        chunk.entries[pi] = PageEntry{*frame, false};
      }
      auto cid = arenas_.page_chunks.alloc(chunk);
      if (!cid) {
        for (u32 k = 0; k < take; ++k) {
          if (chunk.entries[k].frame) arenas_.frames.dec_sharer(*chunk.entries[k].frame);
        }
        rollback_chunks();
        return qstd::Unexpected{SyscallError{cid.error()}};
      }
      if (tail) {
        if (auto* t = arenas_.page_chunks.get_idx_mut(*tail)) t->next = cid->idx;
      } else {
        head = cid->idx;
      }
      tail = cid->idx;
      remaining -= take;
    }

    auto mid = arenas_.memories.alloc(MemoryRecord{
        .owner = owner_dom,
        .page_count = pages,
        .max_prot = prot,
        .coherence = coh,
        .pages_head = head,
        .handle_refs = 0,
        .map_refs = 0,
    });
    if (!mid) {
      rollback_chunks();
      return qstd::Unexpected{SyscallError{mid.error()}};
    }
    auto h = cap_insert(dom.idx, MemoryCap{*mid, memory_rights_for(prot)});
    if (!h) {
      arenas_.memories.release(mid->idx);
      rollback_chunks();
      return qstd::Unexpected{h.error()};
    }
    return *h;
  }

  template <HwDevice H>
  qstd::Expected<HandleId, SyscallError> sys_mem_clone_cow(
      H& hw,
      GenId<DomainTag> dom,
      HandleId src_h,
      qstd::Optional<PageProt> req_prot,
      qstd::Optional<HandleId> target) noexcept {
    auto resolved = resolve_memory(dom.idx, src_h, MemoryRights(MemoryRight::Clone));
    if (!resolved) return qstd::Unexpected{resolved.error()};
    auto src_mem_res = arenas_.memories.get(resolved->id);
    if (!src_mem_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const MemoryRecord src = **src_mem_res;
    const PageProt out_prot = req_prot.value_or(src.max_prot);

    // W^X exec minting requires Read right + DomainPolicy::exec_mint == Allow
    if (out_prot == PageProt::ReadExec && src.max_prot != PageProt::ReadExec) {
      if (!resolved->rights.contains(MemoryRight::Read)) {
        return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
      }
      const auto* d = arenas_.domains.get_idx(dom.idx);
      if (d == nullptr || d->policy.exec_mint != PolicyRule::Allow) {
        return qstd::Unexpected{SyscallError{PolicyError::Denied}};
      }
    }

    auto dst_h = sys_mem_create(hw, dom, src.page_count, out_prot, src.coherence, target);
    if (!dst_h) return qstd::Unexpected{dst_h.error()};
    auto dst_cap = cap_lookup(dom.idx, *dst_h);
    if (!dst_cap || !dst_cap->template holds<MemoryCap>()) {
      return qstd::Unexpected{SyscallError{CapError::Revoked}};
    }
    const auto dst_mid = dst_cap->template get<MemoryCap>().id;

    // Copy contents frame-by-frame and sync icache for ReadExec
    for (u32 p = 0; p < src.page_count.raw(); ++p) {
      auto sf = mem_get_frame(resolved->id.idx, p);
      auto df = mem_get_frame(dst_mid.idx, p);
      if (sf && df) {
        const PhysFrame spf = arenas_.frames.phys_of(*sf);
        const PhysFrame dpf = arenas_.frames.phys_of(*df);
        hw.copy(spf, dpf);
        if (out_prot == PageProt::ReadExec) {
          hw.sync_instructions(dpf);
        }
      }
    }
    return *dst_h;
  }

  template <HwDevice H>
  qstd::Expected<Va, SyscallError> sys_region_map_one(
      H& hw,
      GenId<DomainTag> dom,
      HandleId reg_h,
      HandleId mem_h,
      MemPage backing_page,
      qstd::Optional<RegionPage> va_page,
      NonZeroU32 pages,
      PageProt prot) noexcept {
    auto rres = resolve_region(dom.idx, reg_h, region_right_for_prot(prot));
    if (!rres) return qstd::Unexpected{rres.error()};
    auto reg_res = arenas_.regions.get(rres->id);
    if (!reg_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const RegionRecord reg_copy = **reg_res;

    MemoryRights req_mem = MemoryRights(MemoryRight::Read);
    if (page_prot_is_writable(prot)) req_mem = req_mem | MemoryRights(MemoryRight::Write);
    if (page_prot_is_executable(prot)) req_mem = req_mem | MemoryRights(MemoryRight::Exec);
    auto mres = resolve_memory(dom.idx, mem_h, req_mem);
    if (!mres) return qstd::Unexpected{mres.error()};
    auto mem_res = arenas_.memories.get(mres->id);
    if (!mem_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const MemoryRecord mem_copy = **mem_res;

    u32 end_pg = 0;
    if (qstd::add_overflow(backing_page.raw, pages.raw(), end_pg) ||
        end_pg > mem_copy.page_count.raw()) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    ProtSet handle_set = ProtSet::empty();
    if (mres->rights.contains(MemoryRight::Read)) handle_set = handle_set | ProtSet::read();
    if (mres->rights.contains(MemoryRight::Write)) handle_set = handle_set | ProtSet::write();
    if (mres->rights.contains(MemoryRight::Exec)) handle_set = handle_set | ProtSet::exec();
    const ProtSet max_ceiling =
        reg_copy.ceiling.intersect(handle_set).intersect(ProtSet::ceiling_of(mem_copy.max_prot));
    if (!max_ceiling.allows(prot)) {
      return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
    }

    const u64 gran = granule_bytes(config_.granule);
    u64 byte_len = 0;
    if (qstd::mul_overflow(static_cast<u64>(pages.raw()), gran, byte_len)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    KernelRangeStore rstore{&arenas_, config_.granule};
    qstd::Optional<VaRange> target_range{};
    if (va_page) {
      u64 byte_off = 0;
      if (qstd::mul_overflow(va_page->raw, gran, byte_off)) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      auto start = reg_copy.range.base.checked_add(byte_off);
      if (!start) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      target_range = VaRange::create(*start, byte_len);
      if (!target_range || !reg_copy.range.contains(*target_range)) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      if (range_has_overlap(rstore, rres->id.idx, *target_range)) {
        return qstd::Unexpected{SyscallError{ValidationError::Conflict}};
      }
    } else {
      target_range = range_find_gap(rstore, rres->id.idx, byte_len);
      if (!target_range) {
        return qstd::Unexpected{SyscallError{ValidationError::Conflict}};
      }
    }

    if (auto c = charge_objects(reg_copy.owner.idx, 1u); !c) {
      return qstd::Unexpected{c.error()};
    }

    auto mid_rec = arenas_.mappings.alloc(MappingRecord{
        .region = rres->id.idx,
        .va_range = *target_range,
        .link = RangeLink::empty(),
        .memory = mres->id.idx,
        .page_offset = backing_page,
        .prot = prot,
        .max_ceiling = max_ceiling,
    });
    if (!mid_rec) {
      refund_objects(reg_copy.owner.idx, 1u);
      return qstd::Unexpected{SyscallError{mid_rec.error()}};
    }

    // Install PTEs in hardware
    for (u32 i = 0; i < pages.raw(); ++i) {
      auto frame = mem_get_frame(mres->id.idx, backing_page.raw + i);
      if (!frame) {
        for (u32 j = 0; j < i; ++j) {
          hw.unmap(reg_copy.owner.idx, Va{target_range->base.raw + static_cast<u64>(j) * gran});
          if (auto pf = mem_get_frame(mres->id.idx, backing_page.raw + j)) {
            arenas_.frames.dec_map_ref(*pf);
          }
        }
        arenas_.mappings.release(mid_rec->idx);
        refund_objects(reg_copy.owner.idx, 1u);
        return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
      }
      const Va page_va{target_range->base.raw + static_cast<u64>(i) * gran};
      if (auto mr = hw.map(reg_copy.owner.idx, page_va, arenas_.frames.phys_of(*frame), prot,
                           mem_copy.coherence);
          !mr) {
        for (u32 j = 0; j < i; ++j) {
          hw.unmap(reg_copy.owner.idx, Va{target_range->base.raw + static_cast<u64>(j) * gran});
          if (auto pf = mem_get_frame(mres->id.idx, backing_page.raw + j)) {
            arenas_.frames.dec_map_ref(*pf);
          }
        }
        arenas_.mappings.release(mid_rec->idx);
        refund_objects(reg_copy.owner.idx, 1u);
        return qstd::Unexpected{SyscallError{mr.error()}};
      }
      (void)arenas_.frames.inc_map_ref(*frame);
    }

    range_insert_entry(rstore, rres->id.idx, RangeEntryMapping{mid_rec->idx});
    if (auto* m = arenas_.memories.get_idx_mut(mres->id.idx)) {
      ++m->map_refs;
    }
    return target_range->base;
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> sys_region_protect_one(
      H& hw,
      GenId<DomainTag> dom,
      HandleId reg_h,
      Va va,
      NonZeroU32 pages,
      PageProt prot) noexcept {
    auto rres = resolve_region(dom.idx, reg_h, region_right_for_prot(prot));
    if (!rres) return qstd::Unexpected{rres.error()};
    auto reg_res = arenas_.regions.get(rres->id);
    if (!reg_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const RegionRecord reg_copy = **reg_res;

    const u64 gran = granule_bytes(config_.granule);
    if ((va.raw & (gran - 1u)) != 0) {
      return qstd::Unexpected{SyscallError{ValidationError::UnalignedAddress}};
    }
    u64 byte_len = 0;
    if (qstd::mul_overflow(static_cast<u64>(pages.raw()), gran, byte_len)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    auto req_range = VaRange::create(va, byte_len);
    if (!req_range || !reg_copy.range.contains(*req_range)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    KernelRangeStore rstore{&arenas_, config_.granule};
    auto entry = range_first_ending_after(rstore, rres->id.idx, va);
    if (!entry || !entry->holds<RangeEntryMapping>()) {
      return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
    }
    const auto map_idx = entry->get<RangeEntryMapping>().id;
    auto* mr = arenas_.mappings.get_idx_mut(map_idx);
    if (mr == nullptr || mr->va_range != *req_range) {
      return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
    }
    if (!mr->max_ceiling.allows(prot)) {
      return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
    }
    const auto* mem = arenas_.memories.get_idx(mr->memory);
    if (mem == nullptr || !page_prot_permitted_by(prot, mem->max_prot)) {
      return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
    }
    mr->prot = prot;
    for (u32 i = 0; i < pages.raw(); ++i) {
      hw.protect(reg_copy.owner.idx, Va{va.raw + static_cast<u64>(i) * gran}, prot);
    }
    (void)hw.flush(reg_copy.owner.idx);
    return {};
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> sys_region_unmap_one(
      H& hw, GenId<DomainTag> dom, HandleId reg_h, Va va, NonZeroU32 pages) noexcept {
    auto rres = resolve_region(dom.idx, reg_h, RegionRights(RegionRight::MapRo));
    if (!rres) return qstd::Unexpected{rres.error()};
    auto reg_res = arenas_.regions.get(rres->id);
    if (!reg_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const RegionRecord reg_copy = **reg_res;

    const u64 gran = granule_bytes(config_.granule);
    if ((va.raw & (gran - 1u)) != 0) {
      return qstd::Unexpected{SyscallError{ValidationError::UnalignedAddress}};
    }
    u64 byte_len = 0;
    if (qstd::mul_overflow(static_cast<u64>(pages.raw()), gran, byte_len)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    auto req_range = VaRange::create(va, byte_len);
    if (!req_range || !reg_copy.range.contains(*req_range)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    KernelRangeStore rstore{&arenas_, config_.granule};
    auto entry = range_first_ending_after(rstore, rres->id.idx, va);
    if (!entry || !entry->holds<RangeEntryMapping>()) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    const auto map_idx = entry->get<RangeEntryMapping>().id;
    const auto* mr = arenas_.mappings.get_idx(map_idx);
    if (mr == nullptr || mr->va_range != *req_range) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    const auto mem_idx = mr->memory;
    const auto backing_page = mr->page_offset;

    for (u32 i = 0; i < pages.raw(); ++i) {
      hw.unmap(reg_copy.owner.idx, Va{va.raw + static_cast<u64>(i) * gran});
      if (auto pf = mem_get_frame(mem_idx, backing_page.raw + i)) {
        arenas_.frames.dec_map_ref(*pf);
      }
    }
    const FlushEpoch ep = hw.flush(reg_copy.owner.idx);
    range_remove_entry(rstore, rres->id.idx, RangeEntryMapping{map_idx});
    arenas_.mappings.release(map_idx);
    refund_objects(reg_copy.owner.idx, 1u);
    if (auto* m = arenas_.memories.get_idx_mut(mem_idx)) {
      if (m->map_refs > 0) --m->map_refs;
    }
    release_memory_if_unreferenced(hw, mem_idx, ep);
    return {};
  }

  // -------------------------------------------------------------------------
  // Syscall Dispatcher
  // -------------------------------------------------------------------------
  template <HwDevice H>
  void handle_syscall(H& hw, CpuId cpu, u32 number, const qstd::Array<u64, 6>& args) noexcept {
    auto cur_opt = current_[cpu.index()];
    if (!cur_opt) return;
    const GenId<ThreadTag> tid = *cur_opt;
    auto t_res = arenas_.threads.get(tid);
    if (!t_res) return;
    const GenId<DomainTag> dom = (*t_res)->domain;

    auto set_comp = [&](Completion c) noexcept {
      if (auto* t = arenas_.threads.get_idx_mut(tid.idx)) {
        t->last_completion = c;
      }
    };

    auto decoded = abi::decode(number, args);
    if (!decoded) {
      set_comp(Completion{decoded.error().status(), 0, 0, 0});
      return;
    }

    auto ok = [&](u64 r0 = 0, u64 r1 = 0, u64 r2 = 0) noexcept {
      set_comp(Completion{Status::Ok, r0, r1, r2});
    };
    auto err = [&](SyscallError e) noexcept {
      set_comp(Completion{e.status(), 0, 0, 0});
    };

    qstd::visit(
        qstd::Overloaded{
            [&](const req::TimeNow&) noexcept { ok(now_.ns); },

            [&](const req::DebugOp& r) noexcept {
              if (r.op == 0) {
                hw.debug_mark(r.a, r.b);
                ok();
              } else if (r.op == 1) {
                if (dom != root_domain_) {
                  err(ValidationError::Unsupported);
                  return;
                }
                halted_ = static_cast<u8>(r.a & 0xFFu);
                ok();
              } else {
                err(ValidationError::InvalidOpcode);
              }
            },

            [&](const req::CapInfo& r) noexcept {
              auto cap = cap_lookup(dom.idx, r.h);
              if (!cap) { err(cap.error()); return; }
              ok(static_cast<u64>(cap_kind(*cap)),
                 static_cast<u64>(cap_rights_bits(*cap)),
                 cap_object_id(*cap));
            },

            [&](const req::CapAttenuate& r) noexcept {
              auto cap = cap_lookup(dom.idx, r.h);
              if (!cap) { err(cap.error()); return; }
              auto att = cap_attenuate_bits(*cap, r.mask);
              if (!att) { err(CapError::InsufficientRights); return; }
              auto* d = arenas_.domains.get_idx_mut(dom.idx);
              if (d == nullptr) { err(StateError::PeerDead); return; }
              auto loc = cap_slot_loc(d->cap_table, arenas_.cap_dirs, r.h.index);
              if (!loc) { err(CapError::BadHandle); return; }
              if (auto* ch = arenas_.cap_chunks.get_idx_mut(loc->chunk)) {
                if (auto* lv = ch->slots[loc->offset].get_if<CapSlotLive>()) {
                  lv->cap = *att;
                  ok();
                  return;
                }
              }
              err(CapError::BadHandle);
            },

            [&](const req::CapClose& r) noexcept {
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * CloseItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, CloseItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchCapClose{}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  auto cr = sys_cap_close_one(hw, dom.idx, item->get<ItemClose>().h);
                  st = cr ? Status::Ok : cr.error().status();
                }
                write_u32_le(buf, 0, static_cast<u32>(st));
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st == Status::Ok) ++done;
              }
              ok(done);
            },

            [&](const req::CapCopy& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dst, DomainRights(DomainRight::Install));
              if (!dres) { err(dres.error()); return; }
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * CopyItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, CopyItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchCapCopy{r.dst}, buf);
                Status st = Status::Ok;
                u64 new_h = 0;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ci = item->get<ItemCopy>();
                  auto src = cap_lookup(dom.idx, ci.h);
                  if (!src) {
                    st = src.error().status();
                  } else if (!cap_can_copy(*src)) {
                    st = Status::NoRights;
                  } else if (auto att = cap_attenuate_bits(*src, ci.mask); !att) {
                    st = Status::NoRights;
                  } else if (auto ins = cap_insert(dres->id.idx, *att); !ins) {
                    st = ins.error().status();
                  } else {
                    new_h = ins->raw();
                    ++done;
                  }
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                write_u64_le(buf, 0x10, new_h);
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st != Status::Ok) break;
              }
              ok(done);
            },

            [&](const req::DomainCreate& r) noexcept {
              const auto* parent = arenas_.domains.get_idx(dom.idx);
              if (parent == nullptr) { err(StateError::PeerDead); return; }
              if (parent->policy.spawn_domain != PolicyRule::Allow) {
                err(PolicyError::Denied); return;
              }
              DomainPolicy child_pol = parent->policy;
              if (r.policy) {
                qstd::Array<u8, DomainPolicyWire::kSize> pbuf{};
                if (!hw.read_user(dom.idx, *r.policy, pbuf)) {
                  err(ValidationError::InvalidRange); return;
                }
                const auto pw = DomainPolicyWire::from_bytes(pbuf);
                auto em = policy_rule_from_wire(pw.exec_mint);
                auto sd = policy_rule_from_wire(pw.spawn_domain);
                auto hl = policy_rule_from_wire(pw.hardware_lease);
                auto bh = bad_handle_action_from_wire(pw.bad_handle);
                if (!em || !sd || !hl || !bh || pw.reserved != 0) {
                  err(ValidationError::InvalidFlags); return;
                }
                child_pol = DomainPolicy{*em, *sd, *hl, *bh};
                if (!child_pol.narrows(parent->policy)) {
                  err(PolicyError::Denied); return;
                }
              }
              // Charge parent for child's carved quotas + 1 object (saturating to prevent wrap)
              const u32 obj_charge =
                  (r.objects.raw == 0xFFFF'FFFFu) ? 0xFFFF'FFFFu : (r.objects.raw + 1u);
              if (auto f = charge_frames(dom.idx, r.frames.raw); !f) {
                err(f.error()); return;
              }
              if (auto c = charge_objects(dom.idx, obj_charge); !c) {
                refund_frames(dom.idx, r.frames.raw);
                err(c.error()); return;
              }
              auto child_id = arenas_.domains.alloc(DomainRecord{
                  .parent = dom.idx,
                  .policy = child_pol,
                  .budget = DomainBudget::bounded(r.frames, r.objects),
                  .root_region = qstd::nullopt,
                  .cap_table = CapChunkList::empty(),
                  .live_caps = 0,
                  .live_threads = 0,
                  .phase = DomainPhase::Alive,
              });
              if (!child_id) {
                refund_frames(dom.idx, r.frames.raw);
                refund_objects(dom.idx, obj_charge);
                err(child_id.error()); return;
              }
              if (auto sp = hw.space_create(child_id->idx); !sp) {
                arenas_.domains.release(child_id->idx);
                refund_frames(dom.idx, r.frames.raw);
                refund_objects(dom.idx, obj_charge);
                err(sp.error()); return;
              }
              auto reg_id = arenas_.regions.alloc(RegionRecord{
                  .owner = *child_id,
                  .parent = qstd::nullopt,
                  .range = config_.user,
                  .ceiling = ProtSet::all(),
                  .entries = qstd::nullopt,
                  .link = RangeLink::empty(),
                  .depth = 0u,
              });
              if (!reg_id) {
                (void)hw.space_retire(child_id->idx);
                arenas_.domains.release(child_id->idx);
                refund_frames(dom.idx, r.frames.raw);
                refund_objects(dom.idx, obj_charge);
                err(reg_id.error()); return;
              }
              if (auto* cd = arenas_.domains.get_idx_mut(child_id->idx)) {
                cd->root_region = reg_id->idx;
              }
              auto rollback_child = [&]() noexcept {
                if (auto* cd = arenas_.domains.get_idx_mut(child_id->idx)) {
                  auto ch = cd->cap_table.head;
                  while (ch) {
                    auto next = arenas_.cap_chunks.get_idx(*ch) ? arenas_.cap_chunks.get_idx(*ch)->next : qstd::nullopt;
                    arenas_.cap_chunks.release(*ch);
                    ch = next;
                  }
                  auto dr = cd->cap_table.dirs;
                  while (dr) {
                    auto next = arenas_.cap_dirs.get_idx(*dr) ? arenas_.cap_dirs.get_idx(*dr)->next : qstd::nullopt;
                    arenas_.cap_dirs.release(*dr);
                    dr = next;
                  }
                }
                arenas_.regions.release(reg_id->idx);
                (void)hw.space_retire(child_id->idx);
                arenas_.domains.release(child_id->idx);
                refund_frames(dom.idx, r.frames.raw);
                refund_objects(dom.idx, obj_charge);
              };
              auto self_ins = cap_insert(child_id->idx, DomainCap{*child_id, DomainRights::all()});
              if (!self_ins) {
                rollback_child();
                err(self_ins.error()); return;
              }
              auto dom_h = cap_insert(dom.idx, DomainCap{*child_id, DomainRights::all()});
              if (!dom_h) {
                rollback_child();
                err(dom_h.error()); return;
              }
              auto reg_h = cap_insert(
                  dom.idx, RegionCap{*reg_id, RegionRights::all().without(RegionRight::Destroy)});
              if (!reg_h) {
                (void)sys_cap_close_one(hw, dom.idx, *dom_h);
                rollback_child();
                err(reg_h.error()); return;
              }
              ok(dom_h->raw(), reg_h->raw(), 0u);
            },

            [&](const req::DomainInfo& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights::empty());
              if (!dres) { err(dres.error()); return; }
              auto d = arenas_.domains.get(dres->id);
              if (!d) { err(CapError::Revoked); return; }
              ok((*d)->budget.frames.used().raw, (*d)->budget.objects.used().raw, (*d)->live_threads);
            },

            [&](const req::DomainRootRegion& r) noexcept {
              const DomainRights req_rights =
                  (r.dom == HandleId::self_handle())
                      ? DomainRights::empty()
                      : DomainRights(DomainRight::Map);
              auto dres = resolve_domain(dom.idx, r.dom, req_rights);
              if (!dres) { err(dres.error()); return; }
              auto d = arenas_.domains.get(dres->id);
              if (!d || !(*d)->root_region) { err(CapError::Revoked); return; }
              const SlotIdx<RegionTag> root_ridx = *(*d)->root_region;
              auto rid = arenas_.regions.gen_id(root_ridx);
              const auto* rrec = arenas_.regions.get_idx(root_ridx);
              if (!rid || rrec == nullptr) { err(CapError::Revoked); return; }
              auto h = cap_insert(
                  dom.idx, RegionCap{*rid, RegionRights::all().without(RegionRight::Destroy)});
              if (!h) { err(h.error()); return; }
              ok(h->raw(), rrec->range.base.raw, rrec->range.len());
            },

            [&](const req::SchedCreate& r) noexcept {
              auto sres = resolve_sched(dom.idx, r.parent, SchedRights(SchedRight::Derive));
              if (!sres) { err(sres.error()); return; }
              auto parent_rec = arenas_.scheds.get(sres->id);
              if (!parent_rec) { err(CapError::Revoked); return; }
              const SchedCeiling parent_ceil = (*parent_rec)->ceiling;
              const FixedPriority init_prio =
                  (FixedPriority::default_priority() < parent_ceil.max_fixed_priority)
                      ? FixedPriority::default_priority()
                      : parent_ceil.max_fixed_priority;
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto sid = arenas_.scheds.alloc(SchedRecord{
                  .owner = dom,
                  .priority = init_prio,
                  .ceiling = parent_ceil,
                  .budget = r.budget,
                  .charge_parent = r.charge_parent,
                  .parent = sres->id.idx,
                  .runtime_ns = 0,
              });
              if (!sid) { refund_objects(dom.idx, 1u); err(sid.error()); return; }
              auto h = cap_insert(dom.idx, SchedCap{*sid, SchedRights::all()});
              if (!h) {
                arenas_.scheds.release(sid->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw());
            },

            [&](const req::SchedConfigure& r) noexcept {
              auto sres = resolve_sched(dom.idx, r.sched, SchedRights(SchedRight::Configure));
              if (!sres) { err(sres.error()); return; }
              auto s = arenas_.scheds.get_mut(sres->id);
              if (!s) { err(CapError::Revoked); return; }
              if (const auto* fp = r.op.get_if<SchedSetFixedPriority>()) {
                if (fp->priority > (*s)->ceiling.max_fixed_priority) {
                  err(PolicyError::Denied); return;
                }
                (*s)->priority = fp->priority;
                const Priority new_prio = fp->priority.as_priority();
                KernelThreadStore ts{&arenas_};
                for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
                  auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
                  if (auto* t = arenas_.threads.get_idx_mut(tidx)) {
                    if (auto* act = t->lifecycle.get_if<ThreadActive>();
                        act != nullptr && act->sched == sres->id.idx) {
                      if (auto* rdy = act->exec.get_if<ExecReady>()) {
                        rdy->queued_level = new_prio;
                      }
                    }
                  }
                  rq_sync(rq_, ts, tidx);
                }
                ok();
              } else if (const auto* sb = r.op.get_if<SchedSetBudget>()) {
                (*s)->budget = sb->spec;
                ok();
              } else {
                err(ValidationError::Unsupported);
              }
            },

            [&](const req::SchedBind& r) noexcept {
              auto tres = resolve_thread(dom.idx, r.thread, ThreadRights(ThreadRight::SchedBind));
              if (!tres) { err(tres.error()); return; }
              auto sres = resolve_sched(dom.idx, r.sched, SchedRights(SchedRight::Bind));
              if (!sres) { err(sres.error()); return; }
              auto t = arenas_.threads.get_mut(tres->id);
              auto s = arenas_.scheds.get(sres->id);
              if (!t || !s) { err(CapError::Revoked); return; }
              if (auto* act = (*t)->lifecycle.get_if<ThreadActive>()) {
                act->sched = sres->id.idx;
                if (auto* rdy = act->exec.get_if<ExecReady>()) {
                  rdy->queued_level = (*s)->base_priority();
                  KernelThreadStore ts{&arenas_};
                  rq_sync(rq_, ts, tres->id.idx);
                }
              }
              ok();
            },

            [&](const req::ThreadCreate& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Thread));
              if (!dres) { err(dres.error()); return; }
              if (auto c = charge_objects(dres->id.idx, 1u); !c) { err(c.error()); return; }
              auto new_tid = arenas_.threads.alloc(ThreadRecord{
                  .domain = dres->id,
                  .placement = PlacementFloating{cpu},
                  .lifecycle = ThreadCreated{r.pc, r.sp, r.arg},
                  .rq = RqLink::none(),
                  .last_completion = Completion{},
              });
              if (!new_tid) { refund_objects(dres->id.idx, 1u); err(new_tid.error()); return; }
              if (auto* target_d = arenas_.domains.get_idx_mut(dres->id.idx)) {
                ++target_d->live_threads;
              }
              auto h = cap_insert(dom.idx, ThreadCap{*new_tid, ThreadRights::all()});
              if (!h) {
                if (auto* target_d = arenas_.domains.get_idx_mut(dres->id.idx)) {
                  if (target_d->live_threads > 0) --target_d->live_threads;
                }
                arenas_.threads.release(new_tid->idx);
                refund_objects(dres->id.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw());
            },

            [&](const req::ThreadStart& r) noexcept {
              auto tres = resolve_thread(dom.idx, r.thread, ThreadRights(ThreadRight::Start));
              if (!tres) { err(tres.error()); return; }
              auto sres = resolve_sched(dom.idx, r.sched, SchedRights(SchedRight::Bind));
              if (!sres) { err(sres.error()); return; }
              auto s = arenas_.scheds.get(sres->id);
              auto t = arenas_.threads.get_mut(tres->id);
              if (!s || !t) { err(CapError::Revoked); return; }
              const auto* created = (*t)->lifecycle.get_if<ThreadCreated>();
              if (created == nullptr) { err(StateError::AlreadyStarted); return; }
              const UserPtr pc = created->entry_pc;
              const UserPtr sp = created->stack_sp;
              const u64 arg0 = created->arg0;

              if (const auto* pin = r.cpu.get_if<StartCpuPinned>()) {
                if (pin->cpu.index() >= config_.cpus) { err(ValidationError::InvalidRange); return; }
                (*t)->placement = PlacementPinned{pin->cpu};
              } else {
                (*t)->placement = PlacementFloating{cpu};
              }
              hw.thread_init(tres->id.idx, pc, sp, arg0);
              (*t)->lifecycle = ThreadActive{sres->id.idx, ExecReady{(*s)->base_priority()}, now_};
              KernelThreadStore ts{&arenas_};
              rq_sync(rq_, ts, tres->id.idx);
              ok();
            },

            [&](const req::ThreadYield&) noexcept {
              ok();
              demote_running_to_ready(cpu, tid);
            },

            [&](const req::ThreadExit& r) noexcept {
              ok();
              terminate_running_thread(hw, cpu, tid, r.code);
            },

            [&](const req::MemCreate& r) noexcept {
              auto h = sys_mem_create(hw, dom, r.pages, r.prot, r.coherence, r.target);
              if (!h) { err(h.error()); return; }
              ok(h->raw());
            },

            [&](const req::MemCloneCow& r) noexcept {
              auto h = sys_mem_clone_cow(hw, dom, r.mem, r.prot, r.target);
              if (!h) { err(h.error()); return; }
              ok(h->raw());
            },

            [&](const req::RegionCreate& r) noexcept {
              auto rres = resolve_region(dom.idx, r.parent, RegionRights(RegionRight::Subregion));
              if (!rres) { err(rres.error()); return; }
              auto preg = arenas_.regions.get(rres->id);
              if (!preg) { err(CapError::Revoked); return; }
              const RegionRecord pcopy = **preg;
              if (pcopy.depth >= kMaxRegionDepth) {
                err(ValidationError::InvalidRange); return;
              }
              if (!r.ceiling.subset_of(pcopy.ceiling)) {
                err(ValidationError::WxViolation); return;
              }
              const u64 gran = granule_bytes(config_.granule);
              u64 byte_len = 0;
              if (qstd::mul_overflow(static_cast<u64>(r.pages.raw()), gran, byte_len)) {
                err(ValidationError::InvalidRange); return;
              }
              KernelRangeStore rstore{&arenas_, config_.granule};
              qstd::Optional<VaRange> sub_range{};
              if (r.offset) {
                u64 byte_off = 0;
                if (qstd::mul_overflow(r.offset->raw, gran, byte_off)) {
                  err(ValidationError::InvalidRange); return;
                }
                auto start = pcopy.range.base.checked_add(byte_off);
                if (!start) { err(ValidationError::InvalidRange); return; }
                sub_range = VaRange::create(*start, byte_len);
                if (!sub_range || !pcopy.range.contains(*sub_range)) {
                  err(ValidationError::InvalidRange); return;
                }
                if (range_has_overlap(rstore, rres->id.idx, *sub_range)) {
                  err(ValidationError::Conflict); return;
                }
              } else {
                sub_range = range_find_gap(rstore, rres->id.idx, byte_len);
                if (!sub_range) { err(ValidationError::Conflict); return; }
              }
              if (auto c = charge_objects(pcopy.owner.idx, 1u); !c) { err(c.error()); return; }
              auto rid = arenas_.regions.alloc(RegionRecord{
                  .owner = pcopy.owner,
                  .parent = rres->id.idx,
                  .range = *sub_range,
                  .ceiling = r.ceiling,
                  .entries = qstd::nullopt,
                  .link = RangeLink::empty(),
                  .depth = static_cast<u8>(pcopy.depth + 1u),
              });
              if (!rid) { refund_objects(pcopy.owner.idx, 1u); err(rid.error()); return; }
              range_insert_entry(rstore, rres->id.idx, RangeEntryRegion{rid->idx});
              auto h = cap_insert(dom.idx, RegionCap{*rid, region_rights_for(r.ceiling)});
              if (!h) {
                range_remove_entry(rstore, rres->id.idx, RangeEntryRegion{rid->idx});
                arenas_.regions.release(rid->idx);
                refund_objects(pcopy.owner.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw(), sub_range->base.raw, 0u);
            },

            [&](const req::RegionMap& r) noexcept {
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * MapItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, MapItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchRegionMap{r.region}, buf);
                Status st = Status::Ok;
                u64 mapped_va = 0;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& mi = item->get<ItemMap>();
                  auto mres = sys_region_map_one(hw, dom, r.region, mi.backing, mi.backing_page,
                                                 mi.va_page, mi.pages, mi.prot);
                  if (!mres) {
                    st = mres.error().status();
                  } else {
                    mapped_va = mres->raw;
                    ++done;
                  }
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                write_u64_le(buf, 0x20, mapped_va);
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st != Status::Ok) break;
              }
              ok(done);
            },

            [&](const req::RegionUnmap& r) noexcept {
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * RangeItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, RangeItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchRegionUnmap{r.region}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ui = item->get<ItemUnmap>();
                  auto ures = sys_region_unmap_one(hw, dom, r.region, ui.va, ui.pages);
                  st = ures ? Status::Ok : ures.error().status();
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st == Status::Ok) ++done;
              }
              ok(done);
            },

            [&](const req::RegionProtect& r) noexcept {
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * RangeItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, RangeItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchRegionProtect{r.region}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& pi = item->get<ItemProtect>();
                  auto pres = sys_region_protect_one(hw, dom, r.region, pi.va, pi.pages, pi.prot);
                  st = pres ? Status::Ok : pres.error().status();
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st == Status::Ok) ++done;
              }
              ok(done);
            },

            [&](const auto&) noexcept { err(ValidationError::Unsupported); },
        },
        *decoded);
  }

  // -------------------------------------------------------------------------
  // Scheduler helpers
  // -------------------------------------------------------------------------
  void demote_running_to_ready(CpuId cpu, GenId<ThreadTag> tid) noexcept {
    if (auto* t = arenas_.threads.get_idx_mut(tid.idx)) {
      if (auto* act = t->lifecycle.get_if<ThreadActive>()) {
        const auto* s = arenas_.scheds.get_idx(act->sched);
        const Priority prio = s ? s->base_priority() : FixedPriority::default_priority().as_priority();
        act->exec = ExecReady{prio};
        act->arrival = Instant{now_.ns + 1u};
        KernelThreadStore ts{&arenas_};
        rq_sync(rq_, ts, tid.idx);
      }
    }
    current_[cpu.index()].reset();
  }

  template <HwDevice H>
  void terminate_running_thread(H& hw, CpuId cpu, GenId<ThreadTag> tid, u8) noexcept {
    KernelThreadStore ts{&arenas_};
    rq_unlink(rq_, ts, tid.idx);
    qstd::Optional<SlotIdx<DomainTag>> owner_idx{};
    if (const auto* t = arenas_.threads.get_idx(tid.idx)) {
      owner_idx = t->domain.idx;
      if (auto* d = arenas_.domains.get_idx_mut(t->domain.idx)) {
        if (d->live_threads > 0) --d->live_threads;
      }
    }
    hw.thread_discard(tid.idx);
    arenas_.threads.release(tid.idx);
    if (owner_idx) {
      refund_objects(*owner_idx, 1u);
    }
    current_[cpu.index()].reset();
  }

  template <HwDevice H>
  Exit schedule_cpu(H&, CpuId cpu) noexcept {
    KernelThreadStore ts{&arenas_};
    // Preempt current thread if a strictly higher priority thread is ready
    if (auto cur = current_[cpu.index()]) {
      Priority cur_prio{0};
      if (const auto* t = arenas_.threads.get_idx(cur->idx)) {
        if (const auto* act = t->lifecycle.get_if<ThreadActive>()) {
          if (const auto* s = arenas_.scheds.get_idx(act->sched)) {
            cur_prio = s->base_priority();
          }
        }
      }
      if (auto best = rq_best_for(rq_, ts, cpu)) {
        if (auto bk = ts.rq_key(*best); bk && bk->level > cur_prio) {
          demote_running_to_ready(cpu, *cur);
        }
      }
    }

    if (auto cur = current_[cpu.index()]) {
      return ExitRun{*cur};
    }
    if (auto best = rq_best_for(rq_, ts, cpu)) {
      rq_unlink(rq_, ts, *best);
      if (auto* t = arenas_.threads.get_idx_mut(*best)) {
        if (auto* act = t->lifecycle.get_if<ThreadActive>()) {
          act->exec = ExecRunning{cpu, false};
        }
      }
      if (auto gid = arenas_.threads.gen_id(*best)) {
        current_[cpu.index()] = *gid;
        return ExitRun{*gid};
      }
    }
    return ExitIdle{};
  }

  BootConfig config_{};
  KernelArenas arenas_{};
  ReadyQueues rq_{ReadyQueues::empty()};
  qstd::Array<qstd::Optional<GenId<ThreadTag>>, kMaxCpus> current_{};
  GenId<DomainTag> root_domain_{*SlotIdx<DomainTag>::from_raw(0), Gen<DomainTag>::initial()};
  Instant now_{Instant::zero()};
  qstd::Optional<u8> halted_{};
};

struct Kernel::BootResult {
  Kernel kernel;
  BootHandles handles;
};

template <HwDevice H>
qstd::Expected<Kernel::BootResult, SyscallError> Kernel::boot(
    H& hw, BootConfig config, KernelArenas&& arenas) noexcept {
  if (config.cpus == 0 || config.cpus > kMaxCpus) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  Kernel k(config, qstd::move(arenas));
  k.now_ = hw.now();

  // 1. Root domain (unlimited quota, root policy)
  auto root_dom_res = k.arenas_.domains.alloc(DomainRecord{});
  if (!root_dom_res) return qstd::Unexpected{SyscallError{root_dom_res.error()}};
  const GenId<DomainTag> root_dom = *root_dom_res;
  k.root_domain_ = root_dom;

  if (auto sp = hw.space_create(root_dom.idx); !sp) {
    return qstd::Unexpected{SyscallError{sp.error()}};
  }

  // Slot 0 = SELF handle
  auto self_h = k.cap_insert(root_dom.idx, DomainCap{root_dom, DomainRights::all()});
  if (!self_h) return qstd::Unexpected{self_h.error()};

  // 2. Root virtual region covering config.user
  auto root_reg_res = k.arenas_.regions.alloc(RegionRecord{
      .owner = root_dom,
      .parent = qstd::nullopt,
      .range = config.user,
      .ceiling = ProtSet::all(),
      .entries = qstd::nullopt,
      .link = RangeLink::empty(),
      .depth = 0u,
  });
  if (!root_reg_res) return qstd::Unexpected{SyscallError{root_reg_res.error()}};
  if (auto* d = k.arenas_.domains.get_idx_mut(root_dom.idx)) {
    d->root_region = root_reg_res->idx;
  }
  auto root_reg_h = k.cap_insert(root_dom.idx, RegionCap{*root_reg_res, RegionRights::all()});
  if (!root_reg_h) return qstd::Unexpected{root_reg_h.error()};

  // 3. Root SchedContext (default fixed priority 31, unlimited)
  auto root_sched_res = k.arenas_.scheds.alloc(SchedRecord{
      .owner = root_dom,
      .priority = FixedPriority::default_priority(),
      .budget = BudgetUnlimited{},
      .charge_parent = false,
      .parent = qstd::nullopt,
      .runtime_ns = 0,
  });
  if (!root_sched_res) return qstd::Unexpected{SyscallError{root_sched_res.error()}};
  auto root_sched_h = k.cap_insert(root_dom.idx, SchedCap{*root_sched_res, SchedRights::all()});
  if (!root_sched_h) return qstd::Unexpected{root_sched_h.error()};

  // 4. Install read-only BootInfo page at config.user.base
  BootInfo info = BootInfo::empty();
  info.granule = static_cast<u32>(granule_bytes(config.granule));
  info.cpus = config.cpus;
  info.user_lo = config.user.base.raw;
  info.user_hi = config.user.end().raw;
  info.self_domain = self_h->raw();
  info.root_region = root_reg_h->raw();
  info.root_sched = root_sched_h->raw();
  if (hw.io_caps().confines) {
    info.pci_flags |= BootInfo::kPciMastersConfined;
  }

  auto boot_mem_h = k.sys_mem_create(hw, root_dom, kNonZeroU32Min, PageProt::ReadWrite,
                                     CoherenceClass::Cached, qstd::nullopt);
  if (!boot_mem_h) return qstd::Unexpected{boot_mem_h.error()};

  auto boot_va = k.sys_region_map_one(hw, root_dom, *root_reg_h, *boot_mem_h, MemPage{0},
                                      qstd::nullopt, kNonZeroU32Min, PageProt::ReadWrite);
  if (!boot_va) return qstd::Unexpected{boot_va.error()};
  auto boot_ptr = UserPtr::from_raw(boot_va->raw);
  if (!boot_ptr) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};

  const auto info_bytes = info.to_bytes();
  if (auto w = hw.write_user(root_dom.idx, *boot_ptr, info_bytes); !w) {
    return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
  }
  if (auto p = k.sys_region_protect_one(hw, root_dom, *root_reg_h, *boot_va, kNonZeroU32Min,
                                        PageProt::ReadOnly);
      !p) {
    return qstd::Unexpected{p.error()};
  }
  // Lock BootInfo memory ceiling to ReadOnly and close handle
  if (auto cap = k.cap_lookup(root_dom.idx, *boot_mem_h); cap && cap->template holds<MemoryCap>()) {
    const auto mid = cap->template get<MemoryCap>().id;
    if (auto* m = k.arenas_.memories.get_idx_mut(mid.idx)) {
      m->max_prot = PageProt::ReadOnly;
    }
    for (usize i = 0; i < k.arenas_.mappings.high_water(); ++i) {
      auto idx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      if (auto* mr = k.arenas_.mappings.get_idx_mut(idx); mr != nullptr && mr->memory == mid.idx) {
        mr->max_ceiling = ProtSet::read();
      }
    }
  }
  if (auto cl = k.sys_cap_close_one(hw, root_dom.idx, *boot_mem_h); !cl) {
    return qstd::Unexpected{cl.error()};
  }

  // 5. Create and start root init thread on CPU 0
  auto thr_res = k.arenas_.threads.alloc(ThreadRecord{
      .domain = root_dom,
      .placement = PlacementFloating{CpuId::boot()},
      .lifecycle = ThreadActive{
          .sched = root_sched_res->idx,
          .exec = ExecRunning{CpuId::boot(), true},
          .arrival = k.now_,
      },
      .rq = RqLink::none(),
      .last_completion = Completion{},
  });
  if (!thr_res) return qstd::Unexpected{SyscallError{thr_res.error()}};
  if (auto* d = k.arenas_.domains.get_idx_mut(root_dom.idx)) {
    ++d->live_threads;
  }
  hw.thread_init(thr_res->idx, config.init_pc, config.init_sp, boot_ptr->raw());
  k.current_[0] = *thr_res;

  BootHandles handles{
      .self_domain = *self_h,
      .root_region = *root_reg_h,
      .root_sched = *root_sched_h,
      .boot_info_va = *boot_ptr,
      .root_thread = *thr_res,
  };
  return BootResult{qstd::move(k), handles};
}

}  // namespace quark::core

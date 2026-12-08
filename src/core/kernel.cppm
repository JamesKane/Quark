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
            [&](const EntryTimer&) noexcept { process_expired_deadlines(hw); },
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
      hw.set_timer(cpu, qstd::nullopt);
      return ExitHalt{*halted_};
    }

    const Exit ex = schedule_cpu(hw, cpu);
    arm_cpu_timer(hw, cpu);
    return ex;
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
        for (usize j = 0; j < arenas_.endpoints.high_water(); ++j) {
          auto eidx = *SlotIdx<EndpointTag>::from_raw(static_cast<u32>(j));
          if (const auto* ep = arenas_.endpoints.get_idx(eidx); ep != nullptr && ep->owner.idx == didx) {
            ++actual_objects;
          }
        }
        for (usize j = 0; j < arenas_.calls.high_water(); ++j) {
          auto cidx = *SlotIdx<CallTag>::from_raw(static_cast<u32>(j));
          if (const auto* c = arenas_.calls.get_idx(cidx); c != nullptr && c->caller_domain.idx == didx) {
            ++actual_objects;
          }
        }
        for (usize j = 0; j < arenas_.signals.high_water(); ++j) {
          auto sidx = *SlotIdx<SignalTag>::from_raw(static_cast<u32>(j));
          if (const auto* s = arenas_.signals.get_idx(sidx); s != nullptr && s->owner.idx == didx) {
            ++actual_objects;
          }
        }
        for (usize j = 0; j < arenas_.waitsets.high_water(); ++j) {
          auto widx = *SlotIdx<WaitSetTag>::from_raw(static_cast<u32>(j));
          if (const auto* w = arenas_.waitsets.get_idx(widx); w != nullptr && w->owner.idx == didx) {
            ++actual_objects;
          }
        }
        for (usize j = 0; j < arenas_.regs.high_water(); ++j) {
          auto ridx = *SlotIdx<RegTag>::from_raw(static_cast<u32>(j));
          if (const auto* rg = arenas_.regs.get_idx(ridx)) {
            if (const auto* w = arenas_.waitsets.get_idx(rg->waitset);
                w != nullptr && w->owner.idx == didx) {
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
    // Verify EndpointRecord queued call list integrity
    for (usize i = 0; i < arenas_.endpoints.high_water(); ++i) {
      auto eidx = *SlotIdx<EndpointTag>::from_raw(static_cast<u32>(i));
      const auto* ep = arenas_.endpoints.get_idx(eidx);
      if (ep == nullptr) continue;
      u32 count = 0;
      auto cur = ep->queue_head;
      while (cur) {
        if (count > arenas_.calls.capacity()) {
          return qstd::Unexpected{InvariantError::EndpointQueueMalformed};
        }
        const auto* c = arenas_.calls.get_idx(*cur);
        if (c == nullptr || c->endpoint.idx != eidx) {
          return qstd::Unexpected{InvariantError::EndpointQueueMalformed};
        }
        ++count;
        cur = c->on_endpoint.next;
      }
      if (count != ep->queued) {
        return qstd::Unexpected{InvariantError::EndpointQueueMalformed};
      }
    }
    // Verify WaitSetRecord registration and ready list integrity
    for (usize i = 0; i < arenas_.waitsets.high_water(); ++i) {
      auto widx = *SlotIdx<WaitSetTag>::from_raw(static_cast<u32>(i));
      const auto* ws = arenas_.waitsets.get_idx(widx);
      if (ws == nullptr) continue;
      u32 rcount = 0;
      auto cur = ws->regs_head;
      while (cur) {
        if (rcount > arenas_.regs.capacity()) {
          return qstd::Unexpected{InvariantError::WaitSetMalformed};
        }
        const auto* r = arenas_.regs.get_idx(*cur);
        if (r == nullptr || r->waitset != widx) {
          return qstd::Unexpected{InvariantError::WaitSetMalformed};
        }
        ++rcount;
        cur = r->next_reg;
      }
      if (rcount != ws->registrations) {
        return qstd::Unexpected{InvariantError::WaitSetMalformed};
      }
      u32 ready_walk = 0;
      auto rcur = ws->ready_head;
      while (rcur) {
        if (ready_walk > arenas_.regs.capacity()) {
          return qstd::Unexpected{InvariantError::WaitSetMalformed};
        }
        const auto* r = arenas_.regs.get_idx(*rcur);
        if (r == nullptr || r->waitset != widx || !r->ready) {
          return qstd::Unexpected{InvariantError::WaitSetMalformed};
        }
        ++ready_walk;
        rcur = r->ready->next;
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
    // Verify owned_waits entries on every live thread point to live AddrRecs owned by that thread
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto tid = arenas_.threads.gen_id(tidx);
      const auto* t = arenas_.threads.get_idx(tidx);
      if (!tid || t == nullptr) continue;
      for (usize k = 0; k < 4; ++k) {
        if (t->prio.owned_waits[k]) {
          const auto* ar = arenas_.addr_recs.get_idx(*t->prio.owned_waits[k]);
          if (ar == nullptr || ar->owner_thread != *tid) {
            return qstd::Unexpected{InvariantError::OwnedWaitMismatch};
          }
        }
      }
    }
    // Recompute handle_refs for Memory, Endpoint, Signal, WaitSet across all live & reserved caps
    auto count_cap_refs = [&](auto pred) noexcept -> u32 {
      u32 count = 0;
      for (usize di = 0; di < arenas_.domains.high_water(); ++di) {
        auto didx = *SlotIdx<DomainTag>::from_raw(static_cast<u32>(di));
        const auto* d = arenas_.domains.get_idx(didx);
        if (d == nullptr || d->phase != DomainPhase::Alive) continue;
        auto cur = d->cap_table.head;
        while (cur) {
          const auto* ch = arenas_.cap_chunks.get_idx(*cur);
          if (ch == nullptr) break;
          for (usize s = 0; s < kCapChunkSlots; ++s) {
            if (const auto* lv = ch->slots[s].get_if<CapSlotLive>()) {
              if (pred(lv->cap)) ++count;
            } else if (const auto* rs = ch->slots[s].get_if<CapSlotReserved>()) {
              if (pred(rs->cap)) ++count;
            }
          }
          cur = ch->next;
        }
      }
      return count;
    };
    for (usize i = 0; i < arenas_.memories.high_water(); ++i) {
      auto idx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(i));
      if (const auto* m = arenas_.memories.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* mc = cap.get_if<MemoryCap>();
          return mc != nullptr && mc->id.idx == idx;
        });
        if (actual != m->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.endpoints.high_water(); ++i) {
      auto idx = *SlotIdx<EndpointTag>::from_raw(static_cast<u32>(i));
      if (const auto* ep = arenas_.endpoints.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* ec = cap.get_if<EndpointCap>();
          return ec != nullptr && ec->id.idx == idx;
        });
        if (actual != ep->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.signals.high_water(); ++i) {
      auto idx = *SlotIdx<SignalTag>::from_raw(static_cast<u32>(i));
      if (const auto* sg = arenas_.signals.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* sc = cap.get_if<SignalCap>();
          return sc != nullptr && sc->id.idx == idx;
        });
        if (actual != sg->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.waitsets.high_water(); ++i) {
      auto idx = *SlotIdx<WaitSetTag>::from_raw(static_cast<u32>(i));
      if (const auto* ws = arenas_.waitsets.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* wc = cap.get_if<WaitSetCap>();
          return wc != nullptr && wc->id.idx == idx;
        });
        if (actual != ws->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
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
  void inc_cap_handle_ref(const Capability& cap) noexcept {
    if (const auto* mc = cap.get_if<MemoryCap>()) {
      if (auto* m = arenas_.memories.get_idx_mut(mc->id.idx)) ++m->handle_refs;
    } else if (const auto* ec = cap.get_if<EndpointCap>()) {
      if (auto* e = arenas_.endpoints.get_idx_mut(ec->id.idx)) ++e->handle_refs;
    } else if (const auto* sc = cap.get_if<SignalCap>()) {
      if (auto* s = arenas_.signals.get_idx_mut(sc->id.idx)) ++s->handle_refs;
    } else if (const auto* wc = cap.get_if<WaitSetCap>()) {
      if (auto* w = arenas_.waitsets.get_idx_mut(wc->id.idx)) ++w->handle_refs;
    }
  }

  void dec_cap_handle_ref(const Capability& cap) noexcept {
    if (const auto* mc = cap.get_if<MemoryCap>()) {
      if (auto* m = arenas_.memories.get_idx_mut(mc->id.idx); m && m->handle_refs > 0) --m->handle_refs;
    } else if (const auto* ec = cap.get_if<EndpointCap>()) {
      if (auto* e = arenas_.endpoints.get_idx_mut(ec->id.idx); e && e->handle_refs > 0) --e->handle_refs;
    } else if (const auto* sc = cap.get_if<SignalCap>()) {
      if (auto* s = arenas_.signals.get_idx_mut(sc->id.idx); s && s->handle_refs > 0) --s->handle_refs;
    } else if (const auto* wc = cap.get_if<WaitSetCap>()) {
      if (auto* w = arenas_.waitsets.get_idx_mut(wc->id.idx); w && w->handle_refs > 0) --w->handle_refs;
    }
  }

  qstd::Expected<HandleId, SyscallError> cap_insert(
      SlotIdx<DomainTag> dom_idx, Capability cap) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr || dom->phase != DomainPhase::Alive) {
      return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    }
    auto h = cap_table_insert(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, cap);
    if (!h) return qstd::Unexpected{SyscallError{h.error()}};
    ++dom->live_caps;
    inc_cap_handle_ref(cap);
    return *h;
  }

  /// Removes a handle and adjusts refcounts WITHOUT triggering destroy/close side-effects.
  /// Used for moves, reply token consumption, and rollback paths.
  qstd::Expected<Capability, SyscallError> cap_take(
      SlotIdx<DomainTag> dom_idx, HandleId h) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr) return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    auto removed = cap_table_remove(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, h);
    if (!removed) return qstd::Unexpected{removed.error()};
    if (dom->live_caps > 0) --dom->live_caps;
    dec_cap_handle_ref(*removed);
    return *removed;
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

  struct ResolvedEndpoint {
    GenId<EndpointTag> id;
    EndpointRights rights;
    Badge badge;
  };

  qstd::Expected<ResolvedEndpoint, SyscallError> resolve_endpoint(
      SlotIdx<DomainTag> dom_idx, HandleId h, EndpointRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<EndpointCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.endpoints.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedEndpoint{c->id, c->rights, c->badge};
  }

  qstd::Expected<ResolvedCap<CallTag, ReplyRights>, SyscallError> resolve_reply(
      SlotIdx<DomainTag> dom_idx, HandleId h, ReplyRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<ReplyCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.calls.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<CallTag, ReplyRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<SignalTag, SignalRights>, SyscallError> resolve_signal(
      SlotIdx<DomainTag> dom_idx, HandleId h, SignalRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<SignalCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.signals.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<SignalTag, SignalRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<WaitSetTag, WaitSetRights>, SyscallError> resolve_waitset(
      SlotIdx<DomainTag> dom_idx, HandleId h, WaitSetRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<WaitSetCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.waitsets.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<WaitSetTag, WaitSetRights>{c->id, c->rights};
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
    if (arenas_.frames.draining_count() == 0) return;
    for (usize i = 0; i < arenas_.frames.capacity(); ++i) {
      auto fidx = *SlotIdx<FrameTag>::from_raw(static_cast<u32>(i));
      auto view = arenas_.frames.get(fidx);
      if (!view) continue;
      if (const auto* dr = view->get_if<FrameDraining>()) {
        if (hw.flush_status(dr->flush_epoch) == SyncStatus::Done) {
          (void)arenas_.frames.finish_drain(fidx);
          if (arenas_.frames.draining_count() == 0) return;
        }
      }
    }
  }

  template <HwDevice H>
  void arm_cpu_timer(H& hw, CpuId cpu) const noexcept {
    qstd::Optional<Instant> earliest{};
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      const auto* t = arenas_.threads.get_idx(tidx);
      if (t == nullptr) continue;
      const auto* act = t->lifecycle.get_if<ThreadActive>();
      if (act == nullptr) continue;
      const auto* blk = act->exec.get_if<ExecBlocked>();
      if (blk == nullptr || !blk->deadline) continue;
      if (!earliest || *blk->deadline < *earliest) {
        earliest = *blk->deadline;
      }
    }
    hw.set_timer(cpu, earliest);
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
      const H& hw, SlotIdx<MemoryTag> mem_idx) noexcept {
    auto* m = arenas_.memories.get_idx_mut(mem_idx);
    if (m == nullptr || m->handle_refs > 0 || m->map_refs > 0) return;
    const auto owner = m->owner;
    const u32 pages = m->page_count.raw();
    auto cur = m->pages_head;
    while (cur) {
      const SlotIdx<PageChunkTag> cid = *cur;
      qstd::Optional<SlotIdx<PageChunkTag>> next{};
      if (const auto* chunk = arenas_.page_chunks.get_idx(cid)) {
        next = chunk->next;
        for (usize i = 0; i < kPageChunkEntries; ++i) {
          if (chunk->entries[i].frame) {
            const SlotIdx<FrameTag> fidx = *chunk->entries[i].frame;
            qstd::Optional<FlushEpoch> drain_ep{};
            if (auto view = arenas_.frames.get(fidx)) {
              if (const auto* a = view->get_if<FrameAllocated>();
                  a != nullptr && a->pending_flush &&
                  hw.flush_status(*a->pending_flush) == SyncStatus::Pending) {
                drain_ep = *a->pending_flush;
              }
            }
            arenas_.frames.dec_sharer_or_drain(fidx, drain_ep);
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
      H& hw, SlotIdx<DomainTag> dom_idx, HandleId h) noexcept {
    auto removed = cap_take(dom_idx, h);
    if (!removed) return qstd::Unexpected{removed.error()};
    if (const auto* mc = removed->get_if<MemoryCap>()) {
      release_memory_if_unreferenced(hw, mc->id.idx);
    } else if (const auto* rc = removed->get_if<ReplyCap>()) {
      close_reply_token(rc->id);
    } else if (const auto* ec = removed->get_if<EndpointCap>()) {
      if (const auto* ep = arenas_.endpoints.get_idx(ec->id.idx); ep && ep->handle_refs == 0) {
        destroy_endpoint(hw, ec->id.idx);
      }
    } else if (const auto* sc = removed->get_if<SignalCap>()) {
      if (const auto* sg = arenas_.signals.get_idx(sc->id.idx); sg && sg->handle_refs == 0) {
        destroy_signal(hw, sc->id.idx);
      }
    } else if (const auto* wc = removed->get_if<WaitSetCap>()) {
      if (const auto* ws = arenas_.waitsets.get_idx(wc->id.idx); ws && ws->handle_refs == 0) {
        destroy_waitset(hw, wc->id.idx);
      }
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
    }
    const FlushEpoch ep = hw.flush(reg_copy.owner.idx);
    for (u32 i = 0; i < pages.raw(); ++i) {
      if (auto pf = mem_get_frame(mem_idx, backing_page.raw + i)) {
        arenas_.frames.record_pending_flush(*pf, ep);
        arenas_.frames.dec_map_ref(*pf);
      }
    }
    range_remove_entry(rstore, rres->id.idx, RangeEntryMapping{map_idx});
    arenas_.mappings.release(map_idx);
    refund_objects(reg_copy.owner.idx, 1u);
    if (auto* m = arenas_.memories.get_idx_mut(mem_idx)) {
      if (m->map_refs > 0) --m->map_refs;
    }
    release_memory_if_unreferenced(hw, mem_idx);
    return {};
  }

  // -------------------------------------------------------------------------
  // IPC, Signal, WaitSet, AddrWait & Priority Inheritance Helpers
  // -------------------------------------------------------------------------
  static constexpr u32 kMaxPiDepth = 4;

  void wake_thread_with_completion(GenId<ThreadTag> tid, Completion comp) noexcept {
    auto t = arenas_.threads.get_mut(tid);
    if (!t) return;
    (*t)->last_completion = comp;
    if (auto* act = (*t)->lifecycle.get_if<ThreadActive>()) {
      if (act->exec.holds<ExecBlocked>()) {
        act->exec = ExecReady{(*t)->prio.effective()};
        act->arrival = now_;
        KernelThreadStore ts{&arenas_};
        rq_sync(rq_, ts, tid.idx);
      }
    }
  }

  template <HwDevice H>
  qstd::Expected<MsgBlock, SyscallError> read_msg_block(
      const H& hw, SlotIdx<DomainTag> dom_idx, UserPtr ptr) const noexcept {
    qstd::Array<u8, MsgBlock::kSize> buf{};
    if (!hw.read_user(dom_idx, ptr, buf)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    const MsgBlock msg = MsgBlock::from_bytes(buf);
    if (msg.data_len > kMsgDataLen || msg.cap_count > kMaxMsgCaps) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    if ((msg.flags & static_cast<u8>(~kMsgFlagMoveCapMask)) != 0 || msg.pad != 0) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
    }
    return msg;
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> write_msg_block(
      H& hw, SlotIdx<DomainTag> dom_idx, UserPtr ptr, const MsgBlock& msg) noexcept {
    const auto bytes = msg.to_bytes();
    if (!hw.write_user(dom_idx, ptr, bytes)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    return {};
  }

  static constexpr qstd::Expected<void, SyscallError> check_distinct_moves(
      const MsgBlock& msg) noexcept {
    for (u8 i = 0; i < msg.cap_count; ++i) {
      if ((msg.flags & static_cast<u8>(1u << i)) == 0) continue;
      for (u8 j = 0; j < msg.cap_count; ++j) {
        if (j == i) continue;
        if (msg.caps[j] == msg.caps[i]) {
          return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
        }
      }
    }
    return {};
  }

  void endpoint_enqueue_call(SlotIdx<EndpointTag> ep_idx, SlotIdx<CallTag> call_idx) noexcept {
    qstd::Optional<SlotIdx<CallTag>> old_tail{};
    if (const auto* ep = arenas_.endpoints.get_idx(ep_idx)) old_tail = ep->queue_tail;
    if (auto* c = arenas_.calls.get_idx_mut(call_idx)) {
      c->on_endpoint = Links<CallTag>{old_tail, qstd::nullopt};
    }
    if (old_tail) {
      if (auto* t = arenas_.calls.get_idx_mut(*old_tail)) t->on_endpoint.next = call_idx;
    } else if (auto* ep = arenas_.endpoints.get_idx_mut(ep_idx)) {
      ep->queue_head = call_idx;
    }
    if (auto* ep = arenas_.endpoints.get_idx_mut(ep_idx)) {
      ep->queue_tail = call_idx;
      ++ep->queued;
    }
  }

  void endpoint_requeue_front(SlotIdx<EndpointTag> ep_idx, SlotIdx<CallTag> call_idx) noexcept {
    qstd::Optional<SlotIdx<CallTag>> old_head{};
    if (const auto* ep = arenas_.endpoints.get_idx(ep_idx)) old_head = ep->queue_head;
    if (auto* c = arenas_.calls.get_idx_mut(call_idx)) {
      c->on_endpoint = Links<CallTag>{qstd::nullopt, old_head};
    }
    if (old_head) {
      if (auto* h = arenas_.calls.get_idx_mut(*old_head)) h->on_endpoint.prev = call_idx;
    } else if (auto* ep = arenas_.endpoints.get_idx_mut(ep_idx)) {
      ep->queue_tail = call_idx;
    }
    if (auto* ep = arenas_.endpoints.get_idx_mut(ep_idx)) {
      ep->queue_head = call_idx;
      ++ep->queued;
    }
  }

  qstd::Optional<SlotIdx<CallTag>> endpoint_dequeue_call(SlotIdx<EndpointTag> ep_idx) noexcept {
    auto* ep = arenas_.endpoints.get_idx_mut(ep_idx);
    if (ep == nullptr || !ep->queue_head) return qstd::nullopt;
    const SlotIdx<CallTag> head = *ep->queue_head;
    qstd::Optional<SlotIdx<CallTag>> next{};
    if (auto* c = arenas_.calls.get_idx_mut(head)) {
      next = c->on_endpoint.next;
      c->on_endpoint = Links<CallTag>::empty();
    }
    if (next) {
      if (auto* n = arenas_.calls.get_idx_mut(*next)) n->on_endpoint.prev.reset();
    } else {
      ep->queue_tail.reset();
    }
    ep->queue_head = next;
    if (ep->queued > 0) --ep->queued;
    return head;
  }

  void endpoint_unlink_queued_call(SlotIdx<EndpointTag> ep_idx, SlotIdx<CallTag> call_idx) noexcept {
    const auto* ep = arenas_.endpoints.get_idx(ep_idx);
    const auto* c = arenas_.calls.get_idx(call_idx);
    if (ep == nullptr || c == nullptr) return;
    const auto links = c->on_endpoint;
    if (!links.prev && !links.next && ep->queue_head != call_idx) return;
    if (links.prev) {
      if (auto* p = arenas_.calls.get_idx_mut(*links.prev)) p->on_endpoint.next = links.next;
    } else if (auto* epm = arenas_.endpoints.get_idx_mut(ep_idx)) {
      epm->queue_head = links.next;
    }
    if (links.next) {
      if (auto* n = arenas_.calls.get_idx_mut(*links.next)) n->on_endpoint.prev = links.prev;
    } else if (auto* epm = arenas_.endpoints.get_idx_mut(ep_idx)) {
      epm->queue_tail = links.prev;
    }
    if (auto* epm = arenas_.endpoints.get_idx_mut(ep_idx)) {
      if (epm->queued > 0) --epm->queued;
    }
    if (auto* cm = arenas_.calls.get_idx_mut(call_idx)) {
      cm->on_endpoint = Links<CallTag>::empty();
    }
  }

  void endpoint_link_serving(SlotIdx<EndpointTag> ep_idx, SlotIdx<CallTag> call_idx) noexcept {
    qstd::Optional<SlotIdx<CallTag>> old_head{};
    if (const auto* ep = arenas_.endpoints.get_idx(ep_idx)) old_head = ep->serving_head;
    if (auto* c = arenas_.calls.get_idx_mut(call_idx)) {
      c->on_endpoint = Links<CallTag>{qstd::nullopt, old_head};
    }
    if (old_head) {
      if (auto* h = arenas_.calls.get_idx_mut(*old_head)) h->on_endpoint.prev = call_idx;
    }
    if (auto* ep = arenas_.endpoints.get_idx_mut(ep_idx)) ep->serving_head = call_idx;
  }

  void endpoint_unlink_serving(SlotIdx<EndpointTag> ep_idx, SlotIdx<CallTag> call_idx) noexcept {
    const auto* c = arenas_.calls.get_idx(call_idx);
    if (c == nullptr) return;
    const auto links = c->on_endpoint;
    if (links.prev) {
      if (auto* p = arenas_.calls.get_idx_mut(*links.prev)) p->on_endpoint.next = links.next;
    } else if (auto* ep = arenas_.endpoints.get_idx_mut(ep_idx)) {
      if (ep->serving_head == call_idx) ep->serving_head = links.next;
    }
    if (links.next) {
      if (auto* n = arenas_.calls.get_idx_mut(*links.next)) n->on_endpoint.prev = links.prev;
    }
    if (auto* cm = arenas_.calls.get_idx_mut(call_idx)) {
      cm->on_endpoint = Links<CallTag>::empty();
    }
  }

  void close_reply_token(GenId<CallTag> call_id) noexcept {
    auto call_res = arenas_.calls.get(call_id);
    if (!call_res) return;
    const CallRecord call = **call_res;
    endpoint_unlink_serving(call.endpoint.idx, call_id.idx);
    arenas_.calls.release(call_id.idx);
    refund_objects(call.caller_domain.idx, 1u);
    if (call.phase == CallPhaseKind::InProgress) {
      wake_thread_with_completion(call.caller_thread, Completion{Status::PeerDead, 0, 0, 0});
    }
  }

  struct DeliveredCall {
    HandleId token;
    u64 data_len;
    u64 cap_count;
  };

  template <HwDevice H>
  qstd::Expected<DeliveredCall, SyscallError> deliver_call_to_receiver(
      H& hw,
      GenId<EndpointTag> ep_id,
      SlotIdx<CallTag> call_idx,
      GenId<ThreadTag> server_tid,
      GenId<DomainTag> server_dom,
      UserPtr msg_ptr) noexcept {
    auto call_gid = arenas_.calls.gen_id(call_idx);
    const auto* call_ptr = arenas_.calls.get_idx(call_idx);
    if (!call_gid || call_ptr == nullptr) {
      return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    }
    const CallRecord call = *call_ptr;

    MsgBlock msg{};
    if (const auto* ct = arenas_.threads.get_idx(call.caller_thread.idx)) {
      msg = ct->msg_slot;
    }
    msg.badge = call.badge.raw;

    auto token_h = cap_insert(server_dom.idx, ReplyCap{*call_gid, ReplyRights::all()});
    if (!token_h) return qstd::Unexpected{token_h.error()};

    qstd::Array<qstd::Optional<HandleId>, kMaxMsgCaps> installed{};
    auto rollback_server = [&]() noexcept {
      (void)cap_take(server_dom.idx, *token_h);
      for (usize j = 0; j < kMaxMsgCaps; ++j) {
        if (installed[j]) (void)cap_take(server_dom.idx, *installed[j]);
      }
    };

    u8 cap_count = 0;
    for (usize i = 0; i < kMaxMsgCaps; ++i) {
      if (!call.caps[i]) continue;
      Capability cap_to_install{DomainCap{root_domain_, DomainRights::empty()}};
      if (const auto* cp = call.caps[i]->get_if<CallCapCopied>()) {
        cap_to_install = cp->cap;
      } else if (const auto* mv = call.caps[i]->get_if<CallCapMoving>()) {
        const auto* cd = arenas_.domains.get_idx(call.caller_domain.idx);
        if (cd == nullptr) {
          rollback_server();
          return qstd::Unexpected{SyscallError{StateError::PeerDead}};
        }
        auto peeked = cap_table_peek_reserved(cd->cap_table, arenas_.cap_chunks, arenas_.cap_dirs,
                                              mv->handle, call_idx);
        if (!peeked) {
          rollback_server();
          return qstd::Unexpected{SyscallError{StateError::PeerDead}};
        }
        auto att = cap_attenuate_bits(*peeked, mv->mask);
        cap_to_install = att ? *att : *peeked;
      }
      auto nh = cap_insert(server_dom.idx, cap_to_install);
      if (!nh) {
        rollback_server();
        return qstd::Unexpected{nh.error()};
      }
      installed[i] = *nh;
      msg.caps[i] = nh->raw();
      msg.rights[i] = cap_rights_bits(cap_to_install);
      ++cap_count;
    }
    msg.cap_count = cap_count;
    msg.flags = 0u;

    if (auto wr = write_msg_block(hw, server_dom.idx, msg_ptr, msg); !wr) {
      rollback_server();
      return qstd::Unexpected{wr.error()};
    }

    // Commit moving caps in caller domain now that delivery succeeded
    for (usize i = 0; i < kMaxMsgCaps; ++i) {
      if (call.caps[i]) {
        if (const auto* mv = call.caps[i]->get_if<CallCapMoving>()) {
          if (auto* cd = arenas_.domains.get_idx_mut(call.caller_domain.idx)) {
            if (auto committed = cap_table_commit_reserved(
                    cd->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, mv->handle, call_idx)) {
              if (cd->live_caps > 0) --cd->live_caps;
              dec_cap_handle_ref(*committed);
            }
          }
        }
      }
    }

    if (auto* cm = arenas_.calls.get_idx_mut(call_idx)) {
      cm->phase = CallPhaseKind::InProgress;
      cm->server_domain = server_dom;
      cm->server_thread = server_tid;
    }
    endpoint_link_serving(ep_id.idx, call_idx);
    return DeliveredCall{*token_h, static_cast<u64>(msg.data_len), static_cast<u64>(msg.cap_count)};
  }

  template <HwDevice H>
  void try_wake_endpoint_receiver(H& hw, GenId<EndpointTag> ep_id) noexcept {
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto tid = arenas_.threads.gen_id(tidx);
      const auto* t = arenas_.threads.get_idx(tidx);
      if (!tid || t == nullptr || !t->out_va) continue;
      const auto* act = t->lifecycle.get_if<ThreadActive>();
      if (act == nullptr) continue;
      const auto* blk = act->exec.get_if<ExecBlocked>();
      if (blk == nullptr) continue;
      const auto* rcv = blk->reason.get_if<BlockIpcReceive>();
      if (rcv == nullptr || rcv->endpoint != ep_id) continue;

      const GenId<DomainTag> server_dom = t->domain;
      const UserPtr msg_ptr = *t->out_va;
      auto call_idx = endpoint_dequeue_call(ep_id.idx);
      if (!call_idx) return;
      auto del = deliver_call_to_receiver(hw, ep_id, *call_idx, *tid, server_dom, msg_ptr);
      if (del) {
        wake_thread_with_completion(*tid, Completion{Status::Ok, del->token.raw(), del->data_len, del->cap_count});
      } else {
        endpoint_requeue_front(ep_id.idx, *call_idx);
        wake_thread_with_completion(*tid, Completion{del.error().status(), 0, 0, 0});
      }
      return;
    }
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> sys_ipc_reply_one(
      H& hw, GenId<DomainTag> caller_dom, HandleId token_h, UserPtr msg_ptr) noexcept {
    auto rres = resolve_reply(caller_dom.idx, token_h, ReplyRights(ReplyRight::Reply));
    if (!rres) return qstd::Unexpected{rres.error()};
    auto call_res = arenas_.calls.get(rres->id);
    if (!call_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const CallRecord call = **call_res;
    if (call.phase == CallPhaseKind::Abandoned) {
      return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    }

    auto msg_res = read_msg_block(hw, caller_dom.idx, msg_ptr);
    if (!msg_res) return qstd::Unexpected{msg_res.error()};
    MsgBlock msg = *msg_res;

    auto ct_res = arenas_.threads.get(call.caller_thread);
    if (!ct_res || !(*ct_res)->out_va) {
      return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    }
    const UserPtr caller_out_va = *(*ct_res)->out_va;

    if (auto dm = check_distinct_moves(msg); !dm) return qstd::Unexpected{dm.error()};
    for (u8 i = 0; i < msg.cap_count; ++i) {
      auto ch = HandleId::from_raw(msg.caps[i]);
      if (!ch) return qstd::Unexpected{SyscallError{CapError::BadHandle}};
      auto cap = cap_lookup(caller_dom.idx, *ch);
      if (!cap) return qstd::Unexpected{cap.error()};
      const bool is_move = (msg.flags & static_cast<u8>(1u << i)) != 0;
      if (is_move) {
        if (!cap_can_transfer(*cap)) return qstd::Unexpected{SyscallError{CapError::NotTransferable}};
      } else if (!cap_can_copy(*cap)) {
        return qstd::Unexpected{SyscallError{CapError::NotTransferable}};
      }
      if (!cap_attenuate_bits(*cap, msg.rights[i])) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
      }
    }

    qstd::Array<qstd::Optional<HandleId>, kMaxMsgCaps> installed{};
    qstd::Array<qstd::Optional<HandleId>, kMaxMsgCaps> to_remove_moves{};
    auto rollback_caller = [&]() noexcept {
      for (usize j = 0; j < kMaxMsgCaps; ++j) {
        if (installed[j]) (void)cap_take(call.caller_domain.idx, *installed[j]);
      }
    };

    for (u8 i = 0; i < msg.cap_count; ++i) {
      const HandleId ch = *HandleId::from_raw(msg.caps[i]);
      const bool is_move = (msg.flags & static_cast<u8>(1u << i)) != 0;
      auto cap = cap_lookup(caller_dom.idx, ch);
      if (!cap) { rollback_caller(); return qstd::Unexpected{cap.error()}; }
      auto att = cap_attenuate_bits(*cap, msg.rights[i]);
      if (!att) { rollback_caller(); return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}}; }
      auto nh = cap_insert(call.caller_domain.idx, *att);
      if (!nh) { rollback_caller(); return qstd::Unexpected{nh.error()}; }
      installed[i] = *nh;
      msg.caps[i] = nh->raw();
      msg.rights[i] = cap_rights_bits(*att);
      if (is_move) to_remove_moves[i] = ch;
    }
    msg.flags = 0u;
    msg.badge = 0u;

    if (auto wr = write_msg_block(hw, call.caller_domain.idx, caller_out_va, msg); !wr) {
      rollback_caller();
      return qstd::Unexpected{wr.error()};
    }

    for (usize j = 0; j < kMaxMsgCaps; ++j) {
      if (to_remove_moves[j]) (void)cap_take(caller_dom.idx, *to_remove_moves[j]);
    }
    // Remove reply token without triggering PeerDead wake
    (void)cap_take(caller_dom.idx, token_h);
    endpoint_unlink_serving(call.endpoint.idx, rres->id.idx);
    arenas_.calls.release(rres->id.idx);
    refund_objects(call.caller_domain.idx, 1u);

    wake_thread_with_completion(
        call.caller_thread,
        Completion{Status::Ok, static_cast<u64>(msg.data_len), static_cast<u64>(msg.cap_count), 0});
    return {};
  }

  // WaitSet helpers
  qstd::Optional<SlotIdx<RegTag>> ws_find_reg_by_key(
      SlotIdx<WaitSetTag> ws_idx, RegKey key) const noexcept {
    auto cur = arenas_.waitsets.get_idx(ws_idx) ? arenas_.waitsets.get_idx(ws_idx)->regs_head
                                                : qstd::nullopt;
    while (cur) {
      const auto* r = arenas_.regs.get_idx(*cur);
      if (r == nullptr) return qstd::nullopt;
      if (r->key == key) return *cur;
      cur = r->next_reg;
    }
    return qstd::nullopt;
  }

  void ws_enqueue_ready(
      SlotIdx<WaitSetTag> ws_idx,
      SlotIdx<RegTag> reg_idx,
      EventBits bits,
      bool source_dead,
      Instant when) noexcept {
    auto* r = arenas_.regs.get_idx_mut(reg_idx);
    if (r == nullptr) return;
    if (r->ready) {
      r->ready->bits = r->ready->bits.union_with(bits);
      if (source_dead) r->ready->source_dead = true;
      return;
    }
    r->ready = ReadyLink{bits, source_dead, when, qstd::nullopt};
    auto* ws = arenas_.waitsets.get_idx_mut(ws_idx);
    if (ws == nullptr) return;
    if (ws->ready_tail) {
      if (auto* tail = arenas_.regs.get_idx_mut(*ws->ready_tail)) {
        if (tail->ready) tail->ready->next = reg_idx;
      }
    } else {
      ws->ready_head = reg_idx;
    }
    ws->ready_tail = reg_idx;
  }

  qstd::Optional<ReadyLink> ws_dequeue_ready(
      SlotIdx<WaitSetTag> ws_idx, SlotIdx<RegTag>& out_reg) noexcept {
    auto* ws = arenas_.waitsets.get_idx_mut(ws_idx);
    if (ws == nullptr || !ws->ready_head) return qstd::nullopt;
    const SlotIdx<RegTag> head = *ws->ready_head;
    auto* r = arenas_.regs.get_idx_mut(head);
    if (r == nullptr || !r->ready) return qstd::nullopt;
    const ReadyLink rl = *r->ready;
    r->ready.reset();
    ws->ready_head = rl.next;
    if (!rl.next) ws->ready_tail.reset();
    out_reg = head;
    return rl;
  }

  void ws_remove_from_ready(SlotIdx<WaitSetTag> ws_idx, SlotIdx<RegTag> target) noexcept {
    auto* ws = arenas_.waitsets.get_idx_mut(ws_idx);
    if (ws == nullptr) return;
    qstd::Optional<SlotIdx<RegTag>> prev{};
    auto cur = ws->ready_head;
    while (cur) {
      auto* r = arenas_.regs.get_idx_mut(*cur);
      if (r == nullptr || !r->ready) return;
      const auto next = r->ready->next;
      if (*cur == target) {
        r->ready.reset();
        if (prev) {
          if (auto* pr = arenas_.regs.get_idx_mut(*prev); pr && pr->ready) {
            pr->ready->next = next;
          }
        } else {
          ws->ready_head = next;
        }
        if (!next) ws->ready_tail = prev;
        return;
      }
      prev = *cur;
      cur = next;
    }
  }

  void remove_registration(SlotIdx<WaitSetTag> ws_idx, SlotIdx<RegTag> reg_idx) noexcept {
    ws_remove_from_ready(ws_idx, reg_idx);
    if (auto* ws = arenas_.waitsets.get_idx_mut(ws_idx)) {
      qstd::Optional<SlotIdx<RegTag>> prev{};
      auto cur = ws->regs_head;
      while (cur) {
        const auto* r = arenas_.regs.get_idx(*cur);
        const auto next = r ? r->next_reg : qstd::nullopt;
        if (*cur == reg_idx) {
          if (prev) {
            if (auto* pr = arenas_.regs.get_idx_mut(*prev)) pr->next_reg = next;
          } else {
            ws->regs_head = next;
          }
          break;
        }
        prev = *cur;
        cur = next;
      }
      if (ws->registrations > 0) --ws->registrations;
      const SlotIdx<DomainTag> owner = ws->owner.idx;
      arenas_.regs.release(reg_idx);
      refund_objects(owner, 1u);
    }
  }

  template <HwDevice H>
  qstd::Expected<u64, SyscallError> drain_waitset_events(
      H& hw,
      SlotIdx<WaitSetTag> ws_idx,
      SlotIdx<DomainTag> dom_idx,
      UserPtr buf,
      NonZeroU8 max) noexcept {
    u64 count = 0;
    qstd::Array<qstd::Optional<SlotIdx<RegTag>>, kMaxWaitSetEvents> requeue_reg{};
    usize requeue_len = 0;

    while (count < max.raw()) {
      SlotIdx<RegTag> reg_idx = *SlotIdx<RegTag>::from_raw(0);
      auto rl = ws_dequeue_ready(ws_idx, reg_idx);
      if (!rl) break;
      const auto* reg = arenas_.regs.get_idx(reg_idx);
      if (reg == nullptr) continue;

      const EventRecord ev{
          .source_kind = static_cast<u16>(wait_source_kind(reg->source)),
          .flags = rl->source_dead ? kEventFlagSourceDead : u16{0},
          .reserved = 0u,
          .key = reg->key.raw,
          .bits = rl->bits.raw,
          .timestamp_ns = rl->since.ns,
      };
      auto dst_ptr = buf.checked_add(count * EventRecord::kSize);
      if (!dst_ptr) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      const auto ev_bytes = ev.to_bytes();
      if (!hw.write_user(dom_idx, *dst_ptr, ev_bytes)) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      ++count;

      if (rl->source_dead) {
        remove_registration(ws_idx, reg_idx);
      } else if (const auto* ep_src = reg->source.get_if<WaitSourceEndpoint>()) {
        if (auto ep = arenas_.endpoints.get(ep_src->id);
            ep && (*ep)->queued > 0 && requeue_len < kMaxWaitSetEvents) {
          requeue_reg[requeue_len++] = reg_idx;
        }
      }
    }

    for (usize i = 0; i < requeue_len; ++i) {
      if (requeue_reg[i]) {
        ws_enqueue_ready(ws_idx, *requeue_reg[i], EventBits::readable(), false, now_);
      }
    }
    return count;
  }

  template <HwDevice H>
  void try_wake_waitset_waiters(H& hw, GenId<WaitSetTag> ws_id) noexcept {
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto tid = arenas_.threads.gen_id(tidx);
      const auto* t = arenas_.threads.get_idx(tidx);
      if (!tid || t == nullptr || !t->out_va) continue;
      const auto* act = t->lifecycle.get_if<ThreadActive>();
      if (act == nullptr) continue;
      const auto* blk = act->exec.get_if<ExecBlocked>();
      if (blk == nullptr) continue;
      const auto* wsb = blk->reason.get_if<BlockWaitSet>();
      if (wsb == nullptr || wsb->waitset != ws_id) continue;

      const auto* ws = arenas_.waitsets.get_idx(ws_id.idx);
      if (ws == nullptr || !ws->ready_head) return;

      const SlotIdx<DomainTag> dom_idx = t->domain.idx;
      const UserPtr buf = *t->out_va;
      const NonZeroU8 max_ev = wsb->max_events;
      auto cnt = drain_waitset_events(hw, ws_id.idx, dom_idx, buf, max_ev);
      if (cnt) {
        wake_thread_with_completion(*tid, Completion{Status::Ok, *cnt, 0, 0});
      } else {
        wake_thread_with_completion(*tid, Completion{cnt.error().status(), 0, 0, 0});
      }
    }
  }

  template <HwDevice H>
  void notify_source_event(H& hw, const WaitSource& source, EventBits bits) noexcept {
    for (usize i = 0; i < arenas_.regs.high_water(); ++i) {
      auto ridx = *SlotIdx<RegTag>::from_raw(static_cast<u32>(i));
      const auto* reg = arenas_.regs.get_idx(ridx);
      if (reg == nullptr || !(reg->source == source)) continue;
      const EventBits matched = bits.intersect(reg->mask);
      if (matched.raw != 0) {
        const SlotIdx<WaitSetTag> ws_idx = reg->waitset;
        ws_enqueue_ready(ws_idx, ridx, matched, false, now_);
        if (auto ws_id = arenas_.waitsets.gen_id(ws_idx)) {
          try_wake_waitset_waiters(hw, *ws_id);
        }
      }
    }
  }

  template <HwDevice H>
  void notify_source_dead(H& hw, const WaitSource& source) noexcept {
    for (usize i = 0; i < arenas_.regs.high_water(); ++i) {
      auto ridx = *SlotIdx<RegTag>::from_raw(static_cast<u32>(i));
      const auto* reg = arenas_.regs.get_idx(ridx);
      if (reg == nullptr || !(reg->source == source)) continue;
      const SlotIdx<WaitSetTag> ws_idx = reg->waitset;
      ws_enqueue_ready(ws_idx, ridx, EventBits::none(), true, now_);
      if (auto ws_id = arenas_.waitsets.gen_id(ws_idx)) {
        try_wake_waitset_waiters(hw, *ws_id);
      }
    }
  }

  template <HwDevice H>
  void destroy_endpoint(H& hw, SlotIdx<EndpointTag> ep_idx) noexcept {
    const auto* ep_ptr = arenas_.endpoints.get_idx(ep_idx);
    if (ep_ptr == nullptr) return;
    const SlotIdx<DomainTag> owner = ep_ptr->owner.idx;
    if (auto ep_id = arenas_.endpoints.gen_id(ep_idx)) {
      notify_source_dead(hw, WaitSource{WaitSourceEndpoint{*ep_id}});
      for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
        auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
        auto tid = arenas_.threads.gen_id(tidx);
        const auto* t = arenas_.threads.get_idx(tidx);
        if (!tid || t == nullptr) continue;
        const auto* act = t->lifecycle.get_if<ThreadActive>();
        if (act == nullptr) continue;
        const auto* blk = act->exec.get_if<ExecBlocked>();
        if (blk == nullptr) continue;
        if (const auto* rcv = blk->reason.get_if<BlockIpcReceive>(); rcv && rcv->endpoint == *ep_id) {
          wake_thread_with_completion(
              *tid, Completion{Status::PeerDead, 0, rcv->replied_prior ? 1u : 0u, 0});
        }
      }
    }
    while (auto s_head = arenas_.endpoints.get_idx(ep_idx)
                             ? arenas_.endpoints.get_idx(ep_idx)->serving_head
                             : qstd::nullopt) {
      endpoint_unlink_serving(ep_idx, *s_head);
      if (const auto* c = arenas_.calls.get_idx(*s_head)) {
        const auto cdom = c->caller_domain.idx;
        const auto cthr = c->caller_thread;
        arenas_.calls.release(*s_head);
        refund_objects(cdom, 1u);
        wake_thread_with_completion(cthr, Completion{Status::PeerDead, 0, 0, 0});
      }
    }
    auto cur = arenas_.endpoints.get_idx(ep_idx)->queue_head;
    arenas_.endpoints.release(ep_idx);
    refund_objects(owner, 1u);
    while (cur) {
      const SlotIdx<CallTag> cidx = *cur;
      const auto* c = arenas_.calls.get_idx(cidx);
      if (c == nullptr) break;
      cur = c->on_endpoint.next;
      const auto cdom = c->caller_domain.idx;
      const auto cthr = c->caller_thread;
      const auto caps = c->caps;
      for (usize k = 0; k < kMaxMsgCaps; ++k) {
        if (caps[k]) {
          if (const auto* mv = caps[k]->get_if<CallCapMoving>()) {
            if (const auto* d = arenas_.domains.get_idx(cdom)) {
              (void)cap_table_unreserve(d->cap_table, arenas_.cap_chunks, arenas_.cap_dirs,
                                        mv->handle, cidx);
            }
          }
        }
      }
      arenas_.calls.release(cidx);
      refund_objects(cdom, 1u);
      wake_thread_with_completion(cthr, Completion{Status::PeerDead, 0, 0, 0});
    }
  }

  template <HwDevice H>
  void destroy_signal(H& hw, SlotIdx<SignalTag> sig_idx) noexcept {
    const auto* sg = arenas_.signals.get_idx(sig_idx);
    if (sg == nullptr) return;
    const SlotIdx<DomainTag> owner = sg->owner.idx;
    if (auto sid = arenas_.signals.gen_id(sig_idx)) {
      notify_source_dead(hw, WaitSource{WaitSourceSignal{*sid}});
    }
    arenas_.signals.release(sig_idx);
    refund_objects(owner, 1u);
  }

  template <HwDevice H>
  void destroy_waitset(H&, SlotIdx<WaitSetTag> ws_idx) noexcept {
    const auto* ws = arenas_.waitsets.get_idx(ws_idx);
    if (ws == nullptr) return;
    const SlotIdx<DomainTag> owner = ws->owner.idx;
    if (auto wid = arenas_.waitsets.gen_id(ws_idx)) {
      for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
        auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
        auto tid = arenas_.threads.gen_id(tidx);
        const auto* t = arenas_.threads.get_idx(tidx);
        if (!tid || t == nullptr) continue;
        const auto* act = t->lifecycle.get_if<ThreadActive>();
        if (act == nullptr) continue;
        const auto* blk = act->exec.get_if<ExecBlocked>();
        if (blk == nullptr) continue;
        if (const auto* wsb = blk->reason.get_if<BlockWaitSet>(); wsb && wsb->waitset == *wid) {
          wake_thread_with_completion(*tid, Completion{Status::PeerDead, 0, 0, 0});
        }
      }
    }
    while (auto head = arenas_.waitsets.get_idx(ws_idx)
                           ? arenas_.waitsets.get_idx(ws_idx)->regs_head
                           : qstd::nullopt) {
      remove_registration(ws_idx, *head);
    }
    arenas_.waitsets.release(ws_idx);
    refund_objects(owner, 1u);
  }

  // AddrWait / AddrWake & Priority Inheritance helpers
  qstd::Expected<AddrKey, SyscallError> resolve_addr_key(
      SlotIdx<DomainTag> dom_idx, UserPtr ptr, AddrScope scope) const noexcept {
    const Va va = ptr.va();
    const u64 gran = granule_bytes(config_.granule);
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      auto midx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      const auto* m = arenas_.mappings.get_idx(midx);
      if (m == nullptr) continue;
      const auto* reg = arenas_.regions.get_idx(m->region);
      if (reg == nullptr || reg->owner.idx != dom_idx || !m->va_range.contains_addr(va)) continue;
      if (scope == AddrScope::Shared) {
        u64 base_off = 0;
        if (qstd::mul_overflow(static_cast<u64>(m->page_offset.raw), gran, base_off)) {
          return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
        }
        return AddrKey{AddrKeyShared{m->memory, base_off + (va.raw - m->va_range.base.raw)}};
      }
      return AddrKey{AddrKeyPrivate{dom_idx, va}};
    }
    if (scope == AddrScope::Shared) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    return AddrKey{AddrKeyPrivate{dom_idx, va}};
  }

  qstd::Optional<SlotIdx<AddrRecTag>> find_addr_rec(const AddrKey& key) const noexcept {
    for (usize i = 0; i < arenas_.addr_recs.high_water(); ++i) {
      auto idx = *SlotIdx<AddrRecTag>::from_raw(static_cast<u32>(i));
      if (const auto* rec = arenas_.addr_recs.get_idx(idx); rec != nullptr && rec->key == key) {
        return idx;
      }
    }
    return qstd::nullopt;
  }

  void attach_owner_pi(GenId<ThreadTag> owner, SlotIdx<AddrRecTag> rec_idx) noexcept {
    if (auto t = arenas_.threads.get_mut(owner)) {
      bool exists = false;
      for (usize i = 0; i < 4; ++i) {
        if ((*t)->prio.owned_waits[i] == rec_idx) { exists = true; break; }
      }
      if (!exists) {
        for (usize i = 0; i < 4; ++i) {
          if (!(*t)->prio.owned_waits[i]) {
            (*t)->prio.owned_waits[i] = rec_idx;
            break;
          }
        }
      }
    }
    propagate_pi_boost(owner, 0u);
  }

  void detach_owner_pi(GenId<ThreadTag> owner, SlotIdx<AddrRecTag> rec_idx) noexcept {
    if (auto t = arenas_.threads.get_mut(owner)) {
      for (usize i = 0; i < 4; ++i) {
        if ((*t)->prio.owned_waits[i] == rec_idx) {
          (*t)->prio.owned_waits[i].reset();
        }
      }
    }
    propagate_pi_boost(owner, 0u);
  }

  void propagate_pi_boost(GenId<ThreadTag> tid, u32 depth) noexcept {
    if (depth >= kMaxPiDepth) return;
    auto t0 = arenas_.threads.get(tid);
    if (!t0) return;
    const auto owned = (*t0)->prio.owned_waits;

    Priority max_waiter{0};
    for (usize k = 0; k < 4; ++k) {
      if (!owned[k]) continue;
      const SlotIdx<AddrRecTag> ridx = *owned[k];
      for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
        auto widx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
        const auto* wt = arenas_.threads.get_idx(widx);
        if (wt == nullptr) continue;
        const auto* act = wt->lifecycle.get_if<ThreadActive>();
        if (act == nullptr) continue;
        const auto* blk = act->exec.get_if<ExecBlocked>();
        if (blk == nullptr) continue;
        if (const auto* aw = blk->reason.get_if<BlockAddrWait>(); aw && aw->rec == ridx) {
          const Priority wp = wt->prio.effective();
          if (wp > max_waiter) max_waiter = wp;
        }
      }
    }

    qstd::Optional<SlotIdx<AddrRecTag>> waiting_rec{};
    if (auto tm = arenas_.threads.get_mut(tid)) {
      (*tm)->prio.boost = max_waiter;
      const Priority eff = (*tm)->prio.effective();
      if (auto* act = (*tm)->lifecycle.get_if<ThreadActive>()) {
        if (auto* rdy = act->exec.get_if<ExecReady>()) {
          rdy->queued_level = eff;
        } else if (const auto* blk = act->exec.get_if<ExecBlocked>()) {
          if (const auto* aw = blk->reason.get_if<BlockAddrWait>()) {
            waiting_rec = aw->rec;
          }
        }
      }
    }
    KernelThreadStore ts{&arenas_};
    rq_sync(rq_, ts, tid.idx);

    if (waiting_rec) {
      if (const auto* ar = arenas_.addr_recs.get_idx(*waiting_rec); ar && ar->owner_thread) {
        propagate_pi_boost(*ar->owner_thread, depth + 1u);
      }
    }
  }

  void clear_thread_addr_ownership(GenId<ThreadTag> tid) noexcept {
    const auto* t = arenas_.threads.get_idx(tid.idx);
    if (t == nullptr) return;
    for (usize i = 0; i < 4; ++i) {
      if (t->prio.owned_waits[i]) {
        if (auto* ar = arenas_.addr_recs.get_idx_mut(*t->prio.owned_waits[i])) {
          if (ar->owner_thread == tid) ar->owner_thread.reset();
        }
      }
    }
  }

  template <HwDevice H>
  void process_expired_deadlines(H&) noexcept {
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto tid = arenas_.threads.gen_id(tidx);
      const auto* t = arenas_.threads.get_idx(tidx);
      if (!tid || t == nullptr) continue;
      const auto* act = t->lifecycle.get_if<ThreadActive>();
      if (act == nullptr) continue;
      const auto* blk = act->exec.get_if<ExecBlocked>();
      if (blk == nullptr || !blk->deadline || *blk->deadline > now_) continue;

      const BlockReason reason = blk->reason;
      u64 r1_out = 0;
      if (const auto* ir = reason.get_if<BlockIpcReply>()) {
        if (auto call_res = arenas_.calls.get_mut(ir->call)) {
          CallRecord* c = *call_res;
          if (c->phase == CallPhaseKind::Queued) {
            const SlotIdx<EndpointTag> ep_idx = c->endpoint.idx;
            const SlotIdx<DomainTag> cdom = c->caller_domain.idx;
            for (usize k = 0; k < kMaxMsgCaps; ++k) {
              if (c->caps[k]) {
                if (const auto* mv = c->caps[k]->get_if<CallCapMoving>()) {
                  if (const auto* d = arenas_.domains.get_idx(cdom)) {
                    (void)cap_table_unreserve(d->cap_table, arenas_.cap_chunks, arenas_.cap_dirs,
                                              mv->handle, ir->call.idx);
                  }
                }
              }
            }
            endpoint_unlink_queued_call(ep_idx, ir->call.idx);
            arenas_.calls.release(ir->call.idx);
            refund_objects(cdom, 1u);
          } else if (c->phase == CallPhaseKind::InProgress) {
            c->phase = CallPhaseKind::Abandoned;
          }
        }
      } else if (const auto* ircv = reason.get_if<BlockIpcReceive>()) {
        r1_out = ircv->replied_prior ? 1u : 0u;
      } else if (const auto* aw = reason.get_if<BlockAddrWait>()) {
        if (auto* ar = arenas_.addr_recs.get_idx_mut(aw->rec)) {
          if (ar->waiter_count > 0) --ar->waiter_count;
          const auto owner = ar->owner_thread;
          const u32 rem = ar->waiter_count;
          if (rem == 0) {
            arenas_.addr_recs.release(aw->rec);
            if (owner) detach_owner_pi(*owner, aw->rec);
          } else if (owner) {
            propagate_pi_boost(*owner, 0u);
          }
        }
      }
      wake_thread_with_completion(*tid, Completion{Status::TimedOut, 0, r1_out, 0});
    }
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
                (void)cap_take(dom.idx, *dom_h);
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
                      t->prio.base = new_prio;
                      if (auto* rdy = act->exec.get_if<ExecReady>()) {
                        rdy->queued_level = t->prio.effective();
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
                (*t)->prio.base = (*s)->base_priority();
                if (auto* rdy = act->exec.get_if<ExecReady>()) {
                  rdy->queued_level = (*t)->prio.effective();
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
              (*t)->prio.base = (*s)->base_priority();
              (*t)->lifecycle = ThreadActive{sres->id.idx, ExecReady{(*t)->prio.effective()}, now_};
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

            [&](const req::EndpointCreate& r) noexcept {
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              const NonZeroU16 ql = r.qlimit.value_or(*NonZeroU16::from_raw(kDefaultEndpointQlimit));
              auto eid = arenas_.endpoints.alloc(EndpointRecord{
                  .owner = dom,
                  .qlimit = ql,
                  .queued = 0,
                  .queue_head = qstd::nullopt,
                  .queue_tail = qstd::nullopt,
                  .serving_head = qstd::nullopt,
                  .handle_refs = 0,
              });
              if (!eid) { refund_objects(dom.idx, 1u); err(eid.error()); return; }
              auto h = cap_insert(dom.idx, EndpointCap{*eid, EndpointRights::all(), Badge::none()});
              if (!h) {
                arenas_.endpoints.release(eid->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw());
            },

            [&](const req::EndpointMint& r) noexcept {
              auto eres = resolve_endpoint(dom.idx, r.endpoint, EndpointRights(EndpointRight::Recv));
              if (!eres) { err(eres.error()); return; }
              if (eres->badge != Badge::none()) { err(ValidationError::InvalidFlags); return; }
              auto mask_r = EndpointRights::from_bits(r.mask);
              if (!mask_r) { err(ValidationError::InvalidFlags); return; }
              const EndpointRights new_r = eres->rights.intersect(*mask_r);
              auto h = cap_insert(dom.idx, EndpointCap{eres->id, new_r, r.badge});
              if (!h) { err(h.error()); return; }
              ok(h->raw());
            },

            [&](const req::IpcCall& r) noexcept {
              auto eres = resolve_endpoint(dom.idx, r.endpoint, EndpointRights(EndpointRight::Call));
              if (!eres) { err(eres.error()); return; }
              auto ep_res = arenas_.endpoints.get(eres->id);
              if (!ep_res) { err(CapError::Revoked); return; }
              if ((*ep_res)->queued >= (*ep_res)->qlimit.raw()) {
                err(ResourceError::QueueFull); return;
              }
              auto msg_res = read_msg_block(hw, dom.idx, r.msg);
              if (!msg_res) { err(msg_res.error()); return; }
              const MsgBlock msg = *msg_res;
              if (auto dm = check_distinct_moves(msg); !dm) { err(dm.error()); return; }
              for (u8 i = 0; i < msg.cap_count; ++i) {
                auto ch = HandleId::from_raw(msg.caps[i]);
                if (!ch) { err(CapError::BadHandle); return; }
                auto cap = cap_lookup(dom.idx, *ch);
                if (!cap) { err(cap.error()); return; }
                const bool is_move = (msg.flags & static_cast<u8>(1u << i)) != 0;
                if (is_move) {
                  if (!cap_can_transfer(*cap)) { err(CapError::NotTransferable); return; }
                } else if (!cap_can_copy(*cap)) {
                  err(CapError::NotTransferable); return;
                }
                if (!cap_attenuate_bits(*cap, msg.rights[i])) {
                  err(ValidationError::InvalidFlags); return;
                }
              }
              if (r.deadline.holds<DeadlinePoll>()) { err(StateError::WouldBlock); return; }
              qstd::Optional<Instant> dl{};
              if (const auto* da = r.deadline.get_if<DeadlineAt>()) {
                if (da->instant <= now_) { err(StateError::TimedOut); return; }
                dl = da->instant;
              }

              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto call_id = arenas_.calls.alloc(CallRecord{
                  .endpoint = eres->id,
                  .caller_thread = tid,
                  .caller_domain = dom,
                  .badge = eres->badge,
                  .caps = {},
                  .on_endpoint = Links<CallTag>::empty(),
                  .phase = CallPhaseKind::Queued,
                  .server_domain = qstd::nullopt,
                  .server_thread = qstd::nullopt,
              });
              if (!call_id) { refund_objects(dom.idx, 1u); err(call_id.error()); return; }

              qstd::Array<qstd::Optional<CallCap>, kMaxMsgCaps> call_caps{};
              auto rollback_call = [&](u8 up_to) noexcept {
                const auto* d = arenas_.domains.get_idx(dom.idx);
                for (u8 j = 0; j < up_to; ++j) {
                  if (call_caps[j]) {
                    if (const auto* mv = call_caps[j]->get_if<CallCapMoving>(); mv && d) {
                      (void)cap_table_unreserve(d->cap_table, arenas_.cap_chunks,
                                                arenas_.cap_dirs, mv->handle, call_id->idx);
                    }
                  }
                }
                arenas_.calls.release(call_id->idx);
                refund_objects(dom.idx, 1u);
              };
              for (u8 i = 0; i < msg.cap_count; ++i) {
                const HandleId ch = *HandleId::from_raw(msg.caps[i]);
                const bool is_move = (msg.flags & static_cast<u8>(1u << i)) != 0;
                if (is_move) {
                  const auto* d = arenas_.domains.get_idx(dom.idx);
                  auto rsv = d ? cap_table_reserve(d->cap_table, arenas_.cap_chunks, arenas_.cap_dirs,
                                                   ch, call_id->idx)
                               : qstd::Expected<Capability, SyscallError>{
                                     qstd::Unexpected{SyscallError{StateError::PeerDead}}};
                  if (!rsv) {
                    rollback_call(i);
                    err(rsv.error());
                    return;
                  }
                  call_caps[i] = CallCap{CallCapMoving{ch, msg.rights[i]}};
                } else {
                  auto cap = cap_lookup(dom.idx, ch);
                  if (!cap) {
                    rollback_call(i);
                    err(cap.error());
                    return;
                  }
                  auto att = cap_attenuate_bits(*cap, msg.rights[i]);
                  if (!att) {
                    rollback_call(i);
                    err(ValidationError::InvalidFlags);
                    return;
                  }
                  call_caps[i] = CallCap{CallCapCopied{*att}};
                }
              }
              if (auto* cm = arenas_.calls.get_idx_mut(call_id->idx)) cm->caps = call_caps;
              if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) {
                tm->msg_slot = msg;
                tm->out_va = r.msg;
                if (auto* act = tm->lifecycle.get_if<ThreadActive>()) {
                  act->exec = ExecBlocked{BlockIpcReply{*call_id}, dl};
                }
              }
              endpoint_enqueue_call(eres->id.idx, call_id->idx);
              current_[cpu.index()].reset();
              try_wake_endpoint_receiver(hw, eres->id);
              notify_source_event(hw, WaitSourceEndpoint{eres->id}, EventBits::readable());
            },

            [&](const req::IpcRecv& r) noexcept {
              auto eres = resolve_endpoint(dom.idx, r.endpoint, EndpointRights(EndpointRight::Recv));
              if (!eres) { err(eres.error()); return; }
              if (auto call_idx = endpoint_dequeue_call(eres->id.idx)) {
                auto del = deliver_call_to_receiver(hw, eres->id, *call_idx, tid, dom, r.msg);
                if (!del) {
                  endpoint_requeue_front(eres->id.idx, *call_idx);
                  err(del.error());
                  return;
                }
                ok(del->token.raw(), del->data_len, del->cap_count);
                return;
              }
              if (r.deadline.holds<DeadlinePoll>()) { err(StateError::WouldBlock); return; }
              qstd::Optional<Instant> dl{};
              if (const auto* da = r.deadline.get_if<DeadlineAt>()) {
                if (da->instant <= now_) { err(StateError::TimedOut); return; }
                dl = da->instant;
              }
              if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) {
                tm->out_va = r.msg;
                if (auto* act = tm->lifecycle.get_if<ThreadActive>()) {
                  act->exec = ExecBlocked{BlockIpcReceive{eres->id, false}, dl};
                }
              }
              current_[cpu.index()].reset();
            },

            [&](const req::IpcReply& r) noexcept {
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * ReplyItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, ReplyItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchIpcReply{}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ri = item->get<ItemReply>();
                  auto rr = sys_ipc_reply_one(hw, dom, ri.token, ri.msg);
                  st = rr ? Status::Ok : rr.error().status();
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st == Status::Ok) ++done;
              }
              ok(done);
            },

            [&](const req::IpcReplyRecv& r) noexcept {
              auto eres = resolve_endpoint(dom.idx, r.endpoint, EndpointRights(EndpointRight::Recv));
              if (!eres) { err(eres.error()); return; }
              if (auto rep = sys_ipc_reply_one(hw, dom, r.token, r.msg); !rep) {
                err(rep.error()); return;
              }
              if (auto call_idx = endpoint_dequeue_call(eres->id.idx)) {
                auto del = deliver_call_to_receiver(hw, eres->id, *call_idx, tid, dom, r.msg);
                if (!del) {
                  endpoint_requeue_front(eres->id.idx, *call_idx);
                  set_comp(Completion{del.error().status(), 0, 1u, 0});
                  return;
                }
                ok(del->token.raw(), del->data_len, del->cap_count);
                return;
              }
              if (r.deadline.holds<DeadlinePoll>()) {
                set_comp(Completion{Status::WouldBlock, 0, 1u, 0});
                return;
              }
              qstd::Optional<Instant> dl{};
              if (const auto* da = r.deadline.get_if<DeadlineAt>()) {
                if (da->instant <= now_) {
                  set_comp(Completion{Status::TimedOut, 0, 1u, 0});
                  return;
                }
                dl = da->instant;
              }
              if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) {
                tm->out_va = r.msg;
                if (auto* act = tm->lifecycle.get_if<ThreadActive>()) {
                  act->exec = ExecBlocked{BlockIpcReceive{eres->id, true}, dl};
                }
              }
              current_[cpu.index()].reset();
            },

            [&](const req::SignalCreate&) noexcept {
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto sid = arenas_.signals.alloc(SignalRecord{
                  .owner = dom,
                  .bits = EventBits::none(),
                  .handle_refs = 0,
              });
              if (!sid) { refund_objects(dom.idx, 1u); err(sid.error()); return; }
              auto h = cap_insert(dom.idx, SignalCap{*sid, SignalRights::all()});
              if (!h) {
                arenas_.signals.release(sid->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw());
            },

            [&](const req::SignalRaise& r) noexcept {
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * RaiseItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, RaiseItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchSignalRaise{}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ri = item->get<ItemRaise>();
                  auto sres = resolve_signal(dom.idx, ri.signal, SignalRights(SignalRight::Raise));
                  if (!sres) {
                    st = sres.error().status();
                  } else if (ri.bits.raw != 0) {
                    if (auto* sm = arenas_.signals.get_idx_mut(sres->id.idx)) {
                      sm->bits = sm->bits.union_with(ri.bits);
                    }
                    notify_source_event(hw, WaitSourceSignal{sres->id}, ri.bits);
                  }
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st == Status::Ok) ++done;
              }
              ok(done);
            },

            [&](const req::WaitSetCreate&) noexcept {
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto wid = arenas_.waitsets.alloc(WaitSetRecord{
                  .owner = dom,
                  .regs_head = qstd::nullopt,
                  .ready_head = qstd::nullopt,
                  .ready_tail = qstd::nullopt,
                  .registrations = 0,
                  .handle_refs = 0,
              });
              if (!wid) { refund_objects(dom.idx, 1u); err(wid.error()); return; }
              auto h = cap_insert(dom.idx, WaitSetCap{*wid, WaitSetRights::all()});
              if (!h) {
                arenas_.waitsets.release(wid->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw());
            },

            [&](const req::WaitSetWatch& r) noexcept {
              auto wres = resolve_waitset(dom.idx, r.waitset, WaitSetRights(WaitSetRight::WatchCtl));
              if (!wres) { err(wres.error()); return; }
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * WatchItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, WatchItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchWaitSetWatch{r.waitset}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& wi = item->get<ItemWatch>();
                  if (wi.mask.raw == 0) {
                    st = Status::Invalid;
                  } else if (ws_find_reg_by_key(wres->id.idx, wi.key).has_value()) {
                    st = Status::Conflict;
                  } else {
                    auto cap = cap_lookup(dom.idx, wi.source);
                    if (!cap) {
                      st = cap.error().status();
                    } else {
                      qstd::Optional<WaitSource> src{};
                      EventBits init_bits = EventBits::none();
                      if (const auto* sc = cap->get_if<SignalCap>()) {
                        if (!sc->rights.contains(SignalRight::Watch)) st = Status::NoRights;
                        else if (auto s = arenas_.signals.get(sc->id); !s) st = Status::Revoked;
                        else { src = WaitSource{WaitSourceSignal{sc->id}}; init_bits = (*s)->bits.intersect(wi.mask); }
                      } else if (const auto* ec = cap->get_if<EndpointCap>()) {
                        if (!ec->rights.contains(EndpointRight::Watch)) st = Status::NoRights;
                        else if (auto e = arenas_.endpoints.get(ec->id); !e) st = Status::Revoked;
                        else {
                          src = WaitSource{WaitSourceEndpoint{ec->id}};
                          if ((*e)->queued > 0) init_bits = EventBits::readable().intersect(wi.mask);
                        }
                      } else if (const auto* dc = cap->get_if<DomainCap>()) {
                        if (!dc->rights.contains(DomainRight::Watch)) st = Status::NoRights;
                        else if (!arenas_.domains.get(dc->id)) st = Status::Revoked;
                        else { src = WaitSource{WaitSourceDomain{dc->id}}; }
                      } else {
                        st = Status::KindMismatch;
                      }
                      if (src) {
                        const auto* ws = arenas_.waitsets.get_idx(wres->id.idx);
                        const SlotIdx<DomainTag> ws_owner = ws ? ws->owner.idx : dom.idx;
                        if (auto chg = charge_objects(ws_owner, 1u); !chg) {
                          st = chg.error().status();
                        } else {
                          const auto old_head = ws ? ws->regs_head : qstd::nullopt;
                          auto rg = arenas_.regs.alloc(RegRecord{
                              .waitset = wres->id.idx,
                              .source = *src,
                              .key = wi.key,
                              .mask = wi.mask,
                              .next_reg = old_head,
                              .ready = qstd::nullopt,
                          });
                          if (!rg) {
                            refund_objects(ws_owner, 1u);
                            st = SyscallError{rg.error()}.status();
                          } else {
                            if (auto* wsm = arenas_.waitsets.get_idx_mut(wres->id.idx)) {
                              wsm->regs_head = rg->idx;
                              ++wsm->registrations;
                            }
                            if (init_bits.raw != 0) {
                              ws_enqueue_ready(wres->id.idx, rg->idx, init_bits, false, now_);
                              try_wake_waitset_waiters(hw, wres->id);
                            }
                          }
                        }
                      }
                    }
                  }
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st == Status::Ok) ++done;
              }
              ok(done);
            },

            [&](const req::WaitSetUnwatch& r) noexcept {
              auto wres = resolve_waitset(dom.idx, r.waitset, WaitSetRights(WaitSetRight::WatchCtl));
              if (!wres) { err(wres.error()); return; }
              u64 done = 0;
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * UnwatchItem::kSize);
                if (!ptr) { err(ValidationError::InvalidRange); return; }
                qstd::Array<u8, UnwatchItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { err(ValidationError::InvalidRange); return; }
                auto item = decode_item(BatchWaitSetUnwatch{r.waitset}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ui = item->get<ItemUnwatch>();
                  if (auto ridx = ws_find_reg_by_key(wres->id.idx, ui.key)) {
                    remove_registration(wres->id.idx, *ridx);
                  } else {
                    st = Status::Invalid;
                  }
                }
                write_u32_le(buf, 0x00, static_cast<u32>(st));
                (void)hw.write_user(dom.idx, *ptr, buf);
                if (st == Status::Ok) ++done;
              }
              ok(done);
            },

            [&](const req::WaitSetWait& r) noexcept {
              auto wres = resolve_waitset(dom.idx, r.waitset, WaitSetRights(WaitSetRight::Wait));
              if (!wres) { err(wres.error()); return; }
              auto ws_res = arenas_.waitsets.get(wres->id);
              if (!ws_res) { err(CapError::Revoked); return; }
              if ((*ws_res)->ready_head) {
                auto cnt = drain_waitset_events(hw, wres->id.idx, dom.idx, r.buf, r.max);
                if (!cnt) { err(cnt.error()); return; }
                ok(*cnt);
                return;
              }
              if (r.deadline.holds<DeadlinePoll>()) { err(StateError::WouldBlock); return; }
              qstd::Optional<Instant> dl{};
              if (const auto* da = r.deadline.get_if<DeadlineAt>()) {
                if (da->instant <= now_) { err(StateError::TimedOut); return; }
                dl = da->instant;
              }
              if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) {
                tm->out_va = r.buf;
                if (auto* act = tm->lifecycle.get_if<ThreadActive>()) {
                  act->exec = ExecBlocked{BlockWaitSet{wres->id, r.max}, dl};
                }
              }
              current_[cpu.index()].reset();
            },

            [&](const req::AddrWait& r) noexcept {
              UserPtr va = *UserPtr::from_raw(4u);
              WordWidth width = WordWidth::U32;
              u64 expected = 0;
              AddrScope scope = AddrScope::Private;
              qstd::Optional<HandleId> owner_opt{};
              if (const auto* p = r.op.get_if<AddrWaitPrivate>()) {
                va = p->va; width = p->width; expected = p->expected;
                scope = AddrScope::Private; owner_opt = p->owner;
              } else if (const auto* s = r.op.get_if<AddrWaitShared>()) {
                va = s->va; width = s->width; expected = s->expected;
                scope = AddrScope::Shared;
              }
              const u64 align = (width == WordWidth::U32) ? 4u : 8u;
              if ((va.raw() & (align - 1u)) != 0) { err(ValidationError::UnalignedAddress); return; }
              auto key = resolve_addr_key(dom.idx, va, scope);
              if (!key) { err(key.error()); return; }

              u64 actual = 0;
              if (width == WordWidth::U32) {
                qstd::Array<u8, 4> b{};
                if (!hw.read_user(dom.idx, va, b)) { err(ValidationError::InvalidRange); return; }
                actual = read_u32_le(b, 0);
              } else {
                qstd::Array<u8, 8> b{};
                if (!hw.read_user(dom.idx, va, b)) { err(ValidationError::InvalidRange); return; }
                actual = read_u64_le(b, 0);
              }
              if (actual != expected) { err(StateError::WouldBlock); return; }

              qstd::Optional<GenId<ThreadTag>> owner_tid{};
              if (owner_opt) {
                auto ot = resolve_thread(dom.idx, *owner_opt, ThreadRights::empty());
                if (!ot) { err(ot.error()); return; }
                auto trec = arenas_.threads.get(ot->id);
                if (!trec || (*trec)->domain != dom) { err(ValidationError::InvalidRange); return; }
                owner_tid = ot->id;
              }

              if (r.deadline.holds<DeadlinePoll>()) { err(StateError::WouldBlock); return; }
              qstd::Optional<Instant> dl{};
              if (const auto* da = r.deadline.get_if<DeadlineAt>()) {
                if (da->instant <= now_) { err(StateError::TimedOut); return; }
                dl = da->instant;
              }

              SlotIdx<AddrRecTag> rec_idx = *SlotIdx<AddrRecTag>::from_raw(0);
              qstd::Optional<GenId<ThreadTag>> displaced_owner{};
              if (auto existing = find_addr_rec(*key)) {
                rec_idx = *existing;
                if (auto* ar = arenas_.addr_recs.get_idx_mut(rec_idx)) {
                  ++ar->waiter_count;
                  if (owner_tid) {
                    if (ar->owner_thread && *ar->owner_thread != *owner_tid) {
                      displaced_owner = ar->owner_thread;
                    }
                    ar->owner_thread = owner_tid;
                  }
                }
              } else {
                auto aid = arenas_.addr_recs.alloc(AddrRec{*key, owner_tid, 1u});
                if (!aid) { err(aid.error()); return; }
                rec_idx = aid->idx;
              }

              if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) {
                if (auto* act = tm->lifecycle.get_if<ThreadActive>()) {
                  act->exec = ExecBlocked{BlockAddrWait{rec_idx}, dl};
                }
              }
              current_[cpu.index()].reset();
              if (displaced_owner) {
                detach_owner_pi(*displaced_owner, rec_idx);
              }
              if (owner_tid) {
                attach_owner_pi(*owner_tid, rec_idx);
              }
            },

            [&](const req::AddrWake& r) noexcept {
              UserPtr va = *UserPtr::from_raw(4u);
              AddrScope scope = AddrScope::Private;
              bool wake_all = false;
              qstd::Optional<HandleId> handoff_opt{};
              if (const auto* o = r.op.get_if<AddrWakeOne>()) {
                va = o->va; scope = o->scope; wake_all = false; handoff_opt = o->handoff_owner;
              } else if (const auto* a = r.op.get_if<AddrWakeAll>()) {
                va = a->va; scope = a->scope; wake_all = true;
              }
              auto key = resolve_addr_key(dom.idx, va, scope);
              if (!key) { err(key.error()); return; }
              auto rec_opt = find_addr_rec(*key);
              if (!rec_opt) { ok(0u); return; }
              const SlotIdx<AddrRecTag> rec_idx = *rec_opt;

              qstd::Optional<GenId<ThreadTag>> handoff_tid{};
              if (handoff_opt) {
                auto ht = resolve_thread(dom.idx, *handoff_opt, ThreadRights::empty());
                if (!ht) { err(ht.error()); return; }
                auto trec = arenas_.threads.get(ht->id);
                if (!trec || (*trec)->domain != dom) { err(ValidationError::InvalidRange); return; }
                handoff_tid = ht->id;
              }

              qstd::Optional<GenId<ThreadTag>> old_owner{};
              if (const auto* ar = arenas_.addr_recs.get_idx(rec_idx)) old_owner = ar->owner_thread;

              u64 woken = 0;
              for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
                auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
                auto wtid = arenas_.threads.gen_id(tidx);
                const auto* wt = arenas_.threads.get_idx(tidx);
                if (!wtid || wt == nullptr) continue;
                const auto* act = wt->lifecycle.get_if<ThreadActive>();
                if (act == nullptr) continue;
                const auto* blk = act->exec.get_if<ExecBlocked>();
                if (blk == nullptr) continue;
                const auto* aw = blk->reason.get_if<BlockAddrWait>();
                if (aw == nullptr || aw->rec != rec_idx) continue;

                wake_thread_with_completion(*wtid, Completion{Status::Ok, 0, 0, 0});
                ++woken;
                if (auto* ar = arenas_.addr_recs.get_idx_mut(rec_idx)) {
                  if (ar->waiter_count > 0) --ar->waiter_count;
                }
                if (!wake_all) break;
              }

              const u32 rem = arenas_.addr_recs.get_idx(rec_idx)
                                  ? arenas_.addr_recs.get_idx(rec_idx)->waiter_count
                                  : 0u;
              if (rem == 0) {
                arenas_.addr_recs.release(rec_idx);
                if (old_owner) detach_owner_pi(*old_owner, rec_idx);
              } else if (handoff_tid) {
                if (old_owner) detach_owner_pi(*old_owner, rec_idx);
                if (auto* ar = arenas_.addr_recs.get_idx_mut(rec_idx)) {
                  ar->owner_thread = handoff_tid;
                }
                attach_owner_pi(*handoff_tid, rec_idx);
              } else if (old_owner) {
                propagate_pi_boost(*old_owner, 0u);
              }
              ok(woken);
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
        act->exec = ExecReady{t->prio.effective()};
        act->arrival = Instant{now_.ns + 1u};
        KernelThreadStore ts{&arenas_};
        rq_sync(rq_, ts, tid.idx);
      }
    }
    current_[cpu.index()].reset();
  }

  template <HwDevice H>
  void terminate_running_thread(H& hw, CpuId cpu, GenId<ThreadTag> tid, u8) noexcept {
    clear_thread_addr_ownership(tid);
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
        cur_prio = t->prio.effective();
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

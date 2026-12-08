// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel_invariants;

import quark.std;
import quark.abi;
import :arena;
import :cap;
import :frames;
import :range_tree;
import :run_queue;
import :records;
import :kernel_state;
import :kernel_mem;
import :kernel_ipc;
import :kernel_lifecycle;

export namespace quark::core {

class KernelInvariantsBase : protected KernelLifecycleBase {
 public:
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
          if (const auto* c = arenas_.calls.get_idx(cidx);
              c != nullptr && c->origin.holds<CallOriginUser>() &&
              c->phase != CallPhaseKind::Abandoned && c->caller_domain.idx == didx) {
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
        for (usize j = 0; j < arenas_.suspends.high_water(); ++j) {
          auto sidx = *SlotIdx<SuspendTag>::from_raw(static_cast<u32>(j));
          if (const auto* sr = arenas_.suspends.get_idx(sidx); sr != nullptr && sr->charged == didx) {
            ++actual_objects;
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
    // Verify stop overlays, SuspendRecord counts, owned_waits, dead-domain threads & IPC callers
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto tid = arenas_.threads.gen_id(tidx);
      const auto* t = arenas_.threads.get_idx(tidx);
      if (!tid || t == nullptr) continue;
      const auto* owner_d = arenas_.domains.get_idx(t->domain.idx);
      if (owner_d == nullptr || owner_d->phase != DomainPhase::Alive) {
        return qstd::Unexpected{InvariantError::LiveThreadInDeadDomain};
      }
      if (const auto* act = t->lifecycle.get_if<ThreadActive>()) {
        if (stop_is_stopped(act->stop) && act->exec.holds<ExecRunning>()) {
          return qstd::Unexpected{InvariantError::StoppedThreadRunning};
        }
        if (const auto* blk = act->exec.get_if<ExecBlocked>()) {
          if (const auto* ir = blk->reason.get_if<BlockIpcReply>()) {
            auto call = arenas_.calls.get(ir->call);
            if (!call || !arenas_.endpoints.get((*call)->endpoint)) {
              return qstd::Unexpected{InvariantError::OrphanedIpcCaller};
            }
          }
        }
        u16 live_tokens = 0;
        for (usize si = 0; si < arenas_.suspends.high_water(); ++si) {
          auto sidx = *SlotIdx<SuspendTag>::from_raw(static_cast<u32>(si));
          if (const auto* sr = arenas_.suspends.get_idx(sidx); sr != nullptr && sr->target == *tid) {
            ++live_tokens;
          }
        }
        if (live_tokens != stop_count(act->stop)) {
          return qstd::Unexpected{InvariantError::StopCountMismatch};
        }
      }
      for (usize k = 0; k < 4; ++k) {
        if (t->prio.owned_waits[k]) {
          const auto* ar = arenas_.addr_recs.get_idx(*t->prio.owned_waits[k]);
          if (ar == nullptr || ar->owner_thread != *tid) {
            return qstd::Unexpected{InvariantError::OwnedWaitMismatch};
          }
        }
      }
    }
    // Verify no reclaimable Dead domain is left behind
    for (usize i = 0; i < arenas_.domains.high_water(); ++i) {
      auto didx = *SlotIdx<DomainTag>::from_raw(static_cast<u32>(i));
      const auto* d = arenas_.domains.get_idx(didx);
      if (d == nullptr || d->phase != DomainPhase::Dead) continue;
      if (d->children == 0) {
        bool has_mem = false;
        for (usize j = 0; j < arenas_.memories.high_water(); ++j) {
          auto midx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(j));
          if (const auto* m = arenas_.memories.get_idx(midx); m != nullptr && m->owner.idx == didx) {
            has_mem = true;
            break;
          }
        }
        if (!has_mem) {
          return qstd::Unexpected{InvariantError::ReclaimableDeadDomain};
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
          return mc != nullptr && mc->id.idx == idx && arenas_.memories.names(mc->id);
        });
        if (actual != m->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.endpoints.high_water(); ++i) {
      auto idx = *SlotIdx<EndpointTag>::from_raw(static_cast<u32>(i));
      if (const auto* ep = arenas_.endpoints.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* ec = cap.get_if<EndpointCap>();
          return ec != nullptr && ec->id.idx == idx && arenas_.endpoints.names(ec->id);
        });
        if (actual != ep->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.signals.high_water(); ++i) {
      auto idx = *SlotIdx<SignalTag>::from_raw(static_cast<u32>(i));
      if (const auto* sg = arenas_.signals.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* sc = cap.get_if<SignalCap>();
          return sc != nullptr && sc->id.idx == idx && arenas_.signals.names(sc->id);
        });
        if (actual != sg->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.waitsets.high_water(); ++i) {
      auto idx = *SlotIdx<WaitSetTag>::from_raw(static_cast<u32>(i));
      if (const auto* ws = arenas_.waitsets.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* wc = cap.get_if<WaitSetCap>();
          return wc != nullptr && wc->id.idx == idx && arenas_.waitsets.names(wc->id);
        });
        if (actual != ws->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    return {};
  }

 protected:
  using KernelLifecycleBase::KernelLifecycleBase;
};

}  // namespace quark::core

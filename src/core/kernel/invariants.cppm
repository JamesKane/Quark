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

/// One page the kernel expects a CPU page table to hold (Swift `Translation`).
struct Translation {
  SlotIdx<DomainTag> space;
  Va va;
  qstd::Optional<PhysFrame> frame;
  PageProt prot{PageProt::None};
  bool device{false};
};

/// One page the kernel expects an IOMMU context to hold (Swift `IoTranslation`).
struct IoTranslation {
  SlotIdx<DeviceCtxTag> context;
  IoPage iova;
  qstd::Optional<PhysFrame> frame;
  DeviceAccess access{DeviceAccess::ReadOnly};
  bool active{false};
};

class KernelInvariantsBase : protected KernelLifecycleBase {
 public:
  // -------------------------------------------------------------------------
  // Hardware views (Swift `HwView`): what the page tables and IOMMU should hold
  // -------------------------------------------------------------------------
  template <typename F>
  void for_each_translation(F&& body) const noexcept {
    const u64 gran = granule_bytes(config_.granule);
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      const auto* m = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i)));
      if (m == nullptr) continue;
      const auto* region = arenas_.regions.get_idx(m->region);
      if (region == nullptr) continue;
      const u64 pages = m->va_range.len() / gran;
      for (u64 p = 0; p < pages; ++p) {
        Translation t{region->owner.idx, Va{m->va_range.base.raw + p * gran}, qstd::nullopt, m->prot, false};
        if (const auto* ram = m->backing.get_if<MapBackingMemory>()) {
          if (auto e = mem_get_entry(ram->memory, ram->page_offset.raw + static_cast<u32>(p)); e && e->frame) {
            t.frame = arenas_.frames.phys_of(*e->frame);
            // A CoW page is read-only in hardware until its first write breaks the share.
            if (e->cow && t.prot == PageProt::ReadWrite) t.prot = PageProt::ReadOnly;
          }
        } else if (const auto* win = m->backing.get_if<MapBackingWindow>()) {
          t.device = true;
          t.prot = page_prot_is_writable(m->prot) ? PageProt::ReadWrite : PageProt::ReadOnly;
          if (const auto* w = arenas_.windows.get_idx(win->window)) {
            t.frame = PhysFrame{PhysAddr{w->range.base.raw + win->byte_offset + p * gran}};
          }
        }
        body(t);
      }
    }
  }

  template <typename F>
  void for_each_io_translation(F&& body) const noexcept {
    for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
      const auto* loan = arenas_.loans.get_idx(*SlotIdx<LoanTag>::from_raw(static_cast<u32>(i)));
      if (loan == nullptr) continue;
      const auto* stream = arenas_.streams.get_idx(loan->stream.idx);
      if (stream == nullptr) continue;
      for (u32 p = 0; p < loan->pages.raw(); ++p) {
        IoTranslation t{stream->device_ctx, IoPage{loan->iova_page.raw + p}, qstd::nullopt, loan->access,
                        loan->state == LoanState::Active};
        if (auto f = mem_get_frame(loan->memory, loan->mem_page.raw + p)) t.frame = arenas_.frames.phys_of(*f);
        body(t);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Continuous Invariant Verification
  // -------------------------------------------------------------------------
  /// SchedContexts: each throttle list holds exactly the threads throttled on that context;
  /// `charged_children` counts the contexts charging it; a retired context has children.
  constexpr qstd::Expected<void, InvariantError> check_sched_invariants() const noexcept {
    const auto bad = qstd::Unexpected{InvariantError::SchedMalformed};
    for (usize i = 0; i < arenas_.scheds.high_water(); ++i) {
      const auto sidx = *SlotIdx<SchedTag>::from_raw(static_cast<u32>(i));
      const auto* s = arenas_.scheds.get_idx(sidx);
      if (s == nullptr) continue;
      u32 children = 0;
      for (usize j = 0; j < arenas_.scheds.high_water(); ++j) {
        const auto* c = arenas_.scheds.get_idx(*SlotIdx<SchedTag>::from_raw(static_cast<u32>(j)));
        if (c != nullptr && c->charge_parent == sidx) ++children;
      }
      if (children != s->charged_children || (s->retired && children == 0)) return bad;
      usize listed = 0;
      auto cur = s->throttled_head;
      for (; cur && listed <= arenas_.threads.high_water(); ++listed) {
        const auto* t = arenas_.threads.get_idx(*cur);
        const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
        const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
        const auto* th = blk ? blk->reason.get_if<BlockThrottled>() : nullptr;
        if (th == nullptr || th->charged != sidx) return bad;
        cur = th->next;
      }
      usize throttled = 0;
      for (usize j = 0; j < arenas_.threads.high_water(); ++j) {
        const auto* t = arenas_.threads.get_idx(*SlotIdx<ThreadTag>::from_raw(static_cast<u32>(j)));
        const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
        const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
        const auto* th = blk ? blk->reason.get_if<BlockThrottled>() : nullptr;
        if (th != nullptr && th->charged == sidx) ++throttled;
      }
      if (cur || listed != throttled) return bad;
    }
    return check_budget_invariants();
  }

  /// Swift `budgetViolation`: budgets within their windows, time-constraint admission and
  /// deadlines, charged children never ahead of their parent, throttling only while spent.
  constexpr qstd::Expected<void, InvariantError> check_budget_invariants() const noexcept {
    const auto bad = qstd::Unexpected{InvariantError::BudgetViolation};
    u64 density = 0;
    for (usize i = 0; i < arenas_.scheds.high_water(); ++i) {
      const auto sidx = *SlotIdx<SchedTag>::from_raw(static_cast<u32>(i));
      const auto* s = arenas_.scheds.get_idx(sidx);
      if (s == nullptr) continue;
      if (s->replenish && s->replenish->used.ns > s->replenish->budget.ns) return bad;
      if (s->tc) {
        if (s->tc->used.ns > s->tc->budget.ns) return bad;
        if (s->tc->pending_deadline && s->tc->period_end && *s->tc->pending_deadline > *s->tc->period_end) return bad;
        if (arenas_.scheds.gen_id(sidx)) {
          u64 sum = 0;
          density = qstd::add_overflow(density, s->tc->density_ppm(), sum) ? ~u64{0} : sum;
        }
      }
      if (s->charge_parent) {
        const auto* p = arenas_.scheds.get_idx(*s->charge_parent);
        if (p != nullptr && s->runtime_ns > p->runtime_ns) return bad;
      }
      if (s->throttled_head && !s->exhausted_until(now_)) return bad;
    }
    if (density > u64{config_.tc_density_ppm} * u64{config_.cpus}) return bad;
    // A ready or running thread never runs on a spent charge chain, except one still running on
    // a CPU that has been kicked to throttle it (in transit; Swift 339fd33).
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      const auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      const auto* t = arenas_.threads.get_idx(tidx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      if (act == nullptr || !act->sched) continue;
      const bool runnable = act->exec.holds<ExecReady>() || act->exec.holds<ExecRunning>();
      if (!runnable || !chain_exhausted(act->sched)) continue;
      bool kicked_runner = false;
      if (act->exec.holds<ExecRunning>()) {
        for (u16 c = 0; c < config_.cpus; ++c) {
          if (current_[c] && current_[c]->idx == tidx && kick_[c]) kicked_runner = true;
        }
      }
      if (!kicked_runner) return bad;
    }
    return {};
  }

  /// Swift `liveAboveHighWater`: no arena holds a live record at or above its high-water mark.
  constexpr bool any_live_above_high_water() const noexcept {
    const auto& a = arenas_;
    return a.domains.live_above_high_water() || a.threads.live_above_high_water() ||
           a.scheds.live_above_high_water() || a.memories.live_above_high_water() ||
           a.page_chunks.live_above_high_water() || a.regions.live_above_high_water() ||
           a.mappings.live_above_high_water() || a.cap_chunks.live_above_high_water() ||
           a.cap_dirs.live_above_high_water() || a.endpoints.live_above_high_water() ||
           a.calls.live_above_high_water() || a.signals.live_above_high_water() ||
           a.waitsets.live_above_high_water() || a.regs.live_above_high_water() ||
           a.addr_recs.live_above_high_water() || a.suspends.live_above_high_water() ||
           a.faults.live_above_high_water() || a.leases.live_above_high_water() ||
           a.windows.live_above_high_water() || a.lines.live_above_high_water() ||
           a.streams.live_above_high_water() || a.loans.live_above_high_water() ||
           a.traps.live_above_high_water() || a.parts.live_above_high_water() ||
           a.traces.live_above_high_water();
  }

  /// Swift `danglingBlockReason`, `stoppingWithoutKick`, `schedulingInversion`, `cpuNotKicked`.
  constexpr qstd::Expected<void, InvariantError> check_thread_sched_invariants() const noexcept {
    // The suspend-waiter list is well formed: every member is a live record marked on it, with
    // a matching back link, and the walk ends within the arena.
    {
      qstd::Optional<SlotIdx<ThreadTag>> prev{};
      auto cur = sw_head_;
      usize steps = 0;
      while (cur) {
        const auto* t = arenas_.threads.get_idx(*cur);
        if (t == nullptr || !t->sw_on || t->sw_link.prev != prev || ++steps > arenas_.threads.capacity()) {
          return qstd::Unexpected{InvariantError::DanglingBlockReason};
        }
        prev = cur;
        cur = t->sw_link.next;
      }
    }
    // Each endpoint's receiver list: well linked, members name it, ascending by slot; together
    // the lists hold exactly the threads marked on one.
    {
      usize listed = 0;
      for (usize e = 0; e < arenas_.endpoints.high_water(); ++e) {
        const auto eidx = *SlotIdx<EndpointTag>::from_raw(static_cast<u32>(e));
        const auto* ep = arenas_.endpoints.get_idx(eidx);
        if (ep == nullptr) continue;
        qstd::Optional<SlotIdx<ThreadTag>> prev{};
        auto cur = ep->receivers_head;
        while (cur) {
          const auto* t = arenas_.threads.get_idx(*cur);
          if (t == nullptr || !t->rv_on || t->rv_ep != eidx || t->rv_link.prev != prev ||
              (prev && prev->raw() >= cur->raw()) || ++listed > arenas_.threads.capacity()) {
            return qstd::Unexpected{InvariantError::DanglingBlockReason};
          }
          prev = cur;
          cur = t->rv_link.next;
        }
      }
      usize marked = 0;
      for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
        const auto* t = arenas_.threads.get_idx(*SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i)));
        if (t == nullptr) continue;
        if (t->rv_on != t->rv_ep.has_value()) return qstd::Unexpected{InvariantError::DanglingBlockReason};
        if (t->rv_on) ++marked;
      }
      if (marked != listed) return qstd::Unexpected{InvariantError::DanglingBlockReason};
    }
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      const auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      const auto* t = arenas_.threads.get_idx(tidx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      if (act == nullptr) continue;
      if (act->stop.holds<StopStopping>()) {
        const auto* run = act->exec.get_if<ExecRunning>();
        if (run == nullptr || !kick_[run->cpu.index()]) return qstd::Unexpected{InvariantError::StoppingWithoutKick};
      }
      if (const auto* rdy = act->exec.get_if<ExecReady>(); rdy && rdy->queued_level != t->prio.effective()) {
        return qstd::Unexpected{InvariantError::SchedulingInversion};
      }
      const auto* blk = act->exec.get_if<ExecBlocked>();
      if (blk == nullptr) continue;
      const auto tid = arenas_.threads.gen_id(tidx);
      bool dangling = false;
      if (const auto* r = blk->reason.get_if<BlockIpcReply>()) {
        auto c = arenas_.calls.get(r->call);
        dangling = !c || (*c)->caller_thread != tid || (*c)->phase == CallPhaseKind::Abandoned;
      } else if (const auto* rr = blk->reason.get_if<BlockIpcReceive>()) {
        dangling = !arenas_.endpoints.get(rr->endpoint);
      } else if (const auto* rw = blk->reason.get_if<BlockWaitSet>()) {
        dangling = !arenas_.waitsets.get(rw->waitset);
      } else if (const auto* ra = blk->reason.get_if<BlockAddrWait>()) {
        dangling = arenas_.addr_recs.get_idx(ra->rec) == nullptr;
      }
      // A suspend waiter off the list would never be settled.
      if (blk->reason.holds<BlockSuspending>() && !t->sw_on) dangling = true;
      // A receiver off its endpoint's list would never get a call.
      if (const auto* rr = blk->reason.get_if<BlockIpcReceive>(); rr && (!t->rv_on || t->rv_ep != rr->endpoint.idx)) {
        dangling = true;
      }
      if (dangling) return qstd::Unexpected{InvariantError::DanglingBlockReason};
    }
    for (u16 c = 0; c < config_.cpus; ++c) {
      const CpuId cpu = *CpuId::from_index(c);
      if (!kick_[c] && cpu_needs_entry(cpu)) {
        return qstd::Unexpected{current_[c] ? InvariantError::SchedulingInversion : InvariantError::CpuNotKicked};
      }
    }
    return {};
  }

  constexpr qstd::Expected<void, InvariantError> check_invariants() const noexcept {
    if (!arenas_.frames.check_invariants()) {
      return qstd::Unexpected{InvariantError::FrameTableMalformed};
    }
    if (any_live_above_high_water()) return qstd::Unexpected{InvariantError::LiveAboveHighWater};
    if (auto r = check_sched_invariants(); !r) return r;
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
      if (const auto* wb = mr->backing.get_if<MapBackingWindow>()) {
        if (page_prot_is_executable(mr->prot) ||
            (page_prot_is_writable(mr->prot) && wb->max_access == DeviceAccess::ReadOnly) ||
            !arenas_.windows.get_idx(wb->window)) {
          return qstd::Unexpected{InvariantError::WxViolation};
        }
      } else if (const auto* mb = mr->backing.get_if<MapBackingMemory>()) {
        const auto* mem = arenas_.memories.get_idx(mb->memory);
        if (mem == nullptr || !page_prot_permitted_by(mr->prot, mem->max_prot)) {
          return qstd::Unexpected{InvariantError::WxViolation};
        }
      }
    }
    // Recompute MemoryRecord::map_refs and dma_loans from live records
    for (usize i = 0; i < arenas_.memories.high_water(); ++i) {
      auto midx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(i));
      const auto* mem = arenas_.memories.get_idx(midx);
      if (mem == nullptr) continue;
      u32 actual_maps = 0;
      for (usize j = 0; j < arenas_.mappings.high_water(); ++j) {
        auto map_idx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(j));
        if (const auto* mr = arenas_.mappings.get_idx(map_idx); mr != nullptr) {
          if (const auto* mb = mr->backing.get_if<MapBackingMemory>(); mb && mb->memory == midx) {
            ++actual_maps;
          }
        }
      }
      if (actual_maps != mem->map_refs) {
        return qstd::Unexpected{InvariantError::MemoryMapRefsMismatch};
      }
      u32 actual_mem_loans = 0;
      for (usize j = 0; j < arenas_.loans.high_water(); ++j) {
        auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(j));
        if (const auto* ln = arenas_.loans.get_idx(lidx); ln != nullptr && ln->memory == midx) {
          ++actual_mem_loans;
        }
      }
      if (actual_mem_loans != mem->dma_loans) {
        return qstd::Unexpected{InvariantError::DmaLoanMismatch};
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
          actual_objects += kThreadObjects;  // thread + preallocated fault and call records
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
          if (const auto* s = arenas_.scheds.get_idx(sidx);
              s != nullptr && !s->retired && s->owner.idx == didx) {
            ++actual_objects;
          }
        }
        for (usize j = 0; j < arenas_.memories.high_water(); ++j) {
          auto midx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(j));
          if (const auto* m = arenas_.memories.get_idx(midx); m != nullptr && m->owner == didx) {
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
          if (const auto* sr = arenas_.suspends.get_idx(sidx); sr != nullptr && sr->charged.idx == didx && arenas_.domains.names(sr->charged)) {
            ++actual_objects;
          }
        }
        // Leases and their hardware objects charge the lease, not the domain (Swift L3); DMA
        // loans still charge the attaching domain.
        for (usize j = 0; j < arenas_.loans.high_water(); ++j) {
          auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(j));
          if (const auto* ln = arenas_.loans.get_idx(lidx); ln != nullptr && ln->owner.idx == didx && arenas_.domains.names(ln->owner)) {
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
    // A wait record's owner is a live thread (a dying thread's ownership is cleared).
    for (usize k = 0; k < arenas_.addr_recs.high_water(); ++k) {
      const auto* ar = arenas_.addr_recs.get_idx(*SlotIdx<AddrRecTag>::from_raw(static_cast<u32>(k)));
      if (ar != nullptr && ar->owner_thread && !arenas_.threads.get(*ar->owner_thread)) {
        return qstd::Unexpected{InvariantError::OwnedWaitMismatch};
      }
    }
    // Verify stop overlays, SuspendRecord counts, dead-domain threads & IPC callers
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto tid = arenas_.threads.gen_id(tidx);
      const auto* t = arenas_.threads.get_idx(tidx);
      if (!tid || t == nullptr) continue;
      const auto* owner_d = arenas_.domains.get_idx(t->domain.idx);
      // A Dying domain keeps threads across entries (teardown stops eight units' worth per
      // entry, as Swift); only a Dead or missing one must have none.
      if (owner_d == nullptr || owner_d->phase == DomainPhase::Dead) {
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
    }
    // Verify no reclaimable Dead domain is left behind (only children and memories hold one)
    for (usize i = 0; i < arenas_.domains.high_water(); ++i) {
      auto didx = *SlotIdx<DomainTag>::from_raw(static_cast<u32>(i));
      const auto* d = arenas_.domains.get_idx(didx);
      if (d == nullptr || d->phase != DomainPhase::Dead) continue;
      if (d->children == 0) {
        bool has_held_res = false;
        for (usize j = 0; j < arenas_.memories.high_water(); ++j) {
          auto midx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(j));
          if (const auto* m = arenas_.memories.get_idx(midx); m != nullptr && m->owner == didx) {
            has_held_res = true;
            break;
          }
        }
        if (!has_held_res) {
          return qstd::Unexpected{InvariantError::ReclaimableDeadDomain};
        }
      }
    }
    // Recompute handle_refs for Memory, Endpoint, Signal, WaitSet across all live & reserved caps
    // Swift `countHandles`: every live or reserved slot of every cap chunk, a dying domain's
    // table included while teardown drains it.
    auto count_cap_refs = [&](auto pred) noexcept -> u32 {
      u32 count = 0;
      for (usize ci = 0; ci < arenas_.cap_chunks.high_water(); ++ci) {
        const auto* ch = arenas_.cap_chunks.get_idx(*SlotIdx<CapChunkTag>::from_raw(static_cast<u32>(ci)));
        if (ch == nullptr) continue;
        for (usize s = 0; s < kCapChunkSlots; ++s) {
          if (const auto* lv = ch->slots[s].get_if<CapSlotLive>()) {
            if (pred(lv->cap)) ++count;
          } else if (const auto* rs = ch->slots[s].get_if<CapSlotReserved>()) {
            if (pred(rs->cap)) ++count;
          }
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
    for (usize i = 0; i < arenas_.windows.high_water(); ++i) {
      auto idx = *SlotIdx<WindowTag>::from_raw(static_cast<u32>(i));
      if (const auto* w = arenas_.windows.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* wc = cap.get_if<WindowCap>();
          return wc != nullptr && wc->id.idx == idx && arenas_.windows.names(wc->id);
        });
        if (actual != w->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.lines.high_water(); ++i) {
      auto idx = *SlotIdx<LineTag>::from_raw(static_cast<u32>(i));
      if (const auto* ln = arenas_.lines.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* lc = cap.get_if<LineCap>();
          return lc != nullptr && lc->id.idx == idx && arenas_.lines.names(lc->id);
        });
        if (actual != ln->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.streams.high_water(); ++i) {
      auto idx = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
      if (const auto* sr = arenas_.streams.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* sc = cap.get_if<StreamCap>();
          return sc != nullptr && sc->id.idx == idx && arenas_.streams.names(sc->id);
        });
        if (actual != sr->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    for (usize i = 0; i < arenas_.traps.high_water(); ++i) {
      auto idx = *SlotIdx<TrapTag>::from_raw(static_cast<u32>(i));
      if (const auto* tr = arenas_.traps.get_idx(idx)) {
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* tc = cap.get_if<TrapCap>();
          return tc != nullptr && tc->id.idx == idx && arenas_.traps.names(tc->id);
        });
        if (actual != tr->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
    }
    // Tracing (docs/05 §11): session handle counts and ring bounds, the started and global
    // bitmaps, and each domain's `trace_observers` against the set its ancestry implies.
    {
      const usize ring_len = trace_ring_len();
      u8 live_started = 0, live_global = 0;
      for (usize i = 0; i < arenas_.traces.high_water(); ++i) {
        auto idx = *SlotIdx<TraceTag>::from_raw(static_cast<u32>(i));
        const auto* tr = arenas_.traces.get_idx(idx);
        if (tr == nullptr) continue;
        if (idx.raw() >= 8 || tr->count > ring_len || (ring_len != 0 && tr->head >= ring_len) ||
            tr->watermark < 1 || tr->watermark > ring_len) {
          return qstd::Unexpected{InvariantError::TraceMalformed};
        }
        if (tr->scope == TraceScope::Global && !(tr->scope_domain == root_domain_)) {
          return qstd::Unexpected{InvariantError::TraceMalformed};
        }
        if (tr->started) live_started = static_cast<u8>(live_started | (1u << idx.raw()));
        if (tr->scope == TraceScope::Global) live_global = static_cast<u8>(live_global | (1u << idx.raw()));
        const u32 actual = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* tc = cap.get_if<TraceCap>();
          return tc != nullptr && tc->id.idx == idx && arenas_.traces.names(tc->id);
        });
        if (actual != tr->handle_refs) return qstd::Unexpected{InvariantError::HandleRefsMismatch};
      }
      if (live_started != trace_started_ || live_global != trace_global_) {
        return qstd::Unexpected{InvariantError::TraceMalformed};
      }
      for (usize i = 0; i < arenas_.domains.high_water(); ++i) {
        auto didx = *SlotIdx<DomainTag>::from_raw(static_cast<u32>(i));
        const auto* dm = arenas_.domains.get_idx(didx);
        if (dm == nullptr) continue;
        u8 expected = 0;
        for (usize s = 0; s < arenas_.traces.high_water(); ++s) {
          const auto* tr = arenas_.traces.get_idx(*SlotIdx<TraceTag>::from_raw(static_cast<u32>(s)));
          if (tr == nullptr || tr->scope != TraceScope::Subtree) continue;
          // A scope domain that has been reaped covers nothing: its slot may belong to another domain.
          if (arenas_.domains.names(tr->scope_domain) && domain_in_subtree(didx, tr->scope_domain.idx)) {
            expected = static_cast<u8>(expected | (1u << s));
          }
        }
        if (expected != dm->trace_observers) return qstd::Unexpected{InvariantError::TraceObserversMismatch};
        // A domain has a death cause exactly when it has begun to die (docs/05 §12.1).
        if ((dm->phase == DomainPhase::Alive) != (dm->death.cause == DeathCause::None)) {
          return qstd::Unexpected{InvariantError::DeathMismatch};
        }
      }
    }
    // A privately patched page (docs/05 §8.2) is one page backed by a single-page ReadExec Memory
    // whose frame only that mapping uses.
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      const auto* mp = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i)));
      if (mp == nullptr || !mp->debug_patched) continue;
      const auto* pb = mp->backing.template get_if<MapBackingMemory>();
      const auto* pm = pb == nullptr ? nullptr : arenas_.memories.get_idx(pb->memory);
      bool good = pm != nullptr && mp->va_range.len() == granule_bytes(config_.granule) &&
                  pm->page_count.raw() == 1u && pm->max_prot == PageProt::ReadExec && pb->page_offset.raw == 0u;
      if (good) {
        const auto pf = mem_get_frame(pb->memory, 0u);
        const auto view = pf ? arenas_.frames.get(*pf) : qstd::nullopt;
        const auto* fa = view ? view->template get_if<FrameAllocated>() : nullptr;
        good = fa != nullptr && fa->sharers == 1u;
      }
      if (!good) return qstd::Unexpected{InvariantError::PatchMalformed};
    }
    // Verify LeaseRecord tree, range containment & handle counts. The owner may be gone: a
    // domain is reaped without waiting for the leases it minted (Swift).
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto idx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      if (const auto* lr = arenas_.leases.get_idx(idx)) {
        if (lr->parent) {
          const auto* p = arenas_.leases.get_idx(*lr->parent);
          if (p == nullptr) return qstd::Unexpected{InvariantError::LeaseMalformed};
          for (usize m = 0; m < kLeaseMmioRanges; ++m) {
            if (!lr->mmio_ranges[m]) continue;
            bool ok_mmio = false;
            for (usize pm = 0; pm < kLeaseMmioRanges; ++pm) {
              if (p->mmio_ranges[pm] && p->mmio_ranges[pm]->contains(*lr->mmio_ranges[m])) {
                ok_mmio = true; break;
              }
            }
            if (!ok_mmio) return qstd::Unexpected{InvariantError::LeaseMalformed};
          }
          if (lr->rid_range && (!p->rid_range || !p->rid_range->contains_range(*lr->rid_range))) {
            return qstd::Unexpected{InvariantError::LeaseMalformed};
          }
          if (lr->sid_range && (!p->sid_range || !p->sid_range->contains_range(*lr->sid_range))) {
            return qstd::Unexpected{InvariantError::LeaseMalformed};
          }
          if (lr->bus_range && (!p->bus_range || !p->bus_range->contains_range(*lr->bus_range))) {
            return qstd::Unexpected{InvariantError::LeaseMalformed};
          }
          if (lr->wire_range && (!p->wire_range || !p->wire_range->contains_range(*lr->wire_range))) {
            return qstd::Unexpected{InvariantError::LeaseMalformed};
          }
        }
        u32 actual_children = 0;
        for (usize j = 0; j < arenas_.leases.high_water(); ++j) {
          auto cidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(j));
          if (const auto* ch = arenas_.leases.get_idx(cidx); ch != nullptr && ch->parent == idx) {
            ++actual_children;
          }
        }
        if (actual_children != lr->children) return qstd::Unexpected{InvariantError::LeaseMalformed};
        // Phase consistency: no holder before LEASE_GRANT; a grace exactly while quiescing; a sever
        // cursor only while severing; an ended lease has only ended children and no live objects.
        if (lr->state == LeaseState::Minted && lr->holder_handles != 0) {
          return qstd::Unexpected{InvariantError::LeaseMalformed};
        }
        if ((lr->state == LeaseState::Quiescing) != lr->grace_deadline.has_value()) {
          return qstd::Unexpected{InvariantError::LeaseMalformed};
        }
        if (lr->state != LeaseState::Severing && lr->step == SeverStep::HardwareStalled) {
          return qstd::Unexpected{InvariantError::LeaseMalformed};
        }
        if (lr->state == LeaseState::Clear || lr->state == LeaseState::Ended) {
          for (usize j = 0; j < arenas_.leases.high_water(); ++j) {
            auto cidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(j));
            if (const auto* ch = arenas_.leases.get_idx(cidx);
                ch != nullptr && ch->parent == idx && ch->state != LeaseState::Ended) {
              return qstd::Unexpected{InvariantError::LeaseMalformed};
            }
          }
          for (usize j = 0; j < arenas_.streams.high_water(); ++j) {
            auto sj = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(j));
            if (const auto* o = arenas_.streams.get_idx(sj); o != nullptr && o->lease == idx) {
              return qstd::Unexpected{InvariantError::LeaseMalformed};
            }
          }
          for (usize j = 0; j < arenas_.windows.high_water(); ++j) {
            auto wj = *SlotIdx<WindowTag>::from_raw(static_cast<u32>(j));
            if (const auto* o = arenas_.windows.get_idx(wj); o != nullptr && o->lease == idx) {
              return qstd::Unexpected{InvariantError::LeaseMalformed};
            }
          }
          for (usize j = 0; j < arenas_.lines.high_water(); ++j) {
            auto lj = *SlotIdx<LineTag>::from_raw(static_cast<u32>(j));
            if (const auto* o = arenas_.lines.get_idx(lj); o != nullptr && o->lease == idx) {
              return qstd::Unexpected{InvariantError::LeaseMalformed};
            }
          }
        }
        // The lease's quota use: quota + 1 per child lease plus one per window, line, stream,
        // trap and part minted from it; MSI use: each child's MSI budget plus its MSI lines.
        u64 actual_used = 0;
        u32 actual_msi = 0;
        for (usize j = 0; j < arenas_.leases.high_water(); ++j) {
          auto cidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(j));
          if (const auto* ch = arenas_.leases.get_idx(cidx);
              ch != nullptr && ch->parent == idx && ch->state != LeaseState::Ended &&  // refunded at Ended
              !ch->claimed_part) {  // a claimed part's lease is not charged to its parent
            actual_used += u64{ch->object_quota} + 1u;
            actual_msi += ch->msi_budget;
          }
        }
        for (usize j = 0; j < arenas_.windows.high_water(); ++j) {
          auto oidx = *SlotIdx<WindowTag>::from_raw(static_cast<u32>(j));
          if (const auto* o = arenas_.windows.get_idx(oidx); o != nullptr && o->lease == idx) ++actual_used;
        }
        for (usize j = 0; j < arenas_.lines.high_water(); ++j) {
          auto oidx = *SlotIdx<LineTag>::from_raw(static_cast<u32>(j));
          if (const auto* o = arenas_.lines.get_idx(oidx); o != nullptr && o->lease == idx) ++actual_used;
        }
        for (usize j = 0; j < arenas_.streams.high_water(); ++j) {
          auto oidx = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(j));
          if (const auto* o = arenas_.streams.get_idx(oidx); o != nullptr && o->lease == idx) ++actual_used;
        }
        for (usize j = 0; j < arenas_.traps.high_water(); ++j) {
          auto oidx = *SlotIdx<TrapTag>::from_raw(static_cast<u32>(j));
          if (const auto* o = arenas_.traps.get_idx(oidx); o != nullptr && o->lease == idx) ++actual_used;
        }
        for (usize j = 0; j < arenas_.parts.high_water(); ++j) {
          auto oidx = *SlotIdx<PartTag>::from_raw(static_cast<u32>(j));
          if (const auto* o = arenas_.parts.get_idx(oidx); o != nullptr && o->lease == idx) ++actual_used;
        }
        for (usize j = 0; j < arenas_.lines.high_water(); ++j) {
          auto lidx = *SlotIdx<LineTag>::from_raw(static_cast<u32>(j));
          if (const auto* ln = arenas_.lines.get_idx(lidx);
              ln != nullptr && ln->lease == idx && ln->kind == LineKind::Msi) {
            ++actual_msi;
          }
        }
        // An ending lease keeps the counts it had (Swift does not refund objects it severs).
        const bool live_phase = lr->state == LeaseState::Minted || lr->state == LeaseState::Held ||
                                lr->state == LeaseState::Quiescing;
        if (live_phase && (actual_used != lr->objects_used || actual_msi != lr->msi_used)) {
          return qstd::Unexpected{InvariantError::LeaseMalformed};
        }
        const u32 actual_total = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* lc = cap.get_if<LeaseCap>();
          return lc != nullptr && lc->id.idx == idx && arenas_.leases.names(lc->id);
        });
        const u32 actual_holders = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* lc = cap.get_if<LeaseCap>();
          return lc != nullptr && lc->id.idx == idx && arenas_.leases.names(lc->id) &&
                 lc->rights.contains(LeaseRight::Hold);
        });
        const u32 actual_managers = count_cap_refs([&](const Capability& cap) noexcept {
          const auto* lc = cap.get_if<LeaseCap>();
          return lc != nullptr && lc->id.idx == idx && arenas_.leases.names(lc->id) &&
                 lc->rights.contains(LeaseRight::Manage);
        });
        if (actual_total != lr->total_handles || actual_holders != lr->holder_handles ||
            actual_managers != lr->manager_handles) {
          return qstd::Unexpected{InvariantError::LeaseMalformed};
        }
      }
    }
    // Verify sibling non-Ended leases never overlap
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto idx_a = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      const auto* la = arenas_.leases.get_idx(idx_a);
      if (la == nullptr || !la->parent || la->state == LeaseState::Ended) continue;
      for (usize j = i + 1; j < arenas_.leases.high_water(); ++j) {
        auto idx_b = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(j));
        const auto* lb = arenas_.leases.get_idx(idx_b);
        if (lb == nullptr || lb->parent != la->parent || lb->state == LeaseState::Ended) continue;
        if (leases_overlap(*la, *lb)) {
          return qstd::Unexpected{InvariantError::LeaseOverlap};
        }
      }
    }
    // Verify every LoanRecord's memory & owner domain are live, draining_loans_ matches,
    // and stream dma_loans + FrameAllocated::dma_loans match
    u32 actual_draining_loans = 0;
    u32 actual_failed_loans = 0;
    for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
      auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(i));
      if (const auto* ln = arenas_.loans.get_idx(lidx)) {
        if (!arenas_.memories.get_idx(ln->memory)) {  // the charged domain may be gone
          return qstd::Unexpected{InvariantError::DmaLoanMismatch};
        }
        // The state agrees with the token and failure fields.
        const bool want_token = ln->state == LoanState::Detaching ||
                                ln->state == LoanState::Quarantining ||
                                ln->state == LoanState::Draining;
        if (ln->pending_sync.has_value() != want_token ||
            ln->sync_failed != (ln->state == LoanState::Quarantined)) {
          return qstd::Unexpected{InvariantError::DmaLoanMismatch};
        }
        if (ln->state == LoanState::Quarantining || ln->state == LoanState::Draining) ++actual_draining_loans;
        if (ln->state == LoanState::Quarantined) ++actual_failed_loans;
      }
    }
    if (actual_draining_loans != draining_loans_ || actual_failed_loans != failed_loans_) {
      return qstd::Unexpected{InvariantError::DmaLoanMismatch};
    }
    for (usize i = 0; i < arenas_.streams.high_water(); ++i) {
      auto idx = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
      if (const auto* sr = arenas_.streams.get_idx(idx)) {
        if (sr->revoked && sr->dma_loans == 0) {
          return qstd::Unexpected{InvariantError::DmaLoanMismatch};
        }
        u32 actual_loans = 0;
        for (usize j = 0; j < arenas_.loans.high_water(); ++j) {
          auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(j));
          if (const auto* ln = arenas_.loans.get_idx(lidx);
              ln != nullptr && ln->stream.idx == idx && arenas_.streams.names(ln->stream)) {
            ++actual_loans;
          }
        }
        if (actual_loans != sr->dma_loans) return qstd::Unexpected{InvariantError::DmaLoanMismatch};
      }
    }
    for (usize f = 0; f < arenas_.frames.capacity(); ++f) {
      auto fidx = *SlotIdx<FrameTag>::from_raw(static_cast<u32>(f));
      auto view = arenas_.frames.get(fidx);
      if (!view) continue;
      const auto* fa = view->get_if<FrameAllocated>();
      if (fa == nullptr) continue;
      u32 actual_frame_loans = 0;
      for (usize j = 0; j < arenas_.loans.high_water(); ++j) {
        auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(j));
        const auto* ln = arenas_.loans.get_idx(lidx);
        if (ln == nullptr) continue;
        for (u32 p = 0; p < ln->pages.raw(); ++p) {
          if (auto lf = mem_get_frame(ln->memory, ln->mem_page.raw + p); lf && *lf == fidx) {
            ++actual_frame_loans;
          }
        }
      }
      if (actual_frame_loans != fa->dma_loans) {
        return qstd::Unexpected{InvariantError::FrameLoanMismatch};
      }
    }
    // Copy-on-write: a frame's sharers are the page entries naming it, and an entry of a frame
    // with more than one sharer is CoW.
    {
      const usize nframes = arenas_.frames.capacity();
      for (usize f = 0; f < nframes; ++f) {
        auto fidx = *SlotIdx<FrameTag>::from_raw(static_cast<u32>(f));
        auto view = arenas_.frames.get(fidx);
        if (!view) continue;
        const auto* fa = view->get_if<FrameAllocated>();
        if (fa == nullptr) continue;
        u32 refs = 0;
        bool all_cow = true;
        for (usize m = 0; m < arenas_.memories.high_water(); ++m) {
          auto midx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(m));
          const auto* mem = arenas_.memories.get_idx(midx);
          if (mem == nullptr) continue;
          for (u32 p = 0; p < mem->page_count.raw(); ++p) {
            auto e = mem_get_entry(midx, p);
            if (e && e->frame == fidx) {
              ++refs;
              all_cow = all_cow && e->cow;
            }
          }
        }
        if (refs != fa->sharers || (refs > 1u && !all_cow)) {
          return qstd::Unexpected{InvariantError::FrameTableMalformed};
        }
        // Its map count is the memory-mapping pages that resolve to it.
        u32 maps = 0;
        const u64 gran = granule_bytes(config_.granule);
        for (usize mi = 0; mi < arenas_.mappings.high_water(); ++mi) {
          const auto* mr = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(mi)));
          if (mr == nullptr) continue;
          const auto* mb = mr->backing.template get_if<MapBackingMemory>();
          if (mb == nullptr) continue;
          const u32 n = static_cast<u32>(mr->va_range.len() / gran);
          for (u32 p = 0; p < n; ++p) {
            if (mem_get_frame(mb->memory, mb->page_offset.raw + p) == fidx) ++maps;
          }
        }
        if (maps != fa->map_refs) return qstd::Unexpected{InvariantError::FrameTableMalformed};
      }
    }
    return check_thread_sched_invariants();
  }

 protected:
  using KernelLifecycleBase::KernelLifecycleBase;
};

}  // namespace quark::core

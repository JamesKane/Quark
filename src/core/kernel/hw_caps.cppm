// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel_hw;

import quark.std;
import quark.abi;
import :arena;
import :hw;
import :cap;
import :frames;
import :records;
import :kernel_state;
import :kernel_mem;
import :kernel_ipc;

export namespace quark::core {

class KernelHwBase : protected KernelIpcBase {
 protected:
  using KernelIpcBase::KernelIpcBase;

  static constexpr bool phys_ranges_overlap(PhysRange a, PhysRange b) noexcept {
    const u64 a_last = a.base.raw + (a.len() - 1u);
    const u64 b_last = b.base.raw + (b.len() - 1u);
    return a.base.raw <= b_last && b.base.raw <= a_last;
  }

  static constexpr bool leases_overlap(const LeaseRecord& a, const LeaseRecord& b) noexcept {
    for (usize i = 0; i < 4; ++i) {
      if (!a.mmio_ranges[i]) continue;
      for (usize j = 0; j < 4; ++j) {
        if (b.mmio_ranges[j] && phys_ranges_overlap(*a.mmio_ranges[i], *b.mmio_ranges[j])) {
          return true;
        }
      }
    }
    if (a.rid_range && b.rid_range &&
        a.rid_range->lo <= b.rid_range->hi && b.rid_range->lo <= a.rid_range->hi) {
      return true;
    }
    if (a.bus_range && b.bus_range &&
        a.bus_range->lo <= b.bus_range->hi && b.bus_range->lo <= a.bus_range->hi) {
      return true;
    }
    for (usize i = 0; i < 2; ++i) {
      if (!a.port_ranges[i]) continue;
      for (usize j = 0; j < 2; ++j) {
        if (b.port_ranges[j] &&
            a.port_ranges[i]->lo <= b.port_ranges[j]->hi &&
            b.port_ranges[j]->lo <= a.port_ranges[i]->hi) {
          return true;
        }
      }
    }
    if (a.wire_range && b.wire_range &&
        a.wire_range->lo <= b.wire_range->hi && b.wire_range->lo <= a.wire_range->hi) {
      return true;
    }
    return false;
  }

  // -------------------------------------------------------------------------
  // Hardware object cleanup & lease teardown helpers
  // -------------------------------------------------------------------------
  bool lease_is_descendant_of(SlotIdx<LeaseTag> candidate, SlotIdx<LeaseTag> ancestor) const noexcept {
    SlotIdx<LeaseTag> cur = candidate;
    for (usize hops = 0; hops <= arenas_.leases.capacity(); ++hops) {
      if (cur == ancestor) return true;
      const auto* lr = arenas_.leases.get_idx(cur);
      if (lr == nullptr || !lr->parent) return false;
      cur = *lr->parent;
    }
    return false;
  }

  template <HwDevice H>
  void release_stream_if_drained(H& hw, SlotIdx<StreamTag> sidx) noexcept {
    const auto* sr = arenas_.streams.get_idx(sidx);
    // Once a stream is revoked, all its handles are dead; free it as soon as loans drain.
    if (sr == nullptr || sr->dma_loans > 0 || !sr->revoked) return;
    const SlotIdx<DomainTag> owner = sr->owner.idx;
    const SlotIdx<LeaseTag> lease = sr->lease;
    arenas_.streams.release(sidx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
    refund_objects(owner, 1u);
    destroy_lease_if_unreferenced(hw, lease);
    try_reap_dead_domain(owner);
  }

  template <HwDevice H>
  void finish_detach_loan(H& hw, SlotIdx<LoanTag> lidx) noexcept {
    const auto* lr = arenas_.loans.get_idx(lidx);
    if (lr == nullptr) return;
    const LoanRecord rec = *lr;
    arenas_.loans.release(lidx);

    if (auto* st = arenas_.streams.named_mut(rec.stream); st && st->dma_loans > 0) {
      --st->dma_loans;
    }
    for (u32 i = 0; i < rec.pages.raw(); ++i) {
      if (auto f = mem_get_frame(rec.memory, rec.mem_page.raw + i)) {
        arenas_.frames.dec_dma_loan(*f, flush_done_fn(hw));
      }
    }
    if (auto* m = arenas_.memories.get_idx_mut(rec.memory); m && m->dma_loans > 0) {
      --m->dma_loans;
    }
    refund_objects(rec.owner.idx, 1u);
    release_memory_if_unreferenced(hw, rec.memory);
    if (arenas_.streams.names(rec.stream)) {
      release_stream_if_drained(hw, rec.stream.idx);
    }
    try_reap_dead_domain(rec.owner.idx);
  }

  // Unmap a loan's IOVA pages and start an invalidation. Advancing `unmap_epoch` and dropping any
  // earlier ReleaseQuarantine token means a flush started before this unmap is never mistaken for
  // one covering these pages.
  template <HwDevice H>
  qstd::Optional<IoSyncToken> unmap_loan_pages(H& hw, const LoanRecord& rec) noexcept {
    auto* st = arenas_.streams.named_mut(rec.stream);
    if (st == nullptr) return qstd::nullopt;
    for (u32 i = 0; i < rec.pages.raw(); ++i) {
      hw.io_unmap(st->device_ctx, IoPage{rec.iova_page.raw + i});
    }
    ++st->unmap_epoch;
    st->pending_release_sync.reset();
    return hw.io_invalidate(st->device_ctx);
  }

  // A failed invalidation: the loan is quarantined (pinned until a fresh flush succeeds) and so is
  // its stream. C++ also blocks the device context (deviation: Swift leaves it translating).
  template <HwDevice H>
  void quarantine_failed_loan(H& hw, SlotIdx<LoanTag> lidx) noexcept {
    auto* lr = arenas_.loans.get_idx_mut(lidx);
    if (lr == nullptr) return;
    if (lr->state == LoanState::Quarantining || lr->state == LoanState::Draining) {
      if (draining_loans_ > 0) --draining_loans_;
    }
    lr->pending_sync.reset();
    lr->sync_failed = true;
    lr->state = LoanState::Quarantined;
    ++failed_loans_;
    arenas_.loans.revoke_handles(lidx);
    if (auto* st = arenas_.streams.named_mut(lr->stream)) {
      st->quarantined = true;
      (void)hw.io_block(st->device_ctx);
    }
  }

  // Drain a loan in the background: its stream is being revoked, or an attach is rolled back.
  template <HwDevice H>
  void detach_dma_loan(H& hw, SlotIdx<LoanTag> lidx) noexcept {
    auto* lr = arenas_.loans.get_idx_mut(lidx);
    if (lr == nullptr) return;
    switch (lr->state) {
      case LoanState::Quarantined:
      case LoanState::Draining:
        return;
      case LoanState::Quarantining:
        lr->state = LoanState::Draining;  // already counted in draining_loans_
        return;
      case LoanState::Detaching:
        lr->state = LoanState::Draining;
        ++draining_loans_;
        arenas_.loans.revoke_handles(lidx);
        return;
      case LoanState::Active:
        break;
    }
    const LoanRecord rec = *lr;
    if (auto tok = unmap_loan_pages(hw, rec)) {
      const SyncStatus ss = hw.sync_status(*tok);
      if (ss == SyncStatus::Pending) {
        lr->pending_sync = *tok;
        lr->state = LoanState::Draining;
        arenas_.loans.revoke_handles(lidx);
        ++draining_loans_;
        return;
      }
      if (ss == SyncStatus::Failed) {
        quarantine_failed_loan(hw, lidx);
        return;
      }
    }
    finish_detach_loan(hw, lidx);
  }

  // Swift `closeLoanToken`: a loan handle closed without a detach fails closed. The pages are
  // unmapped (an ongoing detach keeps its token), the loan stays pinned until HW_OP
  // ReleaseQuarantine, and the stream is quarantined.
  template <HwDevice H>
  void close_loan_token(H& hw, SlotIdx<LoanTag> lidx) noexcept {
    auto* lr = arenas_.loans.get_idx_mut(lidx);
    if (lr == nullptr) return;
    if (lr->state != LoanState::Active && lr->state != LoanState::Detaching) return;
    qstd::Optional<IoSyncToken> tok = lr->pending_sync;
    if (lr->state == LoanState::Active) tok = unmap_loan_pages(hw, *lr);
    lr = arenas_.loans.get_idx_mut(lidx);
    if (lr == nullptr) return;
    if (!tok) {  // no stream left: nothing can still translate these pages
      finish_detach_loan(hw, lidx);
      return;
    }
    lr->pending_sync = *tok;
    lr->state = LoanState::Quarantining;
    ++draining_loans_;
    if (auto* st = arenas_.streams.named_mut(lr->stream)) st->quarantined = true;
    arenas_.loans.revoke_handles(lidx);
  }

  template <HwDevice H>
  void sweep_draining_loans(H& hw) noexcept {
    if (draining_loans_ == 0 && failed_loans_ == 0) return;
    if (draining_loans_ > 0) {
      for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
        auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(i));
        auto* lr = arenas_.loans.get_idx_mut(lidx);
        if (lr == nullptr || !lr->pending_sync) continue;
        if (lr->state == LoanState::Detaching) continue;  // the caller polls DMA_DETACH
        if (lr->state == LoanState::Quarantining) {
          // Released by HW_OP(ReleaseQuarantine), unless nobody is left to release it.
          const auto* st = arenas_.streams.named_mut(lr->stream);
          const auto* owner_d = arenas_.domains.get_idx(lr->owner.idx);
          const bool owner_dead = (owner_d == nullptr || owner_d->phase != DomainPhase::Alive);
          if (st != nullptr && !st->revoked && !owner_dead) continue;
        }
        const SyncStatus ss = hw.sync_status(*lr->pending_sync);
        if (ss == SyncStatus::Done) {
          if (draining_loans_ > 0) --draining_loans_;
          finish_detach_loan(hw, lidx);
          if (draining_loans_ == 0) break;
        } else if (ss == SyncStatus::Failed) {
          quarantine_failed_loan(hw, lidx);
          if (draining_loans_ == 0) break;
        }
      }
    }
    // Retry failed IOMMU invalidations on revoked streams or dead-domain loans using a
    // rotating cursor & per-sweep stream budget (1 io_invalidate per stream; each stream
    // owns a dedicated device_ctx) so a permanently failing stream never starves others.
    if (failed_loans_ > 0 && arenas_.loans.high_water() > 0) {
      const usize hw_len = arenas_.loans.high_water();
      usize start = failed_loan_cursor_ % hw_len;
      constexpr usize kRetryStreamBudget = 4;
      qstd::Array<u32, kRetryStreamBudget> tried_streams{};
      usize tried_count = 0;
      for (usize step = 0; step < hw_len && tried_count < kRetryStreamBudget && failed_loans_ > 0;
           ++step) {
        const usize pos = (start + step) % hw_len;
        failed_loan_cursor_ = (pos + 1u) % hw_len;
        auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(pos));
        const auto* lr = arenas_.loans.get_idx(lidx);
        if (lr == nullptr || !lr->sync_failed) continue;
        const auto* st = arenas_.streams.named_mut(lr->stream);
        if (st == nullptr) continue;
        const auto* owner_d = arenas_.domains.get_idx(lr->owner.idx);
        const bool owner_dead = (owner_d == nullptr || owner_d->phase != DomainPhase::Alive);
        if (!st->revoked && !owner_dead) continue;

        bool already_tried = false;
        for (usize t = 0; t < tried_count; ++t) {
          if (tried_streams[t] == lr->stream.idx.raw()) {
            already_tried = true;
            break;
          }
        }
        if (already_tried) continue;
        tried_streams[tried_count++] = lr->stream.idx.raw();

        const GenId<StreamTag> sid = lr->stream;
        const IoSyncToken tok = hw.io_invalidate(st->device_ctx);
        const SyncStatus ss = hw.sync_status(tok);
        if (ss == SyncStatus::Failed) continue;
        // Apply Done/Pending across every sync_failed loan on this stream
        for (usize j = 0; j < arenas_.loans.high_water(); ++j) {
          auto jidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(j));
          auto* ln = arenas_.loans.get_idx_mut(jidx);
          if (ln == nullptr || !ln->sync_failed || ln->stream != sid) continue;
          ln->sync_failed = false;
          if (failed_loans_ > 0) --failed_loans_;
          if (ss == SyncStatus::Done) {
            finish_detach_loan(hw, jidx);
          } else {
            ln->pending_sync = tok;
            ln->state = LoanState::Draining;
            ++draining_loans_;
          }
        }
      }
    }
  }

  template <HwDevice H>
  void destroy_window(H& hw, SlotIdx<WindowTag> widx) noexcept {
    const auto* wr = arenas_.windows.get_idx(widx);
    if (wr == nullptr) return;
    const SlotIdx<DomainTag> owner = wr->owner.idx;
    const SlotIdx<LeaseTag> lease = wr->lease;
    // Unmap any live device mappings referencing this window
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      auto midx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      const auto* mr = arenas_.mappings.get_idx(midx);
      if (mr == nullptr) continue;
      const auto* wb = mr->backing.get_if<MapBackingWindow>();
      if (wb == nullptr || wb->window != widx) continue;
      const SlotIdx<RegionTag> ridx = mr->region;
      const VaRange vrange = mr->va_range;
      qstd::Optional<SlotIdx<DomainTag>> rdom{};
      if (const auto* reg = arenas_.regions.get_idx(ridx)) rdom = reg->owner.idx;
      KernelRangeStore rstore{&arenas_, config_.granule};
      range_remove_entry(rstore, ridx, RangeEntryMapping{midx});
      if (rdom) {
        const u64 gran = granule_bytes(config_.granule);
        const u64 npages = vrange.len() / gran;
        for (u64 p = 0; p < npages; ++p) {
          hw.unmap(*rdom, Va{vrange.base.raw + p * gran});
        }
        (void)hw.flush(*rdom);
        refund_objects(*rdom, 1u);
      }
      arenas_.mappings.release(midx);
    }
    arenas_.windows.release(widx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
    refund_objects(owner, 1u);
  }

  template <HwDevice H>
  void destroy_line(H& hw, SlotIdx<LineTag> lidx) noexcept {
    const auto* lr = arenas_.lines.get_idx(lidx);
    if (lr == nullptr) return;
    const SlotIdx<DomainTag> owner = lr->owner.idx;
    const SlotIdx<LeaseTag> lease = lr->lease;
    const LineKind kind = lr->kind;
    if (auto lid = arenas_.lines.gen_id(lidx)) {
      notify_source_dead(hw, WaitSource{WaitSourceLine{*lid}});
    }
    hw.line_mask(lidx);
    (void)hw.line_unroute(lidx);
    arenas_.lines.release(lidx);
    if (auto* l = arenas_.leases.get_idx_mut(lease)) {
      if (l->objects_used > 0) --l->objects_used;
      if (kind == LineKind::Msi && l->msi_used > 0) --l->msi_used;
    }
    refund_objects(owner, 1u);
  }

  template <HwDevice H>
  void destroy_stream(H& hw, SlotIdx<StreamTag> sidx) noexcept {
    const auto* sr = arenas_.streams.get_idx(sidx);
    if (sr == nullptr || sr->revoked) return;
    const auto sid = arenas_.streams.gen_id(sidx);
    if (!sid) return;
    const SlotIdx<DomainTag> owner = sr->owner.idx;
    const SlotIdx<LeaseTag> lease = sr->lease;
    const SlotIdx<DeviceCtxTag> dctx = sr->device_ctx;
    notify_source_dead(hw, WaitSource{WaitSourceStream{*sid}});
    // Detach all DMA loans attached to this stream (generation-checked!)
    for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
      auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(i));
      if (const auto* lr = arenas_.loans.get_idx(lidx);
          lr != nullptr && lr->stream == *sid) {
        detach_dma_loan(hw, lidx);
      }
    }
    if (!arenas_.streams.names(*sid)) return;
    if (auto* sm = arenas_.streams.get_idx_mut(sidx)) {
      sm->revoked = true;
      sm->quarantined = true;
      sm->pending_release_sync.reset();
    }
    (void)hw.io_block(dctx);
    arenas_.streams.revoke_handles(sidx);
    if (const auto* s_after = arenas_.streams.get_idx(sidx); s_after && s_after->dma_loans > 0) {
      return;
    }
    arenas_.streams.release(sidx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
    refund_objects(owner, 1u);
    // Note: may release `lease` and unreferenced ancestors; callers must not hold LeaseRecord*.
    destroy_lease_if_unreferenced(hw, lease);
    try_reap_dead_domain(owner);
  }

  void destroy_trap(SlotIdx<TrapTag> tidx) noexcept {
    const auto* tr = arenas_.traps.get_idx(tidx);
    if (tr == nullptr) return;
    const SlotIdx<DomainTag> owner = tr->owner.idx;
    const SlotIdx<LeaseTag> lease = tr->lease;
    arenas_.traps.release(tidx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
    refund_objects(owner, 1u);
  }

  template <HwDevice H>
  void destroy_part(H& hw, SlotIdx<PartTag> pidx) noexcept {
    const auto* pr = arenas_.parts.get_idx(pidx);
    if (pr == nullptr) return;
    const SlotIdx<DomainTag> owner = pr->owner.idx;
    const SlotIdx<LeaseTag> lease = pr->lease;
    const Rid rid = pr->rid;
    const bool claimed = pr->claimed;
    if (claimed) hw.function_control(rid, FunctionMode::Off);
    arenas_.parts.release(pidx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) {
      --l->objects_used;
    }
    refund_objects(owner, 1u);
  }

  template <HwDevice H>
  void force_end_lease(H& hw, SlotIdx<LeaseTag> root_lidx) noexcept {
    auto* root_lr = arenas_.leases.get_idx_mut(root_lidx);
    if (root_lr == nullptr || root_lr->state == LeaseState::Ended) return;

    // Iteratively mark root_lidx and all descendants Ended (bounded stack!),
    // notifying only the leases that newly transitioned to Ended.
    root_lr->state = LeaseState::Ended;
    root_lr->grace_deadline.reset();
    if (auto lid = arenas_.leases.gen_id(root_lidx)) {
      notify_source_event(hw, WaitSource{WaitSourceLease{*lid}}, EventBits::lease_clear());
    }
    bool marked_any = true;
    while (marked_any) {
      marked_any = false;
      for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
        auto cidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
        auto* ch = arenas_.leases.get_idx_mut(cidx);
        if (ch == nullptr || ch->state == LeaseState::Ended || !ch->parent) continue;
        if (const auto* p = arenas_.leases.get_idx(*ch->parent); p && p->state == LeaseState::Ended) {
          ch->state = LeaseState::Ended;
          ch->grace_deadline.reset();
          if (auto cid = arenas_.leases.gen_id(cidx)) {
            notify_source_event(hw, WaitSource{WaitSourceLease{*cid}}, EventBits::lease_clear());
          }
          marked_any = true;
        }
      }
    }
    for (usize i = 0; i < arenas_.windows.high_water(); ++i) {
      auto widx = *SlotIdx<WindowTag>::from_raw(static_cast<u32>(i));
      if (const auto* w = arenas_.windows.get_idx(widx);
          w != nullptr && lease_is_descendant_of(w->lease, root_lidx)) {
        destroy_window(hw, widx);
      }
    }
    for (usize i = 0; i < arenas_.lines.high_water(); ++i) {
      auto idx = *SlotIdx<LineTag>::from_raw(static_cast<u32>(i));
      if (const auto* ln = arenas_.lines.get_idx(idx);
          ln != nullptr && lease_is_descendant_of(ln->lease, root_lidx)) {
        destroy_line(hw, idx);
      }
    }
    for (usize i = 0; i < arenas_.streams.high_water(); ++i) {
      auto idx = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
      if (const auto* st = arenas_.streams.get_idx(idx);
          st != nullptr && !st->revoked && lease_is_descendant_of(st->lease, root_lidx)) {
        destroy_stream(hw, idx);
      }
    }
    for (usize i = 0; i < arenas_.traps.high_water(); ++i) {
      auto idx = *SlotIdx<TrapTag>::from_raw(static_cast<u32>(i));
      if (const auto* tr = arenas_.traps.get_idx(idx);
          tr != nullptr && lease_is_descendant_of(tr->lease, root_lidx)) {
        destroy_trap(idx);
      }
    }
    for (usize i = 0; i < arenas_.parts.high_water(); ++i) {
      auto idx = *SlotIdx<PartTag>::from_raw(static_cast<u32>(i));
      if (const auto* pr = arenas_.parts.get_idx(idx);
          pr != nullptr && lease_is_descendant_of(pr->lease, root_lidx)) {
        destroy_part(hw, idx);
      }
    }
  }

  template <HwDevice H>
  void destroy_lease_if_unreferenced(H& hw, SlotIdx<LeaseTag> start_lidx) noexcept {
    qstd::Optional<SlotIdx<LeaseTag>> cur = start_lidx;
    while (cur) {
      const SlotIdx<LeaseTag> lidx = *cur;
      const auto* lr = arenas_.leases.get_idx(lidx);
      if (lr == nullptr || lr->total_handles > 0 || lr->children > 0 || !lr->parent) return;
      force_end_lease(hw, lidx);
      // Keep the lease slot pinned while any child object (e.g. a draining stream) still uses it.
      lr = arenas_.leases.get_idx(lidx);
      if (lr == nullptr || lr->objects_used > 0) return;
      const auto parent = lr->parent;
      const SlotIdx<DomainTag> owner = lr->owner.idx;
      const u16 msi = lr->msi_budget;
      const u32 obj_q = lr->object_quota;
      if (auto lid = arenas_.leases.gen_id(lidx)) {
        notify_source_dead(hw, WaitSource{WaitSourceLease{*lid}});
      }
      arenas_.leases.release(lidx);
      if (parent) {
        if (auto* p = arenas_.leases.get_idx_mut(*parent)) {
          if (p->children > 0) --p->children;
          p->msi_used = (p->msi_used >= msi) ? static_cast<u16>(p->msi_used - msi) : u16{0};
          p->objects_used = (p->objects_used >= obj_q) ? (p->objects_used - obj_q) : 0u;
        }
      }
      refund_objects(owner, 1u);
      try_reap_dead_domain(owner);
      cur = parent;
    }
  }

  // -------------------------------------------------------------------------
  // EntryLine & EntryIoFault handlers
  // -------------------------------------------------------------------------
  template <HwDevice H>
  void handle_line_entry(H& hw, SlotIdx<LineTag> lidx) noexcept {
    auto* lr = arenas_.lines.get_idx_mut(lidx);
    if (lr == nullptr) return;
    // Swift `handleLineIrq`: armed -> pending (level lines masked, event raised); a line already
    // pending only records that it fired again.
    if (lr->pending) {
      lr->again = true;
      return;
    }
    lr->pending = true;
    lr->again = false;
    if (lr->trigger == TriggerMode::Level && !lr->masked) {
      lr->masked = true;
      hw.line_mask(lidx);
    }
    if (auto lid = arenas_.lines.gen_id(lidx)) {
      notify_source_event(hw, WaitSource{WaitSourceLine{*lid}}, EventBits::line());
    }
  }

  // Swift `handleIoFaults`: at most kIoFaultsPerEntry faults per entry, then `hw.notify` to come
  // back for the rest. A fault is recorded on every stream of its context and signalled; it does
  // not quarantine the stream.
  static constexpr u32 kIoFaultsPerEntry = 4;  // Swift `workK`
  template <HwDevice H>
  void handle_io_fault_entry(H& hw, CpuId cpu) noexcept {
    for (u32 n = 0; n < kIoFaultsPerEntry; ++n) {
      auto f = hw.io_next_fault();
      if (!f) return;
      for (usize i = 0; i < arenas_.streams.high_water(); ++i) {
        auto sidx = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
        auto* sr = arenas_.streams.get_idx_mut(sidx);
        if (sr == nullptr || sr->device_ctx != f->context) continue;
        if (sr->fault_count != ~u64{0}) ++sr->fault_count;
        sr->last_fault_reason = f->reason;
        sr->last_fault_iova = f->iova.raw;
        sr->last_fault_write = f->direction == Direction::Write;
        if (auto sid = arenas_.streams.gen_id(sidx)) {
          notify_source_event(hw, WaitSource{WaitSourceStream{*sid}}, EventBits::stream_fault());
        }
      }
    }
    hw.notify(cpu);
  }

  template <HwDevice H>
  void expire_lease_grace_deadlines(H& hw) noexcept {
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto lidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      if (const auto* lr = arenas_.leases.get_idx(lidx);
          lr != nullptr && lr->state == LeaseState::Ending && lr->grace_deadline &&
          *lr->grace_deadline <= now_) {
        force_end_lease(hw, lidx);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Hardware Syscall Dispatcher (all 16 hardware capability syscalls)
  // -------------------------------------------------------------------------
  template <HwDevice H, typename SetComp>
  bool dispatch_hw_syscall(
      H& hw, GenId<DomainTag> dom, SetComp&& set_comp, const Request& decoded) noexcept {
    auto ok = [&](u64 r0 = 0, u64 r1 = 0, u64 r2 = 0) noexcept {
      set_comp(Completion{Status::Ok, r0, r1, r2});
    };
    auto err = [&](SyscallError e) noexcept {
      set_comp(Completion{e.status(), 0, 0, 0});
    };

    bool handled = true;
    qstd::visit(
        qstd::Overloaded{
            [&](const req::LeaseMint& r) noexcept {
              const auto* d = arenas_.domains.get_idx(dom.idx);
              if (d == nullptr || policy_denies(dom.idx, d->policy.hardware_lease)) {
                err(PolicyError::Denied); return;
              }
              auto pres = resolve_lease(dom.idx, r.parent, LeaseRights(LeaseRight::MintChild));
              if (!pres) { err(pres.error()); return; }
              auto p_res = arenas_.leases.get(pres->id);
              if (!p_res) { err(CapError::Revoked); return; }
              const LeaseRecord parent = **p_res;
              if (parent.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }

              qstd::Array<u8, LeaseSpecWire::kSize> sbuf{};
              if (!hw.read_user(dom.idx, r.spec, sbuf)) {
                err(ValidationError::InvalidRange); return;
              }
              const LeaseSpecWire sw = LeaseSpecWire::from_bytes(sbuf);
              if (sw.reserved != 0u || (sw.flags & ~0x1Fu) != 0u) {
                err(ValidationError::InvalidFlags); return;
              }

              LeaseRecord child{
                  .parent = pres->id.idx,
                  .owner = dom,
                  .state = LeaseState::Active,
                  .object_quota = sw.object_quota,
              };

              // Validate MMIO ranges (granule-aligned & contained in parent)
              const u64 gran = granule_bytes(config_.granule);
              for (usize i = 0; i < 4; ++i) {
                if (sw.mmio_len[i] == 0) continue;
                if ((sw.mmio_base[i] & (gran - 1u)) != 0u || (sw.mmio_len[i] & (gran - 1u)) != 0u) {
                  err(ValidationError::UnalignedAddress); return;
                }
                auto pr = PhysRange::create(PhysAddr{sw.mmio_base[i]}, sw.mmio_len[i]);
                if (!pr) { err(ValidationError::InvalidRange); return; }
                bool covered = false;
                for (usize j = 0; j < 4; ++j) {
                  if (parent.mmio_ranges[j] && parent.mmio_ranges[j]->contains(*pr)) {
                    covered = true; break;
                  }
                }
                if (!covered) { err(ValidationError::OutOfRange); return; }
                child.mmio_ranges[i] = *pr;
              }
              // Validate RID range
              if ((sw.flags & LeaseSpecWire::kFlagHasRid) != 0u) {
                if (sw.rid_lo > sw.rid_hi) { err(ValidationError::InvalidRange); return; }
                const RidRange rr{sw.rid_lo, sw.rid_hi};
                if (!parent.rid_range || !parent.rid_range->contains_range(rr)) {
                  err(ValidationError::OutOfRange); return;
                }
                child.rid_range = rr;
              }
              // Validate Bus range
              if ((sw.flags & LeaseSpecWire::kFlagHasBus) != 0u) {
                if (sw.bus_lo > sw.bus_hi) { err(ValidationError::InvalidRange); return; }
                const BusRange br{sw.bus_lo, sw.bus_hi};
                if (!parent.bus_range || !parent.bus_range->contains_range(br)) {
                  err(ValidationError::OutOfRange); return;
                }
                child.bus_range = br;
              }
              // Validate Port ranges
              const u32 pflags[2] = {LeaseSpecWire::kFlagHasPort0, LeaseSpecWire::kFlagHasPort1};
              const u16 plo[2] = {sw.port0_lo, sw.port1_lo};
              const u16 phi[2] = {sw.port0_hi, sw.port1_hi};
              for (usize i = 0; i < 2; ++i) {
                if ((sw.flags & pflags[i]) == 0u) continue;
                if (plo[i] > phi[i]) { err(ValidationError::InvalidRange); return; }
                const PortRange pr{plo[i], phi[i]};
                bool covered = false;
                for (usize j = 0; j < 2; ++j) {
                  if (parent.port_ranges[j] && parent.port_ranges[j]->contains_range(pr)) {
                    covered = true; break;
                  }
                }
                if (!covered) { err(ValidationError::OutOfRange); return; }
                child.port_ranges[i] = pr;
              }
              // Validate Wire range
              if ((sw.flags & LeaseSpecWire::kFlagHasWire) != 0u) {
                if (sw.wire_lo > sw.wire_hi) { err(ValidationError::InvalidRange); return; }
                const WireRange wr{sw.wire_lo, sw.wire_hi};
                if (!parent.wire_range || !parent.wire_range->contains_range(wr)) {
                  err(ValidationError::OutOfRange); return;
                }
                child.wire_range = wr;
              }
              // Validate MSI & object_quota budgets against parent (0 means 0, never unlimited)
              const u16 msi_avail = (parent.msi_budget >= parent.msi_used)
                                        ? static_cast<u16>(parent.msi_budget - parent.msi_used)
                                        : u16{0};
              if (sw.msi_budget > msi_avail) { err(ResourceError::BudgetExceeded); return; }
              const u32 obj_avail = (parent.object_quota >= parent.objects_used)
                                        ? (parent.object_quota - parent.objects_used)
                                        : 0u;
              if (sw.object_quota > obj_avail) { err(ResourceError::BudgetExceeded); return; }
              child.msi_budget = sw.msi_budget;

              // Reject any resource overlap with live non-Ended sibling leases
              for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
                auto sidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
                const auto* sib = arenas_.leases.get_idx(sidx);
                if (sib == nullptr || sib->parent != pres->id.idx || sib->state == LeaseState::Ended) {
                  continue;
                }
                if (leases_overlap(child, *sib)) {
                  err(ValidationError::Conflict); return;
                }
              }

              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto lid = arenas_.leases.alloc(child);
              if (!lid) { refund_objects(dom.idx, 1u); err(lid.error()); return; }
              // Newly minted lease handle is manager-only (no Hold/Mmio/Irq/Dma/Trap/MintPart);
              // use rights must be conferred explicitly via LeaseGrant.
              const LeaseRights mgr_rights =
                  LeaseRights(LeaseRight::Copy) | LeaseRights(LeaseRight::Manage) |
                  LeaseRights(LeaseRight::Watch) | LeaseRights(LeaseRight::MintChild);
              auto h = cap_insert(dom.idx, LeaseCap{*lid, mgr_rights});
              if (!h) {
                arenas_.leases.release(lid->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }
              if (auto* pm = arenas_.leases.get_idx_mut(pres->id.idx)) {
                ++pm->children;
                pm->msi_used = static_cast<u16>(pm->msi_used + sw.msi_budget);
                pm->objects_used += sw.object_quota;
              }
              ok(h->raw());
            },

            [&](const req::LeaseGrant& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Manage));
              if (!lres) { err(lres.error()); return; }
              auto l_ptr = arenas_.leases.get(lres->id);
              if (!l_ptr) { err(CapError::Revoked); return; }
              if ((*l_ptr)->state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
              if ((r.mask & static_cast<u16>(~LeaseRights::kAllMask)) != 0u) {
                err(ValidationError::InvalidFlags); return;
              }
              // Grant a holder handle with Hold + requested non-Manage use rights
              const u16 non_mgr = static_cast<u16>(~LeaseRights(LeaseRight::Manage).bits);
              const LeaseRights granted(static_cast<u16>((r.mask & non_mgr) | LeaseRights(LeaseRight::Hold).bits));
              auto h = cap_insert(dom.idx, LeaseCap{lres->id, granted});
              if (!h) { err(h.error()); return; }
              ok(h->raw());
            },

            [&](const req::LeaseEnd& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Manage));
              if (!lres) { err(lres.error()); return; }
              auto* lr = arenas_.leases.get_idx_mut(lres->id.idx);
              if (lr == nullptr) { err(CapError::Revoked); return; }
              if (lr->state == LeaseState::Ended) { ok(); return; }
              if (r.grace && *r.grace > now_ && !lr->released) {
                lr->state = LeaseState::Ending;
                lr->grace_deadline = *r.grace;
                notify_source_event(hw, WaitSource{WaitSourceLease{lres->id}}, EventBits::lease_quiescing());
              } else {
                force_end_lease(hw, lres->id.idx);
              }
              ok();
            },

            [&](const req::LeaseRelease& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Hold));
              if (!lres) { err(lres.error()); return; }
              auto* lr = arenas_.leases.get_idx_mut(lres->id.idx);
              if (lr == nullptr) { err(CapError::Revoked); return; }
              lr->released = true;
              if (lr->state == LeaseState::Ending) {
                force_end_lease(hw, lres->id.idx);
              } else {
                notify_source_event(hw, WaitSource{WaitSourceLease{lres->id}}, EventBits::lease_clear());
              }
              ok();
            },

            [&](const req::LeaseDone& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Manage));
              if (!lres) { err(lres.error()); return; }
              auto* lr = arenas_.leases.get_idx_mut(lres->id.idx);
              if (lr == nullptr) { err(CapError::Revoked); return; }
              if (lr->state != LeaseState::Ended && !lr->released) {
                err(StateError::Busy); return;
              }
              lr->done = true;
              ok();
            },

            [&](const req::LeaseQueryReq& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights::empty());
              if (!lres) { err(lres.error()); return; }
              auto l_ptr = arenas_.leases.get(lres->id);
              if (!l_ptr) { err(CapError::Revoked); return; }
              const LeaseRecord& lr = **l_ptr;
              qstd::visit(
                  qstd::Overloaded{
                      [&](const LeaseQueryLifecycle&) noexcept {
                        ok(static_cast<u64>(lr.state), lr.released ? 1u : 0u, lr.done ? 1u : 0u);
                      },
                      // Swift layouts: an absent field answers (0, 0, 0); a present range sets r2 = 1.
                      [&](const LeaseQueryMmioRange& q) noexcept {
                        if (q.index >= 4) { err(ValidationError::InvalidRange); return; }
                        if (!lr.mmio_ranges[q.index]) { ok(); return; }
                        ok(lr.mmio_ranges[q.index]->base.raw, lr.mmio_ranges[q.index]->len());
                      },
                      [&](const LeaseQueryRidRange&) noexcept {
                        if (!lr.rid_range) { ok(); return; }
                        ok(lr.rid_range->lo, lr.rid_range->hi, 1u);
                      },
                      [&](const LeaseQueryBusRange&) noexcept {
                        if (!lr.bus_range) { ok(); return; }
                        ok(lr.bus_range->lo, lr.bus_range->hi, 1u);
                      },
                      [&](const LeaseQueryMsiRemaining&) noexcept {
                        const u16 rem = (lr.msi_budget >= lr.msi_used)
                                            ? static_cast<u16>(lr.msi_budget - lr.msi_used)
                                            : u16{0};
                        ok(rem);
                      },
                      [&](const LeaseQueryHandleCounts&) noexcept {
                        ok(lr.holder_handles, lr.total_handles, lr.children);
                      },
                      [&](const LeaseQueryPortRange& q) noexcept {
                        if (q.index >= 2) { err(ValidationError::InvalidRange); return; }
                        if (!lr.port_ranges[q.index]) { ok(); return; }
                        ok(lr.port_ranges[q.index]->lo, lr.port_ranges[q.index]->hi, 1u);
                      },
                      [&](const LeaseQueryWireRange&) noexcept {
                        if (!lr.wire_range) { ok(); return; }
                        ok(lr.wire_range->lo, lr.wire_range->hi, 1u);
                      },
                  },
                  r.query);
            },

            [&](const req::PartMint& r) noexcept {
              const auto* dom_rec = arenas_.domains.get_idx(dom.idx);
              if (dom_rec == nullptr || policy_denies(dom.idx, dom_rec->policy.hardware_lease)) {
                err(PolicyError::Denied); return;
              }
              auto lres = resolve_lease(
                  dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::MintPart));
              if (!lres) { err(lres.error()); return; }
              auto l_ptr = arenas_.leases.get(lres->id);
              if (!l_ptr) { err(CapError::Revoked); return; }
              const LeaseRecord& lr = **l_ptr;
              if (lr.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
              if (!lr.rid_range || !lr.rid_range->contains(r.rid.raw)) {
                err(ValidationError::OutOfRange); return;
              }
              if (lr.objects_used >= lr.object_quota) {
                err(ResourceError::BudgetExceeded); return;
              }
              // Per-part MSI cap; actual msi_used is charged when HwMintMsi mints lines.
              if (r.msi_lines > lr.msi_budget) { err(ResourceError::BudgetExceeded); return; }
              // Reject duplicate live Part for the same RID across all leases
              for (usize i = 0; i < arenas_.parts.high_water(); ++i) {
                auto eidx = *SlotIdx<PartTag>::from_raw(static_cast<u32>(i));
                if (const auto* ex = arenas_.parts.get_idx(eidx);
                    ex != nullptr && ex->rid == r.rid && !ex->revoked) {
                  err(ValidationError::Conflict); return;
                }
              }
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto pid = arenas_.parts.alloc(PartRecord{
                  .lease = lres->id.idx,
                  .owner = dom,
                  .rid = r.rid,
                  .bars = r.bars,
                  .msi_lines = r.msi_lines,
                  .claimed = false,
                  .revoked = false,
              });
              if (!pid) { refund_objects(dom.idx, 1u); err(pid.error()); return; }
              auto h = cap_insert(dom.idx, PartCap{*pid, PartRights::all()});
              if (!h) {
                arenas_.parts.release(pid->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }
              if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) {
                ++lm->objects_used;
              }
              ok(h->raw());
            },

            [&](const req::PartClaim& r) noexcept {
              auto pres = resolve_part(dom.idx, r.part, PartRights(PartRight::Claim));
              if (!pres) { err(pres.error()); return; }
              auto* pr = arenas_.parts.get_idx_mut(pres->id.idx);
              if (pr == nullptr || pr->revoked) { err(CapError::Revoked); return; }
              if (pr->claimed) { err(StateError::Busy); return; }
              const auto* lr = arenas_.leases.get_idx(pr->lease);
              if (lr == nullptr || lr->state != LeaseState::Active) {
                err(StateError::LeaseEnding); return;
              }
              pr->claimed = true;
              hw.function_control(pr->rid, FunctionMode::DecodeAndMaster);
              ok(pr->rid.raw, pr->bars, pr->msi_lines);
            },

            [&](const req::PartRevoke& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Manage));
              if (!lres) { err(lres.error()); return; }
              u64 revoked_cnt = 0;
              for (usize i = 0; i < arenas_.parts.high_water(); ++i) {
                auto pidx = *SlotIdx<PartTag>::from_raw(static_cast<u32>(i));
                auto* pr = arenas_.parts.get_idx_mut(pidx);
                if (pr == nullptr || pr->revoked || pr->rid != r.rid ||
                    !lease_is_descendant_of(pr->lease, lres->id.idx)) {
                  continue;
                }
                pr->revoked = true;
                pr->claimed = false;
                hw.function_control(r.rid, FunctionMode::Off);
                arenas_.parts.revoke_handles(pidx);
                ++revoked_cnt;
              }
              // Single RID has at most one live stream (enforced by HwMintStream), so work is bounded.
              for (usize i = 0; i < arenas_.streams.high_water(); ++i) {
                auto sidx = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
                if (const auto* sr = arenas_.streams.get_idx(sidx);
                    sr != nullptr && !sr->revoked && sr->rid == r.rid &&
                    lease_is_descendant_of(sr->lease, lres->id.idx)) {
                  destroy_stream(hw, sidx);
                }
              }
              ok(revoked_cnt);
            },

            [&](const req::HwMintReq& r) noexcept {
              const auto* dom_rec = arenas_.domains.get_idx(dom.idx);
              if (dom_rec == nullptr || policy_denies(dom.idx, dom_rec->policy.hardware_lease)) {
                err(PolicyError::Denied); return;
              }
              const u64 gran = granule_bytes(config_.granule);
              qstd::visit(
                  qstd::Overloaded{
                      [&](const HwMintWindow& w) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Mmio));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
                        if ((w.range.base.raw & (gran - 1u)) != 0u || (w.range.len() & (gran - 1u)) != 0u) {
                          err(ValidationError::UnalignedAddress); return;
                        }
                        bool covered = false;
                        for (usize i = 0; i < 4; ++i) {
                          if (lr.mmio_ranges[i] && lr.mmio_ranges[i]->contains(w.range)) {
                            covered = true; break;
                          }
                        }
                        if (!covered) { err(ValidationError::InvalidRange); return; }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
                        auto wid = arenas_.windows.alloc(WindowRecord{
                            .lease = lres->id.idx, .owner = dom, .range = w.range,
                            .map_refs = 0, .handle_refs = 0,
                        });
                        if (!wid) { refund_objects(dom.idx, 1u); err(wid.error()); return; }
                        auto h = cap_insert(dom.idx, WindowCap{*wid, WindowRights::all()});
                        if (!h) {
                          arenas_.windows.release(wid->idx);
                          refund_objects(dom.idx, 1u);
                          err(h.error()); return;
                        }
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) ++lm->objects_used;
                        ok(h->raw());
                      },
                      [&](const HwMintMsi& m) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Irq));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
                        // Swift order: MSI budget, then the RID, then the object charge.
                        if (lr.msi_used >= lr.msi_budget) { err(ResourceError::BudgetExceeded); return; }
                        if (!lr.rid_range) { err(ValidationError::InvalidRange); return; }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        const Rid rid{lr.rid_range->lo};
                        if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
                        auto lid = arenas_.lines.alloc(LineRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = LineKind::Msi,
                            .rid = rid, .index = m.index, .trigger = TriggerMode::Edge,
                            .target_cpu = CpuId::boot(), .msi_msg = MsiMessage{PhysAddr{0}, 0},
                            .pending = false, .masked = false, .handle_refs = 0,
                        });
                        if (!lid) { refund_objects(dom.idx, 1u); err(lid.error()); return; }
                        auto routed = hw.msi_route(lid->idx, rid, m.index, CpuId::boot());
                        if (!routed) {
                          arenas_.lines.release(lid->idx);
                          refund_objects(dom.idx, 1u);
                          err(routed.error()); return;
                        }
                        if (auto* ln = arenas_.lines.get_idx_mut(lid->idx)) ln->msi_msg = *routed;
                        auto h = cap_insert(dom.idx, LineCap{*lid, LineRights::all()});
                        if (!h) {
                          (void)hw.line_unroute(lid->idx);
                          arenas_.lines.release(lid->idx);
                          refund_objects(dom.idx, 1u);
                          err(h.error()); return;
                        }
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) {
                          ++lm->objects_used;
                          ++lm->msi_used;
                        }
                        ok(h->raw());  // Swift returns no MSI message
                      },
                      [&](const HwMintWire& w) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Irq));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
                        if (!lr.wire_range || !lr.wire_range->contains(w.wire)) {
                          err(ValidationError::InvalidRange); return;
                        }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
                        auto lid = arenas_.lines.alloc(LineRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = LineKind::Wire,
                            .rid = Rid{0}, .index = w.wire, .trigger = w.trigger,
                            .target_cpu = CpuId::boot(), .msi_msg = MsiMessage{PhysAddr{0}, 0},
                            .pending = false, .masked = false, .handle_refs = 0,
                        });
                        if (!lid) { refund_objects(dom.idx, 1u); err(lid.error()); return; }
                        if (auto routed = hw.wire_route(lid->idx, w.wire, w.trigger, CpuId::boot()); !routed) {
                          arenas_.lines.release(lid->idx);
                          refund_objects(dom.idx, 1u);
                          err(routed.error()); return;
                        }
                        auto h = cap_insert(dom.idx, LineCap{*lid, LineRights::all()});
                        if (!h) {
                          (void)hw.line_unroute(lid->idx);
                          arenas_.lines.release(lid->idx);
                          refund_objects(dom.idx, 1u);
                          err(h.error()); return;
                        }
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) ++lm->objects_used;
                        ok(h->raw());
                      },
                      [&](const HwMintStream& s) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Dma));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
                        const IoCaps caps = hw.io_caps();
                        if (!caps.confines) { err(ValidationError::Unsupported); return; }
                        if (!lr.rid_range || !lr.rid_range->contains(s.rid.raw)) {
                          err(ValidationError::InvalidRange); return;
                        }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
                        auto sid = arenas_.streams.alloc(StreamRecord{
                            .lease = lres->id.idx, .owner = dom, .rid = s.rid,
                            .device_ctx = *SlotIdx<DeviceCtxTag>::from_raw(0),
                            .quarantined = false, .fault_count = 0,
                            .last_fault_reason = 0, .last_fault_iova = 0,
                            .dma_loans = 0, .handle_refs = 0,
                        });
                        if (!sid) { refund_objects(dom.idx, 1u); err(sid.error()); return; }
                        const auto dctx = *SlotIdx<DeviceCtxTag>::from_raw(sid->idx.raw());
                        if (auto* sr = arenas_.streams.get_idx_mut(sid->idx)) sr->device_ctx = dctx;
                        if (auto b = hw.io_bind(dctx, s.rid); !b) {
                          arenas_.streams.release(sid->idx);
                          refund_objects(dom.idx, 1u);
                          err(b.error()); return;
                        }
                        auto h = cap_insert(dom.idx, StreamCap{*sid, StreamRights::all()});
                        if (!h) {
                          (void)hw.io_block(dctx);
                          arenas_.streams.release(sid->idx);
                          refund_objects(dom.idx, 1u);
                          err(h.error()); return;
                        }
                        hw.function_control(s.rid, FunctionMode::DecodeAndMaster);  // bus mastering on
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) ++lm->objects_used;
                        ok(h->raw(), caps.iova_bits, gran);
                      },
                      [&](const HwMintConfigTrap&) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Trap));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
                        if (!lr.bus_range) { err(ValidationError::InvalidRange); return; }  // scoped by bus (Swift)
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
                        auto tid = arenas_.traps.alloc(TrapRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = TrapKind::Config,
                            .range_lo = lr.bus_range->lo, .range_hi = lr.bus_range->hi,
                            .handle_refs = 0,
                        });
                        if (!tid) { refund_objects(dom.idx, 1u); err(tid.error()); return; }
                        auto h = cap_insert(dom.idx, TrapCap{*tid, TrapRights::all()});
                        if (!h) {
                          arenas_.traps.release(tid->idx);
                          refund_objects(dom.idx, 1u);
                          err(h.error()); return;
                        }
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) ++lm->objects_used;
                        ok(h->raw());
                      },
                      [&](const HwMintPortTrap& p) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Trap));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Active) { err(StateError::LeaseEnding); return; }
                        if (p.range_index >= 2 || !lr.port_ranges[p.range_index]) {
                          err(ValidationError::InvalidRange); return;
                        }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
                        auto tid = arenas_.traps.alloc(TrapRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = TrapKind::Port,
                            .range_lo = lr.port_ranges[p.range_index]->lo,
                            .range_hi = lr.port_ranges[p.range_index]->hi,
                            .handle_refs = 0,
                        });
                        if (!tid) { refund_objects(dom.idx, 1u); err(tid.error()); return; }
                        auto h = cap_insert(dom.idx, TrapCap{*tid, TrapRights::all()});
                        if (!h) {
                          arenas_.traps.release(tid->idx);
                          refund_objects(dom.idx, 1u);
                          err(h.error()); return;
                        }
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) ++lm->objects_used;
                        ok(h->raw(), 1u);
                      },
                  },
                  r.what);
            },

            [&](const req::HwOpReq& r) noexcept {
              qstd::visit(
                  qstd::Overloaded{
                      [&](const HwOpReleaseQuarantine&) noexcept {
                        auto sres = resolve_stream(dom.idx, r.h, StreamRights(StreamRight::ReleaseQ));
                        if (!sres) { err(sres.error()); return; }
                        auto* sr = arenas_.streams.get_idx_mut(sres->id.idx);
                        if (sr == nullptr || sr->revoked) { err(CapError::Revoked); return; }
                        // Swift `releaseQuarantinedLoans`: a closed loan is freed once its own
                        // invalidation is done.
                        bool unsettled = false;
                        bool any_failed = false;
                        for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
                          auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(i));
                          auto* ln = arenas_.loans.get_idx_mut(lidx);
                          if (ln == nullptr || ln->stream != sres->id) continue;
                          if (ln->state == LoanState::Quarantining) {
                            const SyncStatus ss = hw.sync_status(*ln->pending_sync);
                            if (ss == SyncStatus::Done) {
                              if (draining_loans_ > 0) --draining_loans_;
                              finish_detach_loan(hw, lidx);
                            } else {
                              if (ss == SyncStatus::Failed) quarantine_failed_loan(hw, lidx);
                              unsettled = true;
                            }
                          } else if (ln->state == LoanState::Quarantined) {
                            any_failed = true;
                          } else if (ln->state == LoanState::Draining) {
                            unsettled = true;
                          }
                        }
                        // C++ deviation: Swift frees a loan whose invalidation failed straight
                        // away, while the IOTLB may still hold its pages. C++ first needs a
                        // fresh invalidation, issued at or after the stream's latest unmap, to
                        // complete. A pending one is kept and polled on the next release.
                        if (any_failed) {
                          sr = arenas_.streams.get_idx_mut(sres->id.idx);
                          if (sr == nullptr) { err(CapError::Revoked); return; }
                          const u64 cur_epoch = sr->unmap_epoch;
                          const bool reuse_pending = sr->pending_release_sync.has_value() &&
                                                     sr->pending_release_sync->unmap_epoch == cur_epoch;
                          const IoSyncToken inv_tok =
                              reuse_pending ? sr->pending_release_sync->token : hw.io_invalidate(sr->device_ctx);
                          const SyncStatus ss = hw.sync_status(inv_tok);
                          if (ss == SyncStatus::Pending) {
                            sr->pending_release_sync = PendingReleaseSync{inv_tok, cur_epoch};
                            unsettled = true;
                          } else {
                            sr->pending_release_sync.reset();
                            if (ss == SyncStatus::Failed) unsettled = true;
                          }
                          if (ss == SyncStatus::Done) {
                            for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
                              auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(i));
                              auto* ln = arenas_.loans.get_idx_mut(lidx);
                              if (ln == nullptr || ln->stream != sres->id || ln->state != LoanState::Quarantined) continue;
                              ln->sync_failed = false;
                              if (failed_loans_ > 0) --failed_loans_;
                              finish_detach_loan(hw, lidx);
                            }
                          }
                        }
                        if (unsettled) { err(StateError::Busy); return; }
                        sr = arenas_.streams.get_idx_mut(sres->id.idx);
                        if (sr == nullptr) { err(CapError::Revoked); return; }
                        if (auto rb = hw.io_bind(sr->device_ctx, sr->rid); !rb) {  // undo any io_block
                          err(rb.error()); return;
                        }
                        sr->quarantined = false;
                        ok();
                      },
                      [&](const HwOpTrapRead& tr) noexcept {
                        auto tres = resolve_trap(dom.idx, r.h, TrapRights(TrapRight::Read));
                        if (!tres) { err(tres.error()); return; }
                        auto t_ptr = arenas_.traps.get(tres->id);
                        if (!t_ptr) { err(CapError::Revoked); return; }
                        const TrapRecord& rec = **t_ptr;
                        const u32 width_bytes = static_cast<u32>(tr.width);
                        if (rec.kind == TrapKind::Config) {
                          // The RID's bus must be in the trap's bus range (Swift). The access must
                          // also stay inside the function's 4 KiB config space (C++ deviation: past
                          // it the access reaches another function's space).
                          const u16 bus = static_cast<u16>(tr.rid.raw >> 8u);
                          if (bus < rec.range_lo || bus > rec.range_hi ||
                              static_cast<u32>(tr.offset) + width_bytes > 4096u) {
                            err(ValidationError::InvalidRange); return;
                          }
                          ok(hw.config_read(tr.rid, tr.offset, tr.width));
                        } else {
                          // Port traps take RID 0 (Swift); the whole access must be in range (C++
                          // deviation: Swift checks only the start port).
                          const u32 end_port = static_cast<u32>(tr.offset) + width_bytes - 1u;
                          if (tr.rid.raw != 0u || tr.offset < rec.range_lo || end_port > static_cast<u32>(rec.range_hi)) {
                            err(ValidationError::InvalidRange); return;
                          }
                          ok(hw.port_read(tr.offset, tr.width));
                        }
                      },
                      [&](const HwOpTrapWrite& tw) noexcept {
                        auto tres = resolve_trap(dom.idx, r.h, TrapRights(TrapRight::Write));
                        if (!tres) { err(tres.error()); return; }
                        auto t_ptr = arenas_.traps.get(tres->id);
                        if (!t_ptr) { err(CapError::Revoked); return; }
                        const TrapRecord& rec = **t_ptr;
                        if (rec.kind == TrapKind::Config) {
                          // PCI config space writes are denied through user traps (matches Swift)
                          err(PolicyError::Denied); return;
                        } else {
                          const u32 width_bytes = static_cast<u32>(tw.width);
                          const u32 end_port = static_cast<u32>(tw.offset) + width_bytes - 1u;
                          if (tw.rid.raw != 0u || tw.offset < rec.range_lo || end_port > static_cast<u32>(rec.range_hi)) {
                            err(ValidationError::InvalidRange); return;
                          }
                          hw.port_write(tw.offset, tw.width, tw.value);
                          ok();
                        }
                      },
                  },
                  r.op);
            },

            [&](const req::DmaAttach& r) noexcept {
              auto sres = resolve_stream(dom.idx, r.stream, StreamRights(StreamRight::DmaAttach));
              if (!sres) { err(sres.error()); return; }
              auto s_ptr = arenas_.streams.get(sres->id);
              if (!s_ptr) { err(CapError::Revoked); return; }
              const StreamRecord scopy = **s_ptr;
              if (scopy.quarantined) { err(StateError::Quarantined); return; }
              if (const auto* lr = arenas_.leases.get_idx(scopy.lease);
                  lr == nullptr || lr->state != LeaseState::Active) {
                err(StateError::LeaseEnding); return;
              }
              MemoryRights mreq = MemoryRights(MemoryRight::Dma) | MemoryRights(MemoryRight::Read);
              if (r.access == DeviceAccess::ReadWrite) {
                mreq = mreq | MemoryRights(MemoryRight::Write);
              }
              auto mres = resolve_memory(dom.idx, r.mem, mreq);
              if (!mres) { err(mres.error()); return; }
              auto m_ptr = arenas_.memories.get(mres->id);
              if (!m_ptr) { err(CapError::Revoked); return; }
              if (r.access == DeviceAccess::ReadWrite && (*m_ptr)->max_prot != PageProt::ReadWrite) {
                err(ValidationError::WxViolation); return;
              }
              u32 end_pg = 0;
              if (qstd::add_overflow(r.page.raw, r.pages.raw(), end_pg) ||
                  end_pg > (*m_ptr)->page_count.raw()) {
                err(ValidationError::InvalidRange); return;
              }
              u64 iova_end = 0;
              if (qstd::add_overflow(r.iova_page.raw, static_cast<u64>(r.pages.raw()), iova_end)) {
                err(ValidationError::InvalidRange); return;
              }
              // Reject IOVA ranges overlapping any loan still on the stream, in any state (Swift)
              for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
                auto eidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(i));
                const auto* ex = arenas_.loans.get_idx(eidx);
                if (ex == nullptr || ex->stream != sres->id) continue;
                const u64 ex_end = ex->iova_page.raw + static_cast<u64>(ex->pages.raw());
                if (r.iova_page.raw < ex_end && ex->iova_page.raw < iova_end) {
                  err(ValidationError::Conflict); return;
                }
              }
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }

              // Pre-allocate LoanRecord so any partial io_map rollback can safely drain via
              // detach_dma_loan without unpinning frames before IOTLB invalidation finishes.
              auto lid = arenas_.loans.alloc(LoanRecord{
                  .stream = sres->id,
                  .memory = mres->id.idx,
                  .owner = dom,
                  .mem_page = r.page,
                  .iova_page = r.iova_page,
                  .pages = r.pages,
                  .access = r.access,
              });
              if (!lid) {
                refund_objects(dom.idx, 1u);
                err(lid.error()); return;
              }
              auto rollback_via_drain = [&](u32 mapped_count) noexcept {
                if (mapped_count == 0u) {
                  arenas_.loans.release(lid->idx);
                  refund_objects(dom.idx, 1u);
                  return;
                }
                if (auto* lr = arenas_.loans.get_idx_mut(lid->idx)) {
                  lr->pages = *NonZeroU32::from_raw(mapped_count);
                }
                if (auto* st = arenas_.streams.get_idx_mut(sres->id.idx)) ++st->dma_loans;
                if (auto* m = arenas_.memories.get_idx_mut(mres->id.idx)) ++m->dma_loans;
                detach_dma_loan(hw, lid->idx);
              };
              for (u32 i = 0; i < r.pages.raw(); ++i) {
                auto f = mem_get_frame(mres->id.idx, r.page.raw + i);
                if (!f) {
                  rollback_via_drain(i);
                  err(ResourceError::ArenaExhausted); return;  // Swift: NO_MEMORY
                }
                if (!arenas_.frames.inc_dma_loan(*f)) {
                  rollback_via_drain(i);
                  err(ResourceError::BudgetExceeded); return;
                }
                if (auto im = hw.io_map(scopy.device_ctx, IoPage{r.iova_page.raw + i},
                                        arenas_.frames.phys_of(*f), r.access);
                    !im) {
                  arenas_.frames.dec_dma_loan(*f, flush_done_fn(hw));
                  rollback_via_drain(i);
                  err(im.error()); return;
                }
              }

              auto h = cap_insert(dom.idx, LoanCap{*lid, LoanRights::all()});
              if (!h) {
                rollback_via_drain(r.pages.raw());
                err(h.error()); return;
              }
              if (auto* sm = arenas_.streams.get_idx_mut(sres->id.idx)) ++sm->dma_loans;
              if (auto* mm = arenas_.memories.get_idx_mut(mres->id.idx)) ++mm->dma_loans;
              ok(h->raw());
            },

            [&](const req::DmaDetach& r) noexcept {
              // Swift `sysDmaDetach`: polled. The first call unmaps and starts an invalidation;
              // while it is pending the call answers BUSY and the handle stays live. Once it is
              // done the handle is consumed and the frames unpinned. If it fails, the loan and
              // stream are quarantined, the handle revoked, and the call answers BUSY.
              auto lres = resolve_loan(dom.idx, r.loan, LoanRights(LoanRight::Detach));
              if (!lres) { err(lres.error()); return; }
              auto* ln = arenas_.loans.get_idx_mut(lres->id.idx);
              if (ln == nullptr || arenas_.streams.named_mut(ln->stream) == nullptr) {
                err(CapError::Revoked); return;
              }
              IoSyncToken tok{0};
              if (ln->state == LoanState::Active) {
                auto t = unmap_loan_pages(hw, *ln);
                ln = arenas_.loans.get_idx_mut(lres->id.idx);
                if (!t || ln == nullptr) { err(CapError::Revoked); return; }
                ln->state = LoanState::Detaching;
                ln->pending_sync = *t;
                tok = *t;
              } else if (ln->state == LoanState::Detaching) {
                tok = *ln->pending_sync;
              } else {
                err(StateError::Busy); return;
              }
              switch (hw.sync_status(tok)) {
                case SyncStatus::Done:
                  (void)cap_take(dom.idx, r.loan);
                  finish_detach_loan(hw, lres->id.idx);
                  ok();
                  return;
                case SyncStatus::Pending:
                  err(StateError::Busy);
                  return;
                case SyncStatus::Failed:
                  quarantine_failed_loan(hw, lres->id.idx);
                  err(StateError::Busy);
                  return;
              }
            },

            [&](const req::StreamQueryReq& r) noexcept {
              auto sres = resolve_stream(dom.idx, r.stream, StreamRights::empty());
              if (!sres) { err(sres.error()); return; }
              auto s_ptr = arenas_.streams.get(sres->id);
              if (!s_ptr) { err(CapError::Revoked); return; }
              const StreamRecord& sr = **s_ptr;
              qstd::visit(
                  qstd::Overloaded{
                      // Swift layouts: r2 = loans on the stream in any state | write-fault bit 32.
                      [&](const StreamQueryFaults&) noexcept {
                        ok(sr.fault_count, sr.last_fault_iova,
                           u64{sr.dma_loans} | (u64{sr.last_fault_write ? 1u : 0u} << 32u));
                      },
                      [&](const StreamQueryLastFaultReason&) noexcept { ok(sr.last_fault_reason); },
                      [&](const StreamQueryReservedRange&) noexcept { ok(); },
                  },
                  r.query);
            },

            [&](const req::TrapQuery& r) noexcept {
              auto tres = resolve_trap(dom.idx, r.trap, TrapRights::empty());
              if (!tres) { err(tres.error()); return; }
              auto t_ptr = arenas_.traps.get(tres->id);
              if (!t_ptr) { err(CapError::Revoked); return; }
              ok(static_cast<u64>((*t_ptr)->kind), (*t_ptr)->range_lo, (*t_ptr)->range_hi);
            },

            [&](const req::LineAck& r) noexcept {
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * AckItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, AckItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
                auto item = decode_item(BatchLineAck{}, buf);
                Status st = Status::Ok;
                u64 again = 0;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ai = item->get<ItemAck>();
                  auto lres = resolve_line(dom.idx, ai.line, LineRights(LineRight::Ack));
                  if (!lres) {
                    st = lres.error().status();
                  } else if (auto* ln = arenas_.lines.get_idx_mut(lres->id.idx)) {
                    // Swift `sysLineAckOne`: a line that fired again stays pending (again = 1);
                    // otherwise it re-arms, unmasking a level line.
                    if (ln->pending && ln->again) {
                      ln->again = false;
                      again = 1;
                    } else if (ln->pending) {
                      ln->pending = false;
                      if (ln->masked) {
                        ln->masked = false;
                        hw.line_unmask(lres->id.idx);
                      }
                    }
                  }
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc, 0x04, again, 4)) { set_comp(bc.partial()); return; }
              }
              set_comp(bc.done());
            },

            [&](const auto&) noexcept { handled = false; },
        },
        decoded);
    return handled;
  }
};

}  // namespace quark::core

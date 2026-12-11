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

  template <HwDevice H>
  static qstd::Expected<void, ResourceError> bind_stream(
      H& hw, SlotIdx<DeviceCtxTag> dctx, u8 smmu, Rid rid) noexcept {
    return smmu == 0u ? hw.io_bind(dctx, rid) : hw.io_bind_platform(dctx, smmu, rid.raw);
  }

  static constexpr bool phys_ranges_overlap(PhysRange a, PhysRange b) noexcept {
    const u64 a_last = a.base.raw + (a.len() - 1u);
    const u64 b_last = b.base.raw + (b.len() - 1u);
    return a.base.raw <= b_last && b.base.raw <= a_last;
  }

  // Swift `LeaseSpec.containedIn`.
  static constexpr bool lease_spec_contained_in(const LeaseRecord& c, const LeaseRecord& p) noexcept {
    for (usize i = 0; i < kLeaseMmioRanges; ++i) {
      if (!c.mmio_ranges[i]) continue;
      bool ok = false;
      for (usize j = 0; j < kLeaseMmioRanges && !ok; ++j) ok = p.mmio_ranges[j] && p.mmio_ranges[j]->contains(*c.mmio_ranges[i]);
      if (!ok) return false;
    }
    if (c.rid_range && (!p.rid_range || !p.rid_range->contains_range(*c.rid_range))) return false;
    if (c.sid_range && (!p.sid_range || !p.sid_range->contains_range(*c.sid_range))) return false;
    if (c.bus_range && (!p.bus_range || !p.bus_range->contains_range(*c.bus_range))) return false;
    for (usize i = 0; i < 2; ++i) {
      if (!c.port_ranges[i]) continue;
      bool ok = false;
      for (usize j = 0; j < 2 && !ok; ++j) ok = p.port_ranges[j] && p.port_ranges[j]->contains_range(*c.port_ranges[i]);
      if (!ok) return false;
    }
    if (c.wire_range && (!p.wire_range || !p.wire_range->contains_range(*c.wire_range))) return false;
    return true;
  }

  static constexpr bool leases_overlap(const LeaseRecord& a, const LeaseRecord& b) noexcept {
    for (usize i = 0; i < kLeaseMmioRanges; ++i) {
      if (!a.mmio_ranges[i]) continue;
      for (usize j = 0; j < kLeaseMmioRanges; ++j) {
        if (b.mmio_ranges[j] && phys_ranges_overlap(*a.mmio_ranges[i], *b.mmio_ranges[j])) {
          return true;
        }
      }
    }
    if (a.rid_range && b.rid_range &&
        a.rid_range->lo <= b.rid_range->hi && b.rid_range->lo <= a.rid_range->hi) {
      return true;
    }
    if (a.sid_range && b.sid_range && a.sid_range->overlaps(*b.sid_range)) return true;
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
  void release_stream_if_drained(H&, SlotIdx<StreamTag> sidx) noexcept {
    const auto* sr = arenas_.streams.get_idx(sidx);
    // Once a stream is revoked, all its handles are dead; free it as soon as loans drain.
    if (sr == nullptr || sr->dma_loans > 0 || !sr->revoked) return;
    const SlotIdx<LeaseTag> lease = sr->lease;
    arenas_.streams.release(sidx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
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
    // The charged domain may be gone: a domain is reaped without waiting for its loans (Swift),
    // and the refund must not reach a domain that took its slot (Swift bd9095f: a GenId).
    if (arenas_.domains.names(rec.owner)) refund_objects(rec.owner.idx, 1u);
    release_memory_if_unreferenced(hw, rec.memory);
    if (arenas_.streams.names(rec.stream)) {
      release_stream_if_drained(hw, rec.stream.idx);
    }
  }

  static bool overlaps_read_only(const LeaseRecord& lr, const PhysRange& r) noexcept {
    for (usize i = 0; i < kLeaseMmioRanges; ++i) {
      if ((lr.mmio_ro & (1u << i)) != 0u && lr.mmio_ranges[i] &&
          phys_ranges_overlap(*lr.mmio_ranges[i], r)) {
        return true;
      }
    }
    return false;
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
      if (!st->quarantined) trace_emit(trace_event::kLeaseQuarantine, qstd::nullopt, lr->stream.object_id(), lr->stream.object_id());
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
          // Released by HW_OP(ReleaseQuarantine) or the lease's sever, unless its stream is gone.
          // The charged domain's death does not release it (Swift).
          const auto* st = arenas_.streams.named_mut(lr->stream);
          if (st != nullptr && !st->revoked) continue;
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
    // Retry failed IOMMU invalidations on revoked streams using a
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
        if (!st->revoked) continue;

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

  // Swift `unmapAllWindowMappings`: removes every mapping of a window and returns the latest TLB
  // flush epoch it started.
  template <HwDevice H>
  qstd::Optional<u64> unmap_window_mappings(H& hw, SlotIdx<WindowTag> widx) noexcept {
    qstd::Optional<u64> latest{};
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
        const FlushEpoch ep = flush_counted(hw, *rdom);
        if (!latest || ep.raw > *latest) latest = ep.raw;
        refund_objects(*rdom, 1u);
      }
      arenas_.mappings.release(midx);
    }
    if (auto* w = arenas_.windows.get_idx_mut(widx)) w->map_refs = 0;
    return latest;
  }

  template <HwDevice H>
  void destroy_window(H& hw, SlotIdx<WindowTag> widx) noexcept {
    const auto* wr = arenas_.windows.get_idx(widx);
    if (wr == nullptr) return;
    const SlotIdx<LeaseTag> lease = wr->lease;
    (void)unmap_window_mappings(hw, widx);
    arenas_.windows.release(widx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
  }

  template <HwDevice H>
  void destroy_line(H& hw, SlotIdx<LineTag> lidx) noexcept {
    const auto* lr = arenas_.lines.get_idx(lidx);
    if (lr == nullptr) return;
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
  }

  template <HwDevice H>
  void destroy_stream(H& hw, SlotIdx<StreamTag> sidx) noexcept {
    const auto* sr = arenas_.streams.get_idx(sidx);
    if (sr == nullptr || sr->revoked || sr->severing) return;  // a severing stream belongs to its sever
    const auto sid = arenas_.streams.gen_id(sidx);
    if (!sid) return;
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
      if (!sm->quarantined) trace_emit(trace_event::kLeaseQuarantine, qstd::nullopt, sid->object_id(), sid->object_id());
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
  }

  void destroy_trap(SlotIdx<TrapTag> tidx) noexcept {
    const auto* tr = arenas_.traps.get_idx(tidx);
    if (tr == nullptr) return;
    const SlotIdx<LeaseTag> lease = tr->lease;
    arenas_.traps.release(tidx);
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
  }

  // -------------------------------------------------------------------------
  // Lease end path (Swift `beginLeaseEnd`, `advanceLeaseSever`, `finishLeaseEnded`,
  // `onLeaseHandleClosed`, `tryReleaseLease`)
  // -------------------------------------------------------------------------
  static constexpr u32 kSeverStepsPerAdvance = 32;

  // Swift `beginLeaseEndUnder` skips a lease already past this point (and its subtree).
  bool lease_end_skips(SlotIdx<LeaseTag> idx, bool has_grace) const noexcept {
    const auto* l = arenas_.leases.get_idx(idx);
    if (l == nullptr) return true;
    switch (l->state) {
      case LeaseState::Severing:
      case LeaseState::Clear:
      case LeaseState::Ended:
        return true;
      case LeaseState::Quiescing:
        return has_grace;
      case LeaseState::Minted:
      case LeaseState::Held:
        return false;
    }
    return false;
  }

  qstd::Optional<SlotIdx<LeaseTag>> first_unended_child(SlotIdx<LeaseTag> idx, bool has_grace) const noexcept {
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto c = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      const auto* cl = arenas_.leases.get_idx(c);
      if (cl != nullptr && cl->parent == idx && !lease_end_skips(c, has_grace)) return c;
    }
    return qstd::nullopt;
  }

  // Swift `beginLeaseEnd`: ends the subtree children first (each with `ack` Auto), then the lease
  // itself. Each lease announces `lease_quiescing`; a held lease given a grace goes Quiescing,
  // anything else starts severing now. Iterative post-order walk over parent links.
  template <HwDevice H>
  void begin_lease_end(H& hw, SlotIdx<LeaseTag> root, qstd::Optional<Instant> grace, EndAck ack) noexcept {
    const bool has_grace = grace.has_value();
    if (lease_end_skips(root, has_grace)) return;
    SlotIdx<LeaseTag> cur = root;
    for (usize guard = 0; guard <= 2u * arenas_.leases.capacity() + 2u; ++guard) {
      if (auto c = first_unended_child(cur, has_grace)) { cur = *c; continue; }
      const auto* l = arenas_.leases.get_idx(cur);
      if (l == nullptr) return;
      const qstd::Optional<SlotIdx<LeaseTag>> parent = l->parent;
      const bool is_root = (cur == root);
      if (auto lid = arenas_.leases.gen_id(cur)) {
        notify_source_event(hw, WaitSource{WaitSourceLease{*lid}}, EventBits::lease_quiescing());
      }
      auto* lm = arenas_.leases.get_idx_mut(cur);
      lm->ack = is_root ? ack : EndAck::Auto;
      if (has_grace && lm->state == LeaseState::Held) {
        lease_set_state(cur, *lm, LeaseState::Quiescing);
        lm->grace_deadline = *grace;
      } else {
        lease_set_state(cur, *lm, LeaseState::Severing);
        lm->grace_deadline.reset();
        lm->step = SeverStep::RevokeTraps;
        lm->sever_cursor = 0;
        advance_lease_sever(hw, cur);
      }
      if (is_root || !parent) return;
      cur = *parent;
    }
  }

  template <HwDevice H>
  void stall_lease(H& hw, SlotIdx<LeaseTag> idx, StallPoint at) noexcept {
    if (auto* l = arenas_.leases.get_idx_mut(idx)) {
      l->step = SeverStep::HardwareStalled;
      l->stall_at = at;
      if (at == StallPoint::TlbFlush) {
        const auto lid = arenas_.leases.gen_id(idx);
        trace_emit(trace_event::kLeaseFlushFailed,
                   arenas_.domains.names(l->owner) ? qstd::Optional<SlotIdx<DomainTag>>{l->owner.idx} : qstd::nullopt,
                   lid ? lid->object_id() : 0u, lid ? lid->object_id() : 0u);
      }
    }
    if (auto lid = arenas_.leases.gen_id(idx)) {
      notify_source_event(hw, WaitSource{WaitSourceLease{*lid}}, EventBits::revoked());
    }
  }

  bool all_children_ended(SlotIdx<LeaseTag> idx) const noexcept {
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto c = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      const auto* cl = arenas_.leases.get_idx(c);
      if (cl != nullptr && cl->parent == idx && cl->state != LeaseState::Ended) return false;
    }
    return true;
  }

  // Swift `releaseAllStreamLoans`: once the stream's context is blocked and synced, every loan on
  // it (whatever its state) is unmapped, unpinned and freed.
  template <HwDevice H>
  void free_all_stream_loans(H& hw, SlotIdx<StreamTag> sidx) noexcept {
    auto sid = arenas_.streams.gen_id(sidx);
    const auto* sr = arenas_.streams.get_idx(sidx);
    if (sr == nullptr) return;
    const SlotIdx<DeviceCtxTag> ctx = sr->device_ctx;
    for (usize i = 0; i < arenas_.loans.high_water(); ++i) {
      auto lidx = *SlotIdx<LoanTag>::from_raw(static_cast<u32>(i));
      auto* ln = arenas_.loans.get_idx_mut(lidx);
      if (ln == nullptr || ln->stream.idx != sidx || (sid && ln->stream != *sid)) continue;
      for (u32 p = 0; p < ln->pages.raw(); ++p) hw.io_unmap(ctx, IoPage{ln->iova_page.raw + p});
      if (ln->state == LoanState::Quarantining || ln->state == LoanState::Draining) {
        if (draining_loans_ > 0) --draining_loans_;
      } else if (ln->state == LoanState::Quarantined) {
        if (failed_loans_ > 0) --failed_loans_;
      }
      ln->pending_sync.reset();
      ln->sync_failed = false;
      ln->state = LoanState::Active;
      finish_detach_loan(hw, lidx);
      if (!arenas_.streams.get_idx(sidx)) return;
    }
  }

  // Swift `advanceLeaseSever`: the ordered fail-closed sever, at most 32 steps per call. It waits
  // (returns) on a pending flush or sync, and stalls (`HardwareStalled`, `revoked` event) on a
  // failed one. Objects released here do not refund the ending lease's quota (Swift).
  template <HwDevice H>
  void advance_lease_sever(H& hw, SlotIdx<LeaseTag> idx) noexcept {
    for (u32 n = 0; n < kSeverStepsPerAdvance; ++n) {
      auto* l = arenas_.leases.get_idx_mut(idx);
      if (l == nullptr || l->state != LeaseState::Severing) return;
      switch (l->step) {
        case SeverStep::RevokeTraps: {
          for (usize i = 0; i < arenas_.traps.high_water(); ++i) {
            auto t = *SlotIdx<TrapTag>::from_raw(static_cast<u32>(i));
            if (const auto* tr = arenas_.traps.get_idx(t); tr != nullptr && tr->lease == idx) {
              arenas_.traps.release(t);
            }
          }
          l = arenas_.leases.get_idx_mut(idx);
          l->step = SeverStep::BlockStreams;
          l->sever_cursor = 0;
          break;
        }
        case SeverStep::BlockStreams: {
          qstd::Optional<SlotIdx<StreamTag>> next{};
          for (usize i = l->sever_cursor; i < arenas_.streams.high_water() && !next; ++i) {
            auto si = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
            if (const auto* sr = arenas_.streams.get_idx(si);
                sr != nullptr && sr->lease == idx && !sr->severing) {
              next = si;
            }
          }
          if (!next) {
            l->step = SeverStep::RevokeParts;
            l->sever_cursor = 0;
            break;
          }
          l->sever_cursor = next->raw() + 1u;
          auto* sr = arenas_.streams.get_idx_mut(*next);
          // A stream already destroyed by its last close (C++ CA6) still holds loans: block it
          // again and wait on a fresh token, so the drain never frees them unconfirmed.
          const bool already_revoked = sr->revoked;
          if (sr->smmu == 0u) hw.function_control(sr->rid, FunctionMode::Decode);
          const IoSyncToken tok = hw.io_block(sr->device_ctx);
          sr = arenas_.streams.get_idx_mut(*next);
          sr->severing = true;
          sr->sever_sync = tok;
          if (!already_revoked) {
            if (auto sid = arenas_.streams.gen_id(*next)) {
              notify_source_event(hw, WaitSource{WaitSourceStream{*sid}}, EventBits::revoked());
            }
            arenas_.streams.revoke_handles(*next);
          }
          break;
        }
        case SeverStep::RevokeParts: {
          for (usize i = 0; i < arenas_.parts.high_water(); ++i) {
            auto pi = *SlotIdx<PartTag>::from_raw(static_cast<u32>(i));
            if (const auto* pr = arenas_.parts.get_idx(pi); pr != nullptr && pr->lease == idx) {
              arenas_.parts.release(pi);
            }
          }
          l = arenas_.leases.get_idx_mut(idx);
          l->step = SeverStep::UnmapWindows;
          l->sever_cursor = 0;
          break;
        }
        case SeverStep::UnmapWindows: {
          qstd::Optional<SlotIdx<WindowTag>> next{};
          for (usize i = l->sever_cursor; i < arenas_.windows.high_water() && !next; ++i) {
            auto wi = *SlotIdx<WindowTag>::from_raw(static_cast<u32>(i));
            if (const auto* wr = arenas_.windows.get_idx(wi); wr != nullptr && wr->lease == idx) next = wi;
          }
          if (!next) {
            l->step = SeverStep::FlushTlb;
            break;
          }
          l->sever_cursor = next->raw() + 1u;
          const qstd::Optional<u64> ep = unmap_window_mappings(hw, *next);
          l = arenas_.leases.get_idx_mut(idx);
          if (ep && (!l->pending_flush || *ep > *l->pending_flush)) l->pending_flush = *ep;
          arenas_.windows.revoke_handles(*next);
          break;
        }
        case SeverStep::FlushTlb: {
          if (l->pending_flush) {
            const SyncStatus fs = hw.flush_status(FlushEpoch{*l->pending_flush});
            if (fs == SyncStatus::Pending) return;
            if (fs == SyncStatus::Failed) { stall_lease(hw, idx, StallPoint::TlbFlush); return; }
            l->pending_flush.reset();
          }
          l->step = SeverStep::MaskAndDrainLines;
          l->sever_cursor = 0;
          break;
        }
        case SeverStep::MaskAndDrainLines: {
          qstd::Optional<SlotIdx<LineTag>> next{};
          for (usize i = l->sever_cursor; i < arenas_.lines.high_water() && !next; ++i) {
            auto li = *SlotIdx<LineTag>::from_raw(static_cast<u32>(i));
            if (const auto* lr = arenas_.lines.get_idx(li); lr != nullptr && lr->lease == idx) next = li;
          }
          if (!next) {
            l->step = SeverStep::FunctionOff;
            break;
          }
          hw.line_mask(*next);
          const IoSyncToken tok = hw.line_unroute(*next);
          const SyncStatus ss = hw.sync_status(tok);
          if (ss == SyncStatus::Pending) return;
          if (ss == SyncStatus::Failed) { stall_lease(hw, idx, StallPoint::LineDrain); return; }
          if (auto lid = arenas_.lines.gen_id(*next)) {
            notify_source_event(hw, WaitSource{WaitSourceLine{*lid}}, EventBits::revoked());
          }
          if (auto* lr = arenas_.lines.get_idx_mut(*next)) lr->masked = true;
          arenas_.lines.revoke_handles(*next);
          l = arenas_.leases.get_idx_mut(idx);
          l->sever_cursor = next->raw() + 1u;
          break;
        }
        case SeverStep::FunctionOff: {
          if (l->rid_range) hw.function_control(Rid{l->rid_range->lo}, FunctionMode::Off);
          l = arenas_.leases.get_idx_mut(idx);
          l->step = SeverStep::DrainStreams;
          break;
        }
        case SeverStep::DrainStreams: {
          bool pending = false;
          for (usize i = 0; i < arenas_.streams.high_water(); ++i) {
            auto si = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
            auto* sr = arenas_.streams.get_idx_mut(si);
            if (sr == nullptr || sr->lease != idx || !sr->sever_sync) continue;
            const SyncStatus ss = hw.sync_status(*sr->sever_sync);
            if (ss == SyncStatus::Done) {
              sr->sever_sync.reset();
            } else if (ss == SyncStatus::Pending) {
              pending = true;
            } else {
              stall_lease(hw, idx, StallPoint::StreamDrain);
              return;
            }
          }
          if (pending || !all_children_ended(idx)) return;
          for (usize i = 0; i < arenas_.streams.high_water(); ++i) {
            auto si = *SlotIdx<StreamTag>::from_raw(static_cast<u32>(i));
            const auto* sr = arenas_.streams.get_idx(si);
            if (sr == nullptr || sr->lease != idx) continue;
            free_all_stream_loans(hw, si);
            if (arenas_.streams.get_idx(si)) arenas_.streams.release(si);
          }
          for (usize i = 0; i < arenas_.windows.high_water(); ++i) {
            auto wi = *SlotIdx<WindowTag>::from_raw(static_cast<u32>(i));
            if (const auto* wr = arenas_.windows.get_idx(wi); wr != nullptr && wr->lease == idx) {
              arenas_.windows.release(wi);
            }
          }
          for (usize i = 0; i < arenas_.lines.high_water(); ++i) {
            auto li = *SlotIdx<LineTag>::from_raw(static_cast<u32>(i));
            if (const auto* lr = arenas_.lines.get_idx(li); lr != nullptr && lr->lease == idx) {
              arenas_.lines.release(li);
            }
          }
          l = arenas_.leases.get_idx_mut(idx);
          lease_set_state(idx, *l, LeaseState::Clear);
          const EndAck ack = l->ack;
          if (auto lid = arenas_.leases.gen_id(idx)) {
            notify_source_event(hw, WaitSource{WaitSourceLease{*lid}}, EventBits::lease_clear());
          }
          if (ack == EndAck::Auto) finish_lease_ended(hw, idx);
          return;
        }
        case SeverStep::HardwareStalled:
          return;
      }
    }
  }

  // Swift `finishLeaseEnded`: Ended; the parent gets the child's MSI budget and quota + 1 back,
  // and a parent waiting in its sever moves on.
  template <HwDevice H>
  void finish_lease_ended(H& hw, SlotIdx<LeaseTag> idx) noexcept {
    auto* l = arenas_.leases.get_idx_mut(idx);
    if (l == nullptr) return;
    lease_set_state(idx, *l, LeaseState::Ended);
    const auto parent = l->parent;
    const u16 msi = l->msi_budget;
    const u32 charge = l->object_quota + 1u;
    const bool charged = !l->claimed_part.has_value();  // a claimed part's lease charged nothing
    if (parent) {
      if (auto* p = arenas_.leases.get_idx_mut(*parent)) {
        if (charged) {
          p->msi_used = (p->msi_used > msi) ? static_cast<u16>(p->msi_used - msi) : u16{0};
          p->objects_used = (p->objects_used >= charge) ? (p->objects_used - charge) : 0u;
        }
        if (p->state == LeaseState::Severing && p->step != SeverStep::HardwareStalled) {
          advance_lease_sever(hw, *parent);
        }
      }
    }
    try_release_lease(hw, idx);
  }

  // Swift `tryReleaseLease`: an Ended lease with no handles and no children is freed, and so in
  // turn may its parent be.
  template <HwDevice H>
  void try_release_lease(H& hw, SlotIdx<LeaseTag> start) noexcept {
    qstd::Optional<SlotIdx<LeaseTag>> cur = start;
    while (cur) {
      const auto* l = arenas_.leases.get_idx(*cur);
      if (l == nullptr || l->state != LeaseState::Ended || l->total_handles > 0 || l->children > 0) return;
      const auto parent = l->parent;
      const auto claimed_part = l->claimed_part;
      if (auto lid = arenas_.leases.gen_id(*cur)) {
        notify_source_dead(hw, WaitSource{WaitSourceLease{*lid}});
      }
      if (claimed_part) {
        if (auto* pm = arenas_.parts.named_mut(*claimed_part)) {
          pm->state = PartState::Spent;
          pm->child.reset();
        }
      }
      arenas_.leases.release(*cur);
      if (parent) {
        if (auto* p = arenas_.leases.get_idx_mut(*parent); p && p->children > 0) --p->children;
      }
      cur = parent;
    }
  }

  // Swift `onLeaseHandleClosed` (the counts already dropped): the last holder of a held or
  // quiescing lease ends it; the last manager ends a minted lease, or else hands the finish to
  // the kernel (`ack` Auto), finishing a Clear lease at once.
  template <HwDevice H>
  void on_lease_handle_closed(H& hw, GenId<LeaseTag> lid, LeaseRights rights) noexcept {
    const auto* l = arenas_.leases.named_mut(lid);
    if (l == nullptr) return;
    bool end_now = false;
    bool set_auto = false;
    if (rights.contains(LeaseRight::Hold) && l->holder_handles == 0 &&
        (l->state == LeaseState::Held || l->state == LeaseState::Quiescing)) {
      end_now = true;
    }
    if (rights.contains(LeaseRight::Manage) && l->manager_handles == 0) {
      if (l->state == LeaseState::Minted) end_now = true;
      else set_auto = true;
    }
    if (set_auto) {
      auto* lm = arenas_.leases.named_mut(lid);
      if (lm->state == LeaseState::Quiescing || lm->state == LeaseState::Severing ||
          lm->state == LeaseState::Clear) {
        lm->ack = EndAck::Auto;
      }
      if (lm->state == LeaseState::Clear) finish_lease_ended(hw, lid.idx);
    }
    if (end_now && arenas_.leases.names(lid)) begin_lease_end(hw, lid.idx, qstd::nullopt, EndAck::Auto);
    if (arenas_.leases.names(lid)) try_release_lease(hw, lid.idx);
  }

  u32 quiescing_in_subtree(SlotIdx<LeaseTag> root) const noexcept {
    u32 n = 0;
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto c = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      const auto* cl = arenas_.leases.get_idx(c);
      if (cl != nullptr && cl->state == LeaseState::Quiescing && lease_is_descendant_of(c, root)) ++n;
    }
    return n;
  }

  // Swift `advanceSeveringLeases` (timer entries).
  template <HwDevice H>
  void advance_severing_leases(H& hw) noexcept {
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto c = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      const auto* cl = arenas_.leases.get_idx(c);
      if (cl != nullptr && cl->state == LeaseState::Severing && cl->step != SeverStep::HardwareStalled) {
        advance_lease_sever(hw, c);
      }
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
    if (const auto gid = arenas_.lines.gen_id(lidx)) {
      trace_emit(trace_event::kIrqLine, qstd::nullopt, gid->object_id(), gid->object_id());
    }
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

  // Swift `expireQuiescingLeases`: a grace that has run out starts the sever (the ack is kept).
  template <HwDevice H>
  void expire_lease_grace_deadlines(H& hw) noexcept {
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto lidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      auto* lr = arenas_.leases.get_idx_mut(lidx);
      if (lr == nullptr || lr->state != LeaseState::Quiescing || !lr->grace_deadline ||
          *lr->grace_deadline > now_) {
        continue;
      }
      lease_set_state(lidx, *lr, LeaseState::Severing);
      lr->grace_deadline.reset();
      lr->step = SeverStep::RevokeTraps;
      lr->sever_cursor = 0;
      advance_lease_sever(hw, lidx);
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
              if (d == nullptr || policy_denies(dom.idx, d->policy.hardware_lease, 2u)) {
                err(PolicyError::Denied); return;
              }
              auto pres = resolve_lease(dom.idx, r.parent, LeaseRights(LeaseRight::MintChild));
              if (!pres) { err(pres.error()); return; }
              auto p_res = arenas_.leases.get(pres->id);
              if (!p_res) { err(CapError::Revoked); return; }
              const LeaseRecord parent = **p_res;
              if (parent.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }

              // Swift `decodeLeaseSpec`: the whole spec is decoded before any containment check.
              qstd::Array<u8, LeaseSpecWire::kSize> sbuf{};
              if (!hw.read_user(dom.idx, r.spec, sbuf)) {
                err(ValidationError::InvalidRange); return;
              }
              const LeaseSpecWire sw = LeaseSpecWire::from_bytes(sbuf);
              // C++ extension: flag 5 says `reserved` holds a stream-ID range (lo, hi << 16) on the
              // platform SMMU named by flag bits 8..15.
              const bool has_sid = (sw.flags & LeaseSpecWire::kFlagHasSid) != 0u;
              const u8 sid_smmu = static_cast<u8>(sw.flags >> LeaseSpecWire::kSmmuShift);
              const u32 known = 0x1Fu | (has_sid ? LeaseSpecWire::kFlagHasSid | LeaseSpecWire::kSmmuMask : 0u);
              if ((sw.flags & ~known) != 0u || (has_sid ? sid_smmu == 0u || sid_smmu == kAnySmmu : sw.reserved != 0u)) {
                err(ValidationError::InvalidFlags); return;
              }
              LeaseRecord child{
                  .parent = pres->id.idx,
                  .owner = dom,
                  .state = LeaseState::Minted,
                  .object_quota = sw.object_quota,
              };
              const u64 gran = granule_bytes(config_.granule);
              for (usize i = 0; i < 4; ++i) {
                if (sw.mmio_len[i] == 0) {
                  if (sw.mmio_base[i] != 0) { err(ValidationError::InvalidFlags); return; }
                  continue;
                }
                if ((sw.mmio_base[i] & (gran - 1u)) != 0u || (sw.mmio_len[i] & (gran - 1u)) != 0u) {
                  err(ValidationError::UnalignedAddress); return;
                }
                auto pr = PhysRange::create(PhysAddr{sw.mmio_base[i]}, sw.mmio_len[i]);
                if (!pr) { err(ValidationError::InvalidRange); return; }
                child.mmio_ranges[i] = *pr;
                if (overlaps_read_only(parent, *pr)) {
                  child.mmio_ro = static_cast<u8>(child.mmio_ro | (1u << i));
                }
              }
              if ((sw.flags & LeaseSpecWire::kFlagHasRid) != 0u) {
                if (sw.rid_lo > sw.rid_hi) { err(ValidationError::InvalidRange); return; }
                child.rid_range = RidRange{sw.rid_lo, sw.rid_hi};
              }
              if (has_sid) {
                const u16 lo = static_cast<u16>(sw.reserved);
                const u16 hi = static_cast<u16>(sw.reserved >> 16u);
                if (lo > hi) { err(ValidationError::InvalidRange); return; }
                child.sid_range = SidRange{sid_smmu, lo, hi};
              }
              if ((sw.flags & LeaseSpecWire::kFlagHasBus) != 0u) {
                if (sw.bus_lo > sw.bus_hi) { err(ValidationError::InvalidRange); return; }
                child.bus_range = BusRange{sw.bus_lo, sw.bus_hi};
              }
              const u32 pflags[2] = {LeaseSpecWire::kFlagHasPort0, LeaseSpecWire::kFlagHasPort1};
              const u16 plo[2] = {sw.port0_lo, sw.port1_lo};
              const u16 phi[2] = {sw.port0_hi, sw.port1_hi};
              for (usize i = 0; i < 2; ++i) {
                if ((sw.flags & pflags[i]) == 0u) continue;
                if (plo[i] > phi[i]) { err(ValidationError::InvalidRange); return; }
                child.port_ranges[i] = PortRange{plo[i], phi[i]};
              }
              if ((sw.flags & LeaseSpecWire::kFlagHasWire) != 0u) {
                if (sw.wire_lo > sw.wire_hi) { err(ValidationError::InvalidRange); return; }
                child.wire_range = WireRange{sw.wire_lo, sw.wire_hi};
              }
              child.msi_budget = sw.msi_budget;

              // Swift `containedIn`: one predicate, INVALID.
              if (!lease_spec_contained_in(child, parent)) { err(ValidationError::InvalidRange); return; }

              // Overlap with a live (non-Ended) sibling comes before the budgets (Swift).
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

              // The parent's MSI budget, then quota + 1 objects from the parent lease (L3: the
              // caller's domain is not charged).
              if (u32{parent.msi_used} + u32{sw.msi_budget} > u32{parent.msi_budget}) {
                err(ResourceError::BudgetExceeded); return;
              }
              const u64 obj_charge = u64{sw.object_quota} + 1u;
              if (u64{parent.objects_used} + obj_charge > u64{parent.object_quota}) {
                err(ResourceError::BudgetExceeded); return;
              }
              constexpr u16 kGrantableMask =
                  LeaseRights(LeaseRight::MintChild).bits | LeaseRights(LeaseRight::MintPart).bits |
                  LeaseRights(LeaseRight::Mmio).bits | LeaseRights(LeaseRight::Irq).bits |
                  LeaseRights(LeaseRight::Dma).bits | LeaseRights(LeaseRight::Trap).bits;
              child.grantable = LeaseRights(static_cast<u16>(pres->rights.bits & kGrantableMask));

              auto lid = arenas_.leases.alloc(child);
              if (!lid) { err(lid.error()); return; }
              const LeaseRights mgr_rights = LeaseRights(LeaseRight::Copy) |
                                             LeaseRights(LeaseRight::Manage) |
                                             LeaseRights(LeaseRight::Watch);
              auto h = cap_insert(dom.idx, LeaseCap{*lid, mgr_rights});
              if (!h) {  // C++ rollback (Swift leaves the child linked and charged)
                arenas_.leases.release(lid->idx);
                err(h.error());
                return;
              }
              if (auto* pm = arenas_.leases.get_idx_mut(pres->id.idx)) {
                ++pm->children;
                pm->msi_used = static_cast<u16>(pm->msi_used + sw.msi_budget);
                pm->objects_used += static_cast<u32>(obj_charge);
              }
              ok(h->raw());
            },

            // C++ extension: a lease past the spec's four MMIO ranges. It widens the child, so it
            // takes the authority that minted it, and only before LEASE_GRANT.
            [&](const req::LeaseAddRange& r) noexcept {
              const auto* d = arenas_.domains.get_idx(dom.idx);
              if (d == nullptr || policy_denies(dom.idx, d->policy.hardware_lease, 2u)) {
                err(PolicyError::Denied); return;
              }
              auto pres = resolve_lease(dom.idx, r.parent, LeaseRights(LeaseRight::MintChild));
              if (!pres) { err(pres.error()); return; }
              auto cres = resolve_lease(dom.idx, r.child, LeaseRights(LeaseRight::Manage));
              if (!cres) { err(cres.error()); return; }
              const auto* parent = arenas_.leases.get_idx(pres->id.idx);
              auto* child = arenas_.leases.get_idx_mut(cres->id.idx);
              if (parent == nullptr || child == nullptr) { err(CapError::Revoked); return; }
              if (child->parent != pres->id.idx) { err(ValidationError::InvalidRange); return; }
              if (parent->state != LeaseState::Held || child->state != LeaseState::Minted) {
                err(StateError::LeaseEnding); return;
              }
              const u64 gran = granule_bytes(config_.granule);
              if ((r.base.raw & (gran - 1u)) != 0u || (r.len & (gran - 1u)) != 0u) {
                err(ValidationError::UnalignedAddress); return;
              }
              auto pr = PhysRange::create(r.base, r.len);
              if (!pr) { err(ValidationError::InvalidRange); return; }
              LeaseRecord added{.owner = dom};
              added.mmio_ranges[0] = *pr;
              if (!lease_spec_contained_in(added, *parent)) { err(ValidationError::InvalidRange); return; }
              if (leases_overlap(added, *child)) { err(ValidationError::Conflict); return; }
              for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
                auto sidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
                const auto* sib = arenas_.leases.get_idx(sidx);
                if (sib == nullptr || sidx == cres->id.idx || sib->parent != pres->id.idx ||
                    sib->state == LeaseState::Ended) {
                  continue;
                }
                if (leases_overlap(added, *sib)) { err(ValidationError::Conflict); return; }
              }
              for (usize i = 0; i < kLeaseMmioRanges; ++i) {
                if (child->mmio_ranges[i]) continue;
                child->mmio_ranges[i] = *pr;
                if (overlaps_read_only(*parent, *pr)) {
                  child->mmio_ro = static_cast<u8>(child->mmio_ro | (1u << i));
                }
                ok(i);
                return;
              }
              err(ResourceError::BudgetExceeded);
            },

            [&](const req::LeaseGrant& r) noexcept {
              // Swift `sysLeaseGrant`: once, while minted; the holder gets copy|hold|watch plus the
              // requested use rights the lease may confer (`grantable`).
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Manage));
              if (!lres) { err(lres.error()); return; }
              if ((r.mask & static_cast<u16>(~LeaseRights::kAllMask)) != 0u) {
                err(ValidationError::InvalidFlags); return;
              }
              auto* lm = arenas_.leases.get_idx_mut(lres->id.idx);
              if (lm == nullptr) { err(CapError::Revoked); return; }
              if (lm->state != LeaseState::Minted) { err(StateError::LeaseEnding); return; }
              lease_set_state(lres->id.idx, *lm, LeaseState::Held);
              const LeaseRights granted = LeaseRights(LeaseRight::Copy) | LeaseRights(LeaseRight::Hold) |
                                          LeaseRights(LeaseRight::Watch) |
                                          LeaseRights(static_cast<u16>(lm->grantable.bits & r.mask));
              auto h = cap_insert(dom.idx, LeaseCap{lres->id, granted});
              if (!h) {  // C++ rollback (Swift leaves the lease held)
                if (auto* l2 = arenas_.leases.get_idx_mut(lres->id.idx)) lease_set_state(lres->id.idx, *l2, LeaseState::Minted);
                err(h.error()); return;
              }
              ok(h->raw());
            },

            [&](const req::LeaseEnd& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Manage));
              if (!lres) { err(lres.error()); return; }
              begin_lease_end(hw, lres->id.idx, r.grace, EndAck::Manager);
              ok();
            },

            [&](const req::LeaseRelease& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::Hold));
              if (!lres) { err(lres.error()); return; }
              begin_lease_end(hw, lres->id.idx, qstd::nullopt, EndAck::Auto);
              ok();
            },

            // Swift `sysLeaseDone`: a holder ends a quiescing lease's grace early; a manager
            // finishes a Clear one.
            [&](const req::LeaseDone& r) noexcept {
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights::empty());
              if (!lres) { err(lres.error()); return; }
              auto* lr = arenas_.leases.get_idx_mut(lres->id.idx);
              if (lr == nullptr) { err(CapError::Revoked); return; }
              if (lr->state == LeaseState::Quiescing) {
                if (!lres->rights.contains(LeaseRight::Hold)) { err(CapError::InsufficientRights); return; }
                lease_set_state(lres->id.idx, *lr, LeaseState::Severing);
                lr->grace_deadline.reset();
                lr->step = SeverStep::RevokeTraps;
                lr->sever_cursor = 0;
                advance_lease_sever(hw, lres->id.idx);
              } else if (lr->state == LeaseState::Clear) {
                if (!lres->rights.contains(LeaseRight::Manage)) { err(CapError::InsufficientRights); return; }
                finish_lease_ended(hw, lres->id.idx);
              } else {
                err(StateError::LeaseEnding); return;
              }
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
                        switch (lr.state) {
                          case LeaseState::Quiescing:
                            ok(3u, lr.grace_deadline ? lr.grace_deadline->ns : 0u,
                               quiescing_in_subtree(lres->id.idx));
                            break;
                          case LeaseState::Severing:
                            ok(lr.step == SeverStep::HardwareStalled ? (4u | (1u << 8)) : 4u);  // STUCK bit 8
                            break;
                          case LeaseState::Minted:
                          case LeaseState::Held:
                          case LeaseState::Clear:
                          case LeaseState::Ended:
                            ok(static_cast<u64>(lr.state));
                            break;
                        }
                      },
                      // Swift layouts: an absent field answers (0, 0, 0); a present range sets r2 = 1.
                      [&](const LeaseQueryMmioRange& q) noexcept {
                        if (q.index >= kLeaseMmioRanges) { err(ValidationError::InvalidRange); return; }
                        if (!lr.mmio_ranges[q.index]) { ok(); return; }
                        ok(lr.mmio_ranges[q.index]->base.raw, lr.mmio_ranges[q.index]->len());
                      },
                      [&](const LeaseQueryRidRange&) noexcept {
                        if (!lr.rid_range) { ok(); return; }
                        ok(lr.rid_range->lo, lr.rid_range->hi, 1u);
                      },
                      [&](const LeaseQuerySidRange&) noexcept {
                        if (!lr.sid_range) { ok(); return; }
                        ok(lr.sid_range->lo, lr.sid_range->hi, 1u | (u32{lr.sid_range->smmu} << 8u));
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
                        ok(lr.holder_handles, lr.manager_handles);  // Swift (holder, manager, 0)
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
              // Swift `sysPartMint`: MintPart on a Held lease whose RID range holds `rid`
              // (`INVALID`), one object of the lease's quota. No MSI or duplicate-RID check.
              const auto* dom_rec = arenas_.domains.get_idx(dom.idx);
              if (dom_rec == nullptr || policy_denies(dom.idx, dom_rec->policy.hardware_lease, 2u)) {
                err(PolicyError::Denied); return;
              }
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::MintPart));
              if (!lres) { err(lres.error()); return; }
              auto l_ptr = arenas_.leases.get(lres->id);
              if (!l_ptr) { err(CapError::Revoked); return; }
              const LeaseRecord& lr = **l_ptr;
              if (lr.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
              if (!lr.rid_range || !lr.rid_range->contains(r.rid.raw)) {
                err(ValidationError::InvalidRange); return;
              }
              if (lr.objects_used >= lr.object_quota) {
                err(ResourceError::BudgetExceeded); return;
              }
              auto pid = arenas_.parts.alloc(PartRecord{
                  .lease = lres->id.idx,
                  .rid = r.rid,
                  .bars = r.bars,
                  .msi_lines = r.msi_lines,
                  .state = PartState::Offered,
                  .child = qstd::nullopt,
                  .seq = part_seq_,
              });
              if (!pid) { err(pid.error()); return; }
              auto h = cap_insert(dom.idx, PartCap{*pid, PartRights::all()});
              if (!h) {
                arenas_.parts.release(pid->idx);
                err(h.error());
                return;
              }
              ++part_seq_;
              if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) {
                ++lm->objects_used;
              }
              ok(h->raw(), r.rid.raw);
            },

            [&](const req::PartClaim& r) noexcept {
              // Swift `sysPartClaim`: the claim becomes a child lease of the part's lease (the
              // part's RID, its MSI lines as budget, quota 8), held by the caller. The part handle
              // is consumed and the function set to `Decode`.
              const auto* dom_rec = arenas_.domains.get_idx(dom.idx);
              if (dom_rec == nullptr || policy_denies(dom.idx, dom_rec->policy.hardware_lease, 2u)) {
                err(PolicyError::Denied); return;
              }
              auto pres = resolve_part(dom.idx, r.part, PartRights(PartRight::Claim));
              if (!pres) { err(pres.error()); return; }
              const auto* pr = arenas_.parts.get_idx(pres->id.idx);
              if (pr == nullptr) { err(CapError::Revoked); return; }
              if (pr->state != PartState::Offered) { err(StateError::LeaseEnding); return; }
              const PartRecord part = *pr;
              const auto* parent = arenas_.leases.get_idx(part.lease);
              if (parent == nullptr) { err(CapError::Revoked); return; }
              if (parent->state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
              const LeaseRights grant_mask =
                  LeaseRights(LeaseRight::Mmio) | LeaseRights(LeaseRight::Irq) | LeaseRights(LeaseRight::Dma);
              const LeaseRights grantable = LeaseRights(static_cast<u16>(parent->grantable.bits & grant_mask.bits));
              LeaseRecord child{
                  .parent = part.lease,
                  .owner = dom,
                  .state = LeaseState::Held,
              };
              child.rid_range = RidRange{part.rid.raw, part.rid.raw};
              child.msi_budget = part.msi_lines;
              child.object_quota = 8u;
              child.grantable = grantable;
              child.claimed_part = pres->id;
              auto cid = arenas_.leases.alloc(child);
              if (!cid) { err(cid.error()); return; }
              if (auto* pl = arenas_.leases.get_idx_mut(part.lease)) ++pl->children;
              if (auto* pm = arenas_.parts.get_idx_mut(pres->id.idx)) {
                pm->state = PartState::Claimed;
                pm->child = cid->idx;
              }
              (void)cap_take(dom.idx, r.part);
              const LeaseRights hold_rights = LeaseRights(LeaseRight::Copy) | LeaseRights(LeaseRight::Hold) |
                                              LeaseRights(LeaseRight::Watch) | grantable;
              // The take just freed a slot, so this fails only if that slot's generation retired.
              // Undo the child then (the part stays offered; its handle is already gone).
              auto h = cap_insert(dom.idx, LeaseCap{*cid, hold_rights});
              if (!h) {
                if (auto* pl = arenas_.leases.get_idx_mut(part.lease); pl && pl->children > 0) --pl->children;
                if (auto* pm = arenas_.parts.get_idx_mut(pres->id.idx)) {
                  pm->state = PartState::Offered;
                  pm->child.reset();
                }
                arenas_.leases.release(cid->idx);
                err(h.error()); return;
              }
              hw.function_control(part.rid, FunctionMode::Decode);
              ok(h->raw());
            },

            [&](const req::PartRevoke& r) noexcept {
              // Swift `sysPartRevoke`: the lease's most recent part with this RID (`INVALID` if
              // none). A claimed part's child lease ends with the kernel's ack; the part's handles
              // are revoked. The part itself stays until its lease's sever.
              auto lres = resolve_lease(dom.idx, r.lease, LeaseRights(LeaseRight::MintPart));
              if (!lres) { err(lres.error()); return; }
              if (!arenas_.leases.get(lres->id)) { err(CapError::Revoked); return; }
              qstd::Optional<SlotIdx<PartTag>> found{};
              u64 best = 0;
              for (usize i = 0; i < arenas_.parts.high_water(); ++i) {
                auto pidx = *SlotIdx<PartTag>::from_raw(static_cast<u32>(i));
                const auto* pr = arenas_.parts.get_idx(pidx);
                if (pr == nullptr || pr->lease != lres->id.idx || pr->rid != r.rid) continue;
                if (!found || pr->seq > best) {
                  found = pidx;
                  best = pr->seq;
                }
              }
              if (!found) { err(ValidationError::InvalidRange); return; }
              const auto* pr = arenas_.parts.get_idx(*found);
              if (pr->state == PartState::Claimed && pr->child) {
                begin_lease_end(hw, *pr->child, qstd::nullopt, EndAck::Auto);
              }
              arenas_.parts.revoke_handles(*found);
              ok();
            },

            [&](const req::HwMintReq& r) noexcept {
              const auto* dom_rec = arenas_.domains.get_idx(dom.idx);
              if (dom_rec == nullptr || policy_denies(dom.idx, dom_rec->policy.hardware_lease, 2u)) {
                err(PolicyError::Denied); return;
              }
              const u64 gran = granule_bytes(config_.granule);
              // `smmu` 0: `rid` is a PCI requester ID; else a stream ID on that platform SMMU.
              auto mint_stream = [&](u8 smmu, Rid rid) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Dma));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
                        const IoCaps caps = hw.io_caps();
                        if (!caps.confines || (smmu != 0u && (smmu == kAnySmmu || smmu > caps.platform_smmus))) {
                          err(ValidationError::Unsupported); return;
                        }
                        if (smmu == 0u ? !(lr.rid_range && lr.rid_range->contains(rid.raw))
                                      : !(lr.sid_range && lr.sid_range->covers(smmu, rid.raw))) {
                          err(ValidationError::InvalidRange); return;
                        }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        auto sid = arenas_.streams.alloc(StreamRecord{
                            .lease = lres->id.idx, .owner = dom, .rid = rid, .smmu = smmu,
                            .device_ctx = *SlotIdx<DeviceCtxTag>::from_raw(0),
                            .quarantined = false, .fault_count = 0,
                            .last_fault_reason = 0, .last_fault_iova = 0,
                            .dma_loans = 0, .handle_refs = 0,
                        });
                        if (!sid) { err(sid.error()); return; }
                        const auto dctx = *SlotIdx<DeviceCtxTag>::from_raw(sid->idx.raw());
                        if (auto* sr = arenas_.streams.get_idx_mut(sid->idx)) sr->device_ctx = dctx;
                        // Insert, then bind (Swift): every fallible step precedes the hardware,
                        // which has no synchronous unbind to undo with.
                        auto h = cap_insert(dom.idx, StreamCap{*sid, StreamRights::all()});
                        if (!h) {
                          arenas_.streams.release(sid->idx);
                          err(h.error()); return;
                        }
                        if (auto b = bind_stream(hw, dctx, smmu, rid); !b) {
                          (void)cap_take(dom.idx, *h);
                          arenas_.streams.release(sid->idx);
                          err(b.error()); return;
                        }
                        if (smmu == 0u) hw.function_control(rid, FunctionMode::DecodeAndMaster);  // bus mastering on
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) ++lm->objects_used;
                        ok(h->raw(), caps.iova_bits, gran);
                      
              };
              qstd::visit(
                  qstd::Overloaded{
                      [&](const HwMintWindow& w) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Mmio));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
                        if ((w.range.base.raw & (gran - 1u)) != 0u || (w.range.len() & (gran - 1u)) != 0u) {
                          err(ValidationError::UnalignedAddress); return;
                        }
                        bool covered = false;
                        for (usize i = 0; i < kLeaseMmioRanges; ++i) {
                          if (lr.mmio_ranges[i] && lr.mmio_ranges[i]->contains(w.range)) {
                            covered = true; break;
                          }
                        }
                        if (!covered) { err(ValidationError::InvalidRange); return; }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        auto wid = arenas_.windows.alloc(WindowRecord{
                            .lease = lres->id.idx, .owner = dom, .range = w.range,
                            .map_refs = 0, .handle_refs = 0,
                        });
                        if (!wid) { err(wid.error()); return; }
                        const WindowRights wrights = overlaps_read_only(lr, w.range)
                                                         ? WindowRights::all().without(WindowRight::MapRw)
                                                         : WindowRights::all();
                        auto h = cap_insert(dom.idx, WindowCap{*wid, wrights});
                        if (!h) {
                          arenas_.windows.release(wid->idx);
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
                        if (lr.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
                        // Swift order: MSI budget, then the RID, then the object charge.
                        if (lr.msi_used >= lr.msi_budget) { err(ResourceError::BudgetExceeded); return; }
                        if (!lr.rid_range) { err(ValidationError::InvalidRange); return; }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        const Rid rid{lr.rid_range->lo};
                        auto lid = arenas_.lines.alloc(LineRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = LineKind::Msi,
                            .rid = rid, .index = m.index, .trigger = TriggerMode::Edge,
                            .target_cpu = CpuId::boot(), .msi_msg = MsiMessage{PhysAddr{0}, 0},
                            .pending = false, .masked = false, .handle_refs = 0,
                        });
                        if (!lid) { err(lid.error()); return; }
                        auto routed = hw.msi_route(lid->idx, rid, m.index, CpuId::boot());
                        if (!routed) {
                          arenas_.lines.release(lid->idx);
                          err(routed.error()); return;
                        }
                        if (auto* ln = arenas_.lines.get_idx_mut(lid->idx)) ln->msi_msg = *routed;
                        auto h = cap_insert(dom.idx, LineCap{*lid, LineRights::all()});
                        if (!h) {
                          (void)hw.line_unroute(lid->idx);
                          arenas_.lines.release(lid->idx);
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
                        if (lr.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
                        if (!lr.wire_range || !lr.wire_range->contains(w.wire)) {
                          err(ValidationError::InvalidRange); return;
                        }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        auto lid = arenas_.lines.alloc(LineRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = LineKind::Wire,
                            .rid = Rid{0}, .index = w.wire, .trigger = w.trigger,
                            .target_cpu = CpuId::boot(), .msi_msg = MsiMessage{PhysAddr{0}, 0},
                            .pending = false, .masked = false, .handle_refs = 0,
                        });
                        if (!lid) { err(lid.error()); return; }
                        if (auto routed = hw.wire_route(lid->idx, w.wire, w.trigger, CpuId::boot()); !routed) {
                          arenas_.lines.release(lid->idx);
                          err(routed.error()); return;
                        }
                        auto h = cap_insert(dom.idx, LineCap{*lid, LineRights::all()});
                        if (!h) {
                          (void)hw.line_unroute(lid->idx);
                          arenas_.lines.release(lid->idx);
                          err(h.error()); return;
                        }
                        if (auto* lm = arenas_.leases.get_idx_mut(lres->id.idx)) ++lm->objects_used;
                        ok(h->raw());
                      },
                      [&](const HwMintStream& s) noexcept { mint_stream(0u, s.rid); },
                      [&](const HwMintPlatformStream& s) noexcept { mint_stream(s.smmu, Rid{s.sid}); },
                      [&](const HwMintConfigTrap&) noexcept {
                        auto lres = resolve_lease(
                            dom.idx, r.lease, LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Trap));
                        if (!lres) { err(lres.error()); return; }
                        auto l_ptr = arenas_.leases.get(lres->id);
                        if (!l_ptr) { err(CapError::Revoked); return; }
                        const LeaseRecord& lr = **l_ptr;
                        if (lr.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
                        if (!lr.bus_range) { err(ValidationError::InvalidRange); return; }  // scoped by bus (Swift)
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        auto tid = arenas_.traps.alloc(TrapRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = TrapKind::Config,
                            .range_lo = lr.bus_range->lo, .range_hi = lr.bus_range->hi,
                            .handle_refs = 0,
                        });
                        if (!tid) { err(tid.error()); return; }
                        auto h = cap_insert(dom.idx, TrapCap{*tid, TrapRights::all()});
                        if (!h) {
                          arenas_.traps.release(tid->idx);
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
                        if (lr.state != LeaseState::Held) { err(StateError::LeaseEnding); return; }
                        if (p.range_index >= 2 || !lr.port_ranges[p.range_index]) {
                          err(ValidationError::InvalidRange); return;
                        }
                        if (lr.objects_used >= lr.object_quota) {
                          err(ResourceError::BudgetExceeded); return;
                        }
                        auto tid = arenas_.traps.alloc(TrapRecord{
                            .lease = lres->id.idx, .owner = dom, .kind = TrapKind::Port,
                            .range_lo = lr.port_ranges[p.range_index]->lo,
                            .range_hi = lr.port_ranges[p.range_index]->hi,
                            .handle_refs = 0,
                        });
                        if (!tid) { err(tid.error()); return; }
                        auto h = cap_insert(dom.idx, TrapCap{*tid, TrapRights::all()});
                        if (!h) {
                          arenas_.traps.release(tid->idx);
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
                              if (ss == SyncStatus::Failed) {
                                // Swift: a failed one is replaced by the fresh invalidation below,
                                // issued in this same release.
                                quarantine_failed_loan(hw, lidx);
                                any_failed = true;
                              } else {
                                unsettled = true;
                              }
                            }
                          } else if (ln->state == LoanState::Quarantined) {
                            any_failed = true;
                          } else if (ln->state == LoanState::Draining) {
                            unsettled = true;
                          }
                        }
                        // Swift `releaseQuarantinedLoans` (bd9095f): a loan whose invalidation
                        // failed (or never ran) is freed only once a fresh invalidation, issued
                        // after every unmap on the stream, completes; one serves the stream. A
                        // pending one is kept and polled on the next release.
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
                        if (auto rb = bind_stream(hw, sr->device_ctx, sr->smmu, sr->rid); !rb) {  // undo any io_block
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
                          // also stay inside the function's 4 KiB config space (Swift bd9095f).
                          const u16 bus = static_cast<u16>(tr.rid.raw >> 8u);
                          if (bus < rec.range_lo || bus > rec.range_hi ||
                              static_cast<u32>(tr.offset) + width_bytes > 4096u) {
                            err(ValidationError::InvalidRange); return;
                          }
                          ok(hw.config_read(tr.rid, tr.offset, tr.width));
                        } else {
                          // Port traps take RID 0; the whole access must be in range (Swift).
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
                  lr == nullptr || lr->state != LeaseState::Held) {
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
              // Break CoW on the attached pages before pinning (Swift). Not undone if a later check
              // fails. The break re-points the user mappings too, so the CPU and the
              // device see the same frame (Swift bd9095f).
              for (u32 i = 0; i < r.pages.raw(); ++i) {
                auto e = mem_get_entry(mres->id.idx, r.page.raw + i);
                if (e && e->cow && !break_cow_page(hw, mres->id.idx, r.page.raw + i)) {
                  err(ResourceError::ArenaExhausted); return;
                }
              }
              // Every page must have a frame before anything is charged or pinned (Swift).
              for (u32 i = 0; i < r.pages.raw(); ++i) {
                if (!mem_get_frame(mres->id.idx, r.page.raw + i)) {
                  err(ResourceError::ArenaExhausted); return;  // Swift: NO_MEMORY
                }
              }
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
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
              // Pin every frame: kernel-only state that `finish_detach_loan` undoes exactly.
              for (u32 i = 0; i < r.pages.raw(); ++i) {
                const auto f = *mem_get_frame(mres->id.idx, r.page.raw + i);
                if (!arenas_.frames.inc_dma_loan(f)) {  // C++: a saturated pin count is refused
                  for (u32 j = 0; j < i; ++j) {
                    arenas_.frames.dec_dma_loan(*mem_get_frame(mres->id.idx, r.page.raw + j), flush_done_fn(hw));
                  }
                  arenas_.loans.release(lid->idx);
                  refund_objects(dom.idx, 1u);
                  err(ResourceError::BudgetExceeded); return;
                }
              }
              if (auto* sm = arenas_.streams.get_idx_mut(sres->id.idx)) ++sm->dma_loans;
              if (auto* mm = arenas_.memories.get_idx_mut(mres->id.idx)) ++mm->dma_loans;

              // Insert before programming the IOMMU, so a full cap table needs no device-side undo.
              auto h = cap_insert(dom.idx, LoanCap{*lid, LoanRights::all()});
              if (!h) {
                finish_detach_loan(hw, lid->idx);
                err(h.error()); return;
              }
              for (u32 p = 0; p < r.pages.raw(); ++p) {
                const auto f = *mem_get_frame(mres->id.idx, r.page.raw + p);
                auto im = hw.io_map(scopy.device_ctx, IoPage{r.iova_page.raw + p}, arenas_.frames.phys_of(f), r.access);
                if (im) continue;
                (void)cap_take(dom.idx, *h);
                for (u32 q = 0; q < p; ++q) hw.io_unmap(scopy.device_ctx, IoPage{r.iova_page.raw + q});
                if (p == 0) {
                  finish_detach_loan(hw, lid->idx);
                  err(im.error()); return;
                }
                // Pages already mapped stay reachable until the invalidation drains. If it already
                // has, free the loan outright; otherwise keep the frames pinned and fence the
                // stream, as `close_loan_token` does, so HW_OP ReleaseQuarantine frees it.
                auto* st = arenas_.streams.get_idx_mut(sres->id.idx);
                if (st != nullptr) {
                  ++st->unmap_epoch;
                  st->pending_release_sync.reset();
                }
                const IoSyncToken tok = hw.io_invalidate(scopy.device_ctx);
                if (hw.sync_status(tok) == SyncStatus::Done || st == nullptr) {
                  finish_detach_loan(hw, lid->idx);
                } else {
                  if (auto* ln = arenas_.loans.get_idx_mut(lid->idx)) {
                    ln->pending_sync = tok;
                    ln->state = LoanState::Quarantining;
                    ++draining_loans_;
                  }
                  st->quarantined = true;
                }
                err(im.error()); return;
              }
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

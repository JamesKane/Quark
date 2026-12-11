// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel_lifecycle;

import quark.std;
import quark.abi;
import :arena;
import :hw;
import :cap;
import :run_queue;
import :records;
import :kernel_state;
import :kernel_mem;
import :kernel_ipc;
import :kernel_hw;

export namespace quark::core {

class KernelLifecycleBase : protected KernelHwBase {
 protected:
  using KernelHwBase::KernelHwBase;

  struct PackedThreadState { u64 state{0}; u64 block{0}; u64 cpu{~u64{0}}; };

  /// `THREAD_INFO(STATE)` words for a live thread record (docs/05 §7.1), also used by `DOMAIN_ENUM`.
  PackedThreadState pack_thread_state(const ThreadRecord& tr) const noexcept {
    const auto* act = tr.lifecycle.get_if<ThreadActive>();
    u64 life = 0, exec = 0, stop = 0, tokens = 0, block = 0;
    u64 cpu = ~u64{0};
    if (act != nullptr) {
      life = 1;
      if (const auto* rn = act->exec.get_if<ExecRunning>()) {
        exec = 1; cpu = rn->cpu.index();
      } else if (const auto* bl = act->exec.get_if<ExecBlocked>()) {
        exec = 2;
        // 1 IpcReply, 2 IpcReceive, 3 WaitSet, 4 AddrWait, 5 Stopped; this implementation adds
        // 6 Throttled and 7 Suspending. Bits 63:8 are the slot index of the call, endpoint,
        // wait set or address record.
        u64 code = 0, index = 0;
        if (const auto* b_reply = bl->reason.get_if<BlockIpcReply>()) { code = 1; index = b_reply->call.idx.raw(); }
        else if (const auto* b_recv = bl->reason.get_if<BlockIpcReceive>()) { code = 2; index = b_recv->endpoint.idx.raw(); }
        else if (const auto* b_ws = bl->reason.get_if<BlockWaitSet>()) { code = 3; index = b_ws->waitset.idx.raw(); }
        else if (const auto* b_addr = bl->reason.get_if<BlockAddrWait>()) { code = 4; index = b_addr->rec.raw(); }
        else if (bl->reason.holds<BlockStopped>()) code = 5;
        else if (const auto* b_thr = bl->reason.get_if<BlockThrottled>()) { code = 6; index = b_thr->charged.raw(); }
        else if (const auto* b_susp = bl->reason.get_if<BlockSuspending>()) { code = 7; index = b_susp->target.idx.raw(); }
        block = code | (index << 8u);
      } else if (act->exec.holds<ExecInFault>()) {
        exec = 3;
      }
      if (act->stop.holds<StopStopping>()) stop = 1;
      else if (act->stop.holds<StopStopped>()) stop = 2;
      tokens = stop_count(act->stop);
    } else if (tr.lifecycle.holds<ThreadDying>()) {
      life = 2;
    }
    return PackedThreadState{life | (exec << 8u) | (stop << 16u) | (tokens << 24u), block, cpu};
  }

  /// DEBUG_ATTACH (docs/05 §7.3): mints a handle for a thread or child domain of the target into
  /// the caller's directory. The rights are the mask cut to the kind's debugging ceiling.
  template <HwDevice H>
  qstd::Expected<u64, SyscallError> sys_debug_attach(H&, GenId<DomainTag> dom, const req::DebugAttach& r) noexcept {
    auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Debug));
    if (!dres) return qstd::Unexpected{dres.error()};
    const auto* target = arenas_.domains.get_idx(dres->id.idx);
    if (target == nullptr) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    if (target->policy.debug != PolicyRule::Allow) return qstd::Unexpected{SyscallError{PolicyError::Denied}};
    const SlotIdx<DomainTag> space = dres->id.idx;
    if (r.kind != static_cast<u64>(Kind::Thread) && r.kind != static_cast<u64>(Kind::Domain)) {
      return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    }
    // The object id names a slot and a generation; a stale or unknown one is REVOKED.
    auto slot = qstd::Optional<u32>{static_cast<u32>(r.object_id & 0xFFFF'FFFFu)};
    auto gen = NonZeroU32::from_raw(static_cast<u32>(r.object_id >> 32u));
    if (!gen) return qstd::Unexpected{SyscallError{CapError::Revoked}};

    if (r.kind == static_cast<u64>(Kind::Thread)) {
      auto tidx = SlotIdx<ThreadTag>::from_raw(*slot);
      if (!tidx) return qstd::Unexpected{SyscallError{CapError::Revoked}};
      const GenId<ThreadTag> tid{*tidx, Gen<ThreadTag>{*gen}};
      auto t = arenas_.threads.get(tid);
      if (!t) return qstd::Unexpected{SyscallError{CapError::Revoked}};
      const SlotIdx<DomainTag> owner = (*t)->domain.idx;
      if (!domain_in_subtree(owner, space)) return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
      const auto* od = arenas_.domains.get_idx(owner);
      if (od == nullptr || od->policy.debug != PolicyRule::Allow) return qstd::Unexpected{SyscallError{PolicyError::Denied}};
      constexpr u16 kCeiling = static_cast<u16>(ThreadRight::Suspend) | static_cast<u16>(ThreadRight::StateRead) |
                               static_cast<u16>(ThreadRight::StateWrite) | static_cast<u16>(ThreadRight::FaultBind) |
                               static_cast<u16>(ThreadRight::Debug);
      auto h = cap_insert(dom.idx, ThreadCap{tid, ThreadRights(static_cast<u16>(r.rights & kCeiling))});
      if (!h) return qstd::Unexpected{h.error()};
      return h->raw();
    }
    auto didx = SlotIdx<DomainTag>::from_raw(*slot);
    if (!didx) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const GenId<DomainTag> did{*didx, Gen<DomainTag>{*gen}};
    if (!arenas_.domains.get(did)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    // A strict descendant: the target's own handle is already in the caller's hands.
    if (did.idx == space || !domain_in_subtree(did.idx, space)) {
      return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
    }
    const auto* cd = arenas_.domains.get_idx(did.idx);
    if (cd == nullptr || cd->policy.debug != PolicyRule::Allow) return qstd::Unexpected{SyscallError{PolicyError::Denied}};
    // Never more than the handle the caller used to get here, so Kill needs Kill.
    auto h = cap_insert(dom.idx, DomainCap{did, DomainRights(static_cast<u16>(r.rights & dres->rights.bits))});
    if (!h) return qstd::Unexpected{h.error()};
    return h->raw();
  }

  struct EnumResult { u64 written{0}; u64 next{0}; u64 total{0}; };

  /// DOMAIN_ENUM (docs/05 §7.2). Needs `DomainRight::Debug` on the handle and `policy.debug ==
  /// Allow` on the target. The cursor is the arena index (or capability slot) to resume at, `0`
  /// both starts and, as the returned `next`, ends an enumeration. The pass over the arena is
  /// bounded by its fixed capacity; `total` counts every live match.
  template <HwDevice H>
  qstd::Expected<EnumResult, SyscallError> sys_domain_enum(H& hw, GenId<DomainTag> dom, const req::DomainEnum& r) noexcept {
    auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Debug));
    if (!dres) return qstd::Unexpected{dres.error()};
    const auto* target = arenas_.domains.get_idx(dres->id.idx);
    if (target == nullptr) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    if (target->policy.debug != PolicyRule::Allow) return qstd::Unexpected{SyscallError{PolicyError::Denied}};
    const SlotIdx<DomainTag> space = dres->id.idx;
    const u64 gran = granule_bytes(config_.granule);

    usize item_size = 0;
    usize limit = 0;  // one past the last index to visit
    switch (r.what) {
      case EnumWhat::Threads: item_size = kEnumThreadSize; limit = arenas_.threads.high_water(); break;
      case EnumWhat::Caps: item_size = kEnumCapSize; limit = static_cast<usize>(target->cap_table.chunks) * kCapChunkSlots; break;
      case EnumWhat::Mappings: item_size = kEnumMappingSize; limit = arenas_.mappings.high_water(); break;
      case EnumWhat::Children: item_size = kEnumChildSize; limit = arenas_.domains.high_water(); break;
    }

    // Fills `item` for index `i` and returns whether it belongs to the enumeration.
    auto fill = [&](usize i, qstd::Span<u8> item) noexcept -> bool {
      for (auto& b : item) b = 0u;
      const auto idx32 = static_cast<u32>(i);
      switch (r.what) {
        case EnumWhat::Threads: {
          auto tidx = SlotIdx<ThreadTag>::from_raw(idx32);
          const auto* t = tidx ? arenas_.threads.get_idx(*tidx) : nullptr;
          if (t == nullptr || t->domain.idx != space) return false;
          auto gid = arenas_.threads.gen_id(*tidx);
          if (!gid) return false;
          const auto ps = pack_thread_state(*t);
          write_u64_le(item, 0x00, gid->object_id());
          write_u64_le(item, 0x08, ps.state);
          write_u64_le(item, 0x10, t->stats.run_ns);
          // The saved PC lives in the hardware state image, which is architecture-specific; only a
          // thread that has not started yet has a PC the kernel itself holds.
          if (const auto* c = t->lifecycle.get_if<ThreadCreated>()) write_u64_le(item, 0x18, c->entry_pc.raw());
          return true;
        }
        case EnumWhat::Caps: {
          auto loc = cap_slot_loc(target->cap_table, arenas_.cap_dirs, idx32);
          if (!loc) return false;
          const auto* ch = arenas_.cap_chunks.get_idx(loc->chunk);
          if (ch == nullptr) return false;
          const auto& slot = ch->slots[loc->offset];
          const Capability* cap = nullptr;
          u32 flags = 0;
          u64 handle = 0;
          if (const auto* lv = slot.get_if<CapSlotLive>()) {
            cap = &lv->cap; handle = HandleId{idx32, lv->gen.raw_value}.raw();
          } else if (const auto* rs = slot.get_if<CapSlotReserved>()) {
            cap = &rs->cap; flags = 1u; handle = HandleId{idx32, rs->gen.raw_value}.raw();
          } else {
            return false;
          }
          write_u64_le(item, 0x00, handle);
          write_u16_le(item, 0x08, static_cast<u16>(cap_kind(*cap)));
          write_u16_le(item, 0x0A, cap_rights_bits(*cap));
          write_u32_le(item, 0x0C, flags);
          write_u64_le(item, 0x10, cap_object_id(*cap));
          return true;
        }
        case EnumWhat::Mappings: {
          auto midx = SlotIdx<MapRecTag>::from_raw(idx32);
          const auto* m = midx ? arenas_.mappings.get_idx(*midx) : nullptr;
          if (m == nullptr) return false;
          const auto* reg = arenas_.regions.get_idx(m->region);
          if (reg == nullptr || reg->owner.idx != space) return false;
          write_u64_le(item, 0x00, m->va_range.base.raw);
          write_u32_le(item, 0x08, static_cast<u32>(m->va_range.len() / gran));
          item[0x0C] = static_cast<u8>(m->prot);
          write_u16_le(item, 0x0E, m->debug_patched ? 1u : 0u);
          if (const auto* mb = m->backing.get_if<MapBackingMemory>()) {
            item[0x0D] = 0u;
            if (auto g = arenas_.memories.gen_id(mb->memory)) write_u64_le(item, 0x10, g->object_id());
            write_u64_le(item, 0x18, mb->page_offset.raw);
          } else if (const auto* mw = m->backing.get_if<MapBackingWindow>()) {
            item[0x0D] = 1u;
            if (auto g = arenas_.windows.gen_id(mw->window)) write_u64_le(item, 0x10, g->object_id());
            write_u64_le(item, 0x18, mw->byte_offset / gran);
          }
          if (auto g = arenas_.regions.gen_id(m->region)) write_u64_le(item, 0x20, g->object_id());
          return true;
        }
        case EnumWhat::Children: {
          auto didx = SlotIdx<DomainTag>::from_raw(idx32);
          const auto* c = didx ? arenas_.domains.get_idx(*didx) : nullptr;
          if (c == nullptr || !c->parent || *c->parent != space) return false;
          auto gid = arenas_.domains.gen_id(*didx);
          if (!gid) return false;
          write_u64_le(item, 0x00, gid->object_id());
          item[0x08] = static_cast<u8>(c->phase);
          item[0x09] = static_cast<u8>(c->policy.debug);
          if (c->policy.debug == PolicyRule::Allow) {  // otherwise the counts stay zero
            write_u32_le(item, 0x0C, c->phase == DomainPhase::Alive ? c->live_threads : 0u);
            write_u32_le(item, 0x10, c->budget.frames.used().raw);
            write_u32_le(item, 0x14, c->budget.objects.used().raw);
          }
          return true;
        }
      }
      return false;
    };

    EnumResult out{};
    qstd::Array<u8, kEnumMappingSize> item{};
    for (usize i = 0; i < limit; ++i) {
      if (!fill(i, qstd::Span<u8>(item.data(), item_size))) continue;
      ++out.total;
      if (i < r.cursor) continue;
      if (out.written == r.items) {
        if (out.next == 0) out.next = i;  // the first match that did not fit
        continue;
      }
      auto dp = UserPtr::from_raw(r.buf.raw() + out.written * item_size);
      if (!dp || !hw.write_user(dom.idx, *dp, qstd::Span<const u8>(item.data(), item_size))) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      ++out.written;
    }
    return out;
  }

  /// Withdraws a thread's kernel-fault call if it is still queued on an endpoint (Swift
  /// `ThreadOps.swift:452-459`): a live (named) fault call in phase Queued is linked there.
  void withdraw_queued_fault_call(const ThreadRecord& t) noexcept {
    if (!t.fault_call_slot) return;
    if (!arenas_.calls.gen_id(*t.fault_call_slot)) return;  // placeholder or consumed
    const auto* c = arenas_.calls.get_idx(*t.fault_call_slot);
    if (c == nullptr || c->phase != CallPhaseKind::Queued) return;
    endpoint_unlink_queued_call(c->endpoint.idx, *t.fault_call_slot);
    arenas_.calls.revoke_handles(*t.fault_call_slot);
  }

  /// Frees a reaped thread's fault and fault-call slots (withdrawing a queued fault call first).
  void release_thread_fault_slots(const ThreadRecord& t) noexcept {
    withdraw_queued_fault_call(t);
    if (t.fault_call_slot) release_call(*t.fault_call_slot);
    if (t.fault_slot) arenas_.faults.release(*t.fault_slot);
  }


  static constexpr usize kStateImageMax = 704;

  template <HwDevice H>
  void destroy_endpoint(H& hw, SlotIdx<EndpointTag> ep_idx) noexcept {
    const auto* ep_ptr = arenas_.endpoints.get_idx(ep_idx);
    if (ep_ptr == nullptr) return;
    const SlotIdx<DomainTag> owner = ep_ptr->owner.idx;
    if (auto ep_id = arenas_.endpoints.gen_id(ep_idx)) {
      notify_source_dead(hw, WaitSource{WaitSourceEndpoint{*ep_id}});
      // Its receiver list, ascending by slot (the order a scan would wake them in); every member
      // leaves the list, which goes with the endpoint.
      auto cur = arenas_.endpoints.get_idx(ep_idx)->receivers_head;
      while (cur) {
        const auto tidx = *cur;
        cur = rv_next(tidx);
        rv_unlink(tidx);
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
        const auto phase = c->phase;
        release_call(*s_head);
        if (phase == CallPhaseKind::InProgress) {
          refund_objects(cdom, 1u);
          wake_thread_with_completion(cthr, Completion{Status::PeerDead, 0, 0, 0});
        }
      }
    }
    auto cur = arenas_.endpoints.get_idx(ep_idx)->queue_head;
    unlink_owned(arenas_.endpoints, &OwnedHeads::endpoints, owner, ep_idx);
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
      const auto origin = c->origin;
      if (origin.holds<CallOriginKernelFault>()) {
        arenas_.calls.revoke_handles(cidx);  // a thread's fault-call slot: keep it
      } else {
        release_call(cidx);
      }
      if (const auto* kf = origin.get_if<CallOriginKernelFault>()) {
        apply_fault_disposition(hw, kf->fault, FaultTryNext{}, /*handler_dead=*/true);
      } else {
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
        refund_objects(cdom, 1u);
        wake_thread_with_completion(cthr, Completion{Status::PeerDead, 0, 0, 0});
      }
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
    unlink_owned(arenas_.signals, &OwnedHeads::signals, owner, sig_idx);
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
          // The WaitSet itself is gone: REVOKED, as for a stale handle (Swift `destroyWaitSet`).
          wake_thread_with_completion(*tid, Completion{Status::Revoked, 0, 0, 0});
        }
      }
    }
    while (auto head = arenas_.waitsets.get_idx(ws_idx)
                           ? arenas_.waitsets.get_idx(ws_idx)->regs_head
                           : qstd::nullopt) {
      remove_registration(ws_idx, *head);
    }
    unlink_owned(arenas_.waitsets, &OwnedHeads::waitsets, owner, ws_idx);
    arenas_.waitsets.release(ws_idx);
    refund_objects(owner, 1u);
  }



  /// Takes a suspend token out of `dom`'s table and releases it, as CAP_CLOSE would.
  void drop_suspend_token(SlotIdx<DomainTag> dom, HandleId h) noexcept {
    auto cap = cap_lookup(dom, h);
    if (!cap) return;
    const auto* sc = cap->template get_if<SuspendCap>();
    if (sc == nullptr) return;
    const GenId<SuspendTag> token = sc->id;
    (void)cap_take(dom, h);
    close_suspend_token(token);
  }

  /// Completes THREAD_SUSPEND callers whose target has now stopped (Swift
  /// `settleSuspendWaiters`): OK with the token once stopped, REVOKED if it is no longer
  /// stopping (resumed or dying), PEER_DEAD if it is gone.
  void settle_suspend_waiters() noexcept {
    // The suspend-waiter list (Swift `index.sw`), newest first, not a scan of every thread.
    auto cur = sw_head_;
    while (cur) {
      const auto tidx = *cur;
      const auto* t = arenas_.threads.get_idx(tidx);
      cur = t ? t->sw_link.next : qstd::nullopt;
      const auto waiter = arenas_.threads.gen_id(tidx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
      const auto* sw = blk ? blk->reason.get_if<BlockSuspending>() : nullptr;
      if (!waiter || sw == nullptr) {
        sw_unlink(tidx);
        continue;
      }
      Completion comp{Status::PeerDead, 0, 0, 0};
      if (auto target = arenas_.threads.get(sw->target)) {
        const auto* ta = (*target)->lifecycle.get_if<ThreadActive>();
        if (ta != nullptr && ta->stop.holds<StopStopping>()) continue;
        comp = (ta != nullptr && ta->stop.holds<StopStopped>())
                   ? Completion{Status::Ok, sw->token.raw(), 0, 0}
                   : Completion{Status::Revoked, 0, 0, 0};
      }
      sw_unlink(tidx);
      // C++ deviation: a failed suspend never reports its token, so close it here.
      if (comp.status != Status::Ok) drop_suspend_token(t->domain.idx, sw->token);
      wake_thread_with_completion(*waiter, comp);
    }
  }

  void destroy_sched(SlotIdx<SchedTag> sched_idx) noexcept {
    const auto* s = arenas_.scheds.get_idx(sched_idx);
    if (s == nullptr || s->retired) return;
    const SlotIdx<DomainTag> owner = s->owner.idx;
    unlink_owned(arenas_.scheds, &OwnedHeads::scheds, owner, sched_idx);
    arenas_.scheds.revoke_handles(sched_idx);
    // Throttled threads are released to run (they are unbound below, so they park).
    release_throttled_unconditionally(sched_idx);
    // Unbind its threads: `ThreadActive::sched` is a bare slot index, so a reused slot would
    // otherwise be charged for them, count them as bound and re-prioritise them. An unbound
    // thread is parked off the run queue (KernelThreadStore::rq_key) until SCHED_BIND; a running
    // one is parked by its own CPU (`park_unbound`, kicked there if need be), a blocked one
    // parks when woken.
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto* t = arenas_.threads.get_idx_mut(tidx);
      if (t == nullptr) continue;
      auto* act = t->lifecycle.get_if<ThreadActive>();
      if (act == nullptr || !act->sched || *act->sched != sched_idx) continue;
      act->sched = {};
      KernelThreadStore ts{&arenas_};
      rq_sync_k(ts, tidx);
    }
    refund_objects(owner, 1u);
    // Children still charge this context (Swift `chargedChildren`): keep the record, retired,
    // until the last of them goes. Swift never frees it; C++ frees it then (see the ledger).
    if (auto* sm = arenas_.scheds.get_idx_mut(sched_idx); sm && sm->charged_children > 0) {
      sm->retired = true;
      return;
    }
    free_sched_record(sched_idx);
  }

  /// Frees a destroyed context's record, and in turn each retired ancestor left with no charged
  /// children. The chain may be deeper than the charge limit (`kMaxSchedChargeChain` bounds
  /// charging, not nesting): each step frees one record, so the arena's capacity bounds it.
  void free_sched_record(SlotIdx<SchedTag> sched_idx) noexcept {
    qstd::Optional<SlotIdx<SchedTag>> cur = sched_idx;
    for (usize step = 0; cur && step < arenas_.scheds.capacity(); ++step) {
      const auto* s = arenas_.scheds.get_idx(*cur);
      if (s == nullptr) return;
      const auto parent = s->charge_parent;
      // A retired context can still have throttled its descendants' threads.
      release_throttled_unconditionally(*cur);
      arenas_.scheds.release(*cur);
      cur.reset();
      if (!parent) return;
      auto* p = arenas_.scheds.get_idx_mut(*parent);
      if (p == nullptr) return;
      if (p->charged_children > 0) --p->charged_children;
      if (p->retired && p->charged_children == 0) cur = parent;
    }
  }

  template <HwDevice H>
  void kill_and_reap_thread(H& hw, SlotIdx<ThreadTag> tidx, const DeathRecord& death) noexcept {
    auto tid = arenas_.threads.gen_id(tidx);
    const auto* t = arenas_.threads.get_idx(tidx);
    if (!tid || t == nullptr) return;
    const SlotIdx<DomainTag> owner_idx = t->domain.idx;

    // Clear from any CPU current_ slot, and kick that CPU so it stops running the thread.
    for (usize c = 0; c < config_.cpus; ++c) {
      if (current_[c] == *tid) {
        current_[c].reset();
        kick_cpu(hw, *CpuId::from_index(static_cast<u16>(c)));
      }
    }
    unlink_throttled(tidx);

    // Cancel any active blocking wait registration
    if (const auto* act = t->lifecycle.get_if<ThreadActive>()) {
      if (const auto* blk = act->exec.get_if<ExecBlocked>()) {
        if (const auto* ir = blk->reason.get_if<BlockIpcReply>()) {
          if (auto call_res = arenas_.calls.get_mut(ir->call)) {
            CallRecord* c = *call_res;
            if (c->phase == CallPhaseKind::Queued) {
              const SlotIdx<EndpointTag> ep_idx = c->endpoint.idx;
              for (usize k = 0; k < kMaxMsgCaps; ++k) {
                if (c->caps[k]) {
                  if (const auto* mv = c->caps[k]->get_if<CallCapMoving>()) {
                    if (const auto* d = arenas_.domains.get_idx(owner_idx)) {
                      (void)cap_table_unreserve(d->cap_table, arenas_.cap_chunks, arenas_.cap_dirs,
                                                mv->handle, ir->call.idx);
                    }
                  }
                }
              }
              endpoint_unlink_queued_call(ep_idx, ir->call.idx);
              release_call(ir->call.idx);
              refund_objects(owner_idx, 1u);
            } else if (c->phase == CallPhaseKind::InProgress) {
              c->phase = CallPhaseKind::Abandoned;
              trace_emit_thread(trace_event::kIpcAbandon, c->caller_thread, c->endpoint.object_id());
              refund_objects(owner_idx, 1u);
            }
          }
        } else if (const auto* aw = blk->reason.get_if<BlockAddrWait>()) {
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
      }
    }

    // SuspendRecords targeting this thread stay until their token is closed (Swift): the
    // holder's SuspendCap keeps naming a live record, and close_suspend_token copes with a
    // reaped target.

    clear_thread_addr_ownership(*tid);
    KernelThreadStore ts{&arenas_};
    rq_unlink(rq_, ts, tidx);
    if (auto* d = arenas_.domains.get_idx_mut(owner_idx)) {
      if (d->live_threads > 0) --d->live_threads;
    }
    hw.thread_discard(tidx);
    if (const auto* tr = arenas_.threads.get_idx(tidx)) release_thread_fault_slots(*tr);
    unlink_owned(arenas_.threads, &OwnedHeads::threads, owner_idx, tidx);
    sw_unlink(tidx);
    rv_unlink(tidx);
    obituary_push(tid->object_id(), true, death);
    arenas_.threads.release(tidx);
    refund_objects(owner_idx, kThreadObjects);
  }

  static constexpr u32 kTeardownK = 8u;  // Swift `teardownK`: units per dying domain per entry

  template <HwDevice H>
  void begin_domain_teardown(H& hw, SlotIdx<DomainTag> dom_idx, const DeathRecord& death) noexcept {
    auto* d_ptr = arenas_.domains.get_idx_mut(dom_idx);
    if (d_ptr == nullptr || d_ptr->phase != DomainPhase::Alive) return;
    d_ptr->phase = DomainPhase::Dying;
    d_ptr->death = death;  // the first cause wins: only an Alive domain gets here
    if (const auto gid = arenas_.domains.gen_id(dom_idx)) {
      trace_emit(trace_event::kDomainKill, dom_idx, gid->object_id(), gid->object_id(),
                 static_cast<u64>(death.cause), 0u);
    }
    d_ptr->teardown = TeardownStep{};
    ++dying_domains_;
    dy_push(dom_idx);
    if (auto did = arenas_.domains.gen_id(dom_idx)) {
      notify_source_dead(hw, WaitSource{WaitSourceDomain{*did}}, static_cast<u32>(death.cause));
    }
    arenas_.domains.revoke_handles(dom_idx);
  }

  /// Swift `orphanOrReapOwnedMemory`: a memory with no mappings and no live loans goes with the
  /// domain (handles to it were revoked); otherwise it moves to the immediate parent, and the
  /// dying domain sheds its charge.
  template <HwDevice H>
  void orphan_or_reap_owned_memory(
      const H& hw, SlotIdx<DomainTag> dying_dom, SlotIdx<MemoryTag> mid) noexcept {
    const auto* m = arenas_.memories.get_idx(mid);
    if (m == nullptr) return;
    arenas_.memories.revoke_handles(mid);
    if (m->map_refs == 0 && m->dma_loans == 0) {
      free_memory_record(hw, mid);
      return;
    }
    const u32 pages = m->page_count.raw();
    unlink_owned(arenas_.memories, &OwnedHeads::memories, dying_dom, mid);
    qstd::Optional<SlotIdx<DomainTag>> parent{};
    if (const auto* d = arenas_.domains.get_idx(dying_dom)) parent = d->parent;
    if (!parent) return;
    if (auto* mm = arenas_.memories.get_idx_mut(mid)) mm->owner = *parent;
    link_owned(arenas_.memories, &OwnedHeads::memories, *parent, mid);
    if (auto* dm = arenas_.domains.get_idx_mut(dying_dom)) {
      if (auto qf = dm->budget.frames.shed(FrameCount{pages})) dm->budget.frames = *qf;
      if (auto qo = dm->budget.objects.shed(ObjectCount{1u})) dm->budget.objects = *qo;
    }
  }

  /// Swift `advanceDyingDomains`: each dying domain, newest first, takes `teardownK` units.
  template <HwDevice H>
  void advance_dying_domains(H& hw) noexcept {
    auto cur = dy_head_;
    usize seen = 0;
    while (cur) {
      const SlotIdx<DomainTag> idx = *cur;
      qstd::Optional<SlotIdx<DomainTag>> next{};
      bool dying = false;
      if (const auto* d = arenas_.domains.get_idx(idx)) {
        next = d->dy_link.next;
        dying = d->phase == DomainPhase::Dying;
      }
      if (dying) {
        step_domain_teardown(hw, idx, kTeardownK);
      } else {
        dy_unlink(idx);
      }
      ++seen;
      if (seen > arenas_.domains.high_water()) break;
      cur.reset();
      if (next) {
        if (const auto* n = arenas_.domains.get_idx(*next); n != nullptr && n->dy_on) cur = next;
      }
    }
  }

  /// Swift `stepDomainTeardown`: up to `budget` units of a dying domain's teardown, resuming at
  /// its recorded step. Threads, endpoints, signals, waitsets, contexts and memories go newest
  /// first from the domain's owned lists; the cap table drains one capability per unit.
  template <HwDevice H>
  void step_domain_teardown(H& hw, SlotIdx<DomainTag> dom_idx, u32 budget) noexcept {
    const auto* d0 = arenas_.domains.get_idx(dom_idx);
    if (d0 == nullptr || d0->phase != DomainPhase::Dying) return;
    TeardownStep step = d0->teardown;
    auto owned = [&]() noexcept -> OwnedHeads {
      const auto* d = arenas_.domains.get_idx(dom_idx);
      return d ? d->owned : OwnedHeads{};
    };
    while (budget > 0) {
      switch (step.kind) {
        case TeardownStepKind::StopThreads:
          if (auto t = owned().threads) {
            // A thread that dies with its domain: the one that raised the fatal fault keeps that
            // cause, the rest were killed.
            const auto toid = arenas_.threads.gen_id(*t);
            DeathRecord td = d0->death;
            if (!(toid && td.fault_thread == toid->object_id() && death_has_fault(td.cause))) {
              td = make_death(DeathCause::Killed);
            }
            kill_and_reap_thread(hw, *t, td);
            --budget;
          } else {
            step = TeardownStep{TeardownStepKind::CloseEndpoints};
          }
          break;
        case TeardownStepKind::CloseEndpoints:
          if (auto e = owned().endpoints) {
            destroy_endpoint(hw, *e);
            --budget;
          } else {
            qstd::Optional<SlotIdx<CapChunkTag>> head{};
            if (auto* d = arenas_.domains.get_idx_mut(dom_idx)) {
              head = d->cap_table.head;
              d->cap_table.free.reset();  // slots are retired from here on, never reused
            }
            step = TeardownStep{TeardownStepKind::DrainCapTable, head, 0u};
          }
          break;
        case TeardownStepKind::DrainCapTable: {
          if (!step.chunk) {
            qstd::Optional<SlotIdx<CapDirTag>> dir{};
            if (const auto* d = arenas_.domains.get_idx(dom_idx)) dir = d->cap_table.dirs;
            if (dir) {
              const auto* dr = arenas_.cap_dirs.get_idx(*dir);
              const auto next = dr ? dr->next : qstd::nullopt;
              arenas_.cap_dirs.release(*dir);
              if (auto* d = arenas_.domains.get_idx_mut(dom_idx)) {
                d->cap_table.dirs = next;
                d->cap_table.root.reset();
              }
              --budget;
              break;
            }
            step = TeardownStep{TeardownStepKind::DestroyWaitables};
            break;
          }
          const SlotIdx<CapChunkTag> cid = *step.chunk;
          if (step.slot >= kCapChunkSlots) {
            const auto* c = arenas_.cap_chunks.get_idx(cid);
            const auto next = c ? c->next : qstd::nullopt;
            arenas_.cap_chunks.release(cid);
            if (auto* d = arenas_.domains.get_idx_mut(dom_idx)) {
              d->cap_table.head = next;
              if (!next) d->cap_table.tail.reset();
              if (d->cap_table.chunks > 0) --d->cap_table.chunks;
            }
            step = TeardownStep{TeardownStepKind::DrainCapTable, next, 0u};
            break;
          }
          usize next_slot = step.slot;
          qstd::Optional<Capability> found{};
          if (auto* c = arenas_.cap_chunks.get_idx_mut(cid)) {
            while (next_slot < kCapChunkSlots && !found) {
              auto& sl = c->slots[next_slot];
              ++next_slot;
              if (const auto* lv = sl.get_if<CapSlotLive>()) {
                found = lv->cap;
                sl = CapSlotRetired{};
              } else if (const auto* rs = sl.get_if<CapSlotReserved>()) {
                found = rs->cap;
                sl = CapSlotRetired{};
              }
            }
          } else {
            next_slot = kCapChunkSlots;
          }
          if (found) {
            if (auto* d = arenas_.domains.get_idx_mut(dom_idx); d && d->live_caps > 0) --d->live_caps;
            dec_cap_handle_ref(*found);
            on_capability_closed(hw, *found);
            --budget;
          }
          step = TeardownStep{TeardownStepKind::DrainCapTable, cid, static_cast<u16>(next_slot)};
          break;
        }
        case TeardownStepKind::DestroyWaitables:
          if (auto sg = owned().signals) {
            destroy_signal(hw, *sg);
            --budget;
          } else if (auto ws = owned().waitsets) {
            destroy_waitset(hw, *ws);
            --budget;
          } else {
            step = TeardownStep{TeardownStepKind::ReleaseSched};
          }
          break;
        case TeardownStepKind::ReleaseSched:
          if (auto sc = owned().scheds) {
            destroy_sched(*sc);
            --budget;
          } else {
            step = TeardownStep{TeardownStepKind::UnmapAddressSpace};
          }
          break;
        case TeardownStepKind::UnmapAddressSpace:
          if (auto* d = arenas_.domains.get_idx_mut(dom_idx); d && d->root_region) {
            const SlotIdx<RegionTag> root_r = *d->root_region;
            d->root_region.reset();
            destroy_region_contents(hw, root_r);
            arenas_.regions.release(root_r);
          }
          step = TeardownStep{TeardownStepKind::ReleaseMemory};
          --budget;
          break;
        case TeardownStepKind::ReleaseMemory:
          if (auto m = owned().memories) {
            orphan_or_reap_owned_memory(hw, dom_idx, *m);
            --budget;
          } else {
            step = TeardownStep{TeardownStepKind::RetireSpace};
          }
          break;
        case TeardownStepKind::RetireSpace:
          (void)hw.space_retire(dom_idx);
          step = TeardownStep{TeardownStepKind::Finalize};
          --budget;
          break;
        case TeardownStepKind::Finalize:
          if (auto* d = arenas_.domains.get_idx_mut(dom_idx)) {
            d->phase = DomainPhase::Dead;
            if (const u64 oid = arenas_.domains.object_id_any(dom_idx); oid != 0u) {
              trace_emit(trace_event::kDomainDead, dom_idx, oid, oid,
                         static_cast<u64>(d->death.cause), d->death.detail);
            }
            d->teardown = step;
            if (dying_domains_ > 0) --dying_domains_;
          }
          try_reap_dead_domain(dom_idx);
          return;
      }
    }
    if (auto* d = arenas_.domains.get_idx_mut(dom_idx); d && d->phase == DomainPhase::Dying) d->teardown = step;
  }

  void close_suspend_token(GenId<SuspendTag> id) noexcept {
    auto rec_res = arenas_.suspends.get(id);
    if (!rec_res) return;
    const SuspendRecord rec = **rec_res;
    arenas_.suspends.release(id.idx);
    // C++ deviation: a dead suspender is not refunded through whatever reuses its slot.
    if (arenas_.domains.names(rec.charged)) refund_objects(rec.charged.idx, 1u);

    if (auto t = arenas_.threads.get_mut(rec.target)) {
      const Priority prio = (*t)->prio.effective();
      if (auto* act = (*t)->lifecycle.get_if<ThreadActive>()) {
        const u16 cur_cnt = stop_count(act->stop);
        const u16 next_cnt = (cur_cnt > 0) ? static_cast<u16>(cur_cnt - 1u) : u16{0};
        if (next_cnt == 0) {
          act->stop = StopRunning{};
          if (const auto* blk = act->exec.get_if<ExecBlocked>();
              blk != nullptr && blk->reason.holds<BlockStopped>()) {
            act->exec = ExecReady{prio};  // arrival kept (Swift)
          }
        } else if (const auto* stp = act->stop.get_if<StopStopping>()) {
          act->stop = StopStopping{next_cnt, stp->settle};
        } else {
          act->stop = StopStopped{next_cnt};
        }
      }
    }
    KernelThreadStore ts{&arenas_};
    rq_sync_k(ts, rec.target.idx);
  }

  template <HwDevice H>
  void close_fault_token(H& hw, GenId<FaultTag> fid) noexcept {
    auto rec_res = arenas_.faults.get(fid);
    if (!rec_res) return;
    const FaultDisposition disp = (*rec_res)->disposition;
    apply_fault_disposition(hw, fid, disp);
  }

  template <HwDevice H>
  void apply_fault_disposition(H& hw, GenId<FaultTag> fid, FaultDisposition disp,
                               bool handler_dead = false) noexcept {
    auto rec_res = arenas_.faults.get(fid);
    if (!rec_res) return;
    const FaultRecord rec = **rec_res;
    arenas_.faults.revoke_handles(fid.idx);  // the slot stays the thread's (Swift parity)

    auto t_res = arenas_.threads.get(rec.thread);
    if (!t_res) return;
    const auto* act0 = (*t_res)->lifecycle.get_if<ThreadActive>();
    if (act0 == nullptr) return;
    const auto* inf = act0->exec.get_if<ExecInFault>();
    if (inf == nullptr || inf->token != fid) return;

    if (disp.holds<FaultResume>() || disp.holds<FaultEmulateReturn>()) {
      if (const auto* emu = disp.get_if<FaultEmulateReturn>()) {
        hw.thread_emulate_return(rec.thread.idx, emu->r0, emu->r1, emu->carry);
      }
      if (auto t = arenas_.threads.get_mut(rec.thread)) {
        const Priority prio = (*t)->prio.effective();
        if (auto* act = (*t)->lifecycle.get_if<ThreadActive>()) {
          if (stop_is_stopped(act->stop)) {
            act->exec = ExecBlocked{BlockStopped{}, qstd::nullopt};
          } else {
            act->exec = ExecReady{prio};  // arrival kept (Swift)
          }
        }
      }
      KernelThreadStore ts{&arenas_};
      rq_sync_k(ts, rec.thread.idx);
    } else if (disp.holds<FaultTryNext>()) {
      if (rec.stage == FaultStage::Thread) {
        deliver_fault_stage(hw, rec.thread, rec.info, FaultStage::Domain);
      } else {
        begin_domain_teardown(
            hw, (*t_res)->domain.idx,
            make_fault_death(handler_dead ? DeathCause::FaultHandlerDead : DeathCause::UnhandledFault,
                             rec.info, rec.thread.object_id()));
      }
    } else if (disp.holds<FaultTerminateThread>()) {
      const auto owner = (*t_res)->domain.idx;
      const DeathRecord td = make_fault_death(DeathCause::UnhandledFault, rec.info, rec.thread.object_id());
      kill_and_reap_thread(hw, rec.thread.idx, td);
      teardown_if_no_live_threads(hw, owner, td);
    }
  }

  /// A domain whose last live thread has exited (THREAD_EXIT or the TerminateThread fault
  /// disposition) is torn down (Swift `sysThreadExit`, `applyFaultDisposition`).
  template <HwDevice H>
  void teardown_if_no_live_threads(H& hw, SlotIdx<DomainTag> dom_idx, const DeathRecord& last) noexcept {
    const auto* d = arenas_.domains.get_idx(dom_idx);
    if (d != nullptr && d->phase == DomainPhase::Alive && d->live_threads == 0) {
      begin_domain_teardown(hw, dom_idx, last);  // the domain dies as its last thread did
    }
  }

  template <HwDevice H>
  void deliver_fault_stage(
      H& hw, GenId<ThreadTag> tid, FaultInfo info, FaultStage stage) noexcept {
    auto t_res = arenas_.threads.get(tid);
    if (!t_res) return;
    const GenId<DomainTag> owner = (*t_res)->domain;
    const auto thr_bind = (*t_res)->fault_binding;
    qstd::Optional<FaultBinding> dom_bind{};
    if (auto d = arenas_.domains.get(owner); d && (*d)->phase == DomainPhase::Alive) {
      dom_bind = (*d)->fault_binding;
    }

    FaultStage chosen = stage;
    qstd::Optional<FaultBinding> binding{};
    if (stage == FaultStage::Thread) {
      if (thr_bind) { chosen = FaultStage::Thread; binding = thr_bind; }
      else if (dom_bind) {
        chosen = FaultStage::Domain; binding = dom_bind;
        trace_emit_thread(trace_event::kFaultEscalate, tid, 0u, 1u);
      }
    } else {
      if (dom_bind) { chosen = FaultStage::Domain; binding = dom_bind; }
    }

    const DeathRecord unhandled = make_fault_death(DeathCause::UnhandledFault, info, tid.object_id());
    if (!binding) {
      begin_domain_teardown(hw, owner.idx, unhandled);
      return;
    }
    if (!arenas_.endpoints.get(binding->endpoint)) {
      if (chosen == FaultStage::Thread) {
        trace_emit_thread(trace_event::kFaultEscalate, tid, 0u, 1u);
        deliver_fault_stage(hw, tid, info, FaultStage::Domain);
      } else {
        begin_domain_teardown(hw, owner.idx,
                              make_fault_death(DeathCause::FaultHandlerDead, info, tid.object_id()));
      }
      return;
    }

    // Reuse the thread's preallocated slots: releasing then allocating takes the same slot
    // back off the LIFO free list under a new generation (Swift `deliverFaultStage`).
    const auto* tslots = arenas_.threads.get_idx(tid.idx);
    if (tslots == nullptr || !tslots->fault_slot || !tslots->fault_call_slot) {
      begin_domain_teardown(hw, owner.idx, unhandled);
      return;
    }
    const SlotIdx<FaultTag> fault_slot = *tslots->fault_slot;
    const SlotIdx<CallTag> call_slot = *tslots->fault_call_slot;
    arenas_.faults.release(fault_slot);
    auto fid = arenas_.faults.alloc(FaultRecord{
        .thread = tid,
        .info = info,
        .stage = chosen,
        .binding_epoch = binding->epoch,
        .disposition = FaultTryNext{},
    });
    if (!fid) {
      if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) tm->fault_slot.reset();
      begin_domain_teardown(hw, owner.idx, unhandled);
      return;
    }
    release_call(call_slot);

    qstd::Array<qstd::Optional<CallCap>, kMaxMsgCaps> fcaps{};
    fcaps[0] = CallCap{CallCapCopied{
        ThreadCap{tid, ThreadRights(ThreadRight::Suspend) | ThreadRights(ThreadRight::StateRead) |
                           ThreadRights(ThreadRight::StateWrite)}}};
    auto cid = arenas_.calls.alloc(CallRecord{
        .endpoint = binding->endpoint,
        .caller_thread = tid,
        .caller_domain = owner,
        .badge = Badge::none(),
        .caps = fcaps,
        .on_endpoint = Links<CallTag>::empty(),
        .origin = CallOriginKernelFault{*fid},
        .phase = CallPhaseKind::Queued,
        .server_domain = qstd::nullopt,
        .server_thread = qstd::nullopt,
    });
    if (!cid) {
      arenas_.faults.revoke_handles(fid->idx);
      if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) {
        tm->fault_slot = fid->idx;
        tm->fault_call_slot.reset();
      }
      begin_domain_teardown(hw, owner.idx, unhandled);
      return;
    }

    if (auto* tm = arenas_.threads.get_idx_mut(tid.idx)) {
      tm->fault_slot = fid->idx;
      tm->fault_call_slot = cid->idx;
      MsgBlock m{};
      m.data_len = static_cast<u16>(FaultInfoWire::kSize);
      m.cap_count = 1u;
      m.flags = kMsgFlagKernelFault;
      const FaultInfoWire wire{
          static_cast<u32>(info.fault_class), info.access, info.address, info.pc, info.code};
      const auto wb = wire.to_bytes();
      for (usize i = 0; i < FaultInfoWire::kSize; ++i) m.data[i] = wb[i];
      tm->msg_slot = m;
      if (auto* act = tm->lifecycle.get_if<ThreadActive>()) {
        act->exec = ExecInFault{*fid};
      }
    }

    endpoint_enqueue_call(binding->endpoint.idx, cid->idx);
    try_wake_endpoint_receiver(hw, binding->endpoint);
    notify_source_event(hw, WaitSourceEndpoint{binding->endpoint}, EventBits::readable());
  }

  template <HwDevice H>
  void handle_thread_fault(H& hw, CpuId cpu, GenId<ThreadTag> tid, FaultInfo info) noexcept {
    trace_emit_thread(trace_event::kFaultRaise, tid, static_cast<u64>(info.fault_class), info.address, info.pc);
    // A write to a CoW page breaks the share and resumes the thread (Swift).
    if (info.fault_class == FaultClass::MemoryAccess && (info.access & 2u) != 0u) {
      if (const auto* t = arenas_.threads.get_idx(tid.idx); t != nullptr && arenas_.threads.names(tid)) {
        if (try_handle_cow_write_fault(hw, t->domain.idx, info.address)) {
          trace_emit_thread(trace_event::kFaultResolve, tid, 4u);  // 4: copy-on-write broken in place
          return;
        }
      }
    }
    if (auto* t = arenas_.threads.get_idx(tid.idx)) {
      if (auto* d = arenas_.domains.get_idx_mut(t->domain.idx)) ++d->stats.faults_delivered;
    }
    current_[cpu.index()].reset();
    deliver_fault_stage(hw, tid, info, FaultStage::Thread);
  }


  template <HwDevice H>
  void on_capability_closed(H& hw, const Capability& cap) noexcept {
    if (const auto* mc = cap.get_if<MemoryCap>()) {
      if (arenas_.memories.names(mc->id)) {
        release_memory_if_unreferenced(hw, mc->id.idx);
      }
    } else if (const auto* rc = cap.get_if<ReplyCap>()) {
      close_reply_token(rc->id);
    } else if (cap.holds<EndpointCap>() || cap.holds<SignalCap>() || cap.holds<WaitSetCap>()) {
      // Destroyed at the end of the entry once no handle and no queued call's copy names it
      // (Swift c145a81): `reap_unreachable_waitables`.
      unreachable_check_ = true;
    } else if (const auto* su = cap.get_if<SuspendCap>()) {
      close_suspend_token(su->id);
    } else if (const auto* fc = cap.get_if<FaultCap>()) {
      close_fault_token(hw, fc->id);
    } else if (const auto* lnc = cap.get_if<LoanCap>()) {
      if (arenas_.loans.names(lnc->id)) close_loan_token(hw, lnc->id.idx);
    } else if (cap.holds<PartCap>()) {
      // A part lives until its lease's sever (Swift): closing its handle changes nothing.
    } else if (const auto* lc = cap.get_if<LeaseCap>()) {
      on_lease_handle_closed(hw, lc->id, lc->rights);
    } else if (const auto* winc = cap.get_if<WindowCap>()) {
      if (auto w = arenas_.windows.get(winc->id); w && (*w)->handle_refs == 0 && (*w)->map_refs == 0) {
        destroy_window(hw, winc->id.idx);
      }
    } else if (const auto* lic = cap.get_if<LineCap>()) {
      if (auto ln = arenas_.lines.get(lic->id); ln && (*ln)->handle_refs == 0) {
        destroy_line(hw, lic->id.idx);
      }
    } else if (const auto* stc = cap.get_if<StreamCap>()) {
      if (auto st = arenas_.streams.get(stc->id); st && (*st)->handle_refs == 0) {
        destroy_stream(hw, stc->id.idx);
      }
    } else if (const auto* trc = cap.get_if<TrapCap>()) {
      if (auto tr = arenas_.traps.get(trc->id); tr && (*tr)->handle_refs == 0) {
        destroy_trap(trc->id.idx);
      }
    } else if (const auto* tsc = cap.get_if<TraceCap>()) {
      // The last handle stops the session and frees its slot, in this entry: its observer bits are
      // clear before the slot can be opened again, so it is never visible as draining.
      if (auto ts = arenas_.traces.get(tsc->id); ts && (*ts)->handle_refs == 0) {
        notify_source_dead(hw, WaitSource{WaitSourceTrace{tsc->id}});
        trace_destroy(tsc->id.idx);
      }
    }
  }

  /// Whether a call still waiting to be delivered carries a copy of a capability `matches`
  /// accepts. Such a copy keeps the object reachable: delivery installs it as a handle.
  template <typename F>
  bool copied_in_queued_call(F matches) const noexcept {
    for (usize i = 0; i < arenas_.calls.high_water(); ++i) {
      const auto* c = arenas_.calls.get_idx(*SlotIdx<CallTag>::from_raw(static_cast<u32>(i)));
      if (c == nullptr || c->phase != CallPhaseKind::Queued) continue;
      for (const auto& cc : c->caps) {
        if (const auto* cp = cc ? cc->get_if<CallCapCopied>() : nullptr; cp && matches(cp->cap)) return true;
      }
    }
    return false;
  }

  /// Swift `reapUnreachableWaitables`: destroys every endpoint, signal and WaitSet that no handle
  /// and no queued call's copied cap names (nobody could CAP_DESTROY it). Destroying one can
  /// discard queued calls carrying more copies, so this repeats until nothing changes.
  template <HwDevice H>
  void reap_unreachable_waitables(H& hw) noexcept {
    while (unreachable_check_) {
      unreachable_check_ = false;
      for (usize i = 0; i < arenas_.endpoints.high_water(); ++i) {
        const auto idx = *SlotIdx<EndpointTag>::from_raw(static_cast<u32>(i));
        const auto* e = arenas_.endpoints.get_idx(idx);
        auto id = arenas_.endpoints.gen_id(idx);
        if (e == nullptr || e->handle_refs != 0 || !id) continue;
        if (copied_in_queued_call([&](const Capability& c) {
              const auto* x = c.get_if<EndpointCap>();
              return x != nullptr && x->id == *id;
            })) {
          continue;
        }
        destroy_endpoint(hw, idx);
      }
      for (usize i = 0; i < arenas_.signals.high_water(); ++i) {
        const auto idx = *SlotIdx<SignalTag>::from_raw(static_cast<u32>(i));
        const auto* sg = arenas_.signals.get_idx(idx);
        auto id = arenas_.signals.gen_id(idx);
        if (sg == nullptr || sg->handle_refs != 0 || !id) continue;
        if (copied_in_queued_call([&](const Capability& c) {
              const auto* x = c.get_if<SignalCap>();
              return x != nullptr && x->id == *id;
            })) {
          continue;
        }
        destroy_signal(hw, idx);
      }
      for (usize i = 0; i < arenas_.waitsets.high_water(); ++i) {
        const auto idx = *SlotIdx<WaitSetTag>::from_raw(static_cast<u32>(i));
        const auto* w = arenas_.waitsets.get_idx(idx);
        auto id = arenas_.waitsets.gen_id(idx);
        if (w == nullptr || w->handle_refs != 0 || !id) continue;
        if (copied_in_queued_call([&](const Capability& c) {
              const auto* x = c.get_if<WaitSetCap>();
              return x != nullptr && x->id == *id;
            })) {
          continue;
        }
        destroy_waitset(hw, idx);
      }
    }
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> sys_cap_close_one(
      H& hw, SlotIdx<DomainTag> dom_idx, HandleId h) noexcept {
    auto removed = cap_take(dom_idx, h);
    if (!removed) return qstd::Unexpected{removed.error()};
    on_capability_closed(hw, *removed);
    return {};
  }



  template <HwDevice H>
  void terminate_running_thread(H& hw, CpuId cpu, GenId<ThreadTag> tid, u8 code) noexcept {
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
    if (const auto* tr = arenas_.threads.get_idx(tid.idx)) release_thread_fault_slots(*tr);
    if (owner_idx) unlink_owned(arenas_.threads, &OwnedHeads::threads, *owner_idx, tid.idx);
    sw_unlink(tid.idx);
    rv_unlink(tid.idx);
    obituary_push(tid.object_id(), true, make_death(DeathCause::Exited, code));
    arenas_.threads.release(tid.idx);
    if (owner_idx) {
      refund_objects(*owner_idx, kThreadObjects);
    }
    current_[cpu.index()].reset();
  }


  template <HwDevice H, typename SetComp>
  bool dispatch_lifecycle_syscall(H& hw, CpuId cpu, GenId<ThreadTag> tid, GenId<DomainTag> dom, SetComp&& set_comp, const Request& decoded) noexcept {
    auto ok = [&](u64 r0 = 0, u64 r1 = 0, u64 r2 = 0) noexcept {
      set_comp(Completion{Status::Ok, r0, r1, r2});
    };
    auto err = [&](SyscallError e) noexcept {
      set_comp(Completion{e.status(), 0, 0, 0});
    };
    bool handled = true;
    qstd::visit(
        qstd::Overloaded{
            [&](const req::CapInfo& r) noexcept {
              auto cap = cap_lookup(dom.idx, r.h);
              if (!cap) { err(cap.error()); return; }
              // r1 = rights | badge << 32 (badge is non-zero only for minted endpoints).
              u64 badge = 0;
              if (const auto* ec = cap->get_if<EndpointCap>()) badge = ec->badge.raw;
              ok(static_cast<u64>(cap_kind(*cap)),
                 static_cast<u64>(cap_rights_bits(*cap)) | (badge << 32),
                 cap_object_id(*cap));
            },

            [&](const req::CapAttenuate& r) noexcept {
              auto cap = cap_lookup(dom.idx, r.h);
              if (!cap) { err(cap.error()); return; }
              auto att = cap_attenuate_bits(*cap, r.mask);
              if (!att) { err(ValidationError::InvalidFlags); return; }  // mask names unknown rights
              auto* d = arenas_.domains.get_idx_mut(dom.idx);
              if (d == nullptr) { err(StateError::PeerDead); return; }
              auto loc = cap_slot_loc(d->cap_table, arenas_.cap_dirs, r.h.index);
              if (!loc) { err(CapError::BadHandle); return; }
              if (auto* ch = arenas_.cap_chunks.get_idx_mut(loc->chunk)) {
                if (auto* lv = ch->slots[loc->offset].get_if<CapSlotLive>()) {
                  // Dropping `Hold` or `Manage` from a lease handle removes it from that count (Swift
                  // `dropLeaseRights`), then the lease reacts as it does to a close.
                  if (const auto* oc = cap->get_if<LeaseCap>()) {
                    const auto* nc = att->get_if<LeaseCap>();
                    auto* l = arenas_.leases.named_mut(oc->id);
                    if (nc != nullptr && l != nullptr) {
                      if (oc->rights.contains(LeaseRight::Hold) && !nc->rights.contains(LeaseRight::Hold) &&
                          l->holder_handles > 0) {
                        --l->holder_handles;
                      }
                      if (oc->rights.contains(LeaseRight::Manage) && !nc->rights.contains(LeaseRight::Manage) &&
                          l->manager_handles > 0) {
                        --l->manager_handles;
                      }
                    }
                  }
                  lv->cap = *att;
                  ok();
                  // Last: this can sever the lease and rewrite the arenas.
                  if (const auto* oc = cap->get_if<LeaseCap>()) {
                    if (const auto* nc = att->get_if<LeaseCap>()) {
                      on_lease_handle_closed(hw, oc->id, oc->rights.without(nc->rights));
                    }
                  }
                  return;
                }
              }
              err(CapError::BadHandle);
            },

            [&](const req::CapClose& r) noexcept {
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * CloseItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, CloseItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
                auto item = decode_item(BatchCapClose{}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  auto cr = sys_cap_close_one(hw, dom.idx, item->get<ItemClose>().h);
                  st = cr ? Status::Ok : cr.error().status();
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc)) { set_comp(bc.partial()); return; }
              }
              set_comp(bc.done());
            },

            [&](const req::CapCopy& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dst, DomainRights(DomainRight::Install));
              if (!dres) { err(dres.error()); return; }
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * CopyItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, CopyItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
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
                    st = Status::NotTransferable;
                  } else if (auto att = cap_attenuate_bits(*src, ci.mask); !att) {
                    st = Status::Invalid;
                  } else if (auto ins = cap_insert(dres->id.idx, *att); !ins) {
                    st = ins.error().status();
                  } else {
                    new_h = ins->raw();
                  }
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc, 0x10, new_h, 8)) { set_comp(bc.partial()); return; }
                if (st != Status::Ok) break;
              }
              set_comp(bc.done());
            },

            [&](const req::CapTransfer& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dst, DomainRights(DomainRight::Install));
              if (!dres) { err(dres.error()); return; }
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * CopyItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, CopyItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
                auto item = decode_item(BatchCapTransfer{r.dst}, buf);
                Status st = Status::Ok;
                u64 new_h = 0;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ci = item->get<ItemCopy>();
                  auto src = cap_lookup(dom.idx, ci.h);
                  if (!src) {
                    st = src.error().status();
                  } else if (!cap_can_transfer(*src)) {
                    st = Status::NotTransferable;
                  } else if (auto att = cap_attenuate_bits(*src, ci.mask); !att) {
                    st = Status::Invalid;
                  } else if (auto ins = cap_insert(dres->id.idx, *att); !ins) {
                    st = ins.error().status();
                  } else {
                    (void)cap_take(dom.idx, ci.h);
                    note_lease_rights_lost(*src, *att);
                    new_h = ins->raw();
                  }
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc, 0x10, new_h, 8)) { set_comp(bc.partial()); return; }
                if (st != Status::Ok) break;
              }
              set_comp(bc.done());
            },

            [&](const req::CapDestroy& r) noexcept {
              auto cap = cap_lookup(dom.idx, r.h);
              if (!cap) { err(cap.error()); return; }
              // C++ deviation: the handle's object generation is checked, so a handle to a destroyed
              // object cannot destroy whatever reuses its slot.
              if (const auto* mc = cap->get_if<MemoryCap>()) {
                if (!mc->rights.contains(MemoryRight::Destroy)) { err(CapError::InsufficientRights); return; }
                if (!arenas_.memories.get(mc->id)) { err(CapError::Revoked); return; }
                (void)cap_take(dom.idx, r.h);
                destroy_memory(hw, mc->id.idx);
                ok();
              } else if (const auto* rc = cap->get_if<RegionCap>()) {
                if (!rc->rights.contains(RegionRight::Destroy)) { err(CapError::InsufficientRights); return; }
                // The handle is consumed even if the destroy is refused (Swift order).
                (void)cap_take(dom.idx, r.h);
                if (!arenas_.regions.get(rc->id)) { err(CapError::Revoked); return; }
                if (auto dr = destroy_region_tree(hw, rc->id.idx); !dr) { err(dr.error()); return; }
                ok();
              } else if (const auto* ec = cap->get_if<EndpointCap>()) {
                if (!ec->rights.contains(EndpointRight::Destroy)) { err(CapError::InsufficientRights); return; }
                if (!arenas_.endpoints.get(ec->id)) { err(CapError::Revoked); return; }
                (void)cap_take(dom.idx, r.h);
                destroy_endpoint(hw, ec->id.idx);
                ok();
              } else if (const auto* sc = cap->get_if<SignalCap>()) {
                if (!sc->rights.contains(SignalRight::Destroy)) { err(CapError::InsufficientRights); return; }
                if (!arenas_.signals.get(sc->id)) { err(CapError::Revoked); return; }
                (void)cap_take(dom.idx, r.h);
                destroy_signal(hw, sc->id.idx);
                ok();
              } else if (const auto* wc = cap->get_if<WaitSetCap>()) {
                if (!wc->rights.contains(WaitSetRight::Destroy)) { err(CapError::InsufficientRights); return; }
                if (!arenas_.waitsets.get(wc->id)) { err(CapError::Revoked); return; }
                (void)cap_take(dom.idx, r.h);
                destroy_waitset(hw, wc->id.idx);
                ok();
              } else if (const auto* scc = cap->get_if<SchedCap>()) {
                if (!scc->rights.contains(SchedRight::Destroy)) { err(CapError::InsufficientRights); return; }
                if (!arenas_.scheds.get(scc->id)) { err(CapError::Revoked); return; }
                (void)cap_take(dom.idx, r.h);
                destroy_sched(scc->id.idx);
                ok();
              } else {
                err(CapError::InsufficientRights);
              }
            },

            [&](const req::DomainCreate& r) noexcept {
              const auto* parent = arenas_.domains.get_idx(dom.idx);
              if (parent == nullptr) { err(StateError::PeerDead); return; }
              if (policy_denies(dom.idx, parent->policy.spawn_domain, 1u)) {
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
                // `debug` takes Allow or Deny; DenyAndKill would let a target kill its debugger.
                if (!em || !sd || !hl || !bh || pw.reserved != 0 || pw.debug > 1u) {
                  err(ValidationError::InvalidFlags); return;
                }
                child_pol = DomainPolicy{*em, *sd, *hl, *bh,
                                         pw.debug == 0u ? PolicyRule::Allow : PolicyRule::Deny};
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
                  .trace_observers = parent->trace_observers,  // a session over the parent covers the child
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
              if (auto* pd = arenas_.domains.get_idx_mut(dom.idx)) {
                ++pd->children;
              }
              trace_emit(trace_event::kDomainCreate, child_id->idx, child_id->object_id(),
                         child_id->object_id(), r.frames.raw, obj_charge);
              ok(dom_h->raw(), reg_h->raw(), 0u);
            },

            [&](const req::DomainKill& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Kill));
              if (!dres) { err(dres.error()); return; }
              ok();
              begin_domain_teardown(hw, dres->id.idx, make_death(DeathCause::Killed, dom.object_id()));
            },

            [&](const req::DomainSetPolicy& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Policy));
              if (!dres) { err(dres.error()); return; }
              qstd::Array<u8, DomainPolicyWire::kSize> pbuf{};
              if (!hw.read_user(dom.idx, r.policy, pbuf)) {
                err(ValidationError::InvalidRange); return;
              }
              const auto pw = DomainPolicyWire::from_bytes(pbuf);
              auto em = policy_rule_from_wire(pw.exec_mint);
              auto sd = policy_rule_from_wire(pw.spawn_domain);
              auto hl = policy_rule_from_wire(pw.hardware_lease);
              auto bh = bad_handle_action_from_wire(pw.bad_handle);
              if (!em || !sd || !hl || !bh || pw.reserved != 0 || pw.debug > 1u) {
                err(ValidationError::InvalidFlags); return;
              }
              auto d = arenas_.domains.get_mut(dres->id);
              if (!d) { err(CapError::Revoked); return; }
              // `debug` is fixed at creation: a debuggee must not lock out its debugger.
              if (pw.debug != static_cast<u8>((*d)->policy.debug)) { err(ValidationError::Conflict); return; }
              const DomainPolicy new_pol{*em, *sd, *hl, *bh, (*d)->policy.debug};
              if (!new_pol.narrows((*d)->policy)) { err(PolicyError::Denied); return; }
              (*d)->policy = new_pol;
              ok();
            },

            [&](const req::DomainInfo& r) noexcept {
              if (r.selector != 0u) {
                // Death queries (docs/05 §12.2): the handle only has to be valid.
                auto obj = domain_handle_object(dom.idx, r.dom);
                if (!obj) { err(obj.error()); return; }
                auto view = domain_death_view(*obj);
                if (!view) { err(CapError::Revoked); return; }
                const DeathRecord& dr = view->death;
                const bool fatal_fault = death_has_fault(dr.cause);
                if (r.selector == 1u) {
                  ok(static_cast<u64>(view->phase), static_cast<u64>(dr.cause), dr.detail);
                } else if (r.selector == 2u) {
                  if (fatal_fault) ok((static_cast<u64>(dr.fault.fault_class) << 32u) | dr.fault.access, dr.fault.address, dr.fault.pc);
                  else ok(0u, 0u, 0u);
                } else {
                  if (fatal_fault) ok(dr.fault_thread, dr.fault.code, 0u);
                  else ok(0u, 0u, 0u);
                }
                return;
              }
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights::empty());
              if (!dres) { err(dres.error()); return; }
              auto d = arenas_.domains.get(dres->id);
              if (!d) { err(CapError::Revoked); return; }
              // A Dying domain reports no live threads (Swift `sysDomainInfo`).
              const u64 live = (*d)->phase == DomainPhase::Alive ? (*d)->live_threads : 0u;
              ok((*d)->budget.frames.used().raw, (*d)->budget.objects.used().raw, live);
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
              // Under a budgeted parent a child must charge it and have a budget (Swift).
              // C++ deviation: so too under a budgeted context the parent charges, since a trip
              // through TimeConstraint leaves a charging context itself unlimited.
              bool budgeted = !(*parent_rec)->unlimited();
              for (auto next = (*parent_rec)->charge_parent; next && !budgeted;) {
                const auto* anc = arenas_.scheds.get_idx(*next);
                if (anc == nullptr) break;
                budgeted = !anc->unlimited();
                next = anc->charge_parent;
              }
              if (budgeted && (!r.charge_parent || r.budget.holds<BudgetUnlimited>())) {
                err(PolicyError::Denied);
                return;
              }
              const FixedPriority init_prio =
                  (FixedPriority::default_priority() < parent_ceil.max_fixed_priority)
                      ? FixedPriority::default_priority()
                      : parent_ceil.max_fixed_priority;
              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto sid = arenas_.scheds.alloc(SchedRecord{
                  .owner = dom,
                  .priority = init_prio,
                  .ceiling = parent_ceil,
                  .replenish = replenishment_of(r.budget),
                  .charge_parent = r.charge_parent ? qstd::Optional<SlotIdx<SchedTag>>{sres->id.idx}
                                                   : qstd::nullopt,
              });
              if (!sid) { refund_objects(dom.idx, 1u); err(sid.error()); return; }
              link_owned(arenas_.scheds, &OwnedHeads::scheds, dom.idx, sid->idx);
              if (r.charge_parent) {
                if (auto* pm = arenas_.scheds.get_idx_mut(sres->id.idx)) ++pm->charged_children;
              }
              auto h = cap_insert(dom.idx, SchedCap{*sid, SchedRights::all()});
              if (!h) {
                unlink_owned(arenas_.scheds, &OwnedHeads::scheds, dom.idx, sid->idx);
                free_sched_record(sid->idx);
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
                (*s)->tc.reset();  // a TimeConstraint context becomes fixed and unlimited (Swift)
                const Priority new_prio = fp->priority.as_priority();
                KernelThreadStore ts{&arenas_};
                for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
                  auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
                  if (auto* t = arenas_.threads.get_idx_mut(tidx)) {
                    if (auto* act = t->lifecycle.get_if<ThreadActive>();
                        act != nullptr && act->sched && *act->sched == sres->id.idx) {
                      t->prio.base = new_prio;
                      if (auto* rdy = act->exec.get_if<ExecReady>()) {
                        rdy->queued_level = t->prio.effective();
                      }
                    }
                  }
                  rq_sync_k(ts, tidx);
                }
                ok();
              } else if (const auto* sb = r.op.get_if<SchedSetBudget>()) {
                // A charging child may not become unlimited (Swift). A new budget starts afresh
                // (used, window and throttle count reset) and releases the context's throttled
                // threads, re-throttling any whose chain is still spent elsewhere.
                if (sb->spec.holds<BudgetUnlimited>() && (*s)->charge_parent) {
                  err(PolicyError::Denied); return;
                }
                if ((*s)->tc) (*s)->priority = FixedPriority::default_priority();
                (*s)->tc.reset();
                (*s)->replenish = replenishment_of(sb->spec);
                rebase_bound_threads(sres->id.idx);
                spent_check_ = true;
                release_throttled(sres->id.idx);
                ok();
              } else if (const auto* st = r.op.get_if<SchedSetTimeConstraint>()) {
                if (!(*s)->ceiling.allow_time_constraint) { err(PolicyError::Denied); return; }
                const Constraint c{.budget = st->budget_ns, .constraint = st->constraint_ns,
                                   .period = st->period_ns};
                if (!tc_admits(sres->id.idx, c)) { err(ValidationError::Conflict); return; }
                (*s)->tc = c;
                (*s)->replenish.reset();
                rebase_bound_threads(sres->id.idx);
                spent_check_ = true;
                release_throttled(sres->id.idx);
                ok();
              } else if (const auto* fb = r.op.get_if<SchedBindWorkqueueFeedback>()) {
                auto sig = resolve_signal(dom.idx, fb->signal, SignalRights(SignalRight::Raise));
                if (!sig) { err(sig.error()); return; }
                (*s)->feedback = FeedbackBinding{.signal = sig->id, .target_concurrency = fb->target_concurrency};
                ok();
              } else {
                (*s)->feedback.reset();  // SchedClearWorkqueueFeedback
                ok();
              }
            },

            // SCHED_INFO, with the result layout of the original Quark ABI v1 kernel:
            //   Time     -> (CPU ns consumed by this context and its charging children,
            //                budget throttles, started threads bound to it)
            //   Class    -> Fixed: (0, priority, 0)  [TimeConstraint is not supported]
            //   Feedback -> (runnable, blocked, raises) of bound workqueue feedback; none can
            //               be bound yet (SCHED_CONFIGURE returns UNSUPPORTED), so (0, 0, 0)
            // Throttles stay 0 until replenishing budgets are enforced.
            [&](const req::SchedInfo& r) noexcept {
              auto sres = resolve_sched(dom.idx, r.sched, SchedRights(SchedRight::Info));
              if (!sres) { err(sres.error()); return; }
              auto s = arenas_.scheds.get(sres->id);
              if (!s) { err(CapError::Revoked); return; }
              switch (r.query) {
                case SchedQuery::Time:
                  ok((*s)->runtime_ns, (*s)->replenish ? (*s)->replenish->throttles : 0u,
                     count_bound_threads(sres->id.idx));
                  return;
                case SchedQuery::Class:
                  if ((*s)->tc) {
                    ok((*s)->tc->misses, kTimeConstraintPriority, 1u);
                  } else {
                    ok(0u, (*s)->priority.raw(), 0u);
                  }
                  return;
                case SchedQuery::Feedback:
                  if (const auto& f = (*s)->feedback) {
                    ok(f->runnable, f->blocked, f->raises);
                  } else {
                    ok(0u, 0u, 0u);
                  }
                  return;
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
                // Rebinding takes a throttled thread off its throttle list; the next entry
                // re-checks the new chain (Swift).
                const bool was_throttled =
                    act->exec.holds<ExecBlocked>() &&
                    act->exec.get<ExecBlocked>().reason.holds<BlockThrottled>();
                if (was_throttled) unlink_throttled(tres->id.idx);
                spent_check_ = true;
                act->sched = sres->id.idx;
                (*t)->prio.base = (*s)->base_priority();
                if (was_throttled) {
                  unthrottle_to_runnable(tres->id.idx);
                } else if (auto* rdy = act->exec.get_if<ExecReady>()) {
                  rdy->queued_level = (*t)->prio.effective();
                  KernelThreadStore ts{&arenas_};
                  rq_sync_k(ts, tres->id.idx);
                }
              } else {
                err(ValidationError::InvalidRange);  // not started, or dying (Swift)
                return;
              }
              ok();
            },

            [&](const req::ThreadCreate& r) noexcept {
              // pc and sp must lie below the top of the user range (Swift `belowUserHi`).
              if (!below_user_hi(r.pc) || !below_user_hi(r.sp)) {
                err(ValidationError::InvalidRange);
                return;
              }
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Thread));
              if (!dres) { err(dres.error()); return; }
              // A thread costs 3 objects: itself plus its preallocated fault and fault-call
              // records (Swift `createThreadInDomain`).
              if (auto c = charge_objects(dres->id.idx, kThreadObjects); !c) { err(c.error()); return; }
              auto slots = alloc_thread_fault_slots(dres->id);
              if (!slots) { refund_objects(dres->id.idx, kThreadObjects); err(slots.error()); return; }
              auto new_tid = arenas_.threads.alloc(ThreadRecord{
                  .domain = dres->id,
                  .placement = PlacementFloating{CpuId::boot()},
                  .lifecycle = ThreadCreated{r.pc, r.sp, r.arg},
                  .rq = RqLink::none(),
                  .last_completion = Completion{},
                  .fault_slot = slots->fault,
                  .fault_call_slot = slots->call,
              });
              if (!new_tid) {
                release_call(slots->call);
                arenas_.faults.release(slots->fault);
                refund_objects(dres->id.idx, kThreadObjects);
                err(new_tid.error());
                return;
              }
              if (auto* target_d = arenas_.domains.get_idx_mut(dres->id.idx)) {
                ++target_d->live_threads;
              }
              link_owned(arenas_.threads, &OwnedHeads::threads, dres->id.idx, new_tid->idx);
              auto h = cap_insert(dom.idx, ThreadCap{*new_tid, ThreadRights::all()});
              if (!h) {
                if (auto* target_d = arenas_.domains.get_idx_mut(dres->id.idx)) {
                  if (target_d->live_threads > 0) --target_d->live_threads;
                }
                unlink_owned(arenas_.threads, &OwnedHeads::threads, dres->id.idx, new_tid->idx);
                arenas_.threads.release(new_tid->idx);
                release_call(slots->call);
                arenas_.faults.release(slots->fault);
                refund_objects(dres->id.idx, kThreadObjects);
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
              // Swift order: the pinned CPU is range-checked before the thread's state.
              const auto* pin = r.cpu.get_if<StartCpuPinned>();
              if (pin != nullptr && pin->cpu.index() >= config_.cpus) {
                err(ValidationError::InvalidRange);
                return;
              }
              auto s = arenas_.scheds.get(sres->id);
              auto t = arenas_.threads.get_mut(tres->id);
              if (!s || !t) { err(CapError::Revoked); return; }
              const auto* created = (*t)->lifecycle.get_if<ThreadCreated>();
              if (created == nullptr) { err(StateError::AlreadyStarted); return; }
              const UserPtr pc = created->entry_pc;
              const UserPtr sp = created->stack_sp;
              const u64 arg0 = created->arg0;

              if (pin != nullptr) {
                (*t)->placement = PlacementPinned{pin->cpu};
              } else {
                (*t)->placement = PlacementFloating{CpuId::boot()};  // floating home: boot CPU
              }
              hw.thread_init(tres->id.idx, pc, sp, arg0);
              (*t)->prio.base = (*s)->base_priority();
              (*t)->lifecycle = ThreadActive{sres->id.idx, ExecReady{(*t)->prio.effective()}, now_};
              KernelThreadStore ts{&arenas_};
              rq_sync_k(ts, tres->id.idx);
              spent_check_ = true;  // Swift `sysThreadStart`
              ok();
            },

            [&](const req::ThreadYield&) noexcept {
              ok();
              demote_running_to_ready(cpu, tid, true);
            },

            [&](const req::ThreadExit& r) noexcept {
              ok();
              terminate_running_thread(hw, cpu, tid, r.code);
              teardown_if_no_live_threads(hw, dom.idx, make_death(DeathCause::Exited, r.code));
            },

            [&](const req::ThreadSetTls& r) noexcept {
              if ((r.tls0 && !below_user_hi(*r.tls0)) || (r.tls1 && !below_user_hi(*r.tls1))) {
                err(ValidationError::InvalidRange);
                return;
              }
              hw.thread_set_tls(tid.idx, r.tls0, r.tls1);
              ok();
            },

            [&](const req::ThreadSuspend& r) noexcept {
              auto tres = resolve_thread(dom.idx, r.thread, ThreadRights(ThreadRight::Suspend));
              if (!tres) { err(tres.error()); return; }
              if (tres->id == tid) { err(ValidationError::InvalidRange); return; }
              auto t_res = arenas_.threads.get(tres->id);
              if (!t_res) { err(CapError::Revoked); return; }
              if ((*t_res)->lifecycle.holds<ThreadDying>()) { err(CapError::Revoked); return; }
              const auto* act0 = (*t_res)->lifecycle.get_if<ThreadActive>();
              if (act0 == nullptr) { err(ValidationError::InvalidRange); return; }
              const u16 cur_cnt = stop_count(act0->stop);
              if (cur_cnt == 0xFFFFu) { err(ResourceError::ArenaExhausted); return; }
              const u16 next_cnt = static_cast<u16>(cur_cnt + 1u);

              if (auto c = charge_objects(dom.idx, 1u); !c) { err(c.error()); return; }
              auto tok_id = arenas_.suspends.alloc(SuspendRecord{tres->id, dom, r.mode});
              if (!tok_id) { refund_objects(dom.idx, 1u); err(tok_id.error()); return; }
              auto h = cap_insert(dom.idx, SuspendCap{*tok_id, TokenRights::all()});
              if (!h) {
                arenas_.suspends.release(tok_id->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }

              bool stopping = false;
              if (auto tm = arenas_.threads.get_mut(tres->id)) {
                if (auto* act = (*tm)->lifecycle.get_if<ThreadActive>()) {
                  if (const auto* run = act->exec.get_if<ExecRunning>()) {
                    const bool prev_settle =
                        act->stop.holds<StopStopping>() && act->stop.get<StopStopping>().settle;
                    act->stop = StopStopping{next_cnt, (r.mode == SuspendMode::SettleSyscall) || prev_settle};
                    kick_cpu(hw, run->cpu);
                    stopping = true;
                  } else if (act->exec.holds<ExecReady>()) {
                    act->stop = StopStopped{next_cnt};
                    act->exec = ExecBlocked{BlockStopped{}, qstd::nullopt};
                  } else {
                    act->stop = StopStopped{next_cnt};
                  }
                }
              }
              // Swift leaves a parked target's run-queue entry for `bestReadyFor` / `rqSync` to
              // drop lazily; the run queue is part of the checked state, so neither re-syncs.
              if (stopping) {
                // The target is running on another CPU: wait until it has stopped; the token
                // is the completion then (Swift).
                if (auto cm = arenas_.threads.get_mut(tid)) {
                  if (auto* cact = (*cm)->lifecycle.get_if<ThreadActive>()) {
                    cact->exec = ExecBlocked{BlockSuspending{tres->id, *h}, qstd::nullopt};
                  }
                }
                sw_push(tid.idx);
                current_[cpu.index()].reset();
                return;
              }
              ok(h->raw());
            },

            [&](const req::ThreadReadState& r) noexcept {
              auto tres = resolve_thread(dom.idx, r.thread, ThreadRights(ThreadRight::StateRead));
              if (!tres) { err(tres.error()); return; }
              auto t_res = arenas_.threads.get(tres->id);
              if (!t_res) { err(CapError::Revoked); return; }
              const auto* act = (*t_res)->lifecycle.get_if<ThreadActive>();
              if (act == nullptr || (!stop_is_stopped(act->stop) && !act->exec.holds<ExecInFault>())) {
                err(StateError::NotStopped); return;
              }
              const usize need = hw.state_len(r.flavor);
              if (static_cast<usize>(r.len) < need || need > kStateImageMax) {
                err(ValidationError::InvalidRange); return;
              }
              qstd::Array<u8, kStateImageMax> img{};
              const usize n = hw.state_read(tres->id.idx, r.flavor, qstd::Span<u8>(img.data(), need));
              if (!hw.write_user(dom.idx, r.buf, qstd::Span<const u8>(img.data(), n))) {
                err(ValidationError::InvalidRange); return;
              }
              ok(static_cast<u64>(n));
            },

            [&](const req::ThreadWriteState& r) noexcept {
              auto tres = resolve_thread(dom.idx, r.thread, ThreadRights(ThreadRight::StateWrite));
              if (!tres) { err(tres.error()); return; }
              auto t_res = arenas_.threads.get(tres->id);
              if (!t_res) { err(CapError::Revoked); return; }
              const auto* act = (*t_res)->lifecycle.get_if<ThreadActive>();
              if (act == nullptr || (!stop_is_stopped(act->stop) && !act->exec.holds<ExecInFault>())) {
                err(StateError::NotStopped); return;
              }
              const bool settled =
                  act->exec.holds<ExecInFault>() ||
                  (act->exec.holds<ExecBlocked>() &&
                   act->exec.get<ExecBlocked>().reason.holds<BlockStopped>());
              if (!settled) { err(StateError::Busy); return; }
              const usize need = hw.state_len(r.flavor);
              if (static_cast<usize>(r.len) < need || need > kStateImageMax) {
                err(ValidationError::InvalidRange); return;
              }
              qstd::Array<u8, kStateImageMax> img{};
              if (!hw.read_user(dom.idx, r.buf, qstd::Span<u8>(img.data(), need))) {
                err(ValidationError::InvalidRange); return;
              }
              if (auto wr = hw.state_write(tres->id.idx, r.flavor, qstd::Span<const u8>(img.data(), need));
                  !wr) {
                err(wr.error()); return;
              }
              ok();
            },

            [&](const req::ThreadInterrupt& r) noexcept {
              auto tres = resolve_thread(dom.idx, r.thread, ThreadRights(ThreadRight::Suspend));
              if (!tres) { err(tres.error()); return; }
              auto t_res = arenas_.threads.get(tres->id);
              if (!t_res) { err(CapError::Revoked); return; }
              const auto* act0 = (*t_res)->lifecycle.get_if<ThreadActive>();
              if (act0 == nullptr || (!stop_is_stopped(act0->stop) && !act0->exec.holds<ExecInFault>())) {
                err(StateError::NotStopped); return;
              }
              if (const auto* blk = act0->exec.get_if<ExecBlocked>()) {
                if (blk->reason.holds<BlockIpcReply>()) { err(StateError::Busy); return; }
                // A throttled thread has no wait to interrupt (Swift leaves it alone).
                if (!blk->reason.holds<BlockStopped>() && !blk->reason.holds<BlockThrottled>()) {
                  if (const auto* aw = blk->reason.get_if<BlockAddrWait>()) {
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
                  // Read before `exec` is overwritten.
                  qstd::Optional<HandleId> unreported{};
                  if (const auto* sw = blk->reason.get_if<BlockSuspending>()) unreported = sw->token;
                  qstd::Optional<SlotIdx<DomainTag>> waiter_dom{};
                  if (auto tm = arenas_.threads.get_mut(tres->id)) {
                    waiter_dom = (*tm)->domain.idx;
                    if (auto* act = (*tm)->lifecycle.get_if<ThreadActive>()) {
                      (*tm)->last_completion = with_replied_prior(act->exec, Completion{Status::Interrupted, 0, 0, 0});
                      act->exec = ExecBlocked{BlockStopped{}, qstd::nullopt};
                    }
                  }
                  // C++ deviation: the waiter never learned this token, so the suspend is undone.
                  if (unreported && waiter_dom) {
                    sw_unlink(tres->id.idx);
                    drop_suspend_token(*waiter_dom, *unreported);
                  }
                }
              } else if (const auto* inf = act0->exec.get_if<ExecInFault>()) {
                // Withdraw a still-queued fault call so no server receives a stale fault.
                arenas_.faults.revoke_handles(inf->token.idx);
                if (const auto* tr = arenas_.threads.get_idx(tres->id.idx)) withdraw_queued_fault_call(*tr);
                if (auto tm = arenas_.threads.get_mut(tres->id)) {
                  const Priority prio = (*tm)->prio.effective();
                  if (auto* act = (*tm)->lifecycle.get_if<ThreadActive>()) {
                    act->exec = stop_is_stopped(act->stop)
                                    ? ExecState{ExecBlocked{BlockStopped{}, qstd::nullopt}}
                                    : ExecState{ExecReady{prio}};
                  }
                }
                KernelThreadStore ts{&arenas_};
                rq_sync_k(ts, tres->id.idx);
              }
              ok();
            },

            [&](const req::FaultBind& r) noexcept {
              qstd::Optional<GenId<EndpointTag>> ep_id{};
              if (r.endpoint) {
                auto eres = resolve_endpoint(dom.idx, *r.endpoint, EndpointRights(EndpointRight::Call));
                if (!eres) { err(eres.error()); return; }
                ep_id = eres->id;
              }
              auto cap = cap_lookup(dom.idx, r.target);
              if (!cap) { err(cap.error()); return; }
              if (const auto* tc = cap->get_if<ThreadCap>()) {
                if (!tc->rights.contains(ThreadRight::FaultBind)) { err(CapError::InsufficientRights); return; }
                auto tm = arenas_.threads.get_mut(tc->id);
                if (!tm) { err(CapError::Revoked); return; }
                const u64 next_ep = (*tm)->fault_binding ? ((*tm)->fault_binding->epoch + 1u) : 1u;
                (*tm)->fault_binding = ep_id ? qstd::Optional<FaultBinding>{FaultBinding{*ep_id, next_ep}}
                                             : qstd::nullopt;
                ok();
              } else if (const auto* dc = cap->get_if<DomainCap>()) {
                if (!dc->rights.contains(DomainRight::FaultBind)) { err(CapError::InsufficientRights); return; }
                auto dm = arenas_.domains.get_mut(dc->id);
                if (!dm || (*dm)->phase != DomainPhase::Alive) { err(CapError::Revoked); return; }
                const u64 next_ep = (*dm)->fault_binding ? ((*dm)->fault_binding->epoch + 1u) : 1u;
                (*dm)->fault_binding = ep_id ? qstd::Optional<FaultBinding>{FaultBinding{*ep_id, next_ep}}
                                             : qstd::nullopt;
                ok();
              } else {
                err(CapError::KindMismatch);
              }
            },

            [&](const req::FaultResolve& r) noexcept {
              auto fres = resolve_fault(dom.idx, r.token, FaultRights(FaultRight::Resolve));
              if (!fres) { err(fres.error()); return; }
              (void)cap_take(dom.idx, r.token);
              ok();
              trace_emit_thread(trace_event::kFaultResolve, tid,
                                r.disposition.holds<FaultResume>() ? 0u
                                : r.disposition.holds<FaultEmulateReturn>() ? 1u
                                : r.disposition.holds<FaultTryNext>() ? 2u : 3u);
              apply_fault_disposition(hw, fres->id, r.disposition);
            },

            // TRACE_OPEN / TRACE_CTL / TRACE_READ (docs/05 §11.2).
            [&](const req::TraceOpen& r) noexcept {
              if (arenas_.traces.capacity() == 0) { err(ValidationError::Unsupported); return; }
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Debug));
              if (!dres) { err(dres.error()); return; }
              if (r.scope == TraceScope::Global && !(dres->id == root_domain_)) {
                err(CapError::InsufficientRights); return;
              }
              // A domain other than the root may hold at most half the slots (at least one), so it
              // cannot starve the others of sessions.
              if (dom != root_domain_) {
                u32 held = 0;
                for (usize i = 0; i < arenas_.traces.high_water(); ++i) {
                  const auto* tr = arenas_.traces.get_idx(*SlotIdx<TraceTag>::from_raw(static_cast<u32>(i)));
                  if (tr != nullptr && tr->opener == dom) ++held;
                }
                const u32 limit = arenas_.traces.capacity() / 2 > 0 ? static_cast<u32>(arenas_.traces.capacity() / 2) : 1u;
                if (held >= limit) { err(ResourceError::BudgetExceeded); return; }
              }
              auto sid = arenas_.traces.alloc(TraceRecord{
                  .scope = r.scope, .scope_domain = dres->id, .opener = dom, .class_mask = r.mask});
              if (!sid || sid->idx.raw() >= 8) {
                if (sid) arenas_.traces.release(sid->idx);
                err(StateError::Busy); return;
              }
              auto h = cap_insert(dom.idx, TraceCap{*sid, TraceRights::all()});
              if (!h) {
                arenas_.traces.release(sid->idx);
                err(h.error()); return;
              }
              if (r.scope == TraceScope::Subtree) {
                trace_mark_subtree(sid->idx.raw(), dres->id.idx, true);
              } else {
                trace_global_ = static_cast<u8>(trace_global_ | (1u << sid->idx.raw()));
              }
              ok(h->raw());
            },

            [&](const req::TraceCtl& r) noexcept {
              auto tres = resolve_trace(dom.idx, r.trace, TraceRights(TraceRight::Control));
              if (!tres) { err(tres.error()); return; }
              auto* t = arenas_.traces.get_idx_mut(tres->id.idx);
              if (t == nullptr) { err(CapError::Revoked); return; }
              const u32 slot = tres->id.idx.raw();
              const u8 bit = static_cast<u8>(1u << slot);
              const u64 ring = trace_ring_len();
              switch (r.op) {
                case TraceOp::Start:
                case TraceOp::Stop:
                case TraceOp::Reset:
                  if (r.arg != 0) { err(ValidationError::InvalidFlags); return; }
                  break;
                case TraceOp::SetMask:
                  if ((r.arg & ~u64{kTraceClassMask}) != 0) { err(ValidationError::InvalidFlags); return; }
                  break;
                case TraceOp::SetWatermark:
                  if (r.arg < 1 || r.arg > ring) { err(ValidationError::InvalidRange); return; }
                  break;
                case TraceOp::SetMode:
                  if (r.arg > 1) { err(ValidationError::InvalidFlags); return; }
                  break;
              }
              switch (r.op) {
                case TraceOp::Start:
                  t->started = true;
                  trace_started_ = static_cast<u8>(trace_started_ | bit);
                  break;
                case TraceOp::Stop:
                  t->started = false;
                  trace_started_ = static_cast<u8>(trace_started_ & ~bit);
                  break;
                case TraceOp::SetMask: t->class_mask = static_cast<u16>(r.arg); break;
                case TraceOp::Reset:
                  t->head = 0; t->count = 0; t->dropped = 0;
                  t->overflow_raised = false; t->readable_raised = false;
                  break;
                case TraceOp::SetWatermark:
                  t->watermark = static_cast<u32>(r.arg);
                  if (t->count >= t->watermark && !t->readable_raised) {
                    t->readable_raised = true;
                    trace_readable_pending_ = static_cast<u8>(trace_readable_pending_ | bit);
                  }
                  break;
                case TraceOp::SetMode: t->overwrite = r.arg == 1; break;
              }
              ok();
            },

            [&](const req::TraceRead& r) noexcept {
              auto tres = resolve_trace(dom.idx, r.trace, TraceRights(TraceRight::Read));
              if (!tres) { err(tres.error()); return; }
              auto* t = arenas_.traces.get_idx_mut(tres->id.idx);
              if (t == nullptr) { err(CapError::Revoked); return; }
              auto ring = trace_ring_of(tres->id.idx.raw());
              const u32 cap = static_cast<u32>(ring.size());
              constexpr u32 kChunk = 8;
              u32 copied = 0;
              const u32 want = r.max < t->count ? r.max : t->count;
              while (copied < want) {
                const u32 n = (want - copied) < kChunk ? (want - copied) : kChunk;
                qstd::Array<u8, kChunk * kTraceRecordSize> buf{};
                for (u32 k = 0; k < n; ++k) {
                  const TraceEntry& e = ring[(t->head + k) % cap];
                  qstd::Span<u8> o(buf.data() + k * kTraceRecordSize, kTraceRecordSize);
                  write_u64_le(o, 0x00, e.timestamp_ns);
                  write_u32_le(o, 0x08, e.seq);
                  o[0x0C] = static_cast<u8>(e.event & 0xFFu);
                  o[0x0D] = static_cast<u8>(e.event >> 8u);
                  o[0x0E] = static_cast<u8>(e.cpu & 0xFFu);
                  o[0x0F] = static_cast<u8>(e.cpu >> 8u);
                  write_u64_le(o, 0x10, e.subject);
                  write_u64_le(o, 0x18, e.arg0);
                  write_u64_le(o, 0x20, e.arg1);
                  write_u64_le(o, 0x28, e.arg2);
                }
                auto dst = r.buf.checked_add(static_cast<u64>(copied) * kTraceRecordSize);
                if (!dst || !hw.write_user(dom.idx, *dst, qstd::Span<const u8>(buf.data(), n * kTraceRecordSize))) {
                  if (copied == 0) { err(ValidationError::InvalidRange); return; }
                  break;  // a short read: what was copied is consumed, the rest stays buffered
                }
                t->head = (t->head + n) % cap;
                t->count -= n;
                copied += n;
              }
              const u64 dropped = t->dropped;
              t->dropped = 0;
              t->overflow_raised = false;
              if (t->count < t->watermark) t->readable_raised = false;
              ok(copied, dropped, t->next_seq);
            },

            // DOMAIN_ENUM (docs/05 §7.2): list a domain's threads, capabilities, mappings or children.
            [&](const req::DomainEnum& r) noexcept {
              auto res = sys_domain_enum(hw, dom, r);
              if (!res) { err(res.error()); return; }
              ok(res->written, res->next, res->total);
            },

            // DEBUG_ATTACH (docs/05 §7.3).
            [&](const req::DebugAttach& r) noexcept {
              auto res = sys_debug_attach(hw, dom, r);
              if (!res) { err(res.error()); return; }
              ok(*res);
            },

            // THREAD_INFO (docs/05 §7.1): read-only queries on one thread. `Exit` needs the death
            // records of §12, which do not exist yet, so it is UNSUPPORTED.
            [&](const req::ThreadInfo& r) noexcept {
              if (r.query == ThreadQuery::Exit) {
                // Why the thread died, from the live record (still running: all zero) or the
                // obituary ring (§12.1). Only the handle and its StateRead right are needed.
                auto h = thread_handle_object(dom.idx, r.thread, ThreadRights(ThreadRight::StateRead));
                if (!h) { err(h.error()); return; }
                if (arenas_.threads.get(h->id)) { ok(0u, 0u, 0u); return; }
                const ObituaryRecord* o = obituary_find(h->id.object_id(), true);
                if (o == nullptr) { err(CapError::Revoked); return; }
                const bool fault_death = death_has_fault(o->death.cause);
                ok(static_cast<u64>(o->death.cause), o->death.detail, fault_death ? o->death.fault.pc : 0u);
                return;
              }
              auto tres = resolve_thread(dom.idx, r.thread, ThreadRights(ThreadRight::StateRead));
              if (!tres) { err(tres.error()); return; }
              const auto* t = arenas_.threads.get_idx(tres->id.idx);
              if (t == nullptr || !arenas_.threads.get(tres->id)) { err(CapError::Revoked); return; }
              const auto* act = t->lifecycle.get_if<ThreadActive>();
              switch (r.query) {
                case ThreadQuery::State: {
                  const auto ps = pack_thread_state(*t);
                  ok(ps.state, ps.block, ps.cpu);
                  break;
                }
                case ThreadQuery::Times:
                  ok(t->stats.run_ns, t->stats.last_dispatch_ns, t->stats.switches_in);
                  break;
                case ThreadQuery::Sched: {
                  u64 sched_id = 0;
                  if (act != nullptr && act->sched) {
                    if (auto sid = arenas_.scheds.gen_id(*act->sched)) sched_id = sid->object_id();
                  }
                  ok(sched_id, t->prio.effective().raw, t->prio.base.raw);
                  break;
                }
                case ThreadQuery::Owner: {
                  u64 fault_ep = 0;
                  if (t->fault_binding) fault_ep = t->fault_binding->endpoint.object_id();
                  ok(t->domain.object_id(), tres->id.object_id(), fault_ep);
                  break;
                }
                case ThreadQuery::Exit:
                  break;  // handled above, before the thread has to be alive
              }
            },

            // KSTATS (docs/05 §9). The kernel-global sets need a `Debug` capability whose object is
            // the root domain; the check is on the object, never on the caller. The `Domain` set
            // needs `Debug` on the handle's domain only, and `DomainPolicy.debug == Deny` blocks it.
            [&](const req::KStats& r) noexcept {
              auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Debug));
              if (!dres) { err(dres.error()); return; }
              if (r.set != KStatSet::Domain && !(dres->id == root_domain_)) {
                err(CapError::InsufficientRights); return;
              }
              qstd::Array<u8, kKStatMax> img{};
              usize size = 0;
              u64 count = 0;
              if (r.set == KStatSet::Arena) {
                count = kKStatArenaCount;
                if (r.index >= kKStatArenaCount) { err(ValidationError::OutOfRange); return; }
                size = kKStatArenaSize;
                const auto fill = [&](const auto& arena) noexcept {
                  const auto c = arena.census();
                  qstd::Span<u8> o(img.data(), size);
                  write_u32_le(o, 0x00, static_cast<u32>(arena.capacity()));
                  write_u32_le(o, 0x04, c.occupied);
                  write_u32_le(o, 0x08, c.unnamed);
                  write_u32_le(o, 0x0C, c.retired);
                  write_u32_le(o, 0x10, arena.peak_live());
                  write_u32_le(o, 0x14, 0);
                  write_u64_le(o, 0x18, arena.alloc_failures());
                };
                switch (r.index) {
                  case 0: fill(arenas_.domains); break;
                  case 1: fill(arenas_.threads); break;
                  case 2: fill(arenas_.scheds); break;
                  case 3: fill(arenas_.memories); break;
                  case 4: fill(arenas_.page_chunks); break;
                  case 5: fill(arenas_.regions); break;
                  case 6: fill(arenas_.mappings); break;
                  case 7: fill(arenas_.cap_chunks); break;
                  case 8: fill(arenas_.cap_dirs); break;
                  case 9: fill(arenas_.endpoints); break;
                  case 10: fill(arenas_.calls); break;
                  case 11: fill(arenas_.signals); break;
                  case 12: fill(arenas_.waitsets); break;
                  case 13: fill(arenas_.regs); break;
                  case 14: fill(arenas_.addr_recs); break;
                  case 15: fill(arenas_.suspends); break;
                  case 16: fill(arenas_.faults); break;
                  case 17: fill(arenas_.leases); break;
                  case 18: fill(arenas_.windows); break;
                  case 19: fill(arenas_.lines); break;
                  case 20: fill(arenas_.streams); break;
                  case 21: fill(arenas_.loans); break;
                  case 22: fill(arenas_.traps); break;
                  case 23: fill(arenas_.parts); break;
                  case 24: break;  // debug_states (§5): not present, reported as all zero
                  default: fill(arenas_.traces); break;
                }
              } else if (r.set == KStatSet::Domain) {
                count = 1;
                if (r.index != 0) { err(ValidationError::OutOfRange); return; }
                const auto* d = arenas_.domains.get_idx(dres->id.idx);
                if (d == nullptr) { err(CapError::Revoked); return; }
                if (d->policy.debug != PolicyRule::Allow) { err(PolicyError::Denied); return; }
                size = kKStatDomainSize;
                // An unlimited quota is not tracked: its used and high-water are 0 and its quota
                // reads 0xFFFFFFFF.
                const auto lim = [](const auto& quota) noexcept -> u32 {
                  return quota.limit() ? quota.limit()->raw : 0xFFFF'FFFFu;
                };
                qstd::Span<u8> o(img.data(), size);
                write_u32_le(o, 0x00, d->budget.frames.used().raw);
                write_u32_le(o, 0x04, lim(d->budget.frames));
                write_u32_le(o, 0x08, d->stats.frames_high_water);
                write_u32_le(o, 0x0C, d->budget.objects.used().raw);
                write_u32_le(o, 0x10, lim(d->budget.objects));
                write_u32_le(o, 0x14, d->stats.objects_high_water);
                write_u32_le(o, 0x18, d->phase == DomainPhase::Alive ? d->live_threads : 0u);
                write_u32_le(o, 0x1C, d->live_caps);
                write_u64_le(o, 0x20, d->stats.faults_delivered);
                write_u64_le(o, 0x28, d->stats.bad_handle_events);
              } else if (r.set == KStatSet::Cpu) {
                count = config_.cpus;
                if (r.index >= config_.cpus) { err(ValidationError::OutOfRange); return; }
                size = kKStatCpuSize;
                const CpuStats& cs = cpu_stats_[r.index];
                qstd::Span<u8> o(img.data(), size);
                write_u64_le(o, 0x00, cs.syscalls);
                write_u64_le(o, 0x08, cs.faults);
                write_u64_le(o, 0x10, cs.timer_irqs);
                write_u64_le(o, 0x18, cs.line_irqs);
                write_u64_le(o, 0x20, cs.context_switches);
                write_u64_le(o, 0x28, cs.entries);
                write_u64_le(o, 0x30, cs.ipis_sent);
                write_u64_le(o, 0x38, cs.ipis_received);
                write_u64_le(o, 0x40, cs.tlb_flushes);
                write_u64_le(o, 0x48, cs.flush_failures);
                write_u64_le(o, 0x50, cs.step_yields);
                write_u64_le(o, 0x58, cs.idle_ns);
                write_u64_le(o, 0x60, cs.busy_ns);
                write_u64_le(o, 0x68, cs.deadline_misses);
              } else {
                count = 1;
                if (r.index != 0) { err(ValidationError::OutOfRange); return; }
                size = kKStatFramesSize;
                const auto c = arenas_.frames.census();
                // Reserved frames are counted out of `allocated`; the peak also includes them.
                const u32 peak = arenas_.frames.peak_used() > c.reserved
                                     ? arenas_.frames.peak_used() - c.reserved : 0u;
                qstd::Span<u8> o(img.data(), size);
                write_u32_le(o, 0x00, c.total);
                write_u32_le(o, 0x04, c.free);
                write_u32_le(o, 0x08, c.allocated);
                write_u32_le(o, 0x0C, c.reserved);
                write_u32_le(o, 0x10, c.shared);
                write_u32_le(o, 0x14, c.dma_pinned);
                write_u32_le(o, 0x18, peak > c.allocated ? peak : c.allocated);
                write_u32_le(o, 0x1C, 0);  // pt_pages_used: page tables are the HAL's, not counted
                write_u32_le(o, 0x20, 0);  // pt_pages_capacity
                write_u32_le(o, 0x24, 0);
                write_u64_le(o, 0x28, arenas_.frames.alloc_failures());
              }
              // A buffer too small for the struct is a probe: OK, nothing written, count in r1.
              if (static_cast<usize>(r.len) < size || !r.buf) { ok(0, count, 0); return; }
              if (!hw.write_user(dom.idx, *r.buf, qstd::Span<const u8>(img.data(), size))) {
                err(ValidationError::InvalidRange); return;
              }
              ok(static_cast<u64>(size), count, 0);
            },

            [&](const auto&) noexcept { handled = false; },
        },
        decoded);
    return handled;
  }
};

}  // namespace quark::core

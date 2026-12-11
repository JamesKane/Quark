// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel_ipc;

import quark.std;
import quark.abi;
import :arena;
import :hw;
import :cap;
import :run_queue;
import :records;
import :kernel_state;
import :kernel_mem;

export namespace quark::core {

class KernelIpcBase : protected KernelMemBase {
 protected:
  using KernelMemBase::KernelMemBase;

  // -------------------------------------------------------------------------
  // IPC, Signal, WaitSet, AddrWait & Priority Inheritance Helpers
  // -------------------------------------------------------------------------
  static constexpr u32 kMaxPiDepth = 4;

  /// Swift `withRepliedPrior` (doc 02 §IPC): when the receive half of REPLY_RECV fails after the
  /// reply went out, `r1 = 1`, whether it fails at once or later (timeout, endpoint destroyed,
  /// interrupt).
  static constexpr Completion with_replied_prior(const ExecState& exec, Completion comp) noexcept {
    if (comp.status == Status::Ok) return comp;
    const auto* blk = exec.get_if<ExecBlocked>();
    const auto* rcv = blk ? blk->reason.get_if<BlockIpcReceive>() : nullptr;
    if (rcv != nullptr && rcv->replied_prior) comp.r1 = 1u;
    return comp;
  }

  void wake_thread_with_completion(GenId<ThreadTag> tid, Completion comp) noexcept {
    auto t = arenas_.threads.get_mut(tid);
    if (!t) return;
    if (const auto* act0 = (*t)->lifecycle.get_if<ThreadActive>()) comp = with_replied_prior(act0->exec, comp);
    (*t)->last_completion = comp;
    if (auto* act = (*t)->lifecycle.get_if<ThreadActive>()) {
      if (act->exec.holds<ExecBlocked>()) {
        act->exec = ExecReady{(*t)->prio.effective()};
        if (act->arrival < now_) act->arrival = now_;  // Swift: max(arrival, now)
        KernelThreadStore ts{&arenas_};
        rq_sync_k(ts, tid.idx);
        {
          const auto waker = trace_started_ != 0 ? current_[stats_cpu_.index()] : qstd::nullopt;
          trace_emit_thread(trace_event::kSchedWake, tid, tid.object_id(), waker ? waker->object_id() : 0u);
        }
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
    release_call(call_id.idx);
    if (call.phase == CallPhaseKind::InProgress) {
      refund_objects(call.caller_domain.idx, 1u);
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

    const Capability token_cap = [&]() noexcept -> Capability {
      if (const auto* kf = call.origin.get_if<CallOriginKernelFault>()) {
        return FaultCap{kf->fault, FaultRights::all()};
      }
      return ReplyCap{*call_gid, ReplyRights::all()};
    }();
    auto token_h = cap_insert(server_dom.idx, token_cap);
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
    msg.flags = call.origin.holds<CallOriginKernelFault>() ? kMsgFlagKernelFault : u8{0};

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
              if (auto att = cap_attenuate_bits(*committed, mv->mask)) note_lease_rights_lost(*committed, *att);
            }
          }
        }
      }
    }

    if (call.origin.holds<CallOriginUser>()) {
      if (auto* cm = arenas_.calls.get_idx_mut(call_idx)) {
        cm->phase = CallPhaseKind::InProgress;
        cm->server_domain = server_dom;
        cm->server_thread = server_tid;
      }
      endpoint_link_serving(ep_id.idx, call_idx);
    } else {
      // A kernel fault call is consumed once delivered (FaultRecord tracks the disposition);
      // its slot stays the faulting thread's preallocated fault-call slot (Swift parity).
      arenas_.calls.revoke_handles(call_idx);
    }
    {
      const auto* cr = arenas_.calls.get_idx(call_idx);
      trace_emit_thread(trace_event::kIpcRecv, server_tid, ep_id.object_id(),
                        cr != nullptr ? cr->caller_thread.object_id() : 0u);
    }
    return DeliveredCall{*token_h, static_cast<u64>(msg.data_len), static_cast<u64>(msg.cap_count)};
  }

  template <HwDevice H>
  void try_wake_endpoint_receiver(H& hw, GenId<EndpointTag> ep_id) noexcept {
    // The endpoint's receiver list, ascending by slot (rv_insert); stale members are dropped.
    const auto* ep = arenas_.endpoints.get_idx(ep_id.idx);
    auto cur = ep ? ep->receivers_head : qstd::nullopt;
    while (cur) {
      const auto tidx = *cur;
      cur = rv_next(tidx);
      auto tid = arenas_.threads.gen_id(tidx);
      const auto* t = arenas_.threads.get_idx(tidx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
      const auto* rcv = blk ? blk->reason.get_if<BlockIpcReceive>() : nullptr;
      if (!tid || rcv == nullptr || rcv->endpoint != ep_id) {
        rv_unlink(tidx);
        continue;
      }
      if (!t->out_va) continue;

      const GenId<DomainTag> server_dom = t->domain;
      const UserPtr msg_ptr = *t->out_va;
      auto call_idx = endpoint_dequeue_call(ep_id.idx);
      if (!call_idx) return;
      rv_unlink(tidx);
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
    const auto msg_rights_in = msg.rights;  // overwritten below with the granted rights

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
      if (!to_remove_moves[j]) continue;
      if (auto taken = cap_take(caller_dom.idx, *to_remove_moves[j])) {
        if (auto att = cap_attenuate_bits(*taken, msg_rights_in[j])) note_lease_rights_lost(*taken, *att);
      }
    }
    // Remove reply token without triggering PeerDead wake
    (void)cap_take(caller_dom.idx, token_h);
    endpoint_unlink_serving(call.endpoint.idx, rres->id.idx);
    release_call(rres->id.idx);
    refund_objects(call.caller_domain.idx, 1u);

    trace_emit_current(trace_event::kIpcReply, static_cast<u64>(Status::Ok));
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
      Instant when,
      u32 detail = 0u) noexcept {
    auto* r = arenas_.regs.get_idx_mut(reg_idx);
    if (r == nullptr) return;
    if (r->ready) {
      // After a source's final (source-dead) event the registration is closing: later events
      // are dropped (Swift `closingFinal`).
      if (r->ready->source_dead) return;
      r->ready->bits = r->ready->bits.union_with(bits);
      if (source_dead) {
        // The final event is stamped with the time of the source's death.
        r->ready->source_dead = true;
        r->ready->detail = detail;
        r->ready->since = when;
      }
      return;
    }
    r->ready = ReadyLink{bits, source_dead, detail, when, qstd::nullopt};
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

  /// Puts a just-dequeued event back where it was, so its place in the order is kept.
  void ws_requeue_front(SlotIdx<WaitSetTag> ws_idx, SlotIdx<RegTag> reg_idx, ReadyLink link) noexcept {
    auto* r = arenas_.regs.get_idx_mut(reg_idx);
    auto* ws = arenas_.waitsets.get_idx_mut(ws_idx);
    if (r == nullptr || ws == nullptr) return;
    link.next = ws->ready_head;
    r->ready = link;
    ws->ready_head = reg_idx;
    if (!ws->ready_tail) ws->ready_tail = reg_idx;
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
    bool faulted = false;

    while (count < max.raw()) {
      SlotIdx<RegTag> reg_idx = *SlotIdx<RegTag>::from_raw(0);
      auto rl = ws_dequeue_ready(ws_idx, reg_idx);
      if (!rl) break;
      const auto* reg = arenas_.regs.get_idx(reg_idx);
      if (reg == nullptr) continue;

      const EventRecord ev{
          .source_kind = static_cast<u16>(wait_source_kind(reg->source)),
          .flags = rl->source_dead ? kEventFlagSourceDead : u16{0},
          .detail = rl->detail,
          .key = reg->key.raw,
          .bits = rl->bits.raw,
          .timestamp_ns = rl->since.ns,
      };
      auto dst_ptr = buf.checked_add(count * EventRecord::kSize);
      // C++ deviation: an event that cannot be written stays queued, and those already written
      // are still cleaned up and reported.
      if (!dst_ptr || !hw.write_user(dom_idx, *dst_ptr, ev.to_bytes())) {
        ws_requeue_front(ws_idx, reg_idx, *rl);
        faulted = true;
        break;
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
    if (faulted && count == 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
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

  /// Announces the READABLE / TRACE_OVERFLOW that `trace_emit` flagged during this entry.
  /// Returns whether it woke any waiter.
  template <HwDevice H>
  bool flush_trace_notifications(H& hw) noexcept {
    const u8 readable = trace_readable_pending_;
    const u8 overflow = trace_overflow_pending_;
    trace_readable_pending_ = 0;
    trace_overflow_pending_ = 0;
    if ((readable | overflow) == 0) return false;
    for (u32 slot = 0; slot < 8; ++slot) {
      const u8 bit = static_cast<u8>(1u << slot);
      if (((readable | overflow) & bit) == 0) continue;
      auto id = arenas_.traces.gen_id(*SlotIdx<TraceTag>::from_raw(slot));
      if (!id) continue;
      EventBits bits = EventBits::none();
      if (readable & bit) bits = bits | EventBits::readable();
      if (overflow & bit) bits = bits | EventBits::trace_overflow();
      notify_source_event(hw, WaitSource{WaitSourceTrace{*id}}, bits);
    }
    return true;
  }

  template <HwDevice H>
  void notify_source_dead(H& hw, const WaitSource& source, u32 detail = 0u) noexcept {
    for (usize i = 0; i < arenas_.regs.high_water(); ++i) {
      auto ridx = *SlotIdx<RegTag>::from_raw(static_cast<u32>(i));
      const auto* reg = arenas_.regs.get_idx(ridx);
      if (reg == nullptr || !(reg->source == source)) continue;
      const SlotIdx<WaitSetTag> ws_idx = reg->waitset;
      ws_enqueue_ready(ws_idx, ridx, EventBits::none(), true, now_, detail);
      if (auto ws_id = arenas_.waitsets.gen_id(ws_idx)) {
        try_wake_waitset_waiters(hw, *ws_id);
      }
    }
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
      // A device (Window) mapping can never hold a futex word, whatever the scope (Swift).
      const auto* mb = m->backing.get_if<MapBackingMemory>();
      if (mb == nullptr) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      if (scope == AddrScope::Shared) {
        u64 base_off = 0;
        if (qstd::mul_overflow(static_cast<u64>(mb->page_offset.raw), gran, base_off)) {
          return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
        }
        return AddrKey{AddrKeyShared{mb->memory, base_off + (va.raw - m->va_range.base.raw)}};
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

  // Ownership lives in each record's `owner_thread`; a thread's boost is recomputed from every
  // record that names it (Swift b017234: a fixed four-slot array on the thread dropped the fifth
  // owned record, losing its waiters' boost).
  void attach_owner_pi(GenId<ThreadTag> owner, SlotIdx<AddrRecTag>) noexcept {
    propagate_pi_boost(owner, 0u);
  }

  /// Call after `rec_idx` stops naming `owner` (or is about to be, or has been, released).
  void detach_owner_pi(GenId<ThreadTag> owner, SlotIdx<AddrRecTag> rec_idx) noexcept {
    propagate_pi_boost(owner, 0u, rec_idx);
  }

  void propagate_pi_boost(GenId<ThreadTag> tid, u32 depth,
                          qstd::Optional<SlotIdx<AddrRecTag>> excluding = qstd::nullopt) noexcept {
    if (depth >= kMaxPiDepth) return;
    if (!arenas_.threads.get(tid)) return;

    Priority max_waiter{0};
    for (usize k = 0; k < arenas_.addr_recs.high_water(); ++k) {
      const SlotIdx<AddrRecTag> ridx = *SlotIdx<AddrRecTag>::from_raw(static_cast<u32>(k));
      if (excluding && ridx == *excluding) continue;
      const auto* ar = arenas_.addr_recs.get_idx(ridx);
      if (ar == nullptr || ar->owner_thread != tid) continue;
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
    rq_sync_k(ts, tid.idx);

    if (waiting_rec) {
      if (const auto* ar = arenas_.addr_recs.get_idx(*waiting_rec); ar && ar->owner_thread) {
        propagate_pi_boost(*ar->owner_thread, depth + 1u);
      }
    }
  }

  void clear_thread_addr_ownership(GenId<ThreadTag> tid) noexcept {
    for (usize k = 0; k < arenas_.addr_recs.high_water(); ++k) {
      if (auto* ar = arenas_.addr_recs.get_idx_mut(*SlotIdx<AddrRecTag>::from_raw(static_cast<u32>(k)))) {
        if (ar->owner_thread == tid) ar->owner_thread.reset();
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
            release_call(ir->call.idx);
            refund_objects(cdom, 1u);
          } else if (c->phase == CallPhaseKind::InProgress) {
            c->phase = CallPhaseKind::Abandoned;
            trace_emit_thread(trace_event::kIpcAbandon, c->caller_thread, c->endpoint.object_id());
            refund_objects(c->caller_domain.idx, 1u);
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


  template <HwDevice H, typename SetComp>
  bool dispatch_ipc_syscall(H& hw, CpuId cpu, GenId<ThreadTag> tid, GenId<DomainTag> dom, SetComp&& set_comp, const Request& decoded) noexcept {
    auto ok = [&](u64 r0 = 0, u64 r1 = 0, u64 r2 = 0) noexcept {
      set_comp(Completion{Status::Ok, r0, r1, r2});
    };
    auto err = [&](SyscallError e) noexcept {
      set_comp(Completion{e.status(), 0, 0, 0});
    };
    bool handled = true;
    qstd::visit(
        qstd::Overloaded{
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
              link_owned(arenas_.endpoints, &OwnedHeads::endpoints, dom.idx, eid->idx);
              auto h = cap_insert(dom.idx, EndpointCap{*eid, EndpointRights::all(), Badge::none()});
              if (!h) {
                unlink_owned(arenas_.endpoints, &OwnedHeads::endpoints, dom.idx, eid->idx);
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
                release_call(call_id->idx);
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
              trace_emit_thread(trace_event::kIpcCall, tid, eres->id.object_id(), eres->badge.raw, msg.data_len);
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
              rv_insert(tid.idx, eres->id.idx);
              current_[cpu.index()].reset();
            },

            [&](const req::IpcReply& r) noexcept {
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * ReplyItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, ReplyItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
                auto item = decode_item(BatchIpcReply{}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ri = item->get<ItemReply>();
                  auto rr = sys_ipc_reply_one(hw, dom, ri.token, ri.msg);
                  st = rr ? Status::Ok : rr.error().status();
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc)) { set_comp(bc.partial()); return; }
              }
              set_comp(bc.done());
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
              rv_insert(tid.idx, eres->id.idx);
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
              link_owned(arenas_.signals, &OwnedHeads::signals, dom.idx, sid->idx);
              auto h = cap_insert(dom.idx, SignalCap{*sid, SignalRights::all()});
              if (!h) {
                unlink_owned(arenas_.signals, &OwnedHeads::signals, dom.idx, sid->idx);
                arenas_.signals.release(sid->idx);
                refund_objects(dom.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw());
            },

            [&](const req::SignalRaise& r) noexcept {
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * RaiseItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, RaiseItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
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
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc)) { set_comp(bc.partial()); return; }
              }
              set_comp(bc.done());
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
              link_owned(arenas_.waitsets, &OwnedHeads::waitsets, dom.idx, wid->idx);
              auto h = cap_insert(dom.idx, WaitSetCap{*wid, WaitSetRights::all()});
              if (!h) {
                unlink_owned(arenas_.waitsets, &OwnedHeads::waitsets, dom.idx, wid->idx);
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
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * WatchItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, WatchItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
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
                      } else if (const auto* lc = cap->get_if<LeaseCap>()) {
                        if (!lc->rights.contains(LeaseRight::Watch)) st = Status::NoRights;
                        else if (auto l = arenas_.leases.get(lc->id); !l) st = Status::Revoked;
                        else {
                          src = WaitSource{WaitSourceLease{lc->id}};
                          if ((*l)->state == LeaseState::Quiescing || (*l)->state == LeaseState::Severing) {
                            init_bits = EventBits::lease_quiescing().intersect(wi.mask);
                          } else if ((*l)->state == LeaseState::Clear || (*l)->state == LeaseState::Ended) {
                            init_bits = EventBits::lease_clear().intersect(wi.mask);
                          }
                        }
                      } else if (const auto* lnc = cap->get_if<LineCap>()) {
                        if (!lnc->rights.contains(LineRight::Watch)) st = Status::NoRights;
                        else if (auto ln = arenas_.lines.get(lnc->id); !ln) st = Status::Revoked;
                        else {
                          src = WaitSource{WaitSourceLine{lnc->id}};
                          if ((*ln)->pending) init_bits = EventBits::line().intersect(wi.mask);
                        }
                      } else if (const auto* stc = cap->get_if<StreamCap>()) {
                        if (!stc->rights.contains(StreamRight::Watch)) st = Status::NoRights;
                        else if (auto sr = arenas_.streams.get(stc->id); !sr) st = Status::Revoked;
                        else src = WaitSource{WaitSourceStream{stc->id}};  // no initial bits (Swift)
                      } else if (const auto* tsc = cap->get_if<TraceCap>()) {
                        if (!tsc->rights.contains(TraceRight::Watch)) st = Status::NoRights;
                        else if (auto ts = arenas_.traces.get(tsc->id); !ts) st = Status::Revoked;
                        else {
                          src = WaitSource{WaitSourceTrace{tsc->id}};
                          // Records already buffered, or lost since the last read, are reported now.
                          if ((*ts)->count >= (*ts)->watermark) init_bits = init_bits | EventBits::readable();
                          if ((*ts)->overflow_raised) init_bits = init_bits | EventBits::trace_overflow();
                          init_bits = init_bits.intersect(wi.mask);
                        }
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
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc)) { set_comp(bc.partial()); return; }
                if (st != Status::Ok) break;  // WAITSET_WATCH stops at the first failure (Swift)
              }
              set_comp(bc.done());
            },

            [&](const req::WaitSetUnwatch& r) noexcept {
              auto wres = resolve_waitset(dom.idx, r.waitset, WaitSetRights(WaitSetRight::WatchCtl));
              if (!wres) { err(wres.error()); return; }
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * UnwatchItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, UnwatchItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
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
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc)) { set_comp(bc.partial()); return; }
              }
              set_comp(bc.done());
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

            [&](const auto&) noexcept { handled = false; },
        },
        decoded);
    return handled;
  }
};

}  // namespace quark::core

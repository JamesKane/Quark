// SPDX-License-Identifier: BSD-2-Clause
// Host tests for Slice 4: IPC (Call/Recv/Reply/ReplyRecv + cap transfer + rollback),
// Signals, WaitSets, AddrWait/AddrWake + Priority Inheritance, EntryTimer deadlines,
// rights matrix, and invariant corruption checks.
#include "qtest.hpp"

#include <cstdint>
#include <cstdio>

import quark.std;
import quark.abi;
import quark.core;
import quark.sim;

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;

namespace {

constexpr u64 kScratchVa = 0x0002'0000'0000ull;  // Page 0: batch/msg scratch
constexpr u64 kMsgVa2 = 0x0002'0000'1000ull;     // Page 1: second thread msg scratch
constexpr u64 kLockVa = 0x0002'0000'2000ull;     // Page 2: AddrWait lock words

constexpr u64 kDeadlinePoll = 0ull;
constexpr u64 kDeadlineNever = 0xFFFF'FFFF'FFFF'FFFFull;

struct SyscallResult {
  Exit exit;
  Completion comp;
};

Optional<SyscallResult> invoke_syscall(Kernel& k,
                                       SimHw& hw,
                                       u32 num,
                                       Array<u64, 6> args = {0, 0, 0, 0, 0, 0},
                                       CpuId cpu = CpuId::boot()) {
  auto cur = k.current_thread(cpu);
  if (!cur.has_value()) {
    std::fprintf(stderr, "  invoke_syscall(0x%x): no current thread\n", num);
    return nullopt;
  }
  const GenId<ThreadTag> caller = *cur;
  Exit ex = sim_entry(k, hw, cpu, EntrySyscall{num, args});
  auto comp = k.last_completion(caller);
  if (!comp.has_value()) {
    std::fprintf(stderr, "  invoke_syscall(0x%x): missing completion\n", num);
    return nullopt;
  }
  if (auto inv = k.check_invariants(); !inv.has_value()) {
    std::fprintf(stderr, "  invoke_syscall(0x%x): invariant failed: %s\n",
                 num, invariant_error_name(inv.error()));
    return nullopt;
  }
  return SyscallResult{ex, *comp};
}

void install_scratch_pages(SimHw& hw, SlotIdx<DomainTag> dom) {
  QEXPECT(hw.map(dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'0000ull}},
                 PageProt::ReadWrite, CoherenceClass::Cached).has_value());
  QEXPECT(hw.map(dom, Va{kMsgVa2}, PhysFrame{PhysAddr{0xF000'1000ull}},
                 PageProt::ReadWrite, CoherenceClass::Cached).has_value());
  QEXPECT(hw.map(dom, Va{kLockVa}, PhysFrame{PhysAddr{0xF000'2000ull}},
                 PageProt::ReadWrite, CoherenceClass::Cached).has_value());
}

Optional<u64> dup_attenuated(Kernel& k, SimHw& hw, SlotIdx<DomainTag> dom, u64 src_h, u16 mask) {
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
  Array<u8, CopyItem::kSize> item{};
  Span<u8> sp(item);
  write_u16_le(sp, 0x04, mask);
  write_u64_le(sp, 0x08, src_h);
  if (!hw.write_user(dom, scratch_ptr, sp).has_value()) return nullopt;
  auto res = invoke_syscall(k, hw, syscall::kCapCopy,
                            {HandleId::self_handle().raw(), kScratchVa, 1u, 0, 0, 0});
  if (!res.has_value() || res->comp.status != Status::Ok || res->comp.r0 != 1u) return nullopt;
  if (!hw.read_user(dom, scratch_ptr, sp).has_value()) return nullopt;
  if (read_u32_le(sp, 0x00) != 0u) return nullopt;
  return read_u64_le(sp, 0x10);
}

Optional<u64> make_sched_with_prio(Kernel& k, SimHw& hw, HandleId root_sched, u8 prio) {
  auto sc = invoke_syscall(k, hw, syscall::kSchedCreate, {root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  if (!sc.has_value() || sc->comp.status != Status::Ok) return nullopt;
  auto cfg = invoke_syscall(k, hw, syscall::kSchedConfigure, {sc->comp.r0, 0u, prio, 0, 0, 0});
  if (!cfg.has_value() || cfg->comp.status != Status::Ok) return nullopt;
  return sc->comp.r0;
}

}  // namespace

// ---------------------------------------------------------------------------
// 1. Synchronous IPC: EndpointCreate, EndpointMint, Call, Recv, Reply,
//    ReplyRecv, and closing ReplyToken -> PeerDead
// ---------------------------------------------------------------------------
QTEST(ipc_call_recv_reply_and_badge) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  // Create endpoint (default qlimit) and mint a badged Call-only handle
  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const u64 ep_h = ep->comp.r0;

  auto minted = invoke_syscall(k, hw, syscall::kEndpointMint,
                               {ep_h, 0x1234u, static_cast<u16>(EndpointRight::Call), 0, 0, 0});
  QREQUIRE(minted.has_value() && minted->comp.status == Status::Ok);
  const u64 badged_ep = minted->comp.r0;

  // Start a higher-priority server thread (prio 60 > root 31)
  auto srv_sched = make_sched_with_prio(k, hw, h.root_sched, 60u);
  QREQUIRE(srv_sched.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto srv_thr = invoke_syscall(k, hw, syscall::kThreadCreate,
                                {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(srv_thr.has_value() && srv_thr->comp.status == Status::Ok);
  auto st = invoke_syscall(k, hw, syscall::kThreadStart,
                           {srv_thr->comp.r0, *srv_sched, 0u, 0, 0, 0});
  QREQUIRE(st.has_value() && st->comp.status == Status::Ok);
  const auto srv_tid = k.current_thread(CpuId::boot());
  QREQUIRE(srv_tid.has_value() && *srv_tid != h.root_thread);

  // Server calls IpcRecv (blocks) -> switches back to root (client)
  auto rcv_blk = invoke_syscall(k, hw, syscall::kIpcRecv,
                                {ep_h, kMsgVa2, kDeadlineNever, 0, 0, 0});
  QREQUIRE(rcv_blk.has_value());
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);

  // Client prepares MsgBlock with payload "PING" and calls IpcCall on badged_ep
  MsgBlock req{};
  req.tag = 0xAAu;
  req.data_len = 4u;
  req.data[0] = 'P'; req.data[1] = 'I'; req.data[2] = 'N'; req.data[3] = 'G';
  const auto msg1_ptr = UserPtr::from_raw(kScratchVa).value();
  const auto msg2_ptr = UserPtr::from_raw(kMsgVa2).value();
  QREQUIRE(hw.write_user(root_dom, msg1_ptr, req.to_bytes()).has_value());

  // Client blocks on IpcCall -> wakes server (prio 60), which immediately runs!
  auto call_ex = sim_entry(k, hw, CpuId::boot(),
                           EntrySyscall{syscall::kIpcCall, {badged_ep, kScratchVa, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(call_ex.holds<ExitRun>());
  QEXPECT(k.current_thread(CpuId::boot()) == srv_tid);

  // Verify server's IpcRecv completion and received MsgBlock + badge
  auto srv_comp = k.last_completion(*srv_tid);
  QREQUIRE(srv_comp.has_value() && srv_comp->status == Status::Ok);
  const u64 reply_tok = srv_comp->r0;
  QEXPECT(srv_comp->r1 == 4u);  // data_len
  QEXPECT(srv_comp->r2 == 0u);  // cap_count

  Array<u8, MsgBlock::kSize> raw_rx{};
  QREQUIRE(hw.read_user(root_dom, msg2_ptr, raw_rx).has_value());
  const MsgBlock rx = MsgBlock::from_bytes(raw_rx);
  QEXPECT(rx.tag == 0xAAu);
  QEXPECT(rx.badge == 0x1234u);
  QEXPECT(rx.data[0] == 'P' && rx.data[3] == 'G');

  // Server replies via IpcReplyRecv with "PONG" and DeadlinePoll -> reply succeeds (r1==1), recv WouldBlock!
  MsgBlock rep{};
  rep.tag = 0xBBu;
  rep.data_len = 4u;
  rep.data[0] = 'P'; rep.data[1] = 'O'; rep.data[2] = 'N'; rep.data[3] = 'G';
  QREQUIRE(hw.write_user(root_dom, msg2_ptr, rep.to_bytes()).has_value());

  auto rr = invoke_syscall(k, hw, syscall::kIpcReplyRecv,
                           {reply_tok, ep_h, kMsgVa2, kDeadlinePoll, 0, 0});
  QREQUIRE(rr.has_value());
  QEXPECT(rr->comp.status == Status::WouldBlock);
  QEXPECT(rr->comp.r1 == 1u);  // replied_prior = true!

  // Verify client received "PONG" and its completion is Ok(4, 0, 0)
  auto cli_comp = k.last_completion(h.root_thread);
  QREQUIRE(cli_comp.has_value() && cli_comp->status == Status::Ok);
  QEXPECT(cli_comp->r0 == 4u);
  Array<u8, MsgBlock::kSize> raw_rep{};
  QREQUIRE(hw.read_user(root_dom, msg1_ptr, raw_rep).has_value());
  const MsgBlock got_rep = MsgBlock::from_bytes(raw_rep);
  QEXPECT(got_rep.tag == 0xBBu);
  QEXPECT(got_rep.data[0] == 'P' && got_rep.data[3] == 'G');

  // Server blocks on IpcRecv again -> client runs, makes a second call, server closes reply token -> PeerDead
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcRecv, {ep_h, kMsgVa2, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {badged_ep, kScratchVa, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == srv_tid);
  const u64 tok2 = k.last_completion(*srv_tid)->r0;

  Array<u8, CloseItem::kSize> cl_buf{};
  write_u64_le(Span<u8>(cl_buf), 0x08, tok2);
  QREQUIRE(hw.write_user(root_dom, msg2_ptr, cl_buf).has_value());
  auto cl = invoke_syscall(k, hw, syscall::kCapClose, {kMsgVa2, 1u, 0, 0, 0, 0});
  QREQUIRE(cl.has_value() && cl->comp.status == Status::Ok);
  QEXPECT(k.last_completion(h.root_thread)->status == Status::PeerDead);
}

// ---------------------------------------------------------------------------
// 2. Cap transfer (copy + move) and EntryTimer timeout unreserve rollback
// ---------------------------------------------------------------------------
QTEST(ipc_cap_transfer_and_timeout_rollback) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  hw.now_ns = 10'000u;
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const u64 ep_h = ep->comp.r0;

  // Create two signals: sig_copy (copied) and sig_move (moved)
  auto s1 = invoke_syscall(k, hw, syscall::kSignalCreate);
  auto s2 = invoke_syscall(k, hw, syscall::kSignalCreate);
  QREQUIRE(s1.has_value() && s2.has_value());
  const u64 sig_copy = s1->comp.r0;
  const u64 sig_move = s2->comp.r0;

  // Start a lower-priority helper thread (prio 20 < root 31) so root can block & observe
  auto low_sched = make_sched_with_prio(k, hw, h.root_sched, 20u);
  QREQUIRE(low_sched.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto t2 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(t2.has_value() && t2->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {t2->comp.r0, *low_sched, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);

  // Root sends sig_copy (copy, Raise only) + sig_move (move, all rights) with deadline 20_000
  MsgBlock msg{};
  msg.cap_count = 2u;
  msg.flags = (1u << 1u);  // move cap index 1
  msg.caps[0] = sig_copy;
  msg.rights[0] = static_cast<u16>(SignalRight::Raise);
  msg.caps[1] = sig_move;
  msg.rights[1] = SignalRights::all().bits;
  const auto msg1_ptr = UserPtr::from_raw(kScratchVa).value();
  const auto msg2_ptr = UserPtr::from_raw(kMsgVa2).value();
  QREQUIRE(hw.write_user(root_dom, msg1_ptr, msg.to_bytes()).has_value());

  // Root blocks on IpcCall -> t2 runs!
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {ep_h, kScratchVa, 20'000u, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(k.current_thread(CpuId::boot()) != h.root_thread);

  // While root's call is queued, sig_move is Reserved -> CapInfo returns Busy!
  auto busy_ci = invoke_syscall(k, hw, syscall::kCapInfo, {sig_move, 0, 0, 0, 0, 0});
  QREQUIRE(busy_ci.has_value());
  QEXPECT(busy_ci->comp.status == Status::Busy);

  // Hardware timer must be armed at deadline 20_000! Fire EntryTimer only because it is armed.
  QREQUIRE(hw.timers[0].has_value());
  QEXPECT(hw.timers[0]->ns == 20'000u);
  hw.now_ns = hw.timers[0]->ns;
  (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(!hw.timers[0].has_value());  // No remaining deadlines -> timer disarmed!
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);
  QEXPECT(k.last_completion(h.root_thread)->status == Status::TimedOut);

  // sig_move is live again!
  auto live_ci = invoke_syscall(k, hw, syscall::kCapInfo, {sig_move, 0, 0, 0, 0, 0});
  QREQUIRE(live_ci.has_value() && live_ci->comp.status == Status::Ok);

  // Now call again without timeout and let t2 receive it!
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {ep_h, kScratchVa, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(k.current_thread(CpuId::boot()) != h.root_thread);

  auto rx_res = invoke_syscall(k, hw, syscall::kIpcRecv, {ep_h, kMsgVa2, kDeadlinePoll, 0, 0, 0});
  QREQUIRE(rx_res.has_value() && rx_res->comp.status == Status::Ok);
  QEXPECT(rx_res->comp.r2 == 2u);

  Array<u8, MsgBlock::kSize> raw_rx{};
  QREQUIRE(hw.read_user(root_dom, msg2_ptr, raw_rx).has_value());
  const MsgBlock got = MsgBlock::from_bytes(raw_rx);
  QEXPECT(got.cap_count == 2u);
  QEXPECT(got.rights[0] == static_cast<u16>(SignalRight::Raise));
  QEXPECT(got.rights[1] == SignalRights::all().bits);

  // Original sig_move handle is now Revoked (committed move), while sig_copy is still Ok!
  QEXPECT(invoke_syscall(k, hw, syscall::kCapInfo, {sig_move, 0, 0, 0, 0, 0})->comp.status == Status::Revoked);
  QEXPECT(invoke_syscall(k, hw, syscall::kCapInfo, {sig_copy, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
}

// ---------------------------------------------------------------------------
// 3. Signals & WaitSet multiplexing + deadline timeout + unwatch
// ---------------------------------------------------------------------------
QTEST(signals_and_waitset_multiplexing) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  hw.now_ns = 1'000u;
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  auto sig = invoke_syscall(k, hw, syscall::kSignalCreate);
  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate);
  QREQUIRE(sig.has_value() && ws.has_value());
  const u64 sig_h = sig->comp.r0;
  const u64 ws_h = ws->comp.r0;

  // Watch signal with key=10, mask=0x3
  Array<u8, WatchItem::kSize> wi{};
  write_u64_le(Span<u8>(wi), 0x08, sig_h);
  write_u64_le(Span<u8>(wi), 0x10, 10u);
  write_u64_le(Span<u8>(wi), 0x18, 0x3u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, wi).has_value());
  auto wres = invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws_h, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(wres.has_value() && wres->comp.status == Status::Ok && wres->comp.r0 == 1u);

  // Poll WaitSet -> WouldBlock
  auto wp = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws_h, kMsgVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(wp.has_value() && wp->comp.status == Status::WouldBlock);

  // Raise 0x1 then 0x2 -> coalesced to 0x3
  Array<u8, RaiseItem::kSize> ri{};
  write_u64_le(Span<u8>(ri), 0x08, sig_h);
  write_u64_le(Span<u8>(ri), 0x10, 0x1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ri).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kSignalRaise, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);

  write_u64_le(Span<u8>(ri), 0x10, 0x2u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ri).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kSignalRaise, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);

  // Drain event from WaitSet
  auto wd = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws_h, kMsgVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(wd.has_value() && wd->comp.status == Status::Ok && wd->comp.r0 == 1u);

  Array<u8, EventRecord::kSize> ev_raw{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kMsgVa2).value(), ev_raw).has_value());
  const EventRecord ev = EventRecord::from_bytes(ev_raw);
  QEXPECT(ev.source_kind == static_cast<u16>(Kind::Signal));
  QEXPECT(ev.key == 10u);
  QEXPECT(ev.bits == 0x3u);

  // Unwatch key=10
  Array<u8, UnwatchItem::kSize> ui{};
  write_u64_le(Span<u8>(ui), 0x08, 10u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ui).has_value());
  auto uw = invoke_syscall(k, hw, syscall::kWaitSetUnwatch, {ws_h, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(uw.has_value() && uw->comp.status == Status::Ok && uw->comp.r0 == 1u);
  (void)h;
}

// ---------------------------------------------------------------------------
// 4. AddrWait / AddrWake & Priority Inheritance (PI)
// ---------------------------------------------------------------------------
QTEST(addr_wait_wake_and_priority_inheritance) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  // Write lock word = 1 at kLockVa
  Array<u8, 4> one_word{1, 0, 0, 0};
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kLockVa).value(), one_word).has_value());

  // Mismatched expected value (99 != 1) -> WouldBlock
  auto mismatch = invoke_syscall(k, hw, syscall::kAddrWait,
                                 {0u, kLockVa, 99u, kDeadlineNever, 0u, 0});
  QREQUIRE(mismatch.has_value() && mismatch->comp.status == Status::WouldBlock);

  // Unaligned VA -> Invalid
  auto unaligned = invoke_syscall(k, hw, syscall::kAddrWait,
                                  {0u, kLockVa + 1u, 1u, kDeadlineNever, 0u, 0});
  QREQUIRE(unaligned.has_value() && unaligned->comp.status == Status::Invalid);

  // Create Thread A (prio 20, lock owner) and Thread B (prio 80, waiter)
  auto sc_a = make_sched_with_prio(k, hw, h.root_sched, 20u);
  auto sc_b = make_sched_with_prio(k, hw, h.root_sched, 80u);
  QREQUIRE(sc_a.has_value() && sc_b.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;

  auto ta = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  auto tb = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(ta.has_value() && tb.has_value());
  const u64 ta_h = ta->comp.r0;
  const u64 tb_h = tb->comp.r0;

  // Start Thread A (prio 20 < root 31, stays ready)
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {ta_h, *sc_a, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);

  // Start Thread B (prio 80 > root 31 -> preempts immediately!)
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tb_h, *sc_b, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  const auto tb_tid = k.current_thread(CpuId::boot());
  QREQUIRE(tb_tid.has_value() && *tb_tid != h.root_thread);

  // Thread B calls AddrWait(flags=0x4 has_owner, va=kLockVa, expected=1, deadline=Never, owner=ta_h)
  // -> blocks AND boosts A to 80! Because A is now prio 80 > root 31, Thread A must be scheduled next!
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kAddrWait, {0x4u, kLockVa, 1u, kDeadlineNever, ta_h, 0}});
  QREQUIRE(k.check_invariants().has_value());
  const auto ta_tid = k.current_thread(CpuId::boot());
  QREQUIRE(ta_tid.has_value() && *ta_tid != h.root_thread && *ta_tid != *tb_tid);

  // Thread A calls AddrWake(flags=0 private/one, va=kLockVa) -> wakes Thread B (prio 80) and drops A's boost back to 20 -> B preempts!
  auto wk = invoke_syscall(k, hw, syscall::kAddrWake, {0u, kLockVa, 0u, 0, 0, 0});
  QREQUIRE(wk.has_value() && wk->comp.status == Status::Ok && wk->comp.r0 == 1u);
  QEXPECT(k.current_thread(CpuId::boot()) == tb_tid);
  QEXPECT(k.last_completion(*tb_tid)->status == Status::Ok);
}

// ---------------------------------------------------------------------------
// 5. Rights matrix for IPC/Signal/WaitSet + invariant corruption checks
// ---------------------------------------------------------------------------
QTEST(ipc_rights_matrix_and_invariants) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto sig = invoke_syscall(k, hw, syscall::kSignalCreate);
  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate);
  QREQUIRE(ep.has_value() && sig.has_value() && ws.has_value());

  auto ep_zero = dup_attenuated(k, hw, root_dom, ep->comp.r0, 0u);
  auto sig_zero = dup_attenuated(k, hw, root_dom, sig->comp.r0, 0u);
  auto ws_zero = dup_attenuated(k, hw, root_dom, ws->comp.r0, 0u);
  QREQUIRE(ep_zero.has_value() && sig_zero.has_value() && ws_zero.has_value());

  QEXPECT(invoke_syscall(k, hw, syscall::kEndpointMint, {*ep_zero, 1u, 0u, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kIpcCall, {*ep_zero, kScratchVa, kDeadlinePoll, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kIpcRecv, {*ep_zero, kScratchVa, kDeadlinePoll, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kWaitSetWait, {*ws_zero, kMsgVa2, 1u, kDeadlinePoll, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kWaitSetWatch, {*ws_zero, kScratchVa, 1u, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kWaitSetUnwatch, {*ws_zero, kScratchVa, 1u, 0, 0, 0})->comp.status == Status::NoRights);

  // SignalRaise without Raise right -> item NoRights
  Array<u8, RaiseItem::kSize> ri{};
  write_u64_le(Span<u8>(ri), 0x08, *sig_zero);
  write_u64_le(Span<u8>(ri), 0x10, 1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ri).has_value());
  auto sr = invoke_syscall(k, hw, syscall::kSignalRaise, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(sr.has_value() && sr->comp.r0 == 0u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, ri).has_value());
  QEXPECT(read_u32_le(Span<u8>(ri), 0x00) == static_cast<u32>(Status::NoRights));

  // WaitSetWatch with source lacking Watch right -> item NoRights
  Array<u8, WatchItem::kSize> wi{};
  write_u64_le(Span<u8>(wi), 0x08, *sig_zero);
  write_u64_le(Span<u8>(wi), 0x10, 1u);
  write_u64_le(Span<u8>(wi), 0x18, 1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, wi).has_value());
  auto wr = invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(wr.has_value() && wr->comp.r0 == 0u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, wi).has_value());
  QEXPECT(read_u32_le(Span<u8>(wi), 0x00) == static_cast<u32>(Status::NoRights));

  // Invariant corruption checks: EndpointQueueMalformed & WaitSetMalformed
  auto& arenas = const_cast<KernelArenas&>(k.arenas());
  auto* ep_rec = arenas.endpoints.get_idx_mut(*SlotIdx<EndpointTag>::from_raw(0u));
  QREQUIRE(ep_rec != nullptr);
  ep_rec->queued = 5u;
  auto inv_ep = k.check_invariants();
  QREQUIRE(!inv_ep.has_value() && inv_ep.error() == InvariantError::EndpointQueueMalformed);
  ep_rec->queued = 0u;
  QREQUIRE(k.check_invariants().has_value());

  auto* ws_rec = arenas.waitsets.get_idx_mut(*SlotIdx<WaitSetTag>::from_raw(0u));
  QREQUIRE(ws_rec != nullptr);
  ws_rec->registrations = 3u;
  auto inv_ws = k.check_invariants();
  QREQUIRE(!inv_ws.has_value() && inv_ws.error() == InvariantError::WaitSetMalformed);
  ws_rec->registrations = 0u;
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 6. All 7 reproduced bugs + HandleRefsMismatch & OwnedWaitMismatch checks
// ---------------------------------------------------------------------------
QTEST(reproduced_bugs_regression) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
  const auto msg2_ptr = UserPtr::from_raw(kMsgVa2).value();

  auto close_one = [&](u64 handle) -> bool {
    Array<u8, CloseItem::kSize> cl{};
    write_u64_le(Span<u8>(cl), 0x08, handle);
    if (!hw.write_user(root_dom, scratch_ptr, cl).has_value()) return false;
    auto r = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
    return r.has_value() && r->comp.status == Status::Ok && r->comp.r0 == 1u;
  };

  // Bug 1: Move handle in slot 0 AND copy same handle in slot 1 -> Status::Invalid (no crash!)
  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto sg = invoke_syscall(k, hw, syscall::kSignalCreate);
  QREQUIRE(ep.has_value() && sg.has_value());
  MsgBlock crash_msg{};
  crash_msg.cap_count = 2u;
  crash_msg.flags = 0x1u;  // move slot 0, copy slot 1
  crash_msg.caps[0] = sg->comp.r0;
  crash_msg.rights[0] = SignalRights::all().bits;
  crash_msg.caps[1] = sg->comp.r0;
  crash_msg.rights[1] = SignalRights::all().bits;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, crash_msg.to_bytes()).has_value());
  auto bad_call = invoke_syscall(k, hw, syscall::kIpcCall,
                                 {ep->comp.r0, kScratchVa, kDeadlineNever, 0, 0, 0});
  QREQUIRE(bad_call.has_value());
  QEXPECT(bad_call->comp.status == Status::Invalid);
  QREQUIRE(close_one(sg->comp.r0));
  QREQUIRE(close_one(ep->comp.r0));

  // Bug 2: Endpoint, Signal, WaitSet handles are ref-counted and destroyed on last close
  //        (40 create/close iterations on 32-slot arenas!)
  for (u32 i = 0; i < 40u; ++i) {
    auto s = invoke_syscall(k, hw, syscall::kSignalCreate);
    QREQUIRE(s.has_value() && s->comp.status == Status::Ok);
    QREQUIRE(close_one(s->comp.r0));

    auto e = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
    QREQUIRE(e.has_value() && e->comp.status == Status::Ok);
    QREQUIRE(close_one(e->comp.r0));
  }

  // Bug 3: Closing an endpoint's only handle wakes queued caller with PeerDead
  //        AND raises kEventFlagSourceDead on a watching WaitSet!
  auto ep_dead = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate);
  QREQUIRE(ep_dead.has_value() && ws.has_value());
  const u64 ep_dead_h = ep_dead->comp.r0;
  const u64 ws_h = ws->comp.r0;

  Array<u8, WatchItem::kSize> wi{};
  write_u64_le(Span<u8>(wi), 0x08, ep_dead_h);
  write_u64_le(Span<u8>(wi), 0x10, 77u);
  write_u64_le(Span<u8>(wi), 0x18, EventBits::readable().raw);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, wi).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws_h, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);

  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto sc_hi = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(sc_hi.has_value());
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tc->comp.r0, *sc_hi, 0u, 0, 0, 0})->comp.status == Status::Ok);
  const auto caller_tid = k.current_thread(CpuId::boot());
  QREQUIRE(caller_tid.has_value() && *caller_tid != h.root_thread);

  MsgBlock empty_msg{};
  QREQUIRE(hw.write_user(root_dom, msg2_ptr, empty_msg.to_bytes()).has_value());
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {ep_dead_h, kMsgVa2, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Close the endpoint's only handle -> caller wakes with PeerDead and preempts (prio 70 > 31)!
  QREQUIRE(close_one(ep_dead_h));
  QEXPECT(k.current_thread(CpuId::boot()) == caller_tid);
  QEXPECT(k.last_completion(*caller_tid)->status == Status::PeerDead);
  // Exit caller_tid back to root
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Drain WaitSet -> receives EventRecord with kEventFlagSourceDead!
  auto wd = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws_h, kMsgVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(wd.has_value() && wd->comp.status == Status::Ok && wd->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> ev_raw{};
  QREQUIRE(hw.read_user(root_dom, msg2_ptr, ev_raw).has_value());
  const EventRecord ev = EventRecord::from_bytes(ev_raw);
  QEXPECT(ev.key == 77u);
  QEXPECT((ev.flags & kEventFlagSourceDead) != 0u);
  QREQUIRE(close_one(ws_h));

  // Bug 4: Moving a ReplyCap inside another IpcReply keeps the original caller alive!
  auto ep1 = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto ep2 = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep1.has_value() && ep2.has_value());
  const u64 ep1_h = ep1->comp.r0;
  const u64 ep2_h = ep2->comp.r0;

  auto t_c1 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  auto t_c2 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(t_c1.has_value() && t_c2.has_value());
  // c1 calls ep1 and blocks
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {t_c1->comp.r0, *sc_hi, 0u, 0, 0, 0})->comp.status == Status::Ok);
  const auto c1_tid = *k.current_thread(CpuId::boot());
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep1_h, kMsgVa2, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);
  // c2 calls ep2 and blocks
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {t_c2->comp.r0, *sc_hi, 0u, 0, 0, 0})->comp.status == Status::Ok);
  const auto c2_tid = *k.current_thread(CpuId::boot());
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep2_h, kMsgVa2, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Root receives both calls -> tok1 (for c1) and tok2 (for c2)
  auto rx1 = invoke_syscall(k, hw, syscall::kIpcRecv, {ep1_h, kScratchVa, kDeadlinePoll, 0, 0, 0});
  auto rx2 = invoke_syscall(k, hw, syscall::kIpcRecv, {ep2_h, kScratchVa, kDeadlinePoll, 0, 0, 0});
  QREQUIRE(rx1.has_value() && rx2.has_value());
  const u64 tok1 = rx1->comp.r0;
  const u64 tok2 = rx2->comp.r0;

  // Root replies to c2 (using tok2), MOVING tok1 inside the reply!
  MsgBlock mv_rep{};
  mv_rep.cap_count = 1u;
  mv_rep.flags = 0x1u;  // move tok1
  mv_rep.caps[0] = tok1;
  mv_rep.rights[0] = ReplyRights::all().bits;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mv_rep.to_bytes()).has_value());
  Array<u8, ReplyItem::kSize> rep_item{};
  write_u64_le(Span<u8>(rep_item), 0x08, tok2);
  write_u64_le(Span<u8>(rep_item), 0x10, kScratchVa);
  const u64 rep_item_va = kScratchVa + 512u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(rep_item_va).value(), rep_item).has_value());

  auto rep_res = invoke_syscall(k, hw, syscall::kIpcReply, {rep_item_va, 1u, 0, 0, 0, 0});
  QREQUIRE(rep_res.has_value() && rep_res->comp.status == Status::Ok && rep_res->comp.r0 == 1u);
  // c2 woke up (prio 70 > root 31), and c1 is STILL blocked (NOT PeerDead)!
  QREQUIRE(k.current_thread(CpuId::boot()) == c2_tid);
  QREQUIRE(hw.read_user(root_dom, msg2_ptr, rep_item).has_value());
  Array<u8, MsgBlock::kSize> c2_rx{};
  QREQUIRE(hw.read_user(root_dom, msg2_ptr, c2_rx).has_value());
  const u64 moved_tok1 = MsgBlock::from_bytes(c2_rx).caps[0];
  QREQUIRE(moved_tok1 != 0u);

  // c2 now replies to c1 using moved_tok1 -> c1 receives Status::Ok!
  write_u64_le(Span<u8>(rep_item), 0x08, moved_tok1);
  write_u64_le(Span<u8>(rep_item), 0x10, kScratchVa);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, empty_msg.to_bytes()).has_value());
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(rep_item_va).value(), rep_item).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kIpcReply, {rep_item_va, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(k.last_completion(c1_tid)->status == Status::Ok);
  // Exit c2 and c1 back to root
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Bug 5: Two AddrWait waiters naming different lock owners -> first owner's PI boost detached!
  Array<u8, 4> one_word{1, 0, 0, 0};
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kLockVa).value(), one_word).has_value());
  auto sc_10 = make_sched_with_prio(k, hw, h.root_sched, 10u);
  auto sc_15 = make_sched_with_prio(k, hw, h.root_sched, 15u);
  auto sc_65 = make_sched_with_prio(k, hw, h.root_sched, 65u);
  QREQUIRE(sc_10.has_value() && sc_15.has_value() && sc_65.has_value());
  auto own_a = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  auto own_b = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  auto w1 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  auto w2 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(own_a.has_value() && own_b.has_value() && w1.has_value() && w2.has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {own_a->comp.r0, *sc_10, 0u, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {own_b->comp.r0, *sc_15, 0u, 0, 0, 0})->comp.status == Status::Ok);
  // Start w1 (prio 70) -> blocks naming own_a (boosts own_a to 70 -> own_a runs)
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {w1->comp.r0, *sc_hi, 0u, 0, 0, 0})->comp.status == Status::Ok);
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kAddrWait, {0x4u, kLockVa, 1u, kDeadlineNever, own_a->comp.r0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  const auto own_a_tid = *k.current_thread(CpuId::boot());
  QREQUIRE(own_a_tid != h.root_thread);

  // Start w2 (prio 65) from own_a? own_a can start w2, then own_a lowers/yields? Better: raise w2 to 80!
  auto sc_80 = make_sched_with_prio(k, hw, h.root_sched, 80u);
  QREQUIRE(sc_80.has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {w2->comp.r0, *sc_80, 0u, 0, 0, 0})->comp.status == Status::Ok);
  // w2 (prio 80) now blocks on SAME lock naming own_b -> own_a's boost is detached (back to 10!), own_b boosted to 80!
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kAddrWait, {0x4u, kLockVa, 1u, kDeadlineNever, own_b->comp.r0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  const auto own_b_tid = *k.current_thread(CpuId::boot());
  QEXPECT(own_b_tid != own_a_tid && own_b_tid != h.root_thread);
  // Verify own_a's effective priority is back to 10 (no stale boost!)
  const auto* own_a_rec = k.arenas().threads.get_idx(own_a_tid.idx);
  QREQUIRE(own_a_rec != nullptr);
  QEXPECT(own_a_rec->prio.effective().raw == 10u);

  // Wake all waiters from own_b -> w1/w2 wake, own_b drops back to 15
  QREQUIRE(invoke_syscall(k, hw, syscall::kAddrWake, {0x2u, kLockVa, 0u, 0, 0, 0})->comp.r0 == 2u);
  // Exit w2, w1 back to root
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Bug 6: Unmap THEN close with async flushes pending -> frame still drains until complete_flushes()!
  hw.enable_async_flushes();
  const u32 free_before = k.arenas().frames.free_count();
  auto mem_u = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem_u.has_value() && mem_u->comp.status == Status::Ok);
  Array<u8, MapItem::kSize> mi{};
  mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(Span<u8>(mi), 0x08, mem_u->comp.r0);
  write_u32_le(Span<u8>(mi), 0x10, 0u);
  write_u32_le(Span<u8>(mi), 0x14, 1u);
  write_u64_le(Span<u8>(mi), 0x18, 0xFFFF'FFFF'FFFF'FFFFull);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, mi).has_value());
  const u64 mapped_va = read_u64_le(Span<u8>(mi), 0x20);

  // Unmap FIRST (records pending_flush on frame), THEN close handle -> frame enters FrameDraining!
  Array<u8, RangeItem::kSize> ui{};
  write_u64_le(Span<u8>(ui), 0x08, mapped_va);
  write_u32_le(Span<u8>(ui), 0x10, 1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ui).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionUnmap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QREQUIRE(close_one(mem_u->comp.r0));
  QEXPECT(k.arenas().frames.free_count() == free_before - 1u);
  QEXPECT(k.arenas().frames.draining_count() == 1u);

  hw.complete_flushes();
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow)->comp.status == Status::Ok);
  QEXPECT(k.arenas().frames.free_count() == free_before);
  QEXPECT(k.arenas().frames.draining_count() == 0u);

  // Invariant corruption checks: HandleRefsMismatch & OwnedWaitMismatch
  auto& arenas = const_cast<KernelArenas&>(k.arenas());
  auto* ep1_rec = arenas.endpoints.get_idx_mut(*SlotIdx<EndpointTag>::from_raw(0u));
  QREQUIRE(ep1_rec != nullptr);
  const u32 saved_hr = ep1_rec->handle_refs;
  ep1_rec->handle_refs = 99u;
  auto inv_hr = k.check_invariants();
  QREQUIRE(!inv_hr.has_value() && inv_hr.error() == InvariantError::HandleRefsMismatch);
  ep1_rec->handle_refs = saved_hr;
  QREQUIRE(k.check_invariants().has_value());

  auto* root_t = arenas.threads.get_idx_mut(h.root_thread.idx);
  QREQUIRE(root_t != nullptr);
  // A wait record naming a thread generation that no longer exists.
  auto stale = *arenas.threads.gen_id(h.root_thread.idx);
  stale.gen = *stale.gen.next();
  auto rec = arenas.addr_recs.alloc(AddrRec{AddrKeyPrivate{root_t->domain.idx, Va{kScratchVa}}, stale, 1u});
  QREQUIRE(rec.has_value());
  auto inv_ow = k.check_invariants();
  QREQUIRE(!inv_ow.has_value() && inv_ow.error() == InvariantError::OwnedWaitMismatch);
  arenas.addr_recs.release(rec->idx);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 7. Seeded random-syscall fuzzer with random MsgBlocks & armed timers
// ---------------------------------------------------------------------------
QTEST(seeded_random_syscalls_and_msgs) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  // Keep a small pool of handles to feed random syscalls
  Array<u64, 16> pool{};
  usize pool_len = 0;
  auto add_handle = [&](u64 hv) {
    if (hv == 0) return;
    if (pool_len < pool.size()) {
      pool[pool_len++] = hv;
    } else {
      pool[hv % pool.size()] = hv;
    }
  };
  add_handle(h.self_domain.raw());
  add_handle(h.root_region.raw());
  add_handle(h.root_sched.raw());

  u64 rng = 0x9E37'79B9'7F4A'7C15ull;
  auto next_u64 = [&]() -> u64 {
    rng ^= rng >> 12u;
    rng ^= rng << 25u;
    rng ^= rng >> 27u;
    return rng * 0x2545'F491'4F6C'DD1Dull;
  };
  auto pick_h = [&]() -> u64 {
    if ((next_u64() & 7u) == 0u) return next_u64();  // occasional bogus handle
    return pool[next_u64() % pool_len];
  };

  for (u32 step = 0; step < 300u; ++step) {
    // Fire timer only when armed!
    if (hw.timers[0].has_value() && (next_u64() & 3u) == 0u) {
      hw.now_ns = hw.timers[0]->ns;
      (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
      auto inv = k.check_invariants();
      if (!inv.has_value()) {
        std::fprintf(stderr, "  fuzz step %u (timer): invariant %s\n",
                     step, invariant_error_name(inv.error()));
        QREQUIRE(false);
      }
      continue;
    }

    if (!k.current_thread(CpuId::boot()).has_value()) {
      if (hw.timers[0].has_value()) {
        hw.now_ns = hw.timers[0]->ns;
        (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
      }
      continue;
    }

    const u32 op = static_cast<u32>(next_u64() % 14u);
    u32 sc_num = syscall::kTimeNow;
    Array<u64, 6> args{0, 0, 0, 0, 0, 0};

    switch (op) {
      case 0: sc_num = syscall::kEndpointCreate; args[0] = next_u64() % 5u; break;
      case 1: sc_num = syscall::kSignalCreate; break;
      case 2: sc_num = syscall::kWaitSetCreate; break;
      case 3: sc_num = syscall::kEndpointMint; args = {pick_h(), (next_u64() % 100u) + 1u, next_u64() & 0xFFu, 0, 0, 0}; break;
      case 4: {
        // Random MsgBlock (including move+copy same handle, random flags/rights/caps)
        MsgBlock m{};
        m.tag = next_u64();
        m.data_len = static_cast<u16>(next_u64() % 300u);
        m.cap_count = static_cast<u8>(next_u64() % 5u);
        m.flags = static_cast<u8>(next_u64() & 0xFu);
        for (usize i = 0; i < 3; ++i) {
          m.caps[i] = pick_h();
          m.rights[i] = static_cast<u16>(next_u64() & 0xFFFFu);
        }
        (void)hw.write_user(root_dom, scratch_ptr, m.to_bytes());
        sc_num = syscall::kIpcCall;
        args = {pick_h(), kScratchVa, (next_u64() & 1u) ? kDeadlinePoll : (hw.now_ns + 50u), 0, 0, 0};
        break;
      }
      case 5:
        sc_num = syscall::kIpcRecv;
        args = {pick_h(), kMsgVa2, (next_u64() & 1u) ? kDeadlinePoll : (hw.now_ns + 50u), 0, 0, 0};
        break;
      case 6: {
        Array<u8, RaiseItem::kSize> ri{};
        write_u64_le(Span<u8>(ri), 0x08, pick_h());
        write_u64_le(Span<u8>(ri), 0x10, next_u64() & 0xFFu);
        (void)hw.write_user(root_dom, scratch_ptr, ri);
        sc_num = syscall::kSignalRaise;
        args = {kScratchVa, 1u, 0, 0, 0, 0};
        break;
      }
      case 7: {
        Array<u8, WatchItem::kSize> wi{};
        write_u64_le(Span<u8>(wi), 0x08, pick_h());
        write_u64_le(Span<u8>(wi), 0x10, next_u64() % 8u);
        write_u64_le(Span<u8>(wi), 0x18, next_u64() & 0xFFu);
        (void)hw.write_user(root_dom, scratch_ptr, wi);
        sc_num = syscall::kWaitSetWatch;
        args = {pick_h(), kScratchVa, 1u, 0, 0, 0};
        break;
      }
      case 8:
        sc_num = syscall::kWaitSetWait;
        args = {pick_h(), kMsgVa2, (next_u64() % 4u) + 1u, kDeadlinePoll, 0, 0};
        break;
      case 9:
        sc_num = syscall::kAddrWait;
        args = {next_u64() & 0x7u, kLockVa + (next_u64() % 4u), next_u64() % 3u, kDeadlinePoll, 0u, 0};
        break;
      case 10:
        sc_num = syscall::kAddrWake;
        args = {next_u64() & 0x3u, kLockVa, 0u, 0, 0, 0};
        break;
      case 11:
        sc_num = syscall::kCapInfo;
        args = {pick_h(), 0, 0, 0, 0, 0};
        break;
      case 12:
        sc_num = syscall::kMemCreate;
        args = {(next_u64() % 3u) + 1u, static_cast<u64>(PageProt::ReadWrite),
                static_cast<u64>(CoherenceClass::Cached), 0, 0, 0};
        break;
      default: {
        // Close a non-root handle from the pool
        if (pool_len > 3) {
          const u64 ch = pool[3 + (next_u64() % (pool_len - 3))];
          Array<u8, CloseItem::kSize> cl{};
          write_u64_le(Span<u8>(cl), 0x08, ch);
          (void)hw.write_user(root_dom, scratch_ptr, cl);
          sc_num = syscall::kCapClose;
          args = {kScratchVa, 1u, 0, 0, 0, 0};
        }
        break;
      }
    }

    const GenId<ThreadTag> caller = *k.current_thread(CpuId::boot());
    (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{sc_num, args});
    auto inv = k.check_invariants();
    if (!inv.has_value()) {
      std::fprintf(stderr, "  fuzz step %u (sc 0x%x): invariant %s\n",
                   step, sc_num, invariant_error_name(inv.error()));
      QREQUIRE(false);
    }
    if (auto comp = k.last_completion(caller); comp && comp->status == Status::Ok) {
      if (sc_num == syscall::kEndpointCreate || sc_num == syscall::kSignalCreate ||
          sc_num == syscall::kWaitSetCreate || sc_num == syscall::kEndpointMint ||
          sc_num == syscall::kMemCreate) {
        add_handle(comp->r0);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Receiver list (EndpointRecord::receivers_head): a call goes to the lowest-slot thread
// receiving on the endpoint whatever order the receivers blocked in, and stale members (timed
// out, exited, moved to another endpoint) never get a call or break the list. Every syscall
// below checks the invariants, which include the list's. Mirrors Swift ReceiverListTests.
// ---------------------------------------------------------------------------
namespace {

struct RvRig {
  HostKernelBacking backing{};
  SimHw hw{Granule::K4};
  Optional<Kernel> k{};
  u64 ep{0};
  Optional<GenId<ThreadTag>> root_{};
  Optional<GenId<ThreadTag>> low_{};
  Optional<GenId<ThreadTag>> high_{};
  GenId<ThreadTag> root() const { return *root_; }
  GenId<ThreadTag> low() const { return *low_; }
  GenId<ThreadTag> high() const { return *high_; }
  bool ok{false};

  RvRig() {
    BootConfig cfg{};
    auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    if (!booted.has_value()) return;
    k = Optional<Kernel>{move(booted->kernel)};
    const BootHandles h = booted->handles;
    install_scratch_pages(hw, SlotIdx<DomainTag>::from_raw(0).value());
    root_ = h.root_thread;
    auto e = invoke_syscall(*k, hw, syscall::kEndpointCreate);
    if (!e || e->comp.status != Status::Ok) return;
    ep = e->comp.r0;
    const u64 pc = cfg.user.base.raw + 0x20000u;
    const u64 sp = cfg.user.base.raw + 0x30000u;
    for (int i = 0; i < 2; ++i) {
      auto t = invoke_syscall(*k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
      if (!t || t->comp.status != Status::Ok) return;
      if (!invoke_syscall(*k, hw, syscall::kThreadStart, {t->comp.r0, h.root_sched.raw(), 0u, 0, 0, 0})) return;
    }
    int n = 0;
    for (u32 i = 0; i < k->arenas().threads.high_water(); ++i) {
      auto tid = k->arenas().threads.gen_id(*SlotIdx<ThreadTag>::from_raw(i));
      if (!tid || *tid == h.root_thread) continue;
      (n == 0 ? low_ : high_) = *tid;
      ++n;
    }
    ok = n == 2;
  }

  Optional<GenId<ThreadTag>> cur() const { return k->current_thread(CpuId::boot()); }

  bool run_until(GenId<ThreadTag> t) {
    for (int i = 0; i < 16 && cur() != t; ++i) (void)invoke_syscall(*k, hw, syscall::kThreadYield);
    return cur() == t;
  }

  bool receiving(GenId<ThreadTag> t) const {
    auto r = k->arenas().threads.get(t);
    if (!r) return false;
    const auto* act = (*r)->lifecycle.get_if<ThreadActive>();
    const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
    return blk != nullptr && blk->reason.holds<BlockIpcReceive>();
  }

  bool write_msg() {
    return hw.write_user(SlotIdx<DomainTag>::from_raw(0).value(), UserPtr::from_raw(kScratchVa).value(),
                         MsgBlock{}.to_bytes()).has_value();
  }

  // The current thread receives on `e` with a 50 ns deadline, which then expires.
  void time_out_receive(u64 e) {
    (void)invoke_syscall(*k, hw, syscall::kIpcRecv, {e, kMsgVa2, hw.now_ns + 50u, 0, 0, 0});
    hw.now_ns += 100u;
    (void)sim_entry(*k, hw, CpuId::boot(), EntryTimer{});
  }
};

bool lowest_slot_gets_the_call(bool high_first) {
  RvRig r;
  if (!r.ok) return false;
  const auto first = high_first ? r.high() : r.low();
  const auto second = high_first ? r.low() : r.high();
  if (!r.run_until(first)) return false;
  (void)invoke_syscall(*r.k, r.hw, syscall::kIpcRecv, {r.ep, kMsgVa2, kDeadlineNever, 0, 0, 0});
  if (!r.run_until(second)) return false;
  (void)invoke_syscall(*r.k, r.hw, syscall::kIpcRecv, {r.ep, kMsgVa2 + 0x400u, kDeadlineNever, 0, 0, 0});
  if (r.cur() != r.root() || !r.write_msg()) return false;
  (void)sim_entry(*r.k, r.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {r.ep, kScratchVa, kDeadlineNever, 0, 0, 0}});
  return r.k->check_invariants().has_value() && r.cur() == r.low() && !r.receiving(r.low()) && r.receiving(r.high());
}

}  // namespace

QTEST(receiver_list_lowest_slot_whatever_the_block_order) {
  // Both orders: one defeats a first-in-first-out list, the other a newest-first one.
  QEXPECT(lowest_slot_gets_the_call(true));
  QEXPECT(lowest_slot_gets_the_call(false));
}

QTEST(receiver_list_timed_out_receiver_does_not_get_a_later_call) {
  RvRig r;
  QREQUIRE(r.ok && r.run_until(r.low()));
  r.time_out_receive(r.ep);
  QEXPECT(!r.receiving(r.low()));
  // Still on the list (stale); the call must be queued, not delivered to it.
  QREQUIRE(r.run_until(r.root()) && r.write_msg());
  (void)sim_entry(*r.k, r.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {r.ep, kScratchVa, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(r.k->check_invariants().has_value());
  const auto* e = r.k->arenas().endpoints.get_idx(SlotIdx<EndpointTag>::from_raw(0).value());
  QREQUIRE(e != nullptr);
  QEXPECT(e->queued == 1u);
  QREQUIRE(r.run_until(r.low()));
  auto rx = invoke_syscall(*r.k, r.hw, syscall::kIpcRecv, {r.ep, kMsgVa2, kDeadlinePoll, 0, 0, 0});
  QEXPECT(rx && rx->comp.status == Status::Ok);
}

QTEST(receiver_list_exited_stale_receiver_then_call_and_destroy) {
  RvRig r;
  QREQUIRE(r.ok && r.run_until(r.low()));
  r.time_out_receive(r.ep);
  // The stale member exits; its record is released (and leaves the list) when reaped.
  QREQUIRE(r.run_until(r.low()));
  (void)sim_entry(*r.k, r.hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(r.k->check_invariants().has_value());
  QREQUIRE(r.run_until(r.root()));
  QEXPECT(!r.k->arenas().threads.get(r.low()).has_value());
  QREQUIRE(r.write_msg());
  (void)sim_entry(*r.k, r.hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {r.ep, kScratchVa, r.hw.now_ns + 1'000u, 0, 0, 0}});
  r.hw.now_ns += 2'000u;
  (void)sim_entry(*r.k, r.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(r.k->check_invariants().has_value());
  QREQUIRE(r.run_until(r.root()));
  auto d = invoke_syscall(*r.k, r.hw, syscall::kCapDestroy, {r.ep, 0, 0, 0, 0, 0});
  QEXPECT(d && d->comp.status == Status::Ok);
}

QTEST(receiver_list_moved_receiver_survives_the_first_endpoints_destroy) {
  RvRig r;
  QREQUIRE(r.ok);
  auto e2 = invoke_syscall(*r.k, r.hw, syscall::kEndpointCreate);
  QREQUIRE(e2 && e2->comp.status == Status::Ok);
  const u64 ep2 = e2->comp.r0;
  QREQUIRE(r.run_until(r.low()));
  r.time_out_receive(r.ep);
  // Stale on ep, now receiving on ep2: it moves lists.
  QREQUIRE(r.run_until(r.low()));
  (void)invoke_syscall(*r.k, r.hw, syscall::kIpcRecv, {ep2, kMsgVa2, kDeadlineNever, 0, 0, 0});
  QEXPECT(r.receiving(r.low()));
  QREQUIRE(r.run_until(r.root()));
  auto d = invoke_syscall(*r.k, r.hw, syscall::kCapDestroy, {r.ep, 0, 0, 0, 0, 0});
  QEXPECT(d && d->comp.status == Status::Ok);
  QEXPECT(r.receiving(r.low()));  // destroying ep must not wake a receiver on ep2
  QREQUIRE(r.write_msg());
  (void)sim_entry(*r.k, r.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep2, kScratchVa, kDeadlineNever, 0, 0, 0}});
  QREQUIRE(r.k->check_invariants().has_value());
  QEXPECT(r.cur() == r.low());
}

QTEST_MAIN("ipc")

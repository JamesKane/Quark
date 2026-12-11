// SPDX-License-Identifier: BSD-2-Clause
// Host tests for Slice 5: DomainKill cascading teardown, DomainSetPolicy,
// RegionDestroy, CapDestroy, CapTransfer, ThreadSuspend/ReadState/WriteState/
// SetTls/Interrupt, FaultBind/FaultResolve/EntryFault, and rights matrix.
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

constexpr u64 kScratchVa = 0x0002'0000'0000ull;
constexpr u64 kMsgVa2 = 0x0002'0000'1000ull;
constexpr u64 kDeadlinePoll = 0ull;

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
// 1. DomainKill cascading teardown, full reclamation, WaitSet source_dead,
//    and DomainSetPolicy narrowing
// ---------------------------------------------------------------------------
QTEST(domain_kill_and_policy_narrowing) {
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

  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate);
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  const u64 ws_h = ws->comp.r0;

  const u32 free_frames_before = k.arenas().frames.free_count();
  const usize live_doms_before = k.arenas().domains.live_count();

  // Create child domain (4 frames, 12 objects)
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 12u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child_dom_h = dc->comp.r0;
  const u64 child_reg_h = dc->comp.r1;

  // DomainSetPolicy: narrow exec_mint Allow -> Deny succeeds; widening back Deny -> Allow fails!
  DomainPolicyWire pol{};
  pol.exec_mint = static_cast<u8>(PolicyRule::Deny);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainSetPolicy, {child_dom_h, kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::Ok);
  pol.exec_mint = static_cast<u8>(PolicyRule::Allow);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainSetPolicy, {child_dom_h, kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::PolicyDenied);

  // Watch child_dom_h on WaitSet (key=55)
  Array<u8, WatchItem::kSize> wi{};
  write_u64_le(Span<u8>(wi), 0x08, child_dom_h);
  write_u64_le(Span<u8>(wi), 0x10, 55u);
  write_u64_le(Span<u8>(wi), 0x18, 1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, wi).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws_h, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);

  // Create a thread and a sub-region + mapped memory owned by child
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto sc_20 = make_sched_with_prio(k, hw, h.root_sched, 20u);
  QREQUIRE(sc_20.has_value());
  auto ct = invoke_syscall(k, hw, syscall::kThreadCreate, {child_dom_h, pc, sp, 0u, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {ct->comp.r0, *sc_20, 0u, 0, 0, 0})->comp.status == Status::Ok);

  auto cm = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {2u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached),
       child_dom_h, 0, 0});
  QREQUIRE(cm.has_value() && cm->comp.status == Status::Ok);
  // Transfer memory handle into child domain so child holds the only reference
  Array<u8, CopyItem::kSize> tr{};
  write_u16_le(Span<u8>(tr), 0x04, MemoryRights::all().bits);
  write_u64_le(Span<u8>(tr), 0x08, cm->comp.r0);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, tr).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapTransfer, {child_dom_h, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);

  // Create sub-region in child
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionCreate,
                          {child_reg_h, 0xFFFF'FFFF'FFFF'FFFFull, 2u, ProtSet::read().bits, 0, 0})
               ->comp.status == Status::Ok);
  QEXPECT(k.arenas().frames.free_count() == free_frames_before - 2u);

  // Kill child domain -> reaps thread, cap table, memory, sub-region, root region, and domain!
  auto dk = invoke_syscall(k, hw, syscall::kDomainKill, {child_dom_h, 0, 0, 0, 0, 0});
  QREQUIRE(dk.has_value() && dk->comp.status == Status::Ok);

  // All 2 frames and the child domain slot are fully reclaimed!
  QEXPECT(k.arenas().frames.free_count() == free_frames_before);
  QEXPECT(k.arenas().domains.live_count() == live_doms_before);

  // WaitSet received kEventFlagSourceDead for Kind::Domain!
  auto wd = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws_h, kMsgVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(wd.has_value() && wd->comp.status == Status::Ok && wd->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> ev_raw{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kMsgVa2).value(), ev_raw).has_value());
  const EventRecord ev = EventRecord::from_bytes(ev_raw);
  QEXPECT(ev.source_kind == static_cast<u16>(Kind::Domain));
  QEXPECT(ev.key == 55u);
  QEXPECT((ev.flags & kEventFlagSourceDead) != 0u);
  QEXPECT(ev.detail == 2u);  // the death cause rides in the event (docs/05 §12.3): KILLED
}

// ---------------------------------------------------------------------------
// 2. RegionDestroy & CapDestroy
// ---------------------------------------------------------------------------
QTEST(region_destroy_and_cap_destroy) {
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

  // The boot root-region handle lacks Destroy (Swift parity): REGION_DESTROY and CAP_DESTROY on
  // it fail the rights check, and the root SchedContext handle is likewise not destroyable.
  QEXPECT(invoke_syscall(k, hw, syscall::kRegionDestroy, {h.root_region.raw(), 0, 0, 0, 0, 0})
              ->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kCapDestroy, {h.root_region.raw(), 0, 0, 0, 0, 0})
              ->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kCapDestroy, {h.root_sched.raw(), 0, 0, 0, 0, 0})
              ->comp.status == Status::NoRights);

  // Create sub-region -> nested sub-region -> map memory inside nested sub-region
  auto sub1 = invoke_syscall(
      k, hw, syscall::kRegionCreate,
      {h.root_region.raw(), 0xFFFF'FFFF'FFFF'FFFFull, 8u, (ProtSet::read() | ProtSet::write()).bits, 0, 0});
  QREQUIRE(sub1.has_value() && sub1->comp.status == Status::Ok);
  auto sub2 = invoke_syscall(
      k, hw, syscall::kRegionCreate,
      {sub1->comp.r0, 0xFFFF'FFFF'FFFF'FFFFull, 4u, (ProtSet::read() | ProtSet::write()).bits, 0, 0});
  QREQUIRE(sub2.has_value() && sub2->comp.status == Status::Ok);

  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);

  Array<u8, MapItem::kSize> mi{};
  mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(Span<u8>(mi), 0x08, mem->comp.r0);
  write_u32_le(Span<u8>(mi), 0x10, 0u);
  write_u32_le(Span<u8>(mi), 0x14, 1u);
  write_u64_le(Span<u8>(mi), 0x18, 0xFFFF'FFFF'FFFF'FFFFull);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionMap, {sub2->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);

  const usize regions_before = k.arenas().regions.live_count();
  const usize mappings_before = k.arenas().mappings.live_count();

  // RegionDestroy on sub1 recursively frees sub2 and the mapping!
  QEXPECT(invoke_syscall(k, hw, syscall::kRegionDestroy, {sub1->comp.r0, 0, 0, 0, 0, 0})
              ->comp.status == Status::Ok);
  QEXPECT(k.arenas().regions.live_count() == regions_before - 2u);
  QEXPECT(k.arenas().mappings.live_count() == mappings_before - 1u);

  // CapDestroy on Signal removes it immediately
  auto sig = invoke_syscall(k, hw, syscall::kSignalCreate);
  QREQUIRE(sig.has_value() && sig->comp.status == Status::Ok);
  const usize sigs_before = k.arenas().signals.live_count();
  QEXPECT(invoke_syscall(k, hw, syscall::kCapDestroy, {sig->comp.r0, 0, 0, 0, 0, 0})
              ->comp.status == Status::Ok);
  QEXPECT(k.arenas().signals.live_count() == sigs_before - 1u);
}

// ---------------------------------------------------------------------------
// 3. ThreadSuspend, ReadState/WriteState, SetTls, Interrupt & Stop invariants
// ---------------------------------------------------------------------------
QTEST(thread_suspend_state_tls_and_interrupt) {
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

  // ThreadSetTls on current thread
  const u64 tls0 = cfg.user.base.raw + 0x4000u;
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadSetTls, {tls0, 0u, 0, 0, 0, 0})
              ->comp.status == Status::Ok);

  // Create & start lower-priority thread (prio 20)
  auto sc_20 = make_sched_with_prio(k, hw, h.root_sched, 20u);
  QREQUIRE(sc_20.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0x5555u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  const u64 thr_h = tc->comp.r0;
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {thr_h, *sc_20, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);

  // ThreadReadState before suspend -> NotStopped
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadReadState, {thr_h, 0u, kScratchVa, 160u, 0, 0})
              ->comp.status == Status::NotStopped);

  // Suspend target thread -> returns SuspendToken
  auto susp = invoke_syscall(k, hw, syscall::kThreadSuspend, {thr_h, 0u, 0, 0, 0, 0});
  QREQUIRE(susp.has_value() && susp->comp.status == Status::Ok);
  const u64 susp_tok = susp->comp.r0;

  // Read General register state (160 bytes) and verify pc/sp/arg0
  auto rd = invoke_syscall(k, hw, syscall::kThreadReadState, {thr_h, 0u, kScratchVa, 160u, 0, 0});
  QREQUIRE(rd.has_value() && rd->comp.status == Status::Ok && rd->comp.r0 == 160u);
  Array<u8, 160> reg_img{};
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, reg_img).has_value());
  QEXPECT(read_u64_le(Span<const u8>(reg_img), 5 * 8) == 0x5555u);
  QEXPECT(read_u64_le(Span<const u8>(reg_img), 15 * 8) == pc);

  // Modify arg0 to 0x9999 and write state back
  write_u64_le(Span<u8>(reg_img), 5 * 8, 0x9999u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, reg_img).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadWriteState, {thr_h, 0u, kScratchVa, 160u, 0, 0})
              ->comp.status == Status::Ok);

  // Re-read and verify 0x9999 persisted
  Array<u8, 160> reg_img2{};
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadReadState, {thr_h, 0u, kMsgVa2, 160u, 0, 0})
               ->comp.status == Status::Ok);
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kMsgVa2).value(), reg_img2).has_value());
  QEXPECT(read_u64_le(Span<const u8>(reg_img2), 5 * 8) == 0x9999u);

  // Invariant corruption check: StopCountMismatch
  auto& arenas = const_cast<KernelArenas&>(k.arenas());
  auto* target_t = arenas.threads.get_idx_mut(*SlotIdx<ThreadTag>::from_raw(1u));
  QREQUIRE(target_t != nullptr);
  auto* act = target_t->lifecycle.get_if<ThreadActive>();
  QREQUIRE(act != nullptr);
  act->stop = StopStopped{9u};
  auto inv_sc = k.check_invariants();
  QREQUIRE(!inv_sc.has_value() && inv_sc.error() == InvariantError::StopCountMismatch);
  act->stop = StopStopped{1u};
  QREQUIRE(k.check_invariants().has_value());

  // Close SuspendToken -> thread resumes back to ExecReady
  Array<u8, CloseItem::kSize> cl{};
  write_u64_le(Span<u8>(cl), 0x08, susp_tok);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, cl).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(act->stop.holds<StopRunning>());
  QEXPECT(act->exec.holds<ExecReady>());
}

// ---------------------------------------------------------------------------
// 4. FaultBind, EntryFault delivery, and FaultResolve (Resume / TryNext / Terminate)
// ---------------------------------------------------------------------------
QTEST(fault_bind_delivery_and_resolve) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto msg2_ptr = UserPtr::from_raw(kMsgVa2).value();

  // Create thread-stage and domain-stage fault endpoints
  auto ep_thr = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto ep_dom = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep_thr.has_value() && ep_dom.has_value());

  // Create child domain + high-priority thread inside it
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child_dom_h = dc->comp.r0;

  auto sc_70 = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(sc_70.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto ct = invoke_syscall(k, hw, syscall::kThreadCreate, {child_dom_h, pc, sp, 0x1111u, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  const u64 child_thr_h = ct->comp.r0;

  // Bind ep_thr to thread and ep_dom to domain
  QEXPECT(invoke_syscall(k, hw, syscall::kFaultBind, {child_thr_h, ep_thr->comp.r0, 0, 0, 0, 0})
              ->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kFaultBind, {child_dom_h, ep_dom->comp.r0, 0, 0, 0, 0})
              ->comp.status == Status::Ok);

  // Start child thread (prio 70 -> preempts root immediately)
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {child_thr_h, *sc_70, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  const auto child_tid = k.current_thread(CpuId::boot());
  QREQUIRE(child_tid.has_value() && *child_tid != h.root_thread);

  // Inject EntryFault on child thread -> child enters ExecInFault, root runs and receives FaultToken!
  const FaultInfo finfo{FaultClass::MemoryAccess, 2u, 0xDEAD'BEEFull, pc, 0x14u};
  (void)sim_entry(k, hw, CpuId::boot(), EntryFault{finfo});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  auto rx = invoke_syscall(k, hw, syscall::kIpcRecv, {ep_thr->comp.r0, kMsgVa2, kDeadlinePoll, 0, 0, 0});
  QREQUIRE(rx.has_value() && rx->comp.status == Status::Ok);
  const u64 fault_tok = rx->comp.r0;
  QEXPECT(rx->comp.r1 == FaultInfoWire::kSize);
  QEXPECT(rx->comp.r2 == 1u);

  Array<u8, MsgBlock::kSize> raw_m{};
  QREQUIRE(hw.read_user(root_dom, msg2_ptr, raw_m).has_value());
  const MsgBlock m = MsgBlock::from_bytes(raw_m);
  QEXPECT((m.flags & kMsgFlagKernelFault) != 0u);
  const FaultInfoWire fw = FaultInfoWire::from_bytes(Span<const u8>(m.data.data(), FaultInfoWire::kSize));
  QEXPECT(fw.address == 0xDEAD'BEEFull);
  QEXPECT(fw.pc == pc);

  // ThreadReadState using the delivered ThreadCap works while thread is in ExecInFault!
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadReadState, {m.caps[0], 0u, kScratchVa, 160u, 0, 0})
              ->comp.status == Status::Ok);

  // Resolve with FaultResume (disposition = 0) -> child thread resumes and preempts root!
  auto res1 = invoke_syscall(k, hw, syscall::kFaultResolve, {fault_tok, 0u, 0, 0, 0, 0});
  QREQUIRE(res1.has_value() && res1->comp.status == Status::Ok);
  QEXPECT(k.current_thread(CpuId::boot()) == child_tid);

  // Inject second EntryFault -> thread handler resolves with FaultTryNext (2) -> falls through to ep_dom!
  (void)sim_entry(k, hw, CpuId::boot(), EntryFault{finfo});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);
  auto rx2 = invoke_syscall(k, hw, syscall::kIpcRecv, {ep_thr->comp.r0, kMsgVa2, kDeadlinePoll, 0, 0, 0});
  QREQUIRE(rx2.has_value() && rx2->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultResolve, {rx2->comp.r0, 2u, 0, 0, 0, 0})
               ->comp.status == Status::Ok);

  // Domain handler now receives the escalated fault on ep_dom and resolves with FaultTerminateThread (3)!
  auto rx_dom = invoke_syscall(k, hw, syscall::kIpcRecv, {ep_dom->comp.r0, kMsgVa2, kDeadlinePoll, 0, 0, 0});
  QREQUIRE(rx_dom.has_value() && rx_dom->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultResolve, {rx_dom->comp.r0, 3u, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  QEXPECT(k.arenas().threads.live_count() == 1u);  // Only root thread remains!
}

// ---------------------------------------------------------------------------
// 4b. FaultResolve(EmulateReturn): ForeignTrap handler writes r0/r1/carry into the
//     faulted thread's return registers (SimHw: rax, rdx, RFLAGS.CF) and resumes it.
// ---------------------------------------------------------------------------
QTEST(fault_resolve_emulate_return_writes_registers) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  auto sc_70 = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(sc_70.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto ct = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0x1111u, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  const u64 thr_h = ct->comp.r0;
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultBind, {thr_h, ep->comp.r0, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {thr_h, *sc_70, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  const auto child_tid = k.current_thread(CpuId::boot());
  QREQUIRE(child_tid.has_value() && *child_tid != h.root_thread);

  auto general = [&]() {
    Array<u8, 160> img{};
    QEXPECT(hw.state_read(child_tid->idx, StateFlavor::General, img) == 160u);
    return img;
  };
  auto foreign_trap_and_recv = [&]() -> Optional<u64> {
    const FaultInfo finfo{FaultClass::ForeignTrap, 0u, 0u, pc, 0x38u};
    (void)sim_entry(k, hw, CpuId::boot(), EntryFault{finfo});
    if (k.current_thread(CpuId::boot()) != h.root_thread) return nullopt;
    auto rx = invoke_syscall(k, hw, syscall::kIpcRecv, {ep->comp.r0, kMsgVa2, kDeadlinePoll, 0, 0, 0});
    if (!rx.has_value() || rx->comp.status != Status::Ok) return nullopt;
    return rx->comp.r0;
  };

  // carry flag must be 0 or 1
  const auto t1 = foreign_trap_and_recv();
  QREQUIRE(t1.has_value());
  const u64 tok1 = *t1;
  QEXPECT(invoke_syscall(k, hw, syscall::kFaultResolve, {tok1, 1u, 1u, 2u, 2u, 0})
              ->comp.status != Status::Ok);

  // EmulateReturn(r0, r1, carry = 1): rax/rdx written, CF set, rip/rsp untouched, thread resumes
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultResolve,
                          {tok1, 1u, 0xFFFF'FFFF'FFFF'FFF2ull, 0x5678u, 1u, 0})
               ->comp.status == Status::Ok);
  QEXPECT(k.current_thread(CpuId::boot()) == child_tid);
  auto img = general();
  const Span<const u8> s1(img);
  QEXPECT(read_u64_le(s1, 0 * 8) == 0xFFFF'FFFF'FFFF'FFF2ull);
  QEXPECT(read_u64_le(s1, 3 * 8) == 0x5678u);
  QEXPECT((read_u64_le(s1, 17 * 8) & 1u) == 1u);
  QEXPECT(read_u64_le(s1, 15 * 8) == pc);
  QEXPECT(read_u64_le(s1, 16 * 8) == sp);
  QEXPECT(read_u64_le(s1, 5 * 8) == 0x1111u);  // rdi (arg0) untouched

  // EmulateReturn(carry = 0) clears CF again
  const auto t2 = foreign_trap_and_recv();
  QREQUIRE(t2.has_value());
  const u64 tok2 = *t2;
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultResolve, {tok2, 1u, 7u, 9u, 0u, 0})
               ->comp.status == Status::Ok);
  img = general();
  const Span<const u8> s2(img);
  QEXPECT(read_u64_le(s2, 0 * 8) == 7u);
  QEXPECT(read_u64_le(s2, 3 * 8) == 9u);
  QEXPECT((read_u64_le(s2, 17 * 8) & 1u) == 0u);

  // Resume never touches the return registers
  const auto t3 = foreign_trap_and_recv();
  QREQUIRE(t3.has_value());
  const u64 tok3 = *t3;
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultResolve, {tok3, 0u, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  img = general();
  const Span<const u8> s3(img);
  QEXPECT(read_u64_le(s3, 0 * 8) == 7u);
  QEXPECT(read_u64_le(s3, 3 * 8) == 9u);
}

// ---------------------------------------------------------------------------
// 4c. DomainPolicy enforcement: DenyAndKill and bad_handle = Kill tear down the *calling*
//     domain after the syscall; Deny / ReturnError / REVOKED handles do not.
// ---------------------------------------------------------------------------
namespace {

constexpr u64 kForgedHandle = (7ull << 32u) | 500u;  // never allocated -> BAD_HANDLE

struct PolicyChild {
  HostKernelBacking backing{};
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  Optional<Kernel> k{};
  BootHandles h{};
  SlotIdx<DomainTag> root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  Optional<SlotIdx<DomainTag>> child{};
  u64 child_dom_h{0};
  u64 thread_h{0};  // the root's handle to the child's thread

  // Boots, creates a child domain with `pol`, and leaves a high-priority child thread running.
  bool start(DomainPolicyWire pol) {
    auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    if (!booted.has_value()) return false;
    k = Optional<Kernel>{move(booted->kernel)};
    h = booted->handles;
    install_scratch_pages(hw, root_dom);
    if (!hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes())) return false;
    auto dc = invoke_syscall(*k, hw, syscall::kDomainCreate, {4u, 16u, kScratchVa, 0, 0, 0});
    if (!dc || dc->comp.status != Status::Ok) return false;
    child_dom_h = dc->comp.r0;
    auto sc = make_sched_with_prio(*k, hw, h.root_sched, 70u);
    if (!sc) return false;
    const u64 pc = cfg.user.base.raw + 0x20000u;
    const u64 sp = cfg.user.base.raw + 0x30000u;
    auto tc = invoke_syscall(*k, hw, syscall::kThreadCreate, {child_dom_h, pc, sp, 0u, 0, 0});
    if (!tc || tc->comp.status != Status::Ok) return false;
    thread_h = tc->comp.r0;
    auto ts = invoke_syscall(*k, hw, syscall::kThreadStart, {tc->comp.r0, *sc, 0u, 0, 0, 0});
    if (!ts || ts->comp.status != Status::Ok) return false;
    auto cur = k->current_thread(CpuId::boot());
    if (!cur || *cur == h.root_thread) return false;
    auto t = k->arenas().threads.get(*cur);
    if (!t) return false;
    child = (*t)->domain.idx;
    install_scratch_pages(hw, *child);
    return true;
  }
  // Issues a syscall from the running child thread without requiring it to survive.
  void child_syscall(u32 num, Array<u64, 6> args) {
    (void)sim_entry(*k, hw, CpuId::boot(), EntrySyscall{num, args});
  }
  bool child_alive() const {
    const auto* d = k->arenas().domains.get_idx(*child);
    return d != nullptr && d->phase == DomainPhase::Alive;
  }
  bool root_alive() const {
    const auto* d = k->arenas().domains.get_idx(root_dom);
    return d != nullptr && d->phase == DomainPhase::Alive;
  }
  bool running_child() const {
    auto cur = k->current_thread(CpuId::boot());
    return cur.has_value() && *cur != h.root_thread;
  }
};

DomainPolicyWire policy_with(PolicyRule spawn, BadHandleAction bad) {
  DomainPolicyWire p{};
  p.spawn_domain = static_cast<u8>(spawn);
  p.bad_handle = static_cast<u8>(bad);
  return p;
}

}  // namespace

QTEST(policy_deny_and_kill_tears_down_caller) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::DenyAndKill, BadHandleAction::ReturnError)));
  c.child_syscall(syscall::kDomainCreate, {1u, 1u, 0u, 0, 0, 0});
  QEXPECT(!c.child_alive());
  QEXPECT(c.root_alive());
  QEXPECT(!c.running_child());
  QREQUIRE(c.k->check_invariants().has_value());
  // Teardown completes and the root keeps running
  QREQUIRE(invoke_syscall(*c.k, c.hw, syscall::kTimeNow).has_value());
  QEXPECT(c.k->current_thread(CpuId::boot()) == c.h.root_thread);
}

// ---------------------------------------------------------------------------
// Death causes (docs/05 §12): DOMAIN_INFO selectors, THREAD_INFO(EXIT), the obituary ring and the
// event detail field.
// ---------------------------------------------------------------------------
namespace {

struct Death { Status st; u64 r0, r1, r2; };

Death domain_death(PolicyChild& c, u64 sel) {
  auto r = invoke_syscall(*c.k, c.hw, syscall::kDomainInfo, {c.child_dom_h, sel, 0, 0, 0, 0});
  if (!r) return {Status::Invalid, 0, 0, 0};
  return {r->comp.status, r->comp.r0, r->comp.r1, r->comp.r2};
}
Death thread_death(PolicyChild& c) {
  auto r = invoke_syscall(*c.k, c.hw, syscall::kThreadInfo, {c.thread_h, 4u, 0, 0, 0, 0});
  if (!r) return {Status::Invalid, 0, 0, 0};
  return {r->comp.status, r->comp.r0, r->comp.r1, r->comp.r2};
}
// Lets the dying child finish teardown and be reaped (one step per entry).
void reap(PolicyChild& c) {
  for (int i = 0; i < 64; ++i) (void)invoke_syscall(*c.k, c.hw, syscall::kTimeNow);
}
constexpr u64 kPhaseDying = 1u, kPhaseDead = 2u;

}  // namespace

QTEST(death_cause_exit_reports_the_exit_code) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::ReturnError)));
  // An Alive domain reports phase 0 and no cause (asked as the running child, through SELF).
  auto alive = invoke_syscall(*c.k, c.hw, syscall::kDomainInfo, {HandleId::self_handle().raw(), 1u, 0, 0, 0, 0});
  QEXPECT(alive.has_value() && alive->comp.status == Status::Ok && alive->comp.r0 == 0u &&
          alive->comp.r1 == 0u && alive->comp.r2 == 0u);
  c.child_syscall(syscall::kThreadExit, {42u, 0, 0, 0, 0, 0});
  // Through the live record while the domain is still being torn down...
  Death d = domain_death(c, 1u);
  QEXPECT(d.st == Status::Ok && (d.r0 == kPhaseDying || d.r0 == kPhaseDead) && d.r1 == 1u && d.r2 == 42u);
  reap(c);
  // ...and through the obituary ring once the slot is gone (USAGE is REVOKED by then).
  d = domain_death(c, 1u);
  QEXPECT(d.st == Status::Ok && d.r0 == kPhaseDead && d.r1 == 1u && d.r2 == 42u);
  QEXPECT(domain_death(c, 0u).st == Status::Revoked);
  Death t = thread_death(c);
  QEXPECT(t.st == Status::Ok && t.r0 == 1u && t.r1 == 42u && t.r2 == 0u);
  Death f = domain_death(c, 2u);
  QEXPECT(f.st == Status::Ok && f.r0 == 0u && f.r1 == 0u && f.r2 == 0u);  // no fault
  QEXPECT(domain_death(c, 4u).st != Status::Ok);                            // bad selector
  QREQUIRE(c.k->check_invariants().has_value());
}

QTEST(death_cause_fault_handler_dead_keeps_the_fault) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  install_scratch_pages(hw, SlotIdx<DomainTag>::from_raw(0).value());
  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(ep.has_value() && dc.has_value() && dc->comp.status == Status::Ok);
  const u64 dom_h = dc->comp.r0;
  auto sc = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(sc.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  auto ct = invoke_syscall(k, hw, syscall::kThreadCreate, {dom_h, pc, cfg.user.base.raw + 0x30000u, 0u, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultBind, {dom_h, ep->comp.r0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {ct->comp.r0, *sc, 0u, 0, 0, 0})->comp.status == Status::Ok);
  const FaultInfo finfo{FaultClass::MemoryAccess, 1u, 0x5000u, pc, 0x21u};
  (void)sim_entry(k, hw, CpuId::boot(), EntryFault{finfo});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);
  // The handler's endpoint dies while the fault is still queued: nobody can ever resolve it.
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapDestroy, {ep->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  for (int i = 0; i < 64; ++i) (void)invoke_syscall(k, hw, syscall::kTimeNow);
  auto di = [&](u64 sel) { return invoke_syscall(k, hw, syscall::kDomainInfo, {dom_h, sel, 0, 0, 0, 0}); };
  auto d = di(1u);
  QREQUIRE(d.has_value() && d->comp.status == Status::Ok);
  QEXPECT(d->comp.r0 == kPhaseDead && d->comp.r1 == 4u && d->comp.r2 == static_cast<u64>(FaultClass::MemoryAccess));
  auto f = di(2u);
  QREQUIRE(f.has_value() && f->comp.status == Status::Ok);
  QEXPECT((f->comp.r0 >> 32u) == static_cast<u64>(FaultClass::MemoryAccess) && f->comp.r1 == 0x5000u && f->comp.r2 == pc);
  // The thread that raised the fault keeps it too (not KILLED).
  auto t = invoke_syscall(k, hw, syscall::kThreadInfo, {ct->comp.r0, 4u, 0, 0, 0, 0});
  QREQUIRE(t.has_value() && t->comp.status == Status::Ok);
  QEXPECT(t->comp.r0 == 4u && t->comp.r1 == static_cast<u64>(FaultClass::MemoryAccess) && t->comp.r2 == pc);
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(death_cause_policy_kill_names_the_rule) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::DenyAndKill, BadHandleAction::ReturnError)));
  c.child_syscall(syscall::kDomainCreate, {1u, 1u, 0u, 0, 0, 0});
  Death d = domain_death(c, 1u);
  QEXPECT(d.st == Status::Ok && d.r1 == 6u && d.r2 == 1u);  // POLICY_KILL, spawn_domain is byte 1
  reap(c);
  d = domain_death(c, 1u);
  QEXPECT(d.st == Status::Ok && d.r0 == kPhaseDead && d.r1 == 6u && d.r2 == 1u);
  Death t = thread_death(c);
  QEXPECT(t.st == Status::Ok && t.r0 == 2u);  // the thread was killed with its domain
}

QTEST(death_cause_bad_handle_kill) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::Kill)));
  c.child_syscall(syscall::kCapInfo, {kForgedHandle, 0, 0, 0, 0, 0});
  Death d = domain_death(c, 1u);
  QEXPECT(d.st == Status::Ok && d.r1 == 7u);
  reap(c);
  QEXPECT(domain_death(c, 1u).r1 == 7u);
}

QTEST(death_cause_domain_kill_names_the_domain_that_issued_it) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::ReturnError)));
  // The child (the running thread) kills itself through its self handle: the killer is the child.
  const u64 self = HandleId::self_handle().raw();
  auto oid = invoke_syscall(*c.k, c.hw, syscall::kCapInfo, {self, 0, 0, 0, 0, 0});
  QREQUIRE(oid.has_value() && oid->comp.status == Status::Ok);
  c.child_syscall(syscall::kDomainKill, {self, 0, 0, 0, 0, 0});
  QREQUIRE(!c.child_alive());
  reap(c);
  Death d = domain_death(c, 1u);
  QEXPECT(d.st == Status::Ok && d.r0 == kPhaseDead && d.r1 == 2u && d.r2 == oid->comp.r2);
  QEXPECT(thread_death(c).r0 == 2u);
}

QTEST(death_cause_unhandled_fault_keeps_the_fault) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::ReturnError)));
  const u64 pc = c.cfg.user.base.raw + 0x20000u;
  const FaultInfo finfo{FaultClass::MemoryAccess, 2u, 0xDEAD'BEEFull, pc, 0x14u};
  (void)sim_entry(*c.k, c.hw, CpuId::boot(), EntryFault{finfo});
  reap(c);
  Death d = domain_death(c, 1u);
  QEXPECT(d.st == Status::Ok && d.r0 == kPhaseDead && d.r1 == 3u && d.r2 == static_cast<u64>(FaultClass::MemoryAccess));
  Death f = domain_death(c, 2u);
  QEXPECT(f.st == Status::Ok && (f.r0 >> 32u) == static_cast<u64>(FaultClass::MemoryAccess) &&
          (f.r0 & 0xFFFF'FFFFu) == 2u && f.r1 == 0xDEAD'BEEFull && f.r2 == pc);
  Death ft = domain_death(c, 3u);
  QEXPECT(ft.st == Status::Ok && ft.r0 != 0u && ft.r1 == 0x14u);
  Death t = thread_death(c);
  QEXPECT(t.st == Status::Ok && t.r0 == 3u && t.r1 == static_cast<u64>(FaultClass::MemoryAccess) && t.r2 == pc);
}

QTEST(death_obituaries_keep_the_newest_sixteen) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::ReturnError)));
  c.child_syscall(syscall::kThreadExit, {7u, 0, 0, 0, 0, 0});
  reap(c);
  QREQUIRE(domain_death(c, 1u).r1 == 1u);
  // Push the ring past its capacity with unrelated deaths: the child's entry is overwritten.
  const auto pol = DomainPolicyWire{}.to_bytes();
  QREQUIRE(c.hw.write_user(c.root_dom, UserPtr::from_raw(kScratchVa).value(), pol).has_value());
  for (usize i = 0; i < kObituaries; ++i) {
    auto dc = invoke_syscall(*c.k, c.hw, syscall::kDomainCreate, {1u, 1u, kScratchVa, 0, 0, 0});
    QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
    QREQUIRE(invoke_syscall(*c.k, c.hw, syscall::kDomainKill, {dc->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
    reap(c);
  }
  QEXPECT(domain_death(c, 1u).st == Status::Revoked);
  QREQUIRE(c.k->check_invariants().has_value());
}

QTEST(policy_deny_only_returns_policy_denied) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Deny, BadHandleAction::ReturnError)));
  auto r = invoke_syscall(*c.k, c.hw, syscall::kDomainCreate, {1u, 1u, 0u, 0, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::PolicyDenied);
  QEXPECT(c.child_alive());
  QEXPECT(c.running_child());
}

QTEST(bad_handle_kill_on_forged_handle) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::Kill)));
  // A valid call first: Kill must not fire on success
  auto ok = invoke_syscall(*c.k, c.hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ok.has_value() && ok->comp.status == Status::Ok);
  QEXPECT(c.child_alive());
  c.child_syscall(syscall::kCapInfo, {kForgedHandle, 0, 0, 0, 0, 0});
  QEXPECT(!c.child_alive());
  QEXPECT(c.root_alive());
  QREQUIRE(c.k->check_invariants().has_value());
}

QTEST(bad_handle_kill_on_batch_item) {
  PolicyChild c{};
  QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::Kill)));
  CloseItem item{};
  item.h = kForgedHandle;
  QREQUIRE(c.hw.write_user(*c.child, UserPtr::from_raw(kScratchVa).value(), item.to_bytes()).has_value());
  c.child_syscall(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});  // syscall Ok, item BAD_HANDLE
  QEXPECT(!c.child_alive());
  QREQUIRE(c.k->check_invariants().has_value());
}

QTEST(bad_handle_kill_ignores_revoked_and_return_error_survives) {
  {
    PolicyChild c{};
    QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::Kill)));
    auto ep = invoke_syscall(*c.k, c.hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
    QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
    CloseItem item{};
    item.h = ep->comp.r0;
    QREQUIRE(c.hw.write_user(*c.child, UserPtr::from_raw(kScratchVa).value(), item.to_bytes()).has_value());
    QREQUIRE(invoke_syscall(*c.k, c.hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
    auto stale = invoke_syscall(*c.k, c.hw, syscall::kCapInfo, {ep->comp.r0, 0, 0, 0, 0, 0});
    QREQUIRE(stale.has_value());
    QEXPECT(stale->comp.status == Status::Revoked);  // stale, not forged
    QEXPECT(c.child_alive());
  }
  {
    PolicyChild c{};
    QREQUIRE(c.start(policy_with(PolicyRule::Allow, BadHandleAction::ReturnError)));
    auto r = invoke_syscall(*c.k, c.hw, syscall::kCapInfo, {kForgedHandle, 0, 0, 0, 0, 0});
    QREQUIRE(r.has_value());
    QEXPECT(r->comp.status == Status::BadHandle);
    QEXPECT(c.child_alive());
  }
}

// ---------------------------------------------------------------------------
// 4d. SCHED_INFO with original Quark ABI v1 semantics, backed by per-entry CPU-time accounting
// ---------------------------------------------------------------------------
QTEST(sched_info_time_class_feedback_and_charge_chain) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  constexpr u64 kTime = 0, kClass = 1, kFeedback = 2;

  // Root thread runs 1000 ns: charged to the root SchedContext at the next entry.
  hw.advance_time(1000u);
  auto root_t = invoke_syscall(k, hw, syscall::kSchedInfo, {h.root_sched.raw(), kTime, 0, 0, 0, 0});
  QREQUIRE(root_t.has_value() && root_t->comp.status == Status::Ok);
  QEXPECT(root_t->comp.r0 == 1000u);
  QEXPECT(root_t->comp.r1 == 0u);  // throttles: budgets not enforced
  QEXPECT(root_t->comp.r2 == 1u);  // the root thread is bound

  // P: child of root, NOT charging root. C: child of P, charging P (flags: 0x1 charge, 0x2 unlimited).
  auto p = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(p.has_value() && p->comp.status == Status::Ok);
  auto c = invoke_syscall(k, hw, syscall::kSchedCreate, {p->comp.r0, 0u, 0u, 0x3u, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {c->comp.r0, 0u, 70u, 0, 0, 0})
               ->comp.status == Status::Ok);

  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tc->comp.r0, c->comp.r0, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  QREQUIRE(k.current_thread(CpuId::boot()) != h.root_thread);  // worker (prio 70) runs

  // Worker runs 5000 ns, then queries: charged to C and, through charge_parent, to P only.
  hw.advance_time(5000u);
  auto ct = invoke_syscall(k, hw, syscall::kSchedInfo, {c->comp.r0, kTime, 0, 0, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  QEXPECT(ct->comp.r0 == 5000u);
  QEXPECT(ct->comp.r2 == 1u);
  auto pt = invoke_syscall(k, hw, syscall::kSchedInfo, {p->comp.r0, kTime, 0, 0, 0, 0});
  QREQUIRE(pt.has_value() && pt->comp.status == Status::Ok);
  QEXPECT(pt->comp.r0 == 5000u);
  QEXPECT(pt->comp.r2 == 0u);  // no thread bound directly to P
  auto rt = invoke_syscall(k, hw, syscall::kSchedInfo, {h.root_sched.raw(), kTime, 0, 0, 0, 0});
  QREQUIRE(rt.has_value());
  QEXPECT(rt->comp.r0 == 1000u);  // P does not charge root: root unchanged

  // Class: Fixed -> (0, priority, 0). Feedback: none bindable yet -> zeros.
  auto cc = invoke_syscall(k, hw, syscall::kSchedInfo, {c->comp.r0, kClass, 0, 0, 0, 0});
  QREQUIRE(cc.has_value() && cc->comp.status == Status::Ok);
  QEXPECT(cc->comp.r0 == 0u && cc->comp.r1 == 70u && cc->comp.r2 == 0u);
  auto cf = invoke_syscall(k, hw, syscall::kSchedInfo, {c->comp.r0, kFeedback, 0, 0, 0, 0});
  QREQUIRE(cf.has_value() && cf->comp.status == Status::Ok);
  QEXPECT(cf->comp.r0 == 0u && cf->comp.r1 == 0u && cf->comp.r2 == 0u);

  // Requires SchedRight::Info; unknown query is Invalid.
  const u16 no_info = static_cast<u16>(0x003Fu & ~static_cast<u16>(SchedRight::Info));
  auto weak = dup_attenuated(k, hw, root_dom, c->comp.r0, no_info);
  QREQUIRE(weak.has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedInfo, {*weak, kTime, 0, 0, 0, 0})->comp.status ==
          Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedInfo, {c->comp.r0, 3u, 0, 0, 0, 0})->comp.status ==
          Status::Invalid);

  // Destroying P severs C's charge link: a SchedContext reusing P's slot is never charged.
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapDestroy, {p->comp.r0, 0, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  auto p2 = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(p2.has_value() && p2->comp.status == Status::Ok);
  hw.advance_time(700u);  // worker still running on C
  auto c2 = invoke_syscall(k, hw, syscall::kSchedInfo, {c->comp.r0, kTime, 0, 0, 0, 0});
  QREQUIRE(c2.has_value());
  QEXPECT(c2->comp.r0 == 5700u);
  auto p2t = invoke_syscall(k, hw, syscall::kSchedInfo, {p2->comp.r0, kTime, 0, 0, 0, 0});
  QREQUIRE(p2t.has_value() && p2t->comp.status == Status::Ok);
  QEXPECT(p2t->comp.r0 == 0u);
}

// Destroying a SchedContext unbinds its threads: a running one is descheduled and parked off the
// run queue; a context reusing the slot neither counts, charges nor re-prioritises it; SCHED_BIND
// to a live context resumes it with its pending completion.
QTEST(sched_destroy_parks_bound_threads_until_rebound) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  auto c = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {c->comp.r0, 0u, 70u, 0, 0, 0})
               ->comp.status == Status::Ok);
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tc->comp.r0, c->comp.r0, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  const auto worker = k.current_thread(CpuId::boot());
  QREQUIRE(worker.has_value() && *worker != h.root_thread);
  const auto* wt0 = k.arenas().threads.get_idx(worker->idx);
  QREQUIRE(wt0 != nullptr && wt0->lifecycle.get_if<ThreadActive>()->sched.has_value());
  const SlotIdx<SchedTag> c_idx = *wt0->lifecycle.get_if<ThreadActive>()->sched;

  // The worker destroys its own context: it is descheduled and the root thread runs.
  auto d = invoke_syscall(k, hw, syscall::kCapDestroy, {c->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(d.has_value() && d->comp.status == Status::Ok);
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);
  const auto* wt = k.arenas().threads.get_idx(worker->idx);
  QREQUIRE(wt != nullptr);
  const auto* act = wt->lifecycle.get_if<ThreadActive>();
  QREQUIRE(act != nullptr);
  QEXPECT(!act->sched.has_value());
  QEXPECT(act->exec.holds<ExecReady>());
  QEXPECT(!wt->rq.level.has_value());  // parked: not on the run queue
  QEXPECT(k.check_invariants().has_value());

  // A context reusing the slot: no bound threads, no charge, no priority change for the worker.
  auto p2 = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(p2.has_value() && p2->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {p2->comp.r0, 0u, 5u, 0, 0, 0})
               ->comp.status == Status::Ok);
  const auto* reused = k.arenas().scheds.get_idx(c_idx);
  QREQUIRE(reused != nullptr && reused->priority.raw() == 5u);  // p2 occupies C's old slot
  QEXPECT(k.arenas().threads.get_idx(worker->idx)->prio.base == Priority{70});
  hw.advance_time(900u);
  auto p2t = invoke_syscall(k, hw, syscall::kSchedInfo, {p2->comp.r0, 0u, 0, 0, 0, 0});
  QREQUIRE(p2t.has_value() && p2t->comp.status == Status::Ok);
  QEXPECT(p2t->comp.r0 == 0u && p2t->comp.r2 == 0u);
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);  // worker still parked

  // Rebinding to a live context resumes it, and it receives its CAP_DESTROY completion.
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {p2->comp.r0, 0u, 70u, 0, 0, 0})
               ->comp.status == Status::Ok);
  auto b = invoke_syscall(k, hw, syscall::kSchedBind, {tc->comp.r0, p2->comp.r0, 0, 0, 0, 0});
  QREQUIRE(b.has_value() && b->comp.status == Status::Ok);
  QEXPECT(k.current_thread(CpuId::boot()) == worker);
  auto wc = k.last_completion(*worker);
  QREQUIRE(wc.has_value());
  QEXPECT(wc->status == Status::Ok);
  QEXPECT(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 5. Rights matrix for Slice 5 syscalls
// ---------------------------------------------------------------------------
QTEST(lifecycle_rights_matrix) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {2u, 4u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  auto dom_zero = dup_attenuated(k, hw, root_dom, dc->comp.r0, 0u);
  auto reg_zero = dup_attenuated(k, hw, root_dom, h.root_region.raw(), 0u);
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(tc.has_value() && dom_zero.has_value() && reg_zero.has_value());
  auto thr_zero = dup_attenuated(k, hw, root_dom, tc->comp.r0, 0u);
  QREQUIRE(thr_zero.has_value());

  QEXPECT(invoke_syscall(k, hw, syscall::kDomainKill, {*dom_zero, 0, 0, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainSetPolicy, {*dom_zero, kScratchVa, 0, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kRegionDestroy, {*reg_zero, 0, 0, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kCapDestroy, {*reg_zero, 0, 0, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kCapTransfer, {*dom_zero, kScratchVa, 1u, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadSuspend, {*thr_zero, 0u, 0, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadReadState, {*thr_zero, 0u, kScratchVa, 160u, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadWriteState, {*thr_zero, 0u, kScratchVa, 160u, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadInterrupt, {*thr_zero, 0, 0, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kFaultBind, {*thr_zero, 0u, 0, 0, 0, 0})->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kFaultBind, {*dom_zero, 0u, 0, 0, 0, 0})->comp.status == Status::NoRights);
}

// ---------------------------------------------------------------------------
// 6. Severity 1–5 + ThreadInterrupt regression tests & new invariant checks
// ---------------------------------------------------------------------------
QTEST(severity_bugs_regression) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  cfg.cpus = 2;  // 2-CPU machine for Bug 5!
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  auto close_one = [&](u64 handle) -> bool {
    Array<u8, CloseItem::kSize> cl{};
    write_u64_le(Span<u8>(cl), 0x08, handle);
    if (!hw.write_user(root_dom, scratch_ptr, cl).has_value()) return false;
    auto r = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
    return r.has_value() && r->comp.status == Status::Ok && r->comp.r0 == 1u;
  };

  // Bug 1 (Severity 1): CapDestroy signal, reuse slot for new signal, close stale duplicate handle
  // -> must NOT destroy the new signal!
  auto s1 = invoke_syscall(k, hw, syscall::kSignalCreate);
  QREQUIRE(s1.has_value() && s1->comp.status == Status::Ok);
  auto s1_dup = dup_attenuated(k, hw, root_dom, s1->comp.r0, SignalRights::all().bits);
  QREQUIRE(s1_dup.has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapDestroy, {s1->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  auto s2 = invoke_syscall(k, hw, syscall::kSignalCreate);  // reuses s1's slot with gen+1!
  QREQUIRE(s2.has_value() && s2->comp.status == Status::Ok);
  QREQUIRE(close_one(*s1_dup));  // closing stale handle to gen 1
  // s2 MUST still be alive!
  Array<u8, RaiseItem::kSize> ri{};
  write_u64_le(Span<u8>(ri), 0x08, s2->comp.r0);
  write_u64_le(Span<u8>(ri), 0x10, 0x1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ri).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kSignalRaise, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  QREQUIRE(close_one(s2->comp.r0));

  // Bug 2 (Severity 2) & Bug 4 (Severity 4):
  // Create child domain, create memory owned by child while root keeps handle, kill child:
  // - child domain is reclaimed immediately (memory orphaned to parent!)
  // - child_dom_h is immediately revoked (ThreadCreate fails with Revoked!)
  const usize doms_before = k.arenas().domains.live_count();
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child_dom_h = dc->comp.r0;
  auto cm = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached),
       child_dom_h, 0, 0});
  QREQUIRE(cm.has_value() && cm->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kDomainKill, {child_dom_h, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  // Child domain reclaimed even though root still holds cm!
  QEXPECT(k.arenas().domains.live_count() == doms_before);
  // Trying ThreadCreate on killed child_dom_h returns Revoked!
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadCreate, {child_dom_h, pc, sp, 0u, 0, 0})
              ->comp.status == Status::Revoked);
  QREQUIRE(close_one(cm->comp.r0));

  // Bug 3 (Severity 3): Destroying an endpoint with a queued kernel-fault call AND a queued
  // unrelated user caller must wake the unrelated user caller with PeerDead (not stuck!).
  auto ep_mix = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep_mix.has_value() && ep_mix->comp.status == Status::Ok);
  const u64 ep_mix_h = ep_mix->comp.r0;

  auto dc_f = invoke_syscall(k, hw, syscall::kDomainCreate, {2u, 4u, 0u, 0, 0, 0});
  QREQUIRE(dc_f.has_value() && dc_f->comp.status == Status::Ok);
  auto sc_70 = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(sc_70.has_value());
  auto tf = invoke_syscall(k, hw, syscall::kThreadCreate, {dc_f->comp.r0, pc, sp, 0u, 0, 0});
  QREQUIRE(tf.has_value() && tf->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultBind, {tf->comp.r0, ep_mix_h, 0, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tf->comp.r0, *sc_70, 0u, 0, 0, 0})->comp.status == Status::Ok);
  // Trigger fault -> queues CallOriginKernelFault on ep_mix!
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntryFault{FaultInfo{FaultClass::MemoryAccess, 2u, 0x1000u, pc, 0u}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Now queue an unrelated user caller behind the fault call on ep_mix
  auto tu = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(tu.has_value() && tu->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tu->comp.r0, *sc_70, 0u, 0, 0, 0})->comp.status == Status::Ok);
  const auto tu_tid = *k.current_thread(CpuId::boot());
  MsgBlock empty_msg{};
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kMsgVa2).value(), empty_msg.to_bytes()).has_value());
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {ep_mix_h, kMsgVa2, 0xFFFF'FFFF'FFFF'FFFFull, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Destroy ep_mix -> fault call triggers deferred domain teardown, AND tu wakes with PeerDead!
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapDestroy, {ep_mix_h, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.last_completion(tu_tid)->status == Status::PeerDead);
  // Exit tu back to root
  QREQUIRE(k.current_thread(CpuId::boot()) == tu_tid);
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Bug 5 (Severity 5): On 2 CPUs, suspending a thread running on CPU 1 + EntryCrossCpu stops it!
  auto t_cpu1 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(t_cpu1.has_value() && t_cpu1->comp.status == Status::Ok);
  // Start pinned to CPU 1 (a[2] = cpu_id + 1 = 2)
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {t_cpu1->comp.r0, h.root_sched.raw(), 2u, 0, 0, 0})
               ->comp.status == Status::Ok);
  // Schedule CPU 1 via EntryTimer -> t_cpu1 is now running on CPU 1!
  Exit ex_c1 = sim_entry(k, hw, CpuId{1}, EntryTimer{});
  QREQUIRE(ex_c1.holds<ExitRun>());
  const auto c1_tid = *k.current_thread(CpuId{1});

  // CPU 0 suspends t_cpu1 -> sets StopStopping, kicks CPU 1, and blocks until it has stopped
  // (Swift `suspendWaitsUntilTargetLeavesCpu`).
  const usize kicks_before = hw.kicks.size();
  Exit ex_susp = sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadSuspend, {t_cpu1->comp.r0, 0u, 0, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(ex_susp.holds<ExitIdle>());
  QEXPECT(hw.kicks.size() == kicks_before + 1u);

  // CPU 1 handles EntryCrossCpu -> settle_stop parks t_cpu1 as StopStopped, which completes the
  // suspend: CPU 1 picks up the woken root thread, whose completion is the token.
  Exit ex_c1b = sim_entry(k, hw, CpuId{1}, EntryCrossCpu{});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(ex_c1b.holds<ExitRun>() && ex_c1b.get<ExitRun>().thread == h.root_thread);
  QEXPECT(k.current_thread(CpuId{1}) != c1_tid);
  auto tok = k.last_completion(h.root_thread);
  QREQUIRE(tok.has_value() && tok->status == Status::Ok);

  // Bug 6: ThreadInterrupt on a merely-suspended thread must NOT overwrite its last_completion!
  const auto saved_comp = k.last_completion(c1_tid);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadInterrupt, {t_cpu1->comp.r0, 0, 0, 0, 0, 0}, CpuId{1})
              ->comp.status == Status::Ok);
  QEXPECT(k.last_completion(c1_tid) == saved_comp);
  {
    Array<u8, CloseItem::kSize> cl{};
    write_u64_le(Span<u8>(cl), 0x08, tok->r0);
    QREQUIRE(hw.write_user(root_dom, scratch_ptr, cl).has_value());
    auto r = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0}, CpuId{1});
    QREQUIRE(r.has_value() && r->comp.status == Status::Ok && r->comp.r0 == 1u);
  }

  // Verify the 3 new invariant checks catch deliberate corruption:
  auto& arenas = const_cast<KernelArenas&>(k.arenas());
  // 1) ReclaimableDeadDomain
  auto dead_d = arenas.domains.alloc(DomainRecord{
      .parent = root_dom, .phase = DomainPhase::Dead});
  QREQUIRE(dead_d.has_value());
  auto inv_rd = k.check_invariants();
  QREQUIRE(!inv_rd.has_value() && inv_rd.error() == InvariantError::ReclaimableDeadDomain);
  arenas.domains.release(dead_d->idx);
  QREQUIRE(k.check_invariants().has_value());

  // 2) LiveThreadInDeadDomain (a Dying domain may keep threads across entries; a Dead one not)
  auto* root_d = arenas.domains.get_idx_mut(root_dom);
  root_d->phase = DomainPhase::Dead;
  auto inv_lt = k.check_invariants();
  QREQUIRE(!inv_lt.has_value() && inv_lt.error() == InvariantError::LiveThreadInDeadDomain);
  root_d->phase = DomainPhase::Alive;
  QREQUIRE(k.check_invariants().has_value());

  // 3) OrphanedIpcCaller
  auto* c1_rec = arenas.threads.get_idx_mut(c1_tid.idx);
  QREQUIRE(c1_rec != nullptr);
  const auto saved_lc = c1_rec->lifecycle;
  c1_rec->lifecycle = ThreadActive{
      .sched = *SlotIdx<SchedTag>::from_raw(0u),
      .exec = ExecBlocked{
          BlockIpcReply{GenId<CallTag>{*SlotIdx<CallTag>::from_raw(0u), Gen<CallTag>::initial()}},
          nullopt},
      .arrival = Instant::zero(),
  };
  auto inv_oi = k.check_invariants();
  QREQUIRE(!inv_oi.has_value() && inv_oi.error() == InvariantError::OrphanedIpcCaller);
  c1_rec->lifecycle = saved_lc;
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 7. Regression tests for parent-before-child kill leak & 2-CPU block-before-settle
// ---------------------------------------------------------------------------
QTEST(parent_kill_and_2cpu_settle_regression) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  cfg.cpus = 2;
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
  const auto msg2_ptr = UserPtr::from_raw(kMsgVa2).value();

  auto close_one = [&](u64 hv) -> bool {
    Array<u8, CloseItem::kSize> cl{};
    write_u64_le(Span<u8>(cl), 0x08, hv);
    if (!hw.write_user(root_dom, scratch_ptr, cl).has_value()) return false;
    auto r = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
    return r.has_value() && r->comp.status == Status::Ok && r->comp.r0 == 1u;
  };

  // Bug 1: Parent killed before child whose memory another domain (root) holds.
  // Root -> Parent -> Child; Child owns mem (handle held by Root).
  // Kill Parent, then kill Child, then close mem -> BOTH Parent and Child must be reclaimed!
  QREQUIRE(k.arenas().domains.live_count() == 1u);
  auto ep_setup = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep_setup.has_value() && ep_setup->comp.status == Status::Ok);
  const u64 ep_setup_h = ep_setup->comp.r0;

  auto p_dom = invoke_syscall(k, hw, syscall::kDomainCreate, {8u, 20u, 0u, 0, 0, 0});
  QREQUIRE(p_dom.has_value() && p_dom->comp.status == Status::Ok);
  const u64 parent_h = p_dom->comp.r0;
  const auto parent_dom_idx = SlotIdx<DomainTag>::from_raw(1u).value();
  install_scratch_pages(hw, parent_dom_idx);

  // Copy ep_setup into parent domain so t_parent can pass child_h and mem_h back to root
  CopyItem ci{};
  ci.mask = EndpointRights::all().bits;
  ci.h = ep_setup_h;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ci.to_bytes()).has_value());
  auto cp_ep = invoke_syscall(k, hw, syscall::kCapCopy, {parent_h, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(cp_ep.has_value() && cp_ep->comp.status == Status::Ok && cp_ep->comp.r0 == 1u);
  Array<u8, CopyItem::kSize> ci_out{};
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, ci_out).has_value());
  const u64 ep_in_parent = read_u64_le(Span<const u8>(ci_out), 0x10);

  auto sc_70 = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(sc_70.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tp = invoke_syscall(k, hw, syscall::kThreadCreate, {parent_h, pc, sp, 0u, 0, 0});
  QREQUIRE(tp.has_value() && tp->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tp->comp.r0, *sc_70, 1u, 0, 0, 0})
               ->comp.status == Status::Ok);
  // t_parent is now running on CPU 0!
  const auto tp_tid = *k.current_thread(CpuId::boot());
  QREQUIRE(tp_tid != h.root_thread);

  // t_parent creates child domain (true child of parent!) and memory owned by child
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0}});
  QREQUIRE(k.last_completion(tp_tid)->status == Status::Ok);
  const u64 child_in_parent = k.last_completion(tp_tid)->r0;

  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kMemCreate,
                               {1u, static_cast<u64>(PageProt::ReadWrite),
                                static_cast<u64>(CoherenceClass::Cached), child_in_parent, 0, 0}});
  QREQUIRE(k.last_completion(tp_tid)->status == Status::Ok);
  const u64 mem_in_parent = k.last_completion(tp_tid)->r0;
  QREQUIRE(k.arenas().domains.live_count() == 3u);

  // t_parent sends child_h and mem_h to root via IpcCall on ep_in_parent
  MsgBlock pass_msg{};
  pass_msg.cap_count = 2u;
  pass_msg.caps[0] = child_in_parent;
  pass_msg.caps[1] = mem_in_parent;
  pass_msg.rights[0] = DomainRights::all().bits;
  pass_msg.rights[1] = MemoryRights::all().bits;
  QREQUIRE(hw.write_user(parent_dom_idx, msg2_ptr, pass_msg.to_bytes()).has_value());
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {ep_in_parent, kMsgVa2, 0xFFFF'FFFF'FFFF'FFFFull, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Root receives child_h and mem_h from t_parent
  auto rx_setup = invoke_syscall(k, hw, syscall::kIpcRecv, {ep_setup_h, kMsgVa2, kDeadlinePoll, 0, 0, 0});
  QREQUIRE(rx_setup.has_value() && rx_setup->comp.status == Status::Ok);
  Array<u8, MsgBlock::kSize> rx_raw{};
  QREQUIRE(hw.read_user(root_dom, msg2_ptr, rx_raw).has_value());
  const MsgBlock rx_m = MsgBlock::from_bytes(rx_raw);
  QREQUIRE(rx_m.cap_count == 2u);
  const u64 child_h = rx_m.caps[0];
  const u64 mem_h = rx_m.caps[1];

  // Kill parent FIRST (revokes parent handle, parent becomes Dead with children==1)
  QREQUIRE(invoke_syscall(k, hw, syscall::kDomainKill, {parent_h, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(k.arenas().domains.live_count() == 3u);

  // Kill child SECOND -> child orphans mem up through Dead parent to Root, both reaped!
  auto kd_child = invoke_syscall(k, hw, syscall::kDomainKill, {child_h, 0, 0, 0, 0, 0});
  if (!kd_child.has_value() || kd_child->comp.status != Status::Ok) {
    std::fprintf(stderr, "  DomainKill(child_h=%llu) failed status=%u\n",
                 static_cast<unsigned long long>(child_h),
                 kd_child ? static_cast<unsigned>(kd_child->comp.status) : 999u);
  }
  QREQUIRE(kd_child.has_value() && kd_child->comp.status == Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(k.arenas().domains.live_count() == 1u);

  // Close last memory handle -> memory freed cleanly and invariants hold
  QREQUIRE(close_one(mem_h));
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(k.arenas().domains.live_count() == 1u);

  // Bug 2: On 2 CPUs, target is suspended while running on CPU 1, then blocks in IpcRecv
  // BEFORE EntryCrossCpu arrives. It must settle to StopStopped (with wait intact),
  // ThreadReadState must succeed, and waking it via IpcCall must NOT let it run until resumed!
  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const u64 ep_h = ep->comp.r0;

  auto t1 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(t1.has_value() && t1->comp.status == Status::Ok);
  const u64 t1_h = t1->comp.r0;
  // Pin t1 to CPU 1 (a[2] = cpu_id + 1 = 2)
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {t1_h, h.root_sched.raw(), 2u, 0, 0, 0})
               ->comp.status == Status::Ok);
  Exit ex1 = sim_entry(k, hw, CpuId{1}, EntryTimer{});
  QREQUIRE(ex1.holds<ExitRun>());
  const auto t1_tid = *k.current_thread(CpuId{1});

  // CPU 0 suspends t1 -> StopStopping; the caller (root) waits until t1 has stopped (Swift).
  Exit ex_susp = sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadSuspend, {t1_h, 0u, 0, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(ex_susp.holds<ExitIdle>());

  // Before EntryCrossCpu, CPU 1 executes IpcRecv (blocks on ep) -> must settle to StopStopped,
  // which completes the suspend: CPU 1 then runs the woken root thread.
  Exit ex_blk = sim_entry(k, hw, CpuId{1},
                          EntrySyscall{syscall::kIpcRecv,
                                       {ep_h, kMsgVa2, 0xFFFF'FFFF'FFFF'FFFFull, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(ex_blk.holds<ExitRun>() && ex_blk.get<ExitRun>().thread == h.root_thread);
  auto tok = k.last_completion(h.root_thread);
  QREQUIRE(tok.has_value() && tok->status == Status::Ok);
  const u64 susp_h = tok->r0;

  // ThreadReadState must succeed (NOT Status::NotStopped)!
  auto rs = invoke_syscall(k, hw, syscall::kThreadReadState, {t1_h, 0u, kScratchVa, 160u, 0, 0}, CpuId{1});
  QREQUIRE(rs.has_value());
  QEXPECT(rs->comp.status == Status::Ok);

  // Send a message to ep from a second thread on CPU 0 -> wakes t1 from BlockIpcReceive, but
  // t1 is still StopStopped so it MUST NOT run.
  auto t2 = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0}, CpuId{1});
  QREQUIRE(t2.has_value() && t2->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {t2->comp.r0, *sc_70, 1u, 0, 0, 0}, CpuId{1})
               ->comp.status == Status::Ok);
  Exit ex_t2 = sim_entry(k, hw, CpuId::boot(), EntryCrossCpu{});
  QREQUIRE(ex_t2.holds<ExitRun>());
  QREQUIRE(k.current_thread(CpuId::boot()) != h.root_thread);
  MsgBlock call_msg{};
  call_msg.data_len = 4u;
  call_msg.data[0] = 0x42u;
  QREQUIRE(hw.write_user(root_dom, msg2_ptr, call_msg.to_bytes()).has_value());
  (void)sim_entry(k, hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {ep_h, kMsgVa2, 0xFFFF'FFFF'FFFF'FFFFull, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());

  // Schedule CPU 1 -> t1 MUST NOT run while the suspend token is still held!
  Exit ex_still_stopped = sim_entry(k, hw, CpuId{1}, EntryTimer{});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(!(ex_still_stopped.holds<ExitRun>() && ex_still_stopped.get<ExitRun>().thread == t1_tid));
  QEXPECT(k.current_thread(CpuId{1}) == h.root_thread);

  // Close suspend token -> t1 becomes runnable; once root yields CPU 1, t1 runs with its
  // IpcRecv Ok completion!
  {
    Array<u8, CloseItem::kSize> cl{};
    write_u64_le(Span<u8>(cl), 0x08, susp_h);
    QREQUIRE(hw.write_user(root_dom, scratch_ptr, cl).has_value());
    auto r = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0}, CpuId{1});
    QREQUIRE(r.has_value() && r->comp.status == Status::Ok && r->comp.r0 == 1u);
  }
  Exit ex_resumed = sim_entry(k, hw, CpuId{1}, EntrySyscall{syscall::kThreadYield, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(ex_resumed.holds<ExitRun>());
  QEXPECT(k.current_thread(CpuId{1}) == t1_tid);
  QEXPECT(k.last_completion(t1_tid)->status == Status::Ok);
}

// ---------------------------------------------------------------------------
// 8. Multi-domain 2-CPU seeded random-syscall fuzzer (typed handles + coverage)
// ---------------------------------------------------------------------------
QTEST(multi_domain_two_cpu_fuzz) {
  u32 total_suspends = 0;
  u32 total_kills = 0;
  u32 total_ipc_deliveries = 0;
  u32 total_fault_deliveries = 0;
  u32 total_handle_copies = 0;
  u32 total_trace_sessions = 0;

  constexpr u32 kSeeds = 16u;
  constexpr u32 kStepsPerSeed = 250u;

  for (u32 seed = 1u; seed <= kSeeds; ++seed) {
    HostKernelBacking backing{};
    SimHw hw(Granule::K4);
    BootConfig cfg{};
    cfg.cpus = 2;
    auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    QREQUIRE(booted.has_value());
    Kernel k = move(booted->kernel);
    const BootHandles h = booted->handles;
    const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();

    // Track which live domain address spaces have scratch pages mapped.
    u64 mapped_doms_mask = 0u;
    auto sync_scratch_pages = [&]() {
      for (u32 d = 0; d < 64u && d < k.arenas().domains.capacity(); ++d) {
        auto didx = SlotIdx<DomainTag>::from_raw(d).value();
        const auto* dom = k.arenas().domains.get_idx(didx);
        const bool alive = (dom != nullptr && dom->phase == DomainPhase::Alive);
        const u64 bit = 1ull << d;
        if (alive && (mapped_doms_mask & bit) == 0u) {
          install_scratch_pages(hw, didx);
          mapped_doms_mask |= bit;
        } else if (!alive && (mapped_doms_mask & bit) != 0u) {
          mapped_doms_mask &= ~bit;
        }
      }
    };
    sync_scratch_pages();
    const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
    const auto msg2_ptr = UserPtr::from_raw(kMsgVa2).value();

    u64 rng = 0xD1B5'4A32'D192'ED03ull ^ (static_cast<u64>(seed) * 0x9E37'79B9'7F4A'7C15ull);
    auto next = [&]() -> u64 {
      rng ^= rng >> 12u;
      rng ^= rng << 25u;
      rng ^= rng >> 27u;
      return rng * 0x2545'F491'4F6C'DD1Dull;
    };

    struct Pool {
      Array<u64, 16> items{};
      usize len{0};
      void add(u64 v) noexcept {
        if (v == 0) return;
        for (usize i = 0; i < len; ++i) {
          if (items[i] == v) return;
        }
        if (len < items.size()) items[len++] = v;
        else items[v % items.size()] = v;
      }
      u64 pick(u64 r) const noexcept { return (len > 0) ? items[r % len] : 0u; }
      void remove_at(usize idx) noexcept {
        if (idx < len) {
          items[idx] = items[len - 1u];
          --len;
        }
      }
    };

    Pool doms{};
    Pool threads{};
    Pool endpoints{};
    Pool mems{};
    Pool suspends{};
    Pool trace_h{};

    const u64 pc = cfg.user.base.raw + 0x20000u;
    const u64 sp = cfg.user.base.raw + 0x30000u;

    auto root_call = [&](u32 num, Array<u64, 6> a) -> qstd::Optional<Completion> {
      if (k.current_thread(CpuId::boot()) != h.root_thread) return nullopt;
      (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{num, a});
      if (!k.check_invariants().has_value()) return nullopt;
      sync_scratch_pages();
      return k.last_completion(h.root_thread);
    };

    // Pre-seed rich multi-domain state:
    // Root -> Parent -> Child, fault_ep, 2 IPC endpoints, memory owned by child, 3 worker threads.
    auto fault_ep_c = root_call(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0});
    QREQUIRE(fault_ep_c.has_value() && fault_ep_c->status == Status::Ok);
    const u64 fault_ep = fault_ep_c->r0;

    auto ep0_c = root_call(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0});
    QREQUIRE(ep0_c.has_value() && ep0_c->status == Status::Ok);
    const u64 ep0 = ep0_c->r0;
    endpoints.add(ep0);

    auto ep1_c = root_call(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0});
    QREQUIRE(ep1_c.has_value() && ep1_c->status == Status::Ok);
    endpoints.add(ep1_c->r0);

    auto p_dom = root_call(syscall::kDomainCreate, {12u, 24u, 0u, 0, 0, 0});
    QREQUIRE(p_dom.has_value() && p_dom->status == Status::Ok);
    doms.add(p_dom->r0);

    auto c_dom = root_call(syscall::kDomainCreate, {6u, 12u, 0u, 0, 0, 0});
    QREQUIRE(c_dom.has_value() && c_dom->status == Status::Ok);
    doms.add(c_dom->r0);

    if (auto cm = root_call(syscall::kMemCreate,
                            {1u, static_cast<u64>(PageProt::ReadWrite),
                             static_cast<u64>(CoherenceClass::Cached), c_dom->r0, 0, 0});
        cm && cm->status == Status::Ok) {
      mems.add(cm->r0);
    }

    // Bind fault_ep to parent and child domains
    (void)root_call(syscall::kFaultBind, {p_dom->r0, fault_ep, 0, 0, 0, 0});
    (void)root_call(syscall::kFaultBind, {c_dom->r0, fault_ep, 0, 0, 0, 0});

    // Copy ep0 into parent & child domains so child threads can IPC too
    const Array<u64, 2> copy_doms{p_dom->r0, c_dom->r0};
    Array<u64, 64> dom_ep_handle{};
    dom_ep_handle[0] = ep0;
    for (u64 target_d : copy_doms) {
      CopyItem ci{};
      ci.mask = EndpointRights::all().bits;
      ci.h = ep0;
      (void)hw.write_user(root_dom, scratch_ptr, ci.to_bytes());
      if (auto cp = root_call(syscall::kCapCopy, {target_d, kScratchVa, 1u, 0, 0, 0});
          cp && cp->status == Status::Ok && cp->r0 == 1u) {
        Array<u8, CopyItem::kSize> ci_out{};
        (void)hw.read_user(root_dom, scratch_ptr, ci_out);
        const u64 new_ep = read_u64_le(Span<const u8>(ci_out), 0x10);
        ++total_handle_copies;
        // Record the copied endpoint handle for this child domain slot
        for (u32 d = 1u; d < 16u; ++d) {
          if (dom_ep_handle[d] == 0u && k.arenas().domains.get_idx(SlotIdx<DomainTag>::from_raw(d).value()) != nullptr) {
            dom_ep_handle[d] = new_ep;
            break;
          }
        }
      }
    }

    // Start 3 worker threads: root worker (CPU 1), parent worker (floating), child worker (floating)
    const Array<u64, 3> init_doms{h.self_domain.raw(), p_dom->r0, c_dom->r0};
    const Array<u64, 3> init_cpus{2u, 0u, 0u};
    for (usize w = 0; w < 3u; ++w) {
      if (auto tc = root_call(syscall::kThreadCreate, {init_doms[w], pc, sp, w + 1u, 0, 0});
          tc && tc->status == Status::Ok) {
        threads.add(tc->r0);
        if (w > 0) (void)root_call(syscall::kFaultBind, {tc->r0, fault_ep, 0, 0, 0, 0});
        (void)root_call(syscall::kThreadStart, {tc->r0, h.root_sched.raw(), init_cpus[w], 0, 0, 0});
      }
    }

    // Track per-thread active reply tokens for workers serving IPC
    Array<u64, 32> reply_tok_by_slot{};

    for (u32 step = 0; step < kStepsPerSeed; ++step) {
      const CpuId cpu{static_cast<u16>(next() & 1u)};

      // Sometimes deliver cross-CPU kick immediately, sometimes delay it so the other CPU
      // executes a blocking syscall first (directly exercising Bug 2!).
      if (!hw.kicks.empty() && (next() % 3u) == 0u) {
        const CpuId kicked{hw.kicks.back()};
        hw.kicks.pop_back();
        (void)sim_entry(k, hw, kicked, EntryCrossCpu{});
        QREQUIRE(k.check_invariants().has_value());
        continue;
      }
      if (hw.timers[cpu.index()].has_value() && (next() % 4u) == 0u) {
        hw.now_ns = hw.timers[cpu.index()]->ns;
        (void)sim_entry(k, hw, cpu, EntryTimer{});
        QREQUIRE(k.check_invariants().has_value());
        continue;
      }

      auto cur = k.current_thread(cpu);
      if (!cur.has_value()) {
        hw.now_ns += 10u;
        (void)sim_entry(k, hw, cpu, EntryTimer{});
        QREQUIRE(k.check_invariants().has_value());
        continue;
      }

      const bool is_root = (*cur == h.root_thread);
      const u32 cur_slot = cur->idx.raw() % 32u;

      if (!is_root) {
        // Worker thread actions: fault, IPC recv/call/reply, yield!
        // Note: in child domains, the copied ep0 is handle 1 (slot 0 in child cap table) or ep0 in root.
        const auto* trec = k.arenas().threads.get_idx(cur->idx);
        const u32 dslot = (trec != nullptr && trec->domain.idx.raw() < 64u) ? trec->domain.idx.raw() : 0u;
        const u64 worker_ep = (dom_ep_handle[dslot] != 0u) ? dom_ep_handle[dslot] : ep0;
        const u32 wop = static_cast<u32>(next() % 11u);

        if (reply_tok_by_slot[cur_slot] != 0u && wop < 4u) {
          const u64 rtok = reply_tok_by_slot[cur_slot];
          reply_tok_by_slot[cur_slot] = 0u;
          MsgBlock rep{};
          rep.data_len = 4u;
          if (trec != nullptr) {
            (void)hw.write_user(trec->domain.idx, msg2_ptr, rep.to_bytes());
          }
          (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kIpcReply, {rtok, kMsgVa2, 0, 0, 0, 0}});
          QREQUIRE(k.check_invariants().has_value());
          continue;
        }

        if ((wop == 0u || wop == 1u) && dslot != 0u) {
          // Trigger fault on child domain worker (never root domain!)
          (void)sim_entry(k, hw, cpu,
                          EntryFault{FaultInfo{FaultClass::MemoryAccess, 2u, 0x4000u + step, pc, 0u}});
          QREQUIRE(k.check_invariants().has_value());
          continue;
        }
        if (wop == 2u || wop == 3u) {
          // Blocking IpcRecv with finite deadline (exercises 2-CPU block-before-settle + IPC delivery!)
          const u64 dl = hw.now_ns + 40u;
          (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kIpcRecv, {worker_ep, kMsgVa2, dl, 0, 0, 0}});
          QREQUIRE(k.check_invariants().has_value());
          if (auto comp = k.last_completion(*cur); comp && comp->status == Status::Ok) {
            ++total_ipc_deliveries;
            reply_tok_by_slot[cur_slot] = comp->r0;
          }
          continue;
        }
        if (wop == 4u || wop == 5u) {
          // Blocking IpcCall with finite deadline
          MsgBlock m{};
          m.data_len = 4u;
          m.data[0] = static_cast<u8>(step & 0xFFu);
          if (trec != nullptr) {
            (void)hw.write_user(trec->domain.idx, msg2_ptr, m.to_bytes());
          }
          const u64 dl = hw.now_ns + 40u;
          (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kIpcCall, {worker_ep, kMsgVa2, dl, 0, 0, 0}});
          QREQUIRE(k.check_invariants().has_value());
          if (auto comp = k.last_completion(*cur); comp && comp->status == Status::Ok) {
            ++total_ipc_deliveries;
          }
          continue;
        }
        if (wop == 6u && dslot != 0u) {
          // Child worker creates a grandchild domain (real multi-level domain tree!)
          (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kDomainCreate, {2u, 4u, 0u, 0, 0, 0}});
          sync_scratch_pages();
          auto inv_gc = k.check_invariants();
          if (!inv_gc.has_value()) {
            std::fprintf(stderr, "  fuzz seed %u step %u (grandchild DomainCreate): invariant %s\n",
                         seed, step, invariant_error_name(inv_gc.error()));
          }
          QREQUIRE(inv_gc.has_value());
          continue;
        }
        (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kThreadYield, {0, 0, 0, 0, 0, 0}});
        QREQUIRE(k.check_invariants().has_value());
        continue;
      }

      // Root thread actions: always keeps root alive and non-blocked!
      const u32 op = static_cast<u32>(next() % 22u);
      u32 sc_num = syscall::kTimeNow;
      Array<u64, 6> args{0, 0, 0, 0, 0, 0};

      switch (op) {
        case 0:
        case 17: {  // Poll fault_ep and resolve any queued fault!
          (void)sim_entry(k, hw, cpu,
                          EntrySyscall{syscall::kIpcRecv, {fault_ep, kMsgVa2, kDeadlinePoll, 0, 0, 0}});
          QREQUIRE(k.check_invariants().has_value());
          if (auto comp = k.last_completion(*cur); comp && comp->status == Status::Ok) {
            ++total_fault_deliveries;
            const u64 disp = (next() % 4u == 0u) ? 1u : 0u;  // 75% Resume, 25% Terminate
            (void)sim_entry(k, hw, cpu,
                            EntrySyscall{syscall::kFaultResolve, {comp->r0, disp, 0, 0, 0, 0}});
            QREQUIRE(k.check_invariants().has_value());
          }
          continue;
        }
        case 1:
        case 16: {  // Create child domain
          sc_num = syscall::kDomainCreate;
          args = {4u, 8u, 0u, 0, 0, 0};
          break;
        }
        case 2:
        case 15: {  // Kill a child/parent domain (never self_domain!)
          if (doms.len > 0) {
            const usize idx = next() % doms.len;
            const u64 target_kill = doms.items[idx];
            doms.remove_at(idx);
            sc_num = syscall::kDomainKill;
            args = {target_kill, 0, 0, 0, 0, 0};
          }
          break;
        }
        case 3:
        case 4: {  // Create + immediately start a worker thread in root or child domain
          const u64 target_d = (doms.len > 0 && (next() % 3u) != 0u) ? doms.pick(next()) : h.self_domain.raw();
          (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kThreadCreate, {target_d, pc, sp, step, 0, 0}});
          QREQUIRE(k.check_invariants().has_value());
          if (auto comp = k.last_completion(*cur); comp && comp->status == Status::Ok) {
            const u64 th = comp->r0;
            threads.add(th);
            if (target_d != h.self_domain.raw()) {
              (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kFaultBind, {th, fault_ep, 0, 0, 0, 0}});
              QREQUIRE(k.check_invariants().has_value());
            }
            const u64 cpu_pin = next() % 3u;
            (void)sim_entry(k, hw, cpu,
                            EntrySyscall{syscall::kThreadStart, {th, h.root_sched.raw(), cpu_pin, 0, 0, 0}});
            QREQUIRE(k.check_invariants().has_value());
          }
          continue;
        }
        case 5:
        case 6: {  // Suspend a worker thread (prune revoked handles)
          if (threads.len > 0) {
            const usize idx = next() % threads.len;
            const u64 th = threads.items[idx];
            (void)sim_entry(k, hw, cpu, EntrySyscall{syscall::kThreadSuspend, {th, 0u, 0, 0, 0, 0}});
            QREQUIRE(k.check_invariants().has_value());
            if (auto comp = k.last_completion(*cur)) {
              if (comp->status == Status::Ok) {
                suspends.add(comp->r0);
                ++total_suspends;
              } else if (comp->status == Status::Revoked) {
                threads.remove_at(idx);
              }
            }
            continue;
          }
          break;
        }
        case 7: {  // Read state of a worker thread
          if (threads.len > 0) {
            sc_num = syscall::kThreadReadState;
            args = {threads.pick(next()), 0u, kScratchVa, 160u, 0, 0};
          }
          break;
        }
        case 8: {  // Close a suspend token (resuming stopped thread!)
          if (suspends.len > 0) {
            const usize idx = next() % suspends.len;
            Array<u8, CloseItem::kSize> cl{};
            write_u64_le(Span<u8>(cl), 0x08, suspends.items[idx]);
            (void)hw.write_user(root_dom, scratch_ptr, cl);
            suspends.remove_at(idx);
            sc_num = syscall::kCapClose;
            args = {kScratchVa, 1u, 0, 0, 0, 0};
          }
          break;
        }
        case 9: {  // Create memory owned by a child domain while root keeps the handle
          const u64 owner_d = (doms.len > 0) ? doms.pick(next()) : 0u;
          sc_num = syscall::kMemCreate;
          args = {1u, static_cast<u64>(PageProt::ReadWrite),
                  static_cast<u64>(CoherenceClass::Cached), owner_d, 0, 0};
          break;
        }
        case 10: {  // Close a memory handle in root (triggers deferred dead-domain reap if any)
          if (mems.len > 0) {
            const usize idx = next() % mems.len;
            Array<u8, CloseItem::kSize> cl{};
            write_u64_le(Span<u8>(cl), 0x08, mems.items[idx]);
            (void)hw.write_user(root_dom, scratch_ptr, cl);
            mems.remove_at(idx);
            sc_num = syscall::kCapClose;
            args = {kScratchVa, 1u, 0, 0, 0, 0};
          }
          break;
        }
        case 11: {  // Copy endpoint/memory handle into root or a child domain
          if (endpoints.len > 0) {
            const u64 src = endpoints.pick(next());
            const u64 dst = (doms.len > 0 && (next() & 1u) == 0u) ? doms.pick(next()) : h.self_domain.raw();
            CopyItem ci{};
            ci.mask = EndpointRights::all().bits;
            ci.h = src;
            (void)hw.write_user(root_dom, scratch_ptr, ci.to_bytes());
            sc_num = syscall::kCapCopy;
            args = {dst, kScratchVa, 1u, 0, 0, 0};
          }
          break;
        }
        case 18: {  // Open a trace session over a random domain (SUBTREE) or the root (GLOBAL)
          sc_num = syscall::kTraceOpen;
          if ((next() & 1u) != 0u && doms.len > 0) {
            args = {doms.pick(next()), 0u, next() & kTraceClassMask, 0, 0, 0};
          } else {
            args = {h.self_domain.raw(), next() & 1u, next() & kTraceClassMask, 0, 0, 0};
          }
          break;
        }
        case 19: {  // Control a session: any op, any argument that may be valid or not
          if (trace_h.len > 0) {
            sc_num = syscall::kTraceCtl;
            const u64 top = next() % 6u;
            u64 targ = 0;
            if (top == 2u) targ = next() & 0x7FFu;
            else if (top == 4u) targ = next() % 70u;
            else if (top == 5u) targ = next() % 3u;
            args = {trace_h.pick(next()), top, targ, 0, 0, 0};
            if (top == 0u || (next() % 3u) == 0u) args = {trace_h.pick(next()), 0u, 0u, 0, 0, 0};  // START
          }
          break;
        }
        case 20: {  // Drain a session
          if (trace_h.len > 0) {
            sc_num = syscall::kTraceRead;
            args = {trace_h.pick(next()), kScratchVa, 1u + next() % 64u, 0, 0, 0};
          }
          break;
        }
        case 21: {  // Close a session handle (the last one frees the slot and clears observers)
          if (trace_h.len > 0) {
            const usize idx = next() % trace_h.len;
            Array<u8, CloseItem::kSize> cl{};
            write_u64_le(Span<u8>(cl), 0x08, trace_h.items[idx]);
            (void)hw.write_user(root_dom, scratch_ptr, cl);
            trace_h.remove_at(idx);
            sc_num = syscall::kCapClose;
            args = {kScratchVa, 1u, 0, 0, 0, 0};
          }
          break;
        }
        case 12:
        case 13:
        case 14: {  // Root IpcRecv on ep0 with poll timeout (never blocks root; replies immediately!)
          (void)sim_entry(k, hw, cpu,
                          EntrySyscall{syscall::kIpcRecv, {ep0, kMsgVa2, kDeadlinePoll, 0, 0, 0}});
          QREQUIRE(k.check_invariants().has_value());
          if (auto comp = k.last_completion(*cur); comp && comp->status == Status::Ok) {
            ++total_ipc_deliveries;
            MsgBlock rep{};
            rep.data_len = 4u;
            (void)hw.write_user(root_dom, msg2_ptr, rep.to_bytes());
            (void)sim_entry(k, hw, cpu,
                            EntrySyscall{syscall::kIpcReply, {comp->r0, kMsgVa2, 0, 0, 0, 0}});
            QREQUIRE(k.check_invariants().has_value());
          }
          continue;
        }
        default: {
          if ((next() & 3u) == 0u) {
            sc_num = syscall::kThreadYield;
          } else if (threads.len > 0) {
            sc_num = syscall::kThreadInterrupt;
            args = {threads.pick(next()), 0, 0, 0, 0, 0};
          }
          break;
        }
      }

      (void)sim_entry(k, hw, cpu, EntrySyscall{sc_num, args});
      sync_scratch_pages();
      auto inv = k.check_invariants();
      if (!inv.has_value()) {
        std::fprintf(stderr, "  2cpu fuzz seed %u step %u (cpu %u sc 0x%x): invariant %s\n",
                     seed, step, cpu.raw, sc_num, invariant_error_name(inv.error()));
        QREQUIRE(false);
      }
      if (auto comp = k.last_completion(*cur); comp && comp->status == Status::Ok) {
        if (sc_num == syscall::kDomainCreate) doms.add(comp->r0);
        else if (sc_num == syscall::kDomainKill) ++total_kills;
        else if (sc_num == syscall::kTraceOpen) { trace_h.add(comp->r0); ++total_trace_sessions; }
        else if (sc_num == syscall::kThreadSuspend) {
          suspends.add(comp->r0);
          ++total_suspends;
        } else if (sc_num == syscall::kMemCreate) mems.add(comp->r0);
        else if (sc_num == syscall::kCapCopy) ++total_handle_copies;
        else if (sc_num == syscall::kIpcCall) ++total_ipc_deliveries;
      }
    }
  }

  // Assert meaningful coverage across all 16 seeds!
  if (total_suspends < 20u || total_kills < 15u || total_ipc_deliveries < 15u ||
      total_fault_deliveries < 10u || total_handle_copies < 32u) {
    std::fprintf(stderr, "  fuzz coverage: susp=%u kills=%u ipc=%u faults=%u copies=%u\n",
                 total_suspends, total_kills, total_ipc_deliveries,
                 total_fault_deliveries, total_handle_copies);
  }
  QEXPECT(total_suspends >= 20u);
  QEXPECT(total_kills >= 15u);
  QEXPECT(total_ipc_deliveries >= 15u);
  QEXPECT(total_fault_deliveries >= 10u);
  QEXPECT(total_handle_copies >= 32u);
  QEXPECT(total_trace_sessions >= 8u);
}

// A stale handle must not destroy whatever now occupies its object's slot.
QTEST(cap_destroy_through_a_stale_handle_is_refused) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  const auto check = [&](u32 create, Array<u64, 6> args, u16 all_rights) {
    auto a = invoke_syscall(k, hw, create, args);
    QREQUIRE(a.has_value() && a->comp.status == Status::Ok);
    auto dup = dup_attenuated(k, hw, root_dom, a->comp.r0, all_rights);
    QREQUIRE(dup.has_value());
    QREQUIRE(invoke_syscall(k, hw, syscall::kCapDestroy, {a->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
    auto b = invoke_syscall(k, hw, create, args);  // reuses the slot
    QREQUIRE(b.has_value() && b->comp.status == Status::Ok);
    QEXPECT(invoke_syscall(k, hw, syscall::kCapDestroy, {*dup, 0, 0, 0, 0, 0})->comp.status == Status::Revoked);
    // The new object is untouched: its own handle still destroys it.
    QEXPECT(invoke_syscall(k, hw, syscall::kCapDestroy, {b->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  };
  check(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0}, SignalRights::all().bits);
  check(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0}, EndpointRights::all().bits);
  check(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0}, WaitSetRights::all().bits);
  check(syscall::kMemCreate,
        {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0},
        MemoryRights::all().bits);
}

// A suspend token that outlives its suspender must not refund whoever reuses the domain slot.
QTEST(suspend_token_never_refunds_the_slots_next_domain) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  const auto child_dom = SlotIdx<DomainTag>::from_raw(1).value();
  install_scratch_pages(hw, root_dom);
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  const u64 self = HandleId::self_handle().raw();

  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 12u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 d_h = dc->comp.r0;
  QREQUIRE(hw.map(child_dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF001'0000ull}}, PageProt::ReadWrite,
                  CoherenceClass::Cached).has_value());

  const auto give = [&](u64 src, u16 mask) -> u64 {  // copy a root handle into the child
    Array<u8, CopyItem::kSize> item{};
    write_u16_le(Span<u8>(item), 0x04, mask);
    write_u64_le(Span<u8>(item), 0x08, src);
    QEXPECT(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), item).has_value());
    auto r = invoke_syscall(k, hw, syscall::kCapCopy, {d_h, kScratchVa, 1u, 0, 0, 0});
    QEXPECT(r.has_value() && r->comp.r0 == 1u);
    QEXPECT(hw.read_user(root_dom, UserPtr::from_raw(kScratchVa).value(), item).has_value());
    return read_u64_le(Span<u8>(item), 0x10);
  };

  // A root thread to be suspended, and a higher-priority child thread to do the suspending.
  auto target = invoke_syscall(k, hw, syscall::kThreadCreate, {self, pc, sp, 0u, 0, 0});
  QREQUIRE(target.has_value() && target->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {target->comp.r0, h.root_sched.raw(), 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  const u64 target_in_d = give(target->comp.r0, ThreadRights::all().bits);
  const u64 root_in_d = give(self, DomainRights::all().bits);
  auto worker = invoke_syscall(k, hw, syscall::kThreadCreate, {d_h, pc, sp, 0u, 0, 0});
  QREQUIRE(worker.has_value() && worker->comp.status == Status::Ok);
  auto prio = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(prio.has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {worker->comp.r0, *prio, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);

  auto sus = invoke_syscall(k, hw, syscall::kThreadSuspend, {target_in_d, 0u, 0, 0, 0, 0});
  QREQUIRE(sus.has_value() && sus->comp.status == Status::Ok);
  Array<u8, CopyItem::kSize> item{};
  write_u16_le(Span<u8>(item), 0x04, TokenRights::all().bits);
  write_u64_le(Span<u8>(item), 0x08, sus->comp.r0);
  QREQUIRE(hw.write_user(child_dom, UserPtr::from_raw(kScratchVa).value(), item).has_value());
  auto tr = invoke_syscall(k, hw, syscall::kCapTransfer, {root_in_d, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(tr.has_value() && tr->comp.r0 == 1u);
  QREQUIRE(hw.read_user(child_dom, UserPtr::from_raw(kScratchVa).value(), item).has_value());
  const u64 token = read_u64_le(Span<u8>(item), 0x10);
  (void)sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});

  auto next = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(next.has_value() && next->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadCreate, {next->comp.r0, pc, sp, 0u, 0, 0})->comp.status ==
           Status::Ok);
  const auto* nd = k.arenas().domains.get_idx(child_dom);
  QREQUIRE(nd != nullptr);  // the new domain took the dead one's slot
  const u32 used = nd->budget.objects.used().raw;

  Array<u8, CloseItem::kSize> cl{};
  write_u64_le(Span<u8>(cl), 0x08, token);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), cl).has_value());
  auto closed = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(closed.has_value() && closed->comp.r0 == 1u);
  QEXPECT(k.arenas().domains.get_idx(child_dom)->budget.objects.used().raw == used);
}

// One domain filling its capability table must leave the shared pool for the others.
QTEST(one_domain_cannot_drain_the_capability_pool) {
  HostKernelCapacities caps = HostKernelCapacities::standard();
  caps.cap_chunks = 4;
  HostKernelBacking backing(caps);
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  cfg.cap_chunks_per_domain = 2;  // 32 slots
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 64u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  u32 given = 0;
  for (; given < 128u; ++given) {
    Array<u8, CopyItem::kSize> item{};
    write_u16_le(Span<u8>(item), 0x04, DomainRights::all().bits);
    write_u64_le(Span<u8>(item), 0x08, HandleId::self_handle().raw());
    QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), item).has_value());
    auto r = invoke_syscall(k, hw, syscall::kCapCopy, {dc->comp.r0, kScratchVa, 1u, 0, 0, 0});
    QREQUIRE(r.has_value());
    if (r->comp.r0 != 1u) break;
  }
  QEXPECT(given == 31u);  // 32 slots, one already in use
  // The root domain can still grow into a second chunk.
  for (u32 i = 0; i < 16u; ++i) {
    QEXPECT(invoke_syscall(k, hw, syscall::kSignalCreate)->comp.status == Status::Ok);
  }
}

// A charging child made fixed and unlimited (through TimeConstraint) still spends its parent's
// budget, so it may not derive a context that escapes it.
QTEST(sched_create_cannot_escape_an_ancestors_budget) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const u64 root = booted->handles.root_sched.raw();

  auto p = invoke_syscall(k, hw, syscall::kSchedCreate, {root, 300u, 1000u, 0u, 0, 0});
  QREQUIRE(p.has_value() && p->comp.status == Status::Ok);
  auto c = invoke_syscall(k, hw, syscall::kSchedCreate, {p->comp.r0, 100u, 1000u, 1u, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {c->comp.r0, 2u, 10u, 20u, 1000u, 0})->comp.status ==
           Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {c->comp.r0, 0u, 50u, 0, 0, 0})->comp.status ==
           Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedCreate, {c->comp.r0, 0u, 0u, 2u, 0, 0})->comp.status ==
          Status::PolicyDenied);  // unlimited and uncharged
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedCreate, {c->comp.r0, 100u, 1000u, 0u, 0, 0})->comp.status ==
          Status::PolicyDenied);  // budgeted but uncharged
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedCreate, {c->comp.r0, 100u, 1000u, 1u, 0, 0})->comp.status ==
          Status::Ok);
}

// Clone rights alone must not turn into read access to the contents.
QTEST(mem_clone_needs_read_on_the_source) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  auto m = invoke_syscall(k, hw, syscall::kMemCreate,
                          {1u, static_cast<u64>(PageProt::ReadWrite),
                           static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(m.has_value() && m->comp.status == Status::Ok);
  auto clone_only = dup_attenuated(k, hw, root_dom, m->comp.r0, MemoryRights(MemoryRight::Clone).bits);
  QREQUIRE(clone_only.has_value());
  auto c = invoke_syscall(k, hw, syscall::kMemCloneCow,
                          {*clone_only, static_cast<u64>(PageProt::ReadWrite), 0, 0, 0, 0});
  QEXPECT(c.has_value() && c->comp.status == Status::NoRights);
  auto with_read = dup_attenuated(
      k, hw, root_dom, m->comp.r0, (MemoryRights(MemoryRight::Clone) | MemoryRights(MemoryRight::Read)).bits);
  QREQUIRE(with_read.has_value());
  auto ok = invoke_syscall(k, hw, syscall::kMemCloneCow,
                           {*with_read, static_cast<u64>(PageProt::ReadWrite), 0, 0, 0, 0});
  QEXPECT(ok.has_value() && ok->comp.status == Status::Ok);
}

// A bad event buffer loses no events: those already written count, the rest stay queued.
QTEST(waitset_wait_keeps_events_it_could_not_write) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);

  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate);
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  u64 sigs[2]{};
  for (u32 i = 0; i < 2u; ++i) {
    auto s = invoke_syscall(k, hw, syscall::kSignalCreate);
    QREQUIRE(s.has_value() && s->comp.status == Status::Ok);
    sigs[i] = s->comp.r0;
    Array<u8, WatchItem::kSize> wi{};
    write_u64_le(Span<u8>(wi), 0x08, sigs[i]);
    write_u64_le(Span<u8>(wi), 0x10, 100u + i);
    write_u64_le(Span<u8>(wi), 0x18, 1u);
    QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), wi).has_value());
    QREQUIRE(invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
    Array<u8, RaiseItem::kSize> ri{};
    write_u64_le(Span<u8>(ri), 0x08, sigs[i]);
    write_u64_le(Span<u8>(ri), 0x10, 1u);
    QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), ri).has_value());
    QREQUIRE(invoke_syscall(k, hw, syscall::kSignalRaise, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  }

  const u64 unmapped = kMsgVa2 + 0x1000u;
  auto none = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws->comp.r0, unmapped, 2u, kDeadlinePoll, 0, 0});
  QREQUIRE(none.has_value());
  QEXPECT(none->comp.status == Status::Invalid);
  // Room for one record before the unmapped page.
  auto one = invoke_syscall(k, hw, syscall::kWaitSetWait,
                            {ws->comp.r0, unmapped - EventRecord::kSize, 2u, kDeadlinePoll, 0, 0});
  QREQUIRE(one.has_value());
  QEXPECT(one->comp.status == Status::Ok && one->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> rec{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(unmapped - EventRecord::kSize).value(), rec).has_value());
  QEXPECT(read_u64_le(Span<u8>(rec), 0x08) == 100u);  // oldest first
  QEXPECT(read_u64_le(Span<u8>(rec), 0x10) == 1u);
  auto rest = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws->comp.r0, kMsgVa2, 2u, kDeadlinePoll, 0, 0});
  QREQUIRE(rest.has_value());
  QEXPECT(rest->comp.status == Status::Ok && rest->comp.r0 == 1u);
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kMsgVa2).value(), rec).has_value());
  QEXPECT(read_u64_le(Span<u8>(rec), 0x08) == 101u);
  QEXPECT(read_u64_le(Span<u8>(rec), 0x10) == 1u);
}

// A child region handle never grants a map right its parent handle lacks.
QTEST(subregion_handle_cannot_exceed_its_parents_map_rights) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u16 map_bits = (RegionRights(RegionRight::MapRo) | RegionRights(RegionRight::MapRw) |
                        RegionRights(RegionRight::MapRx)).bits;

  auto narrow = dup_attenuated(k, hw, root_dom, booted->handles.root_region.raw(),
                               (RegionRights(RegionRight::Subregion) | RegionRights(RegionRight::MapRo)).bits);
  QREQUIRE(narrow.has_value());
  auto sub = invoke_syscall(k, hw, syscall::kRegionCreate, {*narrow, ~u64{0}, 4u, 0x7u, 0, 0});
  QREQUIRE(sub.has_value() && sub->comp.status == Status::Ok);
  auto info = invoke_syscall(k, hw, syscall::kCapInfo, {sub->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(info.has_value() && info->comp.status == Status::Ok);
  const u16 got = static_cast<u16>(info->comp.r1 & 0xFFFFu);
  QEXPECT((got & map_bits) == RegionRights(RegionRight::MapRo).bits);
  QEXPECT((got & RegionRights(RegionRight::Copy).bits) == 0u);
  // The creator can still destroy what it made.
  QEXPECT((got & RegionRights(RegionRight::Destroy).bits) != 0u);

  // Subregion alone passes on no map or copy right at all.
  auto bare = dup_attenuated(k, hw, root_dom, booted->handles.root_region.raw(),
                             RegionRights(RegionRight::Subregion).bits);
  QREQUIRE(bare.has_value());
  auto none = invoke_syscall(k, hw, syscall::kRegionCreate, {*bare, ~u64{0}, 4u, 0x7u, 0, 0});
  QREQUIRE(none.has_value() && none->comp.status == Status::Ok);
  auto ni = invoke_syscall(k, hw, syscall::kCapInfo, {none->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(ni.has_value() && ni->comp.status == Status::Ok);
  QEXPECT((static_cast<u16>(ni->comp.r1) & (map_bits | RegionRights(RegionRight::Copy).bits)) == 0u);
}

// ---------------------------------------------------------------------------
// THREAD_INFO (docs/05 §7.1)
// ---------------------------------------------------------------------------
QTEST(thread_info_queries) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  auto info = [&](u64 thr, u64 q) { return invoke_syscall(k, hw, syscall::kThreadInfo, {thr, q, 0, 0, 0, 0}); };
  auto object_id = [&](u64 handle) {
    auto r = invoke_syscall(k, hw, syscall::kCapInfo, {handle, 0, 0, 0, 0, 0});
    return (r.has_value() && r->comp.status == Status::Ok) ? r->comp.r2 : ~u64{0};
  };

  // The boot thread: Active, Running on CPU 0, not stopped, dispatched once at boot.
  const u64 root_thr = h.init_thread.raw();
  auto st = info(root_thr, 0);
  QREQUIRE(st.has_value() && st->comp.status == Status::Ok);
  QEXPECT((st->comp.r0 & 0xFFu) == 1u);           // Active
  QEXPECT(((st->comp.r0 >> 8u) & 0xFFu) == 1u);   // Running
  QEXPECT(((st->comp.r0 >> 16u) & 0xFFu) == 0u);  // not stopped
  QEXPECT(st->comp.r1 == 0u && st->comp.r2 == 0u);
  auto tm = info(root_thr, 1);
  QREQUIRE(tm.has_value() && tm->comp.status == Status::Ok);
  QEXPECT(tm->comp.r2 == 1u);
  auto sc = info(root_thr, 2);
  QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  QEXPECT(sc->comp.r0 == object_id(h.root_sched.raw()));
  QEXPECT(sc->comp.r1 == sc->comp.r2);  // no inheritance
  auto ow = info(root_thr, 3);
  QREQUIRE(ow.has_value() && ow->comp.status == Status::Ok);
  QEXPECT(ow->comp.r0 == object_id(self));
  QEXPECT(ow->comp.r1 == object_id(root_thr));
  QEXPECT(ow->comp.r2 == 0u);  // no fault binding

  // A created thread is not Active yet; once started at a lower priority it is Ready.
  auto sc_20 = make_sched_with_prio(k, hw, h.root_sched, 20u);
  QREQUIRE(sc_20.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {self, pc, sp, 0x5555u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  const u64 thr = tc->comp.r0;
  auto created = info(thr, 0);
  QREQUIRE(created.has_value() && created->comp.status == Status::Ok);
  QEXPECT((created->comp.r0 & 0xFFu) == 0u && created->comp.r2 == ~u64{0});
  QEXPECT(info(thr, 2)->comp.r0 == 0u);  // no scheduling context yet
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {thr, *sc_20, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  auto ready = info(thr, 0);
  QREQUIRE(ready.has_value() && ready->comp.status == Status::Ok);
  QEXPECT((ready->comp.r0 & 0xFFu) == 1u && ((ready->comp.r0 >> 8u) & 0xFFu) == 0u);
  QEXPECT(ready->comp.r2 == ~u64{0});
  QEXPECT(info(thr, 1)->comp.r2 == 0u);  // never dispatched
  QEXPECT(info(thr, 2)->comp.r2 == 20u);

  // Suspending it stops it: stop overlay 2, one token, block reason 5.
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadSuspend, {thr, 0u, 0, 0, 0, 0})->comp.status == Status::Ok);
  auto stopped = info(thr, 0);
  QREQUIRE(stopped.has_value() && stopped->comp.status == Status::Ok);
  QEXPECT(((stopped->comp.r0 >> 16u) & 0xFFu) == 2u);
  QEXPECT(((stopped->comp.r0 >> 24u) & 0xFFFFu) == 1u);
  QEXPECT(((stopped->comp.r0 >> 8u) & 0xFFu) == 2u && (stopped->comp.r1 & 0xFFu) == 5u);

  // A fault-bound endpoint is reported by OWNER.
  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultBind, {thr, ep->comp.r0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(info(thr, 3)->comp.r2 == object_id(ep->comp.r0));

  // EXIT on a live thread reports no cause; bad queries and nonzero tail arguments fail.
  QEXPECT(info(thr, 4)->comp.status == Status::Ok && info(thr, 4)->comp.r0 == 0u);
  QEXPECT(info(thr, 5)->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadInfo, {thr, 0u, 1u, 0, 0, 0})->comp.status != Status::Ok);

  // StateRead is required, and a non-thread handle is a kind mismatch.
  auto nostate = dup_attenuated(k, hw, root_dom, thr, 0x0001u);
  QREQUIRE(nostate.has_value());
  QEXPECT(info(*nostate, 0)->comp.status == Status::NoRights);
  QEXPECT(info(h.root_region.raw(), 0)->comp.status != Status::Ok);
}

// ---------------------------------------------------------------------------
// KSTATS (docs/05 §9): arena and frame statistics, root-object Debug authority
// ---------------------------------------------------------------------------
QTEST(kstats_arena_and_frames_sets) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
  const u64 self = HandleId::self_handle().raw();
  Array<u8, 64> raw{};
  Span<u8> buf(raw);

  // A zero-length probe with no buffer reports the index count and writes nothing.
  auto probe = invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, 0u, 0u, 0u});
  QREQUIRE(probe.has_value() && probe->comp.status == Status::Ok);
  QEXPECT(probe->comp.r0 == 0u && probe->comp.r1 == kKStatArenaCount);

  // A too-small buffer is also a probe.
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, Span<const u8>(buf.data(), 32)).has_value());
  auto small = invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 1u, kScratchVa, 16u, 0u});
  QREQUIRE(small.has_value() && small->comp.status == Status::Ok);
  QEXPECT(small->comp.r0 == 0u && small->comp.r1 == kKStatArenaCount);

  // Every arena reports its capacity, and the threads arena has the boot thread live.
  for (u64 idx = 0; idx < kKStatArenaCount; ++idx) {
    auto r = invoke_syscall(k, hw, syscall::kKstats, {self, 0u, idx, kScratchVa, 32u, 0u});
    QREQUIRE(r.has_value() && r->comp.status == Status::Ok);
    QEXPECT(r->comp.r0 == kKStatArenaSize && r->comp.r1 == kKStatArenaCount);
    QREQUIRE(hw.read_user(root_dom, scratch_ptr, Span<u8>(buf.data(), 32)).has_value());
    const u32 capacity = read_u32_le(buf, 0x00);
    if (idx == 24u) {  // debug_states (docs/05 §5) does not exist: an all-zero record
      QEXPECT(capacity == 0u && read_u64_le(buf, 0x18) == 0u);
      continue;
    }
    if (idx == 25u) QEXPECT(capacity == 4u);  // traces
    const u32 live = read_u32_le(buf, 0x04);
    const u32 unnamed = read_u32_le(buf, 0x08);
    const u32 retired = read_u32_le(buf, 0x0C);
    const u32 peak = read_u32_le(buf, 0x10);
    QEXPECT(capacity > 0u);
    QEXPECT(live + unnamed + retired <= capacity);
    QEXPECT(peak >= live);
    QEXPECT(read_u64_le(buf, 0x18) == 0u);
    if (idx == 1u) QEXPECT(live >= 1u);
  }
  // The domains arena matches the kernel's own count.
  auto dom_stat = invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, kScratchVa, 32u, 0u});
  QREQUIRE(dom_stat.has_value() && dom_stat->comp.status == Status::Ok);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, Span<u8>(buf.data(), 32)).has_value());
  QEXPECT(read_u32_le(buf, 0x04) == k.arenas().domains.live_count());

  // Creating a domain raises live and the peak.
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 12u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  auto dom_stat2 = invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, kScratchVa, 32u, 0u});
  QREQUIRE(dom_stat2.has_value() && dom_stat2->comp.status == Status::Ok);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, Span<u8>(buf.data(), 32)).has_value());
  QEXPECT(read_u32_le(buf, 0x04) == k.arenas().domains.live_count());
  QEXPECT(read_u32_le(buf, 0x10) >= read_u32_le(buf, 0x04));

  // Frames.
  auto fr = invoke_syscall(k, hw, syscall::kKstats, {self, 1u, 0u, kScratchVa, 48u, 0u});
  QREQUIRE(fr.has_value() && fr->comp.status == Status::Ok);
  QEXPECT(fr->comp.r0 == kKStatFramesSize && fr->comp.r1 == 1u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, Span<u8>(buf.data(), 48)).has_value());
  const u32 total = read_u32_le(buf, 0x00);
  const u32 free_f = read_u32_le(buf, 0x04);
  const u32 allocated = read_u32_le(buf, 0x08);
  const u32 reserved = read_u32_le(buf, 0x0C);
  QEXPECT(total == k.arenas().frames.capacity());
  QEXPECT(free_f == k.arenas().frames.free_count());
  QEXPECT(free_f + allocated + reserved == total);
  QEXPECT(read_u32_le(buf, 0x18) >= allocated);
  QEXPECT(read_u64_le(buf, 0x28) == 0u);

  // Bad requests.
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 0u, kKStatArenaCount, kScratchVa, 32u, 0u})
              ->comp.status == Status::OutOfRange);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 1u, 1u, kScratchVa, 48u, 0u})
              ->comp.status == Status::OutOfRange);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 4u, 0u, kScratchVa, 48u, 0u})
              ->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, kScratchVa + 4u, 32u, 0u})
              ->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, 0u, 32u, 0u})
              ->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, kScratchVa, 32u, 1u})
              ->comp.status != Status::Ok);
}

// ---------------------------------------------------------------------------
// DEBUG_POKE (docs/05 §8.2)
// ---------------------------------------------------------------------------
namespace {

// Maps `pages` pages of memory handle `mem_h` into the root region at an auto-chosen address.
u64 poke_map_in(Kernel& k, SimHw& hw, u64 region_h, u64 mem_h, u32 pages, PageProt prot) {
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  Array<u8, 40> item{};
  Span<u8> mi(item);
  mi[0x04] = static_cast<u8>(prot);
  write_u64_le(mi, 0x08, mem_h);
  write_u32_le(mi, 0x14, pages);
  write_u64_le(mi, 0x18, 0xFFFF'FFFF'FFFF'FFFFull);
  if (!hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), mi)) return 0;
  auto r = invoke_syscall(k, hw, syscall::kRegionMap, {region_h, kScratchVa, 1u, 0, 0, 0});
  if (!r || r->comp.status != Status::Ok || r->comp.r0 != 1u) return 0;
  if (!hw.read_user(root_dom, UserPtr::from_raw(kScratchVa).value(), mi)) return 0;
  return read_u32_le(mi, 0x00) == 0u ? read_u64_le(mi, 0x20) : 0u;
}

u64 poke_map(Kernel& k, SimHw& hw, const BootHandles& h, u64 mem_h, u32 pages, PageProt prot) {
  return poke_map_in(k, hw, h.root_region.raw(), mem_h, pages, prot);
}

u64 poke_mem(Kernel& k, SimHw& hw, u32 pages) {
  auto m = invoke_syscall(k, hw, syscall::kMemCreate,
                          {pages, static_cast<u64>(PageProt::ReadWrite),
                           static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  return (m && m->comp.status == Status::Ok) ? m->comp.r0 : 0u;
}

}  // namespace

QTEST(debug_poke_writes_through_the_targets_mappings) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 mem = poke_mem(k, hw, 2u);
  QREQUIRE(mem != 0u);
  const u64 va = poke_map(k, hw, h, mem, 2u, PageProt::ReadWrite);
  QREQUIRE(va != 0u);

  Array<u8, 12> src{};
  for (usize i = 0; i < src.size(); ++i) src[i] = static_cast<u8>(0xA0u + i);
  const u64 src_va = kScratchVa + 0x100u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), src).has_value());

  // Twelve bytes straddling the page boundary land in both pages.
  auto r = invoke_syscall(k, hw, syscall::kDebugPoke, {self, va + 4090u, src_va, 12u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok && r->comp.r0 == 12u);
  Array<u8, 12> back{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(va + 4090u).value(), back).has_value());
  QEXPECT(back == src);

  // Running off the end of the mapping is a short count; nothing at all is OUT_OF_RANGE.
  auto tail = invoke_syscall(k, hw, syscall::kDebugPoke, {self, va + 8192u - 4u, src_va, 12u, 0, 0});
  QREQUIRE(tail.has_value());
  QEXPECT(tail->comp.status == Status::Ok && tail->comp.r0 == 4u);
  auto none = invoke_syscall(k, hw, syscall::kDebugPoke, {self, va + 8192u, src_va, 4u, 0, 0});
  QREQUIRE(none.has_value());
  QEXPECT(none->comp.status != Status::Ok && none->comp.r0 == 0u);

  // A page that is not a kernel mapping (the test's scratch page) cannot be reached.
  auto unmapped = invoke_syscall(k, hw, syscall::kDebugPoke, {self, kScratchVa, src_va, 4u, 0, 0});
  QREQUIRE(unmapped.has_value());
  QEXPECT(unmapped->comp.status != Status::Ok);

  // Decoder limits: length 1..4096, nothing in the unused registers.
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, va, src_va, 0u, 0, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, va, src_va, 4097u, 0, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, va, src_va, 4u, 1u, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, va, src_va, 4u, 0, 1u})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, 0u, src_va, 4u, 0, 0})->comp.status != Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// DOMAIN_ENUM (docs/05 §7.2)
// ---------------------------------------------------------------------------
namespace {

struct EnumOut { u64 written; u64 next; u64 total; Status status; };

EnumOut domain_enum(Kernel& k, SimHw& hw, u64 dom_h, u64 what, u64 cursor, u64 buf, u64 items) {
  auto r = invoke_syscall(k, hw, syscall::kDomainEnum, {dom_h, what, cursor, buf, items, 0});
  if (!r) return EnumOut{0, 0, 0, Status::Unsupported};
  return EnumOut{r->comp.r0, r->comp.r1, r->comp.r2, r->comp.status};
}

}  // namespace

QTEST(domain_enum_lists_threads_caps_mappings_and_children) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 buf = kScratchVa + 0x400u;
  auto rd = [&](usize off, usize n, Span<u8> out) {
    QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(buf + off).value(), out).has_value());
    (void)n;
  };

  // THREADS: the boot thread, with the words THREAD_INFO reports for it.
  auto th = domain_enum(k, hw, self, 0u, 0u, buf, 8u);
  QREQUIRE(th.status == Status::Ok);
  QEXPECT(th.written == 1u && th.next == 0u && th.total == 1u);
  Array<u8, 32> ti{};
  rd(0, 32, Span<u8>(ti));
  auto own = invoke_syscall(k, hw, syscall::kThreadInfo, {h.init_thread.raw(), 3u, 0, 0, 0, 0});
  auto st = invoke_syscall(k, hw, syscall::kThreadInfo, {h.init_thread.raw(), 0u, 0, 0, 0, 0});
  QREQUIRE(own.has_value() && st.has_value());
  QEXPECT(read_u64_le(Span<u8>(ti), 0x00) == own->comp.r1);
  QEXPECT(read_u64_le(Span<u8>(ti), 0x08) == st->comp.r0);

  // MAPPINGS: a two-page mapping appears with its backing.
  const u64 mem = poke_mem(k, hw, 2u);
  const u64 va = poke_map(k, hw, h, mem, 2u, PageProt::ReadWrite);
  QREQUIRE(mem != 0u && va != 0u);
  auto memi = invoke_syscall(k, hw, syscall::kCapInfo, {mem, 0, 0, 0, 0, 0});
  QREQUIRE(memi.has_value());
  auto mp = domain_enum(k, hw, self, 2u, 0u, buf, 64u);
  QREQUIRE(mp.status == Status::Ok && mp.written >= 1u && mp.next == 0u && mp.total == mp.written);
  bool found = false;
  for (u64 i = 0; i < mp.written; ++i) {
    Array<u8, 40> it{};
    rd(i * 40u, 40, Span<u8>(it));
    if (read_u64_le(Span<u8>(it), 0x00) != va) continue;
    found = true;
    QEXPECT(read_u32_le(Span<u8>(it), 0x08) == 2u);
    QEXPECT(it[0x0C] == static_cast<u8>(PageProt::ReadWrite) && it[0x0D] == 0u);
    QEXPECT(read_u64_le(Span<u8>(it), 0x10) == memi->comp.r2);
  }
  QEXPECT(found);

  // CAPS: every listed handle is what CAP_INFO says it is.
  auto cp = domain_enum(k, hw, self, 1u, 0u, buf, 64u);
  QREQUIRE(cp.status == Status::Ok && cp.written >= 2u && cp.total >= cp.written);
  bool saw_mem = false;
  for (u64 i = 0; i < cp.written && i < 20u; ++i) {
    Array<u8, 24> it{};
    rd(i * 24u, 24, Span<u8>(it));
    const u64 handle = read_u64_le(Span<u8>(it), 0x00);
    auto ci = invoke_syscall(k, hw, syscall::kCapInfo, {handle, 0, 0, 0, 0, 0});
    QREQUIRE(ci.has_value() && ci->comp.status == Status::Ok);
    QEXPECT(ci->comp.r0 == read_u16_le(Span<u8>(it), 0x08));
    QEXPECT((ci->comp.r1 & 0xFFFFu) == read_u16_le(Span<u8>(it), 0x0A));
    QEXPECT(ci->comp.r2 == read_u64_le(Span<u8>(it), 0x10));
    if (handle == mem) saw_mem = true;
  }
  QEXPECT(saw_mem);

  // CHILDREN: three children, listed two at a time. A child that denies debugging has its
  // counts zeroed.
  Array<u64, 3> kids{};
  for (usize i = 0; i < 3; ++i) {
    DomainPolicyWire pol{};
    if (i == 2) pol.debug = static_cast<u8>(PolicyRule::Deny);
    QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes()).has_value());
    auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0});
    QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
    kids[i] = dc->comp.r0;
  }
  auto c1 = domain_enum(k, hw, self, 3u, 0u, buf, 2u);
  QREQUIRE(c1.status == Status::Ok);
  QEXPECT(c1.written == 2u && c1.next != 0u && c1.total == 3u);
  auto c2 = domain_enum(k, hw, self, 3u, c1.next, buf + 0x100u, 2u);
  QREQUIRE(c2.status == Status::Ok);
  QEXPECT(c2.written == 1u && c2.next == 0u && c2.total == 3u);
  Array<u64, 3> ids{};
  Array<u8, 24> it{};
  rd(0, 24, Span<u8>(it));       ids[0] = read_u64_le(Span<u8>(it), 0x00);
  rd(24, 24, Span<u8>(it));      ids[1] = read_u64_le(Span<u8>(it), 0x00);
  rd(0x100, 24, Span<u8>(it));   ids[2] = read_u64_le(Span<u8>(it), 0x00);
  QEXPECT(it[0x09] == static_cast<u8>(PolicyRule::Deny));
  QEXPECT(read_u32_le(Span<u8>(it), 0x0C) == 0u && read_u32_le(Span<u8>(it), 0x10) == 0u);
  for (u64 kid : kids) {
    auto ci = invoke_syscall(k, hw, syscall::kCapInfo, {kid, 0, 0, 0, 0, 0});
    QREQUIRE(ci.has_value());
    QEXPECT(ci->comp.r2 == ids[0] || ci->comp.r2 == ids[1] || ci->comp.r2 == ids[2]);
  }

  // A child enumerates its own (empty) children, and the call changed nothing.
  auto none = domain_enum(k, hw, kids[0], 3u, 0u, buf, 4u);
  QEXPECT(none.status == Status::Ok && none.written == 0u && none.next == 0u && none.total == 0u);
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(domain_enum_refusals_and_decoder_limits) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 buf = kScratchVa + 0x400u;

  const u16 no_debug = static_cast<u16>(DomainRights::all().bits & ~DomainRights(DomainRight::Debug).bits);
  auto weak = dup_attenuated(k, hw, root_dom, self, no_debug);
  QREQUIRE(weak.has_value());
  QEXPECT(domain_enum(k, hw, *weak, 0u, 0u, buf, 4u).status == Status::NoRights);

  DomainPolicyWire pol{};
  pol.debug = static_cast<u8>(PolicyRule::Deny);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes()).has_value());
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  QEXPECT(domain_enum(k, hw, dc->comp.r0, 0u, 0u, buf, 4u).status == Status::PolicyDenied);

  QEXPECT(domain_enum(k, hw, self, 4u, 0u, buf, 4u).status != Status::Ok);        // unknown kind
  QEXPECT(domain_enum(k, hw, self, 0u, 0u, buf, 0u).status != Status::Ok);        // no items
  QEXPECT(domain_enum(k, hw, self, 0u, 0u, buf, 65u).status != Status::Ok);       // too many
  QEXPECT(domain_enum(k, hw, self, 0u, 0u, buf + 4u, 4u).status != Status::Ok);   // not 8-aligned
  QEXPECT(domain_enum(k, hw, self, 0u, 0u, 0u, 4u).status != Status::Ok);         // null buffer
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainEnum, {self, 0u, 0u, buf, 4u, 1u})->comp.status != Status::Ok);
  // A buffer the caller cannot write fails the call.
  QEXPECT(domain_enum(k, hw, self, 0u, 0u, 0x10u, 4u).status != Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// DEBUG_ATTACH (docs/05 §7.3)
// ---------------------------------------------------------------------------
namespace {

struct AttachOut { u64 handle; Status status; };

AttachOut debug_attach(Kernel& k, SimHw& hw, u64 dom_h, u64 kind, u64 object_id, u64 mask) {
  auto r = invoke_syscall(k, hw, syscall::kDebugAttach, {dom_h, kind, object_id, mask, 0, 0});
  if (!r) return AttachOut{0, Status::Unsupported};
  return AttachOut{r->comp.r0, r->comp.status};
}

u64 object_id_of(Kernel& k, SimHw& hw, u64 handle) {
  auto r = invoke_syscall(k, hw, syscall::kCapInfo, {handle, 0, 0, 0, 0, 0});
  return (r && r->comp.status == Status::Ok) ? r->comp.r2 : 0u;
}

}  // namespace

QTEST(debug_attach_mints_thread_and_domain_handles_within_the_ceiling) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();

  DomainPolicyWire pol{};
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes()).has_value());
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child = dc->comp.r0;
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto ct = invoke_syscall(k, hw, syscall::kThreadCreate, {child, pc, sp, 0u, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  const u64 thread_oid = object_id_of(k, hw, ct->comp.r0);
  QREQUIRE(thread_oid != 0u);

  // Thread: the mask cut to Suspend | StateRead | StateWrite | FaultBind | Debug.
  constexpr u64 kThreadCeiling = 0x04u | 0x08u | 0x10u | 0x40u | 0x80u;
  auto all = debug_attach(k, hw, child, 1u, thread_oid, 0xFFFFu);
  QREQUIRE(all.status == Status::Ok);
  auto info = invoke_syscall(k, hw, syscall::kCapInfo, {all.handle, 0, 0, 0, 0, 0});
  QREQUIRE(info.has_value());
  QEXPECT(info->comp.r0 == 1u && (info->comp.r1 & 0xFFFFu) == kThreadCeiling && info->comp.r2 == thread_oid);
  auto some = debug_attach(k, hw, child, 1u, thread_oid, 0x08u);
  QREQUIRE(some.status == Status::Ok);
  QEXPECT((invoke_syscall(k, hw, syscall::kCapInfo, {some.handle, 0, 0, 0, 0, 0})->comp.r1 & 0xFFFFu) == 0x08u);
  // The new handle works: StateRead is enough for THREAD_INFO.
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadInfo, {some.handle, 0u, 0, 0, 0, 0})->comp.status == Status::Ok);

  // Domain: bounded by the handle used. A handle without Kill cannot hand Kill on.
  const u64 child_oid = object_id_of(k, hw, child);
  auto dom_all = debug_attach(k, hw, self, 0u, child_oid, 0xFFFFu);
  QREQUIRE(dom_all.status == Status::Ok);
  QEXPECT((invoke_syscall(k, hw, syscall::kCapInfo, {dom_all.handle, 0, 0, 0, 0, 0})->comp.r1 & 0xFFFFu) ==
          DomainRights::all().bits);
  const u16 no_kill = static_cast<u16>(DomainRights::all().bits & ~DomainRights(DomainRight::Kill).bits);
  auto weak_self = dup_attenuated(k, hw, root_dom, self, no_kill);
  QREQUIRE(weak_self.has_value());
  auto dom_weak = debug_attach(k, hw, *weak_self, 0u, child_oid, 0xFFFFu);
  QREQUIRE(dom_weak.status == Status::Ok);
  QEXPECT((invoke_syscall(k, hw, syscall::kCapInfo, {dom_weak.handle, 0, 0, 0, 0, 0})->comp.r1 & 0xFFFFu) == no_kill);
  QREQUIRE(k.check_invariants().has_value());

  // Refusals.
  QEXPECT(debug_attach(k, hw, child, 1u, thread_oid ^ (1ull << 32), 0xFFFFu).status == Status::Revoked);   // stale generation
  QEXPECT(debug_attach(k, hw, child, 1u, thread_oid | (0x7FFFull), 0xFFFFu).status != Status::Ok);          // no such slot
  QEXPECT(debug_attach(k, hw, child, 2u, thread_oid, 0xFFFFu).status == Status::KindMismatch);              // other kinds
  QEXPECT(debug_attach(k, hw, self, 0u, object_id_of(k, hw, self), 0xFFFFu).status != Status::Ok);          // not a child
  // The boot thread is not in the child's subtree.
  QEXPECT(debug_attach(k, hw, child, 1u, object_id_of(k, hw, h.init_thread.raw()), 0xFFFFu).status != Status::Ok);
  const u16 no_debug = static_cast<u16>(DomainRights::all().bits & ~DomainRights(DomainRight::Debug).bits);
  auto weak = dup_attenuated(k, hw, root_dom, self, no_debug);
  QREQUIRE(weak.has_value());
  QEXPECT(debug_attach(k, hw, *weak, 1u, object_id_of(k, hw, h.init_thread.raw()), 0xFFFFu).status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugAttach, {child, 1u, thread_oid, 0x1'0000u, 0, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugAttach, {child, 1u, thread_oid, 0x08u, 1u, 0})->comp.status != Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(debug_attach_respects_the_debug_policy) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  DomainPolicyWire pol{};
  pol.debug = static_cast<u8>(PolicyRule::Deny);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes()).has_value());
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child = dc->comp.r0;
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto ct = invoke_syscall(k, hw, syscall::kThreadCreate, {child, pc, sp, 0u, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  // The target denies debugging, so neither its thread nor the domain itself can be attached.
  QEXPECT(debug_attach(k, hw, child, 1u, object_id_of(k, hw, ct->comp.r0), 0xFFFFu).status == Status::PolicyDenied);
  QEXPECT(debug_attach(k, hw, HandleId::self_handle().raw(), 0u, object_id_of(k, hw, child), 0xFFFFu).status ==
          Status::PolicyDenied);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// DEBUG_PEEK (docs/05 §8.1)
// ---------------------------------------------------------------------------
QTEST(debug_peek_reads_through_the_targets_mappings) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 mem = poke_mem(k, hw, 2u);
  const u64 va = poke_map(k, hw, h, mem, 2u, PageProt::ReadWrite);
  QREQUIRE(mem != 0u && va != 0u);
  const u64 dst_va = kScratchVa + 0x100u;

  // Written through DEBUG_POKE, read back through DEBUG_PEEK across the page boundary.
  Array<u8, 12> src{};
  for (usize i = 0; i < src.size(); ++i) src[i] = static_cast<u8>(0xA0u + i);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa + 0x200u).value(), src).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kDebugPoke, {self, va + 4090u, kScratchVa + 0x200u, 12u, 0, 0})->comp.r0 == 12u);
  auto r = invoke_syscall(k, hw, syscall::kDebugPeek, {self, va + 4090u, dst_va, 12u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok && r->comp.r0 == 12u);
  Array<u8, 12> got{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(dst_va).value(), got).has_value());
  QEXPECT(got == src);

  // Running off the end of the mapping is a short count; nothing at all is OUT_OF_RANGE.
  auto tail = invoke_syscall(k, hw, syscall::kDebugPeek, {self, va + 8192u - 4u, dst_va, 12u, 0, 0});
  QREQUIRE(tail.has_value());
  QEXPECT(tail->comp.status == Status::Ok && tail->comp.r0 == 4u);
  auto none = invoke_syscall(k, hw, syscall::kDebugPeek, {self, va + 8192u, dst_va, 4u, 0, 0});
  QREQUIRE(none.has_value());
  QEXPECT(none->comp.status == Status::OutOfRange && none->comp.r0 == 0u);

  // A destination the caller cannot write is a short count too (the first page decides).
  auto bad_dst = invoke_syscall(k, hw, syscall::kDebugPeek, {self, va, 0x10u, 4u, 0, 0});
  QREQUIRE(bad_dst.has_value());
  QEXPECT(bad_dst->comp.status != Status::Ok);

  // Decoder limits: length 1..4096, nothing in the unused registers.
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPeek, {self, va, dst_va, 0u, 0, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPeek, {self, va, dst_va, 4097u, 0, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPeek, {self, va, dst_va, 4u, 1u, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPeek, {self, va, dst_va, 4u, 0, 1u})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPeek, {self, 0u, dst_va, 4u, 0, 0})->comp.status != Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(debug_peek_reads_untouched_pages_as_zeros_and_read_only_pages) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 mem = poke_mem(k, hw, 1u);
  const u64 va = poke_map(k, hw, h, mem, 1u, PageProt::ReadOnly);
  QREQUIRE(mem != 0u && va != 0u);
  const u64 dst_va = kScratchVa + 0x100u;
  // Seed the destination with non-zero bytes so a zero read is a real result.
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(dst_va).value(), Array<u8, 8>{7, 7, 7, 7, 7, 7, 7, 7}).has_value());
  auto r = invoke_syscall(k, hw, syscall::kDebugPeek, {self, va + 16u, dst_va, 8u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok && r->comp.r0 == 8u);
  Array<u8, 8> got{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(dst_va).value(), got).has_value());
  QEXPECT((got == Array<u8, 8>{0, 0, 0, 0, 0, 0, 0, 0}));
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(debug_peek_does_not_break_a_cow_share) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 mem = poke_mem(k, hw, 1u);
  const u64 orig_va = poke_map(k, hw, h, mem, 1u, PageProt::ReadWrite);
  QREQUIRE(mem != 0u && orig_va != 0u);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(orig_va).value(), Array<u8, 4>{5, 6, 7, 8}).has_value());
  auto clone = invoke_syscall(k, hw, syscall::kMemCloneCow, {mem, static_cast<u64>(PageProt::ReadWrite), 0u, 0, 0, 0});
  QREQUIRE(clone.has_value() && clone->comp.status == Status::Ok);
  const u64 clone_va = poke_map(k, hw, h, clone->comp.r0, 1u, PageProt::ReadWrite);
  QREQUIRE(clone_va != 0u);

  auto frames_before = invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, kScratchVa, 48u, 0u});
  QREQUIRE(frames_before.has_value() && frames_before->comp.status == Status::Ok);
  Array<u8, 48> a{}, b{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kScratchVa).value(), a).has_value());
  const u64 dst_va = kScratchVa + 0x200u;
  auto r = invoke_syscall(k, hw, syscall::kDebugPeek, {self, clone_va, dst_va, 4u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok && r->comp.r0 == 4u);
  Array<u8, 4> got{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(dst_va).value(), got).has_value());
  QEXPECT((got == Array<u8, 4>{5, 6, 7, 8}));
  // The peek allocated nothing: the domain's kstats are unchanged.
  QREQUIRE(invoke_syscall(k, hw, syscall::kKstats, {self, 0u, 0u, kScratchVa, 48u, 0u})->comp.status == Status::Ok);
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kScratchVa).value(), b).has_value());
  QEXPECT(a == b);
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(debug_peek_needs_the_debug_right_and_an_allowing_target) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 mem = poke_mem(k, hw, 1u);
  const u64 va = poke_map(k, hw, h, mem, 1u, PageProt::ReadWrite);
  QREQUIRE(mem != 0u && va != 0u);
  const u64 dst_va = kScratchVa + 0x100u;

  const u16 no_debug = static_cast<u16>(DomainRights::all().bits & ~DomainRights(DomainRight::Debug).bits);
  auto weak = dup_attenuated(k, hw, root_dom, self, no_debug);
  QREQUIRE(weak.has_value());
  auto denied = invoke_syscall(k, hw, syscall::kDebugPeek, {*weak, va, dst_va, 4u, 0, 0});
  QREQUIRE(denied.has_value());
  QEXPECT(denied->comp.status == Status::NoRights);

  DomainPolicyWire pol{};
  pol.debug = static_cast<u8>(PolicyRule::Deny);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes()).has_value());
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  auto dd = invoke_syscall(k, hw, syscall::kDebugPeek, {dc->comp.r0, va, dst_va, 4u, 0, 0});
  QREQUIRE(dd.has_value());
  QEXPECT(dd->comp.status == Status::PolicyDenied);
}

QTEST(debug_poke_needs_the_debug_right_and_an_allowing_target) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 mem = poke_mem(k, hw, 1u);
  const u64 va = poke_map(k, hw, h, mem, 1u, PageProt::ReadWrite);
  QREQUIRE(mem != 0u && va != 0u);
  const u64 src_va = kScratchVa + 0x100u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), Array<u8, 4>{1, 2, 3, 4}).has_value());

  // A handle without Debug.
  const u16 no_debug = static_cast<u16>(DomainRights::all().bits & ~DomainRights(DomainRight::Debug).bits);
  auto weak = dup_attenuated(k, hw, root_dom, self, no_debug);
  QREQUIRE(weak.has_value());
  auto denied = invoke_syscall(k, hw, syscall::kDebugPoke, {*weak, va, src_va, 4u, 0, 0});
  QREQUIRE(denied.has_value());
  QEXPECT(denied->comp.status == Status::NoRights);
  // The same call with Debug works; the memory was not touched by the failed one.
  Array<u8, 4> back{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(va).value(), back).has_value());
  QEXPECT(back[0] == 0u);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, va, src_va, 4u, 0, 0})->comp.r0 == 4u);

  // A target whose policy.debug is Deny refuses, even through its parent's all-rights handle.
  DomainPolicyWire pol{};
  pol.debug = static_cast<u8>(PolicyRule::Deny);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes()).has_value());
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  auto dd = invoke_syscall(k, hw, syscall::kDebugPoke, {dc->comp.r0, va, src_va, 4u, 0, 0});
  QREQUIRE(dd.has_value());
  QEXPECT(dd->comp.status == Status::PolicyDenied);
}

QTEST(debug_poke_does_not_write_through_to_a_cow_clone) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 mem = poke_mem(k, hw, 1u);
  QREQUIRE(mem != 0u);
  const u64 orig_va = poke_map(k, hw, h, mem, 1u, PageProt::ReadWrite);
  QREQUIRE(orig_va != 0u);
  const Array<u8, 4> before{9, 9, 9, 9};
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(orig_va).value(), before).has_value());
  auto clone = invoke_syscall(k, hw, syscall::kMemCloneCow, {mem, static_cast<u64>(PageProt::ReadWrite), 0u, 0, 0, 0});
  QREQUIRE(clone.has_value() && clone->comp.status == Status::Ok);
  const u64 clone_va = poke_map(k, hw, h, clone->comp.r0, 1u, PageProt::ReadWrite);
  QREQUIRE(clone_va != 0u);
  const u64 src_va = kScratchVa + 0x100u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), Array<u8, 4>{1, 2, 3, 4}).has_value());

  // The clone shares the original's frame until written; the poke must break the share first.
  auto r = invoke_syscall(k, hw, syscall::kDebugPoke, {self, clone_va, src_va, 4u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok && r->comp.r0 == 4u);
  Array<u8, 4> got{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(clone_va).value(), got).has_value());
  QEXPECT((got == Array<u8, 4>{1, 2, 3, 4}));
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(orig_va).value(), got).has_value());
  QEXPECT(got == before);
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(debug_poke_patches_text_privately) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();

  // A two-page text image: write code into a RW object, then mint a ReadExec copy of it.
  const u64 rw = poke_mem(k, hw, 2u);
  const u64 rw_va = poke_map(k, hw, h, rw, 2u, PageProt::ReadWrite);
  QREQUIRE(rw != 0u && rw_va != 0u);
  Array<u8, 16> code{};
  for (usize i = 0; i < code.size(); ++i) code[i] = static_cast<u8>(0x10u + i);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(rw_va + 4096u).value(), code).has_value());
  auto rx = invoke_syscall(k, hw, syscall::kMemCloneCow, {rw, static_cast<u64>(PageProt::ReadExec), 0u, 0, 0, 0});
  QREQUIRE(rx.has_value() && rx->comp.status == Status::Ok);
  const u64 text = poke_map(k, hw, h, rx->comp.r0, 2u, PageProt::ReadExec);
  const u64 other = poke_map(k, hw, h, rx->comp.r0, 2u, PageProt::ReadExec);  // another mapper
  QREQUIRE(text != 0u && other != 0u);

  const auto& ar = k.arenas();
  const usize maps0 = ar.mappings.live_count(), mems0 = ar.memories.live_count();
  const usize frames0 = ar.frames.free_count();
  const u64 sync0 = hw.sync_icache_count;
  const u64 src_va = kScratchVa + 0x100u;
  const Array<u8, 4> patch{0xCC, 0xCC, 0xCC, 0xCC};
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), patch).has_value());

  auto r = invoke_syscall(k, hw, syscall::kDebugPoke, {self, text + 4096u + 4u, src_va, 4u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok && r->comp.r0 == 4u);
  // One new Memory and frame, and the mapping was cut at the page (one extra record).
  QEXPECT(ar.memories.live_count() == mems0 + 1u);
  QEXPECT(ar.mappings.live_count() == maps0 + 1u);
  QEXPECT(ar.frames.free_count() == frames0 - 1u);
  QEXPECT(hw.sync_icache_count > sync0);

  Array<u8, 16> seen{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(text + 4096u).value(), seen).has_value());
  Array<u8, 16> want = code;
  for (usize i = 4; i < 8; ++i) want[i] = 0xCC;
  QEXPECT(seen == want);
  // The other mapper of the original Memory, and the page before, are untouched.
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(other + 4096u).value(), seen).has_value());
  QEXPECT(seen == code);

  // A second poke into the same page reuses the private frame.
  const u64 sync1 = hw.sync_icache_count;
  auto again = invoke_syscall(k, hw, syscall::kDebugPoke, {self, text + 4096u + 8u, src_va, 4u, 0, 0});
  QREQUIRE(again.has_value());
  QEXPECT(again->comp.status == Status::Ok && again->comp.r0 == 4u);
  QEXPECT(ar.memories.live_count() == mems0 + 1u && ar.mappings.live_count() == maps0 + 1u);
  QEXPECT(ar.frames.free_count() == frames0 - 1u);
  QEXPECT(hw.sync_icache_count > sync1);
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(text + 4096u).value(), seen).has_value());
  for (usize i = 4; i < 12; ++i) want[i] = 0xCC;
  QEXPECT(seen == want);

  // Limits: at most 16 bytes, inside one page; the executable page is never part of a bigger write.
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, text + 4096u, src_va, 17u, 0, 0})->comp.status != Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDebugPoke, {self, text + 4096u - 2u, src_va, 4u, 0, 0})->comp.status != Status::Ok);

  // Unmapping the patched page gives the frame and the Memory back.
  Array<u8, RangeItem::kSize> ui{};
  write_u64_le(Span<u8>(ui), 0x08, text + 4096u);
  write_u32_le(Span<u8>(ui), 0x10, 1u);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), ui).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionUnmap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  for (int i = 0; i < 4; ++i) (void)invoke_syscall(k, hw, syscall::kTimeNow);
  QEXPECT(ar.memories.live_count() == mems0);
  QEXPECT(ar.frames.free_count() == frames0);
  QREQUIRE(k.check_invariants().has_value());

  // The invariant rejects a "patched" mapping that is not one page backed by its own frame.
  auto& mut = const_cast<KernelArenas&>(k.arenas());
  bool flagged = false;
  for (usize i = 0; i < mut.mappings.high_water() && !flagged; ++i) {
    if (auto* mp = mut.mappings.get_idx_mut(*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i)))) {
      if (mp->va_range.len() > 4096u) { mp->debug_patched = true; flagged = true; }
    }
  }
  QREQUIRE(flagged);
  auto bad = k.check_invariants();
  QEXPECT(!bad.has_value() && bad.error() == InvariantError::PatchMalformed);
}

// The debugger (root) and the target (a child) are different domains: the source is read in the
// caller, the write and every charge land in the target, and the target's teardown returns it all.
QTEST(debug_poke_across_domains_charges_the_target) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const auto& ar = k.arenas();
  const u32 frames0 = ar.frames.free_count();
  const usize mems0 = ar.memories.live_count(), maps0 = ar.mappings.live_count();
  const usize doms0 = ar.domains.live_count();

  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {16u, 32u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child = dc->comp.r0, child_reg = dc->comp.r1;
  auto info = [&](u64 dom_h) { return invoke_syscall(k, hw, syscall::kDomainInfo, {dom_h, 0u, 0, 0, 0, 0}); };

  // Child-owned memory: two RW pages, and a ReadExec copy of them, both mapped in the child.
  auto rw = invoke_syscall(k, hw, syscall::kMemCreate,
                           {2u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), child, 0, 0});
  QREQUIRE(rw.has_value() && rw->comp.status == Status::Ok);
  auto rx = invoke_syscall(k, hw, syscall::kMemCloneCow, {rw->comp.r0, static_cast<u64>(PageProt::ReadExec), child, 0, 0, 0});
  QREQUIRE(rx.has_value() && rx->comp.status == Status::Ok);
  const u64 rw_va = poke_map_in(k, hw, child_reg, rw->comp.r0, 2u, PageProt::ReadWrite);
  const u64 rx_va = poke_map_in(k, hw, child_reg, rx->comp.r0, 2u, PageProt::ReadExec);
  QREQUIRE(rw_va != 0u && rx_va != 0u);

  auto c0 = info(child), r0 = info(self);
  QREQUIRE(c0.has_value() && r0.has_value());
  const u64 src_va = kScratchVa + 0x100u;  // visible to the root only
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), Array<u8, 4>{0xDE, 0xAD, 0xBE, 0xEF}).has_value());

  // ReadWrite: lands in the child's page; nothing is charged.
  auto w = invoke_syscall(k, hw, syscall::kDebugPoke, {child, rw_va + 4096u + 2u, src_va, 4u, 0, 0});
  QREQUIRE(w.has_value());
  QEXPECT(w->comp.status == Status::Ok && w->comp.r0 == 4u);
  Array<u8, 4> back{};
  QREQUIRE(hw.read_user(SlotIdx<DomainTag>::from_raw(1u).value()  /* the child: the first domain created */,
                        UserPtr::from_raw(rw_va + 4096u + 2u).value(), back).has_value());
  QEXPECT((back == Array<u8, 4>{0xDE, 0xAD, 0xBE, 0xEF}));
  auto c1 = info(child);
  QEXPECT(c1.has_value() && c1->comp.r0 == c0->comp.r0 && c1->comp.r1 == c0->comp.r1);

  // ReadExec: the child pays one frame and the Memory plus one split; the root pays nothing.
  auto x = invoke_syscall(k, hw, syscall::kDebugPoke, {child, rx_va + 4096u, src_va, 4u, 0, 0});
  QREQUIRE(x.has_value());
  QEXPECT(x->comp.status == Status::Ok && x->comp.r0 == 4u);
  auto c2 = info(child), r2 = info(self);
  QREQUIRE(c2.has_value() && r2.has_value());
  QEXPECT(c2->comp.r0 == c0->comp.r0 + 1u);
  QEXPECT(c2->comp.r1 == c0->comp.r1 + 2u);
  QEXPECT(r2->comp.r0 == r0->comp.r0 && r2->comp.r1 == r0->comp.r1);

  // Killing the child returns everything, the private page included.
  QREQUIRE(invoke_syscall(k, hw, syscall::kDomainKill, {child, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  for (int i = 0; i < 64; ++i) (void)invoke_syscall(k, hw, syscall::kTimeNow);
  QEXPECT(ar.frames.free_count() == frames0);
  QEXPECT(ar.memories.live_count() == mems0);
  QEXPECT(ar.mappings.live_count() == maps0);
  QEXPECT(ar.domains.live_count() == doms0);
  QREQUIRE(k.check_invariants().has_value());
  (void)h;
}

// A page in the middle of a mapping needs a split on both sides; the end split goes first.
QTEST(debug_poke_patches_the_middle_of_a_mapping) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 rw = poke_mem(k, hw, 3u);
  const u64 rw_va = poke_map(k, hw, h, rw, 3u, PageProt::ReadWrite);
  QREQUIRE(rw != 0u && rw_va != 0u);
  Array<u8, 8> orig{};
  for (usize i = 0; i < orig.size(); ++i) orig[i] = static_cast<u8>(0x40u + i);
  for (u64 pg = 0; pg < 3; ++pg) {
    QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(rw_va + pg * 4096u).value(), orig).has_value());
  }
  auto rx = invoke_syscall(k, hw, syscall::kMemCloneCow, {rw, static_cast<u64>(PageProt::ReadExec), 0u, 0, 0, 0});
  QREQUIRE(rx.has_value() && rx->comp.status == Status::Ok);
  const u64 text = poke_map(k, hw, h, rx->comp.r0, 3u, PageProt::ReadExec);
  QREQUIRE(text != 0u);
  const auto& ar = k.arenas();
  const usize maps0 = ar.mappings.live_count(), mems0 = ar.memories.live_count();
  const u32 frames0 = ar.frames.free_count();
  const u64 src_va = kScratchVa + 0x100u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), Array<u8, 2>{0x90, 0x90}).has_value());

  auto r = invoke_syscall(k, hw, syscall::kDebugPoke, {self, text + 4096u + 1u, src_va, 2u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok && r->comp.r0 == 2u);
  QEXPECT(ar.mappings.live_count() == maps0 + 2u);  // head, patched page, tail
  QEXPECT(ar.memories.live_count() == mems0 + 1u);
  QEXPECT(ar.frames.free_count() == frames0 - 1u);
  Array<u8, 8> got{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(text).value(), got).has_value());
  QEXPECT(got == orig);
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(text + 2u * 4096u).value(), got).has_value());
  QEXPECT(got == orig);
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(text + 4096u).value(), got).has_value());
  QEXPECT(got[0] == 0x40u && got[1] == 0x90u && got[2] == 0x90u && got[3] == 0x43u);

  // Unmapping the whole range gives the frame and the Memory back.
  Array<u8, RangeItem::kSize> ui{};
  write_u64_le(Span<u8>(ui), 0x08, text);
  write_u32_le(Span<u8>(ui), 0x10, 3u);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), ui).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionUnmap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  for (int i = 0; i < 4; ++i) (void)invoke_syscall(k, hw, syscall::kTimeNow);
  QEXPECT(ar.mappings.live_count() == maps0 - 1u);
  QEXPECT(ar.memories.live_count() == mems0);
  QEXPECT(ar.frames.free_count() == frames0);
  QREQUIRE(k.check_invariants().has_value());
}

// A target without quota for the patch refuses it and is left exactly as it was.
QTEST(debug_poke_on_text_refuses_when_the_target_is_out_of_quota) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {32u, 8u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child = dc->comp.r0, child_reg = dc->comp.r1;
  auto make = [&](u32 pages) {
    return invoke_syscall(k, hw, syscall::kMemCreate,
                          {pages, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), child, 0, 0});
  };
  auto rw = make(2u);
  QREQUIRE(rw.has_value() && rw->comp.status == Status::Ok);
  auto rx = invoke_syscall(k, hw, syscall::kMemCloneCow, {rw->comp.r0, static_cast<u64>(PageProt::ReadExec), child, 0, 0, 0});
  QREQUIRE(rx.has_value() && rx->comp.status == Status::Ok);
  const u64 text = poke_map_in(k, hw, child_reg, rx->comp.r0, 2u, PageProt::ReadExec);
  QREQUIRE(text != 0u);
  // Use up the child's object quota.
  for (int i = 0; i < 16; ++i) {
    auto m = make(1u);
    if (!m.has_value() || m->comp.status != Status::Ok) break;
  }
  auto before = invoke_syscall(k, hw, syscall::kDomainInfo, {child, 0u, 0, 0, 0, 0});
  QREQUIRE(before.has_value() && before->comp.status == Status::Ok);
  const auto& ar = k.arenas();
  const usize mems = ar.memories.live_count(), maps = ar.mappings.live_count();
  const u32 frames = ar.frames.free_count();
  const u64 src_va = kScratchVa + 0x100u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), Array<u8, 4>{1, 2, 3, 4}).has_value());

  auto r = invoke_syscall(k, hw, syscall::kDebugPoke, {child, text + 4096u, src_va, 4u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::BudgetExceeded);
  QEXPECT(r->comp.r0 == 0u);
  auto after = invoke_syscall(k, hw, syscall::kDomainInfo, {child, 0u, 0, 0, 0, 0});
  QREQUIRE(after.has_value());
  QEXPECT(after->comp.r0 == before->comp.r0 && after->comp.r1 == before->comp.r1);
  QEXPECT(ar.memories.live_count() == mems && ar.mappings.live_count() == maps);
  QEXPECT(ar.frames.free_count() == frames);
  QREQUIRE(k.check_invariants().has_value());
  (void)h;
}

QTEST(debug_poke_on_text_needs_the_callers_exec_mint) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();
  const u64 rw = poke_mem(k, hw, 1u);
  QREQUIRE(rw != 0u);
  auto rx = invoke_syscall(k, hw, syscall::kMemCloneCow, {rw, static_cast<u64>(PageProt::ReadExec), 0u, 0, 0, 0});
  QREQUIRE(rx.has_value() && rx->comp.status == Status::Ok);
  const u64 text = poke_map(k, hw, h, rx->comp.r0, 1u, PageProt::ReadExec);
  QREQUIRE(text != 0u);
  const u64 src_va = kScratchVa + 0x100u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(src_va).value(), Array<u8, 4>{1, 2, 3, 4}).has_value());

  // A debugger that may not mint executable memory may not patch it either.
  DomainPolicyWire pol{};
  pol.exec_mint = static_cast<u8>(PolicyRule::Deny);
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), pol.to_bytes()).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kDomainSetPolicy, {self, kScratchVa, 0, 0, 0, 0})->comp.status == Status::Ok);
  const usize mems = k.arenas().memories.live_count();
  auto r = invoke_syscall(k, hw, syscall::kDebugPoke, {self, text, src_va, 4u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::PolicyDenied);
  QEXPECT(k.arenas().memories.live_count() == mems);  // refused before anything was built
  QREQUIRE(k.check_invariants().has_value());
}

QTEST(kstats_cpu_set_counts_entries_by_kind) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  cfg.cpus = 2;
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
  const u64 self = HandleId::self_handle().raw();
  Array<u8, 112> raw{};

  struct Cpu { u64 v[14]; };
  auto read_cpu = [&](u64 idx, Cpu& out) -> Optional<SyscallResult> {
    auto r = invoke_syscall(k, hw, syscall::kKstats, {self, 2u, idx, kScratchVa, 112u, 0u});
    if (!r.has_value() || r->comp.status != Status::Ok) return r;
    if (!hw.read_user(root_dom, scratch_ptr, Span<u8>(raw)).has_value()) return nullopt;
    for (usize i = 0; i < 14; ++i) out.v[i] = read_u64_le(Span<u8>(raw), i * 8);
    return r;
  };
  enum : usize { Sys, Flt, Tim, Line, Sw, Ent, IpiS, IpiR, Tlb, FlushFail, Yield, Idle, Busy, Miss };

  // Two CPUs; index 2 is out of range, and the probe reports the count.
  auto probe = invoke_syscall(k, hw, syscall::kKstats, {self, 2u, 0u, 0u, 0u, 0u});
  QREQUIRE(probe.has_value() && probe->comp.status == Status::Ok);
  QEXPECT(probe->comp.r0 == 0u && probe->comp.r1 == 2u);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 2u, 2u, kScratchVa, 112u, 0u})
              ->comp.status == Status::OutOfRange);

  Cpu a{}, b{};
  QREQUIRE(read_cpu(0, a).has_value());
  QEXPECT(a.v[Sys] >= 1u && a.v[Ent] >= a.v[Sys]);
  // Three TIME_NOW, one timer entry, then the second read: syscalls +4 (the read itself), entries +5.
  for (int i = 0; i < 3; ++i) {
    QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow)->comp.status == Status::Ok);
  }
  (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(read_cpu(0, b).has_value());
  QEXPECT(b.v[Sys] - a.v[Sys] == 4u);
  QEXPECT(b.v[Tim] - a.v[Tim] == 1u);
  QEXPECT(b.v[Ent] - a.v[Ent] == 5u);
  QEXPECT(b.v[Flt] == a.v[Flt] && b.v[Line] == a.v[Line]);
  QEXPECT(b.v[Idle] >= a.v[Idle] && b.v[Busy] >= a.v[Busy]);
  QEXPECT(b.v[FlushFail] == 0u && b.v[Yield] == 0u);

  // The other CPU is untouched until it enters the kernel.
  Cpu c0{}, c1{};
  QREQUIRE(read_cpu(1, c0).has_value());
  QEXPECT(c0.v[Ent] == 0u && c0.v[Sys] == 0u);
  (void)sim_entry(k, hw, CpuId::from_index(1).value(), EntryCrossCpu{});
  QREQUIRE(read_cpu(1, c1).has_value());
  QEXPECT(c1.v[Ent] == 1u && c1.v[IpiR] == 1u && c1.v[Sys] == 0u);

  // Starting a same-priority thread and yielding hands it the CPU: a context switch.
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  Cpu s0{}, s1{};
  QREQUIRE(read_cpu(0, s0).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {tc->comp.r0, h.root_sched.raw(), 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  (void)invoke_syscall(k, hw, syscall::kThreadYield);
  QREQUIRE(read_cpu(0, s1).has_value());
  QEXPECT(s1.v[Sw] - s0.v[Sw] == 1u);
  QEXPECT(s1.v[IpiS] > s0.v[IpiS]);  // CPU 1 was kicked to run the other ready thread

  // THREAD_INFO agrees: the new thread was dispatched once, and is running on CPU 0.
  auto tinfo = invoke_syscall(k, hw, syscall::kThreadInfo, {tc->comp.r0, 1u, 0, 0, 0, 0});
  QREQUIRE(tinfo.has_value() && tinfo->comp.status == Status::Ok);
  QEXPECT(tinfo->comp.r2 == 1u);
  auto tstate = invoke_syscall(k, hw, syscall::kThreadInfo, {tc->comp.r0, 0u, 0, 0, 0, 0});
  QREQUIRE(tstate.has_value() && tstate->comp.status == Status::Ok);
  QEXPECT(((tstate->comp.r0 >> 8u) & 0xFFu) == 1u && tstate->comp.r2 == 0u);
}

QTEST(kstats_domain_set_and_debug_policy) {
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
  const u64 self = HandleId::self_handle().raw();
  Array<u8, 64> raw{};

  struct Dom { u32 frames_used, frames_quota, frames_hw, objects_used, objects_quota, objects_hw,
               live_threads, cap_slots; u64 faults, bad_handles; };
  auto read_dom = [&](u64 dom_h, Dom& d) -> Optional<SyscallResult> {
    auto r = invoke_syscall(k, hw, syscall::kKstats, {dom_h, 3u, 0u, kScratchVa, 48u, 0u});
    if (!r.has_value() || r->comp.status != Status::Ok) return r;
    if (!hw.read_user(root_dom, scratch_ptr, Span<u8>(raw.data(), 48)).has_value()) return nullopt;
    const Span<u8> b(raw.data(), 48);
    d = Dom{read_u32_le(b, 0x00), read_u32_le(b, 0x04), read_u32_le(b, 0x08), read_u32_le(b, 0x0C),
            read_u32_le(b, 0x10), read_u32_le(b, 0x14), read_u32_le(b, 0x18), read_u32_le(b, 0x1C),
            read_u64_le(b, 0x20), read_u64_le(b, 0x28)};
    return r;
  };

  // The root domain: unlimited quotas read 0xFFFFFFFF, one thread, some capabilities.
  Dom rd{};
  auto rr = read_dom(self, rd);
  QREQUIRE(rr.has_value() && rr->comp.status == Status::Ok);
  QEXPECT(rr->comp.r0 == kKStatDomainSize && rr->comp.r1 == 1u);
  QEXPECT(rd.frames_quota == 0xFFFF'FFFFu && rd.objects_quota == 0xFFFF'FFFFu);
  QEXPECT(rd.live_threads == 1u && rd.cap_slots >= 1u);
  QEXPECT(rd.faults == 0u && rd.bad_handles == 0u);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {self, 3u, 1u, kScratchVa, 48u, 0u})
              ->comp.status == Status::OutOfRange);

  // A syscall on a handle that was never valid counts as a bad-handle event.
  QEXPECT(invoke_syscall(k, hw, syscall::kCapInfo, {kForgedHandle, 0, 0, 0, 0, 0})
              ->comp.status == Status::BadHandle);
  QREQUIRE(read_dom(self, rd).has_value());
  QEXPECT(rd.bad_handles == 1u);

  // A child with its own quotas, fault endpoints and a thread that faults twice.
  auto ep = invoke_syscall(k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child = dc->comp.r0;
  Dom cd{};
  QREQUIRE(read_dom(child, cd).has_value());
  QEXPECT(cd.frames_quota == 4u && cd.objects_quota == 8u);
  QEXPECT(cd.faults == 0u && cd.live_threads == 0u);
  auto sc_70 = make_sched_with_prio(k, hw, h.root_sched, 70u);
  QREQUIRE(sc_70.has_value());
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto ct = invoke_syscall(k, hw, syscall::kThreadCreate, {child, pc, sp, 0x1111u, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  // Creating a thread in the child charged the child's quota, and the high-water follows it.
  QREQUIRE(read_dom(child, cd).has_value());
  QEXPECT(cd.objects_used > 0u && cd.objects_used <= cd.objects_quota);
  QEXPECT(cd.objects_hw == cd.objects_used);
  QEXPECT(cd.live_threads == 1u);
  QREQUIRE(invoke_syscall(k, hw, syscall::kFaultBind, {ct->comp.r0, ep->comp.r0, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kThreadStart, {ct->comp.r0, *sc_70, 0u, 0, 0, 0})
               ->comp.status == Status::Ok);
  // The child (priority 70) now runs; the fault below hands the CPU back to root.
  const FaultInfo finfo{FaultClass::MemoryAccess, 2u, 0xDEAD'BEEFull, pc, 0x14u};
  (void)sim_entry(k, hw, CpuId::boot(), EntryFault{finfo});
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);
  QREQUIRE(read_dom(child, cd).has_value());
  QEXPECT(cd.faults == 1u && cd.live_threads == 1u);
  QEXPECT(rd.faults == 0u);  // the fault is the child's, not the root's

  // `DomainPolicy.debug`: a Deny child refuses the Domain set, even through its parent's handle.
  DomainPolicyWire pol{};
  pol.debug = static_cast<u8>(PolicyRule::Deny);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol.to_bytes()).has_value());
  auto dd = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0});
  QREQUIRE(dd.has_value() && dd->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {dd->comp.r0, 3u, 0u, kScratchVa, 48u, 0u})
              ->comp.status == Status::PolicyDenied);
  // It is fixed at creation: DOMAIN_SET_POLICY must pass the current value, or it conflicts.
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainSetPolicy, {dd->comp.r0, kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::Ok);
  DomainPolicyWire allow{};
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, allow.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainSetPolicy, {dd->comp.r0, kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::Conflict);
  // Allow -> Deny on an Allow domain is also a change.
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainSetPolicy, {child, kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::Conflict);
  // DenyAndKill is not a valid debug rule; nor are bytes 5..7.
  pol.debug = static_cast<u8>(PolicyRule::DenyAndKill);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0})
              ->comp.status != Status::Ok);
  pol.debug = 0u;
  pol.reserved = 1u;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, kScratchVa, 0, 0, 0})
              ->comp.status != Status::Ok);

  // The Debug right is required, and attenuating it away refuses the call.
  auto nodbg = dup_attenuated(k, hw, root_dom, child, 0x00FFu);
  QREQUIRE(nodbg.has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {*nodbg, 3u, 0u, kScratchVa, 48u, 0u})
              ->comp.status == Status::NoRights);
}

static_assert(DomainPolicy{.debug = PolicyRule::Deny}.narrows(DomainPolicy{.debug = PolicyRule::Allow}));
static_assert(!DomainPolicy{.debug = PolicyRule::Allow}.narrows(DomainPolicy{.debug = PolicyRule::Deny}));

QTEST(kstats_needs_debug_on_the_root_domain_object) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 self = HandleId::self_handle().raw();

  // A handle that names a child domain has Debug, but the object is not the root.
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 12u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {dc->comp.r0, 0u, 0u, kScratchVa, 32u, 0u})
              ->comp.status == Status::NoRights);

  // The root's own handle without Debug is refused too.
  auto nodbg = dup_attenuated(k, hw, root_dom, self, 0x00FFu);
  QREQUIRE(nodbg.has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {*nodbg, 0u, 0u, kScratchVa, 32u, 0u})
              ->comp.status == Status::NoRights);

  // Debug is attenuable and copyable: a Debug-only copy of the root's handle works.
  auto dbg = dup_attenuated(k, hw, root_dom, self,
                            DomainRights(DomainRight::Debug).bits | DomainRights(DomainRight::Copy).bits);
  QREQUIRE(dbg.has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {*dbg, 0u, 0u, kScratchVa, 32u, 0u})
              ->comp.status == Status::Ok);

  // A non-domain handle is a kind mismatch.
  QEXPECT(invoke_syscall(k, hw, syscall::kKstats, {booted->handles.root_region.raw(), 0u, 0u, 0u, 0u, 0u})
              ->comp.status != Status::Ok);
}

QTEST_MAIN("lifecycle_fault")

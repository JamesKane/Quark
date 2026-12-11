// SPDX-License-Identifier: BSD-2-Clause
// Host vertical-slice tests for quark.core:kernel (boot, entry, domains,
// quotas, capabilities, W^X memory/regions, batched ops, sched/threads, invariants).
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

constexpr u64 kScratchVa = 0x0002'0000'0000ull;  // Disjoint from BootConfig::user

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
    std::fprintf(stderr, "  invoke_syscall(0x%x): no current thread on cpu %u\n", num, cpu.raw);
    return nullopt;
  }
  const GenId<ThreadTag> caller = *cur;
  Exit ex = sim_entry(k, hw, cpu, EntrySyscall{num, args});
  auto comp = k.last_completion(caller);
  if (!comp.has_value()) {
    std::fprintf(stderr, "  invoke_syscall(0x%x): caller thread exited/missing completion\n", num);
    return nullopt;
  }
  if (auto inv = k.check_invariants(); !inv.has_value()) {
    std::fprintf(stderr, "  invoke_syscall(0x%x): invariant failed: %s\n",
                 num, invariant_error_name(inv.error()));
    return nullopt;
  }
  return SyscallResult{ex, *comp};
}

// Helper: copy a handle into the same domain (SELF) with attenuated rights via CapCopy.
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

void install_scratch_page(SimHw& hw, SlotIdx<DomainTag> dom) {
  auto m = hw.map(dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'0000ull}},
                  PageProt::ReadWrite, CoherenceClass::Cached);
  QEXPECT(m.has_value());
}

}  // namespace

// ---------------------------------------------------------------------------
// 1. Boot, BootInfo page, read-only enforcement, TimeNow, DebugOp
// ---------------------------------------------------------------------------
QTEST(boot_and_basic_syscalls) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  hw.now_ns = 123'456'789ull;

  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());

  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;

  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(h.self_domain == HandleId::self_handle());
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Read back BootInfo from user VA via SimHw::read_user
  Array<u8, BootInfo::kSize> raw{};
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  auto rd = hw.read_user(root_dom, h.boot_info_va, Span<u8>(raw.data(), raw.size()));
  QREQUIRE(rd.has_value());

  BootInfo bi = BootInfo::from_bytes(Span<const u8>(raw.data(), raw.size()));
  QEXPECT(bi.magic == kBootMagic);
  QEXPECT(bi.abi_version == kAbiVersion);
  QEXPECT(bi.granule == 4096u);
  QEXPECT(bi.cpus == 1u);
  QEXPECT(bi.user_lo == cfg.user.base.raw);
  QEXPECT(bi.user_hi == cfg.user.end().raw);
  QEXPECT(bi.self_domain == h.self_domain.raw());
  QEXPECT(bi.root_region == h.root_region.raw());
  QEXPECT(bi.root_sched == h.root_sched.raw());
  QEXPECT((bi.pci_flags & BootInfo::kPciMastersConfined) != 0u);

  // Writing to the read-only BootInfo page must fail with UserFault::NotPermitted
  Array<u8, 4> junk{1, 2, 3, 4};
  auto wr = hw.write_user(root_dom, h.boot_info_va, Span<const u8>(junk.data(), junk.size()));
  QREQUIRE(!wr.has_value());
  QEXPECT(wr.error() == UserFault::NotPermitted);

  // TimeNow returns hw.now_ns
  hw.advance_time(1'000);
  auto t_res = invoke_syscall(k, hw, syscall::kTimeNow);
  QREQUIRE(t_res.has_value());
  QEXPECT(t_res->comp.status == Status::Ok);
  QEXPECT(t_res->comp.r0 == 123'457'789ull);

  // DebugOp(Mark=0) records a mark on SimHw
  auto mk = invoke_syscall(k, hw, syscall::kDebugOp, {0u, 0xCAFEu, 0xBABEu, 0, 0, 0});
  QREQUIRE(mk.has_value());
  QEXPECT(mk->comp.status == Status::Ok);
  QREQUIRE(hw.marks.size() == 1u);
  QEXPECT(hw.marks[0].a == 0xCAFEu);
  QEXPECT(hw.marks[0].b == 0xBABEu);

  // DebugOp(Finish=1, 42) returns ExitHalt{42}
  auto fin = invoke_syscall(k, hw, syscall::kDebugOp, {1u, 42u, 0, 0, 0, 0});
  QREQUIRE(fin.has_value());
  QREQUIRE(fin->exit.holds<ExitHalt>());
  QEXPECT(fin->exit.get<ExitHalt>().code == 42u);
}

// ---------------------------------------------------------------------------
// 2. Domains, Quotas, Policy, CapInfo, CapAttenuate, CapCopy, CapClose
// ---------------------------------------------------------------------------
QTEST(domains_caps_and_quotas) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_page(hw, root_dom);

  // DomainInfo & DomainRootRegion on SELF
  auto di = invoke_syscall(k, hw, syscall::kDomainInfo, {h.self_domain.raw(), 0, 0, 0, 0, 0});
  QREQUIRE(di.has_value());
  QEXPECT(di->comp.status == Status::Ok);

  auto rr = invoke_syscall(k, hw, syscall::kDomainRootRegion, {h.self_domain.raw(), 0, 0, 0, 0, 0});
  QREQUIRE(rr.has_value());
  QEXPECT(rr->comp.status == Status::Ok);
  QEXPECT(rr->comp.r0 != 0u);

  // CapInfo on the returned root region handle
  auto ci = invoke_syscall(k, hw, syscall::kCapInfo, {rr->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(ci.has_value());
  QEXPECT(ci->comp.status == Status::Ok);
  QEXPECT(ci->comp.r0 == static_cast<u64>(Kind::Region));

  // Attenuate root region handle in-place to only RegionRight::MapRo
  const u16 map_only = static_cast<u16>(RegionRight::MapRo);
  auto att = invoke_syscall(k, hw, syscall::kCapAttenuate,
                            {rr->comp.r0, map_only, 0, 0, 0, 0});
  QREQUIRE(att.has_value());
  QEXPECT(att->comp.status == Status::Ok);
  auto ci2 = invoke_syscall(k, hw, syscall::kCapInfo, {rr->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(ci2.has_value());
  QEXPECT(ci2->comp.status == Status::Ok);
  QEXPECT(ci2->comp.r1 == map_only);

  // Create child domain with tight quota (4 frames, 4 objects) and narrowed policy (no exec_mint)
  DomainPolicyWire child_pol{};
  child_pol.exec_mint = static_cast<u8>(PolicyRule::Deny);
  child_pol.spawn_domain = static_cast<u8>(PolicyRule::Allow);
  child_pol.hardware_lease = static_cast<u8>(PolicyRule::Allow);
  child_pol.bad_handle = static_cast<u8>(BadHandleAction::ReturnError);
  const auto pol_bytes = child_pol.to_bytes();
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pol_bytes).has_value());

  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 4u, kScratchVa, 0, 0, 0});
  QREQUIRE(dc.has_value());
  QEXPECT(dc->comp.status == Status::Ok);
  const u64 child_dom_h = dc->comp.r0;

  // Batched CapCopy: copy root_region into child_dom_h with RegionRight::Map
  Array<u8, 24> copy_item{};
  Span<u8> ci_span(copy_item);
  write_u16_le(ci_span, 0x04, map_only);
  write_u64_le(ci_span, 0x08, h.root_region.raw());
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ci_span).has_value());

  auto cp = invoke_syscall(k, hw, syscall::kCapCopy, {child_dom_h, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(cp.has_value());
  QEXPECT(cp->comp.status == Status::Ok);
  QEXPECT(cp->comp.r0 == 1u);

  // Read back copy result from scratch page: status==0, new_handle!=0
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, ci_span).has_value());
  QEXPECT(read_u32_le(ci_span, 0x00) == 0u);
  QEXPECT(read_u64_le(ci_span, 0x10) != 0u);

  // Batched CapClose: close the attenuated handle
  Array<u8, 16> close_item{};
  Span<u8> cl_span(close_item);
  write_u64_le(cl_span, 0x08, rr->comp.r0);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, cl_span).has_value());

  auto cl = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(cl.has_value());
  QEXPECT(cl->comp.status == Status::Ok);
  QEXPECT(cl->comp.r0 == 1u);

  // Looking up closed handle now returns Revoked
  auto ci3 = invoke_syscall(k, hw, syscall::kCapInfo, {rr->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(ci3.has_value());
  QEXPECT(ci3->comp.status == Status::Revoked);
}

// ---------------------------------------------------------------------------
// 3. SchedContext, Thread create/start/preempt/yield/exit
// ---------------------------------------------------------------------------
QTEST(sched_and_thread_preemption) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;

  // Create a child SchedContext (flags = 0x2 => BudgetUnlimited)
  auto sc = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(sc.has_value());
  QREQUIRE(sc->comp.status == Status::Ok);
  const u64 child_sched = sc->comp.r0;

  // Out-of-range fixed priority (> 95) is rejected
  auto bad_prio = invoke_syscall(k, hw, syscall::kSchedConfigure, {child_sched, 0u, 200u, 0, 0, 0});
  QREQUIRE(bad_prio.has_value());
  QEXPECT(bad_prio->comp.status == Status::Invalid);

  // Configure child SchedContext to higher priority (op=0: fixed priority 80 vs root's 31)
  auto cfg_sc = invoke_syscall(k, hw, syscall::kSchedConfigure, {child_sched, 0u, 80u, 0, 0, 0});
  QREQUIRE(cfg_sc.has_value());
  QEXPECT(cfg_sc->comp.status == Status::Ok);

  // Create a thread in root domain: (domain, pc, sp, arg)
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate,
                           {h.self_domain.raw(), pc, sp, 0x1337u, 0, 0});
  QREQUIRE(tc.has_value());
  QREQUIRE(tc->comp.status == Status::Ok);
  const u64 child_thr_h = tc->comp.r0;

  // Start child thread with high-priority SchedContext (cpu=0 => floating)
  // Because priority 200 > 31, it must immediately preempt root thread!
  auto st = invoke_syscall(k, hw, syscall::kThreadStart,
                           {child_thr_h, child_sched, 0u, 0, 0, 0});
  QREQUIRE(st.has_value());
  QEXPECT(st->comp.status == Status::Ok);
  QREQUIRE(st->exit.holds<ExitRun>());

  const auto cur_after_start = k.current_thread(CpuId::boot());
  QREQUIRE(cur_after_start.has_value());
  QEXPECT(*cur_after_start != h.root_thread);

  // Child yields; since child is higher priority (200 > 31), child is picked again!
  auto yd = invoke_syscall(k, hw, syscall::kThreadYield);
  QREQUIRE(yd.has_value());
  QEXPECT(yd->comp.status == Status::Ok);
  QEXPECT(k.current_thread(CpuId::boot()) == cur_after_start);

  // Child exits -> CPU switches back to root thread!
  Exit ex = sim_entry(k, hw, CpuId::boot(),
                      EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(ex.holds<ExitRun>());
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);
}

// ---------------------------------------------------------------------------
// 4. Memory W^X, CoW clone (RW->RX + sync_icache), batched Map/Protect/Unmap,
//    and Kernel::check_invariants() corruption detection
// ---------------------------------------------------------------------------
QTEST(memory_wx_cow_and_regions) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_page(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  // Attempting to create ReadExec directly must fail with Invalid (WxViolation)
  auto bad_rx = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadExec), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(bad_rx.has_value());
  QEXPECT(bad_rx->comp.status == Status::Invalid);

  // Create a 2-page ReadWrite memory object
  auto mem_rw = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {2u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem_rw.has_value());
  QREQUIRE(mem_rw->comp.status == Status::Ok);
  const u64 rw_h = mem_rw->comp.r0;

  // Batched RegionMap: map 2 pages RW into root_region at auto-chosen VA
  Array<u8, 40> map_item{};
  Span<u8> mi(map_item);
  mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(mi, 0x08, rw_h);
  write_u32_le(mi, 0x10, 0u);  // page_offset
  write_u32_le(mi, 0x14, 2u);  // pages
  write_u64_le(mi, 0x18, 0xFFFF'FFFF'FFFF'FFFFull);  // auto-place
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi).has_value());

  auto mp = invoke_syscall(k, hw, syscall::kRegionMap,
                           {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(mp.has_value());
  QEXPECT(mp->comp.status == Status::Ok);
  QEXPECT(mp->comp.r0 == 1u);

  QREQUIRE(hw.read_user(root_dom, scratch_ptr, mi).has_value());
  QEXPECT(read_u32_le(mi, 0x00) == 0u);
  const u64 mapped_va = read_u64_le(mi, 0x20);
  QREQUIRE(mapped_va >= cfg.user.base.raw + 4096u);

  // Write a pattern into the mapped RW page and read it back
  Array<u8, 8> pattern{0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44};
  const auto mapped_ptr = UserPtr::from_raw(mapped_va).value();
  QREQUIRE(hw.write_user(root_dom, mapped_ptr, pattern).has_value());

  // MemCloneCow RW -> RX must succeed, copy contents, and bump hw.sync_icache_count by 2!
  const u64 icache_before = hw.sync_icache_count;
  auto mem_rx = invoke_syscall(
      k, hw, syscall::kMemCloneCow,
      {rw_h, static_cast<u64>(PageProt::ReadExec), 0u, 0, 0, 0});
  QREQUIRE(mem_rx.has_value());
  QREQUIRE(mem_rx->comp.status == Status::Ok);
  QEXPECT(hw.sync_icache_count == icache_before + 2u);

  // Batched RegionProtect: downgrade mapped_va from RW -> RO
  Array<u8, 32> prot_item{};
  Span<u8> pi(prot_item);
  pi[0x04] = static_cast<u8>(PageProt::ReadOnly);
  write_u64_le(pi, 0x08, mapped_va);
  write_u32_le(pi, 0x10, 2u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pi).has_value());

  auto pr = invoke_syscall(k, hw, syscall::kRegionProtect,
                           {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(pr.has_value());
  QEXPECT(pr->comp.status == Status::Ok);
  QEXPECT(pr->comp.r0 == 1u);

  // Writing to mapped_va now fails with UserFault::NotPermitted
  auto wr_ro = hw.write_user(root_dom, mapped_ptr, pattern);
  QREQUIRE(!wr_ro.has_value());
  QEXPECT(wr_ro.error() == UserFault::NotPermitted);

  // Batched RegionUnmap: unmap mapped_va
  Array<u8, 24> unmap_item{};
  Span<u8> ui(unmap_item);
  write_u64_le(ui, 0x08, mapped_va);
  write_u32_le(ui, 0x10, 2u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ui).has_value());

  auto um = invoke_syscall(k, hw, syscall::kRegionUnmap,
                           {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(um.has_value());
  QEXPECT(um->comp.status == Status::Ok);
  QEXPECT(um->comp.r0 == 1u);

  // Reading unmapped page fails with UserFault::NotMapped
  Array<u8, 8> out{};
  auto rd_un = hw.read_user(root_dom, mapped_ptr, out);
  QREQUIRE(!rd_un.has_value());
  QEXPECT(rd_un.error() == UserFault::NotMapped);

  // Create a sub-region under root_region with Read|Write ceiling
  const u8 rw_ceiling = (ProtSet::read() | ProtSet::write()).bits;
  auto sub_reg = invoke_syscall(
      k, hw, syscall::kRegionCreate,
      {h.root_region.raw(), 0xFFFF'FFFF'FFFF'FFFFull, 16u, rw_ceiling, 0, 0});
  QREQUIRE(sub_reg.has_value());
  QEXPECT(sub_reg->comp.status == Status::Ok);

  // Verify W^X corruption detection in Kernel::check_invariants()
  auto& arenas = const_cast<KernelArenas&>(k.arenas());
  bool corrupted = false;
  for (usize i = 0; i < arenas.mappings.high_water(); ++i) {
    auto idx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
    if (auto* mr = arenas.mappings.get_idx_mut(idx)) {
      mr->prot = PageProt::ReadWrite;
      corrupted = true;
      break;
    }
  }
  QREQUIRE(corrupted);
  auto bad_inv = k.check_invariants();
  QREQUIRE(!bad_inv.has_value());
  QEXPECT(bad_inv.error() == InvariantError::WxViolation);
}

// ---------------------------------------------------------------------------
// 5. Child domain quota exhaustion & PolicyRule::Deny on exec_mint
// ---------------------------------------------------------------------------
QTEST(child_domain_quota_and_policy_denial) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_page(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  // Child domain: 2 frames max, 8 objects max, exec_mint = Deny
  DomainPolicyWire child_pol{};
  child_pol.exec_mint = static_cast<u8>(PolicyRule::Deny);
  child_pol.spawn_domain = static_cast<u8>(PolicyRule::Deny);
  child_pol.hardware_lease = static_cast<u8>(PolicyRule::Deny);
  child_pol.bad_handle = static_cast<u8>(BadHandleAction::ReturnError);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, child_pol.to_bytes()).has_value());

  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {2u, 8u, kScratchVa, 0, 0, 0});
  QREQUIRE(dc.has_value());
  QREQUIRE(dc->comp.status == Status::Ok);
  const u64 child_dom_h = dc->comp.r0;

  // High-priority sched for child thread
  auto sc = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(sc.has_value());
  QREQUIRE(sc->comp.status == Status::Ok);
  auto cfg_sc = invoke_syscall(k, hw, syscall::kSchedConfigure, {sc->comp.r0, 0u, 70u, 0, 0, 0});
  QREQUIRE(cfg_sc.has_value());
  QREQUIRE(cfg_sc->comp.status == Status::Ok);

  // Create and start a thread inside the child domain
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {child_dom_h, pc, sp, 0u, 0, 0});
  QREQUIRE(tc.has_value());
  QREQUIRE(tc->comp.status == Status::Ok);
  auto st = invoke_syscall(k, hw, syscall::kThreadStart, {tc->comp.r0, sc->comp.r0, 0u, 0, 0, 0});
  QREQUIRE(st.has_value());
  QREQUIRE(st->comp.status == Status::Ok);
  QREQUIRE(k.current_thread(CpuId::boot()) != h.root_thread);

  // Now running in child domain!
  // 1. Allocate 1 RW page (uses 1 of 2 frames) -> Ok
  auto m1 = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(m1.has_value());
  QREQUIRE(m1->comp.status == Status::Ok);

  // 2. Trying to mint ReadExec via MemCloneCow must be denied by PolicyRule::Deny
  auto rx = invoke_syscall(
      k, hw, syscall::kMemCloneCow,
      {m1->comp.r0, static_cast<u64>(PageProt::ReadExec), 0u, 0, 0, 0});
  QREQUIRE(rx.has_value());
  QEXPECT(rx->comp.status == Status::PolicyDenied);

  // 3. Trying to allocate 2 more pages (1 + 2 > 2 frame quota) must fail with BudgetExceeded
  auto m2 = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {2u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(m2.has_value());
  QEXPECT(m2->comp.status == Status::BudgetExceeded);

  // 4. Child thread exits cleanly back to root thread
  Exit ex = sim_entry(k, hw, CpuId::boot(),
                      EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(ex.holds<ExitRun>());
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);
}

// ---------------------------------------------------------------------------
// 6. Confirmed bugs regression suite
// ---------------------------------------------------------------------------
QTEST(confirmed_bugs_regression) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_page(hw, root_dom);

  // Bug A: MemCreate(0xFFFFFFFF) must not wrap chunk count to 0
  auto huge_mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {0xFFFF'FFFFu, static_cast<u64>(PageProt::ReadWrite),
       static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(huge_mem.has_value());
  QEXPECT(huge_mem->comp.status == Status::NoMemory);

  // Bug B: Child domain cannot halt the machine (DebugOp Finish) and cannot escape
  //        quota via objects = 0xFFFFFFFF wraparound
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value());
  QREQUIRE(dc->comp.status == Status::Ok);
  const u64 child_dom_h = dc->comp.r0;
  QEXPECT(dc->comp.r1 != 0u);  // DomainCreate returns (dom_h, reg_h, 0)

  auto sc = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {sc->comp.r0, 0u, 80u, 0, 0, 0})
               ->comp.status == Status::Ok);

  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc = invoke_syscall(k, hw, syscall::kThreadCreate, {child_dom_h, pc, sp, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  auto st = invoke_syscall(k, hw, syscall::kThreadStart, {tc->comp.r0, sc->comp.r0, 0u, 0, 0, 0});
  QREQUIRE(st.has_value() && st->comp.status == Status::Ok);
  QREQUIRE(k.current_thread(CpuId::boot()) != h.root_thread);

  // Non-root DebugOp(Finish) must fail with Unsupported and NOT halt!
  auto bad_halt = invoke_syscall(k, hw, syscall::kDebugOp, {1u, 0u, 0, 0, 0, 0});
  QREQUIRE(bad_halt.has_value());
  QEXPECT(bad_halt->comp.status == Status::Unsupported);
  QEXPECT(!bad_halt->exit.holds<ExitHalt>());

  // DomainCreate with objects = 0xFFFFFFFF must saturate (not wrap to 0) and fail BudgetExceeded!
  auto wrap_dom = invoke_syscall(k, hw, syscall::kDomainCreate, {0u, 0xFFFF'FFFFu, 0u, 0, 0, 0});
  QREQUIRE(wrap_dom.has_value());
  QEXPECT(wrap_dom->comp.status == Status::BudgetExceeded);

  // Exit child thread back to root
  Exit ex_child = sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(ex_child.holds<ExitRun>());
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Bug C: Exited threads are freed — 40 create/start/exit/close cycles on a 32-slot thread arena
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();
  for (u32 iter = 0; iter < 40u; ++iter) {
    auto t = invoke_syscall(k, hw, syscall::kThreadCreate,
                            {h.self_domain.raw(), pc, sp, iter, 0, 0});
    QREQUIRE(t.has_value() && t->comp.status == Status::Ok);
    const u64 th = t->comp.r0;
    auto s = invoke_syscall(k, hw, syscall::kThreadStart, {th, sc->comp.r0, 0u, 0, 0, 0});
    QREQUIRE(s.has_value() && s->comp.status == Status::Ok);
    Exit ex = sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
    QREQUIRE(k.check_invariants().has_value());
    QREQUIRE(ex.holds<ExitRun>());
    QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

    Array<u8, CloseItem::kSize> cl_buf{};
    write_u64_le(Span<u8>(cl_buf), 0x08, th);
    QREQUIRE(hw.write_user(root_dom, scratch_ptr, cl_buf).has_value());
    auto cl = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
    QREQUIRE(cl.has_value() && cl->comp.status == Status::Ok);
  }

  // Bug D: SchedConfigure raising a ready thread's priority must requeue and preempt immediately
  auto low_sc = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(low_sc.has_value() && low_sc->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kSchedConfigure, {low_sc->comp.r0, 0u, 20u, 0, 0, 0})
               ->comp.status == Status::Ok);
  auto t_low = invoke_syscall(k, hw, syscall::kThreadCreate, {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(t_low.has_value() && t_low->comp.status == Status::Ok);
  auto st_low = invoke_syscall(k, hw, syscall::kThreadStart,
                               {t_low->comp.r0, low_sc->comp.r0, 0u, 0, 0, 0});
  QREQUIRE(st_low.has_value() && st_low->comp.status == Status::Ok);
  // Priority 20 < root 31, so root is still running
  QEXPECT(k.current_thread(CpuId::boot()) == h.root_thread);
  // Raise low_sc to 90 -> ready thread must requeue and preempt root immediately!
  auto raise = invoke_syscall(k, hw, syscall::kSchedConfigure, {low_sc->comp.r0, 0u, 90u, 0, 0, 0});
  QREQUIRE(raise.has_value() && raise->comp.status == Status::Ok);
  QEXPECT(k.current_thread(CpuId::boot()) != h.root_thread);
  // Exit the preempted thread back to root
  Exit ex_hi = sim_entry(k, hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(ex_hi.holds<ExitRun>());
  QREQUIRE(k.current_thread(CpuId::boot()) == h.root_thread);

  // Bug E: SchedRecord priority ceiling enforcement
  auto& arenas = const_cast<KernelArenas&>(k.arenas());
  for (usize i = 0; i < arenas.scheds.high_water(); ++i) {
    auto sidx = *SlotIdx<SchedTag>::from_raw(static_cast<u32>(i));
    if (auto* sr = arenas.scheds.get_idx_mut(sidx); sr != nullptr && i != 0) {  // every context but the root (slot 0)
      sr->ceiling.max_fixed_priority = FixedPriority::from_raw(50u).value();
    }
  }
  auto over_ceil = invoke_syscall(k, hw, syscall::kSchedConfigure, {low_sc->comp.r0, 0u, 51u, 0, 0, 0});
  QREQUIRE(over_ceil.has_value());
  QEXPECT(over_ceil->comp.status == Status::PolicyDenied);
  auto at_ceil = invoke_syscall(k, hw, syscall::kSchedConfigure, {low_sc->comp.r0, 0u, 50u, 0, 0, 0});
  QREQUIRE(at_ceil.has_value());
  QEXPECT(at_ceil->comp.status == Status::Ok);

  // Bug F: Async flush draining prevents frame reuse until flush completes
  hw.enable_async_flushes();
  const u32 free_before = k.arenas().frames.free_count();
  auto m_async = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(m_async.has_value() && m_async->comp.status == Status::Ok);
  QEXPECT(k.arenas().frames.free_count() == free_before - 1u);

  // Map 1 page RW
  Array<u8, MapItem::kSize> mi_buf{};
  Span<u8> mi(mi_buf);
  mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(mi, 0x08, m_async->comp.r0);
  write_u32_le(mi, 0x10, 0u);
  write_u32_le(mi, 0x14, 1u);
  write_u64_le(mi, 0x18, 0xFFFF'FFFF'FFFF'FFFFull);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi).has_value());
  auto mp = invoke_syscall(k, hw, syscall::kRegionMap,
                           {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(mp.has_value() && mp->comp.status == Status::Ok && mp->comp.r0 == 1u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, mi).has_value());
  const u64 mapped_va = read_u64_le(mi, 0x20);

  // Close memory handle (mapping still pins the memory)
  Array<u8, CloseItem::kSize> cl_buf{};
  write_u64_le(Span<u8>(cl_buf), 0x08, m_async->comp.r0);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, cl_buf).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);

  // Unmap while async flushes are pending -> frame enters FrameDraining, NOT freed yet!
  Array<u8, RangeItem::kSize> ui_buf{};
  write_u64_le(Span<u8>(ui_buf), 0x08, mapped_va);
  write_u32_le(Span<u8>(ui_buf), 0x10, 1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ui_buf).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionUnmap,
                          {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(k.arenas().frames.free_count() == free_before - 1u);

  // Complete flushes; next Kernel::entry sweeps draining frames back to free list
  hw.complete_flushes();
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow)->comp.status == Status::Ok);
  QEXPECT(k.arenas().frames.free_count() == free_before);
}

// ---------------------------------------------------------------------------
// 7. Rights-matrix test: remove each required right and assert Status::NoRights
// ---------------------------------------------------------------------------
QTEST(rights_matrix) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_page(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  // Create RW memory + RO-attenuated handle to it
  auto mem_rw = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem_rw.has_value() && mem_rw->comp.status == Status::Ok);
  const u16 mem_ro_mask = static_cast<u16>(MemoryRight::Copy) | static_cast<u16>(MemoryRight::Read);
  auto mem_ro_h = dup_attenuated(k, hw, root_dom, mem_rw->comp.r0, mem_ro_mask);
  QREQUIRE(mem_ro_h.has_value());

  // 1) Map RW with RO-only memory handle -> item Status::NoRights
  Array<u8, MapItem::kSize> mi_buf{};
  Span<u8> mi(mi_buf);
  mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(mi, 0x08, *mem_ro_h);
  write_u32_le(mi, 0x10, 0u);
  write_u32_le(mi, 0x14, 1u);
  write_u64_le(mi, 0x18, 0xFFFF'FFFF'FFFF'FFFFull);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi).has_value());
  auto mp_bad = invoke_syscall(k, hw, syscall::kRegionMap,
                               {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(mp_bad.has_value() && mp_bad->comp.r0 == 0u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, mi).has_value());
  QEXPECT(read_u32_le(mi, 0x00) == static_cast<u32>(Status::NoRights));

  // 2) Map RO with RO-only memory handle succeeds, then Protect RO->RW fails (WxViolation / Invalid)
  mi[0x04] = static_cast<u8>(PageProt::ReadOnly);
  write_u32_le(mi, 0x00, 0u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi).has_value());
  auto mp_ro = invoke_syscall(k, hw, syscall::kRegionMap,
                              {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(mp_ro.has_value() && mp_ro->comp.r0 == 1u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, mi).has_value());
  const u64 ro_va = read_u64_le(mi, 0x20);

  Array<u8, RangeItem::kSize> pi_buf{};
  Span<u8> pi(pi_buf);
  pi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(pi, 0x08, ro_va);
  write_u32_le(pi, 0x10, 1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pi).has_value());
  auto pr_up = invoke_syscall(k, hw, syscall::kRegionProtect,
                              {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(pr_up.has_value() && pr_up->comp.r0 == 0u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, pi).has_value());
  QEXPECT(read_u32_le(pi, 0x00) == static_cast<u32>(Status::Invalid));

  // 3) Unmap with Copy-only region handle -> item Status::NoRights
  auto reg_copy_only = dup_attenuated(k, hw, root_dom, h.root_region.raw(),
                                      static_cast<u16>(RegionRight::Copy));
  QREQUIRE(reg_copy_only.has_value());
  Array<u8, RangeItem::kSize> ui_buf{};
  write_u64_le(Span<u8>(ui_buf), 0x08, ro_va);
  write_u32_le(Span<u8>(ui_buf), 0x10, 1u);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, ui_buf).has_value());
  auto um_bad = invoke_syscall(k, hw, syscall::kRegionUnmap,
                               {*reg_copy_only, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(um_bad.has_value() && um_bad->comp.r0 == 0u);
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, ui_buf).has_value());
  QEXPECT(read_u32_le(Span<u8>(ui_buf), 0x00) == static_cast<u32>(Status::NoRights));

  // 4) RegionCreate without Subregion right -> Status::NoRights
  auto rc_bad = invoke_syscall(
      k, hw, syscall::kRegionCreate,
      {*reg_copy_only, 0xFFFF'FFFF'FFFF'FFFFull, 4u, ProtSet::read().bits, 0, 0});
  QREQUIRE(rc_bad.has_value());
  QEXPECT(rc_bad->comp.status == Status::NoRights);

  // 5) RegionCreate with ProtSet::read() ceiling derives MapRo only (no MapRw, no MapRx),
  // even from a parent holding every map right
  auto reg_sub_only = dup_attenuated(
      k, hw, root_dom, h.root_region.raw(),
      (RegionRights(RegionRight::Subregion) | RegionRights(RegionRight::MapRo) |
       RegionRights(RegionRight::MapRw) | RegionRights(RegionRight::MapRx)).bits);
  QREQUIRE(reg_sub_only.has_value());
  auto rc_ro = invoke_syscall(
      k, hw, syscall::kRegionCreate,
      {*reg_sub_only, 0xFFFF'FFFF'FFFF'FFFFull, 4u, ProtSet::read().bits, 0, 0});
  QREQUIRE(rc_ro.has_value() && rc_ro->comp.status == Status::Ok);
  auto rc_info = invoke_syscall(k, hw, syscall::kCapInfo, {rc_ro->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(rc_info.has_value() && rc_info->comp.status == Status::Ok);
  const u16 child_rights = static_cast<u16>(rc_info->comp.r1);
  QEXPECT((child_rights & static_cast<u16>(RegionRight::MapRo)) != 0u);
  QEXPECT((child_rights & static_cast<u16>(RegionRight::MapRw)) == 0u);
  QEXPECT((child_rights & static_cast<u16>(RegionRight::MapRx)) == 0u);

  // 6) DomainRootRegion on child domain with zero rights -> Status::NoRights; with Map -> Ok
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {2u, 4u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  auto dom_zero = dup_attenuated(k, hw, root_dom, dc->comp.r0, 0u);
  QREQUIRE(dom_zero.has_value());
  auto drr_bad = invoke_syscall(k, hw, syscall::kDomainRootRegion, {*dom_zero, 0, 0, 0, 0, 0});
  QREQUIRE(drr_bad.has_value());
  QEXPECT(drr_bad->comp.status == Status::NoRights);

  auto dom_map = dup_attenuated(k, hw, root_dom, dc->comp.r0, static_cast<u16>(DomainRight::Map));
  QREQUIRE(dom_map.has_value());
  auto drr_ok = invoke_syscall(k, hw, syscall::kDomainRootRegion, {*dom_map, 0, 0, 0, 0, 0});
  QREQUIRE(drr_ok.has_value());
  QEXPECT(drr_ok->comp.status == Status::Ok);
  QEXPECT(drr_ok->comp.r1 == cfg.user.base.raw);
  QEXPECT(drr_ok->comp.r2 == cfg.user.len());

  // 7) ThreadCreate without DomainRight::Thread -> Status::NoRights
  const u64 pc = cfg.user.base.raw + 0x20000u;
  const u64 sp = cfg.user.base.raw + 0x30000u;
  auto tc_bad = invoke_syscall(k, hw, syscall::kThreadCreate, {*dom_zero, pc, sp, 0u, 0, 0});
  QREQUIRE(tc_bad.has_value());
  QEXPECT(tc_bad->comp.status == Status::NoRights);

  // 8) ThreadStart & SchedBind rights checks (Start, SchedBind, Bind)
  auto tc_ok = invoke_syscall(k, hw, syscall::kThreadCreate,
                              {h.self_domain.raw(), pc, sp, 0u, 0, 0});
  QREQUIRE(tc_ok.has_value() && tc_ok->comp.status == Status::Ok);
  auto thr_zero = dup_attenuated(k, hw, root_dom, tc_ok->comp.r0, 0u);
  auto sched_zero = dup_attenuated(k, hw, root_dom, h.root_sched.raw(), 0u);
  QREQUIRE(thr_zero.has_value() && sched_zero.has_value());

  QEXPECT(invoke_syscall(k, hw, syscall::kThreadStart, {*thr_zero, h.root_sched.raw(), 0u, 0, 0, 0})
              ->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadStart, {tc_ok->comp.r0, *sched_zero, 0u, 0, 0, 0})
              ->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedBind, {*thr_zero, h.root_sched.raw(), 0, 0, 0, 0})
              ->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedBind, {tc_ok->comp.r0, *sched_zero, 0, 0, 0, 0})
              ->comp.status == Status::NoRights);

  // 9) SchedCreate without Derive & SchedConfigure without Configure -> Status::NoRights
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedCreate, {*sched_zero, 0u, 0u, 0x2u, 0, 0})
              ->comp.status == Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedConfigure, {*sched_zero, 0u, 40u, 0, 0, 0})
              ->comp.status == Status::NoRights);

  // 10) MemCloneCow without Clone -> Status::NoRights
  QEXPECT(invoke_syscall(k, hw, syscall::kMemCloneCow,
                         {*mem_ro_h, static_cast<u64>(PageProt::ReadOnly), 0u, 0, 0, 0})
              ->comp.status == Status::NoRights);

  // 11) CapCopy without DomainRight::Install -> Status::NoRights
  QEXPECT(invoke_syscall(k, hw, syscall::kCapCopy, {*dom_zero, kScratchVa, 1u, 0, 0, 0})
              ->comp.status == Status::NoRights);
}

// ---------------------------------------------------------------------------
// 8. Invariant corruption detection (QuotaMismatch, MemoryMapRefsMismatch, LiveThreadsMismatch)
//    and RegionCreate owner-charging parity
// ---------------------------------------------------------------------------
QTEST(invariants_and_quota_accounting) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_page(hw, root_dom);

  // Create child domain with 4 frames, 4 objects; root gets (child_dom_h, child_root_reg_h)
  auto dc = invoke_syscall(k, hw, syscall::kDomainCreate, {4u, 4u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child_dom_h = dc->comp.r0;
  const u64 child_reg_h = dc->comp.r1;

  // Root creates a sub-region inside child's root region: must charge CHILD's object quota (1),
  // NOT root's!
  auto sub = invoke_syscall(
      k, hw, syscall::kRegionCreate,
      {child_reg_h, 0xFFFF'FFFF'FFFF'FFFFull, 4u, ProtSet::read().bits, 0, 0});
  QREQUIRE(sub.has_value() && sub->comp.status == Status::Ok);
  QEXPECT(sub->comp.r1 == cfg.user.base.raw);

  auto info = invoke_syscall(k, hw, syscall::kDomainInfo, {child_dom_h, 0, 0, 0, 0, 0});
  QREQUIRE(info.has_value() && info->comp.status == Status::Ok);
  QEXPECT(info->comp.r0 == 0u);  // 0 frames used
  QEXPECT(info->comp.r1 == 1u);  // 1 object used (the sub-region!)
  QEXPECT(info->comp.r2 == 0u);  // 0 threads

  auto& arenas = const_cast<KernelArenas&>(k.arenas());

  // Corrupt child domain's object quota -> QuotaMismatch
  SlotIdx<DomainTag> child_idx = *SlotIdx<DomainTag>::from_raw(1u);
  auto* child_d = arenas.domains.get_idx_mut(child_idx);
  QREQUIRE(child_d != nullptr);
  const auto saved_budget = child_d->budget;
  child_d->budget = DomainBudget::bounded(FrameCount{4u}, ObjectCount{4u});
  auto inv_q = k.check_invariants();
  QREQUIRE(!inv_q.has_value());
  QEXPECT(inv_q.error() == InvariantError::QuotaMismatch);
  child_d->budget = saved_budget;
  QREQUIRE(k.check_invariants().has_value());

  // Corrupt root domain's live_threads -> LiveThreadsMismatch
  auto* root_d = arenas.domains.get_idx_mut(root_dom);
  QREQUIRE(root_d != nullptr);
  root_d->live_threads = 99u;
  auto inv_lt = k.check_invariants();
  QREQUIRE(!inv_lt.has_value());
  QEXPECT(inv_lt.error() == InvariantError::LiveThreadsMismatch);
  root_d->live_threads = 1u;
  QREQUIRE(k.check_invariants().has_value());

  // Corrupt BootInfo memory's map_refs -> MemoryMapRefsMismatch
  SlotIdx<MemoryTag> mem0 = *SlotIdx<MemoryTag>::from_raw(0u);
  auto* m0 = arenas.memories.get_idx_mut(mem0);
  QREQUIRE(m0 != nullptr);
  const u32 saved_mr = m0->map_refs;
  m0->map_refs = 7u;
  auto inv_mr = k.check_invariants();
  QREQUIRE(!inv_mr.has_value());
  QEXPECT(inv_mr.error() == InvariantError::MemoryMapRefsMismatch);
  m0->map_refs = saved_mr;
  QREQUIRE(k.check_invariants().has_value());

  (void)h;
}

// ---------------------------------------------------------------------------
// 9. Failure-path rollback when final cap_insert exhausts cap_chunks arena
// ---------------------------------------------------------------------------
QTEST(cap_insert_exhaustion_rollback) {
  HostKernelCapacities caps{};
  caps.cap_chunks = 1;  // 16 capability slots total across the entire machine!
  HostKernelBacking backing(caps);
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;

  // Boot used 6 live caps (self_domain, root_region, root_sched, init thread, lease manage,
  // lease hold) in the 16-slot chunk. Fill the remaining 10 slots with SchedCreate so the
  // cap_chunks arena is 100% full!
  for (u32 i = 0; i < 10u; ++i) {
    auto sc = invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
    QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  }

  // Now cap_insert MUST fail with Status::NoMemory on every object-creating syscall,
  // and live counts / frames / invariants must remain completely unchanged!
  const u32 free_frames_before = k.arenas().frames.free_count();
  const usize live_domains_before = k.arenas().domains.live_count();
  const usize live_regions_before = k.arenas().regions.live_count();
  const usize live_scheds_before = k.arenas().scheds.live_count();
  const usize live_threads_before = k.arenas().threads.live_count();
  const usize live_mems_before = k.arenas().memories.live_count();

  QEXPECT(invoke_syscall(k, hw, syscall::kDomainCreate, {1u, 1u, 0u, 0, 0, 0})
              ->comp.status == Status::NoMemory);
  QEXPECT(invoke_syscall(k, hw, syscall::kRegionCreate,
                         {h.root_region.raw(), 0xFFFF'FFFF'FFFF'FFFFull, 1u, ProtSet::read().bits, 0, 0})
              ->comp.status == Status::NoMemory);
  QEXPECT(invoke_syscall(k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0})
              ->comp.status == Status::NoMemory);
  QEXPECT(invoke_syscall(k, hw, syscall::kThreadCreate,
                         {h.self_domain.raw(), cfg.user.base.raw + 0x20000u,
                          cfg.user.base.raw + 0x30000u, 0u, 0, 0})
              ->comp.status == Status::NoMemory);
  QEXPECT(invoke_syscall(k, hw, syscall::kMemCreate,
                         {1u, static_cast<u64>(PageProt::ReadWrite),
                          static_cast<u64>(CoherenceClass::Cached), 0, 0, 0})
              ->comp.status == Status::NoMemory);

  QEXPECT(k.arenas().frames.free_count() == free_frames_before);
  QEXPECT(k.arenas().domains.live_count() == live_domains_before);
  QEXPECT(k.arenas().regions.live_count() == live_regions_before);
  QEXPECT(k.arenas().scheds.live_count() == live_scheds_before);
  QEXPECT(k.arenas().threads.live_count() == live_threads_before);
  QEXPECT(k.arenas().memories.live_count() == live_mems_before);
}

// ---------------------------------------------------------------------------
// Fail-closed frame reuse: a Failed TLB-flush epoch quarantines the frame forever,
// and a Failed epoch is never overwritten by a later successful flush.
// ---------------------------------------------------------------------------
namespace {
struct FlushFixture {
  HostKernelBacking backing{};
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  Optional<Kernel> k{};
  BootHandles h{};
  SlotIdx<DomainTag> root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  UserPtr scratch = UserPtr::from_raw(kScratchVa).value();

  bool boot() {
    auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    if (!booted.has_value()) return false;
    k = Optional<Kernel>{move(booted->kernel)};
    h = booted->handles;
    install_scratch_page(hw, root_dom);
    return true;
  }
  Optional<u64> mem_create() {
    auto r = invoke_syscall(*k, hw, syscall::kMemCreate,
        {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
    if (!r || r->comp.status != Status::Ok) return nullopt;
    return r->comp.r0;
  }
  Optional<u64> map(u64 mem_h) {
    Array<u8, MapItem::kSize> buf{};
    Span<u8> mi(buf);
    mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
    write_u64_le(mi, 0x08, mem_h);
    write_u32_le(mi, 0x14, 1u);
    write_u64_le(mi, 0x18, 0xFFFF'FFFF'FFFF'FFFFull);  // Any VA
    if (!hw.write_user(root_dom, scratch, mi).has_value()) return nullopt;
    auto r = invoke_syscall(*k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
    if (!r || r->comp.r0 != 1u || !hw.read_user(root_dom, scratch, mi).has_value()) return nullopt;
    return read_u64_le(mi, 0x20);
  }
  bool unmap(u64 va) {
    Array<u8, RangeItem::kSize> buf{};
    write_u64_le(Span<u8>(buf), 0x08, va);
    write_u32_le(Span<u8>(buf), 0x10, 1u);
    if (!hw.write_user(root_dom, scratch, buf).has_value()) return false;
    auto r = invoke_syscall(*k, hw, syscall::kRegionUnmap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
    return r && r->comp.r0 == 1u;
  }
  bool close(u64 hid) {
    Array<u8, CloseItem::kSize> buf{};
    write_u64_le(Span<u8>(buf), 0x08, hid);
    if (!hw.write_user(root_dom, scratch, buf).has_value()) return false;
    auto r = invoke_syscall(*k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
    return r && r->comp.r0 == 1u;
  }
  bool protect(u64 va, PageProt prot) {
    Array<u8, RangeItem::kSize> buf{};
    Span<u8> pi(buf);
    pi[0x04] = static_cast<u8>(prot);
    write_u64_le(pi, 0x08, va);
    write_u32_le(pi, 0x10, 1u);
    if (!hw.write_user(root_dom, scratch, pi).has_value()) return false;
    auto r = invoke_syscall(*k, hw, syscall::kRegionProtect, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
    if (!r || r->comp.r0 != 1u || !hw.read_user(root_dom, scratch, pi).has_value()) return false;
    return read_u32_le(pi, 0x00) == 0u;
  }
  bool tick() { return invoke_syscall(*k, hw, syscall::kTimeNow).has_value(); }
  u32 free_count() const { return k->arenas().frames.free_count(); }
  u32 draining() const { return k->arenas().frames.draining_count(); }
};
}  // namespace

QTEST(failed_flush_quarantines_frame) {
  FlushFixture fx{};
  QREQUIRE(fx.boot());
  const u32 free_before = fx.free_count();
  const auto mem = fx.mem_create();
  QREQUIRE(mem.has_value());
  const auto va = fx.map(*mem);
  QREQUIRE(va.has_value());

  fx.hw.fail_flushes = true;  // The unmap's TLB shootdown fails
  QREQUIRE(fx.unmap(*va));
  fx.hw.fail_flushes = false;
  QREQUIRE(fx.close(*mem));  // Last sharer gone: frame must NOT return to the free list
  QEXPECT(fx.free_count() == free_before - 1u);
  QEXPECT(fx.draining() == 1u);

  // Later successful flushes and sweeps never release it
  fx.hw.complete_flushes();
  QREQUIRE(fx.tick());
  QREQUIRE(fx.tick());
  QEXPECT(fx.free_count() == free_before - 1u);
  QEXPECT(fx.draining() == 1u);
}

QTEST(failed_flush_epoch_is_sticky_across_later_flushes) {
  FlushFixture fx{};
  QREQUIRE(fx.boot());
  const u32 free_before = fx.free_count();
  const auto mem = fx.mem_create();
  QREQUIRE(mem.has_value());
  const auto va1 = fx.map(*mem);
  const auto va2 = fx.map(*mem);  // Same frame mapped twice
  QREQUIRE(va1.has_value() && va2.has_value() && *va1 != *va2);

  fx.hw.fail_flushes = true;
  QREQUIRE(fx.unmap(*va1));  // Failed epoch recorded on the frame
  fx.hw.fail_flushes = false;
  QREQUIRE(fx.unmap(*va2));  // Newer, successful epoch must not overwrite the failed one
  QREQUIRE(fx.close(*mem));
  QREQUIRE(fx.tick());
  QEXPECT(fx.free_count() == free_before - 1u);
  QEXPECT(fx.draining() == 1u);
}

QTEST(done_flush_frees_frame_immediately) {
  FlushFixture fx{};
  QREQUIRE(fx.boot());
  const u32 free_before = fx.free_count();
  const auto mem = fx.mem_create();
  QREQUIRE(mem.has_value());
  const auto va = fx.map(*mem);
  QREQUIRE(va.has_value());
  QREQUIRE(fx.unmap(*va));
  QREQUIRE(fx.close(*mem));
  QEXPECT(fx.free_count() == free_before);
  QEXPECT(fx.draining() == 0u);
}

QTEST(failed_protect_flush_quarantines_frame) {
  FlushFixture fx{};
  QREQUIRE(fx.boot());
  const u32 free_before = fx.free_count();
  const auto mem = fx.mem_create();
  QREQUIRE(mem.has_value());
  const auto va = fx.map(*mem);
  QREQUIRE(va.has_value());

  fx.hw.fail_flushes = true;  // RW -> RO downgrade shootdown fails: stale writable TLB may remain
  QREQUIRE(fx.protect(*va, PageProt::ReadOnly));
  fx.hw.fail_flushes = false;
  QREQUIRE(fx.unmap(*va));    // Later successful flush must not clear the failed epoch
  QREQUIRE(fx.close(*mem));
  QREQUIRE(fx.tick());
  QEXPECT(fx.free_count() == free_before - 1u);
  QEXPECT(fx.draining() == 1u);
}

QTEST(successful_protect_flush_does_not_pin_frame) {
  FlushFixture fx{};
  QREQUIRE(fx.boot());
  const u32 free_before = fx.free_count();
  const auto mem = fx.mem_create();
  QREQUIRE(mem.has_value());
  const auto va = fx.map(*mem);
  QREQUIRE(va.has_value());
  QREQUIRE(fx.protect(*va, PageProt::ReadOnly));
  QREQUIRE(fx.unmap(*va));
  QREQUIRE(fx.close(*mem));
  QEXPECT(fx.free_count() == free_before);
  QEXPECT(fx.draining() == 0u);
}

QTEST_MAIN("vertical_slice")

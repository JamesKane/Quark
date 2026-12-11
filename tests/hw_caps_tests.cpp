// SPDX-License-Identifier: BSD-2-Clause
#include "qtest.hpp"

#include <cstdio>
#include <vector>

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
constexpr u64 kScratchVa2 = 0x0002'0000'1000ull;
constexpr u64 kDeadlinePoll = 0ull;

void install_scratch_pages(SimHw& hw, SlotIdx<DomainTag> dom) {
  (void)hw.map_direct(dom, Va{kScratchVa}, PhysFrame{PhysAddr{0x7000'0000ull + dom.raw() * 0x4000ull}},
               PageProt::ReadWrite, CoherenceClass::Cached);
  (void)hw.map_direct(dom, Va{kScratchVa2}, PhysFrame{PhysAddr{0x7000'1000ull + dom.raw() * 0x4000ull}},
               PageProt::ReadWrite, CoherenceClass::Cached);
}

struct CallResult {
  Exit exit;
  Completion comp;
};

Optional<CallResult> invoke_syscall(
    Kernel& k, SimHw& hw, u32 num, Array<u64, 6> args, CpuId cpu = CpuId::boot()) {
  auto cur = k.current_thread(cpu);
  if (!cur.has_value()) return nullopt;
  const Exit ex = sim_entry(k, hw, cpu, EntrySyscall{num, args});
  auto inv = k.check_invariants();
  if (!inv.has_value()) {
    std::fprintf(stderr, "  invariant failed after sc 0x%x: %s\n",
                 num, invariant_error_name(inv.error()));
    return nullopt;
  }
  if (auto bad = hw_disagreement(k, hw)) {
    std::fprintf(stderr, "  invariant failed after sc 0x%x: hardware disagrees (%u)\n", num, unsigned(*bad));
    return nullopt;
  }
  auto comp = k.last_completion(*cur);
  if (!comp.has_value()) return nullopt;
  return CallResult{ex, *comp};
}

LeaseSpecWire make_child_lease_spec(u64 mmio_base = 0x1000'0000ull, u16 rid_lo = 0x0100u, u16 rid_hi = 0x010Fu) {
  LeaseSpecWire sw{};
  sw.mmio_base[0] = mmio_base;
  sw.mmio_len[0] = 0x0001'0000ull;  // 16 pages
  sw.rid_lo = rid_lo;
  sw.rid_hi = rid_hi;
  sw.bus_lo = 1u;
  sw.bus_hi = 2u;
  sw.msi_budget = 8u;
  sw.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasBus |
             LeaseSpecWire::kFlagHasPort0 | LeaseSpecWire::kFlagHasWire;
  sw.object_quota = 32u;
  sw.port0_lo = 0x03F8u;
  sw.port0_hi = 0x03FFu;
  sw.wire_lo = 16u;
  sw.wire_hi = 31u;
  return sw;
}

Optional<u64> grant_full_holder(Kernel& k, SimHw& hw, u64 mgr_lease_h) {
  const u16 mask = (LeaseRights::all().without(LeaseRight::Manage)).bits;
  auto lg = invoke_syscall(k, hw, syscall::kLeaseGrant, {mgr_lease_h, mask, 0, 0, 0, 0});
  if (!lg || lg->comp.status != Status::Ok) return nullopt;
  return lg->comp.r0;
}

// Close one handle through CAP_CLOSE (a loan closed this way, without a detach, fails closed).
bool close_handle(Kernel& k, SimHw& hw, u64 h) {
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  Array<u8, CloseItem::kSize> cl{};
  write_u64_le(Span<u8>(cl), 0x08, h);
  if (!hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), cl).has_value()) return false;
  auto r = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  return r.has_value() && r->comp.status == Status::Ok && r->comp.r0 == 1u;
}

}  // namespace

// ---------------------------------------------------------------------------
// 1. LeaseMint, LeaseGrant, LeaseEnd/Release/Done, LeaseQuery, Policy & WaitSet
// ---------------------------------------------------------------------------
QTEST(lease_lifecycle_and_queries) {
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
  const auto scratch2_ptr = UserPtr::from_raw(kScratchVa2).value();

  // Mint child lease from the boot lease's hold handle
  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  const u64 child_lease = lm->comp.r0;

  // Query all 8 LeaseQuery kinds
  auto q_lc = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 0u, 0, 0, 0, 0});
  QREQUIRE(q_lc.has_value() && q_lc->comp.status == Status::Ok);
  QEXPECT(q_lc->comp.r0 == 1u && q_lc->comp.r1 == 0u && q_lc->comp.r2 == 0u);  // Minted

  auto q_mmio = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 1u, 0u, 0, 0, 0});
  QREQUIRE(q_mmio.has_value() && q_mmio->comp.status == Status::Ok);
  QEXPECT(q_mmio->comp.r0 == 0x1000'0000ull && q_mmio->comp.r1 == 0x10000ull);

  auto q_rid = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 2u, 0, 0, 0, 0});
  QREQUIRE(q_rid.has_value() && q_rid->comp.status == Status::Ok);
  QEXPECT(q_rid->comp.r0 == 0x0100u && q_rid->comp.r1 == 0x010Fu);

  auto q_bus = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 3u, 0, 0, 0, 0});
  QREQUIRE(q_bus.has_value() && q_bus->comp.status == Status::Ok);
  QEXPECT(q_bus->comp.r0 == 1u && q_bus->comp.r1 == 2u);

  auto q_msi = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 4u, 0, 0, 0, 0});
  QREQUIRE(q_msi.has_value() && q_msi->comp.status == Status::Ok);
  QEXPECT(q_msi->comp.r0 == 8u && q_msi->comp.r1 == 0u);  // Swift: remaining only

  auto q_hc = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 5u, 0, 0, 0, 0});
  QREQUIRE(q_hc.has_value() && q_hc->comp.status == Status::Ok);
  QEXPECT(q_hc->comp.r0 == 0u && q_hc->comp.r1 == 1u && q_hc->comp.r2 == 0u);  // manager-only handle!

  auto q_port = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 6u, 0u, 0, 0, 0});
  QREQUIRE(q_port.has_value() && q_port->comp.status == Status::Ok);
  QEXPECT(q_port->comp.r0 == 0x03F8u && q_port->comp.r1 == 0x03FFu);

  auto q_wire = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 7u, 0, 0, 0, 0});
  QREQUIRE(q_wire.has_value() && q_wire->comp.status == Status::Ok);
  QEXPECT(q_wire->comp.r0 == 16u && q_wire->comp.r1 == 31u);

  // A manager handle cannot mint (Swift: the minted handle is copy|manage|watch)
  LeaseSpecWire bad_sw = sw;
  bad_sw.rid_hi = 0x0200u;  // exceeds child_lease's 0x010F
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, bad_sw.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseMint, {child_lease, kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::NoRights);

  // LeaseGrant: copy|hold|watch plus the grantable rights asked for, once
  const u16 holder_mask = (LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::Watch) |
                           LeaseRights(LeaseRight::MintChild)).bits;
  auto lg = invoke_syscall(k, hw, syscall::kLeaseGrant, {child_lease, holder_mask, 0, 0, 0, 0});
  QREQUIRE(lg.has_value() && lg->comp.status == Status::Ok);
  const u64 holder_h = lg->comp.r0;
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseGrant, {child_lease, holder_mask, 0, 0, 0, 0})
              ->comp.status == Status::LeaseEnding);
  // An uncontained sub-lease fails with INVALID (Swift)
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, bad_sw.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseMint, {holder_h, kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::Invalid);

  // Watch child_lease on a WaitSet for quiescing + clear events
  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  const u64 ws_h = ws->comp.r0;

  WatchItem wi{};
  wi.source = holder_h;
  wi.key = 0x777u;
  wi.mask = (EventBits::lease_quiescing() | EventBits::lease_clear()).raw;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, wi.to_bytes()).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws_h, kScratchVa, 1u, 0, 0, 0})
               ->comp.status == Status::Ok);

  // LeaseDone while held answers LEASE_ENDING (Swift)
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseDone, {child_lease, 0, 0, 0, 0, 0})
              ->comp.status == Status::LeaseEnding);

  // LeaseEnd with grace deadline -> Ending + WaitSet receives lease_quiescing
  hw.now_ns = 1000u;
  QREQUIRE(invoke_syscall(k, hw, syscall::kLeaseEnd, {child_lease, 5000u, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  auto w1 = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws_h, kScratchVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(w1.has_value() && w1->comp.status == Status::Ok && w1->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> ev_buf{};
  QREQUIRE(hw.read_user(root_dom, scratch2_ptr, ev_buf).has_value());
  const EventRecord ev1 = EventRecord::from_bytes(ev_buf);
  QEXPECT(ev1.key == 0x777u);
  QEXPECT((ev1.bits & EventBits::lease_quiescing().raw) != 0u);

  // LeaseRelease by holder -> Ended + WaitSet receives lease_clear, then LeaseDone succeeds!
  QREQUIRE(invoke_syscall(k, hw, syscall::kLeaseRelease, {holder_h, 0, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  auto w2 = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws_h, kScratchVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(w2.has_value() && w2->comp.status == Status::Ok && w2->comp.r0 == 1u);
  QREQUIRE(hw.read_user(root_dom, scratch2_ptr, ev_buf).has_value());
  QEXPECT((EventRecord::from_bytes(ev_buf).bits & EventBits::lease_clear().raw) != 0u);

  // LEASE_RELEASE ends it with the kernel's ack: already Ended, so DONE has nothing to finish.
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseDone, {child_lease, 0, 0, 0, 0, 0})
              ->comp.status == Status::LeaseEnding);
  auto q_done = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_lease, 0u, 0, 0, 0, 0});
  QEXPECT(q_done->comp.r0 == 6u && q_done->comp.r1 == 0u && q_done->comp.r2 == 0u);  // Ended
}

// ---------------------------------------------------------------------------
// Tracing: LEASE.PHASE records every transition of the lease state machine, in order
// ---------------------------------------------------------------------------
QTEST(trace_records_each_lease_phase_in_a_contiguous_chain) {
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

  auto tr = invoke_syscall(k, hw, syscall::kTraceOpen, {h.self_domain.raw(), 1u, 1u << 7, 0, 0, 0});
  QREQUIRE(tr.has_value() && tr->comp.status == Status::Ok);
  const u64 trace_h = tr->comp.r0;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTraceCtl, {trace_h, 0u, 0u, 0, 0, 0})->comp.status == Status::Ok);

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  const u64 lease_h = lm->comp.r0;
  auto hold = grant_full_holder(k, hw, lease_h);  // Minted -> Held
  QREQUIRE(hold.has_value());
  hw.now_ns = 1000u;
  QREQUIRE(invoke_syscall(k, hw, syscall::kLeaseEnd, {lease_h, 5000u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kLeaseRelease, {*hold, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  hw.now_ns = 10'000u;
  (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(k.check_invariants().has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kTraceCtl, {trace_h, 1u, 0u, 0, 0, 0})->comp.status == Status::Ok);

  auto rd = invoke_syscall(k, hw, syscall::kTraceRead, {trace_h, kScratchVa2, 16u, 0, 0, 0});
  QREQUIRE(rd.has_value() && rd->comp.status == Status::Ok && rd->comp.r0 >= 3u);
  Array<u8, 16 * kTraceRecordSize> raw{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kScratchVa2).value(),
                        Span<u8>(raw.data(), rd->comp.r0 * kTraceRecordSize)).has_value());
  u64 prev_to = 0;
  u64 lease_id = 0;
  usize phases = 0;
  for (u64 i = 0; i < rd->comp.r0; ++i) {
    const Span<u8> rec(raw.data() + i * kTraceRecordSize, kTraceRecordSize);
    QEXPECT(read_u32_le(rec, 0x08) == static_cast<u32>(i));
    QEXPECT(static_cast<u16>(rec[0x0C] | (rec[0x0D] << 8)) == trace_event::kLeasePhase);
    const u64 from = read_u64_le(rec, 0x20), to = read_u64_le(rec, 0x28);
    if (phases == 0) {
      lease_id = read_u64_le(rec, 0x18);
      QEXPECT(from == static_cast<u64>(LeaseState::Minted) && to == static_cast<u64>(LeaseState::Held));
    } else {
      QEXPECT(from == prev_to);  // each transition starts where the last one ended
      QEXPECT(read_u64_le(rec, 0x18) == lease_id && read_u64_le(rec, 0x10) == lease_id);
    }
    prev_to = to;
    ++phases;
  }
  QEXPECT(prev_to == static_cast<u64>(LeaseState::Ended));
  QEXPECT(phases >= 3u);
}

// ---------------------------------------------------------------------------
// Tracing: IRQ.LINE is recorded when a line fires, not when it fires again while pending
// ---------------------------------------------------------------------------
QTEST(trace_records_a_line_interrupt_once_until_it_is_acked) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto wire = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 2u, 20u, 1u, 0, 0});
  QREQUIRE(wire.has_value() && wire->comp.status == Status::Ok);
  auto tr = invoke_syscall(k, hw, syscall::kTraceOpen, {h.self_domain.raw(), 1u, 1u << 4, 0, 0, 0});
  QREQUIRE(tr.has_value() && tr->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kTraceCtl, {tr->comp.r0, 0u, 0u, 0, 0, 0})->comp.status == Status::Ok);

  const auto line1 = *SlotIdx<LineTag>::from_raw(0u);  // the only line minted
  const u64 line_oid = k.arenas().lines.gen_id(line1)->object_id();
  (void)sim_entry(k, hw, CpuId::boot(), EntryLine{line1});
  (void)sim_entry(k, hw, CpuId::boot(), EntryLine{line1});  // already pending: not a new event
  QREQUIRE(k.check_invariants().has_value());
  auto rd = invoke_syscall(k, hw, syscall::kTraceRead, {tr->comp.r0, kScratchVa2, 8u, 0, 0, 0});
  QREQUIRE(rd.has_value() && rd->comp.status == Status::Ok);
  QEXPECT(rd->comp.r0 == 1u);
  Array<u8, kTraceRecordSize> rec{};
  QREQUIRE(hw.read_user(root_dom, UserPtr::from_raw(kScratchVa2).value(), Span<u8>(rec)).has_value());
  QEXPECT(static_cast<u16>(rec[0x0C] | (rec[0x0D] << 8)) == trace_event::kIrqLine);
  QEXPECT(read_u64_le(Span<u8>(rec), 0x10) == line_oid && read_u64_le(Span<u8>(rec), 0x18) == line_oid);
}

// ---------------------------------------------------------------------------
// Tracing: a sever that stalls on a failed TLB flush, and a stream quarantined by a failed IO sync
// ---------------------------------------------------------------------------
namespace {
struct TracedLease {
  HostKernelBacking backing{};
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  Optional<Kernel> k{};
  BootHandles h{};
  u64 lease_mgr{0}, holder{0}, trace_h{0};
  SlotIdx<DomainTag> root_dom = SlotIdx<DomainTag>::from_raw(0).value();

  bool setup(u16 classes, bool mint = true) {
    auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    if (!booted.has_value()) return false;
    k = move(booted->kernel);
    h = booted->handles;
    install_scratch_pages(hw, root_dom);
    if (mint) {
      LeaseSpecWire sw = make_child_lease_spec();
      if (!hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes()).has_value()) return false;
      auto lm = invoke_syscall(*k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
      if (!lm || lm->comp.status != Status::Ok) return false;
      lease_mgr = lm->comp.r0;
      auto hold = grant_full_holder(*k, hw, lease_mgr);
      if (!hold) return false;
      holder = *hold;
    }
    auto tr = invoke_syscall(*k, hw, syscall::kTraceOpen, {h.self_domain.raw(), 1u, classes, 0, 0, 0});
    if (!tr || tr->comp.status != Status::Ok) return false;
    trace_h = tr->comp.r0;
    auto st = invoke_syscall(*k, hw, syscall::kTraceCtl, {trace_h, 0u, 0u, 0, 0, 0});
    return st && st->comp.status == Status::Ok;
  }
  // Drains the session; returns the events (low 16 bits of each record's event field).
  std::vector<u16> drain(std::vector<u64>* a0s = nullptr) {
    std::vector<u16> out;
    auto rd = invoke_syscall(*k, hw, syscall::kTraceRead, {trace_h, kScratchVa2, 32u, 0, 0, 0});
    if (!rd || rd->comp.status != Status::Ok) return out;
    Array<u8, 32 * kTraceRecordSize> raw{};
    (void)hw.read_user(root_dom, UserPtr::from_raw(kScratchVa2).value(),
                       Span<u8>(raw.data(), rd->comp.r0 * kTraceRecordSize));
    for (u64 i = 0; i < rd->comp.r0; ++i) {
      const Span<u8> rec(raw.data() + i * kTraceRecordSize, kTraceRecordSize);
      out.push_back(static_cast<u16>(rec[0x0C] | (rec[0x0D] << 8)));
      if (a0s) a0s->push_back(read_u64_le(rec, 0x18));
    }
    return out;
  }
};
}  // namespace

QTEST(trace_records_flush_failed_when_a_sever_stalls_on_the_tlb) {
  TracedLease t;
  QREQUIRE(t.setup(1u << 7));
  Kernel& k = *t.k;
  // A mapped window makes the sever flush the TLB.
  auto wm = invoke_syscall(k, t.hw, syscall::kHwMint, {t.holder, 0u, 0x1000'0000ull, 0x4000ull, 0, 0});
  QREQUIRE(wm.has_value() && wm->comp.status == Status::Ok);
  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadWrite);
  mi.backing = wm->comp.r0;
  mi.pages = 2u;
  mi.va_page = 0xFFFF'FFFF'FFFF'FFFFull;
  QREQUIRE(t.hw.write_user(t.root_dom, UserPtr::from_raw(kScratchVa).value(), mi.to_bytes()).has_value());
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kRegionMap, {t.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})
               ->comp.r0 == 1u);
  t.hw.fail_flushes = true;
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kLeaseEnd, {t.lease_mgr, 0u, 0, 0, 0, 0})->comp.status == Status::Ok);
  (void)sim_entry(k, t.hw, CpuId::boot(), EntryTimer{});
  t.hw.fail_flushes = false;
  QREQUIRE(k.check_invariants().has_value());
  const auto lease_oid = k.arenas().leases.gen_id(*SlotIdx<LeaseTag>::from_raw(1u));
  std::vector<u64> a0;
  const auto ev = t.drain(&a0);
  usize failed = 0;
  for (usize i = 0; i < ev.size(); ++i) {
    if (ev[i] == trace_event::kLeaseFlushFailed) { ++failed; QEXPECT(lease_oid && a0[i] == lease_oid->object_id()); }
  }
  QEXPECT(failed == 1u);
}

QTEST(trace_records_quarantine_once_when_an_io_sync_fails) {
  TracedLease t;
  QREQUIRE(t.setup(1u << 7));
  Kernel& k = *t.k;
  auto sm = invoke_syscall(k, t.hw, syscall::kHwMint, {t.holder, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  auto mem = invoke_syscall(k, t.hw, syscall::kMemCreate,
                            {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kDmaAttach,
                          {sm->comp.r0, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
               ->comp.status == Status::Ok);
  t.hw.fail_io_sync = true;
  QREQUIRE(close_handle(k, t.hw, sm->comp.r0));
  QREQUIRE(close_handle(k, t.hw, mem->comp.r0));
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kLeaseEnd, {t.lease_mgr, 0u, 0, 0, 0, 0})->comp.status == Status::Ok);
  (void)sim_entry(k, t.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(k.check_invariants().has_value());
  usize quarantines = 0;
  for (const u16 e : t.drain()) quarantines += e == trace_event::kLeaseQuarantine ? 1u : 0u;
  QEXPECT(quarantines == 1u);
}

// ---------------------------------------------------------------------------
// Tracing: a lease that outlives its owner reports to GLOBAL sessions only, even when the
// owner's slot now holds another domain
// ---------------------------------------------------------------------------
QTEST(trace_lease_events_after_the_owner_is_reaped_do_not_reach_the_slots_new_domain) {
  TracedLease t;
  QREQUIRE(t.setup(1u << 7, false));  // a GLOBAL session over LEASE events; no lease of the root's
  Kernel& k = *t.k;
  auto dc = invoke_syscall(k, t.hw, syscall::kDomainCreate, {8u, 32u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child_h = dc->comp.r0;
  const auto child_idx = SlotIdx<DomainTag>::from_raw(1u).value();
  // Move the boot lease's hold handle into the child, so the child owns what it mints.
  Array<u8, CopyItem::kSize> tr{};
  write_u16_le(Span<u8>(tr), 0x04, LeaseRights::all().bits);
  write_u64_le(Span<u8>(tr), 0x08, t.h.lease_hold.raw());
  QREQUIRE(t.hw.write_user(t.root_dom, UserPtr::from_raw(kScratchVa).value(), tr).has_value());
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kCapTransfer, {child_h, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QREQUIRE(t.hw.read_user(t.root_dom, UserPtr::from_raw(kScratchVa).value(), Span<u8>(tr)).has_value());
  const u64 child_hold = read_u64_le(Span<u8>(tr), 0x10);
  // A priority-70 thread in the child runs at once.
  auto sc = invoke_syscall(k, t.hw, syscall::kSchedCreate, {t.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kSchedConfigure, {sc->comp.r0, 0u, 70u, 0, 0, 0})->comp.status == Status::Ok);
  const u64 pc = t.cfg.user.base.raw + 0x20000u, sp = t.cfg.user.base.raw + 0x30000u;
  auto th = invoke_syscall(k, t.hw, syscall::kThreadCreate, {child_h, pc, sp, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kThreadStart, {th->comp.r0, sc->comp.r0, 0u, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(k.current_thread(CpuId::boot()) != Optional<GenId<ThreadTag>>{t.h.root_thread});
  install_scratch_pages(t.hw, child_idx);
  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(t.hw.write_user(child_idx, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, t.hw, syscall::kLeaseMint, {child_hold, kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  // The child streams memory to a device; a pending IO sync will stall the sever of its lease.
  auto holder = grant_full_holder(k, t.hw, lm->comp.r0);
  QREQUIRE(holder.has_value());
  auto sm = invoke_syscall(k, t.hw, syscall::kHwMint, {*holder, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  auto mem = invoke_syscall(k, t.hw, syscall::kMemCreate,
                            {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kDmaAttach,
                          {sm->comp.r0, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
               ->comp.status == Status::Ok);
  t.hw.pending_io_sync = true;
  t.hw.now_ns = 1000u;
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kLeaseEnd, {lm->comp.r0, 0u, 0, 0, 0, 0})->comp.status == Status::Ok);
  (void)sim_entry(k, t.hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0, 0, 0, 0, 0, 0}});
  QREQUIRE(k.current_thread(CpuId::boot()) == Optional<GenId<ThreadTag>>{t.h.root_thread});
  (void)invoke_syscall(k, t.hw, syscall::kDomainKill, {child_h, 0, 0, 0, 0, 0});  // may already be dying: its last thread exited
  for (int i = 0; i < 32; ++i) (void)invoke_syscall(k, t.hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0});
  QREQUIRE(!k.arenas().domains.get_idx(child_idx));  // reaped, with the lease still ending
  {  // the pending IO sync keeps the sever stalled although its owner is gone
    const auto* l0 = k.arenas().leases.get_idx(*SlotIdx<LeaseTag>::from_raw(0u));
    QREQUIRE(l0 != nullptr && l0->state == LeaseState::Severing);
  }
  (void)t.drain();  // what was recorded so far
  // A new domain takes the slot; a SUBTREE session watches it.
  auto dc2 = invoke_syscall(k, t.hw, syscall::kDomainCreate, {8u, 32u, 0u, 0, 0, 0});
  QREQUIRE(dc2.has_value() && dc2->comp.status == Status::Ok);
  QREQUIRE(k.arenas().domains.get_idx(child_idx) != nullptr);
  auto sub = invoke_syscall(k, t.hw, syscall::kTraceOpen, {dc2->comp.r0, 0u, 1u << 7, 0, 0, 0});
  QREQUIRE(sub.has_value() && sub->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, t.hw, syscall::kTraceCtl, {sub->comp.r0, 0u, 0u, 0, 0, 0})->comp.status == Status::Ok);
  t.hw.pending_io_sync = false;  // the sync completes: the sever finishes
  t.hw.now_ns = 20'000u;
  (void)sim_entry(k, t.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(k.check_invariants().has_value());
  usize global_phases = 0;
  for (const u16 e : t.drain()) global_phases += e == trace_event::kLeasePhase ? 1u : 0u;
  QEXPECT(global_phases >= 1u);  // the GLOBAL session saw the lease finish
  auto rd = invoke_syscall(k, t.hw, syscall::kTraceRead, {sub->comp.r0, kScratchVa2, 8u, 0, 0, 0});
  QREQUIRE(rd.has_value() && rd->comp.status == Status::Ok);
  QEXPECT(rd->comp.r0 == 0u);  // the unrelated domain in the reused slot saw nothing
}

// ---------------------------------------------------------------------------
// 2. PartMint, PartClaim, and PartRevoke
// ---------------------------------------------------------------------------
QTEST(part_mint_claim_and_revoke) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  const u64 lease_h = lm->comp.r0;
  auto hold = grant_full_holder(k, hw, lease_h);
  QREQUIRE(hold.has_value());

  // PartMint for rid 0x0102, bars=0x3, msi_lines=4 (requires holder handle)
  auto pm = invoke_syscall(k, hw, syscall::kPartMint, {*hold, 0x0102u, 0x3u, 4u, 0, 0});
  QREQUIRE(pm.has_value() && pm->comp.status == Status::Ok);
  const u64 part_h = pm->comp.r0;

  QEXPECT(pm->comp.r1 == 0x0102u);  // r1 = rid (Swift)

  // PartClaim (Swift): a held child lease for the RID, the part handle consumed, function Decode
  auto pc = invoke_syscall(k, hw, syscall::kPartClaim, {part_h, 0, 0, 0, 0, 0});
  QREQUIRE(pc.has_value() && pc->comp.status == Status::Ok);
  const u64 child_h = pc->comp.r0;
  QEXPECT(pc->comp.r1 == 0u && pc->comp.r2 == 0u);
  QEXPECT(hw.bus_master_enabled[0x0102u] == false);
  auto q0 = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_h, 0, 0, 0, 0, 0});
  QEXPECT(q0.has_value() && q0->comp.r0 == 2u);  // Held
  auto q4 = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_h, 4u, 0, 0, 0, 0});
  QEXPECT(q4.has_value() && q4->comp.r0 == 4u);  // the part's MSI lines as budget
  auto q5 = invoke_syscall(k, hw, syscall::kLeaseQuery, {child_h, 5u, 0, 0, 0, 0});
  QEXPECT(q5.has_value() && q5->comp.r0 == 1u && q5->comp.r1 == 0u);  // one holder, no manager

  // The part handle is gone
  QEXPECT(invoke_syscall(k, hw, syscall::kPartClaim, {part_h, 0, 0, 0, 0, 0})
              ->comp.status == Status::Revoked);

  // PartRevoke ends the claimed child (kernel's ack), turning the function off
  auto pr = invoke_syscall(k, hw, syscall::kPartRevoke, {*hold, 0x0102u, 0, 0, 0, 0});
  QREQUIRE(pr.has_value() && pr->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseQuery, {child_h, 0, 0, 0, 0, 0})->comp.r0 == 6u);
  QEXPECT(hw.bus_master_enabled[0x0102u] == false);
  // A manager handle lacks MintPart; a RID with no part is INVALID
  QEXPECT(invoke_syscall(k, hw, syscall::kPartRevoke, {lease_h, 0x0102u, 0, 0, 0, 0})->comp.status ==
          Status::NoRights);
  QEXPECT(invoke_syscall(k, hw, syscall::kPartRevoke, {*hold, 0x0105u, 0, 0, 0, 0})->comp.status ==
          Status::Invalid);
}

// ---------------------------------------------------------------------------
// 3. HwMintWindow + RegionMap device MMIO + Config/Port Traps + TrapQuery
// ---------------------------------------------------------------------------
QTEST(hw_window_mmio_and_traps) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  const u64 lease_h = *hold;

  // HwMintWindow (kind=0, base=0x1000_0000, len=0x4000)
  auto wm = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 0u, 0x1000'0000ull, 0x4000ull, 0, 0});
  QREQUIRE(wm.has_value() && wm->comp.status == Status::Ok);
  const u64 win_h = wm->comp.r0;

  // RegionMap with WindowCap (ReadWrite succeeds; ReadExec rejected with WxViolation!)
  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadExec);
  mi.backing = win_h;
  mi.pages = 2u;
  mi.va_page = 0xFFFF'FFFF'FFFF'FFFFull;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi.to_bytes()).has_value());
  auto bad_map = invoke_syscall(k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(bad_map.has_value() && bad_map->comp.r0 == 0u);

  mi.prot = static_cast<u8>(PageProt::ReadWrite);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi.to_bytes()).has_value());
  auto ok_map = invoke_syscall(k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(ok_map.has_value() && ok_map->comp.status == Status::Ok && ok_map->comp.r0 == 1u);

  // A window handle without the map right `prot` needs is not a window for REGION_MAP: the
  // item fails KIND_MISMATCH (Swift falls back to the Memory path). ReadExec with the right
  // map right fails WX_VIOLATION (above): the rights check comes first.
  {
    const u16 ro_only = WindowRights(WindowRight::MapRo).bits;
    Array<u8, CopyItem::kSize> ci{};
    write_u16_le(Span<u8>(ci), 0x04, ro_only);
    write_u64_le(Span<u8>(ci), 0x08, win_h);
    QREQUIRE(hw.write_user(root_dom, scratch_ptr, Span<const u8>(ci)).has_value());
    auto cp = invoke_syscall(k, hw, syscall::kCapCopy, {HandleId::self_handle().raw(), kScratchVa, 1u, 0, 0, 0});
    QREQUIRE(cp.has_value() && cp->comp.r0 == 1u);
    QREQUIRE(hw.read_user(root_dom, scratch_ptr, Span<u8>(ci)).has_value());
    MapItem rw{};
    rw.prot = static_cast<u8>(PageProt::ReadWrite);
    rw.backing = read_u64_le(Span<u8>(ci), 0x10);
    rw.pages = 1u;
    rw.va_page = 0xFFFF'FFFF'FFFF'FFFFull;
    QREQUIRE(hw.write_user(root_dom, scratch_ptr, rw.to_bytes()).has_value());
    auto km = invoke_syscall(k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
    QREQUIRE(km.has_value() && km->comp.r0 == 0u);
    Array<u8, MapItem::kSize> kb{};
    QREQUIRE(hw.read_user(root_dom, scratch_ptr, Span<u8>(kb)).has_value());
    QEXPECT(read_u32_le(Span<u8>(kb), 0) == static_cast<u32>(Status::KindMismatch));
    // Restore the window map item at the scratch page for the ADDR_WAKE checks below.
    mi.prot = static_cast<u8>(PageProt::ReadWrite);
    QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi.to_bytes()).has_value());
    auto again = invoke_syscall(k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
    QREQUIRE(again.has_value() && again->comp.r0 == 1u);
  }

  // A device (Window) mapping never holds a futex word: ADDR_WAKE is INVALID for both the
  // private and the shared scope (Swift `AddrOps.swift:22-23`).
  Array<u8, MapItem::kSize> mout{};
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, Span<u8>(mout)).has_value());
  const u64 win_va = read_u64_le(Span<u8>(mout), 0x20);
  QREQUIRE(win_va != 0u);
  QEXPECT(invoke_syscall(k, hw, syscall::kAddrWake, {0u, win_va, 0u, 0, 0, 0})->comp.status ==
          Status::Invalid);
  QEXPECT(invoke_syscall(k, hw, syscall::kAddrWake, {1u, win_va, 0u, 0, 0, 0})->comp.status ==
          Status::Invalid);

  // HwMintConfigTrap (kind=4) & TrapQuery & HwOpTrapRead/Write
  auto ct = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 4u, 0, 0, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  const u64 ctrap_h = ct->comp.r0;

  auto tq = invoke_syscall(k, hw, syscall::kTrapQuery, {ctrap_h, 0, 0, 0, 0, 0});
  QREQUIRE(tq.has_value() && tq->comp.status == Status::Ok);
  QEXPECT(tq->comp.r0 == 0u && tq->comp.r1 == 1u && tq->comp.r2 == 2u);  // the lease's bus range

  // HwOpTrapRead (op=2, rid=0x0102, off=0, width=4)
  auto cr = invoke_syscall(k, hw, syscall::kHwOp, {ctrap_h, 2u, 0x0102u, 0u, 4u, 0});
  QREQUIRE(cr.has_value() && cr->comp.status == Status::Ok);
  QEXPECT(cr->comp.r0 == 0x8086'1234u);
  // A RID on a bus outside the trap's bus range fails with Invalid (Swift)
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {ctrap_h, 2u, 0x0300u, 0u, 4u, 0})
              ->comp.status == Status::Invalid);
  // C++ deviation: an access past the function's 4 KiB config space is refused too
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {ctrap_h, 2u, 0x0102u, 0x0FFEu, 4u, 0})
              ->comp.status == Status::Invalid);

  // HwMintPortTrap (kind=5, range_index=0) & HwOpTrapRead/Write (op=2 read, op=3 write)
  auto pt = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 5u, 0u, 0, 0, 0});
  QREQUIRE(pt.has_value() && pt->comp.status == Status::Ok);
  const u64 ptrap_h = pt->comp.r0;
  auto pr = invoke_syscall(k, hw, syscall::kHwOp, {ptrap_h, 2u, 0u, 0x03F8u, 1u, 0});
  QREQUIRE(pr.has_value() && pr->comp.status == Status::Ok && pr->comp.r0 == 0x03F8u);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {ptrap_h, 3u, 0u, 0x03F8u, 1u, 0x41u})
              ->comp.status == Status::Ok);
}

// ---------------------------------------------------------------------------
// 4. HwMintStream, DmaAttach/Detach, EntryIoFault Quarantine & Release
// ---------------------------------------------------------------------------
QTEST(dma_attach_detach_and_io_fault_quarantine) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  const u64 lease_h = *hold;

  // HwMintStream (kind=3, rid=0x0104)
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  const u64 stream_h = sm->comp.r0;

  // Create DMA memory (2 pages, RW) and attach to stream at IOVA page 0x10
  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {2u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  const u64 mem_h = mem->comp.r0;

  auto att = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem_h, 0u, 0x10u, 2u, static_cast<u64>(DeviceAccess::ReadWrite)});
  QREQUIRE(att.has_value() && att->comp.status == Status::Ok);
  const u64 loan_h = att->comp.r0;
  QEXPECT(hw.iommu_maps[0u].size() == 2u);

  // Watch stream on WaitSet for stream_fault
  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  WatchItem wi{};
  wi.source = stream_h;
  wi.key = 0x555u;
  wi.mask = EventBits::stream_fault().raw;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, wi.to_bytes()).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0})
               ->comp.status == Status::Ok);

  // An IOMMU fault is recorded and signalled; it does not quarantine the stream (Swift).
  hw.io_faults.push_back(IoFault{
      *SlotIdx<DeviceCtxTag>::from_raw(0u), Iova{0xDEAD'0000ull}, Direction::Write, 0x13u});
  (void)sim_entry(k, hw, CpuId::boot(), EntryIoFault{});
  QREQUIRE(k.check_invariants().has_value());

  auto sq0 = invoke_syscall(k, hw, syscall::kStreamQuery, {stream_h, 0u, 0, 0, 0, 0});
  QREQUIRE(sq0.has_value() && sq0->comp.status == Status::Ok);
  QEXPECT(sq0->comp.r0 == 1u && sq0->comp.r1 == 0xDEAD'0000ull && sq0->comp.r2 == (1u | (u64{1} << 32)));

  auto sq1 = invoke_syscall(k, hw, syscall::kStreamQuery, {stream_h, 1u, 0, 0, 0, 0});
  QEXPECT(sq1->comp.r0 == 0x13u && sq1->comp.r1 == 0u);
  QEXPECT(invoke_syscall(k, hw, syscall::kStreamQuery, {stream_h, 2u, 0, 0, 0, 0})->comp.status == Status::Ok);

  auto wv = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws->comp.r0, kScratchVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(wv.has_value() && wv->comp.status == Status::Ok && wv->comp.r0 == 1u);

  // Closing the loan without a detach unmaps it and quarantines the stream: a new attach fails
  // with QUARANTINED until HW_OP(ReleaseQuarantine) frees the loan.
  QREQUIRE(close_handle(k, hw, loan_h));
  QEXPECT(hw.iommu_maps[0u].empty());
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(invoke_syscall(k, hw, syscall::kDmaAttach,
                         {stream_h, mem_h, 0u, 0x20u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
              ->comp.status == Status::Quarantined);
  QREQUIRE(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(invoke_syscall(k, hw, syscall::kDmaAttach,
                         {stream_h, mem_h, 0u, 0x20u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
              ->comp.status == Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 5. HwMintMsi / HwMintWire, EntryLine, WaitSet delivery, and LineAck
// ---------------------------------------------------------------------------
QTEST(interrupt_lines_entry_line_and_ack) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  const u64 lease_h = *hold;

  // Mint MSI line (kind=1, index=0) and Level-triggered Wire line (kind=2, wire=20, trigger=1)
  auto msi = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 1u, 0u, 0, 0, 0});
  QREQUIRE(msi.has_value() && msi->comp.status == Status::Ok);
  QEXPECT(msi->comp.r1 == 0u && msi->comp.r2 == 0u);  // Swift returns no MSI message

  auto wire = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 2u, 20u, 1u, 0, 0});
  QREQUIRE(wire.has_value() && wire->comp.status == Status::Ok);
  const u64 wire_h = wire->comp.r0;

  // Watch wire_h in WaitSet
  auto ws = invoke_syscall(k, hw, syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  WatchItem wi{};
  wi.source = wire_h;
  wi.key = 0x999u;
  wi.mask = EventBits::line().raw;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, wi.to_bytes()).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0})
               ->comp.status == Status::Ok);

  // Inject EntryLine for slot 1 (wire line) -> masks level line & wakes WaitSet!
  (void)sim_entry(k, hw, CpuId::boot(), EntryLine{*SlotIdx<LineTag>::from_raw(1u)});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(k.arenas().lines.get_idx(*SlotIdx<LineTag>::from_raw(1u))->masked == true);

  auto wv = invoke_syscall(k, hw, syscall::kWaitSetWait, {ws->comp.r0, kScratchVa2, 4u, kDeadlinePoll, 0, 0});
  QREQUIRE(wv.has_value() && wv->comp.status == Status::Ok && wv->comp.r0 == 1u);

  // LineAck clears pending and unmasks level line!
  Array<u8, AckItem::kSize> abuf{};
  write_u64_le(Span<u8>(abuf), 0x08, wire_h);
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, abuf).has_value());
  auto ack = invoke_syscall(k, hw, syscall::kLineAck, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(ack.has_value() && ack->comp.status == Status::Ok && ack->comp.r0 == 1u);
  QEXPECT(k.arenas().lines.get_idx(*SlotIdx<LineTag>::from_raw(1u))->masked == false);
  QEXPECT(k.arenas().lines.get_idx(*SlotIdx<LineTag>::from_raw(1u))->pending == false);

  // Swift (`leaseTreeContainmentAndOrderedSever`): a line that fires twice before its ack stays
  // pending and the ack reports again = 1 at +4; the next ack re-arms it and reports 0.
  const auto line1 = *SlotIdx<LineTag>::from_raw(1u);
  (void)sim_entry(k, hw, CpuId::boot(), EntryLine{line1});
  (void)sim_entry(k, hw, CpuId::boot(), EntryLine{line1});
  auto ack_again = [&]() -> u32 {
    Array<u8, AckItem::kSize> b{};
    write_u64_le(Span<u8>(b), 0x08, wire_h);
    if (!hw.write_user(root_dom, scratch_ptr, b).has_value()) return 0xFFu;
    auto a = invoke_syscall(k, hw, syscall::kLineAck, {kScratchVa, 1u, 0, 0, 0, 0});
    if (!a || a->comp.r0 != 1u) return 0xFEu;
    Array<u8, AckItem::kSize> o{};
    if (!hw.read_user(root_dom, scratch_ptr, o).has_value()) return 0xFDu;
    return read_u32_le(Span<const u8>(o), 0x04);
  };
  QEXPECT(ack_again() == 1u);
  QEXPECT(k.arenas().lines.get_idx(line1)->pending == true);
  QEXPECT(ack_again() == 0u);
  QEXPECT(k.arenas().lines.get_idx(line1)->pending == false);
  QEXPECT(k.arenas().lines.get_idx(line1)->masked == false);

  // Stream mint returns (handle, iovaBits, granule) and turns on bus mastering (Swift).
  auto st = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 3u, 0x0100u, 0, 0, 0});
  QREQUIRE(st.has_value() && st->comp.status == Status::Ok);
  QEXPECT(st->comp.r1 == 48u && st->comp.r2 == 4096u);
  QEXPECT(hw.bus_master_enabled[0x0100u] == true);
  // A port trap mint returns r1 = 1 (Swift).
  auto pt = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 5u, 0u, 0, 0, 0});
  QREQUIRE(pt.has_value() && pt->comp.status == Status::Ok);
  QEXPECT(pt->comp.r1 == 1u);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 6. Hardware invariants (LeaseMalformed / DmaLoanMismatch) & LeaseEnd cleanup
// ---------------------------------------------------------------------------
QTEST(hw_invariants_and_lease_teardown) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  const u64 lease_h = lm->comp.r0;
  auto hold = grant_full_holder(k, hw, lease_h);
  QREQUIRE(hold.has_value());

  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0105u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaAttach,
                          {sm->comp.r0, mem->comp.r0, 0u, 0x30u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
               ->comp.status == Status::Ok);

  // Verify deliberate corruption catches LeaseMalformed and DmaLoanMismatch
  auto& arenas = const_cast<KernelArenas&>(k.arenas());
  auto* lr = arenas.leases.get_idx_mut(*SlotIdx<LeaseTag>::from_raw(1u));
  QREQUIRE(lr != nullptr);
  lr->children = 99u;
  auto inv_lm = k.check_invariants();
  QREQUIRE(!inv_lm.has_value() && inv_lm.error() == InvariantError::LeaseMalformed);
  lr->children = 0u;
  QREQUIRE(k.check_invariants().has_value());

  auto* sr = arenas.streams.get_idx_mut(*SlotIdx<StreamTag>::from_raw(0u));
  QREQUIRE(sr != nullptr);
  sr->dma_loans = 42u;
  auto inv_dl = k.check_invariants();
  QREQUIRE(!inv_dl.has_value() && inv_dl.error() == InvariantError::DmaLoanMismatch);
  sr->dma_loans = 1u;
  QREQUIRE(k.check_invariants().has_value());

  // Ending lease with 0 grace immediately tears down stream + DMA loan!
  QREQUIRE(invoke_syscall(k, hw, syscall::kLeaseEnd, {lease_h, 0u, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  QEXPECT(k.arenas().streams.live_count() == 0u);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(hw.iommu_maps[0u].empty());
}

// ---------------------------------------------------------------------------
// 7. Regression tests for all 6 reproduced hw bugs + pending IO sync + traps + window reap
// ---------------------------------------------------------------------------
QTEST(hw_bugs_regression_and_pending_io_sync) {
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

  auto close_one = [&](u64 hv) -> bool {
    Array<u8, CloseItem::kSize> cl{};
    write_u64_le(Span<u8>(cl), 0x08, hv);
    if (!hw.write_user(root_dom, scratch_ptr, cl).has_value()) return false;
    auto r = invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
    return r.has_value() && r->comp.status == Status::Ok && r->comp.r0 == 1u;
  };

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  const u64 mgr_h = lm->comp.r0;

  // Bug 3: Newly minted child lease handle is manager-only (no Hold/Dma) -> HwMint fails with NoRights!
  QEXPECT(invoke_syscall(k, hw, syscall::kHwMint, {mgr_h, 3u, 0x0101u, 0, 0, 0})
              ->comp.status == Status::NoRights);

  auto hold = grant_full_holder(k, hw, mgr_h);
  QREQUIRE(hold.has_value());

  // Bug 5: Sibling overlapping lease rejected with Conflict; quota-0 lease cannot mint anything
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})
              ->comp.status == Status::Conflict);

  LeaseSpecWire q0_sw{};
  q0_sw.rid_lo = 0x0200u;
  q0_sw.rid_hi = 0x020Fu;
  q0_sw.flags = LeaseSpecWire::kFlagHasRid;
  q0_sw.object_quota = 0u;  // 0 means 0, NOT unlimited!
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, q0_sw.to_bytes()).has_value());
  auto q0_lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(q0_lm.has_value() && q0_lm->comp.status == Status::Ok);
  auto q0_hold = grant_full_holder(k, hw, q0_lm->comp.r0);
  QREQUIRE(q0_hold.has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kPartMint, {*q0_hold, 0x0201u, 0x1u, 0u, 0, 0})
              ->comp.status == Status::BudgetExceeded);

  // Bug 6: Unaligned MMIO window rejected with UnalignedAddress
  QEXPECT(invoke_syscall(k, hw, syscall::kHwMint, {*hold, 0u, 0x1000'0100ull, 0x1000ull, 0, 0})
              ->comp.status == SyscallError{ValidationError::UnalignedAddress}.status());

  // Bug 4 + Window leak: Read-only WindowCap cannot be upgraded to RW via RegionProtect,
  // and closing WindowCap + unmapping reaps the WindowRecord!
  auto wm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 0u, 0x1000'0000ull, 0x2000ull, 0, 0});
  QREQUIRE(wm.has_value() && wm->comp.status == Status::Ok);
  const u64 win_h = wm->comp.r0;
  // Attenuate WindowCap to MapRo only
  const u64 ro_mask = (WindowRights(WindowRight::Copy) | WindowRights(WindowRight::MapRo)).bits;
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapAttenuate, {win_h, ro_mask, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadOnly);
  mi.backing = win_h;
  mi.pages = 1u;
  mi.va_page = 0xFFFF'FFFF'FFFF'FFFFull;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, mi.to_bytes()).has_value());
  auto mapped = invoke_syscall(k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(mapped.has_value() && mapped->comp.status == Status::Ok && mapped->comp.r0 == 1u);
  Array<u8, MapItem::kSize> mi_out{};
  QREQUIRE(hw.read_user(root_dom, scratch_ptr, mi_out).has_value());
  const u64 mapped_va = read_u64_le(Span<const u8>(mi_out), 0x20);

  // RegionProtect ReadOnly -> ReadWrite MUST fail with WxViolation!
  RangeItem pi{};
  pi.prot = static_cast<u8>(PageProt::ReadWrite);
  pi.va = mapped_va;
  pi.pages = 1u;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pi.to_bytes()).has_value());
  auto prot_res = invoke_syscall(k, hw, syscall::kRegionProtect, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(prot_res.has_value() && prot_res->comp.r0 == 0u);

  // Close WindowCap while mapped -> WindowRecord stays live; then unmap -> WindowRecord reaped!
  QREQUIRE(close_one(win_h));
  QEXPECT(k.arenas().windows.live_count() == 1u);
  pi.prot = 0u;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, pi.to_bytes()).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kRegionUnmap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})
               ->comp.r0 == 1u);
  QEXPECT(k.arenas().windows.live_count() == 0u);

  // PCI config write via trap denied with PolicyDenied
  auto ct = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 4u, 0, 0, 0, 0});
  QREQUIRE(ct.has_value() && ct->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {ct->comp.r0, 3u, 0x0101u, 0x04u, 4u, 0x7u})
              ->comp.status == Status::PolicyDenied);

  // Bug 1 & Bug 2: DMA loan keeps memory alive after CapClose, AND pending_io_sync keeps frame
  // pinned until IOMMU invalidate completes! Also test IOVA overlap rejection!
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0106u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  const u64 stream_h = sm->comp.r0;

  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  const u64 mem_h = mem->comp.r0;
  const usize mems_with_dma = k.arenas().memories.live_count();
  const u32 free_frames_with_dma = k.arenas().frames.free_count();

  auto loan = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem_h, 0u, 0x40u, 1u, static_cast<u64>(DeviceAccess::ReadWrite)});
  QREQUIRE(loan.has_value() && loan->comp.status == Status::Ok);
  // Overlapping IOVA on same stream must fail with Conflict!
  QEXPECT(invoke_syscall(k, hw, syscall::kDmaAttach,
                         {stream_h, mem_h, 0u, 0x40u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
              ->comp.status == Status::Conflict);

  // Close memory handle while DMA loan is active -> memory & frame MUST NOT be freed!
  QREQUIRE(close_one(mem_h));
  QEXPECT(k.arenas().memories.live_count() == mems_with_dma);
  QEXPECT(k.arenas().frames.free_count() == free_frames_with_dma);

  // Detach while IOMMU invalidate is Pending -> BUSY, memory & frame MUST STILL be pinned!
  hw.pending_io_sync = true;
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaDetach, {loan->comp.r0, 0, 0, 0, 0, 0})
               ->comp.status == Status::Busy);
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(k.arenas().memories.live_count() == mems_with_dma);
  QEXPECT(k.arenas().frames.free_count() == free_frames_with_dma);
  // Another entry does not finish a polled detach (Swift: only the caller's poll does).
  hw.pending_io_sync = false;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 1u);

  // Poll again once the invalidation completes -> memory & frame freed!
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaDetach, {loan->comp.r0, 0, 0, 0, 0, 0})
               ->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(k.arenas().memories.live_count() == mems_with_dma - 1u);
  QEXPECT(k.arenas().frames.free_count() == free_frames_with_dma + 1u);

  // Slice 6 #1: Failed IOMMU invalidation keeps frames pinned & quarantines stream!
  auto mem2 = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem2.has_value() && mem2->comp.status == Status::Ok);
  auto loan2 = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem2->comp.r0, 0u, 0x50u, 1u, static_cast<u64>(DeviceAccess::ReadWrite)});
  QREQUIRE(loan2.has_value() && loan2->comp.status == Status::Ok);
  // Slice 6 #5: DmaDetach without LoanRight::Detach fails with NoRights!
  auto loan2_nodetach = invoke_syscall(k, hw, syscall::kCapAttenuate,
                                       {loan2->comp.r0, LoanRights(LoanRight::Transfer).bits, 0, 0, 0, 0});
  QREQUIRE(loan2_nodetach.has_value() && loan2_nodetach->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kDmaDetach, {loan2->comp.r0, 0, 0, 0, 0, 0})
              ->comp.status == Status::NoRights);
  // Closing loan2 without a detach (fail_io_sync=true) keeps loan & frame pinned and quarantines
  // the stream. The failure surfaces at the release, which then blocks the device (C++ deviation).
  const u32 free_before_fail = k.arenas().frames.free_count();
  hw.fail_io_sync = true;
  QREQUIRE(close_one(loan2->comp.r0));
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(k.arenas().frames.free_count() == free_before_fail);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(k.arenas().frames.free_count() == free_before_fail);
  QEXPECT(hw.iommu_blocked[0u] == true);
  hw.fail_io_sync = false;

  // Slice 6 #3: Port-trap width bounds (port 0x03FD..0x0400 with B4 exceeds 0x03FF -> OutOfRange!)
  auto pt = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 5u, 0u, 0, 0, 0});
  QREQUIRE(pt.has_value() && pt->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {pt->comp.r0, 2u, 0u, 0x03FCu, 4u, 0})
              ->comp.status == Status::Ok);
  // C++ deviation (Swift checks only the start port): the whole access must be in range
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {pt->comp.r0, 2u, 0u, 0x03FDu, 4u, 0})
              ->comp.status == Status::Invalid);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {pt->comp.r0, 3u, 0u, 0x03FFu, 2u, 0u})
              ->comp.status == Status::Invalid);
  // Port traps take RID 0 (Swift)
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {pt->comp.r0, 2u, 0x0100u, 0x03FCu, 1u, 0})
              ->comp.status == Status::Invalid);

  // Slice 6 #4: HwMintMsi without RID range fails with OutOfRange; index >= msi_budget fails!
  LeaseSpecWire norid_sw{};
  norid_sw.msi_budget = 4u;
  norid_sw.object_quota = 4u;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, norid_sw.to_bytes()).has_value());
  auto norid_lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(norid_lm.has_value() && norid_lm->comp.status == Status::Ok);
  auto norid_hold = grant_full_holder(k, hw, norid_lm->comp.r0);
  QREQUIRE(norid_hold.has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kHwMint, {*norid_hold, 1u, 0u, 0, 0, 0})
              ->comp.status == Status::Invalid);
  // Swift does not bound the MSI index by the budget
  QEXPECT(invoke_syscall(k, hw, syscall::kHwMint, {*hold, 1u, 8u, 0, 0, 0})
              ->comp.status == Status::Ok);

  // Swift has no part-RID conflict: a second part for the same RID mints. PART_REVOKE reaches
  // only the named lease's own parts, so the boot lease's manager (no MintPart) cannot.
  QREQUIRE(invoke_syscall(k, hw, syscall::kPartMint, {*hold, 0x0106u, 0x1u, 1u, 0, 0})
               ->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kPartMint, {*hold, 0x0106u, 0x1u, 1u, 0, 0})
              ->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kPartRevoke, {h.root_lease.raw(), 0x0106u, 0, 0, 0, 0})
              ->comp.status == Status::NoRights);
  (void)stream_h;
}

// ---------------------------------------------------------------------------
// 8. Multi-seed hardware capability fuzzer (with pending IO syncs & coverage)
// ---------------------------------------------------------------------------
QTEST(hw_caps_seeded_fuzz) {
  u32 total_leases = 0;
  u32 total_streams = 0;
  u32 total_dma_attaches = 0;
  u32 total_lines = 0;
  u32 total_io_faults = 0;

  constexpr u32 kSeeds = 8u;
  constexpr u32 kStepsPerSeed = 150u;

  for (u32 seed = 1u; seed <= kSeeds; ++seed) {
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

    u64 rng = 0xA1B2'C3D4'E5F6'0718ull ^ (static_cast<u64>(seed) * 0x9E37'79B9'7F4A'7C15ull);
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
        if (len < items.size()) items[len++] = v;
        else items[v % items.size()] = v;
      }
      u64 pick(u64 r) const noexcept { return (len > 0) ? items[r % len] : 0u; }
      void remove_at(usize idx) noexcept {
        if (idx < len) { items[idx] = items[len - 1u]; --len; }
      }
    };

    Pool mgr_leases{};
    Pool hold_leases{};
    Pool streams{};
    Pool mems{};
    Pool loans{};
    Pool lines{};
    Pool windows{};

    // Create 2 memories up front for DMA
    for (u32 i = 0; i < 2u; ++i) {
      if (auto m = invoke_syscall(k, hw, syscall::kMemCreate,
                                  {2u, static_cast<u64>(PageProt::ReadWrite),
                                   static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
          m && m->comp.status == Status::Ok) {
        mems.add(m->comp.r0);
      }
    }

    u32 slice_idx = 0;
    for (u32 step = 0; step < kStepsPerSeed; ++step) {
      // Toggle pending_io_sync & fail_io_sync occasionally to stress async IOMMU invalidation!
      hw.pending_io_sync = ((step & 7u) == 3u);
      hw.fail_io_sync = ((step & 31u) == 29u);

      const u32 op = static_cast<u32>(next() % 14u);
      switch (op) {
        case 0:
        case 1: {  // Mint non-overlapping child lease + grant holder handle
          if (slice_idx < 12u) {
            LeaseSpecWire sw{};
            sw.mmio_base[0] = 0x1000'0000ull + static_cast<u64>(slice_idx) * 0x10000ull;
            sw.mmio_len[0] = 0x10000ull;
            sw.rid_lo = static_cast<u16>(0x0100u + slice_idx * 4u);
            sw.rid_hi = static_cast<u16>(0x0103u + slice_idx * 4u);
            sw.msi_budget = 4u;
            sw.object_quota = 12u;
            sw.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasWire;
            sw.wire_lo = static_cast<u16>(16u + slice_idx * 4u);
            sw.wire_hi = static_cast<u16>(19u + slice_idx * 4u);
            ++slice_idx;
            (void)hw.write_user(root_dom, scratch_ptr, sw.to_bytes());
            if (auto lm = invoke_syscall(k, hw, syscall::kLeaseMint,
                                         {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
                lm && lm->comp.status == Status::Ok) {
              mgr_leases.add(lm->comp.r0);
              ++total_leases;
              if (auto gh = grant_full_holder(k, hw, lm->comp.r0)) {
                hold_leases.add(*gh);
              }
            }
          }
          break;
        }
        case 2:
        case 3: {  // HwMintStream
          if (hold_leases.len > 0) {
            const u64 lh = hold_leases.pick(next());
            auto qr = invoke_syscall(k, hw, syscall::kLeaseQuery, {lh, 2u, 0, 0, 0, 0});
            if (qr && qr->comp.status == Status::Ok) {
              if (auto sm = invoke_syscall(k, hw, syscall::kHwMint, {lh, 3u, qr->comp.r0, 0, 0, 0});
                  sm && sm->comp.status == Status::Ok) {
                streams.add(sm->comp.r0);
                ++total_streams;
              }
            }
          }
          break;
        }
        case 4:
        case 5: {  // DmaAttach
          if (streams.len > 0 && mems.len > 0) {
            const u64 sh = streams.pick(next());
            const u64 mh = mems.pick(next());
            const u64 iova_pg = 0x10u + (next() % 16u);
            if (auto da = invoke_syscall(k, hw, syscall::kDmaAttach,
                                         {sh, mh, 0u, iova_pg, 1u,
                                          static_cast<u64>(DeviceAccess::ReadWrite)});
                da && da->comp.status == Status::Ok) {
              loans.add(da->comp.r0);
              ++total_dma_attaches;
            }
          }
          break;
        }
        case 6: {  // DmaDetach
          if (loans.len > 0) {
            const usize idx = next() % loans.len;
            const u64 lh = loans.items[idx];
            loans.remove_at(idx);
            (void)invoke_syscall(k, hw, syscall::kDmaDetach, {lh, 0, 0, 0, 0, 0});
          }
          break;
        }
        case 7: {  // HwMintWire + EntryLine + LineAck
          if (hold_leases.len > 0) {
            const u64 lh = hold_leases.pick(next());
            auto qw = invoke_syscall(k, hw, syscall::kLeaseQuery, {lh, 7u, 0, 0, 0, 0});
            if (qw && qw->comp.status == Status::Ok) {
              if (auto wm = invoke_syscall(k, hw, syscall::kHwMint,
                                           {lh, 2u, qw->comp.r0, 1u, 0, 0});
                  wm && wm->comp.status == Status::Ok) {
                lines.add(wm->comp.r0);
                ++total_lines;
              }
            }
          }
          break;
        }
        case 8: {  // Inject EntryLine & LineAck
          if (k.arenas().lines.high_water() > 0) {
            const u32 li = static_cast<u32>(next() % k.arenas().lines.high_water());
            (void)sim_entry(k, hw, CpuId::boot(), EntryLine{*SlotIdx<LineTag>::from_raw(li)});
            QREQUIRE(k.check_invariants().has_value());
          }
          if (lines.len > 0) {
            Array<u8, AckItem::kSize> ab{};
            write_u64_le(Span<u8>(ab), 0x08, lines.pick(next()));
            (void)hw.write_user(root_dom, scratch_ptr, ab);
            (void)invoke_syscall(k, hw, syscall::kLineAck, {kScratchVa, 1u, 0, 0, 0, 0});
          }
          break;
        }
        case 9: {  // Inject EntryIoFault & optionally release quarantine
          if (k.arenas().streams.high_water() > 0) {
            const u32 si = static_cast<u32>(next() % k.arenas().streams.high_water());
            if (k.arenas().streams.get_idx(*SlotIdx<StreamTag>::from_raw(si)) != nullptr) {
              hw.io_faults.push_back(IoFault{
                  *SlotIdx<DeviceCtxTag>::from_raw(si), Iova{0xBEEF'0000ull}, Direction::Read, 1u});
              (void)sim_entry(k, hw, CpuId::boot(), EntryIoFault{});
              QREQUIRE(k.check_invariants().has_value());
              ++total_io_faults;
            }
          }
          if (streams.len > 0 && (next() & 1u) == 0u) {
            (void)invoke_syscall(k, hw, syscall::kHwOp, {streams.pick(next()), 1u, 0, 0, 0, 0});
          }
          break;
        }
        case 10: {  // HwMintWindow + RegionMap
          if (hold_leases.len > 0) {
            const u64 lh = hold_leases.pick(next());
            auto qm = invoke_syscall(k, hw, syscall::kLeaseQuery, {lh, 1u, 0u, 0, 0, 0});
            if (qm && qm->comp.status == Status::Ok) {
              if (auto wm = invoke_syscall(k, hw, syscall::kHwMint,
                                           {lh, 0u, qm->comp.r0, 0x1000ull, 0, 0});
                  wm && wm->comp.status == Status::Ok) {
                windows.add(wm->comp.r0);
                MapItem mi{};
                mi.prot = static_cast<u8>(PageProt::ReadOnly);
                mi.backing = wm->comp.r0;
                mi.pages = 1u;
                mi.va_page = 0xFFFF'FFFF'FFFF'FFFFull;
                (void)hw.write_user(root_dom, scratch_ptr, mi.to_bytes());
                (void)invoke_syscall(k, hw, syscall::kRegionMap,
                                     {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
              }
            }
          }
          break;
        }
        case 11: {  // LeaseEnd on a child lease
          if (mgr_leases.len > 0) {
            const usize idx = next() % mgr_leases.len;
            const u64 lh = mgr_leases.items[idx];
            mgr_leases.remove_at(idx);
            (void)invoke_syscall(k, hw, syscall::kLeaseEnd, {lh, 0u, 0, 0, 0, 0});
          }
          break;
        }
        case 12: {  // Create fresh memory
          if (auto m = invoke_syscall(k, hw, syscall::kMemCreate,
                                      {1u, static_cast<u64>(PageProt::ReadWrite),
                                       static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
              m && m->comp.status == Status::Ok) {
            mems.add(m->comp.r0);
          }
          break;
        }
        default: {  // TimeNow (sweeps draining frames & draining DMA loans!)
          (void)invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0});
          break;
        }
      }
      QREQUIRE(k.check_invariants().has_value());
    }
  }

  QEXPECT(total_leases >= 8u);
  QEXPECT(total_streams >= 8u);
  QEXPECT(total_dma_attaches >= 10u);
  QEXPECT(total_lines >= 8u);
  QEXPECT(total_io_faults >= 4u);
}

// ---------------------------------------------------------------------------
// 11. Regression: stream & lease reap after revoked drain with open handle (#1 & #3)
// ---------------------------------------------------------------------------
QTEST(stream_and_lease_reap_after_revoked_drain) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  const u64 mgr_h = lm->comp.r0;
  auto hold = grant_full_holder(k, hw, mgr_h);
  QREQUIRE(hold.has_value());
  const u64 hold_h = *hold;

  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {hold_h, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  const u64 stream_h = sm->comp.r0;

  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  auto loan = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)});
  QREQUIRE(loan.has_value() && loan->comp.status == Status::Ok);

  // Force-end lease and close lease handles while stream handle is STILL OPEN and IO sync is pending
  hw.pending_io_sync = true;
  QREQUIRE(invoke_syscall(k, hw, syscall::kLeaseEnd, {mgr_h, 0u, 0, 0, 0, 0})->comp.status == Status::Ok);
  CloseItem ci[2]{};
  ci[0].h = mgr_h;
  ci[1].h = hold_h;
  Array<u8, CloseItem::kSize * 2> cbuf{};
  const auto c0 = ci[0].to_bytes();
  const auto c1 = ci[1].to_bytes();
  for (usize i = 0; i < CloseItem::kSize; ++i) {
    cbuf[i] = c0[i];
    cbuf[CloseItem::kSize + i] = c1[i];
  }
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, cbuf).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 2u, 0, 0, 0, 0})->comp.status == Status::Ok);

  // While loan is draining, stream AND child lease must stay pinned
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(k.arenas().streams.live_count() == 1u);
  QEXPECT(k.arenas().leases.live_count() == 2u);
  QREQUIRE(k.check_invariants().has_value());

  // Complete IO sync -> the next timer entry advances the sever (Swift `advanceSeveringLeases`):
  // stream AND child lease reap even with open revoked stream_h!
  hw.pending_io_sync = false;
  (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(k.arenas().streams.live_count() == 0u);
  QEXPECT(k.arenas().leases.live_count() == 1u);
  QREQUIRE(k.check_invariants().has_value());

  // Closing the stale revoked stream handle afterwards must remain clean
  CloseItem sc{};
  sc.h = stream_h;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sc.to_bytes()).has_value());
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 12. Regression: failed IO sync on revoked stream recovers on later entry (#2)
// ---------------------------------------------------------------------------
QTEST(failed_io_sync_recovers_on_revoked_stream) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(
               k, hw, syscall::kDmaAttach,
               {sm->comp.r0, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
               ->comp.status == Status::Ok);

  // Close the stream's last handle (C++ CA6) while IOMMU invalidation fails -> loan & revoked
  // stream stay pinned. (A lease end instead stalls fail-closed: lease_end_stalls_* below.)
  hw.fail_io_sync = true;
  QREQUIRE(close_handle(k, hw, sm->comp.r0));
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(k.arenas().streams.live_count() == 1u);
  QREQUIRE(k.check_invariants().has_value());

  // Hardware recovers -> sweep_draining_loans retries revoked stream's failed loan and frees both
  hw.fail_io_sync = false;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(k.arenas().streams.live_count() == 0u);
  QREQUIRE(k.check_invariants().has_value());
}

// A lease ended while one of its streams, already destroyed by its last close, still holds a loan
// with a failed (or pending) invalidation: the sever blocks that stream too and waits or stalls; it
// never frees the pinned frame without a confirmed sync.
QTEST(lease_end_after_a_destroyed_stream_keeps_its_loan_pinned) {
  for (int variant = 0; variant < 2; ++variant) {
    HostKernelBacking backing{};
    SimHw hw(Granule::K4);
    BootConfig cfg{};
    auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    QREQUIRE(booted.has_value());
    Kernel k = move(booted->kernel);
    const BootHandles h = booted->handles;
    const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
    install_scratch_pages(hw, root_dom);
    LeaseSpecWire sw = make_child_lease_spec();
    QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes()).has_value());
    auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
    QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
    auto hold = grant_full_holder(k, hw, lm->comp.r0);
    QREQUIRE(hold.has_value());
    auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0104u, 0, 0, 0});
    QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
    auto mem = invoke_syscall(
        k, hw, syscall::kMemCreate,
        {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
    QREQUIRE(mem.has_value());
    QREQUIRE(invoke_syscall(k, hw, syscall::kDmaAttach,
                            {sm->comp.r0, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
                 ->comp.status == Status::Ok);
    const u32 free_pinned = k.arenas().frames.free_count();
    if (variant == 0) hw.fail_io_sync = true; else hw.pending_io_sync = true;
    QREQUIRE(close_handle(k, hw, sm->comp.r0));
    QREQUIRE(close_handle(k, hw, mem->comp.r0));
    QREQUIRE(invoke_syscall(k, hw, syscall::kLeaseEnd, {lm->comp.r0, 0u, 0, 0, 0, 0})->comp.status == Status::Ok);
    (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
    auto q = invoke_syscall(k, hw, syscall::kLeaseQuery, {lm->comp.r0, 0u, 0, 0, 0, 0});
    QEXPECT(q->comp.r0 == (variant == 0 ? (4u | (1u << 8)) : 4u));
    QEXPECT(k.arenas().loans.live_count() == 1u);
    QEXPECT(k.arenas().frames.free_count() == free_pinned);
    QEXPECT(k.check_invariants().has_value());
    if (variant == 1) {  // the sync completes: the sever finishes and frees it
      hw.pending_io_sync = false;
      (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
      QEXPECT(invoke_syscall(k, hw, syscall::kLeaseQuery, {lm->comp.r0, 0u, 0, 0, 0, 0})->comp.r0 == 5u);
      QEXPECT(k.arenas().loans.live_count() == 0u);
      QEXPECT(k.check_invariants().has_value());
    }
  }
}

// ---------------------------------------------------------------------------
// 13. Regression: ReleaseQuarantine retry outcomes (Failed, Pending -> Busy, Done)
// ---------------------------------------------------------------------------
QTEST(release_quarantine_retry_outcomes) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  const u64 stream_h = sm->comp.r0;
  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);

  // Case A: Failed -> Pending -> Done
  auto loan1 = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)});
  QREQUIRE(loan1.has_value() && loan1->comp.status == Status::Ok);
  hw.fail_io_sync = true;
  // Swift: a failed invalidation quarantines the loan and stream and answers BUSY.
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaDetach, {loan1->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(invoke_syscall(k, hw, syscall::kDmaDetach, {loan1->comp.r0, 0, 0, 0, 0, 0})->comp.status != Status::Ok);

  // Outcome 1 (C++ deviation: Swift frees the frames here): still failed -> Busy
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(k.arenas().loans.live_count() == 1u);

  // Outcome 2: the fresh flush is Pending -> Busy; the stream keeps its token
  hw.fail_io_sync = false;
  hw.pending_io_sync = true;
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QREQUIRE(k.check_invariants().has_value());

  // The flush completes: other entries leave the loan pinned, the next release frees it.
  hw.pending_io_sync = false;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);

  // Case B: Direct Failed -> Done recovery in one ReleaseQuarantine call
  auto loan2 = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem->comp.r0, 0u, 0x20u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)});
  QREQUIRE(loan2.has_value() && loan2->comp.status == Status::Ok);
  hw.fail_io_sync = true;
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaDetach, {loan2->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Busy);
  hw.fail_io_sync = false;
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 14. Regression: rotating failed-sync retry across contexts & Pending branch
// ---------------------------------------------------------------------------
QTEST(failed_io_sync_rotating_retry_and_pending) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());

  // Mint two streams (ctx 0 and ctx 1) and attach one DMA loan to each
  auto s0 = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0104u, 0, 0, 0});
  auto s1 = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0105u, 0, 0, 0});
  QREQUIRE(s0.has_value() && s0->comp.status == Status::Ok);
  QREQUIRE(s1.has_value() && s1->comp.status == Status::Ok);
  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {2u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaAttach,
                          {s0->comp.r0, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
               ->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaAttach,
                          {s1->comp.r0, mem->comp.r0, 1u, 0x20u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
               ->comp.status == Status::Ok);

  // Destroy both streams while both contexts fail -> both streams & loans stay pinned
  hw.ctx_sync_override[0u] = SyncStatus::Failed;
  hw.ctx_sync_override[1u] = SyncStatus::Failed;
  QREQUIRE(close_handle(k, hw, s0->comp.r0));  // last handles: streams destroyed (C++ CA6)
  QREQUIRE(close_handle(k, hw, s1->comp.r0));
  QEXPECT(k.arenas().loans.live_count() == 2u);
  QEXPECT(k.arenas().streams.live_count() == 2u);
  QREQUIRE(k.check_invariants().has_value());

  // Context 0 stays permanently Failed, while context 1 transitions Failed -> Pending -> Done!
  hw.ctx_sync_override[1u] = SyncStatus::Pending;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 2u);
  QREQUIRE(k.check_invariants().has_value());

  hw.ctx_sync_override[1u] = SyncStatus::Done;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  // Stream 1 & its loan MUST have recovered despite stream 0 still failing!
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(k.arenas().streams.live_count() == 1u);
  QREQUIRE(k.check_invariants().has_value());

  // Finally recover context 0 too
  hw.ctx_sync_override[0u] = SyncStatus::Done;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(k.arenas().streams.live_count() == 0u);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 15. Regression: partial DmaAttach rollback drains before unpinning frames
// ---------------------------------------------------------------------------
QTEST(dma_attach_partial_rollback_waits_for_io_sync) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {2u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);

  // Fail io_map on the 2nd page while IO invalidation is Pending!
  hw.fail_io_map_after = 1u;
  hw.pending_io_sync = true;
  auto res = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {sm->comp.r0, mem->comp.r0, 0u, 0x10u, 2u, static_cast<u64>(DeviceAccess::ReadOnly)});
  QREQUIRE(res.has_value() && res->comp.status == Status::NoMemory);
  // The loan stays pinned and the stream quarantined (Swift b123e03) until ReleaseQuarantine
  // finds the invalidation drained; completing the sync alone frees nothing.
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {sm->comp.r0, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);

  hw.pending_io_sync = false;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {sm->comp.r0, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 16. Two leases may mint the same (RID, index) MSI (Swift has no conflict rule; every backend's
//     routing is a stub, so no escape can be shown for one)
// ---------------------------------------------------------------------------
QTEST(cross_lease_same_msi_is_allowed) {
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

  LeaseSpecWire sw = make_child_lease_spec();  // rid_lo = 0x0100
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm1 = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm1.has_value() && lm1->comp.status == Status::Ok);
  auto hold1 = grant_full_holder(k, hw, lm1->comp.r0);
  QREQUIRE(hold1.has_value());

  // Child lease under lm1 sharing the same rid_lo = 0x0100
  LeaseSpecWire sw2 = make_child_lease_spec();
  sw2.mmio_len[0] = 0x1000ull;
  sw2.rid_hi = 0x0102u;
  sw2.msi_budget = 2u;
  sw2.object_quota = 4u;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw2.to_bytes()).has_value());
  auto lm2 = invoke_syscall(k, hw, syscall::kLeaseMint, {*hold1, kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm2.has_value() && lm2->comp.status == Status::Ok);
  auto hold2 = grant_full_holder(k, hw, lm2->comp.r0);
  QREQUIRE(hold2.has_value());

  QREQUIRE(invoke_syscall(k, hw, syscall::kHwMint, {*hold1, 1u, 0u, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwMint, {*hold2, 1u, 0u, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 17. Regression: >4 failing contexts rotate across sweeps (cursor coverage)
// ---------------------------------------------------------------------------
QTEST(failed_io_sync_cursor_rotates_past_budget) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  sw.rid_lo = 0x0100u;
  sw.rid_hi = 0x0110u;
  sw.object_quota = 32u;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());

  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {6u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);

  // Create 6 streams (contexts 0..5, exceeding per-sweep budget of 4) with 1 DMA loan each
  Array<u64, 6> streams{};
  for (u32 i = 0; i < 6u; ++i) {
    auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, static_cast<u64>(0x0100u + i), 0, 0, 0});
    QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
    streams[i] = sm->comp.r0;
    QREQUIRE(invoke_syscall(k, hw, syscall::kDmaAttach,
                            {sm->comp.r0, mem->comp.r0, i, static_cast<u64>(0x10u + i), 1u,
                             static_cast<u64>(DeviceAccess::ReadOnly)})
                 ->comp.status == Status::Ok);
    hw.ctx_sync_override[i] = SyncStatus::Failed;
  }

  for (u64 sh : streams) QREQUIRE(close_handle(k, hw, sh));  // streams destroyed (C++ CA6)
  QEXPECT(k.arenas().loans.live_count() == 6u);
  QEXPECT(k.arenas().streams.live_count() == 6u);

  // Keep contexts 0..3 permanently failing; contexts 4 & 5 recover.
  // First sweep tries 0..3 (budget=4), second sweep rotates to 4..5 and frees both!
  hw.ctx_sync_override[4u] = SyncStatus::Done;
  hw.ctx_sync_override[5u] = SyncStatus::Done;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 4u);
  QEXPECT(k.arenas().streams.live_count() == 4u);
  QREQUIRE(k.check_invariants().has_value());

  for (u32 i = 0; i < 4u; ++i) hw.ctx_sync_override[i] = SyncStatus::Done;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(k.arenas().streams.live_count() == 0u);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 18. Regression: async ReleaseQuarantine Pending token makes forward progress
// ---------------------------------------------------------------------------
QTEST(release_quarantine_async_pending_token_progress) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  const u64 stream_h = sm->comp.r0;

  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  auto attach = [&](u64 iova) {
    auto l = invoke_syscall(k, hw, syscall::kDmaAttach,
                            {stream_h, mem->comp.r0, 0u, iova, 1u, static_cast<u64>(DeviceAccess::ReadOnly)});
    return (l && l->comp.status == Status::Ok) ? l->comp.r0 : 0u;
  };

  // Each new io_invalidate token stays Pending for 2 sync_status polls before Done.
  hw.io_sync_pending_polls = 2u;

  // Case A: a loan closed without a detach keeps its own invalidation token; releases poll it
  // rather than restarting it.
  const u64 l1 = attach(0x10u);
  QREQUIRE(l1 != 0u);
  QREQUIRE(close_handle(k, hw, l1));
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QREQUIRE(k.check_invariants().has_value());

  // Case B (C++ deviation): a loan whose invalidation failed needs a fresh flush. The stream keeps
  // that flush's token (pending_release_sync), so retrying does not restart it and stay Busy forever.
  const u64 l2 = attach(0x20u);
  QREQUIRE(l2 != 0u);
  hw.io_sync_pending_polls = 0u;
  hw.fail_io_sync = true;
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaDetach, {l2, 0, 0, 0, 0, 0})->comp.status == Status::Busy);
  hw.fail_io_sync = false;
  hw.io_sync_pending_polls = 2u;
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QREQUIRE(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// 19. Regression: PartRevoke with live DMA loans & idempotent repeat count
// ---------------------------------------------------------------------------
QTEST(part_revoke_with_live_dma_loans) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto pm = invoke_syscall(k, hw, syscall::kPartMint, {*hold, 0x0104u, 0x1u, 1u, 0, 0});
  QREQUIRE(pm.has_value() && pm->comp.status == Status::Ok);
  // The claim's child lease carries the stream and its loan.
  auto pc = invoke_syscall(k, hw, syscall::kPartClaim, {pm->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(pc.has_value() && pc->comp.status == Status::Ok);
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {pc->comp.r0, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  QREQUIRE(invoke_syscall(k, hw, syscall::kDmaAttach,
                          {sm->comp.r0, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadOnly)})
               ->comp.status == Status::Ok);

  // PartRevoke ends the child: its sever blocks the stream and waits for the block to sync, so
  // the loan stays pinned while the sync is pending.
  hw.pending_io_sync = true;
  auto pr1 = invoke_syscall(k, hw, syscall::kPartRevoke, {*hold, 0x0104u, 0, 0, 0, 0});
  QREQUIRE(pr1.has_value() && pr1->comp.status == Status::Ok);
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseQuery, {pc->comp.r0, 0, 0, 0, 0, 0})->comp.r0 == 4u);
  QEXPECT(k.arenas().loans.live_count() == 1u);
  QEXPECT(k.arenas().streams.live_count() == 1u);
  QREQUIRE(k.check_invariants().has_value());

  // A repeat revoke finds the same part; its child is already ending.
  QEXPECT(invoke_syscall(k, hw, syscall::kPartRevoke, {*hold, 0x0104u, 0, 0, 0, 0})->comp.status == Status::Ok);

  // Once the sync completes, the next timer entry finishes the sever: loan and stream go.
  hw.pending_io_sync = false;
  (void)sim_entry(k, hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(k.check_invariants().has_value());
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(k.arenas().streams.live_count() == 0u);
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseQuery, {pc->comp.r0, 0, 0, 0, 0, 0})->comp.r0 == 6u);
}

// ---------------------------------------------------------------------------
// 20. Regression: ReleaseQuarantine must not reuse stale flush token after DmaDetach
// ---------------------------------------------------------------------------
QTEST(release_quarantine_does_not_reuse_stale_flush_after_detach) {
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

  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto sm = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 0x0104u, 0, 0, 0});
  QREQUIRE(sm.has_value() && sm->comp.status == Status::Ok);
  const u64 stream_h = sm->comp.r0;

  auto mem = invoke_syscall(
      k, hw, syscall::kMemCreate,
      {1u, static_cast<u64>(PageProt::ReadWrite), static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  auto l1 = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem->comp.r0, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadWrite)});
  QREQUIRE(l1.has_value() && l1->comp.status == Status::Ok);
  auto l2 = invoke_syscall(
      k, hw, syscall::kDmaAttach,
      {stream_h, mem->comp.r0, 0u, 0x20u, 1u, static_cast<u64>(DeviceAccess::ReadWrite)});
  QREQUIRE(l2.has_value() && l2->comp.status == Status::Ok);

  // 1. L1's detach fails: L1 and the stream are quarantined and the device blocked. The first
  //    ReleaseQuarantine starts a fresh flush T1 (Pending for 1 poll).
  hw.fail_io_sync = true;
  QEXPECT(invoke_syscall(k, hw, syscall::kDmaDetach, {l1->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Busy);
  hw.fail_io_sync = false;
  QEXPECT(hw.iommu_blocked[0u]);
  hw.io_sync_pending_polls = 1u;
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  const u64 seq_after_t1 = hw.next_io_sync_seq;

  // 2. While T1 is pending, DmaDetach(L2) unmaps L2's pages and its flush T2 fails.
  hw.io_sync_pending_polls = 0u;
  hw.fail_io_sync = true;
  QEXPECT(invoke_syscall(k, hw, syscall::kDmaDetach, {l2->comp.r0, 0, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(k.arenas().loans.live_count() == 2u);
  QEXPECT(hw.iommu_blocked[0u]);

  // 3. T1 would now report Done if reused, but it started before L2's unmap: ReleaseQuarantine
  //    MUST NOT reuse it. With fail_io_sync still true, a fresh flush T3 fails -> Busy, both loans
  //    still pinned and the device still blocked.
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(hw.next_io_sync_seq > seq_after_t1 + 1u);  // T2 + T3 both issued
  QEXPECT(k.arenas().loans.live_count() == 2u);
  QEXPECT(hw.iommu_blocked[0u]);
  QREQUIRE(k.check_invariants().has_value());

  // 4. A fresh Pending flush T4 (1 poll) keeps both loans pinned until it completes.
  hw.fail_io_sync = false;
  hw.io_sync_pending_polls = 1u;
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Busy);
  QEXPECT(k.arenas().loans.live_count() == 2u);
  QEXPECT(hw.iommu_blocked[0u]);

  // 5. Other entries leave them pinned; the next release reuses T4, frees both and unblocks.
  hw.io_sync_pending_polls = 0u;
  QREQUIRE(invoke_syscall(k, hw, syscall::kTimeNow, {0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 2u);
  QEXPECT(invoke_syscall(k, hw, syscall::kHwOp, {stream_h, 1u, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(k.arenas().loans.live_count() == 0u);
  QEXPECT(!hw.iommu_blocked[0u]);
  QREQUIRE(k.check_invariants().has_value());
}

// Swift `CapOps.sysCapAttenuate`: removing `Hold` from a lease handle drops the holder count.
QTEST(cap_attenuate_dropping_hold_updates_lease_holder_count) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto q0 = invoke_syscall(k, hw, syscall::kLeaseQuery, {*hold, 5u, 0, 0, 0, 0});
  QREQUIRE(q0.has_value() && q0->comp.status == Status::Ok);
  const u64 holders = q0->comp.r0;
  QREQUIRE(holders >= 1u);
  const u16 mask = LeaseRights::all().without(LeaseRight::Manage).without(LeaseRight::Hold).bits;
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapAttenuate, {*hold, mask, 0, 0, 0, 0})->comp.status ==
           Status::Ok);
  auto q1 = invoke_syscall(k, hw, syscall::kLeaseQuery, {lm->comp.r0, 5u, 0, 0, 0, 0});
  QREQUIRE(q1.has_value() && q1->comp.status == Status::Ok);
  QEXPECT(q1->comp.r0 == holders - 1u);
  QEXPECT(k.check_invariants().has_value());
}

// Moving a lease handle with Hold masked off drops a holder as surely as closing it does.
namespace {
struct HeldLeaseRig {
  HostKernelBacking backing{};
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  Optional<Kernel> k{};
  BootHandles h{};
  SlotIdx<DomainTag> root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  u64 mgr = 0, hold = 0;
  const u16 no_hold = LeaseRights::all().without(LeaseRight::Manage).without(LeaseRight::Hold).bits;

  bool start() {
    auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    if (!booted) return false;
    h = booted->handles;
    k = move(booted->kernel);
    install_scratch_pages(hw, root_dom);
    LeaseSpecWire sw = make_child_lease_spec();
    if (!hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes())) return false;
    auto lm = invoke_syscall(*k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
    if (!lm || lm->comp.status != Status::Ok) return false;
    mgr = lm->comp.r0;
    auto g = grant_full_holder(*k, hw, mgr);
    if (!g) return false;
    hold = *g;
    return held();
  }
  bool held() {
    auto q = invoke_syscall(*k, hw, syscall::kLeaseQuery, {mgr, 0u, 0, 0, 0, 0});
    return q && q->comp.status == Status::Ok && q->comp.r0 == 2u;
  }
  bool put(u64 va, const MsgBlock& m) {
    return hw.write_user(root_dom, UserPtr::from_raw(va).value(), m.to_bytes()).has_value();
  }
  // A higher-priority server in the same domain, blocked receiving on a new endpoint.
  Optional<u64> server() {
    auto ep = invoke_syscall(*k, hw, syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
    auto sc = invoke_syscall(*k, hw, syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
    auto th = invoke_syscall(*k, hw, syscall::kThreadCreate,
                             {h.self_domain.raw(), cfg.user.base.raw + 0x20000u, cfg.user.base.raw + 0x30000u,
                              0u, 0, 0});
    if (!ep || !sc || !th || th->comp.status != Status::Ok) return nullopt;
    (void)invoke_syscall(*k, hw, syscall::kSchedConfigure, {sc->comp.r0, 0u, 60u, 0, 0, 0});
    (void)invoke_syscall(*k, hw, syscall::kThreadStart, {th->comp.r0, sc->comp.r0, 0u, 0, 0, 0});
    (void)invoke_syscall(*k, hw, syscall::kIpcRecv, {ep->comp.r0, kScratchVa + 0x800u, ~u64{0}, 0, 0, 0});
    return ep->comp.r0;
  }
};
}  // namespace

QTEST(transferring_the_last_hold_right_away_ends_the_lease) {
  HeldLeaseRig r;
  QREQUIRE(r.start());
  auto dc = invoke_syscall(*r.k, r.hw, syscall::kDomainCreate, {4u, 16u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  Array<u8, CopyItem::kSize> item{};
  write_u16_le(Span<u8>(item), 0x04, r.no_hold);
  write_u64_le(Span<u8>(item), 0x08, r.hold);
  QREQUIRE(r.hw.write_user(r.root_dom, UserPtr::from_raw(kScratchVa).value(), item).has_value());
  auto tr = invoke_syscall(*r.k, r.hw, syscall::kCapTransfer, {dc->comp.r0, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(tr.has_value() && tr->comp.r0 == 1u);
  QEXPECT(!r.held());
  QEXPECT(r.k->check_invariants().has_value());
}

QTEST(moving_the_last_hold_right_in_a_call_ends_the_lease) {
  HeldLeaseRig r;
  QREQUIRE(r.start());
  auto ep = r.server();
  QREQUIRE(ep.has_value());
  MsgBlock m{};
  m.cap_count = 1u;
  m.flags = 1u;  // move
  m.caps[0] = r.hold;
  m.rights[0] = r.no_hold;
  QREQUIRE(r.put(kScratchVa, m));
  (void)sim_entry(*r.k, r.hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {*ep, kScratchVa, ~u64{0}, 0, 0, 0}});
  QEXPECT(!r.held());
  QEXPECT(r.k->check_invariants().has_value());
}

QTEST(moving_the_last_hold_right_in_a_reply_ends_the_lease) {
  HeldLeaseRig r;
  QREQUIRE(r.start());
  auto ep = r.server();
  QREQUIRE(ep.has_value());
  QREQUIRE(r.put(kScratchVa, MsgBlock{}));
  (void)sim_entry(*r.k, r.hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {*ep, kScratchVa, ~u64{0}, 0, 0, 0}});
  const auto srv = r.k->current_thread(CpuId::boot());
  QREQUIRE(srv.has_value() && *srv != r.h.root_thread);
  const u64 token = r.k->last_completion(*srv)->r0;
  QREQUIRE(r.held());
  MsgBlock m{};
  m.cap_count = 1u;
  m.flags = 1u;
  m.caps[0] = r.hold;
  m.rights[0] = r.no_hold;
  QREQUIRE(r.put(kScratchVa + 0x800u, m));
  auto rr = invoke_syscall(*r.k, r.hw, syscall::kIpcReplyRecv,
                           {token, *ep, kScratchVa + 0x800u, kDeadlinePoll, 0, 0});
  QREQUIRE(rr.has_value() && rr->comp.r1 == 1u);
  QEXPECT(!r.held());
  QEXPECT(r.k->check_invariants().has_value());
}

QTEST_MAIN("hw_caps")

// A read-only board window (the boot FDT) stays read-only, also through a child lease.
QTEST(read_only_board_window_cannot_be_mapped_writable) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  cfg.board_mmio1 = PhysRange::create(PhysAddr{0x4560'0000ull}, 0x1000ull);
  cfg.board_mmio1_read_only = true;
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const auto scratch_ptr = UserPtr::from_raw(kScratchVa).value();

  Array<u8, BootInfo::kSize> raw{};
  QREQUIRE(hw.read_user(root_dom, h.boot_info_va, Span<u8>(raw)).has_value());
  const BootInfo bi = BootInfo::from_bytes(Span<const u8>{raw.data(), raw.size()});

  auto map_window = [&](u64 lease_h, PageProt prot) -> bool {
    auto w = invoke_syscall(k, hw, syscall::kHwMint, {lease_h, 0u, 0x4560'0000ull, 0x1000ull, 0, 0});
    if (!w || w->comp.status != Status::Ok) return !(prot == PageProt::ReadOnly);
    MapItem mi{};
    mi.prot = static_cast<u8>(prot);
    mi.backing = w->comp.r0;
    mi.pages = 1u;
    mi.va_page = 0xFFFF'FFFF'FFFF'FFFFull;
    if (!hw.write_user(root_dom, scratch_ptr, mi.to_bytes()).has_value()) return false;
    auto m = invoke_syscall(k, hw, syscall::kRegionMap, {h.root_region.raw(), kScratchVa, 1u, 0, 0, 0});
    return m.has_value() && m->comp.r0 == 1u;
  };
  QEXPECT(!map_window(bi.board.hold, PageProt::ReadWrite));
  QEXPECT(map_window(bi.board.hold, PageProt::ReadOnly));

  LeaseSpecWire sw{};
  sw.mmio_base[0] = 0x4560'0000ull;
  sw.mmio_len[0] = 0x1000ull;
  sw.object_quota = 4u;
  QREQUIRE(hw.write_user(root_dom, scratch_ptr, sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {bi.board.hold, kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  QEXPECT(!map_window(*hold, PageProt::ReadWrite));
  QEXPECT(map_window(*hold, PageProt::ReadOnly));
}

// Attenuating Hold off the last holder handle ends the lease, as closing it would (Swift).
QTEST(attenuating_the_last_hold_right_ends_the_lease) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  LeaseSpecWire sw = make_child_lease_spec();
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto before = invoke_syscall(k, hw, syscall::kLeaseQuery, {lm->comp.r0, 0u, 0, 0, 0, 0});
  QREQUIRE(before.has_value() && before->comp.r0 == 2u);  // Held

  const u16 mask = LeaseRights::all().without(LeaseRight::Manage).without(LeaseRight::Hold).bits;
  QREQUIRE(invoke_syscall(k, hw, syscall::kCapAttenuate, {*hold, mask, 0, 0, 0, 0})->comp.status == Status::Ok);
  auto after = invoke_syscall(k, hw, syscall::kLeaseQuery, {lm->comp.r0, 0u, 0, 0, 0, 0});
  QREQUIRE(after.has_value());
  QEXPECT(after->comp.status != Status::Ok || after->comp.r0 != 2u);
  QEXPECT(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// LEASE_ADD_RANGE: more MMIO ranges than the lease spec holds.
// ---------------------------------------------------------------------------
QTEST(a_minted_lease_takes_more_ranges_than_the_spec_holds) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const BootHandles h = booted->handles;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 root = h.lease_hold.raw();
  auto mint = [&](u64 base) -> Optional<u64> {
    LeaseSpecWire sw{};
    sw.mmio_base[0] = base;
    sw.mmio_len[0] = 0x1000u;
    sw.object_quota = 8u;
    (void)hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes());
    auto r = invoke_syscall(k, hw, syscall::kLeaseMint, {root, kScratchVa, 0, 0, 0, 0});
    if (!r || r->comp.status != Status::Ok) return nullopt;
    return r->comp.r0;
  };
  auto add = [&](u64 child, u64 base, u64 len) {
    return invoke_syscall(k, hw, syscall::kLeaseAddRange, {root, child, base, len, 0, 0})->comp;
  };
  const auto a = mint(0x1000'0000ull);
  const auto b = mint(0x1080'0000ull);
  QREQUIRE(a.has_value() && b.has_value());

  QEXPECT(add(*a, 0x1000'0000ull, 0x1000u).status == Status::Conflict);   // its own
  QEXPECT(add(*a, 0x1080'0000ull, 0x1000u).status == Status::Conflict);   // a sibling's
  QEXPECT(add(*a, 0x1000'2001ull, 0x1000u).status == Status::Invalid);  // unaligned
  QEXPECT(add(*a, 0x2'0000'0000'0000ull, 0x1000u).status == Status::Invalid);  // not the parent's
  for (u64 i = 1; i < 8; ++i) {
    const auto c = add(*a, 0x1000'0000ull + i * 0x2000u, 0x1000u);
    QEXPECT(c.status == Status::Ok && c.r0 == i);
    QEXPECT(k.check_invariants().has_value());
  }
  QEXPECT(add(*a, 0x1002'0000ull, 0x1000u).status == Status::BudgetExceeded);  // full
  // An added range counts against later siblings, at mint and at add.
  QEXPECT(!mint(0x1000'E000ull).has_value());
  QEXPECT(add(*b, 0x1000'E000ull, 0x1000u).status == Status::Conflict);

  auto q = invoke_syscall(k, hw, syscall::kLeaseQuery, {*a, 1u, 7u, 0, 0, 0});
  QEXPECT(q->comp.r0 == 0x1000'E000ull && q->comp.r1 == 0x1000u);

  auto hold = grant_full_holder(k, hw, *a);
  QREQUIRE(hold.has_value());
  auto w = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 0u, 0x1000'E000ull, 0x1000u, 0, 0});
  QEXPECT(w->comp.status == Status::Ok);
  // Granted: the holder's ranges no longer change.
  QEXPECT(add(*a, 0x1003'0000ull, 0x1000u).status == Status::LeaseEnding);
  QEXPECT(k.check_invariants().has_value());
}

QTEST(an_added_range_inherits_read_only) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  cfg.board_mmio0 = PhysRange::create(PhysAddr{0x0900'0000ull}, 0x1000u).value();
  cfg.board_mmio1 = PhysRange::create(PhysAddr{0x0A00'0000ull}, 0x2000u).value();
  cfg.board_mmio1_read_only = true;
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  Array<u8, BootInfo::kSize> raw{};
  QREQUIRE(hw.read_user(root_dom, booted->handles.boot_info_va, Span<u8>(raw)).has_value());
  const u64 board = BootInfo::from_bytes(Span<const u8>{raw.data(), raw.size()}).board.hold;
  QREQUIRE(board != 0u);
  LeaseSpecWire sw{};
  sw.mmio_base[0] = 0x0900'0000ull;
  sw.mmio_len[0] = 0x1000u;
  sw.object_quota = 4u;
  QREQUIRE(hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes()).has_value());
  auto lm = invoke_syscall(k, hw, syscall::kLeaseMint, {board, kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto ad = invoke_syscall(k, hw, syscall::kLeaseAddRange,
                           {board, lm->comp.r0, 0x0A00'0000ull, 0x1000u, 0, 0});
  QREQUIRE(ad->comp.status == Status::Ok);
  auto hold = grant_full_holder(k, hw, lm->comp.r0);
  QREQUIRE(hold.has_value());
  auto w = invoke_syscall(k, hw, syscall::kHwMint, {*hold, 0u, 0x0A00'0000ull, 0x1000u, 0, 0});
  QREQUIRE(w->comp.status == Status::Ok);
  auto ci = invoke_syscall(k, hw, syscall::kCapInfo, {w->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(ci->comp.status == Status::Ok);
  QEXPECT((ci->comp.r1 & WindowRights(WindowRight::MapRw).bits) == 0u);
}

// ---------------------------------------------------------------------------
// Platform stream IDs: DMA identity for devices that are not on PCI.
// ---------------------------------------------------------------------------
QTEST(a_lease_with_stream_ids_mints_platform_streams) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  hw.io_platform_smmus = 2u;
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  install_scratch_pages(hw, root_dom);
  const u64 root = booted->handles.lease_hold.raw();
  u64 from = root;
  auto mint = [&](u32 flags, u32 reserved) {
    LeaseSpecWire sw{};
    sw.flags = flags;
    sw.reserved = reserved;
    sw.object_quota = 8u;
    (void)hw.write_user(root_dom, UserPtr::from_raw(kScratchVa).value(), sw.to_bytes());
    return invoke_syscall(k, hw, syscall::kLeaseMint, {from, kScratchVa, 0, 0, 0, 0})->comp;
  };
  const u32 sid1 = LeaseSpecWire::kFlagHasSid | (1u << LeaseSpecWire::kSmmuShift);
  const u32 sid2 = LeaseSpecWire::kFlagHasSid | (2u << LeaseSpecWire::kSmmuShift);

  QEXPECT(mint(LeaseSpecWire::kFlagHasSid, 0u).status == Status::Invalid);       // no SMMU named
  QEXPECT(mint(1u << LeaseSpecWire::kSmmuShift, 0u).status == Status::Invalid);  // SMMU, no flag
  // Only the boot lease covers every SMMU.
  QEXPECT(mint(LeaseSpecWire::kFlagHasSid | LeaseSpecWire::kSmmuMask, 0u).status == Status::Invalid);
  QEXPECT(mint(sid1, 5u | (4u << 16u)).status == Status::Invalid);               // lo > hi
  const auto dpu = mint(sid1, 0u | (5u << 16u));
  QREQUIRE(dpu.status == Status::Ok);
  QEXPECT(mint(sid1, 5u | (6u << 16u)).status == Status::Conflict);
  QEXPECT(mint(sid2, 0u | (5u << 16u)).status == Status::Ok);  // another SMMU's IDs
  QEXPECT(k.check_invariants().has_value());

  auto q = invoke_syscall(k, hw, syscall::kLeaseQuery, {dpu.r0, 8u, 0, 0, 0, 0})->comp;
  QEXPECT(q.r0 == 0u && q.r1 == 5u && q.r2 == (1u | (1u << 8u)));

  auto hold = grant_full_holder(k, hw, dpu.r0);
  QREQUIRE(hold.has_value());
  // A sub-lease takes stream IDs only from within its parent's.
  from = *hold;
  QEXPECT(mint(sid1, 0u | (6u << 16u)).status == Status::Invalid);
  QEXPECT(mint(sid2, 0u | (1u << 16u)).status == Status::Invalid);
  auto stream = [&](u64 sid, u64 smmu) {
    return invoke_syscall(k, hw, syscall::kHwMint, {*hold, 6u, sid, smmu, 0, 0})->comp;
  };
  QEXPECT(stream(6u, 1u).status == Status::Invalid);  // outside the range
  QEXPECT(stream(3u, 2u).status == Status::Invalid);  // another SMMU
  // A stream ID is not a PCI requester ID.
  QEXPECT(invoke_syscall(k, hw, syscall::kHwMint, {*hold, 3u, 3u, 0, 0, 0})->comp.status == Status::Invalid);
  const auto functions = hw.function_log.size();
  const auto s = stream(3u, 1u);
  QEXPECT(s.status == Status::Ok);
  QREQUIRE(hw.platform_binds.size() == 1u);
  QEXPECT(hw.platform_binds[0].first == 1u && hw.platform_binds[0].second == 3u);
  QEXPECT(k.check_invariants().has_value());
  QEXPECT(invoke_syscall(k, hw, syscall::kLeaseEnd, {dpu.r0, 0, 0, 0, 0, 0})->comp.status == Status::Ok);
  QEXPECT(hw.function_log.size() == functions);  // no PCI function was touched
  QEXPECT(k.check_invariants().has_value());
}

QTEST(platform_streams_need_a_platform_smmu) {
  HostKernelBacking backing{};
  SimHw hw(Granule::K4);
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  const auto c = invoke_syscall(k, hw, syscall::kHwMint,
                                {booted->handles.lease_hold.raw(), 6u, 3u, 1u, 0, 0})->comp;
  QEXPECT(c.status == Status::Unsupported);
  QEXPECT(hw.platform_binds.empty());
}

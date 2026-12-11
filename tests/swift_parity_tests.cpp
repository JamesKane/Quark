// SPDX-License-Identifier: BSD-2-Clause
// Ports of the Embedded Swift reference kernel's test cases (../quark/Tests) that pin behaviour
// the C++ kernel had diverged on. Each test is named after the Swift suite and case it ports;
// docs/swift-parity.md maps every Swift case to its C++ test.
#include "qtest.hpp"

#include <cstdint>
#include <algorithm>
#include <cstdio>
#include <utility>
#include <vector>
#include <map>
#include <memory>
#include <string>

import quark.std;
import quark.abi;
import quark.core;
import quark.sim;
import quark.sim.checker;
import quark.sim.counting;

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;

namespace {

struct SyscallResult {
  Exit exit;
  Completion comp;
};

Optional<SyscallResult> invoke_syscall(Kernel& k, SimHw& hw, u32 num,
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
    std::fprintf(stderr, "  invoke_syscall(0x%x): invariant failed: %s\n", num,
                 invariant_error_name(inv.error()));
    return nullopt;
  }
  if (auto bad = hw_disagreement(k, hw)) {
    std::fprintf(stderr, "  invoke_syscall(0x%x): invariant failed: hardware disagrees (%u)\n", num, unsigned(*bad));
    return nullopt;
  }
  return SyscallResult{ex, *comp};
}

Status status_of(const Optional<SyscallResult>& r) {
  return r.has_value() ? r->comp.status : Status::Invalid;
}

// Boots a fresh kernel with `cfg`; the result's error is the boot error.
Expected<Kernel::BootResult, SyscallError> try_boot(const BootConfig& cfg) {
  HostKernelBacking backing{};
  SimHw hw(cfg.granule);
  return sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
}

bool refused(const BootConfig& cfg, ValidationError why) {
  auto r = try_boot(cfg);
  if (r.has_value()) {
    std::fprintf(stderr, "  boot unexpectedly succeeded\n");
    return false;
  }
  return r.error() == SyscallError{why};
}

// User range [base, base+len) with the first thread's pc and sp placed inside it.
BootConfig with_user(u64 base, u64 len) {
  BootConfig c{};
  c.user = *VaRange::create(Va{base}, len);
  c.init_pc = *UserPtr::from_raw(base);
  c.init_sp = *UserPtr::from_raw(base + 0x1000u);
  return c;
}

struct Booted {
  HostKernelBacking backing{};
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  Optional<Kernel> k{};
  BootHandles h{};

  explicit Booted(BootConfig c = BootConfig{}) : cfg(c) {
    auto r = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    if (r.has_value()) {
      k = Optional<Kernel>{move(r->kernel)};
      h = r->handles;
    }
  }
  Optional<SyscallResult> sys(u32 num, Array<u64, 6> args = {0, 0, 0, 0, 0, 0}) {
    return invoke_syscall(*k, hw, num, args);
  }
};

}  // namespace

// ---------------------------------------------------------------------------
// BootChecksTests
// ---------------------------------------------------------------------------
QTEST(boot_checks_default_configurations_boot) {
  QEXPECT(try_boot(BootConfig{}).has_value());
  BootConfig c{};
  c.granule = Granule::K16;
  QEXPECT(try_boot(c).has_value());
}

QTEST(boot_checks_user_range_may_end_at_limit) {
  QEXPECT(try_boot(with_user(0x1'0000u, kUserVaLimit - 0x1'0000u)).has_value());
}

QTEST(boot_checks_user_range_may_not_pass_limit) {
  QEXPECT(refused(with_user(0x1'0000u, kUserVaLimit), ValidationError::InvalidRange));
}

QTEST(boot_checks_address_zero_must_not_be_mappable) {
  BootConfig c0{};
  c0.user = *VaRange::create(Va{0u}, 0x8000'0000u);
  QEXPECT(refused(c0, ValidationError::InvalidRange));
  QEXPECT(refused(with_user(0x800u, 0x8000'0000u), ValidationError::InvalidRange));
}

QTEST(boot_checks_user_range_is_granule_aligned) {
  QEXPECT(refused(with_user(0x1'0800u, 0x8000'0000u), ValidationError::UnalignedAddress));
  QEXPECT(refused(with_user(0x1'0000u, 0x8000'0800u), ValidationError::UnalignedAddress));
  BootConfig c = with_user(0x1'1000u, 0x8000'0000u);
  c.granule = Granule::K16;
  QEXPECT(refused(c, ValidationError::UnalignedAddress));
}

QTEST(boot_checks_first_thread_starts_inside_user_range) {
  const BootConfig def{};
  const u64 base = def.user.base.raw;
  const u64 end = def.user.end().raw;
  const u64 bad[] = {base - 0x1000u, 0x1000u, end, end + 0x1000u};
  for (u64 b : bad) {
    BootConfig c1{};
    c1.init_pc = *UserPtr::from_raw(b);
    QEXPECT(refused(c1, ValidationError::InvalidRange));
    BootConfig c2{};
    c2.init_sp = *UserPtr::from_raw(b);
    QEXPECT(refused(c2, ValidationError::InvalidRange));
  }
  const u64 good[] = {base, end - 1u};
  for (u64 g : good) {
    BootConfig c{};
    c.init_pc = *UserPtr::from_raw(g);
    c.init_sp = *UserPtr::from_raw(g);
    QEXPECT(try_boot(c).has_value());
  }
}

QTEST(boot_checks_user_pointer_cannot_name_zero_or_kernel_half) {
  QEXPECT(!UserPtr::from_raw(0u).has_value());
  QEXPECT(!UserPtr::from_raw(kUserVaLimit).has_value());
  QEXPECT(!UserPtr::from_raw(~u64{0}).has_value());
}

QTEST(boot_checks_cpu_count_is_in_range) {
  BootConfig c{};
  c.cpus = 0;
  QEXPECT(refused(c, ValidationError::OutOfRange));
  c.cpus = static_cast<u16>(kMaxCpus + 1u);
  QEXPECT(refused(c, ValidationError::OutOfRange));
}

// ---------------------------------------------------------------------------
// UserPointersTests
// ---------------------------------------------------------------------------
QTEST(user_pointers_thread_create_refuses_addresses_at_or_above_user_hi) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 me = HandleId::self_handle().raw();
  const u64 hi = b.cfg.user.end().raw;
  const u64 in = b.cfg.user.base.raw + 0x2'0000u;
  const u64 cases[][2] = {{hi, in}, {in, hi}, {hi + 0x1000u, in}};
  for (const auto& c : cases) {
    QEXPECT(status_of(b.sys(syscall::kThreadCreate, {me, c[0], c[1], 0u, 0, 0})) ==
            Status::Invalid);
  }
  QEXPECT(status_of(b.sys(syscall::kThreadCreate, {me, hi - 0x1000u, hi - 0x10u, 0u, 0, 0})) ==
          Status::Ok);
}

QTEST(user_pointers_thread_set_tls_checks_its_pointers_and_accepts_none) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 hi = b.cfg.user.end().raw;
  QEXPECT(status_of(b.sys(syscall::kThreadSetTls, {0x4000u, 0u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kThreadSetTls, {0u, 0u, 0, 0, 0, 0})) == Status::Ok);
  const u64 cases[][2] = {{hi, 0u}, {0u, hi}, {0x4000u, hi + 0x1000u}};
  for (const auto& c : cases) {
    QEXPECT(status_of(b.sys(syscall::kThreadSetTls, {c[0], c[1], 0, 0, 0, 0})) != Status::Ok);
  }
}

// ---------------------------------------------------------------------------
// Kernel.entry halt and SCHED_BIND state rule
// ---------------------------------------------------------------------------
QTEST(entry_halt_is_sticky) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto fin = b.sys(syscall::kDebugOp, {1u, 42u, 0, 0, 0, 0});
  QREQUIRE(fin.has_value() && fin->exit.holds<ExitHalt>());
  const Exit again = sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(again.holds<ExitHalt>());
  QEXPECT(again.get<ExitHalt>().code == 42u);
}

QTEST(sched_bind_requires_a_started_thread) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate,
                  {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kSchedBind, {tc->comp.r0, b.h.root_sched.raw(), 0, 0, 0, 0})) ==
          Status::Invalid);
}

// ---------------------------------------------------------------------------
// THREAD_CREATE costs 3 objects: the thread plus preallocated fault and fault-call records
// (Swift `createThreadInDomain`), so fault delivery never allocates.
// ---------------------------------------------------------------------------
QTEST(thread_create_charges_three_objects) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto dc = b.sys(syscall::kDomainCreate, {4u, 7u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 child = dc->comp.r0;
  auto info0 = b.sys(syscall::kDomainInfo, {child, 0, 0, 0, 0, 0});
  QREQUIRE(info0.has_value() && info0->comp.status == Status::Ok);
  const u64 used0 = info0->comp.r1;
  const u64 base = b.cfg.user.base.raw;
  const u64 me_pc = base + 0x2'0000u, me_sp = base + 0x3'0000u;
  QEXPECT(status_of(b.sys(syscall::kThreadCreate, {child, me_pc, me_sp, 0u, 0, 0})) == Status::Ok);
  auto info1 = b.sys(syscall::kDomainInfo, {child, 0, 0, 0, 0, 0});
  QREQUIRE(info1.has_value());
  QEXPECT(info1->comp.r1 == used0 + 3u);
  QEXPECT(info1->comp.r2 == 1u);
  // 7 objects hold two threads (6) but not a third.
  QEXPECT(status_of(b.sys(syscall::kThreadCreate, {child, me_pc, me_sp, 0u, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kThreadCreate, {child, me_pc, me_sp, 0u, 0, 0})) ==
          Status::BudgetExceeded);
}

QTEST(fault_delivery_reuses_preallocated_records_and_interrupt_withdraws_queued_fault) {
  Booted b;
  QREQUIRE(b.k.has_value());
  Kernel& k = *b.k;
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  auto sc = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kSchedConfigure, {sc->comp.r0, 0u, 70u, 0, 0, 0})) == Status::Ok);

  const u32 calls0 = k.arenas().calls.live_count();
  const u32 faults0 = k.arenas().faults.live_count();
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate,
                  {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  QEXPECT(k.arenas().calls.live_count() == calls0 + 1u);
  QEXPECT(k.arenas().faults.live_count() == faults0 + 1u);

  const u64 thr = tc->comp.r0;
  QREQUIRE(status_of(b.sys(syscall::kFaultBind, {thr, ep->comp.r0, 0, 0, 0, 0})) == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {thr, sc->comp.r0, 0u, 0, 0, 0})) == Status::Ok);
  QREQUIRE(k.current_thread(CpuId::boot()) != b.h.root_thread);

  // The worker faults: delivery reuses its slots (no allocation), the root thread runs.
  const FaultInfo finfo{FaultClass::MemoryAccess, 1u, 0xDEAD'0000u, base + 0x2'0000u, 0u};
  (void)sim_entry(k, b.hw, CpuId::boot(), EntryFault{finfo});
  QREQUIRE(k.current_thread(CpuId::boot()) == b.h.root_thread);
  QEXPECT(k.arenas().calls.live_count() == calls0 + 1u);
  QEXPECT(k.arenas().faults.live_count() == faults0 + 1u);
  QEXPECT(k.check_invariants().has_value());

  // Interrupting the faulting thread before any server receives withdraws the queued fault
  // call (Swift `ThreadOps.swift:452-459`): no endpoint queue still holds it.
  auto queued_calls = [&]() {
    usize n = 0;
    for (usize i = 0; i < k.arenas().endpoints.high_water(); ++i) {
      const auto* e = k.arenas().endpoints.get_idx(*SlotIdx<EndpointTag>::from_raw(static_cast<u32>(i)));
      if (e != nullptr && e->queue_head.has_value()) ++n;
    }
    return n;
  };
  QEXPECT(queued_calls() == 1u);
  QEXPECT(status_of(b.sys(syscall::kThreadInterrupt, {thr, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(queued_calls() == 0u);
  QEXPECT(k.arenas().calls.live_count() == calls0 + 1u);
  QEXPECT(k.arenas().faults.live_count() == faults0 + 1u);
  QEXPECT(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// CapOps statuses and results (Swift CapOps.swift)
// ---------------------------------------------------------------------------
namespace {
constexpr u64 kScratchVa = 0x0002'0000'0000ull;

void map_scratch(Booted& b) {
  QEXPECT(b.hw.map_direct(SlotIdx<DomainTag>::from_raw(0).value(), Va{kScratchVa},
                   PhysFrame{PhysAddr{0xF000'0000ull}}, PageProt::ReadWrite, CoherenceClass::Cached)
              .has_value());
}

// CAP_COPY of one item into SELF; returns the item status written back.
Optional<u32> copy_one(Booted& b, u64 h, u16 mask) {
  const auto root = SlotIdx<DomainTag>::from_raw(0).value();
  Array<u8, CopyItem::kSize> item{};
  Span<u8> sp(item);
  write_u16_le(sp, 0x04, mask);
  write_u64_le(sp, 0x08, h);
  if (!b.hw.write_user(root, *UserPtr::from_raw(kScratchVa), sp)) return nullopt;
  auto r = b.sys(syscall::kCapCopy, {HandleId::self_handle().raw(), kScratchVa, 1u, 0, 0, 0});
  if (!r.has_value()) return nullopt;
  if (!b.hw.read_user(root, *UserPtr::from_raw(kScratchVa), sp)) return nullopt;
  return read_u32_le(sp, 0x00);
}
}  // namespace

QTEST(cap_attenuate_with_unknown_rights_bits_is_invalid) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kCapAttenuate, {ep->comp.r0, 0xFFFFu, 0, 0, 0, 0})) ==
          Status::Invalid);
  QEXPECT(status_of(b.sys(syscall::kCapAttenuate, {ep->comp.r0, 0x0001u, 0, 0, 0, 0})) == Status::Ok);
}

QTEST(cap_copy_statuses_not_transferable_and_invalid_mask) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  auto bad_mask = copy_one(b, ep->comp.r0, 0xFFFFu);
  QREQUIRE(bad_mask.has_value());
  QEXPECT(*bad_mask == static_cast<u32>(Status::Invalid));
  // A suspend token is affine: it can be transferred but never copied.
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate,
                  {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  // Started on the root context (same priority): it is queued Ready while root keeps running.
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {tc->comp.r0, b.h.root_sched.raw(), 0u, 0, 0, 0})) ==
           Status::Ok);
  QREQUIRE(b.k->current_thread(CpuId::boot()) == b.h.root_thread);
  auto sus = b.sys(syscall::kThreadSuspend, {tc->comp.r0, 0u, 0, 0, 0, 0});
  QREQUIRE(sus.has_value() && sus->comp.status == Status::Ok);
  auto sinfo = b.sys(syscall::kCapInfo, {sus->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(sinfo.has_value() && sinfo->comp.status == Status::Ok);
  auto st = copy_one(b, sus->comp.r0, static_cast<u16>(sinfo->comp.r1 & 0xFFFFu));
  QREQUIRE(st.has_value());
  QEXPECT(*st == static_cast<u32>(Status::NotTransferable));
}

QTEST(cap_info_reports_endpoint_badge_above_rights) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  auto einfo = b.sys(syscall::kCapInfo, {ep->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(einfo.has_value());
  auto minted = b.sys(syscall::kEndpointMint, {ep->comp.r0, 0xABCDu, einfo->comp.r1 & 0xFFFFu, 0, 0, 0});
  QREQUIRE(minted.has_value() && minted->comp.status == Status::Ok);
  auto info = b.sys(syscall::kCapInfo, {minted->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(info.has_value() && info->comp.status == Status::Ok);
  QEXPECT((info->comp.r1 >> 32) == 0xABCDu);
  auto plain = b.sys(syscall::kCapInfo, {ep->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(plain.has_value());
  QEXPECT((plain->comp.r1 >> 32) == 0u);
}

QTEST(cap_destroy_region_consumes_the_handle_even_when_refused) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto sub = b.sys(syscall::kRegionCreate, {b.h.root_region.raw(), ~u64{0}, 4u, 0x7u, 0, 0});
  QREQUIRE(sub.has_value() && sub->comp.status == Status::Ok);
  const u64 h1 = sub->comp.r0;
  auto rinfo = b.sys(syscall::kCapInfo, {h1, 0, 0, 0, 0, 0});
  QREQUIRE(rinfo.has_value());
  auto copied = copy_one(b, h1, static_cast<u16>(rinfo->comp.r1 & 0xFFFFu));
  QREQUIRE(copied.has_value() && *copied == 0u);
  Array<u8, CopyItem::kSize> item{};
  Span<u8> isp(item);
  QREQUIRE(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa), isp));
  const u64 h2 = read_u64_le(isp, 0x10);
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {h1, 0, 0, 0, 0, 0})) == Status::Ok);
  // h2 names the destroyed region: the destroy is refused, but h2 is consumed anyway.
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {h2, 0, 0, 0, 0, 0})) != Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {h2, 0, 0, 0, 0, 0})) != Status::Ok);
}

// ---------------------------------------------------------------------------
// Threads: last-thread teardown, THREAD_START check order, suspend tokens outliving targets
// ---------------------------------------------------------------------------
namespace {
// Root creates a child domain and a thread in it; returns (child dom handle, thread handle).
Optional<Array<u64, 2>> child_with_thread(Booted& b) {
  auto dc = b.sys(syscall::kDomainCreate, {4u, 16u, 0u, 0, 0, 0});
  if (!dc || dc->comp.status != Status::Ok) return nullopt;
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate, {dc->comp.r0, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  if (!tc || tc->comp.status != Status::Ok) return nullopt;
  return Array<u64, 2>{dc->comp.r0, tc->comp.r0};
}
Optional<u64> sched_prio(Booted& b, u64 prio) {
  auto sc = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  if (!sc || sc->comp.status != Status::Ok) return nullopt;
  if (status_of(b.sys(syscall::kSchedConfigure, {sc->comp.r0, 0u, prio, 0, 0, 0})) != Status::Ok) {
    return nullopt;
  }
  return sc->comp.r0;
}
}  // namespace

QTEST(last_live_thread_exit_tears_the_domain_down) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto c = child_with_thread(b);
  QREQUIRE(c.has_value());
  auto sc = sched_prio(b, 70u);
  QREQUIRE(sc.has_value());
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {(*c)[1], *sc, 0u, 0, 0, 0})) == Status::Ok);
  const auto worker = b.k->current_thread(CpuId::boot());
  QREQUIRE(worker.has_value() && *worker != b.h.root_thread);
  const auto child_dom = b.k->arenas().threads.get(*worker).value()->domain.idx;
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0u, 0, 0, 0, 0, 0}});
  const auto* d = b.k->arenas().domains.get_idx(child_dom);
  QEXPECT(d == nullptr || d->phase != DomainPhase::Alive);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(exit_with_an_unstarted_sibling_keeps_the_domain_alive) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto c = child_with_thread(b);
  QREQUIRE(c.has_value());
  const u64 base = b.cfg.user.base.raw;
  auto sib = b.sys(syscall::kThreadCreate, {(*c)[0], base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(sib.has_value() && sib->comp.status == Status::Ok);
  auto sc = sched_prio(b, 70u);
  QREQUIRE(sc.has_value());
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {(*c)[1], *sc, 0u, 0, 0, 0})) == Status::Ok);
  const auto worker = b.k->current_thread(CpuId::boot());
  QREQUIRE(worker.has_value() && *worker != b.h.root_thread);
  const auto child_dom = b.k->arenas().threads.get(*worker).value()->domain.idx;
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {0u, 0, 0, 0, 0, 0}});
  const auto* d = b.k->arenas().domains.get_idx(child_dom);
  QREQUIRE(d != nullptr);
  QEXPECT(d->phase == DomainPhase::Alive);
  QEXPECT(d->live_threads == 1u);
}

QTEST(thread_start_checks_pinned_cpu_before_already_started) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate,
                  {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {tc->comp.r0, b.h.root_sched.raw(), 0u, 0, 0, 0})) ==
           Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kThreadStart, {tc->comp.r0, b.h.root_sched.raw(), 0u, 0, 0, 0})) ==
          Status::AlreadyStarted);
  // Pinned to CPU 5 on a 1-CPU machine: the range check wins over AlreadyStarted.
  QEXPECT(status_of(b.sys(syscall::kThreadStart, {tc->comp.r0, b.h.root_sched.raw(), 6u, 0, 0, 0})) ==
          Status::Invalid);
}

QTEST(suspend_token_outlives_its_killed_target) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto c = child_with_thread(b);
  QREQUIRE(c.has_value());
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {(*c)[1], b.h.root_sched.raw(), 0u, 0, 0, 0})) ==
           Status::Ok);
  QREQUIRE(b.k->current_thread(CpuId::boot()) == b.h.root_thread);
  auto sus = b.sys(syscall::kThreadSuspend, {(*c)[1], 0u, 0, 0, 0, 0});
  QREQUIRE(sus.has_value() && sus->comp.status == Status::Ok);
  const u32 before = b.k->arenas().suspends.live_count();
  QREQUIRE(status_of(b.sys(syscall::kDomainKill, {(*c)[0], 0, 0, 0, 0, 0})) == Status::Ok);
  // The record stays until its token is closed; the token still names it.
  QEXPECT(b.k->arenas().suspends.live_count() == before);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {sus->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  Array<u8, 16> close_item{};
  write_u64_le(Span<u8>(close_item), 0x08, sus->comp.r0);
  map_scratch(b);
  QREQUIRE(b.hw.write_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa),
                           Span<u8>(close_item)));
  auto cl = b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(cl.has_value() && cl->comp.status == Status::Ok);
  QEXPECT(b.k->arenas().suspends.live_count() == before - 1u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(waitset_destroy_wakes_waiters_with_revoked) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto ws = b.sys(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  // A worker (higher priority) blocks on the WaitSet; then root destroys the WaitSet.
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate,
                  {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  auto sc = sched_prio(b, 70u);
  QREQUIRE(sc.has_value());
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {tc->comp.r0, *sc, 0u, 0, 0, 0})) == Status::Ok);
  const auto worker = b.k->current_thread(CpuId::boot());
  QREQUIRE(worker.has_value() && *worker != b.h.root_thread);
  map_scratch(b);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(),
                  EntrySyscall{syscall::kWaitSetWait, {ws->comp.r0, kScratchVa, 1u, ~u64{0}, 0, 0}});
  QREQUIRE(b.k->current_thread(CpuId::boot()) == b.h.root_thread);
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {ws->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  auto wc = b.k->last_completion(*worker);
  QREQUIRE(wc.has_value());
  QEXPECT(wc->status == Status::Revoked);
}

// ---------------------------------------------------------------------------
// Batch syscalls (Swift `runBatch`): (succeeded, processed), partial faults, status-only writes
// ---------------------------------------------------------------------------
namespace {
void put(Booted& b, u64 va, Span<const u8> bytes) {
  QEXPECT(b.hw.write_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(va), bytes)
              .has_value());
}
Array<u8, CloseItem::kSize> close_item(u64 h) {
  Array<u8, CloseItem::kSize> it{};
  write_u64_le(Span<u8>(it), 0x08, h);
  return it;
}
}  // namespace

QTEST(batch_returns_succeeded_and_processed) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const auto good = close_item(ep->comp.r0);
  const auto bad = close_item((u64{7} << 32) | 400u);  // never-valid handle
  put(b, kScratchVa, Span<const u8>(good));
  put(b, kScratchVa + CloseItem::kSize, Span<const u8>(bad));
  auto r = b.sys(syscall::kCapClose, {kScratchVa, 2u, 0, 0, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok);
  QEXPECT(r->comp.r0 == 1u);
  QEXPECT(r->comp.r1 == 2u);
}

QTEST(batch_fault_after_the_first_item_reports_partial_counts) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);  // one page at kScratchVa; the next page is unmapped
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const u64 last = kScratchVa + 0x1000u - CloseItem::kSize;
  put(b, last, Span<const u8>(close_item(ep->comp.r0)));
  auto r = b.sys(syscall::kCapClose, {last, 2u, 0, 0, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Invalid);
  QEXPECT(r->comp.r0 == 1u);
  QEXPECT(r->comp.r1 == 1u);
  // Faulting on the very first item is a plain INVALID with no counts.
  auto r0 = b.sys(syscall::kCapClose, {kScratchVa + 0x1000u, 1u, 0, 0, 0, 0});
  QREQUIRE(r0.has_value());
  QEXPECT(r0->comp.status == Status::Invalid && r0->comp.r0 == 0u && r0->comp.r1 == 0u);
}

QTEST(batch_writes_only_the_status_of_a_failed_item) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  Array<u8, CopyItem::kSize> it{};
  write_u16_le(Span<u8>(it), 0x04, 0x0001u);
  write_u64_le(Span<u8>(it), 0x08, (u64{7} << 32) | 400u);
  write_u64_le(Span<u8>(it), 0x10, 0xDEAD'BEEF'0000'0001ull);  // output field left alone
  put(b, kScratchVa, Span<const u8>(it));
  auto r = b.sys(syscall::kCapCopy, {HandleId::self_handle().raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(r.has_value() && r->comp.status == Status::Ok);
  QEXPECT(r->comp.r0 == 0u && r->comp.r1 == 1u);
  Array<u8, CopyItem::kSize> back{};
  QREQUIRE(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa),
                          Span<u8>(back)));
  QEXPECT(read_u32_le(Span<u8>(back), 0x00) == static_cast<u32>(Status::BadHandle));
  QEXPECT(read_u64_le(Span<u8>(back), 0x10) == 0xDEAD'BEEF'0000'0001ull);
}

QTEST(region_batch_with_a_bad_region_handle_fails_whole) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  Array<u8, RangeItem::kSize> it{};
  put(b, kScratchVa, Span<const u8>(it));
  auto r = b.sys(syscall::kRegionUnmap, {(u64{7} << 32) | 400u, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::BadHandle);
}

QTEST(waitset_watch_batch_stops_at_the_first_failure) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ws = b.sys(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  auto sg = b.sys(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value() && sg.has_value() && sg->comp.status == Status::Ok);
  Array<u8, WatchItem::kSize> bad{};  // mask 0: INVALID
  write_u64_le(Span<u8>(bad), 0x08, sg->comp.r0);
  write_u64_le(Span<u8>(bad), 0x10, 1u);
  Array<u8, WatchItem::kSize> good{};
  write_u64_le(Span<u8>(good), 0x08, sg->comp.r0);
  write_u64_le(Span<u8>(good), 0x10, 2u);
  write_u64_le(Span<u8>(good), 0x18, 1u);
  put(b, kScratchVa, Span<const u8>(bad));
  put(b, kScratchVa + WatchItem::kSize, Span<const u8>(good));
  auto r = b.sys(syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 2u, 0, 0, 0});
  QREQUIRE(r.has_value() && r->comp.status == Status::Ok);
  QEXPECT(r->comp.r0 == 0u);
  QEXPECT(r->comp.r1 == 1u);
}

// Swift `notifySourceDead`/`closingFinal`: a ready registration whose source dies is restamped
// with the time of death, and nothing merges into it afterwards.
QTEST(source_death_restamps_a_ready_event_and_closes_the_registration) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ws = b.sys(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  auto sg = b.sys(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value() && sg.has_value() && sg->comp.status == Status::Ok);
  Array<u8, WatchItem::kSize> w{};
  write_u64_le(Span<u8>(w), 0x08, sg->comp.r0);
  write_u64_le(Span<u8>(w), 0x10, 7u);
  write_u64_le(Span<u8>(w), 0x18, 0x3u);
  put(b, kScratchVa, Span<const u8>(w));
  QREQUIRE(b.sys(syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  Array<u8, RaiseItem::kSize> ri{};
  write_u64_le(Span<u8>(ri), 0x08, sg->comp.r0);
  write_u64_le(Span<u8>(ri), 0x10, 0x1u);
  put(b, kScratchVa, Span<const u8>(ri));
  QREQUIRE(b.sys(syscall::kSignalRaise, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  const u64 t_raise = b.hw.now().ns;
  b.hw.advance_time(5'000'000u);
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {sg->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  const u64 t_dead = b.hw.now().ns;
  QREQUIRE(t_dead > t_raise);
  auto wr = b.sys(syscall::kWaitSetWait, {ws->comp.r0, kScratchVa, 4u, 0, 0, 0});
  QREQUIRE(wr.has_value() && wr->comp.status == Status::Ok && wr->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> ev{};
  QREQUIRE(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa),
                          Span<u8>(ev)));
  const auto rec = EventRecord::from_bytes(Span<const u8>(ev));
  QEXPECT(rec.key == 7u);
  QEXPECT((rec.flags & kEventFlagSourceDead) != 0);
  QEXPECT(rec.bits == 0x1u);
  QEXPECT(rec.timestamp_ns == t_dead);
}

// ---------------------------------------------------------------------------
// Regions (Swift `MemOps`): multi-mapping unmap/protect, holes, subregions
// ---------------------------------------------------------------------------
namespace {
struct RegionWorld {
  u64 region{0};
  u64 base{0};
  u64 mem{0};
};
Optional<RegionWorld> region_world(Booted& b) {
  map_scratch(b);
  auto rc = b.sys(syscall::kRegionCreate, {b.h.root_region.raw(), ~u64{0}, 16u, 0x3u, 0, 0});
  if (!rc || rc->comp.status != Status::Ok) return nullopt;
  auto mc = b.sys(syscall::kMemCreate, {8u, static_cast<u64>(PageProt::ReadWrite), 0u, 0, 0, 0});
  if (!mc || mc->comp.status != Status::Ok) return nullopt;
  return RegionWorld{rc->comp.r0, rc->comp.r1, mc->comp.r0};
}
// Maps `pages` pages of the world's memory (from `mem_page`) at region page `at`; item status.
u32 map_at(Booted& b, const RegionWorld& w, u32 mem_page, u64 at, u32 pages) {
  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadWrite);
  mi.backing = w.mem;
  mi.backing_page = mem_page;
  mi.pages = pages;
  mi.va_page = at;
  put(b, kScratchVa, Span<const u8>(mi.to_bytes()));
  (void)b.sys(syscall::kRegionMap, {w.region, kScratchVa, 1u, 0, 0, 0});
  Array<u8, MapItem::kSize> back{};
  (void)b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa),
                       Span<u8>(back));
  return read_u32_le(Span<u8>(back), 0);
}
// One REGION_UNMAP (prot ignored) or REGION_PROTECT item over region pages [at, at+pages).
Status range_op(Booted& b, const RegionWorld& w, u32 num, u64 at, u32 pages, PageProt prot) {
  RangeItem ri{};
  ri.prot = static_cast<u8>(prot);
  ri.va = w.base + at * 0x1000u;
  ri.pages = pages;
  put(b, kScratchVa, Span<const u8>(ri.to_bytes()));
  (void)b.sys(num, {w.region, kScratchVa, 1u, 0, 0, 0});
  Array<u8, RangeItem::kSize> back{};
  (void)b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa),
                       Span<u8>(back));
  return static_cast<Status>(read_u32_le(Span<u8>(back), 0));
}
}  // namespace

QTEST(region_unmap_removes_every_mapping_wholly_inside_the_range) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = region_world(b);
  QREQUIRE(w.has_value());
  const u32 base_maps = b.k->arenas().mappings.live_count();
  QREQUIRE(map_at(b, *w, 0, 0, 2) == 0u);
  QREQUIRE(map_at(b, *w, 2, 3, 1) == 0u);
  QREQUIRE(b.k->arenas().mappings.live_count() == base_maps + 2u);
  QEXPECT(range_op(b, *w, syscall::kRegionUnmap, 0, 5, PageProt::None) == Status::Ok);
  QEXPECT(b.k->arenas().mappings.live_count() == base_maps);
  // An empty range is OK; a partly covered mapping stays.
  QEXPECT(range_op(b, *w, syscall::kRegionUnmap, 8, 2, PageProt::None) == Status::Ok);
  QREQUIRE(map_at(b, *w, 0, 0, 2) == 0u);
  QEXPECT(range_op(b, *w, syscall::kRegionUnmap, 0, 1, PageProt::None) == Status::Ok);
  QEXPECT(b.k->arenas().mappings.live_count() == base_maps + 1u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(region_unmap_over_a_subregion_is_invalid_and_removes_nothing) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = region_world(b);
  QREQUIRE(w.has_value());
  QREQUIRE(map_at(b, *w, 0, 0, 1) == 0u);
  auto sub = b.sys(syscall::kRegionCreate, {w->region, 4u, 2u, 0x3u, 0, 0});
  QREQUIRE(sub.has_value() && sub->comp.status == Status::Ok);
  const u32 maps = b.k->arenas().mappings.live_count();
  QEXPECT(range_op(b, *w, syscall::kRegionUnmap, 0, 6, PageProt::None) == Status::Invalid);
  QEXPECT(b.k->arenas().mappings.live_count() == maps);
}

QTEST(region_protect_spans_mappings_and_rejects_holes_and_subregions) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = region_world(b);
  QREQUIRE(w.has_value());
  const auto root = SlotIdx<DomainTag>::from_raw(0).value();
  QREQUIRE(map_at(b, *w, 0, 0, 2) == 0u);
  QREQUIRE(map_at(b, *w, 2, 2, 1) == 0u);
  QEXPECT(range_op(b, *w, syscall::kRegionProtect, 0, 3, PageProt::ReadOnly) == Status::Ok);
  QEXPECT(b.hw.spaces[root.raw()][w->base + 0x2000u].prot == PageProt::ReadOnly);
  QEXPECT(b.hw.spaces[root.raw()][w->base].prot == PageProt::ReadOnly);
  // A protect touching only part of a mapping changes only the covered pages' PTEs.
  QEXPECT(range_op(b, *w, syscall::kRegionProtect, 1, 1, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(b.hw.spaces[root.raw()][w->base].prot == PageProt::ReadOnly);
  QEXPECT(b.hw.spaces[root.raw()][w->base + 0x1000u].prot == PageProt::ReadWrite);
  // Hole at page 3..4 before the mapping at page 5: OUT_OF_RANGE, nothing changes.
  QREQUIRE(map_at(b, *w, 3, 5, 1) == 0u);
  QEXPECT(range_op(b, *w, syscall::kRegionProtect, 2, 4, PageProt::ReadWrite) == Status::OutOfRange);
  QEXPECT(b.hw.spaces[root.raw()][w->base + 0x2000u].prot == PageProt::ReadOnly);
  // A range ending in a hole is OUT_OF_RANGE too.
  QEXPECT(range_op(b, *w, syscall::kRegionProtect, 5, 2, PageProt::ReadOnly) == Status::OutOfRange);
  // Overlapping a subregion is INVALID.
  auto sub = b.sys(syscall::kRegionCreate, {w->region, 8u, 2u, 0x3u, 0, 0});
  QREQUIRE(sub.has_value() && sub->comp.status == Status::Ok);
  QREQUIRE(map_at(b, *w, 4, 7, 1) == 0u);
  QEXPECT(range_op(b, *w, syscall::kRegionProtect, 7, 2, PageProt::ReadOnly) == Status::Invalid);
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// Budgets & throttling (Swift `BudgetTests` and `BudgetOps`)
// ---------------------------------------------------------------------------
namespace {
Exit tick_to(Booted& b, u64 at) {
  b.hw.now_ns = at;
  Exit ex = sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  if (auto inv = b.k->check_invariants(); !inv.has_value()) {
    std::fprintf(stderr, "  tick_to: invariant failed: %s\n", invariant_error_name(inv.error()));
  }
  return ex;
}
const ExecState* exec_of(Booted& b, GenId<ThreadTag> tid) {
  auto t = b.k->arenas().threads.get(tid);
  if (!t) return nullptr;
  const auto* act = (*t)->lifecycle.get_if<ThreadActive>();
  return act ? &act->exec : nullptr;
}
const BlockThrottled* throttled_of(Booted& b, GenId<ThreadTag> tid) {
  const auto* ex = exec_of(b, tid);
  const auto* blk = ex ? ex->get_if<ExecBlocked>() : nullptr;
  return blk ? blk->reason.get_if<BlockThrottled>() : nullptr;
}
bool runs(const Exit& ex, GenId<ThreadTag> tid) {
  const auto* r = ex.get_if<ExitRun>();
  return r != nullptr && r->thread == tid;
}
struct Worker {
  u64 sched;
  u64 th;
  GenId<ThreadTag> tid;
};
// Swift `startWorker`: a context under `parent`, priority 50, and a thread started on it (which
// preempts init).
Optional<Worker> start_worker(Booted& b, u64 parent, u64 budget, u64 period, u64 flags) {
  auto sc = b.sys(syscall::kSchedCreate, {parent, budget, period, flags, 0, 0});
  if (!sc || sc->comp.status != Status::Ok) return nullopt;
  if (status_of(b.sys(syscall::kSchedConfigure, {sc->comp.r0, 0u, 50u, 0, 0, 0})) != Status::Ok) {
    return nullopt;
  }
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate,
                  {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  if (!tc || tc->comp.status != Status::Ok) return nullopt;
  auto st = b.sys(syscall::kThreadStart, {tc->comp.r0, sc->comp.r0, 0u, 0, 0, 0});
  if (!st || st->comp.status != Status::Ok || !st->exit.holds<ExitRun>()) return nullopt;
  return Worker{sc->comp.r0, tc->comp.r0, st->exit.get<ExitRun>().thread};
}
}  // namespace

QTEST(spent_budget_throttles_until_period_ends) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto init = *b.k->current_thread(CpuId::boot());
  const u64 t0 = b.hw.now_ns;
  auto w = start_worker(b, b.h.root_sched.raw(), 300u, 1000u, 0u);
  QREQUIRE(w.has_value() && w->tid != init);
  QEXPECT(b.hw.timers[0] && b.hw.timers[0]->ns == t0 + 300u);

  QEXPECT(runs(tick_to(b, t0 + 300u), init));
  QEXPECT(throttled_of(b, w->tid) != nullptr);
  QREQUIRE(b.hw.timers[0].has_value());
  const u64 period_end = b.hw.timers[0]->ns;
  QEXPECT(period_end == t0 + 300u + 1000u);

  QEXPECT(runs(tick_to(b, period_end - 1u), init));
  QEXPECT(runs(tick_to(b, period_end), w->tid));

  auto c = b.sys(syscall::kSchedInfo, {w->sched, 0u, 0, 0, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  QEXPECT(c->comp.r0 >= 300u);
  QEXPECT(c->comp.r1 == 1u);
}

QTEST(childs_run_time_counts_against_charged_parent) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto init = *b.k->current_thread(CpuId::boot());
  const u64 t0 = b.hw.now_ns;
  auto parent = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 400u, 10'000u, 0u, 0, 0});
  QREQUIRE(parent.has_value() && parent->comp.status == Status::Ok);
  auto w = start_worker(b, parent->comp.r0, 5'000u, 10'000u, 1u);
  QREQUIRE(w.has_value());
  QEXPECT(b.hw.timers[0] && b.hw.timers[0]->ns == t0 + 400u);

  QEXPECT(runs(tick_to(b, t0 + 400u), init));
  const auto* th = throttled_of(b, w->tid);
  QREQUIRE(th != nullptr);
  // Throttled on the parent (whose budget ran out), not on its own context.
  const auto* node = b.k->arenas().scheds.get_idx(th->charged);
  QREQUIRE(node != nullptr);
  QEXPECT(node->charged_children == 1u);
  QEXPECT(node->throttled_head == w->tid.idx);
}

QTEST(rebinding_throttled_thread_takes_it_off_list) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 t0 = b.hw.now_ns;
  auto w = start_worker(b, b.h.root_sched.raw(), 100u, 10'000u, 0u);
  QREQUIRE(w.has_value());
  QEXPECT(!runs(tick_to(b, t0 + 100u), w->tid));
  QREQUIRE(throttled_of(b, w->tid) != nullptr);
  QREQUIRE(status_of(b.sys(syscall::kSchedBind, {w->th, b.h.root_sched.raw(), 0, 0, 0, 0})) ==
           Status::Ok);
  const auto* ex = exec_of(b, w->tid);
  QREQUIRE(ex != nullptr);
  QEXPECT(ex->holds<ExecReady>() || ex->holds<ExecRunning>());
}

QTEST(reconfiguring_budget_releases_throttled_threads) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 t0 = b.hw.now_ns;
  auto w = start_worker(b, b.h.root_sched.raw(), 100u, 10'000u, 0u);
  QREQUIRE(w.has_value());
  (void)tick_to(b, t0 + 100u);
  QREQUIRE(throttled_of(b, w->tid) != nullptr);
  auto r = b.sys(syscall::kSchedConfigure, {w->sched, 1u, 0u, 0u, 0, 0});
  QREQUIRE(r.has_value() && r->comp.status == Status::Ok);
  QEXPECT(runs(r->exit, w->tid));
}

QTEST(sched_create_and_set_budget_policy_rules) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto budgeted = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 400u, 10'000u, 0u, 0, 0});
  QREQUIRE(budgeted.has_value() && budgeted->comp.status == Status::Ok);
  const u64 p = budgeted->comp.r0;
  // Under a budgeted parent: must charge it, and must have a budget.
  QEXPECT(status_of(b.sys(syscall::kSchedCreate, {p, 100u, 1'000u, 0u, 0, 0})) == Status::PolicyDenied);
  QEXPECT(status_of(b.sys(syscall::kSchedCreate, {p, 0u, 0u, 0x3u, 0, 0})) == Status::PolicyDenied);
  auto child = b.sys(syscall::kSchedCreate, {p, 100u, 1'000u, 1u, 0, 0});
  QREQUIRE(child.has_value() && child->comp.status == Status::Ok);
  // A charging child may not become unlimited; a non-charging one may.
  QEXPECT(status_of(b.sys(syscall::kSchedConfigure, {child->comp.r0, 1u, 0u, 0u, 0, 0})) ==
          Status::PolicyDenied);
  QEXPECT(status_of(b.sys(syscall::kSchedConfigure, {p, 1u, 0u, 0u, 0, 0})) == Status::Ok);
  // Under an unlimited parent anything goes.
  QEXPECT(status_of(b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0})) == Status::Ok);
}

QTEST(destroyed_parent_with_charged_children_is_retired_then_freed) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u32 base = b.k->arenas().scheds.live_count();
  auto p = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 400u, 10'000u, 0u, 0, 0});
  QREQUIRE(p.has_value() && p->comp.status == Status::Ok);
  auto c = b.sys(syscall::kSchedCreate, {p->comp.r0, 100u, 1'000u, 1u, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {p->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  // The handle is gone but the record stays while the child charges it.
  QEXPECT(status_of(b.sys(syscall::kSchedInfo, {p->comp.r0, 0u, 0, 0, 0, 0})) != Status::Ok);
  QEXPECT(b.k->arenas().scheds.live_count() == base + 2u);
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {c->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->arenas().scheds.live_count() == base);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(retired_parent_keeps_throttling_its_children) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto init = *b.k->current_thread(CpuId::boot());
  const u64 t0 = b.hw.now_ns;
  auto p = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 400u, 10'000u, 0u, 0, 0});
  QREQUIRE(p.has_value() && p->comp.status == Status::Ok);
  auto w = start_worker(b, p->comp.r0, 5'000u, 10'000u, 1u);
  QREQUIRE(w.has_value());
  // The worker (current) destroys the parent context: it is retired, still charged.
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {p->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(runs(tick_to(b, t0 + 400u), init));
  QREQUIRE(throttled_of(b, w->tid) != nullptr);
  // Destroying the child frees the retired parent and releases the thread throttled on it.
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {w->sched, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(throttled_of(b, w->tid) == nullptr);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(killing_a_throttled_thread_unlinks_it) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 t0 = b.hw.now_ns;
  auto dc = b.sys(syscall::kDomainCreate, {4u, 16u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  auto sc = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 100u, 10'000u, 0u, 0, 0});
  QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kSchedConfigure, {sc->comp.r0, 0u, 50u, 0, 0, 0})) == Status::Ok);
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate, {dc->comp.r0, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  auto st = b.sys(syscall::kThreadStart, {tc->comp.r0, sc->comp.r0, 0u, 0, 0, 0});
  QREQUIRE(st.has_value() && st->exit.holds<ExitRun>());
  const auto worker = st->exit.get<ExitRun>().thread;
  (void)tick_to(b, t0 + 100u);
  QREQUIRE(throttled_of(b, worker) != nullptr);
  QREQUIRE(status_of(b.sys(syscall::kDomainKill, {dc->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  for (u32 i = 0; i < 8; ++i) (void)tick_to(b, t0 + 200u + i);
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// TimeConstraint scheduling (Swift `TimeConstraintTests`) and workqueue feedback binding
// ---------------------------------------------------------------------------
namespace {
u64 new_sched(Booted& b) {
  auto r = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  return (r && r->comp.status == Status::Ok) ? r->comp.r0 : 0u;
}
Status set_tc(Booted& b, u64 s, u64 budget, u64 constraint, u64 period) {
  return status_of(b.sys(syscall::kSchedConfigure, {s, 2u, budget, constraint, period, 0}));
}
Optional<Exit> start_on(Booted& b, u64 sched) {
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate,
                  {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  if (!tc || tc->comp.status != Status::Ok) return nullopt;
  auto st = b.sys(syscall::kThreadStart, {tc->comp.r0, sched, 0u, 0, 0, 0});
  if (!st) return nullopt;
  return st->exit;
}
Completion info_class(Booted& b, u64 s) {
  auto r = b.sys(syscall::kSchedInfo, {s, 1u, 0, 0, 0, 0});
  return r ? r->comp : Completion{Status::Invalid, 0, 0, 0};
}
}  // namespace

QTEST(admission_bounds_summed_density) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 a = new_sched(b), bb = new_sched(b), c = new_sched(b);
  QREQUIRE(a != 0u && bb != 0u && c != 0u);
  QEXPECT(set_tc(b, a, 400u, 1000u, 2000u) == Status::Ok);
  QEXPECT(set_tc(b, bb, 300u, 1000u, 2000u) == Status::Ok);
  QEXPECT(set_tc(b, c, 1u, 1000u, 2000u) == Status::Conflict);
  QEXPECT(set_tc(b, a, 390u, 1000u, 2000u) == Status::Ok);
  QEXPECT(set_tc(b, c, 10u, 1000u, 2000u) == Status::Ok);
  QEXPECT(set_tc(b, a, 400u, 1000u, 2000u) == Status::Conflict);
  (void)b.sys(syscall::kSchedConfigure, {bb, 1u, 0u, 0u, 0, 0});
  QEXPECT(set_tc(b, a, 400u, 1000u, 2000u) == Status::Ok);
  QEXPECT(set_tc(b, bb, 400u, 1000u, 2000u) == Status::Conflict);
  (void)b.sys(syscall::kCapDestroy, {a, 0, 0, 0, 0, 0});
  QEXPECT(set_tc(b, bb, 400u, 1000u, 2000u) == Status::Ok);
}

QTEST(bound_threads_take_time_constraint_priority) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto init = *b.k->current_thread(CpuId::boot());
  const u64 s = new_sched(b);
  auto ex = start_on(b, s);
  QREQUIRE(ex.has_value());
  QEXPECT(runs(*ex, init));
  auto r = b.sys(syscall::kSchedConfigure, {s, 2u, 100u, 1000u, 2000u, 0});
  QREQUIRE(r.has_value() && r->comp.status == Status::Ok);
  QEXPECT(r->exit.holds<ExitRun>() && r->exit.get<ExitRun>().thread != init);
  const auto c = info_class(b, s);
  QEXPECT(c.r1 == kTimeConstraintPriority);
  QEXPECT(c.r2 == 1u);
}

QTEST(deadline_passed_without_budget_is_miss) {
  BootConfig cfg{};
  cfg.tc_density_ppm = 1'000'000u;
  Booted b(cfg);
  QREQUIRE(b.k.has_value());
  const u64 t0 = b.hw.now_ns;
  const u64 a = new_sched(b), bb = new_sched(b);
  QEXPECT(set_tc(b, a, 300u, 600u, 2000u) == Status::Ok);
  QEXPECT(set_tc(b, bb, 200u, 400u, 2000u) == Status::Ok);
  const auto init = *b.k->current_thread(CpuId::boot());
  auto ea = start_on(b, a);
  QREQUIRE(ea.has_value() && ea->holds<ExitRun>());
  const auto a_thread = ea->get<ExitRun>().thread;
  QREQUIRE(a_thread != init);
  (void)start_on(b, bb);

  const Exit e1 = tick_to(b, t0 + 300u);
  QREQUIRE(e1.holds<ExitRun>());
  const auto t1 = e1.get<ExitRun>().thread;
  QEXPECT(t1 != a_thread && t1 != init);
  QEXPECT(info_class(b, bb).r0 == 0u);
  (void)tick_to(b, t0 + 400u);
  QEXPECT(info_class(b, bb).r0 == 1u);
  (void)tick_to(b, t0 + 600u);
  QEXPECT(info_class(b, a).r0 == 0u);
  (void)tick_to(b, t0 + 900u);
  QEXPECT(info_class(b, bb).r0 == 1u);
}

QTEST(time_constraint_needs_the_ceiling_and_fixed_priority_reverts) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 s = new_sched(b);
  QREQUIRE(set_tc(b, s, 100u, 1000u, 2000u) == Status::Ok);
  QEXPECT(info_class(b, s).r1 == kTimeConstraintPriority);
  // Setting a fixed priority makes it a fixed, unlimited context again.
  QREQUIRE(status_of(b.sys(syscall::kSchedConfigure, {s, 0u, 20u, 0, 0, 0})) == Status::Ok);
  const auto c = info_class(b, s);
  QEXPECT(c.r0 == 0u && c.r1 == 20u && c.r2 == 0u);
  auto& arenas = const_cast<KernelArenas&>(b.k->arenas());
  for (usize i = 0; i < arenas.scheds.high_water(); ++i) {
    if (auto* sr = arenas.scheds.get_idx_mut(*SlotIdx<SchedTag>::from_raw(static_cast<u32>(i)))) {
      sr->ceiling.allow_time_constraint = false;
    }
  }
  QEXPECT(set_tc(b, s, 100u, 1000u, 2000u) == Status::PolicyDenied);
}

QTEST(workqueue_feedback_binds_and_clears) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 s = new_sched(b);
  auto sg = b.sys(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(sg.has_value() && sg->comp.status == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kSchedConfigure, {s, 3u, sg->comp.r0, 4u, 0, 0})) == Status::Ok);
  auto f = b.sys(syscall::kSchedInfo, {s, 2u, 0, 0, 0, 0});
  QREQUIRE(f.has_value() && f->comp.status == Status::Ok);
  QEXPECT(f->comp.r0 == 0u && f->comp.r1 == 0u && f->comp.r2 == 0u);
  // The signal must carry Raise.
  Array<u8, CopyItem::kSize> ci{};
  write_u64_le(Span<u8>(ci), 0x08, sg->comp.r0);
  write_u16_le(Span<u8>(ci), 0x04, SignalRights(SignalRight::Watch).bits);
  map_scratch(b);
  put(b, kScratchVa, Span<const u8>(ci));
  auto cp = b.sys(syscall::kCapCopy, {HandleId::self_handle().raw(), kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(cp.has_value() && cp->comp.r0 == 1u);
  Array<u8, CopyItem::kSize> back{};
  QREQUIRE(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa),
                          Span<u8>(back)));
  const u64 watch_only = read_u64_le(Span<u8>(back), 0x10);
  QEXPECT(status_of(b.sys(syscall::kSchedConfigure, {s, 3u, watch_only, 4u, 0, 0})) ==
          Status::NoRights);
  QEXPECT(status_of(b.sys(syscall::kSchedConfigure, {s, 4u, 0, 0, 0, 0})) == Status::Ok);
}

QTEST(admission_rounds_density_up) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 a = new_sched(b), c = new_sched(b);
  // 1/3 is 333333.3 ppm, counted as 333334; with 366667 ppm the sum is 700001 > 700000.
  QEXPECT(set_tc(b, a, 1u, 3u, 10u) == Status::Ok);
  QEXPECT(set_tc(b, c, 366'667u, 1'000'000u, 2'000'000u) == Status::Conflict);
  QEXPECT(set_tc(b, c, 366'666u, 1'000'000u, 2'000'000u) == Status::Ok);
}

QTEST(deadline_with_no_waiting_work_is_not_a_miss_and_arms_the_timer) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 t0 = b.hw.now_ns;
  const auto init = *b.k->current_thread(CpuId::boot());
  auto ws = b.sys(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  const u64 s = new_sched(b);
  QREQUIRE(set_tc(b, s, 200u, 400u, 2000u) == Status::Ok);
  auto ex = start_on(b, s);
  QREQUIRE(ex.has_value() && ex->holds<ExitRun>() && ex->get<ExitRun>().thread != init);
  // The TimeConstraint thread blocks at once; init runs. Its window (opened at t0) still has a
  // pending deadline at t0 + 400, so the timer is armed for it.
  const Exit blk = sim_entry(*b.k, b.hw, CpuId::boot(),
                             EntrySyscall{syscall::kWaitSetWait, {ws->comp.r0, kScratchVa, 1u, ~u64{0}, 0, 0}});
  QREQUIRE(runs(blk, init));
  QEXPECT(b.hw.timers[0] && b.hw.timers[0]->ns == t0 + 400u);
  (void)tick_to(b, t0 + 400u);
  QEXPECT(info_class(b, s).r0 == 0u);
}

// ---------------------------------------------------------------------------
// SMP (Swift `SmpTests`): kicks, blocking suspend, kill kicks
// ---------------------------------------------------------------------------
namespace {
Booted smp2() {
  BootConfig cfg{};
  cfg.cpus = 2;
  return Booted(cfg);
}
Optional<SyscallResult> sys_on(Booted& b, CpuId cpu, u32 num, Array<u64, 6> args) {
  return invoke_syscall(*b.k, b.hw, num, args, cpu);
}
// Creates a thread in SELF from `cpu` and starts it on `sched` (pinned to `pinned` if given).
u64 start_smp(Booted& b, CpuId cpu, u64 sched, Optional<u16> pinned) {
  const u64 base = b.cfg.user.base.raw;
  auto tc = sys_on(b, cpu, syscall::kThreadCreate,
                   {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  if (!tc || tc->comp.status != Status::Ok) return 0u;
  (void)sim_entry(*b.k, b.hw, cpu,
                  EntrySyscall{syscall::kThreadStart, {tc->comp.r0, sched, pinned ? 1u + *pinned : 0u, 0, 0, 0}});
  return tc->comp.r0;
}
std::vector<u16> kicks(const Booted& b) { return {b.hw.kicks.begin(), b.hw.kicks.end()}; }
}  // namespace

QTEST(thread_becoming_ready_kicks_idle_cpu) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  QEXPECT(sim_entry(*b.k, b.hw, CpuId{1}, EntryTimer{}).holds<ExitIdle>());
  QEXPECT(b.hw.kicks.empty());
  (void)start_smp(b, CpuId::boot(), b.h.root_sched.raw(), nullopt);
  QEXPECT(kicks(b) == std::vector<u16>{1});
  const Exit e = sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  QREQUIRE(e.holds<ExitRun>());
  QEXPECT(Optional<GenId<ThreadTag>>{e.get<ExitRun>().thread} != b.k->current_thread(CpuId::boot()));
  b.hw.kicks.clear();
  (void)sys_on(b, CpuId::boot(), syscall::kThreadYield, {0, 0, 0, 0, 0, 0});
  QEXPECT(b.hw.kicks.empty());
}

QTEST(higher_priority_wake_kicks_cpu_running_lower) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  (void)start_smp(b, CpuId::boot(), b.h.root_sched.raw(), Optional<u16>{1u});
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  const auto on1 = b.k->current_thread(CpuId{1});
  QREQUIRE(on1.has_value());
  b.hw.kicks.clear();
  auto hi = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(hi.has_value() && hi->comp.status == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kSchedConfigure, {hi->comp.r0, 0u, 60u, 0, 0, 0})) == Status::Ok);
  (void)start_smp(b, CpuId::boot(), hi->comp.r0, Optional<u16>{1u});
  QEXPECT(kicks(b) == std::vector<u16>{1});
  const Exit e = sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  QREQUIRE(e.holds<ExitRun>());
  QEXPECT(e.get<ExitRun>().thread != *on1);
}

QTEST(suspend_waits_until_target_leaves_cpu) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto init = *b.k->current_thread(CpuId::boot());
  const u64 th = start_smp(b, CpuId::boot(), b.h.root_sched.raw(), Optional<u16>{1u});
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  const auto victim = *b.k->current_thread(CpuId{1});
  b.hw.kicks.clear();
  const auto before = b.k->last_completion(init);

  const Exit e1 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadSuspend, {th, 0, 0, 0, 0, 0}});
  QEXPECT(e1.holds<ExitIdle>());
  QEXPECT(b.k->last_completion(init) == before);  // no completion yet
  QEXPECT(kicks(b) == std::vector<u16>{1});
  QEXPECT(b.k->current_thread(CpuId{1}) == victim);

  b.hw.kicks.clear();
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{}), init));
  const auto tok = b.k->last_completion(init);
  QREQUIRE(tok.has_value());
  QEXPECT(tok->status == Status::Ok);
  QEXPECT(!b.k->current_thread(CpuId::boot()).has_value());

  auto r = sys_on(b, CpuId{1}, syscall::kThreadReadState, {th, 0u, kScratchVa, 160u, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok);

  b.hw.kicks.clear();
  put(b, kScratchVa, Span<const u8>(close_item(tok->r0)));
  (void)sys_on(b, CpuId{1}, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  QEXPECT(b.hw.kicks.empty());
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId{1}, EntrySyscall{syscall::kThreadYield, {0, 0, 0, 0, 0, 0}}), victim));
}

QTEST(thread_not_running_stopped_without_waiting) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  const u64 th = start_smp(b, CpuId::boot(), b.h.root_sched.raw(), Optional<u16>{1u});
  auto r = sys_on(b, CpuId::boot(), syscall::kThreadSuspend, {th, 0, 0, 0, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::Ok);
  QEXPECT(sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{}).holds<ExitIdle>());
}

QTEST(thread_killed_while_running_elsewhere_kicks_its_cpu) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  auto dc = sys_on(b, CpuId::boot(), syscall::kDomainCreate, {4u, 16u, 0u, 0, 0, 0});
  QREQUIRE(dc.has_value() && dc->comp.status == Status::Ok);
  const u64 base = b.cfg.user.base.raw;
  auto tc = sys_on(b, CpuId::boot(), syscall::kThreadCreate, {dc->comp.r0, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(tc.has_value() && tc->comp.status == Status::Ok);
  (void)sys_on(b, CpuId::boot(), syscall::kThreadStart, {tc->comp.r0, b.h.root_sched.raw(), 2u, 0, 0, 0});
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  QREQUIRE(b.k->current_thread(CpuId{1}).has_value());
  b.hw.kicks.clear();
  (void)sys_on(b, CpuId::boot(), syscall::kDomainKill, {dc->comp.r0, 0, 0, 0, 0, 0});
  for (u32 i = 0; i < 20u && b.k->current_thread(CpuId{1}); ++i) {
    (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  }
  QEXPECT(!b.k->current_thread(CpuId{1}).has_value());
  const auto ks = kicks(b);
  QEXPECT(std::find(ks.begin(), ks.end(), u16{1}) != ks.end());
  QEXPECT(sim_entry(*b.k, b.hw, CpuId{1}, EntrySyscall{syscall::kThreadYield, {0, 0, 0, 0, 0, 0}}).holds<ExitIdle>());
}

// Swift 339fd33: a shared budget spent on one CPU must stop the thread another CPU runs on it,
// and a THREAD_SUSPEND waiter woken on a spent budget must not run.
namespace {
u64 smp_budgeted(Booted& b, u64 budget, u64 period) {
  const u64 s = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), budget, period, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kSchedConfigure, {s, 0u, 50u, 0, 0, 0});
  return s;
}
bool suspending(Booted& b, GenId<ThreadTag> tid) {
  const auto* ex = exec_of(b, tid);
  const auto* blk = ex ? ex->get_if<ExecBlocked>() : nullptr;
  return blk != nullptr && blk->reason.holds<BlockSuspending>();
}
}  // namespace

QTEST(a_budget_spent_on_one_cpu_kicks_the_cpu_still_running_on_it) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 s = smp_budgeted(b, 300u, 10'000u);
  (void)start_smp(b, CpuId::boot(), s, Optional<u16>{1u});
  const Exit eb = sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  QREQUIRE(eb.holds<ExitRun>());
  const auto tb = eb.get<ExitRun>().thread;
  (void)start_smp(b, CpuId::boot(), s, Optional<u16>{0u});
  const auto ta = *b.k->current_thread(CpuId::boot());
  QEXPECT(ta != tb);
  b.hw.kicks.clear();
  // CPU 0 alone spends the shared budget: A is throttled, and CPU 1 (still running B on the
  // same budget) must be kicked so B stops too.
  b.hw.advance_time(300u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(throttled_of(b, ta) != nullptr);
  const auto ks = kicks(b);
  QEXPECT(std::find(ks.begin(), ks.end(), u16{1}) != ks.end());
  QEXPECT(b.k->check_invariants().has_value());
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  QEXPECT(throttled_of(b, tb) != nullptr);
  QEXPECT(b.k->check_invariants().has_value());
}

// The relaxed check still holds for a CPU that has not been kicked: a thread running on a spent
// budget with no kick pending is a violation.
QTEST(a_running_thread_on_a_spent_budget_without_a_kick_is_a_violation) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 s = smp_budgeted(b, 300u, 10'000u);
  (void)start_smp(b, CpuId::boot(), s, Optional<u16>{0u});
  const auto a = *b.k->current_thread(CpuId::boot());
  b.hw.advance_time(100u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});  // charged, window open, kick answered
  QREQUIRE(b.k->current_thread(CpuId::boot()) == Optional<GenId<ThreadTag>>{a});
  QREQUIRE(b.k->check_invariants().has_value());
  auto& ar = const_cast<KernelArenas&>(b.k->arenas());
  SchedRecord* rec = nullptr;
  for (u32 i = 1; i < ar.scheds.capacity() && rec == nullptr; ++i) {
    auto* r = ar.scheds.get_idx_mut(SlotIdx<SchedTag>::from_raw(i).value());
    if (r != nullptr && r->replenish && r->replenish->period_end) rec = r;
  }
  QREQUIRE(rec != nullptr);
  rec->replenish->used = rec->replenish->budget;
  auto inv = b.k->check_invariants();
  QEXPECT(!inv.has_value() && inv.error() == InvariantError::BudgetViolation);
}

QTEST(a_suspend_waiter_woken_on_a_spent_budget_does_not_run) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 target = start_smp(b, CpuId::boot(), b.h.root_sched.raw(), Optional<u16>{1u});
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  const u64 s = smp_budgeted(b, 300u, 10'000u);
  (void)start_smp(b, CpuId::boot(), s, nullopt);
  const auto w = *b.k->current_thread(CpuId::boot());
  // W spends its whole budget, then waits for the target (running on CPU 1) to stop.
  b.hw.advance_time(300u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadSuspend, {target, 0, 0, 0, 0, 0}});
  QEXPECT(suspending(b, w));
  QEXPECT(b.k->current_thread(CpuId::boot()) != Optional<GenId<ThreadTag>>{w});
  // The target leaves CPU 1 and W is woken there: its budget is spent, so it must not run.
  const Exit e = sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  QEXPECT(!runs(e, w));
  QEXPECT(throttled_of(b, w) != nullptr);
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// IPC validation (Swift `IpcValidationTests`)
// ---------------------------------------------------------------------------
namespace {
constexpr u64 kMsgVa = kScratchVa + 0x200u;
void write_msg(Booted& b, const MsgBlock& m) { put(b, kMsgVa, Span<const u8>(m.to_bytes())); }
}  // namespace

QTEST(call_with_poll_would_block_and_leaves_nothing) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  write_msg(b, MsgBlock{});
  const u32 base = b.k->arenas().calls.live_count();
  auto c = b.sys(syscall::kIpcCall, {ep->comp.r0, kMsgVa, 0u, 0, 0, 0});
  QREQUIRE(c.has_value());
  QEXPECT(!c->exit.holds<ExitIdle>());
  QEXPECT(c->comp.status == Status::WouldBlock);
  QEXPECT(b.k->arenas().calls.live_count() == base);
}

QTEST(call_with_expired_deadline_times_out_and_leaves_nothing) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  b.hw.advance_time(1'000u);
  write_msg(b, MsgBlock{});
  const u64 past = b.hw.now_ns;
  const u32 base = b.k->arenas().calls.live_count();
  auto c = b.sys(syscall::kIpcCall, {ep->comp.r0, kMsgVa, past, 0, 0, 0});
  QREQUIRE(c.has_value());
  QEXPECT(c->comp.status == Status::TimedOut);
  QEXPECT(b.k->arenas().calls.live_count() == base);
}

QTEST(call_naming_one_handle_twice_with_a_move_is_refused_whole) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto other = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && other.has_value() && other->comp.status == Status::Ok);
  const u32 base = b.k->arenas().calls.live_count();
  for (u8 flags : {u8{0b01}, u8{0b10}, u8{0b11}}) {
    MsgBlock m{};
    m.cap_count = 2u;
    m.flags = flags;
    m.caps[0] = other->comp.r0;
    m.caps[1] = other->comp.r0;
    write_msg(b, m);
    auto c = b.sys(syscall::kIpcCall, {ep->comp.r0, kMsgVa, b.hw.now_ns + 1'000u, 0, 0, 0});
    QREQUIRE(c.has_value());
    QEXPECT(c->comp.status == Status::Invalid);
    QEXPECT(b.k->arenas().calls.live_count() == base);
    QEXPECT(status_of(b.sys(syscall::kCapInfo, {other->comp.r0, 0, 0, 0, 0, 0})) == Status::Ok);
  }
}

// ---------------------------------------------------------------------------
// Timeouts (Swift `TimeoutsTests`)
// ---------------------------------------------------------------------------
namespace {
void tick_by(Booted& b, u64 by) {
  b.hw.advance_time(by);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(b.k->check_invariants().has_value());
}
}  // namespace

QTEST(queued_call_timeout_withdraws_the_call) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  write_msg(b, MsgBlock{});
  const u32 before = b.k->arenas().calls.live_count();
  const Exit ex = sim_entry(*b.k, b.hw, CpuId::boot(),
                            EntrySyscall{syscall::kIpcCall, {ep->comp.r0, kMsgVa, b.hw.now_ns + 50u, 0, 0, 0}});
  QEXPECT(ex.holds<ExitIdle>());
  QEXPECT(b.k->arenas().calls.live_count() == before + 1u);
  tick_by(b, 100u);
  QEXPECT(b.k->arenas().calls.live_count() == before);
  auto r = b.sys(syscall::kIpcRecv, {ep->comp.r0, kScratchVa + 0x500u, 0u, 0, 0, 0});
  QREQUIRE(r.has_value());
  QEXPECT(r->comp.status == Status::WouldBlock);
}

QTEST(received_call_timeout_abandons_it_and_reply_fails) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const u64 base = b.cfg.user.base.raw;
  auto th = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  (void)b.sys(syscall::kThreadStart, {th->comp.r0, b.h.root_sched.raw(), 0u, 0, 0, 0});
  const u32 baseline = b.k->arenas().calls.live_count();
  auto y = b.sys(syscall::kThreadYield, {0, 0, 0, 0, 0, 0});
  QREQUIRE(y.has_value() && y->exit.holds<ExitRun>());
  const auto client = y->exit.get<ExitRun>().thread;
  write_msg(b, MsgBlock{});
  const Exit e2 = sim_entry(*b.k, b.hw, CpuId::boot(),
                            EntrySyscall{syscall::kIpcCall, {ep->comp.r0, kMsgVa, b.hw.now_ns + 50u, 0, 0, 0}});
  QREQUIRE(e2.holds<ExitRun>());
  QEXPECT(e2.get<ExitRun>().thread != client);
  auto c = b.sys(syscall::kIpcRecv, {ep->comp.r0, kScratchVa + 0x500u, 0u, 0, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  const u64 token = c->comp.r0;
  tick_by(b, 100u);
  write_msg(b, MsgBlock{});
  Array<u8, ReplyItem::kSize> ri{};
  write_u64_le(Span<u8>(ri), 0x08, token);
  write_u64_le(Span<u8>(ri), 0x10, kMsgVa);
  put(b, kScratchVa, Span<const u8>(ri));
  auto rep = b.sys(syscall::kIpcReply, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(rep.has_value());
  QEXPECT(rep->comp.r0 == 0u);
  put(b, kScratchVa, Span<const u8>(close_item(token)));
  (void)b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  QEXPECT(b.k->arenas().calls.live_count() == baseline);
}

QTEST(addr_wait_timeout_releases_the_record) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const Exit ex = sim_entry(*b.k, b.hw, CpuId::boot(),
                            EntrySyscall{syscall::kAddrWait, {0x2u, kScratchVa, 0u, b.hw.now_ns + 50u, 0, 0}});
  QEXPECT(ex.holds<ExitIdle>());
  QEXPECT(b.k->arenas().addr_recs.live_count() == 1u);
  tick_by(b, 100u);
  QEXPECT(b.k->arenas().addr_recs.live_count() == 0u);
}

QTEST(the_core_arms_the_timer_for_the_earliest_deadline) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  write_msg(b, MsgBlock{});
  const u64 dl = b.hw.now_ns + 500u;
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep->comp.r0, kMsgVa, dl, 0, 0, 0}});
  QEXPECT(b.hw.timers[0] && b.hw.timers[0]->ns == dl);
  tick_by(b, 1000u);
  QEXPECT(!b.hw.timers[0].has_value());
}

// ---------------------------------------------------------------------------
// Kill mid call (Swift `KillMidCallTests`)
// ---------------------------------------------------------------------------
namespace {
struct KmWorld {
  GenId<ThreadTag> init;
  u64 ep;
  u64 dom_h;
  SlotIdx<DomainTag> child;
  u64 child_ep;
  GenId<ThreadTag> child_thread;
};
const SlotIdx<DomainTag> kRootDom = SlotIdx<DomainTag>::from_raw(0).value();

void put_in(Booted& b, SlotIdx<DomainTag> dom, u64 va, Span<const u8> bytes) {
  QEXPECT(b.hw.write_user(dom, *UserPtr::from_raw(va), bytes).has_value());
}
// CAP_COPY of `h` (from `from`'s table) into the domain named by `dst`; returns the new handle.
u64 km_copy(Booted& b, SlotIdx<DomainTag> from, u64 dst, u64 h, u16 mask) {
  CopyItem it{};
  it.mask = mask;
  it.h = h;
  put_in(b, from, kScratchVa + 0x900u, Span<const u8>(it.to_bytes()));
  auto cr = b.sys(syscall::kCapCopy, {dst, kScratchVa + 0x900u, 1u, 0, 0, 0});
  QEXPECT(status_of(cr) == Status::Ok);
  Array<u8, CopyItem::kSize> raw{};
  QEXPECT(b.hw.read_user(from, *UserPtr::from_raw(kScratchVa + 0x900u), Span<u8>(raw)).has_value());
  return read_u64_le(Span<const u8>(raw), 0x10);
}
void km_run(Booted& b, GenId<ThreadTag> want) {
  for (u32 i = 0; i < 8u; ++i) {
    if (b.k->current_thread(CpuId::boot()) == want) return;
    (void)b.sys(syscall::kThreadYield);
  }
  QEXPECT(b.k->current_thread(CpuId::boot()) == want);
}
void km_drive(Booted& b, u32 n) {
  for (u32 i = 0; i < n; ++i) {
    (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
    QEXPECT(b.k->check_invariants().has_value());
  }
}
Optional<GenId<ThreadTag>> km_thread_of(Booted& b, SlotIdx<DomainTag> dom, Optional<GenId<ThreadTag>> skip1 = nullopt,
                                        Optional<GenId<ThreadTag>> skip2 = nullopt) {
  auto& ts = b.k->arenas().threads;
  for (u32 i = 0; i < ts.capacity(); ++i) {
    auto idx = SlotIdx<ThreadTag>::from_raw(i).value();
    const auto* t = ts.get_idx(idx);
    if (t == nullptr || t->domain.idx != dom) continue;
    auto id = ts.gen_id(idx);
    if (!id || id == skip1 || id == skip2) continue;
    return id;
  }
  return nullopt;
}
u64 km_ep_queued(Booted& b) {
  auto& es = b.k->arenas().endpoints;
  for (u32 i = 0; i < es.capacity(); ++i) {
    if (const auto* e = es.get_idx(SlotIdx<EndpointTag>::from_raw(i).value())) return e->queued;
  }
  return 999u;
}
void km_msg(Booted& b, SlotIdx<DomainTag> dom, u64 va) { put_in(b, dom, va, Span<const u8>(MsgBlock{}.to_bytes())); }

Optional<KmWorld> km_world(Booted& b) {
  map_scratch(b);
  const auto init = *b.k->current_thread(CpuId::boot());
  const u64 ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0})->comp.r0;
  auto dc = b.sys(syscall::kDomainCreate, {8u, 24u, 0u, 0, 0, 0});
  if (!dc || dc->comp.status != Status::Ok) return nullopt;
  const u64 dom_h = dc->comp.r0;
  Optional<SlotIdx<DomainTag>> child{};
  auto& ds = b.k->arenas().domains;
  for (u32 i = 0; i < ds.capacity() && !child; ++i) {
    auto idx = SlotIdx<DomainTag>::from_raw(i).value();
    if (const auto* d = ds.get_idx(idx); d != nullptr && d->parent.has_value()) child = idx;
  }
  if (!child) return nullopt;
  QEXPECT(b.hw.map_direct(*child, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'1000ull}}, PageProt::ReadWrite,
                   CoherenceClass::Cached)
              .has_value());
  const u64 child_ep = km_copy(b, kRootDom, dom_h, ep, 0b110u);
  const u64 base = b.cfg.user.base.raw;
  auto th = b.sys(syscall::kThreadCreate, {dom_h, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  if (!th || th->comp.status != Status::Ok) return nullopt;
  (void)b.sys(syscall::kThreadStart, {th->comp.r0, b.h.root_sched.raw(), 0u, 0, 0, 0});
  auto ct = km_thread_of(b, *child);
  if (!ct) return nullopt;
  return KmWorld{init, ep, dom_h, *child, child_ep, *ct};
}
void km_kill_and_drain(Booted& b, const KmWorld& w) {
  km_run(b, w.init);
  (void)b.sys(syscall::kDomainKill, {w.dom_h, 0, 0, 0, 0, 0});
  km_drive(b, 300u);
}
GenId<ThreadTag> km_spawn_root(Booted& b, const KmWorld& w, Optional<GenId<ThreadTag>> other = nullopt) {
  const u64 base = b.cfg.user.base.raw;
  auto th = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  (void)b.sys(syscall::kThreadStart, {th->comp.r0, b.h.root_sched.raw(), 0u, 0, 0, 0});
  return *km_thread_of(b, kRootDom, w.init, other);
}
bool km_failed_with(Booted& b, GenId<ThreadTag> t, Status st) {
  const auto* ex = exec_of(b, t);
  if (ex == nullptr || ex->holds<ExecBlocked>()) return false;
  auto c = b.k->last_completion(t);
  return c.has_value() && c->status == st;
}
}  // namespace

QTEST(killing_a_caller_with_a_queued_call_withdraws_it) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  const u32 baseline = b.k->arenas().calls.live_count();
  km_run(b, w->child_thread);
  km_msg(b, w->child, kScratchVa + 0x200u);
  (void)b.sys(syscall::kIpcCall, {w->child_ep, kScratchVa + 0x200u, ~0ull, 0, 0, 0});
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{}), w->init) ||
          b.k->current_thread(CpuId::boot()) == w->init);
  QEXPECT(b.k->arenas().calls.live_count() > baseline);
  km_kill_and_drain(b, *w);
  QEXPECT(b.k->arenas().calls.live_count() == baseline - 1u);  // the child thread's call record too
  QEXPECT(km_ep_queued(b) == 0u);
  QEXPECT(status_of(b.sys(syscall::kIpcRecv, {w->ep, kScratchVa + 0x500u, 0u, 0, 0, 0})) == Status::WouldBlock);
}

QTEST(killing_a_caller_whose_call_is_being_served_abandons_it) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  km_run(b, w->child_thread);
  km_msg(b, w->child, kScratchVa + 0x200u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {w->child_ep, kScratchVa + 0x200u, ~0ull, 0, 0, 0}});
  km_run(b, w->init);
  auto c = b.sys(syscall::kIpcRecv, {w->ep, kScratchVa + 0x500u, 0u, 0, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  const u64 token = c->comp.r0;
  (void)b.sys(syscall::kDomainKill, {w->dom_h, 0, 0, 0, 0, 0});
  km_drive(b, 300u);
  km_msg(b, kRootDom, kScratchVa + 0x800u);
  ReplyItem ri{};
  ri.token = token;
  ri.msg = kScratchVa + 0x800u;
  put(b, kScratchVa, Span<const u8>(ri.to_bytes()));
  auto rep = b.sys(syscall::kIpcReply, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(rep.has_value());
  QEXPECT(rep->comp.r0 == 0u);
  put(b, kScratchVa, Span<const u8>(close_item(token)));
  (void)b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  km_drive(b, 5u);
  QEXPECT(b.k->arenas().calls.live_count() == 1u);
}

QTEST(killing_a_server_fails_the_caller_it_was_serving) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  const auto caller = km_spawn_root(b, *w);
  km_run(b, caller);
  km_msg(b, kRootDom, kScratchVa + 0x200u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {w->ep, kScratchVa + 0x200u, ~0ull, 0, 0, 0}});
  km_run(b, w->child_thread);
  QEXPECT(status_of(b.sys(syscall::kIpcRecv, {w->child_ep, kScratchVa + 0x500u, 0u, 0, 0, 0})) == Status::Ok);
  km_kill_and_drain(b, *w);
  QEXPECT(km_failed_with(b, caller, Status::PeerDead));
}

QTEST(killing_the_owner_of_an_endpoint_fails_every_caller_and_returns_moved_caps) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  const auto t2 = km_spawn_root(b, *w);
  const auto t3 = km_spawn_root(b, *w, t2);
  const u32 baseline = b.k->arenas().calls.live_count();
  const u64 root_in_child = km_copy(b, kRootDom, w->dom_h, HandleId::self_handle().raw(), DomainRights::all().bits);
  km_run(b, w->child_thread);
  const u64 ch_ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0})->comp.r0;
  const u64 root_ep = km_copy(b, w->child, root_in_child, ch_ep, 0b10u);
  km_run(b, w->init);
  const u64 sig = b.sys(syscall::kSignalCreate)->comp.r0;
  km_run(b, t2);
  km_msg(b, kRootDom, kScratchVa + 0x200u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {root_ep, kScratchVa + 0x200u, ~0ull, 0, 0, 0}});
  km_run(b, t3);
  MsgBlock mv{};
  mv.cap_count = 1u;
  mv.caps[0] = sig;
  mv.rights[0] = 0b10u;
  mv.flags = 1u;
  put(b, kScratchVa + 0x400u, Span<const u8>(mv.to_bytes()));
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {root_ep, kScratchVa + 0x400u, ~0ull, 0, 0, 0}});
  km_run(b, w->child_thread);
  QEXPECT(status_of(b.sys(syscall::kIpcRecv, {ch_ep, kScratchVa + 0x500u, 0u, 0, 0, 0})) == Status::Ok);
  km_run(b, w->init);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {sig, 0, 0, 0, 0, 0})) != Status::Ok);
  km_kill_and_drain(b, *w);
  QEXPECT(km_failed_with(b, t2, Status::PeerDead));
  QEXPECT(km_failed_with(b, t3, Status::PeerDead));
  QEXPECT(b.k->arenas().calls.live_count() == baseline - 1u);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {sig, 0, 0, 0, 0, 0})) == Status::Ok);
}

QTEST(a_failed_receive_leaves_the_call_queued_with_its_moved_cap_intact) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  const auto t2 = km_spawn_root(b, *w);
  const u64 sig = b.sys(syscall::kSignalCreate)->comp.r0;
  km_run(b, t2);
  MsgBlock mv{};
  mv.cap_count = 1u;
  mv.caps[0] = sig;
  mv.rights[0] = 0b10u;
  mv.flags = 1u;
  put(b, kScratchVa + 0x400u, Span<const u8>(mv.to_bytes()));
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {w->ep, kScratchVa + 0x400u, ~0ull, 0, 0, 0}});
  km_run(b, w->init);
  QEXPECT(km_ep_queued(b) == 1u);
  QEXPECT(status_of(b.sys(syscall::kIpcRecv, {w->ep, kScratchVa + 0x10'0000u, 0u, 0, 0, 0})) != Status::Ok);
  QEXPECT(km_ep_queued(b) == 1u);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {sig, 0, 0, 0, 0, 0})) != Status::Ok);
  auto ok = b.sys(syscall::kIpcRecv, {w->ep, kScratchVa + 0x500u, 0u, 0, 0, 0});
  QREQUIRE(ok.has_value());
  QEXPECT(ok->comp.status == Status::Ok);
  QEXPECT(ok->comp.r2 == 1u);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {sig, 0, 0, 0, 0, 0})) != Status::Ok);
}

QTEST(destroying_an_endpoint_wakes_threads_blocked_receiving_on_it) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  const auto t2 = km_spawn_root(b, *w);
  km_run(b, t2);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcRecv, {w->ep, kScratchVa + 0x500u, ~0ull, 0, 0, 0}});
  const auto* ex = exec_of(b, t2);
  QREQUIRE(ex != nullptr && ex->holds<ExecBlocked>() && ex->get<ExecBlocked>().reason.holds<BlockIpcReceive>());
  km_run(b, w->init);
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {w->ep, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(km_failed_with(b, t2, Status::PeerDead));
}

QTEST(a_fault_queued_on_a_destroyed_endpoint_moves_on_instead_of_failing_the_syscall) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  QEXPECT(status_of(b.sys(syscall::kFaultBind, {w->dom_h, w->ep, 0, 0, 0, 0})) == Status::Ok);
  km_run(b, w->child_thread);
  FaultInfo fi{};
  fi.fault_class = FaultClass::Breakpoint;
  fi.pc = b.cfg.user.base.raw + 0x2'0004u;
  fi.code = 0xCCu;
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryFault{fi});
  QEXPECT(b.k->check_invariants().has_value());
  km_run(b, w->init);
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {w->ep, 0, 0, 0, 0, 0})) == Status::Ok);
  km_drive(b, 300u);
  const auto* d = b.k->arenas().domains.get_idx(w->child);
  QEXPECT(d == nullptr || d->phase != DomainPhase::Alive);
}

// ---------------------------------------------------------------------------
// Run-queue arrival (Swift `sysThreadYield`, `preempt`, `wakeThreadWithCompletion`, resume):
// with time frozen the arrival rule alone decides which equal-priority thread runs next.
// ---------------------------------------------------------------------------
namespace {
struct Spawned {
  u64 h;
  GenId<ThreadTag> tid;
};
Optional<Spawned> rq_spawn(Booted& b) {
  auto& ts = b.k->arenas().threads;
  std::vector<u32> before{};
  for (u32 i = 0; i < ts.capacity(); ++i) {
    if (ts.get_idx(SlotIdx<ThreadTag>::from_raw(i).value()) != nullptr) before.push_back(i);
  }
  const u64 base = b.cfg.user.base.raw;
  auto tc = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  if (!tc || tc->comp.status != Status::Ok) return nullopt;
  for (u32 i = 0; i < ts.capacity(); ++i) {
    auto idx = SlotIdx<ThreadTag>::from_raw(i).value();
    if (ts.get_idx(idx) != nullptr && std::find(before.begin(), before.end(), i) == before.end()) {
      return Spawned{tc->comp.r0, *ts.gen_id(idx)};
    }
  }
  return nullopt;
}
Status rq_start(Booted& b, const Spawned& t, u64 sched) {
  return status_of(b.sys(syscall::kThreadStart, {t.h, sched, 0u, 0, 0, 0}));
}
Exit rq_on_boot(Booted& b, u32 num, Array<u64, 6> args) {
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{num, args});
  QEXPECT(b.k->check_invariants().has_value());
  return e;
}
}  // namespace

QTEST(a_woken_thread_keeps_a_later_arrival_than_now) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 root = b.h.root_sched.raw();
  const auto init = *b.k->current_thread(CpuId::boot());
  auto a = rq_spawn(b);  // lower index than C: on an arrival tie A would win
  auto c = rq_spawn(b);
  QREQUIRE(a.has_value() && c.has_value());
  QREQUIRE(rq_start(b, *a, root) == Status::Ok);
  QREQUIRE(runs(rq_on_boot(b, syscall::kThreadYield, {}), a->tid));           // init at t+1
  QREQUIRE(runs(rq_on_boot(b, syscall::kThreadYield, {}), init));            // A at t+1, init wins the tie
  QREQUIRE(runs(rq_on_boot(b, syscall::kThreadYield, {}), a->tid));           // init at t+2
  QREQUIRE(runs(rq_on_boot(b, syscall::kAddrWait, {0x2u, kScratchVa, 0u, ~0ull, 0, 0}), init));  // A waits, arrival t+1
  QREQUIRE(rq_start(b, *c, root) == Status::Ok);                              // C arrives at t
  auto w = b.sys(syscall::kAddrWake, {0u, kScratchVa, 0u, 0, 0, 0});
  QREQUIRE(w.has_value() && w->comp.status == Status::Ok && w->comp.r0 == 1u);
  // A keeps t+1 (not now = t), so C (arrived at t) runs first.
  QEXPECT(runs(rq_on_boot(b, syscall::kThreadYield, {}), c->tid));
}

QTEST(a_preempted_thread_requeues_at_now_ahead_of_a_later_index) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto init = *b.k->current_thread(CpuId::boot());
  auto q = rq_spawn(b);
  auto h = rq_spawn(b);
  QREQUIRE(q.has_value() && h.has_value());
  QREQUIRE(rq_start(b, *q, b.h.root_sched.raw()) == Status::Ok);  // Q at t
  const u64 hi = new_sched(b);
  QREQUIRE(status_of(b.sys(syscall::kSchedConfigure, {hi, 0u, 60u, 0, 0, 0})) == Status::Ok);
  QREQUIRE(runs(rq_on_boot(b, syscall::kThreadStart, {h->h, hi, 0u, 0, 0, 0}), h->tid));  // preempts init
  // init was re-queued at now = t: it ties with Q and wins on index (now + 1 would put Q first).
  QEXPECT(runs(rq_on_boot(b, syscall::kAddrWait, {0x2u, kScratchVa, 0u, ~0ull, 0, 0}), init));
}

QTEST(a_resumed_thread_keeps_its_arrival) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 root = b.h.root_sched.raw();
  auto c = rq_spawn(b);  // lower index
  auto t = rq_spawn(b);
  QREQUIRE(c.has_value() && t.has_value());
  QREQUIRE(rq_start(b, *t, root) == Status::Ok);  // T arrives at t0
  b.hw.advance_time(100u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(rq_start(b, *c, root) == Status::Ok);  // C arrives at t0 + 100
  auto sp = b.sys(syscall::kThreadSuspend, {t->h, 0u, 0, 0, 0, 0});
  QREQUIRE(sp.has_value() && sp->comp.status == Status::Ok);
  put(b, kScratchVa, Span<const u8>(close_item(sp->comp.r0)));
  QREQUIRE(status_of(b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})) == Status::Ok);
  // T kept t0, so it runs before C although C has the lower index.
  QEXPECT(runs(rq_on_boot(b, syscall::kThreadYield, {}), t->tid));
}

// Swift `SettleSuspendTests.settleSyscallWaitsUntilContinuationFinishes`
QTEST(settle_syscall_waits_until_continuation_finishes) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  const auto init = *b.k->current_thread(CpuId::boot());
  const u64 th = start_smp(b, CpuId::boot(), b.h.root_sched.raw(), Optional<u16>{1u});
  QREQUIRE(sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{}).holds<ExitRun>());
  const auto before = b.k->last_completion(init);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadSuspend, {th, 1u, 0, 0, 0, 0}});
  QEXPECT(b.k->last_completion(init) == before);  // the caller blocks until the target settles
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{}), init));
  const auto done = b.k->last_completion(init);
  QREQUIRE(done.has_value());
  QEXPECT(done->status == Status::Ok);
  QEXPECT(done->r0 != 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// Teardown (Swift `TeardownTests`)
// ---------------------------------------------------------------------------
QTEST(child_domain_kill_drains_handles_and_returns_budget) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto used = [&] { return b.k->arenas().domains.get_idx(kRootDom)->budget.objects.used().raw; };
  const u32 before = used();
  auto c = b.sys(syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  const u64 base = b.cfg.user.base.raw;
  auto th = b.sys(syscall::kThreadCreate, {c->comp.r0, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.r0 != 0u);
  (void)b.sys(syscall::kDomainKill, {c->comp.r0, 0, 0, 0, 0, 0});
  km_drive(b, 200u);
  bool child_alive = false;
  auto& ds = b.k->arenas().domains;
  for (u32 i = 0; i < ds.capacity(); ++i) {
    const auto* d = ds.get_idx(SlotIdx<DomainTag>::from_raw(i).value());
    if (d != nullptr && d->parent.has_value() && d->phase != DomainPhase::Dead) child_alive = true;
  }
  QEXPECT(!child_alive);
  QEXPECT(b.k->arenas().threads.live_count() == 1u);
  QEXPECT(used() >= before);
}

QTEST(memory_mapped_by_a_bounded_parent_survives_the_child_and_stays_charged_to_it) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  const CpuId c1{1};
  map_scratch(b);
  auto ca = b.sys(syscall::kDomainCreate, {16u, 32u, 0u, 0, 0, 0});
  QREQUIRE(ca.has_value() && ca->comp.status == Status::Ok);
  const u64 a_h = ca->comp.r0, a_region = ca->comp.r1;
  const u64 base = b.cfg.user.base.raw;
  auto th = b.sys(syscall::kThreadCreate, {a_h, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  (void)b.sys(syscall::kThreadStart, {th->comp.r0, b.h.root_sched.raw(), 2u, 0, 0, 0});
  QREQUIRE(sim_entry(*b.k, b.hw, c1, EntryCrossCpu{}).holds<ExitRun>());
  const u64 a_own_region = km_copy(b, kRootDom, a_h, a_region, static_cast<u16>(RegionRights::all().bits & ~u16(RegionRight::Destroy)));
  const auto a_dom = b.k->arenas().threads.get_idx(b.k->current_thread(c1)->idx)->domain.idx;
  QEXPECT(b.hw.map_direct(a_dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'2000ull}}, PageProt::ReadWrite, CoherenceClass::Cached)
              .has_value());

  auto cb = sys_on(b, c1, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(cb.has_value() && cb->comp.status == Status::Ok);
  const u64 b_h = cb->comp.r0;
  auto cm = sys_on(b, c1, syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0u, b_h, 0, 0});
  QREQUIRE(cm.has_value() && cm->comp.status == Status::Ok);
  const u64 mem_h = cm->comp.r0;
  MapItem mi{};
  mi.prot = u8(PageProt::ReadWrite);
  mi.backing = mem_h;
  mi.pages = 2u;
  mi.va_page = 0x4000u;
  put_in(b, a_dom, kScratchVa, Span<const u8>(mi.to_bytes()));
  auto cmap = sys_on(b, c1, syscall::kRegionMap, {a_own_region, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(cmap.has_value() && cmap->comp.r0 == 1u);
  Array<u8, MapItem::kSize> out{};
  QREQUIRE(b.hw.read_user(a_dom, *UserPtr::from_raw(kScratchVa), Span<u8>(out)).has_value());
  const u64 mapped_va = read_u64_le(Span<const u8>(out), 0x20);
  put_in(b, a_dom, kScratchVa, Span<const u8>(close_item(mem_h)));
  auto ccl = sys_on(b, c1, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(ccl.has_value() && ccl->comp.r0 == 1u);

  (void)sys_on(b, c1, syscall::kDomainKill, {b_h, 0, 0, 0, 0, 0});
  for (u32 i = 0; i < 50u; ++i) (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(b.k->check_invariants().has_value());

  u32 owned_by_a = 0;
  auto& ms = b.k->arenas().memories;
  for (u32 i = 0; i < ms.capacity(); ++i) {
    const auto* m = ms.get_idx(SlotIdx<MemoryTag>::from_raw(i).value());
    if (m != nullptr && m->owner == a_dom) ++owned_by_a;
  }
  QEXPECT(owned_by_a == 1u);
  auto a_used = [&] {
    const auto* d = b.k->arenas().domains.get_idx(a_dom);
    return std::pair<u32, u32>{d->budget.frames.used().raw, d->budget.objects.used().raw};
  };
  const auto before = a_used();
  RangeItem ri{};
  ri.va = mapped_va;
  ri.pages = 2u;
  put_in(b, a_dom, kScratchVa, Span<const u8>(ri.to_bytes()));
  auto cun = sys_on(b, c1, syscall::kRegionUnmap, {a_own_region, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(cun.has_value());
  QEXPECT(cun->comp.r0 == 1u);
  const auto after = a_used();
  QEXPECT(before.first - after.first == 2u);
  QEXPECT(before.second - after.second == 2u);
}

// Swift `CapDirectoryTests.handlesResolveAcrossDirectoryLevels`
QTEST(handles_resolve_across_directory_levels) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto cs = b.sys(syscall::kSignalCreate);
  QREQUIRE(cs.has_value() && cs->comp.status == Status::Ok);
  const u64 sig = cs->comp.r0;
  std::vector<u64> handles{sig};
  constexpr u32 n = 40u;
  for (u32 round = 0; round < 16u; ++round) {
    std::vector<u8> buf{};
    for (u32 i = 0; i < n; ++i) {
      CopyItem it{};
      it.mask = u16(SignalRight::Watch);
      it.h = sig;
      const auto bytes = it.to_bytes();
      buf.insert(buf.end(), bytes.begin(), bytes.end());
    }
    put(b, kScratchVa, Span<const u8>(buf.data(), buf.size()));
    QREQUIRE(status_of(b.sys(syscall::kCapCopy, {HandleId::self_handle().raw(), kScratchVa, n, 0, 0, 0})) == Status::Ok);
    std::vector<u8> raw(buf.size());
    QREQUIRE(b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(raw.data(), raw.size())).has_value());
    for (u32 i = 0; i < n; ++i) handles.push_back(read_u64_le(Span<const u8>(raw.data(), raw.size()), i * CopyItem::kSize + 0x10u));
  }
  QEXPECT(handles.size() > 600u);
  for (u64 h : handles) QEXPECT(status_of(b.sys(syscall::kCapInfo, {h, 0, 0, 0, 0, 0})) == Status::Ok);
}

// Swift `RegionTreeTests.placementIsFirstFitAndTheTreeStaysBalanced`
QTEST(placement_is_first_fit_and_the_tree_stays_balanced) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  constexpr u64 kPage = 4096u;
  const auto reg_idx = SlotIdx<RegionTag>::from_raw(0).value();
  const auto reg = b.k->arenas().regions.get_idx(reg_idx)->range;
  auto cm = b.sys(syscall::kMemCreate, {96u, u64(PageProt::ReadWrite), 0u, 0u, 0, 0});
  QREQUIRE(cm.has_value() && cm->comp.status == Status::Ok);
  const u64 mem = cm->comp.r0;
  u64 seed = 0x9E37'79B9'7F4A'7C15ull;
  auto rnd = [&]() -> u64 {
    seed = seed * 6364136223846793005ull + 1442695040888963407ull;
    return seed >> 33;
  };
  auto children = [&]() {
    std::vector<std::pair<u64, u64>> out{};
    auto& mp = b.k->arenas().mappings;
    for (u32 i = 0; i < mp.capacity(); ++i) {
      const auto* r = mp.get_idx(SlotIdx<MapRecTag>::from_raw(i).value());
      if (r != nullptr && r->region == reg_idx) out.emplace_back(r->va_range.base.raw, r->va_range.end().raw);
    }
    auto& rg = b.k->arenas().regions;
    for (u32 i = 0; i < rg.capacity(); ++i) {
      const auto* r = rg.get_idx(SlotIdx<RegionTag>::from_raw(i).value());
      if (r != nullptr && r->parent == Optional<SlotIdx<RegionTag>>{reg_idx}) out.emplace_back(r->range.base.raw, r->range.end().raw);
    }
    std::sort(out.begin(), out.end());
    return out;
  };
  auto first_fit = [&](u64 len) -> Optional<u64> {
    u64 cursor = reg.base.raw;
    for (auto [lo, hi] : children()) {
      if (cursor + len <= lo) return cursor;
      cursor = cursor > hi ? cursor : hi;
    }
    return cursor + len <= reg.end().raw ? Optional<u64>{cursor} : nullopt;
  };
  std::vector<std::pair<u64, u32>> live{};
  usize max_live = 0;
  for (u32 step = 0; step < 900u; ++step) {
    const bool grow = live.size() < 70u && (rnd() % 100u < 62u || live.empty());
    if (grow) {
      const u32 pages = u32(1u + rnd() % 3u);
      const auto want = first_fit(u64(pages) * kPage);
      MapItem it{};
      it.prot = u8(PageProt::ReadWrite);
      it.backing = mem;
      it.backing_page = u32(rnd() % 90u);
      it.pages = pages;
      it.va_page = ~0ull;
      put(b, kScratchVa, Span<const u8>(it.to_bytes()));
      QEXPECT(status_of(b.sys(syscall::kRegionMap, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})) == Status::Ok);
      Array<u8, MapItem::kSize> raw{};
      QREQUIRE(b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(raw)).has_value());
      const u64 va = read_u64_le(Span<const u8>(raw), 0x20);
      if (!(want && va == *want)) std::fprintf(stderr, "  step %u: placed %llx, first fit %llx\n", step, (unsigned long long)va, want ? (unsigned long long)*want : 0ull);
      QEXPECT(want && va == *want);
      live.emplace_back(va, pages);
    } else {
      const usize i = usize(rnd() % live.size());
      const auto [va, pages] = live[i];
      live[i] = live.back();
      live.pop_back();
      if (rnd() % 3u == 0u) {
        RangeItem p{};
        p.prot = u8(PageProt::ReadOnly);
        p.va = va;
        p.pages = pages;
        put(b, kScratchVa, Span<const u8>(p.to_bytes()));
        QEXPECT(status_of(b.sys(syscall::kRegionProtect, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})) == Status::Ok);
      }
      RangeItem u{};
      u.va = va;
      u.pages = pages;
      put(b, kScratchVa, Span<const u8>(u.to_bytes()));
      QEXPECT(status_of(b.sys(syscall::kRegionUnmap, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})) == Status::Ok);
    }
    max_live = live.size() > max_live ? live.size() : max_live;
  }
  QEXPECT(max_live >= 60u);
}

// ---------------------------------------------------------------------------
// Swift invariants (J): each new check fires on the corruption it names.
// ---------------------------------------------------------------------------
namespace {
InvariantError inv_err(Booted& b) {
  auto r = b.k->check_invariants();
  return r.has_value() ? InvariantError{0} : r.error();
}
ThreadActive* active_of(Booted& b, GenId<ThreadTag> t) {
  auto& ar = const_cast<KernelArenas&>(b.k->arenas());
  auto* rec = ar.threads.get_idx_mut(t.idx);
  return rec ? rec->lifecycle.get_if<ThreadActive>() : nullptr;
}
}  // namespace

QTEST(invariant_scheduling_inversion_on_a_stale_queued_level) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto t = rq_spawn(b);
  QREQUIRE(t.has_value() && rq_start(b, *t, b.h.root_sched.raw()) == Status::Ok);
  auto& ar = const_cast<KernelArenas&>(b.k->arenas());
  auto* rec = ar.threads.get_idx_mut(t->tid.idx);
  const Priority saved = rec->prio.base;
  rec->prio.base = Priority{static_cast<u8>(saved.raw + 1u)};
  QEXPECT(inv_err(b) == InvariantError::SchedulingInversion);
  rec->prio.base = saved;
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(invariant_dangling_block_reason) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto ep = b.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  auto t = rq_spawn(b);
  QREQUIRE(ep.has_value() && t.has_value() && rq_start(b, *t, b.h.root_sched.raw()) == Status::Ok);
  QREQUIRE(runs(rq_on_boot(b, syscall::kThreadYield, {}), t->tid));
  (void)rq_on_boot(b, syscall::kIpcRecv, {ep->comp.r0, kScratchVa + 0x500u, ~0ull, 0, 0, 0});
  auto* act = active_of(b, t->tid);
  QREQUIRE(act != nullptr && act->exec.holds<ExecBlocked>());
  const ExecState saved = act->exec;
  auto& br = act->exec.get<ExecBlocked>().reason.get<BlockIpcReceive>();
  br.endpoint = GenId<EndpointTag>{br.endpoint.idx, br.endpoint.gen.next().value()};
  QEXPECT(inv_err(b) == InvariantError::DanglingBlockReason);
  act->exec = saved;
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(invariant_stopping_without_kick) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto t = rq_spawn(b);
  QREQUIRE(t.has_value() && rq_start(b, *t, b.h.root_sched.raw()) == Status::Ok);
  auto* act = active_of(b, t->tid);
  QREQUIRE(act != nullptr);
  act->stop = StopStopping{0u, false};  // zero tokens keeps the stop-count check quiet
  QEXPECT(inv_err(b) == InvariantError::StoppingWithoutKick);
  act->stop = StopRunning{};
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(invariant_cpu_not_kicked) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  const u64 th = start_smp(b, CpuId::boot(), b.h.root_sched.raw(), Optional<u16>{0u});
  QREQUIRE(th != 0u);
  QREQUIRE(b.k->check_invariants().has_value());
  auto& ar = const_cast<KernelArenas&>(b.k->arenas());
  for (u32 i = 0; i < ar.threads.capacity(); ++i) {
    auto* rec = ar.threads.get_idx_mut(SlotIdx<ThreadTag>::from_raw(i).value());
    const auto* act = rec ? rec->lifecycle.get_if<ThreadActive>() : nullptr;
    if (act != nullptr && act->exec.holds<ExecReady>()) rec->placement = PlacementPinned{CpuId{1}};
  }
  QEXPECT(inv_err(b) == InvariantError::CpuNotKicked);
}

QTEST(invariant_budget_violation) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto cs = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x3u, 0, 0});  // charges root
  QREQUIRE(cs.has_value() && cs->comp.status == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kSchedConfigure, {cs->comp.r0, 1u, 1'000'000u, 10'000'000u, 0, 0})) == Status::Ok);
  auto& ar = const_cast<KernelArenas&>(b.k->arenas());
  SchedRecord* rec = nullptr;
  for (u32 i = 1; i < ar.scheds.capacity() && rec == nullptr; ++i) {
    auto* r = ar.scheds.get_idx_mut(SlotIdx<SchedTag>::from_raw(i).value());
    if (r != nullptr && r->replenish) rec = r;
  }
  QREQUIRE(rec != nullptr);
  rec->replenish->used = Duration{rec->replenish->budget.ns + 1u};
  QEXPECT(inv_err(b) == InvariantError::BudgetViolation);
  rec->replenish->used = Duration{0};
  QEXPECT(b.k->check_invariants().has_value());
  const u64 saved_rt = rec->runtime_ns;
  rec->runtime_ns = ar.scheds.get_idx(*rec->charge_parent)->runtime_ns + 1u;  // a child ahead of its parent
  QEXPECT(inv_err(b) == InvariantError::BudgetViolation);
  rec->runtime_ns = saved_rt;
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(invariant_budget_violation_runnable_on_a_spent_chain) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto cs = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x3u, 0, 0});
  QREQUIRE(cs.has_value() && cs->comp.status == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kSchedConfigure, {cs->comp.r0, 1u, 1'000'000u, 10'000'000u, 0, 0})) == Status::Ok);
  QREQUIRE(start_on(b, cs->comp.r0).has_value());  // a ready thread on the budgeted context
  QREQUIRE(b.k->check_invariants().has_value());
  auto& ar = const_cast<KernelArenas&>(b.k->arenas());
  SchedRecord* rec = nullptr;
  for (u32 i = 1; i < ar.scheds.capacity() && rec == nullptr; ++i) {
    auto* r = ar.scheds.get_idx_mut(SlotIdx<SchedTag>::from_raw(i).value());
    if (r != nullptr && r->replenish) rec = r;
  }
  QREQUIRE(rec != nullptr);
  const Replenishment saved = *rec->replenish;
  rec->replenish->used = rec->replenish->budget;
  rec->replenish->period_end = Instant{b.hw.now_ns + 1'000'000u};
  QEXPECT(inv_err(b) == InvariantError::BudgetViolation);
  *rec->replenish = saved;
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(invariant_budget_violation_time_constraint) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 s = new_sched(b);
  QREQUIRE(set_tc(b, s, 1'000'000u, 10'000'000u, 10'000'000u) == Status::Ok);
  auto& ar = const_cast<KernelArenas&>(b.k->arenas());
  SchedRecord* rec = nullptr;
  for (u32 i = 1; i < ar.scheds.capacity() && rec == nullptr; ++i) {
    auto* r = ar.scheds.get_idx_mut(SlotIdx<SchedTag>::from_raw(i).value());
    if (r != nullptr && r->tc) rec = r;
  }
  QREQUIRE(rec != nullptr);
  QEXPECT(b.k->check_invariants().has_value());
  const Constraint saved = *rec->tc;
  rec->tc->budget = rec->tc->constraint;  // density 100% > 70% x 1 cpu
  QEXPECT(inv_err(b) == InvariantError::BudgetViolation);
  *rec->tc = saved;
  rec->tc->period_end = Instant{100u};
  rec->tc->pending_deadline = Instant{200u};  // a deadline past the window
  QEXPECT(inv_err(b) == InvariantError::BudgetViolation);
  *rec->tc = saved;
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// Hardware agreement (Swift `HwAgreementTests`)
// ---------------------------------------------------------------------------
namespace {
std::pair<u32, u64> boot_ro_page(Booted& b) {
  for (const auto& [va, page] : b.hw.spaces.at(0u)) {
    if (page.prot == PageProt::ReadOnly && !b.hw.direct.contains(std::pair<u32, u64>{0u, va})) return {0u, va};
  }
  return {~0u, 0u};
}
}  // namespace

QTEST(a_fresh_machine_agrees_with_its_hardware) {
  Booted b;
  QREQUIRE(b.k.has_value());
  QEXPECT(!hw_disagreement(*b.k, b.hw).has_value());
}

QTEST(a_page_hardware_holds_that_no_mapping_covers_is_caught) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const PhysFrame f = b.hw.spaces.at(0u).begin()->second.frame;
  b.hw.spaces[0u][0x7777'0000'0000ull] = MappedPage{f, PageProt::ReadWrite, false};
  QEXPECT(hw_disagreement(*b.k, b.hw) == Optional<u8>{1u});
}

QTEST(a_different_frame_is_caught) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto [space, va] = boot_ro_page(b);
  QREQUIRE(space != ~0u);
  b.hw.spaces[space][va].frame = PhysFrame{PhysAddr{b.hw.spaces[space][va].frame.addr.raw + 0x1000u}};
  QEXPECT(hw_disagreement(*b.k, b.hw) == Optional<u8>{2u});
}

QTEST(wider_permission_than_the_mapping_is_caught) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto [space, va] = boot_ro_page(b);
  QREQUIRE(space != ~0u);
  b.hw.spaces[space][va].prot = PageProt::ReadWrite;
  QEXPECT(hw_disagreement(*b.k, b.hw) == Optional<u8>{4u});
}

QTEST(an_iommu_entry_no_loan_accounts_for_is_caught) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const PhysFrame f = b.hw.spaces.begin()->second.begin()->second.frame;
  b.hw.iommu_maps[0u][0x40u] = IoMapEntry{f, DeviceAccess::ReadWrite};
  QEXPECT(hw_disagreement(*b.k, b.hw) == Optional<u8>{6u});
}

// An interrupted suspend waiter (checked against the Swift kernel): it completes INTERRUPTED;
// the target still stops, held by the token the waiter's domain now owns.
// C++ deviation from Swift, which leaves the token open and the target stopped for good: the
// waiter never learned the handle, so the interrupted suspend is undone.
QTEST(an_interrupted_suspend_waiter_completes_interrupted_and_leaves_no_token) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 root = b.h.root_sched.raw();
  const u64 bh = start_smp(b, CpuId::boot(), root, Optional<u16>{1u});
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  const auto b_tid = *b.k->current_thread(CpuId{1});
  const u64 ah = start_smp(b, CpuId::boot(), root, nullopt);
  const auto init = *b.k->current_thread(CpuId::boot());
  const Exit y = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  QREQUIRE(y.holds<ExitRun>());
  const auto a_tid = y.get<ExitRun>().thread;
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadSuspend, {bh, 0, 0, 0, 0, 0}}), init));
  auto ta = b.sys(syscall::kThreadSuspend, {ah, 0, 0, 0, 0, 0});
  QREQUIRE(ta.has_value() && ta->comp.status == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kThreadInterrupt, {ah, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->arenas().suspends.live_count() == 1u);  // only init's token on A
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{}), b_tid));
  put(b, kScratchVa, Span<const u8>(close_item(ta->comp.r0)));
  QREQUIRE(status_of(b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}}), a_tid));
  QEXPECT(b.k->last_completion(a_tid)->status == Status::Interrupted);
  const auto* bx = active_of(b, b_tid);
  QREQUIRE(bx != nullptr);
  QEXPECT(bx->stop.holds<StopRunning>() && bx->exec.holds<ExecRunning>());
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// HwAndAddrTests (DMA) and IoFaultsTests.
// ---------------------------------------------------------------------------
namespace {
u64 boot_hold(Booted& b) { return b.h.lease_hold.raw(); }  // Swift `m.boot.bootLeaseHold`
u32 free_frames(Booted& b) { return b.k->arenas().frames.free_count(); }
usize iommu_count(Booted& b, u32 ctx) {
  auto it = b.hw.iommu_maps.find(ctx);
  return it == b.hw.iommu_maps.end() ? 0u : it->second.size();
}
Status close_h(Booted& b, u64 h) {
  put(b, kScratchVa, Span<const u8>(close_item(h)));
  auto r = b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  return (r && r->comp.r0 == 1u) ? Status::Ok : Status::Invalid;
}
struct Loaned { u64 stream; u64 mem; u64 loan; u32 free; };
Loaned loaned_stream(Booted& b) {
  map_scratch(b);
  const u64 hold = boot_hold(b);
  const u64 stream = b.sys(syscall::kHwMint, {hold, 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 mem = b.sys(syscall::kMemCreate, {2u, static_cast<u64>(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  auto at = b.sys(syscall::kDmaAttach, {stream, mem, 0u, 0x100u, 2u, 0u});
  QEXPECT(at.has_value() && at->comp.status == Status::Ok);
  return Loaned{stream, mem, at ? at->comp.r0 : 0u, free_frames(b)};
}
}  // namespace

QTEST(dma_attach_detach_and_fail_closed_quarantine) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 stream = b.sys(syscall::kHwMint, {boot_hold(b), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 mem = b.sys(syscall::kMemCreate, {2u, static_cast<u64>(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 clone = b.sys(syscall::kMemCloneCow, {mem, 0xFFu, 0, 0, 0, 0})->comp.r0;
  const u32 before = free_frames(b);
  auto at = b.sys(syscall::kDmaAttach, {stream, mem, 0u, 0x100u, 2u, 1u});
  QREQUIRE(at.has_value() && at->comp.status == Status::Ok);
  // The attach breaks CoW on the shared pages: 2 new frames.
  QEXPECT(free_frames(b) == before - 2u);
  QEXPECT(iommu_count(b, 0u) == 2u);
  QEXPECT(close_h(b, at->comp.r0) == Status::Ok);
  QEXPECT(iommu_count(b, 0u) == 0u);
  const u32 quarantined = free_frames(b);
  (void)close_h(b, mem);
  QEXPECT(free_frames(b) == quarantined);  // pinned until the quarantine is released
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {stream, clone, 0u, 0x200u, 1u, 0u})) == Status::Quarantined);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {stream, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(free_frames(b) == quarantined + 2u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(dma_detach_keeps_pins_until_invalidation_drains) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const Loaned l = loaned_stream(b);
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {l.mem, 0, 0, 0, 0, 0})) == Status::Ok);
  b.hw.pending_io_sync = true;
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Busy);
  QEXPECT(iommu_count(b, 0u) == 0u);
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Busy);
  QEXPECT(b.k->check_invariants().has_value());
  b.hw.pending_io_sync = false;
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(free_frames(b) == l.free + 2u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(quarantine_release_waits_for_invalidation_drain) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const Loaned l = loaned_stream(b);
  b.hw.pending_io_sync = true;
  QEXPECT(close_h(b, l.loan) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {l.stream, 1u, 0, 0, 0, 0})) == Status::Busy);
  QEXPECT(b.k->check_invariants().has_value());
  b.hw.pending_io_sync = false;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {l.stream, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(loaned_pages_are_never_shared_with_clone) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const Loaned l = loaned_stream(b);
  const u64 clone = b.sys(syscall::kMemCloneCow, {l.mem, 0xFFu, 0, 0, 0, 0})->comp.r0;
  QEXPECT(free_frames(b) == l.free - 2u);
  for (u64 h : {clone, l.mem}) QEXPECT(status_of(b.sys(syscall::kCapDestroy, {h, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(free_frames(b) == l.free + 2u);
  QEXPECT(b.k->check_invariants().has_value());
}

// DM3 (outcomes checked against the Swift kernel): attach needs the memory's Read right, Write
// for a writable access, and an IOVA range clear of every loan on the stream in any state.
QTEST(dma_attach_rights_and_overlap_with_a_detaching_loan) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const Loaned l = loaned_stream(b);
  const u64 ro = b.sys(syscall::kMemCreate, {1u, static_cast<u64>(PageProt::ReadOnly), 0, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {l.stream, ro, 0u, 0x300u, 1u, 1u})) == Status::NoRights);
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {l.stream, ro, 0u, 0x300u, 1u, 0u})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kCapAttenuate,  // in place
                          {l.mem, (MemoryRights(MemoryRight::Dma) | MemoryRights(MemoryRight::Write)).bits, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {l.stream, l.mem, 0u, 0x400u, 1u, 0u})) == Status::NoRights);
  // A loan whose detach is still pending keeps its IOVA range.
  b.hw.pending_io_sync = true;
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Busy);
  const u64 m2 = b.sys(syscall::kMemCreate, {2u, static_cast<u64>(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {l.stream, m2, 0u, 0x101u, 1u, 0u})) == Status::Conflict);
  b.hw.pending_io_sync = false;
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {l.stream, m2, 0u, 0x101u, 1u, 0u})) == Status::Ok);
  QEXPECT(b.k->check_invariants().has_value());
}

// The per-entry sweep never finishes a polled detach, even while it is walking other loans (here
// a closed loan, which counts as draining).
QTEST(the_sweep_leaves_a_polled_detach_to_its_caller) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const Loaned l = loaned_stream(b);
  const u64 m2 = b.sys(syscall::kMemCreate, {1u, static_cast<u64>(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  auto other = b.sys(syscall::kDmaAttach, {l.stream, m2, 0u, 0x200u, 1u, 0u});
  QREQUIRE(other.has_value() && other->comp.status == Status::Ok);
  b.hw.pending_io_sync = true;
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Busy);
  QEXPECT(close_h(b, other->comp.r0) == Status::Ok);
  b.hw.pending_io_sync = false;
  QREQUIRE(status_of(b.sys(syscall::kTimeNow, {})) == Status::Ok);
  QEXPECT(b.k->arenas().loans.live_count() == 2u);
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {l.loan, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->arenas().loans.live_count() == 1u);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {l.stream, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->arenas().loans.live_count() == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

// WAITSET_WATCH seeds no initial bits for a stream (Swift), even a quarantined one with no fault.
QTEST(watching_a_quarantined_stream_seeds_no_fault_bit) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const Loaned l = loaned_stream(b);
  QEXPECT(close_h(b, l.loan) == Status::Ok);  // quarantines the stream
  const u64 ws = b.sys(syscall::kWaitSetCreate, {})->comp.r0;
  WatchItem w{};
  w.source = l.stream; w.key = 5u; w.mask = EventBits::stream_fault().raw;
  put(b, kScratchVa, Span<const u8>(w.to_bytes()));
  QEXPECT(b.sys(syscall::kWaitSetWatch, {ws, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  auto wv = b.sys(syscall::kWaitSetWait, {ws, kScratchVa, 8u, 0u, 0, 0});
  QREQUIRE(wv.has_value());
  QEXPECT(!(wv->comp.status == Status::Ok && wv->comp.r0 > 0u));
}

namespace {
struct IoRig { u64 stream; u64 waitset; SlotIdx<DeviceCtxTag> ctx; };
IoRig make_io_rig(Booted& b) {
  map_scratch(b);
  LeaseSpecWire sw{};
  sw.mmio_base[0] = 0x1000'0000ull;
  sw.mmio_len[0] = 0x4000u;
  sw.rid_lo = 0x0100u; sw.rid_hi = 0x0100u;
  sw.bus_lo = 1u; sw.bus_hi = 1u;
  sw.msi_budget = 4u;
  sw.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasBus;
  sw.object_quota = 16u;
  put(b, kScratchVa, Span<const u8>(sw.to_bytes()));
  const u64 manage = b.sys(syscall::kLeaseMint, {boot_hold(b), kScratchVa, 0, 0, 0, 0})->comp.r0;
  const u64 hold = b.sys(syscall::kLeaseGrant, {manage, LeaseRights(LeaseRight::Dma).bits, 0, 0, 0, 0})->comp.r0;
  const u64 stream = b.sys(syscall::kHwMint, {hold, 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 ws = b.sys(syscall::kWaitSetCreate, {})->comp.r0;
  WatchItem w{};
  w.source = stream; w.key = 77u; w.mask = EventBits::stream_fault().raw;
  put(b, kScratchVa, Span<const u8>(w.to_bytes()));
  QEXPECT(b.sys(syscall::kWaitSetWatch, {ws, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  SlotIdx<DeviceCtxTag> ctx = *SlotIdx<DeviceCtxTag>::from_raw(0);
  for (u32 i = 0; i < b.k->arenas().streams.capacity(); ++i) {
    if (const auto* s = b.k->arenas().streams.get_idx(*SlotIdx<StreamTag>::from_raw(i))) { ctx = s->device_ctx; break; }
  }
  return IoRig{stream, ws, ctx};
}
Completion squery(Booted& b, u64 s, u64 sel) {
  auto r = b.sys(syscall::kStreamQuery, {s, sel, 0, 0, 0, 0});
  return r ? r->comp : Completion{Status::Invalid, 0, 0, 0};
}
}  // namespace

QTEST(io_fault_is_counted_reported_and_signalled) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const IoRig r = make_io_rig(b);
  b.hw.io_faults.push_back(IoFault{r.ctx, Iova{0xDEAD'0000ull}, Direction::Write, 7u});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryIoFault{});
  const Completion f1 = squery(b, r.stream, 0);
  QEXPECT(f1.r0 == 1u && f1.r1 == 0xDEAD'0000ull && f1.r2 == (u64{1} << 32));
  QEXPECT(squery(b, r.stream, 1).r0 == 7u);
  auto wv = b.sys(syscall::kWaitSetWait, {r.waitset, kScratchVa, 8u, 0u, 0, 0});
  QREQUIRE(wv.has_value() && wv->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> raw{};
  QREQUIRE(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa), raw).has_value());
  const EventRecord ev = EventRecord::from_bytes(raw);
  QEXPECT(ev.key == 77u && ev.bits == EventBits::stream_fault().raw);
  b.hw.io_faults.push_back(IoFault{r.ctx, Iova{0x1000u}, Direction::Read, 9u});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryIoFault{});
  const Completion f2 = squery(b, r.stream, 0);
  QEXPECT(f2.r0 == 2u && f2.r1 == 0x1000u && f2.r2 == 0u);
}

QTEST(io_fault_burst_taken_a_bounded_amount_at_a_time) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const IoRig r = make_io_rig(b);
  for (u64 i = 0; i < 10u; ++i) b.hw.io_faults.push_back(IoFault{r.ctx, Iova{0x1000u * (i + 1u)}, Direction::Read, 1u});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryIoFault{});
  QEXPECT(squery(b, r.stream, 0).r0 == 4u);  // workK
  QEXPECT(b.hw.notified > 0u);
  while (!b.hw.io_faults.empty()) (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryIoFault{});
  const Completion f = squery(b, r.stream, 0);
  QEXPECT(f.r0 == 10u && f.r1 == 0x1000u * 10u);
}

QTEST(io_fault_for_unknown_context_is_dropped) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const IoRig r = make_io_rig(b);
  b.hw.io_faults.push_back(IoFault{*SlotIdx<DeviceCtxTag>::from_raw(40), Iova{0x5000u}, Direction::Write, 3u});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryIoFault{});
  QEXPECT(squery(b, r.stream, 0).r0 == 0u);
}

// ---------------------------------------------------------------------------
// BootInfoTests
// ---------------------------------------------------------------------------
namespace {
BootInfo read_boot_info(Booted& b) {
  Array<u8, BootInfo::kSize> raw{};
  QEXPECT(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), b.h.boot_info_va, raw).has_value());
  return BootInfo::from_bytes(raw);
}
}  // namespace

QTEST(init_starts_with_boot_info_naming_boot_resources) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 va = b.h.boot_info_va.raw();
  QEXPECT(va != 0u && va >= b.cfg.user.base.raw && va < b.cfg.user.end().raw && va % 4096u == 0u);
  const BootInfo info = read_boot_info(b);
  QEXPECT(info.magic == kBootMagic && info.abi_version == kAbiVersion);
  QEXPECT(info.size == BootInfo::kSize && info.granule == 4096u && info.cpus == b.cfg.cpus);
  QEXPECT(info.user_lo == b.cfg.user.base.raw && info.user_hi == b.cfg.user.end().raw);
  QEXPECT(info.self_domain == b.h.self_domain.raw());
  QEXPECT(info.root_region == b.h.root_region.raw());
  QEXPECT(info.root_sched == b.h.root_sched.raw());
  QEXPECT(info.pci.manage == b.h.root_lease.raw());
  QEXPECT(info.pci.hold == b.h.lease_hold.raw());
  QEXPECT(info.pci.mmio_base[0] == 0x1000'0000u && info.pci.mmio_len[0] == 0x0100'0000u);
  for (usize i = 1; i < 4; ++i) QEXPECT(info.pci.mmio_base[i] == 0u && info.pci.mmio_len[i] == 0u);
  QEXPECT(info.pci_rid_lo == 0u && info.pci_rid_hi == 0xFFFFu);
  QEXPECT(info.pci_bus_lo == 0u && info.pci_bus_hi == 255u);
  QEXPECT((info.pci_flags & BootInfo::kPciMsi) != 0u);
  QEXPECT((info.pci_flags & BootInfo::kPciWired) != 0u);
  QEXPECT(((info.pci_flags & BootInfo::kPciMastersConfined) != 0u) == b.hw.io_caps().confines);
  QEXPECT(info.board == BootLease::absent());
  QEXPECT(info.config_trap == 0u);
  for (usize i = 0; i < 4; ++i) QEXPECT(info.port_traps[i] == 0u);
  QEXPECT(info.root_image == 0u && info.root_image_len == 0u);
  for (usize i = 0; i < 4; ++i) QEXPECT(info.entropy[i] == 0u);
  QEXPECT(info.entropy_len == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

// Swift root-table order (`Kernel.swift:294-324`, `ThreadOps.swift:127`): self, root region,
// root sched, init thread, boot lease manage (copy|manage|watch), boot lease hold (all but manage).
QTEST(boot_handles_follow_the_swift_root_table_order) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 order[] = {b.h.root_region.raw(), b.h.root_sched.raw(), b.h.init_thread.raw(),
                       b.h.root_lease.raw(), b.h.lease_hold.raw()};
  for (usize i = 1; i < 5; ++i) QEXPECT((order[i] & 0xFFFF'FFFFu) == (order[i - 1] & 0xFFFF'FFFFu) + 1u);
  auto info = [&](u64 h) { auto r = b.sys(syscall::kCapInfo, {h, 0, 0, 0, 0, 0}); return r ? r->comp : Completion{}; };
  QEXPECT((info(b.h.root_lease.raw()).r1 & 0xFFFFu) == 0x0Du);
  QEXPECT((info(b.h.lease_hold.raw()).r1 & 0xFFFFu) == 0x3FBu);
  QEXPECT(info(b.h.init_thread.raw()).status == Status::Ok);
  // The boot lease spec (Swift `createBootLease`): ports 0x100-0x3FF, wires 0-63, 32 MSIs.
  auto q = [&](u64 sel, u64 idx) { auto r = b.sys(syscall::kLeaseQuery, {b.h.lease_hold.raw(), sel, idx, 0, 0, 0}); return r ? r->comp : Completion{}; };
  const Completion port = q(6, 0);
  QEXPECT(port.r0 == 0x100u && port.r1 == 0x3FFu && port.r2 == 1u);
  QEXPECT(q(6, 1).r2 == 0u);
  const Completion wire = q(7, 0);
  QEXPECT(wire.r0 == 0u && wire.r1 == 63u && wire.r2 == 1u);
  QEXPECT(q(4, 0).r0 == 32u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(boot_info_page_is_read_only_and_leaves_no_handle_behind) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto dom = SlotIdx<DomainTag>::from_raw(0).value();
  const u64 va = b.h.boot_info_va.raw();
  auto mp = b.hw.lookup_mapping(dom, va);
  QREQUIRE(mp.has_value());
  QEXPECT(mp->prot == PageProt::ReadOnly);
  const u8 one = 1u;
  QEXPECT(!b.hw.write_user(dom, b.h.boot_info_va, Span<const u8>(&one, 1)).has_value());
  usize with_handles = 0;
  for (u32 i = 0; i < b.k->arenas().memories.capacity(); ++i) {
    if (const auto* m = b.k->arenas().memories.get_idx(*SlotIdx<MemoryTag>::from_raw(i)); m && m->handle_refs > 0) ++with_handles;
  }
  QEXPECT(with_handles == 0u);
  map_scratch(b);
  RangeItem rw{};
  rw.prot = static_cast<u8>(PageProt::ReadWrite); rw.va = va; rw.pages = 1u;
  put(b, kScratchVa, Span<const u8>(rw.to_bytes()));
  QEXPECT(b.sys(syscall::kRegionProtect, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 0u);
  QEXPECT(b.hw.lookup_mapping(dom, va)->prot == PageProt::ReadOnly);
  RangeItem un{};
  un.va = va; un.pages = 1u;
  put(b, kScratchVa, Span<const u8>(un.to_bytes()));
  QEXPECT(b.sys(syscall::kRegionUnmap, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(b.k->arenas().memories.live_count() == 0u);
}

// IpcValidation case 4: lease handle counts survive copy, transfer and attenuation.
QTEST(lease_handle_counts_survive_copy_transfer_and_attenuation) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 hold = b.h.lease_hold.raw();
  const u16 rights = static_cast<u16>(b.sys(syscall::kCapInfo, {hold, 0, 0, 0, 0, 0})->comp.r1 & 0xFFFFu);
  const u64 selfh = HandleId::self_handle().raw();
  auto new_h = [&](u32 number, u64 h) -> u64 {
    CopyItem it{};
    it.mask = rights; it.h = h;
    put(b, kScratchVa + 0x900u, Span<const u8>(it.to_bytes()));
    auto c = b.sys(number, {selfh, kScratchVa + 0x900u, 1u, 0, 0, 0});
    QEXPECT(c.has_value() && c->comp.status == Status::Ok);
    Array<u8, CopyItem::kSize> raw{};
    QEXPECT(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa + 0x900u), raw).has_value());
    return read_u64_le(Span<const u8>(raw), 0x10);
  };
  const u64 copy = new_h(syscall::kCapCopy, hold);
  QEXPECT(b.k->check_invariants().has_value());
  const u64 moved = new_h(syscall::kCapTransfer, copy);
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(status_of(b.sys(syscall::kCapAttenuate, {moved, 0u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->check_invariants().has_value());
  const LeaseRecord* lease = nullptr;
  for (u32 i = 0; i < b.k->arenas().leases.capacity() && lease == nullptr; ++i) {
    lease = b.k->arenas().leases.get_idx(*SlotIdx<LeaseTag>::from_raw(i));
  }
  QREQUIRE(lease != nullptr);
  QEXPECT(lease->holder_handles == 1u);
}

// ---------------------------------------------------------------------------
// LEASE_MINT / LEASE_GRANT (values checked against the Swift kernel)
// ---------------------------------------------------------------------------
namespace {
Completion lease_mint(Booted& b, u64 parent, u32 quota, u16 rid, u16 msi = 0u,
                      SlotIdx<DomainTag> dom = SlotIdx<DomainTag>::from_raw(0).value()) {
  LeaseSpecWire sw{};
  sw.rid_lo = rid; sw.rid_hi = rid;
  sw.msi_budget = msi;
  sw.flags = LeaseSpecWire::kFlagHasRid;
  sw.object_quota = quota;
  QEXPECT(b.hw.write_user(dom, *UserPtr::from_raw(kScratchVa), Span<const u8>(sw.to_bytes())).has_value());
  auto r = b.sys(syscall::kLeaseMint, {parent, kScratchVa, 0, 0, 0, 0});
  return r ? r->comp : Completion{Status::Invalid, 0, 0, 0};
}
u64 rights_of(Booted& b, u64 h) {
  auto r = b.sys(syscall::kCapInfo, {h, 0, 0, 0, 0, 0});
  return r ? (r->comp.r1 & 0xFFFFu) : 0u;
}
}  // namespace

QTEST(lease_mint_charges_the_parent_quota_plus_one_and_checks_overlap_first) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 hold = b.h.lease_hold.raw();
  const Completion a = lease_mint(b, hold, 30u, 1u);
  QREQUIRE(a.status == Status::Ok);
  QEXPECT(rights_of(b, a.r0) == 0x0Du);                                // copy|manage|watch
  QEXPECT(lease_mint(b, hold, 33u, 2u).status == Status::BudgetExceeded);  // 31 + 34 > 64
  QEXPECT(lease_mint(b, hold, 32u, 3u).status == Status::Ok);              // 31 + 33 = 64
  QEXPECT(lease_mint(b, hold, 100u, 1u).status == Status::Conflict);       // overlap before budgets
  QEXPECT(lease_mint(b, hold, 0u, 1u, 100u).status == Status::Conflict);
  QEXPECT(lease_mint(b, a.r0, 1u, 1u).status == Status::NoRights);         // a manager cannot mint
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(lease_grant_is_once_while_minted_and_capped_by_grantable) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const Completion a = lease_mint(b, b.h.lease_hold.raw(), 30u, 1u);
  QREQUIRE(a.status == Status::Ok);
  auto q = [&](u64 h, u64 sel) { auto r = b.sys(syscall::kLeaseQuery, {h, sel, 0, 0, 0, 0}); return r ? r->comp : Completion{}; };
  QEXPECT(q(a.r0, 0).r0 == 1u);  // minted
  QEXPECT(q(b.h.lease_hold.raw(), 0).r0 == 2u);  // the boot lease is held
  auto g = b.sys(syscall::kLeaseGrant, {a.r0, 0x3FFu, 0, 0, 0, 0});
  QREQUIRE(g.has_value() && g->comp.status == Status::Ok);
  QEXPECT(rights_of(b, g->comp.r0) == 0x3FBu);
  QEXPECT(q(a.r0, 0).r0 == 2u);  // held
  QEXPECT(status_of(b.sys(syscall::kLeaseGrant, {a.r0, 0x3FFu, 0, 0, 0, 0})) == Status::LeaseEnding);
  QEXPECT(status_of(b.sys(syscall::kLeaseGrant, {a.r0, 0x400u, 0, 0, 0, 0})) == Status::Invalid);  // mask first
  QEXPECT(status_of(b.sys(syscall::kLeaseGrant, {b.h.root_lease.raw(), 0x3FFu, 0, 0, 0, 0})) == Status::LeaseEnding);
  const Completion hc = q(a.r0, 5);
  QEXPECT(hc.r0 == 1u && hc.r1 == 1u && hc.r2 == 0u);  // (holders, managers, 0)
  // A grandchild minted through a holder without MintPart cannot grant it.
  const u64 narrow = km_copy(b, kRootDom, HandleId::self_handle().raw(), g->comp.r0,
                             (LeaseRights(LeaseRight::Hold) | LeaseRights(LeaseRight::MintChild) |
                              LeaseRights(LeaseRight::Mmio)).bits);
  const Completion gc = lease_mint(b, narrow, 2u, 1u);
  QREQUIRE(gc.status == Status::Ok);
  auto gg = b.sys(syscall::kLeaseGrant, {gc.r0, 0x3FFu, 0, 0, 0, 0});
  QREQUIRE(gg.has_value() && gg->comp.status == Status::Ok);
  QEXPECT(rights_of(b, gg->comp.r0) == (LeaseRights(LeaseRight::Copy) | LeaseRights(LeaseRight::Hold) |
                                        LeaseRights(LeaseRight::Watch) | LeaseRights(LeaseRight::MintChild) |
                                        LeaseRights(LeaseRight::Mmio)).bits);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(lease_handle_counts_track_manager_handles) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const Completion a = lease_mint(b, b.h.lease_hold.raw(), 4u, 1u);
  QREQUIRE(a.status == Status::Ok);
  auto q5 = [&]() { auto r = b.sys(syscall::kLeaseQuery, {a.r0, 5u, 0, 0, 0, 0}); return r ? r->comp : Completion{}; };
  QEXPECT(q5().r1 == 1u);
  const u64 c = km_copy(b, kRootDom, HandleId::self_handle().raw(), a.r0, 0x0Du);
  QEXPECT(q5().r1 == 2u);
  QEXPECT(status_of(b.sys(syscall::kCapAttenuate, {c, LeaseRights(LeaseRight::Watch).bits, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(q5().r1 == 1u);
  QEXPECT(b.k->check_invariants().has_value());
}

// L3: leases and their hardware objects charge the lease, never the minting domain; the lease's
// own use (recounted by the invariant) goes up and back down.
QTEST(lease_objects_do_not_charge_the_domain) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto w = km_world(b);
  QREQUIRE(w.has_value());
  const u64 hold_c = km_copy(b, kRootDom, w->dom_h, b.h.lease_hold.raw(), 0x3FBu);
  km_run(b, w->child_thread);
  const auto used = [&]() { return b.k->arenas().domains.get_idx(w->child)->budget.objects.used().raw; };
  const u32 before = used();
  LeaseSpecWire sw{};
  sw.mmio_base[0] = 0x1000'0000u; sw.mmio_len[0] = 0x4000u;
  sw.rid_lo = 0x0100u; sw.rid_hi = 0x0103u;
  sw.bus_lo = 1u; sw.bus_hi = 1u;
  sw.msi_budget = 2u;
  sw.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasBus;
  sw.object_quota = 8u;
  put_in(b, w->child, kScratchVa, Span<const u8>(sw.to_bytes()));
  auto lm = b.sys(syscall::kLeaseMint, {hold_c, kScratchVa, 0, 0, 0, 0});
  QREQUIRE(lm.has_value() && lm->comp.status == Status::Ok);
  auto g = b.sys(syscall::kLeaseGrant, {lm->comp.r0, 0x3FFu, 0, 0, 0, 0});
  QREQUIRE(g.has_value() && g->comp.status == Status::Ok);
  const u64 l = g->comp.r0;
  auto lq = [&](u64 sel) { return b.sys(syscall::kLeaseQuery, {l, sel, 0, 0, 0, 0})->comp; };
  Array<u64, 5> hs{};
  usize nh = 0;
  auto mint = [&](u32 n, u64 a1, u64 a2 = 0, u64 a3 = 0, u64 a4 = 0) {
    auto r = b.sys(n, {l, a1, a2, a3, a4, 0});
    QEXPECT(r.has_value() && r->comp.status == Status::Ok);
    if (r && nh < hs.size()) hs[nh++] = r->comp.r0;
  };
  mint(syscall::kHwMint, 0u, 0x1000'0000u, 0x1000u);  // window
  mint(syscall::kHwMint, 1u, 0u);                       // MSI line
  mint(syscall::kHwMint, 3u, 0x0101u);                  // stream
  mint(syscall::kHwMint, 4u);                           // config trap
  mint(syscall::kPartMint, 0x0102u, 0x3u, 1u);          // part
  QEXPECT(used() == before);
  QEXPECT(lq(4).r0 == 1u);  // one MSI left
  QEXPECT(b.k->check_invariants().has_value());
  // Map the window, so closing its handle leaves it alive until the unmap below frees it.
  auto rr = b.sys(syscall::kDomainRootRegion, {HandleId::self_handle().raw(), 0, 0, 0, 0, 0});
  QREQUIRE(rr.has_value() && rr->comp.status == Status::Ok);
  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadWrite);
  mi.backing = hs[0]; mi.pages = 1u; mi.va_page = ~u64{0};
  put_in(b, w->child, kScratchVa, Span<const u8>(mi.to_bytes()));
  QREQUIRE(b.sys(syscall::kRegionMap, {rr->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  Array<u8, MapItem::kSize> mout{};
  QREQUIRE(b.hw.read_user(w->child, *UserPtr::from_raw(kScratchVa), mout).has_value());
  const u64 mapped_va = read_u64_le(Span<const u8>(mout), 0x20);
  for (usize i = 0; i < nh; ++i) {
    put_in(b, w->child, kScratchVa, Span<const u8>(close_item(hs[i])));
    auto r = b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
    QEXPECT(r.has_value() && r->comp.r0 == 1u);
  }
  QEXPECT(b.k->check_invariants().has_value());
  Array<u8, RangeItem::kSize> ui{};
  write_u64_le(Span<u8>(ui), 0x08, mapped_va);
  write_u32_le(Span<u8>(ui), 0x10, 1u);
  put_in(b, w->child, kScratchVa, Span<const u8>(ui));
  QREQUIRE(b.sys(syscall::kRegionUnmap, {rr->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(lq(4).r0 == 2u);
  QEXPECT(used() == before);
  QEXPECT(b.k->check_invariants().has_value());
  mint(syscall::kHwMint, 1u, 0u);
  km_kill_and_drain(b, *w);
  QEXPECT(b.k->check_invariants().has_value());
  const auto* boot = b.k->arenas().leases.get_idx(*SlotIdx<LeaseTag>::from_raw(0));
  QREQUIRE(boot != nullptr);
  QEXPECT(boot->objects_used == 0u && boot->msi_used == 0u);  // the child's quota + 1 came back
}

// LEASE_MINT decode rejections are all INVALID (checked against the Swift kernel).
QTEST(lease_mint_decode_rejections_are_invalid) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto try_spec = [&](LeaseSpecWire sw) {
    put(b, kScratchVa, Span<const u8>(sw.to_bytes()));
    return status_of(b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0}));
  };
  LeaseSpecWire base{};
  base.object_quota = 1u;
  LeaseSpecWire a = base; a.mmio_base[0] = 0x1000'0000u;                         // len 0, base set
  QEXPECT(try_spec(a) == Status::Invalid);
  a = base; a.mmio_base[0] = 0x1000'0800u; a.mmio_len[0] = 0x1000u;              // unaligned
  QEXPECT(try_spec(a) == Status::Invalid);
  a = base; a.flags = 0x40u;                                                     // unknown flag
  QEXPECT(try_spec(a) == Status::Invalid);
  a = base; a.reserved = 1u;
  QEXPECT(try_spec(a) == Status::Invalid);
  a = base; a.flags = LeaseSpecWire::kFlagHasRid; a.rid_lo = 5u; a.rid_hi = 4u;   // lo > hi
  QEXPECT(try_spec(a) == Status::Invalid);
  QEXPECT(try_spec(base) == Status::Ok);
}

// C++ deviation (LX9): a LEASE_MINT or LEASE_GRANT whose handle insert fails is rolled back.
// Swift leaves the child linked and charged with no handle (a retry answers CONFLICT) and leaves
// a failed grant held with no holder (a retry answers LEASE_ENDING).
QTEST(lease_mint_and_grant_roll_back_when_the_table_is_full) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  LeaseSpecWire sw{};
  sw.flags = LeaseSpecWire::kFlagHasRid;
  sw.rid_lo = 1u; sw.rid_hi = 1u;
  sw.object_quota = 2u;
  put(b, kScratchVa, Span<const u8>(sw.to_bytes()));
  auto pre = b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(pre.has_value() && pre->comp.status == Status::Ok);
  const u64 spare1 = b.sys(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  const u64 spare2 = b.sys(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  CopyItem it{};
  it.mask = 0x3FBu;
  it.h = b.h.lease_hold.raw();
  for (u32 i = 0; i < 100'000u; ++i) {
    put(b, kScratchVa + 0x900u, Span<const u8>(it.to_bytes()));
    auto r = b.sys(syscall::kCapCopy, {HandleId::self_handle().raw(), kScratchVa + 0x900u, 1u, 0, 0, 0});
    if (!r || r->comp.status != Status::Ok || r->comp.r0 != 1u) break;
  }
  sw.rid_lo = 5u; sw.rid_hi = 5u;
  put(b, kScratchVa, Span<const u8>(sw.to_bytes()));
  QEXPECT(status_of(b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})) != Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kLeaseGrant, {pre->comp.r0, 0x3FFu, 0, 0, 0, 0})) != Status::Ok);
  QEXPECT(b.k->check_invariants().has_value());
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {spare1, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})) == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kCapDestroy, {spare2, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kLeaseGrant, {pre->comp.r0, 0x3FFu, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->check_invariants().has_value());
}

// HwAndAddrTests.leaseTreeContainmentAndOrderedSever. The end path (LEASE_END onward: quiescing,
// LEASE_DONE, severing, clear, ended) is the Swift end path.
QTEST(lease_tree_containment_and_ordered_sever) {
  constexpr bool kLeaseEndPath = true;
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = SlotIdx<DomainTag>::from_raw(0).value();
  LeaseSpecWire spec{};
  spec.mmio_base[0] = 0x1000'0000u; spec.mmio_len[0] = 0x4000u;
  spec.rid_lo = 0x0100u; spec.rid_hi = 0x0100u;
  spec.bus_lo = 1u; spec.bus_hi = 1u;
  spec.msi_budget = 4u;
  spec.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasBus | LeaseSpecWire::kFlagHasPort0 |
               LeaseSpecWire::kFlagHasWire;
  spec.object_quota = 16u;
  spec.port0_lo = 0x0200u; spec.port0_hi = 0x020Fu;
  spec.wire_lo = 10u; spec.wire_hi = 12u;
  put(b, kScratchVa, Span<const u8>(spec.to_bytes()));
  auto c_mint = b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0});
  QREQUIRE(c_mint.has_value() && c_mint->comp.status == Status::Ok);
  const u64 manage_h = c_mint->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})) == Status::Conflict);

  const u64 grant_mask = (LeaseRights(LeaseRight::Mmio) | LeaseRights(LeaseRight::Irq) |
                          LeaseRights(LeaseRight::Dma) | LeaseRights(LeaseRight::Trap)).bits;
  const u64 hold_h = b.sys(syscall::kLeaseGrant, {manage_h, grant_mask, 0, 0, 0, 0})->comp.r0;
  const u64 win_h = b.sys(syscall::kHwMint, {hold_h, 0u, 0x1000'0000u, 0x2000u, 0, 0})->comp.r0;
  const u64 line_h = b.sys(syscall::kHwMint, {hold_h, 1u, 0u, 0, 0, 0})->comp.r0;
  auto c_stream = b.sys(syscall::kHwMint, {hold_h, 3u, 0x0100u, 0, 0, 0});
  QREQUIRE(c_stream.has_value() && c_stream->comp.status == Status::Ok);
  QEXPECT(c_stream->comp.r1 == 48u);
  QEXPECT(b.hw.bus_master_enabled[0x0100u] == true);

  const u64 trap_h = b.sys(syscall::kHwMint, {hold_h, 4u, 0, 0, 0, 0})->comp.r0;
  QEXPECT(b.sys(syscall::kHwOp, {trap_h, 2u, 0x0100u, 0u, 4u, 0})->comp.r0 == 0x8086'1234u);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap_h, 3u, 0x0100u, 0u, 4u, 0xDEADu})) == Status::PolicyDenied);

  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadWrite);
  mi.backing = win_h; mi.backing_page = 0u; mi.pages = 2u; mi.va_page = ~u64{0};
  put(b, kScratchVa, Span<const u8>(mi.to_bytes()));
  QEXPECT(b.sys(syscall::kRegionMap, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  Array<u8, MapItem::kSize> out{};
  QREQUIRE(b.hw.read_user(dom, *UserPtr::from_raw(kScratchVa), out).has_value());
  const u64 mmio_va = read_u64_le(Span<const u8>(out), 0x20);
  QEXPECT(b.hw.lookup_mapping(dom, mmio_va).has_value() && b.hw.lookup_mapping(dom, mmio_va)->device);

  const auto line_slot = *SlotIdx<LineTag>::from_raw(0);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryLine{line_slot});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryLine{line_slot});
  AckItem ack{};
  ack.line = line_h;
  put(b, kScratchVa, Span<const u8>(ack.to_bytes()));
  QEXPECT(b.sys(syscall::kLineAck, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  Array<u8, AckItem::kSize> ack_out{};
  QREQUIRE(b.hw.read_user(dom, *UserPtr::from_raw(kScratchVa), ack_out).has_value());
  QEXPECT(read_u32_le(Span<const u8>(ack_out), 0x04) == 1u);
  QEXPECT(b.k->check_invariants().has_value());

  if constexpr (kLeaseEndPath) {
    auto q0 = [&]() { return b.sys(syscall::kLeaseQuery, {manage_h, 0u, 0, 0, 0, 0})->comp.r0; };
    QEXPECT(status_of(b.sys(syscall::kLeaseEnd, {manage_h, 5000u, 0, 0, 0, 0})) == Status::Ok);
    QEXPECT(q0() == 3u);  // quiescing
    b.hw.function_log.clear();
    QEXPECT(status_of(b.sys(syscall::kLeaseDone, {hold_h, 0, 0, 0, 0, 0})) == Status::Ok);
    // The stream's function drops to decode when it is blocked, and the lease's first RID goes
    // off after the lines drain (Swift `blockStreams`, `functionOff`).
    QEXPECT(b.hw.function_log.size() == 2u);
    QEXPECT(b.hw.function_log.size() == 2u && b.hw.function_log[0].rid == 0x0100u &&
            b.hw.function_log[0].mode == FunctionMode::Decode && b.hw.function_log[1].rid == 0x0100u &&
            b.hw.function_log[1].mode == FunctionMode::Off);
    QEXPECT(b.hw.bus_master_enabled[0x0100u] == false);
    QEXPECT(!b.hw.lookup_mapping(dom, mmio_va).has_value());
    QEXPECT(q0() == 5u);  // clear
    QEXPECT(status_of(b.sys(syscall::kLeaseDone, {manage_h, 0, 0, 0, 0, 0})) == Status::Ok);
    QEXPECT(q0() == 6u);  // ended
  }
}

// ---------------------------------------------------------------------------
// Lease end path (transition table checked against the Swift kernel)
// ---------------------------------------------------------------------------
namespace {
struct EndRig {
  Booted& b;
  u16 rid{0x200u};
  u64 mint() {
    ++rid;
    return lease_mint(b, b.h.lease_hold.raw(), 2u, rid, 1u).r0;
  }
  u64 grant(u64 m) { return b.sys(syscall::kLeaseGrant, {m, 0x3FFu, 0, 0, 0, 0})->comp.r0; }
  Completion q(u64 h, u64 sel = 0) {
    auto r = b.sys(syscall::kLeaseQuery, {h, sel, 0, 0, 0, 0});
    return r ? r->comp : Completion{Status::Invalid, 0, 0, 0};
  }
  u64 phase(u64 h) { return q(h).r0; }
  Status end(u64 h, u64 grace) { return status_of(b.sys(syscall::kLeaseEnd, {h, grace, 0, 0, 0, 0})); }
  Status release(u64 h) { return status_of(b.sys(syscall::kLeaseRelease, {h, 0, 0, 0, 0, 0})); }
  Status done(u64 h) { return status_of(b.sys(syscall::kLeaseDone, {h, 0, 0, 0, 0, 0})); }
};
}  // namespace

QTEST(lease_end_release_and_done_follow_the_swift_phases) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  EndRig r{b};
  // END on a minted lease severs at once, then waits for the manager's DONE.
  u64 a = r.mint();
  QEXPECT(r.end(a, 99'999u) == Status::Ok);
  QEXPECT(r.phase(a) == 5u);
  QEXPECT(status_of(b.sys(syscall::kLeaseGrant, {a, 0x3FFu, 0, 0, 0, 0})) == Status::LeaseEnding);
  QEXPECT(r.done(a) == Status::Ok);
  QEXPECT(r.phase(a) == 6u);
  QEXPECT(r.done(a) == Status::LeaseEnding);
  // RELEASE ends a held lease with the kernel's ack: straight to Ended.
  a = r.mint();
  u64 g = r.grant(a);
  QEXPECT(r.release(g) == Status::Ok);
  QEXPECT(r.phase(a) == 6u);
  QEXPECT(r.release(g) == Status::Ok && r.end(a, 0u) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kHwMint, {g, 1u, 0u, 0, 0, 0})) == Status::LeaseEnding);
  QEXPECT(r.done(a) == Status::LeaseEnding);
  // DONE needs Quiescing (holder) or Clear (manager).
  a = r.mint();
  g = r.grant(a);
  QEXPECT(r.done(g) == Status::LeaseEnding && r.done(a) == Status::LeaseEnding);
  QEXPECT(r.end(a, 5000u) == Status::Ok);
  Completion c = r.q(a);
  QEXPECT(c.r0 == 3u && c.r1 == 5000u && c.r2 == 1u);
  QEXPECT(r.q(g).r0 == 3u);
  QEXPECT(r.end(a, 9000u) == Status::Ok);
  QEXPECT(r.q(a).r1 == 5000u);  // a second grace is ignored
  QEXPECT(r.done(a) == Status::NoRights);
  QEXPECT(r.release(g) == Status::Ok);
  QEXPECT(r.phase(a) == 6u);  // RELEASE carries the kernel's ack
  // END without grace while quiescing severs now, keeping the manager's ack.
  a = r.mint();
  g = r.grant(a);
  QEXPECT(r.end(a, 5000u) == Status::Ok);
  QEXPECT(r.end(a, 0u) == Status::Ok);
  QEXPECT(r.phase(a) == 5u);
  QEXPECT(r.done(g) == Status::NoRights);  // a holder cannot finish a Clear lease
  QEXPECT(r.done(a) == Status::Ok && r.phase(a) == 6u);
  // A grace already past stays Quiescing until a timer entry.
  a = r.mint();
  g = r.grant(a);
  QEXPECT(r.end(a, 5u) == Status::Ok);
  QEXPECT(r.phase(a) == 3u);
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(r.phase(a) == 5u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(lease_grace_expires_on_a_timer_entry) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  EndRig r{b};
  const u64 a = r.mint();
  (void)r.grant(a);
  const u64 t = b.hw.now().ns;
  QEXPECT(r.end(a, t + 500u) == Status::Ok);
  QEXPECT(r.phase(a) == 3u);
  b.hw.advance_time(1000u);
  QEXPECT(r.phase(a) == 3u);  // only a timer entry expires it
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(r.phase(a) == 5u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(closing_the_last_lease_handles_ends_the_lease) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  EndRig r{b};
  // The last holder of a held lease.
  u64 a = r.mint();
  u64 g = r.grant(a);
  QEXPECT(close_h(b, g) == Status::Ok);
  QEXPECT(r.phase(a) == 6u);
  // The last manager of a minted lease: it ends and its RID is free again.
  a = r.mint();
  QEXPECT(close_h(b, a) == Status::Ok);
  --r.rid;
  QEXPECT(r.mint() != 0u);
  // The last manager of a held lease: nothing yet; a later RELEASE ends it fully.
  a = r.mint();
  g = r.grant(a);
  QEXPECT(close_h(b, a) == Status::Ok);
  QEXPECT(r.phase(g) == 2u);
  QEXPECT(r.release(g) == Status::Ok && r.phase(g) == 6u);
  // The last manager of a Clear lease finishes it.
  a = r.mint();
  g = r.grant(a);
  QEXPECT(r.end(a, 0u) == Status::Ok && r.phase(g) == 5u);
  QEXPECT(close_h(b, a) == Status::Ok);
  QEXPECT(r.phase(g) == 6u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(a_parent_sever_waits_for_its_children) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  EndRig r{b};
  const u64 a = r.mint();
  const u64 g = r.grant(a);
  const Completion c = lease_mint(b, g, 0u, r.rid);
  QREQUIRE(c.status == Status::Ok);
  const u64 cg = r.grant(c.r0);
  QEXPECT(r.end(a, 7000u) == Status::Ok);
  Completion q = r.q(a);
  QEXPECT(q.r0 == 3u && q.r1 == 7000u && q.r2 == 2u);  // two quiescing in the subtree
  q = r.q(c.r0);
  QEXPECT(q.r0 == 3u && q.r2 == 1u);
  QEXPECT(r.done(g) == Status::Ok);
  QEXPECT(r.phase(a) == 4u && r.phase(c.r0) == 3u);  // severing, waiting on the child
  QEXPECT(r.done(cg) == Status::Ok);
  QEXPECT(r.phase(c.r0) == 6u && r.phase(a) == 5u);
  QEXPECT(r.q(a, 4).r0 == 1u);  // the child's MSI budget came back
  q = r.q(a, 5);
  QEXPECT(q.r0 == 1u && q.r1 == 1u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(severed_lines_keep_their_msi_charge) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  EndRig r{b};
  const u64 a = r.mint();
  const u64 g = r.grant(a);
  QREQUIRE(status_of(b.sys(syscall::kHwMint, {g, 1u, 0u, 0, 0, 0})) == Status::Ok);
  QEXPECT(r.q(a, 4).r0 == 0u);
  QEXPECT(r.end(a, 0u) == Status::Ok);
  QEXPECT(r.q(a, 4).r0 == 0u && r.phase(a) == 5u);  // Swift does not refund severed objects
}

// HwAndAddrTests.leaseHardwareStalledFailClosed
QTEST(lease_hardware_stalled_fail_closed) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  LeaseSpecWire spec{};
  spec.mmio_base[0] = 0x1000'0000u; spec.mmio_len[0] = 0x4000u;
  spec.rid_lo = 0x0100u; spec.rid_hi = 0x0100u;
  spec.bus_lo = 1u; spec.bus_hi = 1u;
  spec.msi_budget = 4u;
  spec.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasBus | LeaseSpecWire::kFlagHasPort0 |
               LeaseSpecWire::kFlagHasWire;
  spec.object_quota = 16u;
  spec.port0_lo = 0x0200u; spec.port0_hi = 0x020Fu;
  spec.wire_lo = 10u; spec.wire_hi = 12u;
  put(b, kScratchVa, Span<const u8>(spec.to_bytes()));
  const u64 manage_h = b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})->comp.r0;
  const u64 hold_h = b.sys(syscall::kLeaseGrant, {manage_h, LeaseRights(LeaseRight::Dma).bits, 0, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kHwMint, {hold_h, 3u, 0x0100u, 0, 0, 0});
  b.hw.fail_io_sync = true;
  (void)b.sys(syscall::kLeaseEnd, {manage_h, 0u, 0, 0, 0, 0});
  QEXPECT(b.sys(syscall::kLeaseQuery, {manage_h, 0u, 0, 0, 0, 0})->comp.r0 == (4u | (1u << 8)));
}

// A stalled sever stays stalled: nothing is released, even once the hardware recovers (Swift).
QTEST(a_stalled_sever_keeps_its_loans_pinned) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const Loaned l = loaned_stream(b);
  const u32 pinned = free_frames(b);
  // The loaned stream's lease is the boot lease: end a child-free copy of the path via the boot
  // manager handle.
  b.hw.fail_io_sync = true;
  QEXPECT(status_of(b.sys(syscall::kLeaseEnd, {b.h.root_lease.raw(), 0u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.sys(syscall::kLeaseQuery, {b.h.root_lease.raw(), 0u, 0, 0, 0, 0})->comp.r0 == 0x104u);
  b.hw.fail_io_sync = false;
  for (u32 i = 0; i < 3u; ++i) (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(b.sys(syscall::kLeaseQuery, {b.h.root_lease.raw(), 0u, 0, 0, 0, 0})->comp.r0 == 0x104u);
  QEXPECT(free_frames(b) == pinned);
  QEXPECT(status_of(b.sys(syscall::kStreamQuery, {l.stream, 0u, 0, 0, 0, 0})) == Status::Revoked);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(lease_end_events_quiescing_clear_and_revoked) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  EndRig r{b};
  const u64 a = r.mint();
  const u64 g = r.grant(a);
  auto ws = b.sys(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0});
  QREQUIRE(ws.has_value());
  Array<u8, WatchItem::kSize> w{};
  write_u64_le(Span<u8>(w), 0x08, a);
  write_u64_le(Span<u8>(w), 0x10, 9u);
  write_u64_le(Span<u8>(w), 0x18, (EventBits::lease_quiescing() | EventBits::lease_clear()).raw);
  put(b, kScratchVa, Span<const u8>(w));
  QREQUIRE(b.sys(syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(r.end(a, 0u) == Status::Ok);  // no grace: still announces quiescing, then clear
  auto wr = b.sys(syscall::kWaitSetWait, {ws->comp.r0, kScratchVa, 4u, 0, 0, 0});
  QREQUIRE(wr.has_value() && wr->comp.status == Status::Ok && wr->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> ev{};
  QREQUIRE(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa), Span<u8>(ev)));
  const auto rec = EventRecord::from_bytes(Span<const u8>(ev));
  QEXPECT(rec.key == 9u);
  QEXPECT(rec.bits == (EventBits::lease_quiescing() | EventBits::lease_clear()).raw);
  (void)g;
}

// The sever waits for the TLB flush of its unmapped windows before going on (Swift `flushTlb`).
QTEST(a_sever_waits_for_the_window_tlb_flush) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  EndRig r{b};
  LeaseSpecWire sw{};
  sw.mmio_base[0] = 0x1000'0000u; sw.mmio_len[0] = 0x2000u;
  sw.object_quota = 2u;
  put(b, kScratchVa, Span<const u8>(sw.to_bytes()));
  const u64 a = b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})->comp.r0;
  const u64 g = r.grant(a);
  const u64 win = b.sys(syscall::kHwMint, {g, 0u, 0x1000'0000u, 0x1000u, 0, 0})->comp.r0;
  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadWrite);
  mi.backing = win; mi.pages = 1u; mi.va_page = ~u64{0};
  put(b, kScratchVa, Span<const u8>(mi.to_bytes()));
  QREQUIRE(b.sys(syscall::kRegionMap, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  b.hw.enable_async_flushes();
  QEXPECT(r.end(a, 0u) == Status::Ok);
  QEXPECT(r.phase(a) == 4u);  // severing: the flush is still pending
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(r.phase(a) == 4u);
  b.hw.complete_flushes();
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(r.phase(a) == 5u);
  QEXPECT(b.k->check_invariants().has_value());
}

// Event records across a lease end, as Swift HEAD produces them: the lease's quiescing|clear merged
// in one record, then the stream's and the line's `revoked`, and nothing after LEASE_DONE.
QTEST(a_lease_end_signals_its_lease_stream_and_line_watchers) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 a = lease_mint(b, b.h.lease_hold.raw(), 2u, 0x0100u, 1u).r0;
  const u64 g = b.sys(syscall::kLeaseGrant, {a, 0x3FFu, 0, 0, 0, 0})->comp.r0;
  const u64 line = b.sys(syscall::kHwMint, {g, 1u, 0u, 0, 0, 0})->comp.r0;
  const u64 stream = b.sys(syscall::kHwMint, {g, 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 ws = b.sys(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  const u64 srcs[3] = {a, line, stream};
  for (u64 k = 0; k < 3u; ++k) {
    Array<u8, WatchItem::kSize> w{};
    write_u64_le(Span<u8>(w), 0x08, srcs[k]);
    write_u64_le(Span<u8>(w), 0x10, k + 1u);
    write_u64_le(Span<u8>(w), 0x18, 0xFFFF'FFFFu);
    put(b, kScratchVa, Span<const u8>(w));
    QREQUIRE(b.sys(syscall::kWaitSetWatch, {ws, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  }
  QEXPECT(status_of(b.sys(syscall::kLeaseEnd, {a, 0u, 0, 0, 0, 0})) == Status::Ok);
  auto wr = b.sys(syscall::kWaitSetWait, {ws, kScratchVa + 0x400u, 8u, 0, 0, 0});
  QREQUIRE(wr.has_value() && wr->comp.status == Status::Ok);
  QEXPECT(wr->comp.r0 == 3u);
  Array<u8, EventRecord::kSize * 3> ev{};
  QREQUIRE(b.hw.read_user(SlotIdx<DomainTag>::from_raw(0).value(), *UserPtr::from_raw(kScratchVa + 0x400u), Span<u8>(ev)));
  const u64 want_key[3] = {1u, 3u, 2u};
  const u64 want_bits[3] = {0x0Cu, 0x20u, 0x20u};
  for (usize i = 0; i < 3u && i < wr->comp.r0; ++i) {
    const u64 key = read_u64_le(Span<const u8>(ev), i * EventRecord::kSize + 8u);
    const u64 bits = read_u64_le(Span<const u8>(ev), i * EventRecord::kSize + 16u);
    const u32 flags = read_u32_le(Span<const u8>(ev), i * EventRecord::kSize) >> 16u;
    QEXPECT(key == want_key[i] && bits == want_bits[i] && flags == 0u);
  }
  QEXPECT(status_of(b.sys(syscall::kLeaseDone, {a, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kWaitSetWait, {ws, kScratchVa + 0x400u, 8u, 0, 0, 0})) == Status::WouldBlock);
  QEXPECT(b.k->check_invariants().has_value());
}

// Closing the stale handles of a lease's objects while its sever is held (at the TLB flush wait)
// keeps the handle counts consistent, and the sever still finishes.
QTEST(stale_handles_closed_mid_sever_keep_the_counts) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  LeaseSpecWire sw{};
  sw.mmio_base[0] = 0x1000'0000u; sw.mmio_len[0] = 0x2000u;
  sw.rid_lo = 0x0100u; sw.rid_hi = 0x0101u;
  sw.bus_lo = 1u; sw.bus_hi = 1u;
  sw.msi_budget = 1u;
  sw.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasBus;
  sw.object_quota = 8u;
  put(b, kScratchVa, Span<const u8>(sw.to_bytes()));
  const u64 a = b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})->comp.r0;
  const u64 g = b.sys(syscall::kLeaseGrant, {a, 0x3FFu, 0, 0, 0, 0})->comp.r0;
  const u64 win = b.sys(syscall::kHwMint, {g, 0u, 0x1000'0000u, 0x1000u, 0, 0})->comp.r0;
  const u64 line = b.sys(syscall::kHwMint, {g, 1u, 0u, 0, 0, 0})->comp.r0;
  const u64 stream = b.sys(syscall::kHwMint, {g, 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 trap = b.sys(syscall::kHwMint, {g, 4u, 0, 0, 0, 0})->comp.r0;
  const u64 mem = b.sys(syscall::kMemCreate, {1u, static_cast<u64>(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  auto ln = b.sys(syscall::kDmaAttach, {stream, mem, 0u, 0x10u, 1u, static_cast<u64>(DeviceAccess::ReadWrite)});
  QREQUIRE(ln.has_value() && ln->comp.status == Status::Ok);
  MapItem mi{};
  mi.prot = static_cast<u8>(PageProt::ReadWrite);
  mi.backing = win; mi.pages = 1u; mi.va_page = ~u64{0};
  put(b, kScratchVa, Span<const u8>(mi.to_bytes()));
  QREQUIRE(b.sys(syscall::kRegionMap, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  b.hw.enable_async_flushes();
  QEXPECT(status_of(b.sys(syscall::kLeaseEnd, {a, 0u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.sys(syscall::kLeaseQuery, {a, 0u, 0, 0, 0, 0})->comp.r0 == 4u);
  for (u64 h : {win, line, stream, trap, ln->comp.r0, mem}) QEXPECT(close_h(b, h) == Status::Ok);
  QEXPECT(b.k->check_invariants().has_value());
  b.hw.complete_flushes();
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(b.sys(syscall::kLeaseQuery, {a, 0u, 0, 0, 0, 0})->comp.r0 == 5u);
  QEXPECT(b.k->arenas().loans.live_count() == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// AuditFixTests.swift (Swift d9189ad..9c16a92). `hwClean` is the per-syscall hw_disagreement check.
// ---------------------------------------------------------------------------
namespace {
constexpr u64 kAfPage = 0x1000u;
constexpr u64 kAfRw = static_cast<u64>(PageProt::ReadWrite);
struct AfRegion { u64 region; u64 base; u64 mem; };
AfRegion af_region_and_memory(Booted& b, u64 pages) {
  auto cr = b.sys(syscall::kRegionCreate, {b.h.root_region.raw(), ~u64{0}, pages, 0x3u, 0, 0});
  QEXPECT(cr.has_value() && cr->comp.status == Status::Ok);
  const u64 mem = b.sys(syscall::kMemCreate, {pages, kAfRw, 0, 0, 0, 0})->comp.r0;
  return {cr->comp.r0, cr->comp.r1, mem};
}
SlotIdx<DomainTag> af_dom(Booted& b) {
  return b.k->arenas().threads.get(*b.k->current_thread(CpuId::boot())).value()->domain.idx;
}
Status af_item_status(Booted& b, usize size) {
  Array<u8, 64> raw{};
  QEXPECT(b.hw.read_user(af_dom(b), *UserPtr::from_raw(kScratchVa), Span<u8>(raw.data(), size)).has_value());
  return static_cast<Status>(read_u32_le(Span<const u8>(raw), 0));
}
Status af_map_one(Booted& b, u64 region, u64 mem, u32 page, u64 va_page, PageProt prot) {
  MapItem it{};
  it.prot = static_cast<u8>(prot);
  it.backing = mem; it.backing_page = page; it.pages = 1u; it.va_page = va_page;
  put_in(b, af_dom(b), kScratchVa, Span<const u8>(it.to_bytes()));
  auto c = b.sys(syscall::kRegionMap, {region, kScratchVa, 1u, 0, 0, 0});
  QEXPECT(c.has_value() && c->comp.status == Status::Ok);
  return af_item_status(b, MapItem::kSize);
}
Status af_range_op(Booted& b, u32 nr, u64 region, u64 va, u32 pages, PageProt prot = PageProt::None) {
  RangeItem it{};
  it.prot = static_cast<u8>(prot);
  it.va = va; it.pages = pages;
  put_in(b, af_dom(b), kScratchVa, Span<const u8>(it.to_bytes()));
  auto c = b.sys(nr, {region, kScratchVa, 1u, 0, 0, 0});
  QEXPECT(c.has_value() && c->comp.status == Status::Ok);
  return af_item_status(b, RangeItem::kSize);
}
u32 af_mappings_in(Booted& b, u64 base, u64 len) {
  u32 n = 0;
  auto& ms = b.k->arenas().mappings;
  for (u32 i = 0; i < ms.capacity(); ++i) {
    if (const auto* mp = ms.get_idx(*SlotIdx<MapRecTag>::from_raw(i));
        mp != nullptr && mp->va_range.base.raw >= base && mp->va_range.end().raw <= base + len) {
      ++n;
    }
  }
  return n;
}
u32 af_live_scheds(Booted& b) {
  u32 n = 0;
  auto& ss = b.k->arenas().scheds;
  for (u32 i = 0; i < ss.capacity(); ++i) {
    if (ss.get_idx(*SlotIdx<SchedTag>::from_raw(i)) != nullptr) ++n;
  }
  return n;
}
Exit af_tick(Booted& b, u64 by) {
  b.hw.advance_time(by);
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(b.k->check_invariants().has_value());
  return e;
}
Optional<PageProt> af_pte(Booted& b, SlotIdx<DomainTag> dom, u64 va) {
  auto m = b.hw.lookup_mapping(dom, va);
  if (!m) return nullopt;
  return m->prot;
}
}  // namespace

QTEST(af_unmap_removes_every_mapping_in_the_range_not_just_sixteen) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto r = af_region_and_memory(b, 20u);
  for (u32 p = 0; p < 20u; ++p) QEXPECT(af_map_one(b, r.region, r.mem, p, p, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(af_mappings_in(b, r.base, 20u * kAfPage) == 20u);
  QEXPECT(af_range_op(b, syscall::kRegionUnmap, r.region, r.base, 20u) == Status::Ok);
  QEXPECT(af_mappings_in(b, r.base, 20u * kAfPage) == 0u);
  for (u32 p = 0; p < 20u; ++p) QEXPECT(!af_pte(b, af_dom(b), r.base + p * kAfPage).has_value());
}

QTEST(af_a_none_mapping_becomes_accessible_after_protect) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 1u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::None) == Status::Ok);
  QEXPECT(!af_pte(b, dom, r.base).has_value());
  QEXPECT(af_range_op(b, syscall::kRegionProtect, r.region, r.base, 1u, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(af_range_op(b, syscall::kRegionProtect, r.region, r.base, 1u, PageProt::None) == Status::Ok);
  QEXPECT(!af_pte(b, dom, r.base).has_value());
  QEXPECT(af_range_op(b, syscall::kRegionProtect, r.region, r.base, 1u, PageProt::ReadOnly) == Status::Ok);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadOnly});
}

QTEST(af_protecting_a_cow_page_to_read_write_keeps_it_read_only_in_hardware) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 1u);
  const u64 clone = b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0})->comp.r0;
  QEXPECT(af_map_one(b, r.region, clone, 0u, 0u, PageProt::ReadOnly) == Status::Ok);
  QEXPECT(af_range_op(b, syscall::kRegionProtect, r.region, r.base, 1u, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadOnly});
}

QTEST(af_a_batch_that_stops_on_a_later_fault_still_flushes) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 1u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  RangeItem it{};
  it.va = r.base; it.pages = 1u;
  const u64 at = kScratchVa + kAfPage - RangeItem::kSize;
  put_in(b, dom, at, Span<const u8>(it.to_bytes()));
  const u64 before = b.hw.flush_count;
  auto c = b.sys(syscall::kRegionUnmap, {r.region, at, 2u, 0, 0, 0});
  QREQUIRE(c.has_value());
  QEXPECT(c->comp.status == Status::Invalid);
  QEXPECT(c->comp.r0 == 1u);
  QEXPECT(b.hw.flush_count > before);
}

namespace {
Optional<SlotIdx<DomainTag>> af_child_running(Booted& b, BadHandleAction bad) {
  const auto root = af_dom(b);
  map_scratch(b);
  DomainPolicyWire pol{};
  pol.bad_handle = static_cast<u8>(bad);
  put_in(b, root, kScratchVa, Span<const u8>(pol.to_bytes()));
  auto c = b.sys(syscall::kDomainCreate, {16u, 16u, kScratchVa, 0, 0, 0});
  if (!c || c->comp.status != Status::Ok) return nullopt;
  const u64 base = b.cfg.user.base.raw;
  const u64 th = b.sys(syscall::kThreadCreate, {c->comp.r0, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kThreadStart, {th, b.h.root_sched.raw(), 0, 0, 0, 0});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  const auto dom = af_dom(b);
  if (dom == root) return nullopt;
  return dom;
}
bool af_alive(Booted& b, SlotIdx<DomainTag> dom) {
  const auto* d = b.k->arenas().domains.get_idx(dom);
  return d != nullptr && d->phase == DomainPhase::Alive;
}
constexpr u64 kAfNeverValid = (u64{1} << 32) | 200u;
}  // namespace

QTEST(af_bad_handle_kill_tears_down_the_caller_on_bad_handle) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto child = af_child_running(b, BadHandleAction::Kill);
  QREQUIRE(child.has_value());
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kCapInfo, {kAfNeverValid, 0, 0, 0, 0, 0}});
  QEXPECT(!af_alive(b, *child));
}

QTEST(af_bad_handle_kill_counts_a_batch_item) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto child = af_child_running(b, BadHandleAction::Kill);
  QREQUIRE(child.has_value());
  QEXPECT(b.hw.map_direct(*child, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'2000ull}}, PageProt::ReadWrite,
                          CoherenceClass::Cached).has_value());
  put_in(b, *child, kScratchVa, Span<const u8>(close_item(kAfNeverValid)));
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0}});
  QEXPECT(!af_alive(b, *child));
}

QTEST(af_bad_handle_return_error_and_revoked_handles_do_not_kill) {
  {
    Booted b;
    QREQUIRE(b.k.has_value());
    auto child = af_child_running(b, BadHandleAction::ReturnError);
    QREQUIRE(child.has_value());
    QEXPECT(status_of(b.sys(syscall::kCapInfo, {kAfNeverValid, 0, 0, 0, 0, 0})) == Status::BadHandle);
    QEXPECT(af_alive(b, *child));
  }
  Booted b2;
  QREQUIRE(b2.k.has_value());
  auto child2 = af_child_running(b2, BadHandleAction::Kill);
  QREQUIRE(child2.has_value());
  const u64 ep = b2.sys(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b2.sys(syscall::kCapDestroy, {ep, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b2.sys(syscall::kCapInfo, {ep, 0, 0, 0, 0, 0})) == Status::Revoked);
  QEXPECT(af_alive(b2, *child2));
}

namespace {
u32 af_live_endpoints(Booted& b) { return b.k->arenas().endpoints.live_count(); }
u32 af_live_signals(Booted& b) { return b.k->arenas().signals.live_count(); }
void af_close(Booted& b, u64 h) {
  put_in(b, af_dom(b), kScratchVa + 0xF00u, Span<const u8>(close_item(h)));
  QEXPECT(b.sys(syscall::kCapClose, {kScratchVa + 0xF00u, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
}
Optional<GenId<ThreadTag>> af_second_thread(Booted& b) {
  const u64 base = b.cfg.user.base.raw;
  const u64 h = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kThreadStart, {h, b.h.root_sched.raw(), 0, 0, 0, 0});
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  const auto* r = e.get_if<ExitRun>();
  if (r == nullptr) return nullopt;
  return r->thread;
}
Exit af_call_with_copied_cap(Booted& b, u64 ep, u64 cap, u64 deadline,
                             u16 rights = SignalRights(SignalRight::Raise).bits) {
  MsgBlock msg{};
  msg.cap_count = 1u;
  msg.caps[0] = cap;
  msg.rights[0] = rights;
  put_in(b, af_dom(b), kScratchVa + 0x200u, Span<const u8>(msg.to_bytes()));
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep, kScratchVa + 0x200u, deadline, 0, 0, 0}});
  QEXPECT(b.k->check_invariants().has_value());
  return e;
}
}  // namespace

QTEST(af_closing_the_last_handle_destroys_an_endpoint_and_wakes_its_receiver) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u32 before = af_live_endpoints(b);
  const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
  const auto t0 = *b.k->current_thread(CpuId::boot());
  auto t1 = af_second_thread(b);
  QREQUIRE(t1.has_value() && *t1 != t0);
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcRecv, {ep, kScratchVa + 0x500u, ~u64{0}, 0, 0, 0}}), t0));
  af_close(b, ep);
  QEXPECT(af_live_endpoints(b) == before);
  auto c = b.k->last_completion(*t1);
  QEXPECT(c.has_value() && c->status == Status::PeerDead);
}

QTEST(af_a_copied_cap_in_a_queued_call_keeps_its_object_until_delivered) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
  const u64 sig = b.sys(syscall::kSignalCreate)->comp.r0;
  const u32 before = af_live_signals(b);
  const auto t0 = *b.k->current_thread(CpuId::boot());
  auto t1 = af_second_thread(b);
  QREQUIRE(t1.has_value() && *t1 != t0);
  QEXPECT(runs(af_call_with_copied_cap(b, ep, sig, ~u64{0}), t0));
  af_close(b, sig);
  QEXPECT(af_live_signals(b) == before);
  auto c = b.sys(syscall::kIpcRecv, {ep, kScratchVa + 0x500u, 0, 0, 0, 0});
  QEXPECT(c.has_value() && c->comp.status == Status::Ok);
  Array<u8, MsgBlock::kSize> raw{};
  QEXPECT(b.hw.read_user(af_dom(b), *UserPtr::from_raw(kScratchVa + 0x500u), Span<u8>(raw)).has_value());
  const u64 got = MsgBlock::from_bytes(Span<const u8>(raw)).caps[0];
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {got, 0, 0, 0, 0, 0})) == Status::Ok);
  af_close(b, got);
  QEXPECT(af_live_signals(b) == before - 1u);
}

QTEST(af_a_copied_cap_discarded_with_its_call_releases_the_object) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
  const u64 sig = b.sys(syscall::kSignalCreate)->comp.r0;
  const u32 before = af_live_signals(b);
  const auto t0 = *b.k->current_thread(CpuId::boot());
  auto t1 = af_second_thread(b);
  QREQUIRE(t1.has_value() && *t1 != t0);
  QEXPECT(runs(af_call_with_copied_cap(b, ep, sig, b.hw.now_ns + 50u), t0));
  af_close(b, sig);
  QEXPECT(af_live_signals(b) == before);
  (void)af_tick(b, 100u);
  QEXPECT(af_live_signals(b) == before - 1u);
}

// C++-side companion (Swift `reapUnreachableWaitables` repeats until nothing changes): closing an
// endpoint discards the queued call carrying the only copy of an earlier endpoint, which the
// same pass already skipped; the repeat destroys it in the same entry.
QTEST(destroying_an_endpoint_releases_an_endpoint_only_its_queued_call_carried) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u32 eps = af_live_endpoints(b);
  const u64 carried = b.sys(syscall::kEndpointCreate)->comp.r0;  // lower slot: scanned first
  const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
  const auto t0 = *b.k->current_thread(CpuId::boot());
  auto t1 = af_second_thread(b);
  QREQUIRE(t1.has_value() && *t1 != t0);
  QEXPECT(runs(af_call_with_copied_cap(b, ep, carried, ~u64{0}, EndpointRights(EndpointRight::Call).bits), t0));
  af_close(b, carried);
  QEXPECT(af_live_endpoints(b) == eps + 2u);
  af_close(b, ep);
  QEXPECT(af_live_endpoints(b) == eps);
  auto c = b.k->last_completion(*t1);
  QEXPECT(c.has_value() && c->status == Status::PeerDead);
}

// Checked against the Swift kernel (a1f3ae4): a copy queued by a child's thread outlives the
// child's kill entry (teardown discards the call after that entry's reap) and goes on the next.
QTEST(a_killed_callers_queued_copy_is_released_on_the_next_entry) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto root = af_dom(b);
  const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
  const u64 sig = b.sys(syscall::kSignalCreate)->comp.r0;
  const u64 child = b.sys(syscall::kDomainCreate, {16u, 16u, 0, 0, 0, 0})->comp.r0;
  CopyItem c0{}; c0.mask = EndpointRights::all().bits; c0.h = ep;
  CopyItem c1{}; c1.mask = SignalRights::all().bits; c1.h = sig;
  put_in(b, root, kScratchVa, Span<const u8>(c0.to_bytes()));
  put_in(b, root, kScratchVa + CopyItem::kSize, Span<const u8>(c1.to_bytes()));
  QREQUIRE(b.sys(syscall::kCapCopy, {child, kScratchVa, 2u, 0, 0, 0})->comp.r0 == 2u);
  Array<u8, 48> raw{};
  QREQUIRE(b.hw.read_user(root, *UserPtr::from_raw(kScratchVa), Span<u8>(raw)).has_value());
  const u64 cep = read_u64_le(Span<const u8>(raw), 16);
  const u64 csig = read_u64_le(Span<const u8>(raw), 24 + 16);
  const u64 base = b.cfg.user.base.raw;
  const u64 th = b.sys(syscall::kThreadCreate, {child, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kThreadStart, {th, b.h.root_sched.raw(), 0, 0, 0, 0});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  const auto cdom = af_dom(b);
  QREQUIRE(cdom != root);
  QEXPECT(b.hw.map_direct(cdom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'2000ull}}, PageProt::ReadWrite,
                          CoherenceClass::Cached).has_value());
  MsgBlock msg{};
  msg.cap_count = 1u; msg.caps[0] = csig; msg.rights[0] = SignalRights(SignalRight::Raise).bits;
  put_in(b, cdom, kScratchVa + 0x200u, Span<const u8>(msg.to_bytes()));
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {cep, kScratchVa + 0x200u, ~u64{0}, 0, 0, 0}});
  QREQUIRE(af_dom(b) == root);
  const u32 sigs = af_live_signals(b);
  af_close(b, sig);
  QEXPECT(af_live_signals(b) == sigs);
  QEXPECT(status_of(b.sys(syscall::kDomainKill, {child, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_live_signals(b) == sigs);
  (void)af_tick(b, 1u);
  QEXPECT(af_live_signals(b) == sigs - 1u);
}

// A cap moved by a queued call sits in a reserved slot and still counts as a handle: the reap an
// unrelated close starts leaves it alone, and it arrives live.
QTEST(a_cap_moved_by_a_queued_call_survives_an_unrelated_reap) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
  const u64 moved = b.sys(syscall::kSignalCreate)->comp.r0;
  const u64 unrelated = b.sys(syscall::kSignalCreate)->comp.r0;
  const u32 sigs = af_live_signals(b);
  const auto t0 = *b.k->current_thread(CpuId::boot());
  auto t1 = af_second_thread(b);
  QREQUIRE(t1.has_value() && *t1 != t0);
  MsgBlock msg{};
  msg.cap_count = 1u; msg.flags = 0b1u; msg.caps[0] = moved; msg.rights[0] = SignalRights::all().bits;
  put_in(b, af_dom(b), kScratchVa + 0x200u, Span<const u8>(msg.to_bytes()));
  QEXPECT(runs(sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep, kScratchVa + 0x200u, ~u64{0}, 0, 0, 0}}), t0));
  af_close(b, unrelated);
  QEXPECT(af_live_signals(b) == sigs - 1u);
  auto c = b.sys(syscall::kIpcRecv, {ep, kScratchVa + 0x500u, 0, 0, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  Array<u8, MsgBlock::kSize> raw{};
  QEXPECT(b.hw.read_user(af_dom(b), *UserPtr::from_raw(kScratchVa + 0x500u), Span<u8>(raw)).has_value());
  const u64 got = MsgBlock::from_bytes(Span<const u8>(raw)).caps[0];
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {got, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_live_signals(b) == sigs - 1u);
}

QTEST(af_frames_wait_for_an_incomplete_shootdown_before_reuse) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 2u);
  MapItem it{};
  it.prot = static_cast<u8>(PageProt::ReadWrite);
  it.backing = r.mem; it.pages = 2u; it.va_page = 0u;
  put_in(b, dom, kScratchVa, Span<const u8>(it.to_bytes()));
  QEXPECT(status_of(b.sys(syscall::kRegionMap, {r.region, kScratchVa, 1u, 0, 0, 0})) == Status::Ok);
  QEXPECT(close_h(b, r.mem) == Status::Ok);
  b.hw.enable_async_flushes();
  const u32 free = b.k->arenas().frames.free_count();
  QEXPECT(af_range_op(b, syscall::kRegionUnmap, r.region, r.base, 2u) == Status::Ok);
  QEXPECT(b.k->arenas().frames.free_count() == free);
  QEXPECT(b.k->arenas().frames.draining_count() == 2u);
  (void)af_tick(b, 1u);
  QEXPECT(b.k->arenas().frames.free_count() == free);
  b.hw.complete_flushes();
  (void)af_tick(b, 1u);
  QEXPECT(b.k->arenas().frames.draining_count() == 0u);
  QEXPECT(b.k->arenas().frames.free_count() == free + 2u);
}

QTEST(af_a_retired_sched_is_refunded_and_freed_with_its_last_child) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u32 base = af_live_scheds(b);
  const u64 a = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 400u, 10'000u, 0x1u, 0, 0})->comp.r0;
  const u64 c = b.sys(syscall::kSchedCreate, {a, 100u, 10'000u, 0x1u, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {a, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_live_scheds(b) == base + 2u);
  u32 retired = 0;
  auto& ss = b.k->arenas().scheds;
  for (u32 i = 0; i < ss.capacity(); ++i) {
    if (const auto* s = ss.get_idx(*SlotIdx<SchedTag>::from_raw(i)); s != nullptr && s->retired) ++retired;
  }
  QEXPECT(retired == 1u);
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {c, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_live_scheds(b) == base);
}

QTEST(af_a_long_retired_chain_is_freed_entirely) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u32 base = af_live_scheds(b);
  Array<u64, 20> chain{};
  u64 parent = b.h.root_sched.raw();
  for (u32 i = 0; i < 20u; ++i) {
    auto c = b.sys(syscall::kSchedCreate, {parent, 100u, 10'000u, 0x1u, 0, 0});
    QEXPECT(c.has_value() && c->comp.status == Status::Ok);
    chain[i] = c ? c->comp.r0 : 0u;
    parent = chain[i];
  }
  for (u32 i = 0; i + 1u < 20u; ++i) QEXPECT(status_of(b.sys(syscall::kCapDestroy, {chain[i], 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_live_scheds(b) == base + 20u);
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {chain[19], 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_live_scheds(b) == base);
}

namespace {
struct AfCall { u64 ep; GenId<ThreadTag> client; GenId<ThreadTag> server; u64 token; };
Optional<AfCall> af_call_in_progress(Booted& b, u64 deadline) {
  map_scratch(b);
  const u64 ep = b.sys(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  const u64 base = b.cfg.user.base.raw;
  const u64 h = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kThreadStart, {h, b.h.root_sched.raw(), 0, 0, 0, 0});
  const Exit e1 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  const auto* r1 = e1.get_if<ExitRun>();
  if (r1 == nullptr) return nullopt;
  const auto client = r1->thread;
  put_in(b, af_dom(b), kScratchVa + 0x200u, Span<const u8>(MsgBlock{}.to_bytes()));
  const Exit e2 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep, kScratchVa + 0x200u, deadline, 0, 0, 0}});
  const auto* r2 = e2.get_if<ExitRun>();
  if (r2 == nullptr) return nullopt;
  const auto server = r2->thread;
  auto c = b.sys(syscall::kIpcRecv, {ep, kScratchVa + 0x500u, 0, 0, 0, 0});
  if (!c || c->comp.status != Status::Ok) return nullopt;
  return AfCall{ep, client, server, c->comp.r0};
}
}  // namespace

QTEST(af_reply_recv_that_times_out_after_replying_reports_replied_prior) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto s = af_call_in_progress(b, ~u64{0});
  QREQUIRE(s.has_value());
  put_in(b, af_dom(b), kScratchVa + 0x800u, Span<const u8>(MsgBlock{}.to_bytes()));
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(),
                           EntrySyscall{syscall::kIpcReplyRecv, {s->token, s->ep, kScratchVa + 0x800u, b.hw.now_ns + 50u, 0, 0}});
  QEXPECT(runs(e, s->client));
  (void)af_tick(b, 100u);
  auto c = b.k->last_completion(s->server);
  QEXPECT(c.has_value() && c->status == Status::TimedOut);
  QEXPECT(c.has_value() && c->r1 == 1u);
}

// SU26 (Swift d9189ad `withRepliedPrior`): an interrupt ending REPLY_RECV's receive after the
// reply went out reports r1 = 1.
QTEST(an_interrupted_reply_recv_after_replying_reports_replied_prior) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto s = af_call_in_progress(b, ~u64{0});
  QREQUIRE(s.has_value());
  put_in(b, af_dom(b), kScratchVa + 0x800u, Span<const u8>(MsgBlock{}.to_bytes()));
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(),
                           EntrySyscall{syscall::kIpcReplyRecv, {s->token, s->ep, kScratchVa + 0x800u, ~u64{0}, 0, 0}});
  QREQUIRE(runs(e, s->client));
  QEXPECT(status_of(b.sys(syscall::kThreadSuspend, {b.h.init_thread.raw(), 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kThreadInterrupt, {b.h.init_thread.raw(), 0, 0, 0, 0, 0})) == Status::Ok);
  auto c = b.k->last_completion(s->server);
  QEXPECT(c.has_value() && c->status == Status::Interrupted);
  QEXPECT(c.has_value() && c->r1 == 1u);
}

QTEST(af_destroying_an_endpoint_does_not_wake_an_abandoned_caller) {
  Booted b;
  QREQUIRE(b.k.has_value());
  auto s = af_call_in_progress(b, b.hw.now_ns + 50u);
  QREQUIRE(s.has_value());
  (void)af_tick(b, 100u);
  if (b.k->current_thread(CpuId::boot()) != s->client) {
    (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  }
  QREQUIRE(b.k->current_thread(CpuId::boot()) == s->client);
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(),
                           EntrySyscall{syscall::kAddrWait, {0x0u, kScratchVa + 0x900u, 0u, ~u64{0}, 0, 0}});
  QEXPECT(runs(e, s->server));
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {s->ep, 0, 0, 0, 0, 0})) == Status::Ok);
  const auto* t = b.k->arenas().threads.get(s->client).value();
  const auto* act = t->lifecycle.get_if<ThreadActive>();
  const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
  QEXPECT(blk != nullptr && blk->reason.holds<BlockAddrWait>());
}

QTEST(af_a_displaced_addr_wait_owner_loses_the_record) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 base = b.cfg.user.base.raw;
  auto mk = [&]() { return b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0; };
  const u64 t1 = mk();
  (void)b.sys(syscall::kThreadStart, {t1, b.h.root_sched.raw(), 0, 0, 0, 0});
  const u64 owner_b = mk();
  const u64 owner_c = mk();
  Array<Optional<GenId<ThreadTag>>, 2> created{};
  u32 n = 0;
  auto& ts = b.k->arenas().threads;
  for (u32 i = 0; i < ts.capacity(); ++i) {
    auto idx = *SlotIdx<ThreadTag>::from_raw(i);
    if (const auto* t = ts.get_idx(idx); t != nullptr && t->lifecycle.holds<ThreadCreated>() && n < 2u) {
      created[n++] = *ts.gen_id(idx);
    }
  }
  QREQUIRE(n == 2u);
  const Exit e = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kAddrWait, {0x4u, kScratchVa + 0x40u, 0u, ~u64{0}, owner_b, 0}});
  QEXPECT(!e.holds<ExitIdle>());
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kAddrWait, {0x4u, kScratchVa + 0x40u, 0u, ~u64{0}, owner_c, 0}});
  QEXPECT(ts.get(*created[0]).value()->prio.boost == Priority{0});
  QEXPECT(ts.get(*created[1]).value()->prio.boost > Priority{0});
}

QTEST(af_a_thread_owning_more_than_four_waits_keeps_every_boost) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 base = b.cfg.user.base.raw;
  auto mk = [&]() { return b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0; };
  Array<u64, 4> waiters{};
  for (auto& w : waiters) w = mk();
  const u64 owner = mk();
  for (u64 w : waiters) (void)b.sys(syscall::kThreadStart, {w, b.h.root_sched.raw(), 0, 0, 0, 0});
  (void)b.sys(syscall::kThreadStart, {owner, b.h.root_sched.raw(), 0, 0, 0, 0});
  for (u64 k = 0; k < 5u; ++k) {
    (void)sim_entry(*b.k, b.hw, CpuId::boot(),
                    EntrySyscall{syscall::kAddrWait, {0x4u, kScratchVa + 0x40u + k * 8u, 0u, ~u64{0}, owner, 0}});
    QEXPECT(b.k->check_invariants().has_value());
  }
  QEXPECT(b.k->arenas().addr_recs.live_count() >= 5u);
  const auto owner_tid = *b.k->current_thread(CpuId::boot());
  for (u64 k = 0; k < 4u; ++k) {
    QEXPECT(b.sys(syscall::kAddrWake, {0x0u, kScratchVa + 0x40u + k * 8u, 0u, 0, 0, 0})->comp.r0 == 1u);
    if (b.k->current_thread(CpuId::boot()) != owner_tid) break;
  }
  QEXPECT(b.k->arenas().threads.get(owner_tid).value()->prio.boost > Priority{0});
}

// C++-side companion: a wake with handoff detaches the old owner before the record names the new
// one, so the old owner's boost is recomputed without that record (Swift `detachOwnerPi`).
QTEST(a_handoff_wake_drops_the_old_owners_boost) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 base = b.cfg.user.base.raw;
  auto mk = [&]() { return b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0; };
  const u64 owner_b = mk();
  const u64 target_x = mk();
  Array<Optional<GenId<ThreadTag>>, 2> created{};
  u32 n = 0;
  auto& ts = b.k->arenas().threads;
  for (u32 i = 0; i < ts.capacity(); ++i) {
    auto idx = *SlotIdx<ThreadTag>::from_raw(i);
    if (const auto* t = ts.get_idx(idx); t != nullptr && t->lifecycle.holds<ThreadCreated>() && n < 2u) {
      created[n++] = *ts.gen_id(idx);
    }
  }
  QREQUIRE(n == 2u);
  Array<u64, 3> others{};
  for (auto& o : others) o = mk();
  for (u64 o : others) (void)b.sys(syscall::kThreadStart, {o, b.h.root_sched.raw(), 0, 0, 0, 0});
  // The initial thread and two others wait on one word naming B; the third thread wakes.
  for (u32 k = 0; k < 3u; ++k) {
    (void)sim_entry(*b.k, b.hw, CpuId::boot(),
                    EntrySyscall{syscall::kAddrWait, {0x4u, kScratchVa + 0x40u, 0u, ~u64{0}, owner_b, 0}});
    QEXPECT(b.k->check_invariants().has_value());
  }
  QREQUIRE(ts.get(*created[0]).value()->prio.boost > Priority{0});
  auto w = b.sys(syscall::kAddrWake, {0x4u, kScratchVa + 0x40u, target_x, 0, 0, 0});
  QREQUIRE(w.has_value() && w->comp.status == Status::Ok && w->comp.r0 == 1u);
  QEXPECT(ts.get(*created[0]).value()->prio.boost == Priority{0});
  QEXPECT(ts.get(*created[1]).value()->prio.boost > Priority{0});
}

QTEST(af_protecting_part_of_a_mapping_splits_it) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 4u);
  MapItem it{};
  it.prot = static_cast<u8>(PageProt::ReadWrite);
  it.backing = r.mem; it.pages = 4u; it.va_page = 0u;
  put_in(b, dom, kScratchVa, Span<const u8>(it.to_bytes()));
  QEXPECT(status_of(b.sys(syscall::kRegionMap, {r.region, kScratchVa, 1u, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_range_op(b, syscall::kRegionProtect, r.region, r.base + kAfPage, 2u, PageProt::ReadOnly) == Status::Ok);
  QEXPECT(af_mappings_in(b, r.base, 4u * kAfPage) == 3u);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(af_pte(b, dom, r.base + kAfPage) == Optional<PageProt>{PageProt::ReadOnly});
  QEXPECT(af_pte(b, dom, r.base + 3u * kAfPage) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(af_range_op(b, syscall::kRegionUnmap, r.region, r.base + kAfPage, 2u) == Status::Ok);
  QEXPECT(af_mappings_in(b, r.base, 4u * kAfPage) == 2u);
  QEXPECT(!af_pte(b, dom, r.base + kAfPage).has_value());
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadWrite});
}

QTEST(af_emulate_return_writes_the_return_registers) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 ep = b.sys(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  const u64 base = b.cfg.user.base.raw;
  const u64 wh = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kFaultBind, {wh, ep, 0, 0, 0, 0})) == Status::Ok);
  (void)b.sys(syscall::kThreadStart, {wh, b.h.root_sched.raw(), 0, 0, 0, 0});
  const auto init = *b.k->current_thread(CpuId::boot());
  const Exit ey = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  const auto* wr = ey.get_if<ExitRun>();
  QREQUIRE(wr != nullptr && wr->thread != init);
  const auto worker = wr->thread;
  const Exit ef = sim_entry(*b.k, b.hw, CpuId::boot(),
                            EntryFault{FaultInfo{FaultClass::ForeignTrap, 0u, 0u, base + 0x2'0004u, 0x1234u}});
  QEXPECT(runs(ef, init));
  const u64 tok = b.sys(syscall::kIpcRecv, {ep, kScratchVa, 0, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kFaultResolve, {tok, 1u, 0xE0E0u, 0x5A5Au, 1u, 0});
  Array<u8, 160> img{};
  (void)b.hw.state_read(worker.idx, StateFlavor::General, Span<u8>(img));
  QEXPECT(read_u64_le(Span<const u8>(img), 0) == 0xE0E0u);
  QEXPECT(read_u64_le(Span<const u8>(img), 3u * 8u) == 0x5A5Au);
  QEXPECT((read_u64_le(Span<const u8>(img), 17u * 8u) & 1u) == 1u);
}

// ---------------------------------------------------------------------------
// RollbackTests.swift (Swift b123e03): a failed create leaves nothing behind.
// ---------------------------------------------------------------------------
namespace {
HostKernelCapacities rb_compact() {
  HostKernelCapacities c{};
  c.domains = 6; c.threads = 8; c.scheds = 6; c.suspends = 8; c.faults = 8; c.memories = 12;
  c.page_chunks = 16; c.regions = 16; c.mappings = 24; c.frames = 32; c.endpoints = 8; c.calls = 16;
  c.signals = 8; c.waitsets = 6; c.regs = 16; c.cap_chunks = 12; c.cap_dirs = 4; c.leases = 8;
  c.windows = 8; c.lines = 8; c.streams = 8; c.traps = 8; c.parts = 8; c.loans = 16; c.addr_recs = 16;
  return c;
}

struct RbMachine {
  HostKernelBacking backing;
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  Optional<Kernel> k{};
  BootHandles h{};
  explicit RbMachine(bool compact) : backing(compact ? rb_compact() : HostKernelCapacities{}) {
    auto r = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
    if (!r.has_value()) return;
    k = Optional<Kernel>{move(r->kernel)};
    h = r->handles;
    // Root boots unlimited (`used` reads zero): bound it, pre-charged with what boot owns.
    auto& ar = const_cast<KernelArenas&>(k->arenas());
    auto* d = ar.domains.get_idx(*SlotIdx<DomainTag>::from_raw(0u)) ? ar.domains.get_idx_mut(*SlotIdx<DomainTag>::from_raw(0u)) : nullptr;
    if (d == nullptr) { k.reset(); return; }
    bool ok = false;
    for (u32 f = 0; f <= 100'000u && !ok; ++f) {
      d->budget.frames = Quota<FrameUnit>{Bounded<FrameUnit>{FrameCount{100'000u}, FrameCount{f}}};
      auto inv = k->check_invariants();
      ok = inv.has_value() || inv.error() != InvariantError::QuotaMismatch;
    }
    ok = false;
    for (u32 o = 0; o <= 100'000u && !ok; ++o) {
      d->budget.objects = Quota<ObjectUnit>{Bounded<ObjectUnit>{ObjectCount{100'000u}, ObjectCount{o}}};
      ok = k->check_invariants().has_value();
    }
    if (!ok) { k.reset(); return; }
    (void)hw.map_direct(*SlotIdx<DomainTag>::from_raw(0u), Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'0000ull}},
                        PageProt::ReadWrite, CoherenceClass::Cached);
  }
  Optional<SyscallResult> sys(u32 num, Array<u64, 6> args = {0, 0, 0, 0, 0, 0}) {
    return invoke_syscall(*k, hw, num, args);
  }
  SlotIdx<DomainTag> root() const { return *SlotIdx<DomainTag>::from_raw(0u); }
};

struct RbSnapshot {
  u64 frames, objects, lease_objects;
  u32 domains, regions, endpoints, signals, waitsets, memories, page_chunks, traps, windows, lines,
      cap_chunks, cap_dirs;
  usize spaces;
  u32 children, leases;
  u64 msi_used;
  u32 parts, streams, loans, mappings, free_frames;
  u64 dma_pins;
  u32 live_caps;
  usize iommu_contexts, iommu_entries, mapped_pages;
  std::map<u16, bool> bus_master;
  bool operator==(const RbSnapshot&) const = default;
};

RbSnapshot rb_snapshot(RbMachine& m) {
  const auto& a = m.k->arenas();
  const auto* root = a.domains.get_idx(m.root());
  RbSnapshot s{};
  s.frames = root->budget.frames.used().raw;
  s.objects = root->budget.objects.used().raw;
  for (u32 i = 0; i < a.leases.capacity(); ++i) {
    if (const auto* l = a.leases.get_idx(*SlotIdx<LeaseTag>::from_raw(i))) {
      s.lease_objects += l->objects_used;
      s.msi_used += l->msi_used;
    }
  }
  for (const auto& f : a.frames.frames()) {
    if (const auto* al = f.get_if<FrameAllocated>()) s.dma_pins += al->dma_loans;
  }
  s.domains = a.domains.live_count(); s.regions = a.regions.live_count();
  s.endpoints = a.endpoints.live_count(); s.signals = a.signals.live_count();
  s.waitsets = a.waitsets.live_count(); s.memories = a.memories.live_count();
  s.page_chunks = a.page_chunks.live_count(); s.traps = a.traps.live_count();
  s.windows = a.windows.live_count(); s.lines = a.lines.live_count();
  s.cap_chunks = a.cap_chunks.live_count(); s.cap_dirs = a.cap_dirs.live_count();
  s.spaces = m.hw.spaces.size();
  s.children = root->children;
  s.leases = a.leases.live_count(); s.parts = a.parts.live_count(); s.streams = a.streams.live_count();
  s.loans = a.loans.live_count(); s.mappings = a.mappings.live_count();
  s.free_frames = a.frames.free_count();
  s.live_caps = root->live_caps;
  s.iommu_contexts = m.hw.iommu_maps.size();
  for (const auto& [ctx, pages] : m.hw.iommu_maps) s.iommu_entries += pages.size();
  for (const auto& [sp, pages] : m.hw.spaces) s.mapped_pages += pages.size();
  s.bus_master = m.hw.bus_master_enabled;
  return s;
}

void rb_dump(const char* what, const RbSnapshot& x, const RbSnapshot& y) {
  std::fprintf(stderr, "  %s leaked: frames %llu/%llu objects %llu/%llu leaseObj %llu/%llu caps %u/%u chunks %u/%u "
               "eps %u/%u mems %u/%u maps %u/%u free %u/%u pages %zu/%zu loans %u/%u pins %llu/%llu leases %u/%u doms %u/%u\n",
               what, (unsigned long long)x.frames, (unsigned long long)y.frames, (unsigned long long)x.objects,
               (unsigned long long)y.objects, (unsigned long long)x.lease_objects, (unsigned long long)y.lease_objects,
               x.live_caps, y.live_caps, x.cap_chunks, y.cap_chunks, x.endpoints, y.endpoints, x.memories, y.memories,
               x.mappings, y.mappings, x.free_frames, y.free_frames, x.mapped_pages, y.mapped_pages, x.loans, y.loans,
               (unsigned long long)x.dma_pins, (unsigned long long)y.dma_pins, x.leases, y.leases, x.domains, y.domains);
  std::fprintf(stderr, "    ctx %zu/%zu io %zu/%zu spaces %zu/%zu bus %zu/%zu lines %u/%u streams %u/%u traps %u/%u wins %u/%u parts %u/%u msi %llu/%llu regions %u/%u chunks %u/%u dirs %u/%u kids %u/%u\n",
               x.iommu_contexts, y.iommu_contexts, x.iommu_entries, y.iommu_entries, x.spaces, y.spaces, x.bus_master.size(),
               y.bus_master.size(), x.lines, y.lines, x.streams, y.streams, x.traps, y.traps, x.windows, y.windows, x.parts,
               y.parts, (unsigned long long)x.msi_used, (unsigned long long)y.msi_used, x.regions, y.regions, x.page_chunks,
               y.page_chunks, x.cap_dirs, y.cap_dirs, x.children, y.children);
}

template <typename F>
bool rb_fails_without_leak(RbMachine& m, const char* what, Status want, F call) {
  const RbSnapshot before = rb_snapshot(m);
  Optional<SyscallResult> c = call();
  bool good = c.has_value() && c->comp.status == want;
  if (!good) std::fprintf(stderr, "  %s: status %u\n", what, c ? unsigned(c->comp.status) : 9999u);
  const RbSnapshot after = rb_snapshot(m);
  if (!(after == before)) { rb_dump(what, before, after); good = false; }
  return good;
}

std::vector<u64> rb_fill_cap_table(RbMachine& m, u64 ep) {
  std::vector<u64> minted{};
  for (u64 i = 1; i <= 4096u; ++i) {
    auto c = m.sys(syscall::kEndpointMint, {ep, i, 0x3u, 0, 0, 0});
    if (!c || c->comp.status != Status::Ok) {
      QEXPECT(c.has_value() && c->comp.status == Status::NoMemory);
      return minted;
    }
    minted.push_back(c->comp.r0);
  }
  QEXPECT(false);  // cap table never filled
  return minted;
}

void rb_close_one(RbMachine& m, u64 h) {
  QEXPECT(m.hw.write_user(m.root(), *UserPtr::from_raw(kScratchVa + 0x800u), Span<const u8>(close_item(h))).has_value());
  QEXPECT(m.sys(syscall::kCapClose, {kScratchVa + 0x800u, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
}

LeaseSpecWire rb_child_spec() {
  LeaseSpecWire sw{};
  sw.mmio_base[0] = 0x1000'0000ull;
  sw.mmio_len[0] = 0x4000u;
  sw.rid_lo = 0x0100u; sw.rid_hi = 0x0100u;
  sw.bus_lo = 1u; sw.bus_hi = 1u;
  sw.msi_budget = 4u;
  sw.flags = LeaseSpecWire::kFlagHasRid | LeaseSpecWire::kFlagHasBus | LeaseSpecWire::kFlagHasWire;
  sw.object_quota = 16u;
  sw.wire_lo = 10u; sw.wire_hi = 12u;
  return sw;
}
}  // namespace

QTEST(rb_creates_into_a_full_cap_table_leave_nothing_behind) {
  RbMachine m(true);
  QREQUIRE(m.k.has_value());
  const u64 ep = m.sys(syscall::kEndpointCreate)->comp.r0;
  const u64 hold = m.h.lease_hold.raw();
  QEXPECT(rb_snapshot(m).objects > 0u);
  (void)rb_fill_cap_table(m, ep);
  const auto nm = Status::NoMemory;
  QEXPECT(rb_fails_without_leak(m, "ENDPOINT_CREATE", nm, [&] { return m.sys(syscall::kEndpointCreate); }));
  QEXPECT(rb_fails_without_leak(m, "SIGNAL_CREATE", nm, [&] { return m.sys(syscall::kSignalCreate); }));
  QEXPECT(rb_fails_without_leak(m, "WAITSET_CREATE", nm, [&] { return m.sys(syscall::kWaitSetCreate); }));
  QEXPECT(rb_fails_without_leak(m, "MEM_CREATE", nm, [&] { return m.sys(syscall::kMemCreate, {2u, kAfRw, 0, 0, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "REGION_CREATE", nm,
                                [&] { return m.sys(syscall::kRegionCreate, {m.h.root_region.raw(), ~u64{0}, 1u, 0x3u, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "DOMAIN_CREATE", nm, [&] { return m.sys(syscall::kDomainCreate, {2u, 4u, 0, 0, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(configTrap)", nm, [&] { return m.sys(syscall::kHwMint, {hold, 4u, 0, 0, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(portTrap)", nm, [&] { return m.sys(syscall::kHwMint, {hold, 5u, 0, 0, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(window)", nm,
                                [&] { return m.sys(syscall::kHwMint, {hold, 0u, 0x1000'0000u, 0x1000u, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(msi)", nm, [&] { return m.sys(syscall::kHwMint, {hold, 1u, 0, 0, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(wire)", nm, [&] { return m.sys(syscall::kHwMint, {hold, 2u, 5u, 0, 0, 0}); }));
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(stream)", nm, [&] { return m.sys(syscall::kHwMint, {hold, 3u, 0x0100u, 0, 0, 0}); }));
  for (u32 i = 0; i < 3u; ++i) {
    QEXPECT(rb_fails_without_leak(m, "ENDPOINT_CREATE again", nm, [&] { return m.sys(syscall::kEndpointCreate); }));
    QEXPECT(rb_fails_without_leak(m, "DOMAIN_CREATE again", nm, [&] { return m.sys(syscall::kDomainCreate, {2u, 4u, 0, 0, 0, 0}); }));
  }
}

QTEST(rb_domain_create_undoes_the_child_when_the_callers_handles_do_not_fit) {
  RbMachine m(true);
  QREQUIRE(m.k.has_value());
  const u64 ep = m.sys(syscall::kEndpointCreate)->comp.r0;
  auto throwaway = m.sys(syscall::kDomainCreate, {1u, 2u, 0, 0, 0, 0});
  QREQUIRE(throwaway.has_value() && throwaway->comp.status == Status::Ok);
  auto minted = rb_fill_cap_table(m, ep);
  QREQUIRE(!minted.empty());
  const u32 with_throwaway = m.k->arenas().domains.live_count();
  (void)m.sys(syscall::kDomainKill, {throwaway->comp.r0, 0, 0, 0, 0, 0});
  for (u32 i = 0; i < 200u && m.k->arenas().domains.live_count() == with_throwaway; ++i) {
    (void)sim_entry(*m.k, m.hw, CpuId::boot(), EntryTimer{});
  }
  QEXPECT(m.k->arenas().domains.live_count() == with_throwaway - 1u);
  QEXPECT(m.k->arenas().threads.get(*m.k->current_thread(CpuId::boot())).value()->domain.idx == m.root());
  QEXPECT(rb_fails_without_leak(m, "DOMAIN_CREATE (domain handle)", Status::NoMemory,
                                [&] { return m.sys(syscall::kDomainCreate, {2u, 4u, 0, 0, 0, 0}); }));
  rb_close_one(m, minted[0]);
  QEXPECT(rb_fails_without_leak(m, "DOMAIN_CREATE (region handle)", Status::NoMemory,
                                [&] { return m.sys(syscall::kDomainCreate, {2u, 4u, 0, 0, 0, 0}); }));
  QEXPECT(status_of(m.sys(syscall::kEndpointMint, {ep, 9999u, 0x3u, 0, 0, 0})) == Status::Ok);
}

QTEST(rb_ipc_call_naming_one_move_handle_twice_reserves_nothing_and_refunds) {
  RbMachine m(false);
  QREQUIRE(m.k.has_value());
  const u64 ep = m.sys(syscall::kEndpointCreate)->comp.r0;
  const u64 other = m.sys(syscall::kEndpointCreate)->comp.r0;
  const RbSnapshot before = rb_snapshot(m);
  const u32 calls_before = m.k->arenas().calls.live_count();
  MsgBlock msg{};
  msg.cap_count = 2u;
  msg.flags = 0b11u;
  msg.caps[0] = other;
  msg.caps[1] = other;
  QEXPECT(m.hw.write_user(m.root(), *UserPtr::from_raw(kScratchVa + 0x200u), Span<const u8>(msg.to_bytes())).has_value());
  auto c = m.sys(syscall::kIpcCall, {ep, kScratchVa + 0x200u, m.hw.now_ns + 1'000u, 0, 0, 0});
  QREQUIRE(c.has_value());
  QEXPECT(c->comp.status == Status::Invalid);
  QEXPECT(rb_snapshot(m) == before);
  QEXPECT(m.k->arenas().calls.live_count() == calls_before);
  QEXPECT(status_of(m.sys(syscall::kCapInfo, {other, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(m.sys(syscall::kEndpointMint, {other, 7u, 0x3u, 0, 0, 0})) == Status::Ok);
}

QTEST(rb_lease_mint_into_a_full_cap_table_undoes_the_child) {
  RbMachine m(true);
  QREQUIRE(m.k.has_value());
  const u64 ep = m.sys(syscall::kEndpointCreate)->comp.r0;
  QEXPECT(m.hw.write_user(m.root(), *UserPtr::from_raw(kScratchVa + 0x400u), Span<const u8>(rb_child_spec().to_bytes())).has_value());
  (void)rb_fill_cap_table(m, ep);
  QEXPECT(rb_fails_without_leak(m, "LEASE_MINT", Status::NoMemory,
                                [&] { return m.sys(syscall::kLeaseMint, {m.h.lease_hold.raw(), kScratchVa + 0x400u, 0, 0, 0, 0}); }));
}

QTEST(rb_lease_grant_into_a_full_cap_table_leaves_the_lease_grantable) {
  RbMachine m(true);
  QREQUIRE(m.k.has_value());
  const u64 ep = m.sys(syscall::kEndpointCreate)->comp.r0;
  QEXPECT(m.hw.write_user(m.root(), *UserPtr::from_raw(kScratchVa + 0x400u), Span<const u8>(rb_child_spec().to_bytes())).has_value());
  const u64 manage_h = m.sys(syscall::kLeaseMint, {m.h.lease_hold.raw(), kScratchVa + 0x400u, 0, 0, 0, 0})->comp.r0;
  auto minted = rb_fill_cap_table(m, ep);
  QREQUIRE(!minted.empty());
  const u64 mask = LeaseRights(LeaseRight::Dma).bits;
  QEXPECT(rb_fails_without_leak(m, "LEASE_GRANT", Status::NoMemory, [&] { return m.sys(syscall::kLeaseGrant, {manage_h, mask, 0, 0, 0, 0}); }));
  rb_close_one(m, minted[0]);
  QEXPECT(status_of(m.sys(syscall::kLeaseGrant, {manage_h, mask, 0, 0, 0, 0})) == Status::Ok);
}

QTEST(rb_part_claim_whose_insert_fails_undoes_the_child_lease) {
  RbMachine m(true);
  QREQUIRE(m.k.has_value());
  const u64 ep = m.sys(syscall::kEndpointCreate)->comp.r0;
  const u64 hold = m.h.lease_hold.raw();
  auto pm = m.sys(syscall::kPartMint, {hold, 0x0100u, 0, 2u, 0, 0});
  QREQUIRE(pm.has_value() && pm->comp.status == Status::Ok);
  const u64 part_h = pm->comp.r0;
  (void)rb_fill_cap_table(m, ep);
  // Age the part handle's slot to its last generation, so the freed slot retires instead.
  auto& ar = const_cast<KernelArenas&>(m.k->arenas());
  Optional<u64> forged{};
  const u32 index = static_cast<u32>(part_h);
  for (u32 i = 0; i < ar.cap_chunks.capacity(); ++i) {
    auto* ch = ar.cap_chunks.get_idx_mut(*SlotIdx<CapChunkTag>::from_raw(i));
    if (ch == nullptr) continue;
    const usize j = index % kCapChunkSlots;
    if (auto* live = ch->slots[j].get_if<CapSlotLive>();
        live != nullptr && live->gen.raw() == static_cast<u32>(part_h >> 32) && live->cap.holds<PartCap>()) {
      live->gen = Gen<CapSlotTag>{NonZeroU32::const_unchecked(0xFFFF'FFFFu)};
      forged = u64{index} | (u64{0xFFFF'FFFFu} << 32);
    }
  }
  QREQUIRE(forged.has_value());
  const u32 leases = m.k->arenas().leases.live_count();
  const auto bus = m.hw.bus_master_enabled;
  auto c = m.sys(syscall::kPartClaim, {*forged, 0, 0, 0, 0, 0});
  QREQUIRE(c.has_value());
  QEXPECT(c->comp.status == Status::NoMemory);
  QEXPECT(m.k->arenas().leases.live_count() == leases);
  QEXPECT(m.hw.bus_master_enabled == bus);
  u32 offered = 0;
  for (u32 i = 0; i < m.k->arenas().parts.capacity(); ++i) {
    if (const auto* p = m.k->arenas().parts.get_idx(*SlotIdx<PartTag>::from_raw(i)); p && p->state == PartState::Offered) ++offered;
  }
  QEXPECT(offered == 1u);
}

QTEST(rb_hw_mint_routing_and_bind_failures_leave_nothing_behind) {
  RbMachine m(false);
  QREQUIRE(m.k.has_value());
  const u64 hold = m.h.lease_hold.raw();
  m.hw.fail_msi_route = true;
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(msi) route", Status::Invalid, [&] { return m.sys(syscall::kHwMint, {hold, 1u, 0, 0, 0, 0}); }));
  m.hw.fail_msi_route = false;
  m.hw.fail_wire_route = true;
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(wire) route", Status::Invalid, [&] { return m.sys(syscall::kHwMint, {hold, 2u, 5u, 0, 0, 0}); }));
  m.hw.fail_wire_route = false;
  m.hw.fail_io_bind = true;
  QEXPECT(rb_fails_without_leak(m, "HW_MINT(stream) bind", Status::NoMemory, [&] { return m.sys(syscall::kHwMint, {hold, 3u, 0x0100u, 0, 0, 0}); }));
  m.hw.fail_io_bind = false;
  QEXPECT(status_of(m.sys(syscall::kHwMint, {hold, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(m.sys(syscall::kHwMint, {hold, 2u, 5u, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(m.sys(syscall::kHwMint, {hold, 3u, 0x0100u, 0, 0, 0})) == Status::Ok);
}

namespace {
std::pair<u64, u64> rb_stream_and_memory(RbMachine& m) {
  const u64 stream_h = m.sys(syscall::kHwMint, {m.h.lease_hold.raw(), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 mem_h = m.sys(syscall::kMemCreate, {2u, kAfRw, 0, 0, 0, 0})->comp.r0;
  return {stream_h, mem_h};
}
}  // namespace

QTEST(rb_dma_attach_into_a_full_cap_table_unpins_and_frees) {
  RbMachine m(true);
  QREQUIRE(m.k.has_value());
  const u64 ep = m.sys(syscall::kEndpointCreate)->comp.r0;
  auto [st, mem] = rb_stream_and_memory(m);
  (void)rb_fill_cap_table(m, ep);
  QEXPECT(rb_fails_without_leak(m, "DMA_ATTACH insert", Status::NoMemory,
                                [&] { return m.sys(syscall::kDmaAttach, {st, mem, 0, 0x100u, 2u, 1u}); }));
}

QTEST(rb_dma_attach_io_map_failure_on_first_page_frees_outright) {
  RbMachine m(false);
  QREQUIRE(m.k.has_value());
  auto [st, mem] = rb_stream_and_memory(m);
  m.hw.fail_io_map_after = 0u;
  QEXPECT(rb_fails_without_leak(m, "DMA_ATTACH ioMap page 0", Status::NoMemory,
                                [&] { return m.sys(syscall::kDmaAttach, {st, mem, 0, 0x100u, 2u, 1u}); }));
  m.hw.fail_io_map_after.reset();
  QEXPECT(status_of(m.sys(syscall::kDmaAttach, {st, mem, 0, 0x100u, 2u, 1u})) == Status::Ok);
}

QTEST(rb_dma_attach_io_map_failure_after_a_drained_invalidate_frees_outright) {
  RbMachine m(false);
  QREQUIRE(m.k.has_value());
  auto [st, mem] = rb_stream_and_memory(m);
  m.hw.fail_io_map_after = 1u;
  QEXPECT(rb_fails_without_leak(m, "DMA_ATTACH ioMap page 1", Status::NoMemory,
                                [&] { return m.sys(syscall::kDmaAttach, {st, mem, 0, 0x100u, 2u, 1u}); }));
  m.hw.fail_io_map_after.reset();
  QEXPECT(status_of(m.sys(syscall::kDmaAttach, {st, mem, 0, 0x100u, 2u, 1u})) == Status::Ok);
}

QTEST(rb_dma_attach_io_map_failure_with_a_pending_invalidate_quarantines) {
  RbMachine m(false);
  QREQUIRE(m.k.has_value());
  auto [st, mem] = rb_stream_and_memory(m);
  const RbSnapshot before = rb_snapshot(m);
  m.hw.fail_io_map_after = 1u;
  m.hw.pending_io_sync = true;
  auto c = m.sys(syscall::kDmaAttach, {st, mem, 0, 0x100u, 2u, 1u});
  QREQUIRE(c.has_value());
  QEXPECT(c->comp.status == Status::NoMemory);
  RbSnapshot during = rb_snapshot(m);
  QEXPECT(during.live_caps == before.live_caps);
  QEXPECT(during.iommu_entries == before.iommu_entries);
  QEXPECT(during.loans == before.loans + 1u);
  QEXPECT(during.objects == before.objects + 1u);
  QEXPECT(during.dma_pins == before.dma_pins + 2u);
  if (!(during.dma_pins == before.dma_pins + 2u)) rb_dump("pending (expected loan +1, pins +2)", before, during);
  u32 quarantined = 0;
  for (u32 i = 0; i < m.k->arenas().streams.capacity(); ++i) {
    if (const auto* s = m.k->arenas().streams.get_idx(*SlotIdx<StreamTag>::from_raw(i)); s && s->quarantined) ++quarantined;
  }
  QEXPECT(quarantined == 1u);
  QEXPECT(status_of(m.sys(syscall::kDmaAttach, {st, mem, 0, 0x100u, 2u, 1u})) == Status::Quarantined);
  QEXPECT(status_of(m.sys(syscall::kHwOp, {st, 1u, 0, 0, 0, 0})) == Status::Busy);
  m.hw.fail_io_map_after.reset();
  m.hw.pending_io_sync = false;
  QEXPECT(status_of(m.sys(syscall::kHwOp, {st, 1u, 0, 0, 0, 0})) == Status::Ok);
  during = rb_snapshot(m);
  if (!(during == before)) rb_dump("pending invalidate release", before, during);
  QEXPECT(during == before);
}

namespace {
bool rb_map_fails_without_leak(RbMachine& m, const char* what, u64 backing, u32 pages) {
  const RbSnapshot before = rb_snapshot(m);
  MapItem it{};
  it.prot = static_cast<u8>(PageProt::ReadWrite);
  it.backing = backing; it.pages = pages; it.va_page = ~u64{0};
  QEXPECT(m.hw.write_user(m.root(), *UserPtr::from_raw(kScratchVa + 0x600u), Span<const u8>(it.to_bytes())).has_value());
  auto c = m.sys(syscall::kRegionMap, {m.h.root_region.raw(), kScratchVa + 0x600u, 1u, 0, 0, 0});
  bool good = c.has_value() && c->comp.r0 == 0u;
  Array<u8, MapItem::kSize> out{};
  QEXPECT(m.hw.read_user(m.root(), *UserPtr::from_raw(kScratchVa + 0x600u), Span<u8>(out)).has_value());
  if (read_u32_le(Span<const u8>(out), 0) != static_cast<u32>(Status::NoMemory)) {
    std::fprintf(stderr, "  %s: item status %u\n", what, read_u32_le(Span<const u8>(out), 0));
    good = false;
  }
  const RbSnapshot after = rb_snapshot(m);
  if (!(after == before)) { rb_dump(what, before, after); good = false; }
  return good;
}
}  // namespace

QTEST(rb_region_map_hardware_failure_part_way_rolls_back) {
  RbMachine m(false);
  QREQUIRE(m.k.has_value());
  const u64 mem = m.sys(syscall::kMemCreate, {3u, kAfRw, 0, 0, 0, 0})->comp.r0;
  m.hw.fail_map_after = 2u;
  QEXPECT(rb_map_fails_without_leak(m, "REGION_MAP(ram)", mem, 3u));
  m.hw.fail_map_after.reset();
  const u64 win = m.sys(syscall::kHwMint, {m.h.lease_hold.raw(), 0u, 0x1000'0000u, 0x3000u, 0, 0})->comp.r0;
  m.hw.fail_map_device_after = 2u;
  QEXPECT(rb_map_fails_without_leak(m, "REGION_MAP(window)", win, 3u));
  m.hw.fail_map_device_after.reset();
}

// ---------------------------------------------------------------------------
// Parts (PA1-PA3), checked against the Swift kernel at a1f3ae4.
// ---------------------------------------------------------------------------
namespace {
struct PartRig {
  Booted b;
  u64 mgr{0}, hold{0};
  PartRig() {
    if (!b.k) return;
    map_scratch(b);
    LeaseSpecWire sw{};
    sw.rid_lo = 0x300u; sw.rid_hi = 0x30Fu;
    sw.msi_budget = 8u; sw.object_quota = 10u;
    sw.flags = LeaseSpecWire::kFlagHasRid;
    put_in(b, af_dom(b), kScratchVa, Span<const u8>(sw.to_bytes()));
    mgr = b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})->comp.r0;
    hold = b.sys(syscall::kLeaseGrant, {mgr, 0x3FFu, 0, 0, 0, 0})->comp.r0;
  }
  const LeaseRecord* parent() {
    for (u32 i = 0; i < b.k->arenas().leases.capacity(); ++i) {
      const auto* l = b.k->arenas().leases.get_idx(*SlotIdx<LeaseTag>::from_raw(i));
      if (l != nullptr && l->rid_range && l->rid_range->lo == 0x300u && !l->claimed_part) return l;
    }
    return nullptr;
  }
};
u32 rig_parts_in(Booted& b, PartState st) {
  u32 n = 0;
  for (u32 i = 0; i < b.k->arenas().parts.capacity(); ++i) {
    if (const auto* p = b.k->arenas().parts.get_idx(*SlotIdx<PartTag>::from_raw(i)); p && p->state == st) ++n;
  }
  return n;
}
}  // namespace

QTEST(part_mint_claim_and_end_follow_swift) {
  PartRig r;
  QREQUIRE(r.b.k.has_value());
  auto& b = r.b;
  auto pm = b.sys(syscall::kPartMint, {r.hold, 0x301u, 2u, 3u, 0, 0});
  QREQUIRE(pm.has_value() && pm->comp.status == Status::Ok);
  QEXPECT(pm->comp.r1 == 0x301u);
  QEXPECT(status_of(b.sys(syscall::kPartMint, {r.hold, 0x400u, 2u, 3u, 0, 0})) == Status::Invalid);
  QEXPECT(status_of(b.sys(syscall::kPartMint, {r.mgr, 0x301u, 2u, 3u, 0, 0})) == Status::NoRights);
  auto pm2 = b.sys(syscall::kPartMint, {r.hold, 0x301u, 0u, 0u, 0, 0});  // same RID: no conflict
  QREQUIRE(pm2.has_value() && pm2->comp.status == Status::Ok);
  QEXPECT(rig_parts_in(b, PartState::Offered) == 2u);

  auto cl = b.sys(syscall::kPartClaim, {pm->comp.r0, 0, 0, 0, 0, 0});
  QREQUIRE(cl.has_value() && cl->comp.status == Status::Ok);
  QEXPECT(cl->comp.r1 == 0u && cl->comp.r2 == 0u);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {pm->comp.r0, 0, 0, 0, 0, 0})) == Status::Revoked);
  QEXPECT(b.sys(syscall::kCapInfo, {cl->comp.r0, 0, 0, 0, 0, 0})->comp.r1 == 0x1CBu);  // copy|hold|watch|mmio|irq|dma
  QEXPECT(b.sys(syscall::kLeaseQuery, {cl->comp.r0, 0, 0, 0, 0, 0})->comp.r0 == 2u);
  QEXPECT(b.sys(syscall::kLeaseQuery, {cl->comp.r0, 4u, 0, 0, 0, 0})->comp.r0 == 3u);
  auto q5 = b.sys(syscall::kLeaseQuery, {cl->comp.r0, 5u, 0, 0, 0, 0});
  QEXPECT(q5->comp.r0 == 1u && q5->comp.r1 == 0u);
  QEXPECT(b.sys(syscall::kLeaseQuery, {r.hold, 4u, 0, 0, 0, 0})->comp.r0 == 8u);  // parent not charged
  QEXPECT(b.hw.bus_master_enabled[0x301u] == false);  // Decode
  QEXPECT(rig_parts_in(b, PartState::Claimed) == 1u);

  // The child mints a line from its own budget.
  QEXPECT(status_of(b.sys(syscall::kHwMint, {cl->comp.r0, 1u, 0, 0, 0, 0})) == Status::Ok);
  // Its quota is 8: the line and seven streams fit, the next does not.
  for (u32 i = 0; i < 7u; ++i) QEXPECT(status_of(b.sys(syscall::kHwMint, {cl->comp.r0, 3u, 0x301u, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kHwMint, {cl->comp.r0, 3u, 0x301u, 0, 0, 0})) == Status::BudgetExceeded);
  // Closing the child's only holder ends and frees it: the part is spent.
  af_close(b, cl->comp.r0);
  QEXPECT(rig_parts_in(b, PartState::Spent) == 1u);
  QEXPECT(b.sys(syscall::kLeaseQuery, {r.hold, 4u, 0, 0, 0, 0})->comp.r0 == 8u);
  QEXPECT(status_of(b.sys(syscall::kPartClaim, {pm->comp.r0, 0, 0, 0, 0, 0})) == Status::Revoked);
}

QTEST(part_revoke_takes_the_latest_match_and_parts_outlive_their_handles) {
  PartRig r;
  QREQUIRE(r.b.k.has_value());
  auto& b = r.b;
  const u64 p0 = b.sys(syscall::kPartMint, {r.hold, 0x301u, 2u, 3u, 0, 0})->comp.r0;
  const u64 p1 = b.sys(syscall::kPartMint, {r.hold, 0x301u, 0u, 0u, 0, 0})->comp.r0;
  const u64 c1 = b.sys(syscall::kPartClaim, {p1, 0, 0, 0, 0, 0})->comp.r0;
  // The later part (claimed) is the match: its child ends, the earlier part stays offered.
  QEXPECT(status_of(b.sys(syscall::kPartRevoke, {r.hold, 0x301u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.sys(syscall::kLeaseQuery, {c1, 0, 0, 0, 0, 0})->comp.r0 == 6u);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {p0, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kPartRevoke, {r.mgr, 0x301u, 0, 0, 0, 0})) == Status::NoRights);
  QEXPECT(status_of(b.sys(syscall::kPartRevoke, {r.hold, 0x305u, 0, 0, 0, 0})) == Status::Invalid);
  // Closing a part's handle leaves the part (and its quota charge) until the lease's sever.
  const u32 used = r.parent()->objects_used;
  af_close(b, p0);
  QEXPECT(rig_parts_in(b, PartState::Offered) == 1u);
  QEXPECT(r.parent()->objects_used == used);
  QEXPECT(status_of(b.sys(syscall::kLeaseEnd, {r.mgr, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.k->arenas().parts.live_count() == 0u);
}

// Swift bd9095f fixed this (the test failed on a1f3ae4): a1f3ae4 charged its parent nothing for a
// claimed part's lease but refunded quota + 1 and the MSI budget when it ended, so the parent
// forgot its parts and a quota-10 lease ended up holding 12. Now neither charges nor refunds.
QTEST(an_ended_claim_does_not_refund_its_parent) {
  PartRig r;
  QREQUIRE(r.b.k.has_value());
  auto& b = r.b;
  const u64 p0 = b.sys(syscall::kPartMint, {r.hold, 0x301u, 2u, 3u, 0, 0})->comp.r0;
  (void)b.sys(syscall::kPartMint, {r.hold, 0x301u, 0u, 0u, 0, 0});
  const u64 c0 = b.sys(syscall::kPartClaim, {p0, 0, 0, 0, 0, 0})->comp.r0;
  af_close(b, c0);
  QEXPECT(r.parent()->objects_used == 2u);
  u32 extra = 0;
  while (status_of(b.sys(syscall::kPartMint, {r.hold, 0x302u, 0, 0, 0, 0})) == Status::Ok && extra < 50u) ++extra;
  QEXPECT(extra == 8u);  // Swift: 10
}

// ---------------------------------------------------------------------------
// LX6: a dying domain's lease objects go with their handles or their lease, and reaping does
// not wait for them. Checked against the Swift kernel at a1f3ae4.
// ---------------------------------------------------------------------------
namespace {
// Domain A (on cpu 1) holds a copy of the root's holder handle on a child lease, mints a stream
// and attaches a loan charged to itself.
struct Lx6Rig {
  Booted b = smp2();
  const CpuId c1{1};
  u64 mgr{0}, hold{0}, a_h{0};
  SlotIdx<DomainTag> a_dom = kRootDom;
  bool ok{false};
  explicit Lx6Rig(bool root_keeps_hold, bool a_mints_lease = false) {
    if (!b.k) return;
    map_scratch(b);
    LeaseSpecWire sw{};
    sw.rid_lo = 0x300u; sw.rid_hi = 0x30Fu;
    sw.msi_budget = 8u; sw.object_quota = 10u;
    sw.flags = LeaseSpecWire::kFlagHasRid;
    put_in(b, kRootDom, kScratchVa, Span<const u8>(sw.to_bytes()));
    mgr = b.sys(syscall::kLeaseMint, {b.h.lease_hold.raw(), kScratchVa, 0, 0, 0, 0})->comp.r0;
    hold = b.sys(syscall::kLeaseGrant, {mgr, 0x3FFu, 0, 0, 0, 0})->comp.r0;
    const u16 hold_rights = static_cast<u16>(b.sys(syscall::kCapInfo, {hold, 0, 0, 0, 0, 0})->comp.r1);
    auto ca = b.sys(syscall::kDomainCreate, {16u, 32u, 0u, 0, 0, 0});
    a_h = ca->comp.r0;
    const u64 base = b.cfg.user.base.raw;
    auto th = b.sys(syscall::kThreadCreate, {a_h, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
    (void)b.sys(syscall::kThreadStart, {th->comp.r0, b.h.root_sched.raw(), 2u, 0, 0, 0});
    if (!sim_entry(*b.k, b.hw, c1, EntryCrossCpu{}).holds<ExitRun>()) return;
    a_dom = b.k->arenas().threads.get_idx(b.k->current_thread(c1)->idx)->domain.idx;
    const u64 a_hold = km_copy(b, kRootDom, a_h, hold, hold_rights);
    if (!root_keeps_hold) af_close(b, hold);
    if (!b.hw.map_direct(a_dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'2000ull}}, PageProt::ReadWrite,
                         CoherenceClass::Cached)) return;
    u64 use_hold = a_hold;
    u16 rid = 0x301u;
    if (a_mints_lease) {  // A's own child lease carries the stream
      LeaseSpecWire sw2{};
      sw2.rid_lo = 0x304u; sw2.rid_hi = 0x305u;
      sw2.object_quota = 4u;
      sw2.flags = LeaseSpecWire::kFlagHasRid;
      put_in(b, a_dom, kScratchVa, Span<const u8>(sw2.to_bytes()));
      auto am = sys_on(b, c1, syscall::kLeaseMint, {a_hold, kScratchVa, 0, 0, 0, 0});
      if (!am || am->comp.status != Status::Ok) return;
      auto ah = sys_on(b, c1, syscall::kLeaseGrant, {am->comp.r0, 0x3FFu, 0, 0, 0, 0});
      if (!ah || ah->comp.status != Status::Ok) return;
      use_hold = ah->comp.r0;
      rid = 0x304u;
    }
    auto st = sys_on(b, c1, syscall::kHwMint, {use_hold, 3u, rid, 0, 0, 0});
    auto mem = sys_on(b, c1, syscall::kMemCreate, {1u, u64(PageProt::ReadWrite), 0u, 0, 0, 0});
    if (!st || !mem || st->comp.status != Status::Ok || mem->comp.status != Status::Ok) return;
    auto ln = sys_on(b, c1, syscall::kDmaAttach, {st->comp.r0, mem->comp.r0, 0u, 0x10u, 1u, 0});
    ok = ln && ln->comp.status == Status::Ok;
  }
  void tick(u32 n) { for (u32 i = 0; i < n; ++i) (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{}); }
  u32 loans() { return static_cast<u32>(b.k->arenas().loans.live_count()); }
  const DomainRecord* dom(SlotIdx<DomainTag> d) { return b.k->arenas().domains.get_idx(d); }
  u32 lease_phase() { return static_cast<u32>(b.sys(syscall::kLeaseQuery, {mgr, 0, 0, 0, 0, 0})->comp.r0); }
};
}  // namespace

// Swift: A is freed at once though its loan is still quarantining; the lease (another holder
// left) stays Held; the loan goes when the lease ends.
QTEST(a_killed_lease_user_is_reaped_while_its_loan_still_drains) {
  Lx6Rig r(true);
  QREQUIRE(r.ok);
  r.b.hw.pending_io_sync = true;
  (void)r.b.sys(syscall::kDomainKill, {r.a_h, 0, 0, 0, 0, 0});
  r.tick(60);
  QEXPECT(r.b.k->check_invariants().has_value());
  QEXPECT(r.dom(r.a_dom) == nullptr);
  QEXPECT(r.loans() == 1u);
  QEXPECT(r.lease_phase() == 2u);  // Held
  // Swift `orphanOrReapOwnedMemory`: A's memory, still loaned, moves to A's parent (TD2).
  u32 orphans = 0;
  for (u32 i = 0; i < r.b.k->arenas().memories.high_water(); ++i) {
    const auto* m = r.b.k->arenas().memories.get_idx(*SlotIdx<MemoryTag>::from_raw(i));
    if (m != nullptr && m->owner == kRootDom && m->dma_loans == 1u) ++orphans;
  }
  QEXPECT(orphans == 1u);
  r.b.hw.pending_io_sync = false;
  r.tick(10);
  // Swift: A's death does not release the quarantine; the lease's end does. C++ destroys the
  // stream at its last handle close (CA6 remainder, awaiting decision), which frees the loan.
  constexpr bool kStreamOutlivesLastClose = false;
  if constexpr (kStreamOutlivesLastClose) QEXPECT(r.loans() == 1u);
  QEXPECT(status_of(r.b.sys(syscall::kLeaseEnd, {r.mgr, 0, 0, 0, 0, 0})) == Status::Ok);
  r.tick(20);
  QEXPECT(r.b.k->check_invariants().has_value());
  QEXPECT(r.loans() == 0u);
  QEXPECT(r.lease_phase() == 5u);  // Clear: the manager acks
}

// Swift: the last holder's handle goes with A, ending the lease with the kernel's ack; with the
// sync done the kill's own entry frees everything.
QTEST(a_killed_last_holder_ends_the_lease) {
  Lx6Rig r(false);
  QREQUIRE(r.ok);
  (void)r.b.sys(syscall::kDomainKill, {r.a_h, 0, 0, 0, 0, 0});
  r.tick(60);
  QEXPECT(r.b.k->check_invariants().has_value());
  QEXPECT(r.dom(r.a_dom) == nullptr);
  QEXPECT(r.loans() == 0u);
  QEXPECT(r.lease_phase() == 6u);
}

// Swift: a failed sync stalls the lease's sever for good, with A already freed.
QTEST(a_killed_holders_lease_stalls_on_a_failed_sync) {
  Lx6Rig r(false);
  QREQUIRE(r.ok);
  r.b.hw.fail_io_sync = true;
  (void)r.b.sys(syscall::kDomainKill, {r.a_h, 0, 0, 0, 0, 0});
  r.tick(60);
  QEXPECT(r.b.k->check_invariants().has_value());
  QEXPECT(r.dom(r.a_dom) == nullptr);
  QEXPECT(r.loans() == 1u);
  QEXPECT(r.lease_phase() == 0x104u);
}

// Swift: a lease A minted, stalled after A's handles closed, does not hold A: A is freed and the
// lease keeps its stale owner.
QTEST(a_killed_domains_stalled_lease_does_not_hold_it) {
  Lx6Rig r(true, true);
  QREQUIRE(r.ok);
  r.b.hw.fail_io_sync = true;
  (void)r.b.sys(syscall::kDomainKill, {r.a_h, 0, 0, 0, 0, 0});
  r.tick(60);
  QEXPECT(r.b.k->check_invariants().has_value());
  QEXPECT(r.dom(r.a_dom) == nullptr);
  u32 stalled_of_a = 0;
  for (u32 i = 0; i < r.b.k->arenas().leases.capacity(); ++i) {
    const auto* l = r.b.k->arenas().leases.get_idx(*SlotIdx<LeaseTag>::from_raw(i));
    if (l && l->owner.idx == r.a_dom && l->step == SeverStep::HardwareStalled) ++stalled_of_a;
  }
  QEXPECT(stalled_of_a == 1u);
  QEXPECT(r.loans() == 1u);
  QEXPECT(r.lease_phase() == 2u);  // the root's lease, still held by the root
}

// Swift bd9095f fixed this (the test failed on a1f3ae4): a loan outliving its charged domain must
// not refund the domain that reuses its slot. In a1f3ae4 the new domain's count dropped from 3 to 2
// while it holds 3 objects.
QTEST(a_dead_domains_loan_does_not_refund_its_slots_next_domain) {
  Lx6Rig r(true);
  QREQUIRE(r.ok);
  r.b.hw.pending_io_sync = true;
  (void)r.b.sys(syscall::kDomainKill, {r.a_h, 0, 0, 0, 0, 0});
  r.tick(60);
  QREQUIRE(r.dom(r.a_dom) == nullptr);
  auto cc = r.b.sys(syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(cc.has_value() && cc->comp.status == Status::Ok);
  QREQUIRE(r.dom(r.a_dom) != nullptr);  // C took A's slot
  const u64 base = r.b.cfg.user.base.raw;
  QREQUIRE(status_of(r.b.sys(syscall::kThreadCreate, {cc->comp.r0, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0})) ==
           Status::Ok);
  const u32 used = r.dom(r.a_dom)->budget.objects.used().raw;
  QEXPECT(r.b.k->check_invariants().has_value());
  r.b.hw.pending_io_sync = false;
  (void)r.b.sys(syscall::kLeaseEnd, {r.mgr, 0, 0, 0, 0, 0});
  r.tick(20);
  QEXPECT(r.loans() == 0u);
  QEXPECT(r.dom(r.a_dom)->budget.objects.used().raw == used);
  QEXPECT(r.b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// RegisterStateTests (Swift a1f3ae4). pc/sp are offsets from the user base, as in the other ports.
// ---------------------------------------------------------------------------
namespace {
Array<u8, 160> rs_read_general(Booted& b, u64 th) {
  Array<u8, 160> img{};
  (void)b.sys(syscall::kThreadReadState, {th, 0u, kScratchVa, 160u, 0, 0});
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(img));
  return img;
}
}  // namespace

QTEST(register_access_needs_stopped_thread_and_validates_image) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 base = b.cfg.user.base.raw;
  const u64 th = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kThreadStart, {th, b.h.root_sched.raw(), 0, 0, 0, 0});

  QEXPECT(status_of(b.sys(syscall::kThreadReadState, {th, 0u, kScratchVa, 160u, 0, 0})) == Status::NotStopped);
  QEXPECT(status_of(b.sys(syscall::kThreadSuspend, {th, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kThreadReadState, {th, 0u, kScratchVa, 152u, 0, 0})) == Status::Invalid);
  auto rd = b.sys(syscall::kThreadReadState, {th, 0u, kScratchVa, 160u, 0, 0});
  QEXPECT(rd.has_value() && rd->comp.status == Status::Ok && rd->comp.r0 == 160u);

  Array<u8, 160> img{};
  write_u64_le(Span<u8>(img), 16 * 8, base + 0x3'0000u);
  put_in(b, kRootDom, kScratchVa, Span<const u8>(img));
  QEXPECT(status_of(b.sys(syscall::kThreadWriteState, {th, 0u, kScratchVa, 160u, 0, 0})) == Status::Invalid);

  write_u64_le(Span<u8>(img), 15 * 8, base + 0x2'0000u);
  write_u64_le(Span<u8>(img), 17 * 8, 0u);
  put_in(b, kRootDom, kScratchVa, Span<const u8>(img));
  QEXPECT(status_of(b.sys(syscall::kThreadWriteState, {th, 0u, kScratchVa, 160u, 0, 0})) == Status::Ok);

  Array<u8, 160> zero{};
  put_in(b, kRootDom, kScratchVa, Span<const u8>(zero));
  const auto back = rs_read_general(b, th);
  QEXPECT(read_u64_le(Span<const u8>(back), 15 * 8) == base + 0x2'0000u);
  QEXPECT(read_u64_le(Span<const u8>(back), 17 * 8) == 0x202u);
}

QTEST(new_thread_starts_with_entry_state_and_tls_reaches_frame) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 base = b.cfg.user.base.raw;
  const auto init_tid = b.k->current_thread(CpuId::boot());
  QREQUIRE(init_tid.has_value());
  const u64 th = b.sys(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'1000u, base + 0x3'2000u, 77u, 0, 0})->comp.r0;
  (void)b.sys(syscall::kThreadStart, {th, b.h.root_sched.raw(), 0, 0, 0, 0});

  (void)b.sys(syscall::kThreadYield, {0, 0, 0, 0, 0, 0});
  QEXPECT(b.k->current_thread(CpuId::boot()) != init_tid);
  (void)b.sys(syscall::kThreadSetTls, {0xAAA0u, 0xBBB0u, 0, 0, 0, 0});
  (void)b.sys(syscall::kThreadYield, {0, 0, 0, 0, 0, 0});
  QEXPECT(b.k->current_thread(CpuId::boot()) == init_tid);

  (void)b.sys(syscall::kThreadSuspend, {th, 0, 0, 0, 0, 0});
  const auto img = rs_read_general(b, th);
  QEXPECT(read_u64_le(Span<const u8>(img), 15 * 8) == base + 0x2'1000u);
  QEXPECT(read_u64_le(Span<const u8>(img), 16 * 8) == base + 0x3'2000u);
  QEXPECT(read_u64_le(Span<const u8>(img), 5 * 8) == 77u);
  QEXPECT(read_u64_le(Span<const u8>(img), 17 * 8) == 0x202u);
  QEXPECT(read_u64_le(Span<const u8>(img), 18 * 8) == 0xAAA0u);
  QEXPECT(read_u64_le(Span<const u8>(img), 19 * 8) == 0xBBB0u);
}

// ---------------------------------------------------------------------------
// D: real copy-on-write. Checked against the Swift kernel at a1f3ae4.
// ---------------------------------------------------------------------------
namespace {
Optional<u64> cow_frame(Booted& b, SlotIdx<DomainTag> dom, u64 va) {
  auto m = b.hw.lookup_mapping(dom, va);
  if (!m) return nullopt;
  return m->frame.addr.raw;
}
// A write fault at `va`; true if the faulting thread kept running (the fault was absorbed).
bool cow_write_fault(Booted& b, u64 va) {
  const auto before = b.k->current_thread(CpuId::boot());
  (void)sim_entry(*b.k, b.hw, CpuId::boot(),
                  EntryFault{FaultInfo{.fault_class = FaultClass::MemoryAccess, .access = 2u, .address = va,
                                       .pc = b.cfg.user.base.raw + 0x2'0004u, .code = 0}});
  return b.k->current_thread(CpuId::boot()) == before;
}
}  // namespace

// Swift: the clone takes no frames; the source's PTE goes read-only; a write fault copies the
// page (one frame) and resumes the thread with the PTE read-write.
QTEST(a_cow_clone_shares_frames_until_a_write_fault_copies_one) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 2u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  const Array<u8, 4> pat{0xC0, 0xFF, 0xEE, 0x11};
  QREQUIRE(b.hw.write_user(dom, *UserPtr::from_raw(r.base + 8u), Span<const u8>(pat)).has_value());
  const u32 before = free_frames(b);
  auto cl = b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0});
  QREQUIRE(cl.has_value() && cl->comp.status == Status::Ok);
  QEXPECT(free_frames(b) == before);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadOnly});
  QEXPECT(b.k->check_invariants().has_value());
  const auto old = cow_frame(b, dom, r.base);
  QEXPECT(cow_write_fault(b, r.base));
  QEXPECT(free_frames(b) == before - 1u);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(cow_frame(b, dom, r.base) != old);
  Array<u8, 4> got{};
  QREQUIRE(b.hw.read_user(dom, *UserPtr::from_raw(r.base + 8u), Span<u8>(got)).has_value());
  QEXPECT(got == pat);  // the copy carries the page's contents
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(!hw_disagreement(*b.k, b.hw).has_value());
  // The clone, now the frame's sole sharer, still breaks on its first write (Swift copies anyway).
  QEXPECT(af_map_one(b, r.region, cl->comp.r0, 0u, 1u, PageProt::ReadWrite) == Status::Ok);
  const u64 cva = r.base + kAfPage;
  QEXPECT(af_pte(b, dom, cva) == Optional<PageProt>{PageProt::ReadOnly});
  QEXPECT(cow_write_fault(b, cva));
  QEXPECT(af_pte(b, dom, cva) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(!hw_disagreement(*b.k, b.hw).has_value());
}

// Swift bd9095f fixed this (the test failed on a1f3ae4): a break re-points every mapping of the
// page. a1f3ae4 re-pointed only the faulting VA: the other PTE kept the old frame
// (hardwareDisagrees(2)) and a write through it was delivered as a real fault.
QTEST(a_cow_break_repoints_every_mapping_of_the_page) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 2u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 1u, PageProt::ReadWrite) == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(cow_write_fault(b, r.base));
  QEXPECT(cow_frame(b, dom, r.base) == cow_frame(b, dom, r.base + kAfPage));
  QEXPECT(af_pte(b, dom, r.base + kAfPage) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(!hw_disagreement(*b.k, b.hw).has_value());
  QEXPECT(b.k->check_invariants().has_value());
}

// Swift bd9095f fixed this (the test failed on a1f3ae4): DMA_ATTACH's break re-points the user
// mapping too. In a1f3ae4 the device got the copy while the CPU kept the old frame.
QTEST(a_dma_attach_cow_break_keeps_cpu_and_device_on_one_frame) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 1u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0})) == Status::Ok);
  const u64 st = b.sys(syscall::kHwMint, {b.h.lease_hold.raw(), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  QREQUIRE(status_of(b.sys(syscall::kDmaAttach, {st, r.mem, 0u, 0x100u, 1u, 0u})) == Status::Ok);
  QEXPECT(!hw_disagreement(*b.k, b.hw).has_value());
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(b.k->check_invariants().has_value());
}

// Swift bd9095f fixed this (the test failed on a1f3ae4): the clone write-protects only the source's
// CoW pages. a1f3ae4 protected the whole mapping, so a loaned page (copied, not CoW) stayed
// read-only and a write to it was delivered as a fault.
QTEST(a_cow_clone_leaves_a_loaned_page_writable) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 2u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(af_map_one(b, r.region, r.mem, 1u, 1u, PageProt::ReadWrite) == Status::Ok);
  const u64 st = b.sys(syscall::kHwMint, {b.h.lease_hold.raw(), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  QREQUIRE(status_of(b.sys(syscall::kDmaAttach, {st, r.mem, 0u, 0x100u, 1u, 0u})) == Status::Ok);
  QREQUIRE(status_of(b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(af_pte(b, dom, r.base + kAfPage) == Optional<PageProt>{PageProt::ReadOnly});
  QEXPECT(b.k->check_invariants().has_value());
}

// Swift: a clone needs no free frame; a write fault with none free is delivered.
QTEST(a_cow_write_fault_with_no_free_frame_is_delivered) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 1u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  auto hog = b.sys(syscall::kMemCreate, {free_frames(b), kAfRw, 0, 0, 0, 0});
  QREQUIRE(hog.has_value() && hog->comp.status == Status::Ok);
  QREQUIRE(free_frames(b) == 0u);
  QEXPECT(status_of(b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadOnly});
  QEXPECT(!cow_write_fault(b, r.base));  // delivered: the root thread had no fault handler
}

namespace {
u64 vs_map(Booted& b, u64 region, u64 backing, u32 pages, u64 va_page, PageProt prot) {
  MapItem mi{};
  mi.prot = static_cast<u8>(prot);
  mi.backing = backing; mi.backing_page = 0; mi.pages = pages; mi.va_page = va_page;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(mi.to_bytes()));
  auto c = b.sys(syscall::kRegionMap, {region, kScratchVa, 1u, 0, 0, 0});
  QEXPECT(c.has_value() && c->comp.r0 == 1u);
  Array<u8, MapItem::kSize> out{};
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(out));
  return read_u64_le(Span<const u8>(out), 0x20);
}
}  // namespace

QTEST(memory_regions_wx_and_cow) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 mem = b.sys(syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 va_orig = vs_map(b, b.h.root_region.raw(), mem, 2u, ~u64{0}, PageProt::ReadWrite);
  const char* text = "QUARK-COW-TEST";
  Array<u8, 14> orig{};
  for (usize i = 0; i < 14; ++i) orig[i] = static_cast<u8>(text[i]);
  QREQUIRE(b.hw.write_user(kRootDom, *UserPtr::from_raw(va_orig), Span<const u8>(orig)).has_value());

  const u64 clone = b.sys(syscall::kMemCloneCow, {mem, 0xFFu, 0, 0, 0, 0})->comp.r0;
  const u64 va_clone = vs_map(b, b.h.root_region.raw(), clone, 2u, ~u64{0}, PageProt::ReadWrite);
  Array<u8, 14> rb{};
  QEXPECT(b.hw.read_user(kRootDom, *UserPtr::from_raw(va_clone), Span<u8>(rb)).has_value() && rb == orig);
  QEXPECT(b.hw.lookup_mapping(kRootDom, va_clone)->prot == PageProt::ReadOnly);

  const char* mtext = "MUTATED-CLONE!";
  Array<u8, 14> mut{};
  for (usize i = 0; i < 14; ++i) mut[i] = static_cast<u8>(mtext[i]);
  QEXPECT(!b.hw.write_user(kRootDom, *UserPtr::from_raw(va_clone), Span<const u8>(mut)).has_value());
  (void)sim_entry(*b.k, b.hw, CpuId::boot(),
                  EntryFault{FaultInfo{.fault_class = FaultClass::MemoryAccess, .access = 2u, .address = va_clone,
                                       .pc = b.cfg.user.base.raw + 0x1'0010u, .code = 0}});
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(b.hw.write_user(kRootDom, *UserPtr::from_raw(va_clone), Span<const u8>(mut)).has_value());
  QEXPECT(b.hw.read_user(kRootDom, *UserPtr::from_raw(va_orig), Span<u8>(rb)).has_value() && rb == orig);
  QEXPECT(b.hw.read_user(kRootDom, *UserPtr::from_raw(va_clone), Span<u8>(rb)).has_value() && rb == mut);

  // Executable mint copies the frames and syncs the icache for each.
  const u64 icache_before = b.hw.sync_icache_count;
  const u64 exec = b.sys(syscall::kMemCloneCow, {mem, u64(PageProt::ReadExec), 0, 0, 0, 0})->comp.r0;
  QEXPECT(b.hw.sync_icache_count == icache_before + 2u);
  auto rx = b.sys(syscall::kRegionCreate, {b.h.root_region.raw(), ~u64{0}, 4u, u64((ProtSet::read() | ProtSet::exec()).bits), 0, 0});
  QREQUIRE(rx.has_value() && rx->comp.status == Status::Ok);
  const u64 va_rx = vs_map(b, rx->comp.r0, exec, 2u, 0u, PageProt::ReadExec);
  RangeItem bad{};
  bad.prot = static_cast<u8>(PageProt::ReadWrite);
  bad.va = va_rx; bad.pages = 2u;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(bad.to_bytes()));
  QEXPECT(b.sys(syscall::kRegionProtect, {rx->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 0u);
}

// ---------------------------------------------------------------------------
// VerticalSliceTests (Swift a1f3ae4), the four besides memoryRegionsWxAndCow.
// ---------------------------------------------------------------------------
QTEST(boot_and_capability_lifecycle) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 self = HandleId::self_handle().raw();
  auto c0 = b.sys(syscall::kCapInfo, {self, 0, 0, 0, 0, 0});
  QEXPECT(c0.has_value() && c0->comp.status == Status::Ok);
  QEXPECT(c0->comp.r0 == u64(Kind::Domain) && c0->comp.r1 == u64(DomainRights::all().bits));

  const u64 sig = b.sys(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  CopyItem ci{};
  ci.mask = SignalRights(SignalRight::Watch).bits; ci.h = sig;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(ci.to_bytes()));
  auto c2 = b.sys(syscall::kCapCopy, {self, kScratchVa, 1u, 0, 0, 0});
  QEXPECT(c2.has_value() && c2->comp.status == Status::Ok && c2->comp.r0 == 1u && c2->comp.r1 == 1u);
  Array<u8, CopyItem::kSize> out{};
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(out));
  QEXPECT(read_u32_le(Span<const u8>(out), 0) == u32(Status::Ok));
  const u64 sig_copy = read_u64_le(Span<const u8>(out), 0x10);
  QEXPECT(sig_copy != sig);

  ci.h = sig_copy;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(ci.to_bytes()));
  auto c3 = b.sys(syscall::kCapCopy, {self, kScratchVa, 1u, 0, 0, 0});
  QEXPECT(c3.has_value() && c3->comp.status == Status::Ok && c3->comp.r0 == 0u && c3->comp.r1 == 1u);
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(out));
  QEXPECT(read_u32_le(Span<const u8>(out), 0) == u32(Status::NotTransferable));

  put_in(b, kRootDom, kScratchVa, Span<const u8>(close_item(sig)));
  put_in(b, kRootDom, kScratchVa + CloseItem::kSize, Span<const u8>(close_item(sig_copy)));
  auto c4 = b.sys(syscall::kCapClose, {kScratchVa, 2u, 0, 0, 0, 0});
  QEXPECT(c4.has_value() && c4->comp.status == Status::Ok && c4->comp.r0 == 2u && c4->comp.r1 == 2u);
  QEXPECT(status_of(b.sys(syscall::kCapInfo, {sig, 0, 0, 0, 0, 0})) == Status::Revoked);
}

QTEST(domain_policy_quota_and_teardown) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  auto pol = [&](PolicyRule exec, PolicyRule spawn, BadHandleAction bad) {
    DomainPolicyWire w{};
    w.exec_mint = u8(exec); w.spawn_domain = u8(spawn); w.hardware_lease = u8(PolicyRule::Deny); w.bad_handle = u8(bad);
    put_in(b, kRootDom, kScratchVa, Span<const u8>(w.to_bytes()));
  };
  pol(PolicyRule::Deny, PolicyRule::Allow, BadHandleAction::ReturnError);
  auto c = b.sys(syscall::kDomainCreate, {16u, 16u, kScratchVa, 0, 0, 0});
  QREQUIRE(c.has_value() && c->comp.status == Status::Ok);
  const u64 child = c->comp.r0;
  pol(PolicyRule::Allow, PolicyRule::Allow, BadHandleAction::ReturnError);
  QEXPECT(status_of(b.sys(syscall::kDomainSetPolicy, {child, kScratchVa, 0, 0, 0, 0})) == Status::PolicyDenied);
  pol(PolicyRule::Deny, PolicyRule::Deny, BadHandleAction::Kill);
  QEXPECT(status_of(b.sys(syscall::kDomainSetPolicy, {child, kScratchVa, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kDomainKill, {child, 0, 0, 0, 0, 0})) == Status::Ok);
  for (u32 i = 0; i < 4u; ++i) (void)b.sys(syscall::kTimeNow, {0, 0, 0, 0, 0, 0});
  QEXPECT(status_of(b.sys(syscall::kDomainInfo, {child, 0, 0, 0, 0, 0})) == Status::Revoked);
  QEXPECT(b.k->arenas().domains.live_count() == 1u);
}

QTEST(threads_scheduling_suspend_and_faults) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 self = HandleId::self_handle().raw();
  const u64 base = b.cfg.user.base.raw;
  const u64 worker = b.sys(syscall::kThreadCreate, {self, base + 0x2'0000u, base + 0x3'0000u, 42u, 0, 0})->comp.r0;
  const u64 hi = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0, 0, 0x2u, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kSchedConfigure, {hi, 0, 50u, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kThreadStart, {worker, b.h.root_sched.raw(), 0, 0, 0, 0})) == Status::Ok);
  const u64 tok = b.sys(syscall::kThreadSuspend, {worker, 0, 0, 0, 0, 0})->comp.r0;

  CopyItem ci{};
  ci.mask = 1u; ci.h = tok;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(ci.to_bytes()));
  (void)b.sys(syscall::kCapCopy, {self, kScratchVa, 1u, 0, 0, 0});
  Array<u8, CopyItem::kSize> out{};
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(out));
  QEXPECT(read_u32_le(Span<const u8>(out), 0) == u32(Status::NotTransferable));

  const auto init_tid = *b.k->current_thread(CpuId::boot());
  auto y = b.sys(syscall::kThreadYield, {0, 0, 0, 0, 0, 0});
  QEXPECT(y.has_value() && y->exit.holds<ExitRun>() && y->exit.get<ExitRun>().thread == init_tid);

  put_in(b, kRootDom, kScratchVa, Span<const u8>(close_item(tok)));
  QEXPECT(b.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);

  const u64 ep_thread = b.sys(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  const u64 ep_domain = b.sys(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kFaultBind, {worker, ep_thread, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kFaultBind, {self, ep_domain, 0, 0, 0, 0})) == Status::Ok);

  // Rebinding the ready worker to priority 50 preempts init at once.
  const Exit e2 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kSchedBind, {worker, hi, 0, 0, 0, 0}});
  QREQUIRE(e2.holds<ExitRun>());
  const auto worker_tid = e2.get<ExitRun>().thread;
  QEXPECT(worker_tid != init_tid);

  const Exit e3 = sim_entry(*b.k, b.hw, CpuId::boot(),
                            EntryFault{FaultInfo{.fault_class = FaultClass::Breakpoint, .access = 0, .address = 0,
                                                 .pc = base + 0x2'0004u, .code = 0xCCu}});
  QEXPECT(e3.holds<ExitRun>() && e3.get<ExitRun>().thread == init_tid);

  auto r1 = b.sys(syscall::kIpcRecv, {ep_thread, kScratchVa, 0, 0, 0, 0});
  QREQUIRE(r1.has_value() && r1->comp.status == Status::Ok);
  QEXPECT(r1->comp.r1 == FaultInfoWire::kSize && r1->comp.r2 == 1u);
  Array<u8, MsgBlock::kSize> raw{};
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(raw));
  const auto msg = MsgBlock::from_bytes(Span<const u8>(raw));
  QEXPECT(msg.flags == kMsgFlagKernelFault);
  const auto fi = FaultInfoWire::from_bytes(Span<const u8>(msg.data).subspan(0, FaultInfoWire::kSize));
  QEXPECT(fi.fault_class == u32(FaultClass::Breakpoint) && fi.pc == base + 0x2'0004u);

  QEXPECT(status_of(b.sys(syscall::kFaultResolve, {r1->comp.r0, 2u, 0, 0, 0, 0})) == Status::Ok);
  const u64 tok2 = b.sys(syscall::kIpcRecv, {ep_domain, kScratchVa, 0, 0, 0, 0})->comp.r0;
  const Exit e4 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kFaultResolve, {tok2, 0, 0, 0, 0, 0}});
  QEXPECT(e4.holds<ExitRun>() && e4.get<ExitRun>().thread == worker_tid);
  auto ic = b.k->last_completion(init_tid);
  QEXPECT(ic.has_value() && ic->status == Status::Ok);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(ipc_badges_caps_signals_and_waitsets) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 self = HandleId::self_handle().raw();
  const u64 base = b.cfg.user.base.raw;
  const u64 ep = b.sys(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  const u64 badged = b.sys(syscall::kEndpointMint, {ep, 0xBEEFu, EndpointRights(EndpointRight::Call).bits, 0, 0, 0})->comp.r0;
  const u64 ws = b.sys(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0})->comp.r0;
  const u64 sig = b.sys(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0})->comp.r0;

  WatchItem w0{}; w0.source = ep; w0.key = 100u; w0.mask = wire_event::kReadable;
  WatchItem w1{}; w1.source = sig; w1.key = 200u; w1.mask = 0xFFu;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(w0.to_bytes()));
  put_in(b, kRootDom, kScratchVa + WatchItem::kSize, Span<const u8>(w1.to_bytes()));
  QEXPECT(b.sys(syscall::kWaitSetWatch, {ws, kScratchVa, 2u, 0, 0, 0})->comp.r0 == 2u);

  RaiseItem ri{}; ri.signal = sig; ri.bits = 0x05u;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(ri.to_bytes()));
  QEXPECT(b.sys(syscall::kSignalRaise, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);

  auto read_ev = [&] {
    Array<u8, EventRecord::kSize> raw{};
    (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(raw));
    return EventRecord::from_bytes(Span<const u8>(raw));
  };
  QEXPECT(b.sys(syscall::kWaitSetWait, {ws, kScratchVa, 8u, 0, 0, 0})->comp.r0 == 1u);
  const auto ev1 = read_ev();
  QEXPECT(ev1.key == 200u && ev1.bits == 0x05u && ev1.flags == 0u);

  UnwatchItem uw{}; uw.key = 200u;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(uw.to_bytes()));
  QEXPECT(b.sys(syscall::kWaitSetUnwatch, {ws, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);

  const u64 client = b.sys(syscall::kThreadCreate, {self, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kThreadStart, {client, b.h.root_sched.raw(), 0, 0, 0, 0})) == Status::Ok);
  const auto init_tid = *b.k->current_thread(CpuId::boot());
  const Exit e1 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  QREQUIRE(e1.holds<ExitRun>());
  const auto client_tid = e1.get<ExitRun>().thread;
  QEXPECT(client_tid != init_tid);

  const u64 client_msg = kScratchVa + 0x400u;
  MsgBlock req{};
  req.tag = 0x42u; req.data_len = 5u; req.cap_count = 1u;
  req.caps[0] = sig; req.rights[0] = SignalRights(SignalRight::Raise).bits;
  const char* hello = "hello";
  for (usize i = 0; i < 5; ++i) req.data[i] = u8(hello[i]);
  put_in(b, kRootDom, client_msg, Span<const u8>(req.to_bytes()));
  const Exit e2 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {badged, client_msg, ~u64{0}, 0, 0, 0}});
  QEXPECT(e2.holds<ExitRun>() && e2.get<ExitRun>().thread == init_tid);

  QEXPECT(b.sys(syscall::kWaitSetWait, {ws, kScratchVa, 8u, 0, 0, 0})->comp.r0 == 1u);
  const auto ev2 = read_ev();
  QEXPECT(ev2.key == 100u && ev2.bits == wire_event::kReadable);

  const u64 srv_msg = kScratchVa + 0x800u;
  auto rc = b.sys(syscall::kIpcRecv, {ep, srv_msg, 0, 0, 0, 0});
  QREQUIRE(rc.has_value() && rc->comp.status == Status::Ok);
  QEXPECT(rc->comp.r1 == 5u && rc->comp.r2 == 1u);
  Array<u8, MsgBlock::kSize> raw{};
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(srv_msg), Span<u8>(raw));
  const auto got = MsgBlock::from_bytes(Span<const u8>(raw));
  QEXPECT(got.tag == 0x42u && got.badge == 0xBEEFu);
  for (usize i = 0; i < 5; ++i) QEXPECT(got.data[i] == u8(hello[i]));
  QEXPECT(got.rights[0] == SignalRights(SignalRight::Raise).bits);

  MsgBlock rep{};
  rep.tag = 0x99u; rep.data_len = 6u;
  const char* world = "world!";
  for (usize i = 0; i < 6; ++i) rep.data[i] = u8(world[i]);
  put_in(b, kRootDom, srv_msg, Span<const u8>(rep.to_bytes()));
  ReplyItem ri2{}; ri2.token = rc->comp.r0; ri2.msg = srv_msg;
  put_in(b, kRootDom, kScratchVa, Span<const u8>(ri2.to_bytes()));
  QEXPECT(b.sys(syscall::kIpcReply, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);

  const Exit e3 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadYield, {}});
  QEXPECT(e3.holds<ExitRun>() && e3.get<ExitRun>().thread == client_tid);
  auto cc = b.k->last_completion(client_tid);
  QEXPECT(cc.has_value() && cc->status == Status::Ok && cc->r0 == 6u);
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(client_msg), Span<u8>(raw));
  const auto rmsg = MsgBlock::from_bytes(Span<const u8>(raw));
  QEXPECT(rmsg.tag == 0x99u);
  for (usize i = 0; i < 6; ++i) QEXPECT(rmsg.data[i] == u8(world[i]));

  const Exit e4 = sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadExit, {}});
  QEXPECT(e4.holds<ExitRun>() && e4.get<ExitRun>().thread == init_tid);
  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {ep, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.sys(syscall::kWaitSetWait, {ws, kScratchVa, 8u, 0, 0, 0})->comp.r0 == 1u);
  const auto ev3 = read_ev();
  QEXPECT(ev3.key == 100u && ev3.flags == kEventFlagSourceDead);
}

// ---------------------------------------------------------------------------
// StepMachinesTests (Swift a1f3ae4): the K-bounded step machines (ledger E).
// ---------------------------------------------------------------------------
namespace {
KernelArenas& sm_arenas(Booted& b) { return const_cast<KernelArenas&>(b.k->arenas()); }
SlotIdx<MemoryTag> sm_first_user_memory(Booted& b) {
  for (u32 i = 0; i < b.k->arenas().memories.capacity(); ++i) {
    const auto* m = b.k->arenas().memories.get_idx(*SlotIdx<MemoryTag>::from_raw(i));
    if (m != nullptr && m->handle_refs > 0) return *SlotIdx<MemoryTag>::from_raw(i);
  }
  QEXPECT(false);
  return *SlotIdx<MemoryTag>::from_raw(0);
}
// Swift's hand-built clone target: an empty page chunk and a record with no handle.
SlotIdx<MemoryTag> sm_empty_memory(Booted& b, u32 pages) {
  auto& a = sm_arenas(b);
  auto chunk = a.page_chunks.alloc(PageChunkRecord{});
  QEXPECT(chunk.has_value());
  auto id = a.memories.alloc(MemoryRecord{
      .owner = af_dom(b),
      .page_count = *NonZeroU32::from_raw(pages),
      .max_prot = PageProt::ReadWrite,
      .coherence = CoherenceClass::Cached,
      .pages_head = chunk->idx,
  });
  QEXPECT(id.has_value());
  return id->idx;
}
u64 sm_map_rw(Booted& b, u64 mem, u32 pages) {
  MapItem mi{};
  mi.prot = u8(PageProt::ReadWrite); mi.backing = mem; mi.pages = pages; mi.va_page = ~u64{0};
  put_in(b, kRootDom, kScratchVa, Span<const u8>(mi.to_bytes()));
  QEXPECT(b.sys(syscall::kRegionMap, {b.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  Array<u8, MapItem::kSize> out{};
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa), Span<u8>(out));
  return read_u64_le(Span<const u8>(out), 0x20);
}
template <usize N>
Array<u8, N> sm_text(const char (&t)[N + 1]) {
  Array<u8, N> out{};
  for (usize i = 0; i < N; ++i) out[i] = u8(t[i]);
  return out;
}
}  // namespace

QTEST(mem_clone_cow_k_bounded_yield_and_pending_hw) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 src_h = b.sys(syscall::kMemCreate, {8u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 va_src = sm_map_rw(b, src_h, 8u);
  const auto data = sm_text<10>("PAGE0-DATA");
  QREQUIRE(b.hw.write_user(kRootDom, *UserPtr::from_raw(va_src), Span<const u8>(data)).has_value());
  const auto src = sm_first_user_memory(b);
  const auto dst = sm_empty_memory(b, 8u);
  b.hw.enable_async_flushes();
  b.k->start_mem_clone_op(src, dst);

  u32 yields = 0;
  bool saw_pending = false;
  for (u32 guard = 0; guard < 1000u; ++guard) {
    auto r = b.k->step_mem_op(b.hw, src, kWorkK);
    if (r.kind == StepKind::Yield) {
      ++yields;
      QEXPECT(b.k->check_invariants().has_value());
    } else if (r.kind == StepKind::PendingHw) {
      const auto* c = r.state->get_if<MemOpClone>();
      QREQUIRE(c != nullptr && c->phase.holds<CloneFlush>());
      saw_pending = true;
      QEXPECT(b.k->check_invariants().has_value());
      b.hw.complete_flushes();
    } else {
      QREQUIRE(r.result->has_value());
    }
    if (!b.k->arenas().memories.get_idx(src)->op) break;
  }
  QEXPECT(yields >= 3u);
  QEXPECT(saw_pending);
  QEXPECT(!b.k->arenas().memories.get_idx(dst)->building);
  QEXPECT(b.hw.lookup_mapping(kRootDom, va_src)->prot == PageProt::ReadOnly);
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(!hw_disagreement(*b.k, b.hw).has_value());
}

QTEST(mem_break_cow_k_bounded_step_machine) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 src_h = b.sys(syscall::kMemCreate, {1u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 va_src = sm_map_rw(b, src_h, 1u);
  const auto before = sm_text<12>("BEFORE-BREAK");
  QREQUIRE(b.hw.write_user(kRootDom, *UserPtr::from_raw(va_src), Span<const u8>(before)).has_value());
  (void)b.sys(syscall::kMemCloneCow, {src_h, 0xFFu, 0, 0, 0, 0});
  const auto src = sm_first_user_memory(b);
  b.hw.enable_async_flushes();
  b.k->start_mem_break_op(src, MemPage{0});
  bool saw_pending = false;
  for (u32 guard = 0; guard < 1000u; ++guard) {
    auto r = b.k->step_mem_op(b.hw, src, 2u);
    if (r.kind == StepKind::Yield) {
      QEXPECT(b.k->check_invariants().has_value());
    } else if (r.kind == StepKind::PendingHw) {
      const auto* bk = r.state->get_if<MemOpBreak>();
      QREQUIRE(bk != nullptr && bk->phase.holds<BreakFlush>());
      saw_pending = true;
      QEXPECT(b.k->check_invariants().has_value());
      b.hw.complete_flushes();
    } else {
      QREQUIRE(r.result->has_value());
      break;
    }
  }
  QEXPECT(saw_pending);
  QEXPECT(b.hw.lookup_mapping(kRootDom, va_src)->prot == PageProt::ReadWrite);
  Array<u8, 12> got{};
  QEXPECT(b.hw.read_user(kRootDom, *UserPtr::from_raw(va_src), Span<u8>(got)).has_value() && got == before);
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(!hw_disagreement(*b.k, b.hw).has_value());
}

QTEST(region_install_and_rollback_k_bounded_step_machine) {
  Booted b;
  QREQUIRE(b.k.has_value());
  (void)b.sys(syscall::kMemCreate, {6u, u64(PageProt::ReadWrite), 0, 0, 0, 0});
  const auto mem = sm_first_user_memory(b);
  const auto root_reg = *SlotIdx<RegionTag>::from_raw(0);
  const u64 va_base = b.cfg.user.base.raw + 0x10'0000u;
  auto& a = sm_arenas(b);
  // Swift builds the mapping by hand; C++ also counts it on the memory and its frames.
  auto map_id = a.mappings.alloc(MappingRecord{
      .region = root_reg,
      .va_range = *VaRange::create(Va{va_base}, 6u * 4096u),
      .link = RangeLink::empty(),
      .backing = MapBackingMemory{mem, MemPage{0}},
      .prot = PageProt::ReadWrite,
      .max_ceiling = ProtSet::all(),
  });
  QREQUIRE(map_id.has_value());
  a.memories.get_idx_mut(mem)->map_refs = 1u;
  for (u32 p = 0; p < 6u; ++p) {
    PageEntry e{};
    const auto* mr = a.memories.get_idx(mem);
    const auto* ch = a.page_chunks.get_idx(*mr->pages_head);
    e = ch->entries[p];
    (void)a.frames.inc_map_ref(*e.frame);
  }
  KernelRangeStore rstore{&a, b.cfg.granule};
  range_insert_entry(rstore, root_reg, RangeEntryMapping{map_id->idx});
  QREQUIRE(b.k->check_invariants().has_value());

  b.k->start_region_install_op(root_reg, *b.k->current_thread(CpuId::boot()), map_id->idx);
  b.hw.fail_map_after = 3u;
  bool saw_rollback = false;
  Status final_status = Status::Ok;
  for (u32 guard = 0; guard < 1000u; ++guard) {
    auto r = b.k->step_region_op(b.hw, root_reg, 2u);
    if (r.kind == StepKind::Yield) {
      if (r.state->holds<RegionRollBack>()) saw_rollback = true;
      QEXPECT(b.k->check_invariants().has_value());
    } else if (r.kind == StepKind::Done) {
      final_status = r.result->status;
      break;
    }
  }
  QEXPECT(saw_rollback);
  QEXPECT(final_status == Status::NoMemory);
  QEXPECT(!b.k->arenas().regions.get_idx(root_reg)->op.has_value());
  for (u64 p = 0; p < 6u; ++p) QEXPECT(!b.hw.lookup_mapping(kRootDom, va_base + p * 4096u).has_value());
  QEXPECT(b.k->arenas().memories.get_idx(mem)->map_refs == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

// Swift `stepCloneUnit`: a loaned page is skipped while sharing and copied in the copy phase.
QTEST(a_clone_op_copies_a_loaned_page) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 h = b.sys(syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 st = b.sys(syscall::kHwMint, {b.h.lease_hold.raw(), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  QREQUIRE(status_of(b.sys(syscall::kDmaAttach, {st, h, 0u, 0x100u, 1u, 0u})) == Status::Ok);
  const auto src = sm_first_user_memory(b);
  const auto dst = sm_empty_memory(b, 2u);
  b.k->start_mem_clone_op(src, dst);
  for (u32 guard = 0; guard < 100u; ++guard) {
    auto r = b.k->step_mem_op(b.hw, src, kWorkK);
    if (r.kind == StepKind::Done) { QEXPECT(r.result->has_value()); break; }
  }
  const auto& a = b.k->arenas();
  const auto* sch = a.page_chunks.get_idx(*a.memories.get_idx(src)->pages_head);
  const auto* dch = a.page_chunks.get_idx(*a.memories.get_idx(dst)->pages_head);
  QEXPECT(!sch->entries[0].cow && !dch->entries[0].cow && sch->entries[0].frame != dch->entries[0].frame);
  QEXPECT(sch->entries[1].cow && dch->entries[1].cow && sch->entries[1].frame == dch->entries[1].frame);
  QEXPECT(b.k->check_invariants().has_value());
}

// Swift bd9095f fixed this (the test failed on a1f3ae4): a break that finds the page not CoW (or no
// free frame) re-installs the PTEs its unmap phase removed. a1f3ae4 left the page unmapped, so
// every mapping of it faulted for good.
QTEST(a_break_op_on_a_page_that_is_not_cow_keeps_it_mapped) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 h = b.sys(syscall::kMemCreate, {1u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 va = sm_map_rw(b, h, 1u);
  const auto mem = sm_first_user_memory(b);
  b.k->start_mem_break_op(mem, MemPage{0});
  for (u32 guard = 0; guard < 20u; ++guard) {
    if (b.k->step_mem_op(b.hw, mem, kWorkK).kind == StepKind::Done) break;
  }
  QEXPECT(b.hw.lookup_mapping(kRootDom, va).has_value() &&
          b.hw.lookup_mapping(kRootDom, va)->prot == PageProt::ReadWrite);
  QEXPECT(b.k->check_invariants().has_value());
}

// The same fix on the break's other two failure exits: a failed flush (`.busy`) and no free
// frame for the copy (`.arenaExhausted`) returned with the page unmapped in a1f3ae4; both now
// re-install its PTEs (Swift bd9095f `aBreakOpWhoseFlushFails...`, `...WithNoFreeFrame...`).
namespace {
template <typename Setup>
void break_cow_failing(Setup setup, SyscallError want) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 src_h = b.sys(syscall::kMemCreate, {1u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 va = sm_map_rw(b, src_h, 1u);
  QREQUIRE(b.sys(syscall::kMemCloneCow, {src_h, 0xFFu, 0, 0, 0, 0})->comp.status == Status::Ok);
  const auto src = sm_first_user_memory(b);
  const std::vector<SlotIdx<FrameTag>> held = setup(b);
  b.k->start_mem_break_op(src, MemPage{0});
  qstd::Optional<qstd::Expected<void, SyscallError>> result{};
  for (u32 guard = 0; guard < 1000u && !result; ++guard) {
    auto r = b.k->step_mem_op(b.hw, src, kWorkK);
    if (r.kind == StepKind::Done) result = *r.result;
  }
  QREQUIRE(result.has_value());
  QEXPECT(!result->has_value() && result->error() == want);
  QEXPECT(b.hw.lookup_mapping(kRootDom, va).has_value());
  for (auto f : held) sm_arenas(b).frames.dec_sharer(f, [](FlushEpoch) noexcept { return true; });
  QEXPECT(b.k->check_invariants().has_value());
}
}  // namespace

QTEST(a_break_op_whose_flush_fails_keeps_the_page_mapped) {
  break_cow_failing(
      [](Booted& b) {
        b.hw.fail_flushes = true;
        return std::vector<SlotIdx<FrameTag>>{};
      },
      SyscallError{StateError::Busy});
}

QTEST(a_break_op_with_no_free_frame_keeps_the_page_mapped) {
  break_cow_failing(
      [](Booted& b) {
        std::vector<SlotIdx<FrameTag>> held{};
        while (auto f = sm_arenas(b).frames.alloc()) held.push_back(*f);
        return held;
      },
      SyscallError{ResourceError::ArenaExhausted});
}

// ---------------------------------------------------------------------------
// ParityBugTests and the CoW section of AuditFixTests (Swift bd9095f): the Swift fixes for the
// bugs this port found against a1f3ae4. The CoW tests not repeated here are ported above
// (`a_cow_break_repoints_every_mapping_of_the_page` and its neighbours).
// ---------------------------------------------------------------------------

QTEST(a_config_trap_access_must_stay_inside_the_config_space) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 trap = b.sys(syscall::kHwMint, {boot_hold(b), 4u, 0, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap, 2u, 0, 4092u, 4u, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap, 2u, 0, 4094u, 4u, 0})) == Status::Invalid);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap, 2u, 0, 4096u, 1u, 0})) == Status::Invalid);
}

QTEST(a_port_trap_access_must_fit_in_the_range_for_its_whole_width) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 trap = b.sys(syscall::kHwMint, {boot_hold(b), 5u, 0, 0, 0, 0})->comp.r0;  // ports 0x100...0x3FF
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap, 2u, 0, 0x3FCu, 4u, 0})) == Status::Ok);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap, 2u, 0, 0x3FEu, 4u, 0})) == Status::Invalid);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap, 3u, 0, 0x3FFu, 2u, 0})) == Status::Invalid);
  QEXPECT(status_of(b.sys(syscall::kHwOp, {trap, 3u, 0, 0x3FFu, 1u, 0})) == Status::Ok);
}

QTEST(releasing_a_quarantined_loan_waits_for_a_fresh_invalidation) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const u64 stream = b.sys(syscall::kHwMint, {boot_hold(b), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 mem = b.sys(syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 loan = b.sys(syscall::kDmaAttach, {stream, mem, 0u, 0x100u, 2u, 1u})->comp.r0;
  const auto& a = b.k->arenas();
  b.hw.fail_io_sync = true;
  QEXPECT(status_of(b.sys(syscall::kDmaDetach, {loan, 0, 0, 0, 0, 0})) == Status::Busy);
  QEXPECT(a.loans.live_count() == 1u);
  const u32 issued = b.hw.io_invalidates;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {stream, 1u, 0, 0, 0, 0})) == Status::Busy);
  QEXPECT(b.hw.io_invalidates == issued + 1u);
  QEXPECT(a.loans.live_count() == 1u);
  QEXPECT(b.k->check_invariants().has_value());
  b.hw.fail_io_sync = false;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {stream, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(a.loans.live_count() == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(releasing_a_loan_closed_with_a_failed_invalidation_issues_a_fresh_one) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 stream = b.sys(syscall::kHwMint, {boot_hold(b), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 mem = b.sys(syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 loan = b.sys(syscall::kDmaAttach, {stream, mem, 0u, 0x100u, 2u, 1u})->comp.r0;
  const auto& a = b.k->arenas();
  b.hw.fail_io_sync = true;
  CloseItem ci{};
  ci.h = loan;
  put(b, kScratchVa + 0xF00u, Span<const u8>(ci.to_bytes()));
  QEXPECT(b.sys(syscall::kCapClose, {kScratchVa + 0xF00u, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  const u32 issued = b.hw.io_invalidates;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {stream, 1u, 0, 0, 0, 0})) == Status::Busy);
  QEXPECT(b.hw.io_invalidates == issued + 1u);
  QEXPECT(a.loans.live_count() == 1u);
  b.hw.fail_io_sync = false;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {stream, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(a.loans.live_count() == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

// Swift `releaseQuarantinedLoans`: when the close-time invalidation failed but the fresh one the
// release issues is already done, the loan is freed and the release answers OK in that call.
QTEST(a_release_whose_fresh_invalidation_is_done_frees_the_loan_at_once) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 stream = b.sys(syscall::kHwMint, {boot_hold(b), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 mem = b.sys(syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 loan = b.sys(syscall::kDmaAttach, {stream, mem, 0u, 0x100u, 2u, 1u})->comp.r0;
  b.hw.fail_next_io_invalidate = true;  // only the close's invalidation fails
  CloseItem ci{};
  ci.h = loan;
  put(b, kScratchVa + 0xF00u, Span<const u8>(ci.to_bytes()));
  QEXPECT(b.sys(syscall::kCapClose, {kScratchVa + 0xF00u, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(b.k->arenas().loans.live_count() == 1u);
  const u32 issued = b.hw.io_invalidates;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {stream, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(b.hw.io_invalidates == issued + 1u);
  QEXPECT(b.k->arenas().loans.live_count() == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(a_sole_owner_cow_break_holds_the_old_frame_until_its_shootdown) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto r = af_region_and_memory(b, 1u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  const u64 clone = b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0})->comp.r0;
  CloseItem ci{};
  ci.h = clone;
  put(b, kScratchVa + 0xF00u, Span<const u8>(ci.to_bytes()));
  QEXPECT(b.sys(syscall::kCapClose, {kScratchVa + 0xF00u, 1u, 0, 0, 0, 0})->comp.r0 == 1u);  // `mem` is the last sharer
  b.hw.enable_async_flushes();
  (void)cow_write_fault(b, r.base);
  // The old frame is the last share and is freed by the break: it must wait for the shootdown.
  QEXPECT(b.k->arenas().frames.draining_count() == 1u);
  b.hw.complete_flushes();
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(b.k->arenas().frames.draining_count() == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

namespace {
void run_until(Booted& b, GenId<ThreadTag> want) {
  for (u32 i = 0; i < 8u; ++i) {
    if (b.k->current_thread(CpuId::boot()) == Optional<GenId<ThreadTag>>{want}) return;
    (void)b.sys(syscall::kThreadYield, {0, 0, 0, 0, 0, 0});
  }
  QEXPECT(false);  // never scheduled
}
std::vector<u32> child_domains(Booted& b) {
  std::vector<u32> out{};
  const auto& a = b.k->arenas();
  for (u32 i = 0; i < a.domains.capacity(); ++i) {
    const auto* d = a.domains.get_idx(*SlotIdx<DomainTag>::from_raw(i));
    if (d != nullptr && d->parent) out.push_back(i);
  }
  return out;
}
// Copies `h` into the domain named by `dom_h`; returns the child's handle.
u64 give(Booted& b, u64 dom_h, u64 h, u16 mask) {
  CopyItem it{};
  it.mask = mask;
  it.h = h;
  put(b, kScratchVa + 0x900u, Span<const u8>(it.to_bytes()));
  QEXPECT(status_of(b.sys(syscall::kCapCopy, {dom_h, kScratchVa + 0x900u, 1u, 0, 0, 0})) == Status::Ok);
  Array<u8, 24> raw{};
  (void)b.hw.read_user(kRootDom, *UserPtr::from_raw(kScratchVa + 0x900u), Span<u8>(raw));
  return read_u64_le(Span<const u8>(raw), 0x10);
}
}  // namespace

QTEST(a_loan_outliving_its_domain_does_not_refund_the_slots_next_domain) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto root_t = *b.k->current_thread(CpuId::boot());
  map_scratch(b);
  const auto& a = b.k->arenas();
  const u64 stream = b.sys(syscall::kHwMint, {boot_hold(b), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  const u64 mem = b.sys(syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->comp.r0;
  const u64 dom_h = b.sys(syscall::kDomainCreate, {8u, 24u, 0u, 0, 0, 0})->comp.r0;
  QREQUIRE(child_domains(b).size() == 1u);
  const u32 child = child_domains(b)[0];
  const u64 c_stream = give(b, dom_h, stream, StreamRights::all().bits);
  const u64 c_mem = give(b, dom_h, mem, MemoryRights::all().bits);
  const u64 base = b.cfg.user.base.raw;
  const u64 th = b.sys(syscall::kThreadCreate, {dom_h, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  (void)b.sys(syscall::kThreadStart, {th, b.h.root_sched.raw(), 0, 0, 0, 0});
  Optional<GenId<ThreadTag>> child_t{};
  for (u32 i = 0; i < a.threads.capacity(); ++i) {
    const auto idx = *SlotIdx<ThreadTag>::from_raw(i);
    const auto* t = a.threads.get_idx(idx);
    if (t != nullptr && t->domain.idx.raw() == child) child_t = a.threads.gen_id(idx);
  }
  QREQUIRE(child_t.has_value());
  run_until(b, *child_t);
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {c_stream, c_mem, 0u, 0x100u, 2u, 1u})) == Status::Ok);

  // The child dies with the loan open and the IOTLB unable to confirm the invalidation: the
  // loan outlives it, quarantined.
  run_until(b, root_t);
  b.hw.fail_io_sync = true;
  (void)b.sys(syscall::kDomainKill, {dom_h, 0, 0, 0, 0, 0});
  (void)b.sys(syscall::kCapClose, {0, 0, 0, 0, 0, 0});  // let teardown run
  for (u32 i = 0; i < 300u && !child_domains(b).empty(); ++i) {
    (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  }
  QEXPECT(child_domains(b).empty());
  QEXPECT(a.loans.live_count() == 1u);

  // A new domain takes the slot and spends objects; then the quarantine is released.
  run_until(b, root_t);
  const u64 dom2 = b.sys(syscall::kDomainCreate, {8u, 24u, 0u, 0, 0, 0})->comp.r0;
  QEXPECT(child_domains(b) == std::vector<u32>{child});
  QEXPECT(status_of(b.sys(syscall::kThreadCreate, {dom2, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})) == Status::Ok);
  const auto cslot = *SlotIdx<DomainTag>::from_raw(child);
  const u32 used = a.domains.get_idx(cslot)->budget.objects.used().raw;
  QEXPECT(b.k->check_invariants().has_value());
  b.hw.fail_io_sync = false;
  QEXPECT(status_of(b.sys(syscall::kHwOp, {stream, 1u, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(a.loans.live_count() == 0u);
  QEXPECT(a.domains.get_idx(cslot)->budget.objects.used().raw == used);  // nothing refunded to it
  QEXPECT(b.k->check_invariants().has_value());
}

// AuditFixTests' CoW section as Swift bd9095f writes it (setups and assertions unmodified); the
// earlier escape tests above stay as extra cases.
namespace {
struct TwoCow { u64 base; u64 mem; };
// `mem` (one page, cloned CoW) mapped read-write at the region's first two pages.
TwoCow two_mappings_of_a_cow_page(Booted& b) {
  map_scratch(b);
  const auto r = af_region_and_memory(b, 2u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 1u, PageProt::ReadWrite) == Status::Ok);
  (void)b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0});
  return TwoCow{r.base, r.mem};
}
Status run_break(Booted& b, SlotIdx<MemoryTag> mem) {
  b.k->start_mem_break_op(mem, MemPage{0});
  for (u32 i = 0; i < 100u; ++i) {
    auto r = b.k->step_mem_op(b.hw, mem, 4u);
    if (r.kind != StepKind::Done) continue;
    return r.result->has_value() ? Status::Ok : r.result->error().status();
  }
  return Status::Invalid;
}
bool hw_clean(Booted& b) { return !hw_disagreement(*b.k, b.hw).has_value(); }
}  // namespace

QTEST(swift_a_dma_attach_cow_break_keeps_cpu_and_device_on_one_frame) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto dom = af_dom(b);
  const TwoCow t = two_mappings_of_a_cow_page(b);
  const u64 stream = b.sys(syscall::kHwMint, {boot_hold(b), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {stream, t.mem, 0u, 0x100u, 1u, 1u})) == Status::Ok);
  QEXPECT(cow_frame(b, dom, t.base) == cow_frame(b, dom, t.base + kAfPage));
  QEXPECT(hw_clean(b));
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(swift_a_cow_clone_leaves_a_loaned_page_writable) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 2u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  QEXPECT(af_map_one(b, r.region, r.mem, 1u, 1u, PageProt::ReadWrite) == Status::Ok);
  const u64 stream = b.sys(syscall::kHwMint, {boot_hold(b), 3u, 0x0100u, 0, 0, 0})->comp.r0;
  QEXPECT(status_of(b.sys(syscall::kDmaAttach, {stream, r.mem, 0u, 0x100u, 1u, 1u})) == Status::Ok);  // loans page 0
  (void)b.sys(syscall::kMemCloneCow, {r.mem, 0xFFu, 0, 0, 0, 0});
  QEXPECT(af_pte(b, dom, r.base) == Optional<PageProt>{PageProt::ReadWrite});
  QEXPECT(af_pte(b, dom, r.base + kAfPage) == Optional<PageProt>{PageProt::ReadOnly});
  QEXPECT(hw_clean(b));
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(swift_a_break_op_on_a_page_that_is_not_cow_keeps_it_mapped) {
  Booted b;
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const auto dom = af_dom(b);
  const auto r = af_region_and_memory(b, 1u);
  QEXPECT(af_map_one(b, r.region, r.mem, 0u, 0u, PageProt::ReadWrite) == Status::Ok);
  const auto before = cow_frame(b, dom, r.base);
  QEXPECT(run_break(b, sm_first_user_memory(b)) == Status::Ok);
  QEXPECT(cow_frame(b, dom, r.base) == before);
  QEXPECT(hw_clean(b));
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(swift_a_break_op_whose_flush_fails_keeps_the_page_mapped) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto dom = af_dom(b);
  const TwoCow t = two_mappings_of_a_cow_page(b);
  const auto before = cow_frame(b, dom, t.base);
  b.hw.fail_flushes = true;
  QEXPECT(run_break(b, sm_first_user_memory(b)) == Status::Busy);
  b.hw.fail_flushes = false;
  QEXPECT(before.has_value() && cow_frame(b, dom, t.base) == before);
  QEXPECT(cow_frame(b, dom, t.base + kAfPage) == before);
  QEXPECT(af_pte(b, dom, t.base) == Optional<PageProt>{PageProt::ReadOnly});
  QEXPECT(hw_clean(b));
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST(swift_a_break_op_with_no_free_frame_keeps_the_page_mapped) {
  Booted b;
  QREQUIRE(b.k.has_value());
  const auto dom = af_dom(b);
  const TwoCow t = two_mappings_of_a_cow_page(b);
  const auto before = cow_frame(b, dom, t.base);
  for (u64 pages : {256u, 16u, 1u}) {
    for (;;) {
      auto c = b.sys(syscall::kMemCreate, {pages, u64(PageProt::ReadWrite), 0, 0, 0, 0});
      if (!c || c->comp.status != Status::Ok) break;
    }
  }
  QEXPECT(run_break(b, sm_first_user_memory(b)) == Status::NoMemory);
  QEXPECT(before.has_value() && cow_frame(b, dom, t.base) == before);
  QEXPECT(cow_frame(b, dom, t.base + kAfPage) == before);
  QEXPECT(hw_clean(b));
  QEXPECT(b.k->check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// ModelCheckTests (Swift a1f3ae4) and the BFS step-machine test: breadth-first model checking
// over cloned machines (ledger G).
// ---------------------------------------------------------------------------
namespace {
constexpr u64 kMcScratch = 0x7000'0000ull;  // Swift `scratchVa`
std::unique_ptr<SimMachine> mc_compact() {
  auto m = SimMachine::boot(rb_compact());
  QEXPECT(m != nullptr);
  return m;
}
SlotIdx<DomainTag> mc_dom(const SimMachine& m) {
  return m.k->arenas().threads.get(*m.k->current_thread(CpuId::boot())).value()->domain.idx;
}
void mc_map_scratch(SimMachine& m) { m.map_scratch_page(m.cur_domain(), kMcScratch); }
void mc_write(SimMachine& m, u64 va, Span<const u8> bytes) {
  (void)m.hw.write_user(mc_dom(m), *UserPtr::from_raw(va), bytes);
}
// A running digest of syscalls and their completions, for comparing a whole run with the same
// run under Swift (each line of a Swift trace `num a0 a1 a2 -> status r0`, or `-> -`).
struct SyscallDigest {
  u64 h{0xcbf2'9ce4'8422'2325ull};
  u64 calls{0};
  void mix(u64 v) { h = (h ^ v) * 0x100'0000'01b3ull; }
};
SyscallDigest* g_digest = nullptr;

// One syscall through `SimMachine::syscall` (Swift `m.syscall`: the completion delivered after the entry).
Optional<Completion> mc_sys(SimMachine& m, u32 num, Array<u64, 6> a = {0, 0, 0, 0, 0, 0}) {
  auto c = m.syscall(num, a);
  if (g_digest != nullptr) {
    ++g_digest->calls;
    for (u64 v : {u64{num}, a[0], a[1], a[2]}) g_digest->mix(v);
    if (c) {
      g_digest->mix(u64{static_cast<u16>(c->status)});
      g_digest->mix(c->r0);
    } else {
      g_digest->mix(~u64{1});
    }
  }
  return c;
}
void mc_close(SimMachine& m, u64 h) {
  CloseItem it{};
  it.h = h;
  mc_write(m, kMcScratch, Span<const u8>(it.to_bytes()));
  (void)mc_sys(m, syscall::kCapClose, {kMcScratch, 1u, 0, 0, 0, 0});
}
u64 mc_mix(u64 h, u64 v) { return (h ^ v) * 0x100'0000'01b3ull; }
}  // namespace

// The C++ checker's own guarantees: a clone equals its source and shares nothing with it.
QTEST(a_cloned_machine_equals_its_source_and_shares_nothing) {
  auto m = mc_compact();
  QREQUIRE(m != nullptr);
  mc_map_scratch(*m);
  (void)mc_sys(*m, syscall::kEndpointCreate);
  auto before = m->clone();
  auto c = m->clone();
  QEXPECT(c->k->state_equals(*m->k));
  QEXPECT(c->hw == m->hw);
  QEXPECT(c->k->state_bucket() == m->k->state_bucket());
  QEXPECT(mc_sys(*c, syscall::kEndpointCreate).has_value());
  QEXPECT(!c->k->state_equals(*m->k));
  QEXPECT(m->k->state_equals(*before->k));
  QEXPECT(m->hw == before->hw);
  QEXPECT(!m->check_all().has_value() && !c->check_all().has_value());
}

QTEST(bfs_dedups_states_and_reports_a_counterexample_trace) {
  struct St {
    bool operator==(const St&) const = default;
    u64 hash() const { return 0; }
  };
  // A step that changes nothing folds into the initial state.
  auto same = bfs_explore<u8>(
      mc_compact(), St{}, [](SimMachine&, const St&) { return std::vector<u8>{0u}; },
      [](SimMachine&, St&, u8) {}, BfsConfig{8, 100});
  QREQUIRE(same.report.has_value());
  QEXPECT(same.report->visited_states == 1u);
  QEXPECT(same.report->transitions_checked == 1u);
  QEXPECT(same.report->exhausted());
  // A model that never repeats stops at the depth bound with its frontier unexpanded.
  struct Count {
    u32 n{0};
    bool operator==(const Count&) const = default;
    u64 hash() const { return n; }
  };
  auto deep = bfs_explore<u8>(
      mc_compact(), Count{}, [](SimMachine&, const Count&) { return std::vector<u8>{0u}; },
      [](SimMachine&, Count& c, u8) { ++c.n; }, BfsConfig{3, 100});
  QREQUIRE(deep.report.has_value());
  QEXPECT(deep.report->visited_states == 4u);
  QEXPECT(deep.report->max_depth_reached == 3u);
  QEXPECT(deep.report->coverage == (Coverage{CoverageKind::DepthBounded, 1u}));
  auto capped = bfs_explore<u8>(
      mc_compact(), Count{}, [](SimMachine&, const Count&) { return std::vector<u8>{0u}; },
      [](SimMachine&, Count& c, u8) { ++c.n; }, BfsConfig{10, 3});
  QREQUIRE(capped.report.has_value());
  QEXPECT(capped.report->visited_states == 3u && capped.report->coverage.kind == CoverageKind::StateCapped);
  // A step that breaks an invariant comes back with the actions that led to it.
  auto bad = bfs_explore<u8>(
      mc_compact(), St{}, [](SimMachine&, const St&) { return std::vector<u8>{0u, 1u}; },
      [](SimMachine& m, St&, u8 a) {
        if (a == 1u) {
          (void)mc_sys(m, syscall::kEndpointCreate);
          auto& ar = const_cast<KernelArenas&>(m.k->arenas());
          ar.endpoints.get_idx_mut(*SlotIdx<EndpointTag>::from_raw(0u))->handle_refs += 1u;
        }
      },
      BfsConfig{8, 100});
  QREQUIRE(bad.counterexample.has_value());
  QEXPECT(bad.counterexample->error.invariant.has_value());
  QEXPECT(bad.counterexample->trace == std::vector<u8>{1u});
}

QTEST(bfs_suspend_fault_interleavings) {
  struct ModelState {
    u64 worker_h;
    u64 ep_h;
    std::vector<u64> suspend_tokens;
    std::vector<u64> fault_tokens;
    bool operator==(const ModelState&) const = default;
    u64 hash() const {
      u64 h = mc_mix(mc_mix(0u, worker_h), ep_h);
      for (u64 t : suspend_tokens) h = mc_mix(h, t);
      h = mc_mix(h, ~u64{0});
      for (u64 t : fault_tokens) h = mc_mix(h, t);
      return h;
    }
  };
  enum class K : u8 { Yield, Suspend, CloseSuspend, FaultBreakpoint, RecvFault, ResolveFault, CloseFault, InterruptWorker };
  struct Act {
    K k;
    usize i{0};
    u64 disp{0};
  };

  auto m = mc_compact();
  QREQUIRE(m != nullptr);
  mc_map_scratch(*m);
  const u64 worker_h = mc_sys(*m, syscall::kThreadCreate, {HandleId::self_handle().raw(), 0x20000u, 0x30000u, 0, 0, 0})->r0;
  const u64 ep_h = mc_sys(*m, syscall::kEndpointCreate)->r0;
  (void)mc_sys(*m, syscall::kFaultBind, {worker_h, ep_h, 0, 0, 0, 0});
  (void)mc_sys(*m, syscall::kThreadStart, {worker_h, m->h.root_sched.raw(), 0, 0, 0, 0});

  auto out = bfs_explore<Act>(
      std::move(m), ModelState{worker_h, ep_h, {}, {}},
      [](SimMachine& mach, const ModelState& st) {
        std::vector<Act> acts{};
        if (!mach.k->current_thread(CpuId::boot())) return acts;
        acts = {Act{K::Yield}, Act{K::FaultBreakpoint}, Act{K::RecvFault}, Act{K::InterruptWorker}};
        if (st.suspend_tokens.size() < 2u) acts.push_back(Act{K::Suspend});
        for (usize i = 0; i < st.suspend_tokens.size(); ++i) acts.push_back(Act{K::CloseSuspend, i});
        for (usize i = 0; i < st.fault_tokens.size(); ++i) {
          acts.push_back(Act{K::ResolveFault, i, 0u});
          acts.push_back(Act{K::ResolveFault, i, 2u});
          acts.push_back(Act{K::ResolveFault, i, 3u});
          acts.push_back(Act{K::CloseFault, i});
        }
        return acts;
      },
      [](SimMachine& mach, ModelState& st, const Act& act) {
        switch (act.k) {
          case K::Yield:
            (void)mc_sys(mach, syscall::kThreadYield);
            break;
          case K::Suspend:
            if (auto c = mc_sys(mach, syscall::kThreadSuspend, {st.worker_h, 0, 0, 0, 0, 0}); c && c->status == Status::Ok) {
              st.suspend_tokens.push_back(c->r0);
            }
            break;
          case K::CloseSuspend: {
            const u64 tok = st.suspend_tokens[act.i];
            st.suspend_tokens.erase(st.suspend_tokens.begin() + static_cast<std::ptrdiff_t>(act.i));
            mc_close(mach, tok);
            break;
          }
          case K::FaultBreakpoint:
            (void)mach.enter(
                            EntryFault{FaultInfo{FaultClass::Breakpoint, 0u, 0u, 0x20004u, 1u}});
            break;
          case K::RecvFault:
            if (auto c = mc_sys(mach, syscall::kIpcRecv, {st.ep_h, kMcScratch + 0x200u, 0, 0, 0, 0}); c && c->status == Status::Ok) {
              st.fault_tokens.push_back(c->r0);
            }
            break;
          case K::ResolveFault: {
            const u64 tok = st.fault_tokens[act.i];
            st.fault_tokens.erase(st.fault_tokens.begin() + static_cast<std::ptrdiff_t>(act.i));
            (void)mc_sys(mach, syscall::kFaultResolve, {tok, act.disp, 0, 0, 0, 0});
            break;
          }
          case K::CloseFault: {
            const u64 tok = st.fault_tokens[act.i];
            st.fault_tokens.erase(st.fault_tokens.begin() + static_cast<std::ptrdiff_t>(act.i));
            mc_close(mach, tok);
            break;
          }
          case K::InterruptWorker:
            (void)mc_sys(mach, syscall::kThreadInterrupt, {st.worker_h, 0, 0, 0, 0, 0});
            break;
        }
      },
      BfsConfig{5, 1500});
  QREQUIRE(out.report.has_value());
  const auto& report = *out.report;
  std::fprintf(stderr, "  suspend/fault: visited %zu transitions %zu\n", report.visited_states, report.transitions_checked);
  QEXPECT(report.coverage.kind != CoverageKind::StateCapped);
  QEXPECT(report.visited_states > 50u);
  QEXPECT(report.transitions_checked > 200u);
  // C++ parity pin: Swift a1f3ae4 visits exactly this space.
  QEXPECT(report.visited_states == 155u && report.transitions_checked == 317u);
}

QTEST(bfs_ipc_move_and_teardown_interleavings) {
  struct ModelState {
    u64 ep_h;
    u64 sig_h;
    std::vector<u64> reply_tokens;
    bool ep_destroyed;
    bool operator==(const ModelState&) const = default;
    u64 hash() const {
      u64 h = mc_mix(mc_mix(mc_mix(0u, ep_h), sig_h), ep_destroyed ? 1u : 0u);
      for (u64 t : reply_tokens) h = mc_mix(h, t);
      return h;
    }
  };
  enum class K : u8 { Yield, CallCopyCap, CallMoveCap, RecvPoll, Reply, CloseReply, DestroyEndpoint, TimerTick };
  struct Act {
    K k;
    usize i{0};
  };

  auto m = mc_compact();
  QREQUIRE(m != nullptr);
  mc_map_scratch(*m);
  const u64 ep_h = mc_sys(*m, syscall::kEndpointCreate)->r0;
  const u64 sig_h = mc_sys(*m, syscall::kSignalCreate)->r0;
  const u64 client_h = mc_sys(*m, syscall::kThreadCreate, {HandleId::self_handle().raw(), 0x20000u, 0x30000u, 0, 0, 0})->r0;
  (void)mc_sys(*m, syscall::kThreadStart, {client_h, m->h.root_sched.raw(), 0, 0, 0, 0});

  auto out = bfs_explore<Act>(
      std::move(m), ModelState{ep_h, sig_h, {}, false},
      [](SimMachine& mach, const ModelState& st) {
        std::vector<Act> acts{};
        if (!mach.k->current_thread(CpuId::boot())) return acts;
        acts = {Act{K::Yield}, Act{K::CallCopyCap}, Act{K::CallMoveCap}, Act{K::RecvPoll}, Act{K::TimerTick}};
        if (!st.ep_destroyed) acts.push_back(Act{K::DestroyEndpoint});
        for (usize i = 0; i < st.reply_tokens.size(); ++i) {
          acts.push_back(Act{K::Reply, i});
          acts.push_back(Act{K::CloseReply, i});
        }
        return acts;
      },
      [](SimMachine& mach, ModelState& st, const Act& act) {
        switch (act.k) {
          case K::Yield:
            (void)mc_sys(mach, syscall::kThreadYield);
            break;
          case K::CallCopyCap:
          case K::CallMoveCap: {
            MsgBlock msg{};
            msg.tag = 7u;
            msg.data_len = 4u;
            msg.cap_count = 1u;
            msg.caps[0] = st.sig_h;
            msg.rights[0] = static_cast<u16>(SignalRight::Raise);
            if (act.k == K::CallMoveCap) msg.flags = 1u;
            mc_write(mach, kMcScratch + 0x200u, Span<const u8>(msg.to_bytes()));
            (void)mc_sys(mach, syscall::kIpcCall, {st.ep_h, kMcScratch + 0x200u, mach.hw.now_ns + 50u, 0, 0, 0});
            break;
          }
          case K::RecvPoll:
            if (auto c = mc_sys(mach, syscall::kIpcRecv, {st.ep_h, kMcScratch + 0x500u, 0, 0, 0, 0}); c && c->status == Status::Ok) {
              st.reply_tokens.push_back(c->r0);
            }
            break;
          case K::Reply: {
            const u64 tok = st.reply_tokens[act.i];
            st.reply_tokens.erase(st.reply_tokens.begin() + static_cast<std::ptrdiff_t>(act.i));
            mc_write(mach, kMcScratch + 0x800u, Span<const u8>(MsgBlock{}.to_bytes()));
            ReplyItem item{};
            item.token = tok;
            item.msg = kMcScratch + 0x800u;
            mc_write(mach, kMcScratch, Span<const u8>(item.to_bytes()));
            (void)mc_sys(mach, syscall::kIpcReply, {kMcScratch, 1u, 0, 0, 0, 0});
            break;
          }
          case K::CloseReply: {
            const u64 tok = st.reply_tokens[act.i];
            st.reply_tokens.erase(st.reply_tokens.begin() + static_cast<std::ptrdiff_t>(act.i));
            mc_close(mach, tok);
            break;
          }
          case K::DestroyEndpoint:
            st.ep_destroyed = true;
            (void)mc_sys(mach, syscall::kCapDestroy, {st.ep_h, 0, 0, 0, 0, 0});
            break;
          case K::TimerTick:
            mach.hw.advance_time(100u);
            (void)mach.enter(EntryTimer{});
            break;
        }
      },
      BfsConfig{5, 1500});
  QREQUIRE(out.report.has_value());
  const auto& report = *out.report;
  std::fprintf(stderr, "  ipc: visited %zu transitions %zu\n", report.visited_states, report.transitions_checked);
  QEXPECT(report.coverage.kind != CoverageKind::StateCapped);
  QEXPECT(report.visited_states > 30u);
  // C++ parity pin: Swift a1f3ae4 visits exactly this space.
  QEXPECT(report.visited_states == 1102u && report.transitions_checked == 1913u);
}

QTEST(bfs_mem_op_step_interleavings) {
  struct ModelState {
    u32 src_idx;
    u8 flushes_completed;
    bool done;
    bool operator==(const ModelState&) const = default;
    u64 hash() const { return mc_mix(mc_mix(mc_mix(0u, src_idx), flushes_completed), done ? 1u : 0u); }
  };
  enum class Act : u8 { StepBy1, StepBy2, CompleteFlush };

  auto m = mc_compact();
  QREQUIRE(m != nullptr);
  mc_map_scratch(*m);
  const u64 src_h = mc_sys(*m, syscall::kMemCreate, {3u, u64(PageProt::ReadWrite), 0, 0, 0, 0})->r0;
  MapItem mi{};
  mi.prot = u8(PageProt::ReadWrite); mi.backing = src_h; mi.backing_page = 0; mi.pages = 3u; mi.va_page = ~u64{0};
  mc_write(*m, kMcScratch, Span<const u8>(mi.to_bytes()));
  (void)mc_sys(*m, syscall::kRegionMap, {m->h.root_region.raw(), kMcScratch, 1u, 0, 0, 0});

  qstd::Optional<SlotIdx<MemoryTag>> src{};
  for (u32 i = 0; i < m->k->arenas().memories.capacity() && !src; ++i) {
    const auto* r = m->k->arenas().memories.get_idx(*SlotIdx<MemoryTag>::from_raw(i));
    if (r != nullptr && r->handle_refs > 0) src = *SlotIdx<MemoryTag>::from_raw(i);
  }
  QREQUIRE(src.has_value());
  auto& ar = const_cast<KernelArenas&>(m->k->arenas());
  auto chunk = ar.page_chunks.alloc(PageChunkRecord{});
  QREQUIRE(chunk.has_value());
  auto dst = ar.memories.alloc(MemoryRecord{
      .owner = mc_dom(*m),
      .page_count = *NonZeroU32::from_raw(3u),
      .max_prot = PageProt::ReadWrite,
      .coherence = CoherenceClass::Cached,
      .pages_head = chunk->idx,
  });
  QREQUIRE(dst.has_value());
  m->hw.enable_async_flushes();
  m->k->start_mem_clone_op(*src, dst->idx);

  auto out = bfs_explore<Act>(
      std::move(m), ModelState{src->raw(), 0u, false},
      [](SimMachine&, const ModelState& st) {
        std::vector<Act> acts{};
        if (st.done) return acts;
        acts = {Act::StepBy1, Act::StepBy2};
        if (st.flushes_completed < 2u) acts.push_back(Act::CompleteFlush);
        return acts;
      },
      [](SimMachine& mach, ModelState& st, Act act) {
        const auto sidx = *SlotIdx<MemoryTag>::from_raw(st.src_idx);
        switch (act) {
          case Act::StepBy1:
            if (mach.k->step_mem_op(mach.hw, sidx, 1u).kind == StepKind::Done) st.done = true;
            break;
          case Act::StepBy2:
            if (mach.k->step_mem_op(mach.hw, sidx, 2u).kind == StepKind::Done) st.done = true;
            break;
          case Act::CompleteFlush:
            mach.hw.complete_flushes();
            st.flushes_completed = static_cast<u8>(st.flushes_completed + 1u);
            break;
        }
      },
      BfsConfig{12, 1000});
  if (out.counterexample) {
    std::fprintf(stderr, "  mem-op counterexample: inv %d hw %d, trace", out.counterexample->error.invariant ? int(*out.counterexample->error.invariant) : -1,
                 out.counterexample->error.hw ? int(*out.counterexample->error.hw) : -1);
    for (Act a : out.counterexample->trace) std::fprintf(stderr, " %d", int(a));
    std::fprintf(stderr, "\n");
  }
  QREQUIRE(out.report.has_value());
  std::fprintf(stderr, "  mem-op: visited %zu transitions %zu\n", out.report->visited_states, out.report->transitions_checked);
  QEXPECT(out.report->exhausted());
  QEXPECT(out.report->visited_states > 10u);
  // C++ parity pin: Swift a1f3ae4 visits exactly this space.
  QEXPECT(out.report->visited_states == 37u && out.report->transitions_checked == 92u);
}

// ---------------------------------------------------------------------------
// QuotaTests (Swift a1f3ae4): seeded fuzz of quota conservation across domains.
// ---------------------------------------------------------------------------
QTEST(fuzz_quota_conservation_across_domains) {
  u64 creates = 0, child_creates = 0, kills = 0, clones = 0, maps = 0;
  SyscallDigest digest{};
  g_digest = &digest;
  for (u64 seed = 1; seed <= 60u; ++seed) {
    digest.mix(~u64{0});
    digest.mix(seed);
    Rng rng{seed};
    auto mp = SimMachine::boot();
    QREQUIRE(mp != nullptr);
    SimMachine& m = *mp;
    const SlotIdx<DomainTag> root = mc_dom(m);
    auto map_scratch_for = [&](SlotIdx<DomainTag> d) { m.map_scratch_page(d, kMcScratch); };
    map_scratch_for(root);
    const u64 root_sched = m.h.root_sched.raw();
    std::map<u32, std::vector<u64>> objs{};
    std::map<u32, std::vector<u64>> doms{{root.raw(), {HandleId::self_handle().raw()}}};
    std::map<u32, std::vector<u64>> regions{{root.raw(), {m.h.root_region.raw()}}};
    auto pick = [&](const std::vector<u64>& v) -> Optional<u64> {
      if (v.empty()) return nullopt;
      return v[rng.range(v.size())];
    };
    for (u32 step = 0; step < 250u; ++step) {
      if (!m.k->current_thread(CpuId::boot())) {
        m.hw.advance_time(1u + rng.range(300u));
        (void)m.enter(EntryTimer{});
      } else {
        const SlotIdx<DomainTag> dom = mc_dom(m);
        if (!m.hw.lookup_mapping(dom, kMcScratch)) map_scratch_for(dom);
        const u32 key = dom.raw();
        switch (rng.range(17u)) {
          case 0:
          case 1:
            (void)mc_sys(m, syscall::kThreadYield);
            break;
          case 2:
            if (auto c = mc_sys(m, syscall::kEndpointCreate); c && c->status == Status::Ok) {
              objs[key].push_back(c->r0);
              ++creates;
              if (dom != root) ++child_creates;
            }
            break;
          case 3:
            if (auto c = mc_sys(m, syscall::kSignalCreate); c && c->status == Status::Ok) objs[key].push_back(c->r0);
            break;
          case 4:
            if (auto c = mc_sys(m, syscall::kWaitSetCreate); c && c->status == Status::Ok) objs[key].push_back(c->r0);
            break;
          case 5:
            if (auto c = mc_sys(m, syscall::kMemCreate, {1u + rng.range(2u), u64(PageProt::ReadWrite), 0, 0, 0, 0});
                c && c->status == Status::Ok) {
              objs[key].push_back(c->r0);
            }
            break;
          case 6:
          case 7:
            if (auto h = pick(objs[key])) {
              std::erase(objs[key], *h);
              (void)mc_sys(m, syscall::kCapDestroy, {*h, 0, 0, 0, 0, 0});
            }
            break;
          case 8: {
            const u64 a0 = 2u + rng.range(6u);
            const u64 a1 = 6u + rng.range(20u);
            if (auto c = mc_sys(m, syscall::kDomainCreate, {a0, a1, 0, 0, 0, 0}); c && c->status == Status::Ok) {
              doms[key].push_back(c->r0);
              regions[key].push_back(c->r1);
            }
            break;
          }
          case 9:
            if (auto d = pick(doms[key])) {
              const u64 pc = 0x20000u + 0x1000u * rng.range(4u);
              if (auto c = mc_sys(m, syscall::kThreadCreate, {*d, pc, 0x30000u, 0, 0, 0}); c && c->status == Status::Ok) {
                (void)mc_sys(m, syscall::kThreadStart, {c->r0, root_sched, 0, 0, 0, 0});
              }
            }
            break;
          case 10: {
            std::vector<u64> victims{};
            for (u64 d : doms[key]) {
              if (d != HandleId::self_handle().raw()) victims.push_back(d);
            }
            if (auto d = pick(victims)) {
              if (auto c = mc_sys(m, syscall::kDomainKill, {*d, 0, 0, 0, 0, 0}); c && c->status == Status::Ok) ++kills;
            }
            break;
          }
          case 11:
            if (auto ep = pick(objs[key])) {
              mc_write(m, kMcScratch + 0x200u, Span<const u8>(MsgBlock{}.to_bytes()));
              const u64 dl = m.hw.now_ns + 1u + rng.range(200u);
              (void)mc_sys(m, syscall::kIpcCall, {*ep, kMcScratch + 0x200u, dl, 0, 0, 0});
            }
            break;
          case 12:
            if (auto ep = pick(objs[key])) (void)mc_sys(m, syscall::kIpcRecv, {*ep, kMcScratch + 0x500u, 0, 0, 0, 0});
            break;
          case 13:
            if (auto mem = pick(objs[key])) {
              if (auto c = mc_sys(m, syscall::kMemCloneCow, {*mem, 0, 0, 0, 0, 0}); c && c->status == Status::Ok) {
                objs[key].push_back(c->r0);
                ++clones;
              }
            }
            break;
          case 14: {
            auto mem = pick(objs[key]);
            if (!mem) break;
            auto reg = pick(regions[key]);
            if (!reg) break;
            MapItem it{};
            it.prot = u8(PageProt::ReadWrite); it.backing = *mem; it.backing_page = 0; it.pages = 1u; it.va_page = ~u64{0};
            mc_write(m, kMcScratch + 0x600u, Span<const u8>(it.to_bytes()));
            if (auto c = mc_sys(m, syscall::kRegionMap, {*reg, kMcScratch + 0x600u, 1u, 0, 0, 0}); c && c->r0 == 1u) ++maps;
            break;
          }
          default:
            m.hw.advance_time(1u + rng.range(200u));
            (void)m.enter(EntryTimer{});
            break;
        }
      }
      if (auto inv = m.k->check_invariants(); !inv.has_value()) {
        std::fprintf(stderr, "  seed %llu step %u: %s\n", static_cast<unsigned long long>(seed), step,
                     invariant_error_name(inv.error()));
        QEXPECT(false);
        return;
      }
    }
  }
  std::fprintf(stderr, "  creates %llu child %llu kills %llu clones %llu maps %llu\n", (unsigned long long)creates,
               (unsigned long long)child_creates, (unsigned long long)kills, (unsigned long long)clones,
               (unsigned long long)maps);
  QEXPECT(child_creates > 50u);
  QEXPECT(clones > 20u && maps > 20u);
  QEXPECT(kills > 50u);
  QEXPECT(creates > 200u);
  g_digest = nullptr;
  // C++ parity pin, beyond the Swift test: every call of every seed returns what Swift
  // a1f3ae4 returns (digest of its trace: 12614 calls), so the counts match too.
  QEXPECT(digest.calls == 12614u);
  QEXPECT(digest.h == 0x2005'633e'8e35'0628ull);
  QEXPECT(creates == 844u && child_creates == 193u && kills == 330u && clones == 240u && maps == 99u);
}

// ---------------------------------------------------------------------------
// quark_bench (Swift `QuarkBench`, ledger I): the hardware operations each Tier 1 benchmark op
// requests, as Swift's `quark-bench` reports them against a1f3ae4.
// ---------------------------------------------------------------------------
QTEST(bench_ops_request_the_same_hardware_operations_as_swift) {
  HostKernelBacking backing{HostKernelCapacities::standard()};
  CountingHw<SimHw> hw{SimHw{Granule::K4}, {}};
  const BootConfig cfg{};
  auto r = Kernel::boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(r.has_value());
  Kernel k = move(r->kernel);
  const auto tid = *k.current_thread(CpuId::boot());
  const auto dom = k.arenas().threads.get(tid).value()->domain.idx;
  constexpr u64 va = 0x0000'7000'0000ull;
  QREQUIRE(hw.inner.map_direct(dom, Va{va}, PhysFrame{PhysAddr{0xF000'0000ull}}, PageProt::ReadWrite,
                               CoherenceClass::Cached).has_value());
  auto sys = [&](u32 n, u64 a0 = 0, u64 a1 = 0, u64 a2 = 0) {
    (void)k.entry(hw, CpuId::boot(), EntrySyscall{n, {a0, a1, a2, 0, 0, 0}});
    return *k.last_completion(tid);
  };
  struct Want { u64 total, mem, flush, sync; };
  auto measure = [&](auto op, Want w) {
    op();  // warm up
    const HwCounts before = hw.counts;
    op();
    const HwCounts d = hw.counts.since(before);
    QEXPECT(d.total() == w.total && d.mem_ops() == w.mem && d.flush == w.flush && d.sync_instructions == w.sync);
  };
  measure([&] { (void)sys(syscall::kTimeNow); }, {1, 0, 0, 0});
  measure([&] { (void)sys(0x3FFFu); }, {1, 0, 0, 0});
  const u64 sig = sys(syscall::kSignalCreate).r0;
  measure([&] { (void)sys(syscall::kCapInfo, sig); }, {1, 0, 0, 0});
  measure([&] {
    const u64 mem = sys(syscall::kMemCreate, 1u, u64(PageProt::ReadWrite)).r0;
    const u64 rx = sys(syscall::kMemCloneCow, mem, u64(PageProt::ReadExec)).r0;
    (void)sys(syscall::kCapDestroy, rx);
    (void)sys(syscall::kCapDestroy, mem);
  }, {7, 3, 0, 1});
  RaiseItem raise{};
  raise.signal = sys(syscall::kSignalCreate).r0;
  raise.bits = 1u;
  QREQUIRE(hw.inner.write_user(dom, *UserPtr::from_raw(va), Span<const u8>(raise.to_bytes())).has_value());
  measure([&] { (void)sys(syscall::kSignalRaise, va, 1u); }, {3, 0, 0, 0});
  QEXPECT(HardeningKnobs::is_hardened());
  // A read through a const wrapper (as the kernel reads IPC messages) still counts.
  const u64 reads = hw.counts.read_user;
  Array<u8, 8> buf{};
  const auto& chw = hw;
  QEXPECT(chw.read_user(dom, *UserPtr::from_raw(va), Span<u8>(buf)).has_value());
  QEXPECT(hw.counts.read_user == reads + 1u);
}

// TD1: Swift's resumable teardown, `teardownK = 8` units per dying domain per entry. Every
// number below is what Swift a1f3ae4 shows for the same calls (probed in its SimMachine).
QTEST(a_killed_domain_tears_down_eight_units_per_entry) {
  auto mp = SimMachine::boot();
  QREQUIRE(mp != nullptr);
  SimMachine& m = *mp;
  const SlotIdx<DomainTag> root = m.cur_domain();
  mc_map_scratch(m);
  const u64 child = mc_sys(m, syscall::kDomainCreate, {16u, 32u, 0, 0, 0, 0})->r0;
  for (int i = 0; i < 3; ++i) (void)mc_sys(m, syscall::kThreadCreate, {child, 0x20000u, 0x30000u, 0, 0, 0});
  const u64 ep = mc_sys(m, syscall::kEndpointCreate)->r0;
  for (u64 i = 0; i < 30u; ++i) {
    CopyItem it{};
    it.mask = EndpointRights::all().bits;
    it.h = ep;
    mc_write(m, kMcScratch + i * CopyItem::kSize, Span<const u8>(it.to_bytes()));
  }
  const auto cp = mc_sys(m, syscall::kCapCopy, {child, kMcScratch, 30u, 0, 0, 0});
  QREQUIRE(cp && cp->status == Status::Ok && cp->r0 == 30u);
  const auto before = mc_sys(m, syscall::kDomainInfo, {child, 0, 0, 0, 0, 0});
  QREQUIRE(before && before->status == Status::Ok && before->r2 == 3u);
  QREQUIRE(mc_sys(m, syscall::kDomainKill, {child, 0, 0, 0, 0, 0})->status == Status::Ok);

  const auto ep_refs = [&]() { return m.k->arenas().endpoints.get_idx(*SlotIdx<EndpointTag>::from_raw(0u))->handle_refs; };
  const auto child_rec = [&]() -> const DomainRecord* {
    for (u32 i = 0; i < m.k->arenas().domains.high_water(); ++i) {
      const auto* d = m.k->arenas().domains.get_idx(*SlotIdx<DomainTag>::from_raw(i));
      if (d != nullptr && d->parent) return d;
    }
    return nullptr;
  };
  // The kill entry: 3 threads stopped, then the drain closes the child's SELF and 4 of its 30
  // endpoint copies (31 -> 27 references). Each step: the state, then DOMAIN_INFO (an entry: REVOKED, the kill revoked the handle) and
  // a timer entry. Each entry gives the dying child 8 units.
  struct Want {
    bool dying;
    u32 chunk;
    u16 slot;
    u32 refs;
  };
  const Want want[] = {{true, 1u, 5u, 27u}, {true, 2u, 5u, 11u}, {false, 0u, 0u, 1u}, {false, 0u, 0u, 1u}};
  for (const Want& w : want) {
    const DomainRecord* d = child_rec();
    QEXPECT((d != nullptr) == w.dying);
    if (d != nullptr) {
      QEXPECT(d->phase == DomainPhase::Dying);
      QEXPECT(d->teardown.kind == TeardownStepKind::DrainCapTable);
      QEXPECT(d->teardown.chunk && d->teardown.chunk->raw() == w.chunk);
      QEXPECT(d->teardown.slot == w.slot);
    }
    QEXPECT(ep_refs() == w.refs);
    QEXPECT(mc_sys(m, syscall::kDomainInfo, {child, 0, 0, 0, 0, 0})->status == Status::Revoked);
    (void)m.enter(EntryTimer{});
    QEXPECT(m.check_all() == qstd::nullopt);
  }
  QEXPECT(m.k->arenas().threads.live_count() == 1u);
  (void)root;
}

// TD1, every step's unit cost: a killed domain that owns threads, endpoints, signals, WaitSets,
// scheds and memories, has cap dirs, and whose objects stay referenced from root (so the drain
// does not reap them first). The counts are chosen so that entries end inside every step,
// one of them exactly on `Finalize`. Expected states are Swift a1f3ae4's for the same calls.
namespace {
u32 owned_len(const KernelArenas& a, const DomainRecord& d, int which) {
  u32 n = 0;
  auto walk = [&](auto head, const auto& arena) {
    for (auto c = head; c && n < 1000u; ++n) {
      const auto* r = arena.get_idx(*c);
      if (r == nullptr) break;
      c = r->owner_link.next;
    }
  };
  switch (which) {
    case 0: walk(d.owned.threads, a.threads); break;
    case 1: walk(d.owned.endpoints, a.endpoints); break;
    case 2: walk(d.owned.signals, a.signals); break;
    case 3: walk(d.owned.waitsets, a.waitsets); break;
    case 4: walk(d.owned.scheds, a.scheds); break;
    default: walk(d.owned.memories, a.memories); break;
  }
  return n;
}
std::vector<u64> copy_many(Booted& b, SlotIdx<DomainTag> from, CpuId cpu, u64 dst, const std::vector<std::pair<u64, u16>>& items) {
  std::vector<u8> bytes{};
  for (const auto& [h, mask] : items) {
    CopyItem it{};
    it.mask = mask;
    it.h = h;
    for (u8 x : it.to_bytes()) bytes.push_back(x);
  }
  put_in(b, from, kScratchVa, Span<const u8>(bytes.data(), bytes.size()));
  auto r = sys_on(b, cpu, syscall::kCapCopy, {dst, kScratchVa, items.size(), 0, 0, 0});
  QEXPECT(r && r->comp.status == Status::Ok && r->comp.r0 == items.size());
  std::vector<u8> out(bytes.size());
  QEXPECT(b.hw.read_user(from, *UserPtr::from_raw(kScratchVa), Span<u8>(out.data(), out.size())).has_value());
  std::vector<u64> hs{};
  for (usize k = 0; k < items.size(); ++k) hs.push_back(read_u64_le(Span<const u8>(out.data(), out.size()), k * CopyItem::kSize + 16u));
  return hs;
}
}  // namespace

QTEST(a_killed_domain_spends_swifts_units_on_every_teardown_step) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  const CpuId c1{1};
  map_scratch(b);
  const u64 base = b.cfg.user.base.raw;
  const u64 a_h = b.sys(syscall::kDomainCreate, {64u, 64u, 0, 0, 0, 0})->comp.r0;
  const u64 th = b.sys(syscall::kThreadCreate, {a_h, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
  QREQUIRE(status_of(b.sys(syscall::kThreadStart, {th, b.h.root_sched.raw(), 2u, 0, 0, 0})) == Status::Ok);
  QREQUIRE(sim_entry(*b.k, b.hw, c1, EntryCrossCpu{}).holds<ExitRun>());
  const SlotIdx<DomainTag> a_dom = b.k->arenas().threads.get_idx(b.k->current_thread(c1)->idx)->domain.idx;
  QREQUIRE(b.hw.map_direct(a_dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'2000ull}}, PageProt::ReadWrite,
                           CoherenceClass::Cached));
  const u64 a_sched = copy_many(b, kRootDom, CpuId::boot(), a_h, {{b.h.root_sched.raw(), SchedRights::all().bits}})[0];
  const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
  (void)copy_many(b, kRootDom, CpuId::boot(), a_h, std::vector<std::pair<u64, u16>>(40u, {ep, EndpointRights::all().bits}));
  std::vector<std::pair<u64, u16>> objs{};
  auto make = [&](u32 num, Array<u64, 6> args, u16 mask) {
    auto r = sys_on(b, c1, num, args);
    QREQUIRE(r && r->comp.status == Status::Ok);
    objs.push_back({r->comp.r0, mask});
  };
  for (int i = 0; i < 3; ++i) make(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0}, EndpointRights::all().bits);
  for (int i = 0; i < 3; ++i) make(syscall::kSignalCreate, {0, 0, 0, 0, 0, 0}, SignalRights::all().bits);
  for (int i = 0; i < 3; ++i) make(syscall::kWaitSetCreate, {0, 0, 0, 0, 0, 0}, WaitSetRights::all().bits);
  for (int i = 0; i < 2; ++i) make(syscall::kSchedCreate, {a_sched, 100u, 10'000u, 1u, 0, 0}, SchedRights::all().bits);
  for (int i = 0; i < 11; ++i) make(syscall::kMemCreate, {1u, u64(PageProt::ReadWrite), 0, 0, 0, 0}, MemoryRights::all().bits);
  const u64 root_in_a = copy_many(b, kRootDom, CpuId::boot(), a_h, {{HandleId::self_handle().raw(), DomainRights::all().bits}})[0];
  (void)copy_many(b, a_dom, c1, root_in_a, objs);
  for (int i = 0; i < 5; ++i) (void)b.sys(syscall::kThreadCreate, {a_h, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0});

  const auto& ar = b.k->arenas();
  const DomainRecord* a0 = ar.domains.get_idx(a_dom);
  QREQUIRE(a0 != nullptr);
  const u32 before[6] = {6u, 3u, 3u, 3u, 2u, 11u};
  for (int w = 0; w < 6; ++w) QEXPECT(owned_len(ar, *a0, w) == before[w]);
  QEXPECT(ar.cap_dirs.live_count() == 2u);
  QREQUIRE(status_of(b.sys(syscall::kDomainKill, {a_h, 0, 0, 0, 0, 0})) == Status::Ok);

  struct Want {
    TeardownStepKind kind;
    i32 chunk;  // -1: none
    u16 slot;
    u32 owned[6];
    u32 dirs_live;
  };
  using K = TeardownStepKind;
  const Want want[] = {
      {K::CloseEndpoints, -1, 0, {0, 1, 3, 3, 2, 11}, 2},  // after the kill's own entry
      {K::DrainCapTable, 1, 7, {0, 0, 3, 3, 2, 11}, 2},  {K::DrainCapTable, 1, 15, {0, 0, 3, 3, 2, 11}, 2},
      {K::DrainCapTable, 2, 7, {0, 0, 3, 3, 2, 11}, 2},  {K::DrainCapTable, 2, 15, {0, 0, 3, 3, 2, 11}, 2},
      {K::DrainCapTable, 3, 7, {0, 0, 3, 3, 2, 11}, 2},  {K::DrainCapTable, 3, 15, {0, 0, 3, 3, 2, 11}, 2},
      {K::DrainCapTable, 4, 7, {0, 0, 3, 3, 2, 11}, 2},  {K::DrainCapTable, 4, 15, {0, 0, 3, 3, 2, 11}, 2},
      {K::DestroyWaitables, -1, 0, {0, 0, 0, 1, 2, 11}, 1}, {K::ReleaseMemory, -1, 0, {0, 0, 0, 0, 0, 7}, 1},
      {K::Finalize, -1, 0, {0, 0, 0, 0, 0, 0}, 1},
  };
  for (const Want& w : want) {
    const DomainRecord* d = ar.domains.get_idx(a_dom);
    QREQUIRE(d != nullptr);
    QEXPECT(d->phase == DomainPhase::Dying);
    QEXPECT(d->teardown.kind == w.kind);
    if (w.chunk >= 0) {
      QEXPECT(d->teardown.chunk && d->teardown.chunk->raw() == static_cast<u32>(w.chunk));
      QEXPECT(d->teardown.slot == w.slot);
    }
    for (int k = 0; k < 6; ++k) QEXPECT(owned_len(ar, *d, k) == w.owned[k]);
    QEXPECT(ar.cap_dirs.live_count() == w.dirs_live);
    (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
    QEXPECT(b.k->check_invariants().has_value());
  }
  QEXPECT(ar.domains.get_idx(a_dom) == nullptr);
}

// RQ2: a ready thread parked by THREAD_SUSPEND keeps its run-queue entry (Swift drops it
// lazily). Every way the thread or its sched can go must cope with that stale entry. Statuses are
// Swift a1f3ae4's for the same calls.
namespace {
struct StaleRq {
  std::unique_ptr<SimMachine> m = SimMachine::boot();
  u64 sched{0}, worker{0}, token{0}, child{0};
  SlotIdx<ThreadTag> widx = *SlotIdx<ThreadTag>::from_raw(0u);
  bool linked_while_stopped() const {
    const auto* t = m->k->arenas().threads.get_idx(widx);
    if (t == nullptr || !t->rq.level) return false;
    const auto* a = t->lifecycle.get_if<ThreadActive>();
    const auto* blk = a ? a->exec.get_if<ExecBlocked>() : nullptr;
    return blk != nullptr && blk->reason.holds<BlockStopped>();
  }
  // `in_child`: the worker belongs to a new child domain, else to root.
  explicit StaleRq(bool in_child = false) {
    mc_map_scratch(*m);
    if (in_child) child = mc_sys(*m, syscall::kDomainCreate, {16u, 32u, 0, 0, 0, 0})->r0;
    const u64 dom_h = in_child ? child : HandleId::self_handle().raw();
    sched = mc_sys(*m, syscall::kSchedCreate, {m->h.root_sched.raw(), 100u, 10'000u, 1u, 0, 0})->r0;
    worker = mc_sys(*m, syscall::kThreadCreate, {dom_h, 0x20000u, 0x30000u, 0, 0, 0})->r0;
    QEXPECT(mc_sys(*m, syscall::kThreadStart, {worker, sched, 0, 0, 0, 0})->status == Status::Ok);
    for (u32 i = 0; i < m->k->arenas().threads.high_water(); ++i) {
      const auto idx = *SlotIdx<ThreadTag>::from_raw(i);
      if (m->k->arenas().threads.get_idx(idx) != nullptr && idx != m->k->current_thread(CpuId::boot())->idx) widx = idx;
    }
    auto s = mc_sys(*m, syscall::kThreadSuspend, {worker, 0, 0, 0, 0, 0});
    QEXPECT(s && s->status == Status::Ok);
    token = s ? s->r0 : 0u;
  }
  void check() const { QEXPECT(m->check_all() == qstd::nullopt); }
};
}  // namespace

QTEST(a_suspended_ready_threads_stale_run_queue_entry_survives_every_release) {
  // A thread handle has no destroy right (NO_RIGHTS in Swift too); the thread is killed by its
  // domain's teardown in the last case.
  {  // destroy its sched, then try the thread
    StaleRq r;
    QREQUIRE(r.linked_while_stopped());
    QEXPECT(mc_sys(*r.m, syscall::kCapDestroy, {r.sched, 0, 0, 0, 0, 0})->status == Status::Ok);
    r.check();
    QEXPECT(mc_sys(*r.m, syscall::kCapDestroy, {r.worker, 0, 0, 0, 0, 0})->status == Status::NoRights);
    r.check();
    (void)r.m->enter(EntryTimer{});
    r.check();
  }
  {  // with its sched intact: try the thread (NO_RIGHTS), then close the token
    StaleRq r;
    QREQUIRE(r.linked_while_stopped());
    QEXPECT(mc_sys(*r.m, syscall::kCapDestroy, {r.worker, 0, 0, 0, 0, 0})->status == Status::NoRights);
    r.check();
    mc_close(*r.m, r.token);
    r.check();
  }
  {  // resume: the stale entry is replaced, not duplicated
    StaleRq r;
    QREQUIRE(r.linked_while_stopped());
    mc_close(*r.m, r.token);
    r.check();
    (void)mc_sys(*r.m, syscall::kThreadYield);
    r.check();
    QEXPECT(r.m->k->current_thread(CpuId::boot())->idx == r.widx);
  }
  {  // kill the domain that owns the thread; teardown runs over the following entries
    StaleRq r(true);
    QREQUIRE(r.linked_while_stopped());
    QEXPECT(mc_sys(*r.m, syscall::kDomainKill, {r.child, 0, 0, 0, 0, 0})->status == Status::Ok);
    r.check();
    for (int i = 0; i < 4; ++i) {
      (void)r.m->enter(EntryTimer{});
      r.check();
    }
    QEXPECT(r.m->k->arenas().threads.get_idx(r.widx) == nullptr);
  }
}

// TD2 with the parent still holding a handle (Swift a1f3ae4, probed): the orphan keeps its
// handle count, A's handle still works, the unmap does not free it, and closing the handle does.
QTEST(an_orphaned_memory_with_a_live_handle_is_freed_when_the_handle_closes) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  const CpuId c1{1};
  map_scratch(b);
  auto ca = b.sys(syscall::kDomainCreate, {16u, 32u, 0u, 0, 0, 0});
  QREQUIRE(ca.has_value() && ca->comp.status == Status::Ok);
  const u64 a_h = ca->comp.r0, a_region = ca->comp.r1;
  const u64 base = b.cfg.user.base.raw;
  auto th = b.sys(syscall::kThreadCreate, {a_h, base + 0x2'0000u, base + 0x3'0000u, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  (void)b.sys(syscall::kThreadStart, {th->comp.r0, b.h.root_sched.raw(), 2u, 0, 0, 0});
  QREQUIRE(sim_entry(*b.k, b.hw, c1, EntryCrossCpu{}).holds<ExitRun>());
  const u64 a_own_region = km_copy(b, kRootDom, a_h, a_region, static_cast<u16>(RegionRights::all().bits & ~u16(RegionRight::Destroy)));
  const auto a_dom = b.k->arenas().threads.get_idx(b.k->current_thread(c1)->idx)->domain.idx;
  QEXPECT(b.hw.map_direct(a_dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'2000ull}}, PageProt::ReadWrite, CoherenceClass::Cached)
              .has_value());

  auto cb = sys_on(b, c1, syscall::kDomainCreate, {4u, 8u, 0u, 0, 0, 0});
  QREQUIRE(cb.has_value() && cb->comp.status == Status::Ok);
  const u64 b_h = cb->comp.r0;
  auto cm = sys_on(b, c1, syscall::kMemCreate, {2u, u64(PageProt::ReadWrite), 0u, b_h, 0, 0});
  QREQUIRE(cm.has_value() && cm->comp.status == Status::Ok);
  const u64 mem_h = cm->comp.r0;
  MapItem mi{};
  mi.prot = u8(PageProt::ReadWrite);
  mi.backing = mem_h;
  mi.pages = 2u;
  mi.va_page = 0x4000u;
  put_in(b, a_dom, kScratchVa, Span<const u8>(mi.to_bytes()));
  auto cmap = sys_on(b, c1, syscall::kRegionMap, {a_own_region, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(cmap.has_value() && cmap->comp.r0 == 1u);
  Array<u8, MapItem::kSize> out{};
  QREQUIRE(b.hw.read_user(a_dom, *UserPtr::from_raw(kScratchVa), Span<u8>(out)).has_value());
  const u64 mapped_va = read_u64_le(Span<const u8>(out), 0x20);
  (void)sys_on(b, c1, syscall::kDomainKill, {b_h, 0, 0, 0, 0, 0});
  for (u32 i = 0; i < 50u; ++i) (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
  QEXPECT(b.k->check_invariants().has_value());
  auto orphan = [&]() -> const MemoryRecord* {
    auto& ms = b.k->arenas().memories;
    for (u32 i = 0; i < ms.capacity(); ++i) {
      const auto* m = ms.get_idx(SlotIdx<MemoryTag>::from_raw(i).value());
      if (m != nullptr && m->owner == a_dom) return m;
    }
    return nullptr;
  };
  QREQUIRE(orphan() != nullptr);
  QEXPECT(orphan()->handle_refs == 1u && orphan()->map_refs == 1u);
  QEXPECT(status_of(sys_on(b, c1, syscall::kCapInfo, {mem_h, 0, 0, 0, 0, 0})) == Status::Ok);
  RangeItem ri{};
  ri.va = mapped_va;
  ri.pages = 2u;
  put_in(b, a_dom, kScratchVa, Span<const u8>(ri.to_bytes()));
  auto cun = sys_on(b, c1, syscall::kRegionUnmap, {a_own_region, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(cun.has_value() && cun->comp.r0 == 1u);
  QEXPECT(b.k->check_invariants().has_value());
  QREQUIRE(orphan() != nullptr);
  QEXPECT(orphan()->handle_refs == 1u);
  put_in(b, a_dom, kScratchVa, Span<const u8>(close_item(mem_h)));
  auto ccl = sys_on(b, c1, syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0});
  QREQUIRE(ccl.has_value() && ccl->comp.r0 == 1u);
  QEXPECT(b.k->check_invariants().has_value());
  QEXPECT(orphan() == nullptr);
}

// CA7 / DO1 with a dying domain's thread still running: A's first thread runs on cpu1, and nine
// newer threads take the kill entry's eight units, so the runner survives to make one call while
// A is Dying. That entry's own teardown then kills the runner and ends A, in Swift a1f3ae4 too, so
// the call's status never reaches user space (Swift, probed: CAP_INFO ok, DOMAIN_INFO(SELF)
// REVOKED, ENDPOINT_CREATE and MEM_CREATE PEER_DEAD, THREAD_CREATE(SELF) REVOKED, CAP_COPY into
// root ok). What is visible is checked: A is gone after that entry, the creates leave nothing, and
// the copy leaves root one handle more.
QTEST(a_dying_domains_running_thread_gets_swifts_answers) {
  for (u32 call = 0; call < 6u; ++call) {
    Booted b = smp2();
    QREQUIRE(b.k.has_value());
    const CpuId c1{1};
    map_scratch(b);
    const u64 base = b.cfg.user.base.raw;
    const auto& ar = b.k->arenas();
    const u32 eps0 = ar.endpoints.live_count(), mems0 = ar.memories.live_count();
    const u64 a_h = b.sys(syscall::kDomainCreate, {16u, 32u, 0, 0, 0, 0})->comp.r0;
    const u64 th = b.sys(syscall::kThreadCreate, {a_h, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0})->comp.r0;
    QREQUIRE(status_of(b.sys(syscall::kThreadStart, {th, b.h.root_sched.raw(), 2u, 0, 0, 0})) == Status::Ok);
    QREQUIRE(sim_entry(*b.k, b.hw, c1, EntryCrossCpu{}).holds<ExitRun>());
    const SlotIdx<DomainTag> a_dom = ar.threads.get_idx(b.k->current_thread(c1)->idx)->domain.idx;
    QREQUIRE(b.hw.map_direct(a_dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'2000ull}}, PageProt::ReadWrite,
                             CoherenceClass::Cached));
    const u64 ep = b.sys(syscall::kEndpointCreate)->comp.r0;
    const u64 ep_in_a = km_copy(b, kRootDom, a_h, ep, EndpointRights::all().bits);
    const u64 root_in_a = km_copy(b, kRootDom, a_h, HandleId::self_handle().raw(), DomainRights::all().bits);
    for (int i = 0; i < 9; ++i) (void)b.sys(syscall::kThreadCreate, {a_h, base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0});
    auto kr = b.sys(syscall::kDomainKill, {a_h, 0, 0, 0, 0, 0});
    QREQUIRE(status_of(kr) == Status::Ok);
    QREQUIRE(ar.domains.get_idx(a_dom) != nullptr && ar.domains.get_idx(a_dom)->phase == DomainPhase::Dying);
    QREQUIRE(b.k->current_thread(c1).has_value());
    const u32 root_caps0 = ar.domains.get_idx(kRootDom)->live_caps;
    auto on_c1 = [&](u32 num, Array<u64, 6> args) { (void)sim_entry(*b.k, b.hw, c1, EntrySyscall{num, args}); };
    switch (call) {
      case 0: on_c1(syscall::kCapInfo, {ep_in_a, 0, 0, 0, 0, 0}); break;
      case 1: on_c1(syscall::kDomainInfo, {HandleId::self_handle().raw(), 0, 0, 0, 0, 0}); break;
      case 2: on_c1(syscall::kEndpointCreate, {0, 0, 0, 0, 0, 0}); break;
      case 3: on_c1(syscall::kMemCreate, {1u, u64(PageProt::ReadWrite), 0, 0, 0, 0}); break;
      case 4: on_c1(syscall::kThreadCreate, {HandleId::self_handle().raw(), base + 0x2'0000u, base + 0x3'0000u, 0, 0, 0}); break;
      default: {
        CopyItem it{};
        it.mask = EndpointRights::all().bits;
        it.h = ep_in_a;
        put_in(b, a_dom, kScratchVa, Span<const u8>(it.to_bytes()));
        on_c1(syscall::kCapCopy, {root_in_a, kScratchVa, 1u, 0, 0, 0});
      }
    }
    QEXPECT(b.k->check_invariants().has_value());
    QEXPECT(ar.domains.get_idx(a_dom) == nullptr);  // Swift: gone after the call's entry
    QEXPECT(ar.threads.live_count() == 1u);
    QEXPECT(ar.endpoints.live_count() == eps0 + 1u && ar.memories.live_count() == mems0);
    QEXPECT(ar.domains.get_idx(kRootDom)->live_caps == root_caps0 + (call == 5u ? 1u : 0u));
    for (int i = 0; i < 20; ++i) {
      (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryTimer{});
      (void)sim_entry(*b.k, b.hw, c1, EntryTimer{});
      QEXPECT(b.k->check_invariants().has_value());
    }
    QEXPECT(ar.domains.get_idx(a_dom) == nullptr);
    QEXPECT(ar.threads.live_count() == 1u);
    QEXPECT(ar.endpoints.live_count() == eps0 + 1u && ar.memories.live_count() == mems0);
  }
}

// A THREAD_SUSPEND that fails after blocking never told its caller the token, so none remains.
QTEST(a_suspend_that_fails_after_blocking_leaves_no_token) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 root = b.h.root_sched.raw();
  const u64 bh = start_smp(b, CpuId::boot(), root, Optional<u16>{1u});
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  const auto init = *b.k->current_thread(CpuId::boot());
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntrySyscall{syscall::kThreadSuspend, {bh, 0, 0, 0, 0, 0}});
  // The target exits before it can stop.
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntrySyscall{syscall::kThreadExit, {}});
  (void)sim_entry(*b.k, b.hw, CpuId::boot(), EntryCrossCpu{});
  const auto c = b.k->last_completion(init);
  QREQUIRE(c.has_value());
  QEXPECT(c->status == Status::PeerDead || c->status == Status::Revoked);
  QEXPECT(b.k->arenas().suspends.live_count() == 0u);
  QEXPECT(b.k->check_invariants().has_value());
}

// Destroying the context of a thread running elsewhere kicks that CPU, which parks the thread
// itself: its state is saved there, and a syscall already on its way in is still served.
QTEST(destroying_a_remote_running_threads_context_kicks_its_cpu) {
  Booted b = smp2();
  QREQUIRE(b.k.has_value());
  map_scratch(b);
  const u64 s = b.sys(syscall::kSchedCreate, {b.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0})->comp.r0;
  (void)b.sys(syscall::kSchedConfigure, {s, 0u, 50u, 0, 0, 0});
  (void)start_smp(b, CpuId::boot(), s, Optional<u16>{1u});
  (void)sim_entry(*b.k, b.hw, CpuId{1}, EntryCrossCpu{});
  const auto victim = b.k->current_thread(CpuId{1});
  QREQUIRE(victim.has_value());
  b.hw.kicks.clear();

  QEXPECT(status_of(b.sys(syscall::kCapDestroy, {s, 0, 0, 0, 0, 0})) == Status::Ok);
  QEXPECT(kicks(b) == std::vector<u16>{1});
  QEXPECT(b.k->current_thread(CpuId{1}) == victim);
  QEXPECT(b.k->check_invariants().has_value());

  const Exit e = sim_entry(*b.k, b.hw, CpuId{1}, EntrySyscall{syscall::kSignalCreate, {}});
  QEXPECT(e.holds<ExitIdle>());
  const auto c = b.k->last_completion(*victim);
  QEXPECT(c.has_value() && c->status == Status::Ok && c->r0 != 0u);
  QEXPECT(!b.k->current_thread(CpuId{1}).has_value());
  QEXPECT(b.k->check_invariants().has_value());
}

QTEST_MAIN("swift_parity")

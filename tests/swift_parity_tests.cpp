// SPDX-License-Identifier: BSD-2-Clause
// Ports of the Embedded Swift reference kernel's test cases (../quark/Tests) that pin behaviour
// the C++ kernel had diverged on. Each test is named after the Swift suite and case it ports;
// docs/swift-parity.md maps every Swift case to its C++ test.
#include "qtest.hpp"

#include <cstdint>
#include <algorithm>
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
  QEXPECT(b.hw.map(SlotIdx<DomainTag>::from_raw(0).value(), Va{kScratchVa},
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

QTEST_MAIN("swift_parity")

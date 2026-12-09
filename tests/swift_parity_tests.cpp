// SPDX-License-Identifier: BSD-2-Clause
// Ports of the Embedded Swift reference kernel's test cases (../quark/Tests) that pin behaviour
// the C++ kernel had diverged on. Each test is named after the Swift suite and case it ports;
// docs/swift-parity.md maps every Swift case to its C++ test.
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

  Booted() {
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

QTEST_MAIN("swift_parity")

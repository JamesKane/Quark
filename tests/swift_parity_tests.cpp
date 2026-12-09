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

QTEST_MAIN("swift_parity")

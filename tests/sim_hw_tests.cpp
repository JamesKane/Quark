// SPDX-License-Identifier: BSD-2-Clause
#include <cstring>

#include "qtest.hpp"

import quark.sim;

using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;

QTEST(boot_smoke_runs_on_host) {
  struct HostConsole {
    char buf[256]{};
    usize len{0};
    u8 code{0xFF};
    void console_write(const char* s) noexcept {
      while (*s != '\0' && len + 1 < sizeof(buf)) {
        buf[len++] = *s++;
      }
      buf[len] = '\0';
    }
    void poweroff(u8 c) noexcept { code = c; }
  };
  static_assert(BootConsole<HostConsole>);
  HostConsole console{};
  const u8 rc = boot_smoke(console);
  console.poweroff(rc);
  QEXPECT(rc == 0);
  QEXPECT(console.code == 0);
  QEXPECT(std::strstr(console.buf, "QUARK-ABI v1 sha256=") != nullptr);
  QEXPECT(std::strstr(console.buf, AbiManifest::kSha256) != nullptr);
  QEXPECT(std::strstr(console.buf, "BOOT OK") != nullptr);
}

QTEST(sim_hw_enforces_wx_and_user_faults) {
  SimHw hw(Granule::K4);
  const auto dom = *SlotIdx<DomainTag>::from_raw(0);
  QREQUIRE(hw.space_create(dom).has_value());

  const PhysFrame f_rw{PhysAddr{0x10000}};
  const PhysFrame f_ro{PhysAddr{0x20000}};
  const PhysFrame f_dev{PhysAddr{0x30000}};

  QREQUIRE(hw.map(dom, Va{0x1000}, f_rw, PageProt::ReadWrite, CoherenceClass::Cached).has_value());
  QREQUIRE(hw.map(dom, Va{0x2000}, f_ro, PageProt::ReadOnly, CoherenceClass::Cached).has_value());
  QREQUIRE(hw.map_device(dom, Va{0x3000}, f_dev, DeviceAccess::ReadWrite).has_value());

  qstd::Array<u8, 4> payload{0xDE, 0xAD, 0xBE, 0xEF};
  QREQUIRE(hw.write_user(dom, *UserPtr::from_raw(0x1FF0), payload).has_value());
  qstd::Array<u8, 4> readback{};
  QREQUIRE(hw.read_user(dom, *UserPtr::from_raw(0x1FF0), readback).has_value());
  QEXPECT(readback == payload);

  auto w_ro = hw.write_user(dom, *UserPtr::from_raw(0x2000), payload);
  QREQUIRE(!w_ro);
  QEXPECT(w_ro.error() == UserFault::NotPermitted);

  auto r_dev = hw.read_user(dom, *UserPtr::from_raw(0x3000), readback);
  QREQUIRE(!r_dev);
  QEXPECT(r_dev.error() == UserFault::Device);

  auto w_dev = hw.write_user(dom, *UserPtr::from_raw(0x3000), payload);
  QREQUIRE(!w_dev);
  QEXPECT(w_dev.error() == UserFault::Device);

  auto r_unmapped = hw.read_user(dom, *UserPtr::from_raw(0x4000), readback);
  QREQUIRE(!r_unmapped);
  QEXPECT(r_unmapped.error() == UserFault::NotMapped);

  hw.protect(dom, Va{0x1000}, PageProt::None);
  auto r_none = hw.read_user(dom, *UserPtr::from_raw(0x1FF0), readback);
  QREQUIRE(!r_none);
  QEXPECT(r_none.error() == UserFault::NotPermitted);
}

QTEST(sim_hw_async_flushes_stay_pending_across_epochs) {
  SimHw hw(Granule::K4);
  const auto dom = *SlotIdx<DomainTag>::from_raw(0);
  hw.enable_async_flushes();

  const auto e1 = hw.flush(dom);
  QEXPECT(hw.flush_status(e1) == SyncStatus::Pending);
  hw.complete_flushes();
  QEXPECT(hw.flush_status(e1) == SyncStatus::Done);

  // A new flush issued AFTER complete_flushes() must report Pending, not Done!
  const auto e2 = hw.flush(dom);
  QEXPECT(hw.flush_status(e2) == SyncStatus::Pending);
  hw.complete_flushes();
  QEXPECT(hw.flush_status(e2) == SyncStatus::Done);
}

QTEST(sim_hw_strict_map_checks_and_equality) {
  SimHw hw1(Granule::K4);
  SimHw hw2(Granule::K4);
  QEXPECT(hw1 == hw2);

  hw1.trap_on_violation = false;
  const auto dom = *SlotIdx<DomainTag>::from_raw(0);
  const PhysFrame f{PhysAddr{0x10000}};

  // Mapping into an uncreated/retired address space records a violation
  auto bad_space = hw1.map(dom, Va{0x1000}, f, PageProt::ReadWrite, CoherenceClass::Cached);
  QEXPECT(!bad_space.has_value());
  QEXPECT(hw1.violation_count == 1);

  // Mapping at an unaligned VA records a violation
  QREQUIRE(hw1.space_create(dom).has_value());
  auto bad_align = hw1.map(dom, Va{0x1004}, f, PageProt::ReadWrite, CoherenceClass::Cached);
  QEXPECT(!bad_align.has_value());
  QEXPECT(hw1.violation_count == 2);

  // Retiring space then mapping into it again records a violation
  (void)hw1.space_retire(dom);
  auto bad_retired = hw1.map(dom, Va{0x1000}, f, PageProt::ReadWrite, CoherenceClass::Cached);
  QEXPECT(!bad_retired.has_value());
  QEXPECT(hw1.violation_count == 3);

  QEXPECT(hw1 != hw2);
}

QTEST(sim_hw_iommu_and_thread_state_validation) {
  SimHw hw(Granule::K4);
  const auto ctx = *SlotIdx<DeviceCtxTag>::from_raw(0);
  QREQUIRE(hw.io_bind(ctx, Rid{0x0100}).has_value());
  QREQUIRE(hw.io_map(ctx, IoPage{0x10}, PhysFrame{PhysAddr{0x50000}}, DeviceAccess::ReadWrite)
               .has_value());
  const auto tok = hw.io_block(ctx);
  QEXPECT(hw.iommu_blocked[ctx.raw()] == true);
  QEXPECT(hw.sync_status(tok) == SyncStatus::Done);
  hw.fail_io_sync = true;
  QEXPECT(hw.sync_status(tok) == SyncStatus::Failed);

  const auto thr = *SlotIdx<ThreadTag>::from_raw(0);
  hw.thread_init(thr, *UserPtr::from_raw(0x10000), *UserPtr::from_raw(0x20000), 0xCAFE);

  qstd::Array<u8, 160> img{};
  QEXPECT(hw.state_read(thr, StateFlavor::General, img) == 160);
  QEXPECT(read_u64_le(img, 5 * 8) == 0xCAFE);
  QEXPECT(read_u64_le(img, 15 * 8) == 0x10000);
  QEXPECT(read_u64_le(img, 16 * 8) == 0x20000);

  write_u64_le(img, 15 * 8, kUserVaLimit);
  auto bad = hw.state_write(thr, StateFlavor::General, img);
  QREQUIRE(!bad);
  QEXPECT(bad.error() == ValidationError::InvalidRange);

  write_u64_le(img, 15 * 8, 0x12340);
  write_u64_le(img, 17 * 8, 0xFFFF'FFFFull);
  QREQUIRE(hw.state_write(thr, StateFlavor::General, img).has_value());
  qstd::Array<u8, 160> after{};
  QEXPECT(hw.state_read(thr, StateFlavor::General, after) == 160);
  QEXPECT(read_u64_le(after, 15 * 8) == 0x12340);
  QEXPECT((read_u64_le(after, 17 * 8) & 0x3000ull) == 0);
}

QTEST_MAIN("quark_sim_hw_tests")

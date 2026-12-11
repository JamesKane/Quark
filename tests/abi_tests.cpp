// SPDX-License-Identifier: BSD-2-Clause
#include <cstring>

#include "golden_abi_vectors.hpp"
#include "qtest.hpp"

import quark.abi;

using namespace quark::abi;

namespace {

constexpr qstd::Array<u64, 6> args(
    u64 a0 = 0, u64 a1 = 0, u64 a2 = 0, u64 a3 = 0, u64 a4 = 0, u64 a5 = 0) noexcept {
  return qstd::Array<u64, 6>{a0, a1, a2, a3, a4, a5};
}

// Triviality guarantees on core ABI sum types
static_assert(qstd::is_trivially_destructible_v<Request>, "Request must be trivially destructible");
static_assert(qstd::is_trivially_copyable_v<Request>, "Request must be trivially copyable");
static_assert(qstd::is_trivially_copyable_v<SyscallError>, "SyscallError must be trivially copyable");
static_assert(qstd::is_trivially_copyable_v<Item>, "Item must be trivially copyable");

// Compile-time constexpr decode checks (catches UB in constant evaluation)
constexpr bool verify_constexpr_decode() noexcept {
  const u64 self_h = HandleId::self_handle().raw();

  // Valid TimeNow
  auto r_time = decode(syscall::kTimeNow, args());
  if (!r_time || !r_time->holds<req::TimeNow>()) return false;

  // Error precedence: LeaseQuery, HwMint, StreamQuery with both bad handle AND bad sub-opcode
  // must return Invalid (matching Swift QuarkAbi), not BadHandle.
  auto r_lq = decode(syscall::kLeaseQuery, args(0, 99));
  if (r_lq || r_lq.error().status() != Status::Invalid) return false;

  auto r_hm = decode(syscall::kHwMint, args(0, 99));
  if (r_hm || r_hm.error().status() != Status::Invalid) return false;

  auto r_sq = decode(syscall::kStreamQuery, args(0, 99));
  if (r_sq || r_sq.error().status() != Status::Invalid) return false;

  // Valid LeaseQuery, HwMint, StreamQuery
  auto r_lq_ok = decode(syscall::kLeaseQuery, args(self_h, 0));
  if (!r_lq_ok || !r_lq_ok->holds<req::LeaseQueryReq>()) return false;

  auto r_hm_ok = decode(syscall::kHwMint, args(self_h, 4));
  if (!r_hm_ok || !r_hm_ok->holds<req::HwMintReq>()) return false;

  auto r_sq_ok = decode(syscall::kStreamQuery, args(self_h, 2, 0));
  if (!r_sq_ok || !r_sq_ok->holds<req::StreamQueryReq>()) return false;

  // Batch item decode at compile time
  CloseItem ci{};
  ci.h = self_h;
  const auto bytes = ci.to_bytes();
  auto item = decode_item(BatchCapClose{}, bytes);
  if (!item || *item != Item{ItemClose{HandleId::self_handle()}}) return false;

  return true;
}

static_assert(verify_constexpr_decode(), "constexpr decode verification failed");

struct XorShift64 {
  u64 state{0x9E37'79B9'7F4A'7C15ull};
  constexpr u64 next() noexcept {
    u64 x = state;
    x ^= x << 13u;
    x ^= x >> 7u;
    x ^= x << 17u;
    state = x;
    return x;
  }
};

}  // namespace

QTEST(abi_manifest_sha256_is_canonical) {
  QEXPECT(AbiManifest::kVersion == 1u);
  QEXPECT(std::strcmp(AbiManifest::kSha256,
                      "91ed8ecfb1c50eb823476eb55b77ec8956cbae8f0d6fe5c2d191504f31904fa7") == 0);
}

QTEST(swift_golden_vectors_match_100_percent) {
  constexpr usize kCount =
      sizeof(quark::test::kSwiftGoldenVectors) / sizeof(quark::test::kSwiftGoldenVectors[0]);
  usize mismatches = 0;
  for (usize i = 0; i < kCount; ++i) {
    const auto& v = quark::test::kSwiftGoldenVectors[i];
    // C++ extension (parity ledger): Swift's vectors expect these numbers to be unknown.
    if (v.syscall == syscall::kLeaseAddRange) continue;
    qstd::Array<u64, 6> a{v.a[0], v.a[1], v.a[2], v.a[3], v.a[4], v.a[5]};
    auto res = decode(v.syscall, a);
    const u16 got = res.has_value() ? static_cast<u16>(Status::Ok)
                                    : static_cast<u16>(res.error().status());
    if (got != v.status) {
      ++mismatches;
      std::fprintf(stderr,
                   "  golden vector #%zu mismatch: sys=0x%02X expected=0x%02X got=0x%02X\n",
                   i, v.syscall, v.status, got);
    }
  }
  QEXPECT(mismatches == 0);
}

QTEST(must_be_zero_table_all_66_syscalls) {
  // Number of used registers (0..=6) for each syscall 0x00..=0x41.
  // Any non-zero value in a[used..5] must be rejected with ValidationError::InvalidFlags.
  constexpr qstd::Array<u8, 66> kUsedArgs{
      2,  // 0x00 cap_close
      1,  // 0x01 cap_destroy
      2,  // 0x02 cap_attenuate
      3,  // 0x03 cap_copy
      3,  // 0x04 cap_transfer
      1,  // 0x05 cap_info
      3,  // 0x06 domain_create
      1,  // 0x07 domain_kill
      2,  // 0x08 domain_set_policy
      2,  // 0x09 domain_info (handle, selector)
      4,  // 0x0A thread_create
      3,  // 0x0B thread_start
      1,  // 0x0C thread_exit
      0,  // 0x0D thread_yield
      2,  // 0x0E thread_suspend
      4,  // 0x0F thread_read_state
      4,  // 0x10 thread_write_state
      2,  // 0x11 thread_set_tls
      2,  // 0x12 fault_bind
      5,  // 0x13 fault_resolve
      4,  // 0x14 sched_create
      5,  // 0x15 sched_configure
      2,  // 0x16 sched_bind
      2,  // 0x17 sched_info
      4,  // 0x18 mem_create
      3,  // 0x19 mem_clone_cow
      4,  // 0x1A region_create
      1,  // 0x1B region_destroy
      3,  // 0x1C region_map
      3,  // 0x1D region_unmap
      3,  // 0x1E region_protect
      1,  // 0x1F endpoint_create
      3,  // 0x20 ipc_call
      3,  // 0x21 ipc_recv
      2,  // 0x22 ipc_reply
      4,  // 0x23 ipc_reply_recv
      0,  // 0x24 signal_create
      2,  // 0x25 signal_raise
      0,  // 0x26 waitset_create
      3,  // 0x27 waitset_watch
      3,  // 0x28 waitset_unwatch
      4,  // 0x29 waitset_wait
      5,  // 0x2A addr_wait
      3,  // 0x2B addr_wake
      2,  // 0x2C lease_mint
      2,  // 0x2D lease_grant
      2,  // 0x2E lease_end
      1,  // 0x2F lease_release
      1,  // 0x30 lease_done
      3,  // 0x31 lease_query
      4,  // 0x32 part_mint
      1,  // 0x33 part_claim
      4,  // 0x34 hw_mint
      6,  // 0x35 hw_op (sub-op 3 uses all 6; sub-ops 1/2 check their own MBZ)
      6,  // 0x36 dma_attach
      1,  // 0x37 dma_detach
      0,  // 0x38 time_now
      3,  // 0x39 debug_op
      1,  // 0x3A thread_interrupt
      1,  // 0x3B domain_root_region
      3,  // 0x3C endpoint_mint
      3,  // 0x3D stream_query
      1,  // 0x3E trap_query
      2,  // 0x3F part_revoke
      2,  // 0x40 line_ack
      4,  // 0x41 lease_add_range
  };

  for (u32 num = 0; num < 66; ++num) {
    for (usize reg = kUsedArgs[num]; reg < 6; ++reg) {
      qstd::Array<u64, 6> a{};
      a[reg] = 1;
      auto res = decode(num, a);
      QEXPECT(!res && res.error() == SyscallError{ValidationError::InvalidFlags});
    }
  }
}

QTEST(seeded_boundary_sweep_accepts_every_syscall_and_never_traps) {
  const u64 h = HandleId::self_handle().raw();
  // Verify every single one of the 66 syscalls has at least one accepted encoding
  const qstd::Array<qstd::Array<u64, 6>, 66> valid_inputs{{
      args(0x1000, 1),                      // 0x00 cap_close
      args(h),                              // 0x01 cap_destroy
      args(h, 1),                           // 0x02 cap_attenuate
      args(h, 0x1000, 1),                   // 0x03 cap_copy
      args(h, 0x1000, 1),                   // 0x04 cap_transfer
      args(h),                              // 0x05 cap_info
      args(16, 8),                          // 0x06 domain_create
      args(h),                              // 0x07 domain_kill
      args(h, 0x1000),                      // 0x08 domain_set_policy
      args(h),                              // 0x09 domain_info
      args(h, 0x1000, 0x2000, 0),           // 0x0A thread_create
      args(h, h, 0),                        // 0x0B thread_start
      args(0),                              // 0x0C thread_exit
      args(),                               // 0x0D thread_yield
      args(h, 0),                           // 0x0E thread_suspend
      args(h, 0, 0x1000, 256),              // 0x0F thread_read_state
      args(h, 0, 0x1000, 256),              // 0x10 thread_write_state
      args(0x1000, 0x2000),                 // 0x11 thread_set_tls
      args(h, h),                           // 0x12 fault_bind
      args(h, 0),                           // 0x13 fault_resolve
      args(h, 0, 0, 2),                     // 0x14 sched_create
      args(h, 0, 31),                       // 0x15 sched_configure
      args(h, h),                           // 0x16 sched_bind
      args(h, 0),                           // 0x17 sched_info
      args(1, 2, 0),                        // 0x18 mem_create
      args(h, 0xFF),                        // 0x19 mem_clone_cow
      args(h, 0, 4, 3),                     // 0x1A region_create
      args(h),                              // 0x1B region_destroy
      args(h, 0x1000, 1),                   // 0x1C region_map
      args(h, 0x1000, 1),                   // 0x1D region_unmap
      args(h, 0x1000, 1),                   // 0x1E region_protect
      args(0),                              // 0x1F endpoint_create
      args(h, 0x1000, 0),                   // 0x20 ipc_call
      args(h, 0x1000, 0),                   // 0x21 ipc_recv
      args(0x1000, 1),                      // 0x22 ipc_reply
      args(h, h, 0x1000, 0),                // 0x23 ipc_reply_recv
      args(),                               // 0x24 signal_create
      args(0x1000, 1),                      // 0x25 signal_raise
      args(),                               // 0x26 waitset_create
      args(h, 0x1000, 1),                   // 0x27 waitset_watch
      args(h, 0x1000, 1),                   // 0x28 waitset_unwatch
      args(h, 0x1000, 4, 0),                // 0x29 waitset_wait
      args(0, 0x1000, 0, 0, 0),             // 0x2A addr_wait
      args(0, 0x1000, 0),                   // 0x2B addr_wake
      args(h, 0x1000),                      // 0x2C lease_mint
      args(h, 1),                           // 0x2D lease_grant
      args(h, 0),                           // 0x2E lease_end
      args(h),                              // 0x2F lease_release
      args(h),                              // 0x30 lease_done
      args(h, 0),                           // 0x31 lease_query
      args(h, 0x100, 0x3, 4),               // 0x32 part_mint
      args(h),                              // 0x33 part_claim
      args(h, 4),                           // 0x34 hw_mint
      args(h, 1),                           // 0x35 hw_op
      args(h, h, 0, 0, 1, 0),               // 0x36 dma_attach
      args(h),                              // 0x37 dma_detach
      args(),                               // 0x38 time_now
      args(0, 0, 0),                        // 0x39 debug_op
      args(h),                              // 0x3A thread_interrupt
      args(h),                              // 0x3B domain_root_region
      args(h, 1, 0x1F),                     // 0x3C endpoint_mint
      args(h, 0),                           // 0x3D stream_query
      args(h),                              // 0x3E trap_query
      args(h, 0x100),                       // 0x3F part_revoke
      args(0x1000, 1),                      // 0x40 line_ack
      args(h, h, 0x1000, 0x1000),           // 0x41 lease_add_range
  }};
  for (u32 num = 0; num < 66; ++num) {
    auto res = decode(num, valid_inputs[num]);
    QEXPECT(res.has_value());
  }

  // Fast seeded boundary-value fuzz sweep (10,000 iterations)
  constexpr qstd::Array<u64, 16> kBoundary{
      0, 1, 2, 3, 4, 64, 65, 0xFF, 0x1000, 0x1004,
      0xFFFF, 0xFFFF'FFFFull, u64{1} << 32u, kUserVaLimit - 1, kUserVaLimit,
      0xFFFF'FFFF'FFFF'FFFFull,
  };
  XorShift64 rng{};
  usize ok_count = 0;
  for (usize iter = 0; iter < 10'000; ++iter) {
    const u32 num = static_cast<u32>(rng.next() % 70u);
    qstd::Array<u64, 6> a{};
    for (usize j = 0; j < 6; ++j) {
      const u64 r = rng.next();
      a[j] = ((r & 3u) == 0u) ? 0u : kBoundary[(r >> 2u) % kBoundary.size()];
    }
    auto res = decode(num, a);
    if (res.has_value()) {
      ++ok_count;
    }
  }
  QEXPECT(ok_count > 0);
}

QTEST(slot_idx_ordering_is_decoded_order) {
  auto a = SlotIdx<DomainTag>::from_raw(0);
  auto b = SlotIdx<DomainTag>::from_raw(1);
  auto c = SlotIdx<DomainTag>::from_raw(100);
  QEXPECT(a && b && c);
  QEXPECT(*a < *b);
  QEXPECT(*b < *c);
  QEXPECT(!SlotIdx<DomainTag>::from_raw(0xFFFF'FFFFu).has_value());
}

QTEST(wx_cannot_be_decoded_on_wire) {
  QEXPECT(!page_prot_from_wire(4).has_value());
  auto r1 = decode(syscall::kMemCreate, args(1, 3));
  QEXPECT(!r1 && r1.error() == SyscallError{ValidationError::WxViolation});
  auto r2 = decode(syscall::kMemCreate, args(1, 4));
  QEXPECT(!r2 && r2.error() == SyscallError{ValidationError::WxViolation});
}

QTEST(thread_addresses_are_below_user_limit) {
  const qstd::Array<qstd::Array<u64, 2>, 4> bad_pairs{{
      {0, 0x1000},
      {0x1000, 0},
      {kUserVaLimit, 0x1000},
      {0x1000, 0xFFFF'FFFF'FFFF'FFFFull},
  }};
  for (usize i = 0; i < bad_pairs.size(); ++i) {
    auto r = decode(syscall::kThreadCreate,
                    args(HandleId::self_handle().raw(), bad_pairs[i][0], bad_pairs[i][1]));
    QEXPECT(!r && r.error() == SyscallError{ValidationError::InvalidRange});
  }
  auto ok = decode(syscall::kThreadCreate, args(HandleId::self_handle().raw(), 0x1000, 0x2000));
  QEXPECT(ok.has_value());

  auto tls = decode(syscall::kThreadSetTls, args());
  QEXPECT(tls.has_value() && *tls == Request{req::ThreadSetTls{qstd::nullopt, qstd::nullopt}});

  auto bad_tls = decode(syscall::kThreadSetTls, args(0x1000, kUserVaLimit));
  QEXPECT(!bad_tls && bad_tls.error() == SyscallError{ValidationError::InvalidRange});
}

QTEST(boot_info_round_trips_with_every_field_distinct) {
  auto make_lease = [](u64 n) noexcept -> BootLease {
    BootLease l{};
    l.manage = n;
    l.hold = n + 1;
    l.mmio_base = {n + 2, n + 4, n + 6, n + 8};
    l.mmio_len = {n + 3, n + 5, n + 7, n + 9};
    return l;
  };

  BootInfo info{};
  info.magic = kBootMagic;
  info.abi_version = 0x1111'0001u;
  info.size = static_cast<u32>(BootInfo::kSize);
  info.granule = 0x1111'0002u;
  info.cpus = 0x1111'0003u;
  info.user_lo = 0x2222'0001ull;
  info.user_hi = 0x2222'0002ull;
  info.self_domain = 0x2222'0003ull;
  info.root_region = 0x2222'0004ull;
  info.root_sched = 0x2222'0005ull;
  info.pci = make_lease(0x3000);
  info.board = make_lease(0x4000);
  info.pci_flags = 0x1111'0004u;
  info.pci_rid_lo = 0x5551u;
  info.pci_rid_hi = 0x5552u;
  info.pci_bus_lo = 0x61u;
  info.pci_bus_hi = 0x62u;
  info.config_trap = 0x7000ull;
  info.port_traps = {0x7001, 0x7002, 0x7003, 0x7004};
  info.root_image = 0x8001ull;
  info.root_image_len = 0x8002ull;
  info.entropy = {0x9001, 0x9002, 0x9003, 0x9004};
  info.entropy_len = 0x1111'0005u;

  const auto bytes = info.to_bytes();
  QEXPECT(bytes.size() == 336);
  qstd::Span<const u8> sp(bytes);
  QEXPECT(BootInfo::from_bytes(sp) == info);
  QEXPECT(read_u64_le(sp, 0) == kBootMagic);
  QEXPECT(read_u32_le(sp, 0x0C) == static_cast<u32>(BootInfo::kSize));

  const auto empty = BootInfo::empty();
  QEXPECT(empty.magic == kBootMagic);
  QEXPECT(empty.abi_version == kAbiVersion);
  QEXPECT(empty.pci == BootLease::absent());
}

QTEST(trap_access_widths_are_one_two_or_four_bytes) {
  const u64 h = HandleId::self_handle().raw();
  const qstd::Array<u64, 3> valid_raw{1, 2, 4};
  const qstd::Array<AccessWidth, 3> valid_w{AccessWidth::B1, AccessWidth::B2, AccessWidth::B4};
  for (usize i = 0; i < 3; ++i) {
    auto r = decode(syscall::kHwOp, args(h, 2, 0x100, 0x10, valid_raw[i]));
    QEXPECT(r.has_value());
    QEXPECT(*r == Request{req::HwOpReq{HandleId::self_handle(),
                                       HwOpTrapRead{Rid{0x100}, 0x10, valid_w[i]}}});
  }
  const qstd::Array<u64, 6> bad{0, 3, 5, 8, 0x100, 0xFFFF'FFFF'FFFF'FFFFull};
  for (usize i = 0; i < bad.size(); ++i) {
    for (u64 op = 2; op <= 3; ++op) {
      auto r = decode(syscall::kHwOp, args(h, op, 0x100, 0x10, bad[i]));
      QEXPECT(!r && r.error() == SyscallError{ValidationError::InvalidRange});
    }
  }
}

QTEST(rid_names_its_bus_and_orders_by_value) {
  const Rid r{0x0312};
  QEXPECT(r.raw == 0x0312);
  QEXPECT(r.bus() == 3);
  QEXPECT(Rid{0x0100} < Rid{0x0101});
  auto range = InclusiveRange<Rid>::create(Rid{0x0100}, Rid{0x01FF});
  QEXPECT(range.has_value());
  QEXPECT(range->contains_val(Rid{0x0180}));
  QEXPECT(!range->contains_val(Rid{0x0200}));
  auto req = decode(syscall::kPartRevoke, args(HandleId::self_handle().raw(), 0x0100));
  QEXPECT(req.has_value() && *req == Request{req::PartRevoke{HandleId::self_handle(), Rid{0x0100}}});
}

QTEST(dma_attach_access_is_zero_or_one_flag) {
  const u64 h = HandleId::self_handle().raw();
  for (u64 flag = 0; flag <= 1; ++flag) {
    auto req = decode(syscall::kDmaAttach, args(h, h, 0, 0x100, 2, flag));
    QEXPECT(req.has_value());
    const auto* dma = req->get_if<req::DmaAttach>();
    QEXPECT(dma != nullptr);
    QEXPECT(dma->access == (flag == 0 ? DeviceAccess::ReadOnly : DeviceAccess::ReadWrite));
  }
  const qstd::Array<u64, 4> bad{2, 3, 0x100, 0xFFFF'FFFF'FFFF'FFFFull};
  for (usize i = 0; i < bad.size(); ++i) {
    auto r = decode(syscall::kDmaAttach, args(h, h, 0, 0x100, 2, bad[i]));
    QEXPECT(!r && r.error() == SyscallError{ValidationError::InvalidFlags});
  }
  QEXPECT(device_access_permits(DeviceAccess::ReadWrite, DeviceAccess::ReadOnly));
  QEXPECT(!device_access_permits(DeviceAccess::ReadOnly, DeviceAccess::ReadWrite));
}

QTEST(domain_create_quotas_are_typed_counts) {
  auto req = decode(syscall::kDomainCreate, args(64, 9));
  QEXPECT(req.has_value() &&
          *req == Request{req::DomainCreate{FrameCount{64}, ObjectCount{9}, qstd::nullopt}});
  const ObjectCount a{0xFFFF'FFFFu};
  const ObjectCount b = ObjectCount::one();
  QEXPECT(!a.checked_add(b).has_value());
  QEXPECT(a.saturating_add(b) == a);
  QEXPECT(!ObjectCount::zero().checked_sub(b).has_value());
}

QTEST(event_bits_combine_and_registration_keys_stay_distinct) {
  const auto both = EventBits::readable() | EventBits::line();
  QEXPECT(both.raw == (wire_event::kReadable | wire_event::kLine));
  QEXPECT((both & EventBits::revoked()).empty());
  QEXPECT((both & EventBits::line()) == EventBits::line());

  WatchItem w{};
  w.source = HandleId::self_handle().raw();
  w.key = 7;
  w.mask = 0x11;
  const auto bytes = w.to_bytes();
  auto item = decode_item(BatchWaitSetWatch{HandleId::self_handle()}, bytes);
  QEXPECT(item.has_value() &&
          *item == Item{ItemWatch{HandleId::self_handle(), RegKey{7}, EventBits{0x11}}});
}

QTEST(addr_wake_scope_follows_flag_bit_zero) {
  const u64 va = 0x1000;
  for (u64 flags = 0; flags <= 1; ++flags) {
    const AddrScope scope = (flags == 0) ? AddrScope::Private : AddrScope::Shared;
    auto r_all = decode(syscall::kAddrWake, args(flags | 2, va));
    QEXPECT(r_all.has_value() &&
            *r_all == Request{req::AddrWake{AddrWakeAll{*UserPtr::from_raw(va), scope}}});
    auto r_one = decode(syscall::kAddrWake, args(flags, va));
    QEXPECT(r_one.has_value() &&
            *r_one == Request{req::AddrWake{AddrWakeOne{*UserPtr::from_raw(va), scope, qstd::nullopt}}});
  }
}

QTEST(mbz_and_unknown_syscall_rejected) {
  auto r1 = decode(syscall::kTimeNow, args(1));
  QEXPECT(!r1 && r1.error() == SyscallError{ValidationError::InvalidFlags});
  auto r2 = decode(0x99, args());
  QEXPECT(!r2 && r2.error() == SyscallError{ValidationError::Unsupported});
}

QTEST(batch_alignment_and_bounds_checked) {
  auto r1 = decode(syscall::kCapClose, args(0x1004, 1));
  QEXPECT(!r1 && r1.error() == SyscallError{ValidationError::UnalignedAddress});
  auto r2 = decode(syscall::kCapClose, args(0x1000, 0));
  QEXPECT(!r2 && r2.error() == SyscallError{ValidationError::InvalidRange});
  auto r3 = decode(syscall::kCapClose, args(0x1000, 65));
  QEXPECT(!r3 && r3.error() == SyscallError{ValidationError::InvalidRange});
  auto ok = decode(syscall::kCapClose, args(0x1000, 64));
  QEXPECT(ok.has_value());
}

QTEST_MAIN("quark_abi_tests")

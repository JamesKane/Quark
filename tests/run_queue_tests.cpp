// SPDX-License-Identifier: BSD-2-Clause
#include "qtest.hpp"

import quark.core;

using namespace quark::abi;
using namespace quark::core;

namespace {

struct TestThread {
  bool ready{false};
  Priority level{0};
  Instant arrival{0};
  qstd::Optional<CpuId> pinned{};
  RqLink rq{};
};

struct TestThreadStore {
  static constexpr usize kMaxThreads = 64;
  qstd::Array<TestThread, kMaxThreads> threads{};

  constexpr qstd::Optional<RqLink> rq_link(SlotIdx<ThreadTag> idx) const noexcept {
    if (idx.index() >= kMaxThreads) return qstd::nullopt;
    return threads[idx.index()].rq;
  }

  constexpr RqLink* rq_link_mut(SlotIdx<ThreadTag> idx) noexcept {
    if (idx.index() >= kMaxThreads) return nullptr;
    return &threads[idx.index()].rq;
  }

  constexpr qstd::Optional<RqKey> rq_key(SlotIdx<ThreadTag> idx) const noexcept {
    if (idx.index() >= kMaxThreads || !threads[idx.index()].ready) return qstd::nullopt;
    return RqKey{threads[idx.index()].level, threads[idx.index()].arrival};
  }

  constexpr bool rq_eligible(SlotIdx<ThreadTag> idx, CpuId cpu) const noexcept {
    if (idx.index() >= kMaxThreads || !threads[idx.index()].ready) return false;
    return !threads[idx.index()].pinned || (*threads[idx.index()].pinned == cpu);
  }
};

static_assert(ThreadQueueStore<TestThreadStore>, "TestThreadStore must satisfy ThreadQueueStore");

constexpr int verify_constexpr_rq_bitmap() noexcept {
  ReadyQueues rq = ReadyQueues::empty();
  if (!rq.is_empty() || rq.highest().has_value()) return __LINE__;
  rq.set_bit(0, true);
  if (rq.highest() != qstd::Optional<usize>{0u}) return __LINE__;
  rq.set_bit(63, true);
  if (rq.highest() != qstd::Optional<usize>{63u}) return __LINE__;
  rq.set_bit(64, true);
  if (rq.highest() != qstd::Optional<usize>{64u}) return __LINE__;
  rq.set_bit(97, true);
  if (rq.highest() != qstd::Optional<usize>{97u}) return __LINE__;
  rq.set_bit(255, true);
  if (rq.highest() != qstd::Optional<usize>{255u}) return __LINE__;
  rq.set_bit(255, false);
  if (rq.highest() != qstd::Optional<usize>{97u}) return __LINE__;
  return 0;
}

static_assert(verify_constexpr_rq_bitmap() == 0);

struct XorShift64 {
  u64 state{0x1234'5678'9ABC'DEF0ull};
  u64 next() noexcept {
    u64 x = state;
    x ^= x << 13u;
    x ^= x >> 7u;
    x ^= x << 17u;
    state = x;
    return x;
  }
};

}  // namespace

QTEST(constexpr_rq_bitmap_under_sanitizers) {
  QEXPECT(verify_constexpr_rq_bitmap() == 0);
}

QTEST(run_queue_priority_fifo_and_cpu_pinning) {
  ReadyQueues rq = ReadyQueues::empty();
  TestThreadStore store{};

  const auto t0 = *SlotIdx<ThreadTag>::from_raw(0);
  const auto t1 = *SlotIdx<ThreadTag>::from_raw(1);
  const auto t2 = *SlotIdx<ThreadTag>::from_raw(2);

  store.threads[0] = TestThread{true, Priority{40}, Instant{200}, qstd::nullopt, RqLink::none()};
  store.threads[1] = TestThread{true, Priority{40}, Instant{100}, qstd::nullopt, RqLink::none()};
  store.threads[2] = TestThread{true, Priority{97}, Instant{300}, CpuId{1}, RqLink::none()};

  rq_sync(rq, store, t0);
  rq_sync(rq, store, t1);
  rq_sync(rq, store, t2);
  QREQUIRE(rq_check_invariants(rq, store, 3));

  QEXPECT(rq_best_for(rq, store, CpuId{0}) == qstd::Optional<SlotIdx<ThreadTag>>{t1});
  QEXPECT(rq_best_for(rq, store, CpuId{1}) == qstd::Optional<SlotIdx<ThreadTag>>{t2});

  store.threads[1].ready = false;
  rq_sync(rq, store, t1);
  QREQUIRE(rq_check_invariants(rq, store, 3));
  QEXPECT(rq_best_for(rq, store, CpuId{0}) == qstd::Optional<SlotIdx<ThreadTag>>{t0});
}

QTEST(rq_sync_evicts_stale_entry_and_checker_catches_corruption) {
  ReadyQueues rq = ReadyQueues::empty();
  TestThreadStore store{};

  const auto t0 = *SlotIdx<ThreadTag>::from_raw(0);
  const auto t1 = *SlotIdx<ThreadTag>::from_raw(1);

  // Enqueue t0 at level 50, then mark t0 non-ready WITHOUT calling rq_sync (stale entry)
  store.threads[0] = TestThread{true, Priority{50}, Instant{100}, qstd::nullopt, RqLink::none()};
  rq_sync(rq, store, t0);
  store.threads[0].ready = false;

  // Syncing t1 at level 50 walks past stale t0 and evicts it cleanly
  store.threads[1] = TestThread{true, Priority{50}, Instant{50}, qstd::nullopt, RqLink::none()};
  rq_sync(rq, store, t1);
  QEXPECT(!store.threads[0].rq.level.has_value());
  QEXPECT(rq_check_invariants(rq, store, 2));

  // Deliberately corrupt bitmap -> checker must fail
  rq.set_bit(12, true);
  QEXPECT(!rq_check_invariants(rq, store, 2));
  rq.set_bit(12, false);
  QREQUIRE(rq_check_invariants(rq, store, 2));

  // Deliberately corrupt prev link -> checker must fail
  store.threads[1].rq.links.prev = t0;
  QEXPECT(!rq_check_invariants(rq, store, 2));
  store.threads[1].rq.links.prev = qstd::nullopt;
  QREQUIRE(rq_check_invariants(rq, store, 2));
}

QTEST(run_queue_randomized_stress_preserves_invariants) {
  ReadyQueues rq = ReadyQueues::empty();
  TestThreadStore store{};
  XorShift64 rng{};

  constexpr qstd::Array<u8, 8> kPrios{0, 1, 31, 63, 64, 95, 97, 255};
  for (usize step = 0; step < 500; ++step) {
    const u32 tid = static_cast<u32>(rng.next() % TestThreadStore::kMaxThreads);
    const auto idx = *SlotIdx<ThreadTag>::from_raw(tid);
    const u64 action = rng.next() % 3u;
    if (action == 0) {
      store.threads[tid].ready = false;
      rq_sync(rq, store, idx);
    } else {
      store.threads[tid].ready = true;
      store.threads[tid].level = Priority{kPrios[rng.next() % kPrios.size()]};
      store.threads[tid].arrival = Instant{rng.next() % 100u};
      store.threads[tid].pinned = ((rng.next() & 3u) == 0u)
                                      ? qstd::Optional<CpuId>{CpuId{static_cast<u16>(rng.next() % 4u)}}
                                      : qstd::nullopt;
      rq_sync(rq, store, idx);
    }
    QREQUIRE(rq_check_invariants(rq, store, TestThreadStore::kMaxThreads));

    const CpuId cpu{static_cast<u16>(step % 4u)};
    auto got = rq_best_for(rq, store, cpu);
    qstd::Optional<SlotIdx<ThreadTag>> expected{};
    for (usize i = 0; i < TestThreadStore::kMaxThreads; ++i) {
      const auto cand = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      if (!store.rq_eligible(cand, cpu)) continue;
      if (!expected) {
        expected = cand;
        continue;
      }
      const auto& a = store.threads[cand.index()];
      const auto& b = store.threads[expected->index()];
      if (a.level > b.level ||
          (a.level == b.level &&
           (a.arrival < b.arrival || (a.arrival == b.arrival && cand.index() < expected->index())))) {
        expected = cand;
      }
    }
    QREQUIRE(got == expected);
  }
}

QTEST_MAIN("quark_run_queue_tests")

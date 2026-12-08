// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:run_queue;

import quark.std;
import quark.abi;

export namespace quark::core {

using qstd::u8;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

inline constexpr usize kRqLevels = 256;

struct RqLink {
  qstd::Optional<Priority> level{};
  Links<ThreadTag> links{};

  static constexpr RqLink none() noexcept { return RqLink{}; }
  constexpr bool operator==(const RqLink&) const noexcept = default;
};

struct RqKey {
  Priority level;
  Instant arrival;
  constexpr bool operator==(const RqKey&) const noexcept = default;
};

struct ReadyQueues {
  qstd::Array<qstd::Optional<SlotIdx<ThreadTag>>, kRqLevels> head{};
  qstd::Array<qstd::Optional<SlotIdx<ThreadTag>>, kRqLevels> tail{};
  qstd::Array<u64, 4> nonempty{};

  static constexpr ReadyQueues empty() noexcept { return ReadyQueues{}; }

  constexpr void set_bit(usize level, bool on) noexcept {
    const usize w = level / 64u;
    const usize b = level % 64u;
    if (on) {
      nonempty[w] |= (u64{1} << b);
    } else {
      nonempty[w] &= ~(u64{1} << b);
    }
  }

  constexpr bool is_empty() const noexcept {
    return (nonempty[0] | nonempty[1] | nonempty[2] | nonempty[3]) == 0;
  }

  constexpr qstd::Optional<usize> highest() const noexcept {
    for (usize i = 4; i > 0; --i) {
      const usize w = i - 1u;
      if (nonempty[w] != 0) {
        return w * 64u + 63u - static_cast<usize>(qstd::countl_zero(nonempty[w]));
      }
    }
    return qstd::nullopt;
  }

  constexpr bool bit(usize level) const noexcept {
    return ((nonempty[level / 64u] >> (level % 64u)) & u64{1}) == u64{1};
  }

  constexpr bool operator==(const ReadyQueues&) const noexcept = default;
};

static_assert(qstd::is_trivially_copyable_v<RqLink>);
static_assert(qstd::is_trivially_copyable_v<ReadyQueues>);

// Concept decoupling RunQueue operations from KernelArenas for zero-vtable static dispatch.
// Note: `rq_eligible(idx, cpu)` MUST check both CPU affinity (floating or pinned to `cpu`)
// AND that the thread is actively runnable (not suspended/stopping/blocked), matching Swift.
template <typename S>
concept ThreadQueueStore = requires(S& s, const S& cs, SlotIdx<ThreadTag> idx, CpuId cpu) {
  { cs.rq_link(idx) } -> qstd::SameAs<qstd::Optional<RqLink>>;
  { s.rq_link_mut(idx) } -> qstd::SameAs<RqLink*>;
  { cs.rq_key(idx) } -> qstd::SameAs<qstd::Optional<RqKey>>;
  { cs.rq_eligible(idx, cpu) } -> qstd::SameAs<bool>;
};

template <ThreadQueueStore S>
constexpr void rq_unlink(ReadyQueues& rq, S& store, SlotIdx<ThreadTag> idx) noexcept {
  auto link_opt = store.rq_link(idx);
  if (!link_opt || !link_opt->level) {
    return;
  }
  const usize l = static_cast<usize>(link_opt->level->raw);
  if (link_opt->links.prev) {
    if (auto* pl = store.rq_link_mut(*link_opt->links.prev)) {
      pl->links.next = link_opt->links.next;
    }
  } else {
    rq.head[l] = link_opt->links.next;
  }
  if (link_opt->links.next) {
    if (auto* nl = store.rq_link_mut(*link_opt->links.next)) {
      nl->links.prev = link_opt->links.prev;
    }
  } else {
    rq.tail[l] = link_opt->links.prev;
  }
  if (!rq.head[l]) {
    rq.set_bit(l, false);
  }
  if (auto* self_l = store.rq_link_mut(idx)) {
    *self_l = RqLink::none();
  }
}

/// Inserts or updates `idx` in `rq`, maintaining `(arrival, slot_idx)` FIFO order at its priority level.
template <ThreadQueueStore S>
constexpr void rq_sync(ReadyQueues& rq, S& store, SlotIdx<ThreadTag> idx) noexcept {
  rq_unlink(rq, store, idx);
  auto key = store.rq_key(idx);
  if (!key) {
    return;
  }
  const usize l = static_cast<usize>(key->level.raw);
  const usize my_idx = idx.index();
  auto after = rq.tail[l];
  while (after) {
    const SlotIdx<ThreadTag> p = *after;
    auto prev_opt = store.rq_link(p);
    const auto prev = prev_opt ? prev_opt->links.prev : qstd::nullopt;
    if (auto pk = store.rq_key(p); pk && pk->level == key->level) {
      if (pk->arrival < key->arrival || (pk->arrival == key->arrival && p.index() <= my_idx)) {
        break;
      }
    } else {
      rq_unlink(rq, store, p);
    }
    after = prev;
  }

  qstd::Optional<SlotIdx<ThreadTag>> next{};
  if (after) {
    if (auto al = store.rq_link(*after)) {
      next = al->links.next;
    }
    if (auto* al = store.rq_link_mut(*after)) {
      al->links.next = idx;
    }
  } else {
    next = rq.head[l];
    rq.head[l] = idx;
  }
  if (next) {
    if (auto* nl = store.rq_link_mut(*next)) {
      nl->links.prev = idx;
    }
  } else {
    rq.tail[l] = idx;
  }
  if (auto* self_l = store.rq_link_mut(idx)) {
    *self_l = RqLink{key->level, Links<ThreadTag>{after, next}};
  }
  rq.set_bit(l, true);
}

/// Scans the priority bitmap from highest to lowest and walks each non-empty level's
/// FIFO list to select the first thread eligible to run on `cpu`.
template <ThreadQueueStore S>
constexpr qstd::Optional<SlotIdx<ThreadTag>> rq_best_for(
    const ReadyQueues& rq, const S& store, CpuId cpu) noexcept {
  for (usize i = 4; i > 0; --i) {
    const usize w = i - 1u;
    u64 bits = rq.nonempty[w];
    while (bits != 0) {
      const usize b = 63u - static_cast<usize>(qstd::countl_zero(bits));
      bits &= ~(u64{1} << b);
      const usize level = w * 64u + b;
      auto cur = rq.head[level];
      while (cur) {
        const SlotIdx<ThreadTag> idx = *cur;
        auto link = store.rq_link(idx);
        if (!link) break;
        cur = link->links.next;
        if (store.rq_eligible(idx, cpu)) {
          if (auto k = store.rq_key(idx); k && static_cast<usize>(k->level.raw) == level) {
            return idx;
          }
        }
      }
    }
  }
  return qstd::nullopt;
}

/// Verifies bitmap/head/tail consistency, doubly-linked symmetry, acyclicity, and FIFO ordering.
template <ThreadQueueStore S>
constexpr bool rq_check_invariants(
    const ReadyQueues& rq, const S& store, usize thread_high_water) noexcept {
  usize linked = 0;
  for (usize level = 0; level < kRqLevels; ++level) {
    qstd::Optional<SlotIdx<ThreadTag>> prev{};
    auto cur = rq.head[level];
    if (cur.has_value() != rq.bit(level)) {
      return false;
    }
    qstd::Optional<Instant> last_arrival{};
    usize last_idx = 0;
    usize steps = 0;
    while (cur) {
      ++steps;
      if (steps > thread_high_water) {
        return false;  // cycle
      }
      auto link = store.rq_link(*cur);
      if (!link || !link->level || static_cast<usize>(link->level->raw) != level ||
          link->links.prev != prev) {
        return false;
      }
      if (auto k = store.rq_key(*cur); k && static_cast<usize>(k->level.raw) == level) {
        if (last_arrival) {
          if (*last_arrival > k->arrival ||
              (*last_arrival == k->arrival && last_idx > cur->index())) {
            return false;
          }
        }
        last_arrival = k->arrival;
        last_idx = cur->index();
      }
      ++linked;
      prev = *cur;
      cur = link->links.next;
    }
    if (rq.tail[level] != prev) {
      return false;
    }
  }

  usize counted = 0;
  for (usize i = 0; i < thread_high_water; ++i) {
    auto idx = SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
    if (!idx) continue;
    auto link = store.rq_link(*idx);
    if (!link) continue;
    if (link->level.has_value()) {
      ++counted;
    }
    if (auto k = store.rq_key(*idx)) {
      if (link->level != qstd::Optional<Priority>{k->level}) {
        return false;
      }
    }
  }
  return counted == linked;
}

}  // namespace quark::core

// SPDX-License-Identifier: BSD-2-Clause
// Host-only breadth-first model checker (Swift `QuarkSim/Checker.swift`, `SimMachine.clone`).
module;

#include <deque>
#include <memory>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

export module quark.sim.checker;

export import quark.sim;

export namespace quark::sim {

using namespace quark::abi;
using namespace quark::core;

/// Why `check_all` failed: a kernel invariant, or the hardware disagreeing with the kernel's
/// translations (`hw_disagreement` code).
struct CheckError {
  qstd::Optional<InvariantError> invariant{};
  qstd::Optional<u8> hw{};
};

/// Swift `SimMachine`: a kernel, its own arena backing and its simulated hardware.
struct SimMachine {
  HostKernelBacking backing;
  SimHw hw;
  BootConfig cfg{};
  qstd::Optional<Kernel> k{};
  BootHandles h{};
  // Threads holding a completion not yet delivered, as (slot, generation): Swift's
  // `continuation .completing`. Swift's `lastCompletion[cpu]` (what was just delivered) is not
  // part of its kernel state, so a delivered completion is not part of this machine's either.
  std::set<std::pair<u32, u32>> pending{};

  SimMachine(HostKernelCapacities caps, BootConfig c) : backing(caps), hw(c.granule), cfg(c) {}

  /// A booted machine, or null when boot fails.
  static std::unique_ptr<SimMachine> boot(HostKernelCapacities caps = HostKernelCapacities::standard(),
                                            BootConfig c = {}) {
    auto m = std::make_unique<SimMachine>(caps, c);
    auto r = sim_boot(m->hw, c, m->backing.make_arenas(c.granule));
    if (!r.has_value()) return nullptr;
    m->k = qstd::Optional<Kernel>{qstd::move(r->kernel)};
    m->h = r->handles;
    return m;
  }

  /// Swift `SimMachine.clone`: copied arena slots under a memberwise copy of the kernel, and a
  /// copy of the hardware. The clone shares nothing with this machine.
  std::unique_ptr<SimMachine> clone() const {
    auto m = std::make_unique<SimMachine>(HostKernelBacking::capacities_of(k->arenas()), cfg);
    m->hw = hw;
    m->h = h;
    m->pending = pending;
    m->k = qstd::Optional<Kernel>{k->clone_onto(m->backing.clone_arenas(k->arenas()))};
    return m;
  }

  /// One entry on the boot CPU, then delivery: the completion handed to the thread that now
  /// runs if one was pending for it (Swift `lastCompletion[.boot]` after `entry`), else none.
  qstd::Optional<Completion> enter(Entry ev) {
    // A completion becomes pending when the kernel writes one (a syscall finishing, or a wake
    // such as an interrupt or a reply) and is delivered when its thread next runs. Writes are
    // seen by marking every non-pending thread's completion with a sentinel first.
    auto& threads = const_cast<KernelArenas&>(k->arenas()).threads;
    struct Saved {
      GenId<ThreadTag> id;
      Completion old;
    };
    std::vector<Saved> saved{};
    for (usize i = 0; i < k->arenas().threads.high_water(); ++i) {
      const auto idx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto* t = threads.get_idx_mut(idx);
      auto id = threads.gen_id(idx);
      if (t == nullptr || !id || is_pending(idx.raw())) continue;
      saved.push_back({*id, t->last_completion});
      t->last_completion = kUnwritten;
    }
    (void)sim_entry(*k, hw, CpuId::boot(), ev);
    // A pending completion dies with its thread (Swift keeps it in the thread's continuation).
    std::erase_if(pending, [&](const std::pair<u32, u32>& p) {
      auto id = k->arenas().threads.gen_id(*SlotIdx<ThreadTag>::from_raw(p.first));
      return !id || id->gen.raw() != p.second;
    });
    for (const auto& sv : saved) {
      // A slot freed (and perhaps reused) during the entry holds a different thread now.
      auto t = threads.get_mut(sv.id);
      if (!t) continue;
      if ((*t)->last_completion == kUnwritten) {
        (*t)->last_completion = sv.old;
      } else {
        pending.insert({sv.id.idx.raw(), sv.id.gen.raw()});
      }
    }
    auto cur = k->current_thread(CpuId::boot());
    if (!cur || pending.erase({cur->idx.raw(), cur->gen.raw()}) == 0) return qstd::nullopt;
    return k->last_completion(*cur);
  }
  qstd::Optional<Completion> syscall(u32 num, qstd::Array<u64, 6> args = {0, 0, 0, 0, 0, 0}) {
    if (!k->current_thread(CpuId::boot())) return qstd::nullopt;
    return enter(EntrySyscall{num, args});
  }

  /// Swift `curDomain` / `mapScratchPage`: a kernel frame, zeroed and mapped read-write at `va`
  /// in `dom` outside the kernel's own mappings. Swift leaves the frame allocated with no
  /// owner, which its invariants allow; the C++ frame invariants do not, so the frame is parked
  /// in `FrameDraining` behind a flush epoch the hardware reports `Failed`. Either way it never
  /// returns to the free list, so frame pressure matches Swift.
  SlotIdx<DomainTag> cur_domain() const {
    return k->arenas().threads.get(*k->current_thread(CpuId::boot())).value()->domain.idx;
  }
  void map_scratch_page(SlotIdx<DomainTag> dom, u64 va) {
    auto& ar = const_cast<KernelArenas&>(k->arenas());
    auto f = ar.frames.alloc();
    if (!f) return;
    const PhysFrame phys = ar.frames.phys_of(*f);
    hw.zero(phys);
    (void)hw.map_direct(dom, Va{va}, phys, PageProt::ReadWrite, CoherenceClass::Cached);
    const FlushEpoch parked{kParkedEpochBase + u64{f->raw()}};
    hw.failed_flush_epochs.insert(parked.raw);
    ar.frames.record_pending_flush(*f, parked);
    ar.frames.dec_sharer(*f, [](FlushEpoch) noexcept { return false; });
  }
  static constexpr u64 kParkedEpochBase = u64{1} << 62;
  static constexpr Completion kUnwritten{static_cast<Status>(0xFFFFu), ~u64{0}, ~u64{0}, ~u64{0}};

  bool is_pending(u32 slot) const noexcept {
    for (const auto& p : pending) {
      if (p.first == slot) return true;
    }
    return false;
  }

  /// Model-checker equality: the kernels (a completion counts only while pending) and the
  /// pending sets.
  bool state_equals(const SimMachine& o) const {
    if (pending != o.pending) return false;
    return k->state_equals_with(*o.k, [&](usize i) noexcept {
      const auto* t = k->arenas().threads.get_idx(*SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i)));
      if (t == nullptr) return true;
      return !is_pending(static_cast<u32>(i));
    });
  }

  /// Swift `checkAll`: the kernel invariants, then hardware agreement.
  qstd::Optional<CheckError> check_all() const {
    if (auto inv = k->check_invariants(); !inv.has_value()) return CheckError{inv.error(), qstd::nullopt};
    if (auto bad = hw_disagreement(*k, hw)) return CheckError{qstd::nullopt, *bad};
    return qstd::nullopt;
  }
};

struct BfsConfig {
  usize max_depth{0};
  usize max_states{0};
};

enum class CoverageKind : u8 { Complete, DepthBounded, StateCapped };

struct Coverage {
  CoverageKind kind{CoverageKind::Complete};
  usize unexpanded{0};  // DepthBounded: depth-limited states that still had enabled actions
  constexpr bool operator==(const Coverage&) const noexcept = default;
};

struct BfsReport {
  usize visited_states{0};
  usize transitions_checked{0};
  usize max_depth_reached{0};
  Coverage coverage{};
  bool exhausted() const noexcept { return coverage.kind == CoverageKind::Complete; }
};

template <typename A>
struct Counterexample {
  CheckError error{};
  std::vector<A> trace{};
};

/// Either a report or the first counterexample (Swift `Result<BfsReport, Counterexample<A>>`).
template <typename A>
struct BfsOutcome {
  qstd::Optional<BfsReport> report{};
  qstd::Optional<Counterexample<A>> counterexample{};
};

/// Swift `fingerprint`'s bucket: the kernel state hash mixed with the model state's.
template <typename S>
u64 bfs_bucket(const SimMachine& m, const S& s) {
  return m.k->state_bucket() ^ (s.hash() * 0x9E37'79B9'7F4A'7C15ull);
}

/// Swift `bfsExplore`: breadth-first over `(SimMachine, S)`. `actions(m, s)` lists the enabled
/// actions; `step(m, s, a)` applies one to a clone. Every transition is checked with
/// `check_all`. Swift dedups on a hash alone; here a hash only buckets and states are compared
/// with `Kernel::state_equals` and `S ==`, so a hash collision cannot hide a state.
template <typename A, typename S, typename Actions, typename Step>
BfsOutcome<A> bfs_explore(std::unique_ptr<SimMachine> init_machine, S init_state, Actions&& actions, Step&& step,
                          BfsConfig cfg) {
  if (auto e = init_machine->check_all()) {
    return BfsOutcome<A>{qstd::nullopt, Counterexample<A>{*e, {}}};
  }
  struct Node {
    std::shared_ptr<SimMachine> machine;
    S state;
    std::vector<A> trace;
  };
  struct Seen {
    std::shared_ptr<SimMachine> machine;
    S state;
  };
  std::vector<Seen> seen{};
  std::unordered_multimap<u64, usize> buckets{};
  auto insert = [&](const std::shared_ptr<SimMachine>& m, const S& s) -> bool {
    const u64 key = bfs_bucket(*m, s);
    auto [lo, hi] = buckets.equal_range(key);
    for (auto it = lo; it != hi; ++it) {
      const Seen& o = seen[it->second];
      if (o.state == s && o.machine->state_equals(*m)) return false;
    }
    buckets.emplace(key, seen.size());
    seen.push_back(Seen{m, s});
    return true;
  };

  std::shared_ptr<SimMachine> root{std::move(init_machine)};
  (void)insert(root, init_state);
  std::deque<Node> queue{};
  queue.push_back(Node{root, init_state, {}});

  usize transitions = 0;
  usize max_depth_reached = 0;
  usize unexpanded = 0;
  while (!queue.empty()) {
    Node node = std::move(queue.front());
    queue.pop_front();
    const usize depth = node.trace.size();
    if (depth > max_depth_reached) max_depth_reached = depth;
    const std::vector<A> enabled = actions(*node.machine, node.state);
    if (depth >= cfg.max_depth) {
      if (!enabled.empty()) ++unexpanded;
      continue;
    }
    for (const A& act : enabled) {
      std::shared_ptr<SimMachine> next{node.machine->clone()};
      S next_state = node.state;
      step(*next, next_state, act);
      ++transitions;
      if (auto e = next->check_all()) {
        std::vector<A> bad = node.trace;
        bad.push_back(act);
        return BfsOutcome<A>{qstd::nullopt, Counterexample<A>{*e, std::move(bad)}};
      }
      if (insert(next, next_state)) {
        if (seen.size() >= cfg.max_states) {
          return BfsOutcome<A>{
              BfsReport{seen.size(), transitions, max_depth_reached, Coverage{CoverageKind::StateCapped, 0}},
              qstd::nullopt};
        }
        std::vector<A> trace = node.trace;
        trace.push_back(act);
        queue.push_back(Node{next, std::move(next_state), std::move(trace)});
      }
    }
  }
  const Coverage cov = unexpanded == 0 ? Coverage{CoverageKind::Complete, 0}
                                       : Coverage{CoverageKind::DepthBounded, unexpanded};
  return BfsOutcome<A>{BfsReport{seen.size(), transitions, max_depth_reached, cov}, qstd::nullopt};
}

/// Swift `Rng`: deterministic xorshift64* for reproducible fuzzing.
class Rng {
 public:
  explicit constexpr Rng(u64 seed) noexcept : state_(seed == 0 ? 0x9E37'79B9'7F4A'7C15ull : seed) {}
  constexpr u64 next_u64() noexcept {
    u64 x = state_;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state_ = x;
    return x * 0x2545'F491'4F6C'DD1Dull;
  }
  constexpr usize range(usize upper) noexcept {
    if (upper == 0) return 0;
    return static_cast<usize>(next_u64() % static_cast<u64>(upper));
  }
  constexpr bool operator==(const Rng&) const noexcept = default;

 private:
  u64 state_;
};

}  // namespace quark::sim

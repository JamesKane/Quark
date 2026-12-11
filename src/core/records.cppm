// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:records;

import quark.std;
import quark.abi;
import :arena;
import :cap;
import :frames;
import :range_tree;
import :run_queue;

export namespace quark::core {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

// ---------------------------------------------------------------------------
// Domain Quotas & Records
// ---------------------------------------------------------------------------
template <typename Unit>
struct Bounded {
  Count<Unit> limit{0};
  Count<Unit> used{0};

  constexpr qstd::Optional<Bounded> charge(Count<Unit> n) const noexcept {
    auto next = used.checked_add(n);
    if (!next || next->raw > limit.raw) return qstd::nullopt;
    return Bounded{limit, *next};
  }

  constexpr qstd::Optional<Bounded> refund(Count<Unit> n) const noexcept {
    auto next = used.checked_sub(n);
    if (!next) return qstd::nullopt;
    return Bounded{limit, *next};
  }

  constexpr qstd::Optional<Bounded> shed(Count<Unit> n) const noexcept {
    auto next_used = used.checked_sub(n);
    auto next_limit = limit.checked_sub(n);
    if (!next_used || !next_limit) return qstd::nullopt;
    return Bounded{*next_limit, *next_used};
  }

  constexpr bool operator==(const Bounded&) const noexcept = default;
};

struct QuotaUnlimited {
  constexpr bool operator==(const QuotaUnlimited&) const noexcept = default;
};

template <typename Unit>
struct Quota {
  using Inner = qstd::Variant<QuotaUnlimited, Bounded<Unit>>;
  Inner inner{QuotaUnlimited{}};

  static constexpr Quota unlimited() noexcept { return Quota{QuotaUnlimited{}}; }
  static constexpr Quota bounded(Count<Unit> limit) noexcept {
    return Quota{Bounded<Unit>{limit, Count<Unit>::zero()}};
  }

  constexpr Count<Unit> used() const noexcept {
    if (const auto* b = inner.template get_if<Bounded<Unit>>()) {
      return b->used;
    }
    return Count<Unit>::zero();
  }

  constexpr qstd::Optional<Count<Unit>> limit() const noexcept {
    if (const auto* b = inner.template get_if<Bounded<Unit>>()) {
      return b->limit;
    }
    return qstd::nullopt;
  }

  constexpr bool is_bounded() const noexcept {
    return inner.template holds<Bounded<Unit>>();
  }

  constexpr qstd::Optional<Quota> charge(Count<Unit> n) const noexcept {
    if (inner.template holds<QuotaUnlimited>()) {
      return *this;
    }
    const auto* b = inner.template get_if<Bounded<Unit>>();
    auto next = b->charge(n);
    if (!next) return qstd::nullopt;
    return Quota{*next};
  }

  constexpr qstd::Optional<Quota> refund(Count<Unit> n) const noexcept {
    if (inner.template holds<QuotaUnlimited>()) {
      return *this;
    }
    const auto* b = inner.template get_if<Bounded<Unit>>();
    auto next = b->refund(n);
    if (!next) return qstd::nullopt;
    return Quota{*next};
  }

  constexpr qstd::Optional<Quota> shed(Count<Unit> n) const noexcept {
    if (inner.template holds<QuotaUnlimited>()) {
      return *this;
    }
    const auto* b = inner.template get_if<Bounded<Unit>>();
    auto next = b->shed(n);
    if (!next) return qstd::nullopt;
    return Quota{*next};
  }

  constexpr bool operator==(const Quota&) const noexcept = default;
};

struct DomainBudget {
  Quota<FrameUnit> frames{Quota<FrameUnit>::unlimited()};
  Quota<ObjectUnit> objects{Quota<ObjectUnit>::unlimited()};

  static constexpr DomainBudget unlimited() noexcept { return DomainBudget{}; }
  static constexpr DomainBudget bounded(FrameCount f, ObjectCount o) noexcept {
    return DomainBudget{Quota<FrameUnit>::bounded(f), Quota<ObjectUnit>::bounded(o)};
  }
  constexpr bool operator==(const DomainBudget&) const noexcept = default;
};

enum class DomainPhase : u8 {
  Alive = 0,
  Dying = 1,
  Dead = 2,
};

struct FaultBinding {
  GenId<EndpointTag> endpoint;
  u64 epoch{0};
  constexpr bool operator==(const FaultBinding&) const noexcept = default;
};

/// Swift `ownerLink`: an object's place in its owner domain's list (newest first).
template <typename Tag>
struct OwnerLink {
  qstd::Optional<SlotIdx<Tag>> prev{};
  qstd::Optional<SlotIdx<Tag>> next{};
  constexpr bool operator==(const OwnerLink&) const noexcept = default;
};

/// Swift `DomainRecord.owned`: the heads of the domain's owned-object lists, which teardown
/// walks newest first.
struct OwnedHeads {
  qstd::Optional<SlotIdx<ThreadTag>> threads{};
  qstd::Optional<SlotIdx<SchedTag>> scheds{};
  qstd::Optional<SlotIdx<MemoryTag>> memories{};
  qstd::Optional<SlotIdx<EndpointTag>> endpoints{};
  qstd::Optional<SlotIdx<SignalTag>> signals{};
  qstd::Optional<SlotIdx<WaitSetTag>> waitsets{};
  constexpr bool operator==(const OwnedHeads&) const noexcept = default;
};

/// Swift `TeardownStep`: where a dying domain's bounded teardown resumes.
enum class TeardownStepKind : u8 {
  StopThreads,
  CloseEndpoints,
  DrainCapTable,
  DestroyWaitables,
  ReleaseSched,
  UnmapAddressSpace,
  ReleaseMemory,
  RetireSpace,
  Finalize,
};
struct TeardownStep {
  TeardownStepKind kind{TeardownStepKind::StopThreads};
  qstd::Optional<SlotIdx<CapChunkTag>> chunk{};  // DrainCapTable
  u16 slot{0};                                   // DrainCapTable
  constexpr bool operator==(const TeardownStep&) const noexcept = default;
};

/// Observability counters for one domain (KSTATS `Domain` set). They never take part in equality
/// or clones that matter: two records that differ only here compare equal.
struct DomainStats {
  u32 frames_high_water{0};
  u32 objects_high_water{0};
  u64 faults_delivered{0};   // faults raised by this domain's threads that entered the fault pipeline
  u64 bad_handle_events{0};  // syscalls by this domain that completed with BAD_HANDLE
  constexpr bool operator==(const DomainStats&) const noexcept { return true; }
};

/// Why a domain or thread died (docs/05 §12.1). Numbered as the wire reports it.
enum class DeathCause : u8 {
  None = 0,
  Exited = 1,
  Killed = 2,
  UnhandledFault = 3,
  FaultHandlerDead = 4,
  ParentDied = 5,
  PolicyKill = 6,
  BadHandleKill = 7,
};

/// True for the causes that keep the fatal fault.
constexpr bool death_has_fault(DeathCause c) noexcept {
  return c == DeathCause::UnhandledFault || c == DeathCause::FaultHandlerDead;
}

/// The record of a death. Observability only: like the counters, two records that differ only
/// here compare equal, so the model checker does not tell histories apart by their causes.
struct DeathRecord {
  DeathCause cause{DeathCause::None};
  u64 detail{0};
  FaultInfo fault{};         // the fatal fault, for UnhandledFault / FaultHandlerDead
  u64 fault_thread{0};       // object id of the thread that raised it
  u64 time_ns{0};
  constexpr bool operator==(const DeathRecord&) const noexcept { return true; }
};

/// A reaped object's death, kept in the obituary ring (docs/05 §12.1).
struct ObituaryRecord {
  u64 object_id{0};          // (gen << 32) | idx of the handle's object; 0 marks an empty entry
  bool is_thread{false};
  DeathRecord death{};
  constexpr bool operator==(const ObituaryRecord&) const noexcept { return true; }
};
inline constexpr usize kObituaries = 16;

struct DomainRecord {
  qstd::Optional<SlotIdx<DomainTag>> parent{};
  u32 children{0};
  DomainPolicy policy{DomainPolicy::root()};
  DomainBudget budget{DomainBudget::unlimited()};
  qstd::Optional<SlotIdx<RegionTag>> root_region{};
  CapChunkList cap_table{CapChunkList::empty()};
  qstd::Optional<FaultBinding> fault_binding{};
  u32 live_caps{0};
  u32 live_threads{0};
  DomainPhase phase{DomainPhase::Alive};
  OwnedHeads owned{};
  TeardownStep teardown{};       // meaningful while Dying
  bool dy_on{false};             // on the dying list (Swift `dy` membership)
  OwnerLink<DomainTag> dy_link{};
  DomainStats stats{};           // observability only
  u8 trace_observers{0};         // session slots whose SUBTREE scope covers this domain (§11.4)
  DeathRecord death{};           // set when teardown begins (§12.1)

  constexpr bool operator==(const DomainRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Scheduling Context Record
// ---------------------------------------------------------------------------
struct SchedCeiling {
  FixedPriority max_fixed_priority{*FixedPriority::from_raw(FixedPriority::kMax)};
  bool allow_time_constraint{true};

  static constexpr SchedCeiling root() noexcept { return SchedCeiling{}; }
  constexpr bool operator==(const SchedCeiling&) const noexcept = default;
};

/// A replenishing CPU budget (Swift `Replenishment`): at most `budget` of CPU time per window of
/// `period`. A window opens lazily at the first charge at or after `period_end`.
struct Replenishment {
  Duration budget{};
  Duration period{};
  Duration used{};
  qstd::Optional<Instant> period_end{};
  u64 throttles{0};

  /// Charges `elapsed` ending at `now`, opening a new window if the current one is over.
  constexpr void charge(Instant now, Duration elapsed) noexcept {
    if (!period_end || now >= *period_end) {
      used = Duration::zero();
      period_end = now.saturating_add(period);
    }
    used = used.saturating_add(elapsed);
    if (used.ns > budget.ns) used = budget;
  }
  /// The end of the current window if the budget is spent in it.
  constexpr qstd::Optional<Instant> exhausted_until(Instant now) const noexcept {
    if (!period_end) return qstd::nullopt;
    if (now < *period_end && used.ns >= budget.ns) return *period_end;
    return qstd::nullopt;
  }
  /// Budget left at `now` (a full budget once the window is over).
  constexpr Duration remaining(Instant now) const noexcept {
    if (!period_end || now >= *period_end) return budget;
    return used.ns >= budget.ns ? Duration::zero() : Duration{budget.ns - used.ns};
  }
  constexpr bool operator==(const Replenishment&) const noexcept = default;
};

/// A TimeConstraint (EDF-style) reservation (Swift `Constraint`): `budget` of CPU within
/// `constraint` of each window of `period`. A window opens when work is waiting (or on a charge
/// after the previous window), setting the deadline `constraint` after its start.
struct Constraint {
  Duration budget{};
  Duration constraint{};
  Duration period{};
  Duration used{};
  qstd::Optional<Instant> period_end{};
  qstd::Optional<Instant> pending_deadline{};
  u64 misses{0};

  constexpr bool window_over(Instant now) const noexcept { return !period_end || now >= *period_end; }
  constexpr void start_window(Instant now) noexcept {
    used = Duration::zero();
    period_end = now.saturating_add(period);
    pending_deadline = now.saturating_add(constraint);
  }
  /// Density `budget / constraint` in parts per million, rounded up.
  /// Budget never exceeds constraint, so the result is at most 1 000 000; it is found by binary
  /// search with 128-bit products only (no 128-bit division, which bare metal cannot link).
  constexpr u64 density_ppm() const noexcept {
    using u128 = unsigned __int128;
    const u128 target = static_cast<u128>(budget.ns) * 1'000'000u;
    const u128 c = constraint.ns;
    u64 lo = 0, hi = 1'000'000u;  // largest q with q * c <= target
    if (static_cast<u128>(hi) * c <= target) return hi;
    while (lo + 1u < hi) {
      const u64 mid = lo + (hi - lo) / 2u;
      if (static_cast<u128>(mid) * c <= target) lo = mid; else hi = mid;
    }
    return static_cast<u128>(lo) * c == target ? lo : lo + 1u;
  }
  constexpr bool operator==(const Constraint&) const noexcept = default;
};

/// A workqueue feedback binding (`SCHED_CONFIGURE` op 3). Its counters are reported by
/// `SCHED_INFO(Feedback)`; like the Swift kernel, nothing updates them yet.
struct FeedbackBinding {
  GenId<SignalTag> signal;
  u32 target_concurrency{0};
  u32 runnable{0};
  u32 blocked{0};
  u64 raises{0};
  constexpr bool operator==(const FeedbackBinding&) const noexcept = default;
};

/// TimeConstraint contexts run at this base priority (above every fixed priority).
inline constexpr u8 kTimeConstraintPriority = 97;

struct SchedRecord {
  GenId<DomainTag> owner;
  FixedPriority priority{FixedPriority::default_priority()};
  SchedCeiling ceiling{SchedCeiling::root()};
  /// Empty: unlimited (unless `tc` is set).
  qstd::Optional<Replenishment> replenish{};
  /// Set: the context runs under a TimeConstraint instead of its fixed priority and budget.
  qstd::Optional<Constraint> tc{};
  qstd::Optional<FeedbackBinding> feedback{};
  /// The context this one's CPU time is also charged to (`SCHED_CREATE` charge_parent).
  qstd::Optional<SlotIdx<SchedTag>> charge_parent{};
  /// Live contexts charging this one. A destroyed context with charged children is retired:
  /// its handles are revoked and its quota refunded, but the record stays (still charged by and
  /// throttling its children) until the last of them goes.
  u32 charged_children{0};
  bool retired{false};
  /// Threads throttled on this context (head-inserted list through `BlockThrottled::next`).
  qstd::Optional<SlotIdx<ThreadTag>> throttled_head{};
  u64 runtime_ns{0};

  constexpr bool unlimited() const noexcept { return !replenish && !tc; }

  constexpr Priority base_priority() const noexcept {
    return tc ? Priority{kTimeConstraintPriority} : priority.as_priority();
  }
  /// Charges `elapsed` CPU time ending at `now` to the budget or constraint.
  constexpr void charge(Instant now, Duration elapsed) noexcept {
    if (tc) {
      if (tc->window_over(now)) tc->start_window(now);
      tc->used = tc->used.saturating_add(elapsed);
      if (tc->used.ns > tc->budget.ns) tc->used = tc->budget;
    } else if (replenish) {
      replenish->charge(now, elapsed);
    }
  }
  constexpr qstd::Optional<Instant> exhausted_until(Instant now) const noexcept {
    if (tc) {
      if (!tc->period_end) return qstd::nullopt;
      if (now < *tc->period_end && tc->used.ns >= tc->budget.ns) return *tc->period_end;
      return qstd::nullopt;
    }
    return replenish ? replenish->exhausted_until(now) : qstd::nullopt;
  }
  constexpr qstd::Optional<Duration> remaining(Instant now) const noexcept {
    if (tc) {
      if (tc->window_over(now)) return tc->budget;
      return tc->used.ns >= tc->budget.ns ? Duration::zero() : Duration{tc->budget.ns - tc->used.ns};
    }
    if (replenish) return replenish->remaining(now);
    return qstd::nullopt;
  }
  OwnerLink<SchedTag> owner_link{};  // Swift `ownerLink`
  constexpr bool operator==(const SchedRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Thread Execution & Lifecycle Records
// ---------------------------------------------------------------------------
struct PriorityState {
  Priority base{FixedPriority::default_priority().as_priority()};
  Priority boost{0};

  constexpr Priority effective() const noexcept {
    return (base > boost) ? base : boost;
  }
  constexpr bool operator==(const PriorityState&) const noexcept = default;
};

struct PlacementFloating {
  CpuId home{CpuId::boot()};
  constexpr bool operator==(const PlacementFloating&) const noexcept = default;
};
struct PlacementPinned {
  CpuId cpu{CpuId::boot()};
  constexpr bool operator==(const PlacementPinned&) const noexcept = default;
};
using CpuPlacement = qstd::Variant<PlacementFloating, PlacementPinned>;

struct BlockIpcReply {
  GenId<CallTag> call;
  constexpr bool operator==(const BlockIpcReply&) const noexcept = default;
};
struct BlockIpcReceive {
  GenId<EndpointTag> endpoint;
  bool replied_prior{false};
  constexpr bool operator==(const BlockIpcReceive&) const noexcept = default;
};
struct BlockWaitSet {
  GenId<WaitSetTag> waitset;
  NonZeroU8 max_events{NonZeroU8::const_unchecked(1u)};
  constexpr bool operator==(const BlockWaitSet&) const noexcept = default;
};
struct BlockAddrWait {
  SlotIdx<AddrRecTag> rec;
  constexpr bool operator==(const BlockAddrWait&) const noexcept = default;
};
struct BlockStopped {
  constexpr bool operator==(const BlockStopped&) const noexcept = default;
};
/// Throttled on `charged`, a context in the thread's charge chain whose budget is spent.
struct BlockThrottled {
  SlotIdx<SchedTag> charged;
  qstd::Optional<SlotIdx<ThreadTag>> next{};
  constexpr bool operator==(const BlockThrottled&) const noexcept = default;
};
/// THREAD_SUSPEND of a thread running on another CPU: the caller waits until `target` has
/// stopped, then completes with `token` (Swift `.suspending` / `settleSuspendWaiters`).
struct BlockSuspending {
  GenId<ThreadTag> target;
  HandleId token;
  constexpr bool operator==(const BlockSuspending&) const noexcept = default;
};
using BlockReason = qstd::Variant<BlockIpcReply, BlockIpcReceive, BlockWaitSet, BlockAddrWait,
                                  BlockStopped, BlockThrottled, BlockSuspending>;

struct StopRunning {
  constexpr bool operator==(const StopRunning&) const noexcept = default;
};
struct StopStopping {
  u16 active_tokens{0};
  bool settle{false};
  constexpr bool operator==(const StopStopping&) const noexcept = default;
};
struct StopStopped {
  u16 active_tokens{0};
  constexpr bool operator==(const StopStopped&) const noexcept = default;
};
using StopOverlay = qstd::Variant<StopRunning, StopStopping, StopStopped>;

constexpr u16 stop_count(const StopOverlay& s) noexcept {
  if (const auto* st = s.get_if<StopStopping>()) return st->active_tokens;
  if (const auto* sd = s.get_if<StopStopped>()) return sd->active_tokens;
  return 0u;
}

constexpr bool stop_is_stopped(const StopOverlay& s) noexcept {
  return s.holds<StopStopped>();
}

struct ExecReady {
  Priority queued_level{0};
  constexpr bool operator==(const ExecReady&) const noexcept = default;
};
struct ExecRunning {
  CpuId cpu{CpuId::boot()};
  bool needs_init_frame{true};
  constexpr bool operator==(const ExecRunning&) const noexcept = default;
};
struct ExecBlocked {
  BlockReason reason;
  qstd::Optional<Instant> deadline{};
  constexpr bool operator==(const ExecBlocked&) const noexcept = default;
};
struct ExecInFault {
  GenId<FaultTag> token;
  constexpr bool operator==(const ExecInFault&) const noexcept = default;
};
using ExecState = qstd::Variant<ExecReady, ExecRunning, ExecBlocked, ExecInFault>;

struct ThreadCreated {
  UserPtr entry_pc;
  UserPtr stack_sp;
  u64 arg0{0};
  constexpr bool operator==(const ThreadCreated&) const noexcept = default;
};
struct ThreadActive {
  // Bound SchedContext. Empty = unscheduled: the context was destroyed, so the thread is kept
  // off the run queue (even when ExecReady) until SCHED_BIND gives it a new one.
  qstd::Optional<SlotIdx<SchedTag>> sched;
  ExecState exec;
  Instant arrival{Instant::zero()};
  StopOverlay stop{StopRunning{}};
  constexpr bool operator==(const ThreadActive&) const noexcept = default;
};
struct ThreadDying {
  u8 exit_code{0};
  constexpr bool operator==(const ThreadDying&) const noexcept = default;
};
using ThreadLifecycle = qstd::Variant<ThreadCreated, ThreadActive, ThreadDying>;

struct Completion {
  Status status{Status::Ok};
  u64 r0{0};
  u64 r1{0};
  u64 r2{0};
  constexpr bool operator==(const Completion&) const noexcept = default;
};

/// Observability counters for one thread (THREAD_INFO `TIMES`). Never part of equality.
struct ThreadStats {
  u64 run_ns{0};              // CPU time while running (accounted at each entry)
  u64 last_dispatch_ns{0};    // when it was last given a CPU
  u64 switches_in{0};         // times it was given a CPU
  constexpr bool operator==(const ThreadStats&) const noexcept { return true; }
};

struct ThreadRecord {
  GenId<DomainTag> domain;
  CpuPlacement placement{PlacementFloating{CpuId::boot()}};
  ThreadLifecycle lifecycle;
  PriorityState prio{};
  RqLink rq{RqLink::none()};
  qstd::Optional<FaultBinding> fault_binding{};
  MsgBlock msg_slot{};
  qstd::Optional<UserPtr> out_va{};
  Completion last_completion{};
  // Fault and kernel-fault call slots preallocated at creation (Swift parity): fault delivery
  // reuses them and never allocates, so it cannot fail for lack of arena space. Each holds a
  // placeholder (unnamed) record between faults and is freed when the thread is reaped.
  qstd::Optional<SlotIdx<FaultTag>> fault_slot{};
  qstd::Optional<SlotIdx<CallTag>> fault_call_slot{};

  OwnerLink<ThreadTag> owner_link{};  // Swift `ownerLink`
  // Swift `sw`: on the suspend-waiter list (`KernelStateBase::sw_head_`), so the settle at the
  // end of each entry visits only these threads instead of scanning every thread.
  bool sw_on{false};
  OwnerLink<ThreadTag> sw_link{};
  // Swift `rv` / `rvEp`: on the receiver list of endpoint `rv_ep` (its `receivers_head`),
  // ascending by slot. A member may be stale (no longer receiving there); the walks check it.
  bool rv_on{false};
  OwnerLink<ThreadTag> rv_link{};
  qstd::Optional<SlotIdx<EndpointTag>> rv_ep{};
  ThreadStats stats{};  // observability only
  constexpr bool operator==(const ThreadRecord&) const noexcept = default;
};

struct SuspendRecord {
  GenId<ThreadTag> target;
  GenId<DomainTag> charged;  // generation too: the token can outlive this domain
  SuspendMode mode{SuspendMode::Immediate};
  constexpr bool operator==(const SuspendRecord&) const noexcept = default;
};

enum class FaultStage : u8 {
  Thread = 0,
  Domain = 1,
};

struct FaultRecord {
  GenId<ThreadTag> thread;
  FaultInfo info{};
  FaultStage stage{FaultStage::Thread};
  u64 binding_epoch{0};
  FaultDisposition disposition{FaultTryNext{}};
  constexpr bool operator==(const FaultRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// IPC, Signal, WaitSet & AddrWait Records
// ---------------------------------------------------------------------------
inline constexpr u16 kDefaultEndpointQlimit = 64;

template <typename Tag>
struct Links {
  qstd::Optional<SlotIdx<Tag>> prev{};
  qstd::Optional<SlotIdx<Tag>> next{};
  static constexpr Links empty() noexcept { return Links{}; }
  constexpr bool operator==(const Links&) const noexcept = default;
};

struct EndpointRecord {
  GenId<DomainTag> owner;
  NonZeroU16 qlimit{*NonZeroU16::from_raw(kDefaultEndpointQlimit)};
  u16 queued{0};
  qstd::Optional<SlotIdx<CallTag>> queue_head{};
  qstd::Optional<SlotIdx<CallTag>> queue_tail{};
  qstd::Optional<SlotIdx<CallTag>> serving_head{};
  qstd::Optional<SlotIdx<ThreadTag>> receivers_head{};  // Swift `receiversHead` (rv_insert)
  u32 handle_refs{0};
  OwnerLink<EndpointTag> owner_link{};  // Swift `ownerLink`
  constexpr bool operator==(const EndpointRecord&) const noexcept = default;
};

struct CallCapCopied {
  Capability cap;
  constexpr bool operator==(const CallCapCopied&) const noexcept = default;
};
struct CallCapMoving {
  HandleId handle{HandleId::self_handle()};
  u16 mask{0};
  constexpr bool operator==(const CallCapMoving&) const noexcept = default;
};
using CallCap = qstd::Variant<CallCapCopied, CallCapMoving>;

enum class CallPhaseKind : u8 {
  Queued = 0,
  InProgress = 1,
  Abandoned = 2,
};

struct CallOriginUser {
  constexpr bool operator==(const CallOriginUser&) const noexcept = default;
};
struct CallOriginKernelFault {
  GenId<FaultTag> fault;
  constexpr bool operator==(const CallOriginKernelFault&) const noexcept = default;
};
using CallOrigin = qstd::Variant<CallOriginUser, CallOriginKernelFault>;

struct CallRecord {
  GenId<EndpointTag> endpoint;
  GenId<ThreadTag> caller_thread;
  GenId<DomainTag> caller_domain;
  Badge badge{Badge::none()};
  qstd::Array<qstd::Optional<CallCap>, kMaxMsgCaps> caps{};
  Links<CallTag> on_endpoint{Links<CallTag>::empty()};
  CallOrigin origin{CallOriginUser{}};
  CallPhaseKind phase{CallPhaseKind::Queued};
  qstd::Optional<GenId<DomainTag>> server_domain{};
  qstd::Optional<GenId<ThreadTag>> server_thread{};
  constexpr bool operator==(const CallRecord&) const noexcept = default;
};

struct SignalRecord {
  GenId<DomainTag> owner;
  EventBits bits{EventBits::none()};
  u32 handle_refs{0};
  OwnerLink<SignalTag> owner_link{};  // Swift `ownerLink`
  constexpr bool operator==(const SignalRecord&) const noexcept = default;
};

struct WaitSetRecord {
  GenId<DomainTag> owner;
  qstd::Optional<SlotIdx<RegTag>> regs_head{};
  qstd::Optional<SlotIdx<RegTag>> ready_head{};
  qstd::Optional<SlotIdx<RegTag>> ready_tail{};
  u32 registrations{0};
  u32 handle_refs{0};
  OwnerLink<WaitSetTag> owner_link{};  // Swift `ownerLink`
  constexpr bool operator==(const WaitSetRecord&) const noexcept = default;
};

struct WaitSourceSignal {
  GenId<SignalTag> id;
  constexpr bool operator==(const WaitSourceSignal&) const noexcept = default;
};
struct WaitSourceEndpoint {
  GenId<EndpointTag> id;
  constexpr bool operator==(const WaitSourceEndpoint&) const noexcept = default;
};
struct WaitSourceDomain {
  GenId<DomainTag> id;
  constexpr bool operator==(const WaitSourceDomain&) const noexcept = default;
};
struct WaitSourceLease {
  GenId<LeaseTag> id;
  constexpr bool operator==(const WaitSourceLease&) const noexcept = default;
};
struct WaitSourceLine {
  GenId<LineTag> id;
  constexpr bool operator==(const WaitSourceLine&) const noexcept = default;
};
struct WaitSourceStream {
  GenId<StreamTag> id;
  constexpr bool operator==(const WaitSourceStream&) const noexcept = default;
};
struct WaitSourceTrace {
  GenId<TraceTag> id;
  constexpr bool operator==(const WaitSourceTrace&) const noexcept = default;
};
using WaitSource = qstd::Variant<
    WaitSourceSignal, WaitSourceEndpoint, WaitSourceDomain,
    WaitSourceLease, WaitSourceLine, WaitSourceStream, WaitSourceTrace>;

constexpr Kind wait_source_kind(const WaitSource& s) noexcept {
  if (s.holds<WaitSourceSignal>()) return Kind::Signal;
  if (s.holds<WaitSourceEndpoint>()) return Kind::Endpoint;
  if (s.holds<WaitSourceDomain>()) return Kind::Domain;
  if (s.holds<WaitSourceLease>()) return Kind::Lease;
  if (s.holds<WaitSourceLine>()) return Kind::Line;
  if (s.holds<WaitSourceTrace>()) return Kind::Trace;
  return Kind::Stream;
}

struct ReadyLink {
  EventBits bits{EventBits::none()};
  bool source_dead{false};
  u32 detail{0};  // death cause of a domain source (§12.3)
  Instant since{Instant::zero()};
  qstd::Optional<SlotIdx<RegTag>> next{};
  constexpr bool operator==(const ReadyLink&) const noexcept = default;
};

struct RegRecord {
  SlotIdx<WaitSetTag> waitset;
  WaitSource source;
  RegKey key{0};
  EventBits mask{EventBits::none()};
  qstd::Optional<SlotIdx<RegTag>> next_reg{};
  qstd::Optional<ReadyLink> ready{};
  constexpr bool operator==(const RegRecord&) const noexcept = default;
};

struct AddrKeyPrivate {
  SlotIdx<DomainTag> domain;
  Va va;
  constexpr bool operator==(const AddrKeyPrivate&) const noexcept = default;
};
struct AddrKeyShared {
  SlotIdx<MemoryTag> memory;
  u64 byte_offset{0};
  constexpr bool operator==(const AddrKeyShared&) const noexcept = default;
};
using AddrKey = qstd::Variant<AddrKeyPrivate, AddrKeyShared>;

struct AddrRec {
  AddrKey key;
  qstd::Optional<GenId<ThreadTag>> owner_thread{};
  u32 waiter_count{0};
  constexpr bool operator==(const AddrRec&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Memory, PageChunk, Region, and Mapping Records
// ---------------------------------------------------------------------------
inline constexpr usize kPageChunkEntries = 16;
inline constexpr u8 kMaxRegionDepth = 8;

struct PageEntry {
  qstd::Optional<SlotIdx<FrameTag>> frame{};
  bool cow{false};
  constexpr bool operator==(const PageEntry&) const noexcept = default;
};

struct PageChunkRecord {
  qstd::Optional<SlotIdx<PageChunkTag>> next{};
  qstd::Array<PageEntry, kPageChunkEntries> entries{};
  constexpr bool operator==(const PageChunkRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// K-bounded step machines (Swift `StepOps.swift`): library API, no syscall starts one.
// ---------------------------------------------------------------------------
inline constexpr u32 kWorkK = 4;  // Swift `workK`

/// Swift `TouchedSpaces`: at most four address spaces between TLB flushes.
struct TouchedSpaces {
  qstd::Array<qstd::Optional<SlotIdx<DomainTag>>, 4> doms{};
  constexpr bool empty() const noexcept {
    for (const auto& d : doms) {
      if (d) return false;
    }
    return true;
  }
  /// The set with `dom` added, or none when it is full.
  constexpr qstd::Optional<TouchedSpaces> inserting(SlotIdx<DomainTag> dom) const noexcept {
    for (const auto& d : doms) {
      if (d == dom) return *this;
    }
    TouchedSpaces out = *this;
    for (auto& d : out.doms) {
      if (!d) {
        d = dom;
        return out;
      }
    }
    return qstd::nullopt;
  }
  constexpr bool operator==(const TouchedSpaces&) const noexcept = default;
};

// A mapping cursor is the next mapping-arena index to examine for the memory (Swift walks the
// memory's mapping list); none once every mapping has been seen.
struct CloneShare {
  MemPage page{0};
  qstd::Optional<u32> cursor{};
  TouchedSpaces touched{};
  constexpr bool operator==(const CloneShare&) const noexcept = default;
};
struct CloneFlush {
  TouchedSpaces touched{};
  qstd::Optional<u64> epoch{};
  bool then_copy{false};  // else resume sharing at `then_page` / `then_cursor`
  MemPage then_page{0};
  qstd::Optional<u32> then_cursor{};
  constexpr bool operator==(const CloneFlush&) const noexcept = default;
};
struct CloneCopy {
  MemPage page{0};
  constexpr bool operator==(const CloneCopy&) const noexcept = default;
};
using ClonePhase = qstd::Variant<CloneShare, CloneFlush, CloneCopy>;

struct BreakUnmap {
  qstd::Optional<u32> cursor{};
  TouchedSpaces touched{};
  constexpr bool operator==(const BreakUnmap&) const noexcept = default;
};
struct BreakFlush {
  TouchedSpaces touched{};
  qstd::Optional<u64> epoch{};
  bool then_copy{false};  // else resume unmapping at `then_cursor`
  qstd::Optional<u32> then_cursor{};
  constexpr bool operator==(const BreakFlush&) const noexcept = default;
};
struct BreakCopy {
  constexpr bool operator==(const BreakCopy&) const noexcept = default;
};
using BreakPhase = qstd::Variant<BreakUnmap, BreakFlush, BreakCopy>;

struct MemOpClone {
  SlotIdx<MemoryTag> dst;
  ClonePhase phase;
  constexpr bool operator==(const MemOpClone&) const noexcept = default;
};
struct MemOpBreak {
  MemPage page{0};
  BreakPhase phase;
  constexpr bool operator==(const MemOpBreak&) const noexcept = default;
};
using MemOp = qstd::Variant<MemOpClone, MemOpBreak>;

struct RegionInstall {
  SlotIdx<MapRecTag> mapping;
  u32 next_page{0};
  constexpr bool operator==(const RegionInstall&) const noexcept = default;
};
struct RegionRollBack {
  SlotIdx<MapRecTag> mapping;
  u32 next_page{0};
  Status status{Status::Ok};
  constexpr bool operator==(const RegionRollBack&) const noexcept = default;
};
using RegionOpKind = qstd::Variant<RegionInstall, RegionRollBack>;

struct RegionOp {
  GenId<ThreadTag> initiator;
  RegionOpKind kind;
  constexpr bool operator==(const RegionOp&) const noexcept = default;
};

/// Swift `StepResult`: the machine yielded (budget spent), waits on hardware, or finished.
enum class StepKind : u8 { Yield, PendingHw, Done };
template <typename T, typename R>
struct StepResult {
  StepKind kind{StepKind::Done};
  qstd::Optional<T> state{};
  qstd::Optional<R> result{};
};

struct MemoryRecord {
  SlotIdx<DomainTag> owner;
  NonZeroU32 page_count;
  PageProt max_prot{PageProt::ReadWrite};
  CoherenceClass coherence{CoherenceClass::Cached};
  qstd::Optional<SlotIdx<PageChunkTag>> pages_head{};
  u32 handle_refs{0};
  u32 map_refs{0};
  u32 dma_loans{0};
  qstd::Optional<MemOp> op{};  // a step machine running on this memory (Swift lifecycle `op`)
  bool building{false};        // Swift `.building`: a clone op is filling it
  OwnerLink<MemoryTag> owner_link{};  // Swift `ownerLink`
  constexpr bool operator==(const MemoryRecord&) const noexcept = default;
};

struct RegionRecord {
  GenId<DomainTag> owner;
  qstd::Optional<SlotIdx<RegionTag>> parent{};
  VaRange range;
  ProtSet ceiling{ProtSet::all()};
  qstd::Optional<RangeEntry> entries{};
  RangeLink link{RangeLink::empty()};
  u8 depth{0};
  qstd::Optional<RegionOp> op{};  // Swift phase `.editing(op)`; none is `.live`
  constexpr bool operator==(const RegionRecord&) const noexcept = default;
};

struct MapBackingMemory {
  SlotIdx<MemoryTag> memory;
  MemPage page_offset{0};
  constexpr bool operator==(const MapBackingMemory&) const noexcept = default;
};

struct MapBackingWindow {
  SlotIdx<WindowTag> window;
  u64 byte_offset{0};
  DeviceAccess max_access{DeviceAccess::ReadOnly};
  constexpr bool operator==(const MapBackingWindow&) const noexcept = default;
};

using MappingBacking = qstd::Variant<MapBackingMemory, MapBackingWindow>;

struct MappingRecord {
  SlotIdx<RegionTag> region;
  VaRange va_range;
  RangeLink link{RangeLink::empty()};
  MappingBacking backing;
  PageProt prot{PageProt::None};
  ProtSet max_ceiling{ProtSet::empty()};
  bool debug_patched{false};  // a single page privately patched by DEBUG_POKE (docs/05 §8.2)
  constexpr bool operator==(const MappingRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Hardware Capability Records (Lease, Window, Line, Stream, Loan, Trap, Part)
// ---------------------------------------------------------------------------
// Swift `LeasePhase`, numbered as LEASE_QUERY(lifecycle) reports it.
enum class LeaseState : u8 {
  Minted = 1,     // LEASE_MINT made it; only a manager handle exists until LEASE_GRANT
  Held = 2,       // in use: the only phase that can mint
  Quiescing = 3,  // grace period after LEASE_END
  Severing = 4,   // the ordered fail-closed sever machine (`SeverStep`) is running
  Clear = 5,      // hardware released; waits for LEASE_DONE from a manager unless `ack` is Auto
  Ended = 6,
};

// Swift `SeverStep`: the sever machine's position; cursors are arena indices.
enum class SeverStep : u8 {
  RevokeTraps,
  BlockStreams,
  RevokeParts,
  UnmapWindows,
  FlushTlb,
  MaskAndDrainLines,
  FunctionOff,
  DrainStreams,
  HardwareStalled,
};
enum class StallPoint : u8 { None, TlbFlush, LineDrain, StreamDrain };
// Swift `EndAck`: who finishes a Clear lease (a manager's LEASE_DONE, or the kernel at once).
enum class EndAck : u8 { Manager, Auto };

struct RidRange {
  u16 lo{0};
  u16 hi{0};
  constexpr bool contains(u16 v) const noexcept { return v >= lo && v <= hi; }
  constexpr bool contains_range(RidRange o) const noexcept { return o.lo >= lo && o.hi <= hi; }
  constexpr bool operator==(const RidRange&) const noexcept = default;
};

struct BusRange {
  u8 lo{0};
  u8 hi{0};
  constexpr bool contains_range(BusRange o) const noexcept { return o.lo >= lo && o.hi <= hi; }
  constexpr bool operator==(const BusRange&) const noexcept = default;
};

struct PortRange {
  u16 lo{0};
  u16 hi{0};
  constexpr bool contains(u16 v) const noexcept { return v >= lo && v <= hi; }
  constexpr bool contains_range(PortRange o) const noexcept { return o.lo >= lo && o.hi <= hi; }
  constexpr bool operator==(const PortRange&) const noexcept = default;
};

struct WireRange {
  u16 lo{0};
  u16 hi{0};
  constexpr bool contains(u16 v) const noexcept { return v >= lo && v <= hi; }
  constexpr bool contains_range(WireRange o) const noexcept { return o.lo >= lo && o.hi <= hi; }
  constexpr bool operator==(const WireRange&) const noexcept = default;
};

/// MMIO ranges one lease can hold: 4 from `LEASE_MINT`, the rest from `LEASE_ADD_RANGE`.
inline constexpr usize kLeaseMmioRanges = 8;

/// Platform (non-PCI) SMMU stream IDs, a namespace of their own beside RIDs. SMMUs are numbered
/// from 1 by the platform; `kAnySmmu` (the boot lease) covers all of them.
inline constexpr u8 kAnySmmu = 0xFF;
struct SidRange {
  u8 smmu{0};
  u16 lo{0};
  u16 hi{0};
  constexpr bool covers(u8 n, u16 sid) const noexcept {
    return (smmu == kAnySmmu || smmu == n) && sid >= lo && sid <= hi;
  }
  constexpr bool contains_range(SidRange o) const noexcept {
    return (smmu == kAnySmmu || smmu == o.smmu) && o.lo >= lo && o.hi <= hi;
  }
  constexpr bool overlaps(SidRange o) const noexcept {
    return (smmu == kAnySmmu || o.smmu == kAnySmmu || smmu == o.smmu) && lo <= o.hi && o.lo <= hi;
  }
  constexpr bool operator==(const SidRange&) const noexcept = default;
};

struct LeaseRecord {
  qstd::Optional<SlotIdx<LeaseTag>> parent{};
  GenId<DomainTag> owner;
  LeaseState state{LeaseState::Held};
  qstd::Optional<Instant> grace_deadline{};
  qstd::Array<qstd::Optional<PhysRange>, kLeaseMmioRanges> mmio_ranges{};
  /// C++ deviation: bit i set means windows on `mmio_ranges[i]` can only be mapped read-only.
  u8 mmio_ro{0};
  qstd::Optional<RidRange> rid_range{};
  qstd::Optional<SidRange> sid_range{};
  qstd::Optional<BusRange> bus_range{};
  qstd::Array<qstd::Optional<PortRange>, 2> port_ranges{};
  qstd::Optional<WireRange> wire_range{};
  u16 msi_budget{0};
  u16 msi_used{0};
  u32 object_quota{0};
  u32 objects_used{0};
  u32 children{0};
  u32 holder_handles{0};
  u32 manager_handles{0};
  /// Rights a handle move dropped, awaiting the lease reaction at the end of this entry.
  LeaseRights rights_lost{};
  u32 total_handles{0};
  LeaseRights grantable{};  // ceiling on the use rights LEASE_GRANT may confer
  EndAck ack{EndAck::Manager};
  SeverStep step{SeverStep::RevokeTraps};
  u32 sever_cursor{0};
  StallPoint stall_at{StallPoint::None};
  qstd::Optional<u64> pending_flush{};  // latest TLB flush epoch from unmapping its windows
  // Swift `origin: .claimedPart`: a lease made by PART_CLAIM. Its parent is not charged for it,
  // so nothing is refunded when it ends (C++ deviation: Swift refunds anyway).
  qstd::Optional<GenId<PartTag>> claimed_part{};
  constexpr bool operator==(const LeaseRecord&) const noexcept = default;
};

struct WindowRecord {
  SlotIdx<LeaseTag> lease;
  GenId<DomainTag> owner;
  PhysRange range;
  u32 map_refs{0};
  u32 handle_refs{0};
  constexpr bool operator==(const WindowRecord&) const noexcept = default;
};

enum class LineKind : u8 {
  Msi = 0,
  Wire = 1,
};

struct LineRecord {
  SlotIdx<LeaseTag> lease;
  GenId<DomainTag> owner;
  LineKind kind{LineKind::Msi};
  Rid rid{0};
  u16 index{0};
  TriggerMode trigger{TriggerMode::Edge};
  CpuId target_cpu{CpuId::boot()};
  MsiMessage msi_msg{PhysAddr{0}, 0};
  bool pending{false};
  bool again{false};  // re-asserted while pending (Swift `.pending(again: true)`)
  bool masked{false};
  u32 handle_refs{0};
  constexpr bool operator==(const LineRecord&) const noexcept = default;
};

struct PendingReleaseSync {
  IoSyncToken token;
  u64 unmap_epoch{0};
  constexpr bool operator==(const PendingReleaseSync&) const noexcept = default;
};

struct StreamRecord {
  SlotIdx<LeaseTag> lease;
  GenId<DomainTag> owner;
  Rid rid{0};  // the stream ID when `smmu` != 0
  u8 smmu{0};  // 0 = a PCI requester ID, else the platform SMMU
  SlotIdx<DeviceCtxTag> device_ctx;
  bool quarantined{false};
  bool revoked{false};
  u64 fault_count{0};  // saturating (Swift u64)
  u32 last_fault_reason{0};
  u64 last_fault_iova{0};
  bool last_fault_write{false};
  u32 dma_loans{0};
  u32 handle_refs{0};
  u64 unmap_epoch{0};
  qstd::Optional<PendingReleaseSync> pending_release_sync{};
  bool severing{false};                       // blocked by its lease's sever; handles revoked
  qstd::Optional<IoSyncToken> sever_sync{};   // the io_block token the sever waits on
  constexpr bool operator==(const StreamRecord&) const noexcept = default;
};

// Swift `LoanState`, plus the C++-only `Draining` (a loan whose stream was revoked, or an attach
// rolled back, finished by the per-entry sweep once its invalidation completes).
//   Active        mapped; `pending_sync` empty, `sync_failed` false
//   Detaching     DMA_DETACH started; the handle stays live and the caller polls `pending_sync`
//   Quarantining  closed without a detach; pinned until HW_OP(ReleaseQuarantine) sees `pending_sync` done
//   Quarantined   an invalidation failed (`sync_failed`); released only after a fresh flush succeeds
//   Draining      `pending_sync` drained in the background
enum class LoanState : u8 { Active, Detaching, Quarantining, Quarantined, Draining };

struct LoanRecord {
  GenId<StreamTag> stream;
  SlotIdx<MemoryTag> memory;
  GenId<DomainTag> owner;
  MemPage mem_page{0};
  IoPage iova_page{0};
  NonZeroU32 pages{*NonZeroU32::from_raw(1)};
  DeviceAccess access{DeviceAccess::ReadOnly};
  qstd::Optional<IoSyncToken> pending_sync{};
  bool sync_failed{false};
  LoanState state{LoanState::Active};
  constexpr bool operator==(const LoanRecord&) const noexcept = default;
};

enum class TrapKind : u8 {
  Config = 0,
  Port = 1,
};

struct TrapRecord {
  SlotIdx<LeaseTag> lease;
  GenId<DomainTag> owner;
  TrapKind kind{TrapKind::Config};
  u16 range_lo{0};
  u16 range_hi{0};
  u32 handle_refs{0};
  constexpr bool operator==(const TrapRecord&) const noexcept = default;
};

/// Swift `PartState`: offered until claimed; a claimed part names its child lease until that
/// lease is freed, then it is spent. A part lives until its lease's sever releases it.
enum class PartState : u8 { Offered, Claimed, Spent };

struct PartRecord {
  SlotIdx<LeaseTag> lease;
  Rid rid{0};
  u8 bars{0};
  u16 msi_lines{0};
  PartState state{PartState::Offered};
  qstd::Optional<SlotIdx<LeaseTag>> child{};  // while Claimed
  u64 seq{0};  // mint order: PART_REVOKE takes the most recent match (Swift's list head)
  constexpr bool operator==(const PartRecord&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// BootConfig, BootHandles, InvariantError
// ---------------------------------------------------------------------------
struct BootConfig {
  Granule granule{Granule::K4};
  u16 cpus{1};
  u64 user_va_limit{kUserVaLimit};
  VaRange user{*VaRange::create(Va{0x0001'0000'0000ull}, 0x0000'8000'0000ull)};
  UserPtr init_pc{*UserPtr::from_raw(0x0001'0001'0000ull)};
  UserPtr init_sp{*UserPtr::from_raw(0x0001'0002'1000ull)};
  /// TimeConstraint admission: summed density (budget / constraint, ppm) of all TimeConstraint
  /// contexts may not exceed this times `cpus` (Swift `tcDensityPpm`).
  u32 tc_density_ppm{700'000};
  /// Capability-table chunks (16 slots each) one domain may hold, so it cannot drain the shared
  /// pool. The default imposes no limit, as in Swift; the bare-metal kernels set one (deviation).
  u16 cap_chunks_per_domain{0xFFFFu};
  /// Optional K4 root PCI MMIO0/MMIO1 windows & wire IRQ range overrides (defaults preserve Swift tests).
  qstd::Optional<PhysRange> pci_mmio0{};
  qstd::Optional<PhysRange> pci_mmio1{};
  qstd::Optional<WireRange> pci_wire_range{};
  /// Optional K8 board hardware lease MMIO windows (e.g. early UART in mmio0, read-only FDT in mmio1).
  qstd::Optional<PhysRange> board_mmio0{};
  qstd::Optional<PhysRange> board_mmio1{};
  /// `board_mmio1` holds data user space must not modify (the boot FDT copy).
  bool board_mmio1_read_only{false};
  /// Optional K8 read-only root image (bootfs) VA and byte length published in BootInfo.
  u64 root_image_va{0};
  u64 root_image_len{0};
  constexpr bool operator==(const BootConfig&) const noexcept = default;
};

struct BootHandles {
  HandleId self_domain{HandleId::self_handle()};
  HandleId root_region{HandleId::self_handle()};
  HandleId root_sched{HandleId::self_handle()};
  HandleId init_thread{HandleId::self_handle()};
  HandleId root_lease{HandleId::self_handle()};  // boot lease manage handle (copy|manage|watch)
  HandleId lease_hold{HandleId::self_handle()};  // boot lease hold handle (all but manage)
  UserPtr boot_info_va{*UserPtr::from_raw(0x0001'0000'0000ull)};
  GenId<ThreadTag> root_thread{
      *SlotIdx<ThreadTag>::from_raw(0), Gen<ThreadTag>::initial()};
  constexpr bool operator==(const BootHandles&) const noexcept = default;
};

enum class InvariantError : u8 {
  FrameTableMalformed = 1,
  RunQueueMalformed = 2,
  RegionTreeMalformed = 3,
  WxViolation = 4,
  QuotaMismatch = 5,
  CpuStateMismatch = 6,
  MemoryMapRefsMismatch = 7,
  LiveThreadsMismatch = 8,
  EndpointQueueMalformed = 9,
  WaitSetMalformed = 10,
  HandleRefsMismatch = 11,
  OwnedWaitMismatch = 12,
  StopCountMismatch = 13,
  StoppedThreadRunning = 14,
  LiveThreadInDeadDomain = 15,
  OrphanedIpcCaller = 16,
  ReclaimableDeadDomain = 17,
  LeaseMalformed = 18,
  DmaLoanMismatch = 19,
  LeaseOverlap = 20,
  FrameLoanMismatch = 21,
  SchedMalformed = 22,
  CpuNotKicked = 23,
  SchedulingInversion = 24,
  StoppingWithoutKick = 25,
  BudgetViolation = 26,
  LiveAboveHighWater = 27,
  DanglingBlockReason = 28,
  TraceObserversMismatch = 29,
  TraceMalformed = 30,
  DeathMismatch = 31,
  PatchMalformed = 32,
};

constexpr const char* invariant_error_name(InvariantError e) noexcept {
  switch (e) {
    case InvariantError::FrameTableMalformed: return "FrameTableMalformed";
    case InvariantError::RunQueueMalformed: return "RunQueueMalformed";
    case InvariantError::RegionTreeMalformed: return "RegionTreeMalformed";
    case InvariantError::WxViolation: return "WxViolation";
    case InvariantError::QuotaMismatch: return "QuotaMismatch";
    case InvariantError::CpuStateMismatch: return "CpuStateMismatch";
    case InvariantError::MemoryMapRefsMismatch: return "MemoryMapRefsMismatch";
    case InvariantError::LiveThreadsMismatch: return "LiveThreadsMismatch";
    case InvariantError::EndpointQueueMalformed: return "EndpointQueueMalformed";
    case InvariantError::WaitSetMalformed: return "WaitSetMalformed";
    case InvariantError::HandleRefsMismatch: return "HandleRefsMismatch";
    case InvariantError::OwnedWaitMismatch: return "OwnedWaitMismatch";
    case InvariantError::StopCountMismatch: return "StopCountMismatch";
    case InvariantError::StoppedThreadRunning: return "StoppedThreadRunning";
    case InvariantError::LiveThreadInDeadDomain: return "LiveThreadInDeadDomain";
    case InvariantError::OrphanedIpcCaller: return "OrphanedIpcCaller";
    case InvariantError::ReclaimableDeadDomain: return "ReclaimableDeadDomain";
    case InvariantError::LeaseMalformed: return "LeaseMalformed";
    case InvariantError::DmaLoanMismatch: return "DmaLoanMismatch";
    case InvariantError::LeaseOverlap: return "LeaseOverlap";
    case InvariantError::FrameLoanMismatch: return "FrameLoanMismatch";
    case InvariantError::SchedMalformed: return "SchedMalformed";
    case InvariantError::CpuNotKicked: return "CpuNotKicked";
    case InvariantError::SchedulingInversion: return "SchedulingInversion";
    case InvariantError::StoppingWithoutKick: return "StoppingWithoutKick";
    case InvariantError::BudgetViolation: return "BudgetViolation";
    case InvariantError::LiveAboveHighWater: return "LiveAboveHighWater";
    case InvariantError::DanglingBlockReason: return "DanglingBlockReason";
    case InvariantError::TraceObserversMismatch: return "TraceObserversMismatch";
    case InvariantError::TraceMalformed: return "TraceMalformed";
    case InvariantError::DeathMismatch: return "DeathMismatch";
    case InvariantError::PatchMalformed: return "PatchMalformed";
  }
  return "Unknown";
}

// ---------------------------------------------------------------------------
// KernelArenas (move-only bundle of boot-sized arenas)
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Tracing (docs/05 §11): one ring entry (the wire `quark_trace_record_t`) and one session.
// ---------------------------------------------------------------------------
struct TraceEntry {
  u64 timestamp_ns{0};
  u32 seq{0};
  u16 event{0};
  u16 cpu{0};
  u64 subject{0};
  u64 arg0{0};
  u64 arg1{0};
  u64 arg2{0};
  constexpr bool operator==(const TraceEntry&) const noexcept = default;
};
static_assert(sizeof(TraceEntry) == kTraceRecordSize);

/// A trace session. Its ring is the `slot`-th slice of `KernelArenas::trace_ring`.
struct TraceRecord {
  TraceScope scope{TraceScope::Subtree};
  GenId<DomainTag> scope_domain;     // SUBTREE root; the root domain for GLOBAL
  GenId<DomainTag> opener;           // the domain that opened it (counts against its session limit)
  u16 class_mask{0};
  bool started{false};
  bool overwrite{false};             // flight-recorder mode (§11.2 SET_MODE 1)
  u32 watermark{1};                  // buffered records at which READABLE is raised
  u32 head{0};                       // ring index of the oldest record
  u32 count{0};                      // buffered records
  u32 next_seq{0};                   // sequence number of the next event offered
  u64 dropped{0};                    // records lost since the last read
  bool overflow_raised{false};       // TRACE_OVERFLOW already raised since the last read
  bool readable_raised{false};       // READABLE already raised since the count last fell below
  u32 handle_refs{0};
  constexpr bool operator==(const TraceRecord&) const noexcept = default;
};

struct KernelArenas {
  Arena<DomainRecord, DomainTag> domains{};
  Arena<ThreadRecord, ThreadTag> threads{};
  Arena<SchedRecord, SchedTag> scheds{};
  Arena<MemoryRecord, MemoryTag> memories{};
  Arena<PageChunkRecord, PageChunkTag> page_chunks{};
  Arena<RegionRecord, RegionTag> regions{};
  Arena<MappingRecord, MapRecTag> mappings{};
  Arena<CapChunkRecord, CapChunkTag> cap_chunks{};
  Arena<CapDirRecord, CapDirTag> cap_dirs{};
  Arena<EndpointRecord, EndpointTag> endpoints{};
  Arena<CallRecord, CallTag> calls{};
  Arena<SignalRecord, SignalTag> signals{};
  Arena<WaitSetRecord, WaitSetTag> waitsets{};
  Arena<RegRecord, RegTag> regs{};
  Arena<AddrRec, AddrRecTag> addr_recs{};
  Arena<SuspendRecord, SuspendTag> suspends{};
  Arena<FaultRecord, FaultTag> faults{};
  Arena<LeaseRecord, LeaseTag> leases{};
  Arena<WindowRecord, WindowTag> windows{};
  Arena<LineRecord, LineTag> lines{};
  Arena<StreamRecord, StreamTag> streams{};
  Arena<LoanRecord, LoanTag> loans{};
  Arena<TrapRecord, TrapTag> traps{};
  Arena<PartRecord, PartTag> parts{};
  Arena<TraceRecord, TraceTag> traces{};
  // Backing for every session's ring: `traces.capacity()` slices of `size() / capacity()` entries.
  qstd::Span<TraceEntry> trace_ring{};
  /// The obituary ring (§12.1): the oldest entry is overwritten. Observability only.
  qstd::Array<ObituaryRecord, kObituaries> obituaries{};
  u64 obituary_count{0};
  FrameTable frames{};

  KernelArenas() noexcept = default;
  KernelArenas(const KernelArenas&) = delete("KernelArenas is move-only");
  KernelArenas& operator=(const KernelArenas&) = delete("KernelArenas is move-only");
  KernelArenas(KernelArenas&&) noexcept = default;
  KernelArenas& operator=(KernelArenas&&) noexcept = default;
};

static_assert(qstd::is_trivially_copyable_v<DomainRecord>);
static_assert(qstd::is_trivially_copyable_v<SchedRecord>);
static_assert(qstd::is_trivially_copyable_v<ThreadRecord>);
static_assert(qstd::is_trivially_copyable_v<MemoryRecord>);
static_assert(qstd::is_trivially_copyable_v<RegionRecord>);
static_assert(qstd::is_trivially_copyable_v<MappingRecord>);
static_assert(qstd::is_trivially_copyable_v<EndpointRecord>);
static_assert(qstd::is_trivially_copyable_v<CallRecord>);
static_assert(qstd::is_trivially_copyable_v<SignalRecord>);
static_assert(qstd::is_trivially_copyable_v<WaitSetRecord>);
static_assert(qstd::is_trivially_copyable_v<RegRecord>);
static_assert(qstd::is_trivially_copyable_v<AddrRec>);
static_assert(qstd::is_trivially_copyable_v<SuspendRecord>);
static_assert(qstd::is_trivially_copyable_v<FaultRecord>);

}  // namespace quark::core

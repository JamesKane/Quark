// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel_state;

import quark.std;
import quark.abi;
import :arena;
import :hw;
import :cap;
import :frames;
import :range_tree;
import :run_queue;
import :records;

export namespace quark::core {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

inline constexpr usize kMaxCpus = 8;

/// Per-CPU observability counters (KSTATS `Cpu` set, docs/05 §9). Monotonic, never reset, written
/// only by the entry running on that CPU, and never part of state equality or a clone.
struct CpuStats {
  u64 syscalls{0};
  u64 faults{0};
  u64 timer_irqs{0};
  u64 line_irqs{0};
  u64 context_switches{0};  // a thread newly given the CPU (not a resume of the same thread)
  u64 entries{0};
  u64 ipis_sent{0};         // `hw.notify` calls made while this CPU was in the kernel
  u64 ipis_received{0};     // `EntryCrossCpu` entries
  u64 tlb_flushes{0};       // `hw.flush` calls the core made
  u64 flush_failures{0};    // not counted yet: always 0
  u64 step_yields{0};       // not counted yet: always 0 (the K-step machines are library API)
  u64 idle_ns{0};
  u64 busy_ns{0};
  u64 deadline_misses{0};
  u64 last_ran{0};  // object id of the thread last given this CPU (SCHED.SWITCH `from`)
};

// ---------------------------------------------------------------------------
// Zero-overhead concept adapters over KernelArenas
// ---------------------------------------------------------------------------
struct KernelRangeStore {
  KernelArenas* arenas;
  Granule gran;

  constexpr Granule granule() const noexcept { return gran; }

  constexpr qstd::Optional<VaRange> region_range(SlotIdx<RegionTag> reg) const noexcept {
    const auto* r = arenas->regions.get_idx(reg);
    return r ? qstd::Optional<VaRange>{r->range} : qstd::nullopt;
  }

  constexpr qstd::Optional<RangeEntry> region_root(SlotIdx<RegionTag> reg) const noexcept {
    const auto* r = arenas->regions.get_idx(reg);
    return r ? r->entries : qstd::nullopt;
  }

  constexpr void set_region_root(SlotIdx<RegionTag> reg, qstd::Optional<RangeEntry> root) noexcept {
    if (auto* r = arenas->regions.get_idx_mut(reg)) {
      r->entries = root;
    }
  }

  constexpr qstd::Optional<VaRange> entry_range(RangeEntry e) const noexcept {
    if (const auto* reg = e.get_if<RangeEntryRegion>()) {
      const auto* r = arenas->regions.get_idx(reg->id);
      return r ? qstd::Optional<VaRange>{r->range} : qstd::nullopt;
    }
    if (const auto* map = e.get_if<RangeEntryMapping>()) {
      const auto* m = arenas->mappings.get_idx(map->id);
      return m ? qstd::Optional<VaRange>{m->va_range} : qstd::nullopt;
    }
    return qstd::nullopt;
  }

  constexpr RangeLink entry_link(RangeEntry e) const noexcept {
    if (const auto* reg = e.get_if<RangeEntryRegion>()) {
      const auto* r = arenas->regions.get_idx(reg->id);
      return r ? r->link : RangeLink::empty();
    }
    if (const auto* map = e.get_if<RangeEntryMapping>()) {
      const auto* m = arenas->mappings.get_idx(map->id);
      return m ? m->link : RangeLink::empty();
    }
    return RangeLink::empty();
  }

  constexpr RangeLink* entry_link_mut(RangeEntry e) noexcept {
    if (const auto* reg = e.get_if<RangeEntryRegion>()) {
      auto* r = arenas->regions.get_idx_mut(reg->id);
      return r ? &r->link : nullptr;
    }
    if (const auto* map = e.get_if<RangeEntryMapping>()) {
      auto* m = arenas->mappings.get_idx_mut(map->id);
      return m ? &m->link : nullptr;
    }
    return nullptr;
  }
};

static_assert(RangeStore<KernelRangeStore>);

struct KernelThreadStore {
  KernelArenas* arenas;

  constexpr qstd::Optional<RqLink> rq_link(SlotIdx<ThreadTag> idx) const noexcept {
    const auto* t = arenas->threads.get_idx(idx);
    return t ? qstd::Optional<RqLink>{t->rq} : qstd::nullopt;
  }

  constexpr RqLink* rq_link_mut(SlotIdx<ThreadTag> idx) noexcept {
    auto* t = arenas->threads.get_idx_mut(idx);
    return t ? &t->rq : nullptr;
  }

  constexpr qstd::Optional<RqKey> rq_key(SlotIdx<ThreadTag> idx) const noexcept {
    const auto* t = arenas->threads.get_idx(idx);
    if (t == nullptr) return qstd::nullopt;
    const auto* act = t->lifecycle.get_if<ThreadActive>();
    if (act == nullptr || !act->sched) return qstd::nullopt;  // unscheduled: parked
    const auto* rdy = act->exec.get_if<ExecReady>();
    if (rdy == nullptr) return qstd::nullopt;
    return RqKey{rdy->queued_level, act->arrival};
  }

  constexpr bool rq_eligible(SlotIdx<ThreadTag> idx, CpuId cpu) const noexcept {
    const auto* t = arenas->threads.get_idx(idx);
    if (t == nullptr) return false;
    const auto* act = t->lifecycle.get_if<ThreadActive>();
    if (act == nullptr || !act->exec.holds<ExecReady>() || stop_is_stopped(act->stop)) return false;
    if (const auto* pin = t->placement.get_if<PlacementPinned>()) {
      return pin->cpu == cpu;
    }
    return true;
  }
};

static_assert(ThreadQueueStore<KernelThreadStore>);



// ---------------------------------------------------------------------------
// KernelStateBase — Core state, capability resolvers, quotas, timer & scheduler
// ---------------------------------------------------------------------------
class KernelStateBase {
 public:
  KernelStateBase(const KernelStateBase&) = delete("Kernel owns live arenas and cannot be copied");
  KernelStateBase& operator=(const KernelStateBase&) = delete("Kernel owns live arenas and cannot be copied");
  KernelStateBase(KernelStateBase&&) noexcept = default;
  KernelStateBase& operator=(KernelStateBase&&) noexcept = default;

  constexpr qstd::Optional<Completion> last_completion(GenId<ThreadTag> tid) const noexcept {
    auto t = arenas_.threads.get(tid);
    if (!t) return qstd::nullopt;
    return (*t)->last_completion;
  }

  constexpr qstd::Optional<GenId<ThreadTag>> current_thread(CpuId cpu) const noexcept {
    if (cpu.index() >= kMaxCpus) return qstd::nullopt;
    return current_[cpu.index()];
  }

  constexpr const KernelArenas& arenas() const noexcept { return arenas_; }
  constexpr const BootConfig& config() const noexcept { return config_; }

  /// Swift `Kernel ==` (model checker dedup): every arena slot and the scheduler state; the
  /// clock (`now`, `run_since`) and per-entry scratch are not part of the state.
  template <typename IgnoreCompletion>
  bool state_equals_impl(const KernelStateBase& o, IgnoreCompletion ignore_completion) const noexcept {
    auto eq = [](const auto& x, const auto& y) noexcept {
      const auto a = x.slots();
      const auto b = y.slots();
      if (a.size() != b.size()) return false;
      for (usize i = 0; i < a.size(); ++i) {
        if (!(a[i] == b[i])) return false;
      }
      return true;
    };
    const auto fa = arenas_.frames.frames();
    const auto fb = o.arenas_.frames.frames();
    if (fa.size() != fb.size()) return false;
    for (usize i = 0; i < fa.size(); ++i) {
      if (!(fa[i] == fb[i])) return false;
    }
    const auto& a = arenas_;
    const auto& b = o.arenas_;
    auto threads_eq = [&]() noexcept {
      const auto x = a.threads.slots();
      const auto y = b.threads.slots();
      if (x.size() != y.size()) return false;
      for (usize i = 0; i < x.size(); ++i) {
        auto l = x[i];
        auto r = y[i];
        // Swift keeps a completion only until it is delivered (`continuation .completing`);
        // C++ keeps the last one on the thread, so the caller says which are not state.
        if (l.item && r.item && ignore_completion(i)) {
          l.item->last_completion = Completion{};
          r.item->last_completion = Completion{};
        }
        if (!(l == r)) return false;
      }
      return true;
    };
    return eq(a.domains, b.domains) && threads_eq() && eq(a.scheds, b.scheds) &&
           eq(a.memories, b.memories) && eq(a.page_chunks, b.page_chunks) && eq(a.regions, b.regions) &&
           eq(a.mappings, b.mappings) && eq(a.cap_chunks, b.cap_chunks) && eq(a.cap_dirs, b.cap_dirs) &&
           eq(a.endpoints, b.endpoints) && eq(a.calls, b.calls) && eq(a.signals, b.signals) &&
           eq(a.waitsets, b.waitsets) && eq(a.regs, b.regs) && eq(a.addr_recs, b.addr_recs) &&
           eq(a.suspends, b.suspends) && eq(a.faults, b.faults) && eq(a.leases, b.leases) &&
           eq(a.windows, b.windows) && eq(a.lines, b.lines) && eq(a.streams, b.streams) &&
           eq(a.loans, b.loans) && eq(a.traps, b.traps) && eq(a.parts, b.parts) &&
           eq(a.traces, b.traces) && trace_rings_equal(a, b) &&
           trace_started_ == o.trace_started_ && trace_global_ == o.trace_global_ &&
           config_ == o.config_ && rq_ == o.rq_ && current_ == o.current_ && root_domain_ == o.root_domain_ &&
           halted_ == o.halted_ && spent_check_ == o.spent_check_ && kick_ == o.kick_ &&
           dying_domains_ == o.dying_domains_ && unreachable_check_ == o.unreachable_check_ &&
           part_seq_ == o.part_seq_ && dy_head_ == o.dy_head_ && sw_head_ == o.sw_head_ && draining_loans_ == o.draining_loans_ && failed_loans_ == o.failed_loans_ &&
           failed_loan_cursor_ == o.failed_loan_cursor_;
  }

  /// A cheap hash consistent with `state_equals`, used only to bucket states.
  u64 state_bucket() const noexcept {
    u64 h = 0xcbf2'9ce4'8422'2325ull;
    auto mix = [&](u64 v) noexcept { h = (h ^ v) * 0x100'0000'01b3ull; };
    const auto& a = arenas_;
    mix(a.threads.live_count()); mix(a.memories.live_count()); mix(a.page_chunks.live_count());
    mix(a.mappings.live_count()); mix(a.calls.live_count()); mix(a.suspends.live_count());
    mix(a.faults.live_count()); mix(a.regs.live_count()); mix(a.endpoints.live_count());
    mix(a.signals.live_count()); mix(a.frames.free_count()); mix(a.frames.draining_count());
    for (const auto& c : current_) mix(c ? (u64{c->idx.raw()} << 32 | c->gen.raw()) + 1u : 0u);
    for (const auto& m : a.memories.slots()) {
      if (m.item) mix(u64{m.item->op.has_value()} + u64{m.item->map_refs} * 3u);
    }
    return h;
  }


 protected:
  explicit KernelStateBase(BootConfig cfg, KernelArenas&& arenas) noexcept
      : config_(cfg), arenas_(qstd::move(arenas)) {}

  /// Copies every member but the arenas (a clone's arenas are copied over its own backing).
  void copy_scalars_from(const KernelStateBase& o) noexcept {
    rq_ = o.rq_;
    current_ = o.current_;
    root_domain_ = o.root_domain_;
    now_ = o.now_;
    run_since_ = o.run_since_;
    halted_ = o.halted_;
    spent_check_ = o.spent_check_;
    kick_ = o.kick_;
    dying_domains_ = o.dying_domains_;
    policy_kill_ = o.policy_kill_;
    policy_kill_byte_ = o.policy_kill_byte_;
    bad_handle_seen_ = o.bad_handle_seen_;
    unreachable_check_ = o.unreachable_check_;
    part_seq_ = o.part_seq_;
    dy_head_ = o.dy_head_;
    sw_head_ = o.sw_head_;
    trace_started_ = o.trace_started_;
    trace_global_ = o.trace_global_;
    draining_loans_ = o.draining_loans_;
    failed_loans_ = o.failed_loans_;
    failed_loan_cursor_ = o.failed_loan_cursor_;
  }

  // -------------------------------------------------------------------------
  // Capability & Quota helpers
  // -------------------------------------------------------------------------
  // -------------------------------------------------------------------------
  // Owned-object lists (Swift `linkOwned*` / `unlinkOwned*`): newest first.
  // -------------------------------------------------------------------------
  template <typename T, typename Tag>
  void link_owned(Arena<T, Tag>& arena, qstd::Optional<SlotIdx<Tag>> OwnedHeads::*head, SlotIdx<DomainTag> dom,
                  SlotIdx<Tag> idx) noexcept {
    auto* d = arenas_.domains.get_idx_mut(dom);
    if (d == nullptr) return;
    const auto old = d->owned.*head;
    if (auto* r = arena.get_idx_mut(idx)) r->owner_link = OwnerLink<Tag>{qstd::nullopt, old};
    if (old) {
      if (auto* h = arena.get_idx_mut(*old)) h->owner_link.prev = idx;
    }
    d->owned.*head = idx;
  }
  template <typename T, typename Tag>
  void unlink_owned(Arena<T, Tag>& arena, qstd::Optional<SlotIdx<Tag>> OwnedHeads::*head, SlotIdx<DomainTag> dom,
                    SlotIdx<Tag> idx) noexcept {
    auto* r = arena.get_idx_mut(idx);
    if (r == nullptr) return;
    const OwnerLink<Tag> links = r->owner_link;
    if (links.prev) {
      if (auto* p = arena.get_idx_mut(*links.prev)) p->owner_link.next = links.next;
    } else if (auto* d = arenas_.domains.get_idx_mut(dom); d && d->owned.*head == idx) {
      d->owned.*head = links.next;
    }
    if (links.next) {
      if (auto* n = arena.get_idx_mut(*links.next)) n->owner_link.prev = links.prev;
    }
    r->owner_link = OwnerLink<Tag>{};
  }

  // Swift `dyPush` / `dyUnlink`: the dying-domain list, newest first.
  void dy_push(SlotIdx<DomainTag> idx) noexcept {
    auto* d = arenas_.domains.get_idx_mut(idx);
    if (d == nullptr || d->dy_on) return;
    d->dy_on = true;
    d->dy_link = OwnerLink<DomainTag>{qstd::nullopt, dy_head_};
    if (dy_head_) {
      if (auto* h = arenas_.domains.get_idx_mut(*dy_head_)) h->dy_link.prev = idx;
    }
    dy_head_ = idx;
  }
  void dy_unlink(SlotIdx<DomainTag> idx) noexcept {
    auto* d = arenas_.domains.get_idx_mut(idx);
    if (d == nullptr || !d->dy_on) return;
    const OwnerLink<DomainTag> l = d->dy_link;
    if (l.prev) {
      if (auto* p = arenas_.domains.get_idx_mut(*l.prev)) p->dy_link.next = l.next;
    } else {
      dy_head_ = l.next;
    }
    if (l.next) {
      if (auto* n = arenas_.domains.get_idx_mut(*l.next)) n->dy_link.prev = l.prev;
    }
    d->dy_on = false;
    d->dy_link = OwnerLink<DomainTag>{};
  }

  // Swift `swPush` / `swUnlink`: threads blocked on BlockSuspending, newest first. Pushed where
  // a thread starts waiting; settle_suspend_waiters unlinks those that no longer wait, and a
  // thread is unlinked before its record is released.
  void sw_push(SlotIdx<ThreadTag> idx) noexcept {
    auto* t = arenas_.threads.get_idx_mut(idx);
    if (t == nullptr || t->sw_on) return;
    t->sw_on = true;
    t->sw_link = OwnerLink<ThreadTag>{qstd::nullopt, sw_head_};
    if (sw_head_) {
      if (auto* h = arenas_.threads.get_idx_mut(*sw_head_)) h->sw_link.prev = idx;
    }
    sw_head_ = idx;
  }
  void sw_unlink(SlotIdx<ThreadTag> idx) noexcept {
    auto* t = arenas_.threads.get_idx_mut(idx);
    if (t == nullptr || !t->sw_on) return;
    const OwnerLink<ThreadTag> l = t->sw_link;
    if (l.prev) {
      if (auto* p = arenas_.threads.get_idx_mut(*l.prev)) p->sw_link.next = l.next;
    } else {
      sw_head_ = l.next;
    }
    if (l.next) {
      if (auto* n = arenas_.threads.get_idx_mut(*l.next)) n->sw_link.prev = l.prev;
    }
    t->sw_on = false;
    t->sw_link = OwnerLink<ThreadTag>{};
  }

  // Swift `rvInsert` / `rvUnlink`: per endpoint, the threads that blocked in IPC_RECV on it,
  // ascending by slot, so the first member still receiving is the thread a scan of every
  // thread would find. Stale members stay until a walk or the thread's next receive drops them.
  void rv_unlink(SlotIdx<ThreadTag> idx) noexcept {
    auto* t = arenas_.threads.get_idx_mut(idx);
    if (t == nullptr || !t->rv_on || !t->rv_ep) return;
    const OwnerLink<ThreadTag> l = t->rv_link;
    const SlotIdx<EndpointTag> ep = *t->rv_ep;
    if (l.prev) {
      if (auto* p = arenas_.threads.get_idx_mut(*l.prev)) p->rv_link.next = l.next;
    } else if (auto* e = arenas_.endpoints.get_idx_mut(ep)) {
      e->receivers_head = l.next;
    }
    if (l.next) {
      if (auto* n = arenas_.threads.get_idx_mut(*l.next)) n->rv_link.prev = l.prev;
    }
    t->rv_on = false;
    t->rv_link = OwnerLink<ThreadTag>{};
    t->rv_ep.reset();
  }
  void rv_insert(SlotIdx<ThreadTag> idx, SlotIdx<EndpointTag> ep) noexcept {
    rv_unlink(idx);
    qstd::Optional<SlotIdx<ThreadTag>> prev{};
    const auto* e = arenas_.endpoints.get_idx(ep);
    qstd::Optional<SlotIdx<ThreadTag>> cur = e ? e->receivers_head : qstd::nullopt;
    while (cur && cur->raw() < idx.raw()) {
      prev = cur;
      cur = rv_next(*cur);
    }
    if (auto* t = arenas_.threads.get_idx_mut(idx)) {
      t->rv_on = true;
      t->rv_link = OwnerLink<ThreadTag>{prev, cur};
      t->rv_ep = ep;
    }
    if (prev) {
      if (auto* p = arenas_.threads.get_idx_mut(*prev)) p->rv_link.next = idx;
    } else if (auto* em = arenas_.endpoints.get_idx_mut(ep)) {
      em->receivers_head = idx;
    }
    if (cur) {
      if (auto* c = arenas_.threads.get_idx_mut(*cur)) c->rv_link.prev = idx;
    }
  }
  qstd::Optional<SlotIdx<ThreadTag>> rv_next(SlotIdx<ThreadTag> idx) const noexcept {
    const auto* t = arenas_.threads.get_idx(idx);
    return t ? t->rv_link.next : qstd::nullopt;
  }

  // -------------------------------------------------------------------------
  // Tracing (docs/05 §11)
  // -------------------------------------------------------------------------
  static constexpr u16 trace_class_bit(u16 event) noexcept { return static_cast<u16>(1u << (event >> 8u)); }

  /// Entries in one session's ring (every session's ring is the same size).
  usize trace_ring_len() const noexcept {
    const usize n = arenas_.traces.capacity();
    return n == 0 ? 0 : arenas_.trace_ring.size() / n;
  }
  qstd::Span<TraceEntry> trace_ring_of(u32 slot) noexcept {
    const usize len = trace_ring_len();
    return qstd::Span<TraceEntry>(arenas_.trace_ring.data() + static_cast<usize>(slot) * len, len);
  }
  qstd::Span<const TraceEntry> trace_ring_of(u32 slot) const noexcept {
    const usize len = trace_ring_len();
    return qstd::Span<const TraceEntry>(arenas_.trace_ring.data() + static_cast<usize>(slot) * len, len);
  }

  /// Ring contents take part in state equality, because `TRACE_READ` can see them. Only the live
  /// part of each session's ring counts: the rest is stale storage.
  static bool trace_rings_equal(const KernelArenas& a, const KernelArenas& b) noexcept {
    if (a.trace_ring.size() != b.trace_ring.size() || a.traces.capacity() != b.traces.capacity()) return false;
    const usize n = a.traces.capacity();
    if (n == 0) return true;
    const usize len = a.trace_ring.size() / n;
    for (usize s = 0; s < n; ++s) {
      const auto* ra = a.traces.get_idx(*SlotIdx<TraceTag>::from_raw(static_cast<u32>(s)));
      const auto* rb = b.traces.get_idx(*SlotIdx<TraceTag>::from_raw(static_cast<u32>(s)));
      if (ra == nullptr || rb == nullptr) continue;  // the arena equality covers a missing session
      for (u32 k = 0; k < ra->count && k < rb->count; ++k) {
        const usize ia = s * len + (static_cast<usize>(ra->head) + k) % len;
        const usize ib = s * len + (static_cast<usize>(rb->head) + k) % len;
        if (!(a.trace_ring[ia] == b.trace_ring[ib])) return false;
      }
    }
    return true;
  }

  /// Whether `dom` is `root` or one of its descendants.
  bool domain_in_subtree(SlotIdx<DomainTag> dom, SlotIdx<DomainTag> root) const noexcept {
    auto cur = qstd::Optional<SlotIdx<DomainTag>>{dom};
    for (usize depth = 0; cur && depth <= arenas_.domains.capacity(); ++depth) {
      if (*cur == root) return true;
      const auto* d = arenas_.domains.get_idx(*cur);
      cur = d ? d->parent : qstd::nullopt;
    }
    return false;
  }

  /// Sets or clears session `slot`'s bit on every domain in `root`'s subtree (one pass over the
  /// `domains` arena).
  void trace_mark_subtree(u32 slot, SlotIdx<DomainTag> root, bool on) noexcept {
    const u8 bit = static_cast<u8>(1u << slot);
    for (usize i = 0; i < arenas_.domains.high_water(); ++i) {
      const auto idx = *SlotIdx<DomainTag>::from_raw(static_cast<u32>(i));
      auto* d = arenas_.domains.get_idx_mut(idx);
      if (d == nullptr || !domain_in_subtree(idx, root)) continue;
      d->trace_observers = on ? static_cast<u8>(d->trace_observers | bit)
                              : static_cast<u8>(d->trace_observers & ~bit);
    }
  }

  /// Stops session `slot`, clears its observer bits and returns its slot. The ring is only reused.
  void trace_destroy(SlotIdx<TraceTag> slot) noexcept {
    const u8 bit = static_cast<u8>(1u << slot.raw());
    if (const auto* t = arenas_.traces.get_idx(slot)) {
      if (t->scope == TraceScope::Subtree) trace_mark_subtree(slot.raw(), t->scope_domain.idx, false);
    }
    trace_started_ = static_cast<u8>(trace_started_ & ~bit);
    trace_global_ = static_cast<u8>(trace_global_ & ~bit);
    trace_readable_pending_ = static_cast<u8>(trace_readable_pending_ & ~bit);
    trace_overflow_pending_ = static_cast<u8>(trace_overflow_pending_ & ~bit);
    arenas_.traces.release(slot);
  }

  /// Records one event for every started session that observes it. The fast path with no session
  /// recording is one branch. `dom` is the subject's domain (none for kernel-only events: only
  /// GLOBAL sessions see those). A SUBTREE session sees `arg0..arg2` zeroed for a domain whose
  /// `policy.debug` is not `Allow`.
  void trace_emit(u16 event, qstd::Optional<SlotIdx<DomainTag>> dom, u64 subject,
                  u64 a0 = 0, u64 a1 = 0, u64 a2 = 0) noexcept {
    if (trace_started_ == 0) return;
    u8 observers = trace_global_;
    bool redact = false;
    if (dom) {
      if (const auto* d = arenas_.domains.get_idx(*dom)) {
        observers |= d->trace_observers;
        redact = d->policy.debug != PolicyRule::Allow;
      }
    }
    observers &= trace_started_;
    const u16 cbit = trace_class_bit(event);
    for (u32 slot = 0; slot < 8 && observers != 0; ++slot) {
      const u8 bit = static_cast<u8>(1u << slot);
      if ((observers & bit) == 0) continue;
      observers = static_cast<u8>(observers & ~bit);
      auto* tr = arenas_.traces.get_idx_mut(*SlotIdx<TraceTag>::from_raw(slot));
      if (tr == nullptr || (tr->class_mask & cbit) == 0) continue;
      const bool zero = redact && tr->scope == TraceScope::Subtree;
      auto ring = trace_ring_of(slot);
      const u32 cap = static_cast<u32>(ring.size());
      if (cap == 0) continue;
      const TraceEntry e{now_.ns, tr->next_seq, event, stats_cpu_.raw, subject,
                         zero ? 0u : a0, zero ? 0u : a1, zero ? 0u : a2};
      ++tr->next_seq;  // every offered event takes a number, so a reader sees a gap where it lost some
      if (tr->count == cap) {
        ++tr->dropped;
        if (!tr->overflow_raised) {
          tr->overflow_raised = true;
          trace_overflow_pending_ = static_cast<u8>(trace_overflow_pending_ | bit);
        }
        if (!tr->overwrite) continue;  // drop-newest: keep the lossless prefix
        ring[tr->head] = e;            // overwrite-oldest: flight recorder
        tr->head = (tr->head + 1u) % cap;
      } else {
        ring[(tr->head + tr->count) % cap] = e;
        ++tr->count;
      }
      if (tr->count >= tr->watermark && !tr->readable_raised) {
        tr->readable_raised = true;
        trace_readable_pending_ = static_cast<u8>(trace_readable_pending_ | bit);
      }
    }
  }

  /// `trace_emit` for an event whose subject is thread `tid` (its domain decides who observes it).
  void trace_emit_thread(u16 event, GenId<ThreadTag> tid, u64 a0 = 0, u64 a1 = 0, u64 a2 = 0) noexcept {
    if (trace_started_ == 0) return;
    qstd::Optional<SlotIdx<DomainTag>> d{};
    if (const auto* t = arenas_.threads.get_idx(tid.idx)) d = t->domain.idx;
    trace_emit(event, d, tid.object_id(), a0, a1, a2);
  }

  /// `trace_emit` for the thread running on the entering CPU (kernel-only when it is idle).
  void trace_emit_current(u16 event, u64 a0 = 0, u64 a1 = 0, u64 a2 = 0) noexcept {
    if (trace_started_ == 0) return;
    if (const auto cur = current_[stats_cpu_.index()]) {
      trace_emit_thread(event, *cur, a0, a1, a2);
    } else {
      trace_emit(event, qstd::nullopt, 0, a0, a1, a2);
    }
  }

  /// Moves a lease to `to`, recording LEASE.PHASE (lease, from, to).
  void lease_set_state(SlotIdx<LeaseTag> idx, LeaseRecord& l, LeaseState to) noexcept {
    const LeaseState from = l.state;
    l.state = to;
    if (trace_started_ == 0 || from == to) return;
    const auto gid = arenas_.leases.gen_id(idx);
    // A lease can outlive its owner, whose slot may then hold another domain: only a live owner
    // decides who observes the event.
    trace_emit(trace_event::kLeasePhase,
               arenas_.domains.names(l.owner) ? qstd::Optional<SlotIdx<DomainTag>>{l.owner.idx} : qstd::nullopt,
               gid ? gid->object_id() : 0u,
               gid ? gid->object_id() : 0u, static_cast<u64>(from), static_cast<u64>(to));
  }

  /// Allocation-failure counters by KSTATS arena id 0..24 (24 has none), then the frame table (26
  /// in ALLOC.FAIL; 25 is the trace arena).
  static constexpr u32 kAllocFailIds = 27;
  void alloc_fail_counts(qstd::Array<u64, kAllocFailIds>& out) const noexcept {
    const auto& a = arenas_;
    out = {a.domains.alloc_failures(), a.threads.alloc_failures(), a.scheds.alloc_failures(),
           a.memories.alloc_failures(), a.page_chunks.alloc_failures(), a.regions.alloc_failures(),
           a.mappings.alloc_failures(), a.cap_chunks.alloc_failures(), a.cap_dirs.alloc_failures(),
           a.endpoints.alloc_failures(), a.calls.alloc_failures(), a.signals.alloc_failures(),
           a.waitsets.alloc_failures(), a.regs.alloc_failures(), a.addr_recs.alloc_failures(),
           a.suspends.alloc_failures(), a.faults.alloc_failures(), a.leases.alloc_failures(),
           a.windows.alloc_failures(), a.lines.alloc_failures(), a.streams.alloc_failures(),
           a.loans.alloc_failures(), a.traps.alloc_failures(), a.parts.alloc_failures(), 0u,
           a.traces.alloc_failures(), a.frames.alloc_failures()};
  }

  void inc_cap_handle_ref(const Capability& cap) noexcept {
    if (const auto* mc = cap.get_if<MemoryCap>()) {
      if (auto* m = arenas_.memories.named_mut(mc->id)) ++m->handle_refs;
    } else if (const auto* ec = cap.get_if<EndpointCap>()) {
      if (auto* e = arenas_.endpoints.named_mut(ec->id)) ++e->handle_refs;
    } else if (const auto* sc = cap.get_if<SignalCap>()) {
      if (auto* s = arenas_.signals.named_mut(sc->id)) ++s->handle_refs;
    } else if (const auto* wc = cap.get_if<WaitSetCap>()) {
      if (auto* w = arenas_.waitsets.named_mut(wc->id)) ++w->handle_refs;
    } else if (const auto* lc = cap.get_if<LeaseCap>()) {
      if (auto* l = arenas_.leases.named_mut(lc->id)) {
        ++l->total_handles;
        if (lc->rights.contains(LeaseRight::Hold)) ++l->holder_handles;
        if (lc->rights.contains(LeaseRight::Manage)) ++l->manager_handles;
      }
    } else if (const auto* winc = cap.get_if<WindowCap>()) {
      if (auto* w = arenas_.windows.named_mut(winc->id)) ++w->handle_refs;
    } else if (const auto* lnc = cap.get_if<LineCap>()) {
      if (auto* l = arenas_.lines.named_mut(lnc->id)) ++l->handle_refs;
    } else if (const auto* stc = cap.get_if<StreamCap>()) {
      if (auto* s = arenas_.streams.named_mut(stc->id)) ++s->handle_refs;
    } else if (const auto* trc = cap.get_if<TrapCap>()) {
      if (auto* t = arenas_.traps.named_mut(trc->id)) ++t->handle_refs;
    } else if (const auto* tsc = cap.get_if<TraceCap>()) {
      if (auto* t = arenas_.traces.named_mut(tsc->id)) ++t->handle_refs;
    }
  }

  void dec_cap_handle_ref(const Capability& cap) noexcept {
    if (const auto* mc = cap.get_if<MemoryCap>()) {
      if (auto* m = arenas_.memories.named_mut(mc->id); m && m->handle_refs > 0) --m->handle_refs;
    } else if (const auto* ec = cap.get_if<EndpointCap>()) {
      if (auto* e = arenas_.endpoints.named_mut(ec->id); e && e->handle_refs > 0) --e->handle_refs;
    } else if (const auto* sc = cap.get_if<SignalCap>()) {
      if (auto* s = arenas_.signals.named_mut(sc->id); s && s->handle_refs > 0) --s->handle_refs;
    } else if (const auto* wc = cap.get_if<WaitSetCap>()) {
      if (auto* w = arenas_.waitsets.named_mut(wc->id); w && w->handle_refs > 0) --w->handle_refs;
    } else if (const auto* lc = cap.get_if<LeaseCap>()) {
      if (auto* l = arenas_.leases.named_mut(lc->id)) {
        if (l->total_handles > 0) --l->total_handles;
        if (lc->rights.contains(LeaseRight::Hold) && l->holder_handles > 0) --l->holder_handles;
        if (lc->rights.contains(LeaseRight::Manage) && l->manager_handles > 0) --l->manager_handles;
      }
    } else if (const auto* winc = cap.get_if<WindowCap>()) {
      if (auto* w = arenas_.windows.named_mut(winc->id); w && w->handle_refs > 0) --w->handle_refs;
    } else if (const auto* lnc = cap.get_if<LineCap>()) {
      if (auto* l = arenas_.lines.named_mut(lnc->id); l && l->handle_refs > 0) --l->handle_refs;
    } else if (const auto* stc = cap.get_if<StreamCap>()) {
      if (auto* s = arenas_.streams.named_mut(stc->id); s && s->handle_refs > 0) --s->handle_refs;
    } else if (const auto* trc = cap.get_if<TrapCap>()) {
      if (auto* t = arenas_.traps.named_mut(trc->id); t && t->handle_refs > 0) --t->handle_refs;
    } else if (const auto* tsc = cap.get_if<TraceCap>()) {
      if (auto* t = arenas_.traces.named_mut(tsc->id); t && t->handle_refs > 0) --t->handle_refs;
    }
  }

  qstd::Expected<HandleId, SyscallError> cap_insert(
      SlotIdx<DomainTag> dom_idx, Capability cap) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr || dom->phase != DomainPhase::Alive) {
      return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    }
    // The chunk limit also bounds the domain's directory records.
    if (!dom->cap_table.free && dom->cap_table.chunks >= config_.cap_chunks_per_domain) {
      return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
    }
    auto h = cap_table_insert(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, cap);
    if (!h) return qstd::Unexpected{SyscallError{h.error()}};
    ++dom->live_caps;
    inc_cap_handle_ref(cap);
    return *h;
  }

  /// Frees a call record. A call still queued was never delivered, so the copies it carried may
  /// have been the last references to their objects.
  void release_call(SlotIdx<CallTag> idx) noexcept {
    if (const auto* c = arenas_.calls.get_idx(idx); c && c->phase == CallPhaseKind::Queued) {
      for (const auto& cc : c->caps) {
        if (cc && cc->holds<CallCapCopied>()) unreachable_check_ = true;
      }
    }
    arenas_.calls.release(idx);
  }

  /// Removes a handle and adjusts refcounts WITHOUT triggering destroy/close side-effects.
  /// Used for moves, reply token consumption, and rollback paths.
  /// For a handle that moved as `after`: the rights `before` had that it lost. `Kernel::entry`
  /// runs the lease reaction, which sits above the IPC layer and rewrites arenas.
  void note_lease_rights_lost(const Capability& before, const Capability& after) noexcept {
    const auto* o = before.template get_if<LeaseCap>();
    const auto* n = after.template get_if<LeaseCap>();
    if (o == nullptr || n == nullptr) return;
    const LeaseRights lost = o->rights.without(n->rights);
    if (lost == LeaseRights::empty()) return;
    if (auto* l = arenas_.leases.named_mut(o->id)) {
      l->rights_lost = l->rights_lost | lost;
      lease_rights_lost_ = true;
    }
  }

  qstd::Expected<Capability, SyscallError> cap_take(
      SlotIdx<DomainTag> dom_idx, HandleId h) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr) return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    auto removed = cap_table_remove(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, h);
    if (!removed) return qstd::Unexpected{removed.error()};
    if (dom->live_caps > 0) --dom->live_caps;
    dec_cap_handle_ref(*removed);
    return *removed;
  }

  qstd::Expected<Capability, SyscallError> cap_lookup(
      SlotIdx<DomainTag> dom_idx, HandleId h) const noexcept {
    // Handles still resolve while the domain is Dying (Swift `capLookup`); a Dead domain has
    // no table left, so every handle is BAD_HANDLE.
    const auto* dom = arenas_.domains.get_idx(dom_idx);
    if (dom == nullptr || dom->phase == DomainPhase::Dead) {
      return qstd::Unexpected{SyscallError{CapError::BadHandle}};
    }
    return cap_table_lookup(dom->cap_table, arenas_.cap_chunks, arenas_.cap_dirs, h);
  }

  // -------------------------------------------------------------------------
  // Typed capability resolvers (mirroring Swift CapOps.swift)
  // -------------------------------------------------------------------------
  template <typename Tag, typename Rights>
  struct ResolvedCap {
    GenId<Tag> id;
    Rights rights;
  };

  qstd::Expected<ResolvedCap<DomainTag, DomainRights>, SyscallError> resolve_domain(
      SlotIdx<DomainTag> dom_idx, HandleId h, DomainRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<DomainCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    auto d = arenas_.domains.get(c->id);
    if (!d || (*d)->phase != DomainPhase::Alive) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<DomainTag, DomainRights>{c->id, c->rights};
  }

  /// The object a Domain or Thread handle names, whether or not it is still alive (§12.2: death
  /// queries work on a handle whose object is gone). Only the handle itself must be valid.
  qstd::Expected<GenId<DomainTag>, SyscallError> domain_handle_object(
      SlotIdx<DomainTag> dom_idx, HandleId h) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<DomainCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    return c->id;
  }
  qstd::Expected<ResolvedCap<ThreadTag, ThreadRights>, SyscallError> thread_handle_object(
      SlotIdx<DomainTag> dom_idx, HandleId h, ThreadRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<ThreadCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    return ResolvedCap<ThreadTag, ThreadRights>{c->id, c->rights};
  }

  struct DeathView {
    DomainPhase phase{DomainPhase::Alive};
    DeathRecord death{};
  };
  /// A domain's phase and death record by object id: from the live record while it exists (alive,
  /// dying, or dead and not yet reaped), else from the obituary ring.
  qstd::Optional<DeathView> domain_death_view(GenId<DomainTag> id) const noexcept {
    const u64 oid = id.object_id();
    if (arenas_.domains.object_id_any(id.idx) == oid) {
      if (const auto* d = arenas_.domains.get_idx(id.idx)) return DeathView{d->phase, d->death};
    }
    if (const auto* o = obituary_find(oid, false)) return DeathView{DomainPhase::Dead, o->death};
    return qstd::nullopt;
  }

  qstd::Expected<ResolvedCap<RegionTag, RegionRights>, SyscallError> resolve_region(
      SlotIdx<DomainTag> dom_idx, HandleId h, RegionRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<RegionCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.regions.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<RegionTag, RegionRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<MemoryTag, MemoryRights>, SyscallError> resolve_memory(
      SlotIdx<DomainTag> dom_idx, HandleId h, MemoryRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<MemoryCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.memories.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<MemoryTag, MemoryRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<ThreadTag, ThreadRights>, SyscallError> resolve_thread(
      SlotIdx<DomainTag> dom_idx, HandleId h, ThreadRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<ThreadCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.threads.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<ThreadTag, ThreadRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<SchedTag, SchedRights>, SyscallError> resolve_sched(
      SlotIdx<DomainTag> dom_idx, HandleId h, SchedRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<SchedCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.scheds.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<SchedTag, SchedRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<TraceTag, TraceRights>, SyscallError> resolve_trace(
      SlotIdx<DomainTag> dom_idx, HandleId h, TraceRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<TraceCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.traces.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<TraceTag, TraceRights>{c->id, c->rights};
  }

  struct ResolvedEndpoint {
    GenId<EndpointTag> id;
    EndpointRights rights;
    Badge badge;
  };

  qstd::Expected<ResolvedEndpoint, SyscallError> resolve_endpoint(
      SlotIdx<DomainTag> dom_idx, HandleId h, EndpointRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<EndpointCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.endpoints.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedEndpoint{c->id, c->rights, c->badge};
  }

  qstd::Expected<ResolvedCap<CallTag, ReplyRights>, SyscallError> resolve_reply(
      SlotIdx<DomainTag> dom_idx, HandleId h, ReplyRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<ReplyCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.calls.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<CallTag, ReplyRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<SignalTag, SignalRights>, SyscallError> resolve_signal(
      SlotIdx<DomainTag> dom_idx, HandleId h, SignalRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<SignalCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.signals.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<SignalTag, SignalRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<WaitSetTag, WaitSetRights>, SyscallError> resolve_waitset(
      SlotIdx<DomainTag> dom_idx, HandleId h, WaitSetRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<WaitSetCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.waitsets.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<WaitSetTag, WaitSetRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<FaultTag, FaultRights>, SyscallError> resolve_fault(
      SlotIdx<DomainTag> dom_idx, HandleId h, FaultRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<FaultCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.faults.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<FaultTag, FaultRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<LeaseTag, LeaseRights>, SyscallError> resolve_lease(
      SlotIdx<DomainTag> dom_idx, HandleId h, LeaseRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<LeaseCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.leases.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<LeaseTag, LeaseRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<WindowTag, WindowRights>, SyscallError> resolve_window(
      SlotIdx<DomainTag> dom_idx, HandleId h, WindowRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<WindowCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.windows.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<WindowTag, WindowRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<LineTag, LineRights>, SyscallError> resolve_line(
      SlotIdx<DomainTag> dom_idx, HandleId h, LineRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<LineCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.lines.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<LineTag, LineRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<StreamTag, StreamRights>, SyscallError> resolve_stream(
      SlotIdx<DomainTag> dom_idx, HandleId h, StreamRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<StreamCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.streams.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<StreamTag, StreamRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<LoanTag, LoanRights>, SyscallError> resolve_loan(
      SlotIdx<DomainTag> dom_idx, HandleId h, LoanRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<LoanCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.loans.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<LoanTag, LoanRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<TrapTag, TrapRights>, SyscallError> resolve_trap(
      SlotIdx<DomainTag> dom_idx, HandleId h, TrapRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<TrapCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.traps.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<TrapTag, TrapRights>{c->id, c->rights};
  }

  qstd::Expected<ResolvedCap<PartTag, PartRights>, SyscallError> resolve_part(
      SlotIdx<DomainTag> dom_idx, HandleId h, PartRights req) const noexcept {
    auto cap = cap_lookup(dom_idx, h);
    if (!cap) return qstd::Unexpected{cap.error()};
    const auto* c = cap->get_if<PartCap>();
    if (c == nullptr) return qstd::Unexpected{SyscallError{CapError::KindMismatch}};
    if (!c->rights.contains(req)) return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    if (!arenas_.parts.get(c->id)) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    return ResolvedCap<PartTag, PartRights>{c->id, c->rights};
  }

  static constexpr MemoryRights memory_rights_for(PageProt max_prot) noexcept {
    MemoryRights r = MemoryRights(MemoryRight::Copy) |
                     MemoryRights(MemoryRight::Read) |
                     MemoryRights(MemoryRight::Clone) |
                     MemoryRights(MemoryRight::Dma) |
                     MemoryRights(MemoryRight::Destroy);
    if (max_prot == PageProt::ReadWrite) {
      r = r | MemoryRights(MemoryRight::Write);
    } else if (max_prot == PageProt::ReadExec) {
      r = r | MemoryRights(MemoryRight::Exec);
    }
    return r;
  }

  static constexpr RegionRights region_rights_for(ProtSet ceiling) noexcept {
    RegionRights r = RegionRights(RegionRight::Copy) |
                     RegionRights(RegionRight::Subregion) |
                     RegionRights(RegionRight::Destroy);
    if (ceiling.allows(PageProt::ReadOnly)) {
      r = r | RegionRights(RegionRight::MapRo);
    }
    if (ceiling.allows(PageProt::ReadWrite)) {
      r = r | RegionRights(RegionRight::MapRw);
    }
    if (ceiling.allows(PageProt::ReadExec)) {
      r = r | RegionRights(RegionRight::MapRx);
    }
    return r;
  }

  static constexpr RegionRights region_right_for_prot(PageProt prot) noexcept {
    switch (prot) {
      case PageProt::None:
      case PageProt::ReadOnly: return RegionRights(RegionRight::MapRo);
      case PageProt::ReadWrite: return RegionRights(RegionRight::MapRw);
      case PageProt::ReadExec: return RegionRights(RegionRight::MapRx);
    }
    return RegionRights(RegionRight::MapRo);
  }

  /// Objects charged per thread: the thread plus its preallocated fault and fault-call records.
  static constexpr u32 kThreadObjects = 3;

  struct ThreadFaultSlots {
    SlotIdx<FaultTag> fault;
    SlotIdx<CallTag> call;
  };

  /// Allocates a thread's placeholder fault and fault-call records (both left unnamed).
  qstd::Expected<ThreadFaultSlots, ResourceError> alloc_thread_fault_slots(
      GenId<DomainTag> owner) noexcept {
    const GenId<ThreadTag> no_thread{*SlotIdx<ThreadTag>::from_raw(0u), Gen<ThreadTag>::initial()};
    const GenId<EndpointTag> no_ep{*SlotIdx<EndpointTag>::from_raw(0u), Gen<EndpointTag>::initial()};
    auto f = arenas_.faults.alloc(FaultRecord{.thread = no_thread});
    if (!f) return qstd::Unexpected{f.error()};
    arenas_.faults.revoke_handles(f->idx);
    auto c = arenas_.calls.alloc(CallRecord{
        .endpoint = no_ep,
        .caller_thread = no_thread,
        .caller_domain = owner,
        .origin = CallOriginKernelFault{*f},
    });
    if (!c) {
      arenas_.faults.release(f->idx);
      return qstd::Unexpected{c.error()};
    }
    arenas_.calls.revoke_handles(c->idx);
    return ThreadFaultSlots{f->idx, c->idx};
  }

  /// True when `p` lies below the end of the configured user range (Swift `belowUserHi`).
  constexpr bool below_user_hi(UserPtr p) const noexcept { return p.raw() < config_.user.end().raw; }

  /// Upper bound on the `charge_parent` chain walked by CPU-time accounting.
  static constexpr u32 kMaxSchedChargeChain = 16;

  /// CPU-time accounting (Quark ABI v1 SchedContext semantics): charges the time since this CPU's
  /// previous entry to the thread that was running on it, adding it to `runtime_ns` of that
  /// thread's SchedContext and of each ancestor reached through `charge_parent` (at most
  /// `kMaxSchedChargeChain` levels). Idle time is not charged. Called once per `Kernel::entry`
  /// after `now_` is sampled, so every interval is charged exactly once, to the thread that ran.
  void account_running(CpuId cpu) noexcept {
    const usize c = cpu.index();
    const Instant since = run_since_[c];
    run_since_[c] = now_;
    if (now_.ns <= since.ns) return;
    const u64 elapsed = now_.ns - since.ns;
    const auto cur = current_[c];
    CpuStats& stats = cpu_stats_[c];
    // Busy is time a thread was running on this CPU; everything else is idle.
    const auto* ct = cur ? arenas_.threads.get_idx(cur->idx) : nullptr;
    const auto* cact = ct ? ct->lifecycle.get_if<ThreadActive>() : nullptr;
    if (cact != nullptr && cact->exec.holds<ExecRunning>()) {
      stats.busy_ns += elapsed;
      if (auto* mt = arenas_.threads.get_idx_mut(cur->idx)) mt->stats.run_ns += elapsed;
    }
    else stats.idle_ns += elapsed;
    if (!cur) return;
    auto t = arenas_.threads.get(*cur);
    if (!t) return;
    const auto* act = (*t)->lifecycle.get_if<ThreadActive>();
    if (act == nullptr || !act->exec.holds<ExecRunning>()) return;
    qstd::Optional<SlotIdx<SchedTag>> next = act->sched;
    for (u32 depth = 0; depth < kMaxSchedChargeChain && next; ++depth) {
      auto* s = arenas_.scheds.get_idx_mut(*next);
      if (s == nullptr) break;
      u64 sum = 0;
      s->runtime_ns = qstd::add_overflow(s->runtime_ns, elapsed, sum) ? ~u64{0} : sum;
      if (!s->unlimited()) {
        s->charge(now_, Duration{elapsed});
        if (s->exhausted_until(now_)) spent_check_ = true;
      }
      next = s->charge_parent;
    }
  }

  // -------------------------------------------------------------------------
  // Replenishing budgets (Swift `BudgetOps`)
  // -------------------------------------------------------------------------
  static constexpr qstd::Optional<Replenishment> replenishment_of(const BudgetSpec& spec) noexcept {
    if (const auto* r = spec.get_if<BudgetReplenishing>()) {
      return Replenishment{.budget = r->budget_ns, .period = r->period_ns};
    }
    return qstd::nullopt;
  }

  /// The first context in `sched`'s charge chain whose budget is spent at `now_`.
  qstd::Optional<SlotIdx<SchedTag>> chain_exhausted(qstd::Optional<SlotIdx<SchedTag>> sched) const noexcept {
    for (u32 depth = 0; depth < kMaxSchedChargeChain && sched; ++depth) {
      const auto* s = arenas_.scheds.get_idx(*sched);
      if (s == nullptr) return qstd::nullopt;
      if (s->exhausted_until(now_)) return sched;
      sched = s->charge_parent;
    }
    return qstd::nullopt;
  }

  bool any_throttled() const noexcept {
    for (usize i = 0; i < arenas_.scheds.high_water(); ++i) {
      if (const auto* s = arenas_.scheds.get_idx(*SlotIdx<SchedTag>::from_raw(static_cast<u32>(i)));
          s != nullptr && s->throttled_head) {
        return true;
      }
    }
    return false;
  }

  /// Blocks a ready (or just descheduled) thread on `node`'s throttle list.
  void throttle_thread(SlotIdx<ThreadTag> tidx, SlotIdx<SchedTag> node, bool count) noexcept {
    auto* t = arenas_.threads.get_idx_mut(tidx);
    auto* s = arenas_.scheds.get_idx_mut(node);
    if (t == nullptr || s == nullptr) return;
    auto* act = t->lifecycle.get_if<ThreadActive>();
    if (act == nullptr) return;
    act->exec = ExecBlocked{BlockThrottled{node, s->throttled_head}, qstd::nullopt};
    s->throttled_head = tidx;
    if (count && s->replenish) ++s->replenish->throttles;
    if (count) {
      if (const auto sid = arenas_.scheds.gen_id(node)) {
        if (const auto tid = arenas_.threads.gen_id(tidx)) trace_emit_thread(trace_event::kSchedThrottle, *tid, sid->object_id());
      }
    }
    KernelThreadStore ts{&arenas_};
    rq_sync_k(ts, tidx);
  }

  /// `rq_sync` plus Swift `rqInsert`'s flag: a thread queued on a spent charge chain makes the
  /// next `throttle_exhausted` look.
  void rq_sync_k(KernelThreadStore& ts, SlotIdx<ThreadTag> tidx) noexcept {
    rq_sync(rq_, ts, tidx);
    if (auto l = ts.rq_link(tidx); l && l->level) {
      const auto* t = arenas_.threads.get_idx(tidx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      if (act != nullptr && chain_exhausted(act->sched)) spent_check_ = true;
    }
  }

  /// Takes `tidx` off the throttle list it is on (its state is left to the caller).
  void unlink_throttled(SlotIdx<ThreadTag> tidx) noexcept {
    const auto* t = arenas_.threads.get_idx(tidx);
    if (t == nullptr) return;
    const auto* act = t->lifecycle.get_if<ThreadActive>();
    const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
    const auto* th = blk ? blk->reason.get_if<BlockThrottled>() : nullptr;
    if (th == nullptr) return;
    const auto node = th->charged;
    const auto next = th->next;
    auto* s = arenas_.scheds.get_idx_mut(node);
    if (s == nullptr) return;
    if (s->throttled_head == tidx) {
      s->throttled_head = next;
      return;
    }
    auto cur = s->throttled_head;
    for (usize guard = 0; cur && guard < arenas_.threads.high_water(); ++guard) {
      auto* ct = arenas_.threads.get_idx_mut(*cur);
      auto* ca = ct ? ct->lifecycle.get_if<ThreadActive>() : nullptr;
      auto* cb = ca ? ca->exec.get_if<ExecBlocked>() : nullptr;
      auto* cth = cb ? cb->reason.get_if<BlockThrottled>() : nullptr;
      if (cth == nullptr) return;
      if (cth->next == tidx) {
        cth->next = next;
        return;
      }
      cur = cth->next;
    }
  }

  /// Ends a throttle: the thread becomes ready, or stopped if a suspend stopped it meanwhile.
  void unthrottle_to_runnable(SlotIdx<ThreadTag> tidx) noexcept {
    auto* t = arenas_.threads.get_idx_mut(tidx);
    auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
    if (act == nullptr) return;
    act->exec = stop_is_stopped(act->stop) ? ExecState{ExecBlocked{BlockStopped{}, qstd::nullopt}}
                                           : ExecState{ExecReady{t->prio.effective()}};
    act->arrival = now_;
    KernelThreadStore ts{&arenas_};
    rq_sync_k(ts, tidx);
  }

  /// Releases `node`'s throttled threads; one whose chain is still spent elsewhere is throttled
  /// there instead (not counted as a new throttle).
  void release_throttled(SlotIdx<SchedTag> node) noexcept {
    auto* s = arenas_.scheds.get_idx_mut(node);
    if (s == nullptr) return;
    auto cur = s->throttled_head;
    s->throttled_head.reset();
    for (usize guard = 0; cur && guard < arenas_.threads.high_water(); ++guard) {
      const SlotIdx<ThreadTag> tidx = *cur;
      const auto* t = arenas_.threads.get_idx(tidx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      const auto* blk = act ? act->exec.get_if<ExecBlocked>() : nullptr;
      const auto* th = blk ? blk->reason.get_if<BlockThrottled>() : nullptr;
      cur = th ? th->next : qstd::nullopt;
      if (th == nullptr) break;
      if (auto other = chain_exhausted(act->sched)) {
        throttle_thread(tidx, *other, false);
      } else {
        unthrottle_to_runnable(tidx);
      }
    }
  }

  /// Releases every thread throttled on `node`, spent chains or not (the node is going away).
  void release_throttled_unconditionally(SlotIdx<SchedTag> node) noexcept {
    for (usize guard = 0; guard <= arenas_.threads.high_water(); ++guard) {
      const auto* s = arenas_.scheds.get_idx(node);
      if (s == nullptr || !s->throttled_head) return;
      const auto head = *s->throttled_head;
      unlink_throttled(head);
      unthrottle_to_runnable(head);
    }
  }

  /// Entry step after accounting (Swift `replenish`): releases the threads of every context
  /// whose window has ended.
  void replenish_budgets() noexcept {
    for (usize i = 0; i < arenas_.scheds.high_water(); ++i) {
      const auto sidx = *SlotIdx<SchedTag>::from_raw(static_cast<u32>(i));
      const auto* s = arenas_.scheds.get_idx(sidx);
      if (s == nullptr || !s->throttled_head) continue;
      if (!s->exhausted_until(now_)) release_throttled(sidx);
    }
  }

  /// Entry step before scheduling (Swift `throttleExhausted`): throttles the CPU's running
  /// thread and every ready thread whose charge chain has a spent context.
  void throttle_exhausted(CpuId cpu) noexcept {
    if (!(spent_check_ || any_throttled())) return;
    if (auto cur = current_[cpu.index()]) {
      const auto* t = arenas_.threads.get_idx(cur->idx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      if (act != nullptr && act->exec.holds<ExecRunning>()) {
        if (auto node = chain_exhausted(act->sched)) {
          current_[cpu.index()].reset();
          throttle_thread(cur->idx, *node, true);
        }
      }
    }
    spent_check_ = false;
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      const auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      const auto* t = arenas_.threads.get_idx(tidx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      if (act == nullptr || !act->exec.holds<ExecReady>()) continue;
      if (auto node = chain_exhausted(act->sched)) throttle_thread(tidx, *node, true);
    }
  }

  /// Whether a thread bound to `sched` is ready or running (Swift `schedHasRunnable`).
  bool sched_has_runnable(SlotIdx<SchedTag> sched) const noexcept {
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      const auto* t = arenas_.threads.get_idx(*SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i)));
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      if (act == nullptr || act->sched != sched) continue;
      if (act->exec.holds<ExecReady>() || act->exec.holds<ExecRunning>()) return true;
    }
    return false;
  }

  /// Entry step before throttling (Swift `tcSweep`): a TimeConstraint deadline that passes while
  /// work waits with budget unspent is a miss; waiting work opens a new window.
  void tc_sweep() noexcept {
    for (usize i = 0; i < arenas_.scheds.high_water(); ++i) {
      const auto sidx = *SlotIdx<SchedTag>::from_raw(static_cast<u32>(i));
      auto* s = arenas_.scheds.get_idx_mut(sidx);
      if (s == nullptr || !s->tc) continue;
      const bool waiting = sched_has_runnable(sidx);
      auto& c = *s->tc;
      if (c.pending_deadline && now_ >= *c.pending_deadline) {
        if (waiting && c.used.ns < c.budget.ns) {
          ++c.misses;
          ++cpu_stats_[stats_cpu_.index()].deadline_misses;
          if (const auto sid = arenas_.scheds.gen_id(sidx)) {
            trace_emit(trace_event::kSchedDeadlineMiss, qstd::nullopt, sid->object_id(), sid->object_id(),
                       c.pending_deadline->ns, now_.ns);
          }
        }
        c.pending_deadline.reset();
      }
      if (waiting && c.window_over(now_)) c.start_window(now_);
    }
  }

  /// TimeConstraint admission (Swift `tcAdmits`): the summed density of every live TimeConstraint
  /// context but `skip`, plus `candidate`, within `tc_density_ppm * cpus`.
  bool tc_admits(SlotIdx<SchedTag> skip, const Constraint& candidate) const noexcept {
    u64 total = candidate.density_ppm();
    for (usize i = 0; i < arenas_.scheds.high_water(); ++i) {
      const auto sidx = *SlotIdx<SchedTag>::from_raw(static_cast<u32>(i));
      const auto* s = arenas_.scheds.get_idx(sidx);
      if (s == nullptr || sidx == skip || !arenas_.scheds.gen_id(sidx) || !s->tc) continue;
      u64 sum = 0;
      total = qstd::add_overflow(total, s->tc->density_ppm(), sum) ? ~u64{0} : sum;
    }
    return total <= u64{config_.tc_density_ppm} * u64{config_.cpus};
  }

  /// Re-applies `sched`'s base priority to its bound threads (Swift `rebaseBoundThreads`).
  void rebase_bound_threads(SlotIdx<SchedTag> sched) noexcept {
    const auto* s = arenas_.scheds.get_idx(sched);
    if (s == nullptr) return;
    const Priority base = s->base_priority();
    KernelThreadStore ts{&arenas_};
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      const auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      auto* t = arenas_.threads.get_idx_mut(tidx);
      auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      if (act == nullptr || act->sched != sched) continue;
      t->prio.base = base;
      if (auto* rdy = act->exec.get_if<ExecReady>()) rdy->queued_level = t->prio.effective();
      rq_sync_k(ts, tidx);
    }
  }

  // -------------------------------------------------------------------------
  // Cross-CPU kicks (Swift `kickCpu` / `kickOthers` / `cpuNeedsEntry`)
  // -------------------------------------------------------------------------
  /// Notifies `cpu` unless it already has a kick pending (cleared when it next finishes an entry).
  template <HwDevice H>
  void kick_cpu(H& hw, CpuId cpu) noexcept {
    if (cpu.index() >= config_.cpus || kick_[cpu.index()]) return;
    kick_[cpu.index()] = true;
    ++cpu_stats_[stats_cpu_.index()].ipis_sent;
    trace_emit(trace_event::kIrqIpi, qstd::nullopt, 0u, cpu.raw);
    hw.notify(cpu);
  }

  /// Whether `cpu` must enter the kernel: idle with an eligible ready thread, running a thread
  /// that must stop or whose budget is spent, or running one below the best ready thread it may
  /// take.
  bool cpu_needs_entry(CpuId cpu) const noexcept {
    KernelThreadStore ts{const_cast<KernelArenas*>(&arenas_)};
    const auto best = rq_best_for(rq_, ts, cpu);
    const auto cur = current_[cpu.index()];
    if (!cur) return best.has_value();
    auto t = arenas_.threads.get(*cur);
    if (!t) return false;
    if (const auto* act = (*t)->lifecycle.get_if<ThreadActive>(); act && act->stop.holds<StopStopping>()) {
      return true;
    }
    // Its scheduling context was destroyed from another CPU.
    if (const auto* act = (*t)->lifecycle.get_if<ThreadActive>();
        act && act->exec.holds<ExecRunning>() && !act->sched) {
      return true;
    }
    // Its budget was spent by another CPU sharing it: it must enter to be throttled (Swift 339fd33).
    if (const auto* act = (*t)->lifecycle.get_if<ThreadActive>();
        act && act->exec.holds<ExecRunning>() && chain_exhausted(act->sched)) {
      return true;
    }
    if (best) {
      if (auto bk = ts.rq_key(*best); bk && bk->level > (*t)->prio.effective()) return true;
    }
    return false;
  }

  /// `hw.flush` for a space, counted for KSTATS.
  template <HwDevice H, typename Space>
  FlushEpoch flush_counted(H& hw, Space space) noexcept {
    ++cpu_stats_[stats_cpu_.index()].tlb_flushes;
    return hw.flush(space);
  }

  template <HwDevice H>
  void kick_others(H& hw, CpuId cpu) noexcept {
    if (config_.cpus <= 1) return;
    for (u16 i = 0; i < config_.cpus; ++i) {
      const CpuId c = *CpuId::from_index(i);
      if (c != cpu && !kick_[c.index()] && cpu_needs_entry(c)) kick_cpu(hw, c);
    }
  }

  /// Budget-driven timer deadlines (Swift `nextWakeup`): the end of each spent window that has
  /// throttled threads, and when the running thread's chain will run out.
  qstd::Optional<Instant> budget_wakeup(CpuId cpu) const noexcept {
    qstd::Optional<Instant> best{};
    auto note = [&](Instant t) noexcept { if (!best || t < *best) best = t; };
    for (usize i = 0; i < arenas_.scheds.high_water(); ++i) {
      const auto* s = arenas_.scheds.get_idx(*SlotIdx<SchedTag>::from_raw(static_cast<u32>(i)));
      if (s == nullptr) continue;
      if (s->tc && s->tc->pending_deadline) note(*s->tc->pending_deadline);
      if (!s->throttled_head) continue;
      if (auto until = s->exhausted_until(now_)) note(*until);
    }
    if (auto cur = current_[cpu.index()]) {
      const auto* t = arenas_.threads.get_idx(cur->idx);
      const auto* act = t ? t->lifecycle.get_if<ThreadActive>() : nullptr;
      auto next = act ? act->sched : qstd::nullopt;
      for (u32 depth = 0; depth < kMaxSchedChargeChain && next; ++depth) {
        const auto* s = arenas_.scheds.get_idx(*next);
        if (s == nullptr) break;
        if (auto rem = s->remaining(now_)) note(now_.saturating_add(*rem));
        next = s->charge_parent;
      }
    }
    return best;
  }

  /// Number of started threads currently bound to `sched` (SCHED_INFO(Time).r2).
  u64 count_bound_threads(SlotIdx<SchedTag> sched) const noexcept {
    u64 n = 0;
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      const auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      if (const auto* t = arenas_.threads.get_idx(tidx)) {
        if (const auto* act = t->lifecycle.get_if<ThreadActive>(); act && act->sched && *act->sched == sched) ++n;
      }
    }
    return n;
  }

  // --- Death records (docs/05 §12.1) ---------------------------------------
  DeathRecord make_death(DeathCause cause, u64 detail = 0) const noexcept {
    DeathRecord d{};
    d.cause = cause;
    d.detail = detail;
    d.time_ns = now_.ns;
    return d;
  }
  DeathRecord make_fault_death(DeathCause cause, const FaultInfo& info, u64 fault_thread) const noexcept {
    DeathRecord d = make_death(cause, static_cast<u64>(info.fault_class));
    d.fault = info;
    d.fault_thread = fault_thread;
    return d;
  }
  void obituary_push(u64 object_id, bool is_thread, const DeathRecord& death) noexcept {
    if (object_id == 0) return;
    arenas_.obituaries[static_cast<usize>(arenas_.obituary_count % kObituaries)] =
        ObituaryRecord{object_id, is_thread, death};
    ++arenas_.obituary_count;
  }
  /// The newest obituary for `object_id`, if the ring still holds one.
  const ObituaryRecord* obituary_find(u64 object_id, bool is_thread) const noexcept {
    const u64 n = arenas_.obituary_count < kObituaries ? arenas_.obituary_count : kObituaries;
    for (u64 k = 0; k < n; ++k) {
      const auto& o = arenas_.obituaries[static_cast<usize>((arenas_.obituary_count - 1u - k) % kObituaries)];
      if (o.object_id == object_id && o.is_thread == is_thread) return &o;
    }
    return nullptr;
  }

  /// Evaluates a `DomainPolicy` rule of the caller's own domain. Returns true when the operation
  /// is denied. `DenyAndKill` also schedules that domain for teardown once the syscall completes
  /// (the caller still observes `POLICY_DENIED`). Every call site passes the *caller's* domain,
  /// so a rule can never be used to kill a different domain.
  /// `byte` is the rule's offset in the policy image, recorded as the death detail (§12.1).
  bool policy_denies(SlotIdx<DomainTag> caller, PolicyRule rule, u8 byte) noexcept {
    if (rule == PolicyRule::Allow) return false;
    if (rule == PolicyRule::DenyAndKill) { policy_kill_ = caller; policy_kill_byte_ = byte; }
    return true;
  }

  /// Records a syscall or batch-item status for `DomainPolicy.bad_handle` enforcement. Only
  /// `BAD_HANDLE` (a handle that was never valid) counts; `REVOKED` (stale) does not.
  void note_status(Status st) noexcept {
    if (st == Status::BadHandle) bad_handle_seen_ = true;
  }

  /// Writes a batch item's status word and records it for `bad_handle` enforcement.
  void write_item_status(qstd::Span<u8> buf, usize off, Status st) noexcept {
    write_u32_le(buf, off, static_cast<u32>(st));
    note_status(st);
  }

  /// Progress of a batch syscall (Swift `runBatch`). A batch returns `(succeeded, processed, 0)`;
  /// a fault reading an item, writing its status or writing its output after the first item
  /// returns `INVALID` with those counts (on the first item the counts are simply zero).
  struct BatchCursor {
    u64 succeeded{0};
    u64 processed{0};
    constexpr Completion partial() const noexcept {
      return Completion{Status::Invalid, succeeded, processed, 0};
    }
    constexpr Completion done() const noexcept { return Completion{Status::Ok, succeeded, processed, 0}; }
  };

  /// Finishes one batch item: on success counts it and writes its `out_len`-byte output field at
  /// `out_off`; always writes the 4-byte status word (nothing else of the item is rewritten).
  /// Returns false when a user write faults.
  template <HwDevice H>
  bool batch_finish_item(H& hw, SlotIdx<DomainTag> dom, UserPtr item, Status st, BatchCursor& bc,
                         usize out_off = 0, u64 out_val = 0, usize out_len = 0) noexcept {
    if (st == Status::Ok) {
      ++bc.succeeded;
      if (out_len != 0) {
        qstd::Array<u8, 8> ob{};
        write_u64_le(qstd::Span<u8>(ob), 0, out_val);
        auto optr = item.checked_add(out_off);
        if (!optr || !hw.write_user(dom, *optr, qstd::Span<const u8>(ob.data(), out_len))) return false;
      }
    }
    note_status(st);
    qstd::Array<u8, 4> sb{};
    write_u32_le(qstd::Span<u8>(sb), 0, static_cast<u32>(st));
    return hw.write_user(dom, item, qstd::Span<const u8>(sb.data(), sb.size())).has_value();
  }

  /// Flush-completion predicate for `FrameTable::dec_*`: only a `Done` epoch lets a frame
  /// with a recorded `pending_flush` go straight back to the free list.
  template <HwDevice H>
  static constexpr auto flush_done_fn(const H& hw) noexcept {
    return [&hw](FlushEpoch e) noexcept { return hw.flush_status(e) == SyncStatus::Done; };
  }

  /// Records `ep` as the frame's pending TLB-flush epoch. A recorded epoch that has already
  /// reported `Failed` is sticky: a later epoch never overwrites it, so the frame cannot be
  /// freed on the strength of a newer, successful flush that did not cover the failed one.
  template <HwDevice H>
  void note_frame_flush(const H& hw, SlotIdx<FrameTag> fidx, FlushEpoch ep) noexcept {
    if (auto view = arenas_.frames.get(fidx)) {
      if (const auto* a = view->get_if<FrameAllocated>();
          a != nullptr && a->pending_flush &&
          hw.flush_status(*a->pending_flush) == SyncStatus::Failed) {
        return;
      }
    }
    arenas_.frames.record_pending_flush(fidx, ep);
  }

  template <HwDevice H>
  void sweep_draining_frames(const H& hw) noexcept {
    if (arenas_.frames.draining_count() == 0) return;
    for (usize i = 0; i < arenas_.frames.capacity(); ++i) {
      auto fidx = *SlotIdx<FrameTag>::from_raw(static_cast<u32>(i));
      auto view = arenas_.frames.get(fidx);
      if (!view) continue;
      if (const auto* dr = view->get_if<FrameDraining>()) {
        if (hw.flush_status(dr->flush_epoch) == SyncStatus::Done) {
          (void)arenas_.frames.finish_drain(fidx);
          if (arenas_.frames.draining_count() == 0) return;
        }
      }
    }
  }

  template <HwDevice H>
  void arm_cpu_timer(H& hw, CpuId cpu) const noexcept {
    qstd::Optional<Instant> earliest{};
    for (usize i = 0; i < arenas_.threads.high_water(); ++i) {
      auto tidx = *SlotIdx<ThreadTag>::from_raw(static_cast<u32>(i));
      const auto* t = arenas_.threads.get_idx(tidx);
      if (t == nullptr) continue;
      const auto* act = t->lifecycle.get_if<ThreadActive>();
      if (act == nullptr) continue;
      const auto* blk = act->exec.get_if<ExecBlocked>();
      if (blk == nullptr || !blk->deadline) continue;
      if (!earliest || *blk->deadline < *earliest) {
        earliest = *blk->deadline;
      }
    }
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      auto lidx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      const auto* lr = arenas_.leases.get_idx(lidx);
      if (lr == nullptr || lr->state != LeaseState::Quiescing || !lr->grace_deadline) continue;
      if (!earliest || *lr->grace_deadline < *earliest) {
        earliest = *lr->grace_deadline;
      }
    }
    if (auto b = budget_wakeup(cpu); b && (!earliest || *b < *earliest)) earliest = *b;
    hw.set_timer(cpu, earliest);
  }

  qstd::Expected<void, SyscallError> charge_objects(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr) return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    auto next = dom->budget.objects.charge(ObjectCount{count});
    if (!next) return qstd::Unexpected{SyscallError{ResourceError::BudgetExceeded}};
    dom->budget.objects = *next;
    if (const u32 used = dom->budget.objects.used().raw; used > dom->stats.objects_high_water) {
      dom->stats.objects_high_water = used;
    }
    return {};
  }

  void refund_objects(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    if (auto* dom = arenas_.domains.get_idx_mut(dom_idx)) {
      if (auto next = dom->budget.objects.refund(ObjectCount{count})) {
        dom->budget.objects = *next;
      }
    }
  }

  qstd::Expected<void, SyscallError> charge_frames(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    auto* dom = arenas_.domains.get_idx_mut(dom_idx);
    if (dom == nullptr) return qstd::Unexpected{SyscallError{StateError::PeerDead}};
    auto next = dom->budget.frames.charge(FrameCount{count});
    if (!next) return qstd::Unexpected{SyscallError{ResourceError::BudgetExceeded}};
    dom->budget.frames = *next;
    if (const u32 used = dom->budget.frames.used().raw; used > dom->stats.frames_high_water) {
      dom->stats.frames_high_water = used;
    }
    return {};
  }

  void refund_frames(SlotIdx<DomainTag> dom_idx, u32 count) noexcept {
    if (auto* dom = arenas_.domains.get_idx_mut(dom_idx)) {
      if (auto next = dom->budget.frames.refund(FrameCount{count})) {
        dom->budget.frames = *next;
      }
    }
  }


  void try_reap_dead_domain(SlotIdx<DomainTag> dom_idx) noexcept {
    const auto* d = arenas_.domains.get_idx(dom_idx);
    if (d == nullptr || d->phase != DomainPhase::Dead || d->children > 0) return;
    // Don't reap while another domain still holds a live MemoryRecord owned by this domain.
    // Leases, streams and loans do not hold the domain (Swift): their owner ids go stale.
    for (usize i = 0; i < arenas_.memories.high_water(); ++i) {
      auto idx = *SlotIdx<MemoryTag>::from_raw(static_cast<u32>(i));
      if (const auto* m = arenas_.memories.get_idx(idx); m != nullptr && m->owner == dom_idx) {
        return;
      }
    }
    const auto parent_opt = d->parent;
    const u32 frames_lim = d->budget.frames.limit() ? d->budget.frames.limit()->raw : 0u;
    const u32 objs_lim = d->budget.objects.limit() ? d->budget.objects.limit()->raw : 0u;
    const u32 obj_refund = (objs_lim == 0xFFFF'FFFFu) ? 0xFFFF'FFFFu : (objs_lim + 1u);

    dy_unlink(dom_idx);
    obituary_push(arenas_.domains.object_id_any(dom_idx), false, d->death);
    arenas_.domains.release(dom_idx);
    if (parent_opt) {
      if (auto* p = arenas_.domains.get_idx_mut(*parent_opt)) {
        if (p->children > 0) --p->children;
      }
      refund_frames(*parent_opt, frames_lim);
      refund_objects(*parent_opt, obj_refund);
      try_reap_dead_domain(*parent_opt);
    }
  }

  // -------------------------------------------------------------------------
  // Scheduler helpers
  // -------------------------------------------------------------------------
  void settle_stop(CpuId cpu, qstd::Optional<GenId<ThreadTag>> entry_tid) noexcept {
    if (!entry_tid) return;
    const GenId<ThreadTag> tid = *entry_tid;
    auto t_res = arenas_.threads.get_mut(tid);
    if (!t_res) return;
    auto* act = (*t_res)->lifecycle.get_if<ThreadActive>();
    if (act == nullptr) return;
    const auto* stp = act->stop.get_if<StopStopping>();
    if (stp == nullptr) return;

    act->stop = StopStopped{stp->active_tokens};
    if (current_[cpu.index()] == tid) {
      current_[cpu.index()].reset();
    }
    if (act->exec.holds<ExecRunning>() || act->exec.holds<ExecReady>()) {
      act->exec = ExecBlocked{BlockStopped{}, qstd::nullopt};
    }
    KernelThreadStore ts{&arenas_};
    rq_sync_k(ts, tid.idx);
  }

  /// Parks the thread `cpu` is running if its scheduling context was destroyed: only this CPU
  /// can take it off, as its register state is here. Its completion is delivered when it runs
  /// again.
  void park_unbound(CpuId cpu) noexcept {
    const auto cur = current_[cpu.index()];
    if (!cur) return;
    auto t = arenas_.threads.get_mut(*cur);
    if (!t) return;
    auto* act = (*t)->lifecycle.get_if<ThreadActive>();
    if (act == nullptr || act->sched || !act->exec.holds<ExecRunning>()) return;
    current_[cpu.index()].reset();
    act->exec = ExecReady{(*t)->prio.effective()};
    KernelThreadStore ts{&arenas_};
    rq_sync_k(ts, cur->idx);
  }

  /// A yield queues the thread strictly behind its peers (`max(arrival, now) + 1`); a preemption
  /// re-queues it at `now` (Swift `sysThreadYield` / `preempt`).
  void demote_running_to_ready(CpuId cpu, GenId<ThreadTag> tid, bool yield = false) noexcept {
    if (auto* t = arenas_.threads.get_idx_mut(tid.idx)) {
      if (auto* act = t->lifecycle.get_if<ThreadActive>()) {
        act->exec = ExecReady{t->prio.effective()};
        if (yield) {
          const u64 base = act->arrival.ns > now_.ns ? act->arrival.ns : now_.ns;
          act->arrival = Instant{base == ~u64{0} ? base : base + 1u};
        } else {
          act->arrival = now_;
        }
        KernelThreadStore ts{&arenas_};
        rq_sync_k(ts, tid.idx);
      }
    }
    current_[cpu.index()].reset();
  }


  template <HwDevice H>
  Exit schedule_cpu(H&, CpuId cpu) noexcept {
    KernelThreadStore ts{&arenas_};
    // Preempt current thread if a strictly higher priority thread is ready
    if (auto cur = current_[cpu.index()]) {
      Priority cur_prio{0};
      if (const auto* t = arenas_.threads.get_idx(cur->idx)) {
        cur_prio = t->prio.effective();
      }
      if (auto best = rq_best_for(rq_, ts, cpu)) {
        if (auto bk = ts.rq_key(*best); bk && bk->level > cur_prio) {
          demote_running_to_ready(cpu, *cur);
        }
      }
    }

    if (auto cur = current_[cpu.index()]) {
      return ExitRun{*cur};
    }
    if (auto best = rq_best_for(rq_, ts, cpu)) {
      rq_unlink(rq_, ts, *best);
      if (auto* t = arenas_.threads.get_idx_mut(*best)) {
        if (auto* act = t->lifecycle.get_if<ThreadActive>()) {
          act->exec = ExecRunning{cpu, false};
        }
      }
      if (auto gid = arenas_.threads.gen_id(*best)) {
        current_[cpu.index()] = *gid;
        ++cpu_stats_[cpu.index()].context_switches;
        if (auto* t2 = arenas_.threads.get_idx_mut(*best)) {
          ++t2->stats.switches_in;
          t2->stats.last_dispatch_ns = now_.ns;
        }
        CpuStats& cs = cpu_stats_[cpu.index()];
        trace_emit_thread(trace_event::kSchedSwitch, *gid, cs.last_ran, gid->object_id(), 0u);
        cs.last_ran = gid->object_id();
        return ExitRun{*gid};
      }
    }
    return ExitIdle{};
  }

  BootConfig config_{};
  KernelArenas arenas_{};
  ReadyQueues rq_{ReadyQueues::empty()};
  qstd::Array<qstd::Optional<GenId<ThreadTag>>, kMaxCpus> current_{};
  GenId<DomainTag> root_domain_{*SlotIdx<DomainTag>::from_raw(0), Gen<DomainTag>::initial()};
  Instant now_{Instant::zero()};
  // Per-CPU start of the interval being charged to that CPU's running thread (account_running).
  qstd::Array<Instant, kMaxCpus> run_since_{};
  // Observability only (KSTATS): not compared, not cloned. `stats_cpu_` is the CPU inside `entry`.
  qstd::Array<CpuStats, kMaxCpus> cpu_stats_{};
  CpuId stats_cpu_{CpuId::boot()};
  qstd::Optional<u8> halted_{};
  // Set when a charge spends a budget (or a budget changes): throttle_exhausted must look.
  bool spent_check_{false};
  bool lease_rights_lost_{false};  // some LeaseRecord::rights_lost is set
  // Per-CPU pending kick (hw.notify sent, not yet answered by an entry on that CPU).
  qstd::Array<bool, kMaxCpus> kick_{};
  // Tracing (§11.4): sessions recording now, and the GLOBAL sessions. Both are session-slot bitmaps.
  u8 trace_started_{0};
  u8 trace_global_{0};
  // Transient within one entry: sessions whose READABLE / TRACE_OVERFLOW the entry end must announce.
  u8 trace_readable_pending_{0};
  u8 trace_overflow_pending_{0};
  u32 dying_domains_{0};
  // Per-syscall policy enforcement (reset and applied by Kernel::handle_syscall).
  qstd::Optional<SlotIdx<DomainTag>> policy_kill_{};
  u8 policy_kill_byte_{0};
  bool bad_handle_seen_{false};
  // Set when an endpoint, signal or WaitSet may have lost its last reference this entry (a
  // handle closed, or a queued call carrying a copy discarded); `reap_unreachable_waitables`
  // runs before dying-domain teardown advances (Swift `unreachableCheck`). Teardown can raise it
  // after that, so it may carry into the next entry, as in Swift.
  bool unreachable_check_{false};
  u64 part_seq_{0};  // next PartRecord::seq
  qstd::Optional<SlotIdx<DomainTag>> dy_head_{};  // Swift `index.dy`: dying domains, newest first
  qstd::Optional<SlotIdx<ThreadTag>> sw_head_{};  // Swift `index.sw`: suspend waiters, newest first
  u32 draining_loans_{0};
  u32 failed_loans_{0};
  usize failed_loan_cursor_{0};
};


}  // namespace quark::core

// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:frames;

import quark.std;
import quark.abi;
import :hw;

export namespace quark::core {

using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

// ---------------------------------------------------------------------------
// FrameView — 4-state physical frame envelope (FrameReserved is index 0 -> .bss)
// ---------------------------------------------------------------------------
struct FrameReserved {
  constexpr bool operator==(const FrameReserved&) const noexcept = default;
};

struct FrameFree {
  qstd::Optional<SlotIdx<FrameTag>> next_free{};
  constexpr bool operator==(const FrameFree&) const noexcept = default;
};

struct FrameAllocated {
  u16 map_refs{0};
  u16 dma_loans{0};
  u16 sharers{0};
  qstd::Optional<FlushEpoch> pending_flush{};
  constexpr bool operator==(const FrameAllocated&) const noexcept = default;
};

struct FrameDraining {
  FlushEpoch flush_epoch{0};
  constexpr bool operator==(const FrameDraining&) const noexcept = default;
};

using FrameView = qstd::Variant<FrameReserved, FrameFree, FrameAllocated, FrameDraining>;

/// Default flush-completion predicate for `FrameTable::dec_*`: no epoch is ever known `Done`,
/// so any frame with a recorded `pending_flush` drains rather than being freed (fail-closed).
/// The kernel passes `[&](FlushEpoch e) { return hw.flush_status(e) == SyncStatus::Done; }`.
struct FlushNeverKnownDone {
  constexpr bool operator()(FlushEpoch) const noexcept { return false; }
};

static_assert(qstd::is_trivially_destructible_v<FrameView>);
static_assert(qstd::is_trivially_copyable_v<FrameView>);

// ---------------------------------------------------------------------------
// Boot-sized physical FrameTable (move-only, O(1) intrusive freelist)
// ---------------------------------------------------------------------------
class FrameTable {
 public:
  constexpr FrameTable() noexcept = default;
  FrameTable(const FrameTable&) = delete("FrameTable owns live frame freelist metadata and cannot be copied");
  FrameTable& operator=(const FrameTable&) = delete("FrameTable owns live frame freelist metadata and cannot be copied");

  constexpr FrameTable(FrameTable&& other) noexcept
      : frames_(qstd::exchange(other.frames_, qstd::Span<FrameView>{})),
        free_head_(qstd::exchange(other.free_head_, qstd::nullopt)),
        free_count_(qstd::exchange(other.free_count_, 0u)),
        draining_count_(qstd::exchange(other.draining_count_, 0u)),
        granule_(other.granule_),
        peak_used_(qstd::exchange(other.peak_used_, 0u)),
        alloc_failures_(qstd::exchange(other.alloc_failures_, u64{0})) {}

  constexpr FrameTable& operator=(FrameTable&& other) noexcept {
    if (this != &other) {
      frames_ = qstd::exchange(other.frames_, qstd::Span<FrameView>{});
      free_head_ = qstd::exchange(other.free_head_, qstd::nullopt);
      free_count_ = qstd::exchange(other.free_count_, 0u);
      draining_count_ = qstd::exchange(other.draining_count_, 0u);
      granule_ = other.granule_;
      peak_used_ = qstd::exchange(other.peak_used_, 0u);
      alloc_failures_ = qstd::exchange(other.alloc_failures_, u64{0});
    }
    return *this;
  }

  static constexpr FrameTable init(qstd::Span<FrameView> backing, Granule granule) noexcept {
    qstd::Optional<SlotIdx<FrameTag>> head{};
    u32 count = 0;
    usize i = backing.size();
    while (i > 0) {
      --i;
      if (auto idx = SlotIdx<FrameTag>::from_raw(static_cast<u32>(i))) {
        backing[i] = FrameFree{head};
        head = *idx;
        ++count;
      } else {
        backing[i] = FrameReserved{};
      }
    }
    return FrameTable(backing, head, count, granule);
  }

  static constexpr FrameTable restore(qstd::Span<FrameView> backing,
                                      qstd::Optional<SlotIdx<FrameTag>> free_head,
                                      u32 free_count,
                                      Granule granule) noexcept {
    return FrameTable(backing, free_head, free_count, granule);
  }

  /// Restores a cloned table, draining count included (host model checker).
  static constexpr FrameTable restore(qstd::Span<FrameView> backing,
                                      qstd::Optional<SlotIdx<FrameTag>> free_head,
                                      u32 free_count,
                                      u32 draining_count,
                                      Granule granule) noexcept {
    FrameTable t(backing, free_head, free_count, granule);
    t.draining_count_ = draining_count;
    return t;
  }

  constexpr usize capacity() const noexcept { return frames_.size(); }
  constexpr u32 free_count() const noexcept { return free_count_; }
  constexpr u32 draining_count() const noexcept { return draining_count_; }
  constexpr qstd::Optional<SlotIdx<FrameTag>> free_head() const noexcept { return free_head_; }
  constexpr Granule granule() const noexcept { return granule_; }
  constexpr qstd::Span<const FrameView> frames() const noexcept { return frames_; }

  constexpr PhysFrame phys_of(SlotIdx<FrameTag> idx) const noexcept {
    return PhysFrame{PhysAddr{(static_cast<u64>(idx.raw()) + 1ull) * granule_bytes(granule_)}};
  }

  /// Observability (KSTATS): never part of equality or clone state.
  struct Census {
    u32 total{0}, free{0}, allocated{0}, reserved{0}, shared{0}, dma_pinned{0};
  };
  /// O(capacity) census by frame state. `allocated` counts draining frames too (not yet free).
  constexpr Census census() const noexcept {
    Census c{};
    c.total = static_cast<u32>(frames_.size());
    for (usize i = 0; i < frames_.size(); ++i) {
      if (frames_[i].holds<FrameFree>()) ++c.free;
      else if (frames_[i].holds<FrameReserved>()) ++c.reserved;
      else if (frames_[i].holds<FrameDraining>()) ++c.allocated;
      else if (const auto* a = frames_[i].get_if<FrameAllocated>()) {
        ++c.allocated;
        if (a->sharers > 1) ++c.shared;
        if (a->dma_loans > 0) ++c.dma_pinned;
      }
    }
    return c;
  }
  /// Most frames ever in use at once (allocated or draining), sampled at each allocation.
  constexpr u32 peak_used() const noexcept { return peak_used_; }
  constexpr u64 alloc_failures() const noexcept { return alloc_failures_; }

  constexpr qstd::Optional<SlotIdx<FrameTag>> alloc() noexcept {
    if (!free_head_) {
      ++alloc_failures_;
      return qstd::nullopt;
    }
    const SlotIdx<FrameTag> idx = *free_head_;
    const usize i = idx.index();
    const auto* f = frames_[i].get_if<FrameFree>();
    if (f == nullptr) {
      ++alloc_failures_;
      return qstd::nullopt;
    }
    const auto next_free = f->next_free;
    frames_[i] = FrameAllocated{0u, 0u, 1u, qstd::nullopt};
    free_head_ = next_free;
    --free_count_;
    {
      // Reserved frames never enter the free list, so used = capacity - free - reserved; the
      // reserved count is not tracked here, so the peak is of (capacity - free).
      const u32 out = static_cast<u32>(frames_.size()) - free_count_;
      if (out > peak_used_) peak_used_ = out;
    }
    return idx;
  }

  constexpr qstd::Optional<FrameView> get(SlotIdx<FrameTag> idx) const noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) {
      return qstd::nullopt;
    }
    return frames_[i];
  }

  /// Records a pending TLB flush epoch on an allocated frame (keeping the latest epoch).
  constexpr void record_pending_flush(SlotIdx<FrameTag> idx, FlushEpoch ep) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return;
    if (auto* a = frames_[i].get_if<FrameAllocated>()) {
      if (!a->pending_flush || ep.raw > a->pending_flush->raw) {
        a->pending_flush = ep;
      }
    }
  }

  /// Transitions an allocated frame with zero refs into `FrameDraining`.
  constexpr bool begin_drain(SlotIdx<FrameTag> idx, FlushEpoch ep) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return false;
    auto* a = frames_[i].get_if<FrameAllocated>();
    if (a == nullptr || a->sharers != 0 || a->dma_loans != 0 || a->map_refs != 0) {
      return false;
    }
    frames_[i] = FrameDraining{ep};
    ++draining_count_;
    return true;
  }

  /// Completes a frame drain and returns the frame to the free list.
  constexpr bool finish_drain(SlotIdx<FrameTag> idx) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size() || !frames_[i].holds<FrameDraining>()) {
      return false;
    }
    frames_[i] = FrameFree{free_head_};
    free_head_ = idx;
    ++free_count_;
    if (draining_count_ > 0) --draining_count_;
    return true;
  }

  constexpr bool inc_sharer(SlotIdx<FrameTag> idx) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return false;
    auto* a = frames_[i].get_if<FrameAllocated>();
    if (a == nullptr) return false;
    u16 next = 0;
    if (qstd::add_overflow(a->sharers, u16{1}, next)) return false;
    a->sharers = next;
    return true;
  }

  /// Drops one sharer (a Memory page entry). See `release_last_ref` for the zero-ref transition.
  template <typename DoneFn = FlushNeverKnownDone>
  constexpr void dec_sharer(SlotIdx<FrameTag> idx, DoneFn done = {}) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return;
    auto* a = frames_[i].get_if<FrameAllocated>();
    if (a == nullptr) return;
    const u16 next_sharers = (a->sharers > 0) ? static_cast<u16>(a->sharers - 1u) : u16{0};
    if (next_sharers == 0 && a->dma_loans == 0 && a->map_refs == 0) {
      release_last_ref(idx, a->pending_flush, done);
    } else {
      a->sharers = next_sharers;
    }
  }

  constexpr bool inc_dma_loan(SlotIdx<FrameTag> idx) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return false;
    auto* a = frames_[i].get_if<FrameAllocated>();
    if (a == nullptr) return false;
    u16 next = 0;
    if (qstd::add_overflow(a->dma_loans, u16{1}, next)) return false;
    a->dma_loans = next;
    return true;
  }

  template <typename DoneFn = FlushNeverKnownDone>
  constexpr void dec_dma_loan(SlotIdx<FrameTag> idx, DoneFn done = {}) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return;
    auto* a = frames_[i].get_if<FrameAllocated>();
    if (a == nullptr) return;
    const u16 next_loans = (a->dma_loans > 0) ? static_cast<u16>(a->dma_loans - 1u) : u16{0};
    if (a->sharers == 0 && next_loans == 0 && a->map_refs == 0) {
      release_last_ref(idx, a->pending_flush, done);
    } else {
      a->dma_loans = next_loans;
    }
  }

  constexpr bool inc_map_ref(SlotIdx<FrameTag> idx) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return false;
    auto* a = frames_[i].get_if<FrameAllocated>();
    if (a == nullptr) return false;
    u16 next = 0;
    if (qstd::add_overflow(a->map_refs, u16{1}, next)) return false;
    a->map_refs = next;
    return true;
  }

  template <typename DoneFn = FlushNeverKnownDone>
  constexpr void dec_map_ref(SlotIdx<FrameTag> idx, DoneFn done = {}) noexcept {
    const usize i = idx.index();
    if (i >= frames_.size()) return;
    auto* a = frames_[i].get_if<FrameAllocated>();
    if (a == nullptr) return;
    const u16 next_maps = (a->map_refs > 0) ? static_cast<u16>(a->map_refs - 1u) : u16{0};
    if (a->sharers == 0 && a->dma_loans == 0 && next_maps == 0) {
      release_last_ref(idx, a->pending_flush, done);
    } else {
      a->map_refs = next_maps;
    }
  }

  /// Verifies freelist acyclicity, exact free count, and allocated ref invariants.
  constexpr bool check_invariants() const noexcept {
    u32 free_slots = 0;
    u32 draining_slots = 0;
    for (usize i = 0; i < frames_.size(); ++i) {
      if (frames_[i].holds<FrameFree>()) {
        ++free_slots;
      } else if (frames_[i].holds<FrameDraining>()) {
        ++draining_slots;
      } else if (const auto* a = frames_[i].get_if<FrameAllocated>()) {
        if (a->sharers == 0 && a->dma_loans == 0 && a->map_refs == 0) {
          return false;
        }
      }
    }
    if (free_slots != free_count_ || draining_slots != draining_count_) {
      return false;
    }
    u32 walked = 0;
    auto cur = free_head_;
    while (cur) {
      if (walked >= frames_.size()) {
        return false;  // cycle detected
      }
      const usize i = cur->index();
      if (i >= frames_.size()) {
        return false;
      }
      const auto* f = frames_[i].get_if<FrameFree>();
      if (f == nullptr) {
        return false;
      }
      ++walked;
      cur = f->next_free;
    }
    return walked == free_count_;
  }

 private:
  /// Single zero-reference transition shared by every `dec_*` (fail-closed TLB shootdown):
  /// a frame whose last recorded unmap/protect flush epoch is not known `Done` enters
  /// `FrameDraining` instead of the free list. `Kernel::sweep_draining_frames` frees it once the
  /// epoch reports `Done`; a `Failed` epoch keeps it out of circulation permanently.
  template <typename DoneFn>
  constexpr void release_last_ref(SlotIdx<FrameTag> idx,
                                  qstd::Optional<FlushEpoch> pending,
                                  DoneFn& done) noexcept {
    const usize i = idx.index();
    if (pending && !done(*pending)) {
      frames_[i] = FrameDraining{*pending};
      ++draining_count_;
    } else {
      frames_[i] = FrameFree{free_head_};
      free_head_ = idx;
      ++free_count_;
    }
  }

  constexpr FrameTable(qstd::Span<FrameView> frames,
                       qstd::Optional<SlotIdx<FrameTag>> free_head,
                       u32 free_count,
                       Granule granule) noexcept
      : frames_(frames), free_head_(free_head), free_count_(free_count), granule_(granule) {}

  qstd::Span<FrameView> frames_{};
  qstd::Optional<SlotIdx<FrameTag>> free_head_{};
  u32 free_count_{0};
  u32 draining_count_{0};
  Granule granule_{Granule::K4};
  u32 peak_used_{0};
  u64 alloc_failures_{0};
};

}  // namespace quark::core

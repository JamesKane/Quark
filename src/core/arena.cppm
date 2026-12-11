// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:arena;

import quark.std;
import quark.abi;

export namespace quark::core {

using qstd::u32;
using qstd::usize;
using quark::abi::Gen;
using quark::abi::GenId;
using quark::abi::ResolveError;
using quark::abi::ResourceError;
using quark::abi::SlotIdx;

// ---------------------------------------------------------------------------
// 4-state algebraic slot lifecycle
// ---------------------------------------------------------------------------
template <typename Tag>
struct SlotFree {
  Gen<Tag> next_gen;
  qstd::Optional<SlotIdx<Tag>> next_free;
  constexpr bool operator==(const SlotFree&) const noexcept = default;
};

template <typename Tag>
struct SlotOccupied {
  Gen<Tag> gen;
  constexpr bool operator==(const SlotOccupied&) const noexcept = default;
};

template <typename Tag>
struct SlotUnnamed {
  qstd::Optional<Gen<Tag>> next_gen;
  constexpr bool operator==(const SlotUnnamed&) const noexcept = default;
};

struct SlotRetired {
  constexpr bool operator==(const SlotRetired&) const noexcept = default;
};

template <typename Tag>
using SlotState = qstd::Variant<SlotRetired, SlotFree<Tag>, SlotOccupied<Tag>, SlotUnnamed<Tag>>;

// ---------------------------------------------------------------------------
// Slot<T, Tag> envelope (trivially copyable when T is trivially copyable)
// ---------------------------------------------------------------------------
template <typename T, typename Tag>
struct Slot {
  SlotState<Tag> state{SlotRetired{}};
  qstd::Optional<T> item{};

  static constexpr Slot retired() noexcept { return Slot{SlotRetired{}, qstd::nullopt}; }

  constexpr void revoke_handles() noexcept {
    if (const auto* occ = state.template get_if<SlotOccupied<Tag>>()) {
      state = SlotUnnamed<Tag>{occ->gen.next()};
    }
  }

  /// Releases an occupied or unnamed slot. Returns true if returned to free list,
  /// false if already free/retired or generation exhausted (retired).
  constexpr bool release(qstd::Optional<SlotIdx<Tag>> next_free) noexcept {
    qstd::Optional<Gen<Tag>> next{};
    if (const auto* occ = state.template get_if<SlotOccupied<Tag>>()) {
      next = occ->gen.next();
    } else if (const auto* un = state.template get_if<SlotUnnamed<Tag>>()) {
      next = un->next_gen;
    } else {
      return false;
    }
    item.reset();
    if (next) {
      state = SlotFree<Tag>{*next, next_free};
      return true;
    }
    state = SlotRetired{};
    return false;
  }

  constexpr bool operator==(const Slot&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Boot-sized generational Arena<T, Tag> over non-owning Span<Slot<T, Tag>>
// ---------------------------------------------------------------------------
template <typename T, typename Tag>
class Arena {
 public:
  constexpr Arena() noexcept = default;
  Arena(const Arena&) = delete("Arena owns live slot metadata and cannot be copied");
  Arena& operator=(const Arena&) = delete("Arena owns live slot metadata and cannot be copied");

  constexpr Arena(Arena&& other) noexcept
      : slots_(qstd::exchange(other.slots_, qstd::Span<Slot<T, Tag>>{})),
        free_head_(qstd::exchange(other.free_head_, qstd::nullopt)),
        live_(qstd::exchange(other.live_, 0u)),
        high_water_(qstd::exchange(other.high_water_, 0u)),
        peak_live_(qstd::exchange(other.peak_live_, 0u)),
        alloc_failures_(qstd::exchange(other.alloc_failures_, qstd::u64{0})) {}

  constexpr Arena& operator=(Arena&& other) noexcept {
    if (this != &other) {
      slots_ = qstd::exchange(other.slots_, qstd::Span<Slot<T, Tag>>{});
      free_head_ = qstd::exchange(other.free_head_, qstd::nullopt);
      live_ = qstd::exchange(other.live_, 0u);
      high_water_ = qstd::exchange(other.high_water_, 0u);
      peak_live_ = qstd::exchange(other.peak_live_, 0u);
      alloc_failures_ = qstd::exchange(other.alloc_failures_, qstd::u64{0});
    }
    return *this;
  }

  /// Initializes every slot in `backing` onto the O(1) intrusive free list.
  static constexpr Arena init(qstd::Span<Slot<T, Tag>> backing) noexcept {
    qstd::Optional<SlotIdx<Tag>> head{};
    usize i = backing.size();
    while (i > 0) {
      --i;
      if (auto idx = SlotIdx<Tag>::from_raw(static_cast<u32>(i))) {
        backing[i] = Slot<T, Tag>{SlotFree<Tag>{Gen<Tag>::initial(), head}, qstd::nullopt};
        head = *idx;
      } else {
        backing[i] = Slot<T, Tag>::retired();
      }
    }
    return Arena(backing, head, 0u, 0u);
  }

  /// Restores an arena over an already-populated buffer (e.g. host clone).
  static constexpr Arena restore(qstd::Span<Slot<T, Tag>> backing,
                                 qstd::Optional<SlotIdx<Tag>> free_head,
                                 u32 live,
                                 u32 high_water) noexcept {
    return Arena(backing, free_head, live, high_water);
  }

  constexpr usize capacity() const noexcept { return slots_.size(); }
  constexpr u32 live_count() const noexcept { return live_; }
  constexpr u32 high_water() const noexcept { return high_water_; }
  /// Observability (KSTATS): never part of equality or clone state.
  constexpr u32 peak_live() const noexcept { return peak_live_; }
  constexpr qstd::u64 alloc_failures() const noexcept { return alloc_failures_; }

  /// O(capacity) census by slot state, for KSTATS.
  struct Census { u32 occupied{0}; u32 unnamed{0}; u32 retired{0}; };
  constexpr Census census() const noexcept {
    Census c{};
    for (usize i = 0; i < slots_.size(); ++i) {
      if (slots_[i].state.template holds<SlotOccupied<Tag>>()) ++c.occupied;
      else if (slots_[i].state.template holds<SlotUnnamed<Tag>>()) ++c.unnamed;
      else if (slots_[i].state.template holds<SlotRetired>()) ++c.retired;
    }
    return c;
  }
  constexpr qstd::Optional<SlotIdx<Tag>> free_head() const noexcept { return free_head_; }
  constexpr qstd::Span<const Slot<T, Tag>> slots() const noexcept { return slots_; }

  constexpr bool live_above_high_water() const noexcept {
    for (usize i = static_cast<usize>(high_water_); i < slots_.size(); ++i) {
      if (slots_[i].item.has_value()) {
        return true;
      }
    }
    return false;
  }

  /// O(1) allocation from the intrusive free list.
  constexpr qstd::Expected<GenId<Tag>, ResourceError> alloc(T value) noexcept {
    if (!free_head_) {
      ++alloc_failures_;
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    const SlotIdx<Tag> idx = *free_head_;
    const usize i = idx.index();
    const auto* f = slots_[i].state.template get_if<SlotFree<Tag>>();
    if (f == nullptr) {
      ++alloc_failures_;
      return qstd::Unexpected{ResourceError::ArenaExhausted};
    }
    const Gen<Tag> gen = f->next_gen;
    const auto next_free = f->next_free;
    slots_[i] = Slot<T, Tag>{SlotOccupied<Tag>{gen}, qstd::move(value)};
    free_head_ = next_free;
    ++live_;
    if (live_ > peak_live_) peak_live_ = live_;
    const u32 hw = idx.raw() + 1u;
    if (hw > high_water_) {
      high_water_ = hw;
    }
    return GenId<Tag>{idx, gen};
  }

  /// Resolves a generational handle against `.occupied`.
  constexpr qstd::Expected<const T*, ResolveError> get(GenId<Tag> id) const noexcept {
    const usize i = id.idx.index();
    if (i >= slots_.size()) {
      return qstd::Unexpected{ResolveError::OutOfBounds};
    }
    const auto& slot = slots_[i];
    if (const auto* occ = slot.state.template get_if<SlotOccupied<Tag>>();
        occ != nullptr && occ->gen == id.gen && slot.item.has_value()) {
      return &slot.item.value();
    }
    return qstd::Unexpected{ResolveError::Revoked};
  }

  constexpr qstd::Expected<T*, ResolveError> get_mut(GenId<Tag> id) noexcept {
    const usize i = id.idx.index();
    if (i >= slots_.size()) {
      return qstd::Unexpected{ResolveError::OutOfBounds};
    }
    auto& slot = slots_[i];
    if (const auto* occ = slot.state.template get_if<SlotOccupied<Tag>>();
        occ != nullptr && occ->gen == id.gen && slot.item.has_value()) {
      return &slot.item.value();
    }
    return qstd::Unexpected{ResolveError::Revoked};
  }

  /// Returns mutable pointer if `id` names the current occupied record OR the
  /// unnamed record revoked from `id.gen`.
  constexpr T* named_mut(GenId<Tag> id) noexcept {
    const usize i = id.idx.index();
    if (i >= slots_.size()) {
      return nullptr;
    }
    auto& slot = slots_[i];
    if (!slot.item.has_value()) {
      return nullptr;
    }
    if (const auto* occ = slot.state.template get_if<SlotOccupied<Tag>>()) {
      return (occ->gen == id.gen) ? &slot.item.value() : nullptr;
    }
    if (const auto* un = slot.state.template get_if<SlotUnnamed<Tag>>()) {
      return (id.gen.next() == un->next_gen) ? &slot.item.value() : nullptr;
    }
    return nullptr;
  }

  constexpr bool names(GenId<Tag> id) const noexcept {
    const usize i = id.idx.index();
    if (i >= slots_.size()) {
      return false;
    }
    const auto& slot = slots_[i];
    if (const auto* occ = slot.state.template get_if<SlotOccupied<Tag>>()) {
      return occ->gen == id.gen;
    }
    if (const auto* un = slot.state.template get_if<SlotUnnamed<Tag>>()) {
      return id.gen.next() == un->next_gen;
    }
    return false;
  }

  /// Accesses a live record (`occupied` or `unnamed`) by counted internal `SlotIdx`.
  constexpr const T* get_idx(SlotIdx<Tag> idx) const noexcept {
    const usize i = idx.index();
    if (i >= slots_.size() || !slots_[i].item.has_value()) {
      return nullptr;
    }
    return &slots_[i].item.value();
  }

  constexpr T* get_idx_mut(SlotIdx<Tag> idx) noexcept {
    const usize i = idx.index();
    if (i >= slots_.size() || !slots_[i].item.has_value()) {
      return nullptr;
    }
    return &slots_[i].item.value();
  }

  /// The object id the slot's live object has, also once its handles were revoked (an `unnamed`
  /// slot: its generation has advanced). 0 when the slot holds nothing or its generation is spent.
  constexpr qstd::u64 object_id_any(SlotIdx<Tag> idx) const noexcept {
    const usize i = idx.index();
    if (i >= slots_.size()) return 0;
    if (const auto* occ = slots_[i].state.template get_if<SlotOccupied<Tag>>()) {
      return GenId<Tag>{idx, occ->gen}.object_id();
    }
    if (const auto* un = slots_[i].state.template get_if<SlotUnnamed<Tag>>(); un && un->next_gen) {
      return static_cast<qstd::u64>(idx.raw()) | (static_cast<qstd::u64>(un->next_gen->raw() - 1u) << 32u);
    }
    return 0;
  }

  constexpr qstd::Optional<GenId<Tag>> gen_id(SlotIdx<Tag> idx) const noexcept {
    const usize i = idx.index();
    if (i >= slots_.size()) {
      return qstd::nullopt;
    }
    if (const auto* occ = slots_[i].state.template get_if<SlotOccupied<Tag>>()) {
      return GenId<Tag>{idx, occ->gen};
    }
    return qstd::nullopt;
  }

  /// Revokes all handles (`occupied -> unnamed`) without freeing the record.
  constexpr void revoke_handles(SlotIdx<Tag> idx) noexcept {
    const usize i = idx.index();
    if (i < slots_.size()) {
      slots_[i].revoke_handles();
    }
  }

  /// Releases a live (`occupied` or `unnamed`) slot back to the free list (or `.retired`).
  constexpr void release(SlotIdx<Tag> idx) noexcept {
    const usize i = idx.index();
    if (i >= slots_.size()) {
      return;
    }
    if (slots_[i].state.template holds<SlotFree<Tag>>() ||
        slots_[i].state.template holds<SlotRetired>()) {
      return;
    }
    if (slots_[i].release(free_head_)) {
      free_head_ = idx;
    }
    if (live_ > 0) {
      --live_;
    }
  }

 private:
  constexpr Arena(qstd::Span<Slot<T, Tag>> slots,
                  qstd::Optional<SlotIdx<Tag>> free_head,
                  u32 live,
                  u32 high_water) noexcept
      : slots_(slots), free_head_(free_head), live_(live), high_water_(high_water) {}

  qstd::Span<Slot<T, Tag>> slots_{};
  qstd::Optional<SlotIdx<Tag>> free_head_{};
  u32 live_{0};
  u32 high_water_{0};
  u32 peak_live_{0};
  qstd::u64 alloc_failures_{0};
};

}  // namespace quark::core

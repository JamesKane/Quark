// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:range_tree;

import quark.std;
import quark.abi;

export namespace quark::core {

using qstd::i16;
using qstd::u8;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

// ---------------------------------------------------------------------------
// Intrusive Augmented AVL Range Tree types
// ---------------------------------------------------------------------------
struct RangeEntryRegion {
  SlotIdx<RegionTag> id;
  constexpr bool operator==(const RangeEntryRegion&) const noexcept = default;
};

struct RangeEntryMapping {
  SlotIdx<MapRecTag> id;
  constexpr bool operator==(const RangeEntryMapping&) const noexcept = default;
};

using RangeEntry = qstd::Variant<RangeEntryRegion, RangeEntryMapping>;

struct RangeLink {
  qstd::Optional<RangeEntry> left{};
  qstd::Optional<RangeEntry> right{};
  qstd::Optional<RangeEntry> up{};
  u8 height{0};
  u32 gap{0};
  u32 max_gap{0};

  static constexpr RangeLink empty() noexcept { return RangeLink{}; }
  static constexpr RangeLink leaf(qstd::Optional<RangeEntry> parent) noexcept {
    return RangeLink{qstd::nullopt, qstd::nullopt, parent, 1u, 0u, 0u};
  }
  constexpr bool operator==(const RangeLink&) const noexcept = default;
};

static_assert(qstd::is_trivially_copyable_v<RangeEntry>);
static_assert(qstd::is_trivially_copyable_v<RangeLink>);

// Concept decoupling AVL operations from KernelArenas for zero-vtable static dispatch
template <typename S>
concept RangeStore = requires(S& s, const S& cs, SlotIdx<RegionTag> reg, RangeEntry e,
                              qstd::Optional<RangeEntry> opt_e) {
  { cs.granule() } -> qstd::SameAs<Granule>;
  { cs.region_range(reg) } -> qstd::SameAs<qstd::Optional<VaRange>>;
  { cs.region_root(reg) } -> qstd::SameAs<qstd::Optional<RangeEntry>>;
  { s.set_region_root(reg, opt_e) };
  { cs.entry_range(e) } -> qstd::SameAs<qstd::Optional<VaRange>>;
  { cs.entry_link(e) } -> qstd::SameAs<RangeLink>;
  { s.entry_link_mut(e) } -> qstd::SameAs<RangeLink*>;
};

namespace detail {

constexpr u32 clamp_pages_u32(u64 pages) noexcept {
  return (pages > 0xFFFF'FFFFull) ? 0xFFFF'FFFFu : static_cast<u32>(pages);
}

template <RangeStore S>
constexpr i16 rl_height(const S& s, qstd::Optional<RangeEntry> e) noexcept {
  return e ? static_cast<i16>(s.entry_link(*e).height) : i16{0};
}

template <RangeStore S>
constexpr u32 rl_max_gap(const S& s, qstd::Optional<RangeEntry> e) noexcept {
  return e ? s.entry_link(*e).max_gap : u32{0};
}

template <RangeStore S>
constexpr RangeEntry rl_leftmost(const S& s, RangeEntry start) noexcept {
  RangeEntry e = start;
  while (auto l = s.entry_link(e).left) {
    e = *l;
  }
  return e;
}

template <RangeStore S>
constexpr RangeEntry rl_rightmost(const S& s, RangeEntry start) noexcept {
  RangeEntry e = start;
  while (auto r = s.entry_link(e).right) {
    e = *r;
  }
  return e;
}

template <RangeStore S>
constexpr void rl_update(S& s, RangeEntry e) noexcept {
  const RangeLink l = s.entry_link(e);
  const i16 lh = rl_height(s, l.left);
  const i16 rh = rl_height(s, l.right);
  const u8 h = static_cast<u8>(1 + (lh > rh ? lh : rh));
  const u32 mg_l = rl_max_gap(s, l.left);
  const u32 mg_r = rl_max_gap(s, l.right);
  const u32 mg0 = (l.gap > mg_l) ? l.gap : mg_l;
  const u32 mg = (mg0 > mg_r) ? mg0 : mg_r;
  if (auto* link = s.entry_link_mut(e)) {
    link->height = h;
    link->max_gap = mg;
  }
}

template <RangeStore S>
constexpr void rl_update_path(S& s, RangeEntry e) noexcept {
  qstd::Optional<RangeEntry> cur{e};
  while (cur) {
    rl_update(s, *cur);
    cur = s.entry_link(*cur).up;
  }
}

template <RangeStore S>
constexpr void rl_replace_child(S& s,
                                SlotIdx<RegionTag> reg,
                                qstd::Optional<RangeEntry> parent,
                                RangeEntry old_child,
                                qstd::Optional<RangeEntry> new_child) noexcept {
  if (parent) {
    const bool was_left = (s.entry_link(*parent).left == qstd::Optional<RangeEntry>{old_child});
    if (auto* pl = s.entry_link_mut(*parent)) {
      if (was_left) {
        pl->left = new_child;
      } else {
        pl->right = new_child;
      }
    }
  } else {
    s.set_region_root(reg, new_child);
  }
  if (new_child) {
    if (auto* nl = s.entry_link_mut(*new_child)) {
      nl->up = parent;
    }
  }
}

template <RangeStore S>
constexpr RangeEntry rl_rotate_left(S& s, SlotIdx<RegionTag> reg, RangeEntry x) noexcept {
  auto y_opt = s.entry_link(x).right;
  if (!y_opt) return x;
  const RangeEntry y = *y_opt;
  const auto t = s.entry_link(y).left;
  const auto p = s.entry_link(x).up;
  if (auto* xl = s.entry_link_mut(x)) xl->right = t;
  if (t) {
    if (auto* tl = s.entry_link_mut(*t)) tl->up = x;
  }
  if (auto* yl = s.entry_link_mut(y)) yl->left = x;
  if (auto* xl = s.entry_link_mut(x)) xl->up = y;
  rl_replace_child(s, reg, p, x, y);
  rl_update(s, x);
  rl_update(s, y);
  return y;
}

template <RangeStore S>
constexpr RangeEntry rl_rotate_right(S& s, SlotIdx<RegionTag> reg, RangeEntry x) noexcept {
  auto y_opt = s.entry_link(x).left;
  if (!y_opt) return x;
  const RangeEntry y = *y_opt;
  const auto t = s.entry_link(y).right;
  const auto p = s.entry_link(x).up;
  if (auto* xl = s.entry_link_mut(x)) xl->left = t;
  if (t) {
    if (auto* tl = s.entry_link_mut(*t)) tl->up = x;
  }
  if (auto* yl = s.entry_link_mut(y)) yl->right = x;
  if (auto* xl = s.entry_link_mut(x)) xl->up = y;
  rl_replace_child(s, reg, p, x, y);
  rl_update(s, x);
  rl_update(s, y);
  return y;
}

template <RangeStore S>
constexpr RangeEntry rl_balance(S& s, SlotIdx<RegionTag> reg, RangeEntry n) noexcept {
  const RangeLink l = s.entry_link(n);
  const i16 bal = static_cast<i16>(rl_height(s, l.left) - rl_height(s, l.right));
  if (bal > 1) {
    if (l.left) {
      const RangeLink cl = s.entry_link(*l.left);
      if (rl_height(s, cl.left) < rl_height(s, cl.right)) {
        (void)rl_rotate_left(s, reg, *l.left);
      }
    }
    return rl_rotate_right(s, reg, n);
  }
  if (bal < -1) {
    if (l.right) {
      const RangeLink cl = s.entry_link(*l.right);
      if (rl_height(s, cl.right) < rl_height(s, cl.left)) {
        (void)rl_rotate_right(s, reg, *l.right);
      }
    }
    return rl_rotate_left(s, reg, n);
  }
  return n;
}

template <RangeStore S>
constexpr void rl_retrace(S& s, SlotIdx<RegionTag> reg, qstd::Optional<RangeEntry> from) noexcept {
  auto cur = from;
  while (cur) {
    rl_update(s, *cur);
    const RangeEntry top = rl_balance(s, reg, *cur);
    cur = s.entry_link(top).up;
  }
}

}  // namespace detail

template <RangeStore S>
constexpr qstd::Optional<RangeEntry> range_entry_next(const S& s, RangeEntry e) noexcept {
  if (auto r = s.entry_link(e).right) {
    return detail::rl_leftmost(s, *r);
  }
  RangeEntry c = e;
  while (auto p = s.entry_link(c).up) {
    if (s.entry_link(*p).left == qstd::Optional<RangeEntry>{c}) {
      return *p;
    }
    c = *p;
  }
  return qstd::nullopt;
}

template <RangeStore S>
constexpr qstd::Optional<RangeEntry> range_entry_prev(const S& s, RangeEntry e) noexcept {
  if (auto l = s.entry_link(e).left) {
    return detail::rl_rightmost(s, *l);
  }
  RangeEntry c = e;
  while (auto p = s.entry_link(c).up) {
    if (s.entry_link(*p).right == qstd::Optional<RangeEntry>{c}) {
      return *p;
    }
    c = *p;
  }
  return qstd::nullopt;
}

template <RangeStore S>
constexpr qstd::Optional<RangeEntry> range_first_ending_after(
    const S& s, SlotIdx<RegionTag> reg, Va x) noexcept {
  auto cur = s.region_root(reg);
  qstd::Optional<RangeEntry> best{};
  while (cur) {
    if (auto r = s.entry_range(*cur); r && r->end() > x) {
      best = *cur;
      cur = s.entry_link(*cur).left;
    } else {
      cur = s.entry_link(*cur).right;
    }
  }
  return best;
}

template <RangeStore S>
constexpr bool range_has_overlap(const S& s, SlotIdx<RegionTag> reg, VaRange candidate) noexcept {
  auto e = range_first_ending_after(s, reg, candidate.base);
  if (!e) return false;
  auto r = s.entry_range(*e);
  return r && r->overlaps(candidate);
}

/// O(log N) first-fit gap search using augmented `max_gap`.
/// Rejects zero or non-granule-aligned `len` so returned ranges never overlap adjacent entries.
template <RangeStore S>
constexpr qstd::Optional<VaRange> range_find_gap(
    const S& s, SlotIdx<RegionTag> reg, u64 len) noexcept {
  auto reg_range = s.region_range(reg);
  const u64 gran = granule_bytes(s.granule());
  if (!reg_range || len == 0 || (len & (gran - 1u)) != 0) return qstd::nullopt;
  const u64 pages = len / gran;
  if (pages > 0xFFFF'FFFFull) return qstd::nullopt;
  const u32 need = static_cast<u32>(pages);
  auto root = s.region_root(reg);

  if (detail::rl_max_gap(s, root) >= need && root) {
    RangeEntry cur = *root;
    for (;;) {
      const RangeLink l = s.entry_link(cur);
      if (detail::rl_max_gap(s, l.left) >= need) {
        if (!l.left) return qstd::nullopt;
        cur = *l.left;
      } else if (l.gap >= need) {
        Va start = reg_range->base;
        if (auto p = range_entry_prev(s, cur)) {
          auto pr = s.entry_range(*p);
          if (!pr) return qstd::nullopt;
          start = pr->end();
        }
        return VaRange::create(start, len);
      } else {
        if (!l.right) return qstd::nullopt;
        cur = *l.right;
      }
    }
  }

  Va cursor = reg_range->base;
  if (root) {
    auto rr = s.entry_range(detail::rl_rightmost(s, *root));
    if (!rr) return qstd::nullopt;
    cursor = rr->end();
  }
  if (auto end = cursor.checked_add(len); end && *end <= reg_range->end()) {
    return VaRange::create(cursor, len);
  }
  return qstd::nullopt;
}

template <RangeStore S>
constexpr void range_refresh_gap(S& s, SlotIdx<RegionTag> reg, RangeEntry e) noexcept {
  auto range = s.entry_range(e);
  auto reg_range = s.region_range(reg);
  if (!range || !reg_range) return;
  Va prev_end = reg_range->base;
  if (auto p = range_entry_prev(s, e)) {
    if (auto pr = s.entry_range(*p)) {
      prev_end = pr->end();
    }
  }
  const u64 gap_pages = (range->base - prev_end) / granule_bytes(s.granule());
  if (auto* link = s.entry_link_mut(e)) {
    link->gap = detail::clamp_pages_u32(gap_pages);
  }
  detail::rl_update_path(s, e);
}

template <RangeStore S>
constexpr void range_insert_entry(S& s, SlotIdx<RegionTag> reg, RangeEntry new_entry) noexcept {
  auto new_range = s.entry_range(new_entry);
  if (!new_range) return;
  const Va base = new_range->base;
  qstd::Optional<RangeEntry> parent{};
  auto cur = s.region_root(reg);
  bool go_left = false;
  while (cur) {
    parent = *cur;
    auto cr = s.entry_range(*cur);
    go_left = cr && (base < cr->base);
    cur = go_left ? s.entry_link(*cur).left : s.entry_link(*cur).right;
  }
  if (auto* nl = s.entry_link_mut(new_entry)) {
    *nl = RangeLink::leaf(parent);
  }
  if (parent) {
    if (auto* pl = s.entry_link_mut(*parent)) {
      if (go_left) {
        pl->left = new_entry;
      } else {
        pl->right = new_entry;
      }
    }
  } else {
    s.set_region_root(reg, new_entry);
  }
  detail::rl_retrace(s, reg, parent);
  range_refresh_gap(s, reg, new_entry);
  if (auto succ = range_entry_next(s, new_entry)) {
    range_refresh_gap(s, reg, *succ);
  }
}

template <RangeStore S>
constexpr void range_remove_entry(S& s, SlotIdx<RegionTag> reg, RangeEntry target) noexcept {
  const auto next = range_entry_next(s, target);
  const RangeLink z = s.entry_link(target);
  qstd::Optional<RangeEntry> retrace_from{};

  if (!z.left) {
    detail::rl_replace_child(s, reg, z.up, target, z.right);
    retrace_from = z.up;
  } else if (!z.right) {
    detail::rl_replace_child(s, reg, z.up, target, z.left);
    retrace_from = z.up;
  } else {
    const RangeEntry l = *z.left;
    const RangeEntry r = *z.right;
    const RangeEntry succ = detail::rl_leftmost(s, r);
    const RangeLink sl = s.entry_link(succ);
    if (sl.up == qstd::Optional<RangeEntry>{target}) {
      retrace_from = succ;
    } else {
      const auto sp = sl.up;
      if (sp) {
        if (auto* spl = s.entry_link_mut(*sp)) spl->left = sl.right;
      }
      if (sl.right) {
        if (auto* srl = s.entry_link_mut(*sl.right)) srl->up = sp;
      }
      if (auto* sucl = s.entry_link_mut(succ)) sucl->right = r;
      if (auto* rl = s.entry_link_mut(r)) rl->up = succ;
      retrace_from = sp;
    }
    if (auto* sucl = s.entry_link_mut(succ)) sucl->left = l;
    if (auto* ll = s.entry_link_mut(l)) ll->up = succ;
    detail::rl_replace_child(s, reg, z.up, target, succ);
  }

  if (auto* tl = s.entry_link_mut(target)) {
    *tl = RangeLink::empty();
  }
  detail::rl_retrace(s, reg, retrace_from);
  if (next) {
    range_refresh_gap(s, reg, *next);
  }
}

namespace detail {

template <RangeStore S>
constexpr qstd::Optional<u8> check_subtree(const S& s,
                                           SlotIdx<RegionTag> reg,
                                           VaRange parent_range,
                                           qstd::Optional<RangeEntry> node,
                                           qstd::Optional<RangeEntry> parent_of_node,
                                           u32 depth,
                                           Va& prev_end) noexcept {
  if (!node) return u8{0};
  if (depth > 64) return qstd::nullopt;
  auto range = s.entry_range(*node);
  if (!range) return qstd::nullopt;
  const RangeLink link = s.entry_link(*node);
  if (link.up != parent_of_node) return qstd::nullopt;

  auto lh = check_subtree(s, reg, parent_range, link.left, *node, depth + 1u, prev_end);
  if (!lh) return qstd::nullopt;
  if (range->base < prev_end || !parent_range.contains(*range)) return qstd::nullopt;

  const u32 expected_gap = clamp_pages_u32((range->base - prev_end) / granule_bytes(s.granule()));
  if (link.gap != expected_gap) return qstd::nullopt;
  prev_end = range->end();

  auto rh = check_subtree(s, reg, parent_range, link.right, *node, depth + 1u, prev_end);
  if (!rh) return qstd::nullopt;

  const u8 height = static_cast<u8>(1u + (*lh > *rh ? *lh : *rh));
  const u32 mg_l = rl_max_gap(s, link.left);
  const u32 mg_r = rl_max_gap(s, link.right);
  const u32 mg0 = (link.gap > mg_l) ? link.gap : mg_l;
  const u32 max_gap = (mg0 > mg_r) ? mg0 : mg_r;
  const u8 diff = (*lh >= *rh) ? static_cast<u8>(*lh - *rh) : static_cast<u8>(*rh - *lh);
  if (diff > 1u || link.height != height || link.max_gap != max_gap) {
    return qstd::nullopt;
  }
  return height;
}

}  // namespace detail

/// Full AVL invariant verification: BST order, parent links, containment, gap, height, balance, max_gap.
template <RangeStore S>
constexpr bool range_check_invariants(const S& s, SlotIdx<RegionTag> reg) noexcept {
  auto reg_range = s.region_range(reg);
  if (!reg_range) return false;
  Va prev_end = reg_range->base;
  return detail::check_subtree(s, reg, *reg_range, s.region_root(reg), qstd::nullopt, 0u, prev_end)
      .has_value();
}

}  // namespace quark::core

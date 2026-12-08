// SPDX-License-Identifier: BSD-2-Clause
#include "qtest.hpp"

import quark.std;

namespace {

enum class TestFlag : qstd::u8 {
  A = 1u << 0,
  B = 1u << 1,
  C = 1u << 2,
};

struct MoveOnly {
  int value{0};
  int moves{0};

  constexpr MoveOnly() noexcept = default;
  constexpr explicit MoveOnly(int v) noexcept : value(v), moves(0) {}
  MoveOnly(const MoveOnly&) = delete("MoveOnly cannot be copied");
  MoveOnly& operator=(const MoveOnly&) = delete("MoveOnly cannot be copied");
  constexpr MoveOnly(MoveOnly&& o) noexcept : value(o.value), moves(o.moves + 1) { o.value = -1; }
  constexpr MoveOnly& operator=(MoveOnly&& o) noexcept {
    value = o.value;
    moves = o.moves + 1;
    o.value = -1;
    return *this;
  }
  constexpr bool operator==(const MoveOnly& o) const noexcept { return value == o.value; }
};

struct Counted {
  int* drops{nullptr};
  int value{0};

  Counted() noexcept = default;
  Counted(int* d, int v) noexcept : drops(d), value(v) {}
  Counted(const Counted& o) noexcept : drops(o.drops), value(o.value) {}
  Counted(Counted&& o) noexcept : drops(o.drops), value(o.value) { o.drops = nullptr; }
  Counted& operator=(const Counted& o) noexcept {
    drops = o.drops;
    value = o.value;
    return *this;
  }
  Counted& operator=(Counted&& o) noexcept {
    drops = o.drops;
    value = o.value;
    o.drops = nullptr;
    return *this;
  }
  ~Counted() noexcept {
    if (drops != nullptr) {
      ++(*drops);
    }
  }
  bool operator==(const Counted& o) const noexcept { return value == o.value; }
};

// Triviality & constinit global storage guarantees (Issue #1)
static_assert(qstd::is_trivially_destructible_v<qstd::Optional<qstd::u32>>);
static_assert(qstd::is_trivially_copyable_v<qstd::Optional<qstd::u32>>);
static_assert(qstd::is_trivially_destructible_v<qstd::Expected<qstd::u32, int>>);
static_assert(qstd::is_trivially_copyable_v<qstd::Expected<qstd::u32, int>>);
static_assert(qstd::is_trivially_destructible_v<qstd::Expected<void, int>>);
static_assert(qstd::is_trivially_copyable_v<qstd::Expected<void, int>>);
static_assert(qstd::is_trivially_destructible_v<qstd::Variant<int, char>>);
static_assert(qstd::is_trivially_copyable_v<qstd::Variant<int, char>>);

constinit qstd::Optional<qstd::u32> g_constinit_opt{};
constinit qstd::Variant<int, char> g_constinit_var{42};

// Move-only constraints (Issue #2)
static_assert(!qstd::is_copy_constructible_v<qstd::Optional<MoveOnly>>);
static_assert(!qstd::is_copy_assignable_v<qstd::Optional<MoveOnly>>);
static_assert(qstd::is_move_constructible_v<qstd::Optional<MoveOnly>>);
static_assert(qstd::is_move_assignable_v<qstd::Optional<MoveOnly>>);

static_assert(!qstd::is_copy_constructible_v<qstd::Variant<int, MoveOnly>>);
static_assert(!qstd::is_copy_assignable_v<qstd::Variant<int, MoveOnly>>);
static_assert(qstd::is_move_constructible_v<qstd::Variant<int, MoveOnly>>);
static_assert(qstd::is_move_assignable_v<qstd::Variant<int, MoveOnly>>);

static_assert(!qstd::is_copy_constructible_v<qstd::Expected<MoveOnly, int>>);
static_assert(qstd::is_move_constructible_v<qstd::Expected<MoveOnly, int>>);

// Compile-time constexpr verification of freestanding qstd primitives & assignments
constexpr bool verify_constexpr_qstd() noexcept {
  // BitFlags
  qstd::BitFlags<TestFlag> f = qstd::BitFlags<TestFlag>(TestFlag::A) | TestFlag::C;
  if (!f.contains(TestFlag::A) || f.contains(TestFlag::B) || !f.contains(TestFlag::C)) {
    return false;
  }
  if ((f.without(TestFlag::A)).raw() != static_cast<qstd::u8>(TestFlag::C)) {
    return false;
  }

  // Optional copy/move/assign
  qstd::Optional<qstd::u32> empty{};
  qstd::Optional<qstd::u32> some{42u};
  if (empty.has_value() || !some.has_value() || *some != 42u || empty.value_or(7u) != 7u) {
    return false;
  }
  empty = some;
  if (!empty || *empty != 42u) {
    return false;
  }
  empty.reset();
  if (empty.has_value()) {
    return false;
  }

  // Expected<T, E> and Expected<void, E> assignment paths
  qstd::Expected<qstd::u32, int> ok{99u};
  qstd::Expected<qstd::u32, int> err{qstd::Unexpected{-5}};
  if (!ok || *ok != 99u || err || err.error() != -5) {
    return false;
  }
  ok = err;
  if (ok.has_value() || ok.error() != -5) {
    return false;
  }
  ok = qstd::Expected<qstd::u32, int>{123u};
  if (!ok || *ok != 123u) {
    return false;
  }

  qstd::Expected<void, int> vok{};
  qstd::Expected<void, int> verr{qstd::Unexpected{-9}};
  vok = verr;
  if (vok.has_value() || vok.error() != -9) {
    return false;
  }

  // Variant + Overloaded + visit + assignment
  using V = qstd::Variant<qstd::u32, qstd::u64, bool>;
  V v1{qstd::u32{10}};
  V v2{qstd::u64{20}};
  v1 = v2;
  if (!v1.holds<qstd::u64>() || v1.get<qstd::u64>() != 20) {
    return false;
  }
  v1 = true;
  const qstd::u64 sum =
      qstd::visit(qstd::Overloaded{
                      [](qstd::u32 x) noexcept -> qstd::u64 { return x; },
                      [](qstd::u64 x) noexcept -> qstd::u64 { return x * 2; },
                      [](bool b) noexcept -> qstd::u64 { return b ? 1 : 0; },
                  },
                  v1) +
      qstd::visit(qstd::Overloaded{
                      [](qstd::u32 x) noexcept -> qstd::u64 { return x; },
                      [](qstd::u64 x) noexcept -> qstd::u64 { return x * 2; },
                      [](bool b) noexcept -> qstd::u64 { return b ? 1 : 0; },
                  },
                  v2);
  if (sum != 41) {
    return false;
  }

  // Move-only Variant::get and Variant::visit must move, not copy
  using MV = qstd::Variant<int, MoveOnly>;
  MV mv1{MoveOnly{77}};
  MoveOnly extracted = qstd::move(mv1).get<MoveOnly>();
  if (extracted.value != 77 || mv1.get<MoveOnly>().value != -1) {
    return false;
  }
  MV mv2{MoveOnly{88}};
  const int visited = qstd::move(mv2).visit(qstd::Overloaded{
      [](int x) noexcept { return x; },
      [](MoveOnly&& m) noexcept {
        MoveOnly owned = qstd::move(m);
        return owned.value;
      },
  });
  if (visited != 88 || mv2.get<MoveOnly>().value != -1) {
    return false;
  }

  // Bit ops
  if (!qstd::has_single_bit(4096u) || qstd::has_single_bit(0u) || qstd::popcount(0xF0F0u) != 8u) {
    return false;
  }
  if (qstd::countr_zero(8u) != 3u || qstd::countl_zero(qstd::u64{1} << 63u) != 0u) {
    return false;
  }
  return true;
}

static_assert(verify_constexpr_qstd(), "qstd constexpr primitives failed");

}  // namespace

QTEST(constinit_globals_work) {
  QEXPECT(!g_constinit_opt.has_value());
  QEXPECT(g_constinit_var.holds<int>() && g_constinit_var.get<int>() == 42);
}

QTEST(array_and_span_subspan) {
  qstd::Array<qstd::u32, 4> arr{10, 20, 30, 40};
  qstd::Span<qstd::u32> sp(arr);
  QEXPECT(sp.size() == 4);
  auto sub = sp.subspan(1, 2);
  QEXPECT(sub.size() == 2);
  QEXPECT(sub[0] == 20);
  QEXPECT(sub[1] == 30);
  sub[0] = 99;
  QEXPECT(arr[1] == 99);
}

QTEST(optional_and_expected_lifecycle) {
  int drops = 0;
  {
    qstd::Optional<Counted> opt{Counted{&drops, 7}};
    QEXPECT(opt.has_value());
    QEXPECT(opt->value == 7);
    opt.reset();
    QEXPECT(drops == 1);
    QEXPECT(!opt.has_value());
  }
  QEXPECT(drops == 1);

  {
    qstd::Expected<Counted, int> e{Counted{&drops, 11}};
    QEXPECT(e.has_value());
    QEXPECT(e.value().value == 11);
    e = qstd::Unexpected{42};
    QEXPECT(drops == 2);
    QEXPECT(!e.has_value());
    QEXPECT(e.error() == 42);
  }
  QEXPECT(drops == 2);
}

QTEST(variant_destroys_active_alternative) {
  int drops = 0;
  using Var = qstd::Variant<int, Counted>;
  {
    Var v{Counted{&drops, 123}};
    QEXPECT(v.holds<Counted>());
    QEXPECT(v.get<Counted>().value == 123);
    v = 55;
    QEXPECT(drops == 1);
    QEXPECT(v.holds<int>());
    QEXPECT(*v.get_if<int>() == 55);
    QEXPECT(v.get_if<Counted>() == nullptr);
  }
  QEXPECT(drops == 1);
}

QTEST(move_only_variant_and_optional_runtime) {
  qstd::Optional<MoveOnly> opt{MoveOnly{55}};
  MoveOnly taken = qstd::move(opt).value();
  QEXPECT(taken.value == 55);
  QEXPECT(opt->value == -1);

  qstd::Variant<int, MoveOnly> var{MoveOnly{66}};
  MoveOnly moved = qstd::move(var).get<1>();
  QEXPECT(moved.value == 66);
  QEXPECT(var.get<1>().value == -1);
}

QTEST_MAIN("quark_std_tests")

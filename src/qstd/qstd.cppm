// SPDX-License-Identifier: BSD-2-Clause
module;

#include <stddef.h>
#include <stdint.h>

export module quark.std;

export extern "C++" {
  inline constexpr void* operator new(size_t, void* ptr) noexcept { return ptr; }
}

export namespace qstd {

// ---------------------------------------------------------------------------
// Fixed-width integer aliases
// ---------------------------------------------------------------------------
using u8 = uint8_t;
using u16 = uint16_t;
using u32 = uint32_t;
using u64 = uint64_t;
using i8 = int8_t;
using i16 = int16_t;
using i32 = int32_t;
using i64 = int64_t;
using usize = size_t;
using uptr = uintptr_t;

// ---------------------------------------------------------------------------
// Type traits & concepts (compiler-builtin backed, zero <type_traits> dep)
// ---------------------------------------------------------------------------
template <typename T, typename U>
inline constexpr bool is_same_v = __is_same(T, U);

template <typename T>
struct RemoveRef {
  using type = T;
};
template <typename T>
struct RemoveRef<T&> {
  using type = T;
};
template <typename T>
struct RemoveRef<T&&> {
  using type = T;
};
template <typename T>
using RemoveRefT = typename RemoveRef<T>::type;

template <typename T>
struct RemoveConst {
  using type = T;
};
template <typename T>
struct RemoveConst<const T> {
  using type = T;
};
template <typename T>
using RemoveConstT = typename RemoveConst<T>::type;

template <typename T>
using RemoveCvRefT = RemoveConstT<RemoveRefT<T>>;

template <bool Cond, typename T, typename F>
struct Conditional {
  using type = T;
};
template <typename T, typename F>
struct Conditional<false, T, F> {
  using type = F;
};
template <bool Cond, typename T, typename F>
using ConditionalT = typename Conditional<Cond, T, F>::type;

template <typename T>
inline constexpr bool is_lvalue_reference_v = false;
template <typename T>
inline constexpr bool is_lvalue_reference_v<T&> = true;

template <typename T>
inline constexpr bool is_const_v = __is_const(T);

template <typename T>
inline constexpr bool is_void_v = is_same_v<RemoveConstT<T>, void>;

template <typename T>
inline constexpr bool is_trivially_destructible_v = __is_trivially_destructible(T);

template <typename T>
inline constexpr bool is_trivially_copyable_v = __is_trivially_copyable(T);

template <typename T>
inline constexpr bool is_trivially_copy_constructible_v = __is_trivially_constructible(T, const T&);

template <typename T>
inline constexpr bool is_trivially_move_constructible_v = __is_trivially_constructible(T, T&&);

template <typename T>
inline constexpr bool is_trivially_copy_assignable_v = __is_trivially_assignable(T&, const T&);

template <typename T>
inline constexpr bool is_trivially_move_assignable_v = __is_trivially_assignable(T&, T&&);

template <typename T>
inline constexpr bool is_copy_constructible_v = __is_constructible(T, const T&);

template <typename T>
inline constexpr bool is_move_constructible_v = __is_constructible(T, T&&);

template <typename T>
inline constexpr bool is_copy_assignable_v = __is_assignable(T&, const T&);

template <typename T>
inline constexpr bool is_move_assignable_v = __is_assignable(T&, T&&);

template <typename T>
inline constexpr bool is_default_constructible_v = __is_constructible(T);

template <typename T, typename U>
concept SameAs = is_same_v<T, U>;

template <typename E>
concept BitFlagEnum = __is_enum(E);

// ---------------------------------------------------------------------------
// Move, forward, forward_like, exchange, swap, pack indexing
// ---------------------------------------------------------------------------
template <typename T>
constexpr RemoveRefT<T>&& move(T&& value) noexcept {
  return static_cast<RemoveRefT<T>&&>(value);
}

template <typename T>
constexpr T&& forward(RemoveRefT<T>& value) noexcept {
  return static_cast<T&&>(value);
}

template <typename T>
constexpr T&& forward(RemoveRefT<T>&& value) noexcept {
  return static_cast<T&&>(value);
}

template <typename Owner, typename U>
constexpr auto&& forward_like(U&& x) noexcept {
  constexpr bool is_adding_const = is_const_v<RemoveRefT<Owner>>;
  if constexpr (is_lvalue_reference_v<Owner&&>) {
    if constexpr (is_adding_const) {
      return static_cast<const RemoveRefT<U>&>(x);
    } else {
      return static_cast<RemoveRefT<U>&>(x);
    }
  } else {
    if constexpr (is_adding_const) {
      return static_cast<const RemoveRefT<U>&&>(x);
    } else {
      return static_cast<RemoveRefT<U>&&>(x);
    }
  }
}

template <typename T, typename U = T>
constexpr T exchange(T& obj, U&& new_value) noexcept {
  T old = move(obj);
  obj = forward<U>(new_value);
  return old;
}

template <typename T>
constexpr void swap(T& a, T& b) noexcept {
  T tmp = move(a);
  a = move(b);
  b = move(tmp);
}

template <usize I, typename... Ts>
using PackAt = Ts...[I];

template <typename T>
constexpr const T& min_val(const T& a, const T& b) noexcept {
  return (b < a) ? b : a;
}

template <typename T>
constexpr const T& max_val(const T& a, const T& b) noexcept {
  return (a < b) ? b : a;
}

template <typename T>
constexpr void destroy_at(T* ptr) noexcept {
  if constexpr (!is_trivially_destructible_v<T>) {
    ptr->~T();
  }
}

template <typename T, typename... Args>
constexpr T* construct_at(T* ptr, Args&&... args) noexcept {
  return ::new (static_cast<void*>(ptr)) T(forward<Args>(args)...);
}

// ---------------------------------------------------------------------------
// Bit manipulation & checked arithmetic
// ---------------------------------------------------------------------------
template <typename To, typename From>
  requires(sizeof(To) == sizeof(From) && is_trivially_copyable_v<To> &&
           is_trivially_copyable_v<From>)
constexpr To bit_cast(const From& src) noexcept {
  return __builtin_bit_cast(To, src);
}

constexpr u32 countl_zero(u64 x) noexcept {
  return x == 0 ? 64u : static_cast<u32>(__builtin_clzll(x));
}

constexpr u32 countr_zero(u64 x) noexcept {
  return x == 0 ? 64u : static_cast<u32>(__builtin_ctzll(x));
}

constexpr u32 popcount(u64 x) noexcept {
  return static_cast<u32>(__builtin_popcountll(x));
}

constexpr bool has_single_bit(u64 x) noexcept {
  return x != 0 && (x & (x - 1)) == 0;
}

template <typename T>
constexpr bool add_overflow(T a, T b, T& out) noexcept {
  return __builtin_add_overflow(a, b, &out);
}

template <typename T>
constexpr bool sub_overflow(T a, T b, T& out) noexcept {
  return __builtin_sub_overflow(a, b, &out);
}

template <typename T>
constexpr bool mul_overflow(T a, T b, T& out) noexcept {
  return __builtin_mul_overflow(a, b, &out);
}

// ---------------------------------------------------------------------------
// Array<T, N>
// ---------------------------------------------------------------------------
template <typename T, usize N>
struct Array {
  T elems[N > 0 ? N : 1];

  static constexpr usize size() noexcept { return N; }
  constexpr bool empty() const noexcept { return N == 0; }

  template <typename Self>
  constexpr auto&& operator[](this Self&& self, usize i) noexcept {
    if (i >= N) {
      __builtin_trap();
    }
    return forward_like<Self>(self.elems[i]);
  }

  constexpr T* data() noexcept { return elems; }
  constexpr const T* data() const noexcept { return elems; }
  constexpr T* begin() noexcept { return elems; }
  constexpr const T* begin() const noexcept { return elems; }
  constexpr T* end() noexcept { return elems + N; }
  constexpr const T* end() const noexcept { return elems + N; }

  constexpr bool operator==(const Array& other) const noexcept {
    for (usize i = 0; i < N; ++i) {
      if (!(elems[i] == other.elems[i])) {
        return false;
      }
    }
    return true;
  }
};

// ---------------------------------------------------------------------------
// Span<T>
// ---------------------------------------------------------------------------
template <typename T>
class Span {
 public:
  constexpr Span() noexcept = default;
  constexpr Span(const Span&) noexcept = default;
  constexpr Span& operator=(const Span&) noexcept = default;
  constexpr Span(T* ptr, usize len) noexcept : ptr_(ptr), len_(len) {}

  template <usize N>
  constexpr Span(T (&arr)[N]) noexcept : ptr_(arr), len_(N) {}

  template <usize N>
  constexpr Span(Array<T, N>& arr) noexcept : ptr_(arr.data()), len_(N) {}

  template <usize N>
  constexpr Span(const Array<RemoveConstT<T>, N>& arr) noexcept
    requires(__is_const(T))
      : ptr_(arr.data()), len_(N) {}

  template <typename U>
    requires(__is_const(T) && !__is_const(U) && is_same_v<RemoveConstT<T>, U>)
  constexpr Span(const Span<U>& other) noexcept : ptr_(other.data()), len_(other.size()) {}

  constexpr T* data() const noexcept { return ptr_; }
  constexpr usize size() const noexcept { return len_; }
  constexpr bool empty() const noexcept { return len_ == 0; }

  constexpr T& operator[](usize i) const noexcept {
    if (i >= len_) {
      __builtin_trap();
    }
    return ptr_[i];
  }

  constexpr T* begin() const noexcept { return ptr_; }
  constexpr T* end() const noexcept { return ptr_ + len_; }

  constexpr Span subspan(usize offset, usize count) const noexcept {
    if (offset > len_ || count > len_ - offset) {
      __builtin_trap();
    }
    return Span(ptr_ + offset, count);
  }

  constexpr Span subspan(usize offset) const noexcept {
    if (offset > len_) {
      __builtin_trap();
    }
    return Span(ptr_ + offset, len_ - offset);
  }

 private:
  T* ptr_{nullptr};
  usize len_{0};
};

// ---------------------------------------------------------------------------
// BitFlags<E>
// ---------------------------------------------------------------------------
template <BitFlagEnum E>
class BitFlags {
 public:
  using Underlying = __underlying_type(E);

  constexpr BitFlags() noexcept = default;
  constexpr explicit BitFlags(Underlying raw) noexcept : raw_(raw) {}
  constexpr BitFlags(E flag) noexcept : raw_(static_cast<Underlying>(flag)) {}

  constexpr Underlying raw() const noexcept { return raw_; }
  constexpr bool empty() const noexcept { return raw_ == 0; }
  constexpr bool contains(BitFlags other) const noexcept {
    return (raw_ & other.raw_) == other.raw_;
  }
  constexpr BitFlags without(BitFlags other) const noexcept {
    return BitFlags(static_cast<Underlying>(raw_ & static_cast<Underlying>(~other.raw_)));
  }

  constexpr BitFlags operator|(BitFlags rhs) const noexcept {
    return BitFlags(static_cast<Underlying>(raw_ | rhs.raw_));
  }
  constexpr BitFlags operator&(BitFlags rhs) const noexcept {
    return BitFlags(static_cast<Underlying>(raw_ & rhs.raw_));
  }
  constexpr bool operator==(const BitFlags&) const noexcept = default;

 private:
  Underlying raw_{0};
};

// ---------------------------------------------------------------------------
// Optional<T> (trivial when T is trivial; properly constrains move-only T)
// ---------------------------------------------------------------------------
struct NullOptT {
  explicit constexpr NullOptT(int) noexcept {}
};
inline constexpr NullOptT nullopt{0};

template <typename T>
class Optional {
 public:
  constexpr Optional() noexcept : empty_{}, has_value_(false) {}
  constexpr Optional(NullOptT) noexcept : empty_{}, has_value_(false) {}

  constexpr Optional(const T& value) noexcept
    requires(is_copy_constructible_v<T>)
      : value_(value), has_value_(true) {}

  constexpr Optional(T&& value) noexcept
    requires(is_move_constructible_v<T>)
      : value_(move(value)), has_value_(true) {}

  // Copy constructor
  constexpr Optional(const Optional&) noexcept
    requires(is_trivially_copy_constructible_v<T>)
  = default;

  constexpr Optional(const Optional& other) noexcept
    requires(is_copy_constructible_v<T> && !is_trivially_copy_constructible_v<T>)
      : empty_{}, has_value_(false) {
    if (other.has_value_) {
      construct_at(&value_, other.value_);
      has_value_ = true;
    }
  }

  // Move constructor
  constexpr Optional(Optional&&) noexcept
    requires(is_trivially_move_constructible_v<T>)
  = default;

  constexpr Optional(Optional&& other) noexcept
    requires(is_move_constructible_v<T> && !is_trivially_move_constructible_v<T>)
      : empty_{}, has_value_(false) {
    if (other.has_value_) {
      construct_at(&value_, move(other.value_));
      has_value_ = true;
    }
  }

  // Copy assignment
  constexpr Optional& operator=(const Optional&) noexcept
    requires(is_trivially_copy_constructible_v<T> && is_trivially_copy_assignable_v<T> &&
             is_trivially_destructible_v<T>)
  = default;

  constexpr Optional& operator=(const Optional& other) noexcept
    requires(is_copy_constructible_v<T> && is_copy_assignable_v<T> &&
             !(is_trivially_copy_constructible_v<T> && is_trivially_copy_assignable_v<T> &&
               is_trivially_destructible_v<T>))
  {
    if (this == &other) {
      return *this;
    }
    if (has_value_ && other.has_value_) {
      value_ = other.value_;
    } else if (other.has_value_) {
      construct_at(&value_, other.value_);
      has_value_ = true;
    } else {
      reset();
    }
    return *this;
  }

  // Move assignment
  constexpr Optional& operator=(Optional&&) noexcept
    requires(is_trivially_move_constructible_v<T> && is_trivially_move_assignable_v<T> &&
             is_trivially_destructible_v<T>)
  = default;

  constexpr Optional& operator=(Optional&& other) noexcept
    requires(is_move_constructible_v<T> && is_move_assignable_v<T> &&
             !(is_trivially_move_constructible_v<T> && is_trivially_move_assignable_v<T> &&
               is_trivially_destructible_v<T>))
  {
    if (this == &other) {
      return *this;
    }
    if (has_value_ && other.has_value_) {
      value_ = move(other.value_);
    } else if (other.has_value_) {
      construct_at(&value_, move(other.value_));
      has_value_ = true;
    } else {
      reset();
    }
    return *this;
  }

  // Destructor
  constexpr ~Optional() noexcept
    requires(is_trivially_destructible_v<T>)
  = default;

  constexpr ~Optional() noexcept
    requires(!is_trivially_destructible_v<T>)
  {
    reset();
  }

  constexpr void reset() noexcept {
    if (has_value_) {
      destroy_at(&value_);
      has_value_ = false;
    }
  }

  constexpr bool has_value() const noexcept { return has_value_; }
  constexpr explicit operator bool() const noexcept { return has_value_; }

  template <typename Self>
  constexpr auto&& value(this Self&& self) noexcept {
    if (!self.has_value_) {
      __builtin_trap();
    }
    return forward_like<Self>(self.value_);
  }

  template <typename Self>
  constexpr auto&& operator*(this Self&& self) noexcept {
    return forward<Self>(self).value();
  }

  constexpr T* operator->() noexcept { return &value(); }
  constexpr const T* operator->() const noexcept { return &value(); }

  constexpr T value_or(T fallback) const& noexcept
    requires(is_copy_constructible_v<T>)
  {
    return has_value_ ? value_ : move(fallback);
  }

  constexpr T value_or(T fallback) && noexcept
    requires(is_move_constructible_v<T>)
  {
    return has_value_ ? move(value_) : move(fallback);
  }

  constexpr bool operator==(const Optional& other) const noexcept {
    if (has_value_ != other.has_value_) {
      return false;
    }
    return !has_value_ || (value_ == other.value_);
  }

  constexpr bool operator==(NullOptT) const noexcept { return !has_value_; }

 private:
  union {
    u8 empty_;
    T value_;
  };
  bool has_value_{false};
};

// ---------------------------------------------------------------------------
// Expected<T, E> & Unexpected<E> (trivial when T & E are trivial)
// ---------------------------------------------------------------------------
template <typename E>
class Unexpected {
 public:
  constexpr explicit Unexpected(const E& err) noexcept
    requires(is_copy_constructible_v<E>)
      : error_(err) {}
  constexpr explicit Unexpected(E&& err) noexcept
    requires(is_move_constructible_v<E>)
      : error_(move(err)) {}

  template <typename Self>
  constexpr auto&& error(this Self&& self) noexcept {
    return forward_like<Self>(self.error_);
  }

 private:
  E error_;
};

template <typename E>
Unexpected(E) -> Unexpected<E>;

template <typename T, typename E>
class Expected {
 public:
  constexpr Expected(const T& val) noexcept
    requires(is_copy_constructible_v<T>)
      : value_(val), has_value_(true) {}
  constexpr Expected(T&& val) noexcept
    requires(is_move_constructible_v<T>)
      : value_(move(val)), has_value_(true) {}
  constexpr Expected(const Unexpected<E>& unexp) noexcept
    requires(is_copy_constructible_v<E>)
      : error_(unexp.error()), has_value_(false) {}
  constexpr Expected(Unexpected<E>&& unexp) noexcept
    requires(is_move_constructible_v<E>)
      : error_(move(unexp.error())), has_value_(false) {}

  // Copy constructor
  constexpr Expected(const Expected&) noexcept
    requires(is_trivially_copy_constructible_v<T> && is_trivially_copy_constructible_v<E>)
  = default;

  constexpr Expected(const Expected& other) noexcept
    requires(is_copy_constructible_v<T> && is_copy_constructible_v<E> &&
             !(is_trivially_copy_constructible_v<T> && is_trivially_copy_constructible_v<E>))
      : has_value_(other.has_value_) {
    if (has_value_) {
      construct_at(&value_, other.value_);
    } else {
      construct_at(&error_, other.error_);
    }
  }

  // Move constructor
  constexpr Expected(Expected&&) noexcept
    requires(is_trivially_move_constructible_v<T> && is_trivially_move_constructible_v<E>)
  = default;

  constexpr Expected(Expected&& other) noexcept
    requires(is_move_constructible_v<T> && is_move_constructible_v<E> &&
             !(is_trivially_move_constructible_v<T> && is_trivially_move_constructible_v<E>))
      : has_value_(other.has_value_) {
    if (has_value_) {
      construct_at(&value_, move(other.value_));
    } else {
      construct_at(&error_, move(other.error_));
    }
  }

  // Copy assignment
  constexpr Expected& operator=(const Expected&) noexcept
    requires(is_trivially_copy_constructible_v<T> && is_trivially_copy_assignable_v<T> &&
             is_trivially_destructible_v<T> && is_trivially_copy_constructible_v<E> &&
             is_trivially_copy_assignable_v<E> && is_trivially_destructible_v<E>)
  = default;

  constexpr Expected& operator=(const Expected& other) noexcept
    requires(is_copy_constructible_v<T> && is_copy_assignable_v<T> &&
             is_copy_constructible_v<E> && is_copy_assignable_v<E> &&
             !(is_trivially_copy_constructible_v<T> && is_trivially_copy_assignable_v<T> &&
               is_trivially_destructible_v<T> && is_trivially_copy_constructible_v<E> &&
               is_trivially_copy_assignable_v<E> && is_trivially_destructible_v<E>))
  {
    if (this == &other) {
      return *this;
    }
    destroy_current();
    has_value_ = other.has_value_;
    if (has_value_) {
      construct_at(&value_, other.value_);
    } else {
      construct_at(&error_, other.error_);
    }
    return *this;
  }

  // Move assignment
  constexpr Expected& operator=(Expected&&) noexcept
    requires(is_trivially_move_constructible_v<T> && is_trivially_move_assignable_v<T> &&
             is_trivially_destructible_v<T> && is_trivially_move_constructible_v<E> &&
             is_trivially_move_assignable_v<E> && is_trivially_destructible_v<E>)
  = default;

  constexpr Expected& operator=(Expected&& other) noexcept
    requires(is_move_constructible_v<T> && is_move_assignable_v<T> &&
             is_move_constructible_v<E> && is_move_assignable_v<E> &&
             !(is_trivially_move_constructible_v<T> && is_trivially_move_assignable_v<T> &&
               is_trivially_destructible_v<T> && is_trivially_move_constructible_v<E> &&
               is_trivially_move_assignable_v<E> && is_trivially_destructible_v<E>))
  {
    if (this == &other) {
      return *this;
    }
    destroy_current();
    has_value_ = other.has_value_;
    if (has_value_) {
      construct_at(&value_, move(other.value_));
    } else {
      construct_at(&error_, move(other.error_));
    }
    return *this;
  }

  // Destructor
  constexpr ~Expected() noexcept
    requires(is_trivially_destructible_v<T> && is_trivially_destructible_v<E>)
  = default;

  constexpr ~Expected() noexcept
    requires(!(is_trivially_destructible_v<T> && is_trivially_destructible_v<E>))
  {
    destroy_current();
  }

  constexpr bool has_value() const noexcept { return has_value_; }
  constexpr explicit operator bool() const noexcept { return has_value_; }

  template <typename Self>
  constexpr auto&& value(this Self&& self) noexcept {
    if (!self.has_value_) {
      __builtin_trap();
    }
    return forward_like<Self>(self.value_);
  }

  template <typename Self>
  constexpr auto&& error(this Self&& self) noexcept {
    if (self.has_value_) {
      __builtin_trap();
    }
    return forward_like<Self>(self.error_);
  }

  template <typename Self>
  constexpr auto&& operator*(this Self&& self) noexcept {
    return forward<Self>(self).value();
  }

  constexpr T* operator->() noexcept { return &value(); }
  constexpr const T* operator->() const noexcept { return &value(); }

  constexpr bool operator==(const Expected& other) const noexcept {
    if (has_value_ != other.has_value_) {
      return false;
    }
    return has_value_ ? (value_ == other.value_) : (error_ == other.error_);
  }

 private:
  constexpr void destroy_current() noexcept {
    if (has_value_) {
      destroy_at(&value_);
    } else {
      destroy_at(&error_);
    }
  }

  union {
    T value_;
    E error_;
  };
  bool has_value_;
};

template <typename E>
class Expected<void, E> {
 public:
  constexpr Expected() noexcept : empty_{}, has_value_(true) {}
  constexpr Expected(const Unexpected<E>& unexp) noexcept
    requires(is_copy_constructible_v<E>)
      : error_(unexp.error()), has_value_(false) {}
  constexpr Expected(Unexpected<E>&& unexp) noexcept
    requires(is_move_constructible_v<E>)
      : error_(move(unexp.error())), has_value_(false) {}

  constexpr Expected(const Expected&) noexcept
    requires(is_trivially_copy_constructible_v<E>)
  = default;

  constexpr Expected(const Expected& other) noexcept
    requires(is_copy_constructible_v<E> && !is_trivially_copy_constructible_v<E>)
      : empty_{}, has_value_(other.has_value_) {
    if (!has_value_) {
      construct_at(&error_, other.error_);
    }
  }

  constexpr Expected(Expected&&) noexcept
    requires(is_trivially_move_constructible_v<E>)
  = default;

  constexpr Expected(Expected&& other) noexcept
    requires(is_move_constructible_v<E> && !is_trivially_move_constructible_v<E>)
      : empty_{}, has_value_(other.has_value_) {
    if (!has_value_) {
      construct_at(&error_, move(other.error_));
    }
  }

  constexpr Expected& operator=(const Expected&) noexcept
    requires(is_trivially_copy_constructible_v<E> && is_trivially_copy_assignable_v<E> &&
             is_trivially_destructible_v<E>)
  = default;

  constexpr Expected& operator=(const Expected& other) noexcept
    requires(is_copy_constructible_v<E> && is_copy_assignable_v<E> &&
             !(is_trivially_copy_constructible_v<E> && is_trivially_copy_assignable_v<E> &&
               is_trivially_destructible_v<E>))
  {
    if (this == &other) {
      return *this;
    }
    if (!has_value_) {
      destroy_at(&error_);
    }
    has_value_ = other.has_value_;
    if (!has_value_) {
      construct_at(&error_, other.error_);
    }
    return *this;
  }

  constexpr Expected& operator=(Expected&&) noexcept
    requires(is_trivially_move_constructible_v<E> && is_trivially_move_assignable_v<E> &&
             is_trivially_destructible_v<E>)
  = default;

  constexpr Expected& operator=(Expected&& other) noexcept
    requires(is_move_constructible_v<E> && is_move_assignable_v<E> &&
             !(is_trivially_move_constructible_v<E> && is_trivially_move_assignable_v<E> &&
               is_trivially_destructible_v<E>))
  {
    if (this == &other) {
      return *this;
    }
    if (!has_value_) {
      destroy_at(&error_);
    }
    has_value_ = other.has_value_;
    if (!has_value_) {
      construct_at(&error_, move(other.error_));
    }
    return *this;
  }

  constexpr ~Expected() noexcept
    requires(is_trivially_destructible_v<E>)
  = default;

  constexpr ~Expected() noexcept
    requires(!is_trivially_destructible_v<E>)
  {
    if (!has_value_) {
      destroy_at(&error_);
    }
  }

  constexpr bool has_value() const noexcept { return has_value_; }
  constexpr explicit operator bool() const noexcept { return has_value_; }

  template <typename Self>
  constexpr auto&& error(this Self&& self) noexcept {
    if (self.has_value_) {
      __builtin_trap();
    }
    return forward_like<Self>(self.error_);
  }

  constexpr bool operator==(const Expected& other) const noexcept {
    if (has_value_ != other.has_value_) {
      return false;
    }
    return has_value_ || (error_ == other.error_);
  }

 private:
  union {
    u8 empty_;
    E error_;
  };
  bool has_value_;
};

// ---------------------------------------------------------------------------
// Variant<Ts...> + Overloaded + visit (trivial when all Ts are trivial;
// move-only safe; traps on invalid index)
// ---------------------------------------------------------------------------
namespace detail {

template <typename T, typename... Ts>
constexpr usize index_of_type() noexcept {
  usize idx = 0;
  usize found = sizeof...(Ts);
  ((is_same_v<T, Ts> ? (found = idx, void()) : void(), ++idx), ...);
  return found;
}

template <typename... Ts>
union VariantStorage;

template <>
union VariantStorage<> {};

template <typename Head, typename... Tail>
union VariantStorage<Head, Tail...> {
  Head head;
  VariantStorage<Tail...> tail;

  constexpr VariantStorage() noexcept : tail() {}

  constexpr ~VariantStorage() noexcept
    requires(is_trivially_destructible_v<Head> && (is_trivially_destructible_v<Tail> && ...))
  = default;

  constexpr ~VariantStorage() noexcept
    requires(!(is_trivially_destructible_v<Head> && (is_trivially_destructible_v<Tail> && ...)))
  {}

  constexpr VariantStorage(const VariantStorage&) noexcept = default;
  constexpr VariantStorage(VariantStorage&&) noexcept = default;
  constexpr VariantStorage& operator=(const VariantStorage&) noexcept = default;
  constexpr VariantStorage& operator=(VariantStorage&&) noexcept = default;

  template <usize I, typename... Args>
  constexpr void emplace(Args&&... args) noexcept {
    if constexpr (I == 0) {
      construct_at(&head, forward<Args>(args)...);
    } else {
      tail.template emplace<I - 1>(forward<Args>(args)...);
    }
  }

  template <usize I>
  constexpr auto& get() noexcept {
    if constexpr (I == 0) {
      return head;
    } else {
      return tail.template get<I - 1>();
    }
  }

  template <usize I>
  constexpr const auto& get() const noexcept {
    if constexpr (I == 0) {
      return head;
    } else {
      return tail.template get<I - 1>();
    }
  }
};

template <usize I, usize N, typename Fn>
constexpr decltype(auto) dispatch_index(usize target, Fn&& fn) noexcept {
  if constexpr (I == N - 1) {
    if (target != I) {
      __builtin_trap();
    }
    return forward<Fn>(fn).template operator()<I>();
  } else {
    if (target == I) {
      return forward<Fn>(fn).template operator()<I>();
    }
    return dispatch_index<I + 1, N>(target, forward<Fn>(fn));
  }
}

}  // namespace detail

template <typename... Fs>
struct Overloaded : Fs... {
  using Fs::operator()...;
};

template <typename... Ts>
class Variant {
  static_assert(sizeof...(Ts) > 0 && sizeof...(Ts) <= 255,
                "qstd::Variant requires 1..=255 alternatives");

  static constexpr bool kAllTriviallyDestructible = (is_trivially_destructible_v<Ts> && ...);
  static constexpr bool kAllCopyConstructible = (is_copy_constructible_v<Ts> && ...);
  static constexpr bool kAllMoveConstructible = (is_move_constructible_v<Ts> && ...);
  static constexpr bool kAllCopyAssignable = (is_copy_assignable_v<Ts> && ...);
  static constexpr bool kAllMoveAssignable = (is_move_assignable_v<Ts> && ...);
  static constexpr bool kAllTriviallyCopyConstructible =
      (is_trivially_copy_constructible_v<Ts> && ...);
  static constexpr bool kAllTriviallyMoveConstructible =
      (is_trivially_move_constructible_v<Ts> && ...);
  static constexpr bool kAllTriviallyCopyAssignable =
      kAllTriviallyDestructible && kAllTriviallyCopyConstructible &&
      (is_trivially_copy_assignable_v<Ts> && ...);
  static constexpr bool kAllTriviallyMoveAssignable =
      kAllTriviallyDestructible && kAllTriviallyMoveConstructible &&
      (is_trivially_move_assignable_v<Ts> && ...);

 public:
  static constexpr usize kCount = sizeof...(Ts);

  constexpr Variant() noexcept
    requires(is_default_constructible_v<PackAt<0, Ts...>>)
      : index_(0) {
    storage_.template emplace<0>();
  }

  template <typename T>
    requires(!is_same_v<RemoveCvRefT<T>, Variant> &&
             detail::index_of_type<RemoveCvRefT<T>, Ts...>() < kCount)
  constexpr Variant(T&& value) noexcept
      : index_(static_cast<u8>(detail::index_of_type<RemoveCvRefT<T>, Ts...>())) {
    constexpr usize kIdx = detail::index_of_type<RemoveCvRefT<T>, Ts...>();
    storage_.template emplace<kIdx>(forward<T>(value));
  }

  // Copy constructor
  constexpr Variant(const Variant&) noexcept
    requires(kAllTriviallyCopyConstructible)
  = default;

  constexpr Variant(const Variant& other) noexcept
    requires(kAllCopyConstructible && !kAllTriviallyCopyConstructible)
      : index_(other.index_) {
    detail::dispatch_index<0, kCount>(index_, [this, &other]<usize I>() noexcept {
      storage_.template emplace<I>(other.storage_.template get<I>());
    });
  }

  // Move constructor
  constexpr Variant(Variant&&) noexcept
    requires(kAllTriviallyMoveConstructible)
  = default;

  constexpr Variant(Variant&& other) noexcept
    requires(kAllMoveConstructible && !kAllTriviallyMoveConstructible)
      : index_(other.index_) {
    detail::dispatch_index<0, kCount>(index_, [this, &other]<usize I>() noexcept {
      storage_.template emplace<I>(move(other.storage_.template get<I>()));
    });
  }

  // Copy assignment
  constexpr Variant& operator=(const Variant&) noexcept
    requires(kAllTriviallyCopyAssignable)
  = default;

  constexpr Variant& operator=(const Variant& other) noexcept
    requires(kAllCopyConstructible && kAllCopyAssignable && !kAllTriviallyCopyAssignable)
  {
    if (this == &other) {
      return *this;
    }
    destroy_current();
    index_ = other.index_;
    detail::dispatch_index<0, kCount>(index_, [this, &other]<usize I>() noexcept {
      storage_.template emplace<I>(other.storage_.template get<I>());
    });
    return *this;
  }

  // Move assignment
  constexpr Variant& operator=(Variant&&) noexcept
    requires(kAllTriviallyMoveAssignable)
  = default;

  constexpr Variant& operator=(Variant&& other) noexcept
    requires(kAllMoveConstructible && kAllMoveAssignable && !kAllTriviallyMoveAssignable)
  {
    if (this == &other) {
      return *this;
    }
    destroy_current();
    index_ = other.index_;
    detail::dispatch_index<0, kCount>(index_, [this, &other]<usize I>() noexcept {
      storage_.template emplace<I>(move(other.storage_.template get<I>()));
    });
    return *this;
  }

  // Destructor
  constexpr ~Variant() noexcept
    requires(kAllTriviallyDestructible)
  = default;

  constexpr ~Variant() noexcept
    requires(!kAllTriviallyDestructible)
  {
    destroy_current();
  }

  constexpr usize index() const noexcept { return index_; }

  template <typename T>
  constexpr bool holds() const noexcept {
    constexpr usize kIdx = detail::index_of_type<T, Ts...>();
    static_assert(kIdx < kCount, "Type is not an alternative of this Variant");
    return index_ == kIdx;
  }

  template <usize I, typename Self>
  constexpr auto&& get(this Self&& self) noexcept {
    static_assert(I < kCount, "Variant index out of bounds");
    if (self.index_ != I) {
      __builtin_trap();
    }
    return forward_like<Self>(self.storage_.template get<I>());
  }

  template <typename T, typename Self>
  constexpr auto&& get(this Self&& self) noexcept {
    constexpr usize kIdx = detail::index_of_type<T, Ts...>();
    static_assert(kIdx < kCount, "Type is not an alternative of this Variant");
    return forward<Self>(self).template get<kIdx>();
  }

  template <typename T, typename Self>
  constexpr auto* get_if(this Self&& self) noexcept {
    constexpr usize kIdx = detail::index_of_type<T, Ts...>();
    static_assert(kIdx < kCount, "Type is not an alternative of this Variant");
    if (self.index_ != kIdx) {
      return static_cast<decltype(&self.storage_.template get<kIdx>())>(nullptr);
    }
    return &self.storage_.template get<kIdx>();
  }

  template <typename Visitor, typename Self>
  constexpr decltype(auto) visit(this Self&& self, Visitor&& visitor) noexcept {
    return detail::dispatch_index<0, kCount>(
        self.index_, [&self, &visitor]<usize I>() noexcept -> decltype(auto) {
          return forward<Visitor>(visitor)(forward_like<Self>(self.storage_.template get<I>()));
        });
  }

  constexpr bool operator==(const Variant& other) const noexcept {
    if (index_ != other.index_) {
      return false;
    }
    return detail::dispatch_index<0, kCount>(index_, [this, &other]<usize I>() noexcept {
      return storage_.template get<I>() == other.storage_.template get<I>();
    });
  }

 private:
  constexpr void destroy_current() noexcept {
    if constexpr (!kAllTriviallyDestructible) {
      detail::dispatch_index<0, kCount>(index_, [this]<usize I>() noexcept {
        using Alt = PackAt<I, Ts...>;
        destroy_at(static_cast<Alt*>(&storage_.template get<I>()));
      });
    }
  }

  detail::VariantStorage<Ts...> storage_;
  u8 index_{0};
};

template <typename Visitor, typename Var>
constexpr decltype(auto) visit(Visitor&& visitor, Var&& var) noexcept {
  return forward<Var>(var).visit(forward<Visitor>(visitor));
}

}  // namespace qstd

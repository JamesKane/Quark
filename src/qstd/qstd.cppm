module;

#include <stddef.h>
#include <stdint.h>

export module quark.std;

export namespace qstd {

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
constexpr RemoveRefT<T>&& move(T&& value) noexcept {
  return static_cast<RemoveRefT<T>&&>(value);
}

template <typename T>
constexpr T&& forward(RemoveRefT<T>& value) noexcept {
  return static_cast<T&&>(value);
}

// C++26 pack indexing helper
template <usize I, typename... Ts>
using PackAt = Ts...[I];

template <typename E>
concept BitFlagEnum = __is_enum(E);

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

// Minimal freestanding Optional using C++26 deducing `this`
template <typename T>
class Optional {
 public:
  constexpr Optional() noexcept : has_value_(false) {}
  constexpr Optional(T value) noexcept : value_(move(value)), has_value_(true) {}

  constexpr bool has_value() const noexcept { return has_value_; }
  constexpr explicit operator bool() const noexcept { return has_value_; }

  template <typename Self>
  constexpr auto&& value(this Self&& self) noexcept {
    if (!self.has_value_) {
      __builtin_trap();
    }
    return forward<Self>(self).value_;
  }

  constexpr T value_or(T fallback) const noexcept {
    return has_value_ ? value_ : move(fallback);
  }

 private:
  union {
    u8 empty_{0};
    T value_;
  };
  bool has_value_{false};
};

}  // namespace qstd

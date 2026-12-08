export module quark.abi;

import quark.std;

export namespace quark::abi {

using qstd::u8;
using qstd::u32;
using qstd::u64;

inline constexpr u32 kAbiVersion = 1;

// Strict W^X page protection (Q.5): W|X is unrepresentable.
enum class PageProt : u8 {
  None = 0,
  ReadOnly = 1,
  ReadWrite = 2,
  ReadExec = 3,
};

constexpr qstd::Optional<PageProt> decode_page_prot(u64 wire) noexcept {
  switch (wire) {
    case 0: return PageProt::None;
    case 1: return PageProt::ReadOnly;
    case 2: return PageProt::ReadWrite;
    case 3: return PageProt::ReadExec;
    default: return {};
  }
}

struct NonMaxU32 {
  static constexpr qstd::Optional<NonMaxU32> from_raw(u32 v) noexcept {
    if (v == 0xFFFF'FFFFu) {
      return {};
    }
    return NonMaxU32(v);
  }

  constexpr u32 raw() const noexcept { return raw_; }
  constexpr bool operator==(const NonMaxU32&) const noexcept = default;

 private:
  constexpr explicit NonMaxU32(u32 v) noexcept : raw_(v) {}
  u32 raw_;
};

// Affine token smoke example demonstrating C++26 = delete("reason").
struct AffineTokenGuard {
  u32 generation;
  constexpr explicit AffineTokenGuard(u32 gen) noexcept : generation(gen) {}
  AffineTokenGuard(const AffineTokenGuard&) = delete("affine protocol tokens cannot be copied (Q.4)");
  AffineTokenGuard& operator=(const AffineTokenGuard&) = delete("affine protocol tokens cannot be copied (Q.4)");
  constexpr AffineTokenGuard(AffineTokenGuard&&) noexcept = default;
  constexpr AffineTokenGuard& operator=(AffineTokenGuard&&) noexcept = default;
};

}  // namespace quark::abi

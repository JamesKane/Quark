// SPDX-License-Identifier: BSD-2-Clause
// Host tests for the normative RV64 THREAD_WRITE_STATE validation (arch/common/rv64_state_check.hpp).
#include "qtest.hpp"
#include "rv64_state_check.hpp"

using namespace quark::arch;

namespace {
constexpr uint64_t kUserHi = 1ull << 38u;  // rv64 BootConfig::user_va_limit (Sv39)
constexpr uint64_t kSpie = 1ull << 5u;
constexpr uint64_t kFsDirty = 3ull << 13u;
constexpr uint64_t kUxl64 = 2ull << 32u;
constexpr uint64_t kSd = 1ull << 63u;
// What a real trap from U-mode saves (SPIE, FS=Dirty, UXL=64, SD) must round-trip.
constexpr uint64_t kSavedSstatus = kSpie | kFsDirty | kUxl64 | kSd;

constexpr Rv64GeneralImage ok_image() noexcept {
  return Rv64GeneralImage{0x1'0001'0000ull, 0x1'0002'1000ull, 0x1'0003'0000ull, kSavedSstatus};
}
}  // namespace

static_assert(rv64_general_image_valid(ok_image(), kUserHi));
static_assert(rv64_fcsr_valid(0xFFu));

QTEST(valid_images_and_round_trip_status_accepted) {
  QEXPECT(rv64_general_image_valid(ok_image(), kUserHi));
  auto img = ok_image();
  img.status = 0u;
  QEXPECT(rv64_general_image_valid(img, kUserHi));
  img.status = kRv64SstatusKernelOwned;  // every kernel-owned bit set: ignored, not rejected
  QEXPECT(rv64_general_image_valid(img, kUserHi));
  img = ok_image();
  img.pc = kUserHi - 2u;
  img.sp = kUserHi - 1u;
  img.tp = 0u;
  QEXPECT(rv64_general_image_valid(img, kUserHi));
}

QTEST(pc_sp_tp_bounds) {
  auto img = ok_image();
  img.pc = 0u;
  QEXPECT(!rv64_general_image_valid(img, kUserHi));
  img = ok_image();
  img.pc = kUserHi;
  QEXPECT(!rv64_general_image_valid(img, kUserHi));
  img = ok_image();
  img.sp = kUserHi;  // previously accepted (off-by-one)
  QEXPECT(!rv64_general_image_valid(img, kUserHi));
  img = ok_image();
  img.tp = kUserHi;  // previously unchecked
  QEXPECT(!rv64_general_image_valid(img, kUserHi));
  img = ok_image();
  img.tp = 0xFFFF'FFFF'FFFF'F000ull;
  QEXPECT(!rv64_general_image_valid(img, kUserHi));
}

QTEST(privileged_and_reserved_status_bits_rejected) {
  const uint64_t forbidden[] = {
      1ull << 1u,   // SIE
      1ull << 6u,   // UBE
      1ull << 8u,   // SPP (S-mode return)
      1ull << 18u,  // SUM
      1ull << 19u,  // MXR
      1ull << 0u,   // reserved (WPRI)
      1ull << 17u,  // reserved
      1ull << 34u,  // reserved
      1ull << 62u,  // reserved
  };
  for (uint64_t bit : forbidden) {
    auto img = ok_image();
    img.status |= bit;
    QEXPECT(!rv64_general_image_valid(img, kUserHi));
  }
}

QTEST(fcsr_upper_bits_mbz) {
  QEXPECT(rv64_fcsr_valid(0u));
  QEXPECT(rv64_fcsr_valid(0x1Fu));         // fflags
  QEXPECT(rv64_fcsr_valid(0xE0u));         // frm
  QEXPECT(!rv64_fcsr_valid(0x100u));       // bit 8
  QEXPECT(!rv64_fcsr_valid(0x8000'0000u)); // bit 31
  QEXPECT(!rv64_fcsr_valid(1ull << 32u));  // upper 32 MBZ
}

QTEST_MAIN("rv64_state_check")

// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// Normative RV64 THREAD_WRITE_STATE validation (docs/rv64-abi.md §2 "Write Validation").
// Standalone (no module imports) so the exact rules Rv64Hw::state_write applies are unit-tested on
// the host by tests/rv64_state_check_tests.cpp. Violations are rejected, never silently repaired.

#include <stdint.h>

namespace quark::arch {

// sstatus bits a U-mode register image must leave zero: SIE (1), UBE (6), SPP (8), SUM (18),
// MXR (19), and every bit RV64 does not define for sstatus (reserved).
// Kernel-owned bits whose image value is ignored, so a THREAD_READ_STATE image can be written
// back unchanged: SPIE (5), VS (10:9), FS (14:13), XS (16:15), UXL (33:32), SD (63).
// The kernel never loads the image's status into hardware: rv64_enter_umode derives sstatus
// from the live CSR (SPP = U, SIE/SUM/MXR clear, SPIE and FS set).
constexpr uint64_t kRv64SstatusKernelOwned =
    (1ull << 5u) | (3ull << 9u) | (3ull << 13u) | (3ull << 15u) | (3ull << 32u) | (1ull << 63u);

// fcsr: only frm (7:5) and fflags (4:0) are defined; bits 63:8 are MBZ.
constexpr uint64_t kRv64FcsrValidMask = 0xFFull;

struct Rv64GeneralImage {
  uint64_t pc;
  uint64_t sp;
  uint64_t tp;
  uint64_t status;
};

// `user_hi` is the exclusive top of the user VA range (BootConfig::user_va_limit).
constexpr bool rv64_general_image_valid(const Rv64GeneralImage& img, uint64_t user_hi) noexcept {
  if (img.pc == 0u || img.pc >= user_hi) return false;
  if (img.sp >= user_hi || img.tp >= user_hi) return false;
  if ((img.status & ~kRv64SstatusKernelOwned) != 0u) return false;
  return true;
}

constexpr bool rv64_fcsr_valid(uint64_t fcsr) noexcept {
  return (fcsr & ~kRv64FcsrValidMask) == 0u;
}

}  // namespace quark::arch

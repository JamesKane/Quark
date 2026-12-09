// SPDX-License-Identifier: BSD-2-Clause
// Host tests for the bare-metal trap-side syscall decoder (arch/common/syscall_abi.hpp).
#include "qtest.hpp"
#include "syscall_abi.hpp"

using namespace quark::arch;

namespace {
constexpr uint64_t arm64_esr(uint64_t ec, uint64_t imm16) noexcept {
  return (ec << 26u) | (1ull << 25u) | (imm16 & 0xFFFFu);  // IL = 1 (32-bit insn)
}
}  // namespace

// Compile-time checks: the decoder is usable in constant expressions.
static_assert(decode_tagged_syscall(0x5100'0038ull).is_syscall);
static_assert(decode_tagged_syscall(0x5100'0038ull).number == 0x38u);
static_assert(!decode_tagged_syscall(0x38ull).is_syscall);
static_assert(decode_arm64_svc(arm64_esr(0x15u, 0x510u), 0x38u).number == 0x38u);

QTEST(tagged_syscall_accepts_tag_and_extracts_low16) {
  constexpr uint64_t kNums[] = {0x00ull, 0x01ull, 0x38ull, 0x40ull, 0x41ull, 0xFFFFull};
  for (uint64_t n : kNums) {
    const auto d = decode_tagged_syscall(kSyscallTag | n);
    QEXPECT(d.is_syscall);
    QEXPECT(d.number == static_cast<uint32_t>(n));
  }
}

QTEST(tagged_syscall_rejects_untagged_and_bad_upper_bits) {
  QEXPECT(!decode_tagged_syscall(0ull).is_syscall);
  QEXPECT(!decode_tagged_syscall(0x38ull).is_syscall);                // legacy raw number
  QEXPECT(!decode_tagged_syscall(0x5000'0038ull).is_syscall);         // wrong tag
  QEXPECT(!decode_tagged_syscall(0x5101'0038ull).is_syscall);         // bit 16 set
  QEXPECT(!decode_tagged_syscall(0x5180'0038ull).is_syscall);         // bit 23 set
  QEXPECT(!decode_tagged_syscall(0xD100'0038ull).is_syscall);         // bit 31 set
  QEXPECT(!decode_tagged_syscall(0x1'5100'0038ull).is_syscall);       // upper 32 MBZ
  QEXPECT(!decode_tagged_syscall(0xFFFF'FFFF'5100'0038ull).is_syscall);
  QEXPECT(!decode_tagged_syscall(0xFFFF'FFFF'FFFF'FFFFull).is_syscall);
}

QTEST(arm64_svc_requires_imm_0x510_and_reads_x16) {
  const auto ok = decode_arm64_svc(arm64_esr(0x15u, 0x510u), 0x21u);
  QEXPECT(ok.is_syscall);
  QEXPECT(ok.number == 0x21u);
  QEXPECT(decode_arm64_svc(arm64_esr(0x15u, 0x510u), 0u).is_syscall);

  QEXPECT(!decode_arm64_svc(arm64_esr(0x15u, 0x000u), 0x21u).is_syscall);  // legacy svc #0
  QEXPECT(!decode_arm64_svc(arm64_esr(0x15u, 0x511u), 0x21u).is_syscall);
  QEXPECT(!decode_arm64_svc(arm64_esr(0x15u, 0xFFFFu), 0x21u).is_syscall);
  QEXPECT(!decode_arm64_svc(arm64_esr(0x11u, 0x510u), 0x21u).is_syscall);  // AArch32 SVC
  QEXPECT(!decode_arm64_svc(arm64_esr(0x16u, 0x510u), 0x21u).is_syscall);  // HVC
}

QTEST(arm64_svc_out_of_range_x16_is_unsupported_not_foreign) {
  const auto d = decode_arm64_svc(arm64_esr(0x15u, 0x510u), 0x1'0000'0021ull);
  QEXPECT(d.is_syscall);
  QEXPECT(d.number == 0xFFFF'FFFFu);
}

QTEST_MAIN("syscall_abi")

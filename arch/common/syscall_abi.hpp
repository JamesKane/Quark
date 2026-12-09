// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// Trap-side decoding of the normative Quark ABI v1 syscall calling convention
// (docs/03-wire-abi-and-tooling.md §1, docs/rv64-abi.md §1). Standalone (no module imports)
// so the exact same decoder is unit-tested on the host by tests/syscall_abi_tests.cpp.

#include <stdint.h>

namespace quark::arch {

// AMD64 `rax` / RV64 `a7`: 0x5100_0000 | n, upper 32 bits MBZ, n in the low 16 bits.
constexpr uint64_t kSyscallTag = 0x5100'0000ull;
constexpr uint64_t kSyscallTagMask = 0xFFFF'FFFF'FFFF'0000ull;
constexpr uint64_t kSyscallNumberMask = 0x0000'0000'0000'FFFFull;

// ARM64: `svc #0x510` (ESR_EL1.EC = 0x15, ISS[15:0] = imm16), call number in x16.
constexpr uint32_t kArm64SvcImm = 0x510u;
constexpr uint64_t kArm64EcSvc64 = 0x15u;

struct SyscallDecode {
  bool is_syscall{false};  // false -> reflect as FaultClass::ForeignTrap
  uint32_t number{0};
};

// AMD64 / RV64: decode the tagged call-number register.
constexpr SyscallDecode decode_tagged_syscall(uint64_t reg) noexcept {
  if ((reg & kSyscallTagMask) != kSyscallTag) return SyscallDecode{false, 0u};
  return SyscallDecode{true, static_cast<uint32_t>(reg & kSyscallNumberMask)};
}

// ARM64: decode an EL0 synchronous exception already known to be an SVC (EC = 0x15).
// Only `svc #0x510` is a Quark syscall; the number comes from x16. A number that does not
// fit in 32 bits is still a syscall, passed as 0xFFFF_FFFF so the decoder returns UNSUPPORTED.
constexpr SyscallDecode decode_arm64_svc(uint64_t esr, uint64_t x16) noexcept {
  if (((esr >> 26u) & 0x3Fu) != kArm64EcSvc64) return SyscallDecode{false, 0u};
  if ((esr & 0xFFFFu) != kArm64SvcImm) return SyscallDecode{false, 0u};
  const uint32_t n = (x16 <= 0xFFFF'FFFFull) ? static_cast<uint32_t>(x16) : 0xFFFF'FFFFu;
  return SyscallDecode{true, n};
}

// Size in bytes of each ISA's syscall trap instruction. Trap frames already hold the
// address *after* it (ELR_EL1 for SVC, RCX for SYSCALL, sepc + 4 after the HAL advances it),
// so a reflected ForeignTrap reports `pc = resume_pc - size` and FaultResume continues past it.
constexpr uint64_t kArm64SvcBytes = 4u;
constexpr uint64_t kAmd64SyscallBytes = 2u;
constexpr uint64_t kRv64EcallBytes = 4u;

}  // namespace quark::arch

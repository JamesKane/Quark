// SPDX-License-Identifier: BSD-2-Clause
export module quark.abi:error;

import quark.std;

export namespace quark::abi {

using qstd::u16;

/// Wire status values (`0x00`..=`0x16`).
enum class Status : u16 {
  Ok = 0x00,
  BadHandle = 0x01,
  Revoked = 0x02,
  NoRights = 0x03,
  KindMismatch = 0x04,
  NotTransferable = 0x05,
  PeerDead = 0x06,
  WouldBlock = 0x07,
  TimedOut = 0x08,
  NotStopped = 0x09,
  AlreadyStarted = 0x0A,
  Quarantined = 0x0B,
  LeaseEnding = 0x0C,
  Busy = 0x0D,
  NoMemory = 0x0E,
  BudgetExceeded = 0x0F,
  QueueFull = 0x10,
  Invalid = 0x11,
  PolicyDenied = 0x12,
  Unsupported = 0x13,
  Conflict = 0x14,
  Interrupted = 0x15,
  OutOfRange = 0x16,
};

enum class ResolveError : qstd::u8 {
  OutOfBounds,
  Revoked,
};

enum class CapError : qstd::u8 {
  BadHandle,
  Revoked,
  InsufficientRights,
  KindMismatch,
  NotTransferable,
};

enum class StateError : qstd::u8 {
  PeerDead,
  WouldBlock,
  TimedOut,
  NotStopped,
  AlreadyStarted,
  Quarantined,
  LeaseEnding,
  Busy,
  Interrupted,
};

enum class ResourceError : qstd::u8 {
  ArenaExhausted,
  BudgetExceeded,
  QueueFull,
};

enum class ValidationError : qstd::u8 {
  InvalidOpcode,
  InvalidFlags,
  InvalidRange,
  WxViolation,
  UnalignedAddress,
  Unsupported,
  Conflict,
  OutOfRange,
};

enum class PolicyError : qstd::u8 {
  Denied,
};

struct SyscallError {
  using Inner = qstd::Variant<CapError, StateError, ResourceError, ValidationError, PolicyError>;
  Inner inner;

  constexpr SyscallError(CapError e) noexcept : inner(e) {}
  constexpr SyscallError(StateError e) noexcept : inner(e) {}
  constexpr SyscallError(ResourceError e) noexcept : inner(e) {}
  constexpr SyscallError(ValidationError e) noexcept : inner(e) {}
  constexpr SyscallError(PolicyError e) noexcept : inner(e) {}

  constexpr Status status() const noexcept {
    return qstd::visit(
        qstd::Overloaded{
            [](CapError e) noexcept -> Status {
              switch (e) {
                case CapError::BadHandle: return Status::BadHandle;
                case CapError::Revoked: return Status::Revoked;
                case CapError::InsufficientRights: return Status::NoRights;
                case CapError::KindMismatch: return Status::KindMismatch;
                case CapError::NotTransferable: return Status::NotTransferable;
              }
            },
            [](StateError e) noexcept -> Status {
              switch (e) {
                case StateError::PeerDead: return Status::PeerDead;
                case StateError::WouldBlock: return Status::WouldBlock;
                case StateError::TimedOut: return Status::TimedOut;
                case StateError::NotStopped: return Status::NotStopped;
                case StateError::AlreadyStarted: return Status::AlreadyStarted;
                case StateError::Quarantined: return Status::Quarantined;
                case StateError::LeaseEnding: return Status::LeaseEnding;
                case StateError::Busy: return Status::Busy;
                case StateError::Interrupted: return Status::Interrupted;
              }
            },
            [](ResourceError e) noexcept -> Status {
              switch (e) {
                case ResourceError::ArenaExhausted: return Status::NoMemory;
                case ResourceError::BudgetExceeded: return Status::BudgetExceeded;
                case ResourceError::QueueFull: return Status::QueueFull;
              }
            },
            [](ValidationError e) noexcept -> Status {
              switch (e) {
                case ValidationError::InvalidOpcode:
                case ValidationError::InvalidFlags:
                case ValidationError::InvalidRange:
                case ValidationError::WxViolation:
                case ValidationError::UnalignedAddress:
                  return Status::Invalid;
                case ValidationError::Unsupported: return Status::Unsupported;
                case ValidationError::Conflict: return Status::Conflict;
                case ValidationError::OutOfRange: return Status::OutOfRange;
              }
            },
            [](PolicyError e) noexcept -> Status {
              switch (e) {
                case PolicyError::Denied: return Status::PolicyDenied;
              }
            },
        },
        inner);
  }

  constexpr bool operator==(const SyscallError&) const noexcept = default;
};

}  // namespace quark::abi

// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// K2: what the bare-metal kernels share to run the core on several CPUs. The core assumes one
// entry at a time, so one lock covers it and everything the HAL reads from it; a CPU drops the
// lock only to run user code or to sleep.

#include <stdint.h>

namespace quark::arch {

constexpr uint32_t kSmpMaxCpus = 8;  // quark::core::kMaxCpus

class TicketLock {
 public:
  // `on_spin` runs while waiting, with interrupts masked: work another CPU waits on goes there.
  template <typename Fn>
  void lock(Fn&& on_spin) noexcept {
    const uint32_t me = __atomic_fetch_add(&next_, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&owner_, __ATOMIC_ACQUIRE) != me) on_spin();
  }
  void lock() noexcept {
    lock([] {});
  }
  void unlock() noexcept {
    __atomic_store_n(&owner_, __atomic_load_n(&owner_, __ATOMIC_RELAXED) + 1u, __ATOMIC_RELEASE);
  }

 private:
  uint32_t next_{0};
  uint32_t owner_{0};
};

struct SmpState {
  TicketLock lock{};
  uint32_t online{1};     // CPUs 0..online-1 are running; fixed before the kernel boots
  uint32_t ready{0};      // set once the kernel object exists
  uint32_t checked_in{1};
  // Under `lock`:
  uint32_t ipi_pending{0};  // bit n: CPU n has been sent an IPI it has not taken
  uint32_t idle_wait{0};    // bit n: CPU n sleeps with no timer of its own
  // Atomic: space index + 1 whose tables CPU n may be walking from user mode, else 0.
  uint32_t user_space[kSmpMaxCpus]{};

  bool all_asleep_for_good() const noexcept {
    return idle_wait == (1u << online) - 1u && ipi_pending == 0u;
  }
};

}  // namespace quark::arch

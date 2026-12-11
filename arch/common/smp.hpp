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

  // Shootdowns, for ISAs whose TLB and I-cache flushes are local to a CPU. Atomic.
  uint32_t active{0};  // bit n: CPU n has run, or may be about to run, user code
  uint32_t flush_gen{0};
  uint32_t flush_seen[kSmpMaxCpus]{};

  // Under `lock`: has every other active CPU flush, and waits. A CPU answers from user mode and
  // from sleep when the IPI lands, and from inside the lock's spin, so none of them can be stuck
  // behind the caller.
  template <typename Ipi>
  void shootdown(uint32_t me, Ipi&& ipi) noexcept {
    const uint32_t gen = __atomic_add_fetch(&flush_gen, 1u, __ATOMIC_SEQ_CST);
    const uint32_t others = __atomic_load_n(&active, __ATOMIC_SEQ_CST) & ~(1u << me);
    for (uint32_t c = 0; c < kSmpMaxCpus; ++c) {
      if ((others & (1u << c)) != 0u) ipi(c);
    }
    for (uint32_t c = 0; c < kSmpMaxCpus; ++c) {
      if ((others & (1u << c)) == 0u) continue;
      while (__atomic_load_n(&flush_seen[c], __ATOMIC_ACQUIRE) < gen) {
      }
    }
  }

  // `flush` must drop every user translation and stale instruction this CPU holds.
  template <typename Flush>
  void answer_shootdown(uint32_t me, Flush&& flush) noexcept {
    const uint32_t gen = __atomic_load_n(&flush_gen, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&flush_seen[me], __ATOMIC_RELAXED) == gen) return;
    flush();
    __atomic_store_n(&flush_seen[me], gen, __ATOMIC_RELEASE);
  }

  bool all_asleep_for_good() const noexcept {
    return idle_wait == (1u << online) - 1u && ipi_pending == 0u;
  }
};

}  // namespace quark::arch

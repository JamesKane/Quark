// SPDX-License-Identifier: BSD-2-Clause
// `quark_bench` (Swift `QuarkBench/main.swift`): Tier 1 syscall benchmarks on the simulator.
// One JSON line per benchmark: hardware operation counts for one op and wall-clock percentiles.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <vector>

import quark.std;
import quark.abi;
import quark.core;
import quark.sim;
import quark.sim.counting;

using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;
using qstd::u64;
using qstd::u32;

namespace {

constexpr u64 kBenchScratchVa = 0x0000'7000'0000ull;

struct BenchMachine {
  HostKernelBacking backing{HostKernelCapacities::standard()};
  CountingHw<SimHw> hw{SimHw{Granule::K4}, {}};
  qstd::Optional<Kernel> kernel{};
  BootHandles boot{};

  BenchMachine() {
    const BootConfig config{};
    auto r = Kernel::boot(hw, config, backing.make_arenas(config.granule));
    if (!r.has_value()) {
      std::fprintf(stderr, "quark_bench: boot failed\n");
      std::exit(1);
    }
    kernel = qstd::Optional<Kernel>{qstd::move(r->kernel)};
    boot = r->handles;
    (void)hw.inner.map_direct(cur_domain(), Va{kBenchScratchVa}, PhysFrame{PhysAddr{0xF000'0000ull}},
                              PageProt::ReadWrite, CoherenceClass::Cached);
  }

  SlotIdx<DomainTag> cur_domain() const {
    return kernel->arenas().threads.get(*kernel->current_thread(CpuId::boot())).value()->domain.idx;
  }

  Completion sys(u32 number, u64 a0 = 0, u64 a1 = 0, u64 a2 = 0, u64 a3 = 0) {
    const auto caller = *kernel->current_thread(CpuId::boot());
    (void)kernel->entry(hw, CpuId::boot(), EntrySyscall{number, {a0, a1, a2, a3, 0, 0}});
    return kernel->last_completion(caller).value_or(Completion{});
  }
};

template <typename Op>
void run_bench(const char* name, int iters, int warmup, int syscalls_per_op, BenchMachine& m, Op op) {
  for (int i = 0; i < warmup; ++i) op(m);
  const HwCounts before = m.hw.counts;
  op(m);
  const HwCounts delta = m.hw.counts.since(before);

  std::vector<u64> samples{};
  samples.reserve(static_cast<std::size_t>(iters));
  for (int i = 0; i < iters; ++i) {
    const auto t0 = std::chrono::steady_clock::now();
    op(m);
    const auto dt = std::chrono::steady_clock::now() - t0;
    samples.push_back(static_cast<u64>(std::chrono::duration_cast<std::chrono::nanoseconds>(dt).count()));
  }
  std::sort(samples.begin(), samples.end());
  const std::size_t n = samples.size();
  const u64 p50 = samples[n / 2];
  const u64 p95 = samples[(n * 95) / 100];
  const u64 p99 = samples[(n * 99) / 100];

  std::string disabled{};
  auto add = [&](bool off, const char* knob) {
    if (!off) return;
    if (!disabled.empty()) disabled += ",";
    disabled += "\"";
    disabled += knob;
    disabled += "\"";
  };
  add(HardeningKnobs::kNoIotlbDrain, "bench-no-iotlb-drain");
  add(HardeningKnobs::kNoWxSync, "bench-no-wx-sync");
  add(HardeningKnobs::kNoPciSever, "bench-no-pci-sever");

  std::printf(
      "{\"bench\":\"%s\",\"abi_v\":%u,\"hardened\":%s,\"disabled_hardening_knobs\":[%s],\"syscalls\":%d,"
      "\"hw_total\":%llu,\"hw_mem_ops\":%llu,\"hw_flush\":%llu,\"hw_sync_icache\":%llu,\"iters\":%d,"
      "\"p50_ns\":%llu,\"p95_ns\":%llu,\"p99_ns\":%llu}\n",
      name, static_cast<unsigned>(AbiManifest::kVersion), HardeningKnobs::is_hardened() ? "true" : "false",
      disabled.c_str(), syscalls_per_op, static_cast<unsigned long long>(delta.total()),
      static_cast<unsigned long long>(delta.mem_ops()), static_cast<unsigned long long>(delta.flush),
      static_cast<unsigned long long>(delta.sync_instructions), iters, static_cast<unsigned long long>(p50),
      static_cast<unsigned long long>(p95), static_cast<unsigned long long>(p99));
}

}  // namespace

int main(int argc, char** argv) {
  int iters = 5'000;
  int warmup = 500;
  bool filtered = false;
  std::set<std::string> only{};
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
      iters = std::max(1, std::atoi(argv[++i]));
    } else if (std::strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
      warmup = std::max(0, std::atoi(argv[++i]));
    } else if (std::strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
      filtered = true;
      std::string list = argv[++i];
      std::size_t start = 0;
      while (start <= list.size()) {
        const std::size_t comma = list.find(',', start);
        only.insert(list.substr(start, comma == std::string::npos ? std::string::npos : comma - start));
        if (comma == std::string::npos) break;
        start = comma + 1;
      }
    }
  }
  auto want = [&](const char* prefix) { return !filtered || only.contains(prefix); };

  BenchMachine m{};
  const SlotIdx<DomainTag> dom = m.cur_domain();

  if (want("B1")) {
    run_bench("B1_null_syscall", iters, warmup, 1, m, [](BenchMachine& b) { (void)b.sys(syscall::kTimeNow); });
    run_bench("B1_decode_reject", iters, warmup, 1, m, [](BenchMachine& b) { (void)b.sys(0x3FFFu); });
  }
  if (want("B2")) {
    const u64 sig = m.sys(syscall::kSignalCreate).r0;
    run_bench("B2_cap_info", iters, warmup, 1, m, [sig](BenchMachine& b) { (void)b.sys(syscall::kCapInfo, sig); });
  }
  if (want("B4")) {
    run_bench("B4_mem_create_clone_wx_destroy", std::max(100, iters / 20), std::min(50, warmup), 4, m,
              [](BenchMachine& b) {
                const u64 mem = b.sys(syscall::kMemCreate, 1u, u64(PageProt::ReadWrite), 0, 0).r0;
                const u64 rx = b.sys(syscall::kMemCloneCow, mem, u64(PageProt::ReadExec), 0).r0;
                (void)b.sys(syscall::kCapDestroy, rx);
                (void)b.sys(syscall::kCapDestroy, mem);
              });
  }
  if (want("B6")) {
    const u64 sig = m.sys(syscall::kSignalCreate).r0;
    RaiseItem raise{};
    raise.signal = sig;
    raise.bits = 1u;
    const auto bytes = raise.to_bytes();
    (void)m.hw.inner.write_user(dom, *UserPtr::from_raw(kBenchScratchVa), qstd::Span<const qstd::u8>(bytes));
    run_bench("B6_signal_raise_1", iters, warmup, 1, m,
              [](BenchMachine& b) { (void)b.sys(syscall::kSignalRaise, kBenchScratchVa, 1u); });
  }
  return 0;
}

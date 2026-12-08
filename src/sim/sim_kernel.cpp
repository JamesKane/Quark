// SPDX-License-Identifier: BSD-2-Clause
// Single instantiation of Kernel::boot<SimHw> and Kernel::entry<SimHw> inside quark_sim.
module quark.sim;

namespace quark::sim {

qstd::Expected<Kernel::BootResult, SyscallError> sim_boot(
    SimHw& hw, BootConfig config, KernelArenas&& arenas) noexcept {
  return Kernel::boot(hw, config, qstd::move(arenas));
}

Exit sim_entry(Kernel& k, SimHw& hw, CpuId cpu, Entry event) noexcept {
  return k.entry(hw, cpu, event);
}

}  // namespace quark::sim

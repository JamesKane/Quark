// SPDX-License-Identifier: BSD-2-Clause
// Hardware-call counting wrapper for benchmarking (Swift `QuarkBench/CountingHw.swift`).
module;

#include <utility>

export module quark.sim.counting;

export import quark.sim;

export namespace quark::sim {

using namespace quark::abi;
using namespace quark::core;

/// Swift `HwCounts`: one counter per hardware operation the kernel requests.
struct HwCounts {
  u64 space_create{0}, space_retire{0}, map{0}, map_device{0}, unmap{0}, protect{0}, flush{0};
  u64 zero{0}, copy{0}, sync_instructions{0}, read_user{0}, write_user{0}, config_access{0};
  u64 port_access{0}, function_control{0}, line_ops{0}, msi_wire_route{0}, io_bind{0}, io_map{0};
  u64 io_unmap{0}, io_block{0}, io_invalidate{0}, io_next_fault{0}, thread_init{0}, thread_tls{0};
  u64 thread_discard{0}, state_read{0}, state_write{0}, set_timer{0}, notify{0};

  constexpr u64 mem_ops() const noexcept {
    return space_create + space_retire + map + map_device + unmap + protect + flush + zero + copy +
           sync_instructions;
  }
  constexpr u64 total() const noexcept {
    return mem_ops() + read_user + write_user + config_access + port_access + function_control + line_ops +
           msi_wire_route + io_bind + io_map + io_unmap + io_block + io_invalidate + io_next_fault + thread_init +
           thread_tls + thread_discard + state_read + state_write + set_timer + notify;
  }
  constexpr HwCounts since(const HwCounts& e) const noexcept {
    HwCounts d{};
    d.space_create = space_create - e.space_create; d.space_retire = space_retire - e.space_retire;
    d.map = map - e.map; d.map_device = map_device - e.map_device; d.unmap = unmap - e.unmap;
    d.protect = protect - e.protect; d.flush = flush - e.flush; d.zero = zero - e.zero; d.copy = copy - e.copy;
    d.sync_instructions = sync_instructions - e.sync_instructions; d.read_user = read_user - e.read_user;
    d.write_user = write_user - e.write_user; d.config_access = config_access - e.config_access;
    d.port_access = port_access - e.port_access; d.function_control = function_control - e.function_control;
    d.line_ops = line_ops - e.line_ops; d.msi_wire_route = msi_wire_route - e.msi_wire_route;
    d.io_bind = io_bind - e.io_bind; d.io_map = io_map - e.io_map; d.io_unmap = io_unmap - e.io_unmap;
    d.io_block = io_block - e.io_block; d.io_invalidate = io_invalidate - e.io_invalidate;
    d.io_next_fault = io_next_fault - e.io_next_fault; d.thread_init = thread_init - e.thread_init;
    d.thread_tls = thread_tls - e.thread_tls; d.thread_discard = thread_discard - e.thread_discard;
    d.state_read = state_read - e.state_read; d.state_write = state_write - e.state_write;
    d.set_timer = set_timer - e.set_timer; d.notify = notify - e.notify;
    return d;
  }
  constexpr bool operator==(const HwCounts&) const noexcept = default;
};

/// Swift `CountingHw`: forwards every call to `inner`, counting each hardware operation.
template <typename Inner>
struct CountingHw {
  Inner inner;
  // Mutable so a read through a const wrapper (the kernel reads user memory via `const H&`)
  // still counts, as Swift's mutating `readUser` does.
  mutable HwCounts counts{};

#define QUARK_COUNTED(name, counter)                                  \
  template <typename... A>                                            \
  decltype(auto) name(A&&... a) {                                     \
    ++counts.counter;                                                 \
    return inner.name(std::forward<A>(a)...);                         \
  }
#define QUARK_FORWARD(name)                                           \
  template <typename... A>                                            \
  decltype(auto) name(A&&... a) const {                               \
    return inner.name(std::forward<A>(a)...);                         \
  }

  QUARK_COUNTED(space_create, space_create)
  QUARK_COUNTED(space_retire, space_retire)
  QUARK_COUNTED(map, map)
  QUARK_COUNTED(map_device, map_device)
  QUARK_COUNTED(unmap, unmap)
  QUARK_COUNTED(protect, protect)
  QUARK_COUNTED(flush, flush)
  QUARK_FORWARD(flush_status)
  QUARK_COUNTED(zero, zero)
  QUARK_COUNTED(copy, copy)
  QUARK_COUNTED(write_frame, copy)  // a frame write is counted with the copy that fills the frame
  QUARK_FORWARD(read_frame)  // a kernel-side read of a frame: not a hardware operation the benchmarks count
  QUARK_COUNTED(sync_instructions, sync_instructions)
  QUARK_COUNTED(read_user, read_user)
  template <typename... A>
  decltype(auto) read_user(A&&... a) const {
    ++counts.read_user;
    return inner.read_user(std::forward<A>(a)...);
  }
  QUARK_COUNTED(write_user, write_user)
  QUARK_COUNTED(config_read, config_access)
  QUARK_COUNTED(config_write, config_access)
  QUARK_COUNTED(function_control, function_control)
  QUARK_COUNTED(port_read, port_access)
  QUARK_COUNTED(port_write, port_access)
  QUARK_COUNTED(msi_route, msi_wire_route)
  QUARK_COUNTED(wire_route, msi_wire_route)
  QUARK_COUNTED(line_mask, line_ops)
  QUARK_COUNTED(line_unmask, line_ops)
  QUARK_COUNTED(line_unroute, line_ops)
  QUARK_FORWARD(io_caps)
  QUARK_COUNTED(io_bind, io_bind)
  QUARK_COUNTED(io_bind_platform, io_bind)
  QUARK_COUNTED(io_map, io_map)
  QUARK_COUNTED(io_unmap, io_unmap)
  QUARK_COUNTED(io_block, io_block)
  QUARK_COUNTED(io_invalidate, io_invalidate)
  QUARK_FORWARD(sync_status)
  QUARK_COUNTED(io_next_fault, io_next_fault)
  QUARK_COUNTED(thread_init, thread_init)
  QUARK_COUNTED(thread_set_tls, thread_tls)
  QUARK_COUNTED(thread_emulate_return, state_write)  // Swift counts it as a state write
  QUARK_COUNTED(thread_discard, thread_discard)
  QUARK_FORWARD(state_len)
  QUARK_COUNTED(state_read, state_read)
  QUARK_COUNTED(state_write, state_write)
  QUARK_FORWARD(now)
  QUARK_COUNTED(set_timer, set_timer)
  QUARK_COUNTED(notify, notify)

  template <typename... A>
  void debug_mark(A&&... a) {
    inner.debug_mark(std::forward<A>(a)...);
  }

#undef QUARK_COUNTED
#undef QUARK_FORWARD
};

static_assert(HwDevice<CountingHw<SimHw>>);

}  // namespace quark::sim

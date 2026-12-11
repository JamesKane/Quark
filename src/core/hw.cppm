// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:hw;

import quark.std;
import quark.abi;

export namespace quark::core {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;
using namespace quark::abi;

enum class FunctionMode : u8 {
  Off = 0,
  Decode = 1,
  DecodeAndMaster = 2,
};

constexpr bool function_mode_is_master(FunctionMode m) noexcept {
  return m == FunctionMode::DecodeAndMaster;
}

struct PhysFrame {
  PhysAddr addr;
  constexpr bool operator==(const PhysFrame&) const noexcept = default;
};

struct FlushEpoch {
  u64 raw{0};
  constexpr bool operator==(const FlushEpoch&) const noexcept = default;
};

enum class SyncStatus : u8 {
  Pending = 0,
  Done = 1,
  Failed = 2,
};

struct IoCaps {
  bool confines{true};
  u8 iova_bits{48};
  bool translates_interrupts{true};
  u8 platform_smmus{0};  // SMMUs 1..n take platform stream IDs; none may also serve PCI
  constexpr bool operator==(const IoCaps&) const noexcept = default;
};

struct IoFault {
  SlotIdx<DeviceCtxTag> context;
  Iova iova;
  Direction direction;
  u32 reason;
  constexpr bool operator==(const IoFault&) const noexcept = default;
};

struct MsiMessage {
  PhysAddr address;
  u32 data{0};
  constexpr bool operator==(const MsiMessage&) const noexcept = default;
};

enum class UserFault : u8 {
  NotMapped = 0,
  NotPermitted = 1,
  Device = 2,
};

// ---------------------------------------------------------------------------
// Kernel Entry & Exit algebraic events
// ---------------------------------------------------------------------------
struct EntrySyscall {
  u32 number;
  qstd::Array<u64, 6> args;
  constexpr bool operator==(const EntrySyscall&) const noexcept = default;
};
struct EntryFault {
  FaultInfo info;
  constexpr bool operator==(const EntryFault&) const noexcept = default;
};
struct EntryTimer {
  constexpr bool operator==(const EntryTimer&) const noexcept = default;
};
struct EntryLine {
  SlotIdx<LineTag> line;
  constexpr bool operator==(const EntryLine&) const noexcept = default;
};
struct EntryIoFault {
  constexpr bool operator==(const EntryIoFault&) const noexcept = default;
};
struct EntryCrossCpu {
  constexpr bool operator==(const EntryCrossCpu&) const noexcept = default;
};
using Entry =
    qstd::Variant<EntrySyscall, EntryFault, EntryTimer, EntryLine, EntryIoFault, EntryCrossCpu>;

struct ExitRun {
  GenId<ThreadTag> thread;
  constexpr bool operator==(const ExitRun&) const noexcept = default;
};
struct ExitIdle {
  constexpr bool operator==(const ExitIdle&) const noexcept = default;
};
struct ExitHalt {
  u8 code{0};
  constexpr bool operator==(const ExitHalt&) const noexcept = default;
};
using Exit = qstd::Variant<ExitRun, ExitIdle, ExitHalt>;

// ---------------------------------------------------------------------------
// Minimal boot console concept (for early bare-metal bringup)
// ---------------------------------------------------------------------------
template <typename H>
concept BootConsole = requires(H& hw, const char* msg) {
  { hw.console_write(msg) } noexcept;
  { hw.poweroff(u8{}) } noexcept;
};

// ---------------------------------------------------------------------------
// Full Hardware Abstraction Concept (`HwDevice` — zero virtual dispatch)
// ---------------------------------------------------------------------------
template <typename H>
concept HwDevice = requires(H& hw,
                            const H& chw,
                            SlotIdx<DomainTag> space,
                            Va va,
                            PhysFrame frame,
                            PageProt prot,
                            CoherenceClass coh,
                            DeviceAccess access,
                            FlushEpoch epoch,
                            UserPtr uptr_va,
                            qstd::Span<u8> mut_bytes,
                            qstd::Span<const u8> ro_bytes,
                            Rid rid,
                            u16 off16,
                            qstd::usize usize_v,
                            AccessWidth width,
                            u32 val32,
                            FunctionMode fmode,
                            SlotIdx<LineTag> line,
                            CpuId cpu,
                            TriggerMode trig,
                            SlotIdx<DeviceCtxTag> dctx,
                            IoPage iova_pg,
                            IoSyncToken tok,
                            SlotIdx<ThreadTag> thr,
                            qstd::Optional<UserPtr> opt_ptr,
                            StateFlavor flavor,
                            qstd::Optional<Instant> opt_inst,
                            u64 arg64,
                            bool flag) {
  // Address spaces
  { hw.space_create(space) } -> qstd::SameAs<qstd::Expected<void, ResourceError>>;
  { hw.space_retire(space) } -> qstd::SameAs<FlushEpoch>;
  { hw.map(space, va, frame, prot, coh) } -> qstd::SameAs<qstd::Expected<void, ResourceError>>;
  { hw.map_device(space, va, frame, access) } -> qstd::SameAs<qstd::Expected<void, ResourceError>>;
  { hw.unmap(space, va) };
  { hw.protect(space, va, prot) };
  // TLB shootdown contract: `flush` returns strictly increasing epochs, and epochs complete in
  // issue order (once epoch n is `Done`, every earlier epoch is `Done` or `Failed`). `Failed`
  // is terminal. Frames whose last recorded epoch is not `Done` are never reused.
  { hw.flush(space) } -> qstd::SameAs<FlushEpoch>;
  { chw.flush_status(epoch) } -> qstd::SameAs<SyncStatus>;

  // Memory contents
  { hw.zero(frame) };
  { hw.copy(frame, frame) };
  { hw.write_frame(frame, usize_v, ro_bytes) };  // kernel write into a frame no user mapping reaches
  { chw.read_frame(frame, usize_v, mut_bytes) };  // kernel read of a frame, whatever maps it
  { hw.sync_instructions(frame) };
  { hw.read_user(space, uptr_va, mut_bytes) } -> qstd::SameAs<qstd::Expected<void, UserFault>>;
  { hw.write_user(space, uptr_va, ro_bytes) } -> qstd::SameAs<qstd::Expected<void, UserFault>>;

  // Config space & I/O ports
  { hw.config_read(rid, off16, width) } -> qstd::SameAs<u32>;
  { hw.config_write(rid, off16, width, val32) };
  { hw.function_control(rid, fmode) };
  { hw.port_read(off16, width) } -> qstd::SameAs<u32>;
  { hw.port_write(off16, width, val32) };

  // Interrupt lines
  { hw.msi_route(line, rid, off16, cpu) } -> qstd::SameAs<qstd::Expected<MsiMessage, ValidationError>>;
  { hw.wire_route(line, off16, trig, cpu) } -> qstd::SameAs<qstd::Expected<void, ValidationError>>;
  { hw.line_mask(line) };
  { hw.line_unmask(line) };
  { hw.line_unroute(line) } -> qstd::SameAs<IoSyncToken>;

  // IOMMU
  { chw.io_caps() } -> qstd::SameAs<IoCaps>;
  { hw.io_bind(dctx, rid) } -> qstd::SameAs<qstd::Expected<void, ResourceError>>;
  // (context, platform SMMU, stream ID)
  { hw.io_bind_platform(dctx, u8{1}, u16{0}) } -> qstd::SameAs<qstd::Expected<void, ResourceError>>;
  { hw.io_map(dctx, iova_pg, frame, access) } -> qstd::SameAs<qstd::Expected<void, ResourceError>>;
  { hw.io_unmap(dctx, iova_pg) };
  { hw.io_block(dctx) } -> qstd::SameAs<IoSyncToken>;
  { hw.io_invalidate(dctx) } -> qstd::SameAs<IoSyncToken>;
  { chw.sync_status(tok) } -> qstd::SameAs<SyncStatus>;
  { hw.io_next_fault() } -> qstd::SameAs<qstd::Optional<IoFault>>;

  // Thread frames & register images
  { hw.thread_init(thr, uptr_va, uptr_va, arg64) };
  { hw.thread_set_tls(thr, opt_ptr, opt_ptr) };
  // FAULT_RESOLVE(EmulateReturn): write a foreign-syscall return (two values + carry/error flag)
  // into the thread's ISA return registers; the resume address is left unchanged.
  { hw.thread_emulate_return(thr, arg64, arg64, flag) };
  { hw.thread_discard(thr) };
  { chw.state_len(flavor) } -> qstd::SameAs<usize>;
  { hw.state_read(thr, flavor, mut_bytes) } -> qstd::SameAs<usize>;
  { hw.state_write(thr, flavor, ro_bytes) } -> qstd::SameAs<qstd::Expected<void, ValidationError>>;

  // Time, cross-CPU notify, debug trace
  { chw.now() } -> qstd::SameAs<Instant>;
  { hw.set_timer(cpu, opt_inst) };
  { hw.notify(cpu) };
  { hw.debug_mark(arg64, arg64) };
};

}  // namespace quark::core

// SPDX-License-Identifier: BSD-2-Clause
export module quark.abi:request;

import quark.std;
import :error;
import :types;
import :wire;

export namespace quark::abi {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;

// ---------------------------------------------------------------------------
// Sub-request algebraic types
// ---------------------------------------------------------------------------
struct BudgetUnlimited {
  constexpr bool operator==(const BudgetUnlimited&) const noexcept = default;
};
struct BudgetReplenishing {
  Duration budget_ns;
  Duration period_ns;
  constexpr bool operator==(const BudgetReplenishing&) const noexcept = default;
};
using BudgetSpec = qstd::Variant<BudgetUnlimited, BudgetReplenishing>;

struct SchedSetFixedPriority {
  FixedPriority priority;
  constexpr bool operator==(const SchedSetFixedPriority&) const noexcept = default;
};
struct SchedSetBudget {
  BudgetSpec spec;
  constexpr bool operator==(const SchedSetBudget&) const noexcept = default;
};
struct SchedSetTimeConstraint {
  Duration budget_ns;
  Duration constraint_ns;
  Duration period_ns;
  constexpr bool operator==(const SchedSetTimeConstraint&) const noexcept = default;
};
struct SchedBindWorkqueueFeedback {
  HandleId signal;
  u32 target_concurrency;
  constexpr bool operator==(const SchedBindWorkqueueFeedback&) const noexcept = default;
};
struct SchedClearWorkqueueFeedback {
  constexpr bool operator==(const SchedClearWorkqueueFeedback&) const noexcept = default;
};
using SchedConfigOp = qstd::Variant<
    SchedSetFixedPriority,
    SchedSetBudget,
    SchedSetTimeConstraint,
    SchedBindWorkqueueFeedback,
    SchedClearWorkqueueFeedback>;

enum class SchedQuery : u8 { Time = 0, Class = 1, Feedback = 2 };
/// `KSTATS` statistic sets (docs/05 §9).
enum class KStatSet : u8 { Arena = 0, Frames = 1, Cpu = 2, Domain = 3 };
/// `THREAD_INFO` queries (docs/05 §7.1).
/// `DOMAIN_ENUM` item kinds (docs/05 §7.2).
enum class EnumWhat : u8 { Threads = 0, Caps = 1, Mappings = 2, Children = 3 };
enum class ThreadQuery : u8 { State = 0, Times = 1, Sched = 2, Owner = 3, Exit = 4 };
/// `TRACE_OPEN` scope, `TRACE_CTL` operation (docs/05 §11.2).
enum class TraceScope : u8 { Subtree = 0, Global = 1 };
enum class TraceOp : u8 { Start = 0, Stop = 1, SetMask = 2, Reset = 3, SetWatermark = 4, SetMode = 5 };
enum class WordWidth : u8 { U32 = 0, U64 = 1 };
enum class AddrScope : u8 { Private = 0, Shared = 1 };
enum class StateFlavor : u8 { General = 0, Float = 1 };

struct AddrWaitPrivate {
  UserPtr va;
  WordWidth width;
  u64 expected;
  qstd::Optional<HandleId> owner;
  constexpr bool operator==(const AddrWaitPrivate&) const noexcept = default;
};
struct AddrWaitShared {
  UserPtr va;
  WordWidth width;
  u64 expected;
  constexpr bool operator==(const AddrWaitShared&) const noexcept = default;
};
using AddrWaitOp = qstd::Variant<AddrWaitPrivate, AddrWaitShared>;

struct AddrWakeOne {
  UserPtr va;
  AddrScope scope;
  qstd::Optional<HandleId> handoff_owner;
  constexpr bool operator==(const AddrWakeOne&) const noexcept = default;
};
struct AddrWakeAll {
  UserPtr va;
  AddrScope scope;
  constexpr bool operator==(const AddrWakeAll&) const noexcept = default;
};
using AddrWakeOp = qstd::Variant<AddrWakeOne, AddrWakeAll>;

struct LeaseQueryLifecycle { constexpr bool operator==(const LeaseQueryLifecycle&) const noexcept = default; };
struct LeaseQueryMmioRange { u8 index; constexpr bool operator==(const LeaseQueryMmioRange&) const noexcept = default; };
struct LeaseQueryRidRange { constexpr bool operator==(const LeaseQueryRidRange&) const noexcept = default; };
struct LeaseQuerySidRange { constexpr bool operator==(const LeaseQuerySidRange&) const noexcept = default; };
struct LeaseQueryBusRange { constexpr bool operator==(const LeaseQueryBusRange&) const noexcept = default; };
struct LeaseQueryMsiRemaining { constexpr bool operator==(const LeaseQueryMsiRemaining&) const noexcept = default; };
struct LeaseQueryHandleCounts { constexpr bool operator==(const LeaseQueryHandleCounts&) const noexcept = default; };
struct LeaseQueryPortRange { u8 index; constexpr bool operator==(const LeaseQueryPortRange&) const noexcept = default; };
struct LeaseQueryWireRange { constexpr bool operator==(const LeaseQueryWireRange&) const noexcept = default; };
using LeaseQuery = qstd::Variant<
    LeaseQueryLifecycle, LeaseQueryMmioRange, LeaseQueryRidRange, LeaseQueryBusRange,
    LeaseQueryMsiRemaining, LeaseQueryHandleCounts, LeaseQueryPortRange, LeaseQueryWireRange,
    LeaseQuerySidRange>;

struct StreamQueryFaults { constexpr bool operator==(const StreamQueryFaults&) const noexcept = default; };
struct StreamQueryLastFaultReason { constexpr bool operator==(const StreamQueryLastFaultReason&) const noexcept = default; };
struct StreamQueryReservedRange { u32 index; constexpr bool operator==(const StreamQueryReservedRange&) const noexcept = default; };
using StreamQuery = qstd::Variant<StreamQueryFaults, StreamQueryLastFaultReason, StreamQueryReservedRange>;

struct HwMintWindow { PhysRange range; constexpr bool operator==(const HwMintWindow&) const noexcept = default; };
struct HwMintMsi { u16 index; constexpr bool operator==(const HwMintMsi&) const noexcept = default; };
struct HwMintWire { u16 wire; TriggerMode trigger; constexpr bool operator==(const HwMintWire&) const noexcept = default; };
struct HwMintStream { Rid rid; constexpr bool operator==(const HwMintStream&) const noexcept = default; };
struct HwMintPlatformStream { u8 smmu; u16 sid; constexpr bool operator==(const HwMintPlatformStream&) const noexcept = default; };
struct HwMintConfigTrap { constexpr bool operator==(const HwMintConfigTrap&) const noexcept = default; };
struct HwMintPortTrap { u8 range_index; constexpr bool operator==(const HwMintPortTrap&) const noexcept = default; };
using HwMint = qstd::Variant<HwMintWindow, HwMintMsi, HwMintWire, HwMintStream, HwMintConfigTrap, HwMintPortTrap,
                            HwMintPlatformStream>;

struct HwOpReleaseQuarantine { constexpr bool operator==(const HwOpReleaseQuarantine&) const noexcept = default; };
struct HwOpTrapRead { Rid rid; u16 offset; AccessWidth width; constexpr bool operator==(const HwOpTrapRead&) const noexcept = default; };
struct HwOpTrapWrite { Rid rid; u16 offset; AccessWidth width; u32 value; constexpr bool operator==(const HwOpTrapWrite&) const noexcept = default; };
using HwOp = qstd::Variant<HwOpReleaseQuarantine, HwOpTrapRead, HwOpTrapWrite>;

struct StartCpuFloating { constexpr bool operator==(const StartCpuFloating&) const noexcept = default; };
struct StartCpuPinned { CpuId cpu; constexpr bool operator==(const StartCpuPinned&) const noexcept = default; };
using StartCpu = qstd::Variant<StartCpuFloating, StartCpuPinned>;

struct Batch {
  UserPtr items;
  NonZeroU8 count;
  constexpr bool operator==(const Batch&) const noexcept = default;
};

enum class BatchMode : u8 { Stop = 0, Continue = 1 };

struct BatchCapClose { constexpr bool operator==(const BatchCapClose&) const noexcept = default; };
struct BatchCapCopy { HandleId dst; constexpr bool operator==(const BatchCapCopy&) const noexcept = default; };
struct BatchCapTransfer { HandleId dst; constexpr bool operator==(const BatchCapTransfer&) const noexcept = default; };
struct BatchRegionMap { HandleId region; constexpr bool operator==(const BatchRegionMap&) const noexcept = default; };
struct BatchRegionUnmap { HandleId region; constexpr bool operator==(const BatchRegionUnmap&) const noexcept = default; };
struct BatchRegionProtect { HandleId region; constexpr bool operator==(const BatchRegionProtect&) const noexcept = default; };
struct BatchIpcReply { constexpr bool operator==(const BatchIpcReply&) const noexcept = default; };
struct BatchSignalRaise { constexpr bool operator==(const BatchSignalRaise&) const noexcept = default; };
struct BatchWaitSetWatch { HandleId waitset; constexpr bool operator==(const BatchWaitSetWatch&) const noexcept = default; };
struct BatchWaitSetUnwatch { HandleId waitset; constexpr bool operator==(const BatchWaitSetUnwatch&) const noexcept = default; };
struct BatchLineAck { constexpr bool operator==(const BatchLineAck&) const noexcept = default; };

using BatchOp = qstd::Variant<
    BatchCapClose, BatchCapCopy, BatchCapTransfer, BatchRegionMap, BatchRegionUnmap,
    BatchRegionProtect, BatchIpcReply, BatchSignalRaise, BatchWaitSetWatch,
    BatchWaitSetUnwatch, BatchLineAck>;

constexpr BatchMode batch_mode(const BatchOp& op) noexcept {
  return qstd::visit(
      qstd::Overloaded{
          [](const BatchCapCopy&) noexcept { return BatchMode::Stop; },
          [](const BatchCapTransfer&) noexcept { return BatchMode::Stop; },
          [](const BatchRegionMap&) noexcept { return BatchMode::Stop; },
          [](const BatchWaitSetWatch&) noexcept { return BatchMode::Stop; },
          [](const auto&) noexcept { return BatchMode::Continue; },
      },
      op);
}

constexpr usize batch_item_size(const BatchOp& op) noexcept {
  return qstd::visit(
      qstd::Overloaded{
          [](const BatchCapClose&) noexcept { return CloseItem::kSize; },
          [](const BatchCapCopy&) noexcept { return CopyItem::kSize; },
          [](const BatchCapTransfer&) noexcept { return CopyItem::kSize; },
          [](const BatchRegionMap&) noexcept { return MapItem::kSize; },
          [](const BatchRegionUnmap&) noexcept { return RangeItem::kSize; },
          [](const BatchRegionProtect&) noexcept { return RangeItem::kSize; },
          [](const BatchIpcReply&) noexcept { return ReplyItem::kSize; },
          [](const BatchSignalRaise&) noexcept { return RaiseItem::kSize; },
          [](const BatchWaitSetWatch&) noexcept { return WatchItem::kSize; },
          [](const BatchWaitSetUnwatch&) noexcept { return UnwatchItem::kSize; },
          [](const BatchLineAck&) noexcept { return AckItem::kSize; },
      },
      op);
}

// Decoded batch item
struct ItemClose { HandleId h; constexpr bool operator==(const ItemClose&) const noexcept = default; };
struct ItemCopy { HandleId h; u16 mask; constexpr bool operator==(const ItemCopy&) const noexcept = default; };
struct ItemMap {
  HandleId backing;
  MemPage backing_page;
  qstd::Optional<RegionPage> va_page;
  NonZeroU32 pages;
  PageProt prot;
  constexpr bool operator==(const ItemMap&) const noexcept = default;
};
struct ItemUnmap { Va va; NonZeroU32 pages; constexpr bool operator==(const ItemUnmap&) const noexcept = default; };
struct ItemProtect { Va va; NonZeroU32 pages; PageProt prot; constexpr bool operator==(const ItemProtect&) const noexcept = default; };
struct ItemReply { HandleId token; UserPtr msg; constexpr bool operator==(const ItemReply&) const noexcept = default; };
struct ItemRaise { HandleId signal; EventBits bits; constexpr bool operator==(const ItemRaise&) const noexcept = default; };
struct ItemWatch { HandleId source; RegKey key; EventBits mask; constexpr bool operator==(const ItemWatch&) const noexcept = default; };
struct ItemUnwatch { RegKey key; constexpr bool operator==(const ItemUnwatch&) const noexcept = default; };
struct ItemAck { HandleId line; constexpr bool operator==(const ItemAck&) const noexcept = default; };

using Item = qstd::Variant<
    ItemClose, ItemCopy, ItemMap, ItemUnmap, ItemProtect,
    ItemReply, ItemRaise, ItemWatch, ItemUnwatch, ItemAck>;

// ---------------------------------------------------------------------------
// 65 Decoded Syscall Request Variants
// ---------------------------------------------------------------------------
namespace req {
struct CapClose { Batch batch; constexpr bool operator==(const CapClose&) const noexcept = default; };
struct CapDestroy { HandleId h; constexpr bool operator==(const CapDestroy&) const noexcept = default; };
struct CapAttenuate { HandleId h; u16 mask; constexpr bool operator==(const CapAttenuate&) const noexcept = default; };
struct CapCopy { HandleId dst; Batch batch; constexpr bool operator==(const CapCopy&) const noexcept = default; };
struct CapTransfer { HandleId dst; Batch batch; constexpr bool operator==(const CapTransfer&) const noexcept = default; };
struct CapInfo { HandleId h; constexpr bool operator==(const CapInfo&) const noexcept = default; };
struct DomainCreate { FrameCount frames; ObjectCount objects; qstd::Optional<UserPtr> policy; constexpr bool operator==(const DomainCreate&) const noexcept = default; };
struct DomainKill { HandleId dom; constexpr bool operator==(const DomainKill&) const noexcept = default; };
struct DomainSetPolicy { HandleId dom; UserPtr policy; constexpr bool operator==(const DomainSetPolicy&) const noexcept = default; };
struct DomainInfo { HandleId dom; u8 selector; constexpr bool operator==(const DomainInfo&) const noexcept = default; };
struct ThreadCreate { HandleId dom; UserPtr pc; UserPtr sp; u64 arg; constexpr bool operator==(const ThreadCreate&) const noexcept = default; };
struct ThreadStart { HandleId thread; HandleId sched; StartCpu cpu; constexpr bool operator==(const ThreadStart&) const noexcept = default; };
struct ThreadExit { u8 code; constexpr bool operator==(const ThreadExit&) const noexcept = default; };
struct ThreadYield { constexpr bool operator==(const ThreadYield&) const noexcept = default; };
struct ThreadSuspend { HandleId thread; SuspendMode mode; constexpr bool operator==(const ThreadSuspend&) const noexcept = default; };
struct ThreadReadState { HandleId thread; StateFlavor flavor; UserPtr buf; u32 len; constexpr bool operator==(const ThreadReadState&) const noexcept = default; };
struct ThreadWriteState { HandleId thread; StateFlavor flavor; UserPtr buf; u32 len; constexpr bool operator==(const ThreadWriteState&) const noexcept = default; };
struct ThreadSetTls { qstd::Optional<UserPtr> tls0; qstd::Optional<UserPtr> tls1; constexpr bool operator==(const ThreadSetTls&) const noexcept = default; };
struct FaultBind { HandleId target; qstd::Optional<HandleId> endpoint; constexpr bool operator==(const FaultBind&) const noexcept = default; };
struct FaultResolve { HandleId token; FaultDisposition disposition; constexpr bool operator==(const FaultResolve&) const noexcept = default; };
struct SchedCreate { HandleId parent; BudgetSpec budget; bool charge_parent; constexpr bool operator==(const SchedCreate&) const noexcept = default; };
struct SchedConfigure { HandleId sched; SchedConfigOp op; constexpr bool operator==(const SchedConfigure&) const noexcept = default; };
struct SchedBind { HandleId thread; HandleId sched; constexpr bool operator==(const SchedBind&) const noexcept = default; };
struct SchedInfo { HandleId sched; SchedQuery query; constexpr bool operator==(const SchedInfo&) const noexcept = default; };
struct MemCreate { NonZeroU32 pages; PageProt prot; CoherenceClass coherence; qstd::Optional<HandleId> target; constexpr bool operator==(const MemCreate&) const noexcept = default; };
struct MemCloneCow { HandleId mem; qstd::Optional<PageProt> prot; qstd::Optional<HandleId> target; constexpr bool operator==(const MemCloneCow&) const noexcept = default; };
struct RegionCreate { HandleId parent; qstd::Optional<RegionPage> offset; NonZeroU32 pages; ProtSet ceiling; constexpr bool operator==(const RegionCreate&) const noexcept = default; };
struct RegionDestroy { HandleId region; constexpr bool operator==(const RegionDestroy&) const noexcept = default; };
struct RegionMap { HandleId region; Batch batch; constexpr bool operator==(const RegionMap&) const noexcept = default; };
struct RegionUnmap { HandleId region; Batch batch; constexpr bool operator==(const RegionUnmap&) const noexcept = default; };
struct RegionProtect { HandleId region; Batch batch; constexpr bool operator==(const RegionProtect&) const noexcept = default; };
struct EndpointCreate { qstd::Optional<NonZeroU16> qlimit; constexpr bool operator==(const EndpointCreate&) const noexcept = default; };
struct IpcCall { HandleId endpoint; UserPtr msg; Deadline deadline; constexpr bool operator==(const IpcCall&) const noexcept = default; };
struct IpcRecv { HandleId endpoint; UserPtr msg; Deadline deadline; constexpr bool operator==(const IpcRecv&) const noexcept = default; };
struct IpcReply { Batch batch; constexpr bool operator==(const IpcReply&) const noexcept = default; };
struct IpcReplyRecv { HandleId token; HandleId endpoint; UserPtr msg; Deadline deadline; constexpr bool operator==(const IpcReplyRecv&) const noexcept = default; };
struct SignalCreate { constexpr bool operator==(const SignalCreate&) const noexcept = default; };
struct SignalRaise { Batch batch; constexpr bool operator==(const SignalRaise&) const noexcept = default; };
struct WaitSetCreate { constexpr bool operator==(const WaitSetCreate&) const noexcept = default; };
struct WaitSetWatch { HandleId waitset; Batch batch; constexpr bool operator==(const WaitSetWatch&) const noexcept = default; };
struct WaitSetUnwatch { HandleId waitset; Batch batch; constexpr bool operator==(const WaitSetUnwatch&) const noexcept = default; };
struct WaitSetWait { HandleId waitset; UserPtr buf; NonZeroU8 max; Deadline deadline; constexpr bool operator==(const WaitSetWait&) const noexcept = default; };
struct AddrWait { AddrWaitOp op; Deadline deadline; constexpr bool operator==(const AddrWait&) const noexcept = default; };
struct AddrWake { AddrWakeOp op; constexpr bool operator==(const AddrWake&) const noexcept = default; };
struct LeaseMint { HandleId parent; UserPtr spec; constexpr bool operator==(const LeaseMint&) const noexcept = default; };
struct LeaseGrant { HandleId lease; u16 mask; constexpr bool operator==(const LeaseGrant&) const noexcept = default; };
struct LeaseEnd { HandleId lease; qstd::Optional<Instant> grace; constexpr bool operator==(const LeaseEnd&) const noexcept = default; };
struct LeaseRelease { HandleId lease; constexpr bool operator==(const LeaseRelease&) const noexcept = default; };
struct LeaseDone { HandleId lease; constexpr bool operator==(const LeaseDone&) const noexcept = default; };
struct LeaseQueryReq { HandleId lease; LeaseQuery query; constexpr bool operator==(const LeaseQueryReq&) const noexcept = default; };
struct PartMint { HandleId lease; Rid rid; u8 bars; u16 msi_lines; constexpr bool operator==(const PartMint&) const noexcept = default; };
struct PartClaim { HandleId part; constexpr bool operator==(const PartClaim&) const noexcept = default; };
struct HwMintReq { HandleId lease; HwMint what; constexpr bool operator==(const HwMintReq&) const noexcept = default; };
struct HwOpReq { HandleId h; HwOp op; constexpr bool operator==(const HwOpReq&) const noexcept = default; };
struct DmaAttach { HandleId stream; HandleId mem; MemPage page; IoPage iova_page; NonZeroU32 pages; DeviceAccess access; constexpr bool operator==(const DmaAttach&) const noexcept = default; };
struct DmaDetach { HandleId loan; constexpr bool operator==(const DmaDetach&) const noexcept = default; };
struct TimeNow { constexpr bool operator==(const TimeNow&) const noexcept = default; };
struct DebugOp { u8 op; u64 a; u64 b; constexpr bool operator==(const DebugOp&) const noexcept = default; };
struct ThreadInterrupt { HandleId thread; constexpr bool operator==(const ThreadInterrupt&) const noexcept = default; };
struct DomainRootRegion { HandleId dom; constexpr bool operator==(const DomainRootRegion&) const noexcept = default; };
struct EndpointMint { HandleId endpoint; Badge badge; u16 mask; constexpr bool operator==(const EndpointMint&) const noexcept = default; };
struct StreamQueryReq { HandleId stream; StreamQuery query; constexpr bool operator==(const StreamQueryReq&) const noexcept = default; };
struct TrapQuery { HandleId trap; constexpr bool operator==(const TrapQuery&) const noexcept = default; };
struct PartRevoke { HandleId lease; Rid rid; constexpr bool operator==(const PartRevoke&) const noexcept = default; };
struct LeaseAddRange { HandleId parent; HandleId child; PhysAddr base; u64 len; constexpr bool operator==(const LeaseAddRange&) const noexcept = default; };
struct TraceOpen { HandleId dom; TraceScope scope; u16 mask; constexpr bool operator==(const TraceOpen&) const noexcept = default; };
struct TraceCtl { HandleId trace; TraceOp op; u64 arg; constexpr bool operator==(const TraceCtl&) const noexcept = default; };
struct TraceRead { HandleId trace; UserPtr buf; u32 max; constexpr bool operator==(const TraceRead&) const noexcept = default; };
struct ThreadInfo { HandleId thread; ThreadQuery query; constexpr bool operator==(const ThreadInfo&) const noexcept = default; };
struct DomainEnum { HandleId dom; EnumWhat what; u64 cursor; UserPtr buf; u32 items; constexpr bool operator==(const DomainEnum&) const noexcept = default; };
struct DebugAttach { HandleId dom; u64 kind; u64 object_id; u16 rights; constexpr bool operator==(const DebugAttach&) const noexcept = default; };
struct DebugPeek { HandleId dom; UserPtr va; UserPtr dst; u32 len; constexpr bool operator==(const DebugPeek&) const noexcept = default; };
struct DebugPoke { HandleId dom; UserPtr va; UserPtr src; u32 len; constexpr bool operator==(const DebugPoke&) const noexcept = default; };
struct KStats { HandleId dom; KStatSet set; u32 index; qstd::Optional<UserPtr> buf; u32 len; constexpr bool operator==(const KStats&) const noexcept = default; };
struct LineAck { Batch batch; constexpr bool operator==(const LineAck&) const noexcept = default; };
}  // namespace req

using Request = qstd::Variant<
    req::CapClose, req::CapDestroy, req::CapAttenuate, req::CapCopy, req::CapTransfer, req::CapInfo,
    req::DomainCreate, req::DomainKill, req::DomainSetPolicy, req::DomainInfo,
    req::ThreadCreate, req::ThreadStart, req::ThreadExit, req::ThreadYield, req::ThreadSuspend,
    req::ThreadReadState, req::ThreadWriteState, req::ThreadSetTls, req::FaultBind, req::FaultResolve,
    req::SchedCreate, req::SchedConfigure, req::SchedBind, req::SchedInfo,
    req::MemCreate, req::MemCloneCow, req::RegionCreate, req::RegionDestroy,
    req::RegionMap, req::RegionUnmap, req::RegionProtect,
    req::EndpointCreate, req::IpcCall, req::IpcRecv, req::IpcReply, req::IpcReplyRecv,
    req::SignalCreate, req::SignalRaise, req::WaitSetCreate, req::WaitSetWatch, req::WaitSetUnwatch,
    req::WaitSetWait, req::AddrWait, req::AddrWake,
    req::LeaseMint, req::LeaseGrant, req::LeaseEnd, req::LeaseRelease, req::LeaseDone,
    req::LeaseQueryReq, req::PartMint, req::PartClaim, req::HwMintReq, req::HwOpReq,
    req::DmaAttach, req::DmaDetach, req::TimeNow, req::DebugOp,
    req::ThreadInterrupt, req::DomainRootRegion, req::EndpointMint, req::StreamQueryReq,
    req::TrapQuery, req::PartRevoke, req::LineAck, req::LeaseAddRange, req::KStats, req::ThreadInfo, req::DomainEnum, req::DebugAttach, req::DebugPeek, req::DebugPoke,
    req::TraceOpen, req::TraceCtl, req::TraceRead>;

namespace detail {

constexpr qstd::Expected<void, SyscallError> mbz(
    const qstd::Array<u64, 6>& a, usize start, usize end = 6) noexcept {
  for (usize i = start; i < end; ++i) {
    if (a[i] != 0) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
    }
  }
  return {};
}

constexpr qstd::Expected<HandleId, SyscallError> req_handle(u64 raw) noexcept {
  auto h = HandleId::from_raw(raw);
  if (!h) {
    return qstd::Unexpected{SyscallError{CapError::BadHandle}};
  }
  return *h;
}

constexpr qstd::Expected<qstd::Optional<HandleId>, SyscallError> opt_handle(u64 raw) noexcept {
  if (raw == 0) {
    return qstd::Optional<HandleId>{};
  }
  auto h = req_handle(raw);
  if (!h) {
    return qstd::Unexpected{h.error()};
  }
  return qstd::Optional<HandleId>{*h};
}

constexpr qstd::Expected<Duration, SyscallError> req_duration(u64 raw) noexcept {
  if (raw == 0) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  return Duration{raw};
}

constexpr qstd::Expected<UserPtr, SyscallError> req_ptr(u64 raw) noexcept {
  auto p = UserPtr::from_raw(raw);
  if (!p) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  return *p;
}

constexpr qstd::Expected<qstd::Optional<UserPtr>, SyscallError> req_opt_ptr(u64 raw) noexcept {
  if (raw == 0) {
    return qstd::Optional<UserPtr>{};
  }
  auto p = req_ptr(raw);
  if (!p) {
    return qstd::Unexpected{p.error()};
  }
  return qstd::Optional<UserPtr>{*p};
}

constexpr qstd::Expected<Batch, SyscallError> req_batch(u64 ptr, u64 count) noexcept {
  auto items = req_ptr(ptr);
  if (!items) {
    return qstd::Unexpected{items.error()};
  }
  if ((items->raw() & 7u) != 0) {
    return qstd::Unexpected{SyscallError{ValidationError::UnalignedAddress}};
  }
  if (count == 0 || count > static_cast<u64>(kMaxBatch)) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  auto nz = NonZeroU8::from_raw(static_cast<u8>(count));
  if (!nz) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  return Batch{*items, *nz};
}

constexpr qstd::Expected<AccessWidth, SyscallError> req_width(u64 raw) noexcept {
  auto w = access_width_from_wire(raw);
  if (!w) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  return *w;
}

constexpr qstd::Expected<u16, SyscallError> req_u16(u64 v) noexcept {
  if (v > 0xFFFFu) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
  }
  return static_cast<u16>(v);
}

constexpr qstd::Expected<Rid, SyscallError> req_rid(u64 raw) noexcept {
  auto r = req_u16(raw);
  if (!r) {
    return qstd::Unexpected{r.error()};
  }
  return Rid{*r};
}

constexpr qstd::Expected<u32, SyscallError> req_u32(u64 v) noexcept {
  if (v > 0xFFFF'FFFFu) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  return static_cast<u32>(v);
}

constexpr qstd::Expected<NonZeroU32, SyscallError> req_nz_u32(u64 v) noexcept {
  auto u = req_u32(v);
  if (!u) {
    return qstd::Unexpected{u.error()};
  }
  auto nz = NonZeroU32::from_raw(*u);
  if (!nz) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  return *nz;
}

}  // namespace detail

/// Total algebraic syscall decoder for all 65 Quark ABI v1 syscalls.
constexpr qstd::Expected<Request, SyscallError> decode(
    u32 number, const qstd::Array<u64, 6>& a) noexcept {
  using namespace detail;
  auto fail = [](SyscallError e) noexcept -> qstd::Expected<Request, SyscallError> {
    return qstd::Unexpected{e};
  };

  switch (number) {
    case syscall::kCapClose: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto b = req_batch(a[0], a[1]);
      if (!b) return fail(b.error());
      return Request{req::CapClose{*b}};
    }
    case syscall::kCapDestroy: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto h = req_handle(a[0]);
      if (!h) return fail(h.error());
      return Request{req::CapDestroy{*h}};
    }
    case syscall::kCapAttenuate: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto h = req_handle(a[0]);
      if (!h) return fail(h.error());
      auto m = req_u16(a[1]);
      if (!m) return fail(m.error());
      return Request{req::CapAttenuate{*h, *m}};
    }
    case syscall::kCapCopy: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto d = req_handle(a[0]);
      if (!d) return fail(d.error());
      auto b = req_batch(a[1], a[2]);
      if (!b) return fail(b.error());
      return Request{req::CapCopy{*d, *b}};
    }
    case syscall::kCapTransfer: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto d = req_handle(a[0]);
      if (!d) return fail(d.error());
      auto b = req_batch(a[1], a[2]);
      if (!b) return fail(b.error());
      return Request{req::CapTransfer{*d, *b}};
    }
    case syscall::kCapInfo: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto h = req_handle(a[0]);
      if (!h) return fail(h.error());
      return Request{req::CapInfo{*h}};
    }
    case syscall::kDomainCreate: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto f = req_u32(a[0]);
      if (!f) return fail(f.error());
      auto o = req_u32(a[1]);
      if (!o) return fail(o.error());
      auto p = req_opt_ptr(a[2]);
      if (!p) return fail(p.error());
      return Request{req::DomainCreate{FrameCount{*f}, ObjectCount{*o}, *p}};
    }
    case syscall::kDomainKill: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto d = req_handle(a[0]);
      if (!d) return fail(d.error());
      return Request{req::DomainKill{*d}};
    }
    case syscall::kDomainSetPolicy: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto d = req_handle(a[0]);
      if (!d) return fail(d.error());
      auto p = req_ptr(a[1]);
      if (!p) return fail(p.error());
      return Request{req::DomainSetPolicy{*d, *p}};
    }
    case syscall::kDomainInfo: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      if (a[1] > 3u) return fail(ValidationError::InvalidOpcode);  // 0 USAGE, 1 PHASE, 2 FAULT, 3 FAULT_THREAD
      auto d = req_handle(a[0]);
      if (!d) return fail(d.error());
      return Request{req::DomainInfo{*d, static_cast<u8>(a[1])}};
    }
    case syscall::kThreadCreate: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      auto d = req_handle(a[0]);
      if (!d) return fail(d.error());
      auto pc = req_ptr(a[1]);
      if (!pc) return fail(pc.error());
      auto sp = req_ptr(a[2]);
      if (!sp) return fail(sp.error());
      return Request{req::ThreadCreate{*d, *pc, *sp, a[3]}};
    }
    case syscall::kThreadStart: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      StartCpu cpu{StartCpuFloating{}};
      if (a[2] != 0) {
        if (a[2] - 1 > 0xFFFFu) return fail(ValidationError::InvalidRange);
        cpu = StartCpuPinned{CpuId{static_cast<u16>(a[2] - 1)}};
      }
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      auto s = req_handle(a[1]);
      if (!s) return fail(s.error());
      return Request{req::ThreadStart{*t, *s, cpu}};
    }
    case syscall::kThreadExit: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      if (a[0] > 0xFFu) return fail(ValidationError::InvalidRange);
      return Request{req::ThreadExit{static_cast<u8>(a[0])}};
    }
    case syscall::kThreadYield: {
      if (auto r = mbz(a, 0); !r) return fail(r.error());
      return Request{req::ThreadYield{}};
    }
    case syscall::kThreadSuspend: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      if (a[1] > 0xFFu) return fail(ValidationError::InvalidFlags);
      auto mode = suspend_mode_from_wire(static_cast<u8>(a[1]));
      if (!mode) return fail(ValidationError::InvalidFlags);
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      return Request{req::ThreadSuspend{*t, *mode}};
    }
    case syscall::kThreadReadState:
    case syscall::kThreadWriteState: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      StateFlavor flavor{};
      if (a[1] == 0) flavor = StateFlavor::General;
      else if (a[1] == 1) flavor = StateFlavor::Float;
      else return fail(ValidationError::InvalidFlags);
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      auto buf = req_ptr(a[2]);
      if (!buf) return fail(buf.error());
      auto len = req_u32(a[3]);
      if (!len) return fail(len.error());
      if (number == syscall::kThreadReadState) {
        return Request{req::ThreadReadState{*t, flavor, *buf, *len}};
      }
      return Request{req::ThreadWriteState{*t, flavor, *buf, *len}};
    }
    case syscall::kThreadSetTls: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto t0 = req_opt_ptr(a[0]);
      if (!t0) return fail(t0.error());
      auto t1 = req_opt_ptr(a[1]);
      if (!t1) return fail(t1.error());
      return Request{req::ThreadSetTls{*t0, *t1}};
    }
    case syscall::kFaultBind: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto tgt = req_handle(a[0]);
      if (!tgt) return fail(tgt.error());
      auto ep = opt_handle(a[1]);
      if (!ep) return fail(ep.error());
      return Request{req::FaultBind{*tgt, *ep}};
    }
    case syscall::kFaultResolve: {
      if (auto r = mbz(a, 5); !r) return fail(r.error());
      FaultDisposition disp{FaultResume{}};
      switch (a[1]) {
        case 0:
          if (auto r = mbz(a, 2, 5); !r) return fail(r.error());
          disp = FaultResume{};
          break;
        case 1:
          if (a[4] > 1) return fail(ValidationError::InvalidFlags);
          disp = FaultEmulateReturn{a[2], a[3], a[4] != 0};
          break;
        case 2:
          if (auto r = mbz(a, 2, 5); !r) return fail(r.error());
          disp = FaultTryNext{};
          break;
        case 3:
          if (auto r = mbz(a, 2, 5); !r) return fail(r.error());
          disp = FaultTerminateThread{};
          break;
        default:
          return fail(ValidationError::InvalidOpcode);
      }
      auto tok = req_handle(a[0]);
      if (!tok) return fail(tok.error());
      return Request{req::FaultResolve{*tok, disp}};
    }
    case syscall::kSchedCreate: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      if ((a[3] & ~u64{0x3}) != 0) return fail(ValidationError::InvalidFlags);
      const bool charge_parent = (a[3] & 0x1u) != 0;
      const bool unlimited = (a[3] & 0x2u) != 0;
      BudgetSpec budget{BudgetUnlimited{}};
      if (unlimited) {
        if (a[1] != 0 || a[2] != 0) return fail(ValidationError::InvalidFlags);
      } else {
        auto bns = req_duration(a[1]);
        if (!bns) return fail(bns.error());
        auto pns = req_duration(a[2]);
        if (!pns) return fail(pns.error());
        if (*bns > *pns) return fail(ValidationError::InvalidRange);
        budget = BudgetReplenishing{*bns, *pns};
      }
      auto parent = req_handle(a[0]);
      if (!parent) return fail(parent.error());
      return Request{req::SchedCreate{*parent, budget, charge_parent}};
    }
    case syscall::kSchedConfigure: {
      if (auto r = mbz(a, 5); !r) return fail(r.error());
      auto sched = req_handle(a[0]);
      if (!sched) return fail(sched.error());
      switch (a[1]) {
        case 0: {
          if (auto r = mbz(a, 3, 5); !r) return fail(r.error());
          if (a[2] > 0xFFu) return fail(ValidationError::InvalidRange);
          auto p = FixedPriority::from_raw(static_cast<u8>(a[2]));
          if (!p) return fail(ValidationError::InvalidRange);
          return Request{req::SchedConfigure{*sched, SchedSetFixedPriority{*p}}};
        }
        case 1: {
          if (auto r = mbz(a, 4, 5); !r) return fail(r.error());
          if (a[2] == 0 && a[3] == 0) {
            return Request{req::SchedConfigure{*sched, SchedSetBudget{BudgetUnlimited{}}}};
          }
          auto bns = req_duration(a[2]);
          if (!bns) return fail(bns.error());
          auto pns = req_duration(a[3]);
          if (!pns) return fail(pns.error());
          if (*bns > *pns) return fail(ValidationError::InvalidRange);
          return Request{req::SchedConfigure{*sched, SchedSetBudget{BudgetReplenishing{*bns, *pns}}}};
        }
        case 2: {
          auto bns = req_duration(a[2]);
          if (!bns) return fail(bns.error());
          auto cns = req_duration(a[3]);
          if (!cns) return fail(cns.error());
          auto pns = req_duration(a[4]);
          if (!pns) return fail(pns.error());
          if (*bns > *cns || *cns > *pns) return fail(ValidationError::InvalidRange);
          return Request{req::SchedConfigure{*sched, SchedSetTimeConstraint{*bns, *cns, *pns}}};
        }
        case 3: {
          if (auto r = mbz(a, 4, 5); !r) return fail(r.error());
          auto sig = req_handle(a[2]);
          if (!sig) return fail(sig.error());
          auto tc = req_u32(a[3]);
          if (!tc) return fail(tc.error());
          return Request{req::SchedConfigure{*sched, SchedBindWorkqueueFeedback{*sig, *tc}}};
        }
        case 4: {
          if (auto r = mbz(a, 2, 5); !r) return fail(r.error());
          return Request{req::SchedConfigure{*sched, SchedClearWorkqueueFeedback{}}};
        }
        default:
          return fail(ValidationError::InvalidOpcode);
      }
    }
    case syscall::kSchedBind: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      auto s = req_handle(a[1]);
      if (!s) return fail(s.error());
      return Request{req::SchedBind{*t, *s}};
    }
    case syscall::kSchedInfo: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      SchedQuery q{};
      switch (a[1]) {
        case 0: q = SchedQuery::Time; break;
        case 1: q = SchedQuery::Class; break;
        case 2: q = SchedQuery::Feedback; break;
        default: return fail(ValidationError::InvalidOpcode);
      }
      auto s = req_handle(a[0]);
      if (!s) return fail(s.error());
      return Request{req::SchedInfo{*s, q}};
    }
    case syscall::kMemCreate: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      auto pages = req_nz_u32(a[0]);
      if (!pages) return fail(pages.error());
      if (a[1] > 0xFFu) return fail(ValidationError::InvalidFlags);
      auto prot = page_prot_from_wire(static_cast<u8>(a[1]));
      if (!prot || *prot == PageProt::ReadExec || *prot == PageProt::None) {
        return fail(ValidationError::WxViolation);
      }
      if (a[2] > 0xFFu) return fail(ValidationError::InvalidFlags);
      auto coh = coherence_from_wire(static_cast<u8>(a[2]));
      if (!coh) return fail(ValidationError::InvalidFlags);
      auto tgt = opt_handle(a[3]);
      if (!tgt) return fail(tgt.error());
      return Request{req::MemCreate{*pages, *prot, *coh, *tgt}};
    }
    case syscall::kMemCloneCow: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      qstd::Optional<PageProt> prot{};
      if (a[1] != 0xFFu) {
        if (a[1] > 0xFFu) return fail(ValidationError::InvalidFlags);
        auto dec = page_prot_from_wire(static_cast<u8>(a[1]));
        if (!dec) return fail(ValidationError::WxViolation);
        prot = *dec;
      }
      auto m = req_handle(a[0]);
      if (!m) return fail(m.error());
      auto tgt = opt_handle(a[2]);
      if (!tgt) return fail(tgt.error());
      return Request{req::MemCloneCow{*m, prot, *tgt}};
    }
    case syscall::kRegionCreate: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      qstd::Optional<RegionPage> off{};
      if (a[1] != 0xFFFF'FFFF'FFFF'FFFFull) {
        off = RegionPage{a[1]};
      }
      auto pages = req_nz_u32(a[2]);
      if (!pages) return fail(pages.error());
      if (a[3] > 0xFFu) return fail(ValidationError::InvalidFlags);
      auto ceil = ProtSet::from_bits(static_cast<u8>(a[3]));
      if (!ceil) return fail(ValidationError::InvalidFlags);
      auto parent = req_handle(a[0]);
      if (!parent) return fail(parent.error());
      return Request{req::RegionCreate{*parent, off, *pages, *ceil}};
    }
    case syscall::kRegionDestroy: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto reg = req_handle(a[0]);
      if (!reg) return fail(reg.error());
      return Request{req::RegionDestroy{*reg}};
    }
    case syscall::kRegionMap: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto reg = req_handle(a[0]);
      if (!reg) return fail(reg.error());
      auto b = req_batch(a[1], a[2]);
      if (!b) return fail(b.error());
      return Request{req::RegionMap{*reg, *b}};
    }
    case syscall::kRegionUnmap: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto reg = req_handle(a[0]);
      if (!reg) return fail(reg.error());
      auto b = req_batch(a[1], a[2]);
      if (!b) return fail(b.error());
      return Request{req::RegionUnmap{*reg, *b}};
    }
    case syscall::kRegionProtect: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto reg = req_handle(a[0]);
      if (!reg) return fail(reg.error());
      auto b = req_batch(a[1], a[2]);
      if (!b) return fail(b.error());
      return Request{req::RegionProtect{*reg, *b}};
    }
    case syscall::kEndpointCreate: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      qstd::Optional<NonZeroU16> qlimit{};
      if (a[0] != 0) {
        if (a[0] > 0xFFFFu) return fail(ValidationError::InvalidRange);
        qlimit = NonZeroU16::from_raw(static_cast<u16>(a[0]));
      }
      return Request{req::EndpointCreate{qlimit}};
    }
    case syscall::kIpcCall: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto ep = req_handle(a[0]);
      if (!ep) return fail(ep.error());
      auto msg = req_ptr(a[1]);
      if (!msg) return fail(msg.error());
      return Request{req::IpcCall{*ep, *msg, deadline_from_raw(a[2])}};
    }
    case syscall::kIpcRecv: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto ep = req_handle(a[0]);
      if (!ep) return fail(ep.error());
      auto msg = req_ptr(a[1]);
      if (!msg) return fail(msg.error());
      return Request{req::IpcRecv{*ep, *msg, deadline_from_raw(a[2])}};
    }
    case syscall::kIpcReply: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto b = req_batch(a[0], a[1]);
      if (!b) return fail(b.error());
      return Request{req::IpcReply{*b}};
    }
    case syscall::kIpcReplyRecv: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      auto tok = req_handle(a[0]);
      if (!tok) return fail(tok.error());
      auto ep = req_handle(a[1]);
      if (!ep) return fail(ep.error());
      auto msg = req_ptr(a[2]);
      if (!msg) return fail(msg.error());
      return Request{req::IpcReplyRecv{*tok, *ep, *msg, deadline_from_raw(a[3])}};
    }
    case syscall::kSignalCreate: {
      if (auto r = mbz(a, 0); !r) return fail(r.error());
      return Request{req::SignalCreate{}};
    }
    case syscall::kSignalRaise: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto b = req_batch(a[0], a[1]);
      if (!b) return fail(b.error());
      return Request{req::SignalRaise{*b}};
    }
    case syscall::kWaitSetCreate: {
      if (auto r = mbz(a, 0); !r) return fail(r.error());
      return Request{req::WaitSetCreate{}};
    }
    case syscall::kWaitSetWatch: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto ws = req_handle(a[0]);
      if (!ws) return fail(ws.error());
      auto b = req_batch(a[1], a[2]);
      if (!b) return fail(b.error());
      return Request{req::WaitSetWatch{*ws, *b}};
    }
    case syscall::kWaitSetUnwatch: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto ws = req_handle(a[0]);
      if (!ws) return fail(ws.error());
      auto b = req_batch(a[1], a[2]);
      if (!b) return fail(b.error());
      return Request{req::WaitSetUnwatch{*ws, *b}};
    }
    case syscall::kWaitSetWait: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      if (a[2] == 0 || a[2] > static_cast<u64>(kMaxWaitSetEvents)) {
        return fail(ValidationError::InvalidRange);
      }
      auto max_ev = NonZeroU8::from_raw(static_cast<u8>(a[2]));
      if (!max_ev) return fail(ValidationError::InvalidRange);
      auto ws = req_handle(a[0]);
      if (!ws) return fail(ws.error());
      auto buf = req_ptr(a[1]);
      if (!buf) return fail(buf.error());
      return Request{req::WaitSetWait{*ws, *buf, *max_ev, deadline_from_raw(a[3])}};
    }
    case syscall::kAddrWait: {
      if (auto r = mbz(a, 5); !r) return fail(r.error());
      if ((a[0] & ~u64{0x7}) != 0) return fail(ValidationError::InvalidFlags);
      const bool shared = (a[0] & 0x1u) != 0;
      const WordWidth width = ((a[0] & 0x2u) != 0) ? WordWidth::U64 : WordWidth::U32;
      const bool has_owner = (a[0] & 0x4u) != 0;
      if (shared && has_owner) return fail(ValidationError::InvalidFlags);
      auto va = req_ptr(a[1]);
      if (!va) return fail(va.error());
      if (shared) {
        if (a[4] != 0) return fail(ValidationError::InvalidFlags);
        return Request{req::AddrWait{AddrWaitShared{*va, width, a[2]}, deadline_from_raw(a[3])}};
      }
      qstd::Optional<HandleId> owner{};
      if (has_owner) {
        auto o = req_handle(a[4]);
        if (!o) return fail(o.error());
        owner = *o;
      } else if (a[4] != 0) {
        return fail(ValidationError::InvalidFlags);
      }
      return Request{req::AddrWait{AddrWaitPrivate{*va, width, a[2], owner}, deadline_from_raw(a[3])}};
    }
    case syscall::kAddrWake: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      if ((a[0] & ~u64{0x7}) != 0) return fail(ValidationError::InvalidFlags);
      const AddrScope scope = ((a[0] & 0x1u) != 0) ? AddrScope::Shared : AddrScope::Private;
      const bool wake_all = (a[0] & 0x2u) != 0;
      const bool has_handoff = (a[0] & 0x4u) != 0;
      if (wake_all && has_handoff) return fail(ValidationError::InvalidFlags);
      auto va = req_ptr(a[1]);
      if (!va) return fail(va.error());
      if (wake_all) {
        if (a[2] != 0) return fail(ValidationError::InvalidFlags);
        return Request{req::AddrWake{AddrWakeAll{*va, scope}}};
      }
      qstd::Optional<HandleId> handoff{};
      if (has_handoff) {
        auto o = req_handle(a[2]);
        if (!o) return fail(o.error());
        handoff = *o;
      } else if (a[2] != 0) {
        return fail(ValidationError::InvalidFlags);
      }
      return Request{req::AddrWake{AddrWakeOne{*va, scope, handoff}}};
    }
    case syscall::kLeaseMint: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto parent = req_handle(a[0]);
      if (!parent) return fail(parent.error());
      auto spec = req_ptr(a[1]);
      if (!spec) return fail(spec.error());
      return Request{req::LeaseMint{*parent, *spec}};
    }
    case syscall::kLeaseGrant: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      auto m = req_u16(a[1]);
      if (!m) return fail(m.error());
      return Request{req::LeaseGrant{*l, *m}};
    }
    case syscall::kLeaseEnd: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      qstd::Optional<Instant> grace{};
      if (a[1] != 0) grace = Instant{a[1]};
      return Request{req::LeaseEnd{*l, grace}};
    }
    case syscall::kLeaseRelease: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      return Request{req::LeaseRelease{*l}};
    }
    case syscall::kLeaseDone: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      return Request{req::LeaseDone{*l}};
    }
    case syscall::kLeaseQuery: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      LeaseQuery query{LeaseQueryLifecycle{}};
      switch (a[1]) {
        case 0:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = LeaseQueryLifecycle{};
          break;
        case 1:
          if (a[2] > 0xFFu) return fail(ValidationError::InvalidRange);
          query = LeaseQueryMmioRange{static_cast<u8>(a[2])};
          break;
        case 2:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = LeaseQueryRidRange{};
          break;
        case 3:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = LeaseQueryBusRange{};
          break;
        case 4:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = LeaseQueryMsiRemaining{};
          break;
        case 5:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = LeaseQueryHandleCounts{};
          break;
        case 6:
          if (a[2] > 0xFFu) return fail(ValidationError::InvalidRange);
          query = LeaseQueryPortRange{static_cast<u8>(a[2])};
          break;
        case 7:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = LeaseQueryWireRange{};
          break;
        case 8:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = LeaseQuerySidRange{};
          break;
        default:
          return fail(ValidationError::InvalidOpcode);
      }
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      return Request{req::LeaseQueryReq{*l, query}};
    }
    case syscall::kPartMint: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      if (a[2] > 0xFFu) return fail(ValidationError::InvalidFlags);
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      auto rid = req_rid(a[1]);
      if (!rid) return fail(rid.error());
      auto msi = req_u16(a[3]);
      if (!msi) return fail(msi.error());
      return Request{req::PartMint{*l, *rid, static_cast<u8>(a[2]), *msi}};
    }
    case syscall::kPartClaim: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto p = req_handle(a[0]);
      if (!p) return fail(p.error());
      return Request{req::PartClaim{*p}};
    }
    case syscall::kHwMint: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      HwMint what{HwMintConfigTrap{}};
      switch (a[1]) {
        case 0: {
          auto range = PhysRange::create(PhysAddr{a[2]}, a[3]);
          if (!range) return fail(ValidationError::InvalidRange);
          what = HwMintWindow{*range};
          break;
        }
        case 1: {
          if (auto r = mbz(a, 3, 4); !r) return fail(r.error());
          auto idx = req_u16(a[2]);
          if (!idx) return fail(idx.error());
          what = HwMintMsi{*idx};
          break;
        }
        case 2: {
          if (a[3] > 0xFFu) return fail(ValidationError::InvalidFlags);
          auto trig = trigger_mode_from_wire(static_cast<u8>(a[3]));
          if (!trig) return fail(ValidationError::InvalidFlags);
          auto w = req_u16(a[2]);
          if (!w) return fail(w.error());
          what = HwMintWire{*w, *trig};
          break;
        }
        case 3: {
          if (auto r = mbz(a, 3, 4); !r) return fail(r.error());
          auto rid = req_rid(a[2]);
          if (!rid) return fail(rid.error());
          what = HwMintStream{*rid};
          break;
        }
        case 4: {
          if (auto r = mbz(a, 2, 4); !r) return fail(r.error());
          what = HwMintConfigTrap{};
          break;
        }
        case 5: {
          if (auto r = mbz(a, 3, 4); !r) return fail(r.error());
          if (a[2] > 0xFFu) return fail(ValidationError::InvalidRange);
          what = HwMintPortTrap{static_cast<u8>(a[2])};
          break;
        }
        case 6: {
          auto sid = req_u16(a[2]);
          if (!sid) return fail(sid.error());
          if (a[3] == 0u || a[3] >= 0xFFu) return fail(ValidationError::InvalidRange);
          what = HwMintPlatformStream{static_cast<u8>(a[3]), *sid};
          break;
        }
        default:
          return fail(ValidationError::InvalidOpcode);
      }
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      return Request{req::HwMintReq{*l, what}};
    }
    case syscall::kHwOp: {
      auto h = req_handle(a[0]);
      if (!h) return fail(h.error());
      switch (a[1]) {
        case 1:
          if (auto r = mbz(a, 2); !r) return fail(r.error());
          return Request{req::HwOpReq{*h, HwOpReleaseQuarantine{}}};
        case 2: {
          if (auto r = mbz(a, 5); !r) return fail(r.error());
          auto rid = req_rid(a[2]);
          if (!rid) return fail(rid.error());
          auto off = req_u16(a[3]);
          if (!off) return fail(off.error());
          auto w = req_width(a[4]);
          if (!w) return fail(w.error());
          return Request{req::HwOpReq{*h, HwOpTrapRead{*rid, *off, *w}}};
        }
        case 3: {
          auto rid = req_rid(a[2]);
          if (!rid) return fail(rid.error());
          auto off = req_u16(a[3]);
          if (!off) return fail(off.error());
          auto w = req_width(a[4]);
          if (!w) return fail(w.error());
          auto val = req_u32(a[5]);
          if (!val) return fail(val.error());
          return Request{req::HwOpReq{*h, HwOpTrapWrite{*rid, *off, *w, *val}}};
        }
        default:
          return fail(ValidationError::InvalidOpcode);
      }
    }
    case syscall::kDmaAttach: {
      auto acc = device_access_from_wire(a[5]);
      if (!acc) return fail(ValidationError::InvalidFlags);
      auto st = req_handle(a[0]);
      if (!st) return fail(st.error());
      auto m = req_handle(a[1]);
      if (!m) return fail(m.error());
      auto pg = req_u32(a[2]);
      if (!pg) return fail(pg.error());
      auto pgs = req_nz_u32(a[4]);
      if (!pgs) return fail(pgs.error());
      return Request{req::DmaAttach{*st, *m, MemPage{*pg}, IoPage{a[3]}, *pgs, *acc}};
    }
    case syscall::kDmaDetach: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      return Request{req::DmaDetach{*l}};
    }
    case syscall::kTimeNow: {
      if (auto r = mbz(a, 0); !r) return fail(r.error());
      return Request{req::TimeNow{}};
    }
    case syscall::kDebugOp: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      if (a[0] > 0xFFu) return fail(ValidationError::InvalidOpcode);
      return Request{req::DebugOp{static_cast<u8>(a[0]), a[1], a[2]}};
    }
    case syscall::kThreadInterrupt: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      return Request{req::ThreadInterrupt{*t}};
    }
    case syscall::kDomainRootRegion: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto d = req_handle(a[0]);
      if (!d) return fail(d.error());
      return Request{req::DomainRootRegion{*d}};
    }
    case syscall::kEndpointMint: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto b = req_u32(a[1]);
      if (!b || *b == 0) return fail(ValidationError::InvalidRange);
      auto ep = req_handle(a[0]);
      if (!ep) return fail(ep.error());
      auto m = req_u16(a[2]);
      if (!m) return fail(m.error());
      return Request{req::EndpointMint{*ep, Badge{*b}, *m}};
    }
    case syscall::kStreamQuery: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      StreamQuery query{StreamQueryFaults{}};
      switch (a[1]) {
        case 0:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = StreamQueryFaults{};
          break;
        case 1:
          if (auto r = mbz(a, 2, 3); !r) return fail(r.error());
          query = StreamQueryLastFaultReason{};
          break;
        case 2: {
          auto idx = req_u32(a[2]);
          if (!idx) return fail(idx.error());
          query = StreamQueryReservedRange{*idx};
          break;
        }
        default:
          return fail(ValidationError::InvalidOpcode);
      }
      auto st = req_handle(a[0]);
      if (!st) return fail(st.error());
      return Request{req::StreamQueryReq{*st, query}};
    }
    case syscall::kTrapQuery: {
      if (auto r = mbz(a, 1); !r) return fail(r.error());
      auto tr = req_handle(a[0]);
      if (!tr) return fail(tr.error());
      return Request{req::TrapQuery{*tr}};
    }
    case syscall::kPartRevoke: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto l = req_handle(a[0]);
      if (!l) return fail(l.error());
      auto rid = req_rid(a[1]);
      if (!rid) return fail(rid.error());
      return Request{req::PartRevoke{*l, *rid}};
    }
    case syscall::kLeaseAddRange: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      auto parent = req_handle(a[0]);
      if (!parent) return fail(parent.error());
      auto child = req_handle(a[1]);
      if (!child) return fail(child.error());
      return Request{req::LeaseAddRange{*parent, *child, PhysAddr{a[2]}, a[3]}};
    }
    case syscall::kTraceOpen: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto dom = req_handle(a[0]);
      if (!dom) return fail(dom.error());
      if (a[1] > 1) return fail(ValidationError::InvalidFlags);
      if ((a[2] & ~u64{kTraceClassMask}) != 0) return fail(ValidationError::InvalidFlags);
      return Request{req::TraceOpen{*dom, a[1] == 0 ? TraceScope::Subtree : TraceScope::Global,
                                    static_cast<u16>(a[2])}};
    }
    case syscall::kTraceCtl: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      if (a[1] > 5) return fail(ValidationError::InvalidOpcode);
      return Request{req::TraceCtl{*t, static_cast<TraceOp>(a[1]), a[2]}};
    }
    case syscall::kTraceRead: {
      if (auto r = mbz(a, 3); !r) return fail(r.error());
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      auto buf = req_ptr(a[1]);
      if (!buf) return fail(buf.error());
      if ((buf->raw() & 7u) != 0) return fail(ValidationError::InvalidRange);
      if (a[2] < 1 || a[2] > kTraceMaxRead) return fail(ValidationError::InvalidRange);
      return Request{req::TraceRead{*t, *buf, static_cast<u32>(a[2])}};
    }
    case syscall::kThreadInfo: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      ThreadQuery q{};
      switch (a[1]) {
        case 0: q = ThreadQuery::State; break;
        case 1: q = ThreadQuery::Times; break;
        case 2: q = ThreadQuery::Sched; break;
        case 3: q = ThreadQuery::Owner; break;
        case 4: q = ThreadQuery::Exit; break;
        default: return fail(ValidationError::InvalidOpcode);
      }
      auto t = req_handle(a[0]);
      if (!t) return fail(t.error());
      return Request{req::ThreadInfo{*t, q}};
    }
    case syscall::kDomainEnum: {
      if (auto r = mbz(a, 5); !r) return fail(r.error());
      EnumWhat what{};
      switch (a[1]) {
        case 0: what = EnumWhat::Threads; break;
        case 1: what = EnumWhat::Caps; break;
        case 2: what = EnumWhat::Mappings; break;
        case 3: what = EnumWhat::Children; break;
        default: return fail(ValidationError::InvalidOpcode);
      }
      auto dom = req_handle(a[0]);
      if (!dom) return fail(dom.error());
      auto buf = req_ptr(a[3]);
      if (!buf) return fail(buf.error());
      if ((buf->raw() & 7u) != 0) return fail(ValidationError::UnalignedAddress);
      auto items = req_u32(a[4]);
      if (!items) return fail(items.error());
      if (*items == 0 || *items > kDomainEnumMaxItems) return fail(ValidationError::InvalidRange);
      return Request{req::DomainEnum{*dom, what, a[2], *buf, *items}};
    }
    case syscall::kDebugAttach: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      auto dom = req_handle(a[0]);
      if (!dom) return fail(dom.error());
      if (a[3] > 0xFFFFu) return fail(ValidationError::InvalidFlags);
      return Request{req::DebugAttach{*dom, a[1], a[2], static_cast<u16>(a[3])}};
    }
    case syscall::kDebugPeek: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      auto dom = req_handle(a[0]);
      if (!dom) return fail(dom.error());
      auto va = req_ptr(a[1]);
      if (!va) return fail(va.error());
      auto dst = req_ptr(a[2]);
      if (!dst) return fail(dst.error());
      auto len = req_u32(a[3]);
      if (!len) return fail(len.error());
      if (*len == 0 || *len > kDebugPeekMaxLen) return fail(ValidationError::InvalidRange);
      return Request{req::DebugPeek{*dom, *va, *dst, *len}};
    }
    case syscall::kDebugPoke: {
      if (auto r = mbz(a, 4); !r) return fail(r.error());
      auto dom = req_handle(a[0]);
      if (!dom) return fail(dom.error());
      auto va = req_ptr(a[1]);
      if (!va) return fail(va.error());
      auto src = req_ptr(a[2]);
      if (!src) return fail(src.error());
      auto len = req_u32(a[3]);
      if (!len) return fail(len.error());
      if (*len == 0 || *len > kDebugPokeMaxLen) return fail(ValidationError::InvalidRange);
      return Request{req::DebugPoke{*dom, *va, *src, *len}};
    }
    case syscall::kKstats: {
      if (auto r = mbz(a, 5); !r) return fail(r.error());
      KStatSet set{};
      switch (a[1]) {
        case 0: set = KStatSet::Arena; break;
        case 1: set = KStatSet::Frames; break;
        case 2: set = KStatSet::Cpu; break;
        case 3: set = KStatSet::Domain; break;
        default: return fail(ValidationError::InvalidOpcode);
      }
      auto dom = req_handle(a[0]);
      if (!dom) return fail(dom.error());
      auto index = req_u32(a[2]);
      if (!index) return fail(index.error());
      auto buf = req_opt_ptr(a[3]);
      if (!buf) return fail(buf.error());
      auto len = req_u32(a[4]);
      if (!len) return fail(len.error());
      // The buffer must be 8-byte aligned; it may be absent only for a zero-length probe.
      if (buf->has_value() ? (((*buf)->raw()) & 7u) != 0 : *len != 0) {
        return fail(ValidationError::InvalidRange);
      }
      return Request{req::KStats{*dom, set, *index, *buf, *len}};
    }
    case syscall::kLineAck: {
      if (auto r = mbz(a, 2); !r) return fail(r.error());
      auto b = req_batch(a[0], a[1]);
      if (!b) return fail(b.error());
      return Request{req::LineAck{*b}};
    }
    default:
      return fail(ValidationError::Unsupported);
  }
}

/// Total decoder for one batch item's raw bytes.
constexpr qstd::Expected<Item, SyscallError> decode_item(
    const BatchOp& op, qstd::Span<const u8> bytes) noexcept {
  using namespace detail;
  if (bytes.size() < batch_item_size(op)) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  return qstd::visit(
      qstd::Overloaded{
          [&](const BatchCapClose&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (read_u32_le(bytes, 0x04) != 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            auto h = req_handle(read_u64_le(bytes, 0x08));
            if (!h) return qstd::Unexpected{h.error()};
            return Item{ItemClose{*h}};
          },
          [&](const BatchCapCopy&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (read_u16_le(bytes, 0x06) != 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            auto h = req_handle(read_u64_le(bytes, 0x08));
            if (!h) return qstd::Unexpected{h.error()};
            return Item{ItemCopy{*h, read_u16_le(bytes, 0x04)}};
          },
          [&](const BatchCapTransfer&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (read_u16_le(bytes, 0x06) != 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            auto h = req_handle(read_u64_le(bytes, 0x08));
            if (!h) return qstd::Unexpected{h.error()};
            return Item{ItemCopy{*h, read_u16_le(bytes, 0x04)}};
          },
          [&](const BatchRegionMap&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (bytes[0x05] != 0 || bytes[0x06] != 0 || bytes[0x07] != 0) {
              return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            }
            auto prot = page_prot_from_wire(bytes[0x04]);
            if (!prot) return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
            auto backing = req_handle(read_u64_le(bytes, 0x08));
            if (!backing) return qstd::Unexpected{backing.error()};
            auto pages = NonZeroU32::from_raw(read_u32_le(bytes, 0x14));
            if (!pages) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
            const u64 va_raw = read_u64_le(bytes, 0x18);
            qstd::Optional<RegionPage> va_page{};
            if (va_raw != 0xFFFF'FFFF'FFFF'FFFFull) va_page = RegionPage{va_raw};
            return Item{ItemMap{*backing, MemPage{read_u32_le(bytes, 0x10)}, va_page, *pages, *prot}};
          },
          [&](const BatchRegionUnmap&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (bytes[0x04] != 0 || bytes[0x05] != 0 || bytes[0x06] != 0 || bytes[0x07] != 0 ||
                read_u32_le(bytes, 0x14) != 0) {
              return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            }
            auto pages = NonZeroU32::from_raw(read_u32_le(bytes, 0x10));
            if (!pages) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
            return Item{ItemUnmap{Va{read_u64_le(bytes, 0x08)}, *pages}};
          },
          [&](const BatchRegionProtect&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (bytes[0x05] != 0 || bytes[0x06] != 0 || bytes[0x07] != 0 ||
                read_u32_le(bytes, 0x14) != 0) {
              return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            }
            auto prot = page_prot_from_wire(bytes[0x04]);
            if (!prot) return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
            auto pages = NonZeroU32::from_raw(read_u32_le(bytes, 0x10));
            if (!pages) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
            return Item{ItemProtect{Va{read_u64_le(bytes, 0x08)}, *pages, *prot}};
          },
          [&](const BatchIpcReply&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (read_u32_le(bytes, 0x04) != 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            auto tok = req_handle(read_u64_le(bytes, 0x08));
            if (!tok) return qstd::Unexpected{tok.error()};
            auto msg = req_ptr(read_u64_le(bytes, 0x10));
            if (!msg) return qstd::Unexpected{msg.error()};
            return Item{ItemReply{*tok, *msg}};
          },
          [&](const BatchSignalRaise&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (read_u32_le(bytes, 0x04) != 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            auto sig = req_handle(read_u64_le(bytes, 0x08));
            if (!sig) return qstd::Unexpected{sig.error()};
            return Item{ItemRaise{*sig, EventBits{read_u64_le(bytes, 0x10)}}};
          },
          [&](const BatchWaitSetWatch&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (read_u32_le(bytes, 0x04) != 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            auto src = req_handle(read_u64_le(bytes, 0x08));
            if (!src) return qstd::Unexpected{src.error()};
            return Item{ItemWatch{*src, RegKey{read_u64_le(bytes, 0x10)}, EventBits{read_u64_le(bytes, 0x18)}}};
          },
          [&](const BatchWaitSetUnwatch&) noexcept -> qstd::Expected<Item, SyscallError> {
            if (read_u32_le(bytes, 0x04) != 0) return qstd::Unexpected{SyscallError{ValidationError::InvalidFlags}};
            return Item{ItemUnwatch{RegKey{read_u64_le(bytes, 0x08)}}};
          },
          [&](const BatchLineAck&) noexcept -> qstd::Expected<Item, SyscallError> {
            auto line = req_handle(read_u64_le(bytes, 0x08));
            if (!line) return qstd::Unexpected{line.error()};
            return Item{ItemAck{*line}};
          },
      },
      op);
}

}  // namespace quark::abi

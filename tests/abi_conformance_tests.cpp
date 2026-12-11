// SPDX-License-Identifier: BSD-2-Clause
// Single-source ABI conformance test: verifies C23 generated headers (`quark/abi.h`
// and `quark/syscall.h`) match the C++26 `quark.abi` module at compile time.

#include "quark/syscall.h"
#include "qtest.hpp"

import quark.abi;

using namespace quark::abi;

namespace {

constexpr bool streq(const char* a, const char* b) noexcept {
  while (*a != '\0' && *b != '\0') {
    if (*a != *b) {
      return false;
    }
    ++a;
    ++b;
  }
  return *a == *b;
}

// Manifest & constants
static_assert(AbiManifest::kVersion == QUARK_ABI_VERSION);
static_assert(streq(AbiManifest::kSha256, QUARK_ABI_SHA256));
static_assert(kBootMagic == QUARK_BOOT_MAGIC);
static_assert(HandleId::self_handle().raw() == QUARK_HANDLE_SELF);
static_assert(kMaxBatch == QUARK_MAX_BATCH);
static_assert(kMaxMsgCaps == QUARK_MAX_MSG_CAPS);
static_assert(kMsgDataLen == QUARK_MSG_DATA_LEN);

// PageProt & ProtSet
static_assert(static_cast<u8>(PageProt::None) == QUARK_PROT_NONE);
static_assert(static_cast<u8>(PageProt::ReadOnly) == QUARK_PROT_READ_ONLY);
static_assert(static_cast<u8>(PageProt::ReadWrite) == QUARK_PROT_READ_WRITE);
static_assert(static_cast<u8>(PageProt::ReadExec) == QUARK_PROT_READ_EXEC);
static_assert(ProtSet::read().bits == QUARK_CEIL_READ);
static_assert(ProtSet::write().bits == QUARK_CEIL_WRITE);
static_assert(ProtSet::exec().bits == QUARK_CEIL_EXEC);

// All 23 Status codes
static_assert(static_cast<u16>(Status::Ok) == QUARK_STATUS_OK);
static_assert(static_cast<u16>(Status::BadHandle) == QUARK_STATUS_BAD_HANDLE);
static_assert(static_cast<u16>(Status::Revoked) == QUARK_STATUS_REVOKED);
static_assert(static_cast<u16>(Status::NoRights) == QUARK_STATUS_NO_RIGHTS);
static_assert(static_cast<u16>(Status::KindMismatch) == QUARK_STATUS_KIND_MISMATCH);
static_assert(static_cast<u16>(Status::NotTransferable) == QUARK_STATUS_NOT_TRANSFERABLE);
static_assert(static_cast<u16>(Status::PeerDead) == QUARK_STATUS_PEER_DEAD);
static_assert(static_cast<u16>(Status::WouldBlock) == QUARK_STATUS_WOULD_BLOCK);
static_assert(static_cast<u16>(Status::TimedOut) == QUARK_STATUS_TIMED_OUT);
static_assert(static_cast<u16>(Status::NotStopped) == QUARK_STATUS_NOT_STOPPED);
static_assert(static_cast<u16>(Status::AlreadyStarted) == QUARK_STATUS_ALREADY_STARTED);
static_assert(static_cast<u16>(Status::Quarantined) == QUARK_STATUS_QUARANTINED);
static_assert(static_cast<u16>(Status::LeaseEnding) == QUARK_STATUS_LEASE_ENDING);
static_assert(static_cast<u16>(Status::Busy) == QUARK_STATUS_BUSY);
static_assert(static_cast<u16>(Status::NoMemory) == QUARK_STATUS_NO_MEMORY);
static_assert(static_cast<u16>(Status::BudgetExceeded) == QUARK_STATUS_BUDGET_EXCEEDED);
static_assert(static_cast<u16>(Status::QueueFull) == QUARK_STATUS_QUEUE_FULL);
static_assert(static_cast<u16>(Status::Invalid) == QUARK_STATUS_INVALID);
static_assert(static_cast<u16>(Status::PolicyDenied) == QUARK_STATUS_POLICY_DENIED);
static_assert(static_cast<u16>(Status::Unsupported) == QUARK_STATUS_UNSUPPORTED);
static_assert(static_cast<u16>(Status::Conflict) == QUARK_STATUS_CONFLICT);
static_assert(static_cast<u16>(Status::Interrupted) == QUARK_STATUS_INTERRUPTED);
static_assert(static_cast<u16>(Status::OutOfRange) == QUARK_STATUS_OUT_OF_RANGE);

// All 18 Capability Kinds
static_assert(static_cast<u8>(Kind::Domain) == QUARK_KIND_DOMAIN);
static_assert(static_cast<u8>(Kind::Thread) == QUARK_KIND_THREAD);
static_assert(static_cast<u8>(Kind::SchedContext) == QUARK_KIND_SCHED_CONTEXT);
static_assert(static_cast<u8>(Kind::SuspendToken) == QUARK_KIND_SUSPEND_TOKEN);
static_assert(static_cast<u8>(Kind::FaultToken) == QUARK_KIND_FAULT_TOKEN);
static_assert(static_cast<u8>(Kind::Memory) == QUARK_KIND_MEMORY);
static_assert(static_cast<u8>(Kind::Region) == QUARK_KIND_REGION);
static_assert(static_cast<u8>(Kind::LoanToken) == QUARK_KIND_LOAN_TOKEN);
static_assert(static_cast<u8>(Kind::Endpoint) == QUARK_KIND_ENDPOINT);
static_assert(static_cast<u8>(Kind::ReplyToken) == QUARK_KIND_REPLY_TOKEN);
static_assert(static_cast<u8>(Kind::Signal) == QUARK_KIND_SIGNAL);
static_assert(static_cast<u8>(Kind::WaitSet) == QUARK_KIND_WAIT_SET);
static_assert(static_cast<u8>(Kind::Lease) == QUARK_KIND_LEASE);
static_assert(static_cast<u8>(Kind::Window) == QUARK_KIND_WINDOW);
static_assert(static_cast<u8>(Kind::Line) == QUARK_KIND_LINE);
static_assert(static_cast<u8>(Kind::Stream) == QUARK_KIND_STREAM);
static_assert(static_cast<u8>(Kind::Trap) == QUARK_KIND_TRAP);
static_assert(static_cast<u8>(Kind::Part) == QUARK_KIND_PART);

// Tracing (docs/05 §11): kind, rights, syscalls, record layout, event numbers, event bits
static_assert(static_cast<u8>(Kind::Trace) == QUARK_KIND_TRACE);
static_assert(static_cast<u16>(TraceRight::Copy) == QUARK_RIGHT_TRACE_COPY);
static_assert(static_cast<u16>(TraceRight::Read) == QUARK_RIGHT_TRACE_READ);
static_assert(static_cast<u16>(TraceRight::Control) == QUARK_RIGHT_TRACE_CONTROL);
static_assert(static_cast<u16>(TraceRight::Watch) == QUARK_RIGHT_TRACE_WATCH);
static_assert(syscall::kDebugAttach == QUARK_SYS_DEBUG_ATTACH);
static_assert(syscall::kDomainEnum == QUARK_SYS_DOMAIN_ENUM);
static_assert(syscall::kDebugPeek == QUARK_SYS_DEBUG_PEEK);
static_assert(syscall::kDebugPoke == QUARK_SYS_DEBUG_POKE);
static_assert(syscall::kTraceOpen == QUARK_SYS_TRACE_OPEN);
static_assert(syscall::kTraceCtl == QUARK_SYS_TRACE_CTL);
static_assert(syscall::kTraceRead == QUARK_SYS_TRACE_READ);
static_assert(kTraceRecordSize == sizeof(quark_trace_record_t));
static_assert(offsetof(quark_trace_record_t, timestamp_ns) == 0x0);
static_assert(offsetof(quark_trace_record_t, seq) == 0x8);
static_assert(offsetof(quark_trace_record_t, event) == 0xC);
static_assert(offsetof(quark_trace_record_t, cpu) == 0xE);
static_assert(offsetof(quark_trace_record_t, subject) == 0x10);
static_assert(offsetof(quark_trace_record_t, arg0) == 0x18);
static_assert(offsetof(quark_trace_record_t, arg1) == 0x20);
static_assert(offsetof(quark_trace_record_t, arg2) == 0x28);
static_assert(trace_event::kSyscallEnter == QUARK_TRACE_EVENT_SYSCALL_ENTER);
static_assert(trace_event::kSyscallExit == QUARK_TRACE_EVENT_SYSCALL_EXIT);
static_assert(trace_event::kSchedSwitch == QUARK_TRACE_EVENT_SCHED_SWITCH);
static_assert(trace_event::kSchedWake == QUARK_TRACE_EVENT_SCHED_WAKE);
static_assert(trace_event::kSchedThrottle == QUARK_TRACE_EVENT_SCHED_THROTTLE);
static_assert(trace_event::kSchedDeadlineMiss == QUARK_TRACE_EVENT_SCHED_DEADLINE_MISS);
static_assert(trace_event::kFaultRaise == QUARK_TRACE_EVENT_FAULT_RAISE);
static_assert(trace_event::kFaultResolve == QUARK_TRACE_EVENT_FAULT_RESOLVE);
static_assert(trace_event::kFaultEscalate == QUARK_TRACE_EVENT_FAULT_ESCALATE);
static_assert(trace_event::kIpcCall == QUARK_TRACE_EVENT_IPC_CALL);
static_assert(trace_event::kIpcRecv == QUARK_TRACE_EVENT_IPC_RECV);
static_assert(trace_event::kIpcReply == QUARK_TRACE_EVENT_IPC_REPLY);
static_assert(trace_event::kIpcAbandon == QUARK_TRACE_EVENT_IPC_ABANDON);
static_assert(trace_event::kIrqLine == QUARK_TRACE_EVENT_IRQ_LINE);
static_assert(trace_event::kIrqTimer == QUARK_TRACE_EVENT_IRQ_TIMER);
static_assert(trace_event::kIrqIpi == QUARK_TRACE_EVENT_IRQ_IPI);
static_assert(trace_event::kDomainCreate == QUARK_TRACE_EVENT_DOMAIN_CREATE);
static_assert(trace_event::kDomainKill == QUARK_TRACE_EVENT_DOMAIN_KILL);
static_assert(trace_event::kDomainDead == QUARK_TRACE_EVENT_DOMAIN_DEAD);
static_assert(trace_event::kMemoryMap == QUARK_TRACE_EVENT_MEMORY_MAP);
static_assert(trace_event::kMemoryUnmap == QUARK_TRACE_EVENT_MEMORY_UNMAP);
static_assert(trace_event::kMemoryCowBreak == QUARK_TRACE_EVENT_MEMORY_COW_BREAK);
static_assert(trace_event::kMemoryPoke == QUARK_TRACE_EVENT_MEMORY_POKE);
static_assert(trace_event::kLeasePhase == QUARK_TRACE_EVENT_LEASE_PHASE);
static_assert(trace_event::kLeaseQuarantine == QUARK_TRACE_EVENT_LEASE_QUARANTINE);
static_assert(trace_event::kLeaseFlushFailed == QUARK_TRACE_EVENT_LEASE_FLUSH_FAILED);
static_assert(trace_event::kAllocFail == QUARK_TRACE_EVENT_ALLOC_FAIL);
static_assert(trace_event::kMarkMark == QUARK_TRACE_EVENT_MARK_MARK);
static_assert(wire_event::kReadable == QUARK_EVENT_BIT_READABLE);
static_assert(wire_event::kPeerDead == QUARK_EVENT_BIT_PEER_DEAD);
static_assert(wire_event::kLeaseQuiescing == QUARK_EVENT_BIT_LEASE_QUIESCING);
static_assert(wire_event::kLeaseClear == QUARK_EVENT_BIT_LEASE_CLEAR);
static_assert(wire_event::kLine == QUARK_EVENT_BIT_LINE);
static_assert(wire_event::kRevoked == QUARK_EVENT_BIT_REVOKED);
static_assert(wire_event::kStreamFault == QUARK_EVENT_BIT_STREAM_FAULT);
static_assert(wire_event::kTraceOverflow == QUARK_EVENT_BIT_TRACE_OVERFLOW);

// Rights bitmasks across all 18 kinds
static_assert(static_cast<u16>(DomainRight::Install) == QUARK_RIGHT_DOMAIN_INSTALL);
static_assert(static_cast<u16>(ThreadRight::FaultBind) == QUARK_RIGHT_THREAD_FAULT_BIND);
static_assert(static_cast<u16>(SchedRight::Destroy) == QUARK_RIGHT_SCHED_CONTEXT_DESTROY);
static_assert(static_cast<u16>(TokenRight::Transfer) == QUARK_RIGHT_SUSPEND_TOKEN_TRANSFER);
static_assert(static_cast<u16>(FaultRight::Resolve) == QUARK_RIGHT_FAULT_TOKEN_RESOLVE);
static_assert(static_cast<u16>(MemoryRight::Destroy) == QUARK_RIGHT_MEMORY_DESTROY);
static_assert(static_cast<u16>(RegionRight::Destroy) == QUARK_RIGHT_REGION_DESTROY);
static_assert(static_cast<u16>(LoanRight::Detach) == QUARK_RIGHT_LOAN_TOKEN_DETACH);
static_assert(static_cast<u16>(EndpointRight::Destroy) == QUARK_RIGHT_ENDPOINT_DESTROY);
static_assert(static_cast<u16>(ReplyRight::Reply) == QUARK_RIGHT_REPLY_TOKEN_REPLY);
static_assert(static_cast<u16>(SignalRight::Destroy) == QUARK_RIGHT_SIGNAL_DESTROY);
static_assert(static_cast<u16>(WaitSetRight::Destroy) == QUARK_RIGHT_WAIT_SET_DESTROY);
static_assert(static_cast<u16>(LeaseRight::Trap) == QUARK_RIGHT_LEASE_TRAP);
static_assert(static_cast<u16>(WindowRight::MapRw) == QUARK_RIGHT_WINDOW_MAP_RW);
static_assert(static_cast<u16>(LineRight::Watch) == QUARK_RIGHT_LINE_WATCH);
static_assert(static_cast<u16>(StreamRight::ReleaseQ) == QUARK_RIGHT_STREAM_RELEASE_Q);
static_assert(static_cast<u16>(TrapRight::Write) == QUARK_RIGHT_TRAP_WRITE);
static_assert(static_cast<u16>(PartRight::Claim) == QUARK_RIGHT_PART_CLAIM);

// All 66 Syscall numbers
static_assert(syscall::kCapClose == QUARK_SYS_CAP_CLOSE);
static_assert(syscall::kCapDestroy == QUARK_SYS_CAP_DESTROY);
static_assert(syscall::kCapAttenuate == QUARK_SYS_CAP_ATTENUATE);
static_assert(syscall::kCapCopy == QUARK_SYS_CAP_COPY);
static_assert(syscall::kCapTransfer == QUARK_SYS_CAP_TRANSFER);
static_assert(syscall::kCapInfo == QUARK_SYS_CAP_INFO);
static_assert(syscall::kDomainCreate == QUARK_SYS_DOMAIN_CREATE);
static_assert(syscall::kDomainKill == QUARK_SYS_DOMAIN_KILL);
static_assert(syscall::kDomainSetPolicy == QUARK_SYS_DOMAIN_SET_POLICY);
static_assert(syscall::kDomainInfo == QUARK_SYS_DOMAIN_INFO);
static_assert(syscall::kThreadCreate == QUARK_SYS_THREAD_CREATE);
static_assert(syscall::kThreadStart == QUARK_SYS_THREAD_START);
static_assert(syscall::kThreadExit == QUARK_SYS_THREAD_EXIT);
static_assert(syscall::kThreadYield == QUARK_SYS_THREAD_YIELD);
static_assert(syscall::kThreadSuspend == QUARK_SYS_THREAD_SUSPEND);
static_assert(syscall::kThreadReadState == QUARK_SYS_THREAD_READ_STATE);
static_assert(syscall::kThreadWriteState == QUARK_SYS_THREAD_WRITE_STATE);
static_assert(syscall::kThreadSetTls == QUARK_SYS_THREAD_SET_TLS);
static_assert(syscall::kFaultBind == QUARK_SYS_FAULT_BIND);
static_assert(syscall::kFaultResolve == QUARK_SYS_FAULT_RESOLVE);
static_assert(syscall::kSchedCreate == QUARK_SYS_SCHED_CREATE);
static_assert(syscall::kSchedConfigure == QUARK_SYS_SCHED_CONFIGURE);
static_assert(syscall::kSchedBind == QUARK_SYS_SCHED_BIND);
static_assert(syscall::kSchedInfo == QUARK_SYS_SCHED_INFO);
static_assert(syscall::kMemCreate == QUARK_SYS_MEM_CREATE);
static_assert(syscall::kMemCloneCow == QUARK_SYS_MEM_CLONE_COW);
static_assert(syscall::kRegionCreate == QUARK_SYS_REGION_CREATE);
static_assert(syscall::kRegionDestroy == QUARK_SYS_REGION_DESTROY);
static_assert(syscall::kRegionMap == QUARK_SYS_REGION_MAP);
static_assert(syscall::kRegionUnmap == QUARK_SYS_REGION_UNMAP);
static_assert(syscall::kRegionProtect == QUARK_SYS_REGION_PROTECT);
static_assert(syscall::kEndpointCreate == QUARK_SYS_ENDPOINT_CREATE);
static_assert(syscall::kIpcCall == QUARK_SYS_IPC_CALL);
static_assert(syscall::kIpcRecv == QUARK_SYS_IPC_RECV);
static_assert(syscall::kIpcReply == QUARK_SYS_IPC_REPLY);
static_assert(syscall::kIpcReplyRecv == QUARK_SYS_IPC_REPLY_RECV);
static_assert(syscall::kSignalCreate == QUARK_SYS_SIGNAL_CREATE);
static_assert(syscall::kSignalRaise == QUARK_SYS_SIGNAL_RAISE);
static_assert(syscall::kWaitSetCreate == QUARK_SYS_WAITSET_CREATE);
static_assert(syscall::kWaitSetWatch == QUARK_SYS_WAITSET_WATCH);
static_assert(syscall::kWaitSetUnwatch == QUARK_SYS_WAITSET_UNWATCH);
static_assert(syscall::kWaitSetWait == QUARK_SYS_WAITSET_WAIT);
static_assert(syscall::kAddrWait == QUARK_SYS_ADDR_WAIT);
static_assert(syscall::kAddrWake == QUARK_SYS_ADDR_WAKE);
static_assert(syscall::kLeaseMint == QUARK_SYS_LEASE_MINT);
static_assert(syscall::kLeaseGrant == QUARK_SYS_LEASE_GRANT);
static_assert(syscall::kLeaseEnd == QUARK_SYS_LEASE_END);
static_assert(syscall::kLeaseRelease == QUARK_SYS_LEASE_RELEASE);
static_assert(syscall::kLeaseDone == QUARK_SYS_LEASE_DONE);
static_assert(syscall::kLeaseQuery == QUARK_SYS_LEASE_QUERY);
static_assert(syscall::kPartMint == QUARK_SYS_PART_MINT);
static_assert(syscall::kPartClaim == QUARK_SYS_PART_CLAIM);
static_assert(syscall::kHwMint == QUARK_SYS_HW_MINT);
static_assert(syscall::kHwOp == QUARK_SYS_HW_OP);
static_assert(syscall::kDmaAttach == QUARK_SYS_DMA_ATTACH);
static_assert(syscall::kDmaDetach == QUARK_SYS_DMA_DETACH);
static_assert(syscall::kTimeNow == QUARK_SYS_TIME_NOW);
static_assert(syscall::kDebugOp == QUARK_SYS_DEBUG_OP);
static_assert(syscall::kThreadInterrupt == QUARK_SYS_THREAD_INTERRUPT);
static_assert(syscall::kDomainRootRegion == QUARK_SYS_DOMAIN_ROOT_REGION);
static_assert(syscall::kEndpointMint == QUARK_SYS_ENDPOINT_MINT);
static_assert(syscall::kStreamQuery == QUARK_SYS_STREAM_QUERY);
static_assert(syscall::kTrapQuery == QUARK_SYS_TRAP_QUERY);
static_assert(syscall::kPartRevoke == QUARK_SYS_PART_REVOKE);
static_assert(syscall::kLineAck == QUARK_SYS_LINE_ACK);
static_assert(syscall::kLeaseAddRange == QUARK_SYS_LEASE_ADD_RANGE);

// All 16 wire struct sizes
static_assert(MsgBlock::kSize == sizeof(quark_msg_block_t));
static_assert(EventRecord::kSize == sizeof(quark_event_record_t));
static_assert(LeaseSpecWire::kSize == sizeof(quark_lease_spec_t));
static_assert(DomainPolicyWire::kSize == sizeof(quark_domain_policy_t));
static_assert(FaultInfoWire::kSize == sizeof(quark_fault_info_t));
static_assert(CloseItem::kSize == sizeof(quark_close_item_t));
static_assert(CopyItem::kSize == sizeof(quark_copy_item_t));
static_assert(MapItem::kSize == sizeof(quark_map_item_t));
static_assert(RangeItem::kSize == sizeof(quark_range_item_t));
static_assert(ReplyItem::kSize == sizeof(quark_reply_item_t));
static_assert(RaiseItem::kSize == sizeof(quark_raise_item_t));
static_assert(WatchItem::kSize == sizeof(quark_watch_item_t));
static_assert(UnwatchItem::kSize == sizeof(quark_unwatch_item_t));
static_assert(AckItem::kSize == sizeof(quark_ack_item_t));
static_assert(BootLease::kSize == sizeof(quark_boot_lease_t));
static_assert(BootInfo::kSize == sizeof(quark_boot_info_t));

}  // namespace

QTEST(abi_header_and_cpp_module_agree) {
  QEXPECT(streq(AbiManifest::kSha256, QUARK_ABI_SHA256));
}

QTEST_MAIN("quark_abi_conformance_tests")

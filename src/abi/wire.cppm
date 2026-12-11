// SPDX-License-Identifier: BSD-2-Clause
export module quark.abi:wire;

import quark.std;

export namespace quark::abi {

using qstd::u8;
using qstd::u16;
using qstd::u32;
using qstd::u64;
using qstd::usize;

inline constexpr usize kMaxMsgCaps = 3;
inline constexpr usize kMsgDataLen = 256;
inline constexpr u8 kMaxBatch = 64;
inline constexpr u8 kMaxWaitSetEvents = 8;

inline constexpr u64 kBootMagic = 0x5155'4152'4B42'4F4Full;  // "QUARKBOO"
inline constexpr u32 kAbiVersion = 1;

inline constexpr u16 kEventFlagSourceDead = 0x0001;
inline constexpr u8 kMsgFlagMoveCapMask = 0x07;
inline constexpr u8 kMsgFlagKernelFault = 0x80;

/// Syscall numbers (`0x00`..=`0x40`).
namespace syscall {
inline constexpr u32 kCapClose = 0x00;
inline constexpr u32 kCapDestroy = 0x01;
inline constexpr u32 kCapAttenuate = 0x02;
inline constexpr u32 kCapCopy = 0x03;
inline constexpr u32 kCapTransfer = 0x04;
inline constexpr u32 kCapInfo = 0x05;

inline constexpr u32 kDomainCreate = 0x06;
inline constexpr u32 kDomainKill = 0x07;
inline constexpr u32 kDomainSetPolicy = 0x08;
inline constexpr u32 kDomainInfo = 0x09;

inline constexpr u32 kThreadCreate = 0x0A;
inline constexpr u32 kThreadStart = 0x0B;
inline constexpr u32 kThreadExit = 0x0C;
inline constexpr u32 kThreadYield = 0x0D;
inline constexpr u32 kThreadSuspend = 0x0E;
inline constexpr u32 kThreadReadState = 0x0F;
inline constexpr u32 kThreadWriteState = 0x10;
inline constexpr u32 kThreadSetTls = 0x11;
inline constexpr u32 kFaultBind = 0x12;
inline constexpr u32 kFaultResolve = 0x13;

inline constexpr u32 kSchedCreate = 0x14;
inline constexpr u32 kSchedConfigure = 0x15;
inline constexpr u32 kSchedBind = 0x16;
inline constexpr u32 kSchedInfo = 0x17;

inline constexpr u32 kMemCreate = 0x18;
inline constexpr u32 kMemCloneCow = 0x19;
inline constexpr u32 kRegionCreate = 0x1A;
inline constexpr u32 kRegionDestroy = 0x1B;
inline constexpr u32 kRegionMap = 0x1C;
inline constexpr u32 kRegionUnmap = 0x1D;
inline constexpr u32 kRegionProtect = 0x1E;

inline constexpr u32 kEndpointCreate = 0x1F;
inline constexpr u32 kIpcCall = 0x20;
inline constexpr u32 kIpcRecv = 0x21;
inline constexpr u32 kIpcReply = 0x22;
inline constexpr u32 kIpcReplyRecv = 0x23;
inline constexpr u32 kSignalCreate = 0x24;
inline constexpr u32 kSignalRaise = 0x25;
inline constexpr u32 kWaitSetCreate = 0x26;
inline constexpr u32 kWaitSetWatch = 0x27;
inline constexpr u32 kWaitSetUnwatch = 0x28;
inline constexpr u32 kWaitSetWait = 0x29;
inline constexpr u32 kAddrWait = 0x2A;
inline constexpr u32 kAddrWake = 0x2B;

inline constexpr u32 kLeaseMint = 0x2C;
inline constexpr u32 kLeaseGrant = 0x2D;
inline constexpr u32 kLeaseEnd = 0x2E;
inline constexpr u32 kLeaseRelease = 0x2F;
inline constexpr u32 kLeaseDone = 0x30;
inline constexpr u32 kLeaseQuery = 0x31;
inline constexpr u32 kPartMint = 0x32;
inline constexpr u32 kPartClaim = 0x33;
inline constexpr u32 kHwMint = 0x34;
inline constexpr u32 kHwOp = 0x35;

inline constexpr u32 kDmaAttach = 0x36;
inline constexpr u32 kDmaDetach = 0x37;
inline constexpr u32 kTimeNow = 0x38;
inline constexpr u32 kDebugOp = 0x39;

inline constexpr u32 kThreadInterrupt = 0x3A;
inline constexpr u32 kDomainRootRegion = 0x3B;
inline constexpr u32 kEndpointMint = 0x3C;
inline constexpr u32 kStreamQuery = 0x3D;
inline constexpr u32 kTrapQuery = 0x3E;
inline constexpr u32 kPartRevoke = 0x3F;
inline constexpr u32 kLineAck = 0x40;
inline constexpr u32 kLeaseAddRange = 0x41;
inline constexpr u32 kDomainEnum = 0x42;
inline constexpr u32 kDebugAttach = 0x43;
inline constexpr u32 kDebugPeek = 0x44;
inline constexpr u32 kDebugPoke = 0x45;
inline constexpr u32 kKstats = 0x46;
inline constexpr u32 kTraceOpen = 0x47;
inline constexpr u32 kTraceCtl = 0x48;
inline constexpr u32 kTraceRead = 0x49;
inline constexpr u32 kThreadInfo = 0x4A;
}  // namespace syscall

// ---------------------------------------------------------------------------
// Little-endian wire read/write helpers
// ---------------------------------------------------------------------------
constexpr u16 read_u16_le(qstd::Span<const u8> buf, usize off) noexcept {
  return static_cast<u16>(static_cast<u16>(buf[off]) | (static_cast<u16>(buf[off + 1]) << 8u));
}

constexpr u32 read_u32_le(qstd::Span<const u8> buf, usize off) noexcept {
  return static_cast<u32>(buf[off]) | (static_cast<u32>(buf[off + 1]) << 8u) |
         (static_cast<u32>(buf[off + 2]) << 16u) | (static_cast<u32>(buf[off + 3]) << 24u);
}

constexpr u64 read_u64_le(qstd::Span<const u8> buf, usize off) noexcept {
  return static_cast<u64>(read_u32_le(buf, off)) |
         (static_cast<u64>(read_u32_le(buf, off + 4)) << 32u);
}

constexpr void write_u16_le(qstd::Span<u8> buf, usize off, u16 v) noexcept {
  buf[off] = static_cast<u8>(v & 0xFFu);
  buf[off + 1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

// KSTATS (docs/05 §9) struct sizes and arena count. Arena ids follow `KernelArenas` order.
inline constexpr usize kKStatArenaSize = 32;
inline constexpr usize kKStatFramesSize = 48;
// Tracing (docs/05 §11): record size and limits. Event numbers are `(class << 8) | n`.
inline constexpr usize kTraceRecordSize = 48;
inline constexpr u32 kTraceMaxRead = 64;
inline constexpr u32 kDomainEnumMaxItems = 64;  // DOMAIN_ENUM: items per call (docs/05 §7.2)
inline constexpr usize kEnumThreadSize = 32, kEnumCapSize = 24, kEnumMappingSize = 40, kEnumChildSize = 24;
inline constexpr u32 kDebugPeekMaxLen = 4096;  // DEBUG_PEEK: bytes per call (docs/05 §8)
inline constexpr u32 kDebugPokeMaxLen = 4096;  // DEBUG_POKE: bytes per call (docs/05 §8)
inline constexpr u16 kTraceClassMask = 0x03FF;  // ten classes, bits 0..9

/// Trace event numbers, `(class << 8) | n` (docs/05 §11.4). Pinned by `enum TRACE_EVENT` in the manifest.
namespace trace_event {
inline constexpr u16 kSyscallEnter = 0x0000, kSyscallExit = 0x0001;
inline constexpr u16 kSchedSwitch = 0x0100, kSchedWake = 0x0101, kSchedThrottle = 0x0102,
                     kSchedDeadlineMiss = 0x0103;
inline constexpr u16 kFaultRaise = 0x0200, kFaultResolve = 0x0201, kFaultEscalate = 0x0202;
inline constexpr u16 kIpcCall = 0x0300, kIpcRecv = 0x0301, kIpcReply = 0x0302, kIpcAbandon = 0x0303;
inline constexpr u16 kIrqLine = 0x0400, kIrqTimer = 0x0401, kIrqIpi = 0x0402;
inline constexpr u16 kDomainCreate = 0x0500, kDomainKill = 0x0501, kDomainDead = 0x0502;
inline constexpr u16 kMemoryMap = 0x0600, kMemoryUnmap = 0x0601, kMemoryCowBreak = 0x0602,
                     kMemoryPoke = 0x0603;
inline constexpr u16 kLeasePhase = 0x0700, kLeaseQuarantine = 0x0701, kLeaseFlushFailed = 0x0702;
inline constexpr u16 kAllocFail = 0x0800;
inline constexpr u16 kMarkMark = 0x0900;
}  // namespace trace_event
inline constexpr usize kKStatDomainSize = 48;
inline constexpr usize kKStatCpuSize = 112;
inline constexpr usize kKStatMax = 112;
inline constexpr u32 kKStatArenaCount = 26;

constexpr void write_u32_le(qstd::Span<u8> buf, usize off, u32 v) noexcept {
  buf[off] = static_cast<u8>(v & 0xFFu);
  buf[off + 1] = static_cast<u8>((v >> 8u) & 0xFFu);
  buf[off + 2] = static_cast<u8>((v >> 16u) & 0xFFu);
  buf[off + 3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

constexpr void write_u64_le(qstd::Span<u8> buf, usize off, u64 v) noexcept {
  write_u32_le(buf, off, static_cast<u32>(v & 0xFFFF'FFFFu));
  write_u32_le(buf, off + 4, static_cast<u32>(v >> 32u));
}

// ---------------------------------------------------------------------------
// Wire Records
// ---------------------------------------------------------------------------
struct MsgBlock {
  static constexpr usize kSize = 304;

  u64 tag{0};
  u16 data_len{0};
  u8 cap_count{0};
  u8 flags{0};
  u32 badge{0};
  qstd::Array<u64, 3> caps{};
  qstd::Array<u16, 3> rights{};
  u16 pad{0};
  qstd::Array<u8, 256> data{};

  static constexpr MsgBlock from_bytes(qstd::Span<const u8> buf) noexcept {
    MsgBlock m{};
    m.tag = read_u64_le(buf, 0x00);
    m.data_len = read_u16_le(buf, 0x08);
    m.cap_count = buf[0x0A];
    m.flags = buf[0x0B];
    m.badge = read_u32_le(buf, 0x0C);
    m.caps[0] = read_u64_le(buf, 0x10);
    m.caps[1] = read_u64_le(buf, 0x18);
    m.caps[2] = read_u64_le(buf, 0x20);
    m.rights[0] = read_u16_le(buf, 0x28);
    m.rights[1] = read_u16_le(buf, 0x2A);
    m.rights[2] = read_u16_le(buf, 0x2C);
    m.pad = read_u16_le(buf, 0x2E);
    // Bulk copy at run time: a checked per-byte index keeps clang from using memcpy.
    if consteval {
      for (usize i = 0; i < 256; ++i) m.data[i] = buf[0x30 + i];
    } else {
      if (buf.size() < kSize) __builtin_trap();
      __builtin_memcpy(m.data.data(), buf.data() + 0x30, 256);
    }
    return m;
  }

  constexpr void write_bytes(qstd::Span<u8> buf) const noexcept {
    write_u64_le(buf, 0x00, tag);
    write_u16_le(buf, 0x08, data_len);
    buf[0x0A] = cap_count;
    buf[0x0B] = flags;
    write_u32_le(buf, 0x0C, badge);
    write_u64_le(buf, 0x10, caps[0]);
    write_u64_le(buf, 0x18, caps[1]);
    write_u64_le(buf, 0x20, caps[2]);
    write_u16_le(buf, 0x28, rights[0]);
    write_u16_le(buf, 0x2A, rights[1]);
    write_u16_le(buf, 0x2C, rights[2]);
    write_u16_le(buf, 0x2E, pad);
    if consteval {
      for (usize i = 0; i < 256; ++i) buf[0x30 + i] = data[i];
    } else {
      if (buf.size() < kSize) __builtin_trap();
      __builtin_memcpy(buf.data() + 0x30, data.data(), 256);
    }
  }

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_bytes(out);
    return out;
  }

  constexpr bool operator==(const MsgBlock&) const noexcept = default;
};

struct EventRecord {
  static constexpr usize kSize = 32;

  u16 source_kind{0};
  u16 flags{0};
  u32 detail{0};   // the death cause when `flags` has SOURCE_DEAD and the source is a domain, else 0
  u64 key{0};
  u64 bits{0};
  u64 timestamp_ns{0};

  static constexpr EventRecord from_bytes(qstd::Span<const u8> buf) noexcept {
    return EventRecord{
        .source_kind = read_u16_le(buf, 0x00),
        .flags = read_u16_le(buf, 0x02),
        .detail = read_u32_le(buf, 0x04),
        .key = read_u64_le(buf, 0x08),
        .bits = read_u64_le(buf, 0x10),
        .timestamp_ns = read_u64_le(buf, 0x18),
    };
  }

  constexpr void write_bytes(qstd::Span<u8> buf) const noexcept {
    write_u16_le(buf, 0x00, source_kind);
    write_u16_le(buf, 0x02, flags);
    write_u32_le(buf, 0x04, detail);
    write_u64_le(buf, 0x08, key);
    write_u64_le(buf, 0x10, bits);
    write_u64_le(buf, 0x18, timestamp_ns);
  }

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_bytes(out);
    return out;
  }

  constexpr bool operator==(const EventRecord&) const noexcept = default;
};

struct LeaseSpecWire {
  static constexpr usize kSize = 96;
  static constexpr u32 kFlagHasRid = 1u << 0;
  static constexpr u32 kFlagHasBus = 1u << 1;
  static constexpr u32 kFlagHasPort0 = 1u << 2;
  static constexpr u32 kFlagHasPort1 = 1u << 3;
  static constexpr u32 kFlagHasWire = 1u << 4;
  static constexpr u32 kFlagHasSid = 1u << 5;  // C++ extension: `reserved` = sid_lo | sid_hi << 16
  static constexpr u32 kSmmuShift = 8u;        // with kFlagHasSid: the platform SMMU, from 1
  static constexpr u32 kSmmuMask = 0xFFu << kSmmuShift;

  qstd::Array<u64, 4> mmio_base{};
  qstd::Array<u64, 4> mmio_len{};
  u16 rid_lo{0};
  u16 rid_hi{0};
  u8 bus_lo{0};
  u8 bus_hi{0};
  u16 msi_budget{0};
  u32 flags{0};
  u32 object_quota{0};
  u16 port0_lo{0};
  u16 port0_hi{0};
  u16 port1_lo{0};
  u16 port1_hi{0};
  u16 wire_lo{0};
  u16 wire_hi{0};
  u32 reserved{0};

  static constexpr LeaseSpecWire from_bytes(qstd::Span<const u8> buf) noexcept {
    LeaseSpecWire s{};
    for (usize i = 0; i < 4; ++i) {
      s.mmio_base[i] = read_u64_le(buf, i * 16);
      s.mmio_len[i] = read_u64_le(buf, i * 16 + 8);
    }
    s.rid_lo = read_u16_le(buf, 0x40);
    s.rid_hi = read_u16_le(buf, 0x42);
    s.bus_lo = buf[0x44];
    s.bus_hi = buf[0x45];
    s.msi_budget = read_u16_le(buf, 0x46);
    s.flags = read_u32_le(buf, 0x48);
    s.object_quota = read_u32_le(buf, 0x4C);
    s.port0_lo = read_u16_le(buf, 0x50);
    s.port0_hi = read_u16_le(buf, 0x52);
    s.port1_lo = read_u16_le(buf, 0x54);
    s.port1_hi = read_u16_le(buf, 0x56);
    s.wire_lo = read_u16_le(buf, 0x58);
    s.wire_hi = read_u16_le(buf, 0x5A);
    s.reserved = read_u32_le(buf, 0x5C);
    return s;
  }

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    qstd::Span<u8> buf(out);
    for (usize i = 0; i < 4; ++i) {
      write_u64_le(buf, i * 16, mmio_base[i]);
      write_u64_le(buf, i * 16 + 8, mmio_len[i]);
    }
    write_u16_le(buf, 0x40, rid_lo);
    write_u16_le(buf, 0x42, rid_hi);
    buf[0x44] = bus_lo;
    buf[0x45] = bus_hi;
    write_u16_le(buf, 0x46, msi_budget);
    write_u32_le(buf, 0x48, flags);
    write_u32_le(buf, 0x4C, object_quota);
    write_u16_le(buf, 0x50, port0_lo);
    write_u16_le(buf, 0x52, port0_hi);
    write_u16_le(buf, 0x54, port1_lo);
    write_u16_le(buf, 0x56, port1_hi);
    write_u16_le(buf, 0x58, wire_lo);
    write_u16_le(buf, 0x5A, wire_hi);
    write_u32_le(buf, 0x5C, reserved);
    return out;
  }

  constexpr bool operator==(const LeaseSpecWire&) const noexcept = default;
};

struct DomainPolicyWire {
  static constexpr usize kSize = 8;
  u8 exec_mint{0};
  u8 spawn_domain{0};
  u8 hardware_lease{0};
  u8 bad_handle{0};
  u8 debug{0};         // offset 4 (was reserved; 0 decodes to Allow, so old images keep their meaning)
  u32 reserved{0};     // offsets 5..7, must be zero

  static constexpr DomainPolicyWire from_bytes(qstd::Span<const u8> buf) noexcept {
    return DomainPolicyWire{buf[0], buf[1], buf[2], buf[3], buf[4],
                            static_cast<u32>(buf[5]) | (static_cast<u32>(buf[6]) << 8u) |
                                (static_cast<u32>(buf[7]) << 16u)};
  }

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    out[0] = exec_mint;
    out[1] = spawn_domain;
    out[2] = hardware_lease;
    out[3] = bad_handle;
    out[4] = debug;
    out[5] = static_cast<u8>(reserved & 0xFFu);
    out[6] = static_cast<u8>((reserved >> 8u) & 0xFFu);
    out[7] = static_cast<u8>((reserved >> 16u) & 0xFFu);
    return out;
  }

  constexpr bool operator==(const DomainPolicyWire&) const noexcept = default;
};

struct FaultInfoWire {
  static constexpr usize kSize = 32;
  u32 fault_class{0};
  u32 access{0};
  u64 address{0};
  u64 pc{0};
  u64 code{0};

  static constexpr FaultInfoWire from_bytes(qstd::Span<const u8> buf) noexcept {
    return FaultInfoWire{
        read_u32_le(buf, 0x00),
        read_u32_le(buf, 0x04),
        read_u64_le(buf, 0x08),
        read_u64_le(buf, 0x10),
        read_u64_le(buf, 0x18),
    };
  }

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, fault_class);
    write_u32_le(out, 0x04, access);
    write_u64_le(out, 0x08, address);
    write_u64_le(out, 0x10, pc);
    write_u64_le(out, 0x18, code);
    return out;
  }

  constexpr bool operator==(const FaultInfoWire&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// Batch Items
// ---------------------------------------------------------------------------
struct CloseItem {
  static constexpr usize kSize = 16;
  u32 status{0};
  u32 reserved{0};
  u64 h{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    write_u32_le(out, 0x04, reserved);
    write_u64_le(out, 0x08, h);
    return out;
  }
  constexpr bool operator==(const CloseItem&) const noexcept = default;
};

struct CopyItem {
  static constexpr usize kSize = 24;
  u32 status{0};
  u16 mask{0};
  u16 reserved{0};
  u64 h{0};
  u64 new_h{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    write_u16_le(out, 0x04, mask);
    write_u16_le(out, 0x06, reserved);
    write_u64_le(out, 0x08, h);
    write_u64_le(out, 0x10, new_h);
    return out;
  }
  constexpr bool operator==(const CopyItem&) const noexcept = default;
};

struct MapItem {
  static constexpr usize kSize = 40;
  u32 status{0};
  u8 prot{0};
  u8 r0{0};
  u8 r1{0};
  u8 r2{0};
  u64 backing{0};
  u32 backing_page{0};
  u32 pages{0};
  u64 va_page{0};
  u64 mapped_va{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    out[0x04] = prot;
    out[0x05] = r0;
    out[0x06] = r1;
    out[0x07] = r2;
    write_u64_le(out, 0x08, backing);
    write_u32_le(out, 0x10, backing_page);
    write_u32_le(out, 0x14, pages);
    write_u64_le(out, 0x18, va_page);
    write_u64_le(out, 0x20, mapped_va);
    return out;
  }
  constexpr bool operator==(const MapItem&) const noexcept = default;
};

struct RangeItem {
  static constexpr usize kSize = 24;
  u32 status{0};
  u8 prot{0};
  u8 r0{0};
  u8 r1{0};
  u8 r2{0};
  u64 va{0};
  u32 pages{0};
  u32 reserved2{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    out[0x04] = prot;
    out[0x05] = r0;
    out[0x06] = r1;
    out[0x07] = r2;
    write_u64_le(out, 0x08, va);
    write_u32_le(out, 0x10, pages);
    write_u32_le(out, 0x14, reserved2);
    return out;
  }
  constexpr bool operator==(const RangeItem&) const noexcept = default;
};

struct ReplyItem {
  static constexpr usize kSize = 24;
  u32 status{0};
  u32 reserved{0};
  u64 token{0};
  u64 msg{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    write_u32_le(out, 0x04, reserved);
    write_u64_le(out, 0x08, token);
    write_u64_le(out, 0x10, msg);
    return out;
  }
  constexpr bool operator==(const ReplyItem&) const noexcept = default;
};

struct RaiseItem {
  static constexpr usize kSize = 24;
  u32 status{0};
  u32 reserved{0};
  u64 signal{0};
  u64 bits{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    write_u32_le(out, 0x04, reserved);
    write_u64_le(out, 0x08, signal);
    write_u64_le(out, 0x10, bits);
    return out;
  }
  constexpr bool operator==(const RaiseItem&) const noexcept = default;
};

struct WatchItem {
  static constexpr usize kSize = 32;
  u32 status{0};
  u32 reserved{0};
  u64 source{0};
  u64 key{0};
  u64 mask{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    write_u32_le(out, 0x04, reserved);
    write_u64_le(out, 0x08, source);
    write_u64_le(out, 0x10, key);
    write_u64_le(out, 0x18, mask);
    return out;
  }
  constexpr bool operator==(const WatchItem&) const noexcept = default;
};

struct UnwatchItem {
  static constexpr usize kSize = 16;
  u32 status{0};
  u32 reserved{0};
  u64 key{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    write_u32_le(out, 0x04, reserved);
    write_u64_le(out, 0x08, key);
    return out;
  }
  constexpr bool operator==(const UnwatchItem&) const noexcept = default;
};

struct AckItem {
  static constexpr usize kSize = 16;
  u32 status{0};
  u32 again{0};
  u64 line{0};

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    write_u32_le(out, 0x00, status);
    write_u32_le(out, 0x04, again);
    write_u64_le(out, 0x08, line);
    return out;
  }
  constexpr bool operator==(const AckItem&) const noexcept = default;
};

// ---------------------------------------------------------------------------
// BootLease & BootInfo
// ---------------------------------------------------------------------------
struct BootLease {
  static constexpr usize kSize = 80;

  u64 manage{0};
  u64 hold{0};
  qstd::Array<u64, 4> mmio_base{};
  qstd::Array<u64, 4> mmio_len{};

  static constexpr BootLease absent() noexcept { return BootLease{}; }

  constexpr void write_at(qstd::Span<u8> b, usize at) const noexcept {
    write_u64_le(b, at, manage);
    write_u64_le(b, at + 0x08, hold);
    for (usize i = 0; i < 4; ++i) {
      write_u64_le(b, at + 0x10 + i * 16, mmio_base[i]);
      write_u64_le(b, at + 0x18 + i * 16, mmio_len[i]);
    }
  }

  static constexpr BootLease read_at(qstd::Span<const u8> b, usize at) noexcept {
    BootLease l{};
    l.manage = read_u64_le(b, at);
    l.hold = read_u64_le(b, at + 0x08);
    for (usize i = 0; i < 4; ++i) {
      l.mmio_base[i] = read_u64_le(b, at + 0x10 + i * 16);
      l.mmio_len[i] = read_u64_le(b, at + 0x18 + i * 16);
    }
    return l;
  }

  constexpr bool operator==(const BootLease&) const noexcept = default;
};

struct BootInfo {
  static constexpr usize kSize = 336;
  static constexpr u32 kPciMsi = 1u << 0;
  static constexpr u32 kPciMastersConfined = 1u << 1;
  static constexpr u32 kPciWired = 1u << 2;

  u64 magic{kBootMagic};
  u32 abi_version{kAbiVersion};
  u32 size{static_cast<u32>(kSize)};
  u32 granule{0};
  u32 cpus{0};
  u64 user_lo{0};
  u64 user_hi{0};
  u64 self_domain{0};
  u64 root_region{0};
  u64 root_sched{0};
  BootLease pci{};
  BootLease board{};
  u32 pci_flags{0};
  u16 pci_rid_lo{0};
  u16 pci_rid_hi{0};
  u8 pci_bus_lo{0};
  u8 pci_bus_hi{0};
  qstd::Array<u8, 6> pad{};
  u64 config_trap{0};
  qstd::Array<u64, 4> port_traps{};
  u64 root_image{0};
  u64 root_image_len{0};
  qstd::Array<u64, 4> entropy{};
  u32 entropy_len{0};
  u32 reserved{0};

  static constexpr BootInfo empty() noexcept { return BootInfo{}; }

  constexpr qstd::Array<u8, kSize> to_bytes() const noexcept {
    qstd::Array<u8, kSize> out{};
    qstd::Span<u8> b(out);
    write_u64_le(b, 0x00, magic);
    write_u32_le(b, 0x08, abi_version);
    write_u32_le(b, 0x0C, size);
    write_u32_le(b, 0x10, granule);
    write_u32_le(b, 0x14, cpus);
    write_u64_le(b, 0x18, user_lo);
    write_u64_le(b, 0x20, user_hi);
    write_u64_le(b, 0x28, self_domain);
    write_u64_le(b, 0x30, root_region);
    write_u64_le(b, 0x38, root_sched);
    pci.write_at(b, 0x40);
    board.write_at(b, 0x90);
    write_u32_le(b, 0xE0, pci_flags);
    write_u16_le(b, 0xE4, pci_rid_lo);
    write_u16_le(b, 0xE6, pci_rid_hi);
    b[0xE8] = pci_bus_lo;
    b[0xE9] = pci_bus_hi;
    for (usize i = 0; i < 6; ++i) {
      b[0xEA + i] = pad[i];
    }
    write_u64_le(b, 0xF0, config_trap);
    for (usize i = 0; i < 4; ++i) {
      write_u64_le(b, 0xF8 + i * 8, port_traps[i]);
    }
    write_u64_le(b, 0x118, root_image);
    write_u64_le(b, 0x120, root_image_len);
    for (usize i = 0; i < 4; ++i) {
      write_u64_le(b, 0x128 + i * 8, entropy[i]);
    }
    write_u32_le(b, 0x148, entropy_len);
    write_u32_le(b, 0x14C, reserved);
    return out;
  }

  static constexpr BootInfo from_bytes(qstd::Span<const u8> b) noexcept {
    BootInfo info{};
    info.magic = read_u64_le(b, 0x00);
    info.abi_version = read_u32_le(b, 0x08);
    info.size = read_u32_le(b, 0x0C);
    info.granule = read_u32_le(b, 0x10);
    info.cpus = read_u32_le(b, 0x14);
    info.user_lo = read_u64_le(b, 0x18);
    info.user_hi = read_u64_le(b, 0x20);
    info.self_domain = read_u64_le(b, 0x28);
    info.root_region = read_u64_le(b, 0x30);
    info.root_sched = read_u64_le(b, 0x38);
    info.pci = BootLease::read_at(b, 0x40);
    info.board = BootLease::read_at(b, 0x90);
    info.pci_flags = read_u32_le(b, 0xE0);
    info.pci_rid_lo = read_u16_le(b, 0xE4);
    info.pci_rid_hi = read_u16_le(b, 0xE6);
    info.pci_bus_lo = b[0xE8];
    info.pci_bus_hi = b[0xE9];
    for (usize i = 0; i < 6; ++i) {
      info.pad[i] = b[0xEA + i];
    }
    info.config_trap = read_u64_le(b, 0xF0);
    for (usize i = 0; i < 4; ++i) {
      info.port_traps[i] = read_u64_le(b, 0xF8 + i * 8);
    }
    info.root_image = read_u64_le(b, 0x118);
    info.root_image_len = read_u64_le(b, 0x120);
    for (usize i = 0; i < 4; ++i) {
      info.entropy[i] = read_u64_le(b, 0x128 + i * 8);
    }
    info.entropy_len = read_u32_le(b, 0x148);
    info.reserved = read_u32_le(b, 0x14C);
    return info;
  }

  constexpr bool operator==(const BootInfo&) const noexcept = default;
};

}  // namespace quark::abi

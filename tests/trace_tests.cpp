// SPDX-License-Identifier: BSD-2-Clause
// Host tests for kernel event tracing (docs/05 §11): the TRACE capability kind, TRACE_OPEN /
// TRACE_CTL / TRACE_READ, the per-session rings, scoping and redaction, wait-set events, and the
// events each kernel subsystem emits.
#include "qtest.hpp"

#include <cstdint>
#include <cstdio>
#include <vector>

import quark.std;
import quark.abi;
import quark.core;
import quark.sim;

using namespace qstd;
using namespace quark::abi;
using namespace quark::core;
using namespace quark::sim;

namespace {

constexpr u64 kScratchVa = 0x0002'0000'0000ull;
constexpr u64 kMsgVa2 = 0x0002'0000'1000ull;
constexpr u16 kAllClasses = kTraceClassMask;
constexpr u16 kMarkClass = 1u << 9;

struct SyscallResult {
  Exit exit;
  Completion comp;
};

struct Rec {
  u64 ts{0};
  u32 seq{0};
  u16 event{0};
  u16 cpu{0};
  u64 subject{0};
  u64 a0{0}, a1{0}, a2{0};
};

struct ReadResult {
  Status status{Status::Ok};
  u64 n{0};
  u64 dropped{0};
  u64 next_seq{0};
  std::vector<Rec> recs;
};

// One kernel with a scratch page pair mapped into the root domain.
struct Fx {
  HostKernelBacking backing{};
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  BootHandles h{};  // before `k`: boot_kernel fills it while `k` is being constructed
  Kernel k;
  SlotIdx<DomainTag> root_dom = SlotIdx<DomainTag>::from_raw(0).value();
  u64 self = HandleId::self_handle().raw();

  static Kernel boot_kernel(Fx& f) {
    auto booted = sim_boot(f.hw, f.cfg, f.backing.make_arenas(f.cfg.granule));
    f.h = booted->handles;
    return move(booted->kernel);
  }
  static BootConfig config_with(u32 cpus) {
    BootConfig c{};
    c.cpus = cpus;
    return c;
  }
  explicit Fx(u32 cpus = 1) : cfg(config_with(cpus)), k(boot_kernel(*this)) {
    (void)hw.map(root_dom, Va{kScratchVa}, PhysFrame{PhysAddr{0xF000'0000ull}}, PageProt::ReadWrite,
                 CoherenceClass::Cached);
    (void)hw.map(root_dom, Va{kMsgVa2}, PhysFrame{PhysAddr{0xF000'1000ull}}, PageProt::ReadWrite,
                 CoherenceClass::Cached);
  }

  Optional<SyscallResult> sys(u32 num, Array<u64, 6> args = {0, 0, 0, 0, 0, 0}, CpuId cpu = CpuId::boot()) {
    auto cur = k.current_thread(cpu);
    if (!cur.has_value()) return nullopt;
    const GenId<ThreadTag> caller = *cur;
    Exit ex = sim_entry(k, hw, cpu, EntrySyscall{num, args});
    auto comp = k.last_completion(caller);
    if (!comp.has_value()) return nullopt;
    if (auto inv = k.check_invariants(); !inv.has_value()) {
      std::fprintf(stderr, "  syscall 0x%x: invariant failed: %s\n", num, invariant_error_name(inv.error()));
      return nullopt;
    }
    return SyscallResult{ex, *comp};
  }
  Status st(u32 num, Array<u64, 6> args) {
    auto r = sys(num, args);
    return r.has_value() ? r->comp.status : Status::Invalid;
  }

  u64 object_id(u64 handle) {
    auto r = sys(syscall::kCapInfo, {handle, 0, 0, 0, 0, 0});
    return (r.has_value() && r->comp.status == Status::Ok) ? r->comp.r2 : ~u64{0};
  }

  void mark(u64 a, u64 b = 0) { (void)sys(syscall::kDebugOp, {0u, a, b, 0, 0, 0}); }

  u64 open(u64 dom, u64 scope, u64 mask) {
    auto r = sys(syscall::kTraceOpen, {dom, scope, mask, 0, 0, 0});
    return (r.has_value() && r->comp.status == Status::Ok) ? r->comp.r0 : 0;
  }
  Status ctl(u64 t, TraceOp op, u64 arg = 0) {
    return st(syscall::kTraceCtl, {t, static_cast<u64>(op), arg, 0, 0, 0});
  }

  ReadResult read(u64 t, u64 max) {
    ReadResult out{};
    auto r = sys(syscall::kTraceRead, {t, kScratchVa, max, 0, 0, 0});
    if (!r.has_value()) { out.status = Status::Invalid; return out; }
    out.status = r->comp.status;
    if (r->comp.status != Status::Ok) return out;
    out.n = r->comp.r0; out.dropped = r->comp.r1; out.next_seq = r->comp.r2;
    Array<u8, 64 * kTraceRecordSize> raw{};
    (void)hw.read_user(root_dom, UserPtr::from_raw(kScratchVa).value(), Span<u8>(raw.data(), out.n * kTraceRecordSize));
    for (u64 i = 0; i < out.n; ++i) {
      const Span<u8> b(raw.data() + i * kTraceRecordSize, kTraceRecordSize);
      out.recs.push_back(Rec{read_u64_le(b, 0x00), read_u32_le(b, 0x08),
                             static_cast<u16>(b[0x0C] | (b[0x0D] << 8)), static_cast<u16>(b[0x0E] | (b[0x0F] << 8)),
                             read_u64_le(b, 0x10), read_u64_le(b, 0x18), read_u64_le(b, 0x20), read_u64_le(b, 0x28)});
    }
    return out;
  }

  // A started GLOBAL session over `classes`.
  u64 session(u16 classes) {
    const u64 t = open(self, 1u, classes);
    if (t != 0 && ctl(t, TraceOp::Start) != Status::Ok) return 0;
    return t;
  }
  static std::vector<Rec> only(const ReadResult& r, u16 event) {
    std::vector<Rec> out;
    for (const auto& e : r.recs) if (e.event == event) out.push_back(e);
    return out;
  }

  Optional<u64> make_sched(u8 prio) {
    auto sc = sys(syscall::kSchedCreate, {h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
    if (!sc.has_value() || sc->comp.status != Status::Ok) return nullopt;
    auto cfgr = sys(syscall::kSchedConfigure, {sc->comp.r0, 0u, prio, 0, 0, 0});
    if (!cfgr.has_value() || cfgr->comp.status != Status::Ok) return nullopt;
    return sc->comp.r0;
  }

  // A child domain, optionally with a policy image. Returns its handle.
  u64 make_child(Optional<DomainPolicyWire> pol = nullopt) {
    u64 pp = 0;
    if (pol) {
      (void)hw.write_user(root_dom, UserPtr::from_raw(kMsgVa2).value(), pol->to_bytes());
      pp = kMsgVa2;
    }
    auto dc = sys(syscall::kDomainCreate, {4u, 12u, pp, 0, 0, 0});
    return (dc.has_value() && dc->comp.status == Status::Ok) ? dc->comp.r0 : 0;
  }

  // Starts a high-priority thread in `child`: it becomes the current thread. Returns its object id.
  u64 run_thread_in(u64 child) {
    auto sc = make_sched(70u);
    if (!sc) return 0;
    const u64 pc = cfg.user.base.raw + 0x20000u, sp = cfg.user.base.raw + 0x30000u;
    auto ct = sys(syscall::kThreadCreate, {child, pc, sp, 0x1111u, 0, 0});
    if (!ct.has_value() || ct->comp.status != Status::Ok) return 0;
    const u64 oid = object_id(ct->comp.r0);
    if (st(syscall::kThreadStart, {ct->comp.r0, *sc, 0u, 0, 0, 0}) != Status::Ok) return 0;
    return oid;
  }
};

}  // namespace

// ---------------------------------------------------------------------------
// The basic cycle: open, start, record, read, consume
// ---------------------------------------------------------------------------
QTEST(open_start_read_marks_and_consume) {
  Fx f;
  const u64 t = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(t != 0u);
  // A new session starts stopped: nothing is recorded.
  f.mark(1);
  QEXPECT(f.read(t, 8).n == 0u);
  QREQUIRE(f.ctl(t, TraceOp::Start) == Status::Ok);
  f.mark(0x11, 0x22);
  f.mark(0x33, 0x44);
  auto r = f.read(t, 8);
  QREQUIRE(r.status == Status::Ok && r.n == 2u);
  QEXPECT(r.recs[0].event == trace_event::kMarkMark && r.recs[1].event == trace_event::kMarkMark);
  QEXPECT(r.recs[0].a0 == 0x11u && r.recs[0].a1 == 0x22u && r.recs[0].a2 == 0u);
  QEXPECT(r.recs[1].a0 == 0x33u && r.recs[1].a1 == 0x44u);
  QEXPECT(r.recs[0].seq == 0u && r.recs[1].seq == 1u && r.next_seq == 2u);
  QEXPECT(r.recs[0].subject == f.object_id(f.h.init_thread.raw()));
  QEXPECT(r.recs[0].cpu == 0u && r.dropped == 0u);
  QEXPECT(r.recs[1].ts >= r.recs[0].ts);
  // Reading consumed them.
  QEXPECT(f.read(t, 8).n == 0u);
  // Stop, then nothing more is recorded; RESET discards what is buffered.
  f.mark(5);
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  f.mark(6);
  auto s = f.read(t, 8);
  QEXPECT(s.n == 1u && s.recs[0].a0 == 5u);
  QREQUIRE(f.ctl(t, TraceOp::Start) == Status::Ok);
  f.mark(7);
  QREQUIRE(f.ctl(t, TraceOp::Reset) == Status::Ok);
  QEXPECT(f.read(t, 8).n == 0u);
  // The class mask selects: a session for another class records no marks.
  QREQUIRE(f.ctl(t, TraceOp::SetMask, 1u << 6) == Status::Ok);
  f.mark(8);
  QEXPECT(f.read(t, 8).n == 0u);
  QREQUIRE(f.ctl(t, TraceOp::SetMask, kMarkClass) == Status::Ok);
  f.mark(9);
  QEXPECT(f.read(t, 8).n == 1u);
}

// ---------------------------------------------------------------------------
// A full ring: drop-newest keeps the prefix, overwrite-oldest keeps the suffix
// ---------------------------------------------------------------------------
QTEST(full_ring_drop_newest_and_overwrite_oldest) {
  Fx f;
  const u64 ring = 64;  // HostKernelCapacities::trace_ring_records
  const u64 t = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(t != 0u);
  QREQUIRE(f.ctl(t, TraceOp::Start) == Status::Ok);
  for (u64 i = 0; i < ring + 6; ++i) f.mark(i);
  auto a = f.read(t, 64);
  QREQUIRE(a.status == Status::Ok && a.n == 64u);
  QEXPECT(a.dropped == 6u);
  QEXPECT(a.recs[0].a0 == 0u && a.recs[63].a0 == 63u);  // the lossless prefix
  QEXPECT(a.recs[63].seq == 63u && a.next_seq == ring + 6);
  // The dropped count was reset by the read.
  QEXPECT(f.read(t, 64).dropped == 0u);

  QREQUIRE(f.ctl(t, TraceOp::SetMode, 1u) == Status::Ok);
  for (u64 i = 0; i < ring + 6; ++i) f.mark(1000 + i);
  auto b = f.read(t, 64);
  QREQUIRE(b.status == Status::Ok && b.n == 64u);
  QEXPECT(b.dropped == 6u);
  QEXPECT(b.recs[0].a0 == 1006u && b.recs[63].a0 == 1000u + ring + 5);  // the flight recorder
  QEXPECT(b.recs[0].seq + 63u == b.recs[63].seq);
  // A read of fewer records leaves the rest.
  f.mark(1);
  f.mark(2);
  f.mark(3);
  QEXPECT(f.read(t, 2).n == 2u);
  QEXPECT(f.read(t, 8).n == 1u);
}

// ---------------------------------------------------------------------------
// Authority, capacity and lifetime
// ---------------------------------------------------------------------------
QTEST(open_authority_busy_and_last_handle_frees_the_slot) {
  Fx f;
  const u64 child = f.make_child();
  QREQUIRE(child != 0u);
  // A SUBTREE session needs Debug on the domain handle.
  QEXPECT(f.open(child, 0u, kAllClasses) != 0u);
  // GLOBAL needs Debug on the root domain object: a child handle is refused, the root's is not.
  QEXPECT(f.st(syscall::kTraceOpen, {child, 1u, kAllClasses, 0, 0, 0}) == Status::NoRights);
  const u64 g = f.open(f.self, 1u, kAllClasses);
  QEXPECT(g != 0u);
  // Bad scope, mask bits outside the ten classes, and a non-domain handle fail.
  QEXPECT(f.st(syscall::kTraceOpen, {f.self, 2u, 1u, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceOpen, {f.self, 0u, 0x400u, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceOpen, {f.h.root_region.raw(), 0u, 1u, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceOpen, {f.self, 0u, 1u, 1u, 0, 0}) != Status::Ok);  // a3 must be zero

  // Every slot in use is BUSY (four slots: the child's, the global one, two more).
  const u64 s3 = f.open(f.self, 0u, 1u);
  const u64 s4 = f.open(f.self, 0u, 1u);
  QEXPECT(s3 != 0u && s4 != 0u);
  QEXPECT(f.st(syscall::kTraceOpen, {f.self, 0u, 1u, 0, 0, 0}) == Status::Busy);

  // Closing the only handle frees the slot.
  CloseItem item{};
  item.h = s4;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), item.to_bytes()).has_value());
  QREQUIRE(f.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  QEXPECT(f.read(s4, 1).status != Status::Ok);  // the handle is gone
  const u64 s5 = f.open(f.self, 0u, 1u);
  QEXPECT(s5 != 0u);  // the slot was reused
}

QTEST(session_survives_until_its_last_handle_closes) {
  Fx f;
  const u64 t = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(t != 0u);
  QREQUIRE(f.ctl(t, TraceOp::Start) == Status::Ok);
  // Copy the handle (CAP_COPY item: mask in bits, source handle at 0x08).
  Array<u8, CopyItem::kSize> ci{};
  Span<u8> sp(ci);
  write_u16_le(sp, 0x04, TraceRights::all().bits);
  write_u64_le(sp, 0x08, t);
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), sp).has_value());
  QREQUIRE(f.sys(syscall::kCapCopy, {f.self, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  Array<u8, CopyItem::kSize> back{};
  QREQUIRE(f.hw.read_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), Span<u8>(back)).has_value());
  const u64 copy = read_u64_le(Span<u8>(back), 0x10);
  QREQUIRE(copy != 0u);
  CloseItem item{};
  item.h = t;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), item.to_bytes()).has_value());
  QREQUIRE(f.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  f.mark(42);
  auto r = f.read(copy, 4);  // still recording, through the copy
  QEXPECT(r.status == Status::Ok && r.n == 1u && r.recs[0].a0 == 42u);
  item.h = copy;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), item.to_bytes()).has_value());
  QREQUIRE(f.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  // Gone: nothing is observing, and a fresh session sees only new events.
  const u64 t2 = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(t2 != 0u && f.ctl(t2, TraceOp::Start) == Status::Ok);
  QEXPECT(f.read(t2, 4).n == 0u);
}

// ---------------------------------------------------------------------------
// Rights
// ---------------------------------------------------------------------------
QTEST(trace_rights_gate_ctl_and_read) {
  Fx f;
  const u64 t = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(t != 0u);
  auto attenuate = [&](u16 mask) -> u64 {
    Array<u8, CopyItem::kSize> ci{};
    Span<u8> sp(ci);
    write_u16_le(sp, 0x04, mask);
    write_u64_le(sp, 0x08, t);
    (void)f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), sp);
    auto r = f.sys(syscall::kCapCopy, {f.self, kScratchVa, 1u, 0, 0, 0});
    if (!r.has_value() || r->comp.r0 != 1u) return 0;
    Array<u8, CopyItem::kSize> back{};
    (void)f.hw.read_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), Span<u8>(back));
    return read_u64_le(Span<u8>(back), 0x10);
  };
  const u64 read_only = attenuate(TraceRights(TraceRight::Read).bits | TraceRights(TraceRight::Copy).bits);
  const u64 ctl_only = attenuate(TraceRights(TraceRight::Control).bits | TraceRights(TraceRight::Copy).bits);
  QREQUIRE(read_only != 0u && ctl_only != 0u);
  QEXPECT(f.ctl(read_only, TraceOp::Start) == Status::NoRights);
  QEXPECT(f.read(ctl_only, 1).status == Status::NoRights);
  QEXPECT(f.ctl(ctl_only, TraceOp::Start) == Status::Ok);
  f.mark(1);
  QEXPECT(f.read(read_only, 1).n == 1u);
  // Rights outside the kind's four bits cannot be kept.
  QEXPECT(f.read(f.h.root_region.raw(), 1).status != Status::Ok);
}

// ---------------------------------------------------------------------------
// Decoder limits
// ---------------------------------------------------------------------------
QTEST(trace_calls_validate_their_arguments) {
  Fx f;
  const u64 t = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(t != 0u);
  // TRACE_READ: max_records 1..=64, an 8-byte-aligned buffer, a3.. zero.
  QEXPECT(f.st(syscall::kTraceRead, {t, kScratchVa, 0u, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceRead, {t, kScratchVa, 65u, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceRead, {t, kScratchVa + 4u, 1u, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceRead, {t, 0u, 1u, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceRead, {t, kScratchVa, 1u, 1u, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceRead, {t, kScratchVa, 1u, 0, 0, 0}) == Status::Ok);
  // TRACE_CTL: op 0..=5; watermark 1..=ring; mode 0 or 1; mask within the ten classes.
  QEXPECT(f.st(syscall::kTraceCtl, {t, 6u, 0, 0, 0, 0}) != Status::Ok);
  QEXPECT(f.ctl(t, TraceOp::SetWatermark, 0) != Status::Ok);
  QEXPECT(f.ctl(t, TraceOp::SetWatermark, 65) != Status::Ok);
  QEXPECT(f.ctl(t, TraceOp::SetWatermark, 64) == Status::Ok);
  QEXPECT(f.ctl(t, TraceOp::SetMode, 2) != Status::Ok);
  QEXPECT(f.ctl(t, TraceOp::SetMask, 0x400) != Status::Ok);
  QEXPECT(f.ctl(t, TraceOp::Start, 1) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceCtl, {t, 0u, 0u, 1u, 0, 0}) != Status::Ok);
  QEXPECT(f.st(syscall::kTraceCtl, {f.self, 0u, 0u, 0, 0, 0}) == Status::KindMismatch);
}

// ---------------------------------------------------------------------------
// Scope: SUBTREE sees its subtree only, GLOBAL sees everything
// ---------------------------------------------------------------------------
QTEST(subtree_scope_and_inheritance) {
  Fx f;
  const u64 child = f.make_child();
  QREQUIRE(child != 0u);
  const u64 sibling = f.make_child();
  QREQUIRE(sibling != 0u);
  const u64 on_child = f.open(child, 0u, kMarkClass);
  const u64 on_sibling = f.open(sibling, 0u, kMarkClass);
  const u64 on_root = f.open(f.self, 0u, kMarkClass);
  const u64 global = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(on_child && on_sibling && on_root && global);
  // The root's own marks reach the root-scoped and the global sessions only.
  for (u64 t : {on_child, on_sibling, on_root, global}) QREQUIRE(f.ctl(t, TraceOp::Start) == Status::Ok);
  f.mark(1);
  QEXPECT(f.read(on_child, 8).n == 0u);
  QEXPECT(f.read(on_sibling, 8).n == 0u);
  QEXPECT(f.read(on_root, 8).n == 1u);
  QEXPECT(f.read(global, 8).n == 1u);

  // A domain created under a scoped domain is covered from birth; run a thread in the child.
  const u64 oid = f.run_thread_in(child);
  QREQUIRE(oid != 0u);
  QREQUIRE(f.k.current_thread(CpuId::boot()) != Optional<GenId<ThreadTag>>{f.h.root_thread});
  f.mark(7);  // issued by the child's thread
  (void)f.sys(syscall::kThreadExit, {0u, 0, 0, 0, 0, 0});  // the child exits; root runs again
  QREQUIRE(f.k.current_thread(CpuId::boot()) == f.h.root_thread);
  auto c = f.read(on_child, 8);
  QREQUIRE(c.n == 1u);
  QEXPECT(c.recs[0].a0 == 7u && c.recs[0].subject == oid);
  QEXPECT(f.read(on_sibling, 8).n == 0u);
  QEXPECT(f.read(on_root, 8).n == 1u);  // the root-scoped session covers its child
  QEXPECT(f.read(global, 8).n == 1u);
}

// ---------------------------------------------------------------------------
// Redaction: a SUBTREE session sees no arguments from a domain that is not debuggable
// ---------------------------------------------------------------------------
QTEST(subtree_sessions_redact_arguments_of_non_debuggable_domains) {
  Fx f;
  DomainPolicyWire pol{};
  pol.debug = static_cast<u8>(PolicyRule::Deny);
  const u64 child = f.make_child(pol);
  QREQUIRE(child != 0u);
  const u64 sub = f.open(f.self, 0u, kMarkClass);
  const u64 global = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(sub && global);
  QREQUIRE(f.ctl(sub, TraceOp::Start) == Status::Ok && f.ctl(global, TraceOp::Start) == Status::Ok);
  const u64 oid = f.run_thread_in(child);
  QREQUIRE(oid != 0u);
  f.mark(0xAAAA, 0xBBBB);
  (void)f.sys(syscall::kThreadExit, {0u, 0, 0, 0, 0, 0});
  auto s = f.read(sub, 8);
  QREQUIRE(s.n == 1u);
  QEXPECT(s.recs[0].subject == oid && s.recs[0].event == trace_event::kMarkMark);
  QEXPECT(s.recs[0].a0 == 0u && s.recs[0].a1 == 0u && s.recs[0].a2 == 0u);  // redacted
  QEXPECT(s.recs[0].seq == 0u && s.recs[0].ts != 0u);                        // the rest is kept
  auto g = f.read(global, 8);
  QREQUIRE(g.n == 1u);
  QEXPECT(g.recs[0].a0 == 0xAAAAu && g.recs[0].a1 == 0xBBBBu);  // GLOBAL is never redacted
}

// ---------------------------------------------------------------------------
// Wait sets: READABLE at the watermark, TRACE_OVERFLOW on the first drop
// ---------------------------------------------------------------------------
QTEST(waitset_gets_readable_at_the_watermark_and_overflow_on_first_drop) {
  Fx f;
  const u64 t = f.open(f.self, 1u, kMarkClass);
  QREQUIRE(t != 0u);
  QREQUIRE(f.ctl(t, TraceOp::SetWatermark, 3) == Status::Ok);
  auto ws = f.sys(syscall::kWaitSetCreate);
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  WatchItem wi{};
  wi.source = t;
  wi.key = 0x7777;
  wi.mask = wire_event::kReadable | wire_event::kTraceOverflow;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), wi.to_bytes()).has_value());
  auto w = f.sys(syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0});
  QREQUIRE(w.has_value() && w->comp.status == Status::Ok && w->comp.r0 == 1u);
  QREQUIRE(f.ctl(t, TraceOp::Start) == Status::Ok);

  auto poll = [&]() { return f.sys(syscall::kWaitSetWait, {ws->comp.r0, kMsgVa2, 4u, 0u, 0, 0}); };
  auto event_bits = [&]() -> u64 {
    Array<u8, EventRecord::kSize> raw{};
    (void)f.hw.read_user(f.root_dom, UserPtr::from_raw(kMsgVa2).value(), raw);
    const auto e = EventRecord::from_bytes(raw);
    return e.source_kind == static_cast<u16>(Kind::Trace) && e.key == 0x7777 ? e.bits : ~u64{0};
  };
  f.mark(1);
  f.mark(2);
  auto none = poll();
  QEXPECT(none.has_value() && none->comp.status != Status::Ok);  // below the watermark: nothing yet
  f.mark(3);
  auto rd = poll();
  QREQUIRE(rd.has_value() && rd->comp.status == Status::Ok && rd->comp.r0 == 1u);
  QEXPECT(event_bits() == wire_event::kReadable);
  // No second READABLE until the buffer drains below the watermark.
  f.mark(4);
  auto again = poll();
  QEXPECT(again.has_value() && again->comp.status != Status::Ok);
  QEXPECT(f.read(t, 64).n == 4u);
  f.mark(5);
  f.mark(6);
  f.mark(7);
  auto rd2 = poll();
  QEXPECT(rd2.has_value() && rd2->comp.status == Status::Ok && event_bits() == wire_event::kReadable);
  (void)f.read(t, 64);
  // Fill the ring: the first drop raises TRACE_OVERFLOW, once.
  for (u64 i = 0; i < 64 + 3; ++i) f.mark(i);
  auto ov = poll();
  QREQUIRE(ov.has_value() && ov->comp.status == Status::Ok);
  const u64 bits = event_bits();
  QEXPECT((bits & wire_event::kTraceOverflow) != 0u);
  auto ov2 = poll();
  QEXPECT(ov2.has_value() && ov2->comp.status != Status::Ok);
  // A session outlives the domains it observes; only closing the session itself reports
  // source-dead (see the next test).
  (void)f.read(t, 64);
}

// ---------------------------------------------------------------------------
// QUARK_TRACE_SESSIONS=0: tracing is compiled out
// ---------------------------------------------------------------------------
QTEST(a_build_without_trace_sessions_reports_unsupported) {
  HostKernelCapacities caps{};
  caps.traces = 0;
  caps.trace_ring_records = 0;
  HostKernelBacking backing{caps};
  SimHw hw{Granule::K4};
  BootConfig cfg{};
  auto booted = sim_boot(hw, cfg, backing.make_arenas(cfg.granule));
  QREQUIRE(booted.has_value());
  Kernel k = move(booted->kernel);
  Exit ex = sim_entry(k, hw, CpuId::boot(),
                      EntrySyscall{syscall::kTraceOpen, {HandleId::self_handle().raw(), 1u, 1u, 0, 0, 0}});
  (void)ex;
  auto comp = k.last_completion(*k.current_thread(CpuId::boot()));
  QREQUIRE(comp.has_value());
  QEXPECT(comp->status == Status::Unsupported);
  QEXPECT(k.check_invariants().has_value());
}

// ---------------------------------------------------------------------------
// Producers: one test per area
// ---------------------------------------------------------------------------
QTEST(syscall_events_carry_number_arguments_and_result) {
  Fx f;
  const u64 t = f.session(1u << 0);
  QREQUIRE(t != 0u);
  (void)f.sys(syscall::kTimeNow);
  (void)f.sys(syscall::kDebugOp, {0u, 0x5150u, 0x77u, 0, 0, 0});
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 64);
  auto enter = Fx::only(r, trace_event::kSyscallEnter);
  auto exit_ = Fx::only(r, trace_event::kSyscallExit);
  bool saw_mark_enter = false, saw_mark_exit = false, saw_time_exit = false;
  for (const auto& e : enter) {
    if (e.a0 == syscall::kDebugOp) saw_mark_enter = e.a1 == 0u && e.a2 == 0x5150u;
  }
  for (const auto& e : exit_) {
    if (e.a0 == syscall::kDebugOp) saw_mark_exit = e.a1 == static_cast<u64>(Status::Ok);
    if (e.a0 == syscall::kTimeNow) saw_time_exit = e.a1 == static_cast<u64>(Status::Ok) && e.a2 != 0u;
  }
  QEXPECT(saw_mark_enter && saw_mark_exit && saw_time_exit);
  QEXPECT(!enter.empty() && enter[0].subject == f.object_id(f.h.init_thread.raw()));
}

QTEST(sched_switch_names_the_threads_and_wake_follows_ipc) {
  Fx f;
  const u64 t = f.session((1u << 1) | (1u << 3));
  QREQUIRE(t != 0u);
  auto ep = f.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const u64 ep_h = ep->comp.r0;
  const u64 root_oid = f.object_id(f.h.init_thread.raw());
  // A prio-60 server in the root domain preempts root, then blocks in RECV.
  auto sc = f.make_sched(60u);
  QREQUIRE(sc.has_value());
  const u64 pc = f.cfg.user.base.raw + 0x20000u, sp = f.cfg.user.base.raw + 0x30000u;
  auto th = f.sys(syscall::kThreadCreate, {f.self, pc, sp, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  const u64 srv_oid = f.object_id(th->comp.r0);
  QREQUIRE(f.st(syscall::kThreadStart, {th->comp.r0, *sc, 0u, 0, 0, 0}) == Status::Ok);
  (void)f.sys(syscall::kIpcRecv, {ep_h, kMsgVa2, ~u64{0}, 0, 0, 0});  // blocks: root runs again
  // Root calls; the server wakes, receives, and replies with REPLY_RECV (poll).
  MsgBlock req{};
  req.data_len = 4u;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), req.to_bytes()).has_value());
  (void)sim_entry(f.k, f.hw, CpuId::boot(), EntrySyscall{syscall::kIpcCall, {ep_h, kScratchVa, ~u64{0}, 0, 0, 0}});
  QREQUIRE(f.k.current_thread(CpuId::boot()).has_value());
  const auto srv_comp = f.k.last_completion(*f.k.current_thread(CpuId::boot()));
  QREQUIRE(srv_comp.has_value() && srv_comp->status == Status::Ok);
  MsgBlock rep{};
  rep.data_len = 4u;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kMsgVa2).value(), rep.to_bytes()).has_value());
  (void)sim_entry(f.k, f.hw, CpuId::boot(), EntrySyscall{syscall::kIpcReplyRecv, {srv_comp->r0, ep_h, kMsgVa2, 0u, 0, 0}});
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 64);
  QREQUIRE(r.status == Status::Ok);

  auto sw = Fx::only(r, trace_event::kSchedSwitch);
  bool to_srv = false, back_to_root = false;
  for (const auto& e : sw) {
    if (e.a0 == root_oid && e.a1 == srv_oid) to_srv = true;
    if (e.a0 == srv_oid && e.a1 == root_oid) back_to_root = true;
  }
  QEXPECT(to_srv && back_to_root);
  auto call = Fx::only(r, trace_event::kIpcCall);
  QREQUIRE(call.size() == 1u);
  QEXPECT(call[0].subject == root_oid && call[0].a2 == 4u);
  auto recv = Fx::only(r, trace_event::kIpcRecv);
  QREQUIRE(!recv.empty());
  QEXPECT(recv.back().subject == srv_oid && recv.back().a1 == root_oid && recv.back().a0 == call[0].a0);
  auto reply = Fx::only(r, trace_event::kIpcReply);
  QREQUIRE(reply.size() == 1u);
  QEXPECT(reply[0].subject == srv_oid && reply[0].a0 == static_cast<u64>(Status::Ok));
  bool woke_root = false;
  for (const auto& e : Fx::only(r, trace_event::kSchedWake)) woke_root |= e.a0 == root_oid;
  QEXPECT(woke_root);
  // Seq numbers are strictly increasing across classes.
  for (usize i = 1; i < r.recs.size(); ++i) QEXPECT(r.recs[i].seq == r.recs[i - 1].seq + 1u);
}

QTEST(fault_and_domain_events_follow_an_unhandled_fault) {
  Fx f;
  const u64 t = f.session((1u << 2) | (1u << 5));
  QREQUIRE(t != 0u);
  const u64 child = f.make_child();
  QREQUIRE(child != 0u);
  const u64 child_oid = f.object_id(child);
  const u64 oid = f.run_thread_in(child);
  QREQUIRE(oid != 0u);
  const u64 pc = f.cfg.user.base.raw + 0x20000u;
  (void)sim_entry(f.k, f.hw, CpuId::boot(), EntryFault{FaultInfo{FaultClass::MemoryAccess, 1u, 0xDEAD'BEEFull, pc, 0x14u}});
  QREQUIRE(f.k.check_invariants().has_value());
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 64);
  auto raise = Fx::only(r, trace_event::kFaultRaise);
  QREQUIRE(raise.size() == 1u);
  QEXPECT(raise[0].subject == oid && raise[0].a0 == static_cast<u64>(FaultClass::MemoryAccess));
  QEXPECT(raise[0].a1 == 0xDEAD'BEEFull && raise[0].a2 == pc);
  auto create = Fx::only(r, trace_event::kDomainCreate);
  QREQUIRE(create.size() == 1u);
  QEXPECT(create[0].a0 == child_oid && create[0].subject == child_oid);
  auto kill = Fx::only(r, trace_event::kDomainKill);
  QREQUIRE(kill.size() == 1u);
  QEXPECT(kill[0].a0 == child_oid);
  QEXPECT(kill[0].seq > raise[0].seq);
}

QTEST(domain_kill_syscall_records_kill_then_dead) {
  Fx f;
  const u64 child = f.make_child();
  QREQUIRE(child != 0u);
  const u64 child_oid = f.object_id(child);
  const u64 t = f.session(1u << 5);
  QREQUIRE(t != 0u);
  QREQUIRE(f.st(syscall::kDomainKill, {child, 0, 0, 0, 0, 0}) == Status::Ok);
  for (int i = 0; i < 64; ++i) (void)f.sys(syscall::kTimeNow);  // teardown advances a step per entry
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 16);
  auto kill = Fx::only(r, trace_event::kDomainKill);
  auto dead = Fx::only(r, trace_event::kDomainDead);
  QREQUIRE(kill.size() == 1u && dead.size() == 1u);
  QEXPECT(kill[0].a0 == child_oid && dead[0].a0 == child_oid && kill[0].seq < dead[0].seq);
  // docs/05 §12.1: KILLED, and the detail names the domain whose handle issued the kill (the root).
  QEXPECT(kill[0].a1 == 2u && dead[0].a1 == 2u && kill[0].a2 == 0u);
  QEXPECT(dead[0].a2 == f.object_id(f.h.self_domain.raw()));
}

QTEST(memory_and_irq_events) {
  Fx f;
  const u64 t = f.session((1u << 6) | (1u << 4));
  QREQUIRE(t != 0u);
  auto mem = f.sys(syscall::kMemCreate, {1u, static_cast<u64>(PageProt::ReadWrite),
                                         static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  Array<u8, MapItem::kSize> mi{};
  mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(Span<u8>(mi), 0x08, mem->comp.r0);
  write_u32_le(Span<u8>(mi), 0x14, 1u);
  write_u64_le(Span<u8>(mi), 0x18, 0xFFFF'FFFF'FFFF'FFFFull);
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), mi).has_value());
  QREQUIRE(f.sys(syscall::kRegionMap, {f.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QREQUIRE(f.hw.read_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), Span<u8>(mi)).has_value());
  const u64 va = read_u64_le(Span<u8>(mi), 0x20);
  // DEBUG_POKE records MEMORY.POKE against the target domain: here the root pokes itself.
  const u64 self = HandleId::self_handle().raw();
  const Array<u8, 4> patch{1, 2, 3, 4};
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa + 0x100u).value(), patch).has_value());
  auto poke = f.sys(syscall::kDebugPoke, {self, va + 8u, kScratchVa + 0x100u, 4u, 0, 0});
  QREQUIRE(poke.has_value() && poke->comp.status == Status::Ok && poke->comp.r0 == 4u);
  Array<u8, RangeItem::kSize> ui{};
  write_u64_le(Span<u8>(ui), 0x08, va);
  write_u32_le(Span<u8>(ui), 0x10, 1u);
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), ui).has_value());
  QREQUIRE(f.sys(syscall::kRegionUnmap, {f.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  (void)sim_entry(f.k, f.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 64);
  auto map = Fx::only(r, trace_event::kMemoryMap);
  auto unmap = Fx::only(r, trace_event::kMemoryUnmap);
  QREQUIRE(map.size() == 1u && unmap.size() == 1u);
  QEXPECT(map[0].a0 == va && map[0].a1 == 1u && map[0].a2 == static_cast<u64>(PageProt::ReadWrite));
  QEXPECT(unmap[0].a0 == va && unmap[0].a1 == 1u);
  auto pk = Fx::only(r, trace_event::kMemoryPoke);
  QREQUIRE(pk.size() == 1u);
  QEXPECT(pk[0].a0 == va + 8u && pk[0].a1 == 4u && pk[0].subject == f.object_id(self));
  QEXPECT(pk[0].seq > map[0].seq && pk[0].seq < unmap[0].seq);
  QEXPECT(Fx::only(r, trace_event::kIrqTimer).size() == 1u);
}

QTEST(alloc_fail_reports_the_arena_that_ran_out) {
  Fx f;
  const u64 t = f.session(1u << 8);
  QREQUIRE(t != 0u);
  bool failed = false;
  for (int i = 0; i < 4096 && !failed; ++i) {
    auto r = f.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
    failed = !r.has_value() || r->comp.status != Status::Ok;
  }
  QREQUIRE(failed);
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 8);
  auto fails = Fx::only(r, trace_event::kAllocFail);
  // The root's quota is unlimited, so the failure is an arena that ran out: the record names it.
  QREQUIRE(!fails.empty());
  QEXPECT(fails[0].a1 == f.object_id(f.self));
  QEXPECT(fails[0].a0 == 9u || fails[0].a0 == 7u || fails[0].a0 == 8u);  // endpoints, or the cap table behind a handle
  QEXPECT(fails[0].subject == f.object_id(f.h.init_thread.raw()));
}

// ---------------------------------------------------------------------------
// A watched session that is closed
// ---------------------------------------------------------------------------
QTEST(closing_a_watched_session_reports_source_dead_and_a_reused_slot_stays_silent) {
  Fx f;
  const u64 t = f.session(kMarkClass);
  QREQUIRE(t != 0u);
  auto ws = f.sys(syscall::kWaitSetCreate);
  QREQUIRE(ws.has_value() && ws->comp.status == Status::Ok);
  WatchItem wi{};
  wi.source = t;
  wi.key = 0x4242;
  wi.mask = wire_event::kReadable | wire_event::kTraceOverflow;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), wi.to_bytes()).has_value());
  QREQUIRE(f.sys(syscall::kWaitSetWatch, {ws->comp.r0, kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  CloseItem item{};
  item.h = t;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), item.to_bytes()).has_value());
  QREQUIRE(f.sys(syscall::kCapClose, {kScratchVa, 1u, 0, 0, 0, 0})->comp.r0 == 1u);
  // The registration reports the source gone, once.
  auto w = f.sys(syscall::kWaitSetWait, {ws->comp.r0, kMsgVa2, 4u, 0u, 0, 0});
  QREQUIRE(w.has_value() && w->comp.status == Status::Ok && w->comp.r0 == 1u);
  Array<u8, EventRecord::kSize> raw{};
  QREQUIRE(f.hw.read_user(f.root_dom, UserPtr::from_raw(kMsgVa2).value(), raw).has_value());
  const auto ev = EventRecord::from_bytes(raw);
  QEXPECT(ev.key == 0x4242u && (ev.flags & 0x0001u) != 0u);  // kEventFlagSourceDead
  // The slot is reused by a new session; its records never reach the old registration.
  const u64 t2 = f.session(kMarkClass);
  QREQUIRE(t2 != 0u);
  f.mark(1);
  f.mark(2);
  auto again = f.sys(syscall::kWaitSetWait, {ws->comp.r0, kMsgVa2, 4u, 0u, 0, 0});
  QEXPECT(again.has_value() && again->comp.status != Status::Ok);
  QEXPECT(f.read(t2, 8).n == 2u);
}

// ---------------------------------------------------------------------------
// Fault resolution, escalation and copy-on-write
// ---------------------------------------------------------------------------
QTEST(a_domain_level_handler_sees_escalate_then_resolve_codes) {
  Fx f;
  const u64 t = f.session(1u << 2);
  QREQUIRE(t != 0u);
  const u64 child = f.make_child();
  auto ep = f.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(child != 0u && ep.has_value() && ep->comp.status == Status::Ok);
  QREQUIRE(f.st(syscall::kFaultBind, {child, ep->comp.r0, 0, 0, 0, 0}) == Status::Ok);
  const u64 oid = f.run_thread_in(child);
  QREQUIRE(oid != 0u);
  const u64 pc = f.cfg.user.base.raw + 0x20000u;
  // Fault 1: resumed (wire disposition 0). Fault 2: terminated (wire disposition 3).
  for (const u64 disposition : {0u, 3u}) {
    (void)sim_entry(f.k, f.hw, CpuId::boot(),
                    EntryFault{FaultInfo{FaultClass::MemoryAccess, 1u, 0x1000'0000ull, pc, 0}});
    QREQUIRE(f.k.current_thread(CpuId::boot()) == f.h.root_thread);
    auto rx = f.sys(syscall::kIpcRecv, {ep->comp.r0, kMsgVa2, 0u, 0, 0, 0});
    QREQUIRE(rx.has_value());
    const auto tok = f.k.last_completion(f.h.root_thread);
    QREQUIRE(tok.has_value() && tok->status == Status::Ok);
    QREQUIRE(f.st(syscall::kFaultResolve, {tok->r0, disposition, 0, 0, 0, 0}) == Status::Ok);
    if (disposition == 0u) {
      QREQUIRE(f.k.current_thread(CpuId::boot()) != f.h.root_thread);  // the child runs again
    }
  }
  QREQUIRE(f.k.current_thread(CpuId::boot()) == f.h.root_thread);  // terminated: root runs
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 64);
  auto esc = Fx::only(r, trace_event::kFaultEscalate);
  auto res = Fx::only(r, trace_event::kFaultResolve);
  QREQUIRE(esc.size() == 2u && res.size() == 2u);
  QEXPECT(esc[0].subject == oid && esc[0].a0 == 0u && esc[0].a1 == 1u && esc[0].a2 == 0u);
  QEXPECT(res[0].a0 == 0u && res[1].a0 == 3u);  // resume, terminate
  QEXPECT(Fx::only(r, trace_event::kFaultRaise).size() == 2u);
}

QTEST(a_write_to_a_cow_page_records_resolve_and_cow_break) {
  Fx f;
  const u64 t = f.session((1u << 2) | (1u << 6));
  QREQUIRE(t != 0u);
  auto mem = f.sys(syscall::kMemCreate, {1u, static_cast<u64>(PageProt::ReadWrite),
                                         static_cast<u64>(CoherenceClass::Cached), 0, 0, 0});
  QREQUIRE(mem.has_value() && mem->comp.status == Status::Ok);
  Array<u8, MapItem::kSize> mi{};
  mi[0x04] = static_cast<u8>(PageProt::ReadWrite);
  write_u64_le(Span<u8>(mi), 0x08, mem->comp.r0);
  write_u32_le(Span<u8>(mi), 0x14, 1u);
  write_u64_le(Span<u8>(mi), 0x18, 0xFFFF'FFFF'FFFF'FFFFull);
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), mi).has_value());
  QREQUIRE(f.sys(syscall::kRegionMap, {f.h.root_region.raw(), kScratchVa, 1u, 0, 0, 0})->comp.r0 == 1u);
  QREQUIRE(f.hw.read_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), Span<u8>(mi)).has_value());
  const u64 va = read_u64_le(Span<u8>(mi), 0x20);
  QREQUIRE(f.sys(syscall::kMemCloneCow, {mem->comp.r0, 0xFFu, 0, 0, 0, 0})->comp.status == Status::Ok);
  const u64 pc = f.cfg.user.base.raw + 0x20004u;
  (void)sim_entry(f.k, f.hw, CpuId::boot(),
                  EntryFault{FaultInfo{FaultClass::MemoryAccess, 2u, va + 8u, pc, 0}});
  QREQUIRE(f.k.current_thread(CpuId::boot()) == f.h.root_thread);  // absorbed
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 64);
  auto res = Fx::only(r, trace_event::kFaultResolve);
  auto cow = Fx::only(r, trace_event::kMemoryCowBreak);
  QREQUIRE(res.size() == 1u && cow.size() == 1u);
  QEXPECT(res[0].a0 == 4u);  // broken in place by the kernel
  QEXPECT(cow[0].a0 == va);  // the page, not the faulting address
  QEXPECT(cow[0].seq < res[0].seq);
  QEXPECT(Fx::only(r, trace_event::kFaultRaise)[0].a1 == va + 8u);
}

QTEST(a_call_that_times_out_while_the_server_holds_it_is_abandoned) {
  Fx f;
  const u64 t = f.session(1u << 3);
  QREQUIRE(t != 0u);
  auto ep = f.sys(syscall::kEndpointCreate, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(ep.has_value() && ep->comp.status == Status::Ok);
  const u64 root_oid = f.object_id(f.h.init_thread.raw());
  auto sc = f.make_sched(60u);
  QREQUIRE(sc.has_value());
  const u64 pc = f.cfg.user.base.raw + 0x20000u, sp = f.cfg.user.base.raw + 0x30000u;
  auto th = f.sys(syscall::kThreadCreate, {f.self, pc, sp, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  QREQUIRE(f.st(syscall::kThreadStart, {th->comp.r0, *sc, 0u, 0, 0, 0}) == Status::Ok);
  (void)f.sys(syscall::kIpcRecv, {ep->comp.r0, kMsgVa2, ~u64{0}, 0, 0, 0});  // server blocks; root runs
  MsgBlock req{};
  req.data_len = 1u;
  QREQUIRE(f.hw.write_user(f.root_dom, UserPtr::from_raw(kScratchVa).value(), req.to_bytes()).has_value());
  const u64 deadline = f.hw.now_ns + 50'000u;
  (void)sim_entry(f.k, f.hw, CpuId::boot(),
                  EntrySyscall{syscall::kIpcCall, {ep->comp.r0, kScratchVa, deadline, 0, 0, 0}});
  QREQUIRE(f.k.current_thread(CpuId::boot()) != f.h.root_thread);  // the server received it
  f.hw.now_ns = deadline;
  (void)sim_entry(f.k, f.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(f.k.check_invariants().has_value());
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 16);
  auto ab = Fx::only(r, trace_event::kIpcAbandon);
  QREQUIRE(ab.size() == 1u);
  QEXPECT(ab[0].subject == root_oid);  // the caller
  QEXPECT(ab[0].a0 == Fx::only(r, trace_event::kIpcCall)[0].a0);  // on the endpoint it called
}

QTEST(starting_a_thread_while_another_cpu_idles_records_the_ipi) {
  Fx f(2);
  const u64 t = f.session(1u << 4);
  QREQUIRE(t != 0u);
  auto sc = f.make_sched(60u);
  QREQUIRE(sc.has_value());
  const u64 pc = f.cfg.user.base.raw + 0x20000u, sp = f.cfg.user.base.raw + 0x30000u;
  auto th = f.sys(syscall::kThreadCreate, {f.self, pc, sp, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  QREQUIRE(f.st(syscall::kThreadStart, {th->comp.r0, *sc, 0u, 0, 0, 0}) == Status::Ok);
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 16);
  auto ipi = Fx::only(r, trace_event::kIrqIpi);
  QREQUIRE(!ipi.empty());
  QEXPECT(ipi[0].a0 == 1u);        // the other CPU was kicked
  QEXPECT(ipi[0].cpu == 0u);       // by the CPU that was in the kernel
  QEXPECT(ipi[0].subject == 0u);   // a kernel-only event: only GLOBAL sessions see it
}

QTEST(a_spent_budget_records_a_throttle_naming_thread_and_sched) {
  Fx f;
  const u64 t = f.session(1u << 1);
  QREQUIRE(t != 0u);
  const u64 t0 = f.hw.now_ns;
  auto sc = f.sys(syscall::kSchedCreate, {f.h.root_sched.raw(), 300u, 1000u, 0u, 0, 0});
  QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  QREQUIRE(f.st(syscall::kSchedConfigure, {sc->comp.r0, 0u, 50u, 0, 0, 0}) == Status::Ok);
  const u64 pc = f.cfg.user.base.raw + 0x20000u, sp = f.cfg.user.base.raw + 0x30000u;
  auto th = f.sys(syscall::kThreadCreate, {f.self, pc, sp, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  const u64 worker = f.object_id(th->comp.r0);
  QREQUIRE(f.st(syscall::kThreadStart, {th->comp.r0, sc->comp.r0, 0u, 0, 0, 0}) == Status::Ok);
  f.hw.now_ns = t0 + 300u;  // the worker has run its whole budget
  (void)sim_entry(f.k, f.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(f.k.check_invariants().has_value());
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 32);
  auto thr = Fx::only(r, trace_event::kSchedThrottle);
  QREQUIRE(thr.size() == 1u);
  QEXPECT(thr[0].subject == worker && thr[0].a0 == f.object_id(sc->comp.r0));
}

QTEST(a_time_constraint_thread_that_never_ran_records_a_deadline_miss) {
  Fx f(2);
  const u64 t = f.session(1u << 1);
  QREQUIRE(t != 0u);
  const u64 t0 = f.hw.now_ns;
  auto sc = f.sys(syscall::kSchedCreate, {f.h.root_sched.raw(), 0u, 0u, 0x2u, 0, 0});
  QREQUIRE(sc.has_value() && sc->comp.status == Status::Ok);
  QREQUIRE(f.st(syscall::kSchedConfigure, {sc->comp.r0, 2u, 200u, 400u, 2000u, 0}) == Status::Ok);
  const u64 pc = f.cfg.user.base.raw + 0x20000u, sp = f.cfg.user.base.raw + 0x30000u;
  auto th = f.sys(syscall::kThreadCreate, {f.self, pc, sp, 0u, 0, 0});
  QREQUIRE(th.has_value() && th->comp.status == Status::Ok);
  // Pinned to CPU 1, which never enters the kernel: the thread waits, ready, past its deadline.
  QREQUIRE(f.st(syscall::kThreadStart, {th->comp.r0, sc->comp.r0, 2u, 0, 0, 0}) == Status::Ok);
  f.hw.now_ns = t0 + 500u;
  (void)sim_entry(f.k, f.hw, CpuId::boot(), EntryTimer{});
  QREQUIRE(f.k.check_invariants().has_value());
  QREQUIRE(f.ctl(t, TraceOp::Stop) == Status::Ok);
  auto r = f.read(t, 32);
  auto miss = Fx::only(r, trace_event::kSchedDeadlineMiss);
  QREQUIRE(miss.size() == 1u);
  QEXPECT(miss[0].a0 == f.object_id(sc->comp.r0));
  QEXPECT(miss[0].a1 == t0 + 400u);       // the deadline that passed
  QEXPECT(miss[0].a2 == t0 + 500u);       // when it was noticed
  QEXPECT(miss[0].subject == miss[0].a0);  // a kernel event: GLOBAL sessions only
}

QTEST(a_domain_may_hold_at_most_half_of_the_session_slots) {
  Fx f;
  const u64 child = f.make_child();
  QREQUIRE(child != 0u);
  QREQUIRE(f.run_thread_in(child) != 0u);  // the child's thread now runs; its SELF handle can open sessions
  const u64 self = f.self;
  QEXPECT(f.st(syscall::kTraceOpen, {self, 0u, 1u, 0, 0, 0}) == Status::Ok);
  QEXPECT(f.st(syscall::kTraceOpen, {self, 0u, 1u, 0, 0, 0}) == Status::Ok);
  QEXPECT(f.st(syscall::kTraceOpen, {self, 0u, 1u, 0, 0, 0}) == Status::BudgetExceeded);  // 4 slots: 2 each
  (void)f.sys(syscall::kThreadExit, {0u, 0, 0, 0, 0, 0});
  QREQUIRE(f.k.current_thread(CpuId::boot()) == f.h.root_thread);
  // The root is exempt from the limit: it can take every slot that is free.
  u32 opened = 0;
  while (f.open(f.self, 0u, 1u) != 0u && opened < 8u) ++opened;
  QEXPECT(opened >= 2u && opened <= 4u);
  QEXPECT(f.st(syscall::kTraceOpen, {f.self, 0u, 1u, 0, 0, 0}) == Status::Busy);
}

QTEST_MAIN("trace")

// SPDX-License-Identifier: BSD-2-Clause
#pragma once
// Requires prior `#include "arch_hw.h"` and module imports:
//   `import quark.std; import quark.abi; import quark.core;`

namespace quark::arch {

// Tie ABI wire constants & sizes used by arch/*/user_smoke.S & map_init_image_tracked
static_assert(quark::abi::syscall::kCapClose == 0x00u);
static_assert(quark::abi::syscall::kCapCopy == 0x03u);
static_assert(quark::abi::syscall::kDomainCreate == 0x06u);
static_assert(quark::abi::syscall::kDomainKill == 0x07u);
static_assert(quark::abi::syscall::kThreadCreate == 0x0Au);
static_assert(quark::abi::syscall::kThreadStart == 0x0Bu);
static_assert(quark::abi::syscall::kThreadExit == 0x0Cu);
static_assert(quark::abi::syscall::kThreadYield == 0x0Du);
static_assert(quark::abi::syscall::kFaultBind == 0x12u);
static_assert(quark::abi::syscall::kFaultResolve == 0x13u);
static_assert(quark::abi::syscall::kMemCreate == 0x18u);
static_assert(quark::abi::syscall::kMemCloneCow == 0x19u);
static_assert(quark::abi::syscall::kRegionMap == 0x1Cu);
static_assert(quark::abi::syscall::kRegionUnmap == 0x1Du);
static_assert(quark::abi::syscall::kEndpointCreate == 0x1Fu);
static_assert(quark::abi::syscall::kIpcCall == 0x20u);
static_assert(quark::abi::syscall::kIpcRecv == 0x21u);
static_assert(quark::abi::syscall::kIpcReply == 0x22u);
static_assert(quark::abi::syscall::kTimeNow == 0x38u);
static_assert(quark::abi::syscall::kDebugOp == 0x39u);
static_assert(quark::abi::syscall::kDomainRootRegion == 0x3Bu);
static_assert(static_cast<qstd::u16>(quark::abi::Status::WouldBlock) == 0x07u);
static_assert(static_cast<qstd::u16>(quark::abi::Status::TimedOut) == 0x08u);
static_assert(quark::abi::MsgBlock::kSize == 304u);
static_assert(quark::abi::FaultInfoWire::kSize == 32u);
static_assert(quark::abi::MapItem::kSize == 40u);
static_assert(quark::abi::CopyItem::kSize == 24u);
static_assert(quark::abi::ReplyItem::kSize == 24u);

inline void write_hex64(qstd::u64 v) noexcept {
  char buf[19];
  buf[0] = '0';
  buf[1] = 'x';
  for (qstd::usize i = 0; i < 16; ++i) {
    const qstd::u8 nib = static_cast<qstd::u8>((v >> ((15u - i) * 4u)) & 0xFu);
    buf[2 + i] = static_cast<char>((nib < 10u) ? ('0' + nib) : ('a' + (nib - 10u)));
  }
  buf[18] = '\0';
  arch_console_write(buf);
}

// 16 lowercase hex digits, no prefix (crossbench console protocol: QMARK, QBENCH EXIT).
inline void write_hex16(qstd::u64 v) noexcept {
  char buf[17];
  for (qstd::usize i = 0; i < 16; ++i) {
    const qstd::u8 nib = static_cast<qstd::u8>((v >> ((15u - i) * 4u)) & 0xFu);
    buf[i] = static_cast<char>((nib < 10u) ? ('0' + nib) : ('a' + (nib - 10u)));
  }
  buf[16] = '\0';
  arch_console_write(buf);
}

inline void write_dec(qstd::u64 v) noexcept {
  char buf[21];
  qstd::usize i = 20;
  buf[i] = '\0';
  do {
    buf[--i] = static_cast<char>('0' + (v % 10u));
    v /= 10u;
  } while (v != 0u);
  arch_console_write(&buf[i]);
}

struct BareMetalConsole {
  void console_write(const char* msg) noexcept { arch_console_write(msg); }
  void poweroff(qstd::u8 code) noexcept { arch_poweroff(code); }
};

static_assert(quark::core::BootConsole<BareMetalConsole>,
              "BareMetalConsole must satisfy BootConsole");

inline void record_smoke_mark(qstd::u32& mark_mask, const char* prefix,
                              qstd::u64 a, qstd::u64 b) noexcept {
  if (a == 0x1337u && b == 0xCAFEu) {
    mark_mask |= 1u << 0u;
    arch_console_write(prefix);
    arch_console_write(" MARK 0x1337/0xCAFE\n");
  } else if (a == 0x1001u && b == 0xABCDu) {
    mark_mask |= 1u << 1u;
    arch_console_write(prefix);
    arch_console_write(" MARK IPC\n");
  } else if (a == 0x1002u && b == 0xF0F0u) {
    mark_mask |= 1u << 2u;
    arch_console_write(prefix);
    arch_console_write(" MARK ASID+FP\n");
  } else if (a == 0x1003u && b == 0xFA17u) {
    mark_mask |= 1u << 3u;
    arch_console_write(prefix);
    arch_console_write(" MARK FAULT\n");
  } else if (a == 0x1004u && b == 0x71E5u) {
    mark_mask |= 1u << 4u;
    arch_console_write(prefix);
    arch_console_write(" MARK TIMER\n");
  }
}

template <quark::core::HwDevice H>
inline bool boot_syscall_ok(quark::core::Kernel& k, H& hw,
                            quark::abi::GenId<quark::abi::ThreadTag> root_thr,
                            qstd::u32 num, qstd::Array<qstd::u64, 6> args,
                            quark::core::Completion& out) noexcept {
  (void)k.entry(hw, quark::abi::CpuId::boot(), quark::core::EntrySyscall{num, args});
  auto c = k.last_completion(root_thr);
  if (!c || c->status != quark::abi::Status::Ok) return false;
  out = *c;
  return true;
}

// Map the user image at init_pc (ReadExec via MemCloneCow, as many pages as it needs, up to
// kMaxInitImagePages) and init_sp-4096 (ReadWrite) through Kernel's own RegionMap so every user
// mapping is tracked in the core's RegionRecord range tree.
// Largest user image map_init_image_tracked maps at init_pc (16 KiB, the cross-kernel contract).
inline constexpr qstd::usize kMaxInitImagePages = 4;

template <quark::core::HwDevice H>
inline bool map_init_image_tracked(quark::core::Kernel& k, H& hw,
                                   const quark::core::BootConfig& cfg,
                                   const quark::core::BootHandles& h,
                                   const qstd::u8* smoke_start,
                                   const qstd::u8* smoke_end) noexcept {
  using namespace qstd;
  using namespace quark::abi;
  using namespace quark::core;

  constexpr u64 kPage = 4096ull;
  const auto root_dom = SlotIdx<DomainTag>::from_raw(0u).value();
  const usize smoke_len = static_cast<usize>(smoke_end - smoke_start);
  if (smoke_len == 0u || smoke_len > kMaxInitImagePages * kPage) return false;
  const u32 image_pages = static_cast<u32>((static_cast<u64>(smoke_len) + kPage - 1u) / kPage);

  const Va scratch_va{cfg.user.base.raw + 0x0010'0000ull};
  if (!hw.map_bootstrap_scratch(root_dom, scratch_va)) return false;

  auto cleanup = [&]() noexcept -> bool { return hw.unmap_bootstrap_scratch(root_dom, scratch_va); };

  auto map_one = [&](u64 mem_h, PageProt prot, u64 target_va, u32 pages) noexcept -> bool {
    MapItem mi{};
    mi.prot = static_cast<u8>(prot);
    mi.backing = mem_h;
    mi.pages = pages;
    mi.va_page = (target_va - cfg.user.base.raw) / kPage;
    if (!hw.write_user(root_dom, *UserPtr::from_raw(scratch_va.raw), mi.to_bytes())) {
      return false;
    }
    Completion mc{};
    return boot_syscall_ok(k, hw, h.root_thread, syscall::kRegionMap,
                           {h.root_region.raw(), scratch_va.raw, 1u, 0, 0, 0}, mc) &&
           mc.r0 == 1u;
  };

  // 1. Allocate RW staging memory, map at init_pc, copy smoke code, clone to ReadExec
  Completion c{};
  if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCreate,
                       {image_pages, static_cast<u64>(PageProt::ReadWrite),
                        static_cast<u64>(CoherenceClass::Cached), 0, 0, 0}, c)) {
    (void)cleanup();
    return false;
  }
  const u64 stage_mem_h = c.r0;

  if (!map_one(stage_mem_h, PageProt::ReadWrite, cfg.init_pc.raw(), image_pages) ||
      !hw.write_user(root_dom, cfg.init_pc, Span<const u8>{smoke_start, smoke_len})) {
    (void)cleanup();
    return false;
  }

  if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCloneCow,
                       {stage_mem_h, static_cast<u64>(PageProt::ReadExec), 0, 0, 0, 0}, c)) {
    (void)cleanup();
    return false;
  }
  const u64 exec_mem_h = c.r0;

  RangeItem ui{};
  ui.va = cfg.init_pc.raw();
  ui.pages = image_pages;
  if (!hw.write_user(root_dom, *UserPtr::from_raw(scratch_va.raw), ui.to_bytes()) ||
      !boot_syscall_ok(k, hw, h.root_thread, syscall::kRegionUnmap,
                       {h.root_region.raw(), scratch_va.raw, 1u, 0, 0, 0}, c) ||
      c.r0 != 1u) {
    (void)cleanup();
    return false;
  }

  if (!map_one(exec_mem_h, PageProt::ReadExec, cfg.init_pc.raw(), image_pages)) {
    (void)cleanup();
    return false;
  }

  // 2. Allocate & map user stack page at init_sp - 4096
  if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCreate,
                       {1u, static_cast<u64>(PageProt::ReadWrite),
                        static_cast<u64>(CoherenceClass::Cached), 0, 0, 0}, c) ||
      !map_one(c.r0, PageProt::ReadWrite, cfg.init_sp.raw() - kPage, 1u)) {
    (void)cleanup();
    return false;
  }

  // 3. Close staging handle & unmap bootstrap scratch page
  CloseItem ci{};
  ci.h = stage_mem_h;
  if (!hw.write_user(root_dom, *UserPtr::from_raw(scratch_va.raw), ci.to_bytes()) ||
      !boot_syscall_ok(k, hw, h.root_thread, syscall::kCapClose,
                       {scratch_va.raw, 1u, 0, 0, 0, 0}, c)) {
    (void)cleanup();
    return false;
  }
  return cleanup();
}

}  // namespace quark::arch

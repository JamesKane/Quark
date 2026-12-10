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

// ---------------------------------------------------------------------------
// K8: Freestanding W^X ELF64 root task & read-only bootfs mapper (tracked via Kernel)
// ---------------------------------------------------------------------------
namespace elf_boot_detail {

inline constexpr qstd::u16 rd16(const qstd::u8* p) noexcept {
  return static_cast<qstd::u16>(static_cast<qstd::u16>(p[0]) |
                                static_cast<qstd::u16>(static_cast<qstd::u16>(p[1]) << 8u));
}
inline constexpr qstd::u32 rd32(const qstd::u8* p) noexcept {
  return static_cast<qstd::u32>(p[0]) | (static_cast<qstd::u32>(p[1]) << 8u) |
         (static_cast<qstd::u32>(p[2]) << 16u) | (static_cast<qstd::u32>(p[3]) << 24u);
}
inline constexpr qstd::u64 rd64(const qstd::u8* p) noexcept {
  return static_cast<qstd::u64>(rd32(p)) | (static_cast<qstd::u64>(rd32(p + 4u)) << 32u);
}

}  // namespace elf_boot_detail

inline qstd::Optional<qstd::u64> parse_init_elf64_entry(qstd::Span<const qstd::u8> elf,
                                                        qstd::u16 expected_machine = 0u) noexcept {
  using namespace elf_boot_detail;
  if (elf.size() < 64u) return qstd::nullopt;
  if (elf[0] != 0x7Fu || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F') return qstd::nullopt;
  if (elf[4] != 2u || elf[5] != 1u || elf[6] != 1u) return qstd::nullopt;  // ELF64 LE v1
  if (rd16(elf.data() + 16u) != 2u) return qstd::nullopt;                  // ET_EXEC
  const qstd::u16 mach = rd16(elf.data() + 18u);
  if (expected_machine != 0u && mach != expected_machine) return qstd::nullopt;
  const qstd::u64 entry = rd64(elf.data() + 24u);
  const qstd::u64 phoff = rd64(elf.data() + 32u);
  const qstd::u16 phentsz = rd16(elf.data() + 54u);
  const qstd::u16 phnum = rd16(elf.data() + 56u);
  if (entry == 0u || phentsz < 56u || phnum == 0u || phnum > 32u) return qstd::nullopt;
  if (phoff > elf.size() || static_cast<qstd::u64>(phnum) * phentsz > elf.size() - phoff) {
    return qstd::nullopt;
  }
  bool saw_load = false;
  for (qstd::u16 i = 0u; i < phnum; ++i) {
    const qstd::u8* ph = elf.data() + phoff + static_cast<qstd::usize>(i) * phentsz;
    if (rd32(ph + 0u) != 1u) continue;  // PT_LOAD
    const qstd::u32 flags = rd32(ph + 4u);
    if ((flags & 0x3u) == 0x3u) return qstd::nullopt;  // Strict W^X: PF_W | PF_X forbidden!
    const qstd::u64 off = rd64(ph + 8u);
    const qstd::u64 fsz = rd64(ph + 32u);
    const qstd::u64 msz = rd64(ph + 40u);
    if (fsz > msz || off > elf.size() || fsz > elf.size() - off) return qstd::nullopt;
    saw_load = true;
  }
  if (!saw_load) return qstd::nullopt;
  return entry;
}

template <quark::core::HwDevice H>
inline bool map_init_elf_tracked(quark::core::Kernel& k, H& hw,
                                 const quark::core::BootConfig& cfg,
                                 const quark::core::BootHandles& h,
                                 qstd::Span<const qstd::u8> elf,
                                 qstd::Span<const qstd::u8> bootfs,
                                 qstd::u32 stack_pages = 16u) noexcept {
  using namespace qstd;
  using namespace quark::abi;
  using namespace quark::core;
  using namespace elf_boot_detail;

  constexpr u64 kPage = 4096ull;
  if (!parse_init_elf64_entry(elf)) return false;

  const auto root_dom = SlotIdx<DomainTag>::from_raw(0u).value();
  const Va scratch_va{cfg.user.base.raw + 0x0010'0000ull};
  if (!hw.map_bootstrap_scratch(root_dom, scratch_va)) return false;

  auto cleanup = [&]() noexcept -> bool { return hw.unmap_bootstrap_scratch(root_dom, scratch_va); };

  auto map_one = [&](u64 mem_h, PageProt prot, u64 target_va, u32 pages) noexcept -> bool {
    if (target_va < cfg.user.base.raw || ((target_va - cfg.user.base.raw) & (kPage - 1ull)) != 0u) {
      return false;
    }
    MapItem mi{};
    mi.prot = static_cast<u8>(prot);
    mi.backing = mem_h;
    mi.pages = pages;
    mi.va_page = (target_va - cfg.user.base.raw) / kPage;
    if (!hw.write_user(root_dom, *UserPtr::from_raw(scratch_va.raw), mi.to_bytes())) return false;
    Completion mc{};
    return boot_syscall_ok(k, hw, h.root_thread, syscall::kRegionMap,
                           {h.root_region.raw(), scratch_va.raw, 1u, 0, 0, 0}, mc) &&
           mc.r0 == 1u;
  };

  auto unmap_one = [&](u64 target_va, u32 pages) noexcept -> bool {
    RangeItem ui{};
    ui.va = target_va;
    ui.pages = pages;
    if (!hw.write_user(root_dom, *UserPtr::from_raw(scratch_va.raw), ui.to_bytes())) return false;
    Completion uc{};
    return boot_syscall_ok(k, hw, h.root_thread, syscall::kRegionUnmap,
                           {h.root_region.raw(), scratch_va.raw, 1u, 0, 0, 0}, uc) &&
           uc.r0 == 1u;
  };

  auto close_one = [&](u64 handle) noexcept -> bool {
    CloseItem ci{};
    ci.h = handle;
    if (!hw.write_user(root_dom, *UserPtr::from_raw(scratch_va.raw), ci.to_bytes())) return false;
    Completion cc{};
    return boot_syscall_ok(k, hw, h.root_thread, syscall::kCapClose,
                           {scratch_va.raw, 1u, 0, 0, 0, 0}, cc);
  };

  // 1. Load every PT_LOAD segment with strict W^X sealing via MemCloneCow
  const u64 phoff = rd64(elf.data() + 32u);
  const u16 phentsz = rd16(elf.data() + 54u);
  const u16 phnum = rd16(elf.data() + 56u);
  for (u16 i = 0u; i < phnum; ++i) {
    const u8* ph = elf.data() + phoff + static_cast<usize>(i) * phentsz;
    if (rd32(ph + 0u) != 1u) continue;
    const u32 flags = rd32(ph + 4u);
    const u64 off = rd64(ph + 8u);
    const u64 vaddr = rd64(ph + 16u);
    const u64 fsz = rd64(ph + 32u);
    const u64 msz = rd64(ph + 40u);
    if (msz == 0u) continue;

    const u64 seg_va_page = vaddr & ~(kPage - 1ull);
    const u64 page_off = vaddr & (kPage - 1ull);
    const u32 pages = static_cast<u32>((page_off + msz + kPage - 1ull) / kPage);

    Completion c{};
    if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCreate,
                         {pages, static_cast<u64>(PageProt::ReadWrite),
                          static_cast<u64>(CoherenceClass::Cached), 0, 0, 0}, c)) {
      (void)cleanup();
      return false;
    }
    const u64 rw_mem = c.r0;

    if (!map_one(rw_mem, PageProt::ReadWrite, seg_va_page, pages)) {
      (void)close_one(rw_mem);
      (void)cleanup();
      return false;
    }
    if (fsz > 0u) {
      if (!hw.write_user(root_dom, *UserPtr::from_raw(vaddr),
                         Span<const u8>{elf.data() + off, static_cast<usize>(fsz)})) {
        (void)unmap_one(seg_va_page, pages);
        (void)close_one(rw_mem);
        (void)cleanup();
        return false;
      }
    }

    const PageProt final_prot =
        ((flags & 1u) != 0u) ? PageProt::ReadExec
                             : (((flags & 2u) != 0u) ? PageProt::ReadWrite : PageProt::ReadOnly);
    if (final_prot != PageProt::ReadWrite) {
      if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCloneCow,
                           {rw_mem, static_cast<u64>(final_prot), 0, 0, 0, 0}, c)) {
        (void)unmap_one(seg_va_page, pages);
        (void)close_one(rw_mem);
        (void)cleanup();
        return false;
      }
      const u64 sealed_mem = c.r0;
      if (!unmap_one(seg_va_page, pages) || !close_one(rw_mem) ||
          !map_one(sealed_mem, final_prot, seg_va_page, pages) || !close_one(sealed_mem)) {
        (void)cleanup();
        return false;
      }
    } else {
      if (!close_one(rw_mem)) {
        (void)cleanup();
        return false;
      }
    }
  }

  // 2. Allocate & map root task stack (stack_pages x 4 KiB ending at cfg.init_sp)
  {
    Completion c{};
    const u64 stack_base = cfg.init_sp.raw() - static_cast<u64>(stack_pages) * kPage;
    if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCreate,
                         {stack_pages, static_cast<u64>(PageProt::ReadWrite),
                          static_cast<u64>(CoherenceClass::Cached), 0, 0, 0}, c) ||
        !map_one(c.r0, PageProt::ReadWrite, stack_base, stack_pages) ||
        !close_one(c.r0)) {
      (void)cleanup();
      return false;
    }
  }

  // 3. Map read-only bootfs archive at cfg.root_image_va when provided
  if (bootfs.size() > 0u && cfg.root_image_va != 0u) {
    const u32 bf_pages = static_cast<u32>((bootfs.size() + kPage - 1ull) / kPage);
    Completion c{};
    if (!boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCreate,
                         {bf_pages, static_cast<u64>(PageProt::ReadWrite),
                          static_cast<u64>(CoherenceClass::Cached), 0, 0, 0}, c)) {
      (void)cleanup();
      return false;
    }
    const u64 rw_bf = c.r0;
    if (!map_one(rw_bf, PageProt::ReadWrite, cfg.root_image_va, bf_pages) ||
        !hw.write_user(root_dom, *UserPtr::from_raw(cfg.root_image_va), bootfs) ||
        !boot_syscall_ok(k, hw, h.root_thread, syscall::kMemCloneCow,
                         {rw_bf, static_cast<u64>(PageProt::ReadOnly), 0, 0, 0, 0}, c)) {
      (void)cleanup();
      return false;
    }
    const u64 ro_bf = c.r0;
    if (!unmap_one(cfg.root_image_va, bf_pages) || !close_one(rw_bf) ||
        !map_one(ro_bf, PageProt::ReadOnly, cfg.root_image_va, bf_pages) || !close_one(ro_bf)) {
      (void)cleanup();
      return false;
    }
  }

  return cleanup();
}

}  // namespace quark::arch

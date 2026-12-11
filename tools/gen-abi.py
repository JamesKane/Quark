#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""Single normative Quark ABI v1 generator for C++26 and C23.

Generates:
  1. abi/v1.abi                - Canonical flat-fact manifest
  2. include/quark/abi.h       - C23/C++26 wire structs, enums, rights & static layout assertions
  3. include/quark/syscall.h   - C23/C++26 syscall numbers & AMD64/ARM64/RV64 inline traps
  4. src/abi/manifest.cppm     - C++26 module partition exporting AbiManifest::sha256
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ABI_VERSION = 1

STATUS = [
    (0x00, "OK"),
    (0x01, "BAD_HANDLE"),
    (0x02, "REVOKED"),
    (0x03, "NO_RIGHTS"),
    (0x04, "KIND_MISMATCH"),
    (0x05, "NOT_TRANSFERABLE"),
    (0x06, "PEER_DEAD"),
    (0x07, "WOULD_BLOCK"),
    (0x08, "TIMED_OUT"),
    (0x09, "NOT_STOPPED"),
    (0x0A, "ALREADY_STARTED"),
    (0x0B, "QUARANTINED"),
    (0x0C, "LEASE_ENDING"),
    (0x0D, "BUSY"),
    (0x0E, "NO_MEMORY"),
    (0x0F, "BUDGET_EXCEEDED"),
    (0x10, "QUEUE_FULL"),
    (0x11, "INVALID"),
    (0x12, "POLICY_DENIED"),
    (0x13, "UNSUPPORTED"),
    (0x14, "CONFLICT"),
    (0x15, "INTERRUPTED"),
    (0x16, "OUT_OF_RANGE"),
]

KINDS = [
    (0x00, "DOMAIN"),
    (0x01, "THREAD"),
    (0x02, "SCHED_CONTEXT"),
    (0x03, "SUSPEND_TOKEN"),
    (0x04, "FAULT_TOKEN"),
    (0x05, "MEMORY"),
    (0x06, "REGION"),
    (0x07, "LOAN_TOKEN"),
    (0x08, "ENDPOINT"),
    (0x09, "REPLY_TOKEN"),
    (0x0A, "SIGNAL"),
    (0x0B, "WAIT_SET"),
    (0x0C, "LEASE"),
    (0x0D, "WINDOW"),
    (0x0E, "LINE"),
    (0x0F, "STREAM"),
    (0x10, "TRAP"),
    (0x11, "PART"),
    (0x12, "TRACE"),
]

RIGHTS = {
    "DOMAIN": ["COPY", "KILL", "MAP", "THREAD", "FAULT_BIND", "WATCH", "POLICY", "INSTALL", "DEBUG"],
    "THREAD": ["COPY", "START", "SUSPEND", "STATE_READ", "STATE_WRITE", "SCHED_BIND", "FAULT_BIND", "DEBUG"],
    "SCHED_CONTEXT": ["COPY", "BIND", "CONFIGURE", "DERIVE", "INFO", "DESTROY"],
    "SUSPEND_TOKEN": ["TRANSFER"],
    "FAULT_TOKEN": ["TRANSFER", "RESOLVE"],
    "MEMORY": ["COPY", "READ", "WRITE", "EXEC", "CLONE", "DMA", "DESTROY"],
    "REGION": ["COPY", "MAP_RO", "MAP_RW", "MAP_RX", "SUBREGION", "DESTROY"],
    "LOAN_TOKEN": ["TRANSFER", "DETACH"],
    "ENDPOINT": ["COPY", "CALL", "RECV", "WATCH", "DESTROY"],
    "REPLY_TOKEN": ["TRANSFER", "REPLY"],
    "SIGNAL": ["COPY", "RAISE", "WATCH", "DESTROY"],
    "WAIT_SET": ["COPY", "WATCH_CTL", "WAIT", "DESTROY"],
    "LEASE": ["COPY", "HOLD", "MANAGE", "WATCH", "MINT_CHILD", "MINT_PART", "MMIO", "IRQ", "DMA", "TRAP"],
    "WINDOW": ["COPY", "MAP_RO", "MAP_RW"],
    "LINE": ["COPY", "ACK", "WATCH"],
    "STREAM": ["COPY", "DMA_ATTACH", "WATCH", "RELEASE_Q"],
    "TRAP": ["COPY", "READ", "WRITE"],
    "PART": ["TRANSFER", "CLAIM"],
    "TRACE": ["COPY", "READ", "CONTROL", "WATCH"],
}

SYSCALLS = [
    (0x00, "CAP_CLOSE"),
    (0x01, "CAP_DESTROY"),
    (0x02, "CAP_ATTENUATE"),
    (0x03, "CAP_COPY"),
    (0x04, "CAP_TRANSFER"),
    (0x05, "CAP_INFO"),
    (0x06, "DOMAIN_CREATE"),
    (0x07, "DOMAIN_KILL"),
    (0x08, "DOMAIN_SET_POLICY"),
    (0x09, "DOMAIN_INFO"),
    (0x0A, "THREAD_CREATE"),
    (0x0B, "THREAD_START"),
    (0x0C, "THREAD_EXIT"),
    (0x0D, "THREAD_YIELD"),
    (0x0E, "THREAD_SUSPEND"),
    (0x0F, "THREAD_READ_STATE"),
    (0x10, "THREAD_WRITE_STATE"),
    (0x11, "THREAD_SET_TLS"),
    (0x12, "FAULT_BIND"),
    (0x13, "FAULT_RESOLVE"),
    (0x14, "SCHED_CREATE"),
    (0x15, "SCHED_CONFIGURE"),
    (0x16, "SCHED_BIND"),
    (0x17, "SCHED_INFO"),
    (0x18, "MEM_CREATE"),
    (0x19, "MEM_CLONE_COW"),
    (0x1A, "REGION_CREATE"),
    (0x1B, "REGION_DESTROY"),
    (0x1C, "REGION_MAP"),
    (0x1D, "REGION_UNMAP"),
    (0x1E, "REGION_PROTECT"),
    (0x1F, "ENDPOINT_CREATE"),
    (0x20, "IPC_CALL"),
    (0x21, "IPC_RECV"),
    (0x22, "IPC_REPLY"),
    (0x23, "IPC_REPLY_RECV"),
    (0x24, "SIGNAL_CREATE"),
    (0x25, "SIGNAL_RAISE"),
    (0x26, "WAITSET_CREATE"),
    (0x27, "WAITSET_WATCH"),
    (0x28, "WAITSET_UNWATCH"),
    (0x29, "WAITSET_WAIT"),
    (0x2A, "ADDR_WAIT"),
    (0x2B, "ADDR_WAKE"),
    (0x2C, "LEASE_MINT"),
    (0x2D, "LEASE_GRANT"),
    (0x2E, "LEASE_END"),
    (0x2F, "LEASE_RELEASE"),
    (0x30, "LEASE_DONE"),
    (0x31, "LEASE_QUERY"),
    (0x32, "PART_MINT"),
    (0x33, "PART_CLAIM"),
    (0x34, "HW_MINT"),
    (0x35, "HW_OP"),
    (0x36, "DMA_ATTACH"),
    (0x37, "DMA_DETACH"),
    (0x38, "TIME_NOW"),
    (0x39, "DEBUG_OP"),
    (0x3A, "THREAD_INTERRUPT"),
    (0x3B, "DOMAIN_ROOT_REGION"),
    (0x3C, "ENDPOINT_MINT"),
    (0x3D, "STREAM_QUERY"),
    (0x3E, "TRAP_QUERY"),
    (0x3F, "PART_REVOKE"),
    (0x40, "LINE_ACK"),
    (0x41, "LEASE_ADD_RANGE"),
    (0x42, "DOMAIN_ENUM"),
    (0x43, "DEBUG_ATTACH"),
    (0x44, "DEBUG_PEEK"),
    (0x45, "DEBUG_POKE"),
    (0x46, "KSTATS"),
    (0x47, "TRACE_OPEN"),
    (0x48, "TRACE_CTL"),
    (0x49, "TRACE_READ"),
    (0x4A, "THREAD_INFO"),
]

# Pinned enumerations: (enum name, [(value, member), ...]). Emitted as `enum` facts, so the hash
# covers them. `TRACE_EVENT` values are `(class << 8) | n` (docs/05 §11.4).
ENUMS = [
    ("EVENT_BIT", [
        (0x01, "READABLE"), (0x02, "PEER_DEAD"), (0x04, "LEASE_QUIESCING"), (0x08, "LEASE_CLEAR"),
        (0x10, "LINE"), (0x20, "REVOKED"), (0x40, "STREAM_FAULT"), (0x80, "TRACE_OVERFLOW"),
    ]),
    ("TRACE_EVENT", [
        (0x0000, "SYSCALL_ENTER"), (0x0001, "SYSCALL_EXIT"),
        (0x0100, "SCHED_SWITCH"), (0x0101, "SCHED_WAKE"), (0x0102, "SCHED_THROTTLE"),
        (0x0103, "SCHED_DEADLINE_MISS"),
        (0x0200, "FAULT_RAISE"), (0x0201, "FAULT_RESOLVE"), (0x0202, "FAULT_ESCALATE"),
        (0x0300, "IPC_CALL"), (0x0301, "IPC_RECV"), (0x0302, "IPC_REPLY"), (0x0303, "IPC_ABANDON"),
        (0x0400, "IRQ_LINE"), (0x0401, "IRQ_TIMER"), (0x0402, "IRQ_IPI"),
        (0x0500, "DOMAIN_CREATE"), (0x0501, "DOMAIN_KILL"), (0x0502, "DOMAIN_DEAD"),
        (0x0600, "MEMORY_MAP"), (0x0601, "MEMORY_UNMAP"), (0x0602, "MEMORY_COW_BREAK"),
        (0x0603, "MEMORY_POKE"),
        (0x0700, "LEASE_PHASE"), (0x0701, "LEASE_QUARANTINE"), (0x0702, "LEASE_FLUSH_FAILED"),
        (0x0800, "ALLOC_FAIL"),
        (0x0900, "MARK_MARK"),
    ]),
]

STRUCT_LAYOUTS = [
    ("quark_msg_block_t", 304, 8, [
        ("tag", 0x00), ("data_len", 0x08), ("cap_count", 0x0A), ("flags", 0x0B),
        ("badge", 0x0C), ("caps", 0x10), ("rights", 0x28), ("pad", 0x2E), ("data", 0x30),
    ]),
    ("quark_event_record_t", 32, 8, [
        ("source_kind", 0x00), ("flags", 0x02), ("detail", 0x04),
        ("key", 0x08), ("bits", 0x10), ("timestamp_ns", 0x18),
    ]),
    ("quark_lease_spec_t", 96, 8, [
        ("mmio", 0x00), ("rid_lo", 0x40), ("rid_hi", 0x42), ("bus_lo", 0x44),
        ("bus_hi", 0x45), ("msi_budget", 0x46), ("flags", 0x48), ("object_quota", 0x4C),
        ("ports", 0x50), ("wire_lo", 0x58), ("wire_hi", 0x5A), ("reserved", 0x5C),
    ]),
    ("quark_trace_record_t", 48, 8, [
        ("timestamp_ns", 0x00), ("seq", 0x08), ("event", 0x0C), ("cpu", 0x0E),
        ("subject", 0x10), ("arg0", 0x18), ("arg1", 0x20), ("arg2", 0x28),
    ]),
    ("quark_domain_policy_t", 8, 1, [
        ("exec_mint", 0x00), ("spawn_domain", 0x01), ("hardware_lease", 0x02),
        ("bad_handle", 0x03), ("debug", 0x04), ("reserved", 0x05),
    ]),
    ("quark_fault_info_t", 32, 8, [
        ("fault_class", 0x00), ("access", 0x04), ("address", 0x08), ("pc", 0x10), ("code", 0x18),
    ]),
    ("quark_close_item_t", 16, 8, [("status", 0x00), ("reserved", 0x04), ("h", 0x08)]),
    ("quark_copy_item_t", 24, 8, [
        ("status", 0x00), ("rights_mask", 0x04), ("reserved", 0x06), ("h", 0x08), ("new_h", 0x10),
    ]),
    ("quark_map_item_t", 40, 8, [
        ("status", 0x00), ("prot", 0x04), ("backing_h", 0x08), ("backing_page", 0x10),
        ("pages", 0x14), ("va_page", 0x18), ("mapped_va", 0x20),
    ]),
    ("quark_range_item_t", 24, 8, [
        ("status", 0x00), ("prot", 0x04), ("va", 0x08), ("pages", 0x10), ("reserved2", 0x14),
    ]),
    ("quark_reply_item_t", 24, 8, [("status", 0x00), ("reserved", 0x04), ("reply_token", 0x08), ("msg_ptr", 0x10)]),
    ("quark_raise_item_t", 24, 8, [("status", 0x00), ("reserved", 0x04), ("sig", 0x08), ("bits", 0x10)]),
    ("quark_watch_item_t", 32, 8, [
        ("status", 0x00), ("reserved", 0x04), ("source", 0x08), ("key", 0x10), ("mask", 0x18),
    ]),
    ("quark_unwatch_item_t", 16, 8, [("status", 0x00), ("reserved", 0x04), ("key", 0x08)]),
    ("quark_ack_item_t", 16, 8, [("status", 0x00), ("again", 0x04), ("line", 0x08)]),
    ("quark_boot_lease_t", 80, 8, [("manage", 0x00), ("hold", 0x08), ("mmio", 0x10)]),
    ("quark_boot_info_t", 336, 8, [
        ("magic", 0x00), ("abi_version", 0x08), ("size", 0x0C), ("granule", 0x10),
        ("cpus", 0x14), ("user_lo", 0x18), ("user_hi", 0x20), ("self_domain", 0x28),
        ("root_region", 0x30), ("root_sched", 0x38), ("pci", 0x40), ("board", 0x90),
        ("pci_flags", 0xE0), ("pci_rid_lo", 0xE4), ("pci_rid_hi", 0xE6),
        ("pci_bus_lo", 0xE8), ("pci_bus_hi", 0xE9), ("config_trap", 0xF0),
        ("port_traps", 0xF8), ("root_image", 0x118), ("root_image_len", 0x120),
        ("entropy", 0x128), ("entropy_len", 0x148), ("reserved", 0x14C),
    ]),
]


def build_manifest() -> str:
    lines = [f"abi_version {ABI_VERSION}"]
    for val, name in STATUS:
        lines.append(f"status 0x{val:02X} {name}")
    for val, name in KINDS:
        lines.append(f"kind 0x{val:02X} {name}")
    for kind, bits in RIGHTS.items():
        for bit, rname in enumerate(bits):
            lines.append(f"right {kind} {bit} {rname} 0x{1 << bit:04X}")
    for num, name in SYSCALLS:
        lines.append(f"syscall 0x{num:02X} {name}")
    for ename, members in ENUMS:
        for val, mname in members:
            lines.append(f"enum {ename} 0x{val:04X} {mname}")
    for sname, size, align, fields in STRUCT_LAYOUTS:
        lines.append(f"struct {sname} size={size} align={align}")
        for fname, off in fields:
            lines.append(f"field {sname}.{fname} offset=0x{off:X}")
    return "\n".join(lines) + "\n"


def build_abi_h(digest: str) -> str:
    out = [
        "/* SPDX-License-Identifier: BSD-2-Clause */",
        "/* GENERATED BY tools/gen-abi.py — DO NOT EDIT BY HAND. */",
        "#ifndef QUARK_ABI_H",
        "#define QUARK_ABI_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "#ifdef __cplusplus",
        "#define QUARK_STATIC_ASSERT(cond, msg) static_assert(cond, msg)",
        "#define QUARK_ALIGNOF(T) alignof(T)",
        "#else",
        "#define QUARK_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)",
        "#define QUARK_ALIGNOF(T) _Alignof(T)",
        "#endif",
        "",
        f"#define QUARK_ABI_VERSION {ABI_VERSION}u",
        f'#define QUARK_ABI_SHA256 "{digest}"',
        "#define QUARK_BOOT_MAGIC UINT64_C(0x515541524B424F4F)",
        "#define QUARK_HANDLE_SELF (UINT64_C(1) << 32)",
        "#define QUARK_MAX_BATCH 64u",
        "#define QUARK_MAX_MSG_CAPS 3u",
        "#define QUARK_MSG_DATA_LEN 256u",
        "",
        "/* Status codes */",
    ]
    for val, name in STATUS:
        out.append(f"#define QUARK_STATUS_{name} 0x{val:02X}u")
    out.append("")
    out.append("/* Capability kinds */")
    for val, name in KINDS:
        out.append(f"#define QUARK_KIND_{name} 0x{val:02X}u")
    out.append("")
    out.append("/* Per-kind rights masks */")
    for kind, bits in RIGHTS.items():
        for bit, rname in enumerate(bits):
            out.append(f"#define QUARK_RIGHT_{kind}_{rname} (1u << {bit})")
    out.append("")
    for ename, members in ENUMS:
        out.append(f"/* Pinned enumeration {ename} */")
        for val, mname in members:
            out.append(f"#define QUARK_{ename}_{mname} 0x{val:04X}u")
        out.append("")
    out.append("""/* Page protection (2-bit discriminant; W^X by construction) */
#define QUARK_PROT_NONE       0u
#define QUARK_PROT_READ_ONLY  1u
#define QUARK_PROT_READ_WRITE 2u
#define QUARK_PROT_READ_EXEC  3u

/* Region ceiling bitmask */
#define QUARK_CEIL_READ  (1u << 0)
#define QUARK_CEIL_WRITE (1u << 1)
#define QUARK_CEIL_EXEC  (1u << 2)

/* Wire structures */
typedef struct {
  uint64_t tag;
  uint16_t data_len;
  uint8_t cap_count;
  uint8_t flags;
  uint32_t badge;
  uint64_t caps[3];
  uint16_t rights[3];
  uint16_t pad;
  uint8_t data[256];
} quark_msg_block_t;

typedef struct {
  uint16_t source_kind;
  uint16_t flags;
  uint32_t detail;
  uint64_t key;
  uint64_t bits;
  uint64_t timestamp_ns;
} quark_event_record_t;

typedef struct {
  uint64_t mmio[4][2];
  uint16_t rid_lo;
  uint16_t rid_hi;
  uint8_t bus_lo;
  uint8_t bus_hi;
  uint16_t msi_budget;
  uint32_t flags;
  uint32_t object_quota;
  uint16_t ports[2][2];
  uint16_t wire_lo;
  uint16_t wire_hi;
  uint32_t reserved;
} quark_lease_spec_t;

typedef struct {
  uint64_t timestamp_ns;
  uint32_t seq;
  uint16_t event;
  uint16_t cpu;
  uint64_t subject;
  uint64_t arg0;
  uint64_t arg1;
  uint64_t arg2;
} quark_trace_record_t;

typedef struct {
  uint8_t exec_mint;
  uint8_t spawn_domain;
  uint8_t hardware_lease;
  uint8_t bad_handle;
  uint8_t debug;
  uint8_t reserved[3];
} quark_domain_policy_t;

typedef struct {
  uint32_t fault_class;
  uint32_t access;
  uint64_t address;
  uint64_t pc;
  uint64_t code;
} quark_fault_info_t;

typedef struct { uint32_t status; uint32_t reserved; uint64_t h; } quark_close_item_t;
typedef struct { uint32_t status; uint16_t rights_mask; uint16_t reserved; uint64_t h; uint64_t new_h; } quark_copy_item_t;
typedef struct { uint32_t status; uint8_t prot; uint8_t reserved[3]; uint64_t backing_h; uint32_t backing_page; uint32_t pages; uint64_t va_page; uint64_t mapped_va; } quark_map_item_t;
typedef struct { uint32_t status; uint8_t prot; uint8_t reserved[3]; uint64_t va; uint32_t pages; uint32_t reserved2; } quark_range_item_t;
typedef struct { uint32_t status; uint32_t reserved; uint64_t reply_token; uint64_t msg_ptr; } quark_reply_item_t;
typedef struct { uint32_t status; uint32_t reserved; uint64_t sig; uint64_t bits; } quark_raise_item_t;
typedef struct { uint32_t status; uint32_t reserved; uint64_t source; uint64_t key; uint64_t mask; } quark_watch_item_t;
typedef struct { uint32_t status; uint32_t reserved; uint64_t key; } quark_unwatch_item_t;
typedef struct { uint32_t status; uint32_t again; uint64_t line; } quark_ack_item_t;

typedef struct {
  uint64_t manage;
  uint64_t hold;
  uint64_t mmio[4][2];
} quark_boot_lease_t;

typedef struct {
  uint64_t magic;
  uint32_t abi_version;
  uint32_t size;
  uint32_t granule;
  uint32_t cpus;
  uint64_t user_lo;
  uint64_t user_hi;
  uint64_t self_domain;
  uint64_t root_region;
  uint64_t root_sched;
  quark_boot_lease_t pci;
  quark_boot_lease_t board;
  uint32_t pci_flags;
  uint16_t pci_rid_lo;
  uint16_t pci_rid_hi;
  uint8_t pci_bus_lo;
  uint8_t pci_bus_hi;
  uint8_t pad[6];
  uint64_t config_trap;
  uint64_t port_traps[4];
  uint64_t root_image;
  uint64_t root_image_len;
  uint64_t entropy[4];
  uint32_t entropy_len;
  uint32_t reserved;
} quark_boot_info_t;

/* Compile-time layout assertions */""")
    for sname, size, align, fields in STRUCT_LAYOUTS:
        out.append(f'QUARK_STATIC_ASSERT(sizeof({sname}) == {size}, "{sname} size");')
        out.append(f'QUARK_STATIC_ASSERT(QUARK_ALIGNOF({sname}) == {align}, "{sname} align");')
        for fname, off in fields:
            out.append(f'QUARK_STATIC_ASSERT(offsetof({sname}, {fname}) == 0x{off:X}, "{sname}.{fname} offset");')
    out.append("")
    out.append("#endif /* QUARK_ABI_H */")
    return "\n".join(out) + "\n"


def build_syscall_h() -> str:
    out = [
        "/* SPDX-License-Identifier: BSD-2-Clause */",
        "/* GENERATED BY tools/gen-abi.py — DO NOT EDIT BY HAND. */",
        "#ifndef QUARK_SYSCALL_H",
        "#define QUARK_SYSCALL_H",
        "",
        '#include "abi.h"',
        "",
        "/* Syscall numbers */",
    ]
    for num, name in SYSCALLS:
        out.append(f"#define QUARK_SYS_{name} 0x{num:02X}u")
    out.append("")
    out.append("""typedef struct {
  uint64_t status;
  uint64_t r0;
  uint64_t r1;
  uint64_t r2;
} quark_sys_ret_t;

static inline __attribute__((unused)) quark_sys_ret_t quark_syscall6(
    uint32_t num, uint64_t a0, uint64_t a1, uint64_t a2,
    uint64_t a3, uint64_t a4, uint64_t a5) {
  quark_sys_ret_t ret;
#if defined(__x86_64__)
  uint64_t rax = UINT64_C(0x51000000) | (uint64_t)num;
  register uint64_t r10 __asm__("r10") = a3;
  register uint64_t r8 __asm__("r8") = a4;
  register uint64_t r9 __asm__("r9") = a5;
  __asm__ volatile("syscall"
                   : "+a"(rax), "+D"(a0), "+S"(a1), "+d"(a2)
                   : "r"(r10), "r"(r8), "r"(r9)
                   : "rcx", "r11", "memory");
  ret.status = rax; ret.r0 = a0; ret.r1 = a1; ret.r2 = a2;
#elif defined(__aarch64__)
  register uint64_t x0 __asm__("x0") = a0;
  register uint64_t x1 __asm__("x1") = a1;
  register uint64_t x2 __asm__("x2") = a2;
  register uint64_t x3 __asm__("x3") = a3;
  register uint64_t x4 __asm__("x4") = a4;
  register uint64_t x5 __asm__("x5") = a5;
  register uint64_t x16 __asm__("x16") = (uint64_t)num;
  __asm__ volatile("svc #0x510"
                   : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                   : "r"(x4), "r"(x5), "r"(x16)
                   : "memory");
  ret.status = x0; ret.r0 = x1; ret.r1 = x2; ret.r2 = x3;
#elif defined(__riscv) && (__riscv_xlen == 64)
  register uint64_t r0 __asm__("a0") = a0;
  register uint64_t r1 __asm__("a1") = a1;
  register uint64_t r2 __asm__("a2") = a2;
  register uint64_t r3 __asm__("a3") = a3;
  register uint64_t r4 __asm__("a4") = a4;
  register uint64_t r5 __asm__("a5") = a5;
  register uint64_t r7 __asm__("a7") = UINT64_C(0x51000000) | (uint64_t)num;
  __asm__ volatile("ecall"
                   : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3)
                   : "r"(r4), "r"(r5), "r"(r7)
                   : "memory");
  ret.status = r0; ret.r0 = r1; ret.r1 = r2; ret.r2 = r3;
#else
#error "Unsupported architecture for quark_syscall6"
#endif
  return ret;
}

#endif /* QUARK_SYSCALL_H */
""")
    return "\n".join(out)


def build_cpp_manifest(digest: str) -> str:
    return (
        "// SPDX-License-Identifier: BSD-2-Clause\n"
        "// GENERATED BY tools/gen-abi.py — DO NOT EDIT BY HAND.\n"
        "export module quark.abi:manifest;\n\n"
        "import quark.std;\n\n"
        "export namespace quark::abi {\n\n"
        "struct AbiManifest {\n"
        f"  static constexpr qstd::u32 kVersion = {ABI_VERSION}u;\n"
        f'  static constexpr const char kSha256[] = "{digest}";\n'
        "};\n\n"
        "}  // namespace quark::abi\n"
    )


def main() -> None:
    check_mode = "--check" in sys.argv[1:]
    manifest = build_manifest()
    digest = hashlib.sha256(manifest.encode("utf-8")).hexdigest()

    outputs = [
        (ROOT / "abi" / "v1.abi", manifest),
        (ROOT / "include" / "quark" / "abi.h", build_abi_h(digest)),
        (ROOT / "include" / "quark" / "syscall.h", build_syscall_h()),
        (ROOT / "src" / "abi" / "manifest.cppm", build_cpp_manifest(digest)),
    ]

    if check_mode:
        mismatches: list[Path] = []
        for path, expected in outputs:
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                mismatches.append(path)
        if mismatches:
            for p in mismatches:
                print(f"ABI drift detected: {p.relative_to(ROOT)}", file=sys.stderr)
            print("Run `python3 tools/gen-abi.py` to regenerate.", file=sys.stderr)
            sys.exit(1)
        print(f"QUARK-ABI v{ABI_VERSION} sha256={digest} (up to date)")
        return

    (ROOT / "abi").mkdir(parents=True, exist_ok=True)
    (ROOT / "include" / "quark").mkdir(parents=True, exist_ok=True)
    (ROOT / "src" / "abi").mkdir(parents=True, exist_ok=True)

    for path, content in outputs:
        path.write_text(content, encoding="utf-8")
    print(f"QUARK-ABI v{ABI_VERSION} sha256={digest}")


if __name__ == "__main__":
    main()

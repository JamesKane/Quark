ENTRY(_start)

SECTIONS {
    /* 1 MiB above RAM base: QEMU puts its 1 MiB device tree at 0x40000000 only if it fits here. */
    . = 0x40100000;

    .text : {
        __text_start = .;
        KEEP(*(.text.boot))
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    }

    .rodata : ALIGN(4096) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    }

    .bss.ro_after_init (NOLOAD) : ALIGN(4096) {
        __ro_after_init_start = .;
        KEEP(*(.bss.ro_after_init))
        . = ALIGN(4096);
        __ro_after_init_end = .;
    }

    .data : ALIGN(4096) {
        __rw_start = .;
        *(.got .got.*)
        *(.data .data.*)
    }

    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(4096);
    __stack_guard = .;
    . += 4096;
    __stack_bottom = .;
    . += 524288;
    __stack_top = .;
    __rw_end = .;

    .debug_abbrev   0 : { *(.debug_abbrev) }
    .debug_addr     0 : { *(.debug_addr) }
    .debug_aranges  0 : { *(.debug_aranges) }
    .debug_frame    0 : { *(.debug_frame) }
    .debug_info     0 : { *(.debug_info) }
    .debug_line     0 : { *(.debug_line) }
    .debug_line_str 0 : { *(.debug_line_str) }
    .debug_loc      0 : { *(.debug_loc) }
    .debug_loclists 0 : { *(.debug_loclists) }
    .debug_names    0 : { *(.debug_names) }
    .debug_ranges   0 : { *(.debug_ranges) }
    .debug_rnglists 0 : { *(.debug_rnglists) }
    .debug_str      0 : { *(.debug_str) }
    .debug_str_offsets 0 : { *(.debug_str_offsets) }
    .symtab         0 : { *(.symtab) }
    .strtab         0 : { *(.strtab) }
    .shstrtab       0 : { *(.shstrtab) }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note*)
        *(.ARM.exidx*)
    }
}

ASSERT((arm64_user_smoke_end - arm64_user_smoke_start) <= 16384,
       "arm64 user image (user_smoke.S or QUARK_USER_BLOB) exceeds 4 pages (16384 bytes)")
ASSERT((__text_start & 4095) == 0 && (__text_end & 4095) == 0 && __text_end > __text_start,
       "arm64 .text bounds must be 4 KiB-aligned and non-empty")
ASSERT((__rodata_start & 4095) == 0 && (__rodata_end & 4095) == 0 && __rodata_end > __rodata_start,
       "arm64 .rodata bounds must be 4 KiB-aligned and non-empty")
ASSERT((__ro_after_init_start & 4095) == 0 && (__ro_after_init_end & 4095) == 0 &&
       __ro_after_init_end > __ro_after_init_start,
       "arm64 .bss.ro_after_init bounds must be 4 KiB-aligned and non-empty")
ASSERT((__rw_start & 4095) == 0 && (__stack_guard & 4095) == 0 &&
       (__stack_bottom & 4095) == 0 && (__rw_end & 4095) == 0 && __rw_end > __rw_start,
       "arm64 RW/stack bounds must be 4 KiB-aligned and non-empty")
ASSERT(__rw_end <= 0x40800000,
       "arm64 kernel image exceeds 8 MiB fine-grained W^X window (0x40000000..0x40800000)")

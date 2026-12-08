ENTRY(_start)

SECTIONS {
    . = 0x80000000;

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
        *(.srodata .srodata.*)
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
        *(.sdata .sdata.*)
    }

    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.sbss .sbss.*)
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
        *(.riscv.attributes*)
    }
}

ASSERT((rv64_user_smoke_end - rv64_user_smoke_start) <= 4096,
       "rv64_user_smoke (including child worker) exceeds 1 page (4096 bytes)")
ASSERT((__text_start & 4095) == 0 && (__text_end & 4095) == 0 && __text_end > __text_start,
       "rv64 .text bounds must be 4 KiB-aligned and non-empty")
ASSERT((__rodata_start & 4095) == 0 && (__rodata_end & 4095) == 0 && __rodata_end > __rodata_start,
       "rv64 .rodata bounds must be 4 KiB-aligned and non-empty")
ASSERT((__ro_after_init_start & 4095) == 0 && (__ro_after_init_end & 4095) == 0 &&
       __ro_after_init_end > __ro_after_init_start,
       "rv64 .bss.ro_after_init bounds must be 4 KiB-aligned and non-empty")
ASSERT((__rw_start & 4095) == 0 && (__stack_guard & 4095) == 0 &&
       (__stack_bottom & 4095) == 0 && (__rw_end & 4095) == 0 && __rw_end > __rw_start,
       "rv64 RW/stack bounds must be 4 KiB-aligned and non-empty")
ASSERT(__rw_end <= 0x80800000,
       "rv64 kernel image exceeds 8 MiB fine-grained W^X window (0x80000000..0x80800000)")

ENTRY(_start)

SECTIONS {
    . = 0x00100000;

    .note.Xen : {
        KEEP(*(.note.Xen))
    }

    .text : ALIGN(4096) {
        KEEP(*(.text.boot))
        *(.text .text.*)
    }

    .rodata : ALIGN(4096) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(4096) {
        *(.got .got.*)
        *(.data .data.*)
    }

    .bss.boot_pt (NOLOAD) : ALIGN(4096) {
        KEEP(*(.bss.boot_pt))
    }

    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(4096);
    __stack_bottom = .;
    . += 524288;
    __stack_top = .;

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
        *(.note.gnu*)
    }
}

ASSERT((amd64_user_smoke_end - amd64_user_smoke_start) <= 4096,
       "amd64_user_smoke (including child worker) exceeds 1 page (4096 bytes)")

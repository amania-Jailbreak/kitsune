/*
 * Kitsune kernel linker script for QEMU `virt` (aarch64).
 *
 * QEMU's `virt` machine places the kernel image at RAM base + 0x80000.
 * RAM on virt starts at 0x4000_0000, so the load address is 0x4008_0000.
 * We use a single RWX PT_LOAD so the raw image can be booted directly with
 * `-kernel` (no paging / MMU setup required for the bootstrap stage).
 *
 * Written from scratch; licence: MIT OR Apache-2.0.
 */

ENTRY(_start)

SECTIONS
{
    . = 0x40080000;
    __kernel_start = .;

    .text : ALIGN(16) {
        __text_start = .;
        KEEP(*(.text.boot))     /* _start must be first */
        *(.text .text.*)
        __text_end = .;
    }

    .rodata : ALIGN(16) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        __rodata_end = .;
    }

    .data : ALIGN(16) {
        __data_start = .;
        *(.data .data.*)
        *(.got .got.*)
        __data_end = .;
    }

    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss.boot_stack)
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    }

    . = ALIGN(16);

    /* Kernel image ends here; boot stack is allocated explicitly in the
     * bootstrap assembly, outside of .bss so it cannot be zeroed by the
     * BSS-clearing loop. */
    __kernel_end = .;

    /* Keep this limit in sync with the identity window in mm/paging.rs.
     * Fail the build rather than boot with an identity-unmapped image tail. */
    ASSERT(__kernel_end <= (DEFINED(__kitsune_large_payload_ram) ? 0x44000000 : 0x41000000),
           "kernel image exceeds the selected identity RAM window (16 MiB default / 64 MiB opt-in)")

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
        *(.debug*)
    }
}

/*
 * Kitsune bootstrap (_start) for aarch64 QEMU `virt`.
 *
 * Entered at 0x4008_0000 with MMU off, caches off, EL1 (QEMU -kernel hands
 * control at EL1 for a bare-metal image). We:
 *   - mask DAIF
 *   - set SP to the top of a 64 KiB boot stack defined here
 *   - clear .bss
 *   - install VBAR_EL1 = __exception_vectors
 *   - branch to kernel_main (Rust, C ABI)
 *
 * Licence: MIT OR Apache-2.0.
 */

.section .text.boot, "ax"
.global _start
.type _start, %function
_start:
    /* 1. Mask all asynchronous exceptions (debug, SError, IRQ, FIQ). */
    msr daifset, #0xF

    /* 1b. Enable FP/SIMD at EL0 and EL1 (CPACR_EL1.FPEN = 0b11, bits 21:20).
     * The Rust compiler emits NEON instructions for bulk moves (memset/copies)
     * and for formatted output; without this every such access raises
     * EC=0x07 TRAP_SIMD_FP.
     *
     * The remaining EL0 controls (CNTKCTL_EL1.EL0PCTEN|EL0VCTEN and
     * SCTLR_EL1.DZE|UCT) are opt-ins that only matter once a user context runs,
     * so `arch::cpu::enable_el0_controls` sets them at the top of kernel_main. */
    mov x0, #(0x3 << 20)
    msr cpacr_el1, x0
    isb

    /* 2. Stack pointer. Use a dedicated 64 KiB stack in .bss-free region. */
    ldr x0, =__boot_stack_top
    mov sp, x0

    /* Make sure it is clearly defined (no stale exception context). */
    mov x29, #0
    mov x30, #0

    /* 3. Clear .bss (word-by-word). */
    ldr x0, =__bss_start
    ldr x1, =__bss_end
    add x1, x1, #7
    bic x1, x1, #7          /* round down to 8 bytes */
1:
    cmp x0, x1
    b.hs 2f
    str xzr, [x0], #8
    b 1b
2:

    /* 4. Install the exception vector table. */
    ldr x0, =__exception_vectors
    msr vbar_el1, x0
    isb

    /* 5. Hand off to Rust. */
    bl kernel_main

    /* kernel_main must not return; if it does, park the CPU. */
3:
    wfe
    b 3b

.size _start, . - _start

/* ------------- Boot stack (64 KiB), placed after the kernel image ------- */
.section .bss.boot_stack, "aw", %nobits
.balign 16
.global __boot_stack
__boot_stack:
    .space 65536
.global __boot_stack_top
__boot_stack_top:

.section .note.GNU-stack,"",%progbits

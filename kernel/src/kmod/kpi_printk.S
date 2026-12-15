/*
 * Variadic trampoline for the Linux KPI `printk` / `_printk` bridge.
 *
 * AArch64 transfers the first eight integer arguments in x0..x7, so a
 * Rust function cannot receive `_printk(fmt, ...)`. This stub spills x0..x7 to
 * a 32-bit-aligned scratch frame and calls the Rust formatter with
 * (fmt, &x1), because `x1` is where the first variadic argument lives.
 *
 * Frame layout (sp is 16-byte aligned, 144 = 9 * 16):
 *
 *   sp +  0 : saved x29
 *   sp +  8 : saved x30
 *   sp + 16 : argument register x0 (the format pointer)
 *   sp + 24 : argument register x1  <-- variadic arguments start here
 *   ...
 *   sp + 64 : argument register x7
 *
 * Floating-point variadic arguments (v0..v7) are not forwarded; a module that
 * prints a double gets a zero instead. The boot transcript says so.
 *
 * Licence: MIT OR Apache-2.0.
 */

    .text
    .global kpi_vprintk
    .type   kpi_vprintk, %function
    .balign 4
kpi_vprintk:
    stp x29, x30, [sp, #-144]!
    mov x29, sp
    stp x0, x1, [sp, #16]
    stp x2, x3, [sp, #32]
    stp x4, x5, [sp, #48]
    stp x6, x7, [sp, #64]
    add x1, sp, #24                 /* pointer to x1..x7 */
    bl  kpi_printk_impl             /* (fmt, args) */
    ldp x29, x30, [sp], #144
    ret
    .size kpi_vprintk, . - kpi_vprintk

    .section .note.GNU-stack,"",%progbits

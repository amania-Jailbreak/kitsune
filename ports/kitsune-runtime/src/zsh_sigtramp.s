// SPDX-License-Identifier: MIT OR Apache-2.0
.text
.p2align 2
.globl _kitsune_signal_trampoline
_kitsune_signal_trampoline:
    sub sp, sp, #32
    stp x4, x5, [sp,#0]
    str x1, [sp,#16]
    mov x9, x0
    mov x0, x2
    mov x1, x3
    mov x2, x4
    blr x9
    ldp x0, x2, [sp,#0]
    ldr x1, [sp,#16]
    mov x16, #184
    svc #0x80
    // Success never returns here. Terminate on a refused restoration rather
    // than continue with an unknown stack or spin in a user handler.
    mov x0, #74
    mov x16, #1
    svc #0x80
    brk #0

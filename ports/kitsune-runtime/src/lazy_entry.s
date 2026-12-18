// SPDX-License-Identifier: MIT OR Apache-2.0
// A Kitsune trampoline arrives with x16=index, x17=immutable context.
.text
.p2align 2
.globl _kitsune_lazy_entry
_kitsune_lazy_entry:
    sub sp, sp, #208
    stp x0, x1, [sp,#0]
    stp x2, x3, [sp,#16]
    stp x4, x5, [sp,#32]
    stp x6, x7, [sp,#48]
    stp x8, x30, [sp,#64]
    stp q0, q1, [sp,#80]
    stp q2, q3, [sp,#112]
    stp q4, q5, [sp,#144]
    stp q6, q7, [sp,#176]
    mov x0, x17
    mov x1, x16
    bl _kitsune_lazy_resolve
    mov x16, x0
    ldp q6, q7, [sp,#176]
    ldp q4, q5, [sp,#144]
    ldp q2, q3, [sp,#112]
    ldp q0, q1, [sp,#80]
    ldp x8, x30, [sp,#64]
    ldp x6, x7, [sp,#48]
    ldp x4, x5, [sp,#32]
    ldp x2, x3, [sp,#16]
    ldp x0, x1, [sp,#0]
    add sp, sp, #208
    br x16

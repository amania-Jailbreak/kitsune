// SPDX-License-Identifier: MIT OR Apache-2.0
.text
.p2align 2
.globl _start
_start:
    ldr x0, [sp]              // main Mach header
    ldr w1, [sp, #8]          // argc is the low word of the next slot
    add x2, sp, #16           // contiguous argv, then envp and apple
    b _bootstrap
.globl _ksys
_ksys:
    mov x16, x6              // syscall selector after up to six arguments
    svc #0x80
    cneg x0, x0, cs          // negative errno, otherwise unchanged
    ret

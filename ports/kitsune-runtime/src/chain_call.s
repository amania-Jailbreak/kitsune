// SPDX-License-Identifier: MIT OR Apache-2.0
.text
.p2align 2
.globl _chain_call
_chain_call:
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    svc #0x80
    cneg x0, x0, cs
    ret

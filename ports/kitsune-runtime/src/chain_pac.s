// SPDX-License-Identifier: MIT OR Apache-2.0
// Called only after native address-key PAC is advertised by the kernel.
.arch armv8.3-a
.text
.p2align 2
.globl _chain_sign_native
_chain_sign_native:
    cbz w2, 1f
    cmp w2, #1
    b.eq 2f
    cmp w2, #2
    b.eq 3f
    cmp w2, #3
    b.ne 5f
    pacdb x0, x1
    b 4f
1:  pacia x0, x1
    b 4f
2:  pacib x0, x1
    b 4f
3:  pacda x0, x1
4:  str x0, [x3]
    mov w0, #1
    ret
5:  mov w0, #0
    ret

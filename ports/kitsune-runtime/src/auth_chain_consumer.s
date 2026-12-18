// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent fixture consumer. X0=signed pointer, X1=slot, W2=diversity,
// W3=key index with bit 2 indicating address diversity.
.arch armv8.3-a
.text
.p2align 2
.globl _auth_read
_auth_read:
    uxth w2, w2
    tbz w3, #2, 1f
    // The blend replaces (not XORs or retains) the high halfword.
    and x1, x1, #0xffffffffffff
    orr x2, x1, x2, lsl #48
1:  and w3, w3, #3
    cbz w3, 2f
    cmp w3, #1
    b.eq 3f
    cmp w3, #2
    b.eq 4f
    autdb x0, x2
    ret
2:  autia x0, x2
    ret
3:  autib x0, x2
    ret
4:  autda x0, x2
    ret

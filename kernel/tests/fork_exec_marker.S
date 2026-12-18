/* SPDX-License-Identifier: MIT OR Apache-2.0 */
.section __DATA_CONST,__probe_pad
.quad 0x134679
.section __DATA,__marker
.p2align 3
.globl _same_va
_same_va:
#ifdef REPLACEMENT
.quad 0x123456789abcdef0
#else
.quad 0x1023456789abcdef
#endif

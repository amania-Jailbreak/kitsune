/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Identical link-time mutable virtual address in each fixture image. */
.section __DATA_CONST,__probe_pad
.quad 0x134679
.section __DATA,__marker
.p2align 3
.globl _shared_va_marker
_shared_va_marker:
.quad 0x1023456789abcdef

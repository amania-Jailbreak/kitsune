// SPDX-License-Identifier: MIT OR Apache-2.0
#include "abi.h"
.text
.p2align 2

// The C veneer is deliberately single-context. Keep the BSD carry flag
// immediately after the trap, before touching user-space errno.
.globl _open
_open:
#ifndef KITSUNE_TARGET_IO_FLAGS
    cbnz w1, unsupported_flags
#endif
    mov x2, #0
#ifdef KITSUNE_TARGET_IO_FLAGS
    // Darwin AArch64 passes the first variadic argument at SP.
    // Read the creation permissions only when O_CREAT (bit 9) is set.
    tbz w1, #9, 1f
    ldr w2, [sp]
1:
#endif
    mov x16, #RT_SYS_OPEN
    b io_trap
.globl _read
_read:
    mov x16, #RT_SYS_READ
    b io_trap
.globl _write
_write:
    mov x16, #RT_SYS_WRITE
    b io_trap
// FILE positioning is linked by the early startup profile as well as zsh.
.globl _lseek
_lseek:
    mov x16, #199
    b io_trap
.globl _close
_close:
    mov x16, #RT_SYS_CLOSE
io_trap:
    svc #0x80
    b.cc io_ok
errno_return:
    adrp x9, errno_cell@PAGE
    str w0, [x9, errno_cell@PAGEOFF]
    mov x0, #-1
io_ok:
    ret
unsupported_flags:
    mov w0, #RT_EINVAL
    b errno_return

.globl ___error
___error:
    adrp x0, errno_cell@PAGE
    add x0, x0, errno_cell@PAGEOFF
    ret

.globl __exit
__exit:
    mov x16, #RT_SYS_EXIT
    svc #0x80
1:  b 1b

.data
.p2align 2
errno_cell: .long 0

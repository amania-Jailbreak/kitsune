// SPDX-License-Identifier: MIT OR Apache-2.0
#include "abi.h"
.text
.p2align 2

// Keep the BSD carry flag immediately after the trap. Each explicitly bound
// context supplies its own errno cell through the Kitsune platform pointer.
.globl _open
_open:
    cbnz w1, unsupported_flags
    mov x2, #0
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
.globl _close
_close:
    mov x16, #RT_SYS_CLOSE
io_trap:
    svc #0x80
    b.cc io_ok
errno_return:
    mrs x9, tpidrro_el0
    cbz x9, no_errno_cell
    str w0, [x9]
no_errno_cell:
    mov x0, #-1
io_ok:
    ret
unsupported_flags:
    mov w0, #RT_EINVAL
    b errno_return

.globl ___error
___error:
    mrs x0, tpidrro_el0
    ret

.globl _kitsune_errno_attach
_kitsune_errno_attach:
    mrs x9, tpidrro_el0
    cbnz x9, attach_failed
    cbz x0, attach_failed
    tst x0, #3
    b.ne attach_failed
    mov w16, #RT_PLATFORM_MARKER
    mov x3, #RT_PLATFORM_INSTALL
    svc #0x80
    mrs x9, tpidrro_el0
    cmp x9, x0
    b.ne attach_failed
    str wzr, [x9]
    mov w0, #0
    ret
attach_failed:
    mov w0, #-1
    ret

.globl __exit
__exit:
    mov x16, #RT_SYS_EXIT
    svc #0x80
1:  b 1b

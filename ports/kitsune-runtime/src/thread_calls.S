// SPDX-License-Identifier: MIT OR Apache-2.0
#include "abi.h"
.text
.p2align 2
.globl _rt_clock
_rt_clock:
    mov x16, #-3
    svc #0x80
    ret

.globl _rt_timebase
_rt_timebase:
    mov x16, #-RT_TIMEBASE
    svc #0x80
    ret

.globl _rt_wait_until
_rt_wait_until:
    mov x16, #-RT_WAIT
    svc #0x80
    ret

.globl _rt_make_thread
_rt_make_thread:
    mov x3, #0
    mov x4, #0
    mov x16, #RT_CREATE_THREAD
    svc #0x80
    cneg x0, x0, cs
    ret

.globl _rt_end_thread
_rt_end_thread:
    mov x0, #0
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x16, #RT_END_THREAD
    svc #0x80
    mov x0, #90
    mov x16, #RT_SYS_EXIT
    svc #0x80
1:  b 1b

.globl _rt_thread_id
_rt_thread_id:
    mov x16, #RT_THREAD_ID
    svc #0x80
    csel x0, xzr, x0, cs
    ret

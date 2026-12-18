// SPDX-License-Identifier: MIT OR Apache-2.0
.text
.p2align 2
.macro v sym, trap
.globl \sym
\sym:
    mov x16,#\trap
    svc #0x80
    b.cs Lnet_errno
    ret
.endm
v _socket,97
v _connect,98
v _bind,104
v _getsockname,32
v _sendto,133
v _recvfrom,29
v _shutdown,134
v _setsockopt,105
v _getsockopt,118
.globl _send
_send:
    mov x4,xzr
    mov x5,xzr
    b _sendto
.globl _recv
_recv:
    mov x4,xzr
    mov x5,xzr
    b _recvfrom
Lnet_errno:
    stp x19,x30,[sp,#-16]!
    mov w19,w0
    bl ___error
    str w19,[x0]
    ldp x19,x30,[sp],#16
    mov x0,#-1
    ret

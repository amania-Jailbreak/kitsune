// SPDX-License-Identifier: MIT OR Apache-2.0
// Original position-independent test page; Darwin arm64 BSD SVC ABI.
.section .rodata.hfs_el0,"a",@progbits
.balign 4
.global kitsune_hfs_el0_begin
.global kitsune_hfs_el0_end
kitsune_hfs_el0_begin:
    // The expected boot policy is supplied in x0, not inferred from the result.
    mov x21,x0
    sub sp,sp,#16
    mov x20,#10
    adr x0,0f
    mov x1,#0
    mov x2,#0
    mov x16,#5
    svc #0x80
    b.cs 9f
    mov x19,x0
    mov x20,#11
    adr x1,1f
    mov x2,#3
    mov x16,#4
    svc #0x80
    b.cc 9f
    cmp x0,#9
    b.ne 9f
    mov x20,#12
    mov x0,x19
    mov x16,#6
    svc #0x80
    b.cs 9f

    mov x20,#13
    adr x0,0f
    mov x1,#1
    mov x2,#0
    mov x16,#5
    svc #0x80
    cbnz x21,2f
    b.cc 9f
    cmp x0,#30
    b.ne 9f
    b 8f
2:
    b.cs 9f
    mov x19,x0
    mov x20,#14
    mov x1,sp
    mov x2,#1
    mov x16,#3
    svc #0x80
    b.cc 9f
    cmp x0,#9
    b.ne 9f
    mov x20,#15
    mov x0,x19
    mov x1,#512
    mov x2,#0
    mov x16,#199
    svc #0x80
    b.cs 9f
    cmp x0,#512
    b.ne 9f
    // Prove a rejected range leaves the shared offset ready for the good write.
    mov x20,#16
    mov x0,x19
    adr x1,1f
    mov x2,#4
    mov x16,#4
    svc #0x80
    b.cc 9f
    cmp x0,#22
    b.ne 9f
    mov x20,#17
    mov x0,x19
    adr x1,1f
    mov x2,#3
    mov x16,#4
    svc #0x80
    b.cs 9f
    cmp x0,#3
    b.ne 9f
    mov x20,#18
    mov x0,x19
    mov x1,#0
    mov x2,#1
    mov x16,#199
    svc #0x80
    b.cs 9f
    cmp x0,#515
    b.ne 9f
    mov x20,#19
    mov x0,x19
    mov x16,#6
    svc #0x80
    b.cs 9f

    // The transaction consumed the only boot write capability.
    mov x20,#25
    adr x0,0f
    mov x1,#1
    mov x2,#0
    mov x16,#5
    svc #0x80
    b.cc 9f
    cmp x0,#30
    b.ne 9f

    mov x20,#20
    adr x0,0f
    mov x1,#0
    mov x2,#0
    mov x16,#5
    svc #0x80
    b.cs 9f
    mov x19,x0
    mov x20,#21
    mov x1,#510
    mov x2,#0
    mov x16,#199
    svc #0x80
    b.cs 9f
    cmp x0,#510
    b.ne 9f
    mov x20,#22
    mov x0,x19
    mov x1,sp
    mov x2,#5
    mov x16,#3
    svc #0x80
    b.cs 9f
    cmp x0,#5
    b.ne 9f
    mov x20,#23
    ldr w0,[sp]
    movz w1,#0x4b4b
    movk w1,#0x4656,lsl #16
    cmp w0,w1
    b.ne 9f
    ldrb w0,[sp,#4]
    cmp w0,#0x53
    b.ne 9f
    mov x20,#24
    mov x0,x19
    mov x16,#6
    svc #0x80
    b.cs 9f
8:  mov x20,#0
9:  mov x0,x20
    mov x16,#1
    svc #0x80
    brk #0
0:  .asciz "/sentinel.txt"
1:  .ascii "VFS!"
.balign 4
kitsune_hfs_el0_end:

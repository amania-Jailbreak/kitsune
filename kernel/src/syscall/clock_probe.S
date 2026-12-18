/* EL0 Mach clock integration fixture. Licence: MIT OR Apache-2.0. */
.section .rodata.wait_probe, "a"
.balign 4
.global wait_probe_start, wait_probe_peer, wait_probe_end
wait_probe_start:
    mov x19, x0
    mov x20, x1
    mov x16, #-{timebase}
    svc #0x80
    str x0, [x19, #8]
    mov x0, #0
    mov x16, #-{timebase}
    svc #0x80
    str x0, [x19, #16]
    mov x0, #0
    mov x16, #-{wait}
    svc #0x80
    str x0, [x19, #24]

    mrs x9, cntpct_el0
    add x0, x9, x20
    stp x9, x0, [x19, #32]
    cmp xzr, xzr
    mov x16, #-{wait}
    svc #0x80
    mrs x9, cntpct_el0
    stp x0, x9, [x19, #48]
    mrs x9, nzcv
    str x9, [x19, #64]
    mov x0, #0
    mov x16, #1
    svc #0x80
1:  b 1b
wait_probe_peer:
    mov x9, #1
    mrs x10, cntpct_el0
    stp x9, x10, [x0, #72]
    mov x16, #361
    svc #0x80
2:  b 2b
wait_probe_end:
.text
.section .note.GNU-stack,"",%progbits

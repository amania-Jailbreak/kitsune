// SPDX-License-Identifier: MIT OR Apache-2.0
// Darwin arm64 sigjmp_buf has 196 bytes, alignment 4. The private layout
// below uses 184 bytes and is consumed only by this matching pair.
//
//    0..87 : x19-x29
//   88..103: caller return address and entry stack pointer
//  104..167: low 64 bits of v8-v15 (callee-saved AAPCS64 lanes)
//  168..175: FPCR and FPSR
//  176..179: optional saved Darwin sigset_t, initialized by real BSD #48
//  180..183: context tag, includes whether saved signal mask is meaningful
//
// A live frame in the originating task/thread is required. No mixing with
// another libc or arm64e context authentication. Raw PLT register x18
// is neither read, written nor serialized; it is platform-reserved.

.text
.p2align 2
.globl _sigsetjmp
_sigsetjmp:
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]
    stp d8, d9, [x0, #104]
    stp d10, d11, [x0, #120]
    stp d12, d13, [x0, #136]
    stp d14, d15, [x0, #152]
    mrs x9, fpcr
    mrs x10, fpsr
    stp w9, w10, [x0, #168]
    str wzr, [x0, #176]
    mov w9, #0x6a70
    movk w9, #0x4b53, lsl #16
    str w9, [x0, #180]
    cbz w1, Lsave_return
    // The raw signal syscall preserves all GPRs except its result x0.
    mov x10, x0
    add x2, x0, #176
    mov w0, #3
    mov x1, xzr
    mov x16, #48
    svc #0x80
    b.cs Ljump_failed
    ldr w9, [x10, #180]
    orr w9, w9, #1
    str w9, [x10, #180]
Lsave_return:
    mov w0, wzr
    ret

.p2align 2
.globl _siglongjmp
_siglongjmp:
    ldr w9, [x0, #180]
    mov w10, #0x6a70
    movk w10, #0x4b53, lsl #16
    bic w11, w9, #1
    cmp w11, w10
    b.ne Ljump_failed
    mov x10, x0
    mov w11, w1
    tbz w9, #0, Lrestore_registers
    add x1, x10, #176
    mov w0, #3
    mov x2, xzr
    mov x16, #48
    svc #0x80
    b.cs Ljump_failed
Lrestore_registers:
    cmp w11, #0
    csinc w0, w11, wzr, ne
    ldp w9, w12, [x10, #168]
    msr fpcr, x9
    msr fpsr, x12
    ldp d8, d9, [x10, #104]
    ldp d10, d11, [x10, #120]
    ldp d12, d13, [x10, #136]
    ldp d14, d15, [x10, #152]
    ldr x9, [x10, #96]
    ldp x29, x30, [x10, #80]
    ldp x27, x28, [x10, #64]
    ldp x25, x26, [x10, #48]
    ldp x23, x24, [x10, #32]
    ldp x21, x22, [x10, #16]
    ldp x19, x20, [x10, #0]
    mov sp, x9
    ret

Ljump_failed:
    // There's no error return from a valid sigsetjmp/siglongjmp pair.
    // Never continue after a denied mask operation or bad snapshot tag.
    mov w0, #125
    mov x16, #1
    svc #0x80
    brk #0

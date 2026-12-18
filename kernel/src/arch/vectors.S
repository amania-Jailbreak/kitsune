/*
 * Kitsune EL1 exception vector table (aarch64).
 *
 * 16 entries * 128 bytes, table aligned to 2048. VBAR_EL1 = __exception_vectors.
 *
 * Each entry stashes the guest's x0..x3 on the kernel stack, passes (kind,
 * origin) in x0/x1 and hops to `exc_common`, which saves an arm_saved_state64
 * frame (288 bytes) and calls
 *   rust_exception_handler(frame: *mut ArmSavedState64, kind: u32, origin: u32)
 *
 * Frame layout (arm_saved_state64, src/arch/saved_state.rs):
 *    0   x0..x28    (29 * 8 = 232 bytes)
 *  232   fp (x29), 240 lr (x30)
 *  248   sp,       256 pc
 *  264   cpsr(u32),268 reserved(u32)
 *  272   far,      280 esr
 *  total = 288 bytes
 *
 * Stack usage below the frame:
 *   +288  kind (u32) / origin (u32) / pad        (16 bytes)
 *   +304  separate SIMD/FP state (528 bytes)
 *   +832  padding (32 bytes)
 *   +864  stashed guest x0..x3 (32 bytes)
 *   FRAME_SIZE = 864 (16-byte aligned)
 *
 * SP handling:
 *   - origin 2/3 (lower EL, AArch64/AArch32): the interrupted context is EL0,
 *     its stack pointer lives in SP_EL0. On exception entry from a lower EL the
 *     CPU selects SP_EL1, so the frame and the stash live on the kernel stack;
 *     SP_EL0 is saved into frame.sp and restored before eret.
 *   - origin 0 (current EL, SP0):  interrupted context uses SP_EL0 -> save it.
 *   - origin 1 (current EL, SPx):  interrupted uses SP_EL1 -> save sp+frame.
 *
 * No register is used as scratch for the guest GPRs, so every user register
 * (including x27/x28) survives a syscall unchanged.
 *
 * User-exit trampoline:
 *   If the C handler sets `user_exit_requested`, exc_common does NOT eret to
 *   user; it longjmps back into the kernel launcher using the jmp_buf that
 *   enter_user saved (`user_jmpbuf`), handing control back to the caller.
 *
 * Licence: MIT OR Apache-2.0.
 */

.equ FRAME_SIZE, 336 + {simd_size}
.equ SIMD_VECTOR_BYTES, {vector_bytes}
.equ OFF_SIMD, 304
.equ STASH_SIZE, 32
.equ OFF_SP,     248
.equ OFF_PC,     256
.equ OFF_CPSR,   264
.equ OFF_ESR,    280
.equ OFF_FAR,    272
.equ OFF_KIND,   288
.equ OFF_ORIGIN, 292

.macro ventry label
    .balign 0x80
    b \label
.endm

.section .text
.balign 2048
.global __exception_vectors
.type __exception_vectors, %function
__exception_vectors:

/* idx 0..3 : Current EL, SP0 */
ventry vec_sync_cur_sp0
ventry vec_irq_cur_sp0
ventry vec_fiq_cur_sp0
ventry vec_serr_cur_sp0
/* idx 4..7 : Current EL, SPx */
ventry vec_sync_cur_spx
ventry vec_irq_cur_spx
ventry vec_fiq_cur_spx
ventry vec_serr_cur_spx
/* idx 8..11 : Lower EL, AArch64 */
ventry vec_sync_lower_a64
ventry vec_irq_lower_a64
ventry vec_fiq_lower_a64
ventry vec_serr_lower_a64
/* idx 12..15 : Lower EL, AArch32 */
ventry vec_sync_lower_a32
ventry vec_irq_lower_a32
ventry vec_fiq_lower_a32
ventry vec_serr_lower_a32

.size __exception_vectors, . - __exception_vectors

/*
 * Trampolines. Push the guest's x0..x3 on the (kernel) stack, then pass kind in
 * x0, origin in x1 and branch to exc_common. The guest registers are read back
 * from the stash, so nothing is lost.
 */
.macro make_entry kind, origin
    .balign 4
    /* Pre-decrement pushes: the last push lands lowest, so push x2/x3 first to
     * leave [sp] = x0/x1 and [sp+16] = x2/x3. */
    stp x2, x3, [sp, #-16]!
    stp x0, x1, [sp, #-16]!
    mov x0, #\kind
    mov x1, #\origin
    b   exc_common
.endm

vec_sync_cur_sp0:   make_entry 0, 0
vec_irq_cur_sp0:    make_entry 1, 0
vec_fiq_cur_sp0:    make_entry 2, 0
vec_serr_cur_sp0:   make_entry 3, 0

vec_sync_cur_spx:   make_entry 0, 1
vec_irq_cur_spx:    make_entry 1, 1
vec_fiq_cur_spx:    make_entry 2, 1
vec_serr_cur_spx:   make_entry 3, 1

vec_sync_lower_a64: make_entry 0, 2
vec_irq_lower_a64:  make_entry 1, 2
vec_fiq_lower_a64:  make_entry 2, 2
vec_serr_lower_a64: make_entry 3, 2

vec_sync_lower_a32: make_entry 0, 3
vec_irq_lower_a32:  make_entry 1, 3
vec_fiq_lower_a32:  make_entry 2, 3
vec_serr_lower_a32: make_entry 3, 3

/* -------------------------------------------------------------------------
 * exc_common: save frame, call handler, restore, eret.
 * On entry: x0=kind, x1=origin, [sp..sp+32) = guest x0..x3.
 * ------------------------------------------------------------------------- */
exc_common:
    sub sp, sp, #FRAME_SIZE

    str w0, [sp, #OFF_KIND]
    str w1, [sp, #OFF_ORIGIN]

    /* Guest x0..x3 come from the stash the vector stub pushed. The offset is an
     * immediate, so no guest register is used as scratch: x9 below is the
     * guest's own value, not a pointer into the frame. */
    add x0, sp, #FRAME_SIZE
    ldp x2, x3, [x0, #16]
    ldp x0, x1, [x0]

    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    str x26,      [sp, #208]
    stp x27, x28, [sp, #216]

    /* fp, lr */
    stp x29, x30, [sp, #232]

    /* Save the interrupted stack pointer into frame.sp.
     * origin 2/3 (lower EL) or origin 0 (current EL, SP0): SP_EL0.
     * origin 1 (current EL, SPx): SP_EL1 == sp + FRAME_SIZE + STASH_SIZE. */
    ldr w2, [sp, #OFF_ORIGIN]
    cbz w2, 1f                  /* origin==0 -> SP_EL0 */
    cmp w2, #1
    b.eq 2f                     /* origin==1 -> SP + FRAME + STASH */
    /* origin==2 or 3: lower EL -> SP_EL0 */
1:
    mrs x2, sp_el0
    b 3f
2:
    add x2, sp, #(FRAME_SIZE + STASH_SIZE)
3:
    mrs x3, elr_el1
    stp x2, x3, [sp, #OFF_SP]   /* sp, pc */

    mrs x4, spsr_el1
    str w4, [sp, #OFF_CPSR]
    str wzr, [sp, #268]  /* reserved at 268 */

    mrs x5, far_el1
    mrs x6, esr_el1
    stp x5, x6, [sp, #OFF_FAR]

    /* Save every full-width register and both status/control registers. */
    add x3, sp, #OFF_SIMD
    stp q0, q1, [x3, #0]
    stp q2, q3, [x3, #32]
    stp q4, q5, [x3, #64]
    stp q6, q7, [x3, #96]
    stp q8, q9, [x3, #128]
    stp q10, q11, [x3, #160]
    stp q12, q13, [x3, #192]
    stp q14, q15, [x3, #224]
    stp q16, q17, [x3, #256]
    stp q18, q19, [x3, #288]
    stp q20, q21, [x3, #320]
    stp q22, q23, [x3, #352]
    stp q24, q25, [x3, #384]
    stp q26, q27, [x3, #416]
    stp q28, q29, [x3, #448]
    stp q30, q31, [x3, #480]
    mrs x4, fpcr
    mrs x5, fpsr
    str x4, [x3, #SIMD_VECTOR_BYTES]
    str x5, [x3, #(SIMD_VECTOR_BYTES + 8)]

    /* Pass the separate aligned SIMD context to the handler. */
    mov x0, sp
    ldr w1, [sp, #OFF_KIND]
    ldr w2, [sp, #OFF_ORIGIN]
    bl rust_exception_handler

    /* Only a return from a lower EL can request the user->kernel handoff. */
    ldr w0, [sp, #OFF_ORIGIN]
    cmp w0, #2
    b.lo resume_interrupted
    ldr w0, [sp, #OFF_KIND]
    cmp w0, #1
    b.eq resume_interrupted
    ldr x0, =user_exit_requested
    ldr w0, [x0]
    cbnz w0, user_exit_path

resume_interrupted:
    /* ---- Resume the interrupted context ---- */
    ldr w4, [sp, #OFF_CPSR]
    ldr x3, [sp, #OFF_PC]
    msr spsr_el1, x4
    msr elr_el1, x3

    /* For lower-EL returns, restore SP_EL0 from the saved frame. x9 is the
     * scratch here; the guest's own x9 is loaded from the frame just below, so
     * no user register is destroyed on the way out. */
    ldr w9, [sp, #OFF_ORIGIN]
    cmp w9, #2
    b.lo 4f                     /* origins 0,1: not a lower-EL return */
    ldr x9, [sp, #OFF_SP]
    msr sp_el0, x9
4:

    /* Restore the selected context after all handler calls have returned. */
    add x3, sp, #OFF_SIMD
    ldr x4, [x3, #SIMD_VECTOR_BYTES]
    ldr x5, [x3, #(SIMD_VECTOR_BYTES + 8)]
    msr fpcr, x4
    msr fpsr, x5
    ldp q0, q1, [x3, #0]
    ldp q2, q3, [x3, #32]
    ldp q4, q5, [x3, #64]
    ldp q6, q7, [x3, #96]
    ldp q8, q9, [x3, #128]
    ldp q10, q11, [x3, #160]
    ldp q12, q13, [x3, #192]
    ldp q14, q15, [x3, #224]
    ldp q16, q17, [x3, #256]
    ldp q18, q19, [x3, #288]
    ldp q20, q21, [x3, #320]
    ldp q22, q23, [x3, #352]
    ldp q24, q25, [x3, #384]
    ldp q26, q27, [x3, #416]
    ldp q28, q29, [x3, #448]
    ldp q30, q31, [x3, #480]

    /* Restore GPRs. */
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldr x26,      [sp, #208]
    ldp x27, x28, [sp, #216]
    ldp x29, x30, [sp, #232]
    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]

    add sp, sp, #(FRAME_SIZE + STASH_SIZE)
    eret

/* -------------------------------------------------------------------------
 * user_exit_path: the user program called exit(); abandon the exception frame
 * and return to the kernel launcher via the saved jmp_buf.
 * ------------------------------------------------------------------------- */
user_exit_path:
    /* Consume the request so later exceptions do not re-trigger the handoff. */
    ldr x9, =user_exit_requested
    str wzr, [x9]

    /* Longjmp back into the kernel launcher: restore the callee-saved
     * registers, the kernel stack pointer and the kernel link register that
     * enter_user saved, then return. */
    ldr x6, =user_jmpbuf
    ldp x19, x20, [x6, #8]
    ldp x21, x22, [x6, #24]
    ldp x23, x24, [x6, #40]
    ldp x25, x26, [x6, #56]
    ldp x27, x28, [x6, #72]
    ldp x29, x30, [x6, #88]
    ldp d8, d9, [x6, #104]
    ldp d10, d11, [x6, #120]
    ldp d12, d13, [x6, #136]
    ldp d14, d15, [x6, #152]
    ldp x7, x8, [x6, #168]
    msr fpcr, x7
    msr fpsr, x8
    ldr x7, [x6, #0]            /* kernel SP */
    mov sp, x7
    mov x0, #0
    ret

.size exc_common, . - exc_common

/* Globals used by the C handler / launcher. */
.bss
.balign 8
.global user_exit_requested
user_exit_requested:
    .space 4
.global user_exit_code
user_exit_code:
    .space 4
.global user_jmpbuf
user_jmpbuf:
    .space 184          /* integer jmpbuf, D8..D15, FPCR, FPSR */

.text
.section .note.GNU-stack,"",%progbits

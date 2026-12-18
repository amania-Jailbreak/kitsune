/*
 * enter_user: drop from EL1 to EL0 and start executing the user program.
 *
 * C signature:
 *   void enter_user(u64 entry, u64 user_sp, u64 argc,
 *                   u64 argv, u64 envp, u64 apple);
 *   x0=entry, x1=user_sp, x2=argc, x3=argv, x4=envp, x5=apple
 *
 * We remember the current kernel stack pointer and the resume function so that
 * an `exit` syscall can abandon the user context and come back here. Then we
 * set up EL0 state and eret.
 *
 * User register contract (arm64_process_entry):
 *   SP = initial_user_sp, x0=argc, x1=argv, x2=envp, x3=apple, x4..x7=0,
 *   PC=entry, PSTATE=EL0t (SPSR=0).
 *
 * Licence: MIT OR Apache-2.0.
 */

.section .text
.global enter_user
.type enter_user, %function
enter_user:
    /* Save a kernel jmp_buf so `exit` can longjmp back here: sp, x19..x28,
     * x29 and x30 (the return address into the Rust launcher). */
    ldr x6, =user_jmpbuf
    mov x7, sp
    str x7, [x6, #0]
    stp x19, x20, [x6, #8]
    stp x21, x22, [x6, #24]
    stp x23, x24, [x6, #40]
    stp x25, x26, [x6, #56]
    stp x27, x28, [x6, #72]
    stp x29, x30, [x6, #88]
    stp d8, d9, [x6, #104]
    stp d10, d11, [x6, #120]
    stp d12, d13, [x6, #136]
    stp d14, d15, [x6, #152]
    mrs x7, fpcr
    mrs x8, fpsr
    stp x7, x8, [x6, #168]

    /* The initial user context owns zero SIMD/FP state. */
    msr fpcr, xzr
    msr fpsr, xzr
    movi v0.16b, #0
    movi v1.16b, #0
    movi v2.16b, #0
    movi v3.16b, #0
    movi v4.16b, #0
    movi v5.16b, #0
    movi v6.16b, #0
    movi v7.16b, #0
    movi v8.16b, #0
    movi v9.16b, #0
    movi v10.16b, #0
    movi v11.16b, #0
    movi v12.16b, #0
    movi v13.16b, #0
    movi v14.16b, #0
    movi v15.16b, #0
    movi v16.16b, #0
    movi v17.16b, #0
    movi v18.16b, #0
    movi v19.16b, #0
    movi v20.16b, #0
    movi v21.16b, #0
    movi v22.16b, #0
    movi v23.16b, #0
    movi v24.16b, #0
    movi v25.16b, #0
    movi v26.16b, #0
    movi v27.16b, #0
    movi v28.16b, #0
    movi v29.16b, #0
    movi v30.16b, #0
    movi v31.16b, #0

    /* Clear any stale exit request. */
    ldr x6, =user_exit_requested
    str wzr, [x6]
    ldr x6, =user_exit_code
    str wzr, [x6]

    /* Program the EL0 entry state. */
    msr elr_el1, x0             /* entry PC */
    msr sp_el0, x1              /* user stack pointer */

    /* SPSR_EL1 = 0 => EL0t, all interrupts enabled (DAIF=0). */
    mov x6, #0
    msr spsr_el1, x6

    /* Move user args into place: x0=argc, x1=argv, x2=envp, x3=apple. */
    mov x8, x2                  /* argc */
    mov x9, x3                  /* argv */
    mov x10, x4                 /* envp */
    mov x11, x5                 /* apple */
    mov x0, x8
    mov x1, x9
    mov x2, x10
    mov x3, x11
    mov x4, #0
    mov x5, #0
    mov x6, #0
    mov x7, #0

    /* Ensure all state is visible, then drop to EL0. */
    dsb sy
    isb
    eret
.size enter_user, . - enter_user

.section .note.GNU-stack,"",%progbits

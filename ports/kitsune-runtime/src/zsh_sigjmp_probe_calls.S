// SPDX-License-Identifier: MIT OR Apache-2.0
// Eagerly bound tail-branches preserve the caller's stack and return address.
.text
.globl _jmp_save
_jmp_save:
    adrp x9, Lsave_pointer@PAGE
    ldr x9, [x9,Lsave_pointer@PAGEOFF]
    br x9
.globl _jmp_restore
_jmp_restore:
    adrp x9, Lrestore_pointer@PAGE
    ldr x9, [x9,Lrestore_pointer@PAGEOFF]
    br x9
.data
.p2align 3
Lsave_pointer:
    .quad _sigsetjmp
Lrestore_pointer:
    .quad _siglongjmp

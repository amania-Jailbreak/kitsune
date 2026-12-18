// SPDX-License-Identifier: MIT OR Apache-2.0
// Original Kitsune veneers for implemented BSD operations. The callbacks
// obey the carry/positive-errno convention in the Kitsune syscall specs.
// Child-only exec and PID1-only fork return the kernel's ENOTSUP elsewhere.
.text
.p2align 2

.macro direct name, nr
.globl \name
\name:
    mov x16, #\nr
    svc #0x80
    ret
.endm

direct _getpid, 20
direct _getppid, 39
direct _getuid, 24
direct _geteuid, 25
direct _getgid, 47
direct _getegid, 43

.macro fallible name, nr
.globl \name
\name:
    mov x16, #\nr
    svc #0x80
    b.cs Lerrno
    ret
.endm

fallible _chdir, 12
fallible _fchdir, 13
fallible _execve, 59
fallible _readlink, 58
fallible _lseek, 199
fallible _getpgrp, 81
fallible _setpgid, 82

.globl _fork
_fork:
    mov x16, #2
    svc #0x80
    b.cs Lerrno
    // The raw ARM64 trap returns a PID in both frames; x1 is the child
    // discriminator. C keeps the parent's PID and returns zero to the child.
    cmp x1, #0
    csel x0, x0, xzr, eq
    ret

Lerrno:
    stp x19, x30, [sp, #-16]!
    mov w19, w0
    bl ___error
    str w19, [x0]
    ldp x19, x30, [sp], #16
    mov x0, #-1
    ret

// Narrow internal veneer: no claim to implement unrelated fcntl commands.
.globl _kitsune_fd_getpath
_kitsune_fd_getpath:
    mov x2, x1
    mov x1, #50
    mov x16, #92
    svc #0x80
    cneg x0, x0, cs
    ret

fallible _dup, 41
fallible _dup2, 90

.globl _fcntl
_fcntl:
    mov x2, #0
    cmp w1, #0
    b.eq Lfcntl_arg
    cmp w1, #2
    b.eq Lfcntl_arg
    cmp w1, #4
    b.eq Lfcntl_arg
    cmp w1, #50
    b.ne Lfcntl_call
Lfcntl_arg:
    // Darwin ARM64 variadic arguments are stack-passed.
    ldr x2, [sp]
Lfcntl_call:
    mov x16, #92
    svc #0x80
    b.cs Lerrno
    ret

.globl _pipe
_pipe:
    cbz x0, Lpipe_bad_pointer
    mov x9, x0
    mov x16, #42
    svc #0x80
    b.cs Lerrno
    stp w0, w1, [x9]
    mov x0, #0
    ret
Lpipe_bad_pointer:
    mov w0, #14
    b Lerrno

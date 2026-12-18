// SPDX-License-Identifier: MIT OR Apache-2.0
// Raw, stateless use of Kitsune's checked virtio-backed BSD entropy trap.
// No deterministic, time-based, or zero substitute on a backend failure.
typedef __SIZE_TYPE__ Size;
typedef __UINT32_TYPE__ U32;
extern int *__error(void);
extern __attribute__((noreturn)) void _exit(int);
int getentropy(void *out, Size n) {
    register unsigned long x0 __asm__("x0")=(unsigned long)out;
    register unsigned long x1 __asm__("x1")=n;
    register unsigned long x16 __asm__("x16")=500;
    unsigned failed;
    __asm__ volatile("svc #0x80\ncset %w[out],cs"
        : [out] "=r"(failed), "+r"(x0) : "r"(x1), "r"(x16) : "cc", "memory");
    if (!failed) return 0;
    *__error()=(int)x0;
    return -1;
}
U32 arc4random(void) {
    U32 value;
    if (getentropy(&value,sizeof(value)) != 0) _exit(134);
    return value;
}

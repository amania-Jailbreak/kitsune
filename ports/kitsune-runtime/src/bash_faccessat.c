// SPDX-License-Identifier: MIT OR Apache-2.0
extern int *__error(void);
int faccessat(int fd,const char *path,int mode,int flags) {
    typedef unsigned long Word;
    register Word x0 __asm__("x0")=(unsigned int)fd;
    register Word x1 __asm__("x1")=(Word)path;
    register Word x2 __asm__("x2")=(unsigned int)mode;
    register Word x3 __asm__("x3")=(unsigned int)flags;
    register Word x16 __asm__("x16")=466;
    unsigned failure;
    __asm__ volatile("svc #0x80\n\tcset %w[bad], cs"
        : "+r"(x0), [bad] "=&r"(failure)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x16) : "cc","memory");
    if (!failure) return (int)x0;
    *__error()=(int)x0;
    return -1;
}

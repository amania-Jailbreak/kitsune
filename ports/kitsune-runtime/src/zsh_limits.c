// SPDX-License-Identifier: MIT OR Apache-2.0
// Darwin arm64 read-only process limit veneer.
typedef struct { unsigned long long current, maximum; } Limits;
_Static_assert(sizeof(Limits) == 16 && _Alignof(Limits) == 8
    && __builtin_offsetof(Limits, maximum) == 8, "Darwin rlimit");
extern int *__error(void);

int getrlimit(int resource, Limits *limits) {
    register unsigned long x0 __asm__("x0") = (unsigned int)resource;
    register unsigned long x1 __asm__("x1") = (unsigned long)limits;
    register unsigned long x16 __asm__("x16") = 194;
    unsigned failed;
    __asm__ volatile("svc #0x80\n\tcset %w[failed], cs"
        : "+r"(x0), [failed] "=&r"(failed)
        : "r"(x1), "r"(x16)
        : "cc", "memory");
    if (!failed) return (int)x0;
    *__error() = (int)x0;
    return -1;
}

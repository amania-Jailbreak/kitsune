// SPDX-License-Identifier: MIT OR Apache-2.0
typedef __UINTPTR_TYPE__ Guard;
_Static_assert(sizeof(Guard)==8, "Darwin arm64 guard width");

/* Compiler ABI: these public C names acquire a Mach-O leading underscore. */
volatile Guard __stack_chk_guard;

static unsigned long trap(unsigned long number, unsigned long a,
                          unsigned long b, unsigned long c, unsigned *failed) {
    register unsigned long x0 __asm__("x0")=a;
    register unsigned long x1 __asm__("x1")=b;
    register unsigned long x2 __asm__("x2")=c;
    register unsigned long x16 __asm__("x16")=number;
    unsigned error;
    __asm__ volatile("svc #0x80\ncset %w[out],cs"
        : [out] "=r"(error), "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x16) : "cc", "memory");
    *failed=error;
    return x0;
}

__attribute__((visibility("hidden")))
int kitsune_seed_stack_guard(void) {
    if (__stack_chk_guard) return -1;
    volatile Guard sample=0;
    for (unsigned attempt=0;attempt<3;attempt++) {
        unsigned failed;
        (void)trap(500,(unsigned long)&sample,sizeof(sample),0,&failed);
        if (failed) {
            sample=0;
            return -1;
        }
        if (sample) {
            __stack_chk_guard=sample;
            sample=0;
            return 0;
        }
    }
    return -1;
}

__attribute__((noreturn))
void __stack_chk_fail(void) {
    static const char message[]="kitsune libc: stack protection failure\n";
    unsigned ignored;
    (void)trap(4,2,(unsigned long)message,sizeof(message)-1,&ignored);
    (void)trap(1,134,0,0,&ignored);
    for (;;) __asm__ volatile("brk #0");
}

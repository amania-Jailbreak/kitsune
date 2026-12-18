/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original timer-driven job; stays resident without spinning. */
typedef unsigned long u64;
static u64 call(long number, u64 a, u64 b, u64 c) {
    register u64 x0 __asm__("x0") = a;
    register u64 x1 __asm__("x1") = b;
    register u64 x2 __asm__("x2") = c;
    register long x16 __asm__("x16") = number;
    __asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x16) : "cc", "memory");
    return x0;
}
static u64 counter(void) {
    u64 ticks;
    __asm__ volatile("isb\n\tmrs %0, cntpct_el0" : "=r"(ticks) : : "memory");
    return ticks;
}
__attribute__((noreturn)) void background_service(void) {
    static const char begin[] = "[background-service] entered; sleeping on hardware clock\n";
    static const char woke[] = "[background-service] resumed after its own hardware deadline\n";
    u64 freq;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    const u64 period = (freq & 0xffffffffUL) / 5;
    if (period && call(20, 0, 0, 0) > 1 && call(39, 0, 0, 0) == 1) {
        (void)call(4, 2, (u64)begin, sizeof(begin) - 1);
        unsigned reported = 0;
        for (;;) {
            const u64 deadline = counter() + period;
            if (call(-90, deadline, 0, 0) || counter() < deadline)
                break;
            if (!reported++) {
                (void)call(4, 2, (u64)woke, sizeof(woke) - 1);
                reported = 1;
            }
        }
    }
    (void)call(1, 94, 0, 0);
    __builtin_trap();
}

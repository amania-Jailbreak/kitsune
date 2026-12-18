/* SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef struct { long sec, ns; } Clock;
extern unsigned sleep(unsigned);
extern int clock_gettime(int, Clock *);
extern long write(int, const void *, unsigned long);
static __typeof__(&sleep) volatile tested_sleep=sleep;
static __typeof__(&clock_gettime) volatile tested_clock=clock_gettime;
static __typeof__(&write) volatile tested_write=write;
static int verify(void) {
    Clock a, b;
    if (tested_sleep(0) || tested_clock(8, &a)) return 1;
    if (tested_sleep(1) || tested_clock(8, &b)) return 2;
    long ns = (b.sec-a.sec)*1000000000L+b.ns-a.ns;
    if (ns < 1000000000L || ns > 5000000000L) return 3;
    const char marker[] = "KITSUNE-LIBC-SLEEP-PASS\n";
    return tested_write(1, marker, sizeof(marker)-1) == sizeof(marker)-1 ? 0 : 4;
}

__attribute__((noreturn)) void sleep_probe_entry(void) {
    register unsigned long status __asm__("x0") = (unsigned)verify();
    register unsigned long selector __asm__("x16") = 1;
    __asm__ volatile("svc #0x80" : : "r"(status), "r"(selector) : "cc", "memory");
    __builtin_trap();
}

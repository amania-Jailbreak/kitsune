// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long Size;
typedef unsigned int Mask;
typedef int Buffer[49];
static struct { unsigned before; Buffer value; unsigned after; } data =
    {0x6433aabb, {0}, 0xee001177};
extern int jmp_save(Buffer, int) __attribute__((returns_twice));
extern void jmp_restore(Buffer, int) __attribute__((noreturn));
extern int sigprocmask(int, const Mask *, Mask *);
extern long write(int, const void *, Size);
extern void _exit(int);

static __typeof__(&sigprocmask) volatile mask_call = sigprocmask;
static __typeof__(&write) volatile out = write;
static __typeof__(&_exit) volatile leave = _exit;

#define CHECK(expr,status) do { if (!(expr)) { leave(status); __builtin_unreachable(); } } while(0)

static unsigned long fpcr(void) {
    unsigned long result;
    __asm__ volatile("mrs %0, fpcr" : "=r"(result));
    return result;
}
static void set_fpcr(unsigned long value) {
    __asm__ volatile("msr fpcr, %0" : : "r"(value));
}
static __attribute__((noinline,noreturn)) void nested(Buffer target, int code) {
    char scratch[80];
    __asm__ volatile("" : : "r"(scratch) : "memory");
    jmp_restore(target, code);
}
static void test(int save, int expect) {
    const Mask a = 1u << 29, b = 1u << 30;
    CHECK(!mask_call(3, &a, 0), 41);
    __asm__ volatile("" : : : "memory");
    const unsigned long f = fpcr();
    volatile int witnessed = 0;
    const int code = jmp_save(data.value, save);
    if (!code) {
        CHECK(!mask_call(3, &b, 0), 42);
        set_fpcr(f ^ (1ul << 22));
        witnessed = 13;
        nested(data.value, save ? 0 : expect);
    }
    CHECK(witnessed == 13 && code == expect && fpcr() == f, 43);
    Mask current = 0;
    CHECK(!mask_call(3, 0, &current) && current == (save ? a : b), 44);
    CHECK(data.before == 0x6433aabb && data.after == 0xee001177, 45);
}

__attribute__((noreturn)) void entry(int argc, char **argv) __asm__("_main");
__attribute__((noreturn)) void entry(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == 'n') jmp_restore(data.value, 4);
    test(1, 1);
    test(0, -17);
    static const char pass[] = "kitsune sigjmp: mask save and no-save, FP state, nested unwind, bounds PASS\n";
    CHECK(out(1, pass, sizeof(pass)-1) == sizeof(pass)-1, 46);
    leave(0);
    __builtin_unreachable();
}

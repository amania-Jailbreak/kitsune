/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* A minimal, original separate boot job for the first supervision checkpoint. */
typedef unsigned long u64;

static u64 syscall(long number, u64 a, u64 b, u64 c) {
    register u64 x0 __asm__("x0") = a;
    register u64 x1 __asm__("x1") = b;
    register u64 x2 __asm__("x2") = c;
    register long x16 __asm__("x16") = number;
    __asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x16) : "cc", "memory");
    return x0;
}

static int equal(const char *a, const char *b) {
    if (!a)
        return 0;
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static unsigned attempt_number(const char *value) {
    const char prefix[] = "KITSUNE_ATTEMPT=";
    if (!value)
        return 0;
    for (unsigned i = 0; i < sizeof(prefix) - 1; ++i)
        if (value[i] != prefix[i])
            return 0;
    const char digit = value[sizeof(prefix) - 1];
    return digit >= '1' && digit <= '4' && !value[sizeof(prefix)] ? (unsigned)(digit - '0') : 0;
}

__attribute__((noreturn)) void boot_service(u64 argc, const char *const *argv, const char *const *env) {
    static const char marker[] = "[boot-service] ran with separate pid, argv and environment\n";
    const unsigned attempt = env && env[0] ? attempt_number(env[1]) : 0;
    const int valid = argc == 2 && argv && equal(argv[1], "boot") && !argv[2]
        && env && equal(env[0], "KITSUNE_SERVICE=bootstrap") && attempt && !env[2]
        && syscall(20, 0, 0, 0) > 1 && syscall(39, 0, 0, 0) == 1;
    if (valid)
        (void)syscall(4, 2, (u64)marker, sizeof(marker) - 1);
    unsigned code = valid ? 0 : 88;
#ifdef ALWAYS_FAIL
    if (valid)
        code = 42;
#elif defined(FAIL_FIRST)
    if (valid && attempt == 1)
        code = 42;
#endif
    (void)syscall(1, code, 0, 0);
    __builtin_trap();
}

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

__attribute__((noreturn)) void boot_service(u64 argc, const char *const *argv, const char *const *env) {
    static const char marker[] = "[boot-service] ran with separate pid, argv and environment\n";
    const int valid = argc == 2 && argv && equal(argv[1], "boot") && !argv[2]
        && env && equal(env[0], "KITSUNE_SERVICE=bootstrap") && !env[1]
        && syscall(20, 0, 0, 0) > 1 && syscall(39, 0, 0, 0) == 1;
    if (valid)
        (void)syscall(4, 2, (u64)marker, sizeof(marker) - 1);
    (void)syscall(1, valid ? 0 : 88, 0, 0);
    __builtin_trap();
}

// SPDX-License-Identifier: MIT OR Apache-2.0
#include "abi.h"
typedef unsigned long Size;
typedef long Count;
extern int open(const char *, int, ...);
extern Count read(int, void *, Size);
extern Count write(int, const void *, Size);
extern int close(int);
extern int *__error(void);
extern void _exit(int);

// These slots deliberately produce standard eager Mach-O imports, not
// fixture-specific function arguments passed to the executable.
static int (*volatile op)(const char *, int, ...) = open;
static Count (*volatile rd)(int, void *, Size) = read;
static Count (*volatile wr)(int, const void *, Size) = write;
static int (*volatile cl)(int) = close;
static int *(*volatile er)(void) = __error;
static void (*volatile finish)(int) = _exit;

static const char fixture[] = "/usr/share/kitsune-runtime/fixture";
static const char missing[] = "/usr/share/kitsune-runtime/not-placed";
static const char expected[] = "kitsune-io";
static const char success[] = "kitsune libc: I/O and errno PASS\n";

__attribute__((noreturn)) static void quit(int status) {
    finish(status);
    for (;;) {}
}

static int same(const char *a, const char *b) {
    if (!a) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

int main(int argc, const char **argv, const char **envp) {
    static const char boot_message[] = "kitsune libc: launchd argv/env PASS\n";
    if (argc == 2) {
        if (!argv || !same(argv[0], "/usr/bin/io-probe") || !same(argv[1], "boot")
            || argv[2] || !envp || !same(envp[0], "KITSUNE_SERVICE=bootstrap")
            || !same(envp[1], "KITSUNE_ATTEMPT=1") || envp[2]) quit(21);
        if (wr(1, boot_message, sizeof(boot_message)-1) != sizeof(boot_message)-1) quit(22);
    } else if (argc != 1) {
        quit(21);
    }
    int *e = er();
    if (!e || e != er() || *e != 0) quit(10);
    if (op(missing, RT_RDONLY) != -1 || *e != RT_ENOENT) quit(11);
    if (op(fixture, 1) != -1 || *e != RT_EINVAL) quit(12);
    int fd = op(fixture, RT_RDONLY);
    if (fd < 0 || *e != RT_EINVAL) quit(13);
    char data[32];
    for (Size i=0; i<sizeof(data); i++) data[i]='@';
    // Ask for more bytes than the file holds, then check EOF and the untouched tail.
    Count n=rd(fd, data, sizeof(data));
    if (n != sizeof(expected)-1 || *e != RT_EINVAL) quit(14);
    for (Size i=0; i<(Size)n; i++) if (data[i] != expected[i]) quit(15);
    if (data[n]!='@' || rd(fd, data+n, 1)!=0 || data[n]!='@' || *e != RT_EINVAL) quit(16);
    if (cl(fd) != 0 || *e != RT_EINVAL) quit(17);
    if (cl(fd) != -1 || *e != RT_EBADF) quit(18);
    if (rd(fd, data+n, 1)!=-1 || *e!=RT_EBADF || data[n]!='@') quit(19);
    if (wr(1, success, sizeof(success)-1)!=sizeof(success)-1 || *e!=RT_EBADF) quit(20);
    quit(0);
}

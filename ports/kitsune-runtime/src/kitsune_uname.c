// SPDX-License-Identifier: MIT OR Apache-2.0
// User-facing Kitsune system identification via the public Darwin ABI.
typedef unsigned long Size;
enum { FIELD_SIZE = 256, FIELD_COUNT = 5, EINTR = 4 };
typedef struct { char field[FIELD_COUNT][FIELD_SIZE]; } UtsName;
extern int uname(UtsName *);
extern long write(int, const void *, Size);
extern int *__error(void);
extern void _exit(int);

static __typeof__(&uname) volatile run_uname = uname;
static __typeof__(&write) volatile run_write = write;
static __typeof__(&__error) volatile run_error = __error;
static __typeof__(&_exit) volatile run_exit = _exit;

static int write_all(int fd, const char *text, Size len) {
    while (len) {
        const long count = run_write(fd, text, len);
        if (count < 0 && *run_error() == EINTR) continue;
        if (count <= 0 || (Size)count > len) return -1;
        text += count;
        len -= (Size)count;
    }
    return 0;
}

#define DIAG(msg) ((void)write_all(2, msg, sizeof(msg) - 1))

static unsigned option(char c) {
    switch (c) {
    case 's': return 1u << 0;
    case 'n': return 1u << 1;
    case 'r': return 1u << 2;
    case 'v': return 1u << 3;
    case 'm': return 1u << 4;
    case 'a': return (1u << FIELD_COUNT) - 1;
    default: return 0;
    }
}

static int command(int argc, char **argv) {
    unsigned fields = 0;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (arg[0] != '-' || !arg[1]) goto usage;
        if (arg[1] == '-' && !arg[2] && i + 1 == argc) break;
        for (++arg; *arg; ++arg) {
            const unsigned mask = option(*arg);
            if (!mask) goto usage;
            fields |= mask;
        }
    }
    if (!fields) fields = option('s');

    UtsName id;
    if (run_uname(&id) < 0) {
        DIAG("uname: could not read system information\n");
        return 1;
    }

    char line[FIELD_COUNT * FIELD_SIZE];
    Size len = 0;
    for (unsigned i = 0; i < FIELD_COUNT; ++i) {
        if (!(fields & (1u << i))) continue;
        if (len) line[len++] = ' ';
        Size j = 0;
        while (j < FIELD_SIZE && id.field[i][j]) line[len++] = id.field[i][j++];
        if (j == FIELD_SIZE) {
            DIAG("uname: invalid system information\n");
            return 1;
        }
    }
    line[len++] = '\n';
    if (write_all(1, line, len) < 0) {
        DIAG("uname: could not write system information\n");
        return 1;
    }
    return 0;

usage:
    DIAG("usage: uname [-amnrsv]\n");
    return 1;
}

// Kitsune dyld invokes LC_MAIN directly; there is no CRT exit wrapper.
__attribute__((noreturn)) void entry(int argc, char **argv) __asm__("_main");
__attribute__((noreturn)) void entry(int argc, char **argv) {
    run_exit(command(argc, argv));
    __builtin_unreachable();
}

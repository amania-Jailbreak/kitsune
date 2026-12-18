/* Original Kitsune CLI tools. SPDX-License-Identifier: MIT OR Apache-2.0 */
typedef unsigned long U;
extern long write(int, const void *, U);
extern int *__error(void);
extern void _exit(int) __attribute__((noreturn));
static __typeof__(&write) volatile output = write;
static __typeof__(&__error) volatile errno_ptr = __error;
static __typeof__(&_exit) volatile finish = _exit;

static int write_all(int fd, const char *s, U n) {
    while (n) {
        long count = output(fd, s, n);
        if (count < 0 && *errno_ptr() == 4) continue;
        if (count <= 0 || (U)count > n) return -1;
        s += count; n -= (U)count;
    }
    return 0;
}
#define LITERAL(fd, s) write_all(fd, s, sizeof(s) - 1)

#if defined(KITSUNE_PS)
typedef struct { unsigned pid, ppid, pgid, state; } Proc;
_Static_assert(sizeof(Proc) == 16, "snapshot v1");
static char *decimal(char *p, unsigned v) {
    char digits[10];
    unsigned len = 0;
    do { digits[len++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (len) *p++ = digits[--len];
    return p;
}
static int command(int argc, char **argv) {
    (void)argv;
    if (argc != 1) { LITERAL(2, "usage: ps\n"); return 2; }
    static const char key[] = "kern.kitsune.processes.v1";
    Proc rows[16];
    U size = sizeof(rows);
    register U x0 __asm__("x0") = (U)key, x1 __asm__("x1") = sizeof(key)-1,
               x2 __asm__("x2") = (U)rows, x3 __asm__("x3") = (U)&size,
               x4 __asm__("x4") = 0, x5 __asm__("x5") = 0, x16 __asm__("x16") = 274;
    unsigned error;
    __asm__ volatile("svc #0x80\n\tcset %w[e],cs" : "+r"(x0), [e]"=&r"(error)
        : "r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x16) : "cc","memory");
    if (error || !size || size > sizeof(rows) || size % sizeof(Proc)) {
        LITERAL(2, "ps: process snapshot unavailable\n"); return 1;
    }
    if (LITERAL(1, "PID PPID PGID STAT\n")) return 1;
    for (U i=0; i<size/sizeof(Proc); ++i) {
        Proc r = rows[i];
        if (!r.pid || r.state < 1 || r.state > 3) return 1;
        char line[36], *p = decimal(line, r.pid);
        *p++ = ' '; p = decimal(p, r.ppid);
        *p++ = ' '; p = decimal(p, r.pgid);
        *p++ = ' '; *p++ = " RSZ"[r.state]; *p++ = '\n';
        if (write_all(1, line, (U)(p-line))) return 1;
    }
    return 0;
}
#elif defined(KITSUNE_KILL)
extern int kill(int, int);
static __typeof__(&kill) volatile send_signal = kill;
static int equal(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static int number(const char *s, unsigned maximum) {
    unsigned value=0;
    if (!*s) return -1;
    while (*s>='0' && *s<='9') {
        unsigned digit=(unsigned)(*s++ - '0');
        if (value > (maximum-digit)/10) return -1;
        value=value*10+digit;
    }
    return *s ? -1 : (int)value;
}
static int sig(const char *s) {
    if (s[0]=='S' && s[1]=='I' && s[2]=='G') s+=3;
    if (equal(s,"TERM")) return 15;
    if (equal(s,"KILL")) return 9;
    return number(s,31);
}
static int command(int argc, char **argv) {
    int signal=15,i=1;
    if (i<argc && equal(argv[i],"-s")) {
        if (i+1>=argc) goto usage;
        signal=sig(argv[i+1]);i+=2;
    } else if (i<argc && argv[i][0]=='-' && !equal(argv[i],"--")) {
        signal=sig(argv[i++]+1);
    }
    if (i<argc && equal(argv[i],"--")) ++i;
    if (signal<0 || i>=argc) goto usage;
    const int first=i;
    for (;i<argc;++i) if (number(argv[i],2147483647u)<=0) goto usage;
    int failed=0;
    for (i=first;i<argc;++i) {
        if (!send_signal(number(argv[i],2147483647u),signal)) continue;
        failed=1;
        switch (*errno_ptr()) {
        case 1: LITERAL(2,"kill: operation not permitted\n"); break;
        case 3: LITERAL(2,"kill: no such process\n"); break;
        case 45: case 102: LITERAL(2,"kill: signal operation not supported\n"); break;
        default: LITERAL(2,"kill: signal request failed\n"); break;
        }
    }
    return failed;
usage:
    LITERAL(2,"usage: kill [-s signal | -signal] PID ...\n");return 2;
}
#else
#error select KITSUNE_PS or KITSUNE_KILL
#endif

__attribute__((noreturn)) void entry(int argc, char **argv) __asm__("_main");
__attribute__((noreturn)) void entry(int argc, char **argv) {
    finish(command(argc,argv));
    __builtin_unreachable();
}

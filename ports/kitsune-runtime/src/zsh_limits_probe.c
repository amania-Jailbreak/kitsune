// SPDX-License-Identifier: MIT OR Apache-2.0
typedef unsigned long Word;
typedef struct { unsigned long long current, maximum; } Limits;
extern int getrlimit(int, Limits *);
extern long sysconf(int);
extern int *__error(void);
extern long write(int, const void *, Word);
extern void _exit(int);

#define CHECK(expr, code) do { if (!(expr)) { _exit(code); for (;;) {} } } while (0)

int main(void) {
    const int resources[2] = {7, 8}, conf[2] = {2, 5};
    int *const err = __error();
    Limits l;
    for (int i = 0; i < 2; ++i) {
        const long enforced = sysconf(conf[i]);
        l = (Limits){11, 13};
        *err = 66;
        CHECK(enforced > 0 && !getrlimit(resources[i], &l) && *err == 66
            && l.current == (Word)enforced && l.maximum == (Word)enforced, 41 + i);
    }
    l = (Limits){11, 13};
    for (int i = 0; i < 7; ++i)
        CHECK(getrlimit(i, &l) == -1 && *err == 45
            && l.current == 11 && l.maximum == 13, 43);
    CHECK(getrlimit(9, &l) == -1 && *err == 22
        && getrlimit(-1, &l) == -1 && *err == 22
        && l.current == 11 && l.maximum == 13, 44);
    CHECK(getrlimit(8, (Limits *)0) == -1 && *err == 14, 45);
    static const Limits read_only = {11, 13};
    CHECK(getrlimit(8, (Limits *)&read_only) == -1 && *err == 14, 46);
    static const char pass[] = "kitsune getrlimit: enforced limits and negative copyout PASS\n";
    CHECK(write(1, pass, sizeof(pass) - 1) == sizeof(pass) - 1, 49);
    return 0;
}

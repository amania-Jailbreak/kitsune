/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original standalone Mach-O console ABI / serial line probe. */
typedef unsigned long word;
typedef unsigned char byte;

#define GET 0x40487413UL
#define SET_WAIT 0x80487415UL
#define SET_FLUSH 0x80487416UL
#define WIN 0x40087468UL

static word sys(word n, word a, word b, word c) {
    register word x0 __asm__("x0") = a;
    register word x1 __asm__("x1") = b;
    register word x2 __asm__("x2") = c;
    register word x16 __asm__("x16") = n;
    __asm__ volatile("svc #0x80\n\tcneg x0, x0, cs" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x16) : "cc", "memory");
    return x0;
}

static word command(int fd, word request, void *out) {
    return sys(54, (word)fd, request, (word)out);
}

static int equal(const byte *p, const byte *q, unsigned n) {
    for (unsigned i = 0; i < n; ++i)
        if (p[i] != q[i]) return 0;
    return 1;
}

static void copy(byte *p, const byte *q, unsigned n) {
    for (unsigned i = 0; i < n; ++i) p[i] = q[i];
}

#define SAY(s) ((void)sys(4, 1, (word)(s), sizeof(s) - 1))

static __attribute__((noreturn)) void quit(unsigned status) {
    sys(1, status, 0, 0);
    __builtin_trap();
}

void __attribute__((noreturn)) probe(void) {
    byte initial[72], mode[72], seen[72], window[10];
    for (unsigned i = 0; i < 72; ++i) initial[i] = seen[i] = 0xa5;
    for (unsigned i = 0; i < 10; ++i) window[i] = 0xa5;
    const word file = sys(5, (word)"/hello", 0, 0);
    if (file < 3 || (long)file < 0) quit(41);
    if (command(0, GET, initial) || command(1, GET, seen) || !equal(initial,seen,72)
        || command(2, GET, seen) || !equal(initial,seen,72)
        || command((int)file, GET, seen) != (word)-25
        || command(200, GET, seen) != (word)-9
        || command(0, GET, (void *)1) != (word)-14
        || command(1, WIN, window + 1)
        || window[0] != 0xa5 || window[9] != 0xa5
        || window[1] != 24 || window[3] != 80
        || command(0, GET | (1UL << 32), seen) != (word)-25)
        quit(42);
    if (sys(6, file, 0, 0)) quit(43);
    SAY("[tty] descriptors and layout PASS\n");

    copy(mode, initial, 72);
    mode[0] = 0;
    mode[1] = 0;
    mode[8] = 0;
    mode[24] = 0;
    mode[25] = 0;
    mode[48] = 0; // VMIN
    mode[49] = 0; // VTIME
    if (command(0, SET_FLUSH, mode) || command(1, GET, seen) || !equal(mode,seen,72)
        || command(2, SET_WAIT, (void *)1) != (word)-14
        || command(0, GET, seen) || !equal(mode,seen,72)
        || sys(3, 0, (word)seen, 2))
        quit(44);
    SAY("[tty] settings and bad-pointer rollback PASS\n");
#ifdef INTERACTIVE_TTY
    mode[48] = 2;
    if (command(0, SET_WAIT, mode)) quit(45);
    SAY("[tty] send raw x+CR\n");
    if (sys(3, 0, (word)seen, 2) != 2 || seen[0] != 'x' || seen[1] != '\r') quit(46);
    if (command(0, SET_WAIT, initial)) quit(47);
    SAY("[tty] send cooked ab+DEL+c+CR\n");
    if (sys(3, 0, (word)seen, 5) != 3 || seen[0] != 'a'
        || seen[1] != 'c' || seen[2] != '\n') quit(48);
    SAY("[tty] raw/cooked PASS\n");
#else
    if (command(0, SET_WAIT, initial)) quit(47);
#endif
    quit(0);
}

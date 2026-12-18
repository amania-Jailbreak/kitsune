// SPDX-License-Identifier: MIT OR Apache-2.0
// Original conversions for Kitsune's only supported locale, C/POSIX.
// Its encoding is stateless ASCII. Initialized mbstate_t remains unchanged;
// imported states from a different locale/libc are not supported.
typedef unsigned long Size;
typedef int Wide; // public Darwin wchar_t (LP64)
extern int *__error(void);
#define BAD ((Size)-1)
#define SHORT ((Size)-2)

static Size invalid(void) {
    *__error() = 92;  // Darwin EILSEQ
    return BAD;
}
static int is_ascii(Wide c) { return (unsigned int)c < 128; }

int mblen(const char *s, Size n) {
    if (!s) return 0;
    if (!n) return -1;
    const unsigned char c = (unsigned char)*s;
    if (is_ascii(c)) return c != 0;
    (void)invalid();
    return -1;
}

Size mbrtowc(Wide *out, const char *s, Size n, void *state) {
    (void)state;
    if (!s) return 0; // equivalent to conversion of empty string into no output
    if (!n) return SHORT;
    const unsigned char c = (unsigned char)*s;
    if (!is_ascii(c)) return invalid();
    if (out) *out = c;
    return c != 0;
}
Size mbrlen(const char *s, Size n, void *state) {
    return mbrtowc(0, s, n, state);
}
int mbsinit(const void *state) {
    // NULL and contexts usable in this single stateless locale are initial.
    // Test the full public zero representation for a supplied buffer instead
    // of silently treating an unknown imported state as one of our own.
    if (state) {
        const unsigned char *bytes = state;
        for (Size i=0; i<128; ++i) if (bytes[i]) return 0;
    }
    return 1;
}
Size wcrtomb(char *out, Wide c, void *state) {
    (void)state;
    if (!out) return 1; // equivalent to writing NUL into an internal buffer
    if (!is_ascii(c)) return invalid();
    *out = (char)c;
    return 1;
}

Size mbsnrtowcs(Wide *out, const char **input, Size bytes, Size limit, void *state) {
    (void)state;
    const char *s = *input;
    Size i=0;
    while (i<bytes && (!out || i<limit)) {
        const unsigned char c = (unsigned char)s[i];
        if (!is_ascii(c)) {
            if (out) *input = s+i;
            return invalid();
        }
        if (out) out[i]=c;
        if (!c) {
            if (out) *input=0;
            return i;
        }
        ++i;
    }
    if (out) *input=s+i;
    return i;
}
Size mbsrtowcs(Wide *out, const char **input, Size limit, void *state) {
    return mbsnrtowcs(out,input,(Size)-1,limit,state);
}
Size mbstowcs(Wide *out, const char *input, Size limit) {
    return mbsrtowcs(out,&input,limit,0);
}

Size wcsnrtombs(char *out, const Wide **input, Size chars, Size limit, void *state) {
    (void)state;
    const Wide *s = *input;
    Size i=0;
    while (i<chars && (!out || i<limit)) {
        const Wide c = s[i];
        if (!is_ascii(c)) {
            if (out) *input=s+i;
            return invalid();
        }
        if (out) out[i]=(char)c;
        if (!c) {
            if (out) *input=0;
            return i;
        }
        ++i;
    }
    if (out) *input=s+i;
    return i;
}
Size wcsrtombs(char *out, const Wide **input, Size limit, void *state) {
    return wcsnrtombs(out,input,(Size)-1,limit,state);
}
Size wcstombs(char *out, const Wide *input, Size limit) {
    return wcsrtombs(out,&input,limit,0);
}
int wctob(unsigned int c) {
    return c < 128 ? (int)c : -1;
}

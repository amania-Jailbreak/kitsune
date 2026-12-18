// SPDX-License-Identifier: MIT OR Apache-2.0
// C-locale conversions and independent bounded-storage algorithms for CLI libc.
typedef unsigned char Byte;
typedef __SIZE_TYPE__ Size;
typedef __WCHAR_TYPE__ Wide;
typedef unsigned long ULong;
enum { Invalid = 22, OutOfRange = 34 };
#define UMAX (~0UL)
#define LMAX ((long)(UMAX >> 1))
#define LMIN (-LMAX - 1L)

_Static_assert(sizeof(long) == 8, "LP64");
_Static_assert(sizeof(Wide) == 4, "32-bit wchar_t");
extern int *__error(void);

static int space(Byte b) {
    return b == ' ' || (b >= '\t' && b <= '\r');
}

static unsigned digit(Byte b) {
    if (b >= '0' && b <= '9') return (unsigned)(b - '0');
    if (b >= 'a' && b <= 'z') return (unsigned)(b - 'a') + 10;
    if (b >= 'A' && b <= 'Z') return (unsigned)(b - 'A') + 10;
    return 36;
}

typedef struct {
    ULong magnitude;
    const Byte *end;
    int negative;
    int error;
} Parsed;

static Parsed number(const char *text, int base, ULong positive_limit, ULong negative_limit) {
    const Byte *p = (const Byte *)text;
    Parsed r = {.end = p};
    if (base && (base < 2 || base > 36)) {
        r.error = Invalid;
        return r;
    }
    while (space(*p)) ++p;
    if (*p == '+' || *p == '-') r.negative = *p++ == '-';
    if ((base == 0 || base == 16) && p[0] == '0' &&
        (p[1] == 'x' || p[1] == 'X') && digit(p[2]) < 16) {
        p += 2;
        base = 16;
    }
    if (!base) base = *p == '0' ? 8 : 10;
    if (digit(*p) >= (unsigned)base) {
        r.error = Invalid;
        return r;
    }

    const ULong limit = r.negative ? negative_limit : positive_limit;
    const ULong quotient = limit / (unsigned)base;
    const unsigned remainder = (unsigned)(limit % (unsigned)base);
    unsigned value;
    while ((value = digit(*p)) < (unsigned)base) {
        if (!r.error) {
            if (r.magnitude > quotient || (r.magnitude == quotient && value > remainder)) {
                r.error = OutOfRange;
                r.magnitude = limit;
            } else {
                r.magnitude = r.magnitude * (unsigned)base + value;
            }
        }
        ++p;
    }
    r.end = p;
    return r;
}

static long signed_result(Parsed r) {
    if (!r.negative) return (long)r.magnitude;
    if (r.magnitude == (ULong)LMAX + 1) return LMIN;
    return -(long)r.magnitude;
}

long strtol(const char *text, char **end, int base) {
    Parsed r = number(text, base, (ULong)LMAX, (ULong)LMAX + 1);
    if (end) *end = (char *)r.end;
    if (r.error) *__error() = r.error;
    return signed_result(r);
}

unsigned long strtoul(const char *text, char **end, int base) {
    Parsed r = number(text, base, UMAX, UMAX);
    if (end) *end = (char *)r.end;
    if (r.error) *__error() = r.error;
    return r.negative && !r.error ? 0UL - r.magnitude : r.magnitude;
}

int atoi(const char *text) {
    return (int)signed_result(number(text, 10, (ULong)LMAX, (ULong)LMAX + 1));
}

typedef int (*Compare)(const void *, const void *);

static void exchange(Byte *a, Byte *b, Size width) {
    for (Size i = 0; i < width; ++i) {
        Byte saved = a[i];
        a[i] = b[i];
        b[i] = saved;
    }
}

static void sift(Byte *bytes, Size width, Compare compare, Size root, Size count) {
    // count/2 bounds root before computing 2*root+1.
    while (root < count / 2) {
        Size best = 2 * root + 1;
        if (best + 1 < count && compare(bytes + best * width, bytes + (best + 1) * width) < 0)
            ++best;
        if (compare(bytes + root * width, bytes + best * width) >= 0) return;
        exchange(bytes + root * width, bytes + best * width, width);
        root = best;
    }
}

void qsort(void *items, Size count, Size width, Compare compare) {
    if (count < 2 || !width || count > (Size)-1 / width) return;
    Byte *bytes = items;
    for (Size first = count / 2; first; --first)
        sift(bytes, width, compare, first - 1, count);
    for (Size end = count - 1; end; --end) {
        exchange(bytes, bytes + end * width, width);
        sift(bytes, width, compare, 0, end);
    }
}

static Byte lower(Byte value) {
    return value >= 'A' && value <= 'Z' ? (Byte)(value + ('a' - 'A')) : value;
}

int strcasecmp(const char *a, const char *b) {
    for (;;) {
        Byte x = lower((Byte)*a++), y = lower((Byte)*b++);
        if (!x || x != y) return (int)x - (int)y;
    }
}

int strncasecmp(const char *a, const char *b, Size count) {
    for (Size i = 0; i < count; ++i) {
        Byte x = lower((Byte)a[i]), y = lower((Byte)b[i]);
        if (!x || x != y) return (int)x - (int)y;
    }
    return 0;
}

Size wcslen(const Wide *s) {
    Size i = 0;
    while (s[i]) ++i;
    return i;
}

Wide *wcscpy(Wide *d, const Wide *s) {
    Size i = 0;
    do { d[i] = s[i]; } while (s[i++]);
    return d;
}

Wide *wmemchr(const Wide *s, Wide key, Size count) {
    for (Size i = 0; i < count; ++i)
        if (s[i] == key) return (Wide *)(s + i);
    return 0;
}

Wide *wmemcpy(Wide *d, const Wide *s, Size count) {
    for (Size i = 0; i < count; ++i) d[i] = s[i];
    return d;
}

double difftime(long end, long start) {
    if (end >= start) return (double)((ULong)end - (ULong)start);
    return -(double)((ULong)start - (ULong)end);
}

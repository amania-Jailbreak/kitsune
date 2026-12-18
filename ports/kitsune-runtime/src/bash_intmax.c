// SPDX-License-Identifier: MIT OR Apache-2.0
// On Darwin arm64 these type pairs have identical limits, so use the same
// Kitsune conversions, including radix detection, end pointer and errno.
typedef __INTMAX_TYPE__ IntMax;
typedef __UINTMAX_TYPE__ UIntMax;
_Static_assert(__INTMAX_MAX__ == __LONG_MAX__, "LP64 signed range");
_Static_assert(__UINTMAX_MAX__ == (unsigned long)-1, "LP64 unsigned range");
extern long strtol(const char *, char **, int);
extern unsigned long strtoul(const char *, char **, int);
IntMax strtoimax(const char *s, char **end, int radix) {
    return strtol(s, end, radix);
}
UIntMax strtoumax(const char *s, char **end, int radix) {
    return strtoul(s, end, radix);
}

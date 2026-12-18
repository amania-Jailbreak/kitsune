// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent C-locale host differential and boundary tests for zsh_stdlib.c.
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <wchar.h>

extern long kit_strtol(const char *, char **, int);
extern unsigned long kit_strtoul(const char *, char **, int);
extern int kit_atoi(const char *);
extern void kit_qsort(void *, size_t, size_t, int (*)(const void *, const void *));
extern int kit_strcasecmp(const char *, const char *);
extern int kit_strncasecmp(const char *, const char *, size_t);
extern size_t kit_wcslen(const wchar_t *);
extern wchar_t *kit_wcscpy(wchar_t *, const wchar_t *);
extern wchar_t *kit_wmemchr(const wchar_t *, wchar_t, size_t);
extern wchar_t *kit_wmemcpy(wchar_t *, const wchar_t *, size_t);
extern double kit_difftime(long, long);

static int guest_errno;
int *kitsune_error(void) { return &guest_errno; }

#define REQUIRE(e) do { if (!(e)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #e); exit(1); } } while (0)

static unsigned rng = 0x619872baU;
static unsigned random_word(void) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng;
}

static void conversion(const char *input, int base) {
    char *actual, *expected;
    guest_errno = 67;
    errno = 67;
    long s = kit_strtol(input, &actual, base);
    long h = strtol(input, &expected, base);
    REQUIRE(s == h && actual == expected);
    REQUIRE(guest_errno == (expected == input ? 22 : errno == ERANGE ? 34 : 67));
    guest_errno = 67;
    errno = 67;
    unsigned long u = kit_strtoul(input, &actual, base);
    unsigned long t = strtoul(input, &expected, base);
    REQUIRE(u == t && actual == expected);
    REQUIRE(guest_errno == (expected == input ? 22 : errno == ERANGE ? 34 : 67));
}

static int as_int(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

typedef struct { unsigned id; int key; char payload[19]; } Record;
static int by_key(const void *a, const void *b) {
    int x = ((const Record *)a)->key, y = ((const Record *)b)->key;
    return (x > y) - (x < y);
}

static void sorting(void) {
    int orig[257], copy[257];
    for (unsigned n = 0; n <= 257; ++n) {
        for (unsigned i = 0; i < n; ++i) orig[i] = (int)(random_word() % (n + 7));
        memcpy(copy, orig, n * sizeof(int));
        qsort(orig, n, sizeof(int), as_int);
        kit_qsort(copy, n, sizeof(int), as_int);
        REQUIRE(!memcmp(orig, copy, n * sizeof(int)));
    }
    Record records[101];
    int keys[101], seen[101] = {0};
    for (unsigned i = 0; i < 101; ++i) {
        keys[i] = (int)(random_word() % 5);
        records[i].id = i;
        records[i].key = keys[i];
        memset(records[i].payload, (int)i, sizeof(records[i].payload));
    }
    kit_qsort(records, 101, sizeof(Record), by_key);
    for (unsigned i = 0; i < 101; ++i) {
        Record *r = &records[i];
        REQUIRE(r->id < 101 && !seen[r->id]++ && r->key == keys[r->id]);
        REQUIRE(!i || records[i-1].key <= r->key);
        for (unsigned j = 0; j < sizeof(r->payload); ++j)
            REQUIRE(r->payload[j] == (char)r->id);
    }
}

static int sign(int n) { return (n > 0) - (n < 0); }

int main(void) {
    REQUIRE(setlocale(LC_ALL, "C") != 0);
    const char *edges[] = {"", "+", "  -", "0", "08", "0x", "-0X", "0xg",
        "+0x02x", "\t\v\f\r\n -7777z", "9223372036854775807z",
        "9223372036854775808z", "-9223372036854775808/", "-9223372036854775809/",
        "18446744073709551615z", "-18446744073709551615z", "18446744073709551616z",
        "-18446744073709551616z", "0x7fffffffffffffff", "-0x8000000000000000",
        "+0x10000000000000000", "ZzZzZzZzZzZzZzZzZzZzZzZz"};
    for (int b = 0; b <= 36; ++b) {
        if (b == 1) continue;
        for (size_t i = 0; i < sizeof(edges) / sizeof(*edges); ++i) conversion(edges[i], b);
    }
    const char alphabet[] = "  -+0123456789ABCDEFabcdefxXzz/\t";
    for (unsigned i = 0; i < 35000; ++i) {
        char s[65];
        unsigned n = random_word() % 65;
        for (unsigned j = 0; j < n; ++j) s[j] = alphabet[random_word() % (sizeof(alphabet)-1)];
        s[n] = '\0';
        int base = (int)(random_word() % 37);
        conversion(s, base == 1 ? 0 : base);
    }
    unsigned char *end = 0;
    char invalid[] = "12";
    char *where = (char *)end;
    REQUIRE(kit_strtol(invalid, &where, 37) == 0 && guest_errno == 22 && where == invalid);
    guest_errno = 88;
    REQUIRE(kit_atoi("  -0012z") == -12 && guest_errno == 88);
    const char *mix[] = {"X", "x", "xZ", "Xz", "x\x80", "x\x7f", "", " "};
    for (unsigned i = 0; i < sizeof(mix) / sizeof(*mix); ++i)
        for (unsigned j = 0; j < sizeof(mix) / sizeof(*mix); ++j) {
            REQUIRE(sign(kit_strcasecmp(mix[i], mix[j])) == sign(strcasecmp(mix[i], mix[j])));
            for (unsigned n = 0; n <= 4; ++n)
                REQUIRE(sign(kit_strncasecmp(mix[i], mix[j], n)) == sign(strncasecmp(mix[i], mix[j], n)));
        }
    wchar_t w[] = {0x10000, 0xabcdef, (wchar_t)-1, 0};
    wchar_t dst[] = {1, 2, 3, 4, 5};
    REQUIRE(kit_wcslen(w) == 3 && kit_wcscpy(dst, w) == dst
        && !wmemcmp(w, dst, 4) && dst[4] == 5);
    REQUIRE(kit_wmemchr(w, (wchar_t)-1, 3) == w+2 && !kit_wmemchr(w, 0, 3)
        && kit_wmemchr(w, 0, 4) == w+3);
    dst[3] = 99;
    REQUIRE(kit_wmemcpy(dst, w, 3) == dst && !wmemcmp(w, dst, 3) && dst[3] == 99);
    long ts[] = {LONG_MIN, LONG_MIN + 19, -9007199254740993L, -1, 0, 1, 9007199254740993L,
        LONG_MAX - 10, LONG_MAX};
    for (unsigned i = 0; i < sizeof(ts)/sizeof(*ts); ++i)
        for (unsigned j = 0; j < sizeof(ts)/sizeof(*ts); ++j)
            REQUIRE(kit_difftime(ts[i], ts[j]) == difftime(ts[i], ts[j]));
    sorting();
    puts("zsh stdlib: 35,792 conversion pairs, sort, case, wchar, difftime PASS");
    return 0;
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Exercises the separate libSystem through eager Mach-O imports.
#include "abi.h"
typedef unsigned char byte;
typedef unsigned long size;

extern long write(int, const void *, size);
extern void _exit(int);
extern int *__error(void);
extern void *memcpy(void *, const void *, size);
extern void *memmove(void *, const void *, size);
extern void *memset(void *, int, size);
extern void *memchr(const void *, int, size);
extern int memcmp(const void *, const void *, size);
extern size strlen(const char *);
extern size strnlen(const char *, size);
extern int strcmp(const char *, const char *);
extern int strncmp(const char *, const char *, size);
extern char *strchr(const char *, int);
extern char *strrchr(const char *, int);
extern char *strncpy(char *, const char *, size);
extern size strlcpy(char *, const char *, size);
extern size strlcat(char *, const char *, size);
extern size strspn(const char *, const char *);
extern char *strstr(const char *, const char *);
extern void *malloc(size);
extern void *calloc(size, size);
extern void *realloc(void *, size);
extern void free(void *);
extern void *malloc_type_malloc(size, size);
extern void *malloc_type_realloc(void *, size, size);

#define IMPORT(name) static __typeof__(&name) volatile via_##name = name
IMPORT(write);
IMPORT(_exit);
IMPORT(__error);
IMPORT(memcpy);
IMPORT(memmove);
IMPORT(memset);
IMPORT(memchr);
IMPORT(memcmp);
IMPORT(strlen);
IMPORT(strnlen);
IMPORT(strcmp);
IMPORT(strncmp);
IMPORT(strchr);
IMPORT(strrchr);
IMPORT(strncpy);
IMPORT(strlcpy);
IMPORT(strlcat);
IMPORT(strspn);
IMPORT(strstr);
IMPORT(malloc);
IMPORT(calloc);
IMPORT(realloc);
IMPORT(free);
IMPORT(malloc_type_malloc);
IMPORT(malloc_type_realloc);
#undef IMPORT

__attribute__((noreturn)) static void done(int status) {
    via__exit(status);
    for (;;) {}
}

#define ROW(message) do { \
    static const char row[] = "kitsune libc core: " message "\n"; \
    if (via_write(1, row, sizeof(row) - 1) != sizeof(row) - 1) done(90); \
} while (0)
#define CHECK(condition, failure) do { if (!(condition)) done(failure); } while (0)

int main(void) {
    byte bytes[] = {0xff, 1, 2, 3, 4, 5, 0x80};
    const byte high[] = {0xff}, low[] = {0x80};
    CHECK(via_memmove(bytes + 2, bytes + 1, 4) == bytes + 2, 31);
    CHECK(bytes[0] == 0xff && bytes[1] == 1 && bytes[2] == 1 &&
        bytes[3] == 2 && bytes[4] == 3 && bytes[5] == 4 && bytes[6] == 0x80, 31);
    CHECK(via_memmove(bytes + 1, bytes + 2, 4) == bytes + 1
        && bytes[1] == 1 && bytes[2] == 2 && bytes[3] == 3 && bytes[4] == 4
        && bytes[5] == 4 && bytes[6] == 0x80, 32);
    CHECK(via_memcpy(bytes + 5, low, 1) == bytes + 5 && bytes[5] == 0x80, 33);
    CHECK(via_memset(bytes + 4, 0x1ff, 1) == bytes + 4 && bytes[4] == 0xff, 33);
    CHECK(via_memchr(bytes, 0x180, sizeof(bytes)) == bytes + 5 &&
        !via_memchr(bytes, 0x80, 5) && via_memcmp(high, low, 1) > 0 &&
        via_memcmp(high, high, 1) == 0, 33);
    ROW("MEM PASS");

    const char repeated[] = "abca";
    const char signed_char[] = {(char)0xff, '\0'};
    char dst[] = {'!', '!', '!', '!', '!', '!'};
    CHECK(via_strlen(repeated) == 4 && via_strnlen(repeated, 2) == 2
        && via_strnlen(repeated, 0) == 0 && via_strncmp("az", "ab", 1) == 0
        && via_strcmp(signed_char, "z") > 0 && via_strcmp("a", "aa") < 0, 34);
    CHECK(via_strchr(repeated, 'a') == repeated && via_strrchr(repeated, 'a') == repeated + 3 &&
        via_strchr(repeated, 0) == repeated + 4 && !via_strrchr(repeated, 'z')
        && via_strstr(repeated, "bca") == repeated + 1 && !via_strstr(repeated, "abcd")
        && via_strspn(repeated, "ba") == 2, 35);
    CHECK(via_strncpy(dst, "x", 4) == dst && dst[0] == 'x' && !dst[1] && !dst[3] && dst[4] == '!', 36);
    CHECK(via_strlcpy(dst, "ABCDE", 3) == 5 && dst[0] == 'A' && dst[1] == 'B' && !dst[2], 36);
    CHECK(via_strlcat(dst, "234", 5) == 5 && dst[2] == '2' && dst[3] == '3'
        && !dst[4] && dst[5] == '!', 36);
    ROW("STR PASS");

    int *e = via___error();
    *e = 69; // Positive sentinel distinct from ENOMEM.
    byte *a = via_malloc_type_malloc(23, 0x1234);
    byte *b = via_calloc(11, 7);
    CHECK(a && b && a != b && !((size)a & 15) && !((size)b & 15) && *e == 69, 40);
    for (size i = 0; i < 77; ++i) CHECK(b[i] == 0, 41);
    for (size i = 0; i < 23; ++i) a[i] = (byte)(i ^ 0xa5);
    b[1] = 0x7e;
    a = via_malloc_type_realloc(a, 4097, 0x9876);
    CHECK(a && b[1] == 0x7e, 42);
    for (size i = 0; i < 23; ++i) CHECK(a[i] == (byte)(i ^ 0xa5), 42);
    a[4096] = 0xdd;
    a = via_realloc(a, 7);
    CHECK(a, 43);
    for (size i = 0; i < 7; ++i) CHECK(a[i] == (byte)(i ^ 0xa5), 43);
    CHECK(!via_realloc(a, RT_MAX_ALLOC + 1) && *e == RT_ENOMEM && a[6] == (6 ^ 0xa5), 44);
    CHECK(!via_calloc((size)-1, 2) && *e == RT_ENOMEM, 44);
    CHECK(!via_realloc(a, 0), 45);
    via_free(b);
    via_free(0);
    void *zero = via_malloc(0);
    CHECK(zero, 45);
    via_free(zero);
    // More (>4 MiB total) than the guest can retain even if all user pages
    // were initially free. Repeated success exercises actual unmapping.
    for (unsigned i = 0; i < 72; ++i) {
        byte *p = via_malloc(65537);
        CHECK(p, 46);
        p[65536] = (byte)i;
        via_free(p);
    }
    ROW("ALLOC PASS");
    done(0);
}

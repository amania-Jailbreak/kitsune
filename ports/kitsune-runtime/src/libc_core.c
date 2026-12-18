// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent byte/string routines and a small mapping-backed allocator.
#include "abi.h"

typedef unsigned char byte;
typedef unsigned long size;
typedef long word;
extern int *__error(void);

static void copy_forward(byte *d, const byte *s, size n) {
    for (size i = 0; i < n; ++i) d[i] = s[i];
}

void *memcpy(void *dest, const void *src, size n) {
    copy_forward(dest, src, n);
    return dest;
}

void *memmove(void *dest, const void *src, size n) {
    byte *d = dest;
    const byte *s = src;
    if (d == s || !n) return dest;
#ifndef KITSUNE_WRONG_MOVE
    // Convert to integer addresses: pointer ordering across objects is undefined.
    if ((size)d > (size)s && (size)d - (size)s < n) {
        for (size i = n; i; --i) d[i - 1] = s[i - 1];
        return dest;
    }
#endif
    copy_forward(d, s, n);
    return dest;
}

void *memset(void *dest, int value, size n) {
    byte *out = dest;
    for (size i = 0; i < n; ++i) out[i] = (byte)value;
    return dest;
}

void bzero(void *dest, size n) { (void)memset(dest, 0, n); }

void *memchr(const void *mem, int value, size n) {
    const byte *p = mem;
    for (size i = 0; i < n; ++i)
        if (p[i] == (byte)value) return (void *)(p + i);
    return 0;
}

int memcmp(const void *a, const void *b, size n) {
    const byte *p = a, *q = b;
    for (size i = 0; i < n; ++i)
        if (p[i] != q[i]) return (int)p[i] - (int)q[i];
    return 0;
}

size strlen(const char *s) {
    size n = 0;
    while (s[n]) ++n;
    return n;
}

size strnlen(const char *s, size limit) {
    size n = 0;
    while (n < limit && s[n]) ++n;
    return n;
}

int strcmp(const char *a, const char *b) {
    const byte *p = (const byte *)a, *q = (const byte *)b;
    while (*p && *p == *q) { ++p; ++q; }
    return (int)*p - (int)*q;
}

int strncmp(const char *a, const char *b, size n) {
    const byte *p = (const byte *)a, *q = (const byte *)b;
    for (size i = 0; i < n; ++i)
        if (p[i] != q[i] || !p[i]) return (int)p[i] - (int)q[i];
    return 0;
}

char *strchr(const char *s, int value) {
    byte k = (byte)value;
    do {
        if ((byte)*s == k) return (char *)s;
    } while (*s++);
    return 0;
}

char *strrchr(const char *s, int value) {
    const char *last = 0;
    byte k = (byte)value;
    do {
        if ((byte)*s == k) last = s;
    } while (*s++);
    return (char *)last;
}

char *strcpy(char *dest, const char *src) {
    size i = 0;
    do { dest[i] = src[i]; } while (src[i++]);
    return dest;
}

char *strncpy(char *dest, const char *src, size n) {
    size i = 0;
    while (i < n && src[i]) { dest[i] = src[i]; ++i; }
    while (i < n) dest[i++] = '\0';
    return dest;
}

char *strcat(char *dest, const char *src) {
    (void)strcpy(dest + strlen(dest), src);
    return dest;
}

char *strncat(char *dest, const char *src, size n) {
    size off = strlen(dest), len = strnlen(src, n);
    copy_forward((byte *)dest + off, (const byte *)src, len);
    dest[off + len] = '\0';
    return dest;
}

size strlcpy(char *dest, const char *src, size capacity) {
    size len = strlen(src);
    if (capacity) {
        size copy = len < capacity ? len : capacity - 1;
        copy_forward((byte *)dest, (const byte *)src, copy);
        dest[copy] = '\0';
    }
    return len;
}

size strlcat(char *dest, const char *src, size capacity) {
    size used = strnlen(dest, capacity), len = strlen(src);
    if (used < capacity) (void)strlcpy(dest + used, src, capacity - used);
    return used + len;
}

size strspn(const char *s, const char *accept) {
    size i = 0;
    while (s[i] && strchr(accept, (byte)s[i])) ++i;
    return i;
}

char *strstr(const char *s, const char *needle) {
    size n = strlen(needle);
    if (!n) return (char *)s;
    for (; *s; ++s)
        if (!strncmp(s, needle, n)) return (char *)s;
    return 0;
}

#ifndef KITSUNE_ARENA_HEAP
static word trap(size n, size a, size b, size c, size d, size e, size f) {
    register size x0 __asm__("x0") = a;
    register size x1 __asm__("x1") = b;
    register size x2 __asm__("x2") = c;
    register size x3 __asm__("x3") = d;
    register size x4 __asm__("x4") = e;
    register size x5 __asm__("x5") = f;
    register size x16 __asm__("x16") = n;
    __asm__ volatile("svc #0x80\n\tcneg x0, x0, cs"
        : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16)
        : "cc", "memory");
    return (word)x0;
}

typedef struct { size requested, mapping; } Header;
_Static_assert(sizeof(Header) == 16, "malloc alignment");
static void *allocate(size n) {
    if (n > RT_MAX_ALLOC) { *__error() = RT_ENOMEM; return 0; }
    // Positive bytes even for a zero-size request; syscall rounds mapping.
    size extent = sizeof(Header) + (n ? n : 1);
    word address = trap(RT_SYS_MMAP, 0, extent, RT_PROT_RW, RT_MAP_ANON_PRIVATE, (size)-1, 0);
    if (address < 0) { *__error() = RT_ENOMEM; return 0; }
    Header *h = (Header *)(size)address;
    h->requested = n;
    h->mapping = extent;
    return h + 1;
}
static void release(void *ptr) {
    if (ptr) {
        Header *h = (Header *)ptr - 1;
        (void)trap(RT_SYS_MUNMAP, (size)h, h->mapping, 0, 0, 0, 0);
    }
}
void *malloc(size n) { return allocate(n); }
void free(void *ptr) { release(ptr); }
void *calloc(size n, size item) {
    if (item && n > RT_MAX_ALLOC / item) { *__error() = RT_ENOMEM; return 0; }
    // Kernel guarantees newly allocated anonymous pages are zero.
    return allocate(n * item);
}
void *realloc(void *ptr, size n) {
    if (!ptr) return allocate(n);
    if (!n) { release(ptr); return 0; }
    size old = ((Header *)ptr - 1)->requested;
    void *replacement = allocate(n);
    if (!replacement) return 0;
#ifndef KITSUNE_WRONG_REALLOC
    copy_forward(replacement, ptr, old < n ? old : n);
#else
    (void)old;
#endif
    release(ptr);
    return replacement;
}
#else
extern void *malloc(size);
extern void *realloc(void *,size);
#endif

#ifndef KITSUNE_ARENA_HEAP
void *malloc_type_malloc(size n, size type_id) {
    (void)type_id;
    return malloc(n);
}
void *malloc_type_realloc(void *ptr, size n, size type_id) {
    (void)type_id;
    return realloc(ptr, n);
}
#endif

char *strdup(const char *s) {
    size n = strlen(s);
    if (n >= RT_MAX_ALLOC) { *__error() = RT_ENOMEM; return 0; }
    char *out = malloc(n + 1);
    if (out) copy_forward((byte *)out, (const byte *)s, n + 1);
    return out;
}

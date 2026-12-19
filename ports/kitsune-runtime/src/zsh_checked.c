// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent definitions of the CLI profile's checked and patterned copies.
typedef __SIZE_TYPE__ Size;
typedef unsigned char Byte;

extern __attribute__((noreturn)) void _exit(int);

static __attribute__((noreturn)) void bad_bounds(void) {
    // Do not depend on stdio, a locale, a handler, or a working allocator.
    _exit(134);
}

static void copy_chars(Byte *dest, const Byte *source, Size count) {
    for (Size n = 0; n < count; ++n) dest[n] = source[n];
}

void *__memcpy_chk(void *dest, const void *source, Size count, Size capacity) {
    if (count > capacity) bad_bounds();
    copy_chars(dest, source, count);
    return dest;
}

static Size existing_end(const char *dest, Size capacity) {
    for (Size i = 0; i < capacity; ++i)
        if (!dest[i]) return i;
    bad_bounds();
}

static Size payload_size(const char *source, Size maximum, Size capacity) {
    Size length = 0;
    // Capacity includes the trailing NUL. Do not read source beyond what can
    // affect the decision (or read a truncated source past maximum).
    while (length < maximum && length < capacity && source[length])
        ++length;
    if (length == capacity) bad_bounds();
    return length;
}

static void put_string(char *dest, const char *source, Size length) {
    copy_chars((Byte *)dest, (const Byte *)source, length);
    dest[length] = '\0';
}

char *__strcpy_chk(char *dest, const char *source, Size capacity) {
    const Size length = payload_size(source, (Size)-1, capacity);
    put_string(dest, source, length);
    return dest;
}

char *__strcat_chk(char *dest, const char *source, Size capacity) {
    const Size used = existing_end(dest, capacity);
    const Size length = payload_size(source, (Size)-1, capacity - used);
    put_string(dest + used, source, length);
    return dest;
}

char *__strncat_chk(char *dest, const char *source, Size maximum, Size capacity) {
    const Size used = existing_end(dest, capacity);
    const Size length = payload_size(source, maximum, capacity - used);
    put_string(dest + used, source, length);
    return dest;
}

void *memccpy(void *d, const void *s, int match, Size count) {
    Byte *dest = d;
    const Byte *source = s;
    for (Size i = 0; i < count; ++i) {
        const Byte value = source[i];
        dest[i] = value;
        if (value == (Byte)match) return dest + i + 1;
    }
    return 0;
}

void memset_pattern16(void *output, const void *pattern, Size count) {
    if (!count) return;
    Byte *dest = output;
    Byte snapshot[16];
    copy_chars(snapshot, pattern, sizeof(snapshot));
    for (Size i = 0; i < count; ++i) dest[i] = snapshot[i % sizeof(snapshot)];
}

void *__memset_chk(void *dest, int fill, Size count, Size capacity) {
    if (count > capacity) bad_bounds();
    Byte *p = dest;
    for (Size i=0; i<count; ++i) p[i]=(Byte)fill;
    return dest;
}

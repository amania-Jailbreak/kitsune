// SPDX-License-Identifier: MIT OR Apache-2.0
// Original unbuffered streams. This internal type is not Darwin's FILE layout.
#include "abi.h"

typedef unsigned char byte;
typedef unsigned long size;
typedef long count;
typedef struct {
    int fd;
    unsigned mode;
    unsigned indicators;
} Stream;
enum { READ = 1, WRITE = 2, AT_EOF = 1, AT_ERROR = 2, END = -1, EXTRA_STREAMS = 8 };

extern count read(int, void *, size);
extern count write(int, const void *, size);
extern int open(const char *, int, ...);
extern int close(int);
extern int *__error(void);

static Stream in = {0, READ, 0};
static Stream out = {1, WRITE, 0};
static Stream err = {2, WRITE, 0};
// Explicit file-backed zero initialization for the minimal fixture loader.
__attribute__((section("__DATA,__data"))) static Stream files[EXTRA_STREAMS] = {0};
__attribute__((section("__DATA,__data"))) Stream *__stdinp = 0;
__attribute__((section("__DATA,__data"))) Stream *__stdoutp = 0;
__attribute__((section("__DATA,__data"))) Stream *__stderrp = 0;

void kitsune_stdio_attach(void) {
    if (!__stdinp) __stdinp = &in;
    if (!__stdoutp) __stdoutp = &out;
    if (!__stderrp) __stderrp = &err;
}

Stream *kitsune_stdio_standard(unsigned i) {
    kitsune_stdio_attach();
    if (i == 0) return __stdinp;
    if (i == 1) return __stdoutp;
    if (i == 2) return __stderrp;
    return 0;
}

static int unavailable(Stream *s, unsigned mode) {
    if (s && s->mode && (s->mode & mode) == mode) return 0;
    *__error() = RT_EBADF;
    if (s && s->mode) s->indicators |= AT_ERROR;
    return 1;
}

static int overflow(Stream *s, size n, size item) {
    if (!item || n <= (size)-1 / item) return 0;
    *__error() = RT_EOVERFLOW;
    s->indicators |= AT_ERROR;
    return 1;
}

static size read_bytes(Stream *s, byte *data, size len) {
    if (s->indicators & AT_EOF) return 0;
    size done = 0;
    while (done < len) {
        count next = read(s->fd, data + done, len - done);
        if (next < 0) { s->indicators |= AT_ERROR; break; }
        if (!next) { s->indicators |= AT_EOF; break; }
        done += (size)next;
    }
    return done;
}

static size write_bytes(Stream *s, const byte *data, size len) {
    size done = 0;
    while (done < len) {
        count next = write(s->fd, data + done, len - done);
        if (next < 0) { s->indicators |= AT_ERROR; break; }
        if (!next) { *__error() = RT_EIO; s->indicators |= AT_ERROR; break; }
        done += (size)next;
    }
    return done;
}

Stream *fopen(const char *path, const char *mode) {
    if (!mode || mode[0] != 'r'
        || (mode[1] && (mode[1] != 'b' || mode[2]))) {
        *__error() = RT_EINVAL;
        return 0;
    }
    for (unsigned i = 0; i < EXTRA_STREAMS; ++i) {
        Stream *s = &files[i];
        if (s->mode) continue;
        int fd = open(path, 0);
        if (fd < 0) return 0;
        s->fd = fd;
        s->mode = READ;
        s->indicators = 0;
        return s;
    }
    *__error() = RT_EMFILE;
    return 0;
}

int fclose(Stream *s) {
    if (unavailable(s, 0)) return END;
    int fd = s->fd;
    s->mode = 0;
    return close(fd) < 0 ? END : 0;
}

int fileno(Stream *s) { return unavailable(s, 0) ? END : s->fd; }
int feof(Stream *s) { return !unavailable(s, 0) && (s->indicators & AT_EOF) != 0; }
int ferror(Stream *s) { return !unavailable(s, 0) && (s->indicators & AT_ERROR) != 0; }
void clearerr(Stream *s) { if (!unavailable(s, 0)) s->indicators = 0; }
int fflush(Stream *s) { return s && unavailable(s, 0) ? END : 0; }

int fgetc(Stream *s) {
    byte value;
    if (unavailable(s, READ)) return END;
    if (read_bytes(s, &value, 1)) return value;
#ifdef KITSUNE_STDIO_WRONG_EOF
    if (s->indicators & AT_EOF) return 0;
#endif
    return END;
}

int fputc(int value, Stream *s) {
    byte b = (byte)value;
    return !unavailable(s, WRITE) && write_bytes(s, &b, 1) == 1 ? b : END;
}

int fputs(const char *text, Stream *s) {
    if (unavailable(s, WRITE)) return END;
    size len = 0;
    while (text[len]) ++len;
    return write_bytes(s, (const byte *)text, len) == len ? 0 : END;
}

size fread(void *data, size item, size n, Stream *s) {
    if (!item || !n || unavailable(s, READ) || overflow(s, n, item)) return 0;
    return read_bytes(s, data, item * n) / item;
}

size fwrite(const void *data, size item, size n, Stream *s) {
    if (!item || !n || unavailable(s, WRITE) || overflow(s, n, item)) return 0;
    size bytes = write_bytes(s, data, item * n);
#ifdef KITSUNE_STDIO_WRONG_ITEMS
    return bytes;
#else
    return bytes / item;
#endif
}

int getc(Stream *s) { return fgetc(s); }
int putc(int c, Stream *s) { return fputc(c, s); }
int getchar(void) { return fgetc(kitsune_stdio_standard(0)); }
int putchar(int c) { return fputc(c, kitsune_stdio_standard(1)); }
int puts(const char *s) {
    Stream *stream = kitsune_stdio_standard(1);
    return fputs(s, stream) < 0 || fputc('\n', stream) < 0 ? END : 0;
}

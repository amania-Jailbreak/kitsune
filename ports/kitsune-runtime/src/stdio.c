// SPDX-License-Identifier: MIT OR Apache-2.0
// Original streams; unbuffered until configured. This internal type is not Darwin's FILE layout.
#include "abi.h"

typedef unsigned char byte;
typedef unsigned long size;
typedef long count;
typedef struct {
    int fd;
    unsigned mode;
    unsigned indicators;
    unsigned buffering;
    byte *buffer;
    size capacity, pending;
    byte local_buffer[256];
} Stream;
/* Public Darwin setvbuf mode values. Zero internal state means unbuffered. */
enum { IOFBF = 0, IOLBF = 1, IONBF = 2, BUFFER_FULL = 1, BUFFER_LINE = 2 };
enum { READ = 1, WRITE = 2, AT_EOF = 1, AT_ERROR = 2, END = -1, EXTRA_STREAMS = 8 };

extern count read(int, void *, size);
extern count write(int, const void *, size);
extern int open(const char *, int, ...);
extern int close(int);
extern int *__error(void);

static Stream in = {.fd=0, .mode=READ};
static Stream out = {.fd=1, .mode=WRITE};
static Stream err = {.fd=2, .mode=WRITE};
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

static size write_direct(Stream *s, const byte *data, size len) {
    size done = 0;
    while (done < len) {
        count next = write(s->fd, data + done, len - done);
        if (next < 0) { s->indicators |= AT_ERROR; break; }
        if (!next) { *__error() = RT_EIO; s->indicators |= AT_ERROR; break; }
        done += (size)next;
    }
    return done;
}

static int flush_output(Stream *s) {
    if (!s->pending) return 0;
    size written = write_direct(s, s->buffer, s->pending);
    if (written == s->pending) {
        s->pending = 0;
        return 0;
    }
    s->pending -= written;
    for (size i = 0; i < s->pending; ++i)
        s->buffer[i] = s->buffer[written + i];
    return END;
}

int setvbuf(Stream *s, char *buffer, int mode, size capacity) {
    if (unavailable(s, 0)) return END;
    if (mode != IOFBF && mode != IOLBF && mode != IONBF) {
        *__error() = RT_EINVAL;
        return END;
    }
    /* This runtime does not yet implement read-side buffering or seek-back
     * when a read stream is flushed; never silently claim that it does. */
    if (mode != IONBF && !(s->mode & WRITE)) {
        *__error() = RT_EINVAL;
        return END;
    }
    if (mode != IONBF && buffer && !capacity) {
        *__error() = RT_EINVAL;
        return END;
    }
    if (flush_output(s) < 0) return END;
    s->buffering = 0;
    s->buffer = 0;
    s->capacity = 0;
    if (mode != IONBF) {
        s->buffering = mode == IOLBF ? BUFFER_LINE : BUFFER_FULL;
        s->buffer = buffer ? (byte *)buffer : s->local_buffer;
        s->capacity = buffer ? capacity : sizeof(s->local_buffer);
        if (!buffer && capacity && capacity < s->capacity) s->capacity = capacity;
    }
    return 0;
}

static size write_bytes(Stream *s, const byte *data, size len) {
    if (!s->buffering) return write_direct(s, data, len);
    size used = 0;
    while (used < len) {
        if (s->pending == s->capacity && flush_output(s) < 0) break;
        const byte b = data[used];
        s->buffer[s->pending++] = b;
        if ((s->pending == s->capacity || (s->buffering == BUFFER_LINE && b == '\n'))
            && flush_output(s) < 0) {
            /* The last byte is still unsent if the flush stopped short; do
             * not retain it and also tell the caller to retry it. */
            --s->pending;
            break;
        }
        ++used;
    }
    return used;
}

#ifdef KITSUNE_STDIO_HOST_FCNTL
extern int kitsune_stdio_fd_flags(int fd);
#else
/* Darwin public fcntl #92, F_GETFL=3. Keep this private so standalone
 * stdio does not need to link the separate process veneers. */
static int kitsune_stdio_fd_flags(int fd) {
    register unsigned long x0 __asm__("x0") = (unsigned long)(long)fd;
    register unsigned long x1 __asm__("x1") = 3;
    register unsigned long x2 __asm__("x2") = 0;
    register unsigned long x16 __asm__("x16") = 92;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[carry], cs"
        : "+r"(x0), [carry] "=&r"(carry)
        : "r"(x1), "r"(x2), "r"(x16)
        : "cc", "memory");
    if (carry) { *__error() = (int)x0; return END; }
    return (int)x0;
}
#endif

static Stream *vacant_stream(void) {
    for (unsigned i = 0; i < EXTRA_STREAMS; ++i)
        if (!files[i].mode) return &files[i];
    *__error() = RT_EMFILE;
    return 0;
}

static Stream *attach_stream(Stream *s, int fd, unsigned access) {
    s->fd = fd;
    s->mode = access;
    s->indicators = 0;
    s->buffering = 0;
    s->buffer = 0;
    s->capacity = s->pending = 0;
    return s;
}

Stream *fdopen(int fd, const char *mode) {
    if (!mode || (mode[0]!='r' && mode[0]!='w' && mode[0]!='a')) {
        *__error() = RT_EINVAL;
        return 0;
    }
    unsigned access = mode[0]=='r' ? READ : WRITE;
    unsigned plus = 0, binary = 0;
    for (unsigned i = 1; mode[i]; ++i) {
        if (mode[i]=='+' && !plus) { plus=1; access=READ|WRITE; }
        else if (mode[i]=='b' && !binary) binary=1;
        else { *__error()=RT_EINVAL; return 0; }
    }
    int flags = kitsune_stdio_fd_flags(fd);
    if (flags < 0) return 0;
    /* Darwin access modes: O_RDONLY 0, O_WRONLY 1, O_RDWR 2. */
    const unsigned available = (flags&3)==0 ? READ : (flags&3)==1 ? WRITE :
                               (flags&3)==2 ? READ|WRITE : 0;
    if ((available & access) != access) { *__error()=RT_EBADF; return 0; }
    /* Setting append atomically would need F_SETFL. An existing append
     * descriptor already has the required kernel behavior. */
    if (mode[0]=='a' && !(flags&8)) { *__error()=RT_EINVAL; return 0; }
    Stream *s = vacant_stream();
    return s ? attach_stream(s,fd,access) : 0;
}

Stream *fopen(const char *path, const char *mode) {
    if (!mode || mode[0] != 'r'
        || (mode[1] && (mode[1] != 'b' || mode[2]))) {
        *__error() = RT_EINVAL;
        return 0;
    }
    Stream *s = vacant_stream();
    if (!s) return 0;
    const int fd = open(path,0);
    return fd<0 ? 0 : attach_stream(s,fd,READ);
}

#ifdef __APPLE__
/* The extension-name import shares the C prototype. Its file-open support
 * is the same read-only subset as this runtime's ordinary fopen. */
Stream *kitsune_fopen_ext(const char *, const char *) __asm__("_fopen$DARWIN_EXTSN");
Stream *kitsune_fopen_ext(const char *path,const char *mode) {
    return fopen(path,mode);
}
#endif

int fclose(Stream *s) {
    if (unavailable(s, 0)) return END;
    int fd = s->fd;
    const int status = flush_output(s);
    const int failure = *__error();
    s->mode = 0;
    s->buffering = 0;
    s->buffer = 0;
    s->capacity = s->pending = 0;
    const int closed = close(fd);
    if (status < 0) { *__error() = failure; return END; }
    return closed < 0 ? END : 0;
}

int fileno(Stream *s) { return unavailable(s, 0) ? END : s->fd; }
int feof(Stream *s) { return !unavailable(s, 0) && (s->indicators & AT_EOF) != 0; }
int ferror(Stream *s) { return !unavailable(s, 0) && (s->indicators & AT_ERROR) != 0; }
void clearerr(Stream *s) { if (!unavailable(s, 0)) s->indicators = 0; }
int fflush(Stream *s) {
    if (s) return unavailable(s, 0) ? END : flush_output(s);
    int failure = 0;
    Stream *standard[] = { &out, &err };
    for (unsigned i = 0; i < 2; ++i)
        if (flush_output(standard[i]) < 0 && !failure) failure = *__error();
    for (unsigned i = 0; i < EXTRA_STREAMS; ++i)
        if (files[i].mode && flush_output(&files[i]) < 0 && !failure) failure = *__error();
    if (failure) { *__error() = failure; return END; }
    return 0;
}

/* Darwin fpurge(3): discard user-space buffers without doing any I/O.
 * The current reader fetches exactly what each call uses and has no pushback. */
int fpurge(Stream *s) {
    if (unavailable(s, 0)) return END;
    s->pending = 0;
    return 0;
}

int fgetc(Stream *s) {
    byte value;
    if (unavailable(s, READ)) return END;
    if (read_bytes(s, &value, 1)) return value;
#ifdef KITSUNE_STDIO_WRONG_EOF
    if (s->indicators & AT_EOF) return 0;
#endif
    return END;
}

char *fgets(char *text, int count, Stream *s) {
    if (!text || count <= 0) { *__error()=RT_EINVAL; return 0; }
    if (unavailable(s,READ)) return 0;
    int used=0;
    while (used<count-1) {
        const int c=fgetc(s);
        if (c==END) {
            if (!used || !(s->indicators&AT_EOF)) return 0;
            break;
        }
        text[used++]=(char)c;
        if (c=='\n') break;
    }
    text[used]=0;
    return text;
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

// SPDX-License-Identifier: MIT OR Apache-2.0
// Original streams with the Darwin LP64 FILE fast-path prefix.
#include "abi.h"

typedef unsigned char byte;
typedef unsigned long size;
typedef long count;
typedef struct { byte *base; int size; } PublicBuffer;
typedef struct {
    /* Public LP64 ABI consumed by inline getc/putc and common macros. */
    byte *cursor;
    int readable, writable;
    short flags;
    short fd;
    PublicBuffer public_buffer;
    int line_limit;

    /* Reserve the rest of the published LP64 object, zeroed; other SDK
     * fields are not implemented and do not alias our private state. */
    byte reserved[108];

    /* Kitsune-only state, not exposed as Darwin private FILE fields. */
    unsigned mode, buffering;
    byte local_buffer[256];
} Stream;
#define FIELD(f,n) _Static_assert(__builtin_offsetof(Stream,f)==n,"Darwin FILE " #f)
FIELD(cursor,0); FIELD(readable,8); FIELD(writable,12); FIELD(flags,16);
FIELD(fd,18); FIELD(public_buffer,24); FIELD(line_limit,40); FIELD(mode,152);
_Static_assert(__builtin_offsetof(PublicBuffer,size)==8, "Darwin buffer size");
/* Public Darwin FILE bit values, separate from Kitsune's access state. */
enum { F_LINE=1, F_UNBUFFERED=2, F_READING=4, F_WRITING=8, F_UPDATE=16,
       F_EOF=32, F_ERROR=64 };
enum { IOFBF = 0, IOLBF = 1, IONBF = 2, BUFFER_FULL = 1, BUFFER_LINE = 2 };
enum { READ = 1, WRITE = 2, END = -1, EXTRA_STREAMS = 8 };

extern count read(int, void *, size);
extern count write(int, const void *, size);
extern int open(const char *, int, ...);
extern int close(int);
extern int *__error(void);

static Stream in = {.fd=0, .mode=READ, .flags=F_READING|F_UNBUFFERED};
static Stream out = {.fd=1, .mode=WRITE, .flags=F_WRITING|F_UNBUFFERED};
static Stream err = {.fd=2, .mode=WRITE, .flags=F_WRITING|F_UNBUFFERED};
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
    if (s && s->mode) s->flags |= F_ERROR;
    return 1;
}

static int overflow(Stream *s, size n, size item) {
    if (!item || n <= (size)-1 / item) return 0;
    *__error() = RT_EOVERFLOW;
    s->flags |= F_ERROR;
    return 1;
}

static size read_bytes(Stream *s, byte *data, size len) {
    if (s->flags & F_EOF) return 0;
    size done = 0;
    while (done < len) {
        count next = read(s->fd, data + done, len - done);
        if (next < 0) { s->flags |= F_ERROR; break; }
        if (!next) { s->flags |= F_EOF; break; }
        done += (size)next;
    }
    return done;
}

static size write_direct(Stream *s, const byte *data, size len) {
    size done = 0;
    while (done < len) {
        count next = write(s->fd, data + done, len - done);
        if (next < 0) { s->flags |= F_ERROR; break; }
        if (!next) { *__error() = RT_EIO; s->flags |= F_ERROR; break; }
        done += (size)next;
    }
    return done;
}

static size pending(const Stream *s) {
    if (!s->buffering || !(s->flags & F_WRITING)) return 0;
    return (size)(s->cursor-s->public_buffer.base);
}

/* Publish canonical cursor/counts. Unlike the counter, the cursor is not
 * already decremented by the calling SDK's inline putc slow-path branch. */
static void publish_buffer(Stream *s, size used) {
    s->cursor = s->public_buffer.base ? s->public_buffer.base+used : 0;
    s->readable = 0; /* Input is genuinely unbuffered in this profile. */
    s->writable = 0;
    s->line_limit = 0;
    if (!(s->flags & F_WRITING)) return;
    if (s->buffering == BUFFER_FULL) {
        s->writable = s->public_buffer.size - (int)used;
    } else if (s->buffering == BUFFER_LINE) {
        s->writable = -(int)used;
        s->line_limit = -s->public_buffer.size;
    }
}

static int flush_output(Stream *s) {
    size used = pending(s);
    if (!used) { publish_buffer(s, 0); return 0; }
    byte *base = s->public_buffer.base;
    size written = write_direct(s, base, used);
    for (size i = 0; i < used-written; ++i)
        base[i] = base[written+i];
    publish_buffer(s, used-written);
    return written == used ? 0 : END;
}

int setvbuf(Stream *s, char *buffer, int mode, size capacity) {
    if (unavailable(s, 0)) return END;
    if (mode != IOFBF && mode != IOLBF && mode != IONBF) {
        *__error() = RT_EINVAL;
        return END;
    }
    /* Input buffering and seek-back are outside this runtime profile. */
    if (mode != IONBF && (!(s->mode & WRITE) || (buffer && !capacity))) {
        *__error() = RT_EINVAL;
        return END;
    }
    if (mode != IONBF && capacity > 0x7fffffffUL) {
        *__error() = RT_EOVERFLOW;
        return END;
    }
    if (flush_output(s) < 0) return END;
    s->buffering = 0;
    s->public_buffer = (PublicBuffer){0};
    s->flags &= ~(F_LINE|F_UNBUFFERED);
    if (mode == IONBF) s->flags |= F_UNBUFFERED;
    else {
        s->buffering = mode == IOLBF ? BUFFER_LINE : BUFFER_FULL;
        if (mode == IOLBF) s->flags |= F_LINE;
        const size available = buffer ? capacity : sizeof(s->local_buffer);
        s->public_buffer.base = buffer ? (byte *)buffer : s->local_buffer;
        s->public_buffer.size = (int)(capacity && capacity < available ? capacity : available);
    }
    publish_buffer(s, 0);
    return 0;
}

void setbuf(Stream *s, char *buffer) {
    (void)setvbuf(s,buffer,buffer?IOFBF:IONBF,buffer?1024:0);
}

/* Existing input profile is unbuffered. Position is the real FD cursor;
 * refuse write/update and buffered input rather than invent a position. */
extern long lseek(int,long,int);
static int seekable_input(Stream *s) {
    if (unavailable(s, READ)) return 0;
    if (s->mode != READ || s->buffering) { *__error()=45; return 0; }
    return 1;
}
int fseeko(Stream *s,long offset,int whence) {
    if (!seekable_input(s)) return END;
    if (whence<0 || whence>2) { *__error()=RT_EINVAL; return END; }
    if (lseek(s->fd,offset,whence)<0) return END;
    s->flags &= ~F_EOF;
    publish_buffer(s,0);
    return 0;
}
int fseek(Stream *s,long offset,int whence) { return fseeko(s,offset,whence); }
long ftello(Stream *s) { return seekable_input(s)?lseek(s->fd,0,1):END; }
long ftell(Stream *s) { return ftello(s); }

static int prepare_read(Stream *s) {
    if (unavailable(s, READ)) { if (s) s->readable=0; return END; }
    if ((s->flags&F_WRITING) && flush_output(s)<0) return END;
    s->flags = (s->flags & ~F_WRITING) | F_READING;
    publish_buffer(s, 0);
    return 0;
}

static size write_bytes(Stream *s, const byte *data, size len) {
    if (!(s->flags & F_WRITING)) {
        s->flags = (s->flags & ~F_READING) | F_WRITING;
        publish_buffer(s, 0);
    }
    if (!s->buffering) { publish_buffer(s, 0); return write_direct(s, data, len); }
    size consumed = 0;
    while (consumed < len) {
        size n = pending(s);
        if (n == (size)s->public_buffer.size) {
            if (flush_output(s) < 0) break;
            n=0;
        }
        const byte b = data[consumed];
        s->public_buffer.base[n++] = b;
        publish_buffer(s, n);
        if ((n==(size)s->public_buffer.size || (s->buffering==BUFFER_LINE && b=='\n'))
            && flush_output(s)<0) {
            /* On partial flush the last byte hasn't been delivered. Drop it
             * from pending here so that the caller alone owns retrying it. */
            publish_buffer(s, pending(s)-1);
            break;
        }
        ++consumed;
    }
    return consumed;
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
    if (fd<0 || fd>32767) { *__error()=RT_EOVERFLOW; return 0; }
    s->fd = (short)fd;
    s->mode = access;
    s->flags = F_UNBUFFERED | (access==READ ? F_READING :
                               access==WRITE ? F_WRITING : F_UPDATE);
    s->buffering = 0;
    s->public_buffer = (PublicBuffer){0};
    publish_buffer(s, 0);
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
    if (!mode || (mode[0] != 'r' && mode[0] != 'w')
        || (mode[1] && (mode[1] != 'b' || mode[2]))) {
        *__error() = RT_EINVAL;
        return 0;
    }
    Stream *s = vacant_stream();
    if (!s) return 0;
    const unsigned access = mode[0]=='r' ? READ : WRITE;
    /* Darwin O_WRONLY|O_CREAT|O_TRUNC. The kernel applies umask and
     * checks whether the backing store can perform the write. */
    enum { DARWIN_WRITE_CREATE_TRUNCATE = 1 | 0x200 | 0x400 };
    const int fd = access==READ ? open(path,0)
                                : open(path,DARWIN_WRITE_CREATE_TRUNCATE,0666);
    if (fd<0) return 0;
    if (fd>32767) { (void)close(fd); *__error()=RT_EOVERFLOW; return 0; }
    return attach_stream(s,fd,access);
}

#ifdef __APPLE__
/* The extension-name import shares the C prototype. Its file-open support
 * is the same r/rb and w/wb subset as ordinary fopen. */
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
    s->flags = 0;
    s->fd = -1;
    s->public_buffer = (PublicBuffer){0};
    publish_buffer(s, 0);
    const int closed = close(fd);
    if (status < 0) { *__error() = failure; return END; }
    return closed < 0 ? END : 0;
}

int fileno(Stream *s) { return unavailable(s, 0) ? END : s->fd; }
int feof(Stream *s) { return !unavailable(s, 0) && (s->flags & F_EOF) != 0; }
int ferror(Stream *s) { return !unavailable(s, 0) && (s->flags & F_ERROR) != 0; }
void clearerr(Stream *s) { if (!unavailable(s, 0)) s->flags &= ~(F_EOF|F_ERROR); }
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
    publish_buffer(s, 0);
    return 0;
}

int fgetc(Stream *s) {
    byte value;
    if (prepare_read(s)<0) return END;
    if (read_bytes(s, &value, 1)) return value;
#ifdef KITSUNE_STDIO_WRONG_EOF
    if (s->flags & F_EOF) return 0;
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
            if (!used || !(s->flags&F_EOF)) return 0;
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
    if (!item || !n || prepare_read(s)<0 || overflow(s, n, item)) return 0;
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

/* Darwin SDK inline fill/flush callouts. Their counters may already be
 * decremented (including on unbuffered streams). The canonical cursor is
 * unchanged when that inline branch punts here. */
int __srget(Stream *s) { return fgetc(s); }
int __swbuf(int c, Stream *s) {
    if (unavailable(s, WRITE)) {
        if (s) publish_buffer(s, pending(s));
        return END;
    }
    return fputc(c, s);
}

int getc(Stream *s) { return fgetc(s); }
int putc(int c, Stream *s) { return fputc(c, s); }
int getchar(void) { return fgetc(kitsune_stdio_standard(0)); }
int putchar(int c) { return fputc(c, kitsune_stdio_standard(1)); }
int puts(const char *s) {
    Stream *stream = kitsune_stdio_standard(1);
    return fputs(s, stream) < 0 || fputc('\n', stream) < 0 ? END : 0;
}

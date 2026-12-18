// SPDX-License-Identifier: MIT OR Apache-2.0
// Independent descriptor, complete-object and stream-state checks.
#include "abi.h"
typedef unsigned long size;
typedef unsigned char byte;
typedef struct Stream Stream;

extern Stream *kitsune_stdio_standard(unsigned);
extern Stream *fopen(const char *, const char *);
extern int fclose(Stream *);
extern int fileno(Stream *);
extern int feof(Stream *);
extern int ferror(Stream *);
extern void clearerr(Stream *);
extern int fflush(Stream *);
extern int fgetc(Stream *);
extern int fputc(int, Stream *);
extern int fputs(const char *, Stream *);
extern size fread(void *, size, size, Stream *);
extern size fwrite(const void *, size, size, Stream *);
extern int close(int);
extern int *__error(void);
extern void _exit(int);
#define REF(n) static __typeof__(&n) volatile p_##n = n
REF(kitsune_stdio_standard);
REF(fopen); REF(fclose); REF(fileno); REF(feof); REF(ferror); REF(clearerr);
REF(fflush); REF(fgetc); REF(fputc); REF(fputs); REF(fread); REF(fwrite);
REF(close); REF(__error); REF(_exit);
#undef REF

#ifdef KITSUNE_STDIO_DIRECT_DATA
extern Stream *__stdinp, *__stdoutp, *__stderrp;
static Stream **volatile data_in = &__stdinp;
static Stream **volatile data_out = &__stdoutp;
static Stream **volatile data_err = &__stderrp;
#endif

__attribute__((noreturn)) static void done(int status) {
    p__exit(status);
    for (;;) {}
}
#define CHECK(c, failure) do { if (!(c)) done(failure); } while (0)

int main(void) {
    static const char path[] = "/usr/share/kitsune-runtime/stdio-input";
    Stream *in = p_kitsune_stdio_standard(0), *out = p_kitsune_stdio_standard(1);
    Stream *err = p_kitsune_stdio_standard(2);
    CHECK(in && out && err && in != out && out != err && p_fileno(in) == 0
        && p_fileno(out) == 1 && p_fileno(err) == 2 && !p_kitsune_stdio_standard(3), 40);
#ifdef KITSUNE_STDIO_DIRECT_DATA
    CHECK(*data_in == in && *data_out == out && *data_err == err, 57);
    CHECK(p_fputs("kitsune stdio: writable data imports PASS\n", out) >= 0, 57);
#endif
    Stream *f = p_fopen(path, "rb");
    CHECK(f && p_fileno(f) >= 3, 41);
    byte got[] = {0x5a, 0x5a, 0x5a, 0x5a};
    int *e = p___error();
    *e = 66;
    CHECK(p_fread(got, 0, (size)-1, f) == 0 && got[0] == 0x5a
        && *e == 66 && !p_ferror(f) && !p_feof(f), 41);
    // Three file bytes, requested as two two-byte objects. Return one object,
    // deliver final partial byte, stop before adjacent sentinel.
    CHECK(p_fread(got, 2, 2, f) == 1 && got[0] == 'A' && got[1] == 0xff
        && got[2] == 'B' && got[3] == 0x5a && p_feof(f) && !p_ferror(f), 41);
    CHECK(p_fgetc(f) == -1 && p_feof(f) && !p_ferror(f) && *e == 66, 42);
    p_clearerr(f);
    CHECK(!p_feof(f) && !p_ferror(f), 43);
    CHECK(p_fgetc(f) == -1 && p_feof(f) && !p_ferror(f), 42);
    CHECK(p_fclose(f) == 0, 43);
    f = p_fopen(path, "r");
    CHECK(f && p_fgetc(f) == 'A' && p_fgetc(f) == 255 && p_fgetc(f) == 'B', 44);
    CHECK(p_fputs("not writable", f) == -1 && p_ferror(f) && !p_feof(f)
        && *e == RT_EBADF, 45);
    p_clearerr(f);
    CHECK(p_close(p_fileno(f)) == 0 && p_fgetc(f) == -1
        && p_ferror(f) && !p_feof(f) && *e == RT_EBADF && p_fclose(f) == -1, 46);
    CHECK(!p_fopen(path, "a+") && *e == RT_EINVAL, 46);
    CHECK(p_fread(got, (size)-1, 2, in) == 0 && *e == RT_EOVERFLOW && p_ferror(in), 47);
    p_clearerr(in);
    CHECK(p_fputs("kitsune stdio: INPUT PASS\n", out) >= 0, 48);
    CHECK(p_fwrite("OUT:", 2, 2, out) == 2, 49);
    CHECK(p_fputc(0x14b, out) == 'K' && p_fputc('\n', out) == '\n', 50);
    CHECK(p_fputs("ERR:K\n", err) >= 0 && p_fflush(err) == 0 && p_fflush(0) == 0
        && !p_ferror(err) && !p_ferror(out), 51);
    CHECK(p_fputs("kitsune stdio: OUTPUT PASS\n", out) >= 0, 52);
    done(0);
}

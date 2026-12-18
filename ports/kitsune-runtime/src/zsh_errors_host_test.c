// SPDX-License-Identifier: MIT OR Apache-2.0
// Compile zsh_errors.c separately with -Dstrerror=kitsune_strerror.
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
extern char *kitsune_strerror(int);

int main(void) {
    const char *saved = kitsune_strerror(12);
    errno = EINTR;
    for (int code = 0; code <= 106; ++code) {
        const char *detail = kitsune_strerror(code);
        assert(detail && *detail && strncmp(detail, "Unknown error ", 14));
        assert(errno == EINTR);
    }
    assert(!strcmp(saved, "Cannot allocate memory"));
    assert(!strcmp(kitsune_strerror(2), "File or directory not found"));
    assert(!strcmp(kitsune_strerror(13), "Permission denied"));
    assert(!strcmp(kitsune_strerror(32), "Broken pipe"));
    assert(!strcmp(kitsune_strerror(78), "Function not implemented"));
    assert(strcmp(kitsune_strerror(45), kitsune_strerror(102)) != 0);
    const int bad[] = {-1, -12, 107, 108, INT_MIN, INT_MAX};
    for (unsigned i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) {
        char expected[48];
        snprintf(expected, sizeof(expected), "Unknown error %d", bad[i]);
        errno = ENOMEM;
        assert(!strcmp(kitsune_strerror(bad[i]), expected));
        assert(errno == ENOMEM);
    }
    assert(!strcmp(saved, "Cannot allocate memory"));
    puts("Darwin strerror: full known range and signed fallback PASS");
}

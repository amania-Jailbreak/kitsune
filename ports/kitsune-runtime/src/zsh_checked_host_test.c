// SPDX-License-Identifier: MIT OR Apache-2.0
// POSIX host process and shared memory verify violation cannot modify output.
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
extern void *kit_memcpy_chk(void *, const void *, size_t, size_t);
extern char *kit_strcpy_chk(char *, const char *, size_t);
extern char *kit_strcat_chk(char *, const char *, size_t);
extern char *kit_strncat_chk(char *, const char *, size_t, size_t);
extern void *kit_memccpy(void *, const void *, int, size_t);
extern void kit_memset_pattern16(void *, const void *, size_t);

#define REQUIRE(e) do { if (!(e)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #e); exit(1); } } while (0)

static void success(void) {
    char dest[12] = "wxyz";
    REQUIRE(kit_memcpy_chk(dest, "AB", 2, 2) == dest && !strcmp(dest, "AByz"));
    REQUIRE(kit_strcpy_chk(dest, "hello", 6) == dest && !strcmp(dest, "hello"));
    REQUIRE(kit_strcat_chk(dest, "World", 11) == dest && !strcmp(dest, "helloWorld"));
    const char bounded[2] = {'-', '?'};
    REQUIRE(kit_strncat_chk(dest, bounded, 1, 12) == dest && !strcmp(dest, "helloWorld-"));
    REQUIRE(kit_strncat_chk(dest, bounded, 0, 12) == dest && !strcmp(dest, "helloWorld-"));
    REQUIRE(kit_strcpy_chk(dest, "p", (size_t)-1) == dest && !strcmp(dest, "p"));
    REQUIRE(kit_strncat_chk(dest, bounded, 2, 4) == dest && !strcmp(dest, "p-?"));
    const unsigned char bytes[] = {5, 255, 11, 12};
    unsigned char changed[] = {1, 2, 3, 4};
    REQUIRE(kit_memccpy(changed, bytes, -1, 4) == changed + 2 &&
        changed[0] == 5 && changed[1] == 255 && changed[2] == 3);
    REQUIRE(!kit_memccpy(changed, bytes, 12, 3) &&
        changed[0] == 5 && changed[1] == 255 && changed[2] == 11 && changed[3] == 4);
    unsigned char pattern[17], out[38];
    for (unsigned i = 0; i < sizeof(pattern); ++i) pattern[i] = (unsigned char)(0x80 + i);
    memset(out, 0x2c, sizeof(out));
    kit_memset_pattern16(out + 1, pattern + 1, 35);
    REQUIRE(out[0] == 0x2c && out[36] == 0x2c && out[37] == 0x2c);
    for (unsigned i = 0; i < 35; ++i) REQUIRE(out[i+1] == pattern[i%16+1]);
    kit_memset_pattern16(out, pattern, 0);
    REQUIRE(out[0] == 0x2c);
}

static void negative(unsigned mode, char *p) {
    switch (mode) {
    case 0: (void)kit_memcpy_chk(p, "ABCDE", 5, 4); break;
    case 1: (void)kit_strcpy_chk(p, "WXYZ", 4); break;
    case 2: (void)kit_strcat_chk(p, "long", 6); break;
    case 3: (void)kit_strncat_chk(p, "second", 4, 6); break;
    case 4: (void)kit_strcat_chk(p, "x", 3); break; // no NUL in declared size
    case 5: (void)kit_strncat_chk(p, "unused", 0, 3); break; // same, even with zero bound
    case 6: (void)kit_strcpy_chk(p, "", 0); break;
    default: _exit(97);
    }
    _exit(96); // returning or silently truncating is a detectable failure.
}

int main(void) {
    success();
    unsigned char *shared = mmap(0, 4096, PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(shared != MAP_FAILED);
    for (unsigned mode = 0; mode <= 6; ++mode) {
        memset(shared, 0x6b, 4096);
        memcpy(shared + 128, "abc", 4);
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) negative(mode, (char *)shared + 128);
        int status;
        REQUIRE(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 134);
        for (unsigned i = 0; i < 4096; ++i)
            REQUIRE(shared[i] == (i >= 128 && i < 132 ? (unsigned char)"abc"[i-128] : 0x6b));
    }
    REQUIRE(munmap(shared, 4096) == 0);
    puts("zsh checked: positive byte/string/pattern cases and seven unchanged shared-buffer failures PASS");
    return 0;
}

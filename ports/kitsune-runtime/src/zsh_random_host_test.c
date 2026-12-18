// SPDX-License-Identifier: MIT OR Apache-2.0
// Call the original generator, not the host's rand implementation.
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

extern void kit_srand(unsigned);
extern int kit_rand(void);
#define REQUIRE(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

int main(void) {
    int unseeded[128], a[128];
    unsigned seen = 0;
    errno = 66;
    for (unsigned i = 0; i < 128; ++i) unseeded[i] = kit_rand();
    kit_srand(1);
    for (unsigned i = 0; i < 128; ++i) REQUIRE(kit_rand() == unseeded[i]);
    kit_srand(0);
    for (unsigned i = 0; i < 128; ++i) a[i] = kit_rand();
    kit_srand(0);
    for (unsigned i = 0; i < 128; ++i) REQUIRE(kit_rand() == a[i]);
    REQUIRE(a[0] != unseeded[0]);
    kit_srand(UINT_MAX);
    for (unsigned i = 0; i < 100000; ++i) {
        int result = kit_rand();
        REQUIRE(result >= 0 && (unsigned)result <= 0x7fffffffU);
        seen |= 1u << ((unsigned)result >> 26);
    }
    REQUIRE(seen == UINT_MAX && errno == 66);
    puts("zsh rand: default/explicit seeds, repeatability, full high bucket coverage, errno PASS");
    return 0;
}

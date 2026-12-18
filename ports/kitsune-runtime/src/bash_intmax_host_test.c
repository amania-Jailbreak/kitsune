// SPDX-License-Identifier: MIT OR Apache-2.0
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
extern intmax_t kitsune_strtoimax(const char *,char **,int);
extern uintmax_t kitsune_strtoumax(const char *,char **,int);
static int error_number;
int *__error(void) { return &error_number; }

int main(void) {
    char *end=0;
    assert(kitsune_strtoimax(" -0x2aq",&end,0)==-42 && *end=='q');
    assert(kitsune_strtoimax("-9223372036854775808",&end,10)==INTMAX_MIN && !*end);
    error_number=13;
    assert(kitsune_strtoimax("9223372036854775808",&end,10)==INTMAX_MAX && !*end && error_number==34);
    error_number=13;
    assert(kitsune_strtoumax("-1!",&end,10)==UINTMAX_MAX && *end=='!' && error_number==13);
    assert(kitsune_strtoumax("18446744073709551616",&end,10)==UINTMAX_MAX && !*end && error_number==34);
    puts("Darwin LP64 strtoimax/strtoumax through Kitsune converters PASS");
}

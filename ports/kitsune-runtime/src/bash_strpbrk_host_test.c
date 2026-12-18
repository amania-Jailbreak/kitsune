// SPDX-License-Identifier: MIT OR Apache-2.0
#include <assert.h>
#include <string.h>
#include <stdio.h>
extern char *kitsune_strpbrk(const char *,const char *);
int main(void) {
    char s[16], a[8];
    unsigned state=1;
    for (unsigned trial=0;trial<32768;++trial) {
        for (unsigned n=0;n<sizeof(s);++n) {
            state=1664525u*state+1013904223u;s[n]=(char)(state>>24);
        }
        for (unsigned n=0;n<sizeof(a);++n) {
            state=1664525u*state+1013904223u;a[n]=(char)(state>>24);
        }
        s[trial%sizeof s]=0;a[(trial>>4)%sizeof a]=0;
        assert(kitsune_strpbrk(s,a)==strpbrk(s,a));
    }
    puts("Kitsune strpbrk exact first byte/unsigned bytes/empty PASS");
}

/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include <assert.h>
#define KITSUNE_HEAP_HOST 1
#define malloc heap_malloc
#define free heap_free
#define calloc heap_calloc
#define realloc heap_realloc
#include "zsh_heap.c"
enum { MAPS = 12, MAP_SIZE = 262144, LIVE = 1400 };
static _Alignas(16) byte pages[MAPS][MAP_SIZE];
static unsigned in_use[MAPS], calls, releases, fail;
static int error;
int *__error(void) { return &error; }
void *kitsune_heap_map(size n) {
    if (n>MAP_SIZE || fail) return 0;
    for (unsigned i=0;i<MAPS;++i) if (!in_use[i]) {
        in_use[i]=1; ++calls; return pages[i];
    }
    return 0;
}
int kitsune_heap_unmap(void *p,size n) {
    assert(n<=MAP_SIZE);
    for (unsigned i=0;i<MAPS;++i) if (p==pages[i]) {
        assert(in_use[i]);in_use[i]=0;++releases;return 1;
    }
    assert(0);return 0;
}
int main(void) {
    byte *live[LIVE];
    for (unsigned i=0;i<LIVE;++i) {
        live[i]=heap_malloc(16+(i%96));
        assert(live[i] && (size)live[i]%16==0);
        for (unsigned j=0;j<16+(i%96);++j) live[i][j]=(byte)i;
    }
    assert(calls<7);
    for (unsigned i=0;i<LIVE;++i)
        for (unsigned j=0;j<16+(i%96);++j) assert(live[i][j]==(byte)i);
    for (unsigned i=0;i<LIVE;i+=2) heap_free(live[i]);
    for (unsigned i=1;i<LIVE;i+=2) {
        byte *p=heap_realloc(live[i],128);
        assert(p);for (unsigned j=0;j<16+(i%96);++j) assert(p[j]==(byte)i);
        assert(heap_realloc(p,8)==p);heap_free(p);
    }
    assert(releases && calls-releases==1);
    byte *a=heap_malloc(64),*b=heap_malloc(64),*c=heap_malloc(64);
    assert(a&&b&&c);
    heap_free(b);assert(heap_realloc(a,112)==a);
    a[0]=77;fail=1;assert(!heap_realloc(a,100000)&&error==RT_ENOMEM&&a[0]==77);
    assert(!heap_calloc((size)-1,2)&&error==RT_ENOMEM);
    heap_free(a);heap_free(c);fail=0;
    byte *z=heap_calloc(64,4);assert(z);
    for(unsigned i=0;i<256;++i)assert(!z[i]);
    assert(!heap_realloc(z,0));
    void *zero=heap_malloc(0);assert(zero);heap_free(zero);heap_free(0);
}

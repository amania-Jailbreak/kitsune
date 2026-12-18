// SPDX-License-Identifier: MIT OR Apache-2.0
#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
extern int k_mblen(const char *, size_t);
extern size_t k_mbrtowc(int *, const char *, size_t, void *);
extern size_t k_mbrlen(const char *, size_t, void *);
extern int k_mbsinit(const void *);
extern size_t k_wcrtomb(char *, int, void *);
extern size_t k_mbsnrtowcs(int *, const char **, size_t, size_t, void *);
extern size_t k_wcsnrtombs(char *, const int **, size_t, size_t, void *);
extern size_t k_mbsrtowcs(int *, const char **, size_t, void *);
extern size_t k_wcsrtombs(char *, const int **, size_t, void *);
static int number;
int *__error(void) { return &number; }

int main(void) {
    unsigned char state[128]={0};
    const char input[] = "ab\0";
    const char invalid[] = {'a', (char)0xc3, 0};
    int w[4]={-1,-1,-1,-1};
    char b[4]={'?','?','?','?'};
    assert(k_mbsinit(0) && k_mbsinit(state));
    state[127]=1; assert(!k_mbsinit(state)); state[127]=0;
    assert(k_mblen(0,0)==0 && k_mblen(input,0)==-1 && k_mblen(input,1)==1);
    assert(k_mbrlen(input,0,state)==(size_t)-2);
    assert(k_mbrtowc(w,0,0,state)==0 && w[0]==-1);
    assert(k_mbrtowc(w,input,1,state)==1 && w[0]=='a');
    assert(!k_mbrtowc(w,input+2,1,state) && w[0]==0);
    assert(k_mbrtowc(w,invalid+1,1,state)==(size_t)-1 && number==92 && w[0]==0);
    assert(k_wcrtomb(0,10000,state)==1 && k_wcrtomb(b,'A',state)==1 && b[0]=='A');
    assert(k_wcrtomb(b,-1,state)==(size_t)-1 && number==92 && b[0]=='A');

    const char *src=input;
    assert(k_mbsrtowcs(0,&src,0,state)==2 && src==input);
    assert(k_mbsnrtowcs(w,&src,1,4,state)==1 && src==input+1 && w[0]=='a' && w[1]==-1);
    assert(k_mbsrtowcs(w+1,&src,1,state)==1 && src==input+2 && w[1]=='b' && w[2]==-1);
    assert(k_mbsrtowcs(w+2,&src,2,state)==0 && !src && w[2]==0 && w[3]==-1);
    src=invalid;
    assert(k_mbsrtowcs(0,&src,0,state)==(size_t)-1 && src==invalid);
    assert(k_mbsrtowcs(w,&src,4,state)==(size_t)-1 && src==invalid+1 && number==92);

    const int wides[3]={'u','v',0}, invalid_w[3]={'u',128,0};
    const int *wsrc=wides;
    assert(k_wcsrtombs(0,&wsrc,0,state)==2 && wsrc==wides);
    assert(k_wcsnrtombs(b,&wsrc,1,4,state)==1 && wsrc==wides+1 && b[0]=='u' && b[1]=='?');
    assert(k_wcsrtombs(b+1,&wsrc,1,state)==1 && wsrc==wides+2 && b[1]=='v' && b[2]=='?');
    assert(k_wcsrtombs(b+2,&wsrc,2,state)==0 && !wsrc && !b[2] && b[3]=='?');
    wsrc=invalid_w;
    assert(k_wcsrtombs(0,&wsrc,0,state)==(size_t)-1 && wsrc==invalid_w);
    assert(k_wcsrtombs(b,&wsrc,4,state)==(size_t)-1 && wsrc==invalid_w+1 && number==92);
    assert(k_mbsinit(state));
    puts("Kitsune C-locale conversion bounded/count/restart/invalid cases PASS");
}

#include <assert.h>
#include <stdint.h>
#define __udivti3 kitsune_div128
#include "udivti3.c"
#undef __udivti3
static uint64_t pull(void){
    static uint64_t s=0x8dbc903b3d4fdc2dULL;
    s^=s>>12;s^=s<<25;s^=s>>27;
    return s*0x2545f4914f6cdd1dULL;
}
int main(void) {
    U128 all=~(U128)0;
    assert(kitsune_div128(all,1)==all);
    assert(kitsune_div128(all,all)==1);
    assert(kitsune_div128(all,((U128)1<<127)+1)==1);
    assert(kitsune_div128(0,all)==0);
    for(unsigned i=0;i<10000;++i){
        U128 a=((U128)pull()<<64)|pull();
        U128 b=(((U128)pull()<<64)|pull())>>(i%128);
        b|=1;
        assert(kitsune_div128(a,b)==a/b);
    }
}

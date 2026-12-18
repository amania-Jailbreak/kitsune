/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include <assert.h>
#include <limits.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#define sprintf guest_sprintf
#define snprintf guest_snprintf
#define vsprintf guest_vsprintf
#define vsnprintf guest_vsnprintf
#define printf guest_printf
#define vprintf guest_vprintf
#define fprintf guest_fprintf
#define vfprintf guest_vfprintf
#define fwrite guest_fwrite
#define _exit checked_exit
#include "zsh_format.c"
#undef sprintf
#undef snprintf
#undef vsprintf
#undef vsnprintf
#undef printf
#undef vprintf
#undef fprintf
#undef vfprintf
#undef fwrite
#undef _exit

static int error, fail;
int *__error(void){return &error;}
static char sink[256];
static size used;
static jmp_buf terminated;
static int termination_code;
_Noreturn void checked_exit(int status){termination_code=status;longjmp(terminated,1);}
Stream *kitsune_stdio_standard(unsigned fd){return fd==1?(Stream*)sink:0;}
size guest_fwrite(const void*p,size item,size n,Stream*s){
    assert(s==(Stream*)sink && item==1);
    if(fail){error=5;return 0;}
    assert(n<=sizeof(sink)-used);memcpy(sink+used,p,n);used+=n;return n;
}
#define CHECK(fmt, ...) do { \
    char local[256], native[256]; \
    for(unsigned cap=0;cap<48;++cap){ \
        memset(local,'!',sizeof(local));memset(native,'!',sizeof(native)); \
        int a=guest_snprintf(local,cap,fmt,__VA_ARGS__); \
        int b=snprintf(native,cap,fmt,__VA_ARGS__); \
        assert(a==b && !memcmp(local,native,sizeof(local))); \
    } \
} while(0)
int main(void) {
    CHECK("%012d|%12d|%-9.5i|%+.0d|% 4i",INT_MIN,77,-8,0,5);
    CHECK("%#23.12x|%#08X|%#.0o|%.0u|%#o",32u,16u,0u,0u,8u);
    CHECK("%hhd|%hhu|%hd|%hu|%ld|%llu|%zu|%td|%jd",128,256,32768,65536,
          LONG_MIN,ULLONG_MAX,(size_t)18,(long)-9,(long)42);
    CHECK("%*.*s|%*.*d|%10c|%%", -9,3,"abcdef",12,-1,-4,'!');
    CHECK("%s|%.0s|%3c", "", "x", 0);
    CHECK("%14p",(void *)0x1230);
    for (unsigned i=1;i<99;++i)
        CHECK("%+#0*x|%#0*o|%-*.*d",(int)(i%23),i,(int)(i%13),i,
              (int)(i%19),(int)(i%11),(int)i-50);
    assert(guest_printf("test %d",42)==7 && used==7 && !memcmp(sink,"test 42",7));
    fail=1; assert(guest_fprintf((Stream*)sink,"bad")==-1&&error==5);
    static char bound[5]="!!!!";
    if (!setjmp(terminated)) {
        (void)__sprintf_chk(bound,0,4,"%s","hello");
        assert(0);
    }
    assert(termination_code==134 && !memcmp(bound,"!!!!",5));
    assert(__sprintf_chk(bound,0,4,"%s","ok")==2&&!strcmp(bound,"ok")&&bound[3]=='!');
    assert(guest_snprintf(0,0,"%s","hello")==5);
    assert(guest_snprintf(bound,4,"%f",1.0)==-1&&error==22);
    assert(guest_snprintf(bound,4,"%*s",INT_MIN,"hello")==-1&&error==84);
}

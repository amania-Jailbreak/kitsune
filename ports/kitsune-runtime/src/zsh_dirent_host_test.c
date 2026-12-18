/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define KITSUNE_DIRENT_HOST_TEST 1
#define opendir test_opendir
#define readdir test_readdir
#define rewinddir test_rewinddir
#define closedir test_closedir
#define open fake_open
#define close fake_close
#define lseek fake_lseek
#define malloc fake_malloc
#define free fake_free
#include "zsh_dirent.c"
#undef malloc
#undef free

static unsigned char wire[1024];
static int error, open_failed, close_failed, seek_failed, alloc_failed, reads, closes, seeks;
static long answer;
int *__error(void){return &error;}
int fake_open(const char *p,int flags,...) {
    assert(p && flags==(DIRECTORY|CLOEXEC));
    if(open_failed){error=20;return -1;}
    return 7;
}
int fake_close(int fd){assert(fd==7);++closes;if(close_failed){error=9;return -1;}return 0;}
long long fake_lseek(int fd,long long n,int how){
    assert(fd==7&&n==0&&how==0);++seeks;
    if(seek_failed){error=29;return -1;}
    return 0;
}
void *fake_malloc(Size n){return alloc_failed ? NULL : malloc(n);}
void fake_free(void *p){free(p);}
long kitsune_test_getdirentries(int fd,unsigned char *out,Size count){
    assert(fd==7&&count==1024);
    ++reads;
    if(answer>0&&answer<=1024)memcpy(out,wire,(Size)answer);
    long result=answer;answer=0;return result;
}
static unsigned record(unsigned pos,unsigned name,unsigned short len){
    unsigned char *b=wire+pos;
    memset(b,0,280);b[0]=11;b[8]=9;b[16]=(unsigned char)len;b[17]=(unsigned char)(len>>8);
    b[18]=(unsigned char)name;b[20]=8;
    memset(b+21,'q',name);return pos+len;
}
int main(void){
    open_failed=1;assert(!test_opendir("nondir")&&error==20&&closes==0);open_failed=0;
    alloc_failed=1;assert(!test_opendir("dir")&&error==12&&closes==1);alloc_failed=0;
    DIR *d=test_opendir("dir");assert(d&&error==12);
    answer=record(record(0,1,24),255,280);
    struct dirent *e=test_readdir(d);
    assert(e&&e->d_ino==11&&e->d_seekoff==9&&e->d_reclen==24&&e->d_type==8&&!strcmp(e->d_name,"q"));
    e=test_readdir(d);assert(e&&e->d_reclen==280&&e->d_namlen==255&&strlen(e->d_name)==255&&reads==1);
    error=73;assert(!test_readdir(d)&&error==73&&reads==2);
    answer=-9;assert(!test_readdir(d)&&error==9);
    for(unsigned variant=0;variant<8;++variant){
        answer=record(0,1,24);
        switch(variant){
            case 0:answer=20;break;                        /* partial header */
            case 1:wire[16]=0;break;                      /* zero reclen */
            case 2:wire[16]=25;break;                     /* unaligned */
            case 3:wire[21]='/';break;                    /* invalid component */
            case 4:wire[21]=0;break;                      /* embedded NUL */
            case 5:wire[22]='x';break;                    /* no terminator */
            case 6:wire[19]=1;break;                      /* excessive namlen */
            case 7:answer=2048;break;                     /* impossible read count */
        }
        assert(!test_readdir(d)&&error==5);
        int called=reads;
        assert(!test_readdir(d)&&error==5&&reads==called);
        seek_failed=1;test_rewinddir(d);assert(error==29);
        assert(!test_readdir(d)&&error==5&&reads==called);
        seek_failed=0;test_rewinddir(d);
    }
    answer=record(0,3,32);
    assert(test_readdir(d)&&seeks==16);
    close_failed=1;assert(test_closedir(d)==-1&&error==9&&closes==2);
    puts("directory streams host malformed and lifecycle PASS");
}

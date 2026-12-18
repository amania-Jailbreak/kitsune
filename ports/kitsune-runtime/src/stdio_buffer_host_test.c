/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Host-only contract checks; syscall veneers are injected by this fixture. */
#include <assert.h>
#define __attribute__(x)
#define KITSUNE_STDIO_HOST_FCNTL 1
#define read host_read
#define write host_write
#define open host_open
#define close host_close
#include "stdio.c"
#undef open
#undef read
#undef write
#undef close
#undef __attribute__
static int errnum, failed, short_write, closed;
static char output[128];
static unsigned used;
int *__error(void) { return &errnum; }
int host_open(const char *path, int flags, ...) { (void)path;(void)flags;return 6; }
int host_close(int fd) { closed=fd;return 0; }
int kitsune_stdio_fd_flags(int fd) {
    if (fd==6) return 0;
    if (fd==7) return 1;
    if (fd==8) return 2;
    if (fd==9) return 1|8;
    errnum=RT_EBADF;return -1;
}
long host_read(int fd,void *p,size n) {
    static unsigned at;
    static const char input[]="a\nbc";
    (void)fd;
    if (!n || !input[at]) return 0;
    *(char *)p=input[at++];
    return 1;
}
long host_write(int fd,const void *p,size n) {
    (void)fd;
    if (failed) { errnum=5;return -1; }
    if (short_write) { n=1;short_write=0;failed=1; }
    for(size i=0;i<n;i++) output[used++]=((const char*)p)[i];
    return (long)n;
}
int main(void) {
    Stream *in=kitsune_stdio_standard(0), *out=kitsune_stdio_standard(1);
    Stream *err=kitsune_stdio_standard(2);
    char scratch[8];
    assert(!fdopen(-1,"r")&&errnum==RT_EBADF);
    assert(!fdopen(6,"w")&&errnum==RT_EBADF);
    assert(!fdopen(7,"r+")&&errnum==RT_EBADF);
    assert(!fdopen(7,"a")&&errnum==RT_EINVAL);
    assert(!fdopen(8,"r++")&&errnum==RT_EINVAL);
    Stream *wr=fdopen(7,"wb");
    assert(wr&&fileno(wr)==7&&fclose(wr)==0&&closed==7);
    wr=fdopen(9,"a");
    assert(wr&&fclose(wr)==0&&closed==9);
    Stream *rd=fdopen(6,"rb");
    assert(rd&&fgets(scratch,1,rd)==scratch&&!scratch[0]);
    assert(fgets(scratch,8,rd)==scratch&&scratch[0]=='a'&&scratch[1]=='\n'&&!scratch[2]);
    assert(fgets(scratch,8,rd)==scratch&&scratch[0]=='b'&&scratch[1]=='c'&&!scratch[2]);
    assert(!fgets(scratch,8,rd)&&feof(rd)&&fclose(rd)==0&&closed==6);
    assert(setvbuf(in,0,IONBF,0)==0);
    assert(setvbuf(in,0,IOFBF,0)==-1&&errnum==RT_EINVAL);
    assert(setvbuf(out,scratch,IOLBF,sizeof(scratch))==0);
    assert(fputs("ab",out)==0&&used==0&&scratch[1]=='b');
    assert(fputc('\n',out)=='\n'&&used==3&&output[2]=='\n');
    assert(setvbuf(out,0,IOFBF,5)==0&&setvbuf(err,0,IOFBF,0)==0);
    assert(fputs("xyz",out)==0&&fputs("!",err)==0&&used==3);
    assert(fflush(0)==0&&used==7&&output[3]=='x'&&output[6]=='!');
    assert(fpurge(0)==-1&&errnum==RT_EBADF);
    assert(fputs("gone",out)==0&&fpurge(out)==0&&fflush(out)==0&&used==7);
    assert(fputs("1234",out)==0);
    short_write=1;
    assert(fputc('5',out)==-1&&used==8&&output[7]=='1');
    failed=0;
    assert(fflush(out)==0&&used==11&&output[10]=='4');
    assert(fputc('5',out)=='5'&&used==11&&fclose(out)==0&&closed==1);
    assert(used==12&&output[11]=='5');
    assert(fputs("z",err)==0);
    failed=1;
    assert(fclose(err)==-1&&closed==2&&errnum==5);
}

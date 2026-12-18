// SPDX-License-Identifier: MIT OR Apache-2.0
// Original bounded guest wrapper for separately obtained zlib 1.4.
#include "zlib.h"
typedef unsigned long U;
struct R { U value; unsigned carry; };
static struct R bsd(U nr,U a,U b,U c) {
    register U x0 __asm__("x0")=a,x1 __asm__("x1")=b,x2 __asm__("x2")=c;
    register U x16 __asm__("x16")=nr;
    unsigned carry;
    __asm__ volatile("svc #0x80\n\tcset %w[e],cs":"+r"(x0),[e]"=&r"(carry):
        "r"(x1),"r"(x2),"r"(x16):"memory","cc");
    return (struct R){x0,carry};
}
__attribute__((noreturn)) static void done(U status) {
    bsd(1,status,0,0); for(;;){}
}
static int write_fd(U fd,const void *bytes,U size) {
    const unsigned char *b=bytes;
    while(size) {
        struct R r=bsd(4,fd,(U)b,size);
        if(r.carry&&r.value==4) continue;
        if(r.carry||!r.value||r.value>size) return -1;
        size-=r.value; b+=r.value;
    }
    return 0;
}
static int write_all(const void *b,U n) { return write_fd(1,b,n); }
static long read_one(U fd,void *b,U n) {
    struct R r;
    do r=bsd(3,fd,(U)b,n); while(r.carry&&r.value==4);
    return r.carry||r.value>n ? -1 : (long)r.value;
}
enum { CAP=262144 };
static unsigned char output[CAP+1], input[4096];
static _Alignas(16) unsigned char arena[65536];
static U used;
static void *zalloc_local(void *opaque,unsigned items,unsigned size) {
    (void)opaque;
    if(!items||!size||items>(sizeof(arena)-used)/size) return 0;
    U n=(U)items*size, pos=used;
    used=(used+n+15)&~15UL;
    if(used>sizeof(arena)) return 0;
    return arena+pos;
}
static void zfree_local(void *opaque,void *item) { (void)opaque; (void)item; }
enum { GZIP_OK, GZIP_IO, GZIP_DATA, GZIP_TRUNC, GZIP_LIMIT, GZIP_MEMORY, GZIP_TRAIL };
static int decode(const char *path,U *actual) {
    struct R f=bsd(5,(U)path,0,0);
    if(f.carry) return GZIP_IO;
    used=0;
    z_stream z;
    volatile unsigned char *zp=(volatile unsigned char *)&z;
    for(U j=0;j<sizeof(z);++j) zp[j]=0;
    z.zalloc=zalloc_local; z.zfree=zfree_local;
    z.next_out=output; z.avail_out=sizeof(output);
    int ret=inflateInit2(&z,15+16);
    int status=GZIP_MEMORY;
    if(ret==Z_OK) {
        for(;;) {
            if(!z.avail_in) {
                long n=read_one(f.value,input,sizeof(input));
                if(n<=0) { status=n<0?GZIP_IO:GZIP_TRUNC; break; }
                z.next_in=input; z.avail_in=(unsigned)n;
            }
            unsigned prev=z.avail_in, room=z.avail_out;
            ret=inflate(&z,Z_NO_FLUSH);
            if(z.total_out>CAP) { status=GZIP_LIMIT; break; }
            if(ret==Z_STREAM_END) {
                long tail=z.avail_in ? 1 : read_one(f.value,input,1);
                status=tail<0?GZIP_IO:tail?GZIP_TRAIL:GZIP_OK;
                if(status==GZIP_OK) *actual=z.total_out;
                break;
            }
            if(ret==Z_MEM_ERROR) { status=GZIP_MEMORY; break; }
            if((ret!=Z_OK&&ret!=Z_BUF_ERROR)||(prev==z.avail_in&&room==z.avail_out)) {
                status=GZIP_DATA; break;
            }
        }
        if(inflateEnd(&z)!=Z_OK&&status==GZIP_OK) status=GZIP_DATA;
    }
    if(bsd(6,f.value,0,0).carry&&status==GZIP_OK) status=GZIP_IO;
    return status;
}
static int equal(const char *a,const char *b) {
    while (*a&&*a==*b) { ++a; ++b; }
    return *a==*b;
}
static int proof(U n) {
    static const char hex[]="0123456789abcdef";
    for(U i=0;i<n;) {
        char line[2*256+3]; U p=0; line[p++]='G'; line[p++]=':';
        for(U limit=n-i>256?i+256:n;i<limit;++i) {
            unsigned v=output[i]; line[p++]=hex[v>>4]; line[p++]=hex[v&15];
        }
        line[p++]='\n';
        if(write_all(line,p)) return -1;
    }
    return 0;
}
#define SAY(s) write_all((s),sizeof(s)-1)
__attribute__((noreturn)) void gzip_guest(U argc,char **argv) {
    U n=0;
    if(argc==3&&equal(argv[1],"-dc")) {
        int status=decode(argv[2],&n);
        if(status) {
            static const char msg[]="gzip: input could not be decoded or validated\n";
            write_fd(2,msg,sizeof(msg)-1);
            done(status);
        }
        done(write_all(output,n)?GZIP_IO:GZIP_OK);
    }
    if(argc!=5 || !equal(argv[1],"--hex-proof")) done(64);
    if(decode(argv[3],&n)!=GZIP_DATA || n!=0) done(21);
    if(decode(argv[4],&n)!=GZIP_TRUNC || n!=0) done(22);
    if(decode(argv[2],&n)!=GZIP_OK) done(23);
    if(SAY("GZIP_CRC_AND_TRUNCATION_REJECTED\n")||proof(n)||SAY("GZIP_VALIDATED_END\n")) done(24);
    done(0);
}
